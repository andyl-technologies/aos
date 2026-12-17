//! Classic BPF seccomp-bpf filter compiler and kernel installer.
//!
//! Linux passes `struct seccomp_data` to every seccomp-bpf filter:
//!
//! ```text
//! offset  0: u32 nr                   (syscall number)
//! offset  4: u32 arch                 (AUDIT_ARCH_*)
//! offset  8: u64 instruction_pointer
//! offset 16: u64 args[0]              (e.g. flags for clone, domain for socket, option for prctl)
//! offset 24: u64 args[1]              (e.g. request command for ioctl; lo=24, hi=28 on LE)
//! offset 32..64: u64 args[2..6]
//! ```
//!
//! Both [`SeccompDenylist`] and [`SeccompAllowlist`] compile strictly forward
//! classic BPF programs whose jump offsets are bounded below `u8::MAX` by
//! emitting comparisons in fixed-size chunks (with 32-bit `BPF_JA` trampolines
//! whenever an argument-filtered rule body exceeds `u8::MAX` instructions). On
//! `x86_64`, the prologue also kills any syscall with [`X32_SYSCALL_BIT`] set
//! so x32 ABI numbers cannot bypass native syscall tables.

use std::collections::{BTreeMap, BTreeSet};
use std::io;

use thiserror::Error;

/// Linux kernel maximum instruction count for a classic BPF program.
pub const BPF_MAXINSNS: usize = 4096;

/// Linux `<linux/audit.h>` architecture identifier for 64-bit little-endian x86.
pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
/// Linux `<linux/audit.h>` architecture identifier for 64-bit little-endian ARM64.
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
/// Bit 30 set on x86_64 x32 ABI syscall numbers (`__X32_SYSCALL_BIT`).
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Seccomp action that immediately terminates the entire process.
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
/// Seccomp action prefix that fails the syscall with a 16-bit errno value.
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
/// Seccomp action that permits the syscall.
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

/// Linux 6.17+ / AOS 7.2.3 `file_setattr(2)` syscall number on both `x86_64`
/// and `aarch64` (`__NR_file_setattr = 469`; `468` is `__NR_file_getattr`).
pub const SYS_FILE_SETATTR: u32 = 469;

/// `FS_IOC_FSSETXATTR` (`_IOW('X', 32, struct fsxattr)`).
pub const FS_IOC_FSSETXATTR: u32 = 0x401C_5820;
/// `FS_IOC_SETFLAGS` (`_IOW('f', 2, long)` on 64-bit Linux).
pub const FS_IOC_SETFLAGS: u32 = 0x4008_6602;
/// `FS_IOC32_SETFLAGS` (`_IOW('f', 2, int)`).
pub const FS_IOC32_SETFLAGS: u32 = 0x4004_6602;
/// `FS_IOC_GETFLAGS` (`_IOR('f', 1, long)` on 64-bit Linux).
pub const FS_IOC_GETFLAGS: u32 = 0x8008_6601;
/// `FS_IOC_ENABLE_VERITY` (`_IOW('f', 133, struct fsverity_enable_arg)`).
pub const FS_IOC_ENABLE_VERITY: u32 = 0x4080_6685;
/// `FS_IOC_MEASURE_VERITY` (`_IOWR('f', 134, struct fsverity_digest)`).
pub const FS_IOC_MEASURE_VERITY: u32 = 0xC004_6686;

/// Seccomp filter flag synchronizing the installed filter across all threads
/// in the calling thread group (`SECCOMP_FILTER_FLAG_TSYNC`).
pub const SECCOMP_FILTER_FLAG_TSYNC: u32 = 1;

const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;

// Offsets within `struct seccomp_data` on 64-bit little-endian Linux.
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const OFFSET_ARGS_BASE: u32 = 16;
const OFFSET_ARG1_LO: u32 = 24;

// Classic BPF opcode components from `<linux/filter.h>`.
const BPF_LD: u16 = 0x00;
const BPF_ALU: u16 = 0x04;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JA: u16 = 0x00;
const BPF_JEQ: u16 = 0x10;
const BPF_JGE: u16 = 0x30;
const BPF_JSET: u16 = 0x40;
const BPF_AND: u16 = 0x50;
const BPF_K: u16 = 0x00;

/// Identifies one of the six 64-bit syscall arguments in `struct seccomp_data`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SyscallArg {
    /// First syscall argument (`args[0]`, byte offset 16).
    Arg0 = 0,
    /// Second syscall argument (`args[1]`, byte offset 24).
    Arg1 = 1,
    /// Third syscall argument (`args[2]`, byte offset 32).
    Arg2 = 2,
    /// Fourth syscall argument (`args[3]`, byte offset 40).
    Arg3 = 3,
    /// Fifth syscall argument (`args[4]`, byte offset 48).
    Arg4 = 4,
    /// Sixth syscall argument (`args[5]`, byte offset 56).
    Arg5 = 5,
}

impl SyscallArg {
    /// Byte offset of the low 32 bits of this argument on 64-bit little-endian Linux.
    #[must_use]
    pub const fn offset_lo(self) -> u32 {
        OFFSET_ARGS_BASE + (self as u32) * 8
    }

    /// Byte offset of the high 32 bits of this argument on 64-bit little-endian Linux.
    #[must_use]
    pub const fn offset_hi(self) -> u32 {
        self.offset_lo() + 4
    }
}

// Maximum comparisons per shared-return chunk so `jt` never exceeds `u8::MAX`.
const MATCH_CHUNK_SIZE: usize = 200;

/// Encodes `SECCOMP_RET_ERRNO | errno`.
#[must_use]
pub const fn seccomp_ret_errno(errno: u16) -> u32 {
    SECCOMP_RET_ERRNO | (errno as u32)
}

/// Returns the Linux `AUDIT_ARCH_*` constant for the compiled target.
#[must_use]
pub const fn current_audit_arch() -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        AUDIT_ARCH_X86_64
    }
    #[cfg(target_arch = "aarch64")]
    {
        AUDIT_ARCH_AARCH64
    }
}

/// Errors produced while compiling or installing a seccomp-bpf filter.
#[derive(Debug, Error)]
pub enum SeccompError {
    /// Compiled filter exceeds Linux's [`BPF_MAXINSNS`] limit.
    #[error("seccomp BPF program length {len} exceeds kernel maximum {max}")]
    ProgramTooLarge {
        /// Number of generated BPF instructions.
        len: usize,
        /// Kernel maximum instruction count ([`BPF_MAXINSNS`]).
        max: usize,
    },
    /// Setting `PR_SET_NO_NEW_PRIVS` failed before filter installation.
    #[error("failed to enable PR_SET_NO_NEW_PRIVS: {0}")]
    SetNoNewPrivs(#[source] io::Error),
    /// `SYS_seccomp(SECCOMP_SET_MODE_FILTER)` rejected the filter.
    #[error("failed to install seccomp BPF filter: {0}")]
    InstallFilter(#[source] io::Error),
}

/// Compiled classic BPF seccomp program ready for installation.
#[derive(Clone, Debug)]
pub struct SeccompProgram {
    instructions: Vec<libc::sock_filter>,
}

impl SeccompProgram {
    /// Returns the compiled classic BPF instruction slice.
    #[must_use]
    pub fn instructions(&self) -> &[libc::sock_filter] {
        &self.instructions
    }

    /// Returns the number of classic BPF instructions in the program.
    #[must_use]
    pub fn len(&self) -> usize {
        self.instructions.len()
    }

    /// Returns `true` if the compiled program contains no instructions.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.instructions.is_empty()
    }

    /// Latches `PR_SET_NO_NEW_PRIVS` and atomically installs this seccomp
    /// filter across all threads in the calling process via
    /// [`SECCOMP_FILTER_FLAG_TSYNC`].
    ///
    /// # Errors
    ///
    /// Returns [`SeccompError::ProgramTooLarge`] if the program cannot fit in
    /// `libc::sock_fprog` (`BPF_MAXINSNS`), [`SeccompError::SetNoNewPrivs`] if
    /// `prctl(PR_SET_NO_NEW_PRIVS, 1)` fails, or [`SeccompError::InstallFilter`]
    /// if `SYS_seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog)`
    /// fails.
    pub fn install(&self) -> Result<(), SeccompError> {
        self.install_with_flags(SECCOMP_FILTER_FLAG_TSYNC as libc::c_uint)
    }

    /// Latches `PR_SET_NO_NEW_PRIVS` and installs this seccomp filter on the
    /// calling thread only (without [`SECCOMP_FILTER_FLAG_TSYNC`]).
    ///
    /// Prefer [`Self::install`] for multi-threaded daemons so sibling threads
    /// cannot remain unconfined.
    ///
    /// # Errors
    ///
    /// Returns [`SeccompError::ProgramTooLarge`] if the program cannot fit in
    /// `libc::sock_fprog` (`BPF_MAXINSNS`), [`SeccompError::SetNoNewPrivs`] if
    /// `prctl(PR_SET_NO_NEW_PRIVS, 1)` fails, or [`SeccompError::InstallFilter`]
    /// if `SYS_seccomp(SECCOMP_SET_MODE_FILTER, 0, &prog)` fails.
    pub fn install_current_thread(&self) -> Result<(), SeccompError> {
        self.install_with_flags(0 as libc::c_uint)
    }

    fn install_with_flags(&self, flags: libc::c_uint) -> Result<(), SeccompError> {
        let len = self.instructions.len();
        if len == 0 || len > BPF_MAXINSNS {
            return Err(SeccompError::ProgramTooLarge {
                len,
                max: BPF_MAXINSNS,
            });
        }
        let Ok(bpf_len) = u16::try_from(len) else {
            return Err(SeccompError::ProgramTooLarge {
                len,
                max: BPF_MAXINSNS,
            });
        };

        let no_new_privs = unsafe {
            // SAFETY: PR_SET_NO_NEW_PRIVS takes scalar arguments `(1, 0, 0, 0)`
            // with no pointer dereferences.
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
        };
        if no_new_privs != 0 {
            return Err(SeccompError::SetNoNewPrivs(io::Error::last_os_error()));
        }

        let prog = libc::sock_fprog {
            len: bpf_len,
            filter: self.instructions.as_ptr().cast_mut(),
        };
        let status = unsafe {
            // SAFETY: `prog` points to a valid `sock_filter` slice of length
            // `bpf_len <= BPF_MAXINSNS` for the duration of the syscall.
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                flags,
                &raw const prog,
            )
        };
        if status != 0 {
            return Err(SeccompError::InstallFilter(io::Error::last_os_error()));
        }

        Ok(())
    }

    fn from_instructions(instructions: Vec<libc::sock_filter>) -> Result<Self, SeccompError> {
        if instructions.len() > BPF_MAXINSNS {
            return Err(SeccompError::ProgramTooLarge {
                len: instructions.len(),
                max: BPF_MAXINSNS,
            });
        }
        Ok(Self { instructions })
    }
}

/// Default-allow seccomp filter that denies specified syscalls and `ioctl`
/// request codes.
#[derive(Clone, Debug)]
pub struct SeccompDenylist {
    deny_errno: u16,
    denied_syscalls: BTreeSet<u32>,
    denied_ioctl_commands: BTreeSet<u32>,
}

impl Default for SeccompDenylist {
    fn default() -> Self {
        Self::new()
    }
}

impl SeccompDenylist {
    /// Creates an empty denylist returning `EPERM` on denied syscalls.
    #[must_use]
    pub fn new() -> Self {
        Self::with_errno(libc::EPERM as u16)
    }

    /// Creates an empty denylist returning `errno` on denied syscalls.
    #[must_use]
    pub fn with_errno(errno: u16) -> Self {
        Self {
            deny_errno: errno,
            denied_syscalls: BTreeSet::new(),
            denied_ioctl_commands: BTreeSet::new(),
        }
    }

    /// Adds a syscall number to the unconditional denylist.
    #[must_use]
    pub fn deny_syscall(mut self, nr: u32) -> Self {
        self.denied_syscalls.insert(nr);
        self
    }

    /// Adds multiple syscall numbers to the unconditional denylist.
    #[must_use]
    pub fn deny_syscalls(mut self, nrs: impl IntoIterator<Item = u32>) -> Self {
        self.denied_syscalls.extend(nrs);
        self
    }

    /// Adds an `ioctl(2)` request code to deny (matched against the lower 32
    /// bits of `args[1]`, matching Linux `SYSCALL_DEFINE3(ioctl, ..., unsigned int cmd, ...)`).
    #[must_use]
    pub fn deny_ioctl_command(mut self, cmd: u32) -> Self {
        self.denied_ioctl_commands.insert(cmd);
        self
    }

    /// Adds multiple `ioctl(2)` request codes to deny.
    #[must_use]
    pub fn deny_ioctl_commands(mut self, cmds: impl IntoIterator<Item = u32>) -> Self {
        self.denied_ioctl_commands.extend(cmds);
        self
    }

    /// Compiles the denylist into a classic BPF [`SeccompProgram`].
    ///
    /// # Errors
    ///
    /// Returns [`SeccompError::ProgramTooLarge`] if the compiled program
    /// exceeds [`BPF_MAXINSNS`].
    pub fn compile(&self) -> Result<SeccompProgram, SeccompError> {
        let mut insns = Vec::new();
        let deny_action = seccomp_ret_errno(self.deny_errno);
        let ioctl_nr = libc::SYS_ioctl as u32;

        emit_arch_and_nr_prologue(&mut insns);

        let syscalls: Vec<u32> = self.denied_syscalls.iter().copied().collect();
        emit_match_chunks(&mut insns, &syscalls, deny_action);

        if !self.denied_ioctl_commands.is_empty() && !self.denied_syscalls.contains(&ioctl_nr) {
            insns.push(bpf_jump_eq(ioctl_nr, 1, 0));
            insns.push(bpf_ret(SECCOMP_RET_ALLOW));
            // Check only the low 32 bits of args[1]: the Linux kernel truncates
            // `cmd` to `unsigned int`, so ignoring the high 32 bits prevents
            // callers from smuggling denied ioctls with nonzero upper bits.
            insns.push(bpf_load_abs_word(OFFSET_ARG1_LO));
            let cmds: Vec<u32> = self.denied_ioctl_commands.iter().copied().collect();
            emit_match_chunks(&mut insns, &cmds, deny_action);
        }

        insns.push(bpf_ret(SECCOMP_RET_ALLOW));
        SeccompProgram::from_instructions(insns)
    }

    /// Compiles and atomically installs this denylist across all threads in the
    /// calling process via [`SECCOMP_FILTER_FLAG_TSYNC`].
    ///
    /// # Errors
    ///
    /// Returns [`SeccompError`] if compilation, `PR_SET_NO_NEW_PRIVS`, or
    /// `SYS_seccomp` fails.
    pub fn install(&self) -> Result<(), SeccompError> {
        self.compile()?.install()
    }
}

/// Per-argument bitmask constraint requiring all bits in `required` and
/// forbidding every bit in `forbidden` on the canonical low 32 bits of an
/// argument (with zero upper 32 bits).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ArgBitmaskConstraint {
    required: u32,
    forbidden: u32,
}

/// Argument-level allow constraints attached to a single syscall number.
///
/// Every constraint recorded for a syscall must hold for the syscall to be
/// allowed (logical AND).
#[derive(Clone, Debug, Default)]
struct SyscallArgConstraints {
    values: BTreeMap<SyscallArg, BTreeSet<u32>>,
    masks: BTreeMap<SyscallArg, ArgBitmaskConstraint>,
}

/// Default-deny seccomp filter that allows only specified syscalls,
/// argument-filtered syscalls (including `ioctl` request codes), and optional
/// per-syscall errno overrides.
#[derive(Clone, Debug)]
pub struct SeccompAllowlist {
    default_errno: u16,
    allowed_syscalls: BTreeSet<u32>,
    denied_syscall_errnos: BTreeMap<u32, u16>,
    arg_constraints: BTreeMap<u32, SyscallArgConstraints>,
}

impl Default for SeccompAllowlist {
    fn default() -> Self {
        Self::new()
    }
}

impl SeccompAllowlist {
    /// Creates an empty default-deny allowlist returning `EPERM` for unlisted
    /// syscalls.
    #[must_use]
    pub fn new() -> Self {
        Self::with_default_errno(libc::EPERM as u16)
    }

    /// Creates an empty default-deny allowlist returning `errno` for unlisted
    /// syscalls.
    #[must_use]
    pub fn with_default_errno(errno: u16) -> Self {
        Self {
            default_errno: errno,
            allowed_syscalls: BTreeSet::new(),
            denied_syscall_errnos: BTreeMap::new(),
            arg_constraints: BTreeMap::new(),
        }
    }

    /// Allows syscall `nr` unconditionally.
    ///
    /// Explicit errno overrides ([`Self::deny_syscall_with_errno`]) and
    /// argument filters ([`Self::allow_syscall_arg_values`],
    /// [`Self::allow_syscall_arg_mask`], [`Self::allow_ioctl_command`]) always
    /// take precedence over an unconditional allow for the same syscall number.
    #[must_use]
    pub fn allow_syscall(mut self, nr: u32) -> Self {
        self.allowed_syscalls.insert(nr);
        self
    }

    /// Allows all syscall numbers produced by `nrs`.
    #[must_use]
    pub fn allow_syscalls(mut self, nrs: impl IntoIterator<Item = u32>) -> Self {
        self.allowed_syscalls.extend(nrs);
        self
    }

    /// Denies syscall `nr` with an explicit `errno` instead of the allowlist's
    /// default errno.
    ///
    /// Explicit errno overrides always take precedence over unconditional or
    /// argument-filtered allow rules for `nr` (fail-closed). This is useful
    /// for returning `ENOSYS` on `SYS_clone3` so glibc `pthread_create` falls
    /// back to inspectable `SYS_clone`.
    #[must_use]
    pub fn deny_syscall_with_errno(mut self, nr: u32, errno: u16) -> Self {
        self.denied_syscall_errnos.insert(nr, errno);
        self
    }

    /// Allows syscall `nr` only when `arg` is a canonical zero-extended 32-bit
    /// value (upper 32 bits equal to `0`) matching one of `values`.
    ///
    /// Calling this method multiple times for the same `(nr, arg)` unions the
    /// permitted values. Calling it for distinct arguments of the same `nr`
    /// requires every argument constraint to hold. Passing an empty `values`
    /// iterator still registers the constraint so `nr` fails closed rather than
    /// falling back to an unconditional allow.
    #[must_use]
    pub fn allow_syscall_arg_values(
        mut self,
        nr: u32,
        arg: SyscallArg,
        values: impl IntoIterator<Item = u32>,
    ) -> Self {
        self.arg_constraints
            .entry(nr)
            .or_default()
            .values
            .entry(arg)
            .or_default()
            .extend(values);
        self
    }

    /// Allows syscall `nr` only when `arg` has zero upper 32 bits, every bit in
    /// `required` is set (`(lo & required) == required`), and no bit in
    /// `forbidden` is set (`(lo & forbidden) == 0`).
    ///
    /// Calling this method multiple times for the same `(nr, arg)` tightens the
    /// constraint by OR-ing both `required` and `forbidden`.
    #[must_use]
    pub fn allow_syscall_arg_mask(
        mut self,
        nr: u32,
        arg: SyscallArg,
        required: u32,
        forbidden: u32,
    ) -> Self {
        let entry = self
            .arg_constraints
            .entry(nr)
            .or_default()
            .masks
            .entry(arg)
            .or_default();
        entry.required |= required;
        entry.forbidden |= forbidden;
        self
    }

    /// Allows `ioctl(2)` when `args[1]` equals `cmd` (with zero upper 32 bits).
    #[must_use]
    pub fn allow_ioctl_command(self, cmd: u32) -> Self {
        self.allow_syscall_arg_values(libc::SYS_ioctl as u32, SyscallArg::Arg1, [cmd])
    }

    /// Allows `ioctl(2)` for each request code in `cmds`.
    ///
    /// Passing an empty iterator registers an unsatisfiable argument constraint
    /// so `ioctl(2)` fails closed rather than falling back to an unconditional
    /// allow.
    #[must_use]
    pub fn allow_ioctl_commands(self, cmds: impl IntoIterator<Item = u32>) -> Self {
        self.allow_syscall_arg_values(libc::SYS_ioctl as u32, SyscallArg::Arg1, cmds)
    }

    /// Compiles the allowlist into a classic BPF [`SeccompProgram`].
    ///
    /// Rule precedence is fail-closed regardless of builder call order:
    /// 1. Syscalls in [`Self::deny_syscall_with_errno`] always return their
    ///    configured errno.
    /// 2. Syscalls with argument constraints ([`Self::allow_syscall_arg_values`],
    ///    [`Self::allow_syscall_arg_mask`], [`Self::allow_ioctl_command`]) are
    ///    never unconditionally allowed and must satisfy all registered
    ///    argument predicates.
    /// 3. Remaining syscalls in [`Self::allow_syscall`] are allowed
    ///    unconditionally.
    /// 4. Every other syscall fails with the allowlist's default errno.
    ///
    /// # Errors
    ///
    /// Returns [`SeccompError::ProgramTooLarge`] if the compiled program
    /// exceeds [`BPF_MAXINSNS`].
    pub fn compile(&self) -> Result<SeccompProgram, SeccompError> {
        let mut insns = Vec::new();
        let deny_action = seccomp_ret_errno(self.default_errno);

        emit_arch_and_nr_prologue(&mut insns);

        // Emit explicit per-syscall errno overrides first so they take
        // precedence over any allow rule for the same syscall number.
        let mut overrides_by_errno: BTreeMap<u16, Vec<u32>> = BTreeMap::new();
        for (&nr, &errno) in &self.denied_syscall_errnos {
            overrides_by_errno.entry(errno).or_default().push(nr);
        }
        for (errno, nrs) in overrides_by_errno {
            emit_match_chunks(&mut insns, &nrs, seccomp_ret_errno(errno));
        }

        // Emit unconditional allows, excluding any syscall with an explicit
        // errno override or argument constraint.
        let syscalls: Vec<u32> = self
            .allowed_syscalls
            .iter()
            .copied()
            .filter(|nr| {
                !self.denied_syscall_errnos.contains_key(nr)
                    && !self.arg_constraints.contains_key(nr)
            })
            .collect();
        emit_match_chunks(&mut insns, &syscalls, SECCOMP_RET_ALLOW);

        // Emit argument-filtered syscall rules. Each rule body terminates with
        // a `BPF_RET` on every path, so the skip path preserves `A == nr`.
        for (&nr, constraints) in &self.arg_constraints {
            if self.denied_syscall_errnos.contains_key(&nr) {
                continue;
            }
            emit_syscall_arg_rule(&mut insns, nr, constraints, deny_action)?;
        }

        insns.push(bpf_ret(deny_action));
        SeccompProgram::from_instructions(insns)
    }

    /// Compiles and atomically installs this allowlist across all threads in
    /// the calling process via [`SECCOMP_FILTER_FLAG_TSYNC`].
    ///
    /// # Errors
    ///
    /// Returns [`SeccompError`] if compilation, `PR_SET_NO_NEW_PRIVS`, or
    /// `SYS_seccomp` fails.
    pub fn install(&self) -> Result<(), SeccompError> {
        self.compile()?.install()
    }
}

fn emit_syscall_arg_rule(
    insns: &mut Vec<libc::sock_filter>,
    nr: u32,
    constraints: &SyscallArgConstraints,
    deny_action: u32,
) -> Result<(), SeccompError> {
    let mut body = Vec::new();

    // Fail closed immediately if any value constraint has an empty allow set.
    if constraints.values.values().any(BTreeSet::is_empty) {
        body.push(bpf_ret(deny_action));
    } else {
        // Emit bitmask predicates first (each falls through on match and
        // returns `deny_action` on failure).
        for (&arg, &mask) in &constraints.masks {
            emit_arg_zero_hi_check(&mut body, arg, deny_action);
            body.push(bpf_load_abs_word(arg.offset_lo()));

            if mask.forbidden != 0 {
                // `JSET` does not mutate accumulator `A`, so the subsequent
                // `required` check can reuse the loaded low word directly.
                body.push(bpf_jump_set(mask.forbidden, 0, 1));
                body.push(bpf_ret(deny_action));
            }

            if mask.required != 0 {
                if mask.required.is_power_of_two() {
                    body.push(bpf_jump_set(mask.required, 1, 0));
                    body.push(bpf_ret(deny_action));
                } else {
                    body.push(bpf_alu_and(mask.required));
                    body.push(bpf_jump_eq(mask.required, 1, 0));
                    body.push(bpf_ret(deny_action));
                }
            }
        }

        if constraints.values.is_empty() {
            body.push(bpf_ret(SECCOMP_RET_ALLOW));
        } else {
            let value_count = constraints.values.len();
            for (idx, (&arg, allowed)) in constraints.values.iter().enumerate() {
                let is_final = idx + 1 == value_count;
                let vals: Vec<u32> = allowed.iter().copied().collect();
                emit_value_check_or_deny(&mut body, arg, &vals, deny_action, is_final);
            }
        }
    }

    if let Ok(skip) = u8::try_from(body.len()) {
        insns.push(bpf_jump_eq(nr, 0, skip));
    } else {
        let Ok(skip) = u32::try_from(body.len()) else {
            return Err(SeccompError::ProgramTooLarge {
                len: insns.len().saturating_add(body.len()),
                max: BPF_MAXINSNS,
            });
        };
        insns.push(bpf_jump_eq(nr, 1, 0));
        insns.push(bpf_jump_always(skip));
    }
    insns.extend(body);
    Ok(())
}

fn emit_arg_zero_hi_check(insns: &mut Vec<libc::sock_filter>, arg: SyscallArg, deny_action: u32) {
    // Require canonical zero-extended 32-bit values so callers cannot smuggle
    // nonzero upper bits past 32-bit argument comparisons.
    insns.push(bpf_load_abs_word(arg.offset_hi()));
    insns.push(bpf_jump_eq(0, 1, 0));
    insns.push(bpf_ret(deny_action));
}

fn emit_value_check_or_deny(
    body: &mut Vec<libc::sock_filter>,
    arg: SyscallArg,
    values: &[u32],
    deny_action: u32,
    is_final: bool,
) {
    emit_arg_zero_hi_check(body, arg, deny_action);
    body.push(bpf_load_abs_word(arg.offset_lo()));

    if is_final {
        emit_match_chunks(body, values, SECCOMP_RET_ALLOW);
        body.push(bpf_ret(deny_action));
        return;
    }

    let chunks: Vec<&[u32]> = values.chunks(MATCH_CHUNK_SIZE).collect();
    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        let last = chunk.len() - 1;
        let is_last_chunk = chunk_idx + 1 == chunks.len();

        if is_last_chunk {
            for (index, &value) in chunk.iter().enumerate() {
                // Jump over the remaining comparisons and the trailing
                // `RET deny_action` to reach the next predicate.
                let skip_to_next_predicate = (last - index + 1) as u8;
                body.push(bpf_jump_eq(value, skip_to_next_predicate, 0));
            }
            body.push(bpf_ret(deny_action));
        } else {
            // Every subsequent chunk emits `chunk.len() + 1` instructions.
            let after_len: u32 = chunks[chunk_idx + 1..]
                .iter()
                .map(|c| (c.len() + 1) as u32)
                .sum();
            for (index, &value) in chunk.iter().enumerate() {
                if index == last {
                    body.push(bpf_jump_eq(value, 0, 1));
                } else {
                    let to_ja = (last - index) as u8;
                    body.push(bpf_jump_eq(value, to_ja, 0));
                }
            }
            body.push(bpf_jump_always(after_len));
        }
    }
}

fn emit_arch_and_nr_prologue(insns: &mut Vec<libc::sock_filter>) {
    insns.push(bpf_load_abs_word(OFFSET_ARCH));
    insns.push(bpf_jump_eq(current_audit_arch(), 1, 0));
    insns.push(bpf_ret(SECCOMP_RET_KILL_PROCESS));
    insns.push(bpf_load_abs_word(OFFSET_NR));

    #[cfg(target_arch = "x86_64")]
    {
        // Reject x32 ABI syscalls (`nr >= __X32_SYSCALL_BIT`) so callers cannot
        // reach native syscalls under alternate x32 numbers.
        insns.push(bpf_jump_ge(X32_SYSCALL_BIT, 0, 1));
        insns.push(bpf_ret(SECCOMP_RET_KILL_PROCESS));
    }
}

fn emit_match_chunks(insns: &mut Vec<libc::sock_filter>, values: &[u32], match_action: u32) {
    for chunk in values.chunks(MATCH_CHUNK_SIZE) {
        let last = chunk.len() - 1;
        for (index, &value) in chunk.iter().enumerate() {
            if index == last {
                insns.push(bpf_jump_eq(value, 0, 1));
            } else {
                let remaining = (last - index) as u8;
                insns.push(bpf_jump_eq(value, remaining, 0));
            }
        }
        insns.push(bpf_ret(match_action));
    }
}

const fn bpf_load_abs_word(offset: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: offset,
    }
}

const fn bpf_alu_and(mask: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: BPF_ALU | BPF_AND | BPF_K,
        jt: 0,
        jf: 0,
        k: mask,
    }
}

const fn bpf_jump_always(offset: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: BPF_JMP | BPF_JA,
        jt: 0,
        jf: 0,
        k: offset,
    }
}

const fn bpf_jump_eq(value: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt,
        jf,
        k: value,
    }
}

const fn bpf_jump_set(mask: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: BPF_JMP | BPF_JSET | BPF_K,
        jt,
        jf,
        k: mask,
    }
}

#[cfg(target_arch = "x86_64")]
const fn bpf_jump_ge(value: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: BPF_JMP | BPF_JGE | BPF_K,
        jt,
        jf,
        k: value,
    }
}

const fn bpf_ret(action: u32) -> libc::sock_filter {
    libc::sock_filter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: action,
    }
}

#[cfg(test)]
pub(crate) fn evaluate_bpf(program: &SeccompProgram, arch: u32, nr: u32, args: [u64; 6]) -> u32 {
    let mut seccomp_data = [0u8; 64];
    seccomp_data[0..4].copy_from_slice(&nr.to_ne_bytes());
    seccomp_data[4..8].copy_from_slice(&arch.to_ne_bytes());
    for (index, arg) in args.iter().enumerate() {
        let start = 16 + index * 8;
        seccomp_data[start..start + 8].copy_from_slice(&arg.to_ne_bytes());
    }

    let insns = program.instructions();
    let mut pc: usize = 0;
    let mut acc: u32 = 0;
    while pc < insns.len() {
        let insn = insns[pc];
        match insn.code {
            code if code == (BPF_LD | BPF_W | BPF_ABS) => {
                let offset = insn.k as usize;
                let bytes: [u8; 4] = seccomp_data[offset..offset + 4]
                    .try_into()
                    .unwrap_or_else(|err| panic!("aligned word load at {offset}: {err}"));
                acc = u32::from_ne_bytes(bytes);
                pc += 1;
            }
            code if code == (BPF_ALU | BPF_AND | BPF_K) => {
                acc &= insn.k;
                pc += 1;
            }
            code if code == (BPF_JMP | BPF_JA) => {
                pc += 1 + (insn.k as usize);
            }
            code if code == (BPF_JMP | BPF_JEQ | BPF_K) => {
                let delta = if acc == insn.k { insn.jt } else { insn.jf };
                pc += 1 + usize::from(delta);
            }
            code if code == (BPF_JMP | BPF_JGE | BPF_K) => {
                let delta = if acc >= insn.k { insn.jt } else { insn.jf };
                pc += 1 + usize::from(delta);
            }
            code if code == (BPF_JMP | BPF_JSET | BPF_K) => {
                let delta = if (acc & insn.k) != 0 {
                    insn.jt
                } else {
                    insn.jf
                };
                pc += 1 + usize::from(delta);
            }
            code if code == (BPF_RET | BPF_K) => return insn.k,
            other => panic!("unexpected BPF opcode {other:#x} at pc={pc}"),
        }
    }
    panic!("BPF program terminated without returning an action");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uapi_constants_match_linux_headers() {
        assert_eq!(AUDIT_ARCH_X86_64, 0xC000_003E);
        assert_eq!(AUDIT_ARCH_AARCH64, 0xC000_00B7);
        assert_eq!(SYS_FILE_SETATTR, 469);
        assert_eq!(FS_IOC_FSSETXATTR, 0x401C_5820);
        assert_eq!(FS_IOC_SETFLAGS, 0x4008_6602);
        assert_eq!(FS_IOC32_SETFLAGS, 0x4004_6602);
        assert_eq!(FS_IOC_GETFLAGS, 0x8008_6601);
        assert_eq!(FS_IOC_ENABLE_VERITY, 0x4080_6685);
        assert_eq!(FS_IOC_MEASURE_VERITY, 0xC004_6686);
    }

    #[test]
    fn arch_mismatch_and_x32_syscalls_kill_process() {
        let program = SeccompDenylist::new()
            .deny_syscall(SYS_FILE_SETATTR)
            .compile()
            .unwrap_or_else(|err| panic!("compile denylist: {err}"));

        let wrong_arch = if current_audit_arch() == AUDIT_ARCH_X86_64 {
            AUDIT_ARCH_AARCH64
        } else {
            AUDIT_ARCH_X86_64
        };
        assert_eq!(
            evaluate_bpf(&program, wrong_arch, libc::SYS_getpid as u32, [0; 6]),
            SECCOMP_RET_KILL_PROCESS
        );

        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            evaluate_bpf(
                &program,
                current_audit_arch(),
                X32_SYSCALL_BIT | (libc::SYS_ioctl as u32),
                [0; 6],
            ),
            SECCOMP_RET_KILL_PROCESS
        );
    }

    #[test]
    fn chunked_jump_offsets_handle_more_than_255_syscalls() {
        let allowlist = SeccompAllowlist::new().allow_syscalls(0..500);
        let program = allowlist
            .compile()
            .unwrap_or_else(|err| panic!("compile large allowlist: {err}"));
        assert!(program.len() <= BPF_MAXINSNS);

        let arch = current_audit_arch();
        for nr in [0, 199, 200, 399, 400, 499] {
            assert_eq!(evaluate_bpf(&program, arch, nr, [0; 6]), SECCOMP_RET_ALLOW);
        }
        assert_eq!(
            evaluate_bpf(&program, arch, 500, [0; 6]),
            seccomp_ret_errno(libc::EPERM as u16)
        );
    }

    #[test]
    fn oversized_programs_fail_compilation() {
        let allowlist = SeccompAllowlist::new().allow_syscalls(0..(BPF_MAXINSNS as u32 + 10));
        assert!(matches!(
            allowlist.compile(),
            Err(SeccompError::ProgramTooLarge { .. })
        ));
    }

    #[test]
    fn denylist_blocks_upper_bit_ioctl_smuggling() {
        let program = SeccompDenylist::new()
            .deny_ioctl_command(FS_IOC_FSSETXATTR)
            .compile()
            .unwrap_or_else(|err| panic!("compile denylist: {err}"));

        let smuggled = (0xDEAD_BEEF_u64 << 32) | u64::from(FS_IOC_FSSETXATTR);
        assert_eq!(
            evaluate_bpf(
                &program,
                current_audit_arch(),
                libc::SYS_ioctl as u32,
                [0, smuggled, 0, 0, 0, 0],
            ),
            seccomp_ret_errno(libc::EPERM as u16)
        );
    }

    #[test]
    fn allowlist_rejects_nonzero_upper_bits_on_allowed_ioctl() {
        let program = SeccompAllowlist::new()
            .allow_ioctl_command(FS_IOC_GETFLAGS)
            .compile()
            .unwrap_or_else(|err| panic!("compile allowlist: {err}"));

        let arch = current_audit_arch();
        assert_eq!(
            evaluate_bpf(
                &program,
                arch,
                libc::SYS_ioctl as u32,
                [0, u64::from(FS_IOC_GETFLAGS), 0, 0, 0, 0],
            ),
            SECCOMP_RET_ALLOW
        );
        let non_canonical = (1u64 << 32) | u64::from(FS_IOC_GETFLAGS);
        assert_eq!(
            evaluate_bpf(
                &program,
                arch,
                libc::SYS_ioctl as u32,
                [0, non_canonical, 0, 0, 0, 0],
            ),
            seccomp_ret_errno(libc::EPERM as u16)
        );
    }

    #[test]
    fn syscall_arg_offsets_match_seccomp_data_layout() {
        assert_eq!(SyscallArg::Arg0.offset_lo(), 16);
        assert_eq!(SyscallArg::Arg0.offset_hi(), 20);
        assert_eq!(SyscallArg::Arg1.offset_lo(), 24);
        assert_eq!(SyscallArg::Arg1.offset_hi(), 28);
        assert_eq!(SyscallArg::Arg5.offset_lo(), 56);
        assert_eq!(SyscallArg::Arg5.offset_hi(), 60);
    }

    #[test]
    fn deny_syscall_with_errno_overrides_allow_rules_fail_closed() {
        let arch = current_audit_arch();
        let eperm = seccomp_ret_errno(libc::EPERM as u16);
        let enosys = seccomp_ret_errno(libc::ENOSYS as u16);

        let program = SeccompAllowlist::new()
            .allow_syscall(100)
            .deny_syscall_with_errno(100, libc::ENOSYS as u16)
            .allow_syscall_arg_values(101, SyscallArg::Arg0, [1, 2])
            .deny_syscall_with_errno(101, libc::ENOSYS as u16)
            .allow_syscall(102)
            .compile()
            .unwrap_or_else(|err| panic!("compile allowlist: {err}"));

        assert_eq!(evaluate_bpf(&program, arch, 100, [0; 6]), enosys);
        assert_eq!(
            evaluate_bpf(&program, arch, 101, [1, 0, 0, 0, 0, 0]),
            enosys
        );
        assert_eq!(evaluate_bpf(&program, arch, 102, [0; 6]), SECCOMP_RET_ALLOW);
        assert_eq!(evaluate_bpf(&program, arch, 103, [0; 6]), eperm);
    }

    #[test]
    fn allowlist_arg_mask_enforces_required_forbidden_and_zero_upper_bits() {
        let arch = current_audit_arch();
        let eperm = seccomp_ret_errno(libc::EPERM as u16);

        // Multi-bit `required` (0x03) plus `forbidden` (0xF0).
        let program = SeccompAllowlist::new()
            .allow_syscall(200)
            .allow_syscall_arg_mask(200, SyscallArg::Arg0, 0x01, 0x10)
            .allow_syscall_arg_mask(200, SyscallArg::Arg0, 0x02, 0x20)
            .compile()
            .unwrap_or_else(|err| panic!("compile arg mask allowlist: {err}"));

        assert_eq!(
            evaluate_bpf(&program, arch, 200, [0x03, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            evaluate_bpf(&program, arch, 200, [0x07, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        // Missing one required bit fails closed.
        assert_eq!(
            evaluate_bpf(&program, arch, 200, [0x01, 0, 0, 0, 0, 0]),
            eperm
        );
        // Forbidden bit set fails closed.
        assert_eq!(
            evaluate_bpf(&program, arch, 200, [0x13, 0, 0, 0, 0, 0]),
            eperm
        );
        assert_eq!(
            evaluate_bpf(&program, arch, 200, [0x23, 0, 0, 0, 0, 0]),
            eperm
        );
        // Nonzero high 32 bits fail closed.
        assert_eq!(
            evaluate_bpf(&program, arch, 200, [(1u64 << 32) | 0x03, 0, 0, 0, 0, 0]),
            eperm
        );
    }

    #[test]
    fn allowlist_multi_arg_and_large_value_rules_use_ja_trampolines() {
        let arch = current_audit_arch();
        let eperm = seccomp_ret_errno(libc::EPERM as u16);

        // Syscall 300 has >255 allowed values on Arg0 (non-final predicate) AND
        // a value constraint on Arg1, followed by another rule for syscall 301
        // so both per-rule `BPF_JA` skip and intra-rule multi-chunk `BPF_JA`
        // trampolines are exercised.
        let program = SeccompAllowlist::new()
            .allow_syscall_arg_values(300, SyscallArg::Arg0, 0..450)
            .allow_syscall_arg_values(300, SyscallArg::Arg1, [7, 9])
            .allow_syscall_arg_values(301, SyscallArg::Arg0, [42])
            .allow_syscall(302)
            .allow_syscall_arg_values(302, SyscallArg::Arg0, [])
            .compile()
            .unwrap_or_else(|err| panic!("compile multi-arg allowlist: {err}"));

        assert!(program.len() <= BPF_MAXINSNS);
        for v0 in [0u64, 199, 200, 399, 400, 449] {
            assert_eq!(
                evaluate_bpf(&program, arch, 300, [v0, 7, 0, 0, 0, 0]),
                SECCOMP_RET_ALLOW,
                "syscall 300 arg0={v0} arg1=7 should be allowed"
            );
            assert_eq!(
                evaluate_bpf(&program, arch, 300, [v0, 8, 0, 0, 0, 0]),
                eperm,
                "syscall 300 arg0={v0} arg1=8 should be denied"
            );
        }
        assert_eq!(
            evaluate_bpf(&program, arch, 300, [450, 7, 0, 0, 0, 0]),
            eperm
        );
        // Rule 301 must still be reached cleanly with `A == nr` intact after
        // jumping over rule 300's >255-instruction body.
        assert_eq!(
            evaluate_bpf(&program, arch, 301, [42, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            evaluate_bpf(&program, arch, 301, [43, 0, 0, 0, 0, 0]),
            eperm
        );
        // Empty value allowlist overrides unconditional allow and fails closed.
        assert_eq!(evaluate_bpf(&program, arch, 302, [0; 6]), eperm);
    }

    #[test]
    fn allow_ioctl_commands_empty_iterator_fails_closed() {
        let arch = current_audit_arch();
        let eperm = seccomp_ret_errno(libc::EPERM as u16);

        let program = SeccompAllowlist::new()
            .allow_syscall(libc::SYS_ioctl as u32)
            .allow_ioctl_commands([])
            .compile()
            .unwrap_or_else(|err| panic!("compile empty ioctl allowlist: {err}"));

        for cmd in [0u64, u64::from(FS_IOC_GETFLAGS), libc::FIONBIO] {
            assert_eq!(
                evaluate_bpf(&program, arch, libc::SYS_ioctl as u32, [0, cmd, 0, 0, 0, 0]),
                eperm,
                "empty allow_ioctl_commands must fail closed for ioctl {cmd:#x}"
            );
        }
    }
}
