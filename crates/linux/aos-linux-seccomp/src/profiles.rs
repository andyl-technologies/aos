//! Prebuilt Terrane host-daemon seccomp profiles.
//!
//! These profiles enforce the syscall boundary modeled in
//! `Terrane.Host.System.deniedCalls`:
//!
//! - [`terrane_quota_escape_denylist`] blocks every project-quota escape path
//!   (`file_setattr`, `quotactl`, `quotactl_fd`, `io_uring_*`, and `ioctl`
//!   commands `FS_IOC_FSSETXATTR`, `FS_IOC_SETFLAGS`, `FS_IOC32_SETFLAGS`)
//!   while permitting fs-verity ioctls.
//! - [`terrane_seal_profile`], [`terrane_cached_profile`],
//!   [`terrane_compact_profile`], and [`terrane_fuse_profile`] provide
//!   default-deny (`EPERM`) allowlists tailored to `terrane-seal`,
//!   `terrane-cached`, `terrane-compact`, and `terrane-fuse`.
//! - [`net_proxy_profile`] provides a hardened default-deny (`EPERM`) allowlist
//!   for `aos-net-proxy` with argument-filtered `clone`, `socket`, `prctl`, and
//!   `ioctl`, plus `ENOSYS` on `clone3` for glibc `pthread_create` fallback.

use crate::bpf::{
    FS_IOC_ENABLE_VERITY, FS_IOC_FSSETXATTR, FS_IOC_GETFLAGS, FS_IOC_MEASURE_VERITY,
    FS_IOC_SETFLAGS, FS_IOC32_SETFLAGS, SYS_FILE_SETATTR, SeccompAllowlist, SeccompDenylist,
    SyscallArg,
};

// Unified Linux syscall numbers (>= 424) identical across x86_64 and aarch64
// that may not yet be exposed by older `libc` crate releases.
const SYS_MOVE_MOUNT: u32 = 429;
const SYS_FSOPEN: u32 = 430;
const SYS_FSCONFIG: u32 = 431;
const SYS_FSMOUNT: u32 = 432;
const SYS_CLONE3: u32 = 435;
const SYS_CLOSE_RANGE: u32 = 436;
const SYS_OPENAT2: u32 = 437;
const SYS_FACCESSAT2: u32 = 439;
const SYS_EPOLL_PWAIT2: u32 = 441;
const SYS_FUTEX_WAITV: u32 = 449;
const SYS_FCHMODAT2: u32 = 452;

/// Linux `<linux/fuse.h>` `FUSE_DEV_IOC_BACKING_OPEN` ioctl request code.
pub const FUSE_DEV_IOC_BACKING_OPEN: u32 = 0x4010_E501;

/// Linux `<linux/fuse.h>` `FUSE_DEV_IOC_BACKING_CLOSE` ioctl request code.
pub const FUSE_DEV_IOC_BACKING_CLOSE: u32 = 0x4004_E502;

// Linux `<linux/sched.h>` `clone(2)` flag constants (architecture-independent
// across `x86_64` and `aarch64`). Defined explicitly so newer flags like
// `CLONE_NEWTIME` remain available across `libc` versions.
const CLONE_NEWTIME: u32 = 0x0000_0080;
const CLONE_THREAD: u32 = 0x0001_0000;
const CLONE_NEWNS: u32 = 0x0002_0000;
const CLONE_UNTRACED: u32 = 0x0080_0000;
const CLONE_NEWCGROUP: u32 = 0x0200_0000;
const CLONE_NEWUTS: u32 = 0x0400_0000;
const CLONE_NEWIPC: u32 = 0x0800_0000;
const CLONE_NEWUSER: u32 = 0x1000_0000;
const CLONE_NEWPID: u32 = 0x2000_0000;
const CLONE_NEWNET: u32 = 0x4000_0000;

// Reject every namespace-creation flag and `CLONE_UNTRACED` on `clone(2)`.
const CLONE_FORBIDDEN_FLAGS: u32 = CLONE_NEWNS
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWUSER
    | CLONE_NEWPID
    | CLONE_NEWNET
    | CLONE_NEWCGROUP
    | CLONE_NEWTIME
    | CLONE_UNTRACED;

// `libc` 0.2 omits `SYS_sendfile` and `SYS_fadvise64` on `aarch64-unknown-linux-gnu`
// even though Linux's asm-generic UAPI defines `__NR_sendfile = 71` and
// `__NR_fadvise64 = 223`.
#[cfg(target_arch = "x86_64")]
const SYS_SENDFILE: u32 = libc::SYS_sendfile as u32;
#[cfg(target_arch = "aarch64")]
const SYS_SENDFILE: u32 = 71;

#[cfg(target_arch = "x86_64")]
const SYS_FADVISE64: u32 = libc::SYS_fadvise64 as u32;
#[cfg(target_arch = "aarch64")]
const SYS_FADVISE64: u32 = 223;

/// Builds the quota-escape denylist matching `Terrane.Host.System.deniedCalls`.
///
/// Denies `file_setattr(2)`, `quotactl(2)`, `quotactl_fd(2)`,
/// `io_uring_setup(2)`, `io_uring_enter(2)`, `io_uring_register(2)`, and
/// `ioctl(2)` commands `FS_IOC_FSSETXATTR`, `FS_IOC_SETFLAGS`, and
/// `FS_IOC32_SETFLAGS` with `EPERM`, while allowing `FS_IOC_ENABLE_VERITY`,
/// `FS_IOC_MEASURE_VERITY`, and `FS_IOC_GETFLAGS`.
#[must_use]
pub fn terrane_quota_escape_denylist() -> SeccompDenylist {
    SeccompDenylist::new()
        .deny_syscalls([
            SYS_FILE_SETATTR,
            libc::SYS_quotactl as u32,
            libc::SYS_quotactl_fd as u32,
            libc::SYS_io_uring_setup as u32,
            libc::SYS_io_uring_enter as u32,
            libc::SYS_io_uring_register as u32,
        ])
        .deny_ioctl_commands([FS_IOC_FSSETXATTR, FS_IOC_SETFLAGS, FS_IOC32_SETFLAGS])
}

/// Builds the default-deny (`EPERM`) seccomp allowlist for `terrane-seal`.
///
/// Permits local filesystem operations, already-bound Unix-socket server IPC
/// (`accept`/`accept4`, `sendmsg`/`recvmsg` without `socket`, `bind`, `listen`,
/// or outbound `connect`), hardened thread-only `clone` (`clone3 -> ENOSYS`),
/// `prctl` restricted to `PR_SET_NAME`/`PR_GET_NAME`, memory/signal runtime
/// calls, and only the fs-verity and socket non-blocking `ioctl` commands
/// (`FS_IOC_ENABLE_VERITY`, `FS_IOC_MEASURE_VERITY`, `FS_IOC_GETFLAGS`,
/// `FIONBIO`, `FIOCLEX`).
///
/// `terrane-seal` binds and listens on its Unix-domain socket before installing
/// this filter, so excluding `socket`, `bind`, and `listen` prevents a
/// compromised sealer from creating new UDP/TCP sockets or sending UDP
/// datagrams via `sendmsg` to arbitrary destinations.
#[must_use]
pub fn terrane_seal_profile() -> SeccompAllowlist {
    let allowlist = hardened_runtime_allowlist()
        .allow_syscalls([
            // Already-bound Unix-socket server IPC (`terrane-seal` binds and
            // listens before installing seccomp, so `socket`, `bind`, `listen`,
            // and outbound `connect` are all excluded).
            libc::SYS_accept4 as u32,
            libc::SYS_sendmsg as u32,
            libc::SYS_recvmsg as u32,
            libc::SYS_getsockname as u32,
            libc::SYS_getpeername as u32,
            libc::SYS_getsockopt as u32,
            libc::SYS_setsockopt as u32,
            libc::SYS_shutdown as u32,
            libc::SYS_socketpair as u32,
        ])
        .allow_ioctl_commands([
            FS_IOC_ENABLE_VERITY,
            FS_IOC_MEASURE_VERITY,
            FS_IOC_GETFLAGS,
            libc::FIONBIO as u32,
            libc::FIOCLEX as u32,
        ]);

    #[cfg(target_arch = "x86_64")]
    let allowlist = allowlist.allow_syscalls([libc::SYS_accept as u32]);

    allowlist
}

/// Builds the default-deny (`EPERM`) seccomp allowlist for `terrane-cached`.
///
/// Installed **after** `terrane-cached` has bound and listened on its Unix
/// reader socket, so `bind` and `listen` are excluded from the runtime
/// allowlist. Restricts `socket(2)` domains to `AF_UNIX`, `AF_INET`, and
/// `AF_INET6`, enforces thread-only `clone` (`clone3 -> ENOSYS`), restricts
/// `prctl` to `PR_SET_NAME`/`PR_GET_NAME`, and permits read-only verity plus
/// socket non-blocking `ioctl` commands (`FS_IOC_MEASURE_VERITY`,
/// `FS_IOC_GETFLAGS`, `FIONBIO`, `FIOCLEX`).
#[must_use]
pub fn terrane_cached_profile() -> SeccompAllowlist {
    let allowlist = hardened_runtime_allowlist()
        .allow_syscall_arg_values(
            libc::SYS_socket as u32,
            SyscallArg::Arg0,
            [
                libc::AF_UNIX as u32,
                libc::AF_INET as u32,
                libc::AF_INET6 as u32,
            ],
        )
        .allow_syscalls([
            // Already-bound Unix-socket server accept, glibc DNS resolution
            // (`sendmmsg`/`recvmmsg`), and outbound HTTP/TLS chunk fetch.
            // `bind` and `listen` are excluded because `terrane-cached` binds
            // its listener before installing seccomp.
            libc::SYS_accept4 as u32,
            libc::SYS_connect as u32,
            libc::SYS_sendto as u32,
            libc::SYS_recvfrom as u32,
            libc::SYS_sendmsg as u32,
            libc::SYS_recvmsg as u32,
            libc::SYS_sendmmsg as u32,
            libc::SYS_recvmmsg as u32,
            libc::SYS_getsockname as u32,
            libc::SYS_getpeername as u32,
            libc::SYS_getsockopt as u32,
            libc::SYS_setsockopt as u32,
            libc::SYS_shutdown as u32,
            libc::SYS_socketpair as u32,
        ])
        .allow_ioctl_commands([
            FS_IOC_MEASURE_VERITY,
            FS_IOC_GETFLAGS,
            libc::FIONBIO as u32,
            libc::FIOCLEX as u32,
        ]);

    #[cfg(target_arch = "x86_64")]
    let allowlist = allowlist.allow_syscalls([libc::SYS_accept as u32]);

    allowlist
}

/// Builds the default-deny (`EPERM`) seccomp allowlist for `terrane-compact`.
///
/// Permits local filesystem store access, outbound network client calls
/// (`socket` restricted to `AF_UNIX`/`AF_INET`/`AF_INET6` for S3/R2/GCS
/// object-store clients and glibc DNS resolution), hardened thread-only `clone`
/// (`clone3 -> ENOSYS`), `prctl` restricted to `PR_SET_NAME`/`PR_GET_NAME`, and
/// Tokio runtime syscalls while intentionally denying server socket syscalls
/// (`bind`, `listen`, `accept`, `accept4`), process/namespace primitives
/// (`execve`, `fork`, `vfork`, `unshare`, `setns`), project-quota escapes,
/// and all `FS_IOC_*_VERITY` ioctls (allowing only `FIONBIO` and `FIOCLEX`).
#[must_use]
pub fn terrane_compact_profile() -> SeccompAllowlist {
    hardened_runtime_allowlist()
        .allow_syscall_arg_values(
            libc::SYS_socket as u32,
            SyscallArg::Arg0,
            [
                libc::AF_UNIX as u32,
                libc::AF_INET as u32,
                libc::AF_INET6 as u32,
            ],
        )
        .allow_syscalls([
            // Outbound client sockets only: `terrane-compact` never binds or
            // accepts inbound connections (`bind`, `listen`, `accept`, and
            // `accept4` remain excluded).
            libc::SYS_connect as u32,
            libc::SYS_sendto as u32,
            libc::SYS_recvfrom as u32,
            libc::SYS_sendmsg as u32,
            libc::SYS_recvmsg as u32,
            libc::SYS_sendmmsg as u32,
            libc::SYS_recvmmsg as u32,
            libc::SYS_getsockname as u32,
            libc::SYS_getpeername as u32,
            libc::SYS_getsockopt as u32,
            libc::SYS_setsockopt as u32,
            libc::SYS_shutdown as u32,
            libc::SYS_socketpair as u32,
        ])
        .allow_ioctl_commands([libc::FIONBIO as u32, libc::FIOCLEX as u32])
}

/// Builds the default-deny (`EPERM`) seccomp allowlist for `terrane-fuse`.
///
/// Installed **after** the initial FUSE mount is established (and, in `pinned`
/// mode, after capabilities such as `CAP_SYS_ADMIN` are dropped). Enforces
/// networkless privilege isolation by restricting `socket(2)` strictly to
/// `AF_UNIX` (for `terrane-cached` IPC and `sd_notify`), denies `bind`,
/// `listen`, `accept`, `accept4`, `execve`, `fork`, `unshare`, and `setns`,
/// allows only the FUSE passthrough, verity-check, and non-blocking `ioctl`
/// commands (`FUSE_DEV_IOC_BACKING_OPEN`, `FUSE_DEV_IOC_BACKING_CLOSE`,
/// `FS_IOC_GETFLAGS`, `FIONBIO`, `FIOCLEX`), and permits `umount2` for clean
/// teardown.
///
/// When `allow_mount` is `true` (`following` mode), also permits the Linux
/// mount API syscalls (`fsopen`, `fsconfig`, `fsmount`, `move_mount`, `mount`)
/// required for atomic `MOVE_MOUNT_BENEATH` generation swaps.
#[must_use]
pub fn terrane_fuse_profile(allow_mount: bool) -> SeccompAllowlist {
    let allowlist = hardened_runtime_allowlist()
        .allow_syscall_arg_values(
            libc::SYS_socket as u32,
            SyscallArg::Arg0,
            [libc::AF_UNIX as u32],
        )
        .allow_syscalls([
            libc::SYS_connect as u32,
            libc::SYS_sendto as u32,
            libc::SYS_recvfrom as u32,
            libc::SYS_sendmsg as u32,
            libc::SYS_recvmsg as u32,
            libc::SYS_getsockname as u32,
            libc::SYS_getpeername as u32,
            libc::SYS_getsockopt as u32,
            libc::SYS_setsockopt as u32,
            libc::SYS_shutdown as u32,
            libc::SYS_socketpair as u32,
            libc::SYS_umount2 as u32,
        ])
        .allow_ioctl_commands([
            FUSE_DEV_IOC_BACKING_OPEN,
            FUSE_DEV_IOC_BACKING_CLOSE,
            FS_IOC_GETFLAGS,
            libc::FIONBIO as u32,
            libc::FIOCLEX as u32,
        ]);

    if allow_mount {
        allowlist.allow_syscalls([
            SYS_FSOPEN,
            SYS_FSCONFIG,
            SYS_FSMOUNT,
            SYS_MOVE_MOUNT,
            libc::SYS_mount as u32,
        ])
    } else {
        allowlist
    }
}

/// Builds the hardened default-deny (`EPERM`) seccomp allowlist for
/// `aos-net-proxy`.
///
/// Installed **after** `aos-net-proxy` has bound its TCP `:3128`, `fetch.sock`,
/// and `admin.sock` listeners and loaded host CA certificates, so `bind` and
/// `listen` are omitted from the runtime allowlist.
///
/// Hardening beyond the core runtime profile:
/// - `SYS_clone3` returns `ENOSYS` so glibc `pthread_create` falls back to
///   `SYS_clone` without allowing uninspectable pointer-argument `clone3`
///   process/namespace creation.
/// - `SYS_clone` inspects `args[0]` (`flags` on both `x86_64` and `aarch64`),
///   requiring `CLONE_THREAD` (with zero upper 32 bits) and rejecting every
///   namespace-creation flag (`CLONE_NEW*`) plus `CLONE_UNTRACED`.
/// - `SYS_socket` restricts `args[0]` (`domain`) to canonical `AF_UNIX`,
///   `AF_INET`, and `AF_INET6`.
/// - `SYS_prctl` restricts `args[0]` (`option`) to canonical `PR_SET_NAME` and
///   `PR_GET_NAME` (`PR_SET_NO_NEW_PRIVS` runs before seccomp installation).
/// - `SYS_ioctl` permits only `FIONBIO` and `FIOCLEX`.
///
/// Permits `accept4`, outbound `connect`, `getsockopt` (for
/// `SO_MARK`/`SO_PEERCRED`/`SO_PEERPIDFD`), `sendmsg`/`recvmsg` (for
/// `SCM_RIGHTS` FD handoff), and DNS `sendmmsg`/`recvmmsg`.
#[must_use]
pub fn net_proxy_profile() -> SeccompAllowlist {
    hardened_runtime_allowlist()
        .allow_syscall_arg_values(
            libc::SYS_socket as u32,
            SyscallArg::Arg0,
            [
                libc::AF_UNIX as u32,
                libc::AF_INET as u32,
                libc::AF_INET6 as u32,
            ],
        )
        .allow_syscalls([
            libc::SYS_accept4 as u32,
            libc::SYS_connect as u32,
            libc::SYS_sendto as u32,
            libc::SYS_recvfrom as u32,
            libc::SYS_sendmsg as u32,
            libc::SYS_recvmsg as u32,
            libc::SYS_sendmmsg as u32,
            libc::SYS_recvmmsg as u32,
            libc::SYS_getsockname as u32,
            libc::SYS_getpeername as u32,
            libc::SYS_getsockopt as u32,
            libc::SYS_setsockopt as u32,
            libc::SYS_shutdown as u32,
            libc::SYS_socketpair as u32,
        ])
        .allow_ioctl_commands([libc::FIONBIO as u32, libc::FIOCLEX as u32])
}

/// Shared hardened runtime allowlist with thread-only `clone`, `clone3 -> ENOSYS`,
/// and `prctl` restricted to thread naming (`PR_SET_NAME`/`PR_GET_NAME`).
fn hardened_runtime_allowlist() -> SeccompAllowlist {
    core_runtime_allowlist()
        // Return ENOSYS for `clone3` so glibc `pthread_create` falls back to
        // `SYS_clone`, whose scalar `flags` argument (`args[0]`) is inspectable
        // by classic BPF.
        .deny_syscall_with_errno(SYS_CLONE3, libc::ENOSYS as u16)
        .allow_syscall_arg_mask(
            libc::SYS_clone as u32,
            SyscallArg::Arg0,
            CLONE_THREAD,
            CLONE_FORBIDDEN_FLAGS,
        )
        .allow_syscall_arg_values(
            libc::SYS_prctl as u32,
            SyscallArg::Arg0,
            [libc::PR_SET_NAME as u32, libc::PR_GET_NAME as u32],
        )
}

/// Core runtime allowlist excluding `clone`, `clone3`, `socket`, and `prctl` so
/// hardened profiles can attach argument filters or errno overrides without
/// adding those syscalls unconditionally.
fn core_runtime_allowlist() -> SeccompAllowlist {
    let allowlist = SeccompAllowlist::new().allow_syscalls([
        // File and directory operations.
        libc::SYS_read as u32,
        libc::SYS_write as u32,
        libc::SYS_pread64 as u32,
        libc::SYS_pwrite64 as u32,
        libc::SYS_readv as u32,
        libc::SYS_writev as u32,
        libc::SYS_openat as u32,
        SYS_OPENAT2,
        libc::SYS_close as u32,
        SYS_CLOSE_RANGE,
        libc::SYS_fstat as u32,
        libc::SYS_newfstatat as u32,
        libc::SYS_statx as u32,
        libc::SYS_lseek as u32,
        libc::SYS_ftruncate as u32,
        libc::SYS_fsync as u32,
        libc::SYS_fdatasync as u32,
        libc::SYS_fchmod as u32,
        libc::SYS_fchmodat as u32,
        SYS_FCHMODAT2,
        libc::SYS_faccessat as u32,
        SYS_FACCESSAT2,
        libc::SYS_renameat as u32,
        libc::SYS_renameat2 as u32,
        libc::SYS_unlinkat as u32,
        libc::SYS_mkdirat as u32,
        libc::SYS_linkat as u32,
        libc::SYS_getdents64 as u32,
        libc::SYS_fcntl as u32,
        libc::SYS_flock as u32,
        libc::SYS_dup as u32,
        libc::SYS_dup3 as u32,
        libc::SYS_umask as u32,
        libc::SYS_getcwd as u32,
        libc::SYS_fchdir as u32,
        libc::SYS_readlinkat as u32,
        libc::SYS_copy_file_range as u32,
        SYS_SENDFILE,
        libc::SYS_fallocate as u32,
        SYS_FADVISE64,
        libc::SYS_statfs as u32,
        libc::SYS_fstatfs as u32,
        // Event loop, timers, and synchronization.
        libc::SYS_epoll_create1 as u32,
        libc::SYS_epoll_ctl as u32,
        libc::SYS_epoll_pwait as u32,
        SYS_EPOLL_PWAIT2,
        libc::SYS_eventfd2 as u32,
        libc::SYS_pipe2 as u32,
        libc::SYS_ppoll as u32,
        libc::SYS_pselect6 as u32,
        libc::SYS_futex as u32,
        SYS_FUTEX_WAITV,
        libc::SYS_timerfd_create as u32,
        libc::SYS_timerfd_settime as u32,
        libc::SYS_timerfd_gettime as u32,
        libc::SYS_signalfd4 as u32,
        // Memory, process identity, threads, clocks, and signals.
        libc::SYS_mmap as u32,
        libc::SYS_munmap as u32,
        libc::SYS_mprotect as u32,
        libc::SYS_mremap as u32,
        libc::SYS_madvise as u32,
        libc::SYS_brk as u32,
        libc::SYS_getrandom as u32,
        libc::SYS_clock_gettime as u32,
        libc::SYS_clock_getres as u32,
        libc::SYS_clock_nanosleep as u32,
        libc::SYS_nanosleep as u32,
        libc::SYS_gettimeofday as u32,
        libc::SYS_rt_sigaction as u32,
        libc::SYS_rt_sigprocmask as u32,
        libc::SYS_rt_sigreturn as u32,
        libc::SYS_sigaltstack as u32,
        libc::SYS_tgkill as u32,
        libc::SYS_gettid as u32,
        libc::SYS_getpid as u32,
        libc::SYS_getppid as u32,
        libc::SYS_getuid as u32,
        libc::SYS_geteuid as u32,
        libc::SYS_getgid as u32,
        libc::SYS_getegid as u32,
        // Thread runtime helpers (`pthread_create` for Rust/Tokio worker pools
        // uses `rseq` + `prlimit64` alongside `clone`/`clone3` and `prctl`,
        // which are added either unconditionally in `base_runtime_allowlist`
        // or with argument filters in hardened profiles). Namespace and
        // process-spawn primitives (`unshare`, `setns`, `fork`, `vfork`,
        // `execve`) remain excluded from the allowlist.
        libc::SYS_set_tid_address as u32,
        libc::SYS_set_robust_list as u32,
        libc::SYS_rseq as u32,
        libc::SYS_prlimit64 as u32,
        libc::SYS_sched_yield as u32,
        libc::SYS_sched_getaffinity as u32,
        libc::SYS_sched_getscheduler as u32,
        libc::SYS_sched_getparam as u32,
        libc::SYS_membarrier as u32,
        libc::SYS_uname as u32,
        libc::SYS_sysinfo as u32,
        libc::SYS_restart_syscall as u32,
        libc::SYS_exit as u32,
        libc::SYS_exit_group as u32,
    ]);

    #[cfg(target_arch = "x86_64")]
    let allowlist = allowlist.allow_syscalls([
        // Legacy x86_64 wrappers still issued by glibc on x86_64.
        libc::SYS_open as u32,
        libc::SYS_stat as u32,
        libc::SYS_lstat as u32,
        libc::SYS_access as u32,
        libc::SYS_chmod as u32,
        libc::SYS_truncate as u32,
        libc::SYS_rename as u32,
        libc::SYS_unlink as u32,
        libc::SYS_mkdir as u32,
        libc::SYS_rmdir as u32,
        libc::SYS_link as u32,
        libc::SYS_readlink as u32,
        libc::SYS_dup2 as u32,
        libc::SYS_poll as u32,
        libc::SYS_select as u32,
        libc::SYS_epoll_wait as u32,
        libc::SYS_epoll_create as u32,
        libc::SYS_eventfd as u32,
        libc::SYS_pipe as u32,
        libc::SYS_getrlimit as u32,
        libc::SYS_arch_prctl as u32,
    ]);

    allowlist
}

#[cfg(test)]
mod tests {
    use std::io;

    use crate::bpf::{
        BPF_MAXINSNS, SECCOMP_RET_ALLOW, SeccompProgram, current_audit_arch, evaluate_bpf,
        seccomp_ret_errno,
    };

    use super::*;

    fn assert_all_quota_escapes_denied(program: &SeccompProgram) {
        let arch = current_audit_arch();
        let eperm = seccomp_ret_errno(libc::EPERM as u16);

        for denied_nr in [
            SYS_FILE_SETATTR,
            libc::SYS_quotactl as u32,
            libc::SYS_quotactl_fd as u32,
            libc::SYS_io_uring_setup as u32,
            libc::SYS_io_uring_enter as u32,
            libc::SYS_io_uring_register as u32,
        ] {
            assert_eq!(
                evaluate_bpf(program, arch, denied_nr, [0; 6]),
                eperm,
                "syscall {denied_nr} must be denied with EPERM",
            );
        }

        for denied_cmd in [FS_IOC_FSSETXATTR, FS_IOC_SETFLAGS, FS_IOC32_SETFLAGS] {
            assert_eq!(
                evaluate_bpf(
                    program,
                    arch,
                    libc::SYS_ioctl as u32,
                    [0, u64::from(denied_cmd), 0, 0, 0, 0],
                ),
                eperm,
                "ioctl {denied_cmd:#x} must be denied with EPERM",
            );
        }
    }

    #[test]
    fn terrane_denylist_blocks_all_quota_escapes_and_allows_verity_ioctls() {
        let program = terrane_quota_escape_denylist()
            .compile()
            .unwrap_or_else(|err| panic!("compile terrane denylist: {err}"));
        assert!(program.len() <= BPF_MAXINSNS);
        assert_all_quota_escapes_denied(&program);

        let arch = current_audit_arch();
        for allowed_cmd in [FS_IOC_ENABLE_VERITY, FS_IOC_MEASURE_VERITY, FS_IOC_GETFLAGS] {
            assert_eq!(
                evaluate_bpf(
                    &program,
                    arch,
                    libc::SYS_ioctl as u32,
                    [0, u64::from(allowed_cmd), 0, 0, 0, 0],
                ),
                SECCOMP_RET_ALLOW
            );
        }
    }

    #[test]
    fn terrane_seal_and_cached_profiles_enforce_least_privilege() {
        let arch = current_audit_arch();
        let eperm = seccomp_ret_errno(libc::EPERM as u16);

        let seal = terrane_seal_profile()
            .compile()
            .unwrap_or_else(|err| panic!("compile seal profile: {err}"));
        assert!(seal.len() <= BPF_MAXINSNS);
        assert_all_quota_escapes_denied(&seal);
        for denied_nr in [
            libc::SYS_socket as u32,
            libc::SYS_bind as u32,
            libc::SYS_listen as u32,
            libc::SYS_connect as u32,
            libc::SYS_unshare as u32,
            libc::SYS_setns as u32,
        ] {
            assert_eq!(
                evaluate_bpf(&seal, arch, denied_nr, [0; 6]),
                eperm,
                "seal profile must deny syscall {denied_nr}"
            );
        }
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            evaluate_bpf(&seal, arch, libc::SYS_fork as u32, [0; 6]),
            eperm
        );
        for allowed_nr in [
            libc::SYS_accept4 as u32,
            libc::SYS_sendmsg as u32,
            libc::SYS_recvmsg as u32,
        ] {
            assert_eq!(
                evaluate_bpf(&seal, arch, allowed_nr, [0; 6]),
                SECCOMP_RET_ALLOW,
                "seal profile must allow syscall {allowed_nr}"
            );
        }
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            evaluate_bpf(&seal, arch, libc::SYS_accept as u32, [0; 6]),
            SECCOMP_RET_ALLOW
        );
        for cmd in [FS_IOC_ENABLE_VERITY, FS_IOC_MEASURE_VERITY, FS_IOC_GETFLAGS] {
            assert_eq!(
                evaluate_bpf(
                    &seal,
                    arch,
                    libc::SYS_ioctl as u32,
                    [0, u64::from(cmd), 0, 0, 0, 0],
                ),
                SECCOMP_RET_ALLOW
            );
        }

        let cached = terrane_cached_profile()
            .compile()
            .unwrap_or_else(|err| panic!("compile cached profile: {err}"));
        assert!(cached.len() <= BPF_MAXINSNS);
        assert_all_quota_escapes_denied(&cached);
        for denied_nr in [
            libc::SYS_bind as u32,
            libc::SYS_listen as u32,
            libc::SYS_unshare as u32,
            libc::SYS_setns as u32,
            libc::SYS_execve as u32,
        ] {
            assert_eq!(
                evaluate_bpf(&cached, arch, denied_nr, [0; 6]),
                eperm,
                "cached profile must deny syscall {denied_nr}"
            );
        }
        for required_nr in [
            libc::SYS_connect as u32,
            libc::SYS_prlimit64 as u32,
            libc::SYS_sendmmsg as u32,
            libc::SYS_recvmmsg as u32,
            libc::SYS_pselect6 as u32,
            libc::SYS_sched_getscheduler as u32,
            libc::SYS_sched_getparam as u32,
        ] {
            assert_eq!(
                evaluate_bpf(&cached, arch, required_nr, [0; 6]),
                SECCOMP_RET_ALLOW,
                "cached profile must allow syscall {required_nr}"
            );
        }
        for allowed_domain in [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6] {
            assert_eq!(
                evaluate_bpf(
                    &cached,
                    arch,
                    libc::SYS_socket as u32,
                    [allowed_domain as u64, 0, 0, 0, 0, 0],
                ),
                SECCOMP_RET_ALLOW,
                "cached profile must allow socket domain {allowed_domain}"
            );
        }
        for denied_domain in [0u64, libc::AF_NETLINK as u64, libc::AF_PACKET as u64] {
            assert_eq!(
                evaluate_bpf(
                    &cached,
                    arch,
                    libc::SYS_socket as u32,
                    [denied_domain, 0, 0, 0, 0, 0],
                ),
                eperm,
                "cached profile must deny socket domain {denied_domain}"
            );
        }
        for (name, program) in [("seal", &seal), ("cached", &cached)] {
            assert_hardened_clone_and_prctl(name, program);
        }
        assert_eq!(
            evaluate_bpf(
                &cached,
                arch,
                libc::SYS_ioctl as u32,
                [0, u64::from(FS_IOC_ENABLE_VERITY), 0, 0, 0, 0],
            ),
            eperm
        );
        for cmd in [FS_IOC_MEASURE_VERITY, FS_IOC_GETFLAGS] {
            assert_eq!(
                evaluate_bpf(
                    &cached,
                    arch,
                    libc::SYS_ioctl as u32,
                    [0, u64::from(cmd), 0, 0, 0, 0],
                ),
                SECCOMP_RET_ALLOW
            );
        }
    }

    fn run_in_forked_child(program: &SeccompProgram, check_child: fn(&SeccompProgram) -> i32) {
        // SAFETY: `program` is already compiled before fork, and `check_child`
        // uses only async-signal-safe raw syscalls followed by `libc::_exit`.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", io::Error::last_os_error());

        if pid == 0 {
            let code = check_child(program);
            unsafe { libc::_exit(code) };
        }

        let mut status: libc::c_int = 0;
        let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        assert_eq!(
            waited,
            pid,
            "waitpid failed: {}",
            io::Error::last_os_error()
        );
        assert!(
            libc::WIFEXITED(status),
            "child did not exit normally: status={status:#x}"
        );
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "child seccomp assertion failed with exit code {}",
            libc::WEXITSTATUS(status)
        );
    }

    fn verify_live_quota_denials(program: &SeccompProgram) -> i32 {
        if program.install().is_err() {
            return 1;
        }

        // `file_setattr` must fail with EPERM before pathname lookup.
        let rc = unsafe {
            libc::syscall(
                libc::c_long::from(SYS_FILE_SETATTR),
                libc::AT_FDCWD,
                c"/dev/null".as_ptr(),
                std::ptr::null::<libc::c_void>(),
                0usize,
                0u32,
            )
        };
        if rc != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            return 2;
        }

        // Denied ioctls must fail with EPERM even on invalid fd -1 (seccomp
        // runs before VFS fd lookup, which would otherwise return EBADF).
        for (exit_code, cmd) in [
            (3, FS_IOC_FSSETXATTR),
            (4, FS_IOC_SETFLAGS),
            (5, FS_IOC32_SETFLAGS),
        ] {
            let rc =
                unsafe { libc::ioctl(-1, cmd as libc::Ioctl, std::ptr::null::<libc::c_void>()) };
            if rc != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                return exit_code;
            }
        }

        // `FS_IOC_GETFLAGS` is allowed by seccomp, so fd -1 reaches the VFS
        // and returns EBADF rather than EPERM.
        let mut flags: libc::c_int = 0;
        let rc = unsafe { libc::ioctl(-1, FS_IOC_GETFLAGS as libc::Ioctl, &raw mut flags) };
        if rc != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EBADF) {
            return 6;
        }

        0
    }

    #[test]
    fn live_kernel_enforces_terrane_denylist_in_forked_child() {
        let program = terrane_quota_escape_denylist()
            .compile()
            .unwrap_or_else(|err| panic!("compile terrane denylist: {err}"));
        run_in_forked_child(&program, verify_live_quota_denials);
    }

    fn verify_live_seal_allowlist(program: &SeccompProgram) -> i32 {
        let rc = verify_live_quota_denials(program);
        if rc != 0 {
            return rc;
        }

        // `socket(2)` is excluded from `terrane_seal_profile()`, so creating
        // a new UDP/TCP socket must fail with EPERM after filter install.
        let sock_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if sock_fd != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            if sock_fd >= 0 {
                unsafe { libc::close(sock_fd) };
            }
            return 7;
        }

        0
    }

    #[test]
    fn live_kernel_enforces_terrane_seal_allowlist_in_forked_child() {
        let program = terrane_seal_profile()
            .compile()
            .unwrap_or_else(|err| panic!("compile terrane seal allowlist: {err}"));
        run_in_forked_child(&program, verify_live_seal_allowlist);
    }

    #[test]
    fn live_kernel_enforces_terrane_cached_allowlist_in_forked_child() {
        let program = terrane_cached_profile()
            .compile()
            .unwrap_or_else(|err| panic!("compile terrane cached allowlist: {err}"));
        run_in_forked_child(&program, verify_live_quota_denials);
    }

    fn verify_live_multithreaded_tsync(program: &SeccompProgram) -> i32 {
        use std::sync::atomic::{AtomicU32, Ordering};

        struct ThreadSync {
            ready: AtomicU32,
            go: AtomicU32,
            result: AtomicU32,
        }

        fn check_file_setattr_eperm() -> bool {
            let rc = unsafe {
                libc::syscall(
                    libc::c_long::from(SYS_FILE_SETATTR),
                    libc::AT_FDCWD,
                    c"/dev/null".as_ptr(),
                    std::ptr::null::<libc::c_void>(),
                    0usize,
                    0u32,
                )
            };
            rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }

        extern "C" fn pre_existing_worker(arg: *mut libc::c_void) -> *mut libc::c_void {
            // SAFETY: `arg` points to `sync` on the joining thread's stack,
            // which outlives this worker thread.
            let sync = unsafe { &*arg.cast::<ThreadSync>() };
            sync.ready.store(1, Ordering::Release);
            while sync.go.load(Ordering::Acquire) == 0 {
                unsafe {
                    libc::sched_yield();
                }
            }
            let outcome = if check_file_setattr_eperm() { 1 } else { 2 };
            sync.result.store(outcome, Ordering::Release);
            std::ptr::null_mut()
        }

        extern "C" fn post_install_worker(arg: *mut libc::c_void) -> *mut libc::c_void {
            // SAFETY: `arg` points to `post_result` on the joining thread's
            // stack, which outlives this worker thread.
            let result = unsafe { &*arg.cast::<AtomicU32>() };
            let outcome = if check_file_setattr_eperm() { 1 } else { 2 };
            result.store(outcome, Ordering::Release);
            std::ptr::null_mut()
        }

        let sync = ThreadSync {
            ready: AtomicU32::new(0),
            go: AtomicU32::new(0),
            result: AtomicU32::new(0),
        };
        let mut t1: libc::pthread_t = 0;
        let rc = unsafe {
            libc::pthread_create(
                &raw mut t1,
                std::ptr::null(),
                pre_existing_worker,
                (&raw const sync).cast_mut().cast::<libc::c_void>(),
            )
        };
        if rc != 0 {
            return 10;
        }

        while sync.ready.load(Ordering::Acquire) == 0 {
            unsafe {
                libc::sched_yield();
            }
        }

        // Install with SECCOMP_FILTER_FLAG_TSYNC while `t1` is already running.
        let install_ok = program.install().is_ok();
        sync.go.store(1, Ordering::Release);
        let join_rc = unsafe { libc::pthread_join(t1, std::ptr::null_mut()) };
        if !install_ok {
            return 11;
        }
        if join_rc != 0 {
            return 12;
        }
        if sync.result.load(Ordering::Acquire) != 1 {
            return 13;
        }

        // Verify `pthread_create` itself remains allowed under the installed
        // profile (requiring `prlimit64`, `clone`/`clone3`, `rseq`, etc.) and
        // that newly spawned threads inherit the seccomp filter.
        let post_result = AtomicU32::new(0);
        let mut t2: libc::pthread_t = 0;
        let rc = unsafe {
            libc::pthread_create(
                &raw mut t2,
                std::ptr::null(),
                post_install_worker,
                (&raw const post_result).cast_mut().cast::<libc::c_void>(),
            )
        };
        if rc != 0 {
            return 14;
        }
        if unsafe { libc::pthread_join(t2, std::ptr::null_mut()) } != 0 {
            return 15;
        }
        if post_result.load(Ordering::Acquire) != 1 {
            return 16;
        }

        0
    }

    #[test]
    fn terrane_compact_profile_enforces_client_only_boundary() {
        let arch = current_audit_arch();
        let eperm = seccomp_ret_errno(libc::EPERM as u16);

        let compact = terrane_compact_profile()
            .compile()
            .unwrap_or_else(|err| panic!("compile compact profile: {err}"));
        assert!(compact.len() <= BPF_MAXINSNS);
        assert_all_quota_escapes_denied(&compact);

        for denied_nr in [
            libc::SYS_bind as u32,
            libc::SYS_listen as u32,
            libc::SYS_accept4 as u32,
            libc::SYS_execve as u32,
            libc::SYS_unshare as u32,
            libc::SYS_setns as u32,
        ] {
            assert_eq!(
                evaluate_bpf(&compact, arch, denied_nr, [0; 6]),
                eperm,
                "compact profile must deny syscall {denied_nr}"
            );
        }
        #[cfg(target_arch = "x86_64")]
        for denied_x86 in [
            libc::SYS_accept as u32,
            libc::SYS_fork as u32,
            libc::SYS_vfork as u32,
        ] {
            assert_eq!(
                evaluate_bpf(&compact, arch, denied_x86, [0; 6]),
                eperm,
                "compact profile must deny x86_64 syscall {denied_x86}"
            );
        }

        for allowed_nr in [
            libc::SYS_connect as u32,
            libc::SYS_sendto as u32,
            libc::SYS_recvfrom as u32,
            libc::SYS_sendmsg as u32,
            libc::SYS_recvmsg as u32,
            libc::SYS_sendmmsg as u32,
            libc::SYS_recvmmsg as u32,
            libc::SYS_getsockname as u32,
            libc::SYS_getpeername as u32,
            libc::SYS_getsockopt as u32,
            libc::SYS_setsockopt as u32,
            libc::SYS_shutdown as u32,
            libc::SYS_socketpair as u32,
        ] {
            assert_eq!(
                evaluate_bpf(&compact, arch, allowed_nr, [0; 6]),
                SECCOMP_RET_ALLOW,
                "compact profile must allow client syscall {allowed_nr}"
            );
        }
        for allowed_domain in [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6] {
            assert_eq!(
                evaluate_bpf(
                    &compact,
                    arch,
                    libc::SYS_socket as u32,
                    [allowed_domain as u64, 0, 0, 0, 0, 0],
                ),
                SECCOMP_RET_ALLOW,
                "compact profile must allow socket domain {allowed_domain}"
            );
        }
        for denied_domain in [0u64, libc::AF_NETLINK as u64, libc::AF_PACKET as u64] {
            assert_eq!(
                evaluate_bpf(
                    &compact,
                    arch,
                    libc::SYS_socket as u32,
                    [denied_domain, 0, 0, 0, 0, 0],
                ),
                eperm,
                "compact profile must deny socket domain {denied_domain}"
            );
        }
        assert_hardened_clone_and_prctl("compact", &compact);

        for denied_cmd in [FS_IOC_ENABLE_VERITY, FS_IOC_MEASURE_VERITY, FS_IOC_GETFLAGS] {
            assert_eq!(
                evaluate_bpf(
                    &compact,
                    arch,
                    libc::SYS_ioctl as u32,
                    [0, u64::from(denied_cmd), 0, 0, 0, 0],
                ),
                eperm,
                "compact profile must deny ioctl {denied_cmd:#x}"
            );
        }

        for allowed_cmd in [libc::FIONBIO as u32, libc::FIOCLEX as u32] {
            assert_eq!(
                evaluate_bpf(
                    &compact,
                    arch,
                    libc::SYS_ioctl as u32,
                    [0, u64::from(allowed_cmd), 0, 0, 0, 0],
                ),
                SECCOMP_RET_ALLOW,
                "compact profile must allow socket ioctl {allowed_cmd:#x}"
            );
        }
    }

    fn verify_live_compact_allowlist(program: &SeccompProgram) -> i32 {
        if program.install().is_err() {
            return 1;
        }

        let rc = unsafe {
            libc::syscall(
                libc::c_long::from(SYS_FILE_SETATTR),
                libc::AT_FDCWD,
                c"/dev/null".as_ptr(),
                std::ptr::null::<libc::c_void>(),
                0usize,
                0u32,
            )
        };
        if rc != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            return 2;
        }

        for (exit_code, cmd) in [
            (3, FS_IOC_FSSETXATTR),
            (4, FS_IOC_SETFLAGS),
            (5, FS_IOC32_SETFLAGS),
            (6, FS_IOC_ENABLE_VERITY),
            (7, FS_IOC_MEASURE_VERITY),
        ] {
            let rc =
                unsafe { libc::ioctl(-1, cmd as libc::Ioctl, std::ptr::null::<libc::c_void>()) };
            if rc != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                return exit_code;
            }
        }

        // Server socket primitives must be denied with EPERM before fd lookup.
        let bind_rc = unsafe { libc::bind(-1, std::ptr::null(), 0) };
        if bind_rc != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            return 8;
        }
        let listen_rc = unsafe { libc::listen(-1, 1) };
        if listen_rc != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            return 9;
        }
        let accept4_rc =
            unsafe { libc::accept4(-1, std::ptr::null_mut(), std::ptr::null_mut(), 0) };
        if accept4_rc != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            return 10;
        }

        // Outbound client `socket(2)` and `FIONBIO` remain allowed.
        let sock_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if sock_fd < 0 {
            return 11;
        }
        let mut nonblock: libc::c_int = 1;
        let fionbio_rc = unsafe { libc::ioctl(sock_fd, libc::FIONBIO, &raw mut nonblock) };
        unsafe { libc::close(sock_fd) };
        if fionbio_rc != 0 {
            return 12;
        }

        0
    }

    #[test]
    fn live_kernel_enforces_terrane_compact_allowlist_in_forked_child() {
        let program = terrane_compact_profile()
            .compile()
            .unwrap_or_else(|err| panic!("compile terrane compact allowlist: {err}"));
        run_in_forked_child(&program, verify_live_compact_allowlist);
    }

    fn assert_hardened_clone_and_prctl(name: &str, program: &SeccompProgram) {
        let arch = current_audit_arch();
        let eperm = seccomp_ret_errno(libc::EPERM as u16);
        let enosys = seccomp_ret_errno(libc::ENOSYS as u16);

        assert_eq!(
            evaluate_bpf(program, arch, SYS_CLONE3, [0; 6]),
            enosys,
            "{name} profile must return ENOSYS for SYS_clone3"
        );
        let pthread_clone_flags = (libc::CLONE_VM
            | libc::CLONE_FS
            | libc::CLONE_FILES
            | libc::CLONE_SYSVSEM
            | libc::CLONE_SIGHAND
            | libc::CLONE_THREAD
            | libc::CLONE_SETTLS
            | libc::CLONE_PARENT_SETTID
            | libc::CLONE_CHILD_CLEARTID) as u32;
        assert_eq!(
            evaluate_bpf(
                program,
                arch,
                libc::SYS_clone as u32,
                [u64::from(pthread_clone_flags), 0, 0, 0, 0, 0],
            ),
            SECCOMP_RET_ALLOW,
            "{name} profile must allow thread-only clone"
        );
        assert_eq!(
            evaluate_bpf(
                program,
                arch,
                libc::SYS_clone as u32,
                [libc::SIGCHLD as u64, 0, 0, 0, 0, 0],
            ),
            eperm,
            "{name} profile must deny fork-equivalent clone"
        );
        assert_eq!(
            evaluate_bpf(
                program,
                arch,
                libc::SYS_clone as u32,
                [
                    u64::from(pthread_clone_flags | CLONE_NEWUSER),
                    0,
                    0,
                    0,
                    0,
                    0
                ],
            ),
            eperm,
            "{name} profile must deny CLONE_NEWUSER even with CLONE_THREAD"
        );
        for opt in [libc::PR_SET_NAME, libc::PR_GET_NAME] {
            assert_eq!(
                evaluate_bpf(
                    program,
                    arch,
                    libc::SYS_prctl as u32,
                    [opt as u64, 0, 0, 0, 0, 0]
                ),
                SECCOMP_RET_ALLOW,
                "{name} profile must allow prctl({opt})"
            );
        }
        assert_eq!(
            evaluate_bpf(
                program,
                arch,
                libc::SYS_prctl as u32,
                [libc::PR_SET_DUMPABLE as u64, 1, 0, 0, 0, 0],
            ),
            eperm,
            "{name} profile must deny non-naming prctl options"
        );
    }

    #[test]
    fn live_kernel_tsync_confines_existing_threads_and_allows_pthread_create() {
        let seal = terrane_seal_profile()
            .compile()
            .unwrap_or_else(|err| panic!("compile terrane seal allowlist: {err}"));
        run_in_forked_child(&seal, verify_live_multithreaded_tsync);

        let program = terrane_cached_profile()
            .compile()
            .unwrap_or_else(|err| panic!("compile terrane cached allowlist: {err}"));
        run_in_forked_child(&program, verify_live_multithreaded_tsync);

        let compact = terrane_compact_profile()
            .compile()
            .unwrap_or_else(|err| panic!("compile terrane compact allowlist: {err}"));
        run_in_forked_child(&compact, verify_live_multithreaded_tsync);
    }

    #[test]
    fn clone_uapi_constants_match_linux_headers() {
        assert_eq!(CLONE_NEWTIME, 0x0000_0080);
        assert_eq!(CLONE_THREAD, libc::CLONE_THREAD as u32);
        assert_eq!(CLONE_NEWNS, libc::CLONE_NEWNS as u32);
        assert_eq!(CLONE_UNTRACED, libc::CLONE_UNTRACED as u32);
        assert_eq!(CLONE_NEWCGROUP, libc::CLONE_NEWCGROUP as u32);
        assert_eq!(CLONE_NEWUTS, libc::CLONE_NEWUTS as u32);
        assert_eq!(CLONE_NEWIPC, libc::CLONE_NEWIPC as u32);
        assert_eq!(CLONE_NEWUSER, libc::CLONE_NEWUSER as u32);
        assert_eq!(CLONE_NEWPID, libc::CLONE_NEWPID as u32);
        assert_eq!(CLONE_NEWNET, libc::CLONE_NEWNET as u32);
    }

    #[test]
    fn net_proxy_profile_enforces_hardened_clone_socket_and_prctl_filters() {
        let arch = current_audit_arch();
        let eperm = seccomp_ret_errno(libc::EPERM as u16);
        let enosys = seccomp_ret_errno(libc::ENOSYS as u16);

        let program = net_proxy_profile()
            .compile()
            .unwrap_or_else(|err| panic!("compile net_proxy_profile: {err}"));
        assert!(program.len() <= BPF_MAXINSNS);
        assert_all_quota_escapes_denied(&program);

        // Post-bind listener setup, namespace, and exec primitives stay denied.
        for denied_nr in [
            libc::SYS_bind as u32,
            libc::SYS_listen as u32,
            libc::SYS_unshare as u32,
            libc::SYS_setns as u32,
            libc::SYS_execve as u32,
        ] {
            assert_eq!(
                evaluate_bpf(&program, arch, denied_nr, [0; 6]),
                eperm,
                "net_proxy_profile must deny syscall {denied_nr}"
            );
        }
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            evaluate_bpf(&program, arch, libc::SYS_fork as u32, [0; 6]),
            eperm
        );

        // `SYS_clone3` must fail with `ENOSYS` so glibc `pthread_create` falls
        // back to `SYS_clone`.
        assert_eq!(
            evaluate_bpf(&program, arch, SYS_CLONE3, [0; 6]),
            enosys,
            "net_proxy_profile must return ENOSYS for SYS_clone3"
        );

        // `SYS_clone`: allow standard glibc `pthread_create` thread flags.
        let pthread_clone_flags = (libc::CLONE_VM
            | libc::CLONE_FS
            | libc::CLONE_FILES
            | libc::CLONE_SYSVSEM
            | libc::CLONE_SIGHAND
            | libc::CLONE_THREAD
            | libc::CLONE_SETTLS
            | libc::CLONE_PARENT_SETTID
            | libc::CLONE_CHILD_CLEARTID) as u32;
        assert_eq!(
            evaluate_bpf(
                &program,
                arch,
                libc::SYS_clone as u32,
                [u64::from(pthread_clone_flags), 0, 0, 0, 0, 0],
            ),
            SECCOMP_RET_ALLOW,
            "standard glibc pthread_create clone flags must be allowed"
        );

        // `SYS_clone`: reject fork-equivalent (`SIGCHLD`, missing `CLONE_THREAD`),
        // empty flags, nonzero upper 32 bits, and every forbidden namespace or
        // tracing-evasion flag even when combined with `CLONE_THREAD`.
        assert_eq!(
            evaluate_bpf(
                &program,
                arch,
                libc::SYS_clone as u32,
                [libc::SIGCHLD as u64, 0, 0, 0, 0, 0],
            ),
            eperm,
            "fork-equivalent clone(SIGCHLD) must be rejected"
        );
        assert_eq!(
            evaluate_bpf(&program, arch, libc::SYS_clone as u32, [0; 6]),
            eperm,
            "clone(0) missing CLONE_THREAD must be rejected"
        );
        assert_eq!(
            evaluate_bpf(
                &program,
                arch,
                libc::SYS_clone as u32,
                [(1u64 << 32) | u64::from(pthread_clone_flags), 0, 0, 0, 0, 0],
            ),
            eperm,
            "clone with nonzero upper 32 bits must be rejected"
        );
        for forbidden_flag in [
            CLONE_NEWNS,
            CLONE_NEWUTS,
            CLONE_NEWIPC,
            CLONE_NEWUSER,
            CLONE_NEWPID,
            CLONE_NEWNET,
            CLONE_NEWCGROUP,
            CLONE_NEWTIME,
            CLONE_UNTRACED,
        ] {
            let flags = u64::from(pthread_clone_flags | forbidden_flag);
            assert_eq!(
                evaluate_bpf(
                    &program,
                    arch,
                    libc::SYS_clone as u32,
                    [flags, 0, 0, 0, 0, 0],
                ),
                eperm,
                "clone with forbidden flag {forbidden_flag:#x} must be rejected"
            );
        }

        // `SYS_socket`: allow only canonical `AF_UNIX`, `AF_INET`, `AF_INET6`.
        for allowed_domain in [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6] {
            assert_eq!(
                evaluate_bpf(
                    &program,
                    arch,
                    libc::SYS_socket as u32,
                    [allowed_domain as u64, libc::SOCK_STREAM as u64, 0, 0, 0, 0],
                ),
                SECCOMP_RET_ALLOW,
                "socket domain {allowed_domain} must be allowed"
            );
            let non_canonical = (1u64 << 32) | (allowed_domain as u64);
            assert_eq!(
                evaluate_bpf(
                    &program,
                    arch,
                    libc::SYS_socket as u32,
                    [non_canonical, libc::SOCK_STREAM as u64, 0, 0, 0, 0],
                ),
                eperm,
                "socket domain {allowed_domain} with nonzero upper 32 bits must be rejected"
            );
        }
        for denied_domain in [libc::AF_NETLINK, libc::AF_PACKET, libc::AF_VSOCK] {
            assert_eq!(
                evaluate_bpf(
                    &program,
                    arch,
                    libc::SYS_socket as u32,
                    [denied_domain as u64, libc::SOCK_RAW as u64, 0, 0, 0, 0],
                ),
                eperm,
                "socket domain {denied_domain} must be rejected"
            );
        }

        // `SYS_prctl`: allow only canonical `PR_SET_NAME` and `PR_GET_NAME`.
        for allowed_option in [libc::PR_SET_NAME, libc::PR_GET_NAME] {
            assert_eq!(
                evaluate_bpf(
                    &program,
                    arch,
                    libc::SYS_prctl as u32,
                    [allowed_option as u64, 0, 0, 0, 0, 0],
                ),
                SECCOMP_RET_ALLOW,
                "prctl option {allowed_option} must be allowed"
            );
            let non_canonical = (1u64 << 32) | (allowed_option as u64);
            assert_eq!(
                evaluate_bpf(
                    &program,
                    arch,
                    libc::SYS_prctl as u32,
                    [non_canonical, 0, 0, 0, 0, 0],
                ),
                eperm,
                "prctl option {allowed_option} with nonzero upper 32 bits must be rejected"
            );
        }
        for denied_option in [
            libc::PR_SET_DUMPABLE,
            libc::PR_SET_PDEATHSIG,
            libc::PR_SET_NO_NEW_PRIVS,
        ] {
            assert_eq!(
                evaluate_bpf(
                    &program,
                    arch,
                    libc::SYS_prctl as u32,
                    [denied_option as u64, 0, 0, 0, 0, 0],
                ),
                eperm,
                "prctl option {denied_option} must be rejected"
            );
        }

        // `SYS_ioctl`: allow only `FIONBIO` and `FIOCLEX`.
        for allowed_cmd in [libc::FIONBIO as u32, libc::FIOCLEX as u32] {
            assert_eq!(
                evaluate_bpf(
                    &program,
                    arch,
                    libc::SYS_ioctl as u32,
                    [0, u64::from(allowed_cmd), 0, 0, 0, 0],
                ),
                SECCOMP_RET_ALLOW
            );
        }
        assert_eq!(
            evaluate_bpf(
                &program,
                arch,
                libc::SYS_ioctl as u32,
                [0, u64::from(FS_IOC_GETFLAGS), 0, 0, 0, 0],
            ),
            eperm
        );
    }

    fn verify_live_net_proxy_profile(program: &SeccompProgram) -> i32 {
        use std::sync::atomic::{AtomicU32, Ordering};

        extern "C" fn thread_worker(arg: *mut libc::c_void) -> *mut libc::c_void {
            // SAFETY: `arg` points to `worker_status` on the joining thread's
            // stack, which outlives this worker thread.
            let status = unsafe { &*arg.cast::<AtomicU32>() };

            let name = c"proxy-worker";
            let set_rc = unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr(), 0, 0, 0) };
            if set_rc != 0 {
                status.store(2, Ordering::Release);
                return std::ptr::null_mut();
            }

            let mut buf = [0u8; 16];
            let get_rc = unsafe { libc::prctl(libc::PR_GET_NAME, buf.as_mut_ptr(), 0, 0, 0) };
            if get_rc != 0 {
                status.store(3, Ordering::Release);
                return std::ptr::null_mut();
            }

            let dump_rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
            if dump_rc != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                status.store(4, Ordering::Release);
                return std::ptr::null_mut();
            }

            status.store(1, Ordering::Release);
            std::ptr::null_mut()
        }

        if program.install().is_err() {
            return 1;
        }

        // `SYS_clone3` must return `ENOSYS`.
        let rc = unsafe {
            libc::syscall(
                libc::c_long::from(SYS_CLONE3),
                std::ptr::null::<libc::c_void>(),
                0usize,
            )
        };
        if rc != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS) {
            return 2;
        }

        // `pthread_create` must succeed via glibc's `clone3 -> ENOSYS -> clone`
        // fallback, and the spawned thread must be able to set/get its name
        // while inheriting the `PR_SET_DUMPABLE` denial.
        let worker_status = AtomicU32::new(0);
        let mut tid: libc::pthread_t = 0;
        let create_rc = unsafe {
            libc::pthread_create(
                &raw mut tid,
                std::ptr::null(),
                thread_worker,
                (&raw const worker_status).cast_mut().cast::<libc::c_void>(),
            )
        };
        if create_rc != 0 {
            return 3;
        }
        if unsafe { libc::pthread_join(tid, std::ptr::null_mut()) } != 0 {
            return 4;
        }
        if worker_status.load(Ordering::Acquire) != 1 {
            return 5;
        }

        // Fork-equivalent `SYS_clone(SIGCHLD)` must fail with `EPERM`.
        let clone_rc = unsafe {
            libc::syscall(
                libc::SYS_clone,
                libc::SIGCHLD as libc::c_ulong,
                0usize,
                std::ptr::null_mut::<libc::c_int>(),
                std::ptr::null_mut::<libc::c_int>(),
                0usize,
            )
        };
        if clone_rc != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            return 6;
        }

        // Allowed socket domains (`AF_UNIX`, `AF_INET`, `AF_INET6`) must not be
        // blocked by seccomp (`EAFNOSUPPORT` on IPv6-disabled hosts is fine).
        for (exit_code, domain, sock_type) in [
            (7, libc::AF_UNIX, libc::SOCK_STREAM),
            (8, libc::AF_INET, libc::SOCK_DGRAM),
            (9, libc::AF_INET6, libc::SOCK_DGRAM),
        ] {
            let fd = unsafe { libc::socket(domain, sock_type, 0) };
            if fd >= 0 {
                unsafe { libc::close(fd) };
            } else if io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) {
                return exit_code;
            }
        }

        // Denied socket domains must fail with `EPERM`.
        for (exit_code, domain) in [(10, libc::AF_NETLINK), (11, libc::AF_PACKET)] {
            let fd = unsafe { libc::socket(domain, libc::SOCK_RAW, 0) };
            if fd != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                }
                return exit_code;
            }
        }

        // Denied `prctl` options must fail with `EPERM`.
        for (exit_code, option, arg2) in [
            (12, libc::PR_SET_DUMPABLE, 0usize),
            (13, libc::PR_SET_PDEATHSIG, libc::SIGTERM as usize),
        ] {
            let pr_rc = unsafe { libc::prctl(option, arg2, 0, 0, 0) };
            if pr_rc != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                return exit_code;
            }
        }

        // `bind` and `listen` must fail with `EPERM` even on invalid fd `-1`.
        let listen_rc = unsafe { libc::listen(-1, 1) };
        if listen_rc != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            return 14;
        }

        0
    }

    #[test]
    fn live_kernel_enforces_net_proxy_profile_in_forked_child() {
        let program = net_proxy_profile()
            .compile()
            .unwrap_or_else(|err| panic!("compile net_proxy_profile: {err}"));
        run_in_forked_child(&program, verify_live_net_proxy_profile);
    }

    #[test]
    fn terrane_fuse_profile_enforces_networkless_and_mount_mode_boundaries() {
        let arch = current_audit_arch();
        let eperm = seccomp_ret_errno(libc::EPERM as u16);

        let pinned = terrane_fuse_profile(false)
            .compile()
            .unwrap_or_else(|err| panic!("compile pinned fuse profile: {err}"));
        let following = terrane_fuse_profile(true)
            .compile()
            .unwrap_or_else(|err| panic!("compile following fuse profile: {err}"));

        assert!(pinned.len() <= BPF_MAXINSNS);
        assert!(following.len() <= BPF_MAXINSNS);

        for (name, program) in [("fuse-pinned", &pinned), ("fuse-following", &following)] {
            assert_all_quota_escapes_denied(program);
            assert_hardened_clone_and_prctl(name, program);

            // AF_UNIX is allowed; AF_INET/AF_INET6/AF_NETLINK are denied.
            assert_eq!(
                evaluate_bpf(
                    program,
                    arch,
                    libc::SYS_socket as u32,
                    [libc::AF_UNIX as u64, 0, 0, 0, 0, 0],
                ),
                SECCOMP_RET_ALLOW
            );
            for denied_domain in [libc::AF_INET, libc::AF_INET6, libc::AF_NETLINK] {
                assert_eq!(
                    evaluate_bpf(
                        program,
                        arch,
                        libc::SYS_socket as u32,
                        [denied_domain as u64, 0, 0, 0, 0, 0],
                    ),
                    eperm,
                    "{name} must deny socket domain {denied_domain}"
                );
            }

            // Passthrough ioctls and FS_IOC_GETFLAGS are allowed; verity-enable is denied.
            for allowed_cmd in [
                FUSE_DEV_IOC_BACKING_OPEN,
                FUSE_DEV_IOC_BACKING_CLOSE,
                FS_IOC_GETFLAGS,
                libc::FIONBIO as u32,
                libc::FIOCLEX as u32,
            ] {
                assert_eq!(
                    evaluate_bpf(
                        program,
                        arch,
                        libc::SYS_ioctl as u32,
                        [0, u64::from(allowed_cmd), 0, 0, 0, 0],
                    ),
                    SECCOMP_RET_ALLOW
                );
            }
            assert_eq!(
                evaluate_bpf(
                    program,
                    arch,
                    libc::SYS_ioctl as u32,
                    [0, u64::from(FS_IOC_ENABLE_VERITY), 0, 0, 0, 0],
                ),
                eperm
            );
            assert_eq!(
                evaluate_bpf(program, arch, libc::SYS_umount2 as u32, [0; 6]),
                SECCOMP_RET_ALLOW
            );
            for denied_nr in [
                libc::SYS_bind as u32,
                libc::SYS_listen as u32,
                libc::SYS_accept4 as u32,
                libc::SYS_execve as u32,
                libc::SYS_unshare as u32,
                libc::SYS_setns as u32,
            ] {
                assert_eq!(
                    evaluate_bpf(program, arch, denied_nr, [0; 6]),
                    eperm,
                    "{name} must deny syscall {denied_nr}"
                );
            }
        }

        // Mount API syscalls are denied in pinned mode and allowed in following mode.
        for mount_nr in [
            SYS_FSOPEN,
            SYS_FSCONFIG,
            SYS_FSMOUNT,
            SYS_MOVE_MOUNT,
            libc::SYS_mount as u32,
        ] {
            assert_eq!(
                evaluate_bpf(&pinned, arch, mount_nr, [0; 6]),
                eperm,
                "pinned fuse profile must deny mount syscall {mount_nr}"
            );
            assert_eq!(
                evaluate_bpf(&following, arch, mount_nr, [0; 6]),
                SECCOMP_RET_ALLOW,
                "following fuse profile must allow mount syscall {mount_nr}"
            );
        }
    }

    fn verify_live_fuse_pinned_profile(program: &SeccompProgram) -> i32 {
        let rc = verify_live_quota_denials(program);
        if rc != 0 {
            return rc;
        }

        // AF_UNIX is allowed.
        let unix_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        if unix_fd < 0 {
            return 7;
        }
        unsafe { libc::close(unix_fd) };

        // AF_INET is denied with EPERM.
        let inet_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        if inet_fd != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            if inet_fd >= 0 {
                unsafe { libc::close(inet_fd) };
            }
            return 8;
        }

        // `fsopen` is denied with EPERM in pinned mode.
        let fs_rc =
            unsafe { libc::syscall(libc::c_long::from(SYS_FSOPEN), c"fuse".as_ptr(), 0u32) };
        if fs_rc != -1 || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            return 9;
        }

        0
    }

    #[test]
    fn live_kernel_enforces_terrane_fuse_pinned_profile_in_forked_child() {
        let program = terrane_fuse_profile(false)
            .compile()
            .unwrap_or_else(|err| panic!("compile pinned fuse profile: {err}"));
        run_in_forked_child(&program, verify_live_fuse_pinned_profile);
    }
}
