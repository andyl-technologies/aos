//! Pure-Rust classic BPF seccomp filter compilation and installation for AOS.
//!
//! This crate generates deterministic classic BPF (`libc::sock_filter`)
//! seccomp-bpf programs without any external C `libseccomp` dependency. Every
//! generated program starts with an architecture check that kills the process
//! on architecture mismatch (and rejects x32 ABI syscalls on `x86_64`), then
//! evaluates either a quota-escape [`SeccompDenylist`] or a default-deny
//! [`SeccompAllowlist`].
//!
//! The crate is Apache-licensed host code. It neither links QEMU nor crosses
//! any emulator process protocol boundary.
//!
//! Unsafe boundary discipline:
//! - filter compilation is 100% safe Rust;
//! - only [`SeccompProgram::install`] crosses into `prctl(PR_SET_NO_NEW_PRIVS)`
//!   and `SYS_seccomp(SECCOMP_SET_MODE_FILTER)` with a validated program length
//!   bounded by [`BPF_MAXINSNS`].
//!
//! Module map:
//! - `bpf`: Linux UAPI constants, classic BPF bytecode compilation, program
//!   installation, and [`SeccompDenylist`] / [`SeccompAllowlist`] builders.
//! - `profiles`: prebuilt Terrane host-daemon seccomp profiles matching
//!   `Terrane.Host.System.deniedCalls`.

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

mod bpf;
mod profiles;

pub use bpf::{
    AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64, BPF_MAXINSNS, FS_IOC_ENABLE_VERITY, FS_IOC_FSSETXATTR,
    FS_IOC_GETFLAGS, FS_IOC_MEASURE_VERITY, FS_IOC_SETFLAGS, FS_IOC32_SETFLAGS,
    SECCOMP_FILTER_FLAG_TSYNC, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS,
    SYS_FILE_SETATTR, SeccompAllowlist, SeccompDenylist, SeccompError, SeccompProgram, SyscallArg,
    X32_SYSCALL_BIT, current_audit_arch, seccomp_ret_errno,
};
pub use profiles::{
    FUSE_DEV_IOC_BACKING_CLOSE, FUSE_DEV_IOC_BACKING_OPEN, net_proxy_profile,
    terrane_cached_profile, terrane_compact_profile, terrane_fuse_profile,
    terrane_quota_escape_denylist, terrane_seal_profile,
};
