//! Prebuilt Terrane host-daemon seccomp profiles.
//!
//! These profiles enforce the syscall boundary modeled in
//! `Terrane.Host.System.deniedCalls`:
//!
//! - [`terrane_quota_escape_denylist`] blocks every project-quota escape path
//!   (`file_setattr`, `quotactl`, `quotactl_fd`, `io_uring_*`, and `ioctl`
//!   commands `FS_IOC_FSSETXATTR`, `FS_IOC_SETFLAGS`, `FS_IOC32_SETFLAGS`)
//!   while permitting fs-verity ioctls.
//! - [`terrane_seal_profile`], [`terrane_cached_profile`], and
//!   [`terrane_compact_profile`] provide default-deny (`EPERM`) allowlists
//!   tailored to `terrane-seal`, `terrane-cached`, and `terrane-compact`.

use crate::bpf::{
    FS_IOC_ENABLE_VERITY, FS_IOC_FSSETXATTR, FS_IOC_GETFLAGS, FS_IOC_MEASURE_VERITY,
    FS_IOC_SETFLAGS, FS_IOC32_SETFLAGS, SYS_FILE_SETATTR, SeccompAllowlist, SeccompDenylist,
};

// Unified Linux syscall numbers (>= 424) identical across x86_64 and aarch64
// that may not yet be exposed by older `libc` crate releases.
const SYS_CLONE3: u32 = 435;
const SYS_CLOSE_RANGE: u32 = 436;
const SYS_OPENAT2: u32 = 437;
const SYS_FACCESSAT2: u32 = 439;
const SYS_EPOLL_PWAIT2: u32 = 441;
const SYS_FUTEX_WAITV: u32 = 449;
const SYS_FCHMODAT2: u32 = 452;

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
/// or outbound `connect`), memory/threading/signal runtime calls, and only the
/// fs-verity and socket non-blocking `ioctl` commands (`FS_IOC_ENABLE_VERITY`,
/// `FS_IOC_MEASURE_VERITY`, `FS_IOC_GETFLAGS`, `FIONBIO`, `FIOCLEX`).
///
/// `terrane-seal` binds and listens on its Unix-domain socket before installing
/// this filter, so excluding `socket`, `bind`, and `listen` prevents a
/// compromised sealer from creating new UDP/TCP sockets or sending UDP
/// datagrams via `sendmsg` to arbitrary destinations.
#[must_use]
pub fn terrane_seal_profile() -> SeccompAllowlist {
    let allowlist = base_runtime_allowlist()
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
/// Permits local cache filesystem operations, Unix-socket and network client
/// IPC (`connect`, `sendto`, `recvfrom`), memory/threading/signal runtime
/// calls, and read-only verity plus socket non-blocking `ioctl` commands
/// (`FS_IOC_MEASURE_VERITY`, `FS_IOC_GETFLAGS`, `FIONBIO`, `FIOCLEX`).
#[must_use]
pub fn terrane_cached_profile() -> SeccompAllowlist {
    let allowlist = base_runtime_allowlist()
        .allow_syscalls([
            // Unix-socket IPC, glibc DNS resolution (`sendmmsg`/`recvmmsg`),
            // and outbound HTTP/TLS chunk fetch.
            libc::SYS_socket as u32,
            libc::SYS_bind as u32,
            libc::SYS_listen as u32,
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
/// (S3/R2/GCS object-store clients and glibc DNS resolution), and Tokio
/// runtime syscalls while intentionally denying server socket syscalls
/// (`bind`, `listen`, `accept`, `accept4`), process/namespace primitives
/// (`execve`, `fork`, `vfork`, `unshare`, `setns`), project-quota escapes,
/// and all `FS_IOC_*_VERITY` ioctls (allowing only `FIONBIO` and `FIOCLEX`).
#[must_use]
pub fn terrane_compact_profile() -> SeccompAllowlist {
    base_runtime_allowlist()
        .allow_syscalls([
            // Outbound client sockets only: `terrane-compact` never binds or
            // accepts inbound connections (`bind`, `listen`, `accept`, and
            // `accept4` remain excluded).
            libc::SYS_socket as u32,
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

/// Builds the default-deny (`EPERM`) seccomp allowlist for `aos-net-proxy`.
///
/// Installed **after** `aos-net-proxy` has bound its TCP `:3128`, `fetch.sock`,
/// and `admin.sock` listeners and loaded host CA certificates, so `bind` and
/// `listen` are omitted from the runtime allowlist. Permits `accept4`,
/// outbound `connect`, `getsockopt` (for `SO_MARK`/`SO_PEERCRED`/`SO_PEERPIDFD`),
/// `sendmsg`/`recvmsg` (for `SCM_RIGHTS` FD handoff), DNS `sendmmsg`/`recvmmsg`,
/// and non-blocking socket `ioctl`s (`FIONBIO`, `FIOCLEX`).
#[must_use]
pub fn net_proxy_profile() -> SeccompAllowlist {
    base_runtime_allowlist()
        .allow_syscalls([
            libc::SYS_socket as u32,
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

fn base_runtime_allowlist() -> SeccompAllowlist {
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
        // Thread creation and naming (`pthread_create` for Rust/Tokio worker
        // pools uses `clone`/`clone3` + `rseq` + `prlimit64`; Rust thread
        // naming uses `prctl(PR_SET_NAME)`). Namespace and process-spawn
        // primitives (`unshare`, `setns`, `fork`, `vfork`, `execve`) remain
        // excluded from the allowlist.
        libc::SYS_set_tid_address as u32,
        libc::SYS_set_robust_list as u32,
        libc::SYS_rseq as u32,
        libc::SYS_clone as u32,
        SYS_CLONE3,
        libc::SYS_prlimit64 as u32,
        libc::SYS_sched_yield as u32,
        libc::SYS_sched_getaffinity as u32,
        libc::SYS_sched_getscheduler as u32,
        libc::SYS_sched_getparam as u32,
        libc::SYS_prctl as u32,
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
            libc::SYS_socket as u32,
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

    #[test]
    fn live_kernel_tsync_confines_existing_threads_and_allows_pthread_create() {
        let program = terrane_cached_profile()
            .compile()
            .unwrap_or_else(|err| panic!("compile terrane cached allowlist: {err}"));
        run_in_forked_child(&program, verify_live_multithreaded_tsync);

        let compact = terrane_compact_profile()
            .compile()
            .unwrap_or_else(|err| panic!("compile terrane compact allowlist: {err}"));
        run_in_forked_child(&compact, verify_live_multithreaded_tsync);
    }
}
