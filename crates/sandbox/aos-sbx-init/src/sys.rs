//! Minimal Linux syscall wrappers required by confined PID 1 (`aos-sbx-init`).
//!
//! Every `unsafe` call is isolated here with explicit `// SAFETY:` invariants.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Atomically writes `data` to `path` with POSIX `mode` via sibling temp file,
/// `fsync`, and `rename`.
///
/// # Errors
/// Returns an I/O error on failure at any stage.
pub fn atomic_write_file(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid file name"))?;
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", std::process::id()));

    let mut tmp = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)?;
    tmp.set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.write_all(data)?;
    tmp.sync_all()?;
    drop(tmp);

    fs::rename(&tmp_path, path)?;
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Sends a message payload along with zero or more file descriptors over a Unix socket (`SCM_RIGHTS`).
///
/// # Errors
/// Returns an I/O error if `sendmsg` fails.
pub fn send_msg_with_fds(sock: BorrowedFd<'_>, data: &[u8], fds: &[RawFd]) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };

    let fds_bytes = std::mem::size_of_val(fds);
    let mut cmsg_buf = if fds.is_empty() {
        Vec::new()
    } else {
        // SAFETY: `CMSG_SPACE` is pure size arithmetic.
        let space = unsafe { libc::CMSG_SPACE(fds_bytes as u32) } as usize;
        vec![0u8; space]
    };

    // SAFETY: Zero-initialized `msghdr` populated with valid `iov` and optional `cmsg_buf`.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;

    if !fds.is_empty() {
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_buf.len();

        // SAFETY: `msg_control` is properly sized with `CMSG_SPACE`.
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
        if !cmsg.is_null() {
            // SAFETY: `cmsg` points inside `cmsg_buf` with enough room for `fds`.
            unsafe {
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(fds_bytes as u32) as usize;
                std::ptr::copy_nonoverlapping(
                    fds.as_ptr().cast::<u8>(),
                    libc::CMSG_DATA(cmsg),
                    fds_bytes,
                );
            }
        }
    }

    loop {
        // SAFETY: `msg` and its pointed buffers remain valid for the duration of `sendmsg`.
        let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &raw const msg, libc::MSG_NOSIGNAL) };
        if n >= 0 {
            return Ok(usize::try_from(n).unwrap_or(0));
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Receives a message and up to `max_fds` file descriptors (`SCM_RIGHTS`) from a Unix socket.
///
/// When `max_fds == 0`, no ancillary buffer is provided, so the kernel discards
/// any unexpected file descriptors sent by an untrusted peer.
///
/// # Errors
/// Returns an I/O error if `recvmsg` fails.
pub fn recv_msg_with_fds(
    sock: BorrowedFd<'_>,
    buf: &mut [u8],
    max_fds: usize,
) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };

    let mut cmsg_buf = if max_fds == 0 {
        Vec::new()
    } else {
        let fds_bytes = max_fds * std::mem::size_of::<RawFd>();
        // SAFETY: `CMSG_SPACE` is pure arithmetic.
        let space = unsafe { libc::CMSG_SPACE(fds_bytes as u32) } as usize;
        vec![0u8; space]
    };

    // SAFETY: Zero-initialized `msghdr` with valid pointers.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    if !cmsg_buf.is_empty() {
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_buf.len();
    }

    let n = loop {
        // SAFETY: Buffers remain valid for `recvmsg`; `MSG_CMSG_CLOEXEC` sets CLOEXEC on received FDs.
        let rc = unsafe { libc::recvmsg(sock.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
        if rc >= 0 {
            break usize::try_from(rc).unwrap_or(0);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    };

    let mut fds = Vec::new();
    if !cmsg_buf.is_empty() {
        // SAFETY: Iterating kernel-populated control messages within `cmsg_buf`.
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
        while !cmsg.is_null() {
            // SAFETY: `cmsg` is valid inside `cmsg_buf`.
            let (level, ty, len) =
                unsafe { ((*cmsg).cmsg_level, (*cmsg).cmsg_type, (*cmsg).cmsg_len) };
            if level == libc::SOL_SOCKET && ty == libc::SCM_RIGHTS {
                // SAFETY: Compute payload byte length safely.
                let header_len = unsafe { libc::CMSG_LEN(0) } as usize;
                if len >= header_len {
                    let count = (len - header_len) / std::mem::size_of::<RawFd>();
                    // SAFETY: `CMSG_DATA` points to `count` kernel-returned `RawFd` values.
                    let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
                    for idx in 0..count {
                        let mut raw_fd: RawFd = -1;
                        // SAFETY: Reading aligned `RawFd` via unaligned copy.
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                data_ptr.add(idx * std::mem::size_of::<RawFd>()),
                                (&raw mut raw_fd).cast::<u8>(),
                                std::mem::size_of::<RawFd>(),
                            );
                            if raw_fd >= 0 {
                                fds.push(OwnedFd::from_raw_fd(raw_fd));
                            }
                        }
                    }
                }
            }
            // SAFETY: Advancing to next control message header.
            cmsg = unsafe { libc::CMSG_NXTHDR(&raw const msg, cmsg) };
        }
    }

    Ok((n, fds))
}

/// Creates a `pipe2(O_CLOEXEC)` pair of `(read_end, write_end)`.
///
/// # Errors
/// Returns an I/O error if `pipe2` fails.
pub fn create_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    // SAFETY: `fds` is a valid 2-element array for `pipe2`.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe2` succeeded and returned two newly opened descriptors.
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

/// Installs the fixed 3-rule classic BPF seccomp filter (`Confine.initRules`):
/// 1. Native 64-bit ABI only (rejects foreign architectures and x32 syscalls).
/// 2. `socket(AF_NETLINK, _, NETLINK_NETFILTER)`.
/// 3. `ioctl(_, TIOCSTI, _)`.
///
/// # Errors
/// Returns an I/O error if `PR_SET_NO_NEW_PRIVS` or `seccomp(SECCOMP_SET_MODE_FILTER)` fails.
pub fn install_init_seccomp_filter() -> io::Result<()> {
    install_init_seccomp_filter_for_mode(false)
}

/// Installs the PID 1 classic BPF seccomp filter for standard (`ephemeral = false`)
/// or direct-PID-1 ephemeral (`ephemeral = true`) sandboxes.
///
/// In ephemeral mode, additionally denies `unshare`, `setns`, `bpf`,
/// `perf_event_open`, `ptrace`, `mount`, `fsopen`, `fsmount`, `move_mount`,
/// `open_tree`, `clone` with any `CLONE_NEW*` namespace-creation flag, and
/// every `AF_NETLINK` socket family with `EPERM`, and denies `clone3`
/// unconditionally with `ENOSYS` so glibc `pthread_create` falls back cleanly
/// to legacy `clone`.
///
/// # Errors
/// Returns an I/O error if `PR_SET_NO_NEW_PRIVS` or `seccomp(SECCOMP_SET_MODE_FILTER)` fails.
pub fn install_init_seccomp_filter_for_mode(ephemeral: bool) -> io::Result<()> {
    // SAFETY: Setting NO_NEW_PRIVS is always safe and idempotent.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_JSET: u16 = 0x40;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const DENY_EPERM: u32 = SECCOMP_RET_ERRNO | (libc::EPERM as u32);
    const DENY_ENOSYS: u32 = SECCOMP_RET_ERRNO | (libc::ENOSYS as u32);

    const OFF_NR: u32 = 0;
    const OFF_ARCH: u32 = 4;
    const OFF_ARG0_LO: u32 = 16;
    const OFF_ARG1_LO: u32 = 24;
    const OFF_ARG2_LO: u32 = 32;

    const AF_NETLINK: u32 = 16;
    const NETLINK_NETFILTER: u32 = 12;
    const TIOCSTI: u32 = 0x5412;
    const EPHEMERAL_BLOCKED_CLONE_FLAGS: u32 =
        aos_sandbox_core::confine::EPHEMERAL_BLOCKED_CLONE_FLAGS;

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xc000_00b7;

    let sys_ioctl = libc::SYS_ioctl as u32;
    let sys_socket = libc::SYS_socket as u32;
    let sys_clone = libc::SYS_clone as u32;
    let sys_clone3 = libc::SYS_clone3 as u32;

    let mut program = vec![
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARCH,
        },
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: AUDIT_ARCH,
        },
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: DENY_EPERM,
        },
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFF_NR,
        },
    ];

    #[cfg(target_arch = "x86_64")]
    {
        const X32_SYSCALL_BIT: u32 = 0x4000_0000;
        program.push(SockFilter {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        });
        program.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: DENY_EPERM,
        });
    }

    if ephemeral {
        let ephemeral_denied_nrs: [u32; 10] = [
            libc::SYS_unshare as u32,
            libc::SYS_setns as u32,
            libc::SYS_bpf as u32,
            libc::SYS_perf_event_open as u32,
            libc::SYS_ptrace as u32,
            libc::SYS_mount as u32,
            libc::SYS_fsopen as u32,
            libc::SYS_fsmount as u32,
            libc::SYS_move_mount as u32,
            libc::SYS_open_tree as u32,
        ];
        for nr in ephemeral_denied_nrs {
            program.push(SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: nr,
            });
            program.push(SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: DENY_EPERM,
            });
        }

        // Deny `clone3` unconditionally with `ENOSYS` so glibc `pthread_create`
        // falls back cleanly to legacy `clone` without allowing uninspectable
        // pointer-argument `clone3` namespace flags.
        program.extend_from_slice(&[
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: sys_clone3,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: DENY_ENOSYS,
            },
        ]);

        // Deny `clone(flags, ...)` whenever any `CLONE_NEW*` namespace-creation
        // flag is set; permit thread/fork `clone` calls without namespace flags.
        program.extend_from_slice(&[
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 4,
                k: sys_clone,
            },
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFF_ARG0_LO,
            },
            SockFilter {
                code: BPF_JMP | BPF_JSET | BPF_K,
                jt: 0,
                jf: 1,
                k: EPHEMERAL_BLOCKED_CLONE_FLAGS,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: DENY_EPERM,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
        ]);

        // Deny all `socket(AF_NETLINK, _, _)` calls in ephemeral workers.
        program.extend_from_slice(&[
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 4,
                k: sys_socket,
            },
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFF_ARG0_LO,
            },
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: AF_NETLINK,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: DENY_EPERM,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
        ]);
    } else {
        // Deny `socket(AF_NETLINK, _, NETLINK_NETFILTER)` in standard sandboxes.
        program.extend_from_slice(&[
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 6,
                k: sys_socket,
            },
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFF_ARG0_LO,
            },
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 3,
                k: AF_NETLINK,
            },
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFF_ARG2_LO,
            },
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: NETLINK_NETFILTER,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: DENY_EPERM,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
        ]);
    }

    // Deny `ioctl(_, TIOCSTI, _)` in all modes.
    program.extend_from_slice(&[
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 3,
            k: sys_ioctl,
        },
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFF_ARG1_LO,
        },
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 1,
            k: TIOCSTI,
        },
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: DENY_EPERM,
        },
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ]);

    let fprog = SockFprog {
        len: u16::try_from(program.len()).map_err(|_| io::Error::other("BPF program too long"))?,
        filter: program.as_ptr(),
    };

    // SAFETY: `fprog` points to a valid, verified classic BPF program.
    if unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &raw const fprog,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::install_init_seccomp_filter_for_mode;

    #[test]
    fn ephemeral_seccomp_blocks_unshare_mount_ptrace_and_all_netlink() {
        // SAFETY: Forking an isolated child process so the seccomp filter does
        // not constrain other tests running in the parent test harness.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            if install_init_seccomp_filter_for_mode(true).is_err() {
                // SAFETY: Immediate child exit without running parent destructors.
                unsafe { libc::_exit(10) };
            }

            // Every AF_NETLINK family (including NETLINK_ROUTE = 0) must fail with EPERM.
            // SAFETY: Testing seccomp rejection of `socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE)`.
            let nl_rc =
                unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE) };
            if nl_rc >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                unsafe { libc::_exit(11) };
            }

            // `unshare(CLONE_NEWUSER)` must fail with EPERM.
            // SAFETY: Testing seccomp rejection of `unshare`.
            let unshare_rc = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
            if unshare_rc == 0
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                unsafe { libc::_exit(12) };
            }

            // `fsopen("tmpfs", 0)` must fail with EPERM.
            // SAFETY: Testing seccomp rejection of `fsopen`.
            let fsopen_rc = unsafe { libc::syscall(libc::SYS_fsopen, c"tmpfs".as_ptr(), 0u32) };
            if fsopen_rc >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                unsafe { libc::_exit(13) };
            }

            // `ptrace(PTRACE_TRACEME, ...)` must fail with EPERM.
            // SAFETY: Testing seccomp rejection of `ptrace`.
            let ptrace_rc = unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) };
            if ptrace_rc == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                unsafe { libc::_exit(14) };
            }

            // `clone3` must fail unconditionally with ENOSYS (for glibc fallback).
            let mut clone_args = [0u64; 11];
            // SAFETY: Testing seccomp rejection of `clone3` with zeroed args struct.
            let clone3_rc = unsafe {
                libc::syscall(
                    libc::SYS_clone3,
                    clone_args.as_mut_ptr(),
                    std::mem::size_of_val(&clone_args),
                )
            };
            if clone3_rc >= 0
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS)
            {
                unsafe { libc::_exit(16) };
            }

            // `clone` with any namespace flag must fail with EPERM.
            for (idx, flag) in [
                libc::CLONE_NEWUSER,
                libc::CLONE_NEWNET,
                libc::CLONE_NEWNS,
                libc::CLONE_NEWPID,
                libc::CLONE_NEWIPC,
                libc::CLONE_NEWUTS,
                libc::CLONE_NEWCGROUP,
            ]
            .into_iter()
            .enumerate()
            {
                // SAFETY: Testing seccomp rejection of `clone` with namespace creation flags.
                let clone_rc = unsafe {
                    libc::syscall(
                        libc::SYS_clone,
                        (flag | libc::SIGCHLD) as libc::c_ulong,
                        0usize,
                        0usize,
                        0usize,
                        0usize,
                    )
                };
                if clone_rc >= 0
                    || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
                {
                    unsafe { libc::_exit(20 + idx as i32) };
                }
            }

            // Normal thread creation (`clone3 -> ENOSYS -> clone`) remains allowed.
            let joined = std::thread::spawn(|| 42u32).join();
            if !matches!(joined, Ok(42)) {
                unsafe { libc::_exit(17) };
            }

            // Regular `AF_UNIX` sockets remain allowed.
            // SAFETY: Creating a local `AF_UNIX` socket to confirm non-netlink sockets work.
            let unix_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0) };
            if unix_fd < 0 {
                unsafe { libc::_exit(15) };
            }
            // SAFETY: Closing our newly opened descriptor.
            unsafe { libc::close(unix_fd) };

            // SAFETY: Clean child exit.
            unsafe { libc::_exit(0) };
        }

        let mut status: libc::c_int = 0;
        // SAFETY: Reaping the child process we just forked.
        let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        assert_eq!(waited, pid);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "ephemeral seccomp child failed with status {status} (exit code {})",
            libc::WEXITSTATUS(status)
        );
    }
}
