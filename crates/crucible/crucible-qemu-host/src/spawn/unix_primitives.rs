//! Async-signal-safe Unix pre-exec, descriptor validation, and process-parent launcher primitives.

use super::*;

#[derive(Clone, Copy)]
pub(super) struct ChildProcessContractRaw {
    pub(in crate::spawn) cgroup_procs: Option<RawFd>,
    pub(in crate::spawn) cancellation_event: RawFd,
    pub(in crate::spawn) maximum_file_bytes: u64,
    pub(in crate::spawn) credentials: Option<QemuChildCredentials>,
}

#[derive(Clone, Copy)]
pub(super) struct PreparedRunDirectoryRaw {
    pub(in crate::spawn) directory: RawFd,
    pub(super) vmstate_device: u128,
    pub(super) vmstate_inode: u128,
}

pub(super) fn install_prepared_run_directory(directory: PreparedRunDirectoryRaw) -> io::Result<()> {
    let changed = || io::Error::from_raw_os_error(libc::ESTALE);
    let changed_directory = unsafe {
        // SAFETY: `directory` is the live retained directory descriptor
        // captured by the parent. `fchdir` copies no Rust-owned memory.
        libc::fchdir(directory.directory)
    };
    if changed_directory != 0 {
        return Err(io::Error::last_os_error());
    }
    let vmstate = unsafe {
        // SAFETY: the static filename is NUL-terminated and `directory` names
        // the retained run directory. `openat` returns a new child-owned fd.
        libc::openat(
            directory.directory,
            VMSTATE_FILE_NAME_C.as_ptr().cast(),
            libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if vmstate < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
    let inspected = unsafe {
        // SAFETY: `metadata` points to writable storage for one stat and
        // `vmstate` is the live descriptor returned above.
        libc::fstat(vmstate, metadata.as_mut_ptr())
    };
    let inspect_error = (inspected != 0).then(io::Error::last_os_error);
    let close_result = unsafe {
        // SAFETY: `vmstate` is owned by this child-side function.
        libc::close(vmstate)
    };
    if let Some(error) = inspect_error {
        return Err(error);
    }
    if close_result != 0 {
        return Err(io::Error::last_os_error());
    }
    let metadata = unsafe {
        // SAFETY: successful fstat initialized the complete structure.
        metadata.assume_init()
    };
    if metadata.st_mode & libc::S_IFMT != libc::S_IFREG
        || u128::from(metadata.st_dev) != directory.vmstate_device
        || u128::from(metadata.st_ino) != directory.vmstate_inode
    {
        return Err(changed());
    }
    Ok(())
}

pub(super) fn install_guarded_launch_image_pins(
    vmstate: RawFd,
    overlay: Option<(RawFd, RawFd)>,
) -> io::Result<()> {
    dup_to_fixed_child_fd(vmstate, QEMU_VMSTATE_LAUNCH_FD)?;
    if let Some((read, write)) = overlay {
        dup_to_fixed_child_fd(read, QEMU_ROOT_OVERLAY_READ_LAUNCH_FD)?;
        dup_to_fixed_child_fd(write, QEMU_ROOT_OVERLAY_WRITE_LAUNCH_FD)?;
    }
    close_child_source_fd(vmstate)?;
    if let Some((read, write)) = overlay {
        close_child_source_fd(read)?;
        close_child_source_fd(write)?;
    }
    Ok(())
}

pub(super) fn install_attempt_process_contract(
    contract: ChildProcessContractRaw,
) -> io::Result<()> {
    if let Some(cgroup_procs) = contract.cgroup_procs {
        let attached = unsafe {
            // SAFETY: `cgroup_procs` is a live descriptor supplied by the parent,
            // and the static two-byte buffer remains valid for the syscall.
            libc::write(
                cgroup_procs,
                CGROUP_ATTACH_SELF.as_ptr().cast(),
                CGROUP_ATTACH_SELF.len(),
            )
        };
        if attached < 0 {
            return Err(io::Error::last_os_error());
        }
        if attached != 2 {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
    }

    let mut cancellation = libc::pollfd {
        fd: contract.cancellation_event,
        events: libc::POLLIN,
        revents: 0,
    };
    let canceled = unsafe {
        // SAFETY: `cancellation` points to one initialized pollfd. A zero
        // timeout performs a non-consuming readiness query.
        libc::poll(&mut cancellation, 1, 0)
    };
    if canceled > 0 && cancellation.revents & libc::POLLIN != 0 {
        return Err(io::Error::from_raw_os_error(libc::ECANCELED));
    }
    if canceled < 0 {
        return Err(io::Error::last_os_error());
    }
    if cancellation.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }

    let file_limit = libc::rlimit {
        rlim_cur: contract.maximum_file_bytes,
        rlim_max: contract.maximum_file_bytes,
    };
    let limited = unsafe {
        // SAFETY: `file_limit` is initialized and `setrlimit` copies it during
        // this async-signal-safe syscall.
        libc::setrlimit(libc::RLIMIT_FSIZE, &file_limit)
    };
    if limited != 0 {
        return Err(io::Error::last_os_error());
    }

    // Prevent guest memory core dumps without setting PR_SET_DUMPABLE(0),
    // which on Linux turns `/proc/<pid>/*` into root:root and breaks same-UID
    // `/proc/<pid>/exe` and `/proc/<pid>/cwd` verification in unprivileged mode.
    let core_limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let core_limited = unsafe {
        // SAFETY: `core_limit` is initialized and `setrlimit` copies it during
        // this async-signal-safe syscall.
        libc::setrlimit(libc::RLIMIT_CORE, &core_limit)
    };
    if core_limited != 0 {
        return Err(io::Error::last_os_error());
    }

    let no_new_privileges = unsafe {
        // SAFETY: PR_SET_NO_NEW_PRIVS takes scalar arguments and permanently
        // prevents this child from regaining privilege across exec.
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    };
    if no_new_privileges != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn install_child_credentials(credentials: QemuChildCredentials) -> io::Result<()> {
    let groups_cleared = unsafe {
        // SAFETY: the raw Linux syscall receives a zero count and null array,
        // so it removes every supplementary group without dereferencing data.
        libc::syscall(
            libc::SYS_setgroups,
            0_usize,
            std::ptr::null::<libc::gid_t>(),
        )
    };
    if groups_cleared != 0 {
        return Err(io::Error::last_os_error());
    }
    let group_changed = unsafe {
        // SAFETY: the raw Linux syscall takes three scalar group IDs.
        libc::syscall(
            libc::SYS_setresgid,
            credentials.group_id,
            credentials.group_id,
            credentials.group_id,
        )
    };
    if group_changed != 0 {
        return Err(io::Error::last_os_error());
    }
    let user_changed = unsafe {
        // SAFETY: the raw Linux syscall takes three scalar user IDs.
        libc::syscall(
            libc::SYS_setresuid,
            credentials.user_id,
            credentials.user_id,
            credentials.user_id,
        )
    };
    if user_changed != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn validate_cgroup_procs_fd(fd: &OwnedFd) -> Result<(), QemuSpawnError> {
    validate_live_fd(fd.as_raw_fd(), "validate child cgroup descriptor")?;
    let filesystem = fstatfs(fd).map_err(|source| QemuSpawnError::Io {
        operation: "inspect child cgroup filesystem",
        source: source.into(),
    })?;
    if filesystem.f_type != libc::CGROUP2_SUPER_MAGIC {
        return Err(QemuSpawnError::Io {
            operation: "validate child cgroup filesystem",
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "cgroup.procs descriptor is not on cgroup v2",
            ),
        });
    }
    let target = fs::read_link(PathBuf::from("/proc/self/fd").join(fd.as_raw_fd().to_string()))
        .map_err(|source| QemuSpawnError::Io {
            operation: "resolve child cgroup descriptor",
            source,
        })?;
    if target.file_name().and_then(|name| name.to_str()) != Some("cgroup.procs") {
        return Err(QemuSpawnError::Io {
            operation: "validate child cgroup descriptor target",
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "child cgroup descriptor does not name cgroup.procs",
            ),
        });
    }
    Ok(())
}

pub(super) fn validate_cgroup_directory_fd(fd: &OwnedFd) -> Result<(), QemuSpawnError> {
    validate_live_fd(fd.as_raw_fd(), "validate child cgroup directory")?;
    let filesystem = fstatfs(fd).map_err(|source| QemuSpawnError::Io {
        operation: "inspect child cgroup directory filesystem",
        source: source.into(),
    })?;
    let metadata = fstat(fd).map_err(|source| QemuSpawnError::Io {
        operation: "inspect child cgroup directory",
        source: source.into(),
    })?;
    if filesystem.f_type != libc::CGROUP2_SUPER_MAGIC
        || FileType::from_raw_mode(metadata.st_mode) != FileType::Directory
        || metadata.st_dev == 0
        || metadata.st_ino == 0
    {
        return Err(QemuSpawnError::Io {
            operation: "validate child cgroup directory",
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "child cgroup directory is not a cgroup-v2 directory",
            ),
        });
    }
    Ok(())
}

pub(super) fn validate_cancellation_eventfd(fd: RawFd) -> Result<(), QemuSpawnError> {
    let flags = validate_live_fd(fd, "validate child cancellation descriptor")?;
    if flags & libc::O_NONBLOCK == 0 {
        return Err(QemuSpawnError::Io {
            operation: "validate child cancellation descriptor flags",
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "child cancellation eventfd is blocking",
            ),
        });
    }
    let target =
        fs::read_link(PathBuf::from("/proc/self/fd").join(fd.to_string())).map_err(|source| {
            QemuSpawnError::Io {
                operation: "resolve child cancellation descriptor",
                source,
            }
        })?;
    if target.to_string_lossy() != "anon_inode:[eventfd]" {
        return Err(QemuSpawnError::Io {
            operation: "validate child cancellation descriptor target",
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "child cancellation descriptor is not an eventfd",
            ),
        });
    }
    Ok(())
}

pub(super) fn validate_live_fd(fd: RawFd, operation: &'static str) -> Result<i32, QemuSpawnError> {
    let flags = unsafe {
        // SAFETY: `fcntl(F_GETFL)` reads descriptor metadata without pointers.
        libc::fcntl(fd, libc::F_GETFL)
    };
    if flags < 0 {
        return Err(last_io_error(operation));
    }
    Ok(flags)
}

pub(super) fn socket_pair() -> Result<(OwnedFd, OwnedFd), QemuSpawnError> {
    let mut fds = [-1; 2];
    let result = unsafe {
        // SAFETY: `fds` points to two writable RawFd slots for `socketpair`.
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if result != 0 {
        return Err(last_io_error("create plugin control socketpair"));
    }
    let host = owned_fd_from_raw(fds[0]);
    let child = owned_fd_from_raw(fds[1]);
    Ok((host, child))
}

/// Creates one writable, shrink-sealed setup-region memfd.
///
/// # Errors
///
/// Returns [`QemuSpawnError`] when the length is not representable or the
/// memfd cannot be created, sized, or sealed.
pub(crate) fn memfd_region(region_len: u64) -> Result<OwnedFd, QemuSpawnError> {
    let region_len = libc::off_t::try_from(region_len)
        .map_err(|_| QemuSpawnError::RegionLengthTooLarge { region_len })?;
    let name = CString::new("crucible-qemu-shmem").map_err(|source| QemuSpawnError::Io {
        operation: "build memfd name",
        source: io::Error::new(io::ErrorKind::InvalidInput, source),
    })?;
    let fd = unsafe {
        // SAFETY: `name` is a valid NUL-terminated C string.
        libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
    };
    if fd < 0 {
        return Err(last_io_error("create shmem memfd"));
    }
    let fd = owned_fd_from_raw(fd);
    let truncate = unsafe {
        // SAFETY: `fd` is a live memfd, and `region_len` was range-checked.
        libc::ftruncate(fd.as_raw_fd(), region_len)
    };
    if truncate != 0 {
        return Err(last_io_error("size shmem memfd"));
    }
    let seal = unsafe {
        // SAFETY: `fd` is a live sealable memfd. The shrink seal preserves the
        // mapping length while still permitting shared-memory writes.
        libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, libc::F_SEAL_SHRINK)
    };
    if seal != 0 {
        return Err(last_io_error("seal shmem memfd against shrink"));
    }
    Ok(fd)
}

pub(super) fn event_fd() -> Result<OwnedFd, QemuSpawnError> {
    let fd = unsafe {
        // SAFETY: `eventfd` has no pointer arguments; flags request close-on-exec.
        libc::eventfd(0, libc::EFD_CLOEXEC)
    };
    if fd < 0 {
        return Err(last_io_error("create wake eventfd"));
    }
    Ok(owned_fd_from_raw(fd))
}

pub(super) fn duplicate_cloexec_fd(
    fd: RawFd,
    operation: &'static str,
) -> Result<OwnedFd, QemuSpawnError> {
    let duplicated = unsafe {
        // SAFETY: `fcntl` reads a live fd and returns a new fd on success.
        libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, CHILD_SOURCE_FD_MIN)
    };
    if duplicated < 0 {
        return Err(last_io_error(operation));
    }
    Ok(owned_fd_from_raw(duplicated))
}

pub(super) fn install_child_process_contract(
    control_fd: RawFd,
    shmem_fd: RawFd,
    wake_fd: RawFd,
    expected_parent_pid: libc::pid_t,
) -> io::Result<()> {
    set_parent_death_signal(expected_parent_pid)?;
    dup_to_fixed_child_fd(control_fd, QEMU_PLUGIN_CONTROL_FD)?;
    dup_to_fixed_child_fd(shmem_fd, QEMU_PLUGIN_SHMEM_FD)?;
    dup_to_fixed_child_fd(wake_fd, QEMU_PLUGIN_WAKE_FD)?;
    close_child_source_fd(control_fd)?;
    close_child_source_fd(shmem_fd)?;
    close_child_source_fd(wake_fd)
}

pub(super) fn set_parent_death_signal(expected_parent_pid: libc::pid_t) -> io::Result<()> {
    let result = unsafe {
        // SAFETY: `prctl` is called with integer arguments only.
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0)
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }

    let current_parent = unsafe {
        // SAFETY: `getppid` has no preconditions.
        libc::getppid()
    };
    if current_parent == expected_parent_pid {
        Ok(())
    } else {
        // Abort when the "parent changed before child exec" race is observed.
        Err(io::Error::from_raw_os_error(libc::ECHILD))
    }
}

pub(super) fn dup_to_fixed_child_fd(source_fd: RawFd, target_fd: RawFd) -> io::Result<()> {
    let result = unsafe {
        // SAFETY: both arguments are descriptor numbers; `dup2` validates them.
        libc::dup2(source_fd, target_fd)
    };
    if result == target_fd {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(super) fn close_child_source_fd(fd: RawFd) -> io::Result<()> {
    let result = unsafe {
        // SAFETY: `fd` is a descriptor number owned by the post-fork child.
        libc::close(fd)
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(super) fn owned_fd_from_raw(fd: RawFd) -> OwnedFd {
    unsafe {
        // SAFETY: callers pass a newly returned descriptor that is uniquely owned.
        OwnedFd::from_raw_fd(fd)
    }
}

pub(super) fn last_io_error(operation: &'static str) -> QemuSpawnError {
    QemuSpawnError::Io {
        operation,
        source: io::Error::last_os_error(),
    }
}

/// Process-lifetime launcher thread for children bound by a parent-death signal.
///
/// Every guarded QEMU child installs `PR_SET_PDEATHSIG=SIGKILL` so that it
/// cannot outlive the supervisor. Linux delivers that signal when the *thread*
/// that created the child exits, not when the whole process does. Spawning on
/// one thread that lives for the whole process restores the intended contract.
pub(super) mod process_parent {
    use std::io;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::process::{Child, Command};
    use std::sync::mpsc::{self, SendError};
    use std::sync::{Mutex, PoisonError};
    use std::thread;

    struct LaunchRequest {
        command: Command,
        reply: mpsc::SyncSender<io::Result<Child>>,
    }

    static LAUNCHER: Mutex<Option<mpsc::Sender<LaunchRequest>>> = Mutex::new(None);

    pub(in crate::spawn) fn spawn_from_process_parent(command: Command) -> io::Result<Child> {
        let (reply, response) = mpsc::sync_channel(1);
        let request = LaunchRequest { command, reply };

        {
            let mut launcher = LAUNCHER.lock().unwrap_or_else(PoisonError::into_inner);
            let sender = match launcher.as_ref() {
                Some(sender) => sender.clone(),
                None => {
                    let sender = start_launcher()?;
                    *launcher = Some(sender.clone());
                    sender
                }
            };
            if sender.send(request).is_err() {
                // The loop catches spawn panics, so this only follows a failure
                // outside the spawn itself. Clear the sender so the next launch
                // starts a fresh thread instead of failing forever.
                *launcher = None;
                return Err(io::Error::other(
                    "QEMU launcher thread is no longer running",
                ));
            }
        }

        response
            .recv()
            .map_err(|_disconnected| io::Error::other("QEMU launcher thread dropped a launch"))?
    }

    fn start_launcher() -> io::Result<mpsc::Sender<LaunchRequest>> {
        let (sender, requests) = mpsc::channel::<LaunchRequest>();
        thread::Builder::new()
            .name(String::from("crucible-qemu-launcher"))
            .spawn(move || {
                while let Ok(LaunchRequest { mut command, reply }) = requests.recv() {
                    let result = catch_unwind(AssertUnwindSafe(|| command.spawn())).unwrap_or_else(
                        |_panic| Err(io::Error::other("QEMU launcher panicked while spawning")),
                    );
                    // A requester that vanished can no longer own its child, so
                    // the launcher reaps it rather than leave an orphan running.
                    if let Err(SendError(Ok(mut child))) = reply.send(result) {
                        let _ = child.kill();
                        let _ = child.wait();
                    }
                }
            })?;
        Ok(sender)
    }
}
