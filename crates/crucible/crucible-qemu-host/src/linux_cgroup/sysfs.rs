//! Low-level cgroup-v2 filesystem, eventfd, and procfs identity helpers.

use super::*;

pub(super) fn process_identity_matches(
    expected: &QemuProcessIdentity,
    path: &Path,
) -> Result<bool, LinuxQemuCgroupError> {
    Ok(linux_process_identity(expected.process_id)
        .map_err(|source| LinuxQemuCgroupError::Io {
            operation: "authenticate QEMU process identity",
            path: path.to_owned(),
            source: io::Error::other(source),
        })?
        .as_ref()
        == Some(expected))
}

pub(super) fn verify_directory_identity(
    parent: &OwnedFd,
    name: &str,
    expected: &OwnedFd,
    path: &Path,
) -> Result<(), LinuxQemuCgroupError> {
    let named = open_directory_at(parent, name, path)?;
    let expected = fstat(expected).map_err(|source| LinuxQemuCgroupError::Io {
        operation: "identify pinned QEMU attempt cgroup",
        path: path.to_owned(),
        source: source.into(),
    })?;
    let actual = fstat(&named).map_err(|source| LinuxQemuCgroupError::Io {
        operation: "identify named QEMU attempt cgroup",
        path: path.to_owned(),
        source: source.into(),
    })?;
    if expected.st_dev != actual.st_dev || expected.st_ino != actual.st_ino {
        return Err(LinuxQemuCgroupError::DirectoryIdentity {
            path: path.to_owned(),
        });
    }
    Ok(())
}

pub(super) fn validate_cgroup_name(name: &str) -> Result<(), LinuxQemuCgroupError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > 128
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(LinuxQemuCgroupError::InvalidName {
            name: name.to_owned(),
        });
    }
    Ok(())
}

pub(super) fn validate_delegated_controllers(
    directory: &OwnedFd,
    path: &Path,
) -> Result<(), LinuxQemuCgroupError> {
    let controllers = read_words(directory, path, "cgroup.controllers")?;
    let delegated = read_words(directory, path, "cgroup.subtree_control")?;
    for controller in REQUIRED_CONTROLLERS {
        if !controllers.contains(controller) || !delegated.contains(controller) {
            return Err(LinuxQemuCgroupError::MissingController { controller });
        }
    }
    Ok(())
}

pub(super) fn validate_cgroup_v2(
    directory: &OwnedFd,
    path: &Path,
) -> Result<(), LinuxQemuCgroupError> {
    let filesystem = fstatfs(directory).map_err(|source| LinuxQemuCgroupError::Io {
        operation: "identify delegated cgroup filesystem",
        path: path.to_owned(),
        source: source.into(),
    })?;
    if filesystem.f_type != libc::CGROUP2_SUPER_MAGIC {
        return Err(LinuxQemuCgroupError::NotCgroupV2 {
            path: path.to_owned(),
        });
    }
    Ok(())
}

pub(super) fn lock_namespace(directory: &OwnedFd, path: &Path) -> Result<(), LinuxQemuCgroupError> {
    // Child cgroup owners duplicate `directory` so the kernel retains the
    // advisory lock on the shared open-file description until the last child
    // drops. `aos_fs::FileLock` explicitly calls `LOCK_UN` on drop, which would
    // release the lock while duplicated child handles remain live.
    loop {
        match flock(directory, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(()),
            Err(rustix::io::Errno::INTR) => continue,
            Err(rustix::io::Errno::WOULDBLOCK) => {
                return Err(LinuxQemuCgroupError::NamespaceLocked {
                    path: path.to_owned(),
                });
            }
            Err(source) => {
                return Err(LinuxQemuCgroupError::Io {
                    operation: "lock delegated cgroup namespace",
                    path: path.to_owned(),
                    source: source.into(),
                });
            }
        }
    }
}

pub(super) fn read_words(
    directory: &OwnedFd,
    root: &Path,
    file_name: &'static str,
) -> Result<BTreeSet<String>, LinuxQemuCgroupError> {
    let path = root.join(file_name);
    let mut file = open_control(directory, root, file_name, ControlAccess::Read)?;
    let text = read_control(
        &mut file,
        &path,
        "read delegated cgroup controllers",
        MAX_CGROUP_CONTROL_BYTES,
    )?;
    Ok(text.split_ascii_whitespace().map(str::to_owned).collect())
}

pub(super) fn write_control(
    directory: &OwnedFd,
    root: &Path,
    file_name: &'static str,
    value: &[u8],
) -> Result<(), LinuxQemuCgroupError> {
    let path = root.join(file_name);
    let mut file = open_control(directory, root, file_name, ControlAccess::Write)?;
    file.write_all(value)
        .map_err(|source| LinuxQemuCgroupError::Io {
            operation: "write QEMU cgroup limit",
            path: path.clone(),
            source,
        })?;
    drop(file);

    let mut file = open_control(directory, root, file_name, ControlAccess::Read)?;
    let actual = read_control(
        &mut file,
        &path,
        "verify QEMU cgroup limit",
        MAX_CGROUP_CONTROL_BYTES,
    )?;
    let expected = String::from_utf8_lossy(value).trim_ascii_end().to_owned();
    let actual = actual.trim_ascii_end().to_owned();
    if actual != expected {
        return Err(LinuxQemuCgroupError::ControlValue {
            path,
            expected,
            actual,
        });
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) enum ControlAccess {
    Read,
    Write,
}

pub(super) fn open_control(
    directory: &OwnedFd,
    root: &Path,
    file_name: &'static str,
    access: ControlAccess,
) -> Result<File, LinuxQemuCgroupError> {
    let path = root.join(file_name);
    let flags = OFlags::CLOEXEC
        | OFlags::NOFOLLOW
        | match access {
            ControlAccess::Read => OFlags::RDONLY,
            ControlAccess::Write => OFlags::WRONLY,
        };
    openat(directory, file_name, flags, Mode::empty())
        .map(File::from)
        .map_err(|source| LinuxQemuCgroupError::Io {
            operation: "open QEMU cgroup control",
            path,
            source: source.into(),
        })
}

pub(super) fn open_directory(
    path: &Path,
    operation: &'static str,
) -> Result<OwnedFd, LinuxQemuCgroupError> {
    open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|source| LinuxQemuCgroupError::Io {
        operation,
        path: path.to_owned(),
        source: source.into(),
    })
}

pub(super) fn open_directory_at(
    parent: &OwnedFd,
    name: &str,
    path: &Path,
) -> Result<OwnedFd, LinuxQemuCgroupError> {
    openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|source| LinuxQemuCgroupError::Io {
        operation: "pin QEMU attempt cgroup directory",
        path: path.to_owned(),
        source: source.into(),
    })
}

pub(super) fn create_cancellation_eventfd(path: &Path) -> Result<OwnedFd, LinuxQemuCgroupError> {
    let descriptor = unsafe {
        // SAFETY: eventfd has no pointer arguments and returns one new fd.
        libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK)
    };
    if descriptor < 0 {
        return Err(LinuxQemuCgroupError::Io {
            operation: "create QEMU cancellation eventfd",
            path: path.to_owned(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(unsafe {
        // SAFETY: successful eventfd returned a uniquely owned descriptor.
        OwnedFd::from_raw_fd(descriptor)
    })
}

pub(super) fn duplicate_fd(
    descriptor: i32,
    operation: &'static str,
    path: &Path,
) -> Result<OwnedFd, LinuxQemuCgroupError> {
    let duplicated = unsafe {
        // SAFETY: fcntl reads a live fd and returns a fresh descriptor.
        libc::fcntl(descriptor, libc::F_DUPFD_CLOEXEC, 0)
    };
    if duplicated < 0 {
        return Err(LinuxQemuCgroupError::Io {
            operation,
            path: path.to_owned(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(unsafe {
        // SAFETY: successful F_DUPFD_CLOEXEC returned unique ownership.
        OwnedFd::from_raw_fd(duplicated)
    })
}

pub(super) fn write_kill(file: &mut File, path: &Path) -> Result<(), LinuxQemuCgroupError> {
    file.rewind().map_err(|source| LinuxQemuCgroupError::Io {
        operation: "rewind cgroup.kill",
        path: path.to_owned(),
        source,
    })?;
    file.write_all(b"1\n")
        .map_err(|source| LinuxQemuCgroupError::Io {
            operation: "kill QEMU cgroup members",
            path: path.to_owned(),
            source,
        })
}

pub(super) fn signal_terminal(
    watcher_state: &AtomicU8,
    cancellation_event: RawFd,
    cancellation_fanout: &QemuCancellationFanout,
) -> io::Result<()> {
    signal_terminal_with(watcher_state, || {
        // Both wakes are attempted so one failure cannot hide cancellation
        // from the other audience.
        let primary = write_eventfd(cancellation_event, 1);
        let members = cancellation_fanout.signal();
        primary.and(members)
    })
}

pub(super) fn signal_terminal_with(
    watcher_state: &AtomicU8,
    wake: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let result = wake();
    // A successful sticky wake precedes publication so an already-minted
    // child cannot observe a terminal transition without a readable event.
    // Failure still closes all future minting before control returns.
    watcher_state.store(WATCHER_TERMINAL, Ordering::Release);
    result
}

pub(super) fn contains_member_pid(
    file: &mut File,
    path: &Path,
    target: u32,
    maximum_tasks: u32,
) -> Result<bool, LinuxQemuCgroupError> {
    file.rewind().map_err(|source| LinuxQemuCgroupError::Io {
        operation: "rewind QEMU cgroup membership",
        path: path.to_owned(),
        source,
    })?;
    let reader = BufReader::with_capacity(4096, file);
    let mut found = false;
    let mut tasks = 0_u32;
    let mut process_id = 0_u32;
    let mut digits = 0_u8;
    for byte in reader.bytes() {
        let byte = byte.map_err(|source| LinuxQemuCgroupError::Io {
            operation: "read QEMU cgroup membership",
            path: path.to_owned(),
            source,
        })?;
        if byte == b'\n' {
            if digits == 0 {
                return Err(LinuxQemuCgroupError::InvalidEvents {
                    path: path.to_owned(),
                    message: String::from("cgroup.procs contained an empty PID"),
                });
            }
            tasks = tasks
                .checked_add(1)
                .ok_or(LinuxQemuCgroupError::InvalidLimit)?;
            if tasks > maximum_tasks {
                return Err(LinuxQemuCgroupError::InvalidEvents {
                    path: path.to_owned(),
                    message: format!("cgroup.procs exceeded the {maximum_tasks}-task ceiling"),
                });
            }
            found |= process_id == target;
            process_id = 0;
            digits = 0;
            continue;
        }
        if !byte.is_ascii_digit() || digits == 10 {
            return Err(LinuxQemuCgroupError::InvalidEvents {
                path: path.to_owned(),
                message: String::from("cgroup.procs contained a noncanonical PID"),
            });
        }
        process_id = process_id
            .checked_mul(10)
            .and_then(|value| value.checked_add(u32::from(byte - b'0')))
            .ok_or_else(|| LinuxQemuCgroupError::InvalidEvents {
                path: path.to_owned(),
                message: String::from("cgroup.procs PID exceeded u32"),
            })?;
        digits += 1;
    }
    if digits != 0 {
        return Err(LinuxQemuCgroupError::InvalidEvents {
            path: path.to_owned(),
            message: String::from("cgroup.procs contained an unterminated PID"),
        });
    }
    Ok(found)
}

pub(super) fn read_populated(file: &mut File, path: &Path) -> Result<bool, LinuxQemuCgroupError> {
    let text = read_control(
        file,
        path,
        "read QEMU cgroup events",
        MAX_CGROUP_CONTROL_BYTES,
    )?;
    let mut populated = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(' ') else {
            return Err(LinuxQemuCgroupError::InvalidEvents {
                path: path.to_owned(),
                message: format!("malformed cgroup.events line `{line}`"),
            });
        };
        if key == "populated" {
            if populated.is_some() {
                return Err(LinuxQemuCgroupError::InvalidEvents {
                    path: path.to_owned(),
                    message: String::from("duplicate populated field"),
                });
            }
            populated = match value {
                "0" => Some(false),
                "1" => Some(true),
                _ => {
                    return Err(LinuxQemuCgroupError::InvalidEvents {
                        path: path.to_owned(),
                        message: format!("invalid populated value `{value}`"),
                    });
                }
            };
        }
    }
    populated.ok_or_else(|| LinuxQemuCgroupError::InvalidEvents {
        path: path.to_owned(),
        message: String::from("missing populated field"),
    })
}

pub(super) fn read_control(
    file: &mut File,
    path: &Path,
    operation: &'static str,
    maximum_bytes: u64,
) -> Result<String, LinuxQemuCgroupError> {
    file.rewind().map_err(|source| LinuxQemuCgroupError::Io {
        operation,
        path: path.to_owned(),
        source,
    })?;
    let mut text = String::new();
    file.take(maximum_bytes + 1)
        .read_to_string(&mut text)
        .map_err(|source| LinuxQemuCgroupError::Io {
            operation,
            path: path.to_owned(),
            source,
        })?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > maximum_bytes {
        return Err(LinuxQemuCgroupError::InvalidEvents {
            path: path.to_owned(),
            message: format!("control exceeded the {maximum_bytes}-byte ceiling"),
        });
    }
    Ok(text)
}
