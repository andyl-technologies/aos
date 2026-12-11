//! Unit tests for Linux cgroup-v2 authority and watcher lifecycle.

use std::fs;

use super::*;

fn pipe_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut descriptors = [-1_i32; 2];
    let result = unsafe {
        // SAFETY: `descriptors` provides storage for exactly two fds.
        libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK)
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe {
        // SAFETY: successful pipe2 returned two distinct owned fds.
        (
            OwnedFd::from_raw_fd(descriptors[0]),
            OwnedFd::from_raw_fd(descriptors[1]),
        )
    })
}

fn eventfd_value(descriptor: i32) -> io::Result<u64> {
    let mut value = 0_u64;
    let read = unsafe {
        // SAFETY: `value` is a valid writable u64 buffer for eventfd.
        libc::read(
            descriptor,
            (&mut value as *mut u64).cast(),
            std::mem::size_of::<u64>(),
        )
    };
    if read == 8 {
        Ok(value)
    } else if read < 0 {
        Err(io::Error::last_os_error())
    } else {
        Err(io::Error::from_raw_os_error(libc::EIO))
    }
}

fn watcher_control_fixture(
    path: &Path,
    populated: bool,
) -> Result<(LinuxQemuCgroupControl, OwnedFd), LinuxQemuCgroupError> {
    let kill_path = path.join("cgroup.kill");
    let events_path = path.join("cgroup.events");
    fs::write(&kill_path, b"xx").map_err(|source| LinuxQemuCgroupError::Io {
        operation: "write watcher kill fixture",
        path: kill_path,
        source,
    })?;
    fs::write(
        &events_path,
        if populated {
            b"populated 1\n".as_slice()
        } else {
            b"populated 0\n".as_slice()
        },
    )
    .map_err(|source| LinuxQemuCgroupError::Io {
        operation: "write watcher events fixture",
        path: events_path,
        source,
    })?;
    let cancellation_event = create_cancellation_eventfd(path)?;
    let cancellation_reader = duplicate_fd(
        cancellation_event.as_raw_fd(),
        "duplicate watcher cancellation fixture",
        path,
    )?;
    let directory = open_directory(path, "open watcher cgroup fixture")?;
    let parent_directory = duplicate_fd(
        directory.as_raw_fd(),
        "retain watcher fixture namespace lock",
        path,
    )?;
    let cgroup_kill = open_control(&directory, path, "cgroup.kill", ControlAccess::Write)?;
    let cgroup_events = open_control(&directory, path, "cgroup.events", ControlAccess::Read)?;
    Ok((
        LinuxQemuCgroupControl {
            parent_directory,
            name: String::from("watcher-fixture"),
            directory,
            cancellation_event,
            cancellation_fanout: Arc::default(),
            cgroup_kill,
            cgroup_events,
            path: path.to_owned(),
            watcher_state: Arc::new(AtomicU8::new(WATCHER_NOT_STARTED)),
        },
        cancellation_reader,
    ))
}

#[test]
fn cgroup_limits_render_exact_cpu_quota() -> Result<(), LinuxQemuCgroupError> {
    let limits = LinuxQemuCgroupLimits::new(4, 512 * 1024 * 1024, 16)?;
    assert_eq!(limits.cpu_max()?, "400000 100000\n");
    assert_eq!(limits.maximum_vcpus, 4);
    assert_eq!(limits.maximum_resident_bytes, 512 * 1024 * 1024);
    assert_eq!(limits.maximum_tasks, 16);
    assert!(LinuxQemuCgroupLimits::new(0, 1, 1).is_err());
    assert!(LinuxQemuCgroupLimits::new(1, 0, 1).is_err());
    assert!(LinuxQemuCgroupLimits::new(1, 1, 0).is_err());
    assert!(LinuxQemuCgroupLimits::new(1, 1, MAX_LINUX_QEMU_CGROUP_TASKS + 1).is_err());
    Ok(())
}

#[test]
fn namespace_lock_is_exclusive_across_open_descriptions() -> Result<(), LinuxQemuCgroupError> {
    let directory = tempfile::tempdir().map_err(|source| LinuxQemuCgroupError::Io {
        operation: "create namespace-lock fixture",
        path: PathBuf::from("fixture"),
        source,
    })?;
    let first = open_directory(directory.path(), "open first namespace-lock fixture")?;
    let second = open_directory(directory.path(), "open second namespace-lock fixture")?;
    lock_namespace(&first, directory.path())?;
    assert!(matches!(
        lock_namespace(&second, directory.path()),
        Err(LinuxQemuCgroupError::NamespaceLocked { .. })
    ));
    Ok(())
}

#[test]
fn failed_setup_retains_child_and_namespace_authority() -> Result<(), LinuxQemuCgroupError> {
    let directory = tempfile::tempdir().map_err(|source| LinuxQemuCgroupError::Io {
        operation: "create setup-cleanup fixture",
        path: PathBuf::from("fixture"),
        source,
    })?;
    let root_directory = open_directory(directory.path(), "open setup-cleanup fixture")?;
    lock_namespace(&root_directory, directory.path())?;
    let mut root = LinuxQemuCgroupRoot {
        path: directory.path().to_owned(),
        directory: root_directory,
    };
    let limits = LinuxQemuCgroupLimits::new(1, 4096, 16)?;

    let error = match root.create("attempt", limits) {
        Ok(_) => panic!("regular directory unexpectedly exposed cgroup controls"),
        Err(error) => error,
    };
    let cleanup = match error.into_cleanup_authority() {
        Some(cleanup) => cleanup,
        None => panic!("created child did not retain cleanup authority"),
    };
    drop(root);
    let contender = open_directory(directory.path(), "open setup-cleanup contender")?;
    assert!(matches!(
        lock_namespace(&contender, directory.path()),
        Err(LinuxQemuCgroupError::NamespaceLocked { .. })
    ));
    drop(cleanup);
    for attempt in 0..5_000 {
        match lock_namespace(&contender, directory.path()) {
            Ok(()) => break,
            Err(LinuxQemuCgroupError::NamespaceLocked { .. }) if attempt < 4_999 => {
                // A concurrently forked test child can retain the
                // close-on-exec duplicate briefly. That is a safe lock
                // handoff, not another namespace owner.
                thread::sleep(Duration::from_millis(1));
            }
            Err(source) => return Err(source),
        }
    }
    assert!(directory.path().join("attempt").is_dir());
    Ok(())
}

#[test]
fn control_writes_are_read_back_exactly() -> Result<(), LinuxQemuCgroupError> {
    let directory = tempfile::tempdir().map_err(|source| LinuxQemuCgroupError::Io {
        operation: "create control-write fixture",
        path: PathBuf::from("fixture"),
        source,
    })?;
    fs::write(directory.path().join("cpu.max"), b"0\n").map_err(|source| {
        LinuxQemuCgroupError::Io {
            operation: "write initial control fixture",
            path: directory.path().to_owned(),
            source,
        }
    })?;
    let descriptor = open_directory(directory.path(), "open control-write fixture")?;
    write_control(&descriptor, directory.path(), "cpu.max", b"1\n")?;
    assert_eq!(
        fs::read(directory.path().join("cpu.max")).map_err(|source| {
            LinuxQemuCgroupError::Io {
                operation: "read control-write fixture",
                path: directory.path().to_owned(),
                source,
            }
        })?,
        b"1\n"
    );
    Ok(())
}

#[test]
fn cgroup_names_are_single_stable_components() {
    for rejected in ["", ".", "..", "a/b", "a.b", "a b"] {
        assert!(validate_cgroup_name(rejected).is_err());
    }
    assert!(validate_cgroup_name("attempt_42-epoch_7").is_ok());
}

#[test]
fn non_cgroup_delegation_fails_before_child_creation() -> Result<(), LinuxQemuCgroupError> {
    let directory = tempfile::tempdir().map_err(|source| LinuxQemuCgroupError::Io {
        operation: "create delegated-cgroup fixture",
        path: PathBuf::from("fixture"),
        source,
    })?;
    fs::write(directory.path().join("cgroup.controllers"), b"cpu memory\n").map_err(|source| {
        LinuxQemuCgroupError::Io {
            operation: "write controller fixture",
            path: directory.path().to_owned(),
            source,
        }
    })?;
    fs::write(
        directory.path().join("cgroup.subtree_control"),
        b"cpu memory\n",
    )
    .map_err(|source| LinuxQemuCgroupError::Io {
        operation: "write delegation fixture",
        path: directory.path().to_owned(),
        source,
    })?;

    assert!(matches!(
        LinuxQemuCgroupRoot::acquire(directory.path()),
        Err(LinuxQemuCgroupError::NotCgroupV2 { .. })
    ));
    assert!(!directory.path().join("attempt").exists());

    let descriptor = open_directory(directory.path(), "open delegation fixture")?;
    assert!(matches!(
        validate_delegated_controllers(&descriptor, directory.path()),
        Err(LinuxQemuCgroupError::MissingController { controller: "pids" })
    ));
    Ok(())
}

#[test]
fn cancellation_is_sticky_across_control_clones() -> Result<(), LinuxQemuCgroupError> {
    let directory = tempfile::tempdir().map_err(|source| LinuxQemuCgroupError::Io {
        operation: "create cgroup-control fixture",
        path: PathBuf::from("fixture"),
        source,
    })?;
    let kill_path = directory.path().join("cgroup.kill");
    let events_path = directory.path().join("cgroup.events");
    fs::write(&kill_path, b"xx").map_err(|source| LinuxQemuCgroupError::Io {
        operation: "write kill fixture",
        path: kill_path.clone(),
        source,
    })?;
    fs::write(&events_path, b"populated 0\n").map_err(|source| LinuxQemuCgroupError::Io {
        operation: "write events fixture",
        path: events_path.clone(),
        source,
    })?;
    let cancellation_event = create_cancellation_eventfd(directory.path())?;
    let cancellation_reader = duplicate_fd(
        cancellation_event.as_raw_fd(),
        "duplicate cancellation fixture",
        directory.path(),
    )?;
    let cgroup_directory = open_directory(directory.path(), "open cgroup-control fixture")?;
    let cgroup_kill = open_control(
        &cgroup_directory,
        directory.path(),
        "cgroup.kill",
        ControlAccess::Write,
    )?;
    let cgroup_events = open_control(
        &cgroup_directory,
        directory.path(),
        "cgroup.events",
        ControlAccess::Read,
    )?;
    let mut control = LinuxQemuCgroupControl {
        parent_directory: duplicate_fd(
            cgroup_directory.as_raw_fd(),
            "retain control fixture namespace lock",
            directory.path(),
        )?,
        name: String::from("control-fixture"),
        directory: cgroup_directory,
        cancellation_event,
        cancellation_fanout: Arc::default(),
        cgroup_kill,
        cgroup_events,
        path: directory.path().to_owned(),
        watcher_state: Arc::new(AtomicU8::new(WATCHER_NOT_STARTED)),
    };
    let mut clone = control.try_clone()?;

    control.signal_cancellation()?;
    clone.signal_cancellation()?;
    assert_eq!(
        eventfd_value(cancellation_reader.as_raw_fd()).map_err(|source| {
            LinuxQemuCgroupError::Io {
                operation: "read cancellation fixture",
                path: directory.path().to_owned(),
                source,
            }
        })?,
        2
    );
    assert!(!clone.is_populated()?);
    control.kill_members()?;
    control.kill_members()?;
    assert_eq!(
        fs::read(&kill_path).map_err(|source| LinuxQemuCgroupError::Io {
            operation: "read kill fixture",
            path: kill_path,
            source,
        })?,
        b"1\n"
    );
    Ok(())
}

#[test]
fn failed_cancellation_signal_still_latches_terminal_state() -> Result<(), LinuxQemuCgroupError> {
    let directory = tempfile::tempdir().map_err(|source| LinuxQemuCgroupError::Io {
        operation: "create failed-signal fixture",
        path: PathBuf::from("fixture"),
        source,
    })?;
    let kill_path = directory.path().join("cgroup.kill");
    let events_path = directory.path().join("cgroup.events");
    fs::write(&kill_path, b"xx").map_err(|source| LinuxQemuCgroupError::Io {
        operation: "write failed-signal kill fixture",
        path: kill_path,
        source,
    })?;
    fs::write(&events_path, b"populated 0\n").map_err(|source| LinuxQemuCgroupError::Io {
        operation: "write failed-signal events fixture",
        path: events_path,
        source,
    })?;
    let (read_end, _write_end) = pipe_pair().map_err(|source| LinuxQemuCgroupError::Io {
        operation: "create failed-signal pipe",
        path: directory.path().to_owned(),
        source,
    })?;
    let watcher_state = Arc::new(AtomicU8::new(WATCHER_RUNNING));
    let cgroup_directory = open_directory(directory.path(), "open failed-signal fixture")?;
    let cgroup_kill = open_control(
        &cgroup_directory,
        directory.path(),
        "cgroup.kill",
        ControlAccess::Write,
    )?;
    let cgroup_events = open_control(
        &cgroup_directory,
        directory.path(),
        "cgroup.events",
        ControlAccess::Read,
    )?;
    let mut control = LinuxQemuCgroupControl {
        parent_directory: duplicate_fd(
            cgroup_directory.as_raw_fd(),
            "retain failed-signal fixture namespace lock",
            directory.path(),
        )?,
        name: String::from("failed-signal-fixture"),
        directory: cgroup_directory,
        cancellation_event: read_end,
        cancellation_fanout: Arc::default(),
        cgroup_kill,
        cgroup_events,
        path: directory.path().to_owned(),
        watcher_state: Arc::clone(&watcher_state),
    };

    assert!(control.signal_cancellation().is_err());
    assert_eq!(watcher_state.load(Ordering::Acquire), WATCHER_TERMINAL);
    Ok(())
}

#[test]
fn terminal_signal_orders_sticky_wake_before_successful_publication() {
    let successful_state = AtomicU8::new(WATCHER_RUNNING);
    let result = signal_terminal_with(&successful_state, || {
        assert_eq!(successful_state.load(Ordering::Acquire), WATCHER_RUNNING);
        Ok(())
    });
    assert!(result.is_ok());
    assert_eq!(successful_state.load(Ordering::Acquire), WATCHER_TERMINAL);

    let failed_state = AtomicU8::new(WATCHER_RUNNING);
    let result = signal_terminal_with(&failed_state, || {
        assert_eq!(failed_state.load(Ordering::Acquire), WATCHER_RUNNING);
        Err(io::Error::from_raw_os_error(libc::EBADF))
    });
    assert!(result.is_err());
    assert_eq!(failed_state.load(Ordering::Acquire), WATCHER_TERMINAL);
}

#[test]
fn watcher_panic_is_classified_once_for_terminal_quarantine() {
    let calls = std::cell::Cell::new(0_u8);
    let outcome = run_cgroup_watcher_attempt(|| {
        calls.set(calls.get() + 1);
        panic!("forced watcher panic");
    });

    assert_eq!(outcome, LinuxQemuCgroupWatcherAttempt::Panicked);
    assert_eq!(calls.get(), 1);
}

#[test]
fn cancellation_watcher_kills_until_the_cgroup_is_empty() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempfile::tempdir()?;
    let (control, _cancellation_reader) = watcher_control_fixture(directory.path(), false)?;
    let watcher_state = Arc::clone(&control.watcher_state);
    let watcher = LinuxQemuCgroupWatcher::start(control)?;

    watcher.finish_and_wait(Duration::from_secs(1))?;
    assert_eq!(watcher_state.load(Ordering::Acquire), WATCHER_TERMINAL);
    assert_eq!(fs::read(directory.path().join("cgroup.kill"))?, b"1\n");
    Ok(())
}

#[test]
fn watcher_start_is_one_shot_and_required_for_child_minting()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let (control, _cancellation_reader) = watcher_control_fixture(directory.path(), false)?;
    let mut group = LinuxQemuCgroup {
        path: directory.path().to_owned(),
        parent_directory: open_directory(directory.path(), "open watcher parent fixture")?,
        name: String::from("watcher-fixture"),
        limits: LinuxQemuCgroupLimits::new(1, 4096, 1)?,
        control,
    };

    assert!(matches!(
        group.child_process_contract(4096, 65_533, 65_532, None),
        Err(LinuxQemuCgroupError::WatcherNotRunning { .. })
    ));
    let watcher = group.start_watcher()?;
    assert!(matches!(
        group.start_watcher(),
        Err(LinuxQemuCgroupError::WatcherAlreadyStarted { .. })
    ));
    watcher.finish_and_wait(Duration::from_secs(1))?;
    Ok(())
}

#[test]
fn watcher_signal_failure_still_latches_terminal_state() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let (control, cancellation_event) = watcher_control_fixture(directory.path(), false)?;
    let watcher_state = Arc::clone(&control.watcher_state);
    let mut watcher = LinuxQemuCgroupWatcher::start(control)?;
    let (invalid_writer, _write_end) = pipe_pair()?;
    watcher.cancellation_event = invalid_writer;

    let error = match watcher.finish_and_wait(Duration::from_secs(1)) {
        Ok(_) => panic!("invalid watcher signal unexpectedly succeeded"),
        Err(error) => error,
    };
    assert_eq!(watcher_state.load(Ordering::Acquire), WATCHER_TERMINAL);
    let watcher = match error.into_watcher() {
        Some(watcher) => watcher,
        None => panic!("signal failure did not retain the watcher"),
    };

    write_eventfd(cancellation_event.as_raw_fd(), 1)?;
    watcher.wait(Duration::from_secs(1))?;
    Ok(())
}

#[test]
fn terminal_closure_rejects_new_child_contracts() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let (control, _cancellation_reader) = watcher_control_fixture(directory.path(), false)?;
    control
        .watcher_state
        .store(WATCHER_TERMINAL, Ordering::Release);
    let group = LinuxQemuCgroup {
        path: directory.path().to_owned(),
        parent_directory: open_directory(directory.path(), "open closed parent fixture")?,
        name: String::from("closed"),
        limits: LinuxQemuCgroupLimits::new(1, 4096, 1)?,
        control,
    };

    assert!(matches!(
        group.child_process_contract(4096, 65_533, 65_532, None),
        Err(LinuxQemuCgroupError::WatcherNotRunning { .. })
    ));
    Ok(())
}

#[test]
fn watcher_timeout_retains_the_live_owner_for_retry() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let (control, _cancellation_reader) = watcher_control_fixture(directory.path(), true)?;
    let watcher = LinuxQemuCgroupWatcher::start(control)?;
    let error = match watcher.finish_and_wait(Duration::from_millis(20)) {
        Ok(_) => panic!("populated watcher unexpectedly terminated"),
        Err(error) => error,
    };
    let watcher = match error.into_watcher() {
        Some(watcher) => watcher,
        None => panic!("watcher timeout dropped its live owner"),
    };

    fs::write(directory.path().join("cgroup.events"), b"populated 0\n")?;
    watcher.wait(Duration::from_secs(1))?;
    Ok(())
}

#[test]
fn ordinary_finish_closes_child_minting_and_drop_cancels_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let stopped_directory = tempfile::tempdir()?;
    let (control, _cancellation_reader) = watcher_control_fixture(stopped_directory.path(), false)?;
    let finish_state = Arc::clone(&control.watcher_state);
    let watcher = LinuxQemuCgroupWatcher::start(control)?;
    watcher.finish_and_wait(Duration::from_secs(1))?;
    assert_eq!(finish_state.load(Ordering::Acquire), WATCHER_TERMINAL);
    assert_eq!(
        fs::read(stopped_directory.path().join("cgroup.kill"))?,
        b"1\n"
    );

    let dropped_directory = tempfile::tempdir()?;
    let (control, _cancellation_reader) = watcher_control_fixture(dropped_directory.path(), false)?;
    let drop_state = Arc::clone(&control.watcher_state);
    let watcher = LinuxQemuCgroupWatcher::start(control)?;
    drop(watcher);
    assert_eq!(drop_state.load(Ordering::Acquire), WATCHER_TERMINAL);
    Ok(())
}

#[test]
fn release_retains_authority_and_rejects_path_replacement() -> Result<(), LinuxQemuCgroupError> {
    let directory = tempfile::tempdir().map_err(|source| LinuxQemuCgroupError::Io {
        operation: "create retained-authority fixture",
        path: PathBuf::from("fixture"),
        source,
    })?;
    let cgroup_path = directory.path().join("attempt");
    fs::create_dir(&cgroup_path).map_err(|source| LinuxQemuCgroupError::Io {
        operation: "create retained-authority cgroup",
        path: cgroup_path.clone(),
        source,
    })?;
    for (name, value) in [
        ("cgroup.procs", b"123\n".as_slice()),
        ("cgroup.events", b"populated 1\n".as_slice()),
        ("cgroup.kill", b"xx".as_slice()),
    ] {
        fs::write(cgroup_path.join(name), value).map_err(|source| LinuxQemuCgroupError::Io {
            operation: "write retained-authority fixture",
            path: cgroup_path.join(name),
            source,
        })?;
    }
    let parent_directory = open_directory(directory.path(), "open retained-authority root")?;
    let child_directory = open_directory_at(&parent_directory, "attempt", &cgroup_path)?;
    let cgroup_kill = open_control(
        &child_directory,
        &cgroup_path,
        "cgroup.kill",
        ControlAccess::Write,
    )?;
    let cgroup_events = open_control(
        &child_directory,
        &cgroup_path,
        "cgroup.events",
        ControlAccess::Read,
    )?;
    let group = LinuxQemuCgroup {
        path: cgroup_path.clone(),
        parent_directory: duplicate_fd(
            parent_directory.as_raw_fd(),
            "retain release fixture namespace lock",
            &cgroup_path,
        )?,
        name: String::from("attempt"),
        limits: LinuxQemuCgroupLimits::new(1, 4096, 16)?,
        control: LinuxQemuCgroupControl {
            parent_directory,
            name: String::from("attempt"),
            directory: child_directory,
            cancellation_event: create_cancellation_eventfd(&cgroup_path)?,
            cancellation_fanout: Arc::default(),
            cgroup_kill,
            cgroup_events,
            path: cgroup_path.clone(),
            watcher_state: Arc::new(AtomicU8::new(WATCHER_NOT_STARTED)),
        },
    };

    let error = match group.remove_if_empty() {
        Ok(()) => panic!("populated cgroup was removed"),
        Err(error) => error,
    };
    assert!(matches!(
        &error.source,
        LinuxQemuCgroupError::InvalidEvents { .. }
    ));
    let mut group = error.into_group();
    group.control.kill_members()?;
    assert_eq!(
        fs::read(cgroup_path.join("cgroup.kill")).map_err(|source| {
            LinuxQemuCgroupError::Io {
                operation: "read retained-authority kill fixture",
                path: cgroup_path.clone(),
                source,
            }
        })?,
        b"1\n"
    );

    fs::write(cgroup_path.join("cgroup.events"), b"populated 0\n").map_err(|source| {
        LinuxQemuCgroupError::Io {
            operation: "clear retained-authority fixture",
            path: cgroup_path.clone(),
            source,
        }
    })?;
    let moved_path = directory.path().join("moved-attempt");
    fs::rename(&cgroup_path, &moved_path).map_err(|source| LinuxQemuCgroupError::Io {
        operation: "rename retained-authority fixture",
        path: cgroup_path.clone(),
        source,
    })?;
    fs::create_dir(&cgroup_path).map_err(|source| LinuxQemuCgroupError::Io {
        operation: "create replacement cgroup fixture",
        path: cgroup_path.clone(),
        source,
    })?;
    let mut cloned_control = group.control()?;
    assert!(!cloned_control.is_populated()?);

    let error = match group.remove_if_empty() {
        Ok(()) => panic!("replacement cgroup path was removed"),
        Err(error) => error,
    };
    assert!(matches!(
        &error.source,
        LinuxQemuCgroupError::DirectoryIdentity { .. }
    ));
    assert!(cgroup_path.exists());
    assert!(moved_path.exists());
    Ok(())
}

#[test]
fn populated_parser_is_strict_and_complete() -> Result<(), LinuxQemuCgroupError> {
    let directory = tempfile::tempdir().map_err(|source| LinuxQemuCgroupError::Io {
        operation: "create cgroup parser fixture",
        path: PathBuf::from("fixture"),
        source,
    })?;
    let path = directory.path().join("events");
    fs::write(&path, b"populated 1\nfrozen 0\n").map_err(|source| LinuxQemuCgroupError::Io {
        operation: "write cgroup parser fixture",
        path: path.clone(),
        source,
    })?;
    let mut file = File::open(&path).map_err(|source| LinuxQemuCgroupError::Io {
        operation: "open cgroup parser fixture",
        path: path.clone(),
        source,
    })?;
    assert!(read_populated(&mut file, &path)?);
    fs::write(&path, b"frozen 0\n").map_err(|source| LinuxQemuCgroupError::Io {
        operation: "rewrite cgroup parser fixture",
        path: path.clone(),
        source,
    })?;
    assert!(read_populated(&mut file, &path).is_err());
    fs::write(&path, b"populated 0\npopulated 1\n").map_err(|source| LinuxQemuCgroupError::Io {
        operation: "write duplicate cgroup parser fixture",
        path: path.clone(),
        source,
    })?;
    assert!(read_populated(&mut file, &path).is_err());
    Ok(())
}

#[test]
fn membership_scan_is_chunk_independent_and_task_bounded() -> Result<(), LinuxQemuCgroupError> {
    let directory = tempfile::tempdir().map_err(|source| LinuxQemuCgroupError::Io {
        operation: "create membership fixture",
        path: PathBuf::from("fixture"),
        source,
    })?;
    let path = directory.path().join("cgroup.procs");
    let mut contents = String::new();
    for process_id in 1..=1500_u32 {
        contents.push_str(&format!("{process_id}\n"));
    }
    fs::write(&path, contents).map_err(|source| LinuxQemuCgroupError::Io {
        operation: "write membership fixture",
        path: path.clone(),
        source,
    })?;
    let mut file = File::open(&path).map_err(|source| LinuxQemuCgroupError::Io {
        operation: "open membership fixture",
        path: path.clone(),
        source,
    })?;
    assert!(contains_member_pid(&mut file, &path, 1499, 1500)?);
    assert!(contains_member_pid(&mut file, &path, 1501, 1499).is_err());
    Ok(())
}
