//! Prepared run-directory pinning, symlink rejection, and replacement tests.

use super::*;

#[test]
fn pre_exec_vmstate_name_matches_the_launch_contract() {
    assert_eq!(
        &VMSTATE_FILE_NAME_C[..VMSTATE_FILE_NAME_C.len() - 1],
        crate::DEFAULT_VMSTATE_FILE_NAME.as_bytes()
    );
    assert_eq!(VMSTATE_FILE_NAME_C.last(), Some(&0));
}

#[test]
fn prepared_run_directory_rejects_symlinks() -> Result<(), Box<dyn Error>> {
    // Final run-directory symlink rejection.
    let root = tempfile::tempdir()?;
    let actual = root.path().join("actual");
    let linked = root.path().join("linked");
    std::fs::create_dir(&actual)?;
    std::fs::File::create(actual.join(crate::DEFAULT_VMSTATE_FILE_NAME))?;
    symlink(&actual, &linked)?;
    assert!(open_prepared_run_directory_for_test(&linked).is_err());

    // Prepared VMState symlink rejection.
    let directory = tempfile::tempdir()?;
    let target = directory.path().join("outside.qcow2");
    std::fs::File::create(&target)?;
    symlink(
        &target,
        directory.path().join(crate::DEFAULT_VMSTATE_FILE_NAME),
    )?;
    let error = match open_prepared_run_directory_for_test(directory.path()) {
        Err(error) => error,
        Ok(_) => panic!("prepared VMState path must not follow a symlink"),
    };
    assert!(error.to_string().contains("VMState"));
    Ok(())
}

#[derive(Clone, Copy)]
enum ReplacementTarget {
    VmState,
    RootOverlay,
}

#[derive(Clone, Copy)]
enum ReplacementCheckStage {
    Revalidate,
    LaunchPinsAfterRevalidation,
    PinnedPreExec,
}

fn replace_file(path: &Path) -> Result<(), Box<dyn Error>> {
    std::fs::remove_file(path)?;
    std::fs::File::create(path)?;
    Ok(())
}

#[test]
fn prepared_run_directory_and_launch_pins_reject_file_replacement() -> Result<(), Box<dyn Error>> {
    let cases = [
        (
            ReplacementTarget::VmState,
            ReplacementCheckStage::Revalidate,
        ),
        (
            ReplacementTarget::RootOverlay,
            ReplacementCheckStage::Revalidate,
        ),
        (
            ReplacementTarget::RootOverlay,
            ReplacementCheckStage::LaunchPinsAfterRevalidation,
        ),
        (
            ReplacementTarget::VmState,
            ReplacementCheckStage::LaunchPinsAfterRevalidation,
        ),
        (
            ReplacementTarget::VmState,
            ReplacementCheckStage::PinnedPreExec,
        ),
    ];

    for (target, stage) in cases {
        let directory = tempfile::tempdir()?;
        let vmstate_path = directory.path().join(crate::DEFAULT_VMSTATE_FILE_NAME);
        std::fs::File::create(&vmstate_path)?;
        let prepared = open_prepared_run_directory_for_test(directory.path())?;
        let target_path = match target {
            ReplacementTarget::VmState => vmstate_path,
            ReplacementTarget::RootOverlay => {
                directory.path().join(crate::DEFAULT_ROOT_OVERLAY_FILE_NAME)
            }
        };

        match stage {
            ReplacementCheckStage::Revalidate => {
                replace_file(&target_path)?;
                let result = prepared.revalidate();
                match target {
                    ReplacementTarget::VmState => {
                        assert!(matches!(
                            result,
                            Err(QemuSpawnError::PreparedDeviceStateChanged { .. })
                        ));
                    }
                    ReplacementTarget::RootOverlay => {
                        assert!(matches!(
                            result,
                            Err(QemuSpawnError::PreparedRootOverlayChanged { .. })
                        ));
                    }
                }
            }
            ReplacementCheckStage::LaunchPinsAfterRevalidation => {
                prepared.revalidate()?;
                replace_file(&target_path)?;
                let result = GuardedLaunchImagePins::new(&prepared);
                match target {
                    ReplacementTarget::VmState => {
                        assert!(matches!(
                            result,
                            Err(QemuSpawnError::PreparedDeviceStateChanged { .. })
                        ));
                    }
                    ReplacementTarget::RootOverlay => {
                        assert!(matches!(
                            result,
                            Err(QemuSpawnError::PreparedRootOverlayChanged { .. })
                        ));
                    }
                }
            }
            ReplacementCheckStage::PinnedPreExec => {
                let image_pins = GuardedLaunchImagePins::new(&prepared)?;
                replace_file(&target_path)?;
                let (_host, child_resources) = create_spawn_resources(4096)?;
                let current_exe = env::current_exe()?.to_string_lossy().into_owned();
                let error = match spawn_process_with_resources(
                    &current_exe,
                    &[],
                    &prepared,
                    child_resources,
                    &image_pins,
                    &[],
                    None,
                ) {
                    Err(error) => error,
                    Ok(_) => panic!("pre-exec must reject a replaced VMState inode"),
                };
                assert!(matches!(
                    error,
                    QemuSpawnError::Io { source, .. }
                        if source.raw_os_error() == Some(libc::ESTALE)
                ));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn vmstate_launch_pin_has_independent_ofd_locks() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let vmstate_path = directory.path().join(crate::DEFAULT_VMSTATE_FILE_NAME);
    std::fs::File::create(&vmstate_path)?;
    let prepared = open_prepared_run_directory_for_test(directory.path())?;
    let image_pins = GuardedLaunchImagePins::new(&prepared)?;
    let mut lock = libc::flock {
        l_type: libc::F_WRLCK as libc::c_short,
        l_whence: libc::SEEK_SET as libc::c_short,
        l_start: 200,
        l_len: 1,
        l_pid: 0,
    };

    let locked = unsafe {
        // SAFETY: both descriptors and the lock structure remain live.
        libc::fcntl(image_pins.vmstate.as_raw_fd(), libc::F_OFD_SETLK, &lock)
    };
    assert_eq!(locked, 0);

    lock.l_type = libc::F_WRLCK as libc::c_short;
    let queried = unsafe {
        // SAFETY: the retained descriptor and writable lock structure are live.
        libc::fcntl(prepared.vmstate.as_raw_fd(), libc::F_OFD_GETLK, &mut lock)
    };
    assert_eq!(queried, 0);
    assert_eq!(lock.l_type, libc::F_WRLCK as libc::c_short);
    Ok(())
}

#[test]
fn pinned_run_directory_survives_diagnostic_path_replacement() -> Result<(), Box<dyn Error>> {
    if let Some(expected) = env::var_os(PINNED_CWD_PROBE_ENV) {
        child_probe_cwd(Path::new(&expected))?;
        return Ok(());
    }

    let root = tempfile::tempdir()?;
    let diagnostic_path = root.path().join("attempt");
    let retained_path = root.path().join("retained-attempt");
    std::fs::create_dir(&diagnostic_path)?;
    std::fs::File::create(diagnostic_path.join(crate::DEFAULT_VMSTATE_FILE_NAME))?;
    let prepared = open_prepared_run_directory_for_test(&diagnostic_path)?;
    let image_pins = GuardedLaunchImagePins::new(&prepared)?;

    std::fs::rename(&diagnostic_path, &retained_path)?;
    std::fs::create_dir(&diagnostic_path)?;
    std::fs::File::create(diagnostic_path.join(crate::DEFAULT_VMSTATE_FILE_NAME))?;
    prepared.revalidate()?;

    let (_host, child_resources) = create_spawn_resources(4096)?;
    let source_fds = format!(
        "{},{},{}",
        child_resources.control_socket.as_raw_fd(),
        child_resources.shmem_fd.as_raw_fd(),
        child_resources.wake_fd.as_raw_fd()
    );
    let current_exe = env::current_exe()?;
    let current_exe = current_exe.to_string_lossy().into_owned();
    let args = vec![
        String::from("--exact"),
        String::from(
            "spawn::tests::run_directory_pinning::pinned_run_directory_survives_diagnostic_path_replacement",
        ),
    ];
    let expected = retained_path.canonicalize()?;
    let mut child = spawn_process_with_resources(
        &current_exe,
        &args,
        &prepared,
        child_resources,
        &image_pins,
        &[
            (
                PINNED_CWD_PROBE_ENV,
                expected.as_os_str().to_string_lossy().as_ref(),
            ),
            (SOURCE_FDS_ENV, &source_fds),
        ],
        None,
    )?;

    assert!(child.wait()?.success());
    Ok(())
}

#[test]
fn inherited_block_roots_survive_names_replaced_after_exec() -> Result<(), Box<dyn Error>> {
    if let Some(probe_root) = env::var_os(PINNED_BLOCK_PROBE_ENV) {
        let probe_root = Path::new(&probe_root);
        std::fs::write(probe_root.join("ready"), b"ready")?;
        wait_for_probe_file(&probe_root.join("release"))?;

        child_probe_fixed_fds()?;
        assert_eq!(
            std::fs::read(format!("/proc/self/fd/{QEMU_VMSTATE_LAUNCH_FD}"))?,
            b"original-vmstate"
        );
        assert_eq!(
            std::fs::read(format!("/proc/self/fd/{QEMU_ROOT_OVERLAY_READ_LAUNCH_FD}"))?,
            b"original-overlay"
        );
        assert_eq!(
            std::fs::read(format!("/proc/self/fd/{QEMU_ROOT_OVERLAY_WRITE_LAUNCH_FD}"))?,
            b"original-overlay"
        );
        return Ok(());
    }

    let probe_root = tempfile::tempdir()?;
    let attempt = probe_root.path().join("attempt");
    std::fs::create_dir(&attempt)?;
    let vmstate = attempt.join(crate::DEFAULT_VMSTATE_FILE_NAME);
    let overlay = attempt.join(crate::DEFAULT_ROOT_OVERLAY_FILE_NAME);
    std::fs::write(&vmstate, b"original-vmstate")?;
    std::fs::write(&overlay, b"original-overlay")?;

    let command = guarded_resource_test_command()?;
    let contract = wide_test_process_contract()?;
    let prepared = QemuPreparedRunDirectory::open_for_test_requirements(
        command.resource_requirements(),
        &attempt,
        &contract,
    )?;
    let image_pins = GuardedLaunchImagePins::new(&prepared)?;
    let overlay_pin = image_pins
        .overlay
        .as_ref()
        .ok_or("root overlay pin missing")?;
    let materialization_overlay = prepared
        .root_overlay
        .as_ref()
        .ok_or("materialization overlay pin missing")?;
    let read_flags = unsafe {
        // SAFETY: the launch descriptor is live for this test.
        libc::fcntl(overlay_pin.read.as_raw_fd(), libc::F_GETFL)
    };
    let write_flags = unsafe {
        // SAFETY: the launch descriptor is live for this test.
        libc::fcntl(overlay_pin.write.as_raw_fd(), libc::F_GETFL)
    };
    let materialization_flags = unsafe {
        // SAFETY: the materialization descriptor is live for this test.
        libc::fcntl(materialization_overlay.as_raw_fd(), libc::F_GETFL)
    };
    assert_ne!(read_flags, -1);
    assert_ne!(write_flags, -1);
    assert_ne!(materialization_flags, -1);
    assert_eq!(read_flags & libc::O_ACCMODE, libc::O_RDONLY);
    assert_eq!(write_flags & libc::O_ACCMODE, libc::O_RDWR);
    assert_ne!(read_flags & libc::O_DIRECT, 0);
    assert_ne!(write_flags & libc::O_DIRECT, 0);
    assert_eq!(materialization_flags & libc::O_DIRECT, 0);
    assert!(image_pins.vmstate.as_raw_fd() >= CHILD_SOURCE_FD_MIN);
    assert!(overlay_pin.read.as_raw_fd() >= CHILD_SOURCE_FD_MIN);
    assert!(overlay_pin.write.as_raw_fd() >= CHILD_SOURCE_FD_MIN);

    let (_host, child_resources) = create_spawn_resources(4096)?;
    for source_fd in [
        child_resources.control_socket.as_raw_fd(),
        child_resources.shmem_fd.as_raw_fd(),
        child_resources.wake_fd.as_raw_fd(),
    ] {
        assert!(source_fd >= CHILD_SOURCE_FD_MIN);
    }
    let source_fds = format!(
        "{},{},{},{},{},{}",
        child_resources.control_socket.as_raw_fd(),
        child_resources.shmem_fd.as_raw_fd(),
        child_resources.wake_fd.as_raw_fd(),
        image_pins.vmstate.as_raw_fd(),
        overlay_pin.read.as_raw_fd(),
        overlay_pin.write.as_raw_fd(),
    );
    let current_exe = env::current_exe()?;
    let current_exe = current_exe.to_string_lossy().into_owned();
    let probe_path = probe_root
        .path()
        .to_str()
        .ok_or("probe path is not UTF-8")?;
    let args = vec![
        String::from("--exact"),
        String::from(
            "spawn::tests::run_directory_pinning::inherited_block_roots_survive_names_replaced_after_exec",
        ),
    ];
    let mut child = spawn_process_with_resources(
        &current_exe,
        &args,
        &prepared,
        child_resources,
        &image_pins,
        &[
            (PINNED_BLOCK_PROBE_ENV, probe_path),
            (SOURCE_FDS_ENV, &source_fds),
        ],
        None,
    )?;

    wait_for_probe_file(&probe_root.path().join("ready"))?;
    std::fs::rename(&vmstate, attempt.join("old-vmstate"))?;
    std::fs::rename(&overlay, attempt.join("old-overlay"))?;
    std::fs::write(&vmstate, b"forged-vmstate")?;
    std::fs::write(&overlay, b"forged-overlay")?;
    std::fs::write(probe_root.path().join("release"), b"release")?;

    assert!(child.wait()?.success());
    assert_eq!(std::fs::read(&vmstate)?, b"forged-vmstate");
    assert_eq!(std::fs::read(&overlay)?, b"forged-overlay");
    Ok(())
}

#[test]
fn guarded_launch_rewrites_only_authenticated_block_roots() -> Result<(), Box<dyn Error>> {
    let command = guarded_resource_test_command()?;
    let canonical = command.args();
    let guarded = guarded_launch_args(canonical, true, Path::new("/pinned/generation"), false)?;

    assert_eq!(guarded[0], "-add-fd");
    assert_eq!(guarded[2], "-add-fd");
    assert_eq!(guarded[4], "-add-fd");
    assert_eq!(guarded[1], "fd=6,set=1,opaque=crucible-vmstate");
    assert_eq!(guarded[3], "fd=7,set=2,opaque=crucible-root-overlay-read");
    assert_eq!(guarded[5], "fd=8,set=2,opaque=crucible-root-overlay-write");
    assert!(
        guarded
            .iter()
            .any(|arg| arg.contains("file.filename=/dev/fdset/1"))
    );
    assert!(guarded.iter().any(|arg| arg.contains("file=/dev/fdset/2")));
    assert!(!guarded.iter().any(|arg| {
        arg.contains("file.filename=crucible-vmstate.qcow2")
            || arg.contains("file=crucible-root-overlay.qcow2")
    }));
    assert!(!guarded.iter().any(|arg| arg == "-sandbox"));

    let sandboxed = guarded_launch_args(canonical, true, Path::new("/pinned/generation"), true)?;
    assert_eq!(
        &sandboxed[sandboxed.len() - 2..],
        &[
            String::from("-sandbox"),
            String::from(
                "on,obsolete=deny,elevateprivileges=deny,spawn=allow,resourcecontrol=deny"
            ),
        ]
    );
    assert!(!canonical.iter().any(|arg| arg == "-sandbox"));

    let vmstate_arg = canonical
        .iter()
        .find(|arg| arg.contains("file.filename=crucible-vmstate.qcow2"))
        .ok_or("canonical VMState argument is missing")?;
    let mut duplicated = canonical.to_vec();
    duplicated.extend(["-blockdev".to_owned(), vmstate_arg.clone()]);
    assert!(
        guarded_launch_args(&duplicated, true, Path::new("/pinned/generation"), false).is_err()
    );
    let missing_vmstate = canonical
        .iter()
        .filter(|arg| *arg != vmstate_arg)
        .cloned()
        .collect::<Vec<_>>();
    assert!(
        guarded_launch_args(
            &missing_vmstate,
            true,
            Path::new("/pinned/generation"),
            false
        )
        .is_err()
    );
    Ok(())
}

// crucible-lint: allow clippy-disallowed-method -- test process handoff uses host time only.
#[allow(clippy::disallowed_methods)]
fn wait_for_probe_file(path: &Path) -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.exists() {
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for probe file {}", path.display()).into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}
