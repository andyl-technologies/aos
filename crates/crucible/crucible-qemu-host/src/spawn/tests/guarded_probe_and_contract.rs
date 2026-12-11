//! Guarded setup-probe, resource-admission, and process-contract tests.

use super::*;

#[test]
fn qemu_spawn_resources_create_socket_memfd_eventfd_and_host_copies() -> Result<(), Box<dyn Error>>
{
    let (resources, child_resources) = create_spawn_resources(4096)?;

    assert_eq!(resources.region_len(), 4096);
    assert_fd_open(resources.control_socket_fd())?;
    assert_fd_open(resources.shmem_fd())?;
    assert_fd_open(resources.wake_fd())?;
    assert_fd_open(child_resources.control_socket.as_raw_fd())?;
    assert_fd_open(child_resources.shmem_fd.as_raw_fd())?;
    assert_fd_open(child_resources.wake_fd.as_raw_fd())?;
    assert_eq!(fd_size(resources.shmem_fd())?, 4096);
    assert_ne!(
        fd_seals(resources.shmem_fd())? & libc::F_SEAL_SHRINK,
        0,
        "spawned shared-memory memfd must be sealed against shrink"
    );
    assert_ne!(
        resources.control_socket_fd(),
        child_resources.control_socket.as_raw_fd()
    );
    assert_ne!(resources.shmem_fd(), child_resources.shmem_fd.as_raw_fd());
    assert_ne!(resources.wake_fd(), child_resources.wake_fd.as_raw_fd());

    Ok(())
}

#[test]
fn guarded_pre_exec_places_child_before_exec() -> Result<(), Box<dyn Error>> {
    if env::var_os(PROBE_ENV).is_some() {
        let no_new_privileges = unsafe {
            // SAFETY: PR_GET_NO_NEW_PRIVS reads one scalar process attribute.
            libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
        };
        assert_eq!(no_new_privileges, 1);
        return Ok(());
    }
    let (cgroup_read, cgroup_write) = pipe_pair()?;
    let cancellation = event_fd_for_test()?;
    let contract =
        QemuChildProcessContract::for_test(cgroup_write, cancellation, current_file_size_limit()?);
    let (_host, child_resources) = create_spawn_resources(4096)?;
    let current_exe = env::current_exe()?;
    let current_exe = current_exe.to_string_lossy().into_owned();
    let args = vec![
        String::from("--exact"),
        String::from("spawn::tests::guarded_pre_exec_places_child_before_exec"),
    ];

    let mut child = spawn_unpinned_test_process_with_resources(
        &current_exe,
        &args,
        child_resources,
        &[(PROBE_ENV, "1")],
        "spawn guarded pre-exec probe",
        Some(&contract),
    )?;
    assert!(child.wait()?.success());

    let mut placement = [0_u8; 2];
    std::fs::File::from(cgroup_read).read_exact(&mut placement)?;
    assert_eq!(&placement, CGROUP_ATTACH_SELF);
    Ok(())
}

#[test]
fn guarded_image_helper_uses_the_attempt_contract_and_pinned_directory()
-> Result<(), Box<dyn Error>> {
    let command = guarded_resource_test_command()?;
    let (cgroup_read, cgroup_write) = pipe_pair()?;
    let cancellation = event_fd_for_test()?;
    let contract =
        QemuChildProcessContract::for_test(cgroup_write, cancellation, current_file_size_limit()?);
    let directory = tempfile::tempdir()?;
    std::fs::File::create(directory.path().join(crate::DEFAULT_VMSTATE_FILE_NAME))?;
    let prepared = QemuPreparedRunDirectory::open_for_test_requirements(
        command.resource_requirements(),
        directory.path(),
        &contract,
    )?;
    let executable = env::current_exe()?;
    let args = [
        std::ffi::OsString::from("--exact"),
        std::ffi::OsString::from("spawn::tests::pre_exec_vmstate_name_matches_the_launch_contract"),
    ];

    run_guarded_image_tool(
        &executable,
        &args,
        "run contained image-tool probe",
        &prepared,
        &contract,
    )?;

    let mut placement = [0_u8; 2];
    std::fs::File::from(cgroup_read).read_exact(&mut placement)?;
    assert_eq!(&placement, CGROUP_ATTACH_SELF);
    Ok(())
}

#[test]
fn guarded_image_helper_observes_sticky_cancellation_before_exec() -> Result<(), Box<dyn Error>> {
    let command = guarded_resource_test_command()?;
    let (cgroup_read, cgroup_write) = pipe_pair()?;
    let cancellation = event_fd_for_test()?;
    write_eventfd(cancellation.as_raw_fd(), 1)?;
    let contract =
        QemuChildProcessContract::for_test(cgroup_write, cancellation, current_file_size_limit()?);
    let directory = tempfile::tempdir()?;
    std::fs::File::create(directory.path().join(crate::DEFAULT_VMSTATE_FILE_NAME))?;
    let prepared = QemuPreparedRunDirectory::open_for_test_requirements(
        command.resource_requirements(),
        directory.path(),
        &contract,
    )?;
    let executable = env::current_exe()?;

    for _ in 0..2 {
        let error = match run_guarded_image_tool(
            &executable,
            &[],
            "run canceled image-tool probe",
            &prepared,
            &contract,
        ) {
            Err(error) => error,
            Ok(()) => panic!("sticky cancellation must reject every helper before exec"),
        };
        assert!(error.child.is_none());
        assert!(matches!(
            error.source,
            QemuSpawnError::Io { source, .. }
                if source.raw_os_error() == Some(libc::ECANCELED)
        ));
    }

    let mut placements = [0_u8; 4];
    std::fs::File::from(cgroup_read).read_exact(&mut placements)?;
    assert_eq!(&placements, b"0\n0\n");
    Ok(())
}

#[test]
fn guarded_probe_times_out_and_reaps_a_live_child() -> Result<(), Box<dyn Error>> {
    let fixture = GuardedProbeFixture::new(
        "spawn::tests::guarded_probe_and_contract::guarded_probe_timeout_child",
        ProbeChildDirectoryAccess::ReadOnly,
    )?;
    let error = fixture.run(1024, Duration::from_millis(100))?;

    assert!(matches!(
        error.source,
        QemuSpawnError::GuardedQemuProbeTimeout
    ));
    assert!(error.child.is_none());
    Ok(())
}

#[test]
fn guarded_probe_bounds_a_flooding_output_stream() -> Result<(), Box<dyn Error>> {
    let fixture = GuardedProbeFixture::new(
        "spawn::tests::guarded_probe_and_contract::guarded_probe_flood_child",
        ProbeChildDirectoryAccess::ReadOnly,
    )?;
    let error = fixture.run(1024, Duration::from_secs(2))?;

    assert!(matches!(
        error.source,
        QemuSpawnError::GuardedQemuProbeOutputLimit {
            maximum_bytes: 1024
        }
    ));
    assert!(error.child.is_none());
    Ok(())
}

#[test]
fn guarded_probe_deadline_survives_descendant_held_output_pipes() -> Result<(), Box<dyn Error>> {
    if env::var_os(DESCENDANT_SUPERVISOR_ENV).is_none() {
        let current_executable = env::current_exe()?;
        let output = Command::new(current_executable)
            .arg("--exact")
            .arg("spawn::tests::guarded_probe_and_contract::guarded_probe_deadline_survives_descendant_held_output_pipes")
            .env(DESCENDANT_SUPERVISOR_ENV, "1")
            .output()?;
        assert!(
            output.status.success(),
            "descendant supervisor failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }

    // The exact-test subprocess is dedicated to this regression, so adopting
    // its orphaned helper cannot capture unrelated children.
    rustix::process::set_child_subreaper(Some(rustix::process::Pid::INIT))?;
    let fixture = GuardedProbeFixture::new(
        "spawn::tests::guarded_probe_and_contract::guarded_probe_descendant_launcher_child",
        ProbeChildDirectoryAccess::WritablePidFile,
    )?;
    let error = fixture.run(1024, Duration::from_millis(100))?;
    let descendant_pid = fixture.descendant_pid()?;
    let descendant = AdoptedDescendant::new(descendant_pid);

    assert!(matches!(
        error.source,
        QemuSpawnError::GuardedQemuProbeTimeout
    ));
    assert!(error.child.is_none());
    descendant.terminate_and_reap()?;
    Ok(())
}

#[test]
fn guarded_probe_timeout_child() -> Result<(), Box<dyn Error>> {
    if probe_child_is_active() {
        std::thread::sleep(Duration::from_secs(2));
    }
    Ok(())
}

#[test]
fn guarded_probe_flood_child() -> Result<(), Box<dyn Error>> {
    if probe_child_is_active() {
        io::stdout().write_all(&[b'x'; 4096])?;
    }
    Ok(())
}

#[test]
fn guarded_probe_descendant_launcher_child() -> Result<(), Box<dyn Error>> {
    if !probe_child_is_active() {
        return Ok(());
    }

    let descendant = Command::new(env::current_exe()?)
        .arg("--exact")
        .arg("spawn::tests::guarded_probe_and_contract::guarded_probe_descendant_pipe_holder_child")
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()?;
    std::fs::write(GUARDED_PROBE_DESCENDANT_PID, descendant.id().to_string())?;
    Ok(())
}

#[test]
fn guarded_probe_descendant_pipe_holder_child() -> Result<(), Box<dyn Error>> {
    if probe_child_is_active() {
        std::thread::sleep(Duration::from_secs(2));
    }
    Ok(())
}

#[test]
fn canceled_pre_exec_contract_stays_canceled_across_spawns() -> Result<(), Box<dyn Error>> {
    let (cgroup_read, cgroup_write) = pipe_pair()?;
    let cancellation = event_fd_for_test()?;
    write_eventfd(cancellation.as_raw_fd(), 1)?;
    let contract =
        QemuChildProcessContract::for_test(cgroup_write, cancellation, current_file_size_limit()?);
    let current_exe = env::current_exe()?;
    let current_exe = current_exe.to_string_lossy().into_owned();

    for _ in 0..2 {
        let (_host, child_resources) = create_spawn_resources(4096)?;
        let error = match spawn_unpinned_test_process_with_resources(
            &current_exe,
            &[],
            child_resources,
            &[],
            "spawn canceled pre-exec probe",
            Some(&contract),
        ) {
            Err(error) => error,
            Ok(_) => panic!("cancellation must reject every child before exec"),
        };
        assert!(matches!(
            error,
            QemuSpawnError::Io { source, .. }
                if source.raw_os_error() == Some(libc::ECANCELED)
        ));
    }

    let mut placements = [0_u8; 4];
    std::fs::File::from(cgroup_read).read_exact(&mut placements)?;
    assert_eq!(&placements, b"0\n0\n");
    Ok(())
}

#[test]
fn process_contract_rejects_forged_regular_descriptors() -> Result<(), Box<dyn Error>> {
    let temporary = tempfile::tempfile()?;
    let duplicate = duplicate_cloexec_fd(temporary.as_raw_fd(), "duplicate forged contract fd")?;
    let second_duplicate =
        duplicate_cloexec_fd(temporary.as_raw_fd(), "duplicate forged contract directory")?;
    let credentials = valid_distinct_credentials()?;
    let error = match QemuChildProcessContract::new(
        second_duplicate,
        temporary.into(),
        duplicate,
        crate::linux_cgroup::LinuxQemuCgroupLimits::new(1, 4096, 1)?,
        4096,
        credentials,
        None,
    ) {
        Err(error) => error,
        Ok(_) => panic!("regular files must not construct a containment contract"),
    };
    assert!(matches!(error, QemuSpawnError::Io { .. }));
    Ok(())
}

#[test]
fn exact_checkpoint_root_is_immutable_across_contract_generations() -> Result<(), Box<dyn Error>> {
    let root_a = ContentHash { bytes: [0x11; 32] };
    let root_b = ContentHash { bytes: [0x22; 32] };

    let (_, fresh_cgroup) = pipe_pair()?;
    let fresh = QemuChildProcessContract::for_test(
        fresh_cgroup,
        event_fd_for_test()?,
        current_file_size_limit()?,
    );
    assert!(fresh.require_exact_checkpoint_root(root_a).is_err());

    let (_, exact_cgroup) = pipe_pair()?;
    let exact = QemuChildProcessContract::for_exact_checkpoint_test(
        exact_cgroup,
        event_fd_for_test()?,
        current_file_size_limit()?,
        root_a,
    );
    assert!(exact.require_exact_checkpoint_root(root_a).is_ok());
    assert!(exact.require_exact_checkpoint_root(root_b).is_err());

    let cloned = exact.try_clone_for_attempt_generation()?;
    assert!(cloned.require_exact_checkpoint_root(root_a).is_ok());
    assert!(cloned.require_exact_checkpoint_root(root_b).is_err());

    let successor = exact.try_derive_for_exact_checkpoint_root(root_b)?;
    assert!(successor.require_exact_checkpoint_root(root_b).is_ok());
    assert!(successor.require_exact_checkpoint_root(root_a).is_err());
    assert!(exact.require_exact_checkpoint_root(root_a).is_ok());
    let successor_generation = successor.try_clone_for_attempt_generation()?;
    assert!(
        successor_generation
            .require_exact_checkpoint_root(root_b)
            .is_ok()
    );
    Ok(())
}

#[test]
fn concurrent_node_contracts_receive_distinct_cancellation_descriptions()
-> Result<(), Box<dyn Error>> {
    let eventfd_id = |contract: &QemuChildProcessContract| {
        crate::node::eventfd_id(contract.cancellation_event.as_raw_fd())
    };
    let (_, cgroup) = pipe_pair()?;
    let attempt = QemuChildProcessContract::for_test(
        cgroup,
        event_fd_for_test()?,
        current_file_size_limit()?,
    )
    .with_cancellation_fanout(Arc::default());

    let generation = attempt.try_clone_for_attempt_generation()?;
    let first_node = attempt.try_clone_for_concurrent_node()?;
    let second_node = attempt.try_clone_for_concurrent_node()?;

    // Generation clones keep the attempt eventfd, which exact-restore
    // cancellation identity checks rely on; concurrent nodes do not share it.
    assert_eq!(eventfd_id(&generation)?, eventfd_id(&attempt)?);
    assert_ne!(eventfd_id(&first_node)?, eventfd_id(&attempt)?);
    assert_ne!(eventfd_id(&first_node)?, eventfd_id(&second_node)?);
    validate_cancellation_eventfd(first_node.cancellation_event.as_raw_fd())?;
    Ok(())
}

#[test]
fn guarded_credentials_reject_root_and_supervisor_identity() -> Result<(), Box<dyn Error>> {
    let supervisor = current_supervisor_credentials()?;
    let distinct_user_id = distinct_nonzero_id(&supervisor.user_ids);
    let mut supervisor_groups = supervisor.supplementary_group_ids.clone();
    supervisor_groups.extend(supervisor.group_ids);
    let distinct_group_id = distinct_nonzero_id(&supervisor_groups);

    assert!(QemuChildCredentials::new(0, distinct_group_id).is_err());
    assert!(QemuChildCredentials::new(distinct_user_id, 0).is_err());
    for user_id in supervisor.user_ids {
        assert!(QemuChildCredentials::new(user_id, distinct_group_id).is_err());
    }
    for group_id in supervisor_groups {
        assert!(QemuChildCredentials::new(distinct_user_id, group_id).is_err());
    }
    assert!(QemuChildCredentials::new(distinct_user_id, distinct_group_id).is_ok());
    Ok(())
}

fn valid_distinct_credentials() -> Result<QemuChildCredentials, QemuSpawnError> {
    let supervisor = current_supervisor_credentials()?;
    let mut supervisor_groups = supervisor.supplementary_group_ids;
    supervisor_groups.extend(supervisor.group_ids);
    QemuChildCredentials::new(
        distinct_nonzero_id(&supervisor.user_ids),
        distinct_nonzero_id(&supervisor_groups),
    )
}

fn distinct_nonzero_id(excluded: &[u32]) -> u32 {
    (1..=65_534)
        .rev()
        .find(|candidate| !excluded.contains(candidate))
        .unwrap_or(65_535)
}

#[test]
fn cancellation_contract_rejects_blocking_and_non_event_descriptors() -> Result<(), Box<dyn Error>>
{
    let blocking_event = event_fd_with_flags(libc::EFD_CLOEXEC)?;
    assert!(validate_cancellation_eventfd(blocking_event.as_raw_fd()).is_err());

    let (pipe_read, _pipe_write) = pipe_pair()?;
    assert!(validate_cancellation_eventfd(pipe_read.as_raw_fd()).is_err());
    Ok(())
}

#[test]
fn guarded_preparation_rejects_underprovisioned_launch_before_run_directory_access()
-> Result<(), Box<dyn Error>> {
    let (_cgroup_read, cgroup_write) = pipe_pair()?;
    let cancellation = event_fd_for_test()?;
    let contract = QemuChildProcessContract::from_unvalidated_test_descriptors(
        cgroup_write,
        cancellation,
        u32::MAX,
        1,
        u64::MAX,
    );
    let command = guarded_resource_test_command()?;
    let missing_run_directory = std::env::temp_dir().join(format!(
        "crucible-missing-guarded-run-directory-{}-{}",
        std::process::id(),
        unique_temp_suffix()
    ));

    let error = match QemuPreparedRunDirectory::open_for_test_requirements(
        command.resource_requirements(),
        &missing_run_directory,
        &contract,
    ) {
        Err(error) => error,
        Ok(_) => panic!("underprovisioned guarded preparation must fail before path access"),
    };

    assert!(matches!(
        error,
        QemuSpawnError::LaunchResources {
            source: crate::QemuLaunchResourceError::ResidentBytes { admitted: 1, .. }
        }
    ));
    assert!(!missing_run_directory.exists());
    Ok(())
}

#[test]
fn materialization_preparation_rejects_before_run_directory_access() -> Result<(), Box<dyn Error>> {
    let command = guarded_resource_test_command()?;
    let (_cgroup_read, cgroup_write) = pipe_pair()?;
    let cancellation = event_fd_for_test()?;
    let contract = QemuChildProcessContract::from_unvalidated_test_descriptors(
        cgroup_write,
        cancellation,
        u32::MAX,
        1,
        u64::MAX,
    );
    let missing_run_directory = std::env::temp_dir().join(format!(
        "crucible-missing-materialization-run-directory-{}-{}",
        std::process::id(),
        unique_temp_suffix()
    ));

    assert!(matches!(
        QemuPreparedRunDirectory::open_for_test_requirements(
            command.resource_requirements(),
            &missing_run_directory,
            &contract,
        ),
        Err(QemuSpawnError::LaunchResources {
            source: crate::QemuLaunchResourceError::ResidentBytes { admitted: 1, .. }
        })
    ));
    assert!(!missing_run_directory.exists());
    Ok(())
}

#[test]
fn guarded_spawn_rejects_another_attempt_with_identical_limits() -> Result<(), Box<dyn Error>> {
    let command = guarded_resource_test_command()?;
    let first_contract = wide_test_process_contract()?;
    let second_contract = wide_test_process_contract()?;
    let directory = tempfile::tempdir()?;
    std::fs::File::create(directory.path().join(crate::DEFAULT_VMSTATE_FILE_NAME))?;
    let prepared = QemuPreparedRunDirectory::open_for_test_requirements(
        command.resource_requirements(),
        directory.path(),
        &first_contract,
    )?;

    assert!(matches!(
        spawn_prepared_qemu_child_with_fds_in_directory_guarded(
            &command,
            &prepared,
            4096,
            &second_contract,
        ),
        Err(QemuSpawnError::PreparedLaunchAdmissionChanged)
    ));
    Ok(())
}

#[test]
fn prepared_trace_admission_rejects_an_unreserved_command() -> Result<(), Box<dyn Error>> {
    let traced = guarded_resource_test_command_builder()?
        .with_runtime_determinism_trace()
        .build()?;
    let ordinary = guarded_resource_test_command()?;
    let contract = wide_test_process_contract()?;
    let directory = tempfile::tempdir()?;
    std::fs::File::create(directory.path().join(crate::DEFAULT_VMSTATE_FILE_NAME))?;
    let prepared = QemuPreparedRunDirectory::open_for_test_requirements(
        traced.resource_requirements(),
        directory.path(),
        &contract,
    )?;

    assert!(prepared.validate_launch_basis(&traced, &contract).is_ok());
    assert!(matches!(
        prepared.validate_launch_basis(&ordinary, &contract),
        Err(QemuSpawnError::PreparedLaunchAdmissionChanged)
    ));
    Ok(())
}

#[test]
fn guarded_spawn_rejects_changed_admission_before_revalidation() -> Result<(), Box<dyn Error>> {
    let command = guarded_resource_test_command()?;
    let wide_contract = wide_test_process_contract()?;
    let directory = tempfile::tempdir()?;
    let vmstate_path = directory.path().join(crate::DEFAULT_VMSTATE_FILE_NAME);
    std::fs::File::create(&vmstate_path)?;
    let prepared = QemuPreparedRunDirectory::open_for_test_requirements(
        command.resource_requirements(),
        directory.path(),
        &wide_contract,
    )?;
    std::fs::remove_file(&vmstate_path)?;
    std::fs::File::create(&vmstate_path)?;

    let (_cgroup_read, cgroup_write) = pipe_pair()?;
    let cancellation = event_fd_for_test()?;
    let changed_contract = QemuChildProcessContract::from_unvalidated_test_descriptors(
        cgroup_write,
        cancellation,
        u32::MAX,
        u64::MAX - 1,
        u64::MAX,
    );
    assert!(matches!(
        spawn_prepared_qemu_child_with_fds_in_directory_guarded(
            &command,
            &prepared,
            4096,
            &changed_contract,
        ),
        Err(QemuSpawnError::PreparedLaunchAdmissionChanged)
    ));
    Ok(())
}

#[test]
fn qemu_spawn_rejects_empty_region() {
    assert!(matches!(
        create_spawn_resources(0),
        Err(QemuSpawnError::RegionLengthZero)
    ));
}
