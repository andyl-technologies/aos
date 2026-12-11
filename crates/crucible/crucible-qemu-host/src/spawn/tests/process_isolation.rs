//! Child descriptor mapping, environment isolation, and parent-death tests.

use super::*;

#[test]
fn qemu_spawn_maps_fixed_child_fds_after_pre_exec() -> Result<(), Box<dyn Error>> {
    if env::var_os(PROBE_ENV).is_some() {
        child_probe_fixed_fds()?;
        return Ok(());
    }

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
            "spawn::tests::process_isolation::qemu_spawn_maps_fixed_child_fds_after_pre_exec",
        ),
    ];
    let mut child = spawn_unpinned_test_process_with_resources(
        &current_exe,
        &args,
        child_resources,
        &[(PROBE_ENV, "1"), (SOURCE_FDS_ENV, &source_fds)],
        "spawn child fd probe",
        None,
    )?;

    let status = child.wait()?;

    assert!(status.success());
    Ok(())
}
#[test]
fn qemu_spawn_clears_inherited_environment_and_preserves_explicit_values()
-> Result<(), Box<dyn Error>> {
    if env::var_os(ENV_CLEAR_CHILD_PROBE).is_some() {
        assert!(env::var_os(INHERITED_ENV_SENTINEL).is_none());
        assert!(env::var_os(ENV_CLEAR_PARENT_PROBE).is_none());
        assert_eq!(env::var(EXPLICIT_ENV_SENTINEL)?, "explicit-child-value");
        child_probe_fixed_fds()?;
        return Ok(());
    }
    if env::var_os(ENV_CLEAR_PARENT_PROBE).is_some() {
        assert_eq!(env::var(INHERITED_ENV_SENTINEL)?, "parent-only-value");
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
                "spawn::tests::process_isolation::qemu_spawn_clears_inherited_environment_and_preserves_explicit_values",
            ),
        ];
        let mut child = spawn_unpinned_test_process_with_resources(
            &current_exe,
            &args,
            child_resources,
            &[
                (ENV_CLEAR_CHILD_PROBE, "1"),
                (EXPLICIT_ENV_SENTINEL, "explicit-child-value"),
                (SOURCE_FDS_ENV, &source_fds),
            ],
            "spawn child clean-environment probe",
            None,
        )?;

        assert!(child.wait()?.success());
        return Ok(());
    }

    let current_exe = env::current_exe()?;
    let mut parent = Command::new(current_exe)
        .args([
            "--exact",
            "spawn::tests::process_isolation::qemu_spawn_clears_inherited_environment_and_preserves_explicit_values",
        ])
        .env(ENV_CLEAR_PARENT_PROBE, "1")
        .env(INHERITED_ENV_SENTINEL, "parent-only-value")
        .spawn()?;

    assert!(parent.wait()?.success());
    Ok(())
}

#[test]
fn qemu_spawn_kills_child_when_parent_exits() -> Result<(), Box<dyn Error>> {
    if env::var_os(PDEATH_CHILD_ENV).is_some() {
        std::thread::sleep(Duration::from_secs(60));
        return Ok(());
    }
    if env::var_os(PDEATH_PARENT_ENV).is_some() {
        parent_probe_spawn_pdeath_child()?;
        return Ok(());
    }

    let current_exe = env::current_exe()?;
    let output = Command::new(current_exe)
        .args([
            "--exact",
            "spawn::tests::process_isolation::qemu_spawn_kills_child_when_parent_exits",
            "--nocapture",
        ])
        .env(PDEATH_PARENT_ENV, "1")
        .stdout(Stdio::piped())
        .spawn()?
        .wait_with_output()?;

    assert!(output.status.success());
    let pid = parse_pdeath_child_pid(&output.stdout)?;
    assert_process_eventually_gone(pid, Duration::from_secs(2))?;
    Ok(())
}

#[test]
fn qemu_node_child_drop_kills_and_reaps_unreaped_child() -> Result<(), Box<dyn Error>> {
    if env::var_os("CRUCIBLE_QEMU_SPAWN_SLEEP_PROBE").is_some() {
        std::thread::sleep(std::time::Duration::from_secs(60));
        return Ok(());
    }

    let current_exe = env::current_exe()?;
    let child = Command::new(current_exe)
        .args([
            "--exact",
            "spawn::tests::process_isolation::qemu_node_child_drop_kills_and_reaps_unreaped_child",
        ])
        .env("CRUCIBLE_QEMU_SPAWN_SLEEP_PROBE", "1")
        .spawn()?;
    let pid = child.id();
    drop(QemuNodeChild::new(child));

    assert_process_is_gone(pid)?;
    Ok(())
}

fn parent_probe_spawn_pdeath_child() -> Result<(), Box<dyn Error>> {
    let (_host, child_resources) = create_spawn_resources(4096)?;
    let current_exe = env::current_exe()?;
    let current_exe = current_exe.to_string_lossy().into_owned();
    let args = vec![
        String::from("--exact"),
        String::from("spawn::tests::process_isolation::qemu_spawn_kills_child_when_parent_exits"),
    ];
    let child = spawn_unpinned_test_process_with_resources(
        &current_exe,
        &args,
        child_resources,
        &[(PDEATH_CHILD_ENV, "1")],
        "spawn parent-death probe child",
        None,
    )?;

    println!("{PDEATH_CHILD_PID_PREFIX}{}", child.id());
    let mut stdout = std::io::stdout();
    stdout.flush()?;
    Ok(())
}

const THREAD_EXIT_CHILD_ENV: &str = "CRUCIBLE_QEMU_PROCESS_PARENT_THREAD_EXIT_PROBE";

#[test]
// crucible-lint: allow clippy-disallowed-method -- observes OS process lifetime across requesting-thread exit.
#[allow(clippy::disallowed_methods)]
fn child_survives_the_exit_of_its_requesting_thread() {
    use std::os::unix::process::CommandExt as _;

    if std::env::var_os(THREAD_EXIT_CHILD_ENV).is_some() {
        std::thread::sleep(Duration::from_secs(60));
        return;
    }

    let launcher = std::thread::spawn(|| -> io::Result<std::process::Child> {
        let current_exe = std::env::current_exe()?;
        let expected_parent_pid = std::process::id();
        let mut command = Command::new(current_exe);
        command
            .args([
                "--exact",
                "spawn::tests::process_isolation::child_survives_the_exit_of_its_requesting_thread",
            ])
            .env(THREAD_EXIT_CHILD_ENV, "1");
        // SAFETY: installs PR_SET_PDEATHSIG in the child before exec,
        // mirroring guarded QEMU spawns.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != expected_parent_pid as libc::pid_t {
                    return Err(io::Error::other("parent exited before exec"));
                }
                Ok(())
            });
        }
        process_parent::spawn_from_process_parent(command)
    });

    let child = launcher
        .join()
        .unwrap_or_else(|_panic| panic!("launcher thread panicked"))
        .unwrap_or_else(|error| panic!("process-parent spawn failed: {error}"));
    let mut child = crate::QemuNodeChild::new(child);

    let deadline = Instant::now() + Duration::from_millis(300);
    while Instant::now() < deadline {
        let status = child
            .try_wait_natural_exit()
            .unwrap_or_else(|error| panic!("try_wait failed: {error}"));
        assert!(
            status.is_none(),
            "child exited after its launching thread ended: {status:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}
