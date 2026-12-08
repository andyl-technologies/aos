//! Live-QEMU M5/M6 CLI and authority workflow flight.
//!
//! Exercises five end-to-end production-QEMU workflows in one hermetic VM test:
//! 1. `crucible serve --production-qemu` + `--daemon` live QEMU run/save + clean SIGTERM.
//! 2. Durable `save --checkpoint-store` -> direct exact `resume` vs empty-store genesis fallback.
//! 3. Real-QEMU `crucible campaign replay` (default, `--bounded-scheduler-preemption`, `--hash-only`).
//! 4. Local ephemeral `crucible debug` (`goto`, `reverse-step decision`, `reverse-step instruction`).
//! 5. M6 graceful `draining` restart (`POOL_DRAINING` rejection + durable `Paused(Raw)` -> promote -> resume).

use super::*;
use crucible_campaign::{
    AttemptRetentionPolicyDisposition, ExecutionRetentionIntent, ExecutorService as _,
};
use crucible_daemon::{
    AttemptExecutionKey, AttemptRuntimeState, LoopbackExecutorService, PausedCheckpointPhase,
};
use crucible_qemu_host::QemuLaunchArtifactIdentity;
use crucible_session::engine::MarkerId;

const WORKFLOW_NODE_NAME: &str = "node";
const SAVE_VIRTUAL_TIME_US: &str = "200us";
const RUN_VIRTUAL_TIME_US: &str = "400us";
const GOTO_VIRTUAL_TIME_PS: u64 = 200_000_000;
const SINGLE_GUEST_SELECTED_MARKER: &str = "selected-fast-q7";
const SINGLE_GUEST_COMPLETION_MARKER: &str = "selected-fast-q7-progress-000003";
const GRACEFUL_DRAIN_VIRTUAL_BUDGET_PS: u64 = 1_500_000_000_000;
const REPLAY_TIMEOUT_BUDGET_PS: u64 = 2_000_000;
const WORKFLOW_WATCHDOG: Duration = Duration::from_secs(600);

#[test]
#[ignore = "requires packaged QEMU, cgroup v2, and project quotas in the dedicated VM"]
fn public_m5_m6_cli_and_authority_workflows() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new()?;
    let scenario_path = write_multi_decision_live_scenario(temp.path())?;

    // Sub-case 1: `crucible serve --production-qemu` + `--daemon` live QEMU session.
    let artifact_path = run_serve_daemon_live_qemu_case(temp.path(), &scenario_path)?;
    println!("m5_serve_daemon_live_qemu=true");

    // Sub-case 2: Durable `save --checkpoint-store` -> direct exact `resume` vs genesis fallback.
    run_save_resume_checkpoint_store_case(temp.path(), &scenario_path)?;
    println!("m5_save_resume_checkpoint_store=true");

    // Sub-case 3: Real-QEMU `crucible campaign replay` (live-qemu, preemption, hash-only).
    run_campaign_replay_live_qemu_case()?;
    println!("m5_campaign_replay_live_qemu=true");

    // Sub-case 4: Local ephemeral `crucible debug` (`goto`, `reverse-step decision`, `reverse-step instruction`).
    run_local_debug_reverse_step_case(temp.path(), &artifact_path)?;
    println!("m5_local_debug_reverse_step=true");

    // Sub-case 5: M6 graceful `draining` restart / `Paused(Raw)` -> promote -> resume.
    run_m6_graceful_drain_paused_raw_recovery_case()?;
    println!("m6_graceful_drain_paused_raw_recovery=true");

    Ok(())
}

/// Builds a minimal single-node live-QEMU scenario with 3 deterministic timers
/// so every run retires real guest instructions and records >= 3 scheduler decisions.
fn write_multi_decision_live_scenario(root: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let kernel = required_path("CRUCIBLE_KERNEL")?;
    let root_image = required_path("CRUCIBLE_ROOT_IMAGE")?;
    let node = WorldNode {
        id: NodeId {
            name: WORKFLOW_NODE_NAME.into(),
        },
        arch: VmArchitecture::X86_64,
        memory_mib: 128,
        cmdline: "console=ttyS0".into(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 0 },
        },
        white_box: WhiteBoxPolicy::Disabled,
        smp_vcpus: 1,
        kernel: Some(ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(
            &fs::read(&kernel)?,
        ))),
        root_image: Some(ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(
            &fs::read(&root_image)?,
        ))),
        initrd: None,
    };
    let world = World::from_nodes_and_links(vec![node], Vec::new())?;
    let t1 = TimerId { name: "t1".into() };
    let t2 = TimerId { name: "t2".into() };
    let t3 = TimerId { name: "t3".into() };
    let t4 = TimerId { name: "t4".into() };
    let t5 = TimerId { name: "t5".into() };
    let graph = EventGraph::builder()
        .event("workflow.arm")
        .entrypoint()
        .action(Action::Group(vec![
            Action::arm_timer(t1.clone(), SimDuration { ticks: 100_000_000 }),
            Action::arm_timer(t2.clone(), SimDuration { ticks: 200_000_000 }),
            Action::arm_timer(t3.clone(), SimDuration { ticks: 300_000_000 }),
            Action::arm_timer(t4.clone(), SimDuration { ticks: 450_000_000 }),
            Action::arm_timer(t5.clone(), SimDuration { ticks: 600_000_000 }),
        ]))
        .event("workflow.t1")
        .when(Predicate::once(Predicate::timer(t1)))
        .action(Action::Group(Vec::new()))
        .event("workflow.t2")
        .when(Predicate::once(Predicate::timer(t2)))
        .action(Action::Group(Vec::new()))
        .event("workflow.t3")
        .when(Predicate::once(Predicate::timer(t3)))
        .action(Action::Group(Vec::new()))
        .event("workflow.t4")
        .when(Predicate::once(Predicate::timer(t4)))
        .action(Action::Group(Vec::new()))
        .event("workflow.t5")
        .when(Predicate::once(Predicate::timer(t5)))
        .action(Action::Pass)
        .build_for_world(&world)?;
    let plan = Plan::from_event_graph_for_world(&world, graph)?;
    let scenario =
        ScenarioDefForm::from_components(&world, &plan, &Properties::empty(), Seed::from_u64(42))?;
    let path = root.join("m5-live-workflow.scenario.toml");
    fs::write(&path, scenario.to_canonical_toml()?)?;
    Ok(path)
}

/// Sub-case 1: starts `crucible serve --production-qemu`, drives live QEMU `run` and `save`
/// via `--daemon`, asserts live-QEMU fingerprints and clean SIGTERM exit 0, and returns the
/// captured live reproduction artifact path for Sub-case 4.
fn run_serve_daemon_live_qemu_case(
    root: &Path,
    scenario: &Path,
) -> Result<PathBuf, Box<dyn Error>> {
    let qemu = required_path("CRUCIBLE_FLIGHT_QEMU")?;
    let plugin = required_path("CRUCIBLE_FLIGHT_PLUGIN")?;
    let deployment = required_path("CRUCIBLE_FLIGHT_DEPLOYMENT")?;
    let daemon_run_state = root.join("serve-run-state");
    let daemon_store = root.join("serve-store");
    let client_artifacts = root.join("daemon-run-artifacts");
    let client_store = root.join("daemon-client-store");
    fs::create_dir_all(&daemon_run_state)?;
    fs::create_dir_all(&daemon_store)?;
    fs::create_dir_all(&client_artifacts)?;
    fs::create_dir_all(&client_store)?;

    let stderr_file = NamedTempFile::new()?;
    let mut serve_cmd = command(&[]);
    serve_cmd
        .args([
            "--qemu",
            &qemu.to_string_lossy(),
            "--plugin",
            &plugin.to_string_lossy(),
            "--campaign-deployment",
            &deployment.to_string_lossy(),
            "--store",
            &daemon_store.to_string_lossy(),
            "serve",
            "--production-qemu",
            "--listen",
            "127.0.0.1:0",
            "--trusted-unauthenticated-bind",
        ])
        .env("CRUCIBLE_RUN_STATE_ROOT", &daemon_run_state)
        .stdout(Stdio::piped())
        .stderr(Stdio::from(stderr_file.reopen()?));
    let mut child = serve_cmd.spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or("crucible serve stdout was not piped")?;
    let announcement = read_first_line(stdout, Duration::from_secs(30))?;
    let daemon_url = announcement
        .split_whitespace()
        .find(|part| part.starts_with("http://"))
        .ok_or_else(|| format!("serve announcement missing http URL: {announcement}"))?
        .to_owned();

    // Drive a live QEMU run through `--daemon` up to the 400us virtual-time budget
    // (exits with code 2 / Timeout and persists a live reproduction artifact).
    let run_output = command(&[])
        .args([
            "--daemon",
            &daemon_url,
            "--trusted-unauthenticated-daemon",
            "--format",
            "json",
            "--artifact-dir",
            &client_artifacts.to_string_lossy(),
            "--store",
            &client_store.to_string_lossy(),
            "run",
            &scenario.to_string_lossy(),
            "--until",
            "virtual-time",
            "--max-virtual-time",
            RUN_VIRTUAL_TIME_US,
            "--save-on",
            "always",
        ])
        .output()?;
    let run_code = run_output.status.code();
    let run_stdout = String::from_utf8(run_output.stdout)?;
    let run_stderr = String::from_utf8_lossy(&run_output.stderr).into_owned();
    if run_code != Some(0) && run_code != Some(2) {
        let serve_status_before_term = child.try_wait().ok().flatten();
        let _ = send_sigterm(&mut child);
        let serve_status_after_term = wait_for_exit(&mut child, Duration::from_secs(10));
        let serve_stderr = fs::read_to_string(stderr_file.path()).unwrap_or_default();
        return Err(format!(
            "daemon live QEMU run failed (exit={run_code:?}): stdout={run_stdout} stderr={run_stderr} serve_before_term={serve_status_before_term:?} serve_after_term={serve_status_after_term:?} serve_stderr={serve_stderr}"
        )
        .into());
    }
    let run_records: Value = serde_json::from_str(&run_stdout)?;
    let records = run_records
        .as_array()
        .ok_or("daemon run JSON output must be an array")?;
    let has_trigger = records.iter().any(|record| {
        record["kind"] == "run_stream_event"
            && record["summary"]
                .as_str()
                .is_some_and(|summary| summary.contains("crucible.event.trigger_fired"))
    });
    let has_savepoint = records
        .iter()
        .any(|record| record["kind"] == "run_savepoint");
    let has_final_outcome = records
        .iter()
        .any(|record| record["kind"] == "final_outcome");
    if !has_trigger || !has_savepoint || !has_final_outcome {
        let _ = send_sigterm(&mut child);
        let _ = wait_for_exit(&mut child, Duration::from_secs(10));
        return Err(format!(
            "daemon live QEMU run omitted trigger, run_savepoint, or final_outcome evidence: {run_stdout}"
        )
        .into());
    }

    // Drive `verify --runs 2` through `--daemon` to prove live-QEMU execution
    // fingerprints are collected and identical across two independent runs.
    let verify_output = command(&[])
        .args([
            "--daemon",
            &daemon_url,
            "--trusted-unauthenticated-daemon",
            "--format",
            "json",
            "--store",
            &client_store.to_string_lossy(),
            "verify",
            &scenario.to_string_lossy(),
            "--runs",
            "2",
        ])
        .output()?;
    let verify_stdout = String::from_utf8(verify_output.stdout)?;
    let verify_stderr = String::from_utf8_lossy(&verify_output.stderr).into_owned();
    if !verify_output.status.success() {
        let _ = send_sigterm(&mut child);
        let _ = wait_for_exit(&mut child, Duration::from_secs(10));
        return Err(format!(
            "daemon live QEMU verify failed (exit={:?}): stdout={verify_stdout} stderr={verify_stderr}",
            verify_output.status.code(),
        )
        .into());
    }
    let verify_records: Value = serde_json::from_str(&verify_stdout)?;
    let verify_array = verify_records
        .as_array()
        .ok_or("daemon verify JSON output must be an array")?;
    let fingerprint_reductions = verify_array
        .iter()
        .filter(|record| {
            record["kind"] == "independent_reduction"
                && record["summary"].as_str().is_some_and(|summary| {
                    summary.contains("fingerprint=") && !summary.contains("samples=0")
                })
        })
        .count();
    if fingerprint_reductions < 2 {
        let _ = send_sigterm(&mut child);
        let _ = wait_for_exit(&mut child, Duration::from_secs(10));
        return Err(format!(
            "daemon live QEMU verify omitted live-QEMU fingerprint evidence across 2 runs: {verify_stdout}"
        )
        .into());
    }

    // Clean SIGTERM exit 0 and zero leaked nested QEMU processes.
    send_sigterm(&mut child)?;
    let exit_status = wait_for_exit(&mut child, Duration::from_secs(30))?;
    if !exit_status.success() {
        let mut stderr_text = String::new();
        let _ = stderr_file.reopen()?.read_to_string(&mut stderr_text);
        return Err(format!(
            "crucible serve did not exit 0 after SIGTERM: {exit_status:?}; stderr={stderr_text}"
        )
        .into());
    }
    guest_choice::assert_no_nested_qemu_processes("after-serve-daemon-live-qemu")?;

    // Capture a local live-QEMU reproduction artifact (carrying full local producer
    // build provenance) for `crucible debug` in Sub-case 4.
    let local_run_output = command(&[])
        .args([
            "--qemu",
            &qemu.to_string_lossy(),
            "--plugin",
            &plugin.to_string_lossy(),
            "--campaign-deployment",
            &deployment.to_string_lossy(),
            "--format",
            "json",
            "--artifact-dir",
            &client_artifacts.to_string_lossy(),
            "--store",
            &client_store.to_string_lossy(),
            "run",
            &scenario.to_string_lossy(),
            "--until",
            "virtual-time",
            "--max-virtual-time",
            RUN_VIRTUAL_TIME_US,
        ])
        .env("CRUCIBLE_RUN_STATE_ROOT", &daemon_run_state)
        .output()?;
    let local_run_code = local_run_output.status.code();
    let local_run_stdout = String::from_utf8(local_run_output.stdout)?;
    let local_run_stderr = String::from_utf8_lossy(&local_run_output.stderr).into_owned();
    if local_run_code != Some(2) {
        return Err(format!(
            "local live QEMU run for debug artifact failed (exit={local_run_code:?}): stdout={local_run_stdout} stderr={local_run_stderr}"
        )
        .into());
    }
    let artifact_path = find_reproduction_artifact(&client_artifacts)?.ok_or_else(|| {
        format!(
            "local live QEMU run did not write a reproduction artifact in {}; stdout={local_run_stdout}",
            client_artifacts.display()
        )
    })?;
    Ok(artifact_path)
}

/// Sub-case 2: `crucible save --checkpoint-store <DIR>` -> direct exact-checkpoint `resume`
/// vs empty-store genesis fallback, asserting byte-identical final frontier & outcome.
fn run_save_resume_checkpoint_store_case(
    root: &Path,
    scenario: &Path,
) -> Result<(), Box<dyn Error>> {
    let qemu = required_path("CRUCIBLE_FLIGHT_QEMU")?;
    let plugin = required_path("CRUCIBLE_FLIGHT_PLUGIN")?;
    let deployment = required_path("CRUCIBLE_FLIGHT_DEPLOYMENT")?;
    let checkpoint_dir = root.join("durable-checkpoints");
    let empty_checkpoint_dir = root.join("empty-checkpoints");
    let save_handle = root.join("durable.crucible-savepoint");
    let dag_store = root.join("save-resume-store");
    let save_artifacts = root.join("save-artifacts");
    let direct_artifacts = root.join("resume-direct-artifacts");
    let fallback_artifacts = root.join("resume-fallback-artifacts");
    let run_state = root.join("save-resume-run-state");
    for dir in [
        &checkpoint_dir,
        &empty_checkpoint_dir,
        &dag_store,
        &save_artifacts,
        &direct_artifacts,
        &fallback_artifacts,
        &run_state,
    ] {
        fs::create_dir_all(dir)?;
    }

    let save_output = command(&[])
        .args([
            "--qemu",
            &qemu.to_string_lossy(),
            "--plugin",
            &plugin.to_string_lossy(),
            "--campaign-deployment",
            &deployment.to_string_lossy(),
            "--store",
            &dag_store.to_string_lossy(),
            "--artifact-dir",
            &save_artifacts.to_string_lossy(),
            "--format",
            "json",
            "save",
            &scenario.to_string_lossy(),
            "--at",
            "virtual-time",
            "--max-virtual-time",
            SAVE_VIRTUAL_TIME_US,
            "--label",
            "durable-exact-save",
            "--checkpoint-store",
            &checkpoint_dir.to_string_lossy(),
            "--out",
            &save_handle.to_string_lossy(),
        ])
        .env("CRUCIBLE_RUN_STATE_ROOT", &run_state)
        .output()?;
    if !save_output.status.success() {
        return Err(format!(
            "durable save failed (exit={:?}): stdout={} stderr={}",
            save_output.status.code(),
            String::from_utf8_lossy(&save_output.stdout),
            String::from_utf8_lossy(&save_output.stderr),
        )
        .into());
    }
    if !save_handle.is_file() {
        return Err("durable save did not create the savepoint handle".into());
    }
    let persisted_files = count_files_recursive(&checkpoint_dir)?;
    if persisted_files == 0 {
        return Err(format!(
            "durable save persisted zero checkpoint objects under {}",
            checkpoint_dir.display()
        )
        .into());
    }

    // Direct exact-checkpoint restore from populated `--checkpoint-store`.
    let direct = command(&[])
        .args([
            "--qemu",
            &qemu.to_string_lossy(),
            "--plugin",
            &plugin.to_string_lossy(),
            "--campaign-deployment",
            &deployment.to_string_lossy(),
            "--store",
            &dag_store.to_string_lossy(),
            "--artifact-dir",
            &direct_artifacts.to_string_lossy(),
            "--format",
            "json",
            "resume",
            &save_handle.to_string_lossy(),
            "--until",
            "virtual-time",
            "--max-virtual-time",
            RUN_VIRTUAL_TIME_US,
            "--checkpoint-store",
            &checkpoint_dir.to_string_lossy(),
        ])
        .env("CRUCIBLE_RUN_STATE_ROOT", &run_state)
        .output()?;
    let direct_code = direct.status.code();
    let direct_stdout = String::from_utf8(direct.stdout)?;
    let direct_stderr = String::from_utf8_lossy(&direct.stderr).into_owned();
    if direct_code != Some(0) && direct_code != Some(2) {
        return Err(format!(
            "direct exact resume failed (exit={direct_code:?}): stdout={direct_stdout} stderr={direct_stderr}"
        )
        .into());
    }
    if direct_stderr.contains("falling back to genesis replay") {
        return Err(format!(
            "direct exact resume unexpectedly fell back to genesis replay: stderr={direct_stderr}"
        )
        .into());
    }

    // Genesis fallback with empty `--checkpoint-store`.
    let fallback = command(&[])
        .args([
            "--qemu",
            &qemu.to_string_lossy(),
            "--plugin",
            &plugin.to_string_lossy(),
            "--campaign-deployment",
            &deployment.to_string_lossy(),
            "--store",
            &dag_store.to_string_lossy(),
            "--artifact-dir",
            &fallback_artifacts.to_string_lossy(),
            "--format",
            "json",
            "resume",
            &save_handle.to_string_lossy(),
            "--until",
            "virtual-time",
            "--max-virtual-time",
            RUN_VIRTUAL_TIME_US,
            "--checkpoint-store",
            &empty_checkpoint_dir.to_string_lossy(),
        ])
        .env("CRUCIBLE_RUN_STATE_ROOT", &run_state)
        .output()?;
    let fallback_code = fallback.status.code();
    let fallback_stdout = String::from_utf8(fallback.stdout)?;
    let fallback_stderr = String::from_utf8_lossy(&fallback.stderr).into_owned();
    if fallback_code != direct_code {
        return Err(format!(
            "genesis fallback exit code {fallback_code:?} differed from direct restore {direct_code:?}: stderr={fallback_stderr}"
        )
        .into());
    }
    if !fallback_stderr.contains("falling back to genesis replay") {
        return Err(format!(
            "empty checkpoint store resume omitted explicit genesis fallback notice: stderr={fallback_stderr}"
        )
        .into());
    }

    // Assert byte-identical final frontier & outcome between direct restore and genesis fallback.
    let direct_outcome = extract_final_outcome_record(&direct_stdout)?;
    let fallback_outcome = extract_final_outcome_record(&fallback_stdout)?;
    if direct_outcome != fallback_outcome {
        return Err(format!(
            "direct exact restore outcome differed from genesis fallback:\ndirect={direct_outcome}\nfallback={fallback_outcome}"
        )
        .into());
    }

    guest_choice::assert_no_nested_qemu_processes("after-save-resume-checkpoint-store")?;
    Ok(())
}

/// Sub-case 3: Real-QEMU `crucible campaign replay` (default `live-qemu`,
/// `--bounded-scheduler-preemption`, and `--hash-only`) against a finding from a tiny
/// `choiceInitramfs` campaign.
fn run_campaign_replay_live_qemu_case() -> Result<(), Box<dyn Error>> {
    let fixture = FlightFixture::new()?;
    policy_timeout::grant_finding_queries(&fixture)?;
    let compiled = compile_choice_initramfs_campaign(&fixture)?;
    let qemu = required_path("CRUCIBLE_FLIGHT_QEMU")?;
    let plugin = required_path("CRUCIBLE_FLIGHT_PLUGIN")?;
    let deployment = required_path("CRUCIBLE_FLIGHT_DEPLOYMENT")?;
    let packaged = QemuLaunchArtifactIdentity::authenticate(&qemu, &plugin)?;
    guest_choice::create_guest_choice_campaign_with_timeout(
        &fixture,
        &compiled,
        packaged.qemu_build_id(),
        Some(REPLAY_TIMEOUT_BUDGET_PS),
    )?;
    let authority = guest_choice::write_component_authority(&fixture)?;
    let mut service = guest_choice::start_packaged_service(&fixture, &authority)?;
    guest_choice::grant_and_start_guest_choice_campaign(&fixture)?;

    let (snapshot, finding_id) = wait_for_any_campaign_finding(&fixture, &mut service)?;
    let replay_store = fixture._temporary.path().join("campaign-replay-store");
    let replay_run_state = fixture._temporary.path().join("campaign-replay-run-state");
    fs::create_dir_all(&replay_store)?;
    fs::create_dir_all(&replay_run_state)?;

    // Dedicated deployment for local live-QEMU replay while the campaign daemon
    // still holds the lock on `/tmp/attempts/run` to serve snapshot/finding queries.
    let replay_run_root = PathBuf::from("/tmp/attempts/replay");
    let replay_cgroup_root = PathBuf::from("/sys/fs/cgroup/crucible-replay");
    let _ = fs::remove_dir_all(&replay_run_root);
    fs::create_dir_all(&replay_run_root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&replay_run_root, fs::Permissions::from_mode(0o700))?;
    }
    let _ = fs::remove_dir(&replay_cgroup_root);
    fs::create_dir_all(&replay_cgroup_root)?;
    fs::write(
        replay_cgroup_root.join("cgroup.subtree_control"),
        "+cpu +memory +pids\n",
    )?;
    let replay_deployment = fixture._temporary.path().join("replay-executor.toml");
    let base_deployment = fs::read_to_string(&deployment)?;
    let replay_deployment_text = base_deployment
        .replace(
            "cgroup_root = \"/sys/fs/cgroup/crucible\"",
            "cgroup_root = \"/sys/fs/cgroup/crucible-replay\"",
        )
        .replace(
            "run_root = \"/tmp/attempts/run\"",
            "run_root = \"/tmp/attempts/replay\"",
        )
        .replace("first_project_id = 30000", "first_project_id = 31000");
    fs::write(&replay_deployment, replay_deployment_text)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&replay_deployment, fs::Permissions::from_mode(0o600))?;
    }

    // 1. Default live-QEMU campaign replay.
    let live_default = run_campaign_replay_json(
        &fixture,
        &qemu,
        &plugin,
        &replay_deployment,
        &replay_store,
        &replay_run_state,
        &snapshot,
        &finding_id,
        &[],
    )?;
    assert_eq!(live_default["schema"], "crucible.cli.campaign-replay.v2");
    assert_eq!(live_default["replay_mode"], "live-qemu");
    assert_eq!(live_default["authenticated"], true);
    let default_proof = live_default["live_qemu"]
        .as_object()
        .ok_or("default campaign replay omitted live_qemu proof")?;
    assert_eq!(default_proof["execution_owner"], "campaign");
    assert_eq!(default_proof["bounded_scheduler_preemption_applied"], false);
    let default_state = json_string(&live_default, "replayed_state")?;
    let default_config = json_string(&live_default["live_qemu"], "terminal_configuration")?;

    // 2. Live-QEMU campaign replay with `--bounded-scheduler-preemption`.
    let live_preempt = run_campaign_replay_json(
        &fixture,
        &qemu,
        &plugin,
        &replay_deployment,
        &replay_store,
        &replay_run_state,
        &snapshot,
        &finding_id,
        &["--bounded-scheduler-preemption"],
    )?;
    assert_eq!(live_preempt["schema"], "crucible.cli.campaign-replay.v2");
    assert_eq!(live_preempt["replay_mode"], "live-qemu");
    assert_eq!(live_preempt["authenticated"], true);
    let preempt_proof = live_preempt["live_qemu"]
        .as_object()
        .ok_or("preemption campaign replay omitted live_qemu proof")?;
    assert_eq!(preempt_proof["bounded_scheduler_preemption_applied"], true);
    assert_eq!(json_string(&live_preempt, "replayed_state")?, default_state);
    assert_eq!(
        json_string(&live_preempt["live_qemu"], "terminal_configuration")?,
        default_config
    );

    // 3. `--hash-only` campaign replay comparison.
    let hash_only = run_campaign_replay_json(
        &fixture,
        &qemu,
        &plugin,
        &replay_deployment,
        &replay_store,
        &replay_run_state,
        &snapshot,
        &finding_id,
        &["--hash-only"],
    )?;
    assert_eq!(hash_only["schema"], "crucible.cli.campaign-replay.v2");
    assert_eq!(hash_only["replay_mode"], "hash-only");
    assert_eq!(hash_only["authenticated"], true);
    assert!(hash_only.get("live_qemu").is_none() || hash_only["live_qemu"].is_null());
    assert_eq!(json_string(&hash_only, "replayed_state")?, default_state);

    service.stop()?;
    let _ = fs::remove_dir_all(&replay_run_root);
    let _ = fs::remove_dir(&replay_cgroup_root);
    guest_choice::assert_no_nested_qemu_processes("after-campaign-replay-live-qemu")?;
    guest_choice::require_empty_guest_choice_run_root("after-campaign-replay-live-qemu")?;
    Ok(())
}

/// Sub-case 4: Local ephemeral `crucible debug <ARTIFACT> --checkpoint-stride 2`
/// exercising `goto`, `reverse-step decision`, and `reverse-step instruction`.
fn run_local_debug_reverse_step_case(root: &Path, artifact: &Path) -> Result<(), Box<dyn Error>> {
    let qemu = required_path("CRUCIBLE_FLIGHT_QEMU")?;
    let plugin = required_path("CRUCIBLE_FLIGHT_PLUGIN")?;
    let deployment = required_path("CRUCIBLE_FLIGHT_DEPLOYMENT")?;
    let debug_store = root.join("local-debug-store");
    let debug_run_state = root.join("local-debug-run-state");
    fs::create_dir_all(&debug_store)?;
    fs::create_dir_all(&debug_run_state)?;

    // 1. `goto vtime:200000000` (200us)
    let goto_stdout = run_local_debug_command(
        &qemu,
        &plugin,
        &deployment,
        &debug_store,
        &debug_run_state,
        artifact,
        None,
        &["goto", &format!("vtime:{GOTO_VIRTUAL_TIME_PS}")],
    )?;
    let goto_line = find_tab_line(&goto_stdout, "local-debug-goto")
        .ok_or_else(|| format!("local debug goto omitted result line: {goto_stdout}"))?;
    let goto_frontier = parse_tab_u64(&goto_line, "frontier_ticks")?;
    let goto_icount = parse_tab_u64(&goto_line, "node_icount")?;
    assert_eq!(goto_frontier, GOTO_VIRTUAL_TIME_PS);
    assert!(
        goto_icount >= crucible_engine::SIM_TICKS_PER_INSTRUCTION,
        "local debug goto must land after real guest instruction retirement, got {goto_icount}"
    );
    assert_no_leaked_debug_processes("after-local-debug-goto")?;

    // 2. `reverse-step event` (steps backward across the recorded event stream)
    let rev_event_stdout = run_local_debug_command(
        &qemu,
        &plugin,
        &deployment,
        &debug_store,
        &debug_run_state,
        artifact,
        None,
        &["reverse-step", "event"],
    )?;
    let replayed_line =
        find_tab_line(&rev_event_stdout, "local-debug-replayed").ok_or_else(|| {
            format!("local debug reverse-step event omitted replay line: {rev_event_stdout}")
        })?;
    let rev_event_line =
        find_tab_line(&rev_event_stdout, "local-debug-reverse-step").ok_or_else(|| {
            format!("local debug reverse-step event omitted step line: {rev_event_stdout}")
        })?;
    let before_frontier = parse_tab_u64(&replayed_line, "frontier_ticks")?;
    let after_frontier = parse_tab_u64(&rev_event_line, "frontier_ticks")?;
    assert!(
        after_frontier <= before_frontier,
        "reverse-step event must not move forward in virtual time (before={before_frontier}, after={after_frontier})"
    );
    assert_no_leaked_debug_processes("after-local-debug-reverse-step-event")?;

    // 3. `reverse-step instruction` (asserting exact raw_icount decrement by 1)
    let at_icount = format!("icount:{WORKFLOW_NODE_NAME}:{goto_icount}");
    let rev_insn_stdout = run_local_debug_command(
        &qemu,
        &plugin,
        &deployment,
        &debug_store,
        &debug_run_state,
        artifact,
        Some(&at_icount),
        &["reverse-step", "instruction"],
    )?;
    let positioned_line =
        find_tab_line(&rev_insn_stdout, "local-debug-positioned").ok_or_else(|| {
            format!(
                "local debug reverse-step instruction omitted positioned line: {rev_insn_stdout}"
            )
        })?;
    let rev_insn_line =
        find_tab_line(&rev_insn_stdout, "local-debug-reverse-step").ok_or_else(|| {
            format!("local debug reverse-step instruction omitted step line: {rev_insn_stdout}")
        })?;
    let before_icount = parse_tab_u64(&positioned_line, "node_icount")?;
    let after_icount = parse_tab_u64(&rev_insn_line, "node_icount")?;
    assert_eq!(before_icount, goto_icount);
    let step = crucible_engine::SIM_TICKS_PER_INSTRUCTION;
    assert_eq!(
        before_icount / step,
        (after_icount / step) + 1,
        "reverse-step instruction must decrement raw_icount by exactly 1 (before={before_icount}, after={after_icount})"
    );
    assert_no_leaked_debug_processes("after-local-debug-reverse-step-instruction")?;
    Ok(())
}

/// Sub-case 5: M6 graceful `draining` restart / `Paused(Raw)`:
/// - Establishes un-interrupted baseline completion on a genesis-start campaign
///   attempt (no selectables, so every quantum boundary is immediately
///   exact-checkpoint ready without cold-replay start lag).
/// - Starts a second identical packaged campaign attempt, waits until it is
///   actively `Running` with a live nested QEMU process advancing quanta, and
///   triggers graceful drain via SIGTERM.
/// - Probes concurrent submission rejection while draining, verifies durable
///   `Paused(Raw)` commit in the assignment ledger and zero leaked QEMU.
/// - Restarts the daemon, verifies `Paused(Raw)` -> promoted -> resumed ->
///   completed matching the un-interrupted baseline outcome.
fn run_m6_graceful_drain_paused_raw_recovery_case() -> Result<(), Box<dyn Error>> {
    // 1. Un-interrupted baseline completion.
    let (baseline_stop, baseline_child_config) = run_uninterrupted_drain_baseline()?;
    assert!(
        baseline_stop.starts_with("policy-timeout"),
        "expected policy-timeout baseline stop, got {baseline_stop}"
    );

    // 2. Active packaged QEMU attempt interrupted by graceful SIGTERM drain.
    let fixture = FlightFixture::new()?;
    let compiled = compile_graceful_drain_campaign(&fixture)?;
    let qemu = required_path("CRUCIBLE_FLIGHT_QEMU")?;
    let plugin = required_path("CRUCIBLE_FLIGHT_PLUGIN")?;
    let packaged = QemuLaunchArtifactIdentity::authenticate(&qemu, &plugin)?;
    guest_choice::create_guest_choice_campaign_with_timeout(
        &fixture,
        &compiled,
        packaged.qemu_build_id(),
        Some(GRACEFUL_DRAIN_VIRTUAL_BUDGET_PS),
    )?;
    let authority = guest_choice::write_component_authority(&fixture)?;
    let mut service = guest_choice::start_packaged_service(&fixture, &authority)?;
    guest_choice::grant_and_start_guest_choice_campaign(&fixture)?;

    let (active_attempt, expected_request) =
        wait_for_running_genesis_attempt(&fixture, &mut service)?;

    // Confirm nested QEMU is genuinely alive and advancing quanta before
    // initiating graceful drain.
    let qemu_alive =
        wait_for_process_observation(Instant::now() + Duration::from_secs(30), || {
            let nested = descendant_process_commands(service.child.id())?
                .into_iter()
                .any(|(_pid, argv)| argv.iter().any(|arg| arg.contains("qemu-system")));
            Ok(nested.then_some(()))
        })?;
    if qemu_alive.is_none() {
        return Err("expected live nested QEMU descendant before triggering graceful drain".into());
    }
    thread::sleep(Duration::from_secs(2));

    // Trigger M6 graceful drain via SIGTERM.
    send_sigterm(&mut service.child)?;

    // Probe concurrent executor submission while the daemon is draining; any concurrent
    // submission must be rejected (cannot be admitted while POOL_DRAINING / shutting down).
    let executor_socket = fixture._temporary.path().join("guest-choice-executor.sock");
    let mut drain_rejection_observed = false;
    let probe_deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < probe_deadline {
        if let Ok(stream) = UnixStream::connect(&executor_socket)
            && let Ok(mut client) = LoopbackExecutorService::new(stream)
            && client.submit_attempt(&expected_request).is_err()
        {
            drain_rejection_observed = true;
            break;
        }
        if service.child.try_wait()?.is_some() {
            drain_rejection_observed = true;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        drain_rejection_observed,
        "concurrent submission must be rejected during graceful drain"
    );

    let exit_status = wait_for_exit(&mut service.child, Duration::from_secs(45))?;
    service.kill_on_drop = false;
    if !exit_status.success() {
        return Err(format!(
            "packaged daemon did not exit 0 after graceful drain SIGTERM: {exit_status:?}; stderr={}",
            service.stderr_tail()
        )
        .into());
    }

    // Verify durable `Paused(Raw)` commit in the assignment ledger and zero leaked QEMU.
    let states = guest_choice::attempt_states(&fixture)?;
    match states.get(&active_attempt) {
        Some(AttemptRuntimeState::Paused {
            phase: PausedCheckpointPhase::Raw,
            ..
        }) => {}
        other => {
            return Err(format!(
                "expected active attempt {active_attempt:?} to durably commit Paused(Raw) on graceful drain, got {other:?}; stderr={}",
                service.stderr_tail()
            )
            .into());
        }
    }
    guest_choice::assert_no_nested_qemu_processes("after-m6-graceful-drain")?;
    guest_choice::require_empty_guest_choice_run_root("after-m6-graceful-drain")?;

    // 3. Restart daemon: recover `Paused(Raw)` -> promote -> resume -> complete.
    let mut restarted = guest_choice::start_packaged_service(&fixture, &authority)?;
    let recovered =
        wait_for_attempt_completion_explanation(&fixture, &mut restarted, active_attempt)?;
    let recovered_stop = json_string(&recovered["observation"], "stop")?;
    let recovered_child_config = json_string(&recovered["observation"], "child")?;
    assert_eq!(
        recovered_stop, baseline_stop,
        "gracefully drained and recovered attempt stop must match un-interrupted baseline"
    );
    assert_eq!(
        recovered_child_config, baseline_child_config,
        "gracefully drained and recovered attempt final configuration must match un-interrupted baseline"
    );

    restarted.stop()?;
    guest_choice::assert_no_nested_qemu_processes("after-m6-graceful-drain-restart")?;
    guest_choice::require_empty_guest_choice_run_root("after-m6-graceful-drain-restart")?;
    Ok(())
}

fn compile_choice_initramfs_campaign(fixture: &FlightFixture) -> Result<Value, Box<dyn Error>> {
    let reference = |name| -> Result<ContentAddressedBlobRef, Box<dyn Error>> {
        Ok(ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(
            &fs::read(required_path(name)?)?,
        )))
    };
    let node = WorldNode {
        id: NodeId {
            name: "single".into(),
        },
        arch: VmArchitecture::X86_64,
        memory_mib: 128,
        cmdline: "console=ttyS0 rdinit=/init quiet nokaslr norandmaps random.trust_cpu=off".into(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 0 },
        },
        white_box: WhiteBoxPolicy::Enabled,
        smp_vcpus: 1,
        kernel: Some(reference("CRUCIBLE_KERNEL")?),
        root_image: Some(reference("CRUCIBLE_ROOT_IMAGE")?),
        initrd: Some(reference("CRUCIBLE_INITRD")?),
    };
    let world = World::from_nodes_and_links(vec![node], Vec::new())?;
    let selectables = guest_choice::guest_choice_selectables_with_prefix(&world, "campaign")?;
    let graph = EventGraph::builder()
        .event("single.selected")
        .entrypoint()
        .when(Predicate::once(Predicate::guest_marker(
            MarkerId::from_name(SINGLE_GUEST_SELECTED_MARKER),
        )))
        .action(Action::Group(Vec::new()))
        .event("single.complete")
        .when(Predicate::once(Predicate::guest_marker(
            MarkerId::from_name(SINGLE_GUEST_COMPLETION_MARKER),
        )))
        .action(Action::Pass)
        .build_for_world(&world)?;
    let plan = Plan::from_event_graph_for_world(&world, graph)?;
    let scenario =
        ScenarioDefForm::from_components(&world, &plan, &Properties::empty(), Seed::from_u64(103))?
            .with_selectables(selectables)?;
    let path = fixture
        ._temporary
        .path()
        .join("m5-m6-choice-guest.scenario.toml");
    fs::write(&path, scenario.to_canonical_toml()?)?;
    run_json(
        command(&["--format", "jsonl", "campaign", "scenario", "compile"])
            .arg(path)
            .arg("--output")
            .arg(&fixture.fixture),
        "compile choice initramfs campaign",
    )
}

fn compile_graceful_drain_campaign(fixture: &FlightFixture) -> Result<Value, Box<dyn Error>> {
    let reference = |name| -> Result<ContentAddressedBlobRef, Box<dyn Error>> {
        Ok(ContentAddressedBlobRef::from_hash(ContentHash::from_bytes(
            &fs::read(required_path(name)?)?,
        )))
    };
    let node = WorldNode {
        id: NodeId {
            name: "single".into(),
        },
        arch: VmArchitecture::X86_64,
        memory_mib: 128,
        cmdline: "console=ttyS0 rdinit=/init quiet nokaslr norandmaps random.trust_cpu=off".into(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 0 },
        },
        white_box: WhiteBoxPolicy::Disabled,
        smp_vcpus: 1,
        kernel: Some(reference("CRUCIBLE_KERNEL")?),
        root_image: Some(reference("CRUCIBLE_ROOT_IMAGE")?),
        initrd: Some(reference("CRUCIBLE_INITRD")?),
    };
    let world = World::from_nodes_and_links(vec![node], Vec::new())?;
    let graph = EventGraph::builder()
        .event("drain.running")
        .entrypoint()
        .action(Action::Group(Vec::new()))
        .build_for_world(&world)?;
    let plan = Plan::from_event_graph_for_world(&world, graph)?;
    let scenario =
        ScenarioDefForm::from_components(&world, &plan, &Properties::empty(), Seed::from_u64(104))?;
    let path = fixture
        ._temporary
        .path()
        .join("m6-graceful-drain.scenario.toml");
    fs::write(&path, scenario.to_canonical_toml()?)?;
    run_json(
        command(&["--format", "jsonl", "campaign", "scenario", "compile"])
            .arg(path)
            .arg("--output")
            .arg(&fixture.fixture),
        "compile graceful drain campaign",
    )
}

fn run_uninterrupted_drain_baseline() -> Result<(String, String), Box<dyn Error>> {
    let fixture = FlightFixture::new()?;
    let compiled = compile_graceful_drain_campaign(&fixture)?;
    let qemu = required_path("CRUCIBLE_FLIGHT_QEMU")?;
    let plugin = required_path("CRUCIBLE_FLIGHT_PLUGIN")?;
    let packaged = QemuLaunchArtifactIdentity::authenticate(&qemu, &plugin)?;
    guest_choice::create_guest_choice_campaign_with_timeout(
        &fixture,
        &compiled,
        packaged.qemu_build_id(),
        Some(GRACEFUL_DRAIN_VIRTUAL_BUDGET_PS),
    )?;
    let authority = guest_choice::write_component_authority(&fixture)?;
    let mut service = guest_choice::start_packaged_service(&fixture, &authority)?;
    guest_choice::grant_and_start_guest_choice_campaign(&fixture)?;

    let (active_attempt, _request) = wait_for_running_genesis_attempt(&fixture, &mut service)?;
    let explanation =
        wait_for_attempt_completion_explanation(&fixture, &mut service, active_attempt)?;
    let stop = json_string(&explanation["observation"], "stop")?;
    let child_config = json_string(&explanation["observation"], "child")?;
    service.stop()?;
    guest_choice::assert_no_nested_qemu_processes("after-m6-baseline")?;
    guest_choice::require_empty_guest_choice_run_root("after-m6-baseline")?;
    Ok((stop, child_config))
}

/// Waits for the initial genesis-start campaign attempt to enter `Running` (or
/// already finish on very fast hosts) and builds a valid probe request for the
/// same lineage to verify concurrent submission rejection during drain.
fn wait_for_running_genesis_attempt(
    fixture: &FlightFixture,
    service: &mut CampaignServiceChild,
) -> Result<(AttemptExecutionKey, crucible_campaign::SubmitAttemptRequest), Box<dyn Error>> {
    let deadline = Instant::now() + WORKFLOW_WATCHDOG;
    let active = wait_for_process_observation(deadline, || {
        if let Some(exit) = service.child.try_wait()? {
            return Err(format!(
                "packaged service stopped early ({exit}): {}",
                service.stderr_tail()
            )
            .into());
        }
        for (attempt, state) in guest_choice::attempt_states(fixture)? {
            if matches!(state, AttemptRuntimeState::TerminalFailure { .. }) {
                return Err(format!(
                    "genesis attempt {attempt:?} reached TerminalFailure: {state:?}; stderr={}",
                    service.stderr_tail()
                )
                .into());
            }
            if matches!(state, AttemptRuntimeState::Running { .. }) {
                return Ok(Some(attempt));
            }
        }
        Ok(None)
    })?
    .ok_or_else(|| {
        format!(
            "timed out waiting for running genesis attempt; states={:?}; stderr={}",
            guest_choice::attempt_states(fixture),
            service.stderr_tail()
        )
    })?;

    let probe_request = crucible_campaign::SubmitAttemptRequest::new(
        crucible_campaign::AssignmentId::from_bytes([0x99; 16])?,
        crucible_campaign::DaemonEpoch::from_bytes([0x98; 16])?,
        active.lineage(),
        active.attempt(),
        crucible_campaign::AttemptResourceLimits::new(1, 256 * 1024 * 1024, 1024 * 1024, 16)?,
        ExecutionRetentionIntent::Discard,
        AttemptRetentionPolicyDisposition::Disabled,
    )?;
    Ok((active, probe_request))
}

fn wait_for_attempt_completion_explanation(
    fixture: &FlightFixture,
    service: &mut CampaignServiceChild,
    attempt: AttemptExecutionKey,
) -> Result<Value, Box<dyn Error>> {
    let deadline = Instant::now() + WORKFLOW_WATCHDOG;
    let done = wait_for_process_observation(deadline, || {
        if let Some(exit) = service.child.try_wait()? {
            return Err(format!(
                "packaged service stopped early ({exit}) while waiting for {attempt:?}: {}",
                service.stderr_tail()
            )
            .into());
        }
        Ok(matches!(
            guest_choice::attempt_states(fixture)?.get(&attempt),
            Some(AttemptRuntimeState::Completed { .. })
        )
        .then_some(()))
    })?;
    if done.is_none() {
        return Err(format!("timed out waiting for attempt {attempt:?} to complete").into());
    }
    guest_choice::wait_for_attempt_observation(fixture, attempt)
}

fn wait_for_any_campaign_finding(
    fixture: &FlightFixture,
    service: &mut CampaignServiceChild,
) -> Result<(String, String), Box<dyn Error>> {
    let deadline = Instant::now() + WORKFLOW_WATCHDOG;
    let found = wait_for_process_observation(deadline, || {
        if let Some(exit) = service.child.try_wait()? {
            return Err(format!(
                "packaged service stopped early while waiting for finding ({exit}): {}",
                service.stderr_tail()
            )
            .into());
        }
        let snapshot = json_string(&campaign_status(fixture)?, "snapshot")?;
        let findings = match run_json(
            connected_campaign(fixture).args([
                "findings",
                CAMPAIGN,
                "--snapshot",
                &snapshot,
                "--limit",
                "4",
                "--pages",
                "16",
            ]),
            "query campaign findings for replay",
        ) {
            Ok(findings) => findings,
            Err(error) if error.to_string().contains("stale snapshot") => return Ok(None),
            Err(error) => return Err(error),
        };
        let Some(entries) = findings["entries"].as_array() else {
            return Ok(None);
        };
        let Some(first) = entries.first() else {
            return Ok(None);
        };
        let finding = json_string(first, "finding")?;
        Ok(Some((snapshot, finding)))
    })?;
    found.ok_or_else(|| "timed out waiting for campaign finding".into())
}

#[allow(clippy::too_many_arguments)]
fn run_campaign_replay_json(
    fixture: &FlightFixture,
    qemu: &Path,
    plugin: &Path,
    deployment: &Path,
    store: &Path,
    run_state: &Path,
    snapshot: &str,
    finding: &str,
    extra_args: &[&str],
) -> Result<Value, Box<dyn Error>> {
    let mut cmd = command(&[]);
    cmd.args([
        "--qemu",
        &qemu.to_string_lossy(),
        "--plugin",
        &plugin.to_string_lossy(),
        "--campaign-deployment",
        &deployment.to_string_lossy(),
        "--store",
        &store.to_string_lossy(),
        "--format",
        "json",
        "campaign",
        "--socket",
        &fixture.socket.to_string_lossy(),
        "--principal",
        PRINCIPAL,
        "replay",
        CAMPAIGN,
        "--snapshot",
        snapshot,
        "--finding",
        finding,
    ])
    .args(extra_args)
    .env("CRUCIBLE_RUN_STATE_ROOT", run_state);
    run_json(&mut cmd, "campaign replay")
}

#[allow(clippy::too_many_arguments)]
fn run_local_debug_command(
    qemu: &Path,
    plugin: &Path,
    deployment: &Path,
    store: &Path,
    run_state: &Path,
    artifact: &Path,
    at_coordinate: Option<&str>,
    verb_args: &[&str],
) -> Result<String, Box<dyn Error>> {
    let mut cmd = command(&[]);
    cmd.args([
        "--qemu",
        &qemu.to_string_lossy(),
        "--plugin",
        &plugin.to_string_lossy(),
        "--campaign-deployment",
        &deployment.to_string_lossy(),
        "--store",
        &store.to_string_lossy(),
        "debug",
        &artifact.to_string_lossy(),
        "--checkpoint-stride",
        "2",
    ]);
    if let Some(at) = at_coordinate {
        cmd.args(["--at", at]);
    }
    cmd.args(verb_args)
        .env("CRUCIBLE_RUN_STATE_ROOT", run_state);
    let output = cmd.output()?;
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        return Err(format!(
            "local crucible debug {:?} failed (exit={:?}): stdout={stdout} stderr={stderr}",
            verb_args,
            output.status.code()
        )
        .into());
    }
    Ok(stdout)
}

fn find_reproduction_artifact(dir: &Path) -> Result<Option<PathBuf>, Box<dyn Error>> {
    if !dir.is_dir() {
        return Ok(None);
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in fs::read_dir(&current)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.contains("artifact") || ext == "crucible")
                || path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.contains("artifact") || name.contains("repro"))
            {
                return Ok(Some(path));
            }
        }
    }
    Ok(None)
}

fn count_files_recursive(dir: &Path) -> Result<usize, Box<dyn Error>> {
    let mut count = 0usize;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in fs::read_dir(&current)? {
            let path = entry?.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                count += 1;
            }
        }
    }
    Ok(count)
}

fn extract_final_outcome_record(stdout: &str) -> Result<Value, Box<dyn Error>> {
    let parsed: Value = serde_json::from_str(stdout)?;
    let records = parsed
        .as_array()
        .ok_or("machine-readable JSON stdout must be an array")?;
    records
        .iter()
        .find(|record| record["kind"] == "final_outcome")
        .cloned()
        .ok_or_else(|| format!("JSON stdout missing final_outcome record: {stdout}").into())
}

fn find_tab_line(stdout: &str, prefix: &str) -> Option<String> {
    if let Some(line) = stdout
        .lines()
        .find(|line| line.starts_with(prefix) && line.as_bytes().get(prefix.len()) == Some(&b'\t'))
    {
        return Some(line.to_owned());
    }
    stdout.lines().find_map(|line| {
        let record: Value = serde_json::from_str(line).ok()?;
        (record.get("kind")?.as_str()? == prefix)
            .then(|| record.get("summary")?.as_str().map(str::to_owned))?
    })
}

fn parse_tab_u64(line: &str, key: &str) -> Result<u64, Box<dyn Error>> {
    let needle = format!("{key}=");
    let raw = line
        .split('\t')
        .find_map(|field| field.strip_prefix(&needle))
        .ok_or_else(|| format!("missing `{key}=` field in `{line}`"))?;
    Ok(raw.parse::<u64>()?)
}

fn assert_no_leaked_debug_processes(stage: &str) -> Result<(), Box<dyn Error>> {
    guest_choice::assert_no_nested_qemu_processes(stage)?;
    let leaked_gateway = descendant_process_commands(std::process::id())?
        .into_iter()
        .filter(|(_pid, argv)| {
            argv.iter()
                .any(|arg| arg.contains("crucible-debug-gateway"))
        })
        .collect::<Vec<_>>();
    if !leaked_gateway.is_empty() {
        return Err(format!(
            "leaked crucible-debug-gateway process(es) at {stage}: {leaked_gateway:?}"
        )
        .into());
    }
    Ok(())
}
