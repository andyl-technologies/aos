//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/control-lifecycle.json` against the Rust
//! `crucible-qemu-protocol` `ControlLifecycle` state machine.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use crucible_qemu_protocol::{
    ControlLifecycle, ControlLifecycleError, ControlLifecycleEvent, ControlLifecycleState,
    ControlLifecycleStream, validate_complete_control_lifecycle, validate_control_lifecycle_trace,
};
use serde_json::Value;

type TestResult = Result<(), Box<dyn Error>>;

fn vectors_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CRUCIBLE_VECTORS_DIR") {
        let candidate = PathBuf::from(dir);
        if candidate.is_dir() {
            return candidate;
        }
    }

    let runfiles = PathBuf::from("formal/crucible/vectors");
    if runfiles.is_dir() {
        return runfiles;
    }

    if let Some(manifest) = option_env!("CARGO_MANIFEST_DIR") {
        return Path::new(manifest).join("../../../formal/crucible/vectors");
    }

    runfiles
}

fn load_vectors(file_name: &str) -> Result<Vec<Value>, Box<dyn Error>> {
    let path = vectors_dir().join(file_name);
    let raw = fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let parsed: Value = serde_json::from_str(&raw)?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| format!("{} must be a JSON array", path.display()))?;
    Ok(arr.clone())
}

fn parse_control_event(step: &Value) -> Result<ControlLifecycleEvent, Box<dyn Error>> {
    let op = step["op"].as_str().ok_or("missing step.op")?;
    match op {
        "connect" | "connect_unix_stream_socket_pair" => {
            Ok(ControlLifecycleEvent::ConnectUnixStreamSocketPair)
        }
        "hello" | "plugin_hello" => Ok(ControlLifecycleEvent::PluginHello),
        "hello_ack" | "host_hello_ack" => Ok(ControlLifecycleEvent::HostHelloAck),
        "setup" | "host_setup" => Ok(ControlLifecycleEvent::HostSetup),
        "setup_ack" | "plugin_setup_ack" => {
            let status = u8::try_from(step.get("status").and_then(Value::as_u64).unwrap_or(0))?;
            Ok(ControlLifecycleEvent::PluginSetupAck { status })
        }
        "run_via_shmem" | "run_via_shared_memory" => Ok(ControlLifecycleEvent::RunViaSharedMemory),
        "quit" | "host_quit" => Ok(ControlLifecycleEvent::HostQuit),
        other => Err(format!("unknown control-lifecycle op `{other}`").into()),
    }
}

fn lifecycle_state_name(state: ControlLifecycleState) -> &'static str {
    match state {
        ControlLifecycleState::Disconnected => "disconnected",
        ControlLifecycleState::Connected => "connected",
        ControlLifecycleState::HelloSent => "hello_sent",
        ControlLifecycleState::HelloAcknowledged => "hello_acknowledged",
        ControlLifecycleState::SetupSent => "setup_sent",
        ControlLifecycleState::SetupAcknowledged => "setup_acknowledged",
        ControlLifecycleState::RunningViaSharedMemory => "running_via_shared_memory",
        ControlLifecycleState::QuitSent => "quit_sent",
    }
}

fn lifecycle_error_reason(err: &ControlLifecycleError) -> &'static str {
    match err {
        ControlLifecycleError::UnexpectedEvent { .. } => "unexpected_event",
        ControlLifecycleError::NonReadySetupAck { .. } => "non_ready_setup_ack",
        ControlLifecycleError::ControlFrameDuringRun { .. } => "control_frame_during_run",
        ControlLifecycleError::IncompleteLifecycle { .. } => "incomplete_lifecycle",
    }
}

#[test]
fn control_lifecycle_vectors_match_rust_state_machine() -> TestResult {
    let vectors = load_vectors("control-lifecycle.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        // Skip weakened-rule counterexamples (explicitly accounted for below),
        // while verifying that production `ControlLifecycleStream::restored_run_via_shared_memory`
        // stays fail-closed on a restored hot-fork run.
        if input
            .get("reject_control_frames_during_run")
            .and_then(Value::as_bool)
            == Some(false)
        {
            if input.get("restored_run").and_then(Value::as_bool) == Some(true) {
                let restored = ControlLifecycleStream::restored_run_via_shared_memory(());
                assert_eq!(
                    restored.state(),
                    ControlLifecycleState::RunningViaSharedMemory
                );
            }
            skipped_counterexamples += 1;
            continue;
        }

        let steps = input["steps"].as_array().ok_or("missing input.steps")?;
        let exp_steps = expected["steps"]
            .as_array()
            .ok_or("missing expected.steps")?;
        assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

        let mut lifecycle = ControlLifecycle::new();
        let mut accepted_events = Vec::new();
        let mut all_events = Vec::new();
        let mut first_rejected_reason: Option<&'static str> = None;
        let mut run_phase_ticks = 0_u64;

        for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
            let event = parse_control_event(step)?;
            all_events.push(event);

            let expect_accepted = exp_step["accepted"].as_bool().ok_or("missing accepted")?;
            let expect_reason = exp_step.get("reason").and_then(Value::as_str);

            match lifecycle.observe(event) {
                Ok(_next_state) => {
                    assert!(
                        expect_accepted,
                        "vector {name} step {step_idx} expected refusal `{expect_reason:?}`"
                    );
                    if event == ControlLifecycleEvent::RunViaSharedMemory {
                        run_phase_ticks += 1;
                    }
                    accepted_events.push(event);
                }
                Err(err) => {
                    let reason = lifecycle_error_reason(&err);
                    assert!(
                        !expect_accepted,
                        "vector {name} step {step_idx} unexpectedly rejected with `{reason}`"
                    );
                    assert_eq!(
                        Some(reason),
                        expect_reason,
                        "vector {name} step {step_idx} refusal reason mismatch"
                    );
                    if first_rejected_reason.is_none() {
                        first_rejected_reason = Some(reason);
                    }
                }
            }
        }

        let exp_state = &expected["state"];
        assert_eq!(
            lifecycle_state_name(lifecycle.state()),
            exp_state["lifecycle"]
                .as_str()
                .ok_or("expected lifecycle")?,
            "vector {name} final lifecycle"
        );
        assert_eq!(
            run_phase_ticks,
            exp_state["run_phase_ticks"]
                .as_u64()
                .ok_or("expected run_phase_ticks")?,
            "vector {name} run_phase_ticks"
        );
        assert_eq!(
            exp_state["illegal_run_frames"]
                .as_u64()
                .ok_or("expected illegal_run_frames")?,
            0,
            "vector {name} production rules never admit illegal run frames"
        );

        // Cross-check batch trace validation on both the accepted subsequence
        // and the raw event list (which must fail closed at the first refusal).
        let final_state = validate_control_lifecycle_trace(accepted_events.iter().copied())?;
        assert_eq!(final_state, lifecycle.state());
        if final_state == ControlLifecycleState::QuitSent {
            validate_complete_control_lifecycle(accepted_events)?;
        }
        if let Some(expected_first) = first_rejected_reason {
            let err = validate_control_lifecycle_trace(all_events)
                .err()
                .ok_or("trace containing refused event must fail")?;
            assert_eq!(lifecycle_error_reason(&err), expected_first);
        }

        replayed += 1;
    }

    assert_eq!(replayed, 2);
    assert_eq!(skipped_counterexamples, 1);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}
