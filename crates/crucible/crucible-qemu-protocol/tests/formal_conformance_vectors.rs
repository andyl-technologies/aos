//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/control-lifecycle.json` and
//! `formal/crucible/vectors/rr-machine.json` against the Rust
//! `crucible-qemu-protocol` `ControlLifecycle` state machine and deterministic
//! IPI delivery boundary arithmetic.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use crucible_qemu_protocol::{
    ControlLifecycle, ControlLifecycleError, ControlLifecycleEvent, ControlLifecycleState,
    ControlLifecycleStream, deterministic_ipi_delivery_icount, validate_complete_control_lifecycle,
    validate_control_lifecycle_trace,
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

// ---------------------------------------------------------------------------
// Stage 3: RR Machine deterministic IPI delivery boundary conformance
// ---------------------------------------------------------------------------

const WEAKENED_RR_MACHINE_VECTORS: [&str; 2] = [
    "weakened_clamp_out_of_window_preemption",
    "weakened_exceed_strict_cap_service_ratio",
];

#[test]
fn deterministic_ipi_delivery_icount_matches_formal_invariants() {
    // Zero switch quantum and u64 overflow fail closed with `None`.
    assert_eq!(deterministic_ipi_delivery_icount(0, 0, 0), None);
    assert_eq!(deterministic_ipi_delivery_icount(18, 5, 0), None);
    assert_eq!(deterministic_ipi_delivery_icount(u64::MAX, 1, 8), None);
    assert_eq!(deterministic_ipi_delivery_icount(u64::MAX - 1, 0, 8), None);

    // Every admitted delivery coordinate is >= send + latency, aligned to
    // `rr_switch_quantum`, and strictly within one quantum of `send + latency`.
    for quantum in [1_u64, 8, 64, 256, 4096] {
        for send in [0_u64, 1, 7, 8, 18, 255, 256, 1000] {
            for latency in [0_u64, 1, 5, 8, 33, 256] {
                let delivery = deterministic_ipi_delivery_icount(send, latency, quantum);
                let earliest = send.checked_add(latency);
                assert!(
                    delivery.is_some() && earliest.is_some(),
                    "small inputs must not overflow"
                );
                if let (Some(delivery), Some(earliest)) = (delivery, earliest) {
                    assert!(delivery >= earliest);
                    assert_eq!(delivery % quantum, 0);
                    assert!(delivery - earliest < quantum);
                }
            }
        }
    }
}

#[test]
fn rr_machine_ipi_delivery_vectors_match_rust_protocol() -> TestResult {
    let vectors = load_vectors("rr-machine.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        if WEAKENED_RR_MACHINE_VECTORS.contains(&name) {
            skipped_counterexamples += 1;
            continue;
        }

        let quantum = input
            .get("rr_switch_quantum")
            .and_then(Value::as_u64)
            .unwrap_or(8);
        let steps = input["steps"].as_array().ok_or("missing input.steps")?;
        let exp_steps = expected["steps"]
            .as_array()
            .ok_or("missing expected.steps")?;
        assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

        let mut raw_retired = 0_u64;
        let mut computed_deliveries: Vec<(u64, u64)> = Vec::new();

        for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
            let op = step["op"].as_str().ok_or("missing step.op")?;
            let expect_accepted = exp_step["accepted"].as_bool().ok_or("missing accepted")?;
            let expect_reason = exp_step.get("reason").and_then(Value::as_str);

            match op {
                "retire" => {
                    if expect_accepted {
                        let insns = step["insns"].as_u64().ok_or("missing retire.insns")?;
                        raw_retired = raw_retired
                            .checked_add(insns)
                            .ok_or("raw_retired overflow")?;
                    }
                }
                "send_ipi" => {
                    let fixed_latency = step
                        .get("fixed_latency")
                        .or_else(|| step.get("fixed_latency_icount"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let delivery =
                        deterministic_ipi_delivery_icount(raw_retired, fixed_latency, quantum);
                    if expect_accepted {
                        let delivery = delivery.ok_or_else(|| {
                            format!("vector {name} step {step_idx} expected valid IPI delivery")
                        })?;
                        assert!(delivery >= raw_retired.saturating_add(fixed_latency));
                        assert_eq!(delivery % quantum, 0);
                        computed_deliveries.push((raw_retired, delivery));
                    } else if expect_reason == Some("ipi_delivery_overflow") {
                        assert_eq!(
                            delivery, None,
                            "vector {name} step {step_idx} expected overflow refusal"
                        );
                    }
                }
                _ => {}
            }
        }

        if let Some(exp_ipis) = expected
            .get("state")
            .and_then(|s| s.get("pending_ipis"))
            .and_then(Value::as_array)
        {
            assert_eq!(
                computed_deliveries.len(),
                exp_ipis.len(),
                "vector {name} pending_ipis length mismatch"
            );
            for ((send, delivery), exp_ipi) in computed_deliveries.iter().zip(exp_ipis) {
                if let Some(exp_send) = exp_ipi.get("send_icount").and_then(Value::as_u64) {
                    assert_eq!(*send, exp_send, "vector {name} IPI send_icount mismatch");
                }
                if let Some(exp_delivery) = exp_ipi.get("delivery_icount").and_then(Value::as_u64) {
                    assert_eq!(
                        *delivery, exp_delivery,
                        "vector {name} IPI delivery_icount mismatch"
                    );
                }
            }
        }

        replayed += 1;
    }

    assert_eq!(
        skipped_counterexamples,
        WEAKENED_RR_MACHINE_VECTORS.len(),
        "expected exactly the 2 named weakened rr-machine counterexamples to be skipped"
    );
    assert!(
        replayed > 0,
        "expected at least one non-weakened rr-machine vector"
    );
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}
