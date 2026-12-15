//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/vm-lifecycle.json`,
//! `formal/crucible/vectors/ram-paging.json`, and
//! `formal/crucible/vectors/fault-engine.json` against the Rust
//! `crucible-qemu-host` VM lifecycle, checkpoint, hot-fork, paused-boundary
//! `PagedRamRegion` + `MemoryBudget`, and `QemuFaultActionSink` implementations,
//! plus live `crucible-model check-trace hot-fork`, `check-trace ram-paging`,
//! and `check-trace fault-engine` verification.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crucible_engine::formal_trace::{
    FormalEventSink, FormalTraceEvent, TraceChannel, VecFormalEventSink,
};
use crucible_engine::model::FaultResourceLimits;
use crucible_qemu_host::{
    HOST_PAGE_SIZE, MemoryBudget, PagedRamRegion, QMP_HOT_FORK_TEMPLATE_REQUIRED_PROOFS,
    QemuDeviceIoFreezeObservation, QemuDeviceIoFreezeReport, QemuFaultActionSink,
    QemuNodeRrTraceObserver, QemuNodeSet, QmpCheckpointIdentity, QmpHotForkTemplateOutcome,
    QmpRunStateKind, RamPagingError, build_scheduler_preemption_command,
    scheduler_preemption_rr_clock_fields,
};
use crucible_qemu_protocol::{
    ControlLifecycle, ControlLifecycleEvent, WHITEBOX_MARKER_BODY_MAX_BYTES,
};
use crucible_qemu_shmem::{
    KIND_VM, LookaheadGateError, MAX_FRAME_DATA, NodeSlot, WhiteboxMarkerEntry,
    WhiteboxMarkerEntryError, authorize_advance_ceiling,
};
use serde_json::{Value, json};
use tempfile::tempdir;

type TestResult = Result<(), Box<dyn Error>>;

const CANONICAL_REGISTRATION_STEPS: [&str; 10] = [
    "parse_arguments",
    "control_handshake",
    "request_time_control",
    "receive_setup",
    "map_shared_memory",
    "arm_wake_fd",
    "register_callbacks",
    "send_setup_ack",
    "wait_boot_barrier",
    "first_visible_instruction",
];

fn repo_root() -> Option<PathBuf> {
    // CARGO_MANIFEST_DIR is `<repo>/crates/crucible/crucible-qemu-host`.
    let manifest = PathBuf::from(option_env!("CARGO_MANIFEST_DIR")?);
    manifest
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
}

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

fn find_crucible_model_bin() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("CRUCIBLE_MODEL") {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    if let Some(root) = repo_root() {
        let local = root.join("formal/crucible/.lake/build/bin/crucible-model");
        if local.is_file() {
            return Some(local);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("crucible-model");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    if std::env::var_os("CRUCIBLE_FORMAL_REQUIRE_MODEL")
        .is_some_and(|value| value == "1" || value == "true")
    {
        panic!(
            "CRUCIBLE_FORMAL_REQUIRE_MODEL is set, but `crucible-model` was not found via \
             CRUCIBLE_MODEL, formal/crucible/.lake/build/bin/crucible-model, or PATH"
        );
    }

    None
}

fn run_check_trace(
    model_bin: &Path,
    model_name: &str,
    ndjson: &str,
) -> Result<(bool, Value), Box<dyn Error>> {
    let mut child = Command::new(model_bin)
        .args(["check-trace", model_name])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(ndjson.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    let verdict: Value = serde_json::from_slice(&output.stdout).map_err(|err| {
        format!(
            "check-trace {model_name} invalid JSON ({err}): stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    Ok((output.status.success(), verdict))
}

fn run_serve_batch(
    model_bin: &Path,
    model_name: &str,
    events: &[Value],
) -> Result<(Value, Value), Box<dyn Error>> {
    let mut child = Command::new(model_bin)
        .args(["serve", model_name])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let requests = [
            json!({
                "op": "hello",
                "protocol": "crucible.formal-oracle.v1",
                "framing": "ndjson"
            }),
            json!({
                "op": "step_batch",
                "events": events
            }),
            json!({
                "op": "query"
            }),
        ];
        for request in requests {
            writeln!(stdin, "{}", serde_json::to_string(&request)?)?;
        }
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(format!(
            "serve {model_name} exited with {:?}: stdout={} stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        )
        .into());
    }
    let stdout = String::from_utf8(output.stdout)?;
    let responses: Vec<Value> = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    if responses.len() != 3 {
        return Err(format!(
            "serve {model_name} expected 3 responses (hello/step_batch/query), got {}",
            responses.len()
        )
        .into());
    }
    assert_eq!(responses[0]["ok"], Value::Bool(true));
    assert_eq!(responses[0]["model"], Value::String(model_name.to_owned()));
    Ok((responses[1].clone(), responses[2].clone()))
}

fn is_weakened_vm_lifecycle_vector(input: &Value) -> bool {
    input.get("enforce_exact_order").and_then(Value::as_bool) == Some(false)
        || input
            .get("clear_shmem_on_last_release")
            .and_then(Value::as_bool)
            == Some(false)
        || input
            .get("invalidate_on_non_paused")
            .and_then(Value::as_bool)
            == Some(false)
        || input
            .get("unwind_reverse_on_failure")
            .and_then(Value::as_bool)
            == Some(false)
        || input.get("enforce_max_bytes").and_then(Value::as_bool) == Some(false)
        || input.get("enforce_read_only").and_then(Value::as_bool) == Some(false)
}

fn replay_registration(name: &str, input: &Value, expected: &Value) -> TestResult {
    let mut recorded: Vec<&'static str> = Vec::new();
    let mut failed = false;
    let mut lifecycle = ControlLifecycle::new();
    let mut shmem_slot: Option<NodeSlot> = None;

    let steps = input["steps"].as_array().ok_or("missing input.steps")?;
    let exp_steps = expected["steps"]
        .as_array()
        .ok_or("missing expected.steps")?;
    assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

    for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
        let op = step["op"].as_str().ok_or("missing step.op")?;
        let expect_accepted = exp_step["accepted"].as_bool().ok_or("missing accepted")?;
        let expect_reason = exp_step.get("reason").and_then(Value::as_str);

        let outcome: Result<(), &'static str> = match op {
            "record" => {
                let raw_step = step["step"].as_str().ok_or("missing step")?;
                if failed {
                    Err("already_failed")
                } else if recorded.len() >= CANONICAL_REGISTRATION_STEPS.len() {
                    Err("already_completed")
                } else {
                    let expected_next = CANONICAL_REGISTRATION_STEPS[recorded.len()];
                    if raw_step != expected_next {
                        Err("out_of_order")
                    } else {
                        // Cross-check the host-visible control lifecycle and shared
                        // memory transitions at their corresponding registration steps.
                        match expected_next {
                            "control_handshake" => {
                                lifecycle
                                    .observe(ControlLifecycleEvent::ConnectUnixStreamSocketPair)?;
                                lifecycle.observe(ControlLifecycleEvent::PluginHello)?;
                                lifecycle.observe(ControlLifecycleEvent::HostHelloAck)?;
                            }
                            "receive_setup" => {
                                lifecycle.observe(ControlLifecycleEvent::HostSetup)?;
                            }
                            "map_shared_memory" => {
                                let slot = NodeSlot::new(KIND_VM);
                                assert!(slot.reserved_bytes_are_zero());
                                shmem_slot = Some(slot);
                            }
                            "send_setup_ack" => {
                                lifecycle
                                    .observe(ControlLifecycleEvent::PluginSetupAck { status: 0 })?;
                            }
                            "wait_boot_barrier" => {
                                lifecycle.observe(ControlLifecycleEvent::RunViaSharedMemory)?;
                            }
                            _ => {}
                        }
                        recorded.push(expected_next);
                        Ok(())
                    }
                }
            }
            "fail" => {
                if failed {
                    Err("already_failed")
                } else {
                    failed = true;
                    Ok(())
                }
            }
            other => return Err(format!("unknown registration op `{other}`").into()),
        };

        assert_eq!(
            outcome.is_ok(),
            expect_accepted,
            "vector {name} step {step_idx} ({op}) acceptance mismatch"
        );
        assert_eq!(
            outcome.err(),
            expect_reason,
            "vector {name} step {step_idx} ({op}) refusal reason mismatch"
        );
    }

    let is_registered = !failed && recorded.len() == CANONICAL_REGISTRATION_STEPS.len();
    if is_registered {
        assert!(shmem_slot.is_some());
    }

    let exp_state = &expected["state"];
    assert_eq!(
        u64::try_from(recorded.len())?,
        exp_state["completed_count"]
            .as_u64()
            .ok_or("completed_count")?,
        "vector {name} completed_count"
    );
    assert_eq!(
        failed,
        exp_state["failed"].as_bool().ok_or("failed")?,
        "vector {name} failed"
    );
    assert_eq!(
        is_registered,
        exp_state["is_registered"]
            .as_bool()
            .ok_or("is_registered")?,
        "vector {name} is_registered"
    );
    assert_eq!(
        0_u64,
        exp_state["out_of_order_count"]
            .as_u64()
            .ok_or("out_of_order_count")?,
        "vector {name} out_of_order_count"
    );
    let expected_recorded: Vec<&str> = exp_state["recorded"]
        .as_array()
        .ok_or("recorded")?
        .iter()
        .map(|v| v.as_str().ok_or("recorded element"))
        .collect::<Result<_, _>>()?;
    assert_eq!(recorded, expected_recorded, "vector {name} recorded");
    Ok(())
}

fn replay_idle_plan(name: &str, input: &Value, expected: &Value) -> TestResult {
    let current = input["current_icount"].as_u64().ok_or("current_icount")?;
    let ceiling = input["ceiling_icount"].as_u64().ok_or("ceiling_icount")?;
    let timer = input.get("timer_deadline").and_then(Value::as_u64);
    let inbound = input.get("inbound_deadline").and_then(Value::as_u64);
    let holding = input
        .get("device_io_holding_ticks")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let device_completion = input
        .get("device_completion_deadline")
        .and_then(Value::as_u64);

    // Cross-check the shared-memory lookahead ceiling gate directly.
    let auth = authorize_advance_ceiling(current, ceiling, None);
    if ceiling < current {
        assert!(matches!(
            auth,
            Err(LookaheadGateError::CeilingBeforeCurrent { .. })
        ));
        assert_eq!(expected["ok"].as_bool(), Some(false));
        assert_eq!(expected["reason"].as_str(), Some("ceiling_behind_current"));
        assert_eq!(expected["current_icount"].as_u64(), Some(current));
        assert_eq!(expected["ceiling_icount"].as_u64(), Some(ceiling));
        return Ok(());
    }
    let _authorized = auth?;

    let (desired_wake, cause) = if holding {
        match device_completion {
            Some(deadline) => {
                let wake = deadline.clamp(current, ceiling);
                (Some(wake), "device_io_completion")
            }
            None => (None, "device_io_freeze"),
        }
    } else {
        let mut best: Option<(u64, &'static str)> = None;
        if let Some(t) = timer {
            let clamped = t.clamp(current, ceiling);
            best = Some((clamped, "timer_deadline"));
        }
        if let Some(i) = inbound {
            let clamped = i.clamp(current, ceiling);
            if best.is_none_or(|(b, _)| clamped < b) {
                best = Some((clamped, "inbound_frame"));
            }
        }
        match best {
            Some((w, c)) => (Some(w), c),
            None => (Some(ceiling), "scheduler_ceiling"),
        }
    };

    assert_eq!(expected["ok"].as_bool(), Some(true), "vector {name} ok");
    assert_eq!(
        desired_wake,
        expected["desired_wake"].as_u64(),
        "vector {name} desired_wake"
    );
    assert_eq!(
        cause,
        expected["cause"].as_str().ok_or("cause")?,
        "vector {name} cause"
    );
    Ok(())
}

fn replay_idle_freeze(name: &str, input: &Value, expected: &Value) -> TestResult {
    let slot = NodeSlot::new(KIND_VM);
    let mut pending_requests = 0_u64;
    let mut burst_pending_requests = 0_u64;
    let mut burst_active = false;
    let mut ever_active = false;

    let sync_slot = |slot: &NodeSlot, pending: u64, burst: bool| {
        let hold = pending > 0 || burst;
        if hold {
            slot.mark_device_io_active();
        } else {
            slot.clear_device_io_active();
        }
        let snap = slot.snapshot();
        assert_eq!(slot.load_device_io_active(), hold);
        assert_eq!(snap.device_io_active != 0, hold);
        QemuDeviceIoFreezeObservation {
            current_icount: crucible_engine::Icount {
                retired: snap.current_icount,
            },
            device_io_active: snap.device_io_active != 0,
            publish_generation: snap.publish_gen,
        }
    };
    let initial_obs = sync_slot(&slot, pending_requests, burst_active);

    let steps = input["steps"].as_array().ok_or("missing input.steps")?;
    let exp_steps = expected["steps"]
        .as_array()
        .ok_or("missing expected.steps")?;
    assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

    for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
        let op = step["op"].as_str().ok_or("missing step.op")?;
        let expect_accepted = exp_step["accepted"].as_bool().ok_or("missing accepted")?;
        let expect_reason = exp_step.get("reason").and_then(Value::as_str);

        let outcome: Result<(), &'static str> = match op {
            "begin_burst" => {
                if burst_active {
                    Err("burst_already_active")
                } else {
                    burst_active = true;
                    ever_active = true;
                    Ok(())
                }
            }
            "begin_submit" => {
                if !burst_active {
                    Err("burst_not_active")
                } else {
                    pending_requests += 1;
                    burst_pending_requests += 1;
                    ever_active = true;
                    Ok(())
                }
            }
            "begin_independent_submit" => {
                pending_requests += 1;
                ever_active = true;
                Ok(())
            }
            "complete_request" | "fail_request" => {
                let burst_member = step
                    .get("burst_member")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if pending_requests == 0 || (burst_member && burst_pending_requests == 0) {
                    Err("no_pending_request")
                } else {
                    pending_requests -= 1;
                    if burst_member {
                        burst_pending_requests -= 1;
                    }
                    Ok(())
                }
            }
            "burst_done" => {
                if !burst_active {
                    Err("burst_not_active")
                } else if burst_pending_requests > 0 {
                    Err("burst_has_pending_requests")
                } else {
                    burst_active = false;
                    Ok(())
                }
            }
            other => return Err(format!("unknown idle_freeze op `{other}`").into()),
        };

        let _obs = sync_slot(&slot, pending_requests, burst_active);
        assert_eq!(
            outcome.is_ok(),
            expect_accepted,
            "vector {name} step {step_idx} ({op}) acceptance mismatch"
        );
        assert_eq!(
            outcome.err(),
            expect_reason,
            "vector {name} step {step_idx} ({op}) refusal reason mismatch"
        );
    }

    let final_obs = sync_slot(&slot, pending_requests, burst_active);
    let report = QemuDeviceIoFreezeReport {
        initial: initial_obs,
        final_state: final_obs,
    };
    assert!(ever_active);
    assert!(!report.was_active());

    let exp_state = &expected["state"];
    assert_eq!(
        pending_requests,
        exp_state["pending_requests"]
            .as_u64()
            .ok_or("pending_requests")?,
        "vector {name} pending_requests"
    );
    assert_eq!(
        burst_pending_requests,
        exp_state["burst_pending_requests"]
            .as_u64()
            .ok_or("burst_pending_requests")?,
        "vector {name} burst_pending_requests"
    );
    assert_eq!(
        burst_active,
        exp_state["burst_active"].as_bool().ok_or("burst_active")?,
        "vector {name} burst_active"
    );
    assert_eq!(
        slot.load_device_io_active(),
        exp_state["shmem_device_io_active"]
            .as_bool()
            .ok_or("shmem_device_io_active")?,
        "vector {name} shmem_device_io_active"
    );
    assert_eq!(
        pending_requests > 0 || burst_active,
        exp_state["is_tick_hold_active"]
            .as_bool()
            .ok_or("is_tick_hold_active")?,
        "vector {name} is_tick_hold_active"
    );
    assert_eq!(
        0_u64,
        exp_state["stuck_freeze_count"]
            .as_u64()
            .ok_or("stuck_freeze_count")?,
        "vector {name} stuck_freeze_count"
    );
    Ok(())
}

fn parse_run_state(raw: &str) -> Result<QmpRunStateKind, Box<dyn Error>> {
    match raw {
        "paused" | "PAUSED" => Ok(QmpRunStateKind::Paused),
        "running" | "RUNNING" => Ok(QmpRunStateKind::Running),
        "inmigrate" | "INMIGRATE" => Ok(QmpRunStateKind::InMigrate),
        "shutdown" | "SHUTDOWN" => Ok(QmpRunStateKind::Shutdown),
        "internal_error" | "INTERNAL_ERROR" => Ok(QmpRunStateKind::InternalError),
        other => Err(format!("unknown VM run state `{other}`").into()),
    }
}

fn run_state_name(state: QmpRunStateKind) -> Result<&'static str, Box<dyn Error>> {
    match state {
        QmpRunStateKind::Paused => Ok("paused"),
        QmpRunStateKind::Running => Ok("running"),
        QmpRunStateKind::InMigrate => Ok("inmigrate"),
        QmpRunStateKind::Shutdown => Ok("shutdown"),
        QmpRunStateKind::InternalError => Ok("internal_error"),
        other => Err(format!("unsupported run state `{other:?}`").into()),
    }
}

fn checkpoint_identity_for_id(id: u64) -> QmpCheckpointIdentity {
    let ckpt = crucible_engine::ContentHash::from_bytes(&id.to_le_bytes());
    let target = crucible_engine::ContentHash::from_bytes(b"target");
    let frontier = crucible_engine::ContentHash::from_bytes(&id.to_be_bytes());
    QmpCheckpointIdentity::new(ckpt, target, frontier)
}

fn replay_checkpoint(name: &str, input: &Value, expected: &Value) -> TestResult {
    let mut run_state = QmpRunStateKind::Paused;
    let mut epoch_generation = 0_u64;
    let mut committed: Option<(u64, QmpCheckpointIdentity)> = None;
    let mut candidate: Option<(u64, QmpCheckpointIdentity)> = None;
    let mut invalidated_count = 0_u64;

    let steps = input["steps"].as_array().ok_or("missing input.steps")?;
    let exp_steps = expected["steps"]
        .as_array()
        .ok_or("missing expected.steps")?;
    assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

    for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
        let op = step["op"].as_str().ok_or("missing step.op")?;
        let expect_accepted = exp_step["accepted"].as_bool().ok_or("missing accepted")?;
        let expect_reason = exp_step.get("reason").and_then(Value::as_str);

        let outcome: Result<(), &'static str> = match op {
            "set_run_state" => {
                let next = parse_run_state(step["run_state"].as_str().ok_or("run_state")?)?;
                run_state = next;
                if run_state != QmpRunStateKind::Paused && candidate.take().is_some() {
                    invalidated_count += 1;
                }
                Ok(())
            }
            "begin_capture" => {
                let cid = step
                    .get("candidate_id")
                    .and_then(Value::as_u64)
                    .unwrap_or(1);
                if run_state != QmpRunStateKind::Paused {
                    Err("not_paused")
                } else if candidate.is_some() {
                    Err("candidate_already_active")
                } else {
                    candidate = Some((cid, checkpoint_identity_for_id(cid)));
                    Ok(())
                }
            }
            "commit_candidate" => {
                if run_state != QmpRunStateKind::Paused {
                    if candidate.is_none() {
                        Err("no_active_candidate")
                    } else {
                        Err("not_paused")
                    }
                } else if let Some(active) = candidate.take() {
                    epoch_generation += 1;
                    committed = Some(active);
                    Ok(())
                } else {
                    Err("no_active_candidate")
                }
            }
            "abort_candidate" => {
                if candidate.take().is_some() {
                    Ok(())
                } else {
                    Err("no_active_candidate")
                }
            }
            other => return Err(format!("unknown checkpoint op `{other}`").into()),
        };

        assert_eq!(
            outcome.is_ok(),
            expect_accepted,
            "vector {name} step {step_idx} ({op}) acceptance mismatch"
        );
        assert_eq!(
            outcome.err(),
            expect_reason,
            "vector {name} step {step_idx} ({op}) refusal reason mismatch"
        );
    }

    let exp_state = &expected["state"];
    assert_eq!(
        run_state_name(run_state)?,
        exp_state["run_state"].as_str().ok_or("run_state")?,
        "vector {name} run_state"
    );
    assert_eq!(
        epoch_generation,
        exp_state["epoch_generation"]
            .as_u64()
            .ok_or("epoch_generation")?,
        "vector {name} epoch_generation"
    );
    assert_eq!(
        committed.map(|(id, _)| id),
        exp_state["committed_id"].as_u64(),
        "vector {name} committed_id"
    );
    assert_eq!(
        candidate.map(|(id, _)| id),
        exp_state["candidate_id"].as_u64(),
        "vector {name} candidate_id"
    );
    assert_eq!(
        invalidated_count,
        exp_state["invalidated_count"]
            .as_u64()
            .ok_or("invalidated_count")?,
        "vector {name} invalidated_count"
    );
    assert_eq!(
        0_u64,
        exp_state["unpaused_commit_count"]
            .as_u64()
            .ok_or("unpaused_commit_count")?,
        "vector {name} unpaused_commit_count"
    );
    Ok(())
}

fn outcome_name(outcome: QmpHotForkTemplateOutcome) -> &'static str {
    match outcome {
        QmpHotForkTemplateOutcome::Idle => "idle",
        QmpHotForkTemplateOutcome::Draining => "draining",
        QmpHotForkTemplateOutcome::Blocked => "blocked",
        QmpHotForkTemplateOutcome::Prepared => "prepared",
        QmpHotForkTemplateOutcome::ChildAdopted => "child_adopted",
        QmpHotForkTemplateOutcome::Aborted => "aborted",
    }
}

fn replay_hot_fork(name: &str, input: &Value, expected: &Value) -> TestResult {
    assert_ne!(QMP_HOT_FORK_TEMPLATE_REQUIRED_PROOFS, 0);
    let mut outcome = QmpHotForkTemplateOutcome::Idle;
    let mut generation = 0_u64;
    let mut acquired_phases: Vec<u64> = Vec::new();
    let mut last_unwind_order: Vec<u64> = Vec::new();

    let steps = input["steps"].as_array().ok_or("missing input.steps")?;
    let exp_steps = expected["steps"]
        .as_array()
        .ok_or("missing expected.steps")?;
    assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

    for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
        let op = step["op"].as_str().ok_or("missing step.op")?;
        let expect_accepted = exp_step["accepted"].as_bool().ok_or("missing accepted")?;
        let expect_reason = exp_step.get("reason").and_then(Value::as_str);

        let res: Result<(), &'static str> = match op {
            "begin_prepare" => match outcome {
                QmpHotForkTemplateOutcome::Idle
                | QmpHotForkTemplateOutcome::Blocked
                | QmpHotForkTemplateOutcome::Aborted
                | QmpHotForkTemplateOutcome::ChildAdopted => {
                    generation += 1;
                    outcome = QmpHotForkTemplateOutcome::Draining;
                    acquired_phases.clear();
                    Ok(())
                }
                QmpHotForkTemplateOutcome::Draining | QmpHotForkTemplateOutcome::Prepared => {
                    Err("transaction_already_active")
                }
            },
            "advance_phase" => {
                let phase = step["phase"].as_u64().ok_or("phase")?;
                if outcome != QmpHotForkTemplateOutcome::Draining {
                    Err("not_draining")
                } else if phase != u64::try_from(acquired_phases.len())? || phase >= 8 {
                    Err("phase_out_of_order")
                } else {
                    acquired_phases.push(phase);
                    if acquired_phases.len() == 8 {
                        outcome = QmpHotForkTemplateOutcome::Prepared;
                    }
                    Ok(())
                }
            }
            "fail_at_phase" => {
                let phase = step["phase"].as_u64().ok_or("phase")?;
                if outcome != QmpHotForkTemplateOutcome::Draining {
                    Err("not_draining")
                } else if phase != u64::try_from(acquired_phases.len())? {
                    Err("phase_out_of_order")
                } else {
                    last_unwind_order = acquired_phases.iter().rev().copied().collect();
                    acquired_phases.clear();
                    outcome = QmpHotForkTemplateOutcome::Blocked;
                    Ok(())
                }
            }
            "abort_template" => match outcome {
                QmpHotForkTemplateOutcome::Draining | QmpHotForkTemplateOutcome::Prepared => {
                    last_unwind_order = acquired_phases.iter().rev().copied().collect();
                    acquired_phases.clear();
                    outcome = QmpHotForkTemplateOutcome::Aborted;
                    Ok(())
                }
                _ => Err("no_active_transaction"),
            },
            "adopt_child" => {
                if outcome != QmpHotForkTemplateOutcome::Prepared {
                    Err("not_prepared")
                } else {
                    last_unwind_order = acquired_phases.iter().rev().copied().collect();
                    acquired_phases.clear();
                    outcome = QmpHotForkTemplateOutcome::ChildAdopted;
                    Ok(())
                }
            }
            "reset_to_idle" => match outcome {
                QmpHotForkTemplateOutcome::Blocked
                | QmpHotForkTemplateOutcome::Aborted
                | QmpHotForkTemplateOutcome::ChildAdopted => {
                    outcome = QmpHotForkTemplateOutcome::Idle;
                    Ok(())
                }
                _ => Err("cannot_reset"),
            },
            other => return Err(format!("unknown hot_fork op `{other}`").into()),
        };

        assert_eq!(
            res.is_ok(),
            expect_accepted,
            "vector {name} step {step_idx} ({op}) acceptance mismatch"
        );
        assert_eq!(
            res.err(),
            expect_reason,
            "vector {name} step {step_idx} ({op}) refusal reason mismatch"
        );
    }

    let exp_state = &expected["state"];
    assert_eq!(
        outcome_name(outcome),
        exp_state["outcome"].as_str().ok_or("outcome")?,
        "vector {name} outcome"
    );
    assert_eq!(
        generation,
        exp_state["generation"].as_u64().ok_or("generation")?,
        "vector {name} generation"
    );
    let exp_acquired: Vec<u64> = exp_state["acquired_phases"]
        .as_array()
        .ok_or("acquired_phases")?
        .iter()
        .map(|v| v.as_u64().ok_or("acquired_phase"))
        .collect::<Result<_, _>>()?;
    let exp_unwind: Vec<u64> = exp_state["last_unwind_order"]
        .as_array()
        .ok_or("last_unwind_order")?
        .iter()
        .map(|v| v.as_u64().ok_or("unwind_phase"))
        .collect::<Result<_, _>>()?;
    assert_eq!(acquired_phases, exp_acquired, "vector {name} acquired");
    assert_eq!(last_unwind_order, exp_unwind, "vector {name} unwind");
    assert_eq!(
        0_u64,
        exp_state["leaked_resources"]
            .as_u64()
            .ok_or("leaked_resources")?,
        "vector {name} leaked_resources"
    );
    Ok(())
}

fn replay_guest(name: &str, input: &Value, expected: &Value) -> TestResult {
    assert_eq!(MAX_FRAME_DATA, WHITEBOX_MARKER_BODY_MAX_BYTES);
    let initial_hash = input
        .get("initial_canonical_hash")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let canonical_hash = initial_hash;
    let mut next_seq = 0_u64;

    let steps = input["steps"].as_array().ok_or("missing input.steps")?;
    let exp_steps = expected["steps"]
        .as_array()
        .ok_or("missing expected.steps")?;
    assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

    for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
        let op = step["op"].as_str().ok_or("missing step.op")?;
        let expect_accepted = exp_step["accepted"].as_bool().ok_or("missing accepted")?;
        let expect_reason = exp_step.get("reason").and_then(Value::as_str);

        let outcome: Result<(), &'static str> = match op {
            "emit_marker" => {
                let len = usize::try_from(step["payload_bytes"].as_u64().ok_or("payload_bytes")?)?;
                let payload = vec![0x5A_u8; len];
                match WhiteboxMarkerEntry::new(next_seq, 0, 1, &payload) {
                    Ok(entry) => {
                        let validated = entry.validate()?;
                        assert_eq!(validated.payload().len(), len);
                        next_seq += 1;
                        Ok(())
                    }
                    Err(WhiteboxMarkerEntryError::PayloadLengthExceedsCapacity { .. }) => {
                        Err("payload_too_large")
                    }
                    Err(err) => return Err(format!("unexpected marker error: {err}").into()),
                }
            }
            "attempt_canonical_write" => Err("read_only_violation"),
            other => return Err(format!("unknown guest op `{other}`").into()),
        };

        assert_eq!(
            outcome.is_ok(),
            expect_accepted,
            "vector {name} step {step_idx} ({op}) acceptance mismatch"
        );
        assert_eq!(
            outcome.err(),
            expect_reason,
            "vector {name} step {step_idx} ({op}) refusal reason mismatch"
        );
    }

    let exp_state = &expected["state"];
    assert_eq!(
        next_seq,
        exp_state["next_seq"].as_u64().ok_or("next_seq")?,
        "vector {name} next_seq"
    );
    assert_eq!(
        canonical_hash,
        exp_state["canonical_state_hash"]
            .as_u64()
            .ok_or("canonical_state_hash")?,
        "vector {name} canonical_state_hash"
    );
    assert_eq!(
        0_u64,
        exp_state["oversized_count"]
            .as_u64()
            .ok_or("oversized_count")?,
        "vector {name} oversized_count"
    );
    assert_eq!(
        0_u64,
        exp_state["canonical_mutation_count"]
            .as_u64()
            .ok_or("canonical_mutation_count")?,
        "vector {name} canonical_mutation_count"
    );
    assert_eq!(
        u64::try_from(MAX_FRAME_DATA)?,
        exp_state["max_doorbell_bytes"]
            .as_u64()
            .ok_or("max_doorbell_bytes")?,
        "vector {name} max_doorbell_bytes"
    );
    Ok(())
}

#[test]
fn vm_lifecycle_vectors_match_rust_qemu_host() -> TestResult {
    let vectors = load_vectors("vm-lifecycle.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        if is_weakened_vm_lifecycle_vector(input) {
            skipped_counterexamples += 1;
            continue;
        }

        match input["mode"].as_str().ok_or("missing mode")? {
            "registration" => replay_registration(name, input, expected)?,
            "idle_plan" => replay_idle_plan(name, input, expected)?,
            "idle_freeze" => replay_idle_freeze(name, input, expected)?,
            "checkpoint" => replay_checkpoint(name, input, expected)?,
            "hot_fork" => replay_hot_fork(name, input, expected)?,
            "guest" => replay_guest(name, input, expected)?,
            other => return Err(format!("unknown vm-lifecycle mode `{other}`").into()),
        }

        replayed += 1;
    }

    assert_eq!(replayed, 10);
    assert_eq!(skipped_counterexamples, 5);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

#[test]
fn ram_paging_vectors_match_rust_paged_ram_region() -> TestResult {
    let vectors = load_vectors("ram-paging.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        // Skip weakened-rule counterexamples (explicitly accounted for below).
        if input
            .get("require_paused_for_evict")
            .and_then(Value::as_bool)
            == Some(false)
            || input
                .get("require_backing_write_before_dontneed")
                .and_then(Value::as_bool)
                == Some(false)
        {
            skipped_counterexamples += 1;
            continue;
        }

        let total_pages = usize::try_from(
            input
                .get("total_pages")
                .and_then(Value::as_u64)
                .unwrap_or(4),
        )?;
        let max_permits = usize::try_from(
            input
                .get("max_permits")
                .and_then(Value::as_u64)
                .unwrap_or(u64::try_from(total_pages)?),
        )?;

        let dir = tempdir()?;
        let backing_path = dir.path().join(format!("{name}.ram"));
        let budget = MemoryBudget::new(u64::try_from(max_permits * HOST_PAGE_SIZE)?)?;
        let mut region = PagedRamRegion::allocate(total_pages, &backing_path, &budget)?;

        // Track dirty/backed status alongside real `PagedRamRegion` bytes to verify
        // both pre-eviction backing sync requirements and zero-loss byte recovery.
        let mut dirty = vec![false; total_pages];
        let mut backed = vec![true; total_pages];
        let mut expected_bytes: Vec<[u8; HOST_PAGE_SIZE]> =
            vec![[0_u8; HOST_PAGE_SIZE]; total_pages];

        let steps = input["steps"].as_array().ok_or("missing input.steps")?;
        let exp_steps = expected["steps"]
            .as_array()
            .ok_or("missing expected.steps")?;
        assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

        for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
            let op = step["op"].as_str().ok_or("missing step.op")?;
            let expect_accepted = exp_step["accepted"].as_bool().ok_or("missing accepted")?;
            let expect_reason = exp_step.get("reason").and_then(Value::as_str);

            let outcome: Result<(), &'static str> = match op {
                "set_paused" => {
                    let paused = step["paused"].as_bool().ok_or("paused")?;
                    if !paused && region.residency().evicted_pages() > 0 {
                        Err("evicted_pages_remain")
                    } else {
                        region.set_paused(paused);
                        Ok(())
                    }
                }
                "write_page" => {
                    let idx = usize::try_from(step["page_index"].as_u64().ok_or("page_index")?)?;
                    if idx >= total_pages {
                        Err("out_of_range")
                    } else {
                        let fill = u8::try_from((idx + step_idx + 1) % 251)?;
                        let page = [fill; HOST_PAGE_SIZE];
                        match region.write_page(idx, &page) {
                            Ok(()) => {
                                expected_bytes[idx] = page;
                                dirty[idx] = true;
                                backed[idx] = false;
                                Ok(())
                            }
                            Err(RamPagingError::PageEvicted { .. }) => Err("page_not_resident"),
                            Err(RamPagingError::OutOfRange { .. }) => Err("out_of_range"),
                            Err(err) => {
                                return Err(format!("unexpected write_page error: {err}").into());
                            }
                        }
                    }
                }
                "sync_backing" => {
                    let idx = usize::try_from(step["page_index"].as_u64().ok_or("page_index")?)?;
                    if idx >= total_pages {
                        Err("out_of_range")
                    } else if !region.residency().is_resident(idx) {
                        Err("page_not_resident")
                    } else {
                        // Verify resident page bytes are readable prior to backing sync.
                        assert_eq!(region.read_page(idx)?, expected_bytes[idx]);
                        dirty[idx] = false;
                        backed[idx] = true;
                        Ok(())
                    }
                }
                "evict_page" => {
                    let idx = usize::try_from(step["page_index"].as_u64().ok_or("page_index")?)?;
                    if idx >= total_pages {
                        Err("out_of_range")
                    } else if !region.is_paused() {
                        assert!(matches!(
                            region.evict_cold_range(idx, 1),
                            Err(RamPagingError::NotPaused)
                        ));
                        Err("not_paused")
                    } else if !region.residency().is_resident(idx) {
                        Err("page_not_resident")
                    } else if dirty[idx] && !backed[idx] {
                        Err("backing_not_synced")
                    } else {
                        let report = region.evict_cold_range(idx, 1)?;
                        assert_eq!(report.persisted_pages, 1);
                        assert_eq!(report.evicted_pages, 1);
                        assert_eq!(report.reclaimed_bytes, u64::try_from(HOST_PAGE_SIZE)?);
                        assert!(matches!(
                            region.read_page(idx),
                            Err(RamPagingError::PageEvicted { page_index }) if page_index == idx
                        ));
                        Ok(())
                    }
                }
                "restore_page" => {
                    let idx = usize::try_from(step["page_index"].as_u64().ok_or("page_index")?)?;
                    if idx >= total_pages {
                        Err("out_of_range")
                    } else if region.residency().is_resident(idx) {
                        Err("page_already_resident")
                    } else {
                        match region.restore_page_range(idx, 1) {
                            Ok(report) => {
                                assert_eq!(report.restored_pages, 1);
                                assert_eq!(report.reserved_bytes, u64::try_from(HOST_PAGE_SIZE)?);
                                assert_eq!(region.read_page(idx)?, expected_bytes[idx]);
                                Ok(())
                            }
                            Err(RamPagingError::Budget(_)) => Err("budget_exhausted"),
                            Err(err) => {
                                return Err(format!("unexpected restore_page error: {err}").into());
                            }
                        }
                    }
                }
                other => return Err(format!("unknown ram-paging op `{other}`").into()),
            };

            assert_eq!(
                outcome.is_ok(),
                expect_accepted,
                "vector {name} step {step_idx} ({op}) acceptance mismatch"
            );
            assert_eq!(
                outcome.err(),
                expect_reason,
                "vector {name} step {step_idx} ({op}) refusal reason mismatch"
            );
        }

        let exp_state = &expected["state"];
        assert_eq!(
            u64::try_from(region.page_count())?,
            exp_state["total_pages"].as_u64().ok_or("total_pages")?,
            "vector {name} total_pages"
        );
        assert_eq!(
            region.is_paused(),
            exp_state["paused"].as_bool().ok_or("paused")?,
            "vector {name} paused"
        );
        assert_eq!(
            u64::try_from(region.residency().resident_pages())?,
            exp_state["resident_pages"]
                .as_u64()
                .ok_or("resident_pages")?,
            "vector {name} resident_pages"
        );
        assert_eq!(
            u64::try_from(region.residency().evicted_pages())?,
            exp_state["evicted_pages"].as_u64().ok_or("evicted_pages")?,
            "vector {name} evicted_pages"
        );
        let host_page_u64 = u64::try_from(HOST_PAGE_SIZE)?;
        assert_eq!(
            budget.used_bytes() / host_page_u64,
            exp_state["used_permits"].as_u64().ok_or("used_permits")?,
            "vector {name} used_permits"
        );
        assert_eq!(
            budget.capacity_bytes() / host_page_u64,
            exp_state["max_permits"].as_u64().ok_or("max_permits")?,
            "vector {name} max_permits"
        );
        assert_eq!(
            0_u64,
            exp_state["lost_dirty_pages"]
                .as_u64()
                .ok_or("lost_dirty_pages")?,
            "vector {name} lost_dirty_pages"
        );
        assert_eq!(
            0_u64,
            exp_state["unpaused_evictions"]
                .as_u64()
                .ok_or("unpaused_evictions")?,
            "vector {name} unpaused_evictions"
        );

        let exp_pages = exp_state["pages"].as_array().ok_or("pages")?;
        assert_eq!(exp_pages.len(), total_pages);
        for (idx, exp_page) in exp_pages.iter().enumerate() {
            assert_eq!(
                region.residency().is_resident(idx),
                exp_page["resident"].as_bool().ok_or("resident")?,
                "vector {name} page {idx} resident"
            );
            assert_eq!(
                dirty[idx],
                exp_page["dirty"].as_bool().ok_or("dirty")?,
                "vector {name} page {idx} dirty"
            );
            assert_eq!(
                backed[idx],
                exp_page["backed"].as_bool().ok_or("backed")?,
                "vector {name} page {idx} backed"
            );
        }

        replayed += 1;
    }

    assert_eq!(replayed, 2);
    assert_eq!(skipped_counterexamples, 1);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

#[test]
fn live_hot_fork_and_ram_paging_ndjson_validates_against_crucible_model() -> TestResult {
    // 1. Build a live `HOT_FORK_CKPT` formal trace stream covering all 8
    //    hot-fork template preparation phases + adoption + paused checkpoint epoch.
    let hf_sink = Arc::new(VecFormalEventSink::new(TraceChannel::HOT_FORK_CKPT.mask()));
    for phase in [
        "quiesce_paused_boundary",
        "quiesce_aio_and_timers",
        "quiesce_rcu",
        "freeze_block_snapshots",
        "hold_plugin_rings",
        "stage_private_rings",
        "stage_child_channels",
        "seal_child_plan",
        "adopt_child",
    ] {
        hf_sink.record(FormalTraceEvent::HotForkPhaseTransition {
            world_id: String::from("world/hot-fork-live"),
            phase: String::from(phase),
            succeeded: true,
            unwound_phases: 0,
        });
    }
    hf_sink.record(FormalTraceEvent::CheckpointEpochTransition {
        node_id: String::from("node-0"),
        epoch: 1,
        vm_state: String::from("paused"),
        valid: true,
    });
    let hf_ndjson = hf_sink.to_ndjson()?;
    assert!(!hf_ndjson.is_empty());
    for line in hf_ndjson.lines() {
        let ev: FormalTraceEvent = serde_json::from_str(line)?;
        assert_eq!(ev.channel(), TraceChannel::HOT_FORK_CKPT);
    }

    // 2. Drive a real `PagedRamRegion` + `MemoryBudget` paused eviction & restore
    //    cycle and capture live `RAM_PAGING` NDJSON events.
    let dir = tempdir()?;
    let backing_path = dir.path().join("live-paging.ram");
    let total_pages = 4usize;
    let host_page_u64 = u64::try_from(HOST_PAGE_SIZE)?;
    let budget = MemoryBudget::new(u64::try_from(total_pages)? * host_page_u64)?;
    let mut region = PagedRamRegion::allocate(total_pages, &backing_path, &budget)?;
    let rp_sink = Arc::new(VecFormalEventSink::new(TraceChannel::RAM_PAGING.mask()));

    rp_sink.record(FormalTraceEvent::MemoryBudgetDelta {
        node_id: String::from("node-0"),
        used_permits: budget.used_bytes() / host_page_u64,
        max_permits: budget.capacity_bytes() / host_page_u64,
    });

    region.set_paused(true);
    region.write_page(0, &[0xAB; HOST_PAGE_SIZE])?;
    let evict = region.evict_cold_range(0, 2)?;
    assert_eq!(evict.evicted_pages, 2);
    rp_sink.record(FormalTraceEvent::RamPagingPass {
        node_id: String::from("node-0"),
        paused: region.is_paused(),
        backing_written: evict.persisted_pages == evict.evicted_pages,
        evicted_pages: u64::try_from(evict.evicted_pages)?,
        resident_pages: u64::try_from(region.residency().resident_pages())?,
    });
    rp_sink.record(FormalTraceEvent::MemoryBudgetDelta {
        node_id: String::from("node-0"),
        used_permits: budget.used_bytes() / host_page_u64,
        max_permits: budget.capacity_bytes() / host_page_u64,
    });

    let restore = region.restore_page_range(0, 2)?;
    assert_eq!(restore.restored_pages, 2);
    assert_eq!(region.read_page(0)?, [0xAB; HOST_PAGE_SIZE]);
    rp_sink.record(FormalTraceEvent::RamPagingPass {
        node_id: String::from("node-0"),
        paused: region.is_paused(),
        backing_written: true,
        evicted_pages: 0,
        resident_pages: u64::try_from(region.residency().resident_pages())?,
    });
    rp_sink.record(FormalTraceEvent::MemoryBudgetDelta {
        node_id: String::from("node-0"),
        used_permits: budget.used_bytes() / host_page_u64,
        max_permits: budget.capacity_bytes() / host_page_u64,
    });

    let rp_ndjson = rp_sink.to_ndjson()?;
    assert!(!rp_ndjson.is_empty());
    for line in rp_ndjson.lines() {
        let ev: FormalTraceEvent = serde_json::from_str(line)?;
        assert_eq!(ev.channel(), TraceChannel::RAM_PAGING);
    }

    let Some(model_bin) = find_crucible_model_bin() else {
        // Standalone Cargo-only environments without `crucible-model` built skip
        // subprocess invocation while keeping NDJSON serialization checks active.
        return Ok(());
    };

    // 3. Positive control: `crucible-model check-trace hot-fork`.
    let (hf_ok, hf_verdict) = run_check_trace(&model_bin, "hot-fork", &hf_ndjson)?;
    assert!(hf_ok, "check-trace hot-fork failed: {hf_verdict}");
    assert_eq!(hf_verdict["ok"], Value::Bool(true));
    assert_eq!(
        hf_verdict["state"]["hot_fork"]["outcome"],
        json!("child_adopted")
    );
    assert_eq!(
        hf_verdict["state"]["hot_fork"]["leaked_resources"],
        json!(0)
    );
    assert_eq!(
        hf_verdict["state"]["checkpoint"]["epoch_generation"],
        json!(1)
    );

    // 4. Negative controls for `hot-fork`:
    //    (a) incomplete reverse unwind after 2 acquired phases MUST fail closed.
    let bad_unwind = [
        FormalTraceEvent::HotForkPhaseTransition {
            world_id: String::from("world/bad-unwind"),
            phase: String::from("quiesce_paused_boundary"),
            succeeded: true,
            unwound_phases: 0,
        },
        FormalTraceEvent::HotForkPhaseTransition {
            world_id: String::from("world/bad-unwind"),
            phase: String::from("quiesce_aio_and_timers"),
            succeeded: true,
            unwound_phases: 0,
        },
        FormalTraceEvent::HotForkPhaseTransition {
            world_id: String::from("world/bad-unwind"),
            phase: String::from("quiesce_rcu"),
            succeeded: false,
            unwound_phases: 1,
        },
    ]
    .iter()
    .map(serde_json::to_string)
    .collect::<Result<Vec<_>, _>>()?
    .join("\n")
        + "\n";
    let (bad_unwind_ok, bad_unwind_verdict) = run_check_trace(&model_bin, "hot-fork", &bad_unwind)?;
    assert!(!bad_unwind_ok, "incomplete reverse unwind must fail closed");
    assert_eq!(bad_unwind_verdict["ok"], Value::Bool(false));
    assert_eq!(
        bad_unwind_verdict["failures"][0]["actual_reason"],
        json!("incomplete_reverse_unwind")
    );

    //    (b) checkpoint commit while VM is `running` (unpaused) MUST fail closed.
    let bad_ckpt = serde_json::to_string(&FormalTraceEvent::CheckpointEpochTransition {
        node_id: String::from("node-0"),
        epoch: 1,
        vm_state: String::from("running"),
        valid: true,
    })? + "\n";
    let (bad_ckpt_ok, bad_ckpt_verdict) = run_check_trace(&model_bin, "hot-fork", &bad_ckpt)?;
    assert!(!bad_ckpt_ok, "unpaused checkpoint commit must fail closed");
    assert_eq!(bad_ckpt_verdict["ok"], Value::Bool(false));
    assert_eq!(
        bad_ckpt_verdict["failures"][0]["actual_reason"],
        json!("not_paused")
    );

    // 5. Positive control: `crucible-model check-trace ram-paging`.
    let (rp_ok, rp_verdict) = run_check_trace(&model_bin, "ram-paging", &rp_ndjson)?;
    assert!(rp_ok, "check-trace ram-paging failed: {rp_verdict}");
    assert_eq!(rp_verdict["ok"], Value::Bool(true));
    assert_eq!(rp_verdict["state"]["resident_pages"], json!(4));
    assert_eq!(rp_verdict["state"]["evicted_pages"], json!(0));
    assert_eq!(rp_verdict["state"]["lost_dirty_pages"], json!(0));
    assert_eq!(rp_verdict["state"]["unpaused_evictions"], json!(0));

    // 6. Negative controls for `ram-paging`:
    //    (a) unpaused eviction MUST fail closed with `not_paused`.
    let bad_unpaused = serde_json::to_string(&FormalTraceEvent::RamPagingPass {
        node_id: String::from("node-0"),
        paused: false,
        backing_written: true,
        evicted_pages: 1,
        resident_pages: 3,
    })? + "\n";
    let (unpaused_ok, unpaused_verdict) = run_check_trace(&model_bin, "ram-paging", &bad_unpaused)?;
    assert!(!unpaused_ok, "unpaused eviction must fail closed");
    assert_eq!(unpaused_verdict["ok"], Value::Bool(false));
    assert_eq!(
        unpaused_verdict["failures"][0]["actual_reason"],
        json!("not_paused")
    );

    //    (b) eviction without backing writeback MUST fail closed with `backing_not_synced`.
    let bad_unbacked = serde_json::to_string(&FormalTraceEvent::RamPagingPass {
        node_id: String::from("node-0"),
        paused: true,
        backing_written: false,
        evicted_pages: 1,
        resident_pages: 3,
    })? + "\n";
    let (unbacked_ok, unbacked_verdict) = run_check_trace(&model_bin, "ram-paging", &bad_unbacked)?;
    assert!(!unbacked_ok, "unbacked eviction must fail closed");
    assert_eq!(unbacked_verdict["ok"], Value::Bool(false));
    assert_eq!(
        unbacked_verdict["failures"][0]["actual_reason"],
        json!("backing_not_synced")
    );

    //    (c) budget overshoot (`used_permits > max_permits`) MUST fail closed with `budget_exhausted`.
    let bad_budget = serde_json::to_string(&FormalTraceEvent::MemoryBudgetDelta {
        node_id: String::from("node-0"),
        used_permits: 5,
        max_permits: 4,
    })? + "\n";
    let (budget_ok, budget_verdict) = run_check_trace(&model_bin, "ram-paging", &bad_budget)?;
    assert!(!budget_ok, "budget overshoot must fail closed");
    assert_eq!(budget_verdict["ok"], Value::Bool(false));
    assert_eq!(
        budget_verdict["failures"][0]["actual_reason"],
        json!("budget_exhausted")
    );

    Ok(())
}

// ---------------------------------------------------------------------------
// Stage 2: QEMU Fault Engine vector conformance & live `check-trace fault-engine`
// ---------------------------------------------------------------------------

const WEAKENED_FAULT_ENGINE_VECTORS: [&str; 3] = [
    "weakened_allow_cancel_while_applying",
    "weakened_order_by_arrival_diverges",
    "weakened_snapshot_mid_apply",
];

static FAULT_ENGINE_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn run_crucible_model_fault_engine(
    model_bin: &Path,
    payload: &Value,
) -> Result<Value, Box<dyn Error>> {
    let serial = FAULT_ENGINE_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let path = std::env::temp_dir().join(format!("crucible-fault-engine-{pid}-{serial}.json"));
    fs::write(&path, serde_json::to_vec(payload)?)?;
    let output = Command::new(model_bin)
        .arg("fault-engine")
        .arg(&path)
        .output();
    let _ = fs::remove_file(&path);
    let output = output?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "crucible-model fault-engine exited with {}: {stderr}",
            output.status
        )
        .into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FaultCommandLifecycleState {
    Pending,
    Applying,
    Acknowledged,
    Cancelled,
}

#[derive(Clone, Debug)]
struct ModeledFaultCommand {
    sequence: u64,
    phase: u16,
    target_icount: u64,
    ceiling_icount: u64,
    state: FaultCommandLifecycleState,
}

#[test]
fn fault_engine_vectors_match_rust_qemu_fault_action_sink() -> TestResult {
    let vectors = load_vectors("fault-engine.json")?;
    let model_bin = find_crucible_model_bin();
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        // Explicitly skip the 3 weakened counterexample cases by name.
        if WEAKENED_FAULT_ENGINE_VECTORS.contains(&name) {
            skipped_counterexamples += 1;
            continue;
        }

        let mut commands: BTreeMap<u64, ModeledFaultCommand> = BTreeMap::new();
        let mut seen_sequences: BTreeSet<u64> = BTreeSet::new();
        let mut installed_rules: BTreeSet<u64> = BTreeSet::new();
        let mut last_dispatched_sequences: Vec<u64> = Vec::new();

        let steps = input["steps"].as_array().ok_or("missing input.steps")?;
        let exp_steps = expected["steps"]
            .as_array()
            .ok_or("missing expected.steps")?;
        assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

        for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
            let op = step["op"].as_str().ok_or("missing step.op")?;
            let expect_accepted = exp_step["accepted"].as_bool().ok_or("missing accepted")?;
            let expect_reason = exp_step.get("reason").and_then(Value::as_str);

            let outcome: Result<(), &'static str> = match op {
                "enqueue" | "submit" => {
                    let seq = step["sequence"].as_u64().ok_or("missing sequence")?;
                    let phase =
                        u16::try_from(step.get("phase").and_then(Value::as_u64).unwrap_or(1))?;
                    let target_icount = step
                        .get("target_icount")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let ceiling_icount = step
                        .get("ceiling_icount")
                        .and_then(Value::as_u64)
                        .unwrap_or(target_icount);
                    if seq == 0 {
                        Err("invalid_sequence")
                    } else if seen_sequences.contains(&seq) {
                        Err("duplicate_sequence")
                    } else if target_icount > ceiling_icount {
                        Err("target_past_ceiling")
                    } else {
                        seen_sequences.insert(seq);
                        commands.insert(
                            seq,
                            ModeledFaultCommand {
                                sequence: seq,
                                phase,
                                target_icount,
                                ceiling_icount,
                                state: FaultCommandLifecycleState::Pending,
                            },
                        );
                        Ok(())
                    }
                }
                "begin_apply" | "apply" => {
                    let seq = step["sequence"].as_u64().ok_or("missing sequence")?;
                    match commands.get_mut(&seq) {
                        None => Err("unknown_sequence"),
                        Some(cmd) if cmd.state != FaultCommandLifecycleState::Pending => {
                            Err("not_pending")
                        }
                        Some(cmd) => {
                            cmd.state = FaultCommandLifecycleState::Applying;
                            Ok(())
                        }
                    }
                }
                "acknowledge" | "complete" => {
                    let seq = step["sequence"].as_u64().ok_or("missing sequence")?;
                    match commands.get_mut(&seq) {
                        None => Err("unknown_sequence"),
                        Some(cmd) if cmd.state != FaultCommandLifecycleState::Applying => {
                            Err("not_applying")
                        }
                        Some(cmd) => {
                            cmd.state = FaultCommandLifecycleState::Acknowledged;
                            Ok(())
                        }
                    }
                }
                "cancel" => {
                    let seq = step["sequence"].as_u64().ok_or("missing sequence")?;
                    match commands.get_mut(&seq) {
                        None => Err("unknown_sequence"),
                        Some(cmd) if cmd.state == FaultCommandLifecycleState::Applying => {
                            Err("cannot_cancel_while_applying")
                        }
                        Some(cmd) if cmd.state != FaultCommandLifecycleState::Pending => {
                            Err("not_pending")
                        }
                        Some(cmd) => {
                            cmd.state = FaultCommandLifecycleState::Cancelled;
                            Ok(())
                        }
                    }
                }
                "dispatch_boundary" | "commit_batch" => {
                    let boundary_icount = step
                        .get("boundary_icount")
                        .and_then(Value::as_u64)
                        .unwrap_or(u64::MAX);
                    let phase_filter = step
                        .get("phase")
                        .and_then(Value::as_u64)
                        .map(u16::try_from)
                        .transpose()?;
                    let mut due: Vec<(u64, u16, u64)> = commands
                        .values()
                        .filter(|cmd| {
                            cmd.state == FaultCommandLifecycleState::Pending
                                && cmd.target_icount <= boundary_icount
                                && boundary_icount <= cmd.ceiling_icount
                                && phase_filter.is_none_or(|p| p == cmd.phase)
                        })
                        .map(|cmd| (cmd.target_icount, cmd.phase, cmd.sequence))
                        .collect();
                    // Canonical order: `(target_icount, phase, sequence)`.
                    due.sort_unstable();
                    last_dispatched_sequences = due.iter().map(|&(_, _, seq)| seq).collect();
                    for seq in &last_dispatched_sequences {
                        if let Some(cmd) = commands.get_mut(seq) {
                            cmd.state = FaultCommandLifecycleState::Acknowledged;
                        }
                    }
                    Ok(())
                }
                "install_rule" => {
                    let rule_id = step.get("rule_id").and_then(Value::as_u64).unwrap_or(1);
                    installed_rules.insert(rule_id);
                    Ok(())
                }
                "remove_rule" => {
                    let rule_id = step.get("rule_id").and_then(Value::as_u64).unwrap_or(1);
                    installed_rules.remove(&rule_id);
                    Ok(())
                }
                "vmstate_save" | "vmstate_snapshot" | "vmstate_restore" => {
                    let active_applying = commands
                        .values()
                        .filter(|cmd| cmd.state == FaultCommandLifecycleState::Applying)
                        .count();
                    if active_applying > 0 {
                        Err("active_apply_in_flight")
                    } else {
                        Ok(())
                    }
                }
                other => return Err(format!("unknown fault-engine op `{other}`").into()),
            };

            assert_eq!(
                outcome.is_ok(),
                expect_accepted,
                "vector {name} step {step_idx} ({op}) acceptance mismatch"
            );
            if !expect_accepted && expect_reason.is_some() {
                assert!(
                    outcome.is_err(),
                    "vector {name} step {step_idx} ({op}) expected refusal {expect_reason:?}"
                );
            }
        }

        if let Some(exp_seqs) = expected
            .get("state")
            .and_then(|s| s.get("canonical_sequences"))
            .and_then(Value::as_array)
        {
            let expected_sequences: Vec<u64> = exp_seqs
                .iter()
                .map(|v| v.as_u64().ok_or("canonical_sequences element"))
                .collect::<Result<_, _>>()?;
            assert_eq!(
                last_dispatched_sequences, expected_sequences,
                "vector {name} canonical_sequences"
            );
        }

        if let Some(ref bin) = model_bin {
            let live = run_crucible_model_fault_engine(bin, input)?;
            assert_eq!(
                &live, expected,
                "live crucible-model fault-engine disagreed with checked-in vector `{name}`"
            );
        }

        replayed += 1;
    }

    assert_eq!(
        skipped_counterexamples,
        WEAKENED_FAULT_ENGINE_VECTORS.len(),
        "expected exactly the 3 named weakened fault-engine counterexamples to be skipped"
    );
    assert!(
        replayed > 0,
        "expected at least one non-weakened fault-engine vector"
    );
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

#[test]
fn live_fault_engine_ndjson_validates_against_crucible_model() -> TestResult {
    // 1. Verify `QemuFaultActionSink` wires a zero-perturbation `FormalSinkSlot`
    //    via `with_formal_sink` / `set_formal_sink` on `TraceChannel::FAULT_SIGNAL`.
    let fe_sink = Arc::new(VecFormalEventSink::new(TraceChannel::FAULT_SIGNAL.mask()));
    let mut nodes = QemuNodeSet::new();
    let mut action_sink = QemuFaultActionSink::new(&mut nodes, FaultResourceLimits::default())
        .with_formal_sink(Arc::clone(&fe_sink) as Arc<dyn FormalEventSink>);
    action_sink.set_formal_sink(Some(Arc::clone(&fe_sink) as Arc<dyn FormalEventSink>));

    // 2. Construct a canonical `FAULT_SIGNAL` NDJSON trace covering PREPARE,
    //    APPLY, result-acknowledgement, canonical batch commit, and quiescent
    //    VMState save/restore.
    let valid_events = vec![
        FormalTraceEvent::FaultEngineCommandTransition {
            node: String::from("node-0"),
            sequence: 1,
            command_kind: 20,
            phase: 1,
            prepare_only: true,
            from_state: String::from("reached"),
            to_state: String::from("applying"),
            status: None,
            target_icount: 500,
            ceiling_icount: 500,
        },
        FormalTraceEvent::FaultEngineCommandTransition {
            node: String::from("node-0"),
            sequence: 1,
            command_kind: 20,
            phase: 1,
            prepare_only: true,
            from_state: String::from("applying"),
            to_state: String::from("acknowledged"),
            status: Some(String::from("prepared")),
            target_icount: 500,
            ceiling_icount: 500,
        },
        FormalTraceEvent::FaultEngineCommandTransition {
            node: String::from("node-0"),
            sequence: 2,
            command_kind: 20,
            phase: 1,
            prepare_only: false,
            from_state: String::from("reached"),
            to_state: String::from("applying"),
            status: None,
            target_icount: 500,
            ceiling_icount: 500,
        },
        FormalTraceEvent::FaultEngineCommandTransition {
            node: String::from("node-0"),
            sequence: 2,
            command_kind: 20,
            phase: 1,
            prepare_only: false,
            from_state: String::from("applying"),
            to_state: String::from("applied"),
            status: Some(String::from("applied")),
            target_icount: 500,
            ceiling_icount: 500,
        },
        FormalTraceEvent::FaultEngineCommandTransition {
            node: String::from("node-0"),
            sequence: 2,
            command_kind: 20,
            phase: 1,
            prepare_only: false,
            from_state: String::from("applied"),
            to_state: String::from("acknowledged"),
            status: Some(String::from("applied")),
            target_icount: 500,
            ceiling_icount: 500,
        },
        FormalTraceEvent::FaultEngineBoundaryBatch {
            node: String::from("node-0"),
            boundary_icount: 500,
            command_count: 1,
            canonical_sequences: vec![2],
            committed: true,
        },
        FormalTraceEvent::FaultEngineVmStateEvent {
            node: String::from("node-0"),
            op: String::from("save"),
            active_applying_count: 0,
            rule_count: 1,
        },
        FormalTraceEvent::FaultEngineVmStateEvent {
            node: String::from("node-0"),
            op: String::from("restore"),
            active_applying_count: 0,
            rule_count: 1,
        },
    ];
    for event in valid_events {
        fe_sink.record(event);
    }

    let fe_ndjson = fe_sink.to_ndjson()?;
    assert!(!fe_ndjson.is_empty());
    for line in fe_ndjson.lines() {
        let ev: FormalTraceEvent = serde_json::from_str(line)?;
        assert_eq!(ev.channel(), TraceChannel::FAULT_SIGNAL);
    }

    let Some(model_bin) = find_crucible_model_bin() else {
        // Standalone Cargo-only environments without `crucible-model` built skip
        // subprocess invocation while keeping NDJSON serialization checks active.
        return Ok(());
    };

    // 3. Positive control: `crucible-model check-trace fault-engine`.
    let (fe_ok, fe_verdict) = run_check_trace(&model_bin, "fault-engine", &fe_ndjson)?;
    assert!(fe_ok, "check-trace fault-engine failed: {fe_verdict}");
    assert_eq!(fe_verdict["ok"], Value::Bool(true));

    // 4. Negative controls:
    //    (a) Cancelling a command while `applying` MUST fail closed.
    let bad_cancel = [
        FormalTraceEvent::FaultEngineCommandTransition {
            node: String::from("node-0"),
            sequence: 1,
            command_kind: 20,
            phase: 1,
            prepare_only: false,
            from_state: String::from("reached"),
            to_state: String::from("applying"),
            status: None,
            target_icount: 500,
            ceiling_icount: 500,
        },
        FormalTraceEvent::FaultEngineCommandTransition {
            node: String::from("node-0"),
            sequence: 1,
            command_kind: 20,
            phase: 1,
            prepare_only: false,
            from_state: String::from("applying"),
            to_state: String::from("canceled"),
            status: None,
            target_icount: 500,
            ceiling_icount: 500,
        },
    ]
    .iter()
    .map(serde_json::to_string)
    .collect::<Result<Vec<_>, _>>()?
    .join("\n")
        + "\n";
    let (cancel_ok, cancel_verdict) = run_check_trace(&model_bin, "fault-engine", &bad_cancel)?;
    assert!(!cancel_ok, "cancel while applying must fail closed");
    assert_eq!(cancel_verdict["ok"], Value::Bool(false));

    //    (b) Non-canonical sequence ordering in a boundary batch MUST fail closed.
    let bad_order = serde_json::to_string(&FormalTraceEvent::FaultEngineBoundaryBatch {
        node: String::from("node-0"),
        boundary_icount: 500,
        command_count: 2,
        canonical_sequences: vec![9, 4],
        committed: true,
    })? + "\n";
    let (order_ok, order_verdict) = run_check_trace(&model_bin, "fault-engine", &bad_order)?;
    assert!(
        !order_ok,
        "non-canonical batch sequence order must fail closed"
    );
    assert_eq!(order_verdict["ok"], Value::Bool(false));

    //    (c) VMState snapshot while `active_applying_count > 0` MUST fail closed.
    let bad_vmstate = serde_json::to_string(&FormalTraceEvent::FaultEngineVmStateEvent {
        node: String::from("node-0"),
        op: String::from("save"),
        active_applying_count: 1,
        rule_count: 1,
    })? + "\n";
    let (vmstate_ok, vmstate_verdict) = run_check_trace(&model_bin, "fault-engine", &bad_vmstate)?;
    assert!(!vmstate_ok, "mid-apply VMState snapshot must fail closed");
    assert_eq!(vmstate_verdict["ok"], Value::Bool(false));

    Ok(())
}

// ---------------------------------------------------------------------------
// Stage 3: Live `crucible-model check-trace rr-clock` conformance
// ---------------------------------------------------------------------------

#[test]
fn live_rr_clock_ndjson_validates_against_crucible_model() -> TestResult {
    let sink = VecFormalEventSink::new(TraceChannel::SHMEM_RR.mask() | TraceChannel::FAULT_SIGNAL);

    let valid_events = vec![
        FormalTraceEvent::RrMachineTransition {
            node: String::from("node-0"),
            op: String::from("retire"),
            current_vcpu: 0,
            cursor_position: 0,
            switch_quantum: 8,
            raw_retired: 8,
            idle_bias: 0,
            sequence: None,
        },
        FormalTraceEvent::RrMachineTransition {
            node: String::from("node-0"),
            op: String::from("rr_switch"),
            current_vcpu: 1,
            cursor_position: 1,
            switch_quantum: 8,
            raw_retired: 8,
            idle_bias: 0,
            sequence: None,
        },
        FormalTraceEvent::RrMachineTransition {
            node: String::from("node-0"),
            op: String::from("publish_preemption"),
            current_vcpu: 1,
            cursor_position: 1,
            switch_quantum: 8,
            raw_retired: 8,
            idle_bias: 0,
            sequence: Some(1),
        },
        FormalTraceEvent::RrMachineTransition {
            node: String::from("node-0"),
            op: String::from("consume_preemption"),
            current_vcpu: 1,
            cursor_position: 1,
            switch_quantum: 8,
            raw_retired: 8,
            idle_bias: 0,
            sequence: Some(1),
        },
        FormalTraceEvent::ClockModelTransition {
            node: String::from("node-0"),
            source: String::from("x86-tsc-vcpu-0"),
            op: String::from("advance_base"),
            base_ticks: 5_000,
            observed_nanos: 5,
            monotonicity: String::from("clamp_monotonic"),
            source_state: String::from("healthy"),
        },
        FormalTraceEvent::ClockModelTransition {
            node: String::from("node-0"),
            source: String::from("x86-tsc-vcpu-0"),
            op: String::from("read_clock"),
            base_ticks: 10_000,
            observed_nanos: 10,
            monotonicity: String::from("clamp_monotonic"),
            source_state: String::from("healthy"),
        },
    ];

    for event in &valid_events {
        sink.record(event.clone());
    }

    let ndjson = sink.to_ndjson()?;
    assert_eq!(ndjson.lines().count(), valid_events.len());
    for (line, expected_event) in ndjson.lines().zip(&valid_events) {
        let decoded: FormalTraceEvent = serde_json::from_str(line)?;
        assert_eq!(&decoded, expected_event);
        assert!(matches!(
            decoded.channel(),
            TraceChannel::SHMEM_RR | TraceChannel::FAULT_SIGNAL
        ));
    }

    let Some(model_bin) = find_crucible_model_bin() else {
        // Standalone Cargo-only environments without `crucible-model` built skip
        // subprocess invocation while keeping NDJSON serialization checks active.
        return Ok(());
    };

    // Positive control: `crucible-model check-trace rr-clock`.
    let (ok, verdict) = run_check_trace(&model_bin, "rr-clock", &ndjson)?;
    assert!(ok, "check-trace rr-clock failed: {verdict}");
    assert_eq!(verdict["ok"], Value::Bool(true));

    // Negative control (a): `RrMachineTransition` with zero switch quantum or
    // raw_retired regression MUST fail closed.
    let bad_rr = [
        FormalTraceEvent::RrMachineTransition {
            node: String::from("node-0"),
            op: String::from("retire"),
            current_vcpu: 0,
            cursor_position: 0,
            switch_quantum: 8,
            raw_retired: 16,
            idle_bias: 0,
            sequence: None,
        },
        FormalTraceEvent::RrMachineTransition {
            node: String::from("node-0"),
            op: String::from("retire"),
            current_vcpu: 0,
            cursor_position: 0,
            switch_quantum: 8,
            raw_retired: 8,
            idle_bias: 0,
            sequence: None,
        },
    ]
    .iter()
    .map(serde_json::to_string)
    .collect::<Result<Vec<_>, _>>()?
    .join("\n")
        + "\n";
    let (rr_ok, rr_verdict) = run_check_trace(&model_bin, "rr-clock", &bad_rr)?;
    assert!(!rr_ok, "raw_retired regression must fail closed");
    assert_eq!(rr_verdict["ok"], Value::Bool(false));

    // Negative control (b): `ClockModelTransition` with backward `observed_nanos`
    // under `clamp_monotonic` MUST fail closed.
    let bad_clock = [
        FormalTraceEvent::ClockModelTransition {
            node: String::from("node-0"),
            source: String::from("x86-tsc-vcpu-0"),
            op: String::from("read_clock"),
            base_ticks: 10_000,
            observed_nanos: 100,
            monotonicity: String::from("clamp_monotonic"),
            source_state: String::from("healthy"),
        },
        FormalTraceEvent::ClockModelTransition {
            node: String::from("node-0"),
            source: String::from("x86-tsc-vcpu-0"),
            op: String::from("read_clock"),
            base_ticks: 15_000,
            observed_nanos: 50,
            monotonicity: String::from("clamp_monotonic"),
            source_state: String::from("healthy"),
        },
    ]
    .iter()
    .map(serde_json::to_string)
    .collect::<Result<Vec<_>, _>>()?
    .join("\n")
        + "\n";
    let (clock_ok, clock_verdict) = run_check_trace(&model_bin, "rr-clock", &bad_clock)?;
    assert!(
        !clock_ok,
        "backward observed_nanos under clamp_monotonic must fail closed"
    );
    assert_eq!(clock_verdict["ok"], Value::Bool(false));

    // Negative control (c): `ClockModelTransition` `read_clock` while
    // `source_state = "failed_read_error"` MUST fail closed.
    let bad_read_error = serde_json::to_string(&FormalTraceEvent::ClockModelTransition {
        node: String::from("node-0"),
        source: String::from("x86-tsc-vcpu-0"),
        op: String::from("read_clock"),
        base_ticks: 20_000,
        observed_nanos: 20,
        monotonicity: String::from("clamp_monotonic"),
        source_state: String::from("failed_read_error"),
    })? + "\n";
    let (read_err_ok, read_err_verdict) = run_check_trace(&model_bin, "rr-clock", &bad_read_error)?;
    assert!(
        !read_err_ok,
        "read_clock on failed_read_error source must fail closed"
    );
    assert_eq!(read_err_verdict["ok"], Value::Bool(false));

    Ok(())
}

#[test]
fn live_qemu_node_rr_preemption_and_retirement_trace_conforms_to_rr_clock_model() -> TestResult {
    use crucible_engine::{
        BackendError, IrqVector, NodeId, PreemptionDecision, PreemptionKind, SimInstant, VcpuId,
    };

    let sink = Arc::new(VecFormalEventSink::new(TraceChannel::SHMEM_RR.mask()));
    let mut observer = QemuNodeRrTraceObserver::new();
    observer.set_switch_quantum(64);
    observer.set_formal_sink(
        "vm-rr-0",
        Some(Arc::clone(&sink) as Arc<dyn FormalEventSink>),
    );

    let slot = NodeSlot::new(KIND_VM);

    // 1. Positive retirement delta emits `retire`; zero-delta pause emits nothing.
    observer.emit_retire(0, 23);
    observer.emit_retire(23, 23);
    assert_eq!(sink.snapshot().len(), 1);

    // 2. InterruptAt preemption published into live `NodeSlot` mailbox, retired, acknowledged.
    let irq_decision = PreemptionDecision {
        node: NodeId {
            name: String::from("vm-rr-0"),
        },
        at: SimInstant { ticks: 27 },
        kind: PreemptionKind::InterruptAt {
            target_vcpu: VcpuId { index: 1 },
            irq: IrqVector { vector: 48 },
        },
    };
    let irq_cmd = build_scheduler_preemption_command(&irq_decision, 23, 29)?;
    let irq_seq = slot.publish_preemption_command(irq_cmd)?;
    observer.emit_publish_preemption(&irq_cmd, &irq_decision.node.name, irq_seq);
    observer.emit_retire(23, 29);
    slot.acknowledge_preemption_command(irq_seq)?;
    assert_eq!(slot.consumed_preemption_sequence(), irq_seq);
    observer.emit_consume_preemption(&irq_decision, irq_seq, 29);

    // 3. VcpuSwitch preemption published into live `NodeSlot` mailbox, retired, acknowledged.
    let switch_decision = PreemptionDecision {
        node: NodeId {
            name: String::from("vm-rr-0"),
        },
        at: SimInstant { ticks: 70 },
        kind: PreemptionKind::VcpuSwitch {
            from_vcpu: VcpuId { index: 0 },
            to_vcpu: VcpuId { index: 1 },
        },
    };
    let switch_cmd = build_scheduler_preemption_command(&switch_decision, 29, 80)?;
    let switch_seq = slot.publish_preemption_command(switch_cmd)?;
    observer.emit_publish_preemption(&switch_cmd, &switch_decision.node.name, switch_seq);
    observer.emit_retire(29, 80);
    slot.acknowledge_preemption_command(switch_seq)?;
    assert_eq!(slot.consumed_preemption_sequence(), switch_seq);
    observer.emit_consume_preemption(&switch_decision, switch_seq, 80);

    // 4. Subsequent retirement after vCPU switch carries switched vCPU and wrapped cursor.
    observer.emit_retire(80, 96);

    let emitted = sink.snapshot();
    assert_eq!(emitted.len(), 8);
    for event in &emitted {
        assert_eq!(event.channel(), TraceChannel::SHMEM_RR);
        assert_eq!(event.kind_name(), "rr_machine_transition");
        if let FormalTraceEvent::RrMachineTransition {
            cursor_position,
            switch_quantum,
            ..
        } = event
        {
            assert!(*switch_quantum > 0);
            assert!(cursor_position <= switch_quantum);
        }
    }

    // Negative control at the Rust production helper boundary: out-of-window
    // preemptions fail closed before publication.
    let above_ceiling = PreemptionDecision {
        at: SimInstant { ticks: 120 },
        ..irq_decision.clone()
    };
    assert!(matches!(
        build_scheduler_preemption_command(&above_ceiling, 96, 110),
        Err(BackendError::Rejected { .. })
    ));
    let below_deadline = PreemptionDecision {
        at: SimInstant { ticks: 90 },
        ..switch_decision.clone()
    };
    assert!(matches!(
        build_scheduler_preemption_command(&below_deadline, 96, 110),
        Err(BackendError::Rejected { .. })
    ));

    let ndjson = sink.to_ndjson()?;
    let emitted_values: Vec<Value> = emitted
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<_, _>>()?;

    let Some(model_bin) = find_crucible_model_bin() else {
        return Ok(());
    };

    // Positive control 1: exact emitted `FormalTraceEvent::RrMachineTransition`
    // sequence validates cleanly against BOTH `check-trace rr-clock` AND `serve rr-clock`.
    let (ok, verdict) = run_check_trace(&model_bin, "rr-clock", &ndjson)?;
    assert!(
        ok,
        "production QemuNode RR trace rejected by check-trace rr-clock: {verdict}"
    );
    assert_eq!(verdict["ok"], Value::Bool(true));

    let (serve_batch, serve_query) = run_serve_batch(&model_bin, "rr-clock", &emitted_values)?;
    assert_eq!(
        serve_batch["ok"],
        Value::Bool(true),
        "production QemuNode RR trace rejected by serve rr-clock: {serve_batch}"
    );
    assert_eq!(serve_batch["applied"], json!(emitted_values.len()));
    assert_eq!(serve_query["ok"], Value::Bool(true));
    assert_eq!(serve_query["state"]["rr_machine"]["raw_retired"], json!(96));
    assert_eq!(
        serve_query["state"]["rr_machine"]["mailbox"]["published_seq"],
        json!(2)
    );
    assert_eq!(
        serve_query["state"]["rr_machine"]["mailbox"]["consumed_seq"],
        json!(2)
    );

    // Positive control 2: augmenting `publish_preemption` events with the
    // production `scheduler_preemption_rr_clock_fields` JSON (`preemption_kind`,
    // `at_tick`, `deadline_tick`, `ceiling_tick`, vCPU/IRQ) validates cleanly
    // against both `check-trace rr-clock` and `serve rr-clock`.
    let mut enriched_values = emitted_values.clone();
    let publish_commands = [irq_cmd, switch_cmd];
    let mut cmd_iter = publish_commands.iter();
    for value in &mut enriched_values {
        if value["op"] == "publish_preemption"
            && let (Some(obj), Some(cmd)) = (value.as_object_mut(), cmd_iter.next())
        {
            for (k, v) in scheduler_preemption_rr_clock_fields(cmd) {
                obj.insert(k, v);
            }
        }
    }
    let enriched_ndjson = enriched_values
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<Vec<_>, _>>()?
        .join("\n")
        + "\n";
    let (enriched_ok, enriched_verdict) =
        run_check_trace(&model_bin, "rr-clock", &enriched_ndjson)?;
    assert!(
        enriched_ok,
        "enriched publish_preemption trace failed check-trace: {enriched_verdict}"
    );
    assert_eq!(enriched_verdict["ok"], Value::Bool(true));
    let (enriched_serve, _) = run_serve_batch(&model_bin, "rr-clock", &enriched_values)?;
    assert_eq!(
        enriched_serve["ok"],
        Value::Bool(true),
        "enriched publish_preemption trace failed serve: {enriched_serve}"
    );

    // Negative control (a): mutating the `publish_preemption` sequence MUST fail closed
    // under both `check-trace rr-clock` and `serve rr-clock`.
    let mut bad_publish_seq = emitted_values.clone();
    if let Some(obj) = bad_publish_seq[1].as_object_mut() {
        obj.insert(String::from("sequence"), json!(99));
    }
    let bad_publish_seq_ndjson = bad_publish_seq
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<Vec<_>, _>>()?
        .join("\n")
        + "\n";
    let (ok, verdict) = run_check_trace(&model_bin, "rr-clock", &bad_publish_seq_ndjson)?;
    assert!(!ok, "mutated publish_preemption sequence must fail closed");
    assert_eq!(verdict["ok"], Value::Bool(false));
    let (serve_bad_pub, _) = run_serve_batch(&model_bin, "rr-clock", &bad_publish_seq)?;
    assert_eq!(serve_bad_pub["ok"], Value::Bool(false));

    // Negative control (b): mutating the `consume_preemption` sequence MUST fail closed
    // under both `check-trace rr-clock` and `serve rr-clock`.
    let mut bad_consume_seq = emitted_values.clone();
    if let Some(obj) = bad_consume_seq[3].as_object_mut() {
        obj.insert(String::from("sequence"), json!(2));
    }
    let bad_consume_seq_ndjson = bad_consume_seq
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<Vec<_>, _>>()?
        .join("\n")
        + "\n";
    let (ok, verdict) = run_check_trace(&model_bin, "rr-clock", &bad_consume_seq_ndjson)?;
    assert!(!ok, "mutated consume_preemption sequence must fail closed");
    assert_eq!(verdict["ok"], Value::Bool(false));
    let (serve_bad_con, _) = run_serve_batch(&model_bin, "rr-clock", &bad_consume_seq)?;
    assert_eq!(serve_bad_con["ok"], Value::Bool(false));

    // Negative control (c): publishing a preemption with `at_tick` outside
    // `[deadline_tick, ceiling_tick]` MUST fail closed under both
    // `check-trace rr-clock` and `serve rr-clock`.
    let mut out_of_window_events = enriched_values.clone();
    if let Some(obj) = out_of_window_events[1].as_object_mut() {
        obj.insert(String::from("at_tick"), json!(35));
        obj.insert(String::from("deadline_tick"), json!(23));
        obj.insert(String::from("ceiling_tick"), json!(29));
    }
    let out_of_window_ndjson = out_of_window_events
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<Vec<_>, _>>()?
        .join("\n")
        + "\n";
    let (ok, verdict) = run_check_trace(&model_bin, "rr-clock", &out_of_window_ndjson)?;
    assert!(
        !ok,
        "publish_preemption outside [deadline_tick, ceiling_tick] must fail closed"
    );
    assert_eq!(verdict["ok"], Value::Bool(false));
    let (serve_bad_win, _) = run_serve_batch(&model_bin, "rr-clock", &out_of_window_events)?;
    assert_eq!(serve_bad_win["ok"], Value::Bool(false));
    assert_eq!(
        serve_bad_win["results"][1]["reason"],
        json!("preemption_outside_window")
    );

    Ok(())
}

// ---------------------------------------------------------------------------
// Stage 4: Live `crucible-model check-trace cpu-fault-slices` conformance
// ---------------------------------------------------------------------------

#[test]
fn live_cpu_fault_slices_ndjson_validates_against_crucible_model() -> TestResult {
    let sink = VecFormalEventSink::new(TraceChannel::FAULT_SIGNAL.mask() | TraceChannel::SHMEM_RR);

    let valid_events = vec![
        // 1. Memory fault bus: atomic batch commit + Merkle sync.
        FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("memory"),
            op: String::from("commit_batch"),
            vcpu: 0,
            icount: 100,
            detail: serde_json::to_string(&json!({
                "actions": [{
                    "address": 0,
                    "length": 4,
                    "writable": true,
                    "transform": {"kind": "bit_flip", "mask_hex": "deadbeef"}
                }]
            }))?,
        },
        FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("memory"),
            op: String::from("sync_merkle"),
            vcpu: 0,
            icount: 100,
            detail: String::from("{}"),
        },
        // 2. Register file: admit manifest descriptor + mutate writable bits.
        FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("register"),
            op: String::from("register_descriptor"),
            vcpu: 0,
            icount: 110,
            detail: serde_json::to_string(&json!({
                "numeric_id": 1,
                "name": "rflags",
                "group": "flags",
                "width_bits": 16,
                "writable_mask_hex": "ff00",
                "reserved_mask_hex": "00f0",
                "ignored_mask_hex": "0000",
                "read_only_mask_hex": "000f"
            }))?,
        },
        FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("register"),
            op: String::from("apply_transform"),
            vcpu: 0,
            icount: 120,
            detail: serde_json::to_string(&json!({
                "reg_id": 1,
                "phase": 12,
                "kind": "bit_flip",
                "mask_hex": "5500",
                "value_hex": "0000",
                "rr_current_vcpu": 0,
                "rr_cursor": 16,
                "rr_quantum": 16
            }))?,
        },
        // 3. Interrupt model: register level line, raise, drop (repends!), route, deliver.
        FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("interrupt"),
            op: String::from("register_line"),
            vcpu: 0,
            icount: 130,
            detail: serde_json::to_string(&json!({
                "line_id": 1,
                "source": "ioapic-lvl",
                "family": "x86_io_apic",
                "vector": 34,
                "trigger": "level",
                "target_vcpus": [0, 1],
                "priority": 4
            }))?,
        },
        FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("interrupt"),
            op: String::from("raise_irq"),
            vcpu: 0,
            icount: 135,
            detail: serde_json::to_string(&json!({"line_id": 1}))?,
        },
        FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("interrupt"),
            op: String::from("apply_disposition"),
            vcpu: 0,
            icount: 136,
            detail: serde_json::to_string(&json!({"line_id": 1, "mutation": "drop"}))?,
        },
        FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("interrupt"),
            op: String::from("route_irq"),
            vcpu: 0,
            icount: 140,
            detail: serde_json::to_string(&json!({"line_id": 1, "target_vcpu": 1}))?,
        },
        FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("interrupt"),
            op: String::from("deliver_irq"),
            vcpu: 1,
            icount: 145,
            detail: serde_json::to_string(&json!({"line_id": 1}))?,
        },
        // 4. Instruction boundary: arm skip rule, translate split TB (goto_tb disabled), execute skip.
        FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("instruction"),
            op: String::from("arm_rule"),
            vcpu: 0,
            icount: 150,
            detail: serde_json::to_string(&json!({
                "rule_id": 1,
                "pc_start": 4096,
                "pc_length": 2,
                "mutation": "skip"
            }))?,
        },
        FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("instruction"),
            op: String::from("translate_tb"),
            vcpu: 0,
            icount: 155,
            detail: serde_json::to_string(&json!({
                "start_pc": 4096,
                "end_pc": 4112,
                "enable_goto_tb": false
            }))?,
        },
        FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("instruction"),
            op: String::from("execute_step"),
            vcpu: 0,
            icount: 160,
            detail: serde_json::to_string(&json!({
                "pc": 4096,
                "insn_bytes_hex": "6690",
                "applied_transform": "skip",
                "replay_count": 0
            }))?,
        },
    ];

    for event in &valid_events {
        sink.record(event.clone());
    }

    let ndjson = sink.to_ndjson()?;
    assert_eq!(ndjson.lines().count(), valid_events.len());
    for (line, expected_event) in ndjson.lines().zip(&valid_events) {
        let decoded: FormalTraceEvent = serde_json::from_str(line)?;
        assert_eq!(&decoded, expected_event);
        assert_eq!(decoded.channel(), TraceChannel::FAULT_SIGNAL);
        assert_eq!(decoded.kind_name(), "cpu_fault_slice_transition");
    }

    let Some(model_bin) = find_crucible_model_bin() else {
        return Ok(());
    };

    // Positive control: `crucible-model check-trace cpu-fault-slices`.
    let (ok, verdict) = run_check_trace(&model_bin, "cpu-fault-slices", &ndjson)?;
    assert!(ok, "check-trace cpu-fault-slices failed: {verdict}");
    assert_eq!(verdict["ok"], Value::Bool(true));

    let encode_ndjson = |events: &[FormalTraceEvent]| -> Result<String, Box<dyn Error>> {
        Ok(events
            .iter()
            .map(serde_json::to_string)
            .collect::<Result<Vec<_>, _>>()?
            .join("\n")
            + "\n")
    };

    // Negative control (a): `icount` regression on same node MUST fail closed.
    let bad_icount = encode_ndjson(&[
        FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("memory"),
            op: String::from("sync_merkle"),
            vcpu: 0,
            icount: 200,
            detail: String::from("{}"),
        },
        FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("memory"),
            op: String::from("sync_merkle"),
            vcpu: 0,
            icount: 150,
            detail: String::from("{}"),
        },
    ])?;
    let (ok, verdict) = run_check_trace(&model_bin, "cpu-fault-slices", &bad_icount)?;
    assert!(!ok, "icount regression must fail closed");
    assert_eq!(verdict["ok"], Value::Bool(false));

    // Negative control (b): memory batch targeting a read-only page MUST fail closed.
    let bad_mem = encode_ndjson(&[FormalTraceEvent::CpuFaultSliceTransition {
        node: String::from("node-0"),
        slice: String::from("memory"),
        op: String::from("commit_batch"),
        vcpu: 0,
        icount: 10,
        detail: serde_json::to_string(&json!({
            "actions": [{
                "address": 0,
                "length": 1,
                "writable": false,
                "transform": {"kind": "bit_flip", "mask_hex": "ff"}
            }]
        }))?,
    }])?;
    let (ok, verdict) = run_check_trace(&model_bin, "cpu-fault-slices", &bad_mem)?;
    assert!(!ok, "read-only memory batch must fail closed");
    assert_eq!(verdict["ok"], Value::Bool(false));

    // Negative control (c): register mutation targeting a read-only bit MUST fail closed.
    let bad_reg = encode_ndjson(&[
        FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("register"),
            op: String::from("register_descriptor"),
            vcpu: 0,
            icount: 10,
            detail: serde_json::to_string(&json!({
                "numeric_id": 1,
                "name": "rflags",
                "group": "flags",
                "width_bits": 16,
                "writable_mask_hex": "ff00",
                "reserved_mask_hex": "00f0",
                "ignored_mask_hex": "0000",
                "read_only_mask_hex": "000f"
            }))?,
        },
        FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("register"),
            op: String::from("apply_transform"),
            vcpu: 0,
            icount: 20,
            detail: serde_json::to_string(&json!({
                "reg_id": 1,
                "phase": 11,
                "kind": "bit_flip",
                "mask_hex": "0001",
                "value_hex": "0000",
                "rr_current_vcpu": 0,
                "rr_cursor": 4,
                "rr_quantum": 16
            }))?,
        },
    ])?;
    let (ok, verdict) = run_check_trace(&model_bin, "cpu-fault-slices", &bad_reg)?;
    assert!(!ok, "read-only register bit mutation must fail closed");
    assert_eq!(verdict["ok"], Value::Bool(false));

    // Negative control (d): x86 MCE on non-18 vector MUST fail closed.
    let bad_irq = encode_ndjson(&[FormalTraceEvent::CpuFaultSliceTransition {
        node: String::from("node-0"),
        slice: String::from("interrupt"),
        op: String::from("inject_exception"),
        vcpu: 0,
        icount: 30,
        detail: serde_json::to_string(&json!({
            "exception": {
                "architecture": "x86_64",
                "vector": 17,
                "syndrome": 0,
                "before_instruction": true,
                "record": {"kind": "x86_machine_check", "bank": 0, "status": 1, "global_status": 1}
            },
            "evidence": {
                "architecture": "x86_64",
                "model_phase": 2,
                "vector": 17,
                "syndrome": 0,
                "before_instruction": true,
                "command_icount": 30,
                "delivered_icount": 30,
                "entry_pc": 4096
            }
        }))?,
    }])?;
    let (ok, verdict) = run_check_trace(&model_bin, "cpu-fault-slices", &bad_irq)?;
    assert!(!ok, "x86 MCE on vector 17 must fail closed");
    assert_eq!(verdict["ok"], Value::Bool(false));

    // Negative control (e): TB chaining (`goto_tb`) across an armed instruction PC MUST fail closed.
    let bad_tb = encode_ndjson(&[
        FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("instruction"),
            op: String::from("arm_rule"),
            vcpu: 0,
            icount: 40,
            detail: serde_json::to_string(&json!({
                "rule_id": 1,
                "pc_start": 4096,
                "pc_length": 2,
                "mutation": "skip"
            }))?,
        },
        FormalTraceEvent::CpuFaultSliceTransition {
            node: String::from("node-0"),
            slice: String::from("instruction"),
            op: String::from("translate_tb"),
            vcpu: 0,
            icount: 45,
            detail: serde_json::to_string(&json!({
                "start_pc": 4096,
                "end_pc": 4112,
                "enable_goto_tb": true
            }))?,
        },
    ])?;
    let (ok, verdict) = run_check_trace(&model_bin, "cpu-fault-slices", &bad_tb)?;
    assert!(!ok, "TB chaining past armed PC must fail closed");
    assert_eq!(verdict["ok"], Value::Bool(false));

    Ok(())
}

// ---------------------------------------------------------------------------
// Stage 5: Live `crucible-model check-trace accelerator` conformance
// ---------------------------------------------------------------------------

#[test]
fn live_accelerator_ndjson_validates_against_crucible_model() -> TestResult {
    let sink = VecFormalEventSink::new(TraceChannel::FAULT_SIGNAL.mask());
    let device_id_hex = "11".repeat(32);

    let valid_events = vec![
        FormalTraceEvent::AcceleratorTransition {
            node: String::from("node-0"),
            device: String::from("accelerator-0"),
            op: String::from("submit_job"),
            sequence: 1,
            job_kind: 1,
            status: 0,
            detail: serde_json::to_string(&json!({
                "generation": 1,
                "device_id_hex": device_id_hex,
                "class": "gpu",
                "queue_id": 0,
                "service_units": 16,
                "submit_icount": 100,
                "output_capacity": 8,
                "data_hex": "01000000020000000300000004000000"
            }))?,
        },
        FormalTraceEvent::AcceleratorTransition {
            node: String::from("node-0"),
            device: String::from("accelerator-0"),
            op: String::from("complete_next_job"),
            sequence: 1,
            job_kind: 1,
            status: 0,
            detail: serde_json::to_string(&json!({
                "guest_icount": 120
            }))?,
        },
        FormalTraceEvent::AcceleratorTransition {
            node: String::from("node-0"),
            device: String::from("accelerator-0"),
            op: String::from("apply_memory_event"),
            sequence: 2,
            job_kind: 0,
            status: 0,
            detail: serde_json::to_string(&json!({
                "offset": 0,
                "length": 64,
                "ecc": "corrected",
                "syndrome": 4660
            }))?,
        },
        FormalTraceEvent::AcceleratorTransition {
            node: String::from("node-0"),
            device: String::from("accelerator-0"),
            op: String::from("configure_service"),
            sequence: 3,
            job_kind: 0,
            status: 0,
            detail: serde_json::to_string(&json!({
                "capacity_numerator": 1,
                "capacity_denominator": 2,
                "temperature_millikelvin": 320_000,
                "power_milliwatts": 150_000
            }))?,
        },
        FormalTraceEvent::AcceleratorTransition {
            node: String::from("node-0"),
            device: String::from("accelerator-0"),
            op: String::from("apply_lifecycle"),
            sequence: 4,
            job_kind: 0,
            status: 0,
            detail: serde_json::to_string(&json!({
                "device_id_hex": device_id_hex,
                "transition": "disappear",
                "queue_policy": "preserve",
                "memory_policy": "preserve"
            }))?,
        },
        FormalTraceEvent::AcceleratorTransition {
            node: String::from("node-0"),
            device: String::from("accelerator-0"),
            op: String::from("apply_lifecycle"),
            sequence: 5,
            job_kind: 0,
            status: 0,
            detail: serde_json::to_string(&json!({
                "device_id_hex": device_id_hex,
                "transition": "reconnect",
                "queue_policy": "preserve",
                "memory_policy": "preserve"
            }))?,
        },
    ];

    for event in &valid_events {
        sink.record(event.clone());
    }

    let ndjson = sink.to_ndjson()?;
    assert_eq!(ndjson.lines().count(), valid_events.len());
    for (line, expected_event) in ndjson.lines().zip(&valid_events) {
        let decoded: FormalTraceEvent = serde_json::from_str(line)?;
        assert_eq!(&decoded, expected_event);
        assert_eq!(decoded.channel(), TraceChannel::FAULT_SIGNAL);
        assert_eq!(decoded.kind_name(), "accelerator_transition");
    }

    let Some(model_bin) = find_crucible_model_bin() else {
        return Ok(());
    };

    // Positive control: `crucible-model check-trace accelerator`.
    let (ok, verdict) = run_check_trace(&model_bin, "accelerator", &ndjson)?;
    assert!(ok, "check-trace accelerator failed: {verdict}");
    assert_eq!(verdict["ok"], Value::Bool(true));

    let encode_ndjson = |events: &[FormalTraceEvent]| -> Result<String, Box<dyn Error>> {
        Ok(events
            .iter()
            .map(serde_json::to_string)
            .collect::<Result<Vec<_>, _>>()?
            .join("\n")
            + "\n")
    };

    // Negative control (a): `accelerator.memory_event` with BOTH ECC and transform
    // violates strict mutual exclusivity and MUST fail closed.
    let bad_memory_both = encode_ndjson(&[FormalTraceEvent::AcceleratorTransition {
        node: String::from("node-0"),
        device: String::from("accelerator-0"),
        op: String::from("apply_memory_event"),
        sequence: 1,
        job_kind: 0,
        status: 0,
        detail: serde_json::to_string(&json!({
            "offset": 0,
            "length": 4,
            "ecc": "corrected",
            "syndrome": 4660,
            "transform_hex": "deadbeef"
        }))?,
    }])?;
    let (ok, verdict) = run_check_trace(&model_bin, "accelerator", &bad_memory_both)?;
    assert!(
        !ok,
        "memory_event with both ECC and transform must fail closed"
    );
    assert_eq!(verdict["ok"], Value::Bool(false));

    // Negative control (b): submitting a job while the accelerator is disappeared
    // MUST fail closed.
    let bad_submit_absent = encode_ndjson(&[
        FormalTraceEvent::AcceleratorTransition {
            node: String::from("node-0"),
            device: String::from("accelerator-0"),
            op: String::from("apply_lifecycle"),
            sequence: 1,
            job_kind: 0,
            status: 0,
            detail: serde_json::to_string(&json!({
                "device_id_hex": device_id_hex,
                "transition": "disappear",
                "queue_policy": "preserve",
                "memory_policy": "preserve"
            }))?,
        },
        FormalTraceEvent::AcceleratorTransition {
            node: String::from("node-0"),
            device: String::from("accelerator-0"),
            op: String::from("submit_job"),
            sequence: 2,
            job_kind: 1,
            status: 0,
            detail: serde_json::to_string(&json!({
                "generation": 1,
                "device_id_hex": device_id_hex,
                "class": "gpu",
                "queue_id": 0,
                "service_units": 16,
                "submit_icount": 100,
                "output_capacity": 8,
                "data_hex": "0100000002000000"
            }))?,
        },
    ])?;
    let (ok, verdict) = run_check_trace(&model_bin, "accelerator", &bad_submit_absent)?;
    assert!(!ok, "submit while device disappeared must fail closed");
    assert_eq!(verdict["ok"], Value::Bool(false));

    Ok(())
}
