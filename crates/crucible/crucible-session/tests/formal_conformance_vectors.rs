//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/control.json` against the Rust `crucible-session`
//! `lifecycle_transition`, `observe_lifecycle_transition`, read-only observer
//! non-interference, and `DebugCoordinator` controller-lease exclusivity
//! implementations, plus live `crucible-model check-trace control-session`
//! verification.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use crucible_engine::{FormalSinkSlot, FormalTraceEvent, TraceChannel, VecFormalEventSink};
use crucible_session::{
    DebugCapability, DebugClientId, DebugControllerLease, DebugCoordinator, DebugCoordinatorError,
    DebugRole, LifecycleStateKind, LifecycleTransition, SessionCommandKind, lifecycle_transition,
    observe_lifecycle_transition,
};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

fn repo_root() -> Option<PathBuf> {
    // CARGO_MANIFEST_DIR is `<repo>/crates/crucible/crucible-session`.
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

fn is_weakened_control_vector(input: &Value) -> bool {
    input
        .get("enforce_lease_exclusivity")
        .and_then(Value::as_bool)
        == Some(false)
        || input
            .get("enforce_read_only_gdb_filter")
            .and_then(Value::as_bool)
            == Some(false)
        || input
            .get("enforce_observer_read_only")
            .and_then(Value::as_bool)
            == Some(false)
}

fn parse_lifecycle(raw: &str) -> Result<LifecycleStateKind, Box<dyn Error>> {
    match raw {
        "loaded" => Ok(LifecycleStateKind::Loaded),
        "running" => Ok(LifecycleStateKind::Running),
        "paused" => Ok(LifecycleStateKind::Paused),
        "stopped" => Ok(LifecycleStateKind::Stopped),
        other => Err(format!("unknown lifecycle state `{other}`").into()),
    }
}

fn parse_command_kind(raw: &str) -> Result<SessionCommandKind, Box<dyn Error>> {
    match raw {
        "start" => Ok(SessionCommandKind::Start),
        "continue" => Ok(SessionCommandKind::Continue),
        "pause" => Ok(SessionCommandKind::Pause),
        "step_quantum" => Ok(SessionCommandKind::StepQuantum),
        "step_event" => Ok(SessionCommandKind::StepEvent),
        "step_assertion" => Ok(SessionCommandKind::StepAssertion),
        "step_timer" => Ok(SessionCommandKind::StepTimer),
        "step_duration" => Ok(SessionCommandKind::StepDuration),
        "set_breakpoint" => Ok(SessionCommandKind::SetBreakpoint),
        "remove_breakpoint" => Ok(SessionCommandKind::RemoveBreakpoint),
        "create_savepoint" => Ok(SessionCommandKind::CreateSavepoint),
        "fork" => Ok(SessionCommandKind::Fork),
        "query" => Ok(SessionCommandKind::Query),
        "stop" => Ok(SessionCommandKind::Stop),
        "exhaust_budget" => Ok(SessionCommandKind::ExhaustBudget),
        "attach_gdb" => Ok(SessionCommandKind::AttachGdb),
        "debug_goto" => Ok(SessionCommandKind::DebugGoto),
        "debug_reverse_step" => Ok(SessionCommandKind::DebugReverseStep),
        "debug_reverse_continue" => Ok(SessionCommandKind::DebugReverseContinue),
        "debug_fork_non_canonical" => Ok(SessionCommandKind::DebugForkNonCanonical),
        "guest_introspection" => Ok(SessionCommandKind::GuestIntrospection),
        other => Err(format!("unknown session command `{other}`").into()),
    }
}

fn is_read_only_command(cmd: SessionCommandKind) -> bool {
    matches!(
        cmd,
        SessionCommandKind::Query | SessionCommandKind::GuestIntrospection
    )
}

fn is_read_only_gdb_payload(payload: &str) -> bool {
    let bytes = payload.as_bytes();
    match bytes.first().copied() {
        None | Some(b'?') | Some(b'g') | Some(b'p') | Some(b'm') | Some(b'x') | Some(b'H')
        | Some(b'T') => true,
        Some(b'q') => !bytes.starts_with(b"qRcmd,") && !payload.contains(":write:"),
        Some(b'Q') => bytes == b"QStartNoAckMode",
        Some(b'Z' | b'z') => {
            bytes.starts_with(b"Z0,")
                || bytes.starts_with(b"z0,")
                || bytes.starts_with(b"Z1,")
                || bytes.starts_with(b"z1,")
        }
        Some(b'v') => matches!(bytes, b"vCont?" | b"vMustReplyEmpty" | b"vStopped"),
        _ => false,
    }
}

fn replay_gdb_filter(name: &str, input: &Value, expected: &Value) -> TestResult {
    let packets = input["packets"].as_array().ok_or("missing packets")?;
    let exp_results = expected["results"].as_array().ok_or("missing results")?;
    assert_eq!(packets.len(), exp_results.len(), "vector {name} len");

    for (pkt_v, exp_v) in packets.iter().zip(exp_results) {
        let payload = pkt_v.as_str().ok_or("packet string")?;
        assert_eq!(
            payload,
            exp_v["payload"].as_str().ok_or("expected payload")?,
            "vector {name} payload"
        );
        assert_eq!(
            is_read_only_gdb_payload(payload),
            exp_v["allowed"].as_bool().ok_or("expected allowed")?,
            "vector {name} packet `{payload}`"
        );
    }
    Ok(())
}

fn replay_machine(name: &str, input: &Value, expected: &Value) -> TestResult {
    let mut lifecycle = parse_lifecycle(
        input
            .get("initial_lifecycle")
            .and_then(Value::as_str)
            .unwrap_or("loaded"),
    )?;
    let mut canonical_state_version = 0_u64;
    let mut coordinator = DebugCoordinator::new();
    let observer_role = DebugRole::observer();
    let controller_role = DebugRole::new([DebugCapability::Observe, DebugCapability::Control]);
    let mut active_holders: BTreeMap<(u64, u64), BTreeSet<u64>> = BTreeMap::new();
    let mut released_holders: BTreeSet<u64> = BTreeSet::new();
    let mut forwarded_read_only_packets = 0_u64;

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
            "session_command" => {
                let cmd = parse_command_kind(step["command"].as_str().ok_or("command")?)?;
                let read_only = step
                    .get("read_only")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if read_only && !is_read_only_command(cmd) {
                    // Cross-check real `DebugRole::observer()` denies `Control`.
                    assert!(!observer_role.allows(DebugCapability::Control));
                    Err("read_only_observer_forbidden")
                } else {
                    match lifecycle_transition(lifecycle, cmd) {
                        LifecycleTransition::Accepted { to } => {
                            if !read_only {
                                canonical_state_version += 1;
                            }
                            lifecycle = to;
                            Ok(())
                        }
                        LifecycleTransition::Rejected => Err("lifecycle_command_rejected"),
                    }
                }
            }
            "register_debug_holder" => {
                let client_num = step["client_id"].as_u64().ok_or("client_id")?;
                let gen_num = step["generation"].as_u64().ok_or("generation")?;
                let holder_id = step["holder_id"].as_u64().ok_or("holder_id")?;
                if released_holders.contains(&holder_id) {
                    Err("released_holder_reused")
                } else {
                    let client = DebugClientId::new(format!("client-{client_num}"))?;
                    match coordinator.acquire_controller(client, &controller_role) {
                        Ok(lease) => {
                            assert_eq!(lease.generation, gen_num);
                            active_holders
                                .entry((client_num, lease.generation))
                                .or_default()
                                .insert(holder_id);
                            Ok(())
                        }
                        Err(DebugCoordinatorError::ControllerBusy { .. }) => {
                            Err("lease_held_by_another_client")
                        }
                        Err(err) => {
                            return Err(
                                format!("unexpected acquire_controller error: {err}").into()
                            );
                        }
                    }
                }
            }
            "release_debug_holder" => {
                let client_num = step["client_id"].as_u64().ok_or("client_id")?;
                let gen_num = step["generation"].as_u64().ok_or("generation")?;
                let holder_id = step["holder_id"].as_u64().ok_or("holder_id")?;
                let key = (client_num, gen_num);
                let removed = active_holders
                    .get_mut(&key)
                    .is_some_and(|set| set.remove(&holder_id));
                if !removed {
                    Err("unknown_lease_or_holder")
                } else {
                    released_holders.insert(holder_id);
                    if active_holders.get(&key).is_some_and(BTreeSet::is_empty) {
                        active_holders.remove(&key);
                        let lease = DebugControllerLease {
                            client: DebugClientId::new(format!("client-{client_num}"))?,
                            generation: gen_num,
                        };
                        coordinator.release_controller(&lease)?;
                    }
                    Ok(())
                }
            }
            "relay_read_only_gdb" => {
                let payload = step["payload"].as_str().ok_or("payload")?;
                if is_read_only_gdb_payload(payload) {
                    forwarded_read_only_packets += 1;
                    Ok(())
                } else {
                    Err("mutating_gdb_packet_rejected")
                }
            }
            other => return Err(format!("unknown control op `{other}`").into()),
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
        lifecycle.as_str(),
        exp_state["lifecycle"].as_str().ok_or("lifecycle")?,
        "vector {name} lifecycle"
    );
    assert_eq!(
        canonical_state_version,
        exp_state["canonical_state_version"]
            .as_u64()
            .ok_or("canonical_state_version")?,
        "vector {name} canonical_state_version"
    );
    assert_eq!(
        u64::try_from(active_holders.len())?,
        exp_state["active_lease_count"]
            .as_u64()
            .ok_or("active_lease_count")?,
        "vector {name} active_lease_count"
    );
    assert_eq!(
        coordinator.controller().is_some(),
        !active_holders.is_empty(),
        "vector {name} coordinator active lease matches holder table"
    );
    assert_eq!(
        forwarded_read_only_packets,
        exp_state["forwarded_read_only_packets"]
            .as_u64()
            .ok_or("forwarded_read_only_packets")?,
        "vector {name} forwarded_read_only_packets"
    );
    assert_eq!(
        0_u64,
        exp_state["read_only_gdb_violations"]
            .as_u64()
            .ok_or("read_only_gdb_violations")?,
        "vector {name} read_only_gdb_violations"
    );
    assert_eq!(
        0_u64,
        exp_state["observer_mutation_violations"]
            .as_u64()
            .ok_or("observer_mutation_violations")?,
        "vector {name} observer_mutation_violations"
    );
    Ok(())
}

#[test]
fn control_vectors_match_rust_session_lifecycle_and_coordinator() -> TestResult {
    let vectors = load_vectors("control.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        if is_weakened_control_vector(input) {
            skipped_counterexamples += 1;
            continue;
        }

        let mode = input
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("machine");
        match mode {
            "gdb_filter" => replay_gdb_filter(name, input, expected)?,
            "machine" => replay_machine(name, input, expected)?,
            other => return Err(format!("unknown control mode `{other}`").into()),
        }
        replayed += 1;
    }

    assert_eq!(replayed, 3);
    assert_eq!(skipped_counterexamples, 2);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

#[test]
fn live_control_session_ndjson_validates_against_crucible_model() -> TestResult {
    // 1. Drive real `observe_lifecycle_transition` across a complete session lifecycle
    //    (including a read-only observer query) and collect `LIFECYCLE` NDJSON events.
    let sink = Arc::new(VecFormalEventSink::new(TraceChannel::LIFECYCLE.mask()));
    let mut slot = FormalSinkSlot::none();
    slot.set(Some(sink.clone()));
    let mut state = LifecycleStateKind::Loaded;

    for (cmd, read_only) in [
        (SessionCommandKind::Query, true),
        (SessionCommandKind::Start, false),
        (SessionCommandKind::StepQuantum, false),
        (SessionCommandKind::Pause, false),
        (SessionCommandKind::Stop, false),
    ] {
        let transition =
            observe_lifecycle_transition(&slot, "session/m6-live", state, cmd, read_only);
        match transition {
            LifecycleTransition::Accepted { to } => state = to,
            LifecycleTransition::Rejected => {
                return Err(format!("expected {cmd:?} from {state:?} to be accepted").into());
            }
        }
    }
    assert_eq!(state, LifecycleStateKind::Stopped);

    let ndjson = sink.to_ndjson()?;
    assert!(!ndjson.is_empty());
    for line in ndjson.lines() {
        let ev: FormalTraceEvent = serde_json::from_str(line)?;
        assert_eq!(ev.channel(), TraceChannel::LIFECYCLE);
        assert_eq!(ev.kind_name(), "session_lifecycle_transition");
    }

    let Some(model_bin) = find_crucible_model_bin() else {
        return Ok(());
    };

    // 2. Positive control: live session lifecycle NDJSON passes `control-session`.
    let (ok, verdict) = run_check_trace(&model_bin, "control-session", &ndjson)?;
    assert!(ok, "check-trace control-session failed: {verdict}");
    assert_eq!(verdict["ok"], Value::Bool(true));
    assert_eq!(
        verdict["state"]["default_control"]["lifecycle"],
        json!("stopped")
    );
    assert_eq!(
        verdict["state"]["default_control"]["observer_mutation_violations"],
        json!(0)
    );

    // 3. Negative control (a): read-only observer mutating session state MUST fail closed.
    let bad_observer = serde_json::to_string(&FormalTraceEvent::SessionLifecycleTransition {
        session_id: String::from("session/bad-ro"),
        from_state: String::from("loaded"),
        to_state: String::from("paused"),
        read_only: true,
    })? + "\n";
    let (ro_ok, ro_verdict) = run_check_trace(&model_bin, "control-session", &bad_observer)?;
    assert!(!ro_ok, "read-only observer mutation must fail closed");
    assert_eq!(ro_verdict["ok"], Value::Bool(false));
    assert_eq!(
        ro_verdict["failures"][0]["actual_reason"],
        json!("read_only_observer_forbidden")
    );

    // 4. Negative control (b): invalid lifecycle transition (`stopped -> running`) MUST fail closed.
    let bad_transition = serde_json::to_string(&FormalTraceEvent::SessionLifecycleTransition {
        session_id: String::from("session/bad-lc"),
        from_state: String::from("stopped"),
        to_state: String::from("running"),
        read_only: false,
    })? + "\n";
    let (lc_ok, lc_verdict) = run_check_trace(&model_bin, "control-session", &bad_transition)?;
    assert!(!lc_ok, "invalid lifecycle transition must fail closed");
    assert_eq!(lc_verdict["ok"], Value::Bool(false));
    assert_eq!(
        lc_verdict["failures"][0]["actual_reason"],
        json!("invalid_lifecycle_transition")
    );

    Ok(())
}
