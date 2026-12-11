//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/shmem.json`, `formal/crucible/vectors/spsc-ring.json`,
//! and `formal/crucible/vectors/fault-arena.json` against the Rust
//! `crucible-qemu-shmem` `NodeSlot`, `RingHeader`, and circular
//! `FaultPayloadArenaHeader` implementations.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crucible_qemu_shmem::{
    ADVANCE_STOP_CONDITION_CEILING, ADVANCE_STOP_CONDITION_NEXT_AUTHENTICATED_IDLE,
    AdvanceStopCondition, DequeuedFaultCommand, FAULT_COMMAND_ABI_MAJOR, FAULT_COMMAND_ABI_MINOR,
    FAULT_COMMAND_FLAG_NONE, FAULT_COMMAND_SEMANTIC_VERSION, FaultAbiError, FaultBoundaryPhase,
    FaultCommandHeaderV1, FaultCommandKind, FaultCommandSlotV1, FaultPayloadArenaHeader,
    FaultTransportError, FrameEntry, FutexWait, FutexWaitOutcome, HostPublicationWaitOutcome,
    IDLE_WAKE_NONE, KIND_VM, LookaheadGateError, NodeSlot, NodeSlotError, RingHeader, STATUS_DONE,
    STATUS_IDLE, STATUS_RUNNING, SpscRingError, authorize_advance_ceiling, dequeue_fault_command,
    enqueue_fault_command,
};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is `<repo>/crates/crucible/crucible-qemu-shmem`.
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(manifest)
}

fn load_vectors(file_name: &str) -> Result<Vec<Value>, Box<dyn Error>> {
    let path = repo_root().join("formal/crucible/vectors").join(file_name);
    let raw = fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let parsed: Value = serde_json::from_str(&raw)?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| format!("{} must be a JSON array", path.display()))?;
    Ok(arr.clone())
}

fn parse_stop_condition(raw: Option<&str>) -> Result<AdvanceStopCondition, Box<dyn Error>> {
    match raw.unwrap_or("ceiling") {
        "ceiling" => Ok(AdvanceStopCondition::Ceiling),
        "next_authenticated_idle" => Ok(AdvanceStopCondition::NextAuthenticatedIdle),
        other => Err(format!("unknown stop_condition `{other}`").into()),
    }
}

fn status_name(status: u8) -> Result<&'static str, Box<dyn Error>> {
    match status {
        STATUS_RUNNING => Ok("running"),
        STATUS_IDLE => Ok("idle"),
        STATUS_DONE => Ok("stopped"),
        other => Err(format!("unknown NodeSlot status {other}").into()),
    }
}

fn stop_condition_name(encoded: u8) -> Result<&'static str, Box<dyn Error>> {
    match encoded {
        ADVANCE_STOP_CONDITION_CEILING => Ok("ceiling"),
        ADVANCE_STOP_CONDITION_NEXT_AUTHENTICATED_IDLE => Ok("next_authenticated_idle"),
        other => Err(format!("unknown advance_stop_condition {other}").into()),
    }
}

fn wait_state_json(parked: Option<u32>) -> Value {
    match parked {
        None => json!({"state": "awake"}),
        Some(expected) => json!({"state": "parked", "expected_signal": expected}),
    }
}

#[test]
fn shmem_vectors_match_rust_node_slot() -> TestResult {
    let vectors = load_vectors("shmem.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        // Skip weakened-rule counterexamples (explicitly accounted for below).
        if input
            .get("clear_wake_before_check")
            .and_then(Value::as_bool)
            == Some(true)
        {
            skipped_counterexamples += 1;
            continue;
        }

        let slot = NodeSlot::new(KIND_VM);
        let mut plugin_parked: Option<u32> = None;
        let mut host_parked: Option<u32> = None;
        let mut pending_wake = false;
        let mut pending_host_pub = false;
        let mut published_idle_boundary = false;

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
                "publish_advance" => {
                    let ceiling = step["ceiling"].as_u64().ok_or("missing ceiling")?;
                    let stop_cond =
                        parse_stop_condition(step.get("stop_condition").and_then(Value::as_str))?;
                    let snap = slot.snapshot();
                    if snap.status == STATUS_DONE {
                        Err("node_stopped")
                    } else {
                        match authorize_advance_ceiling(snap.current_icount, ceiling, None) {
                            Err(LookaheadGateError::CeilingBeforeCurrent { .. }) => {
                                Err("ceiling_before_reached")
                            }
                            Err(err) => {
                                return Err(format!("unexpected lookahead error: {err}").into());
                            }
                            Ok(auth) => {
                                slot.publish_scheduler_advance(auth, stop_cond)?;
                                plugin_parked = None;
                                pending_wake = true;
                                Ok(())
                            }
                        }
                    }
                }
                "publish_reached" => {
                    let reached = step["reached"].as_u64().ok_or("missing reached")?;
                    let snap = slot.snapshot();
                    if snap.status == STATUS_DONE {
                        Err("node_stopped")
                    } else if plugin_parked.is_some() {
                        Err("peer_parked")
                    } else if reached < snap.current_icount {
                        Err("reached_regression")
                    } else {
                        match slot.publish_reached_icount(reached) {
                            Ok(()) => {
                                host_parked = None;
                                pending_host_pub = true;
                                Ok(())
                            }
                            Err(NodeSlotError::NodeAdvancePastCeiling { .. }) => {
                                Err("advance_past_ceiling")
                            }
                            Err(err) => {
                                return Err(
                                    format!("unexpected publish_reached error: {err}").into()
                                );
                            }
                        }
                    }
                }
                "publish_reached_retaining_idle" => {
                    let reached = step["reached"].as_u64().ok_or("missing reached")?;
                    let snap = slot.snapshot();
                    if snap.status == STATUS_DONE {
                        Err("node_stopped")
                    } else if plugin_parked.is_some() {
                        Err("peer_parked")
                    } else if reached < snap.current_icount {
                        Err("reached_regression")
                    } else {
                        match slot.publish_reached_icount_retaining_idle(reached) {
                            Ok(()) => {
                                host_parked = None;
                                pending_host_pub = true;
                                Ok(())
                            }
                            Err(NodeSlotError::NodeAdvancePastCeiling { .. }) => {
                                Err("advance_past_ceiling")
                            }
                            Err(err) => {
                                return Err(format!(
                                    "unexpected publish_reached_retaining_idle error: {err}"
                                )
                                .into());
                            }
                        }
                    }
                }
                "publish_idle" => {
                    let reached = step["reached"].as_u64().ok_or("missing reached")?;
                    let idle_wake = step
                        .get("idle_wake")
                        .and_then(Value::as_u64)
                        .unwrap_or(IDLE_WAKE_NONE);
                    let snap = slot.snapshot();
                    if snap.status == STATUS_DONE {
                        Err("node_stopped")
                    } else if plugin_parked.is_some() {
                        Err("peer_parked")
                    } else if reached < snap.current_icount {
                        Err("reached_regression")
                    } else {
                        match slot.publish_idle(reached, idle_wake) {
                            Ok(_futex_wait) => {
                                host_parked = None;
                                pending_host_pub = true;
                                published_idle_boundary = true;
                                Ok(())
                            }
                            Err(NodeSlotError::NodeAdvancePastCeiling { .. }) => {
                                Err("advance_past_ceiling")
                            }
                            Err(NodeSlotError::IdleWakeBeforeCurrent { .. }) => {
                                Err("idle_wake_before_reached")
                            }
                            Err(err) => {
                                return Err(format!("unexpected publish_idle error: {err}").into());
                            }
                        }
                    }
                }
                "publish_pause" => {
                    let reached = step["reached"].as_u64().ok_or("missing reached")?;
                    let snap = slot.snapshot();
                    if snap.status == STATUS_DONE {
                        Err("node_stopped")
                    } else if plugin_parked.is_some() {
                        Err("peer_parked")
                    } else if reached < snap.current_icount {
                        Err("reached_regression")
                    } else if slot.check_node_may_advance_to(reached).is_err() {
                        Err("advance_past_ceiling")
                    } else {
                        slot.publish_pause_quiesced(reached, 0)?;
                        host_parked = None;
                        pending_host_pub = true;
                        published_idle_boundary = true;
                        Ok(())
                    }
                }
                "publish_done" => {
                    let snap = slot.snapshot();
                    if snap.status == STATUS_DONE {
                        Err("node_stopped")
                    } else if plugin_parked.is_some() {
                        Err("peer_parked")
                    } else {
                        slot.mark_done();
                        plugin_parked = None;
                        host_parked = None;
                        pending_host_pub = true;
                        Ok(())
                    }
                }
                "plugin_park" => {
                    let expected_signal =
                        u32::try_from(step["expected_signal"].as_u64().ok_or("expected_signal")?)?;
                    let snap = slot.snapshot();
                    if snap.status != STATUS_IDLE {
                        Err("plugin_not_parkable")
                    } else if plugin_parked.is_some() {
                        Err("peer_parked")
                    } else if snap.wake_signal != expected_signal {
                        Err("signal_changed")
                    } else if pending_wake {
                        // Exercise the real race-free futex precondition on `NodeSlot`:
                        // when a wake is already runnable, `prepare_futex_wait` returns
                        // `Runnable`, `futex_wait_still_valid` returns `false`, and
                        // `futex_wait_nonprivate` refuses to park.
                        assert_eq!(
                            slot.prepare_futex_wait(),
                            FutexWait::Runnable,
                            "vector {name} step {step_idx} must recognize pending wake as runnable"
                        );
                        assert!(!slot.futex_wait_still_valid(expected_signal));
                        assert_eq!(
                            slot.futex_wait_nonprivate(FutexWait::Wait {
                                expected: expected_signal,
                            })?,
                            FutexWaitOutcome::ValueChanged
                        );
                        Err("pending_signal_exists")
                    } else {
                        assert_eq!(
                            slot.prepare_futex_wait(),
                            FutexWait::Wait {
                                expected: expected_signal,
                            },
                            "vector {name} step {step_idx} should prepare futex wait"
                        );
                        assert!(slot.futex_wait_still_valid(expected_signal));
                        plugin_parked = Some(expected_signal);
                        Ok(())
                    }
                }
                "plugin_observe_wake" => {
                    let snap = slot.snapshot();
                    if snap.status == STATUS_DONE {
                        Err("node_stopped")
                    } else if plugin_parked.is_some() {
                        Err("peer_parked")
                    } else if !pending_wake {
                        Err("no_pending_signal")
                    } else {
                        pending_wake = false;
                        Ok(())
                    }
                }
                "host_park" => {
                    let expected_signal =
                        u32::try_from(step["expected_signal"].as_u64().ok_or("expected_signal")?)?;
                    let snap = slot.snapshot();
                    if snap.status == STATUS_DONE {
                        Err("node_stopped")
                    } else if host_parked.is_some() {
                        Err("peer_parked")
                    } else if snap.host_publication_signal != expected_signal {
                        Err("signal_changed")
                    } else if pending_host_pub {
                        Err("pending_signal_exists")
                    } else {
                        // Non-blocking bounded wait verifies the signal word still matches
                        // `expected_signal` and cleans up waiter registration.
                        assert_eq!(
                            slot.wait_host_publication(expected_signal, Duration::ZERO)?,
                            HostPublicationWaitOutcome::TimedOut
                        );
                        assert_eq!(slot.host_publication_waiters(), 0);
                        host_parked = Some(expected_signal);
                        Ok(())
                    }
                }
                "host_observe_publication" => {
                    if host_parked.is_some() {
                        Err("peer_parked")
                    } else if !pending_host_pub {
                        Err("no_pending_signal")
                    } else {
                        pending_host_pub = false;
                        Ok(())
                    }
                }
                other => return Err(format!("unknown shmem vector op `{other}`").into()),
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

        let snap = slot.snapshot();
        let exp_state = &expected["state"];
        assert_eq!(
            snap.max_advance_icount,
            exp_state["ceiling"].as_u64().ok_or("expected ceiling")?,
            "vector {name} ceiling"
        );
        assert_eq!(
            snap.current_icount,
            exp_state["reached"].as_u64().ok_or("expected reached")?,
            "vector {name} reached"
        );
        assert_eq!(
            u64::from(snap.wake_signal),
            exp_state["wake_signal"]
                .as_u64()
                .ok_or("expected wake_signal")?,
            "vector {name} wake_signal"
        );
        assert_eq!(
            u64::from(snap.host_publication_signal),
            exp_state["host_publication_signal"]
                .as_u64()
                .ok_or("expected host_publication_signal")?,
            "vector {name} host_publication_signal"
        );
        assert_eq!(
            u64::from(snap.publish_gen),
            exp_state["publish_gen"]
                .as_u64()
                .ok_or("expected publish_gen")?,
            "vector {name} publish_gen"
        );
        assert_eq!(
            snap.advance_publication_sequence,
            exp_state["advance_sequence"]
                .as_u64()
                .ok_or("expected advance_sequence")?,
            "vector {name} advance_sequence"
        );
        assert_eq!(
            status_name(snap.status)?,
            exp_state["status"].as_str().ok_or("expected status")?,
            "vector {name} status"
        );
        assert_eq!(
            stop_condition_name(snap.advance_stop_condition)?,
            exp_state["stop_condition"]
                .as_str()
                .ok_or("expected stop_condition")?,
            "vector {name} stop_condition"
        );

        // `NodeSlot::publish_reached_icount` intentionally leaves `idle_wake_icount`
        // untouched while running; whenever an idle boundary is active or was published,
        // `idle_wake_icount` matches the Lean model verbatim.
        if published_idle_boundary || snap.status == STATUS_IDLE {
            let expected_idle = exp_state["idle_wake"].as_u64().unwrap_or(IDLE_WAKE_NONE);
            assert_eq!(
                snap.idle_wake_icount, expected_idle,
                "vector {name} idle_wake_icount"
            );
        }

        assert_eq!(
            pending_wake,
            exp_state["pending_wake"]
                .as_bool()
                .ok_or("expected pending_wake")?,
            "vector {name} pending_wake"
        );
        assert_eq!(
            pending_host_pub,
            exp_state["pending_host_pub"]
                .as_bool()
                .ok_or("expected pending_host_pub")?,
            "vector {name} pending_host_pub"
        );
        assert_eq!(
            wait_state_json(plugin_parked),
            exp_state["plugin_wait"],
            "vector {name} plugin_wait"
        );
        assert_eq!(
            wait_state_json(host_parked),
            exp_state["host_wait"],
            "vector {name} host_wait"
        );
        assert!(snap.publish_gen.is_multiple_of(2));
        assert!(snap.advance_publication_sequence.is_multiple_of(2));
        assert!(slot.reserved_bytes_are_zero());

        replayed += 1;
    }

    assert_eq!(replayed, 4);
    assert_eq!(skipped_counterexamples, 1);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

#[test]
fn spsc_ring_vectors_match_rust_ring_header() -> TestResult {
    let vectors = load_vectors("spsc-ring.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        // Skip weakened-rule counterexamples (explicitly accounted for below).
        if input.get("check_capacity").and_then(Value::as_bool) == Some(false) {
            skipped_counterexamples += 1;
            continue;
        }

        let capacity = usize::try_from(input["capacity"].as_u64().ok_or("missing capacity")?)?;
        let ring = RingHeader::new();
        let mut entries = vec![FrameEntry::new(0, 0, 0, &[])?; capacity];
        let mut pushed: Vec<u64> = Vec::new();
        let mut popped: Vec<u64> = Vec::new();
        let mut next_seq: u32 = 0;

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
                "enqueue" => {
                    let value = step["value"].as_u64().ok_or("missing value")?;
                    let frame = FrameEntry::new(value, 0, next_seq, &value.to_le_bytes())?;
                    match ring.enqueue(&mut entries, &frame) {
                        Ok(()) => {
                            next_seq = next_seq.wrapping_add(1);
                            pushed.push(value);
                            Ok(())
                        }
                        Err(SpscRingError::QueueFull { .. }) => Err("queue_full"),
                        Err(SpscRingError::ProducerBarrierHeld) => Err("producer_barrier_held"),
                        Err(SpscRingError::InvalidCapacity { .. }) => Err("invalid_capacity"),
                        Err(err) => return Err(format!("unexpected enqueue error: {err}").into()),
                    }
                }
                "dequeue" => match ring.dequeue(&entries) {
                    Ok(Some(frame)) => {
                        let payload = frame.payload()?;
                        let bytes: [u8; 8] = payload
                            .try_into()
                            .map_err(|_| "dequeued frame payload must be 8 bytes")?;
                        let value = u64::from_le_bytes(bytes);
                        assert_eq!(frame.delivery_icount, value);
                        popped.push(value);
                        Ok(())
                    }
                    Ok(None) => Err("queue_empty"),
                    Err(SpscRingError::ConsumerBarrierHeld) => Err("consumer_barrier_held"),
                    Err(SpscRingError::InvalidCapacity { .. }) => Err("invalid_capacity"),
                    Err(err) => return Err(format!("unexpected dequeue error: {err}").into()),
                },
                "hold_producer" => {
                    let snap = ring.hold_hot_fork_producers();
                    assert!(snap.held());
                    Ok(())
                }
                "release_producer" => {
                    let snap = ring.release_hot_fork_producers();
                    assert!(!snap.held());
                    Ok(())
                }
                "hold_consumer" => {
                    let snap = ring.hold_hot_fork_consumers();
                    assert!(snap.held());
                    Ok(())
                }
                "release_consumer" => {
                    let snap = ring.release_hot_fork_consumers();
                    assert!(!snap.held());
                    Ok(())
                }
                other => return Err(format!("unknown spsc-ring op `{other}`").into()),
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
            u64::try_from(capacity)?,
            exp_state["capacity"].as_u64().ok_or("expected capacity")?,
            "vector {name} capacity"
        );
        assert_eq!(
            ring.read_index(),
            exp_state["head"].as_u64().ok_or("expected head")?,
            "vector {name} head"
        );
        assert_eq!(
            ring.write_index(),
            exp_state["tail"].as_u64().ok_or("expected tail")?,
            "vector {name} tail"
        );
        assert_eq!(
            ring.live_len(&entries)?,
            exp_state["live_len"].as_u64().ok_or("expected live_len")?,
            "vector {name} live_len"
        );
        assert_eq!(
            ring.producer_barrier_snapshot().held(),
            exp_state["producer_held"]
                .as_bool()
                .ok_or("expected producer_held")?,
            "vector {name} producer_held"
        );
        assert_eq!(
            ring.consumer_barrier_snapshot().held(),
            exp_state["consumer_held"]
                .as_bool()
                .ok_or("expected consumer_held")?,
            "vector {name} consumer_held"
        );

        let expected_pushed: Vec<u64> = exp_state["pushed"]
            .as_array()
            .ok_or("expected pushed")?
            .iter()
            .map(|v| v.as_u64().ok_or("pushed element"))
            .collect::<Result<_, _>>()?;
        let expected_popped: Vec<u64> = exp_state["popped"]
            .as_array()
            .ok_or("expected popped")?
            .iter()
            .map(|v| v.as_u64().ok_or("popped element"))
            .collect::<Result<_, _>>()?;
        assert_eq!(pushed, expected_pushed, "vector {name} pushed");
        assert_eq!(popped, expected_popped, "vector {name} popped");

        let head = usize::try_from(ring.read_index())?;
        let fifo_matches = popped.as_slice() == &pushed[..head];
        assert_eq!(
            fifo_matches,
            exp_state["fifo_matches"]
                .as_bool()
                .ok_or("expected fifo_matches")?,
            "vector {name} fifo_matches"
        );
        assert!(ring.padding_bytes_are_zero());

        replayed += 1;
    }

    assert_eq!(replayed, 2);
    assert_eq!(skipped_counterexamples, 1);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

fn fault_command_header(sequence: u64) -> FaultCommandHeaderV1 {
    FaultCommandHeaderV1 {
        abi_major: FAULT_COMMAND_ABI_MAJOR,
        abi_minor: FAULT_COMMAND_ABI_MINOR,
        command_kind: FaultCommandKind::MemoryMutation,
        command_flags: FAULT_COMMAND_FLAG_NONE,
        phase: FaultBoundaryPhase::NodeBoundary,
        semantic_version: FAULT_COMMAND_SEMANTIC_VERSION,
        command_sequence: sequence,
        target_node_hash: [0x11; 32],
        target_icount: 10,
        authorization_ceiling_icount: 20,
        binding_hash: [0x22; 32],
        opportunity_hash: [0; 32],
        expected_precondition_hash: [0x33; 32],
        payload_hash: [0; 32],
        payload_offset: 0,
        payload_length: 0,
    }
}

#[test]
fn fault_arena_vectors_match_rust_fault_payload_arena() -> TestResult {
    let vectors = load_vectors("fault-arena.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        // Skip weakened-rule counterexamples (explicitly accounted for below).
        if input.get("drain_abi_invalid").and_then(Value::as_bool) == Some(false) {
            skipped_counterexamples += 1;
            continue;
        }

        let arena_capacity = usize::try_from(
            input
                .get("arena_capacity")
                .and_then(Value::as_u64)
                .unwrap_or(256),
        )?;
        let ring_capacity = usize::try_from(
            input
                .get("ring_capacity")
                .and_then(Value::as_u64)
                .unwrap_or(4),
        )?;

        let ring = RingHeader::new();
        let arena_header = FaultPayloadArenaHeader::new();
        let mut slots = vec![FaultCommandSlotV1::new(); ring_capacity];
        let mut arena = vec![0_u8; arena_capacity];
        let arena_region_offset = 4_096_u64;
        let mut next_seq = 1_u64;
        let mut drained_valid = 0_u64;
        let mut drained_rejected = 0_u64;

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
                "enqueue" => {
                    let payload_len =
                        usize::try_from(step["payload_len"].as_u64().ok_or("payload_len")?)?;
                    let abi_valid = step
                        .get("abi_valid")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let payload = vec![0xA5_u8; payload_len];
                    let prev_write = arena_header.write_cursor();
                    let header = fault_command_header(next_seq);

                    match enqueue_fault_command(
                        &ring,
                        &mut slots,
                        &arena_header,
                        &mut arena,
                        arena_region_offset,
                        header,
                        &payload,
                    ) {
                        Ok(()) => {
                            next_seq += 1;
                            if !abi_valid && payload_len > 0 {
                                // Corrupt one payload byte in the circular arena after
                                // sound transport framing so `dequeue_fault_command`
                                // observes an ABI digest rejection (`PayloadDigest`) and
                                // still drains the reservation without wedging.
                                let cap_u64 = u64::try_from(arena_capacity)?;
                                let len_u64 = u64::try_from(payload_len)?;
                                let physical = prev_write % cap_u64;
                                let remaining = cap_u64 - physical;
                                let payload_start = if len_u64 > remaining {
                                    prev_write + remaining
                                } else {
                                    prev_write
                                };
                                let corrupt_idx = usize::try_from(payload_start % cap_u64)?;
                                arena[corrupt_idx] ^= 0xFF;
                            }
                            Ok(())
                        }
                        Err(FaultTransportError::PayloadTooLarge { .. }) => {
                            Err("payload_too_large")
                        }
                        Err(FaultTransportError::RingFull { .. }) => Err("ring_full"),
                        Err(FaultTransportError::PayloadArenaFull { .. }) => Err("arena_full"),
                        Err(err) => {
                            return Err(format!("unexpected fault enqueue error: {err}").into());
                        }
                    }
                }
                "dequeue" => {
                    match dequeue_fault_command(
                        &ring,
                        &slots,
                        &arena_header,
                        &arena,
                        arena_region_offset,
                    ) {
                        Ok(None) => Err("ring_empty"),
                        Ok(Some(DequeuedFaultCommand::Valid { .. })) => {
                            drained_valid += 1;
                            Ok(())
                        }
                        Ok(Some(DequeuedFaultCommand::Rejected { error, .. })) => {
                            assert_eq!(error, FaultAbiError::PayloadDigest);
                            drained_rejected += 1;
                            Ok(())
                        }
                        Err(err) => {
                            return Err(format!("unexpected fault dequeue error: {err}").into());
                        }
                    }
                }
                other => return Err(format!("unknown fault-arena op `{other}`").into()),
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
            u64::try_from(arena_capacity)?,
            exp_state["arena_capacity"]
                .as_u64()
                .ok_or("arena_capacity")?,
            "vector {name} arena_capacity"
        );
        assert_eq!(
            u64::try_from(ring_capacity)?,
            exp_state["ring_capacity"].as_u64().ok_or("ring_capacity")?,
            "vector {name} ring_capacity"
        );
        assert_eq!(
            arena_header.read_cursor(),
            exp_state["read_cursor"].as_u64().ok_or("read_cursor")?,
            "vector {name} read_cursor"
        );
        assert_eq!(
            arena_header.write_cursor(),
            exp_state["write_cursor"].as_u64().ok_or("write_cursor")?,
            "vector {name} write_cursor"
        );
        let live_slots = ring.write_index().wrapping_sub(ring.read_index());
        assert_eq!(
            live_slots,
            exp_state["live_slots"].as_u64().ok_or("live_slots")?,
            "vector {name} live_slots"
        );
        assert_eq!(
            drained_valid,
            exp_state["drained_valid"].as_u64().ok_or("drained_valid")?,
            "vector {name} drained_valid"
        );
        assert_eq!(
            drained_rejected,
            exp_state["drained_rejected"]
                .as_u64()
                .ok_or("drained_rejected")?,
            "vector {name} drained_rejected"
        );
        assert_eq!(
            0_u64,
            exp_state["wedged_count"].as_u64().ok_or("wedged_count")?,
            "vector {name} wedged_count"
        );
        assert!(arena_header.padding_bytes_are_zero());
        assert!(ring.padding_bytes_are_zero());

        replayed += 1;
    }

    assert_eq!(replayed, 1);
    assert_eq!(skipped_counterexamples, 1);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}
