//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/shmem.json`, `formal/crucible/vectors/spsc-ring.json`,
//! `formal/crucible/vectors/fault-arena.json`, and
//! `formal/crucible/vectors/fault-adapters-abi.json` against the Rust
//! `crucible-qemu-shmem` `NodeSlot`, `RingHeader`, circular
//! `FaultPayloadArenaHeader`, and QEMU Fault Command ABI v1 implementations.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crucible_qemu_shmem::{
    ADVANCE_STOP_CONDITION_CEILING, ADVANCE_STOP_CONDITION_NEXT_AUTHENTICATED_IDLE,
    AdvanceStopCondition, DEFAULT_FAULT_COMMAND_CAPACITY, DEFAULT_FAULT_PAYLOAD_BYTES,
    DequeuedFaultCommand, DequeuedFaultResult, FAULT_CAPABILITY_HASH_OFFSET,
    FAULT_CAPABILITY_KIND_OFFSET, FAULT_CAPABILITY_MAXIMUM_PAYLOAD_OFFSET,
    FAULT_CAPABILITY_MAXIMUM_PENDING_OFFSET, FAULT_CAPABILITY_PHASE_MASK_OFFSET,
    FAULT_CAPABILITY_REQUIRED_FEATURES_OFFSET, FAULT_CAPABILITY_ROW_V1_BYTES,
    FAULT_CAPABILITY_SCOPE_OFFSET, FAULT_CAPABILITY_SEMANTIC_VERSION_OFFSET,
    FAULT_COMMAND_ABI_MAJOR, FAULT_COMMAND_ABI_MAJOR_OFFSET, FAULT_COMMAND_ABI_MINOR,
    FAULT_COMMAND_ABI_MINOR_OFFSET, FAULT_COMMAND_AUTHORIZATION_CEILING_OFFSET,
    FAULT_COMMAND_BINDING_HASH_OFFSET, FAULT_COMMAND_FLAG_NONE, FAULT_COMMAND_FLAGS_OFFSET,
    FAULT_COMMAND_HEADER_V1_BYTES, FAULT_COMMAND_KIND_OFFSET,
    FAULT_COMMAND_OPPORTUNITY_HASH_OFFSET, FAULT_COMMAND_PAYLOAD_HASH_OFFSET,
    FAULT_COMMAND_PAYLOAD_LENGTH_OFFSET, FAULT_COMMAND_PAYLOAD_OFFSET_OFFSET,
    FAULT_COMMAND_PHASE_OFFSET, FAULT_COMMAND_PRECONDITION_HASH_OFFSET,
    FAULT_COMMAND_RESERVED0_OFFSET, FAULT_COMMAND_RESERVED1_OFFSET, FAULT_COMMAND_SEMANTIC_VERSION,
    FAULT_COMMAND_SEMANTIC_VERSION_OFFSET, FAULT_COMMAND_SEQUENCE_OFFSET,
    FAULT_COMMAND_SLOT_HEADER_OFFSET, FAULT_COMMAND_SLOT_PAYLOAD_START_OFFSET,
    FAULT_COMMAND_SLOT_RESERVATION_END_OFFSET, FAULT_COMMAND_SLOT_RESERVATION_START_OFFSET,
    FAULT_COMMAND_SLOT_RESERVED_OFFSET, FAULT_COMMAND_SLOT_V1_BYTES,
    FAULT_COMMAND_TARGET_ICOUNT_OFFSET, FAULT_COMMAND_TARGET_NODE_HASH_OFFSET,
    FAULT_PAYLOAD_ARENA_HEADER_BYTES, FAULT_PAYLOAD_ARENA_READ_CURSOR_OFFSET,
    FAULT_PAYLOAD_ARENA_WRITE_CURSOR_OFFSET, FAULT_RESULT_ABI_MAJOR_OFFSET,
    FAULT_RESULT_ABI_MINOR_OFFSET, FAULT_RESULT_AFTER_HASH_OFFSET,
    FAULT_RESULT_APPLIED_ICOUNT_OFFSET, FAULT_RESULT_BEFORE_HASH_OFFSET,
    FAULT_RESULT_CAPABILITY_VERSION_OFFSET, FAULT_RESULT_EMITTED_TICK_OFFSET,
    FAULT_RESULT_EVIDENCE_HASH_OFFSET, FAULT_RESULT_HEADER_V2_BYTES, FAULT_RESULT_KIND_OFFSET,
    FAULT_RESULT_OBSERVED_ICOUNT_OFFSET, FAULT_RESULT_PAYLOAD_HASH_OFFSET,
    FAULT_RESULT_PAYLOAD_LENGTH_OFFSET, FAULT_RESULT_PAYLOAD_OFFSET_OFFSET,
    FAULT_RESULT_PHASE_OFFSET, FAULT_RESULT_RESERVED0_OFFSET, FAULT_RESULT_RESERVED1_OFFSET,
    FAULT_RESULT_SEMANTIC_VERSION_OFFSET, FAULT_RESULT_SEQUENCE_OFFSET,
    FAULT_RESULT_SLOT_HEADER_OFFSET, FAULT_RESULT_SLOT_PAYLOAD_START_OFFSET,
    FAULT_RESULT_SLOT_RESERVATION_END_OFFSET, FAULT_RESULT_SLOT_RESERVATION_START_OFFSET,
    FAULT_RESULT_SLOT_RESERVED_OFFSET, FAULT_RESULT_SLOT_V2_BYTES, FAULT_RESULT_STATUS_OFFSET,
    FaultAbiError, FaultBoundaryPhase, FaultCapabilityRowV1, FaultCapabilityScope,
    FaultCommandHeaderV1, FaultCommandKind, FaultCommandSlotV1, FaultHardwareErrorClassV1,
    FaultHardwareErrorMechanismV1, FaultHardwareErrorRecordKindV1,
    FaultInstructionEvidenceOutcomeV1, FaultInstructionMutationKindV1,
    FaultInstructionPortIoDirectionV1, FaultInterruptFamilyV1, FaultPayloadArenaHeader,
    FaultRegisterGroupV1, FaultRegisterMutationKindV1, FaultResultHeaderV2, FaultResultSlotV2,
    FaultResultStatus, FaultTargetManifestKind, FaultTransportError, FrameEntry, FutexWait,
    FutexWaitOutcome, HARD_FAULT_PAYLOAD_BYTES, HostPublicationWaitOutcome, IDLE_WAKE_NONE,
    KIND_VM, LookaheadGateError, NodeSlot, NodeSlotError, RingHeader, STATUS_DONE, STATUS_IDLE,
    STATUS_RUNNING, SpscRingError, authorize_advance_ceiling, decode_fault_capability_manifest,
    dequeue_fault_command, dequeue_fault_result, encode_fault_capability_manifest,
    enqueue_fault_command, enqueue_fault_result, fault_capability_manifest_digest,
    fault_object_id_hash_v1, fault_register_cpu_model_digest_v1, generated_c_header,
};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

fn repo_root() -> Option<PathBuf> {
    // CARGO_MANIFEST_DIR is `<repo>/crates/crucible/crucible-qemu-shmem`.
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

// ---------------------------------------------------------------------------
// M10: QEMU Fault Command ABI v1 layout, vocabulary, and wire conformance
// ---------------------------------------------------------------------------

static ABI_TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempJsonFile {
    path: PathBuf,
}

impl TempJsonFile {
    fn create(prefix: &str, payload: &Value) -> Result<Self, Box<dyn Error>> {
        let serial = ABI_TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("{prefix}-{pid}-{serial}.json"));
        fs::write(&path, serde_json::to_vec(payload)?)?;
        Ok(Self { path })
    }
}

impl Drop for TempJsonFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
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

fn run_crucible_model_fault_adapters_abi(
    model_bin: &Path,
    payload: &Value,
) -> Result<Value, Box<dyn Error>> {
    let temp = TempJsonFile::create("crucible-shmem-abi", payload)?;
    let output = Command::new(model_bin)
        .arg("fault-adapters-abi")
        .arg(&temp.path)
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "crucible-model fault-adapters-abi exited with {}: {stderr}",
            output.status
        )
        .into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn hex_nibble(byte: u8) -> Result<u8, Box<dyn Error>> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("invalid hex byte 0x{byte:02x}").into()),
    }
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if !hex.len().is_multiple_of(2) {
        return Err(format!("odd-length hex string: {hex}").into());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn parse_hash32(input: &Value, key: &str, default: [u8; 32]) -> Result<[u8; 32], Box<dyn Error>> {
    match input.get(key).and_then(Value::as_str) {
        None => Ok(default),
        Some(hex) => {
            let bytes = decode_hex(hex)?;
            let array: [u8; 32] = bytes
                .try_into()
                .map_err(|_| format!("{key} must decode to exactly 32 bytes"))?;
            Ok(array)
        }
    }
}

fn abi_error_tag(error: &FaultAbiError) -> &'static str {
    match error {
        FaultAbiError::HeaderLength => "header_length",
        FaultAbiError::Version => "version",
        FaultAbiError::UnknownCommandKind(_) => "unknown_command_kind",
        FaultAbiError::UnknownResultStatus(_) => "unknown_result_status",
        FaultAbiError::UnknownBoundaryPhase(_) => "unknown_boundary_phase",
        FaultAbiError::Flags => "flags",
        FaultAbiError::Sequence => "sequence",
        FaultAbiError::Coordinate => "coordinate",
        FaultAbiError::ReservedNonzero => "reserved_nonzero",
        FaultAbiError::PayloadLimit => "payload_limit",
        FaultAbiError::PayloadBounds => "payload_bounds",
        FaultAbiError::PayloadDigest => "payload_digest",
        FaultAbiError::ResultInvariant => "result_invariant",
        FaultAbiError::CapabilityInvariant => "capability_invariant",
    }
}

fn command_kind_name(kind: FaultCommandKind) -> &'static str {
    match kind {
        FaultCommandKind::QueryCapabilities => "query_capabilities",
        FaultCommandKind::BoundaryProbe => "boundary_probe",
        FaultCommandKind::QueryTargetManifest => "query_target_manifest",
        FaultCommandKind::NodeLifecycle => "node_lifecycle",
        FaultCommandKind::NodeHang => "node_hang",
        FaultCommandKind::CpuService => "cpu_service",
        FaultCommandKind::CpuVcpuState => "cpu_vcpu_state",
        FaultCommandKind::CpuRegisterTransform => "cpu_register_transform",
        FaultCommandKind::CpuInstructionTransform => "cpu_instruction_transform",
        FaultCommandKind::CpuException => "cpu_exception",
        FaultCommandKind::InterruptDisposition => "interrupt_disposition",
        FaultCommandKind::InterruptStorm => "interrupt_storm",
        FaultCommandKind::MemoryMutation => "memory_mutation",
        FaultCommandKind::MemoryAccessTransform => "memory_access_transform",
        FaultCommandKind::MemoryEccEvent => "memory_ecc_event",
        FaultCommandKind::MemoryRegionState => "memory_region_state",
        FaultCommandKind::MemoryService => "memory_service",
        FaultCommandKind::ClockTransform => "clock_transform",
        FaultCommandKind::ClockSourceState => "clock_source_state",
        FaultCommandKind::AcceleratorLifecycle => "accelerator_lifecycle",
        FaultCommandKind::AcceleratorResultTransform => "accelerator_result_transform",
        FaultCommandKind::AcceleratorMemoryEvent => "accelerator_memory_event",
        FaultCommandKind::AcceleratorService => "accelerator_service",
    }
}

fn command_kind_node_effect_key(kind: FaultCommandKind) -> Option<&'static str> {
    match kind {
        FaultCommandKind::QueryCapabilities
        | FaultCommandKind::BoundaryProbe
        | FaultCommandKind::QueryTargetManifest => None,
        FaultCommandKind::NodeLifecycle => Some("node.lifecycle"),
        FaultCommandKind::NodeHang => Some("node.hang"),
        FaultCommandKind::CpuService => Some("cpu.service"),
        FaultCommandKind::CpuVcpuState => Some("cpu.vcpu_state"),
        FaultCommandKind::CpuRegisterTransform => Some("cpu.register_transform"),
        FaultCommandKind::CpuInstructionTransform => Some("cpu.instruction_transform"),
        FaultCommandKind::CpuException => Some("cpu.exception"),
        FaultCommandKind::InterruptDisposition => Some("interrupt.disposition"),
        FaultCommandKind::InterruptStorm => Some("interrupt.storm"),
        FaultCommandKind::MemoryMutation => Some("memory.mutation"),
        FaultCommandKind::MemoryAccessTransform => Some("memory.access_transform"),
        FaultCommandKind::MemoryEccEvent => Some("memory.ecc_event"),
        FaultCommandKind::MemoryRegionState => Some("memory.region_state"),
        FaultCommandKind::MemoryService => Some("memory.service"),
        FaultCommandKind::ClockTransform => Some("clock.transform"),
        FaultCommandKind::ClockSourceState => Some("clock.source_state"),
        FaultCommandKind::AcceleratorLifecycle => Some("accelerator.lifecycle"),
        FaultCommandKind::AcceleratorResultTransform => Some("accelerator.result_transform"),
        FaultCommandKind::AcceleratorMemoryEvent => Some("accelerator.memory_event"),
        FaultCommandKind::AcceleratorService => Some("accelerator.service"),
    }
}

fn boundary_phase_name(phase: FaultBoundaryPhase) -> &'static str {
    match phase {
        FaultBoundaryPhase::NodeBoundary => "node_boundary",
        FaultBoundaryPhase::BeforeInstruction => "before_instruction",
        FaultBoundaryPhase::AfterInstruction => "after_instruction",
        FaultBoundaryPhase::BeforeMemoryAccess => "before_memory_access",
        FaultBoundaryPhase::AfterMemoryAccess => "after_memory_access",
        FaultBoundaryPhase::Interrupt => "interrupt",
        FaultBoundaryPhase::Device => "device",
    }
}

fn parse_boundary_phase(tag: u16) -> Result<FaultBoundaryPhase, Box<dyn Error>> {
    match tag {
        1 => Ok(FaultBoundaryPhase::NodeBoundary),
        2 => Ok(FaultBoundaryPhase::BeforeInstruction),
        3 => Ok(FaultBoundaryPhase::AfterInstruction),
        4 => Ok(FaultBoundaryPhase::BeforeMemoryAccess),
        5 => Ok(FaultBoundaryPhase::AfterMemoryAccess),
        6 => Ok(FaultBoundaryPhase::Interrupt),
        7 => Ok(FaultBoundaryPhase::Device),
        other => Err(format!("unknown FaultBoundaryPhase tag {other}").into()),
    }
}

fn result_status_name(status: FaultResultStatus) -> &'static str {
    match status {
        FaultResultStatus::Applied => "applied",
        FaultResultStatus::NotApplicable => "not_applicable",
        FaultResultStatus::PreconditionMismatch => "precondition_mismatch",
        FaultResultStatus::InvalidTarget => "invalid_target",
        FaultResultStatus::InvalidPhase => "invalid_phase",
        FaultResultStatus::UnsupportedCapability => "unsupported_capability",
        FaultResultStatus::PastBoundary => "past_boundary",
        FaultResultStatus::ResourceLimit => "resource_limit",
        FaultResultStatus::GuestRejected => "guest_rejected",
        FaultResultStatus::InternalError => "internal_error",
        FaultResultStatus::MalformedCommand => "malformed_command",
        FaultResultStatus::DuplicateSequence => "duplicate_sequence",
        FaultResultStatus::AuthenticationFailed => "authentication_failed",
        FaultResultStatus::Prepared => "prepared",
    }
}

fn parse_result_status(tag: u16) -> Result<FaultResultStatus, Box<dyn Error>> {
    match tag {
        1 => Ok(FaultResultStatus::Applied),
        2 => Ok(FaultResultStatus::NotApplicable),
        3 => Ok(FaultResultStatus::PreconditionMismatch),
        4 => Ok(FaultResultStatus::InvalidTarget),
        5 => Ok(FaultResultStatus::InvalidPhase),
        6 => Ok(FaultResultStatus::UnsupportedCapability),
        7 => Ok(FaultResultStatus::PastBoundary),
        8 => Ok(FaultResultStatus::ResourceLimit),
        9 => Ok(FaultResultStatus::GuestRejected),
        10 => Ok(FaultResultStatus::InternalError),
        11 => Ok(FaultResultStatus::MalformedCommand),
        12 => Ok(FaultResultStatus::DuplicateSequence),
        13 => Ok(FaultResultStatus::AuthenticationFailed),
        14 => Ok(FaultResultStatus::Prepared),
        other => Err(format!("unknown FaultResultStatus tag {other}").into()),
    }
}

fn capability_scope_name(scope: FaultCapabilityScope) -> &'static str {
    match scope {
        FaultCapabilityScope::All => "all",
        FaultCapabilityScope::X86_64 => "x86_64",
        FaultCapabilityScope::Aarch64 => "aarch64",
        FaultCapabilityScope::Virtio => "virtio",
        FaultCapabilityScope::Device => "device",
        FaultCapabilityScope::Accelerator => "accelerator",
    }
}

fn field_offset_json(entries: &[(&str, usize, usize)]) -> Value {
    Value::Array(
        entries
            .iter()
            .map(|&(field, offset, size)| json!({"field": field, "offset": offset, "size": size}))
            .collect(),
    )
}

/// Asserts that mutating one encoded field changes bytes solely inside `[offset..offset + size]`.
fn assert_mutated_span(field: &str, base: &[u8], mutated: &[u8], offset: usize, size: usize) {
    assert_eq!(base.len(), mutated.len(), "encoded length for {field}");
    let mut changed = Vec::new();
    for (idx, (&a, &b)) in base.iter().zip(mutated.iter()).enumerate() {
        if a != b {
            changed.push(idx);
        }
    }
    let expected: Vec<usize> = (offset..offset + size).collect();
    assert_eq!(
        changed,
        expected,
        "field {field} mutated bytes {changed:?}, expected exact span {offset}..{}",
        offset + size
    );
}

#[test]
fn fault_command_abi_layout_offsets_and_sizes_match_lean_exhaustively() -> TestResult {
    let vectors = load_vectors("fault-adapters-abi.json")?;
    let manifest_case = vectors
        .iter()
        .find(|case| case["name"].as_str() == Some("catalog_manifest_closed_world"))
        .ok_or("missing catalog_manifest_closed_world vector")?;
    let expected = &manifest_case["expected"];

    // When `crucible-model` is built, verify the checked-in manifest matches live Lean output.
    if let Some(model_bin) = find_crucible_model_bin() {
        let live = run_crucible_model_fault_adapters_abi(
            &model_bin,
            &json!({"mode": "catalog_manifest"}),
        )?;
        assert_eq!(
            &live, expected,
            "live crucible-model catalog_manifest diverged from fault-adapters-abi.json"
        );
    }

    // 1. Real Rust struct sizes, alignments, and `core::mem::offset_of!`-derived constants.
    assert_eq!(
        core::mem::size_of::<FaultCommandSlotV1>(),
        FAULT_COMMAND_SLOT_V1_BYTES
    );
    assert_eq!(core::mem::align_of::<FaultCommandSlotV1>(), 64);
    assert_eq!(
        core::mem::size_of::<FaultResultSlotV2>(),
        FAULT_RESULT_SLOT_V2_BYTES
    );
    assert_eq!(core::mem::align_of::<FaultResultSlotV2>(), 64);
    assert_eq!(
        core::mem::size_of::<FaultPayloadArenaHeader>(),
        FAULT_PAYLOAD_ARENA_HEADER_BYTES
    );
    assert_eq!(core::mem::align_of::<FaultPayloadArenaHeader>(), 128);
    assert_eq!(FAULT_PAYLOAD_ARENA_READ_CURSOR_OFFSET, 0);
    assert_eq!(FAULT_PAYLOAD_ARENA_WRITE_CURSOR_OFFSET, 64);

    // 2. Complete `abi_layout` byte-offset lock against Lean's `catalog_manifest.abi_layout`.
    let command_header_offsets: &[(&str, usize, usize)] = &[
        ("abi_major", FAULT_COMMAND_ABI_MAJOR_OFFSET, 2),
        ("abi_minor", FAULT_COMMAND_ABI_MINOR_OFFSET, 2),
        ("command_kind", FAULT_COMMAND_KIND_OFFSET, 2),
        ("command_flags", FAULT_COMMAND_FLAGS_OFFSET, 2),
        ("phase", FAULT_COMMAND_PHASE_OFFSET, 2),
        ("reserved0", FAULT_COMMAND_RESERVED0_OFFSET, 2),
        ("semantic_version", FAULT_COMMAND_SEMANTIC_VERSION_OFFSET, 4),
        ("command_sequence", FAULT_COMMAND_SEQUENCE_OFFSET, 8),
        (
            "target_node_hash",
            FAULT_COMMAND_TARGET_NODE_HASH_OFFSET,
            32,
        ),
        ("target_icount", FAULT_COMMAND_TARGET_ICOUNT_OFFSET, 8),
        (
            "authorization_ceiling_icount",
            FAULT_COMMAND_AUTHORIZATION_CEILING_OFFSET,
            8,
        ),
        ("binding_hash", FAULT_COMMAND_BINDING_HASH_OFFSET, 32),
        (
            "opportunity_hash",
            FAULT_COMMAND_OPPORTUNITY_HASH_OFFSET,
            32,
        ),
        (
            "expected_precondition_hash",
            FAULT_COMMAND_PRECONDITION_HASH_OFFSET,
            32,
        ),
        ("payload_hash", FAULT_COMMAND_PAYLOAD_HASH_OFFSET, 32),
        ("payload_offset", FAULT_COMMAND_PAYLOAD_OFFSET_OFFSET, 8),
        ("payload_length", FAULT_COMMAND_PAYLOAD_LENGTH_OFFSET, 4),
        ("reserved1", FAULT_COMMAND_RESERVED1_OFFSET, 4),
    ];

    let command_slot_offsets: &[(&str, usize, usize)] = &[
        (
            "reservation_start",
            FAULT_COMMAND_SLOT_RESERVATION_START_OFFSET,
            8,
        ),
        ("payload_start", FAULT_COMMAND_SLOT_PAYLOAD_START_OFFSET, 8),
        (
            "reservation_end",
            FAULT_COMMAND_SLOT_RESERVATION_END_OFFSET,
            8,
        ),
        (
            "header",
            FAULT_COMMAND_SLOT_HEADER_OFFSET,
            FAULT_COMMAND_HEADER_V1_BYTES,
        ),
        (
            "_reserved",
            FAULT_COMMAND_SLOT_RESERVED_OFFSET,
            core::mem::size_of::<FaultCommandSlotV1>() - FAULT_COMMAND_SLOT_RESERVED_OFFSET,
        ),
    ];

    let result_header_offsets: &[(&str, usize, usize)] = &[
        ("abi_major", FAULT_RESULT_ABI_MAJOR_OFFSET, 2),
        ("abi_minor", FAULT_RESULT_ABI_MINOR_OFFSET, 2),
        ("command_kind", FAULT_RESULT_KIND_OFFSET, 2),
        ("status", FAULT_RESULT_STATUS_OFFSET, 2),
        ("semantic_version", FAULT_RESULT_SEMANTIC_VERSION_OFFSET, 4),
        ("command_sequence", FAULT_RESULT_SEQUENCE_OFFSET, 8),
        ("observed_icount", FAULT_RESULT_OBSERVED_ICOUNT_OFFSET, 8),
        ("applied_icount", FAULT_RESULT_APPLIED_ICOUNT_OFFSET, 8),
        ("emitted_tick", FAULT_RESULT_EMITTED_TICK_OFFSET, 8),
        (
            "capability_version",
            FAULT_RESULT_CAPABILITY_VERSION_OFFSET,
            4,
        ),
        ("phase", FAULT_RESULT_PHASE_OFFSET, 2),
        ("reserved0", FAULT_RESULT_RESERVED0_OFFSET, 2),
        ("before_hash", FAULT_RESULT_BEFORE_HASH_OFFSET, 32),
        ("after_hash", FAULT_RESULT_AFTER_HASH_OFFSET, 32),
        ("evidence_hash", FAULT_RESULT_EVIDENCE_HASH_OFFSET, 32),
        ("result_payload_hash", FAULT_RESULT_PAYLOAD_HASH_OFFSET, 32),
        ("result_offset", FAULT_RESULT_PAYLOAD_OFFSET_OFFSET, 8),
        ("result_length", FAULT_RESULT_PAYLOAD_LENGTH_OFFSET, 4),
        ("reserved1", FAULT_RESULT_RESERVED1_OFFSET, 4),
    ];

    let result_slot_offsets: &[(&str, usize, usize)] = &[
        (
            "reservation_start",
            FAULT_RESULT_SLOT_RESERVATION_START_OFFSET,
            8,
        ),
        ("payload_start", FAULT_RESULT_SLOT_PAYLOAD_START_OFFSET, 8),
        (
            "reservation_end",
            FAULT_RESULT_SLOT_RESERVATION_END_OFFSET,
            8,
        ),
        (
            "header",
            FAULT_RESULT_SLOT_HEADER_OFFSET,
            FAULT_RESULT_HEADER_V2_BYTES,
        ),
        (
            "_reserved",
            FAULT_RESULT_SLOT_RESERVED_OFFSET,
            core::mem::size_of::<FaultResultSlotV2>() - FAULT_RESULT_SLOT_RESERVED_OFFSET,
        ),
    ];

    let capability_row_offsets: &[(&str, usize, usize)] = &[
        ("command_kind", FAULT_CAPABILITY_KIND_OFFSET, 2),
        ("scope", FAULT_CAPABILITY_SCOPE_OFFSET, 2),
        (
            "semantic_version",
            FAULT_CAPABILITY_SEMANTIC_VERSION_OFFSET,
            4,
        ),
        ("phase_mask", FAULT_CAPABILITY_PHASE_MASK_OFFSET, 4),
        (
            "maximum_payload_bytes",
            FAULT_CAPABILITY_MAXIMUM_PAYLOAD_OFFSET,
            4,
        ),
        (
            "maximum_pending_commands",
            FAULT_CAPABILITY_MAXIMUM_PENDING_OFFSET,
            4,
        ),
        (
            "required_feature_bits",
            FAULT_CAPABILITY_REQUIRED_FEATURES_OFFSET,
            8,
        ),
        ("capability_hash", FAULT_CAPABILITY_HASH_OFFSET, 32),
    ];

    let rust_abi_layout = json!({
        "abi_major": FAULT_COMMAND_ABI_MAJOR,
        "abi_minor": FAULT_COMMAND_ABI_MINOR,
        "semantic_version": FAULT_COMMAND_SEMANTIC_VERSION,
        "default_payload_bytes": DEFAULT_FAULT_PAYLOAD_BYTES,
        "hard_payload_bytes": HARD_FAULT_PAYLOAD_BYTES,
        "command_header_v1_bytes": FAULT_COMMAND_HEADER_V1_BYTES,
        "command_header_v1_offsets": field_offset_json(command_header_offsets),
        "command_slot_v1_bytes": core::mem::size_of::<FaultCommandSlotV1>(),
        "command_slot_v1_offsets": field_offset_json(command_slot_offsets),
        "result_header_v2_bytes": FAULT_RESULT_HEADER_V2_BYTES,
        "result_header_v2_offsets": field_offset_json(result_header_offsets),
        "result_slot_v2_bytes": core::mem::size_of::<FaultResultSlotV2>(),
        "result_slot_v2_offsets": field_offset_json(result_slot_offsets),
        "capability_row_v1_bytes": FAULT_CAPABILITY_ROW_V1_BYTES,
        "capability_row_v1_offsets": field_offset_json(capability_row_offsets),
        "payload_arena_header_bytes": core::mem::size_of::<FaultPayloadArenaHeader>(),
    });
    assert_eq!(
        rust_abi_layout, expected["abi_layout"],
        "Rust Fault Command ABI v1 layout diverged from Lean catalog_manifest.abi_layout"
    );

    // 3. Dynamic wire-offset probe on real `.encode()` outputs so constants cannot drift from codecs.
    let base_cmd = FaultCommandHeaderV1 {
        abi_major: 0,
        abi_minor: 0,
        command_kind: FaultCommandKind::QueryCapabilities,
        command_flags: 0,
        phase: FaultBoundaryPhase::NodeBoundary,
        semantic_version: 0,
        command_sequence: 0,
        target_node_hash: [0; 32],
        target_icount: 0,
        authorization_ceiling_icount: 0,
        binding_hash: [0; 32],
        opportunity_hash: [0; 32],
        expected_precondition_hash: [0; 32],
        payload_hash: [0; 32],
        payload_offset: 0,
        payload_length: 0,
    };
    let base_cmd_bytes = base_cmd.encode();
    assert_eq!(base_cmd_bytes.len(), FAULT_COMMAND_HEADER_V1_BYTES);
    assert_eq!(
        &base_cmd_bytes[FAULT_COMMAND_RESERVED0_OFFSET..FAULT_COMMAND_RESERVED0_OFFSET + 2],
        &[0; 2]
    );
    assert_eq!(
        &base_cmd_bytes[FAULT_COMMAND_RESERVED1_OFFSET..FAULT_COMMAND_RESERVED1_OFFSET + 4],
        &[0; 4]
    );
    {
        let mut m = base_cmd.clone();
        m.abi_major = 0xffff;
        assert_mutated_span(
            "cmd.abi_major",
            &base_cmd_bytes,
            &m.encode(),
            FAULT_COMMAND_ABI_MAJOR_OFFSET,
            2,
        );
        let mut m = base_cmd.clone();
        m.abi_minor = 0xffff;
        assert_mutated_span(
            "cmd.abi_minor",
            &base_cmd_bytes,
            &m.encode(),
            FAULT_COMMAND_ABI_MINOR_OFFSET,
            2,
        );
        let mut m = base_cmd.clone();
        m.command_flags = 0xffff;
        assert_mutated_span(
            "cmd.command_flags",
            &base_cmd_bytes,
            &m.encode(),
            FAULT_COMMAND_FLAGS_OFFSET,
            2,
        );
        let mut m = base_cmd.clone();
        m.semantic_version = u32::MAX;
        assert_mutated_span(
            "cmd.semantic_version",
            &base_cmd_bytes,
            &m.encode(),
            FAULT_COMMAND_SEMANTIC_VERSION_OFFSET,
            4,
        );
        let mut m = base_cmd.clone();
        m.command_sequence = u64::MAX;
        assert_mutated_span(
            "cmd.command_sequence",
            &base_cmd_bytes,
            &m.encode(),
            FAULT_COMMAND_SEQUENCE_OFFSET,
            8,
        );
        let mut m = base_cmd.clone();
        m.target_node_hash = [0xff; 32];
        assert_mutated_span(
            "cmd.target_node_hash",
            &base_cmd_bytes,
            &m.encode(),
            FAULT_COMMAND_TARGET_NODE_HASH_OFFSET,
            32,
        );
        let mut m = base_cmd.clone();
        m.target_icount = u64::MAX;
        assert_mutated_span(
            "cmd.target_icount",
            &base_cmd_bytes,
            &m.encode(),
            FAULT_COMMAND_TARGET_ICOUNT_OFFSET,
            8,
        );
        let mut m = base_cmd.clone();
        m.authorization_ceiling_icount = u64::MAX;
        assert_mutated_span(
            "cmd.authorization_ceiling_icount",
            &base_cmd_bytes,
            &m.encode(),
            FAULT_COMMAND_AUTHORIZATION_CEILING_OFFSET,
            8,
        );
        let mut m = base_cmd.clone();
        m.binding_hash = [0xff; 32];
        assert_mutated_span(
            "cmd.binding_hash",
            &base_cmd_bytes,
            &m.encode(),
            FAULT_COMMAND_BINDING_HASH_OFFSET,
            32,
        );
        let mut m = base_cmd.clone();
        m.opportunity_hash = [0xff; 32];
        assert_mutated_span(
            "cmd.opportunity_hash",
            &base_cmd_bytes,
            &m.encode(),
            FAULT_COMMAND_OPPORTUNITY_HASH_OFFSET,
            32,
        );
        let mut m = base_cmd.clone();
        m.expected_precondition_hash = [0xff; 32];
        assert_mutated_span(
            "cmd.expected_precondition_hash",
            &base_cmd_bytes,
            &m.encode(),
            FAULT_COMMAND_PRECONDITION_HASH_OFFSET,
            32,
        );
        let mut m = base_cmd.clone();
        m.payload_hash = [0xff; 32];
        assert_mutated_span(
            "cmd.payload_hash",
            &base_cmd_bytes,
            &m.encode(),
            FAULT_COMMAND_PAYLOAD_HASH_OFFSET,
            32,
        );
        let mut m = base_cmd.clone();
        m.payload_offset = u64::MAX;
        assert_mutated_span(
            "cmd.payload_offset",
            &base_cmd_bytes,
            &m.encode(),
            FAULT_COMMAND_PAYLOAD_OFFSET_OFFSET,
            8,
        );
        let mut m = base_cmd.clone();
        m.payload_length = u32::MAX;
        assert_mutated_span(
            "cmd.payload_length",
            &base_cmd_bytes,
            &m.encode(),
            FAULT_COMMAND_PAYLOAD_LENGTH_OFFSET,
            4,
        );
    }

    let base_res = FaultResultHeaderV2 {
        abi_major: 0,
        abi_minor: 0,
        command_kind: 0,
        status: FaultResultStatus::Applied,
        semantic_version: 0,
        command_sequence: 0,
        observed_icount: 0,
        applied_icount: 0,
        emitted_tick: 0,
        capability_version: 0,
        phase: FaultBoundaryPhase::NodeBoundary,
        before_hash: [0; 32],
        after_hash: [0; 32],
        evidence_hash: [0; 32],
        result_payload_hash: [0; 32],
        result_offset: 0,
        result_length: 0,
    };
    let base_res_bytes = base_res.encode();
    assert_eq!(base_res_bytes.len(), FAULT_RESULT_HEADER_V2_BYTES);
    assert_eq!(
        &base_res_bytes[FAULT_RESULT_RESERVED0_OFFSET..FAULT_RESULT_RESERVED0_OFFSET + 2],
        &[0; 2]
    );
    assert_eq!(
        &base_res_bytes[FAULT_RESULT_RESERVED1_OFFSET..FAULT_RESULT_RESERVED1_OFFSET + 4],
        &[0; 4]
    );
    {
        let mut m = base_res.clone();
        m.command_kind = 0xffff;
        assert_mutated_span(
            "res.command_kind",
            &base_res_bytes,
            &m.encode(),
            FAULT_RESULT_KIND_OFFSET,
            2,
        );
        let mut m = base_res.clone();
        m.semantic_version = u32::MAX;
        assert_mutated_span(
            "res.semantic_version",
            &base_res_bytes,
            &m.encode(),
            FAULT_RESULT_SEMANTIC_VERSION_OFFSET,
            4,
        );
        let mut m = base_res.clone();
        m.command_sequence = u64::MAX;
        assert_mutated_span(
            "res.command_sequence",
            &base_res_bytes,
            &m.encode(),
            FAULT_RESULT_SEQUENCE_OFFSET,
            8,
        );
        let mut m = base_res.clone();
        m.observed_icount = u64::MAX;
        assert_mutated_span(
            "res.observed_icount",
            &base_res_bytes,
            &m.encode(),
            FAULT_RESULT_OBSERVED_ICOUNT_OFFSET,
            8,
        );
        let mut m = base_res.clone();
        m.applied_icount = u64::MAX;
        assert_mutated_span(
            "res.applied_icount",
            &base_res_bytes,
            &m.encode(),
            FAULT_RESULT_APPLIED_ICOUNT_OFFSET,
            8,
        );
        let mut m = base_res.clone();
        m.emitted_tick = u64::MAX;
        assert_mutated_span(
            "res.emitted_tick",
            &base_res_bytes,
            &m.encode(),
            FAULT_RESULT_EMITTED_TICK_OFFSET,
            8,
        );
        let mut m = base_res.clone();
        m.capability_version = u32::MAX;
        assert_mutated_span(
            "res.capability_version",
            &base_res_bytes,
            &m.encode(),
            FAULT_RESULT_CAPABILITY_VERSION_OFFSET,
            4,
        );
        let mut m = base_res.clone();
        m.before_hash = [0xff; 32];
        assert_mutated_span(
            "res.before_hash",
            &base_res_bytes,
            &m.encode(),
            FAULT_RESULT_BEFORE_HASH_OFFSET,
            32,
        );
        let mut m = base_res.clone();
        m.after_hash = [0xff; 32];
        assert_mutated_span(
            "res.after_hash",
            &base_res_bytes,
            &m.encode(),
            FAULT_RESULT_AFTER_HASH_OFFSET,
            32,
        );
        let mut m = base_res.clone();
        m.evidence_hash = [0xff; 32];
        assert_mutated_span(
            "res.evidence_hash",
            &base_res_bytes,
            &m.encode(),
            FAULT_RESULT_EVIDENCE_HASH_OFFSET,
            32,
        );
        let mut m = base_res.clone();
        m.result_payload_hash = [0xff; 32];
        assert_mutated_span(
            "res.result_payload_hash",
            &base_res_bytes,
            &m.encode(),
            FAULT_RESULT_PAYLOAD_HASH_OFFSET,
            32,
        );
        let mut m = base_res.clone();
        m.result_offset = u64::MAX;
        assert_mutated_span(
            "res.result_offset",
            &base_res_bytes,
            &m.encode(),
            FAULT_RESULT_PAYLOAD_OFFSET_OFFSET,
            8,
        );
        let mut m = base_res.clone();
        m.result_length = u32::MAX;
        assert_mutated_span(
            "res.result_length",
            &base_res_bytes,
            &m.encode(),
            FAULT_RESULT_PAYLOAD_LENGTH_OFFSET,
            4,
        );
    }

    let base_cap = FaultCapabilityRowV1 {
        command_kind: FaultCommandKind::QueryCapabilities,
        semantic_version: 0,
        scope: FaultCapabilityScope::All,
        phase_mask: 0,
        maximum_payload_bytes: 0,
        maximum_pending_commands: 0,
        required_feature_bits: 0,
        capability_hash: [0; 32],
    };
    let base_cap_bytes = base_cap.encode();
    assert_eq!(base_cap_bytes.len(), FAULT_CAPABILITY_ROW_V1_BYTES);
    {
        let mut m = base_cap.clone();
        m.semantic_version = u32::MAX;
        assert_mutated_span(
            "cap.semantic_version",
            &base_cap_bytes,
            &m.encode(),
            FAULT_CAPABILITY_SEMANTIC_VERSION_OFFSET,
            4,
        );
        let mut m = base_cap.clone();
        m.phase_mask = u32::MAX;
        assert_mutated_span(
            "cap.phase_mask",
            &base_cap_bytes,
            &m.encode(),
            FAULT_CAPABILITY_PHASE_MASK_OFFSET,
            4,
        );
        let mut m = base_cap.clone();
        m.maximum_payload_bytes = u32::MAX;
        assert_mutated_span(
            "cap.maximum_payload_bytes",
            &base_cap_bytes,
            &m.encode(),
            FAULT_CAPABILITY_MAXIMUM_PAYLOAD_OFFSET,
            4,
        );
        let mut m = base_cap.clone();
        m.maximum_pending_commands = u32::MAX;
        assert_mutated_span(
            "cap.maximum_pending_commands",
            &base_cap_bytes,
            &m.encode(),
            FAULT_CAPABILITY_MAXIMUM_PENDING_OFFSET,
            4,
        );
        let mut m = base_cap.clone();
        m.required_feature_bits = u64::MAX;
        assert_mutated_span(
            "cap.required_feature_bits",
            &base_cap_bytes,
            &m.encode(),
            FAULT_CAPABILITY_REQUIRED_FEATURES_OFFSET,
            8,
        );
        let mut m = base_cap.clone();
        m.capability_hash = [0xff; 32];
        assert_mutated_span(
            "cap.capability_hash",
            &base_cap_bytes,
            &m.encode(),
            FAULT_CAPABILITY_HASH_OFFSET,
            32,
        );
    }

    // Cross-check C ABI header generation agrees with our pinned byte sizes.
    let c_header = generated_c_header();
    for expected_define in [
        format!("#define CRUCIBLE_FAULT_COMMAND_HEADER_V1_BYTES {FAULT_COMMAND_HEADER_V1_BYTES}"),
        format!("#define CRUCIBLE_FAULT_COMMAND_SLOT_V1_BYTES {FAULT_COMMAND_SLOT_V1_BYTES}"),
        format!("#define CRUCIBLE_FAULT_RESULT_HEADER_V2_BYTES {FAULT_RESULT_HEADER_V2_BYTES}"),
        format!("#define CRUCIBLE_FAULT_RESULT_SLOT_V2_BYTES {FAULT_RESULT_SLOT_V2_BYTES}"),
        format!("#define CRUCIBLE_FAULT_CAPABILITY_ROW_V1_BYTES {FAULT_CAPABILITY_ROW_V1_BYTES}"),
        format!(
            "#define CRUCIBLE_FAULT_PAYLOAD_ARENA_HEADER_BYTES {FAULT_PAYLOAD_ARENA_HEADER_BYTES}"
        ),
    ] {
        assert!(
            c_header.contains(&expected_define),
            "generated C header missing `{expected_define}`"
        );
    }

    // 4. Exhaustive enum tag locks: 23 FaultCommandKind, 7 FaultBoundaryPhase, 14 FaultResultStatus,
    //    6 FaultCapabilityScope, and all x86_64 + aarch64 target-manifest vocabularies.
    let all_command_kinds = [
        FaultCommandKind::QueryCapabilities,
        FaultCommandKind::BoundaryProbe,
        FaultCommandKind::QueryTargetManifest,
        FaultCommandKind::NodeLifecycle,
        FaultCommandKind::NodeHang,
        FaultCommandKind::CpuService,
        FaultCommandKind::CpuVcpuState,
        FaultCommandKind::CpuRegisterTransform,
        FaultCommandKind::CpuInstructionTransform,
        FaultCommandKind::CpuException,
        FaultCommandKind::InterruptDisposition,
        FaultCommandKind::InterruptStorm,
        FaultCommandKind::MemoryMutation,
        FaultCommandKind::MemoryAccessTransform,
        FaultCommandKind::MemoryEccEvent,
        FaultCommandKind::MemoryRegionState,
        FaultCommandKind::MemoryService,
        FaultCommandKind::ClockTransform,
        FaultCommandKind::ClockSourceState,
        FaultCommandKind::AcceleratorLifecycle,
        FaultCommandKind::AcceleratorResultTransform,
        FaultCommandKind::AcceleratorMemoryEvent,
        FaultCommandKind::AcceleratorService,
    ];
    let rust_command_kinds: Vec<Value> = all_command_kinds
        .iter()
        .map(|&kind| {
            let tag = kind as u16;
            assert_eq!(FaultCommandKind::from_u16(tag), Ok(kind));
            json!({
                "name": command_kind_name(kind),
                "tag": tag,
                "node_effect_key": command_kind_node_effect_key(kind),
            })
        })
        .collect();
    assert_eq!(rust_command_kinds.len(), 23);
    assert_eq!(
        expected["command_kind_count"].as_u64(),
        Some(rust_command_kinds.len() as u64)
    );
    assert_eq!(Value::Array(rust_command_kinds), expected["command_kinds"]);
    assert_eq!(
        FaultCommandKind::from_u16(0),
        Err(FaultAbiError::UnknownCommandKind(0))
    );
    assert_eq!(
        FaultCommandKind::from_u16(4),
        Err(FaultAbiError::UnknownCommandKind(4))
    );
    assert_eq!(
        FaultCommandKind::from_u16(36),
        Err(FaultAbiError::UnknownCommandKind(36))
    );

    let all_boundary_phases = [
        FaultBoundaryPhase::NodeBoundary,
        FaultBoundaryPhase::BeforeInstruction,
        FaultBoundaryPhase::AfterInstruction,
        FaultBoundaryPhase::BeforeMemoryAccess,
        FaultBoundaryPhase::AfterMemoryAccess,
        FaultBoundaryPhase::Interrupt,
        FaultBoundaryPhase::Device,
    ];
    let rust_boundary_phases: Vec<Value> = all_boundary_phases
        .iter()
        .map(|&phase| {
            json!({
                "name": boundary_phase_name(phase),
                "tag": phase as u16,
                "bit": phase.bit(),
            })
        })
        .collect();
    assert_eq!(rust_boundary_phases.len(), 7);
    assert_eq!(
        expected["boundary_phase_count"].as_u64(),
        Some(rust_boundary_phases.len() as u64)
    );
    assert_eq!(
        Value::Array(rust_boundary_phases),
        expected["boundary_phases"]
    );

    let all_result_statuses = [
        FaultResultStatus::Applied,
        FaultResultStatus::NotApplicable,
        FaultResultStatus::PreconditionMismatch,
        FaultResultStatus::InvalidTarget,
        FaultResultStatus::InvalidPhase,
        FaultResultStatus::UnsupportedCapability,
        FaultResultStatus::PastBoundary,
        FaultResultStatus::ResourceLimit,
        FaultResultStatus::GuestRejected,
        FaultResultStatus::InternalError,
        FaultResultStatus::MalformedCommand,
        FaultResultStatus::DuplicateSequence,
        FaultResultStatus::AuthenticationFailed,
        FaultResultStatus::Prepared,
    ];
    let rust_result_statuses: Vec<Value> = all_result_statuses
        .iter()
        .map(|&status| {
            json!({
                "name": result_status_name(status),
                "tag": status as u16,
            })
        })
        .collect();
    assert_eq!(rust_result_statuses.len(), 14);
    assert_eq!(
        expected["result_status_count"].as_u64(),
        Some(rust_result_statuses.len() as u64)
    );
    assert_eq!(
        Value::Array(rust_result_statuses),
        expected["result_statuses"]
    );

    let all_capability_scopes = [
        FaultCapabilityScope::All,
        FaultCapabilityScope::X86_64,
        FaultCapabilityScope::Aarch64,
        FaultCapabilityScope::Virtio,
        FaultCapabilityScope::Device,
        FaultCapabilityScope::Accelerator,
    ];
    let rust_capability_scopes: Vec<Value> = all_capability_scopes
        .iter()
        .map(|&scope| {
            let tag = scope as u16;
            assert_eq!(FaultCapabilityScope::from_u16(tag), Ok(scope));
            json!({
                "name": capability_scope_name(scope),
                "tag": tag,
            })
        })
        .collect();
    assert_eq!(
        Value::Array(rust_capability_scopes),
        expected["capability_scopes"]
    );

    let rust_manifest_kinds: Vec<Value> = [
        FaultTargetManifestKind::Register,
        FaultTargetManifestKind::Interrupt,
        FaultTargetManifestKind::HardwareError,
        FaultTargetManifestKind::Clock,
        FaultTargetManifestKind::Accelerator,
        FaultTargetManifestKind::System,
    ]
    .iter()
    .map(|&kind| {
        let name = match kind {
            FaultTargetManifestKind::Register => "register",
            FaultTargetManifestKind::Interrupt => "interrupt",
            FaultTargetManifestKind::HardwareError => "hardware_error",
            FaultTargetManifestKind::Clock => "clock",
            FaultTargetManifestKind::Accelerator => "accelerator",
            FaultTargetManifestKind::System => "system",
        };
        json!({"name": name, "tag": kind as u16})
    })
    .collect();

    let rust_register_groups: Vec<Value> = [
        FaultRegisterGroupV1::GeneralPurpose,
        FaultRegisterGroupV1::ControlFlow,
        FaultRegisterGroupV1::Flags,
        FaultRegisterGroupV1::Segment,
        FaultRegisterGroupV1::Control,
        FaultRegisterGroupV1::System,
        FaultRegisterGroupV1::Debug,
        FaultRegisterGroupV1::FloatingPoint,
        FaultRegisterGroupV1::Vector,
        FaultRegisterGroupV1::Error,
    ]
    .iter()
    .map(|&group| {
        let tag = group as u16;
        assert_eq!(FaultRegisterGroupV1::from_u16(tag), Ok(group));
        let name = match group {
            FaultRegisterGroupV1::GeneralPurpose => "general_purpose",
            FaultRegisterGroupV1::ControlFlow => "control_flow",
            FaultRegisterGroupV1::Flags => "flags",
            FaultRegisterGroupV1::Segment => "segment",
            FaultRegisterGroupV1::Control => "control",
            FaultRegisterGroupV1::System => "system",
            FaultRegisterGroupV1::Debug => "debug",
            FaultRegisterGroupV1::FloatingPoint => "floating_point",
            FaultRegisterGroupV1::Vector => "vector",
            FaultRegisterGroupV1::Error => "error",
        };
        json!({"name": name, "tag": tag})
    })
    .collect();

    let rust_reg_mutation_kinds: Vec<Value> = [
        FaultRegisterMutationKindV1::BitFlip,
        FaultRegisterMutationKindV1::Stuck,
        FaultRegisterMutationKindV1::Replace,
    ]
    .iter()
    .map(|&kind| {
        let name = match kind {
            FaultRegisterMutationKindV1::BitFlip => "bit_flip",
            FaultRegisterMutationKindV1::Stuck => "stuck",
            FaultRegisterMutationKindV1::Replace => "replace",
        };
        json!({"name": name, "tag": kind as u32})
    })
    .collect();

    let rust_insn_mutation_kinds: Vec<Value> = [
        FaultInstructionMutationKindV1::ResultCorrupt,
        FaultInstructionMutationKindV1::Skip,
        FaultInstructionMutationKindV1::Replay,
    ]
    .iter()
    .map(|&kind| {
        let name = match kind {
            FaultInstructionMutationKindV1::ResultCorrupt => "result_corrupt",
            FaultInstructionMutationKindV1::Skip => "skip",
            FaultInstructionMutationKindV1::Replay => "replay",
        };
        json!({"name": name, "tag": kind as u32})
    })
    .collect();

    let rust_insn_outcomes: Vec<Value> = [
        FaultInstructionEvidenceOutcomeV1::Applied,
        FaultInstructionEvidenceOutcomeV1::Suppressed,
        FaultInstructionEvidenceOutcomeV1::Error,
    ]
    .iter()
    .map(|&outcome| {
        let name = match outcome {
            FaultInstructionEvidenceOutcomeV1::Applied => "applied",
            FaultInstructionEvidenceOutcomeV1::Suppressed => "suppressed",
            FaultInstructionEvidenceOutcomeV1::Error => "error",
        };
        json!({"name": name, "tag": outcome as u32})
    })
    .collect();

    let rust_port_io_dirs: Vec<Value> = [
        FaultInstructionPortIoDirectionV1::Read,
        FaultInstructionPortIoDirectionV1::Write,
    ]
    .iter()
    .map(|&dir| {
        let name = match dir {
            FaultInstructionPortIoDirectionV1::Read => "read",
            FaultInstructionPortIoDirectionV1::Write => "write",
        };
        json!({"name": name, "tag": dir as u8})
    })
    .collect();

    let rust_hw_record_kinds: Vec<Value> = [
        FaultHardwareErrorRecordKindV1::X86MachineCheck,
        FaultHardwareErrorRecordKindV1::Aarch64Ras,
        FaultHardwareErrorRecordKindV1::MemoryEcc,
    ]
    .iter()
    .map(|&kind| {
        let tag = kind as u16;
        assert_eq!(FaultHardwareErrorRecordKindV1::from_u16(tag), Ok(kind));
        let name = match kind {
            FaultHardwareErrorRecordKindV1::X86MachineCheck => "x86_machine_check",
            FaultHardwareErrorRecordKindV1::Aarch64Ras => "aarch64_ras",
            FaultHardwareErrorRecordKindV1::MemoryEcc => "memory_ecc",
        };
        json!({"name": name, "tag": tag})
    })
    .collect();

    let rust_hw_classes: Vec<Value> = [
        FaultHardwareErrorClassV1::Corrected,
        FaultHardwareErrorClassV1::Recoverable,
        FaultHardwareErrorClassV1::Fatal,
        FaultHardwareErrorClassV1::Synchronous,
        FaultHardwareErrorClassV1::Asynchronous,
    ]
    .iter()
    .map(|&class| {
        let tag = class as u16;
        assert_eq!(FaultHardwareErrorClassV1::from_u16(tag), Ok(class));
        let name = match class {
            FaultHardwareErrorClassV1::Corrected => "corrected",
            FaultHardwareErrorClassV1::Recoverable => "recoverable",
            FaultHardwareErrorClassV1::Fatal => "fatal",
            FaultHardwareErrorClassV1::Synchronous => "synchronous",
            FaultHardwareErrorClassV1::Asynchronous => "asynchronous",
        };
        json!({"name": name, "tag": tag})
    })
    .collect();

    let rust_hw_mechanisms: Vec<Value> = [
        FaultHardwareErrorMechanismV1::X86Mca,
        FaultHardwareErrorMechanismV1::AcpiGhes,
        FaultHardwareErrorMechanismV1::Aarch64Ras,
    ]
    .iter()
    .map(|&mech| {
        let tag = mech as u16;
        assert_eq!(FaultHardwareErrorMechanismV1::from_u16(tag), Ok(mech));
        let (name, arch) = match mech {
            FaultHardwareErrorMechanismV1::X86Mca => ("x86_mca", FaultCapabilityScope::X86_64),
            FaultHardwareErrorMechanismV1::AcpiGhes => ("acpi_ghes", FaultCapabilityScope::Aarch64),
            FaultHardwareErrorMechanismV1::Aarch64Ras => {
                ("aarch64_ras", FaultCapabilityScope::Aarch64)
            }
        };
        json!({
            "name": name,
            "tag": tag,
            "architecture": capability_scope_name(arch),
        })
    })
    .collect();

    let rust_interrupt_families: Vec<Value> = [
        FaultInterruptFamilyV1::X86LocalApicFixed,
        FaultInterruptFamilyV1::X86Ipi,
        FaultInterruptFamilyV1::X86IoApic,
        FaultInterruptFamilyV1::X86Pic,
        FaultInterruptFamilyV1::X86Msi,
        FaultInterruptFamilyV1::X86MsiX,
        FaultInterruptFamilyV1::X86Nmi,
        FaultInterruptFamilyV1::X86Timer,
        FaultInterruptFamilyV1::ArmGicSgi,
        FaultInterruptFamilyV1::ArmGicPpi,
        FaultInterruptFamilyV1::ArmGicSpi,
        FaultInterruptFamilyV1::ArmGicLpi,
        FaultInterruptFamilyV1::ArmTimer,
    ]
    .iter()
    .map(|&fam| {
        let tag = fam as u16;
        assert_eq!(FaultInterruptFamilyV1::from_u16(tag), Ok(fam));
        let (name, arch) = match fam {
            FaultInterruptFamilyV1::X86LocalApicFixed => {
                ("x86_local_apic_fixed", FaultCapabilityScope::X86_64)
            }
            FaultInterruptFamilyV1::X86Ipi => ("x86_ipi", FaultCapabilityScope::X86_64),
            FaultInterruptFamilyV1::X86IoApic => ("x86_io_apic", FaultCapabilityScope::X86_64),
            FaultInterruptFamilyV1::X86Pic => ("x86_pic", FaultCapabilityScope::X86_64),
            FaultInterruptFamilyV1::X86Msi => ("x86_msi", FaultCapabilityScope::X86_64),
            FaultInterruptFamilyV1::X86MsiX => ("x86_msi_x", FaultCapabilityScope::X86_64),
            FaultInterruptFamilyV1::X86Nmi => ("x86_nmi", FaultCapabilityScope::X86_64),
            FaultInterruptFamilyV1::X86Timer => ("x86_timer", FaultCapabilityScope::X86_64),
            FaultInterruptFamilyV1::ArmGicSgi => ("arm_gic_sgi", FaultCapabilityScope::Aarch64),
            FaultInterruptFamilyV1::ArmGicPpi => ("arm_gic_ppi", FaultCapabilityScope::Aarch64),
            FaultInterruptFamilyV1::ArmGicSpi => ("arm_gic_spi", FaultCapabilityScope::Aarch64),
            FaultInterruptFamilyV1::ArmGicLpi => ("arm_gic_lpi", FaultCapabilityScope::Aarch64),
            FaultInterruptFamilyV1::ArmTimer => ("arm_timer", FaultCapabilityScope::Aarch64),
        };
        json!({
            "name": name,
            "tag": tag,
            "architecture": capability_scope_name(arch),
        })
    })
    .collect();

    let rust_target_vocab = json!({
        "manifest_kinds": rust_manifest_kinds,
        "register_groups": rust_register_groups,
        "register_mutation_kinds": rust_reg_mutation_kinds,
        "instruction_mutation_kinds": rust_insn_mutation_kinds,
        "instruction_outcomes": rust_insn_outcomes,
        "port_io_directions": rust_port_io_dirs,
        "hardware_error_record_kinds": rust_hw_record_kinds,
        "hardware_error_classes": rust_hw_classes,
        "hardware_error_mechanisms": rust_hw_mechanisms,
        "interrupt_families": rust_interrupt_families,
    });
    assert_eq!(
        rust_target_vocab, expected["target_manifest_vocabularies"],
        "Rust x86_64/aarch64 target-manifest vocabularies diverged from Lean catalog_manifest"
    );
    Ok(())
}

#[test]
fn fault_command_abi_wire_vectors_match_rust_bit_for_bit() -> TestResult {
    let vectors = load_vectors("fault-adapters-abi.json")?;
    let model_bin = find_crucible_model_bin();
    let mut replayed = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        if input.get("mode").and_then(Value::as_str) != Some("fault_command_abi") {
            continue;
        }
        let expected = &case["expected"];
        let op = input["op"].as_str().ok_or("missing fault_command_abi op")?;

        let actual: Value = match op {
            "encode_command" => {
                let kind_tag =
                    u16::try_from(input["command_kind"].as_u64().ok_or("command_kind")?)?;
                let phase_tag = u16::try_from(input["phase"].as_u64().ok_or("phase")?)?;
                let payload = decode_hex(
                    input
                        .get("payload_hex")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                )?;
                let computed_hash = *blake3::hash(&payload).as_bytes();
                let payload_hash = parse_hash32(input, "payload_hash_hex", computed_hash)?;
                let header = FaultCommandHeaderV1 {
                    abi_major: u16::try_from(
                        input
                            .get("abi_major")
                            .and_then(Value::as_u64)
                            .unwrap_or(u64::from(FAULT_COMMAND_ABI_MAJOR)),
                    )?,
                    abi_minor: u16::try_from(
                        input
                            .get("abi_minor")
                            .and_then(Value::as_u64)
                            .unwrap_or(u64::from(FAULT_COMMAND_ABI_MINOR)),
                    )?,
                    command_kind: FaultCommandKind::from_u16(kind_tag)?,
                    command_flags: u16::try_from(
                        input
                            .get("command_flags")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                    )?,
                    phase: parse_boundary_phase(phase_tag)?,
                    semantic_version: u32::try_from(
                        input
                            .get("semantic_version")
                            .and_then(Value::as_u64)
                            .unwrap_or(u64::from(FAULT_COMMAND_SEMANTIC_VERSION)),
                    )?,
                    command_sequence: input
                        .get("command_sequence")
                        .and_then(Value::as_u64)
                        .unwrap_or(1),
                    target_node_hash: parse_hash32(input, "target_node_hash_hex", [0; 32])?,
                    target_icount: input
                        .get("target_icount")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    authorization_ceiling_icount: input
                        .get("authorization_ceiling_icount")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    binding_hash: parse_hash32(input, "binding_hash_hex", [0; 32])?,
                    opportunity_hash: parse_hash32(input, "opportunity_hash_hex", [0; 32])?,
                    expected_precondition_hash: parse_hash32(
                        input,
                        "expected_precondition_hash_hex",
                        [0; 32],
                    )?,
                    payload_hash,
                    payload_offset: input
                        .get("payload_offset")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    payload_length: u32::try_from(
                        input
                            .get("payload_length")
                            .and_then(Value::as_u64)
                            .unwrap_or(payload.len() as u64),
                    )?,
                };

                let header_bytes = header.encode();
                let (decoded_hdr, decoded_payload) =
                    FaultCommandHeaderV1::decode(&header_bytes, &payload)?;
                assert_eq!(decoded_hdr, header, "vector {name} header decode roundtrip");
                assert_eq!(decoded_payload, payload.as_slice());

                // Also publish through real SPSC `enqueue_fault_command` to capture the exact 256B slot.
                let ring = RingHeader::new();
                let arena_header = FaultPayloadArenaHeader::new();
                let mut slots = vec![FaultCommandSlotV1::new(); 2];
                let mut arena = vec![0_u8; payload.len().max(64)];
                enqueue_fault_command(
                    &ring,
                    &mut slots,
                    &arena_header,
                    &mut arena,
                    0,
                    header.clone(),
                    &payload,
                )?;
                let slot_bytes = slots[0].to_bytes();
                let dequeued = dequeue_fault_command(&ring, &slots, &arena_header, &arena, 0)?;
                let roundtrip_ok = matches!(
                    dequeued,
                    Some(DequeuedFaultCommand::Valid {
                        header: ref dq_hdr,
                        payload: ref dq_payload,
                    }) if **dq_hdr == header && dq_payload.as_slice() == payload.as_slice()
                );

                json!({
                    "ok": true,
                    "header_len": header_bytes.len(),
                    "header_hex": encode_hex(&header_bytes),
                    "slot_len": slot_bytes.len(),
                    "slot_hex": encode_hex(&slot_bytes),
                    "payload_hash_hex": encode_hex(&payload_hash),
                    "roundtrip_ok": roundtrip_ok,
                })
            }
            "decode_command" => {
                let hdr_bytes = decode_hex(input["header_hex"].as_str().ok_or("header_hex")?)?;
                let region = decode_hex(
                    input
                        .get("payload_region_hex")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                )?;
                match FaultCommandHeaderV1::decode(&hdr_bytes, &region) {
                    Ok((hdr, payload)) => json!({
                        "ok": true,
                        "command_kind": hdr.command_kind as u16,
                        "command_kind_name": command_kind_name(hdr.command_kind),
                        "phase": hdr.phase as u16,
                        "command_sequence": hdr.command_sequence,
                        "target_icount": hdr.target_icount,
                        "authorization_ceiling_icount": hdr.authorization_ceiling_icount,
                        "payload_hex": encode_hex(payload),
                        "payload_hash_hex": encode_hex(&hdr.payload_hash),
                    }),
                    Err(err) => json!({
                        "ok": false,
                        "error": abi_error_tag(&err),
                    }),
                }
            }
            "encode_result" => {
                let status_tag = u16::try_from(input["status"].as_u64().ok_or("status")?)?;
                let phase_tag = u16::try_from(input["phase"].as_u64().ok_or("phase")?)?;
                let payload = decode_hex(
                    input
                        .get("payload_hex")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                )?;
                let computed_hash = *blake3::hash(&payload).as_bytes();
                let payload_hash = parse_hash32(input, "result_payload_hash_hex", computed_hash)?;
                let header = FaultResultHeaderV2 {
                    abi_major: u16::try_from(
                        input
                            .get("abi_major")
                            .and_then(Value::as_u64)
                            .unwrap_or(u64::from(FAULT_COMMAND_ABI_MAJOR)),
                    )?,
                    abi_minor: u16::try_from(
                        input
                            .get("abi_minor")
                            .and_then(Value::as_u64)
                            .unwrap_or(u64::from(FAULT_COMMAND_ABI_MINOR)),
                    )?,
                    command_kind: u16::try_from(
                        input["command_kind"].as_u64().ok_or("command_kind")?,
                    )?,
                    status: parse_result_status(status_tag)?,
                    semantic_version: u32::try_from(
                        input
                            .get("semantic_version")
                            .and_then(Value::as_u64)
                            .unwrap_or(u64::from(FAULT_COMMAND_SEMANTIC_VERSION)),
                    )?,
                    command_sequence: input
                        .get("command_sequence")
                        .and_then(Value::as_u64)
                        .unwrap_or(1),
                    observed_icount: input
                        .get("observed_icount")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    applied_icount: input
                        .get("applied_icount")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    emitted_tick: input
                        .get("emitted_tick")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    capability_version: u32::try_from(
                        input
                            .get("capability_version")
                            .and_then(Value::as_u64)
                            .unwrap_or(1),
                    )?,
                    phase: parse_boundary_phase(phase_tag)?,
                    before_hash: parse_hash32(input, "before_hash_hex", [0; 32])?,
                    after_hash: parse_hash32(input, "after_hash_hex", [0; 32])?,
                    evidence_hash: parse_hash32(input, "evidence_hash_hex", [0; 32])?,
                    result_payload_hash: payload_hash,
                    result_offset: input
                        .get("result_offset")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    result_length: u32::try_from(
                        input
                            .get("result_length")
                            .and_then(Value::as_u64)
                            .unwrap_or(payload.len() as u64),
                    )?,
                };

                let header_bytes = header.encode();
                let (decoded_hdr, decoded_payload) =
                    FaultResultHeaderV2::decode(&header_bytes, &payload)?;
                assert_eq!(decoded_hdr, header, "vector {name} result decode roundtrip");
                assert_eq!(decoded_payload, payload.as_slice());

                // Also publish through real SPSC `enqueue_fault_result` to capture the exact 256B slot.
                let ring = RingHeader::new();
                let arena_header = FaultPayloadArenaHeader::new();
                let mut slots = vec![FaultResultSlotV2::new(); 2];
                let mut arena = vec![0_u8; payload.len().max(64)];
                enqueue_fault_result(
                    &ring,
                    &mut slots,
                    &arena_header,
                    &mut arena,
                    0,
                    header.clone(),
                    &payload,
                )?;
                let slot_bytes = slots[0].to_bytes();
                let dequeued = dequeue_fault_result(&ring, &slots, &arena_header, &arena, 0)?;
                let roundtrip_ok = matches!(
                    dequeued,
                    Some(DequeuedFaultResult::Valid {
                        header: ref dq_hdr,
                        payload: ref dq_payload,
                    }) if **dq_hdr == header && dq_payload.as_slice() == payload.as_slice()
                );

                json!({
                    "ok": true,
                    "header_len": header_bytes.len(),
                    "header_hex": encode_hex(&header_bytes),
                    "slot_len": slot_bytes.len(),
                    "slot_hex": encode_hex(&slot_bytes),
                    "result_payload_hash_hex": encode_hex(&payload_hash),
                    "roundtrip_ok": roundtrip_ok,
                })
            }
            "decode_result" => {
                let hdr_bytes = decode_hex(input["header_hex"].as_str().ok_or("header_hex")?)?;
                let region = decode_hex(
                    input
                        .get("payload_region_hex")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                )?;
                match FaultResultHeaderV2::decode(&hdr_bytes, &region) {
                    Ok((hdr, payload)) => json!({
                        "ok": true,
                        "command_kind": hdr.command_kind,
                        "status": hdr.status as u16,
                        "status_name": result_status_name(hdr.status),
                        "phase": hdr.phase as u16,
                        "command_sequence": hdr.command_sequence,
                        "observed_icount": hdr.observed_icount,
                        "applied_icount": hdr.applied_icount,
                        "emitted_tick": hdr.emitted_tick,
                        "payload_hex": encode_hex(payload),
                        "result_payload_hash_hex": encode_hex(&hdr.result_payload_hash),
                    }),
                    Err(err) => json!({
                        "ok": false,
                        "error": abi_error_tag(&err),
                    }),
                }
            }
            "capability_manifest" => {
                let row_values = input["rows"].as_array().ok_or("missing rows")?;
                let mut rows = Vec::with_capacity(row_values.len());
                for rj in row_values {
                    let row = FaultCapabilityRowV1 {
                        command_kind: FaultCommandKind::from_u16(u16::try_from(
                            rj["command_kind"].as_u64().ok_or("row.command_kind")?,
                        )?)?,
                        scope: FaultCapabilityScope::from_u16(u16::try_from(
                            rj["scope"].as_u64().ok_or("row.scope")?,
                        )?)?,
                        semantic_version: u32::try_from(
                            rj.get("semantic_version")
                                .and_then(Value::as_u64)
                                .unwrap_or(1),
                        )?,
                        phase_mask: u32::try_from(
                            rj.get("phase_mask").and_then(Value::as_u64).unwrap_or(1),
                        )?,
                        maximum_payload_bytes: u32::try_from(
                            rj.get("maximum_payload_bytes")
                                .and_then(Value::as_u64)
                                .unwrap_or(u64::from(DEFAULT_FAULT_PAYLOAD_BYTES)),
                        )?,
                        maximum_pending_commands: u32::try_from(
                            rj.get("maximum_pending_commands")
                                .and_then(Value::as_u64)
                                .unwrap_or(u64::from(DEFAULT_FAULT_COMMAND_CAPACITY)),
                        )?,
                        required_feature_bits: rj
                            .get("required_feature_bits")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                        capability_hash: parse_hash32(rj, "capability_hash_hex", [0; 32])?,
                    };
                    let encoded = row.encode();
                    assert_eq!(encoded.len(), FAULT_CAPABILITY_ROW_V1_BYTES);
                    assert_eq!(FaultCapabilityRowV1::decode(&encoded)?, row);
                    rows.push(row);
                }

                match fault_capability_manifest_digest(&rows) {
                    Ok(digest) => {
                        let manifest_bytes = encode_fault_capability_manifest(&rows)?;
                        assert_eq!(decode_fault_capability_manifest(&manifest_bytes)?, rows);
                        json!({
                            "ok": true,
                            "row_count": rows.len(),
                            "row_bytes": FAULT_CAPABILITY_ROW_V1_BYTES,
                            "manifest_digest_hex": encode_hex(&digest),
                        })
                    }
                    Err(err) => json!({
                        "ok": false,
                        "error": abi_error_tag(&err),
                    }),
                }
            }
            "identity_hashes" => {
                let object_name = input
                    .get("object_name")
                    .and_then(Value::as_str)
                    .unwrap_or("node-a");
                let arch_tag = u16::try_from(
                    input
                        .get("architecture_tag")
                        .and_then(Value::as_u64)
                        .unwrap_or(2),
                )?;
                let arch = FaultCapabilityScope::from_u16(arch_tag)?;
                let cpu_model = input
                    .get("cpu_model")
                    .and_then(Value::as_str)
                    .unwrap_or("qemu64-x86_64-cpu");
                let obj_hash = fault_object_id_hash_v1(object_name);
                let cpu_digest = fault_register_cpu_model_digest_v1(arch, cpu_model);
                json!({
                    "ok": true,
                    "object_id_hash_hex": encode_hex(&obj_hash),
                    "architecture": capability_scope_name(arch),
                    "cpu_model_digest_hex": encode_hex(&cpu_digest),
                })
            }
            other => return Err(format!("unknown fault_command_abi op `{other}`").into()),
        };

        assert_eq!(
            &actual, expected,
            "fault_command_abi vector `{name}` diverged between Rust and Lean"
        );

        if let Some(ref bin) = model_bin {
            let live = run_crucible_model_fault_adapters_abi(bin, input)?;
            assert_eq!(
                &live, &actual,
                "live crucible-model disagreed with Rust on `{name}`"
            );
        }

        replayed += 1;
    }

    assert_eq!(replayed, 9, "expected all 9 fault_command_abi wire vectors");
    Ok(())
}
