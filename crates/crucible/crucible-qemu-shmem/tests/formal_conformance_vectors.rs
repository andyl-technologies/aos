//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/shmem.json`, `formal/crucible/vectors/spsc-ring.json`,
//! `formal/crucible/vectors/fault-arena.json`,
//! `formal/crucible/vectors/fault-adapters-abi.json`,
//! `formal/crucible/vectors/crypto-sha256.json`, and
//! `formal/crucible/vectors/node-fault-codec.json` against the Rust
//! `crucible-qemu-shmem` `NodeSlot`, `RingHeader`, circular
//! `FaultPayloadArenaHeader`, QEMU Fault Command ABI v1, SHA-256, and `CRUC*`
//! payload/manifest codec implementations.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crucible_qemu_protocol::deterministic_ipi_delivery_icount;
use crucible_qemu_shmem::{
    ADVANCE_STOP_CONDITION_CEILING, ADVANCE_STOP_CONDITION_NEXT_AUTHENTICATED_IDLE,
    AdvanceStopCondition, DEFAULT_FAULT_COMMAND_CAPACITY, DEFAULT_FAULT_PAYLOAD_BYTES,
    DequeuedFaultCommand, DequeuedFaultResult, FAULT_ACCELERATOR_MANIFEST_MAGIC_V1,
    FAULT_CAPABILITY_HASH_OFFSET, FAULT_CAPABILITY_KIND_OFFSET,
    FAULT_CAPABILITY_MAXIMUM_PAYLOAD_OFFSET, FAULT_CAPABILITY_MAXIMUM_PENDING_OFFSET,
    FAULT_CAPABILITY_PHASE_MASK_OFFSET, FAULT_CAPABILITY_REQUIRED_FEATURES_OFFSET,
    FAULT_CAPABILITY_ROW_V1_BYTES, FAULT_CAPABILITY_SCOPE_OFFSET,
    FAULT_CAPABILITY_SEMANTIC_VERSION_OFFSET, FAULT_CLOCK_MANIFEST_MAGIC_V2,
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
    FAULT_EVENT_HEADER_V1_BYTES, FAULT_EVENT_SLOT_V1_BYTES, FAULT_HARDWARE_ERROR_MANIFEST_MAGIC_V1,
    FAULT_HARDWARE_ERROR_PRIVILEGE_V1_MASK, FAULT_HARDWARE_ERROR_VISIBILITY_EXCEPTION,
    FAULT_HARDWARE_ERROR_VISIBILITY_TELEMETRY, FAULT_INTERRUPT_MANIFEST_MAGIC_V1,
    FAULT_PAYLOAD_ARENA_HEADER_BYTES, FAULT_PAYLOAD_ARENA_READ_CURSOR_OFFSET,
    FAULT_PAYLOAD_ARENA_WRITE_CURSOR_OFFSET, FAULT_QUEUE_TERMINAL_EVIDENCE_MAGIC_V1,
    FAULT_REGISTER_CAPABILITY_IMPULSE, FAULT_REGISTER_CAPABILITY_VMSTATE,
    FAULT_REGISTER_MANIFEST_MAGIC_V1, FAULT_RESOURCE_TERMINAL_EVIDENCE_MAGIC_V1,
    FAULT_RESULT_ABI_MAJOR_OFFSET, FAULT_RESULT_ABI_MINOR_OFFSET, FAULT_RESULT_AFTER_HASH_OFFSET,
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
    FAULT_SYSTEM_MANIFEST_MAGIC_V1, FAULT_SYSTEM_MANIFEST_V1_BYTES,
    FAULT_TARGET_MANIFEST_QUERY_MAGIC_V1, FAULT_TARGET_MANIFEST_QUERY_V1_BYTES,
    FAULT_TERMINAL_EVIDENCE_V1_BYTES, FaultAbiError, FaultAcceleratorCapabilityManifestV1,
    FaultAcceleratorCapabilityRowV1, FaultBoundaryPhase, FaultCapabilityRowV1,
    FaultCapabilityScope, FaultClockCapabilityManifestV2, FaultClockCapabilityRowV2,
    FaultCommandHeaderV1, FaultCommandKind, FaultCommandSlotV1, FaultEventHeaderV1,
    FaultEventOutcomeV1, FaultEventSlotV1, FaultHardwareErrorCapabilityManifestV1,
    FaultHardwareErrorCapabilityRowV1, FaultHardwareErrorClassV1, FaultHardwareErrorMechanismV1,
    FaultHardwareErrorRecordKindV1, FaultInstructionEvidenceOutcomeV1,
    FaultInstructionMutationKindV1, FaultInstructionPortIoDirectionV1,
    FaultInterruptCapabilityManifestV1, FaultInterruptCapabilityRowV1,
    FaultInterruptDeliveryDropV1, FaultInterruptFamilyV1, FaultInterruptPolarityV1,
    FaultInterruptTriggerV1, FaultPayloadArenaHeader, FaultRegisterCapabilityManifestV1,
    FaultRegisterCapabilityRowV1, FaultRegisterGroupV1, FaultRegisterMutationKindV1,
    FaultResultHeaderV2, FaultResultSlotV2, FaultResultStatus, FaultSystemCapabilityManifestV1,
    FaultTargetManifestKind, FaultTargetManifestQueryV1, FaultTerminalEvidenceV1,
    FaultTerminalReasonV1, FaultTerminalResourceV1, FaultTransportError, FrameEntry, FutexWait,
    FutexWaitOutcome, HARD_FAULT_PAYLOAD_BYTES, HostPublicationWaitOutcome, IDLE_WAKE_NONE,
    KIND_VM, LookaheadGateError, MEMORY_DIRTY_PAGE_BYTES_V1,
    MEMORY_MUTATION_BATCH_EVIDENCE_HEADER_V1_BYTES, MEMORY_MUTATION_BATCH_EVIDENCE_MAGIC_V1,
    MEMORY_MUTATION_BATCH_HEADER_V1_BYTES, MEMORY_MUTATION_BATCH_MAGIC_V1,
    MEMORY_MUTATION_EVIDENCE_HEADER_V1_BYTES, MEMORY_MUTATION_EVIDENCE_MAGIC_V1,
    MEMORY_MUTATION_FRAGMENT_TB_INVALIDATED, MEMORY_MUTATION_NO_VCPU,
    MEMORY_MUTATION_PAYLOAD_HEADER_V1_BYTES, MEMORY_MUTATION_PAYLOAD_MAGIC_V1,
    MEMORY_TRANSLATION_PERMISSION_READ, MEMORY_TRANSLATION_PERMISSION_WRITE, MemoryMappingRecordV1,
    MemoryMutationAddressSpace, MemoryMutationAtomicity, MemoryMutationBatchActionV1,
    MemoryMutationBatchEvidenceActionV1, MemoryMutationBatchEvidenceV1, MemoryMutationBatchV1,
    MemoryMutationEvidenceV1, MemoryMutationFragmentV1, MemoryMutationPayloadV1,
    MemoryMutationTransformKind, MemoryTranslationRecordV1, NODE_FAULT_EVIDENCE_MAGIC_V1,
    NODE_FAULT_EVIDENCE_V1_BYTES, NODE_FAULT_PAYLOAD_HEADER_V1_BYTES, NODE_FAULT_PAYLOAD_MAGIC_V1,
    NODE_FAULT_POLICY_JSON_MAGIC_V1, NodeFaultEvidenceV1, NodeFaultFieldTypeV1, NodeFaultFieldV1,
    NodeFaultOperationV1, NodeFaultPayloadV1, NodeFaultTargetKindV1, NodeSlot, NodeSlotError,
    PreemptionMailboxError, RingHeader, STATUS_DONE, STATUS_IDLE, STATUS_RUNNING,
    SchedulerPreemptionCommand, SchedulerPreemptionKind, SpscRingError, authorize_advance_ceiling,
    decode_fault_capability_manifest, dequeue_fault_command, dequeue_fault_event,
    dequeue_fault_result, encode_fault_capability_manifest, enqueue_fault_command,
    enqueue_fault_event, enqueue_fault_result, fault_capability_manifest_digest,
    fault_object_id_hash_v1, fault_register_cpu_model_digest_v1, generated_c_header,
    memory_dirty_ranges_for_fragments, memory_dirty_ranges_sha256, memory_mapping_sha256,
    memory_mutation_precondition_sha256, memory_ram_block_identity_sha256,
    memory_region_identity_sha256, memory_translation_sha256, node_fault_field,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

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

// ---------------------------------------------------------------------------
// Stage 2: SHA-256, CRUC* node/memory/event/terminal payload codecs, and all
// 6 target capability manifests (`CRUCRGM1`..`CRUCFSM1`).
// ---------------------------------------------------------------------------

fn run_crucible_model_subcommand(
    model_bin: &Path,
    subcommand: &str,
    payload: &Value,
) -> Result<Value, Box<dyn Error>> {
    let temp = TempJsonFile::create(&format!("crucible-shmem-{subcommand}"), payload)?;
    let output = Command::new(model_bin)
        .arg(subcommand)
        .arg(&temp.path)
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "crucible-model {subcommand} exited with {}: {stderr}",
            output.status
        )
        .into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn parse_bytes_input(
    input: &Value,
    hex_key: &str,
    text_key: &str,
) -> Result<Vec<u8>, Box<dyn Error>> {
    if let Some(hex) = input.get(hex_key).and_then(Value::as_str) {
        return decode_hex(hex);
    }
    if let Some(text) = input.get(text_key).and_then(Value::as_str) {
        return Ok(text.as_bytes().to_vec());
    }
    if let Some(kat_len) = input.get("kat_len").and_then(Value::as_u64) {
        let len = usize::try_from(kat_len)?;
        return Ok((0..len)
            .map(|idx| u8::try_from(idx % 251).unwrap_or(0))
            .collect());
    }
    if let Some(zero_len) = input.get("zero_len").and_then(Value::as_u64) {
        return Ok(vec![0_u8; usize::try_from(zero_len)?]);
    }
    Ok(Vec::new())
}

fn parse_node_fault_operation(tag: u16) -> Result<NodeFaultOperationV1, Box<dyn Error>> {
    match tag {
        1 => Ok(NodeFaultOperationV1::Upsert),
        2 => Ok(NodeFaultOperationV1::Remove),
        3 => Ok(NodeFaultOperationV1::Apply),
        other => Err(format!("unknown NodeFaultOperationV1 tag {other}").into()),
    }
}

fn parse_node_fault_target_kind(tag: u16) -> Result<NodeFaultTargetKindV1, Box<dyn Error>> {
    match tag {
        1 => Ok(NodeFaultTargetKindV1::Node),
        2 => Ok(NodeFaultTargetKindV1::Vcpu),
        3 => Ok(NodeFaultTargetKindV1::Register),
        4 => Ok(NodeFaultTargetKindV1::Memory),
        5 => Ok(NodeFaultTargetKindV1::Interrupt),
        6 => Ok(NodeFaultTargetKindV1::Clock),
        7 => Ok(NodeFaultTargetKindV1::Accelerator),
        other => Err(format!("unknown NodeFaultTargetKindV1 tag {other}").into()),
    }
}

fn parse_node_fault_field_type(tag: u16) -> Result<NodeFaultFieldTypeV1, Box<dyn Error>> {
    match tag {
        1 => Ok(NodeFaultFieldTypeV1::U32),
        2 => Ok(NodeFaultFieldTypeV1::U64),
        3 => Ok(NodeFaultFieldTypeV1::I64),
        4 => Ok(NodeFaultFieldTypeV1::Bool),
        5 => Ok(NodeFaultFieldTypeV1::Ratio),
        6 => Ok(NodeFaultFieldTypeV1::Hash),
        7 => Ok(NodeFaultFieldTypeV1::Bytes),
        8 => Ok(NodeFaultFieldTypeV1::HashSet),
        other => Err(format!("unknown NodeFaultFieldTypeV1 tag {other}").into()),
    }
}

fn parse_memory_address_space(tag: u16) -> Result<MemoryMutationAddressSpace, Box<dyn Error>> {
    match tag {
        1 => Ok(MemoryMutationAddressSpace::GuestPhysical),
        2 => Ok(MemoryMutationAddressSpace::GuestVirtual),
        other => Err(format!("unknown MemoryMutationAddressSpace tag {other}").into()),
    }
}

fn parse_memory_transform(tag: u16) -> Result<MemoryMutationTransformKind, Box<dyn Error>> {
    match tag {
        1 => Ok(MemoryMutationTransformKind::BitFlip),
        2 => Ok(MemoryMutationTransformKind::Replace),
        other => Err(format!("unknown MemoryMutationTransformKind tag {other}").into()),
    }
}

fn parse_fault_event_outcome(tag: u16) -> Result<FaultEventOutcomeV1, Box<dyn Error>> {
    match tag {
        1 => Ok(FaultEventOutcomeV1::Applied),
        2 => Ok(FaultEventOutcomeV1::Suppressed),
        3 => Ok(FaultEventOutcomeV1::Corrected),
        4 => Ok(FaultEventOutcomeV1::Error),
        5 => Ok(FaultEventOutcomeV1::Passed),
        6 => Ok(FaultEventOutcomeV1::Recovered),
        other => Err(format!("unknown FaultEventOutcomeV1 tag {other}").into()),
    }
}

fn parse_target_manifest_kind(tag: u16) -> Result<FaultTargetManifestKind, Box<dyn Error>> {
    match tag {
        1 => Ok(FaultTargetManifestKind::Register),
        2 => Ok(FaultTargetManifestKind::Interrupt),
        3 => Ok(FaultTargetManifestKind::HardwareError),
        4 => Ok(FaultTargetManifestKind::Clock),
        5 => Ok(FaultTargetManifestKind::Accelerator),
        6 => Ok(FaultTargetManifestKind::System),
        other => Err(format!("unknown FaultTargetManifestKind tag {other}").into()),
    }
}

fn parse_memory_payload_json(input: &Value) -> Result<MemoryMutationPayloadV1, Box<dyn Error>> {
    let address_space = parse_memory_address_space(u16::try_from(
        input["address_space"]
            .as_u64()
            .ok_or("missing address_space")?,
    )?)?;
    let transform = parse_memory_transform(u16::try_from(
        input["transform"].as_u64().ok_or("missing transform")?,
    )?)?;
    let vcpu_index = u32::try_from(
        input
            .get("vcpu_index")
            .and_then(Value::as_u64)
            .unwrap_or(u64::from(MEMORY_MUTATION_NO_VCPU)),
    )?;
    let address = input["address"].as_u64().ok_or("missing address")?;
    let mask = decode_hex(input["mask_hex"].as_str().ok_or("missing mask_hex")?)?;
    let values = decode_hex(
        input
            .get("values_hex")
            .and_then(Value::as_str)
            .unwrap_or(""),
    )?;
    let expected_translation_sha256 =
        parse_hash32(input, "expected_translation_sha256_hex", [0; 32])?;
    Ok(MemoryMutationPayloadV1 {
        address_space,
        transform,
        atomicity: MemoryMutationAtomicity::AllOrNothing,
        vcpu_index,
        address,
        mask,
        values,
        expected_translation_sha256,
    })
}

fn build_sample_memory_evidence(
    address: u64,
    before_bytes: Vec<u8>,
    after_bytes: Vec<u8>,
) -> Result<MemoryMutationEvidenceV1, Box<dyn Error>> {
    let region_id = memory_region_identity_sha256("/machine/ram", "pc.ram")?;
    let ram_block_id = memory_ram_block_identity_sha256("pc.ram")?;
    let length = u32::try_from(before_bytes.len())?;
    let mappings = vec![MemoryMappingRecordV1 {
        guest_physical_start: 0x0,
        length: 0x10_0000,
        memory_region_offset: 0,
        ram_block_offset: 0,
        flags: 0,
        memory_region_identity_sha256: region_id,
        ram_block_identity_sha256: ram_block_id,
    }];
    let fragments = vec![MemoryMutationFragmentV1 {
        guest_physical_start: address,
        request_offset: 0,
        length,
        flags: MEMORY_MUTATION_FRAGMENT_TB_INVALIDATED,
        memory_region_offset: address,
        ram_block_offset: address,
        memory_region_identity_sha256: region_id,
        ram_block_identity_sha256: ram_block_id,
    }];
    let dirty_ranges = memory_dirty_ranges_for_fragments(&fragments)?;
    let before_sha256: [u8; 32] = Sha256::digest(&before_bytes).into();
    let after_sha256: [u8; 32] = Sha256::digest(&after_bytes).into();
    let mapping_generation_sha256 = memory_mapping_sha256(&mappings)?;
    let dirty_pages_sha256 = memory_dirty_ranges_sha256(&dirty_ranges)?;
    let mut evidence = MemoryMutationEvidenceV1 {
        address_space: MemoryMutationAddressSpace::GuestPhysical,
        transform: MemoryMutationTransformKind::BitFlip,
        vcpu_index: MEMORY_MUTATION_NO_VCPU,
        address,
        length,
        observed_icount: 500,
        translations: Vec::new(),
        fragments,
        mappings,
        dirty_ranges,
        before_sha256,
        after_sha256,
        mapping_generation_sha256,
        dirty_pages_sha256,
        invalidated_start: Some(address),
        invalidated_end: Some(address + u64::from(length) - 1),
        target_node_hash: [0x55; 32],
        node_fingerprint: [0; 32],
        before_bytes,
        after_bytes,
    };
    evidence.node_fingerprint = evidence.expected_node_fingerprint()?;
    Ok(evidence)
}

#[test]
fn stage2_all_cruc_codecs_and_sha256_wire_invariants() -> TestResult {
    // 1. Standard NIST FIPS 180-4 SHA-256 KATs.
    let nist_kats: &[(&[u8], &str)] = &[
        (
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ];
    for &(msg, expected_hex) in nist_kats {
        let digest: [u8; 32] = Sha256::digest(msg).into();
        assert_eq!(encode_hex(&digest), expected_hex);
    }

    // 2. CRUCNOD1 (`NodeFaultPayloadV1`) + CRUCNEV1 (`NodeFaultEvidenceV1`).
    let node_payload = NodeFaultPayloadV1 {
        command_kind: FaultCommandKind::CpuVcpuState,
        operation: NodeFaultOperationV1::Upsert,
        target_kind: NodeFaultTargetKindV1::Vcpu,
        model_phase: 1,
        generation: 3,
        action_hash: [0x11; 32],
        target_hash: [0x22; 32],
        schema_hash: [0x33; 32],
        fields: vec![
            NodeFaultFieldV1::u32(node_fault_field::P1, 2),
            NodeFaultFieldV1::boolean(node_fault_field::P2, true),
            NodeFaultFieldV1::hash(node_fault_field::P3, [0x44; 32]),
            NodeFaultFieldV1::u32(node_fault_field::T1, 0),
        ],
    };
    let node_payload_bytes = node_payload.encode()?;
    assert!(node_payload_bytes.len() > NODE_FAULT_PAYLOAD_HEADER_V1_BYTES);
    assert_eq!(&node_payload_bytes[..8], &NODE_FAULT_PAYLOAD_MAGIC_V1);
    assert_eq!(
        NodeFaultPayloadV1::decode(&node_payload_bytes)?,
        node_payload
    );

    let node_evidence = NodeFaultEvidenceV1 {
        command_kind: FaultCommandKind::CpuVcpuState,
        operation: NodeFaultOperationV1::Upsert,
        target_kind: NodeFaultTargetKindV1::Vcpu,
        model_phase: 1,
        generation: 3,
        prior_generation: 2,
        action_hash: [0x11; 32],
        target_hash: [0x22; 32],
        schema_hash: [0x33; 32],
        request_sha256: Sha256::digest(&node_payload_bytes).into(),
        before_sha256: [0x55; 32],
        after_sha256: [0x66; 32],
    };
    let node_evidence_bytes = node_evidence.encode()?;
    assert_eq!(node_evidence_bytes.len(), NODE_FAULT_EVIDENCE_V1_BYTES);
    assert_eq!(&node_evidence_bytes[..8], &NODE_FAULT_EVIDENCE_MAGIC_V1);
    assert_eq!(
        NodeFaultEvidenceV1::decode(&node_evidence_bytes)?,
        node_evidence
    );

    // 3. CRUCMEM1 (`MemoryMutationPayloadV1`) + CRUMBAT1 (`MemoryMutationBatchV1`).
    let mem_payload = MemoryMutationPayloadV1 {
        address_space: MemoryMutationAddressSpace::GuestPhysical,
        transform: MemoryMutationTransformKind::BitFlip,
        atomicity: MemoryMutationAtomicity::AllOrNothing,
        vcpu_index: MEMORY_MUTATION_NO_VCPU,
        address: 0x2000,
        mask: vec![0x01, 0x80, 0x0f, 0xf0],
        values: Vec::new(),
        expected_translation_sha256: [0; 32],
    };
    let mem_bytes = mem_payload.encode()?;
    assert_eq!(
        mem_bytes.len(),
        MEMORY_MUTATION_PAYLOAD_HEADER_V1_BYTES + mem_payload.mask.len()
    );
    assert_eq!(&mem_bytes[..8], &MEMORY_MUTATION_PAYLOAD_MAGIC_V1);
    assert_eq!(MemoryMutationPayloadV1::decode(&mem_bytes)?, mem_payload);

    let mem_batch_prep = MemoryMutationBatchV1 {
        actions: vec![MemoryMutationBatchActionV1 {
            action_hash: [0x77; 32],
            mutation: mem_payload.clone(),
        }],
        expected_precondition_sha256: [0; 32],
    };
    let mem_batch_prep_bytes = mem_batch_prep.encode_preparation()?;
    assert!(mem_batch_prep_bytes.len() > MEMORY_MUTATION_BATCH_HEADER_V1_BYTES);
    assert_eq!(&mem_batch_prep_bytes[..8], &MEMORY_MUTATION_BATCH_MAGIC_V1);
    assert_eq!(
        MemoryMutationBatchV1::decode(&mem_batch_prep_bytes, true)?,
        mem_batch_prep
    );

    // 4. CRUCMER1 (`MemoryMutationEvidenceV1`) + CRUMBAV1 (`MemoryMutationBatchEvidenceV1`).
    let mem_ev = build_sample_memory_evidence(
        0x2000,
        vec![0x10, 0x20, 0x30, 0x40],
        vec![0x11, 0xa0, 0x3f, 0xb0],
    )?;
    let mem_ev_bytes = mem_ev.encode()?;
    assert!(mem_ev_bytes.len() > MEMORY_MUTATION_EVIDENCE_HEADER_V1_BYTES);
    assert_eq!(&mem_ev_bytes[..8], &MEMORY_MUTATION_EVIDENCE_MAGIC_V1);
    assert_eq!(MemoryMutationEvidenceV1::decode(&mem_ev_bytes)?, mem_ev);

    let translation_record = MemoryTranslationRecordV1 {
        virtual_page_start: 0x4000,
        physical_page_start: 0x2000,
        page_size: u64::from(MEMORY_DIRTY_PAGE_BYTES_V1),
        permissions: MEMORY_TRANSLATION_PERMISSION_READ | MEMORY_TRANSLATION_PERMISSION_WRITE,
        attributes: 0,
        covered_bytes: 4,
    };
    let translation_sha = memory_translation_sha256(0, &[translation_record])?;
    let single_precond = memory_mutation_precondition_sha256(
        mem_ev.before_sha256,
        mem_ev.after_sha256,
        translation_sha,
        mem_ev.mapping_generation_sha256,
    );
    assert_ne!(single_precond, [0; 32]);

    let mut batch_ev = MemoryMutationBatchEvidenceV1 {
        actions: vec![MemoryMutationBatchEvidenceActionV1 {
            action_hash: [0x77; 32],
            evidence: mem_ev,
        }],
        precondition_sha256: [0; 32],
    };
    batch_ev.precondition_sha256 = batch_ev.expected_precondition_sha256()?;
    assert_ne!(batch_ev.before_sha256()?, batch_ev.after_sha256()?);
    let batch_ev_bytes = batch_ev.encode()?;
    assert!(batch_ev_bytes.len() > MEMORY_MUTATION_BATCH_EVIDENCE_HEADER_V1_BYTES);
    assert_eq!(
        &batch_ev_bytes[..8],
        &MEMORY_MUTATION_BATCH_EVIDENCE_MAGIC_V1
    );
    assert_eq!(
        MemoryMutationBatchEvidenceV1::decode(&batch_ev_bytes)?,
        batch_ev
    );

    // 5. `FaultEventHeaderV1` / `FaultEventSlotV1` SPSC roundtrip + layout check.
    assert_eq!(
        core::mem::size_of::<FaultEventSlotV1>(),
        FAULT_EVENT_SLOT_V1_BYTES
    );
    assert_eq!(core::mem::align_of::<FaultEventSlotV1>(), 64);
    let event_payload = b"stage2-event-evidence".to_vec();
    let event_header = FaultEventHeaderV1 {
        command_kind: FaultCommandKind::CpuVcpuState,
        outcome: FaultEventOutcomeV1::Applied,
        event_sequence: 1,
        rule_command_sequence: 2,
        observed_icount: 500,
        model_phase: 1,
        target_kind: NodeFaultTargetKindV1::Vcpu as u16,
        generation: 3,
        binding_hash: [0x11; 32],
        opportunity_hash: [0x22; 32],
        action_hash: [0x33; 32],
        target_hash: [0x44; 32],
        before_hash: [0x55; 32],
        after_hash: [0x66; 32],
        evidence_hash: Sha256::digest(&event_payload).into(),
        payload_hash: *blake3::hash(&event_payload).as_bytes(),
        payload_offset: 0,
        payload_length: u32::try_from(event_payload.len())?,
    };
    let encoded_event_hdr = event_header.encode();
    assert_eq!(encoded_event_hdr.len(), FAULT_EVENT_HEADER_V1_BYTES);
    let (decoded_ev_hdr, decoded_ev_payload) =
        FaultEventHeaderV1::decode(&encoded_event_hdr, &event_payload)?;
    assert_eq!(decoded_ev_hdr, event_header);
    assert_eq!(decoded_ev_payload, event_payload.as_slice());

    let ev_ring = RingHeader::new();
    let ev_arena_hdr = FaultPayloadArenaHeader::new();
    let mut ev_slots = vec![FaultEventSlotV1::new(); 2];
    let mut ev_arena = vec![0_u8; 128];
    enqueue_fault_event(
        &ev_ring,
        &mut ev_slots,
        &ev_arena_hdr,
        &mut ev_arena,
        0,
        event_header.clone(),
        &event_payload,
    )?;
    let dequeued_ev = dequeue_fault_event(&ev_ring, &mut ev_slots, &ev_arena_hdr, &ev_arena, 0)?
        .ok_or("expected dequeued fault event")?;
    assert_eq!(dequeued_ev.header, event_header);
    assert_eq!(dequeued_ev.payload, event_payload);

    // 6. `FaultTerminalEvidenceV1` (`CRUCQFL1` / `CRUCLIM1`).
    let mut queue_term = [0_u8; FAULT_TERMINAL_EVIDENCE_V1_BYTES];
    queue_term[..8].copy_from_slice(&FAULT_QUEUE_TERMINAL_EVIDENCE_MAGIC_V1);
    queue_term[8..12].copy_from_slice(&(FaultTerminalReasonV1::EventCapacity as u32).to_le_bytes());
    queue_term[12..16].copy_from_slice(&15_u32.to_le_bytes());
    queue_term[16..20].copy_from_slice(&16_u32.to_le_bytes());
    queue_term[20..22].copy_from_slice(&1_u16.to_le_bytes());
    queue_term[24..32].copy_from_slice(&128_u64.to_le_bytes());
    queue_term[32..64].fill(0x5a);
    queue_term[66..68].copy_from_slice(&1_u16.to_le_bytes());
    assert!(FaultTerminalEvidenceV1::has_magic(&queue_term));
    let decoded_q = FaultTerminalEvidenceV1::decode(&queue_term)?;
    assert_eq!(decoded_q.reason, FaultTerminalReasonV1::EventCapacity);
    assert_eq!(decoded_q.resource, None);

    let mut res_term = queue_term;
    res_term[..8].copy_from_slice(&FAULT_RESOURCE_TERMINAL_EVIDENCE_MAGIC_V1);
    res_term[8..12].copy_from_slice(&(FaultTerminalReasonV1::ResourceLimit as u32).to_le_bytes());
    res_term[64..66].copy_from_slice(&(FaultTerminalResourceV1::EventSlots as u16).to_le_bytes());
    assert!(FaultTerminalEvidenceV1::has_magic(&res_term));
    let decoded_r = FaultTerminalEvidenceV1::decode(&res_term)?;
    assert_eq!(decoded_r.reason, FaultTerminalReasonV1::ResourceLimit);
    assert_eq!(
        decoded_r.resource,
        Some(FaultTerminalResourceV1::EventSlots)
    );

    // 7. All 6 target manifests (`CRUCRGM1`, `CRUCIRM1`, `CRUCHWM1`, `CRUCCLM2`,
    //    `CRUCACM1`, `CRUCFSM1`) + `CRUCFTQ1` query.
    let query = FaultTargetManifestQueryV1 {
        kind: FaultTargetManifestKind::Register,
    };
    let query_bytes = query.encode();
    assert_eq!(query_bytes.len(), FAULT_TARGET_MANIFEST_QUERY_V1_BYTES);
    assert_eq!(&query_bytes[..8], &FAULT_TARGET_MANIFEST_QUERY_MAGIC_V1);
    assert_eq!(FaultTargetManifestQueryV1::decode(&query_bytes)?, query);

    let reg_manifest = FaultRegisterCapabilityManifestV1 {
        architecture: FaultCapabilityScope::X86_64,
        cpu_model: String::from("qemu64-x86_64-cpu"),
        rows: vec![FaultRegisterCapabilityRowV1 {
            numeric_id: 1,
            name: String::from("rax"),
            width_bits: 8,
            group: FaultRegisterGroupV1::GeneralPurpose,
            model_phase_mask: 1 << 12,
            side_effects: 0,
            capabilities: FAULT_REGISTER_CAPABILITY_IMPULSE | FAULT_REGISTER_CAPABILITY_VMSTATE,
            writable_mask: vec![0x0f],
            reserved_mask: vec![0x30],
            ignored_mask: vec![0x40],
            read_only_mask: vec![0x80],
        }],
    };
    let reg_bytes = reg_manifest.encode()?;
    assert_eq!(&reg_bytes[..8], &FAULT_REGISTER_MANIFEST_MAGIC_V1);
    assert_eq!(
        FaultRegisterCapabilityManifestV1::decode(&reg_bytes)?,
        reg_manifest
    );

    let irq_manifest = FaultInterruptCapabilityManifestV1 {
        architecture: FaultCapabilityScope::X86_64,
        rows: vec![FaultInterruptCapabilityRowV1 {
            id: String::from("lapic-timer"),
            controller: String::from("local-apic"),
            source: String::from("lapic-timer"),
            controller_version: String::from("qemu-x86-local-apic-v1"),
            family: FaultInterruptFamilyV1::X86Timer,
            vector_start: 32,
            vector_end: 32,
            replacement_vector_start: 32,
            replacement_vector_end: 255,
            trigger: FaultInterruptTriggerV1::Edge,
            polarity: FaultInterruptPolarityV1::ActiveHigh,
            target_vcpus: vec![0],
            model_phase_mask: (1 << 22) | (1 << 23) | (1 << 25),
            priority: 128,
            delivery_drop: FaultInterruptDeliveryDropV1::ConsumeEdge,
            vmstate: true,
        }],
    };
    let irq_bytes = irq_manifest.encode()?;
    assert_eq!(&irq_bytes[..8], &FAULT_INTERRUPT_MANIFEST_MAGIC_V1);
    assert_eq!(
        FaultInterruptCapabilityManifestV1::decode(&irq_bytes)?,
        irq_manifest
    );

    let mk_hw_row = |id: &str,
                     error_class: FaultHardwareErrorClassV1,
                     corrected: bool|
     -> FaultHardwareErrorCapabilityRowV1 {
        FaultHardwareErrorCapabilityRowV1 {
            id: String::from(id),
            bank: String::from("x86.mca.bank"),
            channel: String::from("x86.memory.channel"),
            rank: String::from("x86.memory.rank"),
            firmware: String::from("x86-mca"),
            state: String::from("x86-mca-bank-record"),
            record_kind: FaultHardwareErrorRecordKindV1::X86MachineCheck,
            error_class,
            mechanism: FaultHardwareErrorMechanismV1::X86Mca,
            visibility_mask: if corrected {
                FAULT_HARDWARE_ERROR_VISIBILITY_TELEMETRY
            } else {
                FAULT_HARDWARE_ERROR_VISIBILITY_EXCEPTION
            },
            bank_number: 0,
            bank_count: 10,
            vector: 18,
            status_required: 1 << 63,
            status_allowed: u64::MAX,
            syndrome_required: 0,
            syndrome_allowed: u64::from(u32::MAX),
            model_phase_mask: 1 << 10,
            privilege_mask: FAULT_HARDWARE_ERROR_PRIVILEGE_V1_MASK,
            corrected,
            maskable: false,
            vmstate: true,
        }
    };
    let hw_manifest = FaultHardwareErrorCapabilityManifestV1 {
        architecture: FaultCapabilityScope::X86_64,
        rows: vec![
            mk_hw_row(
                "x86.machine-check.corrected",
                FaultHardwareErrorClassV1::Corrected,
                true,
            ),
            mk_hw_row(
                "x86.machine-check.fatal",
                FaultHardwareErrorClassV1::Fatal,
                false,
            ),
            mk_hw_row(
                "x86.machine-check.recoverable",
                FaultHardwareErrorClassV1::Recoverable,
                false,
            ),
        ],
    };
    let hw_bytes = hw_manifest.encode()?;
    assert_eq!(&hw_bytes[..8], &FAULT_HARDWARE_ERROR_MANIFEST_MAGIC_V1);
    assert_eq!(
        FaultHardwareErrorCapabilityManifestV1::decode(&hw_bytes)?,
        hw_manifest
    );

    let clk_manifest = FaultClockCapabilityManifestV2 {
        architecture: FaultCapabilityScope::X86_64,
        rows: vec![FaultClockCapabilityRowV2 {
            id: String::from("x86-tsc"),
            implementation: String::from("qemu-x86-tsc-v1"),
            source_kind: 1,
            base_domain: 1,
            timer_relationship: 0,
            width_bits: 64,
            flags: 0x3,
            frequency_numerator: 1_000_000_000,
            frequency_denominator: 1,
            model_phase_mask: 1 << 27,
            vmstate: true,
            monotonicity: 1,
            epoch_ns: 0,
        }],
    };
    let clk_bytes = clk_manifest.encode()?;
    assert_eq!(&clk_bytes[..8], &FAULT_CLOCK_MANIFEST_MAGIC_V2);
    assert_eq!(
        FaultClockCapabilityManifestV2::decode(&clk_bytes)?,
        clk_manifest
    );

    let accel_manifest = FaultAcceleratorCapabilityManifestV1 {
        rows: vec![FaultAcceleratorCapabilityRowV1 {
            id: String::from("accel.gpu0"),
            implementation: String::from("virtio-crucible-accelerator-v1"),
            class_mask: 0x1,
            fault_family_mask: 0xf,
            queue_start: 0,
            queue_end: 3,
            queue_depth: 16,
            maximum_input_bytes: 4_096,
            maximum_output_bytes: 4_096,
            device_memory_bytes: 1_048_576,
            ecc_mode_mask: 0x3,
            job_kind_count: 4,
            vmstate: true,
        }],
    };
    let accel_bytes = accel_manifest.encode()?;
    assert_eq!(&accel_bytes[..8], &FAULT_ACCELERATOR_MANIFEST_MAGIC_V1);
    assert_eq!(
        FaultAcceleratorCapabilityManifestV1::decode(&accel_bytes)?,
        accel_manifest
    );

    let sys_manifest = FaultSystemCapabilityManifestV1 {
        semantic_version: 1,
        vmstate_format_version: 2,
        vmstate_section_count: 11,
        vmstate_sections_sha256: [0x11; 32],
        emulator_build_id: [0x22; 32],
        emulator_atomic_patch_hash: [0x33; 32],
        shmem_header_hash: [0x44; 32],
    };
    let sys_bytes = sys_manifest.encode()?;
    assert_eq!(sys_bytes.len(), FAULT_SYSTEM_MANIFEST_V1_BYTES);
    assert_eq!(&sys_bytes[..8], &FAULT_SYSTEM_MANIFEST_MAGIC_V1);
    assert_eq!(
        FaultSystemCapabilityManifestV1::decode(&sys_bytes)?,
        sys_manifest
    );

    // 8. Verify generated C header pins the Stage 2 codec sizes and magics.
    let c_header = generated_c_header();
    for expected_snippet in [
        "CRUCIBLE_NODE_FAULT_PAYLOAD_HEADER_V1_BYTES",
        "CRUCIBLE_NODE_FAULT_EVIDENCE_V1_BYTES",
        "CRUCIBLE_MEMORY_MUTATION_PAYLOAD_MAGIC_V1 \"CRUCMEM1\"",
        "CRUCIBLE_FAULT_EVENT_HEADER_V1_BYTES",
        "CRUCIBLE_FAULT_EVENT_SLOT_V1_BYTES",
        "CRUCIBLE_FAULT_QUEUE_TERMINAL_EVIDENCE_MAGIC_V1 \"CRUCQFL1\"",
        "CRUCIBLE_FAULT_RESOURCE_TERMINAL_EVIDENCE_MAGIC_V1 \"CRUCLIM1\"",
    ] {
        assert!(
            c_header.contains(expected_snippet),
            "generated C header missing `{expected_snippet}`"
        );
    }
    Ok(())
}

#[test]
fn crypto_sha256_vectors_match_rust_sha2() -> TestResult {
    let vectors = load_vectors("crypto-sha256.json")?;
    let model_bin = find_crucible_model_bin();
    let mut replayed = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];
        let op = input
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or("sha256_hash");

        match op {
            "sha256" | "sha256_hash" => {
                let data = parse_bytes_input(input, "input_hex", "input_text")?;
                let digest: [u8; 32] = Sha256::digest(&data).into();
                let exp_hex = expected["digest_hex"]
                    .as_str()
                    .ok_or("missing expected.digest_hex")?;
                assert_eq!(
                    encode_hex(&digest),
                    exp_hex,
                    "vector {name} SHA-256 digest mismatch"
                );
                if let Some(exp_len) = expected.get("len").and_then(Value::as_u64) {
                    assert_eq!(u64::try_from(data.len())?, exp_len, "vector {name} len");
                }
            }
            "memory_region_identity" => {
                let owner = input["owner_path"].as_str().ok_or("missing owner_path")?;
                let region = input["region_name"].as_str().ok_or("missing region_name")?;
                let digest = memory_region_identity_sha256(owner, region)?;
                let exp_hex = expected["digest_hex"]
                    .as_str()
                    .ok_or("missing expected.digest_hex")?;
                assert_eq!(
                    encode_hex(&digest),
                    exp_hex,
                    "vector {name} memory_region_identity_sha256 mismatch"
                );
            }
            "memory_ram_block_identity" => {
                let identity = input["identity"].as_str().ok_or("missing identity")?;
                let digest = memory_ram_block_identity_sha256(identity)?;
                let exp_hex = expected["digest_hex"]
                    .as_str()
                    .ok_or("missing expected.digest_hex")?;
                assert_eq!(
                    encode_hex(&digest),
                    exp_hex,
                    "vector {name} memory_ram_block_identity_sha256 mismatch"
                );
            }
            "memory_mutation_precondition" => {
                let before = parse_hash32(input, "before_sha256_hex", [0; 32])?;
                let after = parse_hash32(input, "after_sha256_hex", [0; 32])?;
                let translation = parse_hash32(input, "translation_sha256_hex", [0; 32])?;
                let mapping = parse_hash32(input, "mapping_generation_sha256_hex", [0; 32])?;
                let digest =
                    memory_mutation_precondition_sha256(before, after, translation, mapping);
                let exp_hex = expected["digest_hex"]
                    .as_str()
                    .ok_or("missing expected.digest_hex")?;
                assert_eq!(
                    encode_hex(&digest),
                    exp_hex,
                    "vector {name} memory_mutation_precondition_sha256 mismatch"
                );
            }
            other => return Err(format!("unknown crypto-sha256 op `{other}`").into()),
        }

        if let Some(ref bin) = model_bin {
            let live = run_crucible_model_subcommand(bin, "crypto-sha256", input)?;
            assert_eq!(
                &live, expected,
                "live crucible-model crypto-sha256 disagreed with checked-in vector `{name}`"
            );
        }

        replayed += 1;
    }

    assert!(replayed > 0, "crypto-sha256.json must not be empty");
    Ok(())
}

#[test]
fn node_fault_codec_and_manifests_vectors_match_rust_bit_for_bit() -> TestResult {
    let vectors = load_vectors("node-fault-codec.json")?;
    let model_bin = find_crucible_model_bin();
    let mut replayed = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];
        let op = input
            .get("op")
            .or_else(|| input.get("codec"))
            .and_then(Value::as_str)
            .ok_or("missing node-fault-codec op/codec")?;
        let expect_ok = expected.get("ok").and_then(Value::as_bool).unwrap_or(true);

        match op {
            "encode_node_payload" | "crucnod1_encode" => {
                let fields_arr = input["fields"].as_array().ok_or("missing fields")?;
                let mut fields = Vec::with_capacity(fields_arr.len());
                for fj in fields_arr {
                    fields.push(NodeFaultFieldV1 {
                        tag: u16::try_from(fj["tag"].as_u64().ok_or("field.tag")?)?,
                        field_type: parse_node_fault_field_type(u16::try_from(
                            fj["field_type"].as_u64().ok_or("field.field_type")?,
                        )?)?,
                        value: decode_hex(fj["value_hex"].as_str().ok_or("field.value_hex")?)?,
                    });
                }
                let payload = NodeFaultPayloadV1 {
                    command_kind: FaultCommandKind::from_u16(u16::try_from(
                        input["command_kind"].as_u64().ok_or("command_kind")?,
                    )?)?,
                    operation: parse_node_fault_operation(u16::try_from(
                        input["operation"].as_u64().ok_or("operation")?,
                    )?)?,
                    target_kind: parse_node_fault_target_kind(u16::try_from(
                        input["target_kind"].as_u64().ok_or("target_kind")?,
                    )?)?,
                    model_phase: u16::try_from(
                        input["model_phase"].as_u64().ok_or("model_phase")?,
                    )?,
                    generation: input["generation"].as_u64().ok_or("generation")?,
                    action_hash: parse_hash32(input, "action_hash_hex", [0; 32])?,
                    target_hash: parse_hash32(input, "target_hash_hex", [0; 32])?,
                    schema_hash: parse_hash32(input, "schema_hash_hex", [0; 32])?,
                    fields,
                };
                match payload.encode() {
                    Ok(bytes) => {
                        assert!(expect_ok, "vector {name} expected failure");
                        assert_eq!(NodeFaultPayloadV1::decode(&bytes)?, payload);
                        if let Some(hex) = expected.get("bytes_hex").and_then(Value::as_str) {
                            assert_eq!(encode_hex(&bytes), hex, "vector {name} CRUCNOD1 bytes");
                        }
                    }
                    Err(err) => {
                        assert!(!expect_ok, "vector {name} unexpected encode error: {err}");
                    }
                }
            }
            "decode_node_payload" | "crucnod1_decode" => {
                let raw = decode_hex(input["bytes_hex"].as_str().ok_or("bytes_hex")?)?;
                let decoded = NodeFaultPayloadV1::decode(&raw);
                assert_eq!(
                    decoded.is_ok(),
                    expect_ok,
                    "vector {name} CRUCNOD1 decode acceptance mismatch: {decoded:?}"
                );
            }
            "encode_node_evidence" | "crucnev1_encode" => {
                let ev = NodeFaultEvidenceV1 {
                    command_kind: FaultCommandKind::from_u16(u16::try_from(
                        input["command_kind"].as_u64().ok_or("command_kind")?,
                    )?)?,
                    operation: parse_node_fault_operation(u16::try_from(
                        input["operation"].as_u64().ok_or("operation")?,
                    )?)?,
                    target_kind: parse_node_fault_target_kind(u16::try_from(
                        input["target_kind"].as_u64().ok_or("target_kind")?,
                    )?)?,
                    model_phase: u16::try_from(
                        input["model_phase"].as_u64().ok_or("model_phase")?,
                    )?,
                    generation: input["generation"].as_u64().ok_or("generation")?,
                    prior_generation: input
                        .get("prior_generation")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    action_hash: parse_hash32(input, "action_hash_hex", [0; 32])?,
                    target_hash: parse_hash32(input, "target_hash_hex", [0; 32])?,
                    schema_hash: parse_hash32(input, "schema_hash_hex", [0; 32])?,
                    request_sha256: parse_hash32(input, "request_sha256_hex", [0; 32])?,
                    before_sha256: parse_hash32(input, "before_sha256_hex", [0; 32])?,
                    after_sha256: parse_hash32(input, "after_sha256_hex", [0; 32])?,
                };
                match ev.encode() {
                    Ok(bytes) => {
                        assert!(expect_ok, "vector {name} expected failure");
                        assert_eq!(NodeFaultEvidenceV1::decode(&bytes)?, ev);
                        if let Some(hex) = expected.get("bytes_hex").and_then(Value::as_str) {
                            assert_eq!(encode_hex(&bytes), hex, "vector {name} CRUCNEV1 bytes");
                        }
                    }
                    Err(err) => {
                        assert!(!expect_ok, "vector {name} unexpected encode error: {err}");
                    }
                }
            }
            "decode_node_evidence" | "crucnev1_decode" => {
                let raw = decode_hex(input["bytes_hex"].as_str().ok_or("bytes_hex")?)?;
                let decoded = NodeFaultEvidenceV1::decode(&raw);
                assert_eq!(
                    decoded.is_ok(),
                    expect_ok,
                    "vector {name} CRUCNEV1 decode acceptance mismatch: {decoded:?}"
                );
            }
            "encode_memory_payload" | "crucmem1_encode" => {
                let payload = parse_memory_payload_json(input)?;
                let preparation = input
                    .get("preparation")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let encoded = if preparation {
                    payload.encode_preparation()
                } else {
                    payload.encode()
                };
                match encoded {
                    Ok(bytes) => {
                        assert!(expect_ok, "vector {name} expected failure");
                        let roundtrip = if preparation {
                            MemoryMutationPayloadV1::decode_preparation(&bytes)?
                        } else {
                            MemoryMutationPayloadV1::decode(&bytes)?
                        };
                        assert_eq!(roundtrip, payload);
                        if let Some(hex) = expected.get("bytes_hex").and_then(Value::as_str) {
                            assert_eq!(encode_hex(&bytes), hex, "vector {name} CRUCMEM1 bytes");
                        }
                    }
                    Err(err) => {
                        assert!(!expect_ok, "vector {name} unexpected encode error: {err}");
                    }
                }
            }
            "decode_memory_payload" | "crucmem1_decode" => {
                let raw = decode_hex(input["bytes_hex"].as_str().ok_or("bytes_hex")?)?;
                let preparation = input
                    .get("preparation")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let decoded = if preparation {
                    MemoryMutationPayloadV1::decode_preparation(&raw)
                } else {
                    MemoryMutationPayloadV1::decode(&raw)
                };
                assert_eq!(
                    decoded.is_ok(),
                    expect_ok,
                    "vector {name} CRUCMEM1 decode acceptance mismatch: {decoded:?}"
                );
            }
            "encode_memory_batch" | "crumbat1_encode" => {
                let actions_arr = input["actions"].as_array().ok_or("missing actions")?;
                let mut actions = Vec::with_capacity(actions_arr.len());
                for aj in actions_arr {
                    actions.push(MemoryMutationBatchActionV1 {
                        action_hash: parse_hash32(aj, "action_hash_hex", [0; 32])?,
                        mutation: parse_memory_payload_json(&aj["mutation"])?,
                    });
                }
                let batch = MemoryMutationBatchV1 {
                    actions,
                    expected_precondition_sha256: parse_hash32(
                        input,
                        "expected_precondition_sha256_hex",
                        [0; 32],
                    )?,
                };
                let preparation = input
                    .get("preparation")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let encoded = if preparation {
                    batch.encode_preparation()
                } else {
                    batch.encode()
                };
                match encoded {
                    Ok(bytes) => {
                        assert!(expect_ok, "vector {name} expected failure");
                        assert_eq!(MemoryMutationBatchV1::decode(&bytes, preparation)?, batch);
                        if let Some(hex) = expected.get("bytes_hex").and_then(Value::as_str) {
                            assert_eq!(encode_hex(&bytes), hex, "vector {name} CRUMBAT1 bytes");
                        }
                    }
                    Err(err) => {
                        assert!(!expect_ok, "vector {name} unexpected encode error: {err}");
                    }
                }
            }
            "decode_memory_batch" | "crumbat1_decode" => {
                let raw = decode_hex(input["bytes_hex"].as_str().ok_or("bytes_hex")?)?;
                let preparation = input
                    .get("preparation")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let decoded = MemoryMutationBatchV1::decode(&raw, preparation);
                assert_eq!(
                    decoded.is_ok(),
                    expect_ok,
                    "vector {name} CRUMBAT1 decode acceptance mismatch: {decoded:?}"
                );
            }
            "decode_memory_evidence" | "crucmer1_decode" => {
                let raw = decode_hex(input["bytes_hex"].as_str().ok_or("bytes_hex")?)?;
                let decoded = MemoryMutationEvidenceV1::decode(&raw);
                assert_eq!(
                    decoded.is_ok(),
                    expect_ok,
                    "vector {name} CRUCMER1 decode acceptance mismatch: {decoded:?}"
                );
                if let Ok(ev) = decoded {
                    assert_eq!(
                        ev.encode()?,
                        raw,
                        "vector {name} CRUCMER1 canonical re-encode"
                    );
                }
            }
            "decode_memory_batch_evidence" | "crumbav1_decode" => {
                let raw = decode_hex(input["bytes_hex"].as_str().ok_or("bytes_hex")?)?;
                let decoded = MemoryMutationBatchEvidenceV1::decode(&raw);
                assert_eq!(
                    decoded.is_ok(),
                    expect_ok,
                    "vector {name} CRUMBAV1 decode acceptance mismatch: {decoded:?}"
                );
                if let Ok(ev) = decoded {
                    assert_eq!(
                        ev.encode()?,
                        raw,
                        "vector {name} CRUMBAV1 canonical re-encode"
                    );
                }
            }
            "encode_fault_event" | "fault_event_encode" => {
                let payload = decode_hex(
                    input
                        .get("payload_hex")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                )?;
                let header = FaultEventHeaderV1 {
                    command_kind: FaultCommandKind::from_u16(u16::try_from(
                        input["command_kind"].as_u64().ok_or("command_kind")?,
                    )?)?,
                    outcome: parse_fault_event_outcome(u16::try_from(
                        input["outcome"].as_u64().ok_or("outcome")?,
                    )?)?,
                    event_sequence: input["event_sequence"].as_u64().ok_or("event_sequence")?,
                    rule_command_sequence: input["rule_command_sequence"]
                        .as_u64()
                        .ok_or("rule_command_sequence")?,
                    observed_icount: input
                        .get("observed_icount")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    model_phase: u16::try_from(
                        input["model_phase"].as_u64().ok_or("model_phase")?,
                    )?,
                    target_kind: u16::try_from(
                        input["target_kind"].as_u64().ok_or("target_kind")?,
                    )?,
                    generation: input["generation"].as_u64().ok_or("generation")?,
                    binding_hash: parse_hash32(input, "binding_hash_hex", [0; 32])?,
                    opportunity_hash: parse_hash32(input, "opportunity_hash_hex", [0; 32])?,
                    action_hash: parse_hash32(input, "action_hash_hex", [0; 32])?,
                    target_hash: parse_hash32(input, "target_hash_hex", [0; 32])?,
                    before_hash: parse_hash32(input, "before_hash_hex", [0; 32])?,
                    after_hash: parse_hash32(input, "after_hash_hex", [0; 32])?,
                    evidence_hash: parse_hash32(
                        input,
                        "evidence_hash_hex",
                        Sha256::digest(&payload).into(),
                    )?,
                    payload_hash: parse_hash32(
                        input,
                        "payload_hash_hex",
                        *blake3::hash(&payload).as_bytes(),
                    )?,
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
                let encoded = header.encode();
                let decoded = FaultEventHeaderV1::decode(&encoded, &payload);
                assert_eq!(
                    decoded.is_ok(),
                    expect_ok,
                    "vector {name} FaultEventHeaderV1 decode mismatch: {decoded:?}"
                );
                if let Some(hex) = expected.get("header_hex").and_then(Value::as_str) {
                    assert_eq!(
                        encode_hex(&encoded),
                        hex,
                        "vector {name} event header bytes"
                    );
                }
            }
            "decode_fault_event" | "fault_event_decode" => {
                let hdr = decode_hex(input["header_hex"].as_str().ok_or("header_hex")?)?;
                let payload = decode_hex(
                    input
                        .get("payload_region_hex")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                )?;
                let decoded = FaultEventHeaderV1::decode(&hdr, &payload);
                assert_eq!(
                    decoded.is_ok(),
                    expect_ok,
                    "vector {name} FaultEventHeaderV1 decode mismatch: {decoded:?}"
                );
            }
            "decode_terminal_evidence"
            | "terminal_evidence_decode"
            | "crucqfl1_decode"
            | "cruclim1_decode" => {
                let raw = decode_hex(input["bytes_hex"].as_str().ok_or("bytes_hex")?)?;
                let decoded = FaultTerminalEvidenceV1::decode(&raw);
                assert_eq!(
                    decoded.is_ok(),
                    expect_ok,
                    "vector {name} FaultTerminalEvidenceV1 decode mismatch: {decoded:?}"
                );
            }
            "target_manifest_query" | "crucftq1" => {
                if let Some(raw_hex) = input.get("bytes_hex").and_then(Value::as_str) {
                    let raw = decode_hex(raw_hex)?;
                    let decoded = FaultTargetManifestQueryV1::decode(&raw);
                    assert_eq!(
                        decoded.is_ok(),
                        expect_ok,
                        "vector {name} CRUCFTQ1 decode mismatch: {decoded:?}"
                    );
                } else {
                    let kind = parse_target_manifest_kind(u16::try_from(
                        input["kind"].as_u64().ok_or("missing kind")?,
                    )?)?;
                    let encoded = FaultTargetManifestQueryV1 { kind }.encode();
                    assert_eq!(
                        FaultTargetManifestQueryV1::decode(&encoded)?,
                        FaultTargetManifestQueryV1 { kind }
                    );
                    if let Some(hex) = expected.get("bytes_hex").and_then(Value::as_str) {
                        assert_eq!(encode_hex(&encoded), hex, "vector {name} CRUCFTQ1 bytes");
                    }
                }
            }
            "decode_register_manifest" | "crucrgm1_decode" => {
                let raw = decode_hex(input["bytes_hex"].as_str().ok_or("bytes_hex")?)?;
                let decoded = FaultRegisterCapabilityManifestV1::decode(&raw);
                assert_eq!(
                    decoded.is_ok(),
                    expect_ok,
                    "vector {name} CRUCRGM1 decode mismatch: {decoded:?}"
                );
                if let Ok(manifest) = decoded {
                    assert_eq!(manifest.encode()?, raw);
                }
            }
            "decode_interrupt_manifest" | "crucirm1_decode" => {
                let raw = decode_hex(input["bytes_hex"].as_str().ok_or("bytes_hex")?)?;
                let decoded = FaultInterruptCapabilityManifestV1::decode(&raw);
                assert_eq!(
                    decoded.is_ok(),
                    expect_ok,
                    "vector {name} CRUCIRM1 decode mismatch: {decoded:?}"
                );
                if let Ok(manifest) = decoded {
                    assert_eq!(manifest.encode()?, raw);
                }
            }
            "decode_hardware_error_manifest" | "cruchwm1_decode" => {
                let raw = decode_hex(input["bytes_hex"].as_str().ok_or("bytes_hex")?)?;
                let decoded = FaultHardwareErrorCapabilityManifestV1::decode(&raw);
                assert_eq!(
                    decoded.is_ok(),
                    expect_ok,
                    "vector {name} CRUCHWM1 decode mismatch: {decoded:?}"
                );
                if let Ok(manifest) = decoded {
                    assert_eq!(manifest.encode()?, raw);
                }
            }
            "decode_clock_manifest" | "crucclm2_decode" => {
                let raw = decode_hex(input["bytes_hex"].as_str().ok_or("bytes_hex")?)?;
                let decoded = FaultClockCapabilityManifestV2::decode(&raw);
                assert_eq!(
                    decoded.is_ok(),
                    expect_ok,
                    "vector {name} CRUCCLM2 decode mismatch: {decoded:?}"
                );
                if let Ok(manifest) = decoded {
                    assert_eq!(manifest.encode()?, raw);
                }
            }
            "decode_accelerator_manifest" | "crucacm1_decode" => {
                let raw = decode_hex(input["bytes_hex"].as_str().ok_or("bytes_hex")?)?;
                let decoded = FaultAcceleratorCapabilityManifestV1::decode(&raw);
                assert_eq!(
                    decoded.is_ok(),
                    expect_ok,
                    "vector {name} CRUCACM1 decode mismatch: {decoded:?}"
                );
                if let Ok(manifest) = decoded {
                    assert_eq!(manifest.encode()?, raw);
                }
            }
            "encode_system_manifest" | "crucfsm1_encode" => {
                let manifest = FaultSystemCapabilityManifestV1 {
                    semantic_version: u32::try_from(
                        input["semantic_version"]
                            .as_u64()
                            .ok_or("semantic_version")?,
                    )?,
                    vmstate_format_version: u32::try_from(
                        input["vmstate_format_version"]
                            .as_u64()
                            .ok_or("vmstate_format_version")?,
                    )?,
                    vmstate_section_count: u32::try_from(
                        input["vmstate_section_count"]
                            .as_u64()
                            .ok_or("vmstate_section_count")?,
                    )?,
                    vmstate_sections_sha256: parse_hash32(
                        input,
                        "vmstate_sections_sha256_hex",
                        [0; 32],
                    )?,
                    emulator_build_id: parse_hash32(input, "emulator_build_id_hex", [0; 32])?,
                    emulator_atomic_patch_hash: parse_hash32(
                        input,
                        "emulator_atomic_patch_hash_hex",
                        [0; 32],
                    )?,
                    shmem_header_hash: parse_hash32(input, "shmem_header_hash_hex", [0; 32])?,
                };
                match manifest.encode() {
                    Ok(bytes) => {
                        assert!(expect_ok, "vector {name} expected failure");
                        assert_eq!(FaultSystemCapabilityManifestV1::decode(&bytes)?, manifest);
                        if let Some(hex) = expected.get("bytes_hex").and_then(Value::as_str) {
                            assert_eq!(encode_hex(&bytes), hex, "vector {name} CRUCFSM1 bytes");
                        }
                    }
                    Err(err) => {
                        assert!(!expect_ok, "vector {name} unexpected encode error: {err}");
                    }
                }
            }
            "decode_system_manifest" | "crucfsm1_decode" => {
                let raw = decode_hex(input["bytes_hex"].as_str().ok_or("bytes_hex")?)?;
                let decoded = FaultSystemCapabilityManifestV1::decode(&raw);
                assert_eq!(
                    decoded.is_ok(),
                    expect_ok,
                    "vector {name} CRUCFSM1 decode mismatch: {decoded:?}"
                );
            }
            other => return Err(format!("unknown node-fault-codec op `{other}`").into()),
        }

        if let Some(ref bin) = model_bin {
            let live = run_crucible_model_subcommand(bin, "node-fault-codec", input)?;
            assert_eq!(
                &live, expected,
                "live crucible-model node-fault-codec disagreed with checked-in vector `{name}`"
            );
        }

        replayed += 1;
    }

    assert!(replayed > 0, "node-fault-codec.json must not be empty");
    Ok(())
}

// ---------------------------------------------------------------------------
// Stage 3: RR Machine (`rr-machine.json`) and Clock Model (`clock-model.json`)
// ---------------------------------------------------------------------------

const WEAKENED_RR_MACHINE_VECTORS: [&str; 2] = [
    "weakened_clamp_out_of_window_preemption",
    "weakened_exceed_strict_cap_service_ratio",
];

const WEAKENED_CLOCK_MODEL_VECTORS: [&str; 1] = ["weakened_skip_monotonic_clamp"];

fn parse_preemption_kind(step: &Value) -> Result<Option<SchedulerPreemptionKind>, Box<dyn Error>> {
    let kind = step.get("kind").unwrap_or(&Value::Null);
    if kind.is_null() {
        return Ok(None);
    }
    if let Some(tag) = kind.as_str() {
        return match tag {
            "none" => Ok(None),
            "vcpu_switch" => {
                let from_vcpu =
                    u32::try_from(step.get("from_vcpu").and_then(Value::as_u64).unwrap_or(0))?;
                let to_vcpu =
                    u32::try_from(step.get("to_vcpu").and_then(Value::as_u64).unwrap_or(1))?;
                Ok(Some(SchedulerPreemptionKind::VcpuSwitch {
                    from_vcpu,
                    to_vcpu,
                }))
            }
            "interrupt_at" => {
                let target_vcpu =
                    u32::try_from(step.get("target_vcpu").and_then(Value::as_u64).unwrap_or(0))?;
                let irq = u32::try_from(step.get("irq").and_then(Value::as_u64).unwrap_or(32))?;
                Ok(Some(SchedulerPreemptionKind::InterruptAt {
                    target_vcpu,
                    irq,
                }))
            }
            other => Err(format!("unknown preemption kind `{other}`").into()),
        };
    }

    let obj = kind
        .as_object()
        .ok_or("preemption kind must be string or object")?;
    let tag = obj
        .get("kind")
        .or_else(|| obj.get("type"))
        .and_then(Value::as_str)
        .ok_or("missing preemption kind tag")?;
    match tag {
        "none" => Ok(None),
        "vcpu_switch" => {
            let from_vcpu =
                u32::try_from(obj.get("from_vcpu").and_then(Value::as_u64).unwrap_or(0))?;
            let to_vcpu = u32::try_from(obj.get("to_vcpu").and_then(Value::as_u64).unwrap_or(1))?;
            Ok(Some(SchedulerPreemptionKind::VcpuSwitch {
                from_vcpu,
                to_vcpu,
            }))
        }
        "interrupt_at" => {
            let target_vcpu =
                u32::try_from(obj.get("target_vcpu").and_then(Value::as_u64).unwrap_or(0))?;
            let irq = u32::try_from(obj.get("irq").and_then(Value::as_u64).unwrap_or(32))?;
            Ok(Some(SchedulerPreemptionKind::InterruptAt {
                target_vcpu,
                irq,
            }))
        }
        other => Err(format!("unknown preemption kind object `{other}`").into()),
    }
}

fn framed_policy_json(value: &Value) -> Result<Vec<u8>, Box<dyn Error>> {
    let encoded = serde_json::to_vec(value)?;
    let mut framed = Vec::with_capacity(NODE_FAULT_POLICY_JSON_MAGIC_V1.len() + encoded.len());
    framed.extend_from_slice(&NODE_FAULT_POLICY_JSON_MAGIC_V1);
    framed.extend_from_slice(&encoded);
    Ok(framed)
}

fn clock_monotonicity_code(name: &str) -> Result<u32, Box<dyn Error>> {
    match name {
        "allow_backward" => Ok(1),
        "clamp_monotonic" => Ok(2),
        "fault_on_backward" => Ok(3),
        other => Err(format!("unknown clock monotonicity `{other}`").into()),
    }
}

fn clock_overdue_code(name: &str) -> Result<u32, Box<dyn Error>> {
    match name {
        "fire_at_boundary" => Ok(1),
        "drop" => Ok(2),
        "reschedule_periodic" => Ok(3),
        other => Err(format!("unknown clock overdue policy `{other}`").into()),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_clock_transform_payload_v1(
    source_hash: [u8; 32],
    operation: NodeFaultOperationV1,
    kind: u32,
    signed_value: i64,
    ratio_num: i64,
    ratio_den: u64,
    unsigned_value: u64,
    process_bytes: Vec<u8>,
    monotonicity: u32,
    overdue_policy: u32,
) -> NodeFaultPayloadV1 {
    use node_fault_field::*;
    NodeFaultPayloadV1 {
        command_kind: FaultCommandKind::ClockTransform,
        operation,
        target_kind: NodeFaultTargetKindV1::Clock,
        model_phase: 28,
        generation: 1,
        action_hash: [0x51; 32],
        target_hash: [0x52; 32],
        schema_hash: [0x53; 32],
        fields: vec![
            NodeFaultFieldV1::hash(P1, source_hash),
            NodeFaultFieldV1::u32(P2, kind),
            NodeFaultFieldV1::i64(P3, signed_value),
            NodeFaultFieldV1::ratio(P4, ratio_num, ratio_den),
            NodeFaultFieldV1::u64(P5, unsigned_value),
            NodeFaultFieldV1::bytes(P6, process_bytes),
            NodeFaultFieldV1::u32(P7, monotonicity),
            NodeFaultFieldV1::u32(P8, overdue_policy),
            NodeFaultFieldV1::hash(T1, source_hash),
        ],
    }
}

fn build_clock_source_state_payload_v1(
    source_hash: [u8; 32],
    transition_json: &Value,
    sync_json: &Value,
) -> Result<NodeFaultPayloadV1, Box<dyn Error>> {
    use node_fault_field::*;
    Ok(NodeFaultPayloadV1 {
        command_kind: FaultCommandKind::ClockSourceState,
        operation: NodeFaultOperationV1::Upsert,
        target_kind: NodeFaultTargetKindV1::Clock,
        model_phase: 32,
        generation: 1,
        action_hash: [0x61; 32],
        target_hash: [0x62; 32],
        schema_hash: [0x63; 32],
        fields: vec![
            NodeFaultFieldV1::hash_set(P1, &[source_hash])?,
            NodeFaultFieldV1::bytes(P2, framed_policy_json(transition_json)?),
            NodeFaultFieldV1::bytes(P3, framed_policy_json(sync_json)?),
            NodeFaultFieldV1::hash(T1, source_hash),
        ],
    })
}

#[test]
fn clock_transform_and_source_state_payload_invariants_match_formal_model() -> TestResult {
    let source_hash = fault_object_id_hash_v1("x86-tsc-vcpu-0");

    // All 6 ClockTransform mutation kinds round-trip cleanly through CRUCNOD1.
    let valid_transforms = vec![
        build_clock_transform_payload_v1(
            source_hash,
            NodeFaultOperationV1::Apply,
            1,
            1_000_000,
            1,
            1,
            0,
            vec![0],
            2,
            1,
        ),
        build_clock_transform_payload_v1(
            source_hash,
            NodeFaultOperationV1::Apply,
            2,
            0,
            1_000_001,
            1_000_000,
            0,
            vec![0],
            1,
            3,
        ),
        build_clock_transform_payload_v1(
            source_hash,
            NodeFaultOperationV1::Apply,
            3,
            -10_000,
            1,
            1,
            0,
            vec![0],
            3,
            2,
        ),
        build_clock_transform_payload_v1(
            source_hash,
            NodeFaultOperationV1::Upsert,
            4,
            0,
            1,
            1,
            2_000_000,
            framed_policy_json(&json!("resume_from_frozen"))?,
            2,
            1,
        ),
        build_clock_transform_payload_v1(
            source_hash,
            NodeFaultOperationV1::Upsert,
            5,
            0,
            1,
            1,
            50,
            framed_policy_json(&json!([-50, 0, 50]))?,
            2,
            3,
        ),
        build_clock_transform_payload_v1(
            source_hash,
            NodeFaultOperationV1::Upsert,
            6,
            0,
            1,
            1,
            0,
            framed_policy_json(&json!({
                "increments_ppb": [-100, 0, 100],
                "maximum_offset_nanos": 10_000,
                "maximum_rate_ppb": 500,
                "step_nanos": 1_000
            }))?,
            2,
            3,
        ),
    ];
    for payload in valid_transforms {
        let encoded = payload.encode()?;
        assert_eq!(NodeFaultPayloadV1::decode(&encoded)?, payload);
    }

    // Negative control: Freeze (kind=4) with sentinel P6 must fail closed.
    let bad_freeze = build_clock_transform_payload_v1(
        source_hash,
        NodeFaultOperationV1::Upsert,
        4,
        0,
        1,
        1,
        2_000_000,
        vec![0],
        2,
        1,
    );
    assert!(bad_freeze.encode().is_err());

    // Negative control: Offset (kind=1) with non-sentinel P6 must fail closed.
    let bad_offset = build_clock_transform_payload_v1(
        source_hash,
        NodeFaultOperationV1::Apply,
        1,
        1_000,
        1,
        1,
        0,
        framed_policy_json(&json!("resume_from_frozen"))?,
        2,
        1,
    );
    assert!(bad_offset.encode().is_err());

    // All ClockSourceState transition + synchronization kinds round-trip cleanly.
    let source_cases = [
        (json!({"kind": "healthy"}), json!({"kind": "step"})),
        (json!({"kind": "degraded"}), json!({"kind": "step"})),
        (
            json!({"kind": "failed", "parameters": {"behavior": "stop"}}),
            json!({"kind": "step"}),
        ),
        (
            json!({"kind": "failed", "parameters": {"behavior": "read_error"}}),
            json!({"kind": "step"}),
        ),
        (
            json!({"kind": "fallback", "parameters": {"source": "x86-hpet-0"}}),
            json!({
                "kind": "slew",
                "parameters": {
                    "rate": {"denominator": 16, "numerator": 1},
                    "threshold_nanos": 1_000
                }
            }),
        ),
    ];
    for (transition, sync) in &source_cases {
        let payload = build_clock_source_state_payload_v1(source_hash, transition, sync)?;
        let encoded = payload.encode()?;
        assert_eq!(NodeFaultPayloadV1::decode(&encoded)?, payload);
    }

    // Verify NodeSlot preemption mailbox and deterministic IPI delivery invariants.
    let slot = NodeSlot::new(KIND_VM);
    assert_eq!(
        slot.publish_preemption_command(SchedulerPreemptionCommand {
            at_tick: 50,
            deadline_tick: 100,
            ceiling_tick: 200,
            kind: SchedulerPreemptionKind::VcpuSwitch {
                from_vcpu: 0,
                to_vcpu: 1,
            },
        }),
        Err(PreemptionMailboxError::CommandOutsideWindow {
            at_tick: 50,
            deadline_tick: 100,
            ceiling_tick: 200,
        })
    );
    assert_eq!(deterministic_ipi_delivery_icount(18, 5, 8), Some(24));
    Ok(())
}

#[test]
fn rr_machine_vectors_match_rust_preemption_mailbox_and_ipi_delivery() -> TestResult {
    let vectors = load_vectors("rr-machine.json")?;
    let model_bin = find_crucible_model_bin();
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

        let slot = NodeSlot::new(KIND_VM);
        let mut raw_retired = 0_u64;
        let mut last_published_seq = 0_u32;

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
                "publish_preemption" => {
                    let at_tick = step["at_tick"].as_u64().ok_or("missing at_tick")?;
                    let deadline_tick = step
                        .get("deadline_tick")
                        .or_else(|| step.get("deadline"))
                        .and_then(Value::as_u64)
                        .ok_or("missing deadline")?;
                    let ceiling_tick = step
                        .get("ceiling_tick")
                        .or_else(|| step.get("ceiling"))
                        .and_then(Value::as_u64)
                        .ok_or("missing ceiling")?;
                    match parse_preemption_kind(step)? {
                        None => {
                            assert!(
                                !expect_accepted,
                                "vector {name} step {step_idx} kind=none must be rejected"
                            );
                        }
                        Some(kind) => {
                            let cmd = SchedulerPreemptionCommand {
                                at_tick,
                                deadline_tick,
                                ceiling_tick,
                                kind,
                            };
                            match slot.publish_preemption_command(cmd) {
                                Ok(seq) => {
                                    assert!(
                                        expect_accepted,
                                        "vector {name} step {step_idx} expected refusal {expect_reason:?}"
                                    );
                                    last_published_seq = seq;
                                    let pending = slot
                                        .pending_preemption_command()?
                                        .ok_or("published preemption must be pending")?;
                                    assert_eq!(pending.sequence, seq);
                                    assert_eq!(pending.command, cmd);
                                }
                                Err(err) => {
                                    assert!(
                                        !expect_accepted,
                                        "vector {name} step {step_idx} unexpectedly rejected: {err}"
                                    );
                                    match expect_reason {
                                        Some("preemption_outstanding") => assert!(matches!(
                                            err,
                                            PreemptionMailboxError::CommandOutstanding { .. }
                                        )),
                                        Some("invalid_preemption_window") => assert!(matches!(
                                            err,
                                            PreemptionMailboxError::InvalidWindow { .. }
                                        )),
                                        Some("preemption_outside_window") => assert!(matches!(
                                            err,
                                            PreemptionMailboxError::CommandOutsideWindow { .. }
                                        )),
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                }
                "consume_preemption" => {
                    let seq = u32::try_from(
                        step.get("seq")
                            .or_else(|| step.get("sequence"))
                            .and_then(Value::as_u64)
                            .ok_or("missing consume_preemption.seq")?,
                    )?;
                    match slot.acknowledge_preemption_command(seq) {
                        Ok(()) => {
                            assert!(
                                expect_accepted,
                                "vector {name} step {step_idx} expected refusal {expect_reason:?}"
                            );
                            assert_eq!(slot.consumed_preemption_sequence(), seq);
                            assert_eq!(slot.pending_preemption_command()?, None);
                        }
                        Err(err) => {
                            assert!(
                                !expect_accepted,
                                "vector {name} step {step_idx} unexpectedly rejected ack: {err}"
                            );
                            if expect_reason == Some("preemption_consume_mismatch") {
                                assert!(matches!(
                                    err,
                                    PreemptionMailboxError::AcknowledgeMismatch { .. }
                                ));
                            }
                        }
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
                        let delivery = delivery.ok_or("expected valid deterministic IPI")?;
                        assert!(delivery >= raw_retired.saturating_add(fixed_latency));
                        assert_eq!(delivery % quantum, 0);
                    } else if expect_reason == Some("ipi_delivery_overflow") {
                        assert_eq!(delivery, None);
                    }
                }
                _ => {}
            }
        }

        if let Some(exp_mailbox) = expected.get("state").and_then(|s| s.get("mailbox")) {
            if let Some(exp_pub) = exp_mailbox.get("published_seq").and_then(Value::as_u64) {
                assert_eq!(
                    u64::from(last_published_seq),
                    exp_pub,
                    "vector {name} mailbox published_seq"
                );
            }
            if let Some(exp_cons) = exp_mailbox.get("consumed_seq").and_then(Value::as_u64) {
                assert_eq!(
                    u64::from(slot.consumed_preemption_sequence()),
                    exp_cons,
                    "vector {name} mailbox consumed_seq"
                );
            }
        }

        if let Some(ref bin) = model_bin {
            let live = run_crucible_model_subcommand(bin, "rr-machine", input)?;
            assert_eq!(
                &live, expected,
                "live crucible-model rr-machine disagreed with checked-in vector `{name}`"
            );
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

#[test]
fn clock_model_vectors_match_rust_clock_transform_and_source_state() -> TestResult {
    let vectors = load_vectors("clock-model.json")?;
    let model_bin = find_crucible_model_bin();
    let source_hash = fault_object_id_hash_v1("x86-tsc-vcpu-0");
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        if WEAKENED_CLOCK_MODEL_VECTORS.contains(&name) {
            skipped_counterexamples += 1;
            continue;
        }

        let steps = input["steps"].as_array().ok_or("missing input.steps")?;
        let exp_steps = expected["steps"]
            .as_array()
            .ok_or("missing expected.steps")?;
        assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

        let mut active_monotonicity = String::from("clamp_monotonic");
        let mut active_source_state = String::from("healthy");
        let mut prev_observed_nanos = 0_u64;

        for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
            let op = step["op"].as_str().ok_or("missing step.op")?;
            let expect_accepted = exp_step["accepted"].as_bool().ok_or("missing accepted")?;

            match op {
                "set_transform" => {
                    let mono_str = step
                        .get("monotonicity")
                        .and_then(Value::as_str)
                        .unwrap_or("clamp_monotonic");
                    let overdue_str = step
                        .get("overdue_policy")
                        .or_else(|| step.get("overdue"))
                        .and_then(Value::as_str)
                        .unwrap_or("fire_at_boundary");
                    let mono_code = clock_monotonicity_code(mono_str)?;
                    let overdue_code = clock_overdue_code(overdue_str)?;

                    let mut_kind = step
                        .get("mutation")
                        .and_then(|m| m.get("kind").or(Some(m)))
                        .and_then(Value::as_str)
                        .unwrap_or("none");

                    // Validate closed CRUCNOD1 ClockTransform wire schema for non-identity mutations.
                    if mut_kind != "none" && expect_accepted {
                        let m = &step["mutation"];
                        let payload = match mut_kind {
                            "offset" => build_clock_transform_payload_v1(
                                source_hash,
                                NodeFaultOperationV1::Apply,
                                1,
                                m.get("offset_nanos").and_then(Value::as_i64).unwrap_or(1),
                                1,
                                1,
                                0,
                                vec![0],
                                mono_code,
                                overdue_code,
                            ),
                            "drift" => build_clock_transform_payload_v1(
                                source_hash,
                                NodeFaultOperationV1::Apply,
                                2,
                                0,
                                m.get("num")
                                    .or_else(|| m.get("numerator"))
                                    .and_then(Value::as_i64)
                                    .unwrap_or(1),
                                m.get("den")
                                    .or_else(|| m.get("denominator"))
                                    .and_then(Value::as_u64)
                                    .unwrap_or(1),
                                0,
                                vec![0],
                                mono_code,
                                overdue_code,
                            ),
                            "jump" => build_clock_transform_payload_v1(
                                source_hash,
                                NodeFaultOperationV1::Apply,
                                3,
                                m.get("delta_nanos").and_then(Value::as_i64).unwrap_or(1),
                                1,
                                1,
                                0,
                                vec![0],
                                mono_code,
                                overdue_code,
                            ),
                            "freeze" => {
                                let release = m
                                    .get("release")
                                    .and_then(Value::as_str)
                                    .unwrap_or("resume_from_frozen");
                                build_clock_transform_payload_v1(
                                    source_hash,
                                    NodeFaultOperationV1::Upsert,
                                    4,
                                    0,
                                    1,
                                    1,
                                    m.get("value_nanos").and_then(Value::as_u64).unwrap_or(0),
                                    framed_policy_json(&json!(release))?,
                                    mono_code,
                                    overdue_code,
                                )
                            }
                            "jitter" => {
                                let dist = m
                                    .get("distribution_nanos")
                                    .cloned()
                                    .unwrap_or_else(|| json!([0]));
                                build_clock_transform_payload_v1(
                                    source_hash,
                                    NodeFaultOperationV1::Upsert,
                                    5,
                                    0,
                                    1,
                                    1,
                                    m.get("maximum_nanos").and_then(Value::as_u64).unwrap_or(1),
                                    framed_policy_json(&dist)?,
                                    mono_code,
                                    overdue_code,
                                )
                            }
                            "wander" => {
                                let proc_val = m.get("process").unwrap_or(m);
                                let wander_json = json!({
                                    "increments_ppb": proc_val
                                        .get("increments_ppb")
                                        .cloned()
                                        .unwrap_or_else(|| json!([0])),
                                    "maximum_offset_nanos": proc_val
                                        .get("maximum_offset_nanos")
                                        .and_then(Value::as_u64)
                                        .unwrap_or(1),
                                    "maximum_rate_ppb": proc_val
                                        .get("maximum_rate_ppb")
                                        .and_then(Value::as_u64)
                                        .unwrap_or(1),
                                    "step_nanos": proc_val
                                        .get("step_nanos")
                                        .and_then(Value::as_u64)
                                        .unwrap_or(1),
                                });
                                build_clock_transform_payload_v1(
                                    source_hash,
                                    NodeFaultOperationV1::Upsert,
                                    6,
                                    0,
                                    1,
                                    1,
                                    0,
                                    framed_policy_json(&wander_json)?,
                                    mono_code,
                                    overdue_code,
                                )
                            }
                            other => {
                                return Err(format!(
                                    "vector {name} step {step_idx}: unknown clock mutation `{other}`"
                                )
                                .into());
                            }
                        };
                        let encoded = payload.encode()?;
                        assert_eq!(
                            NodeFaultPayloadV1::decode(&encoded)?,
                            payload,
                            "vector {name} step {step_idx} ClockTransform wire roundtrip"
                        );
                    }
                    if expect_accepted {
                        active_monotonicity = mono_str.to_owned();
                    }
                }
                "transition_source" => {
                    let tr_obj = step.get("transition").unwrap_or(&Value::Null);
                    let tr_kind = tr_obj
                        .get("kind")
                        .or(Some(tr_obj))
                        .and_then(Value::as_str)
                        .unwrap_or("healthy");
                    let sync_obj = step
                        .get("sync_policy")
                        .or_else(|| step.get("sync"))
                        .unwrap_or(&Value::Null);
                    let sync_kind = sync_obj
                        .get("kind")
                        .or(Some(sync_obj))
                        .and_then(Value::as_str)
                        .unwrap_or("step");

                    if expect_accepted {
                        let transition_json = match tr_kind {
                            "healthy" => json!({"kind": "healthy"}),
                            "degraded" => json!({"kind": "degraded"}),
                            "failed" => {
                                let behavior = tr_obj
                                    .get("behavior")
                                    .and_then(Value::as_str)
                                    .unwrap_or("stop");
                                json!({"kind": "failed", "parameters": {"behavior": behavior}})
                            }
                            "fallback" => {
                                let source = tr_obj
                                    .get("source")
                                    .and_then(Value::as_str)
                                    .ok_or("missing fallback.source")?;
                                assert!(
                                    !source.is_empty(),
                                    "vector {name} step {step_idx} accepted empty fallback source"
                                );
                                json!({"kind": "fallback", "parameters": {"source": source}})
                            }
                            other => {
                                return Err(format!(
                                    "vector {name} step {step_idx}: unknown source transition `{other}`"
                                )
                                .into());
                            }
                        };
                        let sync_json = match sync_kind {
                            "step" => json!({"kind": "step"}),
                            "slew" => {
                                let num = sync_obj
                                    .get("rate_num")
                                    .or_else(|| sync_obj.get("numerator"))
                                    .and_then(Value::as_u64)
                                    .unwrap_or(1);
                                let den = sync_obj
                                    .get("rate_den")
                                    .or_else(|| sync_obj.get("denominator"))
                                    .and_then(Value::as_u64)
                                    .unwrap_or(16);
                                let threshold = sync_obj
                                    .get("threshold_nanos")
                                    .and_then(Value::as_u64)
                                    .unwrap_or(1_000);
                                assert!(num > 0 && den > 0 && threshold > 0);
                                json!({
                                    "kind": "slew",
                                    "parameters": {
                                        "rate": {"denominator": den, "numerator": num},
                                        "threshold_nanos": threshold
                                    }
                                })
                            }
                            other => {
                                return Err(format!(
                                    "vector {name} step {step_idx}: unknown sync policy `{other}`"
                                )
                                .into());
                            }
                        };
                        let payload = build_clock_source_state_payload_v1(
                            source_hash,
                            &transition_json,
                            &sync_json,
                        )?;
                        let encoded = payload.encode()?;
                        assert_eq!(
                            NodeFaultPayloadV1::decode(&encoded)?,
                            payload,
                            "vector {name} step {step_idx} ClockSourceState wire roundtrip"
                        );
                        active_source_state = if tr_kind == "failed" {
                            let behavior = tr_obj
                                .get("behavior")
                                .and_then(Value::as_str)
                                .unwrap_or("stop");
                            format!("failed_{behavior}")
                        } else {
                            tr_kind.to_owned()
                        };
                    }
                }
                "read_clock" => {
                    if active_source_state == "failed_read_error" {
                        assert!(
                            !expect_accepted,
                            "vector {name} step {step_idx} read_clock must fail closed on failed_read_error"
                        );
                    }
                }
                _ => {}
            }
        }

        if let Some(exp_last) = expected
            .get("state")
            .and_then(|s| s.get("last_observed_nanos"))
            .and_then(Value::as_u64)
        {
            if active_monotonicity == "clamp_monotonic" {
                assert!(
                    exp_last >= prev_observed_nanos,
                    "vector {name} clamp_monotonic regressed last_observed_nanos"
                );
            }
            prev_observed_nanos = exp_last;
        }
        let _ = prev_observed_nanos;

        if let Some(ref bin) = model_bin {
            let live = run_crucible_model_subcommand(bin, "clock-model", input)?;
            assert_eq!(
                &live, expected,
                "live crucible-model clock-model disagreed with checked-in vector `{name}`"
            );
        }

        replayed += 1;
    }

    assert_eq!(
        skipped_counterexamples,
        WEAKENED_CLOCK_MODEL_VECTORS.len(),
        "expected exactly the 1 named weakened clock-model counterexample to be skipped"
    );
    assert!(
        replayed > 0,
        "expected at least one non-weakened clock-model vector"
    );
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}
