//! Exact QEMU adapter-coordinate tests.

use super::*;

#[test]
fn node_action_requires_the_exact_logical_tick_or_covering_idle_park() {
    assert_eq!(qemu_execution_coordinate(73, 73, None), Ok(73));
    assert_eq!(
        qemu_execution_coordinate(72, 73, None),
        Err(FaultRuntimeError::AdapterActionMismatch)
    );
    assert_eq!(
        qemu_execution_coordinate(75, 73, None),
        Err(FaultRuntimeError::AdapterActionMismatch)
    );
    assert_eq!(
        qemu_execution_coordinate(75, 73, Some(75)),
        Err(FaultRuntimeError::AdapterActionMismatch)
    );
    assert_eq!(qemu_execution_coordinate(75, 73, Some(76)), Ok(73));
}

#[test]
fn typed_node_application_evidence_excludes_replay_authorization() {
    let baseline = NodeFaultEvidenceV1 {
        command_kind: FaultCommandKind::NodeLifecycle,
        operation: crucible_qemu_shmem::NodeFaultOperationV1::Apply,
        target_kind: crucible_qemu_shmem::NodeFaultTargetKindV1::Node,
        model_phase: 1,
        generation: 2,
        prior_generation: 1,
        action_hash: [1; 32],
        target_hash: [2; 32],
        schema_hash: [3; 32],
        request_sha256: [4; 32],
        before_sha256: [5; 32],
        after_sha256: [6; 32],
    };
    let mut replay = baseline.clone();
    replay.action_hash = [7; 32];
    replay.request_sha256 = [8; 32];
    assert_eq!(
        typed_node_application_evidence_hash(&baseline, 73),
        typed_node_application_evidence_hash(&replay, 73)
    );

    replay.after_sha256 = [9; 32];
    assert_ne!(
        typed_node_application_evidence_hash(&baseline, 73),
        typed_node_application_evidence_hash(&replay, 73)
    );
    assert_ne!(
        typed_node_application_evidence_hash(&baseline, 73),
        typed_node_application_evidence_hash(&baseline, 74)
    );
}

#[test]
fn memory_application_evidence_excludes_replay_authorization() {
    fn payload(precondition: u8, action: u8, evidence: [u8; 3]) -> Vec<u8> {
        let mut payload = vec![
            0;
            MEMORY_MUTATION_BATCH_EVIDENCE_BODY_OFFSET
                + MEMORY_MUTATION_BATCH_EVIDENCE_RECORD_BODY_OFFSET
                + evidence.len()
        ];
        payload[MEMORY_MUTATION_BATCH_EVIDENCE_PRECONDITION_OFFSET
            ..MEMORY_MUTATION_BATCH_EVIDENCE_PRECONDITION_OFFSET + 32]
            .fill(precondition);
        let action_start = MEMORY_MUTATION_BATCH_EVIDENCE_BODY_OFFSET
            + MEMORY_MUTATION_BATCH_EVIDENCE_RECORD_ACTION_HASH_OFFSET;
        payload[action_start..action_start + 32].fill(action);
        let length_start = MEMORY_MUTATION_BATCH_EVIDENCE_BODY_OFFSET
            + MEMORY_MUTATION_BATCH_EVIDENCE_RECORD_LENGTH_OFFSET;
        payload[length_start..length_start + 4]
            .copy_from_slice(&(evidence.len() as u32).to_le_bytes());
        let evidence_start = MEMORY_MUTATION_BATCH_EVIDENCE_BODY_OFFSET
            + MEMORY_MUTATION_BATCH_EVIDENCE_RECORD_BODY_OFFSET;
        payload[evidence_start..].copy_from_slice(&evidence);
        payload
    }

    let mut baseline = payload(1, 2, [3, 4, 5]);
    let mut replay = payload(6, 7, [3, 4, 5]);
    assert_eq!(
        memory_application_evidence_hash(&mut baseline, 1),
        memory_application_evidence_hash(&mut replay, 1)
    );

    let mut changed = payload(1, 2, [3, 4, 8]);
    assert_ne!(
        memory_application_evidence_hash(&mut baseline, 1),
        memory_application_evidence_hash(&mut changed, 1)
    );
}

#[test]
fn staged_qemu_results_and_evidence_use_reserved_storage() {
    fn result(action: ContentHash, tick: u64) -> PreparedActionResult {
        PreparedActionResult {
            action,
            precondition: None,
            observation: FaultObservation {
                semantic_version: FAULT_RUNTIME_STATE_VERSION,
                kind: FaultObservationKind::EffectCommitted,
                coordinate: crucible_engine::model::FaultCoordinate {
                    virtual_ticks: tick,
                    retired_instructions: None,
                },
                binding: None,
                target: None,
                opportunity: None,
                evidence: ContentHash::from_bytes(b"prediction"),
            },
        }
    }

    let first = ContentHash::from_bytes(b"first-action");
    let second = ContentHash::from_bytes(b"second-action");
    let first_precondition = ContentHash::from_bytes(b"first-before");
    let second_precondition = ContentHash::from_bytes(b"second-before");
    let first_evidence = ContentHash::from_bytes(b"first-evidence");
    let second_evidence = ContentHash::from_bytes(b"second-evidence");
    let mut mismatched = vec![result(first, 23)];
    assert!(matches!(
        finalize_staged_result(
            &mut mismatched,
            first,
            first_precondition,
            24,
            first_evidence
        ),
        Err(FaultActionCommitError::Fatal(
            FaultRuntimeError::AdapterActionMismatch
        ))
    ));

    let mut results = Vec::with_capacity(2);
    results.push(result(first, 23));
    results.push(result(second, 29));
    let results_capacity = results.capacity();

    finalize_staged_result(
        &mut results,
        second,
        second_precondition,
        29,
        second_evidence,
    )
    .unwrap_or_else(|error| panic!("second staged result must finalize: {error}"));
    finalize_staged_result(&mut results, first, first_precondition, 23, first_evidence)
        .unwrap_or_else(|error| panic!("first staged result must finalize: {error}"));

    assert_eq!(results.capacity(), results_capacity);
    assert_eq!(results[0].action, first);
    assert_eq!(results[0].precondition, Some(first_precondition));
    assert_eq!(results[0].observation.coordinate.virtual_ticks, 23);
    assert_eq!(results[0].observation.evidence, first_evidence);
    assert_eq!(results[0].observation.coordinate.retired_instructions, None);
    assert_eq!(results[1].action, second);
    assert_eq!(results[1].precondition, Some(second_precondition));
    assert_eq!(results[1].observation.coordinate.virtual_ticks, 29);
    assert_eq!(results[1].observation.evidence, second_evidence);

    let committed_evidence = CommittedQemuActionEvidence {
        command_sequence: 3,
        command_kind: FaultCommandKind::NodeLifecycle as u16,
        before_hash: [4; 32],
        after_hash: [5; 32],
    };
    let mut committed = Vec::with_capacity(2);
    let committed_capacity = committed.capacity();
    retain_committed_evidence(&mut committed, first, committed_evidence)
        .unwrap_or_else(|error| panic!("first evidence must fit reserved storage: {error}"));
    retain_committed_evidence(&mut committed, second, committed_evidence)
        .unwrap_or_else(|error| panic!("second evidence must fit reserved storage: {error}"));
    assert_eq!(committed.capacity(), committed_capacity);
    assert_eq!(
        committed
            .iter()
            .map(|(action, _)| *action)
            .collect::<Vec<_>>(),
        vec![first, second]
    );
    assert_eq!(
        retain_committed_evidence(&mut committed, first, committed_evidence),
        Err(FaultActionCommitError::Fatal(
            FaultRuntimeError::IncompleteAdapterState
        ))
    );
}

#[test]
fn typed_prepare_reserves_only_the_exact_evidence_capacity() {
    let storage =
        reserve_fault_result_storage(FaultResourceLimits::default(), NODE_FAULT_EVIDENCE_V1_BYTES)
            .unwrap_or_else(|error| panic!("typed evidence storage must be admitted: {error}"));

    assert_eq!(storage.len(), 0);
    assert_eq!(storage.capacity(), NODE_FAULT_EVIDENCE_V1_BYTES);

    let limits = FaultResourceLimits {
        effect_payload_bytes: NODE_FAULT_EVIDENCE_V1_BYTES as u64 - 1,
        ..FaultResourceLimits::default()
    };
    assert_eq!(
        reserve_fault_result_storage(limits, NODE_FAULT_EVIDENCE_V1_BYTES),
        Err(FaultActionCommitError::Fatal(
            FaultRuntimeError::ResourceLimit(FaultResourceLimitError::Exceeded {
                field: "effect_payload_bytes",
                current: 0,
                requested: NODE_FAULT_EVIDENCE_V1_BYTES as u64,
                configured: NODE_FAULT_EVIDENCE_V1_BYTES as u64 - 1,
                hard: FaultResourceLimits::compiled_maximum().effect_payload_bytes,
            })
        ))
    );
}

#[test]
fn dynamic_prepare_limit_preserves_authored_coordinates() {
    let limits = FaultResourceLimits {
        effect_payload_bytes: 31,
        ..FaultResourceLimits::default()
    };
    let error = map_preparation_result_error(crate::QemuNodeError::FaultResultStorage {
        requested: 32,
        configured: limits.effect_payload_bytes,
    });
    assert_eq!(
        error,
        FaultActionCommitError::Fatal(FaultRuntimeError::ResourceLimit(
            FaultResourceLimitError::Exceeded {
                field: "effect_payload_bytes",
                current: 0,
                requested: 32,
                configured: 31,
                hard: FaultResourceLimits::compiled_maximum().effect_payload_bytes,
            }
        ))
    );
}

#[test]
fn streaming_result_evidence_hash_preserves_the_canonical_identity() {
    let payload = b"typed-result-evidence";
    let header = crucible_qemu_shmem::FaultResultHeaderV2 {
        abi_major: FAULT_COMMAND_ABI_MAJOR,
        abi_minor: FAULT_COMMAND_ABI_MINOR,
        command_kind: FaultCommandKind::NodeLifecycle as u16,
        status: FaultResultStatus::Applied,
        semantic_version: FAULT_COMMAND_SEMANTIC_VERSION,
        command_sequence: 7,
        observed_icount: 11,
        applied_icount: 11,
        emitted_tick: 91,
        capability_version: 1,
        phase: FaultBoundaryPhase::NodeBoundary,
        before_hash: [1; 32],
        after_hash: [2; 32],
        evidence_hash: [3; 32],
        result_payload_hash: *blake3::hash(payload).as_bytes(),
        result_offset: 0,
        result_length: u32::try_from(payload.len())
            .unwrap_or_else(|error| panic!("test payload length: {error}")),
    };
    let mut prior_material = header.encode().to_vec();
    prior_material.extend_from_slice(payload);
    assert_eq!(
        result_evidence_hash(&header, payload),
        ContentHash::from_bytes(&prior_material)
    );
}

#[test]
fn authenticated_typed_prepare_rejection_is_not_a_fatal_commit_error() {
    let payload = b"unsupported-clock-source-transition".to_vec();
    let header = crucible_qemu_shmem::FaultResultHeaderV2 {
        abi_major: FAULT_COMMAND_ABI_MAJOR,
        abi_minor: FAULT_COMMAND_ABI_MINOR,
        command_kind: FaultCommandKind::ClockSourceState as u16,
        status: FaultResultStatus::UnsupportedCapability,
        semantic_version: FAULT_COMMAND_SEMANTIC_VERSION,
        command_sequence: 7,
        observed_icount: 11,
        applied_icount: 0,
        emitted_tick: 91,
        capability_version: 1,
        phase: FaultBoundaryPhase::NodeBoundary,
        before_hash: [1; 32],
        after_hash: [1; 32],
        evidence_hash: Sha256::digest(&payload).into(),
        result_payload_hash: *blake3::hash(&payload).as_bytes(),
        result_offset: 0,
        result_length: u32::try_from(payload.len())
            .unwrap_or_else(|error| panic!("test payload length: {error}")),
    };
    let expected = result_evidence_hash(&header, &payload);
    let result = DequeuedFaultResult::Valid {
        header: Box::new(header),
        payload,
    };

    assert_eq!(
        typed_preparation_rejection_evidence(&result),
        Ok(Some(expected))
    );
}
