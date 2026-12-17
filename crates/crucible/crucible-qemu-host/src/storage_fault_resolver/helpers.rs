//! Shared storage fault resolution predicates, PRNG keys, and policy helpers.

use super::*;

pub(super) fn resolve_service_classes(
    classes: Vec<StoragePolicyServiceClass>,
) -> Result<Vec<ResolvedBlockServiceClass>, StorageFaultResolutionError> {
    let mut resolved = classes
        .into_iter()
        .map(|class| {
            let mut operations = class
                .operations
                .as_slice()
                .iter()
                .copied()
                .map(block_op_from_fault_operation)
                .collect::<Result<Vec<_>, _>>()?;
            operations.sort_unstable_by_key(|operation| operation.to_wire());
            Ok(ResolvedBlockServiceClass {
                class: *blake3::hash(class.class.as_str().as_bytes()).as_bytes(),
                operations,
                priority: class.priority,
                weight: class.weight.get(),
            })
        })
        .collect::<Result<Vec<_>, StorageFaultResolutionError>>()?;
    resolved.sort_unstable_by_key(|class| class.class);
    Ok(resolved)
}

pub(super) fn availability_max(
    left: BlockFaultAvailability,
    right: BlockFaultAvailability,
) -> BlockFaultAvailability {
    fn severity(value: BlockFaultAvailability) -> u8 {
        match value {
            BlockFaultAvailability::Online => 0,
            BlockFaultAvailability::Degraded => 1,
            BlockFaultAvailability::ReadOnly => 2,
            BlockFaultAvailability::Offline => 3,
        }
    }
    if severity(left) >= severity(right) {
        left
    } else {
        right
    }
}

pub(super) fn operation_selected(
    operations: &[crucible_engine::model::FaultOperation],
    operation: BlockOp,
) -> bool {
    let operation = block_fault_operation(operation);
    operations.binary_search(&operation).is_ok()
}

pub(super) fn block_fault_operation(operation: BlockOp) -> FaultOperation {
    match operation {
        BlockOp::Read => FaultOperation::StorageRead,
        BlockOp::Write => FaultOperation::StorageWrite,
        BlockOp::Flush => FaultOperation::StorageFlush,
        BlockOp::GetLength => FaultOperation::StorageGetLength,
        BlockOp::Discard => FaultOperation::StorageDiscard,
    }
}

pub(super) fn block_op_from_fault_operation(
    operation: FaultOperation,
) -> Result<BlockOp, StorageFaultResolutionError> {
    match operation {
        FaultOperation::StorageRead => Ok(BlockOp::Read),
        FaultOperation::StorageWrite => Ok(BlockOp::Write),
        FaultOperation::StorageFlush => Ok(BlockOp::Flush),
        FaultOperation::StorageGetLength => Ok(BlockOp::GetLength),
        FaultOperation::StorageDiscard => Ok(BlockOp::Discard),
        _ => Err(StorageFaultResolutionError::UnsupportedTarget),
    }
}

pub(super) fn validate_request_opportunity(
    target: &ResolvedFaultTarget,
    request: &BlockRequest,
    request_sequence: u64,
    opportunity: &FaultOpportunity,
) -> Result<(), StorageFaultResolutionError> {
    let request_digest = request
        .encode()
        .map(|wire| ContentHash::from_bytes(&wire))
        .map_err(|_error| StorageFaultResolutionError::OpportunityMismatch)?;
    let expected_range = match request.op {
        BlockOp::Read | BlockOp::Write | BlockOp::Discard => {
            (Some(request.offset), Some(u64::from(request.count)))
        }
        BlockOp::Flush | BlockOp::GetLength => (None, None),
    };
    let payload_matches = match opportunity.payload() {
        OpportunityPayload::StorageRequest {
            request_sequence: payload_sequence,
            start_byte,
            length_bytes,
            request_digest: payload_digest,
        }
        | OpportunityPayload::StorageCompletion {
            request_sequence: payload_sequence,
            start_byte,
            length_bytes,
            request_digest: payload_digest,
            ..
        } => {
            *payload_sequence == request_sequence
                && (*start_byte, *length_bytes) == expected_range
                && *payload_digest == request_digest
        }
        _ => false,
    };
    if opportunity.target() != target
        || opportunity.operation() != block_fault_operation(request.op)
        || opportunity.sequence() != request_sequence
        || opportunity.direction().is_some()
        || !payload_matches
    {
        return Err(StorageFaultResolutionError::OpportunityMismatch);
    }
    Ok(())
}

pub(super) fn validate_action_identity(
    action: &ResolvedBindingAction,
    opportunity: &FaultOpportunity,
) -> Result<(), StorageFaultResolutionError> {
    if action.phase != opportunity.phase() {
        return Err(StorageFaultResolutionError::ActionIdentity {
            binding: action.binding.clone(),
        });
    }
    match action.effect.lifetime() {
        EffectLifetime::Persistent
            if action.kind == BindingActionKind::UpsertPersistent
                && action.opportunity.is_none()
                && !matches!(action.cause, BindingActionCause::Opportunity { .. }) =>
        {
            Ok(())
        }
        EffectLifetime::Opportunity
            if action.kind == BindingActionKind::Apply
                && action.opportunity == Some(opportunity.id())
                && action.cause
                    == (BindingActionCause::Opportunity {
                        identity: opportunity.id(),
                        payload: opportunity.payload().clone(),
                    }) =>
        {
            Ok(())
        }
        EffectLifetime::Persistent | EffectLifetime::Opportunity => {
            Err(StorageFaultResolutionError::ActionIdentity {
                binding: action.binding.clone(),
            })
        }
        EffectLifetime::Impulse | EffectLifetime::StateMachine => Err(unsupported(
            action,
            "request-local impulse or state-machine application",
        )),
    }
}

pub(super) fn selection_delay(
    context: StorageFaultResolutionContext,
    action: &ResolvedBindingAction,
    request: &BlockRequest,
    selection: StorageSelection,
    window_nanos: u64,
) -> u64 {
    match selection {
        StorageSelection::CanonicalFirst => 0,
        StorageSelection::CanonicalLast | StorageSelection::All => window_nanos,
        StorageSelection::KeyedUniform => keyed_inclusive(
            context,
            action,
            request,
            b"storage.completion-reorder.shift.v1",
            window_nanos,
        ),
    }
}

pub(super) fn probability_applies(
    context: StorageFaultResolutionContext,
    action: &ResolvedBindingAction,
    request: &BlockRequest,
    fallback_millionths: u32,
) -> Result<bool, StorageFaultResolutionError> {
    let probability = match action.mapping_output.as_ref() {
        // `BindingMapping::Hazard` already resolved its authoritative single draw
        // (and any `BranchOutcome` search override) in `FaultBindingRuntime`.
        // Honor `fired` directly so adapters never perform a second RNG draw.
        ResolvedMappingOutput::Hazard { fired, .. } => return Ok(*fired),
        ResolvedMappingOutput::Parameter {
            parameter: MappedEffectParameter::Probability,
            value: SignalValue::ProbabilityMillionths(value),
        } => *value,
        ResolvedMappingOutput::Parameter {
            parameter: MappedEffectParameter::Probability,
            ..
        } => {
            return Err(StorageFaultResolutionError::MappingOutput {
                binding: action.binding.clone(),
                expected: MappedEffectParameter::Probability,
            });
        }
        _ => fallback_millionths,
    };
    if probability >= 1_000_000 {
        return Ok(true);
    }
    if probability == 0 {
        return Ok(false);
    }
    Ok(keyed_inclusive(
        context,
        action,
        request,
        b"storage.effect-probability.v1",
        999_999,
    ) < u64::from(probability))
}

pub(super) fn keyed_inclusive(
    context: StorageFaultResolutionContext,
    action: &ResolvedBindingAction,
    request: &BlockRequest,
    domain: &[u8],
    maximum: u64,
) -> u64 {
    let range = u128::from(maximum) + 1;
    if range == (1_u128 << 64) {
        return keyed_word(context, action, request, domain, 0);
    }
    let rejection = ((1_u128 << 64) % range) as u64;
    let mut counter = 0_u64;
    loop {
        let word = keyed_word(context, action, request, domain, counter);
        let product = u128::from(word) * range;
        if product as u64 >= rejection {
            return (product >> 64) as u64;
        }
        counter = counter.wrapping_add(1);
    }
}

pub(super) fn keyed_word(
    context: StorageFaultResolutionContext,
    action: &ResolvedBindingAction,
    request: &BlockRequest,
    domain: &[u8],
    counter: u64,
) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"crucible.storage-fault-choice.v1\0");
    hasher.update(domain);
    hasher.update(&[0]);
    hasher.update(&context.scenario_seed.bytes);
    hasher.update(&action.id().bytes);
    hasher.update(&request.request_id.to_be_bytes());
    hasher.update(&request.offset.to_be_bytes());
    hasher.update(&request.count.to_be_bytes());
    hasher.update(&[match request.op {
        BlockOp::Read => 1,
        BlockOp::Write => 2,
        BlockOp::Flush => 3,
        BlockOp::GetLength => 4,
        BlockOp::Discard => 5,
    }]);
    hasher.update(blake3::hash(&request.data).as_bytes());
    hasher.update(&counter.to_be_bytes());
    let digest = hasher.finalize();
    let mut word = [0_u8; 8];
    word.copy_from_slice(&digest.as_bytes()[..8]);
    u64::from_be_bytes(word)
}

pub(super) fn keyed_action_rank(
    context: StorageFaultResolutionContext,
    action: &ResolvedBindingAction,
    eligible_digest: [u8; 32],
    domain: &[u8],
    selected_sequence: u64,
) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"crucible.storage-fault-choice.v1\0");
    hasher.update(domain);
    hasher.update(&[0]);
    hasher.update(&context.scenario_seed.bytes);
    hasher.update(&action.id().bytes);
    hasher.update(&eligible_digest);
    hasher.update(&selected_sequence.to_be_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0_u8; 8];
    bytes.copy_from_slice(&digest.as_bytes()[..8]);
    u64::from_be_bytes(bytes)
}

pub(super) fn volatile_cache_eligible_digest(eligible: &[u64]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"crucible.storage-volatile-loss-eligible.v1\0");
    hasher.update(
        &u64::try_from(eligible.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    for sequence in eligible {
        hasher.update(&sequence.to_be_bytes());
    }
    *hasher.finalize().as_bytes()
}

pub(super) fn ranges_intersect(
    left_offset: u64,
    left_length: u64,
    right_offset: u64,
    right_len: usize,
) -> bool {
    let left_end = left_offset.saturating_add(left_length);
    let right_end = right_offset.saturating_add(u64::try_from(right_len).unwrap_or(u64::MAX));
    left_offset < right_end && right_offset < left_end
}

pub(super) fn mapped_u64(
    action: &ResolvedBindingAction,
    parameter: MappedEffectParameter,
) -> Result<Option<u64>, StorageFaultResolutionError> {
    let ResolvedMappingOutput::Parameter {
        parameter: actual,
        value,
    } = action.mapping_output.as_ref()
    else {
        return Ok(None);
    };
    if *actual != parameter {
        return Err(StorageFaultResolutionError::MappingOutput {
            binding: action.binding.clone(),
            expected: parameter,
        });
    }
    match (parameter, value) {
        (MappedEffectParameter::DurationNanos, SignalValue::DurationNanos(value))
        | (
            MappedEffectParameter::BitsPerSecond
            | MappedEffectParameter::BytesPerSecond
            | MappedEffectParameter::OperationsPerSecond,
            SignalValue::U64(value) | SignalValue::RatePerSecond(value),
        )
        | (MappedEffectParameter::UnsignedCount, SignalValue::U64(value)) => Ok(Some(*value)),
        (MappedEffectParameter::Probability, SignalValue::ProbabilityMillionths(value)) => {
            Ok(Some(u64::from(*value)))
        }
        _ => Err(StorageFaultResolutionError::MappingOutput {
            binding: action.binding.clone(),
            expected: parameter,
        }),
    }
}

pub(super) fn require_block_result(
    world: &World,
    reference: &FaultObjectId,
    success: bool,
    binding: &FaultObjectId,
) -> Result<(), StorageFaultResolutionError> {
    let result = world
        .fault_topology()
        .storage_policy_artifact(reference)
        .and_then(|artifact| match &artifact.artifact {
            StoragePolicyArtifactKind::TypedResult(StoragePolicyTypedResult::Block { result }) => {
                Some(*result)
            }
            _ => None,
        })
        .ok_or_else(|| StorageFaultResolutionError::PolicyReference {
            binding: binding.clone(),
            reference: reference.clone(),
            expected: "block typed_result",
        })?;
    if (result == crucible_engine::model::StoragePolicyResult::Success) != success {
        return Err(StorageFaultResolutionError::PolicyReference {
            binding: binding.clone(),
            reference: reference.clone(),
            expected: if success {
                "successful block typed_result"
            } else {
                "non-success block typed_result"
            },
        });
    }
    Ok(())
}

pub(super) fn resolve_block_failure(
    world: &World,
    reference: &FaultObjectId,
) -> Option<BlockFaultResult> {
    let result = world
        .fault_topology()
        .storage_policy_artifact(reference)
        .and_then(|artifact| match &artifact.artifact {
            StoragePolicyArtifactKind::TypedResult(StoragePolicyTypedResult::Block { result }) => {
                Some(*result)
            }
            _ => None,
        })?;
    block_failure_from_result(result)
}

pub(super) const fn resolve_transition_pending(
    policy: StoragePolicyTransitionPendingOperation,
) -> BlockTransitionPending {
    match policy {
        StoragePolicyTransitionPendingOperation::Fail => BlockTransitionPending::Fail,
        StoragePolicyTransitionPendingOperation::RetryPreserveId => {
            BlockTransitionPending::RetryPreserveId
        }
        StoragePolicyTransitionPendingOperation::RetryNewId => BlockTransitionPending::RetryNewId,
    }
}

pub(super) const fn resolve_transition_resolved(
    policy: StoragePolicyTransitionResolvedOperation,
) -> BlockTransitionResolved {
    match policy {
        StoragePolicyTransitionResolvedOperation::Complete => BlockTransitionResolved::Complete,
        StoragePolicyTransitionResolvedOperation::Fail => BlockTransitionResolved::Fail,
        StoragePolicyTransitionResolvedOperation::RetryPreserveId => {
            BlockTransitionResolved::RetryPreserveId
        }
        StoragePolicyTransitionResolvedOperation::RetryNewId => BlockTransitionResolved::RetryNewId,
    }
}

pub(super) const fn resolve_transition_undelivered(
    policy: StoragePolicyTransitionUndeliveredOperation,
) -> BlockTransitionUndelivered {
    match policy {
        StoragePolicyTransitionUndeliveredOperation::Complete => {
            BlockTransitionUndelivered::Complete
        }
        StoragePolicyTransitionUndeliveredOperation::Fail => BlockTransitionUndelivered::Fail,
        StoragePolicyTransitionUndeliveredOperation::RetryPreserveId => {
            BlockTransitionUndelivered::RetryPreserveId
        }
        StoragePolicyTransitionUndeliveredOperation::RetryNewId => {
            BlockTransitionUndelivered::RetryNewId
        }
        StoragePolicyTransitionUndeliveredOperation::DropCompletion => {
            BlockTransitionUndelivered::DropCompletion
        }
    }
}

pub(super) const fn resolve_transition_state(
    policy: StoragePolicyTransitionState,
) -> BlockTransitionState {
    match policy {
        StoragePolicyTransitionState::Preserve => BlockTransitionState::Preserve,
        StoragePolicyTransitionState::Lose => BlockTransitionState::Lose,
    }
}

pub(super) fn block_failure_from_result(
    result: crucible_engine::model::StoragePolicyResult,
) -> Option<BlockFaultResult> {
    match result {
        crucible_engine::model::StoragePolicyResult::Success => None,
        crucible_engine::model::StoragePolicyResult::Offline => Some(BlockFaultResult::Offline),
        crucible_engine::model::StoragePolicyResult::ReadOnly => Some(BlockFaultResult::ReadOnly),
        crucible_engine::model::StoragePolicyResult::InvalidRange => {
            Some(BlockFaultResult::InvalidRange)
        }
        crucible_engine::model::StoragePolicyResult::Busy => Some(BlockFaultResult::Busy),
        crucible_engine::model::StoragePolicyResult::Timeout => Some(BlockFaultResult::Timeout),
        crucible_engine::model::StoragePolicyResult::MediumError => {
            Some(BlockFaultResult::MediumError)
        }
        crucible_engine::model::StoragePolicyResult::IntegrityError => {
            Some(BlockFaultResult::IntegrityError)
        }
        crucible_engine::model::StoragePolicyResult::IoError => Some(BlockFaultResult::IoError),
        crucible_engine::model::StoragePolicyResult::NoSpace => Some(BlockFaultResult::NoSpace),
        crucible_engine::model::StoragePolicyResult::NotFound => Some(BlockFaultResult::NotFound),
        crucible_engine::model::StoragePolicyResult::Stale => Some(BlockFaultResult::Stale),
    }
}

pub(super) fn storage_policy<T>(
    world: &World,
    reference: &FaultObjectId,
    binding: &FaultObjectId,
    expected: &'static str,
    select: impl FnOnce(&StoragePolicyArtifactKind) -> Option<T>,
) -> Result<T, StorageFaultResolutionError> {
    world
        .fault_topology()
        .storage_policy_artifact(reference)
        .and_then(|artifact| select(&artifact.artifact))
        .ok_or_else(|| StorageFaultResolutionError::PolicyReference {
            binding: binding.clone(),
            reference: reference.clone(),
            expected,
        })
}

pub(super) fn resolve_flash_rule(
    world: &World,
    context: StorageFaultResolutionContext,
    action: &ResolvedBindingAction,
    effect: &StorageEffectSpecification,
) -> Result<ResolvedBlockFlashRule, StorageFaultResolutionError> {
    let StorageEffectSpecification::FlashState {
        erase_block_bytes,
        program_page_bytes,
        endurance_cycles,
        retention_rule,
        read_disturb_rule,
        program_erase_rule,
    } = effect
    else {
        return Err(unsupported(action, "non-flash persistence-media effect"));
    };
    let retention = storage_policy(
        world,
        retention_rule,
        &action.binding,
        "retention",
        |kind| match kind {
            StoragePolicyArtifactKind::Retention(policy) => Some(policy.clone()),
            _ => None,
        },
    )?;
    let read_disturb = storage_policy(
        world,
        read_disturb_rule,
        &action.binding,
        "read_disturb",
        |kind| match kind {
            StoragePolicyArtifactKind::ReadDisturb(policy) => Some(policy.clone()),
            _ => None,
        },
    )?;
    let program_erase = storage_policy(
        world,
        program_erase_rule,
        &action.binding,
        "program_erase",
        |kind| match kind {
            StoragePolicyArtifactKind::ProgramErase(policy) => Some(policy.clone()),
            _ => None,
        },
    )?;
    let contributor = action.id().bytes;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"crucible.storage-flash-choice-key.v1\0");
    hasher.update(&context.scenario_seed.bytes);
    hasher.update(&contributor);
    if let Some(opportunity) = action.opportunity {
        hasher.update(&opportunity.bytes);
    }
    Ok(ResolvedBlockFlashRule {
        contributor,
        choice_key: *hasher.finalize().as_bytes(),
        erase_block_bytes: erase_block_bytes.get(),
        program_page_bytes: program_page_bytes.get(),
        endurance_cycles: endurance_cycles.get(),
        retention: ResolvedBlockFlashRetention {
            minimum_age_nanos: retention.minimum_age_nanos.get(),
            wear_age_nanos: retention.wear_age_nanos,
            bit_probability_millionths: retention.bit_probability.get(),
            maximum_changed_bits: retention.maximum_changed_bits.get(),
        },
        read_disturb: ResolvedBlockFlashReadDisturb {
            read_threshold: read_disturb.read_threshold.get(),
            neighbor_pages: read_disturb.neighbor_pages.get(),
            bit_probability_millionths: read_disturb.bit_probability.get(),
            maximum_changed_bits: read_disturb.maximum_changed_bits.get(),
        },
        program_erase: ResolvedBlockFlashProgramErase {
            program_probability_millionths: program_erase.program_probability.get(),
            erase_probability_millionths: program_erase.erase_probability.get(),
            worn_probability_millionths: program_erase.worn_probability.get(),
            partial_program: program_erase.partial_program,
            partial_erase: program_erase.partial_erase,
        },
    })
}

pub(super) fn resolve_write_disposition(
    world: &World,
    context: StorageFaultResolutionContext,
    action: &ResolvedBindingAction,
    request: &BlockRequest,
    disposition: &StorageWriteDispositionKind,
) -> Result<BlockFaultWriteDisposition, StorageFaultResolutionError> {
    let count = u64::from(request.count);
    let atomic_write_bytes = u64::from(
        target_storage_device(world, &action.target)?
            .persistence
            .atomic_write_bytes,
    );
    let fragments = atomic_fragments(request, atomic_write_bytes, &action.binding)?;
    match disposition {
        StorageWriteDispositionKind::Apply => Ok(BlockFaultWriteDisposition::Apply),
        StorageWriteDispositionKind::Lost { selection } => {
            if *selection == StorageSelection::All {
                return Ok(BlockFaultWriteDisposition::Lost);
            }
            let selected =
                selected_fragment_index(context, action, request, *selection, fragments.len())?;
            let spans = fragments
                .iter()
                .enumerate()
                .filter_map(|(index, fragment)| (index != selected).then_some(*fragment))
                .collect::<Vec<_>>();
            if spans.is_empty() {
                Ok(BlockFaultWriteDisposition::Lost)
            } else {
                Ok(BlockFaultWriteDisposition::Torn { spans })
            }
        }
        StorageWriteDispositionKind::Torn { selection } => {
            if *selection == StorageSelection::All || fragments.len() < 2 {
                return Err(StorageFaultResolutionError::InvalidDirective {
                    binding: action.binding.clone(),
                    reason: String::from(
                        "a torn write must select a strict nonempty set of atomic fragments",
                    ),
                });
            }
            let selected =
                selected_fragment_index(context, action, request, *selection, fragments.len())?;
            Ok(BlockFaultWriteDisposition::Torn {
                spans: vec![fragments[selected]],
            })
        }
        StorageWriteDispositionKind::Misdirected {
            destination_device,
            destination_range,
        } => {
            let source = target_storage_device(world, &action.target)?;
            let (destination_device_contract, destination_hash) =
                storage_device_by_id(world, destination_device).ok_or_else(|| {
                    StorageFaultResolutionError::PolicyReference {
                        binding: action.binding.clone(),
                        reference: destination_device.clone(),
                        expected: "declared live block device",
                    }
                })?;
            if count > destination_range.length() {
                return Err(StorageFaultResolutionError::InvalidDirective {
                    binding: action.binding.clone(),
                    reason: String::from(
                        "misdirected write exceeds the declared destination window",
                    ),
                });
            }
            let destination_end =
                destination_range
                    .start()
                    .checked_add(count)
                    .ok_or_else(|| StorageFaultResolutionError::Overflow {
                        binding: action.binding.clone(),
                        field: "misdirected write destination end",
                    })?;
            if destination_end > destination_device_contract.persistence.length_bytes {
                return Err(StorageFaultResolutionError::InvalidDirective {
                    binding: action.binding.clone(),
                    reason: String::from(
                        "misdirected write exceeds the destination device capacity",
                    ),
                });
            }
            let destination = if destination_device.as_str() == source.device.as_str() {
                BlockFaultMisdirectionDestination::AttachedDevice
            } else {
                BlockFaultMisdirectionDestination::ExternalDevice(destination_hash.bytes)
            };
            Ok(BlockFaultWriteDisposition::Misdirected {
                destination,
                destination_offset: destination_range.start(),
            })
        }
    }
}

pub(super) fn atomic_fragments(
    request: &BlockRequest,
    atomic_write_bytes: u64,
    binding: &FaultObjectId,
) -> Result<Vec<BlockFaultByteSpan>, StorageFaultResolutionError> {
    if request.count == 0 || atomic_write_bytes == 0 {
        return Err(StorageFaultResolutionError::InvalidDirective {
            binding: binding.clone(),
            reason: String::from("write mutation requires nonzero request and atomic widths"),
        });
    }
    let request_end = request
        .offset
        .checked_add(u64::from(request.count))
        .ok_or_else(|| StorageFaultResolutionError::Overflow {
            binding: binding.clone(),
            field: "write request end",
        })?;
    let mut absolute = request.offset;
    let mut fragments = Vec::new();
    while absolute < request_end {
        let remainder = absolute % atomic_write_bytes;
        let available = if remainder == 0 {
            atomic_write_bytes
        } else {
            atomic_write_bytes - remainder
        };
        let fragment_end = absolute.saturating_add(available).min(request_end);
        fragments.push(BlockFaultByteSpan {
            start: absolute - request.offset,
            length: fragment_end - absolute,
        });
        absolute = fragment_end;
    }
    Ok(fragments)
}

pub(super) fn selected_fragment_index(
    context: StorageFaultResolutionContext,
    action: &ResolvedBindingAction,
    request: &BlockRequest,
    selection: StorageSelection,
    fragment_count: usize,
) -> Result<usize, StorageFaultResolutionError> {
    let last = fragment_count.checked_sub(1).ok_or_else(|| {
        StorageFaultResolutionError::InvalidDirective {
            binding: action.binding.clone(),
            reason: String::from("write mutation requires at least one atomic fragment"),
        }
    })?;
    match selection {
        StorageSelection::CanonicalFirst => Ok(0),
        StorageSelection::CanonicalLast => Ok(last),
        StorageSelection::KeyedUniform => {
            let maximum =
                u64::try_from(last).map_err(|_error| StorageFaultResolutionError::Overflow {
                    binding: action.binding.clone(),
                    field: "atomic fragment count",
                })?;
            usize::try_from(keyed_inclusive(
                context,
                action,
                request,
                b"storage.write-disposition.atomic-fragment.v1",
                maximum,
            ))
            .map_err(|_error| StorageFaultResolutionError::Overflow {
                binding: action.binding.clone(),
                field: "selected atomic fragment",
            })
        }
        StorageSelection::All => Err(StorageFaultResolutionError::InvalidDirective {
            binding: action.binding.clone(),
            reason: String::from("all does not identify one atomic fragment"),
        }),
    }
}

pub(super) fn request_intersects(
    request: &BlockRequest,
    range_start: u64,
    range_length: u64,
) -> bool {
    match request.op {
        BlockOp::Read | BlockOp::Write | BlockOp::Discard => {
            let Some(request_end) = request.offset.checked_add(u64::from(request.count)) else {
                return false;
            };
            let Some(range_end) = range_start.checked_add(range_length) else {
                return false;
            };
            request.offset < range_end && range_start < request_end
        }
        BlockOp::Flush | BlockOp::GetLength => true,
    }
}

pub(super) fn target_capacity(
    world: &World,
    target: &ResolvedFaultTarget,
) -> Result<u64, StorageFaultResolutionError> {
    Ok(target_storage_device(world, target)?
        .persistence
        .length_bytes)
}

pub(super) fn target_storage_device<'a>(
    world: &'a World,
    target: &ResolvedFaultTarget,
) -> Result<&'a crucible_engine::model::WorldStorageFaultDevice, StorageFaultResolutionError> {
    let hash = match target {
        ResolvedFaultTarget::BlockDevice { device }
        | ResolvedFaultTarget::BlockRange { device, .. } => device,
        _ => return Err(StorageFaultResolutionError::UnsupportedTarget),
    };
    let node = world
        .io_nodes()
        .find(|node| node.fault_target_hash() == *hash)
        .ok_or(StorageFaultResolutionError::UnsupportedTarget)?;
    world
        .fault_topology()
        .storage_devices
        .iter()
        .find(|device| {
            device.kind == crucible_engine::model::WorldStorageKind::Block
                && device.device.as_str() == node.id.name.as_str()
        })
        .ok_or(StorageFaultResolutionError::UnsupportedTarget)
}

pub(super) fn storage_device_by_id<'a>(
    world: &'a World,
    device_id: &FaultObjectId,
) -> Option<(
    &'a crucible_engine::model::WorldStorageFaultDevice,
    ContentHash,
)> {
    let device = world
        .fault_topology()
        .storage_devices
        .iter()
        .find(|device| {
            device.kind == crucible_engine::model::WorldStorageKind::Block
                && device.device.as_str() == device_id.as_str()
        })?;
    let node = world.io_nodes().find(|node| {
        matches!(
            node.kind,
            crucible_engine::model::WorldIoNodeKind::Block { .. }
        ) && node.id.name == device_id.as_str()
    })?;
    Some((device, node.fault_target_hash()))
}
