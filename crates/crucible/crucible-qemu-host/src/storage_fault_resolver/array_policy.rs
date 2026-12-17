//! Controller lifecycle, storage array policy, and rebuild fault resolution.

use super::*;

/// Resolves a registered controller transition policy for a live block device.
///
/// # Errors
///
/// Returns [`StorageFaultResolutionError`] when `action` is not a controller
/// lifecycle action or when its policy/result references are absent or have the
/// wrong closed type.
pub fn resolve_block_controller_transition(
    world: &World,
    action: &ResolvedBindingAction,
) -> Result<ResolvedBlockControllerTransition, StorageFaultResolutionError> {
    let EffectSpecification::Storage(StorageEffectSpecification::ControllerLifecycle {
        transition,
        transition_policy,
        ..
    }) = action.effect.specification()
    else {
        return Err(unsupported(action, "controller lifecycle boundary"));
    };
    let policy = world
        .fault_topology()
        .storage_policy_artifact(transition_policy)
        .and_then(|artifact| match &artifact.artifact {
            StoragePolicyArtifactKind::ControllerTransition(policy)
                if policy.transition == *transition =>
            {
                Some(policy)
            }
            _ => None,
        })
        .ok_or_else(|| StorageFaultResolutionError::PolicyReference {
            binding: action.binding.clone(),
            reference: transition_policy.clone(),
            expected: "matching controller_transition",
        })?;
    let failure_result = resolve_block_failure(world, &policy.failure_result).ok_or_else(|| {
        StorageFaultResolutionError::PolicyReference {
            binding: action.binding.clone(),
            reference: policy.failure_result.clone(),
            expected: "non-success block typed_result",
        }
    })?;
    Ok(ResolvedBlockControllerTransition {
        failure_result,
        unadmitted: match policy.unadmitted {
            StoragePolicyTransitionUnadmitted::Reject => BlockTransitionUnadmitted::Reject,
            StoragePolicyTransitionUnadmitted::WaitForRecovery => {
                BlockTransitionUnadmitted::WaitForRecovery
            }
        },
        queued: resolve_transition_pending(policy.queued),
        executing: resolve_transition_pending(policy.executing),
        resolved: resolve_transition_resolved(policy.resolved),
        completed_undelivered: resolve_transition_undelivered(policy.completed_undelivered),
        controller_buffer: resolve_transition_state(policy.controller_buffer),
        volatile_cache: resolve_transition_state(policy.volatile_cache),
        request_ids: match policy.request_ids {
            StoragePolicyTransitionRequestIds::PreserveMonotonic => {
                BlockTransportRequestIds::PreserveMonotonic
            }
            StoragePolicyTransitionRequestIds::NewEpochFromZero => {
                BlockTransportRequestIds::NewEpochFromZero
            }
        },
        duplicate_history: resolve_transition_state(policy.duplicate_history),
        topology: match policy.topology {
            StoragePolicyTransitionTopology::Preserve => BlockTransitionTopology::Preserve,
            StoragePolicyTransitionTopology::ReenumerateDeclared => {
                BlockTransitionTopology::ReenumerateDeclared
            }
        },
        recovery_nanos: policy.recovery_nanos.get(),
    })
}

/// Resolves every artifact referenced by one array-state action.
///
/// # Errors
///
/// Returns [`StorageFaultResolutionError`] when the action is not an array
/// transition, its array/logical/member device is absent, or any referenced
/// artifact has the wrong closed type.
pub fn resolve_storage_array_policy(
    world: &World,
    action: &ResolvedBindingAction,
) -> Result<ResolvedStorageArrayPolicy, StorageFaultResolutionError> {
    let EffectSpecification::Storage(StorageEffectSpecification::ArrayState {
        layout,
        member_path_state,
        selection_policy,
        rebuild_service,
        consistency_policy,
        failure_result,
    }) = action.effect.specification()
    else {
        return Err(unsupported(action, "array state boundary"));
    };
    let array = world
        .fault_topology()
        .storage_arrays
        .iter()
        .find(|array| array.id.as_str() == layout.as_str())
        .ok_or(StorageFaultResolutionError::UnsupportedTarget)?;
    let device_id = FaultObjectId::parse(array.device.as_str())
        .map_err(|_| StorageFaultResolutionError::UnsupportedTarget)?;
    let logical_device = storage_device_by_id(world, &device_id)
        .map(|(_, hash)| hash)
        .ok_or(StorageFaultResolutionError::UnsupportedTarget)?;
    let (member_states, path_states) = world
        .fault_topology()
        .storage_policy_artifact(member_path_state)
        .and_then(|artifact| match &artifact.artifact {
            StoragePolicyArtifactKind::ArrayState { members, paths } => Some((members, paths)),
            _ => None,
        })
        .ok_or_else(|| StorageFaultResolutionError::PolicyReference {
            binding: action.binding.clone(),
            reference: member_path_state.clone(),
            expected: "array_state",
        })?;
    let mut members = Vec::with_capacity(array.members.len());
    for member in &array.members {
        let member_id = FaultObjectId::parse(member.id.as_str())
            .map_err(|_| StorageFaultResolutionError::UnsupportedTarget)?;
        let online = member_states
            .iter()
            .find(|candidate| candidate.member == member_id)
            .map(|candidate| candidate.online)
            .ok_or(StorageFaultResolutionError::UnsupportedTarget)?;
        let member_device_id = FaultObjectId::parse(member.device.as_str())
            .map_err(|_| StorageFaultResolutionError::UnsupportedTarget)?;
        let device = storage_device_by_id(world, &member_device_id)
            .map(|(_, hash)| hash)
            .ok_or(StorageFaultResolutionError::UnsupportedTarget)?;
        members.push(ResolvedStorageArrayMember {
            member: member_id,
            device,
            ordinal: member.ordinal,
            online,
        });
    }
    let selection = array_selection(world, action, selection_policy)?;
    let rebuild = array_rebuild(world, action, rebuild_service)?;
    let consistency = array_consistency(world, action, consistency_policy)?;
    let failure_result = resolve_block_failure(world, failure_result).ok_or_else(|| {
        StorageFaultResolutionError::PolicyReference {
            binding: action.binding.clone(),
            reference: failure_result.clone(),
            expected: "non-success block typed_result",
        }
    })?;
    let online_paths = u16::try_from(path_states.iter().filter(|path| path.online).count())
        .map_err(|_| StorageFaultResolutionError::Overflow {
            binding: action.binding.clone(),
            field: "array_online_paths",
        })?;
    Ok(ResolvedStorageArrayPolicy {
        array: layout.clone(),
        logical_device,
        read_quorum: array.read_quorum,
        write_quorum: array.write_quorum,
        chunk_bytes: array.chunk_bytes,
        layout: array.layout,
        members,
        online_paths,
        selection,
        rebuild,
        consistency,
        failure_result,
    })
}

/// Resolves the complete baseline policy declared by one World storage array.
///
/// # Errors
///
/// Returns [`StorageFaultResolutionError`] when the array, logical device, a
/// member device, or any required baseline policy artifact is absent or has the
/// wrong closed type.
pub fn resolve_storage_array_baseline(
    world: &World,
    array_id: &FaultObjectId,
) -> Result<ResolvedStorageArrayPolicy, StorageFaultResolutionError> {
    let array = world
        .fault_topology()
        .storage_arrays
        .iter()
        .find(|array| array.id.as_str() == array_id.as_str())
        .ok_or(StorageFaultResolutionError::UnsupportedTarget)?;
    let logical_device_id = FaultObjectId::parse(array.device.as_str())
        .map_err(|_| StorageFaultResolutionError::UnsupportedTarget)?;
    let logical_device = storage_device_by_id(world, &logical_device_id)
        .map(|(_, hash)| hash)
        .ok_or(StorageFaultResolutionError::UnsupportedTarget)?;
    let (member_states, path_states) = world
        .fault_topology()
        .storage_policy_artifact(&array.member_path_state)
        .and_then(|artifact| match &artifact.artifact {
            StoragePolicyArtifactKind::ArrayState { members, paths } => Some((members, paths)),
            _ => None,
        })
        .ok_or(StorageFaultResolutionError::UnsupportedTarget)?;
    let mut members = Vec::with_capacity(array.members.len());
    for member in &array.members {
        let member_id = FaultObjectId::parse(member.id.as_str())
            .map_err(|_| StorageFaultResolutionError::UnsupportedTarget)?;
        let online = member_states
            .iter()
            .find(|candidate| candidate.member == member_id)
            .map(|candidate| candidate.online)
            .ok_or(StorageFaultResolutionError::UnsupportedTarget)?;
        let member_device_id = FaultObjectId::parse(member.device.as_str())
            .map_err(|_| StorageFaultResolutionError::UnsupportedTarget)?;
        let device = storage_device_by_id(world, &member_device_id)
            .map(|(_, hash)| hash)
            .ok_or(StorageFaultResolutionError::UnsupportedTarget)?;
        members.push(ResolvedStorageArrayMember {
            member: member_id,
            device,
            ordinal: member.ordinal,
            online,
        });
    }
    let selection = world
        .fault_topology()
        .storage_policy_artifact(&array.selection_policy)
        .and_then(|artifact| match artifact.artifact {
            StoragePolicyArtifactKind::ArraySelection(policy) => Some(policy),
            _ => None,
        })
        .ok_or(StorageFaultResolutionError::UnsupportedTarget)?;
    let rebuild = world
        .fault_topology()
        .storage_policy_artifact(&array.rebuild_service)
        .and_then(|artifact| match &artifact.artifact {
            StoragePolicyArtifactKind::Rebuild(policy) => Some(policy.clone()),
            _ => None,
        })
        .ok_or(StorageFaultResolutionError::UnsupportedTarget)?;
    let consistency = world
        .fault_topology()
        .storage_policy_artifact(&array.consistency_policy)
        .and_then(|artifact| match artifact.artifact {
            StoragePolicyArtifactKind::ArrayConsistency(policy) => Some(policy),
            _ => None,
        })
        .ok_or(StorageFaultResolutionError::UnsupportedTarget)?;
    let failure_result = resolve_block_failure(world, &array.failure_result)
        .ok_or(StorageFaultResolutionError::UnsupportedTarget)?;
    let online_paths = u16::try_from(path_states.iter().filter(|path| path.online).count())
        .map_err(|_| StorageFaultResolutionError::UnsupportedTarget)?;
    Ok(ResolvedStorageArrayPolicy {
        array: array_id.clone(),
        logical_device,
        read_quorum: array.read_quorum,
        write_quorum: array.write_quorum,
        chunk_bytes: array.chunk_bytes,
        layout: array.layout,
        members,
        online_paths,
        selection,
        rebuild,
        consistency,
        failure_result,
    })
}

fn array_selection(
    world: &World,
    action: &ResolvedBindingAction,
    reference: &FaultObjectId,
) -> Result<StoragePolicyArraySelection, StorageFaultResolutionError> {
    world
        .fault_topology()
        .storage_policy_artifact(reference)
        .and_then(|artifact| match artifact.artifact {
            StoragePolicyArtifactKind::ArraySelection(policy) => Some(policy),
            _ => None,
        })
        .ok_or_else(|| StorageFaultResolutionError::PolicyReference {
            binding: action.binding.clone(),
            reference: reference.clone(),
            expected: "array_selection",
        })
}

fn array_rebuild(
    world: &World,
    action: &ResolvedBindingAction,
    reference: &FaultObjectId,
) -> Result<StoragePolicyRebuild, StorageFaultResolutionError> {
    world
        .fault_topology()
        .storage_policy_artifact(reference)
        .and_then(|artifact| match &artifact.artifact {
            StoragePolicyArtifactKind::Rebuild(policy) => Some(policy.clone()),
            _ => None,
        })
        .ok_or_else(|| StorageFaultResolutionError::PolicyReference {
            binding: action.binding.clone(),
            reference: reference.clone(),
            expected: "rebuild",
        })
}

fn array_consistency(
    world: &World,
    action: &ResolvedBindingAction,
    reference: &FaultObjectId,
) -> Result<StoragePolicyArrayConsistency, StorageFaultResolutionError> {
    world
        .fault_topology()
        .storage_policy_artifact(reference)
        .and_then(|artifact| match artifact.artifact {
            StoragePolicyArtifactKind::ArrayConsistency(policy) => Some(policy),
            _ => None,
        })
        .ok_or_else(|| StorageFaultResolutionError::PolicyReference {
            binding: action.binding.clone(),
            reference: reference.clone(),
            expected: "array_consistency",
        })
}

/// Resolves an optional typed failure for one exact array rebuild chunk.
///
/// Only active `storage.operation_failure` actions whose operation set contains
/// `storage_rebuild` are accepted. Probability selection uses the ordinary
/// deterministic storage action key over the exact physical bytes.
///
/// # Errors
///
/// Returns [`StorageFaultResolutionError`] for mismatched action identity,
/// unsupported effects, conflicting failures, or invalid typed results.
pub fn resolve_storage_array_rebuild_failure<'a>(
    world: &World,
    opportunity: &FaultOpportunity,
    context: StorageFaultResolutionContext,
    rebuild: &crucible_device::block::BlockArrayRebuildOpportunity,
    actions: impl IntoIterator<Item = &'a ResolvedBindingAction>,
) -> Result<Option<BlockFaultResult>, StorageFaultResolutionError> {
    if opportunity.operation() != FaultOperation::StorageRebuild
        || opportunity.phase() != FaultPhase::Persist
        || opportunity.sequence() != rebuild.sequence
    {
        return Err(StorageFaultResolutionError::OpportunityMismatch);
    }
    let request = BlockRequest::write(
        u32::try_from(rebuild.sequence).unwrap_or(u32::MAX),
        rebuild.start_byte,
        rebuild.bytes.clone(),
    );
    let mut selected = None;
    for action in actions {
        validate_action_identity(action, opportunity)?;
        if action.target != *opportunity.target() {
            return Err(StorageFaultResolutionError::TargetMismatch {
                binding: action.binding.clone(),
            });
        }
        if action.kind == BindingActionKind::RemovePersistent
            || matches!(
                action.mapping_output.as_ref(),
                ResolvedMappingOutput::Activation { active: false }
                    | ResolvedMappingOutput::Hazard { fired: false, .. }
            )
        {
            continue;
        }
        let EffectSpecification::Storage(StorageEffectSpecification::OperationFailure {
            operations,
            probability,
            status,
        }) = action.effect.specification()
        else {
            return Err(unsupported(action, "array rebuild operation failure"));
        };
        if operations
            .as_slice()
            .binary_search(&FaultOperation::StorageRebuild)
            .is_err()
            || !probability_applies(context, action, &request, probability.get())?
        {
            continue;
        }
        require_block_result(world, status, false, &action.binding)?;
        let result = resolve_block_failure(world, status).ok_or_else(|| {
            StorageFaultResolutionError::PolicyReference {
                binding: action.binding.clone(),
                reference: status.clone(),
                expected: "non-success block typed_result",
            }
        })?;
        if selected.replace(result).is_some() {
            return Err(StorageFaultResolutionError::InvalidDirective {
                binding: action.binding.clone(),
                reason: String::from("multiple array rebuild failures are active"),
            });
        }
    }
    Ok(selected)
}

/// Resolves the active storage-service constraints shared by array rebuild.
///
/// Non-service actions are ignored so a caller may pass the complete active
/// action set for the array member. Service policies with
/// `rebuild_shares_service = false` remain foreground-only.
///
/// # Errors
///
/// Returns [`StorageFaultResolutionError`] for mismatched target/action
/// identity, missing or wrongly typed service policy references, invalid
/// mapping outputs, or zero/out-of-range mapped limits.
pub fn resolve_storage_array_rebuild_service<'a>(
    world: &World,
    actions: impl IntoIterator<Item = &'a ResolvedBindingAction>,
) -> Result<Option<ResolvedStorageRebuildService>, StorageFaultResolutionError> {
    let mut resolved: Option<ResolvedStorageRebuildService> = None;
    for action in actions {
        let EffectSpecification::Storage(StorageEffectSpecification::Service {
            bytes_per_second,
            iops,
            queue_depth,
            service_policy,
        }) = action.effect.specification()
        else {
            continue;
        };
        if action.kind == BindingActionKind::RemovePersistent
            || action.phase != FaultPhase::Queue
            || action.effect.lifetime() == EffectLifetime::Opportunity
        {
            return Err(StorageFaultResolutionError::ActionIdentity {
                binding: action.binding.clone(),
            });
        }
        if matches!(
            action.mapping_output.as_ref(),
            ResolvedMappingOutput::Activation { active: false }
                | ResolvedMappingOutput::Hazard { fired: false, .. }
        ) {
            continue;
        }
        let policy = storage_policy(
            world,
            service_policy,
            &action.binding,
            "service",
            |artifact| match artifact {
                StoragePolicyArtifactKind::Service(policy) => Some(policy.clone()),
                _ => None,
            },
        )?;
        if !policy.rebuild_shares_service {
            continue;
        }
        let mapped = match action.mapping_output.as_ref() {
            ResolvedMappingOutput::Parameter { parameter, .. } => Some(*parameter),
            _ => None,
        };
        let rate = |parameter: MappedEffectParameter, default: u64| {
            if mapped == Some(parameter) {
                mapped_u64(action, parameter)?.ok_or_else(|| {
                    StorageFaultResolutionError::MappingOutput {
                        binding: action.binding.clone(),
                        expected: parameter,
                    }
                })
            } else {
                Ok(default)
            }
        };
        let bytes_per_second = rate(
            MappedEffectParameter::BytesPerSecond,
            bytes_per_second.get(),
        )?;
        let operations_per_second = match iops {
            Some(value) => Some(rate(
                MappedEffectParameter::OperationsPerSecond,
                value.get(),
            )?),
            None if mapped == Some(MappedEffectParameter::OperationsPerSecond) => {
                Some(rate(MappedEffectParameter::OperationsPerSecond, u64::MAX)?)
            }
            None => None,
        };
        let queue_depth = u32::try_from(rate(
            MappedEffectParameter::UnsignedCount,
            u64::from(queue_depth.get()),
        )?)
        .map_err(|_| StorageFaultResolutionError::InvalidDirective {
            binding: action.binding.clone(),
            reason: String::from("shared rebuild service queue depth exceeds u32"),
        })?;
        if bytes_per_second == 0 || operations_per_second == Some(0) || queue_depth == 0 {
            return Err(StorageFaultResolutionError::InvalidDirective {
                binding: action.binding.clone(),
                reason: String::from("shared rebuild service limit is zero"),
            });
        }
        let next = ResolvedStorageRebuildService {
            bytes_per_second,
            operations_per_second,
            queue_depth,
        };
        resolved = Some(match resolved {
            None => next,
            Some(current) => ResolvedStorageRebuildService {
                bytes_per_second: current.bytes_per_second.min(next.bytes_per_second),
                operations_per_second: match (
                    current.operations_per_second,
                    next.operations_per_second,
                ) {
                    (Some(left), Some(right)) => Some(left.min(right)),
                    (Some(value), None) | (None, Some(value)) => Some(value),
                    (None, None) => None,
                },
                queue_depth: current.queue_depth.min(next.queue_depth),
            },
        });
    }
    Ok(resolved)
}
