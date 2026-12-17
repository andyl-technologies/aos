//! Per-request block fault directive resolution and phase merging.

use super::*;

/// Resolves committed host actions for one exact live block request.
///
/// The caller supplies actions already matched to `target` and the request's
/// exact opportunity. Contributions are sorted by effect kind, binding ID, and
/// transition sequence before composition so caller iteration order cannot
/// affect the result. `request_sequence` must be the monotone adapter sequence
/// pinned with this request, not the reusable guest request ID.
/// `read_source` inspects controller-visible bytes from the authoritative live
/// device selected by a misdirected-read action and is never called otherwise.
///
/// # Errors
///
/// Returns [`StorageFaultResolutionError`] when an action targets another
/// device, is a removal action, carries a non-storage effect, references a
/// missing or wrong-shaped World artifact, overflows a checked sum, or selects
/// storage semantics that have no complete live implementation.
// crucible-lint: allow rust-allow -- storage resolution authenticates independent world, request, phase, coordinate, sequence, and action inputs.
#[allow(
    clippy::too_many_arguments,
    reason = "storage resolution authenticates independent world, request, phase, coordinate, sequence, and action inputs"
)]
pub fn resolve_block_fault_directive<'a>(
    world: &World,
    target: &ResolvedFaultTarget,
    request: &BlockRequest,
    request_sequence: u64,
    opportunity: &FaultOpportunity,
    context: StorageFaultResolutionContext,
    // crucible-lint: allow stringly-error -- device-specific read diagnostics are folded immediately into typed storage-resolution errors.
    read_source: &mut dyn FnMut(ContentHash, u64, u32) -> Result<Vec<u8>, String>,
    actions: impl IntoIterator<Item = &'a ResolvedBindingAction>,
) -> Result<ResolvedBlockFaultDirective, StorageFaultResolutionError> {
    let capacity = target_capacity(world, target)?;
    resolve_block_fault_directive_with_capacity(
        world,
        target,
        request,
        request_sequence,
        opportunity,
        capacity,
        context,
        read_source,
        actions,
    )
}

/// Merges one independently evaluated request phase into an accumulated directive.
///
/// Each `phase` must have been resolved from its own authenticated
/// [`FaultOpportunity`]. The merge copies only fields owned by that phase, so a
/// fault-free baseline from a later phase cannot erase an earlier decision.
/// Resolve- and deliver-phase latency contributions compose by checked sum.
///
/// # Errors
///
/// Returns [`StorageFaultResolutionError::OpportunityMismatch`] when request
/// identity differs, [`StorageFaultResolutionError::PhaseMergeOverflow`] when
/// latency composition exceeds `u64`, or
/// [`StorageFaultResolutionError::PhaseMergeConflict`] when independently
/// sampled phases both retain the same completion.
pub fn merge_block_fault_phase_directive(
    accumulated: &mut ResolvedBlockFaultDirective,
    phase: FaultPhase,
    partial: ResolvedBlockFaultDirective,
) -> Result<(), StorageFaultResolutionError> {
    if accumulated.request_sequence != partial.request_sequence
        || accumulated.operation != partial.operation
        || accumulated.offset != partial.offset
        || accumulated.count != partial.count
        || accumulated.request_digest != partial.request_digest
    {
        return Err(StorageFaultResolutionError::OpportunityMismatch);
    }
    match phase {
        FaultPhase::Admit | FaultPhase::Produce => {
            accumulated.availability = partial.availability;
            accumulated.reported_capacity_bytes = partial.reported_capacity_bytes;
        }
        FaultPhase::Queue => {
            accumulated.service_rules = partial.service_rules;
        }
        FaultPhase::Resolve => {
            accumulated.additional_latency_nanos = accumulated
                .additional_latency_nanos
                .checked_add(partial.additional_latency_nanos)
                .ok_or(StorageFaultResolutionError::PhaseMergeOverflow {
                    field: "additional_latency_nanos",
                })?;
            accumulated.execution_ticks = partial.execution_ticks;
            accumulated.error_result = partial.error_result;
            accumulated.retain_completion = partial.retain_completion;
            accumulated.retention_timeout_response = partial.retention_timeout_response;
            accumulated.retention_timeout_ticks = partial.retention_timeout_ticks;
            accumulated.retention_recovery_event = partial.retention_recovery_event;
            accumulated.retention_recovery_after_ticks = partial.retention_recovery_after_ticks;
            accumulated.retention_recovery_after_sequence =
                partial.retention_recovery_after_sequence;
            accumulated.read_transforms = partial.read_transforms;
            accumulated.media_rules.extend(partial.media_rules);
        }
        FaultPhase::Persist => {
            accumulated.execution_ticks = partial.execution_ticks;
            accumulated.write_disposition = partial.write_disposition;
            accumulated.flush_disposition = partial.flush_disposition;
            if partial.retain_completion {
                if accumulated.retain_completion {
                    return Err(StorageFaultResolutionError::PhaseMergeConflict {
                        field: "completion retention",
                    });
                }
                accumulated.retain_completion = true;
                accumulated.retention_timeout_response = partial.retention_timeout_response;
                accumulated.retention_timeout_ticks = partial.retention_timeout_ticks;
                accumulated.retention_recovery_event = partial.retention_recovery_event;
                accumulated.retention_recovery_after_ticks = partial.retention_recovery_after_ticks;
                accumulated.retention_recovery_after_sequence =
                    partial.retention_recovery_after_sequence;
            }
            accumulated.cache_policy = partial.cache_policy;
            accumulated.persistence_transforms = partial.persistence_transforms;
            accumulated.persistence_media_rules = partial.persistence_media_rules;
            accumulated.persistence_admitted_ticks = partial.persistence_admitted_ticks;
            accumulated.media_rules.extend(partial.media_rules);
        }
        FaultPhase::Deliver => {
            accumulated.additional_latency_nanos = accumulated
                .additional_latency_nanos
                .checked_add(partial.additional_latency_nanos)
                .ok_or(StorageFaultResolutionError::PhaseMergeOverflow {
                    field: "additional_latency_nanos",
                })?;
            accumulated.duplicate_completions = partial.duplicate_completions;
        }
        FaultPhase::Visibility
        | FaultPhase::Transition
        | FaultPhase::Boundary
        | FaultPhase::Run
        | FaultPhase::BeforeInstruction
        | FaultPhase::AfterInstruction
        | FaultPhase::BeforeRead
        | FaultPhase::AfterRead
        | FaultPhase::BeforeWrite
        | FaultPhase::AfterWrite
        | FaultPhase::Fetch
        | FaultPhase::Load
        | FaultPhase::Store
        | FaultPhase::DmaRead
        | FaultPhase::DmaWrite
        | FaultPhase::PageTableWalk
        | FaultPhase::Refresh
        | FaultPhase::Raise
        | FaultPhase::Route
        | FaultPhase::Acknowledge
        | FaultPhase::InterruptDeliver
        | FaultPhase::Return
        | FaultPhase::ClockRead
        | FaultPhase::Arm
        | FaultPhase::Fire
        | FaultPhase::Synchronize
        | FaultPhase::SourceSwitch
        | FaultPhase::Submit
        | FaultPhase::Execute
        | FaultPhase::Complete
        | FaultPhase::AcceleratorMemoryAccess => {
            return Err(StorageFaultResolutionError::OpportunityMismatch);
        }
    }
    accumulated.media_rules.sort_by_key(|rule| rule.contributor);
    Ok(())
}

// crucible-lint: allow rust-allow -- exact storage resolution keeps independently typed world, target, request, time, and evidence inputs explicit.
#[allow(
    clippy::too_many_arguments,
    reason = "exact storage resolution keeps independently typed world, target, request, time, and evidence inputs explicit"
)]
pub(super) fn resolve_block_fault_directive_with_capacity<'a>(
    world: &World,
    target: &ResolvedFaultTarget,
    request: &BlockRequest,
    request_sequence: u64,
    opportunity: &FaultOpportunity,
    capacity: u64,
    context: StorageFaultResolutionContext,
    // crucible-lint: allow stringly-error -- device-specific read diagnostics are folded immediately into typed storage-resolution errors.
    read_source: &mut dyn FnMut(ContentHash, u64, u32) -> Result<Vec<u8>, String>,
    actions: impl IntoIterator<Item = &'a ResolvedBindingAction>,
) -> Result<ResolvedBlockFaultDirective, StorageFaultResolutionError> {
    validate_request_opportunity(target, request, request_sequence, opportunity)?;
    let mut directive = ResolvedBlockFaultDirective::fault_free(request, capacity);
    directive.request_sequence = request_sequence;
    directive.execution_ticks = opportunity.coordinate().virtual_ticks;
    let mut actions = actions.into_iter().collect::<Vec<_>>();
    actions.sort_by(|left, right| {
        left.effect
            .kind()
            .cmp(&right.effect.kind())
            .then_with(|| left.binding.cmp(&right.binding))
            .then_with(|| left.transition_sequence.cmp(&right.transition_sequence))
    });
    for action in actions {
        if action.target != *target {
            return Err(StorageFaultResolutionError::TargetMismatch {
                binding: action.binding.clone(),
            });
        }
        validate_action_identity(action, opportunity)?;
        if action.kind == BindingActionKind::RemovePersistent {
            return Err(StorageFaultResolutionError::RemovalAction {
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
        let EffectSpecification::Storage(effect) = action.effect.specification() else {
            return Err(StorageFaultResolutionError::NonStorageAction {
                binding: action.binding.clone(),
            });
        };
        apply_effect(
            world,
            request,
            context,
            read_source,
            action,
            effect,
            &mut directive,
        )?;
    }
    directive
        .persistence_media_rules
        .sort_by_key(|rule| rule.contributor);
    directive.service_rules.sort_by_key(|rule| rule.contributor);
    Ok(directive)
}

fn apply_effect(
    world: &World,
    request: &BlockRequest,
    context: StorageFaultResolutionContext,
    // crucible-lint: allow stringly-error -- device-specific read diagnostics are folded immediately into typed storage-resolution errors.
    read_source: &mut dyn FnMut(ContentHash, u64, u32) -> Result<Vec<u8>, String>,
    action: &ResolvedBindingAction,
    effect: &StorageEffectSpecification,
    directive: &mut ResolvedBlockFaultDirective,
) -> Result<(), StorageFaultResolutionError> {
    match effect {
        StorageEffectSpecification::Availability { state, .. } => {
            let incoming = match state {
                StorageAvailabilityState::Online => BlockFaultAvailability::Online,
                StorageAvailabilityState::Offline => BlockFaultAvailability::Offline,
                StorageAvailabilityState::ReadOnly => BlockFaultAvailability::ReadOnly,
                StorageAvailabilityState::Degraded => BlockFaultAvailability::Degraded,
            };
            directive.availability = availability_max(directive.availability, incoming);
        }
        StorageEffectSpecification::ReportedCapacity { length_bytes, .. } => {
            let length_bytes = mapped_u64(action, MappedEffectParameter::UnsignedCount)?
                .unwrap_or(length_bytes.get());
            directive.reported_capacity_bytes = directive.reported_capacity_bytes.min(length_bytes);
        }
        StorageEffectSpecification::Service {
            bytes_per_second,
            iops,
            queue_depth,
            service_policy,
        } => {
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
            let mapped = match action.mapping_output.as_ref() {
                ResolvedMappingOutput::Parameter { parameter, value } => Some((*parameter, value)),
                _ => None,
            };
            let mapped_rate = |parameter: MappedEffectParameter, default: u64| {
                mapped
                    .filter(|(actual, _)| *actual == parameter)
                    .map_or(Ok(default), |_| {
                        mapped_u64(action, parameter)?.ok_or_else(|| {
                            StorageFaultResolutionError::MappingOutput {
                                binding: action.binding.clone(),
                                expected: parameter,
                            }
                        })
                    })
            };
            let bytes_per_second = mapped_rate(
                MappedEffectParameter::BytesPerSecond,
                bytes_per_second.get(),
            )?;
            let iops = match iops {
                Some(default) => Some(mapped_rate(
                    MappedEffectParameter::OperationsPerSecond,
                    default.get(),
                )?),
                None if mapped.is_some_and(|(parameter, _)| {
                    parameter == MappedEffectParameter::OperationsPerSecond
                }) =>
                {
                    Some(mapped_rate(MappedEffectParameter::OperationsPerSecond, 0)?)
                }
                None => None,
            };
            let queue_depth = mapped_rate(
                MappedEffectParameter::UnsignedCount,
                u64::from(queue_depth.get()),
            )?;
            let queue_depth = u32::try_from(queue_depth).map_err(|_error| {
                StorageFaultResolutionError::InvalidDirective {
                    binding: action.binding.clone(),
                    reason: String::from("storage service queue depth exceeds u32"),
                }
            })?;
            let classes = resolve_service_classes(policy.classes)?;
            directive.service_rules.push(ResolvedBlockServiceRule {
                contributor: action.id().bytes,
                bytes_per_second,
                iops,
                queue_depth,
                discipline: match policy.discipline {
                    StoragePolicyQueueDiscipline::Fifo => BlockServiceDiscipline::Fifo,
                    StoragePolicyQueueDiscipline::StrictPriority => {
                        BlockServiceDiscipline::StrictPriority
                    }
                    StoragePolicyQueueDiscipline::WeightedRoundRobin => {
                        BlockServiceDiscipline::WeightedRoundRobin
                    }
                },
                classes,
                rebuild_shares_service: policy.rebuild_shares_service,
            });
        }
        StorageEffectSpecification::Latency {
            operations,
            extra_nanos,
            jitter_nanos,
        } if operation_selected(operations.as_slice(), request.op) => {
            if !probability_applies(context, action, request, 1_000_000)? {
                return Ok(());
            }
            let delay = if matches!(
                action.mapping_output.as_ref(),
                ResolvedMappingOutput::Parameter {
                    parameter: MappedEffectParameter::Probability,
                    ..
                }
            ) {
                *extra_nanos
            } else {
                mapped_u64(action, MappedEffectParameter::DurationNanos)?.unwrap_or(*extra_nanos)
            };
            let jitter = keyed_inclusive(
                context,
                action,
                request,
                b"storage.latency.jitter.v1",
                *jitter_nanos,
            );
            directive.additional_latency_nanos = directive
                .additional_latency_nanos
                .checked_add(delay)
                .and_then(|delay| delay.checked_add(jitter))
                .ok_or_else(|| StorageFaultResolutionError::Overflow {
                    binding: action.binding.clone(),
                    field: "additional_latency_nanos",
                })?;
        }
        StorageEffectSpecification::OperationFailure {
            operations,
            probability,
            status,
        } if operation_selected(operations.as_slice(), request.op) => {
            if !probability_applies(context, action, request, probability.get())? {
                return Ok(());
            }
            require_block_result(world, status, false, &action.binding)?;
            directive.error_result =
                Some(resolve_block_failure(world, status).ok_or_else(|| {
                    StorageFaultResolutionError::PolicyReference {
                        binding: action.binding.clone(),
                        reference: status.clone(),
                        expected: "non-success block typed_result",
                    }
                })?);
        }
        StorageEffectSpecification::StallTimeout {
            stall_nanos,
            recovery_event,
            timeout_result,
        } => {
            require_block_result(world, timeout_result, false, &action.binding)?;
            let stall_nanos = mapped_u64(action, MappedEffectParameter::DurationNanos)?
                .unwrap_or(stall_nanos.get());
            let timeout = resolve_block_failure(world, timeout_result).ok_or_else(|| {
                StorageFaultResolutionError::PolicyReference {
                    binding: action.binding.clone(),
                    reference: timeout_result.clone(),
                    expected: "non-success block typed_result",
                }
            })?;
            if let Some(recovery_event) = recovery_event {
                let stall_ticks = stall_nanos
                    .checked_mul(crucible_qemu_shmem::TICKS_PER_NS)
                    .ok_or_else(|| StorageFaultResolutionError::Overflow {
                        binding: action.binding.clone(),
                        field: "retention_timeout_ticks",
                    })?;
                directive.retain_completion = true;
                directive.retention_timeout_response =
                    Some(BlockResponse::error_for(request.identity(), timeout));
                directive.retention_timeout_ticks = Some(
                    action
                        .coordinate
                        .virtual_ticks
                        .checked_add(stall_ticks)
                        .ok_or_else(|| StorageFaultResolutionError::Overflow {
                            binding: action.binding.clone(),
                            field: "retention_timeout_ticks",
                        })?,
                );
                directive.retention_recovery_event =
                    Some(storage_recovery_event_key(recovery_event));
                directive.retention_recovery_after_ticks = Some(action.coordinate.virtual_ticks);
            } else {
                directive.error_result = Some(timeout);
                directive.additional_latency_nanos = directive
                    .additional_latency_nanos
                    .checked_add(stall_nanos)
                    .ok_or_else(|| StorageFaultResolutionError::Overflow {
                        binding: action.binding.clone(),
                        field: "additional_latency_nanos",
                    })?;
            }
        }
        StorageEffectSpecification::DuplicateCompletion {
            copies,
            gap_nanos,
            protocol_policy,
        } => {
            if !probability_applies(context, action, request, 1_000_000)? {
                return Ok(());
            }
            let copies = if matches!(
                action.mapping_output.as_ref(),
                ResolvedMappingOutput::Parameter {
                    parameter: MappedEffectParameter::Probability,
                    ..
                }
            ) {
                u64::from(copies.get())
            } else {
                mapped_u64(action, MappedEffectParameter::UnsignedCount)?
                    .unwrap_or(u64::from(copies.get()))
            };
            let copies = u32::try_from(copies).map_err(|_error| {
                StorageFaultResolutionError::InvalidDirective {
                    binding: action.binding.clone(),
                    reason: String::from("duplicate count exceeds the block transport width"),
                }
            })?;
            let policy = world
                .fault_topology()
                .storage_policy_artifact(protocol_policy)
                .and_then(|artifact| match &artifact.artifact {
                    StoragePolicyArtifactKind::DuplicateCompletion(policy) => Some(policy),
                    _ => None,
                })
                .ok_or_else(|| StorageFaultResolutionError::PolicyReference {
                    binding: action.binding.clone(),
                    reference: protocol_policy.clone(),
                    expected: "duplicate_completion",
                })?;
            let policy = match policy {
                StoragePolicyDuplicateCompletion::Ignore => BlockDuplicatePolicy::Ignore,
                StoragePolicyDuplicateCompletion::ProtocolError { result } => {
                    require_block_result(world, result, false, &action.binding)?;
                    BlockDuplicatePolicy::ProtocolError(BlockResponse::error_for(
                        request.identity(),
                        resolve_block_failure(world, result).ok_or_else(|| {
                            StorageFaultResolutionError::PolicyReference {
                                binding: action.binding.clone(),
                                reference: result.clone(),
                                expected: "non-success block typed_result",
                            }
                        })?,
                    ))
                }
                StoragePolicyDuplicateCompletion::Reset { transition_policy } => {
                    let transition = world
                        .fault_topology()
                        .storage_policy_artifact(transition_policy)
                        .and_then(|artifact| match &artifact.artifact {
                            StoragePolicyArtifactKind::ControllerTransition(policy) => Some(policy),
                            _ => None,
                        })
                        .ok_or_else(|| StorageFaultResolutionError::PolicyReference {
                            binding: action.binding.clone(),
                            reference: transition_policy.clone(),
                            expected: "controller_transition",
                        })?;
                    let failure_result = resolve_block_failure(world, &transition.failure_result)
                        .ok_or_else(|| {
                        StorageFaultResolutionError::PolicyReference {
                            binding: action.binding.clone(),
                            reference: transition.failure_result.clone(),
                            expected: "non-success block typed_result",
                        }
                    })?;
                    BlockDuplicatePolicy::Reset(ResolvedBlockControllerTransition {
                        failure_result,
                        unadmitted: match transition.unadmitted {
                            StoragePolicyTransitionUnadmitted::Reject => {
                                BlockTransitionUnadmitted::Reject
                            }
                            StoragePolicyTransitionUnadmitted::WaitForRecovery => {
                                BlockTransitionUnadmitted::WaitForRecovery
                            }
                        },
                        queued: resolve_transition_pending(transition.queued),
                        executing: resolve_transition_pending(transition.executing),
                        resolved: resolve_transition_resolved(transition.resolved),
                        completed_undelivered: resolve_transition_undelivered(
                            transition.completed_undelivered,
                        ),
                        controller_buffer: resolve_transition_state(transition.controller_buffer),
                        volatile_cache: resolve_transition_state(transition.volatile_cache),
                        request_ids: match transition.request_ids {
                            StoragePolicyTransitionRequestIds::PreserveMonotonic => {
                                BlockTransportRequestIds::PreserveMonotonic
                            }
                            StoragePolicyTransitionRequestIds::NewEpochFromZero => {
                                BlockTransportRequestIds::NewEpochFromZero
                            }
                        },
                        duplicate_history: resolve_transition_state(transition.duplicate_history),
                        topology: match transition.topology {
                            StoragePolicyTransitionTopology::Preserve => {
                                BlockTransitionTopology::Preserve
                            }
                            StoragePolicyTransitionTopology::ReenumerateDeclared => {
                                BlockTransitionTopology::ReenumerateDeclared
                            }
                        },
                        recovery_nanos: transition.recovery_nanos.get(),
                    })
                }
            };
            directive
                .append_duplicate_completions(request.request_id, copies, *gap_nanos, policy)
                .map_err(|error| StorageFaultResolutionError::InvalidDirective {
                    binding: action.binding.clone(),
                    reason: error.to_string(),
                })?;
        }
        StorageEffectSpecification::ReadTransform { mutation } if request.op == BlockOp::Read => {
            match mutation {
                StorageReadMutation::BitFlip { range, mask } => {
                    directive
                        .read_transforms
                        .push(BlockFaultReadTransform::Xor {
                            offset: range.start(),
                            mask: mask.decode(),
                        });
                }
                StorageReadMutation::Stale { version } => {
                    let bytes = world
                        .fault_topology()
                        .storage_policy_artifact(version)
                        .and_then(|artifact| match &artifact.artifact {
                            StoragePolicyArtifactKind::Bytes { bytes } => Some(bytes),
                            _ => None,
                        })
                        .ok_or_else(|| StorageFaultResolutionError::PolicyReference {
                            binding: action.binding.clone(),
                            reference: version.clone(),
                            expected: "bytes",
                        })?;
                    let count = usize::try_from(request.count).map_err(|_error| {
                        StorageFaultResolutionError::Overflow {
                            binding: action.binding.clone(),
                            field: "read count",
                        }
                    })?;
                    let replacement = bytes.get(..count).ok_or_else(|| {
                        StorageFaultResolutionError::PolicyReference {
                            binding: action.binding.clone(),
                            reference: version.clone(),
                            expected: "bytes covering the complete read",
                        }
                    })?;
                    directive
                        .read_transforms
                        .push(BlockFaultReadTransform::Replace {
                            bytes: replacement.to_vec(),
                        });
                }
                StorageReadMutation::Misdirected {
                    source_device,
                    source_range,
                } => {
                    if u64::from(request.count) > source_range.length() {
                        return Err(StorageFaultResolutionError::InvalidDirective {
                            binding: action.binding.clone(),
                            reason: String::from(
                                "misdirected read exceeds the declared source window",
                            ),
                        });
                    }
                    let (source, source_hash) = storage_device_by_id(world, source_device)
                        .ok_or_else(|| StorageFaultResolutionError::PolicyReference {
                            binding: action.binding.clone(),
                            reference: source_device.clone(),
                            expected: "declared live block device",
                        })?;
                    let source_end = source_range
                        .start()
                        .checked_add(u64::from(request.count))
                        .ok_or_else(|| StorageFaultResolutionError::Overflow {
                            binding: action.binding.clone(),
                            field: "misdirected read source end",
                        })?;
                    if source_end > source.persistence.length_bytes {
                        return Err(StorageFaultResolutionError::InvalidDirective {
                            binding: action.binding.clone(),
                            reason: String::from(
                                "misdirected read exceeds the source device capacity",
                            ),
                        });
                    }
                    let bytes = read_source(source_hash, source_range.start(), request.count)
                        .map_err(|reason| StorageFaultResolutionError::InvalidDirective {
                            binding: action.binding.clone(),
                            reason: format!("read misdirected source bytes: {reason}"),
                        })?;
                    if bytes.len() != request.count as usize {
                        return Err(StorageFaultResolutionError::InvalidDirective {
                            binding: action.binding.clone(),
                            reason: String::from(
                                "misdirected source returned a non-exact byte count",
                            ),
                        });
                    }
                    directive
                        .read_transforms
                        .push(BlockFaultReadTransform::Replace { bytes });
                }
            }
        }
        StorageEffectSpecification::WriteDisposition {
            disposition,
            acknowledged_status,
        } if request.op == BlockOp::Write => {
            require_block_result(world, acknowledged_status, true, &action.binding)?;
            directive.write_disposition =
                resolve_write_disposition(world, context, action, request, disposition)?;
        }
        StorageEffectSpecification::PersistenceOrder {
            ordering_group,
            ordering_rule,
        } if request.op == BlockOp::Write => {
            let policy = world
                .fault_topology()
                .storage_policy_artifact(ordering_rule)
                .and_then(|artifact| match &artifact.artifact {
                    StoragePolicyArtifactKind::Persistence(policy) => Some(policy),
                    _ => None,
                })
                .ok_or_else(|| StorageFaultResolutionError::PolicyReference {
                    binding: action.binding.clone(),
                    reference: ordering_rule.clone(),
                    expected: "persistence",
                })?;
            if !directive.persistence_transforms.is_empty()
                && directive.persistence_admitted_ticks != action.coordinate.virtual_ticks
            {
                return Err(StorageFaultResolutionError::InvalidDirective {
                    binding: action.binding.clone(),
                    reason: String::from(
                        "composed persistence transformations disagree on admission time",
                    ),
                });
            }
            directive.persistence_admitted_ticks = action.coordinate.virtual_ticks;
            directive
                .persistence_transforms
                .push(ResolvedBlockPersistenceTransform {
                    contributor: action.id().bytes,
                    ordering_group: *blake3::hash(ordering_group.as_str().as_bytes()).as_bytes(),
                    ordering: match policy.ordering {
                        StoragePolicyPersistenceOrdering::Preserve => {
                            BlockPersistenceOrdering::Preserve
                        }
                        StoragePolicyPersistenceOrdering::ReverseReady => {
                            BlockPersistenceOrdering::ReverseReady
                        }
                        StoragePolicyPersistenceOrdering::DescendingRange => {
                            BlockPersistenceOrdering::DescendingRange
                        }
                        StoragePolicyPersistenceOrdering::KeyedPermutation => {
                            BlockPersistenceOrdering::KeyedPermutation
                        }
                    },
                    delay_nanos: policy.delay_nanos,
                    preserve_barriers: policy.preserve_barriers,
                });
        }
        StorageEffectSpecification::VolatileCache {
            capacity_bytes,
            cache_policy,
            ..
        } if request.op == BlockOp::Write => {
            if directive.cache_policy.is_some() {
                return Err(StorageFaultResolutionError::InvalidDirective {
                    binding: action.binding.clone(),
                    reason: String::from("multiple volatile-cache policies conflict"),
                });
            }
            let policy = world
                .fault_topology()
                .storage_policy_artifact(cache_policy)
                .and_then(|artifact| match &artifact.artifact {
                    StoragePolicyArtifactKind::Cache(policy) => Some(policy),
                    _ => None,
                })
                .ok_or_else(|| StorageFaultResolutionError::PolicyReference {
                    binding: action.binding.clone(),
                    reference: cache_policy.clone(),
                    expected: "cache",
                })?;
            let dirty_eviction = match &policy.dirty_eviction {
                StoragePolicyDirtyEviction::Persist => BlockFaultDirtyEviction::Persist,
                StoragePolicyDirtyEviction::Fail { result } => {
                    require_block_result(world, result, false, &action.binding)?;
                    BlockFaultDirtyEviction::Fail(resolve_block_failure(world, result).ok_or_else(
                        || StorageFaultResolutionError::PolicyReference {
                            binding: action.binding.clone(),
                            reference: result.clone(),
                            expected: "non-success block typed_result",
                        },
                    )?)
                }
            };
            directive.cache_policy = Some(ResolvedBlockCachePolicy {
                capacity_bytes: capacity_bytes.get(),
                eviction: match policy.eviction {
                    StoragePolicyCacheEviction::Fifo => BlockFaultCacheEviction::Fifo,
                    StoragePolicyCacheEviction::Lru => BlockFaultCacheEviction::Lru,
                    StoragePolicyCacheEviction::WritebackSequence => {
                        BlockFaultCacheEviction::WritebackSequence
                    }
                },
                dirty_eviction,
                power_loss_protected: policy.power_loss_protected,
            });
        }
        StorageEffectSpecification::VolatileCacheLoss { .. } => {
            return Err(unsupported(action, "request-local volatile-cache loss"));
        }
        StorageEffectSpecification::MediaRange {
            range,
            state,
            operations,
            count_threshold,
            time_threshold_nanos,
        } if operation_selected(operations.as_slice(), request.op)
            && request_intersects(request, range.start(), range.length()) =>
        {
            directive.media_rules.push(ResolvedBlockMediaRule {
                contributor: action.id().bytes,
                start: range.start(),
                length: range.length(),
                state: match state {
                    StorageMediaState::Bad => BlockMediaRangeState::Bad,
                    StorageMediaState::Latent => BlockMediaRangeState::Latent,
                    StorageMediaState::Poisoned => BlockMediaRangeState::Poisoned,
                    StorageMediaState::ReadOnly => BlockMediaRangeState::ReadOnly,
                },
                operations: [
                    BlockOp::Read,
                    BlockOp::Write,
                    BlockOp::Flush,
                    BlockOp::GetLength,
                    BlockOp::Discard,
                ]
                .into_iter()
                .filter(|operation| operation_selected(operations.as_slice(), *operation))
                .collect(),
                count_threshold: count_threshold.as_ref().map(|value| value.get()),
                time_threshold_nanos: time_threshold_nanos.as_ref().map(|value| value.get()),
            });
        }
        StorageEffectSpecification::FlashState { .. }
            if matches!(
                request.op,
                BlockOp::Read | BlockOp::Write | BlockOp::Discard
            ) =>
        {
            let rule = resolve_flash_rule(world, context, action, effect)?;
            if directive
                .persistence_media_rules
                .iter()
                .any(|existing| existing.contributor == rule.contributor)
            {
                return Err(StorageFaultResolutionError::InvalidDirective {
                    binding: action.binding.clone(),
                    reason: String::from("duplicate flash persistence contributor"),
                });
            }
            directive.persistence_media_rules.push(rule);
        }
        StorageEffectSpecification::FlushDisposition {
            kind,
            status,
            stall_nanos,
            recovery_event,
        } if request.op == BlockOp::Flush => {
            let success = !matches!(kind, StorageFlushKind::Error | StorageFlushKind::Stall);
            require_block_result(world, status, success, &action.binding)?;
            directive.flush_disposition = match kind {
                StorageFlushKind::Honest => BlockFaultFlushDisposition::Honest,
                StorageFlushKind::Error => BlockFaultFlushDisposition::Error(
                    resolve_block_failure(world, status).ok_or_else(|| {
                        StorageFaultResolutionError::PolicyReference {
                            binding: action.binding.clone(),
                            reference: status.clone(),
                            expected: "non-success block typed_result",
                        }
                    })?,
                ),
                StorageFlushKind::Lie => BlockFaultFlushDisposition::Lie,
                StorageFlushKind::Stall => {
                    let stall_nanos = stall_nanos.ok_or_else(|| {
                        StorageFaultResolutionError::InvalidDirective {
                            binding: action.binding.clone(),
                            reason: String::from("flush stall has no timeout duration"),
                        }
                    })?;
                    let stall_nanos = mapped_u64(action, MappedEffectParameter::DurationNanos)?
                        .unwrap_or(stall_nanos.get());
                    let timeout = resolve_block_failure(world, status).ok_or_else(|| {
                        StorageFaultResolutionError::PolicyReference {
                            binding: action.binding.clone(),
                            reference: status.clone(),
                            expected: "non-success block typed_result",
                        }
                    })?;
                    directive.retain_completion = true;
                    directive.retention_timeout_response =
                        Some(BlockResponse::error_for(request.identity(), timeout));
                    let stall_ticks = stall_nanos
                        .checked_mul(crucible_qemu_shmem::TICKS_PER_NS)
                        .ok_or_else(|| StorageFaultResolutionError::Overflow {
                            binding: action.binding.clone(),
                            field: "retention_timeout_ticks",
                        })?;
                    directive.retention_timeout_ticks = Some(
                        action
                            .coordinate
                            .virtual_ticks
                            .checked_add(stall_ticks)
                            .ok_or_else(|| StorageFaultResolutionError::Overflow {
                                binding: action.binding.clone(),
                                field: "retention_timeout_ticks",
                            })?,
                    );
                    directive.retention_recovery_event =
                        recovery_event.as_ref().map(storage_recovery_event_key);
                    directive.retention_recovery_after_ticks = recovery_event
                        .as_ref()
                        .map(|_event| action.coordinate.virtual_ticks);
                    BlockFaultFlushDisposition::Stall
                }
            };
        }
        StorageEffectSpecification::CompletionReorder {
            window_nanos,
            selection,
        } => {
            if !probability_applies(context, action, request, 1_000_000)? {
                return Ok(());
            }
            let window_nanos = if matches!(
                action.mapping_output.as_ref(),
                ResolvedMappingOutput::Parameter {
                    parameter: MappedEffectParameter::Probability,
                    ..
                }
            ) {
                window_nanos.get()
            } else {
                mapped_u64(action, MappedEffectParameter::UnsignedCount)?
                    .unwrap_or(window_nanos.get())
            };
            let delay = selection_delay(context, action, request, *selection, window_nanos);
            directive.additional_latency_nanos = directive
                .additional_latency_nanos
                .checked_add(delay)
                .ok_or_else(|| StorageFaultResolutionError::Overflow {
                    binding: action.binding.clone(),
                    field: "additional_latency_nanos",
                })?;
        }
        StorageEffectSpecification::Latency { .. }
        | StorageEffectSpecification::OperationFailure { .. }
        | StorageEffectSpecification::ReadTransform { .. }
        | StorageEffectSpecification::WriteDisposition { .. }
        | StorageEffectSpecification::PersistenceOrder { .. }
        | StorageEffectSpecification::VolatileCache { .. }
        | StorageEffectSpecification::MediaRange { .. }
        | StorageEffectSpecification::FlashState { .. }
        | StorageEffectSpecification::FlushDisposition { .. } => {}
        StorageEffectSpecification::ControllerLifecycle { .. }
        | StorageEffectSpecification::ArrayState { .. }
        | StorageEffectSpecification::NinePResult { .. }
        | StorageEffectSpecification::NinePVisibility { .. } => {
            return Err(unsupported(action, effect.kind().as_str()));
        }
    }
    Ok(())
}
