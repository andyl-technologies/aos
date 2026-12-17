//! Persistence media and volatile-cache-loss fault resolution.

use super::*;

/// Resolves persistent flash policy for one exact physical persistence opportunity.
///
/// Contributions are sorted by binding/action identity and retain distinct
/// contributor state. The returned directive authenticates the complete live
/// opportunity, so a delayed or replayed decision cannot attach to another
/// fragment with a reused guest request ID.
///
/// # Errors
///
/// Returns [`StorageFaultResolutionError`] for a mismatched opportunity/action,
/// a non-flash effect, a wrong-shaped policy reference, or duplicate contributor.
pub fn resolve_block_persistence_media_directive<'a>(
    world: &World,
    target: &ResolvedFaultTarget,
    opportunity: &BlockPersistenceOpportunity,
    fault_opportunity: &FaultOpportunity,
    context: StorageFaultResolutionContext,
    actions: impl IntoIterator<Item = &'a ResolvedBindingAction>,
) -> Result<ResolvedBlockPersistenceMediaDirective, StorageFaultResolutionError> {
    let expected_operation = match opportunity.operation {
        BlockOp::Write => FaultOperation::StorageWrite,
        BlockOp::Discard => FaultOperation::StorageDiscard,
        BlockOp::Read | BlockOp::Flush | BlockOp::GetLength => {
            return Err(StorageFaultResolutionError::OpportunityMismatch);
        }
    };
    if fault_opportunity.target() != target
        || fault_opportunity.operation() != expected_operation
        || fault_opportunity.phase() != FaultPhase::Persist
        || fault_opportunity.sequence() != opportunity.sequence
        || !matches!(
            fault_opportunity.payload(),
            OpportunityPayload::StorageRequest {
                request_sequence,
                start_byte: Some(start),
                length_bytes: Some(length),
                request_digest,
            } if *request_sequence == opportunity.sequence
                && *start == opportunity.offset
                && *length == u64::from(opportunity.count)
                && request_digest.bytes == opportunity.intended_digest
        )
    {
        return Err(StorageFaultResolutionError::OpportunityMismatch);
    }
    let mut actions = actions.into_iter().collect::<Vec<_>>();
    actions.sort_by(|left, right| {
        left.binding
            .cmp(&right.binding)
            .then_with(|| left.transition_sequence.cmp(&right.transition_sequence))
    });
    let mut flash_rules = Vec::new();
    let mut contributors = std::collections::BTreeSet::new();
    for action in actions {
        if action.target != *target {
            return Err(StorageFaultResolutionError::TargetMismatch {
                binding: action.binding.clone(),
            });
        }
        validate_action_identity(action, fault_opportunity)?;
        if action.kind == BindingActionKind::RemovePersistent
            || matches!(
                action.mapping_output.as_ref(),
                ResolvedMappingOutput::Activation { active: false }
                    | ResolvedMappingOutput::Hazard { fired: false, .. }
            )
        {
            continue;
        }
        let EffectSpecification::Storage(effect @ StorageEffectSpecification::FlashState { .. }) =
            action.effect.specification()
        else {
            return Err(unsupported(action, "non-flash persistence-media effect"));
        };
        let rule = resolve_flash_rule(world, context, action, effect)?;
        let contributor = rule.contributor;
        if !contributors.insert(contributor) {
            return Err(StorageFaultResolutionError::InvalidDirective {
                binding: action.binding.clone(),
                reason: String::from("duplicate flash persistence contributor"),
            });
        }
        flash_rules.push(rule);
    }
    flash_rules.sort_by_key(|rule| rule.contributor);
    Ok(ResolvedBlockPersistenceMediaDirective {
        opportunity: opportunity.clone(),
        flash_rules,
    })
}

/// Resolves one cache-loss impulse into exact live cache sequence identities.
///
/// Protection is part of eligibility rather than a post-selection filter:
/// ordinary power loss excludes protected entries, while protection failure
/// makes every live entry eligible. Canonical and keyed selection therefore
/// operate over the same explicitly evidenced set.
///
/// # Errors
///
/// Returns [`StorageFaultResolutionError`] when the action is not an exact
/// impulse for `target` or does not carry `storage.volatile_cache_loss`.
pub fn resolve_volatile_cache_loss(
    target: &ResolvedFaultTarget,
    state: &BlockFaultState,
    context: StorageFaultResolutionContext,
    action: &ResolvedBindingAction,
    replay: VolatileCacheLossReplay,
) -> Result<ResolvedVolatileCacheLoss, StorageFaultResolutionError> {
    if action.target != *target {
        return Err(StorageFaultResolutionError::TargetMismatch {
            binding: action.binding.clone(),
        });
    }
    if action.kind != BindingActionKind::Apply
        || action.effect.lifetime() != EffectLifetime::Impulse
        || action.phase != FaultPhase::Boundary
        || action.opportunity.is_some()
        || !matches!(action.cause, BindingActionCause::Signal)
        || !matches!(
            action.mapping_output.as_ref(),
            ResolvedMappingOutput::Impulse {
                event: SignalValue::Event { .. }
            } | ResolvedMappingOutput::Hazard { fired: true, .. }
        )
    {
        return Err(StorageFaultResolutionError::ActionIdentity {
            binding: action.binding.clone(),
        });
    }
    let EffectSpecification::Storage(StorageEffectSpecification::VolatileCacheLoss {
        selector,
        loss,
    }) = action.effect.specification()
    else {
        return Err(unsupported(action, "volatile-cache loss impulse"));
    };
    let entry_set_digest = state.volatile_entries_digest();
    if let VolatileCacheLossReplay::Locked {
        expected_entry_set_digest,
    } = replay
        && expected_entry_set_digest != entry_set_digest
    {
        return Err(StorageFaultResolutionError::ReplayEntrySetMismatch {
            binding: action.binding.clone(),
            expected: expected_entry_set_digest,
            actual: entry_set_digest,
        });
    }
    let target_range = match target {
        ResolvedFaultTarget::BlockDevice { .. } => None,
        ResolvedFaultTarget::BlockRange {
            start_byte,
            length_bytes,
            ..
        } => Some((*start_byte, *length_bytes)),
        _ => return Err(StorageFaultResolutionError::UnsupportedTarget),
    };
    let target_entries = state
        .volatile_entries()
        .iter()
        .filter_map(|(sequence, entry)| {
            let target_eligible = target_range.is_none_or(|(start, length)| {
                ranges_intersect(start, length, entry.offset, entry.bytes.len())
            });
            target_eligible.then_some((*sequence, entry.power_loss_protected))
        })
        .collect::<Vec<_>>();
    let protected_sequences = target_entries
        .iter()
        .filter_map(|(sequence, protected)| protected.then_some(*sequence))
        .collect::<Vec<_>>();
    let eligible = target_entries
        .iter()
        .filter_map(|(sequence, protected)| {
            (*loss == StorageVolatileCacheLossKind::ProtectionFailure || !protected)
                .then_some(*sequence)
        })
        .collect::<Vec<_>>();
    let selected_sequences =
        select_volatile_cache_loss(context, action, selector, state, &eligible)?;
    let durable_frontier_before = state.actual_durable_frontier();
    let mut after = state.clone();
    after.lose_volatile(&selected_sequences).map_err(|error| {
        StorageFaultResolutionError::InvalidDirective {
            binding: action.binding.clone(),
            reason: error.to_string(),
        }
    })?;
    Ok(ResolvedVolatileCacheLoss {
        entry_set_digest,
        eligible_sequences: eligible,
        protected_sequences,
        selected_sequences,
        durable_frontier_before,
        durable_frontier_after: after.actual_durable_frontier(),
    })
}

pub(super) fn select_volatile_cache_loss(
    context: StorageFaultResolutionContext,
    action: &ResolvedBindingAction,
    selector: &StorageVolatileCacheLossSelector,
    state: &BlockFaultState,
    eligible: &[u64],
) -> Result<Vec<u64>, StorageFaultResolutionError> {
    match selector {
        StorageVolatileCacheLossSelector::All => Ok(eligible.to_vec()),
        StorageVolatileCacheLossSelector::AfterSequence { sequence } => Ok(eligible
            .iter()
            .copied()
            .filter(|candidate| candidate > sequence)
            .collect()),
        StorageVolatileCacheLossSelector::RangeIntersection { range } => Ok(eligible
            .iter()
            .copied()
            .filter(|sequence| {
                state.volatile_entries().get(sequence).is_some_and(|entry| {
                    ranges_intersect(
                        range.start(),
                        range.length(),
                        entry.offset,
                        entry.bytes.len(),
                    )
                })
            })
            .collect()),
        StorageVolatileCacheLossSelector::KeyedSubset { count } => {
            let eligible_digest = volatile_cache_eligible_digest(eligible);
            let mut ranked = eligible
                .iter()
                .copied()
                .map(|sequence| {
                    (
                        keyed_action_rank(
                            context,
                            action,
                            eligible_digest,
                            b"storage.volatile-cache-loss.subset.v1",
                            sequence,
                        ),
                        sequence,
                    )
                })
                .collect::<Vec<_>>();
            ranked.sort_unstable();
            let take = usize::try_from(count.get())
                .unwrap_or(usize::MAX)
                .min(ranked.len());
            let mut selected = ranked
                .into_iter()
                .take(take)
                .map(|(_rank, sequence)| sequence)
                .collect::<Vec<_>>();
            selected.sort_unstable();
            Ok(selected)
        }
    }
}
