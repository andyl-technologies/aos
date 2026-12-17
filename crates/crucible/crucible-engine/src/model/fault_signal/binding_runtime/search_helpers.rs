//! Focused deterministic binding runtime helpers.

use super::*;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MappingDecision {
    NoAction,
    Persistent(bool),
    Apply,
}

#[derive(Default)]
pub(super) struct SearchResolution {
    pub(super) selected_transition: Option<FaultObjectId>,
}

pub(super) struct SearchPolicyContext<'a> {
    pub(super) program: ContentHash,
    pub(super) binding: &'a FaultBinding,
    pub(super) opportunity: Option<&'a FaultOpportunity>,
    pub(super) sample_identity: ContentHash,
    pub(super) overrides: &'a BTreeMap<SearchChoiceId, SearchOverride>,
    pub(super) coordinate: FaultCoordinate,
    pub(super) resource_limits: FaultResourceLimits,
    pub(super) total_fires_committed: u64,
    pub(super) max_total_fault_fires_per_path: Option<PositiveU64>,
}

pub(super) struct SearchPolicyState<'a> {
    pub(super) values: &'a mut Vec<SignalValue>,
    pub(super) decision: &'a mut MappingDecision,
    pub(super) state: &'a mut BindingRuntimeState,
    pub(super) consumed_overrides: &'a mut std::collections::BTreeSet<SearchChoiceId>,
    pub(super) evaluation: &'a mut BindingEvaluation,
}

pub(super) fn remaining_fire_budget(
    binding: &FaultBinding,
    state: &BindingRuntimeState,
    total_fires_committed: u64,
    max_total_fault_fires_per_path: Option<PositiveU64>,
) -> Option<u64> {
    let binding_remaining = binding
        .max_fires_per_path()
        .map(|limit| limit.get().saturating_sub(state.fires_committed));
    let plan_remaining = max_total_fault_fires_per_path
        .map(|limit| limit.get().saturating_sub(total_fires_committed));
    match (binding_remaining, plan_remaining) {
        (Some(binding_rem), Some(plan_rem)) => Some(binding_rem.min(plan_rem)),
        (Some(rem), None) | (None, Some(rem)) => Some(rem),
        (None, None) => None,
    }
}

pub(super) fn burst_candidates_digest(lengths: &[u64]) -> ContentHash {
    let mut material = String::new();
    for length in lengths {
        material.push_str("burst=");
        material.push_str(&length.to_string());
        material.push(';');
    }
    ContentHash::from_canonical_material("crucible.search-candidates.v1", &material)
}

pub(super) fn apply_search_policy(
    context: SearchPolicyContext<'_>,
    policy_state: SearchPolicyState<'_>,
) -> Result<SearchResolution, BindingRuntimeError> {
    let SearchPolicyContext {
        program,
        binding,
        opportunity,
        sample_identity,
        overrides,
        coordinate,
        resource_limits,
        total_fires_committed,
        max_total_fault_fires_per_path,
    } = context;
    let SearchPolicyState {
        values,
        decision,
        state,
        consumed_overrides,
        evaluation,
    } = policy_state;
    let remaining = remaining_fire_budget(
        binding,
        state,
        total_fires_committed,
        max_total_fault_fires_per_path,
    );
    if remaining == Some(0) {
        state.burst_remaining = 0;
        if matches!(*decision, MappingDecision::Apply) {
            *decision = MappingDecision::NoAction;
        }
        return Ok(SearchResolution::default());
    }
    if state.burst_remaining > 0 {
        state.burst_remaining -= 1;
        *decision = MappingDecision::Apply;
        return Ok(SearchResolution::default());
    }
    let (candidates_digest, candidate_count, candidate_semantics, mut selected_index) =
        match binding.search() {
            BindingSearchPolicy::Fixed
            | BindingSearchPolicy::MutateTraceWindow { .. }
            | BindingSearchPolicy::MutateMapping { .. } => return Ok(SearchResolution::default()),
            BindingSearchPolicy::BranchOutcome {
                maximum_branches, ..
            } => {
                if state.search_choice_count >= maximum_branches.get() {
                    return Ok(SearchResolution::default());
                }
                (
                    ContentHash::from_canonical_material(
                        "crucible.search-candidates.v1",
                        "outcome=false;outcome=true",
                    ),
                    2,
                    BindingSearchCandidateSemantics::Outcome,
                    Some(u32::from(*decision == MappingDecision::Apply)),
                )
            }
            BindingSearchPolicy::BranchBurst {
                maximum_branches,
                burst_lengths,
                ..
            } => {
                if state.search_choice_count >= maximum_branches.get() {
                    return Ok(SearchResolution::default());
                }
                let mut lengths = Vec::with_capacity(burst_lengths.len().saturating_add(1));
                lengths.push(0);
                lengths.extend(burst_lengths.iter().map(|length| length.get()));
                let digest = burst_candidates_digest(&lengths);
                let count =
                    u32::try_from(lengths.len()).map_err(|_| BindingRuntimeError::SearchChoice)?;
                (
                    digest,
                    count,
                    BindingSearchCandidateSemantics::Burst(lengths),
                    Some(u32::from(*decision == MappingDecision::Apply)),
                )
            }
            BindingSearchPolicy::BranchTransition { candidates } => {
                let identities = candidates
                    .iter()
                    .map(|candidate| {
                        ContentHash::from_canonical_material(
                            "crucible.search-transition-candidate.v1",
                            candidate.as_str(),
                        )
                    })
                    .collect();
                (
                    object_candidates_digest(candidates),
                    u32::try_from(candidates.len())
                        .map_err(|_| BindingRuntimeError::SearchChoice)?,
                    BindingSearchCandidateSemantics::Transition(identities),
                    None,
                )
            }
            BindingSearchPolicy::BranchParameter {
                parameter,
                candidates,
            } => (
                mapped_values_digest(candidates, resource_limits)?,
                u32::try_from(candidates.len()).map_err(|_| BindingRuntimeError::SearchChoice)?,
                BindingSearchCandidateSemantics::Parameter {
                    parameter: *parameter,
                    candidates: candidates
                        .iter()
                        .map(|candidate| {
                            ContentHash::from_canonical_material(
                                "crucible.search-parameter-candidate.v1",
                                &format!(
                                    "parameter={};value={}",
                                    parameter.as_str(),
                                    candidate.material()
                                ),
                            )
                        })
                        .collect(),
                },
                values.first().and_then(|value| {
                    candidates
                        .iter()
                        .position(|candidate| candidate == value)
                        .and_then(|index| u32::try_from(index).ok())
                }),
            ),
        };
    resource_limits
        .reserve(
            "search_candidates_per_choice",
            0,
            u64::from(candidate_count),
        )
        .map_err(BindingRuntimeError::ResourceLimit)?;
    let id = SearchChoiceId::new(
        program,
        binding.id(),
        opportunity.map(FaultOpportunity::id),
        sample_identity,
        candidates_digest,
    );
    let mut resolution = SearchResolution::default();
    let overridden = if let Some(search_override) = overrides.get(&id) {
        if consumed_overrides.contains(&id) {
            return Err(BindingRuntimeError::SearchChoice);
        }
        if search_override.candidates_digest != candidates_digest
            || search_override.candidate_index >= candidate_count
            || candidate_semantics.candidate(search_override.candidate_index)
                != Some(search_override.candidate)
        {
            return Err(BindingRuntimeError::SearchChoice);
        }
        selected_index = Some(search_override.candidate_index);
        let index = usize::try_from(search_override.candidate_index)
            .map_err(|_| BindingRuntimeError::SearchChoice)?;
        match binding.search() {
            BindingSearchPolicy::BranchOutcome { .. } => {
                *decision = if index == 0 {
                    MappingDecision::NoAction
                } else {
                    MappingDecision::Apply
                };
            }
            BindingSearchPolicy::BranchBurst { burst_lengths, .. } => {
                if index == 0 {
                    *decision = MappingDecision::NoAction;
                    state.burst_remaining = 0;
                } else {
                    let requested = burst_lengths
                        .get(index - 1)
                        .ok_or(BindingRuntimeError::SearchChoice)?
                        .get();
                    let effective = remaining.map_or(requested, |rem| requested.min(rem));
                    if effective > 0 {
                        *decision = MappingDecision::Apply;
                        state.burst_remaining = effective - 1;
                    } else {
                        *decision = MappingDecision::NoAction;
                        state.burst_remaining = 0;
                    }
                }
            }
            BindingSearchPolicy::BranchTransition { candidates } => {
                resolution.selected_transition = candidates.get(index).cloned();
            }
            BindingSearchPolicy::BranchParameter { candidates, .. } => {
                let selected = candidates
                    .get(index)
                    .cloned()
                    .ok_or(BindingRuntimeError::SearchChoice)?;
                values.clear();
                values.push(selected);
            }
            _ => return Err(BindingRuntimeError::SearchChoice),
        }
        true
    } else {
        if let BindingSearchPolicy::BranchBurst { burst_lengths, .. } = binding.search() {
            if *decision == MappingDecision::Apply {
                let requested = burst_lengths
                    .first()
                    .ok_or(BindingRuntimeError::SearchChoice)?
                    .get();
                let effective = remaining.map_or(requested, |rem| requested.min(rem));
                state.burst_remaining = effective.saturating_sub(1);
            } else {
                state.burst_remaining = 0;
            }
        }
        false
    };
    resource_limits
        .reserve("search_choices_per_state", state.search_choice_count, 1)
        .map_err(BindingRuntimeError::ResourceLimit)?;
    state.search_choice_count = state
        .search_choice_count
        .checked_add(1)
        .ok_or(BindingRuntimeError::SearchChoice)?;
    if overridden {
        consumed_overrides.insert(id);
    }
    evaluation.search_choices.push(BindingSearchChoice {
        id,
        candidates_digest,
        candidate_count,
        candidate_semantics,
        selected_index,
        overridden,
    });
    let choice_evidence = ContentHash::from_canonical_material(
        "crucible.binding-search-choice.v1",
        &format!(
            "id={};selected={selected_index:?};overridden={overridden}",
            id.content_hash().to_hex()
        ),
    );
    evaluation.observations.push(FaultObservation {
        semantic_version: FAULT_RUNTIME_STATE_VERSION,
        kind: FaultObservationKind::EffectChoice,
        coordinate,
        binding: Some(binding.id().clone()),
        target: opportunity.map(|value| value.target().clone()),
        opportunity: opportunity.map(FaultOpportunity::id),
        evidence: choice_evidence,
    });
    Ok(resolution)
}

pub(super) fn object_candidates_digest(candidates: &[FaultObjectId]) -> ContentHash {
    let mut material = String::new();
    for candidate in candidates {
        material.push_str(candidate.as_str());
        material.push(';');
    }
    ContentHash::from_canonical_material("crucible.search-candidates.v1", &material)
}

pub(super) struct SampleObservationContext<'a> {
    pub(super) binding: &'a FaultBinding,
    pub(super) values: &'a [SignalValue],
    pub(super) evidence: ContentHash,
    pub(super) coordinate: FaultCoordinate,
    pub(super) opportunity: Option<&'a FaultOpportunity>,
    pub(super) resource_limits: FaultResourceLimits,
}

pub(super) fn record_sample(
    context: SampleObservationContext<'_>,
    sample_identity: ContentHash,
    force: bool,
    state: &mut BindingRuntimeState,
    evaluation: &mut BindingEvaluation,
) -> Result<bool, BindingRuntimeError> {
    let changed = state.last_sample_identity != Some(sample_identity);
    state.sample_count = state
        .sample_count
        .checked_add(1)
        .ok_or(BindingRuntimeError::ObservationSequenceOverflow)?;
    state.unchanged_sample_count = if changed {
        0
    } else {
        state
            .unchanged_sample_count
            .checked_add(1)
            .ok_or(BindingRuntimeError::ObservationSequenceOverflow)?
    };
    let retain = force
        || match context.binding.observability().samples {
            SampleObservation::EverySample => true,
            SampleObservation::ChangesAndEffects => changed,
            SampleObservation::EveryNth { stride } => {
                changed || state.unchanged_sample_count.is_multiple_of(stride.get())
            }
        };
    if retain {
        push_sample_observation(context, changed, evaluation)?;
    }
    Ok(retain)
}

pub(super) fn push_sample_observation(
    context: SampleObservationContext<'_>,
    changed: bool,
    evaluation: &mut BindingEvaluation,
) -> Result<(), BindingRuntimeError> {
    let SampleObservationContext {
        binding,
        values,
        evidence,
        coordinate,
        opportunity,
        resource_limits,
    } = context;
    evaluation.observations.push(FaultObservation {
        semantic_version: FAULT_RUNTIME_STATE_VERSION,
        kind: if changed {
            FaultObservationKind::SignalTransition
        } else {
            FaultObservationKind::SignalSample
        },
        coordinate,
        binding: Some(binding.id().clone()),
        target: opportunity.map(|value| value.target().clone()),
        opportunity: opportunity.map(FaultOpportunity::id),
        evidence,
    });
    if binding.observability().retain_mapped_values {
        let bytes = encoded_values_len(values)?;
        reserve_usize_runtime(resource_limits, "effect_payload_bytes", 0, bytes)?;
        evaluation.retained_samples.push(RetainedBindingSample {
            binding: binding.id().clone(),
            coordinate,
            opportunity: opportunity.map(FaultOpportunity::id),
            values: Some(values.to_vec()),
            evidence,
        });
    }
    Ok(())
}

pub(super) fn encoded_values_len(values: &[SignalValue]) -> Result<usize, BindingRuntimeError> {
    values.iter().try_fold(0_usize, |total, value| {
        let encoded = encode_signal_value(value).map_err(BindingRuntimeError::Trace)?;
        total
            .checked_add(4)
            .and_then(|length| length.checked_add(encoded.len()))
            .ok_or(BindingRuntimeError::CountOverflow("effect_payload_bytes"))
    })
}
