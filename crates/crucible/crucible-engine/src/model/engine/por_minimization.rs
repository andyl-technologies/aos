//! Partial-order reduction and failure-schedule minimization candidate generation.

use super::*;

pub(in crate::model) fn decision_touched_nodes(decision: &Decision) -> Option<BTreeSet<NodeId>> {
    match decision {
        Decision::Preemption(preemption) => Some(BTreeSet::from([preemption.node.clone()])),
        Decision::DeliveryOrder(_)
        | Decision::RngDraw(_)
        | Decision::Override(_)
        | Decision::Selection(_) => None,
    }
}

pub(in crate::model) fn decisions_are_independent(
    left: &Decision,
    right: &Decision,
    policy: &PartialOrderReductionPolicy,
) -> bool {
    if !policy.proves_independent(left, right) {
        return false;
    }
    let (Some(left_nodes), Some(right_nodes)) =
        (decision_touched_nodes(left), decision_touched_nodes(right))
    else {
        return false;
    };
    if !left_nodes.is_disjoint(&right_nodes) {
        return false;
    }
    decisions_have_commuting_resources(left, right)
}

pub(in crate::model) fn decisions_have_commuting_resources(
    left: &Decision,
    right: &Decision,
) -> bool {
    matches!(
        (left, right),
        (Decision::Preemption(_), Decision::Preemption(_))
    )
}

pub(in crate::model) fn decision_reduction_order_key(decision: &Decision) -> ContentHash {
    Schedule::empty().appended(decision.clone()).content_hash()
}

pub(in crate::model) fn partial_order_cover(
    graph: &mut TemporalGraph,
    decision: Decision,
    configuration: Configuration,
    policy: &FrontierReductionPolicy,
) -> Result<Option<FrontierCoveredChild>, EngineError> {
    let Some(representative) =
        partial_order_canonical_representative(&configuration, &policy.partial_order)
    else {
        return Ok(None);
    };
    graph.record_checkpoint_closure(&representative)?;
    let reduction_key = partial_order_reduction_key(&representative, &configuration);
    Ok(Some(FrontierCoveredChild {
        decision,
        configuration,
        representative: representative.id(),
        reason: FrontierReductionReason::PartialOrder,
        reduction_key: reduction_key.fingerprint,
    }))
}

pub(in crate::model) fn partial_order_canonical_representative(
    configuration: &Configuration,
    policy: &PartialOrderReductionPolicy,
) -> Option<Configuration> {
    let mut decisions = configuration.schedule.decisions().to_vec();
    let mut changed = false;
    let mut swapped = true;
    while swapped {
        swapped = false;
        // A typed selection binds the next preemption; any later selection
        // names its exact parent. A bare swap cannot break either relationship.
        for index in 1..decisions.len() {
            let left = &decisions[index - 1];
            let right = &decisions[index];
            if right.reduction_order_key() < left.reduction_order_key()
                && right.is_independent_from(left, policy)
                && !matches!(
                    index.checked_sub(2).and_then(|prior| decisions.get(prior)),
                    Some(Decision::Selection(_))
                )
                && !decisions[index + 1..]
                    .iter()
                    .any(|decision| matches!(decision, Decision::Selection(_)))
            {
                decisions.swap(index - 1, index);
                changed = true;
                swapped = true;
            }
        }
        for index in 0..decisions.len().saturating_sub(3) {
            if decisions[index + 4..]
                .iter()
                .any(|decision| matches!(decision, Decision::Selection(_)))
            {
                continue;
            }
            let [
                Decision::Selection(first_selection),
                first @ Decision::Preemption(_),
                Decision::Selection(second_selection),
                second @ Decision::Preemption(_),
            ] = &decisions[index..index + 4]
            else {
                continue;
            };
            let (Some(first_config), Some(second_config)) = (
                first_selection.preemption_config(),
                second_selection.preemption_config(),
            ) else {
                continue;
            };
            if second.reduction_order_key() >= first.reduction_order_key()
                || !second.is_independent_from(first, policy)
            {
                continue;
            }

            // Both original blocks must reproduce at their recorded prefixes.
            // Their compact selections alone do not carry a producer domain.
            let prefix = Configuration {
                def: configuration.def.clone(),
                schedule: schedule_from_decisions(decisions[..index].to_vec()),
            };
            let Some(original_first) = preemption_choice_at(&prefix, first_config, first) else {
                continue;
            };
            if original_first.as_slice() != &decisions[index..index + 2] {
                continue;
            }
            let Some(after_first) = append_decisions(&prefix, &original_first) else {
                continue;
            };
            let Some(original_second) = preemption_choice_at(&after_first, second_config, second)
            else {
                continue;
            };
            if original_second.as_slice() != &decisions[index + 2..index + 4] {
                continue;
            }

            // Reissue both selections against the new parents. Copying either
            // original selection would retain the wrong opportunity/branch ID.
            let Some(reordered_first) = preemption_choice_at(&prefix, second_config, second) else {
                continue;
            };
            let Some(after_reordered_first) = append_decisions(&prefix, &reordered_first) else {
                continue;
            };
            let Some(reordered_second) =
                preemption_choice_at(&after_reordered_first, first_config, first)
            else {
                continue;
            };
            decisions.splice(
                index..index + 4,
                reordered_first.into_iter().chain(reordered_second),
            );
            changed = true;
            swapped = true;
        }
    }
    changed.then(|| Configuration {
        def: configuration.def.clone(),
        schedule: schedule_from_decisions(decisions),
    })
}

fn append_decisions(parent: &Configuration, decisions: &[Decision]) -> Option<Configuration> {
    decisions
        .iter()
        .cloned()
        .try_fold(parent.clone(), |current, decision| {
            try_step(&current, decision).ok()
        })
}

pub(in crate::model) fn schedule_from_decisions(decisions: Vec<Decision>) -> Schedule {
    Schedule::from_decisions(decisions)
}

pub(in crate::model) fn minimization_candidates(
    config: &MinimizationConfig,
    artifact: ContentHash,
    schedule: &Schedule,
    maximum_candidates: usize,
) -> Result<Vec<MinimizationCandidate>, EngineError> {
    if !config.validates_schedule(schedule) {
        return Err(EngineError::UnifiedOperationEvidenceMismatch {
            operation: "finding minimization",
            reason: "automatic interesting window does not match the original schedule",
        });
    }
    let decisions = schedule.decisions();
    let removable_start = config
        .interesting_window()
        .map_or(0, InterestingScheduleWindow::start);
    let mut candidates = Vec::new();
    {
        let mut collector = MinimizationCandidateCollector {
            seed: config.seed,
            artifact,
            decisions,
            removable_start,
            candidates: &mut candidates,
            maximum_candidates,
            remaining_work: maximum_candidates,
            admitted_kept_indices: BTreeSet::new(),
        };
        if let Some(relevant) = config.causally_relevant_seqs()
            && let Some(kept) = causal_shed_kept_indices(
                decisions,
                removable_start,
                config.interesting_window().is_some(),
                relevant,
            )
        {
            collector.admit_candidate(kept);
        }
        if config.interesting_window().is_some() {
            // Windowed automatic minimization only enumerates subsets of
            // controllable explorer decisions (overrides, preemptions, and
            // campaign branches). Trailing DeliveryOrder / RngDraw records are
            // deterministically re-emitted during replay and cannot be removed
            // independently without producing guaranteed replay divergence.
            collector.collect_windowed_controllable_candidates();
        } else {
            collector.collect_campaign_branch_suffix_reductions();
            for kept_len in 0..decisions.len().saturating_sub(removable_start) {
                if collector.is_finished() {
                    break;
                }
                let mut kept_indices = (0..removable_start).collect::<Vec<_>>();
                collector.collect_for_len(
                    removable_start + kept_len,
                    removable_start,
                    &mut kept_indices,
                );
            }
        }
    }
    let relevant = config.causally_relevant_seqs();
    candidates.sort_by(|left, right| {
        left.schedule
            .len()
            .cmp(&right.schedule.len())
            .then_with(|| {
                relevant.map_or(std::cmp::Ordering::Equal, |seqs| {
                    removed_relevant_count(&left.removed_indices, seqs)
                        .cmp(&removed_relevant_count(&right.removed_indices, seqs))
                })
            })
            .then_with(|| left.order_key.cmp(&right.order_key))
            .then_with(|| left.removed_indices.cmp(&right.removed_indices))
    });
    Ok(candidates)
}

/// Builds the single candidate that sheds all causally irrelevant removable
/// steps while keeping the authenticated prefix and all causally relevant steps.
pub(in crate::model) fn causal_irrelevant_shed_candidate(
    config: &MinimizationConfig,
    artifact: ContentHash,
    schedule: &Schedule,
) -> Result<Option<(Vec<usize>, MinimizationCandidate)>, EngineError> {
    if !config.validates_schedule(schedule) {
        return Err(EngineError::UnifiedOperationEvidenceMismatch {
            operation: "finding minimization",
            reason: "automatic interesting window does not match the original schedule",
        });
    }
    let Some(relevant) = config.causally_relevant_seqs() else {
        return Ok(None);
    };
    let decisions = schedule.decisions();
    let removable_start = config
        .interesting_window()
        .map_or(0, InterestingScheduleWindow::start);
    let Some(kept) = causal_shed_kept_indices(
        decisions,
        removable_start,
        config.interesting_window().is_some(),
        relevant,
    ) else {
        return Ok(None);
    };
    let candidate =
        minimization_candidate_from_kept_indices(config.seed, artifact, decisions, &kept);
    Ok(Some((kept, candidate)))
}

/// Enumerates strictly shorter subsets of `surviving_kept` in deterministic
/// shortest-first order after Phase 1 has proven every irrelevant step can be
/// dropped.
pub(in crate::model) fn causal_shorter_subset_candidates(
    config: &MinimizationConfig,
    artifact: ContentHash,
    schedule: &Schedule,
    surviving_kept: &[usize],
    maximum_candidates: usize,
) -> Vec<MinimizationCandidate> {
    let decisions = schedule.decisions();
    let removable_start = config
        .interesting_window()
        .map_or(0, InterestingScheduleWindow::start);
    let prefix: Vec<usize> = surviving_kept
        .iter()
        .copied()
        .filter(|&index| index < removable_start)
        .collect();
    let removable_relevant: Vec<usize> = surviving_kept
        .iter()
        .copied()
        .filter(|&index| index >= removable_start)
        .collect();
    let mut candidates = Vec::new();
    let mut admitted = BTreeSet::new();
    let mut remaining_work = maximum_candidates;

    for target_removable_len in 0..removable_relevant.len() {
        if candidates.len() >= maximum_candidates || remaining_work == 0 {
            break;
        }
        let mut chosen = Vec::with_capacity(target_removable_len);
        collect_index_subsets(
            &removable_relevant,
            target_removable_len,
            0,
            &mut chosen,
            &mut |subset| {
                if candidates.len() >= maximum_candidates || remaining_work == 0 {
                    return;
                }
                remaining_work = remaining_work.saturating_sub(1);
                let mut kept = prefix.clone();
                kept.extend_from_slice(subset);
                if kept
                    .iter()
                    .enumerate()
                    .any(|(pos, &idx)| is_campaign_branch_selection(&decisions[idx]) && pos != idx)
                {
                    return;
                }
                if admitted.insert(kept.clone()) {
                    candidates.push(minimization_candidate_from_kept_indices(
                        config.seed,
                        artifact,
                        decisions,
                        &kept,
                    ));
                }
            },
        );
    }

    candidates.sort_by(|left, right| {
        left.schedule
            .len()
            .cmp(&right.schedule.len())
            .then_with(|| left.order_key.cmp(&right.order_key))
            .then_with(|| left.removed_indices.cmp(&right.removed_indices))
    });
    candidates
}

fn collect_index_subsets<F>(
    pool: &[usize],
    target_len: usize,
    start: usize,
    chosen: &mut Vec<usize>,
    emit: &mut F,
) where
    F: FnMut(&[usize]),
{
    if chosen.len() == target_len {
        emit(chosen);
        return;
    }
    let remaining = target_len - chosen.len();
    let max_start = pool.len().saturating_sub(remaining);
    for pos in start..=max_start {
        chosen.push(pool[pos]);
        collect_index_subsets(pool, target_len, pos + 1, chosen, emit);
        chosen.pop();
    }
}

fn causal_shed_kept_indices(
    decisions: &[Decision],
    removable_start: usize,
    windowed: bool,
    relevant: &BTreeSet<u64>,
) -> Option<Vec<usize>> {
    let removable: Vec<usize> = if windowed {
        (removable_start..decisions.len())
            .filter(|&index| {
                super::reproduction::is_automatic_minimization_controllable(&decisions[index])
            })
            .collect()
    } else {
        (removable_start..decisions.len()).collect()
    };

    // Order drop candidates so irrelevant steps come strictly first; take the
    // maximal prefix of irrelevant steps to drop.
    let drop_order =
        super::reproduction::order_drop_candidates_by_causal_relevance(&removable, relevant);
    let irrelevant_drops: BTreeSet<usize> = drop_order
        .into_iter()
        .take_while(|&index| !relevant.contains(&(index as u64)))
        .collect();
    if irrelevant_drops.is_empty() {
        return None;
    }

    let kept = if windowed {
        let kept_ctrl: Vec<usize> = removable
            .iter()
            .copied()
            .filter(|index| !irrelevant_drops.contains(index))
            .collect();
        expand_controllable_subset(&removable, &kept_ctrl)
    } else {
        (0..decisions.len())
            .filter(|index| !irrelevant_drops.contains(index))
            .collect()
    };

    if kept.len() >= decisions.len() {
        return None;
    }
    if kept
        .iter()
        .enumerate()
        .any(|(pos, &idx)| is_campaign_branch_selection(&decisions[idx]) && pos != idx)
    {
        return None;
    }
    Some(kept)
}

fn removed_relevant_count(removed_indices: &[usize], relevant: &BTreeSet<u64>) -> usize {
    removed_indices
        .iter()
        .filter(|&&index| relevant.contains(&(index as u64)))
        .count()
}

pub(in crate::model) fn minimization_candidate_limit(artifact: &ReproductionArtifact) -> usize {
    // A candidate retains one kept schedule and the complementary removed
    // decisions. Twice the complete artifact bytes plus fixed metadata is a
    // conservative language-independent upper bound for that representation.
    let per_candidate = artifact
        .to_compact_binary()
        .len()
        .checked_mul(2)
        .and_then(|bytes| {
            artifact
                .schedule()
                .len()
                .checked_mul(std::mem::size_of::<usize>())
                .and_then(|index_bytes| bytes.checked_add(index_bytes))
        })
        .and_then(|bytes| bytes.checked_add(1_024))
        .unwrap_or(usize::MAX);
    MAX_MINIMIZATION_CANDIDATE_WORK_BYTES
        .checked_div(per_candidate.max(1))
        .unwrap_or(0)
        .min(MAX_MINIMIZATION_CANDIDATES)
}

struct MinimizationCandidateCollector<'a> {
    seed: Seed,
    artifact: ContentHash,
    decisions: &'a [Decision],
    removable_start: usize,
    candidates: &'a mut Vec<MinimizationCandidate>,
    maximum_candidates: usize,
    remaining_work: usize,
    admitted_kept_indices: BTreeSet<Vec<usize>>,
}

impl MinimizationCandidateCollector<'_> {
    fn is_full(&self) -> bool {
        self.candidates.len() >= self.maximum_candidates
    }

    fn is_finished(&self) -> bool {
        self.is_full() || self.remaining_work == 0
    }

    fn collect_windowed_controllable_candidates(&mut self) {
        let controllable = (self.removable_start..self.decisions.len())
            .filter(|&index| {
                super::reproduction::is_automatic_minimization_controllable(&self.decisions[index])
            })
            .collect::<Vec<_>>();
        if controllable.is_empty() {
            if self.removable_start < self.decisions.len() {
                self.admit_candidate((0..self.removable_start).collect());
            }
            return;
        }

        if controllable
            .iter()
            .any(|&index| is_campaign_branch_selection(&self.decisions[index]))
        {
            // Prioritize dropping the full window, then keeping each campaign
            // branch prefix that actually drops at least one later controllable
            // decision.
            self.admit_candidate(expand_controllable_subset(&controllable, &[]));
            for pos in 0..controllable.len().saturating_sub(1) {
                if self.is_finished() {
                    break;
                }
                if is_campaign_branch_selection(&self.decisions[controllable[pos]]) {
                    self.admit_candidate(expand_controllable_subset(
                        &controllable,
                        &controllable[..=pos],
                    ));
                }
            }
        }

        for kept_len in 0..controllable.len() {
            if self.is_finished() {
                break;
            }
            let mut kept_ctrl = Vec::with_capacity(kept_len);
            self.collect_controllable_for_len(&controllable, kept_len, 0, &mut kept_ctrl);
        }
    }

    fn collect_controllable_for_len(
        &mut self,
        controllable: &[usize],
        kept_len: usize,
        start_pos: usize,
        kept_ctrl: &mut Vec<usize>,
    ) {
        if self.is_finished() {
            return;
        }
        if kept_ctrl.len() == kept_len {
            self.admit_candidate(expand_controllable_subset(controllable, kept_ctrl));
            return;
        }
        let remaining = kept_len - kept_ctrl.len();
        let max_start = controllable.len().saturating_sub(remaining);
        for pos in start_pos..=max_start {
            if self.is_finished() {
                break;
            }
            let index = controllable[pos];
            if is_campaign_branch_selection(&self.decisions[index]) && kept_ctrl.len() != pos {
                // A campaign branch selection authenticates the complete
                // schedule prefix at its original index.
                self.spend_work();
                continue;
            }
            kept_ctrl.push(index);
            self.collect_controllable_for_len(controllable, kept_len, pos + 1, kept_ctrl);
            kept_ctrl.pop();
        }
    }

    fn collect_campaign_branch_suffix_reductions(&mut self) {
        if !self.decisions[self.removable_start..]
            .iter()
            .any(is_campaign_branch_selection)
        {
            return;
        }

        // Always retain the empty candidate, then reserve the remaining bounded
        // window for exact branch prefixes that can remove a trailing suffix.
        self.admit_candidate((0..self.removable_start).collect());
        for index in self.removable_start..self.decisions.len().saturating_sub(1) {
            if self.is_finished() {
                break;
            }
            if is_campaign_branch_selection(&self.decisions[index]) {
                self.admit_candidate((0..=index).collect());
            }
        }
    }

    fn admit_candidate(&mut self, kept_indices: Vec<usize>) {
        if !self.spend_work() || !self.admitted_kept_indices.insert(kept_indices.clone()) {
            return;
        }
        self.candidates
            .push(minimization_candidate_from_kept_indices(
                self.seed,
                self.artifact,
                self.decisions,
                &kept_indices,
            ));
    }

    fn spend_work(&mut self) -> bool {
        let Some(remaining) = self.remaining_work.checked_sub(1) else {
            return false;
        };
        self.remaining_work = remaining;
        true
    }

    fn collect_for_len(&mut self, kept_len: usize, start: usize, kept_indices: &mut Vec<usize>) {
        if self.is_finished() {
            return;
        }
        if kept_indices.len() == kept_len {
            self.admit_candidate(kept_indices.clone());
            return;
        }
        let remaining = kept_len - kept_indices.len();
        let max_start = self.decisions.len().saturating_sub(remaining);
        for index in start..=max_start {
            if self.is_finished() {
                break;
            }
            if is_campaign_branch_selection(&self.decisions[index]) && kept_indices.len() != index {
                // A campaign branch selection authenticates the complete
                // schedule prefix at its original index. Reject the branch as
                // soon as that prefix can no longer be complete.
                self.spend_work();
                continue;
            }
            kept_indices.push(index);
            self.collect_for_len(kept_len, index + 1, kept_indices);
            kept_indices.pop();
        }
    }
}

fn expand_controllable_subset(controllable: &[usize], kept_ctrl: &[usize]) -> Vec<usize> {
    let first_removed = controllable
        .iter()
        .copied()
        .find(|index| !kept_ctrl.contains(index))
        .unwrap_or_else(|| controllable.last().map_or(0, |index| index + 1));
    let mut kept_indices = (0..first_removed).collect::<Vec<_>>();
    kept_indices.extend(
        kept_ctrl
            .iter()
            .copied()
            .filter(|&index| index > first_removed),
    );
    kept_indices
}

fn is_campaign_branch_selection(decision: &Decision) -> bool {
    matches!(decision, Decision::Selection(selection) if selection.is_campaign_branch())
}

pub(in crate::model) fn minimization_candidate_from_kept_indices(
    seed: Seed,
    artifact: ContentHash,
    decisions: &[Decision],
    kept_indices: &[usize],
) -> MinimizationCandidate {
    let kept = kept_indices.iter().copied().collect::<BTreeSet<_>>();
    let schedule = Schedule::from_decisions(
        kept_indices
            .iter()
            .copied()
            .map(|index| decisions[index].clone()),
    );
    let removed_indices = (0..decisions.len())
        .filter(|index| !kept.contains(index))
        .collect::<Vec<_>>();
    let removed_decisions = removed_indices
        .iter()
        .copied()
        .map(|index| decisions[index].clone())
        .collect::<Vec<_>>();
    MinimizationCandidate {
        order_key: minimization_candidate_key(seed, artifact, &schedule, &removed_indices),
        removed_indices,
        removed_decisions,
        schedule,
    }
}

pub(in crate::model) fn minimization_candidate_key(
    seed: Seed,
    artifact: ContentHash,
    schedule: &Schedule,
    removed_indices: &[usize],
) -> ContentHash {
    let removed = removed_indices
        .iter()
        .map(|index| index.to_string())
        .collect::<Vec<_>>()
        .join(",");
    ContentHash::from_canonical_material(
        "crucible.minimization.candidate.v1",
        &format!(
            "seed={}\nartifact={}\nkept_schedule={}\nremoved={removed}",
            seed.to_hex(),
            content_hash_hex(artifact),
            content_hash_hex(schedule.content_hash())
        ),
    )
}

pub(in crate::model) fn partial_order_reduction_key(
    representative: &Configuration,
    covered: &Configuration,
) -> PartialOrderReductionKey {
    PartialOrderReductionKey {
        fingerprint: ContentHash::from_canonical_material(
            "crucible.model.partial-order-reduction.v1",
            &format!(
                "representative={}\ncovered={}",
                content_hash_hex(representative.id()),
                content_hash_hex(covered.id())
            ),
        ),
    }
}
