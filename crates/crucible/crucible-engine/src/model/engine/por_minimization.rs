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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DdminProbeOutcome {
    Accepted,
    Rejected,
    Skipped,
    BudgetExhausted,
}

/// Runs deterministic causal Zeller `ddmin` minimization followed by an exact
/// 1-minimality verification sweep, bounded by the configured evaluation budget.
///
/// The driver validates `config` against `original`, optionally sheds all
/// causally irrelevant removable decisions first when formal-oracle hints are
/// attached, then runs Zeller's chunk/complement `ddmin` (`n = 2`, doubling up
/// to `len`) across the full eligible removable pool, and finishes with a
/// deduplicated 1-minimality pass so no single removable decision can still be
/// dropped while preserving the target failure.
pub(in crate::model) fn run_causal_ddmin_minimization<F>(
    original: &FindingReproductionArtifact,
    config: &MinimizationConfig,
    failure_fingerprint: &mut F,
) -> Result<(FindingReproductionArtifact, Vec<MinimizationAttempt>), EngineError>
where
    F: FnMut(&FindingReproductionArtifact) -> Result<Option<ContentHash>, EngineError>,
{
    let schedule = original.artifact.schedule();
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
    let windowed = config.interesting_window().is_some();
    let artifact_limit = minimization_candidate_limit(&original.artifact);
    let max_evaluations = config
        .max_evaluations()
        .map_or(artifact_limit, |cap| cap.min(artifact_limit));

    let initial_pool: Vec<usize> = if windowed {
        (removable_start..decisions.len())
            .filter(|&index| {
                super::reproduction::is_automatic_minimization_controllable(&decisions[index])
            })
            .collect()
    } else {
        (removable_start..decisions.len()).collect()
    };

    let mut driver = CausalDdminDriver {
        original,
        target: original.finding_fingerprint,
        seed: config.seed,
        decisions,
        removable_start,
        windowed,
        initial_pool: &initial_pool,
        max_evaluations,
        minimized: original.clone(),
        current_kept_len: decisions.len(),
        tested_schedules: BTreeSet::from([schedule.content_hash()]),
        attempts: Vec::new(),
    };

    if initial_pool.is_empty() {
        // A windowed suffix containing only uncontrollable replay records still
        // emits the single drop candidate removing the trailing suffix.
        if windowed && removable_start < decisions.len() {
            let kept = (0..removable_start).collect::<Vec<_>>();
            let _ = driver.probe_kept_indices(&kept, failure_fingerprint)?;
        }
        return Ok((driver.minimized, driver.attempts));
    }

    let mut active = initial_pool.clone();

    // Phase 1: When formal-oracle causal-relevance hints are attached, probe
    // shedding all irrelevant removable steps in a single evaluation first.
    if let Some(relevant) = config.causally_relevant_seqs() {
        let drop_order =
            super::reproduction::order_drop_candidates_by_causal_relevance(&active, relevant);
        let irrelevant_drops: BTreeSet<usize> = drop_order
            .into_iter()
            .take_while(|&index| !relevant.contains(&(index as u64)))
            .collect();
        if !irrelevant_drops.is_empty() {
            let relevant_subset: Vec<usize> = active
                .iter()
                .copied()
                .filter(|index| !irrelevant_drops.contains(index))
                .collect();
            if relevant_subset.len() < active.len()
                && driver.probe_subset(&relevant_subset, failure_fingerprint)?
                    == DdminProbeOutcome::Accepted
            {
                active = relevant_subset;
            }
        }
    }

    // Phase 2: Probe dropping the entire removable pool before partitioning.
    if !active.is_empty()
        && !driver.is_exhausted()
        && driver.probe_subset(&[], failure_fingerprint)? == DdminProbeOutcome::Accepted
    {
        active.clear();
    }

    // Phase 3: Deterministic Zeller ddmin (n = 2, chunk/complement split,
    // granularity doubling up to active.len()).
    let mut granularity = 2_usize;
    while !active.is_empty() && !driver.is_exhausted() {
        let m = active.len();
        let n = granularity.min(m);
        let chunks = split_chunks(&active, n);
        let mut shrank = false;

        if n > 1 {
            for chunk in &chunks {
                match driver.probe_subset(chunk, failure_fingerprint)? {
                    DdminProbeOutcome::Accepted => {
                        active = chunk.clone();
                        granularity = 2;
                        shrank = true;
                        break;
                    }
                    DdminProbeOutcome::BudgetExhausted => break,
                    DdminProbeOutcome::Rejected | DdminProbeOutcome::Skipped => {}
                }
            }
            if shrank {
                continue;
            }
            if driver.is_exhausted() {
                break;
            }
        }

        let complement_order = order_chunk_indices(&chunks, config.causally_relevant_seqs());
        for chunk_idx in complement_order {
            let complement = complement_of_chunk(&chunks, chunk_idx);
            match driver.probe_subset(&complement, failure_fingerprint)? {
                DdminProbeOutcome::Accepted => {
                    active = complement;
                    granularity = n.saturating_sub(1).max(2);
                    shrank = true;
                    break;
                }
                DdminProbeOutcome::BudgetExhausted => break,
                DdminProbeOutcome::Rejected | DdminProbeOutcome::Skipped => {}
            }
        }
        if shrank {
            continue;
        }
        if driver.is_exhausted() {
            break;
        }

        if n < m {
            granularity = n.saturating_mul(2).min(m);
        } else {
            break;
        }
    }

    // Phase 4: Exact 1-minimality verification sweep. Deduplication avoids
    // repeating any singleton complement already probed when ddmin reached
    // granularity == active.len(), while ensuring no removable decision
    // unlocked by earlier branch drops remains redundant.
    while !active.is_empty() && !driver.is_exhausted() {
        let drop_order = match config.causally_relevant_seqs() {
            Some(relevant) => {
                super::reproduction::order_drop_candidates_by_causal_relevance(&active, relevant)
            }
            None => active.clone(),
        };
        let mut shrank = false;
        for drop_idx in drop_order {
            if driver.is_exhausted() {
                break;
            }
            let reduced: Vec<usize> = active
                .iter()
                .copied()
                .filter(|&index| index != drop_idx)
                .collect();
            match driver.probe_subset(&reduced, failure_fingerprint)? {
                DdminProbeOutcome::Accepted => {
                    active = reduced;
                    shrank = true;
                    break;
                }
                DdminProbeOutcome::BudgetExhausted => break,
                DdminProbeOutcome::Rejected | DdminProbeOutcome::Skipped => {}
            }
        }
        if !shrank {
            break;
        }
    }

    Ok((driver.minimized, driver.attempts))
}

struct CausalDdminDriver<'a> {
    original: &'a FindingReproductionArtifact,
    target: ContentHash,
    seed: Seed,
    decisions: &'a [Decision],
    removable_start: usize,
    windowed: bool,
    initial_pool: &'a [usize],
    max_evaluations: usize,
    minimized: FindingReproductionArtifact,
    current_kept_len: usize,
    tested_schedules: BTreeSet<ContentHash>,
    attempts: Vec<MinimizationAttempt>,
}

impl CausalDdminDriver<'_> {
    fn is_exhausted(&self) -> bool {
        self.attempts.len() >= self.max_evaluations
    }

    fn expand_subset(&self, subset: &[usize]) -> Vec<usize> {
        if self.windowed {
            expand_controllable_subset(self.initial_pool, subset)
        } else {
            let mut kept = (0..self.removable_start).collect::<Vec<_>>();
            kept.extend_from_slice(subset);
            kept
        }
    }

    fn probe_subset<F>(
        &mut self,
        subset: &[usize],
        failure_fingerprint: &mut F,
    ) -> Result<DdminProbeOutcome, EngineError>
    where
        F: FnMut(&FindingReproductionArtifact) -> Result<Option<ContentHash>, EngineError>,
    {
        let kept = self.expand_subset(subset);
        self.probe_kept_indices(&kept, failure_fingerprint)
    }

    fn probe_kept_indices<F>(
        &mut self,
        kept: &[usize],
        failure_fingerprint: &mut F,
    ) -> Result<DdminProbeOutcome, EngineError>
    where
        F: FnMut(&FindingReproductionArtifact) -> Result<Option<ContentHash>, EngineError>,
    {
        if self.is_exhausted() {
            return Ok(DdminProbeOutcome::BudgetExhausted);
        }
        if kept.len() >= self.current_kept_len || !is_valid_kept_indices(self.decisions, kept) {
            return Ok(DdminProbeOutcome::Skipped);
        }

        let candidate = minimization_candidate_from_kept_indices(
            self.seed,
            self.original.artifact.id(),
            self.decisions,
            kept,
        );
        let schedule_hash = candidate.schedule.content_hash();
        if !self.tested_schedules.insert(schedule_hash) {
            return Ok(DdminProbeOutcome::Skipped);
        }

        let configuration = Configuration {
            def: self.original.artifact.scenario_def(),
            schedule: candidate.schedule,
        };
        let finding = FindingReproductionArtifact::capture(
            self.original.discovery_path,
            self.target,
            self.original.artifact.scenario_form(),
            &configuration,
        )?;
        let observed_fingerprint = failure_fingerprint(&finding)?;
        let accepted = observed_fingerprint == Some(self.target);
        self.attempts.push(MinimizationAttempt {
            sequence: self.attempts.len() as u64,
            removed_indices: candidate.removed_indices,
            removed_decisions: candidate.removed_decisions,
            candidate_artifact: finding.artifact.id(),
            candidate_schedule: finding.artifact.schedule().content_hash(),
            replayed_state: finding.replay.state,
            observed_fingerprint,
            accepted,
        });

        if accepted {
            self.current_kept_len = kept.len();
            self.minimized = finding;
            Ok(DdminProbeOutcome::Accepted)
        } else {
            Ok(DdminProbeOutcome::Rejected)
        }
    }
}

/// Splits `items` into `n` contiguous non-empty chunks (`1 <= n <= items.len()`).
///
/// The first `items.len() % n` chunks receive `items.len() / n + 1` elements
/// and the remaining chunks receive `items.len() / n` elements. When
/// `n == items.len()`, every chunk is a singleton.
fn split_chunks(items: &[usize], n: usize) -> Vec<Vec<usize>> {
    if items.is_empty() || n == 0 {
        return Vec::new();
    }
    let parts = n.min(items.len());
    let base = items.len() / parts;
    let remainder = items.len() % parts;
    let mut chunks = Vec::with_capacity(parts);
    let mut offset = 0;
    for part in 0..parts {
        let len = base + usize::from(part < remainder);
        chunks.push(items[offset..offset + len].to_vec());
        offset += len;
    }
    chunks
}

/// Returns all elements from `chunks` except those belonging to `excluded_chunk`.
fn complement_of_chunk(chunks: &[Vec<usize>], excluded_chunk: usize) -> Vec<usize> {
    let total_len: usize = chunks
        .iter()
        .enumerate()
        .filter(|&(idx, _)| idx != excluded_chunk)
        .map(|(_, chunk)| chunk.len())
        .sum();
    let mut complement = Vec::with_capacity(total_len);
    for (idx, chunk) in chunks.iter().enumerate() {
        if idx != excluded_chunk {
            complement.extend_from_slice(chunk);
        }
    }
    complement
}

/// Deterministically orders chunk indices for complement removal so chunks with
/// fewer causally relevant decisions are dropped first when hints are present.
fn order_chunk_indices(chunks: &[Vec<usize>], relevant: Option<&BTreeSet<u64>>) -> Vec<usize> {
    let mut indices = (0..chunks.len()).collect::<Vec<_>>();
    if let Some(relevant) = relevant {
        indices.sort_by_key(|&chunk_idx| {
            let relevant_count = chunks[chunk_idx]
                .iter()
                .filter(|&&decision_idx| relevant.contains(&(decision_idx as u64)))
                .count();
            (relevant_count, chunk_idx)
        });
    }
    indices
}

/// Reports whether every kept campaign branch selection retains its complete
/// authenticated prefix at its original schedule index.
fn is_valid_kept_indices(decisions: &[Decision], kept: &[usize]) -> bool {
    kept.iter()
        .enumerate()
        .all(|(pos, &idx)| !is_campaign_branch_selection(&decisions[idx]) || pos == idx)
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
