//! Deterministic Pareto, lexicographic, and weighted survivor ranking.

use super::*;

/// Ranks exact evaluations and produces complete deterministic survivor evidence.
///
/// Fairness first reserves the lowest breadth ordinals, then the highest
/// novelty scores. The remaining capacity is filled by the declared primary
/// objective order. Filtered observations never consume a reserve.
///
/// # Errors
///
/// Returns an error for duplicate configurations, policy mismatch, excessive
/// candidates or Pareto comparison work, missing scalar rewards, or oversized
/// canonical records.
pub fn rank_survivors(
    policy: &CampaignPolicy,
    rule: SurvivorRule,
    candidates: Vec<RankingCandidate>,
) -> Result<SurvivorSelectionBundle, CampaignCodecError> {
    if candidates.is_empty() || candidates.len() > MAX_SURVIVOR_CANDIDATES {
        return Err(CampaignCodecError::LimitExceeded {
            limit: "survivor-candidate-count",
        });
    }
    let policy_id = policy.id()?;
    let mut by_configuration = BTreeMap::new();
    let mut evidence_bytes = 0;
    for candidate in candidates {
        charge_survivor_evidence_bytes(
            &mut evidence_bytes,
            candidate.evaluation.canonical_bytes().len(),
        )?;
        candidate.evaluation.validate_policy(policy)?;
        if candidate.evaluation.policy() != policy_id
            || by_configuration
                .insert(candidate.evaluation.configuration(), candidate)
                .is_some()
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "survivor candidates have duplicate configurations or policy mismatch",
            });
        }
    }

    let admissible = by_configuration
        .iter()
        .filter(|(_, candidate)| candidate.evaluation.is_admissible())
        .map(|(configuration, _)| *configuration)
        .collect::<Vec<_>>();
    let (mut primary, dominated_by) =
        primary_order(policy, rule.method(), &by_configuration, &admissible)?;
    let primary_rank = primary
        .iter()
        .enumerate()
        .map(|(rank, configuration)| (*configuration, rank as u32))
        .collect::<BTreeMap<_, _>>();

    let mut selected = BTreeSet::new();
    let mut selected_disposition = BTreeMap::new();
    let mut breadth = admissible.clone();
    breadth.sort_by_key(|configuration| {
        let candidate = &by_configuration[configuration];
        (candidate.breadth_ordinal, *configuration)
    });
    select_reserved(
        &breadth,
        rule.breadth_first_reserve as usize,
        RankingDisposition::SelectedBreadthFirst,
        &mut selected,
        &mut selected_disposition,
    );

    let mut novelty = admissible.clone();
    novelty.sort_by(|left, right| {
        let left_candidate = &by_configuration[left];
        let right_candidate = &by_configuration[right];
        right_candidate
            .novelty_score
            .cmp(&left_candidate.novelty_score)
            .then_with(|| left.cmp(right))
    });
    select_reserved(
        &novelty,
        rule.novelty_reserve as usize,
        RankingDisposition::SelectedNovelty,
        &mut selected,
        &mut selected_disposition,
    );

    for configuration in primary.drain(..) {
        if selected.len() >= rule.keep as usize {
            break;
        }
        if selected.insert(configuration) {
            selected_disposition.insert(configuration, RankingDisposition::SelectedObjective);
        }
    }

    let mut evaluations = BTreeMap::new();
    let mut explanations = BTreeMap::new();
    for (configuration, candidate) in by_configuration {
        let evaluation_id = candidate.evaluation.id()?;
        let disposition = if let Some(disposition) = selected_disposition.remove(&configuration) {
            disposition
        } else if !candidate.evaluation.is_admissible() {
            RankingDisposition::Filtered(candidate.evaluation.rejections().clone())
        } else if let Some(dominator) = dominated_by.get(&configuration) {
            RankingDisposition::ParetoDominated(*dominator)
        } else {
            RankingDisposition::RankPruned
        };
        let explanation = RankingExplanation::new(
            evaluation_id,
            disposition,
            primary_rank.get(&configuration).copied(),
            candidate.novelty_score,
            candidate.breadth_ordinal,
        )?;
        charge_survivor_evidence_bytes(&mut evidence_bytes, explanation.canonical_bytes().len())?;
        explanations.insert(configuration, explanation);
        evaluations.insert(configuration, candidate.evaluation);
    }
    let considered = evaluations
        .iter()
        .map(|(configuration, evaluation)| Ok((*configuration, evaluation.id()?)))
        .collect::<Result<BTreeMap<_, _>, CampaignCodecError>>()?;
    let explanation_ids = explanations
        .iter()
        .map(|(configuration, explanation)| Ok((*configuration, explanation.id()?)))
        .collect::<Result<BTreeMap<_, _>, CampaignCodecError>>()?;
    let selection = SurvivorSelection::new(policy_id, rule, considered, selected, explanation_ids)?;
    Ok(SurvivorSelectionBundle {
        evaluations,
        explanations,
        selection,
    })
}

pub(crate) fn charge_survivor_evidence_bytes(
    charged: &mut usize,
    bytes: usize,
) -> Result<(), CampaignCodecError> {
    *charged = charged
        .checked_add(bytes)
        .ok_or(CampaignCodecError::LimitExceeded {
            limit: "survivor-evidence-aggregate-bytes",
        })?;
    if *charged > MAX_SURVIVOR_EVIDENCE_BYTES {
        return Err(CampaignCodecError::LimitExceeded {
            limit: "survivor-evidence-aggregate-bytes",
        });
    }
    Ok(())
}

fn primary_order(
    policy: &CampaignPolicy,
    method: RankingMethod,
    candidates: &BTreeMap<ConfigurationId, RankingCandidate>,
    admissible: &[ConfigurationId],
) -> Result<
    (
        Vec<ConfigurationId>,
        BTreeMap<ConfigurationId, ObjectiveEvaluationId>,
    ),
    CampaignCodecError,
> {
    let mut dominated_by = BTreeMap::new();
    let mut primary = admissible.to_vec();
    match method {
        RankingMethod::ParetoTopK => {
            let visits = admissible
                .len()
                .checked_mul(admissible.len().saturating_sub(1))
                .and_then(|pairs| pairs.checked_mul(policy.objectives().len().max(1)))
                .ok_or(CampaignCodecError::LimitExceeded {
                    limit: "pareto-component-visits",
                })?;
            if visits > MAX_PARETO_COMPONENT_VISITS {
                return Err(CampaignCodecError::LimitExceeded {
                    limit: "pareto-component-visits",
                });
            }
            preflight_weighted_ranking_work(candidates, admissible)?;
            for candidate in admissible {
                let mut dominators = admissible
                    .iter()
                    .filter(|other| *other != candidate)
                    .filter(|other| {
                        dominates(
                            policy,
                            &candidates[other].evaluation,
                            &candidates[candidate].evaluation,
                        )
                    })
                    .copied()
                    .collect::<Vec<_>>();
                dominators.sort();
                if let Some(dominator) = dominators.first() {
                    dominated_by.insert(*candidate, candidates[dominator].evaluation.id()?);
                }
            }
            primary.retain(|configuration| !dominated_by.contains_key(configuration));
            primary.sort_by(|left, right| weighted_order(candidates, *left, *right));
        }
        RankingMethod::Lexicographic => {
            let visits = admissible
                .len()
                .checked_mul(admissible.len())
                .and_then(|pairs| pairs.checked_mul(policy.objectives().len().max(1)))
                .ok_or(CampaignCodecError::LimitExceeded {
                    limit: "lexicographic-component-visits",
                })?;
            if visits > MAX_LEXICOGRAPHIC_COMPONENT_VISITS {
                return Err(CampaignCodecError::LimitExceeded {
                    limit: "lexicographic-component-visits",
                });
            }
            primary.sort_by(|left, right| {
                lexicographic_order(
                    policy,
                    &candidates[left].evaluation,
                    &candidates[right].evaluation,
                )
                .then_with(|| left.cmp(right))
            });
        }
        RankingMethod::WeightedTopK => {
            preflight_weighted_ranking_work(candidates, admissible)?;
            primary.sort_by(|left, right| weighted_order(candidates, *left, *right));
        }
    }
    Ok((primary, dominated_by))
}

fn preflight_weighted_ranking_work(
    candidates: &BTreeMap<ConfigurationId, RankingCandidate>,
    admissible: &[ConfigurationId],
) -> Result<(), CampaignCodecError> {
    let maximum_reward_bytes = admissible
        .iter()
        .filter_map(|configuration| candidates[configuration].evaluation.scalar_reward())
        .map(|reward| {
            reward
                .numerator
                .len()
                .saturating_add(reward.denominator.len())
        })
        .max()
        .unwrap_or(0);
    let visits = admissible
        .len()
        .checked_mul(admissible.len())
        .and_then(|pairs| pairs.checked_mul(maximum_reward_bytes))
        .ok_or(CampaignCodecError::LimitExceeded {
            limit: "weighted-ranking-byte-visits",
        })?;
    if visits > MAX_WEIGHTED_RANKING_BYTE_VISITS {
        return Err(CampaignCodecError::LimitExceeded {
            limit: "weighted-ranking-byte-visits",
        });
    }
    Ok(())
}

fn dominates(
    policy: &CampaignPolicy,
    left: &ObjectiveEvaluation,
    right: &ObjectiveEvaluation,
) -> bool {
    let mut strictly_better = false;
    for (name, objective) in policy.objectives() {
        let ordering = objective_order(
            objective.goal(),
            left.components()[name].value(),
            right.components()[name].value(),
        );
        if ordering == Ordering::Greater {
            return false;
        }
        strictly_better |= ordering == Ordering::Less;
    }
    strictly_better
}

fn lexicographic_order(
    policy: &CampaignPolicy,
    left: &ObjectiveEvaluation,
    right: &ObjectiveEvaluation,
) -> Ordering {
    for (name, objective) in policy.objectives() {
        let ordering = objective_order(
            objective.goal(),
            left.components()[name].value(),
            right.components()[name].value(),
        );
        if ordering != Ordering::Equal {
            return ordering;
        }
    }
    Ordering::Equal
}

fn objective_order(
    goal: ObjectiveGoal,
    left: Option<&ObjectiveValue>,
    right: Option<&ObjectiveValue>,
) -> Ordering {
    match (left, right) {
        (Some(left), Some(right)) => match goal {
            ObjectiveGoal::Minimize => left.exact_cmp(right),
            ObjectiveGoal::Maximize => right.exact_cmp(left),
        },
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

fn weighted_order(
    candidates: &BTreeMap<ConfigurationId, RankingCandidate>,
    left: ConfigurationId,
    right: ConfigurationId,
) -> Ordering {
    match (
        candidates[&left].evaluation.scalar_reward(),
        candidates[&right].evaluation.scalar_reward(),
    ) {
        (Some(left_reward), Some(right_reward)) => {
            right_reward.cmp(left_reward).then_with(|| left.cmp(&right))
        }
        (None, None) => left.cmp(&right),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
    }
}

fn select_reserved(
    order: &[ConfigurationId],
    reserve: usize,
    disposition: RankingDisposition,
    selected: &mut BTreeSet<ConfigurationId>,
    selected_disposition: &mut BTreeMap<ConfigurationId, RankingDisposition>,
) {
    let mut admitted = 0;
    for configuration in order {
        if admitted >= reserve {
            break;
        }
        if selected.insert(*configuration) {
            selected_disposition.insert(*configuration, disposition.clone());
            admitted += 1;
        }
    }
}
