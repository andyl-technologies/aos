//! Exact fixed-point guidance arithmetic.
//!
//! This module owns the language-neutral integer arithmetic used by future
//! adaptive planner engines. The repository supplies an owner-built completed-
//! visit partition, coverage-novelty and inverse-frequency rarity fold,
//! weighted finding reward, and exact objective reward for each semantic edge.
//! A versioned planner may rank prospective candidate edges with these inputs.
//! Explicit finite-source weights are normalized here so planner components
//! receive only exact, owner-derived priors.

use std::{cmp::Ordering, collections::BTreeMap};

use crate::{
    BranchEdgeId, BranchPointId, CampaignCodecError, CampaignPolicyId, FindingKind,
    ProgressiveWideningPolicy, PuctPolicy,
};

/// One whole unit in the campaign fixed-point representation.
pub const GUIDANCE_MICROS_PER_UNIT: u64 = 1_000_000;

/// Maximum completed visits folded into one branch-edge visit projection.
pub const MAX_BRANCH_EDGE_VISIT_PROJECTION_CREDITS: u64 = 65_536;

/// Maximum canonical evidence bytes folded into one edge-visit projection.
pub const MAX_BRANCH_EDGE_VISIT_PROJECTION_BYTES: usize = 128 * 1024 * 1024;

/// Maximum canonical work bytes inspected by one branch novelty projection.
pub const MAX_BRANCH_NOVELTY_PROJECTION_BYTES: usize = 512 * 1024 * 1024;

/// Maximum observation-root entries scanned by one branch novelty projection.
pub const MAX_BRANCH_NOVELTY_ROOT_ENTRIES: u64 = 1_000_000;

/// Maximum canonical observations inspected by one branch novelty projection.
pub const MAX_BRANCH_NOVELTY_OBSERVATIONS: u64 = 65_536;

/// Maximum coverage-identity visits charged by one branch novelty projection.
pub const MAX_BRANCH_NOVELTY_IDENTITY_VISITS: u64 = 16_000_000;

/// Maximum branch-relevant unique identities retained during novelty projection.
///
/// Each VM node contributes up to 65,536 coverage buckets, so multi-VM worlds
/// routinely exceed a single-node 65,536-identity cap on the first observation.
pub const MAX_BRANCH_NOVELTY_IDENTITIES: usize = 1_048_576;

/// Maximum canonical finding bytes folded into one branch reward projection.
pub const MAX_BRANCH_FINDING_PROJECTION_BYTES: usize = 128 * 1024 * 1024;

/// Maximum finding-root entries scanned by one branch reward projection.
pub const MAX_BRANCH_FINDING_ROOT_ENTRIES: u64 = 65_536;

/// Maximum finding-occurrence entries scanned by one branch reward projection.
pub const MAX_BRANCH_FINDING_OCCURRENCE_VISITS: u64 = 1_000_000;

/// Maximum unique objective evaluations folded into one branch projection batch.
pub const MAX_BRANCH_OBJECTIVE_EVALUATIONS: usize = 65_536;

/// Maximum canonical evaluation-basis bytes folded into one projection batch.
pub const MAX_BRANCH_OBJECTIVE_PROJECTION_BYTES: usize = 128 * 1024 * 1024;

/// Maximum completed-edge visits used to derive distinct prospective priors.
pub const MAX_BRANCH_PRIOR_NORMALIZATION_VISITS: usize = 1_000_000;

/// Owner-authenticated completed visits partitioned by one branch point's edges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchEdgeVisitStatistics {
    branch_point: BranchPointId,
    parent_visits: u64,
    edge_visits: BTreeMap<BranchEdgeId, u64>,
}

impl BranchEdgeVisitStatistics {
    /// Builds one exact partition of completed parent visits.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError::LimitExceeded`] when the visit or edge
    /// count exceeds the projection ceiling, or
    /// [`CampaignCodecError::InvalidValue`] when edge visits do not sum to the
    /// parent count or a retained edge has zero visits.
    pub fn new(
        branch_point: BranchPointId,
        parent_visits: u64,
        edge_visits: BTreeMap<BranchEdgeId, u64>,
    ) -> Result<Self, CampaignCodecError> {
        if parent_visits > MAX_BRANCH_EDGE_VISIT_PROJECTION_CREDITS
            || edge_visits.len() > MAX_BRANCH_EDGE_VISIT_PROJECTION_CREDITS as usize
        {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "branch-edge-visit-projection-count",
            });
        }
        if edge_visits.values().any(|visits| *visits == 0)
            || edge_visits
                .values()
                .try_fold(0_u64, |total, visits| total.checked_add(*visits))
                != Some(parent_visits)
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "branch-edge visits do not partition parent visits",
            });
        }
        Ok(Self {
            branch_point,
            parent_visits,
            edge_visits,
        })
    }

    /// Returns the exact semantic branch point receiving the visits.
    #[must_use]
    pub const fn branch_point(&self) -> BranchPointId {
        self.branch_point
    }

    /// Returns the number of distinct completed observations at the parent.
    #[must_use]
    pub const fn parent_visits(&self) -> u64 {
        self.parent_visits
    }

    /// Returns completed visits by exact semantic edge identity.
    #[must_use]
    pub const fn edge_visits(&self) -> &BTreeMap<BranchEdgeId, u64> {
        &self.edge_visits
    }
}

pub(crate) struct BranchPuctProjectedEvidence {
    pub(crate) prior_weights: BTreeMap<BranchEdgeId, u64>,
    pub(crate) novelty_events: BTreeMap<BranchEdgeId, u64>,
    pub(crate) rarity_weights: BTreeMap<BranchEdgeId, u64>,
    pub(crate) finding_weights: BTreeMap<FindingKind, u64>,
    pub(crate) finding_events: BTreeMap<BranchEdgeId, BTreeMap<FindingKind, u64>>,
    pub(crate) objective_reward_micros: BTreeMap<BranchEdgeId, i64>,
    pub(crate) proximity_weight_micros: u64,
    pub(crate) proximity_scores_micros: BTreeMap<BranchEdgeId, u64>,
}

#[derive(Clone, Copy)]
pub(crate) struct BranchProspectivePriorBasis {
    prior_micros: u64,
    remainder_cutoff: Option<BranchEdgeId>,
}

/// Policy-bound PUCT projection for one semantic branch point.
///
/// This projection assigns canonical normalized priors across completed edges,
/// reserves fairness for the least-visited edge (breaking ties by
/// [`BranchEdgeId`]), retains owner-derived coverage novelty and rarity, and
/// adds policy-weighted owner-verified finding occurrences, objective rewards,
/// and assertion-proximity steering rewards to reward.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchPuctProjection {
    branch_point: BranchPointId,
    policy: CampaignPolicyId,
    puct: PuctPolicy,
    parent_visits: u64,
    edge_prior_weights: BTreeMap<BranchEdgeId, u64>,
    edge_novelty_events: BTreeMap<BranchEdgeId, u64>,
    edge_rarity_weights: BTreeMap<BranchEdgeId, u64>,
    edge_finding_events: BTreeMap<BranchEdgeId, BTreeMap<FindingKind, u64>>,
    edge_finding_reward_micros: BTreeMap<BranchEdgeId, i64>,
    edge_objective_reward_micros: BTreeMap<BranchEdgeId, i64>,
    edge_proximity_scores_micros: BTreeMap<BranchEdgeId, u64>,
    edge_proximity_reward_micros: BTreeMap<BranchEdgeId, i64>,
    edge_statistics: BTreeMap<BranchEdgeId, PuctEdgeStatistics>,
    edge_scores: BTreeMap<BranchEdgeId, PuctScore>,
}

impl BranchPuctProjection {
    /// Builds a policy-bound projection with canonical uniform priors.
    ///
    /// The one-million-micro prior mass is divided by edge identity order. Each
    /// edge receives the quotient and the first remainder edges receive one
    /// additional micro, so a nonempty projection always sums to exactly one.
    ///
    /// # Errors
    ///
    /// Returns an error if the supplied visit partition is inconsistent or a
    /// derived PUCT input violates the scorer's fixed-point contract.
    #[cfg(test)]
    pub(crate) fn new_uniform(
        policy: CampaignPolicyId,
        puct: PuctPolicy,
        visits: BranchEdgeVisitStatistics,
    ) -> Result<Self, CampaignCodecError> {
        let edge_prior_weights = uniform_prior_weights(visits.edge_visits.keys().copied());
        Self::new_with_evidence(
            policy,
            puct,
            visits,
            BranchPuctProjectedEvidence {
                prior_weights: edge_prior_weights,
                novelty_events: BTreeMap::new(),
                rarity_weights: BTreeMap::new(),
                finding_weights: BTreeMap::new(),
                finding_events: BTreeMap::new(),
                objective_reward_micros: BTreeMap::new(),
                proximity_weight_micros: 0,
                proximity_scores_micros: BTreeMap::new(),
            },
        )
    }

    /// Builds a policy-bound projection with exact positive novelty evidence.
    ///
    /// The novelty map contains only completed edges with one or more
    /// owner-derived events. Exact counts flow directly into the fixed-point
    /// concave novelty scorer.
    #[cfg(test)]
    pub(crate) fn new_with_novelty(
        policy: CampaignPolicyId,
        puct: PuctPolicy,
        visits: BranchEdgeVisitStatistics,
        edge_novelty_events: BTreeMap<BranchEdgeId, u64>,
    ) -> Result<Self, CampaignCodecError> {
        let edge_prior_weights = uniform_prior_weights(visits.edge_visits.keys().copied());
        Self::new_with_evidence(
            policy,
            puct,
            visits,
            BranchPuctProjectedEvidence {
                prior_weights: edge_prior_weights,
                novelty_events: edge_novelty_events,
                rarity_weights: BTreeMap::new(),
                finding_weights: BTreeMap::new(),
                finding_events: BTreeMap::new(),
                objective_reward_micros: BTreeMap::new(),
                proximity_weight_micros: 0,
                proximity_scores_micros: BTreeMap::new(),
            },
        )
    }

    /// Builds a projection with exact coverage, proximity, and weighted-finding evidence.
    pub(crate) fn new_with_evidence(
        policy: CampaignPolicyId,
        puct: PuctPolicy,
        visits: BranchEdgeVisitStatistics,
        evidence: BranchPuctProjectedEvidence,
    ) -> Result<Self, CampaignCodecError> {
        let BranchPuctProjectedEvidence {
            prior_weights: edge_prior_weights,
            novelty_events: edge_novelty_events,
            rarity_weights: edge_rarity_weights,
            finding_weights,
            finding_events: edge_finding_events,
            objective_reward_micros: edge_objective_reward_micros,
            proximity_weight_micros,
            proximity_scores_micros: edge_proximity_scores_micros,
        } = evidence;
        if edge_prior_weights
            .keys()
            .copied()
            .ne(visits.edge_visits.keys().copied())
            || edge_prior_weights.values().any(|weight| *weight == 0)
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "branch prior weights disagree with completed edges",
            });
        }
        if edge_novelty_events
            .iter()
            .any(|(edge, events)| *events == 0 || !visits.edge_visits.contains_key(edge))
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "branch novelty events disagree with completed edges",
            });
        }
        if edge_rarity_weights
            .iter()
            .any(|(edge, weight)| *weight == 0 || !visits.edge_visits.contains_key(edge))
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "branch rarity weights disagree with completed edges",
            });
        }
        if finding_weights.values().any(|weight| *weight == 0)
            || edge_finding_events.iter().any(|(edge, events)| {
                !visits.edge_visits.contains_key(edge)
                    || events.is_empty()
                    || events
                        .iter()
                        .any(|(kind, count)| *count == 0 || !finding_weights.contains_key(kind))
            })
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "branch finding events disagree with completed edges or policy",
            });
        }
        if edge_objective_reward_micros
            .iter()
            .any(|(edge, reward)| *reward == 0 || !visits.edge_visits.contains_key(edge))
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "branch objective rewards disagree with completed edges",
            });
        }
        if edge_proximity_scores_micros.iter().any(|(edge, score)| {
            *score == 0 || proximity_weight_micros == 0 || !visits.edge_visits.contains_key(edge)
        }) {
            return Err(CampaignCodecError::InvalidValue {
                reason: "branch assertion-proximity scores disagree with completed edges or policy",
            });
        }
        let edge_rewards = edge_finding_events
            .iter()
            .map(|(edge, events)| {
                finding_reward_sum(events, &finding_weights).map(|reward| (*edge, reward))
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        let edge_proximity_reward_micros = edge_proximity_scores_micros
            .iter()
            .filter_map(|(edge, score)| {
                let reward = proximity_reward_micros(*score, proximity_weight_micros);
                (reward != 0).then_some((*edge, reward))
            })
            .collect::<BTreeMap<_, _>>();
        let branch_point = visits.branch_point;
        let parent_visits = visits.parent_visits;
        let normalized_priors = normalize_prior_weights(&edge_prior_weights)?;
        let fairness_edge = visits
            .edge_visits
            .iter()
            .min_by_key(|(edge, edge_visits)| (**edge_visits, **edge))
            .map(|(edge, _)| *edge);

        let mut edge_statistics = BTreeMap::new();
        let mut edge_scores = BTreeMap::new();
        for (edge, edge_visits) in visits.edge_visits {
            let prior_micros =
                normalized_priors
                    .get(&edge)
                    .copied()
                    .ok_or(CampaignCodecError::InvalidValue {
                        reason: "normalized prior omits completed edge",
                    })?;
            let reward_sum_micros = edge_rewards
                .get(&edge)
                .copied()
                .unwrap_or(0)
                .saturating_add(
                    edge_objective_reward_micros
                        .get(&edge)
                        .copied()
                        .unwrap_or(0),
                )
                .saturating_add(
                    edge_proximity_reward_micros
                        .get(&edge)
                        .copied()
                        .unwrap_or(0),
                );
            let statistics = PuctEdgeStatistics::new(
                parent_visits,
                edge_visits,
                reward_sum_micros,
                prior_micros,
                edge_novelty_events.get(&edge).copied().unwrap_or(0),
                edge_rarity_weights.get(&edge).copied().unwrap_or(0),
                fairness_edge == Some(edge),
            )?;
            let score = PuctScore::derive(puct, statistics)?;
            edge_statistics.insert(edge, statistics);
            edge_scores.insert(edge, score);
        }

        debug_assert!(
            edge_statistics.is_empty() || {
                edge_statistics
                    .values()
                    .map(|statistics| statistics.prior_micros())
                    .sum::<u64>()
                    == GUIDANCE_MICROS_PER_UNIT
            }
        );
        Ok(Self {
            branch_point,
            policy,
            puct,
            parent_visits,
            edge_prior_weights,
            edge_novelty_events,
            edge_rarity_weights,
            edge_finding_events,
            edge_finding_reward_micros: edge_rewards,
            edge_objective_reward_micros,
            edge_proximity_scores_micros,
            edge_proximity_reward_micros,
            edge_statistics,
            edge_scores,
        })
    }

    /// Returns the exact semantic branch point receiving the scores.
    #[must_use]
    pub const fn branch_point(&self) -> BranchPointId {
        self.branch_point
    }

    /// Returns the active policy whose PUCT weights produced the scores.
    #[must_use]
    pub const fn policy(&self) -> CampaignPolicyId {
        self.policy
    }

    /// Returns the exact PUCT policy used for every retained endpoint score.
    #[must_use]
    pub(crate) const fn puct(&self) -> PuctPolicy {
        self.puct
    }

    /// Returns the number of completed observations credited to the parent.
    #[must_use]
    pub const fn parent_visits(&self) -> u64 {
        self.parent_visits
    }

    /// Returns the positive, pre-normalization proposal weights by edge.
    #[must_use]
    pub const fn edge_prior_weights(&self) -> &BTreeMap<BranchEdgeId, u64> {
        &self.edge_prior_weights
    }

    /// Returns counts of globally unique coverage identities by semantic edge.
    #[must_use]
    pub const fn edge_novelty_events(&self) -> &BTreeMap<BranchEdgeId, u64> {
        &self.edge_novelty_events
    }

    /// Returns exact inverse-frequency coverage rarity mass by semantic edge.
    #[must_use]
    pub const fn edge_rarity_weights(&self) -> &BTreeMap<BranchEdgeId, u64> {
        &self.edge_rarity_weights
    }

    /// Returns weighted owner-verified finding occurrences by edge and class.
    #[must_use]
    pub const fn edge_finding_events(&self) -> &BTreeMap<BranchEdgeId, BTreeMap<FindingKind, u64>> {
        &self.edge_finding_events
    }

    /// Returns exact active-policy-weighted finding reward sums by completed edge.
    #[must_use]
    pub const fn edge_finding_reward_micros(&self) -> &BTreeMap<BranchEdgeId, i64> {
        &self.edge_finding_reward_micros
    }

    /// Returns exact policy-weighted objective reward sums by completed edge.
    #[must_use]
    pub const fn edge_objective_reward_micros(&self) -> &BTreeMap<BranchEdgeId, i64> {
        &self.edge_objective_reward_micros
    }

    /// Returns exact policy-weighted assertion-proximity reward sums by completed edge.
    #[must_use]
    pub const fn edge_proximity_reward_micros(&self) -> &BTreeMap<BranchEdgeId, i64> {
        &self.edge_proximity_reward_micros
    }

    /// Returns exact score inputs in semantic edge order.
    #[must_use]
    pub const fn edge_statistics(&self) -> &BTreeMap<BranchEdgeId, PuctEdgeStatistics> {
        &self.edge_statistics
    }

    /// Returns exact fixed-point scores in semantic edge order.
    #[must_use]
    pub const fn edge_scores(&self) -> &BTreeMap<BranchEdgeId, PuctScore> {
        &self.edge_scores
    }

    /// Derives exact evidence for one currently offered semantic edge.
    ///
    /// A completed edge reuses its authenticated statistics. An unseen edge is
    /// evaluated as the sole prospective addition to the completed edge set:
    /// it has zero visits and reward, participates in canonical raw-weight
    /// normalization over `completed edges + this edge`, and owns fairness
    /// because every retained completed edge has a positive visit count. This
    /// one-edge hypothetical keeps scores independent of planner page shape.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if adding the prospective edge exceeds
    /// the fixed edge bound or derived statistics violate the PUCT contract.
    #[cfg(test)]
    pub(crate) fn candidate_evidence(
        &self,
        edge: BranchEdgeId,
    ) -> Result<BranchPuctCandidateEvidence, CampaignCodecError> {
        self.candidate_evidence_with_prior(edge, 1)
    }

    /// Derives evidence for an offered edge with its authenticated raw weight.
    pub(crate) fn candidate_evidence_with_prior(
        &self,
        edge: BranchEdgeId,
        raw_prior_weight: u64,
    ) -> Result<BranchPuctCandidateEvidence, CampaignCodecError> {
        if let Some(statistics) = self.edge_statistics.get(&edge).copied() {
            return Ok(BranchPuctCandidateEvidence {
                statistics,
                novelty_events: self.edge_novelty_events.get(&edge).copied().unwrap_or(0),
                finding_events: self
                    .edge_finding_events
                    .get(&edge)
                    .cloned()
                    .unwrap_or_default(),
                objective_reward_micros: self
                    .edge_objective_reward_micros
                    .get(&edge)
                    .copied()
                    .unwrap_or(0),
                proximity_score_micros: self
                    .edge_proximity_scores_micros
                    .get(&edge)
                    .copied()
                    .unwrap_or(0),
            });
        }

        if raw_prior_weight == 0 {
            return Err(CampaignCodecError::InvalidValue {
                reason: "prospective branch prior weight is zero",
            });
        }

        let basis = self.prospective_prior_basis(raw_prior_weight)?;
        self.candidate_evidence_with_prior_basis(edge, basis)
    }

    pub(crate) fn prospective_prior_basis(
        &self,
        raw_prior_weight: u64,
    ) -> Result<BranchProspectivePriorBasis, CampaignCodecError> {
        if raw_prior_weight == 0 {
            return Err(CampaignCodecError::InvalidValue {
                reason: "prospective branch prior weight is zero",
            });
        }

        let edge_count =
            self.edge_statistics
                .len()
                .checked_add(1)
                .ok_or(CampaignCodecError::LimitExceeded {
                    limit: "branch-edge-visit-projection-count",
                })?;
        if edge_count > MAX_BRANCH_EDGE_VISIT_PROJECTION_CREDITS as usize {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "branch-edge-visit-projection-count",
            });
        }
        let total = self
            .edge_prior_weights
            .values()
            .try_fold(u128::from(raw_prior_weight), |total, weight| {
                total.checked_add(u128::from(*weight))
            })
            .ok_or(CampaignCodecError::LimitExceeded {
                limit: "branch-prior-weight-sum",
            })?;
        let prior_micros = u64::try_from(
            u128::from(GUIDANCE_MICROS_PER_UNIT) * u128::from(raw_prior_weight) / total,
        )
        .map_err(|_| CampaignCodecError::LimitExceeded {
            limit: "branch-prior-normalization",
        })?;
        let assigned_completed =
            self.edge_prior_weights
                .values()
                .try_fold(0_u64, |assigned, weight| {
                    let prior = u64::try_from(
                        u128::from(GUIDANCE_MICROS_PER_UNIT) * u128::from(*weight) / total,
                    )
                    .map_err(|_| CampaignCodecError::LimitExceeded {
                        limit: "branch-prior-normalization",
                    })?;
                    assigned
                        .checked_add(prior)
                        .ok_or(CampaignCodecError::LimitExceeded {
                            limit: "branch-prior-normalization",
                        })
                })?;
        let remainder = GUIDANCE_MICROS_PER_UNIT
            .checked_sub(assigned_completed.checked_add(prior_micros).ok_or(
                CampaignCodecError::LimitExceeded {
                    limit: "branch-prior-normalization",
                },
            )?)
            .ok_or(CampaignCodecError::InvalidValue {
                reason: "normalized branch priors exceed one",
            })?;
        let remainder_cutoff = if remainder == 0 {
            None
        } else {
            let remainder_index =
                usize::try_from(remainder - 1).map_err(|_| CampaignCodecError::LimitExceeded {
                    limit: "branch-prior-normalization",
                })?;
            Some(*self.edge_prior_weights.keys().nth(remainder_index).ok_or(
                CampaignCodecError::InvalidValue {
                    reason: "branch prior remainder exceeds completed edges",
                },
            )?)
        };
        Ok(BranchProspectivePriorBasis {
            prior_micros,
            remainder_cutoff,
        })
    }

    pub(crate) fn candidate_evidence_with_prior_basis(
        &self,
        edge: BranchEdgeId,
        basis: BranchProspectivePriorBasis,
    ) -> Result<BranchPuctCandidateEvidence, CampaignCodecError> {
        if let Some(statistics) = self.edge_statistics.get(&edge).copied() {
            return Ok(BranchPuctCandidateEvidence {
                statistics,
                novelty_events: self.edge_novelty_events.get(&edge).copied().unwrap_or(0),
                finding_events: self
                    .edge_finding_events
                    .get(&edge)
                    .cloned()
                    .unwrap_or_default(),
                objective_reward_micros: self
                    .edge_objective_reward_micros
                    .get(&edge)
                    .copied()
                    .unwrap_or(0),
                proximity_score_micros: self
                    .edge_proximity_scores_micros
                    .get(&edge)
                    .copied()
                    .unwrap_or(0),
            });
        }
        let prior_micros = basis.prior_micros
            + u64::from(basis.remainder_cutoff.is_some_and(|cutoff| edge < cutoff));
        let statistics =
            PuctEdgeStatistics::new(self.parent_visits, 0, 0, prior_micros, 0, 0, true)?;
        PuctScore::derive(self.puct, statistics)?;
        Ok(BranchPuctCandidateEvidence {
            statistics,
            novelty_events: 0,
            finding_events: BTreeMap::new(),
            objective_reward_micros: 0,
            proximity_score_micros: 0,
        })
    }
}

#[cfg(test)]
fn uniform_prior_weights(
    edges: impl IntoIterator<Item = BranchEdgeId>,
) -> BTreeMap<BranchEdgeId, u64> {
    edges.into_iter().map(|edge| (edge, 1)).collect()
}

fn normalize_prior_weights(
    weights: &BTreeMap<BranchEdgeId, u64>,
) -> Result<BTreeMap<BranchEdgeId, u64>, CampaignCodecError> {
    if weights.len() > MAX_BRANCH_EDGE_VISIT_PROJECTION_CREDITS as usize {
        return Err(CampaignCodecError::LimitExceeded {
            limit: "branch-edge-visit-projection-count",
        });
    }
    if weights.values().any(|weight| *weight == 0) {
        return Err(CampaignCodecError::InvalidValue {
            reason: "branch prior weight is zero",
        });
    }
    let total = weights
        .values()
        .try_fold(0_u128, |total, weight| {
            total.checked_add(u128::from(*weight))
        })
        .ok_or(CampaignCodecError::LimitExceeded {
            limit: "branch-prior-weight-sum",
        })?;
    if total == 0 {
        return Ok(BTreeMap::new());
    }

    let mut normalized = BTreeMap::new();
    let mut assigned = 0_u64;
    for (edge, weight) in weights {
        let scaled = u128::from(GUIDANCE_MICROS_PER_UNIT) * u128::from(*weight) / total;
        let scaled = u64::try_from(scaled).map_err(|_| CampaignCodecError::LimitExceeded {
            limit: "branch-prior-normalization",
        })?;
        assigned = assigned
            .checked_add(scaled)
            .ok_or(CampaignCodecError::LimitExceeded {
                limit: "branch-prior-normalization",
            })?;
        normalized.insert(*edge, scaled);
    }

    let remainder =
        GUIDANCE_MICROS_PER_UNIT
            .checked_sub(assigned)
            .ok_or(CampaignCodecError::InvalidValue {
                reason: "normalized branch priors exceed one",
            })?;
    for edge in normalized
        .keys()
        .copied()
        .take(remainder as usize)
        .collect::<Vec<_>>()
    {
        let prior = normalized
            .get_mut(&edge)
            .ok_or(CampaignCodecError::InvalidValue {
                reason: "normalized prior remainder edge is missing",
            })?;
        *prior = prior
            .checked_add(1)
            .ok_or(CampaignCodecError::LimitExceeded {
                limit: "branch-prior-normalization",
            })?;
    }
    Ok(normalized)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BranchPuctCandidateEvidence {
    pub(crate) statistics: PuctEdgeStatistics,
    pub(crate) novelty_events: u64,
    pub(crate) finding_events: BTreeMap<FindingKind, u64>,
    pub(crate) objective_reward_micros: i64,
    pub(crate) proximity_score_micros: u64,
}

pub(crate) fn proximity_reward_micros(score_micros: u64, weight_micros: u64) -> i64 {
    let weighted = u128::from(score_micros).saturating_mul(u128::from(weight_micros))
        / u128::from(GUIDANCE_MICROS_PER_UNIT);
    weighted.min(u128::from(i64::MAX.unsigned_abs())) as i64
}

fn finding_reward_sum(
    events: &BTreeMap<FindingKind, u64>,
    weights: &BTreeMap<FindingKind, u64>,
) -> Result<i64, CampaignCodecError> {
    let total = events.iter().fold(0_u128, |total, (kind, count)| {
        let weight = weights.get(kind).copied().unwrap_or(0);
        total.saturating_add(u128::from(weight).saturating_mul(u128::from(*count)))
    });
    i64::try_from(total.min(u128::from(i64::MAX.unsigned_abs()))).map_err(|_| {
        CampaignCodecError::LimitExceeded {
            limit: "branch-finding-reward-sum",
        }
    })
}

/// Exact owner-derived progressive-widening admission decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProgressiveWideningDecision {
    permitted_children: u64,
    required_completed_visits: u128,
    visit_floor_satisfied: bool,
    eligible: bool,
}

impl ProgressiveWideningDecision {
    /// Derives one widening decision without floating-point arithmetic.
    ///
    /// The initial child allocation is available without feedback. Once it is
    /// consumed, every additional child requires at least
    /// `admitted_children * minimum_visits_per_child` completed visits as well
    /// as room under the exact power-law and hard child ceilings.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError::InvalidValue`] when the authenticated
    /// admitted-child count exceeds the policy's hard ceiling.
    pub fn derive(
        policy: ProgressiveWideningPolicy,
        completed_visits: u64,
        admitted_children: u64,
    ) -> Result<Self, CampaignCodecError> {
        if admitted_children > policy.maximum_children() {
            return Err(CampaignCodecError::InvalidValue {
                reason: "progressive-widening child count exceeds policy",
            });
        }

        let power_law_children =
            power_law_children_capped(policy, completed_visits, policy.maximum_children())?;
        let permitted_children = policy
            .initial_children()
            .max(power_law_children)
            .min(policy.maximum_children());
        let required_completed_visits = if admitted_children < policy.initial_children() {
            0
        } else {
            u128::from(admitted_children) * u128::from(policy.minimum_visits_per_child())
        };
        let visit_floor_satisfied = u128::from(completed_visits) >= required_completed_visits;
        let eligible = admitted_children < permitted_children && visit_floor_satisfied;

        Ok(Self {
            permitted_children,
            required_completed_visits,
            visit_floor_satisfied,
            eligible,
        })
    }

    /// Returns the exact number of children currently permitted by policy.
    #[must_use]
    pub const fn permitted_children(self) -> u64 {
        self.permitted_children
    }

    /// Returns the visit floor for admitting the next child.
    ///
    /// The value is `u128` because a valid policy and admitted count can name a
    /// threshold above `u64::MAX`; such a threshold is intentionally
    /// unreachable by the `u64` completed-visit counter.
    #[must_use]
    pub const fn required_completed_visits(self) -> u128 {
        self.required_completed_visits
    }

    /// Returns whether the current completed visits satisfy the visit floor.
    #[must_use]
    pub const fn is_visit_floor_satisfied(self) -> bool {
        self.visit_floor_satisfied
    }

    /// Returns whether one additional distinct child may be admitted now.
    #[must_use]
    pub const fn is_eligible(self) -> bool {
        self.eligible
    }
}

/// Inverse-frequency coverage rarity denominator scale (`65_536`).
pub const RARITY_WEIGHT_SCALE: u64 = MAX_BRANCH_NOVELTY_OBSERVATIONS;

/// Owner-authenticated statistics required to score one PUCT edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PuctEdgeStatistics {
    parent_visits: u64,
    edge_visits: u64,
    reward_sum_micros: i64,
    prior_micros: u64,
    novelty_events: u64,
    rarity_mass: u64,
    fairness_reserved: bool,
}

impl PuctEdgeStatistics {
    /// Builds one internally consistent PUCT statistics input.
    ///
    /// The prior uses millionths, so `1_000_000` represents probability one.
    /// `novelty_events` is the count of globally unique coverage identities
    /// credited to the edge, and `rarity_mass` is the accumulated inverse-
    /// frequency rarity mass scaled by [`RARITY_WEIGHT_SCALE`]. Fairness is an
    /// exact owner-derived predicate whose policy bonus is applied at most
    /// once.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError::InvalidValue`] when edge visits exceed
    /// parent visits, the prior exceeds one, or a zero-visit edge carries a
    /// nonzero reward sum, novelty event count, or rarity mass.
    pub fn new(
        parent_visits: u64,
        edge_visits: u64,
        reward_sum_micros: i64,
        prior_micros: u64,
        novelty_events: u64,
        rarity_mass: u64,
        fairness_reserved: bool,
    ) -> Result<Self, CampaignCodecError> {
        if edge_visits > parent_visits {
            return Err(CampaignCodecError::InvalidValue {
                reason: "PUCT edge visits exceed parent visits",
            });
        }
        if prior_micros > GUIDANCE_MICROS_PER_UNIT {
            return Err(CampaignCodecError::InvalidValue {
                reason: "PUCT prior exceeds one",
            });
        }
        if edge_visits == 0 && (reward_sum_micros != 0 || novelty_events != 0 || rarity_mass != 0) {
            return Err(CampaignCodecError::InvalidValue {
                reason: "unvisited PUCT edge has reward, novelty, or rarity",
            });
        }
        Ok(Self {
            parent_visits,
            edge_visits,
            reward_sum_micros,
            prior_micros,
            novelty_events,
            rarity_mass,
            fairness_reserved,
        })
    }

    /// Returns completed visits credited to the parent.
    #[must_use]
    pub const fn parent_visits(self) -> u64 {
        self.parent_visits
    }

    /// Returns completed visits credited to the edge.
    #[must_use]
    pub const fn edge_visits(self) -> u64 {
        self.edge_visits
    }

    /// Returns the edge's signed reward sum in millionths.
    #[must_use]
    pub const fn reward_sum_micros(self) -> i64 {
        self.reward_sum_micros
    }

    /// Returns the exact prior probability in millionths.
    #[must_use]
    pub const fn prior_micros(self) -> u64 {
        self.prior_micros
    }

    /// Returns the count of globally unique coverage events credited to the edge.
    #[must_use]
    pub const fn novelty_events(self) -> u64 {
        self.novelty_events
    }

    /// Returns whether the edge has at least one owner-authenticated novelty event.
    #[must_use]
    pub const fn is_novel(self) -> bool {
        self.novelty_events != 0
    }

    /// Returns the accumulated inverse-frequency rarity mass scaled by [`RARITY_WEIGHT_SCALE`].
    #[must_use]
    pub const fn rarity_mass(self) -> u64 {
        self.rarity_mass
    }

    /// Returns whether the edge owns the current fairness reservation.
    #[must_use]
    pub const fn is_fairness_reserved(self) -> bool {
        self.fairness_reserved
    }
}

impl crate::codec::Canonical for PuctEdgeStatistics {
    fn encode(&self, encoder: &mut crate::codec::Encoder) {
        self.parent_visits.encode(encoder);
        self.edge_visits.encode(encoder);
        self.reward_sum_micros.encode(encoder);
        self.prior_micros.encode(encoder);
        self.novelty_events.encode(encoder);
        self.rarity_mass.encode(encoder);
        self.fairness_reserved.encode(encoder);
    }

    fn decode(decoder: &mut crate::codec::Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Self::new(
            u64::decode(decoder)?,
            u64::decode(decoder)?,
            i64::decode(decoder)?,
            u64::decode(decoder)?,
            u64::decode(decoder)?,
            u64::decode(decoder)?,
            bool::decode(decoder)?,
        )
    }
}

/// Exact decomposed fixed-point PUCT score matching `Crucible.Campaign.PuctScore`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PuctScore {
    mean_reward_micros: i64,
    exploration_bonus_micros: u64,
    novelty_bonus_micros: u64,
    rarity_bonus_micros: u64,
    fairness_bonus_micros: u64,
    total_micros: i64,
}

impl PuctScore {
    /// Returns a zero-valued score with every component set to `0`.
    #[must_use]
    pub const fn zero() -> Self {
        Self {
            mean_reward_micros: 0,
            exploration_bonus_micros: 0,
            novelty_bonus_micros: 0,
            rarity_bonus_micros: 0,
            fairness_bonus_micros: 0,
            total_micros: 0,
        }
    }

    /// Derives the deterministic score for one authenticated edge.
    ///
    /// Divisions of nonnegative terms round down, and the signed reward mean
    /// truncates toward zero. Novelty uses concave integer square-root scaling
    /// capped at `policy.novelty_cap_micros()`, and inverse-frequency rarity
    /// uses mean rarity mass scaled by [`RARITY_WEIGHT_SCALE`] and capped at
    /// `policy.rarity_cap_micros()`. Positive terms and the final sum saturate
    /// at `i64::MAX`; the final sum saturates at `i64::MIN` on the negative
    /// side.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError::InvalidValue`] only if the supplied
    /// statistics violate an invariant established by
    /// [`PuctEdgeStatistics::new`].
    pub fn derive(
        policy: PuctPolicy,
        statistics: PuctEdgeStatistics,
    ) -> Result<Self, CampaignCodecError> {
        if statistics.edge_visits > statistics.parent_visits
            || statistics.prior_micros > GUIDANCE_MICROS_PER_UNIT
            || (statistics.edge_visits == 0
                && (statistics.reward_sum_micros != 0
                    || statistics.novelty_events != 0
                    || statistics.rarity_mass != 0))
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "PUCT statistics are inconsistent",
            });
        }

        let mean_reward_micros = mean_reward(statistics);
        let exploration_bonus_micros = exploration_bonus(policy, statistics);
        let novelty_bonus_micros = novelty_bonus(policy, statistics);
        let rarity_bonus_micros = rarity_bonus(policy, statistics);
        let fairness_bonus_micros = if statistics.fairness_reserved {
            cap_positive(policy.fairness_bonus_micros())
        } else {
            0
        };
        let total = i128::from(mean_reward_micros)
            + i128::from(exploration_bonus_micros)
            + i128::from(novelty_bonus_micros)
            + i128::from(rarity_bonus_micros)
            + i128::from(fairness_bonus_micros);
        let total_micros = total.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;

        Ok(Self {
            mean_reward_micros,
            exploration_bonus_micros,
            novelty_bonus_micros,
            rarity_bonus_micros,
            fairness_bonus_micros,
            total_micros,
        })
    }

    /// Returns the signed mean-reward term in millionths.
    #[must_use]
    pub const fn mean_reward_micros(self) -> i64 {
        self.mean_reward_micros
    }

    /// Returns the nonnegative exploration term in millionths.
    #[must_use]
    pub const fn exploration_bonus_micros(self) -> u64 {
        self.exploration_bonus_micros
    }

    /// Returns the applied concave novelty term in millionths.
    #[must_use]
    pub const fn novelty_bonus_micros(self) -> u64 {
        self.novelty_bonus_micros
    }

    /// Returns the applied inverse-frequency rarity term in millionths.
    #[must_use]
    pub const fn rarity_bonus_micros(self) -> u64 {
        self.rarity_bonus_micros
    }

    /// Returns the applied fairness term in millionths.
    #[must_use]
    pub const fn fairness_bonus_micros(self) -> u64 {
        self.fairness_bonus_micros
    }

    /// Returns the saturated total score in millionths.
    #[must_use]
    pub const fn total_micros(self) -> i64 {
        self.total_micros
    }
}

fn mean_reward(statistics: PuctEdgeStatistics) -> i64 {
    if statistics.edge_visits == 0 {
        return 0;
    }
    let quotient = i128::from(statistics.reward_sum_micros) / i128::from(statistics.edge_visits);
    quotient.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn exploration_bonus(policy: PuctPolicy, statistics: PuctEdgeStatistics) -> u64 {
    let scale = u128::from(GUIDANCE_MICROS_PER_UNIT);
    let weighted_prior = u128::from(policy.exploration_weight_micros())
        * u128::from(statistics.prior_micros)
        / scale;
    let scaled_parent = u128::from(statistics.parent_visits) * scale * scale;
    let square_root_micros = integer_square_root(scaled_parent);
    let numerator = weighted_prior * square_root_micros / scale;
    let denominator = u128::from(statistics.edge_visits) + 1;
    let bonus = numerator / denominator;
    bonus.min(i64::MAX as u128) as u64
}

fn novelty_bonus(policy: PuctPolicy, statistics: PuctEdgeStatistics) -> u64 {
    let scale = u128::from(GUIDANCE_MICROS_PER_UNIT);
    let scaled_events = u128::from(statistics.novelty_events) * scale * scale;
    let sqrt_nov = integer_square_root(scaled_events);
    let raw = (u128::from(policy.novelty_bonus_micros()) * sqrt_nov) / scale;
    raw.min(u128::from(cap_positive(policy.novelty_cap_micros()))) as u64
}

fn rarity_bonus(policy: PuctPolicy, statistics: PuctEdgeStatistics) -> u64 {
    if statistics.edge_visits == 0 {
        return 0;
    }
    let scale = u128::from(GUIDANCE_MICROS_PER_UNIT);
    let denom = u128::from(statistics.edge_visits) * u128::from(RARITY_WEIGHT_SCALE);
    let mean_rarity_micros = (u128::from(statistics.rarity_mass) * scale) / denom;
    let raw = u128::from(policy.rarity_weight_micros()).saturating_mul(mean_rarity_micros) / scale;
    raw.min(u128::from(cap_positive(policy.rarity_cap_micros()))) as u64
}

const fn cap_positive(value: u64) -> u64 {
    if value > i64::MAX as u64 {
        i64::MAX as u64
    } else {
        value
    }
}

/// Returns `floor(sqrt(value))` without floating-point arithmetic.
fn integer_square_root(mut value: u128) -> u128 {
    let mut result = 0_u128;
    let mut bit = 1_u128 << 126;
    while bit > value {
        bit >>= 2;
    }
    while bit != 0 {
        if value >= result + bit {
            value -= result + bit;
            result = (result >> 1) + bit;
        } else {
            result >>= 1;
        }
        bit >>= 2;
    }
    result
}

fn power_law_children_capped(
    policy: ProgressiveWideningPolicy,
    completed_visits: u64,
    cap: u64,
) -> Result<u64, CampaignCodecError> {
    let k = policy.k();
    let value = match (policy.alpha().numerator(), policy.alpha().denominator()) {
        (0, 1) => ceil_ratio_capped(u128::from(k.numerator()), k.denominator(), cap),
        (1, 1) => ceil_ratio_capped(
            u128::from(k.numerator()) * u128::from(completed_visits),
            k.denominator(),
            cap,
        ),
        (1, 2) => square_root_ratio_capped(k.numerator(), k.denominator(), completed_visits, cap),
        _ => {
            return Err(CampaignCodecError::InvalidValue {
                reason: "unsupported progressive-widening exponent",
            });
        }
    };
    Ok(value)
}

fn ceil_ratio_capped(numerator: u128, denominator: u64, cap: u64) -> u64 {
    let denominator = u128::from(denominator);
    let quotient = numerator / denominator;
    let rounded = quotient + u128::from(!numerator.is_multiple_of(denominator));
    rounded.min(u128::from(cap)) as u64
}

/// Computes `min(cap, ceil(numerator * sqrt(visits) / denominator))`.
fn square_root_ratio_capped(numerator: u64, denominator: u64, visits: u64, cap: u64) -> u64 {
    if numerator == 0 || visits == 0 || cap == 0 {
        return 0;
    }
    let right = product_u64_factors(&[numerator, numerator, visits]);
    let reaches = |candidate: u64| {
        let left = product_u64_factors(&[candidate, denominator, candidate, denominator]);
        compare_u256(left, right) != Ordering::Less
    };
    if !reaches(cap) {
        return cap;
    }

    let mut low = 0_u64;
    let mut high = cap;
    while low < high {
        let middle = low + (high - low) / 2;
        if reaches(middle) {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    low
}

/// Multiplies at most four `u64` factors into little-endian `u256` limbs.
fn product_u64_factors(factors: &[u64]) -> [u64; 4] {
    let mut product = [1_u64, 0, 0, 0];
    for factor in factors {
        let mut carry = 0_u128;
        for limb in &mut product {
            let value = u128::from(*limb) * u128::from(*factor) + carry;
            *limb = value as u64;
            carry = value >> 64;
        }
        debug_assert_eq!(carry, 0);
    }
    product
}

fn compare_u256(left: [u64; 4], right: [u64; 4]) -> Ordering {
    left.iter().rev().cmp(right.iter().rev())
}

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- test fixtures use panic shortcuts for exact failure localization.
#[allow(clippy::expect_used)]
mod tests;
