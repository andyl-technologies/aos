//! Branch edge-visit partitioning, proposal priors, and PUCT guidance projections.

use super::*;

impl CampaignRepository {
    /// Rebuilds exact completed visits partitioned by semantic branch edge.
    ///
    /// The projection authenticates the complete supplied snapshot first, then
    /// follows the branch point's idempotent observation-credit index. Every
    /// credited observation must contain exactly one scoped path segment for
    /// `branch_point`, so duplicate observations and convergent causes cannot
    /// receive additional credit.
    ///
    /// # Errors
    ///
    /// Returns an error when the snapshot closure or ancestry is invalid, a
    /// credit/path basis is inconsistent, more than 65,536 credits are present,
    /// more than 128 MiB of canonical evidence would be inspected, or storage
    /// access fails.
    pub fn project_branch_edge_visits(
        &self,
        snapshot: crate::CampaignSnapshotId,
        branch_point: crate::BranchPointId,
    ) -> Result<crate::BranchEdgeVisitStatistics, CampaignRepositoryError> {
        self.validate_complete_head(snapshot.content_id())?;
        let loaded = self.read_snapshot(snapshot.content_id())?;
        self.project_branch_edge_visit_evidence(&loaded, branch_point, None)
            .map(|evidence| evidence.statistics)
    }

    /// Rebuilds the active policy's bounded PUCT scores for one branch point.
    ///
    /// The projection authenticates the exact snapshot once, derives its
    /// completed edge-visit partition, assigns canonical proposal priors,
    /// projects globally unique coverage identities and inverse-frequency
    /// rarity onto credited edges, folds policy-weighted verified finding
    /// occurrences into reward, and reserves fairness for the least-visited
    /// edge. The active policy must select tree search.
    ///
    /// # Errors
    ///
    /// Returns an error when the snapshot or edge evidence is invalid, the
    /// active policy is not tree search, a projection bound is exceeded, or
    /// storage access fails.
    pub fn project_branch_puct(
        &self,
        snapshot: crate::CampaignSnapshotId,
        branch_point: crate::BranchPointId,
    ) -> Result<crate::BranchPuctProjection, CampaignRepositoryError> {
        self.validate_complete_head(snapshot.content_id())?;
        let loaded = self.read_snapshot(snapshot.content_id())?;
        self.project_branch_puct_loaded(&loaded, branch_point)
    }

    pub(in crate::repository) fn project_branch_puct_loaded(
        &self,
        loaded: &LoadedSnapshot,
        branch_point: crate::BranchPointId,
    ) -> Result<crate::BranchPuctProjection, CampaignRepositoryError> {
        let policy = self.read_policy(loaded.snapshot.active_policy().content_id())?;
        let crate::ExplorerPolicy::TreeSearch { puct, .. } = policy.explorer() else {
            return Err(integrity(
                "branch-puct-projection-requires-tree-search-policy",
            ));
        };
        let evidence =
            self.project_branch_edge_visit_evidence(loaded, branch_point, Some(&policy))?;
        let coverage = self.project_branch_coverage_guidance(loaded, &evidence)?;
        let finding_weights = [
            crate::FindingKind::PropertyViolation,
            crate::FindingKind::Divergence,
            crate::FindingKind::Timeout,
            crate::FindingKind::GuestCrash,
        ]
        .into_iter()
        .filter_map(|kind| {
            policy
                .guidance()
                .get(kind.guidance_signal())
                .map(|weight| (kind, weight.weight_micros()))
        })
        .collect::<BTreeMap<_, _>>();
        let finding_events =
            self.project_branch_finding_events(loaded, &evidence, &finding_weights)?;
        let mut objective_rewards = self.project_branch_objective_rewards(
            loaded,
            &policy,
            std::iter::once((branch_point, &evidence)),
        )?;
        let proximity_weight_micros = policy
            .guidance()
            .get(crate::GUIDANCE_SIGNAL_ASSERTION_PROXIMITY)
            .map_or(0, |weight| weight.weight_micros());
        let proximity_scores_micros = if proximity_weight_micros == 0 {
            BTreeMap::new()
        } else {
            self.project_branch_proximity_scores(std::iter::once((branch_point, &evidence)))?
                .remove(&branch_point)
                .unwrap_or_default()
        };
        crate::BranchPuctProjection::new_with_evidence(
            loaded.snapshot.active_policy(),
            *puct,
            evidence.statistics,
            crate::exploration::BranchPuctProjectedEvidence {
                prior_weights: evidence.prior_weights,
                novelty_events: coverage.novelty_events,
                rarity_weights: coverage.rarity_weights,
                finding_weights,
                finding_events,
                objective_reward_micros: objective_rewards
                    .remove(&branch_point)
                    .unwrap_or_default(),
                proximity_weight_micros,
                proximity_scores_micros,
            },
        )
        .map_err(Into::into)
    }

    pub(in crate::repository) fn project_branch_puct_batch_loaded(
        &self,
        loaded: &LoadedSnapshot,
        branch_points: impl IntoIterator<Item = crate::BranchPointId>,
    ) -> Result<BTreeMap<crate::BranchPointId, crate::BranchPuctProjection>, CampaignRepositoryError>
    {
        let policy = self.read_policy(loaded.snapshot.active_policy().content_id())?;
        let crate::ExplorerPolicy::TreeSearch { puct, .. } = policy.explorer() else {
            return Err(integrity(
                "branch-puct-projection-requires-tree-search-policy",
            ));
        };
        let branch_points = branch_points.into_iter().collect::<BTreeSet<_>>();
        let evidence =
            self.project_branch_edge_visit_evidence_batch(loaded, &branch_points, &policy)?;
        let mut coverage = self.project_branch_coverage_guidance_batch(loaded, &evidence)?;
        let finding_weights = [
            crate::FindingKind::PropertyViolation,
            crate::FindingKind::Divergence,
            crate::FindingKind::Timeout,
            crate::FindingKind::GuestCrash,
        ]
        .into_iter()
        .filter_map(|kind| {
            policy
                .guidance()
                .get(kind.guidance_signal())
                .map(|weight| (kind, weight.weight_micros()))
        })
        .collect::<BTreeMap<_, _>>();
        let mut finding_events =
            self.project_branch_finding_events_batch(loaded, &evidence, &finding_weights)?;
        let mut objective_rewards = self.project_branch_objective_rewards(
            loaded,
            &policy,
            evidence
                .iter()
                .map(|(branch_point, evidence)| (*branch_point, evidence)),
        )?;
        let proximity_weight_micros = policy
            .guidance()
            .get(crate::GUIDANCE_SIGNAL_ASSERTION_PROXIMITY)
            .map_or(0, |weight| weight.weight_micros());
        let mut proximity_scores = if proximity_weight_micros == 0 {
            BTreeMap::new()
        } else {
            self.project_branch_proximity_scores(
                evidence
                    .iter()
                    .map(|(branch_point, evidence)| (*branch_point, evidence)),
            )?
        };
        evidence
            .into_iter()
            .map(|(branch_point, evidence)| {
                let coverage = coverage.remove(&branch_point).unwrap_or_default();
                crate::BranchPuctProjection::new_with_evidence(
                    loaded.snapshot.active_policy(),
                    *puct,
                    evidence.statistics,
                    crate::exploration::BranchPuctProjectedEvidence {
                        prior_weights: evidence.prior_weights,
                        novelty_events: coverage.novelty_events,
                        rarity_weights: coverage.rarity_weights,
                        finding_weights: finding_weights.clone(),
                        finding_events: finding_events.remove(&branch_point).unwrap_or_default(),
                        objective_reward_micros: objective_rewards
                            .remove(&branch_point)
                            .unwrap_or_default(),
                        proximity_weight_micros,
                        proximity_scores_micros: proximity_scores
                            .remove(&branch_point)
                            .unwrap_or_default(),
                    },
                )
                .map(|projection| (branch_point, projection))
                .map_err(Into::into)
            })
            .collect()
    }

    pub(in crate::repository) fn planner_candidate_guidance(
        &self,
        loaded: &LoadedSnapshot,
        projection: &crate::BranchPuctProjection,
        offer: &Proposal,
        cache: &mut PlannerCandidateProjectionCache,
    ) -> Result<crate::PlannerCandidateGuidance, CampaignRepositoryError> {
        if projection.branch_point() != offer.branch_point()
            || projection.policy() != loaded.snapshot.active_policy()
        {
            return Err(integrity(
                "planner-candidate-guidance-projection-basis-mismatch",
            ));
        }
        let semantic_id = self
            .read_planner_guidance_domain(
                offer.domain(),
                &mut cache.domains,
                &mut cache.domain_bytes,
            )?
            .semantic_id();
        let edge =
            crate::Selection::campaign_edge_id(offer.branch_point(), semantic_id, offer.value());
        let request = match cache.requests.get(&offer.request()) {
            Some(request) => Arc::clone(request),
            None => {
                let request = Arc::new(self.read_branch_request(offer.request().content_id())?);
                cache.requests.insert(offer.request(), Arc::clone(&request));
                request
            }
        };
        let raw_prior_weight = request
            .source()
            .prior_weight(offer.value())
            .ok_or_else(|| integrity("planner-offer-is-not-in-prior-source"))?;
        let evidence = if projection.edge_statistics().contains_key(&edge) {
            projection.candidate_evidence_with_prior(edge, raw_prior_weight)?
        } else {
            let cache_key = (projection.branch_point(), raw_prior_weight);
            let basis = match cache.prospective_priors.get(&cache_key).copied() {
                Some(basis) => basis,
                None => {
                    cache.prior_normalization_visits = charge_branch_prior_normalization_visits(
                        cache.prior_normalization_visits,
                        projection.edge_prior_weights().len(),
                    )?;
                    let basis = projection.prospective_prior_basis(raw_prior_weight)?;
                    cache.prospective_priors.insert(cache_key, basis);
                    basis
                }
            };
            projection.candidate_evidence_with_prior_basis(edge, basis)?
        };
        crate::PlannerCandidateGuidance::new_with_proximity(
            loaded.snapshot.planning_view().id()?,
            loaded.snapshot.active_policy(),
            crate::PlanningScanPosition::new(offer.branch_point(), offer.request()),
            offer.domain(),
            semantic_id,
            offer.value().clone(),
            offer.ordinal(),
            edge,
            evidence.statistics,
            evidence.novelty_events,
            evidence.objective_reward_micros,
            evidence.proximity_score_micros,
            evidence.finding_events,
        )
        .map_err(Into::into)
    }

    fn project_branch_edge_visit_evidence(
        &self,
        loaded: &LoadedSnapshot,
        branch_point: crate::BranchPointId,
        guidance_policy: Option<&CampaignPolicy>,
    ) -> Result<BranchEdgeVisitEvidence, CampaignRepositoryError> {
        self.project_branch_edge_visit_evidence_bounded(
            loaded,
            branch_point,
            guidance_policy,
            &mut BranchEdgeProjectionWork::default(),
        )
    }

    fn project_branch_edge_visit_evidence_batch(
        &self,
        loaded: &LoadedSnapshot,
        branch_points: &BTreeSet<crate::BranchPointId>,
        guidance_policy: &CampaignPolicy,
    ) -> Result<BTreeMap<crate::BranchPointId, BranchEdgeVisitEvidence>, CampaignRepositoryError>
    {
        let mut work = BranchEdgeProjectionWork::default();
        branch_points
            .iter()
            .map(|branch_point| {
                self.project_branch_edge_visit_evidence_bounded(
                    loaded,
                    *branch_point,
                    Some(guidance_policy),
                    &mut work,
                )
                .map(|evidence| (*branch_point, evidence))
            })
            .collect()
    }

    fn project_branch_edge_visit_evidence_bounded(
        &self,
        loaded: &LoadedSnapshot,
        branch_point: crate::BranchPointId,
        guidance_policy: Option<&CampaignPolicy>,
        work: &mut BranchEdgeProjectionWork,
    ) -> Result<BranchEdgeVisitEvidence, CampaignRepositoryError> {
        let Some(index) = self.merkle.get(
            loaded.snapshot.roots().observations,
            branch_credit_index_key(branch_point),
        )?
        else {
            return Ok(BranchEdgeVisitEvidence {
                statistics: crate::BranchEdgeVisitStatistics::new(
                    branch_point,
                    0,
                    BTreeMap::new(),
                )?,
                prior_weights: BTreeMap::new(),
                observations: Vec::new(),
            });
        };
        let indexed_visits = self.merkle.inspect_shallow(index)?.entry_count();
        work.total_credits = charge_branch_edge_visit_credits(work.total_credits, indexed_visits)?;

        let mut after = None;
        let mut edge_visits = BTreeMap::<crate::BranchEdgeId, u64>::new();
        let mut edge_prior_basis = BTreeMap::<crate::BranchEdgeId, AttemptProposalPrior>::new();
        let mut observations = Vec::new();
        observations
            .try_reserve_exact(
                usize::try_from(indexed_visits)
                    .map_err(|_| integrity("branch-edge-visit-projection-count"))?,
            )
            .map_err(|_| integrity("branch-edge-visit-projection-count"))?;
        let mut scanned = 0_u64;
        let mut eligible_visits = 0_u64;
        loop {
            let page = self.merkle.scan(index, after, PROJECTION_SCAN_PAGE_ITEMS)?;
            for (key, content) in page.entries() {
                let credit = self.read_expansion_credit(*content)?;
                work.evidence_bytes = charge_branch_edge_visit_evidence(
                    work.evidence_bytes,
                    credit.canonical_bytes().len(),
                )?;
                if credit.id().as_hash() != *key || credit.branch_point() != branch_point {
                    return Err(integrity("branch-edge-visit-credit-index-mismatch"));
                }

                let observation = self.decode_observation(credit.observation().content_id())?;
                work.evidence_bytes = charge_branch_edge_visit_evidence(
                    work.evidence_bytes,
                    observation.canonical_bytes().len(),
                )?;
                let attempt = self.read_attempt(observation.attempt().content_id())?;
                work.evidence_bytes = charge_branch_edge_visit_evidence(
                    work.evidence_bytes,
                    attempt.canonical_bytes().len(),
                )?;
                let path = self.read_branch_path(attempt.path().content_id())?;
                work.evidence_bytes = charge_branch_edge_visit_evidence(
                    work.evidence_bytes,
                    path.canonical_bytes().len(),
                )?;
                if observation.path() != attempt.path() {
                    return Err(integrity("branch-edge-visit-observation-path-mismatch"));
                }
                let mut matching = path
                    .segments()
                    .iter()
                    .filter(|segment| segment.branch_point() == branch_point);
                let edge = matching
                    .next()
                    .ok_or_else(|| integrity("branch-edge-visit-path-missing-branch-point"))?
                    .edge();
                if matching.next().is_some() {
                    return Err(integrity("branch-edge-visit-path-repeats-branch-point"));
                }
                let prior = self.attempt_proposal_prior(
                    loaded.snapshot.roots().accounting,
                    observation.attempt(),
                    &mut work.evidence_bytes,
                    &mut work.prior_cache,
                    &mut work.prior_request_cache,
                    &mut work.charged_prior_records,
                )?;
                scanned = scanned
                    .checked_add(1)
                    .ok_or_else(|| integrity("branch-edge-visit-count-overflow"))?;
                if guidance_policy.is_some_and(|policy| {
                    !execution_basis_is_guidance_eligible(policy, prior.cause)
                }) {
                    continue;
                }
                match edge_prior_basis.entry(edge) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(prior);
                    }
                    std::collections::btree_map::Entry::Occupied(mut entry) => {
                        let current = *entry.get();
                        if prior.admission_ordinal < current.admission_ordinal {
                            entry.insert(prior);
                        } else if prior.admission_ordinal == current.admission_ordinal
                            && prior.raw_weight != current.raw_weight
                        {
                            return Err(integrity("branch-edge-prior-basis-conflict"));
                        }
                    }
                }
                let visits = edge_visits.entry(edge).or_default();
                *visits = visits
                    .checked_add(1)
                    .ok_or_else(|| integrity("branch-edge-visit-count-overflow"))?;
                observations.push(BranchCreditedObservation {
                    observation: credit.observation(),
                    edge,
                    coverage: observation.coverage(),
                    properties: observation.properties(),
                });
                eligible_visits = eligible_visits
                    .checked_add(1)
                    .ok_or_else(|| integrity("branch-edge-visit-count-overflow"))?;
            }
            let Some(next) = page.next_after() else {
                break;
            };
            after = Some(next);
        }
        if scanned != indexed_visits {
            return Err(integrity("branch-edge-visit-credit-scan-mismatch"));
        }
        let prior_weights = edge_prior_basis
            .into_iter()
            .map(|(edge, prior)| (edge, prior.raw_weight))
            .collect::<BTreeMap<_, _>>();
        if prior_weights.keys().ne(edge_visits.keys()) {
            return Err(integrity("branch-edge-prior-partition-mismatch"));
        }
        Ok(BranchEdgeVisitEvidence {
            statistics: crate::BranchEdgeVisitStatistics::new(
                branch_point,
                eligible_visits,
                edge_visits,
            )?,
            prior_weights,
            observations,
        })
    }

    fn attempt_proposal_prior(
        &self,
        accounting: ContentId,
        attempt: AttemptId,
        evidence_bytes: &mut usize,
        cache: &mut BTreeMap<AttemptId, AttemptProposalPrior>,
        request_cache: &mut BTreeMap<BranchRequestId, Arc<BranchRequest>>,
        charged_records: &mut BTreeSet<ContentId>,
    ) -> Result<AttemptProposalPrior, CampaignRepositoryError> {
        if let Some(prior) = cache.get(&attempt).copied() {
            return Ok(prior);
        }

        let admission_content = self
            .merkle
            .get(
                accounting,
                map_key_content("accounting.attempt-execution-basis", attempt.content_id()),
            )?
            .ok_or_else(|| integrity("branch-edge-prior-attempt-is-not-admitted"))?;
        let admission = self.decode_attempt_admission(admission_content)?;
        charge_unique_branch_prior_record(
            charged_records,
            admission_content,
            || admission.canonical_bytes().len(),
            evidence_bytes,
        )?;
        if admission.attempt() != attempt {
            return Err(integrity("branch-edge-prior-attempt-basis-mismatch"));
        }
        let AttemptAdmissionRole::ExecutionBasis {
            proposal: Some(proposal_id),
            cause,
            admission_ordinal,
        } = admission.role()
        else {
            return Err(integrity("branch-edge-prior-requires-proposal-basis"));
        };

        let proposal = self.decode_proposal(proposal_id.content_id())?;
        charge_unique_branch_prior_record(
            charged_records,
            proposal_id.content_id(),
            || proposal.canonical_bytes().len(),
            evidence_bytes,
        )?;
        let request = match request_cache.get(&proposal.request()) {
            Some(request) => Arc::clone(request),
            None => {
                let request = Arc::new(self.read_branch_request(proposal.request().content_id())?);
                request_cache.insert(proposal.request(), Arc::clone(&request));
                request
            }
        };
        charge_unique_branch_prior_record(
            charged_records,
            proposal.request().content_id(),
            || request.canonical_bytes().len(),
            evidence_bytes,
        )?;
        if proposal.branch_point() != request.branch_point()
            || proposal.domain() != request.domain()
            || request.cause() != cause
        {
            return Err(integrity("branch-edge-prior-proposal-basis-mismatch"));
        }
        let raw_weight = request
            .source()
            .prior_weight(proposal.value())
            .ok_or_else(|| integrity("branch-edge-prior-proposal-is-not-in-source"))?;
        let prior = AttemptProposalPrior {
            admission_ordinal,
            raw_weight,
            cause,
        };
        cache.insert(attempt, prior);
        Ok(prior)
    }
}
