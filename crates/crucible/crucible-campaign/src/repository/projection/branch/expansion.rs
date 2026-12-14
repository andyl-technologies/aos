//! Finite expansion projection, continuation progress, and state persistence.

use super::*;

impl CampaignRepository {
    /// Projects and publishes one bounded static-continuation page.
    ///
    /// The page is derived from one authenticated historical or current
    /// snapshot. Its cursor is meaningful only for that immutable snapshot and
    /// branch point. Implementation-version 2 `all` generators and
    /// implementation-version 3 boundary-integer generators share the
    /// finite-source path. Static continuation state is independent of modeled
    /// observations, but every page still binds the source view's exact
    /// observation root. History-dependent generators remain fail-closed until
    /// their feedback owners are implemented.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid snapshot closure, fabricated or
    /// cross-branch cursor, invalid page size, unsupported generated request or
    /// inconsistent proposal/admission indexes, or store failure.
    pub fn project_finite_expansion(
        &self,
        source_snapshot: CampaignSnapshotId,
        branch_point: crate::BranchPointId,
        page_after: Option<BranchRequestId>,
        page_size: u32,
    ) -> Result<ExpansionStateId, CampaignRepositoryError> {
        self.validate_complete_head(source_snapshot.content_id())?;
        let state =
            self.recompute_finite_expansion(source_snapshot, branch_point, page_after, page_size)?;
        let state_id = state.id()?;
        let content = self.put_expansion_state(&state)?;
        if content != state_id.content_id() {
            return Err(integrity("expansion-state-publication-id-mismatch"));
        }
        self.read_expansion_state(content)?;
        Ok(state_id)
    }

    pub(in crate::repository) fn recompute_finite_expansion(
        &self,
        source_snapshot: CampaignSnapshotId,
        branch_point: crate::BranchPointId,
        page_after: Option<BranchRequestId>,
        page_size: u32,
    ) -> Result<ExpansionState, CampaignRepositoryError> {
        let loaded = self.read_snapshot(source_snapshot.content_id())?;
        let view = loaded.snapshot.planning_view();
        let view_id = view.id()?;
        let view_content = self.put_planning_view(&view)?;
        if view_content != view_id.content_id() {
            return Err(integrity("expansion-state-planning-view-id-mismatch"));
        }
        let inputs = self.derive_finite_expansion_inputs(&view, branch_point)?;
        let (continuations, next_after) = self.finite_continuation_page(
            CandidateViewRoots::from_roots(loaded.snapshot.roots())
                .with_request_admissions(self.parent_budget_ledger(&loaded)?.request_admissions()),
            inputs.requests,
            page_after,
            page_size,
        )?;
        ExpansionState::new(
            source_snapshot,
            view_id,
            branch_point,
            inputs.requests,
            inputs.proposals,
            inputs.admissions,
            view.observations(),
            crate::ExpansionStatistics {
                admitted_children: inputs.admitted_children,
                completed_visits: inputs.completed_visits,
                ..crate::ExpansionStatistics::default()
            },
            page_after,
            page_size,
            next_after,
            continuations,
        )
        .map_err(Into::into)
    }

    fn derive_finite_expansion_inputs(
        &self,
        view: &CampaignPlanningView,
        branch_point: crate::BranchPointId,
    ) -> Result<FiniteExpansionInputs, CampaignRepositoryError> {
        let mut requests = self.merkle.empty()?.content_id();
        let mut proposals = self.merkle.empty()?.content_id();
        let mut admissions = self.merkle.empty()?.content_id();

        let mut after = None;
        loop {
            let page = self
                .merkle
                .scan(view.exploration(), after, PROJECTION_SCAN_PAGE_ITEMS)?;
            for (key, value) in page.entries() {
                if *key == map_key_content("exploration.branch-request", *value) {
                    let request = self.read_branch_request(*value)?;
                    if request.branch_point() == branch_point {
                        let domain = self.read_choice_domain(request.domain().content_id())?;
                        if self.candidate_source_profile(&request, &domain)?.is_none() {
                            return Err(integrity(
                                "generated-expansion-projector-is-not-implemented",
                            ));
                        }
                        requests = self
                            .merkle
                            .insert(requests, projection_order_key(*value), *value)?
                            .content_id();
                    }
                } else if *key == map_key_content("exploration.proposal", *value) {
                    let proposal = self.read_proposal(*value)?;
                    if proposal.branch_point() == branch_point {
                        proposals = self
                            .merkle
                            .insert(proposals, projection_order_key(*value), *value)?
                            .content_id();
                    }
                }
            }
            let Some(next) = page.next_after() else {
                break;
            };
            after = Some(next);
        }

        let mut admitted_children = 0_u64;
        after = None;
        loop {
            let page = self
                .merkle
                .scan(view.accounting(), after, PROJECTION_SCAN_PAGE_ITEMS)?;
            for (key, value) in page.entries() {
                if *key != map_key_content("accounting.attempt-admission", *value) {
                    continue;
                }
                let admission = self.read_attempt_admission(*value)?;
                let (proposal, is_execution_basis) = match admission.role() {
                    AttemptAdmissionRole::ExecutionBasis {
                        proposal: Some(proposal),
                        ..
                    } => (proposal, true),
                    AttemptAdmissionRole::AdditionalCause { proposal } => (proposal, false),
                    AttemptAdmissionRole::ExecutionBasis { proposal: None, .. } => continue,
                };
                if self.read_proposal(proposal.content_id())?.branch_point() != branch_point {
                    continue;
                }
                admissions = self
                    .merkle
                    .insert(admissions, projection_order_key(*value), *value)?
                    .content_id();
                if is_execution_basis {
                    admitted_children = admitted_children
                        .checked_add(1)
                        .ok_or_else(|| integrity("expansion-admitted-child-count-overflow"))?;
                }
            }
            let Some(next) = page.next_after() else {
                break;
            };
            after = Some(next);
        }

        Ok(FiniteExpansionInputs {
            requests,
            proposals,
            admissions,
            admitted_children,
            completed_visits: self.branch_completed_visits(view.observations(), branch_point)?,
        })
    }

    pub(in crate::repository) fn branch_completed_visits(
        &self,
        observation_root: ContentId,
        branch_point: crate::BranchPointId,
    ) -> Result<u64, CampaignRepositoryError> {
        let Some(index) = self
            .merkle
            .get(observation_root, branch_credit_index_key(branch_point))?
        else {
            return Ok(0);
        };
        Ok(self.merkle.inspect_shallow(index)?.entry_count())
    }

    fn finite_continuation_page(
        &self,
        view: CandidateViewRoots,
        request_root: ContentId,
        page_after: Option<BranchRequestId>,
        page_size: u32,
    ) -> Result<
        (
            BTreeMap<BranchRequestId, crate::ContinuationState>,
            Option<BranchRequestId>,
        ),
        CampaignRepositoryError,
    > {
        let limit =
            usize::try_from(page_size).map_err(|_| integrity("expansion-page-size-is-invalid"))?;
        let after_key = page_after.map(|request| projection_order_key(request.content_id()));
        if let Some(request) = page_after
            && self
                .merkle
                .get(request_root, projection_order_key(request.content_id()))?
                != Some(request.content_id())
        {
            return Err(integrity("expansion-page-cursor-is-not-in-request-root"));
        }

        let page = self.merkle.scan(request_root, after_key, limit)?;
        let mut continuations = BTreeMap::new();
        for (key, value) in page.entries() {
            if *key != projection_order_key(*value) {
                return Err(integrity("expansion-request-order-index-mismatch"));
            }
            let request_id = BranchRequestId::from_content_id(*value)?;
            let request = self.read_branch_request(*value)?;
            let state = self.continuation_state(view, request_id, &request)?;
            continuations.insert(request_id, state);
        }
        let next_after = if page.next_after().is_some() {
            continuations.last_key_value().map(|entry| *entry.0)
        } else {
            None
        };
        Ok((continuations, next_after))
    }

    pub(in crate::repository) fn continuation_state(
        &self,
        view: CandidateViewRoots,
        request_id: BranchRequestId,
        request: &BranchRequest,
    ) -> Result<crate::ContinuationState, CampaignRepositoryError> {
        let completed_visits =
            self.branch_completed_visits(view.observations, request.branch_point())?;
        self.continuation_state_with_completed_visits(view, request_id, request, completed_visits)
    }

    pub(in crate::repository) fn continuation_state_with_completed_visits(
        &self,
        view: CandidateViewRoots,
        request_id: BranchRequestId,
        request: &BranchRequest,
        completed_visits: u64,
    ) -> Result<crate::ContinuationState, CampaignRepositoryError> {
        let domain = self.read_choice_domain(request.domain().content_id())?;
        let progress = self.continuation_progress(view, request_id, request, &domain)?;
        continuation_state_after_progress(
            progress.profile,
            progress.proposed,
            progress.pending,
            progress.next_candidate.is_some(),
            request.budget().maximum_proposals(),
            completed_visits,
        )
    }

    pub(in crate::repository) fn continuation_state_after_observation(
        &self,
        view: CandidateViewRoots,
        request_id: BranchRequestId,
        request: &BranchRequest,
        observation: &Observation,
        completed_visits: u64,
    ) -> Result<crate::ContinuationState, CampaignRepositoryError> {
        let domain = self.read_choice_domain(request.domain().content_id())?;
        let progress = self.continuation_progress(view, request_id, request, &domain)?;
        if progress.profile != CandidateSourceProfile::CorpusMutation {
            return continuation_state_after_progress(
                progress.profile,
                progress.proposed,
                progress.pending,
                progress.next_candidate.is_some(),
                request.budget().maximum_proposals(),
                completed_visits,
            );
        }
        if progress.proposed >= request.budget().maximum_proposals() {
            return continuation_state_after_progress(
                progress.profile,
                progress.proposed,
                progress.pending,
                false,
                request.budget().maximum_proposals(),
                completed_visits,
            );
        }

        let attempt = self.read_attempt(observation.attempt().content_id())?;
        let additional_selection = match attempt.start() {
            AttemptStart::Branch { selection, .. } => Some(selection),
            AttemptStart::Discover { .. } | AttemptStart::AfterAttempt { .. } => None,
        };
        let proposed = self.proposed_values_before(
            view.exploration,
            request_id,
            progress
                .proposed
                .checked_add(1)
                .ok_or_else(|| integrity("planner-candidate-ordinal-overflow"))?,
        )?;
        let has_next_candidate = self
            .corpus_mutation_candidates(request, &domain, view, additional_selection)?
            .into_iter()
            .any(|candidate| !proposed.contains(&candidate));
        continuation_state_after_progress(
            progress.profile,
            progress.proposed,
            progress.pending,
            has_next_candidate,
            request.budget().maximum_proposals(),
            completed_visits,
        )
    }

    pub(in crate::repository) fn continuation_progress(
        &self,
        view: CandidateViewRoots,
        request_id: BranchRequestId,
        request: &BranchRequest,
        domain: &ChoiceDomain,
    ) -> Result<ContinuationProgress, CampaignRepositoryError> {
        let profile = self
            .candidate_source_profile(request, domain)?
            .ok_or_else(|| integrity("generated-expansion-projector-is-not-implemented"))?;
        let maximum_proposals = request.budget().maximum_proposals();
        let check_count = profile
            .count()
            .unwrap_or(maximum_proposals)
            .min(maximum_proposals);
        // Snapshot-bound callers supply the ledger index that each successor
        // recomputes from admitted proposals. Cold ancestry checks every
        // predecessor and exact root delta, so the head ordinal and indexed
        // admission count replace a history-wide scan without losing density.
        let (proposed, pending) =
            if let ContinuationProgressBasis::Indexed(admissions_root) = view.progress_basis {
                let head = self
                    .merkle
                    .get(view.exploration, proposal_head_key(request_id))?;
                let proposed = match head {
                    Some(content) => {
                        let proposal = self.read_proposal(content)?;
                        let ordinal = proposal.ordinal();
                        if proposal.request() != request_id
                            || ordinal == 0
                            || ordinal > check_count
                            || self
                                .merkle
                                .get(view.exploration, proposal_ordinal_key(request_id, ordinal))?
                                != Some(content)
                            || self.merkle.get(
                                view.exploration,
                                map_key_content("exploration.proposal", content),
                            )? != Some(content)
                        {
                            return Err(integrity("finite-expansion-proposal-index-mismatch"));
                        }
                        if ordinal < check_count
                            && self
                                .merkle
                                .get(
                                    view.exploration,
                                    proposal_ordinal_key(request_id, ordinal + 1),
                                )?
                                .is_some()
                        {
                            return Err(integrity("finite-expansion-proposal-head-is-stale"));
                        }
                        ordinal
                    }
                    None => {
                        if self
                            .merkle
                            .get(view.exploration, proposal_ordinal_key(request_id, 1))?
                            .is_some()
                        {
                            return Err(integrity("finite-expansion-proposal-head-is-missing"));
                        }
                        0
                    }
                };
                let admitted = match self
                    .merkle
                    .get(admissions_root, request_admissions_key(request_id))?
                {
                    Some(root) => self.merkle.inspect_shallow(root)?.entry_count(),
                    None => 0,
                };
                if admitted > proposed {
                    return Err(integrity("finite-expansion-admission-index-mismatch"));
                }
                (proposed, admitted != proposed)
            } else if matches!(
                view.progress_basis,
                ContinuationProgressBasis::UnpublishedAccounting
            ) {
                self.scan_continuation_progress(view, request_id, check_count)?
            } else {
                return Err(integrity("continuation-progress-requires-admissions-basis"));
            };

        Ok(ContinuationProgress {
            profile,
            proposed,
            pending,
            next_candidate: if profile == CandidateSourceProfile::CorpusMutation
                && proposed < maximum_proposals
            {
                self.corpus_mutation_next_candidate(
                    request,
                    domain,
                    view,
                    proposed
                        .checked_add(1)
                        .ok_or_else(|| integrity("planner-candidate-ordinal-overflow"))?,
                )?
            } else {
                None
            },
        })
    }

    fn scan_continuation_progress(
        &self,
        view: CandidateViewRoots,
        request_id: BranchRequestId,
        check_count: u64,
    ) -> Result<(u64, bool), CampaignRepositoryError> {
        let mut proposed = 0_u64;
        let mut pending = false;
        for ordinal in 1..=check_count {
            let Some(content) = self
                .merkle
                .get(view.exploration, proposal_ordinal_key(request_id, ordinal))?
            else {
                break;
            };
            let proposal = self.read_proposal(content)?;
            if proposal.request() != request_id
                || proposal.ordinal() != ordinal
                || self.merkle.get(
                    view.exploration,
                    map_key_content("exploration.proposal", content),
                )? != Some(content)
            {
                return Err(integrity("finite-expansion-proposal-index-mismatch"));
            }
            proposed = ordinal;

            let Some(admission_content) = self.merkle.get(
                view.accounting,
                map_key_content("accounting.proposal-admission", content),
            )?
            else {
                pending = true;
                continue;
            };
            if self.merkle.get(
                view.accounting,
                map_key_content("accounting.attempt-admission", admission_content),
            )? != Some(admission_content)
            {
                return Err(integrity("finite-expansion-admission-index-mismatch"));
            }
            let admission = self.read_attempt_admission(admission_content)?;
            let admitted_proposal = match admission.role() {
                AttemptAdmissionRole::ExecutionBasis {
                    proposal: Some(proposal),
                    ..
                }
                | AttemptAdmissionRole::AdditionalCause { proposal } => proposal,
                AttemptAdmissionRole::ExecutionBasis { proposal: None, .. } => {
                    return Err(integrity("finite-expansion-discovery-admission"));
                }
            };
            if admitted_proposal.content_id() != content {
                return Err(integrity("finite-expansion-proposal-admission-mismatch"));
            }
        }
        Ok((proposed, pending))
    }

    /// Returns whether the next exact ordinal requires progressive PUCT input.
    pub(in crate::repository) fn next_candidate_scores_intervals(
        &self,
        view: CandidateViewRoots,
        request_id: BranchRequestId,
        request: &BranchRequest,
        domain: &ChoiceDomain,
    ) -> Result<bool, CampaignRepositoryError> {
        let Some(CandidateSourceProfile::ProgressiveInteger { initial_count, .. }) =
            self.candidate_source_profile(request, domain)?
        else {
            return Ok(false);
        };
        Ok(self
            .merkle
            .get(
                view.exploration,
                proposal_ordinal_key(request_id, initial_count),
            )?
            .is_some())
    }

    pub(in crate::repository) fn put_expansion_state(
        &self,
        state: &ExpansionState,
    ) -> Result<ContentId, CampaignRepositoryError> {
        self.put_envelope(ObjectEnvelope::for_record(
            crate::CampaignRecordKind::ExpansionState,
            crate::object::content_children(state.content_children())?,
            state.canonical_bytes(),
        )?)
    }
}
