//! Complete snapshot ancestry and reachable-object closure validation.

use super::budget::ExpectedBudgetSuccessor;
use super::*;

/// Bounded process-local validation state exposed to conformance tests.
#[cfg(feature = "test-support")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CampaignValidationCheckpointMetrics {
    /// Number of validated heads retained across all campaigns in this repository.
    pub retained_heads: usize,
    /// Number of snapshots in the authenticated ancestry of the selected head.
    pub ancestry_depth: usize,
    /// Conservative count of authenticated objects reachable from the selected head.
    pub closure_objects: usize,
    /// Fixed in-memory size of one retained checkpoint value.
    pub checkpoint_bytes: usize,
}

/// Bounded LRU cache of validated campaign snapshot heads.
///
/// Retains at most [`MAX_VALIDATED_HEADS`] entries and evicts only the
/// least-recently-used entry when full so active campaign working sets stay
/// warm across arbitrarily many commits. Stale recency-queue entries left by
/// updates or removals are compacted whenever the queue reaches twice the
/// capacity, keeping memory strictly bounded.
pub(super) struct ValidatedHeadsCache {
    entries: BTreeMap<ContentId, (ValidationCheckpoint, u64)>,
    order: VecDeque<(ContentId, u64)>,
    next_seq: u64,
}

impl ValidatedHeadsCache {
    pub(super) const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            order: VecDeque::new(),
            next_seq: 0,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn contains_key(&self, key: &ContentId) -> bool {
        self.entries.contains_key(key)
    }

    #[cfg(test)]
    pub(super) fn get(&self, key: &ContentId) -> Option<&ValidationCheckpoint> {
        self.entries.get(key).map(|(checkpoint, _)| checkpoint)
    }

    #[cfg(test)]
    pub(super) fn get_mut(&mut self, key: &ContentId) -> Option<&mut ValidationCheckpoint> {
        self.entries.get_mut(key).map(|(checkpoint, _)| checkpoint)
    }

    pub(super) fn get_and_touch(&mut self, key: &ContentId) -> Option<ValidationCheckpoint> {
        let checkpoint = self.entries.get(key).map(|(cp, _)| *cp)?;
        let seq = self.allocate_seq();
        if let Some((_, entry_seq)) = self.entries.get_mut(key) {
            *entry_seq = seq;
            self.order.push_back((*key, seq));
            self.compact_if_needed();
        }
        Some(checkpoint)
    }

    pub(super) fn insert(&mut self, key: ContentId, checkpoint: ValidationCheckpoint) {
        let seq = self.allocate_seq();
        self.entries.insert(key, (checkpoint, seq));
        self.order.push_back((key, seq));

        while self.entries.len() > MAX_VALIDATED_HEADS {
            let Some((oldest_key, oldest_seq)) = self.order.pop_front() else {
                break;
            };
            if self
                .entries
                .get(&oldest_key)
                .is_some_and(|(_, current_seq)| *current_seq == oldest_seq)
            {
                self.entries.remove(&oldest_key);
            }
        }
        self.compact_if_needed();
    }

    pub(super) fn remove(&mut self, key: &ContentId) -> Option<ValidationCheckpoint> {
        let removed = self.entries.remove(key).map(|(checkpoint, _)| checkpoint);
        if removed.is_some() {
            // Single-campaign linear commits remove the most recently inserted
            // parent immediately before inserting its child; pop O(1) directly.
            if self.order.back().is_some_and(|(k, _)| k == key) {
                self.order.pop_back();
            } else if self.order.front().is_some_and(|(k, _)| k == key) {
                self.order.pop_front();
            }
            self.compact_if_needed();
        }
        removed
    }

    #[cfg(test)]
    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    fn allocate_seq(&mut self) -> u64 {
        if let Some(next) = self.next_seq.checked_add(1) {
            let seq = self.next_seq;
            self.next_seq = next;
            return seq;
        }
        // Renumber live entries monotonically if the 64-bit counter ever
        // approaches saturation, avoiding wraparound collisions without panic.
        self.compact();
        let mut seq = 0_u64;
        for (key, entry_seq) in &mut self.order {
            if let Some((_, map_seq)) = self.entries.get_mut(key) {
                *map_seq = seq;
                *entry_seq = seq;
                seq += 1;
            }
        }
        self.next_seq = seq + 1;
        seq
    }

    fn compact_if_needed(&mut self) {
        if self.order.len() > MAX_VALIDATED_HEADS * 2 {
            self.compact();
        }
    }

    fn compact(&mut self) {
        self.order.retain(|(key, seq)| {
            self.entries
                .get(key)
                .is_some_and(|(_, current_seq)| *current_seq == *seq)
        });
    }
}

mod successors;

impl CampaignRepository {
    pub(super) fn simple_planner_issue_growth_upper(
        &self,
        parent: &LoadedSnapshot,
        child: &CampaignSnapshot,
    ) -> Result<usize, CampaignRepositoryError> {
        // Bounded finite Issues may publish several admissions at once. Charge
        // the actual changed trie positions and their newly linked leaf closure.
        let prior = parent.snapshot.roots();
        let next = child.roots();
        if prior.graph != next.graph
            || prior.observations != next.observations
            || prior.corpus != next.corpus
            || prior.coverage != next.coverage
            || prior.findings != next.findings
            || prior.pins != next.pins
        {
            return Err(integrity("simple-planner-issue-unexpected-root-change"));
        }
        let prior_ledger = self.parent_budget_ledger(parent)?;
        let next_ledger = self.read_budget_ledger(child.budget_ledger())?;
        let mut positions = BTreeSet::new();
        let mut roots = BTreeSet::new();
        let mut values = BTreeSet::new();
        for (old, new) in [
            (prior.exploration, next.exploration),
            (prior.accounting, next.accounting),
            (prior.coordination, next.coordination),
            (
                prior_ledger.request_spending(),
                next_ledger.request_spending(),
            ),
            (
                prior_ledger.request_admissions(),
                next_ledger.request_admissions(),
            ),
        ] {
            self.merkle.collect_changed_node_positions(
                old,
                new,
                &mut positions,
                &mut roots,
                &mut values,
                MAX_CAMPAIGN_CLOSURE_OBJECTS,
            )?;
        }

        let transition = child
            .transition()
            .ok_or_else(|| integrity("local-successor-checkpoint-shape"))?
            .content_id();
        let mut anchors = self.incremental_closure_anchors(parent, transition)?;
        let mut linked_ids = BTreeSet::new();
        self.verify_campaign_closures_anchored_cached_collect(
            [transition],
            &anchors,
            &mut ChoiceValidationCache::default(),
            Some(&mut linked_ids),
            None,
        )?;
        anchors.extend(linked_ids);
        let leaf_growth = self.verify_campaign_closures_anchored_cached(
            values,
            &anchors,
            &mut ChoiceValidationCache::default(),
        )?;

        // A root is visited once as an object and once at its trie position.
        // The snapshot and changed ledger are the remaining owner records.
        positions
            .len()
            .checked_add(roots.len())
            .and_then(|count| count.checked_add(leaf_growth))
            .and_then(|count| count.checked_add(1))
            .and_then(|count| count.checked_add(usize::from(prior_ledger != next_ledger)))
            .ok_or_else(|| integrity("campaign-closure-object-limit"))
    }

    /// Reports the bounded acceleration checkpoint for one campaign head.
    ///
    /// This diagnostic exists only with the `test-support` feature. It exposes
    /// counts rather than mutable cache state so conformance gates can verify
    /// bounds without acquiring repository internals or changing semantics.
    ///
    /// # Errors
    ///
    /// Returns an error when the campaign head is absent or fails complete
    /// ancestry and closure validation.
    #[cfg(feature = "test-support")]
    pub fn validation_checkpoint_metrics(
        &self,
        campaign: &str,
    ) -> Result<CampaignValidationCheckpointMetrics, CampaignRepositoryError> {
        let head = self.head(campaign)?;
        let checkpoint = self.load_validation_checkpoint(head.snapshot_id().content_id())?;

        Ok(CampaignValidationCheckpointMetrics {
            retained_heads: self.validation_checkpoints().len(),
            ancestry_depth: checkpoint.ancestry_depth,
            closure_objects: checkpoint.closure_objects,
            checkpoint_bytes: std::mem::size_of::<ValidationCheckpoint>(),
        })
    }

    /// Reports whether a content ID is present in the validation cache.
    ///
    /// This diagnostic performs no object or ref read and never validates or
    /// inserts a checkpoint. It exists so conformance tests can observe the
    /// failure-atomic cache state before any later read repairs a cache miss.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn has_retained_validation_checkpoint(&self, content: ContentId) -> bool {
        self.validation_checkpoints().contains_key(&content)
    }

    pub(super) fn validate_complete_head(
        &self,
        head: ContentId,
    ) -> Result<(), CampaignRepositoryError> {
        self.load_validation_checkpoint(head).map(|_| ())
    }

    pub(super) fn load_validation_checkpoint(
        &self,
        head: ContentId,
    ) -> Result<ValidationCheckpoint, CampaignRepositoryError> {
        if let Some(checkpoint) = self.validation_checkpoints().get_and_touch(&head) {
            return Ok(checkpoint);
        }

        let mut choice_cache = ChoiceValidationCache::default();
        let (ancestry_depth, lifecycle, genesis, derived_branch) =
            self.validate_snapshot_ancestry(head, &mut choice_cache, MAX_SNAPSHOT_ANCESTRY)?;
        let closure_objects = self.verify_campaign_closures_anchored_cached(
            [head],
            &BTreeSet::new(),
            &mut choice_cache,
        )?;
        let checkpoint = ValidationCheckpoint {
            ancestry_depth,
            closure_objects,
            lifecycle,
            genesis,
            derived_branch,
        };
        self.remember_validation_checkpoint(head, checkpoint);
        Ok(checkpoint)
    }

    pub(super) fn prepare_local_successor_checkpoint(
        &self,
        parent: ContentId,
        child: ContentId,
        action: Option<&CampaignControlAction>,
        closure_growth_upper: usize,
        budget_witness: &ExpectedBudgetSuccessor,
    ) -> Result<ValidationCheckpoint, CampaignRepositoryError> {
        // Transaction helpers have already authenticated their inputs and
        // constructed the exact owner delta. This final shape check prevents a
        // future caller from promoting an unrelated object while avoiding a
        // second walk over the immutable parent closure.
        let loaded = self.read_snapshot(child)?;
        if loaded.snapshot.parent().map(CampaignSnapshotId::content_id) != Some(parent)
            || optional_child(&loaded.envelope, "parent") != Some(parent)
            || loaded.snapshot.transition().is_none()
            || optional_child(&loaded.envelope, "transition").is_none()
        {
            return Err(integrity("local-successor-checkpoint-shape"));
        }
        let transition_content = optional_child(&loaded.envelope, "transition")
            .ok_or_else(|| integrity("local-successor-checkpoint-shape"))?;
        let parent_checkpoint = self.load_validation_checkpoint(parent)?;
        let (fact, budget_growth) =
            self.validate_local_budget_witness(parent, child, &loaded, budget_witness)?;
        let derived_branch = match fact {
            CampaignFact::CampaignDerived(derivation) => Some(DerivedBranchCheckpoint {
                snapshot: child,
                derivation: *derivation,
            }),
            _ => parent_checkpoint.derived_branch,
        };
        let parent_snapshot = self.read_snapshot(parent)?;
        let ancestry_depth = parent_checkpoint
            .ancestry_depth
            .checked_add(1)
            .ok_or_else(|| integrity("snapshot-ancestry-limit"))?;
        if ancestry_depth > MAX_SNAPSHOT_ANCESTRY {
            return Err(integrity("snapshot-ancestry-limit"));
        }
        let mut lifecycle = parent_checkpoint.lifecycle;
        if let Some(action) = action {
            lifecycle.apply(action)?;
        }
        // A transition may make a large, already-published object graph newly
        // reachable. Relative to exact parent-owned anchors, authenticate and
        // charge that complete new closure in addition to the conservative
        // bound for constructed snapshot and Merkle nodes, so a local
        // checkpoint never understates restart validation.
        let anchors = self.incremental_closure_anchors(&parent_snapshot, transition_content)?;
        let linked_objects = self.verify_campaign_closure_anchored(transition_content, &anchors)?;
        // The transaction's indexed admission delta bounds its new trie paths.
        // Cold ancestry validation independently reconstructs both index roots.
        let scan_growth = self.planner_scan_closure_growth(&loaded, fact)?;
        let closure_growth_upper = closure_growth_upper
            .checked_add(linked_objects)
            .and_then(|growth| growth.checked_add(budget_growth))
            .and_then(|growth| growth.checked_add(scan_growth))
            .ok_or_else(|| integrity("campaign-closure-object-limit"))?;
        let closure_objects = parent_checkpoint
            .closure_objects
            .checked_add(closure_growth_upper)
            .ok_or_else(|| integrity("campaign-closure-object-limit"))?;
        if closure_objects <= MAX_CAMPAIGN_CLOSURE_OBJECTS {
            return Ok(ValidationCheckpoint {
                ancestry_depth,
                closure_objects,
                lifecycle,
                genesis: parent_checkpoint.genesis,
                derived_branch,
            });
        }

        let mut choice_cache = ChoiceValidationCache::default();
        let (ancestry_depth, lifecycle, genesis, derived_branch) =
            self.validate_snapshot_ancestry(child, &mut choice_cache, MAX_SNAPSHOT_ANCESTRY)?;
        let closure_objects = self.verify_campaign_closures_anchored_cached(
            [child],
            &BTreeSet::new(),
            &mut choice_cache,
        )?;
        Ok(ValidationCheckpoint {
            ancestry_depth,
            closure_objects,
            lifecycle,
            genesis,
            derived_branch,
        })
    }

    pub(super) fn promote_local_successor(
        &self,
        parent: ContentId,
        child: ContentId,
        checkpoint: ValidationCheckpoint,
    ) {
        let mut checkpoints = self.validation_checkpoints();
        checkpoints.remove(&parent);
        checkpoints.insert(child, checkpoint);
        drop(checkpoints);

        let Some(observer) = &self.fact_observer else {
            return;
        };
        if let Ok(loaded) = self.read_snapshot(child)
            && let Some(fact_id) = loaded.snapshot.transition()
            && let Ok(fact) = self.read_fact(fact_id.content_id())
            && let Ok(ledger) = self.read_budget_ledger(loaded.snapshot.budget_ledger())
        {
            let observation = CampaignFactCommitObservation {
                campaign_id: loaded.snapshot.lineage().to_text(),
                fact_kind: fact.formal_kind_label().to_owned(),
                sequence: u64::try_from(checkpoint.ancestry_depth).unwrap_or(u64::MAX),
                budget_spent: ledger.spent_attempts(),
                budget_limit: u64::try_from(ledger.granted_attempts()).unwrap_or(u64::MAX),
            };
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                observer(observation);
            }));
        }
    }

    pub(super) fn promote_local_branch(&self, child: ContentId, checkpoint: ValidationCheckpoint) {
        self.remember_validation_checkpoint(child, checkpoint);
    }

    pub(super) fn evict_local_checkpoint(&self, content: ContentId) {
        self.validation_checkpoints().remove(&content);
    }

    pub(super) fn current_lifecycle(
        &self,
        head: ContentId,
    ) -> Result<ProjectedState, CampaignRepositoryError> {
        Ok(self.load_validation_checkpoint(head)?.lifecycle)
    }

    fn remember_validation_checkpoint(&self, head: ContentId, checkpoint: ValidationCheckpoint) {
        self.validation_checkpoints().insert(head, checkpoint);
    }

    fn validation_checkpoints(&self) -> std::sync::MutexGuard<'_, ValidatedHeadsCache> {
        match self.validated_heads.lock() {
            Ok(checkpoints) => checkpoints,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub(super) fn validate_snapshot_ancestry(
        &self,
        mut content_id: ContentId,
        choice_cache: &mut ChoiceValidationCache,
        maximum_depth: usize,
    ) -> Result<
        (
            usize,
            ProjectedState,
            ContentId,
            Option<DerivedBranchCheckpoint>,
        ),
        CampaignRepositoryError,
    > {
        enum LifecycleValidationAction {
            Control(CampaignControlAction),
            RequireRunning(&'static str),
        }

        let mut snapshots = BTreeSet::new();
        let mut verified_roots = BTreeSet::new();
        let mut seen_commands = BTreeSet::new();
        let mut expected_lineage = None;
        let mut actions = Vec::new();
        let mut derived_branch = None;
        let mut validated_generator_policies = BTreeSet::new();

        for depth in 1..=maximum_depth.min(MAX_SNAPSHOT_ANCESTRY) {
            if !snapshots.insert(content_id) {
                return Err(integrity("snapshot-ancestry-cycle"));
            }
            let loaded = self.read_snapshot(content_id)?;
            self.validate_snapshot_references_once(&loaded, &mut verified_roots)?;

            match expected_lineage {
                None => expected_lineage = Some(loaded.snapshot.lineage()),
                Some(lineage) if lineage != loaded.snapshot.lineage() => {
                    return Err(integrity("snapshot-ancestry-lineage-mismatch"));
                }
                Some(_) => {}
            }

            match (loaded.snapshot.parent(), loaded.snapshot.transition()) {
                (None, None) => {
                    self.validate_genesis_snapshot(&loaded)?;
                    actions.reverse();
                    let mut projected = ProjectedState::new();
                    for action in &actions {
                        match action {
                            LifecycleValidationAction::Control(action) => {
                                projected.apply(action)?;
                            }
                            LifecycleValidationAction::RequireRunning(reason) => {
                                if projected.visible != CampaignState::Running {
                                    return Err(integrity(reason));
                                }
                            }
                        }
                    }
                    return Ok((depth, projected, content_id, derived_branch));
                }
                (Some(parent), Some(transition)) => {
                    let (transition_fact, validated_planner_step) =
                        self.read_fact_with_planner_step(transition.content_id())?;
                    let parent_snapshot = self.read_snapshot(parent.content_id())?;
                    let budget_fact = transition_fact.clone();
                    match transition_fact {
                        CampaignFact::CampaignDerived(derivation) => {
                            self.validate_derivation_successor(
                                &parent_snapshot,
                                &loaded,
                                derivation,
                                &mut validated_generator_policies,
                            )?;
                            if derived_branch.is_none() {
                                derived_branch = Some(DerivedBranchCheckpoint {
                                    snapshot: content_id,
                                    derivation,
                                });
                            }
                        }
                        CampaignFact::ChoiceOpportunityDiscovered {
                            parent,
                            branch_point,
                            opportunity,
                        } => {
                            self.validate_choice_discovery_successor(
                                &parent_snapshot,
                                &loaded,
                                parent,
                                branch_point,
                                opportunity,
                            )?;
                        }
                        CampaignFact::ControlRequested(request) => {
                            if !seen_commands.insert(request.command) {
                                return Err(integrity("snapshot-ancestry-reused-mutation-command"));
                            }
                            if request.expected_snapshot != parent {
                                return Err(integrity("transition-precondition-parent-mismatch"));
                            }
                            self.validate_control_successor(
                                &parent_snapshot,
                                &loaded,
                                transition.content_id(),
                                &request,
                            )?;
                            actions.push(LifecycleValidationAction::Control(request.action));
                        }
                        CampaignFact::PinCommandAccepted(request) => {
                            if !seen_commands.insert(request.command) {
                                return Err(integrity("snapshot-ancestry-reused-mutation-command"));
                            }
                            if request.expected_snapshot != parent {
                                return Err(integrity("transition-precondition-parent-mismatch"));
                            }
                            self.validate_pin_successor(
                                &parent_snapshot,
                                &loaded,
                                transition.content_id(),
                                &request,
                            )?;
                        }
                        CampaignFact::DiscoveryRequested(request) => {
                            if !seen_commands.insert(request.command) {
                                return Err(integrity("snapshot-ancestry-reused-mutation-command"));
                            }
                            if request.expected_snapshot != parent {
                                return Err(integrity("transition-precondition-parent-mismatch"));
                            }
                            self.validate_discovery_request_successor(
                                &parent_snapshot,
                                &loaded,
                                transition.content_id(),
                                &request,
                            )?;
                        }
                        CampaignFact::SavepointCaptureRequested(request) => {
                            if !seen_commands.insert(request.command) {
                                return Err(integrity("snapshot-ancestry-reused-mutation-command"));
                            }
                            if request.expected_snapshot != parent {
                                return Err(integrity("transition-precondition-parent-mismatch"));
                            }
                            self.validate_savepoint_capture_successor(
                                &parent_snapshot,
                                &loaded,
                                transition.content_id(),
                                &request,
                                choice_cache,
                            )?;
                            actions.push(LifecycleValidationAction::RequireRunning(
                                "savepoint-capture-parent-is-not-running",
                            ));
                        }
                        CampaignFact::SavepointCaptureResolved(resolution) => {
                            if !seen_commands.insert(resolution.command) {
                                return Err(integrity("snapshot-ancestry-reused-mutation-command"));
                            }
                            if resolution.expected_snapshot != parent {
                                return Err(integrity("transition-precondition-parent-mismatch"));
                            }
                            self.validate_savepoint_capture_resolution_successor(
                                &parent_snapshot,
                                &loaded,
                                transition.content_id(),
                                &resolution,
                                choice_cache,
                            )?;
                        }
                        CampaignFact::SavepointContinuationSelected(selection) => {
                            if !seen_commands.insert(selection.command) {
                                return Err(integrity("snapshot-ancestry-reused-mutation-command"));
                            }
                            if selection.expected_snapshot != parent {
                                return Err(integrity("transition-precondition-parent-mismatch"));
                            }
                            self.validate_savepoint_continuation_successor(
                                &parent_snapshot,
                                &loaded,
                                transition.content_id(),
                                &selection,
                                choice_cache,
                            )?;
                            actions.push(LifecycleValidationAction::RequireRunning(
                                "savepoint-continuation-parent-is-not-running",
                            ));
                        }
                        CampaignFact::BranchRequestAccepted { request, summary } => {
                            let request_record = self.read_branch_request(request.content_id())?;
                            if let BranchRequestCause::Operator(command) = request_record.cause()
                                && !seen_commands.insert(command)
                            {
                                return Err(integrity("snapshot-ancestry-reused-mutation-command"));
                            }
                            let expected_summary = self.branch_acceptance_summary(
                                parent_snapshot.snapshot.roots().graph,
                                &request_record,
                            )?;
                            if summary != expected_summary {
                                return Err(integrity(
                                    "branch-request-acceptance-summary-mismatch",
                                ));
                            }
                            self.validate_branch_request_successor(
                                &parent_snapshot,
                                &loaded,
                                request,
                                transition.content_id(),
                            )?;
                        }
                        CampaignFact::ProposalIssued(proposal) => {
                            self.validate_proposal_successor(&parent_snapshot, &loaded, proposal)?;
                        }
                        CampaignFact::AttemptAdmitted(admission) => {
                            self.validate_attempt_admission_successor(
                                &parent_snapshot,
                                &loaded,
                                admission,
                            )?;
                        }
                        CampaignFact::PlannerAdvanced(step) => {
                            let validated_step =
                                validated_planner_step.as_ref().ok_or_else(|| {
                                    integrity("planner-step-transition-fact-was-not-validated")
                                })?;
                            self.validate_planner_step_successor(
                                &parent_snapshot,
                                &loaded,
                                step,
                                validated_step,
                            )?;
                        }
                        CampaignFact::ObservationCredited(observation) => {
                            self.validate_credited_observation_successor(
                                &parent_snapshot,
                                &loaded,
                                observation,
                                choice_cache,
                            )?;
                        }
                        CampaignFact::FindingPublished(finding) => {
                            self.validate_finding_successor(
                                &parent_snapshot,
                                &loaded,
                                finding,
                                choice_cache,
                            )?;
                        }
                        CampaignFact::ObjectiveEvaluationPublished(evaluation) => {
                            self.validate_objective_evaluation_successor(
                                &parent_snapshot,
                                &loaded,
                                evaluation,
                                choice_cache,
                            )?;
                        }
                        CampaignFact::AttemptClosed {
                            attempt,
                            ordinal,
                            disposition,
                        } => {
                            self.validate_attempt_closed_successor(
                                &parent_snapshot,
                                &loaded,
                                transition.content_id(),
                                attempt,
                                ordinal,
                                disposition,
                            )?;
                        }
                        _ => {
                            return Err(integrity("snapshot-transition-type-is-not-implemented"));
                        }
                    }
                    self.validate_budget_successor(&parent_snapshot, &loaded, &budget_fact)?;
                    content_id = parent.content_id();
                }
                _ => return Err(integrity("snapshot-parent-transition-shape")),
            }
        }
        Err(integrity("snapshot-ancestry-limit"))
    }

    pub(super) fn validate_genesis_snapshot(
        &self,
        loaded: &LoadedSnapshot,
    ) -> Result<(), CampaignRepositoryError> {
        self.validate_genesis_budget(&loaded.snapshot)?;
        let lineage = self.read_lineage(required_child(&loaded.envelope, "lineage")?)?;
        let roots = loaded.snapshot.roots();
        let expected_genesis = lineage.genesis_content().content_id();
        let corpus = self.merkle.inspect_shallow(roots.corpus)?;
        if corpus.entry_count() != 1
            || self.merkle.get(
                roots.corpus,
                map_key_hash("corpus.configuration", lineage.genesis().as_hash()),
            )? != Some(expected_genesis)
        {
            return Err(integrity("genesis-configuration-root-mismatch"));
        }
        let graph = self.merkle.inspect_shallow(roots.graph)?;
        if graph.entry_count() != 2
            || self.merkle.get(
                roots.graph,
                map_key_hash("graph.configuration", lineage.genesis().as_hash()),
            )? != Some(expected_genesis)
        {
            return Err(integrity("genesis-configuration-root-mismatch"));
        }
        let choice_index = self
            .merkle
            .get(roots.graph, choice_index_anchor_key())?
            .ok_or_else(|| integrity("genesis-choice-index-root-mismatch"))?;
        if self.merkle.inspect_shallow(choice_index)?.entry_count() != 0 {
            return Err(integrity("genesis-choice-index-root-mismatch"));
        }

        let exploration = self.merkle.inspect_shallow(roots.exploration)?;
        if exploration.entry_count() != 3 {
            return Err(integrity("genesis-exploration-index-root-mismatch"));
        }
        for (anchor, reason) in [
            (
                frontier_index_anchor_key(),
                "genesis-frontier-index-root-mismatch",
            ),
            (
                branch_request_index_anchor_key(),
                "genesis-branch-request-index-root-mismatch",
            ),
            (
                planner_scan_index_anchor_key(),
                "genesis-planner-scan-index-root-mismatch",
            ),
        ] {
            let index = self
                .merkle
                .get(roots.exploration, anchor)?
                .ok_or_else(|| integrity(reason))?;
            if self.merkle.inspect_shallow(index)?.entry_count() != 0 {
                return Err(integrity(reason));
            }
        }

        let empty_roots = [
            roots.observations,
            roots.coverage,
            roots.findings,
            roots.pins,
            roots.accounting,
            roots.coordination,
        ];
        for root in empty_roots {
            if self.merkle.inspect_shallow(root)?.entry_count() != 0 {
                return Err(integrity("genesis-nonconfiguration-root-is-not-empty"));
            }
        }
        if empty_roots.windows(2).any(|pair| pair[0] != pair[1]) {
            return Err(integrity("genesis-empty-roots-are-not-canonical"));
        }
        Ok(())
    }

    pub(super) fn validate_snapshot_references_once(
        &self,
        loaded: &LoadedSnapshot,
        verified_roots: &mut BTreeSet<ContentId>,
    ) -> Result<(), CampaignRepositoryError> {
        let lineage = self.read_lineage(required_child(&loaded.envelope, "lineage")?)?;
        if lineage.id()? != loaded.snapshot.lineage() {
            return Err(integrity("snapshot-lineage-logical-id"));
        }
        let policy = self.read_policy(required_child(&loaded.envelope, "active-policy")?)?;
        if policy.id()? != loaded.snapshot.active_policy()
            || policy.scenario() != lineage.scenario()
        {
            return Err(integrity("snapshot-policy-logical-id-or-scenario"));
        }
        for root in snapshot_roots(&loaded.snapshot) {
            if verified_roots.insert(root) {
                self.merkle.inspect_shallow(root)?;
            }
        }
        let roots = loaded.snapshot.roots();
        for (root, key, reason) in [
            (
                roots.graph,
                choice_index_anchor_key(),
                "current-campaign-choice-index-is-missing",
            ),
            (
                roots.exploration,
                frontier_index_anchor_key(),
                "current-campaign-frontier-index-is-missing",
            ),
            (
                roots.exploration,
                branch_request_index_anchor_key(),
                "current-campaign-branch-request-index-is-missing",
            ),
            (
                roots.exploration,
                planner_scan_index_anchor_key(),
                "current-campaign-planner-scan-index-is-missing",
            ),
        ] {
            self.merkle
                .get(root, key)?
                .ok_or_else(|| integrity(reason))?;
        }
        Ok(())
    }

    pub(super) fn verify_campaign_closure(
        &self,
        root: ContentId,
    ) -> Result<usize, CampaignRepositoryError> {
        self.verify_campaign_closure_anchored(root, &BTreeSet::new())
    }

    /// Reuses exact immutable roots only after complete head authentication.
    pub(super) fn authenticated_head_closure_anchors(
        &self,
        parent: &LoadedSnapshot,
    ) -> Result<BTreeSet<ContentId>, CampaignRepositoryError> {
        let mut anchors = BTreeSet::from([
            parent.envelope.content_id(),
            parent.snapshot.lineage().content_id(),
            parent.snapshot.active_policy().content_id(),
        ]);
        anchors.extend(snapshot_roots(&parent.snapshot));

        // These immutable basis records were authenticated with the parent.
        // Anchor their direct reusable roots as well because a new transition
        // can reference them without passing through the basis record itself.
        for basis in [
            parent.snapshot.lineage().content_id(),
            parent.snapshot.active_policy().content_id(),
        ] {
            let handle = self.blobs.read(basis, None)?;
            let envelope =
                ObjectEnvelope::from_canonical_bytes(&handle.read_all(MAX_ENVELOPE_BYTES)?)?;
            if envelope.content_id() != basis {
                return Err(integrity("incremental-closure-anchor-envelope-id"));
            }
            anchors.extend(envelope.children().iter().map(crate::ChildReference::id));
        }

        let roots = parent.snapshot.roots();
        if let Some(step) = self.merkle.get(roots.coordination, planner_head_key())? {
            anchors.insert(step);
            let envelope =
                self.require_record_kind(step, crate::CampaignRecordKind::PlannerStep)?;
            anchors.extend(envelope.children().iter().map(crate::ChildReference::id));
        }
        Ok(anchors)
    }
}

mod incremental;

#[cfg(test)]
mod cache_tests {
    use super::*;

    fn test_id(index: usize) -> ContentId {
        ContentId::for_bytes(ObjectKind::CampaignSnapshot, 1, &index.to_be_bytes())
    }

    fn test_checkpoint(depth: usize, genesis: ContentId) -> ValidationCheckpoint {
        ValidationCheckpoint {
            ancestry_depth: depth,
            closure_objects: depth * 4,
            lifecycle: ProjectedState::new(),
            genesis,
            derived_branch: None,
        }
    }

    #[test]
    fn validated_heads_cache_evicts_oldest_only_and_preserves_lru_hot_entries() {
        let mut cache = ValidatedHeadsCache::new();
        let genesis = test_id(0);

        for index in 0..MAX_VALIDATED_HEADS {
            cache.insert(test_id(index), test_checkpoint(index + 1, genesis));
        }
        assert_eq!(cache.len(), MAX_VALIDATED_HEADS);

        // Touch the oldest entry (index 0) so it becomes hot under LRU.
        let hot = cache.get_and_touch(&test_id(0));
        assert!(hot.is_some());

        // Insert 50 more entries; only entries 1..=50 should be evicted while
        // the touched entry (0) and the newest entries remain cached.
        for index in MAX_VALIDATED_HEADS..(MAX_VALIDATED_HEADS + 50) {
            cache.insert(test_id(index), test_checkpoint(index + 1, genesis));
        }
        assert_eq!(cache.len(), MAX_VALIDATED_HEADS);
        assert!(
            cache.contains_key(&test_id(0)),
            "recently touched entry must stay warm"
        );
        for evicted in 1..=50 {
            assert!(
                !cache.contains_key(&test_id(evicted)),
                "oldest untouched entry {evicted} must be evicted"
            );
        }
        for retained in 51..(MAX_VALIDATED_HEADS + 50) {
            assert!(
                cache.contains_key(&test_id(retained)),
                "newer entry {retained} must remain cached"
            );
        }

        // Linear remove+insert cycles keep recency queue strictly bounded.
        let mut prev = test_id(MAX_VALIDATED_HEADS + 49);
        for step in 0..(MAX_VALIDATED_HEADS * 4) {
            let next = test_id(100_000 + step);
            cache.remove(&prev);
            cache.insert(next, test_checkpoint(step + 1, genesis));
            assert!(cache.order.len() <= MAX_VALIDATED_HEADS * 2);
            prev = next;
        }
        assert_eq!(cache.len(), MAX_VALIDATED_HEADS);
    }
}
