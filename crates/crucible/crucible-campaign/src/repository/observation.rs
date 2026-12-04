//! Exact observation publication and imported root-owner validation.

use super::*;
use crate::ObservationCondition;

struct ObservationProjection {
    disposition: ObservationDisposition,
    credits: Vec<ExpansionCredit>,
    indexed_path: Option<(ConfigurationArtifactId, BranchPathId)>,
    frontier_updates: Vec<(
        BranchRequestId,
        crate::BranchPointId,
        crate::ContinuationState,
    )>,
    graph: BTreeMap<CampaignHash, ContentId>,
    choice_index: BTreeMap<CampaignHash, ContentId>,
    exploration: BTreeMap<CampaignHash, ContentId>,
    observations: BTreeMap<CampaignHash, ContentId>,
    corpus: BTreeMap<CampaignHash, ContentId>,
    coverage: BTreeMap<CampaignHash, ContentId>,
    accounting: BTreeMap<CampaignHash, ContentId>,
}

mod candidate_validation;
mod strict_order;

impl CampaignRepository {
    /// Publishes one fully validated immutable executor result without advancing a campaign.
    ///
    /// This is the executor-to-coordinator handoff. Validation authenticates
    /// the attempt, child scenario binding, modeled evidence, and discovered
    /// choices before the first bundle object is stored. The coordinator later
    /// incorporates the returned observation through [`Self::publish_observation`].
    ///
    /// # Errors
    ///
    /// Returns an error without writing a bundle member when the candidate or
    /// an already-published dependency is missing, corrupt, or inconsistent.
    /// Storage failure during publication may leave harmless content-addressed
    /// bundle members for ordinary garbage collection.
    pub fn publish_observation_candidate(
        &self,
        candidate: &ObservationCandidate,
    ) -> Result<ObservationId, CampaignRepositoryError> {
        self.validate_observation_candidate(candidate)?;

        // Stage every canonical bundle object in dependency order and verify
        // all content identities before committing them in batched puts.
        let mut staged_ids = BTreeSet::new();
        let mut staged: Vec<(ContentId, BlobHandle)> = Vec::new();

        for discovery in candidate.discovered_choices() {
            let domain = stage_choice_domain(discovery.domain(), &mut staged_ids, &mut staged)?;
            let declaration =
                stage_selectable(discovery.declaration(), &mut staged_ids, &mut staged)?;
            let opportunity =
                stage_choice_opportunity(discovery.opportunity(), &mut staged_ids, &mut staged)?;
            if domain != discovery.domain().id()?.content_id()
                || declaration != discovery.declaration().id()?.content_id()
                || opportunity != discovery.opportunity().id()?.content_id()
            {
                return Err(integrity("observation-choice-publication-id-mismatch"));
            }
        }
        for selection in candidate.produced_selections() {
            let selection_id = stage_envelope(
                ObjectEnvelope::for_record(
                    crate::CampaignRecordKind::Selection,
                    crate::object::content_children(selection.content_children())?,
                    selection.canonical_bytes(),
                )?,
                &mut staged_ids,
                &mut staged,
            );
            if selection_id != selection.id()?.content_id() {
                return Err(integrity("observation-selection-publication-id-mismatch"));
            }
        }
        let child = stage_envelope(
            ObjectEnvelope::for_record(
                crate::CampaignRecordKind::ConfigurationArtifact,
                crate::object::content_children(candidate.child().content_children())?,
                candidate.child().canonical_bytes(),
            )?,
            &mut staged_ids,
            &mut staged,
        );
        let measurements = stage_envelope(
            ObjectEnvelope::for_measurement_set(candidate.measurements())?,
            &mut staged_ids,
            &mut staged,
        );
        let properties = stage_envelope(
            ObjectEnvelope::for_record(
                crate::CampaignRecordKind::PropertyVerdictSet,
                crate::object::content_children(candidate.properties().content_children())?,
                candidate.properties().canonical_bytes(),
            )?,
            &mut staged_ids,
            &mut staged,
        );
        let coverage = stage_envelope(
            ObjectEnvelope::for_record(
                crate::CampaignRecordKind::CoverageProjection,
                crate::object::content_children(candidate.coverage().content_children())?,
                candidate.coverage().canonical_bytes(),
            )?,
            &mut staged_ids,
            &mut staged,
        );
        let mut trace_id = None;
        if let Some(bytes) = candidate.resolved_effect_trace() {
            let trace = candidate
                .observation()
                .resolved_effect_trace()
                .ok_or_else(|| integrity("observation-trace-identity-missing"))?;
            trace_id = Some(trace);
            if staged_ids.insert(trace) {
                staged.push((trace, BlobHandle::from_bytes(bytes.to_vec())));
            }
        }
        let observation = stage_envelope(
            ObjectEnvelope::for_record_versioned(
                crate::CampaignRecordKind::Observation,
                candidate.observation().schema_version(),
                crate::object::content_children(candidate.observation().content_children())?,
                candidate.observation().canonical_bytes(),
            )?,
            &mut staged_ids,
            &mut staged,
        );

        if child != candidate.observation().child_content().content_id()
            || measurements != candidate.observation().measurements().content_id()
            || properties != candidate.observation().properties().content_id()
            || coverage != candidate.observation().coverage().content_id()
            || observation != candidate.observation().id()?.content_id()
        {
            return Err(integrity("observation-candidate-publication-id-mismatch"));
        }

        self.put_observation_candidate_batch(&staged, trace_id)?;
        self.verify_campaign_closure(observation)?;
        ObservationId::from_content_id(observation).map_err(Into::into)
    }

    fn put_observation_candidate_batch(
        &self,
        objects: &[(ContentId, BlobHandle)],
        trace_id: Option<ContentId>,
    ) -> Result<(), CampaignRepositoryError> {
        // Respect the SQLite leaf's 64-object / 4 MiB batch ceiling while
        // committing an ordinary observation bundle in a single batch call.
        const MAX_OBJECTS: usize = 64;
        const MAX_BYTES: u64 = 1024 * 1024;

        let mut chunk_start = 0;
        let mut chunk_bytes = 0_u64;
        for (index, (id, handle)) in objects.iter().enumerate() {
            let len = handle.logical_length();
            if len > MAX_BYTES {
                self.commit_observation_batch(&objects[chunk_start..index], trace_id)?;
                let receipt = self.blobs.put_if_absent(*id, handle)?;
                if receipt.id != *id {
                    return Err(observation_receipt_mismatch(*id, trace_id));
                }
                chunk_start = index + 1;
                chunk_bytes = 0;
                continue;
            }
            if index - chunk_start == MAX_OBJECTS || chunk_bytes.saturating_add(len) > MAX_BYTES {
                self.commit_observation_batch(&objects[chunk_start..index], trace_id)?;
                chunk_start = index;
                chunk_bytes = 0;
            }
            chunk_bytes = chunk_bytes.saturating_add(len);
        }
        self.commit_observation_batch(&objects[chunk_start..], trace_id)
    }

    fn commit_observation_batch(
        &self,
        objects: &[(ContentId, BlobHandle)],
        trace_id: Option<ContentId>,
    ) -> Result<(), CampaignRepositoryError> {
        if objects.is_empty() {
            return Ok(());
        }
        let receipts = self.blobs.put_many_if_absent(objects)?;
        if receipts.len() != objects.len() {
            return Err(integrity("store-batch-receipt-mismatch"));
        }
        for (receipt, (id, _)) in receipts.iter().zip(objects) {
            if receipt.id != *id {
                return Err(observation_receipt_mismatch(*id, trace_id));
            }
        }
        Ok(())
    }

    /// Publishes a canonical exact measurement set without advancing a campaign.
    ///
    /// # Errors
    ///
    /// Returns an error when referenced evidence is absent, corrupt, or cannot
    /// be stored and authenticated.
    pub fn publish_measurement_set(
        &self,
        value: &MeasurementSet,
    ) -> Result<MeasurementSetId, CampaignRepositoryError> {
        self.preflight_evidence_children(value.content_children())?;
        let content = self.put_measurement_set(value)?;
        MeasurementSetId::from_content_id(content).map_err(Into::into)
    }

    /// Publishes a canonical exact property-verdict set without advancing a campaign.
    ///
    /// # Errors
    ///
    /// Returns an error when referenced evidence is absent, corrupt, or cannot
    /// be stored and authenticated.
    pub fn publish_property_verdict_set(
        &self,
        value: &PropertyVerdictSet,
    ) -> Result<PropertyVerdictSetId, CampaignRepositoryError> {
        self.preflight_evidence_children(value.content_children())?;
        let content = self.put_property_verdict_set(value)?;
        PropertyVerdictSetId::from_content_id(content).map_err(Into::into)
    }

    /// Publishes a canonical exact coverage projection without advancing a campaign.
    ///
    /// # Errors
    ///
    /// Returns an error when referenced evidence is absent, corrupt, or cannot
    /// be stored and authenticated.
    pub fn publish_coverage_projection(
        &self,
        value: &CoverageProjection,
    ) -> Result<CoverageProjectionId, CampaignRepositoryError> {
        self.preflight_evidence_children(value.content_children())?;
        let content = self.put_coverage_projection(value)?;
        CoverageProjectionId::from_content_id(content).map_err(Into::into)
    }

    /// Publishes one canonical or conflicting modeled observation atomically.
    ///
    /// The attempt must already have one authenticated execution-basis
    /// admission. Repeating the same observation returns its original
    /// transition. A different result for a completed attempt is retained in a
    /// conflict index without replacing the canonical graph child or evidence.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale parent, unadmitted attempt, invalid evidence
    /// closure, strict-order gap, graph conflict, or failed final ref CAS.
    pub fn publish_observation(
        &self,
        name: &str,
        expected_snapshot: CampaignSnapshotId,
        observation: &Observation,
    ) -> Result<ObservationResult, CampaignRepositoryError> {
        let _guard = self.lock_mutation()?;
        let campaign_ref = campaign_ref(name)?;
        let current_content = self
            .refs
            .read_ref(&campaign_ref)?
            .ok_or(CampaignRepositoryError::NotFound)?;
        let current = self.read_snapshot(current_content)?;
        self.validate_complete_head(current_content)?;
        let mut choice_cache = ChoiceValidationCache::default();
        self.validate_observation_references_cached(observation, &mut choice_cache)?;

        let observation_id = observation.id()?;
        let attempt_key =
            map_key_content("observations.attempt", observation.attempt().content_id());
        if self
            .merkle
            .get(
                current.snapshot.roots().accounting,
                non_modeled_attempt_key(observation.attempt()),
            )?
            .is_some()
        {
            return Err(CampaignRepositoryError::AlreadyExists);
        }
        let canonical = self
            .merkle
            .get(current.snapshot.roots().observations, attempt_key)?;
        if canonical == Some(observation_id.content_id())
            || (canonical.is_some()
                && self.merkle.get(
                    current.snapshot.roots().observations,
                    observation_conflict_key(observation.attempt(), observation_id),
                )? == Some(observation_id.content_id()))
        {
            return self
                .find_observation_result(current_content, observation_id)?
                .ok_or_else(|| integrity("observation-index-has-no-ancestry-transition"));
        }

        let current_id = CampaignSnapshotId::from_content_id(current_content)?;
        if expected_snapshot != current_id {
            return Err(CampaignRepositoryError::Stale {
                expected: expected_snapshot,
                current: current_id,
            });
        }

        let maintain_choice_index = self
            .merkle
            .get(current.snapshot.roots().graph, choice_index_anchor_key())?
            .is_some();
        let projection = self.project_observation(
            &current,
            observation_id.content_id(),
            observation,
            &mut choice_cache,
            maintain_choice_index,
        )?;
        self.preflight_observation_closure(&current, observation, &mut choice_cache)?;
        let observation_content = self.put_observation(observation)?;
        if observation_content != observation_id.content_id() {
            return Err(integrity("observation-publication-id-mismatch"));
        }
        for credit in &projection.credits {
            if self.put_expansion_credit(credit)? != credit.content_id()? {
                return Err(integrity("expansion-credit-publication-id-mismatch"));
            }
        }
        let mut roots = current.snapshot.roots();
        if let Some((configuration, path)) = projection.indexed_path {
            let anchor = configuration_path_index_key(configuration);
            let prior_path_index = self
                .merkle
                .get(roots.observations, anchor)?
                .unwrap_or(MerkleMap::empty_content_id()?);
            let published_path_index = self.insert_upserts(
                prior_path_index,
                &BTreeMap::from([(path_index_order_key(path), path.content_id())]),
            )?;
            if projection.observations.get(&anchor).copied() != Some(published_path_index) {
                return Err(integrity("configuration-path-index-publication-mismatch"));
            }
        }
        if !projection.choice_index.is_empty() {
            let prior_choice_index = self
                .merkle
                .get(roots.graph, choice_index_anchor_key())?
                .unwrap_or(MerkleMap::empty_content_id()?);
            let published_choice_index =
                self.insert_upserts(prior_choice_index, &projection.choice_index)?;
            if projection.graph.get(&choice_index_anchor_key()).copied()
                != Some(published_choice_index)
            {
                return Err(integrity("observation-choice-index-publication-mismatch"));
            }
        }
        for credit in &projection.credits {
            let anchor = branch_credit_index_key(credit.branch_point());
            let prior_credit_index = self
                .merkle
                .get(roots.observations, anchor)?
                .unwrap_or(MerkleMap::empty_content_id()?);
            let published_credit_index = self.insert_upserts(
                prior_credit_index,
                &BTreeMap::from([(credit.id().as_hash(), credit.content_id()?)]),
            )?;
            if projection.observations.get(&anchor).copied() != Some(published_credit_index) {
                return Err(integrity("expansion-credit-index-publication-mismatch"));
            }
        }
        if !projection.frontier_updates.is_empty() {
            let published =
                self.frontier_index_after(roots.exploration, &projection.frontier_updates, true)?;
            if projection
                .exploration
                .get(&frontier_index_anchor_key())
                .copied()
                != Some(published)
            {
                return Err(integrity("observation-frontier-index-publication-mismatch"));
            }
        }
        roots.graph = self.insert_upserts(roots.graph, &projection.graph)?;
        roots.exploration = self.insert_upserts(roots.exploration, &projection.exploration)?;
        roots.observations = self.insert_upserts(roots.observations, &projection.observations)?;
        roots.corpus = self.insert_upserts(roots.corpus, &projection.corpus)?;
        roots.coverage = self.insert_upserts(roots.coverage, &projection.coverage)?;
        roots.accounting = self.insert_upserts(roots.accounting, &projection.accounting)?;
        roots.coordination = self.coordination_with_parent_result(current_content, &current)?;

        let fact = CampaignFact::ObservationCredited(observation_id);
        let transition_content = self.put_fact(&fact)?;
        let (next, budget_witness) = self.budgeted_successor(
            current_id,
            current.snapshot.lineage(),
            current.snapshot.active_policy(),
            roots,
            crate::CampaignFactId::from_content_id(transition_content)?,
        )?;
        let next_content = self.put_snapshot(&next)?;
        let closure_growth_upper = observation_successor_growth(
            observation.discovered_choices().len(),
            projection.credits.len(),
            projection.indexed_path.is_some(),
            projection.frontier_updates.len(),
        )?;
        let checkpoint = self.prepare_local_successor_checkpoint(
            current_content,
            next_content,
            None,
            closure_growth_upper,
            &budget_witness,
        )?;

        match self
            .refs
            .compare_exchange(&campaign_ref, Some(current_content), next_content)?
        {
            RefCasOutcome::Advanced { .. } => {
                self.promote_local_successor(current_content, next_content, checkpoint);
                Ok(ObservationResult {
                    prior_snapshot: current_id,
                    new_snapshot: CampaignSnapshotId::from_content_id(next_content)?,
                    observation: observation_id,
                    disposition: projection.disposition,
                    replayed: false,
                })
            }
            RefCasOutcome::Conflict { current, .. } => {
                Err(CampaignRepositoryError::RefConflict { current })
            }
        }
    }

    pub(super) fn validate_credited_observation_successor(
        &self,
        parent: &LoadedSnapshot,
        child: &LoadedSnapshot,
        observation_id: ObservationId,
        choice_cache: &mut ChoiceValidationCache,
    ) -> Result<(), CampaignRepositoryError> {
        self.validate_observation_successor_version(parent, child, observation_id, choice_cache)
    }

    fn validate_observation_successor_version(
        &self,
        parent: &LoadedSnapshot,
        child: &LoadedSnapshot,
        observation_id: ObservationId,
        choice_cache: &mut ChoiceValidationCache,
    ) -> Result<(), CampaignRepositoryError> {
        if child.snapshot.lineage() != parent.snapshot.lineage()
            || child.snapshot.active_policy() != parent.snapshot.active_policy()
        {
            return Err(integrity("observation-transition-changed-campaign-basis"));
        }
        let prior = parent.snapshot.roots();
        let next = child.snapshot.roots();
        if prior.findings != next.findings || prior.pins != next.pins {
            return Err(integrity("observation-transition-changed-unrelated-root"));
        }

        let observation = self.decode_observation(observation_id.content_id())?;
        let projection = self.project_observation(
            parent,
            observation_id.content_id(),
            &observation,
            choice_cache,
            self.merkle
                .get(prior.graph, choice_index_anchor_key())?
                .is_some(),
        )?;
        for (before, after, upserts, reason) in [
            (
                prior.exploration,
                next.exploration,
                &projection.exploration,
                "observation-transition-exploration-root",
            ),
            (
                prior.graph,
                next.graph,
                &projection.graph,
                "observation-transition-graph-root",
            ),
            (
                prior.observations,
                next.observations,
                &projection.observations,
                "observation-transition-observations-root",
            ),
            (
                prior.corpus,
                next.corpus,
                &projection.corpus,
                "observation-transition-corpus-root",
            ),
            (
                prior.coverage,
                next.coverage,
                &projection.coverage,
                "observation-transition-coverage-root",
            ),
            (
                prior.accounting,
                next.accounting,
                &projection.accounting,
                "observation-transition-accounting-root",
            ),
        ] {
            if !self.merkle.equals_after_upserts(before, after, upserts)? {
                return Err(integrity(reason));
            }
        }
        if !self.coordination_matches_parent_result(parent, next.coordination)? {
            return Err(integrity("observation-transition-coordination-root"));
        }
        Ok(())
    }

    fn project_observation(
        &self,
        parent: &LoadedSnapshot,
        observation_content: ContentId,
        observation: &Observation,
        choice_cache: &mut ChoiceValidationCache,
        maintain_choice_index: bool,
    ) -> Result<ObservationProjection, CampaignRepositoryError> {
        self.validate_observation_references_cached(observation, choice_cache)?;
        let roots = parent.snapshot.roots();
        let lineage = self.read_lineage(required_child(&parent.envelope, "lineage")?)?;
        let child = self.read_configuration_artifact(observation.child_content().content_id())?;
        if child.scenario() != lineage.scenario()
            || child.scenario_artifact() != lineage.scenario_content()
        {
            return Err(integrity("observation-child-lineage-mismatch"));
        }

        let observation_id = ObservationId::from_content_id(observation_content)?;
        let attempt_key =
            map_key_content("observations.attempt", observation.attempt().content_id());
        if let Some(canonical_content) = self.merkle.get(roots.observations, attempt_key)? {
            if canonical_content == observation_content
                || self
                    .merkle
                    .get(
                        roots.observations,
                        observation_conflict_key(observation.attempt(), observation_id),
                    )?
                    .is_some()
            {
                return Err(integrity("observation-transition-reuses-result"));
            }
            let canonical = ObservationId::from_content_id(canonical_content)?;
            return Ok(ObservationProjection {
                disposition: ObservationDisposition::DeterminismConflict { canonical },
                credits: Vec::new(),
                indexed_path: None,
                frontier_updates: Vec::new(),
                graph: BTreeMap::new(),
                choice_index: BTreeMap::new(),
                exploration: BTreeMap::new(),
                observations: BTreeMap::from([(
                    observation_conflict_key(observation.attempt(), observation_id),
                    observation_content,
                )]),
                corpus: BTreeMap::new(),
                coverage: BTreeMap::new(),
                accounting: BTreeMap::new(),
            });
        }

        let (attempt, ordinal) = self.observation_execution_basis(roots.accounting, observation)?;
        self.validate_strict_completion_order(parent, ordinal)?;
        let mut graph = BTreeMap::from([(
            map_key_hash("graph.configuration", observation.child().as_hash()),
            observation.child_content().content_id(),
        )]);
        let corpus = BTreeMap::from([(
            map_key_hash("corpus.configuration", observation.child().as_hash()),
            observation.child_content().content_id(),
        )]);
        if let AttemptStart::Branch { edge, .. } = attempt.start() {
            graph.insert(
                map_key_hash("graph.branch-edge-child", edge.as_hash()),
                observation.child_content().content_id(),
            );
        }
        for choice_id in observation.discovered_choices() {
            let choice = self.read_opportunity_cached(choice_id.content_id(), choice_cache)?;
            graph.insert(
                map_key_content("graph.choice-opportunity", choice_id.content_id()),
                choice_id.content_id(),
            );
            graph.insert(
                branch_point_opportunity_key(
                    choice.branch_point_id(observation.child()),
                    *choice_id,
                ),
                choice_id.content_id(),
            );
        }
        self.validate_compatible_upserts(roots.graph, &graph, "observation-graph-conflict")?;
        let mut choice_index_upserts = BTreeMap::new();
        if maintain_choice_index && !observation.discovered_choices().is_empty() {
            let choice_index = self
                .merkle
                .get(roots.graph, choice_index_anchor_key())?
                .unwrap_or(MerkleMap::empty_content_id()?);
            for choice_id in observation.discovered_choices() {
                choice_index_upserts
                    .insert(choice_index_order_key(*choice_id), choice_id.content_id());
            }
            self.validate_compatible_upserts(
                choice_index,
                &choice_index_upserts,
                "observation-choice-index-conflict",
            )?;
            graph.insert(
                choice_index_anchor_key(),
                self.merkle
                    .root_after_upserts(choice_index, &choice_index_upserts)?,
            );
        }
        self.validate_compatible_upserts(roots.corpus, &corpus, "observation-corpus-conflict")?;

        let mut observations = BTreeMap::from([
            (attempt_key, observation_content),
            (
                map_key_content("observations.observation", observation_content),
                observation_content,
            ),
            (
                map_key_content(
                    "observations.measurement-set",
                    observation.measurements().content_id(),
                ),
                observation.measurements().content_id(),
            ),
            (
                map_key_content(
                    "observations.property-verdict-set",
                    observation.properties().content_id(),
                ),
                observation.properties().content_id(),
            ),
            (
                map_key_content(
                    "observations.coverage-projection",
                    observation.coverage().content_id(),
                ),
                observation.coverage().content_id(),
            ),
        ]);
        observations.insert(
            map_key_content("observations.attempt-path", observation.path().content_id()),
            observation.path().content_id(),
        );
        self.validate_compatible_upserts(
            roots.observations,
            &observations,
            "observation-index-conflict",
        )?;
        for key in [
            attempt_key,
            map_key_content("observations.observation", observation_content),
        ] {
            if self.merkle.get(roots.observations, key)?.is_some() {
                return Err(integrity("observation-index-reused"));
            }
        }

        let credits = self.expansion_credits(observation_id, &attempt)?;
        for credit in &credits {
            let anchor = branch_credit_index_key(credit.branch_point());
            let prior_credit_index = self
                .merkle
                .get(roots.observations, anchor)?
                .unwrap_or(MerkleMap::empty_content_id()?);
            if self
                .merkle
                .get(prior_credit_index, credit.id().as_hash())?
                .is_some()
            {
                return Err(integrity("expansion-credit-index-reused"));
            }
            observations.insert(
                anchor,
                self.merkle.root_after_upserts(
                    prior_credit_index,
                    &BTreeMap::from([(credit.id().as_hash(), credit.content_id()?)]),
                )?,
            );
        }
        let indexed_path = Some((observation.child_content(), observation.path()));
        if let Some((configuration, path)) = indexed_path {
            let anchor = configuration_path_index_key(configuration);
            let prior_path_index = self
                .merkle
                .get(roots.observations, anchor)?
                .unwrap_or(MerkleMap::empty_content_id()?);
            if let Some(existing) = self
                .merkle
                .get(prior_path_index, path_index_order_key(path))?
                && existing != path.content_id()
            {
                return Err(integrity("configuration-path-index-conflict"));
            }
            observations.insert(
                anchor,
                self.merkle.root_after_upserts(
                    prior_path_index,
                    &BTreeMap::from([(path_index_order_key(path), path.content_id())]),
                )?,
            );
        }
        let coverage = BTreeMap::from([(
            map_key_content("coverage.projection", observation.coverage().content_id()),
            observation.coverage().content_id(),
        )]);
        let mut accounting = BTreeMap::from([
            (
                map_key_content(
                    "accounting.attempt-observation",
                    observation.attempt().content_id(),
                ),
                observation_content,
            ),
            (observation_ordinal_key(ordinal), observation_content),
        ]);
        let policy = self.read_policy(parent.snapshot.active_policy().content_id())?;
        if policy.mode() == CampaignMode::Strict {
            accounting.insert(observation_sequence_key(), observation_content);
        }
        self.validate_new_upserts(
            roots.accounting,
            &accounting,
            "observation-accounting-index-reused",
        )?;

        let prior_candidate_view = super::projection::CandidateViewRoots::from_roots(roots)
            .with_request_admissions(self.parent_budget_ledger(parent)?.request_admissions());

        let mut remaining_updates = MAX_FEEDBACK_FRONTIER_UPDATES;
        let mut frontier_updates = Vec::new();
        for credit in &credits {
            for request_id in self.branch_point_requests(
                roots.exploration,
                credit.branch_point(),
                &mut remaining_updates,
            )? {
                let request = self.read_branch_request(request_id.content_id())?;
                if request.branch_point() != credit.branch_point() {
                    return Err(integrity("branch-request-point-index-scope-mismatch"));
                }
                let domain = self.read_choice_domain(request.domain().content_id())?;
                let Some(profile) = self.candidate_source_profile(&request, &domain)? else {
                    continue;
                };
                if !profile.requires_feedback_index() {
                    continue;
                }
                let frontier_index = self
                    .merkle
                    .get(roots.exploration, frontier_index_anchor_key())?
                    .ok_or_else(|| integrity("progressive-generator-frontier-index-is-missing"))?;
                let prior_state =
                    self.continuation_state(prior_candidate_view, request_id, &request)?;
                self.validate_frontier_projection(
                    frontier_index,
                    request_id,
                    request.branch_point(),
                    prior_state,
                )?;
                let completed_visits = self
                    .branch_completed_visits(roots.observations, request.branch_point())?
                    .checked_add(1)
                    .ok_or_else(|| integrity("expansion-completed-visit-count-overflow"))?;
                let next_state = self.continuation_state_after_observation(
                    prior_candidate_view,
                    request_id,
                    &request,
                    observation,
                    completed_visits,
                )?;
                frontier_updates.push((request_id, request.branch_point(), next_state));
            }
        }
        let mut exploration = BTreeMap::new();
        if !frontier_updates.is_empty() {
            let next_frontier =
                self.frontier_index_after(roots.exploration, &frontier_updates, false)?;
            exploration.insert(frontier_index_anchor_key(), next_frontier);
        }

        Ok(ObservationProjection {
            disposition: ObservationDisposition::Canonical,
            credits,
            indexed_path,
            frontier_updates,
            graph,
            choice_index: choice_index_upserts,
            exploration,
            observations,
            corpus,
            coverage,
            accounting,
        })
    }

    fn expansion_credits(
        &self,
        observation: ObservationId,
        attempt: &Attempt,
    ) -> Result<Vec<ExpansionCredit>, CampaignRepositoryError> {
        let path = self.read_branch_path(attempt.path().content_id())?;
        let mut branch_points = BTreeSet::new();
        branch_points.extend(path.segments().iter().map(|segment| segment.branch_point()));

        Ok(branch_points
            .into_iter()
            .map(|branch_point| ExpansionCredit::new(observation, branch_point))
            .collect())
    }

    pub(in crate::repository) fn observation_execution_basis(
        &self,
        accounting: ContentId,
        observation: &Observation,
    ) -> Result<(Attempt, AdmissionOrdinal), CampaignRepositoryError> {
        let basis_content = self
            .merkle
            .get(
                accounting,
                map_key_content(
                    "accounting.attempt-execution-basis",
                    observation.attempt().content_id(),
                ),
            )?
            .ok_or_else(|| integrity("observation-attempt-is-not-admitted"))?;
        let basis = self.read_attempt_admission(basis_content)?;
        let AttemptAdmissionRole::ExecutionBasis {
            admission_ordinal, ..
        } = basis.role()
        else {
            return Err(integrity(
                "observation-attempt-basis-is-not-execution-basis",
            ));
        };
        if basis.attempt() != observation.attempt() {
            return Err(integrity("observation-attempt-basis-mismatch"));
        }
        Ok((
            self.read_attempt(observation.attempt().content_id())?,
            admission_ordinal,
        ))
    }
}

fn observation_receipt_mismatch(
    expected: ContentId,
    trace_id: Option<ContentId>,
) -> CampaignRepositoryError {
    if Some(expected) == trace_id {
        integrity("observation-trace-publication-id-mismatch")
    } else {
        integrity("store-batch-receipt-mismatch")
    }
}

fn stage_envelope(
    envelope: ObjectEnvelope,
    staged_ids: &mut BTreeSet<ContentId>,
    staged: &mut Vec<(ContentId, BlobHandle)>,
) -> ContentId {
    let id = envelope.content_id();
    if staged_ids.insert(id) {
        staged.push((id, BlobHandle::from_bytes(envelope.canonical_bytes())));
    }
    id
}

fn stage_choice_group(
    group: &ChoiceGroup,
    staged_ids: &mut BTreeSet<ContentId>,
    staged: &mut Vec<(ContentId, BlobHandle)>,
) -> Result<ContentId, CampaignRepositoryError> {
    for declaration in group.declarations().values() {
        stage_selectable(declaration, staged_ids, staged)?;
    }
    Ok(stage_envelope(
        ObjectEnvelope::for_record(
            crate::CampaignRecordKind::ChoiceGroup,
            crate::object::content_children(group.content_children())?,
            crate::codec::encode(group),
        )?,
        staged_ids,
        staged,
    ))
}

fn stage_choice_domain(
    domain: &ChoiceDomain,
    staged_ids: &mut BTreeSet<ContentId>,
    staged: &mut Vec<(ContentId, BlobHandle)>,
) -> Result<ContentId, CampaignRepositoryError> {
    if let ChoiceDomain::Group(group) = domain {
        stage_choice_group(group, staged_ids, staged)?;
    }
    Ok(stage_envelope(
        ObjectEnvelope::for_record(
            crate::CampaignRecordKind::ChoiceDomain,
            crate::object::content_children(domain.content_children()?)?,
            domain.canonical_bytes(),
        )?,
        staged_ids,
        staged,
    ))
}

fn stage_selectable(
    selectable: &SelectableDeclaration,
    staged_ids: &mut BTreeSet<ContentId>,
    staged: &mut Vec<(ContentId, BlobHandle)>,
) -> Result<ContentId, CampaignRepositoryError> {
    if let ChoiceDomain::Group(group) = selectable.domain() {
        stage_choice_group(group, staged_ids, staged)?;
    }
    Ok(stage_envelope(
        ObjectEnvelope::for_record(
            crate::CampaignRecordKind::SelectableDeclaration,
            crate::object::content_children(selectable.domain().content_children()?)?,
            selectable.canonical_bytes(),
        )?,
        staged_ids,
        staged,
    ))
}

fn stage_choice_opportunity(
    opportunity: &ChoiceOpportunity,
    staged_ids: &mut BTreeSet<ContentId>,
    staged: &mut Vec<(ContentId, BlobHandle)>,
) -> Result<ContentId, CampaignRepositoryError> {
    Ok(stage_envelope(
        ObjectEnvelope::for_record(
            crate::CampaignRecordKind::ChoiceOpportunity,
            crate::object::content_children(opportunity.content_children())?,
            crate::codec::encode(opportunity),
        )?,
        staged_ids,
        staged,
    ))
}
