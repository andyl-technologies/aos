//! Repository construction and campaign creation or derivation.

use super::*;
use crate::repository::mode_derivation::derivation_modes_compatible;

impl CampaignRepository {
    /// Builds an in-memory repository with a fixed immutable-object byte limit.
    ///
    /// The repository is suitable for bounded fixtures and process-local
    /// workflows whose state does not need to survive a restart.
    #[must_use]
    pub fn in_memory(namespace: impl Into<String>, max_bytes: u64) -> Self {
        Self::new(
            Arc::new(crucible_store::content_store::MemoryBlobBackend::new(
                namespace, max_bytes,
            )),
            Arc::new(crucible_store::content_store::MemoryRefBackend::new()),
        )
    }

    /// Builds a repository over independently composable blob and ref backends.
    #[must_use]
    pub fn new(blobs: Arc<dyn ImmutableBlobBackend>, refs: Arc<dyn MutableRefBackend>) -> Self {
        let merkle = MerkleMap::new(blobs.clone());
        Self {
            blobs,
            refs,
            merkle,
            mutation_lock: Mutex::new(()),
            validated_heads: Mutex::new(closure::ValidatedHeadsCache::new()),
            beam_projection_cache: Mutex::new(None),
            fact_observer: None,
        }
    }

    /// Attaches an observation-only callback notified after each committed campaign fact.
    ///
    /// When absent, repository commits incur zero observer overhead and zero
    /// perturbation. Any panic inside the callback is isolated via `catch_unwind`.
    #[must_use]
    pub fn with_fact_observer(mut self, observer: CampaignFactCommitObserver) -> Self {
        self.fact_observer = Some(observer);
        self
    }

    /// Replaces or clears the optional observation-only fact-commit callback.
    pub fn set_fact_observer(&mut self, observer: Option<CampaignFactCommitObserver>) {
        self.fact_observer = observer;
    }

    /// Returns the immutable backend shared with other process-local owners.
    #[must_use]
    pub fn blob_backend(&self) -> Arc<dyn ImmutableBlobBackend> {
        Arc::clone(&self.blobs)
    }

    /// Publishes and authenticates the deterministic built-in planner basis.
    ///
    /// The opaque dependency-lock leaf is placed before the policy artifact
    /// that names it. Every object has one fixed content identity, so retrying
    /// after an interrupted immutable publication is idempotent and cannot
    /// create an unbounded family of debris.
    ///
    /// # Errors
    ///
    /// Returns a codec, store, or integrity error if the closed basis cannot be
    /// derived, placed, or authenticated as one complete repository closure.
    pub fn publish_canonical_frontier_planner_basis(
        &self,
    ) -> Result<crate::CanonicalFrontierPlannerBasis, CampaignRepositoryError> {
        let basis = CanonicalFrontierPlanner::basis()?;
        let dependency = CanonicalFrontierPlanner::dependency_lock_id();
        self.blobs.put_if_absent(
            dependency,
            &BlobHandle::from_bytes(CanonicalFrontierPlanner::dependency_lock_bytes().to_vec()),
        )?;

        let engine = self.put_planner_engine(basis.engine())?;
        let artifact = self.put_policy_artifact(basis.artifact())?;
        let state = self.put_planner_state(basis.initial_state())?;
        if engine != basis.engine().id()?.content_id()
            || artifact != basis.artifact().id()?.content_id()
            || state != basis.initial_state().id()?.content_id()
        {
            return Err(integrity("canonical-planner-basis-publication-mismatch"));
        }
        self.verify_campaign_closures_anchored_cached(
            [artifact, state],
            &BTreeSet::new(),
            &mut ChoiceValidationCache::default(),
        )?;
        Ok(basis)
    }

    /// Publishes and authenticates one deterministic graph-search planner basis.
    ///
    /// Publication is idempotent and binds the strategy, including an exact
    /// priority seed, into the policy artifact identity.
    ///
    /// # Errors
    ///
    /// Returns a codec, store, or integrity error if the closed basis cannot be
    /// derived, placed, or authenticated as one complete repository closure.
    pub fn publish_canonical_search_planner_basis(
        &self,
        strategy: crate::CanonicalSearchStrategy,
    ) -> Result<crate::CanonicalSearchPlannerBasis, CampaignRepositoryError> {
        let basis = crate::CanonicalSearchPlanner::basis(strategy)?;
        let dependency = crate::CanonicalSearchPlanner::dependency_lock_id();
        self.blobs.put_if_absent(
            dependency,
            &BlobHandle::from_bytes(
                crate::CanonicalSearchPlanner::dependency_lock_bytes().to_vec(),
            ),
        )?;

        let engine = self.put_planner_engine(basis.engine())?;
        let artifact = self.put_policy_artifact(basis.artifact())?;
        let state = self.put_planner_state(basis.initial_state())?;
        if engine != basis.engine().id()?.content_id()
            || artifact != basis.artifact().id()?.content_id()
            || state != basis.initial_state().id()?.content_id()
        {
            return Err(integrity(
                "canonical-search-planner-basis-publication-mismatch",
            ));
        }
        self.verify_campaign_closures_anchored_cached(
            [artifact, state],
            &BTreeSet::new(),
            &mut ChoiceValidationCache::default(),
        )?;
        Ok(basis)
    }

    /// Publishes and authenticates the deterministic PUCT planner basis.
    ///
    /// The canonical PUCT basis has distinct engine, state, artifact, and
    /// dependency identities from the fairness bootstrap. Publication is
    /// idempotent and does not mutate a campaign ref.
    ///
    /// # Errors
    ///
    /// Returns a codec, store, or integrity error if the closed basis cannot be
    /// derived, placed, or authenticated as one complete repository closure.
    pub fn publish_canonical_puct_planner_basis(
        &self,
    ) -> Result<crate::CanonicalPuctPlannerBasis, CampaignRepositoryError> {
        let basis = CanonicalPuctPlanner::basis()?;
        let dependency = CanonicalPuctPlanner::dependency_lock_id();
        self.blobs.put_if_absent(
            dependency,
            &BlobHandle::from_bytes(CanonicalPuctPlanner::dependency_lock_bytes().to_vec()),
        )?;

        let engine = self.put_planner_engine(basis.engine())?;
        let artifact = self.put_policy_artifact(basis.artifact())?;
        let state = self.put_planner_state(basis.initial_state())?;
        if engine != basis.engine().id()?.content_id()
            || artifact != basis.artifact().id()?.content_id()
            || state != basis.initial_state().id()?.content_id()
        {
            return Err(integrity(
                "canonical-PUCT-planner-basis-publication-mismatch",
            ));
        }
        self.verify_campaign_closures_anchored_cached(
            [artifact, state],
            &BTreeSet::new(),
            &mut ChoiceValidationCache::default(),
        )?;
        Ok(basis)
    }

    /// Publishes and authenticates the formal-guided PUCT planner basis.
    ///
    /// Publication is idempotent and does not mutate a campaign ref.
    ///
    /// # Errors
    ///
    /// Returns a codec, store, or integrity error if the basis cannot be
    /// derived, placed, or authenticated as one complete repository closure.
    pub fn publish_formal_guided_puct_planner_basis(
        &self,
    ) -> Result<crate::FormalGuidedPuctPlannerBasis, CampaignRepositoryError> {
        let basis = crate::FormalGuidedPuctPlanner::basis()?;
        let dependency = crate::FormalGuidedPuctPlanner::dependency_lock_id();
        self.blobs.put_if_absent(
            dependency,
            &BlobHandle::from_bytes(
                crate::FormalGuidedPuctPlanner::dependency_lock_bytes().to_vec(),
            ),
        )?;

        let engine = self.put_planner_engine(basis.engine())?;
        let artifact = self.put_policy_artifact(basis.artifact())?;
        let state = self.put_planner_state(basis.initial_state())?;
        if engine != basis.engine().id()?.content_id()
            || artifact != basis.artifact().id()?.content_id()
            || state != basis.initial_state().id()?.content_id()
        {
            return Err(integrity(
                "formal-guided-PUCT-planner-basis-publication-mismatch",
            ));
        }
        self.verify_campaign_closures_anchored_cached(
            [artifact, state],
            &BTreeSet::new(),
            &mut ChoiceValidationCache::default(),
        )?;
        Ok(basis)
    }

    /// Publishes and authenticates one formal-guided graph-search planner basis.
    ///
    /// Publication is idempotent and binds `strategy` into the policy artifact.
    ///
    /// # Errors
    ///
    /// Returns a codec, store, or integrity error if the basis cannot be
    /// derived, placed, or authenticated as one complete repository closure.
    pub fn publish_formal_guided_search_planner_basis(
        &self,
        strategy: crate::CanonicalSearchStrategy,
    ) -> Result<crate::FormalGuidedSearchPlannerBasis, CampaignRepositoryError> {
        let basis = crate::FormalGuidedSearchPlanner::basis(strategy)?;
        let dependency = crate::FormalGuidedSearchPlanner::dependency_lock_id();
        self.blobs.put_if_absent(
            dependency,
            &BlobHandle::from_bytes(
                crate::FormalGuidedSearchPlanner::dependency_lock_bytes().to_vec(),
            ),
        )?;

        let engine = self.put_planner_engine(basis.engine())?;
        let artifact = self.put_policy_artifact(basis.artifact())?;
        let state = self.put_planner_state(basis.initial_state())?;
        if engine != basis.engine().id()?.content_id()
            || artifact != basis.artifact().id()?.content_id()
            || state != basis.initial_state().id()?.content_id()
        {
            return Err(integrity(
                "formal-guided-search-planner-basis-publication-mismatch",
            ));
        }
        self.verify_campaign_closures_anchored_cached(
            [artifact, state],
            &BTreeSet::new(),
            &mut ChoiceValidationCache::default(),
        )?;
        Ok(basis)
    }

    /// Publishes and authenticates the deterministic Beam planner basis.
    ///
    /// Publication is idempotent and does not mutate a campaign ref.
    ///
    /// # Errors
    ///
    /// Returns a codec, store, or integrity error if the closed basis cannot be
    /// derived, placed, or authenticated as one complete repository closure.
    pub fn publish_canonical_beam_planner_basis(
        &self,
    ) -> Result<crate::CanonicalBeamPlannerBasis, CampaignRepositoryError> {
        let basis = CanonicalBeamPlanner::basis()?;
        let dependency = CanonicalBeamPlanner::dependency_lock_id();
        self.blobs.put_if_absent(
            dependency,
            &BlobHandle::from_bytes(CanonicalBeamPlanner::dependency_lock_bytes().to_vec()),
        )?;

        let engine = self.put_planner_engine(basis.engine())?;
        let artifact = self.put_policy_artifact(basis.artifact())?;
        let state = self.put_planner_state(basis.initial_state())?;
        if engine != basis.engine().id()?.content_id()
            || artifact != basis.artifact().id()?.content_id()
            || state != basis.initial_state().id()?.content_id()
        {
            return Err(integrity(
                "canonical-Beam-planner-basis-publication-mismatch",
            ));
        }
        self.verify_campaign_closures_anchored_cached(
            [artifact, state],
            &BTreeSet::new(),
            &mut ChoiceValidationCache::default(),
        )?;
        Ok(basis)
    }

    /// Creates a campaign with a canonical genesis snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid name, scenario/policy mismatch, existing
    /// ref, failed object publication, or failed authoritative ref creation.
    pub fn create(
        &self,
        name: &str,
        lineage: &CampaignLineage,
        policy: &CampaignPolicy,
        generators: &BTreeMap<CandidateGeneratorSpecId, CandidateGeneratorSpec>,
    ) -> Result<CampaignHead, CampaignRepositoryError> {
        let _guard = self.lock_mutation()?;
        let campaign_ref = campaign_ref(name)?;
        if self.refs.read_ref(&campaign_ref)?.is_some() {
            return Err(CampaignRepositoryError::AlreadyExists);
        }
        if lineage.scenario() != policy.scenario() {
            return Err(integrity("lineage-policy-scenario-mismatch"));
        }
        let scenario_artifact =
            self.read_scenario_artifact(lineage.scenario_content().content_id())?;
        let genesis_artifact =
            self.read_configuration_artifact(lineage.genesis_content().content_id())?;
        validate_creation_artifact_basis(lineage, &scenario_artifact, &genesis_artifact)?;
        validate_creation_generator_closure(policy, generators)?;
        self.validate_stored_statistical_design(policy)?;
        self.publish_genesis_after_preflight(name, campaign_ref, lineage, policy, generators)
    }

    /// Creates a campaign from an already imported immutable creation closure.
    ///
    /// Large execution-model artifacts and generator records are loaded by
    /// their authenticated content IDs. The complete closure is validated
    /// before any new lineage, policy, Merkle, or snapshot object is written.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid name or semantic basis, missing imported
    /// input, an existing ref, failed publication, or failed ref creation.
    pub(crate) fn create_from_stored(
        &self,
        name: &str,
        lineage: &CampaignLineage,
        policy: &CampaignPolicy,
    ) -> Result<CampaignHead, CampaignRepositoryError> {
        let _guard = self.lock_mutation()?;
        let campaign_ref = campaign_ref(name)?;
        if self.refs.read_ref(&campaign_ref)?.is_some() {
            return Err(CampaignRepositoryError::AlreadyExists);
        }
        if lineage.scenario() != policy.scenario() {
            return Err(integrity("lineage-policy-scenario-mismatch"));
        }
        let scenario_artifact =
            self.read_scenario_artifact(lineage.scenario_content().content_id())?;
        let genesis_artifact =
            self.read_configuration_artifact(lineage.genesis_content().content_id())?;
        validate_creation_artifact_basis(lineage, &scenario_artifact, &genesis_artifact)?;
        self.validate_stored_creation_generator_closure(policy)?;
        self.validate_stored_statistical_design(policy)?;
        self.publish_genesis_after_preflight(name, campaign_ref, lineage, policy, &BTreeMap::new())
    }

    fn validate_stored_statistical_design(
        &self,
        policy: &CampaignPolicy,
    ) -> Result<(), CampaignRepositoryError> {
        let Some(design) = policy.statistical_sampling_design() else {
            return Ok(());
        };
        for draw in design.draws().values() {
            let opportunity = self.read_opportunity(draw.opportunity().content_id())?;
            let domain = self.read_choice_domain(draw.domain().content_id())?;
            let distribution = design
                .distributions()
                .get(&draw.model())
                .ok_or_else(|| integrity("statistical-design-model-is-missing"))?;
            let support = distribution.target_masses().keys();
            if opportunity.scenario() != policy.scenario()
                || opportunity.id()? != draw.opportunity()
                || opportunity.semantic_id() != draw.opportunity_semantics()
                || opportunity.domain() != draw.domain()
                || opportunity.model_prior() != Some(draw.model())
                || domain.id()? != draw.domain()
                || domain.cardinality() != distribution.target_masses().len() as u128
                || support.clone().any(|value| !domain.contains(value))
            {
                return Err(integrity("statistical-design-opportunity-basis-mismatch"));
            }
        }
        Ok(())
    }

    /// Derives one new named campaign history from an authenticated source snapshot.
    ///
    /// The source ref is never mutated. The derived ref begins with one audited
    /// derivation transition whose parent is the exact requested source
    /// snapshot. A policy with the same mode, or a strict policy for a streaming
    /// source, becomes active atomically with ref creation. Deriving strict mode
    /// reconstructs the authenticated contiguous completion prefix and retains
    /// completions beyond any hole. Statistical policies preserve their exact
    /// active revision. Omitting a policy preserves the source policy. Exact
    /// retries are resolved from the derived history even after later mutations.
    ///
    /// # Errors
    ///
    /// Returns an error for an absent source, a snapshot outside the named
    /// source ancestry, an existing target with another semantic basis, an
    /// incompatible or incomplete policy, failed publication, or ref conflict.
    pub fn derive_campaign(
        &self,
        source_name: &str,
        source_snapshot: CampaignSnapshotId,
        target_name: &str,
        policy: Option<&CampaignPolicy>,
    ) -> Result<CampaignDerivationResult, CampaignRepositoryError> {
        if source_name == target_name {
            return Err(CampaignRepositoryError::InvalidRequest {
                reason: "derived campaign name must differ from its source",
            });
        }

        let source_ref = campaign_ref(source_name)?;
        let source_head = self
            .refs
            .read_ref(&source_ref)?
            .ok_or(CampaignRepositoryError::NotFound)?;
        self.validate_complete_head(source_head)?;
        let source = self.load_named_ancestor_snapshot(source_head, source_snapshot)?;
        let source_content = source_snapshot.content_id();

        let lineage = self.read_lineage(source.snapshot.lineage().content_id())?;
        let prior_policy = self.read_policy(source.snapshot.active_policy().content_id())?;
        let prior_mode = prior_policy.mode();
        let active_policy = match policy {
            Some(next) => {
                let next_id = next.id()?;
                if next.scenario() != lineage.scenario()
                    || !derivation_modes_compatible(prior_mode, next.mode())
                    || (prior_mode == CampaignMode::Statistical
                        && next_id != source.snapshot.active_policy())
                {
                    return Err(CampaignRepositoryError::InvalidRequest {
                        reason: "derived policy is incompatible with the source campaign",
                    });
                }
                next_id
            }
            None => source.snapshot.active_policy(),
        };
        let next_mode = policy.map_or(prior_mode, CampaignPolicy::mode);
        let derivation = CampaignDerivation::new(source_snapshot, active_policy);
        let target_ref = campaign_ref(target_name)?;
        if let Some(current) = self.refs.read_ref(&target_ref)? {
            self.validate_complete_head(current)?;
            return self
                .find_derivation_result(current, derivation)?
                .ok_or(CampaignRepositoryError::AlreadyExists);
        }

        if let Some(next) = policy
            && active_policy != source.snapshot.active_policy()
        {
            self.validate_stored_creation_generator_closure(next)?;
        }
        let accounting_upserts = self.derivation_accounting_upserts(
            source.snapshot.roots().accounting,
            prior_mode,
            next_mode,
        )?;

        let _guard = self.lock_mutation()?;
        if let Some(current) = self.refs.read_ref(&target_ref)? {
            self.validate_complete_head(current)?;
            return self
                .find_derivation_result(current, derivation)?
                .ok_or(CampaignRepositoryError::AlreadyExists);
        }

        if let Some(next) = policy
            && active_policy != source.snapshot.active_policy()
        {
            let content = self.put_policy(next)?;
            if content != active_policy.content_id() {
                return Err(integrity("derived-policy-publication-id-mismatch"));
            }
        }

        let fact = CampaignFact::CampaignDerived(derivation);
        let transition_content = self.put_fact(&fact)?;
        let mut roots = source.snapshot.roots();
        for (key, completion) in accounting_upserts {
            roots.accounting = self
                .merkle
                .insert(roots.accounting, key, completion)?
                .content_id();
        }
        roots.coordination = self.coordination_with_parent_result(source_content, &source)?;
        let (next, budget_witness) = self.budgeted_successor(
            source_snapshot,
            source.snapshot.lineage(),
            active_policy,
            roots,
            crate::CampaignFactId::from_content_id(transition_content)?,
        )?;
        let next_content = self.put_snapshot(&next)?;
        let checkpoint = self.prepare_local_successor_checkpoint(
            source_content,
            next_content,
            None,
            MAX_SIMPLE_SUCCESSOR_GROWTH,
            &budget_witness,
        )?;

        match self
            .refs
            .compare_exchange(&target_ref, None, next_content)?
        {
            RefCasOutcome::Advanced { .. } => {
                self.promote_local_branch(next_content, checkpoint);
                Ok(CampaignDerivationResult {
                    source_snapshot,
                    new_snapshot: CampaignSnapshotId::from_content_id(next_content)?,
                    active_policy,
                    replayed: false,
                })
            }
            RefCasOutcome::Conflict { current, .. } => {
                self.evict_local_checkpoint(next_content);
                let Some(current) = current else {
                    return Err(CampaignRepositoryError::RefConflict { current });
                };
                self.validate_complete_head(current)?;
                self.find_derivation_result(current, derivation)?
                    .ok_or(CampaignRepositoryError::AlreadyExists)
            }
        }
    }

    pub(super) fn load_named_ancestor_snapshot(
        &self,
        mut current: ContentId,
        requested: CampaignSnapshotId,
    ) -> Result<LoadedSnapshot, CampaignRepositoryError> {
        for _ in 0..MAX_SNAPSHOT_ANCESTRY {
            let loaded = self.read_snapshot(current)?;
            if current == requested.content_id() {
                return Ok(loaded);
            }
            let Some(parent) = loaded.snapshot.parent() else {
                break;
            };
            current = parent.content_id();
        }
        Err(CampaignRepositoryError::InvalidRequest {
            reason: "campaign snapshot is not in the named history",
        })
    }

    pub(in crate::repository) fn validate_stored_creation_generator_closure(
        &self,
        policy: &CampaignPolicy,
    ) -> Result<(), CampaignRepositoryError> {
        let mut pending: Vec<_> = policy
            .choice_policies()
            .values()
            .map(crate::ChoicePolicy::generator)
            .collect();
        let mut visited = BTreeSet::new();
        let mut canonical_bytes = 0_usize;
        while let Some(id) = pending.pop() {
            if !visited.insert(id) {
                continue;
            }
            if visited.len() > crate::MAX_CREATE_CAMPAIGN_GENERATORS {
                return Err(integrity("campaign-generator-count-limit"));
            }
            let generator = self.read_generator(id.content_id())?;
            charge_creation_generator_bytes(
                &mut canonical_bytes,
                generator.canonical_bytes().len(),
            )?;
            for (_, child) in generator.content_children() {
                pending.push(CandidateGeneratorSpecId::from_content_id(child)?);
            }
        }
        Ok(())
    }

    fn publish_genesis_after_preflight(
        &self,
        name: &str,
        campaign_ref: RefName,
        lineage: &CampaignLineage,
        policy: &CampaignPolicy,
        generators: &BTreeMap<CandidateGeneratorSpecId, CandidateGeneratorSpec>,
    ) -> Result<CampaignHead, CampaignRepositoryError> {
        for generator in generators.values() {
            self.put_generator(generator)?;
        }

        let lineage_content = self.put_lineage(lineage)?;
        let policy_content = self.put_policy(policy)?;
        let empty = self.merkle.empty()?.content_id();
        let choice_index = self.merkle.empty()?.content_id();
        let frontier_index = self.merkle.empty()?.content_id();
        let branch_request_index = self.merkle.empty()?.content_id();
        let graph = self.merkle.insert(
            empty,
            map_key_hash("graph.configuration", lineage.genesis().as_hash()),
            lineage.genesis_content().content_id(),
        )?;
        let graph =
            self.merkle
                .insert(graph.content_id(), choice_index_anchor_key(), choice_index)?;
        let corpus = self.merkle.insert(
            empty,
            map_key_hash("corpus.configuration", lineage.genesis().as_hash()),
            lineage.genesis_content().content_id(),
        )?;
        let exploration = self
            .merkle
            .insert(empty, frontier_index_anchor_key(), frontier_index)?;
        let exploration = self.merkle.insert(
            exploration.content_id(),
            branch_request_index_anchor_key(),
            branch_request_index,
        )?;
        let exploration = self.merkle.insert(
            exploration.content_id(),
            planner_scan_index_anchor_key(),
            empty,
        )?;
        let ledger = self.put_budget_ledger(crate::CampaignBudgetLedger::empty(
            MerkleMap::empty_content_id()?,
        )?)?;
        let snapshot = CampaignSnapshot::genesis(
            CampaignLineageId::from_content_id(lineage_content)?,
            CampaignPolicyId::from_content_id(policy_content)?,
            crate::CampaignRoots {
                graph: graph.content_id(),
                exploration: exploration.content_id(),
                observations: empty,
                corpus: corpus.content_id(),
                coverage: empty,
                findings: empty,
                pins: empty,
                accounting: empty,
                coordination: empty,
            },
            ledger,
        )?;
        let content_id = self.put_snapshot(&snapshot)?;
        self.validate_complete_head(content_id)?;
        match self
            .refs
            .compare_exchange(&campaign_ref, None, content_id)?
        {
            RefCasOutcome::Advanced { .. } => Ok(CampaignHead {
                name: name.to_owned(),
                snapshot_id: CampaignSnapshotId::from_content_id(content_id)?,
                snapshot,
            }),
            RefCasOutcome::Conflict { .. } => {
                self.validated_heads
                    .lock()
                    .map_err(|_| CampaignRepositoryError::Poisoned)?
                    .remove(&content_id);
                Err(CampaignRepositoryError::AlreadyExists)
            }
        }
    }
}
