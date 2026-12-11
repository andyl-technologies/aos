//! Savepoint capture request admission, lookup, pending-capture projection, and validation.

use crate::repository::*;

use super::types::{
    MAX_SAVEPOINT_CAPTURE_SCAN_PAGE_ITEMS, PendingSavepointCapture, PendingSavepointCapturePage,
    SavepointCaptureCursor, SavepointCaptureResult,
};

impl CampaignRepository {
    /// Atomically records one request to capture an immutable attempt at its stop.
    ///
    /// Command lookup precedes stale-precondition checking. An exact retry
    /// therefore returns the original successor after later mutations. The
    /// immutable attempt description is reachable from the capture fact but is
    /// absent from ordinary admission indexes and budgets.
    ///
    /// # Errors
    ///
    /// Returns an error for command reuse, stale input, an inactive campaign,
    /// an invalid configuration or stop boundary, publication failure, or
    /// final ref conflict.
    pub fn request_savepoint_capture(
        &self,
        name: &str,
        request: &SavepointCaptureRequest,
    ) -> Result<SavepointCaptureResult, CampaignRepositoryError> {
        request.validate()?;
        let _guard = self.lock_mutation()?;
        let campaign_ref = campaign_ref(name)?;
        let current_content = self
            .refs
            .read_ref(&campaign_ref)?
            .ok_or(CampaignRepositoryError::NotFound)?;
        let current = self.read_snapshot(current_content)?;
        self.validate_complete_head(current_content)?;

        let command_key = map_key_hash("accounting.command", request.command.as_hash());
        if let Some(fact_content) = self
            .merkle
            .get(current.snapshot.roots().accounting, command_key)?
        {
            return match self.read_fact(fact_content)? {
                CampaignFact::SavepointCaptureRequested(prior) if prior == *request => {
                    self.find_savepoint_capture_result(current_content, request, true)
                }
                CampaignFact::ControlRequested(_)
                | CampaignFact::BranchRequestAccepted { .. }
                | CampaignFact::PinCommandAccepted(_)
                | CampaignFact::DiscoveryRequested(_)
                | CampaignFact::SavepointCaptureRequested(_)
                | CampaignFact::SavepointCaptureResolved(_)
                | CampaignFact::SavepointContinuationSelected(_) => {
                    Err(CampaignRepositoryError::CommandReuse)
                }
                _ => Err(integrity("command-index-value-is-not-mutation-fact")),
            };
        }

        let current_id = CampaignSnapshotId::from_content_id(current_content)?;
        if request.expected_snapshot != current_id {
            return Err(CampaignRepositoryError::Stale {
                expected: request.expected_snapshot,
                current: current_id,
            });
        }
        self.savepoint_capture_basis(&current, request)?;
        let transition = CampaignFact::SavepointCaptureRequested(request.clone());
        let transition_content = self.put_fact(&transition)?;
        let transition_id = CampaignFactId::from_content_id(transition_content)?;
        let accounting_upserts = BTreeMap::from([
            (command_key, transition_content),
            (
                savepoint_capture_request_key(transition_id),
                transition_content,
            ),
        ]);
        let mut accounting = current.snapshot.roots().accounting;
        for (key, value) in accounting_upserts {
            accounting = self.merkle.insert(accounting, key, value)?.content_id();
        }
        let mut roots = current.snapshot.roots();
        roots.accounting = accounting;
        roots.coordination = self.coordination_with_parent_result(current_content, &current)?;
        let (next, budget_witness) = self.budgeted_successor(
            current_id,
            current.snapshot.lineage(),
            current.snapshot.active_policy(),
            roots,
            CampaignFactId::from_content_id(transition_content)?,
        )?;
        let next_content = self.put_snapshot(&next)?;
        let checkpoint = self.prepare_local_successor_checkpoint(
            current_content,
            next_content,
            None,
            MAX_SIMPLE_SUCCESSOR_GROWTH,
            &budget_witness,
        )?;

        match self
            .refs
            .compare_exchange(&campaign_ref, Some(current_content), next_content)?
        {
            RefCasOutcome::Advanced { .. } => {
                self.promote_local_successor(current_content, next_content, checkpoint);
                Ok(SavepointCaptureResult {
                    prior_snapshot: current_id,
                    new_snapshot: CampaignSnapshotId::from_content_id(next_content)?,
                    attempt: request.attempt,
                    request: transition_id,
                    configuration: request.configuration,
                    replayed: false,
                })
            }
            RefCasOutcome::Conflict { current, .. } => {
                Err(CampaignRepositoryError::RefConflict { current })
            }
        }
    }

    /// Returns one authenticated capture request fact at a snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error when the snapshot closure, intent projection, or
    /// attempt/configuration binding is corrupt or unavailable.
    pub fn savepoint_capture_request_at(
        &self,
        snapshot: CampaignSnapshotId,
        capture: CampaignFactId,
    ) -> Result<Option<SavepointCaptureRequest>, CampaignRepositoryError> {
        self.validate_complete_head(snapshot.content_id())?;
        let loaded = self.read_snapshot(snapshot.content_id())?;
        self.savepoint_capture_request_in_loaded(&loaded, capture)
    }

    fn savepoint_capture_request_in_loaded(
        &self,
        loaded: &LoadedSnapshot,
        capture: CampaignFactId,
    ) -> Result<Option<SavepointCaptureRequest>, CampaignRepositoryError> {
        self.savepoint_capture_request_in_loaded_cached(
            loaded,
            capture,
            &mut ChoiceValidationCache::default(),
        )
    }

    pub(super) fn savepoint_capture_request_in_loaded_cached(
        &self,
        loaded: &LoadedSnapshot,
        capture: CampaignFactId,
        cache: &mut ChoiceValidationCache,
    ) -> Result<Option<SavepointCaptureRequest>, CampaignRepositoryError> {
        let Some(content) = self.merkle.get(
            loaded.snapshot.roots().accounting,
            savepoint_capture_request_key(capture),
        )?
        else {
            return Ok(None);
        };
        let CampaignFact::SavepointCaptureRequested(request) = self.read_fact(content)? else {
            return Err(integrity(
                "savepoint-capture-index-value-is-not-capture-request",
            ));
        };
        if content != capture.content_id() {
            return Err(integrity("savepoint-capture-request-index-mismatch"));
        }
        self.validate_persisted_savepoint_capture_cached(loaded, content, &request, cache)?;
        Ok(Some(request))
    }

    /// Projects one bounded page of captures without a terminal disposition.
    ///
    /// The cursor is bound to the immutable campaign snapshot. A head change
    /// returns a typed stale error so the coordinator restarts from the new
    /// accounting root.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing campaign, a stale cursor, an invalid scan
    /// limit, or malformed capture accounting and fact closure.
    pub fn project_pending_savepoint_captures(
        &self,
        name: &str,
        cursor: Option<SavepointCaptureCursor>,
        scan_limit: usize,
    ) -> Result<PendingSavepointCapturePage, CampaignRepositoryError> {
        if scan_limit == 0 || scan_limit > MAX_SAVEPOINT_CAPTURE_SCAN_PAGE_ITEMS {
            return Err(CampaignRepositoryError::InvalidRequest {
                reason: "savepoint-capture-scan-limit-is-invalid",
            });
        }
        let head = self.head(name)?;
        let snapshot = head.snapshot_id();
        let after = match cursor {
            Some(cursor) if cursor.snapshot != snapshot => {
                return Err(CampaignRepositoryError::Stale {
                    expected: cursor.snapshot,
                    current: snapshot,
                });
            }
            Some(cursor) => Some(cursor.accounting_after),
            None => None,
        };
        let accounting = head.snapshot().roots().accounting;
        let loaded = self.read_snapshot(snapshot.content_id())?;
        let page = self.merkle.scan(accounting, after, scan_limit)?;
        let mut captures = Vec::new();
        let mut cache = ChoiceValidationCache::default();
        for (key, content) in page.entries() {
            let envelope = self.read_envelope(*content)?;
            if envelope.record_kind() != crate::CampaignRecordKind::Fact {
                continue;
            }
            let fact = CampaignFact::from_canonical_bytes(envelope.body())?;
            let CampaignFact::SavepointCaptureRequested(capture) = fact else {
                continue;
            };
            let request = CampaignFactId::from_content_id(*content)?;
            if *key != savepoint_capture_request_key(request) {
                continue;
            }
            self.validate_persisted_savepoint_capture_cached(
                &loaded, *content, &capture, &mut cache,
            )?;
            if self
                .merkle
                .get(accounting, savepoint_capture_resolution_key(request))?
                .is_none()
            {
                captures.push(PendingSavepointCapture { request, capture });
            }
        }
        Ok(PendingSavepointCapturePage {
            snapshot,
            captures,
            next: page
                .next_after()
                .map(|accounting_after| SavepointCaptureCursor {
                    snapshot,
                    accounting_after,
                }),
        })
    }

    pub(in crate::repository) fn savepoint_capture_basis(
        &self,
        parent: &LoadedSnapshot,
        request: &SavepointCaptureRequest,
    ) -> Result<Attempt, CampaignRepositoryError> {
        if request.expected_snapshot != parent.snapshot.id()? {
            return Err(integrity("savepoint-capture-precondition-parent-mismatch"));
        }
        let state = self
            .current_lifecycle(parent.envelope.content_id())?
            .visible;
        if state != CampaignState::Running {
            return Err(CampaignRepositoryError::InvalidTransition { state });
        }

        self.validate_savepoint_capture_basis(parent, request)
    }

    pub(in crate::repository) fn validate_savepoint_capture_basis(
        &self,
        parent: &LoadedSnapshot,
        request: &SavepointCaptureRequest,
    ) -> Result<Attempt, CampaignRepositoryError> {
        self.validate_savepoint_capture_basis_cached(
            parent,
            request,
            &mut ChoiceValidationCache::default(),
        )
    }

    fn validate_savepoint_capture_basis_cached(
        &self,
        parent: &LoadedSnapshot,
        request: &SavepointCaptureRequest,
        cache: &mut ChoiceValidationCache,
    ) -> Result<Attempt, CampaignRepositoryError> {
        let roots = parent.snapshot.roots();
        let artifact = self.read_configuration_artifact(request.configuration.content_id())?;
        if artifact.configuration() != request.semantic_configuration
            || self.merkle.get(
                roots.graph,
                map_key_hash(
                    "graph.configuration",
                    request.semantic_configuration.as_hash(),
                ),
            )? != Some(request.configuration.content_id())
        {
            return Err(CampaignRepositoryError::InvalidRequest {
                reason: "savepoint-capture-configuration-is-not-authoritative",
            });
        }
        request.stop.validate()?;
        let policy = self.read_policy(parent.snapshot.active_policy().content_id())?;
        if let StopCondition::NamedBoundary(name) = &request.stop
            && !policy.stop_conditions().contains(name)
        {
            return Err(CampaignRepositoryError::InvalidRequest {
                reason: "savepoint-capture-stop-boundary-is-not-in-active-policy",
            });
        }

        let attempt = self.read_attempt_cached(request.attempt.content_id(), cache)?;
        let start_configuration = match attempt.start() {
            AttemptStart::Discover { configuration } => configuration,
            AttemptStart::Branch { parent, .. } => parent,
            AttemptStart::AfterAttempt { reached, .. } => reached,
        };
        if start_configuration != request.configuration || attempt.stop() != &request.stop {
            return Err(CampaignRepositoryError::InvalidRequest {
                reason: "savepoint-capture-attempt-does-not-match-request",
            });
        }
        Ok(attempt)
    }

    fn validate_persisted_savepoint_capture_cached(
        &self,
        snapshot: &LoadedSnapshot,
        transition_content: ContentId,
        request: &SavepointCaptureRequest,
        cache: &mut ChoiceValidationCache,
    ) -> Result<(), CampaignRepositoryError> {
        let roots = snapshot.snapshot.roots();
        if self.merkle.get(
            roots.accounting,
            savepoint_capture_request_key(CampaignFactId::from_content_id(transition_content)?),
        )? != Some(transition_content)
        {
            return Err(integrity("savepoint-capture-persisted-index-mismatch"));
        }
        let attempt = self.read_attempt_cached(request.attempt.content_id(), cache)?;
        let start_configuration = match attempt.start() {
            AttemptStart::Discover { configuration } => configuration,
            AttemptStart::Branch { parent, .. } => parent,
            AttemptStart::AfterAttempt { reached, .. } => reached,
        };
        if start_configuration != request.configuration || attempt.stop() != &request.stop {
            return Err(integrity("savepoint-capture-persisted-attempt-mismatch"));
        }
        Ok(())
    }

    pub(in crate::repository) fn validate_savepoint_capture_successor(
        &self,
        parent: &LoadedSnapshot,
        child: &LoadedSnapshot,
        transition_content: ContentId,
        request: &SavepointCaptureRequest,
        cache: &mut ChoiceValidationCache,
    ) -> Result<(), CampaignRepositoryError> {
        if child.snapshot.lineage() != parent.snapshot.lineage()
            || child.snapshot.active_policy() != parent.snapshot.active_policy()
        {
            return Err(integrity("savepoint-capture-changed-lineage-or-policy"));
        }
        self.validate_savepoint_capture_basis_cached(parent, request, cache)?;

        let prior = parent.snapshot.roots();
        let next = child.snapshot.roots();
        if prior.graph != next.graph
            || prior.exploration != next.exploration
            || prior.observations != next.observations
            || prior.corpus != next.corpus
            || prior.coverage != next.coverage
            || prior.findings != next.findings
            || prior.pins != next.pins
        {
            return Err(integrity("savepoint-capture-changed-unrelated-root"));
        }
        let transition_id = CampaignFactId::from_content_id(transition_content)?;
        let accounting_upserts = BTreeMap::from([
            (
                map_key_hash("accounting.command", request.command.as_hash()),
                transition_content,
            ),
            (
                savepoint_capture_request_key(transition_id),
                transition_content,
            ),
        ]);
        if !self.merkle.equals_after_upserts(
            prior.accounting,
            next.accounting,
            &accounting_upserts,
        )? {
            return Err(integrity("savepoint-capture-accounting-root-mismatch"));
        }
        if !self.coordination_matches_parent_result(parent, next.coordination)? {
            return Err(integrity("savepoint-capture-coordination-root-mismatch"));
        }
        Ok(())
    }
}
