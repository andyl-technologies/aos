//! Terminal savepoint capture resolution, lookup, and successor validation.

use crate::repository::*;

use super::types::SavepointCaptureResolutionResult;

impl CampaignRepository {
    /// Resolves one capture after authenticating its exact scoped status response.
    ///
    /// This transition records no executor-local identity or checkpoint root;
    /// those remain authoritative in the scoped operational ledger. Command
    /// replay is resolved before the stale-snapshot precondition.
    ///
    /// # Errors
    ///
    /// Returns an error for command reuse, stale input, a missing or already
    /// resolved capture, assignment/request mismatch, an unauthenticated status
    /// response, a status that differs from the requested outcome, publication
    /// failure, or final ref conflict.
    pub fn resolve_savepoint_capture(
        &self,
        name: &str,
        resolution: &SavepointCaptureResolution,
        assignment: &SubmitAttemptRequest,
        status: &GetAttemptExecutionResponse,
    ) -> Result<SavepointCaptureResolutionResult, CampaignRepositoryError> {
        let _guard = self.lock_mutation()?;
        let campaign_ref = campaign_ref(name)?;
        let current_content = self
            .refs
            .read_ref(&campaign_ref)?
            .ok_or(CampaignRepositoryError::NotFound)?;
        let current = self.read_snapshot(current_content)?;
        self.validate_complete_head(current_content)?;

        let command_key = map_key_hash("accounting.command", resolution.command.as_hash());
        if let Some(fact_content) = self
            .merkle
            .get(current.snapshot.roots().accounting, command_key)?
        {
            return match self.read_fact(fact_content)? {
                CampaignFact::SavepointCaptureResolved(prior) if prior == *resolution => {
                    self.find_savepoint_capture_resolution_result(current_content, resolution, true)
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
        if resolution.expected_snapshot != current_id {
            return Err(CampaignRepositoryError::Stale {
                expected: resolution.expected_snapshot,
                current: current_id,
            });
        }

        let capture = self
            .savepoint_capture_request_at(current_id, resolution.request)?
            .ok_or(CampaignRepositoryError::InvalidRequest {
                reason: "savepoint-capture-request-is-not-in-current-history",
            })?;
        let query = GetAttemptExecutionRequest::new(assignment, status.execution())?;
        status.validate_for(&query)?;
        validate_savepoint_capture_status(resolution.outcome, status.disposition())?;
        validate_savepoint_capture_assignment(
            current.snapshot.lineage(),
            resolution.request,
            &capture,
            assignment,
        )?;
        let prior_resolution = self.merkle.get(
            current.snapshot.roots().accounting,
            savepoint_capture_resolution_key(resolution.request),
        )?;
        validate_resolution_predecessor(prior_resolution)?;
        let transition = CampaignFact::SavepointCaptureResolved(resolution.clone());
        let transition_content = self.put_fact(&transition)?;
        let accounting_upserts = BTreeMap::from([
            (command_key, transition_content),
            (
                savepoint_capture_resolution_key(resolution.request),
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
                Ok(SavepointCaptureResolutionResult {
                    prior_snapshot: current_id,
                    new_snapshot: CampaignSnapshotId::from_content_id(next_content)?,
                    request: resolution.request,
                    outcome: resolution.outcome,
                    replayed: false,
                })
            }
            RefCasOutcome::Conflict { current, .. } => {
                Err(CampaignRepositoryError::RefConflict { current })
            }
        }
    }

    /// Returns the latest authenticated resolution for one capture at a snapshot.
    ///
    /// A capture has at most one terminal resolution. The returned value is the
    /// durable disposition for the request.
    ///
    /// # Errors
    ///
    /// Returns an error when the snapshot closure, resolution index, or fact
    /// correspondence is malformed or unavailable.
    pub fn savepoint_capture_resolution_at(
        &self,
        snapshot: CampaignSnapshotId,
        capture: CampaignFactId,
    ) -> Result<Option<SavepointCaptureResolution>, CampaignRepositoryError> {
        self.validate_complete_head(snapshot.content_id())?;
        let loaded = self.read_snapshot(snapshot.content_id())?;
        let Some(content) = self.merkle.get(
            loaded.snapshot.roots().accounting,
            savepoint_capture_resolution_key(capture),
        )?
        else {
            return Ok(None);
        };
        let CampaignFact::SavepointCaptureResolved(resolution) = self.read_fact(content)? else {
            return Err(integrity(
                "savepoint-capture-resolution-index-value-is-not-resolution",
            ));
        };
        if resolution.request != capture {
            return Err(integrity("savepoint-capture-resolution-index-mismatch"));
        }
        Ok(Some(resolution))
    }

    pub(in crate::repository) fn validate_savepoint_capture_resolution_successor(
        &self,
        parent: &LoadedSnapshot,
        child: &LoadedSnapshot,
        transition_content: ContentId,
        resolution: &SavepointCaptureResolution,
        cache: &mut ChoiceValidationCache,
    ) -> Result<(), CampaignRepositoryError> {
        if child.snapshot.lineage() != parent.snapshot.lineage()
            || child.snapshot.active_policy() != parent.snapshot.active_policy()
        {
            return Err(integrity(
                "savepoint-capture-resolution-changed-lineage-or-policy",
            ));
        }
        if resolution.expected_snapshot != parent.snapshot.id()? {
            return Err(integrity(
                "savepoint-capture-resolution-precondition-parent-mismatch",
            ));
        }
        self.savepoint_capture_request_in_loaded_cached(parent, resolution.request, cache)?
            .ok_or_else(|| {
                integrity("savepoint-capture-resolution-request-is-not-in-parent-history")
            })?;
        let prior_resolution = self.merkle.get(
            parent.snapshot.roots().accounting,
            savepoint_capture_resolution_key(resolution.request),
        )?;
        validate_resolution_predecessor(prior_resolution)
            .map_err(|_| integrity("savepoint-capture-resolution-predecessor-mismatch"))?;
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
            return Err(integrity(
                "savepoint-capture-resolution-changed-unrelated-root",
            ));
        }
        let accounting_upserts = BTreeMap::from([
            (
                map_key_hash("accounting.command", resolution.command.as_hash()),
                transition_content,
            ),
            (
                savepoint_capture_resolution_key(resolution.request),
                transition_content,
            ),
        ]);
        if !self.merkle.equals_after_upserts(
            prior.accounting,
            next.accounting,
            &accounting_upserts,
        )? {
            return Err(integrity(
                "savepoint-capture-resolution-accounting-root-mismatch",
            ));
        }
        if !self.coordination_matches_parent_result(parent, next.coordination)? {
            return Err(integrity(
                "savepoint-capture-resolution-coordination-root-mismatch",
            ));
        }
        Ok(())
    }
}

fn validate_savepoint_capture_assignment(
    lineage: CampaignLineageId,
    request_id: CampaignFactId,
    capture: &SavepointCaptureRequest,
    assignment: &SubmitAttemptRequest,
) -> Result<(), CampaignRepositoryError> {
    let AttemptStartMode::SavepointCapture {
        request,
        configuration,
    } = assignment.start_mode()
    else {
        return Err(CampaignRepositoryError::InvalidRequest {
            reason: "savepoint-capture-resolution-assignment-is-not-scoped-capture",
        });
    };
    if request != request_id
        || configuration != capture.configuration
        || assignment.lineage() != lineage
        || assignment.attempt() != capture.attempt
    {
        return Err(CampaignRepositoryError::InvalidRequest {
            reason: "savepoint-capture-resolution-assignment-basis-mismatch",
        });
    }
    Ok(())
}

fn validate_savepoint_capture_status(
    outcome: SavepointCaptureOutcome,
    disposition: GetAttemptExecutionDisposition,
) -> Result<(), CampaignRepositoryError> {
    let matches = matches!(
        (outcome, disposition),
        (
            SavepointCaptureOutcome::Ready,
            GetAttemptExecutionDisposition::Paused { .. }
        ) | (
            SavepointCaptureOutcome::Canceled,
            GetAttemptExecutionDisposition::Canceled
        ) | (
            SavepointCaptureOutcome::Failed,
            GetAttemptExecutionDisposition::TerminalFailure
        )
    );
    if matches {
        Ok(())
    } else {
        Err(CampaignRepositoryError::InvalidRequest {
            reason: "savepoint-capture-resolution-status-mismatch",
        })
    }
}

fn validate_resolution_predecessor(
    prior_content: Option<ContentId>,
) -> Result<(), CampaignRepositoryError> {
    match prior_content {
        None => Ok(()),
        Some(_) => Err(CampaignRepositoryError::InvalidRequest {
            reason: "savepoint-capture-is-already-resolved",
        }),
    }
}
