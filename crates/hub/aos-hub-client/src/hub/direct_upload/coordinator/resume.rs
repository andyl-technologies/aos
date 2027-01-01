//! Reconciles retained local completions before skipping active re-upload.
//!
//! When an interrupted upload resumes against an existing SQLite journal, an
//! unverified object in the active staging set may still hold a retained
//! `CompleteBatch` request whose server session has since expired or been
//! aborted. Blindly skipping upload and forwarding that completion to the final
//! barrier would fail closed with [`DirectClientError::Blocked`].
//!
//! This module probes each resumed completion with the exact original
//! `CompleteBatch` request:
//!
//! - `Committed` records confirmation immediately with no re-upload.
//! - Live pending states (`Freezing`, `CompletingStaging`, `StagedVerified`,
//!   `Promoting`, `BlockedUnknown`) and transient `Unavailable` replies stay in
//!   the pending completion set so background completion and the final barrier
//!   settle them unchanged.
//! - Terminal `Aborted` rotates the object to its next deterministic attempt
//!   generation via [`DirectCheckpointStore::rotate_aborted_attempt`] and
//!   returns it to the active upload queue.
//! - `Expired` first queries `StatusBatch` and, when the session is not already
//!   `Committed` or `Aborted`, dispatches `Abort` to confirm terminal abort
//!   before rotating. Unknown or non-terminal outcomes still fail closed with
//!   [`DirectClientError::Blocked`].

use std::collections::{BTreeMap, BTreeSet};

use aos_hub_api::direct_upload::*;
use aos_transfer::direct_upload::{
    DirectCheckpointStore as _, DirectClientError, DirectRetainedCompletion, DirectUploadControl,
    DirectUploadObject,
};

use super::barrier::ConfirmedSession;
use super::{DirectUploadCoordinator, commitment, discovery_target, now};

/// Outcome of reconciling retained completions for an active staging wave.
pub(super) struct ReconciledResumed {
    /// Validated `Committed` completions confirmed during probing.
    pub(super) confirmed: Vec<ConfirmedSession>,
    /// Retained completions whose server sessions remain live or transiently
    /// unavailable and should be tracked by background completion and barriers.
    pub(super) pending: Vec<DirectRetainedCompletion>,
    /// Objects whose prior server sessions were confirmed terminally `Aborted`
    /// and rotated to their next deterministic attempt generation for upload.
    pub(super) rotated: Vec<DirectUploadObject>,
}

/// Terminal disposition of an expired session after `StatusBatch` / `Abort`.
enum ExpiredDisposition {
    Committed,
    Aborted,
}

impl DirectUploadCoordinator {
    /// Probes retained completions for an active staging wave, rotating any
    /// confirmed-aborted or expired sessions so the caller re-uploads them.
    ///
    /// # Errors
    /// Propagates [`DirectClientError::Denied`], [`DirectClientError::Invalid`],
    /// [`DirectClientError::Blocked`] for unknown/non-terminal abort states, or
    /// [`DirectClientError::Checkpoint`] on journal failures.
    pub(super) async fn reconcile_resumed(
        &self,
        resumed: Vec<(DirectUploadObject, DirectRetainedCompletion)>,
    ) -> Result<ReconciledResumed, DirectClientError> {
        let mut confirmed = Vec::new();
        let mut pending = Vec::new();
        let mut rotated = Vec::new();
        let page_size = (self.capabilities.maximum_batch_items as usize).max(1);

        let mut remaining = resumed.into_iter().peekable();
        while remaining.peek().is_some() {
            let chunk: Vec<_> = remaining.by_ref().take(page_size).collect();
            self.reconcile_resumed_page(chunk, &mut confirmed, &mut pending, &mut rotated)
                .await?;
        }

        Ok(ReconciledResumed {
            confirmed,
            pending,
            rotated,
        })
    }

    async fn reconcile_resumed_page(
        &self,
        chunk: Vec<(DirectUploadObject, DirectRetainedCompletion)>,
        confirmed: &mut Vec<ConfirmedSession>,
        pending: &mut Vec<DirectRetainedCompletion>,
        rotated: &mut Vec<DirectUploadObject>,
    ) -> Result<(), DirectClientError> {
        let discovery = self.control.snapshot().await?;
        let mut requests = Vec::with_capacity(chunk.len());
        for (_, completion) in &chunk {
            let placements: Vec<_> = completion
                .request
                .manifests
                .iter()
                .map(|manifest| manifest.placement.clone())
                .collect();
            discovery
                .validate_placements_for(&discovery_target(&discovery), &placements, now()?)
                .map_err(|_| DirectClientError::Invalid)?;
            requests.push(completion.request.clone());
        }

        let members: Vec<_> = requests
            .iter()
            .map(|request| request.operation_id.as_bytes())
            .collect();
        let batch = DirectBatch {
            operation_id: commitment("completion-barrier-wave", &members),
            items: requests,
        };
        if encode_direct_control(&batch)
            .map_err(|_| DirectClientError::Invalid)?
            .len()
            > self.capabilities.maximum_control_bytes as usize
        {
            return Err(DirectClientError::Invalid);
        }

        let response = match self
            .control
            .execute(&DirectUploadRequest::CompleteBatch(batch.clone()))
            .await
        {
            Ok(response) => response,
            // Transient control outage: leave these resumed originals pending so
            // background completion and the final barrier retry within budget.
            Err(DirectClientError::ControlUnavailable) => {
                pending.extend(chunk.into_iter().map(|(_, completion)| completion));
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        response
            .validate()
            .map_err(|_| DirectClientError::Invalid)?;
        if response.operation_id != batch.operation_id || !response.grants.is_empty() {
            return Err(DirectClientError::Invalid);
        }

        let mut item_errors: BTreeMap<String, DirectItemErrorCode> = BTreeMap::new();
        for error in &response.errors {
            let (_, completion) = chunk
                .iter()
                .find(|(_, item)| {
                    error.item_id == item.request.operation_id
                        || error.item_id == item.request.session.session_id
                })
                .ok_or(DirectClientError::Invalid)?;
            match error.code {
                DirectItemErrorCode::Denied => return Err(DirectClientError::Denied),
                DirectItemErrorCode::Invalid
                | DirectItemErrorCode::Conflict
                | DirectItemErrorCode::Unsupported
                | DirectItemErrorCode::StagedRequired => return Err(DirectClientError::Invalid),
                DirectItemErrorCode::Expired
                | DirectItemErrorCode::Unavailable
                | DirectItemErrorCode::BlockedUnknown => {
                    item_errors.insert(completion.request.session.session_id.clone(), error.code);
                }
            }
        }

        let mut by_session: BTreeMap<String, (DirectUploadObject, DirectRetainedCompletion)> =
            BTreeMap::new();
        for (object, completion) in chunk {
            let session_id = completion.request.session.session_id.clone();
            if by_session
                .insert(session_id, (object, completion))
                .is_some()
            {
                return Err(DirectClientError::Invalid);
            }
        }

        let mut seen = BTreeSet::new();
        let mut to_confirm_expired = Vec::new();
        let mut to_rotate = Vec::new();
        let mut newly_settled = Vec::new();

        for status in &response.sessions {
            let session_id = &status.session.session_id;
            if !seen.insert(session_id.clone()) {
                return Err(DirectClientError::Invalid);
            }
            let Some((_, completion)) = by_session.get(session_id) else {
                return Err(DirectClientError::Invalid);
            };
            let placements: Vec<_> = completion
                .request
                .manifests
                .iter()
                .map(|manifest| manifest.placement.clone())
                .collect();
            status
                .validate_for(&completion.request.session, &completion.intent, &placements)
                .map_err(|_| DirectClientError::Invalid)?;

            if let Some(code) = item_errors.get(session_id).copied() {
                if code == DirectItemErrorCode::Expired {
                    to_confirm_expired.push(session_id.clone());
                }
                continue;
            }

            let Some((object, completion)) = by_session.remove(session_id) else {
                return Err(DirectClientError::Invalid);
            };
            match status.state {
                DirectSessionState::Committed => {
                    newly_settled.push(completion.request.session.clone());
                    confirmed.push(ConfirmedSession {
                        fingerprint: completion
                            .request
                            .fingerprint()
                            .map_err(|_| DirectClientError::Invalid)?,
                        session: completion.request.session,
                        phase: completion.intent.dependency_phase,
                    });
                }
                DirectSessionState::Freezing
                | DirectSessionState::CompletingStaging
                | DirectSessionState::StagedVerified
                | DirectSessionState::Promoting
                | DirectSessionState::BlockedUnknown => {
                    pending.push(completion);
                }
                DirectSessionState::Aborted => {
                    to_rotate.push((object, completion.request.session));
                }
                _ => return Err(DirectClientError::Blocked),
            }
        }

        for (session_id, code) in item_errors {
            if !by_session.contains_key(&session_id) {
                continue;
            }
            match code {
                DirectItemErrorCode::Expired => {
                    if !to_confirm_expired.contains(&session_id) {
                        to_confirm_expired.push(session_id);
                    }
                }
                DirectItemErrorCode::Unavailable | DirectItemErrorCode::BlockedUnknown => {
                    if let Some((_, completion)) = by_session.remove(&session_id) {
                        pending.push(completion);
                    }
                }
                _ => return Err(DirectClientError::Invalid),
            }
        }

        for session_id in to_confirm_expired {
            let Some((object, completion)) = by_session.remove(&session_id) else {
                continue;
            };
            match self
                .confirm_expired_session_aborted(&object, &completion.request.session)
                .await?
            {
                ExpiredDisposition::Committed => {
                    newly_settled.push(completion.request.session.clone());
                    confirmed.push(ConfirmedSession {
                        fingerprint: completion
                            .request
                            .fingerprint()
                            .map_err(|_| DirectClientError::Invalid)?,
                        session: completion.request.session,
                        phase: completion.intent.dependency_phase,
                    });
                }
                ExpiredDisposition::Aborted => {
                    to_rotate.push((object, completion.request.session));
                }
            }
        }

        if !by_session.is_empty() {
            return Err(DirectClientError::Invalid);
        }

        if !newly_settled.is_empty() {
            self.store.prune_settled_sessions(&newly_settled).await?;
        }

        for (mut object, aborted_session) in to_rotate {
            let next_intent = self
                .store
                .rotate_aborted_attempt(&object.intent, &aborted_session)
                .await?;
            if next_intent.client_operation_id == object.intent.client_operation_id
                || next_intent.target != object.intent.target
                || next_intent.expected_sha256 != object.intent.expected_sha256
                || next_intent.byte_size != object.intent.byte_size
                || next_intent.part_size != object.intent.part_size
                || next_intent.dependency_phase != object.intent.dependency_phase
                || next_intent.transfer_mode != object.intent.transfer_mode
            {
                return Err(DirectClientError::Checkpoint);
            }
            object.intent = next_intent;
            object.placements.clear();
            rotated.push(object);
        }

        Ok(())
    }

    /// Queries `StatusBatch` and, when needed, dispatches `Abort` to prove an
    /// expired session reached a terminal state before rotation.
    async fn confirm_expired_session_aborted(
        &self,
        object: &DirectUploadObject,
        session: &DirectSessionRef,
    ) -> Result<ExpiredDisposition, DirectClientError> {
        let query = DirectStatusQuery {
            session: session.clone(),
            after: None,
            maximum_parts: 1,
        };
        let status_op = commitment(
            "status-expired",
            &[
                session.session_id.as_bytes(),
                session.logical_fingerprint.as_bytes(),
            ],
        );
        let status_response = self
            .control
            .execute(&DirectUploadRequest::StatusBatch(DirectBatch {
                operation_id: status_op.clone(),
                items: vec![query],
            }))
            .await?;
        status_response
            .validate()
            .map_err(|_| DirectClientError::Invalid)?;
        if status_response.operation_id != status_op
            || !status_response.errors.is_empty()
            || !status_response.grants.is_empty()
            || status_response.sessions.len() != 1
        {
            return Err(DirectClientError::Invalid);
        }
        let status = status_response
            .sessions
            .into_iter()
            .next()
            .ok_or(DirectClientError::Invalid)?;
        validate_expired_status(object, session, &status)?;

        match status.state {
            DirectSessionState::Aborted => return Ok(ExpiredDisposition::Aborted),
            DirectSessionState::Committed => return Ok(ExpiredDisposition::Committed),
            DirectSessionState::BlockedUnknown | DirectSessionState::Promoting => {
                return Err(DirectClientError::Blocked);
            }
            _ => {}
        }

        let version_text = status.resource_version.get().to_string();
        let abort_request = DirectAbortRequest {
            session: session.clone(),
            operation_id: commitment(
                "abort-expired",
                &[
                    session.session_id.as_bytes(),
                    session.logical_fingerprint.as_bytes(),
                    version_text.as_bytes(),
                ],
            ),
            expected_resource_version: status.resource_version,
        };
        let abort_batch_op = commitment(
            "abort-expired-batch",
            &[abort_request.operation_id.as_bytes()],
        );
        let abort_response = self
            .control
            .execute(&DirectUploadRequest::Abort(DirectBatch {
                operation_id: abort_batch_op.clone(),
                items: vec![abort_request],
            }))
            .await?;
        abort_response
            .validate()
            .map_err(|_| DirectClientError::Invalid)?;
        if abort_response.operation_id != abort_batch_op
            || !abort_response.errors.is_empty()
            || !abort_response.grants.is_empty()
            || abort_response.sessions.len() != 1
        {
            return Err(DirectClientError::Invalid);
        }
        let abort_status = abort_response
            .sessions
            .into_iter()
            .next()
            .ok_or(DirectClientError::Invalid)?;
        validate_expired_status(object, session, &abort_status)?;

        match abort_status.state {
            DirectSessionState::Aborted => Ok(ExpiredDisposition::Aborted),
            DirectSessionState::Committed => Ok(ExpiredDisposition::Committed),
            _ => Err(DirectClientError::Blocked),
        }
    }
}

fn validate_expired_status(
    object: &DirectUploadObject,
    session: &DirectSessionRef,
    status: &DirectSessionStatus,
) -> Result<(), DirectClientError> {
    status.validate().map_err(|_| DirectClientError::Invalid)?;
    if &status.session != session || status.intent != object.intent {
        return Err(DirectClientError::Invalid);
    }
    object
        .discovery
        .validate_admitted_placements_for(&discovery_target(&object.discovery), &status.placements)
        .map_err(|_| DirectClientError::Invalid)?;
    Ok(())
}
