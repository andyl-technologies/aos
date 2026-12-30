//! Placement manifest assembly and durable `CompleteBatch` dispatch.

use aos_hub_api::direct_upload::*;
use sha2::Digest as _;

use super::super::{
    DirectCheckpointStore, DirectClientError, DirectUploadControl, DirectUploadObject, helpers,
    status,
};
use super::{ExpiredResolution, Work, confirm_expired_session_aborted, rotate_object_for_retry};

/// Partitioned result of `CompleteBatch` dispatch.
pub(super) struct CompletionOutcome {
    /// Objects settled or validly frozen/verified/committed.
    pub(super) settled: Vec<(usize, DirectSessionStatus)>,
    /// Objects whose server session was confirmed terminally `Aborted` and
    /// rotated to a fresh attempt generation for re-upload.
    pub(super) to_retry: Vec<(usize, DirectUploadObject)>,
}

/// Computes placement manifests from server-acknowledged parts, durably admits
/// completion intents, dispatches `CompleteBatch`, and validates returned
/// session states.
pub(super) async fn finish_batch<C: DirectUploadControl, S: DirectCheckpointStore>(
    control: &C,
    store: &S,
    work: Vec<Work>,
    rotations: &mut [usize],
) -> Result<CompletionOutcome, DirectClientError> {
    let mut complete = Vec::with_capacity(work.len());
    let mut settled = Vec::with_capacity(work.len());
    let mut to_retry = Vec::new();
    let mut work_by_session = std::collections::BTreeMap::new();

    for owner in work {
        if owner.status.state == DirectSessionState::Committed {
            settled.push((owner.orig_index, owner.status));
            continue;
        }
        let mut manifests = Vec::with_capacity(owner.object.placements.len());
        let part_count = owner
            .object
            .intent
            .part_count()
            .map_err(|_| DirectClientError::Invalid)?;
        for placement in &owner.object.placements {
            let mut hash = DirectManifestHasher::new(&owner.object.intent, placement)
                .map_err(|_| DirectClientError::Invalid)?;
            for number in 1..=part_count {
                let observed = store
                    .observed_part(&owner.status.session, placement, number)
                    .await?
                    .ok_or(DirectClientError::Checkpoint)?;
                status::check_observed(&owner.object, placement, &observed).await?;
                hash.push(&observed)
                    .map_err(|_| DirectClientError::Invalid)?;
            }
            manifests.push(DirectManifestCommitment {
                placement: placement.clone(),
                manifest_digest: hash.finish().map_err(|_| DirectClientError::Invalid)?,
                part_count,
            });
        }
        let manifest_bytes =
            encode_direct_control(&manifests).map_err(|_| DirectClientError::Invalid)?;
        let manifest_digest = hex::encode(sha2::Sha256::digest(&manifest_bytes));
        let request = DirectCompleteRequest {
            session: owner.status.session.clone(),
            operation_id: helpers::operation(
                "complete",
                &[
                    &owner.status.session.session_id,
                    &owner.status.session.logical_fingerprint,
                    &manifest_digest,
                ],
            ),
            expected_resource_version: owner.status.resource_version,
            manifests,
        };
        work_by_session.insert(owner.status.session.session_id.clone(), owner);
        complete.push(request);
    }
    if complete.is_empty() {
        return Ok(CompletionOutcome { settled, to_retry });
    }
    let retained = store.admit_completes(&complete).await?;
    if retained.len() != complete.len()
        || retained.iter().zip(&complete).any(|(retained, proposed)| {
            retained.session != proposed.session
                || retained.operation_id != proposed.operation_id
                || retained.manifests != proposed.manifests
                || retained.expected_resource_version.get() == 0
        })
    {
        return Err(DirectClientError::Checkpoint);
    }
    complete = retained;
    let members: Vec<&str> = complete
        .iter()
        .map(|request| request.operation_id.as_str())
        .collect();
    let response = helpers::control_allowing_expired(
        control,
        &DirectUploadRequest::CompleteBatch(DirectBatch {
            operation_id: helpers::operation("complete-batch", &members),
            items: complete.clone(),
        }),
    )
    .await?;
    if !response.grants.is_empty() {
        return Err(DirectClientError::Invalid);
    }

    let mut expired_sessions = std::collections::BTreeSet::new();
    for error in &response.errors {
        let Some(request) = complete.iter().find(|req| {
            req.operation_id == error.item_id || req.session.session_id == error.item_id
        }) else {
            return Err(DirectClientError::Invalid);
        };
        expired_sessions.insert(request.session.session_id.clone());
    }

    let mut handled_sessions = std::collections::BTreeSet::new();
    for session in response.sessions {
        if !handled_sessions.insert(session.session.session_id.clone()) {
            return Err(DirectClientError::Invalid);
        }
        if expired_sessions.contains(&session.session.session_id) {
            continue;
        }
        let owner = work_by_session
            .remove(&session.session.session_id)
            .ok_or(DirectClientError::Invalid)?;
        if !complete
            .iter()
            .any(|request| request.session == session.session)
        {
            return Err(DirectClientError::Invalid);
        }
        session
            .validate_for(
                &owner.status.session,
                &owner.object.intent,
                &owner.object.placements,
            )
            .map_err(|_| DirectClientError::Invalid)?;
        match session.state {
            DirectSessionState::Freezing
            | DirectSessionState::CompletingStaging
            | DirectSessionState::StagedVerified
            | DirectSessionState::Committed => {
                settled.push((owner.orig_index, session));
            }
            DirectSessionState::Aborted => {
                let rotated = rotate_object_for_retry(
                    store,
                    rotations,
                    owner.orig_index,
                    owner.object,
                    &owner.status.session,
                )
                .await?;
                to_retry.push((owner.orig_index, rotated));
            }
            _ => return Err(DirectClientError::Blocked),
        }
    }

    for session_id in expired_sessions {
        let owner = work_by_session
            .remove(&session_id)
            .ok_or(DirectClientError::Invalid)?;
        match confirm_expired_session_aborted(control, &owner.object, &owner.status.session).await?
        {
            ExpiredResolution::Committed(status) => {
                settled.push((owner.orig_index, status));
            }
            ExpiredResolution::Aborted => {
                let rotated = rotate_object_for_retry(
                    store,
                    rotations,
                    owner.orig_index,
                    owner.object,
                    &owner.status.session,
                )
                .await?;
                to_retry.push((owner.orig_index, rotated));
            }
        }
    }

    if !work_by_session.is_empty() {
        return Err(DirectClientError::Invalid);
    }

    Ok(CompletionOutcome { settled, to_retry })
}
