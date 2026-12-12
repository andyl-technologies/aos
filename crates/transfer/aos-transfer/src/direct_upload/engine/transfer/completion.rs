//! Placement manifest assembly and durable `CompleteBatch` dispatch.

use aos_hub_api::direct_upload::*;
use sha2::Digest as _;

use super::super::{
    DirectCheckpointStore, DirectClientError, DirectUploadControl, helpers, status,
};
use super::Work;

/// Computes placement manifests from server-acknowledged parts, durably admits
/// completion intents, dispatches `CompleteBatch`, and validates returned
/// session states.
pub(super) async fn finish_batch<C: DirectUploadControl, S: DirectCheckpointStore>(
    control: &C,
    store: &S,
    work: Vec<Work>,
) -> Result<Vec<DirectSessionStatus>, DirectClientError> {
    let mut complete = Vec::with_capacity(work.len());
    let mut finished = Vec::with_capacity(work.len());
    for owner in &work {
        if owner.status.state == DirectSessionState::Committed {
            finished.push(owner.status.clone());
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
        complete.push(request);
    }
    if complete.is_empty() {
        return Ok(finished);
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
    let response = helpers::control(
        control,
        &DirectUploadRequest::CompleteBatch(DirectBatch {
            operation_id: helpers::operation("complete-batch", &members),
            items: complete.clone(),
        }),
    )
    .await?;
    if response.sessions.len() != complete.len() || !response.grants.is_empty() {
        return Err(DirectClientError::Invalid);
    }
    for session in response.sessions {
        let owner = work
            .iter()
            .find(|owner| owner.status.session == session.session)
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
        if !matches!(
            session.state,
            DirectSessionState::Freezing
                | DirectSessionState::CompletingStaging
                | DirectSessionState::StagedVerified
                | DirectSessionState::Committed
        ) {
            return Err(DirectClientError::Blocked);
        }
        finished.push(session);
    }
    Ok(finished)
}
