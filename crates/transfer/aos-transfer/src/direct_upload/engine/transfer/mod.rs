//! Bounded multi-object and multi-placement scheduling with retained retries.
//!
//! Splits batch execution into three sequential stages:
//! - [`admission`] validates objects, admits intents/sessions, and reconciles
//!   resumed state.
//! - [`waves`] schedules bounded part-transfer waves with grant refresh and
//!   durable receipt reporting.
//! - [`completion`] computes placement manifests and dispatches
//!   `CompleteBatch`.

mod admission;
mod completion;
mod waves;

use aos_hub_api::direct_upload::*;

use super::{
    DirectCheckpointStore, DirectClientError, DirectPartTransport, DirectUploadControl,
    DirectUploadObject, helpers,
};

/// Maximum attempt rotations permitted for a single object within one
/// `upload_direct_batch` invocation so a misconfigured server cannot spin.
pub(super) const MAX_ROTATIONS_PER_OBJECT: usize = 1;

struct Work {
    orig_index: usize,
    object: DirectUploadObject,
    status: DirectSessionStatus,
    placement_index: usize,
    next_part: u32,
    expired: bool,
}

pub(super) enum ExpiredResolution {
    Aborted,
    Committed(DirectSessionStatus),
}

/// Stages a bounded batch directly and returns actual retained completion states.
///
/// Each batch contains at most 64 independent objects. Provider work uses at
/// most 32 requests, eight active bulk files (at least four parts per file,
/// filling remaining wave slots round-robin when fewer files are active), or
/// 32 small metadata files. Caller orchestration streams subsequent batches and
/// keeps final publication behind the server's authoritative graph/visibility
/// barrier.
/// `Freezing` and `CompletingStaging` remain pending server work, while
/// `StagedVerified` is verified but still cannot commit release visibility.
///
/// Checkpoint intents and grant ordinals are durable before remote effects.
/// Content-bound UploadPart transport retry is separate from unknown provider
/// Create/Complete/Promote/Abort, which cannot be advanced by this engine.
///
/// When resuming an object whose server session is confirmed terminally
/// `Aborted` (or expires and is confirmed terminally `Aborted` via `Abort` with
/// zero unknown provider effects), ONLY that object rotates to a fresh
/// deterministic attempt generation (at most once per invocation) while
/// already-committed or healthy sibling objects remain untouched.
///
/// # Errors
///
/// Refuses changed declarations or checkpoints, malformed/cross-scope replies,
/// changed sources, refused operations, blocked control outcomes or exhausted
/// bounded part retries. No failed direct request uses an application-body API.
pub async fn upload_direct_batch<
    C: DirectUploadControl,
    S: DirectCheckpointStore,
    P: DirectPartTransport,
>(
    control: &C,
    store: &S,
    provider: &P,
    objects: Vec<DirectUploadObject>,
) -> Result<Vec<DirectSessionStatus>, DirectClientError> {
    let limited = admission::validate_batch_and_limits(control, &objects)?;
    let control = &limited;

    let count = objects.len();
    let mut slots: Vec<Option<DirectSessionStatus>> = vec![None; count];
    let mut rotations = vec![0usize; count];
    let mut pending: Vec<(usize, DirectUploadObject)> = objects.into_iter().enumerate().collect();

    while !pending.is_empty() {
        let admitted =
            admission::begin_and_reconcile_batch(control, store, pending, &mut rotations).await?;
        for (orig_index, status) in admitted.settled {
            slots[orig_index] = Some(status);
        }
        let mut to_retry = admitted.to_retry;
        let mut work = admitted.work;

        if !work.is_empty() {
            waves::run_part_transfer_waves(control, store, provider, &mut work, limited.parts)
                .await?;

            let mut healthy = Vec::with_capacity(work.len());
            for owner in work {
                if !owner.expired {
                    healthy.push(owner);
                    continue;
                }
                match confirm_expired_session_aborted(control, &owner.object, &owner.status.session)
                    .await?
                {
                    ExpiredResolution::Committed(status) => {
                        slots[owner.orig_index] = Some(status);
                    }
                    ExpiredResolution::Aborted => {
                        let rotated = rotate_object_for_retry(
                            store,
                            &mut rotations,
                            owner.orig_index,
                            owner.object,
                            &owner.status.session,
                        )
                        .await?;
                        to_retry.push((owner.orig_index, rotated));
                    }
                }
            }

            if !healthy.is_empty() {
                let completed =
                    completion::finish_batch(control, store, healthy, &mut rotations).await?;
                for (orig_index, status) in completed.settled {
                    slots[orig_index] = Some(status);
                }
                to_retry.extend(completed.to_retry);
            }
        }

        pending = to_retry;
    }

    slots
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or(DirectClientError::Invalid)
}

/// Confirms that an expired server session has reached terminal `Aborted` (or
/// unexpectedly `Committed`) before any per-object rotation may occur.
///
/// Fails closed on `BlockedUnknown`, `Promoting`, `Denied`, or any incomplete
/// abort outcome.
pub(super) async fn confirm_expired_session_aborted<C: DirectUploadControl>(
    control: &C,
    object: &DirectUploadObject,
    session: &DirectSessionRef,
) -> Result<ExpiredResolution, DirectClientError> {
    let query = DirectStatusQuery {
        session: session.clone(),
        after: None,
        maximum_parts: 1,
    };
    let status_response = helpers::control(
        control,
        &DirectUploadRequest::StatusBatch(DirectBatch {
            operation_id: helpers::operation(
                "status-expired",
                &[&session.session_id, &session.logical_fingerprint],
            ),
            items: vec![query],
        }),
    )
    .await?;
    if status_response.sessions.len() != 1 || !status_response.grants.is_empty() {
        return Err(DirectClientError::Invalid);
    }
    let status = status_response
        .sessions
        .into_iter()
        .next()
        .ok_or(DirectClientError::Invalid)?;
    validate_expired_status(object, session, &status)?;

    match status.state {
        DirectSessionState::Aborted => return Ok(ExpiredResolution::Aborted),
        DirectSessionState::Committed => return Ok(ExpiredResolution::Committed(status)),
        DirectSessionState::BlockedUnknown | DirectSessionState::Promoting => {
            return Err(DirectClientError::Blocked);
        }
        _ => {}
    }

    let abort_request = DirectAbortRequest {
        session: session.clone(),
        operation_id: helpers::operation(
            "abort-expired",
            &[
                &session.session_id,
                &session.logical_fingerprint,
                &status.resource_version.get().to_string(),
            ],
        ),
        expected_resource_version: status.resource_version,
    };
    let abort_response = helpers::control(
        control,
        &DirectUploadRequest::Abort(DirectBatch {
            operation_id: helpers::operation("abort-expired-batch", &[&abort_request.operation_id]),
            items: vec![abort_request],
        }),
    )
    .await?;
    if abort_response.sessions.len() != 1 || !abort_response.grants.is_empty() {
        return Err(DirectClientError::Invalid);
    }
    let abort_status = abort_response
        .sessions
        .into_iter()
        .next()
        .ok_or(DirectClientError::Invalid)?;
    validate_expired_status(object, session, &abort_status)?;

    match abort_status.state {
        DirectSessionState::Aborted => Ok(ExpiredResolution::Aborted),
        DirectSessionState::Committed => Ok(ExpiredResolution::Committed(abort_status)),
        _ => Err(DirectClientError::Blocked),
    }
}

fn validate_expired_status(
    object: &DirectUploadObject,
    session: &DirectSessionRef,
    status: &DirectSessionStatus,
) -> Result<(), DirectClientError> {
    if object.placements.is_empty() {
        status.validate().map_err(|_| DirectClientError::Invalid)?;
        if &status.session != session || status.intent != object.intent {
            return Err(DirectClientError::Invalid);
        }
        object
            .discovery
            .validate_admitted_placements_for(
                &helpers::discovery_target(&object.discovery),
                &status.placements,
            )
            .map_err(|_| DirectClientError::Invalid)?;
    } else {
        status
            .validate_for(session, &object.intent, &object.placements)
            .map_err(|_| DirectClientError::Invalid)?;
    }
    Ok(())
}

/// Rotates a single confirmed-aborted object to its next deterministic attempt
/// generation while enforcing [`MAX_ROTATIONS_PER_OBJECT`] and immutable
/// source/target invariants.
pub(super) async fn rotate_object_for_retry<S: DirectCheckpointStore>(
    store: &S,
    rotations: &mut [usize],
    orig_index: usize,
    mut object: DirectUploadObject,
    aborted_session: &DirectSessionRef,
) -> Result<DirectUploadObject, DirectClientError> {
    let count = rotations
        .get_mut(orig_index)
        .ok_or(DirectClientError::Invalid)?;
    if *count >= MAX_ROTATIONS_PER_OBJECT {
        return Err(DirectClientError::Blocked);
    }
    let next_intent = store
        .rotate_aborted_attempt(&object.intent, aborted_session)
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
    *count += 1;
    object.intent = next_intent;
    object.placements.clear();
    Ok(object)
}

fn latest_now() -> Result<u64, DirectClientError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| DirectClientError::Invalid)?
        .as_secs()
        .checked_add(10)
        .ok_or(DirectClientError::Invalid)
}
