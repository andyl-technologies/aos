//! Batch validation, durable intent/session admission, and state reconciliation.

use aos_hub_api::direct_upload::*;

use super::super::{
    DirectCheckpointStore, DirectClientError, DirectUploadControl, DirectUploadObject, helpers,
    status,
};
use super::{Work, latest_now};

/// Validates every batch object against its intent, discovery capabilities,
/// and placement ordering, returning the tightest control limits for the batch.
pub(super) fn validate_batch_and_limits<'a, C: DirectUploadControl>(
    control: &'a C,
    objects: &[DirectUploadObject],
) -> Result<helpers::LimitedControl<'a, C>, DirectClientError> {
    if objects.is_empty() || objects.len() > MAX_DIRECT_BATCH_ITEMS {
        return Err(DirectClientError::Invalid);
    }

    let mut identities = std::collections::BTreeSet::new();
    for object in objects {
        validate_upload_object(object, &mut identities)?;
    }

    let limited = helpers::LimitedControl {
        inner: control,
        bytes: objects
            .iter()
            .map(|object| object.discovery.maximum_control_bytes as usize)
            .min()
            .ok_or(DirectClientError::Invalid)?,
        items: objects
            .iter()
            .map(|object| object.discovery.maximum_batch_items as usize)
            .min()
            .ok_or(DirectClientError::Invalid)?,
        parts: objects
            .iter()
            .map(|object| object.discovery.maximum_batch_parts as usize)
            .min()
            .ok_or(DirectClientError::Invalid)?,
    };
    if objects.len() > limited.items {
        return Err(DirectClientError::Invalid);
    }

    Ok(limited)
}

/// Validates a single [`DirectUploadObject`] and checks operation-ID uniqueness.
fn validate_upload_object<'a>(
    object: &'a DirectUploadObject,
    identities: &mut std::collections::BTreeSet<&'a str>,
) -> Result<(), DirectClientError> {
    object
        .intent
        .validate()
        .map_err(|_| DirectClientError::Invalid)?;
    if !identities.insert(object.intent.client_operation_id.as_str())
        || object.source.byte_size() != object.intent.byte_size.get()
        || object.source.sha256() != object.intent.expected_sha256
        || object.source.part_size() != object.intent.part_size.get()
        || object.placements.len() > MAX_DIRECT_PLACEMENTS
    {
        return Err(DirectClientError::Invalid);
    }

    object
        .discovery
        .validate_at_for(&helpers::discovery_target(&object.discovery), latest_now()?)
        .map_err(|_| DirectClientError::Invalid)?;
    if object.discovery.transfer_mode != DirectAdvertisedTransferMode::DirectRequired
        || object.intent.byte_size.get() < object.discovery.minimum_object_bytes.get()
        || object.intent.byte_size.get() > object.discovery.maximum_object_bytes.get()
        || object.intent.part_size.get() < object.discovery.minimum_part_bytes.get()
        || object.intent.part_size.get() > object.discovery.maximum_part_bytes.get()
    {
        return Err(DirectClientError::Invalid);
    }

    match (&object.intent.target, &object.discovery.target) {
        (
            DirectUploadTarget::CacheObject { cache_id, .. },
            DirectCapabilitiesTarget::Cache { cache_id: owner },
        ) if cache_id == owner => {}
        (
            DirectUploadTarget::PublicationObject { publication_id, .. },
            DirectCapabilitiesTarget::Publication {
                publication_id: owner,
            },
        ) if publication_id == owner => {}
        (DirectUploadTarget::OciBlob { .. }, DirectCapabilitiesTarget::OciRepository { .. }) => {}
        _ => return Err(DirectClientError::Invalid),
    }

    let mut previous = 0;
    for placement in &object.placements {
        placement
            .validate()
            .map_err(|_| DirectClientError::Invalid)?;
        if placement.placement_id.get() <= previous {
            return Err(DirectClientError::Invalid);
        }
        previous = placement.placement_id.get();
    }

    Ok(())
}

/// Admits intents durably, dispatches `BeginBatch`, persists admitted sessions,
/// and reconciles active or resumed session state against the checkpoint store.
pub(super) async fn begin_and_reconcile_batch<C: DirectUploadControl, S: DirectCheckpointStore>(
    control: &helpers::LimitedControl<'_, C>,
    store: &S,
    objects: Vec<DirectUploadObject>,
) -> Result<Vec<Work>, DirectClientError> {
    // Complete local admission precedes even the first partial Begin effect.
    store
        .admit_intents(
            &objects
                .iter()
                .map(|object| object.intent.clone())
                .collect::<Vec<_>>(),
        )
        .await?;

    let begin_members: Vec<&str> = objects
        .iter()
        .map(|object| object.intent.client_operation_id.as_str())
        .collect();

    // Local journal persistence can wait independently of the network. The
    // original discovery must still be fresh at the first Begin dispatch.
    let dispatch_now = latest_now()?;
    for object in &objects {
        object
            .discovery
            .validate_at_for(&helpers::discovery_target(&object.discovery), dispatch_now)
            .map_err(|_| DirectClientError::Invalid)?;
    }

    let response = helpers::control(
        control,
        &DirectUploadRequest::BeginBatch(DirectBeginBatch {
            operation_id: helpers::operation("begin-batch", &begin_members),
            items: objects.iter().map(|object| object.intent.clone()).collect(),
        }),
    )
    .await?;
    if response.sessions.len() != objects.len() || !response.grants.is_empty() {
        return Err(DirectClientError::Invalid);
    }

    let mut sessions = response.sessions;
    let mut work = Vec::with_capacity(objects.len());
    let mut admitted = Vec::with_capacity(objects.len());
    for mut object in objects {
        let index = sessions
            .iter()
            .position(|status| {
                status.intent.client_operation_id == object.intent.client_operation_id
            })
            .ok_or(DirectClientError::Invalid)?;
        let session = sessions.swap_remove(index);
        object
            .discovery
            .validate_admitted_placements_for(
                &helpers::discovery_target(&object.discovery),
                &session.placements,
            )
            .map_err(|_| DirectClientError::Invalid)?;
        if object.placements.is_empty() {
            object.placements = session.placements.clone();
        }
        session
            .validate_for(&session.session, &object.intent, &object.placements)
            .map_err(|_| DirectClientError::Invalid)?;
        admitted.push(session.clone());
        work.push(Work {
            object,
            status: session,
            placement_index: 0,
            next_part: 1,
        });
    }

    let resumed = store.admit_sessions_with_resume(&admitted).await?;
    if resumed.len() != work.len() {
        return Err(DirectClientError::Checkpoint);
    }

    reconcile_admitted_work(control, store, &mut work, resumed).await?;
    Ok(work)
}

/// Validates pending completion sessions against retained manifests and
/// reconciles all remaining sessions with the server.
async fn reconcile_admitted_work<C: DirectUploadControl, S: DirectCheckpointStore>(
    control: &helpers::LimitedControl<'_, C>,
    store: &S,
    work: &mut [Work],
    resumed: Vec<bool>,
) -> Result<(), DirectClientError> {
    for owner in work.iter_mut() {
        if matches!(
            owner.status.state,
            DirectSessionState::Freezing | DirectSessionState::CompletingStaging
        ) {
            let original = store
                .retained_complete(&owner.status.session)
                .await?
                .ok_or(DirectClientError::Checkpoint)?;
            if original.session != owner.status.session {
                return Err(DirectClientError::Checkpoint);
            }
            // A pending completion has no new part work. The retained
            // manifest is checked again before replaying Complete below.
            owner.status.parts.clear();
        }
    }

    let originals: Vec<_> = work
        .iter()
        .zip(resumed)
        .filter(|(owner, _)| {
            !matches!(
                owner.status.state,
                DirectSessionState::Freezing | DirectSessionState::CompletingStaging
            )
        })
        .map(|(owner, resumed)| status::ReconcileItem {
            object: &owner.object,
            status: owner.status.clone(),
            resumed,
        })
        .collect();
    let mut reconciled = status::reconcile_batch(control, store, originals)
        .await?
        .into_iter();

    for owner in work.iter_mut() {
        if !matches!(
            owner.status.state,
            DirectSessionState::Freezing | DirectSessionState::CompletingStaging
        ) {
            owner.status = reconciled.next().ok_or(DirectClientError::Invalid)?;
        }
    }

    Ok(())
}
