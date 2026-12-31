//! Exact immutable journal identities and atomic before-dispatch reservations.

use aos_hub_api::direct_upload::*;
use async_trait::async_trait;
use rusqlite::Transaction;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::{DirectRetainedCompletion, SqliteDirectCheckpoints, sqlite};
use crate::direct_upload::{
    DirectCheckpointStore, DirectClientError, DirectGrantAttempt, DirectObservedPart,
    DirectPartReceipt,
};

/// Upper bound on total attempt generations per object across all invocations.
pub const MAX_DIRECT_ATTEMPT_GENERATION: u32 = 64;

/// One confirmed terminally `Aborted` server session preserved in an object's
/// attempt lineage after expiry recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectAbortedAttempt {
    /// Zero-based generation ordinal of this aborted attempt.
    pub generation: u32,
    /// Deterministic client operation ID used for this aborted attempt.
    pub client_operation_id: String,
    /// Confirmed terminally `Aborted` server session reference.
    pub session: DirectSessionRef,
}

/// Immutable source/target binding and attempt-rotation history for one object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DirectAttemptLineage {
    /// Generation-0 client operation ID (`hash(run_id, target)`).
    pub base_client_operation_id: String,
    /// Authenticated logical owner, immutable across rotations.
    pub target: DirectUploadTarget,
    /// Expected full-object lowercase SHA-256, immutable across rotations.
    pub expected_sha256: String,
    /// Declared full-object byte length, immutable across rotations.
    pub byte_size: WireInteger,
    /// Declared multipart part size, immutable across rotations.
    pub part_size: WireInteger,
    /// Declared dependency phase, immutable across rotations.
    pub dependency_phase: DirectDependencyPhase,
    /// Required transfer mode, immutable across rotations.
    pub transfer_mode: DirectTransferMode,
    /// Currently active attempt generation (`0` is original, `1..` are rotated).
    pub active_generation: u32,
    /// Ordered history of confirmed-aborted prior attempts.
    pub aborted_attempts: Vec<DirectAbortedAttempt>,
}

impl DirectAttemptLineage {
    fn matches_intent(&self, intent: &DirectUploadIntent) -> bool {
        self.target == intent.target
            && self.expected_sha256 == intent.expected_sha256
            && self.byte_size == intent.byte_size
            && self.part_size == intent.part_size
            && self.dependency_phase == intent.dependency_phase
            && self.transfer_mode == intent.transfer_mode
    }
}

/// Derives the deterministic client operation ID for an object at `generation`.
///
/// Generation `0` returns `base_client_operation_id` unchanged so unrotated
/// runs keep their exact original identity. Each positive generation derives a
/// distinct domain-separated SHA-256 bound to `(base_client_operation_id, generation)`.
///
/// # Errors
/// Returns [`DirectClientError::Checkpoint`] if `base_client_operation_id` is
/// malformed or `generation` exceeds [`MAX_DIRECT_ATTEMPT_GENERATION`].
pub fn direct_attempt_operation_id(
    base_client_operation_id: &str,
    generation: u32,
) -> Result<String, DirectClientError> {
    if !valid_direct_digest(base_client_operation_id) || generation > MAX_DIRECT_ATTEMPT_GENERATION
    {
        return Err(DirectClientError::Checkpoint);
    }
    if generation == 0 {
        return Ok(base_client_operation_id.to_owned());
    }
    let mut hash = Sha256::new();
    hash.update(b"aos.direct.client-attempt-rotation.v1\0");
    hash.update(base_client_operation_id.as_bytes());
    hash.update(b"\0");
    hash.update(generation.to_be_bytes());
    Ok(hex::encode(hash.finalize()))
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Session {
    session: DirectSessionRef,
    intent: DirectUploadIntent,
    placements: Vec<DirectPlacementRef>,
}

impl Session {
    fn from_status(status: &DirectSessionStatus) -> Result<Self, DirectClientError> {
        status
            .validate()
            .map_err(|_| DirectClientError::Checkpoint)?;
        Ok(Self {
            session: status.session.clone(),
            intent: status.intent.clone(),
            placements: status.placements.clone(),
        })
    }
}

fn scope(
    transaction: &Transaction<'_>,
    session: &DirectSessionRef,
    placement: Option<&DirectPlacementRef>,
) -> Result<Session, DirectClientError> {
    session
        .validate()
        .map_err(|_| DirectClientError::Checkpoint)?;
    let record: Session = sqlite::read(
        transaction,
        "session",
        &format!("session-{}", session.session_id),
        0,
        0,
    )?
    .ok_or(DirectClientError::Checkpoint)?;
    let retained_intent: DirectUploadIntent = sqlite::read(
        transaction,
        "intent",
        &record.intent.client_operation_id,
        0,
        0,
    )?
    .ok_or(DirectClientError::Checkpoint)?;
    record
        .intent
        .validate()
        .map_err(|_| DirectClientError::Checkpoint)?;
    if record.intent != retained_intent
        || &record.session != session
        || placement.is_some_and(|placement| !record.placements.contains(placement))
    {
        return Err(DirectClientError::Checkpoint);
    }
    Ok(record)
}

fn observed(
    transaction: &Transaction<'_>,
    session: &DirectSessionRef,
    placement: &DirectPlacementRef,
    value: &DirectManifestPart,
) -> Result<(), DirectClientError> {
    let record = scope(transaction, session, Some(placement))?;
    value
        .part
        .validate(&record.intent)
        .map_err(|_| DirectClientError::Checkpoint)?;
    if value.part.checksum.algorithm != placement.checksum_algorithm
        || !valid_direct_etag(&value.etag)
    {
        return Err(DirectClientError::Checkpoint);
    }
    Ok(())
}

fn bound<T: Serialize>(values: &[T]) -> Result<(), DirectClientError> {
    if values.len() > MAX_DIRECT_BATCH_ITEMS {
        return Err(DirectClientError::Checkpoint);
    }
    // A wave's durable payload shares the same aggregate bound as its control.
    encode_direct_control(&values).map_err(|_| DirectClientError::Checkpoint)?;
    Ok(())
}

fn receipt(
    transaction: &Transaction<'_>,
    value: &DirectPartReceipt,
) -> Result<(), DirectClientError> {
    observed(
        transaction,
        &value.session,
        &value.placement,
        &value.observed,
    )?;
    if !valid_direct_digest(&value.grant_id) || value.grant_revision.get() == 0 {
        return Err(DirectClientError::Checkpoint);
    }
    let attempt: u64 = sqlite::read(
        transaction,
        "grant",
        &value.session.session_id,
        value.placement.placement_id.get(),
        value.observed.part.part_number,
    )?
    .ok_or(DirectClientError::Checkpoint)?;
    if attempt == 0 {
        return Err(DirectClientError::Checkpoint);
    }
    sqlite::immutable(
        transaction,
        "receipt",
        &value.session.session_id,
        value.placement.placement_id.get(),
        value.observed.part.part_number,
        value,
    )
}

pub(super) fn complete(
    transaction: &Transaction<'_>,
    request: &DirectCompleteRequest,
) -> Result<DirectCompleteRequest, DirectClientError> {
    let record = scope(transaction, &request.session, None)?;
    DirectUploadRequest::CompleteBatch(DirectBatch {
        operation_id: request.operation_id.clone(),
        items: vec![request.clone()],
    })
    .validate()
    .map_err(|_| DirectClientError::Checkpoint)?;
    let count = record
        .intent
        .part_count()
        .map_err(|_| DirectClientError::Checkpoint)?;
    if request.manifests.len() != record.placements.len()
        || request
            .manifests
            .iter()
            .zip(&record.placements)
            .any(|(manifest, placement)| {
                &manifest.placement != placement || manifest.part_count != count
            })
    {
        return Err(DirectClientError::Checkpoint);
    }
    match sqlite::read::<DirectCompleteRequest>(
        transaction,
        "complete",
        &request.session.session_id,
        0,
        0,
    )? {
        Some(previous)
            if previous.session == request.session
                && previous.operation_id == request.operation_id
                && previous.manifests == request.manifests =>
        {
            Ok(previous)
        }
        Some(_) => Err(DirectClientError::Checkpoint),
        None => {
            sqlite::write(
                transaction,
                "complete",
                &request.session.session_id,
                0,
                0,
                request,
            )?;
            Ok(request.clone())
        }
    }
}

impl SqliteDirectCheckpoints {
    /// Returns the preserved attempt lineage for a generation-0 operation ID,
    /// if this object has been rotated after a confirmed terminal abort.
    ///
    /// # Errors
    /// Refuses malformed identities or corrupted private journal storage.
    pub async fn attempt_lineage(
        &self,
        base_client_operation_id: &str,
    ) -> Result<Option<DirectAttemptLineage>, DirectClientError> {
        if !valid_direct_digest(base_client_operation_id) {
            return Err(DirectClientError::Checkpoint);
        }
        let base_id = base_client_operation_id.to_owned();
        let reservation = self.reserve().await?;
        self.wave(reservation, move |transaction| {
            sqlite::read(transaction, "intent", &format!("attempt-{base_id}"), 0, 0)
        })
        .await
    }

    /// Finds exact original completions before a restarted file wave can replay Begin.
    ///
    /// A completed local request is only a replay handle. The later final barrier
    /// still needs a current authenticated server response for every owner.
    ///
    /// # Errors
    /// Refuses changed source declarations, torn local custody or excessive waves.
    pub async fn retained_completions(
        &self,
        intents: &[DirectUploadIntent],
    ) -> Result<Vec<Option<DirectRetainedCompletion>>, DirectClientError> {
        if intents.is_empty() || intents.len() > MAX_DIRECT_BATCH_ITEMS {
            return Err(DirectClientError::Checkpoint);
        }
        bound(intents)?;
        let mut identities = std::collections::BTreeSet::new();
        for intent in intents {
            intent
                .validate()
                .map_err(|_| DirectClientError::Checkpoint)?;
            if !identities.insert(&intent.client_operation_id) {
                return Err(DirectClientError::Checkpoint);
            }
        }

        let intents = intents.to_vec();
        let reservation = self.reserve().await?;
        self.wave(reservation, move |transaction| {
            let mut completions = Vec::with_capacity(intents.len());
            for intent in &intents {
                let original: Option<DirectUploadIntent> =
                    sqlite::read(transaction, "intent", &intent.client_operation_id, 0, 0)?;
                if original.as_ref().is_some_and(|original| original != intent) {
                    return Err(DirectClientError::Checkpoint);
                }
                let Some(session) = sqlite::read::<Session>(
                    transaction,
                    "session",
                    &format!("client-{}", intent.client_operation_id),
                    0,
                    0,
                )?
                else {
                    completions.push(None);
                    continue;
                };
                if original.is_none() || &session.intent != intent {
                    return Err(DirectClientError::Checkpoint);
                }
                let request: Option<DirectCompleteRequest> =
                    sqlite::read(transaction, "complete", &session.session.session_id, 0, 0)?;
                completions.push(match request {
                    Some(request) => {
                        let placements: Vec<_> = request
                            .manifests
                            .iter()
                            .map(|manifest| manifest.placement.clone())
                            .collect();
                        if session.session != request.session || session.placements != placements {
                            return Err(DirectClientError::Checkpoint);
                        }
                        Some(DirectRetainedCompletion {
                            request: complete(transaction, &request)?,
                            intent: intent.clone(),
                        })
                    }
                    None => None,
                });
            }
            Ok(completions)
        })
        .await
    }

    /// Prunes every local checkpoint record belonging to confirmed-settled
    /// sessions (`intent`, `session`, `grant`, `receipt`, `observed`,
    /// `complete`, attempt lineage, and matching `oci_allocation`).
    ///
    /// Callers must invoke this only after the server has authoritatively
    /// confirmed terminal settlement (such as `Committed`). Unresolved sibling
    /// sessions in the same journal remain untouched. Missing sessions are
    /// treated idempotently so duplicate settlement confirmations are safe.
    ///
    /// Returns the total number of deleted SQLite rows.
    ///
    /// # Errors
    /// Refuses malformed session references, conflicting retained session
    /// identities, file replacement, or SQLite failures.
    pub async fn prune_settled_sessions(
        &self,
        sessions: &[DirectSessionRef],
    ) -> Result<usize, DirectClientError> {
        if sessions.is_empty() {
            return Ok(0);
        }
        for session in sessions {
            session
                .validate()
                .map_err(|_| DirectClientError::Checkpoint)?;
        }

        let mut total_deleted = 0usize;
        for chunk in sessions.chunks(MAX_DIRECT_BATCH_ITEMS) {
            let chunk = chunk.to_vec();
            let reservation = self.reserve().await?;
            let deleted = self
                .wave(reservation, move |transaction| {
                    let mut deleted = 0usize;
                    for session_ref in &chunk {
                        deleted = deleted
                            .checked_add(prune_settled_session_tx(transaction, session_ref)?)
                            .ok_or(DirectClientError::Checkpoint)?;
                    }
                    Ok(deleted)
                })
                .await?;
            total_deleted = total_deleted
                .checked_add(deleted)
                .ok_or(DirectClientError::Checkpoint)?;
        }
        Ok(total_deleted)
    }
}

/// Deletes every per-session record (`session`, `intent`, `grant`, `receipt`,
/// `observed`, `complete`, and any legacy `superseded-*` marker) for one
/// session attempt.
fn delete_session_rows(
    transaction: &Transaction<'_>,
    session_id: &str,
    client_operation_id: &str,
) -> Result<usize, DirectClientError> {
    let mut deleted = 0usize;
    for count in [
        sqlite::delete_exact(
            transaction,
            "session",
            &format!("session-{session_id}"),
            0,
            0,
        )?,
        sqlite::delete_exact(
            transaction,
            "session",
            &format!("client-{client_operation_id}"),
            0,
            0,
        )?,
        sqlite::delete_exact(
            transaction,
            "session",
            &format!("superseded-{session_id}"),
            0,
            0,
        )?,
        sqlite::delete_exact(transaction, "intent", client_operation_id, 0, 0)?,
        sqlite::delete_owner(transaction, "grant", session_id)?,
        sqlite::delete_owner(transaction, "receipt", session_id)?,
        sqlite::delete_owner(transaction, "observed", session_id)?,
        sqlite::delete_exact(transaction, "complete", session_id, 0, 0)?,
    ] {
        deleted = deleted
            .checked_add(count)
            .ok_or(DirectClientError::Checkpoint)?;
    }
    Ok(deleted)
}

/// Atomically prunes a confirmed-settled session, its attempt-rotation lineage,
/// and any matching logical OCI blob allocation.
fn prune_settled_session_tx(
    transaction: &Transaction<'_>,
    session_ref: &DirectSessionRef,
) -> Result<usize, DirectClientError> {
    let session_key = format!("session-{}", session_ref.session_id);
    let Some(record) = sqlite::read::<Session>(transaction, "session", &session_key, 0, 0)? else {
        // Already pruned or only residual session-keyed rows exist. Verify any
        // remaining completion matches the confirmed session before deleting.
        if let Some(existing) = sqlite::read::<DirectCompleteRequest>(
            transaction,
            "complete",
            &session_ref.session_id,
            0,
            0,
        )? && existing.session != *session_ref
        {
            return Err(DirectClientError::Checkpoint);
        }
        let mut deleted = 0usize;
        for count in [
            sqlite::delete_exact(
                transaction,
                "session",
                &format!("superseded-{}", session_ref.session_id),
                0,
                0,
            )?,
            sqlite::delete_owner(transaction, "grant", &session_ref.session_id)?,
            sqlite::delete_owner(transaction, "receipt", &session_ref.session_id)?,
            sqlite::delete_owner(transaction, "observed", &session_ref.session_id)?,
            sqlite::delete_exact(transaction, "complete", &session_ref.session_id, 0, 0)?,
        ] {
            deleted = deleted
                .checked_add(count)
                .ok_or(DirectClientError::Checkpoint)?;
        }
        return Ok(deleted);
    };

    if record.session != *session_ref {
        return Err(DirectClientError::Checkpoint);
    }

    let op_id = &record.intent.client_operation_id;
    let mut deleted = delete_session_rows(transaction, &session_ref.session_id, op_id)?;

    let base_key = format!("base-{op_id}");
    let base_id = match sqlite::read::<String>(transaction, "intent", &base_key, 0, 0)? {
        Some(base) => {
            deleted = deleted
                .checked_add(sqlite::delete_exact(
                    transaction,
                    "intent",
                    &base_key,
                    0,
                    0,
                )?)
                .ok_or(DirectClientError::Checkpoint)?;
            base
        }
        None => op_id.clone(),
    };

    let attempt_key = format!("attempt-{base_id}");
    if let Some(lineage) =
        sqlite::read::<DirectAttemptLineage>(transaction, "intent", &attempt_key, 0, 0)?
    {
        for aborted in &lineage.aborted_attempts {
            deleted = deleted
                .checked_add(delete_session_rows(
                    transaction,
                    &aborted.session.session_id,
                    &aborted.client_operation_id,
                )?)
                .ok_or(DirectClientError::Checkpoint)?;
            deleted = deleted
                .checked_add(sqlite::delete_exact(
                    transaction,
                    "intent",
                    &format!("base-{}", aborted.client_operation_id),
                    0,
                    0,
                )?)
                .ok_or(DirectClientError::Checkpoint)?;
        }
        for count in [
            sqlite::delete_exact(transaction, "intent", &attempt_key, 0, 0)?,
            sqlite::delete_exact(transaction, "intent", &base_id, 0, 0)?,
            sqlite::delete_exact(transaction, "session", &format!("client-{base_id}"), 0, 0)?,
        ] {
            deleted = deleted
                .checked_add(count)
                .ok_or(DirectClientError::Checkpoint)?;
        }
    }

    if let DirectUploadTarget::OciBlob { upload_id } = &record.intent.target
        && let Some(allocation) = sqlite::read::<super::DirectOciAllocation>(
            transaction,
            "oci_allocation",
            &record.intent.expected_sha256,
            0,
            0,
        )?
        && allocation.upload_id.as_deref() == Some(upload_id.as_str())
    {
        deleted = deleted
            .checked_add(sqlite::delete_exact(
                transaction,
                "oci_allocation",
                &record.intent.expected_sha256,
                0,
                0,
            )?)
            .ok_or(DirectClientError::Checkpoint)?;
    }

    Ok(deleted)
}

#[async_trait]
impl DirectCheckpointStore for SqliteDirectCheckpoints {
    async fn admit_intents(&self, intents: &[DirectUploadIntent]) -> Result<(), DirectClientError> {
        let _reservation = self.reserve().await?;
        for intent in intents {
            intent
                .validate()
                .map_err(|_| DirectClientError::Checkpoint)?;
        }
        bound(intents)?;
        let intents = intents.to_vec();
        self.wave(_reservation, move |transaction| {
            for intent in &intents {
                sqlite::immutable(
                    transaction,
                    "intent",
                    &intent.client_operation_id,
                    0,
                    0,
                    intent,
                )?;
            }
            Ok(())
        })
        .await
    }

    async fn admit_intent(&self, intent: &DirectUploadIntent) -> Result<(), DirectClientError> {
        self.admit_intents(std::slice::from_ref(intent)).await
    }

    async fn admit_sessions(
        &self,
        statuses: &[DirectSessionStatus],
    ) -> Result<(), DirectClientError> {
        self.admit_sessions_with_resume(statuses).await.map(|_| ())
    }

    async fn admit_sessions_with_resume(
        &self,
        statuses: &[DirectSessionStatus],
    ) -> Result<Vec<bool>, DirectClientError> {
        let _reservation = self.reserve().await?;
        bound(statuses)?;
        let sessions: Vec<Session> = statuses
            .iter()
            .map(Session::from_status)
            .collect::<Result<_, _>>()?;
        self.wave(_reservation, move |transaction| {
            let mut retained = Vec::with_capacity(sessions.len());
            let mut identities = std::collections::BTreeSet::new();
            for session in &sessions {
                if !identities.insert(&session.session.session_id) {
                    return Err(DirectClientError::Checkpoint);
                }
                let intent: DirectUploadIntent = sqlite::read(
                    transaction,
                    "intent",
                    &session.intent.client_operation_id,
                    0,
                    0,
                )?
                .ok_or(DirectClientError::Checkpoint)?;
                if intent != session.intent {
                    return Err(DirectClientError::Checkpoint);
                }

                let session_key = format!("session-{}", session.session.session_id);
                let client_key = format!("client-{}", session.intent.client_operation_id);
                let previous: Option<Session> =
                    sqlite::read(transaction, "session", &session_key, 0, 0)?;
                let owner: Option<Session> =
                    sqlite::read(transaction, "session", &client_key, 0, 0)?;
                let existed = match (&previous, &owner) {
                    (None, None) => false,
                    (Some(previous), Some(owner)) if previous == session && owner == session => {
                        true
                    }
                    _ => return Err(DirectClientError::Checkpoint),
                };

                // Original identity and its reverse owner index commit together.
                // No grant can precede this wave, so an absent original is fresh.
                sqlite::immutable(transaction, "session", &session_key, 0, 0, session)?;
                sqlite::immutable(transaction, "session", &client_key, 0, 0, session)?;
                retained.push(existed);
            }
            Ok(retained)
        })
        .await
    }

    async fn admit_session(&self, status: &DirectSessionStatus) -> Result<(), DirectClientError> {
        self.admit_sessions(std::slice::from_ref(status)).await
    }

    async fn grant_attempts(
        &self,
        attempts: &[DirectGrantAttempt],
    ) -> Result<Vec<u64>, DirectClientError> {
        let _reservation = self.reserve().await?;
        bound(attempts)?;
        for attempt in attempts {
            attempt
                .session
                .validate()
                .map_err(|_| DirectClientError::Checkpoint)?;
            attempt
                .placement
                .validate()
                .map_err(|_| DirectClientError::Checkpoint)?;
        }
        let attempts = attempts.to_vec();
        self.wave(_reservation, move |transaction| {
            let mut result = Vec::with_capacity(attempts.len());
            let mut unique = std::collections::BTreeSet::new();
            for attempt in &attempts {
                let record = scope(transaction, &attempt.session, Some(&attempt.placement))?;
                record
                    .intent
                    .part_range(attempt.part_number)
                    .map_err(|_| DirectClientError::Checkpoint)?;
                let placement = attempt.placement.placement_id.get();
                if !unique.insert((
                    attempt.session.session_id.clone(),
                    placement,
                    attempt.part_number,
                )) {
                    return Err(DirectClientError::Checkpoint);
                }
                let previous: Option<u64> = sqlite::read(
                    transaction,
                    "grant",
                    &attempt.session.session_id,
                    placement,
                    attempt.part_number,
                )?;
                let ordinal = match previous {
                    Some(0) => return Err(DirectClientError::Checkpoint),
                    Some(previous) if !attempt.refresh => previous,
                    Some(previous) => previous
                        .checked_add(1)
                        .ok_or(DirectClientError::Checkpoint)?,
                    None => 1,
                };
                sqlite::write(
                    transaction,
                    "grant",
                    &attempt.session.session_id,
                    placement,
                    attempt.part_number,
                    &ordinal,
                )?;
                result.push(ordinal);
            }
            Ok(result)
        })
        .await
    }

    async fn grant_attempt(
        &self,
        session: &DirectSessionRef,
        placement: &DirectPlacementRef,
        part_number: u32,
        refresh: bool,
    ) -> Result<u64, DirectClientError> {
        self.grant_attempts(&[DirectGrantAttempt {
            session: session.clone(),
            placement: placement.clone(),
            part_number,
            refresh,
        }])
        .await?
        .into_iter()
        .next()
        .ok_or(DirectClientError::Checkpoint)
    }

    async fn receipt(
        &self,
        session: &DirectSessionRef,
        placement: &DirectPlacementRef,
        part_number: u32,
    ) -> Result<Option<DirectPartReceipt>, DirectClientError> {
        let _reservation = self.reserve().await?;
        let session = session.clone();
        let placement = placement.clone();
        self.wave(_reservation, move |transaction| {
            let record = scope(transaction, &session, Some(&placement))?;
            record
                .intent
                .part_range(part_number)
                .map_err(|_| DirectClientError::Checkpoint)?;
            let result: Option<DirectPartReceipt> = sqlite::read(
                transaction,
                "receipt",
                &session.session_id,
                placement.placement_id.get(),
                part_number,
            )?;
            if let Some(value) = &result {
                if value.session != session
                    || value.placement != placement
                    || value.observed.part.part_number != part_number
                {
                    return Err(DirectClientError::Checkpoint);
                }
                receipt(transaction, value)?;
            }
            Ok(result)
        })
        .await
    }

    async fn record_receipts(
        &self,
        receipts: &[DirectPartReceipt],
    ) -> Result<(), DirectClientError> {
        let _reservation = self.reserve().await?;
        bound(receipts)?;
        let receipts = receipts.to_vec();
        self.wave(_reservation, move |transaction| {
            for value in &receipts {
                receipt(transaction, value)?;
            }
            Ok(())
        })
        .await
    }

    async fn record_receipt(&self, value: &DirectPartReceipt) -> Result<(), DirectClientError> {
        self.record_receipts(std::slice::from_ref(value)).await
    }

    async fn record_server_parts(
        &self,
        parts: &[DirectObservedPart],
    ) -> Result<(), DirectClientError> {
        let _reservation = self.reserve().await?;
        bound(parts)?;
        let parts = parts.to_vec();
        self.wave(_reservation, move |transaction| {
            for item in &parts {
                observed(transaction, &item.session, &item.placement, &item.observed)?;
                sqlite::immutable(
                    transaction,
                    "observed",
                    &item.session.session_id,
                    item.placement.placement_id.get(),
                    item.observed.part.part_number,
                    &item.observed,
                )?;
            }
            Ok(())
        })
        .await
    }

    async fn record_server_part(
        &self,
        session: &DirectSessionRef,
        placement: &DirectPlacementRef,
        value: &DirectManifestPart,
    ) -> Result<(), DirectClientError> {
        self.record_server_parts(&[DirectObservedPart {
            session: session.clone(),
            placement: placement.clone(),
            observed: value.clone(),
        }])
        .await
    }

    async fn observed_part(
        &self,
        session: &DirectSessionRef,
        placement: &DirectPlacementRef,
        part_number: u32,
    ) -> Result<Option<DirectManifestPart>, DirectClientError> {
        let _reservation = self.reserve().await?;
        let session = session.clone();
        let placement = placement.clone();
        self.wave(_reservation, move |transaction| {
            let record = scope(transaction, &session, Some(&placement))?;
            record
                .intent
                .part_range(part_number)
                .map_err(|_| DirectClientError::Checkpoint)?;
            let value: Option<DirectManifestPart> = sqlite::read(
                transaction,
                "observed",
                &session.session_id,
                placement.placement_id.get(),
                part_number,
            )?;
            if let Some(value) = &value {
                if value.part.part_number != part_number {
                    return Err(DirectClientError::Checkpoint);
                }
                observed(transaction, &session, &placement, value)?;
            }
            Ok(value)
        })
        .await
    }

    async fn admit_completes(
        &self,
        requests: &[DirectCompleteRequest],
    ) -> Result<Vec<DirectCompleteRequest>, DirectClientError> {
        let _reservation = self.reserve().await?;
        bound(requests)?;
        let requests = requests.to_vec();
        self.wave(_reservation, move |transaction| {
            requests
                .iter()
                .map(|request| complete(transaction, request))
                .collect()
        })
        .await
    }

    async fn admit_complete(
        &self,
        request: &DirectCompleteRequest,
    ) -> Result<DirectCompleteRequest, DirectClientError> {
        self.admit_completes(std::slice::from_ref(request))
            .await?
            .into_iter()
            .next()
            .ok_or(DirectClientError::Checkpoint)
    }

    async fn retained_complete(
        &self,
        session: &DirectSessionRef,
    ) -> Result<Option<DirectCompleteRequest>, DirectClientError> {
        session
            .validate()
            .map_err(|_| DirectClientError::Checkpoint)?;
        let session = session.clone();
        let reservation = self.reserve().await?;
        self.wave(reservation, move |transaction| {
            let request: Option<DirectCompleteRequest> =
                sqlite::read(transaction, "complete", &session.session_id, 0, 0)?;
            request
                .map(|request| complete(transaction, &request))
                .transpose()
        })
        .await
    }

    async fn active_attempt_intent(
        &self,
        base_intent: &DirectUploadIntent,
    ) -> Result<DirectUploadIntent, DirectClientError> {
        base_intent
            .validate()
            .map_err(|_| DirectClientError::Checkpoint)?;
        let base_intent = base_intent.clone();
        let reservation = self.reserve().await?;
        self.wave(reservation, move |transaction| {
            let base_key = format!("base-{}", base_intent.client_operation_id);
            let base_id = match sqlite::read::<String>(transaction, "intent", &base_key, 0, 0)? {
                Some(base) => base,
                None => base_intent.client_operation_id.clone(),
            };
            let attempt_key = format!("attempt-{base_id}");
            let Some(lineage) =
                sqlite::read::<DirectAttemptLineage>(transaction, "intent", &attempt_key, 0, 0)?
            else {
                if base_id != base_intent.client_operation_id {
                    return Err(DirectClientError::Checkpoint);
                }
                return Ok(base_intent);
            };
            if lineage.base_client_operation_id != base_id
                || !lineage.matches_intent(&base_intent)
                || lineage.aborted_attempts.len() != lineage.active_generation as usize
            {
                return Err(DirectClientError::Checkpoint);
            }
            let active_op_id = direct_attempt_operation_id(
                &lineage.base_client_operation_id,
                lineage.active_generation,
            )?;
            let mut active = base_intent;
            active.client_operation_id = active_op_id;
            active
                .validate()
                .map_err(|_| DirectClientError::Checkpoint)?;
            Ok(active)
        })
        .await
    }

    async fn retained_session_for_intent(
        &self,
        client_operation_id: &str,
    ) -> Result<Option<DirectSessionRef>, DirectClientError> {
        if !valid_direct_digest(client_operation_id) {
            return Err(DirectClientError::Checkpoint);
        }
        let client_operation_id = client_operation_id.to_owned();
        let reservation = self.reserve().await?;
        self.wave(reservation, move |transaction| {
            let Some(session) = sqlite::read::<Session>(
                transaction,
                "session",
                &format!("client-{client_operation_id}"),
                0,
                0,
            )?
            else {
                return Ok(None);
            };
            if session.intent.client_operation_id != client_operation_id {
                return Err(DirectClientError::Checkpoint);
            }
            Ok(Some(session.session))
        })
        .await
    }

    async fn rotate_aborted_attempt(
        &self,
        aborted_intent: &DirectUploadIntent,
        aborted_session: &DirectSessionRef,
    ) -> Result<DirectUploadIntent, DirectClientError> {
        aborted_intent
            .validate()
            .map_err(|_| DirectClientError::Checkpoint)?;
        aborted_session
            .validate()
            .map_err(|_| DirectClientError::Checkpoint)?;
        let aborted_intent = aborted_intent.clone();
        let aborted_session = aborted_session.clone();
        let reservation = self.reserve().await?;
        self.wave(reservation, move |transaction| {
            let retained_intent: DirectUploadIntent = sqlite::read(
                transaction,
                "intent",
                &aborted_intent.client_operation_id,
                0,
                0,
            )?
            .ok_or(DirectClientError::Checkpoint)?;
            if retained_intent != aborted_intent {
                return Err(DirectClientError::Checkpoint);
            }
            let client_key = format!("client-{}", aborted_intent.client_operation_id);
            if let Some(existing_session) =
                sqlite::read::<Session>(transaction, "session", &client_key, 0, 0)?
                && (existing_session.session != aborted_session
                    || existing_session.intent != aborted_intent)
            {
                return Err(DirectClientError::Checkpoint);
            }

            let base_key = format!("base-{}", aborted_intent.client_operation_id);
            let base_id = match sqlite::read::<String>(transaction, "intent", &base_key, 0, 0)? {
                Some(base) => base,
                None => aborted_intent.client_operation_id.clone(),
            };
            let attempt_key = format!("attempt-{base_id}");
            let mut lineage = match sqlite::read::<DirectAttemptLineage>(
                transaction,
                "intent",
                &attempt_key,
                0,
                0,
            )? {
                Some(existing) => {
                    if existing.base_client_operation_id != base_id
                        || !existing.matches_intent(&aborted_intent)
                        || existing.aborted_attempts.len() != existing.active_generation as usize
                        || direct_attempt_operation_id(&base_id, existing.active_generation)?
                            != aborted_intent.client_operation_id
                        || existing
                            .aborted_attempts
                            .iter()
                            .any(|item| item.session == aborted_session)
                    {
                        return Err(DirectClientError::Checkpoint);
                    }
                    existing
                }
                None => {
                    if base_id != aborted_intent.client_operation_id {
                        return Err(DirectClientError::Checkpoint);
                    }
                    DirectAttemptLineage {
                        base_client_operation_id: base_id.clone(),
                        target: aborted_intent.target.clone(),
                        expected_sha256: aborted_intent.expected_sha256.clone(),
                        byte_size: aborted_intent.byte_size,
                        part_size: aborted_intent.part_size,
                        dependency_phase: aborted_intent.dependency_phase,
                        transfer_mode: aborted_intent.transfer_mode,
                        active_generation: 0,
                        aborted_attempts: Vec::new(),
                    }
                }
            };

            let next_generation = lineage
                .active_generation
                .checked_add(1)
                .filter(|generation| *generation <= MAX_DIRECT_ATTEMPT_GENERATION)
                .ok_or(DirectClientError::Checkpoint)?;
            let next_operation_id = direct_attempt_operation_id(&base_id, next_generation)?;
            let mut next_intent = aborted_intent.clone();
            next_intent.client_operation_id = next_operation_id.clone();
            next_intent
                .validate()
                .map_err(|_| DirectClientError::Checkpoint)?;

            let aborted_record = DirectAbortedAttempt {
                generation: lineage.active_generation,
                client_operation_id: aborted_intent.client_operation_id.clone(),
                session: aborted_session.clone(),
            };
            lineage.aborted_attempts.push(aborted_record.clone());
            lineage.active_generation = next_generation;

            // Advance the object's active generation and lineage while pruning
            // the confirmed-aborted attempt's dead session/part/complete rows
            // so aborted uploads never accumulate stale records in SQLite.
            delete_session_rows(
                transaction,
                &aborted_session.session_id,
                &aborted_intent.client_operation_id,
            )?;
            if aborted_intent.client_operation_id != base_id {
                sqlite::delete_exact(transaction, "intent", &base_key, 0, 0)?;
            }
            sqlite::write(transaction, "intent", &attempt_key, 0, 0, &lineage)?;
            sqlite::immutable(
                transaction,
                "intent",
                &format!("base-{next_operation_id}"),
                0,
                0,
                &base_id,
            )?;
            sqlite::immutable(
                transaction,
                "intent",
                &next_operation_id,
                0,
                0,
                &next_intent,
            )?;
            Ok(next_intent)
        })
        .await
    }
}

pub(super) fn original_intent(
    transaction: &Transaction<'_>,
    session: &DirectSessionRef,
) -> Result<DirectUploadIntent, DirectClientError> {
    Ok(scope(transaction, session, None)?.intent)
}
