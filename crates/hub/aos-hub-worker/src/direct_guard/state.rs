//! Immutable physical reservation identity and settlement transitions.
//!
//! These transitions operate on durable records; a transport retry or elapsed
//! eligibility horizon never establishes a provider result or clears an owner.

use anyhow::{Result, ensure};
use aos_hub_db::direct_upload::*;
use aos_hub_db::storage_work::StorageWorkKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Reads an exact acknowledged original without accepting an unknown effect.
///
/// # Errors
/// Returns an error for changed operation, intent, effect kind, pending attempt
/// or a missing positive terminal receipt. Expiration cannot change this result.
pub(crate) fn positive_effect_terminal<'a>(
    actual: &'a crate::direct_upload::journal::Effect,
    expected: &crate::direct_upload::journal::Effect,
) -> Result<&'a serde_json::Value> {
    ensure!(
        actual.operation_id == expected.operation_id
            && actual.intent_digest == expected.intent_digest
            && actual.immutable_read == expected.immutable_read
            && actual.pending_attempt.is_none(),
        "direct positive effect original changed or remains unknown"
    );
    actual
        .terminal
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("direct positive effect acknowledgement absent"))
}

/// Exact source identity retained before any final provider mutation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Source {
    /// Whole-object digest proven by the retained immutable read.
    pub(crate) sha256: String,
    /// Exact byte count proven by that same read.
    pub(crate) byte_size: WireInteger,
    /// Provider version or physical guard stamp of the positively closed source.
    pub(crate) incarnation: DirectObjectIncarnation,
}

/// Authenticates exact Native publication permission before provider dispatch.
///
/// # Errors
///
/// Returns an error for another signature key, request context, expired reply,
/// or a permission absent from Native's exact authenticated response.
pub(crate) fn authenticate_native_permission(
    key: &StorageWorkKey,
    permission: &DirectDestinationBaselinePermission,
    context: &DirectRequestContext,
    reply_body: &[u8],
    reply_signature: &str,
    latest_now: u64,
) -> Result<()> {
    let acknowledged =
        verify_direct_logical_reply(key, reply_signature, reply_body, context, latest_now)?;
    ensure!(
        acknowledged.reply.baseline_permissions.contains(permission),
        "direct authenticated Native publication permission absent"
    );
    Ok(())
}

/// Authenticates Native's durable target status against the exact public Complete
/// originals without requiring an active `OWNER` reservation.
///
/// # Errors
/// Returns an error for another public body, signature key, request context,
/// or a reply lacking the exact durable committed target status.
pub(crate) fn authenticate_native_commit_for_originals(
    key: &StorageWorkKey,
    admission: &DirectUploadAdmission,
    complete: &DirectCompleteRequest,
    context: &DirectRequestContext,
    public_body: &[u8],
    reply_body: &[u8],
    reply_signature: &str,
    latest_now: u64,
) -> Result<()> {
    ensure!(
        hex::encode(Sha256::digest(public_body)) == context.request_body_sha256
            && context.public_path == "/aos.hub.v1.DirectUploadService/CompleteBatch",
        "direct Native commit public context differs"
    );
    let batch: DirectBatch<DirectCompleteRequest> = decode_direct_control(public_body)?;
    ensure!(
        batch.items.contains(complete),
        "direct Native commit public Complete differs"
    );
    let acknowledged =
        verify_direct_logical_reply(key, reply_signature, reply_body, context, latest_now)?;
    ensure!(
        acknowledged.reply.sessions.iter().any(|status| {
            status.session == complete.session
                && status.intent == admission.intent
                && status.state == DirectSessionState::Committed
                && status.resource_version.get() > complete.expected_resource_version.get()
                && status.placements
                    == complete
                        .manifests
                        .iter()
                        .map(|item| item.placement.clone())
                        .collect::<Vec<_>>()
        }),
        "direct Native durable target acknowledgement absent"
    );
    Ok(())
}

/// Authenticates Native's durable target status against the exact public Complete.
///
/// # Errors
/// Returns an error for another public body, signature key, request context,
/// incarnation, or a reply lacking the exact durable committed target status.
#[allow(clippy::too_many_arguments)]
pub(crate) fn authenticate_native_commit(
    key: &StorageWorkKey,
    owner: &Reservation,
    record: &DirectFinalGuardRecord,
    context: &DirectRequestContext,
    public_body: &[u8],
    reply_body: &[u8],
    reply_signature: &str,
    latest_now: u64,
) -> Result<Reservation> {
    authenticate_native_commit_for_originals(
        key,
        &owner.admission,
        &owner.complete,
        context,
        public_body,
        reply_body,
        reply_signature,
        latest_now,
    )?;
    owner.acknowledge_native(record)
}

/// Verifies whether a `NativeCommit` replay for a session whose `OWNER` has
/// already been superseded by a later session matches durable committed history.
///
/// Only a prior session closed as [`GuardClosureOutcome::Committed`] may replay
/// `NativeCommit` after `OWNER` moved on. Sessions closed as
/// [`GuardClosureOutcome::Aborted`] or [`GuardClosureOutcome::Orphaned`]
/// (including expired same-content immutable takeovers) fail closed even if a
/// historical `final_key` receipt remains retained in guard storage.
///
/// # Errors
/// Returns an error if no matching `Committed` closure record or retained
/// `DirectFinalGuardRecord` exists for `admission` and `expected_record`.
pub(crate) fn verify_superseded_native_commit_replay(
    closure: Option<&StoredClosureRecord>,
    retained_final: Option<&DirectFinalGuardRecord>,
    admission: &DirectUploadAdmission,
    expected_record: &DirectFinalGuardRecord,
) -> Result<()> {
    let closure = closure
        .and_then(StoredClosureRecord::as_record)
        .ok_or_else(|| anyhow::anyhow!("direct historical Native closure absent"))?;
    ensure!(
        closure.outcome == GuardClosureOutcome::Committed
            && closure.session_id == admission.session_id
            && closure.logical_fingerprint == admission.logical_fingerprint
            && expected_record.reservation.session.session_id == admission.session_id
            && expected_record.reservation.session.logical_fingerprint
                == admission.logical_fingerprint
            && closure.final_etag.as_deref() == Some(expected_record.final_etag.as_str())
            && closure.final_sha256.as_deref() == Some(expected_record.sha256.as_str()),
        "direct historical Native closure differs"
    );
    ensure!(
        retained_final == Some(expected_record),
        "direct historical Native acknowledgement differs"
    );
    Ok(())
}

/// One immutable owner of the permanent physical destination.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reservation {
    /// Original server admission, including all selected placement identities.
    pub(crate) admission: DirectUploadAdmission,
    /// Full immutable Complete selected before final provider effects.
    pub(crate) complete: DirectCompleteRequest,
    /// Compact commitment to this placement within the original Complete.
    pub(crate) selected: DirectSelectedCompleteCommitment,
    /// Exact physical destination, protected profile, and reservation operation.
    pub(crate) binding: DirectDestinationBaselineBinding,
    /// Positively verified source retained before any final mutation.
    pub(crate) source: Source,
    /// First destination observation made while this owner held exclusion.
    pub(crate) baseline: Option<DirectDestinationBaselineEvidence>,
    /// Final incarnation from the actual positive provider acknowledgement.
    pub(crate) final_record: Option<DirectFinalGuardRecord>,
    /// Release flag set only after authenticated durable Native target commit.
    pub(crate) native_committed: bool,
    /// Release flag set when the reservation is explicitly closed on abort
    /// without any final publication.
    #[serde(default)]
    pub(crate) aborted: bool,
}

/// Terminal closure outcome persisted in a physical guard's permanent book
/// before releasing the session's reservation or retiring receipts (`UP-21`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GuardClosureOutcome {
    /// Session committed in Native and acknowledged at the guard.
    Committed,
    /// Session aborted without final publication and released at the guard.
    Aborted,
    /// Stored guard book whose SQL row was forgotten on restore, or an expired
    /// published immutable same-content reservation superseded by a later
    /// session, was closed as an orphan to free the key while retaining
    /// permanent closure history (`UP-17`).
    Orphaned,
}

/// Durable closure record retained by the physical key guard for every closed
/// session (`UP-21`).
///
/// Delayed or replayed requests for a session with a closure record are
/// deterministically rejected as closed rather than treated as fresh, and
/// promotion receipts may only be retired once both a closure record and
/// terminal caller acknowledgement exist.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GuardClosureRecord {
    /// Closed direct-upload session identifier.
    pub(crate) session_id: String,
    /// Logical fingerprint of the closed session.
    pub(crate) logical_fingerprint: String,
    /// Terminal disposition recorded when the guard closed this session's book.
    pub(crate) outcome: GuardClosureOutcome,
    /// Guard Unix timestamp (seconds) when the closure record was written.
    pub(crate) closed_at: u64,
    /// Strong final ETag when closed after publication, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) final_etag: Option<String>,
    /// Verified final object SHA-256 when closed after publication, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) final_sha256: Option<String>,
    /// Monotonic guard incarnation observed when the book closed, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) guard_incarnation: Option<u64>,
}

/// Backwards-compatible storage wrapper decoding either a structured
/// [`GuardClosureRecord`] or a legacy boolean `true` closed-session marker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum StoredClosureRecord {
    /// Structured closure record carrying outcome, timestamp, and final identity.
    Record(GuardClosureRecord),
    /// Legacy boolean marker written prior to `UP-21`.
    LegacyBool(bool),
}

impl StoredClosureRecord {
    /// Returns whether this stored entry marks the session closed.
    #[must_use]
    pub(crate) fn is_closed(&self) -> bool {
        match self {
            Self::Record(_) => true,
            Self::LegacyBool(closed) => *closed,
        }
    }

    /// Returns the structured closure record when present.
    #[must_use]
    pub(crate) fn as_record(&self) -> Option<&GuardClosureRecord> {
        match self {
            Self::Record(record) => Some(record),
            Self::LegacyBool(_) => None,
        }
    }
}

/// Validates that a promotion receipt may be retired (`UP-21`).
///
/// Retirement is refused unless the guard has already persisted a structured
/// [`GuardClosureRecord`] for the session AND the caller's record has been
/// marked terminal; a receipt is never retired while it is the only durable
/// record of what the promotion did.
///
/// # Errors
///
/// Returns an error if `closure` is `None` or `caller_marked_terminal` is `false`.
pub(crate) fn check_receipt_retirement_allowed(
    closure: Option<&GuardClosureRecord>,
    caller_marked_terminal: bool,
) -> Result<()> {
    ensure!(
        closure.is_some(),
        "direct guard cannot retire receipt before recording session closure"
    );
    ensure!(
        caller_marked_terminal,
        "direct guard cannot retire receipt before caller record is terminal"
    );
    Ok(())
}

/// Validates that an existing closure record does not conflict with `candidate`.
///
/// # Errors
///
/// Returns an error if `existing` already recorded a different closure outcome
/// or logical fingerprint for the same session.
pub(crate) fn check_closure_compatible(
    existing: Option<&StoredClosureRecord>,
    candidate: &GuardClosureRecord,
) -> Result<()> {
    let Some(existing) = existing else {
        return Ok(());
    };
    if let Some(prior) = existing.as_record() {
        ensure!(
            prior.session_id == candidate.session_id
                && prior.logical_fingerprint == candidate.logical_fingerprint
                && prior.outcome == candidate.outcome,
            "direct guard closure record conflicts with prior outcome"
        );
    }
    Ok(())
}

/// Decision for a `Reserve` turn given the retained `OWNER`, closed-session
/// book, incoming admission, and current guard Unix timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReserveDecision {
    /// Reuse the active, unreleased reservation held by this same session.
    ReuseActive,
    /// Acquire a fresh reservation (no active owner, or prior owner released).
    AcquireNew,
    /// Permanently close the expired, unreleased, unpromoted prior owner as
    /// aborted and acquire a fresh reservation for the new session.
    CloseExpiredAndAcquireNew,
    /// Permanently close the expired, unreleased, already-published prior owner
    /// as orphaned and acquire a fresh reservation for a new session uploading
    /// byte-identical immutable content to the same physical key.
    CloseExpiredPublishedSameContentAndAcquireNew,
}

/// Discriminant of [`DirectUploadTarget`] used to match compatible target kinds
/// during expired same-content takeover without requiring identical session- or
/// publication-scoped IDs (such as `upload_id` or `publication_id`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirectTargetKind {
    CacheObject,
    PublicationObject,
    OciBlob,
}

fn target_kind(target: &DirectUploadTarget) -> DirectTargetKind {
    match target {
        DirectUploadTarget::CacheObject { .. } => DirectTargetKind::CacheObject,
        DirectUploadTarget::PublicationObject { .. } => DirectTargetKind::PublicationObject,
        DirectUploadTarget::OciBlob { .. } => DirectTargetKind::OciBlob,
    }
}

/// Reports whether `intent` targets an immutable content-addressed object
/// eligible for expired same-content takeover.
///
/// Mutable pointer targets (`Visibility`, `is_mutable_path`) and leaf metadata
/// (`.narinfo`, `LeafMetadata`) are strictly excluded so takeover can only
/// occur for byte-identical immutable content objects.
fn is_immutable_content_intent(intent: &DirectUploadIntent) -> bool {
    if intent.dependency_phase != DirectDependencyPhase::Content {
        return false;
    }
    match &intent.target {
        DirectUploadTarget::OciBlob { .. } => true,
        DirectUploadTarget::CacheObject { path, .. }
        | DirectUploadTarget::PublicationObject { path, .. } => {
            !aos_hub_model::keymap::is_mutable_path(path)
        }
    }
}

fn can_takeover_expired_published_same_content(
    prior: &Reservation,
    incoming: &DirectUploadAdmission,
) -> bool {
    let Some(final_record) = prior.final_record.as_ref() else {
        return false;
    };
    valid_direct_digest(&incoming.intent.expected_sha256)
        && is_immutable_content_intent(&prior.admission.intent)
        && is_immutable_content_intent(&incoming.intent)
        && target_kind(&prior.admission.intent.target) == target_kind(&incoming.intent.target)
        && prior.admission.intent.expected_sha256 == incoming.intent.expected_sha256
        && prior.admission.intent.byte_size == incoming.intent.byte_size
        && prior.source.sha256 == incoming.intent.expected_sha256
        && prior.source.byte_size == incoming.intent.byte_size
        && final_record.sha256 == incoming.intent.expected_sha256
        && final_record.byte_size == incoming.intent.byte_size
}

/// Decision for `Operation::ReadPublication` when `final_key(&operation)` is
/// absent and an `OWNER` reservation may exist in physical-guard storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadPublicationOwnerDecision {
    /// No `OWNER` exists or `OWNER` belongs to a different session; the
    /// queried session has no retained publication (`Reply::Unsettled`), and
    /// physical exclusion is enforced later by `Operation::Reserve`.
    Unsettled,
    /// `OWNER` belongs to the queried session with matching originals; recover
    /// any already-terminal provider receipt.
    RecoverSameSession,
}

/// Evaluates whether `Operation::ReadPublication` should attempt publication
/// recovery against `existing` `OWNER` or return `Reply::Unsettled`.
///
/// Released reservations intentionally remain in `OWNER` so `reserve()` can
/// advance `reservation_revision`. A later session querying `ReadPublication`
/// for the same physical key observes `Unsettled` instead of failing with
/// `"direct physical guard originals changed"`, whereas a request for the same
/// `session_id` with altered admission or complete originals still fails closed.
///
/// # Errors
///
/// Returns an error if `existing` belongs to `admission.session_id` and fails
/// validation or has mismatched `admission` or `complete` originals.
pub(crate) fn evaluate_read_publication_owner(
    existing: Option<&Reservation>,
    admission: &DirectUploadAdmission,
    complete: &DirectCompleteRequest,
) -> Result<ReadPublicationOwnerDecision> {
    let Some(owner) = existing else {
        return Ok(ReadPublicationOwnerDecision::Unsettled);
    };
    if owner.admission.session_id != admission.session_id {
        return Ok(ReadPublicationOwnerDecision::Unsettled);
    }
    owner.validate()?;
    ensure!(
        owner.admission == *admission && owner.complete == *complete,
        "direct physical guard originals changed"
    );
    Ok(ReadPublicationOwnerDecision::RecoverSameSession)
}

/// Reports whether a non-terminal `direct-guard/pending/v1` marker belongs to
/// a legacy uncommitted multipart `final-copy:<N>` step of `owner`.
///
/// Prior to server-side `UploadPartCopy`, each multipart part copy ran under
/// `effect(...)`, leaving `direct-guard/pending/v1` set on timeout. Because an
/// uncommitted multipart part publishes nothing at `final_key` until
/// `CompleteMultipartUpload` (`final-close`), clearing a cryptographically
/// matched `final-copy:<N>` marker for an uncommitted non-empty reservation is
/// safe. `final-create` (including zero-byte `EmptyPut`) and `final-close`
/// remain strictly fenced.
///
/// # Errors
///
/// Returns an error if canonical digest calculation fails.
pub(crate) fn is_recoverable_legacy_copy_pending(
    owner: &Reservation,
    pending: &crate::direct_upload::journal::Effect,
) -> Result<bool> {
    if owner.validate().is_err()
        || owner.final_record.is_some()
        || owner.admission.intent.byte_size.get() == 0
        || pending.immutable_read
        || pending.terminal.is_some()
        || pending.pending_attempt.is_none()
    {
        return Ok(false);
    }

    let part_count = owner.admission.intent.part_count()?;
    let placement_id = owner.binding.placement.placement_id;
    for part_number in 1..=part_count {
        let step = format!("final-copy:{part_number}");
        let operation_id = crate::direct_upload::journal::digest(&(
            &owner.admission.session_id,
            &owner.admission.logical_fingerprint,
            placement_id,
            &owner.complete.operation_id,
            step.as_str(),
        ))?;
        if pending.operation_id == operation_id {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Clears a stale `pending_attempt` from a non-terminal legacy copy effect
/// record while preserving its `attempt_count` history.
#[must_use]
pub(crate) fn clear_stale_pending_attempt(
    effect: &crate::direct_upload::journal::Effect,
) -> crate::direct_upload::journal::Effect {
    let mut cleared = effect.clone();
    cleared.pending_attempt = None;
    cleared.dispatched_at = None;
    cleared
}

/// Reports whether a legacy write may proceed on a key with optional direct `owner`.
#[must_use]
pub(crate) fn allows_legacy(owner: Option<&Reservation>) -> bool {
    owner.is_none_or(Reservation::is_released)
}

/// Returns the provider publishing step name for `owner` (`"final-create"` for
/// zero-byte `EmptyPut`, `"final-close"` for multipart completion).
#[must_use]
pub(crate) fn publishing_step_name(owner: &Reservation) -> &'static str {
    if owner.source.byte_size.get() == 0 {
        "final-create"
    } else {
        "final-close"
    }
}

/// Verifies that an expired, unreleased `prior` reservation has no unrecovered
/// publication record (`final_key`) or publishing effect (`final-create` /
/// `final-close`) before closing `prior` as aborted and taking over `OWNER`.
///
/// `earliest_now` MUST be the conservative lower bound `now.saturating_sub(uncertainty)`,
/// symmetric with `latest_now = now + uncertainty`, so clock skew can never
/// expire a live holder prematurely.
///
/// # Errors
///
/// Returns a distinct source-owned error when `prior` is already released,
/// already has `final_record`, has not yet reached
/// `earliest_now >= direct_upload_settlement_deadline(prior.admission.expires_at)`,
/// or still has a retained `final_key` or publishing `Effect` record in guard
/// storage.
pub(crate) fn check_expired_takeover_allowed(
    prior: &Reservation,
    earliest_now: u64,
    has_final_record_key: bool,
    has_publish_effect: bool,
) -> Result<()> {
    ensure!(
        !prior.is_released(),
        "direct guard session reservation already closed"
    );
    ensure!(
        prior.final_record.is_none(),
        "direct expired reservation already published"
    );
    ensure!(
        earliest_now >= direct_upload_settlement_deadline(prior.admission.expires_at.get()),
        "direct publication reservation remains held"
    );
    ensure!(
        !has_final_record_key,
        "direct expired reservation still has final record key"
    );
    ensure!(
        !has_publish_effect,
        "direct expired reservation still has publish effect"
    );
    Ok(())
}

/// Verifies that an expired, unreleased, already-published `prior` reservation
/// may be closed as [`GuardClosureOutcome::Orphaned`] and superseded by
/// `incoming` for byte-identical immutable content.
///
/// `earliest_now` MUST be the conservative lower bound `now.saturating_sub(uncertainty)`,
/// symmetric with `latest_now = now + uncertainty`, so clock skew can never
/// expire a live holder prematurely.
///
/// # Errors
///
/// Returns a distinct source-owned error when `prior` is already released, has
/// not yet reached
/// `earliest_now >= direct_upload_settlement_deadline(prior.admission.expires_at)`,
/// lacks a retained `final_record`, or does not prove identical immutable content
/// `(target_kind, expected_sha256, byte_size)` across admission, source, and
/// `final_record`.
pub(crate) fn check_expired_published_same_content_takeover_allowed(
    prior: &Reservation,
    incoming: &DirectUploadAdmission,
    earliest_now: u64,
) -> Result<()> {
    ensure!(
        !prior.is_released(),
        "direct guard session reservation already closed"
    );
    ensure!(
        earliest_now >= direct_upload_settlement_deadline(prior.admission.expires_at.get()),
        "direct publication reservation remains held"
    );
    ensure!(
        prior.final_record.is_some(),
        "direct publication reservation remains held"
    );
    ensure!(
        can_takeover_expired_published_same_content(prior, incoming),
        "direct expired reservation already published"
    );
    Ok(())
}

/// Evaluates whether `incoming` may reuse or acquire the physical reservation
/// at conservative lower-bound Unix timestamp `earliest_now`.
///
/// Closed sessions (committed, aborted, or orphaned) are permanently barred
/// from re-reserving the final key. A later session may acquire the key when:
/// - the previous holder is released,
/// - an unreleased, unpromoted (`final_record.is_none()`) prior holder's
///   post-freeze settlement deadline has strictly expired
///   (`earliest_now >= direct_upload_settlement_deadline(owner.admission.expires_at)`),
///   provided the caller verifies no unknown pending effect, `final_key`, or
///   publishing `Effect` exists and writes a permanent `Aborted` closure for
///   the prior session, or
/// - an unreleased, already-published (`final_record.is_some()`) prior holder's
///   post-freeze settlement deadline has strictly expired AND both reservations
///   target the same immutable content kind with identical `(expected_sha256,
///   byte_size)` across admission, retained source, and `final_record`,
///   provided the caller writes a permanent `Orphaned` closure for the prior
///   session while leaving its historical `final_key` receipt untouched.
///
/// # Errors
///
/// Returns an error if `session_closed` is true, if `incoming.session_id`
/// already released its reservation, or if another session still holds an
/// active reservation or an expired published reservation for mutable or
/// differing content.
pub(crate) fn evaluate_reserve_at(
    existing: Option<&Reservation>,
    incoming: &DirectUploadAdmission,
    session_closed: bool,
    earliest_now: u64,
) -> Result<ReserveDecision> {
    ensure!(
        !session_closed,
        "direct guard session reservation already closed"
    );
    let Some(owner) = existing else {
        return Ok(ReserveDecision::AcquireNew);
    };
    if owner.admission.session_id == incoming.session_id {
        ensure!(
            !owner.is_released(),
            "direct guard session reservation already closed"
        );
        return Ok(ReserveDecision::ReuseActive);
    }
    if owner.is_released() {
        return Ok(ReserveDecision::AcquireNew);
    }
    if earliest_now >= direct_upload_settlement_deadline(owner.admission.expires_at.get()) {
        if owner.final_record.is_none() {
            return Ok(ReserveDecision::CloseExpiredAndAcquireNew);
        }
        if can_takeover_expired_published_same_content(owner, incoming) {
            return Ok(ReserveDecision::CloseExpiredPublishedSameContentAndAcquireNew);
        }
        anyhow::bail!("direct expired reservation already published");
    }
    anyhow::bail!("direct publication reservation remains held")
}

/// Evaluates whether `incoming` may reuse or acquire the physical reservation
/// without taking over expired owners (`now = 0`).
///
/// # Errors
///
/// Returns an error if `session_closed` is true, if `incoming.session_id`
/// already released its reservation, or if another session still holds an
/// unreleased reservation.
#[cfg(test)]
pub(crate) fn evaluate_reserve(
    existing: Option<&Reservation>,
    incoming: &DirectUploadAdmission,
    session_closed: bool,
) -> Result<ReserveDecision> {
    evaluate_reserve_at(existing, incoming, session_closed, 0)
}

impl Reservation {
    /// Reports whether this reservation has reached a terminal released state
    /// (either committed in Native or explicitly released on abort).
    #[must_use]
    pub(crate) fn is_released(&self) -> bool {
        self.native_committed || self.aborted
    }

    /// Checks the complete retained reservation without inferring settlement.
    ///
    /// # Errors
    /// Returns an error for inconsistent originals, source, or terminal records.
    pub(crate) fn validate(&self) -> Result<()> {
        self.binding.validate_for(
            &self.admission,
            &self.complete,
            &self.binding.deployment_id,
            &self.selected.protected_profile_digest,
        )?;
        self.selected.validate()?;
        ensure!(
            self.selected.session == self.complete.session
                && self.selected.operation_id == self.complete.operation_id
                && self.selected.expected_resource_version
                    == self.complete.expected_resource_version
                && self.selected.complete_intent_digest == self.complete.fingerprint()?
                && self.complete.manifests.contains(&self.selected.manifest)
                && self.selected.manifest.placement == self.binding.placement
                && self.source.sha256 == self.admission.intent.expected_sha256
                && self.source.byte_size == self.admission.intent.byte_size,
            "direct guard immutable source or selected Complete differs"
        );
        match (&self.source.incarnation, &self.binding.scope) {
            (
                DirectObjectIncarnation::ProviderVersion { version },
                DirectDestinationReservationScope::Managed { .. },
            ) => {
                ensure!(
                    aos_hub_db::storage_work::valid_provider_version(version),
                    "direct guard source provider incarnation invalid"
                );
            }
            (
                DirectObjectIncarnation::GuardStamp { stamp },
                DirectDestinationReservationScope::External {
                    physical_authority_id,
                },
            ) => {
                ensure!(
                    &stamp.physical_authority_id == physical_authority_id,
                    "direct guard source physical authority differs"
                );
            }
            _ => anyhow::bail!("direct guard source incarnation scope differs"),
        }
        if let Some(baseline) = &self.baseline {
            baseline.validate()?;
            ensure!(
                baseline.binding == self.binding,
                "direct guard baseline owner differs"
            );
        }
        if let Some(record) = &self.final_record {
            self.validate_final(record)?;
        }
        ensure!(
            !(self.native_committed && self.aborted),
            "direct guard reservation cannot be both committed and aborted"
        );
        ensure!(
            !self.native_committed || self.final_record.is_some(),
            "direct guard Native commit lacks publication"
        );
        ensure!(
            !self.aborted || self.final_record.is_none(),
            "direct guard aborted reservation cannot retain publication"
        );
        Ok(())
    }

    /// Checks that a retry preserves every original physical owner coordinate.
    ///
    /// # Errors
    /// Returns an error for invalid records or a changed immutable original.
    #[cfg(any(test, feature = "do-e2e"))]
    pub(crate) fn validate_original(&self, requested: &Self) -> Result<()> {
        self.validate()?;
        requested.validate()?;
        ensure!(
            self.admission == requested.admission
                && self.complete == requested.complete
                && self.selected == requested.selected
                && self.binding == requested.binding
                && self.source == requested.source,
            "direct guard original reservation changed"
        );
        Ok(())
    }

    /// Retains the first held baseline without replacing an earlier observation.
    ///
    /// # Errors
    /// Returns an error for a changed baseline or an already published owner.
    pub(crate) fn retain_baseline(
        &self,
        baseline: DirectDestinationBaselineEvidence,
    ) -> Result<Self> {
        baseline.validate()?;
        ensure!(
            baseline.binding == self.binding,
            "direct guard baseline scope differs"
        );
        ensure!(
            self.baseline.as_ref().is_none_or(|old| old == &baseline),
            "direct guard first baseline changed"
        );
        ensure!(
            self.final_record.is_none() && !self.is_released(),
            "direct guard baseline publication already closed"
        );
        let mut next = self.clone();
        next.baseline = Some(baseline);
        Ok(next)
    }

    /// Retains the exact positive provider publication while keeping exclusion.
    ///
    /// # Errors
    /// Returns an error for another source, final incarnation, or absent baseline.
    pub(crate) fn acknowledge_publication(&self, record: DirectFinalGuardRecord) -> Result<Self> {
        self.validate_final(&record)?;
        ensure!(!self.aborted, "direct guard reservation already aborted");
        ensure!(
            self.baseline.is_some(),
            "direct guard publication lacks original baseline"
        );
        ensure!(
            self.final_record.as_ref().is_none_or(|old| old == &record),
            "direct guard final incarnation changed"
        );
        let mut next = self.clone();
        next.final_record = Some(record);
        Ok(next)
    }

    /// Releases a validated owner after its exact authenticated Native commit.
    ///
    /// The caller authenticates Native's durable acknowledgement before storing
    /// this transition. The transition itself matches the retained final record.
    ///
    /// # Errors
    /// Returns an error for an invalid owner or another final publication.
    pub(crate) fn acknowledge_native(&self, expected: &DirectFinalGuardRecord) -> Result<Self> {
        self.validate()?;
        ensure!(
            !self.aborted && self.final_record.as_ref() == Some(expected),
            "direct guard Native acknowledgement publication differs"
        );
        let mut next = self.clone();
        next.native_committed = true;
        Ok(next)
    }

    /// Releases a held reservation when its session aborts without publishing.
    ///
    /// Idempotent when the reservation was already released as aborted for the
    /// same session. Refuses if the session identity differs or if a final
    /// publication or Native commit was already recorded.
    ///
    /// # Errors
    /// Returns an error for a mismatched session, an invalid reservation, or a
    /// reservation that already recorded a final publication or Native commit.
    pub(crate) fn release_aborted(&self, session: &DirectSessionRef) -> Result<Self> {
        self.validate()?;
        ensure!(
            &self.complete.session == session && self.admission.session_id == session.session_id,
            "direct guard abort release session differs"
        );
        ensure!(
            self.final_record.is_none() && !self.native_committed,
            "direct guard published reservation cannot release as aborted"
        );
        let mut next = self.clone();
        next.aborted = true;
        Ok(next)
    }

    /// Releases a held reservation whose SQL row was forgotten by a database
    /// restore (`UP-17` / `UP-21`), freeing the key only after an orphan
    /// closure record is written.
    ///
    /// # Errors
    /// Returns an error for a mismatched session or invalid reservation.
    pub(crate) fn release_orphan(&self, session: &DirectSessionRef) -> Result<Self> {
        self.validate()?;
        ensure!(
            &self.complete.session == session && self.admission.session_id == session.session_id,
            "direct guard orphan release session differs"
        );
        let mut next = self.clone();
        if next.final_record.is_some() {
            next.native_committed = true;
        } else {
            next.aborted = true;
        }
        Ok(next)
    }

    fn validate_final(&self, record: &DirectFinalGuardRecord) -> Result<()> {
        record.validate()?;
        ensure!(
            record.reservation == self.binding
                && record.selected == self.selected
                && record.sha256 == self.source.sha256
                && record.byte_size == self.source.byte_size
                && record.source_incarnation == self.source.incarnation,
            "direct guard final original source differs"
        );
        Ok(())
    }
}
