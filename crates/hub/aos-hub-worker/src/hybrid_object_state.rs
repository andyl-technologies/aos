//! Durable mutation receipts and recovery decisions for one physical object.
//!
//! A pending mutation without a receipt has an unknown provider outcome. It must
//! keep the key fenced: observing absence does not prove that an already
//! dispatched deletion has finished, and retrying could delete a replacement.
//! Receipts and unknown fences have no automatic retirement. These records
//! cover deployment R2; external S3 execution does not use this contract yet.
//!
//! `pending-mutation` retains the exact dispatched intent. Each terminal
//! `mutation-receipt:<operation_id>` stores that intent and its acknowledged
//! outcome separately. Existing `pending-delete` and `delete-receipt:<claim_id>`
//! records remain readable and fenced without migration. A receipt has this form:
//!
//! ```json
//! {
//!   "mutation": {
//!     "operation_id": "complete:provider-upload-digest",
//!     "key": "oci/blobs/sha256/object",
//!     "kind": "multipart_completion",
//!     "fingerprint": "sha256-of-exact-key-kind-and-provider-payload"
//!   },
//!   "outcome": { "kind": "multipart_completed", "etag": "provider-etag" }
//! }
//! ```

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

pub(crate) mod external;

/// Distinguishes visible provider effects that share the physical-key fence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MutationKind {
    Mirror,
    EmptyPut,
    MultipartCompletion,
    StagingDelete,
}

/// Identifies one provider attempt independently of its HTTP delivery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Mutation {
    /// Caller-retained effect identity; retries reuse it with the same payload.
    pub operation_id: String,
    /// Full physical R2 key, including the frozen placement prefix.
    pub key: String,
    /// Provider effect whose acknowledgement the receipt proves.
    pub kind: MutationKind,
    /// SHA-256 of the exact key, kind, and provider payload.
    pub fingerprint: String,
}

impl Mutation {
    /// Binds replay identity to the exact provider payload before dispatch.
    ///
    /// # Errors
    /// Returns an error for an empty, oversized, or invalid operation ID, or
    /// when the payload cannot be serialized for its fingerprint.
    pub(crate) fn new<T: Serialize>(
        key: &str,
        operation_id: &str,
        kind: MutationKind,
        payload: &T,
    ) -> Result<Self> {
        if operation_id.is_empty()
            || operation_id.len() > 128
            || !operation_id.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
            })
        {
            bail!("invalid mutation operation ID");
        }
        let encoded = serde_json::to_vec(&(key, &kind, payload))?;
        Ok(Self {
            operation_id: operation_id.into(),
            key: key.into(),
            kind,
            fingerprint: hex::encode(Sha256::digest(encoded)),
        })
    }
}

/// Bounded wait (seconds) after provider dispatch before read-back settlement
/// may conclude that an unobserved mutation was not performed.
pub(crate) const DEFAULT_DISPATCH_LAG_SECS: i64 = 15;

/// Default caller-to-guard request delivery bound (seconds), strictly shorter
/// than receipt retirement windows (`EFF-13`).
pub(crate) const DEFAULT_DELIVERY_DEADLINE_SECS: i64 = 300;

/// Validates an optional caller-to-guard `delivery_deadline` against the
/// guard's current Unix clock `now`, refusing malformed or stale requests
/// (`now > delivery_deadline`) before touching guard storage (`EFF-13`).
///
/// # Errors
///
/// Returns an error if `delivery_deadline` is non-positive or if
/// `now > delivery_deadline`.
pub(crate) fn check_delivery_deadline(delivery_deadline: Option<i64>, now: i64) -> Result<()> {
    let Some(deadline) = delivery_deadline else {
        return Ok(());
    };
    if deadline <= 0 {
        bail!("guard delivery deadline must be positive");
    }
    if now > deadline {
        bail!("guard request delivery deadline expired");
    }
    Ok(())
}

/// Terminal disposition stored in a `HybridObjectGuard` closure record (`UP-21`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SessionClosureOutcome {
    /// Upload session committed cleanly and was acknowledged.
    Committed,
    /// Upload session aborted cleanly without final publication.
    Aborted,
    /// Orphaned guard book closed during post-restore reconciliation.
    Orphaned,
    /// General object-guard key lease closed.
    LeaseClosed,
}

/// Durable closure record persisted in `HybridObjectGuard` when a session or
/// key lease closes so delayed or replayed requests are deterministically
/// rejected as closed rather than treated as fresh (`UP-21`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SessionClosureRecord {
    /// Session or lease identifier that was closed.
    pub session_id: String,
    /// Terminal outcome recorded when closing the session/lease.
    pub outcome: SessionClosureOutcome,
    /// Guard Unix timestamp (seconds) when the closure record was persisted.
    pub closed_at: i64,
    /// Monotonic guard incarnation observed at closure time (`EFF-6`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incarnation: Option<u64>,
    /// Optional fixed static reason label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Computes the durable DO storage key for a closed session/lease record (`UP-21`).
pub(crate) fn session_closure_storage_key(session_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"aos.hybrid-object-guard.session-closure.v1\0");
    hasher.update(session_id.as_bytes());
    format!("session-closure:{}", hex::encode(hasher.finalize()))
}

/// Rejects delayed or replayed operations targeting a closed session (`UP-21`).
///
/// # Errors
///
/// Returns an error if `closure` is `Some(_)`.
pub(crate) fn check_session_not_closed(closure: Option<&SessionClosureRecord>) -> Result<()> {
    if let Some(record) = closure {
        bail!(
            "guard session '{}' already closed ({:?})",
            record.session_id,
            record.outcome
        );
    }
    Ok(())
}

/// Validates that persisting `candidate` does not conflict with an already
/// recorded closure for the same session (`UP-21`).
///
/// # Errors
///
/// Returns an error if `existing` recorded a different outcome for the same session.
pub(crate) fn validate_session_closure_write(
    existing: Option<&SessionClosureRecord>,
    candidate: &SessionClosureRecord,
) -> Result<()> {
    if candidate.session_id.is_empty() || candidate.session_id.len() > 128 {
        bail!("invalid guard closure session identifier");
    }
    if let Some(prior) = existing
        && (prior.session_id != candidate.session_id || prior.outcome != candidate.outcome)
    {
        bail!("guard session closure conflicts with prior outcome");
    }
    Ok(())
}

/// Reports whether a promotion/mutation receipt may be retired (`UP-21`):
/// requires both a persisted closure record AND a terminal caller record.
#[must_use]
pub(crate) fn can_retire_receipt(
    closure: Option<&SessionClosureRecord>,
    caller_marked_terminal: bool,
) -> bool {
    closure.is_some() && caller_marked_terminal
}

/// Retains the provider acknowledgement needed to replay a visible effect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum MutationOutcome {
    Mirror {
        progress: aos_hub_db::mirror_work::MirrorProgress,
    },
    Acknowledged,
    MultipartCompleted {
        etag: String,
    },
    /// Settled conclusively as not performed (e.g., pre-dispatch crash or
    /// bounded read-back absence after [`DEFAULT_DISPATCH_LAG_SECS`]).
    NotPerformed,
}

/// Persists an exact provider attempt and its terminal acknowledgement.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MutationReceipt {
    /// Exact dispatch identity checked before replaying the outcome.
    pub mutation: Mutation,
    /// Result stored only after the provider's mutation promise resolved.
    pub outcome: MutationOutcome,
    /// Monotonic guard attempt number allocated when this mutation began (`EFF-3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u64>,
    /// Monotonic guard incarnation observed after committing this mutation (`EFF-6`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incarnation: Option<u64>,
}

/// Rejects provider observations while any dispatched mutation may still finish.
///
/// # Errors
/// Returns an error while a generalized mutation or prior delete is fenced.
pub(crate) fn ensure_ready(
    pending: Option<&Mutation>,
    legacy_delete: Option<&DeleteClaim>,
) -> Result<()> {
    if pending.is_some() || legacy_delete.is_some() {
        bail!("object mutation outcome is unknown; provider settlement is required");
    }
    Ok(())
}

/// Runs a provider observation only inside a settled mutation boundary.
///
/// # Errors
/// Returns an error before invoking the provider while either kind of fence is
/// present, or propagates an error from the admitted provider observation.
pub(crate) async fn observe_when_ready<T, F, Fut>(
    pending: Option<&Mutation>,
    legacy_delete: Option<&DeleteClaim>,
    observe: F,
) -> Result<T>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    ensure_ready(pending, legacy_delete)?;
    observe().await
}

/// Replays an exact receipt or admits a first dispatch, preserving old fences.
///
/// # Errors
/// Returns an error for a changed identity/payload, an incompatible recorded
/// outcome, or a pending mutation without a matching terminal receipt.
pub(crate) fn recover_mutation(
    mutation: &Mutation,
    receipt: Option<&MutationReceipt>,
    pending: Option<&Mutation>,
    legacy_delete: Option<&DeleteClaim>,
) -> Result<Option<MutationOutcome>> {
    if let Some(receipt) = receipt {
        if receipt.mutation != *mutation {
            bail!("object mutation changed identity or payload");
        }
        let valid_outcome = matches!(
            (&mutation.kind, &receipt.outcome),
            (_, MutationOutcome::NotPerformed)
                | (MutationKind::Mirror, MutationOutcome::Mirror { .. })
                | (
                    MutationKind::MultipartCompletion,
                    MutationOutcome::MultipartCompleted { .. }
                )
                | (
                    MutationKind::EmptyPut | MutationKind::StagingDelete,
                    MutationOutcome::Acknowledged
                )
        );
        if !valid_outcome {
            bail!("object mutation receipt has an incompatible outcome");
        }
        return Ok(Some(receipt.outcome.clone()));
    }

    ensure_ready(pending, legacy_delete)?;
    Ok(None)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeleteClaim {
    pub claim_id: String,
    pub expected_etag: String,
    pub expected_size: u64,
    pub expected_hash: Option<String>,
    #[serde(default)]
    pub expected_provider_version: Option<String>,
    /// Optional reviewed guard incarnation; when supplied, deletion is refused
    /// if the guard's monotonic incarnation counter has moved past it (`EFF-6`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_incarnation: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum DeleteOutcome {
    Deleted {
        etag: String,
    },
    NotFound,
    PreconditionFailed,
    /// Settled conclusively as not performed without modifying storage.
    NotPerformed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeleteReceipt {
    pub claim: DeleteClaim,
    pub outcome: DeleteOutcome,
    /// Monotonic guard attempt number allocated when this delete began (`EFF-3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u64>,
    /// Monotonic guard incarnation observed after committing this delete (`EFF-6`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incarnation: Option<u64>,
}

/// Checks whether `claim.expected_incarnation` (when supplied) still matches
/// the guard's current monotonic `incarnation` counter (`EFF-6`).
pub(crate) fn check_delete_incarnation(claim: &DeleteClaim, current_incarnation: u64) -> bool {
    claim
        .expected_incarnation
        .is_none_or(|expected| expected == current_incarnation)
}

/// Chooses a terminal replay or admits the first dispatch of a deletion.
pub(crate) fn recover_delete(
    claim: &DeleteClaim,
    receipt: Option<&DeleteReceipt>,
    pending: Option<&DeleteClaim>,
) -> Result<Option<DeleteOutcome>> {
    if let Some(receipt) = receipt {
        if receipt.claim != *claim {
            bail!("delete claim changed identity");
        }
        return Ok(Some(receipt.outcome.clone()));
    }

    if let Some(pending) = pending {
        if pending != claim {
            bail!("another object deletion is pending");
        }
        bail!("object deletion outcome is unknown; provider settlement is required");
    }

    if claim.expected_provider_version.is_none() {
        bail!("delete claim has no upload version; collect and review a fresh inventory");
    }

    Ok(None)
}

/// Tracks whether a recorded pending intent has actually been dispatched to
/// the storage provider.
///
/// Pre-dispatch failures (`Reserved`) never contacted the provider and may be
/// cleared cleanly without bricking the key. Once marked `Dispatched`, any
/// failure leaves an unknown provider outcome that requires verified read-back
/// or terminal receipt settlement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DispatchStage {
    /// Intent reserved before provider I/O; safe to roll back on pre-dispatch failure.
    Reserved,
    /// Provider I/O was initiated; unknown outcomes must fail closed until settled.
    Dispatched,
}

fn default_dispatched_stage() -> DispatchStage {
    DispatchStage::Dispatched
}

/// Wraps a pending intent with its dispatch mark and dispatch timestamp,
/// defaulting legacy records without a `stage` field fail-closed to
/// [`DispatchStage::Dispatched`] with `dispatched_at = None`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingIntent<T> {
    /// Exact frozen mutation or deletion intent.
    pub intent: T,
    /// Whether provider I/O was initiated for this intent.
    #[serde(default = "default_dispatched_stage")]
    pub stage: DispatchStage,
    /// Unix timestamp (seconds) recorded immediately before provider dispatch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatched_at: Option<i64>,
    /// Optional expected full-object SHA-256 for bounded read-back settlement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    /// Optional expected object length for bounded read-back settlement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_size: Option<u64>,
    /// Monotonic guard attempt number stamped onto guarded provider writes (`EFF-3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u64>,
}

impl<T> PendingIntent<T> {
    /// Creates an undispatched pending intent before provider I/O begins.
    pub(crate) fn reserved(intent: T) -> Self {
        Self {
            intent,
            stage: DispatchStage::Reserved,
            dispatched_at: None,
            expected_sha256: None,
            expected_size: None,
            attempt: None,
        }
    }

    /// Attaches expected content digest and length for read-back settlement.
    #[must_use]
    pub(crate) fn with_expected_content(
        mut self,
        sha256: Option<String>,
        size: Option<u64>,
    ) -> Self {
        self.expected_sha256 = sha256;
        self.expected_size = size;
        self
    }

    /// Attaches the guard's monotonic attempt number to this intent (`EFF-3`).
    #[must_use]
    pub(crate) fn with_attempt(mut self, attempt: u64) -> Self {
        self.attempt = Some(attempt);
        self
    }

    /// Marks the pending intent as dispatched without a timestamp (legacy helper).
    #[cfg(test)]
    pub(crate) fn mark_dispatched(&mut self) {
        self.stage = DispatchStage::Dispatched;
    }

    /// Marks the pending intent as dispatched at Unix timestamp `now` seconds.
    pub(crate) fn mark_dispatched_at(&mut self, now: i64) {
        self.stage = DispatchStage::Dispatched;
        self.dispatched_at = Some(now);
    }

    /// Reports whether this pending intent may be settled as `NotPerformed`
    /// without requiring provider read-back because provider I/O never started.
    pub(crate) fn can_clear_undispatched(&self) -> bool {
        self.stage == DispatchStage::Reserved
    }

    /// Reports whether the bounded `dispatch_lag_secs` window has elapsed
    /// since `dispatched_at`. Legacy dispatched intents without `dispatched_at`
    /// fail closed (`false`).
    pub(crate) fn dispatch_lag_elapsed(&self, now: i64, dispatch_lag_secs: i64) -> bool {
        match self.stage {
            DispatchStage::Reserved => true,
            DispatchStage::Dispatched => self
                .dispatched_at
                .is_some_and(|ts| now.saturating_sub(ts) >= dispatch_lag_secs),
        }
    }
}

/// Decodes either a new [`PendingIntent`] wrapper or a legacy unwrapped `T`
/// stored directly under `pending-mutation` / `pending-delete`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum StoredPending<T> {
    /// Current wrapped record carrying dispatch stage and timestamp.
    Wrapped(PendingIntent<T>),
    /// Legacy unwrapped record; decoded fail-closed as dispatched without timestamp.
    Legacy(T),
}

impl<T> StoredPending<T> {
    /// Normalizes the stored record into a [`PendingIntent`].
    pub(crate) fn into_pending_intent(self) -> PendingIntent<T> {
        match self {
            Self::Wrapped(pending) => pending,
            Self::Legacy(intent) => PendingIntent {
                intent,
                stage: DispatchStage::Dispatched,
                dispatched_at: None,
                expected_sha256: None,
                expected_size: None,
                attempt: None,
            },
        }
    }
}

/// Verified read-back snapshot used to settle an unknown pending mutation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReadbackObservation {
    /// Exact observed byte length.
    pub size: u64,
    /// Strong provider ETag reported on read-back.
    pub etag: String,
    /// Provider upload incarnation version.
    pub version: String,
    /// Complete streamed SHA-256 hex digest when verified from full object bytes.
    pub verified_sha256: Option<String>,
    /// Monotonic guard attempt stamp observed on `x-aos-guard-attempt` metadata (`EFF-3`).
    pub guard_attempt: Option<u64>,
}

/// Outcome of a bounded read-back settlement probe for an unknown intent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ReadbackSettlement<O> {
    /// Positive read-back proof established the terminal outcome.
    Settled(O),
    /// Read-back could not conclusively prove settlement; remain fenced.
    RemainsUnknown,
}

/// SHA-256 of the empty byte string, used to verify `EmptyPut` read-back.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Attempts to settle an unknown `pending-mutation` from verified read-back
/// evidence so keys are not permanently bricked when a write actually landed.
///
/// Fails closed (`RemainsUnknown`) whenever read-back cannot conclusively prove
/// that the exact declared bytes landed:
/// - `EmptyPut` requires an observed 0-byte object (and empty SHA-256 if
///   supplied).
/// - `MultipartCompletion` requires a valid strong ETag AND exact full-byte
///   `verified_sha256` matching `expected_sha256` (never trusting ETag alone),
///   plus exact size match when supplied.
/// - `Mirror` and `StagingDelete` always remain unknown on bare read-back.
///
/// # Errors
///
/// Returns an error if the observed strong ETag is malformed.
pub(crate) fn settle_unknown_mutation(
    pending: &Mutation,
    expected_sha256: Option<&str>,
    expected_size: Option<u64>,
    observed: Option<&ReadbackObservation>,
) -> Result<ReadbackSettlement<MutationOutcome>> {
    settle_unknown_mutation_with_attempt(pending, expected_sha256, expected_size, None, observed)
}

/// Attempts to settle an unknown `pending-mutation` from verified read-back
/// evidence while enforcing an optional monotonic guard `expected_attempt`
/// stamp (`EFF-3`) so identical-byte re-uploads from an earlier attempt cannot
/// be mistaken for the pending attempt.
///
/// # Errors
///
/// Returns an error if the observed strong ETag is malformed.
pub(crate) fn settle_unknown_mutation_with_attempt(
    pending: &Mutation,
    expected_sha256: Option<&str>,
    expected_size: Option<u64>,
    expected_attempt: Option<u64>,
    observed: Option<&ReadbackObservation>,
) -> Result<ReadbackSettlement<MutationOutcome>> {
    let Some(observed) = observed else {
        return Ok(ReadbackSettlement::RemainsUnknown);
    };
    if let Some(expected_attempt) = expected_attempt
        && observed.guard_attempt != Some(expected_attempt)
    {
        return Ok(ReadbackSettlement::RemainsUnknown);
    }
    match pending.kind {
        MutationKind::EmptyPut => {
            if observed.size != 0 {
                return Ok(ReadbackSettlement::RemainsUnknown);
            }
            if observed
                .verified_sha256
                .as_deref()
                .is_some_and(|sha| sha != EMPTY_SHA256)
            {
                return Ok(ReadbackSettlement::RemainsUnknown);
            }
            Ok(ReadbackSettlement::Settled(MutationOutcome::Acknowledged))
        }
        MutationKind::MultipartCompletion => {
            let Some(expected_sha256) = expected_sha256 else {
                return Ok(ReadbackSettlement::RemainsUnknown);
            };
            if observed.verified_sha256.as_deref() != Some(expected_sha256) {
                return Ok(ReadbackSettlement::RemainsUnknown);
            }
            if expected_size.is_some_and(|size| observed.size != size) {
                return Ok(ReadbackSettlement::RemainsUnknown);
            }
            let strong_etag = aos_hub_model::delivery_http::strong_if_match_etag(&observed.etag)?;
            Ok(ReadbackSettlement::Settled(
                MutationOutcome::MultipartCompleted { etag: strong_etag },
            ))
        }
        MutationKind::Mirror | MutationKind::StagingDelete => {
            Ok(ReadbackSettlement::RemainsUnknown)
        }
    }
}

/// Attempts bounded read-back settlement of a [`PendingIntent<Mutation>`],
/// settling undispatched `Reserved` intents immediately as
/// [`MutationOutcome::NotPerformed`] and enforcing `dispatch_lag_secs` before
/// concluding absence (`NotPerformed` / `Acknowledged`) for `Dispatched` intents.
///
/// When `pending.attempt` is stamped (`EFF-3`), positive settlement requires
/// the observed object's `x-aos-guard-attempt` metadata to match `pending.attempt`,
/// and observing a strictly older attempt stamp after `dispatch_lag_secs`
/// conclusively proves this attempt was `NotPerformed`.
///
/// # Errors
///
/// Returns an error if the observed strong ETag is malformed.
pub(crate) fn settle_unknown_pending_mutation(
    pending: &PendingIntent<Mutation>,
    observed: Option<&ReadbackObservation>,
    now: i64,
    dispatch_lag_secs: i64,
) -> Result<ReadbackSettlement<MutationOutcome>> {
    if pending.can_clear_undispatched() {
        return Ok(ReadbackSettlement::Settled(MutationOutcome::NotPerformed));
    }
    let positive = settle_unknown_mutation_with_attempt(
        &pending.intent,
        pending.expected_sha256.as_deref(),
        pending.expected_size,
        pending.attempt,
        observed,
    )?;
    if matches!(positive, ReadbackSettlement::Settled(_)) {
        return Ok(positive);
    }
    if !pending.dispatch_lag_elapsed(now, dispatch_lag_secs) {
        return Ok(ReadbackSettlement::RemainsUnknown);
    }
    if observed.is_none() {
        return Ok(match pending.intent.kind {
            MutationKind::EmptyPut | MutationKind::MultipartCompletion => {
                ReadbackSettlement::Settled(MutationOutcome::NotPerformed)
            }
            MutationKind::StagingDelete => {
                ReadbackSettlement::Settled(MutationOutcome::Acknowledged)
            }
            MutationKind::Mirror => ReadbackSettlement::RemainsUnknown,
        });
    }
    // If an older attempt stamp is still at the key past `dispatch_lag`,
    // this attempt never landed and can settle as `NotPerformed`.
    if let (Some(expected_attempt), Some(obs)) = (pending.attempt, observed)
        && let Some(observed_attempt) = obs.guard_attempt
        && observed_attempt < expected_attempt
        && matches!(
            pending.intent.kind,
            MutationKind::EmptyPut | MutationKind::MultipartCompletion
        )
    {
        return Ok(ReadbackSettlement::Settled(MutationOutcome::NotPerformed));
    }
    Ok(ReadbackSettlement::RemainsUnknown)
}

/// Attempts bounded read-back settlement of a [`PendingIntent<DeleteClaim>`].
pub(crate) fn settle_unknown_pending_delete(
    pending: &PendingIntent<DeleteClaim>,
    observed: Option<&crate::r2_adapter::R2HeadObject>,
    now: i64,
    dispatch_lag_secs: i64,
) -> ReadbackSettlement<DeleteOutcome> {
    if pending.can_clear_undispatched() {
        return ReadbackSettlement::Settled(DeleteOutcome::NotPerformed);
    }
    if !pending.dispatch_lag_elapsed(now, dispatch_lag_secs) {
        return ReadbackSettlement::RemainsUnknown;
    }
    match observed {
        None => ReadbackSettlement::Settled(DeleteOutcome::Deleted {
            etag: pending.intent.expected_etag.clone(),
        }),
        Some(head) if matches_delete_observation(&pending.intent, head) => {
            ReadbackSettlement::Settled(DeleteOutcome::NotPerformed)
        }
        Some(_) => ReadbackSettlement::RemainsUnknown,
    }
}

/// Matches the frozen incarnation against one provider metadata snapshot.
pub(crate) fn matches_delete_observation(
    claim: &DeleteClaim,
    head: &crate::r2_adapter::R2HeadObject,
) -> bool {
    head.size == claim.expected_size
        && head.etag == claim.expected_etag
        && Some(head.version.as_str()) == claim.expected_provider_version.as_deref()
}

#[cfg(test)]
mod tests {
    use super::{
        DeleteClaim, DeleteOutcome, DeleteReceipt, Mutation, MutationKind, MutationOutcome,
        MutationReceipt, ensure_ready, matches_delete_observation, observe_when_ready,
        recover_delete, recover_mutation,
    };

    fn claim(id: &str) -> DeleteClaim {
        DeleteClaim {
            claim_id: id.into(),
            expected_etag: "\"original-etag\"".into(),
            expected_size: 42,
            expected_hash: None,
            expected_provider_version: Some("original-upload-version".into()),
            expected_incarnation: None,
        }
    }

    #[test]
    fn crash_after_dispatch_cannot_admit_a_second_delete_or_another_claim() {
        let original = claim("action-one");
        assert_eq!(recover_delete(&original, None, None).unwrap(), None);

        // The request may still be running even when HEAD would report absence.
        // Only a stored terminal receipt can settle this durable pending claim.
        let persisted = serde_json::to_vec(&original).unwrap();
        let restored: DeleteClaim = serde_json::from_slice(&persisted).unwrap();
        let error = recover_delete(&original, None, Some(&restored)).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("provider settlement is required")
        );

        let next = claim("action-two");
        assert!(recover_delete(&next, None, Some(&restored)).is_err());
    }

    #[test]
    fn terminal_receipt_replays_across_restart_and_a_later_mutation() {
        let original = claim("action-one");
        let receipt = DeleteReceipt {
            claim: original.clone(),
            outcome: DeleteOutcome::Deleted {
                etag: original.expected_etag.clone(),
            },
            attempt: None,
            incarnation: None,
        };
        let persisted = serde_json::to_vec(&receipt).unwrap();
        let restored: DeleteReceipt = serde_json::from_slice(&persisted).unwrap();

        for pending in [None, Some(&original), Some(&claim("action-two"))] {
            assert_eq!(
                recover_delete(&original, Some(&restored), pending).unwrap(),
                Some(receipt.outcome.clone())
            );
        }

        let mut changed = original;
        changed.expected_size += 1;
        assert!(recover_delete(&changed, Some(&restored), None).is_err());
    }

    #[test]
    fn legacy_terminal_receipt_replays_before_missing_version_rejection() {
        let mut legacy = claim("legacy-action");
        legacy.expected_provider_version = None;
        let persisted = serde_json::to_vec(&DeleteReceipt {
            claim: legacy.clone(),
            outcome: DeleteOutcome::Deleted {
                etag: legacy.expected_etag.clone(),
            },
            attempt: None,
            incarnation: None,
        })
        .unwrap();
        let restored: DeleteReceipt = serde_json::from_slice(&persisted).unwrap();
        let unrelated = claim("unrelated-action");

        assert_eq!(
            recover_delete(&legacy, Some(&restored), Some(&unrelated)).unwrap(),
            Some(restored.outcome.clone())
        );
        assert!(
            recover_delete(&legacy, None, None)
                .unwrap_err()
                .to_string()
                .contains("fresh inventory")
        );
        assert!(recover_delete(&legacy, None, Some(&legacy)).is_err());
    }

    #[test]
    fn versionless_inner_request_marks_the_protocol_and_rejects_an_old_guard() {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct OldDeleteClaim {
            claim_id: String,
            expected_etag: String,
            expected_size: u64,
            expected_hash: Option<String>,
        }

        let mut legacy = claim("legacy-action");
        legacy.expected_provider_version = None;
        let current = serde_json::to_value(&legacy).unwrap();
        assert_eq!(
            current.get("expected_provider_version"),
            Some(&serde_json::Value::Null)
        );
        assert!(serde_json::from_value::<OldDeleteClaim>(current.clone()).is_err());

        let mut historical = current;
        historical
            .as_object_mut()
            .unwrap()
            .remove("expected_provider_version");
        let old: OldDeleteClaim = serde_json::from_value(historical.clone()).unwrap();
        assert_eq!(old.claim_id, legacy.claim_id);
        assert_eq!(old.expected_etag, legacy.expected_etag);
        assert_eq!(old.expected_size, legacy.expected_size);
        assert_eq!(old.expected_hash, legacy.expected_hash);
        assert_eq!(
            serde_json::from_value::<DeleteClaim>(historical).unwrap(),
            legacy
        );
    }

    #[test]
    fn identical_recreation_cannot_match_the_frozen_upload_incarnation() {
        let original = claim("delayed-first-dispatch");
        let mut provider = crate::r2_adapter::R2HeadObject {
            size: original.expected_size,
            etag: original.expected_etag.clone(),
            version: original.expected_provider_version.clone().unwrap(),
            guard_attempt: None,
            guard_incarnation: None,
        };
        assert!(matches_delete_observation(&original, &provider));

        // Identical bytes can recreate the size and ETag, but not this version.
        provider.version = "replacement-upload-version".into();
        assert!(!matches_delete_observation(&original, &provider));

        let mut legacy = original;
        legacy.expected_provider_version = None;
        assert!(!matches_delete_observation(&legacy, &provider));
    }

    #[test]
    fn same_action_cannot_replay_with_another_upload_version() {
        let original = claim("same-action");
        let receipt = DeleteReceipt {
            claim: original.clone(),
            outcome: DeleteOutcome::NotFound,
            attempt: None,
            incarnation: None,
        };
        let mut changed = original;
        changed.expected_provider_version = Some("replacement-upload-version".into());

        assert!(recover_delete(&changed, Some(&receipt), None).is_err());
    }

    fn mutation(kind: MutationKind, id: &str) -> Mutation {
        Mutation::new(
            "oci/blobs/sha256/object",
            id,
            kind,
            &("upload-one", ["part-one"]),
        )
        .unwrap()
    }

    fn outcome(kind: &MutationKind) -> MutationOutcome {
        match kind {
            MutationKind::MultipartCompletion => MutationOutcome::MultipartCompleted {
                etag: "\"completed-etag\"".into(),
            },
            _ => MutationOutcome::Acknowledged,
        }
    }

    #[test]
    fn every_visible_mutation_fences_late_provider_io_after_serialized_restart() {
        for kind in [
            MutationKind::EmptyPut,
            MutationKind::MultipartCompletion,
            MutationKind::StagingDelete,
        ] {
            let original = mutation(kind.clone(), "original");
            assert_eq!(recover_mutation(&original, None, None, None).unwrap(), None);

            // Dispatch was durably recorded; its provider promise outlives the
            // process. Restart loses that promise, but must preserve its fence.
            let stored = serde_json::to_vec(&original).unwrap();
            let restored: Mutation = serde_json::from_slice(&stored).unwrap();
            let replacement = mutation(MutationKind::EmptyPut, "replacement");
            assert!(recover_mutation(&original, None, Some(&restored), None).is_err());
            assert!(recover_mutation(&replacement, None, Some(&restored), None).is_err());

            // Inject the outstanding effect after recovery. Absence before a
            // late PUT, or after a late DELETE, cannot make GC ready. There is
            // no terminal receipt, including when the provider did finish.
            let mut provider_object = None;
            assert!(ensure_ready(Some(&restored), None).is_err());
            if kind != MutationKind::StagingDelete {
                provider_object = Some("late-object");
            }
            assert_eq!(
                provider_object.is_some(),
                kind != MutationKind::StagingDelete
            );
            assert!(ensure_ready(Some(&restored), None).is_err());
            assert!(recover_mutation(&replacement, None, Some(&restored), None).is_err());
            assert_eq!(serde_json::to_vec(&restored).unwrap(), stored);
        }
    }

    #[test]
    fn receipts_survive_restart_before_unlock_and_replay_after_replacement() {
        for kind in [
            MutationKind::EmptyPut,
            MutationKind::MultipartCompletion,
            MutationKind::StagingDelete,
        ] {
            let original = mutation(kind.clone(), "original");
            let receipt = MutationReceipt {
                mutation: original.clone(),
                outcome: outcome(&kind),
                attempt: None,
                incarnation: None,
            };
            let stored = serde_json::to_vec(&(Some(&original), &receipt)).unwrap();
            let (pending, restored): (Option<Mutation>, MutationReceipt) =
                serde_json::from_slice(&stored).unwrap();

            // Receipt persistence precedes fence removal. Replay requires no
            // second effect; readiness stays conservative until that removal.
            assert!(ensure_ready(pending.as_ref(), None).is_err());
            assert_eq!(
                recover_mutation(&original, Some(&restored), pending.as_ref(), None).unwrap(),
                Some(receipt.outcome.clone())
            );
            let later = mutation(MutationKind::EmptyPut, "later");
            assert_eq!(
                recover_mutation(&original, Some(&restored), Some(&later), None).unwrap(),
                Some(receipt.outcome)
            );
            assert!(ensure_ready(Some(&later), None).is_err());
            assert!(ensure_ready(None, None).is_ok());
        }
    }

    #[test]
    fn same_operation_rejects_changed_key_kind_upload_or_parts() {
        let original = mutation(MutationKind::MultipartCompletion, "operation-one");
        let receipt = MutationReceipt {
            mutation: original.clone(),
            outcome: outcome(&original.kind),
            attempt: None,
            incarnation: None,
        };
        let changes = [
            Mutation::new(
                "different-key",
                "operation-one",
                original.kind.clone(),
                &("upload-one", ["part-one"]),
            )
            .unwrap(),
            Mutation::new(
                &original.key,
                "operation-one",
                MutationKind::StagingDelete,
                &("upload-one", ["part-one"]),
            )
            .unwrap(),
            Mutation::new(
                &original.key,
                "operation-one",
                original.kind.clone(),
                &("upload-two", ["part-one"]),
            )
            .unwrap(),
            Mutation::new(
                &original.key,
                "operation-one",
                original.kind.clone(),
                &("upload-one", ["part-two"]),
            )
            .unwrap(),
        ];
        for changed in changes {
            assert_eq!(changed.operation_id, original.operation_id);
            assert!(recover_mutation(&changed, Some(&receipt), None, None).is_err());
        }
        let incompatible = MutationReceipt {
            mutation: original.clone(),
            outcome: MutationOutcome::Acknowledged,
            attempt: None,
            incarnation: None,
        };
        assert!(recover_mutation(&original, Some(&incompatible), None, None).is_err());
    }

    #[test]
    fn legacy_delete_fences_new_mutations_and_new_fences_block_gc_observation() {
        let legacy = claim("old-action");
        let current = mutation(MutationKind::MultipartCompletion, "current-operation");
        assert!(recover_mutation(&current, None, None, Some(&legacy)).is_err());
        assert!(ensure_ready(None, Some(&legacy)).is_err());
        assert!(ensure_ready(Some(&current), None).is_err());

        let receipt = MutationReceipt {
            mutation: current.clone(),
            outcome: outcome(&current.kind),
            attempt: None,
            incarnation: None,
        };
        assert_eq!(
            recover_mutation(&current, Some(&receipt), None, Some(&legacy)).unwrap(),
            Some(receipt.outcome)
        );
        assert!(ensure_ready(None, Some(&legacy)).is_err());

        // Existing claim receipts remain replayable without touching any new
        // fence or reissuing their provider deletion.
        let old_receipt = DeleteReceipt {
            claim: legacy.clone(),
            outcome: DeleteOutcome::NotFound,
            attempt: None,
            incarnation: None,
        };
        assert_eq!(
            recover_delete(&legacy, Some(&old_receipt), None).unwrap(),
            Some(DeleteOutcome::NotFound)
        );
        assert!(ensure_ready(Some(&current), None).is_err());
    }

    #[test]
    fn operation_identity_is_bounded_before_persistence() {
        for id in ["", "invalid/operation", &"x".repeat(129)] {
            assert!(Mutation::new("key", id, MutationKind::EmptyPut, &()).is_err());
        }
    }

    #[tokio::test]
    async fn unknown_completion_denies_head_without_calling_provider_before_or_after_late_io() {
        use std::cell::Cell;

        let pending = mutation(MutationKind::MultipartCompletion, "late-completion");
        let persisted = serde_json::to_vec(&pending).unwrap();
        let restored: Mutation = serde_json::from_slice(&persisted).unwrap();
        let head_calls = Cell::new(0);
        let provider_object = Cell::new(None);
        let head = || {
            head_calls.set(head_calls.get() + 1);
            std::future::ready(Ok(provider_object.get()))
        };

        // The provider would report absence. The production observation helper
        // must refuse before issuing HEAD, so GC cannot consume that absence.
        assert!(
            observe_when_ready(Some(&restored), None, head)
                .await
                .is_err()
        );
        assert_eq!(head_calls.get(), 0);

        // Inject completion of the lost provider operation after restart.
        // Knowing its new metadata is not a durable acknowledgement receipt.
        provider_object.set(Some("late-etag"));
        assert!(
            observe_when_ready(Some(&restored), None, head)
                .await
                .is_err()
        );
        assert_eq!(head_calls.get(), 0);

        // A settled key permits the same provider call; observation has no
        // ability to clear or alter the persisted unknown fence.
        assert_eq!(
            observe_when_ready(None, None, head).await.unwrap(),
            Some("late-etag")
        );
        assert_eq!(head_calls.get(), 1);
        assert_eq!(serde_json::to_vec(&restored).unwrap(), persisted);
    }

    #[test]
    fn pending_intent_distinguishes_undispatched_reserved_from_dispatched() {
        let mut pending = super::PendingIntent::reserved(mutation(MutationKind::EmptyPut, "op-1"));
        assert!(pending.can_clear_undispatched());

        pending.mark_dispatched();
        assert!(!pending.can_clear_undispatched());

        // Legacy JSON without `stage` must deserialize fail-closed as Dispatched.
        let legacy = serde_json::json!({ "intent": pending.intent });
        let decoded: super::PendingIntent<Mutation> = serde_json::from_value(legacy).unwrap();
        assert_eq!(decoded.stage, super::DispatchStage::Dispatched);
        assert!(!decoded.can_clear_undispatched());
    }

    #[test]
    fn settle_unknown_mutation_settles_verified_writes_and_fails_closed_otherwise() {
        let empty = mutation(MutationKind::EmptyPut, "empty-1");
        let empty_obs = super::ReadbackObservation {
            size: 0,
            etag: "\"empty-etag\"".into(),
            version: "v1".into(),
            verified_sha256: Some(super::EMPTY_SHA256.into()),
            guard_attempt: None,
        };
        assert_eq!(
            super::settle_unknown_mutation(&empty, None, Some(0), Some(&empty_obs)).unwrap(),
            super::ReadbackSettlement::Settled(MutationOutcome::Acknowledged)
        );
        assert_eq!(
            super::settle_unknown_mutation(&empty, None, Some(0), None).unwrap(),
            super::ReadbackSettlement::RemainsUnknown
        );

        let multipart = mutation(MutationKind::MultipartCompletion, "mp-1");
        let expected_sha = "a".repeat(64);
        let verified_obs = super::ReadbackObservation {
            size: 1024,
            etag: "\"mp-etag-1\"".into(),
            version: "v2".into(),
            verified_sha256: Some(expected_sha.clone()),
            guard_attempt: None,
        };
        assert_eq!(
            super::settle_unknown_mutation(
                &multipart,
                Some(&expected_sha),
                Some(1024),
                Some(&verified_obs),
            )
            .unwrap(),
            super::ReadbackSettlement::Settled(MutationOutcome::MultipartCompleted {
                etag: "\"mp-etag-1\"".into(),
            })
        );

        // Missing or mismatched verified SHA-256 must fail closed (never trust ETag alone).
        let unverified_obs = super::ReadbackObservation {
            verified_sha256: None,
            ..verified_obs.clone()
        };
        assert_eq!(
            super::settle_unknown_mutation(
                &multipart,
                Some(&expected_sha),
                Some(1024),
                Some(&unverified_obs),
            )
            .unwrap(),
            super::ReadbackSettlement::RemainsUnknown
        );

        // StagingDelete and Mirror never settle from bare read-back.
        let delete = mutation(MutationKind::StagingDelete, "del-1");
        assert_eq!(
            super::settle_unknown_mutation(&delete, None, None, None).unwrap(),
            super::ReadbackSettlement::RemainsUnknown
        );
    }

    #[test]
    fn pending_intent_readback_enforces_dispatch_lag_and_not_performed_settlement() {
        use super::{
            DEFAULT_DISPATCH_LAG_SECS, DeleteOutcome, MutationOutcome, PendingIntent,
            ReadbackSettlement, StoredPending, settle_unknown_pending_delete,
            settle_unknown_pending_mutation,
        };

        // Undispatched Reserved intent settles immediately as NotPerformed (EFF-11).
        let reserved = PendingIntent::reserved(mutation(MutationKind::EmptyPut, "res-1"));
        assert_eq!(
            settle_unknown_pending_mutation(&reserved, None, 100, DEFAULT_DISPATCH_LAG_SECS)
                .unwrap(),
            ReadbackSettlement::Settled(MutationOutcome::NotPerformed)
        );

        // Dispatched intent before dispatch_lag remains unknown on absence.
        let mut dispatched = PendingIntent::reserved(mutation(MutationKind::EmptyPut, "disp-1"));
        dispatched.mark_dispatched_at(100);
        assert_eq!(
            settle_unknown_pending_mutation(
                &dispatched,
                None,
                100 + DEFAULT_DISPATCH_LAG_SECS - 1,
                DEFAULT_DISPATCH_LAG_SECS,
            )
            .unwrap(),
            ReadbackSettlement::RemainsUnknown
        );

        // After dispatch_lag, absence settles EmptyPut as NotPerformed and StagingDelete as Acknowledged.
        assert_eq!(
            settle_unknown_pending_mutation(
                &dispatched,
                None,
                100 + DEFAULT_DISPATCH_LAG_SECS,
                DEFAULT_DISPATCH_LAG_SECS,
            )
            .unwrap(),
            ReadbackSettlement::Settled(MutationOutcome::NotPerformed)
        );
        let mut del_stage =
            PendingIntent::reserved(mutation(MutationKind::StagingDelete, "del-stage-1"));
        del_stage.mark_dispatched_at(100);
        assert_eq!(
            settle_unknown_pending_mutation(
                &del_stage,
                None,
                100 + DEFAULT_DISPATCH_LAG_SECS,
                DEFAULT_DISPATCH_LAG_SECS,
            )
            .unwrap(),
            ReadbackSettlement::Settled(MutationOutcome::Acknowledged)
        );

        // Legacy unwrapped Mutation decodes fail-closed as Dispatched with dispatched_at = None.
        let raw_legacy =
            serde_json::to_value(mutation(MutationKind::EmptyPut, "legacy-1")).unwrap();
        let decoded: StoredPending<Mutation> = serde_json::from_value(raw_legacy).unwrap();
        let legacy_pending = decoded.into_pending_intent();
        assert!(!legacy_pending.can_clear_undispatched());
        assert!(!legacy_pending.dispatch_lag_elapsed(999_999, DEFAULT_DISPATCH_LAG_SECS));

        // DeleteClaim settlement: Reserved -> NotPerformed, post-lag None -> Deleted,
        // post-lag same incarnation -> NotPerformed, post-lag different incarnation -> RemainsUnknown.
        let del_claim = claim("del-claim-1");
        let reserved_del = PendingIntent::reserved(del_claim.clone());
        assert_eq!(
            settle_unknown_pending_delete(&reserved_del, None, 100, DEFAULT_DISPATCH_LAG_SECS),
            ReadbackSettlement::Settled(DeleteOutcome::NotPerformed)
        );
        let mut dispatched_del = PendingIntent::reserved(del_claim.clone());
        dispatched_del.mark_dispatched_at(100);
        assert_eq!(
            settle_unknown_pending_delete(
                &dispatched_del,
                None,
                100 + DEFAULT_DISPATCH_LAG_SECS,
                DEFAULT_DISPATCH_LAG_SECS,
            ),
            ReadbackSettlement::Settled(DeleteOutcome::Deleted {
                etag: del_claim.expected_etag.clone()
            })
        );
        let same_head = crate::r2_adapter::R2HeadObject {
            size: del_claim.expected_size,
            etag: del_claim.expected_etag.clone(),
            version: del_claim.expected_provider_version.clone().unwrap(),
            guard_attempt: None,
            guard_incarnation: None,
        };
        assert_eq!(
            settle_unknown_pending_delete(
                &dispatched_del,
                Some(&same_head),
                100 + DEFAULT_DISPATCH_LAG_SECS,
                DEFAULT_DISPATCH_LAG_SECS,
            ),
            ReadbackSettlement::Settled(DeleteOutcome::NotPerformed)
        );
        let replaced_head = crate::r2_adapter::R2HeadObject {
            size: del_claim.expected_size,
            etag: del_claim.expected_etag,
            version: "newer-upload-version".into(),
            guard_attempt: None,
            guard_incarnation: None,
        };
        assert_eq!(
            settle_unknown_pending_delete(
                &dispatched_del,
                Some(&replaced_head),
                100 + DEFAULT_DISPATCH_LAG_SECS,
                DEFAULT_DISPATCH_LAG_SECS,
            ),
            ReadbackSettlement::RemainsUnknown
        );
    }

    #[test]
    fn attempt_stamp_disambiguates_identical_byte_reuploads_and_checks_incarnation_and_deadline() {
        use super::{
            DEFAULT_DISPATCH_LAG_SECS, PendingIntent, ReadbackObservation, ReadbackSettlement,
            check_delete_incarnation, check_delivery_deadline, settle_unknown_pending_mutation,
        };

        let expected_sha = "a".repeat(64);
        let mut pending = PendingIntent::reserved(mutation(
            MutationKind::MultipartCompletion,
            "reupload-attempt-2",
        ))
        .with_expected_content(Some(expected_sha.clone()), Some(1024))
        .with_attempt(2);
        pending.mark_dispatched_at(100);

        // Identical bytes from attempt 1 MUST NOT settle attempt 2 positively.
        // Before dispatch_lag it stays unknown; after dispatch_lag an older
        // attempt stamp proves attempt 2 was NotPerformed.
        let older_obs = ReadbackObservation {
            size: 1024,
            etag: "\"identical-etag\"".into(),
            version: "v1".into(),
            verified_sha256: Some(expected_sha.clone()),
            guard_attempt: Some(1),
        };
        assert_eq!(
            settle_unknown_pending_mutation(
                &pending,
                Some(&older_obs),
                100 + DEFAULT_DISPATCH_LAG_SECS - 1,
                DEFAULT_DISPATCH_LAG_SECS,
            )
            .unwrap(),
            ReadbackSettlement::RemainsUnknown
        );
        assert_eq!(
            settle_unknown_pending_mutation(
                &pending,
                Some(&older_obs),
                100 + DEFAULT_DISPATCH_LAG_SECS,
                DEFAULT_DISPATCH_LAG_SECS,
            )
            .unwrap(),
            ReadbackSettlement::Settled(MutationOutcome::NotPerformed)
        );

        // Matching attempt 2 settles positively immediately.
        let matching_obs = ReadbackObservation {
            guard_attempt: Some(2),
            ..older_obs
        };
        assert_eq!(
            settle_unknown_pending_mutation(
                &pending,
                Some(&matching_obs),
                101,
                DEFAULT_DISPATCH_LAG_SECS,
            )
            .unwrap(),
            ReadbackSettlement::Settled(MutationOutcome::MultipartCompleted {
                etag: "\"identical-etag\"".into(),
            })
        );

        // EFF-6: expected_incarnation refuses stale reviewed incarnations.
        let mut inc_claim = claim("inc-delete");
        inc_claim.expected_incarnation = Some(3);
        assert!(check_delete_incarnation(&inc_claim, 3));
        assert!(!check_delete_incarnation(&inc_claim, 4));
        assert!(!check_delete_incarnation(&inc_claim, 2));

        // EFF-13: delivery deadline enforces `now <= delivery_deadline`.
        assert!(check_delivery_deadline(None, 500).is_ok());
        assert!(check_delivery_deadline(Some(500), 500).is_ok());
        assert!(check_delivery_deadline(Some(500), 499).is_ok());
        assert!(check_delivery_deadline(Some(500), 501).is_err());
        assert!(check_delivery_deadline(Some(0), 1).is_err());
    }

    #[test]
    fn up21_hybrid_object_guard_closure_records_reject_replay_and_gate_retirement() {
        use super::{
            SessionClosureOutcome, SessionClosureRecord, can_retire_receipt,
            check_session_not_closed, session_closure_storage_key, validate_session_closure_write,
        };

        assert!(check_session_not_closed(None).is_ok());
        assert!(!can_retire_receipt(None, true));
        assert!(!can_retire_receipt(None, false));

        let committed = SessionClosureRecord {
            session_id: "sess-1".into(),
            outcome: SessionClosureOutcome::Committed,
            closed_at: 1_000,
            incarnation: Some(4),
            reason: None,
        };
        assert!(check_session_not_closed(Some(&committed)).is_err());
        assert!(!can_retire_receipt(Some(&committed), false));
        assert!(can_retire_receipt(Some(&committed), true));

        // Idempotent closure write succeeds; conflicting outcome fails closed.
        validate_session_closure_write(Some(&committed), &committed).unwrap();
        let conflicting = SessionClosureRecord {
            outcome: SessionClosureOutcome::Aborted,
            ..committed.clone()
        };
        assert!(validate_session_closure_write(Some(&committed), &conflicting).is_err());
        assert!(session_closure_storage_key("sess-1").starts_with("session-closure:"));
    }
}
