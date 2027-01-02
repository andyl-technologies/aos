//! Original admission, effect and attempt identities retained without expiry.
//!
//! Each effect and part is a separate bounded record. An unresolved dispatched
//! mutation permanently fences its original owner. Only an exact immutable read
//! can acquire another attempt; a new attempt never changes the business effect.
//!
//! ```text
//! admission/v1 -> exact original admission
//! effect/v1/<operation> -> original intent + pending attempt or terminal receipt
//! attempt/v1/<operation>/<nonce> -> exact original dispatch observation
//! part/v1/<placement>/<number> -> immutable grant + optional reported part
//! ```

use anyhow::{Result, ensure};
use aos_hub_db::direct_upload::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Maximum benign isolate clock regression (in seconds) tolerated by clamping
/// to the persisted monotonic `clock_floor`. Larger regressions fail closed.
pub(crate) const MAX_BENIGN_CLOCK_REGRESSION_SECONDS: u64 = 5;

/// Receipt-replay retention grace (24 hours) after terminal `committed` or
/// `aborted` settlement before a `HybridDirectUpload` DO deletes its storage.
pub(crate) const TERMINAL_REPLAY_GRACE_SECONDS: u64 = 24 * 60 * 60;

/// Grace period (24 hours) past `admission.expires_at` before an abandoned
/// `HybridDirectUpload` DO deletes its storage.
pub(crate) const ABANDONED_CLEANUP_GRACE_SECONDS: u64 = 24 * 60 * 60;

/// Retry delay (1 hour) when a cleanup alarm is due but the journal is not yet
/// settled or still fences a pending/unknown effect.
pub(crate) const CLEANUP_RETRY_DELAY_SECONDS: u64 = 60 * 60;

/// Arrival and clock-skew wait (seconds) before an unknown `create-stage`
/// attempt may be settled as not-created upon positive absence (`UP-18`).
pub(crate) const CREATE_STAGE_SETTLEMENT_WAIT_SECONDS: u64 = 65;

/// Bounded part upload request timeout (seconds) for unqualified staging waits (`UP-19`).
pub(crate) const STAGING_PART_TIMEOUT_SECONDS: u64 = 60;

/// Bounded clock skew (seconds) for unqualified staging waits (`UP-19`).
pub(crate) const STAGING_CLOCK_SKEW_SECONDS: u64 = 10;

/// Combined staging wait buffer (`part_timeout + clock_skew`) past the latest
/// part grant expiry when a provider is not qualified to refuse late parts (`UP-19`).
pub(crate) const STAGING_SETTLEMENT_BUFFER_SECONDS: u64 =
    STAGING_PART_TIMEOUT_SECONDS + STAGING_CLOCK_SKEW_SECONDS;

/// Terminal outcome recorded when a journal is marked settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum JournalOutcome {
    /// Session committed cleanly and its terminal receipt is retained.
    Committed,
    /// Session aborted cleanly and staging cleanup settled.
    Aborted,
}

/// Identifies which side of the session lifecycle a journaled effect belongs to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EffectSide {
    /// Initial stage creation or general session lifecycle mutation.
    #[default]
    Lifecycle,
    /// Completion-side effect (such as `close-stage`, `verify-stage`, or
    /// post-commit staging cleanup) that is closed once `abort/v1` is retained.
    Completion,
    /// Abort-side effect (`abort-stage` or closed-stage deletion on abort)
    /// that remains permitted after `abort/v1` is retained.
    Abort,
}

/// Active pending mutation marker stored at `pending/v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingMutation {
    /// Operation identity of the in-flight mutation.
    pub(crate) operation_id: String,
    /// Unique attempt nonce of the active dispatch.
    pub(crate) nonce: String,
    /// Monotonic journal timestamp when this mutation attempt was dispatched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dispatched_at: Option<u64>,
}

/// Recorded disposition of a placement's staging object after SQL commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum StagingDisposition {
    /// Closed staging object was deleted from storage.
    Deleted {
        /// Placement whose staging object was deleted.
        placement_id: WireInteger,
    },
    /// Closed staging object was already absent on cleanup (`NotFound`).
    AlreadyAbsent {
        /// Placement whose staging object was already absent.
        placement_id: WireInteger,
    },
    /// External bucket relies on its private-stage lifecycle policy because
    /// the Worker holds no external delete credential.
    LifecycleDeferred {
        /// External placement covered by private-stage lifecycle cleanup.
        placement_id: WireInteger,
    },
    /// Unremovable or wait-deferred staging object recorded as a sized leak
    /// for later background sweeping (`UP-8` / `UP-19`).
    LeakRecorded {
        /// Placement whose staging object was recorded as a leak.
        placement_id: WireInteger,
        /// Exact declared byte size of the leaked staging object.
        leaked_bytes: WireInteger,
        /// Earliest Unix timestamp when sweeping is allowed.
        safe_sweep_at: WireInteger,
    },
}

impl StagingDisposition {
    /// Returns the placement identifier this disposition applies to.
    #[must_use]
    pub(crate) fn placement_id(&self) -> WireInteger {
        match self {
            Self::Deleted { placement_id }
            | Self::AlreadyAbsent { placement_id }
            | Self::LifecycleDeferred { placement_id }
            | Self::LeakRecorded { placement_id, .. } => *placement_id,
        }
    }
}

/// Durable sized staging leak record retained under `staging-leak/v1/<placement>`
/// until swept after session settlement and the staging wait horizon (`UP-8` / `UP-19`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StagingLeakRecord {
    /// Placement owning the leaked staging upload or object.
    pub(crate) placement_id: WireInteger,
    /// Bucket-relative staging key for this placement.
    pub(crate) staging_key: String,
    /// Optional open multipart upload identifier when unclosed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) upload_id: Option<String>,
    /// Exact declared byte size of the leaked staging object.
    pub(crate) leaked_bytes: WireInteger,
    /// Journal Unix timestamp when the leak was recorded.
    pub(crate) recorded_at: WireInteger,
    /// Earliest Unix timestamp when a background sweep may remove this leak.
    pub(crate) safe_sweep_at: WireInteger,
    /// Fixed static reason code describing why immediate removal was deferred.
    pub(crate) reason: String,
    /// Journal Unix timestamp when the leak was positively swept, if completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) swept_at: Option<WireInteger>,
}

/// Snapshot of one placement's `create-stage` journal status for reap fencing (`UP-18`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateStageInspection {
    /// Placement inspected.
    pub(crate) placement_id: WireInteger,
    /// Deterministic `create-stage` operation identifier.
    pub(crate) operation_id: String,
    /// Active unknown attempt nonce if `create-stage` is currently unresolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pending_nonce: Option<String>,
    /// Monotonic journal dispatch timestamp of the pending attempt, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dispatched_at: Option<u64>,
    /// Whether a terminal receipt is already recorded for `create-stage`.
    pub(crate) has_terminal: bool,
    /// Monotonic journal clock at inspection time.
    pub(crate) journal_now: u64,
}

/// Decision for reaping a session given one placement's `create-stage` status (`UP-18`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CreateStageFenceDecision {
    /// `create-stage` is settled or was never initiated.
    SettledOrAbsent,
    /// `create-stage` is still within its arrival window (or lacks a dispatch mark);
    /// reaping MUST remain fenced.
    Fenced {
        /// Earliest Unix timestamp when absence verification may settle the create.
        retry_after_unix: Option<u64>,
    },
    /// The arrival window has elapsed; caller may confirm positive provider absence
    /// and settle `create-stage` before proceeding.
    WindowElapsedNeedsAbsenceCheck {
        /// Operation identifier of the unknown `create-stage` effect.
        operation_id: String,
        /// Pending attempt nonce to settle.
        nonce: String,
    },
}

/// Evaluates whether an unknown `create-stage` effect must fence reaping (`UP-18`).
#[must_use]
pub(crate) fn evaluate_create_stage_fence(
    inspection: &CreateStageInspection,
) -> CreateStageFenceDecision {
    let Some(nonce) = inspection.pending_nonce.as_ref() else {
        return CreateStageFenceDecision::SettledOrAbsent;
    };
    let Some(dispatched_at) = inspection.dispatched_at else {
        return CreateStageFenceDecision::Fenced {
            retry_after_unix: None,
        };
    };
    let ready_at = dispatched_at.saturating_add(CREATE_STAGE_SETTLEMENT_WAIT_SECONDS);
    if inspection.journal_now < ready_at {
        return CreateStageFenceDecision::Fenced {
            retry_after_unix: Some(ready_at),
        };
    }
    CreateStageFenceDecision::WindowElapsedNeedsAbsenceCheck {
        operation_id: inspection.operation_id.clone(),
        nonce: nonce.clone(),
    }
}

/// Computes the earliest Unix timestamp when an unqualified provider may safely
/// close or remove a staging upload (`max_grant_expires_at + part_timeout + skew`) (`UP-19`).
#[must_use]
pub(crate) fn staging_close_safe_at(max_grant_expires_at: Option<u64>) -> u64 {
    max_grant_expires_at
        .map(|expiry| expiry.saturating_add(STAGING_SETTLEMENT_BUFFER_SECONDS))
        .unwrap_or(0)
}

/// Validates that a staging leak may be swept at `now` (`UP-19`: sweep runs
/// only on an ended/settled session and only once `safe_sweep_at` has elapsed).
///
/// # Errors
///
/// Returns an error if the session is still live (`settled == None`), if the
/// leak was already swept, or if `now < leak.safe_sweep_at`.
pub(crate) fn check_sweep_allowed(
    settled: Option<JournalOutcome>,
    leak: &StagingLeakRecord,
    now: u64,
) -> Result<()> {
    ensure!(
        settled.is_some(),
        "direct staging leak sweep requires settled session"
    );
    ensure!(leak.swept_at.is_none(), "direct staging leak already swept");
    ensure!(
        now >= leak.safe_sweep_at.get(),
        "direct staging leak sweep window not elapsed"
    );
    Ok(())
}

/// Validates that `Operation::Register` may admit a part grant (`UP-18`).
///
/// Refuses when the journal is settled, aborted, frozen, or when the placement's
/// `create-stage` effect has an unknown or absent terminal receipt.
///
/// # Errors
///
/// Returns an error if any lifecycle or `create-stage` precondition fails.
pub(crate) fn check_register_allowed(
    settled: Option<JournalOutcome>,
    has_abort: bool,
    has_complete: bool,
    create_stage: Option<&Effect>,
) -> Result<()> {
    ensure!(settled.is_none(), "direct journal already settled");
    ensure!(!has_abort, "direct abort already retained");
    ensure!(!has_complete, "direct grants frozen");
    let Some(create_stage) = create_stage else {
        anyhow::bail!("direct stage create outcome unknown");
    };
    ensure!(
        create_stage.pending_attempt.is_none() && create_stage.terminal.is_some(),
        "direct stage create outcome unknown"
    );
    Ok(())
}

/// Validates that every placement's `create-stage` effect has a settled receipt
/// before `Operation::Freeze` freezes `complete/v1` (`UP-18`).
///
/// # Errors
///
/// Returns an error if any placement lacks a settled `create-stage` receipt.
pub(crate) fn check_freeze_create_stages_settled(create_stages: &[Option<&Effect>]) -> Result<()> {
    for create_stage in create_stages {
        let Some(create_stage) = create_stage else {
            anyhow::bail!("direct stage create outcome unknown");
        };
        ensure!(
            create_stage.pending_attempt.is_none() && create_stage.terminal.is_some(),
            "direct stage create outcome unknown"
        );
    }
    Ok(())
}

/// Computes the deterministic journal operation ID for post-commit staging cleanup.
///
/// # Errors
///
/// Returns an error if the canonical journal digest cannot be computed.
pub(crate) fn stage_cleanup_operation_id(
    admission: &DirectUploadAdmission,
    placement_id: WireInteger,
    complete_operation: &str,
) -> Result<String> {
    digest(&(
        &admission.session_id,
        &admission.logical_fingerprint,
        placement_id,
        complete_operation,
        "cleanup-stage",
    ))
}

/// Enforces journal-level guards on `Operation::Begin` before admitting an effect.
///
/// Exact replays of an already-terminal same-side effect (`Completion` on a
/// `Committed` journal, such as post-commit `cleanup-stage` during an
/// idempotent `CompleteBatch` retry, or `Abort` on an `Aborted` journal) are
/// permitted to proceed to `Effect::begin_at`, which verifies exact
/// `intent_digest` parity and returns the retained terminal receipt without
/// performing any storage writes. Every non-terminal, cross-side, or lifecycle
/// effect on a settled journal remains rejected.
///
/// # Errors
///
/// Returns an error when:
/// - `settled/v1` is already present for a non-terminal, cross-side, or
///   lifecycle effect (`already_settled`);
/// - a non-abort effect attempts to start after `abort/v1` is retained (`side_closed`);
/// - another mutation is already recorded in `pending/v1` (`effect_busy`).
pub(crate) fn check_begin_allowed(
    settled: Option<JournalOutcome>,
    has_abort: bool,
    active_pending: Option<&PendingMutation>,
    effect: &Effect,
    nonce: &str,
    side: EffectSide,
    has_terminal_receipt: bool,
) -> Result<()> {
    if let Some(outcome) = settled {
        let same_side_terminal_replay = has_terminal_receipt
            && matches!(
                (outcome, side),
                (JournalOutcome::Committed, EffectSide::Completion)
                    | (JournalOutcome::Aborted, EffectSide::Abort)
            );
        ensure!(same_side_terminal_replay, "direct journal already settled");
    }
    if side != EffectSide::Abort {
        ensure!(!has_abort, "direct journal side closed");
    }
    if let Some(active) = active_pending {
        let same_idempotent_attempt = active.operation_id == effect.operation_id
            && (active.nonce == nonce
                || has_terminal_receipt
                || (side == EffectSide::Abort && has_abort));
        ensure!(
            same_idempotent_attempt,
            "direct journal has pending effects"
        );
    }
    Ok(())
}

/// Verifies that every placement in a committed upload has recorded its staging
/// object disposition before `Operation::MarkSettled` marks the journal settled.
///
/// # Errors
///
/// Returns an error if any placement is missing disposition evidence or carries
/// a mismatched placement identifier.
pub(crate) fn check_committed_staging_dispositions(
    admission: &DirectUploadAdmission,
    dispositions: &[Option<StagingDisposition>],
) -> Result<()> {
    ensure!(
        dispositions.len() == admission.placements.len(),
        "direct committed staging disposition absent"
    );
    for (placement, disposition) in admission.placements.iter().zip(dispositions) {
        let Some(disposition) = disposition else {
            anyhow::bail!("direct committed staging disposition absent");
        };
        ensure!(
            disposition.placement_id() == placement.placement_id,
            "direct committed staging disposition absent"
        );
        if matches!(
            placement.physical,
            DirectPhysicalContext::DeploymentR2 { .. }
        ) {
            ensure!(
                matches!(
                    disposition,
                    StagingDisposition::Deleted { .. }
                        | StagingDisposition::AlreadyAbsent { .. }
                        | StagingDisposition::LeakRecorded { .. }
                ),
                "direct committed staging disposition absent"
            );
        }
    }
    Ok(())
}

/// Resolves the effective monotonic turn timestamp against a persisted floor.
///
/// Small isolate clock regressions (`<= MAX_BENIGN_CLOCK_REGRESSION_SECONDS`)
/// clamp to `floor` without rolling the persisted floor backwards. Regressions
/// strictly exceeding `MAX_BENIGN_CLOCK_REGRESSION_SECONDS` fail closed.
///
/// Returns `(effective_now, should_persist_clock)`.
///
/// # Errors
///
/// Returns `"direct durable clock regressed"` when `now` trails `floor` by
/// more than [`MAX_BENIGN_CLOCK_REGRESSION_SECONDS`].
pub(crate) fn resolve_turn_clock(floor: Option<u64>, now: u64) -> Result<(u64, bool)> {
    let Some(floor) = floor else {
        return Ok((now, true));
    };
    if now > floor {
        return Ok((now, true));
    }
    if now == floor {
        return Ok((floor, false));
    }
    let regression = floor - now;
    ensure!(
        regression <= MAX_BENIGN_CLOCK_REGRESSION_SECONDS,
        "direct durable clock regressed"
    );
    Ok((floor, false))
}

/// Action taken by [`HybridDirectUpload`](super::storage::HybridDirectUpload)
/// when its cleanup alarm fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CleanupAlarmAction {
    /// No upload session metadata exists in this DO (for example, a fixture or
    /// already-evicted object); leave storage untouched.
    Ignore,
    /// The cleanup deadline has not yet elapsed; reschedule the alarm.
    Reschedule {
        /// Seconds until the cleanup deadline (`>= 1`).
        delay_seconds: u64,
    },
    /// The cleanup deadline has elapsed; call `storage.delete_all()`.
    DeleteAll,
}

/// Computes the cleanup deadline for an admitted session if it is abandoned.
#[must_use]
pub(crate) fn abandoned_cleanup_at(admission_expires_at: u64) -> u64 {
    admission_expires_at.saturating_add(ABANDONED_CLEANUP_GRACE_SECONDS)
}

/// Computes the cleanup deadline after terminal `committed` or `aborted`
/// settlement, preserving a bounded replay grace window.
#[must_use]
pub(crate) fn terminal_cleanup_at(settled_at: u64) -> u64 {
    settled_at.saturating_add(TERMINAL_REPLAY_GRACE_SECONDS)
}

/// Computes a positive alarm delay (in seconds) from `now` to `cleanup_at`.
#[must_use]
pub(crate) fn cleanup_alarm_delay(now: u64, cleanup_at: u64) -> u64 {
    cleanup_at.saturating_sub(now).max(1)
}

/// Decides whether an alarm firing at `now` should delete all DO storage,
/// reschedule, or ignore the object.
///
/// Deletion requires BOTH a persisted settled marker (`settled == true`) AND
/// zero pending/unknown effects (`pending_effects == 0`). When the deadline
/// has passed but either guard fails, the alarm reschedules instead of erasing
/// an active effect fence.
#[must_use]
pub(crate) fn evaluate_cleanup_alarm(
    now: u64,
    cleanup_at: Option<u64>,
    admission_expires_at: Option<u64>,
    settled: bool,
    pending_effects: usize,
) -> CleanupAlarmAction {
    evaluate_cleanup_alarm_with_leaks(
        now,
        cleanup_at,
        admission_expires_at,
        settled,
        pending_effects,
        0,
    )
}

/// Decides whether an alarm firing at `now` should delete all DO storage,
/// reschedule, or ignore the object, also preserving unswept staging leaks (`UP-19`).
#[must_use]
pub(crate) fn evaluate_cleanup_alarm_with_leaks(
    now: u64,
    cleanup_at: Option<u64>,
    admission_expires_at: Option<u64>,
    settled: bool,
    pending_effects: usize,
    unswept_leaks: usize,
) -> CleanupAlarmAction {
    let Some(deadline) = cleanup_at.or_else(|| admission_expires_at.map(abandoned_cleanup_at))
    else {
        return CleanupAlarmAction::Ignore;
    };
    if now < deadline {
        return CleanupAlarmAction::Reschedule {
            delay_seconds: cleanup_alarm_delay(now, deadline),
        };
    }
    if settled && pending_effects == 0 && unswept_leaks == 0 {
        CleanupAlarmAction::DeleteAll
    } else {
        CleanupAlarmAction::Reschedule {
            delay_seconds: CLEANUP_RETRY_DELAY_SECONDS,
        }
    }
}

/// Validates that `Operation::Freeze` does not conflict with a retained abort
/// or an aborted settlement.
///
/// # Errors
///
/// Returns an error if `abort/v1` is already retained or the journal is
/// settled as aborted.
pub(crate) fn check_freeze_allowed(has_abort: bool, settled: Option<JournalOutcome>) -> Result<()> {
    ensure!(
        !has_abort && settled != Some(JournalOutcome::Aborted),
        "direct abort already retained"
    );
    Ok(())
}

/// Validates that `Operation::RetainAbort` does not conflict with a committed
/// settlement.
///
/// Abort-after-freeze is permitted when nothing has committed yet (`settled !=
/// Some(JournalOutcome::Committed)`), closing the completion side to further
/// mutations; abort after a committed settlement remains forbidden.
///
/// # Errors
///
/// Returns an error if the journal is already settled as committed.
pub(crate) fn check_retain_abort_allowed(
    _has_complete: bool,
    settled: Option<JournalOutcome>,
) -> Result<()> {
    ensure!(
        settled != Some(JournalOutcome::Committed),
        "direct complete already retained"
    );
    Ok(())
}

/// Validates terminal marker presence and mutation quiescence before
/// recording settlement in `Operation::MarkSettled`.
///
/// When both `complete/v1` and `abort/v1` exist (abort-after-freeze before
/// commit), the abort marker closes the completion side and settles as
/// [`JournalOutcome::Aborted`].
///
/// # Errors
///
/// Returns an error if any mutation effect is still pending, if neither
/// `complete/v1` nor `abort/v1` is present, or if an existing settlement
/// disagrees with the resolved outcome.
pub(crate) fn resolve_settlement_outcome(
    has_complete: bool,
    has_abort: bool,
    pending_mutations: usize,
    existing_settled: Option<JournalOutcome>,
) -> Result<JournalOutcome> {
    ensure!(pending_mutations == 0, "direct journal has pending effects");
    let outcome = match (has_complete, has_abort) {
        (true, false) => JournalOutcome::Committed,
        (false, true) | (true, true) => JournalOutcome::Aborted,
        (false, false) => anyhow::bail!("direct settlement lacks terminal marker"),
    };
    if let Some(existing) = existing_settled {
        ensure!(existing == outcome, "direct settled outcome changed");
    }
    Ok(outcome)
}

/// Acknowledges every guard commit, disposes of every placement's closed staging
/// object, and only then records `MarkSettled` in the durable journal.
///
/// Fails closed on any error: if guard acknowledgement or staging deletion fails
/// for any placement, `mark_settled` is NOT invoked so the session remains
/// unsettled for retry.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) async fn settle_committed_session<AckF, AckFut, CleanF, CleanFut, MarkF, MarkFut>(
    placement_ids: &[WireInteger],
    acknowledge_guards: AckF,
    mut cleanup_staging: CleanF,
    mark_settled: MarkF,
) -> Result<()>
where
    AckF: FnOnce() -> AckFut,
    AckFut: std::future::Future<Output = Result<()>>,
    CleanF: FnMut(WireInteger) -> CleanFut,
    CleanFut: std::future::Future<Output = Result<StagingDisposition>>,
    MarkF: FnOnce() -> MarkFut,
    MarkFut: std::future::Future<Output = Result<()>>,
{
    acknowledge_guards().await?;
    for &placement_id in placement_ids {
        let disposition = cleanup_staging(placement_id).await?;
        ensure!(
            disposition.placement_id() == placement_id,
            "direct committed staging disposition absent"
        );
    }
    mark_settled().await
}

/// Releases every physical guard reservation for an aborted session before
/// recording `MarkSettled` in the session's durable journal.
///
/// Fails closed on any error: if reading the retained original or releasing
/// any placement guard fails, `mark_settled` is NOT invoked so the journal
/// stays unsettled for retry.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) async fn settle_aborted_session<ReadF, ReadFut, RelF, RelFut, MarkF, MarkFut>(
    placement_ids: &[WireInteger],
    read_original: ReadF,
    mut release_reservation: RelF,
    mark_settled: MarkF,
) -> Result<()>
where
    ReadF: FnOnce() -> ReadFut,
    ReadFut: std::future::Future<Output = Result<Option<DirectCompleteRequest>>>,
    RelF: FnMut(WireInteger, DirectCompleteRequest) -> RelFut,
    RelFut: std::future::Future<Output = Result<()>>,
    MarkF: FnOnce() -> MarkFut,
    MarkFut: std::future::Future<Output = Result<()>>,
{
    if let Some(complete) = read_original().await? {
        for &placement_id in placement_ids {
            release_reservation(placement_id, complete.clone()).await?;
        }
    }
    mark_settled().await
}

/// Acquires one journal turn and checks its original transport deadline.
///
/// # Errors
/// Returns an error when the clock is unavailable or the transport has expired.
pub(crate) async fn acquire_turn<'a>(
    gate: &'a futures_util::lock::Mutex<()>,
    clock: impl FnOnce() -> Result<u64>,
    expires_at: WireInteger,
) -> Result<(futures_util::lock::MutexGuard<'a, ()>, u64)> {
    let permit = gate.lock().await;
    // A queued request must not compare its earlier timestamp with a clock
    // floor advanced by another turn, or use a deadline that expired in queue.
    let now = clock()?;
    ensure!(
        now < expires_at.get() && expires_at.get() <= now.saturating_add(30),
        "direct journal transport expired"
    );
    Ok((permit, now))
}

/// Classifies journal refusals without disclosing original or provider values.
pub(crate) fn refusal_category(error: &anyhow::Error) -> &'static str {
    match error.root_cause().to_string().as_str() {
        "direct durable clock regressed" => "clock_regressed",
        "direct journal transport expired" => "transport_expired",
        "direct original admission changed" => "admission_changed",
        "direct original admission absent" => "admission_absent",
        "direct grant absent" => "grant_absent",
        "direct reported original part differs" => "report_changed",
        "direct reports frozen" => "reports_frozen",
        "direct abort already retained" => "abort_retained",
        "direct complete already retained" => "complete_retained",
        "direct journal already settled" => "already_settled",
        "direct journal side closed" => "side_closed",
        "direct journal has pending effects" => "effect_busy",
        "direct journal manifest mismatch" => "manifest_mismatch",
        "direct committed staging disposition absent" => "staging_uncleaned",
        "direct settlement lacks terminal marker" => "marker_missing",
        "direct settlement markers conflict" => "marker_conflict",
        "direct settled outcome changed" => "outcome_changed",
        "direct stage create outcome unknown" => "create_stage_unknown",
        "direct stage close receipt malformed" => "close_receipt_malformed",
        "direct stage close outcome unknown" => "close_stage_unknown",
        "direct staging leak sweep requires settled session" => "leak_sweep_live",
        "direct staging leak sweep window not elapsed" => "leak_sweep_wait",
        _ => "other",
    }
}

/// Decoded terminal receipt from a journaled `"close-stage"` effect.
///
/// Managed R2 stage closure (`verification::close_checked_with_signal`) stores
/// a bare [`DirectHostedSdkObjectReceipt`] as the `"close-stage"` effect
/// terminal, whereas tagged `{"kind": "managed", "object": ...}` or
/// `{"kind": "external", "result": ...}` receipts may also appear.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum DecodedClosedStage {
    /// Closed deployment-managed R2 staging object receipt.
    Managed {
        /// Provider receipt of the materialized staging object.
        object: DirectHostedSdkObjectReceipt,
    },
    /// Closed external S3 staging object receipt.
    External {
        /// Verified external stage closure result.
        result: aos_hub_db::storage_authority::external_object::stage::ExternalStageResult,
    },
}

/// Decodes a `"close-stage"` effect terminal from either the bare managed
/// [`DirectHostedSdkObjectReceipt`] format written by `close_checked_with_signal`
/// or a tagged `{"kind": "managed" | "external", ...}` receipt.
///
/// # Errors
///
/// Returns `"direct stage close receipt malformed"` if `terminal` matches
/// neither format.
pub(crate) fn decode_closed_stage_terminal(
    terminal: serde_json::Value,
) -> Result<DecodedClosedStage> {
    if let Ok(object) = serde_json::from_value::<DirectHostedSdkObjectReceipt>(terminal.clone()) {
        return Ok(DecodedClosedStage::Managed { object });
    }
    #[derive(Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    enum TaggedClosedStage {
        Managed {
            object: DirectHostedSdkObjectReceipt,
        },
        External {
            result: aos_hub_db::storage_authority::external_object::stage::ExternalStageResult,
        },
    }
    match serde_json::from_value::<TaggedClosedStage>(terminal) {
        Ok(TaggedClosedStage::Managed { object }) => Ok(DecodedClosedStage::Managed { object }),
        Ok(TaggedClosedStage::External { result }) => Ok(DecodedClosedStage::External { result }),
        Err(_) => anyhow::bail!("direct stage close receipt malformed"),
    }
}

/// Allows inspection of an old script's original without authorizing new effects.
pub(crate) fn sdk_probe_original_allows(
    original: &DirectHostedSdkProbeOriginal,
    run_id: &str,
    account_id: &str,
    bucket_name: &str,
    current_script: &str,
    phase: &str,
) -> bool {
    original.run_id == run_id
        && original.account_id == account_id
        && original.bucket_name == bucket_name
        && (phase == "status" || original.script_version == current_script)
}

/// One bounded exact effect independently of transport retries.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Effect {
    pub(crate) operation_id: String,
    pub(crate) intent_digest: String,
    pub(crate) immutable_read: bool,
    pub(crate) pending_attempt: Option<String>,
    /// Monotonic journal timestamp when the active `pending_attempt` began.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dispatched_at: Option<u64>,
    pub(crate) terminal: Option<serde_json::Value>,
    pub(crate) attempt_count: u32,
}

impl Effect {
    pub(crate) fn new<T: Serialize>(
        operation_id: String,
        intent: &T,
        immutable_read: bool,
    ) -> Result<Self> {
        ensure!(
            valid_direct_digest(&operation_id),
            "direct effect identity invalid"
        );
        Ok(Self {
            operation_id,
            intent_digest: digest(intent)?,
            immutable_read,
            pending_attempt: None,
            dispatched_at: None,
            terminal: None,
            attempt_count: 0,
        })
    }

    /// Returns historical receipt first; an unknown mutation never redispatches.
    pub(crate) fn begin(
        &self,
        expected: &Self,
        nonce: &str,
    ) -> Result<(Self, Option<serde_json::Value>)> {
        self.begin_at(expected, nonce, None)
    }

    /// Begins an effect attempt while recording `dispatched_at` on the journal's
    /// monotonic turn clock (`UP-18`).
    pub(crate) fn begin_at(
        &self,
        expected: &Self,
        nonce: &str,
        dispatched_at: Option<u64>,
    ) -> Result<(Self, Option<serde_json::Value>)> {
        self.begin_for_side_at(expected, nonce, dispatched_at, false)
    }

    /// Begins an effect attempt, optionally permitting an idempotent retry of a
    /// previously failed `EffectSide::Abort` cleanup attempt once `abort/v1` is
    /// retained so transient abort errors never permanently wedge reaping.
    pub(crate) fn begin_for_side_at(
        &self,
        expected: &Self,
        nonce: &str,
        dispatched_at: Option<u64>,
        allow_retry_pending: bool,
    ) -> Result<(Self, Option<serde_json::Value>)> {
        ensure!(
            self.operation_id == expected.operation_id
                && self.intent_digest == expected.intent_digest
                && self.immutable_read == expected.immutable_read
                && valid_direct_digest(nonce),
            "direct effect original differs"
        );
        if let Some(terminal) = &self.terminal {
            return Ok((self.clone(), Some(terminal.clone())));
        }
        if self.pending_attempt.as_deref() == Some(nonce) {
            return Ok((self.clone(), None));
        }
        ensure!(
            self.pending_attempt.is_none() || self.immutable_read || allow_retry_pending,
            "direct effect outcome unknown"
        );
        ensure!(
            self.attempt_count < 100_000,
            "direct effect attempts exhausted"
        );
        let mut next = self.clone();
        next.pending_attempt = Some(nonce.into());
        next.dispatched_at = dispatched_at;
        next.attempt_count += 1;
        Ok((next, None))
    }

    pub(crate) fn finish(&self, nonce: &str, terminal: serde_json::Value) -> Result<Self> {
        ensure!(
            self.pending_attempt.as_deref() == Some(nonce),
            "direct effect attempt differs"
        );
        ensure!(
            encode_direct_control(&terminal)?.len() <= 64 * 1024,
            "direct terminal receipt exceeds bound"
        );
        if let Some(existing) = &self.terminal {
            ensure!(existing == &terminal, "direct terminal receipt changed");
            return Ok(self.clone());
        }
        let mut next = self.clone();
        next.terminal = Some(terminal);
        next.pending_attempt = None;
        next.dispatched_at = None;
        Ok(next)
    }
}

/// Exact delegated part identity and immutable first exposure horizon.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PartRecord {
    pub(crate) session: DirectSessionRef,
    pub(crate) placement: DirectPlacementRef,
    pub(crate) grant_id: String,
    pub(crate) grant_revision: WireInteger,
    pub(crate) part: DirectPart,
    pub(crate) issued_at: WireInteger,
    pub(crate) expires_at: WireInteger,
    pub(crate) observed: Option<DirectManifestPart>,
}

impl PartRecord {
    /// Validates an incoming grant registration against an existing retained
    /// grant, permitting idempotent replay or monotonic expiry refresh while
    /// the part has not yet been reported.
    ///
    /// # Errors
    ///
    /// Returns an error if immutable part geometry changes, if a reported part
    /// is modified, or if a refresh fails to advance `grant_revision` by one
    /// with a strictly extended expiry inside the 300-second window.
    pub(crate) fn register_next(&self, candidate: &Self) -> Result<Self> {
        let mut original = self.clone();
        original.observed = None;
        if original == *candidate {
            return Ok(self.clone());
        }
        let next_revision = self
            .grant_revision
            .get()
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("direct grant revision overflow"))?;
        ensure!(
            self.observed.is_none()
                && self.session == candidate.session
                && self.placement == candidate.placement
                && self.part == candidate.part
                && candidate.observed.is_none()
                && candidate.grant_revision.get() == next_revision
                && candidate.issued_at.get() >= self.issued_at.get()
                && candidate.expires_at.get() > self.expires_at.get()
                && candidate.expires_at.get() - candidate.issued_at.get() <= 300,
            "direct grant original changed"
        );
        Ok(candidate.clone())
    }

    pub(crate) fn validate_report(&self, report: &DirectPartReport) -> Result<()> {
        ensure!(
            report.session == self.session
                && report.placement == self.placement
                && report.grant_id == self.grant_id
                && report.grant_revision == self.grant_revision
                && report.observed.part == self.part
                && valid_direct_etag(&report.observed.etag)
                && self
                    .observed
                    .as_ref()
                    .is_none_or(|value| value == &report.observed),
            "direct reported original part differs"
        );
        Ok(())
    }
}

/// Validates that a placement's reported parts match the submitted manifest
/// commitment before freezing `complete/v1`.
///
/// # Errors
///
/// Returns an error if any part is missing, unreported, out of order, or
/// hashes to a different manifest digest.
pub(crate) fn verify_manifest_matches(
    intent: &DirectUploadIntent,
    manifest: &DirectManifestCommitment,
    parts: &[PartRecord],
) -> Result<()> {
    let expected = intent.part_count()?;
    ensure!(
        manifest.part_count == expected && parts.len() == expected as usize,
        "direct journal manifest mismatch"
    );
    let mut hasher = DirectManifestHasher::new(intent, &manifest.placement)?;
    for (index, record) in parts.iter().enumerate() {
        let observed = record
            .observed
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("direct journal manifest mismatch"))?;
        ensure!(
            record.placement == manifest.placement
                && observed.part.part_number as usize == index + 1,
            "direct journal manifest mismatch"
        );
        hasher
            .push(observed)
            .map_err(|_| anyhow::anyhow!("direct journal manifest mismatch"))?;
    }
    let computed = hasher
        .finish()
        .map_err(|_| anyhow::anyhow!("direct journal manifest mismatch"))?;
    ensure!(
        computed == manifest.manifest_digest,
        "direct journal manifest mismatch"
    );
    Ok(())
}

pub(crate) fn digest<T: Serialize>(value: &T) -> Result<String> {
    let bytes = encode_direct_control(value)?;
    let mut hash = Sha256::new();
    hash.update(b"aos.direct-upload.broker-journal.v1\0");
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
    Ok(hex::encode(hash.finalize()))
}

/// Bounds a provider capability separately from its issuing control request.
///
/// UploadPart capabilities can outlive the foreground invocation. Their exact
/// horizons remain in the part journal and physical guard until closure.
///
/// # Errors
/// Returns an error when the admission or configured lifetime has expired.
pub(crate) fn grant_expiry(
    issued_at: u64,
    admission_expires_at: u64,
    maximum_lifetime: u64,
) -> Result<u64> {
    let expires_at = admission_expires_at.min(issued_at.saturating_add(maximum_lifetime));
    ensure!(expires_at > issued_at, "direct grant lifetime exhausted");
    Ok(expires_at)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_categories_never_include_unrecognized_error_values() {
        let error = anyhow::anyhow!("direct durable clock regressed").context("journal turn");
        assert_eq!(refusal_category(&error), "clock_regressed");

        let private_error = anyhow::anyhow!("provider https://example.test/?private=value");
        assert_eq!(refusal_category(&private_error), "other");
    }

    #[tokio::test]
    async fn queued_turn_observes_the_clock_after_acquiring_the_gate() {
        let gate = futures_util::lock::Mutex::new(());
        let held = gate.lock().await;
        let now = std::cell::Cell::new(100);
        let turn = acquire_turn(&gate, || Ok(now.get()), WireInteger::new(130));
        futures_util::pin_mut!(turn);

        assert!(futures_util::poll!(turn.as_mut()).is_pending());
        now.set(101);
        drop(held);
        let (_permit, observed) = turn.await.unwrap();

        assert_eq!(observed, 101);
    }

    #[tokio::test]
    async fn transport_expiring_while_queued_is_refused() {
        let gate = futures_util::lock::Mutex::new(());
        let held = gate.lock().await;
        let now = std::cell::Cell::new(100);
        let turn = acquire_turn(&gate, || Ok(now.get()), WireInteger::new(101));
        futures_util::pin_mut!(turn);

        assert!(futures_util::poll!(turn.as_mut()).is_pending());
        now.set(102);
        drop(held);

        assert!(turn.await.is_err());
    }

    #[test]
    fn provider_grants_cover_client_dispatch_without_extending_admission() {
        let issued_at = 1_790_000_000;
        let admission = crate::direct_guard::fixture::reservation("fixture", "object").admission;
        let session = DirectSessionRef {
            session_id: admission.session_id.clone(),
            logical_fingerprint: admission.logical_fingerprint.clone(),
        };
        let placement = admission.placements[0].public_ref("fixture").unwrap();
        let part = DirectPart {
            part_number: 1,
            offset: WireInteger::new(0),
            byte_size: admission.intent.byte_size,
            sha256: admission.intent.expected_sha256.clone(),
            checksum: DirectPartChecksum {
                algorithm: DirectChecksumAlgorithm::Sha256,
                value: admission.intent.expected_sha256.clone(),
            },
        };
        let grant = |expires_at| {
            let date = aos_hub_service::sigv4::amz_date_from_unix(issued_at as i64);
            let signed = aos_hub_service::sigv4::presign_direct_upload_part(
                &aos_hub_service::sigv4::PresignParams {
                    access_key: "fixture-access",
                    secret_key: "fixture-secret",
                    region: "auto",
                    service: "s3",
                    scheme: "https",
                    host: "provider.example",
                    path: "/bucket/private-object",
                    expires_secs: (expires_at - issued_at) as u32,
                    amz_date: &date,
                },
                "fixture-upload",
                &part,
                300,
            )
            .unwrap();
            DirectPartGrant {
                session_id: session.session_id.clone(),
                logical_fingerprint: session.logical_fingerprint.clone(),
                placement: placement.clone(),
                grant_id: "11".repeat(32),
                grant_revision: WireInteger::new(1),
                part: part.clone(),
                method: "PUT".into(),
                url: signed.url,
                required_headers: signed.required_headers,
                expires_at: WireInteger::new(expires_at),
            }
        };
        let validate = |grant: DirectPartGrant| {
            grant.validate_for(
                &session,
                &placement,
                &admission.intent,
                &part,
                issued_at + 10,
                30,
            )
        };
        let admission_deadline = issued_at + 3_600;
        let expires_at = grant_expiry(issued_at, admission_deadline, 300).unwrap();

        // The default client reserves ten seconds of skew plus thirty seconds
        // before dispatch. The old foreground-limited grant always failed this.
        assert!(validate(grant(issued_at + 30)).is_err());
        validate(grant(expires_at)).unwrap();
        assert_eq!(
            grant_expiry(issued_at, issued_at + 60, 300).unwrap(),
            issued_at + 60
        );
        assert_eq!(
            grant_expiry(issued_at, admission_deadline, 60).unwrap(),
            issued_at + 60
        );
        assert!(grant_expiry(issued_at, issued_at, 300).is_err());
        assert!(grant_expiry(issued_at, admission_deadline, 0).is_err());
        assert!(grant_expiry(u64::MAX, u64::MAX, 300).is_err());
    }

    #[test]
    fn old_script_probe_inspection_never_authorizes_an_effect() {
        let original = DirectHostedSdkProbeOriginal {
            run_id: "11".repeat(32),
            account_id: "account".into(),
            bucket_name: "bucket".into(),
            script_version: "old-script".into(),
            colo: "AAA".into(),
        };
        let allows = |phase| {
            sdk_probe_original_allows(
                &original,
                &original.run_id,
                "account",
                "bucket",
                "new-script",
                phase,
            )
        };

        assert!(allows("status"));
        for phase in ["start", "finish", "cleanup"] {
            assert!(!allows(phase));
        }
        assert!(!sdk_probe_original_allows(
            &original,
            &original.run_id,
            "other-account",
            "bucket",
            "new-script",
            "status"
        ));
        assert!(!sdk_probe_original_allows(
            &original,
            &original.run_id,
            "account",
            "other-bucket",
            "new-script",
            "status"
        ));
        assert!(!sdk_probe_original_allows(
            &original,
            "22",
            "account",
            "bucket",
            "new-script",
            "status"
        ));
    }

    #[test]
    fn eviction_and_elapsed_time_never_clear_an_unknown_mutation() {
        let original = Effect::new("11".repeat(32), &"create-exact-upload", false).unwrap();
        let (dispatched, _) = original.begin(&original, &"22".repeat(32)).unwrap();
        let persisted = serde_json::to_vec(&dispatched).unwrap();
        let restored: Effect = serde_json::from_slice(&persisted).unwrap();

        assert!(restored.begin(&original, &"33".repeat(32)).is_err());
        let terminal = serde_json::json!({"upload_id":"provider-original"});
        let acknowledged = restored.finish(&"22".repeat(32), terminal.clone()).unwrap();
        let (_, replay) = acknowledged.begin(&original, &"33".repeat(32)).unwrap();
        assert_eq!(replay, Some(terminal));
    }

    #[test]
    fn immutable_read_recovery_changes_attempt_without_changing_original() {
        let original = Effect::new("11".repeat(32), &"closed-incarnation", true).unwrap();
        let (first, _) = original.begin(&original, &"22".repeat(32)).unwrap();
        let (second, _) = first.begin(&original, &"33".repeat(32)).unwrap();

        assert_eq!(second.attempt_count, 2);
        assert!(
            second
                .finish(&"22".repeat(32), serde_json::json!({}))
                .is_err()
        );
        let changed = Effect::new("11".repeat(32), &"replacement-incarnation", true).unwrap();
        assert!(second.begin(&changed, &"44".repeat(32)).is_err());
    }

    #[test]
    fn turn_clock_clamps_small_isolate_regressions_and_rejects_large_ones() {
        assert_eq!(resolve_turn_clock(None, 1_000).unwrap(), (1_000, true));
        assert_eq!(
            resolve_turn_clock(Some(1_000), 1_000).unwrap(),
            (1_000, false)
        );
        assert_eq!(
            resolve_turn_clock(Some(1_000), 1_005).unwrap(),
            (1_005, true)
        );

        // Benign isolate clock jitter (1..=5s) clamps to the persisted floor.
        assert_eq!(
            resolve_turn_clock(Some(1_000), 999).unwrap(),
            (1_000, false)
        );
        assert_eq!(
            resolve_turn_clock(Some(1_000), 995).unwrap(),
            (1_000, false)
        );

        // Large regressions (> 5s) fail closed with the canonical refusal reason.
        let err = resolve_turn_clock(Some(1_000), 994).unwrap_err();
        assert_eq!(refusal_category(&err), "clock_regressed");
        assert!(resolve_turn_clock(Some(1_000), 900).is_err());
    }

    #[test]
    fn cleanup_alarm_policy_requires_settlement_and_zero_pending_effects() {
        assert_eq!(
            evaluate_cleanup_alarm(1_000, None, None, false, 0),
            CleanupAlarmAction::Ignore
        );

        // Abandoned unsettled session reschedules before deadline AND refuses
        // deletion after deadline until settled.
        let expires_at = 2_000;
        let abandoned_deadline = abandoned_cleanup_at(expires_at);
        assert_eq!(
            abandoned_deadline,
            expires_at + ABANDONED_CLEANUP_GRACE_SECONDS
        );
        assert_eq!(
            evaluate_cleanup_alarm(abandoned_deadline - 10, None, Some(expires_at), false, 0),
            CleanupAlarmAction::Reschedule { delay_seconds: 10 }
        );
        assert_eq!(
            evaluate_cleanup_alarm(abandoned_deadline, None, Some(expires_at), false, 0),
            CleanupAlarmAction::Reschedule {
                delay_seconds: CLEANUP_RETRY_DELAY_SECONDS
            }
        );

        // Terminal settlement schedules a 24h receipt-replay grace window.
        let settled_at = 1_500;
        let terminal_deadline = terminal_cleanup_at(settled_at);
        assert_eq!(
            terminal_deadline,
            settled_at + TERMINAL_REPLAY_GRACE_SECONDS
        );
        assert_eq!(
            evaluate_cleanup_alarm(
                terminal_deadline - 1,
                Some(terminal_deadline),
                Some(expires_at),
                true,
                0,
            ),
            CleanupAlarmAction::Reschedule { delay_seconds: 1 }
        );

        // Due + settled + pending effect MUST NOT delete (keeps effect fence).
        assert_eq!(
            evaluate_cleanup_alarm(
                terminal_deadline,
                Some(terminal_deadline),
                Some(expires_at),
                true,
                1,
            ),
            CleanupAlarmAction::Reschedule {
                delay_seconds: CLEANUP_RETRY_DELAY_SECONDS
            }
        );

        // Due + unsettled + zero pending effects MUST NOT delete.
        assert_eq!(
            evaluate_cleanup_alarm(
                terminal_deadline,
                Some(terminal_deadline),
                Some(expires_at),
                false,
                0,
            ),
            CleanupAlarmAction::Reschedule {
                delay_seconds: CLEANUP_RETRY_DELAY_SECONDS
            }
        );

        // Due + settled + zero pending effects deletes storage cleanly.
        assert_eq!(
            evaluate_cleanup_alarm(
                terminal_deadline,
                Some(terminal_deadline),
                Some(expires_at),
                true,
                0,
            ),
            CleanupAlarmAction::DeleteAll
        );
    }

    #[test]
    fn marker_ordering_guards_prevent_freeze_abort_and_settlement_conflicts() {
        // Freeze allowed only without abort/v1 or aborted settlement.
        check_freeze_allowed(false, None).unwrap();
        check_freeze_allowed(false, Some(JournalOutcome::Committed)).unwrap();
        let err = check_freeze_allowed(true, None).unwrap_err();
        assert_eq!(refusal_category(&err), "abort_retained");
        assert!(check_freeze_allowed(false, Some(JournalOutcome::Aborted)).is_err());

        // RetainAbort is allowed before commit (including abort-after-freeze
        // when settled == None) and forbidden once settled as committed.
        check_retain_abort_allowed(false, None).unwrap();
        check_retain_abort_allowed(false, Some(JournalOutcome::Aborted)).unwrap();
        check_retain_abort_allowed(true, None).unwrap();
        check_retain_abort_allowed(true, Some(JournalOutcome::Aborted)).unwrap();
        let err = check_retain_abort_allowed(true, Some(JournalOutcome::Committed)).unwrap_err();
        assert_eq!(refusal_category(&err), "complete_retained");
        assert!(check_retain_abort_allowed(false, Some(JournalOutcome::Committed)).is_err());

        // MarkSettled requires terminal marker (complete or abort), zero pending
        // mutations, and no conflicting existing settlement. Abort-after-freeze
        // settles as Aborted unless already settled as Committed.
        let err = resolve_settlement_outcome(false, false, 0, None).unwrap_err();
        assert_eq!(refusal_category(&err), "marker_missing");
        assert_eq!(
            resolve_settlement_outcome(true, true, 0, None).unwrap(),
            JournalOutcome::Aborted
        );
        let err =
            resolve_settlement_outcome(true, true, 0, Some(JournalOutcome::Committed)).unwrap_err();
        assert_eq!(refusal_category(&err), "outcome_changed");
        let err = resolve_settlement_outcome(true, false, 1, None).unwrap_err();
        assert_eq!(refusal_category(&err), "effect_busy");
        let err = resolve_settlement_outcome(false, true, 2, None).unwrap_err();
        assert_eq!(refusal_category(&err), "effect_busy");

        assert_eq!(
            resolve_settlement_outcome(true, false, 0, None).unwrap(),
            JournalOutcome::Committed
        );
        assert_eq!(
            resolve_settlement_outcome(false, true, 0, None).unwrap(),
            JournalOutcome::Aborted
        );
        // Exact replay of matching settlement succeeds; conflicting replay fails.
        assert_eq!(
            resolve_settlement_outcome(true, false, 0, Some(JournalOutcome::Committed)).unwrap(),
            JournalOutcome::Committed
        );
        let err =
            resolve_settlement_outcome(true, false, 0, Some(JournalOutcome::Aborted)).unwrap_err();
        assert_eq!(refusal_category(&err), "outcome_changed");
    }

    fn sample_complete() -> DirectCompleteRequest {
        DirectCompleteRequest {
            session: DirectSessionRef {
                session_id: "11".repeat(32),
                logical_fingerprint: "22".repeat(32),
            },
            operation_id: "33".repeat(32),
            expected_resource_version: WireInteger::new(1),
            manifests: Vec::new(),
        }
    }

    #[tokio::test]
    async fn settle_aborted_session_does_not_mark_settled_when_guard_release_fails() {
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        };

        let placements = vec![WireInteger::new(1), WireInteger::new(2)];
        let released = Arc::new(Mutex::new(Vec::new()));
        let marked = Arc::new(AtomicBool::new(false));
        let released_ref = Arc::clone(&released);
        let marked_ref = Arc::clone(&marked);

        let result = settle_aborted_session(
            &placements,
            || async { Ok(Some(sample_complete())) },
            move |placement_id, _complete| {
                let released = Arc::clone(&released_ref);
                async move {
                    if placement_id.get() == 2 {
                        anyhow::bail!("guard release failed");
                    }
                    released.lock().unwrap().push(placement_id.get());
                    Ok(())
                }
            },
            move || {
                let marked = Arc::clone(&marked_ref);
                async move {
                    marked.store(true, Ordering::SeqCst);
                    Ok(())
                }
            },
        )
        .await;

        assert!(result.is_err());
        assert_eq!(*released.lock().unwrap(), vec![1]);
        assert!(
            !marked.load(Ordering::SeqCst),
            "MarkSettled must not run when guard release fails"
        );
    }

    #[tokio::test]
    async fn settle_aborted_session_propagates_read_original_and_mark_settled_errors() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let placements = vec![WireInteger::new(1)];
        let marked = Arc::new(AtomicBool::new(false));
        let marked_ref = Arc::clone(&marked);

        let read_err = settle_aborted_session(
            &placements,
            || async { Err(anyhow::anyhow!("read original failed")) },
            |_placement_id, _complete| async { Ok(()) },
            move || {
                let marked = Arc::clone(&marked_ref);
                async move {
                    marked.store(true, Ordering::SeqCst);
                    Ok(())
                }
            },
        )
        .await;
        assert!(read_err.is_err());
        assert!(!marked.load(Ordering::SeqCst));

        let mark_err = settle_aborted_session(
            &placements,
            || async { Ok(None) },
            |_placement_id, _complete| async { Ok(()) },
            || async { Err(anyhow::anyhow!("mark settled failed")) },
        )
        .await;
        assert!(mark_err.is_err());
    }

    #[tokio::test]
    async fn settle_aborted_session_releases_all_placements_before_marking_settled() {
        use std::sync::{Arc, Mutex};

        let placements = vec![WireInteger::new(10), WireInteger::new(20)];
        let events = Arc::new(Mutex::new(Vec::new()));
        let events_rel = Arc::clone(&events);
        let events_mark = Arc::clone(&events);

        settle_aborted_session(
            &placements,
            || async { Ok(Some(sample_complete())) },
            move |placement_id, _complete| {
                let events = Arc::clone(&events_rel);
                async move {
                    events
                        .lock()
                        .unwrap()
                        .push(format!("release:{}", placement_id.get()));
                    Ok(())
                }
            },
            move || {
                let events = Arc::clone(&events_mark);
                async move {
                    events.lock().unwrap().push("mark_settled".into());
                    Ok(())
                }
            },
        )
        .await
        .unwrap();

        assert_eq!(
            *events.lock().unwrap(),
            vec!["release:10", "release:20", "mark_settled"]
        );
    }

    #[test]
    fn begin_guards_enforce_settled_side_closed_and_pending_busy() {
        let effect = Effect::new("11".repeat(32), &"close-stage", false).unwrap();
        let other = Effect::new("22".repeat(32), &"other-op", false).unwrap();
        let nonce_a = "aa".repeat(32);
        let nonce_b = "bb".repeat(32);

        // Fresh unsettled journal with no abort and no pending allows Begin.
        check_begin_allowed(
            None,
            false,
            None,
            &effect,
            &nonce_a,
            EffectSide::Completion,
            false,
        )
        .unwrap();

        // Already settled refuses non-terminal Begin.
        let err = check_begin_allowed(
            Some(JournalOutcome::Committed),
            false,
            None,
            &effect,
            &nonce_a,
            EffectSide::Completion,
            false,
        )
        .unwrap_err();
        assert_eq!(refusal_category(&err), "already_settled");

        // Settled journals permit exact same-side terminal receipt replay (e.g.
        // idempotent CompleteBatch retry replaying `cleanup-stage`) without
        // permitting non-terminal, cross-side, or lifecycle effects.
        check_begin_allowed(
            Some(JournalOutcome::Committed),
            false,
            None,
            &effect,
            &nonce_b,
            EffectSide::Completion,
            true,
        )
        .unwrap();
        check_begin_allowed(
            Some(JournalOutcome::Aborted),
            true,
            None,
            &effect,
            &nonce_b,
            EffectSide::Abort,
            true,
        )
        .unwrap();
        for (outcome, side, has_terminal) in [
            (JournalOutcome::Committed, EffectSide::Abort, true),
            (JournalOutcome::Committed, EffectSide::Lifecycle, true),
            (JournalOutcome::Aborted, EffectSide::Completion, true),
            (JournalOutcome::Aborted, EffectSide::Lifecycle, true),
            (JournalOutcome::Aborted, EffectSide::Abort, false),
        ] {
            let err = check_begin_allowed(
                Some(outcome),
                outcome == JournalOutcome::Aborted,
                None,
                &effect,
                &nonce_b,
                side,
                has_terminal,
            )
            .unwrap_err();
            assert_eq!(refusal_category(&err), "already_settled");
        }

        // Terminal replay via `Effect::begin_at` verifies exact intent parity
        // and returns the retained receipt without mutating the effect record.
        let (in_flight, first_terminal) = effect.begin_at(&effect, &nonce_a, Some(100)).unwrap();
        assert!(first_terminal.is_none());
        let disposition = serde_json::json!({ "kind": "deleted", "placement_id": "1" });
        let settled_effect = in_flight.finish(&nonce_a, disposition.clone()).unwrap();
        let (replayed_effect, replayed_terminal) = settled_effect
            .begin_at(&effect, &nonce_b, Some(200))
            .unwrap();
        assert_eq!(replayed_effect.operation_id, settled_effect.operation_id);
        assert_eq!(replayed_effect.intent_digest, settled_effect.intent_digest);
        assert_eq!(replayed_effect.attempt_count, settled_effect.attempt_count);
        assert!(replayed_effect.pending_attempt.is_none());
        assert_eq!(replayed_effect.terminal, Some(disposition.clone()));
        assert_eq!(replayed_terminal, Some(disposition));
        let tampered = Effect::new("11".repeat(32), &"different-intent", false).unwrap();
        assert!(
            settled_effect
                .begin_at(&tampered, &nonce_b, Some(200))
                .is_err()
        );

        // Retained abort closes Lifecycle and Completion sides, while permitting Abort side.
        let err = check_begin_allowed(
            None,
            true,
            None,
            &effect,
            &nonce_a,
            EffectSide::Completion,
            false,
        )
        .unwrap_err();
        assert_eq!(refusal_category(&err), "side_closed");
        assert!(
            check_begin_allowed(
                None,
                true,
                None,
                &effect,
                &nonce_a,
                EffectSide::Lifecycle,
                false
            )
            .is_err()
        );
        check_begin_allowed(
            None,
            true,
            None,
            &effect,
            &nonce_a,
            EffectSide::Abort,
            false,
        )
        .unwrap();

        // Active pending mutation fences any different operation or different nonce,
        // while allowing the exact idempotent (operation_id, nonce) attempt or terminal replay.
        let active = PendingMutation {
            operation_id: effect.operation_id.clone(),
            nonce: nonce_a.clone(),
            dispatched_at: Some(1_000),
        };
        let err = check_begin_allowed(
            None,
            false,
            Some(&active),
            &other,
            &nonce_b,
            EffectSide::Completion,
            false,
        )
        .unwrap_err();
        assert_eq!(refusal_category(&err), "effect_busy");
        assert!(
            check_begin_allowed(
                None,
                false,
                Some(&active),
                &effect,
                &nonce_b,
                EffectSide::Completion,
                false,
            )
            .is_err()
        );
        check_begin_allowed(
            None,
            false,
            Some(&active),
            &effect,
            &nonce_a,
            EffectSide::Completion,
            false,
        )
        .unwrap();
        check_begin_allowed(
            None,
            false,
            Some(&active),
            &effect,
            &nonce_b,
            EffectSide::Completion,
            true,
        )
        .unwrap();
    }

    #[test]
    fn verify_manifest_matches_rejects_missing_unreported_or_tampered_parts() {
        let admission = crate::direct_guard::fixture::reservation("fixture", "object").admission;
        let placement_ref = admission.placements[0].public_ref("fixture").unwrap();
        let part = DirectPart {
            part_number: 1,
            offset: WireInteger::new(0),
            byte_size: admission.intent.byte_size,
            sha256: admission.intent.expected_sha256.clone(),
            checksum: DirectPartChecksum {
                algorithm: DirectChecksumAlgorithm::Sha256,
                value: admission.intent.expected_sha256.clone(),
            },
        };
        let observed = DirectManifestPart {
            part: part.clone(),
            etag: "\"part-1-etag\"".into(),
        };
        let manifest = DirectManifestCommitment {
            placement: placement_ref.clone(),
            manifest_digest: canonical_manifest_digest(
                &admission.intent,
                &placement_ref,
                std::slice::from_ref(&observed),
            )
            .unwrap(),
            part_count: 1,
        };
        let record = PartRecord {
            session: DirectSessionRef {
                session_id: admission.session_id.clone(),
                logical_fingerprint: admission.logical_fingerprint.clone(),
            },
            placement: placement_ref,
            grant_id: "11".repeat(32),
            grant_revision: WireInteger::new(1),
            part,
            issued_at: WireInteger::new(100),
            expires_at: WireInteger::new(400),
            observed: Some(observed),
        };

        // Matching reported parts pass.
        verify_manifest_matches(&admission.intent, &manifest, std::slice::from_ref(&record))
            .unwrap();

        // Missing part fails.
        let err = verify_manifest_matches(&admission.intent, &manifest, &[]).unwrap_err();
        assert_eq!(refusal_category(&err), "manifest_mismatch");

        // Unreported part fails.
        let mut unreported = record.clone();
        unreported.observed = None;
        assert!(verify_manifest_matches(&admission.intent, &manifest, &[unreported]).is_err());

        // Tampered manifest digest fails.
        let mut tampered = manifest;
        tampered.manifest_digest = "ff".repeat(32);
        let err = verify_manifest_matches(&admission.intent, &tampered, &[record]).unwrap_err();
        assert_eq!(refusal_category(&err), "manifest_mismatch");
    }

    #[test]
    fn part_record_register_next_allows_monotonic_expiry_refresh_and_rejects_mutations() {
        let admission = crate::direct_guard::fixture::reservation("fixture", "object").admission;
        let placement_ref = admission.placements[0].public_ref("fixture").unwrap();
        let part = DirectPart {
            part_number: 1,
            offset: WireInteger::new(0),
            byte_size: admission.intent.byte_size,
            sha256: admission.intent.expected_sha256.clone(),
            checksum: DirectPartChecksum {
                algorithm: DirectChecksumAlgorithm::Sha256,
                value: admission.intent.expected_sha256.clone(),
            },
        };
        let original = PartRecord {
            session: DirectSessionRef {
                session_id: admission.session_id.clone(),
                logical_fingerprint: admission.logical_fingerprint.clone(),
            },
            placement: placement_ref,
            grant_id: "11".repeat(32),
            grant_revision: WireInteger::new(1),
            part: part.clone(),
            issued_at: WireInteger::new(1_000),
            expires_at: WireInteger::new(1_300),
            observed: None,
        };

        // Exact idempotent replay succeeds.
        assert_eq!(original.register_next(&original).unwrap(), original);

        // Monotonic refresh extending expiry within 300s succeeds.
        let mut refreshed = original.clone();
        refreshed.grant_id = "22".repeat(32);
        refreshed.grant_revision = WireInteger::new(2);
        refreshed.issued_at = WireInteger::new(1_305);
        refreshed.expires_at = WireInteger::new(1_605);
        assert_eq!(original.register_next(&refreshed).unwrap(), refreshed);

        // Skipping revision fails.
        let mut skipped = refreshed.clone();
        skipped.grant_revision = WireInteger::new(3);
        assert!(original.register_next(&skipped).is_err());

        // Refresh window > 300s fails.
        let mut too_long = refreshed.clone();
        too_long.expires_at = WireInteger::new(1_606);
        assert!(original.register_next(&too_long).is_err());

        // Refresh after part report is already observed fails.
        let mut reported = original.clone();
        reported.observed = Some(DirectManifestPart {
            part,
            etag: "\"etag\"".into(),
        });
        assert!(reported.register_next(&refreshed).is_err());
    }

    #[tokio::test]
    async fn committed_session_deletes_staging_before_mark_settled_and_verifies_dispositions() {
        use std::sync::{Arc, Mutex};

        let admission = crate::direct_guard::fixture::reservation("fixture", "object").admission;
        let placement_id = admission.placements[0].placement_id;

        // MarkSettled must reject missing or deferred staging disposition on DeploymentR2.
        let err = check_committed_staging_dispositions(&admission, &[None]).unwrap_err();
        assert_eq!(refusal_category(&err), "staging_uncleaned");
        assert!(
            check_committed_staging_dispositions(
                &admission,
                &[Some(StagingDisposition::LifecycleDeferred { placement_id })],
            )
            .is_err()
        );
        check_committed_staging_dispositions(
            &admission,
            &[Some(StagingDisposition::Deleted { placement_id })],
        )
        .unwrap();
        check_committed_staging_dispositions(
            &admission,
            &[Some(StagingDisposition::AlreadyAbsent { placement_id })],
        )
        .unwrap();

        // settle_committed_session orders guard ack -> staging delete -> mark_settled.
        let events = Arc::new(Mutex::new(Vec::new()));
        let e_ack = Arc::clone(&events);
        let e_clean = Arc::clone(&events);
        let e_mark = Arc::clone(&events);
        settle_committed_session(
            &[placement_id],
            move || async move {
                e_ack.lock().unwrap().push("ack_guards".to_string());
                Ok(())
            },
            move |pid| {
                let e_clean = Arc::clone(&e_clean);
                async move {
                    e_clean
                        .lock()
                        .unwrap()
                        .push(format!("delete_stage:{}", pid.get()));
                    Ok(StagingDisposition::Deleted { placement_id: pid })
                }
            },
            move || async move {
                e_mark.lock().unwrap().push("mark_settled".to_string());
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            vec!["ack_guards", "delete_stage:1", "mark_settled"]
        );

        // If staging deletion fails, MarkSettled MUST NOT run.
        let marked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let marked_ref = Arc::clone(&marked);
        let err = settle_committed_session(
            &[placement_id],
            || async { Ok(()) },
            |_pid| async { anyhow::bail!("R2 delete failed") },
            move || async move {
                marked_ref.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
        )
        .await;
        assert!(err.is_err());
        assert!(!marked.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn up18_register_freeze_and_reap_fence_unknown_create_stage() {
        let create_id = "aa".repeat(32);
        let nonce = "bb".repeat(32);
        let base = Effect::new(create_id.clone(), &"create-stage", false).unwrap();
        let (pending, _) = base.begin_at(&base, &nonce, Some(1_000)).unwrap();
        let settled = pending
            .finish(&nonce, serde_json::json!({"upload_id": "up-1"}))
            .unwrap();

        // Missing or pending create-stage blocks Register and Freeze.
        assert_eq!(
            refusal_category(&check_register_allowed(None, false, false, None).unwrap_err()),
            "create_stage_unknown"
        );
        assert_eq!(
            refusal_category(
                &check_register_allowed(None, false, false, Some(&pending)).unwrap_err()
            ),
            "create_stage_unknown"
        );
        assert!(check_freeze_create_stages_settled(&[Some(&pending)]).is_err());

        // Settled create-stage permits Register and Freeze.
        check_register_allowed(None, false, false, Some(&settled)).unwrap();
        check_freeze_create_stages_settled(&[Some(&settled)]).unwrap();

        // Unknown create-stage fences reaping until arrival window elapses.
        let mut inspection = CreateStageInspection {
            placement_id: WireInteger::new(1),
            operation_id: create_id.clone(),
            pending_nonce: Some(nonce.clone()),
            dispatched_at: Some(1_000),
            has_terminal: false,
            journal_now: 1_000 + CREATE_STAGE_SETTLEMENT_WAIT_SECONDS - 1,
        };
        assert_eq!(
            evaluate_create_stage_fence(&inspection),
            CreateStageFenceDecision::Fenced {
                retry_after_unix: Some(1_000 + CREATE_STAGE_SETTLEMENT_WAIT_SECONDS),
            }
        );

        // Legacy pending without dispatch mark fails closed indefinitely.
        let mut legacy = inspection.clone();
        legacy.dispatched_at = None;
        assert_eq!(
            evaluate_create_stage_fence(&legacy),
            CreateStageFenceDecision::Fenced {
                retry_after_unix: None,
            }
        );

        // Once the arrival window elapses, absence check may settle the create.
        inspection.journal_now = 1_000 + CREATE_STAGE_SETTLEMENT_WAIT_SECONDS;
        assert_eq!(
            evaluate_create_stage_fence(&inspection),
            CreateStageFenceDecision::WindowElapsedNeedsAbsenceCheck {
                operation_id: create_id,
                nonce,
            }
        );
    }

    #[test]
    fn up19_staging_wait_leak_recording_and_sweep_spares_live_sessions() {
        let admission = crate::direct_guard::fixture::reservation("fixture", "object").admission;
        let placement_id = admission.placements[0].placement_id;

        assert_eq!(staging_close_safe_at(None), 0);
        assert_eq!(
            staging_close_safe_at(Some(2_000)),
            2_000 + STAGING_SETTLEMENT_BUFFER_SECONDS
        );

        // LeakRecorded satisfies DeploymentR2 committed staging disposition (`UP-8`/`UP-19`).
        check_committed_staging_dispositions(
            &admission,
            &[Some(StagingDisposition::LeakRecorded {
                placement_id,
                leaked_bytes: admission.intent.byte_size,
                safe_sweep_at: WireInteger::new(2_070),
            })],
        )
        .unwrap();

        let leak = StagingLeakRecord {
            placement_id,
            staging_key: ".aos-direct-upload/deployment/s1".into(),
            upload_id: None,
            leaked_bytes: admission.intent.byte_size,
            recorded_at: WireInteger::new(2_000),
            safe_sweep_at: WireInteger::new(2_070),
            reason: "staging_delete_failed".into(),
            swept_at: None,
        };

        // Sweep MUST spare live (unsettled) sessions and respect safe_sweep_at.
        assert_eq!(
            refusal_category(&check_sweep_allowed(None, &leak, 3_000).unwrap_err()),
            "leak_sweep_live"
        );
        assert_eq!(
            refusal_category(
                &check_sweep_allowed(Some(JournalOutcome::Aborted), &leak, 2_069).unwrap_err()
            ),
            "leak_sweep_wait"
        );
        check_sweep_allowed(Some(JournalOutcome::Aborted), &leak, 2_070).unwrap();

        // Cleanup alarm MUST NOT delete DO storage while unswept leaks exist.
        assert_eq!(
            evaluate_cleanup_alarm_with_leaks(5_000, Some(3_000), Some(1_000), true, 0, 1),
            CleanupAlarmAction::Reschedule {
                delay_seconds: CLEANUP_RETRY_DELAY_SECONDS
            }
        );
        assert_eq!(
            evaluate_cleanup_alarm_with_leaks(5_000, Some(3_000), Some(1_000), true, 0, 0),
            CleanupAlarmAction::DeleteAll
        );
    }

    #[test]
    fn abort_side_effect_recovers_previously_failed_pending_attempt_without_wedging() {
        let abort_effect = Effect::new("33".repeat(32), &"abort-stage-intent", false).unwrap();
        let nonce_1 = "aa".repeat(32);
        let nonce_2 = "bb".repeat(32);

        // First abort attempt starts and fails before Finish (leaving `pending_attempt = Some(nonce_1)`).
        let (pending_after_fail, terminal) = abort_effect
            .begin_for_side_at(&abort_effect, &nonce_1, Some(100), true)
            .unwrap();
        assert!(terminal.is_none());
        assert_eq!(
            pending_after_fail.pending_attempt.as_deref(),
            Some(nonce_1.as_str())
        );

        let active = PendingMutation {
            operation_id: abort_effect.operation_id.clone(),
            nonce: nonce_1.clone(),
            dispatched_at: Some(100),
        };

        // Completion side still fails closed on a pending mutation with a different nonce.
        assert_eq!(
            refusal_category(
                &check_begin_allowed(
                    None,
                    false,
                    Some(&active),
                    &abort_effect,
                    &nonce_2,
                    EffectSide::Completion,
                    false,
                )
                .unwrap_err()
            ),
            "effect_busy"
        );
        assert!(
            pending_after_fail
                .begin_at(&abort_effect, &nonce_2, Some(110))
                .is_err()
        );

        // Abort side with `abort/v1` retained CAN recover the failed pending
        // `abort-stage` attempt with a fresh nonce and settle cleanly.
        check_begin_allowed(
            None,
            true,
            Some(&active),
            &abort_effect,
            &nonce_2,
            EffectSide::Abort,
            false,
        )
        .unwrap();
        let (retried, terminal) = pending_after_fail
            .begin_for_side_at(&abort_effect, &nonce_2, Some(110), true)
            .unwrap();
        assert!(terminal.is_none());
        assert_eq!(retried.pending_attempt.as_deref(), Some(nonce_2.as_str()));
        assert_eq!(retried.attempt_count, 2);
        let finished = retried
            .finish(&nonce_2, serde_json::json!({ "provider_closed": true }))
            .unwrap();
        assert!(finished.pending_attempt.is_none());
        assert!(finished.terminal.is_some());
    }

    #[test]
    fn decode_closed_stage_terminal_accepts_bare_managed_receipt_and_tagged_receipts() {
        let receipt = DirectHostedSdkObjectReceipt {
            version: "r2-version-1".into(),
            etag: "\"etag-1\"".into(),
            byte_size: WireInteger::new(4096),
        };

        // Exact format stored by `verification::close_checked_with_signal`.
        let bare = serde_json::to_value(&receipt).unwrap();
        assert!(
            decode_closed_stage_terminal(bare).unwrap()
                == DecodedClosedStage::Managed {
                    object: receipt.clone()
                }
        );

        // Tagged `ClosedStage::Managed` format remains accepted as well.
        let tagged = serde_json::json!({
            "kind": "managed",
            "object": receipt,
        });
        assert!(
            decode_closed_stage_terminal(tagged).unwrap()
                == DecodedClosedStage::Managed { object: receipt }
        );

        // Malformed terminal JSON fails closed with a classified refusal category.
        let err = match decode_closed_stage_terminal(serde_json::json!({ "unexpected": true })) {
            Ok(_) => panic!("malformed close receipt must fail"),
            Err(error) => error,
        };
        assert_eq!(refusal_category(&err), "close_receipt_malformed");
    }
}
