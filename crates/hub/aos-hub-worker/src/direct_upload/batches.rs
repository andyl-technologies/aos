//! Bounded independent item scheduling with stable public response ordering.
//!
//! Every future owns one item through its dependent effects. Completion order
//! can differ from request order; failures remain values and do not cancel
//! neighboring work that may already have dispatched a provider effect.

use std::future::Future;
use std::time::Duration;

use aos_hub_db::direct_upload::DirectItemError;
use aos_hub_db::direct_upload::DirectItemErrorCode;
use aos_hub_db::direct_upload::DirectSessionState;
use aos_hub_db::direct_upload::DirectSessionStatus;
use aos_hub_db::direct_upload::DirectUploadAdmission;
use aos_hub_db::direct_upload::DirectUploadLogicalReply;
use aos_hub_db::direct_upload::DirectUploadResponse;

use futures_util::{StreamExt as _, stream};

/// Upper bound on concurrent per-item DO/provider chains inside one foreground
/// Worker request (`BeginBatch`, `CompleteBatch`, `StatusBatch`, part batches,
/// and `Abort`).
///
/// `HUB_DIRECT_VERIFY_MAX_PARALLEL_OBJECTS` and
/// `HUB_DIRECT_UPLOAD_MAX_PROVIDER_REQUESTS` size horizontal Cloudflare Queue
/// verification and deployment-wide provider capacity (e.g. `32`). Clients
/// overlap up to 8 batches concurrently, so bounding per-request foreground
/// fanout separately prevents a single 32-item batch from multiplying into 256
/// simultaneous DO/R2 writes and triggering transient 503s.
pub(super) const MAX_FOREGROUND_ITEM_FANOUT: usize = 8;

/// Backoff delays (milliseconds) between bounded retries of strictly idempotent
/// Durable Object journal calls after transient transport or 502/503/504 errors.
pub(super) const TRANSIENT_JOURNAL_RETRY_DELAYS_MS: &[u64] = &[50, 150];

/// Caps a configured runtime parallelism bound to the per-request foreground
/// fanout ceiling while retaining at least one active slot.
pub(super) fn foreground_parallelism(configured: usize) -> usize {
    configured.clamp(1, MAX_FOREGROUND_ITEM_FANOUT)
}

/// Returns whether a session state is terminal and must never trigger Worker
/// staging side effects (`Operation::Admit` or `create-stage`).
pub(super) fn is_terminal_session_state(state: DirectSessionState) -> bool {
    matches!(
        state,
        DirectSessionState::Committed | DirectSessionState::Aborted
    )
}

/// Returns whether a Durable Object HTTP status represents transient
/// infrastructure overload rather than a deterministic journal refusal (`409`).
pub(super) fn is_transient_journal_status(status: u16) -> bool {
    matches!(status, 502 | 503 | 504)
}

/// Outcome of one Durable Object journal call attempt.
pub(super) enum JournalAttempt<T> {
    /// Completed successfully with a parsed reply.
    Ok(T),
    /// Failed with a transient infrastructure/transport error eligible for retry
    /// when the operation is strictly idempotent.
    Transient(anyhow::Error),
    /// Failed deterministically (such as a `409` journal refusal) and must not retry.
    Fatal(anyhow::Error),
}

/// Executes a Durable Object journal call with bounded retry on transient
/// infrastructure errors when `allow_retry` is `true`.
///
/// Only strictly idempotent operations (`Admit`, same-nonce `Begin`, and pure
/// reads) may set `allow_retry = true`. Deterministic `409` refusals always
/// stop on the first attempt without sleeping.
pub(super) async fn retry_transient_journal_call<T, Attempt, AttemptFut, Sleep, SleepFut>(
    allow_retry: bool,
    mut attempt: Attempt,
    mut sleep: Sleep,
) -> anyhow::Result<T>
where
    Attempt: FnMut() -> AttemptFut,
    AttemptFut: Future<Output = JournalAttempt<T>>,
    Sleep: FnMut(Duration) -> SleepFut,
    SleepFut: Future<Output = ()>,
{
    let delays = if allow_retry {
        TRANSIENT_JOURNAL_RETRY_DELAYS_MS
    } else {
        &[]
    };

    for delay_ms in delays {
        match attempt().await {
            JournalAttempt::Ok(value) => return Ok(value),
            JournalAttempt::Fatal(error) => return Err(error),
            JournalAttempt::Transient(_) => {
                sleep(Duration::from_millis(*delay_ms)).await;
            }
        }
    }

    match attempt().await {
        JournalAttempt::Ok(value) => Ok(value),
        JournalAttempt::Transient(error) | JournalAttempt::Fatal(error) => Err(error),
    }
}

/// Runs bounded Worker staging effects for a `BeginBatch` logical reply.
///
/// Preserves Native's authoritative session statuses and logical errors, and
/// invokes `begin_item` only for non-terminal admissions. Even if Native
/// included an admission for a `Committed` or `Aborted` session, staging is
/// skipped so settled Durable Objects and R2 staging keys are never touched on
/// idempotent replay.
pub(super) async fn execute_begin_admissions<'a, F, Fut>(
    reply: &'a DirectUploadLogicalReply,
    maximum: usize,
    response: &mut DirectUploadResponse,
    begin_item: F,
) where
    F: Fn(&'a DirectUploadAdmission, DirectSessionState) -> Fut,
    Fut: Future<Output = anyhow::Result<DirectSessionState>>,
{
    response.sessions = reply.sessions.clone();
    response.errors = reply.errors.clone();

    let begin_item = &begin_item;
    let outcomes = bounded(
        reply.admissions.iter().filter_map(|admission| {
            let status = reply.sessions.iter().find(|status| {
                status.intent.client_operation_id == admission.intent.client_operation_id
            });
            // Defensively skip terminal sessions even if Native returned an
            // admission snapshot; their Durable Object may already be settled.
            if status.is_some_and(|status| is_terminal_session_state(status.state)) {
                return None;
            }
            let state = status.map(|status| status.state);
            Some(async move {
                let result = match state {
                    Some(state) => begin_item(admission, state).await,
                    None => Err(anyhow::anyhow!("direct creation status absent")),
                };
                (&admission.intent.client_operation_id, result)
            })
        }),
        maximum,
    )
    .await;

    for (identity, result) in outcomes {
        match result {
            Ok(state) => {
                if let Some(status) = response
                    .sessions
                    .iter_mut()
                    .find(|status| status.intent.client_operation_id == *identity)
                {
                    status.state = state;
                }
            }
            Err(error) => response.errors.push(item_error(identity, &error)),
        }
    }
}

pub(super) async fn bounded<I, T>(items: I, maximum: usize) -> Vec<T>
where
    I: IntoIterator,
    I::Item: Future<Output = T>,
{
    let mut results = stream::iter(
        items
            .into_iter()
            .enumerate()
            .map(|(index, future)| async move { (index, future.await) }),
    )
    .buffer_unordered(maximum.max(1))
    .collect::<Vec<_>>()
    .await;

    results.sort_by_key(|(index, _)| *index);
    results.into_iter().map(|(_, value)| value).collect()
}

pub(super) fn merge_status(response: &mut DirectUploadResponse, status: DirectSessionStatus) {
    if let Some(existing) = response
        .sessions
        .iter_mut()
        .find(|existing| existing.session == status.session)
    {
        *existing = status;
    } else {
        response.sessions.push(status);
    }
}

/// Projects physical readiness only after every required creation is acknowledged.
///
/// Native retains logical `Creating` while the Worker owns provider receipts.
/// Later lifecycle states remain authoritative even when creation is historical.
pub(super) fn created_state(
    state: DirectSessionState,
    creation: anyhow::Result<()>,
) -> anyhow::Result<DirectSessionState> {
    creation?;
    Ok(if state == DirectSessionState::Creating {
        DirectSessionState::Active
    } else {
        state
    })
}

/// Projects state after an independently acknowledged durable freeze.
///
/// Callers must prove the exact freeze succeeded before using this projection.
/// Later Native states remain authoritative, including blocked outcomes.
pub(super) fn frozen_state(state: DirectSessionState) -> DirectSessionState {
    if matches!(
        state,
        DirectSessionState::Creating | DirectSessionState::Active
    ) {
        DirectSessionState::Freezing
    } else {
        state
    }
}

pub(super) fn merge_reply(response: &mut DirectUploadResponse, reply: DirectUploadLogicalReply) {
    for status in reply.sessions {
        merge_status(response, status);
    }
    response.errors.extend(reply.errors);
}

/// Builds a part-operation reply without exposing Native's session snapshots.
pub(super) fn part_response(
    operation_id: String,
    reply: &DirectUploadLogicalReply,
) -> DirectUploadResponse {
    DirectUploadResponse {
        operation_id,
        sessions: Vec::new(),
        grants: Vec::new(),
        errors: reply.errors.clone(),
    }
}

/// Marks a physical guard refusal whose retained provider effect is unknown.
///
/// The guard crosses a Durable Object boundary and returns only a fixed reason
/// label. This marker keeps that classification through any added context, so
/// the public item reports `BlockedUnknown` instead of a retryable refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnknownEffectRefusal;

impl std::fmt::Display for UnknownEffectRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("direct physical guard effect remains unknown")
    }
}

impl std::error::Error for UnknownEffectRefusal {}

pub(super) fn item_error(identity: &str, error: &anyhow::Error) -> DirectItemError {
    let blocked = error
        .chain()
        .any(|cause| cause.is::<UnknownEffectRefusal>());
    let code = if blocked || error.to_string().contains("unknown") {
        DirectItemErrorCode::BlockedUnknown
    } else {
        DirectItemErrorCode::Unavailable
    };
    DirectItemError {
        item_id: identity.into(),
        code,
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
        task::Poll,
    };

    use super::bounded;

    #[test]
    fn part_operations_return_grants_or_refusals_without_logical_session_pages() {
        use aos_hub_db::direct_upload::*;

        let admission = crate::direct_guard::fixture::reservation(
            "fixture-deployment",
            ".aos-direct-guard-fixture/part-response",
        )
        .admission;
        let status = DirectSessionStatus {
            session: DirectSessionRef {
                session_id: admission.session_id.clone(),
                logical_fingerprint: admission.logical_fingerprint.clone(),
            },
            resource_version: WireInteger::new(1),
            intent: admission.intent.clone(),
            placements: admission
                .placements
                .iter()
                .map(|placement| placement.public_ref("fixture-deployment").unwrap())
                .collect(),
            state: DirectSessionState::Creating,
            parts: Vec::new(),
            next_cursor: None,
            outstanding_grants: true,
        };
        status.validate().unwrap();
        let logical = DirectUploadLogicalReply {
            admissions: vec![admission],
            sessions: vec![status],
            session_summaries: Vec::new(),
            authorizations: Vec::new(),
            baseline_permissions: Vec::new(),
            errors: vec![DirectItemError {
                item_id: "declined-part".into(),
                code: DirectItemErrorCode::BlockedUnknown,
            }],
        };

        let response = super::part_response("12".repeat(32), &logical);

        response.validate().unwrap();
        assert!(response.sessions.is_empty());
        assert!(response.grants.is_empty());
        assert_eq!(response.errors, logical.errors);
        let wire = serde_json::to_string(&response).unwrap();
        assert!(!wire.contains("intent"));
        assert!(!wire.contains("admissions"));
    }

    #[test]
    fn frozen_projection_preserves_later_authoritative_states() {
        use aos_hub_db::direct_upload::DirectSessionState::*;

        for state in [Creating, Active] {
            assert_eq!(super::frozen_state(state), Freezing);
        }
        for state in [
            Freezing,
            CompletingStaging,
            StagedVerified,
            Promoting,
            Committed,
            Aborting,
            Aborted,
            BlockedUnknown,
            CleanupPending,
        ] {
            assert_eq!(super::frozen_state(state), state);
        }
    }

    #[test]
    fn acknowledged_creation_activates_only_the_initial_logical_state() {
        use aos_hub_db::direct_upload::DirectSessionState::*;

        assert_eq!(super::created_state(Creating, Ok(())).unwrap(), Active);
        for state in [
            Active,
            Freezing,
            CompletingStaging,
            StagedVerified,
            Promoting,
            Committed,
            Aborting,
            Aborted,
            BlockedUnknown,
            CleanupPending,
        ] {
            assert_eq!(super::created_state(state, Ok(())).unwrap(), state);
        }

        for message in ["creation refused", "creation outcome unknown"] {
            let result = super::created_state(Creating, Err(anyhow::anyhow!(message)));
            assert_eq!(result.unwrap_err().to_string(), message);
        }
    }

    #[tokio::test]
    async fn bounds_inflight_items_and_retains_out_of_order_failures() {
        let inflight = Rc::new(Cell::new(0));
        let peak = Rc::new(Cell::new(0));
        let completed = Rc::new(RefCell::new(Vec::new()));
        let outputs = bounded(
            (0..7).map(|index| {
                let inflight = Rc::clone(&inflight);
                let peak = Rc::clone(&peak);
                let completed = Rc::clone(&completed);

                async move {
                    inflight.set(inflight.get() + 1);
                    peak.set(peak.get().max(inflight.get()));
                    let mut remaining = if index == 0 { 12 } else { 1 };
                    futures_util::future::poll_fn(|context| {
                        if remaining == 0 {
                            return Poll::Ready(());
                        }

                        remaining -= 1;
                        context.waker().wake_by_ref();
                        Poll::Pending
                    })
                    .await;

                    completed.borrow_mut().push(index);
                    inflight.set(inflight.get() - 1);
                    if index == 3 { Err(index) } else { Ok(index) }
                }
            }),
            3,
        )
        .await;

        assert_eq!(peak.get(), 3);
        assert_eq!(inflight.get(), 0);
        assert_ne!(*completed.borrow(), (0..7).collect::<Vec<_>>());
        assert_eq!(
            outputs,
            vec![Ok(0), Ok(1), Ok(2), Err(3), Ok(4), Ok(5), Ok(6)]
        );
    }

    #[test]
    fn guard_unknown_refusal_stays_blocked_through_added_context() {
        use aos_hub_db::direct_upload::DirectItemErrorCode;

        let refused = anyhow::Error::new(super::UnknownEffectRefusal)
            .context("direct physical reservation refused");
        let transient = anyhow::anyhow!("direct physical reservation refused");

        assert_eq!(
            super::item_error("item", &refused).code,
            DirectItemErrorCode::BlockedUnknown
        );
        assert_eq!(
            super::item_error("item", &transient).code,
            DirectItemErrorCode::Unavailable
        );
    }

    fn fixture_session_pair(
        index: usize,
        state: aos_hub_db::direct_upload::DirectSessionState,
    ) -> (
        aos_hub_db::direct_upload::DirectUploadAdmission,
        aos_hub_db::direct_upload::DirectSessionStatus,
    ) {
        use aos_hub_db::direct_upload::*;

        let mut admission = crate::direct_guard::fixture::reservation(
            "fixture-deployment",
            &format!(".aos-direct-guard-fixture/begin-batch-{index}"),
        )
        .admission;
        admission.session_id = format!("{index:064x}");
        admission.intent.client_operation_id = format!("{:064x}", index + 1);
        admission.logical_fingerprint = admission.fingerprint("fixture-deployment").unwrap();
        let status = DirectSessionStatus {
            session: DirectSessionRef {
                session_id: admission.session_id.clone(),
                logical_fingerprint: admission.logical_fingerprint.clone(),
            },
            resource_version: WireInteger::new(if state == DirectSessionState::Creating {
                1
            } else {
                4
            }),
            intent: admission.intent.clone(),
            placements: admission
                .placements
                .iter()
                .map(|placement| placement.public_ref("fixture-deployment").unwrap())
                .collect(),
            state,
            parts: Vec::new(),
            next_cursor: None,
            outstanding_grants: state == DirectSessionState::Creating,
        };
        (admission, status)
    }

    #[tokio::test]
    async fn begin_batch_skips_terminal_committed_and_aborted_sessions_without_effects_or_errors() {
        use aos_hub_db::direct_upload::*;

        let (committed_admission, committed_status) =
            fixture_session_pair(0, DirectSessionState::Committed);
        let (aborted_admission, aborted_status) =
            fixture_session_pair(1, DirectSessionState::Aborted);
        let (creating_admission, creating_status) =
            fixture_session_pair(2, DirectSessionState::Creating);

        // 1. Defensive Worker guard: even if Native still includes admissions
        //    for Committed/Aborted sessions, BeginBatch must never touch DO/R2.
        let defensive_reply = DirectUploadLogicalReply {
            admissions: vec![
                committed_admission.clone(),
                aborted_admission.clone(),
                creating_admission.clone(),
            ],
            sessions: vec![
                committed_status.clone(),
                aborted_status.clone(),
                creating_status.clone(),
            ],
            session_summaries: Vec::new(),
            authorizations: Vec::new(),
            baseline_permissions: Vec::new(),
            errors: Vec::new(),
        };
        let mut response = DirectUploadResponse {
            operation_id: "aa".repeat(32),
            sessions: Vec::new(),
            grants: Vec::new(),
            errors: Vec::new(),
        };
        let touched = Rc::new(RefCell::new(Vec::new()));
        super::execute_begin_admissions(&defensive_reply, 8, &mut response, |admission, state| {
            let touched = Rc::clone(&touched);
            async move {
                // Borrow `admission` across an `.await` point so host tests
                // exercise the explicit `'a` lifetime contract used by wasm32.
                tokio::task::yield_now().await;
                touched.borrow_mut().push(admission.session_id.clone());
                assert_eq!(state, DirectSessionState::Creating);
                super::created_state(state, Ok(()))
            }
        })
        .await;

        response.validate().unwrap();
        assert!(response.errors.is_empty());
        assert_eq!(
            *touched.borrow(),
            vec![creating_admission.session_id.clone()]
        );
        assert_eq!(response.sessions.len(), 3);
        assert_eq!(response.sessions[0].state, DirectSessionState::Committed);
        assert_eq!(response.sessions[1].state, DirectSessionState::Aborted);
        assert_eq!(response.sessions[2].state, DirectSessionState::Active);

        // 2. Normal fixed-Native reply: terminal admissions are omitted and
        //    only the Creating session runs staging effects.
        let trimmed_reply = DirectUploadLogicalReply {
            admissions: vec![creating_admission.clone()],
            sessions: vec![committed_status, aborted_status, creating_status],
            session_summaries: Vec::new(),
            authorizations: Vec::new(),
            baseline_permissions: Vec::new(),
            errors: Vec::new(),
        };
        let mut trimmed_response = DirectUploadResponse {
            operation_id: "bb".repeat(32),
            sessions: Vec::new(),
            grants: Vec::new(),
            errors: Vec::new(),
        };
        let trimmed_touched = Rc::new(RefCell::new(Vec::new()));
        super::execute_begin_admissions(
            &trimmed_reply,
            8,
            &mut trimmed_response,
            |admission, state| {
                let touched = Rc::clone(&trimmed_touched);
                async move {
                    tokio::task::yield_now().await;
                    touched.borrow_mut().push(admission.session_id.clone());
                    super::created_state(state, Ok(()))
                }
            },
        )
        .await;

        trimmed_response.validate().unwrap();
        assert!(trimmed_response.errors.is_empty());
        assert_eq!(
            *trimmed_touched.borrow(),
            vec![creating_admission.session_id]
        );
        assert_eq!(
            trimmed_response.sessions[0].state,
            DirectSessionState::Committed
        );
        assert_eq!(
            trimmed_response.sessions[1].state,
            DirectSessionState::Aborted
        );
        assert_eq!(
            trimmed_response.sessions[2].state,
            DirectSessionState::Active
        );

        // 3. Fail-closed missing-status branch: an admission without a matching
        //    session status never invokes `begin_item` and records `Unavailable`.
        let (orphan_admission, _) = fixture_session_pair(3, DirectSessionState::Creating);
        let orphan_reply = DirectUploadLogicalReply {
            admissions: vec![orphan_admission.clone()],
            sessions: Vec::new(),
            session_summaries: Vec::new(),
            authorizations: Vec::new(),
            baseline_permissions: Vec::new(),
            errors: Vec::new(),
        };
        let mut orphan_response = DirectUploadResponse {
            operation_id: "dd".repeat(32),
            sessions: Vec::new(),
            grants: Vec::new(),
            errors: Vec::new(),
        };
        let orphan_touched = Rc::new(Cell::new(0usize));
        super::execute_begin_admissions(
            &orphan_reply,
            8,
            &mut orphan_response,
            |_admission, state| {
                let touched = Rc::clone(&orphan_touched);
                async move {
                    touched.set(touched.get() + 1);
                    super::created_state(state, Ok(()))
                }
            },
        )
        .await;

        orphan_response.validate().unwrap();
        assert_eq!(orphan_touched.get(), 0);
        assert!(orphan_response.sessions.is_empty());
        assert_eq!(
            orphan_response.errors,
            vec![DirectItemError {
                item_id: orphan_admission.intent.client_operation_id,
                code: DirectItemErrorCode::Unavailable,
            }]
        );
    }

    #[tokio::test]
    async fn foreground_parallelism_caps_per_request_fanout_below_queue_capacity() {
        use aos_hub_db::direct_upload::*;

        assert_eq!(super::foreground_parallelism(32), 8);
        assert_eq!(super::foreground_parallelism(16), 8);
        assert_eq!(super::foreground_parallelism(8), 8);
        assert_eq!(super::foreground_parallelism(4), 4);
        assert_eq!(super::foreground_parallelism(0), 1);

        let mut admissions = Vec::new();
        let mut sessions = Vec::new();
        for index in 0..32 {
            let (admission, status) = fixture_session_pair(index, DirectSessionState::Creating);
            admissions.push(admission);
            sessions.push(status);
        }
        let reply = DirectUploadLogicalReply {
            admissions,
            sessions,
            session_summaries: Vec::new(),
            authorizations: Vec::new(),
            baseline_permissions: Vec::new(),
            errors: Vec::new(),
        };
        let mut response = DirectUploadResponse {
            operation_id: "cc".repeat(32),
            sessions: Vec::new(),
            grants: Vec::new(),
            errors: Vec::new(),
        };
        let inflight = Rc::new(Cell::new(0usize));
        let peak = Rc::new(Cell::new(0usize));

        super::execute_begin_admissions(
            &reply,
            super::foreground_parallelism(32),
            &mut response,
            |_admission, state| {
                let inflight = Rc::clone(&inflight);
                let peak = Rc::clone(&peak);
                async move {
                    inflight.set(inflight.get() + 1);
                    peak.set(peak.get().max(inflight.get()));
                    let mut remaining = 3usize;
                    futures_util::future::poll_fn(|context| {
                        if remaining == 0 {
                            return Poll::Ready(());
                        }
                        remaining -= 1;
                        context.waker().wake_by_ref();
                        Poll::Pending
                    })
                    .await;
                    inflight.set(inflight.get() - 1);
                    super::created_state(state, Ok(()))
                }
            },
        )
        .await;

        assert_eq!(peak.get(), super::MAX_FOREGROUND_ITEM_FANOUT);
        assert_eq!(inflight.get(), 0);
        assert!(response.errors.is_empty());
        assert_eq!(response.sessions.len(), 32);
        assert!(
            response
                .sessions
                .iter()
                .all(|status| status.state == DirectSessionState::Active)
        );
    }

    #[tokio::test]
    async fn transient_journal_retry_recovers_from_503_and_never_retries_409_refusals() {
        use std::time::Duration;

        // 1. Transient 503s recover within the bounded retry budget for idempotent ops.
        let attempts = Rc::new(Cell::new(0usize));
        let slept = Rc::new(RefCell::new(Vec::new()));
        let attempts_ref = Rc::clone(&attempts);
        let slept_ref = Rc::clone(&slept);
        let value = super::retry_transient_journal_call(
            true,
            move || {
                let current = attempts_ref.get() + 1;
                attempts_ref.set(current);
                async move {
                    if current < 3 {
                        super::JournalAttempt::Transient(anyhow::anyhow!(
                            "direct original journal temporarily unavailable"
                        ))
                    } else {
                        super::JournalAttempt::Ok("acknowledged")
                    }
                }
            },
            move |delay| {
                slept_ref.borrow_mut().push(delay);
                async {}
            },
        )
        .await
        .unwrap();
        assert_eq!(value, "acknowledged");
        assert_eq!(attempts.get(), 3);
        assert_eq!(
            *slept.borrow(),
            vec![Duration::from_millis(50), Duration::from_millis(150)]
        );

        // 2. Deterministic 409 journal refusals never retry even when allow_retry is true.
        let fatal_attempts = Rc::new(Cell::new(0usize));
        let fatal_slept = Rc::new(Cell::new(0usize));
        let fatal_attempts_ref = Rc::clone(&fatal_attempts);
        let fatal_slept_ref = Rc::clone(&fatal_slept);
        let err = super::retry_transient_journal_call::<(), _, _, _, _>(
            true,
            move || {
                fatal_attempts_ref.set(fatal_attempts_ref.get() + 1);
                async {
                    super::JournalAttempt::Fatal(anyhow::anyhow!("direct original journal refused"))
                }
            },
            move |_| {
                fatal_slept_ref.set(fatal_slept_ref.get() + 1);
                async {}
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_string(), "direct original journal refused");
        assert_eq!(fatal_attempts.get(), 1);
        assert_eq!(fatal_slept.get(), 0);

        // 3. Non-idempotent operations never retry transient errors.
        let single_attempts = Rc::new(Cell::new(0usize));
        let single_attempts_ref = Rc::clone(&single_attempts);
        let err = super::retry_transient_journal_call::<(), _, _, _, _>(
            false,
            move || {
                single_attempts_ref.set(single_attempts_ref.get() + 1);
                async {
                    super::JournalAttempt::Transient(anyhow::anyhow!(
                        "direct original journal temporarily unavailable"
                    ))
                }
            },
            |_| async {},
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "direct original journal temporarily unavailable"
        );
        assert_eq!(single_attempts.get(), 1);

        assert!(super::is_transient_journal_status(502));
        assert!(super::is_transient_journal_status(503));
        assert!(super::is_transient_journal_status(504));
        assert!(!super::is_transient_journal_status(409));
        assert!(!super::is_transient_journal_status(200));
    }
}
