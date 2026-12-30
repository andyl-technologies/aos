//! Per-object expiry/abort rotation recovery and fail-closed custody tests.

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt as _;

use super::*;
use crate::direct_upload::{SqliteDirectCheckpoints, direct_attempt_operation_id};

/// Scriptable control plane for testing terminal `Aborted`, unreaped `Expired`,
/// `BlockedUnknown`, and `Denied` responses alongside healthy sibling objects.
struct RecoveryControl {
    placements: Vec<DirectPlacementRef>,
    inner: Control,
    /// `client_operation_id`s whose `BeginBatch` returns `DirectSessionState::Aborted`.
    abort_on_begin: Mutex<BTreeSet<String>>,
    /// `client_operation_id`s whose `BeginBatch` returns `DirectItemErrorCode::Expired`.
    expire_on_begin: Mutex<BTreeSet<String>>,
    /// `session_id`s whose `GrantPartsBatch` returns `DirectItemErrorCode::Expired`.
    expire_on_grant: Mutex<BTreeSet<String>>,
    /// `session_id`s whose `GrantPartsBatch` grants the first requested item and
    /// returns `DirectItemErrorCode::Expired` for the second item of the same session.
    expire_second_grant_for_session: Mutex<BTreeSet<String>>,
    /// `session_id`s whose `CompleteBatch` returns `DirectSessionState::Aborted`.
    abort_on_complete: Mutex<BTreeSet<String>>,
    /// `session_id`s whose `Abort` returns `BlockedUnknown` instead of `Aborted`.
    unknown_on_abort: Mutex<BTreeSet<String>>,
    /// `client_operation_id`s whose `BeginBatch` returns `DirectItemErrorCode::Denied`.
    deny_on_begin: Mutex<BTreeSet<String>>,
    /// If true, every `BeginBatch` returns `Aborted` (to test max-rotation cap).
    always_abort_begin: Mutex<bool>,
}

impl RecoveryControl {
    fn new(placements: Vec<DirectPlacementRef>) -> Self {
        Self {
            inner: Control::new(placements.clone()),
            placements,
            abort_on_begin: Mutex::new(BTreeSet::new()),
            expire_on_begin: Mutex::new(BTreeSet::new()),
            expire_on_grant: Mutex::new(BTreeSet::new()),
            expire_second_grant_for_session: Mutex::new(BTreeSet::new()),
            abort_on_complete: Mutex::new(BTreeSet::new()),
            unknown_on_abort: Mutex::new(BTreeSet::new()),
            deny_on_begin: Mutex::new(BTreeSet::new()),
            always_abort_begin: Mutex::new(false),
        }
    }

    fn seed_session(
        &self,
        intent: &DirectUploadIntent,
        state: DirectSessionState,
    ) -> DirectSessionStatus {
        let status = DirectSessionStatus {
            session: DirectSessionRef {
                session_id: format!("session-{}", intent.client_operation_id),
                logical_fingerprint: intent.fingerprint().unwrap(),
            },
            resource_version: WireInteger::new(1),
            intent: intent.clone(),
            placements: self.placements.clone(),
            state,
            parts: Vec::new(),
            next_cursor: None,
            outstanding_grants: false,
        };
        self.inner
            .state
            .lock()
            .unwrap()
            .sessions
            .insert(intent.client_operation_id.clone(), status.clone());
        status
    }
}

#[async_trait]
impl DirectUploadControl for RecoveryControl {
    async fn execute(
        &self,
        request: &DirectUploadRequest,
    ) -> Result<DirectUploadResponse, DirectClientError> {
        match request {
            DirectUploadRequest::BeginBatch(batch) => {
                let mut response = DirectUploadResponse {
                    operation_id: batch.operation_id.clone(),
                    sessions: Vec::new(),
                    grants: Vec::new(),
                    errors: Vec::new(),
                };
                self.inner
                    .state
                    .lock()
                    .unwrap()
                    .controls
                    .push(request.clone());
                let always_abort = *self.always_abort_begin.lock().unwrap();
                for intent in &batch.items {
                    if self
                        .deny_on_begin
                        .lock()
                        .unwrap()
                        .contains(&intent.client_operation_id)
                    {
                        response.errors.push(DirectItemError {
                            item_id: intent.client_operation_id.clone(),
                            code: DirectItemErrorCode::Denied,
                        });
                        continue;
                    }
                    if self
                        .expire_on_begin
                        .lock()
                        .unwrap()
                        .contains(&intent.client_operation_id)
                    {
                        response.errors.push(DirectItemError {
                            item_id: intent.client_operation_id.clone(),
                            code: DirectItemErrorCode::Expired,
                        });
                        continue;
                    }
                    let force_abort = always_abort
                        || self
                            .abort_on_begin
                            .lock()
                            .unwrap()
                            .contains(&intent.client_operation_id);
                    let mut state = self.inner.state.lock().unwrap();
                    let status = state
                        .sessions
                        .entry(intent.client_operation_id.clone())
                        .or_insert_with(|| DirectSessionStatus {
                            session: DirectSessionRef {
                                session_id: format!("session-{}", intent.client_operation_id),
                                logical_fingerprint: intent.fingerprint().unwrap(),
                            },
                            resource_version: WireInteger::new(1),
                            intent: intent.clone(),
                            placements: self.placements.clone(),
                            state: if force_abort {
                                DirectSessionState::Aborted
                            } else {
                                DirectSessionState::Active
                            },
                            parts: Vec::new(),
                            next_cursor: None,
                            outstanding_grants: false,
                        });
                    if force_abort {
                        status.state = DirectSessionState::Aborted;
                    }
                    response.sessions.push(status.clone());
                }
                Ok(response)
            }
            DirectUploadRequest::GrantPartsBatch(batch) => {
                let expired = self.expire_on_grant.lock().unwrap().clone();
                let partial = self.expire_second_grant_for_session.lock().unwrap().clone();
                if !batch.items.iter().any(|item| {
                    expired.contains(&item.session.session_id)
                        || partial.contains(&item.session.session_id)
                }) {
                    return self.inner.execute(request).await;
                }
                self.inner
                    .state
                    .lock()
                    .unwrap()
                    .controls
                    .push(request.clone());
                let mut response = DirectUploadResponse {
                    operation_id: batch.operation_id.clone(),
                    sessions: Vec::new(),
                    grants: Vec::new(),
                    errors: Vec::new(),
                };
                let mut seen_for_partial = BTreeSet::new();
                for item in &batch.items {
                    let is_second_partial = partial.contains(&item.session.session_id)
                        && !seen_for_partial.insert(item.session.session_id.clone());
                    if expired.contains(&item.session.session_id) || is_second_partial {
                        response.errors.push(DirectItemError {
                            item_id: item.operation_id.clone(),
                            code: DirectItemErrorCode::Expired,
                        });
                        continue;
                    }
                    let mut state = self.inner.state.lock().unwrap();
                    let grant = state
                        .grants
                        .entry(item.operation_id.clone())
                        .or_insert_with(|| DirectPartGrant {
                            session_id: item.session.session_id.clone(),
                            logical_fingerprint: item.session.logical_fingerprint.clone(),
                            placement: item.placement.clone(),
                            grant_id: item.operation_id.clone(),
                            grant_revision: WireInteger::new(1),
                            part: item.part.clone(),
                            method: "PUT".into(),
                            url: "https://provider.invalid/stage?X-Amz-Signature=bearer-canary"
                                .into(),
                            required_headers: Vec::new(),
                            expires_at: WireInteger::new(1),
                        });
                    response.grants.push(grant.clone());
                }
                Ok(response)
            }
            DirectUploadRequest::CompleteBatch(batch) => {
                let aborted = self.abort_on_complete.lock().unwrap().clone();
                if !batch
                    .items
                    .iter()
                    .any(|item| aborted.contains(&item.session.session_id))
                {
                    return self.inner.execute(request).await;
                }
                self.inner
                    .state
                    .lock()
                    .unwrap()
                    .controls
                    .push(request.clone());
                let mut response = DirectUploadResponse {
                    operation_id: batch.operation_id.clone(),
                    sessions: Vec::new(),
                    grants: Vec::new(),
                    errors: Vec::new(),
                };
                let mut state = self.inner.state.lock().unwrap();
                for item in &batch.items {
                    let key = item.session.session_id.strip_prefix("session-").unwrap();
                    let status = state.sessions.get_mut(key).unwrap();
                    if aborted.contains(&item.session.session_id) {
                        status.state = DirectSessionState::Aborted;
                        status.resource_version =
                            WireInteger::new(status.resource_version.get() + 1);
                    } else {
                        status.state = DirectSessionState::StagedVerified;
                        status.resource_version =
                            WireInteger::new(status.resource_version.get() + 1);
                    }
                    response.sessions.push(status.clone());
                }
                Ok(response)
            }
            DirectUploadRequest::Abort(batch) => {
                self.inner
                    .state
                    .lock()
                    .unwrap()
                    .controls
                    .push(request.clone());
                let unknown = self.unknown_on_abort.lock().unwrap().clone();
                let mut state = self.inner.state.lock().unwrap();
                let mut response = DirectUploadResponse {
                    operation_id: batch.operation_id.clone(),
                    sessions: Vec::new(),
                    grants: Vec::new(),
                    errors: Vec::new(),
                };
                for item in &batch.items {
                    let key = item.session.session_id.strip_prefix("session-").unwrap();
                    let status = state.sessions.get_mut(key).unwrap();
                    status.resource_version = WireInteger::new(status.resource_version.get() + 1);
                    status.state = if unknown.contains(&item.session.session_id) {
                        DirectSessionState::BlockedUnknown
                    } else {
                        DirectSessionState::Aborted
                    };
                    response.sessions.push(status.clone());
                }
                Ok(response)
            }
            _ => self.inner.execute(request).await,
        }
    }
}

async fn open_sqlite_store() -> (tempfile::TempDir, SqliteDirectCheckpoints) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("direct.sqlite");
    let store = SqliteDirectCheckpoints::open(&path, &"a1".repeat(32), true)
        .await
        .unwrap();
    (dir, store)
}

#[tokio::test]
async fn aborted_session_rotates_only_expired_object_preserving_committed_sibling_and_lineage() {
    let (_dir, store) = open_sqlite_store().await;
    let destinations = placements(1);
    let source = objects(2, b"sibling-and-aborted-body", &destinations, 0).await;
    let control = RecoveryControl::new(destinations);
    let provider = Provider::default();

    // Object 0 is already Committed; Object 1 was reaped to terminal Aborted.
    let committed_sibling = control.seed_session(&source[0].intent, DirectSessionState::Committed);
    let aborted_original = control.seed_session(&source[1].intent, DirectSessionState::Aborted);
    control
        .abort_on_begin
        .lock()
        .unwrap()
        .insert(source[1].intent.client_operation_id.clone());

    let result = upload_direct_batch(&control, &store, &provider, source.clone())
        .await
        .unwrap();

    assert_eq!(result.len(), 2);
    // Sibling 0 stayed Committed with zero provider uploads and unchanged operation ID.
    assert_eq!(result[0].session, committed_sibling.session);
    assert_eq!(result[0].state, DirectSessionState::Committed);

    // Object 1 rotated to generation 1, uploaded once, and staged cleanly.
    let expected_gen1_op =
        direct_attempt_operation_id(&source[1].intent.client_operation_id, 1).unwrap();
    assert_eq!(result[1].intent.client_operation_id, expected_gen1_op);
    assert_ne!(result[1].session, aborted_original.session);
    assert_eq!(result[1].state, DirectSessionState::StagedVerified);
    assert_eq!(provider.attempts.load(Ordering::SeqCst), 1);

    // Attempt lineage preserves generation 0's aborted session and resolves
    // future resumes directly to generation 1.
    let lineage = store
        .attempt_lineage(&source[1].intent.client_operation_id)
        .await
        .unwrap()
        .expect("rotated object must record attempt lineage");
    assert_eq!(lineage.active_generation, 1);
    assert_eq!(lineage.aborted_attempts.len(), 1);
    assert_eq!(lineage.aborted_attempts[0].generation, 0);
    assert_eq!(
        lineage.aborted_attempts[0].session,
        aborted_original.session
    );

    let resolved = store
        .active_attempt_intent(&source[1].intent)
        .await
        .unwrap();
    assert_eq!(resolved.client_operation_id, expected_gen1_op);
    assert!(
        store
            .attempt_lineage(&source[0].intent.client_operation_id)
            .await
            .unwrap()
            .is_none()
    );

    // Mutated source hash or target fails closed on active_attempt_intent.
    let mut mutated_sha = source[1].intent.clone();
    mutated_sha.expected_sha256 = "ff".repeat(32);
    assert_eq!(
        store.active_attempt_intent(&mutated_sha).await.unwrap_err(),
        DirectClientError::Checkpoint
    );
    let mut mutated_target = source[1].intent.clone();
    mutated_target.target = DirectUploadTarget::CacheObject {
        cache_id: "cache-1".into(),
        path: "nar/mutated.nar".into(),
    };
    assert_eq!(
        store
            .active_attempt_intent(&mutated_target)
            .await
            .unwrap_err(),
        DirectClientError::Checkpoint
    );
}

#[tokio::test]
async fn unreaped_expired_begin_and_grant_confirm_abort_and_rotate_only_expired_object() {
    let (_dir, store) = open_sqlite_store().await;
    let destinations = placements(1);
    let source = objects(2, b"unreaped-expired-body", &destinations, 0).await;
    let control = RecoveryControl::new(destinations);
    let provider = Provider::default();

    // Simulate a previous interrupted run where Object 0 was admitted and paused
    // before freeze, and now its upload window expired before the reaper ran.
    let expired_gen0 = control.seed_session(&source[0].intent, DirectSessionState::Active);
    store.admit_intent(&source[0].intent).await.unwrap();
    store.admit_session(&expired_gen0).await.unwrap();
    control
        .expire_on_begin
        .lock()
        .unwrap()
        .insert(source[0].intent.client_operation_id.clone());

    // Object 1 is already admitted and expires mid-batch on GrantPartsBatch.
    let grant_expired_gen0 = control.seed_session(&source[1].intent, DirectSessionState::Active);
    control
        .expire_on_grant
        .lock()
        .unwrap()
        .insert(grant_expired_gen0.session.session_id.clone());

    let result = upload_direct_batch(&control, &store, &provider, source.clone())
        .await
        .unwrap();

    assert_eq!(result.len(), 2);
    for (idx, status) in result.iter().enumerate() {
        let expected_op =
            direct_attempt_operation_id(&source[idx].intent.client_operation_id, 1).unwrap();
        assert_eq!(status.intent.client_operation_id, expected_op);
        assert_eq!(status.state, DirectSessionState::StagedVerified);
    }
    // Both expired gen-0 sessions were explicitly aborted before rotating.
    let aborts: Vec<_> = control
        .inner
        .state
        .lock()
        .unwrap()
        .controls
        .iter()
        .filter_map(|req| match req {
            DirectUploadRequest::Abort(batch) => Some(batch.items[0].session.session_id.clone()),
            _ => None,
        })
        .collect();
    assert!(aborts.contains(&expired_gen0.session.session_id));
    assert!(aborts.contains(&grant_expired_gen0.session.session_id));
}

#[tokio::test]
async fn completion_page_skips_superseded_aborted_completion_while_preserving_lineage() {
    let (_dir, store) = open_sqlite_store().await;
    let destinations = placements(1);
    let source = objects(2, b"complete-aborted-body", &destinations, 0).await;
    let control = RecoveryControl::new(destinations);
    let provider = Provider::default();

    // Object 1 returns terminal Aborted at CompleteBatch (after local complete
    // row was already durably admitted for gen 0), while Object 0 succeeds.
    let gen0_session_id = format!("session-{}", source[1].intent.client_operation_id);
    control
        .abort_on_complete
        .lock()
        .unwrap()
        .insert(gen0_session_id.clone());

    let result = upload_direct_batch(&control, &store, &provider, source.clone())
        .await
        .unwrap();
    assert_eq!(result.len(), 2);
    assert_eq!(result[0].state, DirectSessionState::StagedVerified);
    assert_eq!(result[1].state, DirectSessionState::StagedVerified);
    assert_ne!(result[1].session.session_id, gen0_session_id);

    // The gen-0 complete row is preserved in SQLite for lineage, yet
    // `completion_page` skips the superseded gen-0 session and returns ONLY the
    // active completions (Object 0 gen-0 + Object 1 gen-1).
    let page = store.completion_page(None, 16).await.unwrap();
    assert!(page.next_after.is_none());
    let returned_sessions: BTreeSet<String> = page
        .items
        .iter()
        .map(|item| item.request.session.session_id.clone())
        .collect();
    assert_eq!(returned_sessions.len(), 2);
    assert!(returned_sessions.contains(&result[0].session.session_id));
    assert!(returned_sessions.contains(&result[1].session.session_id));
    assert!(!returned_sessions.contains(&gen0_session_id));
}

#[tokio::test]
async fn rotation_fails_closed_on_blocked_unknown_denied_and_max_rotation_limit() {
    let destinations = placements(1);

    // 1. BlockedUnknown on Abort refuses rotation and returns Blocked.
    {
        let (_dir, store) = open_sqlite_store().await;
        let source = objects(1, b"blocked-abort-body", &destinations, 0).await;
        let control = RecoveryControl::new(destinations.clone());
        let provider = Provider::default();
        let gen0 = control.seed_session(&source[0].intent, DirectSessionState::Active);
        store.admit_intent(&source[0].intent).await.unwrap();
        store.admit_session(&gen0).await.unwrap();
        control
            .expire_on_begin
            .lock()
            .unwrap()
            .insert(source[0].intent.client_operation_id.clone());
        control
            .unknown_on_abort
            .lock()
            .unwrap()
            .insert(gen0.session.session_id.clone());

        assert_eq!(
            upload_direct_batch(&control, &store, &provider, source.clone())
                .await
                .unwrap_err(),
            DirectClientError::Blocked
        );
        assert!(
            store
                .attempt_lineage(&source[0].intent.client_operation_id)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(provider.attempts.load(Ordering::SeqCst), 0);
    }

    // 2. Denied refuses immediately without rotating.
    {
        let (_dir, store) = open_sqlite_store().await;
        let source = objects(1, b"denied-body", &destinations, 0).await;
        let control = RecoveryControl::new(destinations.clone());
        let provider = Provider::default();
        control
            .deny_on_begin
            .lock()
            .unwrap()
            .insert(source[0].intent.client_operation_id.clone());

        assert_eq!(
            upload_direct_batch(&control, &store, &provider, source.clone())
                .await
                .unwrap_err(),
            DirectClientError::Denied
        );
        assert!(
            store
                .attempt_lineage(&source[0].intent.client_operation_id)
                .await
                .unwrap()
                .is_none()
        );
    }

    // 3. Persistent Aborted from a misconfigured server stops after max 1 rotation.
    {
        let (_dir, store) = open_sqlite_store().await;
        let source = objects(1, b"always-aborted-body", &destinations, 0).await;
        let control = RecoveryControl::new(destinations.clone());
        let provider = Provider::default();
        *control.always_abort_begin.lock().unwrap() = true;

        assert_eq!(
            upload_direct_batch(&control, &store, &provider, source.clone())
                .await
                .unwrap_err(),
            DirectClientError::Blocked
        );
        let lineage = store
            .attempt_lineage(&source[0].intent.client_operation_id)
            .await
            .unwrap()
            .expect("single allowed rotation must be recorded before failing closed");
        assert_eq!(lineage.active_generation, 1);
        assert_eq!(provider.attempts.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn partial_mid_batch_grant_expiry_drains_same_session_grants_and_rotates_cleanly() {
    let (_dir, store) = open_sqlite_store().await;
    // Two placements on one object produce two DirectGrantPartRequests for the
    // same `work_index` in one `GrantPartsBatch`. Returning a valid grant for
    // placement 1 and `Expired` for placement 2 simulates mid-batch expiry.
    let destinations = placements(2);
    let source = objects(1, b"partial-grant-expiry-body", &destinations, 0).await;
    let control = RecoveryControl::new(destinations);
    let provider = Provider::default();

    let gen0_session_id = format!("session-{}", source[0].intent.client_operation_id);
    control
        .expire_second_grant_for_session
        .lock()
        .unwrap()
        .insert(gen0_session_id.clone());

    let statuses = upload_direct_batch(&control, &store, &provider, source.clone())
        .await
        .expect("partial mid-batch grant expiry must rotate instead of failing with Invalid");
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].state, DirectSessionState::StagedVerified);

    let expected_gen1_op =
        direct_attempt_operation_id(&source[0].intent.client_operation_id, 1).unwrap();
    assert_eq!(statuses[0].intent.client_operation_id, expected_gen1_op);

    let lineage = store
        .attempt_lineage(&source[0].intent.client_operation_id)
        .await
        .unwrap()
        .expect("rotated attempt lineage must be persisted");
    assert_eq!(lineage.active_generation, 1);
    assert_eq!(lineage.aborted_attempts.len(), 1);
    assert_eq!(
        lineage.aborted_attempts[0].session.session_id,
        gen0_session_id
    );
    // Only gen 1's 2 placements should have been uploaded to provider (gen 0's
    // partial grant was validated and drained without dispatching provider I/O).
    assert_eq!(provider.attempts.load(Ordering::SeqCst), 2);
}
