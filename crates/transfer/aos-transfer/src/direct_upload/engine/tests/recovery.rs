//! Durable checkpoint resume, lost-reply recovery, and SQLite wave-commit tests.

use super::*;

#[tokio::test]
async fn lost_report_reply_restarts_from_exact_private_receipts_without_more_bytes() {
    let destinations = placements(1);
    let source = objects(3, b"retained-body", &destinations, 0).await;
    let control = Control::new(destinations);
    control.state.lock().unwrap().fail_reports = 3;
    let store = Store::default();
    let provider = Provider::default();

    assert_eq!(
        upload_direct_batch(&control, &store, &provider, source.clone())
            .await
            .unwrap_err(),
        DirectClientError::ControlUnavailable
    );
    let before = provider.attempts.load(Ordering::SeqCst);
    let result = upload_direct_batch(&control, &store, &provider, source)
        .await
        .unwrap();

    assert_eq!(result.len(), 3);
    assert_eq!(provider.attempts.load(Ordering::SeqCst), before);
    let reports: Vec<_> = control
        .state
        .lock()
        .unwrap()
        .controls
        .iter()
        .filter_map(|request| match request {
            DirectUploadRequest::ReportPartsBatch(batch) => Some(batch.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(reports.len(), 4);
    assert!(reports.windows(2).all(|pair| pair[0] == pair[1]));
}

#[tokio::test]
async fn lost_part_reply_replays_grant_but_expiry_refresh_advances_durable_ordinal() {
    for expired in [false, true] {
        let destinations = placements(1);
        let source = objects(1, b"same-original-bytes", &destinations, 0).await;
        let control = Control::new(destinations);
        let store = Store::default();
        let provider = Provider::default();
        if expired {
            provider.deny_first.store(1, Ordering::SeqCst);
        } else {
            provider.unavailable_first.store(1, Ordering::SeqCst);
        }

        upload_direct_batch(&control, &store, &provider, source)
            .await
            .unwrap();

        let grants: Vec<_> = control
            .state
            .lock()
            .unwrap()
            .controls
            .iter()
            .filter_map(|request| match request {
                DirectUploadRequest::GrantPartsBatch(batch) => Some(batch.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(grants.len(), 2);
        assert_eq!(grants[0].items[0].part, grants[1].items[0].part);
        assert_eq!(
            grants[0].items[0].operation_id == grants[1].items[0].operation_id,
            !expired
        );
        assert_eq!(
            store
                .0
                .lock()
                .unwrap()
                .attempts
                .values()
                .copied()
                .collect::<Vec<_>>(),
            vec![u64::from(expired)]
        );
    }
}

#[tokio::test]
async fn changed_declarations_unknown_controls_and_corrupt_receipts_fail_without_fallback() {
    let destinations = placements(1);
    let source = objects(1, b"retained-body", &destinations, 0).await;
    let control = Control::new(destinations.clone());
    let store = Store::default();
    let provider = Provider::default();
    store.admit_intent(&source[0].intent).await.unwrap();
    let mut changed = source.clone();
    changed[0].intent.target = DirectUploadTarget::CacheObject {
        cache_id: "foreign".into(),
        path: "other.nar".into(),
    };
    assert_eq!(
        upload_direct_batch(&control, &store, &provider, changed)
            .await
            .unwrap_err(),
        DirectClientError::Invalid
    );
    assert!(control.state.lock().unwrap().controls.is_empty());
    control.state.lock().unwrap().blocked_begin = true;
    assert_eq!(
        upload_direct_batch(&control, &store, &provider, source)
            .await
            .unwrap_err(),
        DirectClientError::Blocked
    );
    assert_eq!(provider.attempts.load(Ordering::SeqCst), 0);
    assert!(
        control
            .state
            .lock()
            .unwrap()
            .controls
            .iter()
            .all(|request| matches!(request, DirectUploadRequest::BeginBatch(_)))
    );
    let source = objects(1, b"retained-body", &destinations, 0).await;
    let control = Control::new(destinations.clone());
    let store = Store::default();
    let session = DirectSessionRef {
        session_id: format!("session-{}", source[0].intent.client_operation_id),
        logical_fingerprint: source[0].intent.fingerprint().unwrap(),
    };
    let mut observed = DirectManifestPart {
        part: portable_part(
            &status::source_part(&source[0], &destinations[0], 1)
                .await
                .unwrap(),
        ),
        etag: "\"original\"".into(),
    };
    observed.part.sha256 = "aa".repeat(32);
    store
        .record_server_part(&session, &destinations[0], &observed)
        .await
        .unwrap();
    assert_eq!(
        upload_direct_batch(&control, &store, &provider, source)
            .await
            .unwrap_err(),
        DirectClientError::Invalid
    );
    assert_eq!(provider.attempts.load(Ordering::SeqCst), 0);
    for error in [
        DirectClientError::Invalid,
        DirectClientError::Blocked,
        DirectClientError::PartUnavailable,
    ] {
        assert!(std::error::Error::source(&error).is_none());
        assert!(!format!("{error:?} {error}").contains("bearer-canary"));
    }
}

#[tokio::test]
async fn staged_resume_replays_original_completion_version_without_more_provider_bytes() {
    let destinations = placements(1);
    let source = objects(1, b"retained-completion", &destinations, 0).await;
    let control = Control::new(destinations);
    let store = Store::default();
    let provider = Provider::default();

    let first = upload_direct_batch(&control, &store, &provider, source.clone())
        .await
        .unwrap();
    assert_eq!(first[0].state, DirectSessionState::StagedVerified);
    assert_eq!(first[0].resource_version.get(), 2);
    let attempts = provider.attempts.load(Ordering::SeqCst);
    let resumed = upload_direct_batch(&control, &store, &provider, source)
        .await
        .unwrap();

    assert_eq!(resumed[0].state, DirectSessionState::StagedVerified);
    assert_eq!(provider.attempts.load(Ordering::SeqCst), attempts);
    let state = control.state.lock().unwrap();
    let complete: Vec<_> = state
        .controls
        .iter()
        .filter_map(|request| match request {
            DirectUploadRequest::CompleteBatch(batch) => Some(batch),
            _ => None,
        })
        .collect();
    assert_eq!(complete.len(), 2);
    assert_eq!(complete[0], complete[1]);
    assert_eq!(complete[1].items[0].expected_resource_version.get(), 1);
}

#[tokio::test]
async fn pending_verification_replays_original_complete_without_part_or_owner_replacement() {
    for pending_state in [
        DirectSessionState::Freezing,
        DirectSessionState::CompletingStaging,
    ] {
        let destinations = placements(1);
        let source = objects(2, b"retained-pending-content", &destinations, 0).await;
        let control = Control::new(destinations);
        {
            let mut state = control.state.lock().unwrap();
            state.pending_completions = 2;
            state.pending_state = pending_state;
        }
        let store = Store::default();
        let provider = Provider::default();

        let pending = upload_direct_batch(&control, &store, &provider, source.clone())
            .await
            .unwrap();
        assert!(pending.iter().all(|item| item.state == pending_state));
        let attempts = provider.attempts.load(Ordering::SeqCst);

        let verified = upload_direct_batch(&control, &store, &provider, source)
            .await
            .unwrap();
        assert!(
            verified
                .iter()
                .all(|item| item.state == DirectSessionState::StagedVerified)
        );
        assert_eq!(provider.attempts.load(Ordering::SeqCst), attempts);
        let state = control.state.lock().unwrap();
        let requests: Vec<_> = state
            .controls
            .iter()
            .filter_map(|request| match request {
                DirectUploadRequest::CompleteBatch(batch) => Some(batch),
                _ => None,
            })
            .collect();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0], requests[1]);
        assert!(
            requests[1]
                .items
                .iter()
                .all(|item| item.expected_resource_version.get() == 1)
        );
        assert_eq!(state.sessions.len(), 2);
    }
}

#[tokio::test]
async fn pending_server_state_without_original_completion_refuses_before_provider_effects() {
    for pending_state in [
        DirectSessionState::Freezing,
        DirectSessionState::CompletingStaging,
    ] {
        let destinations = placements(1);
        let source = objects(1, b"retained-pending-content", &destinations, 0).await;
        let control = Control::new(destinations.clone());
        let store = Store::default();
        let provider = Provider::default();
        let intent = source[0].intent.clone();
        control.state.lock().unwrap().sessions.insert(
            intent.client_operation_id.clone(),
            DirectSessionStatus {
                session: DirectSessionRef {
                    session_id: format!("session-{}", intent.client_operation_id),
                    logical_fingerprint: intent.fingerprint().unwrap(),
                },
                resource_version: WireInteger::new(2),
                intent,
                placements: destinations,
                state: pending_state,
                parts: vec![],
                next_cursor: None,
                outstanding_grants: false,
            },
        );

        assert_eq!(
            upload_direct_batch(&control, &store, &provider, source)
                .await
                .unwrap_err(),
            DirectClientError::Checkpoint
        );
        assert_eq!(provider.attempts.load(Ordering::SeqCst), 0);
        assert_eq!(store.0.lock().unwrap().complete.len(), 0);
        assert!(
            control
                .state
                .lock()
                .unwrap()
                .controls
                .iter()
                .all(|request| matches!(request, DirectUploadRequest::BeginBatch(_)))
        );
    }
}

#[tokio::test]
async fn sparse_status_pages_reconcile_original_parts_without_provider_resend() {
    let destinations = placements(16);
    let source = objects(1, &vec![97u8; 33 * 1024 * 1024], &destinations, 0).await;
    let object = &source[0];
    let control = Control::new(destinations.clone());
    let store = Store::default();
    let provider = Provider::default();
    let session = DirectSessionRef {
        session_id: format!("session-{}", object.intent.client_operation_id),
        logical_fingerprint: object.intent.fingerprint().unwrap(),
    };
    let mut statuses = Vec::new();
    for placement in &destinations {
        for number in 1..=object.intent.part_count().unwrap() {
            let part = portable_part(
                &status::source_part(object, placement, number)
                    .await
                    .unwrap(),
            );
            let observed = DirectManifestPart {
                etag: format!("\"{}\"", part.sha256),
                part,
            };
            control
                .state
                .lock()
                .unwrap()
                .observed
                .insert(key(&session, placement, number), observed.clone());
            statuses.push(DirectPartStatus {
                placement: placement.clone(),
                part_number: number,
                observed: Some(observed),
                pending_operation_id: None,
                unknown: false,
            });
        }
    }
    assert_eq!(statuses.len(), 80);
    let last = &statuses[63];
    let initial = DirectSessionStatus {
        session,
        resource_version: WireInteger::new(1),
        intent: object.intent.clone(),
        placements: destinations,
        state: DirectSessionState::Active,
        parts: statuses[..64].to_vec(),
        next_cursor: Some(DirectPartCursor {
            placement: last.placement.clone(),
            part_number: last.part_number,
        }),
        outstanding_grants: true,
    };
    control
        .state
        .lock()
        .unwrap()
        .sessions
        .insert(object.intent.client_operation_id.clone(), initial);

    let result = upload_direct_batch(&control, &store, &provider, source)
        .await
        .unwrap();

    assert_eq!(result[0].state, DirectSessionState::StagedVerified);
    assert_eq!(provider.attempts.load(Ordering::SeqCst), 0);
    assert_eq!(store.0.lock().unwrap().observed.len(), 80);
    assert_eq!(
        control
            .state
            .lock()
            .unwrap()
            .controls
            .iter()
            .filter(|request| matches!(request, DirectUploadRequest::StatusBatch(_)))
            .count(),
        1
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn actual_sqlite_wave_commit_survives_lost_report_and_preserves_original_close() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = directory.path().join("direct.sqlite");
    let namespace = "a1".repeat(32);
    let store = crate::direct_upload::SqliteDirectCheckpoints::open(&path, &namespace, true)
        .await
        .unwrap();
    let destinations = placements(1);
    let control = Control::new(destinations.clone());
    control.state.lock().unwrap().fail_reports = 3;
    let provider = Provider::default();
    let source = objects(64, b"private-journal-body-canary", &destinations, 0).await;
    assert_eq!(
        upload_direct_batch(&control, &store, &provider, source.clone())
            .await
            .unwrap_err(),
        DirectClientError::ControlUnavailable
    );
    let body_attempts = provider.attempts.load(Ordering::SeqCst);
    assert_eq!(body_attempts, 32);
    drop(store);
    let store = crate::direct_upload::SqliteDirectCheckpoints::open(&path, &namespace, false)
        .await
        .unwrap();
    let result = upload_direct_batch(&control, &store, &provider, source.clone())
        .await
        .unwrap();
    assert_eq!(result.len(), 64);
    // Only the other 32 unissued parts need bytes after restart.
    assert_eq!(provider.attempts.load(Ordering::SeqCst), 64);
    let again = upload_direct_batch(&control, &store, &provider, source)
        .await
        .unwrap();
    assert_eq!(again.len(), 64);
    assert_eq!(provider.attempts.load(Ordering::SeqCst), 64);
    let bytes = std::fs::read(path).unwrap();
    for forbidden in [
        b"private-journal-body-canary".as_slice(),
        b"X-Amz-Signature=",
        b"uploadId=",
        b"https://",
    ] {
        assert!(
            !bytes
                .windows(forbidden.len())
                .any(|window| window == forbidden)
        );
    }
}
