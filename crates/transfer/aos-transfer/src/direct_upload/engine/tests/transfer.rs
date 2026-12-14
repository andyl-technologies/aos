//! Scheduling, batching, bounds, and discovery tests for the direct-upload engine.

use super::*;

#[tokio::test]
async fn part_refusals_use_the_part_limit_and_never_replay_unknown_controls() {
    struct Refusals(AtomicUsize);

    #[async_trait]
    impl DirectUploadControl for Refusals {
        async fn execute(
            &self,
            request: &DirectUploadRequest,
        ) -> Result<DirectUploadResponse, DirectClientError> {
            let DirectUploadRequest::GrantPartsBatch(batch) = request else {
                return Err(DirectClientError::Invalid);
            };
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(DirectUploadResponse {
                operation_id: batch.operation_id.clone(),
                sessions: Vec::new(),
                grants: Vec::new(),
                errors: batch
                    .items
                    .iter()
                    .map(|part| DirectItemError {
                        item_id: part.operation_id.clone(),
                        code: DirectItemErrorCode::BlockedUnknown,
                    })
                    .collect(),
            })
        }
    }

    let placement = placements(1).remove(0);
    let request = DirectUploadRequest::GrantPartsBatch(DirectBatch {
        operation_id: "bc".repeat(32),
        items: (1..=20)
            .map(|number| DirectGrantPartRequest {
                session: DirectSessionRef {
                    session_id: "fixture-session".into(),
                    logical_fingerprint: "12".repeat(32),
                },
                placement: placement.clone(),
                operation_id: format!("{number:064x}"),
                part: DirectPart {
                    part_number: number,
                    offset: WireInteger::new(u64::from(number - 1) * 8 * 1024 * 1024),
                    byte_size: WireInteger::new(8 * 1024 * 1024),
                    sha256: "34".repeat(32),
                    checksum: DirectPartChecksum {
                        algorithm: DirectChecksumAlgorithm::Md5,
                        value: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
                    },
                },
            })
            .collect(),
    });
    request.validate().unwrap();
    let server = Refusals(AtomicUsize::new(0));
    let mut limited = helpers::LimitedControl {
        inner: &server,
        bytes: MAX_DIRECT_CONTROL_BYTES,
        items: 1,
        parts: 64,
    };

    assert_eq!(
        helpers::control(&limited, &request).await.unwrap_err(),
        DirectClientError::Blocked
    );
    assert_eq!(server.0.load(Ordering::SeqCst), 1);

    limited.parts = 19;
    assert_eq!(
        helpers::control(&limited, &request).await.unwrap_err(),
        DirectClientError::Invalid
    );
    assert_eq!(server.0.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multipart_and_multiplacement_streams_are_bounded_parallel_and_exact() {
    let destinations = placements(2);
    let bytes: Vec<_> = (0..9 * 1024 * 1024 + 17)
        .map(|index| ((index * 17 + index / 97) % 251) as u8)
        .collect();
    let source = objects(10, &bytes, &destinations, 0).await;
    let control = Control::new(destinations);
    let store = Store::default();
    let provider = Provider::default();

    let result = upload_direct_batch(&control, &store, &provider, source)
        .await
        .unwrap();

    assert_eq!(result.len(), 10);
    assert!(
        result
            .iter()
            .all(|status| status.state == DirectSessionState::StagedVerified)
    );
    assert_eq!(provider.bytes.load(Ordering::SeqCst), bytes.len() * 20);
    assert!((2..=32).contains(&provider.maximum.load(Ordering::SeqCst)));
    assert_eq!(provider.attempts.load(Ordering::SeqCst), 40);
}

#[tokio::test]
async fn completed_parts_are_retained_while_an_earlier_part_is_still_in_flight() {
    struct GatedProvider {
        inner: Provider,
        later_completed: tokio::sync::Notify,
        release_first: tokio::sync::Notify,
    }

    #[async_trait]
    impl DirectPartTransport for GatedProvider {
        async fn send_part(
            &self,
            context: &ProviderContext,
            source: &PartSource,
            grant: &DirectPartGrant,
        ) -> Result<DirectManifestPart, ProviderError> {
            if grant.part.part_number == 1 {
                self.release_first.notified().await;
            }
            let result = self.inner.send_part(context, source, grant).await;
            if grant.part.part_number == 2 {
                self.later_completed.notify_one();
            }
            result
        }
    }

    let destinations = placements(1);
    let source = objects(1, &vec![37; 9 * 1024 * 1024], &destinations, 0).await;
    let control = Control::new(destinations);
    let store = Store::default();
    let provider = GatedProvider {
        inner: Provider::default(),
        later_completed: tokio::sync::Notify::new(),
        release_first: tokio::sync::Notify::new(),
    };

    let observe = async {
        let retained = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            provider.later_completed.notified().await;
            loop {
                let parts: Vec<_> = store
                    .0
                    .lock()
                    .unwrap()
                    .receipts
                    .keys()
                    .map(|key| key.2)
                    .collect();
                if parts == [2] {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok();
        // Always release the peer, including when checking the old behavior.
        provider.release_first.notify_one();
        retained
    };
    let (uploaded, retained_before_first_finished) = tokio::join!(
        upload_direct_batch(&control, &store, &provider, source),
        observe,
    );

    assert!(uploaded.is_ok());
    assert!(retained_before_first_finished);
    assert_eq!(store.0.lock().unwrap().receipts.len(), 2);
}

#[tokio::test]
async fn object_minimum_refuses_empty_before_admission_begin_or_provider_upload() {
    let destinations = placements(1);
    let mut source = objects(1, b"", &destinations, 0).await;
    source[0].discovery.minimum_object_bytes = WireInteger::new(1);
    let control = Control::new(destinations);
    let store = Store::default();
    let provider = Provider::default();

    assert_eq!(
        upload_direct_batch(&control, &store, &provider, source).await,
        Err(DirectClientError::Invalid)
    );

    assert!(store.0.lock().unwrap().intents.is_empty());
    assert!(control.state.lock().unwrap().controls.is_empty());
    assert_eq!(provider.attempts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn zero_object_minimum_stages_empty_without_provider_parts() {
    let destinations = placements(1);
    let source = objects(1, b"", &destinations, 0).await;
    let control = Control::new(destinations);
    let store = Store::default();
    let provider = Provider::default();

    let result = upload_direct_batch(&control, &store, &provider, source)
        .await
        .unwrap();

    assert_eq!(result.len(), 1);
    assert_eq!(result[0].state, DirectSessionState::StagedVerified);
    assert_eq!(result[0].intent.byte_size.get(), 0);
    assert_eq!(store.0.lock().unwrap().intents.len(), 1);
    assert_eq!(provider.attempts.load(Ordering::SeqCst), 0);
    let state = control.state.lock().unwrap();
    assert!(
        state
            .controls
            .iter()
            .any(|request| matches!(request, DirectUploadRequest::BeginBatch(_)))
    );
    assert!(
        state
            .controls
            .iter()
            .all(|request| !matches!(request, DirectUploadRequest::GrantPartsBatch(_)))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twelve_thousand_small_metadata_objects_use_batched_controls_and_overlap() {
    let destinations = placements(1);
    let control = Control::new(destinations.clone());
    let store = Store::default();
    let provider = Provider::default();
    let payload = b"private-metadata-payload-canary";
    let all = 12_535usize;
    for start in (0..all).step_by(64) {
        let source = objects((all - start).min(64), payload, &destinations, start).await;
        let result = upload_direct_batch(&control, &store, &provider, source)
            .await
            .unwrap();
        assert!(
            result
                .iter()
                .all(|status| status.state == DirectSessionState::StagedVerified)
        );
    }

    assert_eq!(provider.bytes.load(Ordering::SeqCst), all * payload.len());
    assert_eq!(provider.attempts.load(Ordering::SeqCst), all);
    assert!((2..=32).contains(&provider.maximum.load(Ordering::SeqCst)));
    let state = control.state.lock().unwrap();
    let waves = all.div_ceil(64);
    assert_eq!(
        state
            .controls
            .iter()
            .filter(|request| matches!(request, DirectUploadRequest::BeginBatch(_)))
            .count(),
        waves
    );
    assert_eq!(
        state
            .controls
            .iter()
            .filter(|request| matches!(request, DirectUploadRequest::CompleteBatch(_)))
            .count(),
        waves
    );
    assert_eq!(
        state
            .controls
            .iter()
            .filter(|request| matches!(request, DirectUploadRequest::GrantPartsBatch(_)))
            .count(),
        all.div_ceil(32)
    );
    for request in &state.controls {
        let encoded = encode_direct_control(request).unwrap();
        assert!(encoded.len() <= MAX_DIRECT_CONTROL_BYTES);
        assert!(
            !String::from_utf8(encoded)
                .unwrap()
                .contains("private-metadata-payload-canary")
        );
    }
}

#[tokio::test]
async fn discovery_count_and_control_byte_limits_refuse_before_effects() {
    let destinations = placements(1);
    let control = Control::new(destinations.clone());
    let store = Store::default();
    let provider = Provider::default();
    let mut source = objects(2, b"bounded", &destinations, 0).await;
    for object in &mut source {
        object.discovery.maximum_batch_items = 1;
    }
    assert_eq!(
        upload_direct_batch(&control, &store, &provider, source)
            .await
            .unwrap_err(),
        DirectClientError::Invalid
    );
    assert!(control.state.lock().unwrap().controls.is_empty());
    assert_eq!(provider.bytes.load(Ordering::SeqCst), 0);
    let mut source = objects(1, b"bounded", &destinations, 0).await;
    source[0].discovery.maximum_control_bytes = 100;
    assert_eq!(
        upload_direct_batch(&control, &store, &provider, source)
            .await
            .unwrap_err(),
        DirectClientError::Invalid
    );
    assert!(control.state.lock().unwrap().controls.is_empty());
    assert_eq!(provider.bytes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn authenticated_delivery_discovery_keeps_exact_locator_echo_and_canonical_cache_owner() {
    let destinations = placements(1);
    let control = Control::new(destinations.clone());
    let store = Store::default();
    let provider = Provider::default();
    let mut source = objects(1, b"cache-body", &destinations, 0).await;
    source[0].intent.target = DirectUploadTarget::CacheObject {
        cache_id: "cache-1".into(),
        path: "nar/cache.nar".into(),
    };
    source[0].discovery.target = DirectCapabilitiesTarget::Cache {
        cache_id: "cache-1".into(),
    };
    source[0].discovery.requested_delivery_url = Some("http://cache.fleet.test/cache".into());
    let result = upload_direct_batch(&control, &store, &provider, source)
        .await
        .unwrap();
    assert_eq!(
        result[0].intent.target,
        DirectUploadTarget::CacheObject {
            cache_id: "cache-1".into(),
            path: "nar/cache.nar".into()
        }
    );
    assert_eq!(provider.bytes.load(Ordering::SeqCst), b"cache-body".len());
}
