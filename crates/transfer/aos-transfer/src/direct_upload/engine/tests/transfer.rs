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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_large_file_fills_concurrent_provider_slots_beyond_four_parts() {
    use sha2::{Digest as _, Sha256};
    use std::io::Write as _;
    use std::sync::Arc;

    struct BarrierProvider {
        inner: Provider,
        barrier: Arc<tokio::sync::Barrier>,
    }

    #[async_trait]
    impl DirectPartTransport for BarrierProvider {
        async fn send_part(
            &self,
            context: &ProviderContext,
            source: &PartSource,
            grant: &DirectPartGrant,
        ) -> Result<DirectManifestPart, ProviderError> {
            tokio::time::timeout(std::time::Duration::from_secs(5), self.barrier.wait())
                .await
                .map_err(|_| ProviderError::Unavailable)?;
            self.inner.send_part(context, source, grant).await
        }
    }

    let destinations = placements(1);
    let part_size = MIN_DIRECT_PART_BYTES;
    let payload = vec![0x5a_u8; (part_size as usize) * 7 + 1024];
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(&payload).unwrap();
    let admitted = AdmittedSource::admit(
        file,
        payload.len() as u64,
        &hex::encode(Sha256::digest(&payload)),
        part_size,
    )
    .await
    .unwrap();
    let source = vec![DirectUploadObject {
        source: admitted.clone(),
        placements: destinations.clone(),
        discovery: discovery(&destinations),
        intent: DirectUploadIntent {
            version: 1,
            client_operation_id: format!("{:064x}", 1),
            target: DirectUploadTarget::PublicationObject {
                publication_id: "publication".into(),
                surface_object_id: WireInteger::new(1),
                path: "large-layer.tar.zst".into(),
            },
            expected_sha256: admitted.sha256().into(),
            byte_size: WireInteger::new(payload.len() as u64),
            part_size: WireInteger::new(admitted.part_size()),
            dependency_phase: DirectDependencyPhase::Content,
            transfer_mode: DirectTransferMode::DirectRequired,
        },
    }];

    let control = Control::new(destinations);
    let store = Store::default();
    let provider = BarrierProvider {
        inner: Provider::default(),
        barrier: Arc::new(tokio::sync::Barrier::new(8)),
    };

    let result = upload_direct_batch(&control, &store, &provider, source)
        .await
        .unwrap();

    assert_eq!(result.len(), 1);
    assert_eq!(result[0].state, DirectSessionState::StagedVerified);
    assert_eq!(provider.inner.bytes.load(Ordering::SeqCst), payload.len());
    assert_eq!(provider.inner.attempts.load(Ordering::SeqCst), 8);
    assert_eq!(
        control
            .state
            .lock()
            .unwrap()
            .controls
            .iter()
            .filter(|request| matches!(request, DirectUploadRequest::GrantPartsBatch(_)))
            .count(),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multi_wave_transfer_pipelines_next_wave_grants_while_holding_next_wave_bytes() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    struct PipelineState {
        grant_batches: AtomicUsize,
        report_batches: AtomicUsize,
        wave1_gate_taken: AtomicBool,
        wave1_in_flight: AtomicBool,
        wave2_grant_overlapped: AtomicBool,
        wave2_sent_before_wave1_report: AtomicBool,
        wave1_started: tokio::sync::Notify,
        release_wave1: tokio::sync::Notify,
    }

    struct PipelinedControl {
        inner: Control,
        state: Arc<PipelineState>,
    }

    #[async_trait]
    impl DirectUploadControl for PipelinedControl {
        async fn execute(
            &self,
            request: &DirectUploadRequest,
        ) -> Result<DirectUploadResponse, DirectClientError> {
            match request {
                DirectUploadRequest::GrantPartsBatch(_) => {
                    let count = self.state.grant_batches.fetch_add(1, Ordering::SeqCst) + 1;
                    if count == 2 {
                        if !self.state.wave1_in_flight.load(Ordering::SeqCst) {
                            let _ = tokio::time::timeout(
                                std::time::Duration::from_secs(2),
                                self.state.wave1_started.notified(),
                            )
                            .await;
                        }
                        if self.state.wave1_in_flight.load(Ordering::SeqCst) {
                            self.state
                                .wave2_grant_overlapped
                                .store(true, Ordering::SeqCst);
                            self.state.release_wave1.notify_waiters();
                        }
                    }
                }
                DirectUploadRequest::ReportPartsBatch(_) => {
                    self.state.report_batches.fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
            self.inner.execute(request).await
        }
    }

    struct PipelinedProvider {
        inner: Provider,
        state: Arc<PipelineState>,
    }

    #[async_trait]
    impl DirectPartTransport for PipelinedProvider {
        async fn send_part(
            &self,
            context: &ProviderContext,
            source: &PartSource,
            grant: &DirectPartGrant,
        ) -> Result<DirectManifestPart, ProviderError> {
            if !self.state.wave1_gate_taken.swap(true, Ordering::SeqCst) {
                self.state.wave1_in_flight.store(true, Ordering::SeqCst);
                self.state.wave1_started.notify_waiters();
                if !self.state.wave2_grant_overlapped.load(Ordering::SeqCst) {
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        self.state.release_wave1.notified(),
                    )
                    .await;
                }
                self.state.wave1_in_flight.store(false, Ordering::SeqCst);
            } else if self.inner.attempts.load(Ordering::SeqCst) >= 32
                && self.state.report_batches.load(Ordering::SeqCst) == 0
            {
                self.state
                    .wave2_sent_before_wave1_report
                    .store(true, Ordering::SeqCst);
            }
            self.inner.send_part(context, source, grant).await
        }
    }

    let destinations = placements(1);
    let source = objects(40, b"pipelined-wave-body", &destinations, 0).await;
    let state = Arc::new(PipelineState {
        grant_batches: AtomicUsize::new(0),
        report_batches: AtomicUsize::new(0),
        wave1_gate_taken: AtomicBool::new(false),
        wave1_in_flight: AtomicBool::new(false),
        wave2_grant_overlapped: AtomicBool::new(false),
        wave2_sent_before_wave1_report: AtomicBool::new(false),
        wave1_started: tokio::sync::Notify::new(),
        release_wave1: tokio::sync::Notify::new(),
    });
    let control = PipelinedControl {
        inner: Control::new(destinations),
        state: Arc::clone(&state),
    };
    let store = Store::default();
    let provider = PipelinedProvider {
        inner: Provider::default(),
        state: Arc::clone(&state),
    };

    let result = upload_direct_batch(&control, &store, &provider, source)
        .await
        .unwrap();

    assert_eq!(result.len(), 40);
    assert!(
        state.wave2_grant_overlapped.load(Ordering::SeqCst),
        "wave 2 GrantPartsBatch should execute concurrently with wave 1 provider uploads"
    );
    assert!(
        !state.wave2_sent_before_wave1_report.load(Ordering::SeqCst),
        "wave 2 provider bytes must wait until wave 1 ReportPartsBatch succeeds"
    );
    assert_eq!(state.grant_batches.load(Ordering::SeqCst), 2);
    assert_eq!(state.report_batches.load(Ordering::SeqCst), 2);
}
