//! Exercises content-only completion against a reopened mixed-phase journal.

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;

use super::*;

pub(super) async fn retain_completion(
    coordinator: &DirectUploadCoordinator,
    profile: &DirectProviderProfile,
    session_id: &str,
    object_id: u64,
    path: &str,
    phase: DirectDependencyPhase,
) -> (DirectCompleteRequest, DirectSessionStatus) {
    let target = DirectUploadTarget::PublicationObject {
        publication_id: "publication-1".into(),
        surface_object_id: WireInteger::new(object_id),
        path: path.into(),
    };
    let target_bytes = encode_direct_control(&target).unwrap();
    let intent = DirectUploadIntent {
        version: 1,
        client_operation_id: commitment(
            "object-operation",
            &[coordinator.store.run_id().as_bytes(), &target_bytes],
        ),
        target: target.clone(),
        expected_sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
        byte_size: WireInteger::new(3),
        part_size: WireInteger::new(coordinator.part_size()),
        dependency_phase: phase,
        transfer_mode: DirectTransferMode::DirectRequired,
    };
    let placement = DirectPlacementRef {
        placement_id: profile.placement_id,
        placement_fingerprint: "ab".repeat(32),
        placement_resource_version: profile.placement_resource_version,
        write_spec_version: profile.write_spec_version,
        binding_id: profile.binding_id,
        binding_resource_version: profile.binding_resource_version,
        binding_write_revision: profile.binding_write_revision,
        profile_fingerprint: profile.profile_fingerprint.clone(),
        private_policy_digest: profile.private_policy_digest.clone(),
        checksum_algorithm: profile.checksum_algorithm,
    };
    let session = DirectSessionRef {
        session_id: session_id.into(),
        logical_fingerprint: intent.fingerprint().unwrap(),
    };
    let original_status = DirectSessionStatus {
        session: session.clone(),
        resource_version: WireInteger::new(1),
        intent: intent.clone(),
        placements: vec![placement.clone()],
        state: DirectSessionState::Active,
        parts: Vec::new(),
        next_cursor: None,
        outstanding_grants: false,
    };
    coordinator.store.admit_intent(&intent).await.unwrap();
    coordinator
        .store
        .admit_session(&original_status)
        .await
        .unwrap();
    let observed = DirectManifestPart {
        part: DirectPart {
            part_number: 1,
            offset: WireInteger::new(0),
            byte_size: WireInteger::new(3),
            sha256: intent.expected_sha256.clone(),
            checksum: DirectPartChecksum {
                algorithm: DirectChecksumAlgorithm::Sha256,
                value: intent.expected_sha256.clone(),
            },
        },
        etag: "\"original-etag\"".into(),
    };
    coordinator
        .store
        .record_server_part(&session, &placement, &observed)
        .await
        .unwrap();
    let manifest_digest = canonical_manifest_digest(&intent, &placement, &[observed]).unwrap();
    let manifests = vec![DirectManifestCommitment {
        placement,
        manifest_digest,
        part_count: 1,
    }];
    let manifest_bytes = encode_direct_control(&manifests).unwrap();
    let manifest_commitment = hex::encode(Sha256::digest(&manifest_bytes));
    let original_complete = DirectCompleteRequest {
        session: session.clone(),
        operation_id: commitment(
            "complete",
            &[
                session.session_id.as_bytes(),
                session.logical_fingerprint.as_bytes(),
                manifest_commitment.as_bytes(),
            ],
        ),
        expected_resource_version: WireInteger::new(1),
        manifests,
    };

    coordinator
        .store
        .admit_complete(&original_complete)
        .await
        .unwrap();
    (original_complete, original_status)
}

pub(super) fn request(listener: &TcpListener) -> (TcpStream, DirectBatch<DirectCompleteRequest>) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "expected completion request"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("local completion listener: {error}"),
        }
    };
    let batch = read_request(&mut stream);
    (stream, batch)
}

/// Reads one exact CompleteBatch request from an accepted local connection.
pub(super) fn read_request(stream: &mut TcpStream) -> DirectBatch<DirectCompleteRequest> {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut bytes = Vec::new();
    loop {
        let mut chunk = [0; 4096];
        let count = stream.read(&mut chunk).unwrap();
        assert_ne!(count, 0);
        bytes.extend_from_slice(&chunk[..count]);
        assert!(bytes.len() <= MAX_DIRECT_CONTROL_BYTES + 8192);
        let Some(end) = bytes.windows(4).position(|bytes| bytes == b"\r\n\r\n") else {
            continue;
        };
        let headers = String::from_utf8_lossy(&bytes[..end]);
        assert!(headers.starts_with("POST /aos.hub.v1.DirectUploadService/CompleteBatch "));
        let length = headers
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length: ")
                    .and_then(|value| value.parse::<usize>().ok())
            })
            .unwrap();
        if bytes.len() == end + 4 + length {
            return decode_direct_control(&bytes[end + 4..]).unwrap();
        }
    }
}

pub(super) fn reply(
    stream: &mut TcpStream,
    batch: &DirectBatch<DirectCompleteRequest>,
    status: DirectSessionStatus,
) {
    let bytes = encode_direct_control(&DirectUploadResponse {
        operation_id: batch.operation_id.clone(),
        sessions: vec![status],
        grants: Vec::new(),
        errors: Vec::new(),
    })
    .unwrap();
    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len()).unwrap();
    stream.write_all(&bytes).unwrap();
}

pub(super) struct Fixture {
    pub(super) directory: std::path::PathBuf,
    pub(super) checkpoint: std::path::PathBuf,
    pub(super) listener: TcpListener,
    pub(super) hub: HubClient,
    pub(super) profile: DirectProviderProfile,
    pub(super) capabilities: DirectUploadCapabilities,
}

pub(super) fn fixture() -> Fixture {
    let directory =
        std::env::temp_dir().join(format!("aos-content-barrier-{}", rand::random::<u64>()));
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let checkpoint = directory.join("direct.sqlite");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let hub = HubClient::connect_with_token(&origin, "original-owned-bearer").unwrap();
    let profile = DirectProviderProfile {
        placement_id: WireInteger::new(1),
        placement_resource_version: WireInteger::new(1),
        write_spec_version: WireInteger::new(1),
        binding_id: WireInteger::new(1),
        binding_resource_version: WireInteger::new(1),
        binding_write_revision: WireInteger::new(1),
        checksum_algorithm: DirectChecksumAlgorithm::Sha256,
        provider_origin: "https://provider.invalid".into(),
        profile_fingerprint: "af".repeat(32),
        private_policy_digest: "fe".repeat(32),
    };
    let capabilities = DirectUploadCapabilities {
        target: DirectCapabilitiesTarget::Publication {
            publication_id: "publication-1".into(),
        },
        requested_delivery_url: None,
        deployment_id: "deployment".into(),
        principal_id: "de".repeat(32),
        version: 1,
        capability: DIRECT_UPLOAD_CAPABILITY.into(),
        transfer_mode: DirectAdvertisedTransferMode::DirectRequired,
        config_generation: WireInteger::new(1),
        valid_until: WireInteger::new(now().unwrap() + 600),
        maximum_control_bytes: MAX_DIRECT_CONTROL_BYTES as u32,
        maximum_batch_items: 1,
        maximum_batch_parts: 64,
        maximum_inline_items: 0,
        maximum_inline_object_bytes: WireInteger::new(0),
        maximum_object_bytes: WireInteger::new(MAX_DIRECT_OBJECT_BYTES),
        minimum_object_bytes: WireInteger::new(0),
        minimum_part_bytes: WireInteger::new(MIN_DIRECT_PART_BYTES),
        maximum_part_bytes: WireInteger::new(MAX_DIRECT_PART_BYTES),
        profiles: vec![profile.clone()],
    };

    Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    }
}

#[tokio::test]
async fn reopened_content_barrier_skips_confirmed_completions_and_preserves_visibility() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    } = fixture();

    let first = DirectUploadCoordinator::open(
        &hub,
        capabilities.clone(),
        &checkpoint,
        ProviderOptions::default(),
    )
    .await
    .unwrap();
    // Visibility sorts first and occupies an entire page. The content barrier
    // must traverse that page without dispatching or changing its original.
    let visibility = retain_completion(
        &first,
        &profile,
        "a-visibility",
        1,
        "HEAD",
        DirectDependencyPhase::Visibility,
    )
    .await;
    let content = retain_completion(
        &first,
        &profile,
        "b-content-confirmed",
        2,
        "releases/1.0.0/release.json",
        DirectDependencyPhase::Content,
    )
    .await;
    let pending = retain_completion(
        &first,
        &profile,
        "c-content-pending",
        3,
        "releases/2.0.0/release.json",
        DirectDependencyPhase::Content,
    )
    .await;
    drop(first);

    let reopened = DirectUploadCoordinator::open(
        &hub,
        capabilities.clone(),
        &checkpoint,
        ProviderOptions::default(),
    )
    .await
    .unwrap();
    let content_original = content.0.clone();
    let pending_original = pending.0.clone();
    let visibility_original = visibility.0.clone();
    let worker = std::thread::spawn(move || {
        let mut captured = Vec::new();
        // Pass 1 of finish_staged_content dispatches both single-part Content
        // originals in parallel, never Visibility.
        let mut first_pass = std::collections::BTreeSet::new();
        for _ in 0..2 {
            let (mut stream, batch) = request(&listener);
            assert_eq!(batch.items.len(), 1);
            let item = &batch.items[0];
            assert!(first_pass.insert(item.session.session_id.clone()));
            let (status, state) = if item == &content.0 {
                (&content.1, DirectSessionState::Committed)
            } else if item == &pending.0 {
                (&pending.1, DirectSessionState::Freezing)
            } else {
                panic!("unexpected original in content barrier first pass: {item:?}");
            };
            reply(
                &mut stream,
                &batch,
                DirectSessionStatus {
                    state,
                    resource_version: WireInteger::new(2),
                    ..status.clone()
                },
            );
            captured.push(batch);
        }
        assert_eq!(first_pass.len(), 2);

        // Only the pending original repeats across the remaining unfinished states.
        for state in [
            DirectSessionState::CompletingStaging,
            DirectSessionState::StagedVerified,
            DirectSessionState::Committed,
        ] {
            let (mut stream, batch) = request(&listener);
            assert_eq!(batch.items, vec![pending.0.clone()]);
            reply(
                &mut stream,
                &batch,
                DirectSessionStatus {
                    state,
                    resource_version: WireInteger::new(2),
                    ..pending.1.clone()
                },
            );
            captured.push(batch);
        }

        // A fresh ordinary barrier sees only the unresolved Visibility original;
        // settled Content sessions were pruned when finish_staged_content passed.
        let (mut stream, batch) = request(&listener);
        assert_eq!(batch.items, vec![visibility.0.clone()]);
        reply(
            &mut stream,
            &batch,
            DirectSessionStatus {
                state: DirectSessionState::Committed,
                resource_version: WireInteger::new(2),
                ..visibility.1.clone()
            },
        );
        captured.push(batch);
        captured
    });

    reopened
        .finish_staged_content(Duration::from_secs(5))
        .await
        .unwrap();
    drop(reopened);
    let normal =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    normal.finish(Duration::from_secs(5)).await.unwrap();
    assert_eq!(
        normal.store.retained_record_count().await.unwrap(),
        0,
        "clean finish() must leave zero retained checkpoint rows"
    );
    let captured = worker.join().unwrap();
    assert_eq!(captured.len(), 6);
    let content_pass_items: Vec<_> = captured[..2]
        .iter()
        .map(|batch| batch.items[0].clone())
        .collect();
    assert!(content_pass_items.contains(&content_original));
    assert!(content_pass_items.contains(&pending_original));
    let first_pending = captured[..2]
        .iter()
        .find(|batch| batch.items == vec![pending_original.clone()])
        .unwrap();
    for batch in &captured[2..5] {
        assert_eq!(batch.items, vec![pending_original.clone()]);
        assert_eq!(batch, first_pending);
    }
    assert_eq!(captured[5].items, vec![visibility_original]);
    drop(normal);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn metadata_completion_pages_overlap_and_preserve_every_original() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    } = fixture();
    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    let mut originals = Vec::new();
    for index in 0..9 {
        originals.push(
            retain_completion(
                &coordinator,
                &profile,
                &format!("metadata-{index}"),
                index + 1,
                &format!("web/packages/{index}.json"),
                DirectDependencyPhase::Visibility,
            )
            .await,
        );
    }
    let worker = std::thread::spawn(move || {
        let mut seen = std::collections::BTreeSet::new();
        // No first response is sent until every page in this bounded group has
        // arrived over a real HTTP connection.
        for count in [8, 1] {
            let requests: Vec<_> = (0..count).map(|_| request(&listener)).collect();
            for (mut stream, batch) in requests {
                assert_eq!(batch.items.len(), 1);
                let original = originals
                    .iter()
                    .find(|(item, _)| item.session == batch.items[0].session)
                    .unwrap();
                assert_eq!(batch.items[0], original.0);
                assert!(seen.insert(original.0.session.session_id.clone()));
                reply(
                    &mut stream,
                    &batch,
                    DirectSessionStatus {
                        state: DirectSessionState::Committed,
                        resource_version: WireInteger::new(2),
                        ..original.1.clone()
                    },
                );
            }
        }
        assert_eq!(seen.len(), 9);
    });
    coordinator.finish(Duration::from_secs(10)).await.unwrap();
    worker.join().unwrap();
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn slow_metadata_completion_page_does_not_hold_back_later_pages() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    } = fixture();
    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    let mut originals = Vec::new();
    for index in 0..10 {
        originals.push(
            retain_completion(
                &coordinator,
                &profile,
                &format!("metadata-{index}"),
                index + 1,
                &format!("web/packages/{index}.json"),
                DirectDependencyPhase::Visibility,
            )
            .await,
        );
    }
    let worker = std::thread::spawn(move || {
        let committed = |stream: &mut TcpStream, batch: &DirectBatch<DirectCompleteRequest>| {
            let original = originals
                .iter()
                .find(|(item, _)| item.session == batch.items[0].session)
                .unwrap();
            reply(
                stream,
                batch,
                DirectSessionStatus {
                    state: DirectSessionState::Committed,
                    resource_version: WireInteger::new(2),
                    ..original.1.clone()
                },
            );
        };

        // Hold the first page open. Later pages must keep flowing through the
        // remaining slots instead of waiting for the held page's group.
        let mut held = request(&listener);
        for _ in 0..9 {
            let (mut stream, batch) = request(&listener);
            committed(&mut stream, &batch);
        }
        committed(&mut held.0, &held.1);
    });
    coordinator.finish(Duration::from_secs(10)).await.unwrap();
    worker.join().unwrap();
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn content_completion_page_does_not_hold_back_metadata_pages() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    } = fixture();
    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    // Journal order places the content original first.
    let mut originals = vec![
        retain_completion(
            &coordinator,
            &profile,
            "content-0",
            1,
            "nar/content-0.nar",
            DirectDependencyPhase::Content,
        )
        .await,
    ];
    for index in 0..9 {
        originals.push(
            retain_completion(
                &coordinator,
                &profile,
                &format!("metadata-{index}"),
                index + 2,
                &format!("web/packages/{index}.json"),
                DirectDependencyPhase::Visibility,
            )
            .await,
        );
    }
    // Hold the content page open while every metadata page completes.
    let worker = std::thread::spawn(move || {
        let committed = |stream: &mut TcpStream, batch: &DirectBatch<DirectCompleteRequest>| {
            let original = originals
                .iter()
                .find(|(item, _)| item.session == batch.items[0].session)
                .unwrap();
            reply(
                stream,
                batch,
                DirectSessionStatus {
                    state: DirectSessionState::Committed,
                    resource_version: WireInteger::new(2),
                    ..original.1.clone()
                },
            );
        };

        let mut held = None;
        let mut metadata_committed = 0;
        while metadata_committed < 9 {
            let (mut stream, batch) = request(&listener);
            if batch.items[0].session.session_id == "content-0" {
                assert!(held.replace((stream, batch)).is_none());
            } else {
                assert!(batch.items[0].session.session_id.starts_with("metadata-"));
                committed(&mut stream, &batch);
                metadata_committed += 1;
            }
        }
        let (mut stream, batch) = held.expect("content page must be dispatched");
        committed(&mut stream, &batch);
    });
    coordinator.finish(Duration::from_secs(10)).await.unwrap();
    worker.join().unwrap();
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn failed_metadata_completion_drains_neighbors_before_returning_or_dispatching_more() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    } = fixture();
    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    let mut originals = Vec::new();
    for index in 0..9 {
        originals.push(
            retain_completion(
                &coordinator,
                &profile,
                &format!("metadata-{index}"),
                index + 1,
                &format!("web/packages/{index}.json"),
                DirectDependencyPhase::Visibility,
            )
            .await,
        );
    }
    let (refused, refusal) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let mut requests: Vec<_> = (0..8).map(|_| request(&listener)).collect();
        let (mut stream, batch) = requests.remove(0);
        let body = encode_direct_control(&DirectUploadResponse {
            operation_id: batch.operation_id,
            sessions: Vec::new(),
            grants: Vec::new(),
            errors: vec![DirectItemError {
                item_id: batch.items[0].operation_id.clone(),
                // A malformed refusal is fatal for the page. Unlike Denied,
                // it never triggers a credential refresh and replay.
                code: DirectItemErrorCode::Invalid,
            }],
        })
        .unwrap();
        write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
        stream.write_all(&body).unwrap();
        refused.send(()).unwrap();
        released.recv_timeout(Duration::from_secs(5)).unwrap();
        for (mut stream, batch) in requests {
            let original = originals
                .iter()
                .find(|(item, _)| item.session == batch.items[0].session)
                .unwrap();
            assert_eq!(batch.items[0], original.0);
            reply(
                &mut stream,
                &batch,
                DirectSessionStatus {
                    state: DirectSessionState::Committed,
                    resource_version: WireInteger::new(2),
                    ..original.1.clone()
                },
            );
        }
        listener
    });
    let mut work = tokio::spawn(async move {
        let result = coordinator.finish(Duration::from_secs(10)).await;
        (coordinator, result)
    });
    refusal.await.unwrap();
    tokio::select! {
        _ = &mut work => panic!("a refusal must not cancel dispatched neighbors"),
        _ = tokio::time::sleep(Duration::from_millis(100)) => {}
    }
    release.send(()).unwrap();
    let (coordinator, result) = work.await.unwrap();
    assert_eq!(result, Err(DirectClientError::Invalid));
    let listener = worker.join().unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn unavailable_item_replies_stay_pending_until_a_later_pass_commits() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    } = fixture();
    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    let (original, status) = retain_completion(
        &coordinator,
        &profile,
        "content-unavailable",
        1,
        "releases/1.0.0/release.json",
        DirectDependencyPhase::Content,
    )
    .await;

    let worker = std::thread::spawn(move || {
        // One whole retry budget of Unavailable item replies, then the next
        // barrier pass resends the exact original and it commits.
        let mut arrivals = Vec::new();
        for _ in 0..3 {
            let (mut stream, batch) = request(&listener);
            arrivals.push(std::time::Instant::now());
            assert_eq!(batch.items, vec![original.clone()]);
            let body = encode_direct_control(&DirectUploadResponse {
                operation_id: batch.operation_id,
                sessions: Vec::new(),
                grants: Vec::new(),
                errors: vec![DirectItemError {
                    item_id: original.operation_id.clone(),
                    code: DirectItemErrorCode::Unavailable,
                }],
            })
            .unwrap();
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
            stream.write_all(&body).unwrap();
        }
        let (mut stream, batch) = request(&listener);
        assert_eq!(batch.items, vec![original.clone()]);
        reply(
            &mut stream,
            &batch,
            DirectSessionStatus {
                state: DirectSessionState::Committed,
                resource_version: WireInteger::new(2),
                ..status
            },
        );
        arrivals
    });

    coordinator
        .finish_staged_content(Duration::from_secs(10))
        .await
        .unwrap();

    // Replays of the same Complete pause instead of landing back to back.
    let arrivals = worker.join().unwrap();
    assert!(arrivals[1] - arrivals[0] >= Duration::from_millis(200));
    assert!(arrivals[2] - arrivals[1] >= Duration::from_millis(450));
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

/// Writes one exact control reply and closes the local connection.
fn respond(stream: &mut TcpStream, response: &DirectUploadResponse) {
    let bytes = encode_direct_control(response).unwrap();
    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len()).unwrap();
    stream.write_all(&bytes).unwrap();
}

#[tokio::test]
async fn blocked_original_stays_pending_while_its_page_neighbor_commits() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        mut capabilities,
    } = fixture();
    capabilities.maximum_batch_items = 2;
    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    let blocked = retain_completion(
        &coordinator,
        &profile,
        "metadata-a-blocked",
        1,
        "web/packages/a.json",
        DirectDependencyPhase::Visibility,
    )
    .await;
    let neighbor = retain_completion(
        &coordinator,
        &profile,
        "metadata-b-neighbor",
        2,
        "web/packages/b.json",
        DirectDependencyPhase::Visibility,
    )
    .await;
    let committed = |original: &(DirectCompleteRequest, DirectSessionStatus)| DirectSessionStatus {
        state: DirectSessionState::Committed,
        resource_version: WireInteger::new(2),
        ..original.1.clone()
    };

    let worker = std::thread::spawn(move || {
        // The first page carries both originals. The server reports an
        // unknown effect for one of them, even beside a Committed status;
        // the other commits in the same reply.
        let (mut stream, batch) = request(&listener);
        assert_eq!(batch.items.len(), 2);
        assert!(batch.items.contains(&blocked.0) && batch.items.contains(&neighbor.0));
        respond(
            &mut stream,
            &DirectUploadResponse {
                operation_id: batch.operation_id,
                sessions: vec![committed(&blocked), committed(&neighbor)],
                grants: Vec::new(),
                errors: vec![DirectItemError {
                    item_id: blocked.0.operation_id.clone(),
                    code: DirectItemErrorCode::BlockedUnknown,
                }],
            },
        );

        // Only the refused original is resent, unchanged, and now commits.
        let (mut stream, batch) = request(&listener);
        assert_eq!(batch.items, vec![blocked.0.clone()]);
        reply(&mut stream, &batch, committed(&blocked));
        listener
    });

    coordinator.finish(Duration::from_secs(10)).await.unwrap();

    let listener = worker.join().unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "nothing is resent after every original committed"
    );
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn only_blocked_originals_fail_closed_after_bounded_patience() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    } = fixture();
    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    let blocked = retain_completion(
        &coordinator,
        &profile,
        "content-blocked",
        1,
        "nar/blocked.nar",
        DirectDependencyPhase::Content,
    )
    .await;

    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        let mut resends = 0;
        while stopped.try_recv().is_err() {
            let mut stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(error) => panic!("local completion listener: {error}"),
            };
            let batch = read_request(&mut stream);
            assert_eq!(batch.items, vec![blocked.0.clone()]);
            respond(
                &mut stream,
                &DirectUploadResponse {
                    operation_id: batch.operation_id,
                    sessions: vec![DirectSessionStatus {
                        state: DirectSessionState::StagedVerified,
                        resource_version: WireInteger::new(2),
                        ..blocked.1.clone()
                    }],
                    grants: Vec::new(),
                    errors: vec![DirectItemError {
                        item_id: blocked.0.operation_id.clone(),
                        code: DirectItemErrorCode::BlockedUnknown,
                    }],
                },
            );
            resends += 1;
        }
        resends
    });

    let started = std::time::Instant::now();
    let result = coordinator.finish(Duration::from_secs(30)).await;
    let elapsed = started.elapsed();
    stop.send(()).unwrap();
    let requests = worker.join().unwrap();

    assert_eq!(result, Err(DirectClientError::Blocked));
    assert!(
        requests >= 2,
        "the blocked original is resent so the server can re-read it"
    );
    assert!(
        elapsed >= super::barrier::BLOCKED_PATIENCE && elapsed < Duration::from_secs(10),
        "the barrier fails closed after its bounded patience, not its deadline"
    );
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

async fn retain_multipart_completion(
    coordinator: &DirectUploadCoordinator,
    profile: &DirectProviderProfile,
    session_id: &str,
    object_id: u64,
    path: &str,
) -> (DirectCompleteRequest, DirectSessionStatus) {
    let part_size = coordinator.part_size();
    let byte_size = part_size + 3;
    let target = DirectUploadTarget::PublicationObject {
        publication_id: "publication-1".into(),
        surface_object_id: WireInteger::new(object_id),
        path: path.into(),
    };
    let target_bytes = encode_direct_control(&target).unwrap();
    let intent = DirectUploadIntent {
        version: 1,
        client_operation_id: commitment(
            "object-operation",
            &[coordinator.store.run_id().as_bytes(), &target_bytes],
        ),
        target: target.clone(),
        expected_sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
        byte_size: WireInteger::new(byte_size),
        part_size: WireInteger::new(part_size),
        dependency_phase: DirectDependencyPhase::Content,
        transfer_mode: DirectTransferMode::DirectRequired,
    };
    let placement = DirectPlacementRef {
        placement_id: profile.placement_id,
        placement_fingerprint: "ab".repeat(32),
        placement_resource_version: profile.placement_resource_version,
        write_spec_version: profile.write_spec_version,
        binding_id: profile.binding_id,
        binding_resource_version: profile.binding_resource_version,
        binding_write_revision: profile.binding_write_revision,
        profile_fingerprint: profile.profile_fingerprint.clone(),
        private_policy_digest: profile.private_policy_digest.clone(),
        checksum_algorithm: profile.checksum_algorithm,
    };
    let session = DirectSessionRef {
        session_id: session_id.into(),
        logical_fingerprint: intent.fingerprint().unwrap(),
    };
    let original_status = DirectSessionStatus {
        session: session.clone(),
        resource_version: WireInteger::new(1),
        intent: intent.clone(),
        placements: vec![placement.clone()],
        state: DirectSessionState::Active,
        parts: Vec::new(),
        next_cursor: None,
        outstanding_grants: false,
    };
    coordinator.store.admit_intent(&intent).await.unwrap();
    coordinator
        .store
        .admit_session(&original_status)
        .await
        .unwrap();
    let parts = [
        DirectManifestPart {
            part: DirectPart {
                part_number: 1,
                offset: WireInteger::new(0),
                byte_size: WireInteger::new(part_size),
                sha256: intent.expected_sha256.clone(),
                checksum: DirectPartChecksum {
                    algorithm: DirectChecksumAlgorithm::Sha256,
                    value: intent.expected_sha256.clone(),
                },
            },
            etag: "\"original-etag-1\"".into(),
        },
        DirectManifestPart {
            part: DirectPart {
                part_number: 2,
                offset: WireInteger::new(part_size),
                byte_size: WireInteger::new(3),
                sha256: intent.expected_sha256.clone(),
                checksum: DirectPartChecksum {
                    algorithm: DirectChecksumAlgorithm::Sha256,
                    value: intent.expected_sha256.clone(),
                },
            },
            etag: "\"original-etag-2\"".into(),
        },
    ];
    for observed in &parts {
        coordinator
            .store
            .record_server_part(&session, &placement, observed)
            .await
            .unwrap();
    }
    let manifest_digest = canonical_manifest_digest(&intent, &placement, &parts).unwrap();
    let manifests = vec![DirectManifestCommitment {
        placement,
        manifest_digest,
        part_count: 2,
    }];
    let manifest_bytes = encode_direct_control(&manifests).unwrap();
    let manifest_commitment = hex::encode(Sha256::digest(&manifest_bytes));
    let original_complete = DirectCompleteRequest {
        session: session.clone(),
        operation_id: commitment(
            "complete",
            &[
                session.session_id.as_bytes(),
                session.logical_fingerprint.as_bytes(),
                manifest_commitment.as_bytes(),
            ],
        ),
        expected_resource_version: WireInteger::new(1),
        manifests,
    };

    coordinator
        .store
        .admit_complete(&original_complete)
        .await
        .unwrap();
    (original_complete, original_status)
}

#[tokio::test]
async fn single_part_content_completion_pages_overlap_in_parallel() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    } = fixture();
    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    let mut originals = Vec::new();
    for index in 0..9 {
        originals.push(
            retain_completion(
                &coordinator,
                &profile,
                &format!("content-{index}"),
                index + 1,
                &format!("nar/{index}.nar"),
                DirectDependencyPhase::Content,
            )
            .await,
        );
    }

    let worker = std::thread::spawn(move || {
        let mut seen = std::collections::BTreeSet::new();
        // Hold all eight parallel pages open before replying to prove single-part
        // Content completions overlap up to MAX_PARALLEL_COMPLETION_BATCHES.
        for count in [8, 1] {
            let requests: Vec<_> = (0..count).map(|_| request(&listener)).collect();
            for (mut stream, batch) in requests {
                assert_eq!(batch.items.len(), 1);
                let original = originals
                    .iter()
                    .find(|(item, _)| item.session == batch.items[0].session)
                    .unwrap();
                assert_eq!(batch.items[0], original.0);
                assert!(seen.insert(original.0.session.session_id.clone()));
                reply(
                    &mut stream,
                    &batch,
                    DirectSessionStatus {
                        state: DirectSessionState::Committed,
                        resource_version: WireInteger::new(2),
                        ..original.1.clone()
                    },
                );
            }
        }
        assert_eq!(seen.len(), 9);
    });

    coordinator
        .finish_staged_content(Duration::from_secs(10))
        .await
        .unwrap();
    worker.join().unwrap();
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn multipart_content_completion_pages_remain_serial_beside_single_part_content() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    } = fixture();
    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    // Place two multipart originals first in journal order, followed by two
    // single-part Content originals. Only the first multipart may start before
    // it receives a reply, while single-part pages proceed after it.
    let mut originals = vec![
        retain_multipart_completion(&coordinator, &profile, "a-multipart-0", 1, "nar/big-0.nar")
            .await,
        retain_multipart_completion(&coordinator, &profile, "b-multipart-1", 2, "nar/big-1.nar")
            .await,
    ];
    for index in 0..2 {
        originals.push(
            retain_completion(
                &coordinator,
                &profile,
                &format!("c-small-{index}"),
                index + 3,
                &format!("nar/small-{index}.nar"),
                DirectDependencyPhase::Content,
            )
            .await,
        );
    }

    let worker = std::thread::spawn(move || {
        let committed = |stream: &mut TcpStream, batch: &DirectBatch<DirectCompleteRequest>| {
            let original = originals
                .iter()
                .find(|(item, _)| item.session == batch.items[0].session)
                .unwrap();
            reply(
                stream,
                batch,
                DirectSessionStatus {
                    state: DirectSessionState::Committed,
                    resource_version: WireInteger::new(2),
                    ..original.1.clone()
                },
            );
        };

        // First multipart arrives and is held open; the second multipart must
        // NOT arrive while the first is still pending.
        let mut first_multipart = request(&listener);
        assert_eq!(
            first_multipart.1.items[0].session.session_id,
            "a-multipart-0"
        );
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "second multipart page must wait for first multipart page to finish"
        );
        committed(&mut first_multipart.0, &first_multipart.1);

        // Once the first multipart completes, the second multipart and both
        // single-part Content pages arrive concurrently.
        let remaining: Vec<_> = (0..3).map(|_| request(&listener)).collect();
        let mut seen = std::collections::BTreeSet::new();
        for (mut stream, batch) in remaining {
            assert!(seen.insert(batch.items[0].session.session_id.clone()));
            committed(&mut stream, &batch);
        }
        assert_eq!(seen.len(), 3);
    });

    coordinator
        .finish_staged_content(Duration::from_secs(10))
        .await
        .unwrap();
    worker.join().unwrap();
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn stage_batch_replays_rotated_attempt_generation_after_transient_unavailable() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    } = fixture();
    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();

    let source_path = directory.join("rotated-object.bin");
    std::fs::write(&source_path, b"abc").unwrap();
    let target = DirectUploadTarget::PublicationObject {
        publication_id: "publication-1".into(),
        surface_object_id: WireInteger::new(77),
        path: "nar/rotated.nar".into(),
    };
    let target_bytes = encode_direct_control(&target).unwrap();
    let base_op = commitment(
        "object-operation",
        &[coordinator.store.run_id().as_bytes(), &target_bytes],
    );
    let expected_gen1_op = aos_transfer::direct_upload::direct_attempt_operation_id(&base_op, 1)
        .expect("generation 1 operation id");
    let base_intent = DirectUploadIntent {
        version: 1,
        client_operation_id: base_op.clone(),
        target,
        expected_sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
        byte_size: WireInteger::new(3),
        part_size: WireInteger::new(coordinator.part_size()),
        dependency_phase: DirectDependencyPhase::Content,
        transfer_mode: DirectTransferMode::DirectRequired,
    };
    let discovery = coordinator.control.snapshot().await.unwrap();
    let source_file = aos_transfer::direct_upload::open_regular_source_file(&source_path).unwrap();
    let object = DirectUploadObject {
        intent: base_intent.clone(),
        discovery,
        placements: Vec::new(),
        source: aos_transfer::direct_upload::AdmittedSource::admit(
            source_file,
            base_intent.byte_size.get(),
            &base_intent.expected_sha256,
            base_intent.part_size.get(),
        )
        .await
        .unwrap(),
    };

    let placement = DirectPlacementRef {
        placement_id: profile.placement_id,
        placement_fingerprint: "ab".repeat(32),
        placement_resource_version: profile.placement_resource_version,
        write_spec_version: profile.write_spec_version,
        binding_id: profile.binding_id,
        binding_resource_version: profile.binding_resource_version,
        binding_write_revision: profile.binding_write_revision,
        profile_fingerprint: profile.profile_fingerprint.clone(),
        private_policy_digest: profile.private_policy_digest.clone(),
        checksum_algorithm: profile.checksum_algorithm,
    };
    let base_op_worker = base_op.clone();
    let gen1_op_worker = expected_gen1_op.clone();
    let worker = std::thread::spawn(move || {
        let mut seen_ops = Vec::new();
        let mut gen1_attempts = 0usize;
        loop {
            let deadline = std::time::Instant::now() + Duration::from_secs(15);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(std::time::Instant::now() < deadline, "timed out");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            let mut bytes = Vec::new();
            let mut header_end = None;
            let mut content_length = 0usize;
            let mut chunk = [0u8; 4096];
            while header_end.is_none() || bytes.len() < header_end.unwrap() + content_length {
                let read = stream.read(&mut chunk).unwrap();
                assert!(read > 0);
                bytes.extend_from_slice(&chunk[..read]);
                if header_end.is_none()
                    && let Some(pos) = bytes.windows(4).position(|window| window == b"\r\n\r\n")
                {
                    let head = std::str::from_utf8(&bytes[..pos]).unwrap();
                    content_length = head
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse().unwrap())
                        })
                        .unwrap();
                    header_end = Some(pos + 4);
                }
            }
            let body = &bytes[header_end.unwrap()..header_end.unwrap() + content_length];
            let batch: DirectBeginBatch = serde_json::from_slice(body).unwrap();
            assert_eq!(batch.items.len(), 1);
            let intent = &batch.items[0];
            seen_ops.push(intent.client_operation_id.clone());

            if intent.client_operation_id == base_op_worker {
                let response = DirectUploadResponse {
                    operation_id: batch.operation_id,
                    sessions: vec![DirectSessionStatus {
                        session: DirectSessionRef {
                            session_id: "session-gen0-aborted".into(),
                            logical_fingerprint: intent.fingerprint().unwrap(),
                        },
                        resource_version: WireInteger::new(1),
                        intent: intent.clone(),
                        placements: vec![placement.clone()],
                        state: DirectSessionState::Aborted,
                        parts: Vec::new(),
                        next_cursor: None,
                        outstanding_grants: false,
                    }],
                    grants: Vec::new(),
                    errors: Vec::new(),
                };
                let payload = encode_direct_control(&response).unwrap();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                )
                .unwrap();
                stream.write_all(&payload).unwrap();
                continue;
            }

            assert_eq!(
                intent.client_operation_id, gen1_op_worker,
                "stage_batch replay must re-resolve gen 1 instead of replaying gen 0"
            );
            gen1_attempts += 1;
            // Fail the entire first inner retry cycle with HTTP 503 so
            // `upload_direct_batch` returns `ControlUnavailable` and forces
            // `stage_batch` to replay the wave from the journal.
            if gen1_attempts <= 3 {
                let payload = br#"{"code":"unavailable","message":"transient outage"}"#;
                write!(
                    stream,
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                )
                .unwrap();
                stream.write_all(payload).unwrap();
                continue;
            }

            let response = DirectUploadResponse {
                operation_id: batch.operation_id,
                sessions: vec![DirectSessionStatus {
                    session: DirectSessionRef {
                        session_id: "session-gen1-committed".into(),
                        logical_fingerprint: intent.fingerprint().unwrap(),
                    },
                    resource_version: WireInteger::new(2),
                    intent: intent.clone(),
                    placements: vec![placement.clone()],
                    state: DirectSessionState::Committed,
                    parts: Vec::new(),
                    next_cursor: None,
                    outstanding_grants: false,
                }],
                grants: Vec::new(),
                errors: Vec::new(),
            };
            let payload = encode_direct_control(&response).unwrap();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            )
            .unwrap();
            stream.write_all(&payload).unwrap();
            break;
        }
        seen_ops
    });

    let statuses = coordinator.stage_batch(vec![object]).await.unwrap();
    let seen_ops = worker.join().unwrap();

    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].state, DirectSessionState::Committed);
    assert_eq!(statuses[0].intent.client_operation_id, expected_gen1_op);
    // Gen 0 was observed only once (before rotation); every subsequent attempt
    // including the `stage_batch` replay after `ControlUnavailable` used gen 1.
    assert_eq!(seen_ops[0], base_op);
    assert!(seen_ops[1..].iter().all(|op| op == &expected_gen1_op));
    assert_eq!(seen_ops.len(), 5);

    // `active_attempt_intent` is idempotent for both base (gen 0) and rotated (gen 1) intents.
    let from_base = coordinator
        .store
        .active_attempt_intent(&base_intent)
        .await
        .unwrap();
    assert_eq!(from_base.client_operation_id, expected_gen1_op);
    let from_gen1 = coordinator
        .store
        .active_attempt_intent(&from_base)
        .await
        .unwrap();
    assert_eq!(from_gen1.client_operation_id, expected_gen1_op);

    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn barrier_skips_server_verified_stale_checkpoint_entries_and_completes_active_ones() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    } = fixture();
    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();

    // Seed two retained completions from an earlier interrupted run:
    // object 1 is already verified on the server (and its old session may be
    // expired/aborted), while object 2 still needs completion.
    let stale_verified = retain_completion(
        &coordinator,
        &profile,
        "stale-verified-session",
        1,
        "nar/already-verified.nar",
        DirectDependencyPhase::Content,
    )
    .await;
    let active = retain_completion(
        &coordinator,
        &profile,
        "active-pending-session",
        2,
        "nar/still-pending.nar",
        DirectDependencyPhase::Content,
    )
    .await;

    coordinator
        .record_verified_objects([DirectVerifiedObject {
            target: stale_verified.1.intent.target.clone(),
            sha256: stale_verified.1.intent.expected_sha256.clone(),
            byte_size: stale_verified.1.intent.byte_size.get(),
        }])
        .unwrap();

    let active_expected = active.0.clone();
    let active_status = active.1.clone();
    let worker = std::thread::spawn(move || {
        // Only the active (unverified) completion may be sent to the server;
        // the server-verified stale entry must never be replayed.
        let (mut stream, batch) = request(&listener);
        assert_eq!(batch.items, vec![active_expected]);
        reply(
            &mut stream,
            &batch,
            DirectSessionStatus {
                state: DirectSessionState::Committed,
                resource_version: WireInteger::new(2),
                ..active_status
            },
        );
        listener
    });

    coordinator
        .finish_staged_content(Duration::from_secs(10))
        .await
        .unwrap();
    coordinator.finish(Duration::from_secs(10)).await.unwrap();

    let listener = worker.join().unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "stale verified completion must never be sent"
    );
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn barrier_does_not_skip_retained_completion_when_verified_digest_or_size_differs() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    } = fixture();
    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    let retained = retain_completion(
        &coordinator,
        &profile,
        "digest-mismatch-session",
        1,
        "nar/changed.nar",
        DirectDependencyPhase::Content,
    )
    .await;

    // Recording a different sha256 or byte_size for the same target must NOT
    // suppress barrier verification of the retained completion.
    coordinator
        .record_verified_objects([
            DirectVerifiedObject {
                target: retained.1.intent.target.clone(),
                sha256: "00".repeat(32),
                byte_size: retained.1.intent.byte_size.get(),
            },
            DirectVerifiedObject {
                target: retained.1.intent.target.clone(),
                sha256: retained.1.intent.expected_sha256.clone(),
                byte_size: retained.1.intent.byte_size.get() + 1,
            },
        ])
        .unwrap();

    let expected = retained.0.clone();
    let status = retained.1.clone();
    let worker = std::thread::spawn(move || {
        let (mut stream, batch) = request(&listener);
        assert_eq!(batch.items, vec![expected]);
        reply(
            &mut stream,
            &batch,
            DirectSessionStatus {
                state: DirectSessionState::Committed,
                resource_version: WireInteger::new(2),
                ..status
            },
        );
    });

    coordinator.finish(Duration::from_secs(10)).await.unwrap();
    worker.join().unwrap();
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn stage_rotates_aborted_retained_completion_to_next_generation_and_reuploads() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    } = fixture();
    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();

    let source_path = directory.join("aborted-resume.bin");
    std::fs::write(&source_path, b"abc").unwrap();
    let (old_complete, old_status) = retain_completion(
        &coordinator,
        &profile,
        "session-gen0-aborted",
        91,
        "nar/aborted-resume.nar",
        DirectDependencyPhase::Content,
    )
    .await;
    let expected_gen1_op = aos_transfer::direct_upload::direct_attempt_operation_id(
        &old_status.intent.client_operation_id,
        1,
    )
    .unwrap();
    let placement = old_status.placements[0].clone();
    let target = old_status.intent.target.clone();
    let sha256 = old_status.intent.expected_sha256.clone();

    let worker = std::thread::spawn(move || {
        // 1. Probing the retained gen-0 completion receives terminal Aborted.
        let (mut stream, complete_batch) = request(&listener);
        assert_eq!(complete_batch.items, vec![old_complete]);
        reply(
            &mut stream,
            &complete_batch,
            DirectSessionStatus {
                state: DirectSessionState::Aborted,
                resource_version: WireInteger::new(2),
                ..old_status
            },
        );

        // 2. Coordinator rotates to gen 1 and begins a fresh session that
        //    commits directly (avoiding external provider I/O in this test).
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("{error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        let mut bytes = Vec::new();
        let mut header_end = None;
        let mut content_length = 0usize;
        let mut chunk = [0u8; 4096];
        while header_end.is_none() || bytes.len() < header_end.unwrap() + content_length {
            let read = stream.read(&mut chunk).unwrap();
            assert!(read > 0);
            bytes.extend_from_slice(&chunk[..read]);
            if header_end.is_none()
                && let Some(pos) = bytes.windows(4).position(|window| window == b"\r\n\r\n")
            {
                let head = std::str::from_utf8(&bytes[..pos]).unwrap();
                assert!(head.starts_with("POST /aos.hub.v1.DirectUploadService/BeginBatch "));
                content_length = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse().unwrap())
                    })
                    .unwrap();
                header_end = Some(pos + 4);
            }
        }
        let body = &bytes[header_end.unwrap()..header_end.unwrap() + content_length];
        let begin: DirectBeginBatch = decode_direct_control(body).unwrap();
        assert_eq!(begin.items.len(), 1);
        assert_eq!(begin.items[0].client_operation_id, expected_gen1_op);

        let response = DirectUploadResponse {
            operation_id: begin.operation_id,
            sessions: vec![DirectSessionStatus {
                session: DirectSessionRef {
                    session_id: "session-gen1-committed".into(),
                    logical_fingerprint: begin.items[0].fingerprint().unwrap(),
                },
                resource_version: WireInteger::new(2),
                intent: begin.items[0].clone(),
                placements: vec![placement],
                state: DirectSessionState::Committed,
                parts: Vec::new(),
                next_cursor: None,
                outstanding_grants: false,
            }],
            grants: Vec::new(),
            errors: Vec::new(),
        };
        respond(&mut stream, &response);
        listener
    });

    coordinator
        .stage_paths(vec![super::super::DirectStagePath {
            source: source_path,
            expected_sha256: Some(sha256),
            target,
            phase: DirectDependencyPhase::Content,
        }])
        .await
        .unwrap();

    let listener = worker.join().unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(
        coordinator.store.retained_record_count().await.unwrap(),
        0,
        "rotated session that committed must prune both aborted and committed rows"
    );
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn finish_prunes_committed_records_and_preserves_unresolved_blocked_records_across_restart() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        mut capabilities,
    } = fixture();
    capabilities.maximum_batch_items = 2;

    let coordinator = DirectUploadCoordinator::open(
        &hub,
        capabilities.clone(),
        &checkpoint,
        ProviderOptions::default(),
    )
    .await
    .unwrap();
    let initial_run_id = coordinator.store.run_id();

    let committed = retain_completion(
        &coordinator,
        &profile,
        "a-committed",
        1,
        "nar/committed.nar",
        DirectDependencyPhase::Content,
    )
    .await;
    let blocked = retain_completion(
        &coordinator,
        &profile,
        "b-blocked",
        2,
        "nar/blocked.nar",
        DirectDependencyPhase::Content,
    )
    .await;

    let committed_clone = committed.clone();
    let blocked_clone = blocked.clone();
    let worker = std::thread::spawn(move || {
        // First pass: session `a-committed` settles as Committed while
        // `b-blocked` returns BlockedUnknown.
        let (mut stream, batch) = request(&listener);
        assert_eq!(batch.items.len(), 2);
        let response = DirectUploadResponse {
            operation_id: batch.operation_id,
            sessions: vec![DirectSessionStatus {
                state: DirectSessionState::Committed,
                resource_version: WireInteger::new(2),
                ..committed_clone.1
            }],
            grants: Vec::new(),
            errors: vec![DirectItemError {
                item_id: blocked_clone.0.operation_id.clone(),
                code: DirectItemErrorCode::BlockedUnknown,
            }],
        };
        respond(&mut stream, &response);

        // Subsequent retries of `b-blocked` keep returning BlockedUnknown until
        // BLOCKED_PATIENCE expires and the barrier fails closed.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let batch = read_request(&mut stream);
                    assert_eq!(batch.items, vec![blocked_clone.0.clone()]);
                    let response = DirectUploadResponse {
                        operation_id: batch.operation_id,
                        sessions: Vec::new(),
                        grants: Vec::new(),
                        errors: vec![DirectItemError {
                            item_id: blocked_clone.0.operation_id.clone(),
                            code: DirectItemErrorCode::BlockedUnknown,
                        }],
                    };
                    respond(&mut stream, &response);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("listener accept failed: {error}"),
            }
        }
    });

    let err = coordinator
        .finish(Duration::from_secs(10))
        .await
        .unwrap_err();
    assert_eq!(err, DirectClientError::Blocked);

    // The committed session was pruned while the unresolved blocked session
    // and the original run_id remain strictly preserved for reconciliation.
    assert_eq!(coordinator.store.run_id(), initial_run_id);
    let page = coordinator.store.completion_page(None, 16).await.unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].request, blocked.0);
    drop(coordinator);

    let reopened =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    assert_eq!(reopened.store.run_id(), initial_run_id);
    let reopened_page = reopened.store.completion_page(None, 16).await.unwrap();
    assert_eq!(reopened_page.items.len(), 1);
    assert_eq!(reopened_page.items[0].request, blocked.0);
    drop(reopened);

    worker.join().unwrap();
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn rerunning_upload_on_same_journal_after_clean_finish_rotates_run_id_with_zero_stale_rows() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    } = fixture();

    // Run 1: retain a completion for target path `nar/reused.nar`, finish
    // cleanly, and verify all rows are pruned and run_id rotates.
    let run1 = DirectUploadCoordinator::open(
        &hub,
        capabilities.clone(),
        &checkpoint,
        ProviderOptions::default(),
    )
    .await
    .unwrap();
    let run1_id = run1.store.run_id();
    let (run1_complete, run1_status) = retain_completion(
        &run1,
        &profile,
        "run1-session",
        1,
        "nar/reused.nar",
        DirectDependencyPhase::Content,
    )
    .await;

    let run2_body = b"updated-content-for-same-target";
    let run2_sha = hex::encode(Sha256::digest(run2_body));
    let source_path = directory.join("reused.nar");
    std::fs::write(&source_path, run2_body).unwrap();

    let placement = run1_status.placements[0].clone();
    let target = run1_status.intent.target.clone();
    let run1_op_id = run1_status.intent.client_operation_id.clone();

    let worker = std::thread::spawn(move || {
        // Run 1 finish(): CompleteBatch -> Committed.
        let (mut stream, batch) = request(&listener);
        assert_eq!(batch.items, vec![run1_complete]);
        reply(
            &mut stream,
            &batch,
            DirectSessionStatus {
                state: DirectSessionState::Committed,
                resource_version: WireInteger::new(2),
                ..run1_status
            },
        );

        // Run 2 stage_paths(): BeginBatch for the SAME target with updated
        // bytes must carry a fresh client_operation_id (different from run 1).
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("{error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        let mut bytes = Vec::new();
        let mut header_end = None;
        let mut content_length = 0usize;
        let mut chunk = [0u8; 4096];
        while header_end.is_none() || bytes.len() < header_end.unwrap() + content_length {
            let read = stream.read(&mut chunk).unwrap();
            assert!(read > 0);
            bytes.extend_from_slice(&chunk[..read]);
            if header_end.is_none()
                && let Some(pos) = bytes.windows(4).position(|window| window == b"\r\n\r\n")
            {
                let head = std::str::from_utf8(&bytes[..pos]).unwrap();
                assert!(head.starts_with("POST /aos.hub.v1.DirectUploadService/BeginBatch "));
                content_length = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse().unwrap())
                    })
                    .unwrap();
                header_end = Some(pos + 4);
            }
        }
        let body = &bytes[header_end.unwrap()..header_end.unwrap() + content_length];
        let begin: DirectBeginBatch = decode_direct_control(body).unwrap();
        assert_eq!(begin.items.len(), 1);
        assert_ne!(
            begin.items[0].client_operation_id, run1_op_id,
            "run 2 must derive a fresh client_operation_id after run 1 rotated run_id"
        );
        let response = DirectUploadResponse {
            operation_id: begin.operation_id,
            sessions: vec![DirectSessionStatus {
                session: DirectSessionRef {
                    session_id: "run2-session".into(),
                    logical_fingerprint: begin.items[0].fingerprint().unwrap(),
                },
                resource_version: WireInteger::new(2),
                intent: begin.items[0].clone(),
                placements: vec![placement],
                state: DirectSessionState::Committed,
                parts: Vec::new(),
                next_cursor: None,
                outstanding_grants: false,
            }],
            grants: Vec::new(),
            errors: Vec::new(),
        };
        respond(&mut stream, &response);
        listener
    });

    run1.finish(Duration::from_secs(5)).await.unwrap();
    assert_eq!(run1.store.retained_record_count().await.unwrap(), 0);
    let run2_expected_id = run1.store.run_id();
    assert_ne!(run2_expected_id, run1_id);
    drop(run1);

    // Run 2 reopens the EXACT same journal path and uploads updated content
    // for the same logical target cleanly, then finishes with zero rows left.
    let run2 =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    assert_eq!(run2.store.run_id(), run2_expected_id);
    run2.stage_paths(vec![super::super::DirectStagePath {
        source: source_path,
        expected_sha256: Some(run2_sha),
        target,
        phase: DirectDependencyPhase::Content,
    }])
    .await
    .unwrap();
    run2.finish(Duration::from_secs(5)).await.unwrap();
    assert_eq!(run2.store.retained_record_count().await.unwrap(), 0);
    assert_ne!(run2.store.run_id(), run2_expected_id);

    let listener = worker.join().unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    drop(run2);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn reconcile_resumed_prunes_committed_and_expired_sessions_while_preserving_pending() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        mut capabilities,
    } = fixture();
    capabilities.maximum_batch_items = 4;

    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();

    let committed_path = directory.join("committed.bin");
    let expired_path = directory.join("expired.bin");
    let pending_path = directory.join("pending.bin");
    for path in [&committed_path, &expired_path, &pending_path] {
        std::fs::write(path, b"abc").unwrap();
    }

    let (committed_req, committed_status) = retain_completion(
        &coordinator,
        &profile,
        "resumed-committed",
        10,
        "nar/resumed-committed.nar",
        DirectDependencyPhase::Content,
    )
    .await;
    let (expired_req, expired_status) = retain_completion(
        &coordinator,
        &profile,
        "resumed-expired",
        11,
        "nar/resumed-expired.nar",
        DirectDependencyPhase::Content,
    )
    .await;
    let (pending_req, pending_status) = retain_completion(
        &coordinator,
        &profile,
        "resumed-pending",
        12,
        "nar/resumed-pending.nar",
        DirectDependencyPhase::Content,
    )
    .await;

    let expected_gen1_op = aos_transfer::direct_upload::direct_attempt_operation_id(
        &expired_status.intent.client_operation_id,
        1,
    )
    .unwrap();
    let placement = expired_status.placements[0].clone();
    let sha256 = committed_status.intent.expected_sha256.clone();
    let targets = (
        committed_status.intent.target.clone(),
        expired_status.intent.target.clone(),
        pending_status.intent.target.clone(),
    );

    let read_http = |listener: &TcpListener| -> (TcpStream, String, Vec<u8>) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("{error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        let mut bytes = Vec::new();
        let mut header_end = None;
        let mut content_length = 0usize;
        let mut first_line = String::new();
        let mut chunk = [0u8; 4096];
        while header_end.is_none() || bytes.len() < header_end.unwrap() + content_length {
            let read = stream.read(&mut chunk).unwrap();
            assert!(read > 0);
            bytes.extend_from_slice(&chunk[..read]);
            if header_end.is_none()
                && let Some(pos) = bytes.windows(4).position(|window| window == b"\r\n\r\n")
            {
                let head = std::str::from_utf8(&bytes[..pos]).unwrap();
                first_line = head.lines().next().unwrap().to_owned();
                content_length = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse().unwrap())
                    })
                    .unwrap();
                header_end = Some(pos + 4);
            }
        }
        let body = bytes[header_end.unwrap()..header_end.unwrap() + content_length].to_vec();
        (stream, first_line, body)
    };

    let worker = std::thread::spawn(move || {
        // 1. reconcile_resumed probes all 3 completions in one CompleteBatch.
        let (mut stream, line, body) = read_http(&listener);
        assert!(line.starts_with("POST /aos.hub.v1.DirectUploadService/CompleteBatch "));
        let probe: DirectBatch<DirectCompleteRequest> = decode_direct_control(&body).unwrap();
        assert_eq!(probe.items.len(), 3);
        let probe_reply = DirectUploadResponse {
            operation_id: probe.operation_id,
            sessions: vec![
                DirectSessionStatus {
                    state: DirectSessionState::Committed,
                    resource_version: WireInteger::new(2),
                    ..committed_status
                },
                DirectSessionStatus {
                    state: DirectSessionState::Freezing,
                    resource_version: WireInteger::new(2),
                    ..pending_status.clone()
                },
            ],
            grants: Vec::new(),
            errors: vec![DirectItemError {
                item_id: expired_req.session.session_id.clone(),
                code: DirectItemErrorCode::Expired,
            }],
        };
        respond(&mut stream, &probe_reply);

        // 2. Expired session triggers StatusBatch -> Active, then Abort -> Aborted.
        let (mut stream, line, body) = read_http(&listener);
        assert!(line.starts_with("POST /aos.hub.v1.DirectUploadService/StatusBatch "));
        let status_req: DirectBatch<DirectStatusQuery> = decode_direct_control(&body).unwrap();
        respond(
            &mut stream,
            &DirectUploadResponse {
                operation_id: status_req.operation_id,
                sessions: vec![DirectSessionStatus {
                    state: DirectSessionState::Active,
                    resource_version: WireInteger::new(1),
                    ..expired_status.clone()
                }],
                grants: Vec::new(),
                errors: Vec::new(),
            },
        );

        let (mut stream, line, body) = read_http(&listener);
        assert!(line.starts_with("POST /aos.hub.v1.DirectUploadService/Abort "));
        let abort_req: DirectBatch<DirectAbortRequest> = decode_direct_control(&body).unwrap();
        respond(
            &mut stream,
            &DirectUploadResponse {
                operation_id: abort_req.operation_id,
                sessions: vec![DirectSessionStatus {
                    state: DirectSessionState::Aborted,
                    resource_version: WireInteger::new(2),
                    ..expired_status
                }],
                grants: Vec::new(),
                errors: Vec::new(),
            },
        );

        // 3. Rotated gen-1 BeginBatch for the expired object commits cleanly.
        let (mut stream, line, body) = read_http(&listener);
        assert!(line.starts_with("POST /aos.hub.v1.DirectUploadService/BeginBatch "));
        let begin: DirectBeginBatch = decode_direct_control(&body).unwrap();
        assert_eq!(begin.items.len(), 1);
        assert_eq!(begin.items[0].client_operation_id, expected_gen1_op);
        respond(
            &mut stream,
            &DirectUploadResponse {
                operation_id: begin.operation_id,
                sessions: vec![DirectSessionStatus {
                    session: DirectSessionRef {
                        session_id: "resumed-expired-gen1".into(),
                        logical_fingerprint: begin.items[0].fingerprint().unwrap(),
                    },
                    resource_version: WireInteger::new(2),
                    intent: begin.items[0].clone(),
                    placements: vec![placement],
                    state: DirectSessionState::Committed,
                    parts: Vec::new(),
                    next_cursor: None,
                    outstanding_grants: false,
                }],
                grants: Vec::new(),
                errors: Vec::new(),
            },
        );

        // 4. Final finish() only sees the still-pending session (both the
        //    committed session and the expired->rotated session were pruned!).
        let (mut stream, line, body) = read_http(&listener);
        assert!(line.starts_with("POST /aos.hub.v1.DirectUploadService/CompleteBatch "));
        let finish_batch: DirectBatch<DirectCompleteRequest> =
            decode_direct_control(&body).unwrap();
        assert_eq!(finish_batch.items, vec![pending_req]);
        respond(
            &mut stream,
            &DirectUploadResponse {
                operation_id: finish_batch.operation_id,
                sessions: vec![DirectSessionStatus {
                    state: DirectSessionState::Committed,
                    resource_version: WireInteger::new(3),
                    ..pending_status
                }],
                grants: Vec::new(),
                errors: Vec::new(),
            },
        );

        let _ = committed_req;
        listener
    });

    coordinator
        .stage_paths(vec![
            super::super::DirectStagePath {
                source: committed_path,
                expected_sha256: Some(sha256.clone()),
                target: targets.0,
                phase: DirectDependencyPhase::Content,
            },
            super::super::DirectStagePath {
                source: expired_path,
                expected_sha256: Some(sha256.clone()),
                target: targets.1,
                phase: DirectDependencyPhase::Content,
            },
            super::super::DirectStagePath {
                source: pending_path,
                expected_sha256: Some(sha256),
                target: targets.2,
                phase: DirectDependencyPhase::Content,
            },
        ])
        .await
        .unwrap();

    // Right after stage_paths (before finish): only `resumed-pending` remains
    // in SQLite; `resumed-committed` and `resumed-expired` (gen0 + gen1) are
    // already pruned.
    let remaining_before_finish = coordinator.store.completion_page(None, 16).await.unwrap();
    assert_eq!(remaining_before_finish.items.len(), 1);
    assert_eq!(
        remaining_before_finish.items[0].request.session.session_id,
        "resumed-pending"
    );

    coordinator.finish(Duration::from_secs(5)).await.unwrap();
    assert_eq!(coordinator.store.retained_record_count().await.unwrap(), 0);

    let listener = worker.join().unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}
