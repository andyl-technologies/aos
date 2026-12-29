//! Exercises overlapping Content staging and background completion over HTTP.

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};

use aos_transfer::direct_upload::DirectRetainedCompletion;

use super::background::{BackgroundCompletion, Backoff};
use super::completion_tests::{Fixture, fixture, reply, request, retain_completion};
use super::*;

const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/// Accepts one BeginBatch and returns its connection and decoded body.
fn begin_request(listener: &TcpListener, wait: Duration) -> Option<(TcpStream, DirectBeginBatch)> {
    let deadline = std::time::Instant::now() + wait;
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("local begin listener: {error}"),
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    let mut bytes = Vec::new();
    loop {
        let mut chunk = [0; 4096];
        let count = stream.read(&mut chunk).unwrap();
        assert_ne!(count, 0);
        bytes.extend_from_slice(&chunk[..count]);
        let Some(end) = bytes.windows(4).position(|bytes| bytes == b"\r\n\r\n") else {
            continue;
        };
        let headers = String::from_utf8_lossy(&bytes[..end]);
        assert!(headers.starts_with("POST /aos.hub.v1.DirectUploadService/BeginBatch "));
        let length = headers
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length: ")
                    .and_then(|value| value.parse::<usize>().ok())
            })
            .unwrap();
        if bytes.len() == end + 4 + length {
            return Some((stream, decode_direct_control(&bytes[end + 4..]).unwrap()));
        }
    }
}

/// Ends one control request before any provider effect.
fn refuse(mut stream: TcpStream) {
    stream
        .write_all(b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .unwrap();
}

/// Admits one publication Content source for `stage`.
async fn content_file(path: &std::path::Path, object_id: u64, sha256: &str) -> DirectStageFile {
    let byte_size = std::fs::metadata(path).unwrap().len();
    let source = AdmittedSource::admit(
        std::fs::File::open(path).unwrap(),
        byte_size,
        sha256,
        8 * 1024 * 1024,
    )
    .await
    .unwrap();

    DirectStageFile {
        target: DirectUploadTarget::PublicationObject {
            publication_id: "publication-1".into(),
            surface_object_id: WireInteger::new(object_id),
            path: format!("nar/{object_id}.nar"),
        },
        source,
        phase: DirectDependencyPhase::Content,
    }
}

fn retained(original: &(DirectCompleteRequest, DirectSessionStatus)) -> DirectRetainedCompletion {
    DirectRetainedCompletion {
        request: original.0.clone(),
        intent: original.1.intent.clone(),
    }
}

fn status(
    original: &(DirectCompleteRequest, DirectSessionStatus),
    state: DirectSessionState,
) -> DirectSessionStatus {
    DirectSessionStatus {
        state,
        resource_version: WireInteger::new(2),
        ..original.1.clone()
    }
}

/// Installs a short resend schedule so tests observe several resends quickly.
fn fast_background(coordinator: &mut DirectUploadCoordinator) {
    coordinator.background = BackgroundCompletion::new(Backoff {
        initial: Duration::from_millis(10),
        maximum: Duration::from_millis(40),
    });
}

/// Waits, as the staging side of a test, until `count` originals committed.
async fn committed_count(coordinator: &DirectUploadCoordinator, count: usize) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while coordinator.background.committed().len() < count {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("background completion must commit while staging continues");
}

fn assert_no_request(listener: &TcpListener) {
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn single_part_content_batches_begin_concurrently() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        capabilities,
        ..
    } = fixture();
    let source = directory.join("source.nar");
    std::fs::write(&source, b"abc").unwrap();
    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    let mut files = Vec::new();
    for object_id in 1..=(staging::MAX_PARALLEL_CONTENT_BATCHES as u64 + 1) {
        files.push(content_file(&source, object_id, ABC_SHA256).await);
    }

    // One-item server batches split the wave into one batch per file. The
    // Content bound of Begins must arrive before the first one is answered,
    // and no further Content batch starts beside them.
    let worker = std::thread::spawn(move || {
        let begins: Vec<_> = (0..staging::MAX_PARALLEL_CONTENT_BATCHES)
            .map(|_| begin_request(&listener, Duration::from_secs(5)).expect("concurrent begin"))
            .collect();
        assert!(
            begin_request(&listener, Duration::from_millis(200)).is_none(),
            "Content batches exceeded their in-flight bound"
        );
        for (stream, begin) in begins {
            assert_eq!(begin.items.len(), 1);
            assert_eq!(
                begin.items[0].dependency_phase,
                DirectDependencyPhase::Content
            );
            refuse(stream);
        }
        listener
    });

    let result = coordinator.stage(files).await;
    let listener = worker.join().unwrap();

    assert!(result.is_err(), "refused begins must fail the wave");
    assert_no_request(&listener);
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn multipart_content_keeps_one_batch_beside_overlapping_single_part_batches() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        capabilities,
        ..
    } = fixture();
    let small = directory.join("small.nar");
    std::fs::write(&small, b"abc").unwrap();
    let large = directory.join("large.nar");
    let large_body = vec![7u8; 8 * 1024 * 1024 + 1];
    std::fs::write(&large, &large_body).unwrap();
    let large_sha256 = hex::encode(Sha256::digest(&large_body));
    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    assert_eq!(coordinator.part_size(), 8 * 1024 * 1024);
    let mut files = vec![
        content_file(&large, 1, &large_sha256).await,
        content_file(&large, 2, &large_sha256).await,
    ];
    for object_id in 3..=(staging::MAX_PARALLEL_CONTENT_BATCHES as u64 + 2) {
        files.push(content_file(&small, object_id, ABC_SHA256).await);
    }

    let worker = std::thread::spawn(move || {
        // The serial multipart batch shares the Content bound with a
        // single-part batch; the second multipart batch must not start.
        let begins: Vec<_> = (0..staging::MAX_PARALLEL_CONTENT_BATCHES)
            .map(|_| begin_request(&listener, Duration::from_secs(5)).expect("concurrent begin"))
            .collect();
        let multipart = begins
            .iter()
            .filter(|(_, begin)| begin.items[0].byte_size.get() > 8 * 1024 * 1024)
            .count();
        assert_eq!(multipart, 1, "multipart batches stay serial");
        assert!(
            begin_request(&listener, Duration::from_millis(200)).is_none(),
            "a second multipart or extra Content batch started"
        );
        for (stream, _) in begins {
            refuse(stream);
        }
        listener
    });

    let result = coordinator.stage(files).await;
    let listener = worker.join().unwrap();

    assert!(result.is_err(), "refused begins must fail the wave");
    assert_no_request(&listener);
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn background_completion_commits_staged_content_before_the_final_barrier() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    } = fixture();
    let mut coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    fast_background(&mut coordinator);
    let mut originals = Vec::new();
    for index in 0..2 {
        originals.push(
            retain_completion(
                &coordinator,
                &profile,
                &format!("content-{index}"),
                index + 1,
                &format!("nar/content-{index}.nar"),
                DirectDependencyPhase::Content,
            )
            .await,
        );
    }
    coordinator
        .background
        .enqueue(originals.iter().map(retained).collect());

    // Verification is still pending on the first resend of each original and
    // finished on the next; both resends carry the exact original.
    let expected = originals.clone();
    let worker = std::thread::spawn(move || {
        for state in [
            DirectSessionState::StagedVerified,
            DirectSessionState::Committed,
        ] {
            // Pages may arrive one at a time, so answer each as it arrives.
            for _ in 0..2 {
                let (mut stream, batch) = request(&listener);
                assert_eq!(batch.items.len(), 1);
                let original = expected
                    .iter()
                    .find(|original| original.0 == batch.items[0])
                    .expect("background resend changed an original");
                reply(&mut stream, &batch, status(original, state));
            }
        }
        listener
    });

    // Staging stands in for later waves: it ends once both originals commit.
    coordinator
        .with_background_completion(async {
            committed_count(&coordinator, 2).await;
            Ok::<_, DirectClientError>(())
        })
        .await
        .unwrap();
    let listener = worker.join().unwrap();
    assert_eq!(coordinator.background.commits(), 2);

    // The barrier still reads both originals but has nothing left to resend.
    coordinator.finish(Duration::from_secs(5)).await.unwrap();
    assert_no_request(&listener);
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn background_visibility_waits_for_the_content_barrier() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    } = fixture();
    let mut coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    fast_background(&mut coordinator);
    let content = retain_completion(
        &coordinator,
        &profile,
        "a-content",
        1,
        "nar/content.nar",
        DirectDependencyPhase::Content,
    )
    .await;
    let pointer = retain_completion(
        &coordinator,
        &profile,
        "b-visibility",
        2,
        "HEAD",
        DirectDependencyPhase::Visibility,
    )
    .await;

    // Before any Content barrier, a Visibility original is never re-driven.
    coordinator.background.enqueue(vec![retained(&pointer)]);
    coordinator
        .with_background_completion(async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            Ok::<_, DirectClientError>(())
        })
        .await
        .unwrap();
    assert_no_request(&listener);

    let (content_original, pointer_original) = (content.clone(), pointer.clone());
    let worker = std::thread::spawn(move || {
        let (mut stream, batch) = request(&listener);
        assert_eq!(batch.items, vec![content_original.0.clone()]);
        reply(
            &mut stream,
            &batch,
            status(&content_original, DirectSessionState::Committed),
        );
        let (mut stream, batch) = request(&listener);
        assert_eq!(batch.items, vec![pointer_original.0.clone()]);
        reply(
            &mut stream,
            &batch,
            status(&pointer_original, DirectSessionState::Committed),
        );
        listener
    });

    // The Content barrier opens Visibility for later background pages.
    coordinator
        .finish_staged_content(Duration::from_secs(5))
        .await
        .unwrap();
    coordinator.background.enqueue(vec![retained(&pointer)]);
    coordinator
        .with_background_completion(async {
            committed_count(&coordinator, 2).await;
            Ok::<_, DirectClientError>(())
        })
        .await
        .unwrap();
    let listener = worker.join().unwrap();

    coordinator.finish(Duration::from_secs(5)).await.unwrap();
    assert_no_request(&listener);
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn staging_failure_drains_a_dispatched_background_page() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    } = fixture();
    let mut coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    fast_background(&mut coordinator);
    let content = retain_completion(
        &coordinator,
        &profile,
        "content-0",
        1,
        "nar/content-0.nar",
        DirectDependencyPhase::Content,
    )
    .await;
    coordinator.background.enqueue(vec![retained(&content)]);

    let (dispatched, observed) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let original = content.clone();
    let worker = std::thread::spawn(move || {
        let (mut stream, batch) = request(&listener);
        dispatched.send(()).unwrap();
        released.recv_timeout(Duration::from_secs(5)).unwrap();
        reply(
            &mut stream,
            &batch,
            status(&original, DirectSessionState::Committed),
        );
        listener
    });

    // Staging fails while the background page is still waiting for a reply.
    let mut work = tokio::spawn(async move {
        let result = coordinator
            .with_background_completion(async {
                observed.await.unwrap();
                Err::<(), _>(DirectClientError::Blocked)
            })
            .await;
        (coordinator, result)
    });
    tokio::select! {
        _ = &mut work => panic!("a staging failure must not abandon a dispatched page"),
        () = tokio::time::sleep(Duration::from_millis(100)) => {}
    }
    release.send(()).unwrap();
    let (coordinator, result) = work.await.unwrap();
    let listener = worker.join().unwrap();

    assert_eq!(result, Err(DirectClientError::Blocked));
    assert_eq!(coordinator.background.commits(), 1);
    assert_no_request(&listener);
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn background_completion_overlaps_up_to_four_concurrent_pages() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        capabilities,
    } = fixture();
    let mut coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    fast_background(&mut coordinator);
    let total = background::MAX_BACKGROUND_COMPLETION_PAGES + 2;
    let mut originals = Vec::new();
    for index in 0..total {
        originals.push(
            retain_completion(
                &coordinator,
                &profile,
                &format!("bg-content-{index}"),
                index as u64 + 1,
                &format!("nar/bg-content-{index}.nar"),
                DirectDependencyPhase::Content,
            )
            .await,
        );
    }
    coordinator
        .background
        .enqueue(originals.iter().map(retained).collect());

    let expected = originals.clone();
    let worker = std::thread::spawn(move || {
        // Hold MAX_BACKGROUND_COMPLETION_PAGES (4) pages open simultaneously
        // before replying to prove the background pump runs 4 pages in parallel
        // and does not exceed its bound.
        let first_wave: Vec<_> = (0..background::MAX_BACKGROUND_COMPLETION_PAGES)
            .map(|_| request(&listener))
            .collect();
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "background completion exceeded MAX_BACKGROUND_COMPLETION_PAGES"
        );
        let mut seen = std::collections::BTreeSet::new();
        for (mut stream, batch) in first_wave {
            assert_eq!(batch.items.len(), 1);
            let original = expected
                .iter()
                .find(|item| item.0 == batch.items[0])
                .expect("background resend changed an original");
            assert!(seen.insert(original.0.session.session_id.clone()));
            reply(
                &mut stream,
                &batch,
                status(original, DirectSessionState::Committed),
            );
        }
        // Remaining 2 pages arrive after the first wave completes.
        for _ in 0..(total - background::MAX_BACKGROUND_COMPLETION_PAGES) {
            let (mut stream, batch) = request(&listener);
            assert_eq!(batch.items.len(), 1);
            let original = expected
                .iter()
                .find(|item| item.0 == batch.items[0])
                .expect("background resend changed an original");
            assert!(seen.insert(original.0.session.session_id.clone()));
            reply(
                &mut stream,
                &batch,
                status(original, DirectSessionState::Committed),
            );
        }
        assert_eq!(seen.len(), total);
        listener
    });

    coordinator
        .with_background_completion(async {
            committed_count(&coordinator, total).await;
            Ok::<_, DirectClientError>(())
        })
        .await
        .unwrap();
    let listener = worker.join().unwrap();

    assert_eq!(coordinator.background.commits(), total as u64);
    coordinator.finish(Duration::from_secs(5)).await.unwrap();
    assert_no_request(&listener);
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

/// Shared observations collected by the async mock direct-upload Hub server.
#[derive(Default)]
struct MockHubMetrics {
    begun_total: usize,
    uncommitted: std::collections::BTreeSet<String>,
    committed: std::collections::BTreeSet<String>,
    peak_uncommitted: usize,
    begins_when_first_committed: Option<usize>,
    sessions_by_op: std::collections::BTreeMap<String, DirectSessionStatus>,
    sessions_by_id: std::collections::BTreeMap<String, DirectSessionStatus>,
    complete_calls: std::collections::BTreeMap<String, usize>,
}

/// Behavior for background `CompleteBatch` resends on the mock Hub server.
#[derive(Clone, Copy)]
enum BackgroundCompleteMode {
    /// Commit on the first background resend (second `CompleteBatch` overall).
    CommitOnResend,
    /// Return a non-transient `Invalid` item error on background resend.
    FailInvalidOnResend,
}

/// Spawns an async local HTTP server implementing `BeginBatch` and `CompleteBatch`
/// for single-part `"abc"` objects whose part is already observed on Begin.
fn spawn_mock_hub(
    listener: TcpListener,
    profile: DirectProviderProfile,
    mode: BackgroundCompleteMode,
    commit_gate: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> (
    std::sync::Arc<std::sync::Mutex<MockHubMetrics>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    let metrics = std::sync::Arc::new(std::sync::Mutex::new(MockHubMetrics::default()));
    let placement = DirectPlacementRef {
        placement_id: profile.placement_id,
        placement_fingerprint: "ab".repeat(32),
        placement_resource_version: profile.placement_resource_version,
        write_spec_version: profile.write_spec_version,
        binding_id: profile.binding_id,
        binding_resource_version: profile.binding_resource_version,
        binding_write_revision: profile.binding_write_revision,
        profile_fingerprint: profile.profile_fingerprint,
        private_policy_digest: profile.private_policy_digest,
        checksum_algorithm: profile.checksum_algorithm,
    };

    let task_metrics = std::sync::Arc::clone(&metrics);
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let metrics = std::sync::Arc::clone(&task_metrics);
            let placement = placement.clone();
            let commit_gate = std::sync::Arc::clone(&commit_gate);
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

                let mut bytes = Vec::new();
                let (path, body) = loop {
                    let mut chunk = [0u8; 4096];
                    let Ok(count) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if count == 0 {
                        return;
                    }
                    bytes.extend_from_slice(&chunk[..count]);
                    let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n")
                    else {
                        continue;
                    };
                    let headers = String::from_utf8_lossy(&bytes[..end]);
                    let path = headers
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or_default()
                        .to_owned();
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length: ")
                                .and_then(|value| value.parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if bytes.len() >= end + 4 + length {
                        break (path, bytes[end + 4..end + 4 + length].to_vec());
                    }
                };

                let response = if path == "/aos.hub.v1.DirectUploadService/BeginBatch" {
                    let begin: DirectBeginBatch = decode_direct_control(&body).unwrap();
                    let mut state = metrics.lock().unwrap();
                    let mut sessions = Vec::with_capacity(begin.items.len());
                    for intent in begin.items {
                        let status = if let Some(existing) =
                            state.sessions_by_op.get(&intent.client_operation_id)
                        {
                            existing.clone()
                        } else {
                            let id = state.begun_total + 1;
                            state.begun_total = id;
                            let session_id = format!("session-{id:04}");
                            let session = DirectSessionRef {
                                session_id: session_id.clone(),
                                logical_fingerprint: intent.fingerprint().unwrap(),
                            };
                            let observed = DirectManifestPart {
                                part: DirectPart {
                                    part_number: 1,
                                    offset: WireInteger::new(0),
                                    byte_size: intent.byte_size,
                                    sha256: intent.expected_sha256.clone(),
                                    checksum: DirectPartChecksum {
                                        algorithm: DirectChecksumAlgorithm::Sha256,
                                        value: intent.expected_sha256.clone(),
                                    },
                                },
                                etag: "\"etag-1\"".into(),
                            };
                            let status = DirectSessionStatus {
                                session,
                                resource_version: WireInteger::new(1),
                                intent: intent.clone(),
                                placements: vec![placement.clone()],
                                state: DirectSessionState::Active,
                                parts: vec![DirectPartStatus {
                                    placement: placement.clone(),
                                    part_number: 1,
                                    observed: Some(observed),
                                    pending_operation_id: None,
                                    unknown: false,
                                }],
                                next_cursor: None,
                                outstanding_grants: false,
                            };
                            state
                                .sessions_by_op
                                .insert(intent.client_operation_id.clone(), status.clone());
                            state
                                .sessions_by_id
                                .insert(session_id.clone(), status.clone());
                            state.uncommitted.insert(session_id);
                            let live = state.uncommitted.len();
                            state.peak_uncommitted = state.peak_uncommitted.max(live);
                            status
                        };
                        sessions.push(status);
                    }
                    DirectUploadResponse {
                        operation_id: begin.operation_id,
                        sessions,
                        grants: Vec::new(),
                        errors: Vec::new(),
                    }
                } else if path == "/aos.hub.v1.DirectUploadService/CompleteBatch" {
                    let complete: DirectBatch<DirectCompleteRequest> =
                        decode_direct_control(&body).unwrap();
                    let mut state = metrics.lock().unwrap();
                    let mut sessions = Vec::new();
                    let mut errors = Vec::new();
                    let gate_open = commit_gate.load(std::sync::atomic::Ordering::SeqCst);
                    for item in complete.items {
                        let session_id = item.session.session_id.clone();
                        let calls = state.complete_calls.entry(session_id.clone()).or_insert(0);
                        *calls += 1;
                        let call_number = *calls;
                        let base = state.sessions_by_id.get(&session_id).unwrap().clone();

                        // First CompleteBatch comes from staging: return a
                        // pending verification state so BackgroundCompletion
                        // tracks and later resends the original.
                        if call_number == 1 {
                            sessions.push(DirectSessionStatus {
                                state: DirectSessionState::StagedVerified,
                                resource_version: WireInteger::new(2),
                                parts: Vec::new(),
                                ..base
                            });
                            continue;
                        }

                        match mode {
                            BackgroundCompleteMode::FailInvalidOnResend => {
                                errors.push(DirectItemError {
                                    item_id: item.operation_id,
                                    code: DirectItemErrorCode::Invalid,
                                });
                            }
                            BackgroundCompleteMode::CommitOnResend => {
                                let reply_state = if gate_open {
                                    state.uncommitted.remove(&session_id);
                                    if state.committed.insert(session_id)
                                        && state.begins_when_first_committed.is_none()
                                    {
                                        state.begins_when_first_committed = Some(state.begun_total);
                                    }
                                    DirectSessionState::Committed
                                } else {
                                    DirectSessionState::StagedVerified
                                };
                                sessions.push(DirectSessionStatus {
                                    state: reply_state,
                                    resource_version: WireInteger::new(2),
                                    parts: Vec::new(),
                                    ..base
                                });
                            }
                        }
                    }
                    DirectUploadResponse {
                        operation_id: complete.operation_id,
                        sessions,
                        grants: Vec::new(),
                        errors,
                    }
                } else {
                    panic!("unexpected mock Hub path: {path}");
                };

                let encoded = encode_direct_control(&response).unwrap();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    encoded.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(&encoded).await;
            });
        }
    });
    (metrics, handle)
}

/// Admits one publication Visibility source for `stage_metadata_batches`.
async fn visibility_file(path: &std::path::Path, object_id: u64, sha256: &str) -> DirectStageFile {
    let mut file = content_file(path, object_id, sha256).await;
    file.phase = DirectDependencyPhase::Visibility;
    file.target = DirectUploadTarget::PublicationObject {
        publication_id: "publication-1".into(),
        surface_object_id: WireInteger::new(object_id),
        path: format!("meta/{object_id}.json"),
    };
    file
}

#[tokio::test]
async fn streaming_single_part_batches_bounds_uncommitted_window_and_commits_early() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        mut capabilities,
    } = fixture();
    let batch_size = 4usize;
    let window = 8usize;
    let total = 64u64;
    capabilities.maximum_batch_items = batch_size as u32;

    let source = directory.join("source.nar");
    std::fs::write(&source, b"abc").unwrap();

    let commit_gate = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (metrics, server) = spawn_mock_hub(
        listener,
        profile,
        BackgroundCompleteMode::CommitOnResend,
        commit_gate,
    );

    let mut coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    coordinator.background = BackgroundCompletion::with_limits(
        Backoff {
            initial: Duration::from_millis(10),
            maximum: Duration::from_millis(25),
        },
        window,
        Duration::from_secs(10),
    );

    let source_path = source.as_path();
    coordinator
        .stage_single_part_batches((1..=total).collect(), |object_id| async move {
            Ok::<_, DirectClientError>(content_file(source_path, object_id, ABC_SHA256).await)
        })
        .await
        .unwrap();

    {
        let observed = metrics.lock().unwrap();
        assert_eq!(observed.begun_total, total as usize);
        assert!(
            observed.peak_uncommitted <= window + batch_size,
            "peak uncommitted {} exceeded W + batch_size ({})",
            observed.peak_uncommitted,
            window + batch_size
        );
        let first_commit_at = observed
            .begins_when_first_committed
            .expect("early objects must commit during staging");
        assert!(
            first_commit_at <= window + batch_size,
            "first commit happened only after {first_commit_at} begins (expected <= {})",
            window + batch_size
        );
        assert!(
            observed.committed.len() >= total as usize - window - batch_size,
            "most objects must already be committed during staging, got {}",
            observed.committed.len()
        );
    }

    // Finish drains the remaining <= W tail; zero originals were dropped.
    coordinator.finish(Duration::from_secs(10)).await.unwrap();
    {
        let observed = metrics.lock().unwrap();
        assert_eq!(observed.committed.len(), total as usize);
        assert!(observed.uncommitted.is_empty());
    }

    server.abort();
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn stage_wave_pauses_at_window_and_resumes_immediately_as_commits_drain() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        mut capabilities,
    } = fixture();
    let batch_size = 2usize;
    let window = 4usize;
    let total = 32u64;
    capabilities.maximum_batch_items = batch_size as u32;

    let source = directory.join("source.nar");
    std::fs::write(&source, b"abc").unwrap();

    // Hold background commits closed initially so we can prove admission pauses
    // strictly at W before any later object enters BeginBatch.
    let commit_gate = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (metrics, server) = spawn_mock_hub(
        listener,
        profile,
        BackgroundCompleteMode::CommitOnResend,
        std::sync::Arc::clone(&commit_gate),
    );

    let mut coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    coordinator.background = BackgroundCompletion::with_limits(
        Backoff {
            initial: Duration::from_millis(10),
            maximum: Duration::from_millis(20),
        },
        window,
        Duration::from_secs(10),
    );

    let mut files = Vec::with_capacity(total as usize);
    for object_id in 1..=total {
        files.push(content_file(&source, object_id, ABC_SHA256).await);
    }

    let stage_task = tokio::spawn(async move {
        let result = coordinator.stage(files).await;
        (coordinator, result)
    });

    // Wait until the first W objects have staged and entered the tracking set.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if metrics.lock().unwrap().begun_total >= window {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("first window of objects must stage");

    // While commits are held, no object past W may be admitted via BeginBatch.
    tokio::time::sleep(Duration::from_millis(120)).await;
    {
        let observed = metrics.lock().unwrap();
        assert_eq!(
            observed.begun_total, window,
            "staging must pause at W while uncommitted slots have not drained"
        );
        assert!(observed.committed.is_empty());
    }

    // Open commits: background pump drains slots and staging immediately resumes.
    commit_gate.store(true, std::sync::atomic::Ordering::SeqCst);
    let (coordinator, result) = tokio::time::timeout(Duration::from_secs(10), stage_task)
        .await
        .expect("backpressured staging must resume once background commits drain")
        .unwrap();
    result.unwrap();

    {
        let observed = metrics.lock().unwrap();
        assert_eq!(observed.begun_total, total as usize);
        assert!(
            observed.peak_uncommitted <= window + batch_size,
            "peak uncommitted {} exceeded W + batch_size ({})",
            observed.peak_uncommitted,
            window + batch_size
        );
        assert_eq!(observed.begins_when_first_committed, Some(window));
    }

    coordinator.finish(Duration::from_secs(10)).await.unwrap();
    assert_eq!(metrics.lock().unwrap().committed.len(), total as usize);

    server.abort();
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn non_transient_background_error_wakes_backpressured_staging_and_fails_closed() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        mut capabilities,
    } = fixture();
    let window = 4usize;
    let total = 24u64;
    capabilities.maximum_batch_items = 1;

    let source = directory.join("source.nar");
    std::fs::write(&source, b"abc").unwrap();

    let commit_gate = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (metrics, server) = spawn_mock_hub(
        listener,
        profile,
        BackgroundCompleteMode::FailInvalidOnResend,
        commit_gate,
    );

    let mut coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    coordinator.background = BackgroundCompletion::with_limits(
        Backoff {
            initial: Duration::from_millis(15),
            maximum: Duration::from_millis(30),
        },
        window,
        Duration::from_secs(30),
    );

    let source_path = source.as_path();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        coordinator.stage_single_part_batches((1..=total).collect(), |object_id| async move {
            Ok::<_, DirectClientError>(content_file(source_path, object_id, ABC_SHA256).await)
        }),
    )
    .await
    .expect("non-transient background error must wake backpressured staging without deadlocking");

    assert_eq!(result, Err(DirectClientError::Invalid));
    let observed = metrics.lock().unwrap();
    assert!(
        observed.begun_total <= window,
        "no batch past the window should begin after a terminal background error, got {}",
        observed.begun_total
    );

    server.abort();
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn stage_metadata_batches_enforces_backpressure_window_after_content_barrier() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        profile,
        mut capabilities,
    } = fixture();
    let batch_size = 2usize;
    let window = 6usize;
    let total = 32u64;
    capabilities.maximum_batch_items = batch_size as u32;

    let source = directory.join("source.nar");
    std::fs::write(&source, b"abc").unwrap();

    let commit_gate = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (metrics, server) = spawn_mock_hub(
        listener,
        profile,
        BackgroundCompleteMode::CommitOnResend,
        commit_gate,
    );

    let mut coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    coordinator.background = BackgroundCompletion::with_limits(
        Backoff {
            initial: Duration::from_millis(10),
            maximum: Duration::from_millis(25),
        },
        window,
        Duration::from_secs(10),
    );
    // Simulate a passed Content barrier so Visibility originals are eligible
    // for background re-driving and bounded-window backpressure.
    coordinator.background.open_visibility();

    let source_path = source.as_path();
    coordinator
        .stage_metadata_batches((1..=total).collect(), |object_id| async move {
            Ok::<_, DirectClientError>(visibility_file(source_path, object_id, ABC_SHA256).await)
        })
        .await
        .unwrap();

    {
        let observed = metrics.lock().unwrap();
        assert_eq!(observed.begun_total, total as usize);
        assert!(
            observed.peak_uncommitted <= window + batch_size,
            "peak uncommitted {} exceeded W + batch_size ({})",
            observed.peak_uncommitted,
            window + batch_size
        );
        let first_commit_at = observed
            .begins_when_first_committed
            .expect("early metadata objects must commit before late metadata begins");
        assert!(first_commit_at <= window + batch_size);
    }

    coordinator.finish(Duration::from_secs(10)).await.unwrap();
    assert_eq!(metrics.lock().unwrap().committed.len(), total as usize);

    server.abort();
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}
