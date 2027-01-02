//! Exercises inline packing, outcome mapping and replay over a local Hub.

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};

use aos_transfer::direct_upload::ProviderOptions;
use sha2::{Digest as _, Sha256};

use super::super::completion_tests::{Fixture, fixture};
use super::*;

fn object(bytes: &[u8], operation: char) -> DirectInlineObject {
    let intent = DirectUploadIntent {
        version: 1,
        client_operation_id: operation.to_string().repeat(64),
        target: DirectUploadTarget::PublicationObject {
            publication_id: "publication-1".into(),
            surface_object_id: WireInteger::new(7),
            path: format!("refs/{operation}"),
        },
        expected_sha256: hex::encode(Sha256::digest(bytes)),
        byte_size: WireInteger::new(bytes.len() as u64),
        part_size: WireInteger::new(MIN_DIRECT_PART_BYTES),
        dependency_phase: DirectDependencyPhase::Visibility,
        transfer_mode: DirectTransferMode::DirectRequired,
    };
    DirectInlineObject::new(intent, bytes).unwrap()
}

fn members(operations: &str, bytes: &[u8]) -> Vec<Member> {
    operations
        .chars()
        .map(|operation| object(bytes, operation))
        .enumerate()
        .collect()
}

fn placement() -> DirectPlacementRef {
    DirectPlacementRef {
        placement_id: WireInteger::new(1),
        placement_fingerprint: "ab".repeat(32),
        placement_resource_version: WireInteger::new(1),
        write_spec_version: WireInteger::new(1),
        binding_id: WireInteger::new(1),
        binding_resource_version: WireInteger::new(1),
        binding_write_revision: WireInteger::new(1),
        profile_fingerprint: "af".repeat(32),
        private_policy_digest: "fe".repeat(32),
        checksum_algorithm: DirectChecksumAlgorithm::Sha256,
    }
}

fn committed(intent: &DirectUploadIntent, session: &str) -> DirectSessionStatus {
    DirectSessionStatus {
        session: DirectSessionRef {
            session_id: session.into(),
            logical_fingerprint: intent.fingerprint().unwrap(),
        },
        resource_version: WireInteger::new(2),
        intent: intent.clone(),
        placements: vec![placement()],
        state: DirectSessionState::Committed,
        parts: Vec::new(),
        next_cursor: None,
        outstanding_grants: false,
    }
}

fn error(item_id: &str, code: DirectItemErrorCode) -> DirectItemError {
    DirectItemError {
        item_id: item_id.into(),
        code,
    }
}

fn reply(
    batch: &DirectInlineBatch,
    sessions: Vec<DirectSessionStatus>,
    errors: Vec<DirectItemError>,
) -> DirectUploadResponse {
    DirectUploadResponse {
        operation_id: batch.operation_id.clone(),
        sessions,
        grants: Vec::new(),
        errors,
    }
}

const SETTLED_COMMITTED: Disposition = Disposition::Settled(DirectInlineOutcome::Committed);
const SETTLED_STAGED: Disposition = Disposition::Settled(DirectInlineOutcome::StagedRequired);

#[test]
fn packing_respects_the_item_limit_and_keeps_caller_order() {
    let batches = pack_inline(members("abcde", b"pointer"), 2, usize::MAX).unwrap();

    let positions: Vec<Vec<usize>> = batches
        .iter()
        .map(|batch| batch.iter().map(|member| member.0).collect())
        .collect();
    assert_eq!(positions, vec![vec![0, 1], vec![2, 3], vec![4]]);
}

#[test]
fn packing_respects_the_encoded_byte_budget() {
    let body = vec![7u8; 60 * 1024];
    let all = members("abcde", &body);
    let single = encode_direct_inline_control(&inline_batch(&all[..1]))
        .unwrap()
        .len();
    let pair = encode_direct_inline_control(&inline_batch(&all[..2]))
        .unwrap()
        .len();

    // A budget that fits two items but not three yields batches of two.
    let batches = pack_inline(all.clone(), MAX_DIRECT_INLINE_ITEMS, pair).unwrap();
    assert_eq!(
        batches.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![2, 2, 1]
    );
    for batch in &batches {
        let encoded = encode_direct_inline_control(&inline_batch(batch)).unwrap();
        assert!(encoded.len() <= pair);
    }

    // A member larger than the whole budget cannot be sent at all.
    assert_eq!(
        pack_inline(all, MAX_DIRECT_INLINE_ITEMS, single - 1),
        Err(DirectClientError::Invalid)
    );
    assert_eq!(
        pack_inline(members("a", b"x"), 0, usize::MAX),
        Err(DirectClientError::Invalid)
    );
}

#[test]
fn batch_identity_commits_exactly_to_member_operations() {
    let all = members("abc", b"pointer");

    let first = inline_batch(&all);
    assert_eq!(first, inline_batch(&all));
    assert!(valid_direct_digest(&first.operation_id));

    // A replay of an unresolved subset is a different, equally stable batch.
    let subset = inline_batch(&all[1..]);
    assert_ne!(subset.operation_id, first.operation_id);
    assert_eq!(subset, inline_batch(&all[1..]));
}

#[test]
fn reply_items_settle_by_operation_or_returned_session() {
    let batch = inline_batch(&members("abcdef", b"pointer"));
    let intent = |index: usize| &batch.items[index].intent;
    let operation = |index: usize| intent(index).client_operation_id.as_str();

    let response = reply(
        &batch,
        vec![
            committed(intent(0), "session-a"),
            committed(intent(4), "session-e"),
        ],
        vec![
            error(operation(1), DirectItemErrorCode::StagedRequired),
            error(operation(2), DirectItemErrorCode::Unavailable),
            // A refusal keyed by the returned session applies to its item.
            error("session-e", DirectItemErrorCode::StagedRequired),
            // A refusal naming no item applies to none.
            error("session-unknown", DirectItemErrorCode::Unavailable),
        ],
    );

    assert_eq!(
        classify_inline_reply(&batch, &response),
        Ok(vec![
            SETTLED_COMMITTED,
            SETTLED_STAGED,
            Disposition::Retry,
            Disposition::Retry,
            SETTLED_STAGED,
            Disposition::Retry,
        ])
    );
}

#[test]
fn terminal_refusals_fail_with_the_most_constraining_error() {
    let batch = inline_batch(&members("abc", b"pointer"));
    let operation = |index: usize| batch.items[index].intent.client_operation_id.clone();

    let cases = [
        (DirectItemErrorCode::Invalid, DirectClientError::Invalid),
        (DirectItemErrorCode::Conflict, DirectClientError::Invalid),
        (DirectItemErrorCode::Unsupported, DirectClientError::Invalid),
        (DirectItemErrorCode::Denied, DirectClientError::Denied),
        (
            DirectItemErrorCode::BlockedUnknown,
            DirectClientError::Blocked,
        ),
    ];
    for (code, expected) in cases {
        let response = reply(&batch, Vec::new(), vec![error(&operation(1), code)]);
        assert_eq!(classify_inline_reply(&batch, &response), Err(expected));
    }

    let mixed = reply(
        &batch,
        Vec::new(),
        vec![
            error(&operation(0), DirectItemErrorCode::Invalid),
            error(&operation(1), DirectItemErrorCode::BlockedUnknown),
            error(&operation(2), DirectItemErrorCode::Denied),
        ],
    );
    assert_eq!(
        classify_inline_reply(&batch, &mixed),
        Err(DirectClientError::Blocked)
    );
}

#[test]
fn replay_pauses_double_up_to_four_seconds() {
    let pauses: Vec<_> = (1..=7).map(inline_retry_delay).collect();
    assert_eq!(
        pauses,
        [250, 500, 1000, 2000, 4000, 4000, 4000].map(Duration::from_millis)
    );
}

/// Accepts one inline request and returns its connection and decoded batch.
fn inline_request(listener: &TcpListener) -> (TcpStream, DirectInlineBatch) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "expected inline request"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("local inline listener: {error}"),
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
        assert!(headers.starts_with("POST /aos.hub.v1.DirectUploadService/PublishInlineBatch "));
        let length = headers
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length: ")
                    .and_then(|value| value.parse::<usize>().ok())
            })
            .unwrap();
        if bytes.len() == end + 4 + length {
            return (
                stream,
                decode_direct_inline_control(&bytes[end + 4..]).unwrap(),
            );
        }
    }
}

fn respond(stream: &mut TcpStream, response: &DirectUploadResponse) {
    let bytes = encode_direct_inline_control(response).unwrap();
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    )
    .unwrap();
    stream.write_all(&bytes).unwrap();
}

fn pointer(path: &str, bytes: &[u8]) -> DirectInlineFile {
    DirectInlineFile {
        target: DirectUploadTarget::PublicationObject {
            publication_id: "publication-1".into(),
            surface_object_id: WireInteger::new(u64::from(path.as_bytes()[5])),
            path: path.into(),
        },
        bytes: bytes.to_vec(),
        sha256: hex::encode(Sha256::digest(bytes)),
    }
}

#[tokio::test]
async fn inline_batches_commit_return_staged_items_and_replay_unavailable_ones() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        mut capabilities,
        ..
    } = fixture();
    capabilities.maximum_inline_items = 2;
    capabilities.maximum_inline_object_bytes = WireInteger::new(MAX_DIRECT_INLINE_OBJECT_BYTES);
    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();
    assert_eq!(
        coordinator.inline_limits(),
        Some((2, MAX_DIRECT_INLINE_OBJECT_BYTES))
    );
    let staged_domain = |target: &DirectUploadTarget| {
        commitment(
            "object-operation",
            &[
                coordinator.store.run_id().as_bytes(),
                &encode_direct_control(target).unwrap(),
            ],
        )
    };
    let files = vec![
        pointer("refs/a", b"ref a\n"),
        pointer("refs/b", b"ref b\n"),
        pointer("refs/c", b"ref c\n"),
        pointer("refs/d", b"ref d\n"),
    ];
    let staged_operations: BTreeSet<_> = files
        .iter()
        .map(|file| staged_domain(&file.target))
        .collect();

    // Two batches of two arrive concurrently. `refs/c` needs staging and
    // `refs/d` is unavailable once, then commits in a one-item replay.
    let worker = std::thread::spawn(move || {
        let mut requests = Vec::new();
        let mut unavailable_once = true;
        for _ in 0..3 {
            let (mut stream, batch) = inline_request(&listener);
            let mut sessions = Vec::new();
            let mut errors = Vec::new();
            for item in &batch.items {
                let DirectUploadTarget::PublicationObject { path, .. } = &item.intent.target else {
                    panic!("inline target changed");
                };
                let operation = item.intent.client_operation_id.as_str();
                match path.as_str() {
                    "refs/c" => errors.push(error(operation, DirectItemErrorCode::StagedRequired)),
                    "refs/d" if unavailable_once => {
                        unavailable_once = false;
                        errors.push(error(operation, DirectItemErrorCode::Unavailable));
                    }
                    _ => sessions.push(committed(&item.intent, &format!("session-{path}"))),
                }
            }
            respond(&mut stream, &reply(&batch, sessions, errors));
            requests.push(batch);
        }
        (listener, requests)
    });

    let outcomes = coordinator
        .publish_inline(files, Duration::from_secs(30))
        .await
        .unwrap();
    let (listener, requests) = worker.join().unwrap();

    assert_eq!(
        outcomes,
        vec![
            DirectInlineOutcome::Committed,
            DirectInlineOutcome::Committed,
            DirectInlineOutcome::StagedRequired,
            DirectInlineOutcome::Committed,
        ]
    );
    let sizes: Vec<_> = requests.iter().map(|batch| batch.items.len()).collect();
    assert_eq!(sizes.iter().sum::<usize>(), 5);
    assert_eq!(sizes[2], 1, "only the unavailable item replays");

    // The replay sends the same original, and no inline operation can collide
    // with a later staged fallback of the same pointer.
    let replayed = &requests[2].items[0];
    assert!(
        requests[..2]
            .iter()
            .flat_map(|batch| &batch.items)
            .any(|item| item == replayed)
    );
    for item in requests.iter().flat_map(|batch| &batch.items) {
        assert!(!staged_operations.contains(&item.intent.client_operation_id));
        assert_eq!(item.intent.part_size.get(), coordinator.part_size());
    }
    assert!(
        coordinator
            .diagnostic_summary()
            .contains(" inline=3 inline_committed=3")
    );

    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn inline_publication_requires_advertised_limits() {
    let Fixture {
        directory,
        checkpoint,
        hub,
        capabilities,
        ..
    } = fixture();
    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();

    assert_eq!(coordinator.inline_limits(), None);
    assert_eq!(
        coordinator
            .publish_inline(vec![pointer("refs/a", b"ref a\n")], Duration::from_secs(1))
            .await,
        Err(DirectClientError::Invalid)
    );
    assert_eq!(
        coordinator
            .publish_inline(Vec::new(), Duration::from_secs(1))
            .await,
        Ok(Vec::new())
    );

    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn adaptive_controller_halves_on_unavailable_and_recovers_after_healthy_streak() {
    let mut controller = AdaptiveInlineController::new(48);
    assert_eq!(controller.current_items, 48);
    assert_eq!(controller.current_concurrency, MAX_PARALLEL_INLINE_BATCHES);

    controller.on_unavailable();
    assert_eq!(controller.current_items, 24);
    assert_eq!(controller.current_concurrency, 2);

    controller.on_unavailable();
    assert_eq!(controller.current_items, 12);
    assert_eq!(controller.current_concurrency, 1);

    controller.on_unavailable();
    assert_eq!(controller.current_items, 6);
    assert_eq!(controller.current_concurrency, 1);

    controller.on_unavailable();
    assert_eq!(controller.current_items, MIN_ADAPTIVE_INLINE_BATCH_ITEMS);
    assert_eq!(controller.current_concurrency, 1);

    // Floor holds under further 503s.
    controller.on_unavailable();
    assert_eq!(controller.current_items, MIN_ADAPTIVE_INLINE_BATCH_ITEMS);
    assert_eq!(controller.current_concurrency, 1);

    // Consecutive healthy replies step batch size back up, then concurrency.
    for _ in 0..ADAPTIVE_RECOVERY_SUCCESSES {
        controller.on_success();
    }
    assert_eq!(controller.current_items, 8);
    assert_eq!(controller.current_concurrency, 1);

    for _ in 0..(ADAPTIVE_RECOVERY_SUCCESSES * 3) {
        controller.on_success();
    }
    assert_eq!(controller.current_items, 48);
    assert_eq!(controller.current_concurrency, 1);

    for _ in 0..ADAPTIVE_RECOVERY_SUCCESSES {
        controller.on_success();
    }
    assert_eq!(controller.current_concurrency, 2);
}

#[tokio::test]
async fn inline_503_halves_batch_size_before_replaying() {
    let Fixture {
        directory,
        checkpoint,
        listener,
        hub,
        mut capabilities,
        ..
    } = fixture();
    capabilities.maximum_inline_items = 16;
    capabilities.maximum_inline_object_bytes = WireInteger::new(MAX_DIRECT_INLINE_OBJECT_BYTES);
    let coordinator =
        DirectUploadCoordinator::open(&hub, capabilities, &checkpoint, ProviderOptions::default())
            .await
            .unwrap();

    let files: Vec<_> = (0u8..16)
        .map(|index| {
            let letter = (b'a' + index) as char;
            pointer(
                &format!("refs/{letter}"),
                format!("ref {letter}\n").as_bytes(),
            )
        })
        .collect();

    let worker = std::thread::spawn(move || {
        let mut sizes = Vec::new();
        // First request arrives at full 16 items; respond HTTP 503.
        let (mut first_stream, first_batch) = inline_request(&listener);
        sizes.push(first_batch.items.len());
        write!(
            first_stream,
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        drop(first_stream);

        // Next requests must arrive halved to 8 items each and commit all 16.
        let mut committed_count = 0usize;
        while committed_count < 16 {
            let (mut stream, batch) = inline_request(&listener);
            sizes.push(batch.items.len());
            let sessions: Vec<_> = batch
                .items
                .iter()
                .map(|item| {
                    committed(
                        &item.intent,
                        &format!("s-{}", item.intent.client_operation_id),
                    )
                })
                .collect();
            committed_count += sessions.len();
            respond(&mut stream, &reply(&batch, sessions, Vec::new()));
        }
        sizes
    });

    let outcomes = coordinator
        .publish_inline(files, Duration::from_secs(30))
        .await
        .unwrap();
    let sizes = worker.join().unwrap();

    assert_eq!(outcomes, vec![DirectInlineOutcome::Committed; 16]);
    assert_eq!(
        sizes,
        vec![16, 8, 8],
        "HTTP 503 must halve the 16-item batch into two 8-item retries"
    );

    drop(coordinator);
    std::fs::remove_dir_all(directory).unwrap();
}
