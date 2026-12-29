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
