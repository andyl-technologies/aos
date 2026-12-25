//! Real HTTP coverage of stalled publication uploads and exact-byte replay.

use std::fs::File;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use super::{HubClient, PUBLICATION_UPLOAD_TIMEOUT_SECS};

async fn read_upload(socket: TcpStream) -> (TcpStream, String, Vec<u8>) {
    let mut input = tokio::io::BufReader::new(socket);
    let mut first = String::new();
    input.read_line(&mut first).await.unwrap();

    let mut length = None;
    loop {
        let mut line = String::new();
        assert!(input.read_line(&mut line).await.unwrap() > 0);
        if line == "\r\n" {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = Some(value.trim().parse::<usize>().unwrap());
        }
    }

    let length = length.unwrap();
    assert!(length < 4096);
    let mut bytes = vec![0; length];
    input.read_exact(&mut bytes).await.unwrap();
    (input.into_inner(), first, bytes)
}

#[tokio::test]
async fn stalled_object_response_times_out_and_allows_exact_replay() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let upload_url = format!("{origin}/aos.hub.v1.PublishService/UploadObject/publication/object");
    let client = HubClient::connect_anonymous(&origin).unwrap();
    let source = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let expected_bytes = std::fs::read(source).unwrap();
    let (received_tx, received_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();

    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let (socket, first, bytes) = read_upload(socket).await;
        received_tx.send((first.clone(), bytes.clone())).unwrap();
        // Keep the connection open after consuming the entire body, modelling
        // a lost response rather than a failed connection or interrupted read.
        release_rx.await.unwrap();
        drop(socket);

        let (socket, _) = listener.accept().await.unwrap();
        let (mut socket, retried_first, retried_bytes) = read_upload(socket).await;
        assert_eq!(retried_first, first);
        assert_eq!(retried_bytes, bytes);
        socket
            .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });

    let first_client = client.clone();
    let first_url = upload_url.clone();
    let upload = tokio::spawn(async move {
        first_client
            .upload_publication_object(&first_url, File::open(source).unwrap(), "fixture")
            .await
    });
    let (first, bytes) = received_rx.await.unwrap();
    assert_eq!(
        first,
        "PUT /aos.hub.v1.PublishService/UploadObject/publication/object HTTP/1.1\r\n"
    );
    assert_eq!(bytes, expected_bytes);

    // Advance only after actual socket I/O completes; auto-advancing time
    // during connection establishment can race the transport's connect timer.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(PUBLICATION_UPLOAD_TIMEOUT_SECS + 1)).await;
    let error = tokio::time::timeout(Duration::from_secs(1), upload)
        .await
        .expect("the bounded upload must release its caller")
        .unwrap()
        .unwrap_err();
    assert!(error.chain().any(|cause| {
        cause
            .downcast_ref::<reqwest::Error>()
            .is_some_and(reqwest::Error::is_timeout)
    }));
    tokio::time::resume();

    release_tx.send(()).unwrap();
    client
        .upload_publication_object(&upload_url, File::open(source).unwrap(), "fixture")
        .await
        .unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn upload_publication_object_fails_closed_above_64_mib_before_streaming() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let upload_url = format!("{origin}/aos.hub.v1.PublishService/UploadObject/publication/object");
    let client = HubClient::connect_anonymous(&origin).unwrap();

    // Create a sparse temporary file of 64 MiB + 1 bytes without consuming disk blocks.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("oversized.raw.zst");
    let file = File::create(&path).unwrap();
    file.set_len(aos_hub_api::limits::MAX_WORKER_PROXY_OBJECT_BYTES + 1)
        .unwrap();
    drop(file);

    let err = client
        .upload_publication_object(
            &upload_url,
            File::open(&path).unwrap(),
            "images/oversized.raw.zst",
        )
        .await
        .expect_err("proxy upload strictly above 64 MiB must fail closed before streaming");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("HUB_HYBRID_UPLOAD_MODE=direct"),
        "expected actionable direct-mode guidance: {rendered}"
    );

    // Confirm zero HTTP requests ever reached the server.
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "no HTTP request may be sent after pre-stream ceiling rejection"
    );
}

async fn serve_json_sequence(
    listener: TcpListener,
    bodies: Vec<String>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        for body in bodies {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut reader = tokio::io::BufReader::new(&mut socket);
            let mut first = String::new();
            reader.read_line(&mut first).await.unwrap();
            assert!(
                first.starts_with("POST /aos.hub.v1.RegistryService/GetRegistryIndexStatus "),
                "unexpected request line: {first}"
            );
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_len = value.trim().parse().unwrap();
                }
            }
            let mut req_body = vec![0u8; content_len];
            reader.read_exact(&mut req_body).await.unwrap();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        }
    })
}

#[tokio::test]
async fn wait_registry_index_polls_until_succeeded() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = serve_json_sequence(
        listener,
        vec![
            serde_json::json!({
                "registry": "acme/main",
                "indexState": "pending",
                "latestJob": { "id": "job-1", "targetPublicationId": "pub-1", "state": "pending" }
            })
            .to_string(),
            serde_json::json!({
                "registry": "acme/main",
                "indexState": "pending",
                "latestJob": { "id": "job-1", "targetPublicationId": "pub-1", "state": "running" }
            })
            .to_string(),
            serde_json::json!({
                "registry": "acme/main",
                "indexState": "fresh",
                "lastIndexedCommit": "a".repeat(64),
                "latestJob": {
                    "id": "job-1",
                    "targetPublicationId": "pub-1",
                    "targetCommitOid": "a".repeat(64),
                    "state": "succeeded"
                }
            })
            .to_string(),
        ],
    )
    .await;

    let client = HubClient::connect_anonymous(&origin).unwrap();
    let converged = client
        .wait_registry_index("acme/main", Some("pub-1"), Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(converged.index_state, "fresh");
    assert_eq!(converged.latest_job.unwrap().state, "succeeded");
    server.await.unwrap();
}

#[tokio::test]
async fn wait_registry_index_fails_closed_immediately_with_indexer_error() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = serve_json_sequence(
        listener,
        vec![
            serde_json::json!({
                "registry": "acme/main",
                "indexState": "failed",
                "latestJob": {
                    "id": "job-fail",
                    "targetPublicationId": "pub-bad",
                    "state": "failed",
                    "errorMessage": "commit signature rejected: untrusted key"
                }
            })
            .to_string(),
        ],
    )
    .await;

    let client = HubClient::connect_anonymous(&origin).unwrap();
    let err = client
        .wait_registry_index("acme/main", Some("pub-bad"), Duration::from_secs(5))
        .await
        .expect_err("failed index job must fail closed");
    let rendered = format!("{err:#}");
    assert!(
        rendered.contains("commit signature rejected: untrusted key"),
        "expected exact indexer error message: {rendered}"
    );
    server.await.unwrap();
}

async fn serve_single_http_response(
    listener: TcpListener,
    expected_path: &'static str,
    status_line: &'static str,
    body: String,
) -> tokio::task::JoinHandle<String> {
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut reader = tokio::io::BufReader::new(&mut socket);
        let mut first = String::new();
        reader.read_line(&mut first).await.unwrap();
        assert!(
            first.starts_with(&format!("POST {expected_path} ")),
            "unexpected request line: {first}"
        );
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            if line == "\r\n" {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                content_len = value.trim().parse().unwrap();
            }
        }
        let mut req_body = vec![0u8; content_len];
        reader.read_exact(&mut req_body).await.unwrap();
        let response = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        socket.write_all(response.as_bytes()).await.unwrap();
        String::from_utf8(req_body).unwrap()
    })
}

fn sample_delta_request() -> aos_hub_api::BeginDeltaRegistryPublicationRequest {
    aos_hub_api::BeginDeltaRegistryPublicationRequest {
        registry: "acme/main".into(),
        generation: "gen-2".into(),
        refs_digest: "b".repeat(64),
        default_commit: "c".repeat(64),
        parent_publication_id: "pub-1".into(),
        idempotency_key: "gen-2".into(),
        expected_inventory_digest: "d".repeat(64),
        added_or_updated_objects: vec![aos_hub_api::RegistryPublicationObjectInput {
            path: "HEAD".into(),
            sha256: "e".repeat(64),
            byte_size: 24,
            kind: "mutable_pointer".into(),
            media_type: "text/plain".into(),
        }],
        removed_paths: vec!["objects/aa/old".into()],
    }
}

#[tokio::test]
async fn begin_delta_registry_publication_round_trips_and_classifies_unimplemented_and_precondition()
 {
    // 1. Happy path serialization & deserialization.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = serve_single_http_response(
        listener,
        "/aos.hub.v1.PublishService/BeginDeltaRegistryPublication",
        "200 OK",
        serde_json::json!({
            "publication": {
                "publicationId": "pub-2",
                "registry": "acme/main",
                "generation": "gen-2",
                "manifestDigest": "d".repeat(64),
                "refsDigest": "b".repeat(64),
                "defaultCommit": "c".repeat(64),
                "parentPublicationId": "pub-1",
                "state": "preparing"
            },
            "reusedObjectCount": 1999,
            "totalObjectCount": 2000,
            "uploadObjects": [{
                "objectId": "42",
                "path": "HEAD",
                "sha256": "e".repeat(64),
                "byteSize": "24",
                "kind": "mutable_pointer",
                "mediaType": "text/plain",
                "uploadUrl": "https://hub.example/aos.hub.v1.PublishService/UploadObject/pub-2/42",
                "verified": false
            }]
        })
        .to_string(),
    )
    .await;

    let client = HubClient::connect_anonymous(&origin).unwrap();
    let reply = client
        .begin_delta_registry_publication(&sample_delta_request())
        .await
        .unwrap();
    assert_eq!(reply.reused_object_count, 1999);
    assert_eq!(reply.total_object_count, 2000);
    assert_eq!(reply.upload_objects.len(), 1);
    assert_eq!(reply.upload_objects[0].object_id, 42);
    let sent_json: serde_json::Value = serde_json::from_str(&server.await.unwrap()).unwrap();
    assert_eq!(sent_json["parentPublicationId"], "pub-1");
    assert_eq!(
        sent_json["removedPaths"],
        serde_json::json!(["objects/aa/old"])
    );

    // 2. HTTP 501 / Connect `unimplemented` / bare 404 all classify as Unimplemented.
    for (status, body) in [
        (
            "501 Not Implemented",
            serde_json::json!({"code": "unimplemented", "message": "not supported"}).to_string(),
        ),
        ("404 Not Found", String::new()),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = serve_single_http_response(
            listener,
            "/aos.hub.v1.PublishService/BeginDeltaRegistryPublication",
            status,
            body,
        )
        .await;
        let client = HubClient::connect_anonymous(&origin).unwrap();
        let err = client
            .begin_delta_registry_publication(&sample_delta_request())
            .await
            .unwrap_err();
        assert!(
            matches!(err, super::DeltaPublicationError::Unimplemented(_)),
            "expected Unimplemented for {status}, got {err:?}"
        );
        server.await.unwrap();
    }

    // 3. Connect `not_found` must NOT be misclassified as Unimplemented.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = serve_single_http_response(
        listener,
        "/aos.hub.v1.PublishService/BeginDeltaRegistryPublication",
        "404 Not Found",
        serde_json::json!({"code": "not_found", "message": "registry not found"}).to_string(),
    )
    .await;
    let client = HubClient::connect_anonymous(&origin).unwrap();
    let err = client
        .begin_delta_registry_publication(&sample_delta_request())
        .await
        .unwrap_err();
    assert!(matches!(err, super::DeltaPublicationError::Other(_)));
    server.await.unwrap();

    // 4. Digest mismatch (`failed_precondition`) classifies as Precondition.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server = serve_single_http_response(
        listener,
        "/aos.hub.v1.PublishService/BeginDeltaRegistryPublication",
        "412 Precondition Failed",
        serde_json::json!({
            "code": "failed_precondition",
            "message": "delta publication inventory digest mismatch"
        })
        .to_string(),
    )
    .await;
    let client = HubClient::connect_anonymous(&origin).unwrap();
    let err = client
        .begin_delta_registry_publication(&sample_delta_request())
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        super::DeltaPublicationError::Precondition { ref code, .. } if code == "failed_precondition"
    ));
    server.await.unwrap();
}

#[test]
fn compute_publication_delta_identifies_unchanged_added_updated_and_removed() {
    let parent = vec![
        aos_hub_api::RegistryPublicationObject {
            object_id: 1,
            path: "objects/aa/keep".into(),
            sha256: "1".repeat(64),
            byte_size: 10,
            kind: "immutable".into(),
            media_type: "application/octet-stream".into(),
            upload_url: String::new(),
            verified: true,
        },
        aos_hub_api::RegistryPublicationObject {
            object_id: 2,
            path: "objects/bb/delete".into(),
            sha256: "2".repeat(64),
            byte_size: 20,
            kind: "immutable".into(),
            media_type: "application/octet-stream".into(),
            upload_url: String::new(),
            verified: true,
        },
        aos_hub_api::RegistryPublicationObject {
            object_id: 3,
            path: "HEAD".into(),
            sha256: "3".repeat(64),
            byte_size: 23,
            kind: "mutable_pointer".into(),
            media_type: "text/plain".into(),
            upload_url: String::new(),
            verified: true,
        },
    ];
    let target = vec![
        aos_hub_api::RegistryPublicationObjectInput {
            path: "objects/aa/keep".into(),
            sha256: "1".repeat(64),
            byte_size: 10,
            kind: "immutable".into(),
            media_type: "application/octet-stream".into(),
        },
        aos_hub_api::RegistryPublicationObjectInput {
            path: "objects/cc/new".into(),
            sha256: "4".repeat(64),
            byte_size: 30,
            kind: "immutable".into(),
            media_type: "application/octet-stream".into(),
        },
        aos_hub_api::RegistryPublicationObjectInput {
            path: "HEAD".into(),
            sha256: "5".repeat(64),
            byte_size: 24,
            kind: "mutable_pointer".into(),
            media_type: "text/plain".into(),
        },
    ];

    let delta = super::compute_publication_delta(&parent, &target);
    assert_eq!(delta.reused_object_count, 1);
    assert_eq!(delta.removed_paths, vec!["objects/bb/delete".to_string()]);
    assert_eq!(delta.added_or_updated_objects.len(), 2);
    assert_eq!(delta.added_or_updated_objects[0].path, "HEAD");
    assert_eq!(delta.added_or_updated_objects[1].path, "objects/cc/new");
}
