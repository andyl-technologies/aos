//! Drives the pointer pass against a local Hub that offers inline publication.

use std::io::Write as _;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;

use aos_hub_client::HubClient;
use aos_hub_client::hub_types::direct_upload::*;
use aos_transfer::direct_upload::{DirectClientError, ProviderOptions};

use super::super::upload_with_coordinator;
use super::*;

/// A pinned publication whose immutable object is already verified.
struct Publication {
    _directory: tempfile::TempDir,
    pinned: crate::registry::hub_publication::inventory::PinnedPublication,
    prepared: aos_hub_client::PreparedDirectPublication,
    checkpoint: std::path::PathBuf,
}

fn publication() -> Publication {
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = directory.path().join("source");
    std::fs::create_dir_all(root.join("info")).unwrap();
    std::fs::create_dir_all(root.join("releases/1.0.0")).unwrap();
    std::fs::write(root.join("HEAD"), "ref: refs/heads/stable\n").unwrap();
    std::fs::write(
        root.join("info/refs"),
        format!("{}\trefs/heads/stable\n", "a".repeat(64)),
    )
    .unwrap();
    std::fs::write(root.join("releases/1.0.0/release.json"), b"{}").unwrap();
    let pinned =
        crate::registry::hub_publication::inventory::publication_from_root(&root, "example/main")
            .unwrap();

    let objects = pinned
        .request
        .objects
        .iter()
        .enumerate()
        .map(|(index, object)| hub_types::RegistryPublicationObject {
            object_id: index as i64 + 1,
            path: object.path.clone(),
            sha256: object.sha256.clone(),
            byte_size: object.byte_size,
            kind: object.kind.clone(),
            media_type: object.media_type.clone(),
            // Content is already committed, so only the pointer pass runs.
            verified: object.kind == "immutable",
            ..Default::default()
        })
        .collect();
    let prepared = aos_hub_client::PreparedDirectPublication {
        publication: hub_types::RegistryPublication {
            publication_id: "publication-1".into(),
            generation: pinned.request.generation.clone(),
            manifest_digest: aos_hub_client::publication_inventory_digest(&pinned.request.objects)
                .unwrap(),
            objects,
            ..Default::default()
        },
        deployment_id: "deployment".into(),
        principal_id: "de".repeat(32),
    };

    Publication {
        checkpoint: directory.path().join("direct.sqlite"),
        _directory: directory,
        pinned,
        prepared,
    }
}

fn capabilities() -> DirectUploadCapabilities {
    DirectUploadCapabilities {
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
        valid_until: WireInteger::new(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 600,
        ),
        maximum_control_bytes: MAX_DIRECT_CONTROL_BYTES as u32,
        maximum_batch_items: 1,
        maximum_batch_parts: 64,
        maximum_inline_items: 8,
        maximum_inline_object_bytes: WireInteger::new(MAX_DIRECT_INLINE_OBJECT_BYTES),
        maximum_object_bytes: WireInteger::new(MAX_DIRECT_OBJECT_BYTES),
        minimum_object_bytes: WireInteger::new(0),
        minimum_part_bytes: WireInteger::new(MIN_DIRECT_PART_BYTES),
        maximum_part_bytes: WireInteger::new(MAX_DIRECT_PART_BYTES),
        profiles: vec![DirectProviderProfile {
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
        }],
    }
}

/// Accepts one control request and returns its connection, method and body.
fn request(listener: &TcpListener) -> (TcpStream, String, Vec<u8>) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(std::time::Instant::now() < deadline, "expected request");
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("local listener: {error}"),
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
        let length = headers
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length: ")
                    .and_then(|value| value.parse::<usize>().ok())
            })
            .unwrap();
        if bytes.len() == end + 4 + length {
            let method = headers
                .split_whitespace()
                .nth(1)
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap()
                .to_owned();
            return (stream, method, bytes[end + 4..].to_vec());
        }
    }
}

fn committed(intent: &DirectUploadIntent) -> DirectSessionStatus {
    DirectSessionStatus {
        session: DirectSessionRef {
            session_id: format!("session-{}", &intent.client_operation_id[..8]),
            logical_fingerprint: intent.fingerprint().unwrap(),
        },
        resource_version: WireInteger::new(2),
        intent: intent.clone(),
        placements: vec![DirectPlacementRef {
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
        }],
        state: DirectSessionState::Committed,
        parts: Vec::new(),
        next_cursor: None,
        outstanding_grants: false,
    }
}

/// Answers one inline batch, refusing the items at `staged` paths.
fn answer_inline(listener: &TcpListener, staged: &[&str]) -> DirectInlineBatch {
    let (mut stream, method, body) = request(listener);
    assert_eq!(method, DIRECT_INLINE_METHOD);
    let batch: DirectInlineBatch = decode_direct_inline_control(&body).unwrap();
    batch.validate().unwrap();

    let mut sessions = Vec::new();
    let mut errors = Vec::new();
    for item in &batch.items {
        let DirectUploadTarget::PublicationObject { path, .. } = &item.intent.target else {
            panic!("inline target changed");
        };
        if staged.contains(&path.as_str()) {
            errors.push(DirectItemError {
                item_id: item.intent.client_operation_id.clone(),
                code: DirectItemErrorCode::StagedRequired,
            });
        } else {
            sessions.push(committed(&item.intent));
        }
    }
    let bytes = encode_direct_inline_control(&DirectUploadResponse {
        operation_id: batch.operation_id.clone(),
        sessions,
        grants: Vec::new(),
        errors,
    })
    .unwrap();
    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", bytes.len()).unwrap();
    stream.write_all(&bytes).unwrap();
    batch
}

async fn publish(publication: &Publication, hub: &HubClient) -> Result<bool> {
    let coordinator = DirectUploadCoordinator::open(
        hub,
        capabilities(),
        &publication.checkpoint,
        ProviderOptions::default(),
    )
    .await
    .unwrap();
    let objects = publication
        .prepared
        .publication
        .objects
        .iter()
        .collect::<Vec<_>>();
    upload_with_coordinator(
        coordinator,
        &publication.prepared,
        &publication.pinned.root,
        &publication.pinned.request.objects,
        &objects,
        false,
    )
    .await
}

fn local_hub() -> (TcpListener, HubClient) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let hub = HubClient::connect_with_token(&origin, "original-owned-bearer").unwrap();
    (listener, hub)
}

#[tokio::test]
async fn inline_committed_pointers_need_no_staging_or_final_barrier() {
    let publication = publication();
    let (listener, hub) = local_hub();
    let pointer_count = publication
        .prepared
        .publication
        .objects
        .iter()
        .filter(|object| object.kind == "mutable_pointer")
        .count();
    assert!(pointer_count >= 2);

    let worker = std::thread::spawn(move || {
        let batch = answer_inline(&listener, &[]);
        (listener, batch)
    });
    let result = publish(&publication, &hub).await;
    let (listener, batch) = worker.join().unwrap();

    assert!(result.unwrap());
    assert_eq!(batch.items.len(), pointer_count);
    // Nothing staged, so no Begin and no final Complete follows.
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn staged_required_pointers_fall_back_to_staging_under_a_staged_operation() {
    let publication = publication();
    let (listener, hub) = local_hub();

    let worker = std::thread::spawn(move || {
        let inline = answer_inline(&listener, &["info/refs"]);

        // The refused pointer alone is admitted through the staged lifecycle.
        // Refuse it before provider effects with a non-authentication error.
        let (mut stream, method, body) = request(&listener);
        assert_eq!(method, "BeginBatch");
        let begin: DirectBeginBatch = decode_direct_control(&body).unwrap();
        stream
            .write_all(b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
        (listener, inline, begin)
    });
    let result = publish(&publication, &hub).await;
    let (listener, inline, begin) = worker.join().unwrap();

    assert_eq!(
        result.unwrap_err().downcast_ref::<DirectClientError>(),
        Some(&DirectClientError::Blocked)
    );
    assert_eq!(begin.items.len(), 1);
    let staged = &begin.items[0];
    let DirectUploadTarget::PublicationObject { path, .. } = &staged.target else {
        panic!("staged target changed");
    };
    assert_eq!(path, "info/refs");
    assert_eq!(staged.dependency_phase, DirectDependencyPhase::Visibility);

    // The staged original never reuses the inline original's operation.
    let original = inline
        .items
        .iter()
        .find(|item| item.intent.target == staged.target)
        .unwrap();
    assert_ne!(
        original.intent.client_operation_id,
        staged.client_operation_id
    );
    assert_eq!(original.intent.expected_sha256, staged.expected_sha256);
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
