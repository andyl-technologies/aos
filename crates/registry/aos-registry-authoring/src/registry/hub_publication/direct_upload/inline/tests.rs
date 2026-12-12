//! Drives the pointer pass against a local Hub that offers inline publication.

use std::os::unix::fs::PermissionsExt as _;
use std::sync::{Arc, Mutex};

use aos_http::test_server::{TestHttpServer, TestResponse};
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

#[derive(Default)]
struct InlineHubState {
    methods: Vec<String>,
    inline: Option<DirectInlineBatch>,
    begin: Option<DirectBeginBatch>,
}

async fn local_hub(
    staged: &'static [&'static str],
) -> (TestHttpServer, HubClient, Arc<Mutex<InlineHubState>>) {
    let state = Arc::new(Mutex::new(InlineHubState::default()));
    let recorded = Arc::clone(&state);

    let server = TestHttpServer::serve_handler(move |req| {
        let method = req.path().rsplit('/').next().unwrap_or_default().to_owned();
        recorded.lock().unwrap().methods.push(method.clone());

        if method == DIRECT_INLINE_METHOD {
            let batch: DirectInlineBatch = decode_direct_inline_control(&req.body).unwrap();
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
            recorded.lock().unwrap().inline = Some(batch);
            TestResponse::status(200, "OK", bytes).with_header("Content-Type", "application/json")
        } else if method == "BeginBatch" {
            let begin: DirectBeginBatch = decode_direct_control(&req.body).unwrap();
            recorded.lock().unwrap().begin = Some(begin);
            // Refuse before provider effects with a non-authentication error.
            TestResponse::status(409, "Conflict", Vec::new())
        } else {
            panic!(
                "unexpected direct inline request: {} {}",
                req.method, req.target
            );
        }
    })
    .await
    .unwrap();

    let hub = HubClient::connect_with_token(&server.base_url(), "original-owned-bearer").unwrap();
    (server, hub, state)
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

#[tokio::test]
async fn inline_committed_pointers_need_no_staging_or_final_barrier() {
    let publication = publication();
    let (server, hub, state) = local_hub(&[]).await;
    let pointer_count = publication
        .prepared
        .publication
        .objects
        .iter()
        .filter(|object| object.kind == "mutable_pointer")
        .count();
    assert!(pointer_count >= 2);

    let result = publish(&publication, &hub).await;

    assert!(result.unwrap());
    let recorded = state.lock().unwrap();
    // Nothing staged, so no Begin and no final Complete follows.
    assert_eq!(recorded.methods, vec![DIRECT_INLINE_METHOD.to_string()]);
    assert_eq!(recorded.inline.as_ref().unwrap().items.len(), pointer_count);
    drop(recorded);
    drop(server);
}

#[tokio::test]
async fn staged_required_pointers_fall_back_to_staging_under_a_staged_operation() {
    let publication = publication();
    let (server, hub, state) = local_hub(&["info/refs"]).await;

    let result = publish(&publication, &hub).await;

    assert_eq!(
        result.unwrap_err().downcast_ref::<DirectClientError>(),
        Some(&DirectClientError::Blocked)
    );
    let recorded = state.lock().unwrap();
    assert_eq!(
        recorded.methods,
        vec![DIRECT_INLINE_METHOD.to_string(), "BeginBatch".to_string()]
    );
    let inline = recorded.inline.as_ref().unwrap();
    let begin = recorded.begin.as_ref().unwrap();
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
    drop(recorded);
    drop(server);
}
