//! Tests admitted immutable completion and closed options against durable pointers.

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::{Arc, Mutex};

use aos_http::test_server::{TestHttpServer, TestResponse};
use aos_hub_client::hub_types::direct_upload::*;
use aos_hub_client::{DirectUploadCoordinator, checkpoint_namespace};
use aos_transfer::direct_upload::{
    DirectCheckpointStore as _, ProviderOptions, SqliteDirectCheckpoints,
};
use base64::Engine as _;
use sha2::{Digest as _, Sha256};

use super::*;

fn commitment(domain: &str, members: &[&[u8]]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"aos.direct.adapter-operation.v1\0");
    for member in std::iter::once(domain.as_bytes()).chain(members.iter().copied()) {
        hash.update((member.len() as u64).to_be_bytes());
        hash.update(member);
    }
    hex::encode(hash.finalize())
}

async fn retain_completion(
    store: &SqliteDirectCheckpoints,
    profile: &DirectProviderProfile,
    object: &hub_types::RegistryPublicationObject,
    source: &[u8],
    part_size: u64,
) -> (DirectCompleteRequest, DirectSessionStatus) {
    let target = DirectUploadTarget::PublicationObject {
        publication_id: "publication-1".into(),
        surface_object_id: WireInteger::new(object.object_id as u64),
        path: object.path.clone(),
    };
    let target_bytes = encode_direct_control(&target).unwrap();
    let intent = DirectUploadIntent {
        version: 1,
        client_operation_id: commitment(
            "object-operation",
            &[store.run_id().as_bytes(), &target_bytes],
        ),
        target: target.clone(),
        expected_sha256: object.sha256.clone(),
        byte_size: WireInteger::new(source.len() as u64),
        part_size: WireInteger::new(part_size),
        dependency_phase: if object.kind == "immutable" {
            DirectDependencyPhase::Content
        } else {
            DirectDependencyPhase::Visibility
        },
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
        session_id: format!("session-{:02}", object.object_id),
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
    store.admit_intent(&intent).await.unwrap();
    store.admit_session(&original_status).await.unwrap();
    let observed = DirectManifestPart {
        part: DirectPart {
            part_number: 1,
            offset: WireInteger::new(0),
            byte_size: WireInteger::new(source.len() as u64),
            sha256: intent.expected_sha256.clone(),
            checksum: DirectPartChecksum {
                algorithm: DirectChecksumAlgorithm::Sha256,
                value: base64::engine::general_purpose::STANDARD.encode(Sha256::digest(source)),
            },
        },
        etag: "\"original-etag\"".into(),
    };
    store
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

    store.admit_complete(&original_complete).await.unwrap();
    (original_complete, original_status)
}

fn json_response(bytes: Vec<u8>) -> TestResponse {
    TestResponse::status(200, "OK", bytes).with_header("Content-Type", "application/json")
}

fn complete_reply(
    batch: &DirectBatch<DirectCompleteRequest>,
    status: DirectSessionStatus,
) -> TestResponse {
    let bytes = encode_direct_control(&DirectUploadResponse {
        operation_id: batch.operation_id.clone(),
        sessions: vec![status],
        grants: Vec::new(),
        errors: Vec::new(),
    })
    .unwrap();
    json_response(bytes)
}

#[tokio::test]
async fn immutable_only_adapter_does_not_complete_prior_pointer_sessions() {
    exercise_retained_completions(Invocation::AdmittedAdapter).await;
}

#[tokio::test]
async fn ordinary_adapter_commits_content_before_requesting_pointer_admission() {
    exercise_retained_completions(Invocation::OrdinaryPublication).await;
}

#[tokio::test]
async fn closed_options_refuse_retained_completions_before_transfer() {
    exercise_retained_completions(Invocation::ClosedOptions).await;
}

#[derive(Clone, Copy)]
enum Invocation {
    AdmittedAdapter,
    OrdinaryPublication,
    ClosedOptions,
}

async fn exercise_retained_completions(invocation: Invocation) {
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
    let pinned = super::super::inventory::publication_from_root(&root, "example/main").unwrap();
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
        maximum_inline_items: 0,
        maximum_inline_object_bytes: WireInteger::new(0),
        maximum_object_bytes: WireInteger::new(MAX_DIRECT_OBJECT_BYTES),
        minimum_object_bytes: WireInteger::new(0),
        minimum_part_bytes: WireInteger::new(MIN_DIRECT_PART_BYTES),
        maximum_part_bytes: WireInteger::new(MAX_DIRECT_PART_BYTES),
        profiles: vec![profile.clone()],
    };

    let publication = hub_types::RegistryPublication {
        publication_id: "publication-1".into(),
        generation: pinned.request.generation.clone(),
        manifest_digest: aos_hub_client::publication_inventory_digest(&pinned.request.objects)
            .unwrap(),
        objects: pinned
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
                verified: false,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    let checkpoint = directory.path().join("direct.sqlite");
    let pointer_count = publication
        .objects
        .iter()
        .filter(|object| object.kind == "mutable_pointer")
        .count();
    let request_targets: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let completed_batch: Arc<Mutex<Option<DirectBatch<DirectCompleteRequest>>>> =
        Arc::new(Mutex::new(None));
    let pointer_ids: Arc<Mutex<BTreeSet<String>>> = Arc::new(Mutex::new(BTreeSet::new()));
    let expected_complete: Arc<Mutex<Option<(DirectCompleteRequest, DirectSessionStatus)>>> =
        Arc::new(Mutex::new(None));

    let server = {
        let capabilities = capabilities.clone();
        let request_targets = Arc::clone(&request_targets);
        let completed_batch = Arc::clone(&completed_batch);
        let pointer_ids = Arc::clone(&pointer_ids);
        let expected_complete = Arc::clone(&expected_complete);
        TestHttpServer::serve_handler(move |req| {
            request_targets.lock().unwrap().push(req.target.clone());
            match invocation {
                Invocation::ClosedOptions => {
                    assert_eq!(req.method, "POST");
                    assert_eq!(
                        req.target,
                        "/aos.hub.v1.DirectUploadService/GetCapabilities"
                    );
                    json_response(encode_direct_control(&capabilities).unwrap())
                }
                Invocation::AdmittedAdapter | Invocation::OrdinaryPublication => {
                    assert_eq!(req.method, "POST");
                    if req.target == "/aos.hub.v1.DirectUploadService/CompleteBatch" {
                        let (content_original, content_status) = expected_complete
                            .lock()
                            .unwrap()
                            .clone()
                            .expect("retained completion seeded before requests");
                        let batch: DirectBatch<DirectCompleteRequest> =
                            decode_direct_control(&req.body).unwrap();
                        assert_eq!(batch.items, vec![content_original]);
                        let response = complete_reply(
                            &batch,
                            DirectSessionStatus {
                                state: DirectSessionState::Committed,
                                resource_version: WireInteger::new(2),
                                ..content_status
                            },
                        );
                        *completed_batch.lock().unwrap() = Some(batch);
                        response
                    } else if matches!(invocation, Invocation::OrdinaryPublication)
                        && req.target == "/aos.hub.v1.DirectUploadService/BeginBatch"
                    {
                        let begin: DirectBeginBatch = decode_direct_control(&req.body).unwrap();
                        assert_eq!(begin.items.len(), 1);
                        let intent = &begin.items[0];
                        assert_eq!(intent.dependency_phase, DirectDependencyPhase::Visibility);
                        assert!(
                            pointer_ids
                                .lock()
                                .unwrap()
                                .insert(intent.client_operation_id.clone())
                        );
                        // Every admitted neighbor drains after the first refusal.
                        // Stop before provider effects with a non-authentication error.
                        TestResponse::status(409, "Conflict", Vec::new())
                    } else {
                        panic!(
                            "unexpected direct upload request: {} {}",
                            req.method, req.target
                        );
                    }
                }
            }
        })
        .await
        .unwrap()
    };
    let hub = HubClient::connect_with_token(&server.base_url(), "original-owned-bearer").unwrap();

    let first = DirectUploadCoordinator::open(
        &hub,
        capabilities.clone(),
        &checkpoint,
        ProviderOptions::default(),
    )
    .await
    .unwrap();
    let part_size = first.part_size();
    drop(first);
    let store = SqliteDirectCheckpoints::open(
        &checkpoint,
        &checkpoint_namespace(&hub, &capabilities).unwrap(),
        false,
    )
    .await
    .unwrap();
    let mut originals = Vec::new();
    let retain_pointers = !matches!(invocation, Invocation::OrdinaryPublication);
    for object in publication
        .objects
        .iter()
        .filter(|object| retain_pointers || object.kind == "immutable")
    {
        originals.push((
            object.kind.clone(),
            retain_completion(
                &store,
                &profile,
                object,
                &std::fs::read(root.join(&object.path)).unwrap(),
                part_size,
            )
            .await,
        ));
    }
    drop(store);
    assert_eq!(
        originals.iter().any(|(kind, _)| kind == "mutable_pointer"),
        retain_pointers
    );
    let (_, (content_original, content_status)) = originals
        .iter()
        .find(|(kind, _)| kind == "immutable")
        .unwrap()
        .clone();
    let expected_original = content_original.clone();
    *expected_complete.lock().unwrap() = Some((content_original, content_status));
    let original_capabilities = capabilities.clone();
    let prepared = aos_hub_client::PreparedDirectPublication {
        publication,
        deployment_id: "deployment".into(),
        principal_id: "de".repeat(32),
    };
    let objects = prepared.publication.objects.iter().collect::<Vec<_>>();

    match invocation {
        Invocation::AdmittedAdapter | Invocation::OrdinaryPublication => {
            // Absolute ancestor admission intentionally refuses foreign sandbox
            // roots. Exercise the adapter with real reopened final-file custody;
            // the production entry still performs full options admission first.
            prepared
                .validate_capabilities(&original_capabilities)
                .unwrap();
            let coordinator = DirectUploadCoordinator::open(
                &hub,
                original_capabilities,
                &checkpoint,
                ProviderOptions::default(),
            )
            .await
            .unwrap();
            let result = upload_with_coordinator(
                coordinator,
                &prepared,
                &pinned.root,
                &pinned.request.objects,
                &objects,
                matches!(invocation, Invocation::AdmittedAdapter),
            )
            .await;
            if matches!(invocation, Invocation::OrdinaryPublication) {
                let error = result.unwrap_err();
                assert_eq!(
                    error.downcast_ref::<aos_transfer::direct_upload::DirectClientError>(),
                    Some(&aos_transfer::direct_upload::DirectClientError::Blocked)
                );
                assert_eq!(pointer_ids.lock().unwrap().len(), pointer_count);
                assert_eq!(request_targets.lock().unwrap().len(), 1 + pointer_count);
            } else {
                assert!(result.unwrap());
                assert_eq!(request_targets.lock().unwrap().len(), 1);
            }
            let batch = completed_batch.lock().unwrap().clone();
            assert_eq!(batch.unwrap().items, vec![expected_original]);
        }
        Invocation::ClosedOptions => {
            // A relative journal refuses after genuine target discovery but
            // before any retained completion can reach the transport.
            let options = DirectUploadOptions {
                journal: Some(std::path::PathBuf::from("relative-checkpoint.sqlite")),
                ..Default::default()
            };
            let error = upload_if_required(
                &options,
                &hub,
                &prepared,
                &pinned.root,
                &pinned.request.objects,
                &objects,
                true,
            )
            .await
            .unwrap_err();
            assert!(
                error
                    .downcast_ref::<aos_transfer::direct_upload::DirectClientError>()
                    .is_some_and(|error| matches!(
                        error,
                        aos_transfer::direct_upload::DirectClientError::Checkpoint
                    ))
            );
            assert!(completed_batch.lock().unwrap().is_none());
            assert_eq!(
                *request_targets.lock().unwrap(),
                vec!["/aos.hub.v1.DirectUploadService/GetCapabilities".to_string()]
            );
        }
    }
    drop(server);
    assert_eq!(
        prepared.publication.objects.len(),
        pinned.request.objects.len()
    );
    assert!(
        prepared
            .publication
            .objects
            .iter()
            .filter(|object| object.kind == "mutable_pointer")
            .all(|object| !object.verified)
    );
}
