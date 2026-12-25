//! Actual shared entry-point refusal before any legacy upload after Direct discovery.

use aos_http::test_server::{CapturedRequest, TestHttpServer, TestResponse};

use super::*;
use aos_registry_format::staging::{
    STAGE_SCHEMA, StageObject, StagePointer, StageRevision, inventory_digest,
};

fn source() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("info")).unwrap();
    std::fs::create_dir_all(root.path().join("releases/1.0.0")).unwrap();
    std::fs::write(root.path().join("HEAD"), "ref: refs/heads/stable\n").unwrap();
    std::fs::write(
        root.path().join("info/refs"),
        format!("{}\trefs/heads/stable\n", "a".repeat(64)),
    )
    .unwrap();
    std::fs::write(root.path().join("releases/1.0.0/release.json"), b"{}").unwrap();
    root
}

fn revision(root: &std::path::Path) -> StageRevision {
    let pinned = inventory::publication_from_root(root, "example/main").unwrap();
    let inventory = pinned
        .request
        .objects
        .iter()
        .filter(|object| object.kind == "immutable")
        .map(|object| StageObject {
            path: object.path.clone(),
            sha256: format!("sha256:{}", object.sha256),
            byte_size: object.byte_size as u64,
            kind: "immutable".into(),
            media_type: object.media_type.clone(),
        })
        .collect::<Vec<_>>();
    let publication = pinned
        .request
        .objects
        .iter()
        .filter(|object| object.kind == "mutable_pointer")
        .map(|object| StagePointer {
            path: object.path.clone(),
            bytes: std::fs::read(root.join(&object.path)).unwrap(),
            expected_sha256: None,
        })
        .collect();
    StageRevision {
        schema: STAGE_SCHEMA.into(),
        id: "candidate".into(),
        registry: "example/main".into(),
        revision: 1,
        release_id: "1.0.0".into(),
        source_branch: "dplecki/candidate".into(),
        commit: "a".repeat(64),
        inventory_digest: inventory_digest(&inventory).unwrap(),
        inventory,
        container: None,
        publication,
        store_roots: Vec::new(),
    }
}

fn proof(principal: &str) -> Vec<u8> {
    serde_json::to_vec(&hub_types::WhoAmIResponse {
        deployment_id: "deployment".into(),
        principal_id: principal.into(),
        transfer_mode: "direct_required".into(),
        ..Default::default()
    })
    .unwrap()
}

async fn server(
    replies: Vec<Vec<u8>>,
) -> (
    TestHttpServer,
    tokio::sync::oneshot::Receiver<Vec<CapturedRequest>>,
) {
    TestHttpServer::serve_sequence(replies.into_iter().map(|reply| {
        TestResponse::status(200, "OK", reply).with_header("Content-Type", "application/json")
    }))
    .await
    .unwrap()
}

#[tokio::test]
async fn upload_and_prepare_use_direct_discovery_without_legacy_body_fallback() {
    for commit in [false, true] {
        let root = source();
        let (server, captured) =
            server(vec![proof(&"aa".repeat(32)), proof(&"bb".repeat(32))]).await;
        let access = PublicationAccess {
            hub: Some(server.base_url()),
            token: Some("fixture-token".into()),
        };
        let printer = Printer::new(0, true, false);

        let result = if commit {
            upload_registry_publication(&access, "example/main", None, root.path(), &printer).await
        } else {
            prepare_registry_publication(&access, "example/main", None, root.path(), &printer).await
        };

        assert!(result.is_err());
        let requests = captured.await.unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|request| {
            request.method == "POST" && request.target == "/aos.hub.v1.IdentityService/WhoAmI"
        }));
    }
}

#[tokio::test]
async fn staged_candidate_retains_registration_then_refuses_changed_direct_actor() {
    let root = source();
    let revision = revision(root.path());
    revision.validate().unwrap();
    let response = hub_types::StagedRelease {
        registry: revision.registry.clone(),
        stage_id: revision.id.clone(),
        revision: revision.revision,
        release_id: revision.release_id.clone(),
        source_branch: revision.source_branch.clone(),
        commit: revision.commit.clone(),
        inventory_digest: revision.inventory_digest.clone(),
        state: "draft".into(),
        revision_gzip: aos_registry_format::staging::wire::encode_revision(&revision).unwrap(),
        object_count: revision.inventory.len() as u64,
        missing_object_count: revision.inventory.len() as u64,
        missing_paths: revision
            .inventory
            .iter()
            .map(|object| object.path.clone())
            .collect(),
        total_bytes: revision
            .inventory
            .iter()
            .map(|object| object.byte_size)
            .sum(),
        ..Default::default()
    };
    let (server, captured) = server(vec![
        serde_json::to_vec(&response).unwrap(),
        proof(&"aa".repeat(32)),
        proof(&"bb".repeat(32)),
    ])
    .await;
    let access = PublicationAccess {
        hub: Some(server.base_url()),
        token: Some("fixture-token".into()),
    };

    let result = stage_registry_candidate(
        &access,
        &revision,
        0,
        root.path(),
        &Printer::new(0, true, false),
    )
    .await;

    assert!(result.is_err());
    let requests = captured.await.unwrap();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[0].method, "POST");
    assert_eq!(
        requests[0].target,
        "/aos.hub.v1.PublishService/UpsertStagedRelease"
    );
    assert!(requests[1..].iter().all(|request| {
        request.method == "POST" && request.target == "/aos.hub.v1.IdentityService/WhoAmI"
    }));
}

fn stage_reply(revision: &StageRevision, publication: Option<&str>) -> hub_types::StagedRelease {
    let ready = publication.is_some();
    let missing_paths = if ready {
        Vec::new()
    } else {
        revision
            .inventory
            .iter()
            .map(|object| object.path.clone())
            .collect()
    };
    let total_bytes = revision
        .inventory
        .iter()
        .map(|object| object.byte_size)
        .sum();
    hub_types::StagedRelease {
        registry: revision.registry.clone(),
        stage_id: revision.id.clone(),
        revision: revision.revision,
        release_id: revision.release_id.clone(),
        source_branch: revision.source_branch.clone(),
        commit: revision.commit.clone(),
        inventory_digest: revision.inventory_digest.clone(),
        revision_gzip: aos_registry_format::staging::wire::encode_revision(revision).unwrap(),
        state: if ready { "ready" } else { "draft" }.into(),
        publication_id: publication.unwrap_or_default().into(),
        object_count: revision.inventory.len() as u64,
        missing_object_count: missing_paths.len() as u64,
        missing_paths,
        total_bytes,
        uploaded_bytes: if ready { total_bytes } else { 0 },
        ..Default::default()
    }
}

#[tokio::test]
async fn staged_reuse_withholds_pointers_and_rejects_foreign_prepared_readback() {
    for changed_readback in [false, true] {
        let root = source();
        let revision = revision(root.path());
        let pinned = inventory::publication_from_root(root.path(), &revision.registry).unwrap();
        let publication = hub_types::RegistryPublication {
            publication_id: "original-publication".into(),
            registry: pinned.request.registry.clone(),
            generation: pinned.request.generation.clone(),
            manifest_digest: publication_manifest_digest(&pinned.request.objects).unwrap(),
            refs_digest: pinned.request.refs_digest.clone(),
            default_commit: pinned.request.default_commit.clone(),
            state: "preparing".into(),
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
                    verified: object.kind == "immutable",
                    upload_url: "/must-not-upload".into(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let admission = hub_types::RegistryPublicationManifestSession {
            publication_id: publication.publication_id.clone(),
            lease_token: "original-lease".into(),
            manifest_digest: publication.manifest_digest.clone(),
            object_count: publication.objects.len() as u32,
            admitted_object_count: publication.objects.len() as u32,
            state: "ready".into(),
            ..Default::default()
        };
        let mut readback = publication.clone();
        if changed_readback {
            readback.generation = "foreign-generation".into();
        }
        let ready = stage_reply(&revision, Some(&publication.publication_id));
        let mut replies = vec![
            serde_json::to_vec(&stage_reply(&revision, None)).unwrap(),
            serde_json::to_vec(&hub_types::WhoAmIResponse {
                transfer_mode: "legacy".into(),
                ..Default::default()
            })
            .unwrap(),
            serde_json::to_vec(&hub_types::ListRegistryPublicationsResponse::default()).unwrap(),
            serde_json::to_vec(&admission).unwrap(),
            serde_json::to_vec(&publication).unwrap(),
            serde_json::to_vec(&ready).unwrap(),
            serde_json::to_vec(&readback).unwrap(),
        ];
        if !changed_readback {
            replies.push(serde_json::to_vec(&ready).unwrap());
        }
        let (server, captured) = server(replies).await;
        let access = PublicationAccess {
            hub: Some(server.base_url()),
            token: Some("fixture-token".into()),
        };

        let result = stage_registry_candidate(
            &access,
            &revision,
            0,
            root.path(),
            &Printer::new(0, true, false),
        )
        .await;

        if changed_readback {
            assert!(format!("{:#}", result.unwrap_err()).contains("original prepared publication"));
        } else {
            let result = result.unwrap();
            assert_eq!(result.publication_id, publication.publication_id);
            assert!(
                result
                    .objects
                    .iter()
                    .filter(|object| object.kind == "mutable_pointer")
                    .all(|object| !object.verified)
            );
        }
        let requests = captured.await.unwrap();
        let expected = [
            "UpsertStagedRelease",
            "WhoAmI",
            "ListRegistryPublications",
            "BeginRegistryPublicationManifest",
            "SealRegistryPublicationManifest",
            "UpsertStagedRelease",
            "GetRegistryPublication",
            "UpsertStagedRelease",
        ];
        assert_eq!(requests.len(), if changed_readback { 7 } else { 8 });
        for (request, method) in requests.iter().zip(expected) {
            assert_eq!(request.method, "POST");
            assert!(request.target.starts_with("/aos.hub.v1."));
            assert!(
                request.target.ends_with(&format!("/{method}")),
                "{}",
                request.target
            );
        }
    }
}

#[tokio::test]
async fn upload_registry_publication_uses_delta_rpc_and_skips_unchanged_blobs() {
    use std::sync::{Arc, Mutex};

    let root = source();
    // Write one additional immutable blob that will be treated as newly added.
    std::fs::write(
        root.path().join("releases/1.0.0/new-artifact.json"),
        b"{\"added\":true}",
    )
    .unwrap();
    let pinned = inventory::publication_from_root(root.path(), "example/main").unwrap();
    let expected_digest = publication_manifest_digest(&pinned.request.objects).unwrap();

    // Parent already has HEAD and releases/1.0.0/release.json unchanged, an old
    // removed file releases/0.9.0/old.json, and an older info/refs hash.
    let head = pinned
        .request
        .objects
        .iter()
        .find(|o| o.path == "HEAD")
        .unwrap()
        .clone();
    let unchanged_release = pinned
        .request
        .objects
        .iter()
        .find(|o| o.path == "releases/1.0.0/release.json")
        .unwrap()
        .clone();
    let added_artifact = pinned
        .request
        .objects
        .iter()
        .find(|o| o.path == "releases/1.0.0/new-artifact.json")
        .unwrap()
        .clone();
    let refs_v2 = pinned
        .request
        .objects
        .iter()
        .find(|o| o.path == "info/refs")
        .unwrap()
        .clone();

    let recorded_methods: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let methods_ref = Arc::clone(&recorded_methods);
    let captured_delta_body: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
    let delta_ref = Arc::clone(&captured_delta_body);

    let head_c = head.clone();
    let unchanged_c = unchanged_release.clone();
    let added_c = added_artifact.clone();
    let refs_c = refs_v2.clone();
    let digest_c = expected_digest.clone();
    let pinned_req = pinned.request.clone();

    let hub_server = TestHttpServer::serve_handler(move |req| {
        methods_ref
            .lock()
            .unwrap()
            .push((req.method.clone(), req.target.clone()));
        let host = req
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("host"))
            .map(|(_, value)| value.as_str())
            .unwrap_or("127.0.0.1");
        let origin = format!("http://{host}");

        if req.method == "PUT"
            && req
                .target
                .starts_with("/aos.hub.v1.PublishService/UploadObject/")
        {
            return TestResponse::status(201, "Created", "");
        }

        let body = if req.target.ends_with("/WhoAmI") {
            serde_json::to_vec(&hub_types::WhoAmIResponse {
                transfer_mode: "legacy".into(),
                ..Default::default()
            })
            .unwrap()
        } else if req.target.ends_with("/ListRegistryPublications") {
            serde_json::to_vec(&hub_types::ListRegistryPublicationsResponse {
                publications: vec![hub_types::RegistryPublication {
                    publication_id: "pub-parent-1".into(),
                    registry: "example/main".into(),
                    generation: "gen-old".into(),
                    state: "ready".into(),
                    ..Default::default()
                }],
                next_page_token: String::new(),
            })
            .unwrap()
        } else if req.target.ends_with("/GetRegistryPublication") {
            serde_json::to_vec(&hub_types::RegistryPublication {
                publication_id: "pub-parent-1".into(),
                registry: "example/main".into(),
                generation: "gen-old".into(),
                state: "ready".into(),
                objects: vec![
                    hub_types::RegistryPublicationObject {
                        object_id: 11,
                        path: head_c.path.clone(),
                        sha256: head_c.sha256.clone(),
                        byte_size: head_c.byte_size,
                        kind: head_c.kind.clone(),
                        media_type: head_c.media_type.clone(),
                        verified: true,
                        ..Default::default()
                    },
                    hub_types::RegistryPublicationObject {
                        object_id: 12,
                        path: unchanged_c.path.clone(),
                        sha256: unchanged_c.sha256.clone(),
                        byte_size: unchanged_c.byte_size,
                        kind: unchanged_c.kind.clone(),
                        media_type: unchanged_c.media_type.clone(),
                        verified: true,
                        ..Default::default()
                    },
                    hub_types::RegistryPublicationObject {
                        object_id: 13,
                        path: "info/refs".into(),
                        sha256: "0".repeat(64),
                        byte_size: refs_c.byte_size,
                        kind: "mutable_pointer".into(),
                        media_type: refs_c.media_type.clone(),
                        verified: true,
                        ..Default::default()
                    },
                    hub_types::RegistryPublicationObject {
                        object_id: 14,
                        path: "releases/0.9.0/old.json".into(),
                        sha256: "1".repeat(64),
                        byte_size: 8,
                        kind: "immutable".into(),
                        media_type: "application/json".into(),
                        verified: true,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            })
            .unwrap()
        } else if req.target.ends_with("/BeginDeltaRegistryPublication") {
            let parsed: serde_json::Value = serde_json::from_str(&req.body_text()).unwrap();
            *delta_ref.lock().unwrap() = Some(parsed);
            serde_json::to_vec(&hub_types::BeginDeltaRegistryPublicationResponse {
                publication: Some(hub_types::RegistryPublication {
                    publication_id: "pub-delta-2".into(),
                    registry: pinned_req.registry.clone(),
                    generation: pinned_req.generation.clone(),
                    manifest_digest: digest_c.clone(),
                    refs_digest: pinned_req.refs_digest.clone(),
                    default_commit: pinned_req.default_commit.clone(),
                    parent_publication_id: "pub-parent-1".into(),
                    state: "preparing".into(),
                    ..Default::default()
                }),
                reused_object_count: 2,
                total_object_count: 4,
                upload_objects: vec![
                    hub_types::RegistryPublicationObject {
                        object_id: 21,
                        path: added_c.path.clone(),
                        sha256: added_c.sha256.clone(),
                        byte_size: added_c.byte_size,
                        kind: added_c.kind.clone(),
                        media_type: added_c.media_type.clone(),
                        upload_url: format!(
                            "{origin}/aos.hub.v1.PublishService/UploadObject/pub-delta-2/21"
                        ),
                        verified: false,
                    },
                    hub_types::RegistryPublicationObject {
                        object_id: 13,
                        path: refs_c.path.clone(),
                        sha256: refs_c.sha256.clone(),
                        byte_size: refs_c.byte_size,
                        kind: refs_c.kind.clone(),
                        media_type: refs_c.media_type.clone(),
                        upload_url: format!(
                            "{origin}/aos.hub.v1.PublishService/UploadObject/pub-delta-2/13"
                        ),
                        verified: false,
                    },
                ],
            })
            .unwrap()
        } else if req.target.ends_with("/CommitRegistryPublication") {
            serde_json::to_vec(&hub_types::RegistryPublication {
                publication_id: "pub-delta-2".into(),
                registry: pinned_req.registry.clone(),
                generation: pinned_req.generation.clone(),
                manifest_digest: digest_c.clone(),
                refs_digest: pinned_req.refs_digest.clone(),
                default_commit: pinned_req.default_commit.clone(),
                parent_publication_id: "pub-parent-1".into(),
                state: "ready".into(),
                ..Default::default()
            })
            .unwrap()
        } else {
            panic!("unexpected request: {} {}", req.method, req.target);
        };
        TestResponse::status(200, "OK", body).with_header("Content-Type", "application/json")
    })
    .await
    .unwrap();

    let access = PublicationAccess {
        hub: Some(hub_server.base_url()),
        token: Some("fixture-token".into()),
    };
    let committed = upload_registry_publication(
        &access,
        "example/main",
        None,
        root.path(),
        &Printer::new(0, true, false),
    )
    .await
    .unwrap();
    assert_eq!(committed.publication_id, "pub-delta-2");
    assert_eq!(committed.state, "ready");

    // Verify ONLY the 2 changed objects (21 and 13) were PUT; unchanged objects (11, 12) were skipped!
    let methods = recorded_methods.lock().unwrap().clone();
    let put_targets: Vec<&str> = methods
        .iter()
        .filter(|(m, _)| m == "PUT")
        .map(|(_, t)| t.as_str())
        .collect();
    assert_eq!(
        put_targets,
        vec![
            "/aos.hub.v1.PublishService/UploadObject/pub-delta-2/21",
            "/aos.hub.v1.PublishService/UploadObject/pub-delta-2/13",
        ]
    );
    assert!(
        methods
            .iter()
            .all(|(_, t)| !t.ends_with("/BeginRegistryPublicationManifest")),
        "delta path must not call full manifest RPCs"
    );

    let sent_delta = captured_delta_body.lock().unwrap().clone().unwrap();
    assert_eq!(sent_delta["parentPublicationId"], "pub-parent-1");
    assert_eq!(
        sent_delta["addedOrUpdatedObjects"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        sent_delta["removedPaths"],
        serde_json::json!(["releases/0.9.0/old.json"])
    );
}
