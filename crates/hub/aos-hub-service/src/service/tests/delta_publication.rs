//! End-to-end service tests for `PublishService/BeginDeltaRegistryPublication`:
//! canonical digest parity, fail-closed validation, Connect RPC routing, and
//! large-parent small-delta synchronous index convergence.

use super::*;
use crate::service::publication_manifest::canonical_registry_publication_manifest_digest;

struct RecordingCommitReindexer {
    commit: String,
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Reindexer for RecordingCommitReindexer {
    async fn reindex(&self, _registry: &RegistryRecord) -> Result<Option<String>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Some(self.commit.clone()))
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn object_input(path: &str, body: &[u8], kind: &str) -> pb::RegistryPublicationObjectInput {
    pb::RegistryPublicationObjectInput {
        path: path.to_owned(),
        sha256: sha256_hex(body),
        byte_size: body.len() as i64,
        kind: kind.to_owned(),
        media_type: aos_hub_model::keymap::content_type(path).to_owned(),
    }
}

async fn seed_registry_with_ready_placement(
    db: &Database,
    org_slug: &str,
    reg_name: &str,
) -> (i64, i64) {
    let org_id = db.create_org(org_slug, org_slug).await.unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", reg_name, "public", &[], false)
        .await
        .unwrap();
    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();
    let binding = db
        .ensure_instance_default_binding(
            "deployment_r2",
            None,
            Some(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT),
        )
        .await
        .unwrap();
    db.grant_consumer_scope(
        aos_hub_db::db::GrantResource::Binding {
            id: binding.id,
            stable_id: &binding.stable_id,
        },
        &registry.owner_scope_key,
        "instance_default",
        "system:test",
        &format!("request:{org_slug}-{reg_name}-grant"),
    )
    .await
    .unwrap();
    let surface = SurfaceTarget::Registry(registry_id);
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface,
            name: "primary".into(),
            binding_id: binding.id,
            prefix: format!("{org_slug}/{reg_name}"),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    let placement = db
        .observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();
    let revision = db
        .binding_write_state(binding.id)
        .await
        .unwrap()
        .unwrap()
        .current_write_revision
        .unwrap();
    db.bind_surface_placement_write_capability(placement.id, revision)
        .await
        .unwrap();
    db.create_surface_write_authority(
        surface,
        &format!("{org_slug}-{reg_name}-writer"),
        placement.id,
        placement.resource_version,
        placement.write_spec_version,
        revision,
    )
    .await
    .unwrap();
    (registry_id, placement.id)
}

async fn mark_objects_present(
    db: &Database,
    publication_id: &str,
    placement_id: i64,
    objects: &[pb::RegistryPublicationObject],
    observed_at: i64,
) {
    for obj in objects {
        let etag = format!("etag-{publication_id}-{}", obj.object_id);
        db.record_registry_publication_object_presence(
            publication_id,
            obj.object_id,
            placement_id,
            &obj.sha256,
            obj.byte_size,
            Some(etag.as_str()),
            observed_at,
        )
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn delta_publication_end_to_end_matches_full_publication_and_rejects_bad_inputs() {
    let reindex_calls = Arc::new(AtomicUsize::new(0));
    let commit_v2 = "2".repeat(64);
    let (service, db, _lease, auth) =
        injected_service_with_reindexer(Arc::new(RecordingCommitReindexer {
            commit: commit_v2.clone(),
            calls: Arc::clone(&reindex_calls),
        }))
        .await;
    let (_registry_id, placement_id) =
        seed_registry_with_ready_placement(&db, "delta-e2e", "main").await;

    let keep_obj = object_input("objects/aa/keep", b"keep-payload", "immutable");
    let del_obj = object_input("objects/bb/delete", b"delete-payload", "immutable");
    let head_v1 = object_input("HEAD", b"ref: refs/heads/stable\n", "mutable_pointer");
    let refs_v1 = object_input(
        "info/refs",
        format!("{}\trefs/heads/stable\n", "1".repeat(64)).as_bytes(),
        "mutable_pointer",
    );

    // 1. Seed initial committed parent publication via BeginRegistryPublication.
    let parent = service
        .begin_registry_publication(
            Some(&auth),
            pb::BeginRegistryPublicationRequest {
                registry: "delta-e2e/main".into(),
                generation: "gen-1".into(),
                refs_digest: sha256_hex(b"refs-v1"),
                default_commit: "1".repeat(64),
                parent_publication_id: String::new(),
                objects: vec![
                    keep_obj.clone(),
                    del_obj.clone(),
                    head_v1.clone(),
                    refs_v1.clone(),
                ],
            },
        )
        .await
        .unwrap();
    mark_objects_present(
        &db,
        &parent.publication_id,
        placement_id,
        &parent.objects,
        10,
    )
    .await;
    let parent_committed = service
        .commit_registry_publication(
            Some(&auth),
            pb::CommitRegistryPublicationRequest {
                publication_id: parent.publication_id.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(parent_committed.state, "ready");

    // 2. Construct delta v2: keep keep_obj + head_v1, delete del_obj, add new_obj, update info/refs.
    let new_obj = object_input("objects/cc/new", b"new-payload", "immutable");
    let refs_v2 = object_input(
        "info/refs",
        format!("{commit_v2}\trefs/heads/stable\n").as_bytes(),
        "mutable_pointer",
    );
    let full_v2 = vec![
        keep_obj.clone(),
        head_v1.clone(),
        new_obj.clone(),
        refs_v2.clone(),
    ];
    let expected_digest = canonical_registry_publication_manifest_digest(&full_v2).unwrap();

    // Fail-closed: unauthorized caller rejected.
    assert!(matches!(
        service
            .begin_delta_registry_publication(
                None,
                pb::BeginDeltaRegistryPublicationRequest {
                    registry: "delta-e2e/main".into(),
                    generation: "gen-2".into(),
                    refs_digest: sha256_hex(b"refs-v2"),
                    default_commit: commit_v2.clone(),
                    parent_publication_id: parent.publication_id.clone(),
                    idempotency_key: "gen-2".into(),
                    expected_inventory_digest: expected_digest.clone(),
                    added_or_updated_objects: vec![new_obj.clone(), refs_v2.clone()],
                    removed_paths: vec![del_obj.path.clone()],
                },
            )
            .await,
        Err(RpcError::Unauthenticated(_))
    ));

    // Fail-closed: tampered expected_inventory_digest rejected with FailedPrecondition.
    let tampered_err = service
        .begin_delta_registry_publication(
            Some(&auth),
            pb::BeginDeltaRegistryPublicationRequest {
                registry: "delta-e2e/main".into(),
                generation: "gen-tampered".into(),
                refs_digest: sha256_hex(b"refs-v2"),
                default_commit: commit_v2.clone(),
                parent_publication_id: parent.publication_id.clone(),
                idempotency_key: "gen-tampered".into(),
                expected_inventory_digest: "0".repeat(64),
                added_or_updated_objects: vec![new_obj.clone(), refs_v2.clone()],
                removed_paths: vec![del_obj.path.clone()],
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(tampered_err, RpcError::FailedPrecondition(_)));

    // Fail-closed: overlapping path in added_or_updated_objects & removed_paths rejected.
    let overlap_err = service
        .begin_delta_registry_publication(
            Some(&auth),
            pb::BeginDeltaRegistryPublicationRequest {
                registry: "delta-e2e/main".into(),
                generation: "gen-overlap".into(),
                refs_digest: sha256_hex(b"refs-v2"),
                default_commit: commit_v2.clone(),
                parent_publication_id: parent.publication_id.clone(),
                idempotency_key: "gen-overlap".into(),
                expected_inventory_digest: expected_digest.clone(),
                added_or_updated_objects: vec![new_obj.clone(), refs_v2.clone()],
                removed_paths: vec![new_obj.path.clone()],
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(overlap_err, RpcError::InvalidArgument(_)));

    // 3. Valid delta publication succeeds, returning O(changed-objects) response.
    let delta_req = pb::BeginDeltaRegistryPublicationRequest {
        registry: "delta-e2e/main".into(),
        generation: "gen-2".into(),
        refs_digest: sha256_hex(b"refs-v2"),
        default_commit: commit_v2.clone(),
        parent_publication_id: parent.publication_id.clone(),
        idempotency_key: "gen-2".into(),
        expected_inventory_digest: expected_digest.clone(),
        added_or_updated_objects: vec![new_obj.clone(), refs_v2.clone()],
        removed_paths: vec![del_obj.path.clone()],
    };
    let delta_resp = service
        .begin_delta_registry_publication(Some(&auth), delta_req.clone())
        .await
        .unwrap();
    let delta_pub = delta_resp.publication.as_ref().unwrap();
    assert_eq!(delta_pub.manifest_digest, expected_digest);
    assert!(
        delta_pub.objects.is_empty(),
        "response must stay O(changed-objects)"
    );
    assert_eq!(delta_resp.reused_object_count, 2);
    assert_eq!(delta_resp.total_object_count, 4);
    assert_eq!(delta_resp.upload_objects.len(), 2);
    assert_eq!(delta_resp.upload_objects[0].path, "objects/cc/new");
    assert!(!delta_resp.upload_objects[0].verified);
    assert_eq!(delta_resp.upload_objects[1].path, "info/refs");
    assert!(!delta_resp.upload_objects[1].verified);

    // 4. Idempotent retry returns the exact same publication cleanly.
    let retry_resp = service
        .begin_delta_registry_publication(Some(&auth), delta_req)
        .await
        .unwrap();
    assert_eq!(
        retry_resp.publication.as_ref().unwrap().publication_id,
        delta_pub.publication_id
    );
    assert_eq!(retry_resp.reused_object_count, 2);
    assert_eq!(retry_resp.total_object_count, 4);

    // 5. Upload ONLY the 2 delta objects (skipping cloned objects), then commit!
    mark_objects_present(
        &db,
        &delta_pub.publication_id,
        placement_id,
        &delta_resp.upload_objects,
        20,
    )
    .await;
    let committed = service
        .commit_registry_publication(
            Some(&auth),
            pb::CommitRegistryPublicationRequest {
                publication_id: delta_pub.publication_id.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(committed.state, "ready");
    assert_eq!(committed.manifest_digest, expected_digest);
    assert_eq!(committed.objects.len(), 4);
    assert!(committed.objects.iter().all(|o| o.verified));
}

#[tokio::test]
async fn large_parent_small_delta_converges_index_synchronously_in_hybrid_mode() {
    let reindex_calls = Arc::new(AtomicUsize::new(0));
    let commit_v2 = "9".repeat(64);
    let (service, db, _lease, auth) =
        injected_service_with_reindexer(Arc::new(RecordingCommitReindexer {
            commit: commit_v2.clone(),
            calls: Arc::clone(&reindex_calls),
        }))
        .await;
    let service = service.with_hybrid_delivery();
    let (registry_id, placement_id) =
        seed_registry_with_ready_placement(&db, "delta-scale", "main").await;

    // Seed a 2,000-object committed parent publication directly in DB.
    let mut parent_objects = Vec::with_capacity(2_000);
    let head = object_input("HEAD", b"ref: refs/heads/stable\n", "mutable_pointer");
    let refs_v1 = object_input(
        "info/refs",
        format!("{}\trefs/heads/stable\n", "1".repeat(64)).as_bytes(),
        "mutable_pointer",
    );
    parent_objects.push(head.clone());
    parent_objects.push(refs_v1.clone());
    for i in 0..1_998 {
        let path = format!("objects/{:02x}/blob-{i:04}", i % 256);
        let body = format!("immutable-payload-{i}");
        parent_objects.push(object_input(&path, body.as_bytes(), "immutable"));
    }

    let parent_id = "pubscaleparent000000000000000001";
    let parent_digest = canonical_registry_publication_manifest_digest(&parent_objects).unwrap();
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: parent_id.into(),
        registry_id,
        generation: "gen-scale-1".into(),
        manifest_digest: parent_digest,
        refs_digest: sha256_hex(b"scale-refs-1"),
        default_commit: Some("1".repeat(64)),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    let manifest_rows: Vec<_> = parent_objects
        .iter()
        .map(|o| aos_hub_db::db::RegistryPublicationManifestObject {
            object_key: o.path.clone(),
            expected_hash: o.sha256.clone(),
            expected_size: o.byte_size,
            object_kind: o.kind.clone(),
        })
        .collect();
    for chunk in manifest_rows.chunks(aos_hub_db::db::MAX_REGISTRY_MANIFEST_ADMISSION_BATCH) {
        db.admit_registry_publication_manifest_objects(registry_id, parent_id, chunk)
            .await
            .unwrap();
    }
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: parent_id.into(),
        placement_id,
        required: true,
        state: "preparing".into(),
        observed_at: 10,
    })
    .await
    .unwrap();
    let parent_uploaded = db
        .registry_publication_upload_objects(parent_id)
        .await
        .unwrap();
    for obj in &parent_uploaded {
        let etag = format!("etag-{}", obj.surface_object_id);
        db.record_registry_publication_object_presence(
            parent_id,
            obj.surface_object_id,
            placement_id,
            &obj.expected_hash,
            obj.expected_size,
            Some(etag.as_str()),
            11,
        )
        .await
        .unwrap();
    }
    db.advance_registry_publication_fenced(parent_id, "preparing", "writing_pointers", 12, None)
        .await
        .unwrap();
    let placement_row = db.surface_placement(placement_id).await.unwrap().unwrap();
    let wm = placement_row.watermark_resource_version.unwrap();
    let placement_row = db
        .begin_registry_pointer_advance(
            parent_id,
            placement_id,
            placement_row.resource_version,
            wm,
            13,
        )
        .await
        .unwrap();
    db.promote_registry_publication_mutable_objects(parent_id)
        .await
        .unwrap();
    db.finalize_registry_pointer_advance(
        parent_id,
        placement_id,
        placement_row.resource_version,
        placement_row.watermark_resource_version.unwrap(),
        14,
    )
    .await
    .unwrap();
    db.advance_registry_publication_fenced(parent_id, "writing_pointers", "ready", 15, None)
        .await
        .unwrap();
    let head_version = db
        .registry_publication_state(registry_id)
        .await
        .unwrap()
        .map(|state| state.resource_version);
    db.set_current_registry_publication(registry_id, parent_id, head_version)
        .await
        .unwrap();

    // Publish a small 10-object delta on top of the 2,000-object parent:
    // 8 new immutable objects + 1 updated pointer (info/refs) + 1 removed immutable object.
    let removed_path = parent_objects[2].path.clone();
    let refs_v2 = object_input(
        "info/refs",
        format!("{commit_v2}\trefs/heads/stable\n").as_bytes(),
        "mutable_pointer",
    );
    let mut added_or_updated = vec![refs_v2.clone()];
    for i in 0..8 {
        added_or_updated.push(object_input(
            &format!("objects/fe/delta-new-{i}"),
            format!("delta-body-{i}").as_bytes(),
            "immutable",
        ));
    }
    let mut full_v2 = vec![head.clone()];
    full_v2.extend(parent_objects[3..].iter().cloned());
    full_v2.extend(added_or_updated.iter().cloned());
    let expected_digest = canonical_registry_publication_manifest_digest(&full_v2).unwrap();

    let delta_resp = service
        .begin_delta_registry_publication(
            Some(&auth),
            pb::BeginDeltaRegistryPublicationRequest {
                registry: "delta-scale/main".into(),
                generation: "gen-scale-2".into(),
                refs_digest: sha256_hex(b"scale-refs-2"),
                default_commit: commit_v2.clone(),
                parent_publication_id: parent_id.into(),
                idempotency_key: "gen-scale-2".into(),
                expected_inventory_digest: expected_digest,
                added_or_updated_objects: added_or_updated,
                removed_paths: vec![removed_path],
            },
        )
        .await
        .unwrap();

    let delta_pub = delta_resp.publication.as_ref().unwrap();
    assert_eq!(delta_resp.reused_object_count, 1_998);
    assert_eq!(delta_resp.total_object_count, 2_007);
    assert_eq!(delta_resp.upload_objects.len(), 9);
    assert_eq!(
        db.registry_publication_changed_object_count(&delta_pub.publication_id)
            .await
            .unwrap(),
        10 // 8 added + 1 updated + 1 removed = 10 <= INLINE_INDEX_MAX_OBJECTS (500)!
    );

    // Upload ONLY the 9 delta objects, then commit -> index converges synchronously!
    mark_objects_present(
        &db,
        &delta_pub.publication_id,
        placement_id,
        &delta_resp.upload_objects,
        25,
    )
    .await;
    let committed = service
        .commit_registry_publication(
            Some(&auth),
            pb::CommitRegistryPublicationRequest {
                publication_id: delta_pub.publication_id.clone(),
            },
        )
        .await
        .unwrap();
    assert_eq!(committed.state, "ready");
    assert_eq!(
        reindex_calls.load(Ordering::SeqCst),
        1,
        "small delta on 2,000-object parent must converge index synchronously"
    );

    let status = service
        .get_registry_index_status(
            Some(&auth),
            pb::GetRegistryIndexStatusRequest {
                registry: "delta-scale/main".into(),
                publication_id: delta_pub.publication_id.clone(),
            },
        )
        .await
        .unwrap();
    let job = status.latest_job.expect("durable index job must exist");
    assert_eq!(job.state, "succeeded");
    assert_eq!(job.target_commit_oid, commit_v2);
}

#[tokio::test]
async fn connect_router_dispatches_begin_delta_registry_publication() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (service, db, _lease, auth) =
        injected_service_with_reindexer(Arc::new(RecordingCommitReindexer {
            commit: "3".repeat(64),
            calls: Arc::new(AtomicUsize::new(0)),
        }))
        .await;
    let (_registry_id, placement_id) =
        seed_registry_with_ready_placement(&db, "delta-http", "main").await;

    let head = object_input("HEAD", b"ref: refs/heads/stable\n", "mutable_pointer");
    let keep = object_input("objects/aa/keep", b"keep", "immutable");
    let parent = service
        .begin_registry_publication(
            Some(&auth),
            pb::BeginRegistryPublicationRequest {
                registry: "delta-http/main".into(),
                generation: "gen-http-1".into(),
                refs_digest: sha256_hex(b"refs-1"),
                default_commit: "1".repeat(64),
                parent_publication_id: String::new(),
                objects: vec![head.clone(), keep.clone()],
            },
        )
        .await
        .unwrap();
    mark_objects_present(
        &db,
        &parent.publication_id,
        placement_id,
        &parent.objects,
        10,
    )
    .await;
    service
        .commit_registry_publication(
            Some(&auth),
            pb::CommitRegistryPublicationRequest {
                publication_id: parent.publication_id.clone(),
            },
        )
        .await
        .unwrap();

    let added = object_input("objects/bb/added", b"added", "immutable");
    let expected_digest =
        canonical_registry_publication_manifest_digest(&[head, keep, added.clone()]).unwrap();
    let req_body = serde_json::to_vec(&pb::BeginDeltaRegistryPublicationRequest {
        registry: "delta-http/main".into(),
        generation: "gen-http-2".into(),
        refs_digest: sha256_hex(b"refs-2"),
        default_commit: "3".repeat(64),
        parent_publication_id: parent.publication_id,
        idempotency_key: "gen-http-2".into(),
        expected_inventory_digest: expected_digest,
        added_or_updated_objects: vec![added],
        removed_paths: Vec::new(),
    })
    .unwrap();

    let app = crate::connect::rpc_router(Arc::new(service));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let raw_request = format!(
        "POST /aos.hub.v1.PublishService/BeginDeltaRegistryPublication HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Content-Type: application/json\r\n\
         Connect-Protocol-Version: 1\r\n\
         Authorization: {auth}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        req_body.len()
    );
    stream.write_all(raw_request.as_bytes()).await.unwrap();
    stream.write_all(&req_body).await.unwrap();
    let mut raw_response = Vec::new();
    stream.read_to_end(&mut raw_response).await.unwrap();
    server.abort();

    let response_text = String::from_utf8(raw_response).unwrap();
    let (headers, body) = response_text
        .split_once("\r\n\r\n")
        .expect("valid HTTP response");
    assert!(
        headers.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK, got: {headers}\n{body}"
    );
    let decoded: pb::BeginDeltaRegistryPublicationResponse = serde_json::from_str(body).unwrap();
    assert_eq!(decoded.reused_object_count, 2);
    assert_eq!(decoded.total_object_count, 3);
    assert_eq!(decoded.upload_objects.len(), 1);
    assert_eq!(decoded.upload_objects[0].path, "objects/bb/added");
}

#[tokio::test]
async fn delta_publication_retry_rejects_altered_delta_conflicting_generation_and_unsealed_session()
{
    let (service, db, _lease, auth) =
        injected_service_with_reindexer(Arc::new(RecordingCommitReindexer {
            commit: "4".repeat(64),
            calls: Arc::new(AtomicUsize::new(0)),
        }))
        .await;
    let (_registry_id, placement_id) =
        seed_registry_with_ready_placement(&db, "delta-retry", "main").await;

    let head = object_input("HEAD", b"ref: refs/heads/stable\n", "mutable_pointer");
    let keep = object_input("objects/aa/keep", b"keep-bytes", "immutable");
    let removable = object_input("objects/bb/remove", b"remove-bytes", "immutable");
    let parent = service
        .begin_registry_publication(
            Some(&auth),
            pb::BeginRegistryPublicationRequest {
                registry: "delta-retry/main".into(),
                generation: "gen-1".into(),
                refs_digest: sha256_hex(b"refs-1"),
                default_commit: "1".repeat(64),
                parent_publication_id: String::new(),
                objects: vec![head.clone(), keep.clone(), removable.clone()],
            },
        )
        .await
        .unwrap();
    mark_objects_present(
        &db,
        &parent.publication_id,
        placement_id,
        &parent.objects,
        10,
    )
    .await;
    service
        .commit_registry_publication(
            Some(&auth),
            pb::CommitRegistryPublicationRequest {
                publication_id: parent.publication_id.clone(),
            },
        )
        .await
        .unwrap();

    let added = object_input("objects/cc/added", b"added-bytes", "immutable");
    let expected_digest = canonical_registry_publication_manifest_digest(&[
        head.clone(),
        keep.clone(),
        added.clone(),
    ])
    .unwrap();
    let valid_req = pb::BeginDeltaRegistryPublicationRequest {
        registry: "delta-retry/main".into(),
        generation: "gen-delta-2".into(),
        refs_digest: sha256_hex(b"refs-2"),
        default_commit: "4".repeat(64),
        parent_publication_id: parent.publication_id.clone(),
        idempotency_key: "gen-delta-2".into(),
        expected_inventory_digest: expected_digest.clone(),
        added_or_updated_objects: vec![added.clone()],
        removed_paths: vec![removable.path.clone()],
    };
    let created = service
        .begin_delta_registry_publication(Some(&auth), valid_req.clone())
        .await
        .unwrap();
    let created_id = created.publication.as_ref().unwrap().publication_id.clone();

    // 1. Retry with same (generation, expected_inventory_digest, parent) but altered
    // added_or_updated_objects or altered removed_paths must fail closed.
    let mut altered_added = valid_req.clone();
    altered_added.added_or_updated_objects = vec![object_input(
        "objects/cc/sneaky",
        b"sneaky-bytes",
        "immutable",
    )];
    assert!(matches!(
        service
            .begin_delta_registry_publication(Some(&auth), altered_added)
            .await,
        Err(RpcError::FailedPrecondition(_))
    ));

    let mut altered_removed = valid_req.clone();
    altered_removed.removed_paths = Vec::new();
    assert!(matches!(
        service
            .begin_delta_registry_publication(Some(&auth), altered_removed)
            .await,
        Err(RpcError::FailedPrecondition(_))
    ));

    // 2. Retry with same generation but different digest or parent fails closed.
    let mut diff_digest = valid_req.clone();
    diff_digest.expected_inventory_digest = "e".repeat(64);
    assert!(matches!(
        service
            .begin_delta_registry_publication(Some(&auth), diff_digest)
            .await,
        Err(RpcError::FailedPrecondition(_))
    ));

    let mut diff_parent = valid_req.clone();
    diff_parent.parent_publication_id = "pub-wrong-parent".into();
    assert!(matches!(
        service
            .begin_delta_registry_publication(Some(&auth), diff_parent)
            .await,
        Err(RpcError::FailedPrecondition(_))
    ));

    // Exact retry still succeeds cleanly and returns the same publication.
    let exact_retry = service
        .begin_delta_registry_publication(Some(&auth), valid_req)
        .await
        .unwrap();
    assert_eq!(
        exact_retry.publication.as_ref().unwrap().publication_id,
        created_id
    );

    // 3. BeginDeltaRegistryPublication against an unsealed (`accepting`) chunked
    // manifest session for the same `(registry_id, generation)` fails closed.
    let chunked_added = object_input("objects/dd/chunked", b"chunked-bytes", "immutable");
    let chunked_digest = canonical_registry_publication_manifest_digest(&[
        head,
        keep,
        removable,
        chunked_added.clone(),
    ])
    .unwrap();
    service
        .begin_registry_publication_manifest(
            Some(&auth),
            pb::BeginRegistryPublicationManifestRequest {
                registry: "delta-retry/main".into(),
                generation: "gen-chunked-open".into(),
                refs_digest: sha256_hex(b"refs-chunked"),
                default_commit: "5".repeat(64),
                parent_publication_id: parent.publication_id.clone(),
                manifest_digest: chunked_digest.clone(),
                object_count: 4,
            },
        )
        .await
        .unwrap();
    let against_open_chunked = service
        .begin_delta_registry_publication(
            Some(&auth),
            pb::BeginDeltaRegistryPublicationRequest {
                registry: "delta-retry/main".into(),
                generation: "gen-chunked-open".into(),
                refs_digest: sha256_hex(b"refs-chunked"),
                default_commit: "5".repeat(64),
                parent_publication_id: parent.publication_id,
                idempotency_key: "gen-chunked-open".into(),
                expected_inventory_digest: chunked_digest,
                added_or_updated_objects: vec![chunked_added],
                removed_paths: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        against_open_chunked,
        RpcError::FailedPrecondition(_)
    ));
}
