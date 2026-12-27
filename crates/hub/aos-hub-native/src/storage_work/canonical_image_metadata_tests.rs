//! End-to-end hybrid storage-work tests for canonical release-surface OS image
//! metadata projection (`InspectCanonicalImageMetadata`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use aos_hub_db::db::{
    Database, NewRegistryPublication, NewSurfacePlacementSpec, RegistryPublicationManifestObject,
    SetRegistryPublicationPlacement, SurfaceTarget,
};
use aos_hub_db::storage_work::{
    MAX_CANONICAL_IMAGE_METADATA_BYTES, MAX_METADATA_BYTES, MAX_RESULT_BYTES,
    ProjectedCanonicalImageArtifactFact, ProjectedCanonicalImageDiskMetadata,
    ProjectedCanonicalImageMetadata, STORAGE_WORK_SIGNATURE_HEADER, StorageMetadataDocument,
    StorageMetadataObject, StorageObjectIdentity, StorageWorkKey, StorageWorkOperation,
    StorageWorkOutcome, StorageWorkPlan, StorageWorkResult, paged_metadata_result,
    project_canonical_image_metadata,
};
use aos_hub_service::fetch::SurfaceProvider as _;
use aos_registry_format::manifest::{
    canonical_release_image_metadata_object_key, canonical_release_image_object_key,
};
use aos_registry_format::object::{self, ObjectKind, Oid, TreeEntry};
use aos_registry_format::sshsig;
use aos_registry_format::tag::render_tag_payload;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use sha2::{Digest as _, Sha256};

use super::{HybridSurfaceProvider, RemoteStorageWorkClient, validate_result};

const WORK_KEY: &[u8] = b"hybrid-canonical-image-meta-test-key-32b";
const RELEASE_VERSION: &str = "2026.9.0-dev.20260929.1";

#[derive(Default)]
struct HybridFixtureSurface {
    objects: BTreeMap<String, Vec<u8>>,
    etags: BTreeMap<String, String>,
    loose_by_oid: BTreeMap<String, (ObjectKind, Vec<u8>)>,
}

impl HybridFixtureSurface {
    fn insert(&mut self, path: &str, bytes: Vec<u8>) {
        let sha = hex::encode(Sha256::digest(&bytes));
        self.etags
            .insert(path.to_owned(), format!("\"etag-{sha}\""));
        self.objects.insert(path.to_owned(), bytes);
    }

    fn git_object(&mut self, kind: ObjectKind, body: &[u8]) -> Oid {
        let oid = object::hash_object(kind, body);
        let loose = object::encode_loose(kind, body).unwrap();
        self.insert(&oid.loose_path(), loose);
        self.loose_by_oid
            .insert(oid.to_hex(), (kind, body.to_vec()));
        oid
    }

    fn tree(&mut self, entries: &[(&str, &str, Oid)]) -> Oid {
        let entries = entries
            .iter()
            .map(|(mode, name, oid)| TreeEntry {
                mode: (*mode).into(),
                name: (*name).into(),
                oid: *oid,
            })
            .collect::<Vec<_>>();
        self.git_object(ObjectKind::Tree, &object::encode_tree(&entries))
    }

    fn build_release(&mut self, key: &SigningKey, extra_metadata_padding: usize) -> (Oid, String) {
        let registry = self.git_object(ObjectKind::Blob, b"[registry]\nname = \"Hybrid\"\n");
        let package = r#"[package]
name = "hello"
description = "Regular package"
license = "MIT"
maintainer = "aos"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-hello"
closure_size = 1
source_drv = ""
source_nar_hash = ""
"#;
        let package_blob = self.git_object(ObjectKind::Blob, package.as_bytes());
        let bucket = self.tree(&[("100644", "hello.toml", package_blob)]);
        let packages = self.tree(&[("40000", "00", bucket)]);
        let root = self.tree(&[
            ("40000", "packages", packages),
            ("100644", "registry.toml", registry),
        ]);
        let headers = format!(
            "tree {root}\nauthor Release <release@example.org> 100 +0000\ncommitter Release <release@example.org> 100 +0000\n"
        );
        let payload = format!("{headers}\nHybrid canonical release\n");
        let armor = sshsig::sign_armored(payload.as_bytes(), key);
        let signature = armor.trim_end().replace('\n', "\n ");
        let commit = self.git_object(
            ObjectKind::Commit,
            format!("{headers}gpgsig-sha256 {signature}\n\nHybrid canonical release\n").as_bytes(),
        );

        let tag_body =
            render_tag_payload(RELEASE_VERSION, &commit.to_hex(), "commit", "Release", 100)
                .unwrap();
        let tag_armor = sshsig::sign_armored(tag_body.as_bytes(), key);
        let tag = self.git_object(ObjectKind::Tag, format!("{tag_body}{tag_armor}").as_bytes());

        let chan_body = render_tag_payload("edge", &tag.to_hex(), "tag", "Release", 100).unwrap();
        let chan_armor = sshsig::sign_armored(chan_body.as_bytes(), key);
        let chan_bytes = format!("{chan_body}{chan_armor}").into_bytes();
        for bucket_idx in 0..=255 {
            self.insert(
                &format!("channels/edge/{bucket_idx:02x}"),
                chan_bytes.clone(),
            );
        }

        let refs = format!("{commit}\trefs/heads/edge\n{tag}\trefs/tags/{RELEASE_VERSION}\n");
        let refs_digest = hex::encode(Sha256::digest(refs.as_bytes()));
        self.insert("info/refs", refs.into_bytes());
        self.insert("HEAD", b"ref: refs/heads/edge\n".to_vec());

        // Publish canonical release-surface OS images with a large (> 512 KiB)
        // `aos.image.metadata/v2` document exceeding MAX_METADATA_BYTES (128 KiB)
        // and MAX_RESULT_BYTES (256 KiB).
        let logical_bytes = b"logical-disk-server-x86_64-linux".to_vec();
        let logical_sha = format!("sha256:{}", hex::encode(Sha256::digest(&logical_bytes)));

        let mut format_entries = Vec::new();
        for (id, filename, payload) in [
            ("raw", "aos.raw.zst", b"hybrid-raw-bytes".as_slice()),
            ("qcow2", "aos.qcow2", b"hybrid-qcow2-bytes".as_slice()),
            ("vmdk", "aos.vmdk", b"hybrid-vmdk-bytes".as_slice()),
            ("vhd", "aos.vhd", b"hybrid-vhd-bytes".as_slice()),
        ] {
            let key = canonical_release_image_object_key(
                "edge",
                RELEASE_VERSION,
                "server",
                "x86_64-linux",
                id,
            )
            .unwrap();
            let sha = format!("sha256:{}", hex::encode(Sha256::digest(payload)));
            format_entries.push(serde_json::json!({
                "id": id,
                "path": filename,
                "size_bytes": payload.len() as u64,
                "sha256": sha,
            }));
            self.insert(&key, payload.to_vec());
        }

        let metadata_json = serde_json::json!({
            "schema_version": "aos.image.metadata/v2",
            "version": RELEASE_VERSION,
            "release_id": RELEASE_VERSION,
            "platform": "x86_64-linux",
            "system_variant": "server",
            "capabilities": {
                "large_embedded_payload": "p".repeat(extra_metadata_padding),
            },
            "disk": {
                "logical": {
                    "id": "logical-disk",
                    "path": "image.logical.raw",
                    "size_bytes": logical_bytes.len() as u64,
                    "sha256": logical_sha,
                }
            },
            "formats": format_entries,
        });
        let metadata_bytes = serde_json::to_vec(&metadata_json).unwrap();
        let meta_key = canonical_release_image_metadata_object_key(
            "edge",
            RELEASE_VERSION,
            "server",
            "x86_64-linux",
        )
        .unwrap();
        self.insert(&meta_key, metadata_bytes);

        (commit, refs_digest)
    }
}

async fn commit_publication(
    db: &Database,
    registry_id: i64,
    placement_id: i64,
    publication_id: &str,
    default_commit: &str,
    refs_digest: &str,
    surface: &HybridFixtureSurface,
) {
    let now = aos_hub_model::clock::now_unix_secs();
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: publication_id.into(),
        registry_id,
        generation: "gen-hybrid-1".into(),
        default_commit: Some(default_commit.into()),
        refs_digest: refs_digest.into(),
        manifest_digest: hex::encode(Sha256::digest(publication_id.as_bytes())),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: publication_id.into(),
        placement_id,
        required: true,
        state: "preparing".into(),
        observed_at: now,
    })
    .await
    .unwrap();

    let manifest_objects = surface
        .objects
        .iter()
        .map(|(key, bytes)| {
            let kind = if aos_registry_format::keymap::is_mutable_path(key) {
                "mutable_pointer"
            } else {
                "immutable"
            };
            RegistryPublicationManifestObject {
                object_key: key.clone(),
                expected_hash: hex::encode(Sha256::digest(bytes)),
                expected_size: bytes.len() as i64,
                object_kind: kind.into(),
            }
        })
        .collect::<Vec<_>>();
    for chunk in manifest_objects.chunks(256) {
        db.admit_registry_publication_manifest_objects(registry_id, publication_id, chunk)
            .await
            .unwrap();
    }
    for object in &manifest_objects {
        let surface_obj = db
            .surface_object_named(SurfaceTarget::Registry(registry_id), &object.object_key)
            .await
            .unwrap()
            .unwrap();
        let etag = surface.etags.get(&object.object_key).unwrap();
        db.record_registry_publication_object_presence(
            publication_id,
            surface_obj.id,
            placement_id,
            &object.expected_hash,
            object.expected_size,
            Some(etag.as_str()),
            now,
        )
        .await
        .unwrap();
    }
    db.advance_registry_publication_fenced(
        publication_id,
        "preparing",
        "writing_pointers",
        now + 1,
        None,
    )
    .await
    .unwrap();
    let placement_row = db.surface_placement(placement_id).await.unwrap().unwrap();
    let wm = placement_row.watermark_resource_version.unwrap();
    let placement_row = db
        .begin_registry_pointer_advance(
            publication_id,
            placement_id,
            placement_row.resource_version,
            wm,
            now + 2,
        )
        .await
        .unwrap();
    db.promote_registry_publication_mutable_objects(publication_id)
        .await
        .unwrap();
    db.finalize_registry_pointer_advance(
        publication_id,
        placement_id,
        placement_row.resource_version,
        placement_row.watermark_resource_version.unwrap(),
        now + 3,
    )
    .await
    .unwrap();
    db.advance_registry_publication_fenced(
        publication_id,
        "writing_pointers",
        "ready",
        now + 4,
        None,
    )
    .await
    .unwrap();
    let head_version = db
        .registry_publication_state(registry_id)
        .await
        .unwrap()
        .map(|state| state.resource_version);
    db.set_current_registry_publication(registry_id, publication_id, head_version)
        .await
        .unwrap();
}

#[derive(Default)]
struct WorkerMetrics {
    inspect_canonical_meta_calls: AtomicUsize,
    inspect_metadata_for_image_calls: AtomicUsize,
    last_canonical_meta_response_bytes: AtomicUsize,
    last_canonical_meta_source_bytes: AtomicUsize,
}

async fn spawn_hybrid_worker(
    surface: Arc<RwLock<HybridFixtureSurface>>,
) -> (
    std::net::SocketAddr,
    Arc<WorkerMetrics>,
    tokio::task::JoinHandle<()>,
) {
    let metrics = Arc::new(WorkerMetrics::default());
    let server_metrics = Arc::clone(&metrics);
    let app = axum::Router::new().route(
        "/",
        axum::routing::post(move |headers: HeaderMap, body: Bytes| {
            let surface = Arc::clone(&surface);
            let metrics = Arc::clone(&server_metrics);
            async move {
                let key = StorageWorkKey::new(WORK_KEY).unwrap();
                let plan = key
                    .verify_plan(
                        headers
                            .get(STORAGE_WORK_SIGNATURE_HEADER)
                            .unwrap()
                            .to_str()
                            .unwrap(),
                        &body,
                        "deploy-hybrid-img",
                        aos_hub_model::clock::now_unix_secs(),
                    )
                    .unwrap();

                let store = surface.read().unwrap();
                let result = match &plan.operation {
                    StorageWorkOperation::Head { path } => {
                        let outcome = match store.objects.get(path) {
                            None => StorageWorkOutcome::NotFound,
                            Some(bytes) => StorageWorkOutcome::Head {
                                guarded_source: None,
                                guard_incarnation: None,
                                object: StorageObjectIdentity {
                                    key: plan.object_key(path).unwrap(),
                                    size: bytes.len() as u64,
                                    etag: store.etags.get(path).unwrap().clone(),
                                    provider_version: None,
                                },
                            },
                        };
                        StorageWorkResult {
                            plan_id: plan.plan_id.clone(),
                            placement_id: plan.placement_id,
                            placement_resource_version: plan.placement_resource_version,
                            binding_id: plan.binding_id,
                            binding_resource_version: plan.binding_resource_version,
                            source_bytes: 0,
                            versioned_sources: Vec::new(),
                            outcome,
                        }
                    }
                    StorageWorkOperation::InspectMetadata { path } => {
                        if path.ends_with("/metadata") {
                            metrics
                                .inspect_metadata_for_image_calls
                                .fetch_add(1, Ordering::SeqCst);
                        }
                        let (outcome, source_bytes) = match store.objects.get(path) {
                            None => (StorageWorkOutcome::NotFound, 0),
                            Some(bytes) if bytes.len() > MAX_METADATA_BYTES => {
                                // Mirrors real Worker enforcement of MAX_METADATA_BYTES (128 KiB).
                                return (
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    b"storage work failed".to_vec(),
                                );
                            }
                            Some(bytes) => (
                                StorageWorkOutcome::Metadata {
                                    source: StorageObjectIdentity {
                                        key: plan.object_key(path).unwrap(),
                                        size: bytes.len() as u64,
                                        etag: store.etags.get(path).unwrap().clone(),
                                        provider_version: None,
                                    },
                                    content_base64: base64::engine::general_purpose::STANDARD
                                        .encode(bytes),
                                },
                                bytes.len() as u64,
                            ),
                        };
                        StorageWorkResult {
                            plan_id: plan.plan_id.clone(),
                            placement_id: plan.placement_id,
                            placement_resource_version: plan.placement_resource_version,
                            binding_id: plan.binding_id,
                            binding_resource_version: plan.binding_resource_version,
                            source_bytes,
                            versioned_sources: Vec::new(),
                            outcome,
                        }
                    }
                    StorageWorkOperation::InspectMetadataObjects { paths, cursor } => {
                        let mut observations = Vec::with_capacity(paths.len() - *cursor);
                        for path in &paths[*cursor..] {
                            let document = match store.objects.get(path) {
                                None => None,
                                Some(bytes) if bytes.len() > MAX_METADATA_BYTES => {
                                    return (
                                        StatusCode::SERVICE_UNAVAILABLE,
                                        b"storage work failed".to_vec(),
                                    );
                                }
                                Some(bytes) => Some(StorageMetadataDocument {
                                    source: StorageObjectIdentity {
                                        key: plan.object_key(path).unwrap(),
                                        size: bytes.len() as u64,
                                        etag: store.etags.get(path).unwrap().clone(),
                                        provider_version: None,
                                    },
                                    content_base64: base64::engine::general_purpose::STANDARD
                                        .encode(bytes),
                                }),
                            };
                            observations.push(StorageMetadataObject {
                                path: path.clone(),
                                document,
                            });
                        }
                        paged_metadata_result(&plan, observations).unwrap()
                    }
                    StorageWorkOperation::InspectCanonicalImageMetadata { path } => {
                        metrics
                            .inspect_canonical_meta_calls
                            .fetch_add(1, Ordering::SeqCst);
                        let (outcome, source_bytes) = match store.objects.get(path) {
                            None => (StorageWorkOutcome::NotFound, 0),
                            Some(bytes) => {
                                if bytes.len() > MAX_CANONICAL_IMAGE_METADATA_BYTES {
                                    return (
                                        StatusCode::SERVICE_UNAVAILABLE,
                                        b"storage work failed".to_vec(),
                                    );
                                }
                                let Ok(metadata) = project_canonical_image_metadata(bytes) else {
                                    return (
                                        StatusCode::SERVICE_UNAVAILABLE,
                                        b"storage work failed".to_vec(),
                                    );
                                };
                                let sha256 = hex::encode(Sha256::digest(bytes));
                                let size = bytes.len() as u64;
                                (
                                    StorageWorkOutcome::CanonicalImageMetadata {
                                        source: StorageObjectIdentity {
                                            key: plan.object_key(path).unwrap(),
                                            size,
                                            etag: store.etags.get(path).unwrap().clone(),
                                            provider_version: None,
                                        },
                                        sha256,
                                        metadata,
                                    },
                                    size,
                                )
                            }
                        };
                        metrics
                            .last_canonical_meta_source_bytes
                            .store(source_bytes as usize, Ordering::SeqCst);
                        StorageWorkResult {
                            plan_id: plan.plan_id.clone(),
                            placement_id: plan.placement_id,
                            placement_resource_version: plan.placement_resource_version,
                            binding_id: plan.binding_id,
                            binding_resource_version: plan.binding_resource_version,
                            source_bytes,
                            versioned_sources: Vec::new(),
                            outcome,
                        }
                    }
                    StorageWorkOperation::InspectGitObject { oid } => {
                        let oid_val = Oid::from_hex(oid).unwrap();
                        let path = oid_val.loose_path();
                        let (outcome, source_bytes) = match store.loose_by_oid.get(oid) {
                            None => (StorageWorkOutcome::NotFound, 0),
                            Some((kind, content)) => {
                                let raw = store.objects.get(&path).unwrap();
                                (
                                    StorageWorkOutcome::GitObject {
                                        source: StorageObjectIdentity {
                                            key: plan.object_key(&path).unwrap(),
                                            size: raw.len() as u64,
                                            etag: store.etags.get(&path).unwrap().clone(),
                                            provider_version: None,
                                        },
                                        oid: oid.clone(),
                                        object_kind: kind.as_str().into(),
                                        content_base64: base64::engine::general_purpose::STANDARD
                                            .encode(content),
                                    },
                                    raw.len() as u64,
                                )
                            }
                        };
                        StorageWorkResult {
                            plan_id: plan.plan_id.clone(),
                            placement_id: plan.placement_id,
                            placement_resource_version: plan.placement_resource_version,
                            binding_id: plan.binding_id,
                            binding_resource_version: plan.binding_resource_version,
                            source_bytes,
                            versioned_sources: Vec::new(),
                            outcome,
                        }
                    }
                    StorageWorkOperation::InspectGitObjects { oids } => {
                        let mut objects = Vec::with_capacity(oids.len());
                        let mut total_bytes = 0_u64;
                        let mut missing = false;
                        for oid in oids {
                            let oid_val = Oid::from_hex(oid).unwrap();
                            let path = oid_val.loose_path();
                            let Some((kind, content)) = store.loose_by_oid.get(oid) else {
                                missing = true;
                                break;
                            };
                            let raw = store.objects.get(&path).unwrap();
                            total_bytes += raw.len() as u64;
                            objects.push(aos_hub_db::storage_work::StorageGitObjectProjection {
                                source: StorageObjectIdentity {
                                    key: plan.object_key(&path).unwrap(),
                                    size: raw.len() as u64,
                                    etag: store.etags.get(&path).unwrap().clone(),
                                    provider_version: None,
                                },
                                oid: oid.clone(),
                                object_kind: kind.as_str().into(),
                                content_base64: base64::engine::general_purpose::STANDARD
                                    .encode(content),
                            });
                        }
                        StorageWorkResult {
                            plan_id: plan.plan_id.clone(),
                            placement_id: plan.placement_id,
                            placement_resource_version: plan.placement_resource_version,
                            binding_id: plan.binding_id,
                            binding_resource_version: plan.binding_resource_version,
                            source_bytes: total_bytes,
                            versioned_sources: Vec::new(),
                            outcome: if missing {
                                StorageWorkOutcome::NotFound
                            } else {
                                StorageWorkOutcome::GitObjects { objects }
                            },
                        }
                    }
                    StorageWorkOperation::FilterGitTreeEntries { oid, names, cursor } => {
                        let oid_val = Oid::from_hex(oid).unwrap();
                        let path = oid_val.loose_path();
                        let (outcome, source_bytes) = match store.loose_by_oid.get(oid) {
                            None => (StorageWorkOutcome::NotFound, 0),
                            Some((_, content)) => {
                                let raw = store.objects.get(&path).unwrap();
                                let source = StorageObjectIdentity {
                                    key: plan.object_key(&path).unwrap(),
                                    size: raw.len() as u64,
                                    etag: store.etags.get(&path).unwrap().clone(),
                                    provider_version: None,
                                };
                                let commitment =
                                    aos_hub_db::tree_projection::guarded_source_commitment(
                                        &source, None,
                                    )
                                    .unwrap();
                                let page = aos_hub_db::tree_projection::project_tree(
                                    oid,
                                    content,
                                    names,
                                    cursor.as_ref(),
                                    &commitment,
                                )
                                .unwrap();
                                (
                                    StorageWorkOutcome::GitTreeEntries {
                                        guarded_source: None,
                                        source,
                                        page,
                                    },
                                    raw.len() as u64,
                                )
                            }
                        };
                        StorageWorkResult {
                            plan_id: plan.plan_id.clone(),
                            placement_id: plan.placement_id,
                            placement_resource_version: plan.placement_resource_version,
                            binding_id: plan.binding_id,
                            binding_resource_version: plan.binding_resource_version,
                            source_bytes,
                            versioned_sources: Vec::new(),
                            outcome,
                        }
                    }
                    other => panic!(
                        "unexpected storage work op in hybrid E2E test: {}",
                        other.kind()
                    ),
                };

                let encoded = serde_json::to_vec(&result).unwrap();
                if matches!(
                    plan.operation,
                    StorageWorkOperation::InspectCanonicalImageMetadata { .. }
                ) {
                    metrics
                        .last_canonical_meta_response_bytes
                        .store(encoded.len(), Ordering::SeqCst);
                }
                if encoded.len() > plan.operation.maximum_result_bytes() {
                    return (
                        StatusCode::PAYLOAD_TOO_LARGE,
                        b"storage work result exceeds its limit".to_vec(),
                    );
                }
                (StatusCode::OK, encoded)
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, metrics, handle)
}

#[test]
fn canonical_image_metadata_result_validation_enforces_4mib_source_and_projection_rules() {
    let path = "releases/edge/2026.9.0/images/server/x86_64-linux/metadata";
    let sha = "a".repeat(64);
    let plan = StorageWorkPlan {
        version: 1,
        plan_id: "c".repeat(32),
        operation_id: None,
        deployment_id: "deployment-1".into(),
        issued_at: 100,
        expires_at: 130,
        placement_id: 4,
        placement_resource_version: 2,
        binding_id: 3,
        binding_resource_version: 1,
        binding_kind: "deployment_r2".into(),
        binding_snapshot_revision: None,
        credential_references: Vec::new(),
        placement_prefix: "registry/".into(),
        operation: StorageWorkOperation::InspectCanonicalImageMetadata { path: path.into() },
    };
    let valid_metadata = ProjectedCanonicalImageMetadata {
        schema_version: "aos.image.metadata/v2".into(),
        version: "2026.9.0".into(),
        platform: "x86_64-linux".into(),
        system_variant: "server".into(),
        disk: ProjectedCanonicalImageDiskMetadata {
            logical: ProjectedCanonicalImageArtifactFact {
                id: "logical-disk".into(),
                path: "image.logical.raw".into(),
                size_bytes: 1024,
                sha256: format!("sha256:{sha}"),
            },
        },
        formats: vec![ProjectedCanonicalImageArtifactFact {
            id: "qcow2".into(),
            path: "aos.qcow2".into(),
            size_bytes: 512,
            sha256: format!("sha256:{sha}"),
        }],
    };
    let make_result = |size: u64, source_bytes: u64, digest: &str, key: &str| StorageWorkResult {
        plan_id: plan.plan_id.clone(),
        placement_id: plan.placement_id,
        placement_resource_version: plan.placement_resource_version,
        binding_id: plan.binding_id,
        binding_resource_version: plan.binding_resource_version,
        source_bytes,
        versioned_sources: Vec::new(),
        outcome: StorageWorkOutcome::CanonicalImageMetadata {
            source: StorageObjectIdentity {
                key: key.into(),
                size,
                etag: "\"strong-etag\"".into(),
                provider_version: None,
            },
            sha256: digest.into(),
            metadata: valid_metadata.clone(),
        },
    };

    // Accepts large >256 KiB and exact 4 MiB boundary source_bytes while result stays compact.
    let large = make_result(600 * 1024, 600 * 1024, &sha, &format!("registry/{path}"));
    assert!(validate_result(&plan, &large).is_ok());
    assert!(serde_json::to_vec(&large).unwrap().len() < MAX_RESULT_BYTES);

    let max_ok = make_result(
        MAX_CANONICAL_IMAGE_METADATA_BYTES as u64,
        MAX_CANONICAL_IMAGE_METADATA_BYTES as u64,
        &sha,
        &format!("registry/{path}"),
    );
    assert!(validate_result(&plan, &max_ok).is_ok());

    // Rejects >4 MiB, zero size, mismatched source_bytes, wrong key, malformed sha256.
    assert!(
        validate_result(
            &plan,
            &make_result(
                MAX_CANONICAL_IMAGE_METADATA_BYTES as u64 + 1,
                MAX_CANONICAL_IMAGE_METADATA_BYTES as u64 + 1,
                &sha,
                &format!("registry/{path}"),
            )
        )
        .is_err()
    );
    assert!(validate_result(&plan, &make_result(0, 0, &sha, &format!("registry/{path}"))).is_err());
    assert!(
        validate_result(
            &plan,
            &make_result(1024, 2048, &sha, &format!("registry/{path}"))
        )
        .is_err()
    );
    assert!(validate_result(&plan, &make_result(1024, 1024, &sha, "registry/other")).is_err());
    assert!(
        validate_result(
            &plan,
            &make_result(1024, 1024, &"A".repeat(64), &format!("registry/{path}"))
        )
        .is_err()
    );
    assert!(
        validate_result(
            &plan,
            &make_result(
                1024,
                1024,
                &format!("sha256:{sha}"),
                &format!("registry/{path}")
            )
        )
        .is_err()
    );

    // NotFound must report zero source_bytes.
    let not_found_ok = StorageWorkResult {
        plan_id: plan.plan_id.clone(),
        placement_id: plan.placement_id,
        placement_resource_version: plan.placement_resource_version,
        binding_id: plan.binding_id,
        binding_resource_version: plan.binding_resource_version,
        source_bytes: 0,
        versioned_sources: Vec::new(),
        outcome: StorageWorkOutcome::NotFound,
    };
    assert!(validate_result(&plan, &not_found_ok).is_ok());

    let mut not_found_bad = not_found_ok;
    not_found_bad.source_bytes = 1;
    assert!(validate_result(&plan, &not_found_bad).is_err());
}

#[tokio::test]
async fn hybrid_e2e_indexes_large_canonical_image_metadata_via_worker_projection() {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let signing_key = SigningKey::from_bytes(&[91; 32]);
    let trusted = sshsig::trusted_key_line("release", &signing_key.verifying_key());

    let org_id = db.create_org("andyl", "ANDYL").await.unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "hybrid-img", "public", &[trusted], true)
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
        "request:hybrid-img-grant",
    )
    .await
    .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id: binding.id,
            prefix: "andyl/hybrid-img".into(),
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
        SurfaceTarget::Registry(registry_id),
        "andyl-hybrid-img-writer",
        placement.id,
        placement.resource_version,
        placement.write_spec_version,
        revision,
    )
    .await
    .unwrap();

    // Build a >512 KiB canonical `aos.image.metadata/v2` document (4x MAX_METADATA_BYTES).
    let mut fixture = HybridFixtureSurface::default();
    let (commit, refs_digest) = fixture.build_release(&signing_key, 512 * 1024);
    let meta_key = canonical_release_image_metadata_object_key(
        "edge",
        RELEASE_VERSION,
        "server",
        "x86_64-linux",
    )
    .unwrap();
    let raw_meta_bytes = fixture.objects.get(&meta_key).unwrap().clone();
    let raw_meta_sha256 = hex::encode(Sha256::digest(&raw_meta_bytes));
    assert!(raw_meta_bytes.len() > 512 * 1024);

    commit_publication(
        &db,
        registry_id,
        placement.id,
        "pub-hybrid-large-meta-1",
        &commit.to_hex(),
        &refs_digest,
        &fixture,
    )
    .await;

    let shared_surface = Arc::new(RwLock::new(fixture));
    let (addr, metrics, server) = spawn_hybrid_worker(Arc::clone(&shared_surface)).await;

    let mut work = RemoteStorageWorkClient::new(
        "https://worker.example",
        "deploy-hybrid-img".into(),
        WORK_KEY,
    )
    .unwrap()
    .with_controlled_http(reqwest::Client::builder().no_proxy().build().unwrap());
    work.endpoint = format!("http://{addr}/");
    let provider = HybridSurfaceProvider::new(Arc::clone(&db), Arc::new(work));
    let fetch = provider.placement_fetcher(&placement).await.unwrap();

    // 1. Live hybrid indexing succeeds over the >512 KiB metadata document via
    //    InspectCanonicalImageMetadata without hitting MAX_METADATA_BYTES (128 KiB).
    let outcome = aos_hub_service::indexer::index_registry(
        &db,
        fetch.as_ref(),
        &registry,
        Some(placement.id),
    )
    .await
    .unwrap();
    assert_eq!(outcome.releases, 1);
    assert_eq!(
        metrics.inspect_canonical_meta_calls.load(Ordering::SeqCst),
        1
    );
    assert_eq!(
        metrics
            .inspect_metadata_for_image_calls
            .load(Ordering::SeqCst),
        0,
        "canonical image metadata must never fall back to InspectMetadata"
    );
    assert_eq!(
        metrics
            .last_canonical_meta_source_bytes
            .load(Ordering::SeqCst),
        raw_meta_bytes.len()
    );
    assert!(
        metrics
            .last_canonical_meta_response_bytes
            .load(Ordering::SeqCst)
            < 4096,
        "Worker projection response must stay compact (< 4 KiB)"
    );

    let indexed = db.list_system_images(registry_id).await.unwrap();
    assert_eq!(indexed.len(), 4);
    for img in &indexed {
        assert_eq!(img.package, "server");
        assert_eq!(img.release, RELEASE_VERSION);
        assert_eq!(img.platform, "x86_64-linux");
        assert_eq!(img.delivery.schema_version, 3);
        assert_eq!(
            img.delivery.artifact_contract.document.byte_size,
            raw_meta_bytes.len() as u64
        );
        assert_eq!(
            img.delivery.artifact_contract.document.sha256,
            raw_meta_sha256
        );
    }

    // 2. Direct HybridSurfaceFetch calls fail closed on SHA-256 mismatch in
    //    indexer, >4 MiB oversized object, malformed JSON, and return None on NotFound.
    // 2a. Tamper metadata bytes (still valid JSON, different SHA-256) and force reindex:
    {
        let mut store = shared_surface.write().unwrap();
        let mut tampered: serde_json::Value = serde_json::from_slice(&raw_meta_bytes).unwrap();
        tampered["tampered"] = serde_json::json!(true);
        store
            .objects
            .insert(meta_key.clone(), serde_json::to_vec(&tampered).unwrap());
    }
    let err = aos_hub_service::indexer::index_registry_with_options(
        &db,
        fetch.as_ref(),
        &registry,
        Some(placement.id),
        None,
        aos_hub_service::indexer::IndexOptions {
            force_full_reindex: true,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("bytes disagree with committed publication identity"),
        "expected SHA-256 mismatch failure, got: {err:#}"
    );

    // 2b. Oversized (> 4 MiB) metadata fails closed.
    {
        let mut store = shared_surface.write().unwrap();
        store.objects.insert(
            meta_key.clone(),
            vec![b' '; MAX_CANONICAL_IMAGE_METADATA_BYTES + 1],
        );
    }
    assert!(
        fetch
            .inspect_canonical_image_metadata(&meta_key, MAX_CANONICAL_IMAGE_METADATA_BYTES)
            .await
            .is_err()
    );

    // 2c. Malformed JSON fails closed.
    {
        let mut store = shared_surface.write().unwrap();
        store
            .objects
            .insert(meta_key.clone(), b"{malformed-json".to_vec());
    }
    assert!(
        fetch
            .inspect_canonical_image_metadata(&meta_key, MAX_CANONICAL_IMAGE_METADATA_BYTES)
            .await
            .is_err()
    );

    // 2d. Missing object returns Ok(None).
    {
        let mut store = shared_surface.write().unwrap();
        store.objects.remove(&meta_key);
    }
    assert_eq!(
        fetch
            .inspect_canonical_image_metadata(&meta_key, MAX_CANONICAL_IMAGE_METADATA_BYTES)
            .await
            .unwrap(),
        None
    );

    server.abort();
}
