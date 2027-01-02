//! End-to-end tests for fail-closed indexing, serving, browsing, and reuse of
//! canonical release-surface system images (`aos.image.metadata/v2`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::Result;
use aos_hub_db::db::{
    Database, NewRegistryPublication, NewSurfacePlacementSpec, RegistryPublicationManifestObject,
    RegistryRecord, SetRegistryPublicationPlacement, SurfaceTarget,
};
use aos_hub_model::clock::Instant;
use aos_registry_format::manifest::{
    canonical_release_image_metadata_object_key, canonical_release_image_object_key,
};
use aos_registry_format::object::{self, ObjectKind, Oid, TreeEntry};
use aos_registry_format::sshsig;
use aos_registry_format::tag::render_tag_payload;
use ed25519_dalek::SigningKey;
use sha2::{Digest as _, Sha256};

use super::{IndexOptions, index_registry, index_registry_with_options};
use crate::fetch::{StreamedRead, SurfaceFetch, SurfaceProvider};
use crate::lease::InMemoryLease;
use crate::ratelimit::CoordinatorRateLimiter;
use crate::reindex::Reindexer;
use crate::service::RpcService;
use crate::surface_write::SurfaceWriteProvider;
use crate::topology_probe::DatabaseTopologyProbeScheduler;
use crate::web::browse_pages::{ImageBrowse, images_page};
use crate::web::console_render::SessionIndicator;
use crate::web::release_browse::ReleaseContext;
use crate::web::release_pages;
use aos_hub_api as pb;

const RELEASE_VERSION: &str = "2026.9.0-dev.20260929.1";

#[derive(Clone, Default)]
struct CanonicalReleaseSurface {
    objects: BTreeMap<String, Vec<u8>>,
    etags: BTreeMap<String, String>,
    disk_fetches: Arc<AtomicUsize>,
    metadata_fetches: Arc<AtomicUsize>,
}

impl CanonicalReleaseSurface {
    fn object(&mut self, kind: ObjectKind, body: &[u8]) -> Oid {
        let oid = object::hash_object(kind, body);
        let path = oid.loose_path();
        self.insert_object(&path, object::encode_loose(kind, body).unwrap());
        oid
    }

    fn insert_object(&mut self, path: &str, bytes: Vec<u8>) {
        let sha = hex::encode(Sha256::digest(&bytes));
        self.etags
            .insert(path.to_owned(), format!("\"etag-{sha}\""));
        self.objects.insert(path.to_owned(), bytes);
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
        self.object(ObjectKind::Tree, &object::encode_tree(&entries))
    }

    fn commit(&mut self, key: &SigningKey) -> Oid {
        self.commit_with_timestamp(100, key)
    }

    fn commit_with_timestamp(&mut self, when: i64, key: &SigningKey) -> Oid {
        let registry = self.object(ObjectKind::Blob, b"[registry]\nname = \"Canonical\"\n");
        let package = r#"[package]
name = "hello"
description = "Regular non-sysroot package"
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
        let package_blob = self.object(ObjectKind::Blob, package.as_bytes());
        let bucket = self.tree(&[("100644", "hello.toml", package_blob)]);
        let packages = self.tree(&[("40000", "00", bucket)]);
        let root = self.tree(&[
            ("40000", "packages", packages),
            ("100644", "registry.toml", registry),
        ]);
        let headers = format!(
            "tree {root}\nauthor Release <release@example.org> {when} +0000\ncommitter Release <release@example.org> {when} +0000\n"
        );
        let payload = format!("{headers}\nCanonical release\n");
        let armor = sshsig::sign_armored(payload.as_bytes(), key);
        let signature = armor.trim_end().replace('\n', "\n ");
        let commit = format!("{headers}gpgsig-sha256 {signature}\n\nCanonical release\n");
        self.object(ObjectKind::Commit, commit.as_bytes())
    }

    fn signed_tag(&mut self, name: &str, target: Oid, target_type: &str, key: &SigningKey) -> Oid {
        let body = render_tag_payload(name, &target.to_hex(), target_type, "Release", 100).unwrap();
        let armor = sshsig::sign_armored(body.as_bytes(), key);
        self.object(ObjectKind::Tag, format!("{body}{armor}").as_bytes())
    }

    fn unsigned_tag(&mut self, name: &str, target: Oid, target_type: &str) -> Oid {
        let body = render_tag_payload(name, &target.to_hex(), target_type, "Release", 100).unwrap();
        self.object(ObjectKind::Tag, body.as_bytes())
    }

    fn channel(&mut self, target: Oid, key: &SigningKey) {
        let body = render_tag_payload("edge", &target.to_hex(), "tag", "Release", 100).unwrap();
        let armor = sshsig::sign_armored(body.as_bytes(), key);
        let payload = format!("{body}{armor}").into_bytes();
        for bucket in 0..=255 {
            self.insert_object(&format!("channels/edge/{bucket:02x}"), payload.clone());
        }
    }

    fn refs(&mut self, frontier: Oid, release_tag: Oid) -> String {
        let refs =
            format!("{frontier}\trefs/heads/edge\n{release_tag}\trefs/tags/{RELEASE_VERSION}\n");
        let digest = hex::encode(Sha256::digest(refs.as_bytes()));
        self.insert_object("info/refs", refs.into_bytes());
        self.insert_object("HEAD", b"ref: refs/heads/edge\n".to_vec());
        digest
    }

    fn add_canonical_platform_images(&mut self, class: &str, variant: &str, platform: &str) {
        self.add_canonical_platform_images_for_formats(
            class,
            variant,
            platform,
            &[
                ("raw", "aos.raw.zst"),
                ("qcow2", "aos.qcow2"),
                ("vmdk", "aos.vmdk"),
                ("vhd", "aos.vhd"),
            ],
        );
    }

    fn add_canonical_platform_images_with_xz(
        &mut self,
        class: &str,
        variant: &str,
        platform: &str,
    ) {
        self.add_canonical_platform_images_for_formats(
            class,
            variant,
            platform,
            &[
                ("raw", "aos.raw.zst"),
                ("raw-xz", "aos.raw.xz"),
                ("qcow2", "aos.qcow2"),
                ("qcow2-xz", "aos.qcow2.xz"),
                ("vmdk", "aos.vmdk"),
                ("vmdk-xz", "aos.vmdk.xz"),
                ("vhd", "aos.vhd"),
                ("vhd-xz", "aos.vhd.xz"),
            ],
        );
    }

    fn add_canonical_platform_images_for_formats(
        &mut self,
        class: &str,
        variant: &str,
        platform: &str,
        formats_spec: &[(&str, &str)],
    ) {
        let logical_bytes = format!("logical-disk-{variant}-{platform}").into_bytes();
        let logical_sha = format!("sha256:{}", hex::encode(Sha256::digest(&logical_bytes)));

        let mut format_entries = Vec::new();
        for &(id, filename) in formats_spec {
            let bytes = format!("{id}-bytes-{platform}").into_bytes();
            let sha = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
            let key =
                canonical_release_image_object_key(class, RELEASE_VERSION, variant, platform, id)
                    .unwrap();
            format_entries.push(serde_json::json!({
                "id": id,
                "path": filename,
                "size_bytes": bytes.len() as u64,
                "sha256": sha,
            }));
            self.insert_object(&key, bytes);
        }

        // Also publish companion artifacts that `aos-release-engine` uploads
        // alongside the 4 disk formats and `metadata`; indexing must ignore
        // them cleanly without misclassifying them as formats.
        for companion in [
            "logical-disk",
            "recovery-bundle",
            "uki-a",
            "uki-b",
            "recovery-uki-a",
            "recovery-uki-b",
        ] {
            let path = format!(
                "releases/{class}/{RELEASE_VERSION}/images/{variant}/{platform}/{companion}"
            );
            self.insert_object(&path, format!("companion-{companion}").into_bytes());
        }

        let metadata_json = serde_json::json!({
            "schema_version": "aos.image.metadata/v2",
            "version": RELEASE_VERSION,
            "release_id": RELEASE_VERSION,
            "platform": platform,
            "system_variant": variant,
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
        let meta_key =
            canonical_release_image_metadata_object_key(class, RELEASE_VERSION, variant, platform)
                .unwrap();
        self.insert_object(&meta_key, metadata_bytes);
    }
}

#[async_trait::async_trait]
impl SurfaceFetch for CanonicalReleaseSurface {
    async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
        if let Ok(parsed) =
            aos_registry_format::manifest::parse_canonical_release_image_object_key(path)
        {
            if parsed.artifact == "metadata" {
                self.metadata_fetches.fetch_add(1, Ordering::SeqCst);
            } else {
                self.disk_fetches.fetch_add(1, Ordering::SeqCst);
            }
        }
        Ok(self.objects.get(path).cloned())
    }

    async fn fetch_stream(
        &self,
        path: &str,
        range: Option<(u64, u64)>,
    ) -> Result<Option<StreamedRead>> {
        let Some(bytes) = self.objects.get(path) else {
            return Ok(None);
        };
        let total = bytes.len() as u64;
        let slice = match range {
            Some((start, end)) => bytes[start as usize..=end as usize].to_vec(),
            None => bytes.clone(),
        };
        Ok(Some(StreamedRead {
            body: axum::body::Body::from(slice),
            total,
            range,
            strong_etag: self.etags.get(path).cloned(),
            snapshot_lease_id: None,
        }))
    }

    async fn inventory_strong_etag(&self, path: &str) -> Result<Option<String>> {
        Ok(self.etags.get(path).cloned())
    }

    fn describe(&self) -> String {
        "canonical-release-surface".into()
    }
}

struct StaticSurfaceProvider {
    surface: CanonicalReleaseSurface,
}

#[async_trait::async_trait]
impl SurfaceProvider for StaticSurfaceProvider {
    async fn placement_fetcher(
        &self,
        _placement: &aos_hub_db::db::SurfacePlacementRecord,
    ) -> Result<Box<dyn SurfaceFetch>> {
        Ok(Box::new(self.surface.clone()))
    }
}

struct UnusedWriteProvider;

#[async_trait::async_trait]
impl SurfaceWriteProvider for UnusedWriteProvider {
    async fn placement_writer(
        &self,
        _placement: &aos_hub_db::db::SurfacePlacementRecord,
    ) -> Result<Box<dyn crate::surface_write::SurfaceWrite>> {
        anyhow::bail!("unused in test")
    }

    async fn placement_writer_at_revision(
        &self,
        _placement: &aos_hub_db::db::SurfacePlacementRecord,
        _revision: &aos_hub_db::db::BindingWriteRevisionRecord,
    ) -> Result<Box<dyn crate::surface_write::SurfaceWrite>> {
        anyhow::bail!("unused in test")
    }

    async fn placement_deleter(
        &self,
        _placement: &aos_hub_db::db::SurfacePlacementRecord,
        _expected_binding_resource_version: i64,
        _delete_credential_generation: i64,
    ) -> Result<Box<dyn crate::surface_write::SurfaceWrite>> {
        anyhow::bail!("unused in test")
    }
}

struct NoopReindexer;

#[async_trait::async_trait]
impl Reindexer for NoopReindexer {
    async fn reindex(&self, _registry: &RegistryRecord) -> Result<Option<String>> {
        Ok(None)
    }
}

async fn setup_registry_and_placement(
    db: &Database,
    slug_name: &str,
    trusted: &[String],
    require_signatures: bool,
) -> (RegistryRecord, i64) {
    setup_registry_and_placement_with_visibility(
        db,
        slug_name,
        "public",
        trusted,
        require_signatures,
    )
    .await
}

async fn setup_registry_and_placement_with_visibility(
    db: &Database,
    slug_name: &str,
    visibility: &str,
    trusted: &[String],
    require_signatures: bool,
) -> (RegistryRecord, i64) {
    let org_id = db.create_org("andyl", "ANDYL").await.unwrap();
    let registry_id = db
        .create_managed_registry(
            org_id,
            "",
            slug_name,
            visibility,
            trusted,
            require_signatures,
        )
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
        &format!("request:andyl-{slug_name}-grant"),
    )
    .await
    .unwrap();
    let surface = SurfaceTarget::Registry(registry_id);
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface,
            name: "primary".into(),
            binding_id: binding.id,
            prefix: format!("andyl/{slug_name}"),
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
        &format!("andyl-{slug_name}-writer"),
        placement.id,
        placement.resource_version,
        placement.write_spec_version,
        revision,
    )
    .await
    .unwrap();
    (registry, placement.id)
}

#[allow(clippy::too_many_arguments)]
async fn commit_publication_from_surface(
    db: &Database,
    registry_id: i64,
    placement_id: i64,
    publication_id: &str,
    generation: &str,
    default_commit: &str,
    refs_digest: &str,
    surface: &CanonicalReleaseSurface,
    omit_keys: &[&str],
) {
    let now = aos_hub_model::clock::now_unix_secs();
    let parent_publication_id = db
        .registry_publication_state(registry_id)
        .await
        .unwrap()
        .and_then(|state| state.current_publication_id);
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: publication_id.into(),
        registry_id,
        generation: generation.into(),
        default_commit: Some(default_commit.into()),
        refs_digest: refs_digest.into(),
        manifest_digest: hex::encode(Sha256::digest(publication_id.as_bytes())),
        parent_publication_id,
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
        .filter(|(key, _)| !omit_keys.contains(&key.as_str()))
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

#[tokio::test]
async fn canonical_release_images_index_render_resolve_serve_and_reuse_without_disk_downloads() {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let key = SigningKey::from_bytes(&[71; 32]);
    let trusted = sshsig::trusted_key_line("release", &key.verifying_key());
    let (registry, placement_id) =
        setup_registry_and_placement(&db, "main", &[trusted], true).await;

    let mut surface = CanonicalReleaseSurface::default();
    let commit = surface.commit(&key);
    let tag = surface.signed_tag(RELEASE_VERSION, commit, "commit", &key);
    surface.channel(tag, &key);
    let refs_digest = surface.refs(commit, tag);
    surface.add_canonical_platform_images("edge", "server", "x86_64-linux");
    surface.add_canonical_platform_images("edge", "server", "aarch64-linux");

    commit_publication_from_surface(
        &db,
        registry.id,
        placement_id,
        "pub-canonical-1",
        "gen-1",
        &commit.to_hex(),
        &refs_digest,
        &surface,
        &[],
    )
    .await;

    // 1. First index pass discovers and verifies all 8 images (4 formats x 2
    //    platforms) while fetching only the 2 metadata documents and NEVER
    //    downloading any disk encoding bytes.
    let outcome = index_registry(&db, &surface, &registry, Some(placement_id))
        .await
        .unwrap();
    assert_eq!(outcome.releases, 1);
    assert_eq!(surface.metadata_fetches.load(Ordering::SeqCst), 2);
    assert_eq!(surface.disk_fetches.load(Ordering::SeqCst), 0);

    let indexed = db.list_system_images(registry.id).await.unwrap();
    assert_eq!(indexed.len(), 8);
    assert!(indexed.iter().all(|img| img.store_path.is_empty()));
    assert!(indexed.iter().all(|img| img.delivery.schema_version == 3));
    assert!(indexed.iter().all(|img| img.package == "server"));

    // 2. `/{slug}/-/releases` content counts report 8 images, not 0.
    let counts = release_pages::content_counts(&db, registry.id)
        .await
        .unwrap();
    assert_eq!(counts.get(RELEASE_VERSION).unwrap().images, 8);

    // 3. `/{slug}/-/images` renders all 4 formats across both architectures
    //    with SHA-256 checksums and direct release-surface download links.
    let channels = db.list_channels(registry.id).await.unwrap();
    let status = db.index_status(registry.id).await.unwrap();
    let context = ReleaseContext::load(&db, registry.id, Some(RELEASE_VERSION), true)
        .await
        .unwrap();
    let html = images_page(
        &registry,
        status.as_ref(),
        &indexed,
        &channels,
        Some("https://cdn.example/andyl/main"),
        "https://hub.example",
        &ImageBrowse::default(),
        &context,
        Instant::now(),
        &SessionIndicator::default(),
    );
    assert!(html.contains("8 images"), "{html}");
    for (platform, format, filename) in [
        ("x86_64-linux", "raw", "aos.raw.zst"),
        ("x86_64-linux", "qcow2", "aos.qcow2"),
        ("x86_64-linux", "vmdk", "aos.vmdk"),
        ("x86_64-linux", "vhd", "aos.vhd"),
        ("aarch64-linux", "raw", "aos.raw.zst"),
        ("aarch64-linux", "qcow2", "aos.qcow2"),
    ] {
        let expected_href = format!(
            "https://cdn.example/andyl/main/releases/edge/{RELEASE_VERSION}/images/server/{platform}/{format}"
        );
        assert!(html.contains(&expected_href), "missing {expected_href}");
        assert!(html.contains(&format!("download=\"{filename}\"")));
    }

    // 4. `ImageService.ListImages`, `ImageService.ResolveImage`, and control
    //    image serving (`/-/images/{id}/releases/...`) work end-to-end.
    let jwt =
        aos_hub_model::auth::jwt::JwtKeys::from_secret(b"canonical-release-test-secret-key-32");
    let coordinator = Arc::new(crate::coordinator::InMemoryCoordinator::new());
    let svc = RpcService::new(
        Arc::clone(&db),
        jwt,
        "https://hub.example".into(),
        Arc::new(CoordinatorRateLimiter::new(coordinator)),
        Arc::new(StaticSurfaceProvider {
            surface: surface.clone(),
        }),
        Arc::new(UnusedWriteProvider),
        Arc::new(InMemoryLease::new()),
        Arc::new(NoopReindexer),
        Arc::new(DatabaseTopologyProbeScheduler::new(Arc::clone(&db))),
        None,
    );
    let listed = svc
        .list_images(
            None,
            pb::ListImagesRequest {
                slug: registry.slug.clone(),
                release: RELEASE_VERSION.into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(listed.images.len(), 8);

    let resolved = svc
        .resolve_image(
            None,
            pb::ResolveImageRequest {
                slug: registry.slug.clone(),
                release: RELEASE_VERSION.into(),
                architecture: "x86_64".into(),
                format: "qcow2".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .image
        .unwrap();
    assert_eq!(resolved.filename, "aos.qcow2");
    assert_eq!(resolved.package, "server");
    assert_eq!(resolved.store_path, "");
    assert_eq!(resolved.compatible_targets, vec!["qemu-kvm", "openstack"]);
    assert_eq!(
        resolved.boot_verification,
        "provider-contract:aos.image.metadata/v2"
    );
    assert!(
        resolved.download_url.ends_with(&format!(
            "/releases/edge/{RELEASE_VERSION}/images/server/x86_64-linux/qcow2"
        )),
        "{}",
        resolved.download_url
    );
    let info = resolved.image_info.unwrap();
    assert_eq!(info.filename, "image-info.json");
    assert!(
        info.download_url.ends_with(&format!(
            "/releases/edge/{RELEASE_VERSION}/images/server/x86_64-linux/metadata"
        )),
        "{}",
        info.download_url
    );

    // Control-origin signed-image serving handles both disk and shared metadata.
    let now =
        aos_hub_model::delivery_http::HttpTimestamp::from_unix_seconds(1_700_000_000).unwrap();
    let req = crate::image_http::ImageHttpRequest {
        method: aos_hub_model::delivery_http::DeliveryMethod::Get,
        range: None,
        if_match: None,
        if_unmodified_since: None,
        if_none_match: None,
        if_modified_since: None,
        if_range: None,
        now,
    };
    for (object_key, expected_body) in [
        (
            resolved.object_key.as_str(),
            surface
                .objects
                .get(&resolved.object_key)
                .unwrap()
                .as_slice(),
        ),
        (
            info.object_key.as_str(),
            surface.objects.get(&info.object_key).unwrap().as_slice(),
        ),
    ] {
        let outcome = svc
            .serve_control_signed_image(
                crate::service::ReadAuthorization::AuthorizationHeader(None),
                &registry,
                object_key,
                req,
            )
            .await
            .unwrap();
        let crate::service::RegistryServeOutcome::Response(response) = outcome else {
            panic!("expected signed image response for {object_key}");
        };
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), expected_body);
    }

    // 5. Second index pass reuses the verified ReleaseImageSnapshot without
    //    re-fetching either metadata or disk bytes.
    surface.metadata_fetches.store(0, Ordering::SeqCst);
    surface.disk_fetches.store(0, Ordering::SeqCst);
    let second = index_registry(&db, &surface, &registry, Some(placement_id))
        .await
        .unwrap();
    assert_eq!(second.releases, 1);
    assert_eq!(
        surface.metadata_fetches.load(Ordering::SeqCst),
        0,
        "reused release snapshot must not re-fetch metadata"
    );
    assert_eq!(
        surface.disk_fetches.load(Ordering::SeqCst),
        0,
        "reused release snapshot must not fetch disk bytes"
    );
    assert_eq!(db.list_system_images(registry.id).await.unwrap().len(), 8);
}

#[tokio::test]
async fn canonical_release_images_fail_closed_on_tampering_or_missing_objects() {
    let key = SigningKey::from_bytes(&[73; 32]);
    let trusted = sshsig::trusted_key_line("release", &key.verifying_key());

    // Case A: Missing `vhd` format object in committed publication.
    {
        let db = Database::open_in_memory().await.unwrap();
        let (registry, placement_id) =
            setup_registry_and_placement(&db, "missing-vhd", std::slice::from_ref(&trusted), true)
                .await;
        let mut surface = CanonicalReleaseSurface::default();
        let commit = surface.commit(&key);
        let tag = surface.signed_tag(RELEASE_VERSION, commit, "commit", &key);
        surface.channel(tag, &key);
        let refs_digest = surface.refs(commit, tag);
        surface.add_canonical_platform_images("edge", "server", "x86_64-linux");
        let vhd_key = canonical_release_image_object_key(
            "edge",
            RELEASE_VERSION,
            "server",
            "x86_64-linux",
            "vhd",
        )
        .unwrap();
        commit_publication_from_surface(
            &db,
            registry.id,
            placement_id,
            "pub-missing-vhd",
            "gen-missing-vhd",
            &commit.to_hex(),
            &refs_digest,
            &surface,
            &[vhd_key.as_str()],
        )
        .await;
        let err = index_registry(&db, &surface, &registry, Some(placement_id))
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("missing from committed publication"),
            "{err:#}"
        );
    }

    // Case B: Metadata bytes served by backend disagree with committed publication SHA-256.
    {
        let db = Database::open_in_memory().await.unwrap();
        let (registry, placement_id) = setup_registry_and_placement(
            &db,
            "tampered-meta-bytes",
            std::slice::from_ref(&trusted),
            true,
        )
        .await;
        let mut surface = CanonicalReleaseSurface::default();
        let commit = surface.commit(&key);
        let tag = surface.signed_tag(RELEASE_VERSION, commit, "commit", &key);
        surface.channel(tag, &key);
        let refs_digest = surface.refs(commit, tag);
        surface.add_canonical_platform_images("edge", "server", "x86_64-linux");
        commit_publication_from_surface(
            &db,
            registry.id,
            placement_id,
            "pub-tampered-meta",
            "gen-tampered-meta",
            &commit.to_hex(),
            &refs_digest,
            &surface,
            &[],
        )
        .await;
        let meta_key = canonical_release_image_metadata_object_key(
            "edge",
            RELEASE_VERSION,
            "server",
            "x86_64-linux",
        )
        .unwrap();
        // Tamper served bytes (still valid schema, different bytes/SHA-256)
        // while leaving ETag unchanged to test committed digest verification.
        let mut tampered_json: serde_json::Value =
            serde_json::from_slice(surface.objects.get(&meta_key).unwrap()).unwrap();
        tampered_json["tampered"] = serde_json::json!(true);
        surface.objects.insert(
            meta_key.clone(),
            serde_json::to_vec(&tampered_json).unwrap(),
        );
        let err = index_registry(&db, &surface, &registry, Some(placement_id))
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("bytes disagree with committed publication identity"),
            "{err:#}"
        );

        // Malformed / incomplete metadata JSON must also fail closed.
        surface
            .objects
            .insert(meta_key, b"{\"tampered\":true}".to_vec());
        assert!(
            index_registry(&db, &surface, &registry, Some(placement_id))
                .await
                .is_err()
        );
    }

    // Case C: Tampered version / platform / system_variant / traversal / mismatched format digest in metadata JSON.
    for (label, mutate) in [
        (
            "version-mismatch",
            Box::new(|v: &mut serde_json::Value| {
                v["version"] = serde_json::json!("9999.0.0");
            }) as Box<dyn Fn(&mut serde_json::Value)>,
        ),
        (
            "platform-mismatch",
            Box::new(|v: &mut serde_json::Value| {
                v["platform"] = serde_json::json!("aarch64-linux");
            }),
        ),
        (
            "variant-mismatch",
            Box::new(|v: &mut serde_json::Value| {
                v["system_variant"] = serde_json::json!("workstation");
            }),
        ),
        (
            "path-traversal",
            Box::new(|v: &mut serde_json::Value| {
                v["formats"][1]["path"] = serde_json::json!("../aos.qcow2");
            }),
        ),
        (
            "format-sha-mismatch",
            Box::new(|v: &mut serde_json::Value| {
                v["formats"][0]["sha256"] = serde_json::json!(format!("sha256:{}", "0".repeat(64)));
            }),
        ),
    ] {
        let db = Database::open_in_memory().await.unwrap();
        let (registry, placement_id) =
            setup_registry_and_placement(&db, label, std::slice::from_ref(&trusted), true).await;
        let mut surface = CanonicalReleaseSurface::default();
        let commit = surface.commit(&key);
        let tag = surface.signed_tag(RELEASE_VERSION, commit, "commit", &key);
        surface.channel(tag, &key);
        let refs_digest = surface.refs(commit, tag);
        surface.add_canonical_platform_images("edge", "server", "x86_64-linux");
        let meta_key = canonical_release_image_metadata_object_key(
            "edge",
            RELEASE_VERSION,
            "server",
            "x86_64-linux",
        )
        .unwrap();
        let mut parsed: serde_json::Value =
            serde_json::from_slice(surface.objects.get(&meta_key).unwrap()).unwrap();
        mutate(&mut parsed);
        surface.insert_object(&meta_key, serde_json::to_vec(&parsed).unwrap());
        commit_publication_from_surface(
            &db,
            registry.id,
            placement_id,
            &format!("pub-{label}"),
            &format!("gen-{label}"),
            &commit.to_hex(),
            &refs_digest,
            &surface,
            &[],
        )
        .await;
        assert!(
            index_registry(&db, &surface, &registry, Some(placement_id))
                .await
                .is_err(),
            "case {label} must fail closed"
        );
    }

    // Case D: Unsigned release tag cannot expose canonical release images even
    // when `require_signatures = false`.
    {
        let db = Database::open_in_memory().await.unwrap();
        let (registry, placement_id) = setup_registry_and_placement(
            &db,
            "unsigned-canonical",
            std::slice::from_ref(&trusted),
            false,
        )
        .await;
        let mut surface = CanonicalReleaseSurface::default();
        let commit = surface.commit(&key);
        let tag = surface.unsigned_tag(RELEASE_VERSION, commit, "commit");
        surface.channel(tag, &key);
        let refs_digest = surface.refs(commit, tag);
        surface.add_canonical_platform_images("edge", "server", "x86_64-linux");
        commit_publication_from_surface(
            &db,
            registry.id,
            placement_id,
            "pub-unsigned",
            "gen-unsigned",
            &commit.to_hex(),
            &refs_digest,
            &surface,
            &[],
        )
        .await;
        assert!(
            index_registry(&db, &surface, &registry, Some(placement_id))
                .await
                .is_err(),
            "unsigned release tag must be rejected for canonical release images"
        );
    }

    // Case E: Strong ETag drift on a disk object after publication verification fails closed.
    {
        let db = Database::open_in_memory().await.unwrap();
        let (registry, placement_id) =
            setup_registry_and_placement(&db, "etag-drift", std::slice::from_ref(&trusted), true)
                .await;
        let mut surface = CanonicalReleaseSurface::default();
        let commit = surface.commit(&key);
        let tag = surface.signed_tag(RELEASE_VERSION, commit, "commit", &key);
        surface.channel(tag, &key);
        let refs_digest = surface.refs(commit, tag);
        surface.add_canonical_platform_images("edge", "server", "x86_64-linux");
        commit_publication_from_surface(
            &db,
            registry.id,
            placement_id,
            "pub-etag-drift",
            "gen-etag-drift",
            &commit.to_hex(),
            &refs_digest,
            &surface,
            &[],
        )
        .await;
        let qcow2_key = canonical_release_image_object_key(
            "edge",
            RELEASE_VERSION,
            "server",
            "x86_64-linux",
            "qcow2",
        )
        .unwrap();
        surface
            .etags
            .insert(qcow2_key, "\"mutated-after-publish\"".into());
        let err = index_registry_with_options(
            &db,
            &surface,
            &registry,
            Some(placement_id),
            None,
            IndexOptions {
                scrub_storage: true,
                ..IndexOptions::default()
            },
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("changed after publication verification"),
            "{err:#}"
        );
    }
}

#[tokio::test]
async fn reindex_discovers_canonical_release_images_when_upgrading_zero_image_index() {
    let db = Database::open_in_memory().await.unwrap();
    let key = SigningKey::from_bytes(&[79; 32]);
    let trusted = sshsig::trusted_key_line("release", &key.verifying_key());
    let (registry, placement_id) =
        setup_registry_and_placement(&db, "upgrade-zero-images", &[trusted], true).await;

    // First publication has the release tag but no canonical images yet.
    let mut surface = CanonicalReleaseSurface::default();
    let commit = surface.commit(&key);
    let tag = surface.signed_tag(RELEASE_VERSION, commit, "commit", &key);
    surface.channel(tag, &key);
    let refs_digest = surface.refs(commit, tag);
    commit_publication_from_surface(
        &db,
        registry.id,
        placement_id,
        "pub-upgrade-1",
        "gen-upgrade-1",
        &commit.to_hex(),
        &refs_digest,
        &surface,
        &[],
    )
    .await;

    index_registry(&db, &surface, &registry, Some(placement_id))
        .await
        .unwrap();
    assert!(db.list_system_images(registry.id).await.unwrap().is_empty());

    // Second publication keeps the exact same commit/tag/refs_digest while
    // adding canonical release-surface images. Reindexing must NOT reuse the
    // stale 0-image release snapshot and must discover all 4 formats.
    surface.add_canonical_platform_images("edge", "server", "x86_64-linux");
    commit_publication_from_surface(
        &db,
        registry.id,
        placement_id,
        "pub-upgrade-2",
        "gen-upgrade-2",
        &commit.to_hex(),
        &refs_digest,
        &surface,
        &[],
    )
    .await;

    let outcome = index_registry(&db, &surface, &registry, Some(placement_id))
        .await
        .unwrap();
    assert!(!outcome.incremental);
    assert_eq!(db.list_system_images(registry.id).await.unwrap().len(), 4);
    assert_eq!(surface.disk_fetches.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn private_registry_control_signed_image_requires_authorization() {
    use aos_hub_model::auth::jwt::JwtKeys;
    use aos_hub_model::domain::{Permission, Principal, Role, Scope};

    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let key = SigningKey::from_bytes(&[83; 32]);
    let trusted = sshsig::trusted_key_line("release", &key.verifying_key());
    let (registry, placement_id) = setup_registry_and_placement_with_visibility(
        &db,
        "private-canonical",
        "private",
        &[trusted],
        true,
    )
    .await;

    let mut surface = CanonicalReleaseSurface::default();
    let commit = surface.commit(&key);
    let tag = surface.signed_tag(RELEASE_VERSION, commit, "commit", &key);
    surface.channel(tag, &key);
    let refs_digest = surface.refs(commit, tag);
    surface.add_canonical_platform_images("edge", "server", "x86_64-linux");
    commit_publication_from_surface(
        &db,
        registry.id,
        placement_id,
        "pub-private-1",
        "gen-private-1",
        &commit.to_hex(),
        &refs_digest,
        &surface,
        &[],
    )
    .await;

    index_registry(&db, &surface, &registry, Some(placement_id))
        .await
        .unwrap();

    let user_id = db.create_user("reader@example.test", None).await.unwrap();
    db.grant_membership("user", user_id, &registry.stable_id, Role::Viewer.as_str())
        .await
        .unwrap();
    let jwt = JwtKeys::from_secret(b"private-canonical-image-test-key-32");
    let (_, secret) = db
        .create_token(
            Principal::user(user_id),
            Scope::parse(&registry.stable_id).as_str(),
            &[Permission::Read],
            Some("Private canonical image fixture"),
            None,
        )
        .await
        .unwrap();
    let token_authority = db.validate_token(&secret).await.unwrap().unwrap();
    let bearer = format!("Bearer {}", jwt.mint(&token_authority, 3600).unwrap());

    let coordinator = Arc::new(crate::coordinator::InMemoryCoordinator::new());
    let svc = RpcService::new(
        Arc::clone(&db),
        jwt,
        "https://hub.example".into(),
        Arc::new(CoordinatorRateLimiter::new(coordinator)),
        Arc::new(StaticSurfaceProvider {
            surface: surface.clone(),
        }),
        Arc::new(UnusedWriteProvider),
        Arc::new(InMemoryLease::new()),
        Arc::new(NoopReindexer),
        Arc::new(DatabaseTopologyProbeScheduler::new(Arc::clone(&db))),
        None,
    );

    let qcow2_key = canonical_release_image_object_key(
        "edge",
        RELEASE_VERSION,
        "server",
        "x86_64-linux",
        "qcow2",
    )
    .unwrap();
    let meta_key = canonical_release_image_metadata_object_key(
        "edge",
        RELEASE_VERSION,
        "server",
        "x86_64-linux",
    )
    .unwrap();
    let now =
        aos_hub_model::delivery_http::HttpTimestamp::from_unix_seconds(1_700_000_000).unwrap();
    let req = crate::image_http::ImageHttpRequest {
        method: aos_hub_model::delivery_http::DeliveryMethod::Get,
        range: None,
        if_match: None,
        if_unmodified_since: None,
        if_none_match: None,
        if_modified_since: None,
        if_range: None,
        now,
    };

    for key in [qcow2_key.as_str(), meta_key.as_str()] {
        assert!(
            svc.serve_control_signed_image(
                crate::service::ReadAuthorization::AuthorizationHeader(None),
                &registry,
                key,
                req,
            )
            .await
            .is_err(),
            "anonymous control signed-image read on private registry must fail closed for {key}"
        );

        let outcome = svc
            .serve_control_signed_image(
                crate::service::ReadAuthorization::AuthorizationHeader(Some(&bearer)),
                &registry,
                key,
                req,
            )
            .await
            .unwrap();
        let crate::service::RegistryServeOutcome::Response(response) = outcome else {
            panic!("expected authorized response for {key}");
        };
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-store")
        );
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), surface.objects.get(key).unwrap().as_slice());
    }
}

#[tokio::test]
async fn detached_head_oid_canonical_release_images_index_and_refresh_incrementally() {
    let db = Database::open_in_memory().await.unwrap();
    let key = SigningKey::from_bytes(&[89; 32]);
    let trusted = sshsig::trusted_key_line("release", &key.verifying_key());
    let (registry, placement_id) =
        setup_registry_and_placement(&db, "detached-head-canonical", &[trusted], true).await;

    let mut surface = CanonicalReleaseSurface::default();
    let head_commit = surface.commit_with_timestamp(100, &key);
    let release_commit = surface.commit_with_timestamp(200, &key);
    assert_ne!(head_commit, release_commit);

    let tag = surface.signed_tag(RELEASE_VERSION, release_commit, "commit", &key);
    surface.channel(tag, &key);
    let refs = format!("{release_commit}\trefs/heads/edge\n{tag}\trefs/tags/{RELEASE_VERSION}\n");
    let refs_digest = hex::encode(Sha256::digest(refs.as_bytes()));
    surface.insert_object("info/refs", refs.into_bytes());
    surface.insert_object("HEAD", format!("{head_commit}\n").into_bytes());
    surface.add_canonical_platform_images("edge", "server", "x86_64-linux");
    surface.add_canonical_platform_images("edge", "server", "aarch64-linux");

    // Static registry publication records the detached HEAD commit OID in
    // `registry_publications.default_commit`, distinct from the tag target.
    commit_publication_from_surface(
        &db,
        registry.id,
        placement_id,
        "pub-detached-head-1",
        "gen-detached-head-1",
        &head_commit.to_hex(),
        &refs_digest,
        &surface,
        &[],
    )
    .await;

    let first = index_registry(&db, &surface, &registry, Some(placement_id))
        .await
        .unwrap();
    assert_eq!(first.commit, head_commit.to_hex());
    assert_ne!(first.commit, release_commit.to_hex());
    assert!(!first.incremental);
    assert_eq!(first.releases, 1);
    assert_eq!(first.channels, 1);
    assert_eq!(surface.metadata_fetches.load(Ordering::SeqCst), 2);
    assert_eq!(surface.disk_fetches.load(Ordering::SeqCst), 0);

    let status = db.index_status(registry.id).await.unwrap().unwrap();
    assert_eq!(status.state, "fresh");
    assert_eq!(
        status.last_indexed_commit.as_deref(),
        Some(head_commit.to_hex().as_str())
    );
    let release_packages = db
        .release_browse_packages(registry.id, RELEASE_VERSION)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(release_packages.len(), 1);
    assert_eq!(release_packages[0].package.name, "hello");
    assert_eq!(db.list_system_images(registry.id).await.unwrap().len(), 8);

    // Second pass must take the incremental no-op fast path using the detached
    // HEAD commit OID without re-fetching metadata or disk objects.
    surface.metadata_fetches.store(0, Ordering::SeqCst);
    surface.disk_fetches.store(0, Ordering::SeqCst);
    let second = index_registry(&db, &surface, &registry, Some(placement_id))
        .await
        .unwrap();
    assert!(second.incremental);
    assert_eq!(second.commit, head_commit.to_hex());
    assert_eq!(second.releases, 1);
    assert_eq!(second.channels, 1);
    assert_eq!(surface.metadata_fetches.load(Ordering::SeqCst), 0);
    assert_eq!(surface.disk_fetches.load(Ordering::SeqCst), 0);

    let status_after = db.index_status(registry.id).await.unwrap().unwrap();
    assert_eq!(status_after.state, "fresh");
    assert_eq!(
        status_after.last_indexed_commit.as_deref(),
        Some(head_commit.to_hex().as_str())
    );
    assert_eq!(db.list_system_images(registry.id).await.unwrap().len(), 8);
}

#[tokio::test]
async fn canonical_release_images_index_resolve_and_serve_xz_formats() {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let key = SigningKey::from_bytes(&[91; 32]);
    let trusted = sshsig::trusted_key_line("release", &key.verifying_key());
    let (registry, placement_id) =
        setup_registry_and_placement(&db, "xz-main", &[trusted], true).await;

    let mut surface = CanonicalReleaseSurface::default();
    let commit = surface.commit(&key);
    let tag = surface.signed_tag(RELEASE_VERSION, commit, "commit", &key);
    surface.channel(tag, &key);
    let refs_digest = surface.refs(commit, tag);
    surface.add_canonical_platform_images_with_xz("edge", "server", "x86_64-linux");
    surface.add_canonical_platform_images_with_xz("edge", "server", "aarch64-linux");

    commit_publication_from_surface(
        &db,
        registry.id,
        placement_id,
        "pub-xz-1",
        "gen-xz-1",
        &commit.to_hex(),
        &refs_digest,
        &surface,
        &[],
    )
    .await;

    let outcome = index_registry(&db, &surface, &registry, Some(placement_id))
        .await
        .unwrap();
    assert_eq!(outcome.releases, 1);
    assert_eq!(surface.metadata_fetches.load(Ordering::SeqCst), 2);
    assert_eq!(surface.disk_fetches.load(Ordering::SeqCst), 0);

    let indexed = db.list_system_images(registry.id).await.unwrap();
    assert_eq!(indexed.len(), 16);

    let jwt =
        aos_hub_model::auth::jwt::JwtKeys::from_secret(b"canonical-release-xz-test-secret-32");
    let coordinator = Arc::new(crate::coordinator::InMemoryCoordinator::new());
    let svc = RpcService::new(
        Arc::clone(&db),
        jwt,
        "https://hub.example".into(),
        Arc::new(CoordinatorRateLimiter::new(coordinator)),
        Arc::new(StaticSurfaceProvider {
            surface: surface.clone(),
        }),
        Arc::new(UnusedWriteProvider),
        Arc::new(InMemoryLease::new()),
        Arc::new(NoopReindexer),
        Arc::new(DatabaseTopologyProbeScheduler::new(Arc::clone(&db))),
        None,
    );

    let now =
        aos_hub_model::delivery_http::HttpTimestamp::from_unix_seconds(1_700_000_000).unwrap();
    let req = crate::image_http::ImageHttpRequest {
        method: aos_hub_model::delivery_http::DeliveryMethod::Get,
        range: None,
        if_match: None,
        if_unmodified_since: None,
        if_none_match: None,
        if_modified_since: None,
        if_range: None,
        now,
    };

    for (format, filename, media_type) in [
        (
            "raw-xz",
            "aos.raw.xz",
            "application/vnd.aos.disk-image.raw+xz",
        ),
        (
            "qcow2-xz",
            "aos.qcow2.xz",
            "application/vnd.aos.disk-image.qcow2+xz",
        ),
        (
            "vmdk-xz",
            "aos.vmdk.xz",
            "application/vnd.aos.disk-image.vmdk+xz",
        ),
        (
            "vhd-xz",
            "aos.vhd.xz",
            "application/vnd.aos.disk-image.vhd+xz",
        ),
    ] {
        let resolved = svc
            .resolve_image(
                None,
                pb::ResolveImageRequest {
                    slug: registry.slug.clone(),
                    release: RELEASE_VERSION.into(),
                    architecture: "x86_64".into(),
                    format: format.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .image
            .unwrap();
        assert_eq!(resolved.filename, filename);
        assert_eq!(resolved.media_type, media_type);
        assert_eq!(resolved.compression, "xz");
        assert!(resolved.download_url.ends_with(&format!(
            "/releases/edge/{RELEASE_VERSION}/images/server/x86_64-linux/{format}"
        )));

        let outcome = svc
            .serve_control_signed_image(
                crate::service::ReadAuthorization::AuthorizationHeader(None),
                &registry,
                &resolved.object_key,
                req,
            )
            .await
            .unwrap();
        let crate::service::RegistryServeOutcome::Response(response) = outcome else {
            panic!("expected signed image response for {format}");
        };
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok()),
            Some(media_type)
        );
        assert_eq!(
            response
                .headers()
                .get("content-disposition")
                .and_then(|value| value.to_str().ok()),
            Some(format!("attachment; filename=\"{filename}\"").as_str())
        );
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert_eq!(
            body.as_ref(),
            surface.objects[&resolved.object_key].as_slice()
        );
    }

    // Target-only resolution without `--format` deterministically selects the
    // canonical non-`-xz` encoding when both canonical and `-xz` variants exist
    // for the same package, release, and platform.
    for (target, expected_format) in [
        ("bare-metal", "raw"),
        ("qemu-kvm", "qcow2"),
        ("openstack", "qcow2"),
        ("vmware", "vmdk"),
        ("hyper-v", "vhd"),
    ] {
        let resolved = svc
            .resolve_image(
                None,
                pb::ResolveImageRequest {
                    slug: registry.slug.clone(),
                    release: RELEASE_VERSION.into(),
                    architecture: "x86_64".into(),
                    target: target.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .image
            .unwrap();
        assert_eq!(resolved.format, expected_format);
    }

    // Omitting architecture across x86_64 + aarch64 must still fail closed.
    let err = svc
        .resolve_image(
            None,
            pb::ResolveImageRequest {
                slug: registry.slug.clone(),
                release: RELEASE_VERSION.into(),
                target: "qemu-kvm".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        crate::service::RpcError::FailedPrecondition(_)
    ));
}
