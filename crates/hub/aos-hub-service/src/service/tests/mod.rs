//! Shared fixtures and capability regression suites.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::{Result, bail};
use base64::Engine as _;
use sha2::{Digest as _, Sha256};

use super::{
    RpcError, RpcService, collect_plan_pin_impacts, multipart_completion_matches, pb,
    render_nix_cache_info, validate_signing_key_consumer_compatibility,
};
use crate::coordinator::InMemoryCoordinator;
use crate::fetch::SurfaceFetch;
use crate::fetch::SurfaceObjectEvidence;
use crate::fetch::SurfaceProvider;
use crate::fetch::{StreamedRead, SurfaceDeliveryHead};
use crate::lease::InMemoryLease;
use crate::lease::{LeaseAcquireError, PublishLease};
use crate::ratelimit::CoordinatorRateLimiter;
use crate::reindex::Reindexer;
use crate::surface_write::SurfaceDeleteOutcome;
use crate::surface_write::SurfaceDeletePrecondition;
use crate::surface_write::SurfaceWrite;
use crate::surface_write::SurfaceWriteProvider;
use crate::topology_probe::DatabaseTopologyProbeScheduler;
use aos_hub_db::db::ChannelSummary;
use aos_hub_db::db::Database;
use aos_hub_db::db::IndexSnapshot;
use aos_hub_db::db::IndexedSystemImage;
use aos_hub_db::db::NewRegistryPublication;
use aos_hub_db::db::NewSurfacePlacementSpec;
use aos_hub_db::db::RegistryRecord;
use aos_hub_db::db::ReleaseImageSnapshot;
use aos_hub_db::db::ReleaseRow;
use aos_hub_db::db::SetRegistryPublicationObject;
use aos_hub_db::db::SetRegistryPublicationPlacement;
use aos_hub_db::db::SetSurfaceObject;
use aos_hub_db::db::SurfacePlacementBlockers;
use aos_hub_db::db::SurfaceTarget;
use aos_hub_db::db::TokenAuth;
use aos_hub_db::db::VerifiedRegistryImageObject;
use aos_hub_db::db::WriteTicketPartRecord;
use aos_hub_model::auth::jwt::JwtKeys;
use aos_hub_model::auth::seal::SecretSealer;
use aos_hub_model::domain::Permission;
use aos_hub_model::domain::Principal;
use aos_hub_model::domain::Role;
use aos_hub_model::domain::Scope;
use aos_hub_model::storage::MultipartAbortOutcome;
use aos_hub_model::storage::PartTag;

#[allow(dead_code)]
#[derive(Clone)]
pub(super) enum FetchBehavior {
    Missing,
    Failure,
    ProviderFailure,
    Evidence { bytes: Vec<u8>, strong_etag: String },
}

struct InjectedFetch {
    behavior: FetchBehavior,
}

#[async_trait::async_trait]
impl SurfaceFetch for InjectedFetch {
    async fn delivery_head(&self, _path: &str) -> Result<Option<SurfaceDeliveryHead>> {
        match &self.behavior {
            FetchBehavior::Missing => Ok(None),
            FetchBehavior::Failure => bail!("injected delivery head failure"),
            FetchBehavior::ProviderFailure => {
                bail!("provider failure reached an injected fetcher")
            }
            FetchBehavior::Evidence { bytes, strong_etag } => Ok(Some(SurfaceDeliveryHead {
                size: bytes.len() as u64,
                strong_etag: strong_etag.clone(),
            })),
        }
    }

    async fn fetch(&self, _path: &str) -> Result<Option<Vec<u8>>> {
        match &self.behavior {
            FetchBehavior::Missing => Ok(None),
            FetchBehavior::Failure => bail!("injected inventory failure"),
            FetchBehavior::ProviderFailure => {
                bail!("provider failure reached an injected fetcher")
            }
            FetchBehavior::Evidence { bytes, .. } => Ok(Some(bytes.clone())),
        }
    }

    async fn inventory_evidence(&self, _path: &str) -> Result<Option<SurfaceObjectEvidence>> {
        match &self.behavior {
            FetchBehavior::Missing => Ok(None),
            FetchBehavior::Failure => bail!("injected inventory failure"),
            FetchBehavior::ProviderFailure => {
                bail!("provider failure reached an injected fetcher")
            }
            FetchBehavior::Evidence { bytes, strong_etag } => Ok(Some(SurfaceObjectEvidence {
                provider_version: None,
                sha256: Sha256::digest(bytes).into(),
                size: i64::try_from(bytes.len()).unwrap(),
                strong_etag: Some(strong_etag.clone()),
            })),
        }
    }

    fn describe(&self) -> String {
        "injected-test".into()
    }
}

struct InjectedSurfaceProvider {
    behaviors: Mutex<VecDeque<FetchBehavior>>,
}

struct CountingRejectingSurfaceProvider {
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl SurfaceProvider for CountingRejectingSurfaceProvider {
    async fn placement_fetcher(
        &self,
        _placement: &aos_hub_db::db::SurfacePlacementRecord,
    ) -> Result<Box<dyn SurfaceFetch>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        bail!("image metadata-only response reached the placement backend")
    }
}

#[async_trait::async_trait]
impl SurfaceProvider for InjectedSurfaceProvider {
    async fn placement_fetcher(
        &self,
        _placement: &aos_hub_db::db::SurfacePlacementRecord,
    ) -> Result<Box<dyn SurfaceFetch>> {
        let behavior = self
            .behaviors
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(FetchBehavior::Missing);
        if matches!(behavior, FetchBehavior::ProviderFailure) {
            bail!("injected placement fetcher resolution failure");
        }
        Ok(Box::new(InjectedFetch { behavior }))
    }
}

#[allow(dead_code)]
#[derive(Clone, Copy)]
pub(super) enum WriteBehavior {
    Success,
    PutFailure,
    CreateFailure,
    ProviderFailure,
    MultipartUnsupported,
    AbortPossiblyCompleted,
}

struct InjectedWriter {
    behavior: WriteBehavior,
}

#[async_trait::async_trait]
impl SurfaceWrite for InjectedWriter {
    fn multipart_protocol_version(&self) -> Option<u32> {
        if matches!(self.behavior, WriteBehavior::MultipartUnsupported) {
            None
        } else {
            Some(1)
        }
    }

    async fn write(&self, _path: &str, _bytes: &[u8]) -> Result<()> {
        if matches!(self.behavior, WriteBehavior::PutFailure) {
            bail!("injected PUT failure");
        }
        Ok(())
    }

    async fn delete(&self, _path: &str) -> Result<()> {
        Ok(())
    }

    async fn delete_if_matches(
        &self,
        _path: &str,
        _expected: &SurfaceDeletePrecondition,
    ) -> Result<SurfaceDeleteOutcome> {
        Ok(SurfaceDeleteOutcome::NotFound)
    }

    async fn create_multipart(&self, _path: &str) -> Result<String> {
        if matches!(self.behavior, WriteBehavior::CreateFailure) {
            bail!("injected multipart creation failure");
        }
        Ok("backend-upload".into())
    }

    async fn abort_multipart(
        &self,
        _path: &str,
        _upload_id: &str,
    ) -> Result<MultipartAbortOutcome> {
        if matches!(self.behavior, WriteBehavior::AbortPossiblyCompleted) {
            Ok(MultipartAbortOutcome::PossiblyCompleted)
        } else {
            Ok(MultipartAbortOutcome::Aborted)
        }
    }
}

struct InjectedWriteProvider {
    behaviors: Mutex<VecDeque<WriteBehavior>>,
}

#[async_trait::async_trait]
impl SurfaceWriteProvider for InjectedWriteProvider {
    async fn placement_writer(
        &self,
        _placement: &aos_hub_db::db::SurfacePlacementRecord,
    ) -> Result<Box<dyn SurfaceWrite>> {
        let behavior = self
            .behaviors
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(WriteBehavior::Success);
        if matches!(behavior, WriteBehavior::ProviderFailure) {
            bail!("injected placement writer resolution failure");
        }
        Ok(Box::new(InjectedWriter { behavior }))
    }

    async fn placement_writer_at_revision(
        &self,
        placement: &aos_hub_db::db::SurfacePlacementRecord,
        _revision: &aos_hub_db::db::BindingWriteRevisionRecord,
    ) -> Result<Box<dyn SurfaceWrite>> {
        self.placement_writer(placement).await
    }

    async fn placement_deleter(
        &self,
        _placement: &aos_hub_db::db::SurfacePlacementRecord,
        _expected_binding_resource_version: i64,
        _delete_credential_generation: i64,
    ) -> Result<Box<dyn SurfaceWrite>> {
        Ok(Box::new(InjectedWriter {
            behavior: WriteBehavior::Success,
        }))
    }
}

struct InjectedReindexer {
    calls: Option<Arc<AtomicUsize>>,
}

#[async_trait::async_trait]
impl Reindexer for InjectedReindexer {
    async fn reindex(&self, _registry: &RegistryRecord) -> Result<Option<String>> {
        if let Some(calls) = &self.calls {
            calls.fetch_add(1, Ordering::SeqCst);
        }
        Ok(None)
    }
}

#[derive(Clone, Copy)]
enum SealerBehavior {
    Credential,
    Failure,
}

struct InjectedSealer {
    behaviors: Mutex<VecDeque<SealerBehavior>>,
}

impl SecretSealer for InjectedSealer {
    fn seal(&self, plaintext: &str) -> Result<String> {
        Ok(format!("sealed:{plaintext}"))
    }

    fn unseal(&self, sealed: &str) -> Result<String> {
        if let Some(plaintext) = sealed.strip_prefix("sealed:") {
            return Ok(plaintext.to_string());
        }
        match self
            .behaviors
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(SealerBehavior::Credential)
        {
            SealerBehavior::Credential => Ok("access:secret:us-test-1".into()),
            SealerBehavior::Failure => bail!("injected secret resolution failure"),
        }
    }
}

struct PublishedIdentityDomain;

#[async_trait::async_trait]
impl crate::topology_probe::IdentityDomainVerifier for PublishedIdentityDomain {
    async fn challenge_is_published(&self, _domain: &str, _challenge: &str) -> Result<bool> {
        Ok(true)
    }
}

struct UnavailableIdentityDomain;

#[async_trait::async_trait]
impl crate::topology_probe::IdentityDomainVerifier for UnavailableIdentityDomain {
    async fn challenge_is_published(&self, _domain: &str, _challenge: &str) -> Result<bool> {
        bail!("injected DNS transport failure")
    }
}

struct UnavailablePublishLease;

#[async_trait::async_trait]
impl PublishLease for UnavailablePublishLease {
    async fn acquire(
        &self,
        _registry_id: i64,
        _token_id: &str,
        _now: i64,
    ) -> Result<(), LeaseAcquireError> {
        Err(LeaseAcquireError::Unavailable(anyhow::anyhow!(
            "injected lease storage failure"
        )))
    }

    async fn release(&self, _registry_id: i64, _token_id: &str) {}
}

pub(super) async fn injected_service(
    fetch_behaviors: Vec<FetchBehavior>,
    write_behaviors: Vec<WriteBehavior>,
) -> (RpcService, Arc<Database>, Arc<InMemoryLease>, String) {
    injected_service_with_sealer(fetch_behaviors, write_behaviors, vec![]).await
}

pub(crate) async fn delivery_test_service() -> (RpcService, Arc<Database>) {
    let (service, database, _, _) = injected_service(vec![], vec![]).await;
    (service, database)
}

/// Builds a service and a bearer token holding instance-wide `publish`.
pub(super) async fn release_test_service() -> (RpcService, Arc<Database>, String) {
    let (service, database, _, auth) = injected_service(vec![], vec![]).await;
    (service, database, auth)
}

async fn injected_service_with_sealer(
    fetch_behaviors: Vec<FetchBehavior>,
    write_behaviors: Vec<WriteBehavior>,
    sealer_behaviors: Vec<SealerBehavior>,
) -> (RpcService, Arc<Database>, Arc<InMemoryLease>, String) {
    injected_service_with_dependencies(
        fetch_behaviors,
        write_behaviors,
        sealer_behaviors,
        Arc::new(InjectedReindexer { calls: None }),
    )
    .await
}

async fn injected_service_with_reindexer(
    reindexer: Arc<dyn Reindexer>,
) -> (RpcService, Arc<Database>, Arc<InMemoryLease>, String) {
    injected_service_with_dependencies(vec![], vec![], vec![], reindexer).await
}

async fn injected_service_with_dependencies(
    fetch_behaviors: Vec<FetchBehavior>,
    write_behaviors: Vec<WriteBehavior>,
    sealer_behaviors: Vec<SealerBehavior>,
    reindexer: Arc<dyn Reindexer>,
) -> (RpcService, Arc<Database>, Arc<InMemoryLease>, String) {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    db.install_write_failure_test_tickets().await.unwrap();
    let user_id = db.create_user("writer@example.test", None).await.unwrap();
    db.grant_membership("user", user_id, "instance", Role::Owner.as_str())
        .await
        .unwrap();
    let jwt_keys = JwtKeys::from_secret(b"injected-write-flow-test-key");
    let user_id = db
        .user_by_email("writer@example.test")
        .await
        .unwrap()
        .unwrap();
    let token_authority = crate::service::authentication::provisioned_test_auth(
        &db,
        Principal::user(user_id),
        Scope::root(),
        &[
            Permission::RegistryConfigure,
            Permission::Publish,
            Permission::TokensManage,
            Permission::IamAdmin,
            Permission::MembersManage,
        ],
    )
    .await;
    let token = jwt_keys.mint(&token_authority, 3600).unwrap();
    let coordinator = Arc::new(InMemoryCoordinator::new());
    let lease = Arc::new(InMemoryLease::new());
    let service = RpcService::new(
        Arc::clone(&db),
        jwt_keys,
        "https://hub.example.test".into(),
        Arc::new(CoordinatorRateLimiter::new(coordinator)),
        Arc::new(InjectedSurfaceProvider {
            behaviors: Mutex::new(fetch_behaviors.into()),
        }),
        Arc::new(InjectedWriteProvider {
            behaviors: Mutex::new(write_behaviors.into()),
        }),
        lease.clone(),
        reindexer,
        Arc::new(DatabaseTopologyProbeScheduler::new(Arc::clone(&db))),
        Some(Arc::new(InjectedSealer {
            behaviors: Mutex::new(sealer_behaviors.into()),
        })),
    )
    .with_container_rollout(crate::container_rollout::ContainerRollout::all_enabled())
    .with_identity_domain_verifier(Arc::new(PublishedIdentityDomain));
    (service, db, lease, format!("Bearer {token}"))
}

fn one_signed_raw_image_package() -> aos_registry_format::manifest::PackageToml {
    use aos_registry_format::manifest::{
        ImageArtifactContractDocumentReference, ImageArtifactContractReference, ImageCompression,
        ImageDelivery, ImageEntry, ImageTarget, immutable_image_contract_object_key,
        immutable_image_object_key,
    };

    let image_sha256 = "a".repeat(64);
    let info_sha256 = "b".repeat(64);
    let filename = "aos-system.img.zst";
    let image = ImageEntry {
        format: "raw".into(),
        store_path: "/aos/store/aos-system-raw".into(),
        nar_hash: "sha256:nar".into(),
        nar_size: 1,
        delivery: ImageDelivery {
            schema_version: 1,
            release: "2026.8.0".into(),
            platform: "x86_64-linux".into(),
            architecture: "x86_64".into(),
            logical_image_id: "c".repeat(64),
            logical_disk_sha256: image_sha256.clone(),
            filename: filename.into(),
            object_key: immutable_image_object_key(&image_sha256, filename),
            media_type: "application/vnd.aos.disk-image.raw+zstd".into(),
            compression: ImageCompression::Zstd,
            byte_size: 16,
            sha256: image_sha256.clone(),
            compatible_targets: vec![ImageTarget::BareMetal],
            artifact_contract: ImageArtifactContractReference {
                schema: "aos.test.boot-artifacts/v1".into(),
                document: ImageArtifactContractDocumentReference {
                    filename: "image-info.json".into(),
                    object_key: immutable_image_contract_object_key(
                        &image_sha256,
                        &info_sha256,
                        "image-info.json",
                    ),
                    store_path: String::new(),
                    nar_hash: String::new(),
                    nar_size: 0,
                    media_type: "application/vnd.aos.image-info+json".into(),
                    byte_size: 8,
                    sha256: info_sha256,
                },
                artifacts: None,
            },
        },
    };
    let mut package: toml::Value = toml::from_str(
            "[package]\nname = \"aos-system\"\ndescription = \"AOS system\"\nlicense = \"MIT\"\nmaintainer = \"aos\"\nsysroot = true\n\n[[versions]]\nversion = \"2026.8.0\"\n\n[versions.platforms.x86_64-linux]\nstore_path = \"/aos/store/aos-system\"\nclosure_size = 1\nsource_drv = \"\"\nsource_nar_hash = \"\"\n",
        )
        .unwrap();
    package
        .get_mut("versions")
        .and_then(toml::Value::as_array_mut)
        .unwrap()[0]
        .get_mut("platforms")
        .and_then(toml::Value::as_table_mut)
        .unwrap()
        .get_mut("x86_64-linux")
        .and_then(toml::Value::as_table_mut)
        .unwrap()
        .insert("images".into(), toml::Value::try_from(vec![image]).unwrap());
    toml::from_str(&toml::to_string(&package).unwrap()).unwrap()
}

fn one_signed_raw_image_release(
    package: &aos_registry_format::manifest::PackageToml,
) -> ReleaseImageSnapshot {
    let version = &package.versions[0];
    let (platform, artifact) = version.platforms.iter().next().unwrap();
    let image = &artifact.images[0];
    ReleaseImageSnapshot {
        release_tag: version.version.clone(),
        source_commit: "f".repeat(64),
        verified_tag_oid: "1".repeat(64),
        catalog_digest: "2".repeat(64),
        images: vec![IndexedSystemImage {
            package: package.package.name.clone(),
            release: version.version.clone(),
            platform: platform.clone(),
            format: image.format.clone(),
            store_path: image.store_path.clone(),
            nar_hash: image.nar_hash.clone(),
            nar_size: image.nar_size,
            delivery: image.delivery.clone(),
        }],
    }
}

async fn image_metadata_service(
    visibility: &str,
) -> (RpcService, RegistryRecord, String, Arc<AtomicUsize>) {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let org_id = db.create_org("image-http", "Image HTTP").await.unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "system", visibility, &[], false)
        .await
        .unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "binding-image-http",
            &org.stable_id,
            "images",
            "r2",
            None,
            Some("image-http"),
            Some("images"),
            Some("https"),
            Some("dns"),
            Some(b"storage.example.invalid"),
            Some(443),
            Some("auto"),
            Some("private"),
        )
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id: binding_id,
            prefix: "system".into(),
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
    let package = one_signed_raw_image_package();
    let snapshot = IndexSnapshot {
        commit: "f".repeat(64),
        name: "AOS system".into(),
        packages: vec![package.clone()],
        releases: vec![ReleaseRow {
            semver: "2026.8.0".into(),
            tag_oid: "1".repeat(64),
            commit_oid: "f".repeat(64),
            signer: Some("test".into()),
            tagged_at: Some(1),
            pack_present: true,
        }],
        release_images: vec![one_signed_raw_image_release(&package)],
        channels: vec![ChannelSummary {
            name: "stable".into(),
            frontier: Some("2026.8.0".into()),
            partitions: vec![Some("2026.8.0".into()); 256],
        }],
        ..Default::default()
    };
    let identities = snapshot.release_images[0]
        .images
        .iter()
        .flat_map(|image| {
            [
                VerifiedRegistryImageObject {
                    object_key: image.delivery.object_key.clone(),
                    sha256: image.delivery.sha256.clone(),
                    byte_size: i64::try_from(image.delivery.byte_size).unwrap(),
                    strong_etag: "test-version".into(),
                },
                VerifiedRegistryImageObject {
                    object_key: image.delivery.artifact_contract.document.object_key.clone(),
                    sha256: image.delivery.artifact_contract.document.sha256.clone(),
                    byte_size: i64::try_from(image.delivery.artifact_contract.document.byte_size)
                        .unwrap(),
                    strong_etag: "test-version".into(),
                },
            ]
        })
        .collect::<Vec<_>>();
    db.apply_snapshot_with_image_presence(registry_id, &snapshot, placement.id, &identities, 1)
        .await
        .unwrap();
    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();
    let object_key = db.list_system_image_root_keys(registry_id).await.unwrap()[0].clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let coordinator = Arc::new(InMemoryCoordinator::new());
    let service = RpcService::new(
        Arc::clone(&db),
        JwtKeys::from_secret(b"image-http-metadata-test-key"),
        "https://hub.example.test".into(),
        Arc::new(CoordinatorRateLimiter::new(coordinator)),
        Arc::new(CountingRejectingSurfaceProvider {
            calls: Arc::clone(&calls),
        }),
        Arc::new(InjectedWriteProvider {
            behaviors: Mutex::new(VecDeque::new()),
        }),
        Arc::new(InMemoryLease::new()),
        Arc::new(InjectedReindexer { calls: None }),
        Arc::new(DatabaseTopologyProbeScheduler::new(db)),
        None,
    );
    (service, registry, object_key, calls)
}

fn image_http_request(
    method: aos_hub_model::delivery_http::DeliveryMethod,
    range: Option<&[u8]>,
) -> crate::image_http::ImageHttpRequest<'_> {
    crate::image_http::ImageHttpRequest {
        method,
        range,
        if_match: None,
        if_unmodified_since: None,
        if_none_match: None,
        if_modified_since: None,
        if_range: None,
        now: aos_hub_model::delivery_http::HttpTimestamp::from_unix_seconds(1_700_000_000).unwrap(),
    }
}

mod caches;
mod delta_publication;
mod documentation;
mod identity;
mod index_convergence;
pub(crate) mod recycled_user;
mod registries;
mod releases;
mod runtime;
mod tenancy;
mod topology;

struct PausedReindexer {
    started: Arc<tokio::sync::Notify>,
    resume: Arc<tokio::sync::Notify>,
    completed: Arc<tokio::sync::Notify>,
}

#[async_trait::async_trait]
impl Reindexer for PausedReindexer {
    async fn reindex(&self, _registry: &RegistryRecord) -> Result<Option<String>> {
        self.started.notify_one();
        self.resume.notified().await;
        self.completed.notify_one();
        Ok(None)
    }
}

#[tokio::test]
async fn hybrid_signed_image_uses_the_verified_placement_without_streaming_to_native() {
    use crate::service::ReadAuthorization;
    use crate::service::RegistryServeOutcome;
    use aos_hub_db::hybrid_ingress::HYBRID_DELIVERY_HEADER;
    use aos_hub_db::hybrid_ingress::HybridDeliveryTarget;
    use aos_hub_model::delivery_http::DeliveryMethod;

    let (mut service, registry, path, _calls) = image_metadata_service("public").await;
    let object = service
        .db
        .system_image_object_by_key(registry.id, &path)
        .await
        .unwrap()
        .unwrap();
    let size = match object {
        aos_hub_db::db::IndexedSystemImageObject::Disk(image) => image.delivery.byte_size,
        aos_hub_db::db::IndexedSystemImageObject::ImageInfo(image) => {
            image.delivery.artifact_contract.document.byte_size
        }
    };
    let placement = service
        .db
        .list_surface_placements(SurfaceTarget::Registry(registry.id))
        .await
        .unwrap()
        .remove(0);
    let indexed_etag = service
        .db
        .registry_image_placement_etag(registry.id, placement.id, &path)
        .await
        .unwrap()
        .unwrap();
    service.surface = Arc::new(InjectedSurfaceProvider {
        behaviors: Mutex::new(
            vec![FetchBehavior::Evidence {
                bytes: vec![0; size as usize],
                strong_etag: indexed_etag.clone(),
            }]
            .into(),
        ),
    });
    let mut service = service.with_hybrid_delivery();

    let response = service
        .registry_serve(
            ReadAuthorization::AuthorizationHeader(None),
            &registry,
            &path,
            image_http_request(DeliveryMethod::Get, Some(b"bytes=0-3")),
        )
        .await
        .unwrap();
    let RegistryServeOutcome::Response(response) = response else {
        panic!("hybrid image should issue a delivery grant");
    };
    let encoded = response.headers()[HYBRID_DELIVERY_HEADER].to_str().unwrap();
    let target: HybridDeliveryTarget = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(target.object_size, size);
    assert_eq!(target.object_etag, indexed_etag);
    let image = target.planned_response.unwrap();
    assert_eq!(image.status, 206);
    assert_eq!((image.start, image.end), (0, 3));
    assert_eq!(image.headers["content-range"], format!("bytes 0-3/{size}"));
    assert_eq!(image.headers["content-length"], "4");
    assert!(
        axum::body::to_bytes(response.into_body(), 1)
            .await
            .unwrap()
            .is_empty()
    );

    service.surface = Arc::new(InjectedSurfaceProvider {
        behaviors: Mutex::new(
            vec![FetchBehavior::Evidence {
                bytes: vec![0; size as usize],
                strong_etag: indexed_etag,
            }]
            .into(),
        ),
    });
    let credentialed = service
        .registry_serve(
            ReadAuthorization::PreauthorizedSession,
            &registry,
            &path,
            image_http_request(DeliveryMethod::Get, None),
        )
        .await
        .unwrap();
    let RegistryServeOutcome::Response(credentialed) = credentialed else {
        panic!("credentialed image should issue a delivery grant");
    };
    let encoded = credentialed.headers()[HYBRID_DELIVERY_HEADER]
        .to_str()
        .unwrap();
    let target: HybridDeliveryTarget = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(target.cache_control, "private, no-store");
    assert_eq!(
        target.planned_response.unwrap().headers["vary"],
        "Authorization, Cookie"
    );

    service.surface = Arc::new(InjectedSurfaceProvider {
        behaviors: Mutex::new(
            vec![FetchBehavior::Evidence {
                bytes: vec![0; size as usize],
                strong_etag: "different-object-version".into(),
            }]
            .into(),
        ),
    });
    assert!(
        service
            .registry_serve(
                ReadAuthorization::AuthorizationHeader(None),
                &registry,
                &path,
                image_http_request(DeliveryMethod::Get, None),
            )
            .await
            .is_err()
    );
}

#[tokio::test]
async fn ctl3_exact_plan_retry_succeeds_after_permission_revocation_and_state_drift() {
    let (service, db, _, auth) = injected_service(vec![], vec![]).await;
    let owner_id = db
        .user_by_email("writer@example.test")
        .await
        .unwrap()
        .unwrap();
    let backup = db
        .create_user("backup-ctl3@example.test", None)
        .await
        .unwrap();
    db.grant_membership("user", backup, "instance", Role::Owner.as_str())
        .await
        .unwrap();
    let org_id = db.create_org("ctl3-org", "CTL3 Org").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    db.grant_membership("user", backup, &org.stable_id, Role::Owner.as_str())
        .await
        .unwrap();
    db.create_managed_registry(org_id, "", "pkgs", "private", &[], false)
        .await
        .unwrap();
    let registry = db.registry_by_slug("ctl3-org/pkgs").await.unwrap().unwrap();

    // 1. Plan an organization update while authorized at version 1.
    let org_req = pb::PlanUpdateOrganizationRequest {
        slug: "ctl3-org".into(),
        display_name: "CTL3 Renamed".into(),
        expected_resource_version: org.resource_version.to_string(),
        idempotency_key: "ctl3-org-plan".into(),
    };
    let first_org_plan = service
        .plan_update_organization(Some(&auth), org_req.clone())
        .await
        .unwrap()
        .plan
        .unwrap();

    // 2. Plan a registry update while authorized at version 1.
    let reg_req = pb::PlanUpdateRegistryRequest {
        slug: registry.slug.clone(),
        visibility: "internal".into(),
        crawl_policy: String::new(),
        llms_txt_body: String::new(),
        trust_keys: vec![],
        update_mask: vec!["visibility".into()],
        expected_resource_version: registry.resource_version.to_string(),
        idempotency_key: "ctl3-reg-plan".into(),
    };
    let first_reg_plan = service
        .plan_update_registry(Some(&auth), reg_req.clone())
        .await
        .unwrap()
        .plan
        .unwrap();

    // Mutate underlying state AND revoke the caller's permission.
    db.fixture_backend()
        .execute(
            "UPDATE orgs SET name = 'Moved Name', resource_version = resource_version + 1 WHERE id = ?1",
            &[aos_hub_db::value::Value::Int(org_id)],
        )
        .await
        .unwrap();
    db.revoke_membership("user", owner_id, "instance")
        .await
        .unwrap();

    // Exact retries return the original plans even after state drift and
    // permission revocation (CTL-3).
    let replayed_org_plan = service
        .plan_update_organization(Some(&auth), org_req.clone())
        .await
        .unwrap()
        .plan
        .unwrap();
    assert_eq!(replayed_org_plan.plan_id, first_org_plan.plan_id);

    let replayed_reg_plan = service
        .plan_update_registry(Some(&auth), reg_req.clone())
        .await
        .unwrap()
        .plan
        .unwrap();
    assert_eq!(replayed_reg_plan.plan_id, first_reg_plan.plan_id);

    // Reusing the same idempotency key with a different input is refused.
    let mut mismatched = org_req.clone();
    mismatched.display_name = "Different Name".into();
    assert!(matches!(
        service
            .plan_update_organization(Some(&auth), mismatched)
            .await,
        Err(RpcError::FailedPrecondition(_))
    ));

    // A brand-new plan request without permission is still refused.
    let mut fresh = org_req;
    fresh.idempotency_key = "ctl3-org-plan-new".into();
    assert!(matches!(
        service.plan_update_organization(Some(&auth), fresh).await,
        Err(RpcError::PermissionDenied(_))
    ));
}

#[tokio::test]
async fn ctl2_ctl5_atomic_control_plan_apply_enforces_expiry_incarnation_and_stale_version() {
    let (service, db, _, auth) = injected_service(vec![], vec![]).await;
    let owner_id = db
        .user_by_email("writer@example.test")
        .await
        .unwrap()
        .unwrap();
    let org_id = db.create_org("ctl2-org", "Original").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();

    // Plan two competing updates at version 1.
    let plan_a = service
        .plan_update_organization(
            Some(&auth),
            pb::PlanUpdateOrganizationRequest {
                slug: "ctl2-org".into(),
                display_name: "Winner".into(),
                expected_resource_version: org.resource_version.to_string(),
                idempotency_key: "ctl2-plan-a".into(),
            },
        )
        .await
        .unwrap()
        .plan
        .unwrap();
    let plan_b = service
        .plan_update_organization(
            Some(&auth),
            pb::PlanUpdateOrganizationRequest {
                slug: "ctl2-org".into(),
                display_name: "Loser".into(),
                expected_resource_version: org.resource_version.to_string(),
                idempotency_key: "ctl2-plan-b".into(),
            },
        )
        .await
        .unwrap()
        .plan
        .unwrap();
    let plan_expired = service
        .plan_update_organization(
            Some(&auth),
            pb::PlanUpdateOrganizationRequest {
                slug: "ctl2-org".into(),
                display_name: "Expired".into(),
                expected_resource_version: org.resource_version.to_string(),
                idempotency_key: "ctl2-plan-expired".into(),
            },
        )
        .await
        .unwrap()
        .plan
        .unwrap();

    // 1. Expired plan fails in SQL without stranding apply_idempotency_key.
    db.fixture_backend()
        .execute(
            "UPDATE topology_plans SET created_at = 1, expires_at = 2 WHERE plan_id = ?1",
            &[aos_hub_db::value::Value::Text(plan_expired.plan_id.clone())],
        )
        .await
        .unwrap();
    assert!(
        service
            .apply_update_organization(
                Some(&auth),
                pb::ApplyOrganizationMutationRequest {
                    plan_id: plan_expired.plan_id.clone(),
                    confirmation_hash: plan_expired.confirmation_hash.clone(),
                    idempotency_key: "apply-expired".into(),
                },
            )
            .await
            .is_err()
    );
    assert!(
        db.topology_plan(&plan_expired.plan_id)
            .await
            .unwrap()
            .unwrap()
            .apply_idempotency_key
            .is_none()
    );

    // 2. Plan A commits atomically; exact same-key retry replays the stored result.
    let applied = service
        .apply_update_organization(
            Some(&auth),
            pb::ApplyOrganizationMutationRequest {
                plan_id: plan_a.plan_id.clone(),
                confirmation_hash: plan_a.confirmation_hash.clone(),
                idempotency_key: "apply-a".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        applied.organization.as_ref().unwrap().display_name,
        "Winner"
    );
    let replayed = service
        .apply_update_organization(
            Some(&auth),
            pb::ApplyOrganizationMutationRequest {
                plan_id: plan_a.plan_id.clone(),
                confirmation_hash: plan_a.confirmation_hash.clone(),
                idempotency_key: "apply-a".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(replayed, applied);

    // 3. Plan B fails on stale resource_version in the committing SQL batch and
    // is NOT stranded reserved.
    assert!(
        service
            .apply_update_organization(
                Some(&auth),
                pb::ApplyOrganizationMutationRequest {
                    plan_id: plan_b.plan_id.clone(),
                    confirmation_hash: plan_b.confirmation_hash.clone(),
                    idempotency_key: "apply-b".into(),
                },
            )
            .await
            .is_err()
    );
    let plan_b_row = db.topology_plan(&plan_b.plan_id).await.unwrap().unwrap();
    assert!(plan_b_row.applied_at.is_none());
    assert!(plan_b_row.apply_idempotency_key.is_none());

    // 4. Plan planned before actor incarnation rotation is refused on apply.
    let current = db.org_by_id(org_id).await.unwrap().unwrap();
    let plan_rotated = service
        .plan_update_organization(
            Some(&auth),
            pb::PlanUpdateOrganizationRequest {
                slug: "ctl2-org".into(),
                display_name: "Rotated".into(),
                expected_resource_version: current.resource_version.to_string(),
                idempotency_key: "ctl2-plan-rotated".into(),
            },
        )
        .await
        .unwrap()
        .plan
        .unwrap();
    let new_incarnation = uuid::Uuid::new_v4().to_string();
    db.fixture_backend()
        .execute(
            "UPDATE users SET principal_incarnation = ?2 WHERE id = ?1",
            &[
                aos_hub_db::value::Value::Int(owner_id),
                aos_hub_db::value::Value::Text(new_incarnation),
            ],
        )
        .await
        .unwrap();
    assert!(
        service
            .apply_update_organization(
                Some(&auth),
                pb::ApplyOrganizationMutationRequest {
                    plan_id: plan_rotated.plan_id.clone(),
                    confirmation_hash: plan_rotated.confirmation_hash.clone(),
                    idempotency_key: "apply-rotated".into(),
                },
            )
            .await
            .is_err()
    );
    assert_eq!(db.org_by_id(org_id).await.unwrap().unwrap().name, "Winner");
}

#[tokio::test]
async fn ctl2_ctl3_ctl5_ctl13_secondary_plan_families_replay_atomic_commit_and_audit() {
    let (service, db, _, auth) = injected_service(vec![], vec![]).await;
    let owner_id = db
        .user_by_email("writer@example.test")
        .await
        .unwrap()
        .unwrap();
    let org_id = db.create_org("sec-ctl-org", "Secondary CTL").await.unwrap();
    let org_scope = db.org_by_id(org_id).await.unwrap().unwrap().stable_id;

    // 1. Instance settings plan + atomic apply with in-transaction audit (`CTL-2`, `CTL-3`, `CTL-13`).
    let initial_settings = service
        .get_instance_settings(Some(&auth), pb::GetInstanceSettingsRequest {})
        .await
        .unwrap();
    let cfg_req = pb::PlanSetInstanceSettingsRequest {
        values: std::collections::HashMap::from([(
            "site_title".to_string(),
            "Wave 5 Hub".to_string(),
        )]),
        clear: Vec::new(),
        expected_resource_version: initial_settings.resource_version,
        idempotency_key: "sec-cfg-plan-1".into(),
    };
    let cfg_plan = service
        .plan_set_instance_settings(Some(&auth), cfg_req.clone())
        .await
        .unwrap()
        .plan
        .unwrap();

    // Also create a project plan and a network-policy plan before revoking permissions.
    let proj_req = pb::PlanCreateProjectRequest {
        org_slug: "sec-ctl-org".into(),
        path: "sec-proj".into(),
        name: "Secondary Project".into(),
        expected_resource_version: String::new(),
        idempotency_key: "sec-proj-plan-1".into(),
    };
    let proj_plan = service
        .plan_create_project(Some(&auth), proj_req.clone())
        .await
        .unwrap()
        .plan
        .unwrap();

    let np_req = pb::PlanNetworkPolicyMutationRequest {
        stable_id: "netpol:sec-ctl".into(),
        owner_scope_key: org_scope.clone(),
        name: "Secondary Boundary".into(),
        kind: "source_allowlist".into(),
        identity: Some(pb::NetworkPolicyIdentity {
            identity: Some(pb::network_policy_identity::Identity::SourceAllowlistId(
                "allowlist-sec-1".into(),
            )),
        }),
        initial_revision: Some(pb::NetworkPolicyRevisionSpec {
            protected_transport_required: true,
            trusted_ingress: Some(pb::TrustedIngressConfiguration {
                configuration: Some(pb::trusted_ingress_configuration::Configuration::None(true)),
            }),
            source_allowlist_cidrs: vec!["203.0.113.0/24".into()],
            probe_location_configuration_ref: "probe:default".into(),
        }),
        expected_resource_version: String::new(),
        idempotency_key: "sec-np-plan-1".into(),
    };
    let np_auth = {
        let jwt_keys = JwtKeys::from_secret(b"injected-write-flow-test-key");
        let np_authority = crate::service::authentication::provisioned_test_auth(
            &db,
            Principal::user(owner_id),
            Scope::root(),
            &[Permission::NetworkPolicyManage],
        )
        .await;
        format!("Bearer {}", jwt_keys.mint(&np_authority, 3600).unwrap())
    };
    let np_plan = service
        .plan_create_network_policy(Some(&np_auth), np_req.clone())
        .await
        .unwrap()
        .plan
        .unwrap();

    // Add a second instance owner so we can revoke `owner_id`'s membership.
    let backup_owner = db
        .create_user("backup-owner@example.test", None)
        .await
        .unwrap();
    db.grant_membership("user", backup_owner, "instance", "owner")
        .await
        .unwrap();

    // Revoke root permission: exact plan retries across all three secondary
    // families must still replay their reviewed plan (`CTL-3`).
    db.revoke_membership("user", owner_id, "instance")
        .await
        .unwrap();
    assert_eq!(
        service
            .plan_set_instance_settings(Some(&auth), cfg_req)
            .await
            .unwrap()
            .plan
            .unwrap()
            .plan_id,
        cfg_plan.plan_id
    );
    assert_eq!(
        service
            .plan_create_project(Some(&auth), proj_req)
            .await
            .unwrap()
            .plan
            .unwrap()
            .plan_id,
        proj_plan.plan_id
    );
    assert_eq!(
        service
            .plan_create_network_policy(Some(&np_auth), np_req)
            .await
            .unwrap()
            .plan
            .unwrap()
            .plan_id,
        np_plan.plan_id
    );

    // Denied apply does NOT strand apply_idempotency_key or write an audit row.
    assert!(
        service
            .apply_set_instance_settings(
                Some(&auth),
                pb::ApplyTopologyPlanRequest {
                    plan_id: cfg_plan.plan_id.clone(),
                    confirmation_hash: cfg_plan.confirmation_hash.clone(),
                    idempotency_key: "sec-cfg-apply-denied".into(),
                },
            )
            .await
            .is_err()
    );
    assert!(
        db.topology_plan(&cfg_plan.plan_id)
            .await
            .unwrap()
            .unwrap()
            .apply_idempotency_key
            .is_none()
    );
    assert!(
        db.list_audit("instance")
            .await
            .unwrap()
            .iter()
            .all(|row| row.action != "instance.settings")
    );

    // Restore root permission and apply all three plans atomically.
    db.grant_membership("user", owner_id, "instance", "owner")
        .await
        .unwrap();

    let cfg_applied = service
        .apply_set_instance_settings(
            Some(&auth),
            pb::ApplyTopologyPlanRequest {
                plan_id: cfg_plan.plan_id.clone(),
                confirmation_hash: cfg_plan.confirmation_hash.clone(),
                idempotency_key: "sec-cfg-apply-1".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        cfg_applied.settings.as_ref().unwrap().site_title,
        "Wave 5 Hub"
    );
    assert!(
        db.list_audit("instance")
            .await
            .unwrap()
            .iter()
            .any(|row| row.action == "instance.settings"),
        "instance.settings audit row must commit atomically with instance_config update"
    );

    let proj_applied = service
        .apply_create_project(
            Some(&auth),
            pb::ApplyProjectMutationRequest {
                plan_id: proj_plan.plan_id.clone(),
                confirmation_hash: proj_plan.confirmation_hash.clone(),
                idempotency_key: "sec-proj-apply-1".into(),
            },
        )
        .await
        .unwrap();
    let proj_replayed = service
        .apply_create_project(
            Some(&auth),
            pb::ApplyProjectMutationRequest {
                plan_id: proj_plan.plan_id.clone(),
                confirmation_hash: proj_plan.confirmation_hash.clone(),
                idempotency_key: "sec-proj-apply-1".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(proj_replayed, proj_applied);

    let np_applied = service
        .create_network_policy(
            Some(&np_auth),
            pb::ApplyNetworkPolicyMutationRequest {
                plan_id: np_plan.plan_id.clone(),
                confirmation_hash: np_plan.confirmation_hash.clone(),
                idempotency_key: "sec-np-apply-1".into(),
            },
        )
        .await
        .unwrap();
    let np_replayed = service
        .create_network_policy(
            Some(&np_auth),
            pb::ApplyNetworkPolicyMutationRequest {
                plan_id: np_plan.plan_id.clone(),
                confirmation_hash: np_plan.confirmation_hash.clone(),
                idempotency_key: "sec-np-apply-1".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(np_replayed, np_applied);
}
