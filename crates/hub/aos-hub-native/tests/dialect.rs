//! Database dialect contract tests.
//!
//! The same exercise — build the full schema, then drive a representative
//! cross-section of [`Database`](aos_hub_native::db::Database) methods — is
//! run against every backend the build supports:
//!
//! - **sqlite** always, in-memory and hermetic.
//! - **postgres** when `AOS_HUB_TEST_PG_URL` is set and the crate is built
//!   with `--features postgres`.
//! - **mysql** when `AOS_HUB_TEST_MYSQL_URL` is set and the crate is built
//!   with `--features mysql`.
//!
//! Developer runs may omit either live server. The hermetic package gate builds
//! with `required-live-dialects`, which makes a missing feature or URL a hard
//! failure. The pg/mysql cases drop and recreate a clean schema before
//! connecting, so repeated runs against long-lived servers are idempotent. The
//! mysql case also interrupts the production baseline at several DDL and seed
//! boundaries, then reopens it through the normal migration path.
//!
//! Run the live cases with, e.g.:
//!
//! ```text
//! AOS_HUB_TEST_PG_URL=postgresql://postgres:hub@localhost:55432/hubtest \
//! AOS_HUB_TEST_MYSQL_URL=mysql://root:hub@localhost:55306/hubtest \
//!   cargo test -p aos-hub-native --features postgres,mysql --test dialect -- --nocapture
//! ```

#[cfg(all(
    feature = "required-live-dialects",
    not(all(feature = "postgres", feature = "mysql"))
))]
compile_error!("required-live-dialects requires both postgres and mysql features");

use aos_hub_db::db::BeginCacheGcGeneration;
use aos_hub_db::db::CacheGcCoverageError;
use aos_hub_db::db::CacheInventoryNarinfoCandidate;
use aos_hub_db::db::CacheObjectPresenceObservation;
use aos_hub_db::db::EndpointHostInput;
use aos_hub_db::db::EndpointRevisionSpec;
use aos_hub_db::db::GatewayRevisionSpec;
use aos_hub_db::db::GrantResource;
use aos_hub_db::db::IndexOciRepositoryCatalog;
use aos_hub_db::db::NewBindingWriteRevision;
use aos_hub_db::db::OciCatalogObject;
use aos_hub_db::db::OciCatalogProjection;
use aos_hub_db::db::SurfacePlacementRecord;
use aos_hub_db::db::SurfaceTarget;
use aos_hub_native::db::Database;
use aos_hub_native::domain::{Permission, Principal};
use aos_oci_types::{
    Annotations, Descriptor, ImageIndex, ImageManifest, ManifestReference, MediaType, Platform,
    RepositoryName, Sha256Digest, Tag,
};

mod common;
#[path = "dialect/incarnation.rs"]
mod incarnation;
#[path = "dialect/storage_authority.rs"]
mod storage_authority;

fn oci_descriptor(media_type: MediaType, bytes: &[u8]) -> Descriptor {
    Descriptor {
        media_type,
        digest: Sha256Digest::digest(bytes),
        size: bytes.len() as u64,
        urls: Vec::new(),
        annotations: Annotations::new(),
        data: None,
        artifact_type: None,
        platform: None,
    }
}

/// Checks scoped selectors, grant opt-in, and cursors on every live dialect.
async fn exercise_scoped_topology_lists(db: &Database, binding_id: i64) {
    let consumer_id = db
        .create_org("topology-list-consumer", "Topology list consumer")
        .await
        .unwrap();
    let consumer = db.org_by_id(consumer_id).await.unwrap().unwrap();
    let boundary_resource = GrantResource::NetworkPolicy {
        id: "instance:public",
    };
    let boundary_grant = db
        .grant_consumer_scope(
            boundary_resource,
            &consumer.stable_id,
            "explicit",
            "test",
            "request:topology-list-boundary",
        )
        .await
        .unwrap();

    assert_eq!(
        db.list_network_policies_page("instance", 1, None, false)
            .await
            .unwrap()
            .records[0]
            .id,
        "instance:public"
    );
    assert!(
        db.list_network_policies_page(&consumer.stable_id, 1, None, false)
            .await
            .unwrap()
            .records
            .is_empty()
    );
    let granted_boundaries = db
        .list_network_policies_page(&consumer.stable_id, 1, None, true)
        .await
        .unwrap();
    assert_eq!(granted_boundaries.records.len(), 1);
    assert_eq!(granted_boundaries.records[0].id, "instance:public");
    assert!(granted_boundaries.next_cursor.is_none());
    assert!(
        db.list_network_policies_page(&consumer.stable_id, 1, Some("instance:public"), true)
            .await
            .unwrap()
            .records
            .is_empty()
    );

    for (index, name) in ["a", "b"].into_iter().enumerate() {
        let endpoint_id = format!("endpoint:topology-list-{name}");
        db.create_endpoint(
            &endpoint_id,
            "instance",
            None,
            "http",
            &EndpointHostInput::Ipv4([93, 184, 216, 1]),
            8421 + index as u16,
            "instance:public",
            &EndpointRevisionSpec {
                boundary_revision: 1,
                ingress_kind: "layer7".to_string(),
                listener_configuration: format!("listener:topology-list-{name}"),
                tls_configuration: "{}".to_string(),
                probe_configuration: "{\"provider\":\"native_file\",\"signerSecretRef\":\"test-probe-key\",\"publicKey\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}".to_string(),
            },
            Some(1),
            "test",
            &format!("request:topology-list-endpoint-{name}"),
        )
        .await
        .unwrap();
        let endpoint_resource = GrantResource::Endpoint {
            id: &endpoint_id,
            generation: 1,
        };
        db.grant_consumer_scope(
            endpoint_resource,
            &consumer.stable_id,
            "explicit",
            "test",
            &format!("request:topology-list-endpoint-grant-{name}"),
        )
        .await
        .unwrap();

        let gateway_id = format!("gateway:topology-list-{name}");
        db.create_gateway(
            &gateway_id,
            "instance",
            None,
            &GatewayRevisionSpec {
                binding_id,
                endpoint_id,
                endpoint_generation: 1,
                client_base_path: format!("/topology-list-{name}"),
                origin_prefix: "/objects".to_string(),
                access_policy_kind: "public".to_string(),
                access_boundary_id: None,
                access_boundary_revision: None,
                external_provider_kind: None,
                external_provider_resource_id: None,
                external_provider_revision: None,
                access_policy_json: r#"{"public":true}"#.to_string(),
            },
            "test",
        )
        .await
        .unwrap();
        db.grant_consumer_scope(
            GrantResource::Gateway {
                id: &gateway_id,
                generation: 1,
            },
            &consumer.stable_id,
            "explicit",
            "test",
            &format!("request:topology-list-gateway-grant-{name}"),
        )
        .await
        .unwrap();
    }

    for include_granted in [false, true] {
        assert_eq!(
            db.list_endpoints_page("instance", 10, None, include_granted)
                .await
                .unwrap()
                .records
                .len(),
            2
        );
        assert_eq!(
            db.list_gateways_page("instance", 10, None, include_granted)
                .await
                .unwrap()
                .records
                .len(),
            2
        );
    }
    assert!(
        db.list_endpoints_page(&consumer.stable_id, 10, None, false)
            .await
            .unwrap()
            .records
            .is_empty()
    );
    assert!(
        db.list_gateways_page(&consumer.stable_id, 10, None, false)
            .await
            .unwrap()
            .records
            .is_empty()
    );

    let first_endpoints = db
        .list_endpoints_page(&consumer.stable_id, 1, None, true)
        .await
        .unwrap();
    assert_eq!(first_endpoints.records[0].id, "endpoint:topology-list-a");
    assert_eq!(
        first_endpoints.next_cursor.as_deref(),
        Some("endpoint:topology-list-a")
    );
    let next_endpoints = db
        .list_endpoints_page(
            &consumer.stable_id,
            1,
            first_endpoints.next_cursor.as_deref(),
            true,
        )
        .await
        .unwrap();
    assert_eq!(next_endpoints.records[0].id, "endpoint:topology-list-b");
    assert!(next_endpoints.next_cursor.is_none());

    let first_gateways = db
        .list_gateways_page(&consumer.stable_id, 1, None, true)
        .await
        .unwrap();
    assert_eq!(first_gateways.records[0].id, "gateway:topology-list-a");
    assert_eq!(
        first_gateways.next_cursor.as_deref(),
        Some("gateway:topology-list-a")
    );
    let next_gateways = db
        .list_gateways_page(
            &consumer.stable_id,
            1,
            first_gateways.next_cursor.as_deref(),
            true,
        )
        .await
        .unwrap();
    assert_eq!(next_gateways.records[0].id, "gateway:topology-list-b");
    assert!(next_gateways.next_cursor.is_none());

    db.revoke_consumer_scope(
        boundary_resource,
        &consumer.stable_id,
        boundary_grant.resource_version,
        "test",
        "request:topology-list-boundary-revoke",
    )
    .await
    .unwrap();
    assert!(
        db.list_network_policies_page(&consumer.stable_id, 10, None, true)
            .await
            .unwrap()
            .records
            .is_empty()
    );
}

/// Races exact catalog replays at a barrier and proves digest-scoped charging.
async fn exercise_oci_catalog_race(
    db: &Database,
    org_id: i64,
    registry_id: i64,
    placement: &SurfacePlacementRecord,
) {
    let config = oci_descriptor(MediaType::OciImageConfig, b"{}");
    let layer = oci_descriptor(MediaType::OciLayerGzip, b"dialect-layer");
    let manifest = ImageManifest {
        schema_version: 2,
        media_type: Some(MediaType::OciImageManifest),
        artifact_type: None,
        config: config.clone(),
        layers: vec![layer.clone()],
        subject: None,
        annotations: Annotations::new(),
    };
    let manifest_bytes = aos_oci_types::to_canonical_json(&manifest).unwrap();
    let mut manifest_descriptor = oci_descriptor(MediaType::OciImageManifest, &manifest_bytes);
    manifest_descriptor.platform = Some(Platform::linux_amd64());
    let index = ImageIndex {
        schema_version: 2,
        media_type: Some(MediaType::OciImageIndex),
        artifact_type: None,
        manifests: vec![manifest_descriptor.clone()],
        subject: None,
        annotations: Annotations::new(),
    };
    let index_bytes = aos_oci_types::to_canonical_json(&index).unwrap();
    let root = oci_descriptor(MediaType::OciImageIndex, &index_bytes);
    let catalog = IndexOciRepositoryCatalog {
        registry_id,
        placement_id: placement.id,
        // Exercise the concurrent first-push repository creation path rather
        // than racing catalog admission into an already-created repository.
        repository: RepositoryName::parse("first/push-race").unwrap(),
        objects: vec![
            OciCatalogObject {
                descriptor: root.clone(),
                projection: Some(OciCatalogProjection::Index(index)),
            },
            OciCatalogObject {
                descriptor: manifest_descriptor,
                projection: Some(OciCatalogProjection::Manifest {
                    document: manifest,
                    platform: Some(Platform::linux_amd64()),
                    image_config: None,
                }),
            },
            OciCatalogObject {
                descriptor: config.clone(),
                projection: None,
            },
            OciCatalogObject {
                descriptor: layer.clone(),
                projection: None,
            },
        ],
        root_digest: root.digest,
        tag: Some(Tag::parse("catalog-race").unwrap()),
        source_kind: "manual".to_string(),
        actor_id: "test:dialect-catalog-race".to_string(),
        observed_at: 1_800_000_000,
    };
    for object in &catalog.objects {
        db.record_oci_uploaded_object(
            registry_id,
            placement.id,
            object.descriptor.digest,
            object.descriptor.size,
            &format!("dialect-{}", object.descriptor.digest.encoded()),
            catalog.observed_at,
        )
        .await
        .unwrap();
    }

    let before = db.org_usage(org_id).await.unwrap();
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    let first_barrier = std::sync::Arc::clone(&barrier);
    let second_barrier = std::sync::Arc::clone(&barrier);
    let first = async {
        first_barrier.wait().await;
        db.index_oci_repository_catalog(&catalog).await
    };
    let second = async {
        second_barrier.wait().await;
        db.index_oci_repository_catalog(&catalog).await
    };
    let (first, second) = tokio::join!(first, second);
    first.unwrap();
    second.unwrap();

    let expected_bytes = catalog
        .objects
        .iter()
        .map(|object| object.descriptor.size as i64)
        .sum::<i64>();
    let after = db.org_usage(org_id).await.unwrap();
    assert_eq!(after.used_bytes - before.used_bytes, expected_bytes);
    assert_eq!(after.object_count - before.object_count, 4);
    let repository = db
        .oci_repository(registry_id, &catalog.repository)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        db.oci_repository_closed_graph(repository.id, &[root])
            .await
            .unwrap()
            .len(),
        4
    );
    let indexed_root = db
        .oci_manifest_for_repository(
            repository.id,
            &ManifestReference::Tag(Tag::parse("catalog-race").unwrap()),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(indexed_root.digest, catalog.root_digest);
    assert_eq!(indexed_root.artifact_type, None);
    assert_eq!(indexed_root.subject_digest, None);
    assert_eq!(indexed_root.config_digest, None);
    assert_eq!(indexed_root.platform, None);
}

/// Stages one complete NAR/narinfo candidate for a placement inventory scan.
async fn stage_dialect_inventory_candidate(
    db: &Database,
    cache_id: i64,
    generation: i64,
    placement_id: i64,
    owner_token: &str,
    identity_digest: &str,
) {
    let narinfo_key = "deadbeef.narinfo";
    let nar_key = "nar/dialect.nar.zst";
    let narinfo_hash = "a".repeat(64);
    let nar_hash = "b".repeat(64);
    for (object_key, content_hash, size) in [
        (narinfo_key, narinfo_hash.as_str(), 96),
        (nar_key, nar_hash.as_str(), 3),
    ] {
        db.stage_cache_surface_object_identity(
            cache_id,
            generation,
            placement_id,
            owner_token,
            object_key,
            content_hash,
            size,
        )
        .await
        .unwrap();
        db.stage_cache_object_presence(
            owner_token,
            &CacheObjectPresenceObservation {
                provider_version: Some("inventory-upload-one".into()),
                cache_id,
                object_key: object_key.to_string(),
                placement_id,
                state: "present".to_string(),
                observed_hash: Some(content_hash.to_string()),
                observed_size: Some(size),
                etag: Some(format!("dialect-{placement_id}-{object_key}")),
                inventory_generation: generation,
                observed_at: 20,
            },
        )
        .await
        .unwrap();
    }
    db.stage_cache_inventory_narinfo_candidate(
        owner_token,
        &CacheInventoryNarinfoCandidate {
            cache_id,
            generation,
            placement_id,
            store_hash: "deadbeef".to_string(),
            store_name: "deadbeef-dialect-1.0".to_string(),
            identity_digest: identity_digest.to_string(),
            narinfo_object_key: narinfo_key.to_string(),
            nar_object_key: nar_key.to_string(),
            nar_hash: "sha256:nar-dialect".to_string(),
            nar_size: 5,
            file_hash: nar_hash,
            file_size: 3,
            compression: "zstd".to_string(),
            deriver: None,
            signature: None,
            content_address: None,
            references: Vec::new(),
            published_at: 20,
        },
    )
    .await
    .unwrap();
    db.stage_cache_inventory_manifest(
        cache_id,
        generation,
        placement_id,
        owner_token,
        &format!("dialect-placement-{placement_id}"),
        2,
        20,
    )
    .await
    .unwrap();
}

/// Exercises atomic multi-placement inventory publication and fail-closed GC.
async fn exercise_topology_inventory_and_gc(
    db: &Database,
    cache_id: i64,
    placements: &[SurfacePlacementRecord],
) {
    assert_eq!(placements.len(), 2);
    let owner_token = "dialect-inventory-owner";
    db.begin_cache_inventory_topology(cache_id, 2, 0, owner_token, 10, 100)
        .await
        .unwrap();
    assert!(
        db.begin_cache_inventory_topology(cache_id, 2, 0, "dialect-inventory-rival", 11, 130)
            .await
            .is_err()
    );
    db.heartbeat_cache_inventory_topology(cache_id, 2, owner_token, 12, 140)
        .await
        .unwrap();
    stage_dialect_inventory_candidate(
        db,
        cache_id,
        2,
        placements[0].id,
        owner_token,
        &"c".repeat(64),
    )
    .await;
    stage_dialect_inventory_candidate(
        db,
        cache_id,
        2,
        placements[1].id,
        owner_token,
        &"d".repeat(64),
    )
    .await;
    assert!(
        db.publish_cache_inventory_topology(
            cache_id,
            2,
            owner_token,
            "dialect-conflicting-inventory",
            0,
            "dialect-conflicting-publication",
            21,
        )
        .await
        .is_err(),
        "cross-placement metadata drift must roll the publication back"
    );
    assert!(
        db.normalized_cache_object(cache_id, "deadbeef")
            .await
            .unwrap()
            .is_none()
    );
    db.fail_cache_inventory_topology(cache_id, 2, owner_token)
        .await
        .unwrap();

    db.begin_cache_inventory_topology(cache_id, 2, 0, owner_token, 30, 120)
        .await
        .unwrap();
    for placement in placements {
        stage_dialect_inventory_candidate(
            db,
            cache_id,
            2,
            placement.id,
            owner_token,
            &"e".repeat(64),
        )
        .await;
    }
    db.publish_cache_inventory_topology(
        cache_id,
        2,
        owner_token,
        "dialect-corrected-inventory",
        0,
        "dialect-corrected-publication",
        40,
    )
    .await
    .unwrap();
    let object = db
        .normalized_cache_object(cache_id, "deadbeef")
        .await
        .unwrap()
        .expect("corrected inventory publishes one normalized object");
    for placement in placements {
        let evidence = db
            .reusable_placement_scan_evidence(placement.id)
            .await
            .unwrap();
        assert_eq!(evidence.len(), 2);
        assert!(
            evidence.iter().all(|object| {
                object.provider_version.as_deref() == Some("inventory-upload-one")
            })
        );
    }

    let state = db.cache_gc_topology_state(cache_id).await.unwrap().unwrap();
    assert_eq!(state.inventory_generation, 2);
    assert_eq!(state.epoch, 1);
    assert!(!state.destructive_enabled);

    db.begin_cache_gc_generation(&BeginCacheGcGeneration {
        generation_id: "dialect-gc-incomplete".to_string(),
        cache_id,
        cutoff_at: 50,
        expected_epoch: state.epoch,
        created_at: 50,
    })
    .await
    .unwrap();
    db.stage_cache_gc_coverage_error(
        cache_id,
        "dialect-gc-incomplete",
        &CacheGcCoverageError {
            error_id: "dialect-missing-reference".to_string(),
            kind: "missing_reference".to_string(),
            store_hash: Some("deadbeef".to_string()),
            referenced_store_hash: Some("feedface".to_string()),
            detail: "dialect fixture deliberately omits one referenced object".to_string(),
        },
    )
    .await
    .unwrap();
    // CACHE-6: a mark with recorded coverage errors completes in an unclean
    // state without advancing `cache_gc_heads`, so it never publishes as the
    // active mark generation.
    db.complete_cache_gc_generation(cache_id, "dialect-gc-incomplete", 51)
        .await
        .unwrap();
    assert_eq!(
        db.cache_gc_topology_state(cache_id)
            .await
            .unwrap()
            .unwrap()
            .current_mark_generation_id,
        None,
        "coverage failure must prevent a GC mark generation from publishing"
    );

    db.begin_cache_gc_generation(&BeginCacheGcGeneration {
        generation_id: "dialect-gc-complete".to_string(),
        cache_id,
        cutoff_at: 60,
        expected_epoch: state.epoch,
        created_at: 60,
    })
    .await
    .unwrap();
    db.stage_cache_gc_mark(cache_id, "dialect-gc-complete", object.id)
        .await
        .unwrap();
    db.complete_cache_gc_generation(cache_id, "dialect-gc-complete", 61)
        .await
        .unwrap();
}

/// Configures one shared binding revision as the writer for both surfaces.
async fn configure_dialect_writers(
    db: &Database,
    binding_id: i64,
    registry_id: i64,
    registry_placement: &SurfacePlacementRecord,
    cache_id: i64,
    cache_placement: &SurfacePlacementRecord,
) -> (i64, i64) {
    let credential_generation =
        common::create_valid_write_credential(db, binding_id, "secret://dialect/write/v1").await;
    let revision = db
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id: binding_id,
            write_credential_generation: credential_generation,
            writes_supported: true,
            conditional_writes_supported: true,
            revision_fingerprint: "dialect-write-revision-v1".to_string(),
            capability_fingerprint: "dialect-writes-and-cas".to_string(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding_id, revision.revision, "valid", None, None)
        .await
        .unwrap();
    let binding_state = db.binding_write_state(binding_id).await.unwrap().unwrap();
    db.set_current_binding_write_revision(
        binding_id,
        revision.revision,
        binding_state.resource_version,
    )
    .await
    .unwrap();
    for (surface, placement, incarnation) in [
        (
            SurfaceTarget::Registry(registry_id),
            registry_placement,
            "dialect-registry-writer",
        ),
        (
            SurfaceTarget::BinaryCache(cache_id),
            cache_placement,
            "dialect-cache-writer",
        ),
    ] {
        db.bind_surface_placement_write_capability(placement.id, revision.revision)
            .await
            .unwrap();
        db.create_surface_write_authority(
            surface,
            incarnation,
            placement.id,
            placement.resource_version,
            placement.write_spec_version,
            revision.revision,
        )
        .await
        .unwrap();
        assert!(
            db.surface_placement(placement.id)
                .await
                .unwrap()
                .unwrap()
                .effective_write_enabled
        );
    }
    (revision.revision, credential_generation)
}

/// Exercises durable multipart admission, replay, conflict, and completion.
async fn exercise_topology_multipart(
    db: &Database,
    org_id: i64,
    cache_id: i64,
    cache_placement: &SurfacePlacementRecord,
    binding_revision: i64,
    credential_generation: i64,
) {
    let body_digest = "1".repeat(64);
    let other_digest = "2".repeat(64);
    let intended_hash = "3".repeat(64);

    let observing = db
        .begin_cache_write_ticket(
            "dialect-cache-multipart",
            cache_id,
            cache_placement.id,
            cache_placement.resource_version,
            binding_revision,
            credential_generation,
            "nar/multipart.nar.zst",
            3,
            "multipart",
            Some(org_id),
            0,
            0,
            1_000,
            100,
            None,
            None,
            None,
            &[],
        )
        .await
        .unwrap();
    let active = db
        .activate_cache_write_ticket(
            &observing.ticket_id,
            observing.resource_version,
            Some(org_id),
            3,
            1,
            None,
            Some(&intended_hash),
            101,
        )
        .await
        .unwrap();
    let active = db
        .claim_cache_write_backend_creation(
            &active.ticket_id,
            active.resource_version,
            "dialect-cache-create-token",
            200,
            102,
        )
        .await
        .unwrap();
    let active = db
        .attach_cache_write_backend_upload(
            &active.ticket_id,
            active.resource_version,
            "dialect-cache-create-token",
            "dialect-cache-backend-upload",
            103,
        )
        .await
        .unwrap();
    let admitted = db
        .admit_cache_write_part(
            &active.ticket_id,
            active.resource_version,
            1,
            3,
            &body_digest,
        )
        .await
        .unwrap();
    let replay = db
        .admit_cache_write_part(
            &admitted.ticket_id,
            admitted.resource_version,
            1,
            3,
            &body_digest,
        )
        .await
        .unwrap();
    assert_eq!(replay.uploaded_size, 3, "exact replay cannot double-charge");
    assert!(
        db.admit_cache_write_part(
            &replay.ticket_id,
            replay.resource_version,
            1,
            3,
            &other_digest,
        )
        .await
        .is_err()
    );
    db.confirm_cache_write_part(
        &replay.ticket_id,
        replay.resource_version,
        1,
        "cache-part-etag",
    )
    .await
    .unwrap();
    let active = db
        .cache_write_ticket(&replay.ticket_id)
        .await
        .unwrap()
        .unwrap();
    let completing = db
        .begin_cache_multipart_completion(&active.ticket_id, active.resource_version, 103)
        .await
        .unwrap();
    let completing = db
        .reconcile_cache_write_ticket_size(
            &completing.ticket_id,
            completing.resource_version,
            3,
            104,
        )
        .await
        .unwrap();
    db.complete_cache_write_ticket(&completing.ticket_id, completing.resource_version, 105)
        .await
        .unwrap();
}

/// Drives the representative cross-section of the `Database` surface against an
/// already-migrated handle, asserting the parity invariants that must hold on
/// every dialect.
///
/// Covers: org/user/service-account creation, membership grants and effective
/// scope resolution, token mint + validation, managed-registry creation,
/// multi-placement cache inventory publication + fail-closed GC, durable cache
/// multipart cache writes, a config change-set apply, audit record +
/// scoped list, and the webhook enqueue/list path.
async fn exercise(db: &Database) {
    // Mirror creation SSRF-validates its target; these
    // contract assertions use placeholder hosts, so opt out of the
    // local/internal-address rejection (the non-HTTP scheme rejection still
    // applies). Production never sets this.
    // SAFETY: test-only environment mutation serialized by test setup.
    unsafe {
        std::env::set_var("AOS_HUB_ALLOW_LOCAL_REMOTES", "1");
    }

    // -- orgs, projects, users -------------------------------------------------
    let org = db.create_org("acme", "Acme, Inc.").await.unwrap();
    assert_eq!(db.org_by_slug("acme").await.unwrap().unwrap().id, org);
    db.create_project(org, "infra", "Infrastructure")
        .await
        .unwrap();
    assert_eq!(db.list_projects(org).await.unwrap().len(), 1);

    let alice = db
        .create_user("alice@acme.com", Some("Alice"))
        .await
        .unwrap();
    assert_eq!(
        db.user_by_email("alice@acme.com").await.unwrap(),
        Some(alice)
    );
    assert_eq!(
        db.user_email(alice).await.unwrap().as_deref(),
        Some("alice@acme.com")
    );

    let ci = db.create_service_account(org, "ci").await.unwrap();
    assert_eq!(
        db.service_account_by_name(org, "ci").await.unwrap(),
        Some(ci)
    );

    // -- memberships + effective scopes ---------------------------------------
    let principal = Principal::user(alice);
    let org_scope = common::org_scope(db, "acme").await;
    let project_scope = common::project_scope(db, "acme", "infra").await;
    db.grant_membership(principal.kind.as_str(), principal.id, &org_scope, "admin")
        .await
        .unwrap();
    db.grant_membership(
        principal.kind.as_str(),
        principal.id,
        &project_scope,
        "maintainer",
    )
    .await
    .unwrap();
    let scopes = db.effective_scopes(principal).await.unwrap();
    assert_eq!(scopes.len(), 2, "two grants resolve");
    assert_eq!(
        db.list_memberships_for("user", alice).await.unwrap().len(),
        2
    );
    assert_eq!(db.list_members_of_scope(&org_scope).await.unwrap().len(), 1);

    // -- tokens ----------------------------------------------------------------
    let (token_id, secret) = db
        .create_token(
            principal,
            &project_scope,
            &[Permission::Read, Permission::Publish],
            Some("ci token"),
            None,
        )
        .await
        .unwrap();
    let auth = db
        .validate_token(&secret)
        .await
        .unwrap()
        .expect("freshly minted token validates");
    assert_eq!(auth.token_id, token_id);
    assert_eq!(auth.owner, principal);
    assert_eq!(auth.scope.as_str(), project_scope);
    assert_eq!(
        auth.permissions,
        vec![Permission::Read, Permission::Publish]
    );
    assert!(
        db.validate_token("aos_not_a_real_secret")
            .await
            .unwrap()
            .is_none(),
        "unknown secret rejected"
    );

    // -- binding + managed registry -----------------------------------
    let binding = common::create_local_binding(&db, org, "primary", "/srv/aos-hub").await;
    db.create_project(org, "infra/prod", "Production")
        .await
        .unwrap();
    let reg = db
        .create_managed_registry(
            org,
            "infra/prod",
            "cdn",
            "private",
            &["cdn:Ed25519:AAAA".to_string()],
            true,
        )
        .await
        .unwrap();
    let record = db
        .registry_by_scope("acme", "infra/prod", "cdn")
        .await
        .unwrap()
        .expect("managed registry resolves by scope");
    assert_eq!(record.id, reg);
    assert_eq!(record.visibility, "private");

    // A fresh registry has no advertised route. PostgreSQL must still prepare
    // the lookup successfully without an unused, untyped cache parameter.
    assert_eq!(db.ready_registry_canonical_url(reg).await.unwrap(), None);
    assert!(
        db.route_advertisement(SurfaceTarget::Registry(reg), "git")
            .await
            .unwrap()
            .is_none()
    );

    let registry_scope = db.registry_authorization_scope(reg).await.unwrap();
    let registry_placement = common::create_ready_placement(
        db,
        aos_hub_native::db::SurfaceTarget::Registry(reg),
        binding,
        "primary",
        "infra/prod/cdn",
    )
    .await;

    // -- managed caches (v22+) -------------------------------------------------
    // Exercise the final cache topology on every dialect: two simultaneous
    // placements, atomic inventory publication, fail-closed GC, and the same
    // durable multipart protocol used by both cache and registry writes.
    let cache = db
        .create_binary_cache(
            Some(org),
            "acme-cache",
            "Acme Cache",
            "public",
            40,
            "zstd",
            true,
        )
        .await
        .unwrap();
    assert_eq!(db.ready_cache_canonical_url(cache).await.unwrap(), None);
    assert!(
        db.route_advertisement(SurfaceTarget::BinaryCache(cache), "nix_cache")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        db.binary_cache_by_slug("acme-cache")
            .await
            .unwrap()
            .unwrap()
            .id,
        cache
    );
    let cache_primary = common::create_ready_placement(
        db,
        SurfaceTarget::BinaryCache(cache),
        binding,
        "cache-primary",
        "cache/primary",
    )
    .await;
    let cache_replica = common::create_ready_placement(
        db,
        SurfaceTarget::BinaryCache(cache),
        binding,
        "cache-replica",
        "cache/replica",
    )
    .await;
    exercise_topology_inventory_and_gc(db, cache, &[cache_primary.clone(), cache_replica]).await;
    let usage = db.cache_usage(cache).await.unwrap();
    assert_eq!(usage.object_count, 1);
    assert_eq!(usage.used_bytes, 3);
    assert_eq!(
        db.search_normalized_cache_objects(cache, "dialect", 10)
            .await
            .unwrap()
            .len(),
        1
    );
    let (binding_revision, credential_generation) =
        configure_dialect_writers(db, binding, reg, &registry_placement, cache, &cache_primary)
            .await;
    db.add_org_usage(org, 0, 0).await.unwrap();
    exercise_topology_multipart(
        db,
        org,
        cache,
        &cache_primary,
        binding_revision,
        credential_generation,
    )
    .await;
    // -- configuration change-set ---------------------------------------------
    let change_id = "00000000-0000-4000-8000-000000000001";
    db.create_changeset(
        change_id,
        "user",
        Some(alice),
        "alice@acme.com",
        &registry_scope,
        Some("make cdn public"),
    )
    .await
    .unwrap();
    db.add_revision(
        change_id,
        "registry",
        &registry_scope,
        "update",
        Some(r#"{"visibility":"private"}"#),
        Some(r#"{"visibility":"public"}"#),
    )
    .await
    .unwrap();
    // Collect the object types touched by the changeset, then apply the live
    // mutation outside the closure: the closure passed to `apply_changeset`
    // returns a `'static`-friendly boxed future, so it must not borrow `db`.
    let touched = std::sync::Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
    let touched_in = std::sync::Arc::clone(&touched);
    db.apply_changeset(change_id, move |rev| {
        let is_registry = rev.object_type == "registry";
        let touched_in = std::sync::Arc::clone(&touched_in);
        Box::pin(async move {
            touched_in.lock().unwrap().push(is_registry);
            Ok(())
        })
    })
    .await
    .unwrap();
    if touched.lock().unwrap().iter().any(|&r| r) {
        let current = db.registry_by_id(reg).await.unwrap().unwrap();
        assert!(
            db.seed_registry_configuration_for_test(
                reg,
                current.resource_version,
                "public",
                &current.crawl_policy,
                current.llms_txt_body.as_deref(),
                &current.trust_keys,
                "00000000-0000-4000-8000-000000000002",
                "user",
                Some(alice),
                "alice@acme.com",
            )
            .await
            .unwrap()
        );
    }
    assert_eq!(
        db.registry_by_slug("acme/infra/prod/cdn")
            .await
            .unwrap()
            .unwrap()
            .visibility,
        "public",
        "change-set applied the visibility flip"
    );
    assert_eq!(
        db.changeset(change_id).await.unwrap().unwrap().status,
        "applied"
    );
    assert_eq!(db.list_revisions(change_id).await.unwrap().len(), 1);

    // -- audit -----------------------------------------------------------------
    db.record_audit(
        "user",
        Some(alice),
        "alice@acme.com",
        "registry.visibility",
        &registry_scope,
        Some(change_id),
        None,
        None,
        Some(r#"{"old":"private","new":"public"}"#),
    )
    .await
    .unwrap();
    let org_audit = db.list_audit(&org_scope).await.unwrap();
    assert_eq!(
        org_audit
            .iter()
            .filter(|row| row.action == "registry.visibility")
            .count(),
        1,
        "org-scoped query surfaces the registry action"
    );
    assert!(
        db.list_audit("other").await.unwrap().is_empty(),
        "an unrelated scope sees nothing"
    );

    // -- webhooks --------------------------------------------------------------
    // Drain any topology events emitted by earlier sections before registering
    // the webhook so the assertions below count only the two webhook events.
    db.materialize_topology_events().await.unwrap();
    let hook = db
        .seed_webhook_for_test(
            org,
            "https://ci.acme/hook",
            "native://acme/webhook/v1",
            "043a718774c572bd8a25adbeb1bfcd5c0256ae11cecf9f9c3f925d0e52beaf89",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(db.list_webhooks(org).await.unwrap().len(), 1);
    db.seed_topology_event_for_test(
        "webhook.created",
        &org_scope,
        "webhook",
        &format!("webhook:{hook}"),
    )
    .await
    .unwrap();
    db.seed_topology_event_for_test(
        "webhook.deleted",
        &org_scope,
        "webhook",
        &format!("webhook:{hook}"),
    )
    .await
    .unwrap();
    assert_eq!(db.materialize_topology_events().await.unwrap(), 2);
    let delivery = db
        .seed_delivery_for_test(
            hook,
            "index.completed",
            r#"{"registry":"acme/infra/prod/cdn"}"#,
        )
        .await
        .unwrap();
    let due = db.claim_due_deliveries(i64::MAX, 100, 30).await.unwrap();
    assert_eq!(due.len(), 3);
    assert!(due.iter().any(|row| row.id == delivery));
    assert!(due.iter().all(|row| row.url == "https://ci.acme/hook"));
    let (pending, delivered, failed) = db.delivery_status_counts().await.unwrap();
    assert_eq!((pending, delivered, failed), (3, 0, 0));

    // -- mirror sources -------------------------------------------------------
    // A mirror source round-trips and `is_mirror` flips; the last-sync record
    // updates without clobbering the frontier on a later failure.
    assert!(!db.is_mirror(reg).await.unwrap());
    db.create_mirror_source(reg, "https://upstream.example/", "full", true, 1800)
        .await
        .unwrap();
    assert!(db.is_mirror(reg).await.unwrap());
    let source = db.mirror_source(reg).await.unwrap().expect("mirror source");
    assert_eq!(source.upstream_url, "https://upstream.example/");
    assert_eq!(source.mode, "full");
    assert!(source.verify);
    assert_eq!(source.schedule_secs, 1800);
    db.update_mirror_sync(reg, 100, "ok", None, Some("2.0.0"))
        .await
        .unwrap();
    db.update_mirror_sync(reg, 200, "failed", Some("upstream tampered"), None)
        .await
        .unwrap();
    let source = db.mirror_source(reg).await.unwrap().unwrap();
    assert_eq!(source.last_sync_status.as_deref(), Some("failed"));
    assert_eq!(source.last_sync_error.as_deref(), Some("upstream tampered"));
    // The frontier from the prior OK sync survives the later failure.
    assert_eq!(source.upstream_frontier.as_deref(), Some("2.0.0"));
    assert_eq!(db.list_mirror_sources().await.unwrap().len(), 1);

    // -- OCI digest ownership -------------------------------------------------
    exercise_oci_catalog_race(db, org, reg, &registry_placement).await;
    exercise_scoped_topology_lists(db, binding).await;
    incarnation::exercise(db, org, binding).await;
    storage_authority::exercise(db).await;
}

#[tokio::test]
async fn sqlite_contract() {
    let db = Database::open_in_memory().await.unwrap();
    exercise(&db).await;
    println!("dialect contract: sqlite OK");
}

#[cfg(feature = "postgres")]
#[tokio::test]
async fn postgres_contract() {
    let Ok(url) = std::env::var("AOS_HUB_TEST_PG_URL") else {
        #[cfg(feature = "required-live-dialects")]
        panic!("AOS_HUB_TEST_PG_URL is required by the live dialect gate");
        #[cfg(not(feature = "required-live-dialects"))]
        println!("dialect contract: postgres SKIPPED (AOS_HUB_TEST_PG_URL unset)");
        #[cfg(not(feature = "required-live-dialects"))]
        return;
    };
    reset_pg_schema(&url).await;
    let db = Database::connect(&url)
        .await
        .expect("connect + migrate postgres");
    exercise(&db).await;
    println!("dialect contract: postgres OK ({url})");
}

#[cfg(feature = "mysql")]
#[tokio::test]
async fn mysql_contract() {
    let Ok(url) = std::env::var("AOS_HUB_TEST_MYSQL_URL") else {
        #[cfg(feature = "required-live-dialects")]
        panic!("AOS_HUB_TEST_MYSQL_URL is required by the live dialect gate");
        #[cfg(not(feature = "required-live-dialects"))]
        println!("dialect contract: mysql SKIPPED (AOS_HUB_TEST_MYSQL_URL unset)");
        #[cfg(not(feature = "required-live-dialects"))]
        return;
    };
    reset_mysql_schema(&url).await;
    let db = Database::connect(&url)
        .await
        .expect("connect + migrate mysql");
    assert_mysql_documentation_identity(&db, &url).await;
    exercise(&db).await;
    drop(db);

    assert_mysql_baseline_crash_replay_and_concurrent_start(&url).await;
    println!("dialect contract: mysql production baseline and crash/concurrency replay OK");
}

/// Preserves exact documentation keys without an oversized utf8mb4 index.
#[cfg(feature = "mysql")]
async fn assert_mysql_documentation_identity(db: &Database, url: &str) {
    use sqlx::{Connection as _, MySqlConnection};

    let registry_id = db
        .register_registry("documentation-dialect", &[], false)
        .await
        .unwrap();
    let mut connection = MySqlConnection::connect(url).await.unwrap();
    // Names and platforms follow the byte-bounded token contract. Versions
    // retain the multi-byte text that an ordinary VARCHAR(255) could store.
    let package_name = "n".repeat(512);
    let package_version = "😀".repeat(255);
    let platform = "p".repeat(512);
    sqlx::query(
        "INSERT INTO package_documentation
         (registry_id, indexed_commit, package_name, package_version, platform,
          format, store_path, nar_hash, nar_size, document_sha256, document_size,
          semantic_schema_sha256)
         VALUES (?, 'commit', ?, ?, ?, 'aos.package-documentation/v1+json',
                 '/nix/store/documentation', 'nar-hash', 1, 'digest', 1, 'schema')",
    )
    .bind(registry_id)
    .bind(&package_name)
    .bind(&package_version)
    .bind(&platform)
    .execute(&mut connection)
    .await
    .unwrap();

    let insert = "INSERT INTO package_documentation_search
                  (registry_id, package_name, package_version, platform, kind,
                   document_key, title, summary, terms)
                  VALUES (?, ?, ?, ?, 'option', ?, 'title', 'summary', '{}')";
    let keys = [
        "A".to_owned(),
        "a".to_owned(),
        "A ".to_owned(),
        "A\0".to_owned(),
        "😀".repeat(255),
    ];
    for key in &keys {
        sqlx::query(insert)
            .bind(registry_id)
            .bind(&package_name)
            .bind(&package_version)
            .bind(&platform)
            .bind(key)
            .execute(&mut connection)
            .await
            .unwrap();
    }

    let stored: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT document_key FROM package_documentation_search WHERE registry_id = ?",
    )
    .bind(registry_id)
    .fetch_all(&mut connection)
    .await
    .unwrap();
    assert_eq!(stored.len(), keys.len());
    for key in &keys {
        assert!(
            stored.iter().any(|bytes| bytes == key.as_bytes()),
            "documentation key was changed"
        );
        let exact: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM package_documentation_search
             WHERE registry_id = ? AND document_key = ?",
        )
        .bind(registry_id)
        .bind(key)
        .fetch_one(&mut connection)
        .await
        .unwrap();
        assert_eq!(exact, 1, "documentation lookup must be byte-exact");
    }
    assert!(
        sqlx::query(insert)
            .bind(registry_id)
            .bind(&package_name)
            .bind(&package_version)
            .bind(&platform)
            .bind(&keys[0])
            .execute(&mut connection)
            .await
            .is_err(),
        "duplicate documentation identity must be rejected"
    );

    sqlx::query("DELETE FROM package_documentation WHERE registry_id = ?")
        .bind(registry_id)
        .execute(&mut connection)
        .await
        .unwrap();
    let remaining: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM package_documentation_search WHERE registry_id = ?",
    )
    .bind(registry_id)
    .fetch_one(&mut connection)
    .await
    .unwrap();
    assert_eq!(
        remaining, 0,
        "documentation removal must cascade to search rows"
    );
}

/// Drops every table in the target postgres database, so the subsequent
/// connect re-runs all migrations from scratch and the run is idempotent.
#[cfg(feature = "postgres")]
async fn reset_pg_schema(url: &str) {
    use sqlx::{Executor as _, PgPool};

    let pool = PgPool::connect(url)
        .await
        .expect("connecting to postgres for schema reset");
    // The public schema cascade is the cleanest full reset for a test database.
    pool.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")
        .await
        .expect("dropping public schema");
}

/// Drops every table in the target mysql database, so the subsequent connect
/// re-runs all migrations from scratch and the run is idempotent.
#[cfg(feature = "mysql")]
async fn reset_mysql_schema(url: &str) {
    use sqlx::{Connection as _, MySqlConnection};

    let db_name = url.rsplit_once('/').map(|(_, name)| name.to_string());
    let mut connection = MySqlConnection::connect(url)
        .await
        .expect("connecting to mysql for reset");
    if let Some(db) = db_name {
        // Drop and recreate the whole database — the simplest idempotent reset.
        sqlx::query(&format!("DROP DATABASE IF EXISTS `{db}`"))
            .execute(&mut connection)
            .await
            .expect("dropping mysql database");
        sqlx::query(&format!("CREATE DATABASE `{db}`"))
            .execute(&mut connection)
            .await
            .expect("creating mysql database");
        sqlx::query(&format!("USE `{db}`"))
            .execute(&mut connection)
            .await
            .expect("selecting mysql database");
    }
}

/// Enforces reset-only fail-closed behavior for interrupted MySQL DDL and
/// verifies concurrent fresh starters serialize cleanly.
#[cfg(feature = "mysql")]
async fn assert_mysql_baseline_crash_replay_and_concurrent_start(url: &str) {
    use aos_hub_db::backend::schema_lineage::RESET_REQUIRED;
    use aos_hub_db::db::migration_statements;
    use aos_hub_db::dialect::Dialect;
    use sqlx::{Connection as _, MySqlConnection};

    let statements = migration_statements();
    let first_index = statements
        .iter()
        .position(|sql| sql.starts_with("CREATE INDEX ") || sql.starts_with("CREATE UNIQUE INDEX "))
        .expect("baseline indexes");
    let first_seed = statements
        .iter()
        .position(|sql| sql.starts_with("INSERT INTO "))
        .expect("baseline seed data");
    let cuts = [
        1,
        first_index,
        first_index + 1,
        first_seed / 2,
        first_seed,
        first_seed + 1,
        statements.len(),
    ];

    // Interrupted implicit-DDL initialization leaves a nonempty schema without
    // the committed serving identity stamp and must fail closed rather than
    // inferring a prefix resumption point.
    for cut in cuts {
        reset_mysql_schema(url).await;
        let mut connection = MySqlConnection::connect(url).await.unwrap();
        for statement in &statements[..cut] {
            let translated = Dialect::Mysql.translate(statement).unwrap();
            sqlx::query(&translated.sql)
                .execute(&mut connection)
                .await
                .unwrap_or_else(|error| {
                    panic!("baseline interruption at {cut}: {error}; {statement}")
                });
        }
        drop(connection);

        let error = Database::connect(url)
            .await
            .err()
            .unwrap_or_else(|| panic!("interrupted baseline at {cut} must fail closed"));
        assert!(
            format!("{error:#}").contains(RESET_REQUIRED),
            "interrupted baseline at {cut}: {error:#}"
        );
    }

    reset_mysql_schema(url).await;
    let (first, second) = tokio::join!(Database::connect(url), Database::connect(url));
    first.expect("first concurrent baseline installer");
    second.expect("second concurrent baseline installer");
    drop(
        Database::connect(url)
            .await
            .expect("reopen initialized baseline"),
    );

    // Both markers commit together; a missing portable marker is corruption,
    // not an interrupted DDL state that a later startup may silently adopt.
    let mut connection = MySqlConnection::connect(url).await.unwrap();
    sqlx::query("DELETE FROM schema_version")
        .execute(&mut connection)
        .await
        .unwrap();
    let error = Database::connect(url)
        .await
        .err()
        .expect("missing portable marker must fail closed");
    assert!(format!("{error:#}").contains(RESET_REQUIRED), "{error:#}");
}
