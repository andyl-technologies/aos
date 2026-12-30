//! Real SQLite authorization/miss selection with a controlled metadata-only port.
//!
//! The injected port never opens upstream bytes. These tests exercise the actual
//! service boundary and do not claim Worker runtime or provider qualification.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use anyhow::{Result, bail};
use base64::Engine as _;

use super::{ReadAuthorization, RegistryServeOutcome};
use crate::fetch::SurfaceDeliveryHead;
use crate::fetch::SurfaceFetch;
use crate::fetch::SurfaceProvider;
use aos_hub_db::db::NewSurfacePlacementSpec;
use aos_hub_db::db::SurfacePlacementRecord;
use aos_hub_db::db::SurfaceTarget;
use aos_hub_db::hybrid_ingress::live::HYBRID_LIVE_DELIVERY_HEADER;
use aos_hub_db::hybrid_ingress::live::HybridLiveDeliveryClass;
use aos_hub_db::hybrid_ingress::live::HybridLiveDeliveryTarget;

struct ControlledProvider {
    target: HybridLiveDeliveryTarget,
    head: u8,
    heads: Arc<AtomicUsize>,
    live: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl SurfaceProvider for ControlledProvider {
    async fn placement_fetcher(&self, _: &SurfacePlacementRecord) -> Result<Box<dyn SurfaceFetch>> {
        Ok(Box::new(Self {
            target: self.target.clone(),
            head: self.head,
            heads: self.heads.clone(),
            live: self.live.clone(),
        }))
    }
}

#[async_trait::async_trait]
impl SurfaceFetch for ControlledProvider {
    async fn fetch(&self, _: &str) -> Result<Option<Vec<u8>>> {
        bail!("Native body fallback forbidden")
    }

    async fn delivery_head(&self, _: &str) -> Result<Option<SurfaceDeliveryHead>> {
        self.heads.fetch_add(1, Ordering::SeqCst);
        match self.head {
            0 => Ok(None),
            1 => Ok(Some(SurfaceDeliveryHead {
                size: 8,
                strong_etag: "\"stored-version\"".into(),
            })),
            _ => bail!("controlled provider outage"),
        }
    }

    async fn live_delivery(&self, _: &str) -> Result<Option<HybridLiveDeliveryTarget>> {
        self.live.fetch_add(1, Ordering::SeqCst);
        Ok(Some(self.target.clone()))
    }

    fn describe(&self) -> String {
        "controlled live metadata port".into()
    }
}

#[tokio::test]
async fn live_delivery_refreshes_private_authorization_and_has_no_native_body_fallback() {
    let (mut service, db) = super::cache_upload_tests::delivery_test_service().await;
    let binding = db
        .ensure_instance_default_binding(
            "deployment_r2",
            None,
            Some(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT),
        )
        .await
        .unwrap();
    let org_id = db.create_org("live-private", "Live private").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    db.grant_consumer_scope(
        aos_hub_db::db::GrantResource::Binding {
            id: binding.id,
            stable_id: &binding.stable_id,
        },
        &org.stable_id,
        "explicit",
        "test",
        "request:live-binding",
    )
    .await
    .unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "main", "private", &[], false)
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id: binding.id,
            prefix: "live/main".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    db.observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();
    let placement = db.surface_placement(placement.id).await.unwrap().unwrap();
    let mirror = db
        .set_registry_mirror(
            registry_id,
            "https://upstream.example.com/root",
            "refs/*",
            "",
            "pull_through",
            "allow_unsigned",
            0,
            None,
        )
        .await
        .unwrap();
    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();
    let target = HybridLiveDeliveryTarget {
        registry_id,
        registry_resource_version: registry.resource_version,
        mirror_resource_version: mirror.resource_version,
        placement_id: placement.id,
        placement_resource_version: placement.resource_version,
        write_spec_version: placement.write_spec_version,
        placement_prefix: placement.prefix.clone(),
        binding_id: binding.id,
        binding_resource_version: binding.resource_version,
        protected_profile_digest: "11".repeat(32),
        upstream_base: "https://upstream.example.com/root".into(),
        path: "HEAD".into(),
        class: HybridLiveDeliveryClass::Metadata,
        maximum_bytes: 128 * 1024,
    };
    let heads = Arc::new(AtomicUsize::new(0));
    let live = Arc::new(AtomicUsize::new(0));
    service.surface = Arc::new(ControlledProvider {
        target: target.clone(),
        head: 0,
        heads: heads.clone(),
        live: live.clone(),
    });
    let mut service = service.with_hybrid_delivery();
    let user = db
        .user_by_email("writer@example.test")
        .await
        .unwrap()
        .unwrap();
    let (token_id, secret) = db
        .create_token(
            aos_hub_model::domain::Principal::user(user),
            "instance",
            &[aos_hub_model::domain::Permission::Read],
            Some("live read fixture"),
            None,
        )
        .await
        .unwrap();
    let auth = db.validate_token(&secret).await.unwrap().unwrap();
    let bearer = format!("Bearer {}", service.jwt_keys.mint(&auth, 3600).unwrap());
    let request = || crate::image_http::ImageHttpRequest {
        method: aos_hub_model::delivery_http::DeliveryMethod::Get,
        range: None,
        if_match: None,
        if_unmodified_since: None,
        if_range: None,
        if_none_match: None,
        if_modified_since: None,
        now: aos_hub_model::delivery_http::HttpTimestamp::from_unix_seconds(1_700_000_000).unwrap(),
    };

    assert!(
        service
            .registry_serve(
                ReadAuthorization::AuthorizationHeader(None),
                &registry,
                "HEAD",
                request()
            )
            .await
            .is_err()
    );
    assert_eq!(heads.load(Ordering::SeqCst), 0);
    assert_eq!(live.load(Ordering::SeqCst), 0);
    for _ in 0..2 {
        let RegistryServeOutcome::Response(response) = service
            .registry_serve(
                ReadAuthorization::AuthorizationHeader(Some(&bearer)),
                &registry,
                "HEAD",
                request(),
            )
            .await
            .unwrap()
        else {
            panic!("live request lost its metadata grant");
        };
        assert_eq!(response.headers()["cache-control"], "private, no-store");
        let decoded: HybridLiveDeliveryTarget = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(
                    response.headers()[HYBRID_LIVE_DELIVERY_HEADER]
                        .to_str()
                        .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(decoded, target);
        assert!(
            axum::body::to_bytes(response.into_body(), 1)
                .await
                .unwrap()
                .is_empty()
        );
    }
    assert_eq!(heads.load(Ordering::SeqCst), 2);
    assert_eq!(live.load(Ordering::SeqCst), 2);

    db.revoke_token(&token_id).await.unwrap();
    assert!(
        service
            .registry_serve(
                ReadAuthorization::AuthorizationHeader(Some(&bearer)),
                &registry,
                "HEAD",
                request()
            )
            .await
            .is_err()
    );
    assert_eq!(heads.load(Ordering::SeqCst), 2);
    assert_eq!(live.load(Ordering::SeqCst), 2);

    // A provider outage is not absence and cannot invoke upstream fallback.
    service.surface = Arc::new(ControlledProvider {
        target: target.clone(),
        head: 2,
        heads: heads.clone(),
        live: live.clone(),
    });
    assert!(
        service
            .registry_serve(
                ReadAuthorization::PreauthorizedSession,
                &registry,
                "HEAD",
                request()
            )
            .await
            .is_err()
    );
    assert_eq!(live.load(Ordering::SeqCst), 2);

    // A stored positive uses the existing stored delivery contract unchanged.
    service.surface = Arc::new(ControlledProvider {
        target,
        head: 1,
        heads,
        live: live.clone(),
    });
    let RegistryServeOutcome::Response(response) = service
        .registry_serve(
            ReadAuthorization::PreauthorizedSession,
            &registry,
            "HEAD",
            request(),
        )
        .await
        .unwrap()
    else {
        panic!("stored response was absent");
    };
    assert!(
        response
            .headers()
            .contains_key(aos_hub_db::hybrid_ingress::HYBRID_DELIVERY_HEADER)
    );
    assert!(!response.headers().contains_key(HYBRID_LIVE_DELIVERY_HEADER));
    assert_eq!(live.load(Ordering::SeqCst), 2);

    // PUB-P3: Once a pull-through mirror registry has a committed current
    // publication head, mutable paths must enforce watermark-to-head
    // comparison rather than bypassing via `Untracked`.
    db.create_registry_publication(&aos_hub_db::db::NewRegistryPublication {
        publication_id: "pull-through-head-1".into(),
        registry_id,
        generation: "gen-pt-1".into(),
        manifest_digest: "9".repeat(64),
        refs_digest: "8".repeat(64),
        default_commit: None,
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        "pull-through-head-1",
        &[aos_hub_db::db::RegistryPublicationManifestObject {
            object_key: "HEAD".into(),
            expected_hash: "9".repeat(64),
            expected_size: 16,
            object_kind: "mutable_pointer".into(),
        }],
    )
    .await
    .unwrap();
    db.set_registry_publication_placement(&aos_hub_db::db::SetRegistryPublicationPlacement {
        publication_id: "pull-through-head-1".into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 100,
    })
    .await
    .unwrap();
    let head_obj = db
        .surface_object_named(SurfaceTarget::Registry(registry_id), "HEAD")
        .await
        .unwrap()
        .unwrap();
    db.record_registry_publication_object_presence(
        "pull-through-head-1",
        head_obj.id,
        placement.id,
        &"9".repeat(64),
        16,
        Some("\"etag-pt-1\""),
        100,
    )
    .await
    .unwrap();
    assert!(
        db.advance_registry_publication(
            "pull-through-head-1",
            "preparing",
            "writing_pointers",
            100
        )
        .await
        .unwrap()
    );
    let updated_placement = db.surface_placement(placement.id).await.unwrap().unwrap();
    let updated_placement = db
        .begin_registry_pointer_advance(
            "pull-through-head-1",
            updated_placement.id,
            updated_placement.resource_version,
            updated_placement.watermark_resource_version.unwrap(),
            101,
        )
        .await
        .unwrap();
    db.finalize_registry_pointer_advance(
        "pull-through-head-1",
        updated_placement.id,
        updated_placement.resource_version,
        updated_placement.watermark_resource_version.unwrap(),
        102,
    )
    .await
    .unwrap();
    let pub_state = db
        .registry_publication_state(registry_id)
        .await
        .unwrap()
        .unwrap();
    db.commit_ready_registry_publication(
        registry_id,
        "pull-through-head-1",
        pub_state.resource_version,
        103,
    )
    .await
    .unwrap();

    // Watermark matches `current_publication_id`: serving `HEAD` succeeds.
    assert!(matches!(
        service
            .registry_serve(
                ReadAuthorization::PreauthorizedSession,
                &registry,
                "HEAD",
                request(),
            )
            .await
            .unwrap(),
        RegistryServeOutcome::Response(_)
    ));

    // Begin a newer pointer advance that clears the placement's watermark
    // (`mutable_publication_id = NULL`): serving `HEAD` must now fail closed.
    db.create_registry_publication(&aos_hub_db::db::NewRegistryPublication {
        publication_id: "pull-through-head-2".into(),
        registry_id,
        generation: "gen-pt-2".into(),
        manifest_digest: "7".repeat(64),
        refs_digest: "6".repeat(64),
        default_commit: None,
        parent_publication_id: Some("pull-through-head-1".into()),
    })
    .await
    .unwrap();
    db.set_registry_publication_placement(&aos_hub_db::db::SetRegistryPublicationPlacement {
        publication_id: "pull-through-head-2".into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 200,
    })
    .await
    .unwrap();
    assert!(
        db.advance_registry_publication(
            "pull-through-head-2",
            "preparing",
            "writing_pointers",
            200
        )
        .await
        .unwrap()
    );
    let updated_placement = db.surface_placement(placement.id).await.unwrap().unwrap();
    db.begin_registry_pointer_advance(
        "pull-through-head-2",
        updated_placement.id,
        updated_placement.resource_version,
        updated_placement.watermark_resource_version.unwrap(),
        201,
    )
    .await
    .unwrap();

    assert!(
        service
            .registry_serve(
                ReadAuthorization::PreauthorizedSession,
                &registry,
                "HEAD",
                request(),
            )
            .await
            .is_err(),
        "pull-through mirror registry with a committed head must fail closed while watermark is mid-advance"
    );
}

#[tokio::test]
async fn failed_publication_restores_previous_pointers_and_fences_stale_pointer_overwrites() {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use crate::fetch::SurfaceObjectEvidence;
    use crate::lease::DatabasePublishLease;
    use crate::surface_write::{
        ConditionalWriteOutcome, ConditionalWritePrecondition, SurfaceWrite, SurfaceWriteProvider,
    };
    use aos_hub_db::db::{
        BindingWriteRevisionRecord, NewRegistryPublication, RegistryPublicationManifestObject,
        SetRegistryPublicationPlacement,
    };
    use sha2::{Digest as _, Sha256};

    #[derive(Clone, Default)]
    struct ConditionalMemStore {
        entries: Arc<Mutex<BTreeMap<String, (Vec<u8>, u64)>>>,
    }

    impl ConditionalMemStore {
        fn read_bytes(&self, path: &str) -> Option<Vec<u8>> {
            self.entries
                .lock()
                .unwrap()
                .get(path)
                .map(|(bytes, _)| bytes.clone())
        }

        fn put_direct(&self, path: &str, bytes: &[u8]) {
            let mut guard = self.entries.lock().unwrap();
            let next_ver = guard.get(path).map_or(1, |(_, v)| v + 1);
            guard.insert(path.to_string(), (bytes.to_vec(), next_ver));
        }
    }

    #[async_trait::async_trait]
    impl SurfaceProvider for ConditionalMemStore {
        async fn placement_fetcher(
            &self,
            _: &SurfacePlacementRecord,
        ) -> Result<Box<dyn SurfaceFetch>> {
            Ok(Box::new(self.clone()))
        }
    }

    #[async_trait::async_trait]
    impl SurfaceFetch for ConditionalMemStore {
        async fn fetch(&self, path: &str) -> Result<Option<Vec<u8>>> {
            Ok(self.read_bytes(path))
        }

        async fn inventory_evidence(&self, path: &str) -> Result<Option<SurfaceObjectEvidence>> {
            let guard = self.entries.lock().unwrap();
            let Some((bytes, ver)) = guard.get(path) else {
                return Ok(None);
            };
            let digest: [u8; 32] = Sha256::digest(bytes).into();
            Ok(Some(SurfaceObjectEvidence {
                size: i64::try_from(bytes.len())?,
                sha256: digest,
                strong_etag: Some(format!("\"mem-{ver}\"")),
                provider_version: None,
            }))
        }

        fn describe(&self) -> String {
            "conditional memory store".into()
        }
    }

    #[async_trait::async_trait]
    impl SurfaceWriteProvider for ConditionalMemStore {
        async fn placement_writer(
            &self,
            _: &SurfacePlacementRecord,
        ) -> Result<Box<dyn SurfaceWrite>> {
            Ok(Box::new(self.clone()))
        }

        async fn placement_writer_at_revision(
            &self,
            _: &SurfacePlacementRecord,
            _: &BindingWriteRevisionRecord,
        ) -> Result<Box<dyn SurfaceWrite>> {
            Ok(Box::new(self.clone()))
        }

        async fn placement_deleter(
            &self,
            _: &SurfacePlacementRecord,
            _: i64,
            _: i64,
        ) -> Result<Box<dyn SurfaceWrite>> {
            Ok(Box::new(self.clone()))
        }
    }

    #[async_trait::async_trait]
    impl SurfaceWrite for ConditionalMemStore {
        async fn write(&self, path: &str, bytes: &[u8]) -> Result<()> {
            self.put_direct(path, bytes);
            Ok(())
        }

        fn supports_conditional_write(&self) -> bool {
            true
        }

        async fn write_conditional(
            &self,
            path: &str,
            bytes: &[u8],
            precondition: &ConditionalWritePrecondition,
        ) -> Result<ConditionalWriteOutcome> {
            let mut guard = self.entries.lock().unwrap();
            match precondition {
                ConditionalWritePrecondition::IfAbsent => {
                    if guard.contains_key(path) {
                        return Ok(ConditionalWriteOutcome::PreconditionFailed);
                    }
                    guard.insert(path.to_string(), (bytes.to_vec(), 1));
                    Ok(ConditionalWriteOutcome::Written)
                }
                ConditionalWritePrecondition::IfMatch(expected) => {
                    let Some((_, ver)) = guard.get(path) else {
                        return Ok(ConditionalWriteOutcome::PreconditionFailed);
                    };
                    if format!("\"mem-{ver}\"") != *expected {
                        return Ok(ConditionalWriteOutcome::PreconditionFailed);
                    }
                    let next_ver = ver + 1;
                    guard.insert(path.to_string(), (bytes.to_vec(), next_ver));
                    Ok(ConditionalWriteOutcome::Written)
                }
            }
        }

        async fn delete(&self, path: &str) -> Result<()> {
            self.entries.lock().unwrap().remove(path);
            Ok(())
        }
    }

    let (mut service, db) = super::cache_upload_tests::delivery_test_service().await;
    let store = ConditionalMemStore::default();
    service.surface = Arc::new(store.clone());
    service.surface_write = Arc::new(store.clone());
    service.lease = Arc::new(DatabasePublishLease::new(Arc::clone(&db)));

    let binding = db
        .ensure_instance_default_binding(
            "deployment_r2",
            None,
            Some(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT),
        )
        .await
        .unwrap();
    let org_id = db
        .create_org("pub-restore-org", "Pub Restore")
        .await
        .unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    db.grant_consumer_scope(
        aos_hub_db::db::GrantResource::Binding {
            id: binding.id,
            stable_id: &binding.stable_id,
        },
        &org.stable_id,
        "explicit",
        "test",
        "request:pub-restore-binding",
    )
    .await
    .unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "restore-reg", "public", &[], false)
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id: binding.id,
            prefix: "restore/main".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: true,
        })
        .await
        .unwrap();
    db.observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();
    let user = db
        .user_by_email("writer@example.test")
        .await
        .unwrap()
        .unwrap();
    let (_token_id, secret) = db
        .create_token(
            aos_hub_model::domain::Principal::user(user),
            "instance",
            &[
                aos_hub_model::domain::Permission::Publish,
                aos_hub_model::domain::Permission::Read,
            ],
            Some("publish restore fixture"),
            None,
        )
        .await
        .unwrap();
    let validated = db.validate_token(&secret).await.unwrap().unwrap();
    let auth = format!(
        "Bearer {}",
        service.jwt_keys.mint(&validated, 3600).unwrap()
    );

    // 1. Commit publication `pub-v1` with pointer `HEAD = v1`.
    let head_v1 = b"ref: refs/heads/v1\n";
    let head_v1_hash = hex::encode(Sha256::digest(head_v1));
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: "pub-v1".into(),
        registry_id,
        generation: "gen-v1".into(),
        manifest_digest: head_v1_hash.clone(),
        refs_digest: "1".repeat(64),
        default_commit: None,
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        "pub-v1",
        &[RegistryPublicationManifestObject {
            object_key: "HEAD".into(),
            expected_hash: head_v1_hash.clone(),
            expected_size: i64::try_from(head_v1.len()).unwrap(),
            object_kind: "mutable_pointer".into(),
        }],
    )
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: "pub-v1".into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 100,
    })
    .await
    .unwrap();
    let head_obj = db
        .surface_object_named(SurfaceTarget::Registry(registry_id), "HEAD")
        .await
        .unwrap()
        .unwrap();
    service
        .upload_registry_publication_object(
            Some(&auth),
            "pub-v1",
            head_obj.id,
            axum::body::Body::from(head_v1.to_vec()),
        )
        .await
        .unwrap();
    service
        .commit_registry_publication(
            Some(&auth),
            super::pb::CommitRegistryPublicationRequest {
                publication_id: "pub-v1".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        store.read_bytes("HEAD").as_deref(),
        Some(head_v1.as_slice())
    );
    assert_eq!(
        db.surface_placement(placement.id)
            .await
            .unwrap()
            .unwrap()
            .mutable_publication_id
            .as_deref(),
        Some("pub-v1")
    );

    // 2. Start `pub-v2` (parent = `pub-v1`) with two pointers: `HEAD` (updated)
    //    and `info/refs` (new). Upload `HEAD`, then abort before uploading `info/refs`.
    let head_v2 = b"ref: refs/heads/v2\n";
    let head_v2_hash = hex::encode(Sha256::digest(head_v2));
    let refs_v2 = b"deadbeef\trefs/heads/v2\n";
    let refs_v2_hash = hex::encode(Sha256::digest(refs_v2));
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: "pub-v2".into(),
        registry_id,
        generation: "gen-v2".into(),
        manifest_digest: head_v2_hash.clone(),
        refs_digest: refs_v2_hash.clone(),
        default_commit: None,
        parent_publication_id: Some("pub-v1".into()),
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        "pub-v2",
        &[
            RegistryPublicationManifestObject {
                object_key: "HEAD".into(),
                expected_hash: head_v2_hash.clone(),
                expected_size: i64::try_from(head_v2.len()).unwrap(),
                object_kind: "mutable_pointer".into(),
            },
            RegistryPublicationManifestObject {
                object_key: "info/refs".into(),
                expected_hash: refs_v2_hash.clone(),
                expected_size: i64::try_from(refs_v2.len()).unwrap(),
                object_kind: "mutable_pointer".into(),
            },
        ],
    )
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: "pub-v2".into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 200,
    })
    .await
    .unwrap();
    service
        .upload_registry_publication_object(
            Some(&auth),
            "pub-v2",
            head_obj.id,
            axum::body::Body::from(head_v2.to_vec()),
        )
        .await
        .unwrap();
    // `HEAD` now temporarily holds `v2`, and the restore backup was stashed.
    assert_eq!(
        store.read_bytes("HEAD").as_deref(),
        Some(head_v2.as_slice())
    );
    assert_eq!(
        store
            .read_bytes(".hub-pointer-restore/pub-v1/HEAD")
            .as_deref(),
        Some(head_v1.as_slice())
    );

    // PUB-P2: Aborting `pub-v2` while in `writing_pointers` must restore `pub-v1`'s
    // `HEAD` bytes, clean up the restore backup, and reinstate the watermark to `pub-v1`.
    service
        .abort_registry_publication(
            Some(&auth),
            super::pb::AbortRegistryPublicationRequest {
                publication_id: "pub-v2".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        store.read_bytes("HEAD").as_deref(),
        Some(head_v1.as_slice()),
        "aborted writing_pointers publication must restore previous head pointer bytes"
    );
    assert!(
        store
            .read_bytes(".hub-pointer-restore/pub-v1/HEAD")
            .is_none(),
        "restore backup must be cleaned up after watermark reinstatement"
    );
    let restored_placement = db.surface_placement(placement.id).await.unwrap().unwrap();
    assert_eq!(
        restored_placement.mutable_publication_id.as_deref(),
        Some("pub-v1"),
        "placement watermark must be reinstated to pub-v1 after pointer restoration"
    );

    // 3. PUB-P6: Start `pub-v3` on parent `pub-v1`. Simulate an external/newer
    //    writer modifying `HEAD` on disk before `pub-v3` writes its pointer;
    //    `pub-v3` must fail closed without clobbering the newer pointer bytes!
    let head_v3 = b"ref: refs/heads/v3\n";
    let head_v3_hash = hex::encode(Sha256::digest(head_v3));
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: "pub-v3".into(),
        registry_id,
        generation: "gen-v3".into(),
        manifest_digest: head_v3_hash.clone(),
        refs_digest: "3".repeat(64),
        default_commit: None,
        parent_publication_id: Some("pub-v1".into()),
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        "pub-v3",
        &[RegistryPublicationManifestObject {
            object_key: "HEAD".into(),
            expected_hash: head_v3_hash.clone(),
            expected_size: i64::try_from(head_v3.len()).unwrap(),
            object_kind: "mutable_pointer".into(),
        }],
    )
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: "pub-v3".into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 300,
    })
    .await
    .unwrap();
    let newer_bytes = b"ref: refs/heads/newer-writer\n";
    store.put_direct("HEAD", newer_bytes);
    let err = service
        .upload_registry_publication_object(
            Some(&auth),
            "pub-v3",
            head_obj.id,
            axum::body::Body::from(head_v3.to_vec()),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, super::RpcError::FailedPrecondition(_)),
        "stale pointer overwrite must fail with FailedPrecondition, got {err:?}"
    );
    assert_eq!(
        store.read_bytes("HEAD").as_deref(),
        Some(newer_bytes.as_slice()),
        "refused stale pointer write must never overwrite newer bytes"
    );
}

#[tokio::test]
async fn commit_renews_lease_deduplicates_index_and_timestamp_skips_unchanged() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aos_hub_db::db::{
        NewRegistryPublication, NewSurfacePlacementSpec, RegistryPublicationManifestObject,
        SetRegistryPublicationPlacement, SurfaceTarget,
    };
    use sha2::{Digest as _, Sha256};

    use crate::lease::DatabasePublishLease;
    use crate::reindex::Reindexer;

    struct CountingReindexer(Arc<AtomicUsize>);

    #[async_trait::async_trait]
    impl Reindexer for CountingReindexer {
        async fn reindex(
            &self,
            _registry: &aos_hub_db::db::RegistryRecord,
        ) -> anyhow::Result<Option<String>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Some("1".repeat(40)))
        }
    }

    let (mut service, db) = super::cache_upload_tests::delivery_test_service().await;
    let reindex_calls = Arc::new(AtomicUsize::new(0));
    service.lease = Arc::new(DatabasePublishLease::new(Arc::clone(&db)));
    service.reindexer = Arc::new(CountingReindexer(Arc::clone(&reindex_calls)));

    let user = db
        .user_by_email("writer@example.test")
        .await
        .unwrap()
        .unwrap();
    let (_token_id, secret) = db
        .create_token(
            aos_hub_model::domain::Principal::user(user),
            "instance",
            &[
                aos_hub_model::domain::Permission::Publish,
                aos_hub_model::domain::Permission::Read,
            ],
            Some("commit hardening fixture"),
            None,
        )
        .await
        .unwrap();
    let validated = db.validate_token(&secret).await.unwrap().unwrap();
    let auth = format!(
        "Bearer {}",
        service.jwt_keys.mint(&validated, 3600).unwrap()
    );
    let registry_id = db
        .register_registry("commit-hardening", &[], false)
        .await
        .unwrap();
    let binding = db
        .ensure_instance_default_binding("local_fs", Some("/tmp/commit-hardening"), None)
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id: binding.id,
            prefix: "commit-hardening".into(),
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

    let commit_oid = "1".repeat(40);
    let head_bytes = b"ref: refs/heads/main\n";
    let head_hash = hex::encode(Sha256::digest(head_bytes));
    let snap_bytes = b"{\"version\":1}";
    let snap_hash = hex::encode(Sha256::digest(snap_bytes));
    let ts_v1_bytes = b"{\"version\":1,\"ts\":1}";
    let ts_v1_hash = hex::encode(Sha256::digest(ts_v1_bytes));

    db.create_registry_publication(&NewRegistryPublication {
        publication_id: "pub-1".into(),
        registry_id,
        generation: "gen-1".into(),
        manifest_digest: "a".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: Some(commit_oid.clone()),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        "pub-1",
        &[
            RegistryPublicationManifestObject {
                object_key: "HEAD".into(),
                expected_hash: head_hash.clone(),
                expected_size: i64::try_from(head_bytes.len()).unwrap(),
                object_kind: "mutable_pointer".into(),
            },
            RegistryPublicationManifestObject {
                object_key: "tuf/1.snapshot.json".into(),
                expected_hash: snap_hash.clone(),
                expected_size: i64::try_from(snap_bytes.len()).unwrap(),
                object_kind: "immutable".into(),
            },
            RegistryPublicationManifestObject {
                object_key: "tuf/timestamp.json".into(),
                expected_hash: ts_v1_hash.clone(),
                expected_size: i64::try_from(ts_v1_bytes.len()).unwrap(),
                object_kind: "mutable_pointer".into(),
            },
        ],
    )
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: "pub-1".into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 100,
    })
    .await
    .unwrap();
    for (key, hash, len) in [
        ("HEAD", &head_hash, head_bytes.len()),
        ("tuf/1.snapshot.json", &snap_hash, snap_bytes.len()),
        ("tuf/timestamp.json", &ts_v1_hash, ts_v1_bytes.len()),
    ] {
        let obj = db
            .surface_object_named(SurfaceTarget::Registry(registry_id), key)
            .await
            .unwrap()
            .unwrap();
        db.record_registry_publication_object_presence(
            "pub-1",
            obj.id,
            placement.id,
            hash,
            i64::try_from(len).unwrap(),
            Some("\"etag-pub1\""),
            100,
        )
        .await
        .unwrap();
    }

    // Move `pub-1` into `writing_pointers` with an ALREADY-EXPIRED lease so
    // `commit_registry_publication` MUST acquire/renew the lease in
    // `writing_pointers` before committing.
    let lease_token = service.publication_lease_token("pub-1").await.unwrap();
    assert_eq!(
        db.acquire_publish_lease(registry_id, &lease_token, 100)
            .await
            .unwrap(),
        None
    );
    assert!(
        db.advance_registry_publication_fenced(
            "pub-1",
            "preparing",
            "writing_pointers",
            100,
            Some(&lease_token),
        )
        .await
        .unwrap()
    );
    // Commit succeeds cleanly even though the prior lease timestamp (100)
    // expired long ago; `commit_registry_publication` renews it for
    // `writing_pointers` and again right before `commit_ready_registry_publication_fenced`.
    let committed = service
        .commit_registry_publication(
            Some(&auth),
            super::pb::CommitRegistryPublicationRequest {
                publication_id: "pub-1".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(committed.state, "ready");
    assert_eq!(reindex_calls.load(Ordering::SeqCst), 1);

    // Idempotent retry on `ready` publication skips duplicate index refresh
    // when a succeeded `registry_index_jobs` row already exists.
    let replayed = service
        .commit_registry_publication(
            Some(&auth),
            super::pb::CommitRegistryPublicationRequest {
                publication_id: "pub-1".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(replayed.state, "ready");
    assert_eq!(
        reindex_calls.load(Ordering::SeqCst),
        1,
        "idempotent CommitRegistryPublication retry must not enqueue/run a duplicate index job"
    );

    // Publish a TUF timestamp-only publication whose `default_commit` is
    // unchanged from `pub-1`: `publish_release_timestamp` must commit cleanly
    // WITHOUT triggering another Git reindex.
    let ts_v2_bytes = b"{\"version\":2,\"ts\":2}";
    let ts_v2_hash = hex::encode(Sha256::digest(ts_v2_bytes));
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: "pub-ts-2".into(),
        registry_id,
        generation: "gen-ts-2".into(),
        manifest_digest: "c".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: Some(commit_oid),
        parent_publication_id: Some("pub-1".into()),
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        "pub-ts-2",
        &[
            RegistryPublicationManifestObject {
                object_key: "HEAD".into(),
                expected_hash: head_hash.clone(),
                expected_size: i64::try_from(head_bytes.len()).unwrap(),
                object_kind: "mutable_pointer".into(),
            },
            RegistryPublicationManifestObject {
                object_key: "tuf/1.snapshot.json".into(),
                expected_hash: snap_hash.clone(),
                expected_size: i64::try_from(snap_bytes.len()).unwrap(),
                object_kind: "immutable".into(),
            },
            RegistryPublicationManifestObject {
                object_key: "tuf/timestamp.json".into(),
                expected_hash: ts_v2_hash.clone(),
                expected_size: i64::try_from(ts_v2_bytes.len()).unwrap(),
                object_kind: "mutable_pointer".into(),
            },
        ],
    )
    .await
    .unwrap();
    db.set_registry_publication_placement(&SetRegistryPublicationPlacement {
        publication_id: "pub-ts-2".into(),
        placement_id: placement.id,
        required: true,
        state: "preparing".into(),
        observed_at: 200,
    })
    .await
    .unwrap();
    for (key, hash, len) in [
        ("HEAD", &head_hash, head_bytes.len()),
        ("tuf/1.snapshot.json", &snap_hash, snap_bytes.len()),
        ("tuf/timestamp.json", &ts_v2_hash, ts_v2_bytes.len()),
    ] {
        let obj = db
            .surface_object_named(SurfaceTarget::Registry(registry_id), key)
            .await
            .unwrap()
            .unwrap();
        db.record_registry_publication_object_presence(
            "pub-ts-2",
            obj.id,
            placement.id,
            hash,
            i64::try_from(len).unwrap(),
            Some("\"etag-pub2\""),
            200,
        )
        .await
        .unwrap();
    }

    let ts_state = service
        .publish_release_timestamp(
            Some(&auth),
            super::pb::PublishReleaseTimestampRequest {
                registry: "commit-hardening".into(),
                snapshot_digest: format!("sha256:{snap_hash}"),
                snapshot_version: 1,
                timestamp_version: 1,
                timestamp_digest: format!("sha256:{ts_v2_hash}"),
                publication_id: "pub-ts-2".into(),
                timestamp_path: "tuf/timestamp.json".into(),
                snapshot_path: "tuf/1.snapshot.json".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(ts_state.timestamp_version, 1);
    assert_eq!(
        reindex_calls.load(Ordering::SeqCst),
        1,
        "timestamp-only publication with unchanged default_commit must skip inline indexing"
    );
}
