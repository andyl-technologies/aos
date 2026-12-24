//! Deterministic post-publish index convergence, `GetRegistryIndexStatus`,
//! and fail-closed `worker_proxy` > 64 MiB ceiling tests.

use std::time::Duration;

use super::*;
use aos_hub_db::hybrid_upload::HybridUploadMode;

struct CommitReturningReindexer {
    commit: String,
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Reindexer for CommitReturningReindexer {
    async fn reindex(&self, _registry: &RegistryRecord) -> Result<Option<String>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Some(self.commit.clone()))
    }
}

struct PausedCommitReindexer {
    started: Arc<tokio::sync::Notify>,
    resume: Arc<tokio::sync::Notify>,
    completed: Arc<tokio::sync::Notify>,
    commit: String,
}

#[async_trait::async_trait]
impl Reindexer for PausedCommitReindexer {
    async fn reindex(&self, _registry: &RegistryRecord) -> Result<Option<String>> {
        self.started.notify_one();
        self.resume.notified().await;
        self.completed.notify_one();
        Ok(Some(self.commit.clone()))
    }
}

struct DeferredNoneReindexer {
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Reindexer for DeferredNoneReindexer {
    async fn reindex(&self, _registry: &RegistryRecord) -> Result<Option<String>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(None)
    }
}

struct EmptyCommitReindexer;

#[async_trait::async_trait]
impl Reindexer for EmptyCommitReindexer {
    async fn reindex(&self, _registry: &RegistryRecord) -> Result<Option<String>> {
        Ok(Some(String::new()))
    }
}

struct FailingReindexer {
    message: String,
}

#[async_trait::async_trait]
impl Reindexer for FailingReindexer {
    async fn reindex(&self, _registry: &RegistryRecord) -> Result<Option<String>> {
        bail!("{}", self.message);
    }
}

async fn seed_registry_with_ready_placement(
    db: &Database,
    org_slug: &str,
    reg_name: &str,
    visibility: &str,
) -> (i64, i64) {
    let org_id = db.create_org(org_slug, org_slug).await.unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", reg_name, visibility, &[], false)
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
        &format!("request:{org_slug}-binding-grant"),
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
        &format!("{org_slug}-writer"),
        placement.id,
        placement.resource_version,
        placement.write_spec_version,
        revision,
    )
    .await
    .unwrap();
    (registry_id, placement.id)
}

#[tokio::test]
async fn hybrid_small_delta_publication_converges_synchronously_and_records_succeeded_job() {
    let calls = Arc::new(AtomicUsize::new(0));
    let commit = "1".repeat(64);
    let (service, db, _lease, auth) =
        injected_service_with_reindexer(Arc::new(CommitReturningReindexer {
            commit: commit.clone(),
            calls: Arc::clone(&calls),
        }))
        .await;
    let service = service.with_hybrid_delivery();
    let (registry_id, _) =
        seed_registry_with_ready_placement(&db, "conv-sync", "main", "public").await;
    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();

    let pub_id = "pubsync0000000000000000000000001";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: pub_id.into(),
        registry_id,
        generation: "gen-sync-1".into(),
        manifest_digest: "a".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: Some(commit.clone()),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    db.admit_registry_publication_manifest_objects(
        registry_id,
        pub_id,
        &[aos_hub_db::db::RegistryPublicationManifestObject {
            object_key: "info/refs".into(),
            expected_hash: "e".repeat(64),
            expected_size: 42,
            object_kind: "mutable_pointer".into(),
        }],
    )
    .await
    .unwrap();

    // Small publication (1 <= INLINE_INDEX_MAX_OBJECTS): converges BEFORE return!
    service
        .refresh_registry_index_after_publication(&registry, pub_id)
        .await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let status = service
        .get_registry_index_status(
            Some(&auth),
            pb::GetRegistryIndexStatusRequest {
                registry: "conv-sync/main".into(),
                publication_id: pub_id.into(),
            },
        )
        .await
        .unwrap();
    let job = status.latest_job.expect("durable index job must exist");
    assert_eq!(job.state, "succeeded");
    assert_eq!(job.target_publication_id, pub_id);
    assert_eq!(job.target_commit_oid, commit);
    assert!(job.error_message.is_empty());
    assert!(job.completed_at > 0);
}

#[tokio::test]
async fn hybrid_inline_budget_expiry_keeps_durable_job_running_and_finishes_cleanly() {
    let started = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let completed = Arc::new(tokio::sync::Notify::new());
    let commit = "3".repeat(64);
    let reindexer = Arc::new(PausedCommitReindexer {
        started: Arc::clone(&started),
        resume: Arc::clone(&resume),
        completed: Arc::clone(&completed),
        commit: commit.clone(),
    });
    let (service, db, _lease, auth) = injected_service_with_reindexer(reindexer).await;
    let service = service
        .with_hybrid_delivery()
        .with_inline_index_budget(Duration::from_millis(50));
    let (registry_id, _) =
        seed_registry_with_ready_placement(&db, "conv-budget", "main", "public").await;
    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();
    let pub_id = "pubbudget00000000000000000000001";

    service
        .refresh_registry_index_after_publication(&registry, pub_id)
        .await;
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .unwrap();

    // While paused after budget expiry, GetRegistryIndexStatus observes pending/running.
    let mid = service
        .get_registry_index_status(
            Some(&auth),
            pb::GetRegistryIndexStatusRequest {
                registry: "conv-budget/main".into(),
                publication_id: pub_id.into(),
            },
        )
        .await
        .unwrap();
    let mid_job = mid
        .latest_job
        .expect("durable job must be visible while running");
    assert!(
        matches!(mid_job.state.as_str(), "pending" | "running"),
        "expected pending/running, got {}",
        mid_job.state
    );

    // Unblock reindexer and verify the job transitions cleanly to succeeded.
    resume.notify_one();
    tokio::time::timeout(Duration::from_secs(2), completed.notified())
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let done = service
            .get_registry_index_status(
                Some(&auth),
                pb::GetRegistryIndexStatusRequest {
                    registry: "conv-budget/main".into(),
                    publication_id: pub_id.into(),
                },
            )
            .await
            .unwrap();
        if done
            .latest_job
            .as_ref()
            .is_some_and(|j| j.state == "succeeded")
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "durable job did not reach succeeded after reindexer completion"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn hybrid_large_publication_over_500_objects_defers_cleanly_and_updates_durable_job() {
    let started = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let completed = Arc::new(tokio::sync::Notify::new());
    let commit = "2".repeat(64);
    let reindexer = Arc::new(PausedCommitReindexer {
        started: Arc::clone(&started),
        resume: Arc::clone(&resume),
        completed: Arc::clone(&completed),
        commit: commit.clone(),
    });
    let (service, db, _lease, auth) = injected_service_with_reindexer(reindexer).await;
    // Large budget proves we skip waiting solely because changed_objects > INLINE_INDEX_MAX_OBJECTS.
    let service = service
        .with_hybrid_delivery()
        .with_inline_index_budget(Duration::from_secs(25));
    let (registry_id, _) =
        seed_registry_with_ready_placement(&db, "conv-large", "main", "public").await;
    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();
    let pub_id = "publarge000000000000000000000001";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: pub_id.into(),
        registry_id,
        generation: "gen-large-1".into(),
        manifest_digest: "a".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: Some("2".repeat(64)),
        parent_publication_id: None,
    })
    .await
    .unwrap();
    let count = aos_hub_api::limits::INLINE_INDEX_MAX_OBJECTS + 1;
    let objects: Vec<aos_hub_db::db::RegistryPublicationManifestObject> = (0..count)
        .map(|idx| aos_hub_db::db::RegistryPublicationManifestObject {
            object_key: format!("objects/{idx:04}"),
            expected_hash: format!("{idx:064x}"),
            expected_size: 16,
            object_kind: "immutable".into(),
        })
        .collect();
    for page in objects.chunks(100) {
        db.admit_registry_publication_manifest_objects(registry_id, pub_id, page)
            .await
            .unwrap();
    }

    // Must return promptly without waiting the 25s inline budget.
    tokio::time::timeout(
        Duration::from_secs(2),
        service.refresh_registry_index_after_publication(&registry, pub_id),
    )
    .await
    .expect("publication > 500 objects must not block on the 25s inline budget");
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .unwrap();

    let mid = service
        .get_registry_index_status(
            Some(&auth),
            pb::GetRegistryIndexStatusRequest {
                registry: "conv-large/main".into(),
                publication_id: pub_id.into(),
            },
        )
        .await
        .unwrap();
    let mid_job = mid.latest_job.expect("durable job must exist");
    assert!(matches!(mid_job.state.as_str(), "pending" | "running"));

    resume.notify_one();
    tokio::time::timeout(Duration::from_secs(2), completed.notified())
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let done = service
            .get_registry_index_status(
                Some(&auth),
                pb::GetRegistryIndexStatusRequest {
                    registry: "conv-large/main".into(),
                    publication_id: pub_id.into(),
                },
            )
            .await
            .unwrap();
        if done
            .latest_job
            .as_ref()
            .is_some_and(|j| j.state == "succeeded")
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "large publication durable job did not reach succeeded"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn hybrid_index_failure_records_exact_error_message_in_durable_job() {
    let (service, db, _lease, auth) = injected_service_with_reindexer(Arc::new(FailingReindexer {
        message: "signed tag 1.0.1 failed sshsig verification".into(),
    }))
    .await;
    let service = service.with_hybrid_delivery();
    let (registry_id, _) =
        seed_registry_with_ready_placement(&db, "conv-fail", "main", "public").await;
    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();
    let pub_id = "pubfail0000000000000000000000001";

    service
        .refresh_registry_index_after_publication(&registry, pub_id)
        .await;

    let status = service
        .get_registry_index_status(
            Some(&auth),
            pb::GetRegistryIndexStatusRequest {
                registry: "conv-fail/main".into(),
                publication_id: pub_id.into(),
            },
        )
        .await
        .unwrap();
    let job = status
        .latest_job
        .expect("failed durable job must be recorded");
    assert_eq!(job.state, "failed");
    assert!(
        job.error_message
            .contains("signed tag 1.0.1 failed sshsig verification"),
        "exact indexer error must be persisted: {}",
        job.error_message
    );
    assert!(job.completed_at > 0);
}

#[tokio::test]
async fn worker_proxy_ceiling_allows_64_mib_and_fails_closed_at_64_mib_plus_one_while_direct_succeeds()
 {
    let (base_service, db, _lease, auth) = injected_service(vec![], vec![]).await;
    let (registry_id, _) =
        seed_registry_with_ready_placement(&db, "proxy-cap", "main", "private").await;
    let _ = registry_id;

    let limit = i64::try_from(aos_hub_api::limits::MAX_WORKER_PROXY_OBJECT_BYTES).unwrap();
    let make_req = |generation: &str, size: i64, digest_char: &str| {
        let digest = digest_char.repeat(64);
        pb::BeginRegistryPublicationRequest {
            registry: "proxy-cap/main".into(),
            generation: generation.into(),
            refs_digest: "b".repeat(64),
            default_commit: "c".repeat(64),
            parent_publication_id: String::new(),
            objects: vec![
                pb::RegistryPublicationObjectInput {
                    path: format!("nar/00000000000000000000000000000000-sha256-{digest}.nar.zst"),
                    sha256: digest,
                    byte_size: size,
                    kind: "immutable".into(),
                    media_type: "application/zstd".into(),
                },
                pb::RegistryPublicationObjectInput {
                    path: "info/refs".into(),
                    sha256: "e".repeat(64),
                    byte_size: 64,
                    kind: "mutable_pointer".into(),
                    media_type: "text/plain".into(),
                },
            ],
        }
    };

    // In worker_proxy mode: 64 MiB exact passes, 64 MiB + 1 fails closed.
    let proxy_service = base_service
        .with_hybrid_delivery()
        .with_hybrid_upload_mode(HybridUploadMode::WorkerProxy);
    let ok_exact = proxy_service
        .begin_registry_publication(Some(&auth), make_req("gen-proxy-exact", limit, "d"))
        .await
        .expect("64 MiB exact must succeed in worker_proxy mode");
    assert_eq!(ok_exact.state, "preparing");

    let err_over = proxy_service
        .begin_registry_publication(Some(&auth), make_req("gen-proxy-over", limit + 1, "f"))
        .await
        .expect_err("64 MiB + 1 must fail closed in worker_proxy mode");
    assert!(
        matches!(err_over, RpcError::FailedPrecondition(_)),
        "expected FailedPrecondition, got {err_over:?}"
    );
    assert!(
        err_over.message().contains("HUB_HYBRID_UPLOAD_MODE=direct"),
        "error must explain direct mode requirement: {}",
        err_over.message()
    );

    // In direct mode: 64 MiB + 1 succeeds cleanly.
    let direct_service = proxy_service.with_hybrid_upload_mode(HybridUploadMode::Direct);
    let ok_direct = direct_service
        .begin_registry_publication(Some(&auth), make_req("gen-direct-over", limit + 1, "f"))
        .await
        .expect("64 MiB + 1 must succeed in direct mode");
    assert_eq!(ok_direct.state, "preparing");
}

#[tokio::test]
async fn deferred_reindexer_on_already_fresh_registry_keeps_new_publication_job_pending() {
    let calls = Arc::new(AtomicUsize::new(0));
    let (service, db, _lease, auth) =
        injected_service_with_reindexer(Arc::new(DeferredNoneReindexer {
            calls: Arc::clone(&calls),
        }))
        .await;
    let (registry_id, placement_id) =
        seed_registry_with_ready_placement(&db, "conv-defer", "main", "public").await;
    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();

    // Mark registry already fresh at an OLDER commit before publishing the new commit.
    let old_commit = "1".repeat(64);
    let new_commit = "2".repeat(64);
    db.apply_snapshot_from_placement(
        registry_id,
        &aos_hub_db::db::IndexSnapshot {
            commit: old_commit.clone(),
            public_catalog_commit: None,
            public_catalog_release: None,
            name: "main".into(),
            description: None,
            readme: None,
            support: None,
            caches: vec![],
            cache_stack: None,
            roster: vec![],
            roster_version: None,
            packages: vec![],
            releases: vec![],
            release_artifact_snapshots: vec![],
            release_images: vec![],
            channels: vec![],
            refs_digest: None,
        },
        Some(placement_id),
    )
    .await
    .unwrap();

    let pub_id = "pubdefer000000000000000000000001";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: pub_id.into(),
        registry_id,
        generation: "gen-defer-2".into(),
        manifest_digest: "a".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: Some(new_commit.clone()),
        parent_publication_id: None,
    })
    .await
    .unwrap();

    // Non-hybrid deferred reindexer returns Ok(None): must stay pending, never running/succeeded.
    service
        .refresh_registry_index_after_publication(&registry, pub_id)
        .await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let status = service
        .get_registry_index_status(
            Some(&auth),
            pb::GetRegistryIndexStatusRequest {
                registry: "conv-defer/main".into(),
                publication_id: pub_id.into(),
            },
        )
        .await
        .unwrap();
    let job = status.latest_job.expect("durable index job must exist");
    assert_eq!(
        job.state, "pending",
        "deferred reindexer on older-commit fresh registry must keep job pending, got {}",
        job.state
    );
    assert_eq!(job.target_commit_oid, new_commit);
    assert_eq!(job.completed_at, 0);
}

#[tokio::test]
async fn pending_outcome_never_marks_job_succeeded_or_overwrites_commit_with_empty_string() {
    let target_commit = "4".repeat(64);

    // Case 1: hybrid reindexer returns Ok(None) (e.g. outcome.pending == true).
    let calls = Arc::new(AtomicUsize::new(0));
    let (service, db, _lease, auth) =
        injected_service_with_reindexer(Arc::new(DeferredNoneReindexer {
            calls: Arc::clone(&calls),
        }))
        .await;
    let service = service.with_hybrid_delivery();
    let (registry_id, _) =
        seed_registry_with_ready_placement(&db, "conv-pend-none", "main", "public").await;
    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();
    let pub_id = "pubpendnone000000000000000000001";
    db.create_registry_publication(&NewRegistryPublication {
        publication_id: pub_id.into(),
        registry_id,
        generation: "gen-pend-1".into(),
        manifest_digest: "a".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: Some(target_commit.clone()),
        parent_publication_id: None,
    })
    .await
    .unwrap();

    service
        .refresh_registry_index_after_publication(&registry, pub_id)
        .await;
    let status = service
        .get_registry_index_status(
            Some(&auth),
            pb::GetRegistryIndexStatusRequest {
                registry: "conv-pend-none/main".into(),
                publication_id: pub_id.into(),
            },
        )
        .await
        .unwrap();
    let job = status.latest_job.expect("durable job must exist");
    assert_eq!(job.state, "pending");
    assert_eq!(job.target_commit_oid, target_commit);
    assert_eq!(job.completed_at, 0);

    // Case 2: hybrid reindexer returns Ok(Some("")) (empty commit).
    let (service2, db2, _lease2, auth2) =
        injected_service_with_reindexer(Arc::new(EmptyCommitReindexer)).await;
    let service2 = service2.with_hybrid_delivery();
    let (registry_id2, _) =
        seed_registry_with_ready_placement(&db2, "conv-pend-empty", "main", "public").await;
    let registry2 = db2.registry_by_id(registry_id2).await.unwrap().unwrap();
    let pub_id2 = "pubpendempty00000000000000000001";
    db2.create_registry_publication(&NewRegistryPublication {
        publication_id: pub_id2.into(),
        registry_id: registry_id2,
        generation: "gen-pend-2".into(),
        manifest_digest: "a".repeat(64),
        refs_digest: "b".repeat(64),
        default_commit: Some(target_commit.clone()),
        parent_publication_id: None,
    })
    .await
    .unwrap();

    service2
        .refresh_registry_index_after_publication(&registry2, pub_id2)
        .await;
    let status2 = service2
        .get_registry_index_status(
            Some(&auth2),
            pb::GetRegistryIndexStatusRequest {
                registry: "conv-pend-empty/main".into(),
                publication_id: pub_id2.into(),
            },
        )
        .await
        .unwrap();
    let job2 = status2.latest_job.expect("durable job must exist");
    assert_eq!(job2.state, "pending");
    assert_eq!(
        job2.target_commit_oid, target_commit,
        "empty returned commit must never overwrite target_commit_oid"
    );
    assert_eq!(job2.completed_at, 0);
}

#[tokio::test]
async fn binary_cache_multipart_worker_proxy_ceiling_allows_64_mib_and_fails_closed_at_64_mib_plus_one()
 {
    let (base_service, db, _lease, auth) = injected_service(vec![], vec![]).await;
    let org_id = db.create_org("cache-proxy", "cache-proxy").await.unwrap();
    let cache_id = db
        .create_binary_cache(
            Some(org_id),
            "cache-proxy/bin",
            "bin",
            "private",
            40,
            "zstd",
            true,
        )
        .await
        .unwrap();
    let cache = db.binary_cache_by_id(cache_id).await.unwrap().unwrap();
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
        &cache.owner_scope_key,
        "instance_default",
        "system:test",
        "request:cache-proxy-binding-grant",
    )
    .await
    .unwrap();
    let surface = SurfaceTarget::BinaryCache(cache.id);
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface,
            name: "primary".into(),
            binding_id: binding.id,
            prefix: "cache-proxy/bin".into(),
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
        "cache-proxy-writer",
        placement.id,
        placement.resource_version,
        placement.write_spec_version,
        revision,
    )
    .await
    .unwrap();

    let limit = aos_hub_api::limits::MAX_WORKER_PROXY_OBJECT_BYTES;
    let make_req = |size: u64, digest_char: &str| {
        let digest = digest_char.repeat(64);
        pb::BeginCacheMultipartUploadRequest {
            cache_id: cache.stable_id.clone(),
            delivery_url: String::new(),
            path: format!("nar/00000000000000000000000000000000-sha256-{digest}.nar.zst"),
            byte_size: size,
            sha256: digest,
        }
    };

    let proxy_service = base_service
        .with_hybrid_delivery()
        .with_hybrid_upload_mode(HybridUploadMode::WorkerProxy);

    // 64 MiB exact passes the worker_proxy ceiling (reaches backend initiation).
    let exact_res = proxy_service
        .begin_cache_multipart_upload(Some(&auth), make_req(limit, "a"))
        .await;
    if let Err(err) = &exact_res {
        assert!(
            !err.message().contains("worker_proxy upload ceiling"),
            "64 MiB exact must not be rejected by the worker_proxy ceiling: {err:?}"
        );
    }

    // 64 MiB + 1 fails closed immediately before backend initiation.
    let over_err = proxy_service
        .begin_cache_multipart_upload(Some(&auth), make_req(limit + 1, "b"))
        .await
        .expect_err("64 MiB + 1 cache multipart upload must fail closed in worker_proxy mode");
    assert!(
        matches!(over_err, RpcError::FailedPrecondition(_)),
        "expected FailedPrecondition, got {over_err:?}"
    );
    assert!(
        over_err.message().contains("HUB_HYBRID_UPLOAD_MODE=direct"),
        "error must explain direct mode requirement: {}",
        over_err.message()
    );

    // Direct mode does NOT reject 64 MiB + 1 with the worker_proxy ceiling.
    let direct_service = proxy_service.with_hybrid_upload_mode(HybridUploadMode::Direct);
    let direct_res = direct_service
        .begin_cache_multipart_upload(Some(&auth), make_req(limit + 1, "c"))
        .await;
    if let Err(err) = &direct_res {
        assert!(
            !err.message().contains("worker_proxy upload ceiling"),
            "direct mode must allow > 64 MiB cache multipart uploads: {err:?}"
        );
    }
}
