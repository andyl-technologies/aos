//! SQLite regressions for cache inventory and immutable R2 deletion versions.

use anyhow::{Result, bail};
use aos_hub_db::db::fixtures::cache_gc::{
    deletion_fixture, stage_test_inventory_candidate_with_version,
};
use aos_hub_db::db::fixtures::cache_gc::{gc_fixture, install_inventory_placement};
use aos_hub_db::db::*;
use sha2::{Digest as _, Sha256};
use std::sync::{Arc, Mutex};

use crate::surface_write::SurfaceDeleteOutcome;
use crate::surface_write::SurfaceDeletePrecondition;
use crate::surface_write::SurfaceWrite;
use crate::surface_write::SurfaceWriteProvider;
use aos_hub_db::db::BindingWriteRevisionRecord;
use aos_hub_db::db::SurfacePlacementRecord;

const R2_BINDING_SQL: &str = "UPDATE bindings SET kind = 'deployment_r2',
    local_root_path = NULL, object_bucket = 'cache-test-bucket', object_prefix = ''
    WHERE id = 1";

struct RecordingDeleter(Arc<Mutex<Option<SurfaceDeletePrecondition>>>);

#[async_trait::async_trait]
impl SurfaceWrite for RecordingDeleter {
    async fn write(&self, _path: &str, _bytes: &[u8]) -> Result<()> {
        bail!("test deleter cannot write")
    }

    async fn delete(&self, _path: &str) -> Result<()> {
        bail!("test requires an identity-checked delete")
    }

    async fn delete_if_matches(
        &self,
        _path: &str,
        expected: &SurfaceDeletePrecondition,
    ) -> Result<SurfaceDeleteOutcome> {
        *self.0.lock().unwrap() = Some(expected.clone());
        Ok(SurfaceDeleteOutcome::PreconditionFailed {
            detail: "replacement has a different upload incarnation".into(),
        })
    }
}

struct RecordingStorage(Arc<Mutex<Option<SurfaceDeletePrecondition>>>);

#[async_trait::async_trait]
impl SurfaceWriteProvider for RecordingStorage {
    async fn placement_writer(
        &self,
        _placement: &SurfacePlacementRecord,
    ) -> Result<Box<dyn SurfaceWrite>> {
        bail!("test storage cannot write")
    }

    async fn placement_writer_at_revision(
        &self,
        _placement: &SurfacePlacementRecord,
        _revision: &BindingWriteRevisionRecord,
    ) -> Result<Box<dyn SurfaceWrite>> {
        bail!("test storage cannot write")
    }

    async fn placement_deleter(
        &self,
        _placement: &SurfacePlacementRecord,
        expected_binding_resource_version: i64,
        delete_credential_generation: i64,
    ) -> Result<Box<dyn SurfaceWrite>> {
        assert_eq!(
            (
                expected_binding_resource_version,
                delete_credential_generation
            ),
            (1, 1)
        );
        Ok(Box::new(RecordingDeleter(Arc::clone(&self.0))))
    }
}

async fn enable_r2(db: &Database) {
    let statements = [
        R2_BINDING_SQL,
        "INSERT INTO binding_credential_revisions
         (binding_id, purpose, generation, secret_version_ref, validation_state,
          validated_at, credential_fingerprint, created_by, created_at)
         VALUES (1, 'write', 1, 'test-write-marker', 'valid', 1, 'test-write', 'test', 1)",
        "INSERT INTO binding_write_revisions
         (binding_id, revision, write_credential_version_ref, writes_supported,
          conditional_writes_supported, revision_fingerprint, capability_fingerprint,
          created_at, write_credential_generation)
         VALUES (1, 1, 'test-write-marker', 1, 1, 'test-write', 'test-capability', 1, 1)",
        "INSERT INTO binding_write_state (binding_id, current_write_revision, updated_at)
         VALUES (1, 1, 1)",
        "INSERT INTO oci_conditional_delete_capabilities
         (binding_id, binding_write_revision, binding_resource_version,
          capability_fingerprint, state, observed_at)
         VALUES (1, 1, 1, 'test-delete-capability', 'valid', 100)",
        "INSERT INTO surface_placement_observations
         (placement_id, state, completeness, observed_at, observation_version)
         VALUES (1, 'ready', 'complete', 20, 1)",
        "UPDATE cache_gc_state SET destructive_enabled = 1 WHERE cache_id = 1",
        "UPDATE cache_gc_policies SET unreferenced_grace_secs = 0 WHERE cache_id = 1",
    ];
    for sql in statements {
        db.fixture_backend().execute(sql, &[]).await.unwrap();
    }
}

async fn inventory_fixture(version: Option<&str>) -> Database {
    let db = gc_fixture().await;
    install_inventory_placement(&db).await;
    enable_r2(&db).await;
    db.begin_cache_inventory_topology(1, 2, 0, "inventory-owner", 10, 100)
        .await
        .unwrap();
    let listed = CacheInventoryListedObject {
        object_key: "nar/listed-version.nar".into(),
        observed_sha256: hex::encode(Sha256::digest(b"listed physical bytes")),
        observed_size: 21,
        etag: Some("listed-etag".into()),
        provider_version: version.map(str::to_string),
    };
    db.stage_cache_inventory_listed_objects(1, 2, 1, "inventory-owner", &[listed])
        .await
        .unwrap();
    let evidence = db
        .cache_inventory_listed_object_evidence(
            1,
            2,
            1,
            "inventory-owner",
            "nar/listed-version.nar",
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(evidence.3.as_deref(), version);
    stage_test_inventory_candidate_with_version(&db, 2, 1, "narinfo-hash", version).await;
    db.publish_cache_inventory_topology(
        1,
        2,
        "inventory-owner",
        "inventory-versioned",
        0,
        "publish-versioned",
        20,
    )
    .await
    .unwrap();
    db
}

#[tokio::test]
async fn cache_provider_version_flows_from_inventory_through_review_and_receipt() {
    let db = inventory_fixture(Some("upload-one")).await;
    let presence = db.reusable_placement_scan_evidence(1).await.unwrap();
    assert_eq!(presence.len(), 2);
    assert!(
        presence
            .iter()
            .all(|row| row.provider_version.as_deref() == Some("upload-one"))
    );

    let plan = db
        .build_cache_gc_plan_topology(
            1,
            "actor-scope",
            "user:1",
            "plan-request",
            "request-digest",
            100,
            200,
        )
        .await
        .unwrap();
    assert_eq!(plan.actions.len(), 2);
    assert!(
        plan.actions
            .iter()
            .all(|action| action.expected_provider_version.as_deref() == Some("upload-one"))
    );

    // A replacement with identical hash, size, and ETag still invalidates review.
    db.fixture_backend()
        .execute(
            "UPDATE object_placements SET provider_version = 'upload-two' WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap();
    let apply = ApplyCacheGcPlan {
        plan_id: plan.plan_id.clone(),
        claim_id: "apply-versioned".into(),
        operation_id: "operation-versioned".into(),
        actor_scope_digest: "actor-scope".into(),
        confirmation_hash: plan.confirmation_hash.clone(),
        now: 101,
    };
    assert!(db.apply_cache_gc_plan_topology(&apply).await.is_err());
    db.fixture_backend().execute("UPDATE cache_gc_plan_actions SET expected_provider_version = 'upload-two' WHERE cache_id = 1", &[]).await.unwrap();
    let tampered = db.apply_cache_gc_plan_topology(&apply).await.unwrap_err();
    assert!(format!("{tampered:#}").contains("digests"));
    db.fixture_backend().execute("UPDATE cache_gc_plan_actions SET expected_provider_version = 'upload-one' WHERE cache_id = 1", &[]).await.unwrap();
    db.fixture_backend()
        .execute(
            "UPDATE object_placements SET provider_version = 'upload-one' WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap();
    db.apply_cache_gc_plan_topology(&apply).await.unwrap();

    let jobs = db
        .list_cache_gc_deletion_jobs_topology(1, Some("operation-versioned"))
        .await
        .unwrap();
    assert_eq!(jobs.len(), 2);
    let narinfo = jobs.iter().find(|job| job.phase == "narinfo").unwrap();
    assert_eq!(
        narinfo.expected_provider_version.as_deref(),
        Some("upload-one")
    );
    db.claim_cache_gc_deletion_job(
        1,
        &narinfo.job_id,
        narinfo.resource_version,
        "delete-versioned",
        102,
    )
    .await
    .unwrap();
    let receipt = db
        .object_deletion_attempt_receipt("delete-versioned")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        receipt.expected_provider_version.as_deref(),
        Some("upload-one")
    );

    // Later observations cannot rewrite the durable backend request.
    db.fixture_backend()
        .execute(
            "UPDATE object_placements SET provider_version = 'upload-three' WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        db.current_object_deletion_attempt_receipt(1, &narinfo.job_id)
            .await
            .unwrap()
            .unwrap()
            .expected_provider_version,
        receipt.expected_provider_version
    );

    let recorded = Arc::new(Mutex::new(None));
    let controller = crate::gc_controller::CacheGcDeletionController::new(
        Arc::new(db),
        Arc::new(RecordingStorage(Arc::clone(&recorded))),
    );
    let fresh = controller.run_due(103, 10).await.unwrap();
    assert_eq!(
        fresh.examined, 0,
        "fresh running deletion job must not be re-executed by another pass before lease expiry"
    );
    let reclaim_at = 102 + aos_hub_db::db::CACHE_GC_DELETION_JOB_LEASE_TIMEOUT_SECS;
    let stats = controller.run_due(reclaim_at, 10).await.unwrap();
    assert_eq!(stats.failed, 1);
    assert_eq!(
        recorded
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .expected_provider_version
            .as_deref(),
        Some("upload-one")
    );
}

#[tokio::test]
async fn legacy_r2_inventory_requires_rescan_before_creating_actions() {
    let db = inventory_fixture(None).await;

    let error = db
        .build_cache_gc_plan_topology(
            1,
            "actor-scope",
            "user:1",
            "legacy-request",
            "request-digest",
            100,
            200,
        )
        .await
        .unwrap_err();

    assert!(format!("{error:#}").contains("rescan complete inventory"));
    let count: i64 = db
        .fixture_backend()
        .query_opt("SELECT COUNT(*) FROM cache_gc_plans", &[])
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn legacy_r2_job_cannot_claim_or_invent_a_provider_version() {
    let db = deletion_fixture().await;
    db.fixture_backend()
        .execute(R2_BINDING_SQL, &[])
        .await
        .unwrap();

    assert!(
        db.claim_cache_gc_deletion_job(1, "delete-job", 1, "legacy-attempt", 20)
            .await
            .is_err()
    );
    assert!(
        db.object_deletion_attempt_receipt("legacy-attempt")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        db.list_runnable_object_deletion_jobs(20, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        db.object_deletion_job(1, "delete-job")
            .await
            .unwrap()
            .unwrap()
            .state,
        "pending"
    );
}

#[tokio::test]
async fn legacy_r2_response_finalization_and_terminal_replay_remain_safe() {
    let db = deletion_fixture().await;
    let claimed = db
        .claim_cache_gc_deletion_job(1, "delete-job", 1, "legacy-response", 20)
        .await
        .unwrap();
    db.record_object_deletion_attempt_response(&RecordObjectDeletionAttemptResponse {
        request_id: "legacy-response".into(),
        cache_id: 1,
        job_id: "delete-job".into(),
        outcome: "not_found".into(),
        response_etag: None,
        response_hash: None,
        response_size: None,
        error_class: None,
        response_detail: None,
        responded_at: 21,
    })
    .await
    .unwrap();
    db.fixture_backend()
        .execute(R2_BINDING_SQL, &[])
        .await
        .unwrap();

    let completed = db
        .succeed_cache_gc_deletion_job(
            1,
            "delete-job",
            claimed.resource_version,
            "legacy-response",
            22,
        )
        .await
        .unwrap();
    let replay = db
        .succeed_cache_gc_deletion_job(
            1,
            "delete-job",
            claimed.resource_version,
            "legacy-response",
            22,
        )
        .await
        .unwrap();

    assert_eq!(completed, replay);
    assert_eq!(completed.state, "succeeded");
    assert_eq!(completed.expected_provider_version, None);
    assert_eq!(
        db.object_deletion_attempt_receipt("legacy-response")
            .await
            .unwrap()
            .unwrap()
            .expected_provider_version,
        None
    );
}

#[tokio::test]
async fn gc_controller_run_due_cascades_exhausted_jobs_and_reaps_stale_retention_refreshes() {
    let db = inventory_fixture(Some("upload-one")).await;
    db.fixture_backend()
        .execute(
            "UPDATE cache_gc_policies SET retry_max_attempts = 1 WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap();

    // Seed a crashed building retention refresh older than lease timeout.
    let org_id = db.create_org("gc-ctrl-org", "GC Ctrl").await.unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "gc-ctrl-reg", "private", &[], false)
        .await
        .unwrap();
    db.fixture_backend()
        .execute(
            "INSERT INTO registry_index
               (registry_id, generation, last_indexed_commit, content_digest, state, indexed_at)
             VALUES (?1, 1, 'commit-ctrl', 'digest-ctrl', 'fresh', 1)
             ON CONFLICT(registry_id) DO UPDATE SET
               generation = excluded.generation,
               last_indexed_commit = excluded.last_indexed_commit,
               content_digest = excluded.content_digest,
               state = excluded.state,
               indexed_at = excluded.indexed_at",
            &[aos_hub_db::value::Value::Int(registry_id)],
        )
        .await
        .unwrap();
    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    let selector = r#"{"currentCatalog":true}"#;
    let selector_digest = hex::encode(Sha256::digest(selector.as_bytes()));
    let sub = db
        .set_cache_retention_subscription_topology(
            &aos_hub_db::db::SetCacheRetentionSubscriptionTopology {
                cache_id: 1,
                registry_id,
                selector_json: selector.into(),
                selector_digest: selector_digest.clone(),
                removal_grace_secs: 60,
                exposure_acknowledged_at: None,
                enabled: false,
                expected_resource_version: None,
                expected_cache_epoch: epoch,
                mutation_id: "mut-ctrl-sub".into(),
                now: 50,
            },
        )
        .await
        .unwrap();
    // Temporarily enable to start a building refresh, then leave it stranded.
    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    let sub = db
        .set_cache_retention_subscription_topology(
            &aos_hub_db::db::SetCacheRetentionSubscriptionTopology {
                cache_id: 1,
                registry_id,
                selector_json: selector.into(),
                selector_digest: selector_digest.clone(),
                removal_grace_secs: 60,
                exposure_acknowledged_at: None,
                enabled: true,
                expected_resource_version: Some(sub.resource_version),
                expected_cache_epoch: epoch,
                mutation_id: "mut-ctrl-sub-on".into(),
                now: 51,
            },
        )
        .await
        .unwrap();
    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    db.begin_retention_refresh_topology(&aos_hub_db::db::BeginRetentionRefresh {
        refresh_id: "crashed-refresh-1".into(),
        subscription_id: sub.id,
        expected_subscription_version: sub.resource_version,
        expected_cache_epoch: epoch,
        selector_digest: selector_digest.clone(),
        registry_source_revision: "commit-ctrl".into(),
        registry_index_generation: 1,
        registry_index_digest: "digest-ctrl".into(),
        expected_reason_count: 0,
        started_at: 60,
    })
    .await
    .unwrap();
    // Disable subscription so GC plan apply can proceed without waiting on the crashed refresh.
    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    db.set_cache_retention_subscription_topology(
        &aos_hub_db::db::SetCacheRetentionSubscriptionTopology {
            cache_id: 1,
            registry_id,
            selector_json: selector.into(),
            selector_digest,
            removal_grace_secs: 60,
            exposure_acknowledged_at: None,
            enabled: false,
            expected_resource_version: Some(sub.resource_version),
            expected_cache_epoch: epoch,
            mutation_id: "mut-ctrl-sub-off".into(),
            now: 61,
        },
    )
    .await
    .unwrap();

    // Build and apply a GC plan with narinfo -> nar jobs (max_attempts = 1).
    let plan = db
        .build_cache_gc_plan_topology(1, "actor-scope", "user:1", "ctrl-plan", "d-ctrl", 100, 300)
        .await
        .unwrap();
    db.apply_cache_gc_plan_topology(&ApplyCacheGcPlan {
        plan_id: plan.plan_id.clone(),
        claim_id: "ctrl-apply".into(),
        operation_id: "ctrl-op".into(),
        actor_scope_digest: "actor-scope".into(),
        confirmation_hash: plan.confirmation_hash.clone(),
        now: 101,
    })
    .await
    .unwrap();

    // Claim the narinfo job and let its worker crash past lease timeout.
    let jobs = db
        .list_cache_gc_deletion_jobs_topology(1, Some("ctrl-op"))
        .await
        .unwrap();
    let narinfo = jobs.iter().find(|j| j.phase == "narinfo").unwrap();
    let nar = jobs.iter().find(|j| j.phase == "nar").unwrap();
    db.claim_cache_gc_deletion_job(
        1,
        &narinfo.job_id,
        narinfo.resource_version,
        "req-crash",
        102,
    )
    .await
    .unwrap();

    // Running `CacheGcDeletionController::run_due` after both lease timeouts must:
    // 1. Reclaim and cascade BOTH exhausted narinfo and dependent nar to `abandoned`,
    //    unblocking future `begin_cache_inventory_topology`.
    // 2. Reap the crashed `building` retention refresh to `failed`.
    let db = Arc::new(db);
    let controller = crate::gc_controller::CacheGcDeletionController::new(
        Arc::clone(&db),
        Arc::new(RecordingStorage(Arc::new(Mutex::new(None)))),
    );
    let run_at = 60 + aos_hub_db::db::CACHE_RETENTION_REFRESH_LEASE_TIMEOUT_SECS + 100;
    controller.run_due(run_at, 10).await.unwrap();

    assert_eq!(
        db.object_deletion_job(1, &narinfo.job_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        "abandoned"
    );
    assert_eq!(
        db.object_deletion_job(1, &nar.job_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        "abandoned"
    );
    let refresh_state: String = db
        .fixture_backend()
        .query_opt(
            "SELECT state FROM cache_retention_refreshes WHERE refresh_id = 'crashed-refresh-1'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(refresh_state, "failed");

    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    db.begin_cache_inventory_topology(1, 3, epoch, "inv-unblocked", run_at + 1, run_at + 200)
        .await
        .unwrap();
}

#[tokio::test]
async fn reclaimed_deletion_job_re_dispatches_same_request_id_with_higher_claim_epoch() {
    let db = deletion_fixture().await;
    let first_claim = db
        .claim_cache_gc_deletion_job_owned(
            1,
            "delete-job",
            1,
            "req-initial-crash",
            "dead-worker",
            200,
            20,
        )
        .await
        .unwrap();
    assert_eq!(first_claim.attempt_count, 1);
    assert_eq!(first_claim.claim_epoch, 1);

    let recorded = Arc::new(Mutex::new(None));
    let db = Arc::new(db);
    let controller = crate::gc_controller::CacheGcDeletionController::with_owner_token(
        Arc::clone(&db),
        Arc::new(RecordingStorage(Arc::clone(&recorded))),
        "live-worker",
    );

    // Before lease expiry, the live worker skips the claimed job.
    assert_eq!(controller.run_due(199, 10).await.unwrap().examined, 0);

    // At lease expiry, run_due reclaims the job without burning attempt_count,
    // claims it under claim_epoch = 2, and re-dispatches the exact same request_id.
    let stats = controller.run_due(200, 10).await.unwrap();
    assert_eq!(stats.failed, 1);
    assert!(recorded.lock().unwrap().is_some());
    let receipt = db
        .object_deletion_attempt_receipt("req-initial-crash")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.state, "finalized");
    assert_eq!(receipt.attempt_number, 1);
    let receipt_count: i64 = db
        .fixture_backend()
        .query_opt(
            "SELECT COUNT(*) FROM object_deletion_attempt_receipts WHERE job_id = 'delete-job'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(receipt_count, 1);
    let job = db
        .object_deletion_job(1, "delete-job")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.attempt_count, 1);
    assert_eq!(job.claim_epoch, 2);
}

#[tokio::test]
async fn eff6_gc_controller_threads_observed_and_job_bound_guard_incarnation() {
    let db = inventory_fixture(Some("upload-one")).await;
    let plan = db
        .build_cache_gc_plan_topology(
            1,
            "actor-scope",
            "user:1",
            "inc-plan",
            "inc-digest",
            100,
            200,
        )
        .await
        .unwrap();
    db.apply_cache_gc_plan_topology(&ApplyCacheGcPlan {
        plan_id: plan.plan_id.clone(),
        claim_id: "inc-apply".into(),
        operation_id: "inc-op".into(),
        actor_scope_digest: "actor-scope".into(),
        confirmation_hash: plan.confirmation_hash.clone(),
        now: 101,
    })
    .await
    .unwrap();

    let jobs = db
        .list_cache_gc_deletion_jobs_topology(1, Some("inc-op"))
        .await
        .unwrap();
    let narinfo = jobs.iter().find(|job| job.phase == "narinfo").unwrap();
    let action_row = db
        .fixture_backend()
        .query_opt(
            "SELECT object.object_key, job.expected_etag
             FROM object_deletion_jobs job
             JOIN surface_objects object
               ON object.id = job.surface_object_id
              AND object.cache_id = job.cache_id
             WHERE job.cache_id = 1 AND job.job_id = ?1",
            &[aos_hub_db::value::Value::Text(narinfo.job_id.clone())],
        )
        .await
        .unwrap()
        .unwrap();
    let object_key: String = action_row.get(0).unwrap();
    let expected_etag: Option<String> = action_row.get(1).unwrap();

    // Record observed guard incarnation from `/head` matching the reviewed object identity.
    db.record_observed_guard_incarnation(
        narinfo.placement_id,
        &object_key,
        narinfo.expected_provider_version.as_deref(),
        expected_etag.as_deref(),
        7,
    )
    .await
    .unwrap();

    let recorded = Arc::new(Mutex::new(None));
    let db = Arc::new(db);
    let controller = crate::gc_controller::CacheGcDeletionController::new(
        Arc::clone(&db),
        Arc::new(RecordingStorage(Arc::clone(&recorded))),
    );
    let stats = controller.run_due(105, 10).await.unwrap();
    assert_eq!(stats.failed, 1);
    assert_eq!(
        recorded
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .expected_incarnation,
        Some(7)
    );

    // Job-bound incarnation overrides observed fallback when present.
    db.record_deletion_job_guard_incarnation(&narinfo.job_id, 11)
        .await
        .unwrap();
    assert_eq!(
        db.lookup_deletion_job_guard_incarnation(&narinfo.job_id)
            .await
            .unwrap(),
        Some(11)
    );
}
