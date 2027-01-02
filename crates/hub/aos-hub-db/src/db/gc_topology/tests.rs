//! Unit and integration tests for binary-cache GC topology, write tickets, inventory, and retention.

use sha2::Digest as _;

use super::plans::cache_gc_plan_apply_prefix_statements;
use super::types::{digest_text, quota_reservation_statements};
use super::write_tickets::require_same_part_body;
use crate::backend::Statement;
use crate::db::Database;
use crate::db::fixtures::cache_gc::{
    deletion_fixture, stage_test_inventory_candidate_with_version,
};
use crate::db::fixtures::cache_gc::{gc_fixture, install_inventory_placement};

use super::*;
use crate::db::SurfaceTarget;

#[tokio::test]
async fn do_e2e_fixture_has_distinct_flat_and_nested_surface_identities() {
    let db = Database::open_in_memory().await.unwrap();
    db.install_do_e2e_topology_fixture().await.unwrap();
    db.install_do_e2e_topology_fixture().await.unwrap();

    let flat_cache = db
        .binary_cache_by_slug("flat-cache")
        .await
        .unwrap()
        .unwrap();
    let flat_topology = db
        .cache_gc_topology_state(flat_cache.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(flat_topology.cache_id, flat_cache.id);
    assert_eq!(flat_topology.epoch, 0);
    assert_eq!(flat_topology.inventory_generation, 1);
    let head = db
        .backend
        .query_opt(
            "SELECT resource_version, updated_at FROM cache_gc_heads
             WHERE cache_id = ?1",
            &vals![flat_cache.id],
        )
        .await
        .unwrap()
        .unwrap();
    let head_resource_version: i64 = head.get(0).unwrap();
    let head_updated_at: i64 = head.get(1).unwrap();
    assert_eq!(head_resource_version, 1);
    assert_eq!(head_updated_at, 1);
    assert!(
        db.binary_cache_by_slug("failure/cache")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        db.registry_by_slug("flat-registry")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        db.registry_by_slug("failure/registry")
            .await
            .unwrap()
            .is_some()
    );
}

#[test]
fn multipart_retry_rejects_same_size_with_different_body_digest() {
    let existing = WriteTicketPartRecord {
        part_number: 1,
        admitted_size: 4,
        body_digest: "a".repeat(64),
        state: "confirmed".to_string(),
        etag: Some("etag".to_string()),
    };
    assert!(require_same_part_body(&existing, 4, &"b".repeat(64)).is_err());
    assert!(require_same_part_body(&existing, 4, &"a".repeat(64)).is_ok());
}

#[tokio::test]
async fn reusable_cache_write_ticket_requires_exact_live_request_and_writer() {
    let db = Database::open_in_memory().await.unwrap();
    db.install_write_failure_test_tickets().await.unwrap();

    let single = db
        .reusable_cache_write_ticket(
            1,
            "single-pre",
            1,
            "single",
            "observing",
            None,
            1,
            1,
            1,
            1,
            50,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(single.ticket_id, "cache-single-pre");
    assert!(
        db.reusable_cache_write_ticket(
            1,
            "single-pre",
            2,
            "single",
            "observing",
            None,
            1,
            1,
            1,
            1,
            50,
        )
        .await
        .unwrap()
        .is_none()
    );
    assert!(
        db.reusable_cache_write_ticket(
            1,
            "single-pre",
            1,
            "single",
            "observing",
            None,
            1,
            1,
            1,
            1,
            100,
        )
        .await
        .unwrap()
        .is_none()
    );

    db.backend
        .checked_batch(&[Statement::new(
            "UPDATE cache_write_tickets SET intended_object_hash = ?1
             WHERE ticket_id = 'cache-single-post'",
            vals!["a".repeat(64)],
        )
        .expecting(1)])
        .await
        .unwrap();
    let active_single = db
        .reusable_cache_write_ticket(
            1,
            "single-post",
            1,
            "single",
            "active",
            None,
            1,
            1,
            1,
            1,
            50,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active_single.ticket_id, "cache-single-post");

    let multipart_observing = db
        .reusable_cache_write_ticket(
            1,
            "multipart-pre",
            1,
            "multipart",
            "observing",
            None,
            1,
            1,
            1,
            1,
            50,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(multipart_observing.ticket_id, "cache-multipart-pre");

    db.backend
        .checked_batch(&[Statement::new(
            "UPDATE cache_write_tickets SET backend_upload_id = 'backend-upload'
             WHERE ticket_id = 'cache-multipart-post'",
            vec![],
        )
        .expecting(1)])
        .await
        .unwrap();
    let multipart = db
        .reusable_cache_write_ticket(
            1,
            "multipart-post",
            1,
            "multipart",
            "active",
            None,
            1,
            1,
            1,
            1,
            50,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(multipart.ticket_id, "cache-multipart-post");

    db.backend
        .checked_batch(&[Statement::new(
            "UPDATE cache_write_tickets SET state = 'completing'
             WHERE ticket_id = 'cache-multipart-post'",
            vec![],
        )
        .expecting(1)])
        .await
        .unwrap();
    let completing = db
        .reusable_cache_write_ticket(
            1,
            "multipart-post",
            1,
            "multipart",
            "completing",
            None,
            1,
            1,
            1,
            1,
            50,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(completing.ticket_id, "cache-multipart-post");
}

#[tokio::test]
async fn multipart_parts_admit_and_confirm_independently_under_concurrency() {
    let db = Database::open_in_memory().await.unwrap();
    db.install_write_failure_test_tickets().await.unwrap();
    db.backend
        .checked_batch(&[Statement::new(
            "UPDATE cache_write_tickets SET declared_size = 8
             WHERE ticket_id = 'cache-multipart-post'",
            vec![],
        )
        .expecting(1)])
        .await
        .unwrap();

    let digest_one = "1".repeat(64);
    let digest_two = "2".repeat(64);
    let (cache_one, cache_two) = tokio::join!(
        db.admit_cache_write_part("cache-multipart-post", 1, 1, 4, &digest_one,),
        db.admit_cache_write_part("cache-multipart-post", 1, 2, 4, &digest_two,),
    );
    cache_one.unwrap();
    cache_two.unwrap();
    let (cache_one, cache_two) = tokio::join!(
        db.confirm_cache_write_part("cache-multipart-post", 1, 1, "etag-1"),
        db.confirm_cache_write_part("cache-multipart-post", 1, 2, "etag-2"),
    );
    cache_one.unwrap();
    cache_two.unwrap();
    let ticket = db
        .cache_write_ticket("cache-multipart-post")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ticket.uploaded_size, 8);
    db.confirm_cache_write_part("cache-multipart-post", 1, 1, "etag-1")
        .await
        .unwrap();
    assert!(
        db.confirm_cache_write_part("cache-multipart-post", 1, 1, "different-etag")
            .await
            .is_err()
    );
    assert!(
        db.admit_cache_write_part("cache-multipart-post", 1, 3, 1, &"4".repeat(64),)
            .await
            .is_err()
    );
    assert!(
        db.admit_cache_write_part("cache-multipart-post", 1, 1, 4, &"3".repeat(64),)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn simultaneous_same_part_admission_is_idempotent_or_conflicts_by_body() {
    let db = Database::open_in_memory().await.unwrap();
    db.install_write_failure_test_tickets().await.unwrap();
    db.backend
        .checked_batch(&[Statement::new(
            "UPDATE cache_write_tickets SET declared_size = 4
             WHERE ticket_id = 'cache-multipart-post'",
            vec![],
        )
        .expecting(1)])
        .await
        .unwrap();
    let digest = "a".repeat(64);

    let (cache_left, cache_right) = tokio::join!(
        db.admit_cache_write_part("cache-multipart-post", 1, 1, 4, &digest),
        db.admit_cache_write_part("cache-multipart-post", 1, 1, 4, &digest),
    );
    cache_left.unwrap();
    cache_right.unwrap();
    let cache = db
        .cache_write_ticket("cache-multipart-post")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cache.uploaded_size, 4);

    let conflicting = Database::open_in_memory().await.unwrap();
    conflicting
        .install_write_failure_test_tickets()
        .await
        .unwrap();
    conflicting
        .backend
        .checked_batch(&[Statement::new(
            "UPDATE cache_write_tickets SET declared_size = 4
             WHERE ticket_id = 'cache-multipart-post'",
            vec![],
        )
        .expecting(1)])
        .await
        .unwrap();
    let digest_left = "b".repeat(64);
    let digest_right = "c".repeat(64);
    let (cache_left, cache_right) = tokio::join!(
        conflicting.admit_cache_write_part("cache-multipart-post", 1, 1, 4, &digest_left,),
        conflicting.admit_cache_write_part("cache-multipart-post", 1, 1, 4, &digest_right,),
    );
    assert_eq!(
        usize::from(cache_left.is_ok()) + usize::from(cache_right.is_ok()),
        1
    );
    let cache = conflicting
        .cache_write_ticket("cache-multipart-post")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cache.uploaded_size, 4);
}

#[tokio::test]
async fn uncertain_cache_writes_commit_quota_and_retain_inventory_fences() {
    let db = Database::open_in_memory().await.unwrap();
    db.install_write_failure_test_tickets().await.unwrap();
    db.prepare_ambiguous_recovery_test_tickets().await.unwrap();

    let cache = db
        .cache_write_ticket("cache-multipart-post")
        .await
        .unwrap()
        .unwrap();
    db.mark_cache_write_ticket_uncertain(&cache.ticket_id, cache.resource_version, 20)
        .await
        .unwrap();
    let cache = db
        .test_cache_write_ticket_settlement(&cache.ticket_id)
        .await
        .unwrap();
    assert_eq!(cache.state, "completed");
    assert_eq!(cache.quota_state, "committed");
    assert_eq!(cache.active_slot, None);
    assert_eq!(cache.covered_inventory_generation, None);

    assert_eq!(db.test_org_usage(1).await.unwrap(), (1, 1));
}

#[tokio::test]
async fn completing_ambiguity_becomes_conservative_after_bounded_retries() {
    let db = Database::open_in_memory().await.unwrap();
    db.install_write_failure_test_tickets().await.unwrap();
    db.prepare_ambiguous_recovery_test_tickets().await.unwrap();

    for attempt in 0..8 {
        let cache = db
            .cache_write_ticket("cache-multipart-post")
            .await
            .unwrap()
            .unwrap();
        db.defer_cache_write_recovery(
            &cache.ticket_id,
            cache.resource_version,
            200 + attempt,
            "opaque or delayed completion evidence",
        )
        .await
        .unwrap();
    }

    let cache = db
        .test_cache_write_ticket_settlement("cache-multipart-post")
        .await
        .unwrap();
    assert_eq!(cache.state, "completed");
    assert_eq!(cache.covered_inventory_generation, None);
    assert_eq!(cache.quota_state, "committed");
    assert_eq!(cache.active_slot, None);
    assert_eq!(cache.recovery_attempts, 8);
    assert_eq!(db.test_org_usage(1).await.unwrap(), (1, 1));
}

#[tokio::test]
async fn cache_creation_initializes_fail_closed_gc_topology() {
    let db = Database::open_in_memory().await.unwrap();
    let cache_id = db
        .create_binary_cache(None, "new-cache", "New cache", "private", 40, "zstd", true)
        .await
        .unwrap();
    let state = db.cache_gc_topology_state(cache_id).await.unwrap().unwrap();
    assert_eq!(state.epoch, 0);
    assert_eq!(state.inventory_generation, 1);
    assert!(!state.destructive_enabled);
    let policy = db
        .cache_gc_policy_topology(cache_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(policy.unreferenced_grace_secs, 604_800);
}

#[tokio::test]
async fn expired_write_ticket_scans_require_bounded_pages() {
    let db = Database::open_in_memory().await.unwrap();
    assert!(
        db.list_expired_cache_write_tickets(1, 10, i64::MIN, "", 257)
            .await
            .is_err()
    );
    assert!(
        db.list_expired_cache_write_tickets_global(10, i64::MIN, "", 257)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn cache_write_recovery_cursor_is_durable_and_cas_guarded() {
    let db = Database::open_in_memory().await.unwrap();
    assert_eq!(
        db.cache_write_recovery_cursor().await.unwrap(),
        (
            aos_hub_model::cache::CACHE_WRITE_RECOVERY_CURSOR_START,
            String::new(),
            1
        )
    );

    db.advance_cache_write_recovery_cursor(1, 42, "ticket-42", 100)
        .await
        .unwrap();
    assert_eq!(
        db.cache_write_recovery_cursor().await.unwrap(),
        (42, "ticket-42".to_string(), 2)
    );

    assert!(
        db.advance_cache_write_recovery_cursor(1, 43, "stale-ticket", 101)
            .await
            .is_err()
    );
    assert_eq!(
        db.cache_write_recovery_cursor().await.unwrap(),
        (42, "ticket-42".to_string(), 2)
    );
}

#[tokio::test]
async fn quota_reservation_rolls_back_with_failed_ticket_batch() {
    let db = Database::open_in_memory().await.unwrap();
    db.backend
        .checked_batch(&[
            Statement::new(
                "INSERT INTO orgs (id, stable_id, slug, name, created_at)
                 VALUES (1, 'org:00000000000000000000000000000001',
                   'quota-test', 'Quota test', 1)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO org_quotas (org_id, max_bytes, max_objects)
                 VALUES (1, 100, 10)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO org_usage (org_id, used_bytes, object_count, updated_at)
                 VALUES (1, 0, 0, 1)",
                vec![],
            )
            .expecting(1),
        ])
        .await
        .unwrap();

    let mut statements = quota_reservation_statements(Some(1), 40, 1, 2);
    statements.push(
        Statement::new(
            "UPDATE org_usage SET updated_at = 2 WHERE org_id = 999",
            vec![],
        )
        .expecting(1),
    );
    assert!(db.backend.checked_batch(&statements).await.is_err());

    let usage = db
        .backend
        .query_opt(
            "SELECT used_bytes, object_count FROM org_usage WHERE org_id = 1",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(usage.get::<i64>(0).unwrap(), 0);
    assert_eq!(usage.get::<i64>(1).unwrap(), 0);

    assert!(
        db.backend
            .checked_batch(&quota_reservation_statements(Some(1), 101, 1, 3))
            .await
            .is_err()
    );
    let usage = db
        .backend
        .query_opt(
            "SELECT used_bytes, object_count FROM org_usage WHERE org_id = 1",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(usage.get::<i64>(0).unwrap(), 0);
    assert_eq!(usage.get::<i64>(1).unwrap(), 0);
}

async fn stage_cache_fixture(db: &Database, stage_id: &str, root_hash: Option<&str>) -> i64 {
    use aos_registry_format::staging::{
        STAGE_SCHEMA, StageObject, StageRevision, inventory_digest,
    };

    let registry_id = db
        .register_registry("cache-staged-retention", &[], false)
        .await
        .unwrap();
    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();
    let inventory = if root_hash.is_some() {
        vec![]
    } else {
        vec![StageObject {
            path: "nar/shared.nar".into(),
            sha256: format!("sha256:{}", "e".repeat(64)),
            byte_size: 10,
            kind: "nar".into(),
            media_type: "application/octet-stream".into(),
        }]
    };
    let revision = StageRevision {
        schema: STAGE_SCHEMA.into(),
        id: stage_id.into(),
        registry: registry.slug,
        revision: 1,
        release_id: "1.0.0".into(),
        source_branch: "maintainer/candidate".into(),
        commit: "c".repeat(64),
        container: None,
        inventory_digest: inventory_digest(&inventory).unwrap(),
        inventory,
        publication: vec![],
        store_roots: root_hash
            .map(|hash| format!("/nix/store/{hash}-fixture"))
            .into_iter()
            .collect(),
    };
    db.upsert_staged_release(registry_id, &revision, 0, None, 100)
        .await
        .unwrap();
    registry_id
}

async fn seed_staged_cache_graph(db: &Database) {
    use crate::db::SetSurfaceObject;

    let nar = db
        .create_surface_object(&SetSurfaceObject {
            surface: SurfaceTarget::BinaryCache(1),
            object_key: "nar/shared.nar".into(),
            content_hash: Some("sha256:file".into()),
            size: Some(10),
            object_kind: "immutable".into(),
            mutable_publication_id: None,
        })
        .await
        .unwrap();
    db.backend.execute(
                "INSERT INTO cache_nar_objects
                 (cache_id, nar_surface_object_id, nar_hash, nar_size, file_hash, file_size, compression)
                 VALUES (1, ?1, 'sha256:nar', 10, 'sha256:file', 10, 'none')",
                &vals![nar.id],
            ).await.unwrap();
    for (index, hash, references) in [(1, "a".repeat(32), 1), (2, "b".repeat(32), 0)] {
        let narinfo = db
            .create_surface_object(&SetSurfaceObject {
                surface: SurfaceTarget::BinaryCache(1),
                object_key: format!("{hash}.narinfo"),
                content_hash: Some("sha256:narinfo".into()),
                size: Some(1),
                object_kind: "immutable".into(),
                mutable_publication_id: None,
            })
            .await
            .unwrap();
        db.backend
            .execute(
                "INSERT INTO cache_objects
                     (id, cache_id, store_hash, store_name, narinfo_surface_object_id,
                      nar_surface_object_id, nar_hash, nar_size, file_hash, file_size,
                      compression, reference_count, published_at)
                     VALUES (?1, 1, ?2, 'fixture', ?3, ?4, 'sha256:nar', 10,
                       'sha256:file', 10, 'none', ?5, 1)",
                &vals![index, hash, narinfo.id, nar.id, references],
            )
            .await
            .unwrap();
    }
    db.backend
        .execute(
            "INSERT INTO cache_object_references
                 (cache_id, cache_object_id, referenced_store_hash, referenced_cache_object_id)
                 VALUES (1, 1, ?1, 2)",
            &vals!["b".repeat(32)],
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn staged_cache_roots_retain_dependency_and_shared_nar_until_discard_grace() {
    assert_stage_cache_retention(false).await;
}

#[tokio::test]
async fn staged_nar_inventory_without_store_roots_retains_shared_objects() {
    assert_stage_cache_retention(true).await;
}

async fn assert_stage_cache_retention(inventory_only: bool) {
    let db = gc_fixture().await;
    seed_staged_cache_graph(&db).await;
    let root_hash = "a".repeat(32);
    let registry_id = stage_cache_fixture(
        &db,
        "candidate",
        (!inventory_only).then_some(root_hash.as_str()),
    )
    .await;

    let protected = db
        .build_cache_gc_plan_topology(
            1,
            "actor",
            "user:1",
            "active-stage",
            "request-active",
            200,
            300,
        )
        .await
        .unwrap();
    assert!(protected.objects.is_empty());
    assert!(protected.actions.is_empty());

    db.discard_staged_release(registry_id, "candidate", 1, 300)
        .await
        .unwrap();
    let in_grace = db
        .build_cache_gc_plan_topology(
            1,
            "actor",
            "user:1",
            "discard-grace",
            "request-grace",
            400,
            500,
        )
        .await
        .unwrap();
    assert!(in_grace.objects.is_empty());

    // Grace expiration removes the stage roots. Ordinary cache GC first
    // observes unreferenced identities, then waits its own configured grace.
    let first_unreferenced = 300 + crate::db::STAGED_RELEASE_GRACE_SECONDS;
    let observed = db
        .build_cache_gc_plan_topology(
            1,
            "actor",
            "user:1",
            "expired-stage",
            "request-expired",
            first_unreferenced,
            first_unreferenced + 100,
        )
        .await
        .unwrap();
    assert!(observed.objects.is_empty());
    let eligible = db
        .build_cache_gc_plan_topology(
            1,
            "actor",
            "user:1",
            "eligible-stage",
            "request-eligible",
            first_unreferenced + 3600,
            first_unreferenced + 3700,
        )
        .await
        .unwrap();
    assert_eq!(eligible.objects.len(), 2);
}

#[tokio::test]
async fn staged_cache_root_admission_invalidates_an_older_gc_plan() {
    assert_stage_admission_invalidates_plan(false).await;
}

#[tokio::test]
async fn staged_nar_inventory_without_store_roots_invalidates_an_older_gc_plan() {
    assert_stage_admission_invalidates_plan(true).await;
}

async fn assert_stage_admission_invalidates_plan(inventory_only: bool) {
    let db = gc_fixture().await;
    seed_staged_cache_graph(&db).await;
    db.backend
        .execute(
            "UPDATE cache_gc_state SET destructive_enabled = 1 WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE cache_objects SET unreferenced_since = 1 WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap();
    let plan = db
        .build_cache_gc_plan_topology(
            1,
            "actor",
            "user:1",
            "before-stage",
            "before-stage-request",
            4000,
            4100,
        )
        .await
        .unwrap();
    assert_eq!(plan.objects.len(), 2);
    let actor_scope: String = db
        .backend
        .query_opt(
            "SELECT actor_scope_digest FROM cache_gc_plans WHERE plan_id = ?1",
            &vals![plan.plan_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();

    let root_hash = "a".repeat(32);
    stage_cache_fixture(
        &db,
        "new-root",
        (!inventory_only).then_some(root_hash.as_str()),
    )
    .await;
    let current = db
        .backend
        .query_opt(
            "SELECT epoch, root_generation FROM cache_gc_state WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert!(current.get::<i64>(0).unwrap() > plan.expected_epoch);
    assert!(current.get::<i64>(1).unwrap() > plan.root_generation);
    assert!(
        db.apply_cache_gc_plan_topology(&ApplyCacheGcPlan {
            plan_id: plan.plan_id,
            claim_id: "stale-stage-claim".into(),
            operation_id: "stale-stage-operation".into(),
            actor_scope_digest: actor_scope,
            confirmation_hash: plan.confirmation_hash,
            now: 4020,
        })
        .await
        .is_err()
    );
    let active = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM cache_objects WHERE cache_id = 1 AND lifecycle_state = 'active'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get::<i64>(0)
        .unwrap();
    assert_eq!(active, 2);
}

async fn stage_test_inventory_candidate(
    db: &Database,
    generation: i64,
    placement_id: i64,
    narinfo_hash: &str,
) {
    stage_test_inventory_candidate_with_version(db, generation, placement_id, narinfo_hash, None)
        .await;
}

#[tokio::test]
async fn inventory_publication_carries_over_writes_admitted_during_scan() {
    let db = gc_fixture().await;
    install_writable_gc_placement(&db, "000108").await;

    db.backend
        .execute(
            "INSERT INTO cache_write_tickets
             (ticket_id, cache_id, object_key, declared_size, upload_kind,
              placement_id, placement_resource_version,
              placement_write_spec_version, binding_id,
              binding_resource_version, binding_write_revision,
              write_credential_purpose, write_credential_generation,
              starting_inventory_generation, state, active_cache_slot,
              expires_at, created_at, finished_at)
             VALUES ('pre-scan-completed', 1, 'nar/pre.nar', 1, 'single',
               1, 1, 1, 1, 1, 1, 'write', 1, 1, 'completed', NULL, 100, 5, 9)",
            &[],
        )
        .await
        .unwrap();

    // CACHE-19: inventory begin and publish succeed even while active write
    // tickets are in flight; pre-scan completed tickets are covered and
    // concurrent or post-scan tickets carry over to the next generation.
    db.begin_cache_inventory_topology(1, 2, 0, "inventory-owner", 10, 100)
        .await
        .unwrap();
    db.stage_cache_inventory_manifest(1, 2, 1, "inventory-owner", "empty", 0, 20)
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO cache_write_tickets
             (ticket_id, cache_id, object_key, declared_size, upload_kind,
              placement_id, placement_resource_version,
              placement_write_spec_version, binding_id,
              binding_resource_version, binding_write_revision,
              write_credential_purpose, write_credential_generation,
              starting_inventory_generation, state, active_cache_slot,
              expires_at, created_at)
             VALUES ('concurrent-upload', 1, 'nar/new.nar', 1, 'single',
               1, 1, 1, 1, 1, 1, 'write', 1, 1, 'active', 1, 100, 20)",
            &[],
        )
        .await
        .unwrap();

    db.publish_cache_inventory_topology(
        1,
        2,
        "inventory-owner",
        "empty-inventory",
        0,
        "inventory-with-upload",
        21,
    )
    .await
    .unwrap();
    let state = db.cache_gc_topology_state(1).await.unwrap().unwrap();
    assert_eq!(state.inventory_generation, 2);

    let pre = db
        .cache_write_ticket("pre-scan-completed")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pre.covered_inventory_generation, Some(2));
    let concurrent = db
        .cache_write_ticket("concurrent-upload")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(concurrent.state, "active");
    assert_eq!(concurrent.covered_inventory_generation, None);

    // The active ticket can still complete after gen 2 published, and a new
    // scan (gen 3) can begin even while another write is active.
    db.complete_cache_write_ticket("concurrent-upload", concurrent.resource_version, 25)
        .await
        .unwrap();
    let after_complete = db
        .cache_write_ticket("concurrent-upload")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_complete.state, "completed");
    assert_eq!(after_complete.covered_inventory_generation, None);

    let epoch_before_gen3 = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    db.begin_cache_inventory_topology(1, 3, epoch_before_gen3, "inventory-owner-3", 30, 130)
        .await
        .unwrap();
    db.stage_cache_inventory_manifest(1, 3, 1, "inventory-owner-3", "empty", 0, 31)
        .await
        .unwrap();
    db.publish_cache_inventory_topology(
        1,
        3,
        "inventory-owner-3",
        "empty-inventory-3",
        epoch_before_gen3,
        "inventory-gen3",
        32,
    )
    .await
    .unwrap();
    let covered_by_gen3 = db
        .cache_write_ticket("concurrent-upload")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(covered_by_gen3.covered_inventory_generation, Some(3));
}

#[tokio::test]
async fn inventory_publication_failure_leaks_no_objects_and_corrected_retry_succeeds() {
    let db = gc_fixture().await;
    install_inventory_placement(&db).await;
    let key = "abc123.narinfo";
    db.backend
        .execute(
            "INSERT INTO surface_objects
             (cache_id, object_key, object_kind, partition_key, content_hash,
              size, created_at, updated_at)
             VALUES (1, ?1, 'immutable', ?2, 'old-identity', 1, 1, 1)",
            &vals![key, sha2::Sha256::digest(key.as_bytes()).to_vec()],
        )
        .await
        .unwrap();

    db.begin_cache_inventory_topology(1, 2, 0, "inventory-owner", 10, 100)
        .await
        .unwrap();
    stage_test_inventory_candidate(&db, 2, 1, "new-identity").await;
    assert!(
        db.publish_cache_inventory_topology(
            1,
            2,
            "inventory-owner",
            "aggregate-digest",
            0,
            "inventory-conflict",
            20,
        )
        .await
        .is_err()
    );

    let visible: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM surface_objects WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(
        visible, 1,
        "failed publication must not materialize the staged NAR"
    );
    assert!(
        db.normalized_cache_object(1, "abc123")
            .await
            .unwrap()
            .is_none()
    );

    db.fail_cache_inventory_topology(1, 2, "inventory-owner")
        .await
        .unwrap();
    let staged: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM cache_inventory_staged_surface_objects
             WHERE cache_id = 1 AND generation = 2",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(staged, 0, "failure must cascade all generation staging");

    db.backend
        .execute(
            "DELETE FROM surface_objects WHERE cache_id = 1 AND object_key = ?1",
            &vals![key],
        )
        .await
        .unwrap();
    db.begin_cache_inventory_topology(1, 2, 0, "inventory-owner", 30, 120)
        .await
        .unwrap();
    stage_test_inventory_candidate(&db, 2, 1, "new-identity").await;
    db.publish_cache_inventory_topology(
        1,
        2,
        "inventory-owner",
        "aggregate-digest-corrected",
        0,
        "inventory-corrected",
        40,
    )
    .await
    .unwrap();

    assert!(
        db.normalized_cache_object(1, "abc123")
            .await
            .unwrap()
            .is_some()
    );
    let state = db.cache_gc_topology_state(1).await.unwrap().unwrap();
    assert_eq!(state.inventory_generation, 2);
    assert_eq!(state.object_graph_generation, 1);
}

#[tokio::test]
async fn inventory_lease_fences_live_owner_and_recovers_abandoned_generation() {
    let db = gc_fixture().await;
    install_inventory_placement(&db).await;

    db.begin_cache_inventory_topology(1, 2, 0, "owner-a", 10, 20)
        .await
        .unwrap();
    db.stage_cache_surface_object_identity(1, 2, 1, "owner-a", "nar/a.nar.zst", &"a".repeat(64), 1)
        .await
        .unwrap();

    assert!(
        db.begin_cache_inventory_topology(1, 2, 0, "owner-b", 19, 30)
            .await
            .is_err()
    );
    db.heartbeat_cache_inventory_topology(1, 2, "owner-a", 19, 29)
        .await
        .unwrap();
    assert!(
        db.heartbeat_cache_inventory_topology(1, 2, "owner-a", 19, 28)
            .await
            .is_err()
    );
    assert!(
        db.begin_cache_inventory_topology(1, 2, 0, "owner-b", 28, 40)
            .await
            .is_err()
    );
    db.stage_cache_inventory_manifest(1, 2, 1, "owner-a", "owner-a-manifest", 1, 28)
        .await
        .unwrap();
    assert!(
        db.publish_cache_inventory_topology(
            1,
            2,
            "owner-a",
            "expired-owner-publication",
            0,
            "expired-owner-mutation",
            29,
        )
        .await
        .is_err()
    );

    db.begin_cache_inventory_topology(1, 2, 0, "owner-b", 29, 40)
        .await
        .unwrap();
    assert!(
        db.stage_cache_surface_object_identity(
            1,
            2,
            1,
            "owner-a",
            "nar/stale.nar.zst",
            &"b".repeat(64),
            1,
        )
        .await
        .is_err()
    );
    assert!(
        db.cache_staged_surface_object_identity(1, 2, 1, "owner-b", "nar/a.nar.zst",)
            .await
            .unwrap()
            .is_none()
    );

    db.fail_cache_inventory_topology(1, 2, "owner-a")
        .await
        .unwrap();
    db.heartbeat_cache_inventory_topology(1, 2, "owner-b", 30, 41)
        .await
        .unwrap();
    db.fail_cache_inventory_topology(1, 2, "owner-b")
        .await
        .unwrap();
    assert!(
        db.heartbeat_cache_inventory_topology(1, 2, "owner-b", 31, 42)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn inventory_publication_rejects_cross_placement_identity_drift() {
    let db = gc_fixture().await;
    install_inventory_placement(&db).await;
    db.backend
        .execute(
            "INSERT INTO surface_placements
             (id, cache_id, name, binding_id, consumer_scope_key,
              binding_grant_generation, binding_grant_state, prefix, kind,
              desired_state, desired_read_enabled, write_spec_version,
              requires_conditional_writes, created_at, updated_at)
             VALUES (2, 1, 'replica', 1, 'instance', 1, 'active', 'replica/',
               'complete', 'active', 1, 1, 1, 1, 1)",
            &[],
        )
        .await
        .unwrap();

    db.begin_cache_inventory_topology(1, 2, 0, "inventory-owner", 10, 100)
        .await
        .unwrap();
    stage_test_inventory_candidate(&db, 2, 1, "first-identity").await;
    stage_test_inventory_candidate(&db, 2, 2, "second-identity").await;
    assert!(
        db.publish_cache_inventory_topology(
            1,
            2,
            "inventory-owner",
            "conflicting-placement-digest",
            0,
            "inventory-placement-conflict",
            20,
        )
        .await
        .is_err()
    );
    assert!(
        db.normalized_cache_object(1, "abc123")
            .await
            .unwrap()
            .is_none()
    );
    let visible: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM surface_objects WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(
        visible, 0,
        "conflicting replica evidence must remain staged"
    );

    db.fail_cache_inventory_topology(1, 2, "inventory-owner")
        .await
        .unwrap();
    db.begin_cache_inventory_topology(1, 2, 0, "inventory-owner", 30, 120)
        .await
        .unwrap();
    stage_test_inventory_candidate(&db, 2, 1, "corrected-identity").await;
    stage_test_inventory_candidate(&db, 2, 2, "corrected-identity").await;
    db.publish_cache_inventory_topology(
        1,
        2,
        "inventory-owner",
        "corrected-placement-digest",
        0,
        "inventory-placement-corrected",
        40,
    )
    .await
    .unwrap();

    assert!(
        db.normalized_cache_object(1, "abc123")
            .await
            .unwrap()
            .is_some()
    );
    let placements: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*)
             FROM object_placements placement
             JOIN surface_objects object
               ON object.id = placement.surface_object_id
              AND object.cache_id = placement.cache_id
             WHERE placement.cache_id = 1
               AND object.object_key = 'abc123.narinfo'
               AND placement.state = 'present'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(placements, 2);
}

#[tokio::test]
async fn inventory_stages_explicit_missing_for_new_cross_placement_objects() {
    let db = gc_fixture().await;
    install_inventory_placement(&db).await;
    db.backend
        .execute(
            "INSERT INTO surface_placements
             (id, cache_id, name, binding_id, consumer_scope_key,
              binding_grant_generation, binding_grant_state, prefix, kind,
              desired_state, desired_read_enabled, write_spec_version,
              requires_conditional_writes, created_at, updated_at)
             VALUES (2, 1, 'shard', 1, 'instance', 1, 'active', 'shard/',
               'complete', 'active', 1, 1, 1, 1, 1)",
            &[],
        )
        .await
        .unwrap();
    db.begin_cache_inventory_topology(1, 2, 0, "inventory-owner", 10, 100)
        .await
        .unwrap();
    db.stage_cache_surface_object_identity(
        1,
        2,
        1,
        "inventory-owner",
        "nar/only-on-primary.nar.zst",
        &"a".repeat(64),
        20,
    )
    .await
    .unwrap();
    db.stage_cache_object_presence(
        "inventory-owner",
        &CacheObjectPresenceObservation {
            cache_id: 1,
            object_key: "nar/only-on-primary.nar.zst".into(),
            placement_id: 1,
            state: "present".into(),
            observed_hash: Some("a".repeat(64)),
            observed_size: Some(20),
            etag: Some("primary-etag".into()),
            provider_version: None,
            inventory_generation: 2,
            observed_at: 10,
        },
    )
    .await
    .unwrap();

    db.stage_missing_cache_inventory_observations(1, 2, 2, "inventory-owner", 11)
        .await
        .unwrap();
    let missing: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM cache_inventory_object_observations
             WHERE cache_id = 1 AND generation = 2 AND placement_id = 2
               AND object_key = 'nar/only-on-primary.nar.zst'
               AND state = 'missing'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(missing, 1);
    assert!(
        db.surface_object_named(SurfaceTarget::BinaryCache(1), "nar/only-on-primary.nar.zst",)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn deletion_receipt_recovers_response_before_job_finalization() {
    let db = deletion_fixture().await;
    let claimed = db
        .claim_cache_gc_deletion_job(1, "delete-job", 1, "delete-request", 20)
        .await
        .unwrap();
    assert_eq!(claimed.state, "running");
    let response = RecordObjectDeletionAttemptResponse {
        request_id: "delete-request".into(),
        cache_id: 1,
        job_id: "delete-job".into(),
        outcome: "deleted".into(),
        response_etag: Some("etag-1".into()),
        response_hash: Some("sha256-object".into()),
        response_size: Some(12),
        error_class: None,
        response_detail: None,
        responded_at: 21,
    };
    let receipt = db
        .record_object_deletion_attempt_response(&response)
        .await
        .unwrap();
    assert_eq!(receipt.state, "responded");
    assert_eq!(
        db.record_object_deletion_attempt_response(&response)
            .await
            .unwrap(),
        receipt
    );

    let recovered = db
        .current_object_deletion_attempt_receipt(1, "delete-job")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(recovered.outcome.as_deref(), Some("deleted"));
    let succeeded = db
        .succeed_cache_gc_deletion_job(
            1,
            "delete-job",
            claimed.resource_version,
            "delete-request",
            22,
        )
        .await
        .unwrap();
    assert_eq!(succeeded.state, "succeeded");
    assert_eq!(succeeded.confirmed_reclaimed_bytes, 12);
    assert_eq!(
        db.object_deletion_attempt_receipt("delete-request")
            .await
            .unwrap()
            .unwrap()
            .state,
        "finalized"
    );
    assert_eq!(
        db.succeed_cache_gc_deletion_job(
            1,
            "delete-job",
            claimed.resource_version,
            "delete-request",
            22,
        )
        .await
        .unwrap()
        .state,
        "succeeded"
    );
}

#[tokio::test]
async fn stale_root_epoch_rolls_back_the_entire_batch() {
    let db = gc_fixture().await;
    db.create_manual_retention_root_topology(&CreateManualRetentionRoot {
        root_id: "root-1".into(),
        reason_id: "reason-1".into(),
        cache_id: 1,
        store_hash: "abc123".into(),
        reason: "release operator pin".into(),
        actor: "user:1".into(),
        actor_kind: "user".into(),
        actor_id: 1,
        lease_id: None,
        lease_expires_at: None,
        expected_epoch: 0,
        mutation_id: "mutation-1".into(),
        now: 100,
    })
    .await
    .unwrap();
    let root = db
        .manual_retention_root(1, "root-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(root.id, "root-1");
    assert_eq!(root.reason, "release operator pin");

    let stale = db
        .create_manual_retention_root_topology(&CreateManualRetentionRoot {
            root_id: "root-stale".into(),
            reason_id: "reason-stale".into(),
            cache_id: 1,
            store_hash: "def456".into(),
            reason: "must roll back".into(),
            actor: "user:1".into(),
            actor_kind: "user".into(),
            actor_id: 1,
            lease_id: None,
            lease_expires_at: None,
            expected_epoch: 0,
            mutation_id: "mutation-stale".into(),
            now: 101,
        })
        .await;
    assert!(stale.is_err());
    assert!(
        db.manual_retention_root(1, "root-stale")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch,
        1
    );
}

#[tokio::test]
async fn renewal_and_revocation_preserve_history_but_remove_active_reason() {
    let db = gc_fixture().await;
    db.create_manual_retention_root_topology(&CreateManualRetentionRoot {
        root_id: "root-lease".into(),
        reason_id: "reason-lease-1".into(),
        cache_id: 1,
        store_hash: "abc123".into(),
        reason: "temporary investigation".into(),
        actor: "user:1".into(),
        actor_kind: "user".into(),
        actor_id: 1,
        lease_id: Some("lease-1".into()),
        lease_expires_at: Some(200),
        expected_epoch: 0,
        mutation_id: "mutation-1".into(),
        now: 100,
    })
    .await
    .unwrap();
    assert_eq!(db.active_cache_root_reasons(1, 150).await.unwrap().len(), 1);

    db.renew_retention_lease_topology(&RenewRetentionLease {
        root_id: "root-lease".into(),
        lease_id: "lease-2".into(),
        reason_id: "reason-lease-2".into(),
        cache_id: 1,
        expected_root_version: 1,
        expires_at: 300,
        actor: "user:2".into(),
        expected_epoch: 1,
        mutation_id: "mutation-2".into(),
        now: 160,
    })
    .await
    .unwrap();
    assert_eq!(
        db.retention_lease("lease-1").await.unwrap().unwrap().state,
        "superseded"
    );
    assert_eq!(db.active_cache_root_reasons(1, 250).await.unwrap().len(), 1);

    db.revoke_retention_lease_topology(1, "lease-2", 2, 2, "mutation-3", "user:2", 170)
        .await
        .unwrap();
    assert_eq!(
        db.retention_lease("lease-2").await.unwrap().unwrap().state,
        "revoked"
    );
    assert!(
        db.active_cache_root_reasons(1, 171)
            .await
            .unwrap()
            .is_empty()
    );
    let historical: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM retention_leases
             WHERE manual_retention_root_id = 'root-lease'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(historical, 2);
}

#[tokio::test]
async fn incomplete_closure_cannot_publish_or_change_the_mark_head() {
    let db = gc_fixture().await;
    db.create_manual_retention_root_topology(&CreateManualRetentionRoot {
        root_id: "missing-root".into(),
        reason_id: "missing-root-reason".into(),
        cache_id: 1,
        store_hash: "missing123".into(),
        reason: "prove fail closed".into(),
        actor: "user:1".into(),
        actor_kind: "user".into(),
        actor_id: 1,
        lease_id: None,
        lease_expires_at: None,
        expected_epoch: 0,
        mutation_id: "root-mutation".into(),
        now: 100,
    })
    .await
    .unwrap();
    db.begin_cache_gc_generation(&BeginCacheGcGeneration {
        generation_id: "generation-incomplete".into(),
        cache_id: 1,
        cutoff_at: 110,
        expected_epoch: 1,
        created_at: 110,
    })
    .await
    .unwrap();

    assert!(
        db.complete_cache_gc_generation(1, "generation-incomplete", 111)
            .await
            .is_err()
    );
    let state = db.cache_gc_topology_state(1).await.unwrap().unwrap();
    assert_eq!(state.current_mark_generation_id, None);
    let generation_state: String = db
        .backend
        .query_opt(
            "SELECT state FROM cache_gc_generations
             WHERE generation_id = 'generation-incomplete'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(generation_state, "building");

    db.stage_cache_gc_coverage_error(
        1,
        "generation-incomplete",
        &CacheGcCoverageError {
            error_id: "coverage-missing-root".into(),
            kind: "missing_root".into(),
            store_hash: Some("missing123".into()),
            referenced_store_hash: None,
            detail: "the root has no complete cache object".into(),
        },
    )
    .await
    .unwrap();
    db.fail_cache_gc_generation(
        1,
        "generation-incomplete",
        "closure coverage is incomplete",
        112,
    )
    .await
    .unwrap();
    assert_eq!(
        db.cache_gc_topology_state(1)
            .await
            .unwrap()
            .unwrap()
            .current_mark_generation_id,
        None
    );
}

#[tokio::test]
async fn gc_plan_reports_a_retained_root_missing_from_inventory() {
    let db = gc_fixture().await;
    db.create_manual_retention_root_topology(&CreateManualRetentionRoot {
        root_id: "missing-plan-root".into(),
        reason_id: "missing-plan-reason".into(),
        cache_id: 1,
        store_hash: "missing123".into(),
        reason: "prove planner diagnostic".into(),
        actor: "user:1".into(),
        actor_kind: "user".into(),
        actor_id: 1,
        lease_id: None,
        lease_expires_at: None,
        expected_epoch: 0,
        mutation_id: "root-mutation".into(),
        now: 100,
    })
    .await
    .unwrap();

    let error = db
        .build_cache_gc_plan_topology(
            1,
            "actor-scope",
            "user:1",
            "missing-root-plan",
            "request-digest",
            110,
            1_010,
        )
        .await
        .unwrap_err();

    assert!(
        error
            .to_string()
            .contains("retained root 'missing123' is absent from the active cache inventory")
    );
}

#[tokio::test]
async fn placement_change_cannot_cross_a_mark_generation() {
    let db = gc_fixture().await;
    db.backend
        .batch(&[
            Statement::new(
                "INSERT INTO bindings
                 (id, name, kind, is_instance_default, instance_default_key,
                  created_at, stable_id, owner_scope_key, local_root_path)
                 VALUES (10, 'objects', 'local_fs', 1, 'singleton', 1,
                   'instance-default', 'instance', '/objects')",
                vec![],
            ),
            Statement::new(
                "INSERT INTO binding_consumer_scopes
                 (binding_id, consumer_scope_key, grant_generation,
                  grant_kind, state, granted_by, granted_at, resource_version)
                 VALUES (10, 'instance', 1, 'owner', 'active', 'test', 1, 1)",
                vec![],
            ),
            Statement::new(
                "INSERT INTO surface_placements
                 (id, cache_id, name, binding_id, consumer_scope_key,
                  binding_grant_generation, binding_grant_state, prefix, kind,
                  desired_state, created_at, updated_at)
                 VALUES (11, 1, 'primary', 10, 'instance', 1, 'active',
                   'cache/', 'complete', 'active', 1, 1)",
                vec![],
            ),
        ])
        .await
        .unwrap();
    db.begin_cache_gc_generation(&BeginCacheGcGeneration {
        generation_id: "placement-snapshot".into(),
        cache_id: 1,
        cutoff_at: 10,
        expected_epoch: 0,
        created_at: 10,
    })
    .await
    .unwrap();
    db.backend
        .execute(
            "UPDATE surface_placements
             SET desired_state = 'offline', resource_version = 2,
                 updated_at = 11
             WHERE id = 11",
            &[],
        )
        .await
        .unwrap();

    assert!(
        db.complete_cache_gc_generation(1, "placement-snapshot", 12)
            .await
            .is_err()
    );
    let state: String = db
        .backend
        .query_opt(
            "SELECT state FROM cache_gc_generations
             WHERE generation_id = 'placement-snapshot'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(state, "building");
}

#[tokio::test]
async fn completing_retention_refresh_uses_captured_subscription_and_index() {
    let db = gc_fixture().await;
    db.backend
        .batch(&[
            Statement::new(
                "INSERT INTO authorization_scopes
                 (scope_key, kind, org_id, parent_scope_key, resource_stable_id, created_at)
                 VALUES ('registry:00000000000000000000000000000007', 'registry',
                         NULL, 'instance',
                         'registry:00000000000000000000000000000007', 1)",
                vec![],
            ),
            Statement::new(
                "INSERT INTO authorization_scope_ancestors
                 (descendant_scope_key, ancestor_scope_key, depth)
                 VALUES
                   ('registry:00000000000000000000000000000007',
                    'registry:00000000000000000000000000000007', 0),
                   ('registry:00000000000000000000000000000007', 'instance', 1)",
                vec![],
            ),
            Statement::new(
                "INSERT INTO registries
                 (id, stable_id, slug, created_at, scope_key, owner_scope_key)
                 VALUES (7, 'registry:00000000000000000000000000000007',
                         'source', 1,
                         'registry:00000000000000000000000000000007', 'instance')",
                vec![],
            ),
            Statement::new(
                "INSERT INTO registry_index
                 (registry_id, state, last_indexed_commit, indexed_at,
                  generation, content_digest)
                 VALUES (7, 'fresh', 'commit-1', 2, 1, 'index-digest-1')",
                vec![],
            ),
        ])
        .await
        .unwrap();

    let selector_json = "{\"currentCatalog\":true}".to_string();
    let selector_digest = digest_text(&selector_json);
    let subscription = db
        .set_cache_retention_subscription_topology(&SetCacheRetentionSubscriptionTopology {
            cache_id: 1,
            registry_id: 7,
            selector_json,
            selector_digest: selector_digest.clone(),
            removal_grace_secs: 100,
            exposure_acknowledged_at: None,
            enabled: true,
            expected_resource_version: None,
            expected_cache_epoch: 0,
            mutation_id: "subscription-create".into(),
            now: 10,
        })
        .await
        .unwrap();
    db.begin_retention_refresh_topology(&BeginRetentionRefresh {
        refresh_id: "refresh-1".into(),
        subscription_id: subscription.id,
        expected_subscription_version: subscription.resource_version,
        expected_cache_epoch: 1,
        selector_digest,
        registry_source_revision: "commit-1".into(),
        registry_index_generation: 1,
        registry_index_digest: "index-digest-1".into(),
        expected_reason_count: 0,
        started_at: 20,
    })
    .await
    .unwrap();

    db.complete_retention_refresh_topology("refresh-1", "refresh-complete", 30)
        .await
        .unwrap();

    let refresh = db
        .backend
        .query_opt(
            "SELECT refresh.state, head.current_refresh_id
             FROM cache_retention_refreshes refresh
             JOIN cache_retention_refresh_heads head
               ON head.subscription_id = refresh.subscription_id
             WHERE refresh.refresh_id = 'refresh-1'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(refresh.get::<String>(0).unwrap(), "complete");
    assert_eq!(refresh.get::<String>(1).unwrap(), "refresh-1");
}

#[tokio::test]
async fn disabling_a_subscription_preserves_its_removal_grace() {
    let db = gc_fixture().await;
    db.backend
        .execute(
            "INSERT INTO authorization_scopes
             (scope_key, kind, org_id, parent_scope_key, resource_stable_id, created_at)
             VALUES ('registry:00000000000000000000000000000007', 'registry',
                     NULL, 'instance', 'registry:00000000000000000000000000000007', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO authorization_scope_ancestors
             (descendant_scope_key, ancestor_scope_key, depth)
             VALUES
               ('registry:00000000000000000000000000000007',
                'registry:00000000000000000000000000000007', 0),
               ('registry:00000000000000000000000000000007', 'instance', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO registries
             (id, stable_id, slug, created_at, scope_key, owner_scope_key)
             VALUES (7, 'registry:00000000000000000000000000000007', 'source', 1,
                     'registry:00000000000000000000000000000007', 'instance')",
            &[],
        )
        .await
        .unwrap();
    let selector_json = "{\"currentCatalog\":true}".to_string();
    let selector_digest = digest_text(&selector_json);
    let subscription = db
        .set_cache_retention_subscription_topology(&SetCacheRetentionSubscriptionTopology {
            cache_id: 1,
            registry_id: 7,
            selector_json: selector_json.clone(),
            selector_digest: selector_digest.clone(),
            removal_grace_secs: 100,
            exposure_acknowledged_at: None,
            enabled: true,
            expected_resource_version: None,
            expected_cache_epoch: 0,
            mutation_id: "subscription-create".into(),
            now: 10,
        })
        .await
        .unwrap();
    db.backend
        .batch(&[
            Statement::new(
                "INSERT INTO cache_retention_refreshes
                 (refresh_id, subscription_id, cache_id, registry_id,
                  expected_subscription_version, expected_cache_epoch,
                  selector_digest, registry_source_revision,
                  registry_index_generation, registry_index_digest, state,
                  started_at, activated_at, parent_grace_until, finished_at,
                  expected_reason_count, actual_reason_count)
                 VALUES ('refresh-1', ?1, 1, 7, 1, 1, ?2, 'commit-1',
                   1, 'index-digest-1',
                   'complete', 20, 20, 120, 20, 1, 1)",
                vals![subscription.id, selector_digest],
            ),
            Statement::new(
                "INSERT INTO cache_retention_refresh_heads
                 (subscription_id, cache_id, registry_id,
                  current_refresh_id, resource_version, updated_at)
                 VALUES (?1, 1, 7, 'refresh-1', 1, 20)",
                vals![subscription.id],
            ),
            Statement::new(
                "INSERT INTO cache_root_reasons
                 (id, cache_id, registry_id, store_hash, reason_key,
                  source_kind, refresh_id, retention_subscription_id,
                  source_ref, source_revision, refreshed_at)
                 VALUES ('registry-reason', 1, 7, 'abc123', 'catalog:abc123',
                   'registry_catalog', 'refresh-1', ?1,
                   'catalog:abc123', 'commit-1', 20)",
                vals![subscription.id],
            ),
        ])
        .await
        .unwrap();

    db.set_cache_retention_subscription_topology(&SetCacheRetentionSubscriptionTopology {
        cache_id: 1,
        registry_id: 7,
        selector_json,
        selector_digest,
        removal_grace_secs: 100,
        exposure_acknowledged_at: None,
        enabled: false,
        expected_resource_version: Some(1),
        expected_cache_epoch: 1,
        mutation_id: "subscription-disable".into(),
        now: 200,
    })
    .await
    .unwrap();
    assert_eq!(db.active_cache_root_reasons(1, 250).await.unwrap().len(), 1);
    assert!(
        db.active_cache_root_reasons(1, 300)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn tombstone_reap_preserves_unresolved_edges_for_possible_reactivation() {
    let db = gc_fixture().await;
    db.backend
        .batch(&[
            Statement::new(
                "INSERT INTO surface_objects
                 (id, cache_id, object_key, object_kind, partition_key,
                  content_hash, size, lifecycle_state, tombstoned_at,
                  created_at, updated_at)
                 VALUES
                   (101, 1, 'abc123.narinfo', 'immutable',
                    X'0000000000000000000000000000000000000000000000000000000000000000',
                    'narinfo-a', 10, 'tombstoned', 100, 1, 100),
                   (102, 1, 'nar/a', 'immutable',
                    X'0101010101010101010101010101010101010101010101010101010101010101',
                    'file-a', 20, 'tombstoned', 100, 1, 100),
                   (103, 1, 'def456.narinfo', 'immutable',
                    X'0202020202020202020202020202020202020202020202020202020202020202',
                    'narinfo-b', 11, 'tombstoned', 100, 1, 100),
                   (104, 1, 'nar/b', 'immutable',
                    X'0303030303030303030303030303030303030303030303030303030303030303',
                    'file-b', 21, 'tombstoned', 100, 1, 100)",
                vec![],
            ),
            Statement::new(
                "INSERT INTO cache_nar_objects
                 (cache_id, nar_surface_object_id, nar_hash, nar_size,
                  file_hash, file_size, compression)
                 VALUES (1, 102, 'nar-a', 40, 'file-a', 20, 'zstd'),
                        (1, 104, 'nar-b', 41, 'file-b', 21, 'zstd')",
                vec![],
            ),
            Statement::new(
                "INSERT INTO cache_objects
                 (id, cache_id, store_hash, store_name,
                  narinfo_surface_object_id, nar_surface_object_id,
                  nar_hash, nar_size, file_hash, file_size, compression,
                  reference_count, lifecycle_state, published_at,
                  tombstoned_at)
                 VALUES
                   (201, 1, 'abc123', 'a', 101, 102, 'nar-a', 40,
                    'file-a', 20, 'zstd', 0, 'tombstoned', 1, 100),
                   (202, 1, 'def456', 'b', 103, 104, 'nar-b', 41,
                    'file-b', 21, 'zstd', 1, 'tombstoned', 1, 100)",
                vec![],
            ),
            Statement::new(
                "INSERT INTO cache_object_references
                 (cache_id, cache_object_id, referenced_store_hash,
                  referenced_cache_object_id)
                 VALUES (1, 202, 'abc123', 201)",
                vec![],
            ),
        ])
        .await
        .unwrap();

    db.reap_cache_object_tombstone(1, 201, 1, 0, "reap-a", 86_500)
        .await
        .unwrap();

    assert!(
        db.backend
            .query_opt("SELECT 1 FROM cache_objects WHERE id = 201", &[])
            .await
            .unwrap()
            .is_none()
    );
    let edge = db
        .backend
        .query_opt(
            "SELECT referenced_store_hash, referenced_cache_object_id
             FROM cache_object_references
             WHERE cache_id = 1 AND cache_object_id = 202",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(edge.get::<String>(0).unwrap(), "abc123");
    assert_eq!(edge.get::<Option<i64>>(1).unwrap(), None);
}

#[tokio::test]
async fn repeated_inventory_publications_prune_superseded_staging_rows() {
    async fn count_rows(db: &Database, table: &str) -> i64 {
        db.backend
            .query_opt(
                &format!("SELECT COUNT(*) FROM {table} WHERE cache_id = 1"),
                &[],
            )
            .await
            .unwrap()
            .unwrap()
            .get::<i64>(0)
            .unwrap()
    }

    let db = gc_fixture().await;
    install_inventory_placement(&db).await;

    for generation in 2_i64..=4 {
        let state = db.cache_gc_topology_state(1).await.unwrap().unwrap();
        db.begin_cache_inventory_topology(
            1,
            generation,
            state.epoch,
            "inventory-owner",
            generation * 10,
            generation * 10 + 100,
        )
        .await
        .unwrap();
        db.stage_cache_inventory_listed_objects(
            1,
            generation,
            1,
            "inventory-owner",
            &[CacheInventoryListedObject {
                object_key: "nar/abc123.nar.zst".into(),
                observed_sha256: "b".repeat(64),
                observed_size: 20,
                etag: Some("etag-1".into()),
                provider_version: None,
            }],
        )
        .await
        .unwrap();
        stage_test_inventory_candidate_with_version(&db, generation, 1, "same-hash", None).await;
        db.publish_cache_inventory_topology(
            1,
            generation,
            "inventory-owner",
            "same-aggregate",
            state.epoch,
            &format!("mutation-{generation}"),
            generation * 10 + 5,
        )
        .await
        .unwrap();
    }

    // Only generation 4 remains across every cache_inventory_* table.
    assert_eq!(count_rows(&db, "cache_inventory_generations").await, 1);
    assert_eq!(count_rows(&db, "cache_inventory_placement_scans").await, 1);
    assert_eq!(count_rows(&db, "cache_inventory_listed_objects").await, 1);
    assert_eq!(
        count_rows(&db, "cache_inventory_staged_surface_objects").await,
        2
    );
    assert_eq!(
        count_rows(&db, "cache_inventory_object_observations").await,
        2
    );
    assert_eq!(
        count_rows(&db, "cache_inventory_narinfo_candidates").await,
        1
    );

    // Pin generation 4's delivery manifest in placement_delivery_manifest_heads;
    // publishing generation 5 must still prune generation 4's staging tables
    // while preserving the pinned generation 4 row without FK violation.
    let manifest_id: String = db
        .backend
        .query_opt(
            "SELECT manifest_id FROM placement_delivery_manifests
             WHERE cache_id = 1 AND cache_inventory_generation = 4",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO placement_delivery_manifest_heads
             (placement_id, cache_id, manifest_id, updated_at)
             VALUES (1, 1, ?1, 50)",
            &vals![manifest_id],
        )
        .await
        .unwrap();

    let state = db.cache_gc_topology_state(1).await.unwrap().unwrap();
    db.begin_cache_inventory_topology(1, 5, state.epoch, "inventory-owner", 60, 160)
        .await
        .unwrap();
    stage_test_inventory_candidate_with_version(&db, 5, 1, "same-hash", None).await;
    db.publish_cache_inventory_topology(
        1,
        5,
        "inventory-owner",
        "same-aggregate",
        state.epoch,
        "mutation-5",
        65,
    )
    .await
    .unwrap();

    assert_eq!(count_rows(&db, "cache_inventory_generations").await, 2);
    assert_eq!(count_rows(&db, "cache_inventory_placement_scans").await, 1);
    assert_eq!(
        count_rows(&db, "cache_inventory_staged_surface_objects").await,
        2
    );
    assert_eq!(
        count_rows(&db, "cache_inventory_object_observations").await,
        2
    );
    assert_eq!(
        count_rows(&db, "cache_inventory_narinfo_candidates").await,
        1
    );
}

#[tokio::test]
async fn noop_inventory_preserves_gc_epoch_while_real_change_bumps_epoch() {
    let db = gc_fixture().await;
    install_inventory_placement(&db).await;

    // First real scan (gen 2): adds abc123 -> bumps epoch 0 -> 1.
    db.begin_cache_inventory_topology(1, 2, 0, "inventory-owner", 10, 110)
        .await
        .unwrap();
    stage_test_inventory_candidate(&db, 2, 1, "hash-a").await;
    db.publish_cache_inventory_topology(1, 2, "inventory-owner", "agg-a", 0, "mut-2", 15)
        .await
        .unwrap();
    let after_first = db.cache_gc_topology_state(1).await.unwrap().unwrap();
    assert_eq!(after_first.epoch, 1);
    assert_eq!(after_first.object_graph_generation, 1);
    assert_eq!(after_first.inventory_generation, 2);

    // Second scan (gen 3): identical state -> no-op! Must advance
    // inventory_generation without bumping epoch, object_graph_generation,
    // or resource_version.
    db.begin_cache_inventory_topology(1, 3, after_first.epoch, "inventory-owner", 20, 120)
        .await
        .unwrap();
    stage_test_inventory_candidate(&db, 3, 1, "hash-a").await;
    db.publish_cache_inventory_topology(
        1,
        3,
        "inventory-owner",
        "agg-a",
        after_first.epoch,
        "mut-3",
        25,
    )
    .await
    .unwrap();
    let after_noop = db.cache_gc_topology_state(1).await.unwrap().unwrap();
    assert_eq!(after_noop.epoch, after_first.epoch);
    assert_eq!(
        after_noop.object_graph_generation,
        after_first.object_graph_generation
    );
    assert_eq!(after_noop.resource_version, after_first.resource_version);
    assert_eq!(after_noop.inventory_generation, 3);

    // Third scan (gen 4): introduces a new store path -> MUST bump epoch!
    db.begin_cache_inventory_topology(1, 4, after_noop.epoch, "inventory-owner", 30, 130)
        .await
        .unwrap();
    db.stage_cache_surface_object_identity(
        1,
        4,
        1,
        "inventory-owner",
        "def456.narinfo",
        &"c".repeat(64),
        12,
    )
    .await
    .unwrap();
    db.stage_cache_surface_object_identity(
        1,
        4,
        1,
        "inventory-owner",
        "nar/def456.nar.zst",
        &"d".repeat(64),
        24,
    )
    .await
    .unwrap();
    for (key, hash, size) in [
        ("def456.narinfo", "c".repeat(64), 12),
        ("nar/def456.nar.zst", "d".repeat(64), 24),
    ] {
        db.stage_cache_object_presence(
            "inventory-owner",
            &CacheObjectPresenceObservation {
                cache_id: 1,
                object_key: key.into(),
                placement_id: 1,
                state: "present".into(),
                observed_hash: Some(hash),
                observed_size: Some(size),
                etag: Some("etag-2".into()),
                provider_version: None,
                inventory_generation: 4,
                observed_at: 30,
            },
        )
        .await
        .unwrap();
    }
    db.stage_cache_inventory_narinfo_candidate(
        "inventory-owner",
        &CacheInventoryNarinfoCandidate {
            cache_id: 1,
            generation: 4,
            placement_id: 1,
            store_hash: "def456".into(),
            store_name: "pkg-b".into(),
            identity_digest: "b".repeat(64),
            narinfo_object_key: "def456.narinfo".into(),
            nar_object_key: "nar/def456.nar.zst".into(),
            nar_hash: "sha256:nar-b".into(),
            nar_size: 48,
            file_hash: "d".repeat(64),
            file_size: 24,
            compression: "zstd".into(),
            deriver: None,
            signature: None,
            content_address: None,
            references: Vec::new(),
            published_at: 30,
        },
    )
    .await
    .unwrap();
    stage_test_inventory_candidate(&db, 4, 1, "hash-a").await;
    db.publish_cache_inventory_topology(
        1,
        4,
        "inventory-owner",
        "agg-ab",
        after_noop.epoch,
        "mut-4",
        35,
    )
    .await
    .unwrap();
    let after_change = db.cache_gc_topology_state(1).await.unwrap().unwrap();
    assert_eq!(after_change.epoch, after_noop.epoch + 1);
    assert_eq!(
        after_change.object_graph_generation,
        after_noop.object_graph_generation + 1
    );
    assert_eq!(after_change.inventory_generation, 4);
}

#[test]
fn apply_cache_gc_plan_locks_gc_state_before_reading_write_tickets() {
    let input = ApplyCacheGcPlan {
        plan_id: "plan-1".into(),
        claim_id: "claim-1".into(),
        operation_id: "op-1".into(),
        actor_scope_digest: "actor-digest".into(),
        confirmation_hash: "confirm-hash".into(),
        now: 1000,
    };
    let prefix = cache_gc_plan_apply_prefix_statements(1, 7, &input);
    assert_eq!(prefix.len(), 2);

    let lock_stmt = &prefix[0];
    assert!(
        lock_stmt.statement.sql.starts_with("UPDATE cache_gc_state"),
        "first statement must lock cache_gc_state: {}",
        lock_stmt.statement.sql
    );
    assert!(
        lock_stmt.statement.sql.contains("epoch = epoch + 1"),
        "first statement must bump cache_gc_state.epoch"
    );
    assert_eq!(lock_stmt.expected_rows, Some(1));
    assert!(
        !lock_stmt.statement.sql.contains("cache_write_tickets"),
        "row-lock statement must precede any cache_write_tickets read"
    );

    let claim_stmt = &prefix[1];
    assert!(
        claim_stmt
            .statement
            .sql
            .starts_with("INSERT INTO cache_gc_apply_claims"),
        "second statement must insert apply claim: {}",
        claim_stmt.statement.sql
    );
    assert!(claim_stmt.statement.sql.contains("cache_write_tickets"));
    assert!(
        claim_stmt
            .statement
            .sql
            .contains("state.epoch = plan.expected_epoch + 1")
    );
    assert!(
        claim_stmt
            .statement
            .sql
            .contains("state.object_graph_generation = generation.object_graph_generation + 1")
    );
    assert_eq!(claim_stmt.expected_rows, Some(1));
}

#[tokio::test]
async fn deletion_job_success_reclaims_org_usage_once_without_double_decrement_on_replay() {
    let db = Database::open_in_memory().await.unwrap();
    db.backend
        .checked_batch(&[
            Statement::new(
                "INSERT INTO orgs (id, stable_id, slug, name, created_at)
                 VALUES (1, 'org:00000000000000000000000000000001', 'quota-org', 'Quota Org', 1)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO authorization_scopes
                 (scope_key, kind, org_id, parent_scope_key, resource_stable_id, created_at)
                 VALUES ('org:00000000000000000000000000000001', 'organization', 1, 'instance',
                         'org:00000000000000000000000000000001', 1)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO authorization_scopes
                 (scope_key, kind, org_id, parent_scope_key, resource_stable_id, created_at)
                 VALUES ('cache:00000000000000000000000000000001', 'binary_cache', 1,
                         'org:00000000000000000000000000000001',
                         'cache:00000000000000000000000000000001', 1)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO org_usage (org_id, used_bytes, object_count, updated_at)
                 VALUES (1, 100, 3, 1)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO binary_caches
                 (id, stable_id, org_id, slug, name, visibility, created_at,
                  scope_key, owner_scope_key)
                 VALUES (1, 'cache:00000000000000000000000000000001', 1,
                         'quota-org/cache', 'Cache', 'private', 1,
                         'cache:00000000000000000000000000000001',
                         'org:00000000000000000000000000000001')",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_inventory_generations
                 (cache_id, generation, owner_token, lease_expires_at,
                  state, content_digest, published_at, created_at)
                 VALUES (1, 1, 'bootstrap', 2, 'published', 'inventory-1', 1, 1)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_policies
                 (cache_id, unreferenced_grace_secs, deletion_concurrency,
                  retry_initial_secs, retry_max_secs, retry_max_attempts,
                  tombstone_retention_secs)
                 VALUES (1, 3600, 2, 5, 300, 5, 86400)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_deletion_capacity (cache_id, running_count)
                 VALUES (1, 0)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_state
                 (cache_id, epoch, epoch_owner_token, inventory_generation)
                 VALUES (1, 0, 'bootstrap', 1)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_heads (cache_id, resource_version, updated_at)
                 VALUES (1, 1, 1)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO bindings
                 (id, name, kind, is_instance_default, instance_default_key,
                  created_at, stable_id, owner_scope_key, local_root_path,
                  resource_version, updated_at)
                 VALUES (1, 'delete-store', 'local_fs', 1, 'singleton',
                   1, 'instance-default', 'instance', '/delete-store', 1, 1)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO binding_credential_revisions
                 (binding_id, purpose, generation, secret_version_ref,
                  validation_state, validated_at, credential_fingerprint,
                  created_by, created_at)
                 VALUES (1, 'delete', 1, 'test-delete-secret', 'valid', 1,
                   'test-delete-fingerprint', 'test', 1)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO binding_consumer_scopes
                 (binding_id, consumer_scope_key, grant_generation,
                  grant_kind, state, granted_by, granted_at, resource_version)
                 VALUES (1, 'instance', 1, 'owner', 'active', 'test', 1, 1)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO surface_placements
                 (id, cache_id, name, binding_id, consumer_scope_key,
                  binding_grant_generation, binding_grant_state, prefix, kind,
                  desired_state, desired_read_enabled, write_spec_version,
                  requires_conditional_writes, created_at, updated_at)
                 VALUES (1, 1, 'primary', 1, 'instance', 1, 'active', '',
                   'complete', 'active', 1, 1, 1, 1, 1)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO surface_objects
                 (id, cache_id, object_key, object_kind, partition_key,
                  content_hash, size, lifecycle_state, tombstoned_at,
                  created_at, updated_at)
                 VALUES (1, 1, 'nar/object.nar', 'immutable', zeroblob(32),
                   'sha256-object', 12, 'tombstoned', 10, 1, 10)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO object_placements
                 (surface_object_id, cache_id, placement_id, state,
                  observed_hash, observed_size, etag,
                  observed_inventory_generation, observed_at)
                 VALUES (1, 1, 1, 'deleting', 'sha256-object', 12,
                   'etag-1', 1, 10)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO topology_operations
                 (operation_id, operation_kind, authorization_scope_key,
                  control_permission, primary_target_kind, primary_target_stable_id,
                  state, progress_total, created_at)
                 VALUES ('gc-operation', 'cache_gc', 'instance',
                   'cache.gc.execute', 'binary_cache',
                   'cache:00000000000000000000000000000001',
                   'pending', 1, 10)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO object_deletion_jobs
                 (job_id, cache_id, originating_operation_id,
                  operation_target_kind, operation_target_stable_id,
                  surface_object_id, placement_id, phase, expected_etag,
                  expected_hash, expected_size, expected_inventory_generation,
                  binding_id, binding_resource_version,
                  delete_credential_generation,
                  state, active_slot, max_attempts, next_attempt_at, created_at)
                 VALUES ('delete-job', 1, 'gc-operation', 'binary_cache',
                   'cache:00000000000000000000000000000001', 1, 1, 'nar',
                   'etag-1', 'sha256-object', 12, 1, 1, 1, 1,
                   'pending', 1, 3, 10, 10)",
                vec![],
            )
            .expecting(1),
        ])
        .await
        .unwrap();

    let claimed = db
        .claim_cache_gc_deletion_job(1, "delete-job", 1, "delete-quota-req", 20)
        .await
        .unwrap();
    db.record_object_deletion_attempt_response(&RecordObjectDeletionAttemptResponse {
        request_id: "delete-quota-req".into(),
        cache_id: 1,
        job_id: "delete-job".into(),
        outcome: "deleted".into(),
        response_etag: Some("etag-1".into()),
        response_hash: Some("sha256-object".into()),
        response_size: Some(12),
        error_class: None,
        response_detail: None,
        responded_at: 21,
    })
    .await
    .unwrap();

    let succeeded = db
        .succeed_cache_gc_deletion_job(
            1,
            "delete-job",
            claimed.resource_version,
            "delete-quota-req",
            22,
        )
        .await
        .unwrap();
    assert_eq!(succeeded.state, "succeeded");
    assert_eq!(succeeded.confirmed_reclaimed_bytes, 12);
    assert_eq!(db.test_org_usage(1).await.unwrap(), (88, 2));

    // Replaying exact success must be idempotent and never double-decrement org_usage.
    let replayed = db
        .succeed_cache_gc_deletion_job(
            1,
            "delete-job",
            claimed.resource_version,
            "delete-quota-req",
            22,
        )
        .await
        .unwrap();
    assert_eq!(replayed, succeeded);
    assert_eq!(db.test_org_usage(1).await.unwrap(), (88, 2));
}

#[tokio::test]
async fn inventory_begin_blocked_by_active_deletion_job_and_claim_blocked_by_building_inventory() {
    let db = deletion_fixture().await;
    // Active deletion job (active_slot = 1) must block beginning a new inventory.
    assert!(
        db.begin_cache_inventory_topology(1, 2, 0, "inv-owner-blocked", 20, 120)
            .await
            .is_err()
    );

    // Conversely, while a live building inventory generation exists, deletion
    // jobs must neither be listed as runnable nor claimed.
    db.backend
        .execute(
            "INSERT INTO cache_inventory_generations
             (cache_id, generation, owner_token, lease_expires_at, state, created_at)
             VALUES (1, 2, 'live-builder', 200, 'building', 15)",
            &[],
        )
        .await
        .unwrap();
    assert!(
        db.list_runnable_object_deletion_jobs(20, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        db.claim_cache_gc_deletion_job(1, "delete-job", 1, "blocked-by-inv", 20)
            .await
            .is_err()
    );

    // Once the building inventory's lease expires, claiming is allowed again.
    let claimed = db
        .claim_cache_gc_deletion_job(1, "delete-job", 1, "after-inv-expiry", 201)
        .await
        .unwrap();
    assert_eq!(claimed.state, "running");
}

#[tokio::test]
async fn stale_running_deletion_job_lease_is_reclaimed_and_releases_capacity() {
    let db = deletion_fixture().await;
    let claimed = db
        .claim_cache_gc_deletion_job(1, "delete-job", 1, "stale-lease-req-1", 20)
        .await
        .unwrap();
    assert_eq!(claimed.state, "running");

    // Before the lease timeout elapses, nothing is reclaimed.
    let early = db
        .reclaim_stale_cache_gc_deletion_jobs(20 + CACHE_GC_DELETION_JOB_LEASE_TIMEOUT_SECS - 1, 10)
        .await
        .unwrap();
    assert_eq!(early, 0);

    // At the lease timeout, the stale running job returns to pending,
    // running_count returns to 0, lease columns clear, and the open receipt
    // is preserved so the next claim re-dispatches the same request without
    // burning attempt_count (CACHE-7 / CO-14).
    let reclaim_at = 20 + CACHE_GC_DELETION_JOB_LEASE_TIMEOUT_SECS;
    let reclaimed = db
        .reclaim_stale_cache_gc_deletion_jobs(reclaim_at, 10)
        .await
        .unwrap();
    assert_eq!(reclaimed, 1);

    let job = db
        .object_deletion_job(1, "delete-job")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(job.state, "pending");
    assert_eq!(job.error_class.as_deref(), Some("lease_expired"));
    assert_eq!(job.lease_owner, None);
    assert_eq!(job.lease_expires_at, None);
    assert_eq!(job.attempt_count, 1);
    assert_eq!(job.claim_epoch, 1);
    let running_count: i64 = db
        .backend
        .query_opt(
            "SELECT running_count FROM cache_gc_deletion_capacity WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(running_count, 0);
    let receipt = db
        .object_deletion_attempt_receipt("stale-lease-req-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.state, "requested");

    // Another controller can now reclaim the job cleanly: claim_epoch advances
    // to fence the dead owner, while attempt_count and request_id stay stable.
    let reclaimed_claim = db
        .claim_cache_gc_deletion_job_owned(
            1,
            "delete-job",
            job.resource_version,
            "stale-lease-req-2",
            "worker-b",
            reclaim_at + 1 + CACHE_GC_DELETION_JOB_LEASE_TIMEOUT_SECS,
            reclaim_at + 1,
        )
        .await
        .unwrap();
    assert_eq!(reclaimed_claim.state, "running");
    assert_eq!(reclaimed_claim.attempt_count, 1);
    assert_eq!(reclaimed_claim.claim_epoch, 2);
    assert_eq!(reclaimed_claim.lease_owner.as_deref(), Some("worker-b"));
    let active_receipt = db
        .current_object_deletion_attempt_receipt(1, "delete-job")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active_receipt.request_id, "stale-lease-req-1");
}

#[tokio::test]
async fn gc_plan_orders_narinfo_deletions_referrer_first_and_cascades_blocked_prerequisites() {
    let db = gc_fixture().await;
    install_inventory_placement(&db).await;
    db.backend
        .execute(
            "INSERT INTO orgs (id, stable_id, slug, name, created_at)
             VALUES (1, 'org:00000000000000000000000000000001', 'gc-plan-org', 'GC Plan Org', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO authorization_scopes
             (scope_key, kind, org_id, parent_scope_key, resource_stable_id, created_at)
             VALUES ('org:00000000000000000000000000000001', 'organization', 1, 'instance',
                     'org:00000000000000000000000000000001', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE bindings
             SET kind = 's3', is_instance_default = 0, instance_default_key = NULL,
                 org_id = 1, owner_scope_key = 'org:00000000000000000000000000000001',
                 local_root_path = NULL, object_bucket = 'gc-plan-bucket',
                 object_prefix = '', endpoint_scheme = 'https',
                 endpoint_host_kind = 'dns',
                 endpoint_host_bytes = X'73332e6578616d706c65',
                 endpoint_port = 443, signing_region = 'us-east-1',
                 access_mode = 'private'
             WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO binding_credential_revisions
             (binding_id, purpose, generation, secret_version_ref, validation_state,
              validated_at, credential_fingerprint, created_by, created_at)
             VALUES
               (1, 'delete', 1, 'secret://s3/del', 'valid', 1, 'del-fp', 'test', 1),
               (1, 'write', 1, 'secret://s3/write', 'valid', 1, 'write-fp', 'test', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO binding_credential_heads (binding_id, purpose, current_generation, updated_at)
             VALUES (1, 'delete', 1, 1), (1, 'write', 1, 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO binding_write_revisions
             (binding_id, revision, write_credential_version_ref,
              writes_supported, conditional_writes_supported,
              revision_fingerprint, capability_fingerprint, created_at,
              write_credential_purpose, write_credential_generation)
             VALUES (1, 1, 'secret://s3/write', 1, 1, 'rev-1', 'cap-1', 1, 'write', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO surface_placement_write_capabilities
             (placement_id, placement_write_spec_version, binding_id,
              binding_write_revision, created_at)
             VALUES (1, 1, 1, 1, 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO surface_write_authorities
             (incarnation_id, cache_id, desired_placement_id, desired_write_spec_version,
              desired_binding_write_revision, desired_generation, observed_placement_id,
              observed_write_spec_version, observed_binding_write_revision,
              observed_generation, reconciliation_state, created_at, updated_at)
             VALUES ('auth-ref-dep', 1, 1, 1, 1, 1, 1, 1, 1, 1, 'ready', 1, 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE cache_gc_state SET destructive_enabled = 1 WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE cache_gc_policies SET unreferenced_grace_secs = 0 WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap();

    // Publish inventory with two objects: referrer (hash-ref) -> target (hash-dep).
    db.begin_cache_inventory_topology(1, 2, 0, "inv-owner", 10, 200)
        .await
        .unwrap();
    let hash_ref = "0000000000000000000000000000000a";
    let hash_dep = "0000000000000000000000000000000b";
    for (store_hash, refs) in [(hash_dep, vec![]), (hash_ref, vec![hash_dep.to_string()])] {
        let narinfo_key = format!("{store_hash}.narinfo");
        let nar_key = format!("nar/{store_hash}.nar.zst");
        for key in [&narinfo_key, &nar_key] {
            db.stage_cache_surface_object_identity(1, 2, 1, "inv-owner", key, &"a".repeat(64), 16)
                .await
                .unwrap();
            db.stage_cache_object_presence(
                "inv-owner",
                &CacheObjectPresenceObservation {
                    cache_id: 1,
                    object_key: key.clone(),
                    placement_id: 1,
                    inventory_generation: 2,
                    state: "present".into(),
                    observed_hash: Some("a".repeat(64)),
                    observed_size: Some(16),
                    etag: Some(format!("\"etag-{key}\"")),
                    provider_version: None,
                    observed_at: 11,
                },
            )
            .await
            .unwrap();
        }
        db.stage_cache_inventory_narinfo_candidate(
            "inv-owner",
            &CacheInventoryNarinfoCandidate {
                cache_id: 1,
                generation: 2,
                placement_id: 1,
                store_hash: store_hash.into(),
                store_name: format!("{store_hash}-pkg"),
                identity_digest: digest_text(store_hash),
                narinfo_object_key: narinfo_key,
                nar_object_key: nar_key,
                nar_hash: "sha256:nar".into(),
                nar_size: 32,
                file_hash: "sha256:file".into(),
                file_size: 16,
                compression: "zstd".into(),
                deriver: None,
                signature: None,
                content_address: None,
                references: refs,
                published_at: 11,
            },
        )
        .await
        .unwrap();
    }
    db.stage_cache_inventory_manifest(1, 2, 1, "inv-owner", "manifest-ref-dep", 4, 12)
        .await
        .unwrap();
    db.publish_cache_inventory_topology(1, 2, "inv-owner", "inv-ref-dep", 0, "pub-ref-dep", 13)
        .await
        .unwrap();

    let plan = db
        .build_cache_gc_plan_topology(
            1,
            "actor-scope",
            "user:1",
            "plan-ref",
            "req-digest",
            100,
            300,
        )
        .await
        .unwrap();
    assert_eq!(plan.objects.len(), 2);
    assert_eq!(plan.actions.len(), 4);

    let ref_obj = db
        .normalized_cache_object(1, hash_ref)
        .await
        .unwrap()
        .unwrap();
    let dep_obj = db
        .normalized_cache_object(1, hash_dep)
        .await
        .unwrap()
        .unwrap();
    let ref_narinfo_action = plan
        .actions
        .iter()
        .find(|a| a.store_hash == hash_ref && a.phase == "narinfo")
        .unwrap();
    let dep_narinfo_action = plan
        .actions
        .iter()
        .find(|a| a.store_hash == hash_dep && a.phase == "narinfo")
        .unwrap();

    // Target's narinfo MUST depend on referrer's narinfo (CACHE-22).
    let dep_edge_exists = db
        .backend
        .query_opt(
            "SELECT 1 FROM cache_gc_action_dependencies
             WHERE cache_id = 1 AND plan_id = ?1
               AND action_id = ?2 AND prerequisite_action_id = ?3",
            &vals![
                plan.plan_id,
                dep_narinfo_action.action_id,
                ref_narinfo_action.action_id
            ],
        )
        .await
        .unwrap()
        .is_some();
    assert!(
        dep_edge_exists,
        "target narinfo must depend on referrer narinfo"
    );

    db.apply_cache_gc_plan_topology(&ApplyCacheGcPlan {
        plan_id: plan.plan_id.clone(),
        claim_id: "apply-ref-dep".into(),
        operation_id: "op-ref-dep".into(),
        actor_scope_digest: "actor-scope".into(),
        confirmation_hash: plan.confirmation_hash.clone(),
        now: 101,
    })
    .await
    .unwrap();

    let jobs = db
        .list_cache_gc_deletion_jobs_topology(1, Some("op-ref-dep"))
        .await
        .unwrap();
    let ref_narinfo_job = jobs
        .iter()
        .find(|j| j.surface_object_id == ref_obj.narinfo_surface_object_id)
        .unwrap();
    let dep_narinfo_job = jobs
        .iter()
        .find(|j| j.surface_object_id == dep_obj.narinfo_surface_object_id)
        .unwrap();
    let dep_nar_job = jobs
        .iter()
        .find(|j| j.surface_object_id == dep_obj.nar_surface_object_id)
        .unwrap();

    assert_eq!(ref_narinfo_job.state, "pending");
    assert_eq!(dep_narinfo_job.state, "blocked");
    assert_eq!(dep_nar_job.state, "blocked");

    // Target's narinfo cannot be claimed while referrer's narinfo is still live.
    assert!(
        db.claim_cache_gc_deletion_job(
            1,
            &dep_narinfo_job.job_id,
            dep_narinfo_job.resource_version,
            "premature-dep",
            102,
        )
        .await
        .is_err()
    );

    // Abandoning referrer's narinfo must transitively cascade dependency_abandoned
    // to BOTH dep.narinfo and dep.nar (CACHE-24).
    db.abandon_cache_gc_deletion_job(
        1,
        &ref_narinfo_job.job_id,
        ref_narinfo_job.resource_version,
        103,
    )
    .await
    .unwrap();
    let dep_narinfo_after = db
        .object_deletion_job(1, &dep_narinfo_job.job_id)
        .await
        .unwrap()
        .unwrap();
    let dep_nar_after = db
        .object_deletion_job(1, &dep_nar_job.job_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        dep_narinfo_after.error_class.as_deref(),
        Some("dependency_abandoned")
    );
    assert_eq!(
        dep_nar_after.error_class.as_deref(),
        Some("dependency_abandoned")
    );
}

#[tokio::test]
async fn cache_gc_plan_protects_dependencies_referenced_by_live_store_paths() {
    let db = gc_fixture().await;
    install_inventory_placement(&db).await;
    db.backend
        .execute(
            "INSERT INTO orgs (id, stable_id, slug, name, created_at)
             VALUES (1, 'org:00000000000000000000000000000002', 'gc-ref-live', 'GC Ref Live', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO authorization_scopes
             (scope_key, kind, org_id, parent_scope_key, resource_stable_id, created_at)
             VALUES ('org:00000000000000000000000000000002', 'organization', 1, 'instance',
                     'org:00000000000000000000000000000002', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE bindings
             SET kind = 's3', is_instance_default = 0, instance_default_key = NULL,
                 org_id = 1, owner_scope_key = 'org:00000000000000000000000000000002',
                 local_root_path = NULL, object_bucket = 'gc-live-bucket',
                 object_prefix = '', endpoint_scheme = 'https',
                 endpoint_host_kind = 'dns',
                 endpoint_host_bytes = X'73332e6578616d706c65',
                 endpoint_port = 443, signing_region = 'us-east-1',
                 access_mode = 'private'
             WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO binding_credential_revisions
             (binding_id, purpose, generation, secret_version_ref, validation_state,
              validated_at, credential_fingerprint, created_by, created_at)
             VALUES
               (1, 'delete', 1, 'secret://s3/del', 'valid', 1, 'del-fp', 'test', 1),
               (1, 'write', 1, 'secret://s3/write', 'valid', 1, 'write-fp', 'test', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO binding_credential_heads (binding_id, purpose, current_generation, updated_at)
             VALUES (1, 'delete', 1, 1), (1, 'write', 1, 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO binding_write_revisions
             (binding_id, revision, write_credential_version_ref,
              writes_supported, conditional_writes_supported,
              revision_fingerprint, capability_fingerprint, created_at,
              write_credential_purpose, write_credential_generation)
             VALUES (1, 1, 'secret://s3/write', 1, 1, 'rev-1', 'cap-1', 1, 'write', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO surface_placement_write_capabilities
             (placement_id, placement_write_spec_version, binding_id,
              binding_write_revision, created_at)
             VALUES (1, 1, 1, 1, 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO surface_write_authorities
             (incarnation_id, cache_id, desired_placement_id, desired_write_spec_version,
              desired_binding_write_revision, desired_generation, observed_placement_id,
              observed_write_spec_version, observed_binding_write_revision,
              observed_generation, reconciliation_state, created_at, updated_at)
             VALUES ('auth-live-ref', 1, 1, 1, 1, 1, 1, 1, 1, 1, 'ready', 1, 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE cache_gc_state SET destructive_enabled = 1 WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE cache_gc_policies SET unreferenced_grace_secs = 50 WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap();

    db.begin_cache_inventory_topology(1, 2, 0, "inv-live", 10, 200)
        .await
        .unwrap();
    let hash_live = "0000000000000000000000000000001a";
    let hash_dep = "0000000000000000000000000000001b";
    for (store_hash, refs) in [(hash_dep, vec![]), (hash_live, vec![hash_dep.to_string()])] {
        let narinfo_key = format!("{store_hash}.narinfo");
        let nar_key = format!("nar/{store_hash}.nar.zst");
        for key in [&narinfo_key, &nar_key] {
            db.stage_cache_surface_object_identity(1, 2, 1, "inv-live", key, &"a".repeat(64), 16)
                .await
                .unwrap();
            db.stage_cache_object_presence(
                "inv-live",
                &CacheObjectPresenceObservation {
                    cache_id: 1,
                    object_key: key.clone(),
                    placement_id: 1,
                    inventory_generation: 2,
                    state: "present".into(),
                    observed_hash: Some("a".repeat(64)),
                    observed_size: Some(16),
                    etag: Some(format!("\"etag-{key}\"")),
                    provider_version: None,
                    observed_at: 11,
                },
            )
            .await
            .unwrap();
        }
        db.stage_cache_inventory_narinfo_candidate(
            "inv-live",
            &CacheInventoryNarinfoCandidate {
                cache_id: 1,
                generation: 2,
                placement_id: 1,
                store_hash: store_hash.into(),
                store_name: format!("{store_hash}-pkg"),
                identity_digest: digest_text(store_hash),
                narinfo_object_key: narinfo_key,
                nar_object_key: nar_key,
                nar_hash: format!("sha256:{}", "b".repeat(64)),
                nar_size: 32,
                file_hash: format!("sha256:{}", "a".repeat(64)),
                file_size: 16,
                compression: "zstd".into(),
                deriver: None,
                signature: None,
                content_address: None,
                references: refs,
                published_at: 11,
            },
        )
        .await
        .unwrap();
    }
    db.stage_cache_inventory_manifest(1, 2, 1, "inv-live", "manifest-live-ref", 4, 12)
        .await
        .unwrap();
    db.publish_cache_inventory_topology(1, 2, "inv-live", "inv-live-ref", 0, "pub-live-ref", 13)
        .await
        .unwrap();

    // Set dep passed grace (unreferenced_since=10, grace=50, now=100), while
    // referrer A is still within grace (unreferenced_since=80).
    db.backend
        .execute(
            "UPDATE cache_objects SET unreferenced_since = 10 WHERE cache_id = 1 AND store_hash = ?1",
            &vals![hash_dep],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE cache_objects SET unreferenced_since = 80 WHERE cache_id = 1 AND store_hash = ?1",
            &vals![hash_live],
        )
        .await
        .unwrap();

    // CACHE-11: build_cache_gc_plan_topology MUST exclude dep B while referrer A is live.
    let plan = db
        .build_cache_gc_plan_topology(
            1,
            "actor-scope",
            "user:1",
            "plan-live-ref",
            "req-live-ref",
            100,
            500,
        )
        .await
        .unwrap();
    assert!(
        plan.objects.is_empty(),
        "dependency B referenced by live object A (within grace) must NOT be selected for GC"
    );

    // CACHE-11: a hand-crafted plan attempting to delete dep B alone must be REFUSED by create_cache_gc_plan_topology.
    let state = db.cache_gc_topology_state(1).await.unwrap().unwrap();
    let dep_obj = db
        .normalized_cache_object(1, hash_dep)
        .await
        .unwrap()
        .unwrap();
    let hand_crafted = CreateCacheGcPlan {
        cache_id: 1,
        plan_id: "plan-illegal-dep".into(),
        generation_id: plan.generation_id.clone(),
        expected_epoch: state.epoch,
        input_versions_digest: "illegal-dep-versions".into(),
        manifest_digest: "illegal-dep-manifest".into(),
        actor_scope_digest: "actor-scope".into(),
        confirmation_hash: "confirm-illegal-dep".into(),
        created_by: "user:1".into(),
        request_idempotency_key: "req-illegal-dep".into(),
        request_digest: "req-illegal-dep-digest".into(),
        created_at: 100,
        expires_at: 500,
        objects: vec![CacheGcPlanObjectInput {
            cache_object_id: dep_obj.id,
            store_hash: dep_obj.store_hash.clone(),
            expected_object_version: dep_obj.resource_version,
            expected_unreferenced_since: 10,
            eligibility_reason: "ttl".into(),
            logical_bytes: dep_obj.file_size,
        }],
        actions: vec![
            CacheGcPlanActionInput {
                action_id: "act-dep-ni".into(),
                phase: "narinfo".into(),
                surface_object_id: dep_obj.narinfo_surface_object_id,
                placement_id: 1,
                expected_etag: Some(format!("\"etag-{hash_dep}.narinfo\"")),
                expected_provider_version: None,
                expected_hash: Some("a".repeat(64)),
                expected_size: Some(16),
                expected_inventory_generation: 2,
                binding_id: 1,
                binding_resource_version: 1,
                delete_credential_generation: 1,
                estimated_reclaimable_bytes: 16,
            },
            CacheGcPlanActionInput {
                action_id: "act-dep-nar".into(),
                phase: "nar".into(),
                surface_object_id: dep_obj.nar_surface_object_id,
                placement_id: 1,
                expected_etag: Some(format!("\"etag-nar/{hash_dep}.nar.zst\"")),
                expected_provider_version: None,
                expected_hash: Some("a".repeat(64)),
                expected_size: Some(16),
                expected_inventory_generation: 2,
                binding_id: 1,
                binding_resource_version: 1,
                delete_credential_generation: 1,
                estimated_reclaimable_bytes: 16,
            },
        ],
        object_actions: vec![
            CacheGcPlanObjectActionInput {
                cache_object_id: dep_obj.id,
                action_id: "act-dep-ni".into(),
            },
            CacheGcPlanObjectActionInput {
                cache_object_id: dep_obj.id,
                action_id: "act-dep-nar".into(),
            },
        ],
        dependencies: vec![CacheGcActionDependencyInput {
            action_id: "act-dep-nar".into(),
            prerequisite_action_id: "act-dep-ni".into(),
        }],
    };
    assert!(
        db.create_cache_gc_plan_topology(&hand_crafted)
            .await
            .is_err(),
        "hand-crafted plan deleting a dependency of a live store path must be refused"
    );
}

#[tokio::test]
async fn list_runnable_hides_in_flight_running_jobs_and_exhausted_reclaim_cascades_blocked() {
    let db = deletion_fixture().await;

    // NEW-CACHE-1: claiming a job moves it to `running` with a `requested` receipt.
    // Another replica calling `list_runnable_object_deletion_jobs` MUST NOT see it!
    let claimed = db
        .claim_cache_gc_deletion_job(1, "delete-job", 1, "req-in-flight", 20)
        .await
        .unwrap();
    assert_eq!(claimed.state, "running");
    assert!(
        db.list_runnable_object_deletion_jobs(25, 10)
            .await
            .unwrap()
            .is_empty(),
        "in-flight running job with unresponded receipt must not be returned to peer replicas"
    );

    // Once a backend response is durably recorded (`responded`), crash recovery
    // CAN pick it up to finalize without issuing a second backend DELETE.
    db.record_object_deletion_attempt_response(&RecordObjectDeletionAttemptResponse {
        request_id: "req-in-flight".into(),
        cache_id: 1,
        job_id: "delete-job".into(),
        outcome: "deleted".into(),
        response_etag: Some("\"etag-1\"".into()),
        response_hash: Some("a".repeat(64)),
        response_size: Some(12),
        error_class: None,
        response_detail: None,
        responded_at: 26,
    })
    .await
    .unwrap();
    let recoverable = db.list_runnable_object_deletion_jobs(27, 10).await.unwrap();
    assert_eq!(recoverable.len(), 1);
    assert_eq!(recoverable[0].job_id, "delete-job");
}

#[tokio::test]
async fn apply_cache_gc_plan_refuses_while_inventory_scan_is_building_and_exhausted_reclaim_cascades()
 {
    let db = gc_fixture().await;
    install_inventory_placement(&db).await;
    db.backend
        .execute(
            "INSERT INTO orgs (id, stable_id, slug, name, created_at)
             VALUES (1, 'org:00000000000000000000000000000003', 'gc-excl', 'GC Excl', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO authorization_scopes
             (scope_key, kind, org_id, parent_scope_key, resource_stable_id, created_at)
             VALUES ('org:00000000000000000000000000000003', 'organization', 1, 'instance',
                     'org:00000000000000000000000000000003', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE bindings
             SET kind = 's3', is_instance_default = 0, instance_default_key = NULL,
                 org_id = 1, owner_scope_key = 'org:00000000000000000000000000000003',
                 local_root_path = NULL, object_bucket = 'gc-excl-bucket',
                 object_prefix = '', endpoint_scheme = 'https',
                 endpoint_host_kind = 'dns',
                 endpoint_host_bytes = X'73332e6578616d706c65',
                 endpoint_port = 443, signing_region = 'us-east-1',
                 access_mode = 'private'
             WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO binding_credential_revisions
             (binding_id, purpose, generation, secret_version_ref, validation_state,
              validated_at, credential_fingerprint, created_by, created_at)
             VALUES
               (1, 'delete', 1, 'secret://s3/del', 'valid', 1, 'del-fp', 'test', 1),
               (1, 'write', 1, 'secret://s3/write', 'valid', 1, 'write-fp', 'test', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO binding_credential_heads (binding_id, purpose, current_generation, updated_at)
             VALUES (1, 'delete', 1, 1), (1, 'write', 1, 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO binding_write_revisions
             (binding_id, revision, write_credential_version_ref,
              writes_supported, conditional_writes_supported,
              revision_fingerprint, capability_fingerprint, created_at,
              write_credential_purpose, write_credential_generation)
             VALUES (1, 1, 'secret://s3/write', 1, 1, 'rev-1', 'cap-1', 1, 'write', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO surface_placement_write_capabilities
             (placement_id, placement_write_spec_version, binding_id,
              binding_write_revision, created_at)
             VALUES (1, 1, 1, 1, 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO surface_write_authorities
             (incarnation_id, cache_id, desired_placement_id, desired_write_spec_version,
              desired_binding_write_revision, desired_generation, observed_placement_id,
              observed_write_spec_version, observed_binding_write_revision,
              observed_generation, reconciliation_state, created_at, updated_at)
             VALUES ('auth-excl', 1, 1, 1, 1, 1, 1, 1, 1, 1, 'ready', 1, 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE cache_gc_state SET destructive_enabled = 1 WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE cache_gc_policies SET unreferenced_grace_secs = 0, retry_max_attempts = 1 WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap();

    db.begin_cache_inventory_topology(1, 2, 0, "inv-excl", 10, 200)
        .await
        .unwrap();
    let hash_a = "0000000000000000000000000000002a";
    let narinfo_key = format!("{hash_a}.narinfo");
    let nar_key = format!("nar/{hash_a}.nar.zst");
    for key in [&narinfo_key, &nar_key] {
        db.stage_cache_surface_object_identity(1, 2, 1, "inv-excl", key, &"a".repeat(64), 16)
            .await
            .unwrap();
        db.stage_cache_object_presence(
            "inv-excl",
            &CacheObjectPresenceObservation {
                cache_id: 1,
                object_key: key.clone(),
                placement_id: 1,
                inventory_generation: 2,
                state: "present".into(),
                observed_hash: Some("a".repeat(64)),
                observed_size: Some(16),
                etag: Some(format!("\"etag-{key}\"")),
                provider_version: None,
                observed_at: 11,
            },
        )
        .await
        .unwrap();
    }
    db.stage_cache_inventory_narinfo_candidate(
        "inv-excl",
        &CacheInventoryNarinfoCandidate {
            cache_id: 1,
            generation: 2,
            placement_id: 1,
            store_hash: hash_a.into(),
            store_name: format!("{hash_a}-pkg"),
            identity_digest: digest_text(hash_a),
            narinfo_object_key: narinfo_key,
            nar_object_key: nar_key,
            nar_hash: format!("sha256:{}", "b".repeat(64)),
            nar_size: 32,
            file_hash: format!("sha256:{}", "a".repeat(64)),
            file_size: 16,
            compression: "zstd".into(),
            deriver: None,
            signature: None,
            content_address: None,
            references: vec![],
            published_at: 11,
        },
    )
    .await
    .unwrap();
    db.stage_cache_inventory_manifest(1, 2, 1, "inv-excl", "manifest-excl", 2, 12)
        .await
        .unwrap();
    db.publish_cache_inventory_topology(1, 2, "inv-excl", "inv-excl-digest", 0, "pub-excl", 13)
        .await
        .unwrap();

    let state = db.cache_gc_topology_state(1).await.unwrap().unwrap();
    let plan = db
        .build_cache_gc_plan_topology(1, "actor-scope", "user:1", "plan-excl", "req-excl", 30, 500)
        .await
        .unwrap();

    // CACHE-2: while an active `building` inventory scan holds a live lease,
    // `apply_cache_gc_plan_topology` MUST fail closed.
    db.begin_cache_inventory_topology(1, 3, state.epoch, "live-scan", 35, 300)
        .await
        .unwrap();
    assert!(
        db.apply_cache_gc_plan_topology(&ApplyCacheGcPlan {
            plan_id: plan.plan_id.clone(),
            claim_id: "apply-during-scan".into(),
            operation_id: "op-during-scan".into(),
            actor_scope_digest: "actor-scope".into(),
            confirmation_hash: plan.confirmation_hash.clone(),
            now: 40,
        })
        .await
        .is_err(),
        "apply_cache_gc_plan_topology must refuse while a building inventory lease is active"
    );

    // Once the building scan fails/clears, apply succeeds.
    db.fail_cache_inventory_topology(1, 3, "live-scan")
        .await
        .unwrap();
    db.apply_cache_gc_plan_topology(&ApplyCacheGcPlan {
        plan_id: plan.plan_id.clone(),
        claim_id: "apply-after-scan".into(),
        operation_id: "op-after-scan".into(),
        actor_scope_digest: "actor-scope".into(),
        confirmation_hash: plan.confirmation_hash.clone(),
        now: 41,
    })
    .await
    .unwrap();

    // CACHE-7: cycle the prerequisite narinfo job across `max_claims` lease
    // expiries -> intermediate reclaims return to `pending` without burning
    // attempt_count, and the final claim expiry marks it `blocked`, writes a
    // durable leak entry, and cascades `blocked` (`dependency_blocked`) to the
    // dependent nar job.
    let jobs = db
        .list_cache_gc_deletion_jobs_topology(1, Some("op-after-scan"))
        .await
        .unwrap();
    let narinfo_job = jobs.iter().find(|j| j.phase == "narinfo").unwrap();
    let nar_job = jobs.iter().find(|j| j.phase == "nar").unwrap();
    let mut now = 50_i64;
    let mut version = narinfo_job.resource_version;
    for round in 0..narinfo_job.max_claims {
        let claimed = db
            .claim_cache_gc_deletion_job(
                1,
                &narinfo_job.job_id,
                version,
                &format!("req-exhaust-{round}"),
                now,
            )
            .await
            .unwrap();
        assert_eq!(claimed.attempt_count, 1);
        assert_eq!(claimed.claim_epoch, round + 1);
        now += CACHE_GC_DELETION_JOB_LEASE_TIMEOUT_SECS;
        let reclaimed = db
            .reclaim_stale_cache_gc_deletion_jobs(now, 10)
            .await
            .unwrap();
        assert_eq!(reclaimed, 1);
        let after_round = db
            .object_deletion_job(1, &narinfo_job.job_id)
            .await
            .unwrap()
            .unwrap();
        version = after_round.resource_version;
        if round + 1 < narinfo_job.max_claims {
            assert_eq!(after_round.state, "pending");
        }
        now += 1;
    }

    let narinfo_after = db
        .object_deletion_job(1, &narinfo_job.job_id)
        .await
        .unwrap()
        .unwrap();
    let nar_after = db
        .object_deletion_job(1, &nar_job.job_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(narinfo_after.state, "blocked");
    assert_eq!(nar_after.state, "blocked");
    assert_eq!(nar_after.error_class.as_deref(), Some("dependency_blocked"));
    assert_eq!(db.list_cache_gc_leaks(1).await.unwrap().len(), 1);
}

#[tokio::test]
async fn replication_write_ticket_fails_closed_enforces_observed_quota_and_skips_overwrite_double_charge()
 {
    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("repl-quota", "Repl Quota").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let cache_id = db
        .create_binary_cache(
            Some(org_id),
            "repl-cache",
            "Repl Cache",
            "public",
            40,
            "zstd",
            true,
        )
        .await
        .unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "repl-binding",
            &org.stable_id,
            "binary_cache",
            "r2",
            None,
            Some("repl-bucket"),
            Some("cache"),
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
        .create_surface_placement(&crate::db::NewSurfacePlacementSpec {
            surface: crate::db::SurfaceTarget::BinaryCache(cache_id),
            name: "replica".into(),
            binding_id,
            prefix: "replica".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();

    // NEW-CACHE-2: missing write revision must FAIL CLOSED (Err, not Ok(None)).
    assert!(
        db.begin_cache_replication_write_ticket(
            "repl:no-rev",
            cache_id,
            placement.id,
            placement.resource_version,
            "nar/a.nar.zst",
            100,
            Some(org_id),
            100,
            0,
            200,
            10,
            None,
            None,
            &[],
            None,
        )
        .await
        .is_err()
    );

    // Install valid write revision + credential.
    db.backend
        .execute(
            "INSERT INTO binding_credential_revisions
             (binding_id, purpose, generation, secret_version_ref, validation_state,
              validated_at, credential_fingerprint, created_by, created_at)
             VALUES (?1, 'write', 1, 'secret://write', 'valid', 1, 'w-fp', 'test', 1)",
            &vals![binding_id],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO binding_credential_heads
             (binding_id, purpose, current_generation, updated_at)
             VALUES (?1, 'write', 1, 1)",
            &vals![binding_id],
        )
        .await
        .unwrap();
    let rev = db
        .create_binding_write_revision(&crate::db::NewBindingWriteRevision {
            binding_id,
            write_credential_generation: 1,
            writes_supported: true,
            conditional_writes_supported: false,
            revision_fingerprint: "rfp".into(),
            capability_fingerprint: "cfp".into(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(binding_id, rev.revision, "valid", None, None)
        .await
        .unwrap();
    let ws = db.binding_write_state(binding_id).await.unwrap().unwrap();
    db.set_current_binding_write_revision(binding_id, rev.revision, ws.resource_version)
        .await
        .unwrap();

    // Enforce quota ceiling when observed_size > declared_size.
    db.set_org_quota(
        org_id,
        &crate::db::OrgQuota {
            max_bytes: Some(150),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let ticket = db
        .begin_cache_replication_write_ticket(
            "repl:over-quota",
            cache_id,
            placement.id,
            placement.resource_version,
            "nar/big.nar.zst",
            100,
            Some(org_id),
            100,
            0,
            200,
            10,
            None,
            None,
            &[],
            None,
        )
        .await
        .unwrap();
    assert!(
        db.complete_cache_replication_write_ticket(
            &ticket.ticket_id,
            ticket.resource_version,
            200,
            11,
        )
        .await
        .is_err(),
        "complete must refuse when observed_size exceeds org max_bytes"
    );
    // Completing within quota succeeds.
    db.complete_cache_replication_write_ticket(&ticket.ticket_id, ticket.resource_version, 120, 12)
        .await
        .unwrap();
    assert_eq!(db.org_usage(org_id).await.unwrap().used_bytes, 120);

    // Seed present presence for `nar/big.nar.zst` (120 bytes) on destination;
    // overwriting it with 120 bytes must NOT double-charge org_usage.
    let obj = db
        .create_surface_object(&crate::db::SetSurfaceObject {
            surface: crate::db::SurfaceTarget::BinaryCache(cache_id),
            object_key: "nar/big.nar.zst".into(),
            content_hash: Some("a".repeat(64)),
            size: Some(120),
            object_kind: "immutable".into(),
            mutable_publication_id: None,
        })
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO object_placements
               (surface_object_id, cache_id, registry_id, placement_id, state,
                observed_hash, observed_size, etag, observed_inventory_generation,
                observed_at, catalog_object_resource_version)
             VALUES (?1, ?2, NULL, ?3, 'present', ?4, 120, '\"e1\"', 1, 12, 1)",
            &vals![obj.id, cache_id, placement.id, "a".repeat(64)],
        )
        .await
        .unwrap();
    let overwrite_ticket = db
        .begin_cache_replication_write_ticket(
            "repl:overwrite",
            cache_id,
            placement.id,
            placement.resource_version,
            "nar/big.nar.zst",
            120,
            Some(org_id),
            120,
            0,
            200,
            13,
            None,
            None,
            &[],
            None,
        )
        .await
        .unwrap();
    db.complete_cache_replication_write_ticket(
        &overwrite_ticket.ticket_id,
        overwrite_ticket.resource_version,
        120,
        14,
    )
    .await
    .unwrap();
    assert_eq!(
        db.org_usage(org_id).await.unwrap().used_bytes,
        120,
        "overwriting an already-present destination object must not double-charge org_usage"
    );
}

/// Installs a writable, destructive-GC-ready placement on cache 1 for Wave 3 tests.
async fn install_writable_gc_placement(db: &Database, scope_suffix: &str) {
    install_inventory_placement(db).await;
    db.backend
        .execute(
            "INSERT INTO orgs (id, stable_id, slug, name, created_at)
             VALUES (1, ?1, ?2, 'Wave3 Org', 1)",
            &vals![
                format!("org:00000000000000000000000000{scope_suffix}"),
                format!("wave3-{scope_suffix}")
            ],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO org_usage (org_id, used_bytes, object_count, updated_at)
             VALUES (1, 0, 0, 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO authorization_scopes
             (scope_key, kind, org_id, parent_scope_key, resource_stable_id, created_at)
             VALUES (?1, 'organization', 1, 'instance', ?1, 1)",
            &vals![format!("org:00000000000000000000000000{scope_suffix}")],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE bindings
             SET kind = 's3', is_instance_default = 0, instance_default_key = NULL,
                 org_id = 1, owner_scope_key = ?1,
                 local_root_path = NULL, object_bucket = 'wave3-bucket',
                 object_prefix = '', endpoint_scheme = 'https',
                 endpoint_host_kind = 'dns',
                 endpoint_host_bytes = X'73332e6578616d706c65',
                 endpoint_port = 443, signing_region = 'us-east-1',
                 access_mode = 'private'
             WHERE id = 1",
            &vals![format!("org:00000000000000000000000000{scope_suffix}")],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE surface_placements
             SET kind = 'complete', desired_state = 'active',
                 requires_conditional_writes = 1
             WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO binding_credential_revisions
             (binding_id, purpose, generation, secret_version_ref, validation_state,
              validated_at, credential_fingerprint, created_by, created_at)
             VALUES
               (1, 'write', 1, 'secret://write', 'valid', 1, 'write-fp', 'test', 1),
               (1, 'presign', 1, 'secret://presign', 'valid', 1, 'presign-fp', 'test', 1),
               (1, 'delete', 1, 'secret://delete', 'valid', 1, 'delete-fp', 'test', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO binding_credential_heads
             (binding_id, purpose, current_generation, updated_at)
             VALUES (1, 'write', 1, 1), (1, 'presign', 1, 1), (1, 'delete', 1, 1)",
            &[],
        )
        .await
        .unwrap();
    let rev = db
        .create_binding_write_revision(&crate::db::NewBindingWriteRevision {
            binding_id: 1,
            write_credential_generation: 1,
            writes_supported: true,
            conditional_writes_supported: true,
            revision_fingerprint: "rev-fp".into(),
            capability_fingerprint: "cap-fp".into(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(1, rev.revision, "valid", None, None)
        .await
        .unwrap();
    let ws = db.binding_write_state(1).await.unwrap().unwrap();
    db.set_current_binding_write_revision(1, rev.revision, ws.resource_version)
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO surface_placement_write_capabilities
             (placement_id, placement_write_spec_version, binding_id,
              binding_write_revision, created_at)
             VALUES (1, 1, 1, 1, 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO surface_write_authorities
             (incarnation_id, cache_id, desired_placement_id, desired_write_spec_version,
              desired_binding_write_revision, desired_generation, observed_placement_id,
              observed_write_spec_version, observed_binding_write_revision,
              observed_generation, reconciliation_state, created_at, updated_at)
             VALUES (?1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 'ready', 1, 1)",
            &vals![format!("auth-{scope_suffix}")],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO surface_placement_observations
             (placement_id, state, completeness, observed_at, observation_version)
             VALUES (1, 'ready', 'complete', 1, 1)
             ON CONFLICT(placement_id) DO UPDATE SET
               state = 'ready',
               completeness = 'complete',
               observed_at = 1,
               observation_version = observation_version + 1",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE cache_gc_state SET destructive_enabled = 1 WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE cache_gc_policies SET unreferenced_grace_secs = 0 WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn narinfo_write_ticket_requires_present_non_deleting_nar_and_references() {
    let db = gc_fixture().await;
    install_writable_gc_placement(&db, "000101").await;

    // CACHE-9: admitting a `.narinfo` write ticket when its NAR is absent must fail.
    assert!(
        db.begin_cache_write_ticket(
            "t-nar-missing",
            1,
            1,
            1,
            1,
            1,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo",
            64,
            "single",
            None,
            0,
            0,
            500,
            10,
            None,
            None,
            Some("nar/pkg-a.nar.zst"),
            &[],
        )
        .await
        .is_err(),
        "narinfo ticket must fail when target NAR is not present on placement"
    );

    // A NAR that is only ticketed (active, not completed/present) does NOT satisfy CACHE-9.
    let nar_ticket = db
        .begin_cache_write_ticket(
            "t-nar-only-active",
            1,
            1,
            1,
            1,
            1,
            "nar/pkg-a.nar.zst",
            100,
            "single",
            None,
            0,
            0,
            500,
            11,
            None,
            None,
            None,
            &[],
        )
        .await
        .unwrap();
    let nar_ticket = db
        .activate_cache_write_ticket(
            &nar_ticket.ticket_id,
            nar_ticket.resource_version,
            None,
            0,
            0,
            None,
            None,
            12,
        )
        .await
        .unwrap();
    assert!(
        db.begin_cache_write_ticket(
            "t-nar-still-active",
            1,
            1,
            1,
            1,
            1,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo",
            64,
            "single",
            None,
            0,
            0,
            500,
            13,
            None,
            None,
            Some("nar/pkg-a.nar.zst"),
            &[],
        )
        .await
        .is_err(),
        "only-ticketed NAR must not satisfy narinfo admission"
    );
    db.abort_cache_write_ticket(
        &nar_ticket.ticket_id,
        nar_ticket.resource_version,
        "aborted",
        14,
    )
    .await
    .unwrap();

    // Seed NAR and dependency narinfo as `present` on placement 1.
    let nar_obj = db
        .create_surface_object(&crate::db::SetSurfaceObject {
            surface: SurfaceTarget::BinaryCache(1),
            object_key: "nar/pkg-a.nar.zst".into(),
            content_hash: Some("a".repeat(64)),
            size: Some(100),
            object_kind: "immutable".into(),
            mutable_publication_id: None,
        })
        .await
        .unwrap();
    let dep_obj = db
        .create_surface_object(&crate::db::SetSurfaceObject {
            surface: SurfaceTarget::BinaryCache(1),
            object_key: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.narinfo".into(),
            content_hash: Some("b".repeat(64)),
            size: Some(64),
            object_kind: "immutable".into(),
            mutable_publication_id: None,
        })
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO object_placements
               (surface_object_id, cache_id, registry_id, placement_id, state,
                observed_hash, observed_size, etag, observed_inventory_generation,
                observed_at, catalog_object_resource_version)
             VALUES (?1, 1, NULL, 1, 'present', ?2, 100, '\"e-nar\"', 1, 15, 1)",
            &vals![nar_obj.id, "a".repeat(64)],
        )
        .await
        .unwrap();

    // CACHE-20: referenced narinfo absent on placement must fail.
    assert!(
        db.begin_cache_write_ticket(
            "t-ref-missing",
            1,
            1,
            1,
            1,
            1,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo",
            64,
            "single",
            None,
            0,
            0,
            500,
            16,
            None,
            None,
            Some("nar/pkg-a.nar.zst"),
            &[
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.narinfo".into(),
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo".into(),
            ],
        )
        .await
        .is_err(),
        "narinfo ticket must fail when a referenced store path narinfo is missing"
    );

    // Mark dep narinfo present; self-reference must be allowed.
    db.backend
        .execute(
            "INSERT INTO object_placements
               (surface_object_id, cache_id, registry_id, placement_id, state,
                observed_hash, observed_size, etag, observed_inventory_generation,
                observed_at, catalog_object_resource_version)
             VALUES (?1, 1, NULL, 1, 'present', ?2, 64, '\"e-dep\"', 1, 17, 1)",
            &vals![dep_obj.id, "b".repeat(64)],
        )
        .await
        .unwrap();
    let ok_ticket = db
        .begin_cache_write_ticket(
            "t-narinfo-ok",
            1,
            1,
            1,
            1,
            1,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo",
            64,
            "single",
            None,
            0,
            0,
            500,
            18,
            None,
            None,
            Some("nar/pkg-a.nar.zst"),
            &[
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.narinfo".into(),
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo".into(),
            ],
        )
        .await
        .unwrap();
    db.abort_cache_write_ticket(
        &ok_ticket.ticket_id,
        ok_ticket.resource_version,
        "aborted",
        19,
    )
    .await
    .unwrap();

    // CACHE-10: active deletion job on the NAR must refuse narinfo admission.
    let cache = db.binary_cache_by_id(1).await.unwrap().unwrap();
    db.backend
        .execute(
            "INSERT INTO topology_operations
               (operation_id, operation_kind, authorization_scope_key, control_permission,
                primary_target_kind, primary_target_stable_id, primary_target_generation_key,
                primary_target_configuration_digest, state, progress_current, progress_total,
                detail_json, created_at, resource_version)
             VALUES ('op-del-nar', 'cache_gc', ?1, 'cache.gc.execute', 'binary_cache',
                     ?2, 1, 'digest', 'pending', 0, 1, '{}', 20, 1)",
            &vals![cache.scope_key, cache.stable_id],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO object_deletion_jobs
               (job_id, cache_id, originating_operation_id, operation_target_kind,
                operation_target_stable_id, surface_object_id, placement_id, phase,
                expected_etag, expected_hash, expected_size, expected_inventory_generation,
                binding_id, binding_resource_version, delete_credential_generation,
                state, active_slot, attempt_count, max_attempts, confirmed_reclaimed_bytes,
                leaked_bytes, resource_version, created_at)
             VALUES ('job-del-nar', 1, 'op-del-nar', 'binary_cache', ?1, ?2, 1, 'nar',
                     '\"e-nar\"', ?3, 100, 1, 1, 1, 1, 'pending', 1, 0, 3, 0, 0, 1, 20)",
            &vals![cache.stable_id, nar_obj.id, "a".repeat(64)],
        )
        .await
        .unwrap();
    assert!(
        db.begin_cache_write_ticket(
            "t-nar-deleting",
            1,
            1,
            1,
            1,
            1,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo",
            64,
            "single",
            None,
            0,
            0,
            500,
            21,
            None,
            None,
            Some("nar/pkg-a.nar.zst"),
            &["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.narinfo".into()],
        )
        .await
        .is_err(),
        "narinfo ticket must fail when target NAR has an active deletion job"
    );

    // CACHE-35: prefix isolation on DB ticket admission & validation.
    assert!(
        db.begin_cache_write_ticket(
            "repl:forged-client",
            1,
            1,
            1,
            1,
            1,
            "nar/other.nar.zst",
            10,
            "single",
            None,
            0,
            0,
            500,
            22,
            None,
            None,
            None,
            &[],
        )
        .await
        .is_err()
    );
    assert!(
        db.begin_cache_replication_write_ticket(
            "client-style-id",
            1,
            1,
            1,
            "nar/other.nar.zst",
            10,
            None,
            0,
            0,
            500,
            22,
            None,
            None,
            &[],
            None,
        )
        .await
        .is_err()
    );
    let repl = db
        .begin_cache_replication_write_ticket(
            "repl:valid-copy",
            1,
            1,
            1,
            "nar/other.nar.zst",
            10,
            None,
            0,
            0,
            500,
            22,
            None,
            None,
            &[],
            None,
        )
        .await
        .unwrap();
    assert!(
        db.validate_cache_write_ticket(&repl.ticket_id, 1, "nar/other.nar.zst", 23, true)
            .await
            .is_err(),
        "client ticket validation must refuse replication tickets"
    );
    assert!(
        db.reusable_cache_write_ticket(
            1,
            "nar/other.nar.zst",
            10,
            "single",
            "active",
            None,
            1,
            1,
            1,
            1,
            23
        )
        .await
        .unwrap()
        .is_none(),
        "reusable client lookup must never hand back a replication ticket"
    );
}

#[tokio::test]
async fn write_ticket_lifecycle_advances_cache_gc_epoch() {
    let db = gc_fixture().await;
    install_writable_gc_placement(&db, "000102").await;

    let epoch0 = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    let ticket = db
        .begin_cache_write_ticket(
            "co8-ticket",
            1,
            1,
            1,
            1,
            1,
            "nar/co8.nar.zst",
            64,
            "single",
            None,
            0,
            0,
            500,
            10,
            None,
            None,
            None,
            &[],
        )
        .await
        .unwrap();
    let epoch1 = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    assert_eq!(
        epoch1,
        epoch0 + 1,
        "begin_cache_write_ticket must advance epoch"
    );

    let active = db
        .activate_cache_write_ticket(
            &ticket.ticket_id,
            ticket.resource_version,
            None,
            0,
            0,
            None,
            None,
            11,
        )
        .await
        .unwrap();
    let epoch2 = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    assert_eq!(
        epoch2,
        epoch1 + 1,
        "activate_cache_write_ticket must advance epoch"
    );

    db.abort_cache_write_ticket(&active.ticket_id, active.resource_version, "aborted", 12)
        .await
        .unwrap();
    let epoch3 = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    assert_eq!(
        epoch3,
        epoch2 + 1,
        "abort_cache_write_ticket must advance epoch"
    );

    let presigned = db
        .begin_presigned_cache_write_ticket(
            "co8-presigned",
            1,
            1,
            1,
            1,
            1,
            "nar/co8-pre.nar.zst",
            64,
            None,
            0,
            0,
            500,
            13,
            None,
            None,
        )
        .await
        .unwrap();
    let epoch4 = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    assert_eq!(
        epoch4,
        epoch3 + 1,
        "begin_presigned_cache_write_ticket must advance epoch"
    );
    db.abort_cache_write_ticket(
        &presigned.ticket_id,
        presigned.resource_version,
        "aborted",
        14,
    )
    .await
    .unwrap();
    let epoch5 = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    assert_eq!(epoch5, epoch4 + 1);
}

#[tokio::test]
async fn cross_plan_referrer_blocks_claim_and_dead_cascade_unblocks_inventory() {
    let db = gc_fixture().await;
    install_writable_gc_placement(&db, "000103").await;
    db.backend
        .execute(
            "UPDATE cache_gc_policies SET retry_max_attempts = 1 WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap();

    // Seed R -> D on placement 1 via inventory gen 2.
    db.begin_cache_inventory_topology(1, 2, 0, "inv-owner", 10, 200)
        .await
        .unwrap();
    let hash_ref = "0000000000000000000000000000001a";
    let hash_dep = "0000000000000000000000000000001b";
    for (store_hash, refs) in [(hash_dep, vec![]), (hash_ref, vec![hash_dep.to_string()])] {
        let narinfo_key = format!("{store_hash}.narinfo");
        let nar_key = format!("nar/{store_hash}.nar.zst");
        for key in [&narinfo_key, &nar_key] {
            db.stage_cache_surface_object_identity(1, 2, 1, "inv-owner", key, &"a".repeat(64), 16)
                .await
                .unwrap();
            db.stage_cache_object_presence(
                "inv-owner",
                &CacheObjectPresenceObservation {
                    cache_id: 1,
                    object_key: key.clone(),
                    placement_id: 1,
                    inventory_generation: 2,
                    state: "present".into(),
                    observed_hash: Some("a".repeat(64)),
                    observed_size: Some(16),
                    etag: Some(format!("\"etag-{key}\"")),
                    provider_version: None,
                    observed_at: 11,
                },
            )
            .await
            .unwrap();
        }
        db.stage_cache_inventory_narinfo_candidate(
            "inv-owner",
            &CacheInventoryNarinfoCandidate {
                cache_id: 1,
                generation: 2,
                placement_id: 1,
                store_hash: store_hash.into(),
                store_name: format!("{store_hash}-pkg"),
                identity_digest: digest_text(store_hash),
                narinfo_object_key: narinfo_key,
                nar_object_key: nar_key,
                nar_hash: "sha256:nar".into(),
                nar_size: 32,
                file_hash: "sha256:file".into(),
                file_size: 16,
                compression: "zstd".into(),
                deriver: None,
                signature: None,
                content_address: None,
                references: refs,
                published_at: 11,
            },
        )
        .await
        .unwrap();
    }
    db.stage_cache_inventory_manifest(1, 2, 1, "inv-owner", "manifest-xplan", 4, 12)
        .await
        .unwrap();
    db.publish_cache_inventory_topology(1, 2, "inv-owner", "inv-xplan", 0, "pub-xplan", 13)
        .await
        .unwrap();

    // Root D temporarily so Plan 1 collects ONLY R.
    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    db.create_manual_retention_root_topology(&CreateManualRetentionRoot {
        root_id: "root-d-temp".into(),
        reason_id: "reason-d-temp".into(),
        cache_id: 1,
        store_hash: hash_dep.into(),
        reason: "hold dep during plan 1".into(),
        actor: "user:1".into(),
        actor_kind: "user".into(),
        actor_id: 1,
        lease_id: None,
        lease_expires_at: None,
        expected_epoch: epoch,
        mutation_id: "mut-root-d".into(),
        now: 20,
    })
    .await
    .unwrap();
    let plan1 = db
        .build_cache_gc_plan_topology(1, "scope", "user:1", "plan-1", "d1", 30, 300)
        .await
        .unwrap();
    assert_eq!(plan1.objects.len(), 1);
    assert_eq!(plan1.objects[0].store_hash, hash_ref);
    db.apply_cache_gc_plan_topology(&ApplyCacheGcPlan {
        plan_id: plan1.plan_id.clone(),
        claim_id: "apply-1".into(),
        operation_id: "op-1".into(),
        actor_scope_digest: "scope".into(),
        confirmation_hash: plan1.confirmation_hash.clone(),
        now: 31,
    })
    .await
    .unwrap();

    // CACHE-37: tombstoning R's narinfo invalidated placement 1 completeness.
    let completeness_after_apply: String = db
        .backend
        .query_opt(
            "SELECT completeness FROM surface_placement_observations WHERE placement_id = 1",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(
        completeness_after_apply, "partial",
        "apply_cache_gc_plan_topology must invalidate placement completeness on narinfo tombstone"
    );

    // Unroot D and apply Plan 2 while Plan 1's R narinfo deletion job is STILL active.
    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    db.delete_manual_retention_root_topology(
        1,
        "root-d-temp",
        1,
        epoch,
        "mut-unroot-d",
        "user:1",
        35,
    )
    .await
    .unwrap();
    let plan2 = db
        .build_cache_gc_plan_topology(1, "scope", "user:1", "plan-2", "d2", 40, 300)
        .await
        .unwrap();
    assert_eq!(plan2.objects.len(), 1);
    assert_eq!(plan2.objects[0].store_hash, hash_dep);
    db.apply_cache_gc_plan_topology(&ApplyCacheGcPlan {
        plan_id: plan2.plan_id.clone(),
        claim_id: "apply-2".into(),
        operation_id: "op-2".into(),
        actor_scope_digest: "scope".into(),
        confirmation_hash: plan2.confirmation_hash.clone(),
        now: 41,
    })
    .await
    .unwrap();

    let jobs_1 = db
        .list_cache_gc_deletion_jobs_topology(1, Some("op-1"))
        .await
        .unwrap();
    let jobs_2 = db
        .list_cache_gc_deletion_jobs_topology(1, Some("op-2"))
        .await
        .unwrap();
    let ref_narinfo_job = jobs_1.iter().find(|j| j.phase == "narinfo").unwrap();
    let dep_narinfo_job = jobs_2.iter().find(|j| j.phase == "narinfo").unwrap();
    let dep_nar_job = jobs_2.iter().find(|j| j.phase == "nar").unwrap();

    // CACHE-24: cross-plan dep narinfo job must start blocked on earlier-plan referrer job.
    assert_eq!(dep_narinfo_job.state, "blocked");
    // CACHE-22: claim_cache_gc_deletion_job must refuse claiming dep's narinfo while R's narinfo is active.
    assert!(
        db.claim_cache_gc_deletion_job(
            1,
            &dep_narinfo_job.job_id,
            dep_narinfo_job.resource_version,
            "premature-xplan-dep",
            42,
        )
        .await
        .is_err(),
        "claim must refuse cross-plan narinfo deletion while referrer narinfo is not missing"
    );
    let runnable = db.list_runnable_object_deletion_jobs(42, 20).await.unwrap();
    assert!(
        runnable.iter().all(|j| j.job_id != dep_narinfo_job.job_id),
        "list_runnable must not offer cross-plan blocked narinfo job"
    );

    // Exhaust R's narinfo job (max_attempts = 1) via lease expiry -> blocked.
    let mut reclaim_at = 50_i64;
    let mut version = ref_narinfo_job.resource_version;
    for round in 0..ref_narinfo_job.max_claims {
        db.claim_cache_gc_deletion_job(
            1,
            &ref_narinfo_job.job_id,
            version,
            &format!("req-ref-exhaust-{round}"),
            reclaim_at,
        )
        .await
        .unwrap();
        reclaim_at += CACHE_GC_DELETION_JOB_LEASE_TIMEOUT_SECS;
        assert_eq!(
            db.reclaim_stale_cache_gc_deletion_jobs(reclaim_at, 10)
                .await
                .unwrap(),
            1
        );
        version = db
            .object_deletion_job(1, &ref_narinfo_job.job_id)
            .await
            .unwrap()
            .unwrap()
            .resource_version;
        reclaim_at += 1;
    }

    // Inventory begin is still blocked while dead jobs retain active_slot = 1.
    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    assert!(
        db.begin_cache_inventory_topology(
            1,
            3,
            epoch,
            "inv-after-dead",
            reclaim_at + 1,
            reclaim_at + 200
        )
        .await
        .is_err()
    );

    // CACHE-8 / CACHE-24: dead-prerequisite cascade abandons R.narinfo, R.nar, D.narinfo, and D.nar,
    // clearing active_slot and writing durable leak rows so future inventory begins cleanly once
    // the in-flight delete settlement window elapses (CACHE-2).
    let cascaded = db
        .abandon_blocked_cache_gc_dependents(reclaim_at + 2, 100)
        .await
        .unwrap();
    assert_eq!(cascaded, 4);
    assert_eq!(db.list_cache_gc_leaks(1).await.unwrap().len(), 4);
    assert_eq!(
        db.object_deletion_job(1, &dep_narinfo_job.job_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        "abandoned"
    );
    assert_eq!(
        db.object_deletion_job(1, &dep_nar_job.job_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        "abandoned"
    );
    // CACHE-2: while the exhausted delete receipt is still inside its arrival-bound
    // settlement wait, inventory begin refuses; once the settlement wait elapses,
    // inventory begin succeeds.
    assert!(
        db.begin_cache_inventory_topology(
            1,
            3,
            epoch,
            "inv-too-early",
            reclaim_at + 3,
            reclaim_at + 200,
        )
        .await
        .is_err()
    );
    let settled_at = reclaim_at + CACHE_GC_DELETE_SETTLEMENT_WAIT_SECS + 5;
    db.settle_expired_object_deletion_receipts(Some(1), settled_at, 100)
        .await
        .unwrap();
    db.begin_cache_inventory_topology(1, 3, epoch, "inv-after-dead", settled_at, settled_at + 200)
        .await
        .unwrap();
}

#[tokio::test]
async fn stale_inventory_scan_cannot_reactivate_tombstoned_rows() {
    let db = gc_fixture().await;
    install_writable_gc_placement(&db, "000104").await;

    // Publish gen 2 with one object.
    db.begin_cache_inventory_topology(1, 2, 0, "inventory-owner", 10, 200)
        .await
        .unwrap();
    stage_test_inventory_candidate_with_version(&db, 2, 1, "stale-hash", None).await;
    db.publish_cache_inventory_topology(1, 2, "inventory-owner", "agg-2", 0, "pub-2", 15)
        .await
        .unwrap();

    // Start inventory gen 3 at created_at = 20 and stage observations seeing the object present.
    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    db.begin_cache_inventory_topology(1, 3, epoch, "inventory-owner", 20, 400)
        .await
        .unwrap();
    stage_test_inventory_candidate_with_version(&db, 3, 1, "stale-hash", None).await;

    // Tombstone the object and mark its placements missing AFTER gen 3 started (t = 30).
    db.backend
        .execute(
            "UPDATE cache_objects SET lifecycle_state = 'tombstoned', tombstoned_at = 30
             WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE surface_objects SET lifecycle_state = 'tombstoned', tombstoned_at = 30
             WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE object_placements SET state = 'missing', observed_at = 31
             WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap();

    // Publishing gen 3 must NOT reactivate the tombstoned rows or flip object_placements back to present.
    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    let _ = db
        .publish_cache_inventory_topology(1, 3, "inventory-owner", "agg-3", epoch, "pub-3", 35)
        .await;
    let live_cache_objects: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM cache_objects WHERE cache_id = 1 AND lifecycle_state = 'active'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    let live_surface_objects: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM surface_objects WHERE cache_id = 1 AND lifecycle_state = 'active'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    let present_placements: i64 = db
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM object_placements WHERE cache_id = 1 AND state = 'present'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(
        live_cache_objects, 0,
        "stale scan must not reactivate tombstoned cache_objects"
    );
    assert_eq!(
        live_surface_objects, 0,
        "stale scan must not reactivate tombstoned surface_objects"
    );
    assert_eq!(
        present_placements, 0,
        "stale scan must not resurrect missing object_placements"
    );
}

#[tokio::test]
async fn retention_lease_renewal_preserves_begins_at_and_refuses_shrinking_expiry() {
    let db = gc_fixture().await;
    db.create_manual_retention_root_topology(&CreateManualRetentionRoot {
        root_id: "root-mono".into(),
        reason_id: "reason-mono-1".into(),
        cache_id: 1,
        store_hash: "abc123".into(),
        reason: "monotonic lease test".into(),
        actor: "user:1".into(),
        actor_kind: "user".into(),
        actor_id: 1,
        lease_id: Some("lease-mono-1".into()),
        lease_expires_at: Some(200),
        expected_epoch: 0,
        mutation_id: "mut-mono-1".into(),
        now: 100,
    })
    .await
    .unwrap();

    // Shrinking expires_at (180 < prior 200) must be refused.
    assert!(
        db.renew_retention_lease_topology(&RenewRetentionLease {
            root_id: "root-mono".into(),
            lease_id: "lease-mono-shrink".into(),
            reason_id: "reason-mono-shrink".into(),
            cache_id: 1,
            expected_root_version: 1,
            expires_at: 180,
            actor: "user:2".into(),
            expected_epoch: 1,
            mutation_id: "mut-mono-shrink".into(),
            now: 150,
        })
        .await
        .is_err(),
        "lease renewal must refuse shrinking expires_at"
    );

    // Extending expires_at (300 >= 200) succeeds and keeps original begins_at = 100.
    let renewed = db
        .renew_retention_lease_topology(&RenewRetentionLease {
            root_id: "root-mono".into(),
            lease_id: "lease-mono-2".into(),
            reason_id: "reason-mono-2".into(),
            cache_id: 1,
            expected_root_version: 1,
            expires_at: 300,
            actor: "user:2".into(),
            expected_epoch: 1,
            mutation_id: "mut-mono-2".into(),
            now: 150,
        })
        .await
        .unwrap();
    assert_eq!(
        renewed.begins_at, 100,
        "renewal must preserve original begins_at"
    );
    assert_eq!(renewed.expires_at, 300);
    assert_eq!(
        db.active_cache_root_reasons(1, 120).await.unwrap().len(),
        1,
        "cutoffs between original begins_at and renewal time must remain rooted"
    );
}

#[tokio::test]
async fn reap_stale_cache_retention_refreshes_fails_crashed_building_rows() {
    let db = gc_fixture().await;
    let org_id = db.create_org("reap-ref", "Reap Ref").await.unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "reap-reg", "private", &[], false)
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO registry_index
               (registry_id, generation, last_indexed_commit, content_digest, state, indexed_at)
             VALUES (?1, 1, 'commit-1', 'digest-1', 'fresh', 1)
             ON CONFLICT(registry_id) DO UPDATE SET
               generation = excluded.generation,
               last_indexed_commit = excluded.last_indexed_commit,
               content_digest = excluded.content_digest,
               state = excluded.state,
               indexed_at = excluded.indexed_at",
            &vals![registry_id],
        )
        .await
        .unwrap();
    let selector = r#"{"currentCatalog":true}"#;
    let selector_digest = digest_text(selector);
    let sub = db
        .set_cache_retention_subscription_topology(&SetCacheRetentionSubscriptionTopology {
            cache_id: 1,
            registry_id,
            selector_json: selector.into(),
            selector_digest: selector_digest.clone(),
            removal_grace_secs: 60,
            exposure_acknowledged_at: None,
            enabled: true,
            expected_resource_version: None,
            expected_cache_epoch: 0,
            mutation_id: "mut-sub".into(),
            now: 10,
        })
        .await
        .unwrap();
    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    db.begin_retention_refresh_topology(&BeginRetentionRefresh {
        refresh_id: "refresh-stale".into(),
        subscription_id: sub.id,
        expected_subscription_version: sub.resource_version,
        expected_cache_epoch: epoch,
        selector_digest: selector_digest.clone(),
        registry_source_revision: "commit-1".into(),
        registry_index_generation: 1,
        registry_index_digest: "digest-1".into(),
        expected_reason_count: 0,
        started_at: 100,
    })
    .await
    .unwrap();
    db.begin_retention_refresh_topology(&BeginRetentionRefresh {
        refresh_id: "refresh-fresh".into(),
        subscription_id: sub.id,
        expected_subscription_version: sub.resource_version,
        expected_cache_epoch: epoch,
        selector_digest,
        registry_source_revision: "commit-1".into(),
        registry_index_generation: 1,
        registry_index_digest: "digest-1".into(),
        expected_reason_count: 0,
        started_at: 950,
    })
    .await
    .unwrap();

    let cutoff = 1000 - CACHE_RETENTION_REFRESH_LEASE_TIMEOUT_SECS;
    let reaped = db
        .reap_stale_cache_retention_refreshes(cutoff, 1000, 10)
        .await
        .unwrap();
    assert_eq!(reaped, 1);

    let stale_state: String = db
        .backend
        .query_opt(
            "SELECT state FROM cache_retention_refreshes WHERE refresh_id = 'refresh-stale'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    let fresh_state: String = db
        .backend
        .query_opt(
            "SELECT state FROM cache_retention_refreshes WHERE refresh_id = 'refresh-fresh'",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(stale_state, "failed");
    assert_eq!(fresh_state, "building");
}

#[tokio::test]
async fn unrelated_write_ticket_does_not_starve_gc_apply_while_overlapping_ticket_blocks() {
    let db = gc_fixture().await;
    install_writable_gc_placement(&db, "000106").await;

    // Seed disjoint store paths X (rooted), Y (unreferenced), and Z (referenced by Y, unreferenced).
    db.begin_cache_inventory_topology(1, 2, 0, "inv-27", 10, 200)
        .await
        .unwrap();
    let hash_x = "0000000000000000000000000000002a";
    let hash_y = "0000000000000000000000000000002b";
    let hash_z = "0000000000000000000000000000002c";
    for (store_hash, refs) in [
        (hash_x, vec![]),
        (hash_z, vec![]),
        (hash_y, vec![hash_z.to_string()]),
    ] {
        let narinfo_key = format!("{store_hash}.narinfo");
        let nar_key = format!("nar/{store_hash}.nar.zst");
        for key in [&narinfo_key, &nar_key] {
            db.stage_cache_surface_object_identity(1, 2, 1, "inv-27", key, &"a".repeat(64), 16)
                .await
                .unwrap();
            db.stage_cache_object_presence(
                "inv-27",
                &CacheObjectPresenceObservation {
                    cache_id: 1,
                    object_key: key.clone(),
                    placement_id: 1,
                    inventory_generation: 2,
                    state: "present".into(),
                    observed_hash: Some("a".repeat(64)),
                    observed_size: Some(16),
                    etag: Some(format!("\"etag-{key}\"")),
                    provider_version: None,
                    observed_at: 11,
                },
            )
            .await
            .unwrap();
        }
        db.stage_cache_inventory_narinfo_candidate(
            "inv-27",
            &CacheInventoryNarinfoCandidate {
                cache_id: 1,
                generation: 2,
                placement_id: 1,
                store_hash: store_hash.into(),
                store_name: format!("{store_hash}-pkg"),
                identity_digest: digest_text(store_hash),
                narinfo_object_key: narinfo_key,
                nar_object_key: nar_key,
                nar_hash: "sha256:nar".into(),
                nar_size: 32,
                file_hash: "sha256:file".into(),
                file_size: 16,
                compression: "zstd".into(),
                deriver: None,
                signature: None,
                content_address: None,
                references: refs,
                published_at: 11,
            },
        )
        .await
        .unwrap();
    }
    db.stage_cache_inventory_manifest(1, 2, 1, "inv-27", "manifest-27", 6, 12)
        .await
        .unwrap();
    db.publish_cache_inventory_topology(1, 2, "inv-27", "agg-27", 0, "pub-27", 13)
        .await
        .unwrap();

    // Keep X and Z rooted initially so we can test a plan targeting Y alone vs Y+Z.
    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    db.create_manual_retention_root_topology(&CreateManualRetentionRoot {
        root_id: "root-x".into(),
        reason_id: "reason-x".into(),
        cache_id: 1,
        store_hash: hash_x.into(),
        reason: "keep x".into(),
        actor: "user:1".into(),
        actor_kind: "user".into(),
        actor_id: 1,
        lease_id: None,
        lease_expires_at: None,
        expected_epoch: epoch,
        mutation_id: "mut-x".into(),
        now: 15,
    })
    .await
    .unwrap();
    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    db.create_manual_retention_root_topology(&CreateManualRetentionRoot {
        root_id: "root-z".into(),
        reason_id: "reason-z".into(),
        cache_id: 1,
        store_hash: hash_z.into(),
        reason: "keep z".into(),
        actor: "user:1".into(),
        actor_kind: "user".into(),
        actor_id: 1,
        lease_id: None,
        lease_expires_at: None,
        expected_epoch: epoch,
        mutation_id: "mut-z".into(),
        now: 16,
    })
    .await
    .unwrap();

    // Open an active write ticket on Y's dependency Z -> plan for Y must be REFUSED at apply.
    let ticket_z = db
        .begin_cache_write_ticket(
            "ticket-dep-z",
            1,
            1,
            1,
            1,
            1,
            &format!("nar/{hash_z}.nar.zst"),
            16,
            "single",
            None,
            0,
            0,
            500,
            20,
            None,
            None,
            None,
            &[],
        )
        .await
        .unwrap();
    let plan_y_blocked = db
        .build_cache_gc_plan_topology(1, "scope", "user:1", "plan-y-blocked", "dy1", 30, 300)
        .await
        .unwrap();
    assert_eq!(plan_y_blocked.objects.len(), 1);
    assert_eq!(plan_y_blocked.objects[0].store_hash, hash_y);
    assert!(
        db.apply_cache_gc_plan_topology(&ApplyCacheGcPlan {
            plan_id: plan_y_blocked.plan_id.clone(),
            claim_id: "apply-y-blocked".into(),
            operation_id: "op-y-blocked".into(),
            actor_scope_digest: "scope".into(),
            confirmation_hash: plan_y_blocked.confirmation_hash.clone(),
            now: 31,
        })
        .await
        .is_err(),
        "active write ticket on a candidate's dependency must block GC apply"
    );
    db.abort_cache_write_ticket(
        &ticket_z.ticket_id,
        ticket_z.resource_version,
        "aborted",
        32,
    )
    .await
    .unwrap();

    // Open an active write ticket on disjoint store path X -> plan for Y must SUCCEED!
    let _ticket_x = db
        .begin_cache_write_ticket(
            "ticket-unrelated-x",
            1,
            1,
            1,
            1,
            1,
            &format!("nar/{hash_x}.nar.zst"),
            16,
            "single",
            None,
            0,
            0,
            500,
            33,
            None,
            None,
            None,
            &[],
        )
        .await
        .unwrap();
    let plan_y_ok = db
        .build_cache_gc_plan_topology(1, "scope", "user:1", "plan-y-ok", "dy2", 40, 300)
        .await
        .unwrap();
    assert_eq!(plan_y_ok.objects.len(), 1);
    assert_eq!(plan_y_ok.objects[0].store_hash, hash_y);
    db.apply_cache_gc_plan_topology(&ApplyCacheGcPlan {
        plan_id: plan_y_ok.plan_id.clone(),
        claim_id: "apply-y-ok".into(),
        operation_id: "op-y-ok".into(),
        actor_scope_digest: "scope".into(),
        confirmation_hash: plan_y_ok.confirmation_hash.clone(),
        now: 41,
    })
    .await
    .unwrap();

    // CACHE-37: verify succeed_cache_gc_deletion_job on a narinfo also invalidates completeness.
    db.backend
        .execute(
            "UPDATE surface_placement_observations
             SET completeness = 'complete', observation_version = observation_version + 1
             WHERE placement_id = 1",
            &[],
        )
        .await
        .unwrap();
    let y_jobs = db
        .list_cache_gc_deletion_jobs_topology(1, Some("op-y-ok"))
        .await
        .unwrap();
    let y_narinfo_job = y_jobs.iter().find(|j| j.phase == "narinfo").unwrap();
    let claimed = db
        .claim_cache_gc_deletion_job(
            1,
            &y_narinfo_job.job_id,
            y_narinfo_job.resource_version,
            "req-y-del",
            45,
        )
        .await
        .unwrap();
    db.record_object_deletion_attempt_response(&RecordObjectDeletionAttemptResponse {
        request_id: "req-y-del".into(),
        cache_id: 1,
        job_id: claimed.job_id.clone(),
        outcome: "deleted".into(),
        response_etag: Some(format!("\"etag-{hash_y}.narinfo\"")),
        response_hash: Some("a".repeat(64)),
        response_size: Some(16),
        error_class: None,
        response_detail: None,
        responded_at: 46,
    })
    .await
    .unwrap();
    db.succeed_cache_gc_deletion_job(
        1,
        &claimed.job_id,
        claimed.resource_version,
        "req-y-del",
        47,
    )
    .await
    .unwrap();
    let completeness_after_delete: String = db
        .backend
        .query_opt(
            "SELECT completeness FROM surface_placement_observations WHERE placement_id = 1",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(
        completeness_after_delete, "partial",
        "succeed_cache_gc_deletion_job on narinfo must invalidate placement completeness"
    );
}

#[tokio::test]
async fn set_cache_retention_subscription_rejects_invalid_and_non_canonical_selectors() {
    let db = gc_fixture().await;
    db.backend
        .execute(
            "INSERT INTO authorization_scopes
             (scope_key, kind, org_id, parent_scope_key, resource_stable_id, created_at)
             VALUES ('registry:00000000000000000000000000000008', 'registry',
                     NULL, 'instance', 'registry:00000000000000000000000000000008', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO authorization_scope_ancestors
             (descendant_scope_key, ancestor_scope_key, depth)
             VALUES
               ('registry:00000000000000000000000000000008',
                'registry:00000000000000000000000000000008', 0),
               ('registry:00000000000000000000000000000008', 'instance', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO registries
             (id, stable_id, slug, created_at, scope_key, owner_scope_key)
             VALUES (8, 'registry:00000000000000000000000000000008', 'sel-check', 1,
                     'registry:00000000000000000000000000000008', 'instance')",
            &[],
        )
        .await
        .unwrap();

    for bad_selector in [
        "{}",
        r#"{"semver":{"requirement":""}}"#,
        r#"{"semver":{"requirement":"^1.2.0"}}"#,
        r#"{"semver":{"requirement":">=1.2.0 , <2.0.0"}}"#,
        r#"{"releaseTags":["2.0.0","1.0.0"]}"#,
        r#"{"recentReleases":{"count":0}}"#,
    ] {
        let digest = digest_text(bad_selector);
        assert!(
            db.set_cache_retention_subscription_topology(&SetCacheRetentionSubscriptionTopology {
                cache_id: 1,
                registry_id: 8,
                selector_json: bad_selector.to_string(),
                selector_digest: digest,
                removal_grace_secs: 60,
                exposure_acknowledged_at: None,
                enabled: true,
                expected_resource_version: None,
                expected_cache_epoch: 0,
                mutation_id: "bad-selector".into(),
                now: 10,
            })
            .await
            .is_err(),
            "DB boundary must reject invalid/non-canonical selector: {bad_selector}"
        );
    }

    let good = r#"{"semver":{"requirement":"<2.0.0,>=1.2.0"}}"#;
    let good_digest = digest_text(good);
    let saved = db
        .set_cache_retention_subscription_topology(&SetCacheRetentionSubscriptionTopology {
            cache_id: 1,
            registry_id: 8,
            selector_json: good.to_string(),
            selector_digest: good_digest,
            removal_grace_secs: 60,
            exposure_acknowledged_at: None,
            enabled: true,
            expected_resource_version: None,
            expected_cache_epoch: 0,
            mutation_id: "good-selector".into(),
            now: 10,
        })
        .await
        .unwrap();
    assert_eq!(saved.selector_json, good);
}

#[tokio::test]
async fn deletion_lease_heartbeat_owner_fencing_and_running_abandon() {
    let db = deletion_fixture().await;

    let claimed_a = db
        .claim_cache_gc_deletion_job_owned(1, "delete-job", 1, "req-owner-a", "worker-a", 200, 20)
        .await
        .unwrap();
    assert_eq!(claimed_a.state, "running");
    assert_eq!(claimed_a.lease_owner.as_deref(), Some("worker-a"));
    assert_eq!(claimed_a.lease_expires_at, Some(200));
    assert_eq!(claimed_a.claim_epoch, 1);
    assert_eq!(claimed_a.attempt_count, 1);

    // Wrong owner or stale claim_epoch cannot heartbeat.
    assert!(
        db.heartbeat_cache_gc_deletion_job(
            1,
            "delete-job",
            claimed_a.resource_version,
            "worker-b",
            1,
            150,
            350,
        )
        .await
        .is_err()
    );
    assert!(
        db.heartbeat_cache_gc_deletion_job(
            1,
            "delete-job",
            claimed_a.resource_version,
            "worker-a",
            2,
            150,
            350,
        )
        .await
        .is_err()
    );

    // Legitimate owner extends the lease past the original deadline.
    let renewed = db
        .heartbeat_cache_gc_deletion_job(
            1,
            "delete-job",
            claimed_a.resource_version,
            "worker-a",
            1,
            150,
            350,
        )
        .await
        .unwrap();
    assert_eq!(renewed.lease_expires_at, Some(350));
    assert_eq!(
        db.reclaim_stale_cache_gc_deletion_jobs(250, 10)
            .await
            .unwrap(),
        0
    );

    // Once the renewed lease expires, reclaim preserves attempt_count and the
    // open receipt while clearing owner/lease so worker-b can take over.
    assert_eq!(
        db.reclaim_stale_cache_gc_deletion_jobs(350, 10)
            .await
            .unwrap(),
        1
    );
    let pending = db
        .object_deletion_job(1, "delete-job")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.state, "pending");
    assert_eq!(pending.lease_owner, None);
    assert_eq!(pending.lease_expires_at, None);
    assert_eq!(pending.attempt_count, 1);

    let claimed_b = db
        .claim_cache_gc_deletion_job_owned(
            1,
            "delete-job",
            pending.resource_version,
            "req-owner-b-unused",
            "worker-b",
            531,
            351,
        )
        .await
        .unwrap();
    assert_eq!(claimed_b.claim_epoch, 2);
    assert_eq!(claimed_b.attempt_count, 1);
    assert_eq!(claimed_b.lease_owner.as_deref(), Some("worker-b"));
    let active_receipt = db
        .current_object_deletion_attempt_receipt(1, "delete-job")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active_receipt.request_id, "req-owner-a");

    // Stale worker-a is fenced from recording a response, succeeding, or failing.
    assert!(
        db.record_object_deletion_attempt_response_owned(
            &RecordObjectDeletionAttemptResponse {
                request_id: "req-owner-a".into(),
                cache_id: 1,
                job_id: "delete-job".into(),
                outcome: "deleted".into(),
                response_etag: Some("\"etag-1\"".into()),
                response_hash: Some("a".repeat(64)),
                response_size: Some(12),
                error_class: None,
                response_detail: None,
                responded_at: 352,
            },
            "worker-a",
            1,
        )
        .await
        .is_err()
    );
    assert!(
        db.fail_cache_gc_deletion_job_owned(
            1,
            "delete-job",
            claimed_b.resource_version,
            "worker-a",
            1,
            "req-owner-a",
            "backend_error",
            "stale failure",
            400,
            353,
        )
        .await
        .is_err()
    );

    // Operator abandon supports running jobs, releases running_count, records
    // a durable leak, and arms the arrival-bound settlement wait on the receipt.
    let abandoned = db
        .abandon_cache_gc_deletion_job(1, "delete-job", claimed_b.resource_version, 360)
        .await
        .unwrap();
    assert_eq!(abandoned.state, "abandoned");
    assert_eq!(abandoned.lease_owner, None);
    assert_eq!(abandoned.lease_expires_at, None);
    let running_count: i64 = db
        .backend
        .query_opt(
            "SELECT running_count FROM cache_gc_deletion_capacity WHERE cache_id = 1",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(running_count, 0);
    let receipt = db
        .object_deletion_attempt_receipt("req-owner-a")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.state, "finalized");
    assert_eq!(
        receipt.settlement_expires_at,
        Some(360 + CACHE_GC_DELETE_SETTLEMENT_WAIT_SECS)
    );
    assert_eq!(receipt.settled_at, None);
    let leaks = db.list_cache_gc_leaks(1).await.unwrap();
    assert_eq!(leaks.len(), 1);
    assert_eq!(leaks[0].object_key, "nar/object.nar");
    assert_eq!(leaks[0].leaked_bytes, 12);
}

#[tokio::test]
async fn in_flight_delete_settlement_wait_gates_inventory_and_write_admission() {
    let db = gc_fixture().await;
    install_writable_gc_placement(&db, "000107").await;
    let key = "nar/old.nar";
    db.backend
        .checked_batch(&[
            Statement::new(
                "INSERT INTO surface_objects
                 (id, cache_id, object_key, object_kind, partition_key, content_hash,
                  size, created_at, updated_at)
                 VALUES (700, 1, ?1, 'immutable', ?2, 'hash-old', 32, 10, 10)",
                vals![key, sha2::Sha256::digest(key.as_bytes()).to_vec()],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO object_placements
                 (surface_object_id, cache_id, placement_id, state,
                  observed_hash, observed_size, etag,
                  observed_inventory_generation, observed_at)
                 VALUES (700, 1, 1, 'deleting', 'hash-old', 32, '\"e0\"', 1, 10)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO topology_operations
                 (operation_id, operation_kind, authorization_scope_key,
                  control_permission, primary_target_kind, primary_target_stable_id,
                  state, progress_total, created_at)
                 VALUES ('op-settle', 'cache_gc', 'instance',
                   'cache.gc.execute', 'binary_cache',
                   'cache:00000000000000000000000000000001', 'pending', 1, 10)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO object_deletion_jobs
                 (job_id, cache_id, originating_operation_id,
                  operation_target_kind, operation_target_stable_id,
                  surface_object_id, placement_id, phase, expected_etag,
                  expected_hash, expected_size, expected_inventory_generation,
                  binding_id, binding_resource_version,
                  delete_credential_generation, state, active_slot, max_attempts, created_at)
                 VALUES ('delete-job', 1, 'op-settle', 'binary_cache',
                   'cache:00000000000000000000000000000001', 700, 1, 'nar',
                   '\"e0\"', 'hash-old', 32, 1, 1, 1, 1, 'pending', 1, 5, 10)",
                vec![],
            )
            .expecting(1),
        ])
        .await
        .unwrap();

    let claimed = db
        .claim_cache_gc_deletion_job_owned(1, "delete-job", 1, "req-settle", "worker-1", 230, 50)
        .await
        .unwrap();
    db.abandon_cache_gc_deletion_job(1, "delete-job", claimed.resource_version, 100)
        .await
        .unwrap();

    let settle_at = 100 + CACHE_GC_DELETE_SETTLEMENT_WAIT_SECS;
    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;

    // Before settlement_expires_at, inventory begin and same-key write admission
    // both refuse while an unrelated key can still be admitted.
    assert!(
        db.begin_cache_inventory_topology(
            1,
            2,
            epoch,
            "scan-early",
            settle_at - 1,
            settle_at + 100
        )
        .await
        .is_err()
    );
    assert!(
        db.begin_cache_write_ticket(
            "t-same-key-early",
            1,
            1,
            1,
            1,
            1,
            "nar/old.nar",
            32,
            "single",
            None,
            0,
            0,
            settle_at + 500,
            settle_at - 1,
            None,
            None,
            None,
            &[],
        )
        .await
        .is_err()
    );
    db.begin_cache_write_ticket(
        "t-other-key",
        1,
        1,
        1,
        1,
        1,
        "nar/unrelated.nar",
        32,
        "single",
        None,
        0,
        0,
        settle_at + 500,
        settle_at - 1,
        None,
        None,
        None,
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        db.settle_expired_object_deletion_receipts(Some(1), settle_at - 1, 100)
            .await
            .unwrap(),
        0
    );

    // At settlement_expires_at, receipts settle and both same-key write
    // admission and inventory scan begin succeed.
    assert_eq!(
        db.settle_expired_object_deletion_receipts(Some(1), settle_at, 100)
            .await
            .unwrap(),
        1
    );
    let receipt = db
        .object_deletion_attempt_receipt("req-settle")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(receipt.settled_at, Some(settle_at));

    let same_key = db
        .begin_cache_write_ticket(
            "t-same-key-after-settle",
            1,
            1,
            1,
            1,
            1,
            "nar/old.nar",
            32,
            "single",
            None,
            0,
            0,
            settle_at + 500,
            settle_at,
            None,
            None,
            None,
            &[],
        )
        .await
        .unwrap();
    assert_eq!(same_key.object_key, "nar/old.nar");

    let epoch_now = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    db.begin_cache_inventory_topology(
        1,
        2,
        epoch_now,
        "scan-after-settle",
        settle_at,
        settle_at + 100,
    )
    .await
    .unwrap();
}

async fn org_writable_gc_fixture(scope_suffix: &str) -> Database {
    let db = Database::open_in_memory().await.unwrap();
    let org_scope = format!("org:00000000000000000000000000{scope_suffix}");
    let cache_scope = "cache:00000000000000000000000000000001";
    db.backend
        .checked_batch(&[
            Statement::new(
                "INSERT INTO orgs (id, stable_id, slug, name, created_at)
                 VALUES (1, ?1, ?2, 'Quota Org', 1)",
                vals![org_scope.as_str(), format!("quota-{scope_suffix}")],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO org_usage (org_id, used_bytes, object_count, updated_at)
                 VALUES (1, 0, 0, 1)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO authorization_scopes
                 (scope_key, kind, org_id, parent_scope_key, resource_stable_id, created_at)
                 VALUES (?1, 'organization', 1, 'instance', ?1, 1)",
                vals![org_scope.as_str()],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO authorization_scopes
                 (scope_key, kind, org_id, parent_scope_key, resource_stable_id, created_at)
                 VALUES (?1, 'binary_cache', 1, ?2, ?1, 1)",
                vals![cache_scope, org_scope.as_str()],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO authorization_scope_ancestors
                 (descendant_scope_key, ancestor_scope_key, depth)
                 VALUES (?1, ?1, 0), (?1, ?2, 1), (?1, 'instance', 2)",
                vals![cache_scope, org_scope.as_str()],
            )
            .expecting(3),
            Statement::new(
                "INSERT INTO binary_caches
                 (id, stable_id, org_id, slug, name, visibility, created_at,
                  scope_key, owner_scope_key)
                 VALUES (1, ?1, 1, 'test/org-cache', 'Org Cache', 'private', 1, ?1, ?2)",
                vals![cache_scope, org_scope.as_str()],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_inventory_generations
                 (cache_id, generation, owner_token, lease_expires_at,
                  state, content_digest, published_at, created_at)
                 VALUES (1, 1, 'bootstrap', 2, 'published', 'inventory-1', 1, 1)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_policies
                 (cache_id, unreferenced_grace_secs, deletion_concurrency,
                  retry_initial_secs, retry_max_secs, retry_max_attempts,
                  tombstone_retention_secs)
                 VALUES (1, 0, 2, 5, 300, 5, 86400)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_deletion_capacity (cache_id, running_count)
                 VALUES (1, 0)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_state
                 (cache_id, epoch, epoch_owner_token, inventory_generation, destructive_enabled)
                 VALUES (1, 0, 'bootstrap', 1, 1)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_heads (cache_id, resource_version, updated_at)
                 VALUES (1, 1, 1)",
                vec![],
            )
            .expecting(1),
        ])
        .await
        .unwrap();
    install_inventory_placement(&db).await;
    db.backend
        .execute(
            "UPDATE bindings
             SET kind = 's3', is_instance_default = 0, instance_default_key = NULL,
                 org_id = 1, owner_scope_key = ?1,
                 local_root_path = NULL, object_bucket = 'quota-bucket',
                 object_prefix = '', endpoint_scheme = 'https',
                 endpoint_host_kind = 'dns',
                 endpoint_host_bytes = X'73332e6578616d706c65',
                 endpoint_port = 443, signing_region = 'us-east-1',
                 access_mode = 'private'
             WHERE id = 1",
            &vals![org_scope.as_str()],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "UPDATE surface_placements
             SET kind = 'complete', desired_state = 'active',
                 requires_conditional_writes = 1
             WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO binding_credential_revisions
             (binding_id, purpose, generation, secret_version_ref, validation_state,
              validated_at, credential_fingerprint, created_by, created_at)
             VALUES
               (1, 'write', 1, 'secret://write', 'valid', 1, 'write-fp', 'test', 1),
               (1, 'presign', 1, 'secret://presign', 'valid', 1, 'presign-fp', 'test', 1),
               (1, 'delete', 1, 'secret://delete', 'valid', 1, 'delete-fp', 'test', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO binding_credential_heads
             (binding_id, purpose, current_generation, updated_at)
             VALUES (1, 'write', 1, 1), (1, 'presign', 1, 1), (1, 'delete', 1, 1)",
            &[],
        )
        .await
        .unwrap();
    let rev = db
        .create_binding_write_revision(&crate::db::NewBindingWriteRevision {
            binding_id: 1,
            write_credential_generation: 1,
            writes_supported: true,
            conditional_writes_supported: true,
            revision_fingerprint: "rev-fp".into(),
            capability_fingerprint: "cap-fp".into(),
        })
        .await
        .unwrap();
    db.observe_binding_write_revision(1, rev.revision, "valid", None, None)
        .await
        .unwrap();
    let ws = db.binding_write_state(1).await.unwrap().unwrap();
    db.set_current_binding_write_revision(1, rev.revision, ws.resource_version)
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO surface_placement_write_capabilities
             (placement_id, placement_write_spec_version, binding_id,
              binding_write_revision, created_at)
             VALUES (1, 1, 1, 1, 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO surface_write_authorities
             (incarnation_id, cache_id, desired_placement_id, desired_write_spec_version,
              desired_binding_write_revision, desired_generation, observed_placement_id,
              observed_write_spec_version, observed_binding_write_revision,
              observed_generation, reconciliation_state, created_at, updated_at)
             VALUES (?1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 'ready', 1, 1)",
            &vals![format!("auth-{scope_suffix}")],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO surface_placement_observations
             (placement_id, state, completeness, observed_at, observation_version)
             VALUES (1, 'ready', 'complete', 1, 1)
             ON CONFLICT(placement_id) DO UPDATE SET
               state = 'ready',
               completeness = 'complete',
               observed_at = 1,
               observation_version = observation_version + 1",
            &[],
        )
        .await
        .unwrap();
    db
}

#[tokio::test]
async fn per_location_quota_charge_and_leak_ledger_reconcile_across_deletion_inventory_and_write_off()
 {
    let db = org_writable_gc_fixture("000109").await;

    // Write and complete nar/one.nar (512 bytes) -> quota charge & org_usage both 512.
    let t1 = db
        .begin_cache_write_ticket(
            "t-quota-1",
            1,
            1,
            1,
            1,
            1,
            "nar/one.nar",
            512,
            "single",
            Some(1),
            0,
            0,
            500,
            10,
            None,
            None,
            None,
            &[],
        )
        .await
        .unwrap();
    let t1 = db
        .activate_cache_write_ticket(
            &t1.ticket_id,
            t1.resource_version,
            Some(1),
            512,
            1,
            None,
            None,
            11,
        )
        .await
        .unwrap();
    db.complete_cache_write_ticket(&t1.ticket_id, t1.resource_version, 12)
        .await
        .unwrap();
    assert_eq!(
        db.cache_location_quota_charge(1, 1, "nar/one.nar")
            .await
            .unwrap()
            .unwrap()
            .charged_bytes,
        512
    );
    assert_eq!(db.cache_location_quota_total(1).await.unwrap(), 512);
    assert_eq!(db.org_usage(1).await.unwrap().used_bytes, 512);

    // Overwrite nar/one.nar with 256 bytes -> replaced per-location charge = 256.
    let t2 = db
        .begin_cache_write_ticket(
            "t-quota-overwrite",
            1,
            1,
            1,
            1,
            1,
            "nar/one.nar",
            256,
            "single",
            Some(1),
            0,
            0,
            500,
            13,
            None,
            None,
            None,
            &[],
        )
        .await
        .unwrap();
    let t2 = db
        .activate_cache_write_ticket(
            &t2.ticket_id,
            t2.resource_version,
            Some(1),
            0,
            0,
            None,
            None,
            14,
        )
        .await
        .unwrap();
    db.complete_cache_write_ticket(&t2.ticket_id, t2.resource_version, 15)
        .await
        .unwrap();
    assert_eq!(
        db.cache_location_quota_charge(1, 1, "nar/one.nar")
            .await
            .unwrap()
            .unwrap()
            .charged_bytes,
        256
    );
    // Align org_usage to 256 to match overwrite replacement accounting before leak test.
    db.backend
        .execute(
            "UPDATE org_usage SET used_bytes = 256 WHERE org_id = 1",
            &[],
        )
        .await
        .unwrap();

    // Insert a surface_object + abandoned deletion job for nar/one.nar so a leak is recorded.
    let key = "nar/one.nar";
    db.backend
        .checked_batch(&[
            Statement::new(
                "INSERT INTO surface_objects
                 (id, cache_id, object_key, object_kind, partition_key, content_hash,
                  size, created_at, updated_at)
                 VALUES (701, 1, ?1, 'immutable', ?2, 'hash-one', 256, 10, 15)",
                vals![key, sha2::Sha256::digest(key.as_bytes()).to_vec()],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO object_placements
                 (surface_object_id, cache_id, placement_id, state,
                  observed_hash, observed_size, etag,
                  observed_inventory_generation, observed_at)
                 VALUES (701, 1, 1, 'deleting', 'hash-one', 256, '\"e1\"', 1, 15)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO topology_operations
                 (operation_id, operation_kind, authorization_scope_key,
                  control_permission, primary_target_kind, primary_target_stable_id,
                  state, progress_total, created_at)
                 VALUES ('op-leak-1', 'cache_gc', 'instance',
                   'cache.gc.execute', 'binary_cache',
                   'cache:00000000000000000000000000000001', 'pending', 1, 16)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO object_deletion_jobs
                 (job_id, cache_id, originating_operation_id,
                  operation_target_kind, operation_target_stable_id,
                  surface_object_id, placement_id, phase, expected_etag,
                  expected_hash, expected_size, expected_inventory_generation,
                  binding_id, binding_resource_version,
                  delete_credential_generation, state, active_slot, max_attempts, created_at)
                 VALUES ('job-leak-1', 1, 'op-leak-1', 'binary_cache',
                   'cache:00000000000000000000000000000001', 701, 1, 'nar',
                   '\"e1\"', 'hash-one', 256, 1, 1, 1, 1, 'pending', 1, 5, 16)",
                vec![],
            )
            .expecting(1),
        ])
        .await
        .unwrap();

    db.abandon_cache_gc_deletion_job(1, "job-leak-1", 1, 20)
        .await
        .unwrap();
    // Pruning the terminal deletion job MUST NOT delete the durable leak record (CACHE-26).
    let pruned_jobs = db
        .prune_terminal_object_deletion_jobs(100, 100)
        .await
        .unwrap();
    assert_eq!(pruned_jobs, 1);
    let leaks = db.list_cache_gc_leaks(1).await.unwrap();
    assert_eq!(leaks.len(), 1);
    assert_eq!(leaks[0].object_key, "nar/one.nar");
    assert_eq!(leaks[0].leaked_bytes, 256);
    assert_eq!(db.org_usage(1).await.unwrap().used_bytes, 256);

    // Operator write-off refuses unless the location was positively observed empty.
    assert!(
        db.write_off_cache_gc_leak(1, 1, "nar/one.nar", false, 30)
            .await
            .is_err()
    );
    let refunded = db
        .write_off_cache_gc_leak(1, 1, "nar/one.nar", true, 31)
        .await
        .unwrap();
    assert_eq!(refunded.leaked_bytes, 256);
    assert!(db.list_cache_gc_leaks(1).await.unwrap().is_empty());
    assert!(
        db.cache_location_quota_charge(1, 1, "nar/one.nar")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(db.org_usage(1).await.unwrap().used_bytes, 0);

    // Now verify empty inventory publication settles an open leak and refunds
    // quota exactly once.
    let key2 = "nar/two.nar";
    db.backend
        .checked_batch(&[
            Statement::new(
                "UPDATE org_usage SET used_bytes = 400 WHERE org_id = 1",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO surface_objects
                 (id, cache_id, object_key, object_kind, partition_key, content_hash,
                  size, created_at, updated_at)
                 VALUES (702, 1, ?1, 'immutable', ?2, 'hash-two', 400, 35, 35)",
                vals![key2, sha2::Sha256::digest(key2.as_bytes()).to_vec()],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO object_placements
                 (surface_object_id, cache_id, placement_id, state,
                  observed_hash, observed_size, etag,
                  observed_inventory_generation, observed_at)
                 VALUES (702, 1, 1, 'present', 'hash-two', 400, '\"e2\"', 1, 35)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_location_quota_charges
                 (cache_id, placement_id, object_key, org_id, charged_bytes, updated_at)
                 VALUES (1, 1, 'nar/two.nar', 1, 400, 35)",
                vec![],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_leaks
                 (cache_id, placement_id, object_key, org_id, job_id,
                  leaked_bytes, reason, recorded_at)
                 VALUES (1, 1, 'nar/two.nar', 1, 'job-two', 400, 'backend_error', 36)",
                vec![],
            )
            .expecting(1),
        ])
        .await
        .unwrap();

    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    db.begin_cache_inventory_topology(1, 2, epoch, "scan-settle-leak", 40, 200)
        .await
        .unwrap();
    db.stage_missing_cache_inventory_observations(1, 2, 1, "scan-settle-leak", 41)
        .await
        .unwrap();
    db.stage_cache_inventory_manifest(1, 2, 1, "scan-settle-leak", "empty-2", 0, 41)
        .await
        .unwrap();
    db.publish_cache_inventory_topology(
        1,
        2,
        "scan-settle-leak",
        "agg-empty-2",
        epoch,
        "pub-settle-leak",
        42,
    )
    .await
    .unwrap();
    assert!(db.list_cache_gc_leaks(1).await.unwrap().is_empty());
    assert!(
        db.cache_location_quota_charge(1, 1, "nar/two.nar")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(db.org_usage(1).await.unwrap().used_bytes, 0);
}

#[tokio::test]
async fn multipart_upload_row_fences_ticket_recovery_and_enforces_create_expiry_on_uninitialized_abort()
 {
    let db = org_writable_gc_fixture("000110").await;

    // 1. Multipart ticket creates a 1:1 `cache_multipart_uploads` row.
    let ticket = db
        .begin_cache_write_ticket(
            "t-mp-1",
            1,
            1,
            1,
            1,
            1,
            "nar/mp-1.nar",
            1024,
            "multipart",
            Some(1),
            0,
            0,
            150,
            100,
            None,
            None,
            None,
            &[],
        )
        .await
        .unwrap();
    let mp = db
        .cache_multipart_upload(&ticket.ticket_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mp.state, "creating");
    assert_eq!(mp.create_dispatched_at, None);
    assert_eq!(mp.declared_size, 1024);

    let ticket = db
        .activate_cache_write_ticket(
            &ticket.ticket_id,
            ticket.resource_version,
            Some(1),
            1024,
            1,
            None,
            None,
            101,
        )
        .await
        .unwrap();
    // Claim backend creation with create_expires_at = 200.
    let ticket = db
        .claim_cache_write_backend_creation(
            &ticket.ticket_id,
            ticket.resource_version,
            "create-tok-1",
            200,
            102,
        )
        .await
        .unwrap();
    let mp = db
        .cache_multipart_upload(&ticket.ticket_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mp.create_dispatched_at, Some(102));
    assert_eq!(mp.create_expires_at, Some(200));

    // CACHE-38: ticket recovery / uncertain / abort refuse while multipart upload is unsettled.
    assert!(
        db.recover_expired_cache_write_ticket(&ticket.ticket_id, ticket.resource_version, 160)
            .await
            .is_err()
    );
    assert!(
        db.mark_cache_write_ticket_uncertain(&ticket.ticket_id, ticket.resource_version, 160)
            .await
            .is_err()
    );
    assert!(
        db.abort_cache_write_ticket(&ticket.ticket_id, ticket.resource_version, "aborted", 160)
            .await
            .is_err()
    );

    // CACHE-39: uninitialized upload with dispatched create enters `aborting`,
    // refuses confirm before create_expires_at + skew (205), then confirms cleanly at 205.
    let aborting = db
        .begin_cache_multipart_abort(&ticket.ticket_id)
        .await
        .unwrap();
    assert_eq!(aborting.state, "aborting");
    let settle_at = 200 + CACHE_GC_CLOCK_SKEW_SECS;
    assert!(
        db.confirm_cache_multipart_abort(
            &ticket.ticket_id,
            ticket.resource_version,
            "aborted",
            settle_at - 1,
        )
        .await
        .is_err()
    );
    db.confirm_cache_multipart_abort(
        &ticket.ticket_id,
        ticket.resource_version,
        "aborted",
        settle_at,
    )
    .await
    .unwrap();
    let mp_after = db
        .cache_multipart_upload(&ticket.ticket_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mp_after.state, "aborted");
    assert_eq!(mp_after.create_closed_at, Some(settle_at));
    assert_eq!(db.org_usage(1).await.unwrap().used_bytes, 0);

    // 2. Uninitialized upload where create was never dispatched aborts immediately.
    let t_never = db
        .begin_cache_write_ticket(
            "t-mp-never",
            1,
            1,
            1,
            1,
            1,
            "nar/mp-never.nar",
            512,
            "multipart",
            Some(1),
            0,
            0,
            300,
            210,
            None,
            None,
            None,
            &[],
        )
        .await
        .unwrap();
    let t_never = db
        .activate_cache_write_ticket(
            &t_never.ticket_id,
            t_never.resource_version,
            Some(1),
            512,
            1,
            None,
            None,
            211,
        )
        .await
        .unwrap();
    db.confirm_cache_multipart_abort(&t_never.ticket_id, t_never.resource_version, "aborted", 212)
        .await
        .unwrap();
    assert_eq!(
        db.cache_multipart_upload(&t_never.ticket_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        "aborted"
    );

    // 3. Give-up on expired multipart upload whose abort cannot be confirmed
    // records a durable leak and holds quota against `cache_location_quota_charges`.
    let t_leak = db
        .begin_cache_write_ticket(
            "t-mp-leak",
            1,
            1,
            1,
            1,
            1,
            "nar/mp-leak.nar",
            768,
            "multipart",
            Some(1),
            0,
            0,
            350,
            220,
            None,
            None,
            None,
            &[],
        )
        .await
        .unwrap();
    let t_leak = db
        .activate_cache_write_ticket(
            &t_leak.ticket_id,
            t_leak.resource_version,
            Some(1),
            768,
            1,
            None,
            None,
            221,
        )
        .await
        .unwrap();
    let t_leak = db
        .claim_cache_write_backend_creation(
            &t_leak.ticket_id,
            t_leak.resource_version,
            "create-tok-leak",
            360,
            222,
        )
        .await
        .unwrap();
    assert!(
        db.give_up_cache_multipart_upload(
            &t_leak.ticket_id,
            t_leak.resource_version,
            360 + CACHE_GC_CLOCK_SKEW_SECS - 1,
        )
        .await
        .is_err()
    );
    let leaked_mp = db
        .give_up_cache_multipart_upload(
            &t_leak.ticket_id,
            t_leak.resource_version,
            360 + CACHE_GC_CLOCK_SKEW_SECS,
        )
        .await
        .unwrap();
    assert_eq!(leaked_mp.state, "leaked");
    assert_eq!(leaked_mp.leaked_bytes, 768);
    assert_eq!(db.org_usage(1).await.unwrap().used_bytes, 768);
    assert_eq!(
        db.cache_location_quota_charge(1, 1, "nar/mp-leak.nar")
            .await
            .unwrap()
            .unwrap()
            .charged_bytes,
        768
    );
    let leaks = db.list_cache_gc_leaks(1).await.unwrap();
    assert_eq!(leaks.len(), 1);
    assert_eq!(leaks[0].object_key, "nar/mp-leak.nar");
    assert_eq!(leaks[0].reason, "multipart_abort_unconfirmed");
}

#[tokio::test]
async fn replication_write_ticket_enforces_destination_nar_and_reference_presence_and_deletion_guards()
 {
    let db = gc_fixture().await;
    install_writable_gc_placement(&db, "000032").await;
    let cache = db.binary_cache_by_id(1).await.unwrap().unwrap();

    let dep_hash = "000000000000000000000000000000d1";
    let dep_key = format!("{dep_hash}.narinfo");
    let nar_key = "nar/repl-pkg.nar.zst";
    let pkg_hash = "000000000000000000000000000000p1";
    let pkg_key = format!("{pkg_hash}.narinfo");

    // Missing both NAR and referenced `.narinfo` on destination -> refused (`CACHE-32`).
    assert!(
        db.begin_cache_replication_write_ticket(
            "repl:missing-both",
            1,
            1,
            1,
            &pkg_key,
            64,
            None,
            0,
            0,
            500,
            20,
            None,
            Some(nar_key),
            std::slice::from_ref(&dep_key),
            None,
        )
        .await
        .is_err()
    );

    // Copy NAR onto destination (completed uncovered ticket establishes presence).
    let nar_ticket = db
        .begin_cache_replication_write_ticket(
            "repl:copy-nar",
            1,
            1,
            1,
            nar_key,
            128,
            None,
            0,
            0,
            500,
            21,
            None,
            None,
            &[],
            None,
        )
        .await
        .unwrap();
    db.complete_cache_replication_write_ticket(
        &nar_ticket.ticket_id,
        nar_ticket.resource_version,
        128,
        22,
    )
    .await
    .unwrap();

    // NAR is present, but referenced `.narinfo` is still absent -> refused (`CACHE-32`).
    assert!(
        db.begin_cache_replication_write_ticket(
            "repl:missing-ref",
            1,
            1,
            1,
            &pkg_key,
            64,
            None,
            0,
            0,
            500,
            23,
            None,
            Some(nar_key),
            std::slice::from_ref(&dep_key),
            None,
        )
        .await
        .is_err()
    );

    // Copy referenced `.narinfo` onto destination.
    let dep_ticket = db
        .begin_cache_replication_write_ticket(
            "repl:copy-dep",
            1,
            1,
            1,
            &dep_key,
            64,
            None,
            0,
            0,
            500,
            24,
            None,
            None,
            &[],
            None,
        )
        .await
        .unwrap();
    db.complete_cache_replication_write_ticket(
        &dep_ticket.ticket_id,
        dep_ticket.resource_version,
        64,
        25,
    )
    .await
    .unwrap();

    // Active deletion job on the referenced NAR blocks `.narinfo` admission.
    db.backend
        .execute(
            "INSERT INTO topology_operations
               (operation_id, operation_kind, authorization_scope_key,
                control_permission, primary_target_kind, primary_target_stable_id,
                state, created_at, started_at)
             VALUES ('op-repl-del', 'cache_gc', 'instance', 'cache.gc.execute',
                     'binary_cache', ?1, 'running', 10, 10)",
            &vals![cache.stable_id.as_str()],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO surface_objects
               (id, cache_id, object_key, object_kind, partition_key,
                content_hash, size, lifecycle_state, created_at, updated_at)
             VALUES (7701, 1, ?1, 'immutable', zeroblob(32), ?2, 128, 'active', 10, 10)",
            &vals![nar_key, "a".repeat(64)],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO object_deletion_jobs
               (job_id, cache_id, originating_operation_id, operation_target_kind,
                operation_target_stable_id, surface_object_id, placement_id, phase,
                expected_inventory_generation, binding_id, binding_resource_version,
                delete_credential_purpose, delete_credential_generation, state,
                active_slot, attempt_count, max_attempts, created_at)
             VALUES ('job-repl-del', 1, 'op-repl-del', 'binary_cache', ?1,
                     7701, 1, 'nar', 1, 1, 1, 'delete', 1, 'pending', 1, 0, 5, 25)",
            &vals![cache.stable_id.as_str()],
        )
        .await
        .unwrap();
    assert!(
        db.begin_cache_replication_write_ticket(
            "repl:nar-deleting",
            1,
            1,
            1,
            &pkg_key,
            64,
            None,
            0,
            0,
            500,
            26,
            None,
            Some(nar_key),
            std::slice::from_ref(&dep_key),
            None,
        )
        .await
        .is_err()
    );

    // Clear the active deletion job -> admission now succeeds!
    db.backend
        .execute(
            "UPDATE object_deletion_jobs SET state = 'cancelled', active_slot = NULL WHERE job_id = 'job-repl-del'",
            &[],
        )
        .await
        .unwrap();
    let admitted = db
        .begin_cache_replication_write_ticket(
            "repl:copy-pkg",
            1,
            1,
            1,
            &pkg_key,
            64,
            None,
            0,
            0,
            500,
            27,
            Some(&"b".repeat(64)),
            Some(nar_key),
            std::slice::from_ref(&dep_key),
            None,
        )
        .await
        .unwrap();
    assert_eq!(admitted.object_key, pkg_key);
    assert_eq!(
        admitted.intended_object_hash.as_deref(),
        Some("b".repeat(64).as_str())
    );
}

#[tokio::test]
async fn replication_copy_record_lives_exactly_with_active_ticket() {
    let db = gc_fixture().await;
    install_writable_gc_placement(&db, "000031").await;

    let ctx = CacheReplicationCopyContext {
        operation_id: "op-copy-1".into(),
        source_placement_id: 99,
        source_expected_etag: Some("\"src-etag\"".into()),
    };
    let t1 = db
        .begin_cache_replication_write_ticket(
            "repl:copy-complete",
            1,
            1,
            1,
            "nar/c1.nar.zst",
            64,
            None,
            0,
            0,
            500,
            20,
            Some(&"c".repeat(64)),
            None,
            &[],
            Some(&ctx),
        )
        .await
        .unwrap();
    let rec = db
        .cache_replication_copy_record(&t1.ticket_id)
        .await
        .unwrap()
        .expect("active replication ticket must have a coupled copy record");
    assert_eq!(rec.source_placement_id, 99);
    assert_eq!(rec.operation_id, "op-copy-1");
    assert_eq!(
        rec.intended_object_hash.as_deref(),
        Some("c".repeat(64).as_str())
    );

    db.complete_cache_replication_write_ticket(&t1.ticket_id, t1.resource_version, 64, 21)
        .await
        .unwrap();
    assert!(
        db.cache_replication_copy_record(&t1.ticket_id)
            .await
            .unwrap()
            .is_none(),
        "completing replication ticket must atomically remove copy record"
    );

    // Aborting must also atomically remove the copy record.
    let t2 = db
        .begin_cache_replication_write_ticket(
            "repl:copy-abort",
            1,
            1,
            1,
            "nar/c2.nar.zst",
            64,
            None,
            0,
            0,
            500,
            22,
            None,
            None,
            &[],
            Some(&ctx),
        )
        .await
        .unwrap();
    assert!(
        db.cache_replication_copy_record(&t2.ticket_id)
            .await
            .unwrap()
            .is_some()
    );
    db.abort_cache_write_ticket(&t2.ticket_id, t2.resource_version, "failed", 23)
        .await
        .unwrap();
    assert!(
        db.cache_replication_copy_record(&t2.ticket_id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn inventory_ticket_coverage_uses_attempt_counter_even_under_clock_skew() {
    let db = gc_fixture().await;
    install_writable_gc_placement(&db, "000003").await;

    // Ticket T1 completes BEFORE gen 2 begins, but carries a skewed future wall clock (9999).
    let t1 = db
        .begin_cache_replication_write_ticket(
            "repl:skew-before",
            1,
            1,
            1,
            "nar/skew1.nar.zst",
            10,
            None,
            0,
            0,
            20_000,
            9_000,
            None,
            None,
            &[],
            None,
        )
        .await
        .unwrap();
    db.complete_cache_replication_write_ticket(&t1.ticket_id, t1.resource_version, 10, 9_999)
        .await
        .unwrap();

    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    // Gen 2 begins AFTER T1 completed, with a wall clock (100) earlier than T1.finished_at!
    db.begin_cache_inventory_topology(1, 2, epoch, "inv-skew", 100, 10_000)
        .await
        .unwrap();
    db.stage_cache_inventory_manifest(1, 2, 1, "inv-skew", "empty", 0, 101)
        .await
        .unwrap();

    // Ticket T2 completes AFTER gen 2 began, but carries a skewed past wall clock (50 < 100)!
    let t2 = db
        .begin_cache_replication_write_ticket(
            "repl:skew-after",
            1,
            1,
            1,
            "nar/skew2.nar.zst",
            10,
            None,
            0,
            0,
            500,
            40,
            None,
            None,
            &[],
            None,
        )
        .await
        .unwrap();
    db.complete_cache_replication_write_ticket(&t2.ticket_id, t2.resource_version, 10, 50)
        .await
        .unwrap();

    let epoch_before_pub = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    db.publish_cache_inventory_topology(
        1,
        2,
        "inv-skew",
        "agg-skew",
        epoch_before_pub,
        "pub-skew",
        102,
    )
    .await
    .unwrap();

    assert_eq!(
        db.cache_write_ticket(&t1.ticket_id)
            .await
            .unwrap()
            .unwrap()
            .covered_inventory_generation,
        Some(2),
        "T1 completed before gen 2 began and must be covered despite future wall-clock skew"
    );
    assert_eq!(
        db.cache_write_ticket(&t2.ticket_id)
            .await
            .unwrap()
            .unwrap()
            .covered_inventory_generation,
        None,
        "T2 completed after gen 2 began and must NOT be covered despite past wall-clock skew"
    );
}

#[tokio::test]
async fn mark_generation_freezes_staged_roots_at_begin_and_allows_unclean_completion_without_stamping()
 {
    let db = gc_fixture().await;
    install_inventory_placement(&db).await;

    // Seed an active cache object.
    db.backend
        .execute(
            "INSERT INTO surface_objects
               (id, cache_id, object_key, object_kind, partition_key,
                content_hash, size, lifecycle_state, created_at, updated_at)
             VALUES
               (8101, 1, '000000000000000000000000000000a1.narinfo', 'immutable', zeroblob(32), ?1, 32, 'active', 10, 10),
               (8102, 1, 'nar/a1.nar.zst', 'immutable', zeroblob(32), ?2, 64, 'active', 10, 10)",
            &vals!["a".repeat(64), "b".repeat(64)],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO cache_nar_objects
               (cache_id, nar_surface_object_id, nar_hash, nar_size,
                file_hash, file_size, compression, resource_version)
             VALUES (1, 8102, 'sha256:nar', 64, 'sha256:file', 64, 'zstd', 1)",
            &[],
        )
        .await
        .unwrap();
    db.backend
        .execute(
            "INSERT INTO cache_objects
               (id, cache_id, store_hash, store_name, narinfo_surface_object_id,
                nar_surface_object_id, nar_hash, nar_size, file_hash, file_size,
                compression, reference_count, lifecycle_state, published_at, resource_version)
             VALUES (8101, 1, '000000000000000000000000000000a1', 'pkg',
                     8101, 8102, 'sha256:nar', 64, 'sha256:file', 64,
                     'zstd', 0, 'active', 10, 1)",
            &[],
        )
        .await
        .unwrap();

    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    db.begin_cache_gc_generation(&BeginCacheGcGeneration {
        generation_id: "gen-unclean".into(),
        cache_id: 1,
        cutoff_at: 200,
        expected_epoch: epoch,
        created_at: 200,
    })
    .await
    .unwrap();
    db.stage_cache_gc_coverage_error(
        1,
        "gen-unclean",
        &CacheGcCoverageError {
            error_id: "cov-err-1".into(),
            kind: "missing_root".into(),
            store_hash: Some("000000000000000000000000000000ff".into()),
            referenced_store_hash: None,
            detail: "tombstoned or missing retained root".into(),
        },
    )
    .await
    .unwrap();

    // CACHE-6: mark with coverage errors completes uncleanly under epoch guard,
    // stamps NOTHING on `cache_objects`, and does NOT advance `cache_gc_heads`.
    db.complete_cache_gc_generation(1, "gen-unclean", 205)
        .await
        .unwrap();
    let gen_row = db
        .backend
        .query_opt(
            "SELECT state, coverage_error_count FROM cache_gc_generations WHERE generation_id = 'gen-unclean'",
            &[],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(gen_row.get::<String>(0).unwrap(), "complete");
    assert_eq!(gen_row.get::<i64>(1).unwrap(), 1);
    let unref: Option<i64> = db
        .backend
        .query_opt(
            "SELECT unreferenced_since FROM cache_objects WHERE id = 8101",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(
        unref, None,
        "unclean mark must NOT stamp unreferenced_since"
    );
    assert_eq!(
        db.cache_gc_topology_state(1)
            .await
            .unwrap()
            .unwrap()
            .current_mark_generation_id,
        None,
        "unclean mark must NOT advance current_mark_generation_id"
    );
}

#[tokio::test]
async fn inventory_publication_ignores_unobserved_unticketed_staged_surface_objects() {
    let db = gc_fixture().await;
    install_inventory_placement(&db).await;

    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    db.begin_cache_inventory_topology(1, 2, epoch, "inv-c15", 100, 1000)
        .await
        .unwrap();
    // Stage a surface object directly WITHOUT a `present` observation or covered ticket.
    db.stage_cache_surface_object_identity(
        1,
        2,
        1,
        "inv-c15",
        "nar/phantom.nar.zst",
        &"e".repeat(64),
        42,
    )
    .await
    .unwrap();
    db.stage_cache_inventory_manifest(1, 2, 1, "inv-c15", "digest-c15", 0, 105)
        .await
        .unwrap();
    db.publish_cache_inventory_topology(1, 2, "inv-c15", "agg-c15", epoch, "pub-c15", 110)
        .await
        .unwrap();

    // CACHE-15: unobserved, unticketed scanner-staged object must NOT enter `surface_objects`.
    let inserted = db
        .backend
        .query_opt(
            "SELECT id FROM surface_objects WHERE cache_id = 1 AND object_key = 'nar/phantom.nar.zst'",
            &[],
        )
        .await
        .unwrap();
    assert!(inserted.is_none());
}

#[tokio::test]
async fn orphan_archives_recorded_across_publications_kept_until_adopted_or_swept_after_grace() {
    let db = gc_fixture().await;
    install_writable_gc_placement(&db, "000025").await;

    // Publication 1 (gen 2 at t = 1_000): observes two orphan archives.
    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    db.begin_cache_inventory_topology(1, 2, epoch, "inv-o1", 990, 2_000)
        .await
        .unwrap();
    db.stage_cache_inventory_listed_objects(
        1,
        2,
        1,
        "inv-o1",
        &[
            CacheInventoryListedObject {
                object_key: "nar/orphan-a.nar.zst".into(),
                observed_sha256: "1".repeat(64),
                observed_size: 111,
                etag: Some("\"etag-oa\"".into()),
                provider_version: None,
            },
            CacheInventoryListedObject {
                object_key: "nar/orphan-b.nar.zst".into(),
                observed_sha256: "2".repeat(64),
                observed_size: 222,
                etag: Some("\"etag-ob\"".into()),
                provider_version: None,
            },
        ],
    )
    .await
    .unwrap();
    db.stage_cache_inventory_manifest(1, 2, 1, "inv-o1", "dig-o1", 2, 995)
        .await
        .unwrap();
    db.publish_cache_inventory_topology(1, 2, "inv-o1", "agg-o1", epoch, "pub-o1", 1_000)
        .await
        .unwrap();

    let orphans = db.cache_orphan_archives(1).await.unwrap();
    assert_eq!(orphans.len(), 2);
    assert_eq!(orphans[0].object_key, "nar/orphan-a.nar.zst");
    assert_eq!(orphans[0].first_seen_at, 1_000);
    assert_eq!(orphans[1].object_key, "nar/orphan-b.nar.zst");
    assert_eq!(orphans[1].first_seen_at, 1_000);

    // Publication 2 (gen 3 at t = 5_000): orphan-a is adopted by a narinfo,
    // while orphan-b remains orphaned and MUST keep `first_seen_at = 1_000`.
    let epoch = db.cache_gc_topology_state(1).await.unwrap().unwrap().epoch;
    db.begin_cache_inventory_topology(1, 3, epoch, "inv-o2", 4_990, 6_000)
        .await
        .unwrap();
    db.stage_cache_inventory_listed_objects(
        1,
        3,
        1,
        "inv-o2",
        &[
            CacheInventoryListedObject {
                object_key: "nar/orphan-a.nar.zst".into(),
                observed_sha256: "1".repeat(64),
                observed_size: 111,
                etag: Some("\"etag-oa\"".into()),
                provider_version: None,
            },
            CacheInventoryListedObject {
                object_key: "nar/orphan-b.nar.zst".into(),
                observed_sha256: "2".repeat(64),
                observed_size: 222,
                etag: Some("\"etag-ob\"".into()),
                provider_version: None,
            },
        ],
    )
    .await
    .unwrap();
    db.stage_cache_surface_object_identity(
        1,
        3,
        1,
        "inv-o2",
        "000000000000000000000000000000oa.narinfo",
        &"3".repeat(64),
        50,
    )
    .await
    .unwrap();
    db.stage_cache_surface_object_identity(
        1,
        3,
        1,
        "inv-o2",
        "nar/orphan-a.nar.zst",
        &"1".repeat(64),
        111,
    )
    .await
    .unwrap();
    db.stage_cache_object_presence(
        "inv-o2",
        &CacheObjectPresenceObservation {
            cache_id: 1,
            inventory_generation: 3,
            object_key: "000000000000000000000000000000oa.narinfo".into(),
            placement_id: 1,
            state: "present".into(),
            observed_hash: Some("3".repeat(64)),
            observed_size: Some(50),
            etag: Some("\"etag-ni\"".into()),
            provider_version: None,
            observed_at: 4_995,
        },
    )
    .await
    .unwrap();
    db.stage_cache_object_presence(
        "inv-o2",
        &CacheObjectPresenceObservation {
            cache_id: 1,
            inventory_generation: 3,
            object_key: "nar/orphan-a.nar.zst".into(),
            placement_id: 1,
            state: "present".into(),
            observed_hash: Some("1".repeat(64)),
            observed_size: Some(111),
            etag: Some("\"etag-oa\"".into()),
            provider_version: None,
            observed_at: 4_995,
        },
    )
    .await
    .unwrap();
    db.stage_cache_inventory_narinfo_candidate(
        "inv-o2",
        &CacheInventoryNarinfoCandidate {
            cache_id: 1,
            generation: 3,
            store_hash: "000000000000000000000000000000oa".into(),
            placement_id: 1,
            identity_digest: "4".repeat(64),
            narinfo_object_key: "000000000000000000000000000000oa.narinfo".into(),
            nar_object_key: "nar/orphan-a.nar.zst".into(),
            store_name: "adopted".into(),
            nar_hash: "sha256:nar".into(),
            nar_size: 111,
            file_hash: "sha256:file".into(),
            file_size: 111,
            compression: "zstd".into(),
            deriver: None,
            signature: None,
            content_address: None,
            published_at: 5_000,
            references: vec![],
        },
    )
    .await
    .unwrap();
    db.stage_cache_inventory_manifest(1, 3, 1, "inv-o2", "dig-o2", 3, 4_996)
        .await
        .unwrap();
    db.publish_cache_inventory_topology(1, 3, "inv-o2", "agg-o2", epoch, "pub-o2", 5_000)
        .await
        .unwrap();

    let orphans = db.cache_orphan_archives(1).await.unwrap();
    assert_eq!(orphans.len(), 1);
    assert_eq!(orphans[0].object_key, "nar/orphan-b.nar.zst");
    assert_eq!(
        orphans[0].first_seen_at, 1_000,
        "first_seen_at must be preserved across publications"
    );
    assert_eq!(orphans[0].last_seen_at, 5_000);

    // Not eligible before 7-day orphan grace elapses.
    let before_grace = 1_000 + CACHE_ORPHAN_ARCHIVE_GRACE_SECS - 1;
    assert!(
        db.list_eligible_cache_orphan_archives(1, before_grace, None)
            .await
            .unwrap()
            .is_empty()
    );

    // Past orphan grace, an active write ticket still protects orphan-b.
    let after_grace = 1_000 + CACHE_ORPHAN_ARCHIVE_GRACE_SECS;
    let guard_ticket = db
        .begin_cache_replication_write_ticket(
            "repl:guard-orphan",
            1,
            1,
            1,
            "nar/orphan-b.nar.zst",
            222,
            None,
            0,
            0,
            after_grace + 500,
            after_grace,
            None,
            None,
            &[],
            None,
        )
        .await
        .unwrap();
    assert!(
        db.list_eligible_cache_orphan_archives(1, after_grace, None)
            .await
            .unwrap()
            .is_empty()
    );
    db.abort_cache_write_ticket(
        &guard_ticket.ticket_id,
        guard_ticket.resource_version,
        "failed",
        after_grace + 1,
    )
    .await
    .unwrap();

    // Once unheld and past grace, sweep creates a standard `phase = 'nar'` deletion job.
    let jobs = db
        .enqueue_cache_orphan_archive_deletion_jobs(1, "op-orphan-sweep", after_grace + 2, None, 10)
        .await
        .unwrap();
    assert_eq!(jobs.len(), 1);
    let phase: String = db
        .backend
        .query_opt(
            "SELECT phase FROM object_deletion_jobs WHERE job_id = ?1",
            &vals![jobs[0].as_str()],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(phase, "nar");
}

#[tokio::test]
async fn stage_cache_object_presence_and_idempotent_accept_none_optional_fields() {
    let db = gc_fixture().await;
    install_inventory_placement(&db).await;
    db.begin_cache_inventory_topology(1, 2, 0, "inv-null", 5_000, 5_600)
        .await
        .unwrap();
    db.stage_cache_surface_object_identity(
        1,
        2,
        1,
        "inv-null",
        "nar/missing-one.nar.zst",
        &"a".repeat(64),
        42,
    )
    .await
    .unwrap();
    db.stage_cache_surface_object_identity(
        1,
        2,
        1,
        "inv-null",
        "nar/missing-two.nar.zst",
        &"b".repeat(64),
        84,
    )
    .await
    .unwrap();

    db.stage_cache_object_presence(
        "inv-null",
        &CacheObjectPresenceObservation {
            cache_id: 1,
            inventory_generation: 2,
            object_key: "nar/missing-one.nar.zst".into(),
            placement_id: 1,
            state: "missing".into(),
            observed_hash: None,
            observed_size: None,
            etag: None,
            provider_version: None,
            observed_at: 5_001,
        },
    )
    .await
    .unwrap();

    let idempotent_obs = CacheObjectPresenceObservation {
        cache_id: 1,
        inventory_generation: 2,
        object_key: "nar/missing-two.nar.zst".into(),
        placement_id: 1,
        state: "missing".into(),
        observed_hash: None,
        observed_size: None,
        etag: None,
        provider_version: None,
        observed_at: 5_002,
    };
    db.stage_cache_object_presence_idempotent("inv-null", &idempotent_obs)
        .await
        .unwrap();
    db.stage_cache_object_presence_idempotent("inv-null", &idempotent_obs)
        .await
        .unwrap();
}
