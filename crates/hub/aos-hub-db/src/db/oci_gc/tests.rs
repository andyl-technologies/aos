//! Focused invariants for Phase 7 OCI GC deletion evidence and schema.

use super::{
    AppendOciProviderInventoryPage, ApplyOciGc, ApplyOciRegistryPurgeFence,
    ApplyOciUntrackedRepair, BeginOciProviderInventory, CancelOciGc, CompleteOciProviderInventory,
    OCI_GC_CANCELLED_REASON, OCI_GC_PLAN_TTL_SECONDS, OciGcDeleteOutcome,
    OciProviderInventoryEntryInput, OciRegistryPurgeFenceAction, OciUntrackedRepairKind,
    OciUntrackedRepairOutcome, PlanOciGc, PlanOciRegistryPurgeFence, PlanOciUntrackedRepair,
    RecordOciConditionalDeleteCapability, RecordOciGcDeletionSuccess,
    RecordOciUntrackedRepairSuccess, RequeueOciGcPlacementAction,
};
use aos_oci_types::{
    Annotations, Descriptor, ImageManifest, MediaType, RepositoryName, Sha256Digest, Tag,
};

use crate::db::AddOciPublicationObject;
use crate::db::AppendOciUploadChunk;
use crate::db::BeginOciPublication;
use crate::db::BeginOciUpload;
use crate::db::ClaimOciUpload;
use crate::db::CompleteOciUpload;
use crate::db::Database;
use crate::db::IndexOciRepositoryCatalog;
use crate::db::MIGRATIONS;
use crate::db::NewBindingWriteRevision;
use crate::db::NewSurfacePlacementSpec;
use crate::db::OciBlobClaimOutcome;
use crate::db::OciCatalogObject;
use crate::db::OciCatalogProjection;
use crate::db::OciPublicationRequiredPlacement;
use crate::db::OciSha256State;
use crate::db::OciUploadChunkRecord;
use crate::db::SurfaceTarget;
use crate::db::oci_catalog_declaration_digest;
use crate::dialect::Dialect;

#[test]
fn baseline_contains_transactional_gc_evidence_and_fences() {
    let migration = MIGRATIONS[0];
    for table in [
        "oci_provider_inventory_generations",
        "oci_provider_inventory_entries",
        "oci_provider_inventory_heads",
        "oci_gc_runs",
        "oci_gc_registry_locks",
        "oci_gc_candidates",
        "oci_gc_placement_snapshots",
        "oci_gc_credential_holds",
        "oci_gc_placement_actions",
        "oci_gc_deletion_evidence",
        "oci_gc_snapshot_lease_holds",
    ] {
        assert!(
            migration.contains(&format!("CREATE TABLE {table}")),
            "baseline omits {table}"
        );
    }
    assert!(migration.contains("UNIQUE(placement_id, active_slot)"));
    assert!(migration.contains("inventory_entry_present"));
}

#[test]
fn baseline_contains_review_remediation_authorities() {
    let migration = MIGRATIONS[0];
    for identity in [
        "unreferenced_since",
        "oci_registry_purge_fences",
        "oci_registry_purge_fence_plans",
        "purge_fence_resource_version",
        "oci_untracked_repair_plans",
        "oci_untracked_repair_evidence",
    ] {
        assert!(migration.contains(identity), "baseline omits {identity}");
    }
}

#[test]
fn operations_metrics_query_translates_for_postgres_and_mysql() {
    let source = include_str!("read.rs");
    let method = source
        .split("pub async fn oci_operations_metrics")
        .nth(1)
        .expect("operations metrics method is present");
    let query = method
        .split_once("\"SELECT")
        .and_then(|(_, tail)| {
            tail.split_once("\",\n                &vals![now, stuck_before]")
                .map(|(sql, _)| format!("SELECT{sql}"))
        })
        .expect("operations metrics SQL is extractable");
    for dialect in [Dialect::Postgres, Dialect::Mysql] {
        dialect
            .translate(&query)
            .unwrap_or_else(|error| panic!("{dialect:?} rejected metrics SQL: {error:#}"));
    }
}

#[test]
fn live_graph_identity_query_translates_for_postgres_and_mysql() {
    let source = include_str!("plan.rs");
    let method = source
        .split("async fn traverse_oci_gc_hard_roots")
        .nth(1)
        .expect("live graph traversal is present");
    let query = method
        .split_once("\"SELECT")
        .and_then(|(_, tail)| {
            tail.split_once("\",\n                &vals![")
                .map(|(sql, _)| format!("SELECT{sql}"))
        })
        .expect("live graph identity SQL is extractable");
    for dialect in [Dialect::Postgres, Dialect::Mysql] {
        dialect
            .translate(&query)
            .unwrap_or_else(|error| panic!("{dialect:?} rejected identity SQL: {error:#}"));
    }
}

async fn seed_registry(database: &Database) {
    const REGISTRY_SCOPE: &str = "registry:00000000000000000000000000000001";
    database
        .backend
        .execute(
            "INSERT INTO authorization_scopes
               (scope_key, kind, parent_scope_key, resource_stable_id, created_at)
             VALUES(?1, 'registry', 'instance', ?1, 1)",
            &vals![REGISTRY_SCOPE],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO registries
               (id, stable_id, slug, trust_keys, require_signatures,
                created_at, updated_at, scope_key, owner_scope_key)
             VALUES(1, ?1, 'test', '[]', 1, 1, 1, ?1, 'instance')",
            &vals![REGISTRY_SCOPE],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_registry_state
               (registry_id, mutation_epoch, charged_bytes, charged_objects, updated_at)
             VALUES(1, 0, 0, 0, 1)",
            &[],
        )
        .await
        .unwrap();
}

fn descriptor(media_type: MediaType, bytes: &[u8]) -> Descriptor {
    Descriptor {
        media_type,
        digest: Sha256Digest::digest(bytes),
        size: u64::try_from(bytes.len()).unwrap(),
        urls: Vec::new(),
        annotations: Annotations::new(),
        data: None,
        artifact_type: None,
        platform: None,
    }
}

async fn seed_run(database: &Database, id: &str, state: &str, expires_at: i64) {
    seed_run_for_registry(database, 1, id, state, expires_at).await;
}

async fn seed_run_for_registry(
    database: &Database,
    registry_id: i64,
    id: &str,
    state: &str,
    expires_at: i64,
) {
    let digest = Sha256Digest::digest(b"reviewed").to_string();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_runs
               (id, registry_id, actor_id, plan_idempotency_key,
                apply_idempotency_key, state, captured_mutation_epoch,
                applied_mutation_epoch, policy_resource_version, policy_digest,
                root_set_digest, placement_inventory_digest, topology_digest,
                plan_digest, confirmation_hash, inventory_object_count,
                inventory_byte_size, reachable_object_count, planned_bytes,
                planned_objects, deleted_object_count, deleted_byte_size,
                placement_action_count, expires_at, created_at, applied_at,
                finished_at, last_error, resource_version)
             VALUES(?1, ?2, 'actor', ?1, ?3, ?4, 0, ?5, 0, ?6, ?6, ?6,
                    ?6, ?6, ?6, 0, 0, 0, 0, 0, 0, 0, 0, ?7, 1, ?8,
                    ?9, NULL, 1)",
            &vals![
                id,
                registry_id,
                (state == "applying").then_some("apply"),
                state,
                (state == "applying").then_some(0_i64),
                digest,
                expires_at,
                (state == "applying").then_some(2_i64),
                matches!(state, "complete" | "aborted" | "failed").then_some(2_i64)
            ],
        )
        .await
        .unwrap();
}

async fn seed_inventory_topology(database: &Database) -> (i64, crate::db::SurfacePlacementRecord) {
    let org_id = database.create_org("oci-gc", "OCI GC").await.unwrap();
    let owner = database.org_by_id(org_id).await.unwrap().unwrap();
    let binding_id = database
        .create_topology_binding(
            Some(org_id),
            "oci-gc-binding",
            &owner.stable_id,
            "primary",
            "r2",
            None,
            Some("oci-gc-test"),
            Some("objects"),
            Some("https"),
            Some("dns"),
            Some(b"storage.example.invalid"),
            Some(443),
            Some("auto"),
            Some("private"),
        )
        .await
        .unwrap();
    let credential = database
        .set_binding_credential_revision(
            binding_id,
            "write",
            "secret://oci-gc/write/v1",
            0,
            &"0".repeat(64),
            "test",
        )
        .await
        .unwrap();
    let credential = database
        .validate_binding_credential_revision(
            binding_id,
            "write",
            credential.generation,
            "valid",
            None,
            credential.head_resource_version,
        )
        .await
        .unwrap();
    let revision = database
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id,
            write_credential_generation: credential.generation,
            writes_supported: true,
            conditional_writes_supported: true,
            revision_fingerprint: "oci-gc-write-revision".to_string(),
            capability_fingerprint: "conditional-write-v1".to_string(),
        })
        .await
        .unwrap();
    database
        .observe_binding_write_revision(binding_id, revision.revision, "valid", None, None)
        .await
        .unwrap();
    let state = database
        .binding_write_state(binding_id)
        .await
        .unwrap()
        .unwrap();
    database
        .set_current_binding_write_revision(binding_id, revision.revision, state.resource_version)
        .await
        .unwrap();

    let registry_id = database
        .create_managed_registry(org_id, "", "oci-gc", "public", &[], false)
        .await
        .unwrap();
    let placement = database
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".to_string(),
            binding_id,
            prefix: "registry".to_string(),
            kind: "complete".to_string(),
            desired_state: "active".to_string(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: true,
        })
        .await
        .unwrap();
    let placement = database
        .observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();
    database
        .bind_surface_placement_write_capability(placement.id, revision.revision)
        .await
        .unwrap();
    (registry_id, placement)
}

async fn seal_inventory_for_digests(
    database: &Database,
    registry_id: i64,
    placement: &crate::db::SurfacePlacementRecord,
    digests: &[(Sha256Digest, u64)],
    clock: i64,
) {
    let binding = database
        .binding(placement.binding_id)
        .await
        .unwrap()
        .unwrap();
    let write_revision = database
        .binding_write_state(placement.binding_id)
        .await
        .unwrap()
        .unwrap()
        .current_write_revision
        .unwrap();
    let delete_credential = database
        .set_binding_credential_revision(
            placement.binding_id,
            "delete",
            "secret://oci-gc/delete/v1",
            0,
            &"7".repeat(64),
            "test",
        )
        .await
        .unwrap();
    let delete_credential = database
        .validate_binding_credential_revision(
            placement.binding_id,
            "delete",
            delete_credential.generation,
            "valid",
            None,
            delete_credential.head_resource_version,
        )
        .await
        .unwrap();
    database
        .record_oci_conditional_delete_capability(&RecordOciConditionalDeleteCapability {
            binding_id: placement.binding_id,
            binding_write_revision: write_revision,
            binding_resource_version: binding.resource_version,
            delete_credential_purpose: Some("delete".to_string()),
            delete_credential_generation: Some(delete_credential.generation),
            capability_fingerprint: "conditional-delete-helper".to_string(),
            state: "valid".to_string(),
            expected_resource_version: None,
            observed_at: clock,
        })
        .await
        .unwrap();
    reseal_inventory_for_digests(database, registry_id, placement, digests, clock).await;
}

async fn reseal_inventory_for_digests(
    database: &Database,
    registry_id: i64,
    placement: &crate::db::SurfacePlacementRecord,
    digests: &[(Sha256Digest, u64)],
    clock: i64,
) {
    let generation = database
        .begin_oci_provider_inventory(&BeginOciProviderInventory {
            registry_id,
            placement_id: placement.id,
            expected_placement_resource_version: placement.resource_version,
            expected_placement_observation_version: placement.observation_version.unwrap(),
            collector_id: "fixture-collector".to_string(),
            collector_claim_token: "fixture-claim".to_string(),
            collector_lease_seconds: 100,
            idempotency_key: format!("fixture-inventory-{clock}"),
            now: clock,
        })
        .await
        .unwrap();
    let mut entries = digests
        .iter()
        .map(|(digest, byte_size)| OciProviderInventoryEntryInput {
            provider_version: None,
            object_key: crate::db::oci_blob_object_key(*digest),
            object_digest: *digest,
            observed_hash: *digest,
            byte_size: *byte_size,
            strong_etag: format!("\"{}\"", digest.encoded()),
        })
        .collect::<Vec<_>>();
    entries.sort_by(|left, right| left.object_key.cmp(&right.object_key));
    database
        .append_oci_provider_inventory_page(&AppendOciProviderInventoryPage {
            generation_id: generation.id.clone(),
            collector_id: "fixture-collector".to_string(),
            collector_claim_token: "fixture-claim".to_string(),
            expected_checkpoint_ordinal: 0,
            expected_provider_cursor: None,
            next_provider_cursor: None,
            last_listed_key: entries.last().map(|entry| entry.object_key.clone()),
            entries,
            now: clock + 1,
            lease_seconds: 100,
        })
        .await
        .unwrap();
    database
        .complete_oci_provider_inventory(&CompleteOciProviderInventory {
            generation_id: generation.id,
            collector_id: "fixture-collector".to_string(),
            collector_claim_token: "fixture-claim".to_string(),
            expected_checkpoint_ordinal: 1,
            observed_at: clock + 1,
            now: clock + 2,
        })
        .await
        .unwrap();
}

async fn seal_empty_inventory(
    database: &Database,
    registry_id: i64,
    placement: &crate::db::SurfacePlacementRecord,
    key: &str,
    now: i64,
) -> super::OciProviderInventoryGenerationRecord {
    let generation = database
        .begin_oci_provider_inventory(&BeginOciProviderInventory {
            registry_id,
            placement_id: placement.id,
            expected_placement_resource_version: placement.resource_version,
            expected_placement_observation_version: placement.observation_version.unwrap(),
            collector_id: key.to_string(),
            collector_claim_token: format!("{key}-claim"),
            collector_lease_seconds: 100,
            idempotency_key: format!("{key}-inventory"),
            now,
        })
        .await
        .unwrap();
    database
        .append_oci_provider_inventory_page(&AppendOciProviderInventoryPage {
            generation_id: generation.id.clone(),
            collector_id: key.to_string(),
            collector_claim_token: format!("{key}-claim"),
            expected_checkpoint_ordinal: 0,
            expected_provider_cursor: None,
            next_provider_cursor: None,
            last_listed_key: None,
            entries: Vec::new(),
            now: now + 1,
            lease_seconds: 100,
        })
        .await
        .unwrap();
    database
        .complete_oci_provider_inventory(&CompleteOciProviderInventory {
            generation_id: generation.id,
            collector_id: key.to_string(),
            collector_claim_token: format!("{key}-claim"),
            expected_checkpoint_ordinal: 1,
            observed_at: now + 1,
            now: now + 2,
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn purge_requires_post_fence_empty_head_and_rejects_failed_newer_scan() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    let now = crate::db::unix_now();
    let delete_credential = database
        .set_binding_credential_revision(
            placement.binding_id,
            "delete",
            "secret://oci-gc/purge-delete/v1",
            0,
            &"8".repeat(64),
            "test",
        )
        .await
        .unwrap();
    let delete_credential = database
        .validate_binding_credential_revision(
            placement.binding_id,
            "delete",
            delete_credential.generation,
            "valid",
            None,
            delete_credential.head_resource_version,
        )
        .await
        .unwrap();
    let binding = database
        .binding(placement.binding_id)
        .await
        .unwrap()
        .unwrap();
    let write_revision = database
        .binding_write_state(placement.binding_id)
        .await
        .unwrap()
        .unwrap()
        .current_write_revision
        .unwrap();
    database
        .record_oci_conditional_delete_capability(&RecordOciConditionalDeleteCapability {
            binding_id: placement.binding_id,
            binding_write_revision: write_revision,
            binding_resource_version: binding.resource_version,
            delete_credential_purpose: Some("delete".to_string()),
            delete_credential_generation: Some(delete_credential.generation),
            capability_fingerprint: "purge-conditional-delete".to_string(),
            state: "valid".to_string(),
            expected_resource_version: None,
            observed_at: now,
        })
        .await
        .unwrap();
    let registry = database.registry_by_id(registry_id).await.unwrap().unwrap();
    let begin = PlanOciRegistryPurgeFence {
        registry_id,
        action: OciRegistryPurgeFenceAction::Begin,
        actor_id: "purge-operator".to_string(),
        idempotency_key: "review-purge-begin".to_string(),
        expected_resource_version: registry.resource_version,
        now,
    };
    let begin_plan = database
        .plan_oci_registry_purge_fence(&begin)
        .await
        .unwrap();
    assert_eq!(
        database
            .plan_oci_registry_purge_fence(&begin)
            .await
            .unwrap(),
        begin_plan,
        "lost Plan response must replay the exact reviewed identity"
    );
    assert!(
        database
            .oci_registry_purge_fence_plan_for_actor(&begin_plan.id, "other-actor")
            .await
            .unwrap()
            .is_none()
    );
    let begin_apply = ApplyOciRegistryPurgeFence {
        plan_id: begin_plan.id.clone(),
        actor_id: "purge-operator".to_string(),
        idempotency_key: "apply-purge-begin".to_string(),
        confirmation_hash: begin_plan.confirmation_hash,
        expected_resource_version: begin_plan.resource_version,
        now: now + 1,
    };
    let applied_begin = database
        .apply_oci_registry_purge_fence(&begin_apply)
        .await
        .unwrap();
    assert_eq!(
        database
            .apply_oci_registry_purge_fence(&begin_apply)
            .await
            .unwrap(),
        applied_begin,
        "lost Apply response must replay the exact fence transition"
    );
    let first_status = database
        .oci_registry_purge_fence_status_for_actor(&begin_plan.id, "purge-operator", now + 1)
        .await
        .unwrap()
        .unwrap();
    let first_fence = first_status.fence.unwrap();
    assert_eq!(first_fence.state, "collecting");

    let abort_plan = database
        .plan_oci_registry_purge_fence(&PlanOciRegistryPurgeFence {
            registry_id,
            action: OciRegistryPurgeFenceAction::Abort,
            actor_id: "purge-operator".to_string(),
            idempotency_key: "review-purge-abort".to_string(),
            expected_resource_version: first_fence.resource_version,
            now: now + 2,
        })
        .await
        .unwrap();
    database
        .apply_oci_registry_purge_fence(&ApplyOciRegistryPurgeFence {
            plan_id: abort_plan.id,
            actor_id: "purge-operator".to_string(),
            idempotency_key: "apply-purge-abort".to_string(),
            confirmation_hash: abort_plan.confirmation_hash,
            expected_resource_version: abort_plan.resource_version,
            now: now + 3,
        })
        .await
        .unwrap();
    assert_eq!(
        database
            .oci_registry_purge_fence(registry_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        "aborted"
    );

    let begin_again = database
        .plan_oci_registry_purge_fence(&PlanOciRegistryPurgeFence {
            idempotency_key: "review-purge-begin-again".to_string(),
            now: now + 4,
            ..begin
        })
        .await
        .unwrap();
    database
        .apply_oci_registry_purge_fence(&ApplyOciRegistryPurgeFence {
            plan_id: begin_again.id,
            actor_id: "purge-operator".to_string(),
            idempotency_key: "apply-purge-begin-again".to_string(),
            confirmation_hash: begin_again.confirmation_hash,
            expected_resource_version: begin_again.resource_version,
            now: now + 5,
        })
        .await
        .unwrap();
    assert!(
        database
            .ensure_oci_repository(
                registry_id,
                &RepositoryName::parse("blocked-by-purge").unwrap(),
                now + 6,
            )
            .await
            .is_err()
    );

    let untracked = Sha256Digest::digest(b"out-of-band-provider-key");
    let nonempty = database
        .begin_oci_provider_inventory(&BeginOciProviderInventory {
            registry_id,
            placement_id: placement.id,
            expected_placement_resource_version: placement.resource_version,
            expected_placement_observation_version: placement.observation_version.unwrap(),
            collector_id: "purge-nonempty".to_string(),
            collector_claim_token: "purge-nonempty-claim".to_string(),
            collector_lease_seconds: 100,
            idempotency_key: "purge-nonempty-scan".to_string(),
            now: now + 7,
        })
        .await
        .unwrap();
    database
        .append_oci_provider_inventory_page(&AppendOciProviderInventoryPage {
            generation_id: nonempty.id.clone(),
            collector_id: "purge-nonempty".to_string(),
            collector_claim_token: "purge-nonempty-claim".to_string(),
            expected_checkpoint_ordinal: 0,
            expected_provider_cursor: None,
            next_provider_cursor: None,
            last_listed_key: Some(crate::db::oci_blob_object_key(untracked)),
            entries: vec![OciProviderInventoryEntryInput {
                provider_version: None,
                object_key: crate::db::oci_blob_object_key(untracked),
                object_digest: untracked,
                observed_hash: untracked,
                byte_size: 21,
                strong_etag: "\"out-of-band\"".to_string(),
            }],
            now: now + 8,
            lease_seconds: 100,
        })
        .await
        .unwrap();
    database
        .complete_oci_provider_inventory(&CompleteOciProviderInventory {
            generation_id: nonempty.id.clone(),
            collector_id: "purge-nonempty".to_string(),
            collector_claim_token: "purge-nonempty-claim".to_string(),
            expected_checkpoint_ordinal: 1,
            observed_at: now + 8,
            now: now + 9,
        })
        .await
        .unwrap();
    assert_eq!(
        database
            .oci_registry_purge_blockers(registry_id, now + 9)
            .await
            .unwrap()
            .untracked_provider_objects,
        1
    );
    assert!(
        database
            .delete_registry_at_version(
                registry_id,
                registry.resource_version,
                "purge-too-early",
                "user",
                None,
                "purge-operator",
            )
            .await
            .is_err()
    );

    let page = database
        .list_untracked_oci_provider_inventory(registry_id, None, 100)
        .await
        .unwrap();
    let reviewed = page.items.first().unwrap();
    // Under a collecting purge fence, even Delete untracked repairs are refused (OCI-20).
    assert!(
        database
            .plan_oci_untracked_repair(&PlanOciUntrackedRepair {
                registry_id,
                placement_id: reviewed.placement_id,
                inventory_generation_id: reviewed.inventory_generation_id.clone(),
                object_key: reviewed.object_key.clone(),
                repair_kind: OciUntrackedRepairKind::Delete,
                adopt_media_type: None,
                actor_id: "purge-operator".to_string(),
                idempotency_key: "review-purge-untracked-blocked".to_string(),
                expected_mutation_epoch: page.captured_mutation_epoch,
                now: now + 10,
            })
            .await
            .is_err()
    );
    // Abort the purge fence before running untracked Delete repair, then re-acquire it.
    let active_fence = database
        .oci_registry_purge_fence(registry_id)
        .await
        .unwrap()
        .unwrap();
    let abort_for_repair = database
        .plan_oci_registry_purge_fence(&PlanOciRegistryPurgeFence {
            registry_id,
            action: OciRegistryPurgeFenceAction::Abort,
            actor_id: "purge-operator".to_string(),
            idempotency_key: "review-purge-abort-for-repair".to_string(),
            expected_resource_version: active_fence.resource_version,
            now: now + 10,
        })
        .await
        .unwrap();
    database
        .apply_oci_registry_purge_fence(&ApplyOciRegistryPurgeFence {
            plan_id: abort_for_repair.id,
            actor_id: "purge-operator".to_string(),
            idempotency_key: "apply-purge-abort-for-repair".to_string(),
            confirmation_hash: abort_for_repair.confirmation_hash,
            expected_resource_version: abort_for_repair.resource_version,
            now: now + 10,
        })
        .await
        .unwrap();
    let repair = database
        .plan_oci_untracked_repair(&PlanOciUntrackedRepair {
            registry_id,
            placement_id: reviewed.placement_id,
            inventory_generation_id: reviewed.inventory_generation_id.clone(),
            object_key: reviewed.object_key.clone(),
            repair_kind: OciUntrackedRepairKind::Delete,
            adopt_media_type: None,
            actor_id: "purge-operator".to_string(),
            idempotency_key: "review-purge-untracked".to_string(),
            expected_mutation_epoch: page.captured_mutation_epoch,
            now: now + 10,
        })
        .await
        .unwrap();
    let repair = database
        .apply_oci_untracked_repair(&ApplyOciUntrackedRepair {
            plan_id: repair.id,
            actor_id: "purge-operator".to_string(),
            idempotency_key: "apply-purge-untracked".to_string(),
            confirmation_hash: repair.confirmation_hash,
            expected_resource_version: repair.resource_version,
            now: now + 11,
        })
        .await
        .unwrap();
    let claim = database
        .claim_oci_untracked_repair("purge-repair-worker", "purge-repair-claim", now + 12, 100)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claim.repair.id, repair.id);
    database
        .record_oci_untracked_repair_success(&RecordOciUntrackedRepairSuccess {
            plan_id: repair.id,
            claim_token: "purge-repair-claim".to_string(),
            response_idempotency_key: "purge-repair-response".to_string(),
            outcome: OciGcDeleteOutcome::Deleted,
            conditional_etag: Some("\"out-of-band\"".to_string()),
            provider_request_id: Some("provider-delete-request".to_string()),
            confirmed_at: now + 13,
        })
        .await
        .unwrap();
    let reacquire_plan = database
        .plan_oci_registry_purge_fence(&PlanOciRegistryPurgeFence {
            registry_id,
            action: OciRegistryPurgeFenceAction::Begin,
            actor_id: "purge-operator".to_string(),
            idempotency_key: "review-purge-begin-after-repair".to_string(),
            expected_resource_version: registry.resource_version,
            now: now + 13,
        })
        .await
        .unwrap();
    database
        .apply_oci_registry_purge_fence(&ApplyOciRegistryPurgeFence {
            plan_id: reacquire_plan.id,
            actor_id: "purge-operator".to_string(),
            idempotency_key: "apply-purge-begin-after-repair".to_string(),
            confirmation_hash: reacquire_plan.confirmation_hash,
            expected_resource_version: reacquire_plan.resource_version,
            now: now + 13,
        })
        .await
        .unwrap();
    assert!(
        database
            .oci_registry_purge_blockers(registry_id, now + 13)
            .await
            .unwrap()
            .stale_or_missing_inventories
            > 0
    );
    seal_empty_inventory(
        &database,
        registry_id,
        &placement,
        "purge-empty-1",
        now + 14,
    )
    .await;
    assert_eq!(
        database
            .oci_registry_purge_blockers(registry_id, now + 16)
            .await
            .unwrap()
            .stale_or_missing_inventories,
        0
    );

    let failed = database
        .begin_oci_provider_inventory(&BeginOciProviderInventory {
            registry_id,
            placement_id: placement.id,
            expected_placement_resource_version: placement.resource_version,
            expected_placement_observation_version: placement.observation_version.unwrap(),
            collector_id: "purge-failed".to_string(),
            collector_claim_token: "purge-failed-claim".to_string(),
            collector_lease_seconds: 100,
            idempotency_key: "purge-failed-scan".to_string(),
            now: now + 17,
        })
        .await
        .unwrap();
    database
        .fail_oci_provider_inventory(
            &failed.id,
            "purge-failed",
            "purge-failed-claim",
            failed.resource_version,
            "provider enumeration failed",
            now + 18,
        )
        .await
        .unwrap();
    assert!(
        database
            .oci_registry_purge_blockers(registry_id, now + 18)
            .await
            .unwrap()
            .stale_or_missing_inventories
            > 0
    );
    seal_empty_inventory(
        &database,
        registry_id,
        &placement,
        "purge-empty-2",
        now + 19,
    )
    .await;
    assert!(
        !database
            .oci_registry_purge_blockers(registry_id, now + 21)
            .await
            .unwrap()
            .any()
    );
    assert!(
        database
            .delete_registry_at_version(
                registry_id,
                registry.resource_version,
                "purge-complete",
                "user",
                None,
                "purge-operator",
            )
            .await
            .unwrap()
    );
    assert!(
        database
            .registry_by_id(registry_id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn clean_registry_lists_empty_untracked_inventory_at_epoch_zero() {
    let database = Database::open_in_memory().await.unwrap();
    let org_id = database
        .create_org("empty-untracked", "Empty")
        .await
        .unwrap();
    let registry_id = database
        .create_managed_registry(org_id, "", "empty-untracked", "public", &[], false)
        .await
        .unwrap();

    assert!(
        database
            .backend
            .query_opt(
                "SELECT 1 FROM oci_registry_state WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await
            .unwrap()
            .is_none()
    );
    let page = database
        .list_untracked_oci_provider_inventory(registry_id, None, 100)
        .await
        .unwrap();
    assert!(page.items.is_empty());
    assert!(page.next_cursor.is_none());
    assert_eq!(page.captured_mutation_epoch, 0);
}

#[tokio::test]
async fn bounded_candidate_frontier_and_expired_history_compaction_make_progress() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    let repository = database
        .ensure_oci_repository(
            registry_id,
            &RepositoryName::parse("bounded-frontier").unwrap(),
            1,
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_retention_policies
               (registry_id, untagged_grace_seconds, tag_history_limit,
                deleted_tag_history_seconds, recent_manual_tag_revisions,
                retain_referrers, resource_version, updated_at)
             VALUES(?1, 0, 0, 0, 0, 0, 1, 1)",
            &vals![registry_id],
        )
        .await
        .unwrap();

    let mut digests = Vec::new();
    for ordinal in 0_i64..101 {
        let digest = Sha256Digest::digest(format!("frontier-object-{ordinal:03}").as_bytes());
        let object_id = 10_000 + ordinal;
        database
            .backend
            .execute(
                "INSERT INTO surface_objects
                   (id, registry_id, object_key, object_kind, partition_key,
                    content_hash, size, lifecycle_state, created_at, updated_at,
                    resource_version)
                 VALUES(?1, ?2, ?3, 'immutable', zeroblob(32), ?4, 1,
                        'active', 1, 1, 1)",
                &vals![
                    object_id,
                    registry_id,
                    crate::db::oci_blob_object_key(digest),
                    digest.encoded()
                ],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_blobs
                   (registry_id, digest, byte_size, media_type, surface_object_id,
                    quota_bytes, lifecycle_state, created_at, updated_at,
                    unreferenced_since)
                 VALUES(?1, ?2, 1, 'application/octet-stream', ?3, 1,
                        'active', 1, 1, 1)",
                &vals![registry_id, digest.to_string(), object_id],
            )
            .await
            .unwrap();
        digests.push((digest, 1_u64));
    }
    database
        .backend
        .execute(
            "WITH RECURSIVE sequence(value) AS (
               SELECT 1 UNION ALL SELECT value + 1 FROM sequence WHERE value < 2501
             )
             INSERT INTO oci_tag_history
               (id, repository_id, registry_id, name, prior_digest, next_digest,
                source_kind, actor_id, changed_at)
             SELECT printf('expired-history-%04d', value), ?1, ?2, 'old', ?3,
                    NULL, 'release', 'fixture', 1
             FROM sequence",
            &vals![repository.id, registry_id, digests[0].0.to_string()],
        )
        .await
        .unwrap();
    seal_inventory_for_digests(&database, registry_id, &placement, &digests, 9_999_990).await;

    let first = database
        .plan_oci_gc(&PlanOciGc {
            registry_id,
            actor_id: "frontier-operator".to_string(),
            idempotency_key: "frontier-first".to_string(),
            expected_resource_version: 1,
            now: 10_000_000,
            retire_registry: false,
        })
        .await
        .unwrap();
    assert_eq!(
        (
            first.state.as_str(),
            first.planned_objects,
            first.placement_action_count
        ),
        ("planned", 100, 100),
        "one synchronous plan must persist a bounded reverse-topological frontier"
    );
    let selected = database
        .backend
        .query(
            "SELECT digest, surface_object_id FROM oci_gc_candidates
             WHERE run_id = ?1 ORDER BY digest",
            &vals![first.id],
        )
        .await
        .unwrap();
    assert_eq!(selected.len(), 100);
    for row in &selected {
        let digest: String = row.get(0).unwrap();
        let surface_object_id: i64 = row.get(1).unwrap();
        database
            .backend
            .execute(
                "DELETE FROM oci_blobs WHERE registry_id = ?1 AND digest = ?2",
                &vals![registry_id, digest],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "DELETE FROM surface_objects WHERE id = ?1 AND registry_id = ?2",
                &vals![surface_object_id, registry_id],
            )
            .await
            .unwrap();
    }

    let second = database
        .plan_oci_gc(&PlanOciGc {
            registry_id,
            actor_id: "frontier-operator".to_string(),
            idempotency_key: "frontier-second".to_string(),
            expected_resource_version: 1,
            now: 10_000_001,
            retire_registry: false,
        })
        .await
        .unwrap();
    assert_eq!(
        (
            second.state.as_str(),
            second.planned_objects,
            second.placement_action_count
        ),
        ("planned", 1, 1),
        "later reviewed generations must advance beyond the first bounded frontier"
    );
}

#[tokio::test]
async fn grace_root_protects_forward_closure_and_apply_rejects_new_survivor_edge() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    let repository = RepositoryName::parse("grace").unwrap();
    let repository = database
        .ensure_oci_repository(registry_id, &repository, 10)
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_retention_policies
               (registry_id, untagged_grace_seconds, tag_history_limit,
                deleted_tag_history_seconds, recent_manual_tag_revisions,
                retain_referrers, resource_version, updated_at)
             VALUES(?1, 100, 0, 0, 0, 0, 1, 10)",
            &vals![registry_id],
        )
        .await
        .unwrap();
    let grace_manifest = Sha256Digest::digest(b"grace-manifest");
    let old_manifest = Sha256Digest::digest(b"old-manifest");
    let config = Sha256Digest::digest(b"grace-config");
    let shared_layer = Sha256Digest::digest(b"shared-layer");
    let unrelated = Sha256Digest::digest(b"unrelated");
    let objects = [
        (401_i64, grace_manifest, 11_u64, 950_i64),
        (402, old_manifest, 12, 1),
        (403, config, 13, 1),
        (404, shared_layer, 14, 1),
        (405, unrelated, 15, 1),
    ];
    for (id, digest, size, unreferenced_since) in objects {
        database
            .backend
            .execute(
                "INSERT INTO surface_objects
                   (id, registry_id, object_key, object_kind, partition_key,
                    content_hash, size, lifecycle_state, created_at, updated_at,
                    resource_version)
                 VALUES(?1, ?2, ?3, 'immutable', zeroblob(32), ?4, ?5,
                        'active', 1, 1, 1)",
                &vals![
                    id,
                    registry_id,
                    crate::db::oci_blob_object_key(digest),
                    digest.encoded(),
                    i64::try_from(size).unwrap()
                ],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_blobs
                   (registry_id, digest, byte_size, media_type, surface_object_id,
                    quota_bytes, lifecycle_state, created_at, updated_at,
                    unreferenced_since)
                 VALUES(?1, ?2, ?3, 'application/octet-stream', ?4, ?3,
                        'active', 1, 1, ?5)",
                &vals![
                    registry_id,
                    digest.to_string(),
                    i64::try_from(size).unwrap(),
                    id,
                    unreferenced_since
                ],
            )
            .await
            .unwrap();
    }
    for (digest, size, descriptor_count) in [(grace_manifest, 11_i64, 2_i64), (old_manifest, 12, 1)]
    {
        database
            .backend
            .execute(
                "INSERT INTO oci_repository_objects
                   (repository_id, registry_id, digest, object_kind, media_type, linked_at)
                 VALUES(?1, ?2, ?3, 'manifest', 'application/test.manifest', 1)",
                &vals![repository.id, registry_id, digest.to_string()],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_manifests
                   (registry_id, digest, media_type, byte_size, schema_version,
                    artifact_type, annotations_json, descriptor_count, created_at)
                 VALUES(?1, ?2, 'application/test.manifest', ?3, 2,
                        'application/test.artifact', '{}', ?4, 1)",
                &vals![registry_id, digest.to_string(), size, descriptor_count],
            )
            .await
            .unwrap();
    }
    for (manifest, role, ordinal, target, size) in [
        (grace_manifest, "config", 0_i64, config, 13_i64),
        (grace_manifest, "layer", 0, shared_layer, 14),
        (old_manifest, "layer", 0, shared_layer, 14),
    ] {
        database
            .backend
            .execute(
                "INSERT INTO oci_descriptor_edges
                   (registry_id, manifest_digest, edge_role, ordinal,
                    target_digest, media_type, byte_size, annotations_json)
                 VALUES(?1, ?2, ?3, ?4, ?5, 'application/octet-stream', ?6, '{}')",
                &vals![
                    registry_id,
                    manifest.to_string(),
                    role,
                    ordinal,
                    target.to_string(),
                    size
                ],
            )
            .await
            .unwrap();
    }
    database
        .backend
        .execute(
            "UPDATE oci_registry_state SET charged_bytes = 65, charged_objects = 5
             WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap();
    seal_inventory_for_digests(
        &database,
        registry_id,
        &placement,
        &objects.map(|(_, digest, size, _)| (digest, size)),
        990,
    )
    .await;

    let plan = database
        .plan_oci_gc(&PlanOciGc {
            registry_id,
            actor_id: "grace-operator".to_string(),
            idempotency_key: "grace-plan".to_string(),
            expected_resource_version: 1,
            now: 1_000,
            retire_registry: false,
        })
        .await
        .unwrap();
    let candidates = database
        .list_oci_gc_candidates(&plan.id, 100, None)
        .await
        .unwrap();
    let candidate_digests = candidates
        .items
        .iter()
        .map(|candidate| candidate.digest)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(candidate_digests.len(), 2);
    assert!(candidate_digests.contains(&old_manifest));
    assert!(candidate_digests.contains(&unrelated));
    assert!(!candidate_digests.contains(&config));
    assert!(!candidate_digests.contains(&shared_layer));

    database
        .backend
        .execute(
            "UPDATE oci_manifests SET descriptor_count = descriptor_count + 1
             WHERE registry_id = ?1 AND digest = ?2",
            &vals![registry_id, grace_manifest.to_string()],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_descriptor_edges
               (registry_id, manifest_digest, edge_role, ordinal,
                target_digest, media_type, byte_size, annotations_json)
             VALUES(?1, ?2, 'payload', 0, ?3,
                    'application/octet-stream', 15, '{}')",
            &vals![
                registry_id,
                grace_manifest.to_string(),
                unrelated.to_string()
            ],
        )
        .await
        .unwrap();
    assert!(
        database
            .apply_oci_gc(&ApplyOciGc {
                generation_id: plan.id,
                actor_id: "grace-operator".to_string(),
                idempotency_key: "grace-apply".to_string(),
                confirmation_hash: plan.confirmation_hash,
                now: 1_001,
            })
            .await
            .is_err()
    );
    assert_eq!(
        database
            .backend
            .query_opt(
                "SELECT lifecycle_state FROM oci_blobs
                 WHERE registry_id = ?1 AND digest = ?2",
                &vals![registry_id, unrelated.to_string()],
            )
            .await
            .unwrap()
            .unwrap()
            .get::<String>(0)
            .unwrap(),
        "active"
    );
}

#[tokio::test]
async fn fresh_untag_and_retained_unlinked_history_protect_manifest_closure() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    let repository_name = RepositoryName::parse("history-grace").unwrap();
    let repository = database
        .ensure_oci_repository(registry_id, &repository_name, 10)
        .await
        .unwrap();
    let manifest = Sha256Digest::digest(b"history-manifest");
    let payload = Sha256Digest::digest(b"history-payload");
    for (id, digest, size, unreferenced_since) in [
        (451_i64, manifest, 17_i64, None),
        (452, payload, 19, Some(1_i64)),
    ] {
        database
            .backend
            .execute(
                "INSERT INTO surface_objects
                   (id, registry_id, object_key, object_kind, partition_key,
                    content_hash, size, lifecycle_state, created_at, updated_at,
                    resource_version)
                 VALUES(?1, ?2, ?3, 'immutable', zeroblob(32), ?4, ?5,
                        'active', 1, 1, 1)",
                &vals![
                    id,
                    registry_id,
                    crate::db::oci_blob_object_key(digest),
                    digest.encoded(),
                    size
                ],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_blobs
                   (registry_id, digest, byte_size, media_type, surface_object_id,
                    quota_bytes, lifecycle_state, created_at, updated_at,
                    unreferenced_since)
                 VALUES(?1, ?2, ?3, 'application/octet-stream', ?4, ?3,
                        'active', 1, 1, ?5)",
                &vals![
                    registry_id,
                    digest.to_string(),
                    size,
                    id,
                    unreferenced_since
                ],
            )
            .await
            .unwrap();
    }
    database
        .backend
        .execute(
            "INSERT INTO oci_repository_objects
               (repository_id, registry_id, digest, object_kind, media_type, linked_at)
             VALUES(?1, ?2, ?3, 'manifest', 'application/test.manifest', 1)",
            &vals![repository.id, registry_id, manifest.to_string()],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_manifests
               (registry_id, digest, media_type, byte_size, schema_version,
                artifact_type, annotations_json, descriptor_count, created_at)
             VALUES(?1, ?2, 'application/test.manifest', 17, 2,
                    'application/test.artifact', '{}', 1, 1)",
            &vals![registry_id, manifest.to_string()],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_descriptor_edges
               (registry_id, manifest_digest, edge_role, ordinal,
                target_digest, media_type, byte_size, annotations_json)
             VALUES(?1, ?2, 'payload', 0, ?3,
                    'application/octet-stream', 19, '{}')",
            &vals![registry_id, manifest.to_string(), payload.to_string()],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_tags
               (repository_id, registry_id, name, digest, source_kind,
                resource_version, updated_at, created_at)
             VALUES(?1, ?2, 'latest', ?3, 'manual', 1, 10, 10)",
            &vals![repository.id, registry_id, manifest.to_string()],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_retention_policies
               (registry_id, untagged_grace_seconds, tag_history_limit,
                deleted_tag_history_seconds, recent_manual_tag_revisions,
                retain_referrers, resource_version, updated_at)
             VALUES(?1, 10, 0, 100, 0, 0, 1, 10)",
            &vals![registry_id],
        )
        .await
        .unwrap();
    database
        .delete_oci_manual_tag(
            repository.id,
            &Tag::parse("latest").unwrap(),
            1,
            "operator",
            100,
        )
        .await
        .unwrap();
    database
        .delete_oci_repository_manifest(repository.id, manifest, 101)
        .await
        .unwrap();
    assert_eq!(
        database
            .backend
            .query_opt(
                "SELECT unreferenced_since FROM oci_blobs
                 WHERE registry_id = ?1 AND digest = ?2",
                &vals![registry_id, manifest.to_string()],
            )
            .await
            .unwrap()
            .unwrap()
            .get::<Option<i64>>(0)
            .unwrap(),
        Some(100)
    );
    database
        .backend
        .execute(
            "UPDATE oci_registry_state SET charged_bytes = 36, charged_objects = 2
             WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap();
    seal_inventory_for_digests(
        &database,
        registry_id,
        &placement,
        &[(manifest, 17), (payload, 19)],
        102,
    )
    .await;
    let retained = database
        .plan_oci_gc(&PlanOciGc {
            registry_id,
            actor_id: "operator".to_string(),
            idempotency_key: "history-retained".to_string(),
            expected_resource_version: 1,
            now: 105,
            retire_registry: false,
        })
        .await
        .unwrap();
    assert_eq!(retained.planned_objects, 0);

    database
        .backend
        .execute(
            "UPDATE oci_retention_policies
             SET deleted_tag_history_seconds = 0, resource_version = 2, updated_at = 106
             WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap();
    let grace = database
        .plan_oci_gc(&PlanOciGc {
            registry_id,
            actor_id: "operator".to_string(),
            idempotency_key: "history-expired-still-grace".to_string(),
            expected_resource_version: 2,
            now: 109,
            retire_registry: false,
        })
        .await
        .unwrap();
    assert_eq!(grace.planned_objects, 0);
    let eligible = database
        .plan_oci_gc(&PlanOciGc {
            registry_id,
            actor_id: "operator".to_string(),
            idempotency_key: "history-expired-after-grace".to_string(),
            expected_resource_version: 2,
            now: 112,
            retire_registry: false,
        })
        .await
        .unwrap();
    assert_eq!((eligible.planned_objects, eligible.planned_bytes), (1, 17));
    assert_eq!(
        database
            .list_oci_gc_candidates(&eligible.id, 100, None)
            .await
            .unwrap()
            .items
            .iter()
            .map(|candidate| candidate.digest)
            .collect::<Vec<_>>(),
        vec![manifest],
        "the active manifest edge must protect its payload until the source is retired"
    );
    database
        .backend
        .execute(
            "DELETE FROM oci_blobs WHERE registry_id = ?1 AND digest = ?2",
            &vals![registry_id, manifest.to_string()],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "DELETE FROM surface_objects WHERE id = 451 AND registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap();
    let payload_frontier = database
        .plan_oci_gc(&PlanOciGc {
            registry_id,
            actor_id: "operator".to_string(),
            idempotency_key: "history-expired-payload-frontier".to_string(),
            expected_resource_version: 2,
            now: 113,
            retire_registry: false,
        })
        .await
        .unwrap();
    assert_eq!(
        (
            payload_frontier.planned_objects,
            payload_frontier.planned_bytes
        ),
        (1, 19)
    );
}

#[tokio::test]
async fn gc_lock_fences_every_upload_phase_and_publication_add_commit() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    let repository_name = RepositoryName::parse("producer-races").unwrap();
    let repository = database
        .ensure_oci_repository(registry_id, &repository_name, 10)
        .await
        .unwrap();
    seed_run_for_registry(&database, registry_id, "producer-fence", "applying", 10_000).await;

    let bytes = b"x";
    let digest = Sha256Digest::digest(bytes);
    let upload = database
        .begin_oci_upload(&BeginOciUpload {
            registry_id,
            repository_id: repository.id,
            publication_id: None,
            writer_id: "upload-writer".to_string(),
            token_id: "upload-token".to_string(),
            idempotency_key: "upload-before-lock".to_string(),
            expected_digest: Some(digest),
            expected_size: Some(1),
            maximum_size: 1,
            now: 20,
            expires_at: 500,
        })
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_registry_locks(registry_id, run_id, acquired_at)
             VALUES(?1, 'producer-fence', 21)",
            &vals![registry_id],
        )
        .await
        .unwrap();
    assert!(
        database
            .begin_oci_upload(&BeginOciUpload {
                idempotency_key: "begin-during-gc".to_string(),
                now: 21,
                expires_at: 501,
                ..BeginOciUpload {
                    registry_id,
                    repository_id: repository.id,
                    publication_id: None,
                    writer_id: "upload-writer".to_string(),
                    token_id: "upload-token".to_string(),
                    idempotency_key: String::new(),
                    expected_digest: Some(digest),
                    expected_size: Some(1),
                    maximum_size: 1,
                    now: 0,
                    expires_at: 0,
                }
            })
            .await
            .is_err()
    );
    let mut sha = OciSha256State::initial();
    sha.update(bytes).unwrap();
    let append = AppendOciUploadChunk {
        upload_id: upload.id.clone(),
        writer_id: "upload-writer".to_string(),
        token_id: "upload-token".to_string(),
        expected_resource_version: upload.resource_version,
        staging_placement_id: placement.id,
        staging_placement_resource_version: placement.resource_version,
        staging_binding_id: placement.binding_id,
        staging_binding_write_revision: database
            .binding_write_state(placement.binding_id)
            .await
            .unwrap()
            .unwrap()
            .current_write_revision
            .unwrap(),
        chunk: OciUploadChunkRecord {
            ordinal: 0,
            byte_offset: 0,
            byte_size: 1,
            digest,
            staging_object_key: "oci/staging/upload/chunk-0".to_string(),
            created_at: 21,
        },
        next_sha256: sha.clone(),
        now: 21,
    };
    assert!(database.append_oci_upload_chunk(&append).await.is_err());
    assert!(database
        .record_oci_uploaded_object(registry_id, placement.id, digest, 1, "\"upload-etag\"", 21,)
        .await
        .is_err());
    database
        .backend
        .execute(
            "DELETE FROM oci_gc_registry_locks WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap();
    let upload = database.append_oci_upload_chunk(&append).await.unwrap();
    let claim = ClaimOciUpload {
        upload_id: upload.id.clone(),
        writer_id: "upload-writer".to_string(),
        token_id: "upload-token".to_string(),
        expected_resource_version: upload.resource_version,
        materialization_placement_id: placement.id,
        materialization_placement_resource_version: placement.resource_version,
        materialization_binding_id: placement.binding_id,
        materialization_binding_write_revision: append.staging_binding_write_revision,
        digest,
        now: 22,
        lease_expires_at: 500,
    };
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_registry_locks(registry_id, run_id, acquired_at)
             VALUES(?1, 'producer-fence', 22)",
            &vals![registry_id],
        )
        .await
        .unwrap();
    assert!(database.claim_oci_upload(&claim).await.is_err());
    database
        .backend
        .execute(
            "DELETE FROM oci_gc_registry_locks WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap();
    assert_eq!(
        database.claim_oci_upload(&claim).await.unwrap(),
        OciBlobClaimOutcome::Claimed
    );
    let completing = database
        .oci_upload(&upload.id, "upload-writer", "upload-token", 23)
        .await
        .unwrap()
        .unwrap();
    let evidence = database
        .record_oci_uploaded_object(registry_id, placement.id, digest, 1, "\"upload-etag\"", 23)
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_registry_locks(registry_id, run_id, acquired_at)
             VALUES(?1, 'producer-fence', 24)",
            &vals![registry_id],
        )
        .await
        .unwrap();
    assert!(
        database
            .complete_oci_upload(&CompleteOciUpload {
                upload_id: upload.id,
                writer_id: "upload-writer".to_string(),
                token_id: "upload-token".to_string(),
                expected_resource_version: completing.resource_version,
                digest,
                byte_size: 1,
                surface_object_id: evidence.surface_object_id,
                placement_id: placement.id,
                now: 24,
            })
            .await
            .is_err()
    );

    let layer = descriptor(MediaType::OciLayerGzip, b"publication-layer");
    let config = descriptor(MediaType::OciImageConfig, b"{}");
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
    let manifest_descriptor = descriptor(MediaType::OciImageManifest, &manifest_bytes);
    let objects = vec![
        OciCatalogObject {
            descriptor: manifest_descriptor.clone(),
            projection: Some(OciCatalogProjection::Manifest {
                document: manifest.clone(),
                platform: None,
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
    ];
    let catalog_digest =
        oci_catalog_declaration_digest(manifest_descriptor.digest, &objects).unwrap();
    let write_revision = database
        .binding_write_state(placement.binding_id)
        .await
        .unwrap()
        .unwrap()
        .current_write_revision
        .unwrap();
    let revision = database
        .binding_write_revision(placement.binding_id, write_revision)
        .await
        .unwrap()
        .unwrap();
    let required = OciPublicationRequiredPlacement {
        placement_id: placement.id,
        placement_resource_version: placement.resource_version,
        placement_write_spec_version: placement.write_spec_version,
        placement_observation_version: placement.observation_version.unwrap(),
        binding_id: placement.binding_id,
        binding_write_revision: write_revision,
        revision_fingerprint: revision.revision_fingerprint,
        capability_fingerprint: revision.capability_fingerprint,
    };
    assert!(
        database
            .begin_oci_publication(&BeginOciPublication {
                registry_id,
                repository_id: repository.id,
                writer_id: "publication-writer".to_string(),
                token_id: "publication-token".to_string(),
                target_tag: None,
                expected_tag_version: None,
                expected_tag_digest: None,
                root_digest: manifest_descriptor.digest,
                catalog_digest,
                release_tag: None,
                sidecar_sha256_hex: None,
                required_placements: vec![required.clone()],
                source_kind: "manual".to_string(),
                idempotency_key: "publication-during-gc".to_string(),
                now: 25,
                expires_at: 500,
            })
            .await
            .is_err()
    );
    database
        .backend
        .execute(
            "DELETE FROM oci_gc_registry_locks WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap();
    let mut publication = database
        .begin_oci_publication(&BeginOciPublication {
            registry_id,
            repository_id: repository.id,
            writer_id: "publication-writer".to_string(),
            token_id: "publication-token".to_string(),
            target_tag: None,
            expected_tag_version: None,
            expected_tag_digest: None,
            root_digest: manifest_descriptor.digest,
            catalog_digest,
            release_tag: None,
            sidecar_sha256_hex: None,
            required_placements: vec![required],
            source_kind: "manual".to_string(),
            idempotency_key: "publication-before-gc".to_string(),
            now: 26,
            expires_at: 500,
        })
        .await
        .unwrap();
    let mut frozen = Vec::new();
    for object in &objects {
        let observed = database
            .record_oci_uploaded_object(
                registry_id,
                placement.id,
                object.descriptor.digest,
                object.descriptor.size,
                &format!("\"{}\"", object.descriptor.digest.encoded()),
                27,
            )
            .await
            .unwrap();
        frozen.push((object.clone(), observed));
    }
    let first = &frozen[0];
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_registry_locks(registry_id, run_id, acquired_at)
             VALUES(?1, 'producer-fence', 28)",
            &vals![registry_id],
        )
        .await
        .unwrap();
    assert!(
        database
            .add_oci_publication_object(
                &AddOciPublicationObject {
                    publication_id: publication.id.clone(),
                    writer_id: "publication-writer".to_string(),
                    token_id: "publication-token".to_string(),
                    expected_resource_version: publication.resource_version,
                    descriptor: first.0.descriptor.clone(),
                    object_kind: "manifest".to_string(),
                    object_key: crate::db::oci_blob_object_key(first.0.descriptor.digest),
                    projection_json: Some(
                        serde_json::to_string(&serde_json::json!({
                            "document": manifest,
                            "platform": null
                        }))
                        .unwrap(),
                    ),
                    surface_object_id: first.1.surface_object_id,
                    placement_id: placement.id,
                    object_resource_version: first.1.object_resource_version,
                    placement_resource_version: first.1.placement_resource_version,
                    placement_observation_version: first.1.placement_observation_version,
                    observed_inventory_generation: first.1.observed_inventory_generation,
                    observed_etag: first.1.observed_etag.clone(),
                    observed_at: first.1.observed_at,
                },
                28
            )
            .await
            .is_err()
    );
    database
        .backend
        .execute(
            "DELETE FROM oci_gc_registry_locks WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap();
    for (object, observed) in frozen {
        let is_manifest = object.descriptor.media_type == MediaType::OciImageManifest;
        let object_digest = object.descriptor.digest;
        publication = database
            .add_oci_publication_object(
                &AddOciPublicationObject {
                    publication_id: publication.id.clone(),
                    writer_id: "publication-writer".to_string(),
                    token_id: "publication-token".to_string(),
                    expected_resource_version: publication.resource_version,
                    descriptor: object.descriptor,
                    object_kind: if is_manifest { "manifest" } else { "blob" }.to_string(),
                    object_key: crate::db::oci_blob_object_key(object_digest),
                    projection_json: is_manifest.then(|| {
                        serde_json::to_string(&serde_json::json!({
                            "document": manifest,
                            "platform": null
                        }))
                        .unwrap()
                    }),
                    surface_object_id: observed.surface_object_id,
                    placement_id: placement.id,
                    object_resource_version: observed.object_resource_version,
                    placement_resource_version: observed.placement_resource_version,
                    placement_observation_version: observed.placement_observation_version,
                    observed_inventory_generation: observed.observed_inventory_generation,
                    observed_etag: observed.observed_etag,
                    observed_at: observed.observed_at,
                },
                29,
            )
            .await
            .unwrap();
    }
    let catalog = IndexOciRepositoryCatalog {
        registry_id,
        placement_id: placement.id,
        repository: repository_name,
        objects,
        root_digest: manifest_descriptor.digest,
        tag: None,
        source_kind: "manual".to_string(),
        actor_id: "publication-writer".to_string(),
        observed_at: 30,
    };
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_registry_locks(registry_id, run_id, acquired_at)
             VALUES(?1, 'producer-fence', 30)",
            &vals![registry_id],
        )
        .await
        .unwrap();
    assert!(
        database
            .commit_oci_publication(
                &publication.id,
                "publication-writer",
                "publication-token",
                publication.resource_version,
                "publication-commit",
                publication.confirmation_hash,
                &catalog,
                30,
            )
            .await
            .is_err()
    );
}

#[tokio::test]
async fn baseline_and_expired_plan_recovery_execute_on_sqlite() {
    let database = Database::open_in_memory().await.unwrap();
    seed_registry(&database).await;
    seed_run(&database, "expired", "planned", 2).await;

    assert_eq!(database.abort_expired_oci_gc_plans(3, 10).await.unwrap(), 1);
    let run = database
        .oci_gc_generation(1, "expired")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run.state, "aborted");
    assert_eq!(run.finished_at, Some(3));
}

#[tokio::test]
async fn applying_registry_lock_blocks_first_push_repository_admission() {
    let database = Database::open_in_memory().await.unwrap();
    seed_registry(&database).await;
    seed_run(&database, "applying", "applying", 100).await;
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_registry_locks(registry_id, run_id, acquired_at)
             VALUES(1, 'applying', 2)",
            &[],
        )
        .await
        .unwrap();

    let repository = RepositoryName::parse("blocked").unwrap();
    let error = database
        .ensure_oci_repository(1, &repository, 3)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("checked batch"), "{error:#}");
    assert!(
        database
            .oci_repository(1, &repository)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn snapshot_lease_acquisition_cannot_race_an_applying_candidate() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    seed_run_for_registry(
        &database,
        registry_id,
        "snapshot-race",
        "applying",
        i64::MAX,
    )
    .await;
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_registry_locks(registry_id, run_id, acquired_at)
             VALUES(?1, 'snapshot-race', 2)",
            &vals![registry_id],
        )
        .await
        .unwrap();

    let digest = Sha256Digest::digest(b"snapshot-race");
    let snapshot_digest = digest.encoded();
    let object_key = crate::db::oci_blob_object_key(digest);
    database
        .backend
        .execute(
            "INSERT INTO image_snapshots(digest, byte_size, state, created_at)
             VALUES(?1, 13, 'live', 1)",
            &vals![snapshot_digest],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO image_snapshot_references
               (digest, registry_id, placement_id, object_key)
             VALUES(?1, ?2, ?3, ?4)",
            &vals![snapshot_digest, registry_id, placement.id, object_key],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_candidates
               (run_id, registry_id, digest, media_type, byte_size, object_key,
                surface_object_id, catalog_object_resource_version,
                repository_count, eligible_at, state, resource_version)
             VALUES('snapshot-race', ?1, ?2, 'application/octet-stream', 13,
                    ?3, 1, 1, 0, 1, 'deleting', 1)",
            &vals![registry_id, digest.to_string(), object_key],
        )
        .await
        .unwrap();

    assert!(
        database
            .lease_image_snapshot(
                "late-reader",
                &snapshot_digest,
                13,
                crate::db::unix_now() + 60,
            )
            .await
            .is_err()
    );
    assert!(
        database
            .backend
            .query_opt(
                "SELECT 1 FROM image_snapshot_leases WHERE lease_id = 'late-reader'",
                &[],
            )
            .await
            .unwrap()
            .is_none()
    );

    database
        .backend
        .execute(
            "UPDATE oci_gc_candidates SET state = 'complete'
             WHERE run_id = 'snapshot-race' AND digest = ?1",
            &vals![digest.to_string()],
        )
        .await
        .unwrap();
    database
        .lease_image_snapshot(
            "after-terminal",
            &snapshot_digest,
            13,
            crate::db::unix_now() + 60,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn applying_run_reports_planned_partial_and_atomic_final_counters() {
    let database = Database::open_in_memory().await.unwrap();
    seed_registry(&database).await;
    seed_run(&database, "finalize", "applying", 100).await;
    database
        .backend
        .execute(
            "UPDATE oci_gc_runs SET planned_objects = 2, planned_bytes = 7
             WHERE id = 'finalize'",
            &[],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "UPDATE oci_registry_state SET charged_objects = 2, charged_bytes = 7
             WHERE registry_id = 1",
            &[],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_registry_locks(registry_id, run_id, acquired_at)
             VALUES(1, 'finalize', 2)",
            &[],
        )
        .await
        .unwrap();

    for (ordinal, bytes, state) in [
        (10_i64, b"one".as_slice(), "physically_absent"),
        (11, b"four".as_slice(), "deleting"),
    ] {
        let digest = Sha256Digest::digest(bytes);
        database
            .backend
            .execute(
                "INSERT INTO surface_objects
                   (id, registry_id, object_key, object_kind, partition_key,
                    content_hash, size, lifecycle_state, tombstoned_at,
                    created_at, updated_at, resource_version)
                 VALUES(?1, 1, ?2, 'immutable', zeroblob(32), ?3, ?4,
                        'tombstoned', 2, 1, 2, 1)",
                &vals![
                    ordinal,
                    crate::db::oci_blob_object_key(digest),
                    digest.encoded(),
                    i64::try_from(bytes.len()).unwrap()
                ],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_blobs
                   (registry_id, digest, byte_size, media_type, surface_object_id,
                    quota_bytes, lifecycle_state, created_at, updated_at)
                 VALUES(1, ?1, ?2, 'application/octet-stream', ?3, ?2,
                        'deleting', 1, 2)",
                &vals![
                    digest.to_string(),
                    i64::try_from(bytes.len()).unwrap(),
                    ordinal
                ],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_gc_candidates
                   (run_id, registry_id, digest, media_type, byte_size, object_key,
                    surface_object_id, catalog_object_resource_version,
                    repository_count, eligible_at, state, finalized_at,
                    last_error, resource_version)
                 VALUES('finalize', 1, ?1, 'application/octet-stream', ?2, ?3,
                        ?4, 1, 0, 1, ?5, NULL, NULL, 1)",
                &vals![
                    digest.to_string(),
                    i64::try_from(bytes.len()).unwrap(),
                    crate::db::oci_blob_object_key(digest),
                    ordinal,
                    state
                ],
            )
            .await
            .unwrap();
    }

    let planned = database
        .oci_gc_generation(1, "finalize")
        .await
        .unwrap()
        .unwrap();
    assert_eq!((planned.planned_objects, planned.planned_bytes), (2, 7));
    assert_eq!(
        (planned.deleted_object_count, planned.deleted_byte_size),
        (0, 0)
    );

    let second = Sha256Digest::digest(b"four");
    database
        .finalize_oci_gc_candidate("finalize", second, 3)
        .await
        .unwrap();
    let partial = database
        .oci_gc_generation(1, "finalize")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (partial.deleted_object_count, partial.deleted_byte_size),
        (0, 0)
    );

    let complete = database
        .finalize_oci_gc_generation("finalize", 4)
        .await
        .unwrap();
    assert_eq!(complete.state, "complete");
    assert_eq!(
        (complete.deleted_object_count, complete.deleted_byte_size),
        (2, 7)
    );
    assert_eq!(
        database
            .finalize_oci_gc_generation("finalize", 5)
            .await
            .unwrap(),
        complete,
        "response-loss replay changed completed history"
    );
}

#[tokio::test]
async fn finalization_sweep_skips_a_drifted_earlier_run_and_completes_later_work() {
    let database = Database::open_in_memory().await.unwrap();
    let (first_registry_id, _) = seed_inventory_topology(&database).await;
    let org_id: i64 = database
        .backend
        .query_opt(
            "SELECT org_id FROM registries WHERE id = ?1",
            &vals![first_registry_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    let second_registry_id = database
        .create_managed_registry(org_id, "", "finalize-later", "public", &[], false)
        .await
        .unwrap();
    for registry_id in [first_registry_id, second_registry_id] {
        database
            .backend
            .execute(
                "INSERT INTO oci_registry_state
                   (registry_id, mutation_epoch, charged_bytes,
                    charged_objects, updated_at)
                 VALUES(?1, 0, 0, 0, 1)
                 ON CONFLICT(registry_id) DO NOTHING",
                &vals![registry_id],
            )
            .await
            .unwrap();
    }
    database
        .backend
        .execute(
            "INSERT INTO org_usage(org_id, used_bytes, object_count, updated_at)
             VALUES(?1, 0, 0, 1) ON CONFLICT(org_id) DO NOTHING",
            &vals![org_id],
        )
        .await
        .unwrap();
    seed_run_for_registry(&database, first_registry_id, "a-drifted", "applying", 100).await;
    seed_run_for_registry(&database, second_registry_id, "z-ready", "applying", 100).await;
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_registry_locks(registry_id, run_id, acquired_at)
             VALUES(?1, 'a-drifted', 2), (?2, 'z-ready', 2)",
            &vals![first_registry_id, second_registry_id],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "UPDATE oci_registry_state SET mutation_epoch = 1
             WHERE registry_id = ?1",
            &vals![first_registry_id],
        )
        .await
        .unwrap();

    let sweep = database.finalize_ready_oci_gc(3, 10).await.unwrap();
    assert_eq!(sweep.finalized_candidates, 0);
    assert_eq!(sweep.finalized_generations, 1);
    assert_eq!(
        database
            .oci_gc_generation(first_registry_id, "a-drifted")
            .await
            .unwrap()
            .unwrap()
            .state,
        "applying"
    );
    assert_eq!(
        database
            .oci_gc_generation(second_registry_id, "z-ready")
            .await
            .unwrap()
            .unwrap()
            .state,
        "complete"
    );
}

#[tokio::test]
async fn maintenance_requeue_is_actor_request_and_response_loss_idempotent() {
    let database = Database::open_in_memory().await.unwrap();
    seed_registry(&database).await;
    seed_run(&database, "requeue", "applying", 100).await;
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_registry_locks(registry_id, run_id, acquired_at)
             VALUES(1, 'requeue', 2)",
            &[],
        )
        .await
        .unwrap();
    let digest = Sha256Digest::digest(b"requeue-object");
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_candidates
               (run_id, registry_id, digest, media_type, byte_size, object_key,
                surface_object_id, catalog_object_resource_version,
                repository_count, eligible_at, state, resource_version)
             VALUES('requeue', 1, ?1, 'application/octet-stream', 1, ?2,
                    1, 1, 0, 1, 'deleting', 1)",
            &vals![digest.to_string(), crate::db::oci_blob_object_key(digest)],
        )
        .await
        .unwrap();
    let identity = Sha256Digest::digest(b"inventory").to_string();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_placement_snapshots
               (run_id, registry_id, placement_id, placement_name,
                placement_prefix, placement_resource_version,
                placement_write_spec_version, placement_observation_version,
                binding_id, binding_resource_version, binding_write_revision,
                delete_credential_purpose, delete_credential_generation,
                delete_capability_fingerprint,
                delete_capability_resource_version,
                delete_capability_observed_at, inventory_generation_id,
                inventory_digest, inventory_observed_at)
             VALUES('requeue', 1, 9, 'primary', 'prefix', 2, 3, 4,
                    5, 6, 7, NULL, NULL, 'local-if-match', 8, 1,
                    'inventory', ?1, 1)",
            &vals![identity],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_placement_actions
               (id, run_id, registry_id, digest, placement_id, object_key,
                expected_hash, expected_size, expected_strong_etag,
                inventory_generation_id, inventory_entry_present, state,
                attempt_count, max_attempts, next_attempt_at, last_error,
                resource_version)
             VALUES('action', 'requeue', 1, ?1, 9, ?2, ?3, 1, '\"etag\"',
                    'inventory', 1, 'failed', 8, 8, 2, 'exhausted', 1)",
            &vals![
                digest.to_string(),
                crate::db::oci_blob_object_key(digest),
                digest.to_string()
            ],
        )
        .await
        .unwrap();

    let request = RequeueOciGcPlacementAction {
        action_id: "action".to_string(),
        actor_id: "operator".to_string(),
        idempotency_key: "repair-1".to_string(),
        expected_resource_version: 1,
        now: 3,
    };
    let pending = database
        .requeue_oci_gc_placement_action(&request)
        .await
        .unwrap();
    assert_eq!(
        (pending.state.as_str(), pending.resource_version),
        ("pending", 2)
    );
    assert_eq!(
        database
            .requeue_oci_gc_placement_action(&request)
            .await
            .unwrap(),
        pending
    );

    database
        .backend
        .execute(
            "UPDATE oci_gc_placement_actions
             SET state = 'claimed', worker_id = 'worker', claim_token = 'claim',
                 lease_expires_at = 20, attempt_count = 1,
                 resource_version = resource_version + 1
             WHERE id = 'action' AND state = 'pending'",
            &[],
        )
        .await
        .unwrap();
    let advanced_replay = database
        .requeue_oci_gc_placement_action(&request)
        .await
        .unwrap();
    assert_eq!(
        (
            advanced_replay.state.as_str(),
            advanced_replay.resource_version
        ),
        ("claimed", 3)
    );

    for conflicting in [
        RequeueOciGcPlacementAction {
            idempotency_key: "repair-2".to_string(),
            expected_resource_version: 3,
            ..request.clone()
        },
        RequeueOciGcPlacementAction {
            actor_id: "other-operator".to_string(),
            expected_resource_version: 3,
            ..request.clone()
        },
        RequeueOciGcPlacementAction {
            expected_resource_version: 999,
            ..request.clone()
        },
    ] {
        assert!(
            database
                .requeue_oci_gc_placement_action(&conflicting)
                .await
                .is_err()
        );
    }
    assert_eq!(
        database
            .oci_gc_placement_action("action")
            .await
            .unwrap()
            .unwrap(),
        advanced_replay
    );
    assert_eq!(
        database
            .oci_operations_metrics(4)
            .await
            .unwrap()
            .gc_requeue_count,
        1
    );
}

#[tokio::test]
async fn provider_inventory_checkpoints_survive_takeover_and_seal_tracked_and_untracked() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    assert_eq!(
        database
            .list_due_oci_conditional_delete_placements(1, 10)
            .await
            .unwrap()
            .len(),
        1
    );
    let binding = database
        .binding(placement.binding_id)
        .await
        .unwrap()
        .unwrap();
    let write_revision = database
        .binding_write_state(placement.binding_id)
        .await
        .unwrap()
        .unwrap()
        .current_write_revision
        .unwrap();
    assert!(
        database
            .record_oci_conditional_delete_capability(&RecordOciConditionalDeleteCapability {
                binding_id: placement.binding_id,
                binding_write_revision: write_revision,
                binding_resource_version: binding.resource_version,
                delete_credential_purpose: None,
                delete_credential_generation: None,
                capability_fingerprint: "credentialless-external-delete".to_string(),
                state: "valid".to_string(),
                expected_resource_version: None,
                observed_at: 1,
            })
            .await
            .is_err()
    );
    let invalid_capability = database
        .record_oci_conditional_delete_capability(&RecordOciConditionalDeleteCapability {
            binding_id: placement.binding_id,
            binding_write_revision: write_revision,
            binding_resource_version: binding.resource_version,
            delete_credential_purpose: None,
            delete_credential_generation: None,
            capability_fingerprint: "conditional-delete-v1".to_string(),
            state: "invalid".to_string(),
            expected_resource_version: None,
            observed_at: 1,
        })
        .await
        .unwrap();
    assert!(
        database
            .list_due_oci_conditional_delete_placements(2, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        database
            .list_due_oci_conditional_delete_placements(1_000, 1)
            .await
            .unwrap()
            .len(),
        1
    );
    let delete_credential = database
        .set_binding_credential_revision(
            placement.binding_id,
            "delete",
            "secret://oci-gc/delete-due/v1",
            0,
            &"3".repeat(64),
            "test",
        )
        .await
        .unwrap();
    let stale_delete_credential = database
        .validate_binding_credential_revision(
            placement.binding_id,
            "delete",
            delete_credential.generation,
            "valid",
            None,
            delete_credential.head_resource_version,
        )
        .await
        .unwrap();
    let delete_credential = database
        .set_binding_credential_revision(
            placement.binding_id,
            "delete",
            "secret://oci-gc/delete/v2",
            stale_delete_credential.generation,
            &"4".repeat(64),
            "test",
        )
        .await
        .unwrap();
    let delete_credential = database
        .validate_binding_credential_revision(
            placement.binding_id,
            "delete",
            delete_credential.generation,
            "valid",
            None,
            delete_credential.head_resource_version,
        )
        .await
        .unwrap();
    assert!(
        database
            .record_oci_conditional_delete_capability(&RecordOciConditionalDeleteCapability {
                binding_id: placement.binding_id,
                binding_write_revision: write_revision,
                binding_resource_version: binding.resource_version,
                delete_credential_purpose: Some("delete".to_string()),
                delete_credential_generation: Some(stale_delete_credential.generation),
                capability_fingerprint: "conditional-delete-stale".to_string(),
                state: "valid".to_string(),
                expected_resource_version: None,
                observed_at: 999_992,
            })
            .await
            .is_err()
    );
    database
        .record_oci_conditional_delete_capability(&RecordOciConditionalDeleteCapability {
            state: "valid".to_string(),
            expected_resource_version: Some(invalid_capability.resource_version),
            observed_at: 1_000,
            ..RecordOciConditionalDeleteCapability {
                binding_id: placement.binding_id,
                binding_write_revision: write_revision,
                binding_resource_version: binding.resource_version,
                delete_credential_purpose: Some("delete".to_string()),
                delete_credential_generation: Some(delete_credential.generation),
                capability_fingerprint: "conditional-delete-v1".to_string(),
                state: "invalid".to_string(),
                expected_resource_version: None,
                observed_at: 1,
            }
        })
        .await
        .unwrap();
    assert!(
        database
            .list_due_oci_conditional_delete_placements(1_001, 10)
            .await
            .unwrap()
            .is_empty()
    );
    let tracked = Sha256Digest::digest(b"tracked");
    database
        .backend
        .execute(
            "INSERT INTO surface_objects
               (id, registry_id, object_key, object_kind, partition_key,
                content_hash, size, lifecycle_state, created_at, updated_at,
                resource_version)
             VALUES(101, ?1, ?2, 'immutable', zeroblob(32), ?3, 7,
                    'active', 1, 1, 1)",
            &vals![
                registry_id,
                crate::db::oci_blob_object_key(tracked),
                tracked.encoded()
            ],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_blobs
               (registry_id, digest, byte_size, media_type, surface_object_id,
                quota_bytes, lifecycle_state, created_at, updated_at)
             VALUES(?1, ?2, 7, 'application/octet-stream', 101, 7,
                    'active', 1, 1)",
            &vals![registry_id, tracked.to_string()],
        )
        .await
        .unwrap();

    let generation = database
        .begin_oci_provider_inventory(&BeginOciProviderInventory {
            registry_id,
            placement_id: placement.id,
            expected_placement_resource_version: placement.resource_version,
            expected_placement_observation_version: placement.observation_version.unwrap(),
            collector_id: "collector-a".to_string(),
            collector_claim_token: "claim-a".to_string(),
            collector_lease_seconds: 2,
            idempotency_key: "scan-1".to_string(),
            now: 1,
        })
        .await
        .unwrap();
    let first_page = AppendOciProviderInventoryPage {
        generation_id: generation.id.clone(),
        collector_id: "collector-a".to_string(),
        collector_claim_token: "claim-a".to_string(),
        expected_checkpoint_ordinal: 0,
        expected_provider_cursor: None,
        next_provider_cursor: Some("cursor-1".to_string()),
        last_listed_key: Some("non-oci-prefix".to_string()),
        entries: Vec::new(),
        now: 2,
        lease_seconds: 1,
    };
    let checkpoint = database
        .append_oci_provider_inventory_page(&first_page)
        .await
        .unwrap();
    assert_eq!(
        (
            checkpoint.checkpoint_ordinal,
            checkpoint.provider_cursor.as_deref()
        ),
        (1, Some("cursor-1"))
    );
    assert!(
        database
            .list_recoverable_oci_provider_inventories(2, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        database
            .list_recoverable_oci_provider_inventories(3, 10)
            .await
            .unwrap()
            .iter()
            .map(|record| record.id.as_str())
            .collect::<Vec<_>>(),
        vec![generation.id.as_str()]
    );
    let takeover = database
        .claim_oci_provider_inventory(&generation.id, "collector-b", "claim-b", 3, 10)
        .await
        .unwrap();
    assert_eq!(
        (takeover.collector_id.as_str(), takeover.checkpoint_ordinal),
        ("collector-b", 1)
    );

    let untracked = Sha256Digest::digest(b"untracked");
    let mut entries = vec![
        OciProviderInventoryEntryInput {
            provider_version: Some("inventory-upload-v1".into()),
            object_key: crate::db::oci_blob_object_key(tracked),
            object_digest: tracked,
            observed_hash: tracked,
            byte_size: 7,
            strong_etag: "\"tracked-etag\"".to_string(),
        },
        OciProviderInventoryEntryInput {
            provider_version: Some("inventory-upload-v1".into()),
            object_key: crate::db::oci_blob_object_key(untracked),
            object_digest: untracked,
            observed_hash: untracked,
            byte_size: 9,
            strong_etag: "\"untracked-etag\"".to_string(),
        },
    ];
    entries.sort_by(|left, right| left.object_key.cmp(&right.object_key));
    let terminal_page = AppendOciProviderInventoryPage {
        generation_id: generation.id.clone(),
        collector_id: "collector-b".to_string(),
        collector_claim_token: "claim-b".to_string(),
        expected_checkpoint_ordinal: 1,
        expected_provider_cursor: Some("cursor-1".to_string()),
        next_provider_cursor: None,
        last_listed_key: Some(entries.last().unwrap().object_key.clone()),
        entries,
        now: 4,
        lease_seconds: 10,
    };
    assert!(
        database
            .append_oci_provider_inventory_page(&AppendOciProviderInventoryPage {
                collector_id: "collector-a".to_string(),
                collector_claim_token: "claim-a".to_string(),
                ..terminal_page.clone()
            })
            .await
            .is_err()
    );
    let checkpoint = database
        .append_oci_provider_inventory_page(&terminal_page)
        .await
        .unwrap();
    assert_eq!(
        (
            checkpoint.checkpoint_ordinal,
            checkpoint.object_count,
            checkpoint.byte_count
        ),
        (2, 2, 16)
    );
    assert!(checkpoint.provider_cursor.is_none());
    assert_eq!(
        database
            .append_oci_provider_inventory_page(&terminal_page)
            .await
            .unwrap(),
        checkpoint,
        "committed provider page did not replay exactly"
    );

    let mut recreated_page = terminal_page.clone();
    recreated_page.entries[0].provider_version = Some("inventory-upload-v2".into());
    assert!(
        database
            .append_oci_provider_inventory_page(&recreated_page)
            .await
            .is_err()
    );

    let complete = database
        .complete_oci_provider_inventory(&CompleteOciProviderInventory {
            generation_id: generation.id.clone(),
            collector_id: "collector-b".to_string(),
            collector_claim_token: "claim-b".to_string(),
            expected_checkpoint_ordinal: 2,
            observed_at: 4,
            now: 5,
        })
        .await
        .unwrap();
    assert_eq!(
        (
            complete.state.as_str(),
            complete.object_count,
            complete.byte_count,
            complete.untracked_object_count
        ),
        ("complete", 2, 16, 1)
    );
    let expected_digest_entries = &terminal_page.entries;
    assert_eq!(
        complete.inventory_digest,
        Some(Sha256Digest::digest(
            &serde_json::to_vec(&expected_digest_entries).unwrap()
        ))
    );

    let classifications = database
        .backend
        .query(
            "SELECT classification FROM oci_provider_inventory_entries
             WHERE generation_id = ?1 ORDER BY classification",
            &vals![generation.id],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get::<String>(0).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(classifications, vec!["tracked", "untracked"]);
    assert!(
        database
            .backend
            .query_opt(
                "SELECT 1 FROM oci_provider_inventory_heads
             WHERE placement_id = ?1 AND generation_id = ?2",
                &vals![placement.id, generation.id],
            )
            .await
            .unwrap()
            .is_some()
    );

    let page = database
        .list_untracked_oci_provider_inventory(registry_id, None, 1)
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    let reviewed = &page.items[0];
    assert_eq!(
        (
            reviewed.object_digest,
            reviewed.observed_hash,
            reviewed.byte_size,
            reviewed.strong_etag.as_str()
        ),
        (untracked, untracked, 9, "\"untracked-etag\"")
    );
    let repair = database
        .plan_oci_untracked_repair(&PlanOciUntrackedRepair {
            registry_id,
            placement_id: reviewed.placement_id,
            inventory_generation_id: reviewed.inventory_generation_id.clone(),
            object_key: reviewed.object_key.clone(),
            repair_kind: OciUntrackedRepairKind::Delete,
            adopt_media_type: None,
            actor_id: "inventory-operator".to_string(),
            idempotency_key: "review-untracked".to_string(),
            expected_mutation_epoch: page.captured_mutation_epoch,
            now: 5,
        })
        .await
        .unwrap();
    assert_eq!(
        (repair.state.as_str(), repair.resource_version),
        ("planned", 1)
    );
    let pending = database
        .apply_oci_untracked_repair(&ApplyOciUntrackedRepair {
            plan_id: repair.id.clone(),
            actor_id: "inventory-operator".to_string(),
            idempotency_key: "apply-untracked".to_string(),
            confirmation_hash: repair.confirmation_hash,
            expected_resource_version: repair.resource_version,
            now: 6,
        })
        .await
        .unwrap();
    assert_eq!(
        (pending.state.as_str(), pending.resource_version),
        ("pending", 2)
    );
    assert_eq!(
        database
            .apply_oci_untracked_repair(&ApplyOciUntrackedRepair {
                plan_id: repair.id,
                actor_id: "inventory-operator".to_string(),
                idempotency_key: "apply-untracked".to_string(),
                confirmation_hash: repair.confirmation_hash,
                expected_resource_version: repair.resource_version,
                now: 7,
            })
            .await
            .unwrap(),
        pending
    );
    let claim = database
        .claim_oci_untracked_repair("repair-worker", "repair-claim", 7, 100)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            claim.repair.id.as_str(),
            claim.repair.object_digest,
            claim.repair.strong_etag.as_str(),
            claim.attempt_count,
        ),
        (pending.id.as_str(), untracked, "\"untracked-etag\"", 1)
    );
    let success = RecordOciUntrackedRepairSuccess {
        plan_id: pending.id.clone(),
        claim_token: "repair-claim".to_string(),
        response_idempotency_key: "repair-response".to_string(),
        outcome: OciGcDeleteOutcome::Deleted,
        conditional_etag: Some("\"untracked-etag\"".to_string()),
        provider_request_id: Some("provider-repair-request".to_string()),
        confirmed_at: 8,
    };
    let repaired = database
        .record_oci_untracked_repair_success(&success)
        .await
        .unwrap();
    assert_eq!(repaired.state, "confirmed_absent");
    assert_eq!(
        (
            repaired.outcome,
            repaired.conditional_etag.as_deref(),
            repaired.provider_request_id.as_deref(),
            repaired.confirmed_at,
        ),
        (
            Some(OciUntrackedRepairOutcome::Deleted),
            Some("\"untracked-etag\""),
            Some("provider-repair-request"),
            Some(8),
        )
    );
    let mut conflicting = success.clone();
    conflicting.provider_request_id = Some("other-provider-request".to_string());
    assert!(
        database
            .record_oci_untracked_repair_success(&conflicting)
            .await
            .is_err(),
        "replay with a different provider request id was accepted"
    );
    assert_eq!(
        database
            .record_oci_untracked_repair_success(&success)
            .await
            .unwrap(),
        repaired,
        "provider response-loss replay changed exact repair evidence"
    );
    assert!(
        database
            .list_untracked_oci_provider_inventory(registry_id, None, 100)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    assert_eq!(
        database
            .list_due_oci_provider_inventory_placements(9, 100)
            .await
            .unwrap()
            .iter()
            .map(|placement| placement.placement_id)
            .collect::<Vec<_>>(),
        vec![placement.id],
        "terminal repair must require a fresh complete provider inventory"
    );

    for (id, name) in [(201_i64, "one"), (202, "two")] {
        database
            .backend
            .execute(
                "INSERT INTO oci_repositories
                   (id, registry_id, name, visibility, lifecycle_state,
                    resource_version, created_at, updated_at)
                 VALUES(?1, ?2, ?3, 'inherit', 'active', 1, 1, 1)",
                &vals![id, registry_id, name],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_repository_objects
                   (repository_id, registry_id, digest, object_kind, linked_at)
                 VALUES(?1, ?2, ?3, 'blob', 1)",
                &vals![id, registry_id, tracked.to_string()],
            )
            .await
            .unwrap();
    }
    database
        .begin_oci_upload(&BeginOciUpload {
            registry_id,
            repository_id: 201,
            publication_id: None,
            writer_id: "metrics-writer".to_string(),
            token_id: "metrics-token".to_string(),
            idempotency_key: "metrics-upload".to_string(),
            expected_digest: None,
            expected_size: None,
            maximum_size: 32,
            now: 10,
            expires_at: 20,
        })
        .await
        .unwrap();
    let identity = Sha256Digest::digest(b"publication-metrics").to_string();
    for (id, state, created_at, committed_at) in [
        ("publication-preparing", "preparing", 1_i64, None),
        ("publication-ready", "ready", 4_i64, Some(10_i64)),
    ] {
        database
            .backend
            .execute(
                "INSERT INTO oci_publication_sessions
                   (id, registry_id, repository_id, writer_id, token_id,
                    root_digest, catalog_digest, confirmation_hash,
                    topology_digest, required_placement_count, source_kind,
                    state, idempotency_key, expires_at, created_at,
                    committed_at, resource_version)
                 VALUES(?1, ?2, 201, ?1, ?1, ?3, ?3, ?3, ?3, 1,
                        'manual', ?4, ?1, 3000, ?5, ?6, 1)",
                &vals![id, registry_id, identity, state, created_at, committed_at],
            )
            .await
            .unwrap();
    }
    database
        .backend
        .execute(
            "UPDATE oci_provider_inventory_entries
             SET observed_hash = ?2
             WHERE generation_id = ?1 AND classification = 'tracked'",
            &vals![generation.id, Sha256Digest::digest(b"mismatch").to_string()],
        )
        .await
        .unwrap();
    let missing_inventory = database
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "missing-inventory".to_string(),
            binding_id: placement.binding_id,
            prefix: "missing-inventory".to_string(),
            kind: "complete".to_string(),
            desired_state: "active".to_string(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 1,
            requires_conditional_writes: true,
        })
        .await
        .unwrap();
    database
        .observe_surface_placement(missing_inventory.id, "ready", "complete", 1)
        .await
        .unwrap();
    let metrics = database.oci_operations_metrics(2_000).await.unwrap();
    assert_eq!(
        (
            metrics.catalog_logical_objects,
            metrics.catalog_logical_bytes
        ),
        (2, 14)
    );
    assert_eq!(
        (metrics.catalog_unique_objects, metrics.catalog_unique_bytes),
        (1, 7)
    );
    assert_eq!(
        (
            metrics.provider_inventory_objects,
            metrics.provider_inventory_bytes
        ),
        (1, 7)
    );
    assert_eq!(
        (metrics.uploads_active, metrics.uploads_expired_nonterminal),
        (1, 1)
    );
    assert_eq!(
        (metrics.publications_preparing, metrics.publications_ready),
        (1, 1)
    );
    assert_eq!(
        (
            metrics.publications_stuck_nonterminal,
            metrics.publication_ready_latency_seconds_sum,
            metrics.publication_ready_latency_count
        ),
        (1, 6, 1)
    );
    assert_eq!(
        (metrics.placements_ready, metrics.placements_unhealthy),
        (1, 1)
    );
    assert_eq!(
        (
            metrics.max_inventory_age_seconds,
            metrics.inventory_takeover_count,
            metrics.digest_mismatches
        ),
        (1_996, 1, 1)
    );
}

#[tokio::test]
async fn reviewed_plan_apply_claim_evidence_and_atomic_accounting_complete() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    let replica = database
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "replica".to_string(),
            binding_id: placement.binding_id,
            prefix: "registry-replica".to_string(),
            kind: "complete".to_string(),
            desired_state: "active".to_string(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 1,
            requires_conditional_writes: true,
        })
        .await
        .unwrap();
    let replica = database
        .observe_surface_placement(replica.id, "ready", "complete", 1)
        .await
        .unwrap();
    let write_revision = database
        .binding_write_state(replica.binding_id)
        .await
        .unwrap()
        .unwrap()
        .current_write_revision
        .unwrap();
    database
        .bind_surface_placement_write_capability(replica.id, write_revision)
        .await
        .unwrap();
    let digest = Sha256Digest::digest(b"collect-me");
    let byte_size = 10_i64;
    let repository = database
        .ensure_oci_repository(
            registry_id,
            &RepositoryName::parse("late-finalizer-root").unwrap(),
            999_980,
        )
        .await
        .unwrap();
    let latent_upload = database
        .begin_oci_upload(&BeginOciUpload {
            registry_id,
            repository_id: repository.id,
            publication_id: None,
            writer_id: "late-root-writer".to_string(),
            token_id: "late-root-token".to_string(),
            idempotency_key: "late-root-upload".to_string(),
            expected_digest: None,
            expected_size: None,
            maximum_size: 10,
            now: 999_980,
            expires_at: 1_000_100,
        })
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO surface_objects
               (id, registry_id, object_key, object_kind, partition_key,
                content_hash, size, lifecycle_state, created_at, updated_at,
                resource_version)
             VALUES(301, ?1, ?2, 'immutable', zeroblob(32), ?3, ?4,
                    'active', 1, 1, 1)",
            &vals![
                registry_id,
                crate::db::oci_blob_object_key(digest),
                digest.encoded(),
                byte_size
            ],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_blobs
               (registry_id, digest, byte_size, media_type, surface_object_id,
                quota_bytes, lifecycle_state, created_at, updated_at,
                unreferenced_since)
             VALUES(?1, ?2, ?3, 'application/octet-stream', 301, ?3,
                    'active', 1, 1, 1)",
            &vals![registry_id, digest.to_string(), byte_size],
        )
        .await
        .unwrap();
    let org_id: i64 = database
        .backend
        .query_opt(
            "SELECT org_id FROM registries WHERE id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_registry_state
               (registry_id, mutation_epoch, charged_bytes, charged_objects, updated_at)
             VALUES(?1, 0, ?2, 1, 1)
             ON CONFLICT(registry_id) DO UPDATE
             SET charged_objects = 1, charged_bytes = excluded.charged_bytes",
            &vals![registry_id, byte_size],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "UPDATE org_usage SET object_count = 1, used_bytes = ?2
             WHERE org_id = ?1",
            &vals![org_id, byte_size],
        )
        .await
        .unwrap();
    let catalog_reservation_id = format!("q-catalog:{registry_id}:{digest}");
    let catalog_owner_id = format!("catalog:{registry_id}:{digest}");
    database
        .backend
        .execute(
            "INSERT INTO oci_quota_reservations
               (id, registry_id, org_id, owner_kind, owner_id,
                reserved_bytes, reserved_objects, state, created_at, updated_at)
             VALUES(?1, ?2, ?3, 'catalog', ?4, ?5, 1, 'committed', 1, 1)",
            &vals![
                catalog_reservation_id,
                registry_id,
                org_id,
                catalog_owner_id,
                byte_size
            ],
        )
        .await
        .unwrap();

    let inventory = database
        .begin_oci_provider_inventory(&BeginOciProviderInventory {
            registry_id,
            placement_id: placement.id,
            expected_placement_resource_version: placement.resource_version,
            expected_placement_observation_version: placement.observation_version.unwrap(),
            collector_id: "lifecycle-collector".to_string(),
            collector_claim_token: "lifecycle-claim".to_string(),
            collector_lease_seconds: 100,
            idempotency_key: "lifecycle-inventory".to_string(),
            now: 999_990,
        })
        .await
        .unwrap();
    database
        .append_oci_provider_inventory_page(&AppendOciProviderInventoryPage {
            generation_id: inventory.id.clone(),
            collector_id: "lifecycle-collector".to_string(),
            collector_claim_token: "lifecycle-claim".to_string(),
            expected_checkpoint_ordinal: 0,
            expected_provider_cursor: None,
            next_provider_cursor: None,
            last_listed_key: Some(crate::db::oci_blob_object_key(digest)),
            entries: vec![OciProviderInventoryEntryInput {
                provider_version: Some("lifecycle-upload-v1".into()),
                object_key: crate::db::oci_blob_object_key(digest),
                object_digest: digest,
                observed_hash: digest,
                byte_size: u64::try_from(byte_size).unwrap(),
                strong_etag: "\"collect-etag\"".to_string(),
            }],
            now: 999_991,
            lease_seconds: 100,
        })
        .await
        .unwrap();
    database
        .complete_oci_provider_inventory(&CompleteOciProviderInventory {
            generation_id: inventory.id,
            collector_id: "lifecycle-collector".to_string(),
            collector_claim_token: "lifecycle-claim".to_string(),
            expected_checkpoint_ordinal: 1,
            observed_at: 999_991,
            now: 999_992,
        })
        .await
        .unwrap();
    let replica_inventory = database
        .begin_oci_provider_inventory(&BeginOciProviderInventory {
            registry_id,
            placement_id: replica.id,
            expected_placement_resource_version: replica.resource_version,
            expected_placement_observation_version: replica.observation_version.unwrap(),
            collector_id: "replica-collector".to_string(),
            collector_claim_token: "replica-claim".to_string(),
            collector_lease_seconds: 100,
            idempotency_key: "replica-inventory".to_string(),
            now: 999_990,
        })
        .await
        .unwrap();
    database
        .append_oci_provider_inventory_page(&AppendOciProviderInventoryPage {
            generation_id: replica_inventory.id.clone(),
            collector_id: "replica-collector".to_string(),
            collector_claim_token: "replica-claim".to_string(),
            expected_checkpoint_ordinal: 0,
            expected_provider_cursor: None,
            next_provider_cursor: None,
            last_listed_key: Some(crate::db::oci_blob_object_key(digest)),
            entries: vec![OciProviderInventoryEntryInput {
                provider_version: Some("lifecycle-upload-v1".into()),
                object_key: crate::db::oci_blob_object_key(digest),
                object_digest: digest,
                observed_hash: digest,
                byte_size: u64::try_from(byte_size).unwrap(),
                strong_etag: "\"replica-etag\"".to_string(),
            }],
            now: 999_991,
            lease_seconds: 100,
        })
        .await
        .unwrap();
    database
        .complete_oci_provider_inventory(&CompleteOciProviderInventory {
            generation_id: replica_inventory.id,
            collector_id: "replica-collector".to_string(),
            collector_claim_token: "replica-claim".to_string(),
            expected_checkpoint_ordinal: 1,
            observed_at: 999_991,
            now: 999_992,
        })
        .await
        .unwrap();
    let binding = database
        .binding(placement.binding_id)
        .await
        .unwrap()
        .unwrap();
    let write_revision = database
        .binding_write_state(placement.binding_id)
        .await
        .unwrap()
        .unwrap()
        .current_write_revision
        .unwrap();
    let delete_credential = database
        .set_binding_credential_revision(
            placement.binding_id,
            "delete",
            "secret://oci-gc/delete/v1",
            0,
            &"1".repeat(64),
            "test",
        )
        .await
        .unwrap();
    let delete_credential = database
        .validate_binding_credential_revision(
            placement.binding_id,
            "delete",
            delete_credential.generation,
            "valid",
            None,
            delete_credential.head_resource_version,
        )
        .await
        .unwrap();
    let delete_capability = database
        .record_oci_conditional_delete_capability(&RecordOciConditionalDeleteCapability {
            binding_id: placement.binding_id,
            binding_write_revision: write_revision,
            binding_resource_version: binding.resource_version,
            delete_credential_purpose: Some("delete".to_string()),
            delete_credential_generation: Some(delete_credential.generation),
            capability_fingerprint: "conditional-delete-lifecycle".to_string(),
            state: "valid".to_string(),
            expected_resource_version: None,
            observed_at: 999_992,
        })
        .await
        .unwrap();

    let plan = database
        .plan_oci_gc(&PlanOciGc {
            registry_id,
            actor_id: "gc-operator".to_string(),
            idempotency_key: "plan-lifecycle".to_string(),
            expected_resource_version: 0,
            now: 999_993,
            retire_registry: false,
        })
        .await
        .unwrap();
    assert_eq!(
        (
            plan.state.as_str(),
            plan.planned_objects,
            plan.planned_bytes,
            plan.placement_action_count,
        ),
        ("planned", 1, 10, 2)
    );
    assert!(
        database
            .list_oci_gc_blockers(&plan.id)
            .await
            .unwrap()
            .is_empty()
    );

    let revoked_delete_credential = database
        .validate_binding_credential_revision(
            placement.binding_id,
            "delete",
            delete_credential.generation,
            "invalid",
            Some("provider revoked the exact delete credential"),
            delete_credential.head_resource_version,
        )
        .await
        .unwrap();
    assert!(
        database
            .apply_oci_gc(&ApplyOciGc {
                generation_id: plan.id.clone(),
                actor_id: "gc-operator".to_string(),
                idempotency_key: "apply-lifecycle".to_string(),
                confirmation_hash: plan.confirmation_hash,
                now: 999_994,
            })
            .await
            .is_err()
    );
    assert_eq!(
        database
            .backend
            .query_opt(
                "SELECT lifecycle_state FROM oci_blobs
                 WHERE registry_id = ?1 AND digest = ?2",
                &vals![registry_id, digest.to_string()],
            )
            .await
            .unwrap()
            .unwrap()
            .get::<String>(0)
            .unwrap(),
        "active"
    );
    database
        .validate_binding_credential_revision(
            placement.binding_id,
            "delete",
            delete_credential.generation,
            "valid",
            None,
            revoked_delete_credential.head_resource_version,
        )
        .await
        .unwrap();

    let delete_credential = database
        .set_binding_credential_revision(
            placement.binding_id,
            "delete",
            "secret://oci-gc/delete/v2",
            delete_credential.generation,
            &"4".repeat(64),
            "test",
        )
        .await
        .unwrap();
    let delete_credential = database
        .validate_binding_credential_revision(
            placement.binding_id,
            "delete",
            delete_credential.generation,
            "valid",
            None,
            delete_credential.head_resource_version,
        )
        .await
        .unwrap();
    assert!(
        database
            .apply_oci_gc(&ApplyOciGc {
                generation_id: plan.id.clone(),
                actor_id: "gc-operator".to_string(),
                idempotency_key: "apply-lifecycle".to_string(),
                confirmation_hash: plan.confirmation_hash,
                now: 999_994,
            })
            .await
            .is_err()
    );
    let delete_capability = database
        .record_oci_conditional_delete_capability(&RecordOciConditionalDeleteCapability {
            binding_id: placement.binding_id,
            binding_write_revision: write_revision,
            binding_resource_version: binding.resource_version,
            delete_credential_purpose: Some("delete".to_string()),
            delete_credential_generation: Some(delete_credential.generation),
            capability_fingerprint: "conditional-delete-lifecycle".to_string(),
            state: "valid".to_string(),
            expected_resource_version: Some(delete_capability.resource_version),
            observed_at: 999_994,
        })
        .await
        .unwrap();
    let plan = database
        .plan_oci_gc(&PlanOciGc {
            registry_id,
            actor_id: "gc-operator".to_string(),
            idempotency_key: "plan-lifecycle-after-credential-rotation".to_string(),
            expected_resource_version: 0,
            now: 999_994,
            retire_registry: false,
        })
        .await
        .unwrap();
    assert!(
        database
            .list_oci_gc_blockers(&plan.id)
            .await
            .unwrap()
            .is_empty()
    );

    let applied = database
        .apply_oci_gc(&ApplyOciGc {
            generation_id: plan.id.clone(),
            actor_id: "gc-operator".to_string(),
            idempotency_key: "apply-lifecycle".to_string(),
            confirmation_hash: plan.confirmation_hash,
            now: 999_994,
        })
        .await
        .unwrap();
    assert_eq!(applied.state, "applying");
    assert_eq!(
        database
            .apply_oci_gc(&ApplyOciGc {
                generation_id: plan.id.clone(),
                actor_id: "gc-operator".to_string(),
                idempotency_key: "apply-lifecycle".to_string(),
                confirmation_hash: plan.confirmation_hash,
                now: 999_995,
            })
            .await
            .unwrap(),
        applied
    );
    let rotated_delete_credential = database
        .set_binding_credential_revision(
            placement.binding_id,
            "delete",
            "secret://oci-gc/delete/v3",
            delete_credential.generation,
            &"5".repeat(64),
            "test",
        )
        .await
        .unwrap();
    let rotated_delete_credential = database
        .validate_binding_credential_revision(
            placement.binding_id,
            "delete",
            rotated_delete_credential.generation,
            "valid",
            None,
            rotated_delete_credential.head_resource_version,
        )
        .await
        .unwrap();
    database
        .record_oci_conditional_delete_capability(&RecordOciConditionalDeleteCapability {
            binding_id: placement.binding_id,
            binding_write_revision: write_revision,
            binding_resource_version: binding.resource_version,
            delete_credential_purpose: Some("delete".to_string()),
            delete_credential_generation: Some(rotated_delete_credential.generation),
            capability_fingerprint: "conditional-delete-lifecycle".to_string(),
            state: "valid".to_string(),
            expected_resource_version: Some(delete_capability.resource_version),
            observed_at: 999_995,
        })
        .await
        .unwrap();
    assert!(
        database
            .backend
            .execute(
                "DELETE FROM binding_credential_revisions
             WHERE binding_id = ?1 AND purpose = 'delete' AND generation = ?2",
                &vals![placement.binding_id, delete_credential.generation],
            )
            .await
            .is_err()
    );
    let degraded = database
        .observe_surface_placement(
            placement.id,
            "degraded",
            "partial",
            placement.observation_version.unwrap(),
        )
        .await
        .unwrap();
    let replica_claim = database
        .claim_oci_gc_placement_action("gc-worker", "degraded-claim", 999_996, 100)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replica_claim.placement_id, replica.id);
    database
        .observe_surface_placement(
            placement.id,
            "ready",
            "complete",
            degraded.observation_version.unwrap(),
        )
        .await
        .unwrap();

    let rotated_write_credential = database
        .set_binding_credential_revision(
            placement.binding_id,
            "write",
            "secret://oci-gc/write/v2",
            1,
            &"2".repeat(64),
            "test",
        )
        .await
        .unwrap();
    let rotated_write_credential = database
        .validate_binding_credential_revision(
            placement.binding_id,
            "write",
            rotated_write_credential.generation,
            "valid",
            None,
            rotated_write_credential.head_resource_version,
        )
        .await
        .unwrap();
    let rotated_write_revision = database
        .create_binding_write_revision(&NewBindingWriteRevision {
            binding_id: placement.binding_id,
            write_credential_generation: rotated_write_credential.generation,
            writes_supported: true,
            conditional_writes_supported: true,
            revision_fingerprint: "oci-gc-write-revision-rotated".to_string(),
            capability_fingerprint: "conditional-write-v1".to_string(),
        })
        .await
        .unwrap();
    database
        .observe_binding_write_revision(
            placement.binding_id,
            rotated_write_revision.revision,
            "valid",
            None,
            None,
        )
        .await
        .unwrap();
    let binding_write_state = database
        .binding_write_state(placement.binding_id)
        .await
        .unwrap()
        .unwrap();
    database
        .set_current_binding_write_revision(
            placement.binding_id,
            rotated_write_revision.revision,
            binding_write_state.resource_version,
        )
        .await
        .unwrap();
    assert!(
        database
            .retire_binding_write_revision(placement.binding_id, write_revision)
            .await
            .is_err()
    );

    let primary_claim = database
        .claim_oci_gc_placement_action("gc-worker", "gc-claim", 999_996, 100)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            primary_claim.digest,
            primary_claim.inventory_entry_present,
            primary_claim.placement_id,
        ),
        (digest, true, placement.id)
    );
    assert_eq!(
        primary_claim.expected_provider_version.as_deref(),
        Some("lifecycle-upload-v1")
    );
    let action = database
        .oci_gc_placement_action(&primary_claim.action_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        action.expected_provider_version,
        primary_claim.expected_provider_version
    );
    // Re-admission uses the retained generation after head and capability rotation.
    assert_eq!(
        database
            .active_oci_gc_placement_action_claim(
                &primary_claim.action_id,
                &primary_claim.claim_token,
                999_997,
            )
            .await
            .unwrap(),
        Some(primary_claim.clone()),
    );
    assert!(
        database
            .active_oci_gc_placement_action_claim(&primary_claim.action_id, "wrong-token", 999_997,)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        database
            .active_oci_gc_placement_action_claim(
                &primary_claim.action_id,
                &primary_claim.claim_token,
                primary_claim.lease_expires_at,
            )
            .await
            .unwrap()
            .is_none()
    );

    database
        .backend
        .execute(
            "UPDATE binding_credential_revisions SET validation_state = 'invalid'
         WHERE binding_id = ?1 AND purpose = 'delete' AND generation = ?2",
            &vals![
                primary_claim.binding_id,
                primary_claim.delete_credential_generation
            ],
        )
        .await
        .unwrap();
    assert!(
        database
            .active_oci_gc_placement_action_claim(
                &primary_claim.action_id,
                &primary_claim.claim_token,
                999_997,
            )
            .await
            .unwrap()
            .is_none()
    );
    database
        .backend
        .execute(
            "UPDATE binding_credential_revisions SET validation_state = 'valid'
         WHERE binding_id = ?1 AND purpose = 'delete' AND generation = ?2",
            &vals![
                primary_claim.binding_id,
                primary_claim.delete_credential_generation
            ],
        )
        .await
        .unwrap();

    database.backend.execute(
        "UPDATE oci_registry_state SET mutation_epoch = mutation_epoch + 1 WHERE registry_id = ?1",
        &vals![registry_id],
    ).await.unwrap();
    assert!(
        database
            .active_oci_gc_placement_action_claim(
                &primary_claim.action_id,
                &primary_claim.claim_token,
                999_997,
            )
            .await
            .unwrap()
            .is_none()
    );
    database.backend.execute(
        "UPDATE oci_registry_state SET mutation_epoch = mutation_epoch - 1 WHERE registry_id = ?1",
        &vals![registry_id],
    ).await.unwrap();

    for (ordinal, (claim, claim_token)) in [
        (replica_claim, "degraded-claim"),
        (primary_claim, "gc-claim"),
    ]
    .into_iter()
    .enumerate()
    {
        let response_idempotency_key = format!("delete-response-{ordinal}");
        let provider_request_id = format!("provider-request-{ordinal}");
        let success = RecordOciGcDeletionSuccess {
            action_id: claim.action_id.clone(),
            claim_token: claim_token.to_string(),
            response_idempotency_key,
            outcome: OciGcDeleteOutcome::Deleted,
            conditional_etag: claim.expected_strong_etag,
            provider_request_id: Some(provider_request_id),
            confirmed_at: 999_997,
        };
        let confirmed = database
            .record_oci_gc_placement_action_success(&success)
            .await
            .unwrap();
        assert_eq!(confirmed.state, "confirmed_absent");
        assert_eq!(
            database
                .record_oci_gc_placement_action_success(&success)
                .await
                .unwrap(),
            confirmed
        );
    }
    let candidate = database
        .finalize_oci_gc_candidate(&plan.id, digest, 999_998)
        .await
        .unwrap();
    assert_eq!(candidate.state, "physically_absent");
    assert_eq!(
        database
            .finalize_oci_gc_candidate(&plan.id, digest, 999_999)
            .await
            .unwrap(),
        candidate
    );
    database
        .backend
        .execute(
            "INSERT INTO oci_leases(id, registry_id, digest, lease_kind, expires_at, created_at)
             VALUES('late-finalizer-lease', ?1, ?2, 'operator', 1000100, 999999)",
            &vals![registry_id, digest.to_string()],
        )
        .await
        .unwrap();
    assert!(
        database
            .finalize_oci_gc_generation(&plan.id, 1_000_000)
            .await
            .is_err()
    );
    database
        .backend
        .execute(
            "DELETE FROM oci_leases WHERE id = 'late-finalizer-lease'",
            &[],
        )
        .await
        .unwrap();

    database
        .backend
        .execute(
            "UPDATE oci_upload_sessions SET expected_digest = ?2
             WHERE id = ?1 AND state = 'active'",
            &vals![latent_upload.id, digest.to_string()],
        )
        .await
        .unwrap();
    assert!(
        database
            .finalize_oci_gc_generation(&plan.id, 1_000_000)
            .await
            .is_err()
    );
    database
        .backend
        .execute(
            "UPDATE oci_upload_sessions SET expected_digest = NULL WHERE id = ?1",
            &vals![latent_upload.id],
        )
        .await
        .unwrap();

    database
        .backend
        .execute(
            "INSERT INTO oci_publication_sessions
               (id, registry_id, repository_id, writer_id, token_id,
                target_tag, expected_tag_version, expected_tag_digest,
                root_digest, catalog_digest, release_tag, sidecar_sha256,
                confirmation_hash, topology_digest, required_placement_count,
                source_kind, state, idempotency_key, commit_idempotency_key,
                abort_idempotency_key, expires_at, created_at, committed_at,
                resource_version)
             VALUES('late-finalizer-publication', ?1, ?2, 'late-root-writer',
                    'late-root-token', NULL, NULL, NULL, ?3, ?3, NULL, NULL,
                    ?3, ?3, 1, 'manual', 'preparing', 'late-publication',
                    NULL, NULL, 1000100, 999999, NULL, 1)",
            &vals![registry_id, repository.id, digest.to_string()],
        )
        .await
        .unwrap();
    assert!(
        database
            .finalize_oci_gc_generation(&plan.id, 1_000_000)
            .await
            .is_err()
    );
    database
        .backend
        .execute(
            "DELETE FROM oci_publication_sessions WHERE id = 'late-finalizer-publication'",
            &[],
        )
        .await
        .unwrap();

    database
        .backend
        .execute(
            "UPDATE org_usage SET used_bytes = 0, object_count = 0 WHERE org_id = ?1",
            &vals![org_id],
        )
        .await
        .unwrap();
    assert!(
        database
            .finalize_oci_gc_generation(&plan.id, 1_000_000)
            .await
            .is_err()
    );
    assert!(
        database
            .backend
            .query_opt(
                "SELECT 1 FROM oci_blobs WHERE registry_id = ?1 AND digest = ?2",
                &vals![registry_id, digest.to_string()],
            )
            .await
            .unwrap()
            .is_some()
    );
    database
        .backend
        .execute(
            "UPDATE org_usage SET used_bytes = ?2, object_count = 1 WHERE org_id = ?1",
            &vals![org_id, byte_size],
        )
        .await
        .unwrap();
    let complete = database
        .finalize_oci_gc_generation(&plan.id, 1_000_001)
        .await
        .unwrap();
    assert_eq!(
        (
            complete.state.as_str(),
            complete.deleted_object_count,
            complete.deleted_byte_size
        ),
        ("complete", 1, 10)
    );
    let usage = database
        .backend
        .query_opt(
            "SELECT used_bytes, object_count FROM org_usage WHERE org_id = ?1",
            &vals![org_id],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (usage.get::<i64>(0).unwrap(), usage.get::<i64>(1).unwrap()),
        (0, 0)
    );
    let registry_usage = database
        .backend
        .query_opt(
            "SELECT charged_bytes, charged_objects FROM oci_registry_state
             WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            registry_usage.get::<i64>(0).unwrap(),
            registry_usage.get::<i64>(1).unwrap()
        ),
        (0, 0)
    );
    assert!(
        database
            .backend
            .query_opt(
                "SELECT 1 FROM oci_blobs WHERE registry_id = ?1 AND digest = ?2",
                &vals![registry_id, digest.to_string()],
            )
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        database
            .backend
            .query_opt(
                "SELECT 1 FROM oci_quota_reservations WHERE id = ?1",
                &vals![catalog_reservation_id],
            )
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        database
            .backend
            .execute(
                "INSERT INTO oci_quota_reservations
                   (id, registry_id, org_id, owner_kind, owner_id,
                    reserved_bytes, reserved_objects, state, created_at, updated_at)
                 VALUES(?1, ?2, ?3, 'catalog', ?4, ?5, 1, 'pending',
                        1000002, 1000002)",
                &vals![
                    catalog_reservation_id,
                    registry_id,
                    org_id,
                    catalog_owner_id,
                    byte_size
                ],
            )
            .await
            .unwrap(),
        1,
        "terminal GC must reopen deterministic catalog admission identity"
    );
    assert_eq!(
        database
            .backend
            .execute(
                "DELETE FROM binding_credential_revisions
                 WHERE binding_id = ?1 AND purpose = 'delete' AND generation = ?2",
                &vals![placement.binding_id, delete_credential.generation],
            )
            .await
            .unwrap(),
        1,
        "terminal GC must release its transient frozen-credential hold"
    );
}

/// Creates one enabled hub-proxied OCI route through the topology API so
/// retirement planning observes a surface that clients still resolve through.
async fn seed_enabled_oci_route(
    database: &Database,
    registry_id: i64,
    placement: &crate::db::SurfacePlacementRecord,
) -> String {
    let registry = database.registry_by_id(registry_id).await.unwrap().unwrap();
    let org_id = registry.org_id.unwrap();
    let owner = database.org_by_id(org_id).await.unwrap().unwrap();
    database
        .grant_consumer_scope(
            crate::db::GrantResource::NetworkPolicy {
                id: "instance:public",
            },
            &owner.stable_id,
            "explicit",
            "test",
            "request:retire-public-boundary",
        )
        .await
        .unwrap();
    let domain = database
        .create_delivery_domain(
            &owner.stable_id,
            Some(org_id),
            "retire.example.test",
            "plan:retire-domain",
        )
        .await
        .unwrap();
    let endpoint_spec = crate::db::EndpointRevisionSpec {
        boundary_revision: 1,
        ingress_kind: "hub".to_string(),
        listener_configuration: "listener:retire".to_string(),
        tls_configuration: "{\"provider\":\"external\",\"certificate_ref\":\"secret:test\",\"require_client_certificate\":false}".to_string(),
        probe_configuration: "{\"provider\":\"native_file\",\"signerSecretRef\":\"test-probe-key\",\"publicKey\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}".to_string(),
    };
    database
        .create_endpoint(
            "endpoint:retire",
            &owner.stable_id,
            Some(org_id),
            "https",
            &crate::db::EndpointHostInput::Domain(domain.stable_id),
            443,
            "instance:public",
            &endpoint_spec,
            None,
            "test",
            "request:endpoint-retire",
        )
        .await
        .unwrap();

    let access_policy_json = "{}".to_string();
    let spec = crate::db::RouteSpec {
        consumer_scope_key: owner.stable_id,
        endpoint_id: "endpoint:retire".to_string(),
        endpoint_generation: 1,
        endpoint_ingress_kind: "hub".to_string(),
        base_path: String::new(),
        mode: "hub_proxy".to_string(),
        access_policy_kind: "public".to_string(),
        access_policy_digest: aos_hub_model::auth::token::sha256_hex(&access_policy_json),
        access_policy_json,
        access_boundary_id: None,
        access_boundary_revision: None,
        external_provider_kind: None,
        external_provider_resource_id: None,
        external_provider_revision: None,
        gateway_id: None,
        gateway_generation: None,
        target_binding_id: None,
        gateway_client_base_path: None,
        target_placement_prefix: None,
        placement_id: Some(placement.id),
        placement_policy_revision_id: None,
        serves_git: false,
        serves_cache: false,
        serves_web: false,
        serves_oci: true,
        enabled: true,
    };
    database
        .create_route(
            "route:retire",
            SurfaceTarget::Registry(registry_id),
            &spec,
            "https://retire.example.test",
            1,
            &[7_u8; 32],
            &[(1, vec![7_u8; 32])],
            None,
            "test",
        )
        .await
        .unwrap()
        .id
}

async fn set_oci_route_enabled(database: &Database, route_id: &str, enabled: bool) {
    database
        .backend
        .execute(
            "UPDATE routes SET enabled = ?1 WHERE id = ?2",
            &vals![i64::from(enabled), route_id],
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn retirement_plan_blocks_on_serving_routes_then_collects_catalog_roots() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    let repository = RepositoryName::parse("retire").unwrap();
    let repository = database
        .ensure_oci_repository(registry_id, &repository, 10)
        .await
        .unwrap();
    let manifest = Sha256Digest::digest(b"retire-manifest");
    let config = Sha256Digest::digest(b"retire-config");
    let layer = Sha256Digest::digest(b"retire-layer");
    let objects = [
        (501_i64, manifest, 21_u64),
        (502, config, 22),
        (503, layer, 23),
    ];
    for (id, digest, size) in objects {
        database
            .backend
            .execute(
                "INSERT INTO surface_objects
                   (id, registry_id, object_key, object_kind, partition_key,
                    content_hash, size, lifecycle_state, created_at, updated_at,
                    resource_version)
                 VALUES(?1, ?2, ?3, 'immutable', zeroblob(32), ?4, ?5,
                        'active', 1, 1, 1)",
                &vals![
                    id,
                    registry_id,
                    crate::db::oci_blob_object_key(digest),
                    digest.encoded(),
                    i64::try_from(size).unwrap()
                ],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_blobs
                   (registry_id, digest, byte_size, media_type, surface_object_id,
                    quota_bytes, lifecycle_state, created_at, updated_at,
                    unreferenced_since)
                 VALUES(?1, ?2, ?3, 'application/octet-stream', ?4, ?3,
                        'active', 1, 1, NULL)",
                &vals![
                    registry_id,
                    digest.to_string(),
                    i64::try_from(size).unwrap(),
                    id
                ],
            )
            .await
            .unwrap();
    }
    database
        .backend
        .execute(
            "INSERT INTO oci_repository_objects
               (repository_id, registry_id, digest, object_kind, media_type, linked_at)
             VALUES(?1, ?2, ?3, 'manifest', 'application/test.manifest', 1)",
            &vals![repository.id, registry_id, manifest.to_string()],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_manifests
               (registry_id, digest, media_type, byte_size, schema_version,
                artifact_type, annotations_json, descriptor_count, created_at)
             VALUES(?1, ?2, 'application/test.manifest', 21, 2,
                    'application/test.artifact', '{}', 2, 1)",
            &vals![registry_id, manifest.to_string()],
        )
        .await
        .unwrap();
    for (role, target, size) in [("config", config, 22_i64), ("layer", layer, 23)] {
        database
            .backend
            .execute(
                "INSERT INTO oci_descriptor_edges
                   (registry_id, manifest_digest, edge_role, ordinal,
                    target_digest, media_type, byte_size, annotations_json)
                 VALUES(?1, ?2, ?3, 0, ?4, 'application/octet-stream', ?5, '{}')",
                &vals![
                    registry_id,
                    manifest.to_string(),
                    role,
                    target.to_string(),
                    size
                ],
            )
            .await
            .unwrap();
    }
    database
        .backend
        .execute(
            "INSERT INTO oci_tags
               (repository_id, registry_id, name, digest, source_kind, updated_at)
             VALUES(?1, ?2, 'latest', ?3, 'manual', 1)",
            &vals![repository.id, registry_id, manifest.to_string()],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "UPDATE oci_registry_state SET charged_bytes = 66, charged_objects = 3
             WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap();
    seal_inventory_for_digests(
        &database,
        registry_id,
        &placement,
        &objects.map(|(_, digest, size)| (digest, size)),
        990,
    )
    .await;
    let plan_input = |idempotency_key: &str, now: i64, retire_registry: bool| PlanOciGc {
        registry_id,
        actor_id: "retire-operator".to_string(),
        idempotency_key: idempotency_key.to_string(),
        expected_resource_version: 0,
        now,
        retire_registry,
    };

    // An ordinary plan keeps the tagged manifest and its closure alive.
    let ordinary = database
        .plan_oci_gc(&plan_input("ordinary", 1_000, false))
        .await
        .unwrap();
    assert_eq!(ordinary.state, "planned");
    assert_eq!(ordinary.planned_objects, 0);
    assert!(!ordinary.retire_registry);

    // Retirement fails closed while a route still serves the OCI surface.
    let route_id = seed_enabled_oci_route(&database, registry_id, &placement).await;
    let blocked = database
        .plan_oci_gc(&plan_input("retire-blocked", 1_001, true))
        .await
        .unwrap();
    assert_eq!(blocked.state, "failed");
    let blockers = database.list_oci_gc_blockers(&blocked.id).await.unwrap();
    assert!(
        blockers
            .iter()
            .any(|blocker| blocker.kind == "oci_route_enabled")
    );

    // With the route disabled (and inventory refreshed at the post-exposure
    // mutation epoch), only the frontier manifest is collectable: the config
    // and layer still have inbound edges from an active manifest.
    set_oci_route_enabled(&database, &route_id, false).await;
    reseal_inventory_for_digests(
        &database,
        registry_id,
        &placement,
        &objects.map(|(_, digest, size)| (digest, size)),
        1_001,
    )
    .await;
    let plan = database
        .plan_oci_gc(&plan_input("retire", 1_002, true))
        .await
        .unwrap();
    assert_eq!(plan.state, "planned");
    assert!(plan.retire_registry);
    let candidates = database
        .list_oci_gc_candidates(&plan.id, 100, None)
        .await
        .unwrap();
    assert_eq!(
        candidates
            .items
            .iter()
            .map(|candidate| candidate.digest)
            .collect::<Vec<_>>(),
        vec![manifest]
    );

    // A route re-enabled after review fails the apply closed.
    let apply_input = |idempotency_key: &str, now: i64| ApplyOciGc {
        generation_id: plan.id.clone(),
        actor_id: "retire-operator".to_string(),
        idempotency_key: idempotency_key.to_string(),
        confirmation_hash: plan.confirmation_hash,
        now,
    };
    set_oci_route_enabled(&database, &route_id, true).await;
    assert!(
        database
            .apply_oci_gc(&apply_input("retire-apply-reenabled", 1_003))
            .await
            .is_err()
    );
    assert_eq!(
        database
            .backend
            .query_opt(
                "SELECT COUNT(*) FROM oci_tags WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await
            .unwrap()
            .unwrap()
            .get::<i64>(0)
            .unwrap(),
        1
    );

    set_oci_route_enabled(&database, &route_id, false).await;
    let applied = database
        .apply_oci_gc(&apply_input("retire-apply", 1_004))
        .await
        .unwrap();
    assert_eq!(applied.state, "applying");
    assert!(applied.retire_registry);
    assert_eq!(
        database
            .backend
            .query_opt(
                "SELECT COUNT(*) FROM oci_tags WHERE registry_id = ?1",
                &vals![registry_id],
            )
            .await
            .unwrap()
            .unwrap()
            .get::<i64>(0)
            .unwrap(),
        0
    );
    assert_eq!(
        database
            .backend
            .query_opt(
                "SELECT lifecycle_state FROM oci_blobs
                 WHERE registry_id = ?1 AND digest = ?2",
                &vals![registry_id, manifest.to_string()],
            )
            .await
            .unwrap()
            .unwrap()
            .get::<String>(0)
            .unwrap(),
        "deleting"
    );
    assert!(database.oci_catalog_retired(registry_id).await.unwrap());
}

/// Seeds one frozen candidate, placement snapshot, and pending placement
/// action for a seeded run, as planning would.
async fn seed_run_action(database: &Database, run_id: &str, candidate_state: &str) {
    let digest = Sha256Digest::digest(run_id.as_bytes());
    let identity = Sha256Digest::digest(b"inventory").to_string();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_candidates
               (run_id, registry_id, digest, media_type, byte_size, object_key,
                surface_object_id, catalog_object_resource_version,
                repository_count, eligible_at, state, resource_version)
             VALUES(?1, 1, ?2, 'application/octet-stream', 1, ?3,
                    1, 1, 0, 1, ?4, 1)",
            &vals![
                run_id,
                digest.to_string(),
                crate::db::oci_blob_object_key(digest),
                candidate_state
            ],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_placement_snapshots
               (run_id, registry_id, placement_id, placement_name,
                placement_prefix, placement_resource_version,
                placement_write_spec_version, placement_observation_version,
                binding_id, binding_resource_version, binding_write_revision,
                delete_credential_purpose, delete_credential_generation,
                delete_capability_fingerprint,
                delete_capability_resource_version,
                delete_capability_observed_at, inventory_generation_id,
                inventory_digest, inventory_observed_at)
             VALUES(?1, 1, 9, 'primary', 'prefix', 2, 3, 4,
                    5, 6, 7, NULL, NULL, 'local-if-match', 8, 1,
                    'inventory', ?2, 1)",
            &vals![run_id, identity],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_placement_actions
               (id, run_id, registry_id, digest, placement_id, object_key,
                expected_hash, expected_size, expected_strong_etag,
                inventory_generation_id, inventory_entry_present, state,
                attempt_count, max_attempts, next_attempt_at, resource_version)
             VALUES(?1, ?2, 1, ?3, 9, ?4, ?3, 1, '\"etag\"',
                    'inventory', 1, 'pending', 0, 8, 1, 1)",
            &vals![
                format!("{run_id}-action"),
                run_id,
                digest.to_string(),
                crate::db::oci_blob_object_key(digest)
            ],
        )
        .await
        .unwrap();
}

async fn gc_work(database: &Database, now: i64) -> u64 {
    database
        .oci_registry_purge_blockers(1, now)
        .await
        .unwrap()
        .gc_work
}

#[tokio::test]
async fn cancelled_diagnostic_plan_stops_blocking_registry_deletion() {
    let database = Database::open_in_memory().await.unwrap();
    seed_registry(&database).await;
    let now = crate::db::unix_now();
    let registry = database.registry_by_id(1).await.unwrap().unwrap();
    database
        .begin_oci_registry_purge_fence(1, registry.resource_version, "operator", "purge", now)
        .await
        .unwrap();
    seed_run(
        &database,
        "diagnostic",
        "planned",
        now + OCI_GC_PLAN_TTL_SECONDS,
    )
    .await;
    seed_run_action(&database, "diagnostic", "planned").await;

    // The unexpired plan blocks; its never-claimable action does not add to it.
    assert_eq!(gc_work(&database, now).await, 1);
    assert!(
        database
            .delete_registry_at_version(
                1,
                registry.resource_version,
                "too-early",
                "user",
                None,
                "op"
            )
            .await
            .is_err()
    );

    let cancel = CancelOciGc {
        registry_id: 1,
        generation_id: "diagnostic".to_string(),
        expected_resource_version: 1,
        now,
    };
    let cancelled = database.cancel_oci_gc_plan(&cancel).await.unwrap();
    assert_eq!(
        (
            cancelled.state.as_str(),
            cancelled.resource_version,
            cancelled.finished_at,
            cancelled.last_error.as_deref(),
        ),
        ("aborted", 2, Some(now), Some(OCI_GC_CANCELLED_REASON))
    );
    let held: i64 = database
        .backend
        .query_opt(
            "SELECT (SELECT COUNT(*) FROM oci_gc_registry_locks)
                  + (SELECT COUNT(*) FROM oci_gc_credential_holds)",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(held, 0, "a cancelled plan holds no GC lock or credential");

    // A retried request observes the same terminal run despite its old CAS.
    assert_eq!(
        database.cancel_oci_gc_plan(&cancel).await.unwrap(),
        cancelled
    );
    assert!(
        database
            .apply_oci_gc(&ApplyOciGc {
                generation_id: "diagnostic".to_string(),
                actor_id: "actor".to_string(),
                idempotency_key: "apply-after-cancel".to_string(),
                confirmation_hash: Sha256Digest::digest(b"reviewed"),
                now,
            })
            .await
            .is_err()
    );

    assert_eq!(gc_work(&database, now).await, 0);
    assert!(
        !database
            .oci_registry_purge_blockers(1, now)
            .await
            .unwrap()
            .any()
    );
    assert!(
        database
            .delete_registry_at_version(1, registry.resource_version, "purge", "user", None, "op")
            .await
            .unwrap()
    );
    assert!(database.registry_by_id(1).await.unwrap().is_none());
}

#[tokio::test]
async fn expired_plans_stop_blocking_while_applying_work_still_blocks() {
    let database = Database::open_in_memory().await.unwrap();
    seed_registry(&database).await;
    let now = crate::db::unix_now();
    let registry = database.registry_by_id(1).await.unwrap().unwrap();
    seed_run(&database, "expired", "planned", 2).await;
    seed_run_action(&database, "expired", "planned").await;
    seed_run(&database, "fresh", "planned", now + 60).await;

    // Only the unexpired review blocks, both in the read model and in the
    // purge-fence admission predicate.
    assert_eq!(gc_work(&database, now).await, 1);
    assert!(
        database
            .begin_oci_registry_purge_fence(1, registry.resource_version, "operator", "early", now)
            .await
            .is_err()
    );
    assert_eq!(gc_work(&database, now + 60).await, 0);
    database
        .begin_oci_registry_purge_fence(1, registry.resource_version, "operator", "late", now + 60)
        .await
        .unwrap();

    // Applied work keeps blocking regardless of its review expiry: the run
    // and its unfinished physical action both count.
    seed_run(&database, "applying", "applying", 100).await;
    seed_run_action(&database, "applying", "deleting").await;
    assert_eq!(gc_work(&database, now + 60).await, 2);
}

#[tokio::test]
async fn registry_deletion_abandons_plans_and_ignores_their_frozen_actions() {
    use crate::db::PrepareRegistryDeletion;
    use crate::db::RegistryDeletionCommit;
    use crate::db::RegistryDeletionOutcome;
    use crate::db::RegistryDeletionVerdict;

    let database = Database::open_in_memory().await.unwrap();
    seed_registry(&database).await;
    let now = crate::db::unix_now();
    let registry = database.registry_by_id(1).await.unwrap().unwrap();
    seed_run(&database, "expired", "planned", 2).await;
    seed_run_action(&database, "expired", "planned").await;
    seed_run(&database, "fresh", "planned", now + 600).await;
    seed_run(&database, "aborted", "aborted", 2).await;
    seed_run_action(&database, "aborted", "planned").await;

    // Unapplied plans never need an operator: deletion abandons every planned
    // run, expired or not, and the actions they froze are not GC work.
    let readiness = database
        .registry_deletion_readiness(1, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(readiness.verdict(), RegistryDeletionVerdict::Automatic);
    assert_eq!(readiness.blockers.abandonable_gc_runs, 2);
    assert_eq!(readiness.blockers.pending_gc_actions, 0);
    assert_eq!(readiness.blockers.applying_gc_runs, 0);

    let prepared = database
        .prepare_registry_deletion(&PrepareRegistryDeletion {
            registry_id: 1,
            expected_version: registry.resource_version,
            operation_id: "registry-deletion-operation",
            actor_id: "operator",
            now,
        })
        .await
        .unwrap();
    assert_eq!(prepared.abandoned_gc_runs, ["expired", "fresh"]);
    assert!(prepared.fence_acquired);
    assert_eq!(gc_work(&database, now).await, 0);

    let outcome = database
        .commit_registry_deletion(&RegistryDeletionCommit {
            registry_id: 1,
            expected_version: registry.resource_version,
            change_id: "registry-deletion-change",
            actor_kind: "user",
            actor_id: None,
            actor_label: "operator",
            operation: None,
        })
        .await
        .unwrap();
    assert_eq!(outcome, RegistryDeletionOutcome::Deleted);
    assert!(database.registry_by_id(1).await.unwrap().is_none());
}

#[tokio::test]
async fn registry_deletion_retires_delivery_setup_workflows() {
    use crate::db::PrepareRegistryDeletion;
    use crate::db::RegistryDeletionCommit;
    use crate::db::RegistryDeletionOutcome;
    use crate::db::SurfaceTarget;

    let database = Database::open_in_memory().await.unwrap();
    seed_registry(&database).await;
    let now = crate::db::unix_now();
    let registry = database.registry_by_id(1).await.unwrap().unwrap();

    // A delivery setup workflow only records progress toward instance
    // endpoints and gateways. It does not cascade from the registry row, so
    // deletion must retire it explicitly instead of failing on the reference.
    database
        .create_delivery_workflow(
            "workflow:testing-cdn",
            &registry.scope_key,
            SurfaceTarget::Registry(1),
            "{}",
            "{}",
        )
        .await
        .unwrap();

    database
        .prepare_registry_deletion(&PrepareRegistryDeletion {
            registry_id: 1,
            expected_version: registry.resource_version,
            operation_id: "registry-deletion-operation",
            actor_id: "operator",
            now,
        })
        .await
        .unwrap();
    let outcome = database
        .commit_registry_deletion(&RegistryDeletionCommit {
            registry_id: 1,
            expected_version: registry.resource_version,
            change_id: "registry-deletion-change",
            actor_kind: "user",
            actor_id: None,
            actor_label: "operator",
            operation: None,
        })
        .await
        .unwrap();

    assert_eq!(outcome, RegistryDeletionOutcome::Deleted);
    assert!(database.registry_by_id(1).await.unwrap().is_none());
    assert!(
        database
            .delivery_workflow("workflow:testing-cdn")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn registry_deletion_is_blocked_by_applying_runs_and_their_actions() {
    use crate::db::RegistryDeletionVerdict;

    let database = Database::open_in_memory().await.unwrap();
    seed_registry(&database).await;
    let now = crate::db::unix_now();
    seed_run(&database, "applying", "applying", 2).await;
    seed_run_action(&database, "applying", "deleting").await;

    let readiness = database
        .registry_deletion_readiness(1, now)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(readiness.verdict(), RegistryDeletionVerdict::Blocked);
    assert_eq!(readiness.blockers.applying_gc_runs, 1);
    assert_eq!(readiness.blockers.pending_gc_actions, 1);
    assert!(
        readiness
            .failure_message()
            .contains("OCI GC runs are applying")
    );
}

#[tokio::test]
async fn cancellation_fails_closed_for_applying_stale_and_unknown_runs() {
    let database = Database::open_in_memory().await.unwrap();
    seed_registry(&database).await;
    seed_run(&database, "applying", "applying", 100).await;
    seed_run(&database, "planned", "planned", 100).await;
    let cancel = |generation_id: &str, expected_resource_version: i64| CancelOciGc {
        registry_id: 1,
        generation_id: generation_id.to_string(),
        expected_resource_version,
        now: 50,
    };

    let applying = database
        .cancel_oci_gc_plan(&cancel("applying", 1))
        .await
        .unwrap_err();
    assert!(format!("{applying:#}").contains("applying"));
    let stale = database
        .cancel_oci_gc_plan(&cancel("planned", 2))
        .await
        .unwrap_err();
    assert!(format!("{stale:#}").contains("stale"));
    assert!(
        database
            .cancel_oci_gc_plan(&cancel("missing", 1))
            .await
            .is_err()
    );

    for (id, state) in [("applying", "applying"), ("planned", "planned")] {
        let run = database.oci_gc_generation(1, id).await.unwrap().unwrap();
        assert_eq!((run.state.as_str(), run.resource_version), (state, 1));
    }
}

#[tokio::test]
async fn cancelling_a_terminal_run_returns_it_unchanged() {
    let database = Database::open_in_memory().await.unwrap();
    seed_registry(&database).await;
    for state in ["complete", "failed", "aborted"] {
        seed_run(&database, state, state, 100).await;
        let before = database.oci_gc_generation(1, state).await.unwrap().unwrap();

        let replayed = database
            .cancel_oci_gc_plan(&CancelOciGc {
                registry_id: 1,
                generation_id: state.to_string(),
                expected_resource_version: 7,
                now: 50,
            })
            .await
            .unwrap();
        assert_eq!(replayed, before, "{state}");
    }
}

#[tokio::test]
async fn provider_inventory_and_gc_plan_exceed_old_2000_blob_cliff() {
    use crate::backend::Statement;
    use crate::db::oci_blob_object_key;
    use sha2::Digest as _;

    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    let now = 1_000_000_i64;
    let total_blobs = 2_050_usize;

    // Build 2,050 sorted canonical OCI blobs (> old 2,000 synchronous cliff).
    let mut entries = (0..total_blobs)
        .map(|index| {
            let payload = format!("scale-blob-{index:05}");
            let digest = Sha256Digest::digest(payload.as_bytes());
            OciProviderInventoryEntryInput {
                object_key: oci_blob_object_key(digest),
                object_digest: digest,
                observed_hash: digest,
                byte_size: payload.len() as u64,
                strong_etag: format!("\"etag-{index:05}\""),
                provider_version: None,
            }
        })
        .collect::<Vec<_>>();
    entries.sort_by(|left, right| left.object_key.cmp(&right.object_key));

    // Seed active catalog rows for all 2,050 blobs so GC planning must also
    // traverse beyond the old 2,000-object cap.
    let mut seed_statements = Vec::with_capacity(total_blobs * 2);
    for (idx, entry) in entries.iter().enumerate() {
        let surface_id = 10_000 + idx as i64;
        seed_statements.push(
            Statement::new(
                "INSERT INTO surface_objects
                   (id, registry_id, object_key, object_kind, partition_key,
                    content_hash, size, lifecycle_state, created_at, updated_at)
                 VALUES (?1, ?2, ?3, 'immutable', ?4, ?5, ?6, 'active', 1, 1)",
                vals![
                    surface_id,
                    registry_id,
                    entry.object_key,
                    sha2::Sha256::digest(entry.object_key.as_bytes()).to_vec(),
                    entry.object_digest.encoded(),
                    entry.byte_size as i64
                ],
            )
            .expecting(1),
        );
        seed_statements.push(
            Statement::new(
                "INSERT INTO oci_blobs
                   (registry_id, digest, media_type, byte_size, surface_object_id,
                    quota_bytes, lifecycle_state, unreferenced_since, created_at, updated_at)
                 VALUES (?1, ?2, 'application/octet-stream', ?3, ?4, ?3, 'active', 1, 1, 1)",
                vals![
                    registry_id,
                    entry.object_digest.to_string(),
                    entry.byte_size as i64,
                    surface_id
                ],
            )
            .expecting(1),
        );
    }
    for chunk in seed_statements.chunks(400) {
        database.backend.checked_batch(chunk).await.unwrap();
    }

    // Record a fresh valid conditional-delete capability so planning succeeds.
    let delete_credential = database
        .set_binding_credential_revision(
            placement.binding_id,
            "delete",
            "secret://oci-gc/scale-delete/v1",
            0,
            &"7".repeat(64),
            "test",
        )
        .await
        .unwrap();
    let delete_credential = database
        .validate_binding_credential_revision(
            placement.binding_id,
            "delete",
            delete_credential.generation,
            "valid",
            None,
            delete_credential.head_resource_version,
        )
        .await
        .unwrap();
    let write_revision = database
        .binding_write_state(placement.binding_id)
        .await
        .unwrap()
        .unwrap()
        .current_write_revision
        .unwrap();
    let binding = database
        .binding(placement.binding_id)
        .await
        .unwrap()
        .unwrap();
    database
        .record_oci_conditional_delete_capability(&RecordOciConditionalDeleteCapability {
            binding_id: placement.binding_id,
            binding_write_revision: write_revision,
            binding_resource_version: binding.resource_version,
            delete_credential_purpose: Some("delete".into()),
            delete_credential_generation: Some(delete_credential.generation),
            capability_fingerprint: "scale-test-delete-cap".into(),
            state: "valid".into(),
            expected_resource_version: None,
            observed_at: now,
        })
        .await
        .unwrap();

    // Append the 2,050 entries in 5 chunked pages of 410 entries and seal.
    let mut generation = database
        .begin_oci_provider_inventory(&BeginOciProviderInventory {
            registry_id,
            placement_id: placement.id,
            expected_placement_resource_version: placement.resource_version,
            expected_placement_observation_version: placement.observation_version.unwrap(),
            collector_id: "scale-collector".into(),
            collector_claim_token: "scale-claim-token".into(),
            collector_lease_seconds: 600,
            idempotency_key: "scale-2050-inventory".into(),
            now,
        })
        .await
        .unwrap();
    let chunks = entries.chunks(410).collect::<Vec<_>>();
    for (page_idx, chunk) in chunks.iter().enumerate() {
        let next_cursor =
            (page_idx + 1 < chunks.len()).then(|| format!("oci-blobs-v1:page-{}", page_idx + 1));
        generation = database
            .append_oci_provider_inventory_page(&AppendOciProviderInventoryPage {
                generation_id: generation.id.clone(),
                collector_id: "scale-collector".into(),
                collector_claim_token: "scale-claim-token".into(),
                expected_checkpoint_ordinal: generation.checkpoint_ordinal,
                expected_provider_cursor: generation.provider_cursor.clone(),
                next_provider_cursor: next_cursor,
                last_listed_key: chunk.last().map(|entry| entry.object_key.clone()),
                entries: chunk.to_vec(),
                now,
                lease_seconds: 600,
            })
            .await
            .unwrap();
    }
    let sealed = database
        .complete_oci_provider_inventory(&CompleteOciProviderInventory {
            generation_id: generation.id.clone(),
            collector_id: "scale-collector".into(),
            collector_claim_token: "scale-claim-token".into(),
            expected_checkpoint_ordinal: generation.checkpoint_ordinal,
            observed_at: now,
            now,
        })
        .await
        .unwrap();
    assert_eq!(sealed.state, "complete");
    assert_eq!(sealed.object_count, total_blobs as u64);
    assert_eq!(sealed.untracked_object_count, 0);

    // Verify chunked streaming digest matches the canonical JSON array digest.
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct ExpectedEntry<'a> {
        object_key: &'a str,
        object_digest: String,
        observed_hash: String,
        byte_size: u64,
        strong_etag: &'a str,
    }
    let expected_entries = entries
        .iter()
        .map(|entry| ExpectedEntry {
            object_key: &entry.object_key,
            object_digest: entry.object_digest.to_string(),
            observed_hash: entry.observed_hash.to_string(),
            byte_size: entry.byte_size,
            strong_etag: &entry.strong_etag,
        })
        .collect::<Vec<_>>();
    let expected_digest = Sha256Digest::digest(&serde_json::to_vec(&expected_entries).unwrap());
    assert_eq!(sealed.inventory_digest, Some(expected_digest));

    // Verify GC planning succeeds across >2,000 objects and selects a bounded
    // 100-candidate frontier instead of deadlocking.
    let plan = database
        .plan_oci_gc(&PlanOciGc {
            registry_id,
            actor_id: "scale-operator".into(),
            idempotency_key: "scale-plan-1".into(),
            expected_resource_version: 0,
            now,
            retire_registry: false,
        })
        .await
        .unwrap();
    assert_eq!(plan.state, "planned");
    assert_eq!(plan.inventory_object_count, total_blobs as u64);
    assert_eq!(plan.planned_objects, super::OCI_GC_MAX_CANDIDATES as u64);
}

#[tokio::test]
async fn purge_fence_begin_bumps_registry_epoch_and_abort_succeeds_after_epoch_drift() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, _placement) = seed_inventory_topology(&database).await;
    let now = 20_000_i64;
    let registry = database.registry_by_id(registry_id).await.unwrap().unwrap();

    let begin_plan = database
        .plan_oci_registry_purge_fence(&PlanOciRegistryPurgeFence {
            registry_id,
            action: OciRegistryPurgeFenceAction::Begin,
            actor_id: "purge-operator".to_string(),
            idempotency_key: "oci1-begin-plan".to_string(),
            expected_resource_version: registry.resource_version,
            now,
        })
        .await
        .unwrap();
    assert_eq!(begin_plan.captured_mutation_epoch, 0);

    database
        .apply_oci_registry_purge_fence(&ApplyOciRegistryPurgeFence {
            plan_id: begin_plan.id.clone(),
            actor_id: "purge-operator".to_string(),
            idempotency_key: "oci1-begin-apply".to_string(),
            confirmation_hash: begin_plan.confirmation_hash,
            expected_resource_version: begin_plan.resource_version,
            now: now + 1,
        })
        .await
        .unwrap();

    // Begin must have locked and advanced oci_registry_state.mutation_epoch.
    let epoch_after_begin: i64 = database
        .backend
        .query_opt(
            "SELECT mutation_epoch FROM oci_registry_state WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(epoch_after_begin, 1);
    let fence = database
        .oci_registry_purge_fence(registry_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fence.state, "collecting");
    assert_eq!(fence.captured_mutation_epoch, 1);

    // Plan Abort, then advance mutation_epoch out-of-band before Apply:
    // Abort must still release the stuck fence cleanly without pinning epoch.
    let abort_plan = database
        .plan_oci_registry_purge_fence(&PlanOciRegistryPurgeFence {
            registry_id,
            action: OciRegistryPurgeFenceAction::Abort,
            actor_id: "purge-operator".to_string(),
            idempotency_key: "oci14-abort-plan".to_string(),
            expected_resource_version: fence.resource_version,
            now: now + 2,
        })
        .await
        .unwrap();
    database
        .backend
        .execute(
            "UPDATE oci_registry_state SET mutation_epoch = mutation_epoch + 5 WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap();

    database
        .apply_oci_registry_purge_fence(&ApplyOciRegistryPurgeFence {
            plan_id: abort_plan.id,
            actor_id: "purge-operator".to_string(),
            idempotency_key: "oci14-abort-apply".to_string(),
            confirmation_hash: abort_plan.confirmation_hash,
            expected_resource_version: abort_plan.resource_version,
            now: now + 3,
        })
        .await
        .unwrap();
    assert_eq!(
        database
            .oci_registry_purge_fence(registry_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        "aborted"
    );
}

#[tokio::test]
async fn delete_oci_repository_manifest_does_not_stamp_shared_blob_tagged_in_other_repo() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, _placement) = seed_inventory_topology(&database).await;
    let repo_a = database
        .ensure_oci_repository(
            registry_id,
            &RepositoryName::parse("shared/repo-a").unwrap(),
            1,
        )
        .await
        .unwrap();
    let repo_b = database
        .ensure_oci_repository(
            registry_id,
            &RepositoryName::parse("shared/repo-b").unwrap(),
            1,
        )
        .await
        .unwrap();

    let manifest = Sha256Digest::digest(b"shared-manifest-bytes");
    let surface_id = database
        .backend
        .execute_insert(
            "INSERT INTO surface_objects
               (registry_id, object_key, object_kind, partition_key, content_hash,
                size, lifecycle_state, created_at, updated_at, resource_version)
             VALUES (?1, ?2, 'immutable', zeroblob(32), ?3, 21, 'active', 1, 1, 1)",
            &vals![
                registry_id,
                crate::db::oci_blob_object_key(manifest),
                manifest.encoded()
            ],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_blobs
               (registry_id, digest, byte_size, media_type, surface_object_id,
                quota_bytes, lifecycle_state, created_at, updated_at, unreferenced_since)
             VALUES (?1, ?2, 21, 'application/vnd.oci.image.manifest.v1+json', ?3,
                     21, 'active', 1, 1, NULL)",
            &vals![registry_id, manifest.to_string(), surface_id],
        )
        .await
        .unwrap();
    for repo_id in [repo_a.id, repo_b.id] {
        database
            .backend
            .execute(
                "INSERT INTO oci_repository_objects
                   (repository_id, registry_id, digest, object_kind, media_type, linked_at)
                 VALUES (?1, ?2, ?3, 'manifest', 'application/vnd.oci.image.manifest.v1+json', 1)",
                &vals![repo_id, registry_id, manifest.to_string()],
            )
            .await
            .unwrap();
    }
    // Tag the manifest only in repo B; repo A holds an untagged association.
    database
        .backend
        .execute(
            "INSERT INTO oci_tags
               (repository_id, registry_id, name, digest, source_kind,
                resource_version, updated_at, created_at)
             VALUES (?1, ?2, 'v1', ?3, 'manual', 1, 10, 10)",
            &vals![repo_b.id, registry_id, manifest.to_string()],
        )
        .await
        .unwrap();

    // Deleting the untagged manifest from repo A must NOT stamp unreferenced_since
    // on the shared oci_blobs row while repo B still tags it.
    database
        .delete_oci_repository_manifest(repo_a.id, manifest, 200)
        .await
        .unwrap();

    let repo_a_link: i64 = database
        .backend
        .query(
            "SELECT COUNT(*) FROM oci_repository_objects WHERE repository_id = ?1 AND digest = ?2",
            &vals![repo_a.id, manifest.to_string()],
        )
        .await
        .unwrap()[0]
        .get(0)
        .unwrap();
    assert_eq!(repo_a_link, 0);

    let unreferenced_since: Option<i64> = database
        .backend
        .query_opt(
            "SELECT unreferenced_since FROM oci_blobs WHERE registry_id = ?1 AND digest = ?2",
            &vals![registry_id, manifest.to_string()],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(
        unreferenced_since, None,
        "shared oci_blobs row must stay referenced while another repository tags it"
    );

    // Once repo B untags and deletes the manifest too, unreferenced_since IS stamped.
    database
        .delete_oci_manual_tag(repo_b.id, &Tag::parse("v1").unwrap(), 1, "operator", 205)
        .await
        .unwrap();
    database
        .delete_oci_repository_manifest(repo_b.id, manifest, 210)
        .await
        .unwrap();
    let unreferenced_after_last_repo: Option<i64> = database
        .backend
        .query_opt(
            "SELECT unreferenced_since FROM oci_blobs WHERE registry_id = ?1 AND digest = ?2",
            &vals![registry_id, manifest.to_string()],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(unreferenced_after_last_repo, Some(205));
}

#[tokio::test]
async fn permanently_failed_applying_run_releases_registry_lock_with_leak_accounting() {
    let database = Database::open_in_memory().await.unwrap();
    seed_registry(&database).await;
    database
        .backend
        .execute(
            "UPDATE oci_registry_state SET charged_bytes = 7, charged_objects = 2
             WHERE registry_id = 1",
            &[],
        )
        .await
        .unwrap();
    seed_run(&database, "stuck-run", "applying", 100).await;
    database
        .backend
        .execute(
            "UPDATE oci_gc_runs SET planned_bytes = 7, planned_objects = 2,
                placement_action_count = 2
             WHERE id = 'stuck-run'",
            &[],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_registry_locks(registry_id, run_id, acquired_at)
             VALUES(1, 'stuck-run', 100)",
            &[],
        )
        .await
        .unwrap();
    let inventory_digest = Sha256Digest::digest(b"inventory").to_string();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_placement_snapshots
               (run_id, registry_id, placement_id, placement_name,
                placement_prefix, placement_resource_version,
                placement_write_spec_version, placement_observation_version,
                binding_id, binding_resource_version, binding_write_revision,
                delete_credential_purpose, delete_credential_generation,
                delete_capability_fingerprint,
                delete_capability_resource_version,
                delete_capability_observed_at, inventory_generation_id,
                inventory_digest, inventory_observed_at)
             VALUES('stuck-run', 1, 9, 'primary', 'prefix', 2, 3, 4,
                    5, 6, 7, NULL, NULL, 'local-if-match', 8, 1,
                    'inventory', ?1, 1)",
            &vals![inventory_digest],
        )
        .await
        .unwrap();

    let clean_digest = Sha256Digest::digest(b"one");
    let leaked_digest = Sha256Digest::digest(b"four");
    for (ordinal, digest, bytes) in [
        (1_i64, clean_digest, b"one".as_slice()),
        (2_i64, leaked_digest, b"four".as_slice()),
    ] {
        database
            .backend
            .execute(
                "INSERT INTO surface_objects
                   (id, registry_id, object_key, object_kind, partition_key,
                    content_hash, size, lifecycle_state, tombstoned_at,
                    created_at, updated_at, resource_version)
                 VALUES(?1, 1, ?2, 'immutable', zeroblob(32), ?3, ?4,
                        'tombstoned', 2, 1, 2, 1)",
                &vals![
                    ordinal,
                    crate::db::oci_blob_object_key(digest),
                    digest.encoded(),
                    i64::try_from(bytes.len()).unwrap()
                ],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_blobs
                   (registry_id, digest, byte_size, media_type, surface_object_id,
                    quota_bytes, lifecycle_state, created_at, updated_at)
                 VALUES(1, ?1, ?2, 'application/octet-stream', ?3, ?2,
                        'deleting', 1, 2)",
                &vals![
                    digest.to_string(),
                    i64::try_from(bytes.len()).unwrap(),
                    ordinal
                ],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_gc_candidates
                   (run_id, registry_id, digest, media_type, byte_size, object_key,
                    surface_object_id, catalog_object_resource_version,
                    repository_count, eligible_at, state, finalized_at,
                    last_error, resource_version)
                 VALUES('stuck-run', 1, ?1, 'application/octet-stream', ?2, ?3,
                        ?4, 1, 0, 1, 'deleting', NULL, NULL, 1)",
                &vals![
                    digest.to_string(),
                    i64::try_from(bytes.len()).unwrap(),
                    crate::db::oci_blob_object_key(digest),
                    ordinal
                ],
            )
            .await
            .unwrap();
    }

    // One confirmed_absent action and one initially pending action.
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_placement_actions
               (id, run_id, registry_id, digest, placement_id, object_key,
                expected_hash, expected_size, expected_strong_etag,
                inventory_generation_id, inventory_entry_present, state,
                attempt_count, max_attempts, next_attempt_at, confirmed_at,
                resource_version)
             VALUES('act-clean', 'stuck-run', 1, ?1, 9, ?2, ?3, 3, '\"etag1\"',
                    'inventory', 1, 'confirmed_absent', 1, 8, 100, 101, 1)",
            &vals![
                clean_digest.to_string(),
                crate::db::oci_blob_object_key(clean_digest),
                clean_digest.to_string()
            ],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_placement_actions
               (id, run_id, registry_id, digest, placement_id, object_key,
                expected_hash, expected_size, expected_strong_etag,
                inventory_generation_id, inventory_entry_present, state,
                attempt_count, max_attempts, next_attempt_at, last_error,
                resource_version)
             VALUES('act-fail', 'stuck-run', 1, ?1, 9, ?2, ?3, 4, '\"etag2\"',
                    'inventory', 1, 'pending', 0, 8, 100, NULL, 1)",
            &vals![
                leaked_digest.to_string(),
                crate::db::oci_blob_object_key(leaked_digest),
                leaked_digest.to_string()
            ],
        )
        .await
        .unwrap();

    // Non-terminal action prevents failed-run finalization.
    assert!(
        database
            .finalize_failed_oci_gc_generation("stuck-run", 200)
            .await
            .is_err()
    );

    // Transition the second action to permanently failed.
    database
        .backend
        .execute(
            "UPDATE oci_gc_placement_actions
             SET state = 'failed', attempt_count = 8, last_error = 'bucket deleted'
             WHERE id = 'act-fail'",
            &[],
        )
        .await
        .unwrap();

    // Before the lock expiry window, automatic sweep finalizes only the clean
    // candidate and preserves the maintenance requeue window for the run.
    let early_sweep = database.finalize_ready_oci_gc(200, 10).await.unwrap();
    assert_eq!(early_sweep.finalized_candidates, 1);
    assert_eq!(early_sweep.finalized_generations, 0);
    assert_eq!(
        database
            .oci_gc_generation(1, "stuck-run")
            .await
            .unwrap()
            .unwrap()
            .state,
        "applying"
    );

    // Once the lock expiry window elapses, automatic sweep releases the lock
    // and records explicit leak accounting instead of deadlocking forever.
    let expired_now = 100 + super::OCI_GC_FAILED_RUN_LOCK_EXPIRY_SECONDS;
    let recovery_sweep = database
        .finalize_ready_oci_gc(expired_now, 10)
        .await
        .unwrap();
    assert_eq!(recovery_sweep.finalized_generations, 1);

    let finished = database
        .oci_gc_generation(1, "stuck-run")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(finished.state, "failed");
    assert_eq!(finished.deleted_object_count, 1);
    assert_eq!(finished.deleted_byte_size, 3);
    assert!(
        finished
            .last_error
            .as_deref()
            .is_some_and(|detail| detail.contains("leaked objects require repair"))
    );

    // Clean candidate is complete; leaked candidate is failed with leak detail.
    let clean = database
        .oci_gc_candidate("stuck-run", clean_digest)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(clean.state, "complete");
    let leaked = database
        .oci_gc_candidate("stuck-run", leaked_digest)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(leaked.state, "failed");
    assert!(
        leaked
            .last_error
            .as_deref()
            .is_some_and(|detail| detail.contains("leaked physical object requires repair"))
    );

    // Registry lock and tombstoned catalog rows are released; mutation epoch advanced.
    let lock_count: i64 = database
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM oci_gc_registry_locks WHERE registry_id = 1",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(lock_count, 0);
    let remaining_blobs: i64 = database
        .backend
        .query_opt("SELECT COUNT(*) FROM oci_blobs WHERE registry_id = 1", &[])
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(remaining_blobs, 0);

    // Replaying failed-run finalization is idempotent.
    assert_eq!(
        database
            .finalize_failed_oci_gc_generation("stuck-run", expired_now + 1)
            .await
            .unwrap(),
        finished
    );
}

#[tokio::test]
async fn apply_oci_gc_is_rejected_while_purge_fence_is_collecting() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    seal_inventory_for_digests(&database, registry_id, &placement, &[], 50).await;

    let plan = database
        .plan_oci_gc(&PlanOciGc {
            registry_id,
            actor_id: "gc-actor".into(),
            idempotency_key: "plan-before-purge".into(),
            expected_resource_version: 0,
            now: 60,
            retire_registry: false,
        })
        .await
        .unwrap();
    assert_eq!(plan.state, "planned");

    // Simulate an active collecting purge fence at the same epoch.
    database
        .backend
        .execute(
            "INSERT INTO oci_registry_purge_fences
             (registry_id, actor_id, idempotency_key, registry_resource_version,
              captured_mutation_epoch, state, created_at, aborted_at, resource_version)
             VALUES (?1, 'purge-actor', 'purge-key', 1, ?2, 'collecting', 61, NULL, 1)",
            &vals![registry_id, plan.captured_mutation_epoch],
        )
        .await
        .unwrap();

    assert!(
        database
            .apply_oci_gc(&ApplyOciGc {
                generation_id: plan.id.clone(),
                actor_id: "gc-actor".into(),
                idempotency_key: "apply-during-purge".into(),
                confirmation_hash: plan.confirmation_hash,
                now: 62,
            })
            .await
            .is_err()
    );
    let lock_count: i64 = database
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM oci_gc_registry_locks WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(lock_count, 0);
}

#[tokio::test]
async fn untracked_adopt_repair_blocked_by_purge_fence_and_gc_lock_blocks_repair() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    let untracked = Sha256Digest::digest(b"untracked-repair-fence-test");
    seal_inventory_for_digests(&database, registry_id, &placement, &[(untracked, 15)], 50).await;

    let page = database
        .list_untracked_oci_provider_inventory(registry_id, None, 10)
        .await
        .unwrap();
    let entry = &page.items[0];

    // Active collecting purge fence blocks Adopt repair plans.
    database
        .backend
        .execute(
            "INSERT INTO oci_registry_purge_fences
             (registry_id, actor_id, idempotency_key, registry_resource_version,
              captured_mutation_epoch, state, created_at, aborted_at, resource_version)
             VALUES (?1, 'purge-actor', 'purge-adopt-block', 1, ?2, 'collecting', 55, NULL, 1)",
            &vals![registry_id, page.captured_mutation_epoch],
        )
        .await
        .unwrap();
    assert!(
        database
            .plan_oci_untracked_repair(&PlanOciUntrackedRepair {
                registry_id,
                placement_id: entry.placement_id,
                inventory_generation_id: entry.inventory_generation_id.clone(),
                object_key: entry.object_key.clone(),
                repair_kind: OciUntrackedRepairKind::Adopt,
                adopt_media_type: Some(MediaType::parse("application/octet-stream").unwrap()),
                actor_id: "repair-actor".into(),
                idempotency_key: "adopt-during-purge".into(),
                expected_mutation_epoch: page.captured_mutation_epoch,
                now: 56,
            })
            .await
            .is_err()
    );

    // Remove purge fence, plan a Delete repair, then acquire an OCI GC lock
    // and verify apply_oci_untracked_repair is rejected while the GC lock exists.
    database
        .backend
        .execute(
            "DELETE FROM oci_registry_purge_fences WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap();
    let repair = database
        .plan_oci_untracked_repair(&PlanOciUntrackedRepair {
            registry_id,
            placement_id: entry.placement_id,
            inventory_generation_id: entry.inventory_generation_id.clone(),
            object_key: entry.object_key.clone(),
            repair_kind: OciUntrackedRepairKind::Delete,
            adopt_media_type: None,
            actor_id: "repair-actor".into(),
            idempotency_key: "delete-before-lock".into(),
            expected_mutation_epoch: page.captured_mutation_epoch,
            now: 57,
        })
        .await
        .unwrap();
    seed_run_for_registry(&database, registry_id, "blocking-gc", "applying", 1_000).await;
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_registry_locks (registry_id, run_id, acquired_at)
             VALUES (?1, 'blocking-gc', 58)",
            &vals![registry_id],
        )
        .await
        .unwrap();
    assert!(
        database
            .apply_oci_untracked_repair(&ApplyOciUntrackedRepair {
                plan_id: repair.id,
                actor_id: "repair-actor".into(),
                idempotency_key: "apply-during-gc-lock".into(),
                confirmation_hash: repair.confirmation_hash,
                expected_resource_version: repair.resource_version,
                now: 59,
            })
            .await
            .is_err()
    );
}

#[tokio::test]
async fn delete_oci_repository_manifest_does_not_stamp_leased_or_uploading_digest() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, _placement) = seed_inventory_topology(&database).await;
    let repo = database
        .ensure_oci_repository(registry_id, &RepositoryName::parse("app").unwrap(), 10)
        .await
        .unwrap();
    let leased_digest = Sha256Digest::digest(b"leased-manifest");
    let uploading_digest = Sha256Digest::digest(b"uploading-manifest");

    for (idx, digest) in [(801_i64, leased_digest), (802_i64, uploading_digest)] {
        database
            .backend
            .execute(
                "INSERT INTO surface_objects
                   (id, registry_id, object_key, object_kind, partition_key,
                    content_hash, size, lifecycle_state, created_at, updated_at,
                    resource_version)
                 VALUES (?1, ?2, ?3, 'immutable', zeroblob(32), ?4, 16, 'active', 10, 10, 1)",
                &vals![
                    idx,
                    registry_id,
                    crate::db::oci_blob_object_key(digest),
                    digest.to_string()
                ],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_blobs
                   (registry_id, digest, surface_object_id, byte_size, quota_bytes,
                    media_type, lifecycle_state, unreferenced_since, created_at, updated_at)
                 VALUES (?1, ?2, ?3, 16, 16, 'application/vnd.oci.image.manifest.v1+json',
                         'active', NULL, 10, 10)",
                &vals![registry_id, digest.to_string(), idx],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_repository_objects
                   (registry_id, repository_id, digest, object_kind, linked_at)
                 VALUES (?1, ?2, ?3, 'manifest', 10)",
                &vals![registry_id, repo.id, digest.to_string()],
            )
            .await
            .unwrap();
    }

    // Active pull lease protects leased_digest from unreferenced_since stamping.
    database
        .backend
        .execute(
            "INSERT INTO oci_leases
               (id, registry_id, digest, lease_kind, expires_at, created_at)
             VALUES ('lease-1', ?1, ?2, 'pull', 500, 10)",
            &vals![registry_id, leased_digest.to_string()],
        )
        .await
        .unwrap();
    // Active upload session protects uploading_digest from unreferenced_since stamping.
    database
        .begin_oci_upload(&BeginOciUpload {
            registry_id,
            repository_id: repo.id,
            publication_id: None,
            writer_id: "writer-1".into(),
            token_id: "token-1".into(),
            idempotency_key: "upload-protects-digest".into(),
            expected_digest: Some(uploading_digest),
            expected_size: Some(16),
            maximum_size: 16,
            now: 10,
            expires_at: 500,
        })
        .await
        .unwrap();

    database
        .delete_oci_repository_manifest(repo.id, leased_digest, 20)
        .await
        .unwrap();
    database
        .delete_oci_repository_manifest(repo.id, uploading_digest, 21)
        .await
        .unwrap();

    for digest in [leased_digest, uploading_digest] {
        let stamped: Option<i64> = database
            .backend
            .query_opt(
                "SELECT unreferenced_since FROM oci_blobs
                 WHERE registry_id = ?1 AND digest = ?2",
                &vals![registry_id, digest.to_string()],
            )
            .await
            .unwrap()
            .unwrap()
            .get(0)
            .unwrap();
        assert_eq!(
            stamped, None,
            "leased or uploading digest must not be stamped unreferenced_since"
        );
    }
}

#[tokio::test]
async fn stalled_pending_and_expired_claimed_oci_gc_actions_fail_and_release_lock() {
    let database = Database::open_in_memory().await.unwrap();
    seed_registry(&database).await;
    database
        .backend
        .execute(
            "UPDATE oci_registry_state
             SET charged_bytes = 10, charged_objects = 2, updated_at = 10
             WHERE registry_id = 1",
            &[],
        )
        .await
        .unwrap();
    seed_run(&database, "stalled-run", "applying", 100).await;
    database
        .backend
        .execute(
            "UPDATE oci_gc_runs
             SET planned_bytes = 10, planned_objects = 2,
                 placement_action_count = 2, applied_at = 100
             WHERE id = 'stalled-run'",
            &[],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_registry_locks (registry_id, run_id, acquired_at)
             VALUES (1, 'stalled-run', 100)",
            &[],
        )
        .await
        .unwrap();
    let inventory_digest = Sha256Digest::digest(b"stalled-inv").to_string();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_placement_snapshots
               (run_id, registry_id, placement_id, placement_name,
                placement_prefix, placement_resource_version,
                placement_write_spec_version, placement_observation_version,
                binding_id, binding_resource_version, binding_write_revision,
                delete_credential_purpose, delete_credential_generation,
                delete_capability_fingerprint,
                delete_capability_resource_version,
                delete_capability_observed_at, inventory_generation_id,
                inventory_digest, inventory_observed_at)
             VALUES ('stalled-run', 1, 9, 'primary', 'prefix', 2, 3, 4,
                     5, 6, 7, NULL, NULL, 'local-if-match', 8, 1,
                     'inv-1', ?1, 1)",
            &vals![inventory_digest],
        )
        .await
        .unwrap();

    let pending_digest = Sha256Digest::digest(b"stalled-pending");
    let claimed_digest = Sha256Digest::digest(b"stalled-claimed");
    for (id, digest, size) in [(901_i64, pending_digest, 4_i64), (902, claimed_digest, 6)] {
        database
            .backend
            .execute(
                "INSERT INTO surface_objects
                   (id, registry_id, object_key, object_kind, partition_key,
                    content_hash, size, lifecycle_state, tombstoned_at,
                    created_at, updated_at, resource_version)
                 VALUES (?1, 1, ?2, 'immutable', zeroblob(32), ?3, ?4,
                         'tombstoned', 100, 10, 100, 1)",
                &vals![
                    id,
                    crate::db::oci_blob_object_key(digest),
                    digest.encoded(),
                    size
                ],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_blobs
                   (registry_id, digest, byte_size, media_type, surface_object_id,
                    quota_bytes, lifecycle_state, created_at, updated_at)
                 VALUES (1, ?1, ?2, 'application/octet-stream', ?3, ?2,
                         'deleting', 10, 100)",
                &vals![digest.to_string(), size, id],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_gc_candidates
                   (run_id, registry_id, digest, media_type, byte_size, object_key,
                    surface_object_id, catalog_object_resource_version,
                    repository_count, eligible_at, state, finalized_at,
                    last_error, resource_version)
                 VALUES ('stalled-run', 1, ?1, 'application/octet-stream', ?2, ?3,
                         ?4, 1, 0, 1, 'deleting', NULL, NULL, 1)",
                &vals![
                    digest.to_string(),
                    size,
                    crate::db::oci_blob_object_key(digest),
                    id
                ],
            )
            .await
            .unwrap();
    }
    // One action stuck pending, one stuck claimed with an expired lease.
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_placement_actions
               (id, run_id, registry_id, digest, placement_id, object_key,
                expected_hash, expected_size, expected_strong_etag,
                inventory_generation_id, inventory_entry_present, state,
                worker_id, claim_token, lease_expires_at, attempt_count,
                max_attempts, next_attempt_at, confirmed_at, last_error,
                resource_version)
             VALUES
               ('stalled-act-pending', 'stalled-run', 1, ?1, 9, ?2, ?1, 4, '\"e1\"',
                'inv-1', 1, 'pending', NULL, NULL, NULL, 0, 8, 100, NULL, NULL, 1),
               ('stalled-act-claimed', 'stalled-run', 1, ?3, 9, ?4, ?3, 6, '\"e2\"',
                'inv-1', 1, 'claimed', 'dead-worker', 'dead-token', 500, 1, 8, 100,
                NULL, NULL, 2)",
            &vals![
                pending_digest.to_string(),
                crate::db::oci_blob_object_key(pending_digest),
                claimed_digest.to_string(),
                crate::db::oci_blob_object_key(claimed_digest)
            ],
        )
        .await
        .unwrap();

    let expired_now = 100 + super::OCI_GC_FAILED_RUN_LOCK_EXPIRY_SECONDS;
    let sweep = database
        .finalize_ready_oci_gc(expired_now, 10)
        .await
        .unwrap();
    assert_eq!(sweep.finalized_generations, 1);

    let finished = database
        .oci_gc_generation(1, "stalled-run")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(finished.state, "failed");
    let lock_count: i64 = database
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM oci_gc_registry_locks WHERE registry_id = 1",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(lock_count, 0);
}

#[tokio::test]
async fn cancel_oci_gc_plan_cancels_stalled_applying_run_without_live_claims() {
    let database = Database::open_in_memory().await.unwrap();
    seed_registry(&database).await;
    database
        .backend
        .execute(
            "UPDATE oci_registry_state
             SET charged_bytes = 5, charged_objects = 1, updated_at = 10
             WHERE registry_id = 1",
            &[],
        )
        .await
        .unwrap();
    seed_run(&database, "cancel-stalled", "applying", 100).await;
    database
        .backend
        .execute(
            "UPDATE oci_gc_runs
             SET planned_bytes = 5, planned_objects = 1,
                 placement_action_count = 1, applied_at = 100
             WHERE id = 'cancel-stalled'",
            &[],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_registry_locks (registry_id, run_id, acquired_at)
             VALUES (1, 'cancel-stalled', 100)",
            &[],
        )
        .await
        .unwrap();
    let inventory_digest = Sha256Digest::digest(b"cancel-stalled-inv").to_string();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_placement_snapshots
               (run_id, registry_id, placement_id, placement_name,
                placement_prefix, placement_resource_version,
                placement_write_spec_version, placement_observation_version,
                binding_id, binding_resource_version, binding_write_revision,
                delete_credential_purpose, delete_credential_generation,
                delete_capability_fingerprint,
                delete_capability_resource_version,
                delete_capability_observed_at, inventory_generation_id,
                inventory_digest, inventory_observed_at)
             VALUES ('cancel-stalled', 1, 9, 'primary', 'prefix', 2, 3, 4,
                     5, 6, 7, NULL, NULL, 'local-if-match', 8, 1,
                     'inv-1', ?1, 1)",
            &vals![inventory_digest],
        )
        .await
        .unwrap();
    let digest = Sha256Digest::digest(b"cancel-stalled-applying");
    database
        .backend
        .execute(
            "INSERT INTO surface_objects
               (id, registry_id, object_key, object_kind, partition_key,
                content_hash, size, lifecycle_state, tombstoned_at,
                created_at, updated_at, resource_version)
             VALUES (911, 1, ?1, 'immutable', zeroblob(32), ?2, 5, 'tombstoned',
                     100, 10, 100, 1)",
            &vals![crate::db::oci_blob_object_key(digest), digest.encoded()],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_blobs
               (registry_id, digest, byte_size, media_type, surface_object_id,
                quota_bytes, lifecycle_state, created_at, updated_at)
             VALUES (1, ?1, 5, 'application/octet-stream', 911, 5,
                     'deleting', 10, 100)",
            &vals![digest.to_string()],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_candidates
               (run_id, registry_id, digest, media_type, byte_size, object_key,
                surface_object_id, catalog_object_resource_version,
                repository_count, eligible_at, state, finalized_at,
                last_error, resource_version)
             VALUES ('cancel-stalled', 1, ?1, 'application/octet-stream', 5, ?2,
                     911, 1, 0, 1, 'deleting', NULL, NULL, 1)",
            &vals![digest.to_string(), crate::db::oci_blob_object_key(digest)],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_placement_actions
               (id, run_id, registry_id, digest, placement_id, object_key,
                expected_hash, expected_size, expected_strong_etag,
                inventory_generation_id, inventory_entry_present, state,
                worker_id, claim_token, lease_expires_at, attempt_count,
                max_attempts, next_attempt_at, confirmed_at, last_error,
                resource_version)
             VALUES ('cs-act-1', 'cancel-stalled', 1, ?1, 9, ?2, ?1, 5, '\"e1\"',
                     'inv-1', 1, 'claimed', 'w1', 't1', 200000, 1, 8, 100,
                     NULL, NULL, 2)",
            &vals![digest.to_string(), crate::db::oci_blob_object_key(digest)],
        )
        .await
        .unwrap();

    let past_deadline = 100 + super::OCI_GC_FAILED_RUN_LOCK_EXPIRY_SECONDS;
    // Live unexpired claim (lease_expires_at = 200_000 > past_deadline) MUST
    // still fail closed.
    assert!(
        database
            .cancel_oci_gc_plan(&CancelOciGc {
                registry_id: 1,
                generation_id: "cancel-stalled".into(),
                expected_resource_version: 1,
                now: past_deadline,
            })
            .await
            .is_err()
    );

    // Once the live claim expires, explicit operator cancellation settles the
    // stalled applying run and releases the registry lock.
    let settled = database
        .cancel_oci_gc_plan(&CancelOciGc {
            registry_id: 1,
            generation_id: "cancel-stalled".into(),
            expected_resource_version: 1,
            now: 200_000,
        })
        .await
        .unwrap();
    assert_eq!(settled.state, "failed");
    let lock_count: i64 = database
        .backend
        .query_opt(
            "SELECT COUNT(*) FROM oci_gc_registry_locks WHERE registry_id = 1",
            &[],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(lock_count, 0);
}

#[tokio::test]
async fn enabling_oci_namespace_bumps_mutation_epoch_and_invalidates_retiring_plan() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    seal_inventory_for_digests(&database, registry_id, &placement, &[], 50).await;

    let plan = database
        .plan_oci_gc(&PlanOciGc {
            registry_id,
            actor_id: "retire-actor".into(),
            idempotency_key: "plan-retire-ns".into(),
            expected_resource_version: 0,
            now: 60,
            retire_registry: true,
        })
        .await
        .unwrap();
    assert_eq!(plan.state, "planned");

    let epoch_before: i64 = database
        .backend
        .query_opt(
            "SELECT mutation_epoch FROM oci_registry_state WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();

    // Enabling the OCI namespace bumps mutation_epoch.
    assert!(
        database
            .set_registry_oci_namespace(registry_id, true, 0)
            .await
            .unwrap()
    );
    let epoch_after: i64 = database
        .backend
        .query_opt(
            "SELECT mutation_epoch FROM oci_registry_state WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(epoch_after, epoch_before + 1);

    // Even after disabling the namespace again, the stale retiring plan cannot apply.
    assert!(
        database
            .set_registry_oci_namespace(registry_id, false, 1)
            .await
            .unwrap()
    );
    assert!(
        database
            .apply_oci_gc(&ApplyOciGc {
                generation_id: plan.id,
                actor_id: "retire-actor".into(),
                idempotency_key: "apply-stale-retire".into(),
                confirmation_hash: plan.confirmation_hash,
                now: 65,
            })
            .await
            .is_err()
    );
}

#[tokio::test]
async fn inline_oci_gc_plan_stamps_unreferenced_since_atomically_under_epoch_guard() {
    let database = Database::open_in_memory().await.unwrap();
    seed_registry(&database).await;
    let digest = Sha256Digest::digest(b"epoch-guarded-unreferenced");
    database
        .backend
        .execute(
            "INSERT INTO surface_objects
               (id, registry_id, object_key, object_kind, partition_key,
                content_hash, size, lifecycle_state, created_at, updated_at,
                resource_version)
             VALUES (921, 1, ?1, 'immutable', zeroblob(32), ?2, 12, 'active', 10, 10, 1)",
            &vals![crate::db::oci_blob_object_key(digest), digest.encoded()],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_blobs
               (registry_id, digest, byte_size, media_type, surface_object_id,
                quota_bytes, lifecycle_state, unreferenced_since, created_at, updated_at)
             VALUES (1, ?1, 12, 'application/octet-stream', 921, 12,
                     'active', NULL, 10, 10)",
            &vals![digest.to_string()],
        )
        .await
        .unwrap();

    // Collecting newly-unreferenced digests is pure read-only (OCI-3): it MUST
    // NOT mutate `oci_blobs.unreferenced_since` before atomic plan persistence.
    let mut blockers = Vec::new();
    let newly_unreferenced = database
        .collect_newly_unreferenced_oci_digests(
            1,
            &std::collections::BTreeSet::new(),
            &mut blockers,
        )
        .await
        .unwrap();
    assert_eq!(newly_unreferenced, vec![digest.to_string()]);
    let before_persist: Option<i64> = database
        .backend
        .query_opt(
            "SELECT unreferenced_since FROM oci_blobs WHERE registry_id = 1 AND digest = ?1",
            &vals![digest.to_string()],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(before_persist, None);

    // Advance mutation_epoch to 5; persisting a plan captured at stale epoch 4
    // must fail closed and leave `unreferenced_since` untouched (OCI-3).
    database
        .backend
        .execute(
            "UPDATE oci_registry_state SET mutation_epoch = 5 WHERE registry_id = 1",
            &[],
        )
        .await
        .unwrap();
    let policy = database.effective_oci_gc_policy_for_test(1).await.unwrap();
    let stale_input = PlanOciGc {
        registry_id: 1,
        actor_id: "gc-op".into(),
        idempotency_key: "stale-epoch-plan".into(),
        expected_resource_version: policy.resource_version,
        retire_registry: false,
        now: 100,
    };
    assert!(
        database
            .persist_oci_gc_plan(
                &stale_input,
                4,
                &policy,
                &std::collections::BTreeSet::new(),
                &[],
                &[],
                &[],
                &[],
                &newly_unreferenced,
                0,
            )
            .await
            .is_err()
    );
    let stamped_stale: Option<i64> = database
        .backend
        .query_opt(
            "SELECT unreferenced_since FROM oci_blobs WHERE registry_id = 1 AND digest = ?1",
            &vals![digest.to_string()],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(stamped_stale, None);

    // Persisting at the matching epoch 5 stamps `unreferenced_since` atomically
    // inside the single planning batch.
    let current_input = PlanOciGc {
        registry_id: 1,
        actor_id: "gc-op".into(),
        idempotency_key: "current-epoch-plan".into(),
        expected_resource_version: policy.resource_version,
        retire_registry: false,
        now: 100,
    };
    database
        .persist_oci_gc_plan(
            &current_input,
            5,
            &policy,
            &std::collections::BTreeSet::new(),
            &[],
            &[],
            &[],
            &[],
            &newly_unreferenced,
            0,
        )
        .await
        .unwrap();
    let stamped_current: Option<i64> = database
        .backend
        .query_opt(
            "SELECT unreferenced_since FROM oci_blobs WHERE registry_id = 1 AND digest = ?1",
            &vals![digest.to_string()],
        )
        .await
        .unwrap()
        .unwrap()
        .get(0)
        .unwrap();
    assert_eq!(stamped_current, Some(100));
}

#[tokio::test]
async fn plan_oci_gc_does_not_stamp_tagged_manifest_children_and_grants_full_grace_after_untag() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    let repo = database
        .ensure_oci_repository(registry_id, &RepositoryName::parse("app").unwrap(), 10)
        .await
        .unwrap();

    let manifest_digest = Sha256Digest::digest(b"tagged-manifest-body");
    let config_digest = Sha256Digest::digest(b"tagged-config-body");
    let layer_digest = Sha256Digest::digest(b"tagged-layer-body");

    for (obj_id, digest, media_type) in [
        (
            931_i64,
            manifest_digest,
            "application/vnd.oci.image.manifest.v1+json",
        ),
        (
            932_i64,
            config_digest,
            "application/vnd.oci.image.config.v1+json",
        ),
        (
            933_i64,
            layer_digest,
            "application/vnd.oci.image.layer.v1.tar+gzip",
        ),
    ] {
        database
            .backend
            .execute(
                "INSERT INTO surface_objects
                   (id, registry_id, object_key, object_kind, partition_key,
                    content_hash, size, lifecycle_state, created_at, updated_at,
                    resource_version)
                 VALUES (?1, ?2, ?3, 'immutable', zeroblob(32), ?4, 32, 'active', 10, 10, 1)",
                &vals![
                    obj_id,
                    registry_id,
                    crate::db::oci_blob_object_key(digest),
                    digest.encoded()
                ],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_blobs
                   (registry_id, digest, byte_size, media_type, surface_object_id,
                    quota_bytes, lifecycle_state, unreferenced_since, created_at, updated_at)
                 VALUES (?1, ?2, 32, ?3, ?4, 32, 'active', NULL, 10, 10)",
                &vals![registry_id, digest.to_string(), media_type, obj_id],
            )
            .await
            .unwrap();
    }
    database
        .backend
        .execute(
            "INSERT INTO oci_manifests
               (registry_id, digest, media_type, artifact_type, config_digest,
                subject_digest, byte_size, schema_version, annotations_json,
                descriptor_count, created_at)
             VALUES (?1, ?2, 'application/vnd.oci.image.manifest.v1+json', NULL, ?3, NULL, 32, 2, '{}', 2, 10)",
            &vals![
                registry_id,
                manifest_digest.to_string(),
                config_digest.to_string()
            ],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_descriptor_edges
               (registry_id, manifest_digest, edge_role, ordinal, target_digest,
                media_type, byte_size, annotations_json)
             VALUES
               (?1, ?2, 'config', 0, ?3, 'application/vnd.oci.image.config.v1+json', 32, '{}'),
               (?1, ?2, 'layer', 0, ?4, 'application/vnd.oci.image.layer.v1.tar+gzip', 32, '{}')",
            &vals![
                registry_id,
                manifest_digest.to_string(),
                config_digest.to_string(),
                layer_digest.to_string()
            ],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_repository_objects
               (repository_id, registry_id, digest, object_kind, media_type, linked_at)
             VALUES (?1, ?2, ?3, 'manifest', 'application/vnd.oci.image.manifest.v1+json', 10)",
            &vals![repo.id, registry_id, manifest_digest.to_string()],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_tags
               (repository_id, registry_id, name, digest, source_kind,
                resource_version, created_at, updated_at)
             VALUES (?1, ?2, 'v1', ?3, 'manual', 1, 10, 10)",
            &vals![repo.id, registry_id, manifest_digest.to_string()],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_retention_policies
               (registry_id, untagged_grace_seconds, tag_history_limit,
                deleted_tag_history_seconds, recent_manual_tag_revisions,
                retain_referrers, resource_version, updated_at)
             VALUES (?1, 3600, 0, 0, 0, 0, 1, 10)",
            &vals![registry_id],
        )
        .await
        .unwrap();

    // Seed provider inventory so GC planning completes cleanly.
    let mut entries = vec![
        (manifest_digest, "\"m-etag\""),
        (config_digest, "\"c-etag\""),
        (layer_digest, "\"l-etag\""),
    ];
    entries.sort_by_key(|(digest, _)| crate::db::oci_blob_object_key(*digest));
    let inv = database
        .begin_oci_provider_inventory(&BeginOciProviderInventory {
            registry_id,
            placement_id: placement.id,
            expected_placement_resource_version: placement.resource_version,
            expected_placement_observation_version: placement.observation_version.unwrap(),
            collector_id: "col-new-oci-1".into(),
            collector_claim_token: "tok-new-oci-1".into(),
            collector_lease_seconds: 100,
            idempotency_key: "inv-new-oci-1".into(),
            now: 100,
        })
        .await
        .unwrap();
    let last_key = crate::db::oci_blob_object_key(entries.last().unwrap().0);
    database
        .append_oci_provider_inventory_page(&AppendOciProviderInventoryPage {
            generation_id: inv.id.clone(),
            collector_id: "col-new-oci-1".into(),
            collector_claim_token: "tok-new-oci-1".into(),
            expected_checkpoint_ordinal: 0,
            expected_provider_cursor: None,
            next_provider_cursor: None,
            last_listed_key: Some(last_key),
            entries: entries
                .into_iter()
                .map(|(digest, etag)| OciProviderInventoryEntryInput {
                    provider_version: None,
                    object_key: crate::db::oci_blob_object_key(digest),
                    object_digest: digest,
                    observed_hash: digest,
                    byte_size: 32,
                    strong_etag: etag.to_string(),
                })
                .collect(),
            now: 101,
            lease_seconds: 100,
        })
        .await
        .unwrap();
    database
        .complete_oci_provider_inventory(&CompleteOciProviderInventory {
            generation_id: inv.id,
            collector_id: "col-new-oci-1".into(),
            collector_claim_token: "tok-new-oci-1".into(),
            expected_checkpoint_ordinal: 1,
            observed_at: 101,
            now: 102,
        })
        .await
        .unwrap();

    // Run plan_oci_gc while the manifest is tagged at t = 1_000.
    // Neither config nor layer may be stamped unreferenced_since (NEW-OCI-1).
    let plan_while_tagged = database
        .plan_oci_gc(&PlanOciGc {
            registry_id,
            actor_id: "gc-op".into(),
            idempotency_key: "gc-tagged-1".into(),
            expected_resource_version: 1,
            retire_registry: false,
            now: 1_000,
        })
        .await
        .unwrap();
    assert_eq!(plan_while_tagged.planned_objects, 0);

    for digest in [manifest_digest, config_digest, layer_digest] {
        let stamped: Option<i64> = database
            .backend
            .query_opt(
                "SELECT unreferenced_since FROM oci_blobs WHERE registry_id = ?1 AND digest = ?2",
                &vals![registry_id, digest.to_string()],
            )
            .await
            .unwrap()
            .unwrap()
            .get(0)
            .unwrap();
        assert_eq!(
            stamped, None,
            "live tagged manifest or child {digest} must not be stamped unreferenced_since"
        );
    }

    // Untag the manifest at t = 100_000 (well after grace from t = 1_000).
    // Children must receive a fresh unreferenced_since >= 100_000 (full grace!).
    database
        .delete_oci_manual_tag(
            repo.id,
            &aos_oci_types::Tag::parse("v1").unwrap(),
            1,
            "gc-op",
            100_000,
        )
        .await
        .unwrap();
    let plan_after_untag = database
        .plan_oci_gc(&PlanOciGc {
            registry_id,
            actor_id: "gc-op".into(),
            idempotency_key: "gc-untagged-2".into(),
            expected_resource_version: 1,
            retire_registry: false,
            now: 100_010,
        })
        .await
        .unwrap();
    assert_eq!(
        plan_after_untag.planned_objects, 0,
        "untagged manifest and children must remain protected during full grace period"
    );
    for child in [config_digest, layer_digest] {
        let stamped: Option<i64> = database
            .backend
            .query_opt(
                "SELECT unreferenced_since FROM oci_blobs WHERE registry_id = ?1 AND digest = ?2",
                &vals![registry_id, child.to_string()],
            )
            .await
            .unwrap()
            .unwrap()
            .get(0)
            .unwrap();
        assert_eq!(
            stamped,
            Some(100_010),
            "child {child} must receive full grace starting after untagging"
        );
    }
}

#[tokio::test]
async fn enabling_oci_namespace_or_route_is_refused_under_gc_lock_or_purge_fence() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, _placement) = seed_inventory_topology(&database).await;

    // Seed an active applying GC lock on registry_id.
    seed_run_for_registry(&database, registry_id, "gc-lock-oci18", "applying", 1_000).await;
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_registry_locks (registry_id, run_id, acquired_at)
             VALUES (?1, 'gc-lock-oci18', 100)",
            &vals![registry_id],
        )
        .await
        .unwrap();

    // Enabling an OCI namespace must FAIL while the GC lock is held (OCI-18).
    assert!(
        database
            .set_registry_oci_namespace(registry_id, true, 0)
            .await
            .is_err(),
        "set_registry_oci_namespace must fail under active GC lock"
    );
    assert!(
        !database
            .registry_oci_namespace(registry_id)
            .await
            .unwrap()
            .enabled
    );

    // Swap GC lock for a collecting purge fence: enabling must STILL fail (OCI-18).
    database
        .backend
        .execute(
            "DELETE FROM oci_gc_registry_locks WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_registry_purge_fences
               (registry_id, actor_id, idempotency_key, registry_resource_version,
                captured_mutation_epoch, state, created_at, aborted_at, resource_version)
             VALUES (?1, 'op', 'fence-oci18', 1, 0, 'collecting', 105, NULL, 1)",
            &vals![registry_id],
        )
        .await
        .unwrap();
    assert!(
        database
            .set_registry_oci_namespace(registry_id, true, 0)
            .await
            .is_err(),
        "set_registry_oci_namespace must fail under collecting purge fence"
    );

    // Once the purge fence is cleared, enabling succeeds and advances mutation_epoch.
    database
        .backend
        .execute(
            "DELETE FROM oci_registry_purge_fences WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap();
    assert!(
        database
            .set_registry_oci_namespace(registry_id, true, 0)
            .await
            .unwrap()
    );
    assert!(
        database
            .registry_oci_namespace(registry_id)
            .await
            .unwrap()
            .enabled
    );
}

#[tokio::test]
async fn untracked_repair_protects_claimed_uploads_and_expires_stalled_plans() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    let repo = database
        .ensure_oci_repository(registry_id, &RepositoryName::parse("app").unwrap(), 10)
        .await
        .unwrap();

    // Create an active upload holding an oci_blob_claims row for claimed_digest.
    let claimed_digest = Sha256Digest::digest(b"in-flight-claimed-blob");
    let upload = database
        .begin_oci_upload(&crate::db::BeginOciUpload {
            registry_id,
            repository_id: repo.id,
            publication_id: None,
            writer_id: "w1".into(),
            token_id: "t1".into(),
            idempotency_key: "u-claim-protect".into(),
            expected_digest: Some(claimed_digest),
            expected_size: Some(10),
            maximum_size: 100,
            now: 20,
            expires_at: 200,
        })
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_blob_claims (registry_id, digest, upload_id, claimed_at)
             VALUES (?1, ?2, ?3, 21)",
            &vals![registry_id, claimed_digest.to_string(), upload.id],
        )
        .await
        .unwrap();

    // Inventory must REFUSE classifying a claimed in-flight upload as 'untracked' (NEW-OCI-4).
    let inv_claimed = database
        .begin_oci_provider_inventory(&BeginOciProviderInventory {
            registry_id,
            placement_id: placement.id,
            expected_placement_resource_version: placement.resource_version,
            expected_placement_observation_version: placement.observation_version.unwrap(),
            collector_id: "col-claim".into(),
            collector_claim_token: "tok-claim".into(),
            collector_lease_seconds: 100,
            idempotency_key: "inv-claim".into(),
            now: 25,
        })
        .await
        .unwrap();
    assert!(
        database
            .append_oci_provider_inventory_page(&AppendOciProviderInventoryPage {
                generation_id: inv_claimed.id.clone(),
                collector_id: "col-claim".into(),
                collector_claim_token: "tok-claim".into(),
                expected_checkpoint_ordinal: 0,
                expected_provider_cursor: None,
                next_provider_cursor: None,
                last_listed_key: Some(crate::db::oci_blob_object_key(claimed_digest)),
                entries: vec![OciProviderInventoryEntryInput {
                    provider_version: None,
                    object_key: crate::db::oci_blob_object_key(claimed_digest),
                    object_digest: claimed_digest,
                    observed_hash: claimed_digest,
                    byte_size: 10,
                    strong_etag: "\"claimed-etag\"".into(),
                }],
                now: 26,
                lease_seconds: 100,
            })
            .await
            .is_err(),
        "in-flight claimed blob must never be inserted as untracked inventory"
    );

    // Empty inventory page must ALSO fail immediately if mutation_epoch advanced (OCI-15).
    database
        .backend
        .execute(
            "UPDATE oci_registry_state SET mutation_epoch = mutation_epoch + 1 WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap();
    assert!(
        database
            .append_oci_provider_inventory_page(&AppendOciProviderInventoryPage {
                generation_id: inv_claimed.id.clone(),
                collector_id: "col-claim".into(),
                collector_claim_token: "tok-claim".into(),
                expected_checkpoint_ordinal: 0,
                expected_provider_cursor: None,
                next_provider_cursor: None,
                last_listed_key: None,
                entries: vec![],
                now: 27,
                lease_seconds: 100,
            })
            .await
            .is_err(),
        "empty inventory page must check mutation_epoch immediately (OCI-15)"
    );

    database
        .fail_oci_provider_inventory(
            &inv_claimed.id,
            "col-claim",
            "tok-claim",
            inv_claimed.resource_version,
            "epoch drifted",
            28,
        )
        .await
        .unwrap();

    // Clean up upload & claim, then verify stalled repair plan expiration (NEW-OCI-3).
    database
        .backend
        .execute(
            "DELETE FROM oci_blob_claims WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "UPDATE oci_upload_sessions SET state = 'cancelled', finished_at = 28 WHERE id = ?1",
            &vals![upload.id],
        )
        .await
        .unwrap();
    let orphan = Sha256Digest::digest(b"stalled-orphan-blob");
    let inv_orphan = database
        .begin_oci_provider_inventory(&BeginOciProviderInventory {
            registry_id,
            placement_id: placement.id,
            expected_placement_resource_version: placement.resource_version,
            expected_placement_observation_version: placement.observation_version.unwrap(),
            collector_id: "col-orphan".into(),
            collector_claim_token: "tok-orphan".into(),
            collector_lease_seconds: 100,
            idempotency_key: "inv-orphan".into(),
            now: 30,
        })
        .await
        .unwrap();
    database
        .append_oci_provider_inventory_page(&AppendOciProviderInventoryPage {
            generation_id: inv_orphan.id.clone(),
            collector_id: "col-orphan".into(),
            collector_claim_token: "tok-orphan".into(),
            expected_checkpoint_ordinal: 0,
            expected_provider_cursor: None,
            next_provider_cursor: None,
            last_listed_key: Some(crate::db::oci_blob_object_key(orphan)),
            entries: vec![OciProviderInventoryEntryInput {
                provider_version: None,
                object_key: crate::db::oci_blob_object_key(orphan),
                object_digest: orphan,
                observed_hash: orphan,
                byte_size: 12,
                strong_etag: "\"orphan-etag\"".into(),
            }],
            now: 31,
            lease_seconds: 100,
        })
        .await
        .unwrap();
    database
        .complete_oci_provider_inventory(&CompleteOciProviderInventory {
            generation_id: inv_orphan.id,
            collector_id: "col-orphan".into(),
            collector_claim_token: "tok-orphan".into(),
            expected_checkpoint_ordinal: 1,
            observed_at: 31,
            now: 32,
        })
        .await
        .unwrap();
    let binding = database
        .binding(placement.binding_id)
        .await
        .unwrap()
        .unwrap();
    let write_revision = database
        .binding_write_state(placement.binding_id)
        .await
        .unwrap()
        .unwrap()
        .current_write_revision
        .unwrap();
    let delete_cred = database
        .set_binding_credential_revision(
            placement.binding_id,
            "delete",
            "secret://oci-gc/orphan-delete/v1",
            0,
            &"f".repeat(64),
            "op",
        )
        .await
        .unwrap();
    database
        .validate_binding_credential_revision(
            placement.binding_id,
            "delete",
            delete_cred.generation,
            "valid",
            None,
            delete_cred.head_resource_version,
        )
        .await
        .unwrap();
    database
        .record_oci_conditional_delete_capability(&RecordOciConditionalDeleteCapability {
            binding_id: placement.binding_id,
            binding_write_revision: write_revision,
            binding_resource_version: binding.resource_version,
            delete_credential_purpose: Some("delete".to_string()),
            delete_credential_generation: Some(delete_cred.generation),
            capability_fingerprint: "orphan-conditional-delete".to_string(),
            state: "valid".to_string(),
            expected_resource_version: None,
            observed_at: 35,
        })
        .await
        .unwrap();
    let page = database
        .list_untracked_oci_provider_inventory(registry_id, None, 10)
        .await
        .unwrap();
    let entry = &page.items[0];
    let plan_to_abort = database
        .plan_oci_untracked_repair(&PlanOciUntrackedRepair {
            registry_id,
            placement_id: entry.placement_id,
            inventory_generation_id: entry.inventory_generation_id.clone(),
            object_key: entry.object_key.clone(),
            repair_kind: OciUntrackedRepairKind::Delete,
            adopt_media_type: None,
            actor_id: "op".into(),
            idempotency_key: "plan-explicit-abort".into(),
            expected_mutation_epoch: page.captured_mutation_epoch,
            now: 35,
        })
        .await
        .unwrap();
    let aborted = database
        .abort_oci_untracked_repair_plan(
            &plan_to_abort.id,
            "op",
            plan_to_abort.resource_version,
            "operator cancelled",
            36,
        )
        .await
        .unwrap();
    assert_eq!(aborted.state, "aborted");

    let plan_to_expire = database
        .plan_oci_untracked_repair(&PlanOciUntrackedRepair {
            registry_id,
            placement_id: entry.placement_id,
            inventory_generation_id: entry.inventory_generation_id.clone(),
            object_key: entry.object_key.clone(),
            repair_kind: OciUntrackedRepairKind::Delete,
            adopt_media_type: None,
            actor_id: "op".into(),
            idempotency_key: "plan-auto-expire".into(),
            expected_mutation_epoch: page.captured_mutation_epoch,
            now: 40,
        })
        .await
        .unwrap();
    let expired_count = database
        .expire_stalled_oci_untracked_repair_plans(plan_to_expire.expires_at + 1, 10)
        .await
        .unwrap();
    assert_eq!(expired_count, 1);
    let settled = database
        .oci_untracked_repair_plan_for_actor(&plan_to_expire.id, "op")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(settled.state, "aborted");
}

#[tokio::test]
async fn oci_gc_child_action_claim_is_blocked_until_parent_manifest_confirmed_absent() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    let write_revision = database
        .binding_write_state(placement.binding_id)
        .await
        .unwrap()
        .unwrap()
        .current_write_revision
        .unwrap();

    let parent_digest = Sha256Digest::digest(b"oci10-parent-manifest");
    let child_digest = Sha256Digest::digest(b"oci10-child-layer");
    let config_digest = Sha256Digest::digest(b"oci10-config-blob");
    let parent_key = crate::db::oci_blob_object_key(parent_digest);
    let child_key = crate::db::oci_blob_object_key(child_digest);
    let config_key = crate::db::oci_blob_object_key(config_digest);

    for (id, digest, key, size) in [
        (7101_i64, parent_digest, &parent_key, 10_i64),
        (7102_i64, child_digest, &child_key, 20_i64),
        (7103_i64, config_digest, &config_key, 15_i64),
    ] {
        database
            .backend
            .execute(
                "INSERT INTO surface_objects
                   (id, registry_id, object_key, object_kind, partition_key,
                    content_hash, size, lifecycle_state, tombstoned_at,
                    created_at, updated_at, resource_version)
                 VALUES (?1, ?2, ?3, 'immutable', zeroblob(32), ?4, ?5,
                         'tombstoned', 100, 10, 100, 2)",
                &vals![id, registry_id, key.as_str(), digest.encoded(), size],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_blobs
                   (registry_id, digest, byte_size, media_type, surface_object_id,
                    quota_bytes, lifecycle_state, created_at, updated_at)
                 VALUES (?1, ?2, ?3, 'application/octet-stream', ?4, ?3,
                         'deleting', 10, 100)",
                &vals![registry_id, digest.to_string(), size, id],
            )
            .await
            .unwrap();
    }
    database
        .backend
        .execute(
            "INSERT INTO oci_manifests
               (registry_id, digest, media_type, byte_size, schema_version,
                artifact_type, subject_digest, config_digest, descriptor_count,
                created_at)
             VALUES (?1, ?2, 'application/vnd.oci.image.manifest.v1+json', 10, 2,
                     NULL, NULL, ?3, 1, 10)",
            &vals![
                registry_id,
                parent_digest.to_string(),
                config_digest.to_string()
            ],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_descriptor_edges
               (registry_id, manifest_digest, edge_role, ordinal, target_digest,
                media_type, byte_size)
             VALUES (?1, ?2, 'layer', 0, ?3,
                     'application/vnd.oci.image.layer.v1.tar', 20)",
            &vals![
                registry_id,
                parent_digest.to_string(),
                child_digest.to_string()
            ],
        )
        .await
        .unwrap();

    database
        .backend
        .execute(
            "INSERT INTO oci_registry_state
               (registry_id, mutation_epoch, charged_bytes, charged_objects, updated_at)
             VALUES (?1, 1, 45, 3, 100)
             ON CONFLICT(registry_id) DO UPDATE
             SET mutation_epoch = 1, charged_bytes = 45, charged_objects = 3",
            &vals![registry_id],
        )
        .await
        .unwrap();
    seed_run_for_registry(&database, registry_id, "oci10-run", "applying", 1000).await;
    database
        .backend
        .execute(
            "UPDATE oci_gc_runs
             SET applied_mutation_epoch = 1, planned_bytes = 45, planned_objects = 3,
                 placement_action_count = 3, applied_at = 100
             WHERE id = 'oci10-run'",
            &[],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_registry_locks (registry_id, run_id, acquired_at)
             VALUES (?1, 'oci10-run', 100)",
            &vals![registry_id],
        )
        .await
        .unwrap();
    let inv_digest = Sha256Digest::digest(b"oci10-inv").to_string();
    let delete_cred = database
        .set_binding_credential_revision(
            placement.binding_id,
            "delete",
            "secret://oci-gc/delete/v1",
            0,
            &"0".repeat(64),
            "test",
        )
        .await
        .unwrap();
    let delete_cred = database
        .validate_binding_credential_revision(
            placement.binding_id,
            "delete",
            delete_cred.generation,
            "valid",
            None,
            delete_cred.head_resource_version,
        )
        .await
        .unwrap();
    let binding = database
        .binding(placement.binding_id)
        .await
        .unwrap()
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_placement_snapshots
               (run_id, registry_id, placement_id, placement_name,
                placement_prefix, placement_resource_version,
                placement_write_spec_version, placement_observation_version,
                binding_id, binding_resource_version, binding_write_revision,
                delete_credential_purpose, delete_credential_generation,
                delete_capability_fingerprint,
                delete_capability_resource_version,
                delete_capability_observed_at, inventory_generation_id,
                inventory_digest, inventory_observed_at)
             VALUES ('oci10-run', ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                     'delete', ?11, 'r2-if-match', 1, 1, 'inv-oci10', ?12, 1)",
            &vals![
                registry_id,
                placement.id,
                placement.name,
                placement.prefix,
                placement.resource_version,
                placement.write_spec_version,
                placement.observation_version.unwrap(),
                placement.binding_id,
                binding.resource_version,
                write_revision,
                delete_cred.generation,
                inv_digest
            ],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_credential_holds (run_id, binding_id, purpose, generation)
             VALUES ('oci10-run', ?1, 'delete', ?2)",
            &vals![placement.binding_id, delete_cred.generation],
        )
        .await
        .unwrap();

    // Give child/config EARLIER next_attempt_at so without parent-first
    // ordering they would always be claimed before the parent manifest!
    for (id, digest, key, size, action_id, next_at) in [
        (
            7102_i64,
            child_digest,
            &child_key,
            20_i64,
            "act-0-child",
            10_i64,
        ),
        (
            7103_i64,
            config_digest,
            &config_key,
            15_i64,
            "act-1-config",
            11_i64,
        ),
        (
            7101_i64,
            parent_digest,
            &parent_key,
            10_i64,
            "act-2-parent",
            20_i64,
        ),
    ] {
        database
            .backend
            .execute(
                "INSERT INTO oci_gc_candidates
                   (run_id, registry_id, digest, media_type, byte_size, object_key,
                    surface_object_id, catalog_object_resource_version,
                    repository_count, eligible_at, state, resource_version)
                 VALUES ('oci10-run', ?1, ?2, 'application/octet-stream', ?3, ?4,
                         ?5, 1, 0, 1, 'deleting', 1)",
                &vals![registry_id, digest.to_string(), size, key.as_str(), id],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_gc_placement_actions
                   (id, run_id, registry_id, digest, placement_id, object_key,
                    expected_hash, expected_size, expected_strong_etag,
                    inventory_generation_id, inventory_entry_present, state,
                    attempt_count, max_attempts, next_attempt_at, resource_version)
                 VALUES (?1, 'oci10-run', ?2, ?3, ?4, ?5, ?3, ?6, '\"etag\"',
                         'inv-oci10', 1, 'pending', 0, 8, ?7, 1)",
                &vals![
                    action_id,
                    registry_id,
                    digest.to_string(),
                    placement.id,
                    key.as_str(),
                    size,
                    next_at
                ],
            )
            .await
            .unwrap();
    }

    // First claim MUST pick parent manifest despite child/config having earlier next_attempt_at.
    let first = database
        .claim_oci_gc_placement_action("worker-1", "tok-parent", 100, 300)
        .await
        .unwrap()
        .expect("parent manifest action should be claimable");
    assert_eq!(first.digest, parent_digest);

    // While parent is claimed (not yet confirmed_absent), NO child can be claimed!
    assert!(
        database
            .claim_oci_gc_placement_action("worker-2", "tok-blocked", 101, 300)
            .await
            .unwrap()
            .is_none(),
        "child layer and config actions must remain blocked until parent is confirmed_absent"
    );

    // Confirm parent absent -> now both child layer and config become claimable.
    database
        .record_oci_gc_placement_action_success(&RecordOciGcDeletionSuccess {
            action_id: first.action_id.clone(),
            claim_token: first.claim_token.clone(),
            response_idempotency_key: "resp-parent".into(),
            outcome: OciGcDeleteOutcome::Deleted,
            conditional_etag: Some("\"etag\"".into()),
            provider_request_id: None,
            confirmed_at: 102,
        })
        .await
        .unwrap();

    let second = database
        .claim_oci_gc_placement_action("worker-2", "tok-child-1", 103, 300)
        .await
        .unwrap()
        .expect("child action should become claimable after parent confirmed_absent");
    let third = database
        .claim_oci_gc_placement_action("worker-3", "tok-child-2", 103, 300)
        .await
        .unwrap()
        .expect("config action should become claimable after parent confirmed_absent");
    let claimed_children: std::collections::BTreeSet<Sha256Digest> =
        [second.digest, third.digest].into_iter().collect();
    assert_eq!(
        claimed_children,
        [child_digest, config_digest].into_iter().collect()
    );
}

#[tokio::test]
async fn oci_gc_finalize_releases_only_finalized_candidate_quota_reservations() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    let org_id = database
        .registry_by_id(registry_id)
        .await
        .unwrap()
        .unwrap()
        .org_id
        .unwrap();

    let deleted_digest = Sha256Digest::digest(b"oci16-deleted-blob");
    let live_digest = Sha256Digest::digest(b"oci16-live-blob");
    let deleted_key = crate::db::oci_blob_object_key(deleted_digest);
    let live_key = crate::db::oci_blob_object_key(live_digest);

    for (id, digest, key, size, blob_state, obj_state, tombstoned_at) in [
        (
            7201_i64,
            deleted_digest,
            &deleted_key,
            10_i64,
            "deleting",
            "tombstoned",
            Some(100_i64),
        ),
        (
            7202_i64,
            live_digest,
            &live_key,
            25_i64,
            "active",
            "active",
            None,
        ),
    ] {
        database
            .backend
            .execute(
                "INSERT INTO surface_objects
                   (id, registry_id, object_key, object_kind, partition_key,
                    content_hash, size, lifecycle_state, tombstoned_at,
                    created_at, updated_at, resource_version)
                 VALUES (?1, ?2, ?3, 'immutable', zeroblob(32), ?4, ?5,
                         ?6, ?7, 10, 100, 1)",
                &vals![
                    id,
                    registry_id,
                    key.as_str(),
                    digest.encoded(),
                    size,
                    obj_state,
                    tombstoned_at
                ],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_blobs
                   (registry_id, digest, byte_size, media_type, surface_object_id,
                    quota_bytes, lifecycle_state, created_at, updated_at)
                 VALUES (?1, ?2, ?3, 'application/octet-stream', ?4, ?3,
                         ?5, 10, 100)",
                &vals![registry_id, digest.to_string(), size, id, blob_state],
            )
            .await
            .unwrap();
        let owner_id = format!("catalog:{registry_id}:{digest}");
        let res_id = format!("q-{owner_id}");
        database
            .backend
            .execute(
                "INSERT INTO oci_quota_reservations
                   (id, registry_id, org_id, owner_kind, owner_id,
                    reserved_bytes, reserved_objects, state, created_at, updated_at)
                 VALUES (?1, ?2, ?3, 'catalog', ?4, ?5, 1, 'committed', 10, 10)",
                &vals![res_id, registry_id, org_id, owner_id, size],
            )
            .await
            .unwrap();
    }

    database
        .backend
        .execute(
            "INSERT INTO oci_registry_state
               (registry_id, mutation_epoch, charged_bytes, charged_objects, updated_at)
             VALUES (?1, 1, 35, 2, 100)
             ON CONFLICT(registry_id) DO UPDATE
             SET mutation_epoch = 1, charged_bytes = 35, charged_objects = 2",
            &vals![registry_id],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "UPDATE org_usage SET used_bytes = 35, object_count = 2 WHERE org_id = ?1",
            &vals![org_id],
        )
        .await
        .unwrap();

    seed_run_for_registry(&database, registry_id, "oci16-run", "applying", 1000).await;
    database
        .backend
        .execute(
            "UPDATE oci_gc_runs
             SET applied_mutation_epoch = 1, planned_bytes = 10, planned_objects = 1,
                 placement_action_count = 1, applied_at = 100
             WHERE id = 'oci16-run'",
            &[],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_registry_locks (registry_id, run_id, acquired_at)
             VALUES (?1, 'oci16-run', 100)",
            &vals![registry_id],
        )
        .await
        .unwrap();
    let inv_digest = Sha256Digest::digest(b"oci16-inv").to_string();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_placement_snapshots
               (run_id, registry_id, placement_id, placement_name,
                placement_prefix, placement_resource_version,
                placement_write_spec_version, placement_observation_version,
                binding_id, binding_resource_version, binding_write_revision,
                delete_credential_purpose, delete_credential_generation,
                delete_capability_fingerprint,
                delete_capability_resource_version,
                delete_capability_observed_at, inventory_generation_id,
                inventory_digest, inventory_observed_at)
             VALUES ('oci16-run', ?1, ?2, 'primary', 'prefix', 1, 1, 1, 1, 1, 1,
                     NULL, NULL, 'local-if-match', 1, 1, 'inv-oci16', ?3, 1)",
            &vals![registry_id, placement.id, inv_digest],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_candidates
               (run_id, registry_id, digest, media_type, byte_size, object_key,
                surface_object_id, catalog_object_resource_version,
                repository_count, eligible_at, state, resource_version)
             VALUES ('oci16-run', ?1, ?2, 'application/octet-stream', 10, ?3,
                     7201, 1, 0, 1, 'physically_absent', 2)",
            &vals![
                registry_id,
                deleted_digest.to_string(),
                deleted_key.as_str()
            ],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_placement_actions
               (id, run_id, registry_id, digest, placement_id, object_key,
                expected_hash, expected_size, expected_strong_etag,
                inventory_generation_id, inventory_entry_present, state,
                attempt_count, max_attempts, next_attempt_at, confirmed_at,
                resource_version)
             VALUES ('oci16-act', 'oci16-run', ?1, ?2, ?3, ?4, ?2, 10, '\"e\"',
                     'inv-oci16', 1, 'confirmed_absent', 1, 8, 100, 105, 2)",
            &vals![
                registry_id,
                deleted_digest.to_string(),
                placement.id,
                deleted_key.as_str()
            ],
        )
        .await
        .unwrap();

    let finalized = database
        .finalize_oci_gc_generation("oci16-run", 110)
        .await
        .unwrap();
    assert_eq!(finalized.state, "complete");

    // Deleted candidate's committed catalog reservation MUST be removed.
    let deleted_res_id = format!("q-catalog:{registry_id}:{deleted_digest}");
    let live_res_id = format!("q-catalog:{registry_id}:{live_digest}");
    assert!(
        database
            .backend
            .query_opt(
                "SELECT 1 FROM oci_quota_reservations WHERE id = ?1",
                &vals![deleted_res_id],
            )
            .await
            .unwrap()
            .is_none(),
        "deleted candidate quota reservation must be released"
    );
    // Live blob's committed catalog reservation MUST remain untouched!
    let live_res = database
        .backend
        .query_opt(
            "SELECT state FROM oci_quota_reservations WHERE id = ?1",
            &vals![live_res_id],
        )
        .await
        .unwrap()
        .expect("live blob committed quota reservation must survive GC finalization");
    assert_eq!(live_res.get::<String>(0).unwrap(), "committed");
}

#[tokio::test]
async fn oci_gc_plan_cancel_expiry_and_delete_prep_retire_pending_actions() {
    let database = Database::open_in_memory().await.unwrap();
    seed_registry(&database).await;

    async fn count_pending(db: &Database, run_id: &str) -> i64 {
        db.backend
            .query_opt(
                "SELECT COUNT(*) FROM oci_gc_placement_actions
                 WHERE run_id = ?1 AND state = 'pending'",
                &vals![run_id],
            )
            .await
            .unwrap()
            .unwrap()
            .get::<i64>(0)
            .unwrap()
    }

    // 1. Operator cancel of a planned run removes all its pending actions.
    seed_run(&database, "cancel-retire", "planned", 500).await;
    seed_run_action(&database, "cancel-retire", "planned").await;
    assert_eq!(count_pending(&database, "cancel-retire").await, 1);
    let cancelled = database
        .cancel_oci_gc_plan(&CancelOciGc {
            registry_id: 1,
            generation_id: "cancel-retire".into(),
            expected_resource_version: 1,
            now: 100,
        })
        .await
        .unwrap();
    assert_eq!(cancelled.state, "aborted");
    assert_eq!(count_pending(&database, "cancel-retire").await, 0);

    // 2. Expiry sweep of an expired planned run removes all its pending actions.
    seed_run(&database, "expire-retire", "planned", 50).await;
    seed_run_action(&database, "expire-retire", "planned").await;
    assert_eq!(count_pending(&database, "expire-retire").await, 1);
    assert_eq!(
        database.abort_expired_oci_gc_plans(60, 10).await.unwrap(),
        1
    );
    assert_eq!(count_pending(&database, "expire-retire").await, 0);

    // 3. Registry deletion preparation removes pending actions of abandoned planned runs.
    seed_run(&database, "prep-retire", "planned", 900).await;
    seed_run_action(&database, "prep-retire", "planned").await;
    assert_eq!(count_pending(&database, "prep-retire").await, 1);
    let registry = database.registry_by_id(1).await.unwrap().unwrap();
    let prepared = database
        .prepare_registry_deletion(&crate::db::PrepareRegistryDeletion {
            registry_id: 1,
            expected_version: registry.resource_version,
            operation_id: &"f".repeat(64),
            actor_id: "operator",
            now: 200,
        })
        .await
        .unwrap();
    assert_eq!(prepared.abandoned_gc_runs, vec!["prep-retire".to_string()]);
    assert_eq!(count_pending(&database, "prep-retire").await, 0);
}

#[tokio::test]
async fn failed_and_cancelled_applying_runs_restore_undispatched_blobs_to_active() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    let org_id = database
        .registry_by_id(registry_id)
        .await
        .unwrap()
        .unwrap()
        .org_id
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_registry_state
               (registry_id, mutation_epoch, charged_bytes, charged_objects, updated_at)
             VALUES (?1, 1, 30, 2, 10)
             ON CONFLICT(registry_id) DO UPDATE
             SET mutation_epoch = 1, charged_bytes = 30, charged_objects = 2, updated_at = 10",
            &vals![registry_id],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "UPDATE org_usage SET used_bytes = 30, object_count = 2 WHERE org_id = ?1",
            &vals![org_id],
        )
        .await
        .unwrap();

    seed_run_for_registry(&database, registry_id, "restore-applying", "applying", 100).await;
    database
        .backend
        .execute(
            "UPDATE oci_gc_runs
             SET applied_mutation_epoch = 1, planned_bytes = 30, planned_objects = 2,
                 placement_action_count = 2, applied_at = 100
             WHERE id = 'restore-applying'",
            &[],
        )
        .await
        .unwrap();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_registry_locks (registry_id, run_id, acquired_at)
             VALUES (?1, 'restore-applying', 100)",
            &vals![registry_id],
        )
        .await
        .unwrap();
    let inv_digest = Sha256Digest::digest(b"restore-inv").to_string();
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_placement_snapshots
               (run_id, registry_id, placement_id, placement_name,
                placement_prefix, placement_resource_version,
                placement_write_spec_version, placement_observation_version,
                binding_id, binding_resource_version, binding_write_revision,
                delete_credential_purpose, delete_credential_generation,
                delete_capability_fingerprint,
                delete_capability_resource_version,
                delete_capability_observed_at, inventory_generation_id,
                inventory_digest, inventory_observed_at)
             VALUES ('restore-applying', ?1, ?2, 'primary', 'prefix', 2, 3, 4,
                     5, 6, 7, NULL, NULL, 'local-if-match', 8, 1,
                     'inv-restore', ?3, 1)",
            &vals![registry_id, placement.id, inv_digest],
        )
        .await
        .unwrap();

    let undispatched = Sha256Digest::digest(b"oci7-undispatched");
    let dispatched = Sha256Digest::digest(b"oci7-dispatched");
    for (id, digest, size) in [
        (7301_i64, undispatched, 12_i64),
        (7302_i64, dispatched, 18_i64),
    ] {
        database
            .backend
            .execute(
                "INSERT INTO surface_objects
                   (id, registry_id, object_key, object_kind, partition_key,
                    content_hash, size, lifecycle_state, tombstoned_at,
                    created_at, updated_at, resource_version)
                 VALUES (?1, ?2, ?3, 'immutable', zeroblob(32), ?4, ?5,
                         'tombstoned', 100, 10, 100, 2)",
                &vals![
                    id,
                    registry_id,
                    crate::db::oci_blob_object_key(digest),
                    digest.encoded(),
                    size
                ],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_blobs
                   (registry_id, digest, byte_size, media_type, surface_object_id,
                    quota_bytes, lifecycle_state, created_at, updated_at)
                 VALUES (?1, ?2, ?3, 'application/octet-stream', ?4, ?3,
                         'deleting', 10, 100)",
                &vals![registry_id, digest.to_string(), size, id],
            )
            .await
            .unwrap();
        database
            .backend
            .execute(
                "INSERT INTO oci_gc_candidates
                   (run_id, registry_id, digest, media_type, byte_size, object_key,
                    surface_object_id, catalog_object_resource_version,
                    repository_count, eligible_at, state, resource_version)
                 VALUES ('restore-applying', ?1, ?2, 'application/octet-stream', ?3, ?4,
                         ?5, 1, 0, 1, 'deleting', 1)",
                &vals![
                    registry_id,
                    digest.to_string(),
                    size,
                    crate::db::oci_blob_object_key(digest),
                    id
                ],
            )
            .await
            .unwrap();
        let owner_id = format!("catalog:{registry_id}:{digest}");
        database
            .backend
            .execute(
                "INSERT INTO oci_quota_reservations
                   (id, registry_id, org_id, owner_kind, owner_id,
                    reserved_bytes, reserved_objects, state, created_at, updated_at)
                 VALUES (?1, ?2, ?3, 'catalog', ?4, ?5, 1, 'committed', 10, 10)",
                &vals![format!("q-{owner_id}"), registry_id, org_id, owner_id, size],
            )
            .await
            .unwrap();
    }

    // Undispatched candidate has pending action with attempt_count = 0;
    // dispatched candidate has expired claimed action with attempt_count = 1.
    database
        .backend
        .execute(
            "INSERT INTO oci_gc_placement_actions
               (id, run_id, registry_id, digest, placement_id, object_key,
                expected_hash, expected_size, expected_strong_etag,
                inventory_generation_id, inventory_entry_present, state,
                worker_id, claim_token, lease_expires_at, attempt_count,
                max_attempts, next_attempt_at, confirmed_at, last_error,
                resource_version)
             VALUES
               ('ra-undispatched', 'restore-applying', ?1, ?2, ?3, ?4, ?2, 12, '\"e1\"',
                'inv-restore', 1, 'pending', NULL, NULL, NULL, 0, 8, 100, NULL, NULL, 1),
               ('ra-dispatched', 'restore-applying', ?1, ?5, ?3, ?6, ?5, 18, '\"e2\"',
                'inv-restore', 1, 'claimed', 'dead-w', 'dead-t', 500, 1, 8, 100, NULL, NULL, 2)",
            &vals![
                registry_id,
                undispatched.to_string(),
                placement.id,
                crate::db::oci_blob_object_key(undispatched),
                dispatched.to_string(),
                crate::db::oci_blob_object_key(dispatched)
            ],
        )
        .await
        .unwrap();

    let cancel_now = 100 + super::OCI_GC_FAILED_RUN_LOCK_EXPIRY_SECONDS;
    let settled = database
        .cancel_oci_gc_plan(&CancelOciGc {
            registry_id,
            generation_id: "restore-applying".into(),
            expected_resource_version: 1,
            now: cancel_now,
        })
        .await
        .unwrap();
    assert_eq!(settled.state, "failed");

    // Undispatched blob & surface object MUST be restored to 'active' with its
    // committed quota reservation preserved!
    let restored_blob: String = database
        .backend
        .query_opt(
            "SELECT lifecycle_state FROM oci_blobs WHERE registry_id = ?1 AND digest = ?2",
            &vals![registry_id, undispatched.to_string()],
        )
        .await
        .unwrap()
        .expect("undispatched blob must remain catalogued")
        .get(0)
        .unwrap();
    assert_eq!(restored_blob, "active");
    let restored_obj = database
        .backend
        .query_opt(
            "SELECT lifecycle_state, tombstoned_at FROM surface_objects WHERE id = 7301",
            &[],
        )
        .await
        .unwrap()
        .expect("undispatched surface object must remain tracked");
    assert_eq!(restored_obj.get::<String>(0).unwrap(), "active");
    assert_eq!(restored_obj.get::<Option<i64>>(1).unwrap(), None);
    assert!(
        database
            .backend
            .query_opt(
                "SELECT 1 FROM oci_quota_reservations WHERE id = ?1",
                &vals![format!("q-catalog:{registry_id}:{undispatched}")],
            )
            .await
            .unwrap()
            .is_some(),
        "restored blob must retain its committed quota reservation"
    );

    // Dispatched blob MUST be removed as leaked and its quota reservation deleted!
    assert!(
        database
            .backend
            .query_opt(
                "SELECT 1 FROM oci_blobs WHERE registry_id = ?1 AND digest = ?2",
                &vals![registry_id, dispatched.to_string()],
            )
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        database
            .backend
            .query_opt("SELECT 1 FROM surface_objects WHERE id = 7302", &[],)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        database
            .backend
            .query_opt(
                "SELECT 1 FROM oci_quota_reservations WHERE id = ?1",
                &vals![format!("q-catalog:{registry_id}:{dispatched}")],
            )
            .await
            .unwrap()
            .is_none()
    );

    // Accounting must reflect only the 18-byte dispatched blob being removed,
    // leaving 12 bytes / 1 object charged for the restored blob.
    let state_row = database
        .backend
        .query_opt(
            "SELECT charged_bytes, charged_objects FROM oci_registry_state WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state_row.get::<i64>(0).unwrap(), 12);
    assert_eq!(state_row.get::<i64>(1).unwrap(), 1);
    let usage = database.org_usage(org_id).await.unwrap();
    assert_eq!(usage.used_bytes, 12);
    assert_eq!(usage.object_count, 1);
}

#[tokio::test]
async fn active_blob_claims_and_pending_staging_block_registry_delete_and_empty_inventory() {
    let database = Database::open_in_memory().await.unwrap();
    let (registry_id, placement) = seed_inventory_topology(&database).await;
    let org_id = database
        .registry_by_id(registry_id)
        .await
        .unwrap()
        .unwrap()
        .org_id
        .unwrap();
    let repository = database
        .ensure_oci_repository(registry_id, &RepositoryName::parse("app/svc").unwrap(), 10)
        .await
        .unwrap();
    let upload = database
        .begin_oci_upload(&crate::db::BeginOciUpload {
            registry_id,
            repository_id: repository.id,
            publication_id: None,
            writer_id: "writer-1".into(),
            token_id: "tok-1".into(),
            idempotency_key: "oci14-upload".into(),
            expected_digest: None,
            expected_size: None,
            maximum_size: 1024,
            now: 20,
            expires_at: 500,
        })
        .await
        .unwrap();
    let write_revision = database
        .binding_write_state(placement.binding_id)
        .await
        .unwrap()
        .unwrap()
        .current_write_revision
        .unwrap();
    let bytes = b"staged-bytes";
    let mut sha = crate::db::OciSha256State::initial();
    sha.update(bytes).unwrap();
    let chunk_digest = Sha256Digest::digest(bytes);
    let advanced = database
        .append_oci_upload_chunk(&crate::db::AppendOciUploadChunk {
            upload_id: upload.id.clone(),
            writer_id: upload.writer_id.clone(),
            token_id: upload.token_id.clone(),
            expected_resource_version: upload.resource_version,
            staging_placement_id: placement.id,
            staging_placement_resource_version: placement.resource_version,
            staging_binding_id: placement.binding_id,
            staging_binding_write_revision: write_revision,
            chunk: crate::db::OciUploadChunkRecord {
                ordinal: 0,
                byte_offset: 0,
                byte_size: bytes.len() as u64,
                digest: chunk_digest,
                staging_object_key: "oci/uploads/oci14/0".into(),
                created_at: 21,
            },
            next_sha256: sha,
            now: 21,
        })
        .await
        .unwrap();

    // Cancel the upload -> state is terminal ('cancelled'), but cleanup_state = 'pending'
    // because staging chunk exists!
    let cancelled = database
        .cancel_oci_upload(
            &advanced.id,
            &advanced.writer_id,
            &advanced.token_id,
            advanced.resource_version,
            22,
        )
        .await
        .unwrap();
    assert_eq!(cancelled.state, "cancelled");
    assert_eq!(cancelled.cleanup_state, "pending");

    // Pending staging cleanup MUST block registry deletion readiness & purge fence!
    let readiness = database
        .registry_deletion_readiness(registry_id, 30)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        readiness.verdict(),
        crate::db::RegistryDeletionVerdict::Blocked
    );
    assert!(
        readiness.blockers.active_sessions >= 1,
        "pending staging cleanup must be reported as an active session blocker"
    );
    let registry = database.registry_by_id(registry_id).await.unwrap().unwrap();
    assert!(
        database
            .prepare_registry_deletion(&crate::db::PrepareRegistryDeletion {
                registry_id,
                expected_version: registry.resource_version,
                operation_id: &"a".repeat(64),
                actor_id: "operator",
                now: 30,
            })
            .await
            .is_err(),
        "pending staging cleanup must block purge fence acquisition"
    );

    // Empty inventory completion MUST also fail closed while staging cleanup is pending!
    let empty_inv = database
        .begin_oci_provider_inventory(&BeginOciProviderInventory {
            registry_id,
            placement_id: placement.id,
            expected_placement_resource_version: placement.resource_version,
            expected_placement_observation_version: placement.observation_version.unwrap(),
            collector_id: "oci14-col".into(),
            collector_claim_token: "oci14-tok".into(),
            collector_lease_seconds: 100,
            idempotency_key: "oci14-inv-1".into(),
            now: 31,
        })
        .await
        .unwrap();
    assert!(
        database
            .complete_oci_provider_inventory(&CompleteOciProviderInventory {
                generation_id: empty_inv.id.clone(),
                collector_id: "oci14-col".into(),
                collector_claim_token: "oci14-tok".into(),
                expected_checkpoint_ordinal: 0,
                observed_at: 32,
                now: 32,
            })
            .await
            .is_err(),
        "empty inventory must not seal while staging cleanup is pending"
    );

    // Complete staging cleanup -> now test active oci_blob_claims!
    database
        .complete_oci_upload_cleanup(&cancelled.id, cancelled.resource_version, 33)
        .await
        .unwrap();
    let claim_digest = Sha256Digest::digest(b"oci14-claimed-digest").to_string();
    database
        .backend
        .execute(
            "INSERT INTO oci_blob_claims (registry_id, digest, upload_id, claimed_at)
             VALUES (?1, ?2, ?3, 34)",
            &vals![registry_id, claim_digest, cancelled.id],
        )
        .await
        .unwrap();

    // Active oci_blob_claims MUST block readiness, deletion, and empty inventory!
    let claim_readiness = database
        .registry_deletion_readiness(registry_id, 35)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        claim_readiness.verdict(),
        crate::db::RegistryDeletionVerdict::Blocked
    );
    assert_eq!(claim_readiness.blockers.active_sessions, 1);
    assert!(
        database
            .complete_oci_provider_inventory(&CompleteOciProviderInventory {
                generation_id: empty_inv.id.clone(),
                collector_id: "oci14-col".into(),
                collector_claim_token: "oci14-tok".into(),
                expected_checkpoint_ordinal: 0,
                observed_at: 35,
                now: 35,
            })
            .await
            .is_err(),
        "empty inventory must not seal while an oci_blob_claims row exists"
    );
    let blocked = database
        .commit_registry_deletion(&crate::db::RegistryDeletionCommit {
            registry_id,
            expected_version: registry.resource_version,
            change_id: "oci14-del",
            actor_kind: "user",
            actor_id: None,
            actor_label: "operator",
            operation: None,
        })
        .await
        .unwrap();
    assert!(matches!(
        blocked,
        crate::db::RegistryDeletionOutcome::Blocked(_)
    ));

    // Once the blob claim is released, empty inventory and purge fence succeed!
    database
        .backend
        .execute(
            "DELETE FROM oci_blob_claims WHERE registry_id = ?1",
            &vals![registry_id],
        )
        .await
        .unwrap();
    let sealed = database
        .complete_oci_provider_inventory(&CompleteOciProviderInventory {
            generation_id: empty_inv.id,
            collector_id: "oci14-col".into(),
            collector_claim_token: "oci14-tok".into(),
            expected_checkpoint_ordinal: 0,
            observed_at: 36,
            now: 36,
        })
        .await
        .unwrap();
    assert_eq!(sealed.state, "complete");
    let _ = org_id;
}
