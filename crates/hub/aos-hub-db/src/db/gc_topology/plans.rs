//! Cache GC topology initialization, mark generations, plan building, and atomic apply.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};
use sha2::{Digest as _, Sha256};

use crate::backend::{CheckedStatement, Statement};
use crate::db::{AtomicPlanCommit, Database};

use super::types::{
    ApplyCacheGcPlan, BeginCacheGcGeneration, CacheGcActionDependencyInput, CacheGcCoverageError,
    CacheGcPlanActionInput, CacheGcPlanActionView, CacheGcPlanObjectActionInput,
    CacheGcPlanObjectInput, CacheGcPlanObjectView, CacheGcPlanView, CacheGcPolicyRecord,
    CreateCacheGcPlan, DELETE_CAPABILITY_MAX_AGE_SECS, cache_gc_gen_staged_roots_config_key,
    cache_gc_manifest_digest, digest_text, epoch_assertion_statement, epoch_update_statement,
    staged_cache_seeds, staged_store_closure, validate_gc_policy,
    validate_optional_provider_version, validate_stable_key, validate_store_hash,
};

impl Database {
    /// Initializes the fail-closed GC state for a newly-created empty cache.
    ///
    /// The first published inventory is the canonical empty inventory. No
    /// destructive work is enabled until the separately reviewed first sweep
    /// acknowledgement advances the cache epoch.
    ///
    /// # Errors
    ///
    /// Returns an error if the cache is missing, already initialized, or the
    /// atomic initialization batch cannot be persisted.
    pub async fn initialize_new_cache_gc_topology(
        &self,
        cache_id: i64,
        created_at: i64,
    ) -> Result<()> {
        let statements = Self::new_cache_gc_topology_statements(cache_id, created_at)?;
        self.backend.checked_batch(&statements).await
    }

    /// Builds the checked SQL statements that initialize GC topology rows for a
    /// newly created binary cache so creation and GC initialization can commit
    /// in one atomic batch.
    ///
    /// # Errors
    ///
    /// Returns an error if `cache_id` is not positive.
    pub(in crate::db) fn new_cache_gc_topology_statements(
        cache_id: i64,
        created_at: i64,
    ) -> Result<Vec<CheckedStatement>> {
        if cache_id <= 0 {
            bail!("cache GC initialization requires a positive cache id");
        }
        let epoch_owner_token = uuid::Uuid::new_v4().simple().to_string();
        let empty_inventory_digest = hex::encode(Sha256::digest([]));
        Ok(vec![
            Statement::new(
                "INSERT INTO cache_inventory_generations
                 (cache_id, generation, owner_token, lease_expires_at,
                  state, content_digest, published_at, created_at)
                 SELECT id, 1, ?4, ?3 + 1, 'published', ?2, ?3, ?3
                 FROM binary_caches WHERE id = ?1",
                vals![
                    cache_id,
                    empty_inventory_digest,
                    created_at,
                    epoch_owner_token
                ],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_policies
                 (cache_id, unreferenced_grace_secs, soft_max_bytes,
                  soft_max_objects, schedule_secs, deletion_concurrency,
                  retry_initial_secs, retry_max_secs, retry_max_attempts,
                  tombstone_retention_secs, resource_version)
                 VALUES (?1, 604800, NULL, NULL, 86400, 4, 60, 3600, 10,
                         2592000, 1)",
                vals![cache_id],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_state
                 (cache_id, epoch, epoch_owner_token, root_generation,
                  object_graph_generation, inventory_generation,
                  topology_generation, destructive_enabled, resource_version)
                 VALUES (?1, 0, ?2, 0, 0, 1, 0, 0, 1)",
                vals![cache_id, epoch_owner_token],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_deletion_capacity (cache_id, running_count)
                 VALUES (?1, 0)",
                vals![cache_id],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_heads (cache_id, resource_version, updated_at)
                 VALUES (?1, 1, ?2)",
                vals![cache_id, created_at],
            )
            .expecting(1),
        ])
    }

    async fn cache_gc_generation_topology_digest(
        &self,
        cache_id: i64,
        generation_id: &str,
    ) -> Result<String> {
        let rows = self
            .backend
            .query(
                "SELECT placement_id, placement_resource_version,
                   placement_name, binding_id,
                   binding_stable_id,
                   binding_resource_version, prefix, placement_kind,
                   desired_state, write_spec_version,
                   requires_conditional_writes
                 FROM cache_gc_generation_placements
                 WHERE cache_id = ?1 AND generation_id = ?2
                 ORDER BY placement_id",
                &vals![cache_id, generation_id],
            )
            .await?;
        let placements = rows
            .iter()
            .map(|row| {
                Ok(serde_json::json!({
                    "placement_id": row.get::<i64>(0)?,
                    "placement_resource_version": row.get::<i64>(1)?,
                    "placement_name": row.get::<String>(2)?,
                    "binding_id": row.get::<i64>(3)?,
                    "binding_stable_id": row.get::<String>(4)?,
                    "binding_resource_version": row.get::<i64>(5)?,
                    "prefix": row.get::<String>(6)?,
                    "placement_kind": row.get::<String>(7)?,
                    "desired_state": row.get::<String>(8)?,
                    "write_spec_version": row.get::<i64>(9)?,
                    "requires_conditional_writes": row.get::<bool>(10)?,
                }))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(digest_text(&serde_json::to_string(&placements)?))
    }

    async fn cache_gc_generation_input_versions_digest(
        &self,
        cache_id: i64,
        generation_id: &str,
    ) -> Result<String> {
        let generation = self
            .backend
            .query_opt(
                "SELECT expected_epoch, root_generation,
                   object_graph_generation, inventory_generation,
                   gc_policy_version, topology_version, root_count,
                   marked_object_count, coverage_error_count,
                   parent_mark_generation_id
                 FROM cache_gc_generations
                 WHERE cache_id = ?1 AND generation_id = ?2
                   AND state = 'complete'",
                &vals![cache_id, generation_id],
            )
            .await?
            .context("cache GC generation is not complete")?;
        let topology_snapshot_digest = self
            .cache_gc_generation_topology_digest(cache_id, generation_id)
            .await?;
        Ok(digest_text(&format!(
            "cache={};epoch={};roots={};graph={};inventory={};policy={};topology={};topology_snapshot={};root_count={};mark_count={};coverage_errors={};parent_mark={:?}",
            cache_id,
            generation.get::<i64>(0)?,
            generation.get::<i64>(1)?,
            generation.get::<i64>(2)?,
            generation.get::<i64>(3)?,
            generation.get::<i64>(4)?,
            generation.get::<i64>(5)?,
            topology_snapshot_digest,
            generation.get::<i64>(6)?,
            generation.get::<i64>(7)?,
            generation.get::<i64>(8)?,
            generation.get::<Option<String>>(9)?,
        )))
    }

    /// Creates the one reviewed acknowledgement that may open destructive GC.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid input, a stale/mismatched GC plan, an
    /// already-open gate, duplicate identity, or database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_cache_gc_first_sweep_acknowledgement(
        &self,
        acknowledgement_id: &str,
        cache_id: i64,
        gc_plan_id: &str,
        expected_cache_epoch: i64,
        expected_gc_policy_version: i64,
        gc_manifest_digest: &str,
        confirmation_hash: &str,
        created_by: &str,
        created_at: i64,
        expires_at: i64,
    ) -> Result<()> {
        validate_stable_key(acknowledgement_id, "first-sweep acknowledgement id")?;
        validate_stable_key(gc_plan_id, "cache GC plan id")?;
        if cache_id <= 0
            || expected_cache_epoch < 0
            || expected_gc_policy_version <= 0
            || gc_manifest_digest.is_empty()
            || confirmation_hash.is_empty()
            || created_by.trim().is_empty()
            || expires_at <= created_at
        {
            bail!("first-sweep acknowledgement input is invalid");
        }
        if self
            .backend
            .query_opt(
                "SELECT acknowledgement_id
                 FROM cache_gc_first_sweep_acknowledgements
                 WHERE acknowledgement_id = ?1 AND cache_id = ?2
                   AND gc_plan_id = ?3
                   AND state IN ('planned', 'applied')
                   AND expected_cache_epoch = ?4
                   AND expected_gc_policy_version = ?5
                   AND gc_manifest_digest = ?6
                   AND confirmation_hash = ?7
                   AND created_by = ?8",
                &vals![
                    acknowledgement_id,
                    cache_id,
                    gc_plan_id,
                    expected_cache_epoch,
                    expected_gc_policy_version,
                    gc_manifest_digest,
                    confirmation_hash,
                    created_by
                ],
            )
            .await?
            .is_some()
        {
            return Ok(());
        }
        let statement = Statement::new(
            "INSERT INTO cache_gc_first_sweep_acknowledgements
             (acknowledgement_id, cache_id, gc_plan_id, state,
              expected_cache_epoch, expected_gc_policy_version,
              gc_manifest_digest, confirmation_hash, created_by,
              created_at, expires_at)
             SELECT ?1, plan.cache_id, plan.plan_id, 'planned', ?4, ?5,
                    ?6, ?7, ?8, ?9, ?10
             FROM cache_gc_plans plan
             JOIN cache_gc_state state ON state.cache_id = plan.cache_id
             JOIN cache_gc_heads head ON head.cache_id = state.cache_id
             JOIN cache_gc_policies policy ON policy.cache_id = plan.cache_id
             WHERE plan.cache_id = ?2 AND plan.plan_id = ?3
               AND plan.expected_epoch = ?4 AND plan.manifest_digest = ?6
               AND plan.confirmation_hash = ?7
               AND plan.created_at <= ?9 AND plan.expires_at > ?9
               AND plan.applied_at IS NULL
               AND EXISTS (SELECT 1 FROM cache_gc_plan_build_assertions assertion
                 WHERE assertion.cache_id = plan.cache_id
                   AND assertion.plan_id = plan.plan_id AND assertion.ok = 1)
               AND state.epoch = ?4 AND state.destructive_enabled = 0
               AND head.first_sweep_acknowledgement_id IS NULL
               AND head.current_mark_generation_id = plan.generation_id
               AND policy.resource_version = ?5",
            vals![
                acknowledgement_id,
                cache_id,
                gc_plan_id,
                expected_cache_epoch,
                expected_gc_policy_version,
                gc_manifest_digest,
                confirmation_hash,
                created_by,
                created_at,
                expires_at
            ],
        )
        .expecting(1);
        self.backend.checked_batch(&[statement]).await
    }
    /// Atomically opens destructive GC and invalidates the acknowledged plan.
    ///
    /// This transition deliberately does not apply the GC plan. Advancing the
    /// cache epoch makes that plan stale, so the caller must build and review a
    /// fresh plan before any logical tombstone or physical deletion job can be
    /// created.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale, expired, or mismatched acknowledgement or
    /// plan, invalid identities, or database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn apply_cache_gc_first_sweep_acknowledgement(
        &self,
        acknowledgement_id: &str,
        claim_id: &str,
        actor_scope_digest: &str,
        confirmation_hash: &str,
        acknowledged_by: &str,
        acknowledged_at: i64,
    ) -> Result<String> {
        self.apply_cache_gc_first_sweep_acknowledgement_inner(
            acknowledgement_id,
            claim_id,
            actor_scope_digest,
            confirmation_hash,
            acknowledged_by,
            acknowledged_at,
            None,
        )
        .await
    }

    /// Atomically creates (when not already present) and applies a first-sweep
    /// acknowledgement together with its reviewing control-plan commit in one
    /// checked SQL batch.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale, expired, or mismatched acknowledgement or
    /// plan, invalid identities, control-plan commit failure, or database
    /// failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn acknowledge_cache_gc_first_sweep_with_plan(
        &self,
        acknowledgement_id: &str,
        cache_id: i64,
        gc_plan_id: &str,
        expected_cache_epoch: i64,
        expected_gc_policy_version: i64,
        gc_manifest_digest: &str,
        confirmation_hash: &str,
        claim_id: &str,
        actor_scope_digest: &str,
        actor: &str,
        now: i64,
        expires_at: i64,
        plan_commit: &AtomicPlanCommit<'_>,
    ) -> Result<String> {
        validate_stable_key(acknowledgement_id, "first-sweep acknowledgement id")?;
        validate_stable_key(gc_plan_id, "cache GC plan id")?;
        validate_stable_key(claim_id, "first-sweep epoch claim id")?;
        if actor_scope_digest.is_empty()
            || gc_manifest_digest.is_empty()
            || confirmation_hash.is_empty()
            || actor.trim().is_empty()
            || expires_at <= now
        {
            bail!("first-sweep acknowledgement input is invalid");
        }
        // Check delete-capability precondition before opening the batch.
        if self
            .backend
            .query_opt(
                "SELECT placement.name
                 FROM surface_placement_effective placement
                 LEFT JOIN bindings binding ON binding.id = placement.binding_id
                 LEFT JOIN binding_write_revisions revision
                   ON revision.binding_id = placement.binding_id
                  AND revision.revision = placement.authority_observed_binding_write_revision
                 LEFT JOIN binding_write_state write_state
                   ON write_state.binding_id = placement.binding_id
                 LEFT JOIN oci_conditional_delete_capabilities capability
                   ON capability.binding_id = placement.binding_id
                  AND capability.binding_write_revision =
                    write_state.current_write_revision
                 WHERE placement.cache_id = ?1
                   AND (COALESCE(binding.kind, '') = 'r2'
                     OR (COALESCE(binding.kind, '') <> 'deployment_r2'
                       AND (placement.requires_conditional_writes <> 1
                         OR COALESCE(revision.conditional_writes_supported, 0) <> 1))
                     OR (binding.kind = 'deployment_r2'
                       AND (COALESCE(capability.state, '') <> 'valid'
                         OR capability.binding_resource_version <>
                           binding.resource_version
                         OR capability.observed_at < ?2)))
                 LIMIT 1",
                &vals![cache_id, now.saturating_sub(DELETE_CAPABILITY_MAX_AGE_SECS)],
            )
            .await?
            .is_some()
        {
            bail!("cache has a placement without a validated identity-checked deletion capability");
        }
        let statements = [
            Self::atomic_commit_topology_plan_statement(plan_commit)?,
            Statement::new(
                "INSERT INTO cache_gc_first_sweep_acknowledgements
                 (acknowledgement_id, cache_id, gc_plan_id, state,
                  expected_cache_epoch, expected_gc_policy_version,
                  gc_manifest_digest, confirmation_hash, created_by,
                  created_at, expires_at, acknowledged_by, acknowledged_at)
                 SELECT ?1, plan.cache_id, plan.plan_id, 'applied', ?4, ?5,
                        ?6, ?7, ?8, ?9, ?10, ?8, ?9
                 FROM cache_gc_plans plan
                 JOIN cache_gc_state state ON state.cache_id = plan.cache_id
                 JOIN cache_gc_heads head ON head.cache_id = state.cache_id
                 JOIN cache_gc_policies policy ON policy.cache_id = plan.cache_id
                 WHERE plan.cache_id = ?2 AND plan.plan_id = ?3
                   AND plan.expected_epoch = ?4 AND plan.manifest_digest = ?6
                   AND plan.confirmation_hash = ?7
                   AND plan.actor_scope_digest = ?11
                   AND plan.created_at <= ?9 AND plan.expires_at > ?9
                   AND plan.applied_at IS NULL
                   AND EXISTS (SELECT 1 FROM cache_gc_plan_build_assertions assertion
                     WHERE assertion.cache_id = plan.cache_id
                       AND assertion.plan_id = plan.plan_id AND assertion.ok = 1)
                   AND state.epoch = ?4 AND state.destructive_enabled = 0
                   AND head.first_sweep_acknowledgement_id IS NULL
                   AND head.current_mark_generation_id = plan.generation_id
                   AND policy.resource_version = ?5",
                vals![
                    acknowledgement_id,
                    cache_id,
                    gc_plan_id,
                    expected_cache_epoch,
                    expected_gc_policy_version,
                    gc_manifest_digest,
                    confirmation_hash,
                    actor,
                    now,
                    expires_at,
                    actor_scope_digest
                ],
            )
            .expecting(1),
            Statement::new(
                "UPDATE cache_gc_state
                 SET epoch = epoch + 1, epoch_owner_token = ?3,
                     topology_generation = topology_generation + 1,
                     destructive_enabled = 1,
                     resource_version = resource_version + 1
                 WHERE cache_id = ?1 AND epoch = ?2
                   AND destructive_enabled = 0
                   AND NOT EXISTS (
                     SELECT 1 FROM surface_placement_effective placement
                     LEFT JOIN bindings binding
                       ON binding.id = placement.binding_id
                     LEFT JOIN binding_write_revisions revision
                       ON revision.binding_id = placement.binding_id
                      AND revision.revision = placement.authority_observed_binding_write_revision
                     LEFT JOIN binding_write_state write_state
                       ON write_state.binding_id = placement.binding_id
                     LEFT JOIN oci_conditional_delete_capabilities capability
                       ON capability.binding_id = placement.binding_id
                      AND capability.binding_write_revision =
                        write_state.current_write_revision
                     WHERE placement.cache_id = ?1
                       AND (COALESCE(binding.kind, '') = 'r2'
                         OR (COALESCE(binding.kind, '') <> 'deployment_r2'
                           AND (placement.requires_conditional_writes <> 1
                             OR COALESCE(revision.conditional_writes_supported, 0) <> 1))
                         OR (binding.kind = 'deployment_r2'
                           AND (COALESCE(capability.state, '') <> 'valid'
                             OR capability.binding_resource_version <>
                               binding.resource_version
                             OR capability.observed_at < ?5))))
                   AND EXISTS (SELECT 1
                     FROM cache_gc_first_sweep_acknowledgements acknowledgement
                     WHERE acknowledgement.acknowledgement_id = ?4
                       AND acknowledgement.cache_id = ?1
                       AND acknowledgement.state = 'applied')",
                vals![
                    cache_id,
                    expected_cache_epoch,
                    claim_id,
                    acknowledgement_id,
                    now.saturating_sub(DELETE_CAPABILITY_MAX_AGE_SECS)
                ],
            )
            .expecting(1),
            Statement::new(
                "UPDATE cache_gc_heads
                 SET first_sweep_acknowledgement_id = ?2,
                     first_sweep_acknowledgement_state = 'applied',
                     first_sweep_acknowledged_at = ?3,
                     resource_version = resource_version + 1,
                     updated_at = ?3
                 WHERE cache_id = ?1
                   AND first_sweep_acknowledgement_id IS NULL
                   AND EXISTS (SELECT 1
                     FROM cache_gc_first_sweep_acknowledgements acknowledgement
                     WHERE acknowledgement.acknowledgement_id = ?2
                       AND acknowledgement.cache_id = ?1
                       AND acknowledgement.state = 'applied')",
                vals![cache_id, acknowledgement_id, now],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_epoch_assertions
                 (mutation_id, cache_id, expected_epoch, resulting_epoch,
                  epoch_owner_token, mutation_kind, ok, asserted_at)
                 VALUES (?1, ?2, ?3, ?3 + 1, ?1, 'topology',
                   CASE WHEN EXISTS (SELECT 1 FROM cache_gc_state
                     WHERE cache_id = ?2 AND epoch = ?3 + 1
                       AND epoch_owner_token = ?1 AND destructive_enabled = 1)
                     AND EXISTS (SELECT 1 FROM cache_gc_heads
                       WHERE cache_id = ?2
                         AND first_sweep_acknowledgement_id = ?4
                         AND first_sweep_acknowledgement_state = 'applied')
                   THEN 1 ELSE 0 END, ?5)",
                vals![
                    claim_id,
                    cache_id,
                    expected_cache_epoch,
                    acknowledgement_id,
                    now
                ],
            )
            .expecting(1),
        ];
        self.backend.checked_batch(&statements).await?;
        Ok(acknowledgement_id.to_string())
    }

    #[allow(clippy::too_many_arguments)]
    async fn apply_cache_gc_first_sweep_acknowledgement_inner(
        &self,
        acknowledgement_id: &str,
        claim_id: &str,
        actor_scope_digest: &str,
        confirmation_hash: &str,
        acknowledged_by: &str,
        acknowledged_at: i64,
        _unused: Option<()>,
    ) -> Result<String> {
        validate_stable_key(acknowledgement_id, "first-sweep acknowledgement id")?;
        validate_stable_key(claim_id, "first-sweep epoch claim id")?;
        if actor_scope_digest.is_empty()
            || confirmation_hash.is_empty()
            || acknowledged_by.trim().is_empty()
        {
            bail!("first-sweep acknowledgement apply input is invalid");
        }

        if self
            .backend
            .query_opt(
                "SELECT acknowledgement.acknowledgement_id
                 FROM cache_gc_first_sweep_acknowledgements acknowledgement
                 JOIN cache_gc_plans plan ON plan.plan_id = acknowledgement.gc_plan_id
                   AND plan.cache_id = acknowledgement.cache_id
                 WHERE acknowledgement.acknowledgement_id = ?1
                   AND acknowledgement.state = 'applied'
                   AND acknowledgement.confirmation_hash = ?2
                   AND acknowledgement.acknowledged_by = ?3
                   AND plan.actor_scope_digest = ?4",
                &vals![
                    acknowledgement_id,
                    confirmation_hash,
                    acknowledged_by,
                    actor_scope_digest
                ],
            )
            .await?
            .is_some()
        {
            return Ok(acknowledgement_id.to_string());
        }

        let row = self
            .backend
            .query_opt(
                "SELECT acknowledgement.cache_id,
                        acknowledgement.expected_cache_epoch
                 FROM cache_gc_first_sweep_acknowledgements acknowledgement
                 JOIN cache_gc_plans plan ON plan.plan_id = acknowledgement.gc_plan_id
                   AND plan.cache_id = acknowledgement.cache_id
                 JOIN cache_gc_state state ON state.cache_id = acknowledgement.cache_id
                 JOIN cache_gc_policies policy ON policy.cache_id = state.cache_id
                 WHERE acknowledgement.acknowledgement_id = ?1
                   AND acknowledgement.state = 'planned'
                   AND acknowledgement.confirmation_hash = ?2
                   AND acknowledgement.gc_manifest_digest = plan.manifest_digest
                   AND acknowledgement.expected_cache_epoch = plan.expected_epoch
                   AND acknowledgement.expected_gc_policy_version
                     = policy.resource_version
                   AND plan.actor_scope_digest = ?3
                   AND plan.confirmation_hash = ?2
                   AND plan.applied_at IS NULL
                   AND acknowledgement.expires_at > ?4
                   AND plan.expires_at > ?4
                   AND state.epoch = acknowledgement.expected_cache_epoch
                   AND state.destructive_enabled = 0",
                &vals![
                    acknowledgement_id,
                    confirmation_hash,
                    actor_scope_digest,
                    acknowledged_at
                ],
            )
            .await?
            .context("first-sweep acknowledgement is stale, expired, or mismatched")?;
        let cache_id: i64 = row.get(0)?;
        let expected_epoch: i64 = row.get(1)?;
        if self
            .backend
            .query_opt(
                "SELECT placement.name
                 FROM surface_placement_effective placement
                 LEFT JOIN bindings binding ON binding.id = placement.binding_id
                 LEFT JOIN binding_write_revisions revision
                   ON revision.binding_id = placement.binding_id
                  AND revision.revision = placement.authority_observed_binding_write_revision
                 LEFT JOIN binding_write_state write_state
                   ON write_state.binding_id = placement.binding_id
                 LEFT JOIN oci_conditional_delete_capabilities capability
                   ON capability.binding_id = placement.binding_id
                  AND capability.binding_write_revision =
                    write_state.current_write_revision
                 WHERE placement.cache_id = ?1
                   AND (COALESCE(binding.kind, '') = 'r2'
                     OR (COALESCE(binding.kind, '') <> 'deployment_r2'
                       AND (placement.requires_conditional_writes <> 1
                         OR COALESCE(revision.conditional_writes_supported, 0) <> 1))
                     OR (binding.kind = 'deployment_r2'
                       AND (COALESCE(capability.state, '') <> 'valid'
                         OR capability.binding_resource_version <>
                           binding.resource_version
                         OR capability.observed_at < ?2)))
                 LIMIT 1",
                &vals![
                    cache_id,
                    acknowledged_at.saturating_sub(DELETE_CAPABILITY_MAX_AGE_SECS)
                ],
            )
            .await?
            .is_some()
        {
            bail!("cache has a placement without a validated identity-checked deletion capability");
        }
        let statements = [
            Statement::new(
                "UPDATE cache_gc_first_sweep_acknowledgements
                 SET state = 'applied', acknowledged_by = ?2,
                     acknowledged_at = ?3
                 WHERE acknowledgement_id = ?1 AND state = 'planned'
                   AND confirmation_hash = ?4 AND expires_at > ?3",
                vals![
                    acknowledgement_id,
                    acknowledged_by,
                    acknowledged_at,
                    confirmation_hash
                ],
            )
            .expecting(1),
            Statement::new(
                "UPDATE cache_gc_state
                 SET epoch = epoch + 1, epoch_owner_token = ?3,
                     topology_generation = topology_generation + 1,
                     destructive_enabled = 1,
                     resource_version = resource_version + 1
                 WHERE cache_id = ?1 AND epoch = ?2
                   AND destructive_enabled = 0
                   AND NOT EXISTS (
                     SELECT 1 FROM surface_placement_effective placement
                     LEFT JOIN bindings binding
                       ON binding.id = placement.binding_id
                     LEFT JOIN binding_write_revisions revision
                       ON revision.binding_id = placement.binding_id
                      AND revision.revision = placement.authority_observed_binding_write_revision
                     LEFT JOIN binding_write_state write_state
                       ON write_state.binding_id = placement.binding_id
                     LEFT JOIN oci_conditional_delete_capabilities capability
                       ON capability.binding_id = placement.binding_id
                      AND capability.binding_write_revision =
                        write_state.current_write_revision
                     WHERE placement.cache_id = ?1
                       AND (COALESCE(binding.kind, '') = 'r2'
                         OR (COALESCE(binding.kind, '') <> 'deployment_r2'
                           AND (placement.requires_conditional_writes <> 1
                             OR COALESCE(revision.conditional_writes_supported, 0) <> 1))
                         OR (binding.kind = 'deployment_r2'
                           AND (COALESCE(capability.state, '') <> 'valid'
                             OR capability.binding_resource_version <>
                               binding.resource_version
                             OR capability.observed_at < ?5))))
                   AND EXISTS (SELECT 1
                     FROM cache_gc_first_sweep_acknowledgements acknowledgement
                     WHERE acknowledgement.acknowledgement_id = ?4
                       AND acknowledgement.cache_id = ?1
                       AND acknowledgement.state = 'applied')",
                vals![
                    cache_id,
                    expected_epoch,
                    claim_id,
                    acknowledgement_id,
                    acknowledged_at.saturating_sub(DELETE_CAPABILITY_MAX_AGE_SECS)
                ],
            )
            .expecting(1),
            Statement::new(
                "UPDATE cache_gc_heads
                 SET first_sweep_acknowledgement_id = ?2,
                     first_sweep_acknowledgement_state = 'applied',
                     first_sweep_acknowledged_at = ?3,
                     resource_version = resource_version + 1,
                     updated_at = ?3
                 WHERE cache_id = ?1
                   AND first_sweep_acknowledgement_id IS NULL
                   AND EXISTS (SELECT 1
                     FROM cache_gc_first_sweep_acknowledgements acknowledgement
                     WHERE acknowledgement.acknowledgement_id = ?2
                       AND acknowledgement.cache_id = ?1
                       AND acknowledgement.state = 'applied')",
                vals![cache_id, acknowledgement_id, acknowledged_at],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_epoch_assertions
                 (mutation_id, cache_id, expected_epoch, resulting_epoch,
                  epoch_owner_token, mutation_kind, ok, asserted_at)
                 VALUES (?1, ?2, ?3, ?3 + 1, ?1, 'topology',
                   CASE WHEN EXISTS (SELECT 1 FROM cache_gc_state
                     WHERE cache_id = ?2 AND epoch = ?3 + 1
                       AND epoch_owner_token = ?1 AND destructive_enabled = 1)
                     AND EXISTS (SELECT 1 FROM cache_gc_heads
                       WHERE cache_id = ?2
                         AND first_sweep_acknowledgement_id = ?4
                         AND first_sweep_acknowledgement_state = 'applied')
                   THEN 1 ELSE 0 END, ?5)",
                vals![
                    claim_id,
                    cache_id,
                    expected_epoch,
                    acknowledgement_id,
                    acknowledged_at
                ],
            )
            .expecting(1),
        ];
        self.backend.checked_batch(&statements).await?;
        Ok(acknowledgement_id.to_string())
    }
    pub async fn initialize_cache_gc_topology(
        &self,
        policy: &CacheGcPolicyRecord,
        inventory_generation: i64,
        epoch_owner_token: &str,
    ) -> Result<()> {
        validate_gc_policy(policy)?;
        validate_stable_key(epoch_owner_token, "initial cache epoch owner")?;
        if inventory_generation <= 0 {
            bail!("initial cache inventory generation must be positive");
        }
        let statements = vec![
            Statement::new(
                "INSERT INTO cache_gc_policies
                 (cache_id, unreferenced_grace_secs, soft_max_bytes,
                  soft_max_objects, schedule_secs, deletion_concurrency,
                  retry_initial_secs, retry_max_secs, retry_max_attempts,
                  tombstone_retention_secs, resource_version)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1
                 FROM binary_caches WHERE id = ?1",
                vals![
                    policy.cache_id,
                    policy.unreferenced_grace_secs,
                    policy.soft_max_bytes,
                    policy.soft_max_objects,
                    policy.schedule_secs,
                    policy.deletion_concurrency,
                    policy.retry_initial_secs,
                    policy.retry_max_secs,
                    policy.retry_max_attempts,
                    policy.tombstone_retention_secs
                ],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_state
                 (cache_id, epoch, epoch_owner_token, root_generation,
                  object_graph_generation, inventory_generation,
                  topology_generation, destructive_enabled, resource_version)
                 SELECT inventory.cache_id, 0, ?3, 0, 0,
                        inventory.generation, 0, 0, 1
                 FROM cache_inventory_generations inventory
                 WHERE inventory.cache_id = ?1 AND inventory.generation = ?2
                   AND inventory.state = 'published'",
                vals![policy.cache_id, inventory_generation, epoch_owner_token],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_deletion_capacity (cache_id, running_count)
                 VALUES (?1, 0)",
                vals![policy.cache_id],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_heads
                 (cache_id, resource_version, updated_at)
                 SELECT ?1, 1, 0 FROM cache_gc_state WHERE cache_id = ?1",
                vals![policy.cache_id],
            )
            .expecting(1),
        ];
        self.backend.checked_batch(&statements).await
    }

    /// Replaces cache-global sweep mechanics under policy-version and epoch CAS.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid policy, stale versions, or database failure.
    pub async fn set_cache_gc_policy_topology(
        &self,
        policy: &CacheGcPolicyRecord,
        expected_epoch: i64,
        mutation_id: &str,
        updated_at: i64,
    ) -> Result<()> {
        self.set_cache_gc_policy_topology_inner(
            policy,
            expected_epoch,
            mutation_id,
            updated_at,
            None,
        )
        .await
    }

    /// Replaces cache-global sweep mechanics under policy-version and epoch CAS
    /// and atomically commits the reviewing control plan in one checked SQL batch.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid policy, stale versions, control-plan commit
    /// failure, or database failure.
    pub async fn set_cache_gc_policy_topology_with_plan(
        &self,
        policy: &CacheGcPolicyRecord,
        expected_epoch: i64,
        mutation_id: &str,
        updated_at: i64,
        plan_commit: &AtomicPlanCommit<'_>,
    ) -> Result<()> {
        self.set_cache_gc_policy_topology_inner(
            policy,
            expected_epoch,
            mutation_id,
            updated_at,
            Some(plan_commit),
        )
        .await
    }

    async fn set_cache_gc_policy_topology_inner(
        &self,
        policy: &CacheGcPolicyRecord,
        expected_epoch: i64,
        mutation_id: &str,
        updated_at: i64,
        plan_commit: Option<&AtomicPlanCommit<'_>>,
    ) -> Result<()> {
        validate_gc_policy(policy)?;
        validate_stable_key(mutation_id, "cache GC policy mutation id")?;
        if expected_epoch < 0 || policy.resource_version <= 0 {
            bail!("expected cache epoch and policy version are invalid");
        }
        let mut statements = Vec::with_capacity(4);
        if let Some(commit) = plan_commit {
            statements.push(Self::atomic_commit_topology_plan_statement(commit)?);
        }
        statements.extend([
            Statement::new(
                "UPDATE cache_gc_policies SET unreferenced_grace_secs = ?2,
                   soft_max_bytes = ?3, soft_max_objects = ?4,
                   schedule_secs = ?5, deletion_concurrency = ?6,
                   retry_initial_secs = ?7, retry_max_secs = ?8,
                   retry_max_attempts = ?9, tombstone_retention_secs = ?10,
                   resource_version = resource_version + 1
                 WHERE cache_id = ?1 AND resource_version = ?11",
                vals![
                    policy.cache_id,
                    policy.unreferenced_grace_secs,
                    policy.soft_max_bytes,
                    policy.soft_max_objects,
                    policy.schedule_secs,
                    policy.deletion_concurrency,
                    policy.retry_initial_secs,
                    policy.retry_max_secs,
                    policy.retry_max_attempts,
                    policy.tombstone_retention_secs,
                    policy.resource_version
                ],
            )
            .expecting(1),
            epoch_update_statement(
                policy.cache_id,
                expected_epoch,
                mutation_id,
                "root_generation = root_generation",
            ),
            epoch_assertion_statement(
                mutation_id,
                policy.cache_id,
                expected_epoch,
                "policy",
                updated_at,
                &format!(
                    "EXISTS (SELECT 1 FROM cache_gc_policies WHERE cache_id = {} AND resource_version = {})",
                    policy.cache_id,
                    policy.resource_version + 1
                ),
            ),
        ]);
        self.backend.checked_batch(&statements).await
    }

    /// Advances the cache topology generation after a placement or route mutation.
    ///
    /// Callers must include this statement in the same higher-level checked
    /// transaction as the topology mutation; the method is exposed for
    /// reconcilers whose topology write is already durable and must establish
    /// a new GC planning fence before further work.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid token, stale cache epoch, or database
    /// failure.
    pub async fn advance_cache_gc_topology_generation(
        &self,
        cache_id: i64,
        expected_epoch: i64,
        mutation_id: &str,
        changed_at: i64,
    ) -> Result<()> {
        let statements = Self::advance_cache_gc_topology_generation_statements(
            cache_id,
            expected_epoch,
            mutation_id,
            changed_at,
        )?;
        self.backend.checked_batch(&statements).await
    }

    pub(crate) fn advance_cache_gc_topology_generation_statements(
        cache_id: i64,
        expected_epoch: i64,
        mutation_id: &str,
        changed_at: i64,
    ) -> Result<Vec<CheckedStatement>> {
        validate_stable_key(mutation_id, "cache topology mutation id")?;
        Ok(vec![
            epoch_update_statement(
                cache_id,
                expected_epoch,
                mutation_id,
                "topology_generation = topology_generation + 1",
            ),
            epoch_assertion_statement(
                mutation_id,
                cache_id,
                expected_epoch,
                "topology",
                changed_at,
                "1 = 1",
            ),
        ])
    }

    /// Persists a complete immutable relational GC plan.
    ///
    /// The final checked assertion proves complete physical action coverage and
    /// narinfo-before-NAR dependency edges, including shared NAR fan-in.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid/duplicate manifest entries, stale mark or
    /// presence inputs, incomplete action coverage/dependencies, an unsafe
    /// grace candidate, or database failure.
    pub async fn create_cache_gc_plan_topology(&self, input: &CreateCacheGcPlan) -> Result<()> {
        self.assert_cache_gc_delete_topology_supported(input.cache_id, input.created_at)
            .await?;
        validate_stable_key(&input.plan_id, "cache GC plan id")?;
        validate_stable_key(&input.generation_id, "cache GC generation id")?;
        if input.cache_id <= 0
            || input.expected_epoch < 0
            || input.expires_at <= input.created_at
            || input.input_versions_digest.is_empty()
            || input.manifest_digest.is_empty()
            || input.actor_scope_digest.is_empty()
            || input.confirmation_hash.is_empty()
            || input.created_by.trim().is_empty()
            || input.request_idempotency_key.is_empty()
            || input.request_digest.is_empty()
        {
            bail!("cache GC plan identity, versions, digests, or lifetime are invalid");
        }
        if !input
            .objects
            .windows(2)
            .all(|pair| pair[0].cache_object_id < pair[1].cache_object_id)
            || !input
                .actions
                .windows(2)
                .all(|pair| pair[0].action_id < pair[1].action_id)
            || !input.object_actions.windows(2).all(|pair| {
                (&pair[0].cache_object_id, &pair[0].action_id)
                    < (&pair[1].cache_object_id, &pair[1].action_id)
            })
            || !input.dependencies.windows(2).all(|pair| {
                (&pair[0].action_id, &pair[0].prerequisite_action_id)
                    < (&pair[1].action_id, &pair[1].prerequisite_action_id)
            })
        {
            bail!("cache GC plan manifests must be strictly canonically ordered");
        }
        let generation = self
            .backend
            .query_opt(
                "SELECT expected_epoch, root_generation,
                   object_graph_generation, inventory_generation,
                   gc_policy_version, topology_version, root_count,
                   marked_object_count, coverage_error_count,
                   parent_mark_generation_id
                 FROM cache_gc_generations
                 WHERE cache_id = ?1 AND generation_id = ?2
                   AND state = 'complete'",
                &vals![input.cache_id, input.generation_id],
            )
            .await?
            .context("cache GC plan requires a complete mark generation")?;
        let topology_snapshot_digest = self
            .cache_gc_generation_topology_digest(input.cache_id, &input.generation_id)
            .await?;
        let derived_input_versions_digest = digest_text(&format!(
            "cache={};epoch={};roots={};graph={};inventory={};policy={};topology={};topology_snapshot={};root_count={};mark_count={};coverage_errors={};parent_mark={:?}",
            input.cache_id,
            generation.get::<i64>(0)?,
            generation.get::<i64>(1)?,
            generation.get::<i64>(2)?,
            generation.get::<i64>(3)?,
            generation.get::<i64>(4)?,
            generation.get::<i64>(5)?,
            topology_snapshot_digest,
            generation.get::<i64>(6)?,
            generation.get::<i64>(7)?,
            generation.get::<i64>(8)?,
            generation.get::<Option<String>>(9)?,
        ));
        let derived_manifest_digest = cache_gc_manifest_digest(input)?;
        let derived_confirmation_hash = digest_text(&format!(
            "plan={};inputs={};manifest={};actor_scope={};expires_at={}",
            input.plan_id,
            derived_input_versions_digest,
            derived_manifest_digest,
            input.actor_scope_digest,
            input.expires_at
        ));
        if input.input_versions_digest != derived_input_versions_digest
            || input.manifest_digest != derived_manifest_digest
            || input.confirmation_hash != derived_confirmation_hash
        {
            bail!("cache GC plan digests do not match their canonical relational inputs");
        }
        let mut statements = vec![
            Statement::new(
                "INSERT INTO cache_gc_plans
                 (plan_id, cache_id, generation_id, expected_epoch,
                  input_versions_digest, manifest_digest, actor_scope_digest,
                  confirmation_hash, created_by, request_idempotency_key,
                  request_digest, created_at, expires_at)
                 SELECT ?1, generation.cache_id, generation.generation_id,
                        generation.expected_epoch, ?5, ?6, ?7, ?8, ?9, ?10,
                        ?11, ?12, ?13
                 FROM cache_gc_generations generation
                 JOIN cache_gc_state state ON state.cache_id = generation.cache_id
                 JOIN cache_gc_heads head ON head.cache_id = state.cache_id
                 WHERE generation.cache_id = ?2 AND generation.generation_id = ?3
                   AND generation.state = 'complete'
                   AND generation.coverage_error_count = 0
                   AND generation.expected_epoch = ?4
                   AND state.epoch = ?4
                   AND head.current_mark_generation_id = generation.generation_id",
                vals![
                    input.plan_id,
                    input.cache_id,
                    input.generation_id,
                    input.expected_epoch,
                    input.input_versions_digest,
                    input.manifest_digest,
                    input.actor_scope_digest,
                    input.confirmation_hash,
                    input.created_by,
                    input.request_idempotency_key,
                    input.request_digest,
                    input.created_at,
                    input.expires_at
                ],
            )
            .expecting(1),
        ];
        // The v1 GC schema requires a delete-credential foreign key. R2 uses
        // a separate validated capability, so its marker stays invalid and
        // headless; no storage secret can be resolved through this row.
        let action_binding_ids = input
            .actions
            .iter()
            .map(|action| action.binding_id)
            .collect::<BTreeSet<_>>();
        for binding_id in action_binding_ids {
            statements.push(
                Statement::new(
                    "INSERT INTO binding_credential_revisions
                     (binding_id, purpose, generation, secret_version_ref,
                      validation_state, validated_at, validation_error,
                      credential_fingerprint, created_by, created_at)
                     SELECT binding.id, 'delete', 1,
                            'worker://aos-hub/default-storage/v1/delete-capability-marker',
                            'invalid', ?2,
                            'deployment R2 deletion uses a separate validated capability',
                            ?3, 'system:cache-gc', ?2
                     FROM bindings binding
                     WHERE binding.id = ?1 AND binding.kind = 'deployment_r2'
                       AND binding.is_instance_default = 1
                     ON CONFLICT(binding_id, purpose, generation) DO NOTHING",
                    vals![
                        binding_id,
                        input.created_at,
                        digest_text("deployment-r2-delete-capability-marker-v1")
                    ],
                )
                .unchecked(),
            );
        }
        for object in &input.objects {
            if object.cache_object_id <= 0
                || object.expected_object_version <= 0
                || object.expected_unreferenced_since < 0
                || object.logical_bytes < 0
                || !matches!(
                    object.eligibility_reason.as_str(),
                    "ttl" | "byte_cap" | "object_cap"
                )
            {
                bail!("cache GC candidate is malformed");
            }
            validate_store_hash(&object.store_hash)?;
            statements.push(
                Statement::new(
                    format!(
                        "INSERT INTO cache_gc_plan_objects
                     (cache_id, plan_id, cache_object_id, store_hash,
                      expected_object_version, expected_unreferenced_since,
                      eligibility_reason, logical_bytes)
                     SELECT ?1, ?2, object.id, object.store_hash, ?5, ?6, ?7, ?8
                     FROM cache_objects object
                     JOIN cache_gc_policies policy ON policy.cache_id = object.cache_id
                     WHERE object.cache_id = ?1 AND object.id = ?3
                       AND object.store_hash = ?4
                       AND object.lifecycle_state = 'active'
                       AND object.resource_version = ?5
                       AND object.unreferenced_since = ?6
                       AND object.file_size = ?8
                       AND object.unreferenced_since
                         + policy.unreferenced_grace_secs <= ?9
                       AND ((?7 = 'ttl')
                         OR (?7 = 'byte_cap' AND policy.soft_max_bytes IS NOT NULL
                           AND (SELECT COALESCE(SUM(active.file_size), 0)
                             FROM cache_objects active
                             WHERE active.cache_id = ?1
                               AND active.lifecycle_state = 'active')
                             > policy.soft_max_bytes)
                         OR (?7 = 'object_cap' AND policy.soft_max_objects IS NOT NULL
                           AND (SELECT COUNT(*) FROM cache_objects active
                             WHERE active.cache_id = ?1
                               AND active.lifecycle_state = 'active')
                             > policy.soft_max_objects))
                       AND NOT EXISTS ({staged_roots}
                         SELECT 1 FROM retained WHERE cache_object_id = object.id)
                       AND NOT EXISTS (SELECT 1 FROM cache_gc_marks mark
                         JOIN cache_gc_plans plan ON plan.generation_id = mark.generation_id
                           AND plan.cache_id = mark.cache_id
                         WHERE plan.cache_id = ?1 AND plan.plan_id = ?2
                           AND mark.cache_object_id = object.id)",
                        staged_roots = staged_store_closure("?1", "?9"),
                    ),
                    vals![
                        input.cache_id,
                        input.plan_id,
                        object.cache_object_id,
                        object.store_hash,
                        object.expected_object_version,
                        object.expected_unreferenced_since,
                        object.eligibility_reason,
                        object.logical_bytes,
                        input.created_at
                    ],
                )
                .expecting(1),
            );
        }
        for action in &input.actions {
            validate_stable_key(&action.action_id, "cache GC action id")?;
            validate_optional_provider_version(action.expected_provider_version.as_deref())?;
            if !matches!(action.phase.as_str(), "narinfo" | "nar")
                || action.surface_object_id <= 0
                || action.placement_id <= 0
                || action.expected_inventory_generation <= 0
                || action.binding_id <= 0
                || action.binding_resource_version <= 0
                || action.delete_credential_generation <= 0
                || action.expected_size.is_some_and(|size| size < 0)
                || action.estimated_reclaimable_bytes < 0
            {
                bail!("cache GC physical action is malformed");
            }
            aos_hub_model::delivery_http::strong_if_match_etag(
                action
                    .expected_etag
                    .as_deref()
                    .context("cache GC physical action requires a strong ETag")?,
            )?;
            statements.push(
                Statement::new(
                    "INSERT INTO cache_gc_plan_actions
                     (action_id, cache_id, plan_id, surface_object_id,
                      placement_id, phase, expected_etag, expected_hash,
                      expected_size, expected_inventory_generation,
                      binding_id, binding_resource_version,
                      delete_credential_generation, estimated_reclaimable_bytes,
                      expected_provider_version)
                     SELECT ?3, ?1, ?2, presence.surface_object_id,
                            presence.placement_id, ?6, ?7, ?8, ?9, ?10,
                            ?11, ?12, ?13, ?14, ?16
                     FROM object_placements presence
                     JOIN cache_gc_state state ON state.cache_id = presence.cache_id
                     JOIN surface_placements placement
                       ON placement.id = presence.placement_id
                      AND placement.cache_id = presence.cache_id
                     JOIN bindings binding
                       ON binding.id = placement.binding_id
                     JOIN cache_inventory_placement_scans scan
                       ON scan.cache_id = presence.cache_id
                      AND scan.placement_id = presence.placement_id
                      AND scan.generation = presence.observed_inventory_generation
                     LEFT JOIN binding_credential_revisions credential
                       ON credential.binding_id = binding.id
                      AND credential.purpose = 'delete'
                      AND credential.generation = ?13
                     LEFT JOIN binding_credential_heads credential_head
                       ON credential_head.binding_id = binding.id
                      AND credential_head.purpose = 'delete'
                     LEFT JOIN binding_write_state write_state
                       ON write_state.binding_id = binding.id
                     LEFT JOIN oci_conditional_delete_capabilities capability
                       ON capability.binding_id = binding.id
                      AND capability.binding_write_revision =
                        write_state.current_write_revision
                     WHERE presence.cache_id = ?1
                       AND presence.surface_object_id = ?4
                       AND presence.placement_id = ?5
                       AND (presence.state IN ('present', 'corrupt') OR (
                         presence.state = 'deleting' AND EXISTS (
                           SELECT 1 FROM object_deletion_jobs existing
                           WHERE existing.surface_object_id = presence.surface_object_id
                             AND existing.placement_id = presence.placement_id
                             AND existing.cache_id = presence.cache_id
                             AND existing.active_slot = 1
                             AND existing.phase = ?6
                             AND (existing.expected_etag = ?7
                               OR (existing.expected_etag IS NULL AND CAST(?7 AS VARCHAR) IS NULL))
                             AND (existing.expected_hash = ?8
                               OR (existing.expected_hash IS NULL AND CAST(?8 AS VARCHAR) IS NULL))
                             AND (existing.expected_size = ?9
                               OR (existing.expected_size IS NULL AND CAST(?9 AS BIGINT) IS NULL))
                             AND (existing.expected_provider_version = ?16
                               OR (existing.expected_provider_version IS NULL AND CAST(?16 AS VARCHAR) IS NULL))
                             AND existing.expected_inventory_generation = ?10)))
                       AND (presence.provider_version = ?16
                         OR (presence.provider_version IS NULL AND CAST(?16 AS VARCHAR) IS NULL))
                       AND presence.observed_inventory_generation = ?10
                       AND state.inventory_generation = ?10
                       AND scan.completed_at IS NOT NULL
                       AND scan.binding_id = ?11
                       AND scan.binding_resource_version = ?12
                       AND placement.binding_id = ?11
                       AND binding.resource_version = ?12
                       AND ((binding.kind = 's3'
                         AND binding.is_instance_default = 0
                         AND credential.validation_state = 'valid'
                         AND credential_head.current_generation = ?13)
                         OR (binding.kind = 'deployment_r2'
                         AND binding.is_instance_default = 1
                         AND CAST(?16 AS VARCHAR) IS NOT NULL
                         AND length(?16) > 0
                         AND ?13 = 1
                         AND capability.state = 'valid'
                         AND capability.binding_resource_version =
                           binding.resource_version
                         AND capability.delete_credential_purpose IS NULL
                         AND capability.delete_credential_generation IS NULL
                         AND capability.observed_at >= ?15))
                       AND (presence.etag = ?7
                         OR (presence.etag IS NULL AND CAST(?7 AS VARCHAR) IS NULL))
                       AND (presence.observed_hash = ?8
                         OR (presence.observed_hash IS NULL AND CAST(?8 AS VARCHAR) IS NULL))
                       AND (presence.observed_size = ?9
                         OR (presence.observed_size IS NULL AND CAST(?9 AS BIGINT) IS NULL))",
                    vals![
                        input.cache_id,
                        input.plan_id,
                        action.action_id,
                        action.surface_object_id,
                        action.placement_id,
                        action.phase,
                        action.expected_etag,
                        action.expected_hash,
                        action.expected_size,
                        action.expected_inventory_generation,
                        action.binding_id,
                        action.binding_resource_version,
                        action.delete_credential_generation,
                        action.estimated_reclaimable_bytes,
                        input.created_at.saturating_sub(DELETE_CAPABILITY_MAX_AGE_SECS),
                        action.expected_provider_version
                    ],
                )
                .expecting(1),
            );
        }
        for link in &input.object_actions {
            validate_stable_key(&link.action_id, "cache GC action id")?;
            statements.push(
                Statement::new(
                    "INSERT INTO cache_gc_plan_object_actions
                     (cache_id, plan_id, cache_object_id, action_id)
                     SELECT ?1, ?2, ?3, ?4
                     WHERE EXISTS (SELECT 1 FROM cache_gc_plan_objects
                       WHERE cache_id = ?1 AND plan_id = ?2
                         AND cache_object_id = ?3)
                       AND EXISTS (SELECT 1 FROM cache_gc_plan_actions
                         WHERE cache_id = ?1 AND plan_id = ?2 AND action_id = ?4)",
                    vals![
                        input.cache_id,
                        input.plan_id,
                        link.cache_object_id,
                        link.action_id
                    ],
                )
                .expecting(1),
            );
        }
        for dependency in &input.dependencies {
            validate_stable_key(&dependency.action_id, "cache GC action id")?;
            validate_stable_key(
                &dependency.prerequisite_action_id,
                "cache GC prerequisite action id",
            )?;
            statements.push(
                Statement::new(
                    "INSERT INTO cache_gc_action_dependencies
                     (cache_id, plan_id, action_id, prerequisite_action_id)
                     SELECT ?1, ?2, dependent.action_id, prerequisite.action_id
                     FROM cache_gc_plan_actions dependent
                     JOIN cache_gc_plan_actions prerequisite
                       ON prerequisite.cache_id = dependent.cache_id
                      AND prerequisite.plan_id = dependent.plan_id
                      AND prerequisite.placement_id = dependent.placement_id
                     WHERE dependent.cache_id = ?1 AND dependent.plan_id = ?2
                       AND dependent.action_id = ?3
                       AND dependent.phase IN ('nar', 'narinfo')
                       AND prerequisite.action_id = ?4
                       AND prerequisite.phase = 'narinfo'
                       AND dependent.action_id <> prerequisite.action_id",
                    vals![
                        input.cache_id,
                        input.plan_id,
                        dependency.action_id,
                        dependency.prerequisite_action_id
                    ],
                )
                .expecting(1),
            );
        }
        statements.push(
            Statement::new(
                "INSERT INTO cache_gc_plan_build_assertions
                 (cache_id, plan_id, ok, asserted_at)
                 VALUES (?1, ?2, CASE WHEN
                   (SELECT COUNT(*) FROM cache_gc_plan_objects
                     WHERE cache_id = ?1 AND plan_id = ?2) = ?3
                   AND (SELECT COUNT(*) FROM cache_gc_plan_actions
                     WHERE cache_id = ?1 AND plan_id = ?2) = ?4
                   AND (SELECT COUNT(*) FROM cache_gc_plan_object_actions
                     WHERE cache_id = ?1 AND plan_id = ?2) = ?5
                   AND (SELECT COUNT(*) FROM cache_gc_action_dependencies
                     WHERE cache_id = ?1 AND plan_id = ?2) = ?6
                   AND NOT EXISTS (SELECT 1 FROM cache_gc_policies policy
                     WHERE policy.cache_id = ?1
                       AND policy.soft_max_bytes IS NOT NULL
                       AND (SELECT COALESCE(SUM(object.file_size), 0)
                         FROM cache_objects object
                         WHERE object.cache_id = ?1
                           AND object.lifecycle_state = 'active')
                         > policy.soft_max_bytes
                       AND (SELECT COALESCE(SUM(object.file_size), 0)
                         FROM cache_objects object
                         WHERE object.cache_id = ?1
                           AND object.lifecycle_state = 'active')
                         - (SELECT COALESCE(SUM(candidate.logical_bytes), 0)
                           FROM cache_gc_plan_objects candidate
                           WHERE candidate.cache_id = ?1 AND candidate.plan_id = ?2)
                         > policy.soft_max_bytes)
                   AND NOT EXISTS (SELECT 1 FROM cache_gc_policies policy
                     WHERE policy.cache_id = ?1
                       AND policy.soft_max_objects IS NOT NULL
                       AND (SELECT COUNT(*) FROM cache_objects object
                         WHERE object.cache_id = ?1
                           AND object.lifecycle_state = 'active')
                         > policy.soft_max_objects
                       AND (SELECT COUNT(*) FROM cache_objects object
                         WHERE object.cache_id = ?1
                           AND object.lifecycle_state = 'active')
                         - (SELECT COUNT(*) FROM cache_gc_plan_objects candidate
                           WHERE candidate.cache_id = ?1 AND candidate.plan_id = ?2)
                         > policy.soft_max_objects)
                   AND NOT EXISTS (SELECT 1 FROM cache_gc_plan_actions action
                     WHERE action.cache_id = ?1 AND action.plan_id = ?2
                       AND NOT EXISTS (SELECT 1 FROM cache_gc_plan_object_actions link
                         WHERE link.cache_id = ?1 AND link.plan_id = ?2
                           AND link.action_id = action.action_id))
                   AND NOT EXISTS (SELECT 1 FROM cache_gc_plan_object_actions link
                     JOIN cache_gc_plan_actions action
                       ON action.action_id = link.action_id
                      AND action.cache_id = link.cache_id
                      AND action.plan_id = link.plan_id
                     JOIN cache_objects object ON object.id = link.cache_object_id
                       AND object.cache_id = link.cache_id
                     WHERE link.cache_id = ?1 AND link.plan_id = ?2
                       AND ((action.phase = 'narinfo'
                         AND action.surface_object_id <> object.narinfo_surface_object_id)
                         OR (action.phase = 'nar'
                           AND action.surface_object_id <> object.nar_surface_object_id)))
                   AND NOT EXISTS (SELECT 1 FROM cache_gc_plan_actions action
                     WHERE action.cache_id = ?1 AND action.plan_id = ?2
                       AND action.phase = 'nar'
                       AND EXISTS (SELECT 1 FROM cache_objects live
                         WHERE live.cache_id = action.cache_id
                           AND live.nar_surface_object_id = action.surface_object_id
                           AND live.lifecycle_state = 'active'
                           AND NOT EXISTS (SELECT 1 FROM cache_gc_plan_objects candidate
                             WHERE candidate.cache_id = live.cache_id
                               AND candidate.plan_id = action.plan_id
                               AND candidate.cache_object_id = live.id)))
                   AND NOT EXISTS (SELECT 1 FROM cache_gc_plan_object_actions nar_link
                     JOIN cache_gc_plan_actions nar_action
                       ON nar_action.action_id = nar_link.action_id
                      AND nar_action.cache_id = nar_link.cache_id
                      AND nar_action.plan_id = nar_link.plan_id
                     JOIN cache_gc_plan_object_actions narinfo_link
                       ON narinfo_link.cache_id = nar_link.cache_id
                      AND narinfo_link.plan_id = nar_link.plan_id
                      AND narinfo_link.cache_object_id = nar_link.cache_object_id
                     JOIN cache_gc_plan_actions narinfo_action
                       ON narinfo_action.action_id = narinfo_link.action_id
                      AND narinfo_action.cache_id = narinfo_link.cache_id
                      AND narinfo_action.plan_id = narinfo_link.plan_id
                      AND narinfo_action.phase = 'narinfo'
                      AND narinfo_action.placement_id = nar_action.placement_id
                     WHERE nar_link.cache_id = ?1 AND nar_link.plan_id = ?2
                       AND nar_action.phase = 'nar'
                       AND NOT EXISTS (SELECT 1 FROM cache_gc_action_dependencies dependency
                         WHERE dependency.cache_id = ?1 AND dependency.plan_id = ?2
                           AND dependency.action_id = nar_action.action_id
                           AND dependency.prerequisite_action_id
                             = narinfo_action.action_id))
                   AND NOT EXISTS (SELECT 1 FROM cache_gc_plan_objects candidate
                     JOIN cache_objects object ON object.id = candidate.cache_object_id
                       AND object.cache_id = candidate.cache_id
                     JOIN cache_object_references ref_edge
                       ON ref_edge.cache_id = object.cache_id
                      AND (ref_edge.referenced_cache_object_id = object.id
                        OR ref_edge.referenced_store_hash = object.store_hash)
                     JOIN cache_objects referrer
                       ON referrer.id = ref_edge.cache_object_id
                      AND referrer.cache_id = ref_edge.cache_id
                     WHERE candidate.cache_id = ?1 AND candidate.plan_id = ?2
                       AND referrer.lifecycle_state = 'active'
                       AND referrer.id <> object.id
                       AND NOT EXISTS (SELECT 1 FROM cache_gc_plan_objects planned_referrer
                         WHERE planned_referrer.cache_id = referrer.cache_id
                           AND planned_referrer.plan_id = ?2
                           AND planned_referrer.cache_object_id = referrer.id))
                   AND NOT EXISTS (SELECT 1 FROM cache_gc_plan_objects candidate
                   JOIN cache_objects object ON object.id = candidate.cache_object_id
                       AND object.cache_id = candidate.cache_id
                     JOIN object_placements presence ON presence.cache_id = object.cache_id
                       AND presence.state <> 'missing'
                       AND (presence.surface_object_id = object.narinfo_surface_object_id
                         OR (presence.surface_object_id = object.nar_surface_object_id
                           AND NOT EXISTS (SELECT 1 FROM cache_objects live
                             WHERE live.cache_id = object.cache_id
                               AND live.nar_surface_object_id = object.nar_surface_object_id
                               AND live.lifecycle_state = 'active'
                               AND NOT EXISTS (SELECT 1 FROM cache_gc_plan_objects
                                 WHERE cache_id = live.cache_id AND plan_id = ?2
                                   AND cache_object_id = live.id))))
                     WHERE candidate.cache_id = ?1 AND candidate.plan_id = ?2
                       AND NOT EXISTS (SELECT 1 FROM cache_gc_plan_object_actions link
                         JOIN cache_gc_plan_actions action
                           ON action.action_id = link.action_id
                          AND action.cache_id = link.cache_id
                          AND action.plan_id = link.plan_id
                         WHERE link.cache_id = ?1 AND link.plan_id = ?2
                           AND link.cache_object_id = object.id
                           AND action.surface_object_id = presence.surface_object_id
                           AND action.placement_id = presence.placement_id))
                 THEN 1 ELSE 0 END, ?7)",
                vals![
                    input.cache_id,
                    input.plan_id,
                    i64::try_from(input.objects.len())
                        .context("cache GC object count exceeds i64")?,
                    i64::try_from(input.actions.len())
                        .context("cache GC action count exceeds i64")?,
                    i64::try_from(input.object_actions.len())
                        .context("cache GC object-action count exceeds i64")?,
                    i64::try_from(input.dependencies.len())
                        .context("cache GC dependency count exceeds i64")?,
                    input.created_at
                ],
            )
            .expecting(1),
        );
        self.backend.checked_batch(&statements).await
    }

    async fn assert_cache_gc_delete_topology_supported(
        &self,
        cache_id: i64,
        now: i64,
    ) -> Result<()> {
        if self
            .backend
            .query_opt(
                "SELECT 1 FROM surface_placements placement
                 JOIN bindings binding ON binding.id = placement.binding_id
                 LEFT JOIN binding_write_state write_state
                   ON write_state.binding_id = binding.id
                 LEFT JOIN oci_conditional_delete_capabilities capability
                   ON capability.binding_id = binding.id
                  AND capability.binding_write_revision =
                    write_state.current_write_revision
                 WHERE placement.cache_id = ?1
                   AND (binding.kind = 'r2'
                     OR (binding.kind = 'deployment_r2'
                       AND (COALESCE(capability.state, '') <> 'valid'
                         OR capability.binding_resource_version <>
                           binding.resource_version
                         OR capability.observed_at < ?2)))
                 LIMIT 1",
                &vals![cache_id, now.saturating_sub(DELETE_CAPABILITY_MAX_AGE_SECS)],
            )
            .await?
            .is_some()
        {
            bail!("destructive GC requires a fresh identity-checked deletion capability");
        }
        Ok(())
    }

    /// Begins an unreachable mark generation from one exact cache-state snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid input, absent policy/state, a stale epoch,
    /// duplicate identity, or database failure.
    pub async fn begin_cache_gc_generation(&self, input: &BeginCacheGcGeneration) -> Result<()> {
        validate_stable_key(&input.generation_id, "cache GC generation id")?;
        if input.cache_id <= 0 || input.expected_epoch < 0 {
            bail!("cache GC generation has invalid cache or epoch");
        }
        // CACHE-6: freeze staged-release store roots at mark begin (under the
        // expected epoch) so completion checks begin-time roots rather than
        // querying live staged tables.
        let staged_seed_rows = self
            .backend
            .query(
                &format!(
                    "SELECT DISTINCT staged_seed.cache_object_id
                     FROM ({staged_seeds}) staged_seed
                     ORDER BY staged_seed.cache_object_id",
                    staged_seeds = staged_cache_seeds("?1", "?2"),
                ),
                &vals![input.cache_id, input.cutoff_at],
            )
            .await?;
        let mut frozen_staged_roots = Vec::with_capacity(staged_seed_rows.len());
        for row in staged_seed_rows {
            frozen_staged_roots.push(row.get::<i64>(0)?);
        }
        let frozen_staged_roots_json = serde_json::to_string(&frozen_staged_roots)
            .context("encoding frozen staged roots for cache GC generation")?;
        let staged_roots_key =
            cache_gc_gen_staged_roots_config_key(input.cache_id, &input.generation_id);
        let statements = vec![
            Statement::new(
                "INSERT INTO cache_gc_generations
             (generation_id, cache_id, state, cutoff_at, expected_epoch,
              root_generation, object_graph_generation, inventory_generation,
              gc_policy_version, topology_version, parent_mark_generation_id,
              root_count,
              marked_object_count, coverage_error_count, created_at)
             SELECT ?1, state.cache_id, 'building', ?3, state.epoch,
                    state.root_generation, state.object_graph_generation,
                    state.inventory_generation, policy.resource_version,
                    state.topology_generation, head.current_mark_generation_id,
                    0, 0, 0, ?5
             FROM cache_gc_state state
             JOIN cache_gc_policies policy ON policy.cache_id = state.cache_id
             JOIN cache_gc_heads head ON head.cache_id = state.cache_id
             JOIN cache_inventory_generations inventory
               ON inventory.cache_id = state.cache_id
              AND inventory.generation = state.inventory_generation
             WHERE state.cache_id = ?2 AND state.epoch = ?4
               AND inventory.state = 'published'",
                vals![
                    input.generation_id,
                    input.cache_id,
                    input.cutoff_at,
                    input.expected_epoch,
                    input.created_at
                ],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_gc_generation_roots
             (cache_id, generation_id, root_reason_id, store_hash)
             WITH RECURSIVE active_refreshes(refresh_id, subscription_id) AS (
               SELECT head.current_refresh_id, subscription.id
               FROM cache_retention_subscriptions subscription
               JOIN cache_retention_refresh_heads head
                 ON head.subscription_id = subscription.id
               JOIN cache_gc_generations generation
                 ON generation.cache_id = subscription.cache_id
                AND generation.generation_id = ?2
               WHERE subscription.cache_id = ?1
                 AND ((subscription.enabled = 1
                       AND subscription.retired_at IS NULL)
                   OR (subscription.retired_at IS NOT NULL
                     AND subscription.retired_at
                       + subscription.removal_grace_secs > generation.cutoff_at))
               UNION ALL
               SELECT parent.refresh_id, parent.subscription_id
               FROM active_refreshes active
               JOIN cache_retention_refreshes child
                 ON child.refresh_id = active.refresh_id
               JOIN cache_retention_refreshes parent
                 ON parent.refresh_id = child.parent_refresh_id
               JOIN cache_gc_generations generation
                 ON generation.cache_id = parent.cache_id
                AND generation.generation_id = ?2
               WHERE child.parent_grace_until > generation.cutoff_at
                 AND parent.state = 'complete'
             )
             SELECT reason.cache_id, ?2, reason.id, reason.store_hash
             FROM cache_root_reasons reason
             JOIN cache_gc_generations generation
               ON generation.cache_id = reason.cache_id
              AND generation.generation_id = ?2
             LEFT JOIN manual_retention_roots root
               ON root.id = reason.manual_retention_root_id
             LEFT JOIN retention_leases lease
               ON lease.id = reason.retention_lease_id
             LEFT JOIN manual_retention_lease_heads lease_head
               ON lease_head.manual_retention_root_id = root.id
             WHERE reason.cache_id = ?1
               AND (reason.expires_at IS NULL
                 OR reason.expires_at > generation.cutoff_at)
               AND ((reason.refresh_id IS NOT NULL AND EXISTS (
                     SELECT 1 FROM active_refreshes active
                     WHERE active.refresh_id = reason.refresh_id))
                 OR (reason.source_kind = 'manual' AND root.deleted_at IS NULL
                   AND root.protection_kind = 'indefinite')
                 OR (reason.source_kind = 'lease' AND root.deleted_at IS NULL
                   AND root.protection_kind = 'leased'
                   AND lease_head.current_lease_id = lease.id
                   AND lease.state = 'active'
                   AND lease.begins_at <= generation.cutoff_at
                   AND lease.expires_at > generation.cutoff_at))",
                vals![input.cache_id, input.generation_id],
            )
            .unchecked(),
            Statement::new(
                "INSERT INTO cache_gc_generation_placements
                 (cache_id, generation_id, placement_id,
                  placement_resource_version, placement_name,
                  binding_id, binding_stable_id,
                  binding_resource_version, prefix, placement_kind,
                  desired_state, write_spec_version,
                  requires_conditional_writes)
                 SELECT placement.cache_id, ?2, placement.id,
                        placement.resource_version, placement.name,
                        binding.id, COALESCE(binding.stable_id, ''),
                        binding.resource_version, placement.prefix,
                        placement.kind, placement.desired_state,
                        placement.write_spec_version,
                        placement.requires_conditional_writes
                 FROM surface_placements placement
                 JOIN bindings binding
                   ON binding.id = placement.binding_id
                 JOIN cache_gc_generations generation
                   ON generation.cache_id = placement.cache_id
                  AND generation.generation_id = ?2
                 WHERE placement.cache_id = ?1",
                vals![input.cache_id, input.generation_id],
            )
            .unchecked(),
            Statement::new(
                "INSERT INTO instance_config (config_key, value) VALUES (?1, ?2)
                 ON CONFLICT(config_key) DO UPDATE SET value = excluded.value",
                vals![staged_roots_key, frozen_staged_roots_json],
            )
            .unchecked(),
        ];
        self.backend.checked_batch(&statements).await
    }

    /// Stages one closure object under a building mark generation.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing/cross-cache/tombstoned object, a terminal
    /// generation, duplicate identity, or database failure.
    pub async fn stage_cache_gc_mark(
        &self,
        cache_id: i64,
        generation_id: &str,
        cache_object_id: i64,
    ) -> Result<()> {
        validate_stable_key(generation_id, "cache GC generation id")?;
        let statement = Statement::new(
            "INSERT INTO cache_gc_marks
             (cache_id, generation_id, cache_object_id)
             SELECT generation.cache_id, generation.generation_id, object.id
             FROM cache_gc_generations generation
             JOIN cache_objects object ON object.id = ?3
               AND object.cache_id = generation.cache_id
             WHERE generation.cache_id = ?1 AND generation.generation_id = ?2
               AND generation.state = 'building'
               AND object.lifecycle_state = 'active'",
            vals![cache_id, generation_id, cache_object_id],
        )
        .expecting(1);
        self.backend.checked_batch(&[statement]).await
    }

    /// Stages one explicit coverage failure without stopping other closure walks.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed input, a terminal generation, duplicate
    /// identity, or database failure.
    pub async fn stage_cache_gc_coverage_error(
        &self,
        cache_id: i64,
        generation_id: &str,
        error: &CacheGcCoverageError,
    ) -> Result<()> {
        validate_stable_key(generation_id, "cache GC generation id")?;
        validate_stable_key(&error.error_id, "cache GC coverage error id")?;
        if !matches!(
            error.kind.as_str(),
            "missing_root" | "missing_reference" | "stale_inventory"
        ) || error.detail.trim().is_empty()
        {
            bail!("cache GC coverage error kind or detail is invalid");
        }
        if let Some(store_hash) = error.store_hash.as_deref() {
            validate_store_hash(store_hash)?;
        }
        if let Some(store_hash) = error.referenced_store_hash.as_deref() {
            validate_store_hash(store_hash)?;
        }
        let statement = Statement::new(
            "INSERT INTO cache_gc_generation_coverage_errors
             (cache_id, generation_id, error_id, kind, store_hash,
              referenced_store_hash, detail)
             SELECT cache_id, generation_id, ?3, ?4, ?5, ?6, ?7
             FROM cache_gc_generations
             WHERE cache_id = ?1 AND generation_id = ?2 AND state = 'building'",
            vals![
                cache_id,
                generation_id,
                error.error_id,
                error.kind,
                error.store_hash,
                error.referenced_store_hash,
                error.detail
            ],
        )
        .expecting(1);
        self.backend.checked_batch(&[statement]).await
    }

    /// Publishes a mark generation if its captured cache inputs remain current.
    ///
    /// Clean marks verify the frozen begin-time roots (including frozen staged
    /// roots) and reference closure, stamp `unreferenced_since` on unmarked
    /// objects, clear it on marked objects, and advance `cache_gc_heads`.
    ///
    /// Marks with recorded coverage errors (`cache_gc_generation_coverage_errors`)
    /// complete in an unclean state under the same epoch guard without stamping
    /// `unreferenced_since` or advancing `cache_gc_heads`, so they can never
    /// support a GC plan or apply (`CACHE-6`).
    ///
    /// # Errors
    ///
    /// Returns an error for a stale epoch/input generation, missing marks when
    /// no coverage errors are recorded, a terminal mark, or database failure.
    pub async fn complete_cache_gc_generation(
        &self,
        cache_id: i64,
        generation_id: &str,
        completed_at: i64,
    ) -> Result<()> {
        validate_stable_key(generation_id, "cache GC generation id")?;
        let Some(row) = self
            .backend
            .query_opt(
                "SELECT cutoff_at,
                        (SELECT COUNT(*) FROM cache_gc_generation_coverage_errors coverage
                         WHERE coverage.cache_id = cache_gc_generations.cache_id
                           AND coverage.generation_id = cache_gc_generations.generation_id)
                 FROM cache_gc_generations
                 WHERE cache_id = ?1 AND generation_id = ?2",
                &vals![cache_id, generation_id],
            )
            .await?
        else {
            bail!("cache GC generation not found");
        };
        let cutoff_at: i64 = row.get(0)?;
        let staged_coverage_errors: i64 = row.get(1)?;
        let frozen_staged_roots = self
            .frozen_cache_gc_generation_staged_roots(cache_id, generation_id)
            .await?;
        let frozen_staged_count = i64::try_from(frozen_staged_roots.len())?;

        // CACHE-6: when coverage errors were recorded on this mark generation,
        // allow unclean completion under the begin-time epoch guard, but stamp
        // nothing on `cache_objects` and do NOT advance `cache_gc_heads` so no
        // plan or apply may consume this mark.
        if staged_coverage_errors > 0 {
            let unclean_statement = Statement::new(
                "UPDATE cache_gc_generations SET state = 'complete',
                   scanned_object_count = (SELECT COUNT(*) FROM cache_objects
                     WHERE cache_id = ?1 AND lifecycle_state = 'active'),
                   root_count = (SELECT COUNT(*) FROM cache_gc_generation_roots
                     WHERE cache_id = ?1 AND generation_id = ?2) + ?5,
                   marked_object_count = (SELECT COUNT(*) FROM cache_gc_marks
                     WHERE cache_id = ?1 AND generation_id = ?2),
                   coverage_error_count = (SELECT COUNT(*)
                     FROM cache_gc_generation_coverage_errors
                     WHERE cache_id = ?1 AND generation_id = ?2),
                   completed_at = ?3
                 WHERE cache_id = ?1 AND generation_id = ?2 AND state = 'building'
                   AND cutoff_at = ?4
                   AND EXISTS (SELECT 1 FROM cache_gc_state state
                     JOIN cache_gc_policies policy ON policy.cache_id = state.cache_id
                     WHERE state.cache_id = ?1
                       AND state.epoch = expected_epoch
                       AND state.root_generation = root_generation
                       AND state.object_graph_generation = object_graph_generation
                       AND state.inventory_generation = inventory_generation
                       AND state.topology_generation = topology_version
                       AND policy.resource_version = gc_policy_version)
                   AND EXISTS (SELECT 1
                     FROM cache_gc_generation_coverage_errors coverage
                     WHERE coverage.cache_id = ?1
                       AND coverage.generation_id = ?2)
                   AND NOT EXISTS (SELECT 1
                     FROM cache_object_mutation_fences fence
                     WHERE fence.cache_id = ?1 AND fence.state = 'active')",
                vals![
                    cache_id,
                    generation_id,
                    completed_at,
                    cutoff_at,
                    frozen_staged_count
                ],
            )
            .expecting(1);
            return self.backend.checked_batch(&[unclean_statement]).await;
        }

        let mut complete_sql = String::from(
            "UPDATE cache_gc_generations SET state = 'complete',
                   scanned_object_count = (SELECT COUNT(*) FROM cache_objects
                     WHERE cache_id = ?1 AND lifecycle_state = 'active'),
                   root_count = (SELECT COUNT(*) FROM cache_gc_generation_roots
                     WHERE cache_id = ?1 AND generation_id = ?2) + ?5,
                   marked_object_count = (SELECT COUNT(*) FROM cache_gc_marks
                     WHERE cache_id = ?1 AND generation_id = ?2),
                   coverage_error_count = (SELECT COUNT(*)
                     FROM cache_gc_generation_coverage_errors
                     WHERE cache_id = ?1 AND generation_id = ?2),
                   completed_at = ?3
                 WHERE cache_id = ?1 AND generation_id = ?2 AND state = 'building'
                   AND cutoff_at = ?4
                   AND EXISTS (SELECT 1 FROM cache_gc_state state
                     JOIN cache_gc_policies policy ON policy.cache_id = state.cache_id
                     WHERE state.cache_id = ?1
                       AND state.epoch = expected_epoch
                       AND state.root_generation = root_generation
                       AND state.object_graph_generation = object_graph_generation
                       AND state.inventory_generation = inventory_generation
                       AND state.topology_generation = topology_version
                       AND policy.resource_version = gc_policy_version)
                   AND NOT EXISTS (SELECT 1
                     FROM cache_gc_generation_coverage_errors coverage
                     WHERE coverage.cache_id = ?1
                       AND coverage.generation_id = ?2)
                   AND NOT EXISTS (SELECT 1
                     FROM cache_object_mutation_fences fence
                     WHERE fence.cache_id = ?1 AND fence.state = 'active')
                   AND NOT EXISTS (
                     SELECT 1 FROM cache_retention_subscriptions subscription
                     LEFT JOIN registry_index registry
                       ON registry.registry_id = subscription.registry_id
                     LEFT JOIN cache_retention_refresh_heads refresh_head
                       ON refresh_head.subscription_id = subscription.id
                     LEFT JOIN cache_retention_refreshes refresh
                       ON refresh.refresh_id = refresh_head.current_refresh_id
                      AND refresh.subscription_id = subscription.id
                     WHERE subscription.cache_id = ?1
                       AND subscription.enabled = 1
                       AND subscription.retired_at IS NULL
                       AND (subscription.refresh_state <> 'fresh'
                         OR subscription.last_successful_revision IS NULL
                         OR registry.state <> 'fresh'
                         OR registry.last_indexed_commit IS NULL
                         OR subscription.last_successful_revision
                           <> registry.last_indexed_commit
                         OR refresh.refresh_id IS NULL
                         OR refresh.state <> 'complete'
                         OR refresh.registry_source_revision
                           <> registry.last_indexed_commit
                         OR refresh.registry_index_generation <> registry.generation
                         OR refresh.registry_index_digest <> registry.content_digest))
                   AND NOT EXISTS (SELECT 1
                     FROM cache_gc_generation_placements captured
                     LEFT JOIN surface_placements placement
                       ON placement.id = captured.placement_id
                      AND placement.cache_id = captured.cache_id
                     LEFT JOIN bindings binding
                       ON binding.id = placement.binding_id
                     WHERE captured.cache_id = ?1
                       AND captured.generation_id = ?2
                       AND (placement.id IS NULL
                         OR placement.resource_version
                           <> captured.placement_resource_version
                         OR placement.name <> captured.placement_name
                         OR placement.binding_id
                           <> captured.binding_id
                         OR COALESCE(binding.stable_id, '')
                           <> captured.binding_stable_id
                         OR binding.resource_version
                           <> captured.binding_resource_version
                         OR placement.prefix <> captured.prefix
                         OR placement.kind <> captured.placement_kind
                         OR placement.desired_state <> captured.desired_state
                         OR placement.write_spec_version
                           <> captured.write_spec_version
                         OR placement.requires_conditional_writes
                           <> captured.requires_conditional_writes))
                   AND NOT EXISTS (SELECT 1 FROM surface_placements placement
                     WHERE placement.cache_id = ?1
                       AND NOT EXISTS (SELECT 1
                         FROM cache_gc_generation_placements captured
                         WHERE captured.cache_id = ?1
                           AND captured.generation_id = ?2
                           AND captured.placement_id = placement.id))
                   AND NOT EXISTS (
                     SELECT 1 FROM cache_gc_generation_roots root
                     LEFT JOIN cache_objects object
                       ON object.cache_id = root.cache_id
                      AND object.store_hash = root.store_hash
                      AND object.lifecycle_state = 'active'
                     LEFT JOIN cache_gc_marks mark
                       ON mark.cache_id = root.cache_id
                      AND mark.generation_id = root.generation_id
                      AND mark.cache_object_id = object.id
                     WHERE root.cache_id = ?1 AND root.generation_id = ?2
                       AND (object.id IS NULL OR mark.cache_object_id IS NULL))
                   AND NOT EXISTS (
                     SELECT 1 FROM cache_gc_marks mark
                     JOIN cache_objects object ON object.id = mark.cache_object_id
                       AND object.cache_id = mark.cache_id
                     WHERE mark.cache_id = ?1 AND mark.generation_id = ?2
                       AND object.reference_count <> (SELECT COUNT(*)
                         FROM cache_object_references edge
                         WHERE edge.cache_id = object.cache_id
                           AND edge.cache_object_id = object.id))
                   AND NOT EXISTS (
                     SELECT 1 FROM cache_gc_marks mark
                     JOIN cache_object_references edge
                       ON edge.cache_id = mark.cache_id
                      AND edge.cache_object_id = mark.cache_object_id
                     LEFT JOIN cache_objects referenced
                       ON referenced.id = edge.referenced_cache_object_id
                      AND referenced.cache_id = edge.cache_id
                      AND referenced.lifecycle_state = 'active'
                     LEFT JOIN cache_gc_marks referenced_mark
                       ON referenced_mark.cache_id = edge.cache_id
                      AND referenced_mark.generation_id = mark.generation_id
                      AND referenced_mark.cache_object_id = referenced.id
                     WHERE mark.cache_id = ?1 AND mark.generation_id = ?2
                       AND (referenced.id IS NULL
                         OR referenced_mark.cache_object_id IS NULL))",
        );
        let mut complete_values = vals![
            cache_id,
            generation_id,
            completed_at,
            cutoff_at,
            frozen_staged_count
        ];
        // Verify every begin-time frozen staged root is active and marked
        // (reference closure over all marks is already verified above).
        for (offset, staged_object_id) in frozen_staged_roots.iter().enumerate() {
            let param = 6 + offset;
            complete_sql.push_str(&format!(
                " AND EXISTS (SELECT 1 FROM cache_objects staged_obj
                    JOIN cache_gc_marks staged_mark
                      ON staged_mark.cache_id = staged_obj.cache_id
                     AND staged_mark.generation_id = ?2
                     AND staged_mark.cache_object_id = staged_obj.id
                    WHERE staged_obj.cache_id = ?1
                      AND staged_obj.id = ?{param}
                      AND staged_obj.lifecycle_state = 'active')"
            ));
            complete_values.push(crate::value::Value::Int(*staged_object_id));
        }

        let statements = vec![
            Statement::new(complete_sql, complete_values).expecting(1),
            Statement::new(
                "UPDATE cache_objects SET unreferenced_since = COALESCE(
                     unreferenced_since, (SELECT cutoff_at FROM cache_gc_generations
                       WHERE cache_id = ?1 AND generation_id = ?2)),
                   resource_version = CASE WHEN unreferenced_since IS NULL
                     THEN resource_version + 1 ELSE resource_version END
                 WHERE cache_id = ?1 AND lifecycle_state = 'active'
                   AND NOT EXISTS (SELECT 1 FROM cache_gc_marks mark
                     WHERE mark.cache_id = ?1 AND mark.generation_id = ?2
                       AND mark.cache_object_id = cache_objects.id)",
                vals![cache_id, generation_id],
            )
            .unchecked(),
            Statement::new(
                "UPDATE cache_objects SET unreferenced_since = NULL,
                   resource_version = resource_version + 1
                 WHERE cache_id = ?1 AND unreferenced_since IS NOT NULL
                   AND EXISTS (SELECT 1 FROM cache_gc_marks mark
                     WHERE mark.cache_id = ?1 AND mark.generation_id = ?2
                       AND mark.cache_object_id = cache_objects.id)",
                vals![cache_id, generation_id],
            )
            .unchecked(),
            Statement::new(
                "UPDATE cache_gc_heads SET current_mark_generation_id = ?2,
                   resource_version = resource_version + 1
                 WHERE cache_id = ?1
                   AND (current_mark_generation_id = (SELECT parent_mark_generation_id
                         FROM cache_gc_generations
                         WHERE cache_id = ?1 AND generation_id = ?2)
                     OR (current_mark_generation_id IS NULL
                       AND (SELECT parent_mark_generation_id
                         FROM cache_gc_generations
                         WHERE cache_id = ?1 AND generation_id = ?2) IS NULL))
                   AND EXISTS (SELECT 1 FROM cache_gc_state state
                     JOIN cache_gc_generations generation
                       ON generation.cache_id = state.cache_id
                      AND generation.generation_id = ?2
                     WHERE state.cache_id = ?1 AND generation.state = 'complete'
                       AND generation.coverage_error_count = 0
                       AND state.epoch = generation.expected_epoch)",
                vals![cache_id, generation_id],
            )
            .expecting(1),
        ];
        self.backend.checked_batch(&statements).await
    }

    /// Reads the frozen begin-time staged-release root object IDs captured by
    /// [`Self::begin_cache_gc_generation`] (`CACHE-6`).
    async fn frozen_cache_gc_generation_staged_roots(
        &self,
        cache_id: i64,
        generation_id: &str,
    ) -> Result<Vec<i64>> {
        let key = cache_gc_gen_staged_roots_config_key(cache_id, generation_id);
        let Some(raw) = self.instance_config_get(&key).await? else {
            return Ok(Vec::new());
        };
        let ids: Vec<i64> = serde_json::from_str(&raw)
            .context("decoding frozen staged roots for cache GC generation")?;
        Ok(ids)
    }

    /// Terminates an incomplete mark generation without publishing eligibility.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty detail, a missing/terminal generation, or
    /// database failure.
    pub async fn fail_cache_gc_generation(
        &self,
        cache_id: i64,
        generation_id: &str,
        error: &str,
        failed_at: i64,
    ) -> Result<()> {
        validate_stable_key(generation_id, "cache GC generation id")?;
        if error.trim().is_empty() {
            bail!("failed cache GC generation requires an error detail");
        }
        let statement = Statement::new(
            "UPDATE cache_gc_generations SET state = 'failed', error = ?3,
               root_count = (SELECT COUNT(*) FROM cache_gc_generation_roots
                 WHERE cache_id = ?1 AND generation_id = ?2),
               marked_object_count = (SELECT COUNT(*) FROM cache_gc_marks
                 WHERE cache_id = ?1 AND generation_id = ?2),
               coverage_error_count = (SELECT COUNT(*)
                 FROM cache_gc_generation_coverage_errors
                 WHERE cache_id = ?1 AND generation_id = ?2),
               completed_at = ?4
             WHERE cache_id = ?1 AND generation_id = ?2 AND state = 'building'",
            vals![cache_id, generation_id, error, failed_at],
        )
        .expecting(1);
        self.backend.checked_batch(&[statement]).await
    }

    /// Applies one immutable reviewed GC manifest exactly once.
    ///
    /// Apply claims the expected epoch, logically tombstones every candidate,
    /// creates or reuses exact placement-scoped deletion jobs, and links one
    /// operation in a single checked atomic batch. On crash or retry, the
    /// persisted plan-to-operation relation is returned only when the actor and
    /// confirmation inputs still match.
    ///
    /// # Errors
    ///
    /// Returns an error when the plan expired, was already used with different
    /// inputs, has coverage failures, any root/graph/inventory/policy/topology/
    /// presence/fence predicate changed, or persistence fails.
    pub async fn apply_cache_gc_plan_topology(&self, input: &ApplyCacheGcPlan) -> Result<String> {
        validate_stable_key(&input.plan_id, "cache GC plan id")?;
        validate_stable_key(&input.claim_id, "cache GC claim id")?;
        validate_stable_key(&input.operation_id, "cache GC operation id")?;
        if input.actor_scope_digest.is_empty() || input.confirmation_hash.is_empty() {
            bail!("cache GC apply requires actor-scope and confirmation digests");
        }

        if let Some(row) = self
            .backend
            .query_opt(
                "SELECT operation_id FROM cache_gc_plans
                 WHERE plan_id = ?1 AND applied_at IS NOT NULL
                   AND actor_scope_digest = ?2 AND confirmation_hash = ?3",
                &vals![
                    input.plan_id,
                    input.actor_scope_digest,
                    input.confirmation_hash
                ],
            )
            .await?
        {
            let existing: String = row.get(0)?;
            if existing != input.operation_id {
                bail!("cache GC plan was applied to a different operation identity");
            }
            return Ok(existing);
        }

        let plan = self
            .backend
            .query_opt(
                "SELECT cache_id, expected_epoch,
                   (SELECT COUNT(*) FROM cache_gc_plan_objects object
                     WHERE object.cache_id = plan.cache_id
                       AND object.plan_id = plan.plan_id),
                   (SELECT COUNT(*) FROM cache_gc_plan_actions action
                     WHERE action.cache_id = plan.cache_id
                       AND action.plan_id = plan.plan_id),
                   (SELECT retry_max_attempts FROM cache_gc_policies policy
                     WHERE policy.cache_id = plan.cache_id),
                   generation_id, input_versions_digest, manifest_digest,
                   actor_scope_digest, confirmation_hash, created_by,
                   request_idempotency_key, request_digest, created_at, expires_at
                 FROM cache_gc_plans plan WHERE plan_id = ?1",
                &vals![input.plan_id],
            )
            .await?
            .context("cache GC plan does not exist")?;
        let cache_id: i64 = plan.get(0)?;
        let expected_epoch: i64 = plan.get(1)?;
        let object_count: i64 = plan.get(2)?;
        let action_count: i64 = plan.get(3)?;
        let max_attempts: i64 = plan.get(4)?;
        let generation_id: String = plan.get(5)?;
        let persisted_input_versions_digest: String = plan.get(6)?;
        let persisted_manifest_digest: String = plan.get(7)?;
        let persisted_actor_scope_digest: String = plan.get(8)?;
        let persisted_confirmation_hash: String = plan.get(9)?;
        let persisted_created_by: String = plan.get(10)?;
        let persisted_request_idempotency_key: String = plan.get(11)?;
        let persisted_request_digest: String = plan.get(12)?;
        let persisted_created_at: i64 = plan.get(13)?;
        let persisted_expires_at: i64 = plan.get(14)?;
        let operation_state = if action_count == 0 {
            "succeeded"
        } else {
            "pending"
        };
        let operation_terminal_at = (action_count == 0).then_some(input.now);
        let expected_object_rows =
            u64::try_from(object_count).context("cache GC object count is negative")?;
        let actions = self
            .backend
            .query(
                "SELECT action_id, surface_object_id, placement_id, phase,
                   expected_etag, expected_hash, expected_size,
                   expected_inventory_generation,
                   binding_id, binding_resource_version,
                   delete_credential_generation,
                   estimated_reclaimable_bytes,
                   (SELECT COUNT(*) FROM cache_gc_action_dependencies dependency
                     WHERE dependency.cache_id = action.cache_id
                       AND dependency.plan_id = action.plan_id
                       AND dependency.action_id = action.action_id)
                   + CASE
                       WHEN action.phase = 'narinfo' THEN (
                         SELECT COUNT(*) FROM cache_objects target
                         JOIN cache_object_references ref_edge
                           ON ref_edge.cache_id = target.cache_id
                          AND (ref_edge.referenced_cache_object_id = target.id
                            OR ref_edge.referenced_store_hash = target.store_hash)
                         JOIN cache_objects referrer
                           ON referrer.id = ref_edge.cache_object_id
                          AND referrer.cache_id = ref_edge.cache_id
                         WHERE target.cache_id = action.cache_id
                           AND target.narinfo_surface_object_id = action.surface_object_id
                           AND referrer.id <> target.id
                           AND (EXISTS (
                             SELECT 1 FROM object_deletion_jobs prior_job
                             WHERE prior_job.cache_id = action.cache_id
                               AND prior_job.surface_object_id
                                 = referrer.narinfo_surface_object_id
                               AND prior_job.placement_id = action.placement_id
                               AND prior_job.active_slot = 1)
                             OR EXISTS (
                               SELECT 1 FROM object_placements ref_presence
                               WHERE ref_presence.cache_id = action.cache_id
                                 AND ref_presence.surface_object_id
                                   = referrer.narinfo_surface_object_id
                                 AND ref_presence.placement_id = action.placement_id
                                 AND ref_presence.state <> 'missing'))
                       )
                       WHEN action.phase = 'nar' THEN (
                         SELECT COUNT(*) FROM cache_objects sharer
                         WHERE sharer.cache_id = action.cache_id
                           AND sharer.nar_surface_object_id = action.surface_object_id
                           AND EXISTS (
                             SELECT 1 FROM object_deletion_jobs prior_job
                             WHERE prior_job.cache_id = action.cache_id
                               AND prior_job.surface_object_id
                                 = sharer.narinfo_surface_object_id
                               AND prior_job.placement_id = action.placement_id
                               AND prior_job.active_slot = 1)
                       )
                       ELSE 0
                     END,
                   action.expected_provider_version
                 FROM cache_gc_plan_actions action
                 WHERE cache_id = ?1 AND plan_id = ?2
                 ORDER BY action_id",
                &vals![cache_id, input.plan_id],
            )
            .await?;
        if i64::try_from(actions.len()).ok() != Some(action_count) {
            bail!("cache GC action manifest changed while loading apply inputs");
        }
        let object_rows = self
            .backend
            .query(
                "SELECT cache_object_id, store_hash, expected_object_version,
                   expected_unreferenced_since, eligibility_reason, logical_bytes
                 FROM cache_gc_plan_objects
                 WHERE cache_id = ?1 AND plan_id = ?2
                 ORDER BY cache_object_id",
                &vals![cache_id, input.plan_id],
            )
            .await?;
        let object_action_rows = self
            .backend
            .query(
                "SELECT cache_object_id, action_id
                 FROM cache_gc_plan_object_actions
                 WHERE cache_id = ?1 AND plan_id = ?2
                 ORDER BY cache_object_id, action_id",
                &vals![cache_id, input.plan_id],
            )
            .await?;
        let dependency_rows = self
            .backend
            .query(
                "SELECT action_id, prerequisite_action_id
                 FROM cache_gc_action_dependencies
                 WHERE cache_id = ?1 AND plan_id = ?2
                 ORDER BY action_id, prerequisite_action_id",
                &vals![cache_id, input.plan_id],
            )
            .await?;
        let persisted_manifest = CreateCacheGcPlan {
            plan_id: input.plan_id.clone(),
            cache_id,
            generation_id: generation_id.clone(),
            expected_epoch,
            input_versions_digest: persisted_input_versions_digest.clone(),
            manifest_digest: persisted_manifest_digest.clone(),
            actor_scope_digest: persisted_actor_scope_digest.clone(),
            confirmation_hash: persisted_confirmation_hash.clone(),
            created_by: persisted_created_by,
            request_idempotency_key: persisted_request_idempotency_key,
            request_digest: persisted_request_digest,
            created_at: persisted_created_at,
            expires_at: persisted_expires_at,
            objects: object_rows
                .iter()
                .map(|row| {
                    Ok(CacheGcPlanObjectInput {
                        cache_object_id: row.get(0)?,
                        store_hash: row.get(1)?,
                        expected_object_version: row.get(2)?,
                        expected_unreferenced_since: row.get(3)?,
                        eligibility_reason: row.get(4)?,
                        logical_bytes: row.get(5)?,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
            actions: actions
                .iter()
                .map(|row| {
                    Ok(CacheGcPlanActionInput {
                        action_id: row.get(0)?,
                        surface_object_id: row.get(1)?,
                        placement_id: row.get(2)?,
                        phase: row.get(3)?,
                        expected_etag: row.get(4)?,
                        expected_provider_version: row.get(13)?,
                        expected_hash: row.get(5)?,
                        expected_size: row.get(6)?,
                        expected_inventory_generation: row.get(7)?,
                        binding_id: row.get(8)?,
                        binding_resource_version: row.get(9)?,
                        delete_credential_generation: row.get(10)?,
                        estimated_reclaimable_bytes: row.get(11)?,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
            object_actions: object_action_rows
                .iter()
                .map(|row| {
                    Ok(CacheGcPlanObjectActionInput {
                        cache_object_id: row.get(0)?,
                        action_id: row.get(1)?,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
            dependencies: dependency_rows
                .iter()
                .map(|row| {
                    Ok(CacheGcActionDependencyInput {
                        action_id: row.get(0)?,
                        prerequisite_action_id: row.get(1)?,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
        };
        let generation = self
            .backend
            .query_opt(
                "SELECT expected_epoch, root_generation,
                   object_graph_generation, inventory_generation,
                   gc_policy_version, topology_version, root_count,
                   marked_object_count, coverage_error_count,
                   parent_mark_generation_id
                 FROM cache_gc_generations
                 WHERE cache_id = ?1 AND generation_id = ?2
                   AND state = 'complete'",
                &vals![cache_id, generation_id],
            )
            .await?
            .context("cache GC plan lost its complete mark generation")?;
        let topology_snapshot_digest = self
            .cache_gc_generation_topology_digest(cache_id, &generation_id)
            .await?;
        let derived_input_versions_digest = digest_text(&format!(
            "cache={};epoch={};roots={};graph={};inventory={};policy={};topology={};topology_snapshot={};root_count={};mark_count={};coverage_errors={};parent_mark={:?}",
            cache_id,
            generation.get::<i64>(0)?,
            generation.get::<i64>(1)?,
            generation.get::<i64>(2)?,
            generation.get::<i64>(3)?,
            generation.get::<i64>(4)?,
            generation.get::<i64>(5)?,
            topology_snapshot_digest,
            generation.get::<i64>(6)?,
            generation.get::<i64>(7)?,
            generation.get::<i64>(8)?,
            generation.get::<Option<String>>(9)?,
        ));
        let derived_manifest_digest = cache_gc_manifest_digest(&persisted_manifest)?;
        let derived_confirmation_hash = digest_text(&format!(
            "plan={};inputs={};manifest={};actor_scope={};expires_at={}",
            input.plan_id,
            derived_input_versions_digest,
            derived_manifest_digest,
            persisted_actor_scope_digest,
            persisted_expires_at
        ));
        if derived_input_versions_digest != persisted_input_versions_digest
            || derived_manifest_digest != persisted_manifest_digest
            || derived_confirmation_hash != persisted_confirmation_hash
            || persisted_actor_scope_digest != input.actor_scope_digest
            || persisted_confirmation_hash != input.confirmation_hash
        {
            bail!("persisted cache GC plan digests do not match their relational manifest");
        }

        let mut statements = cache_gc_plan_apply_prefix_statements(cache_id, expected_epoch, input);
        statements.extend([
            Statement::new(
                "UPDATE cache_objects SET lifecycle_state = 'tombstoned',
                   tombstoned_at = ?3, resource_version = resource_version + 1
                 WHERE cache_id = ?1 AND lifecycle_state = 'active'
                   AND id IN (SELECT cache_object_id FROM cache_gc_plan_objects
                     WHERE cache_id = ?1 AND plan_id = ?2)
                   AND EXISTS (SELECT 1 FROM cache_gc_apply_claims
                     WHERE cache_id = ?1 AND plan_id = ?2 AND claim_id = ?4)",
                vals![cache_id, input.plan_id, input.now, input.claim_id],
            )
            .expecting(expected_object_rows),
            Statement::new(
                "UPDATE surface_objects SET lifecycle_state = 'tombstoned',
                   tombstoned_at = ?3, resource_version = resource_version + 1,
                   updated_at = ?3
                 WHERE cache_id = ?1 AND lifecycle_state = 'active'
                   AND id IN (SELECT object.narinfo_surface_object_id
                     FROM cache_gc_plan_objects candidate
                     JOIN cache_objects object ON object.id = candidate.cache_object_id
                       AND object.cache_id = candidate.cache_id
                     WHERE candidate.cache_id = ?1 AND candidate.plan_id = ?2)",
                vals![cache_id, input.plan_id, input.now],
            )
            .expecting(expected_object_rows),
            Statement::new(
                "UPDATE surface_placement_observations
                 SET completeness = 'partial',
                     observed_at = ?3,
                     observation_version = observation_version + 1
                 WHERE completeness = 'complete'
                   AND placement_id IN (
                     SELECT DISTINCT action.placement_id
                     FROM cache_gc_plan_actions action
                     WHERE action.cache_id = ?1
                       AND action.plan_id = ?2
                       AND action.phase = 'narinfo'
                     UNION
                     SELECT DISTINCT presence.placement_id
                     FROM cache_gc_plan_objects candidate
                     JOIN cache_objects object
                       ON object.id = candidate.cache_object_id
                      AND object.cache_id = candidate.cache_id
                     JOIN object_placements presence
                       ON presence.cache_id = object.cache_id
                      AND presence.surface_object_id = object.narinfo_surface_object_id
                     WHERE candidate.cache_id = ?1
                       AND candidate.plan_id = ?2
                       AND presence.state <> 'missing'
                   )",
                vals![cache_id, input.plan_id, input.now],
            )
            .unchecked(),
            Statement::new(
                "UPDATE surface_objects SET lifecycle_state = 'tombstoned',
                   tombstoned_at = ?3, resource_version = resource_version + 1,
                   updated_at = ?3
                 WHERE cache_id = ?1 AND lifecycle_state = 'active'
                   AND id IN (SELECT DISTINCT object.nar_surface_object_id
                     FROM cache_gc_plan_objects candidate
                     JOIN cache_objects object ON object.id = candidate.cache_object_id
                       AND object.cache_id = candidate.cache_id
                     WHERE candidate.cache_id = ?1 AND candidate.plan_id = ?2)
                   AND NOT EXISTS (SELECT 1 FROM cache_objects live
                     WHERE live.cache_id = ?1 AND live.nar_surface_object_id = surface_objects.id
                       AND live.lifecycle_state = 'active')",
                vals![cache_id, input.plan_id, input.now],
            )
            .unchecked(),
            Statement::new(
                "INSERT INTO topology_operations
                 (operation_id, operation_kind, authorization_scope_key,
                  control_permission, primary_target_kind, primary_target_stable_id,
                  primary_target_generation_key, primary_target_configuration_digest, state,
                  progress_current, progress_total, detail_json, created_at,
                  started_at, finished_at, resource_version)
                 SELECT ?1, 'cache_gc', COALESCE(cache.scope_key, 'instance'),
                        'cache.gc.execute', 'binary_cache', cache.stable_id,
                        cache.resource_version, plan.manifest_digest, ?4, 0, ?3,
                        '{}', ?5, ?6, ?6, 1
                 FROM binary_caches cache
                 JOIN cache_gc_plans plan ON plan.cache_id = cache.id
                   AND plan.plan_id = ?7
                 WHERE cache.id = ?2
                   AND EXISTS (SELECT 1 FROM cache_gc_apply_claims
                     WHERE cache_id = ?2 AND plan_id = ?7 AND claim_id = ?8)",
                vals![
                    input.operation_id,
                    cache_id,
                    action_count,
                    operation_state,
                    input.now,
                    operation_terminal_at,
                    input.plan_id,
                    input.claim_id
                ],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO operation_secondary_targets
                 (operation_id, role, target_kind, stable_id,
                  authorization_scope_key, control_permission,
                  generation_key, configuration_digest)
                 SELECT ?1, 'generation', 'cache_gc_generation',
                        generation.generation_id, cache.scope_key, 'cache.gc.execute',
                        generation.expected_epoch,
                        plan.input_versions_digest
                 FROM cache_gc_plans plan
                 JOIN cache_gc_generations generation
                   ON generation.generation_id = plan.generation_id
                  AND generation.cache_id = plan.cache_id
                 JOIN binary_caches cache ON cache.id = plan.cache_id
                 WHERE plan.cache_id = ?2 AND plan.plan_id = ?3
                   AND EXISTS (SELECT 1 FROM cache_gc_apply_claims
                     WHERE cache_id = ?2 AND plan_id = ?3 AND claim_id = ?4)",
                vals![input.operation_id, cache_id, input.plan_id, input.claim_id],
            )
            .expecting(1),
            Statement::new(
                "UPDATE cache_gc_plans SET applied_at = ?3, operation_id = ?4,
                   operation_target_kind = 'binary_cache',
                   operation_target_stable_id = (SELECT stable_id
                     FROM binary_caches WHERE id = ?1)
                 WHERE cache_id = ?1 AND plan_id = ?2 AND applied_at IS NULL
                   AND EXISTS (SELECT 1 FROM cache_gc_apply_claims
                     WHERE cache_id = ?1 AND plan_id = ?2 AND claim_id = ?5)",
                vals![
                    cache_id,
                    input.plan_id,
                    input.now,
                    input.operation_id,
                    input.claim_id
                ],
            )
            .expecting(1),
        ]);

        for row in &actions {
            let action_id: String = row.get(0)?;
            let surface_object_id: i64 = row.get(1)?;
            let placement_id: i64 = row.get(2)?;
            let phase: String = row.get(3)?;
            let expected_etag: Option<String> = row.get(4)?;
            let expected_hash: Option<String> = row.get(5)?;
            let expected_size: Option<i64> = row.get(6)?;
            let expected_inventory_generation: i64 = row.get(7)?;
            let binding_id: i64 = row.get(8)?;
            let binding_resource_version: i64 = row.get(9)?;
            let delete_credential_generation: i64 = row.get(10)?;
            let dependency_count: i64 = row.get(12)?;
            let expected_provider_version: Option<String> = row.get(13)?;
            let initial_state = if dependency_count == 0 {
                "pending"
            } else {
                "blocked"
            };
            statements.push(
                Statement::new(
                    "INSERT INTO object_deletion_jobs
                     (job_id, cache_id, originating_operation_id,
                      operation_target_kind, operation_target_stable_id,
                      surface_object_id, placement_id, phase, expected_etag,
                      expected_hash, expected_size, expected_inventory_generation,
                      binding_id, binding_resource_version,
                      delete_credential_generation,
                      state, active_slot, attempt_count, max_attempts,
                      confirmed_reclaimed_bytes, leaked_bytes, resource_version,
                      created_at, expected_provider_version)
                     SELECT ?1, ?2, ?3, 'binary_cache', cache.stable_id,
                            ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                            ?14, 1, 0, ?15, 0, 0, 1, ?16, ?19
                     FROM binary_caches cache
                     WHERE cache.id = ?2
                       AND EXISTS (SELECT 1 FROM cache_gc_apply_claims
                       WHERE cache_id = ?2 AND plan_id = ?17 AND claim_id = ?18)
                       AND NOT EXISTS (SELECT 1 FROM object_deletion_jobs
                         WHERE surface_object_id = ?4 AND placement_id = ?5
                           AND active_slot = 1)",
                    vals![
                        action_id,
                        cache_id,
                        input.operation_id,
                        surface_object_id,
                        placement_id,
                        phase,
                        expected_etag,
                        expected_hash,
                        expected_size,
                        expected_inventory_generation,
                        binding_id,
                        binding_resource_version,
                        delete_credential_generation,
                        initial_state,
                        max_attempts,
                        input.now,
                        input.plan_id,
                        input.claim_id,
                        expected_provider_version
                    ],
                )
                .unchecked(),
            );
            statements.push(
                Statement::new(
                    "INSERT INTO cache_gc_action_jobs
                     (cache_id, plan_id, action_id, job_id,
                      surface_object_id, placement_id)
                     SELECT action.cache_id, action.plan_id, action.action_id,
                       existing.job_id, action.surface_object_id, action.placement_id
                     FROM cache_gc_plan_actions action
                     JOIN object_deletion_jobs existing
                       ON existing.surface_object_id = action.surface_object_id
                      AND existing.placement_id = action.placement_id
                      AND existing.active_slot = 1
                      AND existing.phase = action.phase
                      AND (existing.expected_etag = action.expected_etag
                        OR (existing.expected_etag IS NULL
                          AND action.expected_etag IS NULL))
                      AND (existing.expected_provider_version = action.expected_provider_version
                        OR (existing.expected_provider_version IS NULL
                          AND action.expected_provider_version IS NULL))
                      AND (existing.expected_hash = action.expected_hash
                        OR (existing.expected_hash IS NULL
                          AND action.expected_hash IS NULL))
                      AND (existing.expected_size = action.expected_size
                        OR (existing.expected_size IS NULL
                          AND action.expected_size IS NULL))
                      AND existing.expected_inventory_generation
                        = action.expected_inventory_generation
                      AND existing.binding_id = action.binding_id
                      AND existing.binding_resource_version = action.binding_resource_version
                      AND existing.delete_credential_generation
                        = action.delete_credential_generation
                     WHERE action.cache_id = ?1 AND action.plan_id = ?2
                       AND action.action_id = ?3",
                    vals![cache_id, input.plan_id, action_id],
                )
                .expecting(1),
            );
            statements.push(
                Statement::new(
                    "INSERT INTO cache_gc_operation_jobs
                     (operation_id, cache_id, operation_target_kind,
                      operation_target_stable_id, plan_id, job_id)
                     SELECT ?4, link.cache_id, 'binary_cache', cache.stable_id,
                            link.plan_id, link.job_id
                     FROM cache_gc_action_jobs link
                     JOIN binary_caches cache ON cache.id = link.cache_id
                     WHERE link.cache_id = ?1 AND link.plan_id = ?2
                       AND link.action_id = ?3",
                    vals![cache_id, input.plan_id, action_id, input.operation_id],
                )
                .expecting(1),
            );
        }
        statements.push(
            Statement::new(
                "UPDATE object_placements SET state = 'deleting', direct_upload_session_id = NULL
                 WHERE cache_id = ?1 AND state IN ('present', 'corrupt')
                   AND EXISTS (SELECT 1 FROM cache_gc_plan_actions action
                     WHERE action.cache_id = ?1 AND action.plan_id = ?2
                       AND action.surface_object_id = object_placements.surface_object_id
                       AND action.placement_id = object_placements.placement_id)",
                vals![cache_id, input.plan_id],
            )
            .unchecked(),
        );
        statements.push(
            Statement::new(
                "INSERT INTO cache_gc_apply_assertions
                 (cache_id, plan_id, claim_id, ok, asserted_at)
                 VALUES (?1, ?2, ?3,
                   CASE WHEN EXISTS (SELECT 1 FROM cache_gc_state
                     WHERE cache_id = ?1 AND epoch = ?4 + 1
                       AND epoch_owner_token = ?3)
                     AND EXISTS (SELECT 1 FROM cache_gc_plans
                       WHERE cache_id = ?1 AND plan_id = ?2
                         AND operation_id = ?5 AND applied_at = ?6)
                     AND (SELECT COUNT(*) FROM cache_gc_plan_objects
                       WHERE cache_id = ?1 AND plan_id = ?2)
                       = (SELECT COUNT(*) FROM cache_objects object
                         JOIN cache_gc_plan_objects candidate
                           ON candidate.cache_object_id = object.id
                          AND candidate.cache_id = object.cache_id
                         WHERE candidate.cache_id = ?1 AND candidate.plan_id = ?2
                           AND object.lifecycle_state = 'tombstoned'
                           AND object.tombstoned_at = ?6)
                     AND (SELECT COUNT(*) FROM cache_gc_plan_actions
                       WHERE cache_id = ?1 AND plan_id = ?2)
                       = (SELECT COUNT(*) FROM cache_gc_action_jobs
                         WHERE cache_id = ?1 AND plan_id = ?2)
                     AND (SELECT COUNT(DISTINCT job_id)
                       FROM cache_gc_action_jobs
                       WHERE cache_id = ?1 AND plan_id = ?2)
                       = (SELECT COUNT(*) FROM cache_gc_operation_jobs
                         WHERE cache_id = ?1 AND plan_id = ?2
                           AND operation_id = ?5)
                     AND NOT EXISTS (SELECT 1 FROM cache_gc_action_jobs link
                       JOIN object_deletion_jobs job ON job.job_id = link.job_id
                         AND job.cache_id = link.cache_id
                       JOIN object_placements presence
                         ON presence.surface_object_id = link.surface_object_id
                        AND presence.placement_id = link.placement_id
                       WHERE link.cache_id = ?1 AND link.plan_id = ?2
                         AND (job.active_slot <> 1 OR presence.state <> 'deleting'))
                   THEN 1 ELSE 0 END, ?6)",
                vals![
                    cache_id,
                    input.plan_id,
                    input.claim_id,
                    expected_epoch,
                    input.operation_id,
                    input.now
                ],
            )
            .expecting(1),
        );
        self.backend.checked_batch(&statements).await?;
        Ok(input.operation_id.clone())
    }

    /// Returns one cache-global GC policy.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn cache_gc_policy_topology(
        &self,
        cache_id: i64,
    ) -> Result<Option<CacheGcPolicyRecord>> {
        self.backend
            .query_opt(
                "SELECT cache_id, unreferenced_grace_secs, soft_max_bytes,
                   soft_max_objects, schedule_secs, deletion_concurrency,
                   retry_initial_secs, retry_max_secs, retry_max_attempts,
                   tombstone_retention_secs, resource_version
                 FROM cache_gc_policies WHERE cache_id = ?1",
                &vals![cache_id],
            )
            .await?
            .map(|row| {
                Ok(CacheGcPolicyRecord {
                    cache_id: row.get(0)?,
                    unreferenced_grace_secs: row.get(1)?,
                    soft_max_bytes: row.get(2)?,
                    soft_max_objects: row.get(3)?,
                    schedule_secs: row.get(4)?,
                    deletion_concurrency: row.get(5)?,
                    retry_initial_secs: row.get(6)?,
                    retry_max_secs: row.get(7)?,
                    retry_max_attempts: row.get(8)?,
                    tombstone_retention_secs: row.get(9)?,
                    resource_version: row.get(10)?,
                })
            })
            .transpose()
    }

    /// Resolves the single plan represented by one cache-GC operation.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or inconsistent operation links.
    pub async fn cache_gc_operation_plan_id(
        &self,
        cache_id: i64,
        operation_id: &str,
    ) -> Result<Option<String>> {
        let rows = self
            .backend
            .query(
                "SELECT DISTINCT plan_id FROM cache_gc_operation_jobs
                 WHERE cache_id = ?1 AND operation_id = ?2
                 UNION
                 SELECT plan_id FROM cache_gc_plans
                 WHERE cache_id = ?1 AND operation_id = ?2
                 ORDER BY plan_id",
                &vals![cache_id, operation_id],
            )
            .await?;
        if rows.len() > 1 {
            bail!("cache GC operation is linked to multiple plans");
        }
        rows.first().map(|row| row.get(0)).transpose()
    }

    /// Resolves a deterministic representative store hash for a deletion job.
    ///
    /// Shared NAR actions may belong to multiple store objects; the lowest
    /// canonical hash is returned for the singular display field while
    /// the plan manifest retains every association.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn cache_gc_deletion_job_store_hash(
        &self,
        cache_id: i64,
        job_id: &str,
    ) -> Result<Option<String>> {
        self.backend
            .query_opt(
                "SELECT MIN(candidate.store_hash)
                 FROM cache_gc_action_jobs job_link
                 JOIN cache_gc_plan_object_actions object_link
                   ON object_link.cache_id = job_link.cache_id
                  AND object_link.plan_id = job_link.plan_id
                  AND object_link.action_id = job_link.action_id
                 JOIN cache_gc_plan_objects candidate
                   ON candidate.cache_id = object_link.cache_id
                  AND candidate.plan_id = object_link.plan_id
                  AND candidate.cache_object_id = object_link.cache_object_id
                 WHERE job_link.cache_id = ?1 AND job_link.job_id = ?2",
                &vals![cache_id, job_id],
            )
            .await?
            .and_then(|row| row.get::<Option<String>>(0).transpose())
            .transpose()
    }

    /// Returns a persisted GC plan and its complete relational manifest.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn cache_gc_plan_view(
        &self,
        cache_id: i64,
        plan_id: &str,
    ) -> Result<Option<CacheGcPlanView>> {
        let Some(plan) = self
            .backend
            .query_opt(
                "SELECT plan.plan_id, plan.cache_id, plan.generation_id,
                   plan.expected_epoch, generation.gc_policy_version,
                   generation.root_generation,
                   generation.object_graph_generation,
                   generation.topology_version, plan.manifest_digest,
                   plan.confirmation_hash, plan.expires_at
                 FROM cache_gc_plans plan
                 JOIN cache_gc_generations generation
                   ON generation.generation_id = plan.generation_id
                  AND generation.cache_id = plan.cache_id
                 WHERE plan.cache_id = ?1 AND plan.plan_id = ?2",
                &vals![cache_id, plan_id],
            )
            .await?
        else {
            return Ok(None);
        };
        let objects = self
            .backend
            .query(
                "SELECT candidate.cache_object_id, candidate.store_hash,
                   candidate.logical_bytes, candidate.eligibility_reason
                 FROM cache_gc_plan_objects candidate
                 WHERE candidate.cache_id = ?1 AND candidate.plan_id = ?2
                 ORDER BY candidate.cache_object_id",
                &vals![cache_id, plan_id],
            )
            .await?
            .iter()
            .map(|row| {
                Ok(CacheGcPlanObjectView {
                    cache_object_id: row.get(0)?,
                    store_hash: row.get(1)?,
                    logical_bytes: row.get(2)?,
                    eligibility_reason: row.get(3)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let actions = self
            .backend
            .query(
                "SELECT action.action_id, candidate.store_hash,
                   action.placement_id, action.phase,
                   action.expected_inventory_generation, action.expected_provider_version
                 FROM cache_gc_plan_object_actions link
                 JOIN cache_gc_plan_actions action
                   ON action.action_id = link.action_id
                  AND action.cache_id = link.cache_id
                  AND action.plan_id = link.plan_id
                 JOIN cache_gc_plan_objects candidate
                   ON candidate.cache_id = link.cache_id
                  AND candidate.plan_id = link.plan_id
                  AND candidate.cache_object_id = link.cache_object_id
                 WHERE link.cache_id = ?1 AND link.plan_id = ?2
                 ORDER BY action.action_id, candidate.store_hash",
                &vals![cache_id, plan_id],
            )
            .await?
            .iter()
            .map(|row| {
                Ok(CacheGcPlanActionView {
                    action_id: row.get(0)?,
                    store_hash: row.get(1)?,
                    placement_id: row.get(2)?,
                    phase: row.get(3)?,
                    inventory_generation: row.get(4)?,
                    expected_provider_version: row.get(5)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Some(CacheGcPlanView {
            plan_id: plan.get(0)?,
            cache_id: plan.get(1)?,
            generation_id: plan.get(2)?,
            expected_epoch: plan.get(3)?,
            policy_version: plan.get(4)?,
            root_generation: plan.get(5)?,
            object_graph_generation: plan.get(6)?,
            topology_generation: plan.get(7)?,
            manifest_digest: plan.get(8)?,
            confirmation_hash: plan.get(9)?,
            expires_at: plan.get(10)?,
            objects,
            actions,
        }))
    }

    /// Resolves the owning cache of a stable GC plan id.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub async fn cache_gc_plan_view_by_id(&self, plan_id: &str) -> Result<Option<i64>> {
        self.backend
            .query_opt(
                "SELECT cache_id FROM cache_gc_plans WHERE plan_id = ?1",
                &vals![plan_id],
            )
            .await?
            .map(|row| row.get(0))
            .transpose()
    }

    /// Builds and persists a complete mark generation and reviewed GC plan.
    ///
    /// The closure walk, generation publication, candidate selection, and
    /// relational physical manifest all pass through the same fail-closed
    /// contracts used by controller-driven planning.
    ///
    /// # Errors
    ///
    /// Returns an error for incomplete closure coverage, stale topology or
    /// inventory, malformed physical evidence, or database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn build_cache_gc_plan_topology(
        &self,
        cache_id: i64,
        actor_scope_digest: &str,
        created_by: &str,
        request_idempotency_key: &str,
        request_digest: &str,
        now: i64,
        expires_at: i64,
    ) -> Result<CacheGcPlanView> {
        self.assert_cache_gc_delete_topology_supported(cache_id, now)
            .await?;
        if actor_scope_digest.is_empty()
            || created_by.trim().is_empty()
            || request_idempotency_key.is_empty()
            || request_idempotency_key.len() > 128
            || request_digest.is_empty()
            || expires_at <= now
        {
            bail!("cache GC planner requires actor scope, principal, and a future expiry");
        }
        if let Some(existing) = self
            .backend
            .query_opt(
                "SELECT plan_id, request_digest FROM cache_gc_plans
                 WHERE cache_id = ?1 AND actor_scope_digest = ?2
                   AND request_idempotency_key = ?3",
                &vals![cache_id, actor_scope_digest, request_idempotency_key],
            )
            .await?
        {
            let existing_digest: String = existing.get(1)?;
            if existing_digest != request_digest {
                bail!("cache GC idempotency key was already used for another request");
            }
            let existing_plan_id: String = existing.get(0)?;
            return self
                .cache_gc_plan_view(cache_id, &existing_plan_id)
                .await?
                .context("idempotent cache GC plan disappeared");
        }
        let state = self
            .cache_gc_topology_state(cache_id)
            .await?
            .context("cache GC topology is not initialized")?;
        let plan_id = digest_text(&format!(
            "cache-gc-plan:{cache_id}:{actor_scope_digest}:{request_idempotency_key}"
        ));
        let generation_id = digest_text(&format!("cache-gc-generation:{plan_id}"));
        let generation_state = self
            .backend
            .query_opt(
                "SELECT state FROM cache_gc_generations
                 WHERE cache_id = ?1 AND generation_id = ?2",
                &vals![cache_id, generation_id],
            )
            .await?
            .map(|row| row.get::<String>(0))
            .transpose()?;
        if generation_state.is_none() {
            self.begin_cache_gc_generation(&BeginCacheGcGeneration {
                generation_id: generation_id.clone(),
                cache_id,
                cutoff_at: now,
                expected_epoch: state.epoch,
                created_at: now,
            })
            .await?;
        } else if generation_state.as_deref() == Some("failed") {
            bail!("idempotent cache GC mark generation previously failed");
        }
        if generation_state.as_deref() != Some("complete") {
            let frozen_staged_roots = self
                .frozen_cache_gc_generation_staged_roots(cache_id, &generation_id)
                .await?;
            let mut closure_values = vals![cache_id, generation_id];
            let mut staged_seed_union = String::new();
            for (offset, staged_object_id) in frozen_staged_roots.iter().enumerate() {
                let param = 3 + offset;
                staged_seed_union.push_str(&format!(
                    " UNION SELECT object.id FROM cache_objects object \
                      WHERE object.cache_id = ?1 AND object.id = ?{param} \
                        AND object.lifecycle_state = 'active'"
                ));
                closure_values.push(crate::value::Value::Int(*staged_object_id));
            }
            let closure = Statement::new(
                format!(
                    "INSERT INTO cache_gc_marks
             (cache_id, generation_id, cache_object_id)
             WITH RECURSIVE closure(cache_object_id) AS (
               SELECT object.id
               FROM cache_gc_generation_roots root
               JOIN cache_objects object ON object.cache_id = root.cache_id
                 AND object.store_hash = root.store_hash
                 AND object.lifecycle_state = 'active'
               WHERE root.cache_id = ?1 AND root.generation_id = ?2
               {staged_seed_union}
               UNION
               SELECT edge.referenced_cache_object_id
               FROM closure reachable
               JOIN cache_object_references edge
                 ON edge.cache_id = ?1
                AND edge.cache_object_id = reachable.cache_object_id
               JOIN cache_objects referenced
                 ON referenced.id = edge.referenced_cache_object_id
                AND referenced.cache_id = edge.cache_id
                AND referenced.lifecycle_state = 'active'
             )
             SELECT ?1, ?2, closure.cache_object_id FROM closure
             WHERE NOT EXISTS (SELECT 1 FROM cache_gc_marks existing
               WHERE existing.cache_id = ?1 AND existing.generation_id = ?2
                 AND existing.cache_object_id = closure.cache_object_id)"
                ),
                closure_values,
            )
            .unchecked();
            self.backend.checked_batch(&[closure]).await?;
            if let Some(missing_root) = self
                .backend
                .query_opt(
                    "SELECT root.store_hash
                     FROM cache_gc_generation_roots root
                     LEFT JOIN cache_objects object
                       ON object.cache_id = root.cache_id
                      AND object.store_hash = root.store_hash
                      AND object.lifecycle_state = 'active'
                     WHERE root.cache_id = ?1 AND root.generation_id = ?2
                       AND object.id IS NULL
                     ORDER BY root.store_hash LIMIT 1",
                    &vals![cache_id, generation_id],
                )
                .await?
            {
                let store_hash: String = missing_root.get(0)?;
                let detail = format!(
                    "cache GC closure is incomplete: retained root '{store_hash}' is absent from the active cache inventory"
                );
                let _ = self
                    .fail_cache_gc_generation(cache_id, &generation_id, &detail, now)
                    .await;
                bail!(detail);
            }
            if let Err(error) = self
                .complete_cache_gc_generation(cache_id, &generation_id, now)
                .await
            {
                let detail = format!("closure publication failed: {error:#}");
                let _ = self
                    .fail_cache_gc_generation(cache_id, &generation_id, &detail, now)
                    .await;
                return Err(error);
            }
        }

        let policy = self
            .cache_gc_policy_topology(cache_id)
            .await?
            .context("cache GC policy disappeared")?;
        let totals = self
            .backend
            .query_opt(
                "SELECT COALESCE(SUM(file_size), 0), COUNT(*)
                 FROM cache_objects
                 WHERE cache_id = ?1 AND lifecycle_state = 'active'",
                &vals![cache_id],
            )
            .await?
            .context("cache object totals query returned no row")?;
        let total_bytes: i64 = totals.get(0)?;
        let total_objects: i64 = totals.get(1)?;
        let over_bytes = policy
            .soft_max_bytes
            .is_some_and(|limit| total_bytes > limit);
        let over_objects = policy
            .soft_max_objects
            .is_some_and(|limit| total_objects > limit);
        let candidate_rows = self
            .backend
            .query(
                "SELECT object.id, object.store_hash, object.resource_version,
                   object.unreferenced_since, object.file_size,
                   object.narinfo_surface_object_id,
                   object.nar_surface_object_id
                 FROM cache_objects object
                 WHERE object.cache_id = ?1 AND object.lifecycle_state = 'active'
                   AND object.unreferenced_since IS NOT NULL
                   AND NOT EXISTS (SELECT 1 FROM cache_gc_marks mark
                     WHERE mark.cache_id = ?1 AND mark.generation_id = ?2
                       AND mark.cache_object_id = object.id)
                 ORDER BY object.unreferenced_since, object.id",
                &vals![cache_id, generation_id],
            )
            .await?;
        let mut objects = Vec::new();
        let mut object_surfaces = BTreeMap::new();
        for row in candidate_rows {
            let unreferenced_since: i64 = row.get(3)?;
            if unreferenced_since
                .checked_add(policy.unreferenced_grace_secs)
                .context("cache GC grace deadline overflowed")?
                > now
            {
                continue;
            }
            let eligibility_reason = if over_bytes {
                "byte_cap"
            } else if over_objects {
                "object_cap"
            } else {
                "ttl"
            };
            let cache_object_id: i64 = row.get(0)?;
            let narinfo_surface_object_id: i64 = row.get(5)?;
            let nar_surface_object_id: i64 = row.get(6)?;
            object_surfaces.insert(
                cache_object_id,
                (narinfo_surface_object_id, nar_surface_object_id),
            );
            objects.push(CacheGcPlanObjectInput {
                cache_object_id,
                store_hash: row.get(1)?,
                expected_object_version: row.get(2)?,
                expected_unreferenced_since: unreferenced_since,
                eligibility_reason: eligibility_reason.to_string(),
                logical_bytes: row.get(4)?,
            });
        }
        let mut selected = objects
            .iter()
            .map(|object| object.cache_object_id)
            .collect::<BTreeSet<_>>();
        // Exclude any candidate transitively referenced by an active cache
        // object that is NOT included in this GC plan (e.g. a referrer still
        // inside its grace period or retained by a root). Self-references are
        // allowed and do not pin an otherwise-unreferenced path.
        if !selected.is_empty() {
            let ref_rows = self
                .backend
                .query(
                    "SELECT ref_edge.cache_object_id, ref_edge.referenced_cache_object_id,
                            ref_edge.referenced_store_hash
                     FROM cache_object_references ref_edge
                     JOIN cache_objects referrer
                       ON referrer.id = ref_edge.cache_object_id
                      AND referrer.cache_id = ref_edge.cache_id
                     WHERE ref_edge.cache_id = ?1
                       AND referrer.lifecycle_state = 'active'",
                    &vals![cache_id],
                )
                .await?;
            let mut edges = Vec::with_capacity(ref_rows.len());
            for row in ref_rows {
                edges.push((
                    row.get::<i64>(0)?,
                    row.get::<Option<i64>>(1)?,
                    row.get::<String>(2)?,
                ));
            }
            let hash_to_id: BTreeMap<&str, i64> = objects
                .iter()
                .map(|object| (object.store_hash.as_str(), object.cache_object_id))
                .collect();
            loop {
                let mut pinned = Vec::new();
                for (referrer_id, referenced_id, referenced_hash) in &edges {
                    if selected.contains(referrer_id) {
                        continue;
                    }
                    let target_id = (*referenced_id)
                        .or_else(|| hash_to_id.get(referenced_hash.as_str()).copied());
                    if let Some(target_id) = target_id
                        && target_id != *referrer_id
                        && selected.contains(&target_id)
                    {
                        pinned.push(target_id);
                    }
                }
                if pinned.is_empty() {
                    break;
                }
                for target_id in pinned {
                    selected.remove(&target_id);
                }
            }
            objects.retain(|object| selected.contains(&object.cache_object_id));
        }
        let mut action_by_placement = BTreeMap::<(i64, i64), CacheGcPlanActionInput>::new();
        let mut object_action_keys = BTreeSet::new();
        let mut narinfo_by_object_placement = BTreeMap::new();
        let mut nar_by_object_placement = BTreeMap::new();
        let mut deletion_capabilities = BTreeMap::<i64, (i64, i64, i64, bool)>::new();
        for object in &objects {
            let (narinfo_surface_object_id, nar_surface_object_id) = object_surfaces
                .get(&object.cache_object_id)
                .copied()
                .context("cache GC candidate lost its surface identities")?;
            let shared_by_unselected = self
                .backend
                .query(
                    "SELECT id FROM cache_objects
                     WHERE cache_id = ?1 AND nar_surface_object_id = ?2
                       AND lifecycle_state = 'active' AND id <> ?3",
                    &vals![cache_id, nar_surface_object_id, object.cache_object_id],
                )
                .await?
                .iter()
                .map(|row| row.get::<i64>(0))
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .any(|id| !selected.contains(&id));
            let presences = self
                .backend
                .query(
                    "SELECT surface_object_id, placement_id, state,
                       observed_hash, observed_size, etag,
                       observed_inventory_generation, provider_version
                     FROM object_placements
                     WHERE cache_id = ?1
                       AND (surface_object_id = ?2 OR surface_object_id = ?3)
                       AND state <> 'missing'
                     ORDER BY placement_id, surface_object_id",
                    &vals![cache_id, narinfo_surface_object_id, nar_surface_object_id],
                )
                .await?;
            for presence in presences {
                let surface_object_id: i64 = presence.get(0)?;
                if surface_object_id == nar_surface_object_id && shared_by_unselected {
                    continue;
                }
                let placement_id: i64 = presence.get(1)?;
                let phase = if surface_object_id == narinfo_surface_object_id {
                    "narinfo"
                } else {
                    "nar"
                };
                let key = (surface_object_id, placement_id);
                let expected_etag: Option<String> = presence.get(5)?;
                let expected_hash: Option<String> = presence.get(3)?;
                let expected_size: Option<i64> = presence.get(4)?;
                let expected_inventory_generation: i64 = presence.get(6)?;
                let expected_provider_version: Option<String> = presence.get(7)?;
                validate_optional_provider_version(expected_provider_version.as_deref())?;
                let deletion_capability =
                    if let Some(capability) = deletion_capabilities.get(&placement_id) {
                        Some(*capability)
                    } else {
                        let capability = self
                            .backend
                            .query_opt(
                                "SELECT binding.id, binding.resource_version,
                                   CASE WHEN binding.kind = 'deployment_r2'
                                     THEN 1 ELSE credential.generation END,
                                   binding.kind = 'deployment_r2'
                             FROM surface_placements placement
                             JOIN bindings binding
                               ON binding.id = placement.binding_id
                             JOIN cache_inventory_placement_scans scan
                               ON scan.cache_id = placement.cache_id
                              AND scan.placement_id = placement.id
                              AND scan.generation = ?3
                             LEFT JOIN binding_write_state write_state
                               ON write_state.binding_id = binding.id
                             LEFT JOIN oci_conditional_delete_capabilities capability
                               ON capability.binding_id = binding.id
                              AND capability.binding_write_revision =
                                write_state.current_write_revision
                             LEFT JOIN binding_credential_heads head
                               ON head.binding_id = binding.id
                              AND head.purpose = 'delete'
                             LEFT JOIN binding_credential_revisions credential
                               ON credential.binding_id = head.binding_id
                              AND credential.purpose = head.purpose
                              AND credential.generation = head.current_generation
                             WHERE placement.id = ?1 AND placement.cache_id = ?2
                               AND scan.completed_at IS NOT NULL
                               AND scan.binding_id = binding.id
                               AND scan.binding_resource_version = binding.resource_version
                               AND ((binding.kind = 's3'
                                 AND binding.is_instance_default = 0
                                 AND credential.validation_state = 'valid')
                                OR (binding.kind = 'deployment_r2'
                                 AND binding.is_instance_default = 1
                                 AND capability.state = 'valid'
                                 AND capability.binding_resource_version =
                                   binding.resource_version
                                 AND capability.delete_credential_purpose IS NULL
                                 AND capability.delete_credential_generation IS NULL
                                 AND capability.observed_at >= ?4))",
                                &vals![
                                    placement_id,
                                    cache_id,
                                    expected_inventory_generation,
                                    now.saturating_sub(DELETE_CAPABILITY_MAX_AGE_SECS)
                                ],
                            )
                            .await?
                            .map(|row| -> Result<(i64, i64, i64, bool)> {
                                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                            })
                            .transpose()?;
                        if let Some(capability) = capability {
                            deletion_capabilities.insert(placement_id, capability);
                        }
                        capability
                    };
                let Some((
                    binding_id,
                    binding_resource_version,
                    delete_credential_generation,
                    requires_version,
                )) = deletion_capability
                else {
                    bail!(
                        "placement {placement_id} lacks a validated identity-checked deletion capability"
                    );
                };
                if requires_version && expected_provider_version.is_none() {
                    bail!(
                        "placement {placement_id} lacks the provider upload version for surface object {surface_object_id}; rescan complete inventory before planning R2 GC"
                    );
                }
                if expected_etag.as_deref().is_none_or(|etag| {
                    aos_hub_model::delivery_http::strong_if_match_etag(etag).is_err()
                }) {
                    bail!(
                        "placement {placement_id} has no strong ETag for surface object {surface_object_id}; refresh complete inventory before planning GC"
                    );
                }
                let action =
                    action_by_placement
                        .entry(key)
                        .or_insert_with(|| CacheGcPlanActionInput {
                            action_id: digest_text(&format!(
                                "cache-gc-action:{plan_id}:{surface_object_id}:{placement_id}"
                            )),
                            surface_object_id,
                            placement_id,
                            phase: phase.to_string(),
                            expected_etag,
                            expected_provider_version,
                            expected_hash,
                            expected_size,
                            expected_inventory_generation,
                            binding_id,
                            binding_resource_version,
                            delete_credential_generation,
                            estimated_reclaimable_bytes: expected_size.unwrap_or_default(),
                        });
                object_action_keys.insert((object.cache_object_id, action.action_id.clone()));
                if phase == "narinfo" {
                    narinfo_by_object_placement.insert(
                        (object.cache_object_id, placement_id),
                        action.action_id.clone(),
                    );
                } else {
                    nar_by_object_placement.insert(
                        (object.cache_object_id, placement_id),
                        action.action_id.clone(),
                    );
                }
            }
        }
        let mut actions = action_by_placement.into_values().collect::<Vec<_>>();
        actions.sort_by(|left, right| left.action_id.cmp(&right.action_id));
        let object_actions = object_action_keys
            .into_iter()
            .map(
                |(cache_object_id, action_id)| CacheGcPlanObjectActionInput {
                    cache_object_id,
                    action_id,
                },
            )
            .collect::<Vec<_>>();
        let mut dependencies = BTreeSet::new();
        for ((cache_object_id, placement_id), action_id) in nar_by_object_placement {
            let prerequisite_action_id = narinfo_by_object_placement
                .get(&(cache_object_id, placement_id))
                .context("NAR deletion has no same-placement narinfo prerequisite")?;
            dependencies.insert((action_id, prerequisite_action_id.clone()));
        }
        // Order same-placement narinfo deletions referrer-first so a dependency's
        // narinfo is never deleted while an uncollected referrer still points to
        // it. Mutual reference cycles are broken deterministically to keep the
        // dependency graph acyclic and deadlock-free.
        let planned_object_ids = objects
            .iter()
            .map(|object| object.cache_object_id)
            .collect::<BTreeSet<_>>();
        let reference_rows = self
            .backend
            .query(
                "SELECT cache_object_id, referenced_cache_object_id
                 FROM cache_object_references
                 WHERE cache_id = ?1 AND referenced_cache_object_id IS NOT NULL
                 ORDER BY cache_object_id, referenced_cache_object_id",
                &vals![cache_id],
            )
            .await?;
        let mut placements_by_object: BTreeMap<i64, Vec<(i64, String)>> = BTreeMap::new();
        for ((cache_object_id, placement_id), action_id) in &narinfo_by_object_placement {
            placements_by_object
                .entry(*cache_object_id)
                .or_default()
                .push((*placement_id, action_id.clone()));
        }
        let mut narinfo_prereqs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for row in reference_rows {
            let referrer_id: i64 = row.get(0)?;
            let target_id: i64 = row.get(1)?;
            if referrer_id == target_id
                || !planned_object_ids.contains(&referrer_id)
                || !planned_object_ids.contains(&target_id)
            {
                continue;
            }
            let Some(target_placements) = placements_by_object.get(&target_id) else {
                continue;
            };
            for (placement_id, target_action_id) in target_placements {
                let Some(referrer_action_id) =
                    narinfo_by_object_placement.get(&(referrer_id, *placement_id))
                else {
                    continue;
                };
                if target_action_id == referrer_action_id
                    || dependency_creates_cycle(
                        &narinfo_prereqs,
                        target_action_id,
                        referrer_action_id,
                    )
                {
                    continue;
                }
                narinfo_prereqs
                    .entry(target_action_id.clone())
                    .or_default()
                    .insert(referrer_action_id.clone());
                dependencies.insert((target_action_id.clone(), referrer_action_id.clone()));
            }
        }
        let dependencies = dependencies
            .into_iter()
            .map(
                |(action_id, prerequisite_action_id)| CacheGcActionDependencyInput {
                    action_id,
                    prerequisite_action_id,
                },
            )
            .collect::<Vec<_>>();
        let input_versions_digest = self
            .cache_gc_generation_input_versions_digest(cache_id, &generation_id)
            .await?;
        let mut plan = CreateCacheGcPlan {
            plan_id: plan_id.clone(),
            cache_id,
            generation_id,
            expected_epoch: state.epoch,
            input_versions_digest,
            manifest_digest: String::new(),
            actor_scope_digest: actor_scope_digest.to_string(),
            confirmation_hash: String::new(),
            created_by: created_by.to_string(),
            request_idempotency_key: request_idempotency_key.to_string(),
            request_digest: request_digest.to_string(),
            created_at: now,
            expires_at,
            objects,
            actions,
            object_actions,
            dependencies,
        };
        plan.manifest_digest = cache_gc_manifest_digest(&plan)?;
        plan.confirmation_hash = digest_text(&format!(
            "plan={};inputs={};manifest={};actor_scope={};expires_at={}",
            plan.plan_id,
            plan.input_versions_digest,
            plan.manifest_digest,
            plan.actor_scope_digest,
            plan.expires_at
        ));
        self.create_cache_gc_plan_topology(&plan).await?;
        self.cache_gc_plan_view(cache_id, &plan_id)
            .await?
            .context("created cache GC plan disappeared")
    }
}

/// Returns whether adding `dependent -> prerequisite` would close a cycle.
fn dependency_creates_cycle(
    prerequisites: &BTreeMap<String, BTreeSet<String>>,
    dependent: &str,
    prerequisite: &str,
) -> bool {
    let mut stack = vec![prerequisite];
    let mut visited = BTreeSet::new();
    while let Some(node) = stack.pop() {
        if node == dependent {
            return true;
        }
        if !visited.insert(node) {
            continue;
        }
        if let Some(next_nodes) = prerequisites.get(node) {
            for next in next_nodes {
                stack.push(next.as_str());
            }
        }
    }
    false
}

/// Builds the leading statements of `apply_cache_gc_plan_topology`.
///
/// The `UPDATE cache_gc_state` row lock and epoch advance MUST run first so
/// PostgreSQL `READ COMMITTED` serializes apply against concurrent
/// `begin_cache_write_ticket` transactions before reading `cache_write_tickets`.
pub(super) fn cache_gc_plan_apply_prefix_statements(
    cache_id: i64,
    expected_epoch: i64,
    input: &ApplyCacheGcPlan,
) -> Vec<CheckedStatement> {
    vec![
        Statement::new(
            "UPDATE cache_gc_state
             SET epoch = epoch + 1, epoch_owner_token = ?3,
                 object_graph_generation = object_graph_generation + 1,
                 destructive_enabled = 1,
                 resource_version = resource_version + 1
             WHERE cache_id = ?1 AND epoch = ?2
               AND destructive_enabled = 1",
            vals![cache_id, expected_epoch, input.claim_id],
        )
        .expecting(1),
        Statement::new(
            format!(
                "INSERT INTO cache_gc_apply_claims
                 (cache_id, plan_id, claim_id, expected_epoch,
                  manifest_digest, actor_scope_digest, confirmation_hash,
                  claimed_at)
                 SELECT plan.cache_id, plan.plan_id, ?2, plan.expected_epoch,
                        plan.manifest_digest, plan.actor_scope_digest,
                        plan.confirmation_hash, ?5
                 FROM cache_gc_plans plan
                 JOIN cache_gc_generations generation
                   ON generation.generation_id = plan.generation_id
                  AND generation.cache_id = plan.cache_id
                 JOIN cache_gc_state state ON state.cache_id = plan.cache_id
                 JOIN cache_gc_heads head ON head.cache_id = state.cache_id
                 JOIN cache_gc_policies policy ON policy.cache_id = plan.cache_id
                 WHERE plan.plan_id = ?1 AND plan.cache_id = ?7 AND plan.applied_at IS NULL
                   AND plan.expires_at > ?5 AND plan.actor_scope_digest = ?3
                   AND plan.confirmation_hash = ?4
                   AND generation.state = 'complete'
                   AND generation.coverage_error_count = 0
                   AND head.current_mark_generation_id = generation.generation_id
                   AND state.destructive_enabled = 1
                   AND NOT EXISTS (
                     SELECT 1 FROM surface_placement_effective placement
                     LEFT JOIN bindings binding
                       ON binding.id = placement.binding_id
                     LEFT JOIN binding_write_revisions revision
                       ON revision.binding_id = placement.binding_id
                      AND revision.revision = placement.authority_observed_binding_write_revision
                     LEFT JOIN binding_write_state write_state
                       ON write_state.binding_id = placement.binding_id
                     LEFT JOIN oci_conditional_delete_capabilities capability
                       ON capability.binding_id = placement.binding_id
                      AND capability.binding_write_revision =
                        write_state.current_write_revision
                     WHERE placement.cache_id = plan.cache_id
                       AND (COALESCE(binding.kind, '') = 'r2'
                         OR (COALESCE(binding.kind, '') <> 'deployment_r2'
                           AND (placement.requires_conditional_writes <> 1
                             OR COALESCE(revision.conditional_writes_supported, 0) <> 1))
                         OR (binding.kind = 'deployment_r2'
                           AND (COALESCE(capability.state, '') <> 'valid'
                             OR capability.binding_resource_version <>
                               binding.resource_version
                             OR capability.observed_at < ?6))))
                   AND state.epoch = plan.expected_epoch + 1
                   AND state.epoch = generation.expected_epoch + 1
                   AND state.epoch_owner_token = ?2
                   AND state.root_generation = generation.root_generation
                   AND state.object_graph_generation = generation.object_graph_generation + 1
                   AND state.inventory_generation >= generation.inventory_generation
                   AND state.topology_generation = generation.topology_version
                   AND policy.resource_version = generation.gc_policy_version
                   AND NOT EXISTS ({staged_roots}
                     SELECT 1 FROM retained
                     JOIN cache_gc_plan_objects staged_candidate
                       ON staged_candidate.cache_object_id = retained.cache_object_id
                     WHERE staged_candidate.cache_id = plan.cache_id
                       AND staged_candidate.plan_id = plan.plan_id)
                   AND NOT EXISTS (SELECT 1 FROM cache_inventory_generations inventory
                     WHERE inventory.cache_id = plan.cache_id
                       AND inventory.state = 'building'
                       AND inventory.lease_expires_at > ?5)
                   AND NOT EXISTS (SELECT 1 FROM cache_write_tickets ticket
                     WHERE ticket.cache_id = plan.cache_id
                       AND (ticket.active_cache_slot = 1 OR (
                         ticket.state = 'completed'
                         AND ticket.covered_inventory_generation IS NULL))
                       AND (
                         EXISTS (SELECT 1 FROM cache_gc_plan_objects candidate
                           JOIN cache_objects candidate_obj
                             ON candidate_obj.id = candidate.cache_object_id
                            AND candidate_obj.cache_id = candidate.cache_id
                           JOIN surface_objects surface
                             ON surface.cache_id = candidate_obj.cache_id
                            AND (surface.id = candidate_obj.narinfo_surface_object_id
                              OR surface.id = candidate_obj.nar_surface_object_id)
                           WHERE candidate.cache_id = plan.cache_id
                             AND candidate.plan_id = plan.plan_id
                             AND surface.object_key = ticket.object_key)
                         OR EXISTS (SELECT 1 FROM cache_gc_plan_objects candidate
                           JOIN cache_objects candidate_obj
                             ON candidate_obj.id = candidate.cache_object_id
                            AND candidate_obj.cache_id = candidate.cache_id
                           JOIN cache_object_references ref_edge
                             ON ref_edge.cache_id = candidate_obj.cache_id
                            AND (ref_edge.referenced_cache_object_id = candidate_obj.id
                              OR ref_edge.referenced_store_hash = candidate_obj.store_hash)
                           JOIN cache_objects referrer
                             ON referrer.id = ref_edge.cache_object_id
                            AND referrer.cache_id = ref_edge.cache_id
                           JOIN surface_objects surface
                             ON surface.cache_id = referrer.cache_id
                            AND (surface.id = referrer.narinfo_surface_object_id
                              OR surface.id = referrer.nar_surface_object_id)
                           WHERE candidate.cache_id = plan.cache_id
                             AND candidate.plan_id = plan.plan_id
                             AND surface.object_key = ticket.object_key)
                         OR EXISTS (SELECT 1 FROM cache_gc_plan_objects candidate
                           JOIN cache_objects candidate_obj
                             ON candidate_obj.id = candidate.cache_object_id
                            AND candidate_obj.cache_id = candidate.cache_id
                           JOIN cache_object_references ref_edge
                             ON ref_edge.cache_id = candidate_obj.cache_id
                            AND ref_edge.cache_object_id = candidate_obj.id
                           JOIN cache_objects dep
                             ON dep.cache_id = ref_edge.cache_id
                            AND (dep.id = ref_edge.referenced_cache_object_id
                              OR dep.store_hash = ref_edge.referenced_store_hash)
                           JOIN surface_objects surface
                             ON surface.cache_id = dep.cache_id
                            AND (surface.id = dep.narinfo_surface_object_id
                              OR surface.id = dep.nar_surface_object_id)
                           WHERE candidate.cache_id = plan.cache_id
                             AND candidate.plan_id = plan.plan_id
                             AND surface.object_key = ticket.object_key)
                         OR EXISTS (SELECT 1 FROM cache_gc_plan_actions action
                           JOIN surface_objects surface
                             ON surface.id = action.surface_object_id
                            AND surface.cache_id = action.cache_id
                           WHERE action.cache_id = plan.cache_id
                             AND action.plan_id = plan.plan_id
                             AND surface.object_key = ticket.object_key)))
                   AND NOT EXISTS (
                     SELECT 1 FROM cache_retention_subscriptions subscription
                     LEFT JOIN registry_index registry
                       ON registry.registry_id = subscription.registry_id
                     LEFT JOIN cache_retention_refresh_heads refresh_head
                       ON refresh_head.subscription_id = subscription.id
                     LEFT JOIN cache_retention_refreshes refresh
                       ON refresh.refresh_id = refresh_head.current_refresh_id
                      AND refresh.subscription_id = subscription.id
                     WHERE subscription.cache_id = plan.cache_id
                       AND subscription.enabled = 1
                       AND subscription.retired_at IS NULL
                       AND (subscription.refresh_state <> 'fresh'
                         OR subscription.last_successful_revision IS NULL
                         OR registry.state <> 'fresh'
                         OR registry.last_indexed_commit IS NULL
                         OR subscription.last_successful_revision
                           <> registry.last_indexed_commit
                         OR refresh.refresh_id IS NULL
                         OR refresh.state <> 'complete'
                         OR refresh.registry_source_revision
                           <> registry.last_indexed_commit
                         OR refresh.registry_index_generation <> registry.generation
                         OR refresh.registry_index_digest <> registry.content_digest))
                   AND NOT EXISTS (SELECT 1
                     FROM cache_gc_generation_placements captured
                     LEFT JOIN surface_placements placement
                       ON placement.id = captured.placement_id
                      AND placement.cache_id = captured.cache_id
                     LEFT JOIN bindings binding
                       ON binding.id = placement.binding_id
                     WHERE captured.cache_id = plan.cache_id
                       AND captured.generation_id = plan.generation_id
                       AND (placement.id IS NULL
                         OR placement.resource_version
                           <> captured.placement_resource_version
                         OR placement.name <> captured.placement_name
                         OR placement.binding_id
                           <> captured.binding_id
                         OR COALESCE(binding.stable_id, '')
                           <> captured.binding_stable_id
                         OR binding.resource_version
                           <> captured.binding_resource_version
                         OR placement.prefix <> captured.prefix
                         OR placement.kind <> captured.placement_kind
                         OR placement.desired_state <> captured.desired_state
                         OR placement.write_spec_version
                           <> captured.write_spec_version
                         OR placement.requires_conditional_writes
                           <> captured.requires_conditional_writes))
                   AND NOT EXISTS (SELECT 1 FROM surface_placements placement
                     WHERE placement.cache_id = plan.cache_id
                       AND NOT EXISTS (SELECT 1
                         FROM cache_gc_generation_placements captured
                         WHERE captured.cache_id = plan.cache_id
                           AND captured.generation_id = plan.generation_id
                           AND captured.placement_id = placement.id))
                   AND NOT EXISTS (
                     SELECT 1 FROM cache_gc_plan_objects candidate
                     JOIN cache_objects object ON object.id = candidate.cache_object_id
                       AND object.cache_id = candidate.cache_id
                     WHERE candidate.cache_id = plan.cache_id
                       AND candidate.plan_id = plan.plan_id
                       AND (object.lifecycle_state <> 'active'
                         OR object.resource_version <> candidate.expected_object_version
                         OR object.unreferenced_since <> candidate.expected_unreferenced_since
                         OR EXISTS (SELECT 1 FROM cache_gc_marks mark
                           WHERE mark.cache_id = plan.cache_id
                             AND mark.generation_id = plan.generation_id
                             AND mark.cache_object_id = object.id)
                         OR EXISTS (SELECT 1 FROM cache_object_mutation_fences fence
                           WHERE fence.cache_id = plan.cache_id
                             AND fence.store_hash = object.store_hash
                             AND fence.state = 'active')
                         OR EXISTS (SELECT 1 FROM cache_object_references ref_edge
                           JOIN cache_objects referrer
                             ON referrer.id = ref_edge.cache_object_id
                            AND referrer.cache_id = ref_edge.cache_id
                           WHERE ref_edge.cache_id = plan.cache_id
                             AND (ref_edge.referenced_cache_object_id = object.id
                               OR ref_edge.referenced_store_hash = object.store_hash)
                             AND referrer.lifecycle_state = 'active'
                             AND referrer.id <> object.id
                             AND NOT EXISTS (SELECT 1 FROM cache_gc_plan_objects planned_referrer
                               WHERE planned_referrer.cache_id = plan.cache_id
                                 AND planned_referrer.plan_id = plan.plan_id
                                 AND planned_referrer.cache_object_id = referrer.id))))
                   AND NOT EXISTS (
                     SELECT 1 FROM cache_gc_plan_actions action
                     LEFT JOIN object_placements presence
                       ON presence.surface_object_id = action.surface_object_id
                      AND presence.placement_id = action.placement_id
                      AND presence.cache_id = action.cache_id
                     LEFT JOIN surface_placements placement
                       ON placement.id = action.placement_id
                      AND placement.cache_id = action.cache_id
                     LEFT JOIN bindings binding
                       ON binding.id = action.binding_id
                     LEFT JOIN binding_credential_revisions credential
                       ON credential.binding_id = action.binding_id
                      AND credential.purpose = 'delete'
                      AND credential.generation = action.delete_credential_generation
                     LEFT JOIN binding_credential_heads credential_head
                       ON credential_head.binding_id = action.binding_id
                      AND credential_head.purpose = 'delete'
                     LEFT JOIN binding_write_state write_state
                       ON write_state.binding_id = binding.id
                     LEFT JOIN oci_conditional_delete_capabilities capability
                       ON capability.binding_id = binding.id
                      AND capability.binding_write_revision =
                        write_state.current_write_revision
                     WHERE action.cache_id = plan.cache_id
                       AND action.plan_id = plan.plan_id
                       AND (presence.surface_object_id IS NULL
                         OR placement.id IS NULL
                         OR binding.id IS NULL
                         OR placement.binding_id <> action.binding_id
                         OR binding.resource_version <> action.binding_resource_version
                         OR NOT (
                           (binding.kind = 's3'
                             AND binding.is_instance_default = 0
                             AND credential.generation IS NOT NULL
                             AND credential.validation_state = 'valid'
                             AND credential_head.current_generation =
                               action.delete_credential_generation)
                           OR
                           (binding.kind = 'deployment_r2'
                             AND binding.is_instance_default = 1
                             AND action.expected_provider_version IS NOT NULL
                             AND length(action.expected_provider_version) > 0
                             AND action.delete_credential_generation = 1
                             AND COALESCE(capability.state, '') = 'valid'
                             AND capability.binding_resource_version =
                               binding.resource_version
                             AND capability.delete_credential_purpose IS NULL
                             AND capability.delete_credential_generation IS NULL
                             AND capability.observed_at >= ?6))
                         OR presence.observed_inventory_generation
                           < action.expected_inventory_generation
                         OR NOT (presence.observed_hash = action.expected_hash
                           OR (presence.observed_hash IS NULL
                             AND action.expected_hash IS NULL))
                         OR NOT (presence.observed_size = action.expected_size
                           OR (presence.observed_size IS NULL
                             AND action.expected_size IS NULL))
                         OR NOT (presence.etag = action.expected_etag
                           OR (presence.etag IS NULL AND action.expected_etag IS NULL))
                         OR COALESCE(presence.provider_version, '')
                           <> COALESCE(action.expected_provider_version, '')
                         OR (presence.state NOT IN ('present', 'corrupt') AND NOT (
                           presence.state = 'deleting' AND EXISTS (
                             SELECT 1 FROM object_deletion_jobs existing
                             WHERE existing.surface_object_id = action.surface_object_id
                               AND existing.placement_id = action.placement_id
                               AND existing.active_slot = 1
                               AND existing.phase = action.phase
                               AND (existing.expected_etag = action.expected_etag
                                 OR (existing.expected_etag IS NULL
                                   AND action.expected_etag IS NULL))
                               AND (existing.expected_provider_version = action.expected_provider_version
                                 OR (existing.expected_provider_version IS NULL
                                   AND action.expected_provider_version IS NULL))
                               AND (existing.expected_hash = action.expected_hash
                                 OR (existing.expected_hash IS NULL
                                   AND action.expected_hash IS NULL))
                               AND (existing.expected_size = action.expected_size
                                 OR (existing.expected_size IS NULL
                                   AND action.expected_size IS NULL))
                               AND existing.expected_inventory_generation
                                 = action.expected_inventory_generation)))))",
                staged_roots = staged_store_closure("?7", "?5"),
            ),
            vals![
                input.plan_id,
                input.claim_id,
                input.actor_scope_digest,
                input.confirmation_hash,
                input.now,
                input.now.saturating_sub(DELETE_CAPABILITY_MAX_AGE_SECS),
                cache_id
            ],
        )
        .expecting(1),
    ]
}
