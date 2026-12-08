//! Cache object mutation fences, activation, reactivation, and tombstone reaping.

use anyhow::{bail, Context, Result};

use crate::backend::Statement;
use crate::db::Database;

use super::types::{
    epoch_assertion_statement, epoch_update_statement, sql_literal,
    validate_stable_key,
    validate_store_hash, ActivateCacheObject, ReapableCacheObjectTombstone,
};

impl Database {
    /// Begins a cache-object mutation fence and advances the cache epoch.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid vocabulary, a missing operation, a stale
    /// cache epoch, a duplicate active fence, or database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn begin_cache_object_mutation_fence(
        &self,
        cache_id: i64,
        store_hash: &str,
        operation_id: &str,
        kind: &str,
        expected_epoch: i64,
        mutation_id: &str,
        now: i64,
    ) -> Result<()> {
        validate_store_hash(store_hash)?;
        validate_stable_key(operation_id, "cache object mutation operation id")?;
        validate_stable_key(mutation_id, "cache object fence mutation id")?;
        if !matches!(kind, "upload" | "population" | "replication" | "repair") {
            bail!("invalid cache object mutation-fence kind");
        }
        let statements = vec![
            Statement::new(
                "INSERT INTO cache_object_mutation_fences
                 (cache_id, store_hash, operation_id, operation_target_kind,
                  operation_target_stable_id, kind, state, resource_version)
                 SELECT ?1, ?2, operation.operation_id,
                        operation.primary_target_kind,
                        operation.primary_target_stable_id, ?4, 'active', 1
                 FROM topology_operations operation
                 JOIN binary_caches cache ON cache.id = ?1
                   AND cache.stable_id = operation.primary_target_stable_id
                 WHERE operation.operation_id = ?3
                   AND operation.primary_target_kind = 'binary_cache'
                   AND operation.state IN ('pending', 'running')",
                vals![cache_id, store_hash, operation_id, kind],
            )
            .expecting(1),
            epoch_update_statement(
                cache_id,
                expected_epoch,
                mutation_id,
                "object_graph_generation = object_graph_generation + 1",
            ),
            epoch_assertion_statement(
                mutation_id,
                cache_id,
                expected_epoch,
                "fence",
                now,
                &format!(
                    "EXISTS (SELECT 1 FROM cache_object_mutation_fences WHERE cache_id = {} AND store_hash = '{}' AND operation_id = '{}' AND state = 'active')",
                    cache_id,
                    sql_literal(store_hash),
                    sql_literal(operation_id)
                ),
            ),
        ];
        self.backend.checked_batch(&statements).await
    }

    /// Cancels an active cache-object mutation fence and advances the epoch.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale fence/cache epoch, invalid identity, or
    /// database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn cancel_cache_object_mutation_fence(
        &self,
        cache_id: i64,
        store_hash: &str,
        operation_id: &str,
        expected_fence_version: i64,
        expected_epoch: i64,
        mutation_id: &str,
        now: i64,
    ) -> Result<()> {
        validate_store_hash(store_hash)?;
        validate_stable_key(operation_id, "cache object mutation operation id")?;
        validate_stable_key(mutation_id, "cache object fence mutation id")?;
        let statements = vec![
            Statement::new(
                "UPDATE cache_object_mutation_fences
                 SET state = 'cancelled', resource_version = resource_version + 1
                 WHERE cache_id = ?1 AND store_hash = ?2 AND operation_id = ?3
                   AND state = 'active' AND resource_version = ?4",
                vals![cache_id, store_hash, operation_id, expected_fence_version],
            )
            .expecting(1),
            epoch_update_statement(
                cache_id,
                expected_epoch,
                mutation_id,
                "object_graph_generation = object_graph_generation + 1",
            ),
            epoch_assertion_statement(
                mutation_id,
                cache_id,
                expected_epoch,
                "fence",
                now,
                &format!(
                    "EXISTS (SELECT 1 FROM cache_object_mutation_fences WHERE cache_id = {} AND store_hash = '{}' AND operation_id = '{}' AND state = 'cancelled')",
                    cache_id,
                    sql_literal(store_hash),
                    sql_literal(operation_id)
                ),
            ),
        ];
        self.backend.checked_batch(&statements).await
    }

    /// Activates normalized cache metadata after narinfo and NAR presence is durable.
    ///
    /// References are inserted as relational edges. Missing referenced objects
    /// remain explicit null targets for coverage reporting; an embedded JSON
    /// reference list is never authoritative.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed metadata, absent current placement
    /// presence, a duplicate object, a stale epoch, or database failure.
    pub async fn activate_cache_object_topology(&self, input: &ActivateCacheObject) -> Result<()> {
        validate_store_hash(&input.store_hash)?;
        validate_stable_key(&input.mutation_id, "cache object mutation id")?;
        validate_stable_key(
            &input.mutation_fence_operation_id,
            "cache object mutation-fence operation id",
        )?;
        if input.object_id <= 0
            || input.cache_id <= 0
            || input.narinfo_surface_object_id <= 0
            || input.nar_surface_object_id <= 0
            || input.nar_size < 0
            || input.file_size < 0
            || input.expected_epoch < 0
            || input.expected_fence_version <= 0
            || input.narinfo_surface_object_id == input.nar_surface_object_id
            || input.store_name.is_empty()
            || input.nar_hash.is_empty()
            || input.file_hash.is_empty()
            || input.compression.is_empty()
        {
            bail!("cache object metadata or expected versions are invalid");
        }
        let mut references = input.references.clone();
        references.sort();
        references.dedup();
        if references != input.references {
            bail!("cache object references must be sorted and deduplicated");
        }
        for reference in &references {
            validate_store_hash(reference)?;
        }
        let expected_narinfo_key = format!("{}.narinfo", input.store_hash);
        let mut statements = vec![
            Statement::new(
                "INSERT INTO cache_nar_objects
                 (cache_id, nar_surface_object_id, nar_hash, nar_size,
                  file_hash, file_size, compression, resource_version)
                 SELECT ?1, object.id, ?3, ?4, ?5, ?6, ?7, 1
                 FROM surface_objects object
                 WHERE object.id = ?2 AND object.cache_id = ?1
                   AND object.object_kind = 'immutable'
                   AND object.lifecycle_state = 'active'
                   AND object.content_hash = ?5 AND object.size = ?6
                 ON CONFLICT(cache_id, nar_surface_object_id) DO NOTHING",
                vals![
                    input.cache_id,
                    input.nar_surface_object_id,
                    input.nar_hash,
                    input.nar_size,
                    input.file_hash,
                    input.file_size,
                    input.compression
                ],
            )
            .unchecked(),
            Statement::new(
                "INSERT INTO cache_objects
                 (id, cache_id, store_hash, store_name,
                  narinfo_surface_object_id, nar_surface_object_id,
                  nar_hash, nar_size, file_hash, file_size, compression,
                  deriver, signature, content_address, reference_count,
                  lifecycle_state,
                  published_at, resource_version)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                        ?12, ?13, ?14, ?15, 'active', ?16, 1
                 FROM cache_gc_state state
                 JOIN surface_objects narinfo ON narinfo.id = ?5
                   AND narinfo.cache_id = state.cache_id
                 JOIN surface_objects nar ON nar.id = ?6
                   AND nar.cache_id = state.cache_id
                 JOIN cache_nar_objects shared_nar
                   ON shared_nar.cache_id = state.cache_id
                  AND shared_nar.nar_surface_object_id = nar.id
                  AND shared_nar.nar_hash = ?7 AND shared_nar.nar_size = ?8
                  AND shared_nar.file_hash = ?9 AND shared_nar.file_size = ?10
                  AND shared_nar.compression = ?11
                 WHERE state.cache_id = ?2 AND state.epoch = ?17
                   AND narinfo.id <> nar.id
                   AND narinfo.object_kind = 'immutable'
                   AND narinfo.lifecycle_state = 'active'
                   AND narinfo.object_key = ?20
                   AND nar.object_kind = 'immutable'
                   AND nar.lifecycle_state = 'active'
                   AND nar.content_hash = ?9 AND nar.size = ?10
                   AND EXISTS (SELECT 1 FROM cache_object_mutation_fences fence
                     WHERE fence.cache_id = ?2 AND fence.store_hash = ?3
                       AND fence.operation_id = ?18 AND fence.state = 'active'
                       AND fence.resource_version = ?19)
                   AND EXISTS (SELECT 1 FROM object_placements presence
                     WHERE presence.cache_id = ?2
                       AND presence.surface_object_id = ?5
                       AND presence.state = 'present'
                       AND presence.observed_hash = narinfo.content_hash
                       AND presence.observed_size = narinfo.size
                       AND presence.observed_inventory_generation
                         = state.inventory_generation)
                   AND EXISTS (SELECT 1 FROM object_placements presence
                     WHERE presence.cache_id = ?2
                       AND presence.surface_object_id = ?6
                       AND presence.state = 'present'
                       AND presence.observed_hash = ?9
                       AND presence.observed_size = ?10
                       AND presence.observed_inventory_generation
                         = state.inventory_generation)",
                vals![
                    input.object_id,
                    input.cache_id,
                    input.store_hash,
                    input.store_name,
                    input.narinfo_surface_object_id,
                    input.nar_surface_object_id,
                    input.nar_hash,
                    input.nar_size,
                    input.file_hash,
                    input.file_size,
                    input.compression,
                    input.deriver,
                    input.signature,
                    input.content_address,
                    i64::try_from(references.len())
                        .context("cache object reference count exceeds i64")?,
                    input.published_at,
                    input.expected_epoch,
                    input.mutation_fence_operation_id,
                    input.expected_fence_version,
                    expected_narinfo_key
                ],
            )
            .expecting(1),
        ];
        for reference in &references {
            statements.push(
                Statement::new(
                    "INSERT INTO cache_object_references
                     (cache_id, cache_object_id, referenced_store_hash,
                      referenced_cache_object_id)
                     SELECT ?1, ?2, ?3, referenced.id
                     FROM cache_objects object
                     LEFT JOIN cache_objects referenced
                       ON referenced.cache_id = object.cache_id
                      AND referenced.store_hash = ?3
                      AND referenced.lifecycle_state = 'active'
                     WHERE object.cache_id = ?1 AND object.id = ?2
                       AND object.lifecycle_state = 'active'",
                    vals![input.cache_id, input.object_id, reference],
                )
                .expecting(1),
            );
        }
        statements.push(
            Statement::new(
                "UPDATE cache_object_references
                 SET referenced_cache_object_id = ?2
                 WHERE cache_id = ?1 AND referenced_store_hash = ?3
                   AND referenced_cache_object_id IS NULL
                   AND EXISTS (SELECT 1 FROM cache_objects referenced
                     WHERE referenced.cache_id = ?1 AND referenced.id = ?2
                       AND referenced.store_hash = ?3
                       AND referenced.lifecycle_state = 'active')",
                vals![input.cache_id, input.object_id, input.store_hash],
            )
            .unchecked(),
        );
        statements.push(
            Statement::new(
                "UPDATE cache_object_mutation_fences
                 SET state = 'completed', resource_version = resource_version + 1
                 WHERE cache_id = ?1 AND store_hash = ?2 AND operation_id = ?3
                   AND state = 'active' AND resource_version = ?4",
                vals![
                    input.cache_id,
                    input.store_hash,
                    input.mutation_fence_operation_id,
                    input.expected_fence_version
                ],
            )
            .expecting(1),
        );
        statements.push(epoch_update_statement(
            input.cache_id,
            input.expected_epoch,
            &input.mutation_id,
            "object_graph_generation = object_graph_generation + 1",
        ));
        statements.push(epoch_assertion_statement(
            &input.mutation_id,
            input.cache_id,
            input.expected_epoch,
            "object_graph",
            input.published_at,
            &format!(
                "EXISTS (SELECT 1 FROM cache_objects WHERE id = {} AND cache_id = {} AND lifecycle_state = 'active' AND reference_count = {}) AND (SELECT COUNT(*) FROM cache_object_references WHERE cache_id = {} AND cache_object_id = {}) = {} AND EXISTS (SELECT 1 FROM cache_object_mutation_fences WHERE cache_id = {} AND store_hash = '{}' AND operation_id = '{}' AND state = 'completed')",
                input.object_id,
                input.cache_id,
                references.len(),
                input.cache_id,
                input.object_id,
                references.len(),
                input.cache_id,
                sql_literal(&input.store_hash),
                sql_literal(&input.mutation_fence_operation_id)
            ),
        ));
        self.backend.checked_batch(&statements).await
    }

    /// Reactivates an exactly identical tombstoned cache object after repopulation.
    ///
    /// # Errors
    ///
    /// Returns an error unless identity, metadata, normalized references,
    /// current placement evidence, mutation fence, and cache epoch all match.
    pub async fn reactivate_cache_object_topology(
        &self,
        input: &ActivateCacheObject,
    ) -> Result<()> {
        validate_store_hash(&input.store_hash)?;
        validate_stable_key(&input.mutation_id, "cache object reactivation id")?;
        validate_stable_key(
            &input.mutation_fence_operation_id,
            "cache object mutation-fence operation id",
        )?;
        let mut references = input.references.clone();
        references.sort();
        references.dedup();
        if references != input.references {
            bail!("cache object references must be sorted and deduplicated");
        }
        let mut statements = vec![
            Statement::new(
                "UPDATE cache_objects SET lifecycle_state = 'active',
                   tombstoned_at = NULL, unreferenced_since = NULL,
                   published_at = ?15, resource_version = resource_version + 1
                 WHERE id = ?1 AND cache_id = ?2 AND store_hash = ?3
                   AND store_name = ?4 AND narinfo_surface_object_id = ?5
                   AND nar_surface_object_id = ?6 AND ?5 <> ?6
                   AND nar_hash = ?7 AND nar_size = ?8 AND file_hash = ?9
                   AND file_size = ?10 AND compression = ?11
                   AND (deriver = ?12 OR (deriver IS NULL AND CAST(?12 AS VARCHAR) IS NULL))
                   AND (signature = ?13 OR (signature IS NULL AND CAST(?13 AS TEXT) IS NULL))
                   AND (content_address = ?14
                     OR (content_address IS NULL AND CAST(?14 AS TEXT) IS NULL))
                   AND reference_count = ?16 AND lifecycle_state = 'tombstoned'
                   AND EXISTS (SELECT 1 FROM cache_gc_state state
                     WHERE state.cache_id = ?2 AND state.epoch = ?17)
                   AND EXISTS (SELECT 1 FROM cache_object_mutation_fences fence
                     WHERE fence.cache_id = ?2 AND fence.store_hash = ?3
                       AND fence.operation_id = ?18 AND fence.state = 'active'
                       AND fence.resource_version = ?19)
                   AND EXISTS (SELECT 1 FROM object_placements presence
                     WHERE presence.cache_id = ?2
                       AND presence.surface_object_id = ?5
                       AND presence.state = 'present'
                       AND presence.observed_inventory_generation =
                         (SELECT inventory_generation FROM cache_gc_state
                           WHERE cache_id = ?2))
                   AND EXISTS (SELECT 1 FROM object_placements presence
                     WHERE presence.cache_id = ?2
                       AND presence.surface_object_id = ?6
                       AND presence.state = 'present'
                       AND presence.observed_inventory_generation =
                         (SELECT inventory_generation FROM cache_gc_state
                           WHERE cache_id = ?2))
                   AND NOT EXISTS (SELECT 1 FROM object_deletion_jobs job
                     WHERE job.cache_id = ?2 AND job.active_slot = 1
                       AND (job.surface_object_id = ?5
                         OR job.surface_object_id = ?6))",
                vals![
                    input.object_id,
                    input.cache_id,
                    input.store_hash,
                    input.store_name,
                    input.narinfo_surface_object_id,
                    input.nar_surface_object_id,
                    input.nar_hash,
                    input.nar_size,
                    input.file_hash,
                    input.file_size,
                    input.compression,
                    input.deriver,
                    input.signature,
                    input.content_address,
                    input.published_at,
                    i64::try_from(references.len())
                        .context("cache object reference count exceeds i64")?,
                    input.expected_epoch,
                    input.mutation_fence_operation_id,
                    input.expected_fence_version
                ],
            )
            .expecting(1),
            Statement::new(
                "UPDATE surface_objects SET lifecycle_state = 'active',
                   tombstoned_at = NULL, updated_at = ?4,
                   resource_version = resource_version + 1
                 WHERE cache_id = ?1 AND id IN (?2, ?3)
                   AND lifecycle_state = 'tombstoned'",
                vals![
                    input.cache_id,
                    input.narinfo_surface_object_id,
                    input.nar_surface_object_id,
                    input.published_at
                ],
            )
            .unchecked(),
        ];
        for reference in &references {
            statements.push(
                Statement::new(
                    "UPDATE cache_object_references
                     SET referenced_cache_object_id = (SELECT id
                       FROM cache_objects referenced
                       WHERE referenced.cache_id = ?1
                         AND referenced.store_hash = ?3
                         AND referenced.lifecycle_state = 'active')
                     WHERE cache_id = ?1 AND cache_object_id = ?2
                       AND referenced_store_hash = ?3",
                    vals![input.cache_id, input.object_id, reference],
                )
                .expecting(1),
            );
        }
        statements.extend([
            Statement::new(
                "UPDATE cache_object_mutation_fences
                 SET state = 'completed', resource_version = resource_version + 1
                 WHERE cache_id = ?1 AND store_hash = ?2 AND operation_id = ?3
                   AND state = 'active' AND resource_version = ?4",
                vals![
                    input.cache_id,
                    input.store_hash,
                    input.mutation_fence_operation_id,
                    input.expected_fence_version
                ],
            )
            .expecting(1),
            epoch_update_statement(
                input.cache_id,
                input.expected_epoch,
                &input.mutation_id,
                "object_graph_generation = object_graph_generation + 1",
            ),
            epoch_assertion_statement(
                &input.mutation_id,
                input.cache_id,
                input.expected_epoch,
                "object_graph",
                input.published_at,
                &format!(
                    "EXISTS (SELECT 1 FROM cache_objects WHERE cache_id = {} AND id = {} AND lifecycle_state = 'active' AND reference_count = (SELECT COUNT(*) FROM cache_object_references WHERE cache_id = {} AND cache_object_id = {}))",
                    input.cache_id, input.object_id, input.cache_id, input.object_id
                ),
            ),
        ]);
        self.backend.checked_batch(&statements).await
    }

    /// Reaps old tombstone metadata only after every physical copy is absent.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale object/cache epoch, a live reference or
    /// deletion job, insufficient tombstone age, residual presence, or
    /// database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn reap_cache_object_tombstone(
        &self,
        cache_id: i64,
        cache_object_id: i64,
        expected_object_version: i64,
        expected_epoch: i64,
        mutation_id: &str,
        reaped_at: i64,
    ) -> Result<()> {
        validate_stable_key(mutation_id, "cache tombstone reap mutation id")?;
        let row = self
            .backend
            .query_opt(
                "SELECT narinfo_surface_object_id, nar_surface_object_id
                 FROM cache_objects
                 WHERE cache_id = ?1 AND id = ?2 AND lifecycle_state = 'tombstoned'",
                &vals![cache_id, cache_object_id],
            )
            .await?
            .context("cache tombstone does not exist")?;
        let narinfo_surface_object_id: i64 = row.get(0)?;
        let nar_surface_object_id: i64 = row.get(1)?;
        let statements = vec![
            Statement::new(
                "DELETE FROM cache_object_references
                 WHERE cache_id = ?1 AND cache_object_id = ?2",
                vals![cache_id, cache_object_id],
            )
            .unchecked(),
            Statement::new(
                "UPDATE cache_object_references
                 SET referenced_cache_object_id = NULL
                 WHERE cache_id = ?1 AND referenced_cache_object_id = ?2
                   AND EXISTS (SELECT 1 FROM cache_objects source
                     WHERE source.cache_id = ?1
                       AND source.id = cache_object_references.cache_object_id
                       AND source.lifecycle_state = 'tombstoned')",
                vals![cache_id, cache_object_id],
            )
            .unchecked(),
            Statement::new(
                "DELETE FROM cache_objects
                 WHERE cache_id = ?1 AND id = ?2 AND resource_version = ?3
                   AND lifecycle_state = 'tombstoned'
                   AND tombstoned_at + (SELECT tombstone_retention_secs
                     FROM cache_gc_policies WHERE cache_id = ?1) <= ?4
                   AND NOT EXISTS (SELECT 1 FROM object_deletion_jobs job
                     WHERE job.cache_id = ?1 AND job.active_slot = 1
                       AND (job.surface_object_id = narinfo_surface_object_id
                         OR job.surface_object_id = nar_surface_object_id))
                   AND NOT EXISTS (SELECT 1 FROM object_placements presence
                     WHERE presence.cache_id = ?1
                       AND (presence.surface_object_id = narinfo_surface_object_id
                         OR presence.surface_object_id = nar_surface_object_id)
                       AND presence.state <> 'missing')
                   AND NOT EXISTS (SELECT 1 FROM cache_object_references edge
                     JOIN cache_objects live ON live.id = edge.cache_object_id
                       AND live.cache_id = edge.cache_id
                     WHERE edge.cache_id = ?1
                       AND edge.referenced_cache_object_id = ?2
                       AND live.lifecycle_state = 'active')",
                vals![
                    cache_id,
                    cache_object_id,
                    expected_object_version,
                    reaped_at
                ],
            )
            .expecting(1),
            Statement::new(
                "DELETE FROM object_placements WHERE cache_id = ?1
                   AND surface_object_id = ?2 AND state = 'missing'
                   AND NOT EXISTS (SELECT 1 FROM cache_objects
                     WHERE cache_id = ?1 AND narinfo_surface_object_id = ?2)",
                vals![cache_id, narinfo_surface_object_id],
            )
            .unchecked(),
            Statement::new(
                "DELETE FROM object_placements WHERE cache_id = ?1
                   AND surface_object_id = ?2 AND state = 'missing'
                   AND NOT EXISTS (SELECT 1 FROM cache_objects
                     WHERE cache_id = ?1 AND nar_surface_object_id = ?2)",
                vals![cache_id, nar_surface_object_id],
            )
            .unchecked(),
            Statement::new(
                "DELETE FROM cache_nar_objects
                 WHERE cache_id = ?1 AND nar_surface_object_id = ?2
                   AND NOT EXISTS (SELECT 1 FROM cache_objects
                     WHERE cache_id = ?1 AND nar_surface_object_id = ?2)",
                vals![cache_id, nar_surface_object_id],
            )
            .unchecked(),
            Statement::new(
                "DELETE FROM surface_objects WHERE cache_id = ?1 AND id = ?2
                   AND lifecycle_state = 'tombstoned'
                   AND NOT EXISTS (SELECT 1 FROM object_placements
                     WHERE cache_id = ?1 AND surface_object_id = ?2)
                   AND NOT EXISTS (SELECT 1 FROM cache_gc_plan_actions
                     WHERE cache_id = ?1 AND surface_object_id = ?2)
                   AND NOT EXISTS (SELECT 1 FROM object_deletion_jobs
                     WHERE cache_id = ?1 AND surface_object_id = ?2)",
                vals![cache_id, narinfo_surface_object_id],
            )
            .unchecked(),
            Statement::new(
                "DELETE FROM surface_objects WHERE cache_id = ?1 AND id = ?2
                   AND lifecycle_state = 'tombstoned'
                   AND NOT EXISTS (SELECT 1 FROM object_placements
                     WHERE cache_id = ?1 AND surface_object_id = ?2)
                   AND NOT EXISTS (SELECT 1 FROM cache_objects
                     WHERE cache_id = ?1 AND nar_surface_object_id = ?2)
                   AND NOT EXISTS (SELECT 1 FROM cache_gc_plan_actions
                     WHERE cache_id = ?1 AND surface_object_id = ?2)
                   AND NOT EXISTS (SELECT 1 FROM object_deletion_jobs
                     WHERE cache_id = ?1 AND surface_object_id = ?2)",
                vals![cache_id, nar_surface_object_id],
            )
            .unchecked(),
            epoch_update_statement(
                cache_id,
                expected_epoch,
                mutation_id,
                "object_graph_generation = object_graph_generation + 1",
            ),
            epoch_assertion_statement(
                mutation_id,
                cache_id,
                expected_epoch,
                "object_graph",
                reaped_at,
                &format!(
                    "NOT EXISTS (SELECT 1 FROM cache_objects WHERE cache_id = {} AND id = {})",
                    cache_id, cache_object_id
                ),
            ),
        ];
        self.backend.checked_batch(&statements).await
    }

    /// Lists a bounded set of tombstones that are presently safe to reap.
    ///
    /// The mutation re-checks every predicate, so this query is only a bounded
    /// work selector rather than the authority for deletion.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid limit or database failure.
    pub async fn list_reapable_cache_object_tombstones(
        &self,
        now: i64,
        limit: i64,
    ) -> Result<Vec<ReapableCacheObjectTombstone>> {
        if limit <= 0 {
            bail!("cache tombstone reap limit must be positive");
        }
        let rows = self
            .backend
            .query(
                "SELECT object.cache_id, object.id, object.resource_version
             FROM cache_objects object
             JOIN cache_gc_policies policy ON policy.cache_id = object.cache_id
             WHERE object.lifecycle_state = 'tombstoned'
               AND object.tombstoned_at + policy.tombstone_retention_secs <= ?1
               AND NOT EXISTS (SELECT 1 FROM object_deletion_jobs job
                 WHERE job.cache_id = object.cache_id AND job.active_slot = 1
                   AND (job.surface_object_id = object.narinfo_surface_object_id
                     OR job.surface_object_id = object.nar_surface_object_id))
               AND NOT EXISTS (SELECT 1 FROM object_placements presence
                 WHERE presence.cache_id = object.cache_id
                   AND (presence.surface_object_id = object.narinfo_surface_object_id
                     OR presence.surface_object_id = object.nar_surface_object_id)
                   AND presence.state <> 'missing')
               AND NOT EXISTS (SELECT 1 FROM cache_object_references edge
                 JOIN cache_objects live ON live.id = edge.cache_object_id
                   AND live.cache_id = edge.cache_id
                 WHERE edge.cache_id = object.cache_id
                   AND edge.referenced_cache_object_id = object.id
                   AND live.lifecycle_state = 'active')
             ORDER BY object.tombstoned_at, object.cache_id, object.id
             LIMIT ?2",
                &vals![now, limit],
            )
            .await?;
        rows.iter()
            .map(|row| {
                Ok(ReapableCacheObjectTombstone {
                    cache_id: row.get(0)?,
                    cache_object_id: row.get(1)?,
                    resource_version: row.get(2)?,
                })
            })
            .collect()
    }
}
