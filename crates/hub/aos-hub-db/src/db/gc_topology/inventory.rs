//! Placement-scoped cache inventory staging, evidence queries, and atomic publication.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};
use sha2::Digest as _;

use crate::backend::{CheckedStatement, Statement};
use crate::db::{Database, validate_key_bytes};

use super::types::{
    CACHE_ORPHAN_ARCHIVE_GRACE_SECS, CacheInventoryListedObject, CacheInventoryNarinfoCandidate,
    CacheObjectPresenceObservation, CacheOrphanArchiveRecord,
    MAX_CACHE_INVENTORY_LISTED_OBJECT_BATCH, cache_inventory_gen_attempt_config_key,
    cache_orphan_archives_config_key, digest_text, epoch_assertion_statement,
    epoch_update_statement, validate_optional_provider_version, validate_stable_key,
    validate_store_hash,
};
use super::write_tickets::{CACHE_INVENTORY_ATTEMPT_COUNTER_KEY, CACHE_INVENTORY_ATTEMPT_ZERO};

/// Formats an inventory attempt counter as a 20-digit zero-padded decimal
/// string so SQL string ordering matches exact integer ordering across SQLite,
/// PostgreSQL, and MySQL (`CACHE-3`).
fn format_inventory_attempt(attempt: u64) -> String {
    format!("{attempt:020}")
}

/// Returns a SQL predicate true when `ticket_alias` completed before the
/// inventory attempt `gen_attempt_param` began (`CACHE-3`).
///
/// Compares monotone attempt counters stored in `instance_config` whenever
/// both stamps exist, falling back to `finished_at <= inv_created_at_expr`
/// only for legacy/fixture rows written without attempt metadata.
fn ticket_covered_by_inventory_sql(
    ticket_alias: &str,
    gen_attempt_param: &str,
    inv_created_at_expr: &str,
) -> String {
    format!(
        "(
           (CAST({gen_attempt_param} AS VARCHAR) IS NOT NULL
            AND EXISTS (
              SELECT 1 FROM instance_config ticket_attempt
              WHERE ticket_attempt.config_key = 'cache_ticket_completed_attempt:' || {ticket_alias}.ticket_id
                AND ticket_attempt.value < {gen_attempt_param}
            ))
           OR (
             (CAST({gen_attempt_param} AS VARCHAR) IS NULL
              OR NOT EXISTS (
                SELECT 1 FROM instance_config ticket_attempt
                WHERE ticket_attempt.config_key = 'cache_ticket_completed_attempt:' || {ticket_alias}.ticket_id
              ))
             AND {ticket_alias}.finished_at <= {inv_created_at_expr}
           )
         )"
    )
}

/// Returns a SQL predicate true when `ticket_alias` completed at or after the
/// inventory attempt `gen_attempt_param` began (`CACHE-3`).
fn ticket_after_inventory_begin_sql(
    ticket_alias: &str,
    gen_attempt_param: &str,
    inv_created_at_expr: &str,
) -> String {
    format!(
        "(
           (CAST({gen_attempt_param} AS VARCHAR) IS NOT NULL
            AND EXISTS (
              SELECT 1 FROM instance_config ticket_attempt
              WHERE ticket_attempt.config_key = 'cache_ticket_completed_attempt:' || {ticket_alias}.ticket_id
                AND ticket_attempt.value >= {gen_attempt_param}
            ))
           OR (
             (CAST({gen_attempt_param} AS VARCHAR) IS NULL
              OR NOT EXISTS (
                SELECT 1 FROM instance_config ticket_attempt
                WHERE ticket_attempt.config_key = 'cache_ticket_completed_attempt:' || {ticket_alias}.ticket_id
              ))
             AND {ticket_alias}.finished_at > {inv_created_at_expr}
           )
         )"
    )
}

impl Database {
    /// Discards an unpublished cache inventory so its generation can retry.
    ///
    /// Deleting the generation cascades every staged identity and observation;
    /// published inventory is never changed by this recovery path.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid identity or a database failure.
    pub async fn fail_cache_inventory_topology(
        &self,
        cache_id: i64,
        generation: i64,
        owner_token: &str,
    ) -> Result<()> {
        validate_stable_key(owner_token, "cache inventory owner token")?;
        if cache_id <= 0 || generation <= 0 {
            bail!("cache inventory failure identity is invalid");
        }
        self.backend
            .checked_batch(&[Statement::new(
                "DELETE FROM cache_inventory_generations
                     WHERE cache_id = ?1 AND generation = ?2
                       AND owner_token = ?3 AND state = 'building'",
                vals![cache_id, generation, owner_token],
            )
            .unchecked()])
            .await
    }

    /// Stages one immutable surface-object identity under a building inventory.
    ///
    /// This method never writes `surface_objects`; the identity is private to
    /// the generation until publication materializes it atomically.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed identity, a non-building generation,
    /// placement drift, a conflicting duplicate, or persistence failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn stage_cache_surface_object_identity(
        &self,
        cache_id: i64,
        generation: i64,
        placement_id: i64,
        owner_token: &str,
        object_key: &str,
        content_hash: &str,
        size: i64,
    ) -> Result<()> {
        validate_stable_key(owner_token, "cache inventory owner token")?;
        validate_key_bytes(object_key, "cache surface object key", 512)?;
        validate_key_bytes(content_hash, "cache surface object hash", 128)?;
        if cache_id <= 0 || generation <= 0 || placement_id <= 0 || size < 0 {
            bail!("cache staged surface-object identity is malformed");
        }
        let partition_key = sha2::Sha256::digest(object_key.as_bytes()).to_vec();
        self.backend
            .checked_batch(&[
                Statement::new(
                    "INSERT INTO cache_inventory_staged_surface_objects
                       (cache_id, generation, placement_id, object_key,
                        partition_key, content_hash, size)
                     SELECT ?1, ?2, placement.id, ?4, ?5, ?6, ?7
                     FROM surface_placements placement
                     JOIN cache_inventory_generations inventory
                       ON inventory.cache_id = ?1 AND inventory.generation = ?2
                     JOIN cache_inventory_placement_scans scan
                       ON scan.cache_id = inventory.cache_id
                      AND scan.generation = inventory.generation
                      AND scan.placement_id = placement.id
                     WHERE placement.id = ?3 AND placement.cache_id = ?1
                       AND inventory.state = 'building' AND inventory.owner_token = ?8
                       AND scan.completed_at IS NULL
                     ON CONFLICT(cache_id, generation, placement_id, object_key) DO NOTHING",
                    vals![
                        cache_id,
                        generation,
                        placement_id,
                        object_key,
                        partition_key,
                        content_hash,
                        size,
                        owner_token
                    ],
                )
                .unchecked(),
                Statement::new(
                    "UPDATE cache_inventory_staged_surface_objects
                     SET object_key = object_key
                     WHERE cache_id = ?1 AND generation = ?2 AND placement_id = ?3
                       AND object_key = ?4 AND content_hash = ?5 AND size = ?6",
                    vals![
                        cache_id,
                        generation,
                        placement_id,
                        object_key,
                        content_hash,
                        size
                    ],
                )
                .expecting(1),
            ])
            .await
    }

    /// Reads one generation-scoped immutable surface-object identity.
    ///
    /// # Errors
    ///
    /// Returns an error for persistence failure or malformed persisted data.
    pub async fn cache_staged_surface_object_identity(
        &self,
        cache_id: i64,
        generation: i64,
        placement_id: i64,
        owner_token: &str,
        object_key: &str,
    ) -> Result<Option<(String, i64)>> {
        validate_stable_key(owner_token, "cache inventory owner token")?;
        self.backend
            .query_opt(
                "SELECT staged.content_hash, staged.size
                 FROM cache_inventory_staged_surface_objects staged
                 JOIN cache_inventory_generations inventory
                   ON inventory.cache_id = staged.cache_id
                  AND inventory.generation = staged.generation
                 WHERE staged.cache_id = ?1 AND staged.generation = ?2
                   AND staged.placement_id = ?3 AND staged.object_key = ?4
                   AND inventory.state = 'building' AND inventory.owner_token = ?5",
                &vals![cache_id, generation, placement_id, object_key, owner_token],
            )
            .await?
            .map(|row| -> Result<_> { Ok((row.get(0)?, row.get(1)?)) })
            .transpose()
    }

    /// Stages one placement observation under a building cache-wide inventory.
    ///
    /// The active inventory pointer is not advanced here, so route and GC reads
    /// cannot mistake a partial scan for complete evidence.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed state, missing/cross-cache resources, a
    /// non-building generation, or database failure.
    pub async fn stage_cache_object_presence(
        &self,
        owner_token: &str,
        input: &CacheObjectPresenceObservation,
    ) -> Result<()> {
        validate_stable_key(owner_token, "cache inventory owner token")?;
        if !matches!(
            input.state.as_str(),
            "present" | "copying" | "missing" | "corrupt" | "deleting"
        ) || input.cache_id <= 0
            || input.object_key.is_empty()
            || input.object_key.len() > 512
            || input.placement_id <= 0
            || input.inventory_generation <= 0
            || input.observed_size.is_some_and(|size| size < 0)
        {
            bail!("cache presence observation is malformed");
        }
        if input.state == "present"
            && (input.observed_hash.is_none() || input.observed_size.is_none())
        {
            bail!("present cache objects require an observed hash and size");
        }
        validate_optional_provider_version(input.provider_version.as_deref())?;
        let statements = vec![
            Statement::new(
                "UPDATE cache_inventory_placement_scans
                 SET selected_at = selected_at
                 WHERE cache_id = ?1 AND generation = ?2 AND placement_id = ?3
                   AND completed_at IS NULL
                   AND EXISTS (SELECT 1 FROM cache_inventory_generations inventory
                     WHERE inventory.cache_id = ?1 AND inventory.generation = ?2
                       AND inventory.state = 'building' AND inventory.owner_token = ?4)",
                vals![
                    input.cache_id,
                    input.inventory_generation,
                    input.placement_id,
                    owner_token
                ],
            )
            .expecting(1),
            // Cast nullable parameters reused across KEYTEXT*/VARCHAR and TEXT
            // comparisons (`?6` observed_hash) and nullable projection columns
            // so PostgreSQL receives explicit OIDs when bound as NULL.
            Statement::new(
                "INSERT INTO cache_inventory_object_observations
                 (object_key, cache_id, generation, placement_id,
                  state, observed_hash, observed_size, etag, observed_at, provider_version)
                 SELECT staged.object_key, ?3, ?4, placement.id, ?5,
                        CAST(?6 AS TEXT), CAST(?7 AS BIGINT), CAST(?8 AS TEXT), ?9,
                        CAST(?11 AS TEXT)
                 FROM cache_inventory_staged_surface_objects staged
                 JOIN surface_placements placement ON placement.id = ?2
                 JOIN cache_inventory_generations inventory
                   ON inventory.cache_id = ?3 AND inventory.generation = ?4
                 JOIN cache_inventory_placement_scans scan
                   ON scan.cache_id = inventory.cache_id
                  AND scan.generation = inventory.generation
                  AND scan.placement_id = placement.id
                 WHERE staged.object_key = ?1 AND staged.cache_id = ?3
                   AND staged.generation = ?4 AND staged.placement_id = ?2
                   AND placement.cache_id = ?3 AND inventory.state = 'building'
                   AND inventory.owner_token = ?10
                   AND scan.completed_at IS NULL
                   AND scan.placement_resource_version = placement.resource_version
                   AND (?5 <> 'present' OR (staged.content_hash = CAST(?6 AS TEXT)
                     AND staged.size = CAST(?7 AS BIGINT)))",
                vals![
                    input.object_key,
                    input.placement_id,
                    input.cache_id,
                    input.inventory_generation,
                    input.state,
                    input.observed_hash,
                    input.observed_size,
                    input.etag,
                    input.observed_at,
                    owner_token,
                    input.provider_version
                ],
            )
            .expecting(1),
        ];
        self.backend.checked_batch(&statements).await
    }

    /// Stages one placement observation idempotently under a building generation.
    ///
    /// If the `(cache_id, generation, placement_id, object_key)` observation
    /// was already staged earlier in the same building generation (for instance
    /// across bounded rescan invocations), this verifies that the persisted
    /// observation matches the exact supplied evidence instead of failing on
    /// duplicate insert.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed state, missing/cross-cache resources, a
    /// conflicting prior observation, a non-building generation, or database
    /// failure.
    pub async fn stage_cache_object_presence_idempotent(
        &self,
        owner_token: &str,
        input: &CacheObjectPresenceObservation,
    ) -> Result<()> {
        validate_stable_key(owner_token, "cache inventory owner token")?;
        if !matches!(
            input.state.as_str(),
            "present" | "copying" | "missing" | "corrupt" | "deleting"
        ) || input.cache_id <= 0
            || input.object_key.is_empty()
            || input.object_key.len() > 512
            || input.placement_id <= 0
            || input.inventory_generation <= 0
            || input.observed_size.is_some_and(|size| size < 0)
        {
            bail!("cache presence observation is malformed");
        }
        if input.state == "present"
            && (input.observed_hash.is_none() || input.observed_size.is_none())
        {
            bail!("present cache objects require an observed hash and size");
        }
        validate_optional_provider_version(input.provider_version.as_deref())?;
        let statements = vec![
            Statement::new(
                "UPDATE cache_inventory_placement_scans
                 SET selected_at = selected_at
                 WHERE cache_id = ?1 AND generation = ?2 AND placement_id = ?3
                   AND completed_at IS NULL
                   AND EXISTS (SELECT 1 FROM cache_inventory_generations inventory
                     WHERE inventory.cache_id = ?1 AND inventory.generation = ?2
                       AND inventory.state = 'building' AND inventory.owner_token = ?4)",
                vals![
                    input.cache_id,
                    input.inventory_generation,
                    input.placement_id,
                    owner_token
                ],
            )
            .expecting(1),
            // Cast nullable parameters reused across KEYTEXT*/VARCHAR and TEXT
            // comparisons (`?6` observed_hash) and nullable projection columns
            // so PostgreSQL receives explicit OIDs when bound as NULL.
            Statement::new(
                "INSERT INTO cache_inventory_object_observations
                 (object_key, cache_id, generation, placement_id,
                  state, observed_hash, observed_size, etag, observed_at, provider_version)
                 SELECT staged.object_key, ?3, ?4, placement.id, ?5,
                        CAST(?6 AS TEXT), CAST(?7 AS BIGINT), CAST(?8 AS TEXT), ?9,
                        CAST(?11 AS TEXT)
                 FROM cache_inventory_staged_surface_objects staged
                 JOIN surface_placements placement ON placement.id = ?2
                 JOIN cache_inventory_generations inventory
                   ON inventory.cache_id = ?3 AND inventory.generation = ?4
                 JOIN cache_inventory_placement_scans scan
                   ON scan.cache_id = inventory.cache_id
                  AND scan.generation = inventory.generation
                  AND scan.placement_id = placement.id
                 WHERE staged.object_key = ?1 AND staged.cache_id = ?3
                   AND staged.generation = ?4 AND staged.placement_id = ?2
                   AND placement.cache_id = ?3 AND inventory.state = 'building'
                   AND inventory.owner_token = ?10
                   AND scan.completed_at IS NULL
                   AND scan.placement_resource_version = placement.resource_version
                   AND (?5 <> 'present' OR (staged.content_hash = CAST(?6 AS TEXT)
                     AND staged.size = CAST(?7 AS BIGINT)))
                 ON CONFLICT(cache_id, generation, placement_id, object_key) DO NOTHING",
                vals![
                    input.object_key,
                    input.placement_id,
                    input.cache_id,
                    input.inventory_generation,
                    input.state,
                    input.observed_hash,
                    input.observed_size,
                    input.etag,
                    input.observed_at,
                    owner_token,
                    input.provider_version
                ],
            )
            .unchecked(),
            Statement::new(
                "UPDATE cache_inventory_object_observations
                 SET state = state
                 WHERE cache_id = ?1 AND generation = ?2 AND placement_id = ?3
                   AND object_key = ?4 AND state = ?5
                   AND (observed_hash = ?6
                     OR (observed_hash IS NULL AND CAST(?6 AS VARCHAR) IS NULL))
                   AND (observed_size = ?7
                     OR (observed_size IS NULL AND CAST(?7 AS BIGINT) IS NULL))
                   AND (etag = ?8
                     OR (etag IS NULL AND CAST(?8 AS VARCHAR) IS NULL))
                   AND (provider_version = ?9
                     OR (provider_version IS NULL AND CAST(?9 AS VARCHAR) IS NULL))",
                vals![
                    input.cache_id,
                    input.inventory_generation,
                    input.placement_id,
                    input.object_key,
                    input.state,
                    input.observed_hash,
                    input.observed_size,
                    input.etag,
                    input.provider_version
                ],
            )
            .expecting(1),
        ];
        self.backend.checked_batch(&statements).await
    }

    /// Returns whether a cache inventory generation is still building for `owner_token`.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed owner token or database failure.
    pub async fn cache_inventory_generation_building_owned(
        &self,
        cache_id: i64,
        generation: i64,
        owner_token: &str,
    ) -> Result<bool> {
        validate_stable_key(owner_token, "cache inventory owner token")?;
        if cache_id <= 0 || generation <= 0 {
            bail!("cache inventory generation selector is invalid");
        }
        Ok(self
            .backend
            .query_opt(
                "SELECT 1 FROM cache_inventory_generations
                 WHERE cache_id = ?1 AND generation = ?2
                   AND state = 'building' AND owner_token = ?3",
                &vals![cache_id, generation, owner_token],
            )
            .await?
            .is_some())
    }

    /// Reads one keyset-ordered page of listed objects staged for a building generation.
    ///
    /// Bounded rescan finalization uses this to compute each placement's exact
    /// deterministic manifest digest and object count without retaining the
    /// entire keyset across invocations.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid bounds, malformed persisted rows, or
    /// database failure.
    pub async fn list_cache_inventory_listed_objects_page(
        &self,
        cache_id: i64,
        generation: i64,
        placement_id: i64,
        owner_token: &str,
        after_key: Option<&str>,
        limit: usize,
    ) -> Result<Vec<CacheInventoryListedObject>> {
        validate_stable_key(owner_token, "cache inventory owner token")?;
        if cache_id <= 0 || generation <= 0 || placement_id <= 0 || limit == 0 || limit > 1_000 {
            bail!("cache inventory listed-object page selector is invalid");
        }
        let rows = self
            .backend
            .query(
                "SELECT listed.object_key, listed.observed_sha256, listed.observed_size,
                        listed.etag, listed.provider_version
                 FROM cache_inventory_listed_objects listed
                 JOIN cache_inventory_generations inventory
                   ON inventory.cache_id = listed.cache_id
                  AND inventory.generation = listed.generation
                 WHERE listed.cache_id = ?1 AND listed.generation = ?2
                   AND listed.placement_id = ?3
                   AND inventory.state = 'building' AND inventory.owner_token = ?4
                   AND (CAST(?5 AS VARCHAR) IS NULL OR listed.object_key > ?5)
                 ORDER BY listed.object_key
                 LIMIT ?6",
                &vals![
                    cache_id,
                    generation,
                    placement_id,
                    owner_token,
                    after_key,
                    i64::try_from(limit)?
                ],
            )
            .await?;
        rows.iter()
            .map(|row| {
                Ok(CacheInventoryListedObject {
                    object_key: row.get(0)?,
                    observed_sha256: row.get(1)?,
                    observed_size: row.get(2)?,
                    etag: row.get(3)?,
                    provider_version: row.get(4)?,
                })
            })
            .collect()
    }

    /// Begins the next cache-wide inventory generation under epoch CAS.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-successor generation, stale epoch, or
    /// database failure.
    pub async fn begin_cache_inventory_topology(
        &self,
        cache_id: i64,
        generation: i64,
        expected_epoch: i64,
        owner_token: &str,
        created_at: i64,
        lease_expires_at: i64,
    ) -> Result<()> {
        validate_stable_key(owner_token, "cache inventory owner token")?;
        if generation <= 1 || expected_epoch < 0 || lease_expires_at <= created_at {
            bail!("cache inventory successor generation or epoch is invalid");
        }
        // CACHE-3: assign a strictly increasing attempt counter to every
        // inventory attempt so write-ticket coverage is decided by attempt
        // ordering rather than comparing two wall clocks.
        let current_attempt = self
            .instance_config_get(CACHE_INVENTORY_ATTEMPT_COUNTER_KEY)
            .await?
            .as_deref()
            .unwrap_or(CACHE_INVENTORY_ATTEMPT_ZERO)
            .parse::<u64>()
            .context("invalid persisted cache inventory attempt counter")?;
        let next_attempt = current_attempt
            .checked_add(1)
            .context("cache inventory attempt counter overflowed")?;
        let next_attempt_text = format_inventory_attempt(next_attempt);
        let gen_attempt_key = cache_inventory_gen_attempt_config_key(cache_id, generation);
        let statements = vec![
            // Lock `cache_gc_state` first so inventory scan begin serializes
            // against concurrent GC plan apply and deletion job claims under
            // PostgreSQL READ COMMITTED.
            CheckedStatement::row_lock(
                "cache_gc_state",
                "epoch",
                "cache_id = ?1 AND epoch = ?2",
                vals![cache_id, expected_epoch],
                1,
            ),
            Statement::new(
                "DELETE FROM cache_inventory_generations
                 WHERE cache_id = ?1 AND generation = ?2
                   AND (state = 'failed'
                     OR (state = 'building' AND lease_expires_at <= ?3))",
                vals![cache_id, generation, created_at],
            )
            .unchecked(),
            Statement::new(
                "INSERT INTO cache_inventory_generations
             (cache_id, generation, owner_token, lease_expires_at, state, created_at)
             SELECT state.cache_id, ?2, ?4, ?5, 'building', ?6
             FROM cache_gc_state state
             WHERE state.cache_id = ?1 AND state.epoch = ?3
               AND state.inventory_generation + 1 = ?2
               AND EXISTS (SELECT 1 FROM surface_placements placement
                 WHERE placement.cache_id = ?1
                   AND placement.desired_state <> 'offline')
               AND NOT EXISTS (SELECT 1 FROM object_deletion_jobs job
                 WHERE job.cache_id = ?1 AND job.active_slot = 1)
               AND NOT EXISTS (SELECT 1 FROM object_deletion_attempt_receipts receipt
                 WHERE receipt.cache_id = ?1
                   AND (receipt.state IN ('requested', 'responded')
                     OR (receipt.settled_at IS NULL
                       AND receipt.settlement_expires_at IS NOT NULL
                       AND receipt.settlement_expires_at > ?6)))",
                vals![
                    cache_id,
                    generation,
                    expected_epoch,
                    owner_token,
                    lease_expires_at,
                    created_at
                ],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_inventory_placement_scans
                 (cache_id, generation, placement_id, placement_resource_version,
                  binding_id, binding_resource_version, selected_at)
                 SELECT ?1, ?2, placement.id, placement.resource_version,
                        binding.id, binding.resource_version, ?3
                 FROM surface_placements placement
                 JOIN bindings binding
                   ON binding.id = placement.binding_id
                 WHERE placement.cache_id = ?1
                   AND placement.desired_state <> 'offline'",
                vals![cache_id, generation, created_at],
            )
            .unchecked(),
            Statement::new(
                "INSERT INTO instance_config (config_key, value) VALUES (?1, ?2)
                 ON CONFLICT(config_key) DO UPDATE SET
                   value = CASE WHEN excluded.value > instance_config.value
                     THEN excluded.value ELSE instance_config.value END",
                vals![CACHE_INVENTORY_ATTEMPT_COUNTER_KEY, next_attempt_text],
            )
            .unchecked(),
            Statement::new(
                "INSERT INTO instance_config (config_key, value) VALUES (?1, ?2)
                 ON CONFLICT(config_key) DO UPDATE SET value = excluded.value",
                vals![gen_attempt_key, next_attempt_text],
            )
            .unchecked(),
        ];
        self.backend.checked_batch(&statements).await
    }

    /// Renews one live cache-inventory owner's staging lease.
    ///
    /// # Errors
    ///
    /// Returns an error when ownership changed, the generation is no longer
    /// building, the new deadline is invalid or regresses, or persistence
    /// fails.
    pub async fn heartbeat_cache_inventory_topology(
        &self,
        cache_id: i64,
        generation: i64,
        owner_token: &str,
        now: i64,
        lease_expires_at: i64,
    ) -> Result<()> {
        validate_stable_key(owner_token, "cache inventory owner token")?;
        if cache_id <= 0 || generation <= 0 || lease_expires_at <= now {
            bail!("cache inventory heartbeat is invalid");
        }
        self.backend
            .checked_batch(&[Statement::new(
                "UPDATE cache_inventory_generations
                 SET lease_expires_at = ?5
                 WHERE cache_id = ?1 AND generation = ?2
                   AND owner_token = ?3 AND state = 'building'
                   AND lease_expires_at > ?4
                   AND ?5 >= lease_expires_at",
                vals![cache_id, generation, owner_token, now, lease_expires_at],
            )
            .expecting(1)])
            .await
    }

    /// Publishes one placement's complete scan manifest for a building inventory.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed identity, a missing placement or building
    /// inventory, duplicate manifest identity, or database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn stage_cache_inventory_manifest(
        &self,
        cache_id: i64,
        generation: i64,
        placement_id: i64,
        owner_token: &str,
        content_digest: &str,
        object_count: i64,
        published_at: i64,
    ) -> Result<()> {
        validate_stable_key(owner_token, "cache inventory owner token")?;
        if generation <= 0 || placement_id <= 0 || content_digest.is_empty() || object_count < 0 {
            bail!("cache inventory manifest identity is invalid");
        }
        let manifest_id = digest_text(&format!(
            "cache-inventory:{cache_id}:{generation}:{placement_id}:{content_digest}"
        ));
        let statements = vec![
            Statement::new(
                "INSERT INTO placement_delivery_manifests
             (manifest_id, placement_id, registry_id, cache_id, kind,
              cache_inventory_generation, content_digest, published_at)
             SELECT ?1, placement.id, NULL, ?2, 'cache_inventory', ?3, ?5, ?6
             FROM surface_placements placement
             JOIN bindings binding
               ON binding.id = placement.binding_id
             JOIN cache_inventory_generations inventory
               ON inventory.cache_id = placement.cache_id
              AND inventory.generation = ?3
             WHERE placement.id = ?4 AND placement.cache_id = ?2
               AND inventory.state = 'building' AND inventory.owner_token = ?7
               AND EXISTS (SELECT 1 FROM cache_inventory_placement_scans scan
                 WHERE scan.cache_id = ?2 AND scan.generation = ?3
                   AND scan.placement_id = ?4 AND scan.completed_at IS NULL
                   AND scan.placement_resource_version = placement.resource_version
                   AND scan.binding_id = binding.id
                   AND scan.binding_resource_version = binding.resource_version)",
                vals![
                    manifest_id,
                    cache_id,
                    generation,
                    placement_id,
                    content_digest,
                    published_at,
                    owner_token
                ],
            )
            .expecting(1),
            Statement::new(
                "UPDATE cache_inventory_placement_scans
             SET content_digest = ?4, object_count = ?5, completed_at = ?6
             WHERE cache_id = ?1 AND generation = ?2 AND placement_id = ?3
               AND completed_at IS NULL
               AND EXISTS (SELECT 1 FROM cache_inventory_generations inventory
                 WHERE inventory.cache_id = ?1 AND inventory.generation = ?2
                   AND inventory.state = 'building' AND inventory.owner_token = ?7)
               AND placement_resource_version = (SELECT resource_version
                 FROM surface_placements WHERE id = ?3 AND cache_id = ?1)
               AND binding_id = (SELECT binding_id
                 FROM surface_placements WHERE id = ?3 AND cache_id = ?1)
               AND binding_resource_version = (SELECT binding.resource_version
                 FROM surface_placements placement
                 JOIN bindings binding
                   ON binding.id = placement.binding_id
                 WHERE placement.id = ?3 AND placement.cache_id = ?1)",
                vals![
                    cache_id,
                    generation,
                    placement_id,
                    content_digest,
                    object_count,
                    published_at,
                    owner_token
                ],
            )
            .expecting(1),
        ];
        self.backend.checked_batch(&statements).await
    }

    /// Stages one listed key's byte identity under a building generation.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed evidence, a duplicate key, a missing
    /// placement scan, a non-building generation, or persistence failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn stage_cache_inventory_listed_object(
        &self,
        cache_id: i64,
        generation: i64,
        placement_id: i64,
        owner_token: &str,
        object_key: &str,
        observed_sha256: &str,
        observed_size: i64,
        etag: Option<&str>,
    ) -> Result<()> {
        self.stage_cache_inventory_listed_objects(
            cache_id,
            generation,
            placement_id,
            owner_token,
            &[CacheInventoryListedObject {
                object_key: object_key.to_string(),
                observed_sha256: observed_sha256.to_string(),
                observed_size,
                etag: etag.map(str::to_string),
                provider_version: None,
            }],
        )
        .await
    }

    /// Stages one bounded page of listed byte identities atomically.
    ///
    /// # Errors
    ///
    /// Returns an error for an oversized or malformed page, duplicate keys, a
    /// missing placement scan, a non-building generation, or persistence
    /// failure.
    pub async fn stage_cache_inventory_listed_objects(
        &self,
        cache_id: i64,
        generation: i64,
        placement_id: i64,
        owner_token: &str,
        objects: &[CacheInventoryListedObject],
    ) -> Result<()> {
        validate_stable_key(owner_token, "cache inventory owner token")?;
        if cache_id <= 0 || generation <= 0 || placement_id <= 0 {
            bail!("cache inventory listed-object evidence is invalid");
        }
        if objects.len() > MAX_CACHE_INVENTORY_LISTED_OBJECT_BATCH {
            bail!("cache inventory listed-object page exceeds its bound");
        }
        let mut keys = BTreeSet::new();
        for object in objects {
            validate_optional_provider_version(object.provider_version.as_deref())?;
            if object.object_key.is_empty()
                || object.object_key.len() > 512
                || object.observed_sha256.len() != 64
                || !object
                    .observed_sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                || object.observed_size < 0
                || !keys.insert(object.object_key.as_str())
            {
                bail!("cache inventory listed-object evidence is invalid");
            }
        }

        let mut statements = Vec::with_capacity(objects.len() + 1);
        statements.push(CheckedStatement::exact(
            "UPDATE cache_inventory_placement_scans
                SET selected_at = selected_at
              WHERE cache_id = ?1 AND generation = ?2 AND placement_id = ?3
                AND completed_at IS NULL
                AND EXISTS (SELECT 1 FROM cache_inventory_generations inventory
                    WHERE inventory.cache_id = ?1 AND inventory.generation = ?2
                      AND inventory.state = 'building' AND inventory.owner_token = ?4)",
            vals![cache_id, generation, placement_id, owner_token].to_vec(),
            1,
        ));
        statements.extend(objects.iter().map(|object| {
            CheckedStatement::unchecked(
                "INSERT INTO cache_inventory_listed_objects
                    (cache_id, generation, placement_id, object_key,
                     observed_sha256, observed_size, etag, provider_version)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                vals![
                    cache_id,
                    generation,
                    placement_id,
                    object.object_key.as_str(),
                    object.observed_sha256.as_str(),
                    object.observed_size,
                    object.etag.as_deref(),
                    object.provider_version.as_deref()
                ]
                .to_vec(),
            )
        }));
        self.backend.checked_batch(&statements).await
    }

    /// Reads previously staged listing evidence without loading an object body.
    ///
    /// # Errors
    ///
    /// Returns an error for database failure or malformed persisted evidence.
    pub async fn cache_inventory_listed_object_evidence(
        &self,
        cache_id: i64,
        generation: i64,
        placement_id: i64,
        owner_token: &str,
        object_key: &str,
    ) -> Result<Option<(String, i64, Option<String>, Option<String>)>> {
        validate_stable_key(owner_token, "cache inventory owner token")?;
        let row = self
            .backend
            .query_opt(
                "SELECT listed.observed_sha256, listed.observed_size, listed.etag,
                   listed.provider_version
                 FROM cache_inventory_listed_objects listed
                 JOIN cache_inventory_generations inventory
                   ON inventory.cache_id = listed.cache_id
                  AND inventory.generation = listed.generation
                 WHERE listed.cache_id = ?1 AND listed.generation = ?2
                   AND listed.placement_id = ?3 AND listed.object_key = ?4
                   AND inventory.state = 'building' AND inventory.owner_token = ?5",
                &vals![cache_id, generation, placement_id, object_key, owner_token],
            )
            .await?;
        row.map(|row| -> Result<_> { Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)) })
            .transpose()
    }

    /// Stages one normalized narinfo identity in an unpublished inventory.
    ///
    /// The database index, rather than an in-memory pairwise walk, provides the
    /// conflict key used by publication to reject one immutable store hash with
    /// different normalized identities across placements.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed identity, duplicate placement evidence,
    /// a non-building generation, or persistence failure.
    pub async fn stage_cache_inventory_narinfo_candidate(
        &self,
        owner_token: &str,
        input: &CacheInventoryNarinfoCandidate,
    ) -> Result<()> {
        validate_stable_key(owner_token, "cache inventory owner token")?;
        validate_store_hash(&input.store_hash)?;
        if input.cache_id <= 0
            || input.generation <= 0
            || input.placement_id <= 0
            || input.identity_digest.len() != 64
            || input.narinfo_object_key.is_empty()
            || input.nar_object_key.is_empty()
            || input.narinfo_object_key == input.nar_object_key
            || input.store_name.is_empty()
            || input.nar_hash.is_empty()
            || input.nar_size < 0
            || input.file_hash.is_empty()
            || input.file_size < 0
            || input.compression.is_empty()
        {
            bail!("cache inventory narinfo candidate identity is invalid");
        }
        let mut references = input.references.clone();
        references.sort();
        references.dedup();
        if references != input.references {
            bail!("cache inventory candidate references must be sorted and deduplicated");
        }
        for reference in &references {
            validate_store_hash(reference)?;
        }
        let mut statements = vec![
            Statement::new(
                "INSERT INTO cache_inventory_narinfo_candidates
                 (cache_id, generation, store_hash, placement_id,
                  identity_digest, narinfo_object_key, nar_object_key,
                  store_name, nar_hash, nar_size, file_hash, file_size, compression,
                  deriver, signature, content_address, published_at)
             SELECT ?1, ?2, ?3, placement.id, ?5, narinfo.object_key, nar.object_key,
                    ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17
             FROM surface_placements placement
             JOIN cache_inventory_generations inventory
               ON inventory.cache_id = ?1 AND inventory.generation = ?2
             JOIN cache_inventory_placement_scans scan
               ON scan.cache_id = inventory.cache_id
              AND scan.generation = inventory.generation
              AND scan.placement_id = placement.id
             JOIN cache_inventory_staged_surface_objects narinfo
               ON narinfo.cache_id = ?1 AND narinfo.generation = ?2
              AND narinfo.placement_id = ?4 AND narinfo.object_key = ?6
             JOIN cache_inventory_staged_surface_objects nar
               ON nar.cache_id = ?1 AND nar.generation = ?2
              AND nar.placement_id = ?4 AND nar.object_key = ?7
             WHERE placement.id = ?4 AND placement.cache_id = ?1
               AND inventory.state = 'building' AND inventory.owner_token = ?18
               AND scan.completed_at IS NULL",
                vals![
                    input.cache_id,
                    input.generation,
                    input.store_hash,
                    input.placement_id,
                    input.identity_digest,
                    input.narinfo_object_key,
                    input.nar_object_key,
                    input.store_name,
                    input.nar_hash,
                    input.nar_size,
                    input.file_hash,
                    input.file_size,
                    input.compression,
                    input.deriver,
                    input.signature,
                    input.content_address,
                    input.published_at,
                    owner_token
                ],
            )
            .expecting(1),
        ];
        for reference in references {
            statements.push(
                Statement::new(
                    "INSERT INTO cache_inventory_candidate_references
                         (cache_id, generation, store_hash, placement_id,
                          referenced_store_hash)
                     SELECT cache_id, generation, store_hash, placement_id, ?5
                     FROM cache_inventory_narinfo_candidates
                     WHERE cache_id = ?1 AND generation = ?2
                       AND store_hash = ?3 AND placement_id = ?4",
                    vals![
                        input.cache_id,
                        input.generation,
                        input.store_hash,
                        input.placement_id,
                        reference
                    ],
                )
                .expecting(1),
            );
        }
        self.backend.checked_batch(&statements).await
    }

    /// Stages `missing` observations for catalogued objects not listed by one scan.
    ///
    /// Existing observations always win. The rows remain generation-scoped and
    /// invisible to readers until [`Self::publish_cache_inventory_topology`]
    /// atomically replaces the published placement state. The generation-wide
    /// immutable-key union is copied into this placement first, so a new object
    /// discovered on another replica or shard gets explicit `missing` evidence
    /// without becoming globally visible before publication.
    ///
    /// # Errors
    ///
    /// Returns an error when the placement scan is absent or complete, the
    /// generation is not building, or persistence fails.
    pub async fn stage_missing_cache_inventory_observations(
        &self,
        cache_id: i64,
        generation: i64,
        placement_id: i64,
        owner_token: &str,
        observed_at: i64,
    ) -> Result<()> {
        validate_stable_key(owner_token, "cache inventory owner token")?;
        if cache_id <= 0 || generation <= 0 || placement_id <= 0 {
            bail!("cache inventory missing-observation identity is invalid");
        }
        let statements = vec![
            Statement::new(
                "UPDATE cache_inventory_placement_scans
                 SET selected_at = selected_at
                 WHERE cache_id = ?1 AND generation = ?2 AND placement_id = ?3
                   AND completed_at IS NULL
                   AND EXISTS (SELECT 1 FROM cache_inventory_generations inventory
                     WHERE inventory.cache_id = ?1 AND inventory.generation = ?2
                       AND inventory.state = 'building' AND inventory.owner_token = ?4)",
                vals![cache_id, generation, placement_id, owner_token],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_inventory_staged_surface_objects
                   (cache_id, generation, placement_id, object_key,
                    partition_key, content_hash, size)
                 SELECT canonical.cache_id, canonical.generation, ?3,
                        canonical.object_key, canonical.partition_key,
                        canonical.content_hash, canonical.size
                 FROM cache_inventory_staged_surface_objects canonical
                 JOIN cache_inventory_generations inventory
                   ON inventory.cache_id = canonical.cache_id
                  AND inventory.generation = canonical.generation
                 WHERE canonical.cache_id = ?1 AND canonical.generation = ?2
                   AND inventory.state = 'building' AND inventory.owner_token = ?4
                   AND canonical.placement_id = (SELECT MIN(source.placement_id)
                     FROM cache_inventory_staged_surface_objects source
                     WHERE source.cache_id = canonical.cache_id
                       AND source.generation = canonical.generation
                       AND source.object_key = canonical.object_key)
                   AND NOT EXISTS (SELECT 1
                     FROM cache_inventory_staged_surface_objects conflict
                     WHERE conflict.cache_id = canonical.cache_id
                       AND conflict.generation = canonical.generation
                       AND conflict.object_key = canonical.object_key
                       AND (conflict.partition_key <> canonical.partition_key
                         OR conflict.content_hash <> canonical.content_hash
                         OR conflict.size <> canonical.size))
                 ON CONFLICT(cache_id, generation, placement_id, object_key) DO NOTHING",
                vals![cache_id, generation, placement_id, owner_token],
            )
            .unchecked(),
            Statement::new(
                "INSERT INTO cache_inventory_staged_surface_objects
                   (cache_id, generation, placement_id, object_key,
                    partition_key, content_hash, size)
                 SELECT object.cache_id, ?2, ?3, object.object_key,
                        object.partition_key, object.content_hash, object.size
                 FROM surface_objects object
                 JOIN cache_inventory_generations inventory
                   ON inventory.cache_id = ?1 AND inventory.generation = ?2
                 JOIN cache_inventory_placement_scans scan
                   ON scan.cache_id = inventory.cache_id
                  AND scan.generation = inventory.generation
                  AND scan.placement_id = ?3
                 WHERE object.cache_id = ?1 AND object.object_kind = 'immutable'
                   AND object.content_hash IS NOT NULL AND object.size IS NOT NULL
                   AND inventory.state = 'building' AND inventory.owner_token = ?4
                   AND scan.completed_at IS NULL
                 ON CONFLICT(cache_id, generation, placement_id, object_key) DO NOTHING",
                vals![cache_id, generation, placement_id, owner_token],
            )
            .unchecked(),
            Statement::new(
                "INSERT INTO cache_inventory_object_observations
                 (object_key, cache_id, generation, placement_id,
                  state, observed_hash, observed_size, etag, observed_at)
             SELECT staged.object_key, ?1, ?2, ?3, 'missing', NULL, NULL, NULL, ?4
             FROM cache_inventory_staged_surface_objects staged
             JOIN cache_inventory_generations inventory
               ON inventory.cache_id = ?1 AND inventory.generation = ?2
             JOIN cache_inventory_placement_scans scan
               ON scan.cache_id = inventory.cache_id
              AND scan.generation = inventory.generation
              AND scan.placement_id = ?3
             WHERE staged.cache_id = ?1 AND staged.generation = ?2
               AND staged.placement_id = ?3 AND inventory.state = 'building'
               AND inventory.owner_token = ?5
               AND scan.completed_at IS NULL
               AND NOT EXISTS (SELECT 1
                 FROM cache_inventory_object_observations observation
                 WHERE observation.cache_id = ?1
                   AND observation.generation = ?2
                   AND observation.placement_id = ?3
                   AND observation.object_key = staged.object_key)",
                vals![cache_id, generation, placement_id, observed_at, owner_token],
            )
            .unchecked(),
        ];
        self.backend.checked_batch(&statements).await
    }

    /// Discards normalized candidates whose source placement lacks exact bytes.
    ///
    /// The physical inventory still publishes missing/corrupt observations;
    /// only the derived browse graph candidate is removed.
    ///
    /// # Errors
    ///
    /// Returns an error for database failure.
    pub async fn discard_unservable_cache_inventory_candidates(
        &self,
        cache_id: i64,
        generation: i64,
        placement_id: i64,
        owner_token: &str,
    ) -> Result<()> {
        validate_stable_key(owner_token, "cache inventory owner token")?;
        self.backend
            .checked_batch(&[Statement::new(
                "DELETE FROM cache_inventory_narinfo_candidates
                 WHERE cache_id = ?1 AND generation = ?2 AND placement_id = ?3
                   AND EXISTS (SELECT 1 FROM cache_inventory_generations inventory
                     WHERE inventory.cache_id = ?1 AND inventory.generation = ?2
                       AND inventory.state = 'building' AND inventory.owner_token = ?4)
                   AND (NOT EXISTS (SELECT 1
                     FROM cache_inventory_object_observations observation
                     WHERE observation.cache_id = ?1
                       AND observation.generation = ?2
                       AND observation.placement_id = ?3
                       AND observation.object_key = narinfo_object_key
                       AND observation.state = 'present')
                     OR NOT EXISTS (SELECT 1
                       FROM cache_inventory_object_observations observation
                       WHERE observation.cache_id = ?1
                         AND observation.generation = ?2
                         AND observation.placement_id = ?3
                         AND observation.object_key = nar_object_key
                         AND observation.state = 'present'))",
                vals![cache_id, generation, placement_id, owner_token],
            )
            .unchecked()])
            .await
    }

    /// Returns candidate-vs-active graph counts without materializing either set.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing building generation, database failure, or
    /// malformed aggregate values.
    pub async fn cache_inventory_change_counts(
        &self,
        cache_id: i64,
        generation: i64,
        owner_token: &str,
    ) -> Result<(i64, i64, i64)> {
        validate_stable_key(owner_token, "cache inventory owner token")?;
        let rows = self
            .backend
            .query(
                "SELECT
                   (SELECT COUNT(*) FROM (
                      SELECT candidate.store_hash
                      FROM cache_inventory_narinfo_candidates candidate
                      WHERE candidate.cache_id = ?1 AND candidate.generation = ?2
                      GROUP BY candidate.store_hash) candidates
                    WHERE NOT EXISTS (SELECT 1 FROM cache_objects object
                      WHERE object.cache_id = ?1
                        AND object.store_hash = candidates.store_hash
                        AND object.lifecycle_state = 'active')),
                   (SELECT COUNT(*) FROM cache_objects object
                    WHERE object.cache_id = ?1 AND object.lifecycle_state = 'active'
                      AND NOT EXISTS (SELECT 1
                        FROM cache_inventory_narinfo_candidates candidate
                        WHERE candidate.cache_id = ?1 AND candidate.generation = ?2
                          AND candidate.store_hash = object.store_hash)),
                   (SELECT COUNT(*) FROM cache_objects object
                    WHERE object.cache_id = ?1 AND object.lifecycle_state = 'active'
                      AND EXISTS (SELECT 1
                        FROM cache_inventory_narinfo_candidates candidate
                        WHERE candidate.cache_id = ?1 AND candidate.generation = ?2
                          AND candidate.store_hash = object.store_hash))
                 FROM cache_inventory_generations inventory
                 WHERE inventory.cache_id = ?1 AND inventory.generation = ?2
                   AND inventory.state = 'building' AND inventory.owner_token = ?3",
                &vals![cache_id, generation, owner_token],
            )
            .await?;
        let row = rows
            .first()
            .context("cache inventory generation is not building")?;
        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
    }

    /// Publishes one complete cache-wide inventory and advances the GC epoch
    /// only when the observed graph, physical presence, write-ticket coverage,
    /// or placement scan set changed.
    ///
    /// Every placement selected when the generation began must complete its
    /// own manifest. Placement manifests may differ for sharded caches; the
    /// supplied digest identifies the deterministic cache-wide aggregate.
    /// Superseded published `cache_inventory_*` staging rows (generations
    /// `< generation` with `state = 'published'`) are pruned in foreign-key
    /// order while preserving any generation row still pinned by live foreign
    /// keys.
    ///
    /// # Errors
    ///
    /// Returns an error for incomplete placement coverage, a stale epoch,
    /// terminal generation, or database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn publish_cache_inventory_topology(
        &self,
        cache_id: i64,
        generation: i64,
        owner_token: &str,
        content_digest: &str,
        expected_epoch: i64,
        mutation_id: &str,
        published_at: i64,
    ) -> Result<()> {
        validate_stable_key(owner_token, "cache inventory owner token")?;
        validate_stable_key(mutation_id, "cache inventory mutation id")?;
        if generation <= 0 || expected_epoch < 0 || content_digest.is_empty() {
            bail!("cache inventory generation, epoch, or digest is invalid");
        }
        let state = self
            .cache_gc_topology_state(cache_id)
            .await?
            .context("cache GC topology is not initialized")?;
        let gen_attempt = self
            .instance_config_get(&cache_inventory_gen_attempt_config_key(
                cache_id, generation,
            ))
            .await?;
        let updated_orphans_json = self
            .compute_published_cache_orphan_archives_json(cache_id, generation, published_at)
            .await?;
        let has_changes = self
            .cache_inventory_publication_has_changes(
                cache_id,
                generation,
                owner_token,
                state.inventory_generation,
                gen_attempt.as_deref(),
            )
            .await?;
        let inv_created_at_expr = "(SELECT created_at FROM cache_inventory_generations \
            WHERE cache_id = ?1 AND generation = ?2)";
        let after_begin_p6 = ticket_after_inventory_begin_sql("ticket", "?6", inv_created_at_expr);
        let after_begin_p3 = ticket_after_inventory_begin_sql("ticket", "?3", inv_created_at_expr);
        let covered_p3 = ticket_covered_by_inventory_sql(
            "cache_write_tickets",
            "?3",
            "(SELECT created_at FROM cache_inventory_generations \
             WHERE cache_id = ?1 AND generation = ?2 AND state = 'published')",
        );
        let covered_staged_p4 =
            ticket_covered_by_inventory_sql("ticket", "?4", inv_created_at_expr);
        let covered_noop_p5 = ticket_covered_by_inventory_sql(
            "ticket",
            "?5",
            "(SELECT created_at FROM cache_inventory_generations \
             WHERE cache_id = ?1 AND generation = ?3 AND state = 'published')",
        );

        let mut statements = Vec::new();
        if has_changes {
            // Discharge quota for open leak records whose placement locations
            // were observed empty by this complete scan (and had no active or
            // post-scan write ticket on the key). Ordered first per `hubRank`.
            statements.push(
                Statement::new(
                    format!(
                        "UPDATE org_usage
                     SET used_bytes = CASE
                           WHEN used_bytes > COALESCE((
                             SELECT SUM(COALESCE(charge.charged_bytes, leak.leaked_bytes))
                             FROM cache_gc_leaks leak
                             LEFT JOIN cache_location_quota_charges charge
                               ON charge.cache_id = leak.cache_id
                              AND charge.placement_id = leak.placement_id
                              AND charge.object_key = leak.object_key
                             WHERE leak.cache_id = ?1
                               AND leak.placement_id IN (
                                 SELECT scan.placement_id
                                 FROM cache_inventory_placement_scans scan
                                 WHERE scan.cache_id = ?1 AND scan.generation = ?2
                               )
                               AND NOT EXISTS (
                                 SELECT 1 FROM cache_write_tickets ticket
                                 WHERE ticket.cache_id = ?1
                                   AND ticket.object_key = leak.object_key
                                   AND (ticket.active_cache_slot = 1
                                     OR (ticket.state = 'completed'
                                       AND ticket.covered_inventory_generation IS NULL
                                       AND {after_begin_p6}))
                               )
                               AND NOT EXISTS (
                                 SELECT 1 FROM cache_inventory_object_observations obs
                                 WHERE obs.cache_id = ?1 AND obs.generation = ?2
                                   AND obs.placement_id = leak.placement_id
                                   AND obs.object_key = leak.object_key
                                   AND obs.state = 'present'
                               )
                           ), 0)
                           THEN used_bytes - COALESCE((
                             SELECT SUM(COALESCE(charge.charged_bytes, leak.leaked_bytes))
                             FROM cache_gc_leaks leak
                             LEFT JOIN cache_location_quota_charges charge
                               ON charge.cache_id = leak.cache_id
                              AND charge.placement_id = leak.placement_id
                              AND charge.object_key = leak.object_key
                             WHERE leak.cache_id = ?1
                               AND leak.placement_id IN (
                                 SELECT scan.placement_id
                                 FROM cache_inventory_placement_scans scan
                                 WHERE scan.cache_id = ?1 AND scan.generation = ?2
                               )
                               AND NOT EXISTS (
                                 SELECT 1 FROM cache_write_tickets ticket
                                 WHERE ticket.cache_id = ?1
                                   AND ticket.object_key = leak.object_key
                                   AND (ticket.active_cache_slot = 1
                                     OR (ticket.state = 'completed'
                                       AND ticket.covered_inventory_generation IS NULL
                                       AND {after_begin_p6}))
                               )
                               AND NOT EXISTS (
                                 SELECT 1 FROM cache_inventory_object_observations obs
                                 WHERE obs.cache_id = ?1 AND obs.generation = ?2
                                   AND obs.placement_id = leak.placement_id
                                   AND obs.object_key = leak.object_key
                                   AND obs.state = 'present'
                               )
                           ), 0)
                           ELSE 0
                         END,
                         updated_at = ?4
                     WHERE org_id = (SELECT org_id FROM binary_caches WHERE id = ?1)
                       AND EXISTS (
                         SELECT 1 FROM cache_inventory_generations inv
                         WHERE inv.cache_id = ?1 AND inv.generation = ?2
                           AND inv.state = 'building' AND inv.owner_token = ?5
                           AND inv.lease_expires_at > ?4
                       )
                       AND EXISTS (
                         SELECT 1 FROM cache_gc_leaks leak
                         WHERE leak.cache_id = ?1
                           AND leak.placement_id IN (
                             SELECT scan.placement_id
                             FROM cache_inventory_placement_scans scan
                             WHERE scan.cache_id = ?1 AND scan.generation = ?2
                           )
                           AND NOT EXISTS (
                             SELECT 1 FROM cache_write_tickets ticket
                             WHERE ticket.cache_id = ?1
                               AND ticket.object_key = leak.object_key
                               AND (ticket.active_cache_slot = 1
                                 OR (ticket.state = 'completed'
                                   AND ticket.covered_inventory_generation IS NULL
                                   AND {after_begin_p6}))
                           )
                           AND NOT EXISTS (
                             SELECT 1 FROM cache_inventory_object_observations obs
                             WHERE obs.cache_id = ?1 AND obs.generation = ?2
                               AND obs.placement_id = leak.placement_id
                               AND obs.object_key = leak.object_key
                               AND obs.state = 'present'
                           )
                       )"
                    ),
                    vals![
                        cache_id,
                        generation,
                        content_digest,
                        published_at,
                        owner_token,
                        gen_attempt.as_deref()
                    ],
                )
                .unchecked(),
            );
        }
        statements.push(
            Statement::new(
                "UPDATE cache_inventory_generations
                 SET state = 'published', content_digest = ?3, published_at = ?4
                 WHERE cache_id = ?1 AND generation = ?2 AND state = 'building'
                   AND owner_token = ?5
                   AND lease_expires_at > ?4
                   AND NOT EXISTS (SELECT 1 FROM object_deletion_jobs job
                     WHERE job.cache_id = ?1
                       AND (job.active_slot = 1
                         OR job.created_at >= cache_inventory_generations.created_at
                         OR (job.finished_at IS NOT NULL
                           AND job.finished_at >= cache_inventory_generations.created_at)))
                   AND NOT EXISTS (SELECT 1 FROM object_deletion_attempt_receipts receipt
                     WHERE receipt.cache_id = ?1
                       AND (receipt.state IN ('requested', 'responded')
                         OR (receipt.settled_at IS NULL
                           AND receipt.settlement_expires_at IS NOT NULL
                           AND receipt.settlement_expires_at > cache_inventory_generations.created_at)
                         OR receipt.requested_at >= cache_inventory_generations.created_at
                         OR (receipt.finalized_at IS NOT NULL
                           AND receipt.finalized_at >= cache_inventory_generations.created_at)))
                   AND NOT EXISTS (SELECT 1 FROM cache_gc_plans plan
                     WHERE plan.cache_id = ?1
                       AND plan.applied_at IS NOT NULL
                       AND plan.applied_at >= cache_inventory_generations.created_at)
                   AND EXISTS (SELECT 1 FROM cache_inventory_placement_scans scan
                     WHERE scan.cache_id = ?1 AND scan.generation = ?2)
                   AND NOT EXISTS (SELECT 1 FROM cache_inventory_placement_scans scan
                     WHERE scan.cache_id = ?1 AND scan.generation = ?2
                       AND scan.completed_at IS NULL)
                   AND NOT EXISTS (
                     SELECT 1
                     FROM cache_inventory_narinfo_candidates candidate
                     JOIN cache_inventory_narinfo_candidates other
                       ON other.cache_id = candidate.cache_id
                      AND other.generation = candidate.generation
                      AND other.store_hash = candidate.store_hash
                     AND other.identity_digest <> candidate.identity_digest
                     WHERE candidate.cache_id = ?1 AND candidate.generation = ?2)
                   AND NOT EXISTS (
                     SELECT 1
                     FROM cache_inventory_staged_surface_objects staged
                     JOIN cache_inventory_staged_surface_objects other
                       ON other.cache_id = staged.cache_id
                      AND other.generation = staged.generation
                      AND other.object_key = staged.object_key
                      AND other.placement_id <> staged.placement_id
                     WHERE staged.cache_id = ?1 AND staged.generation = ?2
                       AND (other.content_hash <> staged.content_hash
                         OR other.size <> staged.size
                         OR other.partition_key <> staged.partition_key))
                   AND NOT EXISTS (
                     SELECT 1
                     FROM cache_inventory_staged_surface_objects staged
                     JOIN surface_objects object
                       ON object.cache_id = staged.cache_id
                      AND object.object_key = staged.object_key
                     WHERE staged.cache_id = ?1 AND staged.generation = ?2
                       AND (object.object_kind <> 'immutable'
                         OR object.content_hash <> staged.content_hash
                         OR object.size <> staged.size
                         OR object.partition_key <> staged.partition_key))
                   AND NOT EXISTS (
                     SELECT 1 FROM cache_inventory_narinfo_candidates candidate
                     WHERE candidate.cache_id = ?1 AND candidate.generation = ?2
                       AND (NOT EXISTS (SELECT 1
                         FROM cache_inventory_object_observations observation
                         WHERE observation.cache_id = candidate.cache_id
                           AND observation.generation = candidate.generation
                           AND observation.placement_id = candidate.placement_id
                           AND observation.object_key = candidate.narinfo_object_key
                           AND observation.state = 'present')
                         OR NOT EXISTS (SELECT 1
                           FROM cache_inventory_object_observations observation
                           WHERE observation.cache_id = candidate.cache_id
                             AND observation.generation = candidate.generation
                             AND observation.placement_id = candidate.placement_id
                             AND observation.object_key = candidate.nar_object_key
                             AND observation.state = 'present')))
                   AND NOT EXISTS (
                     SELECT 1
                     FROM cache_inventory_narinfo_candidates candidate
                     JOIN cache_objects object
                       ON object.cache_id = candidate.cache_id
                      AND object.store_hash = candidate.store_hash
                     WHERE candidate.cache_id = ?1 AND candidate.generation = ?2
                       AND candidate.placement_id = (SELECT MIN(canonical.placement_id)
                         FROM cache_inventory_narinfo_candidates canonical
                         WHERE canonical.cache_id = candidate.cache_id
                           AND canonical.generation = candidate.generation
                           AND canonical.store_hash = candidate.store_hash)
                       AND (object.store_name <> candidate.store_name
                         OR NOT EXISTS (SELECT 1 FROM surface_objects narinfo
                           WHERE narinfo.id = object.narinfo_surface_object_id
                             AND narinfo.cache_id = object.cache_id
                             AND narinfo.object_key = candidate.narinfo_object_key)
                         OR NOT EXISTS (SELECT 1 FROM surface_objects nar
                           WHERE nar.id = object.nar_surface_object_id
                             AND nar.cache_id = object.cache_id
                             AND nar.object_key = candidate.nar_object_key)
                         OR object.nar_hash <> candidate.nar_hash
                         OR object.nar_size <> candidate.nar_size
                         OR object.file_hash <> candidate.file_hash
                         OR object.file_size <> candidate.file_size
                         OR object.compression <> candidate.compression
                         OR COALESCE(object.deriver, '') <> COALESCE(candidate.deriver, '')
                         OR COALESCE(object.signature, '') <> COALESCE(candidate.signature, '')
                         OR COALESCE(object.content_address, '') <> COALESCE(candidate.content_address, '')
                         OR object.reference_count <> (SELECT COUNT(*)
                           FROM cache_inventory_candidate_references reference
                           WHERE reference.cache_id = candidate.cache_id
                             AND reference.generation = candidate.generation
                             AND reference.store_hash = candidate.store_hash
                             AND reference.placement_id = candidate.placement_id)
                         OR EXISTS (SELECT 1 FROM cache_object_references edge
                           WHERE edge.cache_id = object.cache_id
                             AND edge.cache_object_id = object.id
                             AND NOT EXISTS (SELECT 1
                               FROM cache_inventory_candidate_references reference
                               WHERE reference.cache_id = candidate.cache_id
                                 AND reference.generation = candidate.generation
                                 AND reference.store_hash = candidate.store_hash
                                 AND reference.placement_id = candidate.placement_id
                                 AND reference.referenced_store_hash = edge.referenced_store_hash))
                         OR EXISTS (SELECT 1
                           FROM cache_inventory_candidate_references reference
                           WHERE reference.cache_id = candidate.cache_id
                             AND reference.generation = candidate.generation
                             AND reference.store_hash = candidate.store_hash
                             AND reference.placement_id = candidate.placement_id
                             AND NOT EXISTS (SELECT 1 FROM cache_object_references edge
                               WHERE edge.cache_id = object.cache_id
                                 AND edge.cache_object_id = object.id
                                 AND edge.referenced_store_hash = reference.referenced_store_hash))))
                   AND NOT EXISTS (SELECT 1 FROM cache_inventory_placement_scans scan
                     LEFT JOIN surface_placements placement
                       ON placement.id = scan.placement_id
                      AND placement.cache_id = scan.cache_id
                     LEFT JOIN bindings binding
                       ON binding.id = placement.binding_id
                     WHERE scan.cache_id = ?1 AND scan.generation = ?2
                       AND (placement.id IS NULL OR placement.desired_state = 'offline'
                         OR placement.resource_version <> scan.placement_resource_version
                         OR placement.binding_id <> scan.binding_id
                         OR binding.resource_version <> scan.binding_resource_version))
                   AND NOT EXISTS (SELECT 1 FROM surface_placements placement
                     WHERE placement.cache_id = ?1
                       AND placement.desired_state <> 'offline'
                       AND NOT EXISTS (SELECT 1
                         FROM cache_inventory_placement_scans scan
                         WHERE scan.cache_id = ?1 AND scan.generation = ?2
                           AND scan.placement_id = placement.id))",
            vals![cache_id, generation, content_digest, published_at, owner_token],
        )
        .expecting(1),
        );

        if has_changes {
            statements.extend([
                Statement::new(
                    format!(
                        "INSERT INTO surface_objects
                       (cache_id, object_key, object_kind, partition_key,
                        content_hash, size, lifecycle_state, created_at, updated_at)
                     SELECT staged.cache_id, staged.object_key, 'immutable',
                            staged.partition_key, staged.content_hash, staged.size,
                            'active', ?3, ?3
                     FROM cache_inventory_staged_surface_objects staged
                     WHERE staged.cache_id = ?1 AND staged.generation = ?2
                       AND staged.placement_id = (SELECT MIN(canonical.placement_id)
                         FROM cache_inventory_staged_surface_objects canonical
                         WHERE canonical.cache_id = staged.cache_id
                           AND canonical.generation = staged.generation
                           AND canonical.object_key = staged.object_key)
                       AND (
                         EXISTS (SELECT 1 FROM cache_inventory_object_observations obs
                           WHERE obs.cache_id = staged.cache_id
                             AND obs.generation = staged.generation
                             AND obs.object_key = staged.object_key
                             AND obs.state = 'present')
                         OR EXISTS (SELECT 1 FROM cache_write_tickets ticket
                           WHERE ticket.cache_id = staged.cache_id
                             AND ticket.object_key = staged.object_key
                             AND ticket.state = 'completed'
                             AND ticket.covered_inventory_generation IS NULL
                             AND {covered_staged_p4})
                       )
                       AND NOT EXISTS (SELECT 1 FROM surface_objects object
                         WHERE object.cache_id = staged.cache_id
                           AND object.object_key = staged.object_key)"
                    ),
                    vals![cache_id, generation, published_at, gen_attempt.as_deref()],
                )
                .unchecked(),
                Statement::new(
                    "INSERT INTO cache_nar_objects
                       (cache_id, nar_surface_object_id, nar_hash, nar_size,
                        file_hash, file_size, compression, resource_version)
                     SELECT candidate.cache_id, nar.id,
                            candidate.nar_hash, candidate.nar_size,
                            candidate.file_hash, candidate.file_size,
                            candidate.compression, 1
                     FROM cache_inventory_narinfo_candidates candidate
                     JOIN surface_objects nar
                       ON nar.cache_id = candidate.cache_id
                      AND nar.object_key = candidate.nar_object_key
                     WHERE candidate.cache_id = ?1 AND candidate.generation = ?2
                       AND candidate.placement_id = (SELECT MIN(canonical.placement_id)
                         FROM cache_inventory_narinfo_candidates canonical
                         WHERE canonical.cache_id = candidate.cache_id
                           AND canonical.generation = candidate.generation
                           AND canonical.store_hash = candidate.store_hash)
                     ON CONFLICT(cache_id, nar_surface_object_id) DO NOTHING",
                    vals![cache_id, generation],
                )
                .unchecked(),
                Statement::new(
                    "UPDATE surface_objects
                     SET lifecycle_state = 'active', tombstoned_at = NULL,
                         updated_at = ?3, resource_version = resource_version + 1
                     WHERE cache_id = ?1 AND lifecycle_state = 'tombstoned'
                       AND (tombstoned_at IS NULL OR tombstoned_at < (
                         SELECT created_at FROM cache_inventory_generations
                         WHERE cache_id = ?1 AND generation = ?2))
                       AND NOT EXISTS (SELECT 1 FROM object_deletion_jobs job
                         WHERE job.cache_id = ?1
                           AND job.surface_object_id = surface_objects.id
                           AND (job.active_slot = 1
                             OR job.created_at >= (SELECT created_at
                               FROM cache_inventory_generations
                               WHERE cache_id = ?1 AND generation = ?2)
                             OR (job.finished_at IS NOT NULL
                               AND job.finished_at >= (SELECT created_at
                                 FROM cache_inventory_generations
                                 WHERE cache_id = ?1 AND generation = ?2))))
                       AND object_key IN (
                         SELECT narinfo_object_key
                         FROM cache_inventory_narinfo_candidates
                         WHERE cache_id = ?1 AND generation = ?2
                         UNION
                         SELECT nar_object_key
                         FROM cache_inventory_narinfo_candidates
                         WHERE cache_id = ?1 AND generation = ?2)",
                    vals![cache_id, generation, published_at],
                )
                .unchecked(),
                Statement::new(
                    "UPDATE cache_objects
                     SET lifecycle_state = 'active', tombstoned_at = NULL,
                         unreferenced_since = NULL,
                         published_at = ?3,
                         resource_version = resource_version + 1
                     WHERE cache_id = ?1 AND lifecycle_state = 'tombstoned'
                       AND (tombstoned_at IS NULL OR tombstoned_at < (
                         SELECT created_at FROM cache_inventory_generations
                         WHERE cache_id = ?1 AND generation = ?2))
                       AND NOT EXISTS (SELECT 1 FROM object_deletion_jobs job
                         WHERE job.cache_id = ?1
                           AND (job.surface_object_id = cache_objects.narinfo_surface_object_id
                             OR job.surface_object_id = cache_objects.nar_surface_object_id)
                           AND (job.active_slot = 1
                             OR job.created_at >= (SELECT created_at
                               FROM cache_inventory_generations
                               WHERE cache_id = ?1 AND generation = ?2)
                             OR (job.finished_at IS NOT NULL
                               AND job.finished_at >= (SELECT created_at
                                 FROM cache_inventory_generations
                                 WHERE cache_id = ?1 AND generation = ?2))))
                       AND EXISTS (SELECT 1
                         FROM cache_inventory_narinfo_candidates candidate
                         WHERE candidate.cache_id = ?1 AND candidate.generation = ?2
                           AND candidate.store_hash = cache_objects.store_hash
                           AND candidate.placement_id = (SELECT MIN(canonical.placement_id)
                             FROM cache_inventory_narinfo_candidates canonical
                             WHERE canonical.cache_id = candidate.cache_id
                               AND canonical.generation = candidate.generation
                               AND canonical.store_hash = candidate.store_hash))",
                    vals![cache_id, generation, published_at],
                )
                .unchecked(),
                Statement::new(
                    "INSERT INTO cache_objects
                       (id, cache_id, store_hash, store_name,
                        narinfo_surface_object_id, nar_surface_object_id,
                        nar_hash, nar_size, file_hash, file_size, compression,
                        deriver, signature, content_address, reference_count,
                        lifecycle_state, published_at, resource_version)
                     SELECT narinfo.id, candidate.cache_id,
                            candidate.store_hash, candidate.store_name,
                            narinfo.id, nar.id,
                            candidate.nar_hash, candidate.nar_size,
                            candidate.file_hash, candidate.file_size, candidate.compression,
                            candidate.deriver, candidate.signature, candidate.content_address,
                            (SELECT COUNT(*) FROM cache_inventory_candidate_references reference
                             WHERE reference.cache_id = candidate.cache_id
                               AND reference.generation = candidate.generation
                               AND reference.store_hash = candidate.store_hash
                               AND reference.placement_id = candidate.placement_id),
                            'active', candidate.published_at, 1
                     FROM cache_inventory_narinfo_candidates candidate
                     JOIN surface_objects narinfo
                       ON narinfo.cache_id = candidate.cache_id
                      AND narinfo.object_key = candidate.narinfo_object_key
                     JOIN surface_objects nar
                       ON nar.cache_id = candidate.cache_id
                      AND nar.object_key = candidate.nar_object_key
                     WHERE candidate.cache_id = ?1 AND candidate.generation = ?2
                       AND candidate.placement_id = (SELECT MIN(canonical.placement_id)
                         FROM cache_inventory_narinfo_candidates canonical
                         WHERE canonical.cache_id = candidate.cache_id
                           AND canonical.generation = candidate.generation
                           AND canonical.store_hash = candidate.store_hash)
                       AND NOT EXISTS (SELECT 1 FROM cache_objects object
                         WHERE object.cache_id = candidate.cache_id
                           AND object.store_hash = candidate.store_hash)",
                    vals![cache_id, generation],
                )
                .unchecked(),
                Statement::new(
                    "INSERT INTO cache_object_references
                       (cache_id, cache_object_id, referenced_store_hash,
                        referenced_cache_object_id)
                     SELECT reference.cache_id, object.id,
                            reference.referenced_store_hash, target.id
                     FROM cache_inventory_candidate_references reference
                     JOIN cache_inventory_narinfo_candidates candidate
                       ON candidate.cache_id = reference.cache_id
                      AND candidate.generation = reference.generation
                      AND candidate.store_hash = reference.store_hash
                      AND candidate.placement_id = reference.placement_id
                     JOIN cache_objects object
                       ON object.cache_id = reference.cache_id
                      AND object.store_hash = reference.store_hash
                     LEFT JOIN cache_objects target
                       ON target.cache_id = reference.cache_id
                      AND target.store_hash = reference.referenced_store_hash
                      AND target.lifecycle_state = 'active'
                     WHERE reference.cache_id = ?1 AND reference.generation = ?2
                       AND reference.placement_id = (SELECT MIN(canonical.placement_id)
                         FROM cache_inventory_narinfo_candidates canonical
                         WHERE canonical.cache_id = reference.cache_id
                           AND canonical.generation = reference.generation
                           AND canonical.store_hash = reference.store_hash)
                     ON CONFLICT(cache_id, cache_object_id, referenced_store_hash) DO NOTHING",
                    vals![cache_id, generation],
                )
                .unchecked(),
                Statement::new(
                    "UPDATE cache_object_references
                     SET referenced_cache_object_id = (SELECT target.id
                       FROM cache_objects target
                       WHERE target.cache_id = cache_object_references.cache_id
                         AND target.store_hash = cache_object_references.referenced_store_hash
                         AND target.lifecycle_state = 'active')
                     WHERE cache_id = ?1 AND referenced_cache_object_id IS NULL
                       AND EXISTS (SELECT 1 FROM cache_objects target
                         WHERE target.cache_id = cache_object_references.cache_id
                           AND target.store_hash = cache_object_references.referenced_store_hash
                           AND target.lifecycle_state = 'active')",
                    vals![cache_id],
                )
                .unchecked(),
                Statement::new(
                    "DELETE FROM object_placements
                     WHERE cache_id = ?1
                       AND placement_id IN (SELECT placement_id
                         FROM cache_inventory_placement_scans
                         WHERE cache_id = ?1 AND generation = ?2)
                       AND NOT (state IN ('deleting', 'missing')
                         AND observed_at >= (SELECT created_at
                           FROM cache_inventory_generations
                           WHERE cache_id = ?1 AND generation = ?2))
                       AND NOT EXISTS (SELECT 1 FROM surface_objects surface
                         WHERE surface.id = object_placements.surface_object_id
                           AND surface.cache_id = object_placements.cache_id
                           AND surface.lifecycle_state = 'tombstoned'
                           AND surface.tombstoned_at IS NOT NULL
                           AND surface.tombstoned_at >= (SELECT created_at
                             FROM cache_inventory_generations
                             WHERE cache_id = ?1 AND generation = ?2))",
                    vals![cache_id, generation],
                )
                .unchecked(),
                Statement::new(
                    "INSERT INTO object_placements
                     (surface_object_id, cache_id, registry_id, placement_id,
                      state, observed_hash, observed_size, etag,
                      observed_inventory_generation, observed_at,
                      catalog_object_resource_version, provider_version)
                     SELECT object.id, observation.cache_id,
                            NULL, observation.placement_id, observation.state,
                            observation.observed_hash, observation.observed_size,
                            observation.etag, observation.generation,
                            observation.observed_at, object.resource_version, observation.provider_version
                     FROM cache_inventory_object_observations observation
                     JOIN surface_objects object
                       ON object.cache_id = observation.cache_id
                      AND object.object_key = observation.object_key
                     WHERE observation.cache_id = ?1
                       AND observation.generation = ?2
                       AND NOT EXISTS (SELECT 1 FROM object_placements preserved
                         WHERE preserved.surface_object_id = object.id
                           AND preserved.placement_id = observation.placement_id)",
                    vals![cache_id, generation],
                )
                .unchecked(),
                Statement::new(
                    format!(
                        "UPDATE cache_write_tickets
                     SET covered_inventory_generation = ?2,
                         resource_version = resource_version + 1
                     WHERE cache_id = ?1 AND state = 'completed'
                       AND covered_inventory_generation IS NULL
                       AND {covered_p3}"
                    ),
                    vals![cache_id, generation, gen_attempt.as_deref()],
                )
                .unchecked(),
                Statement::new(
                    format!(
                        "DELETE FROM cache_location_quota_charges
                     WHERE cache_id = ?1
                       AND placement_id IN (
                         SELECT scan.placement_id
                         FROM cache_inventory_placement_scans scan
                         WHERE scan.cache_id = ?1 AND scan.generation = ?2
                       )
                       AND EXISTS (
                         SELECT 1 FROM cache_gc_leaks leak
                         WHERE leak.cache_id = cache_location_quota_charges.cache_id
                           AND leak.placement_id = cache_location_quota_charges.placement_id
                           AND leak.object_key = cache_location_quota_charges.object_key
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_write_tickets ticket
                         WHERE ticket.cache_id = ?1
                           AND ticket.object_key = cache_location_quota_charges.object_key
                           AND (ticket.active_cache_slot = 1
                             OR (ticket.state = 'completed'
                               AND ticket.covered_inventory_generation IS NULL
                               AND {after_begin_p3}))
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_inventory_object_observations obs
                         WHERE obs.cache_id = ?1 AND obs.generation = ?2
                           AND obs.placement_id = cache_location_quota_charges.placement_id
                           AND obs.object_key = cache_location_quota_charges.object_key
                           AND obs.state = 'present'
                       )"
                    ),
                    vals![cache_id, generation, gen_attempt.as_deref()],
                )
                .unchecked(),
                Statement::new(
                    format!(
                        "DELETE FROM cache_gc_leaks
                     WHERE cache_id = ?1
                       AND placement_id IN (
                         SELECT scan.placement_id
                         FROM cache_inventory_placement_scans scan
                         WHERE scan.cache_id = ?1 AND scan.generation = ?2
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_write_tickets ticket
                         WHERE ticket.cache_id = ?1
                           AND ticket.object_key = cache_gc_leaks.object_key
                           AND (ticket.active_cache_slot = 1
                             OR (ticket.state = 'completed'
                               AND ticket.covered_inventory_generation IS NULL
                               AND {after_begin_p3}))
                       )"
                    ),
                    vals![cache_id, generation, gen_attempt.as_deref()],
                )
                .unchecked(),
                epoch_update_statement(
                    cache_id,
                    expected_epoch,
                    mutation_id,
                    &format!(
                        "inventory_generation = {generation}, object_graph_generation = object_graph_generation + 1"
                    ),
                ),
                epoch_assertion_statement(
                    mutation_id,
                    cache_id,
                    expected_epoch,
                    "inventory",
                    published_at,
                    &format!(
                        "EXISTS (SELECT 1 FROM cache_inventory_generations WHERE cache_id = {} AND generation = {} AND state = 'published')",
                        cache_id, generation
                    ),
                ),
            ]);
        } else {
            // Nothing in the logical graph, physical presence, placement scans,
            // or write-ticket coverage changed. Advance the inventory pointer
            // and observation freshness without bumping `epoch`,
            // `object_graph_generation`, or `resource_version` so reviewed GC
            // plans remain valid across scheduled no-op rescans.
            statements.extend([
                Statement::new(
                    "UPDATE object_placements
                     SET observed_inventory_generation = ?2, observed_at = ?3
                     WHERE cache_id = ?1
                       AND state NOT IN ('deleting', 'missing')
                       AND placement_id IN (SELECT placement_id
                         FROM cache_inventory_placement_scans
                         WHERE cache_id = ?1 AND generation = ?2)",
                    vals![cache_id, generation, published_at],
                )
                .unchecked(),
                Statement::new(
                    format!(
                        "UPDATE cache_gc_state
                     SET inventory_generation = ?3
                     WHERE cache_id = ?1 AND epoch = ?2
                       AND inventory_generation = ?4
                       AND NOT EXISTS (SELECT 1 FROM cache_write_tickets ticket
                         WHERE ticket.cache_id = ?1 AND ticket.state = 'completed'
                           AND ticket.covered_inventory_generation IS NULL
                           AND {covered_noop_p5})"
                    ),
                    vals![
                        cache_id,
                        expected_epoch,
                        generation,
                        state.inventory_generation,
                        gen_attempt.as_deref()
                    ],
                )
                .expecting(1),
            ]);
        }

        // CACHE-25: persist the updated orphan-archive ledger atomically with
        // inventory publication so first-seen timestamps survive across scans
        // and adopted or vanished archives are removed immediately.
        statements.push(
            Statement::new(
                "INSERT INTO instance_config (config_key, value) VALUES (?1, ?2)
                 ON CONFLICT(config_key) DO UPDATE SET value = excluded.value",
                vals![
                    cache_orphan_archives_config_key(cache_id),
                    updated_orphans_json
                ],
            )
            .unchecked(),
        );

        statements.extend(prune_superseded_cache_inventory_statements(
            cache_id, generation,
        ));
        self.backend.checked_batch(&statements).await
    }

    /// Returns all currently tracked orphan archives (`nar/...` objects observed
    /// on placements with no naming `.narinfo` in `cache_objects`) for `cache_id`
    /// (`CACHE-25`).
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted JSON.
    pub async fn cache_orphan_archives(
        &self,
        cache_id: i64,
    ) -> Result<Vec<CacheOrphanArchiveRecord>> {
        let key = cache_orphan_archives_config_key(cache_id);
        let Some(raw) = self.instance_config_get(&key).await? else {
            return Ok(Vec::new());
        };
        let records: Vec<CacheOrphanArchiveRecord> =
            serde_json::from_str(&raw).context("decoding cache orphan archive ledger")?;
        Ok(records)
    }

    /// Returns tracked orphan archives past their orphan grace period that have
    /// no active `.narinfo` sharer, no active or uncovered write ticket, and no
    /// active deletion job (`CACHE-25`).
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted JSON.
    pub async fn list_eligible_cache_orphan_archives(
        &self,
        cache_id: i64,
        now: i64,
        grace_secs: Option<i64>,
    ) -> Result<Vec<CacheOrphanArchiveRecord>> {
        let effective_grace = grace_secs.unwrap_or(CACHE_ORPHAN_ARCHIVE_GRACE_SECS).max(0);
        let orphans = self.cache_orphan_archives(cache_id).await?;
        let mut eligible = Vec::new();
        for orphan in orphans {
            if orphan.first_seen_at.saturating_add(effective_grace) > now {
                continue;
            }
            let blocked = self
                .backend
                .query_opt(
                    "SELECT 1 FROM binary_caches cache
                     WHERE cache.id = ?1
                       AND (
                         EXISTS (
                           SELECT 1 FROM cache_objects obj
                           JOIN surface_objects nar
                             ON nar.id = obj.nar_surface_object_id
                            AND nar.cache_id = obj.cache_id
                           WHERE obj.cache_id = ?1
                             AND obj.lifecycle_state = 'active'
                             AND nar.object_key = ?3
                         )
                         OR EXISTS (
                           SELECT 1 FROM cache_write_tickets ticket
                           WHERE ticket.cache_id = ?1
                             AND ticket.object_key = ?3
                             AND (ticket.active_cache_slot = 1
                               OR (ticket.state = 'completed'
                                 AND ticket.covered_inventory_generation IS NULL))
                         )
                         OR EXISTS (
                           SELECT 1 FROM object_deletion_jobs job
                           JOIN surface_objects obj
                             ON obj.id = job.surface_object_id
                            AND obj.cache_id = job.cache_id
                           WHERE job.cache_id = ?1
                             AND job.placement_id = ?2
                             AND job.active_slot = 1
                             AND obj.object_key = ?3
                         )
                       )",
                    &vals![cache_id, orphan.placement_id, orphan.object_key.as_str()],
                )
                .await?
                .is_some();
            if !blocked {
                eligible.push(orphan);
            }
        }
        Ok(eligible)
    }

    /// Computes the next serialized orphan-archive ledger for `cache_id` from
    /// the building inventory generation (`CACHE-25`).
    async fn compute_published_cache_orphan_archives_json(
        &self,
        cache_id: i64,
        generation: i64,
        published_at: i64,
    ) -> Result<String> {
        let scanned_rows = self
            .backend
            .query(
                "SELECT placement_id FROM cache_inventory_placement_scans
                 WHERE cache_id = ?1 AND generation = ?2",
                &vals![cache_id, generation],
            )
            .await?;
        let mut scanned_placements = BTreeSet::new();
        for row in scanned_rows {
            scanned_placements.insert(row.get::<i64>(0)?);
        }

        let existing = self.cache_orphan_archives(cache_id).await?;
        let mut prior_by_key: BTreeMap<(i64, String), CacheOrphanArchiveRecord> = existing
            .into_iter()
            .map(|record| ((record.placement_id, record.object_key.clone()), record))
            .collect();

        // Collect all observed `nar/...` keys across the scanned placements
        // (from listed objects and present observations) that are named by
        // neither a staged candidate narinfo nor an active `cache_objects` row.
        let orphan_rows = self
            .backend
            .query(
                "SELECT observed.placement_id, observed.object_key,
                        observed.observed_sha256, observed.observed_size,
                        observed.etag, observed.provider_version
                 FROM (
                   SELECT listed.placement_id, listed.object_key,
                          listed.observed_sha256, listed.observed_size,
                          listed.etag, listed.provider_version
                   FROM cache_inventory_listed_objects listed
                   WHERE listed.cache_id = ?1 AND listed.generation = ?2
                     AND listed.object_key LIKE 'nar/%'
                   UNION
                   SELECT obs.placement_id, obs.object_key,
                          COALESCE(obs.observed_hash, ''), COALESCE(obs.observed_size, 0),
                          obs.etag, obs.provider_version
                   FROM cache_inventory_object_observations obs
                   WHERE obs.cache_id = ?1 AND obs.generation = ?2
                     AND obs.state = 'present'
                     AND obs.object_key LIKE 'nar/%'
                     AND NOT EXISTS (
                       SELECT 1 FROM cache_inventory_listed_objects listed
                       WHERE listed.cache_id = obs.cache_id
                         AND listed.generation = obs.generation
                         AND listed.placement_id = obs.placement_id
                         AND listed.object_key = obs.object_key
                     )
                 ) observed
                 WHERE NOT EXISTS (
                   SELECT 1 FROM cache_inventory_narinfo_candidates candidate
                   WHERE candidate.cache_id = ?1 AND candidate.generation = ?2
                     AND candidate.nar_object_key = observed.object_key
                 )
                 AND NOT EXISTS (
                   SELECT 1 FROM cache_objects obj
                   JOIN surface_objects nar
                     ON nar.id = obj.nar_surface_object_id
                    AND nar.cache_id = obj.cache_id
                   WHERE obj.cache_id = ?1
                     AND obj.lifecycle_state = 'active'
                     AND nar.object_key = observed.object_key
                 )
                 ORDER BY observed.placement_id, observed.object_key",
                &vals![cache_id, generation],
            )
            .await?;

        let mut next: BTreeMap<(i64, String), CacheOrphanArchiveRecord> = BTreeMap::new();
        // Retain prior orphan entries on placements not included in this scan.
        for ((placement_id, object_key), record) in &prior_by_key {
            if !scanned_placements.contains(placement_id) {
                next.insert((*placement_id, object_key.clone()), record.clone());
            }
        }
        for row in orphan_rows {
            let placement_id: i64 = row.get(0)?;
            let object_key: String = row.get(1)?;
            let observed_sha256: String = row.get(2)?;
            let observed_size: i64 = row.get(3)?;
            let etag: Option<String> = row.get(4)?;
            let provider_version: Option<String> = row.get(5)?;
            let first_seen_at = prior_by_key
                .remove(&(placement_id, object_key.clone()))
                .map_or(published_at, |prior| prior.first_seen_at);
            next.insert(
                (placement_id, object_key.clone()),
                CacheOrphanArchiveRecord {
                    placement_id,
                    object_key,
                    first_seen_at,
                    last_seen_at: published_at,
                    observed_sha256,
                    observed_size,
                    etag,
                    provider_version,
                },
            );
        }
        let ordered: Vec<CacheOrphanArchiveRecord> = next.into_values().collect();
        serde_json::to_string(&ordered).context("encoding cache orphan archive ledger")
    }

    /// Returns whether a building cache inventory differs from the live cache
    /// graph, physical placement presence, placement scans, or write-ticket
    /// coverage.
    async fn cache_inventory_publication_has_changes(
        &self,
        cache_id: i64,
        generation: i64,
        owner_token: &str,
        previous_inventory_generation: i64,
        gen_attempt: Option<&str>,
    ) -> Result<bool> {
        let covered_p5 = ticket_covered_by_inventory_sql("ticket", "?5", "inventory.created_at");
        let after_begin_p5 =
            ticket_after_inventory_begin_sql("ticket", "?5", "inventory.created_at");
        let row = self
            .backend
            .query_opt(
                &format!(
                    "SELECT CASE WHEN
                   EXISTS (
                     SELECT 1 FROM cache_inventory_staged_surface_objects staged
                     WHERE staged.cache_id = ?1 AND staged.generation = ?2
                       AND (
                         EXISTS (SELECT 1 FROM cache_inventory_object_observations obs
                           WHERE obs.cache_id = staged.cache_id
                             AND obs.generation = staged.generation
                             AND obs.object_key = staged.object_key
                             AND obs.state = 'present')
                         OR EXISTS (SELECT 1 FROM cache_write_tickets ticket
                           WHERE ticket.cache_id = staged.cache_id
                             AND ticket.object_key = staged.object_key
                             AND ticket.state = 'completed'
                             AND ticket.covered_inventory_generation IS NULL
                             AND {covered_p5})
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM surface_objects object
                         WHERE object.cache_id = staged.cache_id
                           AND object.object_key = staged.object_key
                       )
                   )
                   OR EXISTS (
                     SELECT 1 FROM surface_objects object
                     WHERE object.cache_id = ?1 AND object.lifecycle_state = 'tombstoned'
                       AND object.object_key IN (
                         SELECT narinfo_object_key
                         FROM cache_inventory_narinfo_candidates
                         WHERE cache_id = ?1 AND generation = ?2
                         UNION
                         SELECT nar_object_key
                         FROM cache_inventory_narinfo_candidates
                         WHERE cache_id = ?1 AND generation = ?2
                       )
                   )
                   OR EXISTS (
                     SELECT 1 FROM cache_inventory_narinfo_candidates candidate
                     JOIN surface_objects nar
                       ON nar.cache_id = candidate.cache_id
                      AND nar.object_key = candidate.nar_object_key
                     WHERE candidate.cache_id = ?1 AND candidate.generation = ?2
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_nar_objects existing
                         WHERE existing.cache_id = candidate.cache_id
                           AND existing.nar_surface_object_id = nar.id
                       )
                   )
                   OR EXISTS (
                     SELECT 1 FROM cache_objects object
                     WHERE object.cache_id = ?1 AND object.lifecycle_state = 'tombstoned'
                       AND EXISTS (
                         SELECT 1 FROM cache_inventory_narinfo_candidates candidate
                         WHERE candidate.cache_id = ?1 AND candidate.generation = ?2
                           AND candidate.store_hash = object.store_hash
                       )
                   )
                   OR EXISTS (
                     SELECT 1 FROM cache_inventory_narinfo_candidates candidate
                     WHERE candidate.cache_id = ?1 AND candidate.generation = ?2
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_objects object
                         WHERE object.cache_id = candidate.cache_id
                           AND object.store_hash = candidate.store_hash
                       )
                   )
                   OR EXISTS (
                     SELECT 1 FROM cache_inventory_candidate_references reference
                     JOIN cache_objects object
                       ON object.cache_id = reference.cache_id
                      AND object.store_hash = reference.store_hash
                     WHERE reference.cache_id = ?1 AND reference.generation = ?2
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_object_references edge
                         WHERE edge.cache_id = reference.cache_id
                           AND edge.cache_object_id = object.id
                           AND edge.referenced_store_hash = reference.referenced_store_hash
                       )
                   )
                   OR EXISTS (
                     SELECT 1 FROM cache_object_references edge
                     WHERE edge.cache_id = ?1 AND edge.referenced_cache_object_id IS NULL
                       AND EXISTS (
                         SELECT 1 FROM cache_objects target
                         WHERE target.cache_id = edge.cache_id
                           AND target.store_hash = edge.referenced_store_hash
                           AND target.lifecycle_state = 'active'
                       )
                   )
                   OR EXISTS (
                     SELECT 1 FROM cache_inventory_object_observations obs
                     WHERE obs.cache_id = ?1 AND obs.generation = ?2
                       AND NOT EXISTS (
                         SELECT 1 FROM object_placements op
                         JOIN surface_objects so
                           ON so.id = op.surface_object_id
                          AND so.cache_id = op.cache_id
                         WHERE op.cache_id = obs.cache_id
                           AND op.placement_id = obs.placement_id
                           AND so.object_key = obs.object_key
                           AND op.state = obs.state
                           AND (op.observed_hash = obs.observed_hash
                             OR (op.observed_hash IS NULL AND obs.observed_hash IS NULL))
                           AND (op.observed_size = obs.observed_size
                             OR (op.observed_size IS NULL AND obs.observed_size IS NULL))
                           AND (op.etag = obs.etag
                             OR (op.etag IS NULL AND obs.etag IS NULL))
                           AND (op.provider_version = obs.provider_version
                             OR (op.provider_version IS NULL AND obs.provider_version IS NULL))
                       )
                   )
                   OR EXISTS (
                     SELECT 1 FROM object_placements op
                     JOIN surface_objects so
                       ON so.id = op.surface_object_id
                      AND so.cache_id = op.cache_id
                     WHERE op.cache_id = ?1
                       AND op.placement_id IN (
                         SELECT scan.placement_id
                         FROM cache_inventory_placement_scans scan
                         WHERE scan.cache_id = ?1 AND scan.generation = ?2
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_inventory_object_observations obs
                         WHERE obs.cache_id = ?1 AND obs.generation = ?2
                           AND obs.placement_id = op.placement_id
                           AND obs.object_key = so.object_key
                       )
                   )
                   OR EXISTS (
                     SELECT 1 FROM cache_write_tickets ticket
                     WHERE ticket.cache_id = ?1 AND ticket.state = 'completed'
                       AND ticket.covered_inventory_generation IS NULL
                       AND {covered_p5}
                   )
                   OR EXISTS (
                     SELECT 1 FROM cache_inventory_placement_scans curr
                     WHERE curr.cache_id = ?1 AND curr.generation = ?2
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_inventory_placement_scans prev
                         WHERE prev.cache_id = ?1 AND prev.generation = ?4
                           AND prev.placement_id = curr.placement_id
                           AND prev.placement_resource_version = curr.placement_resource_version
                           AND prev.binding_id = curr.binding_id
                           AND prev.binding_resource_version = curr.binding_resource_version
                           AND (prev.content_digest = curr.content_digest
                             OR (prev.content_digest IS NULL AND curr.content_digest IS NULL))
                           AND (prev.object_count = curr.object_count
                             OR (prev.object_count IS NULL AND curr.object_count IS NULL))
                       )
                   )
                   OR EXISTS (
                     SELECT 1 FROM cache_gc_leaks leak
                     WHERE leak.cache_id = ?1
                       AND leak.placement_id IN (
                         SELECT scan.placement_id
                         FROM cache_inventory_placement_scans scan
                         WHERE scan.cache_id = ?1 AND scan.generation = ?2
                       )
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_write_tickets ticket
                         WHERE ticket.cache_id = ?1
                           AND ticket.object_key = leak.object_key
                           AND (ticket.active_cache_slot = 1
                             OR (ticket.state = 'completed'
                               AND ticket.covered_inventory_generation IS NULL
                               AND {after_begin_p5}))
                       )
                   )
                   OR EXISTS (
                     SELECT 1 FROM cache_inventory_placement_scans prev
                     WHERE prev.cache_id = ?1 AND prev.generation = ?4
                       AND NOT EXISTS (
                         SELECT 1 FROM cache_inventory_placement_scans curr
                         WHERE curr.cache_id = ?1 AND curr.generation = ?2
                           AND curr.placement_id = prev.placement_id
                       )
                   )
                 THEN 1 ELSE 0 END
                 FROM cache_inventory_generations inventory
                 WHERE inventory.cache_id = ?1 AND inventory.generation = ?2
                   AND inventory.state = 'building' AND inventory.owner_token = ?3"
                ),
                &vals![
                    cache_id,
                    generation,
                    owner_token,
                    previous_inventory_generation,
                    gen_attempt
                ],
            )
            .await?;
        let Some(row) = row else {
            // Let the checked publication batch reject a missing or non-building
            // generation with its canonical error path.
            return Ok(true);
        };
        Ok(row.get::<i64>(0)? != 0)
    }
}

/// Builds foreign-key-ordered cleanup statements for superseded published cache
/// inventory generations (`< generation` with `state = 'published'`).
///
/// The current `cache_gc_state.inventory_generation` row and any generation
/// still pinned by `placement_delivery_manifest_heads` or
/// `direct_route_evidence` via `placement_delivery_manifests` are preserved.
fn prune_superseded_cache_inventory_statements(
    cache_id: i64,
    generation: i64,
) -> Vec<CheckedStatement> {
    vec![
        Statement::new(
            "DELETE FROM cache_inventory_candidate_references
             WHERE cache_id = ?1 AND generation < ?2
               AND EXISTS (
                 SELECT 1 FROM cache_inventory_generations g
                 WHERE g.cache_id = cache_inventory_candidate_references.cache_id
                   AND g.generation = cache_inventory_candidate_references.generation
                   AND g.state = 'published'
               )",
            vals![cache_id, generation],
        )
        .unchecked(),
        Statement::new(
            "DELETE FROM cache_inventory_narinfo_candidates
             WHERE cache_id = ?1 AND generation < ?2
               AND EXISTS (
                 SELECT 1 FROM cache_inventory_generations g
                 WHERE g.cache_id = cache_inventory_narinfo_candidates.cache_id
                   AND g.generation = cache_inventory_narinfo_candidates.generation
                   AND g.state = 'published'
               )",
            vals![cache_id, generation],
        )
        .unchecked(),
        Statement::new(
            "DELETE FROM cache_inventory_object_observations
             WHERE cache_id = ?1 AND generation < ?2
               AND EXISTS (
                 SELECT 1 FROM cache_inventory_generations g
                 WHERE g.cache_id = cache_inventory_object_observations.cache_id
                   AND g.generation = cache_inventory_object_observations.generation
                   AND g.state = 'published'
               )",
            vals![cache_id, generation],
        )
        .unchecked(),
        Statement::new(
            "DELETE FROM cache_inventory_staged_surface_objects
             WHERE cache_id = ?1 AND generation < ?2
               AND EXISTS (
                 SELECT 1 FROM cache_inventory_generations g
                 WHERE g.cache_id = cache_inventory_staged_surface_objects.cache_id
                   AND g.generation = cache_inventory_staged_surface_objects.generation
                   AND g.state = 'published'
               )",
            vals![cache_id, generation],
        )
        .unchecked(),
        Statement::new(
            "DELETE FROM cache_inventory_listed_objects
             WHERE cache_id = ?1 AND generation < ?2
               AND EXISTS (
                 SELECT 1 FROM cache_inventory_generations g
                 WHERE g.cache_id = cache_inventory_listed_objects.cache_id
                   AND g.generation = cache_inventory_listed_objects.generation
                   AND g.state = 'published'
               )",
            vals![cache_id, generation],
        )
        .unchecked(),
        Statement::new(
            "DELETE FROM cache_inventory_placement_scans
             WHERE cache_id = ?1 AND generation < ?2
               AND generation <> (
                 SELECT inventory_generation FROM cache_gc_state WHERE cache_id = ?1
               )
               AND EXISTS (
                 SELECT 1 FROM cache_inventory_generations g
                 WHERE g.cache_id = cache_inventory_placement_scans.cache_id
                   AND g.generation = cache_inventory_placement_scans.generation
                   AND g.state = 'published'
               )",
            vals![cache_id, generation],
        )
        .unchecked(),
        Statement::new(
            "DELETE FROM cache_inventory_generations
             WHERE cache_id = ?1 AND generation < ?2
               AND state = 'published'
               AND generation <> (
                 SELECT inventory_generation FROM cache_gc_state WHERE cache_id = ?1
               )
               AND NOT EXISTS (
                 SELECT 1 FROM placement_delivery_manifests manifest
                 WHERE manifest.cache_id = cache_inventory_generations.cache_id
                   AND manifest.cache_inventory_generation = cache_inventory_generations.generation
                   AND (
                     EXISTS (
                       SELECT 1 FROM placement_delivery_manifest_heads head
                       WHERE head.manifest_id = manifest.manifest_id
                         AND head.placement_id = manifest.placement_id
                         AND head.cache_id = manifest.cache_id
                     )
                     OR EXISTS (
                       SELECT 1 FROM direct_route_evidence evidence
                       WHERE evidence.publication_manifest_id = manifest.manifest_id
                         AND evidence.placement_id = manifest.placement_id
                         AND evidence.cache_id = manifest.cache_id
                     )
                   )
               )",
            vals![cache_id, generation],
        )
        .unchecked(),
    ]
}
