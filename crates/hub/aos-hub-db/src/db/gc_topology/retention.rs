//! Registry retention subscriptions, refreshes, manual roots, and retention leases.

use anyhow::{Context, Result, bail};
use sha2::{Digest as _, Sha256};

use crate::backend::Statement;
use crate::db::{AtomicPlanCommit, Database};
use crate::value::Row;

use super::types::{
    BeginRetentionRefresh, CacheRetentionSubscriptionRecord, CacheRootReasonRecord,
    CreateManualRetentionRoot, ManualRetentionRootRecord, RenewRetentionLease,
    RetentionLeaseRecord, RetentionRefreshReason, SetCacheRetentionSubscriptionTopology,
    epoch_assertion_statement, epoch_update_statement, sql_literal, validate_stable_key,
    validate_store_hash,
};

/// Maximum duration a `building` retention refresh may remain unfinished
/// before background maintenance reaps it as failed so crashed workers cannot
/// strand their subscription indefinitely.
pub const CACHE_RETENTION_REFRESH_LEASE_TIMEOUT_SECS: i64 = 900;

impl Database {
    /// Creates or replaces one registry-derived retention subscription.
    ///
    /// The selector and its digest are an inseparable immutable input to each
    /// refresh. Changing or disabling a subscription advances the same cache
    /// root epoch used by mark and apply, so an already-reviewed plan cannot
    /// cross the configuration transition.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-canonical selector, digest mismatch,
    /// negative grace, stale subscription or cache versions, missing
    /// resources, or database failure.
    pub async fn set_cache_retention_subscription_topology(
        &self,
        input: &SetCacheRetentionSubscriptionTopology,
    ) -> Result<CacheRetentionSubscriptionRecord> {
        self.set_cache_retention_subscription_topology_inner(input, None, None)
            .await
    }

    /// Replaces or creates a cache/registry retention subscription and
    /// atomically commits its reviewing control plan in one checked SQL batch.
    ///
    /// When creating a new subscription (`expected_resource_version.is_none()`),
    /// `new_subscription_id` supplies the explicit relational id so the caller
    /// can serialize the replayable response before the committing batch runs.
    ///
    /// # Errors
    ///
    /// Returns the same errors as
    /// [`Self::set_cache_retention_subscription_topology`], plus control-plan
    /// commit failures.
    pub async fn set_cache_retention_subscription_topology_with_plan(
        &self,
        input: &SetCacheRetentionSubscriptionTopology,
        new_subscription_id: Option<i64>,
        plan_commit: &AtomicPlanCommit<'_>,
    ) -> Result<CacheRetentionSubscriptionRecord> {
        self.set_cache_retention_subscription_topology_inner(
            input,
            new_subscription_id,
            Some(plan_commit),
        )
        .await
    }

    async fn set_cache_retention_subscription_topology_inner(
        &self,
        input: &SetCacheRetentionSubscriptionTopology,
        new_subscription_id: Option<i64>,
        plan_commit: Option<&AtomicPlanCommit<'_>>,
    ) -> Result<CacheRetentionSubscriptionRecord> {
        validate_stable_key(&input.mutation_id, "retention subscription mutation id")?;
        if input.removal_grace_secs < 0 || input.expected_cache_epoch < 0 {
            bail!("retention subscription grace and cache epoch cannot be negative");
        }
        // Validate the retention selector schema, SemVer requirement syntax,
        // and canonical JSON byte form directly at the persistence boundary
        // (`KER-16`, `Hub.Retention.Document.canonicalize_formed`).
        aos_hub_model::retention::validate_canonical_retention_selector_json(&input.selector_json)
            .context("validating canonical retention selector")?;
        let computed_digest = hex::encode(Sha256::digest(input.selector_json.as_bytes()));
        if computed_digest != input.selector_digest {
            bail!("retention selector digest does not match its canonical document");
        }
        let (subscription, resulting_version) =
            if let Some(expected_version) = input.expected_resource_version {
                if expected_version <= 0 {
                    bail!("retention subscription resource version must be positive");
                }
                (
                    Statement::new(
                        "UPDATE cache_retention_subscriptions
                     SET selector_json = ?3, selector_digest = ?4,
                         removal_grace_secs = ?5,
                         exposure_acknowledged_at = ?6, enabled = ?7,
                         refresh_state = 'stale', refresh_error = NULL,
                         retired_at = CASE WHEN ?7 = 1 THEN NULL
                           ELSE COALESCE(retired_at, ?8) END,
                         resource_version = resource_version + 1,
                         updated_at = ?8
                     WHERE cache_id = ?1 AND registry_id = ?2
                       AND resource_version = ?9",
                        vals![
                            input.cache_id,
                            input.registry_id,
                            input.selector_json,
                            input.selector_digest,
                            input.removal_grace_secs,
                            input.exposure_acknowledged_at,
                            input.enabled,
                            input.now,
                            expected_version
                        ],
                    )
                    .expecting(1),
                    expected_version + 1,
                )
            } else if let Some(explicit_id) = new_subscription_id {
                (
                    Statement::new(
                        "INSERT INTO cache_retention_subscriptions
                     (id, cache_id, registry_id, selector_json, selector_digest,
                      removal_grace_secs, exposure_acknowledged_at, enabled,
                      refresh_state, retired_at, resource_version,
                      created_at, updated_at)
                     SELECT ?9, cache.id, registry.id, ?3, ?4, ?5, ?6, ?7,
                            'stale', CASE WHEN ?7 = 1 THEN NULL ELSE ?8 END,
                            1, ?8, ?8
                     FROM binary_caches cache CROSS JOIN registries registry
                     WHERE cache.id = ?1 AND registry.id = ?2
                       AND cache.deleted_at IS NULL",
                        vals![
                            input.cache_id,
                            input.registry_id,
                            input.selector_json,
                            input.selector_digest,
                            input.removal_grace_secs,
                            input.exposure_acknowledged_at,
                            input.enabled,
                            input.now,
                            explicit_id
                        ],
                    )
                    .expecting(1),
                    1,
                )
            } else {
                (
                    Statement::new(
                        "INSERT INTO cache_retention_subscriptions
                     (cache_id, registry_id, selector_json, selector_digest,
                      removal_grace_secs, exposure_acknowledged_at, enabled,
                      refresh_state, retired_at, resource_version,
                      created_at, updated_at)
                     SELECT cache.id, registry.id, ?3, ?4, ?5, ?6, ?7,
                            'stale', CASE WHEN ?7 = 1 THEN NULL ELSE ?8 END,
                            1, ?8, ?8
                     FROM binary_caches cache CROSS JOIN registries registry
                     WHERE cache.id = ?1 AND registry.id = ?2
                       AND cache.deleted_at IS NULL",
                        vals![
                            input.cache_id,
                            input.registry_id,
                            input.selector_json,
                            input.selector_digest,
                            input.removal_grace_secs,
                            input.exposure_acknowledged_at,
                            input.enabled,
                            input.now
                        ],
                    )
                    .expecting(1),
                    1,
                )
            };
        let mut statements = Vec::with_capacity(4);
        if let Some(commit) = plan_commit {
            statements.push(Self::atomic_commit_topology_plan_statement(commit)?);
        }
        statements.extend([
            subscription,
            epoch_update_statement(
                input.cache_id,
                input.expected_cache_epoch,
                &input.mutation_id,
                "root_generation = root_generation + 1",
            ),
            epoch_assertion_statement(
                &input.mutation_id,
                input.cache_id,
                input.expected_cache_epoch,
                "root",
                input.now,
                &format!(
                    "EXISTS (SELECT 1 FROM cache_retention_subscriptions WHERE cache_id = {} AND registry_id = {} AND resource_version = {})",
                    input.cache_id, input.registry_id, resulting_version
                ),
            ),
        ]);
        self.backend.checked_batch(&statements).await?;
        self.cache_retention_subscription_topology(input.cache_id, input.registry_id)
            .await?
            .context("retention subscription disappeared")
    }

    /// Returns one cache/registry retention subscription and its current head.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn cache_retention_subscription_topology(
        &self,
        cache_id: i64,
        registry_id: i64,
    ) -> Result<Option<CacheRetentionSubscriptionRecord>> {
        self.backend
            .query_opt(
                &format!(
                    "SELECT {RETENTION_SUBSCRIPTION_COLUMNS}
                     FROM cache_retention_subscriptions subscription
                     LEFT JOIN cache_retention_refresh_heads head
                       ON head.subscription_id = subscription.id
                     WHERE subscription.cache_id = ?1
                       AND subscription.registry_id = ?2"
                ),
                &vals![cache_id, registry_id],
            )
            .await?
            .map(|row| row_to_cache_retention_subscription(&row))
            .transpose()
    }

    /// Lists retention subscriptions owned by one cache.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn list_cache_retention_subscriptions_topology(
        &self,
        cache_id: i64,
    ) -> Result<Vec<CacheRetentionSubscriptionRecord>> {
        self.backend
            .query(
                &format!(
                    "SELECT {RETENTION_SUBSCRIPTION_COLUMNS}
                     FROM cache_retention_subscriptions subscription
                     LEFT JOIN cache_retention_refresh_heads head
                       ON head.subscription_id = subscription.id
                     WHERE subscription.cache_id = ?1
                     ORDER BY subscription.registry_id"
                ),
                &vals![cache_id],
            )
            .await?
            .iter()
            .map(row_to_cache_retention_subscription)
            .collect()
    }

    /// Lists retention subscriptions supplied by one registry.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn list_registry_retention_subscriptions_topology(
        &self,
        registry_id: i64,
    ) -> Result<Vec<CacheRetentionSubscriptionRecord>> {
        self.backend
            .query(
                &format!(
                    "SELECT {RETENTION_SUBSCRIPTION_COLUMNS}
                     FROM cache_retention_subscriptions subscription
                     LEFT JOIN cache_retention_refresh_heads head
                       ON head.subscription_id = subscription.id
                     WHERE subscription.registry_id = ?1
                     ORDER BY subscription.cache_id"
                ),
                &vals![registry_id],
            )
            .await?
            .iter()
            .map(row_to_cache_retention_subscription)
            .collect()
    }

    /// Retires a retention subscription while preserving its current head for grace.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale subscription/cache epoch, invalid identity,
    /// or database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn retire_cache_retention_subscription_topology(
        &self,
        subscription_id: i64,
        cache_id: i64,
        expected_resource_version: i64,
        expected_cache_epoch: i64,
        mutation_id: &str,
        retired_at: i64,
    ) -> Result<()> {
        self.retire_cache_retention_subscription_topology_inner(
            subscription_id,
            cache_id,
            expected_resource_version,
            expected_cache_epoch,
            mutation_id,
            retired_at,
            None,
        )
        .await
    }

    /// Retires a retention subscription and atomically commits its reviewing
    /// control plan in one checked SQL batch.
    ///
    /// # Errors
    ///
    /// Returns the same errors as
    /// [`Self::retire_cache_retention_subscription_topology`], plus control-plan
    /// commit failures.
    #[allow(clippy::too_many_arguments)]
    pub async fn retire_cache_retention_subscription_topology_with_plan(
        &self,
        subscription_id: i64,
        cache_id: i64,
        expected_resource_version: i64,
        expected_cache_epoch: i64,
        mutation_id: &str,
        retired_at: i64,
        plan_commit: &AtomicPlanCommit<'_>,
    ) -> Result<()> {
        self.retire_cache_retention_subscription_topology_inner(
            subscription_id,
            cache_id,
            expected_resource_version,
            expected_cache_epoch,
            mutation_id,
            retired_at,
            Some(plan_commit),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn retire_cache_retention_subscription_topology_inner(
        &self,
        subscription_id: i64,
        cache_id: i64,
        expected_resource_version: i64,
        expected_cache_epoch: i64,
        mutation_id: &str,
        retired_at: i64,
        plan_commit: Option<&AtomicPlanCommit<'_>>,
    ) -> Result<()> {
        validate_stable_key(mutation_id, "retention subscription retirement id")?;
        let mut statements = Vec::with_capacity(4);
        if let Some(commit) = plan_commit {
            statements.push(Self::atomic_commit_topology_plan_statement(commit)?);
        }
        statements.extend([
            Statement::new(
                "UPDATE cache_retention_subscriptions
                 SET enabled = 0, retired_at = ?4, refresh_state = 'stale',
                     refresh_error = NULL,
                     resource_version = resource_version + 1, updated_at = ?4
                 WHERE id = ?1 AND cache_id = ?2 AND resource_version = ?3
                   AND retired_at IS NULL",
                vals![
                    subscription_id,
                    cache_id,
                    expected_resource_version,
                    retired_at
                ],
            )
            .expecting(1),
            epoch_update_statement(
                cache_id,
                expected_cache_epoch,
                mutation_id,
                "root_generation = root_generation + 1",
            ),
            epoch_assertion_statement(
                mutation_id,
                cache_id,
                expected_cache_epoch,
                "root",
                retired_at,
                &format!(
                    "EXISTS (SELECT 1 FROM cache_retention_subscriptions WHERE id = {} AND cache_id = {} AND retired_at = {})",
                    subscription_id, cache_id, retired_at
                ),
            ),
        ]);
        self.backend.checked_batch(&statements).await
    }

    /// Begins an immutable, unreachable retention refresh generation.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid input, a stale/retired subscription, a
    /// stale cache epoch, or database failure.
    pub async fn begin_retention_refresh_topology(
        &self,
        input: &BeginRetentionRefresh,
    ) -> Result<()> {
        validate_stable_key(&input.refresh_id, "retention refresh id")?;
        if input.expected_subscription_version <= 0
            || input.expected_cache_epoch < 0
            || input.expected_reason_count < 0
            || input.selector_digest.is_empty()
            || input.registry_source_revision.is_empty()
            || input.registry_index_generation <= 0
            || input.registry_index_digest.is_empty()
        {
            bail!("retention refresh has invalid versions, count, or digests");
        }
        let statements = vec![
            Statement::new(
                "INSERT INTO cache_retention_refreshes
                 (refresh_id, subscription_id, cache_id, registry_id,
                  parent_refresh_id, expected_parent_refresh_id,
                  expected_subscription_version, expected_cache_epoch,
                  selector_digest, registry_source_revision,
                  registry_index_generation, registry_index_digest, state,
                  expected_reason_count, actual_reason_count, started_at)
                 SELECT ?1, sub.id, sub.cache_id, sub.registry_id,
                        head.current_refresh_id, head.current_refresh_id,
                        sub.resource_version, state.epoch, ?5, ?6, ?7, ?8, 'building',
                        ?9, 0, ?10
                 FROM cache_retention_subscriptions sub
                 LEFT JOIN cache_retention_refresh_heads head
                   ON head.subscription_id = sub.id
                 JOIN cache_gc_state state ON state.cache_id = sub.cache_id
                 JOIN registry_index idx ON idx.registry_id = sub.registry_id
                 WHERE sub.id = ?2 AND sub.resource_version = ?3
                   AND state.epoch = ?4 AND sub.selector_digest = ?5
                   AND idx.last_indexed_commit = ?6
                   AND idx.generation = ?7 AND idx.content_digest = ?8
                   AND sub.enabled = 1 AND sub.retired_at IS NULL",
                vals![
                    input.refresh_id,
                    input.subscription_id,
                    input.expected_subscription_version,
                    input.expected_cache_epoch,
                    input.selector_digest,
                    input.registry_source_revision,
                    input.registry_index_generation,
                    input.registry_index_digest,
                    input.expected_reason_count,
                    input.started_at
                ],
            )
            .expecting(1),
            Statement::new(
                "UPDATE cache_retention_subscriptions
                 SET refresh_state = 'refreshing', refresh_error = NULL,
                     updated_at = ?3
                 WHERE id = ?1 AND resource_version = ?2
                   AND EXISTS (SELECT 1 FROM cache_retention_refreshes
                     WHERE refresh_id = ?4 AND subscription_id = ?1
                       AND state = 'building')",
                vals![
                    input.subscription_id,
                    input.expected_subscription_version,
                    input.started_at,
                    input.refresh_id
                ],
            )
            .expecting(1),
        ];
        self.backend.checked_batch(&statements).await
    }

    /// Stages one immutable provenance-bearing reason under a building refresh.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed or cross-registry provenance, an
    /// inactive refresh, duplicate identity, or database failure.
    pub async fn stage_retention_refresh_reason_topology(
        &self,
        refresh_id: &str,
        input: &RetentionRefreshReason,
    ) -> Result<()> {
        validate_stable_key(refresh_id, "retention refresh id")?;
        validate_stable_key(&input.reason_id, "retention reason id")?;
        validate_store_hash(&input.store_hash)?;
        if input.reason_key.is_empty()
            || input.reason_key.len() > 255
            || input.source_ref.is_empty()
            || input.source_ref.len() > 255
        {
            bail!("retention reason key and source reference must contain 1 through 255 bytes");
        }
        let valid_shape = match input.source_kind.as_str() {
            "registry_catalog" => {
                input.release_id.is_none()
                    && input.release_snapshot_id.is_none()
                    && input.channel_id.is_none()
                    && input.partition_bucket.is_none()
            }
            "release" => {
                input.release_id.is_some()
                    && input.release_snapshot_id.is_some()
                    && input.channel_id.is_none()
                    && input.partition_bucket.is_none()
            }
            "channel" => {
                input.release_id.is_some()
                    && input.release_snapshot_id.is_some()
                    && input.channel_id.is_some()
                    && input.partition_bucket.is_some()
            }
            _ => false,
        };
        if !valid_shape {
            bail!("retention reason provenance shape does not match its source kind");
        }
        let statement = Statement::new(
            "INSERT INTO cache_root_reasons
             (id, cache_id, registry_id, store_hash, reason_key, source_kind,
              refresh_id, retention_subscription_id, release_id,
              channel_id, partition_bucket, source_ref,
              source_revision, expires_at, refreshed_at)
             SELECT ?2, refresh.cache_id, refresh.registry_id, ?3, ?4, ?5,
                    refresh.refresh_id, refresh.subscription_id, ?6,
                    ?8, ?9, ?10, refresh.registry_source_revision, ?11, ?12
             FROM cache_retention_refreshes refresh
             WHERE refresh.refresh_id = ?1 AND refresh.state = 'building'
               AND ((?5 = 'registry_catalog'
                     AND CAST(?6 AS BIGINT) IS NULL
                     AND CAST(?7 AS VARCHAR) IS NULL
                     AND CAST(?8 AS BIGINT) IS NULL
                     AND CAST(?9 AS BIGINT) IS NULL
                     AND EXISTS (SELECT 1 FROM registry_catalog_artifacts artifact
                       WHERE artifact.registry_id = refresh.registry_id
                         AND artifact.source_revision = refresh.registry_source_revision
                         AND artifact.store_hash = ?3))
                 OR (?5 = 'release'
                     AND CAST(?6 AS BIGINT) IS NOT NULL
                     AND CAST(?7 AS VARCHAR) IS NOT NULL
                     AND CAST(?8 AS BIGINT) IS NULL AND CAST(?9 AS BIGINT) IS NULL
                     AND EXISTS (SELECT 1 FROM release_artifacts artifact
                       WHERE artifact.snapshot_id = ?7 AND artifact.release_id = ?6
                         AND artifact.registry_id = refresh.registry_id
                         AND artifact.store_hash = ?3))
                 OR (?5 = 'channel'
                     AND CAST(?6 AS BIGINT) IS NOT NULL
                     AND CAST(?7 AS VARCHAR) IS NOT NULL
                     AND CAST(?8 AS BIGINT) IS NOT NULL AND CAST(?9 AS BIGINT) IS NOT NULL
                     AND EXISTS (SELECT 1 FROM channels channel
                       JOIN channel_partitions partition
                         ON partition.channel_id = channel.id AND partition.bucket = ?9
                       JOIN releases release ON release.registry_id = channel.registry_id
                         AND release.semver = partition.release AND release.id = ?6
                       JOIN release_artifacts artifact ON artifact.snapshot_id = ?7
                         AND artifact.release_id = release.id
                         AND artifact.registry_id = release.registry_id
                         AND artifact.store_hash = ?3
                       WHERE channel.id = ?8
                         AND channel.registry_id = refresh.registry_id)))",
            vals![
                refresh_id,
                input.reason_id,
                input.store_hash,
                input.reason_key,
                input.source_kind,
                input.release_id,
                input.release_snapshot_id,
                input.channel_id,
                input.partition_bucket,
                input.source_ref,
                input.expires_at,
                input.refreshed_at
            ],
        )
        .expecting(1);
        let mut statements = vec![statement];
        if let (Some(release_id), Some(snapshot_id)) =
            (input.release_id, input.release_snapshot_id.as_deref())
        {
            statements.push(
                Statement::new(
                    "INSERT INTO cache_root_release_provenance
                     (root_reason_id, cache_id, registry_id, release_id,
                      release_snapshot_id)
                     SELECT reason.id, reason.cache_id, reason.registry_id,
                            ?2, ?3
                     FROM cache_root_reasons reason
                     WHERE reason.id = ?1 AND reason.release_id = ?2
                       AND reason.registry_id IS NOT NULL",
                    vals![input.reason_id, release_id, snapshot_id],
                )
                .expecting(1),
            );
        }
        self.backend.checked_batch(&statements).await
    }

    /// Publishes a complete refresh and advances its subscription and cache epoch.
    ///
    /// # Errors
    ///
    /// Returns an error when reason counts/provenance do not match, any captured
    /// source or version changed, the parent pointer is stale, or persistence
    /// fails.
    pub async fn complete_retention_refresh_topology(
        &self,
        refresh_id: &str,
        mutation_id: &str,
        activated_at: i64,
    ) -> Result<()> {
        validate_stable_key(refresh_id, "retention refresh id")?;
        validate_stable_key(mutation_id, "retention refresh mutation id")?;
        let refresh = self
            .backend
            .query_opt(
                "SELECT cache_id, expected_cache_epoch,
                   expected_parent_refresh_id, subscription_id
                 FROM cache_retention_refreshes
                 WHERE refresh_id = ?1 AND state = 'building'",
                &vals![refresh_id],
            )
            .await?
            .context("retention refresh is missing or not building")?;
        let cache_id: i64 = refresh.get(0)?;
        let expected_epoch: i64 = refresh.get(1)?;
        let expected_parent_refresh_id: Option<String> = refresh.get(2)?;
        let subscription_id: i64 = refresh.get(3)?;
        let mut statements = vec![
            Statement::new(
                "UPDATE cache_retention_refreshes AS refresh
                 SET state = 'complete', actual_reason_count = (
                       SELECT COUNT(*) FROM cache_root_reasons
                       WHERE refresh_id = ?1),
                     activated_at = ?2,
                     parent_grace_until = ?2 + (SELECT removal_grace_secs
                       FROM cache_retention_subscriptions
                       WHERE id = subscription_id),
                     finished_at = ?2
                 WHERE refresh.refresh_id = ?1 AND refresh.state = 'building'
                   AND refresh.expected_reason_count = (SELECT COUNT(*)
                     FROM cache_root_reasons WHERE refresh_id = ?1)
                   AND EXISTS (SELECT 1 FROM cache_retention_subscriptions sub
                     LEFT JOIN cache_retention_refresh_heads head
                       ON head.subscription_id = sub.id
                     JOIN registry_index idx ON idx.registry_id = sub.registry_id
                     WHERE sub.id = refresh.subscription_id
                       AND sub.cache_id = refresh.cache_id
                       AND sub.registry_id = refresh.registry_id
                       AND sub.resource_version = refresh.expected_subscription_version
                       AND sub.selector_digest = refresh.selector_digest
                       AND idx.last_indexed_commit = refresh.registry_source_revision
                       AND idx.generation = refresh.registry_index_generation
                       AND idx.content_digest = refresh.registry_index_digest
                       AND sub.enabled = 1 AND sub.retired_at IS NULL
                       AND (head.current_refresh_id = refresh.expected_parent_refresh_id
                         OR (head.current_refresh_id IS NULL
                           AND refresh.expected_parent_refresh_id IS NULL)))",
                vals![refresh_id, activated_at],
            )
            .expecting(1),
            Statement::new(
                "UPDATE cache_retention_subscriptions
                 SET last_successful_revision = (SELECT registry_source_revision
                       FROM cache_retention_refreshes WHERE refresh_id = ?1),
                     last_refresh_at = ?2, refresh_state = 'fresh',
                     refresh_error = NULL, resource_version = resource_version + 1,
                     updated_at = ?2
                 WHERE id = (SELECT subscription_id
                   FROM cache_retention_refreshes WHERE refresh_id = ?1)
                   AND resource_version = (SELECT expected_subscription_version
                     FROM cache_retention_refreshes WHERE refresh_id = ?1)
                   AND EXISTS (SELECT 1 FROM cache_retention_refreshes
                     WHERE refresh_id = ?1 AND state = 'complete')",
                vals![refresh_id, activated_at],
            )
            .expecting(1),
        ];
        let head_statement = if expected_parent_refresh_id.is_some() {
            Statement::new(
                "UPDATE cache_retention_refresh_heads
                 SET current_refresh_id = ?1,
                     resource_version = resource_version + 1,
                     updated_at = ?3
                 WHERE subscription_id = ?2
                   AND current_refresh_id = (SELECT expected_parent_refresh_id
                     FROM cache_retention_refreshes WHERE refresh_id = ?1)",
                vals![refresh_id, subscription_id, activated_at],
            )
            .expecting(1)
        } else {
            Statement::new(
                "INSERT INTO cache_retention_refresh_heads
                 (subscription_id, cache_id, registry_id, current_refresh_id,
                  resource_version, updated_at)
                 SELECT subscription_id, cache_id, registry_id, refresh_id, 1, ?2
                 FROM cache_retention_refreshes
                 WHERE refresh_id = ?1 AND state = 'complete'
                   AND expected_parent_refresh_id IS NULL",
                vals![refresh_id, activated_at],
            )
            .expecting(1)
        };
        statements.push(head_statement);
        statements.extend([
            epoch_update_statement(
                cache_id,
                expected_epoch,
                mutation_id,
                "root_generation = root_generation + 1",
            ),
            epoch_assertion_statement(
                mutation_id,
                cache_id,
                expected_epoch,
                "root",
                activated_at,
                &format!(
                    "EXISTS (SELECT 1 FROM cache_retention_refreshes refresh JOIN cache_retention_refresh_heads head ON head.current_refresh_id = refresh.refresh_id WHERE refresh.refresh_id = '{}' AND refresh.state = 'complete')",
                    sql_literal(refresh_id)
                ),
            ),
        ]);
        self.backend.checked_batch(&statements).await
    }

    /// Records an unreachable refresh failure without replacing active reasons.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty error, a terminal refresh, or database
    /// failure.
    pub async fn fail_retention_refresh_topology(
        &self,
        refresh_id: &str,
        error: &str,
        finished_at: i64,
    ) -> Result<()> {
        validate_stable_key(refresh_id, "retention refresh id")?;
        if error.trim().is_empty() {
            bail!("retention refresh failure requires an error");
        }
        let statements = vec![
            Statement::new(
                "UPDATE cache_retention_refreshes SET state = 'failed',
                   actual_reason_count = (SELECT COUNT(*) FROM cache_root_reasons
                     WHERE refresh_id = ?1), error = ?2, finished_at = ?3
                 WHERE refresh_id = ?1 AND state = 'building'",
                vals![refresh_id, error, finished_at],
            )
            .expecting(1),
            Statement::new(
                "UPDATE cache_retention_subscriptions
                 SET refresh_state = 'failed', refresh_error = ?2,
                     last_refresh_at = ?3, updated_at = ?3
                 WHERE id = (SELECT subscription_id
                   FROM cache_retention_refreshes WHERE refresh_id = ?1)
                   AND NOT EXISTS (SELECT 1 FROM cache_retention_refreshes newer
                     WHERE newer.subscription_id = cache_retention_subscriptions.id
                       AND newer.started_at > (SELECT started_at
                         FROM cache_retention_refreshes WHERE refresh_id = ?1))",
                vals![refresh_id, error, finished_at],
            )
            .unchecked(),
        ];
        self.backend.checked_batch(&statements).await
    }

    /// Reaps crashed `building` retention refreshes whose `started_at` is at or
    /// before `stale_before`, marking them `failed` without disturbing active
    /// roots from the subscription's last complete refresh head.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid bounds or database failure.
    pub async fn reap_stale_cache_retention_refreshes(
        &self,
        stale_before: i64,
        finished_at: i64,
        limit: i64,
    ) -> Result<u64> {
        if !(1..=1000).contains(&limit) {
            bail!("stale retention refresh reap limit must be between 1 and 1000");
        }
        let candidates = self
            .backend
            .query(
                "SELECT refresh_id
                 FROM cache_retention_refreshes
                 WHERE state = 'building'
                   AND started_at <= ?1
                 ORDER BY started_at, refresh_id
                 LIMIT ?2",
                &vals![stale_before, limit],
            )
            .await?;

        let mut reaped = 0_u64;
        for row in candidates {
            let refresh_id: String = row.get(0)?;
            let error = "retention refresh lease expired before completion";
            let statements = [
                Statement::new(
                    "UPDATE cache_retention_refreshes
                     SET state = 'failed',
                         actual_reason_count = (SELECT COUNT(*) FROM cache_root_reasons
                           WHERE refresh_id = ?1),
                         error = ?2,
                         finished_at = ?3
                     WHERE refresh_id = ?1
                       AND state = 'building'
                       AND started_at <= ?4",
                    vals![refresh_id, error, finished_at, stale_before],
                )
                .expecting(1),
                Statement::new(
                    "UPDATE cache_retention_subscriptions
                     SET refresh_state = 'failed',
                         refresh_error = ?2,
                         last_refresh_at = ?3,
                         updated_at = ?3
                     WHERE id = (SELECT subscription_id
                       FROM cache_retention_refreshes WHERE refresh_id = ?1)
                       AND NOT EXISTS (SELECT 1 FROM cache_retention_refreshes newer
                         WHERE newer.subscription_id = cache_retention_subscriptions.id
                           AND newer.started_at > (SELECT started_at
                             FROM cache_retention_refreshes WHERE refresh_id = ?1))",
                    vals![refresh_id, error, finished_at],
                )
                .unchecked(),
            ];
            if self.backend.checked_batch(&statements).await.is_ok() {
                reaped = reaped.saturating_add(1);
            }
        }
        Ok(reaped)
    }

    /// Creates an indefinite or lease-governed root and advances the root epoch.
    ///
    /// The root, optional first lease, active reason, and cache-state CAS are a
    /// single checked atomic batch. A stale epoch cannot leave any of them
    /// behind.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid input, duplicate identities, a stale cache
    /// epoch, missing cache state, or database failure.
    pub async fn create_manual_retention_root_topology(
        &self,
        input: &CreateManualRetentionRoot,
    ) -> Result<ManualRetentionRootRecord> {
        self.create_manual_retention_root_topology_inner(input, None)
            .await
    }

    /// Creates a manual retention root and atomically commits its reviewing
    /// control plan in one checked SQL batch.
    ///
    /// # Errors
    ///
    /// Returns the same errors as
    /// [`Self::create_manual_retention_root_topology`], plus control-plan
    /// commit failures.
    pub async fn create_manual_retention_root_topology_with_plan(
        &self,
        input: &CreateManualRetentionRoot,
        plan_commit: &AtomicPlanCommit<'_>,
    ) -> Result<ManualRetentionRootRecord> {
        self.create_manual_retention_root_topology_inner(input, Some(plan_commit))
            .await
    }

    async fn create_manual_retention_root_topology_inner(
        &self,
        input: &CreateManualRetentionRoot,
        plan_commit: Option<&AtomicPlanCommit<'_>>,
    ) -> Result<ManualRetentionRootRecord> {
        validate_stable_key(&input.root_id, "manual retention root id")?;
        validate_stable_key(&input.reason_id, "manual retention reason id")?;
        validate_stable_key(&input.mutation_id, "root mutation id")?;
        validate_store_hash(&input.store_hash)?;
        if input.reason.trim().is_empty()
            || input.actor.trim().is_empty()
            || !matches!(input.actor_kind.as_str(), "user" | "service_account")
            || input.actor_id <= 0
        {
            bail!("manual retention root requires a reason and actor");
        }
        if input.expected_epoch < 0 {
            bail!("expected cache epoch cannot be negative");
        }
        if input.lease_id.is_some() != input.lease_expires_at.is_some() {
            bail!("lease id and expiry must be supplied together");
        }
        if let Some(lease_id) = input.lease_id.as_deref() {
            validate_stable_key(lease_id, "retention lease id")?;
        }
        if input
            .lease_expires_at
            .is_some_and(|expires_at| expires_at <= input.now)
        {
            bail!("retention lease expiry must be later than its start");
        }

        let resulting_epoch = input.expected_epoch + 1;
        let protection_kind = if input.lease_id.is_some() {
            "leased"
        } else {
            "indefinite"
        };
        let source_kind = if input.lease_id.is_some() {
            "lease"
        } else {
            "manual"
        };
        let mut statements = Vec::with_capacity(7);
        if let Some(commit) = plan_commit {
            statements.push(Self::atomic_commit_topology_plan_statement(commit)?);
        }
        statements.push(epoch_update_statement(
            input.cache_id,
            input.expected_epoch,
            &input.mutation_id,
            "root_generation = root_generation + 1",
        ));
        statements.push(
            Statement::new(
                "INSERT INTO manual_retention_roots
             (id, cache_id, store_hash, protection_kind,
              reason, owner_kind, owner_id, created_by, created_at, resource_version)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1
             WHERE EXISTS (SELECT 1 FROM cache_gc_state
               WHERE cache_id = ?2 AND epoch = ?10 AND epoch_owner_token = ?11)",
                vals![
                    input.root_id,
                    input.cache_id,
                    input.store_hash,
                    protection_kind,
                    input.reason,
                    input.actor_kind,
                    input.actor_id,
                    input.actor,
                    input.now,
                    resulting_epoch,
                    input.mutation_id
                ],
            )
            .expecting(1),
        );
        if let (Some(lease_id), Some(expires_at)) =
            (input.lease_id.as_deref(), input.lease_expires_at)
        {
            statements.push(
                Statement::new(
                    "INSERT INTO retention_leases
                 (id, manual_retention_root_id, begins_at, expires_at,
                  renewed_from_lease_id, state, renewed_by, renewed_at,
                  resource_version)
                 SELECT ?1, ?2, ?3, ?4, NULL, 'active', ?5, ?3, 1
                 WHERE EXISTS (SELECT 1 FROM manual_retention_roots
                   WHERE id = ?2 AND cache_id = ?6 AND deleted_at IS NULL)",
                    vals![
                        lease_id,
                        input.root_id,
                        input.now,
                        expires_at,
                        input.actor,
                        input.cache_id
                    ],
                )
                .expecting(1),
            );
            statements.push(
                Statement::new(
                    "INSERT INTO manual_retention_lease_heads
                     (manual_retention_root_id, cache_id, current_lease_id,
                      resource_version, updated_at)
                     SELECT ?1, ?3, ?2, 1, ?4
                     WHERE EXISTS (SELECT 1 FROM retention_leases
                       WHERE id = ?2 AND manual_retention_root_id = ?1
                         AND state = 'active')",
                    vals![input.root_id, lease_id, input.cache_id, input.now],
                )
                .expecting(1),
            );
        }
        // String values appear in both the inserted row and its existence
        // fence. Cast them so PostgreSQL infers one type per placeholder.
        statements.push(
            Statement::new(
                "INSERT INTO cache_root_reasons
             (id, cache_id, registry_id, store_hash, reason_key, source_kind,
              refresh_id, retention_subscription_id, manual_retention_root_id,
              retention_lease_id, release_id, channel_id,
              partition_bucket, source_ref, source_revision, expires_at,
              refreshed_at)
             SELECT ?1, ?2, NULL, ?3, ?4, CAST(?5 AS VARCHAR(32)),
                    NULL, NULL, CAST(?6 AS VARCHAR(64)),
                    CAST(?7 AS VARCHAR(64)),
                    NULL, NULL, NULL, ?8, '1', ?9, ?10
             WHERE EXISTS (SELECT 1 FROM manual_retention_roots root
               LEFT JOIN manual_retention_lease_heads head
                 ON head.manual_retention_root_id = root.id
               WHERE root.id = CAST(?6 AS VARCHAR(64)) AND root.cache_id = ?2
                 AND root.deleted_at IS NULL
                 AND ((CAST(?5 AS VARCHAR(32)) = 'manual'
                   AND root.protection_kind = 'indefinite')
                   OR (CAST(?5 AS VARCHAR(32)) = 'lease'
                     AND head.current_lease_id = CAST(?7 AS VARCHAR(64)))))",
                vals![
                    input.reason_id,
                    input.cache_id,
                    input.store_hash,
                    input.root_id,
                    source_kind,
                    input.root_id,
                    input.lease_id,
                    input.root_id,
                    input.lease_expires_at,
                    input.now
                ],
            )
            .expecting(1),
        );
        statements.push(epoch_assertion_statement(
            &input.mutation_id,
            input.cache_id,
            input.expected_epoch,
            "root",
            input.now,
            &format!(
                "EXISTS (SELECT 1 FROM manual_retention_roots WHERE id = '{}' AND cache_id = {}) AND EXISTS (SELECT 1 FROM cache_root_reasons WHERE id = '{}')",
                sql_literal(&input.root_id),
                input.cache_id,
                sql_literal(&input.reason_id)
            ),
        ));
        self.backend.checked_batch(&statements).await?;
        self.manual_retention_root(input.cache_id, &input.root_id)
            .await?
            .context("created manual retention root disappeared")
    }

    /// Renews the exact current lease by appending an immutable successor.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid input, a stale root/epoch, a missing active
    /// lease head, duplicate identities, or database failure.
    pub async fn renew_retention_lease_topology(
        &self,
        input: &RenewRetentionLease,
    ) -> Result<RetentionLeaseRecord> {
        self.renew_retention_lease_topology_inner(input, None).await
    }

    /// Renews the exact current retention lease and atomically commits its
    /// reviewing control plan in one checked SQL batch.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::renew_retention_lease_topology`],
    /// plus control-plan commit failures.
    pub async fn renew_retention_lease_topology_with_plan(
        &self,
        input: &RenewRetentionLease,
        plan_commit: &AtomicPlanCommit<'_>,
    ) -> Result<RetentionLeaseRecord> {
        self.renew_retention_lease_topology_inner(input, Some(plan_commit))
            .await
    }

    async fn renew_retention_lease_topology_inner(
        &self,
        input: &RenewRetentionLease,
        plan_commit: Option<&AtomicPlanCommit<'_>>,
    ) -> Result<RetentionLeaseRecord> {
        validate_stable_key(&input.root_id, "manual retention root id")?;
        validate_stable_key(&input.lease_id, "retention lease id")?;
        validate_stable_key(&input.reason_id, "retention reason id")?;
        validate_stable_key(&input.mutation_id, "lease mutation id")?;
        if input.expected_root_version <= 0 || input.expected_epoch < 0 {
            bail!("expected root version must be positive and epoch non-negative");
        }
        if input.expires_at <= input.now || input.actor.trim().is_empty() {
            bail!("lease renewal requires an actor and a future expiry");
        }
        let resulting_epoch = input.expected_epoch + 1;
        let mut statements = Vec::with_capacity(8);
        if let Some(commit) = plan_commit {
            statements.push(Self::atomic_commit_topology_plan_statement(commit)?);
        }
        statements.extend([
            epoch_update_statement(
                input.cache_id,
                input.expected_epoch,
                &input.mutation_id,
                "root_generation = root_generation + 1",
            ),
            Statement::new(
                "INSERT INTO retention_leases
                 (id, manual_retention_root_id, begins_at, expires_at,
                  renewed_from_lease_id, state, renewed_by, renewed_at,
                  resource_version)
                 SELECT ?1, root.id, prior.begins_at, ?3, head.current_lease_id,
                        'active', ?4, ?2, 1
                 FROM manual_retention_roots root
                 JOIN manual_retention_lease_heads head
                   ON head.manual_retention_root_id = root.id
                  AND head.cache_id = root.cache_id
                 JOIN retention_leases prior ON prior.id = head.current_lease_id
                 WHERE root.id = ?5 AND root.cache_id = ?6
                   AND root.resource_version = ?7 AND root.deleted_at IS NULL
                   AND root.protection_kind = 'leased' AND prior.state = 'active'
                   AND ?3 >= prior.expires_at
                   AND EXISTS (SELECT 1 FROM cache_gc_state WHERE cache_id = ?6
                     AND epoch = ?8 AND epoch_owner_token = ?9)",
                vals![
                    input.lease_id,
                    input.now,
                    input.expires_at,
                    input.actor,
                    input.root_id,
                    input.cache_id,
                    input.expected_root_version,
                    resulting_epoch,
                    input.mutation_id
                ],
            )
            .expecting(1),
            Statement::new(
                "UPDATE retention_leases SET state = 'superseded',
                   resource_version = resource_version + 1
                 WHERE id = (SELECT renewed_from_lease_id FROM retention_leases
                   WHERE id = ?1 AND manual_retention_root_id = ?2)
                   AND manual_retention_root_id = ?2 AND state = 'active'",
                vals![input.lease_id, input.root_id],
            )
            .expecting(1),
            Statement::new(
                "UPDATE manual_retention_roots
                 SET resource_version = resource_version + 1
                 WHERE id = ?2 AND cache_id = ?3 AND resource_version = ?4
                   AND EXISTS (SELECT 1 FROM retention_leases WHERE id = ?1
                     AND manual_retention_root_id = ?2 AND state = 'active')",
                vals![
                    input.lease_id,
                    input.root_id,
                    input.cache_id,
                    input.expected_root_version
                ],
            )
            .expecting(1),
            Statement::new(
                "UPDATE manual_retention_lease_heads
                 SET current_lease_id = ?1,
                     resource_version = resource_version + 1,
                     updated_at = ?5
                 WHERE manual_retention_root_id = ?2 AND cache_id = ?3
                   AND current_lease_id = (SELECT renewed_from_lease_id
                     FROM retention_leases WHERE id = ?1)
                   AND EXISTS (SELECT 1 FROM manual_retention_roots
                     WHERE id = ?2 AND cache_id = ?3 AND resource_version = ?4 + 1)",
                vals![
                    input.lease_id,
                    input.root_id,
                    input.cache_id,
                    input.expected_root_version,
                    input.now
                ],
            )
            .expecting(1),
            Statement::new(
                "INSERT INTO cache_root_reasons
                 (id, cache_id, store_hash, reason_key, source_kind,
                  manual_retention_root_id, retention_lease_id, source_ref,
                  source_revision, expires_at, refreshed_at)
                 SELECT ?1, root.cache_id, root.store_hash, ?2, 'lease',
                        root.id, ?2, root.id,
                        ?7, ?4, ?5
                 FROM manual_retention_roots root
                 JOIN manual_retention_lease_heads head
                   ON head.manual_retention_root_id = root.id
                 WHERE root.id = ?3 AND root.cache_id = ?6
                   AND head.current_lease_id = ?2 AND root.deleted_at IS NULL",
                vals![
                    input.reason_id,
                    input.lease_id,
                    input.root_id,
                    input.expires_at,
                    input.now,
                    input.cache_id,
                    (input.expected_root_version + 1).to_string()
                ],
            )
            .expecting(1),
            epoch_assertion_statement(
                &input.mutation_id,
                input.cache_id,
                input.expected_epoch,
                "root",
                input.now,
                &format!(
                    "EXISTS (SELECT 1 FROM manual_retention_lease_heads WHERE manual_retention_root_id = '{}' AND cache_id = {} AND current_lease_id = '{}') AND EXISTS (SELECT 1 FROM cache_root_reasons WHERE id = '{}')",
                    sql_literal(&input.root_id),
                    input.cache_id,
                    sql_literal(&input.lease_id),
                    sql_literal(&input.reason_id)
                ),
            ),
        ]);
        self.backend.checked_batch(&statements).await?;
        self.retention_lease(&input.lease_id)
            .await?
            .context("renewed retention lease disappeared")
    }

    /// Revokes only the exact current lease head and advances the root epoch.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid input, a historical/non-current lease, a
    /// stale root/epoch, or database failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn revoke_retention_lease_topology(
        &self,
        cache_id: i64,
        lease_id: &str,
        expected_root_version: i64,
        expected_epoch: i64,
        mutation_id: &str,
        actor: &str,
        now: i64,
    ) -> Result<RetentionLeaseRecord> {
        self.revoke_retention_lease_topology_inner(
            cache_id,
            lease_id,
            expected_root_version,
            expected_epoch,
            mutation_id,
            actor,
            now,
            None,
        )
        .await
    }

    /// Revokes the exact current retention lease head and atomically commits
    /// its reviewing control plan in one checked SQL batch.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::revoke_retention_lease_topology`],
    /// plus control-plan commit failures.
    #[allow(clippy::too_many_arguments)]
    pub async fn revoke_retention_lease_topology_with_plan(
        &self,
        cache_id: i64,
        lease_id: &str,
        expected_root_version: i64,
        expected_epoch: i64,
        mutation_id: &str,
        actor: &str,
        now: i64,
        plan_commit: &AtomicPlanCommit<'_>,
    ) -> Result<RetentionLeaseRecord> {
        self.revoke_retention_lease_topology_inner(
            cache_id,
            lease_id,
            expected_root_version,
            expected_epoch,
            mutation_id,
            actor,
            now,
            Some(plan_commit),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn revoke_retention_lease_topology_inner(
        &self,
        cache_id: i64,
        lease_id: &str,
        expected_root_version: i64,
        expected_epoch: i64,
        mutation_id: &str,
        actor: &str,
        now: i64,
        plan_commit: Option<&AtomicPlanCommit<'_>>,
    ) -> Result<RetentionLeaseRecord> {
        validate_stable_key(lease_id, "retention lease id")?;
        validate_stable_key(mutation_id, "lease mutation id")?;
        if expected_root_version <= 0 || expected_epoch < 0 || actor.trim().is_empty() {
            bail!("lease revocation requires valid expected versions and actor");
        }
        let mut statements = Vec::with_capacity(6);
        if let Some(commit) = plan_commit {
            statements.push(Self::atomic_commit_topology_plan_statement(commit)?);
        }
        statements.extend([
            epoch_update_statement(
                cache_id,
                expected_epoch,
                mutation_id,
                "root_generation = root_generation + 1",
            ),
            Statement::new(
                "UPDATE retention_leases SET state = 'revoked', revoked_by = ?2,
                   revoked_at = ?3, resource_version = resource_version + 1
                 WHERE id = ?1 AND state = 'active'
                   AND EXISTS (SELECT 1 FROM manual_retention_roots root
                     JOIN manual_retention_lease_heads head
                       ON head.manual_retention_root_id = root.id
                     WHERE root.id = manual_retention_root_id
                       AND root.cache_id = ?4 AND head.current_lease_id = ?1
                       AND root.resource_version = ?5 AND root.deleted_at IS NULL)",
                vals![lease_id, actor, now, cache_id, expected_root_version],
            )
            .expecting(1),
            Statement::new(
                "UPDATE manual_retention_roots
                 SET resource_version = resource_version + 1
                 WHERE cache_id = ?1 AND resource_version = ?3
                   AND EXISTS (SELECT 1 FROM manual_retention_lease_heads head
                     WHERE head.manual_retention_root_id = manual_retention_roots.id
                       AND head.current_lease_id = ?2)
                   AND EXISTS (SELECT 1 FROM retention_leases
                     WHERE id = ?2 AND state = 'revoked')",
                vals![cache_id, lease_id, expected_root_version],
            )
            .expecting(1),
            Statement::new(
                "DELETE FROM manual_retention_lease_heads
                 WHERE cache_id = ?1 AND current_lease_id = ?2
                   AND EXISTS (SELECT 1 FROM retention_leases
                     WHERE id = ?2 AND state = 'revoked')",
                vals![cache_id, lease_id],
            )
            .expecting(1),
            epoch_assertion_statement(
                mutation_id,
                cache_id,
                expected_epoch,
                "root",
                now,
                &format!(
                    "EXISTS (SELECT 1 FROM retention_leases lease JOIN manual_retention_roots root ON root.id = lease.manual_retention_root_id WHERE lease.id = '{}' AND lease.state = 'revoked' AND root.cache_id = {} AND NOT EXISTS (SELECT 1 FROM manual_retention_lease_heads head WHERE head.manual_retention_root_id = root.id))",
                    sql_literal(lease_id),
                    cache_id
                ),
            ),
        ]);
        self.backend.checked_batch(&statements).await?;
        self.retention_lease(lease_id)
            .await?
            .context("revoked retention lease disappeared")
    }

    /// Logically deletes a manual root and clears its exact active protection.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid input, a stale root/epoch, or database
    /// failure.
    #[allow(clippy::too_many_arguments)]
    pub async fn delete_manual_retention_root_topology(
        &self,
        cache_id: i64,
        root_id: &str,
        expected_root_version: i64,
        expected_epoch: i64,
        mutation_id: &str,
        actor: &str,
        now: i64,
    ) -> Result<()> {
        self.delete_manual_retention_root_topology_inner(
            cache_id,
            root_id,
            expected_root_version,
            expected_epoch,
            mutation_id,
            actor,
            now,
            None,
        )
        .await
    }

    /// Logically deletes a manual retention root and atomically commits its
    /// reviewing control plan in one checked SQL batch.
    ///
    /// # Errors
    ///
    /// Returns the same errors as
    /// [`Self::delete_manual_retention_root_topology`], plus control-plan
    /// commit failures.
    #[allow(clippy::too_many_arguments)]
    pub async fn delete_manual_retention_root_topology_with_plan(
        &self,
        cache_id: i64,
        root_id: &str,
        expected_root_version: i64,
        expected_epoch: i64,
        mutation_id: &str,
        actor: &str,
        now: i64,
        plan_commit: &AtomicPlanCommit<'_>,
    ) -> Result<()> {
        self.delete_manual_retention_root_topology_inner(
            cache_id,
            root_id,
            expected_root_version,
            expected_epoch,
            mutation_id,
            actor,
            now,
            Some(plan_commit),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn delete_manual_retention_root_topology_inner(
        &self,
        cache_id: i64,
        root_id: &str,
        expected_root_version: i64,
        expected_epoch: i64,
        mutation_id: &str,
        actor: &str,
        now: i64,
        plan_commit: Option<&AtomicPlanCommit<'_>>,
    ) -> Result<()> {
        validate_stable_key(root_id, "manual retention root id")?;
        validate_stable_key(mutation_id, "root mutation id")?;
        if expected_root_version <= 0 || expected_epoch < 0 || actor.trim().is_empty() {
            bail!("root deletion requires valid expected versions and actor");
        }
        let mut statements = Vec::with_capacity(6);
        if let Some(commit) = plan_commit {
            statements.push(Self::atomic_commit_topology_plan_statement(commit)?);
        }
        statements.extend([
            epoch_update_statement(
                cache_id,
                expected_epoch,
                mutation_id,
                "root_generation = root_generation + 1",
            ),
            Statement::new(
                "UPDATE retention_leases SET state = 'revoked', revoked_by = ?4,
                   revoked_at = ?5, resource_version = resource_version + 1
                 WHERE id = (SELECT head.current_lease_id
                   FROM manual_retention_roots root
                   JOIN manual_retention_lease_heads head
                     ON head.manual_retention_root_id = root.id
                   WHERE root.id = ?1 AND root.cache_id = ?2
                     AND root.resource_version = ?3 AND root.deleted_at IS NULL)
                   AND state = 'active'",
                vals![root_id, cache_id, expected_root_version, actor, now],
            )
            .unchecked(),
            Statement::new(
                "DELETE FROM manual_retention_lease_heads
                 WHERE manual_retention_root_id = ?1 AND cache_id = ?2",
                vals![root_id, cache_id],
            )
            .unchecked(),
            Statement::new(
                "UPDATE manual_retention_roots SET deleted_at = ?4,
                   resource_version = resource_version + 1
                 WHERE id = ?1 AND cache_id = ?2 AND resource_version = ?3
                   AND deleted_at IS NULL",
                vals![root_id, cache_id, expected_root_version, now],
            )
            .expecting(1),
            epoch_assertion_statement(
                mutation_id,
                cache_id,
                expected_epoch,
                "root",
                now,
                &format!(
                    "EXISTS (SELECT 1 FROM manual_retention_roots WHERE id = '{}' AND cache_id = {} AND deleted_at = {} AND NOT EXISTS (SELECT 1 FROM manual_retention_lease_heads head WHERE head.manual_retention_root_id = manual_retention_roots.id))",
                    sql_literal(root_id),
                    cache_id,
                    now
                ),
            ),
        ]);
        self.backend.checked_batch(&statements).await
    }

    /// Returns one stable manual retention root.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn manual_retention_root(
        &self,
        cache_id: i64,
        root_id: &str,
    ) -> Result<Option<ManualRetentionRootRecord>> {
        self.backend
            .query_opt(
                "SELECT root.id, root.cache_id, root.store_hash,
                 root.protection_kind, head.current_lease_id, root.reason,
                 root.owner_kind, root.owner_id, root.created_by, root.created_at,
                 root.deleted_at, root.resource_version FROM manual_retention_roots root
                 LEFT JOIN manual_retention_lease_heads head
                   ON head.manual_retention_root_id = root.id
                 WHERE root.cache_id = ?1 AND root.id = ?2",
                &vals![cache_id, root_id],
            )
            .await?
            .map(|row| row_to_manual_retention_root(&row))
            .transpose()
    }

    /// Returns one immutable lease-history row.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn retention_lease(&self, lease_id: &str) -> Result<Option<RetentionLeaseRecord>> {
        self.backend
            .query_opt(
                "SELECT id, manual_retention_root_id, begins_at, expires_at,
                 renewed_from_lease_id, state, renewed_by, renewed_at,
                 revoked_by, revoked_at, resource_version
                 FROM retention_leases WHERE id = ?1",
                &vals![lease_id],
            )
            .await?
            .map(|row| row_to_retention_lease(&row))
            .transpose()
    }

    /// Lists only reasons active at the supplied GC cutoff.
    ///
    /// Current complete refresh generations are entry points. Parent refreshes
    /// participate only while their child's grace is live. Manual and leased
    /// roots are checked against the current root and lease heads.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn active_cache_root_reasons(
        &self,
        cache_id: i64,
        cutoff_at: i64,
    ) -> Result<Vec<CacheRootReasonRecord>> {
        let rows = self
            .backend
            .query(
                "WITH RECURSIVE active_refreshes(refresh_id, subscription_id) AS (
                   SELECT head.current_refresh_id, sub.id
                   FROM cache_retention_subscriptions sub
                   JOIN cache_retention_refresh_heads head
                     ON head.subscription_id = sub.id
                   WHERE sub.cache_id = ?1
                     AND ((enabled = 1 AND retired_at IS NULL)
                       OR (retired_at IS NOT NULL
                         AND retired_at + removal_grace_secs > ?2))
                   UNION ALL
                   SELECT parent.refresh_id, parent.subscription_id
                   FROM active_refreshes active
                   JOIN cache_retention_refreshes child
                     ON child.refresh_id = active.refresh_id
                   JOIN cache_retention_refreshes parent
                     ON parent.refresh_id = child.parent_refresh_id
                   WHERE child.parent_grace_until > ?2
                     AND parent.state = 'complete'
                 )
                 SELECT r.id, r.cache_id, r.registry_id, r.store_hash,
                   r.reason_key, r.source_kind, r.refresh_id,
                   r.retention_subscription_id, r.manual_retention_root_id,
                   r.retention_lease_id, r.release_id,
                   release_provenance.release_snapshot_id,
                   r.channel_id, r.partition_bucket, r.source_ref,
                   r.source_revision, r.expires_at, r.refreshed_at
                 FROM cache_root_reasons r
                 LEFT JOIN manual_retention_roots root
                   ON root.id = r.manual_retention_root_id
                 LEFT JOIN retention_leases lease
                   ON lease.id = r.retention_lease_id
                 LEFT JOIN manual_retention_lease_heads lease_head
                   ON lease_head.manual_retention_root_id = root.id
                 LEFT JOIN cache_root_release_provenance release_provenance
                   ON release_provenance.root_reason_id = r.id
                 WHERE r.cache_id = ?1
                   AND (r.expires_at IS NULL OR r.expires_at > ?2)
                   AND ((r.refresh_id IS NOT NULL AND EXISTS (
                         SELECT 1 FROM active_refreshes active
                         WHERE active.refresh_id = r.refresh_id))
                     OR (r.source_kind = 'manual' AND root.deleted_at IS NULL
                         AND root.protection_kind = 'indefinite')
                     OR (r.source_kind = 'lease' AND root.deleted_at IS NULL
                         AND root.protection_kind = 'leased'
                         AND lease_head.current_lease_id = lease.id
                         AND lease.state = 'active'
                         AND lease.begins_at <= ?2 AND lease.expires_at > ?2))
                 ORDER BY r.store_hash, r.source_kind, r.reason_key, r.id",
                &vals![cache_id, cutoff_at],
            )
            .await?;
        rows.iter().map(row_to_cache_root_reason).collect()
    }

    /// Lists manual retention roots, including retained deletion history.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn list_manual_retention_roots_topology(
        &self,
        cache_id: i64,
    ) -> Result<Vec<ManualRetentionRootRecord>> {
        self.backend
            .query(
                "SELECT root.id, root.cache_id, root.store_hash,
                   root.protection_kind, lease_head.current_lease_id,
                   root.reason, root.owner_kind, root.owner_id, root.created_by,
                   root.created_at, root.deleted_at, root.resource_version
                 FROM manual_retention_roots root
                 LEFT JOIN manual_retention_lease_heads lease_head
                   ON lease_head.manual_retention_root_id = root.id
                 WHERE root.cache_id = ?1
                 ORDER BY root.created_at DESC, root.id",
                &vals![cache_id],
            )
            .await?
            .iter()
            .map(row_to_manual_retention_root)
            .collect()
    }
}

const RETENTION_SUBSCRIPTION_COLUMNS: &str = "subscription.id, subscription.cache_id, \
    subscription.registry_id, subscription.selector_json, subscription.selector_digest, \
    subscription.removal_grace_secs, subscription.exposure_acknowledged_at, \
    subscription.enabled, subscription.last_successful_revision, \
    subscription.last_refresh_at, head.current_refresh_id, subscription.refresh_state, \
    subscription.refresh_error, subscription.retired_at, subscription.resource_version, \
    subscription.created_at, subscription.updated_at";

fn row_to_cache_retention_subscription(row: &Row) -> Result<CacheRetentionSubscriptionRecord> {
    Ok(CacheRetentionSubscriptionRecord {
        id: row.get(0)?,
        cache_id: row.get(1)?,
        registry_id: row.get(2)?,
        selector_json: row.get(3)?,
        selector_digest: row.get(4)?,
        removal_grace_secs: row.get(5)?,
        exposure_acknowledged_at: row.get(6)?,
        enabled: row.get(7)?,
        last_successful_revision: row.get(8)?,
        last_refresh_at: row.get(9)?,
        current_refresh_id: row.get(10)?,
        refresh_state: row.get(11)?,
        refresh_error: row.get(12)?,
        retired_at: row.get(13)?,
        resource_version: row.get(14)?,
        created_at: row.get(15)?,
        updated_at: row.get(16)?,
    })
}

fn row_to_manual_retention_root(row: &Row) -> Result<ManualRetentionRootRecord> {
    Ok(ManualRetentionRootRecord {
        id: row.get(0)?,
        cache_id: row.get(1)?,
        store_hash: row.get(2)?,
        protection_kind: row.get(3)?,
        current_lease_id: row.get(4)?,
        reason: row.get(5)?,
        owner_kind: row.get(6)?,
        owner_id: row.get(7)?,
        created_by: row.get(8)?,
        created_at: row.get(9)?,
        deleted_at: row.get(10)?,
        resource_version: row.get(11)?,
    })
}

fn row_to_retention_lease(row: &Row) -> Result<RetentionLeaseRecord> {
    Ok(RetentionLeaseRecord {
        id: row.get(0)?,
        manual_retention_root_id: row.get(1)?,
        begins_at: row.get(2)?,
        expires_at: row.get(3)?,
        renewed_from_lease_id: row.get(4)?,
        state: row.get(5)?,
        renewed_by: row.get(6)?,
        renewed_at: row.get(7)?,
        revoked_by: row.get(8)?,
        revoked_at: row.get(9)?,
        resource_version: row.get(10)?,
    })
}

fn row_to_cache_root_reason(row: &Row) -> Result<CacheRootReasonRecord> {
    Ok(CacheRootReasonRecord {
        id: row.get(0)?,
        cache_id: row.get(1)?,
        registry_id: row.get(2)?,
        store_hash: row.get(3)?,
        reason_key: row.get(4)?,
        source_kind: row.get(5)?,
        refresh_id: row.get(6)?,
        retention_subscription_id: row.get(7)?,
        manual_retention_root_id: row.get(8)?,
        retention_lease_id: row.get(9)?,
        release_id: row.get(10)?,
        release_snapshot_id: row.get(11)?,
        channel_id: row.get(12)?,
        partition_bucket: row.get(13)?,
        source_ref: row.get(14)?,
        source_revision: row.get(15)?,
        expires_at: row.get(16)?,
        refreshed_at: row.get(17)?,
    })
}
