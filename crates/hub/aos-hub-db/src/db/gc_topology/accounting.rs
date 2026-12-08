//! Aggregate cache usage, instance cache metrics, and GC plan logical accounting queries.

use anyhow::{Context, Result};

use crate::db::Database;

use super::types::{CacheMetrics, CacheUsage};

impl Database {
    /// Returns aggregate logical usage for one binary cache.
    ///
    /// The normalized object graph is authoritative, so this value is derived
    /// directly instead of being maintained as a second mutable counter.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn cache_usage(&self, cache_id: i64) -> Result<CacheUsage> {
        let row = self
            .backend
            .query_opt(
                "SELECT COALESCE(SUM(file_size), 0), COUNT(*),
                        COALESCE(MAX(published_at), 0)
                 FROM cache_objects
                 WHERE cache_id = ?1 AND lifecycle_state = 'active'",
                &vals![cache_id],
            )
            .await?
            .context("cache usage aggregate returned no row")?;
        Ok(CacheUsage {
            used_bytes: row.get(0)?,
            object_count: row.get(1)?,
            updated_at: row.get(2)?,
        })
    }

    /// Returns instance-wide cache and garbage-collection metrics.
    ///
    /// Live-cache filtering matches the serving inventory: a cache is excluded
    /// after either the cache itself or its owning organization is soft-deleted.
    /// GC counters come from final topology operations and confirmed physical
    /// deletion jobs rather than the removed pre-cutover run ledger.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn cache_metrics(&self) -> Result<CacheMetrics> {
        const LIVE_CACHE: &str = "cache.deleted_at IS NULL AND \
             (cache.org_id IS NULL OR NOT EXISTS (SELECT 1 FROM orgs org \
              WHERE org.id = cache.org_id AND org.deleted_at IS NOT NULL))";

        let cache_count = self
            .backend
            .query_opt(
                &format!("SELECT COUNT(*) FROM binary_caches cache WHERE {LIVE_CACHE}"),
                &[],
            )
            .await?
            .context("cache metric aggregate returned no row")?
            .get(0)?;
        let usage = self
            .backend
            .query_opt(
                &format!(
                    "SELECT COUNT(*), COALESCE(SUM(object.file_size), 0) \
                     FROM cache_objects object \
                     JOIN binary_caches cache ON cache.id = object.cache_id \
                     WHERE object.lifecycle_state = 'active' AND {LIVE_CACHE}"
                ),
                &[],
            )
            .await?
            .context("cache object metric aggregate returned no row")?;
        let operations = self
            .backend
            .query_opt(
                "SELECT COALESCE(SUM(CASE WHEN state = 'succeeded' THEN 1 ELSE 0 END), 0), \
                        COALESCE(SUM(CASE WHEN state = 'failed' THEN 1 ELSE 0 END), 0) \
                 FROM topology_operations WHERE operation_kind = 'cache_gc'",
                &[],
            )
            .await?
            .context("cache GC operation metric aggregate returned no row")?;
        let reclaimed = self
            .backend
            .query_opt(
                "SELECT COALESCE(SUM(confirmed_reclaimed_bytes), 0) \
                 FROM object_deletion_jobs WHERE state = 'succeeded'",
                &[],
            )
            .await?
            .context("cache GC reclaimed-byte aggregate returned no row")?
            .get(0)?;

        Ok(CacheMetrics {
            cache_count,
            object_count: usage.get(0)?,
            used_bytes: usage.get(1)?,
            gc_runs_ok: operations.get(0)?,
            gc_runs_failed: operations.get(1)?,
            gc_freed_bytes: reclaimed,
        })
    }

    /// Returns exact logical accounting captured by a persisted GC plan.
    ///
    /// The tuple is `(scanned, retained, tombstoned, logical_bytes)`.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted accounting.
    pub async fn cache_gc_plan_accounting(
        &self,
        cache_id: i64,
        plan_id: &str,
    ) -> Result<Option<(i64, i64, i64, i64)>> {
        self.backend
            .query_opt(
                "SELECT generation.scanned_object_count,
                   generation.marked_object_count,
                   (SELECT COUNT(*) FROM cache_gc_plan_objects candidate
                     WHERE candidate.cache_id = plan.cache_id
                       AND candidate.plan_id = plan.plan_id),
                   (SELECT COALESCE(SUM(candidate.logical_bytes), 0)
                     FROM cache_gc_plan_objects candidate
                     WHERE candidate.cache_id = plan.cache_id
                       AND candidate.plan_id = plan.plan_id)
                 FROM cache_gc_plans plan
                 JOIN cache_gc_generations generation
                   ON generation.generation_id = plan.generation_id
                  AND generation.cache_id = plan.cache_id
                 WHERE plan.cache_id = ?1 AND plan.plan_id = ?2",
                &vals![cache_id, plan_id],
            )
            .await?
            .map(|row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))
            .transpose()
    }
}
