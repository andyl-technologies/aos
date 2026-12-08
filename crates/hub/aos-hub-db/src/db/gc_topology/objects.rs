//! Read queries and access-observation updates for normalized and surface cache objects.

use anyhow::{bail, Result};

use crate::db::{Database, SurfaceObjectRecord};
use crate::value::Row;

use super::types::{
    row_to_cache_gc_state, CacheGcStateRecord, CacheObjectRecord,
    ACCESS_OBSERVATION_DEBOUNCE_SECS, CACHE_OBJECT_RECORD_COLUMNS,
};

impl Database {
    /// Returns the cache-wide GC concurrency state.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn cache_gc_topology_state(
        &self,
        cache_id: i64,
    ) -> Result<Option<CacheGcStateRecord>> {
        self.backend
            .query_opt(
                "SELECT state.cache_id, state.epoch, state.epoch_owner_token,
                 state.root_generation, state.object_graph_generation,
                 state.inventory_generation, state.topology_generation,
                 head.current_mark_generation_id, state.destructive_enabled,
                 state.resource_version
                 FROM cache_gc_state state
                 JOIN cache_gc_heads head ON head.cache_id = state.cache_id
                 WHERE state.cache_id = ?1",
                &vals![cache_id],
            )
            .await?
            .map(|row| row_to_cache_gc_state(&row))
            .transpose()
    }

    /// Returns one active logical cache object from the normalized graph.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn normalized_cache_object(
        &self,
        cache_id: i64,
        store_hash: &str,
    ) -> Result<Option<CacheObjectRecord>> {
        let row = self
            .backend
            .query_opt(
                &format!(
                    "SELECT {CACHE_OBJECT_RECORD_COLUMNS}
                     FROM cache_objects object
                     JOIN surface_objects nar
                       ON nar.id = object.nar_surface_object_id
                      AND nar.cache_id = object.cache_id
                     WHERE object.cache_id = ?1 AND object.store_hash = ?2
                       AND object.lifecycle_state = 'active'"
                ),
                &vals![cache_id, store_hash],
            )
            .await?;
        match row {
            Some(row) => Ok(Some(self.cache_object_record_from_row(&row).await?)),
            None => Ok(None),
        }
    }

    /// Returns one tombstoned logical cache object eligible for exact reactivation.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn tombstoned_cache_object(
        &self,
        cache_id: i64,
        store_hash: &str,
    ) -> Result<Option<CacheObjectRecord>> {
        let row = self
            .backend
            .query_opt(
                &format!(
                    "SELECT {CACHE_OBJECT_RECORD_COLUMNS}
                     FROM cache_objects object
                     JOIN surface_objects nar
                       ON nar.id = object.nar_surface_object_id
                      AND nar.cache_id = object.cache_id
                     WHERE object.cache_id = ?1 AND object.store_hash = ?2
                       AND object.lifecycle_state = 'tombstoned'"
                ),
                &vals![cache_id, store_hash],
            )
            .await?;
        match row {
            Some(row) => Ok(Some(self.cache_object_record_from_row(&row).await?)),
            None => Ok(None),
        }
    }

    /// Lists active logical cache objects from the normalized graph.
    ///
    /// A negative limit requests the complete active inventory.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn list_normalized_cache_objects(
        &self,
        cache_id: i64,
        limit: i64,
    ) -> Result<Vec<CacheObjectRecord>> {
        let sql = if limit < 0 {
            format!(
                "SELECT {CACHE_OBJECT_RECORD_COLUMNS}
                 FROM cache_objects object
                 JOIN surface_objects nar
                   ON nar.id = object.nar_surface_object_id
                  AND nar.cache_id = object.cache_id
                 WHERE object.cache_id = ?1 AND object.lifecycle_state = 'active'
                 ORDER BY object.store_name, object.id"
            )
        } else {
            format!(
                "SELECT {CACHE_OBJECT_RECORD_COLUMNS}
                 FROM cache_objects object
                 JOIN surface_objects nar
                   ON nar.id = object.nar_surface_object_id
                  AND nar.cache_id = object.cache_id
                 WHERE object.cache_id = ?1 AND object.lifecycle_state = 'active'
                 ORDER BY object.store_name, object.id LIMIT ?2"
            )
        };
        let rows = if limit < 0 {
            self.backend.query(&sql, &vals![cache_id]).await?
        } else {
            self.backend.query(&sql, &vals![cache_id, limit]).await?
        };
        let mut objects = Vec::with_capacity(rows.len());
        for row in &rows {
            objects.push(self.cache_object_record_from_row(row).await?);
        }
        Ok(objects)
    }

    /// Lists every logical surface object owned by a binary cache.
    ///
    /// This includes tombstoned objects and objects shared by more than one
    /// logical narinfo, so an inventory publication never drops their physical
    /// presence merely because they are absent from the active browse graph.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn list_cache_surface_objects(
        &self,
        cache_id: i64,
    ) -> Result<Vec<SurfaceObjectRecord>> {
        self.backend
            .query(
                &format!(
                    "SELECT {} FROM surface_objects
                     WHERE cache_id = ?1 ORDER BY id",
                    crate::db::SURFACE_OBJECT_COLUMNS
                ),
                &vals![cache_id],
            )
            .await?
            .iter()
            .map(crate::db::row_to_surface_object)
            .collect()
    }

    /// Lists logical surface objects owned by a binary cache for an exact page of keys.
    ///
    /// Bounded cache rescans use this instead of loading every `surface_objects`
    /// row for the whole cache into memory.
    ///
    /// # Errors
    ///
    /// Returns an error for an oversized key batch, database failure, or
    /// malformed persisted data.
    pub async fn list_cache_surface_objects_by_keys(
        &self,
        cache_id: i64,
        object_keys: &[String],
    ) -> Result<Vec<SurfaceObjectRecord>> {
        if object_keys.is_empty() {
            return Ok(Vec::new());
        }
        if object_keys.len() > 500 {
            bail!("cache surface-object key lookup exceeds 500 keys");
        }
        let placeholders = (0..object_keys.len())
            .map(|index| format!("?{}", index + 2))
            .collect::<Vec<_>>()
            .join(", ");
        let mut params = Vec::with_capacity(object_keys.len() + 1);
        params.push(crate::value::Value::Int(cache_id));
        for key in object_keys {
            params.push(crate::value::Value::Text(key.clone()));
        }
        self.backend
            .query(
                &format!(
                    "SELECT {} FROM surface_objects
                     WHERE cache_id = ?1 AND object_key IN ({placeholders})
                     ORDER BY id",
                    crate::db::SURFACE_OBJECT_COLUMNS
                ),
                &params,
            )
            .await?
            .iter()
            .map(crate::db::row_to_surface_object)
            .collect()
    }

    /// Lists prior placement evidence for an exact page of surface object ids.
    ///
    /// Bounded cache rescans use this to check reuse criteria without retaining
    /// the entire placement's `object_placements` table in memory.
    ///
    /// # Errors
    ///
    /// Returns an error for an oversized object-id batch, database failure, or
    /// malformed persisted data.
    pub async fn reusable_placement_scan_evidence_for_objects(
        &self,
        placement_id: i64,
        surface_object_ids: &[i64],
    ) -> Result<Vec<crate::db::ReusablePlacementEvidence>> {
        if surface_object_ids.is_empty() {
            return Ok(Vec::new());
        }
        if surface_object_ids.len() > 500 {
            bail!("reusable placement evidence lookup exceeds 500 objects");
        }
        let placeholders = (0..surface_object_ids.len())
            .map(|index| format!("?{}", index + 2))
            .collect::<Vec<_>>()
            .join(", ");
        let mut params = Vec::with_capacity(surface_object_ids.len() + 1);
        params.push(crate::value::Value::Int(placement_id));
        for id in surface_object_ids {
            params.push(crate::value::Value::Int(*id));
        }
        self.backend
            .query(
                &format!(
                    "SELECT surface_object_id, state, observed_hash, observed_size, etag, provider_version
                     FROM object_placements
                     WHERE placement_id = ?1 AND surface_object_id IN ({placeholders})
                     ORDER BY surface_object_id"
                ),
                &params,
            )
            .await?
            .iter()
            .map(|row| {
                Ok(crate::db::ReusablePlacementEvidence {
                    surface_object_id: row.get(0)?,
                    state: row.get(1)?,
                    observed_hash: row.get(2)?,
                    observed_size: row.get(3)?,
                    etag: row.get(4)?,
                    provider_version: row.get(5)?,
                })
            })
            .collect()
    }

    /// Records a debounced serving-path access observation for a cache object.
    ///
    /// Access recency is advisory input to future eviction ordering; retention
    /// roots remain the correctness boundary. Missing objects and observations
    /// inside the debounce window are intentional no-ops.
    ///
    /// # Errors
    ///
    /// Returns an error for a negative timestamp or database failure.
    pub async fn touch_cache_object(
        &self,
        cache_id: i64,
        store_hash: &str,
        observed_at: i64,
    ) -> Result<()> {
        if observed_at < 0 {
            bail!("cache access observation time cannot be negative");
        }
        let stale_before = observed_at.saturating_sub(ACCESS_OBSERVATION_DEBOUNCE_SECS);
        self.backend
            .execute(
                "UPDATE cache_objects
                 SET last_access_observed_at = ?3, last_access_source = 'serving_read'
                 WHERE cache_id = ?1 AND store_hash = ?2
                   AND lifecycle_state = 'active'
                   AND (last_access_observed_at IS NULL OR last_access_observed_at < ?4)",
                &vals![cache_id, store_hash, observed_at, stale_before],
            )
            .await?;
        Ok(())
    }


    /// Searches active logical cache objects by name, hash, or deriver.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure or malformed persisted data.
    pub async fn search_normalized_cache_objects(
        &self,
        cache_id: i64,
        query: &str,
        limit: i64,
    ) -> Result<Vec<CacheObjectRecord>> {
        let like = format!("%{query}%");
        let sql = if limit < 0 {
            format!(
                "SELECT {CACHE_OBJECT_RECORD_COLUMNS}
                     FROM cache_objects object
                     JOIN surface_objects nar
                       ON nar.id = object.nar_surface_object_id
                      AND nar.cache_id = object.cache_id
                     WHERE object.cache_id = ?1 AND object.lifecycle_state = 'active'
                       AND (object.store_name LIKE ?2 OR object.store_hash LIKE ?2
                         OR object.deriver LIKE ?2)
                     ORDER BY object.store_name, object.id"
            )
        } else {
            format!(
                "SELECT {CACHE_OBJECT_RECORD_COLUMNS}
                     FROM cache_objects object
                     JOIN surface_objects nar
                       ON nar.id = object.nar_surface_object_id
                      AND nar.cache_id = object.cache_id
                     WHERE object.cache_id = ?1 AND object.lifecycle_state = 'active'
                       AND (object.store_name LIKE ?2 OR object.store_hash LIKE ?2
                         OR object.deriver LIKE ?2)
                     ORDER BY object.store_name, object.id LIMIT ?3"
            )
        };
        let rows = if limit < 0 {
            self.backend.query(&sql, &vals![cache_id, like]).await?
        } else {
            self.backend
                .query(&sql, &vals![cache_id, like, limit])
                .await?
        };
        let mut objects = Vec::with_capacity(rows.len());
        for row in &rows {
            objects.push(self.cache_object_record_from_row(row).await?);
        }
        Ok(objects)
    }

    async fn cache_object_record_from_row(&self, row: &Row) -> Result<CacheObjectRecord> {
        let cache_id: i64 = row.get(1)?;
        let object_id: i64 = row.get(0)?;
        let reference_rows = self
            .backend
            .query(
                "SELECT referenced_store_hash FROM cache_object_references
                 WHERE cache_id = ?1 AND cache_object_id = ?2
                 ORDER BY referenced_store_hash",
                &vals![cache_id, object_id],
            )
            .await?;
        let references = reference_rows
            .iter()
            .map(|reference| reference.get(0))
            .collect::<Result<Vec<String>>>()?;
        Ok(CacheObjectRecord {
            id: object_id,
            cache_id,
            store_hash: row.get(2)?,
            store_name: row.get(3)?,
            narinfo_surface_object_id: row.get(4)?,
            nar_surface_object_id: row.get(5)?,
            nar_url: row.get(6)?,
            nar_hash: row.get(7)?,
            nar_size: row.get(8)?,
            file_hash: row.get(9)?,
            file_size: row.get(10)?,
            compression: row.get(11)?,
            deriver: row.get(12)?,
            references,
            signature: row.get(13)?,
            content_address: row.get(14)?,
            published_at: row.get(15)?,
            last_access_observed_at: row.get(16)?,
            resource_version: row.get(17)?,
        })
    }
}
