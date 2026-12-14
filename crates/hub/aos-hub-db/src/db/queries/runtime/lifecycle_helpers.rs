//! Lifecycle helpers in the runtime capability.

use super::*;

impl Database {
    /// Rejects databases whose `hub_schema_identity` or persisted
    /// `minimum_serving_generation` has drifted outside this binary's
    /// [`ServingVersionWindow`](crate::backend::schema_lineage::ServingVersionWindow).
    ///
    /// # Errors
    ///
    /// Returns an error if `hub_schema_identity` is missing, malformed, or
    /// incompatible with the binary's serving window, if
    /// `minimum_serving_generation` exceeds this binary's `target_version`, or
    /// on database failure.
    pub async fn require_schema_identity(&self) -> Result<()> {
        let rows = self
            .backend
            .query("SELECT identity FROM hub_schema_identity", &[])
            .await
            .context("database predates the first stable production baseline")?;
        anyhow::ensure!(
            rows.len() == 1,
            "Hub schema identity ledger must contain exactly one row"
        );
        let identity: String = rows[0].get(0)?;
        let window = crate::backend::schema_lineage::ServingVersionWindow::from_env()?;
        anyhow::ensure!(
            crate::backend::schema_lineage::is_compatible_serving_identity(
                &identity,
                window.max_compatible_version
            ),
            "unsupported Hub schema identity '{identity}'; expected lineage '{SCHEMA_LINEAGE}'"
        );
        if let Some(floor) = self.minimum_serving_generation().await? {
            anyhow::ensure!(
                window.target_version >= floor,
                "binary schema generation {} is below database minimum_serving_generation {}",
                window.target_version,
                floor
            );
        }
        Ok(())
    }

    /// Reads the persisted `minimum_serving_generation` floor from
    /// `instance_config`, if set (`LIFE-1`, `LIFE-2`).
    ///
    /// # Errors
    ///
    /// Returns an error if the stored value is malformed or on database
    /// failure.
    pub async fn minimum_serving_generation(&self) -> Result<Option<usize>> {
        let Some(raw) = self
            .instance_config_get(
                crate::backend::schema_lineage::MINIMUM_SERVING_GENERATION_CONFIG_KEY,
            )
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(
            crate::backend::schema_lineage::parse_minimum_serving_generation(&raw)?,
        ))
    }

    /// Monotonically raises the persisted `minimum_serving_generation` floor
    /// (`LIFE-1`, `LIFE-2`).
    ///
    /// Refuses lowering the floor or raising it beyond `MIGRATIONS.len()`.
    ///
    /// # Errors
    ///
    /// Returns an error if `new_floor` is zero, exceeds `MIGRATIONS.len()`,
    /// regresses below the persisted floor, or on database failure.
    pub async fn raise_minimum_serving_generation(&self, new_floor: usize) -> Result<usize> {
        anyhow::ensure!(
            (1..=MIGRATIONS.len()).contains(&new_floor),
            "minimum_serving_generation {new_floor} must be within 1..={}",
            MIGRATIONS.len()
        );
        if let Some(current) = self.minimum_serving_generation().await? {
            anyhow::ensure!(
                new_floor >= current,
                "minimum_serving_generation {new_floor} must not regress below {current}"
            );
        }
        self.instance_config_set(
            crate::backend::schema_lineage::MINIMUM_SERVING_GENERATION_CONFIG_KEY,
            &new_floor.to_string(),
        )
        .await?;
        Ok(new_floor)
    }

    /// The SQL dialect of the underlying backend.
    pub(in crate::db) fn dialect(&self) -> Dialect {
        self.backend.dialect()
    }

    pub(in crate::db) async fn migrate(&self) -> Result<()> {
        // The driver admits lineage before even creating bookkeeping tables,
        // under the same connection/lock used for the canonical forward writes.
        self.backend.migrate_schema().await?;
        let guard = self.backend.acquire_backfill_lock().await?;
        let backfill_result = async {
            self.backfill_mirror_import_index().await?;
            self.backfill_binding_identity_reservations().await?;
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if let Some(guard) = guard {
            let release_result = guard.release().await;
            backfill_result?;
            release_result?;
        } else {
            backfill_result?;
        }
        Ok(())
    }

    /// Returns the current maximum `id` in `table`, or `0` when it is empty.
    ///
    /// Used to allocate surrogate ids client-side before a batch insert, so the
    /// batch carries no mid-flight `last_insert_rowid` round-trip (the seam the
    /// native backends and Worker HubDb share). `table` must be a trusted
    /// literal — it is interpolated directly into the query.
    ///
    /// # Errors
    ///
    /// Returns an error on database failure.
    pub(in crate::db) async fn max_id(&self, table: &str) -> Result<i64> {
        let row = self
            .backend
            .query_opt(&format!("SELECT COALESCE(MAX(id), 0) FROM {table}"), &[])
            .await?
            .context("COALESCE(MAX(id), 0) returned no row")?;
        row.get(0)
    }
}
