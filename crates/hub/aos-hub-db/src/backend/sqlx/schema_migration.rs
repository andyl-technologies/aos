//! Holds the actual driver migration lock across lineage admission and writes.

#[cfg(feature = "mysql")]
mod mysql;
#[cfg(feature = "postgres")]
mod postgres;

use anyhow::{Context, Result, ensure};
use sqlx::{Row as _, SqliteConnection};

use super::{SqlxBackend, begin_sqlite_write};
use crate::backend::schema_lineage::MAX_SCHEMA_BYTES;
use crate::backend::schema_lineage::MAX_SCHEMA_DEFINITION_BYTES;
use crate::backend::schema_lineage::MAX_SCHEMA_IDENTIFIER_BYTES;
use crate::backend::schema_lineage::MAX_SCHEMA_IDENTITY_BYTES;
use crate::backend::schema_lineage::MAX_SCHEMA_OBJECTS;
use crate::backend::schema_lineage::MINIMUM_SERVING_GENERATION_CONFIG_KEY;
use crate::backend::schema_lineage::RESET_REQUIRED;
use crate::backend::schema_lineage::SchemaAdmission;
use crate::backend::schema_lineage::ServingVersionWindow;
use crate::backend::schema_lineage::SqliteMigrationLedger;
use crate::backend::schema_lineage::SqliteSchemaObject;
use crate::backend::schema_lineage::admit_sqlite_window_with_floor;
use crate::backend::schema_lineage::parse_minimum_serving_generation;
use crate::db::HISTORICAL_SCHEMA_IDENTITY;
use crate::db::MIGRATIONS;
use crate::db::SCHEMA_IDENTITY;
use crate::db::SCHEMA_VERSION_DDL;
use crate::dialect::Dialect;

pub(super) async fn migrate(backend: &SqlxBackend) -> Result<()> {
    let window = ServingVersionWindow::from_env()?;
    migrate_with_window(backend, window).await
}

pub(super) async fn migrate_with_window(
    backend: &SqlxBackend,
    window: ServingVersionWindow,
) -> Result<()> {
    ensure!(
        window.target_version <= MIGRATIONS.len(),
        "{RESET_REQUIRED}"
    );
    match backend {
        SqlxBackend::Sqlite(pool) => {
            // This lock exists before the first schema-version row/table. The
            // SQLx transaction also queues rollback if this future is cancelled.
            let mut transaction = begin_sqlite_write(pool).await?;
            let admission = inspect_sqlite(&mut transaction, window)
                .await
                .context(RESET_REQUIRED)?;
            if admission.needs_migration(window.target_version) {
                if admission.applied == 0 {
                    sqlx::query(SCHEMA_VERSION_DDL)
                        .execute(&mut *transaction)
                        .await?;
                }
                for script in &MIGRATIONS[admission.applied..window.target_version] {
                    for statement in crate::backend::split_statements(script) {
                        let translated = Dialect::Sqlite.translate(&statement)?;
                        sqlx::query(&translated.sql)
                            .execute(&mut *transaction)
                            .await?;
                    }
                }
                if admission.applied == 0 {
                    let stamped =
                        sqlx::query("UPDATE hub_schema_identity SET identity=?1 WHERE identity=?2")
                            .bind(SCHEMA_IDENTITY)
                            .bind(HISTORICAL_SCHEMA_IDENTITY)
                            .execute(&mut *transaction)
                            .await?;
                    ensure!(
                        stamped.rows_affected() == 1,
                        "fresh serving identity did not settle"
                    );
                    sqlx::query("INSERT INTO schema_version(version) VALUES (?1)")
                        .bind(i64::try_from(window.target_version)?)
                        .execute(&mut *transaction)
                        .await?;
                } else {
                    let stamped = sqlx::query("UPDATE hub_schema_identity SET identity=?1")
                        .bind(SCHEMA_IDENTITY)
                        .execute(&mut *transaction)
                        .await?;
                    ensure!(
                        stamped.rows_affected() == 1,
                        "forward SQLite serving identity did not settle"
                    );
                    let updated =
                        sqlx::query("UPDATE schema_version SET version=?1 WHERE version=?2")
                            .bind(i64::try_from(window.target_version)?)
                            .bind(i64::try_from(admission.applied)?)
                            .execute(&mut *transaction)
                            .await?;
                    ensure!(
                        updated.rows_affected() == 1,
                        "forward SQLite schema version did not settle"
                    );
                }
                sqlx::query(
                    "INSERT INTO instance_config(config_key, value) VALUES (?1, ?2)
                     ON CONFLICT(config_key) DO NOTHING",
                )
                .bind(MINIMUM_SERVING_GENERATION_CONFIG_KEY)
                .bind(window.min_serving_version.to_string())
                .execute(&mut *transaction)
                .await?;
            }
            let current = inspect_sqlite(&mut transaction, window)
                .await
                .context("validating the initialized serving singleton")?;
            ensure!(
                window.admits_settled(current.applied),
                "canonical schema migration did not settle"
            );
            transaction.commit().await?;
            Ok(())
        }
        #[cfg(feature = "postgres")]
        SqlxBackend::Postgres(pool) => postgres::migrate_with_window(pool, window).await,
        #[cfg(feature = "mysql")]
        SqlxBackend::Mysql(pool) => mysql::migrate_with_window(pool, window).await,
    }
}

pub(super) async fn acquire_backfill_lock(
    backend: &SqlxBackend,
) -> Result<Option<Box<dyn crate::backend::MigrationBackfillGuard>>> {
    match backend {
        SqlxBackend::Sqlite(pool) => {
            use std::collections::BTreeMap;
            use std::sync::{Arc, LazyLock, Mutex};

            static SQLITE_BACKFILL_LOCKS: LazyLock<
                Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>,
            > = LazyLock::new(|| Mutex::new(BTreeMap::new()));

            let rows = sqlx::query("PRAGMA database_list").fetch_all(pool).await?;
            let db_file = rows
                .into_iter()
                .find_map(|row| {
                    let name: String = row.try_get(1).ok()?;
                    if name == "main" {
                        row.try_get::<String, _>(2).ok()
                    } else {
                        None
                    }
                })
                .unwrap_or_default();
            let lock_key = if db_file.is_empty() {
                format!("memory:{:p}", pool as *const sqlx::SqlitePool)
            } else {
                format!("file:{db_file}")
            };
            let lock = {
                let mut map = SQLITE_BACKFILL_LOCKS
                    .lock()
                    .map_err(|_| anyhow::anyhow!("SQLite backfill lock table poisoned"))?;
                Arc::clone(
                    map.entry(lock_key)
                        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
                )
            };
            let permit = lock.lock_owned().await;
            Ok(Some(Box::new(SqliteBackfillGuard { _permit: permit })))
        }
        #[cfg(feature = "postgres")]
        SqlxBackend::Postgres(pool) => postgres::acquire_backfill_lock(pool).await.map(Some),
        #[cfg(feature = "mysql")]
        SqlxBackend::Mysql(pool) => mysql::acquire_backfill_lock(pool).await.map(Some),
    }
}

struct SqliteBackfillGuard {
    _permit: tokio::sync::OwnedMutexGuard<()>,
}

#[async_trait::async_trait]
impl crate::backend::MigrationBackfillGuard for SqliteBackfillGuard {
    async fn release(self: Box<Self>) -> Result<()> {
        drop(self);
        Ok(())
    }
}

async fn inspect_sqlite(
    connection: &mut SqliteConnection,
    window: ServingVersionWindow,
) -> Result<SchemaAdmission> {
    let (count, bytes): (i64,i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(length(CAST(type AS BLOB)) + length(CAST(name AS BLOB)) + length(CAST(tbl_name AS BLOB)) + COALESCE(length(CAST(sql AS BLOB)),0)),0) FROM sqlite_schema",
    ).fetch_one(&mut *connection).await?;
    ensure!(
        count >= 0
            && count <= i64::try_from(MAX_SCHEMA_OBJECTS)?
            && bytes >= 0
            && bytes <= i64::try_from(MAX_SCHEMA_BYTES)?,
        "{RESET_REQUIRED}"
    );
    let oversized = sqlx::query(
        "SELECT 1 FROM sqlite_schema WHERE length(CAST(name AS BLOB)) > ?1 OR length(CAST(tbl_name AS BLOB)) > ?1 OR length(CAST(sql AS BLOB)) > ?2 LIMIT 1",
    ).bind(i64::try_from(MAX_SCHEMA_IDENTIFIER_BYTES)?).bind(i64::try_from(MAX_SCHEMA_DEFINITION_BYTES)?).fetch_optional(&mut *connection).await?;
    ensure!(oversized.is_none(), "{RESET_REQUIRED}");
    let rows =
        sqlx::query("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name LIMIT ?1")
            .bind(i64::try_from(MAX_SCHEMA_OBJECTS + 1)?)
            .fetch_all(&mut *connection)
            .await?;
    let objects = rows
        .into_iter()
        .map(|row| {
            Ok(SqliteSchemaObject {
                kind: row.try_get(0)?,
                name: row.try_get(1)?,
                table: row.try_get(2)?,
                definition: row.try_get(3)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut versions = Vec::new();
    let mut identities = Vec::new();
    if objects
        .iter()
        .any(|object| object.kind == "table" && object.name == "schema_version")
    {
        versions = sqlx::query_scalar::<_, i64>("SELECT version FROM schema_version LIMIT 2")
            .fetch_all(&mut *connection)
            .await?;
    }
    if objects
        .iter()
        .any(|object| object.kind == "table" && object.name == "hub_schema_identity")
    {
        let lengths = sqlx::query_scalar::<_, i64>(
            "SELECT length(CAST(identity AS BLOB)) FROM hub_schema_identity LIMIT 2",
        )
        .fetch_all(&mut *connection)
        .await?;
        ensure!(
            lengths.len() == 1
                && (1..=i64::try_from(MAX_SCHEMA_IDENTITY_BYTES)?).contains(&lengths[0]),
            "{RESET_REQUIRED}"
        );
        identities =
            sqlx::query_scalar::<_, String>("SELECT identity FROM hub_schema_identity LIMIT 2")
                .fetch_all(&mut *connection)
                .await?;
    }
    let mut min_serving_generation = None;
    if objects
        .iter()
        .any(|object| object.kind == "table" && object.name == "instance_config")
    {
        if let Some(raw) = sqlx::query_scalar::<_, String>(
            "SELECT value FROM instance_config WHERE config_key = ?1",
        )
        .bind(MINIMUM_SERVING_GENERATION_CONFIG_KEY)
        .fetch_optional(&mut *connection)
        .await?
        {
            min_serving_generation = Some(
                parse_minimum_serving_generation(&raw)
                    .map_err(|_| anyhow::anyhow!(RESET_REQUIRED))?,
            );
        }
    }
    admit_sqlite_window_with_floor(
        &objects,
        SqliteMigrationLedger::Native,
        &versions,
        &[],
        &identities,
        min_serving_generation,
        window,
    )
}

#[cfg(test)]
mod tests;
