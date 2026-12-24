//! Holds the actual driver migration lock across lineage admission and writes.

#[cfg(feature = "mysql")]
mod mysql;
#[cfg(feature = "postgres")]
mod postgres;

use std::io::Write as _;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use sqlx::{Row as _, SqliteConnection};

use super::{SqlxBackend, TempSqliteFile, begin_sqlite_write};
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

/// Serializes heavy SQLite DDL execution inside this process.
///
/// `libsqlite3` compiles with `SQLITE_DEFAULT_MEMSTATUS=1`, which guards every
/// `sqlite3Malloc`/`sqlite3_free` behind a single global mutex. Executing ~440
/// `CREATE TABLE`/`CREATE INDEX` statements concurrently on 8+ test threads
/// drives severe `futex` contention. Serializing only heavy private DDL
/// compilation eliminates the kernel lock storm while all queries and test
/// logic run in parallel.
pub(crate) async fn lock_sqlite_ddl() -> tokio::sync::MutexGuard<'static, ()> {
    static SQLITE_DDL_GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    SQLITE_DDL_GATE.lock().await
}

/// Returns the compile-time migration scripts pre-split and translated for
/// SQLite, cached once per process so every migration avoids re-scanning and
/// re-translating 288 KB of static DDL or polluting SQLx's statement cache.
pub(crate) fn translated_sqlite_migrations() -> Result<&'static [String]> {
    static TRANSLATED: OnceLock<Vec<String>> = OnceLock::new();
    if let Some(scripts) = TRANSLATED.get() {
        return Ok(scripts.as_slice());
    }

    let mut compiled = Vec::with_capacity(MIGRATIONS.len());
    for script in MIGRATIONS {
        let mut batch = String::with_capacity(script.len());
        for statement in crate::backend::split_statements(script) {
            let translated = Dialect::Sqlite.translate(&statement)?;
            batch.push_str(&translated.sql);
            batch.push_str("\n;\n");
        }
        compiled.push(batch);
    }

    let _ = TRANSLATED.set(compiled);
    TRANSLATED
        .get()
        .map(Vec::as_slice)
        .context("translated SQLite migrations unavailable")
}

/// Executes a pre-translated multi-statement SQLite script on an open
/// transaction connection without populating the prepared-statement cache.
async fn execute_raw_sqlite(connection: &mut SqliteConnection, script: &str) -> Result<()> {
    sqlx::Executor::execute(connection, script).await?;
    Ok(())
}

/// Allocates a unique temporary SQLite file path in the process temp directory.
fn next_temp_sqlite_path(tag: &str) -> std::path::PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nonce = uuid::Uuid::new_v4().simple();
    std::env::temp_dir().join(format!("aos-hub-{tag}-{pid}-{seq}-{nonce}.sqlite"))
}

/// Creates a private (`0o600` on Unix) temporary SQLite file using
/// `create_new(true)` and returns its path paired with an RAII cleanup guard.
///
/// The [`TempSqliteFile`] guard is constructed only after file creation
/// succeeds so a failed `create_new` can never unlink a pre-existing path.
fn create_private_temp_sqlite_file(
    tag: &str,
    contents: Option<&[u8]>,
) -> Result<(std::path::PathBuf, TempSqliteFile)> {
    let path = next_temp_sqlite_path(tag);
    let mut open_options = std::fs::OpenOptions::new();
    open_options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_options.mode(0o600);
    }
    let mut file = open_options
        .open(&path)
        .with_context(|| format!("creating isolated sqlite test file {}", path.display()))?;
    let temp_file = TempSqliteFile::new(path.clone());
    if let Some(bytes) = contents {
        file.write_all(bytes)
            .with_context(|| format!("writing sqlite template to {}", path.display()))?;
    }
    Ok((path, temp_file))
}

/// Builds a verified, `DELETE`-journal-mode, 512-byte-page SQLite database
/// once per process by running the full production
/// [`Database::with_backend`](crate::db::Database::with_backend) migration,
/// lineage verification, and startup backfill path.
///
/// Using `PRAGMA page_size = 512` keeps the empty 307-table schema compact
/// (~888 KB vs 4.3 MB at 4 KB pages), and storing the finished database bytes
/// lets each `Database::open_in_memory()` materialize a bit-exact, isolated
/// database without re-running 32 DDL scripts, 54 `ALTER TABLE` reparses, or
/// 441 `CREATE TABLE`/`CREATE INDEX` VDBE programs.
async fn build_verified_sqlite_template() -> Result<Vec<u8>> {
    use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

    let (path, _cleanup) = create_private_temp_sqlite_file("template", None)?;
    let options = SqliteConnectOptions::new()
        .filename(&path)
        .create_if_missing(false)
        .journal_mode(SqliteJournalMode::Delete)
        .page_size(512)
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .context("opening verified sqlite template database")?;
    let db = crate::db::Database::with_backend(Box::new(SqlxBackend::Sqlite(pool)))
        .await
        .context("migrating verified sqlite template database")?;
    db.close_and_checkpoint()
        .await
        .context("closing verified sqlite template database")?;
    std::fs::read(&path).context("reading verified sqlite template bytes")
}

/// Returns raw bytes of the process-verified `DELETE`-journal-mode SQLite
/// template database.
async fn verified_sqlite_template_bytes() -> Result<&'static [u8]> {
    static TEMPLATE: tokio::sync::OnceCell<Vec<u8>> = tokio::sync::OnceCell::const_new();
    TEMPLATE
        .get_or_try_init(build_verified_sqlite_template)
        .await
        .map(Vec::as_slice)
}

/// Opens a fresh, isolated SQLite backend cloned from the process-verified
/// pre-migrated SQLite template database.
///
/// The private database file uses `MEMORY` journaling, `synchronous = OFF`,
/// `locking_mode = EXCLUSIVE`, `foreign_keys = ON`, and `max_connections(1)`,
/// and is unlinked automatically when the owning [`Database`](crate::db::Database)
/// drops.
pub(crate) async fn connect_bootstrapped_in_memory_sqlite() -> Result<(SqlxBackend, TempSqliteFile)>
{
    use sqlx::sqlite::{
        SqliteConnectOptions, SqliteJournalMode, SqliteLockingMode, SqlitePoolOptions,
        SqliteSynchronous,
    };

    // Preserve fail-closed env validation parity with `migrate()`.
    let _window = ServingVersionWindow::from_env()?;
    let template = verified_sqlite_template_bytes().await?;
    let (path, temp_file) = create_private_temp_sqlite_file("memdb", Some(template))?;

    let options = SqliteConnectOptions::new()
        .filename(&path)
        .create_if_missing(false)
        .journal_mode(SqliteJournalMode::Memory)
        .synchronous(SqliteSynchronous::Off)
        .locking_mode(SqliteLockingMode::Exclusive)
        .busy_timeout(Duration::from_secs(5))
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .test_before_acquire(false)
        .idle_timeout(None)
        .max_lifetime(None)
        .connect_with(options)
        .await
        .with_context(|| format!("opening isolated sqlite test database {}", path.display()))?;
    Ok((SqlxBackend::Sqlite(pool), temp_file))
}

/// Returns raw bytes of a cleanly checkpointed, `DELETE`-journal-mode SQLite
/// database initialized once per process through the full production
/// [`Database::with_backend`](crate::db::Database::with_backend) migration path.
///
/// # Errors
///
/// Returns an error if creating, migrating, checkpointing, or reading the
/// template SQLite database fails.
#[cfg(any(test, feature = "test-fixtures"))]
pub(crate) async fn sqlite_template_bytes() -> Result<&'static [u8]> {
    verified_sqlite_template_bytes().await
}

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
                let translated_scripts = translated_sqlite_migrations()?;
                for script in &translated_scripts[admission.applied..window.target_version] {
                    execute_raw_sqlite(&mut transaction, script).await?;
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
            if db_file.is_empty() {
                // An in-memory SQLite pool is pinned to a single private
                // connection; no other pool can race its backfill, and
                // inserting transient pool addresses into the global map would
                // leak entries and contend on the lock table across tests.
                return Ok(None);
            }
            let lock_key = format!("file:{db_file}");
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
