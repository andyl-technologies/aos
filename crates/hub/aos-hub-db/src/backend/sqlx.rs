//! The unified [`Backend`](crate::backend::Backend) driver, an enum over concrete `sqlx` pools.
//!
//! [`SqlxBackend`] is one type carrying a per-engine connection pool —
//! [`sqlx::SqlitePool`] always, `sqlx::PgPool` under the `postgres` feature,
//! `sqlx::MySqlPool` under `mysql`. It replaces the three hand-rolled
//! sync-driver backends with a single async one: every method matches on the
//! arm, translates the hub's sqlite-source SQL with [`Dialect`], binds the
//! caller's [`Value`]s onto a `sqlx::query`, and decodes result columns back
//! into [`Row`]s.
//!
//! Concrete pools are used in preference to `sqlx::Any`: `Any` erases the
//! database type and coerces every value through a lossy common encoding,
//! whereas the concrete pools give each engine its native binding and decoding
//! path — which the sqlite contract (the 461-test correctness gate) depends on.
//!
//! # Marshalling
//!
//! Binding maps each [`Value`] onto the engine's parameter encoding:
//!
//! ```text
//! Value::Null      -> a database NULL (PostgreSQL uses the unknown OID so the
//!                     statement context selects the concrete target type)
//! Value::Int(i64)  -> INTEGER / BIGINT
//! Value::Real(f64) -> REAL / DOUBLE
//! Value::Text(s)   -> TEXT / VARCHAR
//! Value::Bytes(b)  -> BLOB / BYTEA / LONGBLOB
//! ```
//!
//! Decoding reads each column generically from its runtime type info (sqlite's
//! storage class, postgres's OID, mysql's column type), then narrows to the
//! matching [`Value`] variant, so the drivers never need a compile-time schema.
//!
//! # In-memory sqlite
//!
//! `sqlite::memory:` databases are private to a single connection: a pool with
//! more than one connection would hand out *separate* empty databases. The
//! sqlite constructor therefore pins an in-memory pool to `max_connections(1)`
//! and disables acquisition health checks that can discard that connection
//! when a request is cancelled. File-backed pools retain the default acquisition
//! checks and enable WAL. Every pool enforces foreign keys.

pub(crate) mod schema_migration;

#[cfg(feature = "postgres")]
mod postgres_locks;

#[cfg(feature = "postgres")]
mod postgres_pool;

use std::time::Duration;

use anyhow::{Context, Result};

use super::super::dialect::Dialect;
use super::super::value::{Row, Value};
use super::{CheckedStatement, PoolStats, Statement};
// Multi-statement migration splitting is only needed by the postgres/mysql
// drivers (sqlite runs the whole script in one call via `raw_sql`).
#[cfg(any(feature = "postgres", feature = "mysql"))]
use super::split_statements;

/// RAII handle for an isolated temporary SQLite database file created by
/// `Database::open_in_memory()`.
///
/// The file and any journal sidecars are removed automatically when the owning
/// `Database` is dropped (after the connection pool closes).
#[derive(Debug)]
pub(crate) struct TempSqliteFile {
    path: std::path::PathBuf,
}

impl TempSqliteFile {
    pub(crate) fn new(path: std::path::PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for TempSqliteFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut sidecar = self.path.as_os_str().to_os_string();
            sidecar.push(suffix);
            let _ = std::fs::remove_file(std::path::PathBuf::from(sidecar));
        }
    }
}

/// One SQL engine, behind its concrete `sqlx` connection pool.
///
/// Only [`SqlxBackend::Sqlite`] is compiled by default; the postgres and mysql
/// arms are gated behind the matching cargo features so the default build pulls
/// in neither driver.
pub enum SqlxBackend {
    /// A pool of sqlite connections (the source dialect and default engine).
    Sqlite(sqlx::SqlitePool),
    /// A pool of postgres connections.
    #[cfg(feature = "postgres")]
    Postgres(sqlx::PgPool),
    /// A pool of mysql connections.
    #[cfg(feature = "mysql")]
    Mysql(sqlx::MySqlPool),
}

const SQLITE_LOCK_RETRY_LIMIT: Duration = Duration::from_secs(30);
const SQLITE_LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(50);

/// Isolation-level statement applied to every MySQL connection so the
/// lock-first portability model matches PostgreSQL `READ COMMITTED`.
#[cfg_attr(not(feature = "mysql"), allow(dead_code))]
const MYSQL_SESSION_ISOLATION_SQL: &str = "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED";

/// MySQL server error number for `ER_LOCK_DEADLOCK`.
#[cfg_attr(not(feature = "mysql"), allow(dead_code))]
const MYSQL_DEADLOCK_ERROR_NUMBER: u16 = 1213;

/// Returns whether a MySQL error number or stringified code identifies a
/// server-confirmed transaction deadlock (`ER_LOCK_DEADLOCK`, 1213).
#[cfg_attr(not(feature = "mysql"), allow(dead_code))]
fn is_mysql_deadlock_code(number: Option<u16>, code: Option<&str>) -> bool {
    number == Some(MYSQL_DEADLOCK_ERROR_NUMBER) || code == Some("1213")
}

/// Returns whether sqlite rejected an operation because the database is busy
/// or a table is locked.
fn sqlite_lock_error(error: &sqlx::Error) -> bool {
    matches!(
        error
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .as_deref(),
        Some("5" | "6")
    )
}

/// Retries the writer lock before any transaction statement takes effect.
async fn begin_sqlite_write(
    pool: &sqlx::SqlitePool,
) -> Result<sqlx::Transaction<'_, sqlx::Sqlite>> {
    let retry_deadline = tokio::time::Instant::now() + SQLITE_LOCK_RETRY_LIMIT;

    loop {
        match pool.begin_with("BEGIN IMMEDIATE").await {
            Ok(transaction) => return Ok(transaction),
            Err(error)
                if sqlite_lock_error(&error) && tokio::time::Instant::now() < retry_deadline =>
            {
                tokio::time::sleep(SQLITE_LOCK_RETRY_INTERVAL).await;
            }
            Err(error) => return Err(error).context("acquiring sqlite writer lock"),
        }
    }
}

impl SqlxBackend {
    /// Opens a sqlite pool at `path`, or an in-memory database when `path` is
    /// empty or `:memory:`.
    ///
    /// WAL journaling and `foreign_keys = ON` are enabled, and missing files
    /// are created. Concurrent file-backed starts retry the exclusive lock used
    /// to enter WAL mode for up to 30 seconds. An in-memory pool is pinned to a
    /// single connection so every query observes the same database (see the
    /// module-level note).
    ///
    /// # Errors
    ///
    /// Returns an error if the pool cannot be created or the file cannot be
    /// opened.
    pub async fn connect_sqlite(path: &str) -> Result<Self> {
        use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

        let in_memory = path.is_empty() || path == ":memory:";
        let options = if in_memory {
            SqliteConnectOptions::new().in_memory(true)
        } else {
            SqliteConnectOptions::new()
                .filename(path)
                .create_if_missing(true)
                .journal_mode(SqliteJournalMode::Wal)
        }
        .busy_timeout(Duration::from_secs(5))
        .foreign_keys(true);

        let mut pool_options = SqlitePoolOptions::new();
        if in_memory {
            // A `:memory:` database lives in one connection; a larger pool would
            // hand out separate empty databases and break every query that
            // reads back what a prior one wrote.
            // Cancellation during an acquisition health check can discard the
            // only connection and its database. Keep acquisition free of that
            // await point, and retain the connection for the pool's lifetime.
            pool_options = pool_options
                .max_connections(1)
                .test_before_acquire(false)
                .idle_timeout(None)
                .max_lifetime(None);
        }
        let retry_deadline = tokio::time::Instant::now() + SQLITE_LOCK_RETRY_LIMIT;
        let pool = loop {
            match pool_options.clone().connect_with(options.clone()).await {
                Ok(pool) => break pool,
                Err(error)
                    if !in_memory
                        && sqlite_lock_error(&error)
                        && tokio::time::Instant::now() < retry_deadline =>
                {
                    tokio::time::sleep(SQLITE_LOCK_RETRY_INTERVAL).await;
                }
                Err(error) => {
                    return Err(error).with_context(|| format!("opening sqlite database {path:?}"));
                }
            }
        };
        Ok(Self::Sqlite(pool))
    }

    /// Opens a fresh, isolated SQLite pool initialized from the process-verified
    /// pre-migrated SQLite template database.
    ///
    /// # Errors
    ///
    /// Returns an error if template initialization or opening fails.
    pub(crate) async fn connect_sqlite_in_memory_bootstrapped() -> Result<(Self, TempSqliteFile)> {
        schema_migration::connect_bootstrapped_in_memory_sqlite().await
    }

    /// Returns bytes of a verified `DELETE`-mode SQLite template database
    /// built once per process via the full production migration path.
    ///
    /// # Errors
    ///
    /// Returns an error if creating, migrating, checkpointing, or reading the
    /// template SQLite database fails.
    #[cfg(any(test, feature = "test-fixtures"))]
    pub async fn sqlite_template_bytes() -> Result<&'static [u8]> {
        schema_migration::sqlite_template_bytes().await
    }

    /// Opens an existing SQLite file without schema or journal-mode changes.
    ///
    /// Missing files are rejected. This read-only adapter is intended for
    /// operator metadata readers; callers must independently validate schema
    /// identity and must not invoke the migrating database initializer.
    ///
    /// # Errors
    /// Returns an error when the existing file cannot be opened read-only.
    pub async fn connect_sqlite_read_only(path: &str) -> Result<Self> {
        use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

        anyhow::ensure!(
            !path.is_empty() && path != ":memory:",
            "existing SQLite file is required"
        );
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(false)
            .read_only(true)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .connect_with(options)
            .await
            .context("opening existing SQLite metadata read-only")?;
        Ok(Self::Sqlite(pool))
    }

    /// Connects to a postgres server at `url` (e.g.
    /// `postgresql://user:pass@host:port/db`).
    ///
    /// # Errors
    ///
    /// Returns an error if the connection cannot be established. The password
    /// is redacted from the URL before it reaches the error context.
    #[cfg(feature = "postgres")]
    pub async fn connect_postgres(url: &str) -> Result<Self> {
        let redacted = super::redact_db_url(url);
        let pool = postgres_pool::options()
            .connect(url)
            .await
            .with_context(|| format!("connecting to postgres {redacted}"))?;
        Ok(Self::Postgres(pool))
    }

    /// Connects to a mysql server at `url` (e.g.
    /// `mysql://user:pass@host:port/db`).
    ///
    /// # Errors
    ///
    /// Returns an error if the connection cannot be established. The password
    /// is redacted from the URL before it reaches the error context.
    #[cfg(feature = "mysql")]
    pub async fn connect_mysql(url: &str) -> Result<Self> {
        let redacted = super::redact_db_url(url);
        let pool = mysql::pool_options()
            .connect(url)
            .await
            .with_context(|| format!("connecting to mysql {redacted}"))?;
        Ok(Self::Mysql(pool))
    }
}

#[async_trait::async_trait]
impl super::Backend for SqlxBackend {
    fn dialect(&self) -> Dialect {
        match self {
            Self::Sqlite(_) => Dialect::Sqlite,
            #[cfg(feature = "postgres")]
            Self::Postgres(_) => Dialect::Postgres,
            #[cfg(feature = "mysql")]
            Self::Mysql(_) => Dialect::Mysql,
        }
    }

    async fn migrate_schema(&self) -> Result<()> {
        schema_migration::migrate(self).await
    }

    async fn migrate_schema_window(
        &self,
        window: super::schema_lineage::ServingVersionWindow,
    ) -> Result<()> {
        schema_migration::migrate_with_window(self, window).await
    }

    async fn acquire_backfill_lock(
        &self,
    ) -> Result<Option<Box<dyn super::MigrationBackfillGuard>>> {
        schema_migration::acquire_backfill_lock(self).await
    }

    fn pool_stats(&self) -> Option<PoolStats> {
        let (open, idle, maximum) = match self {
            Self::Sqlite(pool) => (
                pool.size(),
                pool.num_idle(),
                pool.options().get_max_connections(),
            ),
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => (
                pool.size(),
                pool.num_idle(),
                pool.options().get_max_connections(),
            ),
            #[cfg(feature = "mysql")]
            Self::Mysql(pool) => (
                pool.size(),
                pool.num_idle(),
                pool.options().get_max_connections(),
            ),
        };
        Some(PoolStats {
            open,
            // Pool counters are sampled separately and may race a connection close.
            idle: idle.min(open as usize),
            maximum,
        })
    }

    async fn close_and_checkpoint(&self) -> Result<()> {
        match self {
            Self::Sqlite(pool) => {
                // Close all pooled connections deterministically so callers can
                // run an exclusive WAL checkpoint before file-level publication.
                pool.close().await;
                Ok(())
            }
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => {
                pool.close().await;
                Ok(())
            }
            #[cfg(feature = "mysql")]
            Self::Mysql(pool) => {
                pool.close().await;
                Ok(())
            }
        }
    }

    async fn execute(&self, sql: &str, params: &[Value]) -> Result<u64> {
        match self {
            Self::Sqlite(pool) => sqlite::execute(pool, sql, params).await,
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => postgres::execute(pool, sql, params).await,
            #[cfg(feature = "mysql")]
            Self::Mysql(pool) => mysql::execute(pool, sql, params).await,
        }
    }

    async fn execute_insert(&self, sql: &str, params: &[Value]) -> Result<i64> {
        match self {
            Self::Sqlite(pool) => sqlite::execute_insert(pool, sql, params).await,
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => postgres::execute_insert(self, pool, sql, params).await,
            #[cfg(feature = "mysql")]
            Self::Mysql(pool) => mysql::execute_insert(pool, sql, params).await,
        }
    }

    async fn query(&self, sql: &str, params: &[Value]) -> Result<Vec<Row>> {
        match self {
            Self::Sqlite(pool) => sqlite::query(pool, sql, params).await,
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => postgres::query(pool, sql, params).await,
            #[cfg(feature = "mysql")]
            Self::Mysql(pool) => mysql::query(pool, sql, params).await,
        }
    }

    async fn execute_batch(&self, sql: &str) -> Result<()> {
        match self {
            Self::Sqlite(pool) => {
                // sqlite translation is the identity, so the multi-statement
                // migration script runs verbatim in one `raw_sql` call.
                sqlx::raw_sql(sql)
                    .execute(pool)
                    .await
                    .context("executing migration batch")?;
                Ok(())
            }
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => {
                for stmt in split_statements(sql) {
                    let translated = Dialect::Postgres.translate(&stmt)?;
                    sqlx::raw_sql(&translated.sql)
                        .execute(pool)
                        .await
                        .with_context(|| format!("migration statement: {}", translated.sql))?;
                }
                Ok(())
            }
            #[cfg(feature = "mysql")]
            Self::Mysql(pool) => {
                for stmt in split_statements(sql) {
                    let translated = Dialect::Mysql.translate(&stmt)?;
                    sqlx::raw_sql(&translated.sql)
                        .execute(pool)
                        .await
                        .with_context(|| format!("migration statement: {}", translated.sql))?;
                }
                Ok(())
            }
        }
    }

    async fn batch(&self, stmts: &[Statement]) -> Result<()> {
        match self {
            Self::Sqlite(pool) => sqlite::batch(pool, stmts).await,
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => postgres::batch(pool, stmts).await,
            #[cfg(feature = "mysql")]
            Self::Mysql(pool) => mysql::batch(pool, stmts).await,
        }
    }

    async fn migration_batch(
        &self,
        expected_current: i64,
        target: i64,
        stmts: &[Statement],
    ) -> Result<()> {
        match self {
            Self::Sqlite(pool) => {
                sqlite::migration_batch(pool, expected_current, target, stmts).await
            }
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => {
                postgres::migration_batch(pool, expected_current, target, stmts).await
            }
            #[cfg(feature = "mysql")]
            Self::Mysql(pool) => mysql::batch(pool, stmts).await,
        }
    }

    async fn checked_batch(&self, stmts: &[CheckedStatement]) -> Result<()> {
        match self {
            Self::Sqlite(pool) => sqlite::checked_batch(pool, stmts).await,
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => postgres::checked_batch(pool, stmts).await,
            #[cfg(feature = "mysql")]
            Self::Mysql(pool) => mysql::checked_batch(pool, stmts).await,
        }
    }
}

#[cfg(test)]
#[path = "sqlx/sqlite_tests.rs"]
mod sqlite_tests;

/// The sqlite binding, decoding, and statement helpers.
///
/// Source dialect: DML statements need no textual rewrite and SQLite binds
/// `?N` numbered placeholders directly from the caller's parameter slice.
/// Only DDL containing `KEYTEXT*`/`IDTEXT` markers allocates a translated copy.
mod sqlite {
    use std::borrow::Cow;

    use anyhow::{Context, Result};
    use sqlx::{Row as _, Sqlite, SqlitePool, TypeInfo, ValueRef};

    use super::super::super::dialect::Dialect;
    use super::super::super::value::{Row, Value};
    use super::super::{CheckedStatement, Statement};
    use super::{
        SQLITE_LOCK_RETRY_INTERVAL, SQLITE_LOCK_RETRY_LIMIT, begin_sqlite_write, sqlite_lock_error,
    };

    /// Translates `sql` for SQLite without allocating when no custom DDL type
    /// markers (`KEYTEXT*` / `IDTEXT`) appear.
    fn prepare_sqlite_sql(sql: &str) -> Result<Cow<'_, str>> {
        if !sql.contains("KEYTEXT") && !sql.contains("IDTEXT") {
            return Ok(Cow::Borrowed(sql));
        }
        Ok(Cow::Owned(Dialect::Sqlite.translate(sql)?.sql))
    }

    /// Binds `params` onto a sqlite query, encoding each [`Value`] in its
    /// native type.
    fn bind<'q>(
        mut query: sqlx::query::Query<'q, Sqlite, sqlx::sqlite::SqliteArguments<'q>>,
        params: &'q [Value],
    ) -> sqlx::query::Query<'q, Sqlite, sqlx::sqlite::SqliteArguments<'q>> {
        for value in params {
            query = match value {
                Value::Null => query.bind(Option::<i64>::None),
                Value::Int(n) => query.bind(*n),
                Value::Real(f) => query.bind(*f),
                Value::Text(s) => query.bind(s.as_str()),
                Value::Bytes(b) => query.bind(b.as_slice()),
            };
        }
        query
    }

    /// Decodes one sqlite row into a hub [`Row`], keyed on each column's
    /// storage class.
    fn decode(row: &sqlx::sqlite::SqliteRow) -> Result<Row> {
        let mut values = Vec::with_capacity(row.len());
        for i in 0..row.len() {
            let raw = row.try_get_raw(i)?;
            if raw.is_null() {
                values.push(Value::Null);
                continue;
            }
            // The column's declared/affinity type name selects the variant; the
            // hub schema only stores the five storage classes below.
            let value = match raw.type_info().name() {
                "INTEGER" | "BOOLEAN" => Value::Int(row.try_get::<i64, _>(i)?),
                "REAL" | "FLOAT" | "DOUBLE" => Value::Real(row.try_get::<f64, _>(i)?),
                "BLOB" => Value::Bytes(row.try_get::<Vec<u8>, _>(i)?),
                // TEXT, NULL-affinity, and anything else is read as text.
                _ => Value::Text(row.try_get::<String, _>(i)?),
            };
            values.push(value);
        }
        Ok(Row::new(values))
    }

    /// Runs a non-`SELECT` statement, returning rows affected.
    ///
    /// Retries transient `SQLITE_BUSY` / `SQLITE_LOCKED` rejections before the
    /// statement can acquire the writer lock.
    pub(super) async fn execute(pool: &SqlitePool, sql: &str, params: &[Value]) -> Result<u64> {
        let sql = prepare_sqlite_sql(sql)?;
        let retry_deadline = tokio::time::Instant::now() + SQLITE_LOCK_RETRY_LIMIT;
        loop {
            match bind(sqlx::query(sql.as_ref()), params).execute(pool).await {
                Ok(result) => return Ok(result.rows_affected()),
                Err(error)
                    if sqlite_lock_error(&error)
                        && tokio::time::Instant::now() < retry_deadline =>
                {
                    tokio::time::sleep(SQLITE_LOCK_RETRY_INTERVAL).await;
                }
                Err(error) => return Err(error).with_context(|| format!("executing {sql}")),
            }
        }
    }

    /// Runs an `INSERT` and returns `last_insert_rowid()` from its result.
    ///
    /// Retries transient `SQLITE_BUSY` / `SQLITE_LOCKED` rejections before the
    /// insert can acquire the writer lock.
    pub(super) async fn execute_insert(
        pool: &SqlitePool,
        sql: &str,
        params: &[Value],
    ) -> Result<i64> {
        let sql = prepare_sqlite_sql(sql)?;
        let retry_deadline = tokio::time::Instant::now() + SQLITE_LOCK_RETRY_LIMIT;
        loop {
            match bind(sqlx::query(sql.as_ref()), params).execute(pool).await {
                Ok(result) => return Ok(result.last_insert_rowid()),
                Err(error)
                    if sqlite_lock_error(&error)
                        && tokio::time::Instant::now() < retry_deadline =>
                {
                    tokio::time::sleep(SQLITE_LOCK_RETRY_INTERVAL).await;
                }
                Err(error) => return Err(error).with_context(|| format!("executing {sql}")),
            }
        }
    }

    /// Runs a `SELECT`/`RETURNING` statement, returning all rows.
    pub(super) async fn query(pool: &SqlitePool, sql: &str, params: &[Value]) -> Result<Vec<Row>> {
        let sql = prepare_sqlite_sql(sql)?;
        let rows = bind(sqlx::query(sql.as_ref()), params)
            .fetch_all(pool)
            .await
            .with_context(|| format!("querying {sql}"))?;
        rows.iter().map(decode).collect()
    }

    /// Runs `stmts` inside one `BEGIN IMMEDIATE` sqlite transaction, retrying
    /// writer-lock contention before any statement takes effect.
    pub(super) async fn batch(pool: &SqlitePool, stmts: &[Statement]) -> Result<()> {
        let mut tx = begin_sqlite_write(pool).await?;
        for stmt in stmts {
            let sql = prepare_sqlite_sql(&stmt.sql)?;
            bind(sqlx::query(sql.as_ref()), &stmt.params)
                .execute(&mut *tx)
                .await
                .with_context(|| format!("executing {sql}"))?;
        }
        tx.commit().await.context("committing sqlite transaction")?;
        Ok(())
    }

    pub(super) async fn migration_batch(
        pool: &SqlitePool,
        expected_current: i64,
        target: i64,
        stmts: &[Statement],
    ) -> Result<()> {
        // Take the writer lock before reading the ledger. Concurrent starters
        // can hold it beyond SQLite's per-statement busy timeout; retry only
        // acquisition, before any migration statement can have taken effect.
        let mut tx = begin_sqlite_write(pool).await?;
        let versions = sqlx::query_scalar::<_, i64>("SELECT version FROM schema_version")
            .fetch_all(&mut *tx)
            .await
            .context("reading locked sqlite schema version")?;
        if versions.len() == 1 && versions[0] == target {
            tx.commit()
                .await
                .context("committing sqlite migration lock")?;
            return Ok(());
        }
        let observed = match versions.as_slice() {
            [] => 0,
            [version] => *version,
            _ => anyhow::bail!("sqlite schema version marker is not a singleton"),
        };
        anyhow::ensure!(
            observed == expected_current,
            "sqlite schema version changed while migration was waiting"
        );
        for stmt in stmts {
            let sql = prepare_sqlite_sql(&stmt.sql)?;
            bind(sqlx::query(sql.as_ref()), &stmt.params)
                .execute(&mut *tx)
                .await
                .with_context(|| format!("executing {sql}"))?;
        }
        tx.commit().await.context("committing sqlite migration")?;
        Ok(())
    }

    /// Runs a checked sqlite transaction, rolling back on a row-count mismatch.
    pub(super) async fn checked_batch(pool: &SqlitePool, stmts: &[CheckedStatement]) -> Result<()> {
        // Parallel upload completions contend for SQLite's single writer.
        // Retry acquisition before any effect, without replaying checked
        // mutations or holding a transaction while waiting for another writer.
        let mut tx = begin_sqlite_write(pool).await?;
        for checked in stmts {
            let sql = prepare_sqlite_sql(&checked.statement.sql)?;
            let result = bind(sqlx::query(sql.as_ref()), &checked.statement.params)
                .execute(&mut *tx)
                .await
                .with_context(|| format!("executing {sql}"))?;
            if let Some(expected) = checked.expected_rows {
                anyhow::ensure!(
                    result.rows_affected() == expected,
                    "checked batch expected {expected} affected rows, got {} for {sql}",
                    result.rows_affected()
                );
            }
        }
        tx.commit().await.context("committing sqlite transaction")?;
        Ok(())
    }
}

#[cfg(feature = "postgres")]
mod postgres {
    //! The postgres binding, decoding, and statement helpers.
    //!
    //! Translation rewrites `?N` to `$N` and the DDL types to their postgres
    //! spellings; `execute_insert` appends `RETURNING id` and reads column 0.

    use anyhow::{Context, Result, bail};
    use sqlx::{PgPool, Postgres, Row as _, TypeInfo, ValueRef};

    use super::super::super::dialect::Dialect;
    use super::super::super::value::{Row, Value};
    use super::super::{CheckedStatement, Statement, prepare, with_returning_id};
    use super::SqlxBackend;

    /// PostgreSQL null with the type advertised to the Parse message.
    ///
    /// An untyped null uses OID 705 so PostgreSQL can infer its column type.
    /// `IS NULL` gives no type context, so statements with an explicit cast
    /// advertise that cast's type for the parameter instead.
    struct PostgresNull {
        oid: sqlx::postgres::types::Oid,
    }

    impl sqlx::Type<Postgres> for PostgresNull {
        fn type_info() -> sqlx::postgres::PgTypeInfo {
            sqlx::postgres::PgTypeInfo::with_oid(sqlx::postgres::types::Oid(705))
        }
    }

    impl sqlx::Encode<'_, Postgres> for PostgresNull {
        fn encode_by_ref(
            &self,
            _buf: &mut sqlx::postgres::PgArgumentBuffer,
        ) -> Result<sqlx::encode::IsNull, Box<dyn std::error::Error + Send + Sync>> {
            Ok(sqlx::encode::IsNull::Yes)
        }

        fn produces(&self) -> Option<sqlx::postgres::PgTypeInfo> {
            Some(sqlx::postgres::PgTypeInfo::with_oid(self.oid))
        }
    }

    fn null_type_oid(sql: &str, parameter_number: usize) -> sqlx::postgres::types::Oid {
        use sqlx::postgres::types::Oid;

        let needle = format!("${parameter_number}");
        let bytes = sql.as_bytes();
        let mut search_from = 0;

        while let Some(offset) = sql[search_from..].find(&needle) {
            let pos = search_from + offset;
            let after_param = pos + needle.len();
            search_from = after_param;

            // Ensure `$1` does not match the prefix of `$10`.
            if bytes
                .get(after_param)
                .is_some_and(|byte| byte.is_ascii_digit())
            {
                continue;
            }

            let before = sql[..pos].trim_end();
            let Some(before_paren) = before.strip_suffix('(') else {
                continue;
            };
            let before_cast = before_paren.trim_end().as_bytes();
            if before_cast.len() < 4
                || !before_cast[before_cast.len() - 4..].eq_ignore_ascii_case(b"CAST")
            {
                continue;
            }
            if before_cast.len() > 4 {
                let prev = before_cast[before_cast.len() - 5];
                if prev.is_ascii_alphanumeric() || prev == b'_' {
                    continue;
                }
            }

            let after = sql[after_param..].trim_start();
            let after_bytes = after.as_bytes();
            if after_bytes.len() < 3
                || !after_bytes[..2].eq_ignore_ascii_case(b"AS")
                || !after_bytes[2].is_ascii_whitespace()
            {
                continue;
            }
            let type_part = after[2..].trim_start();
            let type_len = type_part
                .bytes()
                .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                .count();
            let type_name = &type_part[..type_len];
            for (name, oid) in [
                ("BIGINT", 20),
                ("VARCHAR", 1043),
                ("TEXT", 25),
                ("BYTEA", 17),
            ] {
                if type_name.eq_ignore_ascii_case(name) {
                    return Oid(oid);
                }
            }
        }

        Oid(705)
    }

    /// Decodes PostgreSQL's base-10000 binary NUMERIC form when it is an i64.
    fn decode_numeric_i64(bytes: &[u8]) -> Result<i64> {
        fn word(bytes: &[u8], cursor: &mut usize) -> Result<i16> {
            let end = cursor
                .checked_add(2)
                .context("PostgreSQL NUMERIC cursor overflow")?;
            let pair = bytes
                .get(*cursor..end)
                .context("truncated PostgreSQL NUMERIC value")?;
            *cursor = end;
            Ok(i16::from_be_bytes([pair[0], pair[1]]))
        }

        let mut cursor = 0;
        let digit_count = word(bytes, &mut cursor)?;
        let weight = word(bytes, &mut cursor)?;
        let sign = word(bytes, &mut cursor)? as u16;
        let scale = word(bytes, &mut cursor)?;
        if digit_count < 0 || scale != 0 {
            bail!("PostgreSQL NUMERIC is not an integral value");
        }

        let mut digits = Vec::with_capacity(usize::try_from(digit_count)?);
        for _ in 0..digit_count {
            let digit = word(bytes, &mut cursor)?;
            if !(0..10_000).contains(&digit) {
                bail!("PostgreSQL NUMERIC contains an invalid base-10000 digit");
            }
            digits.push(i128::from(digit));
        }
        if cursor != bytes.len() {
            bail!("PostgreSQL NUMERIC contains trailing bytes");
        }

        let mut magnitude = 0_i128;
        if weight >= 0 {
            for exponent in (0..=weight).rev() {
                let index = usize::try_from(weight - exponent)?;
                let digit = digits.get(index).copied().unwrap_or(0);
                magnitude = magnitude
                    .checked_mul(10_000)
                    .and_then(|value| value.checked_add(digit))
                    .context("PostgreSQL NUMERIC exceeds the supported integer range")?;
            }
            let integer_digits = usize::try_from(weight)? + 1;
            if digits
                .get(integer_digits..)
                .is_some_and(|tail| tail.iter().any(|digit| *digit != 0))
            {
                bail!("PostgreSQL NUMERIC contains a fractional component");
            }
        } else if digits.iter().any(|digit| *digit != 0) {
            bail!("PostgreSQL NUMERIC contains a fractional component");
        }

        let signed = match sign {
            0x0000 => magnitude,
            0x4000 => -magnitude,
            _ => bail!("PostgreSQL NUMERIC has an unsupported sign"),
        };
        i64::try_from(signed).context("PostgreSQL NUMERIC exceeds i64")
    }

    /// Binds `params` onto a postgres query.
    fn bind<'q>(
        mut query: sqlx::query::Query<'q, Postgres, sqlx::postgres::PgArguments>,
        params: &'q [Value],
        sql: &str,
    ) -> sqlx::query::Query<'q, Postgres, sqlx::postgres::PgArguments> {
        for (index, value) in params.iter().enumerate() {
            query = match value {
                Value::Null => query.bind(PostgresNull {
                    oid: null_type_oid(sql, index + 1),
                }),
                Value::Int(n) => query.bind(*n),
                Value::Real(f) => query.bind(*f),
                Value::Text(s) => query.bind(s.as_str()),
                Value::Bytes(b) => query.bind(b.as_slice()),
            };
        }
        query
    }

    /// Decodes one postgres row into a hub [`Row`], keyed on each column's type.
    fn decode(row: &sqlx::postgres::PgRow) -> Result<Row> {
        let mut values = Vec::with_capacity(row.len());
        for i in 0..row.len() {
            let raw = row.try_get_raw(i)?;
            if raw.is_null() {
                values.push(Value::Null);
                continue;
            }
            let value = match raw.type_info().name() {
                "INT2" => Value::Int(i64::from(row.try_get::<i16, _>(i)?)),
                "INT4" => Value::Int(i64::from(row.try_get::<i32, _>(i)?)),
                "INT8" => Value::Int(row.try_get::<i64, _>(i)?),
                "BOOL" => Value::Int(i64::from(row.try_get::<bool, _>(i)?)),
                "FLOAT4" => Value::Real(f64::from(row.try_get::<f32, _>(i)?)),
                "FLOAT8" => Value::Real(row.try_get::<f64, _>(i)?),
                "BYTEA" => Value::Bytes(row.try_get::<Vec<u8>, _>(i)?),
                "NUMERIC" => {
                    let value = match raw.format() {
                        sqlx::postgres::PgValueFormat::Text => raw
                            .as_str()
                            .map_err(|error| {
                                anyhow::anyhow!("reading PostgreSQL NUMERIC: {error}")
                            })?
                            .parse::<i64>()?,
                        sqlx::postgres::PgValueFormat::Binary => {
                            let bytes = raw.as_bytes().map_err(|error| {
                                anyhow::anyhow!("reading PostgreSQL NUMERIC bytes: {error}")
                            })?;
                            decode_numeric_i64(bytes)?
                        }
                    };
                    Value::Int(value)
                }
                // TEXT, VARCHAR, and anything else the schema produces is text.
                _ => Value::Text(row.try_get::<String, _>(i)?),
            };
            values.push(value);
        }
        Ok(Row::new(values))
    }

    /// Runs a non-`SELECT` statement, returning rows affected.
    pub(super) async fn execute(pool: &PgPool, sql: &str, params: &[Value]) -> Result<u64> {
        let (sql, params) = prepare(Dialect::Postgres, sql, params)?;
        let result = bind(sqlx::query(&sql), &params, &sql)
            .execute(pool)
            .await
            .with_context(|| format!("executing {sql}"))?;
        Ok(result.rows_affected())
    }

    /// Runs an `INSERT … RETURNING id` and reads the new id from column 0.
    pub(super) async fn execute_insert(
        backend: &SqlxBackend,
        _pool: &PgPool,
        sql: &str,
        params: &[Value],
    ) -> Result<i64> {
        use super::super::Backend;
        let sql = with_returning_id(sql);
        let row = backend
            .query_opt(&sql, params)
            .await?
            .context("INSERT … RETURNING id yielded no row")?;
        row.get::<i64>(0)
    }

    /// Runs a `SELECT`/`RETURNING` statement, returning all rows.
    pub(super) async fn query(pool: &PgPool, sql: &str, params: &[Value]) -> Result<Vec<Row>> {
        let (sql, params) = prepare(Dialect::Postgres, sql, params)?;
        let rows = bind(sqlx::query(&sql), &params, &sql)
            .fetch_all(pool)
            .await
            .with_context(|| format!("querying {sql}"))?;
        rows.iter().map(decode).collect()
    }

    /// Runs `stmts` inside one postgres transaction, committing on success.
    pub(super) async fn batch(pool: &PgPool, stmts: &[Statement]) -> Result<()> {
        let mut tx = pool
            .begin()
            .await
            .context("beginning postgres transaction")?;
        for stmt in stmts {
            let (sql, params) = prepare(Dialect::Postgres, &stmt.sql, &stmt.params)?;
            bind(sqlx::query(&sql), &params, &sql)
                .execute(&mut *tx)
                .await
                .with_context(|| format!("executing {sql}"))?;
        }
        tx.commit()
            .await
            .context("committing postgres transaction")?;
        Ok(())
    }

    pub(super) async fn migration_batch(
        pool: &PgPool,
        expected_current: i64,
        target: i64,
        stmts: &[Statement],
    ) -> Result<()> {
        let mut tx = pool.begin().await.context("beginning postgres migration")?;
        let versions =
            sqlx::query_scalar::<_, i64>("SELECT version FROM schema_version FOR UPDATE")
                .fetch_all(&mut *tx)
                .await
                .context("locking postgres schema version")?;
        if versions.len() == 1 && versions[0] == target {
            tx.commit()
                .await
                .context("committing postgres migration lock")?;
            return Ok(());
        }
        let observed = match versions.as_slice() {
            [] => 0,
            [version] => *version,
            _ => anyhow::bail!("postgres schema version marker is not a singleton"),
        };
        anyhow::ensure!(
            observed == expected_current,
            "postgres schema version changed while migration was waiting"
        );
        for stmt in stmts {
            let (sql, params) = prepare(Dialect::Postgres, &stmt.sql, &stmt.params)?;
            bind(sqlx::query(&sql), &params, &sql)
                .execute(&mut *tx)
                .await
                .with_context(|| format!("executing {sql}"))?;
        }
        tx.commit().await.context("committing postgres migration")?;
        Ok(())
    }

    /// Runs a checked PostgreSQL transaction with bounded deadlock recovery.
    ///
    /// # Errors
    ///
    /// Returns an error for failed statements, row-count assertions, rollback,
    /// commit, or exhausted deadlock recovery.
    pub(super) async fn checked_batch(pool: &PgPool, stmts: &[CheckedStatement]) -> Result<()> {
        const MAX_DEADLOCK_RETRIES: u8 = 2;
        let mut retries = 0_u8;

        loop {
            let mut tx = pool
                .begin()
                .await
                .context("beginning postgres transaction")?;
            match checked_statements(&mut tx, stmts).await {
                Ok(()) => {
                    return tx.commit().await.context("committing postgres transaction");
                }
                Err(error) => {
                    let deadlock = error.chain().any(|cause| {
                        cause.downcast_ref::<sqlx::Error>().is_some_and(|error| {
                            error
                                .as_database_error()
                                .and_then(sqlx::error::DatabaseError::code)
                                .as_deref()
                                == Some("40P01")
                        })
                    });

                    // Only a server-confirmed deadlock and acknowledged rollback
                    // allow the original statement list to run again. Every
                    // affected-row fence remains in place on the next attempt.
                    tx.rollback()
                        .await
                        .context("rolling back postgres checked transaction")?;
                    if !deadlock || retries == MAX_DEADLOCK_RETRIES {
                        return Err(error);
                    }

                    retries += 1;
                    tracing::warn!(retries, "retrying rolled-back postgres deadlock");
                    tokio::time::sleep(std::time::Duration::from_millis(5 * u64::from(retries)))
                        .await;
                }
            }
        }
    }

    async fn checked_statements(
        tx: &mut sqlx::Transaction<'_, Postgres>,
        stmts: &[CheckedStatement],
    ) -> Result<()> {
        use std::borrow::Cow;

        let mut remaining = stmts;
        while let Some((checked, tail)) = remaining.split_first() {
            if let Some(group) = super::postgres_locks::compile(remaining)? {
                let row = bind(sqlx::query(&group.sql), &group.parameters, &group.sql)
                    .fetch_one(&mut **tx)
                    .await
                    .context("acquiring ordered PostgreSQL row locks")?;
                for (index, expected) in group.expected.iter().enumerate() {
                    let actual: i64 = row.try_get(index)?;
                    anyhow::ensure!(
                        u64::try_from(actual)? == *expected,
                        "checked lock group expected {expected} rows at position {index}, got {actual}"
                    );
                }
                remaining = &remaining[group.expected.len()..];
                continue;
            }

            let (sql, affected) = if let Some(lock) = &checked.postgres_lock_sql {
                // Materializing the row-lock subquery acquires every matching
                // lock server-side and returns a single scalar count instead of
                // streaming one `SELECT 1` row per locked tuple over TCP.
                let sql = lock.translated_count_sql()?;
                let count: i64 = bind(sqlx::query(sql), &checked.statement.params, sql)
                    .fetch_one(&mut **tx)
                    .await
                    .with_context(|| format!("locking rows for {sql}"))?
                    .try_get(0)?;
                (
                    Cow::Borrowed(sql),
                    u64::try_from(count).context("PostgreSQL row-lock count is negative")?,
                )
            } else {
                let (sql, params) = prepare(
                    Dialect::Postgres,
                    &checked.statement.sql,
                    &checked.statement.params,
                )?;
                let affected = bind(sqlx::query(&sql), &params, &sql)
                    .execute(&mut **tx)
                    .await
                    .with_context(|| format!("executing {sql}"))?
                    .rows_affected();
                (Cow::Owned(sql), affected)
            };
            if let Some(expected) = checked.expected_rows {
                anyhow::ensure!(
                    affected == expected,
                    "checked batch expected {expected} affected rows, got {affected} for {sql}"
                );
            }
            remaining = tail;
        }
        Ok(())
    }

    #[cfg(test)]
    mod null_type_oid_tests {
        use sqlx::postgres::types::Oid;

        use super::null_type_oid;

        #[test]
        fn detects_standard_and_bytea_casts_case_and_whitespace_insensitively() {
            assert_eq!(null_type_oid("SELECT CAST($1 AS BIGINT)", 1), Oid(20));
            assert_eq!(null_type_oid("SELECT CAST($2 AS VARCHAR)", 2), Oid(1043));
            assert_eq!(null_type_oid("SELECT CAST($3 AS TEXT)", 3), Oid(25));
            assert_eq!(null_type_oid("SELECT CAST($4 AS BYTEA)", 4), Oid(17));
            assert_eq!(
                null_type_oid("SELECT cast( \n\t$5\t  as   bytea )", 5),
                Oid(17)
            );
            assert_eq!(
                null_type_oid("WHERE col = cast ( $6 as varchar(128) )", 6),
                Oid(1043)
            );
            assert_eq!(null_type_oid("WHERE col = CaSt($7 As TeXt)", 7), Oid(25));
        }

        #[test]
        fn respects_parameter_digit_and_keyword_boundaries() {
            assert_eq!(null_type_oid("SELECT CAST($10 AS TEXT)", 1), Oid(705));
            assert_eq!(null_type_oid("SELECT CAST($10 AS TEXT)", 10), Oid(25));
            assert_eq!(null_type_oid("SELECT RECAST($1 AS TEXT)", 1), Oid(705));
            assert_eq!(null_type_oid("SELECT $1, $2", 1), Oid(705));
            assert_eq!(null_type_oid("SELECT $1, CAST($1 AS BIGINT)", 1), Oid(20));
        }
    }

    #[cfg(test)]
    mod transaction_tests {
        //! Real PostgreSQL checks for deadlock recovery and retained row-count fences.
        //!
        //! The ignored test uses an isolated local server selected with
        //! `AOS_TEST_POSTGRES_SOCKET`. Its private schema is removed after the check.

        use std::time::Duration;

        use anyhow::{Context, Result};
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};

        use super::checked_batch;
        use crate::backend::CheckedStatement;
        use crate::backend::Statement;
        use crate::value::Value;

        #[tokio::test]
        #[ignore = "requires an isolated PostgreSQL server via AOS_TEST_POSTGRES_SOCKET"]
        async fn row_locks_preserve_tuples_block_writers_and_roll_back_count_mismatches()
        -> Result<()> {
            let socket = std::env::var("AOS_TEST_POSTGRES_SOCKET")?;
            anyhow::ensure!(socket.starts_with('/'), "a local Unix socket is required");
            let pool = PgPoolOptions::new()
                .max_connections(3)
                .connect_with(
                    PgConnectOptions::new()
                        .host(&socket)
                        .username("postgres")
                        .database("postgres")
                        .ssl_mode(PgSslMode::Disable),
                )
                .await?;
            let schema = format!("row_lock_{}", uuid::Uuid::new_v4().simple());
            sqlx::raw_sql(&format!(
                "CREATE SCHEMA {schema};
                 CREATE TABLE {schema}.counters (id BIGINT PRIMARY KEY, value BIGINT NOT NULL);
                 INSERT INTO {schema}.counters VALUES (1, 0), (2, 0);"
            ))
            .execute(&pool)
            .await?;

            let result = check_row_locks(&pool, &schema).await;
            let cleanup = sqlx::raw_sql(&format!("DROP SCHEMA {schema} CASCADE"))
                .execute(&pool)
                .await;
            pool.close().await;
            result?;
            cleanup?;
            Ok(())
        }

        async fn check_row_locks(pool: &sqlx::PgPool, schema: &str) -> Result<()> {
            let table = format!("{schema}.counters");
            let lock = CheckedStatement::row_lock(
                &table,
                "value",
                "id = ?1 AND value = ?2",
                vec![Value::Int(1), Value::Int(0)],
                1,
            );
            let version_sql = format!("SELECT xmin::text FROM {table} WHERE id = 1");
            let original: String = sqlx::query_scalar(&version_sql).fetch_one(pool).await?;

            let mut owner = pool.begin().await?;
            super::checked_statements(&mut owner, &[lock.clone()]).await?;
            let mut writer = pool.begin().await?;
            sqlx::query("SET LOCAL lock_timeout = '100ms'")
                .execute(&mut *writer)
                .await?;
            let blocked = sqlx::query(&format!("UPDATE {table} SET value = 1 WHERE id = 1"))
                .execute(&mut *writer)
                .await
                .expect_err("a checked row lock must block a concurrent writer");
            assert_eq!(
                blocked
                    .as_database_error()
                    .and_then(sqlx::error::DatabaseError::code)
                    .as_deref(),
                Some("55P03")
            );
            writer.rollback().await?;
            owner.commit().await?;

            let retained: String = sqlx::query_scalar(&version_sql).fetch_one(pool).await?;
            assert_eq!(
                original, retained,
                "locking must not create a new tuple version"
            );

            let mut wrong_count = lock;
            wrong_count.expected_rows = Some(2);
            let rejected = checked_batch(
                pool,
                &[
                    CheckedStatement::exact(
                        format!("UPDATE {table} SET value = 1 WHERE id = 2"),
                        Vec::new(),
                        1,
                    ),
                    wrong_count,
                ],
            )
            .await;
            assert!(rejected.is_err());
            let unchanged: i64 =
                sqlx::query_scalar(&format!("SELECT value FROM {table} WHERE id = 2"))
                    .fetch_one(pool)
                    .await?;
            assert_eq!(unchanged, 0, "count mismatch must roll back earlier writes");
            Ok(())
        }

        #[tokio::test]
        #[ignore = "requires an isolated PostgreSQL server via AOS_TEST_POSTGRES_SOCKET"]
        async fn deadlocks_retry_after_rollback_and_row_count_failures_remain_terminal()
        -> Result<()> {
            let socket = std::env::var("AOS_TEST_POSTGRES_SOCKET")
                .context("AOS_TEST_POSTGRES_SOCKET is required")?;
            anyhow::ensure!(socket.starts_with('/'), "a local Unix socket is required");

            let options = PgConnectOptions::new()
                .host(&socket)
                .username("postgres")
                .database("postgres")
                .ssl_mode(PgSslMode::Disable);
            let pool = PgPoolOptions::new()
                .max_connections(6)
                .acquire_timeout(Duration::from_secs(5))
                .connect_with(options)
                .await?;
            let schema = format!("checked_batch_{}", uuid::Uuid::new_v4().simple());
            sqlx::raw_sql(&format!(
                "CREATE SCHEMA {schema};
                 CREATE TABLE {schema}.counters (id BIGINT PRIMARY KEY, value BIGINT NOT NULL);
                 INSERT INTO {schema}.counters VALUES (1, 0), (2, 0);
                 CREATE SEQUENCE {schema}.attempts;"
            ))
            .execute(&pool)
            .await?;

            let result = check_transaction_recovery(&pool, &schema).await;
            let cleanup = sqlx::raw_sql(&format!("DROP SCHEMA {schema} CASCADE"))
                .execute(&pool)
                .await;
            pool.close().await;

            result?;
            cleanup?;
            Ok(())
        }

        async fn check_transaction_recovery(pool: &sqlx::PgPool, schema: &str) -> Result<()> {
            let advisory_key = (uuid::Uuid::new_v4().as_u128() & 0x7fff_ffff) as i64;
            let mut coordinator = pool.acquire().await?;
            sqlx::query("SELECT pg_advisory_lock($1)")
                .bind(advisory_key)
                .execute(&mut *coordinator)
                .await?;

            let first_pool = pool.clone();
            let first_statements = opposing_updates(schema, advisory_key, 1, 2);
            let first =
                tokio::spawn(async move { checked_batch(&first_pool, &first_statements).await });

            let second_pool = pool.clone();
            let second_statements = opposing_updates(schema, advisory_key, 2, 1);
            let second =
                tokio::spawn(async move { checked_batch(&second_pool, &second_statements).await });

            // Both transactions hold their first row before the coordinator releases
            // the shared gate. Taking the second row then creates a real deadlock.
            let both_waiting = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let waiting: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*) FROM pg_locks
                         WHERE locktype = 'advisory' AND NOT granted
                           AND classid = 0 AND objid::bigint = $1",
                    )
                    .bind(advisory_key)
                    .fetch_one(pool)
                    .await?;
                    if waiting == 2 {
                        return Ok::<(), sqlx::Error>(());
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await;

            sqlx::query("SELECT pg_advisory_unlock($1)")
                .bind(advisory_key)
                .execute(&mut *coordinator)
                .await?;
            drop(coordinator);

            let completed = tokio::time::timeout(Duration::from_secs(10), async {
                first.await??;
                second.await??;
                Ok::<(), anyhow::Error>(())
            })
            .await;
            both_waiting??;
            completed??;

            let values: Vec<i64> =
                sqlx::query_scalar(&format!("SELECT value FROM {schema}.counters ORDER BY id"))
                    .fetch_all(pool)
                    .await?;
            assert_eq!(
                values,
                vec![2, 2],
                "an aborted attempt must not count twice"
            );

            // Sequences intentionally survive transaction rollback, making the number
            // of attempts observable even though the checked writes are rolled back.
            let refused = checked_batch(
                pool,
                &[
                    Statement::new(format!("SELECT nextval('{schema}.attempts')"), Vec::new())
                        .unchecked(),
                    Statement::new(
                        format!("UPDATE {schema}.counters SET value = value + 1 WHERE id = 1"),
                        Vec::new(),
                    )
                    .expecting(1),
                    Statement::new(
                        format!("UPDATE {schema}.counters SET value = value + 1 WHERE id = 999"),
                        Vec::new(),
                    )
                    .expecting(1),
                ],
            )
            .await;
            assert!(
                refused.is_err(),
                "a failed row-count fence must remain refused"
            );

            let attempts: i64 =
                sqlx::query_scalar(&format!("SELECT last_value FROM {schema}.attempts"))
                    .fetch_one(pool)
                    .await?;
            assert_eq!(attempts, 1, "a row-count refusal must not retry");

            let values: Vec<i64> =
                sqlx::query_scalar(&format!("SELECT value FROM {schema}.counters ORDER BY id"))
                    .fetch_all(pool)
                    .await?;
            assert_eq!(
                values,
                vec![2, 2],
                "a row-count refusal rolls back all writes"
            );
            Ok(())
        }

        fn opposing_updates(
            schema: &str,
            advisory_key: i64,
            first: i64,
            second: i64,
        ) -> Vec<CheckedStatement> {
            vec![
                Statement::new(
                    format!("UPDATE {schema}.counters SET value = value + 1 WHERE id = ?1"),
                    vec![Value::Int(first)],
                )
                .expecting(1),
                Statement::new(
                    "SELECT pg_advisory_xact_lock(?1)",
                    vec![Value::Int(advisory_key)],
                )
                .unchecked(),
                Statement::new(
                    format!("UPDATE {schema}.counters SET value = value + 1 WHERE id = ?1"),
                    vec![Value::Int(second)],
                )
                .expecting(1),
            ]
        }
    }

    #[cfg(test)]
    mod tests {
        use super::decode_numeric_i64;

        #[test]
        fn decodes_integral_postgres_numeric_binary_values() {
            // 12,345 = 1 * 10,000 + 2,345.
            let positive = [0, 2, 0, 1, 0, 0, 0, 0, 0, 1, 9, 41];
            assert_eq!(decode_numeric_i64(&positive).unwrap(), 12_345);

            let negative = [0, 1, 0, 0, 0x40, 0, 0, 0, 0, 7];
            assert_eq!(decode_numeric_i64(&negative).unwrap(), -7);
        }

        #[test]
        fn rejects_fractional_or_malformed_postgres_numeric_values() {
            let fractional = [0, 1, 0xff, 0xff, 0, 0, 0, 1, 0, 1];
            assert!(decode_numeric_i64(&fractional).is_err());
            assert!(decode_numeric_i64(&[0, 1]).is_err());
        }
    }
}

#[cfg(feature = "mysql")]
mod mysql {
    //! The mysql binding, decoding, and statement helpers.
    //!
    //! Translation rewrites `?N` to positional `?` (reordering reused
    //! placeholders) and the DDL/upsert syntax to mysql's; `execute_insert`
    //! reads `last_insert_id()` from the query result.

    use anyhow::{Context, Result};
    use sqlx::{MySql, MySqlPool, Row as _, TypeInfo, ValueRef};

    use super::super::super::dialect::Dialect;
    use super::super::super::value::{Row, Value};
    use super::super::{CheckedStatement, Statement, prepare};

    /// Parses an aggregate DECIMAL that is contractually an integer.
    ///
    /// MySQL promotes `SUM(BIGINT)` to DECIMAL even when every input and the
    /// destination hub value are integral. Parsing the protocol text directly
    /// preserves the full range and rejects fractional or overflowing values
    /// instead of routing through `f64`.
    fn decode_decimal_i64(value: &str) -> Result<i64> {
        value
            .parse::<i64>()
            .with_context(|| format!("MySQL DECIMAL is not an i64: {value:?}"))
    }

    /// Binds `params` onto a mysql query.
    fn bind<'q>(
        mut query: sqlx::query::Query<'q, MySql, sqlx::mysql::MySqlArguments>,
        params: &'q [Value],
    ) -> sqlx::query::Query<'q, MySql, sqlx::mysql::MySqlArguments> {
        for value in params {
            query = match value {
                Value::Null => query.bind(Option::<i64>::None),
                Value::Int(n) => query.bind(*n),
                Value::Real(f) => query.bind(*f),
                Value::Text(s) => query.bind(s.as_str()),
                Value::Bytes(b) => query.bind(b.as_slice()),
            };
        }
        query
    }

    /// Decodes one mysql row into a hub [`Row`], keyed on each column's type.
    fn decode(row: &sqlx::mysql::MySqlRow) -> Result<Row> {
        let mut values = Vec::with_capacity(row.len());
        for i in 0..row.len() {
            let raw = row.try_get_raw(i)?;
            if raw.is_null() {
                values.push(Value::Null);
                continue;
            }
            // mysql column type names are upper-case keywords; the hub schema
            // maps onto integer, floating-point, blob, and text classes.
            let type_info = raw.type_info();
            let type_name = type_info.name();
            let value = match type_name {
                "TINYINT" | "SMALLINT" | "MEDIUMINT" | "INT" | "BIGINT" | "BOOLEAN" => {
                    Value::Int(row.try_get::<i64, _>(i)?)
                }
                "TINYINT UNSIGNED" | "SMALLINT UNSIGNED" | "MEDIUMINT UNSIGNED"
                | "INT UNSIGNED" | "BIGINT UNSIGNED" => Value::Int(
                    i64::try_from(row.try_get::<u64, _>(i)?)
                        .with_context(|| format!("MySQL {type_name} exceeds i64"))?,
                ),
                "FLOAT" | "DOUBLE" => Value::Real(row.try_get::<f64, _>(i)?),
                "DECIMAL" => {
                    // sqlx deliberately requires its optional BigDecimal type
                    // for checked DECIMAL decoding. The wire representation is
                    // text, so bypass only the type compatibility check and
                    // immediately apply the hub's stricter integral contract.
                    let decimal = row.try_get_unchecked::<String, _>(i)?;
                    Value::Int(decode_decimal_i64(&decimal)?)
                }
                "BLOB" | "TINYBLOB" | "MEDIUMBLOB" | "LONGBLOB" | "VARBINARY" | "BINARY" => {
                    Value::Bytes(row.try_get::<Vec<u8>, _>(i)?)
                }
                // TEXT/VARCHAR/CHAR and anything else is read as text.
                _ => Value::Text(row.try_get::<String, _>(i)?),
            };
            values.push(value);
        }
        Ok(Row::new(values))
    }

    /// Runs a non-`SELECT` statement, returning rows affected.
    pub(super) async fn execute(pool: &MySqlPool, sql: &str, params: &[Value]) -> Result<u64> {
        let (sql, params) = prepare(Dialect::Mysql, sql, params)?;
        let result = bind(sqlx::query(&sql), &params)
            .execute(pool)
            .await
            .with_context(|| format!("executing {sql}"))?;
        Ok(result.rows_affected())
    }

    /// Runs an `INSERT` and reads `last_insert_id()` from its result.
    pub(super) async fn execute_insert(
        pool: &MySqlPool,
        sql: &str,
        params: &[Value],
    ) -> Result<i64> {
        let (sql, params) = prepare(Dialect::Mysql, sql, params)?;
        let result = bind(sqlx::query(&sql), &params)
            .execute(pool)
            .await
            .with_context(|| format!("executing {sql}"))?;
        Ok(i64::try_from(result.last_insert_id()).unwrap_or(i64::MAX))
    }

    /// Runs a `SELECT` statement, returning all rows.
    pub(super) async fn query(pool: &MySqlPool, sql: &str, params: &[Value]) -> Result<Vec<Row>> {
        let (sql, params) = prepare(Dialect::Mysql, sql, params)?;
        let rows = bind(sqlx::query(&sql), &params)
            .fetch_all(pool)
            .await
            .with_context(|| format!("querying {sql}"))?;
        rows.iter().map(decode).collect()
    }

    /// Runs `stmts` inside one mysql transaction, committing on success.
    pub(super) async fn batch(pool: &MySqlPool, stmts: &[Statement]) -> Result<()> {
        let mut tx = pool.begin().await.context("beginning mysql transaction")?;
        for stmt in stmts {
            let (sql, params) = prepare(Dialect::Mysql, &stmt.sql, &stmt.params)?;
            bind(sqlx::query(&sql), &params)
                .execute(&mut *tx)
                .await
                .with_context(|| format!("executing {sql}"))?;
        }
        tx.commit().await.context("committing mysql transaction")?;
        Ok(())
    }

    /// Configures every pooled MySQL connection for `READ COMMITTED` isolation
    /// so lock-first transactions match the PostgreSQL portability contract.
    pub(super) fn pool_options() -> sqlx::mysql::MySqlPoolOptions {
        use sqlx::Executor as _;

        sqlx::mysql::MySqlPoolOptions::new().after_connect(|connection, _metadata| {
            Box::pin(async move {
                connection
                    .execute(super::MYSQL_SESSION_ISOLATION_SQL)
                    .await?;
                Ok(())
            })
        })
    }

    /// Returns whether `error` wraps a MySQL `ER_LOCK_DEADLOCK` (1213) error.
    pub(super) fn is_mysql_deadlock(error: &anyhow::Error) -> bool {
        error.chain().any(|cause| {
            cause.downcast_ref::<sqlx::Error>().is_some_and(|sqlx_err| {
                sqlx_err.as_database_error().is_some_and(|db_err| {
                    let number = db_err
                        .try_downcast_ref::<sqlx::mysql::MySqlDatabaseError>()
                        .map(sqlx::mysql::MySqlDatabaseError::number);
                    super::is_mysql_deadlock_code(number, db_err.code().as_deref())
                })
            })
        })
    }

    /// Runs a checked MySQL transaction with bounded deadlock recovery.
    ///
    /// # Errors
    ///
    /// Returns an error for failed statements, row-count assertions, rollback,
    /// commit, or exhausted deadlock recovery.
    pub(super) async fn checked_batch(pool: &MySqlPool, stmts: &[CheckedStatement]) -> Result<()> {
        const MAX_DEADLOCK_RETRIES: u8 = 2;
        let mut retries = 0_u8;

        loop {
            let mut tx = pool.begin().await.context("beginning mysql transaction")?;
            match checked_statements(&mut tx, stmts).await {
                Ok(()) => {
                    return tx.commit().await.context("committing mysql transaction");
                }
                Err(error) => {
                    let deadlock = is_mysql_deadlock(&error);

                    // Only a server-confirmed deadlock (1213) and acknowledged
                    // rollback allow the original statement list to run again.
                    // Every affected-row fence remains in place on retry.
                    tx.rollback()
                        .await
                        .context("rolling back mysql checked transaction")?;
                    if !deadlock || retries == MAX_DEADLOCK_RETRIES {
                        return Err(error);
                    }

                    retries += 1;
                    tracing::warn!(retries, "retrying rolled-back mysql deadlock");
                    tokio::time::sleep(std::time::Duration::from_millis(5 * u64::from(retries)))
                        .await;
                }
            }
        }
    }

    async fn checked_statements(
        tx: &mut sqlx::Transaction<'_, MySql>,
        stmts: &[CheckedStatement],
    ) -> Result<()> {
        for checked in stmts {
            let (sql, params) = prepare(
                Dialect::Mysql,
                &checked.statement.sql,
                &checked.statement.params,
            )?;
            let result = bind(sqlx::query(&sql), &params)
                .execute(&mut **tx)
                .await
                .with_context(|| format!("executing {sql}"))?;
            if let Some(expected) = checked.expected_rows {
                anyhow::ensure!(
                    result.rows_affected() == expected,
                    "checked batch expected {expected} affected rows, got {} for {sql}",
                    result.rows_affected()
                );
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use std::borrow::Cow;
        use std::fmt;

        use super::{decode_decimal_i64, is_mysql_deadlock};

        #[derive(Debug)]
        struct FakeDbError {
            code: Option<String>,
        }

        impl fmt::Display for FakeDbError {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "fake mysql error ({:?})", self.code)
            }
        }

        impl std::error::Error for FakeDbError {}

        impl sqlx::error::DatabaseError for FakeDbError {
            fn message(&self) -> &str {
                "fake mysql error"
            }

            fn code(&self) -> Option<Cow<'_, str>> {
                self.code.as_deref().map(Cow::Borrowed)
            }

            fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
                self
            }

            fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
                self
            }

            fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
                self
            }

            fn kind(&self) -> sqlx::error::ErrorKind {
                sqlx::error::ErrorKind::Other
            }
        }

        #[test]
        fn decodes_integral_mysql_decimal_values() {
            assert_eq!(decode_decimal_i64("0").unwrap(), 0);
            assert_eq!(decode_decimal_i64("9223372036854775807").unwrap(), i64::MAX);
            assert_eq!(
                decode_decimal_i64("-9223372036854775808").unwrap(),
                i64::MIN
            );
        }

        #[test]
        fn rejects_fractional_or_overflowing_mysql_decimal_values() {
            assert!(decode_decimal_i64("1.0").is_err());
            assert!(decode_decimal_i64("9223372036854775808").is_err());
            assert!(decode_decimal_i64("not-a-number").is_err());
        }

        #[test]
        fn classifies_mysql_1213_deadlock_errors() {
            let deadlock: anyhow::Error =
                anyhow::Error::new(sqlx::Error::Database(Box::new(FakeDbError {
                    code: Some("1213".to_owned()),
                })))
                .context("executing statement");
            assert!(is_mysql_deadlock(&deadlock));

            let dup_key: anyhow::Error =
                anyhow::Error::new(sqlx::Error::Database(Box::new(FakeDbError {
                    code: Some("1062".to_owned()),
                })))
                .context("executing statement");
            assert!(!is_mysql_deadlock(&dup_key));

            let row_mismatch = anyhow::anyhow!("checked batch expected 1 affected rows, got 0");
            assert!(!is_mysql_deadlock(&row_mismatch));
        }
    }
}

#[cfg(test)]
mod mysql_portability_tests {
    use super::{MYSQL_DEADLOCK_ERROR_NUMBER, MYSQL_SESSION_ISOLATION_SQL, is_mysql_deadlock_code};

    #[test]
    fn mysql_session_isolation_matches_read_committed_and_classifies_1213_deadlock() {
        assert_eq!(
            MYSQL_SESSION_ISOLATION_SQL,
            "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED"
        );
        assert_eq!(MYSQL_DEADLOCK_ERROR_NUMBER, 1213);

        assert!(is_mysql_deadlock_code(Some(1213), Some("40001")));
        assert!(is_mysql_deadlock_code(Some(1213), None));
        assert!(is_mysql_deadlock_code(None, Some("1213")));

        assert!(!is_mysql_deadlock_code(Some(1205), Some("HY000")));
        assert!(!is_mysql_deadlock_code(Some(1062), Some("23000")));
        assert!(!is_mysql_deadlock_code(None, Some("40001")));
        assert!(!is_mysql_deadlock_code(None, None));
    }
}

#[cfg(test)]
mod cancellation_tests {
    use super::{Row, SqlxBackend, Value};
    use crate::backend::Backend as _;

    #[tokio::test]
    async fn cancelled_acquisition_preserves_in_memory_sqlite_rows() {
        for path in ["", ":memory:"] {
            let backend = SqlxBackend::connect_sqlite(path).await.unwrap();
            backend
                .execute(
                    "CREATE TABLE cancellation_probe (value INTEGER NOT NULL)",
                    &[],
                )
                .await
                .unwrap();
            backend
                .execute("INSERT INTO cancellation_probe VALUES (73)", &[])
                .await
                .unwrap();
            let pool = match &backend {
                SqlxBackend::Sqlite(pool) => pool,
                #[cfg(any(feature = "postgres", feature = "mysql"))]
                _ => panic!("expected SQLite"),
            };

            for _ in 0..32 {
                // Poll an idle acquisition once, then cancel it at any async
                // boundary. SQLx's default health probe can drop the sole
                // connection here, leaving the next query with an empty DB.
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    while pool.num_idle() == 0 {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
                let mut acquisition = Box::pin(pool.acquire());
                if let std::task::Poll::Ready(connection) = futures_util::poll!(&mut acquisition) {
                    drop(connection.unwrap());
                }
                drop(acquisition);

                let rows = backend
                    .query("SELECT value FROM cancellation_probe", &[])
                    .await
                    .unwrap();
                assert_eq!(rows, vec![Row::new(vec![Value::Int(73)])]);
            }
        }
    }
}
