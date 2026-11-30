//! Held read-only PostgreSQL input for inert logical archives.
//!
//! PostgreSQL 18 and the exact current generation-sixteen semantic catalogue are
//! admitted. One REPEATABLE READ READ ONLY transaction owns catalogue checks,
//! source audit and bounded row pages. ACCESS SHARE locks prevent physical heap
//! rewriting while internal `ctid` locators enumerate the held snapshot. Neither
//! those locators nor source connection credentials enter exported logical rows.
//! This reader does not initialize, migrate, import or activate a Hub.

use std::time::{Duration, Instant};

use anyhow::{ensure, Result};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Postgres, Transaction};

use super::sqlite_snapshot::{
    CompiledSqliteSnapshotCatalogue, CompiledSqliteSnapshotObjectKind, SqliteSnapshotPage,
    SqliteSnapshotSchema, SqliteSnapshotTableCount, SqliteSnapshotTableSchema,
};

#[path = "postgres_snapshot/audit.rs"]
mod audit;
#[path = "postgres_snapshot/catalogue.rs"]
mod catalogue;
#[path = "postgres_snapshot/paging.rs"]
mod paging;

pub use paging::PostgresSnapshotTable;

/// Minimum supported PostgreSQL `server_version_num` (PostgreSQL 16.0).
pub const MIN_SUPPORTED_POSTGRES_VERSION_NUM: u32 = 160_000;

/// First PostgreSQL `server_version_num` supporting `SET LOCAL transaction_timeout`
/// (PostgreSQL 17.0).
pub const POSTGRES_TRANSACTION_TIMEOUT_MIN_VERSION_NUM: u32 = 170_000;

/// Reports whether a PostgreSQL `server_version_num` is supported (`>= 16.0`).
#[must_use]
pub fn is_supported_postgres_version(version_num: u32) -> bool {
    version_num >= MIN_SUPPORTED_POSTGRES_VERSION_NUM
}

/// Bounds on source work for one held PostgreSQL capture.
#[derive(Debug, Clone, Copy)]
pub struct PostgresSnapshotLimits {
    /// Overall held-transaction duration, greater than zero and at most 300s.
    pub max_duration: Duration,
    /// Individual statement duration, at most 30s and at most the overall bound.
    pub statement_timeout: Duration,
    /// Maximum wait for acquiring catalogue/table locks, at most 5s.
    pub lock_timeout: Duration,
}

impl Default for PostgresSnapshotLimits {
    fn default() -> Self {
        Self {
            max_duration: Duration::from_secs(300),
            statement_timeout: Duration::from_secs(30),
            lock_timeout: Duration::from_secs(5),
        }
    }
}

impl PostgresSnapshotLimits {
    fn validate(self) -> Result<()> {
        ensure!(
            self.max_duration.as_millis() > 0
                && self.max_duration <= Duration::from_secs(300)
                && self.statement_timeout.as_millis() > 0
                && self.statement_timeout <= Duration::from_secs(30)
                && self.statement_timeout <= self.max_duration
                && self.lock_timeout.as_millis() > 0
                && self.lock_timeout <= Duration::from_secs(5)
                && self.lock_timeout <= self.max_duration,
            "PostgreSQL snapshot work limits exceed supported bounds"
        );
        Ok(())
    }
}

/// Successful exact-catalogue admission and held-snapshot row counts.
///
/// PostgreSQL has no SQLite integrity-check equivalent. This evidence declares
/// enforced, validated compiled constraints and exact counts, not disk integrity
/// or independent application/object closure. Construction remains private.
#[derive(Debug, Clone)]
pub struct PostgresSnapshotSourceAudit {
    table_counts: Vec<SqliteSnapshotTableCount>,
    catalogue_sha256: String,
    checked_expressions: usize,
}

impl PostgresSnapshotSourceAudit {
    /// Borrows all source table counts in trusted catalogue order.
    pub fn table_counts(&self) -> &[SqliteSnapshotTableCount] {
        &self.table_counts
    }

    /// Returns the number of CHECK and FK expressions checked against source rows.
    pub fn checked_expressions(&self) -> usize {
        self.checked_expressions
    }

    /// Borrows the normalized semantic catalogue commitment.
    pub fn catalogue_sha256(&self) -> &str {
        &self.catalogue_sha256
    }
}

/// One dedicated connection holding a bounded read-only source transaction.
pub struct PostgresSnapshotReader {
    transaction: Transaction<'static, Postgres>,
    pool: PgPool,
    schema: SqliteSnapshotSchema,
    deadline: Instant,
    statement_timeout: Duration,
    audit: PostgresSnapshotSourceAudit,
}

impl PostgresSnapshotReader {
    /// Opens and audits an existing current PostgreSQL source without writes.
    ///
    /// The connection string is used only for this dedicated pool. Errors omit
    /// connection/SQL diagnostics, which can otherwise contain private details.
    /// PostgreSQL major versions older than 16 fail closed before catalogue SQL.
    ///
    /// # Errors
    ///
    /// Rejects invalid limits, unavailable connections, unsupported lineage or
    /// engine, altered schema, unvalidated constraints, denied reads and timeouts.
    pub async fn open(database_url: &str, limits: PostgresSnapshotLimits) -> Result<Self> {
        limits.validate()?;
        ensure!(
            crate::db::MIGRATIONS.len() == 27,
            "PostgreSQL capture contract requires explicit generation-twenty-seven support"
        );
        Self::open_inner(database_url, limits)
            .await
            .map_err(|_| anyhow::anyhow!("PostgreSQL snapshot source admission failed"))
    }

    async fn open_inner(database_url: &str, limits: PostgresSnapshotLimits) -> Result<Self> {
        let deadline = Instant::now()
            .checked_add(limits.max_duration)
            .ok_or_else(|| anyhow::anyhow!("snapshot deadline overflow"))?;
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .test_before_acquire(false)
            .acquire_timeout(limits.lock_timeout)
            .connect(database_url)
            .await?;
        let mut transaction = pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        // Utility SET/SHOW and locks precede the first MVCC catalogue query.
        // Otherwise an intervening DDL commit could leave old catalogue facts
        // paired with a newly rewritten physical heap.
        sqlx::raw_sql(&format!(
            "SET LOCAL search_path TO pg_catalog, public; \
             SET LOCAL statement_timeout TO '{}ms'; \
             SET LOCAL lock_timeout TO '{}ms'; \
             SET LOCAL idle_in_transaction_session_timeout TO '{}ms'",
            limits.statement_timeout.as_millis(),
            limits.lock_timeout.as_millis(),
            limits.max_duration.as_millis(),
        ))
        .execute(&mut *transaction)
        .await?;
        let version: String = sqlx::query_scalar("SHOW server_version_num")
            .fetch_one(&mut *transaction)
            .await?;
        let version_num = version.parse::<u32>()?;
        ensure!(
            is_supported_postgres_version(version_num),
            "unsupported PostgreSQL major version (requires PostgreSQL 16 or newer)"
        );
        // `transaction_timeout` was introduced in PostgreSQL 17; apply it when
        // available while relying on `statement_timeout`,
        // `idle_in_transaction_session_timeout`, and the client deadline on PG 16.
        if version_num >= POSTGRES_TRANSACTION_TIMEOUT_MIN_VERSION_NUM {
            sqlx::raw_sql(&format!(
                "SET LOCAL transaction_timeout TO '{}ms'",
                limits.max_duration.as_millis()
            ))
            .execute(&mut *transaction)
            .await?;
        }

        // Length-first budgets describe the bytes returned to the Rust client.
        // Cross-encoding conversion could expand text after octet_length checks.
        for setting in ["server_encoding", "client_encoding"] {
            let encoding: String = sqlx::query_scalar(&format!("SHOW {setting}"))
                .fetch_one(&mut *transaction)
                .await?;
            ensure!(
                encoding == "UTF8",
                "unsupported PostgreSQL source text encoding"
            );
        }

        let compiled = CompiledSqliteSnapshotCatalogue::load_generation(27).await?;
        let schema = compiled.schema().clone();
        // All names come from the compiled catalogue. These locks prohibit
        // concurrent rewrite/drop while ordinary DML and VACUUM remain allowed.
        let mut relations = compiled
            .definitions()
            .iter()
            .filter(|definition| {
                matches!(
                    definition.kind(),
                    CompiledSqliteSnapshotObjectKind::Table
                        | CompiledSqliteSnapshotObjectKind::View
                )
            })
            .map(|definition| definition.name())
            .collect::<Vec<_>>();
        relations.sort_unstable();
        let names = relations
            .into_iter()
            .map(|name| format!("public.{}", quote(name)))
            .collect::<Vec<_>>()
            .join(", ");
        sqlx::query(&format!("LOCK TABLE {names} IN ACCESS SHARE MODE"))
            .execute(&mut *transaction)
            .await?;
        let facts = catalogue::read(&mut transaction).await?;
        let catalogue_sha256 = catalogue::digest(&facts)?;
        ensure!(
            catalogue_sha256 == catalogue::expected_sha256(),
            "changed PostgreSQL semantic catalogue"
        );
        let version_matches: bool = sqlx::query_scalar(
            "SELECT count(*)=1 AND min(version)=27 AND max(version)=27 FROM public.schema_version",
        )
        .fetch_one(&mut *transaction)
        .await?;
        ensure!(version_matches, "unsupported PostgreSQL source generation");
        let identity_matches: bool = sqlx::query_scalar(
            "SELECT count(*)=1 AND bool_and(identity=$1) FROM public.hub_schema_identity",
        )
        .bind(&schema.identity)
        .fetch_one(&mut *transaction)
        .await?;
        ensure!(identity_matches, "source identity mismatch");

        let checked_expressions =
            audit::constraints(&mut transaction, &facts, deadline, limits.statement_timeout)
                .await?;
        let mut table_counts = Vec::with_capacity(schema.tables.len());
        for table in &schema.tables {
            refresh_timeout(&mut transaction, deadline, limits.statement_timeout).await?;
            let rows: i64 = sqlx::query_scalar(&format!(
                "SELECT count(*)::bigint FROM public.{}",
                quote(&table.name)
            ))
            .fetch_one(&mut *transaction)
            .await?;
            table_counts.push(SqliteSnapshotTableCount {
                table: table.name.clone(),
                rows: u64::try_from(rows)?,
            });
        }
        ensure!(
            Instant::now() < deadline,
            "snapshot source deadline exhausted"
        );
        Ok(Self {
            transaction,
            pool,
            schema,
            deadline,
            statement_timeout: limits.statement_timeout,
            audit: PostgresSnapshotSourceAudit {
                table_counts,
                catalogue_sha256,
                checked_expressions,
            },
        })
    }

    /// Borrows the exact logical schema shared with current archive classifiers.
    pub fn schema(&self) -> &SqliteSnapshotSchema {
        &self.schema
    }

    /// Borrows opaque successful source admission and row counts.
    pub fn audit(&self) -> &PostgresSnapshotSourceAudit {
        &self.audit
    }

    /// Starts bounded enumeration of a compiled source table.
    ///
    /// # Errors
    ///
    /// Rejects unknown tables and exhausted transaction duration.
    pub fn table(&mut self, name: &str) -> Result<PostgresSnapshotTable<'_>> {
        ensure!(
            Instant::now() < self.deadline,
            "snapshot source deadline exhausted"
        );
        let schema = self
            .schema
            .tables
            .iter()
            .find(|table| table.name == name)
            .ok_or_else(|| anyhow::anyhow!("table is not in the compiled source catalogue"))?
            .clone();
        Ok(PostgresSnapshotTable::new(
            &mut self.transaction,
            schema,
            self.deadline,
            self.statement_timeout,
        ))
    }

    /// Releases the held snapshot and closes its dedicated pool.
    ///
    /// # Errors
    ///
    /// Returns an error if rollback cannot be confirmed. No write is committed.
    pub async fn close(self) -> Result<()> {
        self.transaction
            .rollback()
            .await
            .map_err(|_| anyhow::anyhow!("snapshot source close failed"))?;
        self.pool.close().await;
        ensure!(
            Instant::now() < self.deadline,
            "snapshot source deadline exhausted"
        );
        Ok(())
    }
}

fn quote(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

async fn refresh_timeout(
    transaction: &mut Transaction<'static, Postgres>,
    deadline: Instant,
    limit: Duration,
) -> Result<()> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| anyhow::anyhow!("snapshot source deadline exhausted"))?;
    let milliseconds = remaining.min(limit).as_millis();
    ensure!(milliseconds > 0, "snapshot source deadline exhausted");
    sqlx::query("SELECT set_config('statement_timeout', $1, true)")
        .bind(format!("{milliseconds}ms"))
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

/// Imports all retained tables from an already-verified SQLite staging database
/// into a fresh empty PostgreSQL schema (`>= 16.0`) inside a single atomic
/// transaction.
///
/// The caller must supply `ordered_tables` in parent-before-child foreign-key
/// order (`(table_name, columns)`). Fails closed if the PostgreSQL server is
/// older than 16, the target schema is non-empty, any row insert fails, or
/// final row counts / schema lineage markers disagree.
///
/// # Errors
///
/// Returns an error on connection failure, unsupported PostgreSQL version,
/// non-empty target schema, DDL/DML error, or verification mismatch.
pub async fn restore_postgres_from_verified_sqlite(
    database_url: &str,
    verified_sqlite_path: &std::path::Path,
    ordered_tables: &[(String, Vec<String>)],
) -> Result<u64> {
    use crate::backend::sqlite_snapshot::{SqliteSnapshotLimits, SqliteSnapshotReader};
    use crate::db::{HISTORICAL_SCHEMA_IDENTITY, MIGRATIONS, SCHEMA_IDENTITY, SCHEMA_VERSION_DDL};
    use crate::dialect::Dialect;
    use crate::value::Value;

    const MIGRATION_LOCK: i64 = 0x414f_535f_5343_484d;

    let pool = PgPoolOptions::new()
        .max_connections(1)
        .test_before_acquire(false)
        .connect(database_url)
        .await?;

    let result = async {
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(MIGRATION_LOCK)
            .execute(&mut *tx)
            .await?;

        let version: String = sqlx::query_scalar("SHOW server_version_num")
            .fetch_one(&mut *tx)
            .await?;
        let version_num = version.parse::<u32>()?;
        ensure!(
            is_supported_postgres_version(version_num),
            "unsupported PostgreSQL major version (requires PostgreSQL 16 or newer)"
        );

        let selected: String = sqlx::query_scalar("SELECT current_schema()::text")
            .fetch_one(&mut *tx)
            .await?;
        ensure!(
            !selected.is_empty() && selected.len() <= 255,
            "invalid PostgreSQL target schema"
        );
        sqlx::query("SELECT set_config('search_path', quote_ident($1), true)")
            .bind(&selected)
            .execute(&mut *tx)
            .await?;

        // Refuse to restore into a non-empty PostgreSQL schema.
        let empty: bool = sqlx::query_scalar(
            "SELECT NOT EXISTS (
               SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=current_schema()
               UNION ALL
               SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname=current_schema()
               UNION ALL
               SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace WHERE n.nspname=current_schema()
             )",
        )
        .fetch_one(&mut *tx)
        .await?;
        ensure!(empty, "PostgreSQL restore target schema must be empty");

        // Initialize the canonical PostgreSQL schema inside the same transaction.
        sqlx::query(&Dialect::Postgres.translate(SCHEMA_VERSION_DDL)?.sql)
            .execute(&mut *tx)
            .await?;
        for script in MIGRATIONS {
            for statement in crate::backend::split_statements(script) {
                sqlx::query(&Dialect::Postgres.translate(&statement)?.sql)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        let stamped = sqlx::query("UPDATE hub_schema_identity SET identity=$1 WHERE identity=$2")
            .bind(SCHEMA_IDENTITY)
            .bind(HISTORICAL_SCHEMA_IDENTITY)
            .execute(&mut *tx)
            .await?;
        ensure!(
            stamped.rows_affected() == 1,
            "PostgreSQL restore schema identity did not settle"
        );
        sqlx::query("INSERT INTO schema_version(version) VALUES ($1)")
            .bind(i64::try_from(MIGRATIONS.len())?)
            .execute(&mut *tx)
            .await?;

        // Clear any default seed rows created by migrations before streaming exact rows.
        for (table, _) in ordered_tables.iter().rev() {
            sqlx::query(&format!("DELETE FROM {}", quote(table)))
                .execute(&mut *tx)
                .await?;
        }

        let mut reader = SqliteSnapshotReader::open(verified_sqlite_path).await?;
        let page_limits = SqliteSnapshotLimits::default();
        let mut total_restored = 0_u64;

        for (table_name, columns) in ordered_tables {
            let col_list = columns
                .iter()
                .map(|c| quote(c))
                .collect::<Vec<_>>()
                .join(", ");
            let placeholders = (1..=columns.len())
                .map(|i| format!("${i}"))
                .collect::<Vec<_>>()
                .join(", ");
            let insert_sql = format!(
                "INSERT INTO {} ({col_list}) VALUES ({placeholders})",
                quote(table_name)
            );
            let mut expected_table_rows = 0_u64;
            let mut cursor = reader.table(table_name)?;
            loop {
                let page = cursor.next_page(page_limits).await?;
                for row in page.rows {
                    let mut query = sqlx::query(&insert_sql);
                    for idx in 0..row.len() {
                        let val = row
                            .value(idx)
                            .ok_or_else(|| anyhow::anyhow!("missing verified snapshot cell"))?;
                        query = match val {
                            Value::Null => query.bind(Option::<String>::None),
                            Value::Int(v) => query.bind(*v),
                            Value::Real(v) => query.bind(*v),
                            Value::Text(v) => query.bind(v.as_str()),
                            Value::Bytes(v) => query.bind(v.as_slice()),
                        };
                    }
                    query.execute(&mut *tx).await?;
                    expected_table_rows += 1;
                    total_restored += 1;
                }
                if page.finished {
                    break;
                }
            }

            let pg_count: i64 = sqlx::query_scalar(&format!(
                "SELECT COUNT(*)::bigint FROM {}",
                quote(table_name)
            ))
            .fetch_one(&mut *tx)
            .await?;
            ensure!(
                u64::try_from(pg_count).ok() == Some(expected_table_rows),
                "PostgreSQL restore row count mismatch on {table_name}"
            );

            // Synchronize any serial/identity sequence attached to `id`.
            if columns.iter().any(|c| c == "id") {
                let seq: Option<String> =
                    sqlx::query_scalar("SELECT pg_get_serial_sequence($1, 'id')")
                        .bind(table_name)
                        .fetch_one(&mut *tx)
                        .await?;
                if let Some(seq_name) = seq {
                    let max_id: Option<i64> = sqlx::query_scalar(&format!(
                        "SELECT MAX(id)::bigint FROM {}",
                        quote(table_name)
                    ))
                    .fetch_one(&mut *tx)
                    .await?;
                    if let Some(max_id) = max_id {
                        sqlx::query("SELECT setval($1::regclass, $2, true)")
                            .bind(&seq_name)
                            .bind(max_id)
                            .execute(&mut *tx)
                            .await?;
                    }
                }
            }
        }

        reader.close().await?;

        let identity_ok: bool = sqlx::query_scalar(
            "SELECT COUNT(*)=1 AND bool_and(identity=$1) FROM hub_schema_identity",
        )
        .bind(SCHEMA_IDENTITY)
        .fetch_one(&mut *tx)
        .await?;
        let version_ok: bool = sqlx::query_scalar(
            "SELECT COUNT(*)=1 AND MIN(version)=$1 AND MAX(version)=$1 FROM schema_version",
        )
        .bind(i64::try_from(MIGRATIONS.len())?)
        .fetch_one(&mut *tx)
        .await?;
        ensure!(
            identity_ok && version_ok,
            "PostgreSQL restore lineage verification failed"
        );

        tx.commit().await?;
        Ok(total_restored)
    }
    .await;

    pool.close().await;
    result
}

#[cfg(test)]
#[path = "postgres_snapshot/tests.rs"]
mod tests;

#[cfg(test)]
mod version_tests {
    use super::*;

    #[test]
    fn accepts_postgresql_16_through_18_and_newer_and_rejects_older() {
        assert!(!is_supported_postgres_version(150_009));
        assert!(!is_supported_postgres_version(159_999));
        assert!(is_supported_postgres_version(160_000));
        assert!(is_supported_postgres_version(160_006));
        assert!(is_supported_postgres_version(170_000));
        assert!(is_supported_postgres_version(180_000));
        assert!(is_supported_postgres_version(190_000));
    }
}
