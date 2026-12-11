//! PostgreSQL reset-only initialization under one transaction advisory lock.

use anyhow::{Context, Result, ensure};
use sqlx::{PgConnection, PgPool};

use crate::backend::schema_lineage::MAX_SCHEMA_IDENTITY_BYTES;
use crate::backend::schema_lineage::MINIMUM_SERVING_GENERATION_CONFIG_KEY;
use crate::backend::schema_lineage::RESET_REQUIRED;
use crate::backend::schema_lineage::SchemaAdmission;
use crate::backend::schema_lineage::ServingVersionWindow;
use crate::backend::schema_lineage::admit_serving_window_with_floor;
use crate::backend::schema_lineage::parse_minimum_serving_generation;
use crate::db::HISTORICAL_SCHEMA_IDENTITY;
use crate::db::MIGRATIONS;
use crate::db::SCHEMA_IDENTITY;
use crate::db::SCHEMA_VERSION_DDL;
use crate::dialect::Dialect;

// This application namespace exists before any schema bookkeeping table.
const MIGRATION_LOCK: i64 = 0x414f_535f_5343_484d;
// Dedicated session advisory lock serializing post-migration data backfills.
const BACKFILL_LOCK: i64 = 0x414f_535f_4241_434b;

pub(super) async fn acquire_backfill_lock(
    pool: &PgPool,
) -> Result<Box<dyn crate::backend::MigrationBackfillGuard>> {
    use sqlx::Connection as _;

    let mut connection = pool.acquire().await?.detach();
    if let Err(error) = sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(BACKFILL_LOCK)
        .execute(&mut connection)
        .await
    {
        let _ = connection.close().await;
        return Err(error.into());
    }
    Ok(Box::new(PostgresBackfillGuard { connection }))
}

struct PostgresBackfillGuard {
    connection: PgConnection,
}

#[async_trait::async_trait]
impl crate::backend::MigrationBackfillGuard for PostgresBackfillGuard {
    async fn release(mut self: Box<Self>) -> Result<()> {
        use sqlx::Connection as _;

        let unlock = sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)")
            .bind(BACKFILL_LOCK)
            .fetch_one(&mut self.connection)
            .await;
        let close = self.connection.close().await;
        ensure!(
            unlock?,
            "PostgreSQL startup backfill advisory lock was not released"
        );
        close?;
        Ok(())
    }
}

pub(super) async fn migrate_with_window(pool: &PgPool, window: ServingVersionWindow) -> Result<()> {
    ensure!(
        window.target_version <= MIGRATIONS.len(),
        "{RESET_REQUIRED}"
    );
    let mut transaction = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(MIGRATION_LOCK)
        .execute(&mut *transaction)
        .await?;
    // Restrict unqualified DDL to the selected owned schema. Otherwise a
    // lower search-path schema could satisfy CREATE IF NOT EXISTS and be
    // stamped despite the first schema being empty.
    let selected: String = sqlx::query_scalar("SELECT current_schema()::text")
        .fetch_one(&mut *transaction)
        .await?;
    ensure!(
        !selected.is_empty() && selected.len() <= 255,
        "{RESET_REQUIRED}"
    );
    sqlx::query("SELECT set_config('search_path',quote_ident($1),true)")
        .bind(&selected)
        .execute(&mut *transaction)
        .await?;
    let admission = inspect(&mut transaction, window)
        .await
        .context(RESET_REQUIRED)?;
    if admission.needs_migration(window.target_version) {
        if admission.applied == 0 {
            sqlx::query(&Dialect::Postgres.translate(SCHEMA_VERSION_DDL)?.sql)
                .execute(&mut *transaction)
                .await?;
        }
        for script in &MIGRATIONS[admission.applied..window.target_version] {
            for statement in crate::backend::split_statements(script) {
                sqlx::query(&Dialect::Postgres.translate(&statement)?.sql)
                    .execute(&mut *transaction)
                    .await?;
            }
        }
        if admission.applied == 0 {
            let stamped =
                sqlx::query("UPDATE hub_schema_identity SET identity=$1 WHERE identity=$2")
                    .bind(SCHEMA_IDENTITY)
                    .bind(HISTORICAL_SCHEMA_IDENTITY)
                    .execute(&mut *transaction)
                    .await?;
            ensure!(
                stamped.rows_affected() == 1,
                "fresh serving identity did not settle"
            );
            sqlx::query("INSERT INTO schema_version(version) VALUES ($1)")
                .bind(i64::try_from(window.target_version)?)
                .execute(&mut *transaction)
                .await?;
        } else {
            let stamped = sqlx::query("UPDATE hub_schema_identity SET identity=$1")
                .bind(SCHEMA_IDENTITY)
                .execute(&mut *transaction)
                .await?;
            ensure!(
                stamped.rows_affected() == 1,
                "forward PostgreSQL serving identity did not settle"
            );
            let updated = sqlx::query("UPDATE schema_version SET version=$1 WHERE version=$2")
                .bind(i64::try_from(window.target_version)?)
                .bind(i64::try_from(admission.applied)?)
                .execute(&mut *transaction)
                .await?;
            ensure!(
                updated.rows_affected() == 1,
                "forward PostgreSQL schema version did not settle"
            );
        }
        sqlx::query(
            "INSERT INTO instance_config(config_key, value) VALUES ($1, $2)
             ON CONFLICT(config_key) DO NOTHING",
        )
        .bind(MINIMUM_SERVING_GENERATION_CONFIG_KEY)
        .bind(window.min_serving_version.to_string())
        .execute(&mut *transaction)
        .await?;
    }
    let current = inspect(&mut transaction, window).await?;
    ensure!(
        window.admits_settled(current.applied),
        "PostgreSQL schema migration did not settle"
    );
    transaction.commit().await?;
    Ok(())
}

/// SQL predicate checking whether the active schema contains any non-extension
/// user relation, routine, or type.
///
/// Managed PostgreSQL providers commonly pre-install extensions such as
/// `pg_stat_statements`, `pgcrypto`, or `uuid-ossp` in `public`. Objects owned
/// by an extension (`pg_depend.deptype = 'e'`) are excluded so a freshly
/// provisioned managed database is recognized as empty rather than triggering
/// `RESET_REQUIRED`.
pub(crate) const EMPTY_SCHEMA_QUERY: &str = "\
SELECT NOT EXISTS (\
  SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace \
    WHERE n.nspname=current_schema() \
      AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid='pg_class'::regclass AND d.objid=c.oid AND d.deptype='e') \
  UNION ALL \
  SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace \
    WHERE n.nspname=current_schema() \
      AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid='pg_proc'::regclass AND d.objid=p.oid AND d.deptype='e') \
  UNION ALL \
  SELECT 1 FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace \
    WHERE n.nspname=current_schema() \
      AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid='pg_type'::regclass AND d.objid=t.oid AND d.deptype='e')\
)";

async fn inspect(
    connection: &mut PgConnection,
    window: ServingVersionWindow,
) -> Result<SchemaAdmission> {
    // Count every user-owned relation, routine, and type in the selected
    // schema while ignoring objects owned by installed extensions.
    let empty: bool = sqlx::query_scalar(EMPTY_SCHEMA_QUERY)
        .fetch_one(&mut *connection)
        .await?;
    if empty {
        return admit_serving_window_with_floor(true, &[], &[], None, window);
    }
    let tables: Vec<String> = sqlx::query_scalar("SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=current_schema() AND c.relkind='r' AND c.relname IN ('schema_version','hub_schema_identity') ORDER BY c.relname LIMIT 3")
        .fetch_all(&mut *connection).await?;
    ensure!(
        tables == ["hub_schema_identity", "schema_version"],
        "{RESET_REQUIRED}"
    );
    let sizes: Vec<i32> =
        sqlx::query_scalar("SELECT octet_length(identity) FROM hub_schema_identity LIMIT 2")
            .fetch_all(&mut *connection)
            .await?;
    ensure!(
        sizes.len() == 1 && (1..=i32::try_from(MAX_SCHEMA_IDENTITY_BYTES)?).contains(&sizes[0]),
        "{RESET_REQUIRED}"
    );
    let identities: Vec<String> =
        sqlx::query_scalar("SELECT identity FROM hub_schema_identity LIMIT 2")
            .fetch_all(&mut *connection)
            .await?;
    let versions: Vec<i64> = sqlx::query_scalar("SELECT version FROM schema_version LIMIT 2")
        .fetch_all(&mut *connection)
        .await?;
    let has_instance_config: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=current_schema() AND c.relkind='r' AND c.relname='instance_config')",
    )
    .fetch_one(&mut *connection)
    .await?;
    let mut min_serving_generation = None;
    if has_instance_config
        && let Some(raw) = sqlx::query_scalar::<_, String>(
            "SELECT value FROM instance_config WHERE config_key = $1",
        )
        .bind(MINIMUM_SERVING_GENERATION_CONFIG_KEY)
        .fetch_optional(&mut *connection)
        .await?
    {
        min_serving_generation = Some(
            parse_minimum_serving_generation(&raw).map_err(|_| anyhow::anyhow!(RESET_REQUIRED))?,
        );
    }
    admit_serving_window_with_floor(
        false,
        &versions,
        &identities,
        min_serving_generation,
        window,
    )
}

#[cfg(test)]
mod tests {
    use super::EMPTY_SCHEMA_QUERY;

    #[test]
    fn empty_schema_query_excludes_extension_owned_objects() {
        for class in [
            "'pg_class'::regclass",
            "'pg_proc'::regclass",
            "'pg_type'::regclass",
        ] {
            assert!(
                EMPTY_SCHEMA_QUERY.contains(class),
                "EMPTY_SCHEMA_QUERY must filter extension objects for {class}"
            );
        }
        assert!(EMPTY_SCHEMA_QUERY.contains("pg_depend"));
        assert!(EMPTY_SCHEMA_QUERY.contains("deptype='e'"));
    }
}
