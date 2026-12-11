//! MySQL-family schema initialization, partial-init resumption, and forward
//! migration with a same-connection named lock.
//!
//! DDL can commit implicitly. A detached connection owns the lock through every
//! statement; cancellation closes it rather than returning a held lock to the
//! pool. Fresh initialization creates and seeds `schema_version`,
//! `hub_schema_version`, and `hub_schema_identity` (with an explicit
//! in-progress marker at version 0) up front, then advances both version
//! ledgers atomically after each individual migration script. A crash mid-init
//! therefore resumes idempotently from the last completed script instead of
//! leaving the database stuck in `RESET_REQUIRED`, while incompatible foreign
//! or historical schemas still fail closed before any write.

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use sqlx::{Connection as _, MySqlConnection, MySqlPool, Row as _};

use crate::backend::schema_lineage::MAX_SCHEMA_IDENTITY_BYTES;
use crate::backend::schema_lineage::MINIMUM_SERVING_GENERATION_CONFIG_KEY;
use crate::backend::schema_lineage::RESET_REQUIRED;
use crate::backend::schema_lineage::SchemaAdmission;
use crate::backend::schema_lineage::ServingVersionWindow;
use crate::backend::schema_lineage::admit_serving_window_with_floor;
use crate::backend::schema_lineage::parse_minimum_serving_generation;
use crate::db::MIGRATIONS;
use crate::db::SCHEMA_IDENTITY;
use crate::db::SCHEMA_VERSION_DDL;
use crate::dialect::Dialect;

/// Explicit identity stamped up front during fresh MySQL initialization until
/// every baseline migration script settles at `MIGRATIONS.len()`.
const MYSQL_INIT_IN_PROGRESS_IDENTITY: &str = "aos-hub/canonical-serving/init-in-progress";

/// Canonical sorted list of tracking tables created by
/// [`bootstrap_fresh_mysql_tracking`].
const MYSQL_TRACKING_TABLES: [&str; 3] = [
    "hub_schema_identity",
    "hub_schema_version",
    "schema_version",
];

/// MySQL/MariaDB server error codes that represent an already-committed DDL or
/// baseline seed statement when resuming an interrupted fresh initialization.
const MYSQL_ERR_TABLE_EXISTS: &str = "1050";
const MYSQL_ERR_DUP_FIELDNAME: &str = "1060";
const MYSQL_ERR_DUP_KEYNAME: &str = "1061";
const MYSQL_ERR_DUP_ENTRY: &str = "1062";

#[derive(Debug, Clone, PartialEq, Eq)]
enum MysqlInspection {
    /// Completely empty database ready for fresh initialization.
    FreshEmpty,
    /// Interrupted fresh initialization recorded up front; resumes idempotently
    /// at script `applied`.
    PartialInitResume { applied: usize },
    /// Existing canonical serving database (at current version or eligible for
    /// forward migration).
    Serving(SchemaAdmission),
}

pub(super) async fn migrate_with_window(
    pool: &MySqlPool,
    window: ServingVersionWindow,
) -> Result<()> {
    ensure!(
        window.target_version <= MIGRATIONS.len(),
        "{RESET_REQUIRED}"
    );
    let mut connection = pool.acquire().await?.detach();
    let database: String = sqlx::query_scalar("SELECT DATABASE()")
        .fetch_one(&mut connection)
        .await?;
    let lock = format!(
        "aos-hub-schema:{}",
        &hex::encode(Sha256::digest(database.as_bytes()))[..48]
    );
    let acquired: Option<i64> = sqlx::query_scalar("SELECT GET_LOCK(?,30)")
        .bind(&lock)
        .fetch_one(&mut connection)
        .await?;
    ensure!(
        acquired == Some(1),
        "Hub schema initialization lock was not acquired"
    );

    let result = migrate_held(&mut connection, window).await;
    let release = sqlx::query_scalar::<_, Option<i64>>("SELECT RELEASE_LOCK(?)")
        .bind(&lock)
        .fetch_one(&mut connection)
        .await;
    let close = connection.close().await;
    // Preserve the initialization error even if cleanup also fails. Closing the
    // detached connection remains the final lock-release fence in either case.
    result?;
    ensure!(
        release? == Some(1),
        "Hub schema initialization lock was not released"
    );
    close?;
    Ok(())
}

pub(super) async fn acquire_backfill_lock(
    pool: &MySqlPool,
) -> Result<Box<dyn crate::backend::MigrationBackfillGuard>> {
    let mut connection = pool.acquire().await?.detach();
    let database: String = match sqlx::query_scalar("SELECT DATABASE()")
        .fetch_one(&mut connection)
        .await
    {
        Ok(name) => name,
        Err(error) => {
            let _ = connection.close().await;
            return Err(error.into());
        }
    };
    let lock = format!(
        "aos-hub-backfill:{}",
        &hex::encode(Sha256::digest(database.as_bytes()))[..46]
    );
    let acquired: Option<i64> = match sqlx::query_scalar("SELECT GET_LOCK(?,30)")
        .bind(&lock)
        .fetch_one(&mut connection)
        .await
    {
        Ok(acquired) => acquired,
        Err(error) => {
            let _ = connection.close().await;
            return Err(error.into());
        }
    };
    if acquired != Some(1) {
        let _ = connection.close().await;
        anyhow::bail!("Hub startup backfill lock was not acquired");
    }
    Ok(Box::new(MysqlBackfillGuard { connection, lock }))
}

struct MysqlBackfillGuard {
    connection: MySqlConnection,
    lock: String,
}

#[async_trait::async_trait]
impl crate::backend::MigrationBackfillGuard for MysqlBackfillGuard {
    async fn release(mut self: Box<Self>) -> Result<()> {
        let release = sqlx::query_scalar::<_, Option<i64>>("SELECT RELEASE_LOCK(?)")
            .bind(&self.lock)
            .fetch_one(&mut self.connection)
            .await;
        let close = self.connection.close().await;
        ensure!(
            release? == Some(1),
            "Hub startup backfill lock was not released"
        );
        close?;
        Ok(())
    }
}

async fn migrate_held(
    connection: &mut MySqlConnection,
    window: ServingVersionWindow,
) -> Result<()> {
    let state = inspect(connection, window).await.context(RESET_REQUIRED)?;
    match state {
        MysqlInspection::FreshEmpty => {
            bootstrap_fresh_mysql_tracking(connection).await?;
            run_mysql_scripts(connection, 0, window.target_version, true, false).await?;
            finalize_fresh_mysql_identity(connection, window.min_serving_version).await?;
        }
        MysqlInspection::PartialInitResume { applied } => {
            if applied < window.target_version {
                run_mysql_scripts(connection, applied, window.target_version, true, true).await?;
            }
            finalize_fresh_mysql_identity(connection, window.min_serving_version).await?;
        }
        MysqlInspection::Serving(admission) => {
            if admission.needs_migration(window.target_version) {
                run_mysql_scripts(
                    connection,
                    admission.applied,
                    window.target_version,
                    false,
                    false,
                )
                .await?;
                update_serving_mysql_identity(connection, window.min_serving_version).await?;
            }
        }
    }
    ensure!(
        matches!(
            inspect(connection, window).await?,
            MysqlInspection::Serving(SchemaAdmission { applied })
                if window.admits_settled(applied)
        ),
        "MySQL-family schema migration did not settle"
    );
    Ok(())
}

async fn bootstrap_fresh_mysql_tracking(connection: &mut MySqlConnection) -> Result<()> {
    for statement in [
        SCHEMA_VERSION_DDL,
        "CREATE TABLE IF NOT EXISTS hub_schema_version(id INTEGER PRIMARY KEY,version INTEGER NOT NULL)",
        "CREATE TABLE IF NOT EXISTS hub_schema_identity(identity TEXT PRIMARY KEY)",
    ] {
        sqlx::query(&Dialect::Mysql.translate(statement)?.sql)
            .execute(&mut *connection)
            .await?;
    }
    let mut transaction = connection.begin().await?;
    sqlx::query("INSERT INTO schema_version(version) VALUES (0)")
        .execute(&mut *transaction)
        .await?;
    sqlx::query("INSERT INTO hub_schema_version(id,version) VALUES (1,0)")
        .execute(&mut *transaction)
        .await?;
    sqlx::query("INSERT INTO hub_schema_identity(identity) VALUES (?)")
        .bind(MYSQL_INIT_IN_PROGRESS_IDENTITY)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(())
}

async fn run_mysql_scripts(
    connection: &mut MySqlConnection,
    start_version: usize,
    target_version: usize,
    is_fresh_init: bool,
    resuming_partial_init: bool,
) -> Result<()> {
    let mut current_version = start_version;
    for (offset, script) in MIGRATIONS[start_version..target_version].iter().enumerate() {
        let script_index = start_version + offset;
        let tolerate_partial_resume = resuming_partial_init && offset == 0;
        for statement in crate::backend::split_statements(script) {
            if is_fresh_init && script_index == 0 && is_bootstrap_identity_statement(&statement) {
                continue;
            }
            let translated = Dialect::Mysql.translate(&statement)?.sql;
            let sql = if is_fresh_init {
                make_mysql_ddl_idempotent(&translated)
            } else {
                translated
            };
            match sqlx::query(&sql).execute(&mut *connection).await {
                Ok(_) => {}
                Err(error)
                    if tolerate_partial_resume && is_idempotent_resume_sqlx_error(&error) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let next_version = current_version + 1;
        // MySQL DDL commits implicitly: advance both ledgers immediately after
        // each script so a subsequent crash never replays earlier committed DDL.
        advance_mysql_version(connection, current_version, next_version).await?;
        current_version = next_version;
    }
    Ok(())
}

async fn finalize_fresh_mysql_identity(
    connection: &mut MySqlConnection,
    min_serving_version: usize,
) -> Result<()> {
    let mut transaction = connection.begin().await?;
    let stamped = sqlx::query("UPDATE hub_schema_identity SET identity=? WHERE identity=?")
        .bind(SCHEMA_IDENTITY)
        .bind(MYSQL_INIT_IN_PROGRESS_IDENTITY)
        .execute(&mut *transaction)
        .await?;
    ensure!(
        stamped.rows_affected() == 1,
        "fresh MySQL serving identity did not settle"
    );
    sqlx::query("INSERT IGNORE INTO instance_config(config_key, value) VALUES (?, ?)")
        .bind(MINIMUM_SERVING_GENERATION_CONFIG_KEY)
        .bind(min_serving_version.to_string())
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(())
}

async fn update_serving_mysql_identity(
    connection: &mut MySqlConnection,
    min_serving_version: usize,
) -> Result<()> {
    let mut transaction = connection.begin().await?;
    let stamped = sqlx::query("UPDATE hub_schema_identity SET identity=?")
        .bind(SCHEMA_IDENTITY)
        .execute(&mut *transaction)
        .await?;
    ensure!(
        stamped.rows_affected() == 1,
        "forward MySQL serving identity did not settle"
    );
    sqlx::query("INSERT IGNORE INTO instance_config(config_key, value) VALUES (?, ?)")
        .bind(MINIMUM_SERVING_GENERATION_CONFIG_KEY)
        .bind(min_serving_version.to_string())
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(())
}

async fn advance_mysql_version(
    connection: &mut MySqlConnection,
    from_version: usize,
    to_version: usize,
) -> Result<()> {
    let from = i64::try_from(from_version)?;
    let to = i64::try_from(to_version)?;
    let mut transaction = connection.begin().await?;
    let updated_legacy = sqlx::query("UPDATE schema_version SET version=? WHERE version=?")
        .bind(to)
        .bind(from)
        .execute(&mut *transaction)
        .await?;
    ensure!(
        updated_legacy.rows_affected() == 1,
        "forward MySQL schema_version did not settle"
    );
    let updated_keyed =
        sqlx::query("UPDATE hub_schema_version SET version=? WHERE id=1 AND version=?")
            .bind(to)
            .bind(from)
            .execute(&mut *transaction)
            .await?;
    ensure!(
        updated_keyed.rows_affected() == 1,
        "forward MySQL hub_schema_version did not settle"
    );
    transaction.commit().await?;
    Ok(())
}

async fn inspect(
    connection: &mut MySqlConnection,
    window: ServingVersionWindow,
) -> Result<MysqlInspection> {
    let empty: i64 = sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() UNION ALL SELECT 1 FROM information_schema.routines WHERE routine_schema=DATABASE() UNION ALL SELECT 1 FROM information_schema.triggers WHERE trigger_schema=DATABASE() UNION ALL SELECT 1 FROM information_schema.events WHERE event_schema=DATABASE())")
        .fetch_one(&mut *connection).await?;
    if empty == 1 {
        return Ok(MysqlInspection::FreshEmpty);
    }

    // Check for an interrupted `bootstrap_fresh_mysql_tracking` run: MySQL DDL
    // commits implicitly, so a crash after 1, 2, or 3 `CREATE TABLE IF NOT EXISTS`
    // statements (before the seed transaction commits) leaves only empty
    // tracking tables with zero application tables or non-table objects.
    let all_base_tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE() AND table_type='BASE TABLE' ORDER BY table_name LIMIT 4",
    )
    .fetch_all(&mut *connection)
    .await?;
    let has_non_base_objects: i64 = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_type<>'BASE TABLE' UNION ALL SELECT 1 FROM information_schema.routines WHERE routine_schema=DATABASE() UNION ALL SELECT 1 FROM information_schema.triggers WHERE trigger_schema=DATABASE() UNION ALL SELECT 1 FROM information_schema.events WHERE event_schema=DATABASE())",
    )
    .fetch_one(&mut *connection)
    .await?;
    if has_non_base_objects == 0
        && !all_base_tables.is_empty()
        && all_base_tables
            .iter()
            .all(|name| MYSQL_TRACKING_TABLES.contains(&name.as_str()))
    {
        let schema_version_rows = if all_base_tables.iter().any(|name| name == "schema_version") {
            sqlx::query_scalar::<_, i64>("SELECT EXISTS(SELECT 1 FROM schema_version LIMIT 1)")
                .fetch_one(&mut *connection)
                .await? as usize
        } else {
            0
        };
        let hub_schema_version_rows = if all_base_tables
            .iter()
            .any(|name| name == "hub_schema_version")
        {
            sqlx::query_scalar::<_, i64>("SELECT EXISTS(SELECT 1 FROM hub_schema_version LIMIT 1)")
                .fetch_one(&mut *connection)
                .await? as usize
        } else {
            0
        };
        let hub_schema_identity_rows = if all_base_tables
            .iter()
            .any(|name| name == "hub_schema_identity")
        {
            sqlx::query_scalar::<_, i64>("SELECT EXISTS(SELECT 1 FROM hub_schema_identity LIMIT 1)")
                .fetch_one(&mut *connection)
                .await? as usize
        } else {
            0
        };
        if let Some(fresh) = classify_interrupted_fresh_bootstrap(
            &all_base_tables,
            false,
            schema_version_rows,
            hub_schema_version_rows,
            hub_schema_identity_rows,
        ) {
            return Ok(fresh);
        }
    }

    let tables: Vec<String> = sqlx::query_scalar("SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE() AND table_type='BASE TABLE' AND table_name IN ('schema_version','hub_schema_identity','hub_schema_version') ORDER BY table_name LIMIT 4")
        .fetch_all(&mut *connection).await?;
    ensure!(tables == MYSQL_TRACKING_TABLES, "{RESET_REQUIRED}");
    let lengths: Vec<i64> = sqlx::query_scalar(
        "SELECT CAST(octet_length(identity) AS SIGNED) FROM hub_schema_identity LIMIT 2",
    )
    .fetch_all(&mut *connection)
    .await?;
    ensure!(
        lengths.len() == 1 && (1..=i64::try_from(MAX_SCHEMA_IDENTITY_BYTES)?).contains(&lengths[0]),
        "{RESET_REQUIRED}"
    );
    let identities: Vec<String> =
        sqlx::query_scalar("SELECT identity FROM hub_schema_identity LIMIT 2")
            .fetch_all(&mut *connection)
            .await?;
    let versions: Vec<i64> = sqlx::query_scalar("SELECT version FROM schema_version LIMIT 2")
        .fetch_all(&mut *connection)
        .await?;
    let keyed = sqlx::query("SELECT id,version FROM hub_schema_version LIMIT 2")
        .fetch_all(&mut *connection)
        .await?;
    let keyed_pairs = keyed
        .into_iter()
        .map(|row| Ok((row.try_get::<i64, _>(0)?, row.try_get::<i64, _>(1)?)))
        .collect::<Result<Vec<(i64, i64)>>>()?;
    let has_instance_config: i64 = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_type='BASE TABLE' AND table_name='instance_config')",
    )
    .fetch_one(&mut *connection)
    .await?;
    let mut min_serving_generation = None;
    if has_instance_config == 1
        && let Some(raw) = sqlx::query_scalar::<_, String>(
            "SELECT value FROM instance_config WHERE config_key = ?",
        )
        .bind(MINIMUM_SERVING_GENERATION_CONFIG_KEY)
        .fetch_optional(&mut *connection)
        .await?
    {
        min_serving_generation = Some(
            parse_minimum_serving_generation(&raw).map_err(|_| anyhow::anyhow!(RESET_REQUIRED))?,
        );
    }
    classify_mysql_state_with_floor(
        &versions,
        &keyed_pairs,
        &identities,
        min_serving_generation,
        window,
    )
}

/// Classifies an interrupted [`bootstrap_fresh_mysql_tracking`] run as
/// resumable [`MysqlInspection::FreshEmpty`] when only a subset of the three
/// tracking tables exist, every present tracking table is empty, and no
/// application tables or non-table objects exist.
fn classify_interrupted_fresh_bootstrap(
    all_base_tables: &[String],
    has_non_base_objects: bool,
    schema_version_rows: usize,
    hub_schema_version_rows: usize,
    hub_schema_identity_rows: usize,
) -> Option<MysqlInspection> {
    if has_non_base_objects || all_base_tables.is_empty() {
        return None;
    }
    let only_tracking_tables = all_base_tables
        .iter()
        .all(|name| MYSQL_TRACKING_TABLES.contains(&name.as_str()));
    if !only_tracking_tables {
        return None;
    }
    if schema_version_rows == 0 && hub_schema_version_rows == 0 && hub_schema_identity_rows == 0 {
        Some(MysqlInspection::FreshEmpty)
    } else {
        None
    }
}

#[cfg(test)]
fn classify_mysql_state(
    versions: &[i64],
    keyed_versions: &[(i64, i64)],
    identities: &[String],
    window: ServingVersionWindow,
) -> Result<MysqlInspection> {
    classify_mysql_state_with_floor(versions, keyed_versions, identities, None, window)
}

fn classify_mysql_state_with_floor(
    versions: &[i64],
    keyed_versions: &[(i64, i64)],
    identities: &[String],
    minimum_serving_generation: Option<usize>,
    window: ServingVersionWindow,
) -> Result<MysqlInspection> {
    ensure!(
        keyed_versions.len() == 1 && keyed_versions[0].0 == 1 && versions == [keyed_versions[0].1],
        "{RESET_REQUIRED}"
    );
    if identities == [MYSQL_INIT_IN_PROGRESS_IDENTITY] {
        let applied = usize::try_from(versions[0]).map_err(|_| anyhow::anyhow!(RESET_REQUIRED))?;
        ensure!(applied <= window.target_version, "{RESET_REQUIRED}");
        return Ok(MysqlInspection::PartialInitResume { applied });
    }
    Ok(MysqlInspection::Serving(admit_serving_window_with_floor(
        false,
        versions,
        identities,
        minimum_serving_generation,
        window,
    )?))
}

fn is_bootstrap_identity_statement(statement: &str) -> bool {
    let normalized = statement
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    normalized.starts_with("create table hub_schema_identity")
        || normalized.starts_with("create table if not exists hub_schema_identity")
        || normalized.starts_with("insert into hub_schema_identity")
}

fn make_mysql_ddl_idempotent(sql: &str) -> String {
    let trimmed = sql.trim_start();
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("CREATE TABLE ") && !upper.starts_with("CREATE TABLE IF NOT EXISTS ") {
        let rest = &trimmed["CREATE TABLE ".len()..];
        return format!("CREATE TABLE IF NOT EXISTS {rest}");
    }
    sql.to_owned()
}

fn is_idempotent_resume_mysql_error_code(code: &str) -> bool {
    matches!(
        code,
        MYSQL_ERR_TABLE_EXISTS
            | MYSQL_ERR_DUP_FIELDNAME
            | MYSQL_ERR_DUP_KEYNAME
            | MYSQL_ERR_DUP_ENTRY
    )
}

fn is_idempotent_resume_sqlx_error(error: &sqlx::Error) -> bool {
    match error {
        sqlx::Error::Database(db_err) => db_err
            .code()
            .is_some_and(|code| is_idempotent_resume_mysql_error_code(code.as_ref())),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{HISTORICAL_SCHEMA_IDENTITY, SCHEMA_LINEAGE};

    #[test]
    fn classifies_partial_init_resume_serving_and_incompatible_mysql_states() {
        let current_window = ServingVersionWindow::current();
        // Fresh init interrupted at script 0, mid-way, or after all scripts before final stamp.
        for applied in [0usize, 1, 12, MIGRATIONS.len()] {
            let v = i64::try_from(applied).unwrap();
            assert_eq!(
                classify_mysql_state(
                    &[v],
                    &[(1, v)],
                    &[MYSQL_INIT_IN_PROGRESS_IDENTITY.to_owned()],
                    current_window,
                )
                .unwrap(),
                MysqlInspection::PartialInitResume { applied }
            );
        }

        // Out-of-bounds partial init fails closed.
        let too_high = i64::try_from(MIGRATIONS.len() + 1).unwrap();
        assert!(
            classify_mysql_state(
                &[too_high],
                &[(1, too_high)],
                &[MYSQL_INIT_IN_PROGRESS_IDENTITY.to_owned()],
                current_window,
            )
            .is_err()
        );

        // Serving databases bearing lineage prefix or versioned canonical identity admit cleanly.
        assert_eq!(
            classify_mysql_state(
                &[28],
                &[(1, 28)],
                &[SCHEMA_LINEAGE.to_owned()],
                current_window,
            )
            .unwrap(),
            MysqlInspection::Serving(SchemaAdmission { applied: 28 })
        );
        assert_eq!(
            classify_mysql_state(
                &[i64::try_from(MIGRATIONS.len()).unwrap()],
                &[(1, i64::try_from(MIGRATIONS.len()).unwrap())],
                &[SCHEMA_IDENTITY.to_owned()],
                current_window,
            )
            .unwrap(),
            MysqlInspection::Serving(SchemaAdmission {
                applied: MIGRATIONS.len(),
            })
        );

        // Rolling-upgrade forward-compat window admits DB 1 generation ahead and rejects +2.
        let ahead = MIGRATIONS.len() + 1;
        let ahead_i64 = i64::try_from(ahead).unwrap();
        let rolling = ServingVersionWindow::with_forward_compat(MIGRATIONS.len(), ahead).unwrap();
        assert_eq!(
            classify_mysql_state(
                &[ahead_i64],
                &[(1, ahead_i64)],
                &[format!("{SCHEMA_LINEAGE}/{ahead}")],
                rolling,
            )
            .unwrap(),
            MysqlInspection::Serving(SchemaAdmission { applied: ahead })
        );
        assert!(rolling.admits_settled(ahead));
        let too_ahead = ahead + 1;
        let too_ahead_i64 = i64::try_from(too_ahead).unwrap();
        assert!(
            classify_mysql_state(
                &[too_ahead_i64],
                &[(1, too_ahead_i64)],
                &[format!("{SCHEMA_LINEAGE}/{too_ahead}")],
                rolling,
            )
            .is_err()
        );

        // Version 0 under serving identity, historical baseline, or mismatched ledgers fail closed.
        assert!(
            classify_mysql_state(
                &[0],
                &[(1, 0)],
                &[SCHEMA_IDENTITY.to_owned()],
                current_window
            )
            .is_err()
        );
        assert!(
            classify_mysql_state(
                &[2],
                &[(1, 2)],
                &[HISTORICAL_SCHEMA_IDENTITY.to_owned()],
                current_window,
            )
            .is_err()
        );
        assert!(
            classify_mysql_state(
                &[5],
                &[(1, 4)],
                &[SCHEMA_IDENTITY.to_owned()],
                current_window
            )
            .is_err()
        );
        assert!(
            classify_mysql_state(
                &[5],
                &[(2, 5)],
                &[SCHEMA_IDENTITY.to_owned()],
                current_window
            )
            .is_err()
        );
    }

    #[test]
    fn interrupted_bootstrap_fresh_mysql_tracking_resumes_at_every_table_creation_point() {
        // Crash after 1st CREATE TABLE (`schema_version`), 0 rows.
        assert_eq!(
            classify_interrupted_fresh_bootstrap(&["schema_version".into()], false, 0, 0, 0),
            Some(MysqlInspection::FreshEmpty)
        );
        // Crash after 2nd CREATE TABLE (`schema_version`, `hub_schema_version`), 0 rows.
        assert_eq!(
            classify_interrupted_fresh_bootstrap(
                &["hub_schema_version".into(), "schema_version".into()],
                false,
                0,
                0,
                0,
            ),
            Some(MysqlInspection::FreshEmpty)
        );
        // Crash after 3rd CREATE TABLE before seed transaction commits, 0 rows in all 3.
        assert_eq!(
            classify_interrupted_fresh_bootstrap(
                &[
                    "hub_schema_identity".into(),
                    "hub_schema_version".into(),
                    "schema_version".into(),
                ],
                false,
                0,
                0,
                0,
            ),
            Some(MysqlInspection::FreshEmpty)
        );

        // Refuses recovery if any non-tracking application table exists.
        assert_eq!(
            classify_interrupted_fresh_bootstrap(
                &["schema_version".into(), "users".into()],
                false,
                0,
                0,
                0,
            ),
            None
        );
        // Refuses recovery if any view, routine, trigger, or event exists.
        assert_eq!(
            classify_interrupted_fresh_bootstrap(&["schema_version".into()], true, 0, 0, 0),
            None
        );
        // Refuses recovery if any tracking table already contains rows.
        assert_eq!(
            classify_interrupted_fresh_bootstrap(&["schema_version".into()], false, 1, 0, 0),
            None
        );
        assert_eq!(
            classify_interrupted_fresh_bootstrap(
                &["hub_schema_version".into(), "schema_version".into()],
                false,
                0,
                1,
                0,
            ),
            None
        );
        assert_eq!(
            classify_interrupted_fresh_bootstrap(
                &[
                    "hub_schema_identity".into(),
                    "hub_schema_version".into(),
                    "schema_version".into(),
                ],
                false,
                0,
                0,
                1,
            ),
            None
        );
    }

    #[test]
    fn rewrites_create_table_idempotently_and_recognizes_bootstrap_identity_statements() {
        assert_eq!(
            make_mysql_ddl_idempotent("CREATE TABLE orgs(id BIGINT PRIMARY KEY)"),
            "CREATE TABLE IF NOT EXISTS orgs(id BIGINT PRIMARY KEY)"
        );
        assert_eq!(
            make_mysql_ddl_idempotent("CREATE TABLE IF NOT EXISTS orgs(id BIGINT PRIMARY KEY)"),
            "CREATE TABLE IF NOT EXISTS orgs(id BIGINT PRIMARY KEY)"
        );
        assert_eq!(
            make_mysql_ddl_idempotent("CREATE INDEX orgs_slug_idx ON orgs(slug)"),
            "CREATE INDEX orgs_slug_idx ON orgs(slug)"
        );

        assert!(is_bootstrap_identity_statement(
            "CREATE TABLE hub_schema_identity(\n  identity TEXT PRIMARY KEY\n)"
        ));
        assert!(is_bootstrap_identity_statement(
            "INSERT INTO hub_schema_identity (identity)\nVALUES ('aos-hub/production-baseline/1')"
        ));
        assert!(!is_bootstrap_identity_statement(
            "CREATE TABLE orgs(id INTEGER PRIMARY KEY)"
        ));

        for code in ["1050", "1060", "1061", "1062"] {
            assert!(is_idempotent_resume_mysql_error_code(code));
        }
        assert!(!is_idempotent_resume_mysql_error_code("1064"));
        assert!(!is_idempotent_resume_mysql_error_code("1213"));
    }
}
