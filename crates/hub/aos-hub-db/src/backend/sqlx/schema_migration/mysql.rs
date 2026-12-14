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
use crate::backend::schema_lineage::MYSQL_MIGRATION_STATEMENT_LEDGER_CONFIG_KEY;
use crate::backend::schema_lineage::MysqlMigrationStatementLedger;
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
    let mut instance_config_available = has_instance_config_table(connection).await?;
    for (offset, script) in MIGRATIONS[start_version..target_version].iter().enumerate() {
        let script_index = start_version + offset;
        let tolerate_partial_resume = resuming_partial_init && offset == 0;
        let script_sha256 = sha256_hex(script);

        let existing_ledger = if instance_config_available {
            load_mysql_statement_ledger(connection).await?
        } else {
            None
        };
        let (mut ledger, resuming_script) =
            reconcile_script_ledger(existing_ledger, script_index, &script_sha256)?;
        if instance_config_available && !resuming_script {
            persist_mysql_statement_ledger(connection, &ledger).await?;
        }

        for (stmt_index, statement) in crate::backend::split_statements(script)
            .into_iter()
            .enumerate()
        {
            if is_fresh_init && script_index == 0 && is_bootstrap_identity_statement(&statement) {
                continue;
            }
            let translated = Dialect::Mysql.translate(&statement)?.sql;
            let sql = if is_fresh_init {
                make_mysql_ddl_idempotent(&translated)
            } else {
                translated
            };
            let stmt_sha256 = sha256_hex(&sql);

            if decide_statement_action(&ledger, stmt_index, &stmt_sha256)?
                == StatementResumeAction::SkipAlreadyRecorded
            {
                continue;
            }

            // When resuming an interrupted non-transactional MySQL script
            // (`LIFE-23`), probe `information_schema` before re-executing DDL
            // so a crash between implicit DDL commit and ledger persistence
            // records the already-applied statement without re-running it.
            let already_applied_by_probe = if resuming_script || tolerate_partial_resume {
                if let Some(probe) = extract_mysql_statement_probe(&sql) {
                    probe_mysql_statement_applied(connection, &probe).await?
                } else {
                    false
                }
            } else {
                false
            };

            if !already_applied_by_probe {
                match sqlx::query(&sql).execute(&mut *connection).await {
                    Ok(_) => {}
                    Err(error)
                        if (tolerate_partial_resume || resuming_script)
                            && is_idempotent_resume_sqlx_error(&error) => {}
                    Err(error) => return Err(error.into()),
                }
            }

            ledger.record_completed(stmt_index, stmt_sha256)?;
            if !instance_config_available {
                instance_config_available = has_instance_config_table(connection).await?;
            }
            if instance_config_available {
                persist_mysql_statement_ledger(connection, &ledger).await?;
            }
        }
        let next_version = current_version + 1;
        // MySQL DDL commits implicitly: advance both version ledgers and clear
        // the per-statement ledger atomically after each script settles.
        advance_mysql_version(
            connection,
            current_version,
            next_version,
            instance_config_available,
        )
        .await?;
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
    clear_statement_ledger: bool,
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
    if clear_statement_ledger {
        sqlx::query("DELETE FROM instance_config WHERE config_key = ?")
            .bind(MYSQL_MIGRATION_STATEMENT_LEDGER_CONFIG_KEY)
            .execute(&mut *transaction)
            .await?;
    }
    transaction.commit().await?;
    Ok(())
}

async fn has_instance_config_table(connection: &mut MySqlConnection) -> Result<bool> {
    let exists: i64 = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_type='BASE TABLE' AND table_name='instance_config')",
    )
    .fetch_one(&mut *connection)
    .await?;
    Ok(exists == 1)
}

async fn load_mysql_statement_ledger(
    connection: &mut MySqlConnection,
) -> Result<Option<MysqlMigrationStatementLedger>> {
    let Some(raw) =
        sqlx::query_scalar::<_, String>("SELECT value FROM instance_config WHERE config_key = ?")
            .bind(MYSQL_MIGRATION_STATEMENT_LEDGER_CONFIG_KEY)
            .fetch_optional(&mut *connection)
            .await?
    else {
        return Ok(None);
    };
    let ledger: MysqlMigrationStatementLedger =
        serde_json::from_str(&raw).map_err(|_| anyhow::anyhow!(RESET_REQUIRED))?;
    ledger
        .validate()
        .map_err(|_| anyhow::anyhow!(RESET_REQUIRED))?;
    Ok(Some(ledger))
}

async fn persist_mysql_statement_ledger(
    connection: &mut MySqlConnection,
    ledger: &MysqlMigrationStatementLedger,
) -> Result<()> {
    ledger.validate()?;
    let encoded = serde_json::to_string(ledger)?;
    let mut transaction = connection.begin().await?;
    sqlx::query(
        "INSERT INTO instance_config(config_key, value) VALUES (?, ?)
         ON DUPLICATE KEY UPDATE value = VALUES(value)",
    )
    .bind(MYSQL_MIGRATION_STATEMENT_LEDGER_CONFIG_KEY)
    .bind(encoded)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Decision for one statement during ledger-backed MySQL script execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatementResumeAction {
    /// Statement was already durably recorded with the exact same digest.
    SkipAlreadyRecorded,
    /// Statement has not been recorded yet and must be probed/executed.
    Execute,
}

/// Reconciles any persisted per-statement ledger with `script_index` and
/// `script_sha256` (`LIFE-23`).
///
/// Returns `(ledger, resuming_this_script)`. Fails closed if the persisted
/// ledger is ahead of `script_index` or belongs to a different script body.
fn reconcile_script_ledger(
    existing: Option<MysqlMigrationStatementLedger>,
    script_index: usize,
    script_sha256: &str,
) -> Result<(MysqlMigrationStatementLedger, bool)> {
    match existing {
        None => Ok((
            MysqlMigrationStatementLedger::new(script_index, script_sha256.to_owned()),
            false,
        )),
        Some(ledger) => {
            ledger
                .validate()
                .map_err(|_| anyhow::anyhow!(RESET_REQUIRED))?;
            if ledger.script_index < script_index {
                // Stale ledger from an earlier script whose version already settled.
                return Ok((
                    MysqlMigrationStatementLedger::new(script_index, script_sha256.to_owned()),
                    false,
                ));
            }
            ensure!(
                ledger.script_index == script_index && ledger.script_sha256 == script_sha256,
                "{RESET_REQUIRED}"
            );
            Ok((ledger, true))
        }
    }
}

/// Evaluates whether statement `stmt_index` with digest `stmt_sha256` is
/// already recorded in `ledger` or must execute (`LIFE-23`).
fn decide_statement_action(
    ledger: &MysqlMigrationStatementLedger,
    stmt_index: usize,
    stmt_sha256: &str,
) -> Result<StatementResumeAction> {
    match ledger.completed_digest(stmt_index) {
        Some(recorded) if recorded == stmt_sha256 => Ok(StatementResumeAction::SkipAlreadyRecorded),
        Some(_) => anyhow::bail!("{RESET_REQUIRED}"),
        None => Ok(StatementResumeAction::Execute),
    }
}

/// `information_schema` effect probe derived from a MySQL DDL statement so a
/// crash between implicit DDL commit and ledger write does not re-apply the
/// statement on resume (`LIFE-23`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum MysqlStatementEffectProbe {
    TableExists { table: String },
    TableAbsent { table: String },
    ColumnExists { table: String, column: String },
    ColumnAbsent { table: String, column: String },
    IndexExists { table: String, index: String },
    IndexAbsent { table: String, index: String },
    ConstraintExists { table: String, constraint: String },
}

fn strip_sql_identifier(token: &str) -> Option<String> {
    let trimmed = token.trim().trim_end_matches(';');
    let trimmed = trimmed.split('(').next().unwrap_or(trimmed).trim();
    let unquoted = trimmed
        .trim_matches('`')
        .trim_matches('"')
        .trim_matches('\'');
    let unqualified = unquoted.rsplit('.').next().unwrap_or(unquoted);
    if unqualified.is_empty()
        || !unqualified
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return None;
    }
    Some(unqualified.to_owned())
}

/// Extracts an `information_schema` effect probe for common MySQL DDL
/// statements (`CREATE TABLE`, `DROP TABLE`, `ALTER TABLE ... ADD/DROP COLUMN`,
/// `ALTER TABLE ... ADD CONSTRAINT`, `CREATE [UNIQUE] INDEX`, `DROP INDEX`).
fn extract_mysql_statement_probe(sql: &str) -> Option<MysqlStatementEffectProbe> {
    let tokens: Vec<&str> = sql.split_whitespace().collect();
    if tokens.len() < 3 {
        return None;
    }
    let upper: Vec<String> = tokens
        .iter()
        .map(|token| token.to_ascii_uppercase())
        .collect();

    // CREATE TABLE [IF NOT EXISTS] <table> ...
    if upper[0] == "CREATE" && upper[1] == "TABLE" {
        let name_idx = if upper.get(2..5)
            == Some(&["IF".to_owned(), "NOT".to_owned(), "EXISTS".to_owned()][..])
        {
            5
        } else {
            2
        };
        let table = strip_sql_identifier(tokens.get(name_idx)?)?;
        return Some(MysqlStatementEffectProbe::TableExists { table });
    }

    // DROP TABLE [IF EXISTS] <table>
    if upper[0] == "DROP" && upper[1] == "TABLE" {
        let name_idx = if upper.get(2..4) == Some(&["IF".to_owned(), "EXISTS".to_owned()][..]) {
            4
        } else {
            2
        };
        let table = strip_sql_identifier(tokens.get(name_idx)?)?;
        return Some(MysqlStatementEffectProbe::TableAbsent { table });
    }

    // CREATE [UNIQUE] INDEX [IF NOT EXISTS] <index> ON <table>(...)
    if upper[0] == "CREATE"
        && (upper[1] == "INDEX"
            || (upper[1] == "UNIQUE" && upper.get(2).map(String::as_str) == Some("INDEX")))
    {
        let mut cursor = if upper[1] == "UNIQUE" { 3 } else { 2 };
        if upper.get(cursor..cursor + 3)
            == Some(&["IF".to_owned(), "NOT".to_owned(), "EXISTS".to_owned()][..])
        {
            cursor += 3;
        }
        let index = strip_sql_identifier(tokens.get(cursor)?)?;
        if upper.get(cursor + 1).map(String::as_str) == Some("ON") {
            let table = strip_sql_identifier(tokens.get(cursor + 2)?)?;
            return Some(MysqlStatementEffectProbe::IndexExists { table, index });
        }
        return None;
    }

    // DROP INDEX [IF EXISTS] <index> ON <table>
    if upper[0] == "DROP" && upper[1] == "INDEX" {
        let mut cursor = 2;
        if upper.get(cursor..cursor + 2) == Some(&["IF".to_owned(), "EXISTS".to_owned()][..]) {
            cursor += 2;
        }
        let index = strip_sql_identifier(tokens.get(cursor)?)?;
        if upper.get(cursor + 1).map(String::as_str) == Some("ON") {
            let table = strip_sql_identifier(tokens.get(cursor + 2)?)?;
            return Some(MysqlStatementEffectProbe::IndexAbsent { table, index });
        }
        return None;
    }

    // ALTER TABLE <table> ADD [COLUMN] <col> ... | DROP [COLUMN] <col> | ADD CONSTRAINT <name> ...
    if upper[0] == "ALTER" && upper[1] == "TABLE" {
        let table = strip_sql_identifier(tokens.get(2)?)?;
        let action = upper.get(3).map(String::as_str)?;
        if action == "ADD" {
            let next = upper.get(4).map(String::as_str)?;
            if next == "CONSTRAINT" {
                let constraint = strip_sql_identifier(tokens.get(5)?)?;
                return Some(MysqlStatementEffectProbe::ConstraintExists { table, constraint });
            }
            if next == "INDEX" || next == "KEY" || next == "UNIQUE" {
                let idx_pos = if next == "UNIQUE"
                    && matches!(upper.get(5).map(String::as_str), Some("INDEX" | "KEY"))
                {
                    6
                } else {
                    5
                };
                let index = strip_sql_identifier(tokens.get(idx_pos)?)?;
                return Some(MysqlStatementEffectProbe::IndexExists { table, index });
            }
            let col_pos = if next == "COLUMN" { 5 } else { 4 };
            let column = strip_sql_identifier(tokens.get(col_pos)?)?;
            return Some(MysqlStatementEffectProbe::ColumnExists { table, column });
        }
        if action == "DROP" {
            let next = upper.get(4).map(String::as_str)?;
            if next == "INDEX" || next == "KEY" {
                let index = strip_sql_identifier(tokens.get(5)?)?;
                return Some(MysqlStatementEffectProbe::IndexAbsent { table, index });
            }
            let col_pos = if next == "COLUMN" { 5 } else { 4 };
            let column = strip_sql_identifier(tokens.get(col_pos)?)?;
            return Some(MysqlStatementEffectProbe::ColumnAbsent { table, column });
        }
    }

    None
}

async fn probe_mysql_statement_applied(
    connection: &mut MySqlConnection,
    probe: &MysqlStatementEffectProbe,
) -> Result<bool> {
    let exists: i64 = match probe {
        MysqlStatementEffectProbe::TableExists { table } => sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_type='BASE TABLE' AND table_name=?)",
        )
        .bind(table)
        .fetch_one(&mut *connection)
        .await?,
        MysqlStatementEffectProbe::TableAbsent { table } => sqlx::query_scalar(
            "SELECT NOT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_type='BASE TABLE' AND table_name=?)",
        )
        .bind(table)
        .fetch_one(&mut *connection)
        .await?,
        MysqlStatementEffectProbe::ColumnExists { table, column } => sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? AND column_name=?)",
        )
        .bind(table)
        .bind(column)
        .fetch_one(&mut *connection)
        .await?,
        MysqlStatementEffectProbe::ColumnAbsent { table, column } => sqlx::query_scalar(
            "SELECT NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name=? AND column_name=?)",
        )
        .bind(table)
        .bind(column)
        .fetch_one(&mut *connection)
        .await?,
        MysqlStatementEffectProbe::IndexExists { table, index } => sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.statistics WHERE table_schema=DATABASE() AND table_name=? AND index_name=?)",
        )
        .bind(table)
        .bind(index)
        .fetch_one(&mut *connection)
        .await?,
        MysqlStatementEffectProbe::IndexAbsent { table, index } => sqlx::query_scalar(
            "SELECT NOT EXISTS (SELECT 1 FROM information_schema.statistics WHERE table_schema=DATABASE() AND table_name=? AND index_name=?)",
        )
        .bind(table)
        .bind(index)
        .fetch_one(&mut *connection)
        .await?,
        MysqlStatementEffectProbe::ConstraintExists { table, constraint } => sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.table_constraints WHERE table_schema=DATABASE() AND table_name=? AND constraint_name=?)",
        )
        .bind(table)
        .bind(constraint)
        .fetch_one(&mut *connection)
        .await?,
    };
    Ok(exists == 1)
}

fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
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

    #[test]
    fn mysql_forward_statement_ledger_skips_completed_and_rejects_drift() {
        let script = "CREATE TABLE foo(id BIGINT PRIMARY KEY); ALTER TABLE foo ADD COLUMN bar INT; CREATE INDEX foo_bar_idx ON foo(bar);";
        let script_hash = sha256_hex(script);
        let stmts: Vec<String> = crate::backend::split_statements(script)
            .into_iter()
            .map(|stmt| Dialect::Mysql.translate(&stmt).unwrap().sql)
            .collect();
        let hashes: Vec<String> = stmts.iter().map(|sql| sha256_hex(sql)).collect();

        // Initial run starts with an empty ledger and resumes_script == false.
        let (mut ledger, resuming) = reconcile_script_ledger(None, 24, &script_hash).unwrap();
        assert!(!resuming);
        assert_eq!(
            decide_statement_action(&ledger, 0, &hashes[0]).unwrap(),
            StatementResumeAction::Execute
        );
        ledger.record_completed(0, hashes[0].clone()).unwrap();
        ledger.record_completed(1, hashes[1].clone()).unwrap();

        // Simulated crash after statement 1 before statement 2: resume detects
        // active ledger, skips 0 and 1, and executes only statement 2.
        let (resumed, resuming) =
            reconcile_script_ledger(Some(ledger.clone()), 24, &script_hash).unwrap();
        assert!(resuming);
        assert_eq!(
            decide_statement_action(&resumed, 0, &hashes[0]).unwrap(),
            StatementResumeAction::SkipAlreadyRecorded
        );
        assert_eq!(
            decide_statement_action(&resumed, 1, &hashes[1]).unwrap(),
            StatementResumeAction::SkipAlreadyRecorded
        );
        assert_eq!(
            decide_statement_action(&resumed, 2, &hashes[2]).unwrap(),
            StatementResumeAction::Execute
        );

        // Tampered statement digest or script hash fails closed.
        assert!(decide_statement_action(&resumed, 1, &hashes[2]).is_err());
        assert!(reconcile_script_ledger(Some(ledger.clone()), 24, &sha256_hex("other")).is_err());
        // Ledger ahead of schema_version fails closed.
        assert!(reconcile_script_ledger(Some(ledger.clone()), 23, &script_hash).is_err());
        // Stale ledger from an earlier already-committed script resets cleanly.
        let (fresh, resuming_stale) =
            reconcile_script_ledger(Some(ledger), 25, &sha256_hex("next")).unwrap();
        assert!(!resuming_stale);
        assert!(fresh.completed_statements.is_empty());
    }

    #[test]
    fn mysql_statement_effect_probes_cover_ddl_families() {
        assert_eq!(
            extract_mysql_statement_probe("CREATE TABLE `foo` (id BIGINT PRIMARY KEY)"),
            Some(MysqlStatementEffectProbe::TableExists {
                table: "foo".into()
            })
        );
        assert_eq!(
            extract_mysql_statement_probe("CREATE TABLE IF NOT EXISTS orgs(id BIGINT)"),
            Some(MysqlStatementEffectProbe::TableExists {
                table: "orgs".into()
            })
        );
        assert_eq!(
            extract_mysql_statement_probe("DROP TABLE IF EXISTS old_tmp;"),
            Some(MysqlStatementEffectProbe::TableAbsent {
                table: "old_tmp".into()
            })
        );
        assert_eq!(
            extract_mysql_statement_probe("ALTER TABLE webhooks ADD COLUMN claim_epoch BIGINT"),
            Some(MysqlStatementEffectProbe::ColumnExists {
                table: "webhooks".into(),
                column: "claim_epoch".into()
            })
        );
        assert_eq!(
            extract_mysql_statement_probe("ALTER TABLE webhooks DROP COLUMN legacy_col"),
            Some(MysqlStatementEffectProbe::ColumnAbsent {
                table: "webhooks".into(),
                column: "legacy_col".into()
            })
        );
        assert_eq!(
            extract_mysql_statement_probe(
                "CREATE UNIQUE INDEX tokens_hash_idx ON tokens(token_hash)"
            ),
            Some(MysqlStatementEffectProbe::IndexExists {
                table: "tokens".into(),
                index: "tokens_hash_idx".into()
            })
        );
        assert_eq!(
            extract_mysql_statement_probe("DROP INDEX tokens_hash_idx ON tokens"),
            Some(MysqlStatementEffectProbe::IndexAbsent {
                table: "tokens".into(),
                index: "tokens_hash_idx".into()
            })
        );
        assert_eq!(
            extract_mysql_statement_probe(
                "ALTER TABLE bindings ADD CONSTRAINT fk_org FOREIGN KEY (org_id) REFERENCES orgs(id)"
            ),
            Some(MysqlStatementEffectProbe::ConstraintExists {
                table: "bindings".into(),
                constraint: "fk_org".into()
            })
        );
    }
}
