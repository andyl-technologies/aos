//! Verified snapshot restore into a fresh empty SQLite or PostgreSQL database.
//!
//! Restoration always runs the complete cryptographic, stream-framing, schema-
//! identity, and retained-constraint verification before committing any restored
//! state. Existing non-empty databases and existing SQLite target files fail
//! closed without mutation.

#[cfg(any(test, feature = "postgres"))]
use std::collections::VecDeque;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Result, bail, ensure};
use aos_hub_db::backend::schema_lineage::is_compatible_serving_identity;
use aos_hub_db::backend::sqlite_snapshot::{
    CompiledSqliteSnapshotCatalogue, CompiledSqliteSnapshotDisposition as Disposition,
    CompiledSqliteSnapshotObjectKind as ObjectKind,
};
use aos_hub_db::db::{
    MIGRATIONS, MIN_SERVING_SCHEMA_VERSION, RestoreFencingOptions, SCHEMA_IDENTITY,
};
use aos_hub_db::snapshot::SnapshotSchemaManifest;
use aos_hub_db::value::{Row, Value};
use aos_hub_model::auth::seal::{SecretSealer, sealed_key_id};
use rusqlite::types::{ToSqlOutput, ValueRef};
use rusqlite::{Connection, ToSql};
use serde::Serialize;

use super::VerifyCredentials;
use super::credentials::{load_exclusions, load_trust, load_wrapping};
use super::filesystem::{self, Directory};
use super::scratch::ScratchProjection;
use super::workflow::{CancelOnDrop, SnapshotBudget, SnapshotError, verify_directory_projecting};

/// Sanitized summary emitted after a verified snapshot restore commits.
#[derive(Debug, Clone, Serialize)]
pub struct RestoreReport {
    /// Closed restore report schema identifier.
    pub schema_version: &'static str,
    /// Executed operation (`restore_sqlite` or `restore_postgres`).
    pub operation: &'static str,
    /// Total tables in the restored compiled schema.
    pub tables: u64,
    /// Total retained rows restored and verified.
    pub restored_rows: u64,
    /// Declared auth/transient rows intentionally omitted by archive policy.
    pub omitted_rows: u64,
    /// Verified production schema lineage identity stamped in the target.
    pub schema_identity: &'static str,
    /// Verified production migration version stamped in the target.
    pub schema_version_number: usize,
    /// Newly minted monotonic deployment incarnation stamped on the restored
    /// database (`LIFE-12`, `LIFE-16`, `RUN-14`).
    pub deployment_incarnation: u64,
    /// Whether post-restore quarantine is active until external reconciliation
    /// completes (`LIFE-13`, `LIFE-17`).
    pub reconciliation_pending: bool,
}

/// Imports a verified snapshot archive into a fresh SQLite database file at
/// `destination_sqlite`.
///
/// The destination file must not already exist. Rows are streamed into an
/// owner-private staging SQLite file alongside the destination only while
/// [`verify_directory_projecting`] validates archive signatures, framing,
/// schema identity, and retained constraints. Full `PRAGMA integrity_check`,
/// `PRAGMA foreign_key_check`, and exact row-count checks run before atomic
/// publication via `hard_link` (which fails closed if `destination_sqlite`
/// appears concurrently).
///
/// # Errors
///
/// Returns sanitized [`SnapshotError`] values for invalid custody/limits,
/// existing destination, verification/constraint mismatch, cancellation, or I/O
/// failure.
pub async fn restore_sqlite(
    archive: &Path,
    destination_sqlite: &Path,
    credentials: &VerifyCredentials,
    budget: SnapshotBudget,
) -> std::result::Result<RestoreReport, SnapshotError> {
    let _cancellation = CancelOnDrop(budget.clone());
    restore_sqlite_inner(
        archive,
        destination_sqlite,
        credentials,
        budget,
        None,
        &RestoreFencingOptions::default(),
    )
    .await
}

/// Imports a verified snapshot archive into a fresh SQLite database file after
/// additionally verifying that every sealing `key_id` referenced by encrypted
/// rows in the archive is present on `sealing_keyring` (`LIFE-22`).
///
/// Fails closed with [`SnapshotError::Verification`] before publishing
/// `destination_sqlite` if any referenced sealing `key_id` is absent from
/// `sealing_keyring`.
///
/// # Errors
///
/// Returns sanitized [`SnapshotError`] values for invalid custody/limits,
/// existing destination, missing sealing keys on the active keyring,
/// verification/constraint mismatch, cancellation, or I/O failure.
pub async fn restore_sqlite_with_keyring(
    archive: &Path,
    destination_sqlite: &Path,
    credentials: &VerifyCredentials,
    budget: SnapshotBudget,
    sealing_keyring: &dyn SecretSealer,
) -> std::result::Result<RestoreReport, SnapshotError> {
    let _cancellation = CancelOnDrop(budget.clone());
    restore_sqlite_inner(
        archive,
        destination_sqlite,
        credentials,
        budget,
        Some(sealing_keyring),
        &RestoreFencingOptions::default(),
    )
    .await
}

/// Imports a verified snapshot archive into a fresh SQLite database file using
/// explicit post-restore incarnation/epoch floors and optional revocation log
/// (`LIFE-12`, `LIFE-13`, `LIFE-14`, `LIFE-16`).
///
/// # Errors
///
/// Returns sanitized [`SnapshotError`] values if any external floor is below
/// the restored database state, if sealing keys are missing, or on verification
/// or I/O failure.
pub async fn restore_sqlite_with_options(
    archive: &Path,
    destination_sqlite: &Path,
    credentials: &VerifyCredentials,
    budget: SnapshotBudget,
    sealing_keyring: Option<&dyn SecretSealer>,
    fencing_options: &RestoreFencingOptions,
) -> std::result::Result<RestoreReport, SnapshotError> {
    let _cancellation = CancelOnDrop(budget.clone());
    restore_sqlite_inner(
        archive,
        destination_sqlite,
        credentials,
        budget,
        sealing_keyring,
        fencing_options,
    )
    .await
}

/// Verifies that every versioned sealing `key_id` (`v1:<key_id>:<payload>`)
/// referenced by encrypted rows in `staged_sqlite` (`org_idp_configs.client_secret_enc`,
/// `instance_config.value` for `draft_signing_key`, and `invitations.secret_enc`)
/// is loaded on `sealing_keyring` (`LIFE-22`).
///
/// Returns the sorted set of verified sealing key identifiers referenced by the
/// staged archive. Fails closed with a clear error naming any missing `key_id`s
/// before the caller touches any target database.
///
/// # Errors
///
/// Returns an error if reading `staged_sqlite` fails or if one or more
/// referenced sealing `key_id`s are absent from `sealing_keyring`.
pub fn verify_staged_archive_sealing_keys(
    staged_sqlite: &Path,
    sealing_keyring: &dyn SecretSealer,
) -> Result<BTreeSet<String>> {
    let conn = Connection::open_with_flags(
        staged_sqlite,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let queries = [
        (
            "org_idp_configs",
            "SELECT client_secret_enc FROM org_idp_configs WHERE client_secret_enc IS NOT NULL",
        ),
        (
            "instance_config",
            "SELECT value FROM instance_config WHERE config_key = 'draft_signing_key' AND value IS NOT NULL",
        ),
        (
            "invitations",
            "SELECT secret_enc FROM invitations WHERE secret_enc IS NOT NULL",
        ),
    ];

    let mut referenced = BTreeSet::new();
    for (table, sql) in queries {
        let exists: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [table],
            |row| row.get(0),
        )?;
        if exists == 0 {
            continue;
        }
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        for cell in rows {
            let sealed = cell?;
            if let Some(kid) = sealed_key_id(&sealed) {
                referenced.insert(kid.to_owned());
            }
        }
    }

    let missing: Vec<String> = referenced
        .iter()
        .filter(|kid| !sealing_keyring.has_key_id(kid))
        .cloned()
        .collect();
    ensure!(
        missing.is_empty(),
        "archive references sealing key_id(s) {:?} absent from the configured active keyring",
        missing
    );
    Ok(referenced)
}

async fn restore_sqlite_inner(
    archive: &Path,
    destination_sqlite: &Path,
    credentials: &VerifyCredentials,
    budget: SnapshotBudget,
    sealing_keyring: Option<&dyn SecretSealer>,
    fencing_options: &RestoreFencingOptions,
) -> std::result::Result<RestoreReport, SnapshotError> {
    budget.check()?;

    if destination_sqlite.exists() {
        tracing::error!(
            destination = %destination_sqlite.display(),
            "refusing SQLite snapshot restore over existing destination file"
        );
        return Err(SnapshotError::Output);
    }
    let parent = destination_sqlite
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        tracing::error!(
            parent = %parent.display(),
            "SQLite snapshot restore destination parent is not an existing directory"
        );
        return Err(SnapshotError::Output);
    }

    let directory = Directory::open(archive, true).map_err(|_| SnapshotError::Verification)?;
    let root = filesystem::root(&directory).map_err(|_| SnapshotError::Verification)?;
    let trust =
        load_trust(&credentials.signer_trust_file).map_err(|_| SnapshotError::Credentials)?;
    aos_hub_db::snapshot::archive::root::verify_declared_root(&root, &trust)
        .map_err(|_| SnapshotError::Verification)?;
    let wrapping = load_wrapping(&credentials.wrapping).map_err(|_| SnapshotError::Credentials)?;
    let exclusions =
        load_exclusions(&credentials.exclusion_files).map_err(|_| SnapshotError::Credentials)?;

    /// Lowest canonical-serving snapshot generation eligible for direct or
    /// forward-migrating restore (`3..=7` belong to the historical baseline
    /// lineage and remain excluded).
    const MIN_RESTORABLE_SERVING_GENERATION: usize = 8;
    let mut catalogues = BTreeMap::new();
    for generation in MIN_RESTORABLE_SERVING_GENERATION..=MIGRATIONS.len() {
        if !aos_hub_db::snapshot::SnapshotClassifier::is_supported_generation(generation) {
            continue;
        }
        budget.check()?;
        let catalogue = CompiledSqliteSnapshotCatalogue::load_generation(generation)
            .await
            .map_err(|_| SnapshotError::Verification)?;
        catalogues.insert(generation, catalogue);
    }
    if !catalogues.contains_key(&MIGRATIONS.len()) {
        return Err(SnapshotError::Verification);
    }

    let staged_path = parent.join(format!(
        ".aos-restore-{}.sqlite",
        uuid::Uuid::new_v4().simple()
    ));
    let cleanup = RemoveOnDrop::new(staged_path.clone());
    let shared_stage = Arc::new(Mutex::new(None::<StagedSqliteRestore>));
    let projection = SqliteRestoreProjection {
        staged_path: staged_path.clone(),
        catalogues,
        stage: Arc::clone(&shared_stage),
    };

    let verified = verify_directory_projecting(
        directory,
        root,
        trust,
        wrapping,
        exclusions,
        budget.clone(),
        Some(Box::new(projection)),
    )
    .await?;

    budget.check()?;
    let counts = verified.records().counts().clone();
    let expected_retained = counts.retained_rows;
    let finalize_stage = Arc::clone(&shared_stage);

    let (restored_version, restored_identity) =
        tokio::task::spawn_blocking(move || -> Result<(usize, String)> {
            let mut guard = finalize_stage
                .lock()
                .map_err(|_| anyhow::anyhow!("restore stage lock poisoned"))?;
            let stage = guard
                .take()
                .ok_or_else(|| anyhow::anyhow!("restore stage was not initialized"))?;
            let restored_version = stage.version;
            let restored_identity = stage.identity.clone();
            stage.verify_and_commit(expected_retained)?;
            Ok((restored_version, restored_identity))
        })
        .await
        .map_err(|error| {
            tracing::error!(
                error = %error,
                "SQLite snapshot restore finalization task panicked or was cancelled"
            );
            SnapshotError::Output
        })?
        .map_err(|error| {
            tracing::error!(
                error = %format!("{error:#}"),
                "SQLite snapshot restore verification or commit failed"
            );
            SnapshotError::Output
        })?;

    // LIFE-22: verify that every sealing `key_id` referenced by encrypted rows
    // in the staged archive is present on the configured active keyring BEFORE
    // publishing `destination_sqlite` or touching any target PostgreSQL DB.
    if let Some(keyring) = sealing_keyring
        && let Err(error) = verify_staged_archive_sealing_keys(&staged_path, keyring)
    {
        tracing::error!(
            error = %format!("{error:#}"),
            "refusing snapshot restore because archive references sealing key_id(s) absent from keyring"
        );
        return Err(SnapshotError::Verification);
    }

    // Forward-migrate older canonical-serving archives to `MIGRATIONS.len()`
    // and atomically apply post-restore incarnation fencing, quarantine,
    // lease/epoch invalidation, and credential revocation flooring (`LIFE-12`,
    // `LIFE-13`, `LIFE-14`, `LIFE-16`) BEFORE atomic publication.
    budget.check()?;
    let opened_staged = aos_hub_db::db::Database::open(&staged_path)
        .await
        .map_err(|error| {
            tracing::error!(
                error = %format!("{error:#}"),
                from_version = restored_version,
                to_version = MIGRATIONS.len(),
                restored_identity = %restored_identity,
                "opening or forward-migrating restored snapshot archive failed"
            );
            SnapshotError::Output
        })?;
    let fencing_report = opened_staged
        .apply_post_restore_fencing(fencing_options)
        .await
        .map_err(|error| {
            tracing::error!(
                error = %format!("{error:#}"),
                "refusing snapshot restore because post-restore fencing failed"
            );
            SnapshotError::Verification
        })?;
    opened_staged
        .close_and_checkpoint()
        .await
        .map_err(|error| {
            tracing::error!(
                error = %format!("{error:#}"),
                "checkpointing staged restored SQLite database before publication failed"
            );
            SnapshotError::Output
        })?;

    budget.check()?;
    let destination = destination_sqlite.to_path_buf();
    let staged_for_publish = staged_path.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        // With all pooled sqlx handles closed, fold any WAL pages into the main
        // SQLite file and return to DELETE journal mode before hard-linking.
        let checkpoint_conn = Connection::open(&staged_for_publish)?;
        checkpoint_conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;")?;
        drop(checkpoint_conn);

        // Sync the staged SQLite file before atomic publication.
        let file = std::fs::File::open(&staged_for_publish)?;
        file.sync_all()?;
        drop(file);

        // `hard_link` fails atomically with EEXIST if `destination` already exists.
        std::fs::hard_link(&staged_for_publish, &destination)?;
        let _ = std::fs::remove_file(&staged_for_publish);
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = staged_for_publish.as_os_str().to_os_string();
            sidecar.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(sidecar));
        }
        if let Some(parent_dir) = destination.parent().filter(|p| !p.as_os_str().is_empty())
            && let Ok(dir) = std::fs::File::open(parent_dir)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    })
    .await
    .map_err(|error| {
        tracing::error!(
            error = %error,
            "SQLite snapshot restore publication task panicked or was cancelled"
        );
        SnapshotError::Output
    })?
    .map_err(|error| {
        tracing::error!(
            error = %format!("{error:#}"),
            "SQLite snapshot restore atomic publication failed"
        );
        SnapshotError::Output
    })?;

    cleanup.disarm();

    Ok(RestoreReport {
        schema_version: "aos.hub.offline-database-restore-report/v1",
        operation: "restore_sqlite",
        tables: counts.tables,
        restored_rows: counts.retained_rows,
        omitted_rows: counts.omitted_rows,
        schema_identity: SCHEMA_IDENTITY,
        schema_version_number: MIGRATIONS.len(),
        deployment_incarnation: fencing_report.deployment_incarnation,
        reconciliation_pending: fencing_report.reconciliation_pending,
    })
}

/// Imports a verified snapshot archive into a fresh empty PostgreSQL database
/// (PostgreSQL 16 or newer) identified by `target_database_url_file`.
///
/// The archive is first verified and staged into an owner-private temporary
/// SQLite database (checking cryptographic signatures, stream framing,
/// `SCHEMA_IDENTITY`, `PRAGMA integrity_check`, and `PRAGMA foreign_key_check`).
/// Only after that verification succeeds does this function open a single
/// PostgreSQL transaction, assert that the target schema is completely empty,
/// initialize the canonical PostgreSQL schema, stream every retained table in
/// topological foreign-key order, synchronize PostgreSQL sequences, verify
/// exact row counts, and commit atomically.
///
/// # Errors
///
/// Returns sanitized [`SnapshotError`] values for invalid custody/limits,
/// unsupported PostgreSQL version, non-empty target schema, verification
/// failure, cancellation, or SQL error.
#[cfg(feature = "postgres")]
pub async fn restore_postgres(
    archive: &Path,
    target_database_url_file: &Path,
    credentials: &VerifyCredentials,
    budget: SnapshotBudget,
) -> std::result::Result<RestoreReport, SnapshotError> {
    restore_postgres_inner(
        archive,
        target_database_url_file,
        credentials,
        budget,
        None,
        &RestoreFencingOptions::default(),
    )
    .await
}

/// Imports a verified snapshot archive into a fresh empty PostgreSQL database
/// after additionally verifying that every sealing `key_id` referenced by
/// encrypted rows in the archive is loaded on `sealing_keyring` (`LIFE-22`).
///
/// Fails closed before connecting to or mutating the target PostgreSQL database
/// if any referenced sealing `key_id` is absent from `sealing_keyring`.
///
/// # Errors
///
/// Returns sanitized [`SnapshotError`] values for invalid custody/limits,
/// missing sealing keys on the active keyring, unsupported PostgreSQL version,
/// non-empty target schema, verification failure, cancellation, or SQL error.
#[cfg(feature = "postgres")]
pub async fn restore_postgres_with_keyring(
    archive: &Path,
    target_database_url_file: &Path,
    credentials: &VerifyCredentials,
    budget: SnapshotBudget,
    sealing_keyring: &dyn SecretSealer,
) -> std::result::Result<RestoreReport, SnapshotError> {
    restore_postgres_inner(
        archive,
        target_database_url_file,
        credentials,
        budget,
        Some(sealing_keyring),
        &RestoreFencingOptions::default(),
    )
    .await
}

/// Imports a verified snapshot archive into a fresh empty PostgreSQL database
/// using explicit post-restore fencing options (`LIFE-12`, `LIFE-13`, `LIFE-14`,
/// `LIFE-16`).
///
/// # Errors
///
/// Returns sanitized [`SnapshotError`] values for invalid custody/limits,
/// external floor violations, missing sealing keys, unsupported PostgreSQL
/// version, non-empty target schema, verification failure, cancellation, or SQL
/// error.
#[cfg(feature = "postgres")]
pub async fn restore_postgres_with_options(
    archive: &Path,
    target_database_url_file: &Path,
    credentials: &VerifyCredentials,
    budget: SnapshotBudget,
    sealing_keyring: Option<&dyn SecretSealer>,
    fencing_options: &RestoreFencingOptions,
) -> std::result::Result<RestoreReport, SnapshotError> {
    restore_postgres_inner(
        archive,
        target_database_url_file,
        credentials,
        budget,
        sealing_keyring,
        fencing_options,
    )
    .await
}

#[cfg(feature = "postgres")]
async fn restore_postgres_inner(
    archive: &Path,
    target_database_url_file: &Path,
    credentials: &VerifyCredentials,
    budget: SnapshotBudget,
    sealing_keyring: Option<&dyn SecretSealer>,
    fencing_options: &RestoreFencingOptions,
) -> std::result::Result<RestoreReport, SnapshotError> {
    let _cancellation = CancelOnDrop(budget.clone());
    budget.check()?;

    let url = super::workflow::postgres::connection_string(target_database_url_file)
        .map_err(|_| SnapshotError::PostgresSource)?;

    // Stage and verify the full archive in an owner-private temporary SQLite DB first.
    let temp_dir = tempfile::Builder::new()
        .prefix("aos-hub-pg-restore-")
        .tempdir()
        .map_err(|error| {
            tracing::error!(
                error = %error,
                "failed to create temporary staging directory for PostgreSQL snapshot restore"
            );
            SnapshotError::Output
        })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(temp_dir.path(), std::fs::Permissions::from_mode(0o700)).map_err(
            |error| {
                tracing::error!(
                    error = %error,
                    "failed to set 0700 permissions on PostgreSQL snapshot restore staging directory"
                );
                SnapshotError::Output
            },
        )?;
    }
    let staged_sqlite = temp_dir.path().join("verified.sqlite");
    let sqlite_report = restore_sqlite_inner(
        archive,
        &staged_sqlite,
        credentials,
        budget.clone(),
        sealing_keyring,
        fencing_options,
    )
    .await?;
    budget.check()?;

    let catalogue = CompiledSqliteSnapshotCatalogue::load()
        .await
        .map_err(|_| SnapshotError::Verification)?;

    let staged_for_order = staged_sqlite.clone();
    let retained_tables: Vec<(String, Vec<String>)> = catalogue
        .schema()
        .tables
        .iter()
        .filter(|table| catalogue.disposition(&table.name) == Some(Disposition::Retained))
        .map(|table| (table.name.clone(), table.columns.clone()))
        .collect();
    let (ordered_tables, expected_post_migration_rows) =
        tokio::task::spawn_blocking(move || -> Result<(Vec<(String, Vec<String>)>, u64)> {
            let connection = aos_fs::sqlite::open(
                &staged_for_order,
                aos_fs::sqlite::SqliteProfile::ReadOnly {
                    busy_timeout: std::time::Duration::from_secs(5),
                },
            )?;
            let ordered = topological_table_order(&connection, &retained_tables)?;
            // Forward migrations and startup backfills on older archives may
            // legitimately add rows (such as `binding_identity_reservations`)
            // after pre-migration archive row counts were verified against the
            // archive manifest. Verify PostgreSQL's imported row count against
            // this exact post-migration staged SQLite row count.
            let post_migration_rows = count_retained_rows(&connection, &ordered)?;
            Ok((ordered, post_migration_rows))
        })
        .await
        .map_err(|error| {
            tracing::error!(
                error = %error,
                "PostgreSQL snapshot restore table-ordering task failed"
            );
            SnapshotError::Output
        })?
        .map_err(|error| {
            tracing::error!(
                error = %format!("{error:#}"),
                "PostgreSQL snapshot restore topological table ordering failed"
            );
            SnapshotError::Verification
        })?;

    let restored_rows = tokio::select! {
        result = aos_hub_db::backend::postgres_snapshot::restore_postgres_from_verified_sqlite(
            &url,
            &staged_sqlite,
            &ordered_tables,
        ) => result.map_err(|error| {
            tracing::error!(
                error = %format!("{error:#}"),
                "PostgreSQL snapshot restore failed while writing to target database"
            );
            SnapshotError::Output
        })?,
        _ = budget.stopped() => return Err(SnapshotError::Cancelled),
    };
    drop(url);
    budget.check()?;

    if restored_rows != expected_post_migration_rows {
        return Err(SnapshotError::Verification);
    }

    Ok(RestoreReport {
        schema_version: "aos.hub.offline-database-restore-report/v1",
        operation: "restore_postgres",
        tables: sqlite_report.tables,
        restored_rows,
        omitted_rows: sqlite_report.omitted_rows,
        schema_identity: SCHEMA_IDENTITY,
        schema_version_number: MIGRATIONS.len(),
        deployment_incarnation: sqlite_report.deployment_incarnation,
        reconciliation_pending: sqlite_report.reconciliation_pending,
    })
}

/// Computes a deterministic topological parent-before-child ordering of `tables`
/// from SQLite's `PRAGMA foreign_key_list` metadata.
///
/// Self-referential foreign keys are ignored for table ordering. If a cycle
/// exists between distinct tables, remaining tables are appended in lexical
/// order after all acyclic parents.
#[cfg(any(test, feature = "postgres"))]
pub(crate) fn topological_table_order(
    connection: &Connection,
    tables: &[(String, Vec<String>)],
) -> Result<Vec<(String, Vec<String>)>> {
    let by_name: BTreeMap<String, Vec<String>> = tables.iter().cloned().collect();
    let mut in_degree: BTreeMap<String, usize> =
        by_name.keys().map(|name| (name.clone(), 0)).collect();
    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for name in by_name.keys() {
        let mut stmt =
            connection.prepare(&format!("PRAGMA foreign_key_list({})", quote_ident(name)))?;
        let parents = stmt.query_map([], |row| row.get::<_, String>(2))?;
        let mut unique_parents = BTreeSet::new();
        for parent in parents {
            let parent = parent?;
            if parent != *name && by_name.contains_key(&parent) {
                unique_parents.insert(parent);
            }
        }
        for parent in unique_parents {
            children.entry(parent).or_default().push(name.clone());
            if let Some(deg) = in_degree.get_mut(name) {
                *deg += 1;
            }
        }
    }

    let mut ready: VecDeque<String> = in_degree
        .iter()
        .filter(|(_, deg)| **deg == 0)
        .map(|(name, _)| name.clone())
        .collect();
    let mut ordered = Vec::with_capacity(by_name.len());
    let mut visited = BTreeSet::new();

    while let Some(name) = ready.pop_front() {
        if !visited.insert(name.clone()) {
            continue;
        }
        if let Some(cols) = by_name.get(&name) {
            ordered.push((name.clone(), cols.clone()));
        }
        if let Some(deps) = children.get(&name) {
            for child in deps {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.push_back(child.clone());
                    }
                }
            }
        }
    }

    // Append any remaining cyclic tables deterministically.
    for (name, cols) in &by_name {
        if !visited.contains(name) {
            ordered.push((name.clone(), cols.clone()));
        }
    }

    Ok(ordered)
}

/// Counts total rows across all retained tables in a staged SQLite database.
#[cfg(any(test, feature = "postgres"))]
pub(crate) fn count_retained_rows(
    connection: &Connection,
    tables: &[(String, Vec<String>)],
) -> Result<u64> {
    let mut total = 0_u64;
    for (table, _) in tables {
        let count: i64 = connection.query_row(
            &format!("SELECT COUNT(*) FROM {}", quote_ident(table)),
            [],
            |row| row.get(0),
        )?;
        let count = u64::try_from(count)
            .map_err(|_| anyhow::anyhow!("negative row count for staged table {table}"))?;
        total = total
            .checked_add(count)
            .ok_or_else(|| anyhow::anyhow!("staged SQLite row count overflowed u64"))?;
    }
    Ok(total)
}

struct SqliteRestoreProjection {
    staged_path: PathBuf,
    catalogues: BTreeMap<usize, CompiledSqliteSnapshotCatalogue>,
    stage: Arc<Mutex<Option<StagedSqliteRestore>>>,
}

impl ScratchProjection for SqliteRestoreProjection {
    fn schema(&mut self, manifest: &SnapshotSchemaManifest) -> Result<()> {
        ensure!(
            is_compatible_serving_identity(&manifest.identity, MIGRATIONS.len())
                && (MIN_SERVING_SCHEMA_VERSION..=MIGRATIONS.len()).contains(&manifest.version),
            "snapshot archive schema lineage or version is outside supported canonical serving bounds"
        );
        let catalogue = self.catalogues.remove(&manifest.version).ok_or_else(|| {
            anyhow::anyhow!(
                "snapshot archive schema generation {} is not a supported restorable generation",
                manifest.version
            )
        })?;
        ensure!(
            catalogue.schema_manifest() == manifest,
            "snapshot archive schema manifest differs from compiled production catalogue"
        );
        let restored = StagedSqliteRestore::create(
            &self.staged_path,
            catalogue,
            manifest.version,
            manifest.identity.clone(),
        )?;
        let mut guard = self
            .stage
            .lock()
            .map_err(|_| anyhow::anyhow!("restore stage lock poisoned"))?;
        ensure!(guard.is_none(), "restore schema callback invoked twice");
        *guard = Some(restored);
        Ok(())
    }

    fn row(&mut self, table: &str, _sequence: u64, row: &Row) -> Result<()> {
        let mut guard = self
            .stage
            .lock()
            .map_err(|_| anyhow::anyhow!("restore stage lock poisoned"))?;
        let stage = guard
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("restore row received before schema"))?;
        stage.insert(table, row)
    }
}

struct StagedTable {
    insert_sql: String,
    column_count: usize,
    rows: u64,
}

struct StagedSqliteRestore {
    connection: Connection,
    catalogue: CompiledSqliteSnapshotCatalogue,
    version: usize,
    identity: String,
    tables: BTreeMap<String, StagedTable>,
    inserted_rows: u64,
}

impl StagedSqliteRestore {
    fn create(
        path: &Path,
        catalogue: CompiledSqliteSnapshotCatalogue,
        version: usize,
        identity: String,
    ) -> Result<Self> {
        let connection = aos_fs::sqlite::open_unconfigured(path, true)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        connection.pragma_update(None, "page_size", 4096_u32)?;
        aos_fs::sqlite::configure(
            &connection,
            aos_fs::sqlite::SqliteProfile::strict_delete_journal(),
        )?;
        connection.pragma_update(None, "ignore_check_constraints", "OFF")?;

        // Create the exact compiled production schema objects and canonical
        // lineage markers inside one transaction instead of auto-committing
        // ~440 individual DDL statements under synchronous=FULL.
        connection.execute_batch("BEGIN IMMEDIATE;")?;
        for kind in [ObjectKind::Table, ObjectKind::Index, ObjectKind::View] {
            for definition in catalogue.definitions() {
                if definition.kind() == kind
                    && let Some(sql) = definition.sql()
                {
                    connection.execute_batch(sql)?;
                }
            }
        }

        // Seed canonical schema lineage markers matching the verified archive
        // generation; older generations are migrated forward after commit.
        connection.execute(
            "INSERT INTO schema_version(version) VALUES (?1)",
            [i64::try_from(version)?],
        )?;
        connection.execute(
            "INSERT INTO hub_schema_identity(identity) VALUES (?1)",
            [identity.as_str()],
        )?;
        connection.execute_batch("COMMIT;")?;

        let mut tables = BTreeMap::new();
        for table in &catalogue.schema().tables {
            if catalogue.disposition(&table.name) == Some(Disposition::Retained) {
                let columns = table
                    .columns
                    .iter()
                    .map(|c| quote_ident(c))
                    .collect::<Vec<_>>()
                    .join(", ");
                let placeholders = (1..=table.columns.len())
                    .map(|i| format!("?{i}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                tables.insert(
                    table.name.clone(),
                    StagedTable {
                        insert_sql: format!(
                            "INSERT INTO {} ({columns}) VALUES ({placeholders})",
                            quote_ident(&table.name)
                        ),
                        column_count: table.columns.len(),
                        rows: 0,
                    },
                );
            }
        }

        connection.execute_batch("BEGIN; PRAGMA defer_foreign_keys=ON;")?;
        Ok(Self {
            connection,
            catalogue,
            version,
            identity,
            tables,
            inserted_rows: 0,
        })
    }

    fn insert(&mut self, table_name: &str, row: &Row) -> Result<()> {
        let table = self
            .tables
            .get_mut(table_name)
            .ok_or_else(|| anyhow::anyhow!("unexpected table {table_name} in restore"))?;
        ensure!(
            row.len() == table.column_count,
            "row width mismatch for table {table_name}"
        );
        let mut params = Vec::with_capacity(row.len());
        for idx in 0..row.len() {
            let value = row
                .value(idx)
                .ok_or_else(|| anyhow::anyhow!("missing row cell {idx}"))?;
            params.push(SqlParam(value));
        }
        let mut stmt = self.connection.prepare_cached(&table.insert_sql)?;
        let affected = stmt.execute(rusqlite::params_from_iter(params.iter()))?;
        ensure!(affected == 1, "restore insert did not insert exactly 1 row");
        table.rows += 1;
        self.inserted_rows += 1;
        Ok(())
    }

    fn verify_and_commit(self, expected_retained_rows: u64) -> Result<()> {
        ensure!(
            self.inserted_rows == expected_retained_rows,
            "restored row count {} does not match verified archive count {}",
            self.inserted_rows,
            expected_retained_rows
        );
        let integrity: String = self
            .connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        ensure!(integrity == "ok", "restored SQLite integrity_check failed");
        let fk_violations: i64 = self.connection.query_row(
            "SELECT COUNT(*) FROM pragma_foreign_key_check",
            [],
            |row| row.get(0),
        )?;
        ensure!(
            fk_violations == 0,
            "restored SQLite database has {fk_violations} foreign key violations"
        );
        for table in &self.catalogue.schema().tables {
            let actual: i64 = self.connection.query_row(
                &format!("SELECT COUNT(*) FROM {}", quote_ident(&table.name)),
                [],
                |row| row.get(0),
            )?;
            let expected = match self.catalogue.disposition(&table.name) {
                Some(Disposition::Retained) => {
                    self.tables
                        .get(&table.name)
                        .ok_or_else(|| anyhow::anyhow!("missing staged table {}", table.name))?
                        .rows
                }
                Some(Disposition::AuthTransient) => 0,
                Some(Disposition::SourceMetadata) => 1,
                None => bail!("unknown disposition for table {}", table.name),
            };
            ensure!(
                u64::try_from(actual).ok() == Some(expected),
                "table {} restored row count mismatch",
                table.name
            );
        }
        self.connection.execute_batch("COMMIT")?;
        self.connection
            .close()
            .map_err(|(_, err)| anyhow::anyhow!("closing restored SQLite connection: {err}"))?;
        Ok(())
    }
}

struct SqlParam<'a>(&'a Value);

impl ToSql for SqlParam<'_> {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        let borrowed = match self.0 {
            Value::Null => ValueRef::Null,
            Value::Int(v) => ValueRef::Integer(*v),
            Value::Real(v) => ValueRef::Real(*v),
            Value::Text(v) => ValueRef::Text(v.as_bytes()),
            Value::Bytes(v) => ValueRef::Blob(v),
        };
        Ok(ToSqlOutput::Borrowed(borrowed))
    }
}

fn quote_ident(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

struct RemoveOnDrop {
    path: Option<PathBuf>,
}

impl RemoveOnDrop {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(mut self) {
        self.path = None;
    }
}

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::snapshot::tests::{fixture, reader_credentials};
    use crate::snapshot::workflow;
    use aos_hub_db::db::Database;

    #[tokio::test]
    async fn capture_verify_and_restore_sqlite_roundtrip_preserves_data_and_refuses_overwrite() {
        let f = fixture();
        let source = f.directory.path().join("source.sqlite");
        let archive = f.directory.path().join("archive");
        let restored = f.directory.path().join("restored.sqlite");

        // Populate a real Hub SQLite database.
        let db = Database::open(&source).await.unwrap();
        let org_id = db.create_org("restore-org", "Restore Org").await.unwrap();
        let user_id = db
            .create_user("restore@example.test", Some("Restored User"))
            .await
            .unwrap();
        let org = db.org_by_id(org_id).await.unwrap().unwrap();
        db.grant_membership("user", user_id, &org.stable_id, "owner")
            .await
            .unwrap();
        let _reg_id = db
            .create_managed_registry(org_id, "", "packages", "public", &[], false)
            .await
            .unwrap();
        // Also create an ephemeral session to confirm auth-transient rows stay omitted.
        let _cookie = db.create_session(user_id, 3600, 0).await.unwrap();
        drop(db);

        let mk_budget = || SnapshotBudget::new(Duration::from_secs(120), 64 * 1024 * 1024).unwrap();
        let captured = workflow::capture(&source, &archive, &f.credentials, mk_budget())
            .await
            .unwrap();

        let verify_creds = reader_credentials(&f);
        let report = restore_sqlite(&archive, &restored, &verify_creds, mk_budget())
            .await
            .unwrap();
        assert_eq!(report.operation, "restore_sqlite");
        assert_eq!(report.schema_identity, SCHEMA_IDENTITY);
        assert_eq!(report.schema_version_number, MIGRATIONS.len());
        assert_eq!(report.restored_rows, captured.retained_rows);
        assert!(report.omitted_rows >= 1);

        // Restoring over an existing file fails closed without modifying it.
        let err = restore_sqlite(&archive, &restored, &verify_creds, mk_budget())
            .await
            .unwrap_err();
        assert!(matches!(err, SnapshotError::Output));

        // Open the restored DB with the real Database::open serving initializer and verify data!
        let opened = Database::open(&restored).await.unwrap();
        let restored_org = opened.org_by_slug("restore-org").await.unwrap().unwrap();
        assert_eq!(restored_org.name, "Restore Org");
        assert!(
            opened
                .user_by_email("restore@example.test")
                .await
                .unwrap()
                .is_some()
        );
        let reg = opened
            .registry_by_slug("restore-org/packages")
            .await
            .unwrap();
        assert!(reg.is_some());

        // Verify topological table ordering succeeds across all retained tables.
        let catalogue = CompiledSqliteSnapshotCatalogue::load().await.unwrap();
        let retained: Vec<(String, Vec<String>)> = catalogue
            .schema()
            .tables
            .iter()
            .filter(|t| catalogue.disposition(&t.name) == Some(Disposition::Retained))
            .map(|t| (t.name.clone(), t.columns.clone()))
            .collect();
        let conn = Connection::open(&restored).unwrap();
        let ordered = topological_table_order(&conn, &retained).unwrap();
        assert_eq!(ordered.len(), retained.len());
        let pos = |name: &str| ordered.iter().position(|(t, _)| t == name).unwrap();
        assert!(pos("orgs") < pos("registries"));
        assert!(pos("users") < pos("user_mailboxes"));
    }

    #[tokio::test]
    async fn restore_projection_accepts_older_in_lineage_generation_and_rejects_historical() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("v28.sqlite");
        let cat28 = CompiledSqliteSnapshotCatalogue::load_generation(28)
            .await
            .unwrap();
        let manifest28 = cat28.schema_manifest().clone();
        assert_eq!(manifest28.version, 28);
        assert_eq!(manifest28.identity, "aos-hub/canonical-serving/28");

        let mut catalogues = BTreeMap::new();
        catalogues.insert(28, cat28);
        let shared = Arc::new(Mutex::new(None::<StagedSqliteRestore>));
        let mut projection = SqliteRestoreProjection {
            staged_path: staged.clone(),
            catalogues,
            stage: Arc::clone(&shared),
        };
        projection.schema(&manifest28).unwrap();
        let stage = shared.lock().unwrap().take().unwrap();
        assert_eq!(stage.version, 28);
        stage.verify_and_commit(0).unwrap();

        {
            let conn = Connection::open(&staged).unwrap();
            let before_version: i64 = conn
                .query_row("SELECT version FROM schema_version", [], |row| row.get(0))
                .unwrap();
            let before_identity: String = conn
                .query_row("SELECT identity FROM hub_schema_identity", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(before_version, 28);
            assert_eq!(before_identity, "aos-hub/canonical-serving/28");
        }

        // Forward-migrate the staged v28 database to current MIGRATIONS.len().
        let _db = Database::open(&staged).await.unwrap();
        {
            let conn = Connection::open(&staged).unwrap();
            let after_version: i64 = conn
                .query_row("SELECT version FROM schema_version", [], |row| row.get(0))
                .unwrap();
            let after_identity: String = conn
                .query_row("SELECT identity FROM hub_schema_identity", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(after_version, i64::try_from(MIGRATIONS.len()).unwrap());
            assert_eq!(after_identity, SCHEMA_IDENTITY);
        }

        // Historical generation (v7, HISTORICAL_SCHEMA_IDENTITY) must be refused.
        let cat7 = CompiledSqliteSnapshotCatalogue::load_generation(7)
            .await
            .unwrap();
        let manifest7 = cat7.schema_manifest().clone();
        let mut bad_catalogues = BTreeMap::new();
        bad_catalogues.insert(7, cat7);
        let mut bad_projection = SqliteRestoreProjection {
            staged_path: dir.path().join("v7.sqlite"),
            catalogues: bad_catalogues,
            stage: Arc::new(Mutex::new(None)),
        };
        assert!(bad_projection.schema(&manifest7).is_err());
    }

    #[tokio::test]
    async fn post_migration_retained_row_count_tracks_rows_added_by_forward_migration() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("v28-with-binding.sqlite");
        let cat28 = CompiledSqliteSnapshotCatalogue::load_generation(28)
            .await
            .unwrap();
        let manifest28 = cat28.schema_manifest().clone();
        let mut catalogues = BTreeMap::new();
        catalogues.insert(28, cat28);
        let shared = Arc::new(Mutex::new(None::<StagedSqliteRestore>));
        let mut projection = SqliteRestoreProjection {
            staged_path: staged.clone(),
            catalogues,
            stage: Arc::clone(&shared),
        };
        projection.schema(&manifest28).unwrap();
        let stage = shared.lock().unwrap().take().unwrap();
        stage.verify_and_commit(0).unwrap();

        // Seed a legacy `bindings` row without a `binding_identity_reservations`
        // row so forward migration + startup backfill adds a retained row.
        {
            let conn = Connection::open(&staged).unwrap();
            let org_scope = "org:11111111111111111111111111111111";
            conn.execute(
                "INSERT INTO orgs (id, stable_id, slug, name, created_at) \
                 VALUES (1, ?1, 'restore-org', 'Restore Org', 1700000000)",
                [org_scope],
            )
            .unwrap();
            conn.execute(
                "INSERT OR IGNORE INTO authorization_scopes (scope_key, kind, org_id, parent_scope_key, resource_stable_id, created_at) \
                 VALUES ('instance', 'instance', NULL, NULL, 'instance', 1700000000)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO authorization_scopes (scope_key, kind, org_id, parent_scope_key, resource_stable_id, created_at) \
                 VALUES (?1, 'organization', 1, 'instance', ?1, 1700000000)",
                [org_scope],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO bindings (id, org_id, name, kind, is_instance_default, created_at, stable_id, owner_scope_key, object_bucket, object_prefix, endpoint_scheme, endpoint_host_kind, endpoint_host_bytes, endpoint_port, signing_region, access_mode, resource_version, updated_at) \
                 VALUES (1, 1, 'legacy-b', 's3', 0, 1700000000, 'legacy-stable-1', ?1, 'bucket-test', 'prefix', 'https', 'dns', ?2, 443, 'us-east-1', 'private', 1, 1700000000)",
                rusqlite::params![org_scope, b"s3.example.test".as_slice()],
            )
            .unwrap();
        }

        // Pre-migration archive count is 4 retained rows (`orgs` + 2 `authorization_scopes` + `bindings`).
        let pre_migration_rows = 4_u64;

        // Forward-migrate to current generation (backfills `binding_identity_reservations`).
        let _db = Database::open(&staged).await.unwrap();

        let current_catalogue = CompiledSqliteSnapshotCatalogue::load().await.unwrap();
        let retained: Vec<(String, Vec<String>)> = current_catalogue
            .schema()
            .tables
            .iter()
            .filter(|t| current_catalogue.disposition(&t.name) == Some(Disposition::Retained))
            .map(|t| (t.name.clone(), t.columns.clone()))
            .collect();
        let conn = Connection::open(&staged).unwrap();
        let post_migration_rows = count_retained_rows(&conn, &retained).unwrap();
        assert!(
            post_migration_rows > pre_migration_rows,
            "post-migration count ({post_migration_rows}) must reflect backfilled rows beyond pre-migration count ({pre_migration_rows})"
        );
    }

    #[tokio::test]
    async fn restore_refuses_archive_when_referenced_sealing_key_id_is_absent_from_keyring() {
        use aos_hub_model::auth::seal::AesGcmSealer;

        let f = fixture();
        let source = f.directory.path().join("source-sealed.sqlite");
        let archive = f.directory.path().join("archive-sealed");
        let restored_fail = f.directory.path().join("restored-missing-key.sqlite");
        let restored_ok = f.directory.path().join("restored-full-keyring.sqlite");

        let mut keys = BTreeMap::new();
        keys.insert("k1".to_owned(), vec![0x11_u8; 32]);
        keys.insert("k2".to_owned(), vec![0x22_u8; 32]);
        let full_keyring = AesGcmSealer::with_keyring("k2", keys).unwrap();
        let partial_keyring = AesGcmSealer::with_key_id("k1", &[0x11_u8; 32]).unwrap();

        let db = Database::open(&source).await.unwrap();
        let sealed_draft = full_keyring.seal("draft-signing-seed-secret").unwrap();
        db.instance_config_set("draft_signing_key", &sealed_draft)
            .await
            .unwrap();
        drop(db);

        let mk_budget = || SnapshotBudget::new(Duration::from_secs(120), 64 * 1024 * 1024).unwrap();
        workflow::capture(&source, &archive, &f.credentials, mk_budget())
            .await
            .unwrap();
        let verify_creds = reader_credentials(&f);

        // Partial keyring missing `k2` MUST fail closed before creating target DB.
        let err = restore_sqlite_with_keyring(
            &archive,
            &restored_fail,
            &verify_creds,
            mk_budget(),
            &partial_keyring,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, SnapshotError::Verification));
        assert!(
            !restored_fail.exists(),
            "target SQLite file must not be created when sealing key_id is missing"
        );

        // Full keyring containing `k2` restores cleanly.
        let report = restore_sqlite_with_keyring(
            &archive,
            &restored_ok,
            &verify_creds,
            mk_budget(),
            &full_keyring,
        )
        .await
        .unwrap();
        assert_eq!(report.operation, "restore_sqlite");
        assert!(restored_ok.exists());
    }

    #[tokio::test]
    async fn restore_sqlite_bumps_incarnation_quarantines_and_fences_leases_epochs_and_tokens() {
        let f = fixture();
        let source = f.directory.path().join("source-fenced.sqlite");
        let archive = f.directory.path().join("archive-fenced");
        let restored = f.directory.path().join("restored-fenced.sqlite");
        let restored_low_floor = f.directory.path().join("restored-low-floor.sqlite");

        let db = Database::open(&source).await.unwrap();
        let org_id = db.create_org("fence-org", "Fence Org").await.unwrap();
        let user_id = db
            .create_user("fence@example.test", Some("Fence User"))
            .await
            .unwrap();
        let org = db.org_by_id(org_id).await.unwrap().unwrap();
        db.grant_membership("user", user_id, &org.stable_id, "owner")
            .await
            .unwrap();
        let reg_id = db
            .create_managed_registry(org_id, "", "pkgs", "public", &[], false)
            .await
            .unwrap();
        // Seed active publish lease, OCI mutation epoch, and a pre-restore token.
        assert!(
            db.acquire_publish_lease(reg_id, "pre-restore-holder", 1_000)
                .await
                .unwrap()
                .is_none()
        );
        db.fixture_backend()
            .execute(
                "INSERT INTO oci_registry_state (registry_id, mutation_epoch, charged_bytes, charged_objects, updated_at)
                 VALUES (?1, 3, 0, 0, 1000)",
                &[aos_hub_db::value::Value::Int(reg_id)],
            )
            .await
            .unwrap();
        let (token_id, _secret) = db
            .create_token(
                aos_hub_model::domain::Principal::user(user_id),
                &org.stable_id,
                &[aos_hub_model::domain::Permission::Read],
                Some("pre"),
                None,
            )
            .await
            .unwrap();
        drop(db);

        let mk_budget = || SnapshotBudget::new(Duration::from_secs(120), 64 * 1024 * 1024).unwrap();
        workflow::capture(&source, &archive, &f.credentials, mk_budget())
            .await
            .unwrap();
        let verify_creds = reader_credentials(&f);

        // External epoch floor below restored OCI epoch (3) fails closed without publishing target.
        let err = restore_sqlite_with_options(
            &archive,
            &restored_low_floor,
            &verify_creds,
            mk_budget(),
            None,
            &RestoreFencingOptions {
                external_epoch_floor: Some(2),
                restore_now: 5_000,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, SnapshotError::Verification));
        assert!(!restored_low_floor.exists());

        // Verified restore bumps incarnation, enters quarantine, clears leases,
        // advances epochs, and gates pre-restore bearer credentials.
        let report = restore_sqlite_with_options(
            &archive,
            &restored,
            &verify_creds,
            mk_budget(),
            None,
            &RestoreFencingOptions {
                external_incarnation_floor: Some(4),
                external_epoch_floor: Some(9),
                restore_now: 5_000,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(report.deployment_incarnation, 5);
        assert!(report.reconciliation_pending);

        let opened = Database::open(&restored).await.unwrap();
        assert_eq!(opened.deployment_incarnation().await.unwrap(), 5);
        assert!(opened.is_restore_reconciliation_pending().await.unwrap());
        assert!(
            opened
                .acquire_publish_lease(reg_id, "post-holder", 5_001)
                .await
                .is_err()
        );
        assert!(opened.token_provenance(&token_id).await.unwrap().is_none());
        let oci_epoch: i64 = opened
            .fixture_backend()
            .query_opt(
                "SELECT mutation_epoch FROM oci_registry_state WHERE registry_id = ?1",
                &[aos_hub_db::value::Value::Int(reg_id)],
            )
            .await
            .unwrap()
            .unwrap()
            .get(0)
            .unwrap();
        assert_eq!(oci_epoch, 10);
    }
}
