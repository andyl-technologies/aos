//! Real serialized SQLite transactions and exact canonical retained records.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{ensure, Context as _, Result};
use aos_hub_db::storage_authority::control::StorageAuthorityDeniedTransition;
use aos_hub_db::storage_authority::control::StorageAuthorityPublication;
use aos_hub_db::storage_authority::control::MAX_AUTHORITY_PUBLICATION_BYTES;
use aos_hub_db::storage_authority::lease::IssuerTransition;
use aos_hub_db::storage_authority::lease::LeaseClock;
use aos_hub_db::storage_authority::lease::LeaseInteger;
use aos_hub_db::storage_authority::StorageAuthorityAdmissionState;
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};
use serde::{de::DeserializeOwned, Serialize};

use super::control_replay::RetainedControl;
use super::filesystem::CLEAN_SHUTDOWN_SUFFIX;
use super::recovery::{self as wire_recovery, CleanShutdownMarker, MAX_CLOCK_RECOVERY_BYTES};
use super::{AuthorityJournal, IssuerInstallation, IssuerLiveState, IssuerPublicationReceipt};
use aos_hub_db::storage_authority::lease::control::IssuerOperation;
use aos_hub_db::storage_authority::lease::control::MAX_ISSUER_CONTROL_BYTES;

const APPLICATION_ID: i32 = 0x414f534a;
const MARKER_LIMIT: usize = 4096;
const JOURNAL_LIMIT: usize = 16 * 1024;
const RECEIPT_LIMIT: usize = 1024;

/// Interval between periodic `PRAGMA quick_check` passes on the persistent WAL
/// connection (5 minutes). Startup always executes an immediate check on open.
const QUICK_CHECK_INTERVAL: Duration = Duration::from_secs(300);

/// Persistent SQLite connection state shared across clones of an
/// [`AuthorityJournal`].
#[derive(Default)]
pub(super) struct CachedConnection {
    connection: Option<Connection>,
    last_quick_check: Option<Instant>,
}

pub(super) mod recovery;

const SCHEMA: &[(&str, &str, &str)] = &[
    ("table", "installation_marker", "CREATE TABLE installation_marker (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), marker BLOB NOT NULL)"),
    ("table", "authority_clock", "CREATE TABLE authority_clock (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), floor TEXT NOT NULL, session TEXT)"),
    ("table", "authority_state", "CREATE TABLE authority_state (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), publication BLOB NOT NULL, journal BLOB NOT NULL)"),
    ("table", "publication_receipts", "CREATE TABLE publication_receipts (generation TEXT PRIMARY KEY, publication BLOB NOT NULL, receipt BLOB NOT NULL, operation BLOB NOT NULL) WITHOUT ROWID"),
    // REPLACE may bypass delete triggers; insertion guards preserve immutable
    // marker/history even for that SQLite conflict-resolution form.
    ("trigger", "clock_session_no_change", "CREATE TRIGGER clock_session_no_change BEFORE UPDATE OF session ON authority_clock WHEN OLD.session IS NOT NULL AND NEW.session IS NOT OLD.session BEGIN SELECT RAISE(ABORT, 'unresolved clock session'); END"),
    ("trigger", "marker_no_reinsert", "CREATE TRIGGER marker_no_reinsert BEFORE INSERT ON installation_marker WHEN EXISTS (SELECT 1 FROM installation_marker) BEGIN SELECT RAISE(ABORT, 'immutable installation marker'); END"),
    ("trigger", "receipts_no_replace", "CREATE TRIGGER receipts_no_replace BEFORE INSERT ON publication_receipts WHEN EXISTS (SELECT 1 FROM publication_receipts WHERE generation = NEW.generation) BEGIN SELECT RAISE(ABORT, 'immutable publication receipt'); END"),
    ("trigger", "marker_no_update", "CREATE TRIGGER marker_no_update BEFORE UPDATE ON installation_marker BEGIN SELECT RAISE(ABORT, 'immutable installation marker'); END"),
    ("trigger", "marker_no_delete", "CREATE TRIGGER marker_no_delete BEFORE DELETE ON installation_marker BEGIN SELECT RAISE(ABORT, 'immutable installation marker'); END"),
    ("trigger", "receipts_no_update", "CREATE TRIGGER receipts_no_update BEFORE UPDATE ON publication_receipts BEGIN SELECT RAISE(ABORT, 'immutable publication receipt'); END"),
    ("trigger", "receipts_no_delete", "CREATE TRIGGER receipts_no_delete BEFORE DELETE ON publication_receipts BEGIN SELECT RAISE(ABORT, 'immutable publication receipt'); END"),
];

pub(super) fn initialize(adapter: &AuthorityJournal, snapshot: &IssuerLiveState) -> Result<()> {
    initialize_with_policy(adapter, snapshot, None)
}

pub(super) fn initialize_with_policy(
    adapter: &AuthorityJournal,
    snapshot: &IssuerLiveState,
    policy: Option<&super::recovery::ClockRecoveryPolicy>,
) -> Result<()> {
    with_connection_mode(adapter, true, |connection| {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
        transaction.pragma_update(None, "user_version", if policy.is_some() { 3 } else { 2 })?;
        for (_, _, statement) in schema(policy.is_some()) {
            transaction.execute_batch(statement)?;
        }
        if let Some(policy) = policy {
            recovery::initialize_policy(&transaction, adapter, policy)?;
        }
        transaction.execute(
            "INSERT INTO installation_marker VALUES (1, ?1)",
            [encode(&adapter.marker, MARKER_LIMIT)?],
        )?;
        transaction.execute(
            "INSERT INTO authority_state VALUES (1, ?1, ?2)",
            params![
                encode(&snapshot.publication, MAX_AUTHORITY_PUBLICATION_BYTES)?,
                encode(&snapshot.journal, JOURNAL_LIMIT)?
            ],
        )?;
        let floor = snapshot.journal.clock_floor.get();
        if let Some(policy) = policy {
            let ceiling = floor
                .checked_add(policy.total_uncertainty()?)
                .context("initial clock ceiling overflow")?;
            transaction.execute(
                "INSERT INTO authority_clock VALUES (1, ?1, NULL, ?2)",
                params![floor.to_string(), ceiling.to_string()],
            )?;
        } else {
            transaction.execute(
                "INSERT INTO authority_clock VALUES (1, ?1, NULL)",
                [floor.to_string()],
            )?;
        }
        insert_receipt(
            &transaction,
            &snapshot.publication,
            &RetainedControl::new(
                &adapter.marker,
                IssuerOperation::Install(snapshot.publication.clone()),
            )?,
        )?;
        commit_observed(adapter, transaction, "initialization")
            .context("committing initial issuer installation")?;
        Ok(())
    })
}

pub(super) fn load(adapter: &AuthorityJournal) -> Result<IssuerLiveState> {
    with_connection(adapter, |connection| {
        let transaction = connection.transaction()?;
        let snapshot = load_transaction(&transaction, adapter)?;
        commit_observed(adapter, transaction, "read_only")?;
        adapter.file.validate_current()?;
        Ok(snapshot)
    })
}

pub(super) fn receipt(
    adapter: &AuthorityJournal,
    generation: LeaseInteger,
) -> Result<Option<IssuerPublicationReceipt>> {
    with_connection(adapter, |connection| {
        let transaction = connection.transaction()?;
        load_transaction(&transaction, adapter)?;
        let receipt = read_receipt(&transaction, &adapter.marker, generation)?;
        commit_observed(adapter, transaction, "read_only")?;
        adapter.file.validate_current()?;
        Ok(receipt)
    })
}

pub(super) fn commit_lease(
    adapter: &AuthorityJournal,
    transition: IssuerTransition,
    before_commit: impl FnOnce(),
) -> Result<()> {
    with_connection(adapter, |connection| {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = load_transaction(&transaction, adapter)?;
        ensure!(
            current.journal == transition.expected,
            "issuer journal CAS conflict"
        );
        validate_lease_transition(&transition)?;
        let next = IssuerLiveState {
            installation: adapter.marker.clone(),
            publication: current.publication,
            journal: transition.next,
        };
        next.validate()?;
        transaction.execute(
            "UPDATE authority_state SET journal = ?1 WHERE singleton = 1",
            [encode(&next.journal, JOURNAL_LIMIT)?],
        )?;
        retain_clock_floor(&transaction, next.journal.clock_floor)?;
        before_commit();
        commit_observed(adapter, transaction, "lease")
            .context("committing issuer lease journal; outcome may be indeterminate")?;
        adapter.file.validate_current()?;
        Ok(())
    })
}

pub(super) fn commit_publication(
    adapter: &AuthorityJournal,
    transition: IssuerTransition,
    publication: StorageAuthorityPublication,
    clock: LeaseClock,
    before_commit: impl FnOnce() -> Result<()>,
) -> Result<IssuerPublicationReceipt> {
    commit_control(
        adapter,
        transition,
        PublicationChange::Advance(publication),
        clock,
        before_commit,
    )
}

pub(super) fn commit_denial(
    adapter: &AuthorityJournal,
    transition: IssuerTransition,
    denial: StorageAuthorityDeniedTransition,
    clock: LeaseClock,
) -> Result<IssuerPublicationReceipt> {
    commit_control(
        adapter,
        transition,
        PublicationChange::Deny(denial),
        clock,
        || Ok(()),
    )
}

enum PublicationChange {
    Advance(StorageAuthorityPublication),
    Deny(StorageAuthorityDeniedTransition),
}

fn commit_control(
    adapter: &AuthorityJournal,
    transition: IssuerTransition,
    change: PublicationChange,
    clock: LeaseClock,
    before_commit: impl FnOnce() -> Result<()>,
) -> Result<IssuerPublicationReceipt> {
    with_connection(adapter, |connection| {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = load_transaction(&transaction, adapter)?;
        ensure!(
            current.journal == transition.expected,
            "issuer journal CAS conflict"
        );
        let operation = match &change {
            PublicationChange::Advance(publication) => {
                IssuerOperation::Publish(publication.clone())
            }
            PublicationChange::Deny(denial) => IssuerOperation::Deny(denial.clone()),
        };
        let retained = RetainedControl::new(&adapter.marker, operation)?;
        let (publication, prepared) = match change {
            PublicationChange::Advance(publication) => {
                let prepared = current.journal.prepare_publication(&publication, clock)?;
                (publication, prepared)
            }
            PublicationChange::Deny(denial) => {
                let prepared = current.journal.prepare_denied_gap(&denial, clock)?;
                (denial.publication, prepared)
            }
        };
        ensure!(
            prepared == transition,
            "publication transition differs from actual retained head"
        );
        let next = IssuerLiveState {
            installation: adapter.marker.clone(),
            publication,
            journal: transition.next,
        };
        next.validate()?;
        transaction.execute(
            "UPDATE authority_state SET publication = ?1, journal = ?2 WHERE singleton = 1",
            params![
                encode(&next.publication, MAX_AUTHORITY_PUBLICATION_BYTES)?,
                encode(&next.journal, JOURNAL_LIMIT)?
            ],
        )?;
        let receipt = insert_receipt(&transaction, &next.publication, &retained)?;
        retain_clock_floor(&transaction, next.journal.clock_floor)?;
        before_commit()?;
        commit_observed(adapter, transaction, "control")
            .context("committing issuer publication; outcome may be indeterminate")?;
        adapter.file.validate_current()?;
        Ok(receipt)
    })
}

fn validate_lease_transition(transition: &IssuerTransition) -> Result<()> {
    transition.expected.validate()?;
    transition.next.validate()?;
    let expected = &transition.expected;
    let next = &transition.next;
    ensure!(
        next.clock_floor >= expected.clock_floor
            && next.largest_issued_expiry >= expected.largest_issued_expiry,
        "issuer history cannot move backwards"
    );
    let mut permitted = expected.clone();
    permitted.clock_floor = next.clock_floor;
    if next.last_sequence != expected.last_sequence {
        ensure!(
            expected.state == StorageAuthorityAdmissionState::Admitted
                && expected.last_sequence.get().checked_add(1) == Some(next.last_sequence.get()),
            "invalid issuance sequence transition"
        );
        permitted.last_sequence = next.last_sequence;
        permitted.largest_issued_expiry = next.largest_issued_expiry;
    }
    ensure!(
        permitted == *next,
        "lease transition changes publication or retained history"
    );
    Ok(())
}

/// Runs `operation` against the persistent WAL SQLite connection (`synchronous = FULL`),
/// opening it on first use and running `PRAGMA quick_check` on startup and
/// every [`QUICK_CHECK_INTERVAL`] rather than on every single RPC.
///
/// Only SQLite-level errors drop the cached handle; domain validation refusals
/// leave the persistent connection intact without triggering close-time WAL
/// checkpoints.
pub(super) fn with_connection<T>(
    adapter: &AuthorityJournal,
    operation: impl FnOnce(&mut Connection) -> Result<T>,
) -> Result<T> {
    with_connection_mode(adapter, false, operation)
}

fn with_connection_mode<T>(
    adapter: &AuthorityJournal,
    initializing: bool,
    operation: impl FnOnce(&mut Connection) -> Result<T>,
) -> Result<T> {
    adapter.file.validate_current()?;
    let mut guard = adapter
        .connection
        .lock()
        .map_err(|_| anyhow::anyhow!("authority journal connection mutex poisoned"))?;

    if guard.connection.is_none() {
        let conn = open_persistent_connection(adapter, initializing)?;
        guard.connection = Some(conn);
        guard.last_quick_check = Some(Instant::now());
    } else if guard
        .last_quick_check
        .is_none_or(|last| last.elapsed() >= QUICK_CHECK_INTERVAL)
    {
        if let Some(conn) = guard.connection.as_mut() {
            let integrity: String = conn.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
            ensure!(integrity == "ok", "issuer journal integrity check failed");
            guard.last_quick_check = Some(Instant::now());
        }
    }

    let conn = guard
        .connection
        .as_mut()
        .context("authority journal connection unavailable")?;
    match operation(conn) {
        Ok(value) => Ok(value),
        Err(error) => {
            if error.downcast_ref::<rusqlite::Error>().is_some() {
                guard.connection = None;
                guard.last_quick_check = None;
            }
            Err(error)
        }
    }
}

fn open_persistent_connection(
    adapter: &AuthorityJournal,
    initializing: bool,
) -> Result<Connection> {
    adapter.file.validate_current()?;
    if !initializing {
        let size = std::fs::symlink_metadata(&adapter.file.path)?.len();
        ensure!(size > 0, "issuer journal file is empty");
    }
    let connection = Connection::open_with_flags(
        &adapter.file.path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    adapter.file.validate_current()?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    if !initializing {
        let application: i32 =
            connection.pragma_query_value(None, "application_id", |row| row.get(0))?;
        let version: i32 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        ensure!(
            application == APPLICATION_ID && matches!(version, 2 | 3),
            "issuer journal schema identity changed"
        );
    }
    let journal_mode: String =
        connection.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    if journal_mode != "wal" {
        let updated: String =
            connection.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
        ensure!(
            updated == "wal",
            "issuer journal failed to enter WAL mode (got {updated})"
        );
    }
    connection.execute_batch(
        "PRAGMA synchronous = FULL; PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = ON; PRAGMA temp_store = MEMORY; PRAGMA mmap_size = 0;",
    )?;
    let synchronous: i64 = connection.pragma_query_value(None, "synchronous", |row| row.get(0))?;
    ensure!(
        synchronous == 2,
        "issuer journal requires FULL synchronous commits"
    );
    let integrity: String = connection.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
    ensure!(integrity == "ok", "issuer journal integrity check failed");
    Ok(connection)
}

fn load_transaction(
    transaction: &rusqlite::Transaction<'_>,
    adapter: &AuthorityJournal,
) -> Result<IssuerLiveState> {
    let application: i32 =
        transaction.pragma_query_value(None, "application_id", |row| row.get(0))?;
    let version: i32 = transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
    ensure!(
        application == APPLICATION_ID && matches!(version, 2 | 3),
        "issuer journal schema identity changed"
    );
    let mut statement = transaction.prepare(
        "SELECT type, name, sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
    )?;
    let actual: Vec<(String, String, String)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut expected: Vec<_> = schema(version == 3)
        .into_iter()
        .map(|(kind, name, sql)| (kind.to_string(), name.to_string(), sql.to_string()))
        .collect();
    expected.sort_by(|left, right| left.1.cmp(&right.1));
    ensure!(actual == expected, "issuer journal schema changed");
    let marker: IssuerInstallation = decode(
        &bounded_blob(
            transaction,
            "SELECT length(marker), marker FROM installation_marker WHERE singleton = 1",
            [],
            MARKER_LIMIT,
        )?,
        MARKER_LIMIT,
    )?;
    marker.validate()?;
    ensure!(
        marker == adapter.marker,
        "issuer installation marker changed"
    );
    let publication = decode(
        &bounded_blob(
            transaction,
            "SELECT length(publication), publication FROM authority_state WHERE singleton = 1",
            [],
            MAX_AUTHORITY_PUBLICATION_BYTES,
        )?,
        MAX_AUTHORITY_PUBLICATION_BYTES,
    )?;
    let journal = decode(
        &bounded_blob(
            transaction,
            "SELECT length(journal), journal FROM authority_state WHERE singleton = 1",
            [],
            JOURNAL_LIMIT,
        )?,
        JOURNAL_LIMIT,
    )?;
    let snapshot = IssuerLiveState {
        installation: marker.clone(),
        publication,
        journal,
    };
    snapshot.validate()?;
    read_clock_session(transaction)?;
    ensure!(
        read_clock_floor(transaction)? >= snapshot.journal.clock_floor,
        "retained clock floor is behind journal"
    );
    if version == 3 {
        recovery::validate_retained_clock(transaction, adapter, &snapshot)?;
    }
    let receipt = read_receipt(transaction, &marker, snapshot.journal.generation)?
        .context("issuer head has no historical receipt")?;
    ensure!(
        receipt == IssuerPublicationReceipt::from_publication(&snapshot.publication)?,
        "issuer head receipt differs from publication"
    );
    Ok(snapshot)
}

fn insert_receipt(
    transaction: &rusqlite::Transaction<'_>,
    publication: &StorageAuthorityPublication,
    retained: &RetainedControl,
) -> Result<IssuerPublicationReceipt> {
    ensure!(
        retained.publication()? == publication,
        "retained control publication differs"
    );
    let receipt = IssuerPublicationReceipt::from_publication(publication)?;
    transaction.execute(
        "INSERT INTO publication_receipts VALUES (?1, ?2, ?3, ?4)",
        params![
            receipt.generation.get().to_string(),
            encode(publication, MAX_AUTHORITY_PUBLICATION_BYTES)?,
            encode(&receipt, RECEIPT_LIMIT)?,
            encode(retained, MAX_ISSUER_CONTROL_BYTES)?
        ],
    )?;
    Ok(receipt)
}

fn read_receipt(
    transaction: &rusqlite::Transaction<'_>,
    marker: &IssuerInstallation,
    generation: LeaseInteger,
) -> Result<Option<IssuerPublicationReceipt>> {
    let exists: bool = transaction.query_row(
        "SELECT EXISTS(SELECT 1 FROM publication_receipts WHERE generation = ?1)",
        [generation.get().to_string()],
        |row| row.get(0),
    )?;
    if !exists {
        return Ok(None);
    }
    let bytes = bounded_blob(
        transaction,
        "SELECT length(receipt), receipt FROM publication_receipts WHERE generation = ?1",
        [generation.get().to_string()],
        RECEIPT_LIMIT,
    )?;
    let receipt: IssuerPublicationReceipt = decode(&bytes, RECEIPT_LIMIT)?;
    let publication: StorageAuthorityPublication = decode(&bounded_blob(transaction, "SELECT length(publication), publication FROM publication_receipts WHERE generation = ?1", [generation.get().to_string()], MAX_AUTHORITY_PUBLICATION_BYTES)?, MAX_AUTHORITY_PUBLICATION_BYTES)?;
    let retained = read_control(transaction, marker, generation)?;
    ensure!(
        retained.publication()? == &publication,
        "retained control differs from receipt history"
    );
    publication.validate(
        &marker.authority.guard_namespace_id,
        &marker.executor_identity,
    )?;
    ensure!(
        publication.authority == marker.authority
            && receipt.generation == generation
            && receipt == IssuerPublicationReceipt::from_publication(&publication)?,
        "issuer receipt history is corrupt or belongs to another installation"
    );
    Ok(Some(receipt))
}

pub(super) fn receipt_for_operation(
    adapter: &AuthorityJournal,
    operation: IssuerOperation,
) -> Result<Option<IssuerPublicationReceipt>> {
    let expected = RetainedControl::new(&adapter.marker, operation)?;
    let generation = LeaseInteger::new(expected.publication()?.generation)?;
    with_connection(adapter, |connection| {
        let transaction = connection.transaction()?;
        load_transaction(&transaction, adapter)?;
        let receipt = read_receipt(&transaction, &adapter.marker, generation)?;
        if receipt.is_some() {
            ensure!(
                read_control(&transaction, &adapter.marker, generation)? == expected,
                "control replay differs from original intent"
            );
        }
        commit_observed(adapter, transaction, "read_only")?;
        adapter.file.validate_current()?;
        Ok(receipt)
    })
}

fn read_control(
    transaction: &rusqlite::Transaction<'_>,
    marker: &IssuerInstallation,
    generation: LeaseInteger,
) -> Result<RetainedControl> {
    let retained: RetainedControl = decode(
        &bounded_blob(
            transaction,
            "SELECT length(operation), operation FROM publication_receipts WHERE generation = ?1",
            [generation.get().to_string()],
            MAX_ISSUER_CONTROL_BYTES,
        )?,
        MAX_ISSUER_CONTROL_BYTES,
    )?;
    retained.validate(marker)?;
    ensure!(
        retained.publication()?.generation == generation.get(),
        "retained control generation differs"
    );
    Ok(retained)
}

/// Claims a new clock session on a fresh journal, or resumes an existing
/// session when a verified single-use `.clean-shutdown` marker proves the
/// prior owner exited cleanly and the wall clock did not roll backwards.
pub(super) fn begin_or_resume_clock_session(
    adapter: &AuthorityJournal,
    new_session: &str,
) -> Result<String> {
    with_connection(adapter, |connection| {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let state = load_transaction(&transaction, adapter)?;
        let existing = read_clock_session(&transaction)?;
        if let Some(existing_session) = existing {
            let marker_bytes = adapter
                .file
                .read_private_sidecar(CLEAN_SHUTDOWN_SUFFIX, MAX_CLOCK_RECOVERY_BYTES)?
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "unresolved clock session requires explicit reviewed operator resolution"
                    )
                })?;
            let marker: CleanShutdownMarker = wire_recovery::decode(&marker_bytes)?;
            let floor = read_clock_floor(&transaction)?;
            let version: i32 =
                transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
            let ceiling = if version == 3 {
                Some(recovery::read_ceiling(&transaction)?)
            } else {
                None
            };
            let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
            ensure!(
                marker.version == 1
                    && marker.session == existing_session
                    && marker.expected_head == state.head()?
                    && marker.expected_floor == floor
                    && marker.expected_ceiling == ceiling,
                "clean-shutdown marker does not match retained authority state; manual recovery required"
            );
            ensure!(
                now >= marker.shutdown_at.get() && now >= floor.get(),
                "wall clock rolled backwards after clean shutdown; manual recovery required"
            );
            commit_observed(adapter, transaction, "clock_session_clean_resume")?;
            // Consume the clean-shutdown marker before returning so any later
            // crash still fails closed into manual signed recovery.
            adapter.file.remove_private_sidecar(CLEAN_SHUTDOWN_SUFFIX)?;
            adapter.file.validate_current()?;
            return Ok(existing_session);
        }
        let rows = transaction.execute(
            "UPDATE authority_clock SET session = ?1 WHERE singleton = 1",
            [new_session],
        )?;
        ensure!(rows == 1, "clock session row disappeared");
        commit_observed(adapter, transaction, "clock_session")
            .context("claiming unresolved clock session; outcome may be indeterminate")?;
        adapter.file.validate_current()?;
        Ok(new_session.to_string())
    })
}

/// Checkpoints the WAL file and writes a single-use `.clean-shutdown` marker
/// bound to `session`, current head, floor, ceiling, and shutdown timestamp.
pub(super) fn mark_clean_shutdown(adapter: &AuthorityJournal, session: &str) -> Result<()> {
    let marker = with_connection(adapter, |connection| {
        let transaction = connection.transaction()?;
        let state = load_transaction(&transaction, adapter)?;
        ensure!(
            read_clock_session(&transaction)?.as_deref() == Some(session),
            "clock session differs during clean shutdown"
        );
        let floor = read_clock_floor(&transaction)?;
        let version: i32 =
            transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
        let ceiling = if version == 3 {
            Some(recovery::read_ceiling(&transaction)?)
        } else {
            None
        };
        let shutdown_at = LeaseInteger::new(i64::try_from(
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        )?)?;
        ensure!(
            shutdown_at >= floor,
            "wall clock rolled backwards during clean shutdown"
        );
        let marker = CleanShutdownMarker {
            version: 1,
            session: session.to_string(),
            expected_floor: floor,
            expected_ceiling: ceiling,
            expected_head: state.head()?,
            shutdown_at,
        };
        commit_observed(adapter, transaction, "clean_shutdown_read")?;
        let _ = connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        Ok(marker)
    })?;
    let bytes = wire_recovery::encode(&marker)?;
    adapter
        .file
        .write_private_sidecar(CLEAN_SHUTDOWN_SUFFIX, &bytes)?;
    Ok(())
}

fn read_clock_session(transaction: &rusqlite::Transaction<'_>) -> Result<Option<String>> {
    let session = transaction.query_row(
        "SELECT length(session), session FROM authority_clock WHERE singleton = 1",
        [],
        |row| {
            let length: Option<i64> = row.get(0)?;
            match length {
                None => Ok(None),
                Some(64) => row.get::<_, String>(1).map(Some),
                _ => Err(rusqlite::Error::InvalidQuery),
            }
        },
    )?;
    if let Some(session) = &session {
        ensure!(
            session.len() == 64
                && session
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "clock session identity is corrupt"
        );
    }
    Ok(session)
}

pub(super) fn observe_clock(
    adapter: &AuthorityJournal,
    session: &str,
    clock: LeaseClock,
) -> Result<LeaseClock> {
    with_connection(adapter, |connection| {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = load_transaction(&transaction, adapter)?;
        ensure!(
            read_clock_session(&transaction)?.as_deref() == Some(session),
            "clock session differs"
        );
        ensure!(
            clock.uncertainty >= 0
                && clock.uncertainty
                    <= current
                        .journal
                        .policy
                        .timing_profile
                        .maximum_clock_uncertainty
                        .get(),
            "unqualified clock uncertainty"
        );
        ensure!(
            clock.observed_at >= clock.uncertainty
                && clock.observed_at >= read_clock_floor(&transaction)?.get(),
            "clock rolled backwards or has an indeterminate bound"
        );
        clock
            .observed_at
            .checked_add(clock.uncertainty)
            .context("clock uncertainty overflow")?;
        retain_clock_floor(&transaction, LeaseInteger::new(clock.observed_at)?)?;
        recovery::retain_observation_ceiling(&transaction, clock)?;
        commit_observed(adapter, transaction, "clock_observation")
            .context("retaining clock observation; outcome may be indeterminate")?;
        adapter.file.validate_current()?;
        Ok(clock)
    })
}

fn schema(recoverable: bool) -> Vec<(&'static str, &'static str, &'static str)> {
    if !recoverable {
        return SCHEMA.to_vec();
    }
    SCHEMA
        .iter()
        .copied()
        .filter(|(_, name, _)| !matches!(*name, "authority_clock" | "clock_session_no_change"))
        .chain(recovery::SCHEMA.iter().copied())
        .collect()
}

fn read_clock_floor(transaction: &rusqlite::Transaction<'_>) -> Result<LeaseInteger> {
    let (length, floor): (i64, String) = transaction.query_row(
        "SELECT length(floor), floor FROM authority_clock WHERE singleton = 1",
        [],
        |row| {
            let length: i64 = row.get(0)?;
            if !(1..=19).contains(&length) {
                return Err(rusqlite::Error::InvalidQuery);
            }
            Ok((length, row.get(1)?))
        },
    )?;
    ensure!(
        length as usize == floor.len(),
        "noncanonical clock floor encoding"
    );
    let value: i64 = floor.parse()?;
    ensure!(
        value.to_string() == floor,
        "noncanonical clock floor encoding"
    );
    LeaseInteger::new(value)
}

fn retain_clock_floor(
    transaction: &rusqlite::Transaction<'_>,
    observed: LeaseInteger,
) -> Result<()> {
    let retained = read_clock_floor(transaction)?;
    if observed > retained {
        let rows = transaction.execute(
            "UPDATE authority_clock SET floor = ?1 WHERE singleton = 1",
            [observed.get().to_string()],
        )?;
        ensure!(rows == 1, "clock floor disappeared");
    }
    Ok(())
}

fn bounded_blob(
    transaction: &rusqlite::Transaction<'_>,
    query: &str,
    parameters: impl rusqlite::Params,
    limit: usize,
) -> Result<Vec<u8>> {
    Ok(transaction.query_row(query, parameters, |row| {
        let length: i64 = row.get(0)?;
        if length < 0 || length as u64 > limit as u64 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        row.get(1)
    })?)
}

fn encode(value: &impl Serialize, limit: usize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value)?;
    ensure!(
        bytes.len() <= limit,
        "issuer journal record exceeds size bound"
    );
    Ok(bytes)
}

fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8], limit: usize) -> Result<T> {
    ensure!(
        bytes.len() <= limit,
        "issuer journal record exceeds size bound"
    );
    let value: T = serde_json::from_slice(bytes)?;
    ensure!(
        serde_json::to_vec(&value)? == bytes,
        "issuer journal record is not canonical closed JSON"
    );
    Ok(value)
}

// Observe the real acknowledgment; an error still has an indeterminate write
// outcome. The recorder cannot change the returned SQLite result.
fn commit_observed(
    adapter: &AuthorityJournal,
    transaction: rusqlite::Transaction<'_>,
    kind: &'static str,
) -> rusqlite::Result<()> {
    let Some(observer) = &adapter.observation else {
        return transaction.commit();
    };
    let started = std::time::Instant::now();
    let result = transaction.commit();
    observer.record(
        "transaction_commit",
        serde_json::json!({
            "kind": kind,
            "wallNs": crate::authority_server::observation::elapsed_ns(started),
            "outcome": if result.is_ok() { "acknowledged" } else { "indeterminate_error" },
        }),
    );
    result
}
