//! Hardened SQLite connection profiles shared across host-side AOS services.
//!
//! Every profile opens database paths with `SQLITE_OPEN_NOFOLLOW`, enables
//! `SQLITE_DBCONFIG_DEFENSIVE`, and applies `busy_timeout`,
//! `PRAGMA foreign_keys = ON`, and `PRAGMA trusted_schema = OFF` so
//! connections fail safely under contention and refuse untrusted schema
//! evaluation.

use std::path::Path;
use std::time::Duration;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags};
use thiserror::Error;

/// Errors returned when opening or hardening a SQLite database.
#[derive(Debug, Error)]
pub enum SqliteError {
    /// Underlying SQLite error.
    #[error("{operation}: {source}")]
    Sql {
        /// Short description of the failed SQLite operation.
        operation: &'static str,
        /// Underlying `rusqlite` error.
        #[source]
        source: rusqlite::Error,
    },

    /// SQLite refused or silently altered a required hardening pragma.
    #[error("SQLite pragma {pragma} read back as {actual:?}, expected {expected}")]
    PragmaMismatch {
        /// Name of the pragma that failed readback verification.
        pragma: &'static str,
        /// Expected canonical value.
        expected: &'static str,
        /// Actual value reported by SQLite.
        actual: String,
    },
}

/// Named SQLite operational and hardening profiles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SqliteProfile {
    /// Opens an existing database read-only without mutating `journal_mode`.
    ReadOnly {
        /// Maximum time SQLite waits when a writer holds a lock.
        busy_timeout: Duration,
    },
    /// Opens or creates a writable WAL database with durable synchronization
    /// (`journal_mode = WAL`, `synchronous = FULL`, `temp_store = MEMORY`,
    /// `mmap_size = 0`) and readback verification.
    DurableWal {
        /// Maximum time SQLite waits when another connection holds a lock.
        busy_timeout: Duration,
    },
    /// Opens or creates a writable WAL database with bounded auto-checkpointing
    /// and readback verification.
    StrictLocalCheckpoint {
        /// Maximum time SQLite waits when another connection holds a lock.
        busy_timeout: Duration,
        /// Maximum WAL page count before automatic checkpointing triggers.
        max_pages: u32,
    },
    /// Opens or creates a writable single-file database using rollback journal
    /// mode (`journal_mode = DELETE`, `synchronous = EXTRA`,
    /// `trusted_schema = OFF`, `foreign_keys = ON`, `temp_store = MEMORY`,
    /// `mmap_size = 0`) with readback verification.
    StrictDeleteJournal {
        /// Maximum time SQLite waits when another connection holds a lock.
        busy_timeout: Duration,
    },
}

impl SqliteProfile {
    /// Default [`SqliteProfile::StrictDeleteJournal`] with a 5-second busy timeout.
    #[must_use]
    pub const fn strict_delete_journal() -> Self {
        Self::StrictDeleteJournal {
            busy_timeout: Duration::from_secs(5),
        }
    }

    /// Returns the configured lock-contention wait budget.
    #[must_use]
    pub const fn busy_timeout(self) -> Duration {
        match self {
            Self::ReadOnly { busy_timeout }
            | Self::DurableWal { busy_timeout }
            | Self::StrictLocalCheckpoint { busy_timeout, .. }
            | Self::StrictDeleteJournal { busy_timeout } => busy_timeout,
        }
    }
}

/// Opens a writable SQLite database at `path` with `SQLITE_OPEN_NOFOLLOW` and
/// `SQLITE_DBCONFIG_DEFENSIVE = true` without mutating any pragmas yet.
///
/// Use this when the caller must inspect schema identity (for example
/// `application_id`, `user_version`, or `sqlite_schema`) or set creation-only
/// pragmas such as `PRAGMA page_size = 4096` before calling [`configure`].
///
/// # Errors
///
/// Returns [`SqliteError::Sql`] if opening the database or enabling defensive
/// mode fails.
pub fn open_unconfigured(path: &Path, create: bool) -> Result<Connection, SqliteError> {
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    if create {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }

    let conn = Connection::open_with_flags(path, flags).map_err(|source| SqliteError::Sql {
        operation: "opening writable SQLite database",
        source,
    })?;
    enable_defensive(&conn)?;
    Ok(conn)
}

/// Opens the SQLite database at `path` with `SQLITE_OPEN_NOFOLLOW` and applies
/// `profile`.
///
/// # Errors
///
/// Returns [`SqliteError::Sql`] when opening the database or applying any
/// profile pragma fails, or [`SqliteError::PragmaMismatch`] if readback
/// verification rejects an effective pragma value.
pub fn open(path: &Path, profile: SqliteProfile) -> Result<Connection, SqliteError> {
    let conn = match profile {
        SqliteProfile::ReadOnly { .. } => Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|source| SqliteError::Sql {
            operation: "opening read-only SQLite database",
            source,
        })?,
        SqliteProfile::DurableWal { .. }
        | SqliteProfile::StrictLocalCheckpoint { .. }
        | SqliteProfile::StrictDeleteJournal { .. } => open_unconfigured(path, true)?,
    };

    configure(&conn, profile)?;
    Ok(conn)
}

/// Applies `profile` pragmas and `SQLITE_DBCONFIG_DEFENSIVE = true` to an
/// already-open SQLite [`Connection`].
///
/// # Errors
///
/// Returns [`SqliteError::Sql`] if setting `busy_timeout`, enabling defensive
/// mode, or applying any hardening pragma fails, or
/// [`SqliteError::PragmaMismatch`] if `journal_mode` or `synchronous` readback
/// does not match the profile.
pub fn configure(conn: &Connection, profile: SqliteProfile) -> Result<(), SqliteError> {
    enable_defensive(conn)?;
    conn.busy_timeout(profile.busy_timeout())
        .map_err(|source| SqliteError::Sql {
            operation: "setting SQLite busy_timeout",
            source,
        })?;
    conn.pragma_update(None, "foreign_keys", "ON")
        .map_err(|source| SqliteError::Sql {
            operation: "enabling SQLite foreign_keys",
            source,
        })?;
    conn.pragma_update(None, "trusted_schema", "OFF")
        .map_err(|source| SqliteError::Sql {
            operation: "disabling SQLite trusted_schema",
            source,
        })?;

    match profile {
        SqliteProfile::ReadOnly { .. } => {}
        SqliteProfile::DurableWal { .. } => {
            configure_wal_and_full_sync(conn)?;
            configure_memory_temp_and_no_mmap(conn)?;
        }
        SqliteProfile::StrictLocalCheckpoint { max_pages, .. } => {
            configure_wal_and_full_sync(conn)?;
            conn.pragma_update(None, "wal_autocheckpoint", max_pages)
                .map_err(|source| SqliteError::Sql {
                    operation: "setting SQLite wal_autocheckpoint",
                    source,
                })?;
        }
        SqliteProfile::StrictDeleteJournal { .. } => {
            ensure_journal_mode(conn, "DELETE", "delete")?;
            ensure_synchronous(conn, "EXTRA", 3, "EXTRA (3)")?;
            configure_memory_temp_and_no_mmap(conn)?;
        }
    }

    Ok(())
}

fn enable_defensive(conn: &Connection) -> Result<(), SqliteError> {
    let enabled = conn
        .set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(|source| SqliteError::Sql {
            operation: "enabling SQLITE_DBCONFIG_DEFENSIVE",
            source,
        })?;
    if !enabled {
        return Err(SqliteError::PragmaMismatch {
            pragma: "SQLITE_DBCONFIG_DEFENSIVE",
            expected: "true",
            actual: "false".to_owned(),
        });
    }
    Ok(())
}

fn configure_wal_and_full_sync(conn: &Connection) -> Result<(), SqliteError> {
    ensure_journal_mode(conn, "WAL", "wal")?;
    ensure_synchronous(conn, "FULL", 2, "FULL (2)")
}

fn configure_memory_temp_and_no_mmap(conn: &Connection) -> Result<(), SqliteError> {
    conn.pragma_update(None, "temp_store", "MEMORY")
        .map_err(|source| SqliteError::Sql {
            operation: "setting SQLite temp_store=MEMORY",
            source,
        })?;
    conn.pragma_update(None, "mmap_size", 0_i64)
        .map_err(|source| SqliteError::Sql {
            operation: "disabling SQLite mmap_size",
            source,
        })
}

fn ensure_journal_mode(
    conn: &Connection,
    requested: &'static str,
    expected_lower: &'static str,
) -> Result<(), SqliteError> {
    let current: String = conn
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .map_err(|source| SqliteError::Sql {
            operation: "reading SQLite journal_mode",
            source,
        })?;
    let effective = if current.eq_ignore_ascii_case(expected_lower) {
        current
    } else {
        conn.pragma_update_and_check(None, "journal_mode", requested, |row| row.get(0))
            .map_err(|source| SqliteError::Sql {
                operation: "updating SQLite journal_mode",
                source,
            })?
    };

    if !effective.eq_ignore_ascii_case(expected_lower) {
        return Err(SqliteError::PragmaMismatch {
            pragma: "journal_mode",
            expected: expected_lower,
            actual: effective,
        });
    }
    Ok(())
}

fn ensure_synchronous(
    conn: &Connection,
    requested: &'static str,
    expected_level: i64,
    expected_label: &'static str,
) -> Result<(), SqliteError> {
    conn.pragma_update(None, "synchronous", requested)
        .map_err(|source| SqliteError::Sql {
            operation: "setting SQLite synchronous mode",
            source,
        })?;
    let actual: i64 = conn
        .pragma_query_value(None, "synchronous", |row| row.get(0))
        .map_err(|source| SqliteError::Sql {
            operation: "verifying SQLite synchronous mode",
            source,
        })?;
    if actual != expected_level {
        return Err(SqliteError::PragmaMismatch {
            pragma: "synchronous",
            expected: expected_label,
            actual: actual.to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn durable_wal_and_readonly_apply_hardening_pragmas() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("test.sqlite");

        let writer = open(
            &db,
            SqliteProfile::DurableWal {
                busy_timeout: Duration::from_secs(5),
            },
        )
        .unwrap();

        let fk: i64 = writer
            .pragma_query_value(None, "foreign_keys", |row| row.get(0))
            .unwrap();
        let trusted: i64 = writer
            .pragma_query_value(None, "trusted_schema", |row| row.get(0))
            .unwrap();
        let mode: String = writer
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .unwrap();
        assert_eq!(fk, 1);
        assert_eq!(trusted, 0);
        assert_eq!(mode.to_ascii_lowercase(), "wal");
        drop(writer);

        let reader = open(
            &db,
            SqliteProfile::ReadOnly {
                busy_timeout: Duration::from_secs(2),
            },
        )
        .unwrap();
        let reader_fk: i64 = reader
            .pragma_query_value(None, "foreign_keys", |row| row.get(0))
            .unwrap();
        assert_eq!(reader_fk, 1);
    }

    #[test]
    fn strict_local_checkpoint_configures_autocheckpoint() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("strict.sqlite");

        let conn = open(
            &db,
            SqliteProfile::StrictLocalCheckpoint {
                busy_timeout: Duration::from_secs(3),
                max_pages: 128,
            },
        )
        .unwrap();
        let pages: u32 = conn
            .pragma_query_value(None, "wal_autocheckpoint", |row| row.get(0))
            .unwrap();
        assert_eq!(pages, 128);
    }

    #[test]
    fn strict_delete_journal_verifies_pragmas_and_defensive_mode() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("delete.sqlite");

        let conn = open(&db, SqliteProfile::strict_delete_journal()).unwrap();

        let mode: String = conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .unwrap();
        let sync: i64 = conn
            .pragma_query_value(None, "synchronous", |row| row.get(0))
            .unwrap();
        let fk: i64 = conn
            .pragma_query_value(None, "foreign_keys", |row| row.get(0))
            .unwrap();
        let trusted: i64 = conn
            .pragma_query_value(None, "trusted_schema", |row| row.get(0))
            .unwrap();
        let temp_store: i64 = conn
            .pragma_query_value(None, "temp_store", |row| row.get(0))
            .unwrap();
        let mmap_size: i64 = conn
            .pragma_query_value(None, "mmap_size", |row| row.get(0))
            .unwrap();

        assert_eq!(mode.to_ascii_lowercase(), "delete");
        assert_eq!(sync, 3);
        assert_eq!(fk, 1);
        assert_eq!(trusted, 0);
        assert_eq!(temp_store, 2);
        assert_eq!(mmap_size, 0);
        assert!(conn.db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE).unwrap());
    }

    #[test]
    fn open_rejects_symlinks_via_nofollow() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let real = dir.path().join("real.sqlite");
        let link = dir.path().join("link.sqlite");
        drop(open(&real, SqliteProfile::strict_delete_journal()).unwrap());
        symlink(&real, &link).unwrap();

        assert!(open(&link, SqliteProfile::strict_delete_journal()).is_err());
        assert!(
            open(
                &link,
                SqliteProfile::ReadOnly {
                    busy_timeout: Duration::from_secs(1),
                },
            )
            .is_err()
        );
        assert!(open_unconfigured(&link, false).is_err());
    }

    #[test]
    fn open_unconfigured_allows_page_size_before_configure() {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("staged.sqlite");

        let conn = open_unconfigured(&db, true).unwrap();
        conn.pragma_update(None, "page_size", 4096_u32).unwrap();
        configure(&conn, SqliteProfile::strict_delete_journal()).unwrap();

        let page_size: u32 = conn
            .pragma_query_value(None, "page_size", |row| row.get(0))
            .unwrap();
        assert_eq!(page_size, 4096);
    }
}
