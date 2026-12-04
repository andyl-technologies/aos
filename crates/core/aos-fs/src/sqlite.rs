//! Hardened SQLite connection profiles shared across host-side AOS services.
//!
//! Every profile applies `busy_timeout`, `PRAGMA foreign_keys = ON`, and
//! `PRAGMA trusted_schema = OFF` so connections fail safely under contention
//! and refuse untrusted schema evaluation.

use std::path::Path;
use std::time::Duration;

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
}

/// Named SQLite operational and hardening profiles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SqliteProfile {
    /// Opens an existing database read-only without mutating `journal_mode`.
    ReadOnly {
        /// Maximum time SQLite waits when a writer holds a lock.
        busy_timeout: Duration,
    },
    /// Opens or creates a writable WAL database with durable synchronization.
    DurableWal {
        /// Maximum time SQLite waits when another connection holds a lock.
        busy_timeout: Duration,
    },
    /// Opens or creates a writable WAL database with bounded auto-checkpointing.
    StrictLocalCheckpoint {
        /// Maximum time SQLite waits when another connection holds a lock.
        busy_timeout: Duration,
        /// Maximum WAL page count before automatic checkpointing triggers.
        max_pages: u32,
    },
}

impl SqliteProfile {
    /// Returns the configured lock-contention wait budget.
    #[must_use]
    pub const fn busy_timeout(self) -> Duration {
        match self {
            Self::ReadOnly { busy_timeout }
            | Self::DurableWal { busy_timeout }
            | Self::StrictLocalCheckpoint { busy_timeout, .. } => busy_timeout,
        }
    }
}

/// Opens the SQLite database at `path` and applies `profile`.
///
/// # Errors
///
/// Returns [`SqliteError::Sql`] when opening the database or applying any
/// profile pragma fails.
pub fn open(path: &Path, profile: SqliteProfile) -> Result<Connection, SqliteError> {
    let conn = match profile {
        SqliteProfile::ReadOnly { .. } => Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|source| SqliteError::Sql {
            operation: "opening read-only SQLite database",
            source,
        })?,
        SqliteProfile::DurableWal { .. } | SqliteProfile::StrictLocalCheckpoint { .. } => {
            Connection::open(path).map_err(|source| SqliteError::Sql {
                operation: "opening writable SQLite database",
                source,
            })?
        }
    };

    configure(&conn, profile)?;
    Ok(conn)
}

/// Applies `profile` pragmas to an already-open SQLite [`Connection`].
///
/// # Errors
///
/// Returns [`SqliteError::Sql`] if setting `busy_timeout` or any hardening
/// pragma fails.
pub fn configure(conn: &Connection, profile: SqliteProfile) -> Result<(), SqliteError> {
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
            conn.pragma_update(None, "journal_mode", "WAL")
                .map_err(|source| SqliteError::Sql {
                    operation: "enabling SQLite WAL journal_mode",
                    source,
                })?;
            conn.pragma_update(None, "synchronous", "FULL")
                .map_err(|source| SqliteError::Sql {
                    operation: "setting SQLite synchronous=FULL",
                    source,
                })?;
        }
        SqliteProfile::StrictLocalCheckpoint { max_pages, .. } => {
            conn.pragma_update(None, "journal_mode", "WAL")
                .map_err(|source| SqliteError::Sql {
                    operation: "enabling SQLite WAL journal_mode",
                    source,
                })?;
            conn.pragma_update(None, "synchronous", "FULL")
                .map_err(|source| SqliteError::Sql {
                    operation: "setting SQLite synchronous=FULL",
                    source,
                })?;
            conn.pragma_update(None, "wal_autocheckpoint", max_pages)
                .map_err(|source| SqliteError::Sql {
                    operation: "setting SQLite wal_autocheckpoint",
                    source,
                })?;
        }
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
}
