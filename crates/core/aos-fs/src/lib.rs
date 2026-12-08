//! Host-side atomic filesystem, bounded reading, and SQLite hardening primitives.
//!
//! This crate centralizes durable host I/O invariants shared across AOS tools:
//!
//! - [`write_atomic`] and [`write_atomic_at`] publish complete files through a
//!   same-directory `O_CREAT | O_EXCL | O_NOFOLLOW` temporary file, applying
//!   optional ownership before permissions (`fchown` before `fchmod`), syncing
//!   file data, publishing via `renameat` or `renameat_with(NOREPLACE)`, and
//!   syncing the parent directory while cleaning up on any failure.
//! - [`sync_directory`] and [`sync_parent`] flush directory metadata durably.
//! - [`read_bounded`] caps memory consumption against TOCTOU file growth.
//! - [`open_regular_nofollow_at`] opens regular files relative to a directory
//!   descriptor without following symlinks, optionally requiring a single hard
//!   link.
//! - [`FileLock`] provides RAII `flock(2)` advisory locking with explicit
//!   unlock on drop.
//! - [`sqlite`] (behind the `sqlite` feature) opens and hardens SQLite
//!   connections with named operational profiles enforcing `busy_timeout`,
//!   `foreign_keys = ON`, and `trusted_schema = OFF`.

#![forbid(unsafe_code)]

mod atomic;
mod lock;
#[cfg(feature = "sqlite")]
pub mod sqlite;

pub use atomic::{
    AtomicWriteOptions, Durability, FsError, Ownership, OverwritePolicy, open_regular_nofollow,
    open_regular_nofollow_at, read_bounded, sync_directory, sync_parent, write_atomic,
    write_atomic_at,
};
pub use lock::FileLock;
