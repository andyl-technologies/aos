//! Host-side atomic filesystem, bounded reading, private custody, and SQLite
//! hardening primitives.
//!
//! This crate centralizes durable host I/O invariants shared across AOS tools:
//!
//! - [`write_atomic`] and [`write_atomic_at`] publish complete files through a
//!   same-directory `O_CREAT | O_EXCL | O_NOFOLLOW` temporary file, applying
//!   optional ownership before permissions (`fchown` before `fchmod`), syncing
//!   file data, publishing via `renameat` or `renameat_with(NOREPLACE)`, and
//!   syncing the parent directory while cleaning up on any failure.
//! - [`sync_directory`] and [`sync_parent`] flush directory metadata durably.
//! - [`read`] ([`open_regular`], [`open_regular_at`], [`read_regular`],
//!   [`read_regular_at`], [`read_regular_optional`],
//!   [`read_regular_to_string`]) opens regular files with `O_NONBLOCK` so
//!   FIFOs fail closed immediately, caps memory consumption against TOCTOU
//!   growth, and optionally enforces no-follow, single-link, private-mode, and
//!   unchanged-during-read checks.
//! - [`private`] ([`CustodyPolicy`], [`open_private_dir`],
//!   [`open_private_parent`], [`verify_private_regular`]) walks directories
//!   component-by-component with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`,
//!   verifying ancestor and leaf custody.
//! - [`read_bounded`] caps memory consumption against TOCTOU file growth on
//!   arbitrary [`std::io::Read`] streams.
//! - [`open_regular_nofollow`] and [`open_regular_nofollow_at`] open regular
//!   files without following symlinks, optionally requiring a single hard link.
//! - [`FileLock`] provides RAII `flock(2)` advisory locking with explicit
//!   unlock on drop.
//! - [`sqlite`] (behind the `sqlite` feature) opens and hardens SQLite
//!   connections with named operational profiles enforcing `busy_timeout`,
//!   `foreign_keys = ON`, and `trusted_schema = OFF`.

#![forbid(unsafe_code)]

mod atomic;
mod lock;
pub mod private;
pub mod read;
#[cfg(feature = "sqlite")]
pub mod sqlite;

pub use atomic::{
    AtomicWriteOptions, Durability, FsError, Ownership, OverwritePolicy, open_regular_nofollow,
    open_regular_nofollow_at, read_bounded, sync_directory, sync_parent, write_atomic,
    write_atomic_at,
};
pub use lock::FileLock;
pub use private::{
    CustodyPolicy, open_private_dir, open_private_parent, verify_private_regular,
};
pub use read::{
    OpenRegularOptions, RegularReadOptions, open_regular, open_regular_at, read_regular,
    read_regular_at, read_regular_optional, read_regular_to_string,
};
