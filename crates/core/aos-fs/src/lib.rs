//! Host-side atomic filesystem, bounded reading, private custody, recursive
//! directory-tree, advisory locking, and SQLite hardening primitives.
//!
//! This crate centralizes durable host I/O invariants shared across AOS tools:
//!
//! - [`write_atomic`], [`write_atomic_at`], [`write_new`], [`write_new_at`],
//!   and [`StagedFile`] publish complete files through a same-directory
//!   `O_CREAT | O_EXCL | O_NOFOLLOW` temporary file, applying optional
//!   ownership before permissions (`fchown` before `fchmod`), syncing file
//!   data, publishing via `renameat` or `renameat_with(NOREPLACE)`, and
//!   syncing the parent directory while cleaning up on any failure.
//! - [`atomic_symlink`], [`atomic_symlink_at`], [`publish_dir_noreplace`], and
//!   [`publish_dir_noreplace_at`] publish symlinks and staged directories
//!   atomically with optional parent-directory `fsync`.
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
//! - [`FileLock`] and [`LockMode`] provide RAII `flock(2)` advisory locking
//!   with explicit unlock on drop, bounded timeout polling, and private
//!   `0o600` lock-file custody verification.
//! - [`tree`] provides post-order DFS directory-tree syncing, bounded
//!   symlink-aware recursive copying, sorted file walking, and atomic
//!   directory-tree publication.
//! - `sqlite` (behind the `sqlite` feature) opens and hardens SQLite
//!   connections with `SQLITE_OPEN_NOFOLLOW`, `SQLITE_DBCONFIG_DEFENSIVE`,
//!   named operational profiles enforcing `busy_timeout`, `foreign_keys = ON`,
//!   and `trusted_schema = OFF`, and pragma readback verification.

#![forbid(unsafe_code)]

mod atomic;
mod lock;
pub mod private;
pub mod read;
#[cfg(feature = "sqlite")]
pub mod sqlite;
pub mod tree;

pub use atomic::{
    AtomicWriteOptions, Durability, FsError, OverwritePolicy, Ownership, StagedFile,
    atomic_symlink, atomic_symlink_at, open_regular_nofollow, open_regular_nofollow_at,
    publish_dir_noreplace, publish_dir_noreplace_at, read_bounded, sync_directory, sync_parent,
    write_atomic, write_atomic_at, write_new, write_new_at,
};
pub use lock::{FileLock, LockMode};
pub use private::{
    CustodyPolicy, is_root_ancestor_trusted, open_private_dir, open_private_parent,
    verify_private_regular,
};
pub use read::{
    OpenRegularOptions, RegularReadOptions, open_regular, open_regular_at, read_regular,
    read_regular_at, read_regular_optional, read_regular_to_string,
};

/// Converts a POSIX permission mode (`u32`) to the platform's [`rustix::fs::Mode`].
///
/// Linux defines `mode_t` as `u32` whereas Darwin defines it as `u16`; masking
/// to the 12 POSIX permission/special bits (`0o7777`) keeps conversion lossless
/// on both platforms.
#[allow(clippy::cast_possible_truncation)]
pub(crate) fn mode_from_u32(mode: u32) -> rustix::fs::Mode {
    rustix::fs::Mode::from_raw_mode((mode & 0o7777) as rustix::fs::RawMode)
}
