//! Atomic file publication, directory synchronization, and bounded reads.

mod read_sync;
mod staged;
mod write;

pub use read_sync::{
    open_regular_nofollow, open_regular_nofollow_at, read_bounded, sync_directory, sync_parent,
};
pub use staged::StagedFile;
pub use write::{
    atomic_symlink, atomic_symlink_at, publish_dir_noreplace, publish_dir_noreplace_at,
    write_atomic, write_atomic_at, write_new, write_new_at,
};

use std::io;

use thiserror::Error;

use write::{
    apply_ownership_and_mode, create_unique_temp, open_directory, rename_entry,
    split_parent_and_name,
};

/// Errors returned by [`crate`] filesystem helpers.
#[derive(Debug, Error)]
pub enum FsError {
    /// Target path had no parent directory component.
    #[error("path has no parent directory: {path}")]
    NoParent {
        /// Path that lacked a parent directory.
        path: String,
    },

    /// Target path had no final file name component.
    #[error("path has no file name: {path}")]
    MissingFileName {
        /// Path that lacked a file name.
        path: String,
    },

    /// Unique temporary file creation exhausted its retry budget.
    #[error("exhausted temporary file names while staging atomic write")]
    TempNameExhausted,

    /// Opened target was not a regular file.
    #[error("expected a regular file")]
    NotRegularFile,

    /// Opened regular file had more than one hard link.
    #[error("regular file must have exactly one hard link, found {links}")]
    MultipleHardLinks {
        /// Observed hard-link count.
        links: u64,
    },

    /// Streamed read exceeded the caller's byte limit.
    #[error("input exceeds the {max_bytes} byte limit")]
    ExceedsLimit {
        /// Configured maximum accepted byte length.
        max_bytes: usize,
    },

    /// File metadata or directory entry changed while reading.
    #[error("file changed during read: {path}")]
    ChangedDuringRead {
        /// Display path or entry name of the mutated file.
        path: String,
    },

    /// File or directory failed ownership, mode, or path-custody verification.
    #[error("unsafe custody for {path}: {reason}")]
    UnsafeCustody {
        /// Display path or descriptor label that failed custody validation.
        path: String,
        /// Human-readable explanation of the violated custody invariant.
        reason: String,
    },

    /// Regular file contents were not valid UTF-8.
    #[error("file is not valid UTF-8: {path}: {source}")]
    InvalidUtf8 {
        /// Display path of the file whose contents failed UTF-8 decoding.
        path: String,
        /// Underlying UTF-8 decoding error.
        #[source]
        source: std::string::FromUtf8Error,
    },

    /// Encountered a symlink or non-regular filesystem object rejected by policy.
    #[error("unsupported {kind} entry at {path}")]
    UnsupportedEntry {
        /// Display path of the rejected entry.
        path: String,
        /// Human-readable description of the rejected object kind.
        kind: &'static str,
    },

    /// Recursive tree traversal or copy exceeded a configured resource bound.
    #[error("tree operation exceeded {limit} limit ({max})")]
    TreeLimitExceeded {
        /// Name of the exceeded limit (for example `max_depth`, `max_files`, `max_bytes`).
        limit: &'static str,
        /// Configured ceiling that was exceeded.
        max: u64,
    },

    /// Caller supplied a malformed relative path (empty, absolute, traversal, or duplicate).
    #[error("invalid relative path: {path}")]
    InvalidRelativePath {
        /// Offending relative path string.
        path: String,
    },

    /// Underlying operating-system I/O error.
    #[error("{operation}: {source}")]
    Io {
        /// Short description of the failed filesystem operation.
        operation: &'static str,
        /// Underlying OS error.
        #[source]
        source: io::Error,
    },
}

impl FsError {
    /// Returns `true` when this error wraps an OS `NotFound` (`ENOENT`) error.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::Io { source, .. } if source.kind() == io::ErrorKind::NotFound)
    }

    /// Returns `true` when this error wraps an OS `AlreadyExists` (`EEXIST`) error.
    #[must_use]
    pub fn is_already_exists(&self) -> bool {
        matches!(self, Self::Io { source, .. } if source.kind() == io::ErrorKind::AlreadyExists)
    }

    /// Returns `true` when this error indicates the input exceeded a byte limit.
    #[must_use]
    pub const fn is_exceeds_limit(&self) -> bool {
        matches!(self, Self::ExceedsLimit { .. })
    }
}

/// Controls whether an atomic write flushes file and parent-directory metadata.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Durability {
    /// Syncs the staged file before rename and syncs the parent directory after.
    #[default]
    Full,
    /// Skips `fsync` calls (for scratch or non-durable writes).
    None,
}

/// Controls how [`write_atomic`] behaves when the destination already exists.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OverwritePolicy {
    /// Atomically replaces any existing file at the destination path.
    #[default]
    Replace,
    /// Fails with `EEXIST` (`ErrorKind::AlreadyExists`) without replacing an
    /// existing destination (`RENAME_NOREPLACE`).
    FailIfExists,
}

/// Optional POSIX UID/GID ownership applied to a staged file before `fchmod`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Ownership {
    /// Target numeric user ID, or `None` to leave unchanged.
    pub uid: Option<u32>,
    /// Target numeric group ID, or `None` to leave unchanged.
    pub gid: Option<u32>,
}

/// Configuration for [`write_atomic`], [`write_atomic_at`], and [`StagedFile`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AtomicWriteOptions {
    /// File mode bits applied via `fchmod` before publication (default `0o600`).
    pub mode: u32,
    /// Sync policy for staged data and parent directory (default [`Durability::Full`]).
    pub durability: Durability,
    /// Replacement behavior if destination exists (default [`OverwritePolicy::Replace`]).
    pub overwrite: OverwritePolicy,
    /// Optional ownership applied via `fchown` before `fchmod` (default `None`).
    pub ownership: Option<Ownership>,
    /// Create missing parent directories before staging (default `false`).
    ///
    /// Applies to path-based helpers ([`write_atomic`] and [`StagedFile::new`]);
    /// ignored by descriptor-relative [`write_atomic_at`].
    pub create_parents: bool,
}

impl Default for AtomicWriteOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicWriteOptions {
    /// Creates default atomic write options (`0o600`, full durability, replace,
    /// without creating parent directories).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            mode: 0o600,
            durability: Durability::Full,
            overwrite: OverwritePolicy::Replace,
            ownership: None,
            create_parents: false,
        }
    }

    /// Sets the target POSIX permission bits (e.g. `0o644` or `0o2640`).
    #[must_use]
    pub const fn mode(mut self, mode: u32) -> Self {
        self.mode = mode;
        self
    }

    /// Sets the [`Durability`] mode.
    #[must_use]
    pub const fn durability(mut self, durability: Durability) -> Self {
        self.durability = durability;
        self
    }

    /// Sets the [`OverwritePolicy`].
    #[must_use]
    pub const fn overwrite(mut self, overwrite: OverwritePolicy) -> Self {
        self.overwrite = overwrite;
        self
    }

    /// Sets optional [`Ownership`] applied before `fchmod`.
    #[must_use]
    pub const fn ownership(mut self, uid: Option<u32>, gid: Option<u32>) -> Self {
        self.ownership = Some(Ownership { uid, gid });
        self
    }

    /// Controls whether missing parent directories are created before staging.
    #[must_use]
    pub const fn create_parents(mut self, create: bool) -> Self {
        self.create_parents = create;
        self
    }
}

pub(crate) fn io_err(operation: &'static str, error: rustix::io::Errno) -> FsError {
    FsError::Io {
        operation,
        source: io::Error::from(error),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
