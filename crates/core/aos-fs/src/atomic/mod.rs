//! Atomic file publication, directory synchronization, and bounded reads.

mod staged;

pub use staged::StagedFile;

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{
    AtFlags, CWD, Mode, OFlags, RenameFlags, fchmod, fchown, fsync, openat, renameat,
    renameat_with, symlinkat, unlinkat,
};
use rustix::process::{Gid, Uid};
use thiserror::Error;

use crate::read::{OpenRegularOptions, open_regular_at};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
const MAX_TEMP_ATTEMPTS: usize = 1024;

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

/// Atomically writes `bytes` to `path` via a same-directory temporary file.
///
/// Unless [`AtomicWriteOptions::create_parents`] is `true`, the parent
/// directory must already exist. On failure, any temporary file created by
/// this call is unlinked before returning.
///
/// # Errors
///
/// Returns [`FsError`] if `path` lacks a parent or file name, the parent
/// directory cannot be created or opened, temporary creation fails,
/// writing/ownership/permissions/sync fails, or atomic publication fails
/// (including `AlreadyExists` under [`OverwritePolicy::FailIfExists`]).
pub fn write_atomic(path: &Path, bytes: &[u8], options: AtomicWriteOptions) -> Result<(), FsError> {
    let (parent, name) = split_parent_and_name(path)?;
    if options.create_parents {
        fs::create_dir_all(parent).map_err(|source| FsError::Io {
            operation: "creating parent directories",
            source,
        })?;
    }

    let parent_fd = open_directory(parent, "opening parent directory")?;
    write_atomic_at(&parent_fd, name, bytes, options)
}

/// Atomically creates a new file at `path` with exact POSIX `mode`, failing if
/// `path` already exists.
///
/// Stages `bytes` in a sibling `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW |
/// O_CLOEXEC` temporary file, applies `fchmod(mode)`, syncs file contents,
/// publishes atomically via `renameat_with(RENAME_NOREPLACE)`, and syncs the
/// parent directory. If `path` already exists or any write/sync step fails,
/// the temporary file is removed and no partial destination file is ever
/// exposed.
///
/// # Errors
///
/// Returns [`FsError`] if `path` lacks a parent or file name, the parent
/// directory does not exist or cannot be opened, staging/writing/syncing
/// fails, or `path` already exists (`FsError::is_already_exists()`).
pub fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), FsError> {
    write_atomic(
        path,
        bytes,
        AtomicWriteOptions::new()
            .mode(mode)
            .overwrite(OverwritePolicy::FailIfExists),
    )
}

/// Atomically creates a new file `name` inside `dir` with exact POSIX `mode`,
/// failing if `name` already exists.
///
/// Equivalent to [`write_new`] operating relative to an open directory file
/// descriptor.
///
/// # Errors
///
/// Returns [`FsError`] on staging, writing, syncing, or `AlreadyExists`
/// publication failures.
pub fn write_new_at(dir: &impl AsFd, name: &OsStr, bytes: &[u8], mode: u32) -> Result<(), FsError> {
    write_atomic_at(
        dir,
        name,
        bytes,
        AtomicWriteOptions::new()
            .mode(mode)
            .overwrite(OverwritePolicy::FailIfExists),
    )
}

/// Atomically writes `bytes` to `name` inside the open directory `dir`.
///
/// Stages the payload in a unique `O_CREAT | O_EXCL | O_NOFOLLOW` temporary
/// file in `dir`, applies ownership before permissions (so `fchown` cannot
/// clear setuid/setgid bits), optionally syncs the file, publishes it with
/// `renameat` or `renameat_with(NOREPLACE)`, and optionally syncs `dir`.
///
/// # Errors
///
/// Returns [`FsError`] if staging, writing, setting ownership/permissions,
/// syncing, or renaming fails. Any staged temporary file is removed on error.
pub fn write_atomic_at(
    dir: &impl AsFd,
    name: &OsStr,
    bytes: &[u8],
    options: AtomicWriteOptions,
) -> Result<(), FsError> {
    let (temp_name, mut file) = create_unique_temp(dir, name)?;

    let publish_result = (|| -> Result<(), FsError> {
        apply_ownership_and_mode(&file, options)?;

        file.write_all(bytes).map_err(|source| FsError::Io {
            operation: "writing temporary file",
            source,
        })?;

        if options.durability == Durability::Full {
            file.sync_all().map_err(|source| FsError::Io {
                operation: "syncing temporary file",
                source,
            })?;
        }

        drop(file);

        rename_entry(dir, &temp_name, dir, name, options.overwrite)?;

        if options.durability == Durability::Full {
            fsync(dir).map_err(|error| io_err("syncing parent directory", error))?;
        }

        Ok(())
    })();

    if publish_result.is_err() {
        let _ = unlinkat(dir, &temp_name, AtFlags::empty());
    }

    publish_result
}

/// Atomically creates or replaces a symlink at `link_path` pointing to `target`.
///
/// Creates a uniquely named temporary symlink in `link_path`'s parent directory,
/// renames it into place with `renameat` or `renameat_with(NOREPLACE)`, and
/// optionally syncs the parent directory. Any temporary symlink is unlinked on
/// failure.
///
/// # Errors
///
/// Returns [`FsError`] if `link_path` lacks a parent or file name, the parent
/// directory cannot be opened, temporary symlink creation exhausts retries or
/// fails, renaming fails (including `AlreadyExists` under
/// [`OverwritePolicy::FailIfExists`]), or directory sync fails.
pub fn atomic_symlink(
    target: &Path,
    link_path: &Path,
    overwrite: OverwritePolicy,
    durability: Durability,
) -> Result<(), FsError> {
    let (parent, name) = split_parent_and_name(link_path)?;
    let parent_fd = open_directory(parent, "opening symlink parent directory")?;
    atomic_symlink_at(&parent_fd, target, name, overwrite, durability)
}

/// Atomically creates or replaces symlink `name` inside `dir` pointing to `target`.
///
/// # Errors
///
/// Returns [`FsError`] if temporary symlink creation, renaming, or directory
/// synchronization fails.
pub fn atomic_symlink_at(
    dir: &impl AsFd,
    target: &Path,
    name: &OsStr,
    overwrite: OverwritePolicy,
    durability: Durability,
) -> Result<(), FsError> {
    let temp_name = create_unique_temp_symlink(dir, target, name)?;

    let publish_result = (|| -> Result<(), FsError> {
        rename_entry(dir, &temp_name, dir, name, overwrite)?;
        if durability == Durability::Full {
            fsync(dir).map_err(|error| io_err("syncing parent directory", error))?;
        }
        Ok(())
    })();

    if publish_result.is_err() {
        let _ = unlinkat(dir, &temp_name, AtFlags::empty());
    }

    publish_result
}

/// Atomically publishes a staged directory at `destination` without replacing
/// an existing path.
///
/// Uses `renameat_with(RENAME_NOREPLACE)` so concurrent publishers fail closed
/// with `AlreadyExists` rather than merging or overwriting an existing tree.
/// When `durability` is [`Durability::Full`], syncs the parent directory of
/// `destination` after the rename succeeds.
///
/// # Errors
///
/// Returns [`FsError`] if the rename fails (including `AlreadyExists` when
/// `destination` already exists) or parent directory synchronization fails.
pub fn publish_dir_noreplace(
    staged: &Path,
    destination: &Path,
    durability: Durability,
) -> Result<(), FsError> {
    renameat_with(CWD, staged, CWD, destination, RenameFlags::NOREPLACE)
        .map_err(|error| io_err("publishing directory without replacement", error))?;
    if durability == Durability::Full {
        sync_parent(destination)?;
    }
    Ok(())
}

/// Atomically publishes staged directory `staged_name` inside `dir` as
/// `dest_name` without replacing an existing entry.
///
/// # Errors
///
/// Returns [`FsError`] if `renameat_with(RENAME_NOREPLACE)` or directory sync
/// fails.
pub fn publish_dir_noreplace_at(
    dir: &impl AsFd,
    staged_name: &OsStr,
    dest_name: &OsStr,
    durability: Durability,
) -> Result<(), FsError> {
    renameat_with(dir, staged_name, dir, dest_name, RenameFlags::NOREPLACE)
        .map_err(|error| io_err("publishing directory without replacement", error))?;
    if durability == Durability::Full {
        fsync(dir).map_err(|error| io_err("syncing parent directory", error))?;
    }
    Ok(())
}

/// Durably synchronizes a directory's metadata via `fsync`.
///
/// # Errors
///
/// Returns [`FsError::Io`] if the directory cannot be opened or synced.
pub fn sync_directory(path: &Path) -> Result<(), FsError> {
    let dir = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| io_err("opening directory for sync", error))?;
    fsync(&dir).map_err(|error| io_err("syncing directory", error))
}

/// Durably synchronizes the parent directory of `path`.
///
/// # Errors
///
/// Returns [`FsError::NoParent`] if `path` has no parent, or [`FsError::Io`]
/// if opening or syncing the parent fails.
pub fn sync_parent(path: &Path) -> Result<(), FsError> {
    let parent = path.parent().ok_or_else(|| FsError::NoParent {
        path: path.display().to_string(),
    })?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    sync_directory(parent)
}

/// Reads all bytes from `reader`, failing if more than `max_bytes` are present.
///
/// Reads at most `max_bytes + 1` bytes using [`Read::take`], eliminating
/// TOCTOU races between a pre-read `stat` size check and a subsequent read.
///
/// # Errors
///
/// Returns [`FsError::ExceedsLimit`] when the stream yields more than
/// `max_bytes`, or [`FsError::Io`] on underlying read errors.
pub fn read_bounded(reader: &mut impl Read, max_bytes: usize) -> Result<Vec<u8>, FsError> {
    let limit = (max_bytes as u64).saturating_add(1);
    let mut output = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut output)
        .map_err(|source| FsError::Io {
            operation: "reading bounded stream",
            source,
        })?;
    if output.len() > max_bytes {
        return Err(FsError::ExceedsLimit { max_bytes });
    }
    Ok(output)
}

/// Opens `path` without following a final symlink and verifies it is a regular
/// file.
///
/// When `require_single_link` is `true`, also rejects files whose hard-link
/// count differs from 1.
///
/// # Errors
///
/// Returns [`FsError::NotRegularFile`], [`FsError::MultipleHardLinks`], or
/// [`FsError::Io`] on failure.
pub fn open_regular_nofollow(path: &Path, require_single_link: bool) -> Result<File, FsError> {
    open_regular_nofollow_at(&CWD, path.as_os_str(), require_single_link)
}

/// Opens `name` inside `dir` without following symlinks and verifies it is a
/// regular file.
///
/// Opens with `O_NONBLOCK` so named pipes (FIFOs) fail closed immediately as
/// [`FsError::NotRegularFile`] instead of blocking waiting for a writer. When
/// `require_single_link` is `true`, also rejects files whose hard-link count
/// differs from 1.
///
/// # Errors
///
/// Returns [`FsError::NotRegularFile`], [`FsError::MultipleHardLinks`], or
/// [`FsError::Io`] on failure.
pub fn open_regular_nofollow_at(
    dir: &impl AsFd,
    name: &OsStr,
    require_single_link: bool,
) -> Result<File, FsError> {
    let options = if require_single_link {
        OpenRegularOptions::nofollow().require_single_link()
    } else {
        OpenRegularOptions::nofollow()
    };
    open_regular_at(dir, name, options)
}

fn split_parent_and_name(path: &Path) -> Result<(&Path, &OsStr), FsError> {
    let parent = path.parent().ok_or_else(|| FsError::NoParent {
        path: path.display().to_string(),
    })?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let name = path.file_name().ok_or_else(|| FsError::MissingFileName {
        path: path.display().to_string(),
    })?;
    Ok((parent, name))
}

fn open_directory(path: &Path, operation: &'static str) -> Result<OwnedFd, FsError> {
    openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| io_err(operation, error))
}

fn apply_ownership_and_mode(file: &File, options: AtomicWriteOptions) -> Result<(), FsError> {
    if let Some(ownership) = options.ownership
        && (ownership.uid.is_some() || ownership.gid.is_some())
    {
        // Apply ownership before permissions so secrets are never exposed
        // under prior ownership and Linux fchown cannot strip setuid/setgid
        // bits from the requested mode.
        fchown(
            file,
            ownership.uid.map(Uid::from_raw),
            ownership.gid.map(Gid::from_raw),
        )
        .map_err(|error| io_err("setting temporary file ownership", error))?;
    }

    fchmod(file, Mode::from_raw_mode(options.mode))
        .map_err(|error| io_err("setting temporary file permissions", error))
}

fn rename_entry(
    old_dir: &impl AsFd,
    old_name: &OsStr,
    new_dir: &impl AsFd,
    new_name: &OsStr,
    overwrite: OverwritePolicy,
) -> Result<(), FsError> {
    match overwrite {
        OverwritePolicy::Replace => renameat(old_dir, old_name, new_dir, new_name)
            .map_err(|error| io_err("renaming temporary entry into place", error)),
        OverwritePolicy::FailIfExists => {
            renameat_with(old_dir, old_name, new_dir, new_name, RenameFlags::NOREPLACE)
                .map_err(|error| io_err("installing entry without overwrite", error))
        }
    }
}

fn temp_suffix_hint(target_name: &OsStr) -> &str {
    target_name
        .to_str()
        .filter(|value| !value.is_empty() && value.len() <= 64 && !value.contains('/'))
        .unwrap_or("file")
}

fn create_unique_temp(dir: &impl AsFd, target_name: &OsStr) -> Result<(OsString, File), FsError> {
    let pid = std::process::id();
    let suffix_hint = temp_suffix_hint(target_name);

    for _ in 0..MAX_TEMP_ATTEMPTS {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let candidate = OsString::from(format!(".{suffix_hint}.{pid}.{sequence}.tmp"));
        match openat(
            dir,
            &candidate,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(fd) => return Ok((candidate, File::from(fd))),
            Err(rustix::io::Errno::EXIST) => continue,
            Err(error) => return Err(io_err("creating temporary file", error)),
        }
    }

    Err(FsError::TempNameExhausted)
}

fn create_unique_temp_symlink(
    dir: &impl AsFd,
    target: &Path,
    link_name: &OsStr,
) -> Result<OsString, FsError> {
    let pid = std::process::id();
    let suffix_hint = temp_suffix_hint(link_name);

    for _ in 0..MAX_TEMP_ATTEMPTS {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let candidate = OsString::from(format!(".{suffix_hint}.{pid}.{sequence}.tmp"));
        match symlinkat(target, dir, &candidate) {
            Ok(()) => return Ok(candidate),
            Err(rustix::io::Errno::EXIST) => continue,
            Err(error) => return Err(io_err("creating temporary symlink", error)),
        }
    }

    Err(FsError::TempNameExhausted)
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
