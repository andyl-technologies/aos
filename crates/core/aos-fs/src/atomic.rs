//! Atomic file publication, directory synchronization, and bounded reads.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write as _};
use std::os::fd::AsFd;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{
    AtFlags, CWD, Mode, OFlags, RenameFlags, fchmod, fchown, fsync, openat, renameat,
    renameat_with, unlinkat,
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

/// Configuration for [`write_atomic`] and [`write_atomic_at`].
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
}

impl Default for AtomicWriteOptions {
    fn default() -> Self {
        Self {
            mode: 0o600,
            durability: Durability::Full,
            overwrite: OverwritePolicy::Replace,
            ownership: None,
        }
    }
}

impl AtomicWriteOptions {
    /// Creates default atomic write options (`0o600`, full durability, replace).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            mode: 0o600,
            durability: Durability::Full,
            overwrite: OverwritePolicy::Replace,
            ownership: None,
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
}

/// Atomically writes `bytes` to `path` via a same-directory temporary file.
///
/// The parent directory must already exist. On failure, any temporary file
/// created by this call is unlinked before returning.
///
/// # Errors
///
/// Returns [`FsError`] if `path` lacks a parent or file name, the parent
/// directory cannot be opened, temporary creation fails, writing/ownership/
/// permissions/sync fails, or atomic publication fails (including
/// `AlreadyExists` under [`OverwritePolicy::FailIfExists`]).
pub fn write_atomic(
    path: &Path,
    bytes: &[u8],
    options: AtomicWriteOptions,
) -> Result<(), FsError> {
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

    let parent_fd = openat(
        CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| io_err("opening parent directory", error))?;

    write_atomic_at(&parent_fd, name, bytes, options)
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
        if let Some(ownership) = options.ownership
            && (ownership.uid.is_some() || ownership.gid.is_some())
        {
            // Apply ownership before permissions so secrets are never exposed
            // under prior ownership and Linux fchown cannot strip setuid/setgid
            // bits from the requested mode.
            fchown(
                &file,
                ownership.uid.map(Uid::from_raw),
                ownership.gid.map(Gid::from_raw),
            )
            .map_err(|error| io_err("setting temporary file ownership", error))?;
        }

        fchmod(&file, Mode::from_raw_mode(options.mode))
            .map_err(|error| io_err("setting temporary file permissions", error))?;

        file.write_all(bytes)
            .map_err(|source| FsError::Io {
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

        match options.overwrite {
            OverwritePolicy::Replace => renameat(dir, &temp_name, dir, name)
                .map_err(|error| io_err("renaming temporary file into place", error))?,
            OverwritePolicy::FailIfExists => {
                renameat_with(dir, &temp_name, dir, name, RenameFlags::NOREPLACE)
                    .map_err(|error| io_err("installing file without overwrite", error))?
            }
        }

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

fn create_unique_temp(dir: &impl AsFd, target_name: &OsStr) -> Result<(OsString, File), FsError> {
    let pid = std::process::id();
    let suffix_hint = target_name
        .to_str()
        .filter(|value| !value.is_empty() && value.len() <= 64 && !value.contains('/'))
        .unwrap_or("file");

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

pub(crate) fn io_err(operation: &'static str, error: rustix::io::Errno) -> FsError {
    FsError::Io {
        operation,
        source: io::Error::from(error),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::fs;
    use std::io::Cursor;
    use std::os::unix::fs::{MetadataExt as _, symlink};

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn write_atomic_publishes_and_replaces_with_exact_mode() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("state.json");

        write_atomic(&target, b"first", AtomicWriteOptions::new().mode(0o640)).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"first");
        assert_eq!(fs::symlink_metadata(&target).unwrap().mode() & 0o7777, 0o640);

        write_atomic(&target, b"second", AtomicWriteOptions::new().mode(0o600)).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"second");
        assert_eq!(fs::symlink_metadata(&target).unwrap().mode() & 0o7777, 0o600);
    }

    #[test]
    fn write_atomic_fail_if_exists_preserves_target_and_cleans_temp() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("immutable.bin");
        fs::write(&target, b"original").unwrap();

        let err = write_atomic(
            &target,
            b"overwrite",
            AtomicWriteOptions::new().overwrite(OverwritePolicy::FailIfExists),
        )
        .unwrap_err();
        assert!(matches!(err, FsError::Io { .. }));
        assert_eq!(fs::read(&target).unwrap(), b"original");

        // Ensure no temporary file leaked behind.
        let entries: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn write_atomic_applies_ownership_before_permissions() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("setgid-file");
        let uid = rustix::process::getuid().as_raw();
        let gid = rustix::process::getgid().as_raw();

        write_atomic(
            &target,
            b"secret",
            AtomicWriteOptions::new()
                .mode(0o2640)
                .ownership(Some(uid), Some(gid)),
        )
        .unwrap();

        let meta = fs::symlink_metadata(&target).unwrap();
        assert_eq!(meta.uid(), uid);
        assert_eq!(meta.gid(), gid);
        assert_eq!(meta.mode() & 0o7777, 0o2640);
    }

    #[test]
    fn read_bounded_enforces_exact_cap() {
        let mut exact = Cursor::new(b"abcd");
        assert_eq!(read_bounded(&mut exact, 4).unwrap(), b"abcd");

        let mut too_large = Cursor::new(b"abcde");
        assert!(matches!(
            read_bounded(&mut too_large, 4),
            Err(FsError::ExceedsLimit { max_bytes: 4 })
        ));
    }

    #[test]
    fn open_regular_nofollow_at_rejects_symlinks_and_hardlinks() {
        let dir = TempDir::new().unwrap();
        let real = dir.path().join("real.txt");
        let link = dir.path().join("sym.txt");
        let hard = dir.path().join("hard.txt");
        fs::write(&real, b"hello").unwrap();
        symlink(&real, &link).unwrap();

        let dir_fd = File::open(dir.path()).unwrap();
        let mut file = open_regular_nofollow_at(&dir_fd, OsStr::new("real.txt"), true).unwrap();
        assert_eq!(read_bounded(&mut file, 16).unwrap(), b"hello");

        assert!(open_regular_nofollow_at(&dir_fd, OsStr::new("sym.txt"), false).is_err());

        fs::hard_link(&real, &hard).unwrap();
        assert!(matches!(
            open_regular_nofollow_at(&dir_fd, OsStr::new("real.txt"), true),
            Err(FsError::MultipleHardLinks { links: 2 })
        ));
        assert!(open_regular_nofollow_at(&dir_fd, OsStr::new("real.txt"), false).is_ok());
    }

    #[test]
    fn open_regular_nofollow_at_rejects_fifo_without_blocking() {
        let dir = TempDir::new().unwrap();
        let fifo = dir.path().join("pipe");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            Mode::RUSR | Mode::WUSR,
            0,
        )
        .unwrap();

        let dir_fd = File::open(dir.path()).unwrap();
        let err = open_regular_nofollow_at(&dir_fd, OsStr::new("pipe"), false).unwrap_err();
        assert!(matches!(err, FsError::NotRegularFile));
    }
}
