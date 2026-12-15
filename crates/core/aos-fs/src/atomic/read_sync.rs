//! Directory synchronization, bounded stream reading, and no-follow regular file opens.

use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::os::fd::AsFd;
use std::path::Path;

use rustix::fs::{CWD, Mode, OFlags, fsync, openat};

use super::{FsError, io_err};
use crate::read::{OpenRegularOptions, open_regular_at};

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
