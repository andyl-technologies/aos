//! Atomic staging and non-replacing publication of directory trees.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::Write as _;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{AtFlags, CWD, Mode, OFlags, fchmod, mkdirat, openat, unlinkat};

use crate::atomic::{Durability, FsError, io_err, publish_dir_noreplace_at};

use super::sorted_dir_entries;
use super::sync::{SyncTreeOptions, sync_dir_fd};

static TREE_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
const MAX_TEMP_ATTEMPTS: usize = 1024;

/// Atomically publishes a new directory at `destination` containing exactly `files`.
///
/// Each `(relative_path, bytes)` pair must name a clean, unique relative path
/// (no leading `/`, empty segments, `.`, `..`, or NUL bytes). The tree is
/// staged inside a sibling temporary directory in `destination`'s parent,
/// synced when `durability` is [`Durability::Full`], and atomically published
/// with [`crate::publish_dir_noreplace`] so an existing destination is never
/// overwritten. Missing parent directories of `destination` are created if
/// needed.
///
/// # Errors
///
/// Returns [`FsError::InvalidRelativePath`], [`FsError::NoParent`],
/// [`FsError::MissingFileName`], [`FsError::TempNameExhausted`], or
/// [`FsError::Io`] (including `AlreadyExists` when `destination` already
/// exists).
pub fn persist_tree(
    destination: &Path,
    files: &[(&str, &[u8])],
    durability: Durability,
) -> Result<(), FsError> {
    let parent = destination.parent().ok_or_else(|| FsError::NoParent {
        path: destination.display().to_string(),
    })?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let name = destination
        .file_name()
        .ok_or_else(|| FsError::MissingFileName {
            path: destination.display().to_string(),
        })?;

    fs::create_dir_all(parent).map_err(|source| FsError::Io {
        operation: "creating parent directories for tree publication",
        source,
    })?;
    let parent_fd = openat(
        CWD,
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| io_err("opening parent directory for tree publication", error))?;

    persist_tree_at(&parent_fd, name, files, 0o755, 0o644, durability)
}

/// Atomically publishes a new directory named `name` inside the open directory
/// `parent` with explicit `dir_mode` and `file_mode` permissions.
///
/// Stages the tree inside a uniquely named sibling directory within `parent`,
/// writes and optionally syncs every file, syncs all staged subdirectories in
/// post-order, and publishes via [`publish_dir_noreplace_at`]. Any staged
/// temporary directory is cleaned up recursively if staging or publication fails.
///
/// # Errors
///
/// Returns [`FsError::InvalidRelativePath`], [`FsError::TempNameExhausted`], or
/// [`FsError::Io`] on failure.
pub fn persist_tree_at(
    parent: &impl AsFd,
    name: &OsStr,
    files: &[(&str, &[u8])],
    dir_mode: u32,
    file_mode: u32,
    durability: Durability,
) -> Result<(), FsError> {
    let mut seen_paths = BTreeSet::new();
    let mut parsed_entries = Vec::with_capacity(files.len());
    for &(relative, bytes) in files {
        let segments = parse_clean_relative_path(relative)?;
        if !seen_paths.insert(relative) {
            return Err(FsError::InvalidRelativePath {
                path: relative.to_owned(),
            });
        }
        parsed_entries.push((segments, bytes));
    }

    let (staged_name, staged_fd) = create_unique_temp_dir(parent, name, dir_mode)?;

    let result = (|| -> Result<(), FsError> {
        for (segments, bytes) in parsed_entries {
            write_nested_staged_file(
                &staged_fd, &segments, bytes, dir_mode, file_mode, durability,
            )?;
        }

        if durability == Durability::Full {
            sync_dir_fd(
                &staged_fd,
                Path::new(&staged_name),
                SyncTreeOptions::new(false),
            )?;
        }

        drop(staged_fd);
        publish_dir_noreplace_at(parent, &staged_name, name, durability)
    })();

    if result.is_err() {
        let _ = remove_dir_recursive_at(parent, &staged_name);
    }

    result
}

fn parse_clean_relative_path(path: &str) -> Result<Vec<&str>, FsError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\0')
        || path.contains('\\')
    {
        return Err(FsError::InvalidRelativePath {
            path: path.to_owned(),
        });
    }

    let mut segments = Vec::new();
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(FsError::InvalidRelativePath {
                path: path.to_owned(),
            });
        }
        segments.push(segment);
    }
    Ok(segments)
}

fn write_nested_staged_file(
    root_fd: &OwnedFd,
    segments: &[&str],
    bytes: &[u8],
    dir_mode: u32,
    file_mode: u32,
    durability: Durability,
) -> Result<(), FsError> {
    let Some((file_name, parent_segments)) = segments.split_last() else {
        return Err(FsError::InvalidRelativePath {
            path: String::new(),
        });
    };

    let mut current: Option<OwnedFd> = None;
    for segment in parent_segments {
        let parent_ref: &OwnedFd = current.as_ref().unwrap_or(root_fd);
        match mkdirat(parent_ref, *segment, crate::mode_from_u32(dir_mode)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(error) => return Err(io_err("creating staged subdirectory", error)),
        }
        let next = openat(
            parent_ref,
            *segment,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| io_err("opening staged subdirectory", error))?;
        fchmod(&next, crate::mode_from_u32(dir_mode))
            .map_err(|error| io_err("setting staged subdirectory permissions", error))?;
        current = Some(next);
    }

    let leaf_dir: &OwnedFd = current.as_ref().unwrap_or(root_fd);
    let fd = openat(
        leaf_dir,
        *file_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        crate::mode_from_u32(file_mode),
    )
    .map_err(|error| io_err("creating staged file in tree", error))?;
    let mut file = File::from(fd);
    fchmod(&file, crate::mode_from_u32(file_mode))
        .map_err(|error| io_err("setting staged file permissions", error))?;
    file.write_all(bytes).map_err(|source| FsError::Io {
        operation: "writing staged file in tree",
        source,
    })?;
    if durability == Durability::Full {
        file.sync_all().map_err(|source| FsError::Io {
            operation: "syncing staged file in tree",
            source,
        })?;
    }
    Ok(())
}

fn create_unique_temp_dir(
    parent: &impl AsFd,
    target_name: &OsStr,
    dir_mode: u32,
) -> Result<(OsString, OwnedFd), FsError> {
    let pid = std::process::id();
    let hint = target_name
        .to_str()
        .filter(|value| !value.is_empty() && value.len() <= 48 && !value.contains('/'))
        .unwrap_or("tree");

    for _ in 0..MAX_TEMP_ATTEMPTS {
        let seq = TREE_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let candidate = OsString::from(format!(".{hint}.{pid}.{seq}.tmp"));
        match mkdirat(parent, &candidate, crate::mode_from_u32(dir_mode)) {
            Ok(()) => {
                let fd = openat(
                    parent,
                    &candidate,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|error| io_err("opening staged directory", error))?;
                fchmod(&fd, crate::mode_from_u32(dir_mode))
                    .map_err(|error| io_err("setting staged directory permissions", error))?;
                return Ok((candidate, fd));
            }
            Err(rustix::io::Errno::EXIST) => continue,
            Err(error) => return Err(io_err("creating temporary staging directory", error)),
        }
    }

    Err(FsError::TempNameExhausted)
}

fn remove_dir_recursive_at(parent: &impl AsFd, name: &OsStr) -> Result<(), FsError> {
    let dir_fd = openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| io_err("opening staged directory for cleanup", error))?;
    let entries = sorted_dir_entries(&dir_fd)?;
    for entry in entries {
        if let Err(rustix::io::Errno::ISDIR) = unlinkat(&dir_fd, &entry, AtFlags::empty()) {
            remove_dir_recursive_at(&dir_fd, &entry)?;
        }
    }
    drop(dir_fd);
    unlinkat(parent, name, AtFlags::REMOVEDIR)
        .map_err(|error| io_err("removing staged directory", error))
}
