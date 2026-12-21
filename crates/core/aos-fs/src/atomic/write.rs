//! Atomic file, symlink, and directory publication primitives.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::Write;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{
    AtFlags, CWD, Mode, OFlags, RenameFlags, fchmod, fchown, fsync, openat, renameat,
    renameat_with, symlinkat, unlinkat,
};
use rustix::process::{Gid, Uid};

use crate::platform;

use super::{
    AtomicWriteOptions, Durability, FsError, OverwritePolicy, io_err, read_sync::sync_parent,
};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
const MAX_TEMP_ATTEMPTS: usize = 1024;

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

pub(super) fn split_parent_and_name(path: &Path) -> Result<(&Path, &OsStr), FsError> {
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

pub(super) fn open_directory(path: &Path, operation: &'static str) -> Result<OwnedFd, FsError> {
    openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| io_err(operation, error))
}

pub(super) fn apply_ownership_and_mode(
    file: &File,
    options: AtomicWriteOptions,
) -> Result<(), FsError> {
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

    fchmod(file, platform::mode(options.mode))
        .map_err(|error| io_err("setting temporary file permissions", error))
}

pub(super) fn rename_entry(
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

pub(super) fn create_unique_temp(
    dir: &impl AsFd,
    target_name: &OsStr,
) -> Result<(OsString, File), FsError> {
    let pid = std::process::id();
    let suffix_hint = temp_suffix_hint(target_name);

    for _ in 0..MAX_TEMP_ATTEMPTS {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let candidate = OsString::from(format!(".{suffix_hint}.{pid}.{sequence}.tmp"));
        match openat(
            dir,
            &candidate,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            platform::mode(0o600),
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
