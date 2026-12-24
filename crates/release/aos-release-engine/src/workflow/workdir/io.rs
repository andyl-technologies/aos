//! Durable no-clobber file installation, retirement naming, and digest helpers.

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use serde::Serialize;

pub(crate) use crate::write_new_file;

/// Directory name prefixes owned exclusively by uncommitted sibling staging
/// temporary directories that are safe to remove on resume or retry.
const ORPHANED_STAGING_PREFIXES: [&str; 3] =
    [".tmp-", ".aos-release-", ".aos-container-finalize-stage-"];

/// Removes orphaned uncommitted staging temporary directories (`.tmp-*`,
/// `.aos-release-*`, `.aos-container-finalize-stage-*`) directly beneath
/// `parent`, leaving every committed file and directory untouched.
///
/// Unpacked read-only image trees inside orphaned staging directories are made
/// owner-writable first so cleanup never fails with `EACCES`. Returns the
/// number of orphaned staging directories removed.
///
/// # Errors
///
/// Returns an error if an existing `parent` directory cannot be read or an
/// orphaned staging directory cannot be removed.
pub(crate) fn cleanup_orphaned_staging_in(parent: &Path) -> Result<usize> {
    let entries = match fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("scanning {} for orphaned staging", parent.display()));
        }
    };

    let mut removed: usize = 0;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !ORPHANED_STAGING_PREFIXES
            .iter()
            .any(|prefix| name_str.starts_with(prefix))
        {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        let _ = aos_image_finalizer::filesystem::make_tree_owner_writable(&path);
        fs::remove_dir_all(&path)
            .with_context(|| format!("removing orphaned staging directory {}", path.display()))?;
        removed = removed.saturating_add(1);
    }
    Ok(removed)
}

/// Returns the first free `<name>.retired-<n>` sibling path beside `path`.
///
/// # Errors
/// Returns an error when `path` has no file name or parent, or all sequence
/// numbers are exhausted.
pub(crate) fn next_retired_path(path: &Path) -> Result<PathBuf> {
    let parent = parent_of(path);
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .with_context(|| format!("retire path {} has no UTF-8 name", path.display()))?;
    (1..=u32::MAX)
        .map(|attempt| parent.join(format!("{name}.retired-{attempt}")))
        .find(|candidate| !candidate.exists())
        .context("no free retired path name")
}

/// Returns the SHA-256 identity of exact bytes, as `sha256:<hex>`.
pub(crate) fn digest_string(bytes: &[u8]) -> String {
    Sha256Digest::of_bytes(bytes).to_string()
}

/// Writes canonical JSON to a new file.
///
/// # Errors
/// Returns an error when encoding fails or the file exists.
pub(crate) fn write_new_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    write_new_file(path, &canonical::to_vec(value)?)
}

/// Replaces a file through a synced temporary and an atomic rename.
pub(super) fn replace_file(path: &Path, bytes: &[u8]) -> Result<()> {
    aos_fs::write_atomic(path, bytes, aos_fs::AtomicWriteOptions::new())
        .with_context(|| format!("replacing {}", path.display()))
}

/// Moves `from` to `to` without replacing an existing path.
///
/// # Errors
/// Returns an error when `to` exists or the rename fails.
pub(crate) fn rename_noreplace(from: &Path, to: &Path) -> Result<()> {
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        from,
        rustix::fs::CWD,
        to,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .with_context(|| format!("moving {} to {}", from.display(), to.display()))?;
    File::open(parent_of(to))?.sync_all()?;
    Ok(())
}

fn parent_of(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
