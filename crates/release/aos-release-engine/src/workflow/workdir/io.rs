//! Durable no-clobber file installation, retirement naming, and digest helpers.

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use serde::Serialize;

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

/// Writes a new file through a synced temporary and a no-clobber rename.
///
/// # Errors
/// Returns an error when `path` exists or any write, sync, or rename fails.
pub(crate) fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = parent_of(path);
    fs::create_dir_all(parent)?;
    aos_fs::write_new(path, bytes, 0o600)
        .with_context(|| format!("installing new file {}", path.display()))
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
