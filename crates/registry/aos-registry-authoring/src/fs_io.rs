//! Crate-internal bounded regular-file reads and async atomic writes.
//!
//! Centralizes `aos_fs` bounded-read and atomic-publication options so
//! authoring modules consistently reject FIFOs, cap memory consumption, and
//! offload blocking filesystem writes in async contexts.

use std::path::Path;

use anyhow::{Context as _, Result};
use aos_fs::{AtomicWriteOptions, RegularReadOptions};

/// Reads a regular file into memory without following a final symlink, capped
/// at `max_bytes`.
pub(crate) fn read_bounded_bytes(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    aos_fs::read_regular(path, RegularReadOptions::nofollow(max_bytes))
        .with_context(|| format!("reading {}", path.display()))
}

/// Reads a regular file into memory if it exists, returning `Ok(None)` on
/// `ENOENT`, without following a final symlink, capped at `max_bytes`.
pub(crate) fn read_bounded_bytes_optional(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>> {
    aos_fs::read_regular_optional(path, RegularReadOptions::nofollow(max_bytes))
        .with_context(|| format!("reading {}", path.display()))
}

/// Reads a regular file as UTF-8 without following a final symlink, capped at
/// `max_bytes`.
pub(crate) fn read_bounded_utf8(path: &Path, max_bytes: usize) -> Result<String> {
    aos_fs::read_regular_to_string(path, RegularReadOptions::nofollow(max_bytes))
        .with_context(|| format!("reading {}", path.display()))
}

/// Reads a regular file as UTF-8 while allowing a final symlink (for Nix store
/// paths or secret-manager key links), capped at `max_bytes`.
pub(crate) fn read_bounded_utf8_follow(path: &Path, max_bytes: usize) -> Result<String> {
    aos_fs::read_regular_to_string(path, RegularReadOptions::follow(max_bytes))
        .with_context(|| format!("reading {}", path.display()))
}

/// Reads a regular file as UTF-8 if it exists, returning `Ok(None)` on
/// `ENOENT`, without following a final symlink, capped at `max_bytes`.
pub(crate) fn read_bounded_utf8_optional(path: &Path, max_bytes: usize) -> Result<Option<String>> {
    let Some(bytes) = read_bounded_bytes_optional(path, max_bytes)? else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes)
        .with_context(|| format!("decoding UTF-8 from {}", path.display()))?;
    Ok(Some(text))
}

/// Reads a regular file as UTF-8 if it exists, allowing a final symlink (for
/// Nix store paths), capped at `max_bytes`.
pub(crate) fn read_bounded_utf8_optional_follow(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<String>> {
    let Some(bytes) = aos_fs::read_regular_optional(path, RegularReadOptions::follow(max_bytes))
        .with_context(|| format!("reading {}", path.display()))?
    else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes)
        .with_context(|| format!("decoding UTF-8 from {}", path.display()))?;
    Ok(Some(text))
}

/// Atomically publishes `bytes` to `path` on a blocking worker thread.
pub(crate) async fn write_atomic_async(
    path: &Path,
    bytes: Vec<u8>,
    options: AtomicWriteOptions,
) -> Result<()> {
    let target = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        aos_fs::write_atomic(&target, &bytes, options)
            .with_context(|| format!("writing {}", target.display()))
    })
    .await
    .context("joining atomic file write task")?
}
