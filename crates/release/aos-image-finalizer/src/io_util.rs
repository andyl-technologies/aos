//! Crate-internal bounded, atomic, and streaming filesystem helpers.
//!
//! Centralizes common `aos-image-finalizer` file operations so no module
//! duplicates UTF-8 path conversion, exclusive atomic file creation, bounded
//! regular-file reads, or streaming O(1)-memory byte-equality checks.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};

/// Chunk size used for streaming byte-equality and prefix checks.
const COMPARE_CHUNK_BYTES: usize = 64 * 1024;

/// Returns `path` as UTF-8 for external tool command-line arguments.
///
/// # Errors
///
/// Returns an error if `path` contains non-UTF-8 byte sequences.
pub(crate) fn path_text(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| anyhow::anyhow!("finalizer path is not UTF-8"))
}

/// Atomically creates a new `0o644` regular file at `path`, failing if it
/// already exists.
///
/// # Errors
///
/// Returns an error if `path` already exists or if staging, writing, syncing,
/// or atomic publication fails.
pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    aos_fs::write_new(path, bytes, 0o644)
        .with_context(|| format!("writing finalizer file {}", path.display()))
}

/// Async wrapper around [`write_new`] that runs atomic staging and `fsync` on
/// a blocking worker thread.
///
/// # Errors
///
/// Returns an error if joining the blocking worker fails or [`write_new`]
/// returns an error.
pub(crate) async fn write_new_async(path: &Path, bytes: Vec<u8>) -> Result<()> {
    let owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || write_new(&owned, &bytes))
        .await
        .context("joining atomic file write worker")?
}

/// Atomically writes `bytes` to `path` with mode `0o644` on a blocking worker
/// thread, replacing any existing file at `path`.
///
/// # Errors
///
/// Returns an error if joining the blocking worker fails or atomic publication
/// fails.
pub(crate) async fn write_atomic_async(path: PathBuf, bytes: Vec<u8>) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        aos_fs::write_atomic(&path, &bytes, aos_fs::AtomicWriteOptions::new().mode(0o644))
            .with_context(|| format!("atomically writing {}", path.display()))
    })
    .await
    .context("joining atomic bundle write worker")?
}

/// Atomically copies `source` to a new `0o644` regular file at `destination`,
/// failing if `destination` already exists.
///
/// Streams through [`aos_fs::StagedFile`] and publishes with
/// [`aos_fs::OverwritePolicy::FailIfExists`] and [`aos_fs::Durability::Full`]
/// so interrupted copies never expose a partial destination file.
///
/// # Errors
///
/// Returns an error if opening `source`, staging, copying, syncing, or
/// non-overwriting atomic publication fails.
pub(crate) fn copy_new(source: &Path, destination: &Path) -> Result<()> {
    let mut input =
        fs::File::open(source).with_context(|| format!("opening {}", source.display()))?;
    let mut staged =
        aos_fs::StagedFile::new(destination, aos_fs::AtomicWriteOptions::new().mode(0o644))
            .with_context(|| format!("staging copy to {}", destination.display()))?;
    io::copy(&mut input, &mut staged)
        .with_context(|| format!("copying {} to {}", source.display(), destination.display()))?;
    staged
        .persist(
            aos_fs::OverwritePolicy::FailIfExists,
            aos_fs::Durability::Full,
        )
        .with_context(|| format!("publishing {}", destination.display()))
}

/// Opens and reads a regular file without following symlinks, enforcing a
/// strict `max_bytes` upper bound on a blocking worker thread.
///
/// # Errors
///
/// Returns an error if `path` is not a regular file, exceeds `max_bytes`, or
/// cannot be read.
pub(crate) async fn read_regular_bounded_async(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        aos_fs::read_regular(&owned, aos_fs::RegularReadOptions::nofollow(max_bytes))
            .with_context(|| format!("reading regular file {}", owned.display()))
    })
    .await
    .context("joining bounded file read worker")?
}

/// Streams `expected` and `actual` in fixed 64 KiB chunks and returns `true`
/// iff `actual` starts with every byte of `expected` followed solely by zero
/// padding bytes.
///
/// # Errors
///
/// Returns an error if either file cannot be opened as a regular file without
/// following symlinks, inspected, or read.
pub(crate) fn files_match_with_zero_padding(expected: &Path, actual: &Path) -> Result<bool> {
    let mut expected_file = aos_fs::open_regular_nofollow(expected, false)
        .with_context(|| format!("opening {}", expected.display()))?;
    let mut actual_file = aos_fs::open_regular_nofollow(actual, false)
        .with_context(|| format!("opening {}", actual.display()))?;

    let expected_len = expected_file
        .metadata()
        .with_context(|| format!("inspecting {}", expected.display()))?
        .len();
    let actual_len = actual_file
        .metadata()
        .with_context(|| format!("inspecting {}", actual.display()))?
        .len();
    if actual_len < expected_len {
        return Ok(false);
    }

    let mut expected_buf = vec![0_u8; COMPARE_CHUNK_BYTES];
    let mut actual_buf = vec![0_u8; COMPARE_CHUNK_BYTES];

    loop {
        let expected_read = read_chunk_or_eof(&mut expected_file, &mut expected_buf)
            .with_context(|| format!("reading {}", expected.display()))?;
        if expected_read == 0 {
            break;
        }
        let actual_read = read_chunk_or_eof(&mut actual_file, &mut actual_buf[..expected_read])
            .with_context(|| format!("reading {}", actual.display()))?;
        if actual_read != expected_read
            || expected_buf[..expected_read] != actual_buf[..actual_read]
        {
            return Ok(false);
        }
    }

    loop {
        let trailing = read_chunk_or_eof(&mut actual_file, &mut actual_buf)
            .with_context(|| format!("reading trailing padding from {}", actual.display()))?;
        if trailing == 0 {
            return Ok(true);
        }
        if actual_buf[..trailing].iter().any(|&byte| byte != 0) {
            return Ok(false);
        }
    }
}

/// Async wrapper around [`files_match_with_zero_padding`].
///
/// # Errors
///
/// Returns an error if joining the blocking worker fails or
/// [`files_match_with_zero_padding`] returns an error.
pub(crate) async fn files_match_with_zero_padding_async(
    expected: &Path,
    actual: &Path,
) -> Result<bool> {
    let expected = expected.to_path_buf();
    let actual = actual.to_path_buf();
    tokio::task::spawn_blocking(move || files_match_with_zero_padding(&expected, &actual))
        .await
        .context("joining streaming zero-padding comparison worker")?
}

/// Streams `left` and `right` in fixed 64 KiB chunks and returns `true` iff
/// both regular files have identical lengths and identical bytes.
///
/// # Errors
///
/// Returns an error if either file cannot be opened as a regular file without
/// following symlinks, inspected, or read.
pub(crate) fn files_equal_bytes(left: &Path, right: &Path) -> Result<bool> {
    let mut left_file = aos_fs::open_regular_nofollow(left, false)
        .with_context(|| format!("opening {}", left.display()))?;
    let mut right_file = aos_fs::open_regular_nofollow(right, false)
        .with_context(|| format!("opening {}", right.display()))?;

    let left_len = left_file
        .metadata()
        .with_context(|| format!("inspecting {}", left.display()))?
        .len();
    let right_len = right_file
        .metadata()
        .with_context(|| format!("inspecting {}", right.display()))?
        .len();
    if left_len != right_len {
        return Ok(false);
    }

    let mut left_buf = vec![0_u8; COMPARE_CHUNK_BYTES];
    let mut right_buf = vec![0_u8; COMPARE_CHUNK_BYTES];
    loop {
        let left_read = read_chunk_or_eof(&mut left_file, &mut left_buf)
            .with_context(|| format!("reading {}", left.display()))?;
        let right_read = read_chunk_or_eof(&mut right_file, &mut right_buf)
            .with_context(|| format!("reading {}", right.display()))?;
        if left_read != right_read || left_buf[..left_read] != right_buf[..right_read] {
            return Ok(false);
        }
        if left_read == 0 {
            return Ok(true);
        }
    }
}

/// Async wrapper around [`files_equal_bytes`].
///
/// # Errors
///
/// Returns an error if joining the blocking worker fails or
/// [`files_equal_bytes`] returns an error.
pub(crate) async fn files_equal_bytes_async(left: &Path, right: &Path) -> Result<bool> {
    let left = left.to_path_buf();
    let right = right.to_path_buf();
    tokio::task::spawn_blocking(move || files_equal_bytes(&left, &right))
        .await
        .context("joining streaming file equality worker")?
}

/// Reads into `buf` until either the buffer is full or the reader reaches EOF.
pub(crate) fn read_chunk_or_eof(reader: &mut impl io::Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(read) => total += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn zero_padding_match_accepts_exact_and_zero_padded_and_rejects_mismatch() -> Result<()> {
        let dir = TempDir::new()?;
        let expected = dir.path().join("expected.bin");
        let exact = dir.path().join("exact.bin");
        let padded = dir.path().join("padded.bin");
        let nonzero = dir.path().join("nonzero.bin");
        let shorter = dir.path().join("shorter.bin");

        let payload = vec![0x5a_u8; COMPARE_CHUNK_BYTES + 123];
        write_new(&expected, &payload)?;
        write_new(&exact, &payload)?;

        let mut padded_bytes = payload.clone();
        padded_bytes.resize(payload.len() + COMPARE_CHUNK_BYTES + 17, 0);
        write_new(&padded, &padded_bytes)?;

        let mut nonzero_bytes = padded_bytes;
        let last = nonzero_bytes.len() - 1;
        nonzero_bytes[last] = 1;
        write_new(&nonzero, &nonzero_bytes)?;

        write_new(&shorter, &payload[..payload.len() - 1])?;

        assert!(files_match_with_zero_padding(&expected, &exact)?);
        assert!(files_match_with_zero_padding(&expected, &padded)?);
        assert!(!files_match_with_zero_padding(&expected, &nonzero)?);
        assert!(!files_match_with_zero_padding(&expected, &shorter)?);
        assert!(files_equal_bytes(&expected, &exact)?);
        assert!(!files_equal_bytes(&expected, &padded)?);
        Ok(())
    }
}
