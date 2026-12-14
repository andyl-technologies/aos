//! Durable checkpoint persistence, symlink-safe partial validation, and
//! whole-file digest verification for managed downloads.
//!
//! # Checkpoint JSON format (schema version 1)
//!
//! ```json
//! {
//!   "schemaVersion": 1,
//!   "expectedSize": 1024,
//!   "hashAlgorithm": "sha256",
//!   "expectedHash": "2cf24dba..."
//! }
//! ```

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;

use crate::hash::StreamingHasher;
use crate::types::{HashAlgorithm, HashSpec};

use super::{DownloadRequest, ResumePolicy};

pub(super) const CHECKPOINT_SCHEMA_VERSION: u32 = 1;

/// Identity persisted beside a durable partial download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct DownloadCheckpoint {
    pub(super) schema_version: u32,
    pub(super) expected_size: Option<u64>,
    pub(super) hash_algorithm: String,
    pub(super) expected_hash: String,
}

/// Returns whether an existing final destination already has the requested identity.
pub(super) async fn destination_matches(request: &DownloadRequest) -> Result<bool> {
    let metadata = match tokio::fs::symlink_metadata(&request.destination).await {
        Ok(metadata) if metadata.file_type().is_file() => metadata,
        Ok(_) => bail!(
            "transfer path is not a regular file: {}",
            request.destination.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    if request
        .expected_size
        .is_some_and(|expected| metadata.len() != expected)
    {
        return Ok(false);
    }
    match request.hash.as_ref() {
        Some(hash) => file_hash_matches(&request.destination, hash).await,
        None => Ok(false),
    }
}

/// Prepares or rejects the durable partial/checkpoint pair.
pub(super) async fn prepare_partial(
    request: &DownloadRequest,
    partial: &Path,
    checkpoint_path: &Path,
) -> Result<()> {
    validate_regular_or_absent(partial).await?;
    validate_regular_or_absent(checkpoint_path).await?;

    let Some(hash) = request.hash.as_ref() else {
        discard_partial(partial, checkpoint_path).await?;
        return Ok(());
    };
    if request.resume == ResumePolicy::Disabled {
        discard_partial(partial, checkpoint_path).await?;
    }

    let expected = DownloadCheckpoint {
        schema_version: CHECKPOINT_SCHEMA_VERSION,
        expected_size: request.expected_size,
        hash_algorithm: algorithm_name(hash.algorithm).to_string(),
        expected_hash: normalize_hash(&hash.expected),
    };
    let current = read_checkpoint(checkpoint_path).await?;
    if current.as_ref().is_some_and(|current| current != &expected)
        || (current.is_none() && existing_length(partial).await? > 0)
    {
        discard_partial(partial, checkpoint_path).await?;
    }

    if let Some(expected_size) = request.expected_size {
        let existing = existing_length(partial).await?;
        if existing > expected_size {
            discard_partial(partial, checkpoint_path).await?;
        }
    }
    write_checkpoint(checkpoint_path, &expected).await
}

/// Validates and publishes a complete partial file.
pub(super) async fn finish_download(
    request: &DownloadRequest,
    partial: &Path,
    checkpoint_path: &Path,
) -> Result<(u64, Option<String>)> {
    let bytes = existing_length(partial).await?;
    if let Some(expected_size) = request.expected_size
        && bytes != expected_size
    {
        bail!("downloaded {bytes} bytes, expected {expected_size}");
    }

    let hash = if let Some(expected) = request.hash.as_ref() {
        let actual = hash_file(partial, expected.algorithm).await?;
        if !hashes_equal(&actual, &expected.expected) {
            bail!(
                "download hash mismatch: expected {}, got {actual}",
                expected.expected
            );
        }
        Some(actual)
    } else {
        None
    };

    let file = tokio::fs::File::open(partial).await?;
    file.sync_all().await?;
    tokio::fs::rename(partial, &request.destination)
        .await
        .with_context(|| format!("installing {}", request.destination.display()))?;
    remove_if_exists(checkpoint_path).await?;
    Ok((bytes, hash))
}

/// Removes a full-size partial that failed integrity verification.
pub(super) async fn discard_complete_invalid_partial(
    request: &DownloadRequest,
    partial: &Path,
    checkpoint_path: &Path,
) -> Result<()> {
    let Some(expected_size) = request.expected_size else {
        return Ok(());
    };
    if existing_length(partial).await? != expected_size {
        return Ok(());
    }
    if let Some(hash) = request.hash.as_ref()
        && !file_hash_matches(partial, hash).await?
    {
        discard_partial(partial, checkpoint_path).await?;
    }
    Ok(())
}

/// Reads one checkpoint, treating absence as no resumable state.
pub(super) async fn read_checkpoint(path: &Path) -> Result<Option<DownloadCheckpoint>> {
    const MAX_CHECKPOINT_BYTES: usize = 64 * 1024;

    let target = path.to_path_buf();
    let Some(bytes) = tokio::task::spawn_blocking(move || {
        aos_fs::read_regular_optional(
            &target,
            aos_fs::RegularReadOptions::nofollow(MAX_CHECKPOINT_BYTES),
        )
    })
    .await
    .context("joining transfer checkpoint read task")?
    .with_context(|| format!("reading transfer checkpoint {}", path.display()))?
    else {
        return Ok(None);
    };
    let checkpoint = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing transfer checkpoint {}", path.display()))?;
    Ok(Some(checkpoint))
}

/// Atomically writes one checkpoint beside its partial file.
async fn write_checkpoint(path: &Path, checkpoint: &DownloadCheckpoint) -> Result<()> {
    let target = path.to_path_buf();
    let bytes = serde_json::to_vec(checkpoint)?;
    tokio::task::spawn_blocking(move || {
        aos_fs::write_atomic(
            &target,
            &bytes,
            aos_fs::AtomicWriteOptions::new()
                .mode(0o600)
                .durability(aos_fs::Durability::None),
        )
    })
    .await
    .context("joining transfer checkpoint write task")?
    .with_context(|| format!("writing transfer checkpoint {}", path.display()))
}

/// Removes both sides of a partial/checkpoint pair.
pub(super) async fn discard_partial(partial: &Path, checkpoint: &Path) -> Result<()> {
    remove_if_exists(partial).await?;
    remove_if_exists(checkpoint).await
}

/// Removes a path if present.
pub(super) async fn remove_if_exists(path: &Path) -> Result<()> {
    match tokio::fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Returns a regular file's length or zero for absence, rejecting symlinks
/// and non-regular files.
pub(super) async fn existing_length(path: &Path) -> Result<u64> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(metadata) if metadata.file_type().is_file() => Ok(metadata.len()),
        Ok(_) => bail!("transfer path is not a regular file: {}", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error.into()),
    }
}

/// Rejects symlinks and non-regular files at transfer-owned paths.
pub(super) async fn validate_regular_or_absent(path: &Path) -> Result<()> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(metadata) if metadata.file_type().is_file() => Ok(()),
        Ok(_) => bail!("transfer path is not a regular file: {}", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Derives a hidden sibling path without lossy filename conversion.
pub(super) fn sibling_path(destination: &Path, suffix: &str) -> Result<PathBuf> {
    let filename = destination
        .file_name()
        .context("transfer destination has no file name")?;
    let mut sibling = OsString::from(".");
    sibling.push(filename);
    sibling.push(suffix);
    Ok(destination.with_file_name(sibling))
}

/// Computes one whole-file digest without buffering the object.
async fn hash_file(path: &Path, algorithm: HashAlgorithm) -> Result<String> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = StreamingHasher::new(algorithm);
    let mut buffer = vec![0_u8; 128 * 1024];
    loop {
        let read = file.read(&mut buffer).await?;
        if read == 0 {
            return Ok(hasher.finalize().hex);
        }
        hasher.update(&buffer[..read]);
    }
}

/// Returns whether a file matches one digest specification.
async fn file_hash_matches(path: &Path, expected: &HashSpec) -> Result<bool> {
    let actual = hash_file(path, expected.algorithm).await?;
    Ok(hashes_equal(&actual, &expected.expected))
}

/// Compares a computed digest to a normalized expected value in constant time.
pub(super) fn hashes_equal(actual: &str, expected: &str) -> bool {
    let normalized = normalize_hash(expected);
    aos_core::crypto::constant_time_eq_ascii_case(actual.as_bytes(), normalized.as_bytes())
}

/// Removes an accepted algorithm prefix case-insensitively and lowercases the
/// hexadecimal digest.
pub(super) fn normalize_hash(hash: &str) -> String {
    let lower = hash.to_ascii_lowercase();
    lower
        .strip_prefix("sha256:")
        .or_else(|| lower.strip_prefix("sha512:"))
        .unwrap_or(&lower)
        .to_string()
}

/// Returns the stable checkpoint name for one hash algorithm.
const fn algorithm_name(algorithm: HashAlgorithm) -> &'static str {
    match algorithm {
        HashAlgorithm::Sha256 => "sha256",
        HashAlgorithm::Sha512 => "sha512",
    }
}
