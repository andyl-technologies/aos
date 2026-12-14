//! Atomic write, streaming file copy, and lock-serialized conditional write
//! primitives for the local filesystem (`file://`) protocol.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::FS_CHUNK_SIZE;
use crate::protocol::conditional::{
    LOCK_POLL, WritePrecondition, content_version, lock_attempts, lock_file_contents,
    lock_file_name, lock_timeout_error, precondition_failed_result, written_result,
};
use crate::types::TransferResult;

/// Payload source for local filesystem `PUT` operations.
pub(super) enum PutSource<'a> {
    Bytes(&'a [u8]),
    File(&'a Path),
}

/// Atomically replaces `destination` through a uniquely created sibling.
///
/// The temporary name includes the destination filename so concurrent sibling
/// transfers (such as `pack-<hash>.pack`, `.idx`, and `.bitmap`) never collide.
pub(super) async fn atomic_write(destination: &Path, data: &[u8]) -> Result<()> {
    let parent = destination
        .parent()
        .context("filesystem transfer destination has no parent directory")?;
    tokio::fs::create_dir_all(parent)
        .await
        .with_context(|| format!("creating directory {}", parent.display()))?;

    let destination_path = destination.to_path_buf();
    let payload = data.to_vec();
    tokio::task::spawn_blocking(move || -> Result<()> {
        aos_fs::write_atomic(
            &destination_path,
            &payload,
            aos_fs::AtomicWriteOptions::new().mode(0o644),
        )
        .with_context(|| format!("atomically writing {}", destination_path.display()))
    })
    .await
    .context("atomic write task panicked")??;
    Ok(())
}

/// Streams `source` into `destination` via [`aos_fs::StagedFile`] in fixed
/// [`FS_CHUNK_SIZE`] chunks without buffering the full file in RAM.
///
/// When `compute_hash` is `true`, computes the lowercase hex SHA-256 of the
/// exact bytes staged and persisted.
pub(super) async fn atomic_copy_file(
    source: &Path,
    destination: &Path,
    compute_hash: bool,
) -> Result<(u64, Option<String>)> {
    let parent = destination
        .parent()
        .context("filesystem transfer destination has no parent directory")?;
    tokio::fs::create_dir_all(parent)
        .await
        .with_context(|| format!("creating directory {}", parent.display()))?;

    let source_path = source.to_path_buf();
    let destination_path = destination.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<(u64, Option<String>)> {
        let mut reader = std::fs::File::open(&source_path)
            .with_context(|| format!("opening {}", source_path.display()))?;
        let mut staged = aos_fs::StagedFile::new(
            &destination_path,
            aos_fs::AtomicWriteOptions::new().mode(0o644),
        )
        .with_context(|| format!("staging {}", destination_path.display()))?;

        let mut buf = vec![0u8; FS_CHUNK_SIZE];
        let mut hasher = compute_hash.then(Sha256::new);
        let mut bytes_copied: u64 = 0;

        loop {
            let n = reader
                .read(&mut buf)
                .with_context(|| format!("reading {}", source_path.display()))?;
            if n == 0 {
                break;
            }
            let chunk = &buf[..n];
            staged.write_all(chunk).with_context(|| {
                format!("writing staged file for {}", destination_path.display())
            })?;
            if let Some(h) = hasher.as_mut() {
                h.update(chunk);
            }
            bytes_copied = bytes_copied
                .checked_add(n as u64)
                .context("filesystem transfer byte count overflow")?;
        }

        staged
            .flush()
            .with_context(|| format!("flushing staged file for {}", destination_path.display()))?;
        staged
            .persist(aos_fs::OverwritePolicy::Replace, aos_fs::Durability::Full)
            .with_context(|| format!("atomically publishing {}", destination_path.display()))?;

        let digest = hasher.map(|h| aos_core::digest::encode_hex(&h.finalize()));
        Ok((bytes_copied, digest))
    })
    .await
    .context("atomic copy task panicked")?
}

/// Computes the streaming SHA-256 content version of `path`, or returns
/// `Ok(None)` if `path` does not exist.
async fn file_content_version_optional(path: &Path) -> Result<Option<String>> {
    let mut file = match tokio::fs::File::open(path).await {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; FS_CHUNK_SIZE];
    loop {
        let n = file
            .read(&mut buf)
            .await
            .with_context(|| format!("reading {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }

    Ok(Some(aos_core::digest::encode_hex(&hasher.finalize())))
}

/// Exclusive lock file that serializes conditional writes of one target.
///
/// The lock is a sibling created with `O_CREAT | O_EXCL`, so exactly one
/// writer holds it at a time. It is removed by [`release`](Self::release),
/// or on drop if the owning future is cancelled first. Unconditional writes
/// do not take the lock.
struct ConditionalWriteLock {
    path: PathBuf,
    held: bool,
}

impl ConditionalWriteLock {
    /// Acquires the lock at `path`, polling while another writer holds it.
    ///
    /// Fails once `wait` elapses rather than blocking forever: a lock left
    /// behind by a crashed writer needs an operator decision.
    async fn acquire(path: PathBuf, wait: Duration) -> Result<Self> {
        for attempt in 1..=lock_attempts(wait) {
            if attempt > 1 {
                tokio::time::sleep(LOCK_POLL).await;
            }

            let opened = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .await;

            match opened {
                Ok(mut file) => {
                    // Own the lock before writing its diagnostic contents, so
                    // a failed write still removes it.
                    let lock = Self { path, held: true };
                    file.write_all(lock_file_contents().as_bytes())
                        .await
                        .with_context(|| format!("writing lock file {}", lock.path.display()))?;
                    return Ok(lock);
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("creating lock file {}", path.display()));
                }
            }
        }

        Err(lock_timeout_error(&path.display().to_string(), wait))
    }

    /// Removes the lock file.
    async fn release(mut self) -> Result<()> {
        self.held = false;
        tokio::fs::remove_file(&self.path)
            .await
            .with_context(|| format!("removing lock file {}", self.path.display()))
    }
}

impl Drop for ConditionalWriteLock {
    fn drop(&mut self) {
        if self.held {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Writes `source` to `destination` only if `precondition` holds.
///
/// The current version is read and compared while holding the target's
/// [`ConditionalWriteLock`], and the replacement is an atomic temp-file
/// rename, so readers observe either the old or the new bytes.
pub(super) async fn conditional_write(
    destination: &Path,
    source: PutSource<'_>,
    precondition: &WritePrecondition,
    lock_wait: Duration,
) -> Result<TransferResult> {
    let parent = destination
        .parent()
        .context("filesystem transfer destination has no parent directory")?;
    let filename = destination
        .file_name()
        .and_then(|name| name.to_str())
        .context("filesystem transfer destination filename is not UTF-8")?;
    tokio::fs::create_dir_all(parent)
        .await
        .with_context(|| format!("creating directory {}", parent.display()))?;

    let lock =
        ConditionalWriteLock::acquire(parent.join(lock_file_name(filename)), lock_wait).await?;
    let outcome = compare_and_write(destination, source, precondition).await;

    // A leftover lock blocks later conditional writers with an explicit
    // timeout that names it, so a failed removal must not misreport a write
    // that already committed.
    if let Err(error) = lock.release().await {
        tracing::warn!("{error:#}");
    }

    outcome
}

/// Compares the current version of `destination` with `precondition` and
/// replaces it with `source` when it matches. Callers hold the target lock.
async fn compare_and_write(
    destination: &Path,
    source: PutSource<'_>,
    precondition: &WritePrecondition,
) -> Result<TransferResult> {
    let current = file_content_version_optional(destination).await?;

    if !precondition.is_satisfied_by(current.as_deref()) {
        return Ok(precondition_failed_result(current));
    }

    match source {
        PutSource::Bytes(data) => {
            atomic_write(destination, data).await?;
            Ok(written_result(content_version(data), data.len() as u64))
        }
        PutSource::File(source_path) => {
            let (bytes_written, version) = atomic_copy_file(source_path, destination, true).await?;
            let version =
                version.context("missing SHA-256 content version for conditional file write")?;
            Ok(written_result(version, bytes_written))
        }
    }
}
