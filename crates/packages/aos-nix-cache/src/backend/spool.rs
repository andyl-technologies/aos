//! Async blocking-pool helpers for spooling small payloads and computing
//! file-backed identities without blocking Tokio executor threads.
//!
//! Temporary file creation, synchronous writes, and SHA-256 digests are
//! offloaded via [`tokio::task::spawn_blocking`] so backend and push tasks
//! never stall the async runtime.

use std::fs::File;
use std::io::{Seek as _, Write as _};

use anyhow::{Context, Result};
use sha2::{Digest as _, Sha256};

use super::StaticFileIdentity;

/// Anonymous spool file holding a written byte snapshot alongside its size and
/// lowercase hexadecimal SHA-256 digest.
pub(crate) struct SpooledBytes {
    /// Rewound anonymous file descriptor positioned at byte 0.
    pub(crate) file: File,
    /// Exact byte length written to [`Self::file`].
    pub(crate) size: u64,
    /// Lowercase hexadecimal SHA-256 digest of the written bytes.
    pub(crate) sha256: String,
}

/// Spools `bytes` into a rewound anonymous temporary file and computes its
/// SHA-256 digest on Tokio's blocking thread pool.
pub(crate) async fn spool_bytes_blocking(
    bytes: Vec<u8>,
    label: &'static str,
) -> Result<SpooledBytes> {
    tokio::task::spawn_blocking(move || {
        let mut file = tempfile::tempfile().with_context(|| format!("creating {label}"))?;
        file.write_all(&bytes)
            .with_context(|| format!("writing {label}"))?;
        file.rewind()
            .with_context(|| format!("rewinding {label}"))?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        Ok(SpooledBytes {
            file,
            size: bytes.len() as u64,
            sha256,
        })
    })
    .await
    .with_context(|| format!("{label} worker panicked"))?
}

/// Spools `bytes` into a flushed [`tempfile::NamedTempFile`] on Tokio's
/// blocking thread pool.
pub(crate) async fn spool_named_blocking(
    bytes: Vec<u8>,
    label: &'static str,
) -> Result<tempfile::NamedTempFile> {
    tokio::task::spawn_blocking(move || {
        let mut spool =
            tempfile::NamedTempFile::new().with_context(|| format!("creating {label}"))?;
        spool
            .write_all(&bytes)
            .with_context(|| format!("writing {label}"))?;
        spool.flush().with_context(|| format!("flushing {label}"))?;
        Ok(spool)
    })
    .await
    .with_context(|| format!("{label} worker panicked"))?
}

/// Allocates an empty [`tempfile::NamedTempFile`] on Tokio's blocking thread
/// pool.
pub(crate) async fn create_named_spool_blocking(
    label: &'static str,
) -> Result<tempfile::NamedTempFile> {
    tokio::task::spawn_blocking(move || {
        tempfile::NamedTempFile::new().with_context(|| format!("creating {label}"))
    })
    .await
    .with_context(|| format!("{label} worker panicked"))?
}

/// Computes the byte length and SHA-256 identity of a downloaded
/// [`tempfile::NamedTempFile`] on Tokio's blocking thread pool before dropping
/// the temporary file.
pub(crate) async fn named_spool_identity_blocking(
    spool: tempfile::NamedTempFile,
) -> Result<StaticFileIdentity> {
    tokio::task::spawn_blocking(move || {
        let (byte_size, sha256) = crate::upload_resume::source_identity(
            &aos_transfer::MultipartSource::File(spool.path().to_path_buf()),
        )?;
        drop(spool);
        Ok(StaticFileIdentity { byte_size, sha256 })
    })
    .await
    .context("static file identity worker panicked")?
}
