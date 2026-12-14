//! High-level, identity-safe download and upload operations.
//!
//! This module owns durable partial files, resume policy, whole-object
//! verification, atomic publication, mirror fallback, and upload-source
//! normalization. Protocol implementations remain responsible only for moving
//! bytes; callers describe the object identity and destination once here.
//!
//! Durable checkpoint persistence, symlink-safe path checks, and whole-file
//! digest verification live in [`checkpoint`].

mod checkpoint;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{Result, bail};

use crate::hash::StreamingHasher;
use crate::progress::{NoopObserver, TransferEvent, TransferObserver};
use crate::transfer::TransferEngine;
use crate::types::{HashAlgorithm, HashSpec, TransferRequest, TransferResult};

use checkpoint::{
    destination_matches, discard_complete_invalid_partial, discard_partial, existing_length,
    finish_download, normalize_hash, prepare_partial, remove_if_exists, sibling_path,
    validate_regular_or_absent,
};

#[cfg(test)]
use checkpoint::{
    CHECKPOINT_SCHEMA_VERSION, DownloadCheckpoint, hashes_equal, read_checkpoint,
};

/// Controls whether a managed download may reuse durable partial bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResumePolicy {
    /// Always discard partial state and start from byte zero.
    Disabled,
    /// Resume when a cryptographic object identity makes it safe.
    #[default]
    Automatic,
    /// Require safe resumability and fail when no digest is supplied.
    Require,
}

/// Describes one identity-safe download.
#[derive(Debug, Clone)]
pub struct DownloadRequest {
    /// Candidate source URLs in mirror priority order.
    pub sources: Vec<String>,
    /// Final path atomically installed after verification.
    pub destination: PathBuf,
    /// Expected whole-object digest.
    pub hash: Option<HashSpec>,
    /// Expected complete byte length.
    pub expected_size: Option<u64>,
    /// Partial-transfer continuation policy.
    pub resume: ResumePolicy,
    /// Headers applied to every source request.
    pub headers: Vec<(String, String)>,
}

impl DownloadRequest {
    /// Creates a download from one source URL to an atomic file destination.
    pub fn new(source: impl Into<String>, destination: impl Into<PathBuf>) -> Self {
        Self {
            sources: vec![source.into()],
            destination: destination.into(),
            hash: None,
            expected_size: None,
            resume: ResumePolicy::Automatic,
            headers: Vec::new(),
        }
    }

    /// Replaces the source list with a priority-ordered mirror chain.
    pub fn with_sources(mut self, sources: Vec<String>) -> Self {
        self.sources = sources;
        self
    }

    /// Requires a complete byte length.
    pub fn with_expected_size(mut self, expected_size: u64) -> Self {
        self.expected_size = Some(expected_size);
        self
    }

    /// Requires a whole-object digest.
    pub fn with_hash(mut self, algorithm: HashAlgorithm, expected: impl Into<String>) -> Self {
        self.hash = Some(HashSpec {
            algorithm,
            expected: expected.into(),
        });
        self
    }

    /// Selects the partial-transfer continuation policy.
    pub fn with_resume(mut self, resume: ResumePolicy) -> Self {
        self.resume = resume;
        self
    }

    /// Adds one transport header to every source request.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

/// Result of an atomically completed managed download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadResult {
    /// Installed destination path.
    pub path: PathBuf,
    /// Complete object size.
    pub bytes: u64,
    /// Computed digest when verification was requested.
    pub hash: Option<String>,
    /// Source URL that supplied the final bytes.
    pub source: String,
    /// Number of validated partial bytes reused.
    pub resumed_bytes: u64,
}

/// Describes a streaming hash-only download.
#[derive(Debug, Clone)]
pub struct HashDownloadRequest {
    /// Candidate source URLs in mirror priority order.
    pub sources: Vec<String>,
    /// Digest algorithm computed over the response body.
    pub algorithm: HashAlgorithm,
    /// Maximum accepted response size.
    pub maximum_bytes: Option<u64>,
    /// Headers applied to every source request.
    pub headers: Vec<(String, String)>,
}

impl HashDownloadRequest {
    /// Creates a hash-only download from one source URL.
    pub fn new(source: impl Into<String>, algorithm: HashAlgorithm) -> Self {
        Self {
            sources: vec![source.into()],
            algorithm,
            maximum_bytes: None,
            headers: Vec::new(),
        }
    }

    /// Replaces the source list with a priority-ordered mirror chain.
    pub fn with_sources(mut self, sources: Vec<String>) -> Self {
        self.sources = sources;
        self
    }

    /// Limits the accepted response size.
    pub fn with_maximum_bytes(mut self, maximum_bytes: u64) -> Self {
        self.maximum_bytes = Some(maximum_bytes);
        self
    }

    /// Adds one transport header to every source request.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

/// Result of a streaming hash-only download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashDownloadResult {
    /// Computed lowercase hexadecimal digest.
    pub hash: String,
    /// Complete response byte count.
    pub bytes: u64,
    /// Source URL that completed successfully.
    pub source: String,
}

/// Rewindable payload accepted by a managed upload.
#[derive(Debug)]
pub enum UploadSource {
    /// Reads upload bytes from a local regular file.
    File(PathBuf),
    /// Uploads an owned in-memory payload.
    Bytes(Vec<u8>),
}

/// Describes one managed upload.
#[derive(Debug)]
pub struct UploadRequest {
    /// Destination URL.
    pub destination: String,
    /// Rewindable upload payload.
    pub source: UploadSource,
    /// Headers applied to the upload request.
    pub headers: Vec<(String, String)>,
}

impl UploadRequest {
    /// Creates a file-backed upload.
    pub fn file(destination: impl Into<String>, source: impl Into<PathBuf>) -> Self {
        Self {
            destination: destination.into(),
            source: UploadSource::File(source.into()),
            headers: Vec::new(),
        }
    }

    /// Creates an in-memory upload.
    pub fn bytes(destination: impl Into<String>, source: Vec<u8>) -> Self {
        Self {
            destination: destination.into(),
            source: UploadSource::Bytes(source),
            headers: Vec::new(),
        }
    }

    /// Adds one transport header.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

impl TransferEngine {
    /// Downloads, verifies, and atomically installs one object.
    ///
    /// A no-op observer is used. Call [`download_observed`](Self::download_observed)
    /// when the caller needs interactive or machine-readable progress.
    ///
    /// # Errors
    ///
    /// Returns an error when the request has no sources, required resume lacks
    /// a digest, local partial state is unsafe, every mirror fails, the final
    /// size or digest differs, or atomic publication fails.
    pub async fn download(&self, request: DownloadRequest) -> Result<DownloadResult> {
        self.download_observed(request, &NoopObserver).await
    }

    /// Downloads, verifies, and atomically installs one observed object.
    ///
    /// Valid partial bytes are retained across transient failures and process
    /// interruption. They are reused only when the checkpoint binds them to the
    /// same expected whole-object digest and size.
    ///
    /// # Errors
    ///
    /// Returns the errors described by [`download`](Self::download), including
    /// observer-independent transport and verification failures.
    pub async fn download_observed(
        &self,
        request: DownloadRequest,
        observer: &dyn TransferObserver,
    ) -> Result<DownloadResult> {
        if request.sources.is_empty() {
            bail!("managed download requires at least one source URL");
        }
        if request.resume == ResumePolicy::Require && request.hash.is_none() {
            bail!("required resume needs a whole-object digest");
        }

        validate_regular_or_absent(&request.destination).await?;
        if destination_matches(&request).await? {
            let bytes = existing_length(&request.destination).await?;
            let source = request.sources[0].clone();
            observer.observe(TransferEvent::Started {
                url: &source,
                total_bytes: Some(bytes),
                resumed_bytes: bytes,
            });
            observer.observe(TransferEvent::Completed {
                url: &source,
                transferred_bytes: bytes,
            });
            return Ok(DownloadResult {
                path: request.destination,
                bytes,
                hash: request.hash.map(|hash| normalize_hash(&hash.expected)),
                source,
                resumed_bytes: bytes,
            });
        }

        let partial = sibling_path(&request.destination, ".aos-part")?;
        let checkpoint_path = sibling_path(&request.destination, ".aos-part.json")?;
        prepare_partial(&request, &partial, &checkpoint_path).await?;
        let resumed_bytes = existing_length(&partial).await?;

        let mut last_error = None;
        for source in &request.sources {
            let mut transfer = TransferRequest::get_to_file(source, partial.clone()).with_resume();
            transfer.headers.clone_from(&request.headers);
            if let Some(expected_size) = request.expected_size {
                transfer = transfer
                    .with_maximum_bytes(expected_size)
                    .with_expected_size(expected_size);
            }
            if let Some(hash) = request.hash.as_ref() {
                transfer = transfer.with_hash(hash.algorithm, &hash.expected);
            }

            match self.execute_observed(transfer, observer).await {
                Ok(_) => match finish_download(&request, &partial, &checkpoint_path).await {
                    Ok((bytes, hash)) => {
                        return Ok(DownloadResult {
                            path: request.destination,
                            bytes,
                            hash,
                            source: source.clone(),
                            resumed_bytes,
                        });
                    }
                    Err(error) => {
                        discard_partial(&partial, &checkpoint_path).await?;
                        last_error =
                            Some(error.context(format!("verifying download from {source}")));
                    }
                },
                Err(error) => {
                    discard_complete_invalid_partial(&request, &partial, &checkpoint_path).await?;
                    if existing_length(&partial).await? == 0 {
                        remove_if_exists(&checkpoint_path).await?;
                    }
                    last_error = Some(error.context(format!("downloading from {source}")));
                }
            }
        }

        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("every download source failed")))
    }

    /// Uploads one rewindable payload through the shared transfer pipeline.
    ///
    /// # Errors
    ///
    /// Returns an error when the source is unreadable or the selected transport
    /// rejects or fails the upload.
    pub async fn upload(&self, request: UploadRequest) -> Result<TransferResult> {
        self.upload_observed(request, &NoopObserver).await
    }

    /// Uploads one rewindable payload and reports structured progress.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`upload`](Self::upload).
    pub async fn upload_observed(
        &self,
        request: UploadRequest,
        observer: &dyn TransferObserver,
    ) -> Result<TransferResult> {
        let mut transfer = match request.source {
            UploadSource::File(path) => TransferRequest::put_file(&request.destination, path),
            UploadSource::Bytes(bytes) => TransferRequest::put(&request.destination, bytes),
        };
        transfer.headers = request.headers;
        self.execute_observed(transfer, observer).await
    }

    /// Streams an object through a digest without retaining its body.
    ///
    /// # Errors
    ///
    /// Returns an error when no source is supplied, every mirror fails, the
    /// response exceeds its byte bound, or observer-independent transport work
    /// fails.
    pub async fn hash_download(&self, request: HashDownloadRequest) -> Result<HashDownloadResult> {
        self.hash_download_observed(request, &NoopObserver).await
    }

    /// Streams an observed object through a digest without retaining its body.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`hash_download`](Self::hash_download).
    pub async fn hash_download_observed(
        &self,
        request: HashDownloadRequest,
        observer: &dyn TransferObserver,
    ) -> Result<HashDownloadResult> {
        if request.sources.is_empty() {
            bail!("hash download requires at least one source URL");
        }

        let mut last_error = None;
        for source in &request.sources {
            let hasher = Arc::new(Mutex::new(StreamingHasher::new(request.algorithm)));
            let callback_hasher = Arc::clone(&hasher);
            let mut transfer = TransferRequest::get(source);
            transfer.headers.clone_from(&request.headers);
            transfer.maximum_bytes = request.maximum_bytes;
            transfer.output = crate::types::TransferOutput::Callback(Box::new(move |chunk| {
                callback_hasher
                    .lock()
                    .map_err(|_| anyhow::anyhow!("hash download state lock was poisoned"))?
                    .update(chunk);
                Ok(())
            }));

            match self.execute_observed(transfer, observer).await {
                Ok(result) => {
                    let hasher = Arc::try_unwrap(hasher)
                        .map_err(|_| anyhow::anyhow!("hash download retained its callback"))?
                        .into_inner()
                        .map_err(|_| anyhow::anyhow!("hash download state lock was poisoned"))?;
                    return Ok(HashDownloadResult {
                        hash: hasher.finalize().hex,
                        bytes: result.bytes_transferred,
                        source: source.clone(),
                    });
                }
                Err(error) => {
                    last_error = Some(error.context(format!("hashing download from {source}")));
                }
            }
        }

        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("every hash download source failed")))
    }
}

#[cfg(test)]
#[path = "../managed_tests.rs"]
mod tests;
