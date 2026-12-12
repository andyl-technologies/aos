//! Local filesystem (`file://`) protocol implementation.
//!
//! Uses `tokio::fs` for async file operations. Supports:
//! - Async read/write with streaming chunks
//! - File copy with progress
//! - Atomic writes (write to temp file, rename)
//! - Conditional writes (`If-Match` / `If-None-Match: *`) evaluated under an
//!   exclusive sibling lock file; see [`super::conditional`] and
//!   [`conditional_ops`]

mod conditional_ops;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use tokio::io::AsyncReadExt;

use super::conditional::{LOCK_WAIT, WritePrecondition};
use super::{ByteStream, Protocol};
use crate::auth::Credential;
use crate::types::{Method, TransferBody, TransferOutput, TransferRequest, TransferResult};
use conditional_ops::{PutSource, atomic_copy_file, atomic_write, conditional_write};

/// Default upper bound for in-memory `file://` GET transfers (256 MiB) when
/// [`TransferRequest::maximum_bytes`] is not explicitly specified.
const DEFAULT_MAX_MEMORY_BYTES: u64 = 256 * 1024 * 1024;

/// Chunk size for streaming file reads.
pub(super) const FS_CHUNK_SIZE: usize = 64 * 1024; // 64KB

/// Reads `path` into memory while enforcing a hard byte ceiling.
///
/// Fails fast when file metadata already exceeds `limit` and caps the stream
/// at `limit + 1` bytes so a growing file cannot cause unbounded allocation.
async fn read_memory_file_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("opening {}", path.display()))?;
    let metadata = file
        .metadata()
        .await
        .with_context(|| format!("stat {}", path.display()))?;
    if metadata.len() > limit {
        anyhow::bail!(
            "file {} size {} exceeds the {limit} byte limit",
            path.display(),
            metadata.len()
        );
    }

    let mut data = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut data)
        .await
        .with_context(|| format!("reading {}", path.display()))?;
    if data.len() as u64 > limit {
        anyhow::bail!("file {} exceeds the {limit} byte limit", path.display());
    }
    Ok(data)
}

/// Local filesystem protocol handler.
///
/// Maps transfer methods onto local file operations: `Get` reads a
/// file, `Put` writes one atomically (temp file + rename, conditionally
/// when the request carries a [`super::conditional`] header), `Head`
/// stats it (404 result if missing), and `Delete` unlinks it. POST is
/// rejected. Parent directories are created as needed on writes.
pub struct FsProtocol;

impl FsProtocol {
    /// Create a new filesystem protocol handler.
    pub fn new() -> Self {
        Self
    }

    /// Parse a `file://` URL into a local path.
    fn parse_url(url: &str) -> Result<PathBuf> {
        let parsed = url::Url::parse(url)
            .with_context(|| format!("invalid file URL: {}", aos_http::url::redact_url(url)))?;

        parsed.to_file_path().map_err(|_| {
            anyhow::anyhow!("invalid file URL path: {}", aos_http::url::redact_url(url))
        })
    }
}

impl Default for FsProtocol {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Protocol for FsProtocol {
    async fn execute(
        &self,
        request: &TransferRequest,
        _auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        let local_path = Self::parse_url(&request.url)?;

        match request.method {
            Method::Get => match &request.output {
                TransferOutput::Memory => {
                    let limit = request.maximum_bytes.unwrap_or(DEFAULT_MAX_MEMORY_BYTES);
                    let data = read_memory_file_bounded(&local_path, limit).await?;
                    let bytes_transferred = data.len() as u64;

                    Ok(TransferResult {
                        status: 200,
                        headers: Vec::new(),
                        bytes_transferred,
                        content_length: Some(bytes_transferred),
                        body: Some(data),
                        hash: None,
                        resumed: false,
                    })
                }
                TransferOutput::File(dest) => {
                    let (bytes_transferred, _) = atomic_copy_file(&local_path, dest, false).await?;

                    Ok(TransferResult {
                        status: 200,
                        headers: Vec::new(),
                        bytes_transferred,
                        content_length: Some(bytes_transferred),
                        body: None,
                        hash: None,
                        resumed: false,
                    })
                }
                TransferOutput::Callback(cb) => {
                    let mut file = tokio::fs::File::open(&local_path)
                        .await
                        .with_context(|| format!("opening {}", local_path.display()))?;
                    let mut buf = vec![0u8; FS_CHUNK_SIZE];
                    let mut bytes_transferred: u64 = 0;

                    loop {
                        let n = file
                            .read(&mut buf)
                            .await
                            .with_context(|| format!("reading {}", local_path.display()))?;
                        if n == 0 {
                            break;
                        }
                        cb(&buf[..n])?;
                        bytes_transferred = bytes_transferred
                            .checked_add(n as u64)
                            .context("filesystem callback byte count overflow")?;
                    }

                    Ok(TransferResult {
                        status: 200,
                        headers: Vec::new(),
                        bytes_transferred,
                        content_length: Some(bytes_transferred),
                        body: None,
                        hash: None,
                        resumed: false,
                    })
                }
                TransferOutput::Sink(sink) => {
                    let mut file = tokio::fs::File::open(&local_path)
                        .await
                        .with_context(|| format!("opening {}", local_path.display()))?;
                    let mut buf = vec![0u8; FS_CHUNK_SIZE];
                    let mut bytes_transferred: u64 = 0;

                    loop {
                        let n = file
                            .read(&mut buf)
                            .await
                            .with_context(|| format!("reading {}", local_path.display()))?;
                        if n == 0 {
                            break;
                        }
                        sink.write(&buf[..n])?;
                        bytes_transferred = bytes_transferred
                            .checked_add(n as u64)
                            .context("filesystem sink byte count overflow")?;
                    }
                    sink.flush()?;

                    Ok(TransferResult {
                        status: 200,
                        headers: Vec::new(),
                        bytes_transferred,
                        content_length: Some(bytes_transferred),
                        body: None,
                        hash: None,
                        resumed: false,
                    })
                }
            },
            Method::Put => {
                let source = match &request.body {
                    Some(TransferBody::Bytes(b)) => PutSource::Bytes(b.as_slice()),
                    Some(TransferBody::File(path)) => PutSource::File(path.as_path()),
                    Some(TransferBody::Stream(_)) => {
                        anyhow::bail!("stream body not supported for file:// protocol");
                    }
                    None => PutSource::Bytes(&[]),
                };

                if let Some(precondition) = WritePrecondition::from_headers(&request.headers)? {
                    return conditional_write(&local_path, source, &precondition, LOCK_WAIT).await;
                }

                let data_len = match source {
                    PutSource::Bytes(data) => {
                        atomic_write(&local_path, data).await?;
                        data.len() as u64
                    }
                    PutSource::File(source_path) => {
                        let (bytes_written, _) =
                            atomic_copy_file(source_path, &local_path, false).await?;
                        bytes_written
                    }
                };

                Ok(TransferResult {
                    status: 200,
                    headers: Vec::new(),
                    bytes_transferred: data_len,
                    content_length: Some(data_len),
                    body: None,
                    hash: None,
                    resumed: false,
                })
            }
            Method::Head => match tokio::fs::metadata(&local_path).await {
                Ok(metadata) => Ok(TransferResult {
                    status: 200,
                    headers: Vec::new(),
                    bytes_transferred: 0,
                    content_length: Some(metadata.len()),
                    body: None,
                    hash: None,
                    resumed: false,
                }),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(TransferResult {
                    status: 404,
                    headers: Vec::new(),
                    bytes_transferred: 0,
                    content_length: None,
                    body: None,
                    hash: None,
                    resumed: false,
                }),
                Err(e) => Err(anyhow::anyhow!("stat {} failed: {e}", local_path.display())),
            },
            Method::Delete => {
                tokio::fs::remove_file(&local_path)
                    .await
                    .with_context(|| format!("deleting {}", local_path.display()))?;

                Ok(TransferResult {
                    status: 204,
                    headers: Vec::new(),
                    bytes_transferred: 0,
                    content_length: None,
                    body: None,
                    hash: None,
                    resumed: false,
                })
            }
            Method::Post => {
                anyhow::bail!("POST is not supported by the file:// protocol");
            }
        }
    }

    async fn stream(
        &self,
        request: &TransferRequest,
        _auth: Option<&Credential>,
    ) -> Result<(TransferResult, ByteStream)> {
        let local_path = Self::parse_url(&request.url)?;

        match request.method {
            Method::Get => {
                let metadata = tokio::fs::metadata(&local_path)
                    .await
                    .with_context(|| format!("stat {}", local_path.display()))?;
                let file_len = metadata.len();

                let result = TransferResult {
                    status: 200,
                    headers: Vec::new(),
                    bytes_transferred: 0,
                    content_length: Some(file_len),
                    body: None,
                    hash: None,
                    resumed: false,
                };

                // Stream the file in chunks.
                let file = tokio::fs::File::open(&local_path)
                    .await
                    .with_context(|| format!("opening {}", local_path.display()))?;

                let stream: ByteStream =
                    Box::pin(futures_util::stream::unfold(file, |mut file| async move {
                        let mut buf = vec![0u8; FS_CHUNK_SIZE];
                        match file.read(&mut buf).await {
                            Ok(0) => None,
                            Ok(n) => {
                                buf.truncate(n);
                                Some((Ok(Bytes::from(buf)), file))
                            }
                            Err(e) => Some((Err(anyhow::anyhow!("reading file: {e}")), file)),
                        }
                    }));

                Ok((result, stream))
            }
            _ => {
                // Non-GET: execute then return empty/single-chunk stream.
                let result = self.execute(request, _auth).await?;
                let body_bytes = result.body.clone().unwrap_or_default();
                let stream: ByteStream = Box::pin(futures_util::stream::once(async move {
                    Ok(Bytes::from(body_bytes))
                }));
                Ok((result, stream))
            }
        }
    }

    fn supports_resume(&self) -> bool {
        false
    }

    fn supports_multipart(&self) -> bool {
        false
    }
}
