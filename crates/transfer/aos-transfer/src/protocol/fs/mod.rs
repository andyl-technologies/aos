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
/// Opens with `O_NONBLOCK` so FIFOs fail closed immediately, checks file type
/// and size before allocating, and caps streaming reads via `aos_fs::read_regular`.
async fn read_memory_file_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let max_bytes = usize::try_from(limit).unwrap_or(usize::MAX);
    let source = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        aos_fs::read_regular(&source, aos_fs::RegularReadOptions::follow(max_bytes))
    })
    .await
    .context("joining local file read task")?
    .with_context(|| format!("reading {}", path.display()))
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

    /// Reads `local_path` into the requested [`TransferOutput`] destination.
    async fn execute_get(local_path: &Path, request: &TransferRequest) -> Result<TransferResult> {
        match &request.output {
            TransferOutput::Memory => {
                let limit = request.maximum_bytes.unwrap_or(DEFAULT_MAX_MEMORY_BYTES);
                let data = read_memory_file_bounded(local_path, limit).await?;
                let bytes_transferred = data.len() as u64;
                Ok(ok_result(bytes_transferred, Some(data)))
            }
            TransferOutput::File(dest) => {
                let (bytes_transferred, _) = atomic_copy_file(local_path, dest, false).await?;
                Ok(ok_result(bytes_transferred, None))
            }
            TransferOutput::Callback(cb) => {
                let bytes_transferred =
                    stream_file_chunks(local_path, "filesystem callback", |chunk| cb(chunk))
                        .await?;
                Ok(ok_result(bytes_transferred, None))
            }
            TransferOutput::Sink(sink) => {
                let bytes_transferred =
                    stream_file_chunks(local_path, "filesystem sink", |chunk| sink.write(chunk))
                        .await?;
                sink.flush()?;
                Ok(ok_result(bytes_transferred, None))
            }
        }
    }

    /// Writes `request.body` to `local_path` atomically, honouring conditional preconditions.
    async fn execute_put(local_path: &Path, request: &TransferRequest) -> Result<TransferResult> {
        let source = match &request.body {
            Some(TransferBody::Bytes(b)) => PutSource::Bytes(b.as_slice()),
            Some(TransferBody::File(path)) => PutSource::File(path.as_path()),
            Some(TransferBody::Stream(_)) => {
                anyhow::bail!("stream body not supported for file:// protocol");
            }
            None => PutSource::Bytes(&[]),
        };

        if let Some(precondition) = WritePrecondition::from_headers(&request.headers)? {
            return conditional_write(local_path, source, &precondition, LOCK_WAIT).await;
        }

        let data_len = match source {
            PutSource::Bytes(data) => {
                atomic_write(local_path, data).await?;
                data.len() as u64
            }
            PutSource::File(source_path) => {
                let (bytes_written, _) = atomic_copy_file(source_path, local_path, false).await?;
                bytes_written
            }
        };

        Ok(ok_result(data_len, None))
    }

    /// Stats `local_path`, translating `NotFound` into a 404 [`TransferResult`].
    async fn execute_head(local_path: &Path) -> Result<TransferResult> {
        match tokio::fs::metadata(local_path).await {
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
        }
    }

    /// Removes `local_path` and returns a 204 [`TransferResult`].
    async fn execute_delete(local_path: &Path) -> Result<TransferResult> {
        tokio::fs::remove_file(local_path)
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
}

/// Builds a successful 200 [`TransferResult`] for a completed local read or write.
fn ok_result(bytes_transferred: u64, body: Option<Vec<u8>>) -> TransferResult {
    TransferResult {
        status: 200,
        headers: Vec::new(),
        bytes_transferred,
        content_length: Some(bytes_transferred),
        body,
        hash: None,
        resumed: false,
    }
}

/// Streams `local_path` in `FS_CHUNK_SIZE` chunks into `consume`, checking for byte-count overflow.
async fn stream_file_chunks(
    local_path: &Path,
    label: &str,
    mut consume: impl FnMut(&[u8]) -> Result<()>,
) -> Result<u64> {
    let mut file = tokio::fs::File::open(local_path)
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
        consume(&buf[..n])?;
        bytes_transferred = bytes_transferred
            .checked_add(n as u64)
            .with_context(|| format!("{label} byte count overflow"))?;
    }

    Ok(bytes_transferred)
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
            Method::Get => Self::execute_get(&local_path, request).await,
            Method::Put => Self::execute_put(&local_path, request).await,
            Method::Head => Self::execute_head(&local_path).await,
            Method::Delete => Self::execute_delete(&local_path).await,
            Method::Post => anyhow::bail!("POST is not supported by the file:// protocol"),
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
