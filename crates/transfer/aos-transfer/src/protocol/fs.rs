//! Local filesystem (file://) protocol implementation.
//!
//! Uses `tokio::fs` for async file operations. Supports:
//! - Async read/write with streaming chunks
//! - File copy with progress
//! - Atomic writes (write to temp file, rename)
//! - Conditional writes (`If-Match` / `If-None-Match: *`) evaluated under an
//!   exclusive sibling lock file; see [`super::conditional`]

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::conditional::{
    LOCK_POLL, LOCK_WAIT, WritePrecondition, content_version, lock_attempts, lock_file_contents,
    lock_file_name, lock_timeout_error, precondition_failed_result, written_result,
};
use super::{ByteStream, Protocol};
use crate::auth::Credential;
use crate::types::{Method, TransferBody, TransferOutput, TransferRequest, TransferResult};

/// Default upper bound for in-memory `file://` GET transfers (256 MiB) when
/// [`TransferRequest::maximum_bytes`] is not explicitly specified.
const DEFAULT_MAX_MEMORY_BYTES: u64 = 256 * 1024 * 1024;

/// Payload source for local filesystem `PUT` operations.
enum PutSource<'a> {
    Bytes(&'a [u8]),
    File(&'a Path),
}

/// Atomically replaces `destination` through a uniquely created sibling.
///
/// The temporary name includes the destination filename so concurrent sibling
/// transfers (such as `pack-<hash>.pack`, `.idx`, and `.bitmap`) never collide.
async fn atomic_write(destination: &Path, data: &[u8]) -> Result<()> {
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
async fn atomic_copy_file(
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
async fn conditional_write(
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

/// Chunk size for streaming file reads.
const FS_CHUNK_SIZE: usize = 64 * 1024; // 64KB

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_url() {
        let path = FsProtocol::parse_url("file:///tmp/test/file.txt").unwrap();
        assert_eq!(path, PathBuf::from("/tmp/test/file.txt"));
    }

    #[test]
    fn test_parse_url_invalid() {
        assert!(FsProtocol::parse_url("not-a-url").is_err());
    }

    #[tokio::test]
    async fn test_head_nonexistent() {
        let proto = FsProtocol::new();
        let request = TransferRequest::head("file:///tmp/nonexistent_aos_test_file_12345");
        let result = proto.execute(&request, None).await.unwrap();
        assert_eq!(result.status, 404);
    }

    #[tokio::test]
    async fn test_put_get_delete() {
        let dir = tempfile::TempDir::new().unwrap();
        let file_path = dir.path().join("test.txt");
        let url = format!("file://{}", file_path.display());

        let proto = FsProtocol::new();

        // PUT
        let put_req = TransferRequest::put(&url, b"hello world".to_vec());
        let result = proto.execute(&put_req, None).await.unwrap();
        assert_eq!(result.status, 200);
        assert_eq!(result.bytes_transferred, 11);

        // HEAD
        let head_req = TransferRequest::head(&url);
        let result = proto.execute(&head_req, None).await.unwrap();
        assert_eq!(result.status, 200);
        assert_eq!(result.content_length, Some(11));

        // GET
        let get_req = TransferRequest::get(&url);
        let result = proto.execute(&get_req, None).await.unwrap();
        assert_eq!(result.status, 200);
        assert_eq!(result.body.unwrap(), b"hello world");

        // DELETE
        let del_req = TransferRequest {
            url: url.clone(),
            method: crate::types::Method::Delete,
            headers: Vec::new(),
            body: None,
            hash: None,
            maximum_bytes: None,
            expected_size: None,
            resume: false,
            output: TransferOutput::Memory,
        };
        let result = proto.execute(&del_req, None).await.unwrap();
        assert_eq!(result.status, 204);

        // HEAD again (should be 404)
        let head_req = TransferRequest::head(&url);
        let result = proto.execute(&head_req, None).await.unwrap();
        assert_eq!(result.status, 404);
    }

    #[tokio::test]
    async fn concurrent_same_stem_puts_keep_distinct_bytes() {
        let dir = tempfile::TempDir::new().unwrap();
        let pack_path = dir.path().join("pack-deadbeef.pack");
        let bitmap_path = dir.path().join("pack-deadbeef.bitmap");
        let pack_url = format!("file://{}", pack_path.display());
        let bitmap_url = format!("file://{}", bitmap_path.display());
        let pack_bytes = vec![b'P'; 4 * 1024 * 1024];
        let bitmap_bytes = vec![b'B'; 4 * 1024 * 1024];
        let pack_request = TransferRequest::put(&pack_url, pack_bytes.clone());
        let bitmap_request = TransferRequest::put(&bitmap_url, bitmap_bytes.clone());
        let proto = FsProtocol::new();

        let (pack_result, bitmap_result) = tokio::join!(
            proto.execute(&pack_request, None),
            proto.execute(&bitmap_request, None),
        );
        assert_eq!(pack_result.unwrap().status, 200);
        assert_eq!(bitmap_result.unwrap().status, 200);
        assert_eq!(std::fs::read(pack_path).unwrap(), pack_bytes);
        assert_eq!(std::fs::read(bitmap_path).unwrap(), bitmap_bytes);
    }

    #[tokio::test]
    async fn test_stream_get() {
        use futures_util::StreamExt;

        let dir = tempfile::TempDir::new().unwrap();
        let file_path = dir.path().join("stream_test.txt");
        let content = "streaming content here";
        std::fs::write(&file_path, content).unwrap();

        let url = format!("file://{}", file_path.display());
        let proto = FsProtocol::new();

        let request = TransferRequest::get(&url);
        let (result, mut stream) = proto.stream(&request, None).await.unwrap();

        assert_eq!(result.status, 200);
        assert_eq!(result.content_length, Some(content.len() as u64));

        let mut collected = Vec::new();
        while let Some(chunk) = stream.next().await {
            collected.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(collected, content.as_bytes());
    }

    #[tokio::test]
    async fn conditional_put_creates_only_absent_files() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("channels/edge/generation");
        let url = format!("file://{}", path.display());
        let proto = FsProtocol::new();
        let create =
            || TransferRequest::put(&url, b"one".to_vec()).with_header("If-None-Match", "*");

        let created = proto.execute(&create(), None).await.unwrap();
        let refused = proto.execute(&create(), None).await.unwrap();

        assert_eq!(created.status, 200);
        assert_eq!(
            created.header("ETag"),
            Some(content_version(b"one").as_str())
        );
        assert_eq!(refused.status, 412);
        assert_eq!(
            refused.header("ETag"),
            Some(content_version(b"one").as_str())
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"one");
        assert!(!dir.path().join("channels/edge/.generation.lock").exists());
    }

    #[tokio::test]
    async fn conditional_put_replaces_only_the_expected_version() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("generation");
        std::fs::write(&path, b"one").unwrap();
        let url = format!("file://{}", path.display());
        let proto = FsProtocol::new();
        let current = content_version(b"one");

        let stale = TransferRequest::put(&url, b"two".to_vec()).with_header("If-Match", "stale");
        let fresh = TransferRequest::put(&url, b"two".to_vec()).with_header("If-Match", &current);
        let stale_result = proto.execute(&stale, None).await.unwrap();
        let fresh_result = proto.execute(&fresh, None).await.unwrap();

        assert_eq!(stale_result.status, 412);
        assert_eq!(stale_result.header("ETag"), Some(current.as_str()));
        assert_eq!(fresh_result.status, 200);
        assert_eq!(
            fresh_result.header("ETag"),
            Some(content_version(b"two").as_str())
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"two");
        assert!(!dir.path().join(".generation.lock").exists());
    }

    #[tokio::test]
    async fn conditional_put_fails_closed_while_another_writer_holds_the_lock() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("generation");
        let lock = dir.path().join(".generation.lock");
        std::fs::write(&lock, b"held elsewhere").unwrap();

        let error = conditional_write(
            &path,
            PutSource::Bytes(b"one"),
            &WritePrecondition::Absent,
            Duration::from_millis(150),
        )
        .await
        .unwrap_err();

        assert!(format!("{error:#}").contains("conditional-write lock"));
        assert!(!path.exists());
        assert_eq!(std::fs::read(&lock).unwrap(), b"held elsewhere");
    }

    #[test]
    fn parse_url_redacts_credentials_in_errors() {
        let secret = "file-url-secret";
        for bad_url in [
            format!("https://alice:{secret}@example.com/file.txt"),
            format!("file://alice:{secret}@:badport/tmp/a"),
        ] {
            let err = FsProtocol::parse_url(&bad_url).unwrap_err();
            let rendered = format!("{err:#}");
            assert!(
                !rendered.contains(secret),
                "file protocol error leaked credential: {rendered}"
            );
        }
    }

    #[tokio::test]
    async fn memory_get_enforces_maximum_bytes_bound() -> Result<()> {
        let dir = tempfile::TempDir::new()?;
        let source = dir.path().join("bounded.bin");
        let payload = vec![b'z'; 1024];
        std::fs::write(&source, &payload)?;
        let url = format!("file://{}", source.display());
        let proto = FsProtocol::new();

        let exact = TransferRequest::get(&url).with_maximum_bytes(1024);
        let ok = proto.execute(&exact, None).await?;
        assert_eq!(ok.status, 200);
        assert_eq!(ok.bytes_transferred, 1024);
        assert_eq!(ok.body.as_deref(), Some(payload.as_slice()));

        let too_small = TransferRequest::get(&url).with_maximum_bytes(1023);
        let err = match proto.execute(&too_small, None).await {
            Ok(_) => anyhow::bail!("expected oversized memory GET to be rejected"),
            Err(err) => err,
        };
        assert!(
            format!("{err:#}").contains("exceeds the 1023 byte limit"),
            "unexpected error: {err:#}"
        );

        Ok(())
    }

    #[tokio::test]
    async fn streaming_get_to_file_callback_and_sink() -> Result<()> {
        use std::sync::{Arc, Mutex};

        struct RecordingSink {
            bytes: Mutex<Vec<u8>>,
            chunks: Mutex<usize>,
            flushed: Mutex<bool>,
        }

        impl crate::types::TransferSink for RecordingSink {
            fn position(&self) -> Result<u64> {
                let guard = self
                    .bytes
                    .lock()
                    .map_err(|_| anyhow::anyhow!("sink lock poisoned"))?;
                Ok(guard.len() as u64)
            }

            fn write(&self, bytes: &[u8]) -> Result<()> {
                self.bytes
                    .lock()
                    .map_err(|_| anyhow::anyhow!("sink lock poisoned"))?
                    .extend_from_slice(bytes);
                *self
                    .chunks
                    .lock()
                    .map_err(|_| anyhow::anyhow!("sink lock poisoned"))? += 1;
                Ok(())
            }

            fn flush(&self) -> Result<()> {
                *self
                    .flushed
                    .lock()
                    .map_err(|_| anyhow::anyhow!("sink lock poisoned"))? = true;
                Ok(())
            }
        }

        let dir = tempfile::TempDir::new()?;
        let source = dir.path().join("multi-chunk.bin");
        // Larger than 2x FS_CHUNK_SIZE (64 KiB) to exercise multi-chunk streaming.
        let payload: Vec<u8> = (0..(FS_CHUNK_SIZE * 2 + 137))
            .map(|i| (i % 251) as u8)
            .collect();
        std::fs::write(&source, &payload)?;
        let url = format!("file://{}", source.display());
        let proto = FsProtocol::new();

        // TransferOutput::File
        let dest = dir.path().join("nested/copied.bin");
        let file_req = TransferRequest::get_to_file(&url, dest.clone());
        let file_res = proto.execute(&file_req, None).await?;
        assert_eq!(file_res.status, 200);
        assert_eq!(file_res.bytes_transferred, payload.len() as u64);
        assert!(file_res.body.is_none());
        assert_eq!(std::fs::read(&dest)?, payload);

        // TransferOutput::Callback
        let cb_bytes = Arc::new(Mutex::new(Vec::new()));
        let cb_chunks = Arc::new(Mutex::new(0usize));
        let cb_bytes_clone = Arc::clone(&cb_bytes);
        let cb_chunks_clone = Arc::clone(&cb_chunks);
        let mut cb_req = TransferRequest::get(&url);
        cb_req.output = TransferOutput::Callback(Box::new(move |chunk| {
            cb_bytes_clone
                .lock()
                .map_err(|_| anyhow::anyhow!("callback lock poisoned"))?
                .extend_from_slice(chunk);
            *cb_chunks_clone
                .lock()
                .map_err(|_| anyhow::anyhow!("callback lock poisoned"))? += 1;
            Ok(())
        }));
        let cb_res = proto.execute(&cb_req, None).await?;
        assert_eq!(cb_res.status, 200);
        assert_eq!(cb_res.bytes_transferred, payload.len() as u64);
        assert_eq!(
            *cb_bytes
                .lock()
                .map_err(|_| anyhow::anyhow!("callback lock poisoned"))?,
            payload
        );
        assert!(
            *cb_chunks
                .lock()
                .map_err(|_| anyhow::anyhow!("callback lock poisoned"))?
                >= 3
        );

        // TransferOutput::Sink
        let sink = Arc::new(RecordingSink {
            bytes: Mutex::new(Vec::new()),
            chunks: Mutex::new(0),
            flushed: Mutex::new(false),
        });
        let mut sink_req = TransferRequest::get(&url);
        sink_req.output = TransferOutput::Sink(sink.clone());
        let sink_res = proto.execute(&sink_req, None).await?;
        assert_eq!(sink_res.status, 200);
        assert_eq!(sink_res.bytes_transferred, payload.len() as u64);
        assert_eq!(
            *sink
                .bytes
                .lock()
                .map_err(|_| anyhow::anyhow!("sink lock poisoned"))?,
            payload
        );
        assert!(
            *sink
                .chunks
                .lock()
                .map_err(|_| anyhow::anyhow!("sink lock poisoned"))?
                >= 3
        );
        assert!(
            *sink
                .flushed
                .lock()
                .map_err(|_| anyhow::anyhow!("sink lock poisoned"))?
        );

        Ok(())
    }

    #[tokio::test]
    async fn streaming_put_file_unconditional_and_conditional() -> Result<()> {
        let dir = tempfile::TempDir::new()?;
        let src_one = dir.path().join("src-one.bin");
        let src_two = dir.path().join("src-two.bin");
        let payload_one: Vec<u8> = (0..(FS_CHUNK_SIZE + 512))
            .map(|i| (i % 199) as u8)
            .collect();
        let payload_two: Vec<u8> = (0..(FS_CHUNK_SIZE + 1024))
            .map(|i| (i % 173) as u8)
            .collect();
        std::fs::write(&src_one, &payload_one)?;
        std::fs::write(&src_two, &payload_two)?;

        let proto = FsProtocol::new();

        // Unconditional PUT from file
        let plain_dest = dir.path().join("out/plain.bin");
        let plain_url = format!("file://{}", plain_dest.display());
        let plain_res = proto
            .execute(
                &TransferRequest::put_file(&plain_url, src_one.clone()),
                None,
            )
            .await?;
        assert_eq!(plain_res.status, 200);
        assert_eq!(plain_res.bytes_transferred, payload_one.len() as u64);
        assert_eq!(std::fs::read(&plain_dest)?, payload_one);

        // Conditional PUT from file: If-None-Match: * then If-Match
        let cond_dest = dir.path().join("out/cond.bin");
        let cond_url = format!("file://{}", cond_dest.display());
        let create =
            TransferRequest::put_file(&cond_url, src_one.clone()).with_header("If-None-Match", "*");
        let created = proto.execute(&create, None).await?;
        assert_eq!(created.status, 200);
        assert_eq!(created.bytes_transferred, payload_one.len() as u64);
        let etag_one = content_version(&payload_one);
        assert_eq!(created.header("ETag"), Some(etag_one.as_str()));

        let refused = proto.execute(&create, None).await?;
        assert_eq!(refused.status, 412);
        assert_eq!(refused.header("ETag"), Some(etag_one.as_str()));

        let update =
            TransferRequest::put_file(&cond_url, src_two).with_header("If-Match", &etag_one);
        let updated = proto.execute(&update, None).await?;
        assert_eq!(updated.status, 200);
        assert_eq!(updated.bytes_transferred, payload_two.len() as u64);
        assert_eq!(
            updated.header("ETag"),
            Some(content_version(&payload_two).as_str())
        );
        assert_eq!(std::fs::read(&cond_dest)?, payload_two);

        Ok(())
    }
}
