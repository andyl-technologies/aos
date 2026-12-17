//! Terrane REAPI v2 CAS-backed [`FetchBlobStore`] with local L1 disk
//! materialization for `SCM_RIGHTS` read-only file-descriptor handoff.
//!
//! [`TerraneFetchBlobStore`] composes:
//! - a bounded local L1 [`DiskFetchBlobStore`] (streaming downloads directly to
//!   disk and materializing read-only inodes for `SCM_RIGHTS` handoff), and
//! - a pluggable, mockable L2 [`TerraneCasBackend`] talking to `terraned`'s
//!   domain-partitioned REAPI v2 CAS and ActionCache over a Unix domain socket
//!   ([`H2UnixTerraneCasBackend`]) or an in-memory backend
//!   ([`MemoryTerraneCasBackend`]) in tests.
//!
//! # Zero full-blob RAM buffering
//!
//! - Uploads (`TerraneBlobWriter::commit` / `put_blob_from_file`) stream
//!   `google.bytestream.ByteStream/Write` directly from the committed on-disk
//!   file in `256 KiB` chunks while respecting `h2` `poll_capacity` flow
//!   control.
//! - Downloads (`get_blob_to_writer` / `TerraneFetchBlobStore::get_verified`)
//!   stream `google.bytestream.ByteStream/Read` incrementally through a bounded
//!   streaming gRPC frame decoder directly into `DiskFetchBlobStore::begin_write`
//!   while computing SHA-256, SHA-512, and BLAKE3 digests on the fly.
//! - Every connect, handshake, header, frame read/write, and trailer step is
//!   bounded by a configurable RPC timeout (`DEFAULT_TERRANE_RPC_TIMEOUT`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::Request;
use prost::Message as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256, Sha512};
use tokio::io::AsyncReadExt as _;
use tokio::net::UnixStream;
use tokio::sync::RwLock;

use super::fetch::DEFAULT_MAX_FETCH_BYTES;
use super::store::DiskFetchBlobStore;
use super::traits::{
    BoxFuture, FetchBlobRef, FetchBlobStore, FetchBlobWriter, FetchDigest, OpenedVerifiedBlob,
    ProxyError,
};

/// Streaming chunk size for `ByteStream.Write` uploads (`256 KiB`).
const BYTESTREAM_CHUNK_BYTES: usize = 256 * 1024;

/// Maximum response payload accepted for unary metadata RPCs (`4 MiB`).
const MAX_UNARY_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum single gRPC message frame size accepted on `ByteStream.Read` (`8 MiB`).
const MAX_GRPC_STREAM_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Default connect / per-step RPC timeout for `H2UnixTerraneCasBackend` (`30 s`).
pub const DEFAULT_TERRANE_RPC_TIMEOUT: Duration = Duration::from_secs(30);

const GRPC_OK: i32 = 0;
const GRPC_NOT_FOUND: i32 = 5;
const DIGEST_FUNCTION_SHA256: i32 = 1;

static WRITE_UUID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Verified multi-hash index record stored in `terraned`'s domain-partitioned
/// ActionCache so `sha256`, `sha512`, and `blake3` lookups all resolve to the
/// same canonical SHA-256 CAS blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerraneBlobIndexEntry {
    /// Exact byte length of the verified raw blob.
    pub size: u64,
    /// Lowercase 64-hex SHA-256 digest (also the REAPI CAS key).
    pub sha256: String,
    /// Lowercase 128-hex SHA-512 digest.
    pub sha512: String,
    /// Lowercase 64-hex BLAKE3 digest.
    pub blake3: String,
}

/// Cryptographic digests and exact byte count computed on the fly while
/// streaming a blob from L2 Terrane CAS into a local [`FetchBlobWriter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamedBlobHashes {
    /// Total payload bytes streamed into the writer.
    pub size: u64,
    /// Computed SHA-256 digest.
    pub sha256: [u8; 32],
    /// Computed SHA-512 digest.
    pub sha512: [u8; 64],
    /// Computed BLAKE3 digest.
    pub blake3: [u8; 32],
}

/// Pluggable L2 Terrane REAPI v2 CAS + index backend used by
/// [`TerraneFetchBlobStore`].
pub trait TerraneCasBackend: Send + Sync {
    /// Reads a raw blob by SHA-256 hex digest and size from `domain`'s CAS.
    fn get_blob<'a>(
        &'a self,
        domain: &'a str,
        sha256_hex: &'a str,
        size: i64,
    ) -> BoxFuture<'a, Result<Option<Bytes>, ProxyError>>;

    /// Stores a raw in-memory blob under `(domain, sha256_hex)` in CAS.
    fn put_blob<'a>(
        &'a self,
        domain: &'a str,
        sha256_hex: &'a str,
        data: Bytes,
    ) -> BoxFuture<'a, Result<(), ProxyError>>;

    /// Streams a committed on-disk blob file directly into L2 CAS without
    /// buffering the whole file in RAM.
    fn put_blob_from_file<'a>(
        &'a self,
        domain: &'a str,
        sha256_hex: &'a str,
        path: &'a Path,
        size: u64,
    ) -> BoxFuture<'a, Result<(), ProxyError>>;

    /// Streams a blob from L2 CAS directly into `writer` while computing
    /// SHA-256, SHA-512, and BLAKE3 digests on the fly and enforcing `max_bytes`.
    fn get_blob_to_writer<'a>(
        &'a self,
        domain: &'a str,
        sha256_hex: &'a str,
        size: i64,
        max_bytes: u64,
        writer: &'a mut (dyn FetchBlobWriter + Send),
    ) -> BoxFuture<'a, Result<Option<StreamedBlobHashes>, ProxyError>>;

    /// Looks up the multi-hash index record for `(domain, digest)`.
    fn get_index_entry<'a>(
        &'a self,
        domain: &'a str,
        digest: &'a FetchDigest,
    ) -> BoxFuture<'a, Result<Option<TerraneBlobIndexEntry>, ProxyError>>;

    /// Records the multi-hash index record for `(domain, digest)`.
    fn put_index_entry<'a>(
        &'a self,
        domain: &'a str,
        digest: &'a FetchDigest,
        entry: &'a TerraneBlobIndexEntry,
    ) -> BoxFuture<'a, Result<(), ProxyError>>;
}

/// Deterministic, domain-partitioned in-memory [`TerraneCasBackend`] for unit
/// and integration tests.
#[derive(Debug, Default, Clone)]
pub struct MemoryTerraneCasBackend {
    blobs: Arc<RwLock<BTreeMap<(String, String), Bytes>>>,
    indices: Arc<RwLock<BTreeMap<(String, FetchDigest), TerraneBlobIndexEntry>>>,
}

impl MemoryTerraneCasBackend {
    /// Creates an empty in-memory Terrane CAS backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of distinct `(domain, sha256)` blobs currently stored.
    pub async fn blob_count(&self) -> usize {
        self.blobs.read().await.len()
    }

    /// Returns `true` if `(domain, sha256_hex)` is present in CAS.
    pub async fn has_blob(&self, domain: &str, sha256_hex: &str) -> bool {
        self.blobs
            .read()
            .await
            .contains_key(&(domain.to_string(), sha256_hex.to_string()))
    }
}

impl TerraneCasBackend for MemoryTerraneCasBackend {
    fn get_blob<'a>(
        &'a self,
        domain: &'a str,
        sha256_hex: &'a str,
        _size: i64,
    ) -> BoxFuture<'a, Result<Option<Bytes>, ProxyError>> {
        let key = (domain.to_string(), sha256_hex.to_string());
        Box::pin(async move { Ok(self.blobs.read().await.get(&key).cloned()) })
    }

    fn put_blob<'a>(
        &'a self,
        domain: &'a str,
        sha256_hex: &'a str,
        data: Bytes,
    ) -> BoxFuture<'a, Result<(), ProxyError>> {
        let key = (domain.to_string(), sha256_hex.to_string());
        Box::pin(async move {
            self.blobs.write().await.insert(key, data);
            Ok(())
        })
    }

    fn put_blob_from_file<'a>(
        &'a self,
        domain: &'a str,
        sha256_hex: &'a str,
        path: &'a Path,
        _size: u64,
    ) -> BoxFuture<'a, Result<(), ProxyError>> {
        let key = (domain.to_string(), sha256_hex.to_string());
        let path_owned = path.to_path_buf();
        Box::pin(async move {
            let raw = tokio::fs::read(&path_owned)
                .await
                .map_err(|err| ProxyError::Storage {
                    message: format!("read blob {}: {err}", path_owned.display()),
                })?;
            self.blobs.write().await.insert(key, Bytes::from(raw));
            Ok(())
        })
    }

    fn get_blob_to_writer<'a>(
        &'a self,
        domain: &'a str,
        sha256_hex: &'a str,
        _size: i64,
        max_bytes: u64,
        writer: &'a mut (dyn FetchBlobWriter + Send),
    ) -> BoxFuture<'a, Result<Option<StreamedBlobHashes>, ProxyError>> {
        let key = (domain.to_string(), sha256_hex.to_string());
        Box::pin(async move {
            let Some(data) = self.blobs.read().await.get(&key).cloned() else {
                return Ok(None);
            };
            let mut sha256_h = Sha256::new();
            let mut sha512_h = Sha512::new();
            let mut blake3_h = blake3::Hasher::new();
            let mut total = 0u64;

            for chunk in data.chunks(BYTESTREAM_CHUNK_BYTES) {
                total = total.saturating_add(chunk.len() as u64);
                if total > max_bytes {
                    return Err(ProxyError::SizeLimitExceeded { max_bytes });
                }
                sha256_h.update(chunk);
                sha512_h.update(chunk);
                blake3_h.update(chunk);
                writer.write_chunk(chunk).await?;
            }

            Ok(Some(StreamedBlobHashes {
                size: total,
                sha256: sha256_h.finalize().into(),
                sha512: sha512_h.finalize().into(),
                blake3: *blake3_h.finalize().as_bytes(),
            }))
        })
    }

    fn get_index_entry<'a>(
        &'a self,
        domain: &'a str,
        digest: &'a FetchDigest,
    ) -> BoxFuture<'a, Result<Option<TerraneBlobIndexEntry>, ProxyError>> {
        let key = (domain.to_string(), digest.clone());
        Box::pin(async move { Ok(self.indices.read().await.get(&key).cloned()) })
    }

    fn put_index_entry<'a>(
        &'a self,
        domain: &'a str,
        digest: &'a FetchDigest,
        entry: &'a TerraneBlobIndexEntry,
    ) -> BoxFuture<'a, Result<(), ProxyError>> {
        let key = (domain.to_string(), digest.clone());
        let val = entry.clone();
        Box::pin(async move {
            self.indices.write().await.insert(key, val);
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------
// Minimal REAPI v2 + ByteStream protobuf wire types (self-contained)
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, prost::Message)]
struct ReapiDigest {
    #[prost(string, tag = "1")]
    hash: String,
    #[prost(int64, tag = "2")]
    size_bytes: i64,
}

#[derive(Clone, PartialEq, prost::Message)]
struct GetActionResultReq {
    #[prost(string, tag = "1")]
    instance_name: String,
    #[prost(message, optional, tag = "2")]
    action_digest: Option<ReapiDigest>,
    #[prost(bool, tag = "3")]
    inline_stdout: bool,
    #[prost(int32, tag = "6")]
    digest_function: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ActionResultMsg {
    #[prost(bytes = "vec", tag = "5")]
    stdout_raw: Vec<u8>,
    #[prost(int32, tag = "4")]
    exit_code: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct UpdateActionResultReq {
    #[prost(string, tag = "1")]
    instance_name: String,
    #[prost(message, optional, tag = "2")]
    action_digest: Option<ReapiDigest>,
    #[prost(message, optional, tag = "3")]
    action_result: Option<ActionResultMsg>,
    #[prost(int32, tag = "5")]
    digest_function: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ByteStreamReadReq {
    #[prost(string, tag = "1")]
    resource_name: String,
    #[prost(int64, tag = "2")]
    read_offset: i64,
    #[prost(int64, tag = "3")]
    read_limit: i64,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ByteStreamReadResp {
    #[prost(bytes = "vec", tag = "10")]
    data: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ByteStreamWriteReq {
    #[prost(string, tag = "1")]
    resource_name: String,
    #[prost(int64, tag = "2")]
    write_offset: i64,
    #[prost(bool, tag = "3")]
    finish_write: bool,
    #[prost(bytes = "vec", tag = "10")]
    data: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ByteStreamWriteResp {
    #[prost(int64, tag = "1")]
    committed_size: i64,
}

fn encode_grpc_frame<M: prost::Message>(msg: &M) -> Result<Bytes, ProxyError> {
    let body = msg.encode_to_vec();
    let len = u32::try_from(body.len()).map_err(|_| ProxyError::Storage {
        message: "gRPC frame exceeds u32 length".to_string(),
    })?;
    let mut out = BytesMut::with_capacity(5 + body.len());
    out.extend_from_slice(&[0u8]);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out.freeze())
}

fn decode_grpc_frames(raw: &[u8]) -> Result<Vec<Vec<u8>>, ProxyError> {
    let mut decoder = GrpcFrameDecoder::new(MAX_UNARY_RESPONSE_BYTES);
    decoder.push(raw);
    let mut frames = Vec::new();
    while let Some(frame) = decoder.next_frame()? {
        frames.push(frame.to_vec());
    }
    decoder.finish()?;
    Ok(frames)
}

/// Incremental, bounded gRPC length-prefixed frame decoder so large
/// `ByteStream.Read` streams never buffer an entire blob in RAM.
pub(crate) struct GrpcFrameDecoder {
    buf: BytesMut,
    max_frame_bytes: usize,
}

impl GrpcFrameDecoder {
    pub(crate) fn new(max_frame_bytes: usize) -> Self {
        Self {
            buf: BytesMut::new(),
            max_frame_bytes,
        }
    }

    pub(crate) fn push(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    pub(crate) fn next_frame(&mut self) -> Result<Option<Bytes>, ProxyError> {
        if self.buf.len() < 5 {
            return Ok(None);
        }
        if self.buf[0] != 0 {
            return Err(ProxyError::Storage {
                message: format!("unsupported gRPC compression flag {}", self.buf[0]),
            });
        }
        let len = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
        if len > self.max_frame_bytes {
            return Err(ProxyError::Storage {
                message: format!(
                    "gRPC frame length {len} exceeds {} byte limit",
                    self.max_frame_bytes
                ),
            });
        }
        let needed = 5usize.saturating_add(len);
        if self.buf.len() < needed {
            return Ok(None);
        }
        let _ = self.buf.split_to(5);
        let payload = self.buf.split_to(len).freeze();
        Ok(Some(payload))
    }

    pub(crate) fn finish(&self) -> Result<(), ProxyError> {
        if !self.buf.is_empty() {
            return Err(ProxyError::Storage {
                message: format!(
                    "truncated gRPC frame ({} trailing bytes remaining)",
                    self.buf.len()
                ),
            });
        }
        Ok(())
    }
}

fn index_action_digest(digest: &FetchDigest) -> ReapiDigest {
    let key = format!(
        "aos-net-proxy-fetch-index:v1:{}:{}",
        digest.alg().as_str(),
        digest.to_hex()
    );
    let hash = hex::encode(Sha256::digest(key.as_bytes()));
    ReapiDigest {
        hash,
        size_bytes: i64::try_from(key.len()).unwrap_or(0),
    }
}

async fn send_h2_bytes(
    send_stream: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    end_of_stream: bool,
    timeout: Duration,
) -> Result<(), ProxyError> {
    if data.is_empty() {
        send_stream
            .send_data(Bytes::new(), end_of_stream)
            .map_err(|e| ProxyError::Storage {
                message: format!("send empty h2 frame: {e}"),
            })?;
        return Ok(());
    }
    while !data.is_empty() {
        send_stream.reserve_capacity(data.len());
        let cap = tokio::time::timeout(
            timeout,
            std::future::poll_fn(|cx| send_stream.poll_capacity(cx)),
        )
        .await
        .map_err(|_| ProxyError::Timeout {
            stage: "terrane_write".to_string(),
        })?
        .ok_or_else(|| ProxyError::Storage {
            message: "h2 send stream closed unexpectedly".to_string(),
        })?
        .map_err(|e| ProxyError::Storage {
            message: format!("h2 poll_capacity: {e}"),
        })?;
        if cap == 0 {
            continue;
        }
        let take = cap.min(data.len());
        let chunk = data.split_to(take);
        let eos = end_of_stream && data.is_empty();
        send_stream
            .send_data(chunk, eos)
            .map_err(|e| ProxyError::Storage {
                message: format!("send h2 data: {e}"),
            })?;
    }
    Ok(())
}

fn extract_grpc_status(
    header_status: Option<i32>,
    header_msg: String,
    trailers: Option<http::HeaderMap>,
) -> (i32, String) {
    let status = trailers
        .as_ref()
        .and_then(|t| t.get("grpc-status"))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i32>().ok())
        .or(header_status)
        .unwrap_or(GRPC_OK);
    let message = trailers
        .as_ref()
        .and_then(|t| t.get("grpc-message"))
        .and_then(|v| v.to_str().ok())
        .map_or(header_msg, str::to_string);
    (status, message)
}

/// Production HTTP/2 gRPC [`TerraneCasBackend`] talking to `terraned`'s
/// domain-partitioned REAPI v2 Unix socket with zero full-blob RAM buffering
/// and bounded RPC timeouts.
#[derive(Debug, Clone)]
pub struct H2UnixTerraneCasBackend {
    socket_path: PathBuf,
    rpc_timeout: Duration,
}

impl H2UnixTerraneCasBackend {
    /// Creates a new HTTP/2 gRPC backend targeting `socket_path` with
    /// [`DEFAULT_TERRANE_RPC_TIMEOUT`].
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            rpc_timeout: DEFAULT_TERRANE_RPC_TIMEOUT,
        }
    }

    /// Overrides the connect and per-step RPC timeout.
    #[must_use]
    pub const fn with_rpc_timeout(mut self, timeout: Duration) -> Self {
        self.rpc_timeout = timeout;
        self
    }

    async fn open_h2_stream(
        &self,
        path: &str,
    ) -> Result<(h2::client::ResponseFuture, h2::SendStream<Bytes>), ProxyError> {
        let stream = tokio::time::timeout(self.rpc_timeout, UnixStream::connect(&self.socket_path))
            .await
            .map_err(|_| ProxyError::Timeout {
                stage: "terrane_connect".to_string(),
            })?
            .map_err(|e| ProxyError::Storage {
                message: format!("connect terrane REAPI {}: {e}", self.socket_path.display()),
            })?;
        let (mut send_req, conn) =
            tokio::time::timeout(self.rpc_timeout, h2::client::handshake(stream))
                .await
                .map_err(|_| ProxyError::Timeout {
                    stage: "terrane_handshake".to_string(),
                })?
                .map_err(|e| ProxyError::Storage {
                    message: format!("terrane REAPI h2 handshake: {e}"),
                })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method(http::Method::POST)
            .uri(format!("http://localhost{path}"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .map_err(|e| ProxyError::Storage {
                message: format!("build h2 request: {e}"),
            })?;

        send_req
            .send_request(req, false)
            .map_err(|e| ProxyError::Storage {
                message: format!("send h2 request {path}: {e}"),
            })
    }

    async fn read_unary_response(
        &self,
        path: &str,
        resp_fut: h2::client::ResponseFuture,
    ) -> Result<(i32, String, Vec<u8>), ProxyError> {
        let resp = tokio::time::timeout(self.rpc_timeout, resp_fut)
            .await
            .map_err(|_| ProxyError::Timeout {
                stage: "terrane_headers".to_string(),
            })?
            .map_err(|e| ProxyError::Storage {
                message: format!("await h2 response {path}: {e}"),
            })?;
        let header_status = resp
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<i32>().ok());
        let header_msg = resp
            .headers()
            .get("grpc-message")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();

        let mut recv_body = resp.into_body();
        let mut raw = Vec::new();
        while let Some(chunk_res) = tokio::time::timeout(self.rpc_timeout, recv_body.data())
            .await
            .map_err(|_| ProxyError::Timeout {
                stage: "terrane_read".to_string(),
            })?
        {
            let chunk = chunk_res.map_err(|e| ProxyError::Storage {
                message: format!("read h2 data {path}: {e}"),
            })?;
            if raw.len().saturating_add(chunk.len()) > MAX_UNARY_RESPONSE_BYTES {
                return Err(ProxyError::SizeLimitExceeded {
                    max_bytes: MAX_UNARY_RESPONSE_BYTES as u64,
                });
            }
            raw.extend_from_slice(&chunk);
            let _ = recv_body.flow_control().release_capacity(chunk.len());
        }
        let trailers = tokio::time::timeout(self.rpc_timeout, recv_body.trailers())
            .await
            .map_err(|_| ProxyError::Timeout {
                stage: "terrane_trailers".to_string(),
            })?
            .map_err(|e| ProxyError::Storage {
                message: format!("read h2 trailers {path}: {e}"),
            })?;
        let (status, message) = extract_grpc_status(header_status, header_msg, trailers);
        Ok((status, message, raw))
    }

    async fn call_h2_unary(
        &self,
        path: &str,
        request_frame: Bytes,
    ) -> Result<(i32, String, Vec<u8>), ProxyError> {
        let (resp_fut, mut send_stream) = self.open_h2_stream(path).await?;
        send_h2_bytes(&mut send_stream, request_frame, true, self.rpc_timeout).await?;
        self.read_unary_response(path, resp_fut).await
    }

    fn upload_resource_name(domain: &str, sha256_hex: &str, size: i64) -> String {
        let seq = WRITE_UUID_SEQ.fetch_add(1, Ordering::Relaxed);
        if domain.is_empty() {
            format!(
                "uploads/np-{}-{seq}/blobs/{sha256_hex}/{size}",
                std::process::id()
            )
        } else {
            format!(
                "{domain}/uploads/np-{}-{seq}/blobs/{sha256_hex}/{size}",
                std::process::id()
            )
        }
    }

    fn verify_write_response(
        status: i32,
        message: &str,
        raw: &[u8],
        expected_size: i64,
    ) -> Result<(), ProxyError> {
        if status != GRPC_OK {
            return Err(ProxyError::Storage {
                message: format!("ByteStream.Write failed (status {status}): {message}"),
            });
        }
        let resp_frames = decode_grpc_frames(raw)?;
        if let Some(first) = resp_frames.first() {
            let resp =
                ByteStreamWriteResp::decode(first.as_slice()).map_err(|e| ProxyError::Storage {
                    message: format!("decode ByteStreamWriteResp: {e}"),
                })?;
            if resp.committed_size != expected_size {
                return Err(ProxyError::Storage {
                    message: format!(
                        "ByteStream.Write committed size mismatch: expected {expected_size}, got {}",
                        resp.committed_size
                    ),
                });
            }
        }
        Ok(())
    }
}

impl TerraneCasBackend for H2UnixTerraneCasBackend {
    fn get_blob<'a>(
        &'a self,
        domain: &'a str,
        sha256_hex: &'a str,
        size: i64,
    ) -> BoxFuture<'a, Result<Option<Bytes>, ProxyError>> {
        let dom = domain.to_string();
        let hash = sha256_hex.to_string();
        Box::pin(async move {
            let max_bytes = u64::try_from(size)
                .ok()
                .map_or(MAX_UNARY_RESPONSE_BYTES as u64, |n| {
                    n.min(MAX_UNARY_RESPONSE_BYTES as u64)
                });
            let mut collector = VecBlobWriter {
                buf: Vec::new(),
                max_bytes,
            };
            let res = self
                .get_blob_to_writer(&dom, &hash, size, max_bytes, &mut collector)
                .await?;
            Ok(res.map(|_| Bytes::from(collector.buf)))
        })
    }

    fn put_blob<'a>(
        &'a self,
        domain: &'a str,
        sha256_hex: &'a str,
        data: Bytes,
    ) -> BoxFuture<'a, Result<(), ProxyError>> {
        let dom = domain.to_string();
        let hash = sha256_hex.to_string();
        Box::pin(async move {
            let size = i64::try_from(data.len()).map_err(|_| ProxyError::Storage {
                message: "blob size exceeds i64".to_string(),
            })?;
            let resource = Self::upload_resource_name(&dom, &hash, size);
            let path = "/google.bytestream.ByteStream/Write";
            let (resp_fut, mut send_stream) = self.open_h2_stream(path).await?;

            if data.is_empty() {
                let frame = encode_grpc_frame(&ByteStreamWriteReq {
                    resource_name: resource,
                    write_offset: 0,
                    finish_write: true,
                    data: Vec::new(),
                })?;
                send_h2_bytes(&mut send_stream, frame, true, self.rpc_timeout).await?;
            } else {
                let mut offset = 0usize;
                while offset < data.len() {
                    let end = (offset + BYTESTREAM_CHUNK_BYTES).min(data.len());
                    let finish = end == data.len();
                    let frame = encode_grpc_frame(&ByteStreamWriteReq {
                        resource_name: if offset == 0 {
                            resource.clone()
                        } else {
                            String::new()
                        },
                        write_offset: i64::try_from(offset).unwrap_or(i64::MAX),
                        finish_write: finish,
                        data: data[offset..end].to_vec(),
                    })?;
                    send_h2_bytes(&mut send_stream, frame, finish, self.rpc_timeout).await?;
                    offset = end;
                }
            }

            let (status, message, raw) = self.read_unary_response(path, resp_fut).await?;
            Self::verify_write_response(status, &message, &raw, size)
        })
    }

    fn put_blob_from_file<'a>(
        &'a self,
        domain: &'a str,
        sha256_hex: &'a str,
        file_path: &'a Path,
        size: u64,
    ) -> BoxFuture<'a, Result<(), ProxyError>> {
        let dom = domain.to_string();
        let hash = sha256_hex.to_string();
        let path_owned = file_path.to_path_buf();
        Box::pin(async move {
            let size_i64 = i64::try_from(size).map_err(|_| ProxyError::Storage {
                message: format!("blob size {size} exceeds i64"),
            })?;
            let mut file =
                tokio::fs::File::open(&path_owned)
                    .await
                    .map_err(|err| ProxyError::Storage {
                        message: format!("open blob {}: {err}", path_owned.display()),
                    })?;

            let resource = Self::upload_resource_name(&dom, &hash, size_i64);
            let rpc_path = "/google.bytestream.ByteStream/Write";
            let (resp_fut, mut send_stream) = self.open_h2_stream(rpc_path).await?;

            if size == 0 {
                let frame = encode_grpc_frame(&ByteStreamWriteReq {
                    resource_name: resource,
                    write_offset: 0,
                    finish_write: true,
                    data: Vec::new(),
                })?;
                send_h2_bytes(&mut send_stream, frame, true, self.rpc_timeout).await?;
            } else {
                let mut buf = vec![0u8; BYTESTREAM_CHUNK_BYTES];
                let mut offset = 0u64;
                while offset < size {
                    let remaining = (size - offset) as usize;
                    let want = remaining.min(BYTESTREAM_CHUNK_BYTES);
                    let n =
                        file.read(&mut buf[..want])
                            .await
                            .map_err(|err| ProxyError::Storage {
                                message: format!("read blob {}: {err}", path_owned.display()),
                            })?;
                    if n == 0 {
                        return Err(ProxyError::Storage {
                            message: format!(
                                "unexpected EOF reading {} at offset {offset}/{size}",
                                path_owned.display()
                            ),
                        });
                    }
                    let next_offset = offset.saturating_add(n as u64);
                    let finish = next_offset == size;
                    let frame = encode_grpc_frame(&ByteStreamWriteReq {
                        resource_name: if offset == 0 {
                            resource.clone()
                        } else {
                            String::new()
                        },
                        write_offset: i64::try_from(offset).unwrap_or(i64::MAX),
                        finish_write: finish,
                        data: buf[..n].to_vec(),
                    })?;
                    send_h2_bytes(&mut send_stream, frame, finish, self.rpc_timeout).await?;
                    offset = next_offset;
                }
            }

            let (status, message, raw) = self.read_unary_response(rpc_path, resp_fut).await?;
            Self::verify_write_response(status, &message, &raw, size_i64)
        })
    }

    fn get_blob_to_writer<'a>(
        &'a self,
        domain: &'a str,
        sha256_hex: &'a str,
        size: i64,
        max_bytes: u64,
        writer: &'a mut (dyn FetchBlobWriter + Send),
    ) -> BoxFuture<'a, Result<Option<StreamedBlobHashes>, ProxyError>> {
        let dom = domain.to_string();
        let hash = sha256_hex.to_string();
        Box::pin(async move {
            let resource = if dom.is_empty() {
                format!("blobs/{hash}/{size}")
            } else {
                format!("{dom}/blobs/{hash}/{size}")
            };
            let req = ByteStreamReadReq {
                resource_name: resource,
                read_offset: 0,
                read_limit: 0,
            };
            let req_frame = encode_grpc_frame(&req)?;
            let rpc_path = "/google.bytestream.ByteStream/Read";
            let (resp_fut, mut send_stream) = self.open_h2_stream(rpc_path).await?;
            send_h2_bytes(&mut send_stream, req_frame, true, self.rpc_timeout).await?;

            let resp = tokio::time::timeout(self.rpc_timeout, resp_fut)
                .await
                .map_err(|_| ProxyError::Timeout {
                    stage: "terrane_headers".to_string(),
                })?
                .map_err(|e| ProxyError::Storage {
                    message: format!("await h2 response {rpc_path}: {e}"),
                })?;
            let header_status = resp
                .headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<i32>().ok());
            let header_msg = resp
                .headers()
                .get("grpc-message")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            if header_status == Some(GRPC_NOT_FOUND) {
                return Ok(None);
            }

            let mut recv_body = resp.into_body();
            let mut decoder = GrpcFrameDecoder::new(MAX_GRPC_STREAM_FRAME_BYTES);
            let mut sha256_h = Sha256::new();
            let mut sha512_h = Sha512::new();
            let mut blake3_h = blake3::Hasher::new();
            let mut total_bytes = 0u64;

            while let Some(chunk_res) = tokio::time::timeout(self.rpc_timeout, recv_body.data())
                .await
                .map_err(|_| ProxyError::Timeout {
                    stage: "terrane_read".to_string(),
                })?
            {
                let chunk = chunk_res.map_err(|e| ProxyError::Storage {
                    message: format!("read h2 data {rpc_path}: {e}"),
                })?;
                let chunk_len = chunk.len();
                decoder.push(&chunk);
                let _ = recv_body.flow_control().release_capacity(chunk_len);

                while let Some(frame) = decoder.next_frame()? {
                    let msg = ByteStreamReadResp::decode(frame.as_ref()).map_err(|e| {
                        ProxyError::Storage {
                            message: format!("decode ByteStreamReadResp: {e}"),
                        }
                    })?;
                    if !msg.data.is_empty() {
                        total_bytes = total_bytes.saturating_add(msg.data.len() as u64);
                        if total_bytes > max_bytes {
                            return Err(ProxyError::SizeLimitExceeded { max_bytes });
                        }
                        sha256_h.update(&msg.data);
                        sha512_h.update(&msg.data);
                        blake3_h.update(&msg.data);
                        writer.write_chunk(&msg.data).await?;
                    }
                }
            }

            let trailers = tokio::time::timeout(self.rpc_timeout, recv_body.trailers())
                .await
                .map_err(|_| ProxyError::Timeout {
                    stage: "terrane_trailers".to_string(),
                })?
                .map_err(|e| ProxyError::Storage {
                    message: format!("read h2 trailers {rpc_path}: {e}"),
                })?;
            let (status, message) = extract_grpc_status(header_status, header_msg, trailers);
            if status == GRPC_NOT_FOUND {
                return Ok(None);
            }
            if status != GRPC_OK {
                return Err(ProxyError::Storage {
                    message: format!("ByteStream.Read failed (status {status}): {message}"),
                });
            }
            decoder.finish()?;

            Ok(Some(StreamedBlobHashes {
                size: total_bytes,
                sha256: sha256_h.finalize().into(),
                sha512: sha512_h.finalize().into(),
                blake3: *blake3_h.finalize().as_bytes(),
            }))
        })
    }

    fn get_index_entry<'a>(
        &'a self,
        domain: &'a str,
        digest: &'a FetchDigest,
    ) -> BoxFuture<'a, Result<Option<TerraneBlobIndexEntry>, ProxyError>> {
        let dom = domain.to_string();
        let action_digest = index_action_digest(digest);
        Box::pin(async move {
            let req = GetActionResultReq {
                instance_name: dom,
                action_digest: Some(action_digest),
                inline_stdout: true,
                digest_function: DIGEST_FUNCTION_SHA256,
            };
            let frame = encode_grpc_frame(&req)?;
            let (status, message, raw) = self
                .call_h2_unary(
                    "/build.bazel.remote.execution.v2.ActionCache/GetActionResult",
                    frame,
                )
                .await?;
            if status == GRPC_NOT_FOUND {
                return Ok(None);
            }
            if status != GRPC_OK {
                return Err(ProxyError::Storage {
                    message: format!("GetActionResult failed (status {status}): {message}"),
                });
            }
            let frames = decode_grpc_frames(&raw)?;
            let Some(first) = frames.first() else {
                return Ok(None);
            };
            let ar =
                ActionResultMsg::decode(first.as_slice()).map_err(|e| ProxyError::Storage {
                    message: format!("decode ActionResult: {e}"),
                })?;
            if ar.stdout_raw.is_empty() {
                return Ok(None);
            }
            match serde_json::from_slice::<TerraneBlobIndexEntry>(&ar.stdout_raw) {
                Ok(entry) => Ok(Some(entry)),
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "corrupt TerraneBlobIndexEntry in L2 ActionCache; treating as cache miss"
                    );
                    Ok(None)
                }
            }
        })
    }

    fn put_index_entry<'a>(
        &'a self,
        domain: &'a str,
        digest: &'a FetchDigest,
        entry: &'a TerraneBlobIndexEntry,
    ) -> BoxFuture<'a, Result<(), ProxyError>> {
        let dom = domain.to_string();
        let action_digest = index_action_digest(digest);
        let payload = serde_json::to_vec(entry);
        Box::pin(async move {
            let stdout_raw = payload.map_err(|e| ProxyError::Storage {
                message: format!("serialize TerraneBlobIndexEntry: {e}"),
            })?;
            let req = UpdateActionResultReq {
                instance_name: dom,
                action_digest: Some(action_digest),
                action_result: Some(ActionResultMsg {
                    stdout_raw,
                    exit_code: 0,
                }),
                digest_function: DIGEST_FUNCTION_SHA256,
            };
            let frame = encode_grpc_frame(&req)?;
            let (status, message, _raw) = self
                .call_h2_unary(
                    "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
                    frame,
                )
                .await?;
            if status != GRPC_OK {
                return Err(ProxyError::Storage {
                    message: format!("UpdateActionResult failed (status {status}): {message}"),
                });
            }
            Ok(())
        })
    }
}

struct VecBlobWriter {
    buf: Vec<u8>,
    max_bytes: u64,
}

impl FetchBlobWriter for VecBlobWriter {
    fn write_chunk<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), ProxyError>> {
        Box::pin(async move {
            let next = (self.buf.len() as u64).saturating_add(chunk.len() as u64);
            if next > self.max_bytes {
                return Err(ProxyError::SizeLimitExceeded {
                    max_bytes: self.max_bytes,
                });
            }
            self.buf.extend_from_slice(chunk);
            Ok(())
        })
    }

    fn commit<'a>(
        self: Box<Self>,
        domain: &'a str,
        sha256: [u8; 32],
        sha512: [u8; 64],
        blake3: [u8; 32],
    ) -> BoxFuture<'a, Result<FetchBlobRef, ProxyError>> {
        let domain_owned = domain.to_string();
        Box::pin(async move {
            let size = self.buf.len() as u64;
            Ok(FetchBlobRef {
                domain: domain_owned,
                size,
                sha256,
                sha512,
                blake3,
                path: None,
                inline_bytes: Some(Bytes::from(self.buf)),
            })
        })
    }

    fn abort<'a>(self: Box<Self>) -> BoxFuture<'a, Result<(), ProxyError>> {
        Box::pin(async move { Ok(()) })
    }
}

/// Domain-partitioned [`FetchBlobStore`] combining a bounded local L1
/// [`DiskFetchBlobStore`] (for streaming staging and `SCM_RIGHTS` FD handoff)
/// with a shared L2 [`TerraneCasBackend`] (`terraned` REAPI v2 CAS +
/// ActionCache).
#[derive(Clone)]
pub struct TerraneFetchBlobStore {
    local: DiskFetchBlobStore,
    backend: Arc<dyn TerraneCasBackend>,
    strict_backend: bool,
    max_blob_bytes: u64,
}

impl TerraneFetchBlobStore {
    /// Creates a new [`TerraneFetchBlobStore`] backed by `local` L1 disk cache
    /// and `backend` L2 Terrane CAS.
    #[must_use]
    pub fn new(local: DiskFetchBlobStore, backend: Arc<dyn TerraneCasBackend>) -> Self {
        Self {
            local,
            backend,
            strict_backend: false,
            max_blob_bytes: DEFAULT_MAX_FETCH_BYTES,
        }
    }

    /// Configures whether L2 Terrane backend errors propagate immediately
    /// (`true`) or degrade gracefully to the local L1 disk cache (`false`).
    #[must_use]
    pub const fn with_strict_backend(mut self, strict: bool) -> Self {
        self.strict_backend = strict;
        self
    }

    /// Configures the maximum single-blob byte size materialized from L2 CAS.
    #[must_use]
    pub const fn with_max_blob_bytes(mut self, max_bytes: u64) -> Self {
        self.max_blob_bytes = max_bytes;
        self
    }

    /// Returns a reference to the underlying local L1 [`DiskFetchBlobStore`].
    #[must_use]
    pub const fn local(&self) -> &DiskFetchBlobStore {
        &self.local
    }
}

struct TerraneBlobWriter {
    local_writer: Box<dyn FetchBlobWriter + Send>,
    backend: Arc<dyn TerraneCasBackend>,
    strict_backend: bool,
}

impl FetchBlobWriter for TerraneBlobWriter {
    fn write_chunk<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), ProxyError>> {
        self.local_writer.write_chunk(chunk)
    }

    fn commit<'a>(
        self: Box<Self>,
        domain: &'a str,
        sha256: [u8; 32],
        sha512: [u8; 64],
        blake3: [u8; 32],
    ) -> BoxFuture<'a, Result<FetchBlobRef, ProxyError>> {
        let domain_owned = domain.to_string();
        Box::pin(async move {
            let blob = self
                .local_writer
                .commit(&domain_owned, sha256, sha512, blake3)
                .await?;

            let sha256_hex = hex::encode(sha256);
            let entry = TerraneBlobIndexEntry {
                size: blob.size,
                sha256: sha256_hex.clone(),
                sha512: hex::encode(sha512),
                blake3: hex::encode(blake3),
            };

            let put_res = if let Some(path) = &blob.path {
                self.backend
                    .put_blob_from_file(&domain_owned, &sha256_hex, path, blob.size)
                    .await
            } else if let Some(inline) = &blob.inline_bytes {
                self.backend
                    .put_blob(&domain_owned, &sha256_hex, inline.clone())
                    .await
            } else {
                return Ok(blob);
            };

            if let Err(err) = put_res {
                if self.strict_backend {
                    return Err(err);
                }
                tracing::warn!(
                    domain = %domain_owned,
                    sha256 = %sha256_hex,
                    error = %err,
                    "L2 Terrane CAS upload failed; keeping local L1 cache copy"
                );
                return Ok(blob);
            }

            for alg_digest in [
                FetchDigest::Sha256(sha256),
                FetchDigest::Sha512(sha512),
                FetchDigest::Blake3(blake3),
            ] {
                if let Err(err) = self
                    .backend
                    .put_index_entry(&domain_owned, &alg_digest, &entry)
                    .await
                {
                    if self.strict_backend {
                        return Err(err);
                    }
                    tracing::warn!(
                        domain = %domain_owned,
                        alg = alg_digest.alg().as_str(),
                        error = %err,
                        "L2 Terrane CAS put_index_entry failed"
                    );
                }
            }

            Ok(blob)
        })
    }

    fn abort<'a>(self: Box<Self>) -> BoxFuture<'a, Result<(), ProxyError>> {
        self.local_writer.abort()
    }
}

impl FetchBlobStore for TerraneFetchBlobStore {
    fn get_verified<'a>(
        &'a self,
        domain: &'a str,
        expected: &'a FetchDigest,
    ) -> BoxFuture<'a, Result<Option<FetchBlobRef>, ProxyError>> {
        let domain_owned = domain.to_string();
        let expected_owned = expected.clone();
        Box::pin(async move {
            if let Some(hit) = self
                .local
                .get_verified(&domain_owned, &expected_owned)
                .await?
            {
                return Ok(Some(hit));
            }

            let entry = match self
                .backend
                .get_index_entry(&domain_owned, &expected_owned)
                .await
            {
                Ok(Some(entry)) => entry,
                Ok(None) => return Ok(None),
                Err(err) => {
                    if self.strict_backend {
                        return Err(err);
                    }
                    tracing::warn!(
                        domain = %domain_owned,
                        error = %err,
                        "L2 Terrane CAS index lookup failed; treating as cache miss"
                    );
                    return Ok(None);
                }
            };

            if entry.size > self.max_blob_bytes {
                tracing::warn!(
                    domain = %domain_owned,
                    entry_size = entry.size,
                    max_blob_bytes = self.max_blob_bytes,
                    "L2 Terrane CAS index entry exceeds max_blob_bytes; treating as cache miss"
                );
                return Ok(None);
            }
            let Ok(size_i64) = i64::try_from(entry.size) else {
                tracing::warn!(
                    domain = %domain_owned,
                    entry_size = entry.size,
                    "L2 Terrane CAS index entry has invalid size; treating as cache miss"
                );
                return Ok(None);
            };
            if entry.sha256.len() != 64 || !entry.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                tracing::warn!(
                    domain = %domain_owned,
                    sha256 = %entry.sha256,
                    "L2 Terrane CAS index entry has corrupt sha256; treating as cache miss"
                );
                return Ok(None);
            }

            // Stream L2 CAS directly into a local staging file while hashing
            // SHA-256, SHA-512, and BLAKE3 on the fly (zero full-blob RAM copy).
            let mut writer = self.local.begin_write(entry.size).await?;
            let hashes = match self
                .backend
                .get_blob_to_writer(
                    &domain_owned,
                    &entry.sha256,
                    size_i64,
                    entry.size,
                    writer.as_mut(),
                )
                .await
            {
                Ok(Some(h)) => h,
                Ok(None) => {
                    let _ = writer.abort().await;
                    return Ok(None);
                }
                Err(ProxyError::SizeLimitExceeded { .. }) => {
                    let _ = writer.abort().await;
                    tracing::warn!(
                        domain = %domain_owned,
                        sha256 = %entry.sha256,
                        expected_size = entry.size,
                        "L2 Terrane CAS blob exceeded index size; treating as untrusted cache miss"
                    );
                    return Ok(None);
                }
                Err(err) => {
                    let _ = writer.abort().await;
                    if self.strict_backend {
                        return Err(err);
                    }
                    tracing::warn!(
                        domain = %domain_owned,
                        sha256 = %entry.sha256,
                        error = %err,
                        "L2 Terrane CAS get_blob failed; treating as cache miss"
                    );
                    return Ok(None);
                }
            };

            let matches_expected = match &expected_owned {
                FetchDigest::Sha256(exp) => hashes.sha256 == *exp,
                FetchDigest::Sha512(exp) => hashes.sha512 == *exp,
                FetchDigest::Blake3(exp) => hashes.blake3 == *exp,
            };
            if !matches_expected
                || hashes.size != entry.size
                || hex::encode(hashes.sha256) != entry.sha256
            {
                let _ = writer.abort().await;
                tracing::warn!(
                    domain = %domain_owned,
                    alg = expected_owned.alg().as_str(),
                    expected = %expected_owned.to_hex(),
                    entry_sha256 = %entry.sha256,
                    actual_sha256 = %hex::encode(hashes.sha256),
                    expected_size = entry.size,
                    actual_size = hashes.size,
                    "L2 Terrane CAS entry failed hash/size verification; treating as untrusted cache miss"
                );
                return Ok(None);
            }

            let materialized = writer
                .commit(&domain_owned, hashes.sha256, hashes.sha512, hashes.blake3)
                .await?;
            Ok(Some(materialized))
        })
    }

    fn begin_write<'a>(
        &'a self,
        max_bytes: u64,
    ) -> BoxFuture<'a, Result<Box<dyn FetchBlobWriter + Send>, ProxyError>> {
        Box::pin(async move {
            let local_writer = self.local.begin_write(max_bytes).await?;
            let wrapped: Box<dyn FetchBlobWriter + Send> = Box::new(TerraneBlobWriter {
                local_writer,
                backend: Arc::clone(&self.backend),
                strict_backend: self.strict_backend,
            });
            Ok(wrapped)
        })
    }

    fn open_verified_fd<'a>(
        &'a self,
        domain: &'a str,
        expected: &'a FetchDigest,
    ) -> BoxFuture<'a, Result<Option<OpenedVerifiedBlob>, ProxyError>> {
        let domain_owned = domain.to_string();
        let expected_owned = expected.clone();
        Box::pin(async move {
            if let Some(hit) = self
                .local
                .open_verified_fd(&domain_owned, &expected_owned)
                .await?
            {
                return Ok(Some(hit));
            }
            let Some(blob) = self.get_verified(&domain_owned, &expected_owned).await? else {
                return Ok(None);
            };
            if let Some(hit) = self
                .local
                .open_verified_fd(&domain_owned, &expected_owned)
                .await?
            {
                return Ok(Some(hit));
            }
            Ok(Some((blob, None)))
        })
    }
}
