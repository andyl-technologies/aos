//! Pluggable, mockable [`ReapiUpstreamClient`] trait for CAS, ActionCache, and
//! ByteStream operations, plus [`H2UnixReapiClient`] (`h2` over Unix domain
//! socket) and [`MemoryReapiUpstream`] (domain-partitioned in-memory backend).

use std::future::Future;
use std::io::Read as _;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf as _, Bytes, BytesMut};
use http::Request;
use prost::Message as _;
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncReadExt as _;
use tokio::net::UnixStream;
use tokio::sync::{Mutex, RwLock};
use tokio::time::timeout;

use crate::scope::BoundedMap;

use super::proto::{
    ActionCacheUpdateCapabilities, BatchReadBlobsRequest, BatchReadBlobsResponse,
    BatchUpdateBlobsRequest, BatchUpdateBlobsRequestEntry, BatchUpdateBlobsResponse,
    BatchUpdateBlobsResponseEntry, COMPRESSOR_IDENTITY, CacheCapabilities, DIGEST_FUNCTION_SHA256,
    FindMissingBlobsRequest, FindMissingBlobsResponse, GRPC_NOT_FOUND, GRPC_OK,
    GetActionResultRequest, GetCapabilitiesRequest, MAX_GRPC_BODY_BYTES, ProtoDigest,
    RawUpdateActionResultRequest, ReadRequest, ReadResponse, SYMLINK_ABSOLUTE_PATH_ALLOWED, SemVer,
    ServerCapabilities, WriteRequest, WriteResponse, decode_grpc_frames, encode_grpc_frame,
    encode_raw_grpc_frame,
};

/// Default maximum total blob bytes retained in [`MemoryReapiUpstream`] (`128 MiB`).
pub const DEFAULT_MEMORY_CAS_MAX_BYTES: usize = 128 * 1024 * 1024;
/// Default maximum blob entries retained in [`MemoryReapiUpstream`].
pub const DEFAULT_MEMORY_CAS_MAX_ENTRIES: usize = 4_096;
/// Default maximum ActionCache entries retained in [`MemoryReapiUpstream`].
pub const DEFAULT_MEMORY_AC_MAX_ENTRIES: usize = 1_024;
/// Default maximum ActionCache bytes retained in [`MemoryReapiUpstream`] (`32 MiB`).
pub const DEFAULT_MEMORY_AC_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Maximum initial pre-allocation capacity in [`H2UnixReapiClient::get_blob`] (`1 MiB`).
const MAX_BLOB_PREALLOC_BYTES: usize = 1024 * 1024;
/// gRPC status code `RESOURCE_EXHAUSTED` (`google.rpc.Code.RESOURCE_EXHAUSTED = 8`).
const GRPC_RESOURCE_EXHAUSTED: i32 = 8;

/// Boxed `Send` future returned by [`ReapiUpstreamClient`] methods.
pub type UpstreamFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Structured error returned by [`ReapiUpstreamClient`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReapiUpstreamError {
    /// Remote gRPC call returned a non-OK status code.
    #[error("gRPC error (status {code}): {message}")]
    Grpc {
        /// Numeric `google.rpc.Code` status.
        code: i32,
        /// Diagnostic message.
        message: String,
    },
    /// Transport, HTTP/2 framing, or codec error.
    #[error("REAPI upstream transport error: {0}")]
    Transport(String),
}

/// Pluggable upstream REAPI v2 CAS / ActionCache / ByteStream client.
///
/// Every method accepts an explicit `instance_name` representing the broker's
/// authoritative Terrane disclosure domain (`"public"` or `"private/<name>"`)
/// so CAS and ActionCache operations are strictly domain-partitioned.
pub trait ReapiUpstreamClient: Send + Sync {
    /// Queries server capabilities for `instance_name`.
    fn get_capabilities<'a>(
        &'a self,
        instance_name: &'a str,
    ) -> UpstreamFuture<'a, Result<ServerCapabilities, ReapiUpstreamError>>;

    /// Returns which SHA-256 digests in `digests` are absent from CAS under `instance_name`.
    fn find_missing_blobs<'a>(
        &'a self,
        instance_name: &'a str,
        digests: Vec<ProtoDigest>,
    ) -> UpstreamFuture<'a, Result<Vec<ProtoDigest>, ReapiUpstreamError>>;

    /// Uploads a single verified blob into CAS under `instance_name`.
    fn put_blob<'a>(
        &'a self,
        instance_name: &'a str,
        digest: ProtoDigest,
        data: Bytes,
    ) -> UpstreamFuture<'a, Result<(), ReapiUpstreamError>>;

    /// Streams a verified blob directly from an open seekable [`std::fs::File`]
    /// into CAS under `instance_name` in fixed-size chunks without buffering
    /// the entire payload in RAM.
    fn put_blob_from_fd<'a>(
        &'a self,
        instance_name: &'a str,
        digest: ProtoDigest,
        mut file: std::fs::File,
    ) -> UpstreamFuture<'a, Result<(), ReapiUpstreamError>> {
        Box::pin(async move {
            let max_bytes = MAX_GRPC_BODY_BYTES;
            let bytes = tokio::task::spawn_blocking(move || {
                let mut buf = Vec::new();
                let limit = (max_bytes as u64).saturating_add(1);
                file.by_ref()
                    .take(limit)
                    .read_to_end(&mut buf)
                    .map_err(|e| ReapiUpstreamError::Transport(format!("read blob FD: {e}")))?;
                if buf.len() > max_bytes {
                    return Err(ReapiUpstreamError::Grpc {
                        code: GRPC_RESOURCE_EXHAUSTED,
                        message: format!("blob exceeds in-memory upload cap ({max_bytes} bytes)"),
                    });
                }
                Ok(buf)
            })
            .await
            .map_err(|e| ReapiUpstreamError::Transport(format!("join read blob FD: {e}")))??;
            self.put_blob(instance_name, digest, Bytes::from(bytes))
                .await
        })
    }

    /// Reads a single blob from CAS under `instance_name`, returning `Ok(None)` if missing.
    fn get_blob<'a>(
        &'a self,
        instance_name: &'a str,
        digest: ProtoDigest,
    ) -> UpstreamFuture<'a, Result<Option<Bytes>, ReapiUpstreamError>>;

    /// Looks up a raw canonical serialized `ActionResult` in ActionCache under
    /// `instance_name` (preserving byte-exact protobuf encoding for `accache`).
    fn get_action_result_raw<'a>(
        &'a self,
        instance_name: &'a str,
        action_digest: ProtoDigest,
    ) -> UpstreamFuture<'a, Result<Option<Vec<u8>>, ReapiUpstreamError>>;

    /// Stores a raw canonical serialized `ActionResult` in ActionCache under `instance_name`.
    fn update_action_result_raw<'a>(
        &'a self,
        instance_name: &'a str,
        action_digest: ProtoDigest,
        raw_action_result: Vec<u8>,
    ) -> UpstreamFuture<'a, Result<Vec<u8>, ReapiUpstreamError>>;
}

/// Computes a SHA-256 [`ProtoDigest`] for `data`.
#[must_use]
pub fn sha256_proto_digest(data: &[u8]) -> ProtoDigest {
    let hash = hex::encode(Sha256::digest(data));
    ProtoDigest {
        hash,
        size_bytes: i64::try_from(data.len()).unwrap_or(i64::MAX),
    }
}

type MemoryCasBlobMap = BoundedMap<(String, String), Bytes>;
type MemoryActionCacheMap = BoundedMap<(String, String), Vec<u8>>;

/// Bounded, domain-partitioned in-memory [`ReapiUpstreamClient`] for
/// deterministic tests and standalone broker mode without an external
/// `terraned` sidecar.
#[derive(Debug, Clone)]
pub struct MemoryReapiUpstream {
    max_blob_bytes: usize,
    blobs: Arc<RwLock<MemoryCasBlobMap>>,
    action_cache: Arc<RwLock<MemoryActionCacheMap>>,
}

impl Default for MemoryReapiUpstream {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryReapiUpstream {
    /// Creates an empty in-memory REAPI CAS + ActionCache backend with default
    /// byte and entry bounds ([`DEFAULT_MEMORY_CAS_MAX_BYTES`] = 128 MiB).
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MEMORY_CAS_MAX_ENTRIES, DEFAULT_MEMORY_CAS_MAX_BYTES)
    }

    /// Creates an in-memory REAPI CAS + ActionCache backend with explicit CAS
    /// entry and byte budgets.
    #[must_use]
    pub fn with_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_blob_bytes: max_bytes,
            blobs: Arc::new(RwLock::new(BoundedMap::new(max_entries, max_bytes))),
            action_cache: Arc::new(RwLock::new(BoundedMap::new(
                DEFAULT_MEMORY_AC_MAX_ENTRIES,
                DEFAULT_MEMORY_AC_MAX_BYTES.min(max_bytes.max(4096)),
            ))),
        }
    }

    /// Returns the total blob bytes currently tracked by this in-memory CAS.
    pub async fn total_blob_bytes(&self) -> usize {
        self.blobs.read().await.total_bytes()
    }
}

impl ReapiUpstreamClient for MemoryReapiUpstream {
    fn get_capabilities<'a>(
        &'a self,
        _instance_name: &'a str,
    ) -> UpstreamFuture<'a, Result<ServerCapabilities, ReapiUpstreamError>> {
        Box::pin(async move {
            Ok(ServerCapabilities {
                cache_capabilities: Some(CacheCapabilities {
                    digest_functions: vec![DIGEST_FUNCTION_SHA256],
                    action_cache_update_capabilities: Some(ActionCacheUpdateCapabilities {
                        update_enabled: true,
                    }),
                    max_batch_total_size_bytes: 64 * 1024 * 1024,
                    symlink_absolute_path_strategy: SYMLINK_ABSOLUTE_PATH_ALLOWED,
                    supported_compressors: vec![COMPRESSOR_IDENTITY],
                    supported_batch_update_compressors: vec![COMPRESSOR_IDENTITY],
                }),
                low_api_version: Some(SemVer {
                    major: 2,
                    minor: 0,
                    patch: 0,
                    prerelease: String::new(),
                }),
                high_api_version: Some(SemVer {
                    major: 2,
                    minor: 3,
                    patch: 0,
                    prerelease: String::new(),
                }),
            })
        })
    }

    fn find_missing_blobs<'a>(
        &'a self,
        instance_name: &'a str,
        digests: Vec<ProtoDigest>,
    ) -> UpstreamFuture<'a, Result<Vec<ProtoDigest>, ReapiUpstreamError>> {
        let dom = instance_name.to_string();
        Box::pin(async move {
            let store = self.blobs.read().await;
            let mut missing = Vec::new();
            for d in digests {
                if !store.contains_key(&(dom.clone(), d.hash.clone())) {
                    missing.push(d);
                }
            }
            Ok(missing)
        })
    }

    fn put_blob<'a>(
        &'a self,
        instance_name: &'a str,
        digest: ProtoDigest,
        data: Bytes,
    ) -> UpstreamFuture<'a, Result<(), ReapiUpstreamError>> {
        let dom = instance_name.to_string();
        Box::pin(async move {
            let weight = dom
                .len()
                .saturating_add(digest.hash.len())
                .saturating_add(data.len());
            if data.len() > self.max_blob_bytes || weight > self.max_blob_bytes {
                return Err(ReapiUpstreamError::Grpc {
                    code: GRPC_RESOURCE_EXHAUSTED,
                    message: format!(
                        "blob size {} exceeds MemoryReapiUpstream cap ({} bytes)",
                        data.len(),
                        self.max_blob_bytes
                    ),
                });
            }
            let actual = sha256_proto_digest(&data);
            if actual.hash != digest.hash || actual.size_bytes != digest.size_bytes {
                return Err(ReapiUpstreamError::Grpc {
                    code: super::proto::GRPC_INVALID_ARGUMENT,
                    message: format!(
                        "blob digest mismatch: declared {}/{}, actual {}/{}",
                        digest.hash, digest.size_bytes, actual.hash, actual.size_bytes
                    ),
                });
            }
            self.blobs
                .write()
                .await
                .insert((dom, digest.hash), data, weight);
            Ok(())
        })
    }

    fn get_blob<'a>(
        &'a self,
        instance_name: &'a str,
        digest: ProtoDigest,
    ) -> UpstreamFuture<'a, Result<Option<Bytes>, ReapiUpstreamError>> {
        let dom = instance_name.to_string();
        Box::pin(async move { Ok(self.blobs.read().await.get(&(dom, digest.hash)).cloned()) })
    }

    fn get_action_result_raw<'a>(
        &'a self,
        instance_name: &'a str,
        action_digest: ProtoDigest,
    ) -> UpstreamFuture<'a, Result<Option<Vec<u8>>, ReapiUpstreamError>> {
        let dom = instance_name.to_string();
        Box::pin(async move {
            Ok(self
                .action_cache
                .read()
                .await
                .get(&(dom, action_digest.hash))
                .cloned())
        })
    }

    fn update_action_result_raw<'a>(
        &'a self,
        instance_name: &'a str,
        action_digest: ProtoDigest,
        raw_action_result: Vec<u8>,
    ) -> UpstreamFuture<'a, Result<Vec<u8>, ReapiUpstreamError>> {
        let dom = instance_name.to_string();
        Box::pin(async move {
            let weight = dom
                .len()
                .saturating_add(action_digest.hash.len())
                .saturating_add(raw_action_result.len())
                .saturating_add(64);
            self.action_cache.write().await.insert(
                (dom, action_digest.hash),
                raw_action_result.clone(),
                weight,
            );
            Ok(raw_action_result)
        })
    }
}

/// Default timeout for Unix-socket connect + HTTP/2 handshake to an upstream
/// REAPI sidecar.
pub const DEFAULT_H2_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default end-to-end request/response timeout for one upstream REAPI RPC.
pub const DEFAULT_H2_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum response body size buffered for unary REAPI calls (64 MiB).
const MAX_UNARY_RESPONSE_BYTES: usize = super::proto::MAX_GRPC_BODY_BYTES;

/// Production HTTP/2 gRPC [`ReapiUpstreamClient`] talking to a local REAPI v2
/// sidecar (such as `terraned`) over a Unix domain socket via `h2`.
///
/// Maintains a persistent multiplexed HTTP/2 connection with automatic
/// reconnection on broken/closed streams, enforces connect and
/// request/response timeouts so a stalled sidecar cannot wedge broker workers,
/// sends all request payloads under `h2` flow control (`poll_capacity`), and
/// decodes streaming multi-frame `ByteStream.Read` responses incrementally.
#[derive(Clone)]
pub struct H2UnixReapiClient {
    socket_path: PathBuf,
    connect_timeout: Duration,
    request_timeout: Duration,
    pool: Arc<Mutex<Option<h2::client::SendRequest<Bytes>>>>,
}

impl std::fmt::Debug for H2UnixReapiClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2UnixReapiClient")
            .field("socket_path", &self.socket_path)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl H2UnixReapiClient {
    /// Creates an HTTP/2 gRPC client targeting `socket_path` with default
    /// connect ([`DEFAULT_H2_CONNECT_TIMEOUT`]) and request/response
    /// ([`DEFAULT_H2_REQUEST_TIMEOUT`]) timeouts.
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            connect_timeout: DEFAULT_H2_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_H2_REQUEST_TIMEOUT,
            pool: Arc::new(Mutex::new(None)),
        }
    }

    /// Configures explicit connect and end-to-end request/response timeouts.
    #[must_use]
    pub const fn with_timeouts(
        mut self,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Self {
        self.connect_timeout = connect_timeout;
        self.request_timeout = request_timeout;
        self
    }

    /// Connects a fresh Unix-socket HTTP/2 session under `self.connect_timeout`.
    async fn dial_fresh(&self) -> Result<h2::client::SendRequest<Bytes>, ReapiUpstreamError> {
        let stream = timeout(self.connect_timeout, UnixStream::connect(&self.socket_path))
            .await
            .map_err(|_| {
                ReapiUpstreamError::Transport(format!(
                    "connect {} timed out after {:?}",
                    self.socket_path.display(),
                    self.connect_timeout
                ))
            })?
            .map_err(|e| {
                ReapiUpstreamError::Transport(format!(
                    "connect {}: {e}",
                    self.socket_path.display()
                ))
            })?;

        let (send_req, conn) = timeout(self.connect_timeout, h2::client::handshake(stream))
            .await
            .map_err(|_| {
                ReapiUpstreamError::Transport(format!(
                    "h2 handshake {} timed out after {:?}",
                    self.socket_path.display(),
                    self.connect_timeout
                ))
            })?
            .map_err(|e| ReapiUpstreamError::Transport(format!("h2 handshake: {e}")))?;

        let pool_ref = Arc::clone(&self.pool);
        tokio::spawn(async move {
            let _ = conn.await;
            // Clear stale handle if the connection driver terminated.
            let mut guard = pool_ref.lock().await;
            *guard = None;
        });

        Ok(send_req)
    }

    /// Returns a ready multiplexed HTTP/2 [`h2::client::SendRequest`] plus a
    /// flag indicating whether it came from the persistent pool (`true`) or a
    /// freshly dialed connection (`false`).
    async fn acquire_ready_sender(
        &self,
    ) -> Result<(h2::client::SendRequest<Bytes>, bool), ReapiUpstreamError> {
        let cached = {
            let guard = self.pool.lock().await;
            guard.clone()
        };

        if let Some(sr) = cached {
            match timeout(self.connect_timeout, sr.ready()).await {
                Ok(Ok(ready_sr)) => return Ok((ready_sr, true)),
                Ok(Err(_)) | Err(_) => {
                    let mut guard = self.pool.lock().await;
                    *guard = None;
                }
            }
        }

        let mut guard = self.pool.lock().await;
        if let Some(existing) = guard.clone() {
            drop(guard);
            if let Ok(Ok(ready_sr)) = timeout(self.connect_timeout, existing.ready()).await {
                return Ok((ready_sr, true));
            }
            guard = self.pool.lock().await;
            *guard = None;
        }

        let fresh = self.dial_fresh().await?;
        *guard = Some(fresh.clone());
        drop(guard);

        let ready_sr = timeout(self.connect_timeout, fresh.ready())
            .await
            .map_err(|_| {
                ReapiUpstreamError::Transport(format!(
                    "h2 sender ready timed out after {:?}",
                    self.connect_timeout
                ))
            })?
            .map_err(|e| ReapiUpstreamError::Transport(format!("h2 sender ready: {e}")))?;
        Ok((ready_sr, false))
    }

    async fn invalidate_pool(&self) {
        let mut guard = self.pool.lock().await;
        *guard = None;
    }

    /// Opens an HTTP/2 POST gRPC stream for `path`, reconnecting once on a
    /// freshly dialed connection if a reused pooled connection broke before
    /// headers were sent.
    async fn open_grpc_stream(
        &self,
        path: &str,
    ) -> Result<(h2::client::ResponseFuture, h2::SendStream<Bytes>), ReapiUpstreamError> {
        for attempt in 0..2 {
            let (mut send_req, was_reused) = self.acquire_ready_sender().await?;
            let req = Request::builder()
                .method(http::Method::POST)
                .uri(format!("http://localhost{path}"))
                .header("content-type", "application/grpc")
                .header("te", "trailers")
                .body(())
                .map_err(|e| ReapiUpstreamError::Transport(format!("build h2 request: {e}")))?;

            match send_req.send_request(req, false) {
                Ok(pair) => return Ok(pair),
                Err(err) if was_reused && attempt == 0 => {
                    self.invalidate_pool().await;
                    let _ = err;
                }
                Err(err) => {
                    self.invalidate_pool().await;
                    return Err(ReapiUpstreamError::Transport(format!(
                        "send h2 headers: {err}"
                    )));
                }
            }
        }
        Err(ReapiUpstreamError::Transport(
            "failed to open h2 gRPC stream after reconnect".to_string(),
        ))
    }

    /// Writes `payload` onto `send_stream` under HTTP/2 flow control
    /// (`reserve_capacity` + `poll_capacity`), chunking arbitrarily large
    /// messages cleanly across window updates.
    async fn send_h2_bytes(
        send_stream: &mut h2::SendStream<Bytes>,
        mut payload: Bytes,
        end_of_stream: bool,
    ) -> Result<(), ReapiUpstreamError> {
        if payload.is_empty() {
            if end_of_stream {
                send_stream.send_data(Bytes::new(), true).map_err(|e| {
                    ReapiUpstreamError::Transport(format!("send h2 empty eos: {e}"))
                })?;
            }
            return Ok(());
        }

        while !payload.is_empty() {
            send_stream.reserve_capacity(payload.len());
            let cap = std::future::poll_fn(|cx| send_stream.poll_capacity(cx))
                .await
                .ok_or_else(|| ReapiUpstreamError::Transport("h2 send stream closed".to_string()))?
                .map_err(|e| ReapiUpstreamError::Transport(format!("h2 poll_capacity: {e}")))?;
            if cap == 0 {
                return Err(ReapiUpstreamError::Transport(
                    "h2 poll_capacity returned zero window".to_string(),
                ));
            }
            let piece = payload.split_to(cap.min(payload.len()));
            let is_eos = end_of_stream && payload.is_empty();
            send_stream
                .send_data(piece, is_eos)
                .map_err(|e| ReapiUpstreamError::Transport(format!("send h2 chunk: {e}")))?;
        }
        Ok(())
    }

    fn extract_grpc_headers(headers: &http::HeaderMap) -> (Option<i32>, String) {
        let status = headers
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<i32>().ok());
        let message = headers
            .get("grpc-message")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        (status, message)
    }

    fn merge_grpc_trailers(
        trailers: &http::HeaderMap,
        grpc_status: &mut Option<i32>,
        grpc_message: &mut String,
    ) {
        if let Some(st) = trailers
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<i32>().ok())
        {
            *grpc_status = Some(st);
        }
        if let Some(msg) = trailers.get("grpc-message").and_then(|v| v.to_str().ok()) {
            *grpc_message = msg.to_string();
        }
    }

    async fn read_unary_response(
        resp_fut: h2::client::ResponseFuture,
    ) -> Result<(i32, String, Vec<u8>), ReapiUpstreamError> {
        let resp = resp_fut
            .await
            .map_err(|e| ReapiUpstreamError::Transport(format!("await h2 response: {e}")))?;

        let (mut grpc_status, mut grpc_message) = Self::extract_grpc_headers(resp.headers());

        let mut body = resp.into_body();
        let mut raw = Vec::new();
        while let Some(chunk_res) = body.data().await {
            let chunk = chunk_res
                .map_err(|e| ReapiUpstreamError::Transport(format!("read h2 body: {e}")))?;
            let _ = body.flow_control().release_capacity(chunk.len());
            if raw.len().saturating_add(chunk.len()) > MAX_UNARY_RESPONSE_BYTES {
                return Err(ReapiUpstreamError::Transport(format!(
                    "unary gRPC response exceeded {MAX_UNARY_RESPONSE_BYTES} bytes"
                )));
            }
            raw.extend_from_slice(&chunk);
        }
        if let Some(trailers) = body
            .trailers()
            .await
            .map_err(|e| ReapiUpstreamError::Transport(format!("read h2 trailers: {e}")))?
        {
            Self::merge_grpc_trailers(&trailers, &mut grpc_status, &mut grpc_message);
        }

        Ok((grpc_status.unwrap_or(GRPC_OK), grpc_message, raw))
    }

    async fn call_stream_bytestream_write(
        &self,
        resource: &str,
        data: &Bytes,
    ) -> Result<(i32, String, Vec<u8>), ReapiUpstreamError> {
        const CHUNK_SIZE: usize = 256 * 1024;

        let fut = async {
            let (resp_fut, mut send_stream) = self
                .open_grpc_stream("/google.bytestream.ByteStream/Write")
                .await?;

            // Stream one 256 KiB WriteRequest gRPC frame at a time under `h2`
            // flow control (`poll_capacity`) without pre-allocating all frames.
            let mut offset = 0usize;
            loop {
                let end = (offset + CHUNK_SIZE).min(data.len());
                let finish = end == data.len();
                let msg = WriteRequest {
                    resource_name: if offset == 0 {
                        resource.to_string()
                    } else {
                        String::new()
                    },
                    write_offset: i64::try_from(offset).unwrap_or(i64::MAX),
                    finish_write: finish,
                    data: data[offset..end].to_vec(),
                };
                let frame = Bytes::from(encode_grpc_frame(&msg));
                Self::send_h2_bytes(&mut send_stream, frame, finish).await?;
                if finish {
                    break;
                }
                offset = end;
            }

            Self::read_unary_response(resp_fut).await
        };

        timeout(self.request_timeout, fut).await.map_err(|_| {
            ReapiUpstreamError::Transport(format!(
                "ByteStream/Write timed out after {:?}",
                self.request_timeout
            ))
        })?
    }

    /// Streams a server-streaming `google.bytestream.ByteStream/Read` RPC,
    /// incrementally decoding 5-byte gRPC frames across arbitrary HTTP/2 DATA
    /// chunk boundaries and releasing flow-control capacity immediately on
    /// every chunk.
    async fn call_stream_bytestream_read(
        &self,
        resource: &str,
        expected_size: i64,
    ) -> Result<Option<Bytes>, ReapiUpstreamError> {
        let framed = Bytes::from(encode_grpc_frame(&ReadRequest {
            resource_name: resource.to_string(),
            read_offset: 0,
            read_limit: 0,
        }));

        let fut = async {
            let (resp_fut, mut send_stream) = self
                .open_grpc_stream("/google.bytestream.ByteStream/Read")
                .await?;
            Self::send_h2_bytes(&mut send_stream, framed, true).await?;

            let resp = resp_fut
                .await
                .map_err(|e| ReapiUpstreamError::Transport(format!("await h2 response: {e}")))?;

            let (mut grpc_status, mut grpc_message) = Self::extract_grpc_headers(resp.headers());

            let mut body = resp.into_body();
            let mut pending = BytesMut::new();
            let cap_hint = usize::try_from(expected_size)
                .ok()
                .map_or(0, |n| n.min(MAX_BLOB_PREALLOC_BYTES));
            let mut assembled = Vec::with_capacity(cap_hint);

            while let Some(chunk_res) = body.data().await {
                let chunk = chunk_res
                    .map_err(|e| ReapiUpstreamError::Transport(format!("read h2 body: {e}")))?;
                let _ = body.flow_control().release_capacity(chunk.len());
                if pending.len().saturating_add(chunk.len()) > MAX_GRPC_BODY_BYTES {
                    return Err(ReapiUpstreamError::Transport(
                        "ByteStream/Read frame exceeded MAX_GRPC_BODY_BYTES".to_string(),
                    ));
                }
                pending.extend_from_slice(&chunk);

                // Decode every complete 5-byte gRPC frame currently buffered.
                while pending.len() >= 5 {
                    let compressed = pending[0];
                    if compressed != 0 {
                        return Err(ReapiUpstreamError::Transport(format!(
                            "compressed gRPC ByteStream.Read frame unsupported (flag={compressed})"
                        )));
                    }
                    let frame_len =
                        u32::from_be_bytes([pending[1], pending[2], pending[3], pending[4]])
                            as usize;
                    if frame_len > MAX_GRPC_BODY_BYTES {
                        return Err(ReapiUpstreamError::Transport(
                            "ByteStream/Read frame length exceeded MAX_GRPC_BODY_BYTES".to_string(),
                        ));
                    }
                    if pending.len() < 5usize.saturating_add(frame_len) {
                        break;
                    }
                    pending.advance(5);
                    let msg_bytes = pending.split_to(frame_len);
                    let read_resp = ReadResponse::decode(msg_bytes.as_ref()).map_err(|e| {
                        ReapiUpstreamError::Transport(format!("decode ReadResponse: {e}"))
                    })?;
                    if assembled.len().saturating_add(read_resp.data.len()) > MAX_GRPC_BODY_BYTES {
                        return Err(ReapiUpstreamError::Transport(
                            "ByteStream/Read payload exceeded MAX_GRPC_BODY_BYTES".to_string(),
                        ));
                    }
                    assembled.extend_from_slice(&read_resp.data);
                }
            }

            if let Some(trailers) = body
                .trailers()
                .await
                .map_err(|e| ReapiUpstreamError::Transport(format!("read h2 trailers: {e}")))?
            {
                Self::merge_grpc_trailers(&trailers, &mut grpc_status, &mut grpc_message);
            }

            let code = grpc_status.unwrap_or(GRPC_OK);
            if code == GRPC_NOT_FOUND {
                return Ok(None);
            }
            if code != GRPC_OK {
                return Err(ReapiUpstreamError::Grpc {
                    code,
                    message: grpc_message,
                });
            }
            if !pending.is_empty() {
                return Err(ReapiUpstreamError::Transport(format!(
                    "truncated gRPC frame at end of ByteStream.Read ({} trailing bytes)",
                    pending.len()
                )));
            }
            if expected_size >= 0
                && let Ok(expected_usize) = usize::try_from(expected_size)
                && assembled.len() != expected_usize
            {
                return Err(ReapiUpstreamError::Transport(format!(
                    "ByteStream.Read size mismatch: expected {expected_usize} bytes, received {}",
                    assembled.len()
                )));
            }
            Ok(Some(Bytes::from(assembled)))
        };

        timeout(self.request_timeout, fut).await.map_err(|_| {
            ReapiUpstreamError::Transport(format!(
                "ByteStream/Read timed out after {:?}",
                self.request_timeout
            ))
        })?
    }

    async fn call_stream_bytestream_write_fd(
        &self,
        resource: &str,
        expected_size: u64,
        std_file: std::fs::File,
    ) -> Result<(i32, String, Vec<u8>), ReapiUpstreamError> {
        const CHUNK_SIZE: usize = 256 * 1024;

        let fut = async {
            let (resp_fut, mut send_stream) = self
                .open_grpc_stream("/google.bytestream.ByteStream/Write")
                .await?;

            let mut file = tokio::fs::File::from_std(std_file);
            let mut buf = vec![0u8; CHUNK_SIZE];
            let mut offset = 0u64;

            if expected_size == 0 {
                let msg = WriteRequest {
                    resource_name: resource.to_string(),
                    write_offset: 0,
                    finish_write: true,
                    data: Vec::new(),
                };
                let frame = Bytes::from(encode_grpc_frame(&msg));
                Self::send_h2_bytes(&mut send_stream, frame, true).await?;
            } else {
                while offset < expected_size {
                    let remaining = usize::try_from(expected_size - offset).unwrap_or(CHUNK_SIZE);
                    let want = remaining.min(CHUNK_SIZE);
                    let n = file
                        .read(&mut buf[..want])
                        .await
                        .map_err(|e| ReapiUpstreamError::Transport(format!("read blob FD: {e}")))?;
                    if n == 0 {
                        return Err(ReapiUpstreamError::Transport(format!(
                            "unexpected EOF reading blob FD at {offset}/{expected_size}"
                        )));
                    }
                    let next_offset = offset.saturating_add(n as u64);
                    let finish = next_offset == expected_size;
                    let msg = WriteRequest {
                        resource_name: if offset == 0 {
                            resource.to_string()
                        } else {
                            String::new()
                        },
                        write_offset: i64::try_from(offset).unwrap_or(i64::MAX),
                        finish_write: finish,
                        data: buf[..n].to_vec(),
                    };
                    let frame = Bytes::from(encode_grpc_frame(&msg));
                    Self::send_h2_bytes(&mut send_stream, frame, finish).await?;
                    offset = next_offset;
                }
            }

            Self::read_unary_response(resp_fut).await
        };

        timeout(self.request_timeout, fut).await.map_err(|_| {
            ReapiUpstreamError::Transport(format!(
                "ByteStream/Write timed out after {:?}",
                self.request_timeout
            ))
        })?
    }

    async fn call_unary(
        &self,
        path: &str,
        framed_req: Vec<u8>,
    ) -> Result<(i32, String, Vec<u8>), ReapiUpstreamError> {
        let payload = Bytes::from(framed_req);
        let fut = async {
            let (resp_fut, mut send_stream) = self.open_grpc_stream(path).await?;
            Self::send_h2_bytes(&mut send_stream, payload, true).await?;
            Self::read_unary_response(resp_fut).await
        };

        timeout(self.request_timeout, fut).await.map_err(|_| {
            ReapiUpstreamError::Transport(format!(
                "REAPI call {path} timed out after {:?}",
                self.request_timeout
            ))
        })?
    }
}

impl ReapiUpstreamClient for H2UnixReapiClient {
    fn get_capabilities<'a>(
        &'a self,
        instance_name: &'a str,
    ) -> UpstreamFuture<'a, Result<ServerCapabilities, ReapiUpstreamError>> {
        let inst = instance_name.to_string();
        Box::pin(async move {
            let framed = encode_grpc_frame(&GetCapabilitiesRequest {
                instance_name: inst,
            });
            let (code, msg, raw) = self
                .call_unary(
                    "/build.bazel.remote.execution.v2.Capabilities/GetCapabilities",
                    framed,
                )
                .await?;
            if code != GRPC_OK {
                return Err(ReapiUpstreamError::Grpc { code, message: msg });
            }
            let frames = decode_grpc_frames(&raw).map_err(ReapiUpstreamError::Transport)?;
            let first = frames.first().ok_or_else(|| {
                ReapiUpstreamError::Transport("empty Capabilities reply".to_string())
            })?;
            ServerCapabilities::decode(*first)
                .map_err(|e| ReapiUpstreamError::Transport(format!("decode Capabilities: {e}")))
        })
    }

    fn find_missing_blobs<'a>(
        &'a self,
        instance_name: &'a str,
        digests: Vec<ProtoDigest>,
    ) -> UpstreamFuture<'a, Result<Vec<ProtoDigest>, ReapiUpstreamError>> {
        let inst = instance_name.to_string();
        Box::pin(async move {
            let framed = encode_grpc_frame(&FindMissingBlobsRequest {
                instance_name: inst,
                blob_digests: digests,
                digest_function: DIGEST_FUNCTION_SHA256,
            });
            let (code, msg, raw) = self
                .call_unary(
                    "/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs",
                    framed,
                )
                .await?;
            if code != GRPC_OK {
                return Err(ReapiUpstreamError::Grpc { code, message: msg });
            }
            let frames = decode_grpc_frames(&raw).map_err(ReapiUpstreamError::Transport)?;
            let first = frames.first().ok_or_else(|| {
                ReapiUpstreamError::Transport("empty FindMissingBlobs reply".to_string())
            })?;
            let resp = FindMissingBlobsResponse::decode(*first).map_err(|e| {
                ReapiUpstreamError::Transport(format!("decode FindMissingBlobs: {e}"))
            })?;
            Ok(resp.missing_blob_digests)
        })
    }

    fn put_blob<'a>(
        &'a self,
        instance_name: &'a str,
        digest: ProtoDigest,
        data: Bytes,
    ) -> UpstreamFuture<'a, Result<(), ReapiUpstreamError>> {
        let inst = instance_name.to_string();
        Box::pin(async move {
            if data.len() <= 1024 * 1024 {
                let framed = encode_grpc_frame(&BatchUpdateBlobsRequest {
                    instance_name: inst,
                    requests: vec![BatchUpdateBlobsRequestEntry {
                        digest: Some(digest),
                        data: data.to_vec(),
                        compressor: COMPRESSOR_IDENTITY,
                    }],
                    digest_function: DIGEST_FUNCTION_SHA256,
                });
                let (code, msg, raw) = self
                    .call_unary(
                        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
                        framed,
                    )
                    .await?;
                if code != GRPC_OK {
                    return Err(ReapiUpstreamError::Grpc { code, message: msg });
                }
                let frames = decode_grpc_frames(&raw).map_err(ReapiUpstreamError::Transport)?;
                if let Some(first) = frames.first() {
                    let resp = BatchUpdateBlobsResponse::decode(*first).map_err(|e| {
                        ReapiUpstreamError::Transport(format!("decode BatchUpdateBlobs: {e}"))
                    })?;
                    if let Some(BatchUpdateBlobsResponseEntry {
                        status: Some(st), ..
                    }) = resp.responses.first()
                        && st.code != GRPC_OK
                    {
                        return Err(ReapiUpstreamError::Grpc {
                            code: st.code,
                            message: st.message.clone(),
                        });
                    }
                }
                return Ok(());
            }

            // Large blobs stream chunk-by-chunk via ByteStream/Write under `h2`
            // flow control without pre-allocating all gRPC frames in memory (H8).
            let resource = if inst.is_empty() {
                format!(
                    "uploads/aos-broker/blobs/{}/{}",
                    digest.hash, digest.size_bytes
                )
            } else {
                format!(
                    "{inst}/uploads/aos-broker/blobs/{}/{}",
                    digest.hash, digest.size_bytes
                )
            };
            let (code, msg, raw) = self.call_stream_bytestream_write(&resource, &data).await?;
            if code != GRPC_OK {
                return Err(ReapiUpstreamError::Grpc { code, message: msg });
            }
            let frames = decode_grpc_frames(&raw).map_err(ReapiUpstreamError::Transport)?;
            if let Some(first) = frames.first() {
                let _ = WriteResponse::decode(*first);
            }
            Ok(())
        })
    }

    fn put_blob_from_fd<'a>(
        &'a self,
        instance_name: &'a str,
        digest: ProtoDigest,
        file: std::fs::File,
    ) -> UpstreamFuture<'a, Result<(), ReapiUpstreamError>> {
        let inst = instance_name.to_string();
        Box::pin(async move {
            let expected_size =
                u64::try_from(digest.size_bytes).map_err(|_| ReapiUpstreamError::Grpc {
                    code: super::proto::GRPC_INVALID_ARGUMENT,
                    message: "negative digest size".to_string(),
                })?;
            let resource = if inst.is_empty() {
                format!(
                    "uploads/aos-broker/blobs/{}/{}",
                    digest.hash, digest.size_bytes
                )
            } else {
                format!(
                    "{inst}/uploads/aos-broker/blobs/{}/{}",
                    digest.hash, digest.size_bytes
                )
            };
            let (code, msg, raw) = self
                .call_stream_bytestream_write_fd(&resource, expected_size, file)
                .await?;
            if code != GRPC_OK {
                return Err(ReapiUpstreamError::Grpc { code, message: msg });
            }
            let frames = decode_grpc_frames(&raw).map_err(ReapiUpstreamError::Transport)?;
            if let Some(first) = frames.first() {
                let _ = WriteResponse::decode(*first);
            }
            Ok(())
        })
    }

    fn get_blob<'a>(
        &'a self,
        instance_name: &'a str,
        digest: ProtoDigest,
    ) -> UpstreamFuture<'a, Result<Option<Bytes>, ReapiUpstreamError>> {
        let inst = instance_name.to_string();
        Box::pin(async move {
            if digest.size_bytes <= 1024 * 1024 {
                let framed = encode_grpc_frame(&BatchReadBlobsRequest {
                    instance_name: inst,
                    digests: vec![digest],
                    acceptable_compressors: vec![COMPRESSOR_IDENTITY],
                    digest_function: DIGEST_FUNCTION_SHA256,
                });
                let (code, msg, raw) = self
                    .call_unary(
                        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs",
                        framed,
                    )
                    .await?;
                if code == GRPC_NOT_FOUND {
                    return Ok(None);
                }
                if code != GRPC_OK {
                    return Err(ReapiUpstreamError::Grpc { code, message: msg });
                }
                let frames = decode_grpc_frames(&raw).map_err(ReapiUpstreamError::Transport)?;
                let first = frames.first().ok_or_else(|| {
                    ReapiUpstreamError::Transport("empty BatchReadBlobs reply".to_string())
                })?;
                let resp = BatchReadBlobsResponse::decode(*first).map_err(|e| {
                    ReapiUpstreamError::Transport(format!("decode BatchReadBlobs: {e}"))
                })?;
                let Some(entry) = resp.responses.into_iter().next() else {
                    return Ok(None);
                };
                if let Some(st) = entry.status
                    && st.code != GRPC_OK
                {
                    if st.code == GRPC_NOT_FOUND {
                        return Ok(None);
                    }
                    return Err(ReapiUpstreamError::Grpc {
                        code: st.code,
                        message: st.message,
                    });
                }
                return Ok(Some(Bytes::from(entry.data)));
            }

            let resource = if inst.is_empty() {
                format!("blobs/{}/{}", digest.hash, digest.size_bytes)
            } else {
                format!("{inst}/blobs/{}/{}", digest.hash, digest.size_bytes)
            };
            self.call_stream_bytestream_read(&resource, digest.size_bytes)
                .await
        })
    }

    fn get_action_result_raw<'a>(
        &'a self,
        instance_name: &'a str,
        action_digest: ProtoDigest,
    ) -> UpstreamFuture<'a, Result<Option<Vec<u8>>, ReapiUpstreamError>> {
        let inst = instance_name.to_string();
        Box::pin(async move {
            let framed = encode_grpc_frame(&GetActionResultRequest {
                instance_name: inst,
                action_digest: Some(action_digest),
                inline_stdout: true,
                inline_stderr: true,
                inline_output_files: Vec::new(),
                digest_function: DIGEST_FUNCTION_SHA256,
            });
            let (code, msg, raw) = self
                .call_unary(
                    "/build.bazel.remote.execution.v2.ActionCache/GetActionResult",
                    framed,
                )
                .await?;
            if code == GRPC_NOT_FOUND {
                return Ok(None);
            }
            if code != GRPC_OK {
                return Err(ReapiUpstreamError::Grpc { code, message: msg });
            }
            let frames = decode_grpc_frames(&raw).map_err(ReapiUpstreamError::Transport)?;
            Ok(frames.first().map(|f| f.to_vec()))
        })
    }

    fn update_action_result_raw<'a>(
        &'a self,
        instance_name: &'a str,
        action_digest: ProtoDigest,
        raw_action_result: Vec<u8>,
    ) -> UpstreamFuture<'a, Result<Vec<u8>, ReapiUpstreamError>> {
        let inst = instance_name.to_string();
        Box::pin(async move {
            let req = RawUpdateActionResultRequest {
                instance_name: inst,
                action_digest: Some(action_digest),
                action_result: raw_action_result.clone(),
                digest_function: DIGEST_FUNCTION_SHA256,
            };
            let framed = encode_raw_grpc_frame(&req.encode_to_vec());
            let (code, msg, raw) = self
                .call_unary(
                    "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
                    framed,
                )
                .await?;
            if code != GRPC_OK {
                return Err(ReapiUpstreamError::Grpc { code, message: msg });
            }
            let frames = decode_grpc_frames(&raw).map_err(ReapiUpstreamError::Transport)?;
            Ok(frames.first().map_or(raw_action_result, |f| f.to_vec()))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use http::{HeaderMap, Response};
    use tokio::net::UnixListener;

    use super::*;

    async fn send_server_bytes(
        send: &mut h2::SendStream<Bytes>,
        mut payload: Bytes,
        split_step: usize,
    ) {
        while !payload.is_empty() {
            let want = split_step.min(payload.len());
            send.reserve_capacity(want);
            let Some(Ok(cap)) = std::future::poll_fn(|cx| send.poll_capacity(cx)).await else {
                return;
            };
            if cap == 0 {
                return;
            }
            let piece = payload.split_to(cap.min(want));
            if send.send_data(piece, false).is_err() {
                return;
            }
        }
    }

    #[tokio::test]
    async fn h2_client_reuses_connection_reconnects_handles_flow_control_and_multiframe_read() {
        let Ok(tmp) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let sock_path = tmp.path().join("reapi.sock");
        let Ok(listener) = UnixListener::bind(&sock_path) else {
            panic!("bind unix socket");
        };

        let accepts = Arc::new(AtomicUsize::new(0));
        let drop_after_reply = Arc::new(AtomicBool::new(false));
        let stored_blobs: Arc<RwLock<BTreeMap<String, Vec<u8>>>> =
            Arc::new(RwLock::new(BTreeMap::new()));

        let accepts_srv = Arc::clone(&accepts);
        let drop_srv = Arc::clone(&drop_after_reply);
        let blobs_srv = Arc::clone(&stored_blobs);

        let srv_task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                let blobs = Arc::clone(&blobs_srv);
                let drop_flag = Arc::clone(&drop_srv);
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(stream).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let blobs = Arc::clone(&blobs);
                        let should_drop = drop_flag.swap(false, Ordering::SeqCst);
                        let handle = tokio::spawn(async move {
                            let path = req.uri().path().to_owned();
                            let mut body = req.into_body();
                            let mut req_raw = Vec::new();
                            while let Some(Ok(chunk)) = body.data().await {
                                let _ = body.flow_control().release_capacity(chunk.len());
                                req_raw.extend_from_slice(&chunk);
                            }

                            let resp = Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap_or_else(|_| Response::new(()));
                            let Ok(mut send) = respond.send_response(resp, false) else {
                                return;
                            };

                            let mut trailers = HeaderMap::new();
                            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));

                            if path.ends_with("/FindMissingBlobs") {
                                let reply = encode_grpc_frame(&FindMissingBlobsResponse {
                                    missing_blob_digests: Vec::new(),
                                });
                                let _ = send.send_data(Bytes::from(reply), false);
                            } else if path.ends_with("/BatchUpdateBlobs") {
                                if let Ok(frames) = decode_grpc_frames(&req_raw)
                                    && let Some(first) = frames.first()
                                    && let Ok(decoded) = BatchUpdateBlobsRequest::decode(*first)
                                {
                                    let mut responses = Vec::new();
                                    for entry in decoded.requests {
                                        if let Some(d) = entry.digest {
                                            blobs.write().await.insert(d.hash.clone(), entry.data);
                                            responses.push(BatchUpdateBlobsResponseEntry {
                                                digest: Some(d),
                                                status: Some(super::super::proto::ProtoStatus {
                                                    code: GRPC_OK,
                                                    message: String::new(),
                                                }),
                                            });
                                        }
                                    }
                                    let reply =
                                        encode_grpc_frame(&BatchUpdateBlobsResponse { responses });
                                    let _ = send.send_data(Bytes::from(reply), false);
                                }
                            } else if path.ends_with("ByteStream/Write") {
                                if let Ok(frames) = decode_grpc_frames(&req_raw) {
                                    let mut resource = String::new();
                                    let mut assembled = Vec::new();
                                    for f in frames {
                                        if let Ok(w) = WriteRequest::decode(f) {
                                            if !w.resource_name.is_empty() {
                                                resource = w.resource_name;
                                            }
                                            assembled.extend_from_slice(&w.data);
                                        }
                                    }
                                    if let Some(hash) = resource.split('/').nth_back(1) {
                                        blobs
                                            .write()
                                            .await
                                            .insert(hash.to_owned(), assembled.clone());
                                    }
                                    let reply = encode_grpc_frame(&WriteResponse {
                                        committed_size: i64::try_from(assembled.len()).unwrap_or(0),
                                    });
                                    let _ = send.send_data(Bytes::from(reply), false);
                                }
                            } else if path.ends_with("ByteStream/Read")
                                && let Ok(frames) = decode_grpc_frames(&req_raw)
                                && let Some(first) = frames.first()
                                && let Ok(r) = ReadRequest::decode(*first)
                            {
                                let hash = r.resource_name.split('/').nth_back(1).unwrap_or("");
                                if let Some(data) = blobs.read().await.get(hash).cloned() {
                                    // Emit multiple ReadResponse gRPC frames split across odd
                                    // H2 DATA boundaries (cutting right across 5-byte headers!).
                                    let mut all_frames = Vec::new();
                                    for chunk in data.chunks(128 * 1024) {
                                        all_frames.extend_from_slice(&encode_grpc_frame(
                                            &ReadResponse {
                                                data: chunk.to_vec(),
                                            },
                                        ));
                                    }
                                    send_server_bytes(&mut send, Bytes::from(all_frames), 17_333)
                                        .await;
                                } else {
                                    trailers
                                        .insert("grpc-status", http::HeaderValue::from_static("5"));
                                }
                            }

                            let _ = send.send_trailers(trailers);
                        });
                        if should_drop {
                            conn.graceful_shutdown();
                            // Drive connection until the in-flight stream finishes and GOAWAY flushes.
                            let _ = tokio::join!(handle, async {
                                while let Some(Ok(_)) = conn.accept().await {}
                            });
                            break;
                        }
                    }
                });
            }
        });

        let client = H2UnixReapiClient::new(&sock_path)
            .with_timeouts(Duration::from_secs(5), Duration::from_secs(10));

        // 1. Multiple unary calls reuse a single persistent H2 connection.
        assert!(
            client
                .find_missing_blobs("public", Vec::new())
                .await
                .is_ok()
        );
        assert!(
            client
                .find_missing_blobs("public", Vec::new())
                .await
                .is_ok()
        );
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        // 2. Large unary upload (> 64 KiB H2 initial window, <= 1 MiB BatchUpdateBlobs)
        //    succeeds cleanly under H2 flow control on the SAME pooled connection.
        let large_unary: Vec<u8> = (0..(300 * 1024))
            .map(|i| u8::try_from((i * 31 + 7) & 0xff).unwrap_or(0))
            .collect();
        let unary_digest = sha256_proto_digest(&large_unary);
        assert!(
            client
                .put_blob(
                    "public",
                    unary_digest.clone(),
                    Bytes::from(large_unary.clone())
                )
                .await
                .is_ok()
        );
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        assert_eq!(
            stored_blobs.read().await.get(&unary_digest.hash),
            Some(&large_unary)
        );

        // 3. Multi-frame streaming ByteStream.Write + ByteStream.Read (> 1 MiB)
        //    reassembles byte-exact across odd H2 DATA boundaries.
        let huge_blob: Vec<u8> = (0..1_300_000usize)
            .map(|i| u8::try_from((i * 19 + (i >> 5)) & 0xff).unwrap_or(0))
            .collect();
        let huge_digest = sha256_proto_digest(&huge_blob);
        assert!(
            client
                .put_blob(
                    "public",
                    huge_digest.clone(),
                    Bytes::from(huge_blob.clone())
                )
                .await
                .is_ok()
        );
        let Ok(Some(read_back)) = client.get_blob("public", huge_digest).await else {
            panic!("ByteStream.Read returned None or Err");
        };
        assert_eq!(read_back.as_ref(), huge_blob.as_slice());
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        // 4. Server closes connection -> client automatically reconnects on next call.
        drop_after_reply.store(true, Ordering::SeqCst);
        assert!(
            client
                .find_missing_blobs("public", Vec::new())
                .await
                .is_ok()
        );
        // Yield briefly so the server closes the first connection.
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            client
                .find_missing_blobs("public", Vec::new())
                .await
                .is_ok()
        );
        assert_eq!(accepts.load(Ordering::SeqCst), 2);

        srv_task.abort();
    }

    #[tokio::test]
    async fn h2_client_enforces_request_timeout_on_stalled_upstream() {
        let Ok(tmp) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let sock_path = tmp.path().join("stalled.sock");
        let Ok(listener) = UnixListener::bind(&sock_path) else {
            panic!("bind unix socket");
        };

        // Accept H2 connection and never send a response on any stream.
        let srv_task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await
                && let Ok(mut conn) = h2::server::handshake(stream).await
            {
                let mut held = Vec::new();
                while let Some(Ok((req, respond))) = conn.accept().await {
                    held.push((req, respond));
                }
            }
        });

        let client = H2UnixReapiClient::new(&sock_path)
            .with_timeouts(Duration::from_millis(200), Duration::from_millis(150));
        let res = client.find_missing_blobs("public", Vec::new()).await;
        assert!(
            matches!(res, Err(ReapiUpstreamError::Transport(ref msg)) if msg.contains("timed out")),
            "expected request timeout error, got: {res:?}"
        );

        srv_task.abort();
    }
}
