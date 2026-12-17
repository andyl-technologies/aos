//! Pluggable, mockable [`ReapiUpstreamClient`] trait for CAS, ActionCache, and
//! ByteStream operations, plus [`H2UnixReapiClient`] (`h2` over Unix domain
//! socket) and [`MemoryReapiUpstream`] (domain-partitioned in-memory backend).

use std::future::Future;
use std::io::Read as _;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use http::Request;
use prost::Message as _;
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncReadExt as _;
use tokio::net::UnixStream;
use tokio::sync::RwLock;

use crate::scope::BoundedMap;

use super::proto::{
    BatchReadBlobsRequest, BatchReadBlobsResponse, BatchUpdateBlobsRequest,
    BatchUpdateBlobsResponse, COMPRESSOR_IDENTITY, DIGEST_FUNCTION_SHA256, FindMissingBlobsRequest,
    FindMissingBlobsResponse, GRPC_NOT_FOUND, GRPC_OK, GetActionResultRequest,
    GetCapabilitiesRequest, MAX_GRPC_BODY_BYTES, ProtoDigest, RawUpdateActionResultRequest,
    ReadRequest, ReadResponse, ServerCapabilities, WriteRequest, WriteResponse, decode_grpc_frames,
    encode_grpc_frame, encode_raw_grpc_frame,
};
use terrane_surfaces::reapi_proto::{BatchUpdateBlobsRequestEntry, BatchUpdateBlobsResponseEntry};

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
            let caps = terrane_surfaces::reapi::Capabilities {
                instance_name: Vec::new(),
                digest_functions: vec![terrane_surfaces::reapi::DigestAlg::Sha256],
                supported_compressors: vec![terrane_surfaces::reapi::Compressor::Identity],
                action_cache_update_enabled: true,
            };
            Ok(ServerCapabilities::from_domain(&caps, 64 * 1024 * 1024))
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

/// Production HTTP/2 gRPC [`ReapiUpstreamClient`] talking to a local REAPI v2
/// sidecar (such as `terraned`) over a Unix domain socket via `h2`.
#[derive(Debug, Clone)]
pub struct H2UnixReapiClient {
    socket_path: PathBuf,
}

impl H2UnixReapiClient {
    /// Creates an HTTP/2 gRPC client targeting `socket_path`.
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    async fn call_stream_bytestream_write(
        &self,
        resource: &str,
        data: &Bytes,
    ) -> Result<(i32, String, Vec<u8>), ReapiUpstreamError> {
        const CHUNK_SIZE: usize = 256 * 1024;

        let stream = UnixStream::connect(&self.socket_path).await.map_err(|e| {
            ReapiUpstreamError::Transport(format!("connect {}: {e}", self.socket_path.display()))
        })?;
        let (mut send_req, conn) = h2::client::handshake(stream)
            .await
            .map_err(|e| ReapiUpstreamError::Transport(format!("h2 handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method(http::Method::POST)
            .uri("http://localhost/google.bytestream.ByteStream/Write")
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .map_err(|e| ReapiUpstreamError::Transport(format!("build h2 request: {e}")))?;

        let (resp_fut, mut send_stream) = send_req
            .send_request(req, false)
            .map_err(|e| ReapiUpstreamError::Transport(format!("send h2 headers: {e}")))?;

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
            let mut frame = Bytes::from(encode_grpc_frame(&msg));
            while !frame.is_empty() {
                send_stream.reserve_capacity(frame.len());
                let cap = std::future::poll_fn(|cx| send_stream.poll_capacity(cx))
                    .await
                    .ok_or_else(|| {
                        ReapiUpstreamError::Transport("h2 send stream closed".to_string())
                    })?
                    .map_err(|e| ReapiUpstreamError::Transport(format!("h2 poll_capacity: {e}")))?;
                let piece = frame.split_to(cap.min(frame.len()));
                let is_eos = finish && frame.is_empty();
                send_stream
                    .send_data(piece, is_eos)
                    .map_err(|e| ReapiUpstreamError::Transport(format!("send h2 chunk: {e}")))?;
            }
            if finish {
                break;
            }
            offset = end;
        }

        let resp = resp_fut
            .await
            .map_err(|e| ReapiUpstreamError::Transport(format!("await h2 response: {e}")))?;

        let mut grpc_status = resp
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<i32>().ok());
        let mut grpc_message = resp
            .headers()
            .get("grpc-message")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();

        let mut body = resp.into_body();
        let mut raw = Vec::new();
        while let Some(chunk_res) = body.data().await {
            let chunk = chunk_res
                .map_err(|e| ReapiUpstreamError::Transport(format!("read h2 body: {e}")))?;
            if raw.len().saturating_add(chunk.len()) > MAX_GRPC_BODY_BYTES {
                return Err(ReapiUpstreamError::Transport(
                    "upstream gRPC response exceeded MAX_GRPC_BODY_BYTES".to_string(),
                ));
            }
            let _ = body.flow_control().release_capacity(chunk.len());
            raw.extend_from_slice(&chunk);
        }
        if let Ok(Some(trailers)) = body.trailers().await {
            if let Some(st) = trailers
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<i32>().ok())
            {
                grpc_status = Some(st);
            }
            if let Some(msg) = trailers.get("grpc-message").and_then(|v| v.to_str().ok()) {
                grpc_message = msg.to_string();
            }
        }

        Ok((grpc_status.unwrap_or(GRPC_OK), grpc_message, raw))
    }

    async fn call_stream_bytestream_write_fd(
        &self,
        resource: &str,
        expected_size: u64,
        std_file: std::fs::File,
    ) -> Result<(i32, String, Vec<u8>), ReapiUpstreamError> {
        const CHUNK_SIZE: usize = 256 * 1024;

        let stream = UnixStream::connect(&self.socket_path).await.map_err(|e| {
            ReapiUpstreamError::Transport(format!("connect {}: {e}", self.socket_path.display()))
        })?;
        let (mut send_req, conn) = h2::client::handshake(stream)
            .await
            .map_err(|e| ReapiUpstreamError::Transport(format!("h2 handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method(http::Method::POST)
            .uri("http://localhost/google.bytestream.ByteStream/Write")
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .map_err(|e| ReapiUpstreamError::Transport(format!("build h2 request: {e}")))?;

        let (resp_fut, mut send_stream) = send_req
            .send_request(req, false)
            .map_err(|e| ReapiUpstreamError::Transport(format!("send h2 headers: {e}")))?;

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
            let mut frame = Bytes::from(encode_grpc_frame(&msg));
            while !frame.is_empty() {
                send_stream.reserve_capacity(frame.len());
                let cap = std::future::poll_fn(|cx| send_stream.poll_capacity(cx))
                    .await
                    .ok_or_else(|| {
                        ReapiUpstreamError::Transport("h2 send stream closed".to_string())
                    })?
                    .map_err(|e| ReapiUpstreamError::Transport(format!("h2 poll_capacity: {e}")))?;
                let piece = frame.split_to(cap.min(frame.len()));
                let is_eos = frame.is_empty();
                send_stream
                    .send_data(piece, is_eos)
                    .map_err(|e| ReapiUpstreamError::Transport(format!("send h2 chunk: {e}")))?;
            }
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
                let mut frame = Bytes::from(encode_grpc_frame(&msg));
                while !frame.is_empty() {
                    send_stream.reserve_capacity(frame.len());
                    let cap = std::future::poll_fn(|cx| send_stream.poll_capacity(cx))
                        .await
                        .ok_or_else(|| {
                            ReapiUpstreamError::Transport("h2 send stream closed".to_string())
                        })?
                        .map_err(|e| {
                            ReapiUpstreamError::Transport(format!("h2 poll_capacity: {e}"))
                        })?;
                    let piece = frame.split_to(cap.min(frame.len()));
                    let is_eos = finish && frame.is_empty();
                    send_stream.send_data(piece, is_eos).map_err(|e| {
                        ReapiUpstreamError::Transport(format!("send h2 chunk: {e}"))
                    })?;
                }
                offset = next_offset;
            }
        }

        let resp = resp_fut
            .await
            .map_err(|e| ReapiUpstreamError::Transport(format!("await h2 response: {e}")))?;
        let mut grpc_status = resp
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<i32>().ok());
        let mut grpc_message = resp
            .headers()
            .get("grpc-message")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();

        let mut body = resp.into_body();
        let mut raw = Vec::new();
        while let Some(chunk_res) = body.data().await {
            let chunk = chunk_res
                .map_err(|e| ReapiUpstreamError::Transport(format!("read h2 body: {e}")))?;
            if raw.len().saturating_add(chunk.len()) > MAX_GRPC_BODY_BYTES {
                return Err(ReapiUpstreamError::Transport(
                    "upstream ByteStream/Write response exceeded MAX_GRPC_BODY_BYTES".to_string(),
                ));
            }
            let _ = body.flow_control().release_capacity(chunk.len());
            raw.extend_from_slice(&chunk);
        }
        if let Ok(Some(trailers)) = body.trailers().await {
            if let Some(st) = trailers
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<i32>().ok())
            {
                grpc_status = Some(st);
            }
            if let Some(msg) = trailers.get("grpc-message").and_then(|v| v.to_str().ok()) {
                grpc_message = msg.to_string();
            }
        }

        Ok((grpc_status.unwrap_or(GRPC_OK), grpc_message, raw))
    }

    async fn call_unary(
        &self,
        path: &str,
        framed_req: Vec<u8>,
    ) -> Result<(i32, String, Vec<u8>), ReapiUpstreamError> {
        let stream = UnixStream::connect(&self.socket_path).await.map_err(|e| {
            ReapiUpstreamError::Transport(format!("connect {}: {e}", self.socket_path.display()))
        })?;
        let (mut send_req, conn) = h2::client::handshake(stream)
            .await
            .map_err(|e| ReapiUpstreamError::Transport(format!("h2 handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method(http::Method::POST)
            .uri(format!("http://localhost{path}"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .map_err(|e| ReapiUpstreamError::Transport(format!("build h2 request: {e}")))?;

        let (resp_fut, mut send_stream) = send_req
            .send_request(req, false)
            .map_err(|e| ReapiUpstreamError::Transport(format!("send h2 headers: {e}")))?;
        send_stream
            .send_data(Bytes::from(framed_req), true)
            .map_err(|e| ReapiUpstreamError::Transport(format!("send h2 body: {e}")))?;

        let resp = resp_fut
            .await
            .map_err(|e| ReapiUpstreamError::Transport(format!("await h2 response: {e}")))?;

        let mut grpc_status = resp
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<i32>().ok());
        let mut grpc_message = resp
            .headers()
            .get("grpc-message")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();

        let mut body = resp.into_body();
        let mut raw = Vec::new();
        while let Some(chunk_res) = body.data().await {
            let chunk = chunk_res
                .map_err(|e| ReapiUpstreamError::Transport(format!("read h2 body: {e}")))?;
            if raw.len().saturating_add(chunk.len()) > MAX_GRPC_BODY_BYTES {
                return Err(ReapiUpstreamError::Transport(
                    "upstream gRPC response exceeded MAX_GRPC_BODY_BYTES".to_string(),
                ));
            }
            let _ = body.flow_control().release_capacity(chunk.len());
            raw.extend_from_slice(&chunk);
        }
        if let Ok(Some(trailers)) = body.trailers().await {
            if let Some(st) = trailers
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<i32>().ok())
            {
                grpc_status = Some(st);
            }
            if let Some(msg) = trailers.get("grpc-message").and_then(|v| v.to_str().ok()) {
                grpc_message = msg.to_string();
            }
        }

        Ok((grpc_status.unwrap_or(GRPC_OK), grpc_message, raw))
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
            let framed = encode_grpc_frame(&ReadRequest {
                resource_name: resource,
                read_offset: 0,
                read_limit: 0,
            });
            let (code, msg, raw) = self
                .call_unary("/google.bytestream.ByteStream/Read", framed)
                .await?;
            if code == GRPC_NOT_FOUND {
                return Ok(None);
            }
            if code != GRPC_OK {
                return Err(ReapiUpstreamError::Grpc { code, message: msg });
            }
            let frames = decode_grpc_frames(&raw).map_err(ReapiUpstreamError::Transport)?;
            let prealloc = usize::try_from(digest.size_bytes)
                .unwrap_or(0)
                .min(MAX_BLOB_PREALLOC_BYTES);
            let mut out = Vec::with_capacity(prealloc);
            for f in frames {
                let chunk = ReadResponse::decode(f).map_err(|e| {
                    ReapiUpstreamError::Transport(format!("decode ReadResponse: {e}"))
                })?;
                if out.len().saturating_add(chunk.data.len()) > MAX_GRPC_BODY_BYTES {
                    return Err(ReapiUpstreamError::Transport(
                        "ByteStream/Read payload exceeded MAX_GRPC_BODY_BYTES".to_string(),
                    ));
                }
                out.extend_from_slice(&chunk.data);
            }
            Ok(Some(Bytes::from(out)))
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
