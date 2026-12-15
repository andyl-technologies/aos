//! Pluggable, mockable [`ReapiUpstreamClient`] trait for CAS, ActionCache, and
//! ByteStream operations, plus [`H2UnixReapiClient`] (`h2` over Unix domain
//! socket) and [`MemoryReapiUpstream`] (domain-partitioned in-memory backend).

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use http::Request;
use prost::Message as _;
use sha2::{Digest as _, Sha256};
use tokio::net::UnixStream;
use tokio::sync::RwLock;

use super::proto::{
    BatchReadBlobsRequest, BatchReadBlobsResponse, BatchUpdateBlobsRequest,
    BatchUpdateBlobsResponse, COMPRESSOR_IDENTITY, DIGEST_FUNCTION_SHA256, FindMissingBlobsRequest,
    FindMissingBlobsResponse, GRPC_NOT_FOUND, GRPC_OK, GetActionResultRequest,
    GetCapabilitiesRequest, ProtoDigest, RawUpdateActionResultRequest, ReadRequest, ReadResponse,
    ServerCapabilities, WriteRequest, WriteResponse, decode_grpc_frames, encode_grpc_frame,
    encode_raw_grpc_frame,
};
use terrane_surfaces::reapi_proto::{BatchUpdateBlobsRequestEntry, BatchUpdateBlobsResponseEntry};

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

/// Domain-partitioned in-memory [`ReapiUpstreamClient`] for deterministic tests
/// and standalone broker mode without an external `terraned` sidecar.
#[derive(Debug, Default, Clone)]
pub struct MemoryReapiUpstream {
    blobs: Arc<RwLock<BTreeMap<(String, String), Bytes>>>,
    action_cache: Arc<RwLock<BTreeMap<(String, String), Vec<u8>>>>,
}

impl MemoryReapiUpstream {
    /// Creates an empty in-memory REAPI CAS + ActionCache backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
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
            self.blobs.write().await.insert((dom, digest.hash), data);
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
            self.action_cache
                .write()
                .await
                .insert((dom, action_digest.hash), raw_action_result.clone());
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
            let mut out = Vec::with_capacity(usize::try_from(digest.size_bytes).unwrap_or(0));
            for f in frames {
                let chunk = ReadResponse::decode(f).map_err(|e| {
                    ReapiUpstreamError::Transport(format!("decode ReadResponse: {e}"))
                })?;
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
