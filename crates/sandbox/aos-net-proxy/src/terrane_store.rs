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
//! # Domain partitioning & verification
//!
//! Every CAS and ActionCache RPC passes `instance_name = domain` (`"public"` or
//! `"private/<name>"`), so blobs fetched for a private domain are never indexed
//! or visible under `"public"` or another private domain. Every blob fetched
//! from L2 is independently re-hashed across SHA-256, SHA-512, and BLAKE3
//! before local materialization (fail-closed against backend corruption).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use http::Request;
use prost::Message as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256, Sha512};
use tokio::net::UnixStream;
use tokio::sync::RwLock;

use super::store::DiskFetchBlobStore;
use super::traits::{
    BoxFuture, FetchBlobRef, FetchBlobStore, FetchBlobWriter, FetchDigest, ProxyError,
};

/// Maximum blob size sent via unary `BatchUpdateBlobs` / `BatchReadBlobs`
/// (`2 MiB`); larger blobs stream over `google.bytestream.ByteStream`.
const MAX_BATCH_BLOB_BYTES: usize = 2 * 1024 * 1024;

/// Streaming chunk size for `ByteStream.Write` uploads (`256 KiB`).
const BYTESTREAM_CHUNK_BYTES: usize = 256 * 1024;

const GRPC_OK: i32 = 0;
const GRPC_NOT_FOUND: i32 = 5;
const DIGEST_FUNCTION_SHA256: i32 = 1;
const COMPRESSOR_IDENTITY: i32 = 0;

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

    /// Stores a raw blob under `(domain, sha256_hex)` in CAS.
    fn put_blob<'a>(
        &'a self,
        domain: &'a str,
        sha256_hex: &'a str,
        data: Bytes,
    ) -> BoxFuture<'a, Result<(), ProxyError>>;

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
struct RpcStatus {
    #[prost(int32, tag = "1")]
    code: i32,
    #[prost(string, tag = "2")]
    message: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct BatchUpdateEntry {
    #[prost(message, optional, tag = "1")]
    digest: Option<ReapiDigest>,
    #[prost(bytes = "vec", tag = "2")]
    data: Vec<u8>,
    #[prost(int32, tag = "3")]
    compressor: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct BatchUpdateRequest {
    #[prost(string, tag = "1")]
    instance_name: String,
    #[prost(message, repeated, tag = "2")]
    requests: Vec<BatchUpdateEntry>,
    #[prost(int32, tag = "5")]
    digest_function: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct BatchUpdateRespEntry {
    #[prost(message, optional, tag = "1")]
    digest: Option<ReapiDigest>,
    #[prost(message, optional, tag = "2")]
    status: Option<RpcStatus>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct BatchUpdateResponse {
    #[prost(message, repeated, tag = "1")]
    responses: Vec<BatchUpdateRespEntry>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct BatchReadRequest {
    #[prost(string, tag = "1")]
    instance_name: String,
    #[prost(message, repeated, tag = "2")]
    digests: Vec<ReapiDigest>,
    #[prost(int32, repeated, tag = "3")]
    acceptable_compressors: Vec<i32>,
    #[prost(int32, tag = "4")]
    digest_function: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct BatchReadRespEntry {
    #[prost(message, optional, tag = "1")]
    digest: Option<ReapiDigest>,
    #[prost(bytes = "vec", tag = "2")]
    data: Vec<u8>,
    #[prost(int32, tag = "4")]
    compressor: i32,
    #[prost(message, optional, tag = "3")]
    status: Option<RpcStatus>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct BatchReadResponse {
    #[prost(message, repeated, tag = "1")]
    responses: Vec<BatchReadRespEntry>,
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

fn encode_grpc_frame<M: prost::Message>(msg: &M) -> Result<Vec<u8>, ProxyError> {
    let body = msg.encode_to_vec();
    let len = u32::try_from(body.len()).map_err(|_| ProxyError::Storage {
        message: "gRPC frame exceeds u32 length".to_string(),
    })?;
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(0u8);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

fn decode_grpc_frames(raw: &[u8]) -> Result<Vec<Vec<u8>>, ProxyError> {
    let mut frames = Vec::new();
    let mut idx = 0usize;
    while idx < raw.len() {
        if raw.len() - idx < 5 {
            return Err(ProxyError::Storage {
                message: "truncated gRPC frame header".to_string(),
            });
        }
        if raw[idx] != 0 {
            return Err(ProxyError::Storage {
                message: format!("unsupported gRPC compression flag {}", raw[idx]),
            });
        }
        let len =
            u32::from_be_bytes([raw[idx + 1], raw[idx + 2], raw[idx + 3], raw[idx + 4]]) as usize;
        idx += 5;
        if raw.len() - idx < len {
            return Err(ProxyError::Storage {
                message: "truncated gRPC frame payload".to_string(),
            });
        }
        frames.push(raw[idx..idx + len].to_vec());
        idx += len;
    }
    Ok(frames)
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

/// Production HTTP/2 gRPC [`TerraneCasBackend`] talking to `terraned`'s
/// domain-partitioned REAPI v2 Unix socket.
#[derive(Debug, Clone)]
pub struct H2UnixTerraneCasBackend {
    socket_path: PathBuf,
}

impl H2UnixTerraneCasBackend {
    /// Creates a new HTTP/2 gRPC backend targeting `socket_path`.
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    async fn call_h2(
        &self,
        path: &str,
        request_frames: Vec<Vec<u8>>,
    ) -> Result<(i32, String, Vec<u8>), ProxyError> {
        let stream =
            UnixStream::connect(&self.socket_path)
                .await
                .map_err(|e| ProxyError::Storage {
                    message: format!("connect terrane REAPI {}: {e}", self.socket_path.display()),
                })?;
        let (mut send_req, conn) =
            h2::client::handshake(stream)
                .await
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

        let (resp_fut, mut send_stream) =
            send_req
                .send_request(req, false)
                .map_err(|e| ProxyError::Storage {
                    message: format!("send h2 request {path}: {e}"),
                })?;

        let last_idx = request_frames.len().saturating_sub(1);
        for (idx, frame) in request_frames.into_iter().enumerate() {
            let eos = idx == last_idx;
            send_stream
                .send_data(Bytes::from(frame), eos)
                .map_err(|e| ProxyError::Storage {
                    message: format!("send h2 frame {path}: {e}"),
                })?;
        }

        let resp = resp_fut.await.map_err(|e| ProxyError::Storage {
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
        while let Some(chunk) = recv_body.data().await {
            let chunk = chunk.map_err(|e| ProxyError::Storage {
                message: format!("read h2 data {path}: {e}"),
            })?;
            raw.extend_from_slice(&chunk);
            let _ = recv_body.flow_control().release_capacity(chunk.len());
        }
        let trailers = recv_body
            .trailers()
            .await
            .map_err(|e| ProxyError::Storage {
                message: format!("read h2 trailers {path}: {e}"),
            })?;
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

        Ok((status, message, raw))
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
            if usize::try_from(size).is_ok_and(|n| n <= MAX_BATCH_BLOB_BYTES) {
                let req = BatchReadRequest {
                    instance_name: dom,
                    digests: vec![ReapiDigest {
                        hash,
                        size_bytes: size,
                    }],
                    acceptable_compressors: vec![COMPRESSOR_IDENTITY],
                    digest_function: DIGEST_FUNCTION_SHA256,
                };
                let frame = encode_grpc_frame(&req)?;
                let (status, message, raw) = self
                    .call_h2(
                        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs",
                        vec![frame],
                    )
                    .await?;
                if status == GRPC_NOT_FOUND {
                    return Ok(None);
                }
                if status != GRPC_OK {
                    return Err(ProxyError::Storage {
                        message: format!("BatchReadBlobs failed (status {status}): {message}"),
                    });
                }
                let frames = decode_grpc_frames(&raw)?;
                let Some(first) = frames.first() else {
                    return Ok(None);
                };
                let resp = BatchReadResponse::decode(first.as_slice()).map_err(|e| {
                    ProxyError::Storage {
                        message: format!("decode BatchReadBlobsResponse: {e}"),
                    }
                })?;
                let Some(entry) = resp.responses.into_iter().next() else {
                    return Ok(None);
                };
                let code = entry.status.as_ref().map_or(GRPC_OK, |s| s.code);
                if code == GRPC_NOT_FOUND {
                    return Ok(None);
                }
                if code != GRPC_OK {
                    let msg = entry.status.map(|s| s.message).unwrap_or_default();
                    return Err(ProxyError::Storage {
                        message: format!("BatchReadBlobs entry error ({code}): {msg}"),
                    });
                }
                return Ok(Some(Bytes::from(entry.data)));
            }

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
            let frame = encode_grpc_frame(&req)?;
            let (status, message, raw) = self
                .call_h2("/google.bytestream.ByteStream/Read", vec![frame])
                .await?;
            if status == GRPC_NOT_FOUND {
                return Ok(None);
            }
            if status != GRPC_OK {
                return Err(ProxyError::Storage {
                    message: format!("ByteStream.Read failed (status {status}): {message}"),
                });
            }
            let frames = decode_grpc_frames(&raw)?;
            let mut out = Vec::new();
            for f in frames {
                let chunk =
                    ByteStreamReadResp::decode(f.as_slice()).map_err(|e| ProxyError::Storage {
                        message: format!("decode ByteStreamReadResp: {e}"),
                    })?;
                out.extend_from_slice(&chunk.data);
            }
            Ok(Some(Bytes::from(out)))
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
            let size = i64::try_from(data.len()).unwrap_or(i64::MAX);
            if data.len() <= MAX_BATCH_BLOB_BYTES {
                let req = BatchUpdateRequest {
                    instance_name: dom,
                    requests: vec![BatchUpdateEntry {
                        digest: Some(ReapiDigest {
                            hash,
                            size_bytes: size,
                        }),
                        data: data.to_vec(),
                        compressor: COMPRESSOR_IDENTITY,
                    }],
                    digest_function: DIGEST_FUNCTION_SHA256,
                };
                let frame = encode_grpc_frame(&req)?;
                let (status, message, raw) = self
                    .call_h2(
                        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
                        vec![frame],
                    )
                    .await?;
                if status != GRPC_OK {
                    return Err(ProxyError::Storage {
                        message: format!("BatchUpdateBlobs failed (status {status}): {message}"),
                    });
                }
                let frames = decode_grpc_frames(&raw)?;
                if let Some(first) = frames.first() {
                    let resp = BatchUpdateResponse::decode(first.as_slice()).map_err(|e| {
                        ProxyError::Storage {
                            message: format!("decode BatchUpdateBlobsResponse: {e}"),
                        }
                    })?;
                    if let Some(entry) = resp.responses.into_iter().next()
                        && let Some(st) = entry.status
                        && st.code != GRPC_OK
                    {
                        return Err(ProxyError::Storage {
                            message: format!(
                                "BatchUpdateBlobs entry error ({}): {}",
                                st.code, st.message
                            ),
                        });
                    }
                }
                return Ok(());
            }

            let seq = WRITE_UUID_SEQ.fetch_add(1, Ordering::Relaxed);
            let resource = if dom.is_empty() {
                format!(
                    "uploads/np-{}-{seq}/blobs/{hash}/{size}",
                    std::process::id()
                )
            } else {
                format!(
                    "{dom}/uploads/np-{}-{seq}/blobs/{hash}/{size}",
                    std::process::id()
                )
            };

            let mut frames = Vec::new();
            let mut offset: usize = 0;
            while offset < data.len() {
                let end = (offset + BYTESTREAM_CHUNK_BYTES).min(data.len());
                let finish = end == data.len();
                let req = ByteStreamWriteReq {
                    resource_name: if offset == 0 {
                        resource.clone()
                    } else {
                        String::new()
                    },
                    write_offset: i64::try_from(offset).unwrap_or(i64::MAX),
                    finish_write: finish,
                    data: data[offset..end].to_vec(),
                };
                frames.push(encode_grpc_frame(&req)?);
                offset = end;
            }
            if frames.is_empty() {
                let req = ByteStreamWriteReq {
                    resource_name: resource,
                    write_offset: 0,
                    finish_write: true,
                    data: Vec::new(),
                };
                frames.push(encode_grpc_frame(&req)?);
            }

            let (status, message, raw) = self
                .call_h2("/google.bytestream.ByteStream/Write", frames)
                .await?;
            if status != GRPC_OK {
                return Err(ProxyError::Storage {
                    message: format!("ByteStream.Write failed (status {status}): {message}"),
                });
            }
            let resp_frames = decode_grpc_frames(&raw)?;
            if let Some(first) = resp_frames.first() {
                let resp = ByteStreamWriteResp::decode(first.as_slice()).map_err(|e| {
                    ProxyError::Storage {
                        message: format!("decode ByteStreamWriteResp: {e}"),
                    }
                })?;
                if resp.committed_size != size {
                    return Err(ProxyError::Storage {
                        message: format!(
                            "ByteStream.Write committed size mismatch: expected {size}, got {}",
                            resp.committed_size
                        ),
                    });
                }
            }
            Ok(())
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
                .call_h2(
                    "/build.bazel.remote.execution.v2.ActionCache/GetActionResult",
                    vec![frame],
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
            let entry: TerraneBlobIndexEntry =
                serde_json::from_slice(&ar.stdout_raw).map_err(|e| ProxyError::Storage {
                    message: format!("decode TerraneBlobIndexEntry: {e}"),
                })?;
            Ok(Some(entry))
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
                .call_h2(
                    "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
                    vec![frame],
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

/// Domain-partitioned [`FetchBlobStore`] combining a bounded local L1
/// [`DiskFetchBlobStore`] (for streaming staging and `SCM_RIGHTS` FD handoff)
/// with a shared L2 [`TerraneCasBackend`] (`terraned` REAPI v2 CAS +
/// ActionCache).
#[derive(Clone)]
pub struct TerraneFetchBlobStore {
    local: DiskFetchBlobStore,
    backend: Arc<dyn TerraneCasBackend>,
    strict_backend: bool,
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
        }
    }

    /// Configures whether L2 Terrane backend errors propagate immediately
    /// (`true`) or degrade gracefully to the local L1 disk cache (`false`).
    #[must_use]
    pub const fn with_strict_backend(mut self, strict: bool) -> Self {
        self.strict_backend = strict;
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

            let raw_bytes = if let Some(inline) = &blob.inline_bytes {
                inline.clone()
            } else if let Some(path) = &blob.path {
                match fs::read(path) {
                    Ok(buf) => Bytes::from(buf),
                    Err(err) => {
                        if self.strict_backend {
                            return Err(ProxyError::Storage {
                                message: format!("read committed blob {}: {err}", path.display()),
                            });
                        }
                        tracing::warn!(
                            path = %path.display(),
                            error = %err,
                            "skipping L2 Terrane CAS upload after local read failure"
                        );
                        return Ok(blob);
                    }
                }
            } else {
                return Ok(blob);
            };

            let sha256_hex = hex::encode(sha256);
            let entry = TerraneBlobIndexEntry {
                size: blob.size,
                sha256: sha256_hex.clone(),
                sha512: hex::encode(sha512),
                blake3: hex::encode(blake3),
            };

            if let Err(err) = self
                .backend
                .put_blob(&domain_owned, &sha256_hex, raw_bytes)
                .await
            {
                if self.strict_backend {
                    return Err(err);
                }
                tracing::warn!(
                    domain = %domain_owned,
                    sha256 = %sha256_hex,
                    error = %err,
                    "L2 Terrane CAS put_blob failed; keeping local L1 cache copy"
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

            let size_i64 = i64::try_from(entry.size).map_err(|_| ProxyError::Storage {
                message: format!("invalid blob size {}", entry.size),
            })?;
            let raw = match self
                .backend
                .get_blob(&domain_owned, &entry.sha256, size_i64)
                .await
            {
                Ok(Some(bytes)) => bytes,
                Ok(None) => return Ok(None),
                Err(err) => {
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

            // Fail-closed: independently re-hash every L2 blob across all three
            // algorithms before trusting or materializing it locally.
            let actual_sha256: [u8; 32] = Sha256::digest(&raw).into();
            let actual_sha512: [u8; 64] = Sha512::digest(&raw).into();
            let actual_blake3: [u8; 32] = *blake3::hash(&raw).as_bytes();
            let matches_expected = match &expected_owned {
                FetchDigest::Sha256(exp) => actual_sha256 == *exp,
                FetchDigest::Sha512(exp) => actual_sha512 == *exp,
                FetchDigest::Blake3(exp) => actual_blake3 == *exp,
            };
            if !matches_expected
                || (raw.len() as u64) != entry.size
                || hex::encode(actual_sha256) != entry.sha256
            {
                let actual_hex = match expected_owned {
                    FetchDigest::Sha256(_) => hex::encode(actual_sha256),
                    FetchDigest::Sha512(_) => hex::encode(actual_sha512),
                    FetchDigest::Blake3(_) => hex::encode(actual_blake3),
                };
                return Err(ProxyError::HashMismatch {
                    alg: expected_owned.alg().as_str().to_string(),
                    expected: expected_owned.to_hex(),
                    actual: Some(actual_hex),
                });
            }

            // Materialize locally into L1 DiskFetchBlobStore so `SCM_RIGHTS` FD
            // handoff opens a verified immutable local inode.
            let mut writer = self.local.begin_write(raw.len() as u64).await?;
            writer.write_chunk(&raw).await?;
            let materialized = writer
                .commit(&domain_owned, actual_sha256, actual_sha512, actual_blake3)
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
}
