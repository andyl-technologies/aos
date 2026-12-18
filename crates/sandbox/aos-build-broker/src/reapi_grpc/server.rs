//! Live REAPI v2 + Google ByteStream + Bazel Remote Asset v1 HTTP/2 gRPC server
//! over Unix domain sockets (`h2 0.4` + `prost 0.13`).
//!
//! Serves:
//! - `build.bazel.remote.execution.v2.Capabilities/GetCapabilities`
//! - `build.bazel.remote.execution.v2.ContentAddressableStorage/{FindMissingBlobs,BatchUpdateBlobs,BatchReadBlobs}`
//! - `build.bazel.remote.execution.v2.ActionCache/{GetActionResult,UpdateActionResult}`
//! - `google.bytestream.ByteStream/{Read,Write}`
//! - `build.bazel.remote.execution.v2.Execution/{Execute,WaitExecution}`
//! - `google.longrunning.Operations/GetOperation`
//! - `build.bazel.remote.asset.v1.Fetch/FetchBlob` (fail-closed without `checksum.sri`)

use std::collections::BTreeMap;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::PathBuf;
use std::sync::Arc;

use aos_net_proxy::{FetchMode, FetchProxyClient, FetchRequestContext, parse_sri_digest};
use aos_sandbox_core::net_proxy::offline_network;
use aos_sandbox_core::spec::Network;
use bytes::Bytes;
use h2::server::SendResponse;
use http::{HeaderMap, HeaderValue, Response, StatusCode};
use prost::Message as _;
use sha2::{Digest as _, Sha256};
use terrane_sdk::surfaces::reapi::{ReapiDigest, ReapiDigestAlg};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{RwLock, Semaphore, watch};

use crate::nix_wire::DEFAULT_MAX_CONCURRENT_FETCHES;
use crate::reapi_exec::{ActionRunner, OperationState, ReapiAction, ReapiExecutionBroker};
use crate::scope::{BoundedMap, BuildScope, UidRange};

use super::proto::{
    Action, ActionResult, BatchReadBlobsRequest, BatchReadBlobsResponse,
    BatchReadBlobsResponseEntry, BatchUpdateBlobsRequest, BatchUpdateBlobsResponse,
    BatchUpdateBlobsResponseEntry, COMPRESSOR_IDENTITY, Command, DIGEST_FUNCTION_SHA256, Directory,
    ExecuteRequest, ExecuteResponse, FetchBlobRequest, FetchBlobResponse, FindMissingBlobsRequest,
    FindMissingBlobsResponse, GRPC_FAILED_PRECONDITION, GRPC_INTERNAL, GRPC_INVALID_ARGUMENT,
    GRPC_NOT_FOUND, GRPC_PERMISSION_DENIED, GRPC_UNIMPLEMENTED, GetActionResultRequest,
    GetCapabilitiesRequest, GetOperationRequest, MAX_GRPC_BODY_BYTES, Operation, OutputFile,
    ProtoAny, ProtoDigest, ProtoStatus, RawUpdateActionResultRequest, ReadRequest, ReadResponse,
    WaitExecutionRequest, WriteRequest, WriteResponse, decode_grpc_frames, encode_grpc_frame,
    encode_raw_grpc_frame,
};
use super::upstream::{ReapiUpstreamClient, ReapiUpstreamError, sha256_proto_digest};

/// Maximum recursive directory depth walked when materializing `Action.input_root_digest`.
const MAX_INPUT_TREE_DEPTH: usize = 32;

/// Maximum total files materialized across a single REAPI `Action.input_root_digest` tree.
const MAX_INPUT_FILES: usize = 16_384;

/// Maximum total directories visited across a single REAPI `Action.input_root_digest` tree.
const MAX_INPUT_DIRS: usize = 4_096;

/// Maximum cumulative input file bytes materialized per REAPI `Execute` request (`128 MiB`).
const MAX_INPUT_TOTAL_BYTES: usize = 128 * 1024 * 1024;

/// Maximum cumulative response payload bytes returned by `BatchReadBlobs` (`64 MiB`).
const MAX_BATCH_READ_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum digests permitted in a single `BatchReadBlobsRequest`.
pub const MAX_BATCH_READ_DIGESTS: usize = 256;

/// Streaming chunk size used when hashing `fetch.sock` FDs (`256 KiB`).
const FETCH_FD_STREAM_CHUNK_BYTES: usize = 256 * 1024;

/// Maximum concurrent client connections accepted on `reapi.sock`.
const MAX_CONCURRENT_CONNECTIONS: usize = 64;

/// Maximum concurrent HTTP/2 streams permitted per `reapi.sock` connection.
const MAX_H2_CONCURRENT_STREAMS: u32 = 64;

/// Maximum cached gRPC `Operation` entries retained in memory.
const MAX_CACHED_OPERATIONS: usize = 512;

/// Maximum cumulative encoded bytes retained in the gRPC `Operation` map (`64 MiB`).
const MAX_CACHED_OPERATIONS_BYTES: usize = 64 * 1024 * 1024;

/// Live HTTP/2 gRPC server state shared across accepted connections on a
/// per-sandbox or host REAPI v2 Unix socket.
pub struct ReapiGrpcState {
    /// Immutable-envelope build scope shared with `NixWorkerState`.
    pub scope: Arc<RwLock<BuildScope>>,
    /// Domain-scoped execution & `closure.json` verifier.
    pub exec_broker: Arc<ReapiExecutionBroker>,
    /// Upstream CAS + ActionCache backend (`H2UnixReapiClient` or `MemoryReapiUpstream`).
    pub upstream: Arc<dyn ReapiUpstreamClient>,
    /// Optional `aos-net-proxy` client backing `build.bazel.remote.asset.v1.Fetch/FetchBlob`.
    pub fetch_proxy: Option<Arc<dyn FetchProxyClient>>,
    /// Concurrency limiter bounding live `RemoteAsset/FetchBlob` requests.
    pub fetch_semaphore: Arc<Semaphore>,
    /// Static parent sandbox [`Network`] policy (overridden dynamically when
    /// `network_policy_path` is configured).
    pub parent_network: Network,
    /// Optional live `broker-network.json` path synced by `aos-sandboxd`.
    pub network_policy_path: Option<PathBuf>,
    /// Optional host UID range enforced via `SO_PEERCRED` on accepted Unix peers.
    pub allowed_uid_range: Option<UidRange>,
    /// Whether direct guest `ActionCache/UpdateActionResult` writes are allowed
    /// (default `false`; when `true`, keys are isolated under a domain-separated
    /// guest namespace so broker-verified `Execution/Execute` results can never
    /// be overwritten).
    pub allow_guest_action_cache_write: bool,
    /// Bounded cache of gRPC `Operation` responses keyed by operation name.
    operations: RwLock<BoundedMap<String, Operation>>,
}

impl ReapiGrpcState {
    /// Constructs a [`ReapiGrpcState`] sharing `scope` with optional
    /// `fetch_proxy` and `upstream` CAS/ActionCache backend.
    #[must_use]
    pub fn new(
        scope: Arc<RwLock<BuildScope>>,
        base_image: String,
        runner: Arc<dyn ActionRunner>,
        upstream: Arc<dyn ReapiUpstreamClient>,
    ) -> Self {
        let exec_broker = Arc::new(ReapiExecutionBroker::new(
            Arc::clone(&scope),
            base_image,
            runner,
        ));
        Self::from_exec_broker(scope, exec_broker, upstream)
    }

    /// Constructs a [`ReapiGrpcState`] sharing an explicit `build_semaphore`
    /// with other broker surfaces (such as [`crate::nix_wire::NixWorkerState`]).
    #[must_use]
    pub fn with_shared_build_semaphore(
        scope: Arc<RwLock<BuildScope>>,
        base_image: String,
        runner: Arc<dyn ActionRunner>,
        upstream: Arc<dyn ReapiUpstreamClient>,
        build_semaphore: Arc<Semaphore>,
    ) -> Self {
        let exec_broker = Arc::new(ReapiExecutionBroker::with_build_semaphore(
            Arc::clone(&scope),
            base_image,
            runner,
            build_semaphore,
        ));
        Self::from_exec_broker(scope, exec_broker, upstream)
    }

    fn from_exec_broker(
        scope: Arc<RwLock<BuildScope>>,
        exec_broker: Arc<ReapiExecutionBroker>,
        upstream: Arc<dyn ReapiUpstreamClient>,
    ) -> Self {
        Self {
            scope,
            exec_broker,
            upstream,
            fetch_proxy: None,
            fetch_semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_FETCHES)),
            parent_network: offline_network(),
            network_policy_path: None,
            allowed_uid_range: None,
            allow_guest_action_cache_write: false,
            operations: RwLock::new(BoundedMap::new(
                MAX_CACHED_OPERATIONS,
                MAX_CACHED_OPERATIONS_BYTES,
            )),
        }
    }

    /// Attaches a [`FetchProxyClient`] (`aos-net-proxy`) for Bazel
    /// `build.bazel.remote.asset.v1.Fetch/FetchBlob`.
    #[must_use]
    pub fn with_fetch_proxy(mut self, proxy: Arc<dyn FetchProxyClient>) -> Self {
        self.fetch_proxy = Some(proxy);
        self
    }

    /// Replaces the live upstream fetch concurrency semaphore with a shared
    /// [`Arc<Semaphore>`].
    #[must_use]
    pub fn with_fetch_semaphore(mut self, semaphore: Arc<Semaphore>) -> Self {
        self.fetch_semaphore = semaphore;
        self
    }

    /// Configures parent sandbox network policy for `RemoteAsset/FetchBlob`.
    #[must_use]
    pub fn with_parent_network(
        mut self,
        network: Network,
        network_policy_path: Option<PathBuf>,
    ) -> Self {
        self.parent_network = network;
        self.network_policy_path = network_policy_path;
        self
    }

    /// Enforces a host UID range via `SO_PEERCRED` on accepted Unix peers.
    #[must_use]
    pub const fn with_allowed_uid_range(mut self, range: Option<UidRange>) -> Self {
        self.allowed_uid_range = range;
        self
    }

    /// Enables or disables direct guest `ActionCache/UpdateActionResult` writes
    /// (disabled by default; even when enabled, keys are domain-separated from
    /// broker-verified `Execution/Execute` results).
    #[must_use]
    pub const fn with_allow_guest_action_cache_write(mut self, allow: bool) -> Self {
        self.allow_guest_action_cache_write = allow;
        self
    }

    fn effective_parent_network(&self) -> Network {
        let Some(path) = &self.network_policy_path else {
            return self.parent_network.clone();
        };
        let Ok(raw) = std::fs::read(path) else {
            return offline_network();
        };
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            return offline_network();
        };
        Network::from_json(&val).unwrap_or_else(|_| offline_network())
    }

    async fn authoritative_domain(&self) -> String {
        self.scope.read().await.domain.clone()
    }
}

/// Serves REAPI v2 + ByteStream + RemoteAsset HTTP/2 gRPC connections on
/// `listener` until `shutdown_rx` becomes `true`.
///
/// Enforces `SO_PEERCRED` UID range filtering when `state.allowed_uid_range` is
/// configured and bounds concurrent connections to `MAX_CONCURRENT_CONNECTIONS`.
///
/// # Errors
/// Returns an I/O error if accepting from `listener` fails fatally.
pub async fn serve_reapi_grpc_socket(
    listener: UnixListener,
    state: Arc<ReapiGrpcState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), std::io::Error> {
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    loop {
        let permit = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return Ok(());
                }
                continue;
            }
            permit = Arc::clone(&conn_sem).acquire_owned() => {
                match permit {
                    Ok(p) => p,
                    Err(_) => return Ok(()),
                }
            }
        };

        tokio::select! {
            changed = shutdown_rx.changed() => {
                drop(permit);
                if changed.is_err() || *shutdown_rx.borrow() {
                    return Ok(());
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                if let Some(range) = state.allowed_uid_range {
                    let allowed = stream
                        .peer_cred()
                        .ok()
                        .is_some_and(|cred| range.contains(cred.uid()));
                    if !allowed {
                        tracing::warn!(
                            first = range.first,
                            span = range.span,
                            "rejected reapi.sock peer outside allowed UID range"
                        );
                        drop(stream);
                        drop(permit);
                        continue;
                    }
                }
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = serve_reapi_grpc_connection(stream, st).await;
                });
            }
        }
    }
}

/// Serves one accepted HTTP/2 gRPC connection over `stream` (also directly
/// callable over `UnixStream::pair()` in deterministic unit tests).
///
/// # Errors
/// Returns an error string if peer credential verification or the HTTP/2
/// handshake fails.
pub async fn serve_reapi_grpc_connection(
    stream: UnixStream,
    state: Arc<ReapiGrpcState>,
) -> Result<(), String> {
    if let Some(range) = state.allowed_uid_range {
        let allowed = stream
            .peer_cred()
            .ok()
            .is_some_and(|cred| range.contains(cred.uid()));
        if !allowed {
            return Err("peer UID outside allowed_uid_range".to_string());
        }
    }

    let mut builder = h2::server::Builder::new();
    builder.max_concurrent_streams(MAX_H2_CONCURRENT_STREAMS);
    let mut conn = builder
        .handshake(stream)
        .await
        .map_err(|e| format!("h2 server handshake: {e}"))?;

    while let Some(req_res) = conn.accept().await {
        let Ok((req, respond)) = req_res else {
            break;
        };
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            handle_h2_stream(req, respond, st).await;
        });
    }
    Ok(())
}

async fn handle_h2_stream(
    req: http::Request<h2::RecvStream>,
    mut respond: SendResponse<Bytes>,
    state: Arc<ReapiGrpcState>,
) {
    let path = req.uri().path().to_string();
    let mut recv = req.into_body();
    let mut raw_body = Vec::new();
    while let Some(chunk_res) = recv.data().await {
        let Ok(chunk) = chunk_res else {
            send_grpc_error(&mut respond, GRPC_INTERNAL, "failed reading request body");
            return;
        };
        if raw_body.len().saturating_add(chunk.len()) > MAX_GRPC_BODY_BYTES {
            send_grpc_error(
                &mut respond,
                GRPC_INVALID_ARGUMENT,
                "gRPC request exceeds 64 MiB limit",
            );
            return;
        }
        let _ = recv.flow_control().release_capacity(chunk.len());
        raw_body.extend_from_slice(&chunk);
    }

    let frames = match decode_grpc_frames(&raw_body) {
        Ok(f) if !f.is_empty() => f,
        _ => {
            send_grpc_error(
                &mut respond,
                GRPC_INVALID_ARGUMENT,
                "malformed or empty gRPC frame",
            );
            return;
        }
    };

    match path.as_str() {
        "/build.bazel.remote.execution.v2.Capabilities/GetCapabilities" => {
            handle_get_capabilities(&state, frames[0], &mut respond).await;
        }
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs" => {
            handle_find_missing_blobs(&state, frames[0], &mut respond).await;
        }
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs" => {
            handle_batch_update_blobs(&state, frames[0], &mut respond).await;
        }
        "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs" => {
            handle_batch_read_blobs(&state, frames[0], &mut respond).await;
        }
        "/build.bazel.remote.execution.v2.ActionCache/GetActionResult" => {
            handle_get_action_result(&state, frames[0], &mut respond).await;
        }
        "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult" => {
            handle_update_action_result(&state, frames[0], &mut respond).await;
        }
        "/google.bytestream.ByteStream/Read" => {
            handle_bytestream_read(&state, frames[0], &mut respond).await;
        }
        "/google.bytestream.ByteStream/Write" => {
            handle_bytestream_write(&state, &frames, &mut respond).await;
        }
        "/build.bazel.remote.execution.v2.Execution/Execute" => {
            handle_execute(&state, frames[0], &mut respond).await;
        }
        "/build.bazel.remote.execution.v2.Execution/WaitExecution" => {
            handle_wait_execution(&state, frames[0], &mut respond).await;
        }
        "/google.longrunning.Operations/GetOperation" => {
            handle_get_operation(&state, frames[0], &mut respond).await;
        }
        "/build.bazel.remote.asset.v1.Fetch/FetchBlob" => {
            handle_fetch_blob(&state, frames[0], &mut respond).await;
        }
        _ => {
            send_grpc_error(
                &mut respond,
                GRPC_UNIMPLEMENTED,
                &format!("unknown RPC {path}"),
            );
        }
    }
}

async fn handle_get_capabilities(
    state: &ReapiGrpcState,
    frame: &[u8],
    respond: &mut SendResponse<Bytes>,
) {
    if GetCapabilitiesRequest::decode(frame).is_err() {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            "invalid GetCapabilitiesRequest",
        );
        return;
    }
    let dom = state.authoritative_domain().await;
    match state.upstream.get_capabilities(&dom).await {
        Ok(mut caps) => {
            if !state.allow_guest_action_cache_write
                && let Some(cache_caps) = caps.cache_capabilities.as_mut()
                && let Some(ac_caps) = cache_caps.action_cache_update_capabilities.as_mut()
            {
                ac_caps.update_enabled = false;
            }
            send_grpc_ok_frames(respond, vec![encode_grpc_frame(&caps)]);
        }
        Err(err) => send_upstream_err(respond, err),
    }
}

async fn handle_find_missing_blobs(
    state: &ReapiGrpcState,
    frame: &[u8],
    respond: &mut SendResponse<Bytes>,
) {
    let Ok(req) = FindMissingBlobsRequest::decode(frame) else {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            "invalid FindMissingBlobsRequest",
        );
        return;
    };
    let dom = state.authoritative_domain().await;
    match state
        .upstream
        .find_missing_blobs(&dom, req.blob_digests)
        .await
    {
        Ok(missing) => {
            let reply = FindMissingBlobsResponse {
                missing_blob_digests: missing,
            };
            send_grpc_ok_frames(respond, vec![encode_grpc_frame(&reply)]);
        }
        Err(err) => send_upstream_err(respond, err),
    }
}

async fn handle_batch_update_blobs(
    state: &ReapiGrpcState,
    frame: &[u8],
    respond: &mut SendResponse<Bytes>,
) {
    let Ok(req) = BatchUpdateBlobsRequest::decode(frame) else {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            "invalid BatchUpdateBlobsRequest",
        );
        return;
    };
    let dom = state.authoritative_domain().await;
    let mut responses = Vec::with_capacity(req.requests.len());
    for entry in req.requests {
        let Some(digest) = entry.digest else {
            responses.push(BatchUpdateBlobsResponseEntry {
                digest: None,
                status: Some(ProtoStatus::error(GRPC_INVALID_ARGUMENT, "missing digest")),
            });
            continue;
        };
        let status = match state
            .upstream
            .put_blob(&dom, digest.clone(), Bytes::from(entry.data))
            .await
        {
            Ok(()) => ProtoStatus::ok(),
            Err(ReapiUpstreamError::Grpc { code, message }) => ProtoStatus::error(code, message),
            Err(ReapiUpstreamError::Transport(msg)) => ProtoStatus::error(GRPC_INTERNAL, msg),
        };
        responses.push(BatchUpdateBlobsResponseEntry {
            digest: Some(digest),
            status: Some(status),
        });
    }
    send_grpc_ok_frames(
        respond,
        vec![encode_grpc_frame(&BatchUpdateBlobsResponse { responses })],
    );
}

async fn handle_batch_read_blobs(
    state: &ReapiGrpcState,
    frame: &[u8],
    respond: &mut SendResponse<Bytes>,
) {
    let Ok(req) = BatchReadBlobsRequest::decode(frame) else {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            "invalid BatchReadBlobsRequest",
        );
        return;
    };
    if req.digests.len() > MAX_BATCH_READ_DIGESTS {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            &format!(
                "BatchReadBlobsRequest contains {} digests, exceeding maximum of {MAX_BATCH_READ_DIGESTS}",
                req.digests.len()
            ),
        );
        return;
    }
    let dom = state.authoritative_domain().await;
    let mut responses = Vec::with_capacity(req.digests.len());
    let mut total_declared_bytes = 0usize;
    let mut total_response_bytes = 0usize;
    for digest in req.digests {
        let Ok(declared_size) = usize::try_from(digest.size_bytes) else {
            send_grpc_error(
                respond,
                GRPC_INVALID_ARGUMENT,
                "negative digest size in BatchReadBlobsRequest",
            );
            return;
        };
        total_declared_bytes = total_declared_bytes.saturating_add(declared_size);
        if total_declared_bytes > MAX_BATCH_READ_RESPONSE_BYTES
            || total_response_bytes.saturating_add(declared_size) > MAX_BATCH_READ_RESPONSE_BYTES
        {
            send_grpc_error(
                respond,
                GRPC_INVALID_ARGUMENT,
                "BatchReadBlobs cumulative response exceeds 64 MiB limit",
            );
            return;
        }
        match state.upstream.get_blob(&dom, digest.clone()).await {
            Ok(Some(bytes)) => {
                total_response_bytes = total_response_bytes.saturating_add(bytes.len());
                if total_response_bytes > MAX_BATCH_READ_RESPONSE_BYTES {
                    send_grpc_error(
                        respond,
                        GRPC_INVALID_ARGUMENT,
                        "BatchReadBlobs cumulative response exceeds 64 MiB limit",
                    );
                    return;
                }
                responses.push(BatchReadBlobsResponseEntry {
                    digest: Some(digest),
                    data: bytes.to_vec(),
                    compressor: COMPRESSOR_IDENTITY,
                    status: Some(ProtoStatus::ok()),
                });
            }
            Ok(None) => responses.push(BatchReadBlobsResponseEntry {
                digest: Some(digest),
                data: Vec::new(),
                compressor: COMPRESSOR_IDENTITY,
                status: Some(ProtoStatus::error(GRPC_NOT_FOUND, "blob not found")),
            }),
            Err(ReapiUpstreamError::Grpc { code, message }) => {
                responses.push(BatchReadBlobsResponseEntry {
                    digest: Some(digest),
                    data: Vec::new(),
                    compressor: COMPRESSOR_IDENTITY,
                    status: Some(ProtoStatus::error(code, message)),
                });
            }
            Err(ReapiUpstreamError::Transport(msg)) => {
                responses.push(BatchReadBlobsResponseEntry {
                    digest: Some(digest),
                    data: Vec::new(),
                    compressor: COMPRESSOR_IDENTITY,
                    status: Some(ProtoStatus::error(GRPC_INTERNAL, msg)),
                });
            }
        }
    }
    send_grpc_ok_frames(
        respond,
        vec![encode_grpc_frame(&BatchReadBlobsResponse { responses })],
    );
}

fn guest_action_cache_digest(sandbox_id: Option<u64>, digest: &ProtoDigest) -> ProtoDigest {
    let sbx = sandbox_id.map_or_else(|| "host".to_string(), |id| id.to_string());
    let key = format!(
        "aos-guest-ac:v1:{sbx}:{}:{}",
        digest.hash.to_ascii_lowercase(),
        digest.size_bytes
    );
    ProtoDigest {
        hash: hex::encode(Sha256::digest(key.as_bytes())),
        size_bytes: digest.size_bytes,
    }
}

async fn handle_get_action_result(
    state: &ReapiGrpcState,
    frame: &[u8],
    respond: &mut SendResponse<Bytes>,
) {
    let Ok(req) = GetActionResultRequest::decode(frame) else {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            "invalid GetActionResultRequest",
        );
        return;
    };
    let Some(digest) = req.action_digest else {
        send_grpc_error(respond, GRPC_INVALID_ARGUMENT, "missing action_digest");
        return;
    };
    let (dom, sandbox_id) = {
        let scope = state.scope.read().await;
        (scope.domain.clone(), scope.parent_sandbox_id)
    };
    match state
        .upstream
        .get_action_result_raw(&dom, digest.clone())
        .await
    {
        Ok(Some(raw)) => send_grpc_ok_frames(respond, vec![encode_raw_grpc_frame(&raw)]),
        Ok(None) if state.allow_guest_action_cache_write => {
            let namespaced = guest_action_cache_digest(sandbox_id, &digest);
            match state.upstream.get_action_result_raw(&dom, namespaced).await {
                Ok(Some(raw)) => send_grpc_ok_frames(respond, vec![encode_raw_grpc_frame(&raw)]),
                Ok(None) => send_grpc_error(respond, GRPC_NOT_FOUND, "action result not found"),
                Err(err) => send_upstream_err(respond, err),
            }
        }
        Ok(None) => send_grpc_error(respond, GRPC_NOT_FOUND, "action result not found"),
        Err(err) => send_upstream_err(respond, err),
    }
}

async fn handle_update_action_result(
    state: &ReapiGrpcState,
    frame: &[u8],
    respond: &mut SendResponse<Bytes>,
) {
    if !state.allow_guest_action_cache_write {
        send_grpc_error(
            respond,
            GRPC_PERMISSION_DENIED,
            "direct guest ActionCache writes are disabled; use Execution/Execute",
        );
        return;
    }
    let Ok(req) = RawUpdateActionResultRequest::decode(frame) else {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            "invalid UpdateActionResultRequest",
        );
        return;
    };
    let Some(digest) = req.action_digest else {
        send_grpc_error(respond, GRPC_INVALID_ARGUMENT, "missing action_digest");
        return;
    };
    let (dom, sandbox_id) = {
        let scope = state.scope.read().await;
        (scope.domain.clone(), scope.parent_sandbox_id)
    };
    // Namespace guest-written digests so they can never collide with
    // broker-verified `Execution/Execute` results.
    let namespaced = guest_action_cache_digest(sandbox_id, &digest);
    match state
        .upstream
        .update_action_result_raw(&dom, namespaced, req.action_result)
        .await
    {
        Ok(raw) => send_grpc_ok_frames(respond, vec![encode_raw_grpc_frame(&raw)]),
        Err(err) => send_upstream_err(respond, err),
    }
}

async fn handle_bytestream_read(
    state: &ReapiGrpcState,
    frame: &[u8],
    respond: &mut SendResponse<Bytes>,
) {
    let Ok(req) = ReadRequest::decode(frame) else {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            "invalid ByteStream ReadRequest",
        );
        return;
    };
    if req.read_offset < 0 || req.read_limit < 0 {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            "ByteStream ReadRequest read_offset and read_limit must be non-negative",
        );
        return;
    }
    let Some(digest) = parse_bytestream_blob_resource(&req.resource_name) else {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            "invalid ByteStream resource_name",
        );
        return;
    };
    let dom = state.authoritative_domain().await;
    match state.upstream.get_blob(&dom, digest).await {
        Ok(Some(bytes)) => {
            let start = usize::try_from(req.read_offset)
                .unwrap_or(bytes.len())
                .min(bytes.len());
            let end = if req.read_limit > 0 {
                start
                    .saturating_add(usize::try_from(req.read_limit).unwrap_or(bytes.len()))
                    .min(bytes.len())
            } else {
                bytes.len()
            };
            let slice = &bytes[start..end];
            let mut frames = Vec::new();
            for chunk in slice.chunks(256 * 1024) {
                frames.push(encode_grpc_frame(&ReadResponse {
                    data: chunk.to_vec(),
                }));
            }
            if frames.is_empty() {
                frames.push(encode_grpc_frame(&ReadResponse { data: Vec::new() }));
            }
            send_grpc_ok_frames(respond, frames);
        }
        Ok(None) => send_grpc_error(respond, GRPC_NOT_FOUND, "blob not found"),
        Err(err) => send_upstream_err(respond, err),
    }
}

async fn handle_bytestream_write(
    state: &ReapiGrpcState,
    frames: &[&[u8]],
    respond: &mut SendResponse<Bytes>,
) {
    let mut resource_name: Option<String> = None;
    let mut data = Vec::new();
    let mut expected_offset: i64 = 0;
    let mut finished = false;

    for f in frames {
        if finished {
            send_grpc_error(
                respond,
                GRPC_INVALID_ARGUMENT,
                "ByteStream Write frame received after finish_write=true",
            );
            return;
        }
        let Ok(req) = WriteRequest::decode(*f) else {
            send_grpc_error(
                respond,
                GRPC_INVALID_ARGUMENT,
                "invalid ByteStream WriteRequest",
            );
            return;
        };
        match (&resource_name, req.resource_name.is_empty()) {
            (None, true) => {
                send_grpc_error(
                    respond,
                    GRPC_INVALID_ARGUMENT,
                    "first ByteStream WriteRequest must set resource_name",
                );
                return;
            }
            (None, false) => {
                resource_name = Some(req.resource_name);
            }
            (Some(existing), false) if existing != &req.resource_name => {
                send_grpc_error(
                    respond,
                    GRPC_INVALID_ARGUMENT,
                    "ByteStream WriteRequest resource_name changed mid-stream",
                );
                return;
            }
            (Some(_), _) => {}
        }
        if req.write_offset != expected_offset {
            send_grpc_error(
                respond,
                GRPC_INVALID_ARGUMENT,
                "ByteStream WriteRequest write_offset is non-monotonic or out of sequence",
            );
            return;
        }
        if data.len().saturating_add(req.data.len()) > MAX_GRPC_BODY_BYTES {
            send_grpc_error(
                respond,
                GRPC_INVALID_ARGUMENT,
                "ByteStream Write payload exceeds 64 MiB limit",
            );
            return;
        }
        let Some(chunk_len_i64) = i64::try_from(req.data.len()).ok() else {
            send_grpc_error(respond, GRPC_INVALID_ARGUMENT, "chunk length overflow");
            return;
        };
        let Some(next_offset) = expected_offset.checked_add(chunk_len_i64) else {
            send_grpc_error(respond, GRPC_INVALID_ARGUMENT, "write_offset overflow");
            return;
        };
        expected_offset = next_offset;
        data.extend_from_slice(&req.data);
        if req.finish_write {
            finished = true;
        }
    }

    if !finished {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            "ByteStream Write stream ended without finish_write=true",
        );
        return;
    }

    let Some(res_name) = resource_name else {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            "missing ByteStream upload resource_name",
        );
        return;
    };
    let Some(digest) = parse_bytestream_blob_resource(&res_name) else {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            "invalid ByteStream upload resource_name",
        );
        return;
    };
    let committed_size = i64::try_from(data.len()).unwrap_or(i64::MAX);
    if digest.size_bytes != committed_size {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            "ByteStream Write committed size does not match resource_name digest size",
        );
        return;
    }
    let dom = state.authoritative_domain().await;
    match state
        .upstream
        .put_blob(&dom, digest, Bytes::from(data))
        .await
    {
        Ok(()) => send_grpc_ok_frames(
            respond,
            vec![encode_grpc_frame(&WriteResponse { committed_size })],
        ),
        Err(err) => send_upstream_err(respond, err),
    }
}

async fn handle_execute(state: &ReapiGrpcState, frame: &[u8], respond: &mut SendResponse<Bytes>) {
    let Ok(req) = ExecuteRequest::decode(frame) else {
        send_grpc_error(respond, GRPC_INVALID_ARGUMENT, "invalid ExecuteRequest");
        return;
    };
    let Some(action_digest) = req.action_digest else {
        send_grpc_error(respond, GRPC_INVALID_ARGUMENT, "missing action_digest");
        return;
    };

    let dom = state.authoritative_domain().await;

    // 1. Load Action, Command, and recursive input Directory tree from domain CAS.
    let action_bytes = match state.upstream.get_blob(&dom, action_digest.clone()).await {
        Ok(Some(b)) => b,
        Ok(None) => {
            send_grpc_error(
                respond,
                GRPC_FAILED_PRECONDITION,
                "Action proto missing from CAS",
            );
            return;
        }
        Err(err) => {
            send_upstream_err(respond, err);
            return;
        }
    };
    let Ok(action_proto) = Action::decode(action_bytes) else {
        send_grpc_error(respond, GRPC_INVALID_ARGUMENT, "malformed Action proto");
        return;
    };
    let Some(cmd_digest) = action_proto.command_digest else {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            "Action missing command_digest",
        );
        return;
    };
    let cmd_bytes = match state.upstream.get_blob(&dom, cmd_digest).await {
        Ok(Some(b)) => b,
        Ok(None) => {
            send_grpc_error(
                respond,
                GRPC_FAILED_PRECONDITION,
                "Command proto missing from CAS",
            );
            return;
        }
        Err(err) => {
            send_upstream_err(respond, err);
            return;
        }
    };
    let Ok(cmd_proto) = Command::decode(cmd_bytes) else {
        send_grpc_error(respond, GRPC_INVALID_ARGUMENT, "malformed Command proto");
        return;
    };

    let mut input_files = BTreeMap::new();
    let mut budget = InputTreeBudget::default();
    if let Some(root_digest) = action_proto.input_root_digest
        && let Err((code, msg)) = load_directory_tree(
            state.upstream.as_ref(),
            &dom,
            root_digest,
            "",
            0,
            &mut budget,
            &mut input_files,
        )
        .await
    {
        send_grpc_error(respond, code, &msg);
        return;
    }

    let env: BTreeMap<String, String> = cmd_proto
        .environment_variables
        .into_iter()
        .map(|ev| (ev.name, ev.value))
        .collect();
    let parsed_action_digest = match ReapiDigest::new(
        ReapiDigestAlg::Sha256,
        action_digest.hash.clone(),
        u64::try_from(action_digest.size_bytes).unwrap_or(0),
    ) {
        Ok(d) => d,
        Err(err) => {
            send_grpc_error(
                respond,
                GRPC_INVALID_ARGUMENT,
                &format!("invalid action_digest: {err}"),
            );
            return;
        }
    };
    let reapi_action = ReapiAction {
        action_digest: parsed_action_digest,
        command_argv: cmd_proto.arguments,
        env,
        input_files,
        workdir: if cmd_proto.working_directory.is_empty() {
            "/work".to_string()
        } else {
            format!(
                "/work/{}",
                cmd_proto.working_directory.trim_start_matches('/')
            )
        },
    };

    // 2. Dispatch through `ReapiExecutionBroker` (verifies every `**/closure.json`
    //    against shared `BuildScope`, enforces taint, plans offline ephemeral child).
    let skip_cache = req.skip_cache_lookup || action_proto.do_not_cache;
    let op_rec = state
        .exec_broker
        .submit_operation_with_options(reapi_action, skip_cache)
        .await;

    let proto_op = match op_rec.state {
        OperationState::Completed(res) => {
            let mut output_files = Vec::with_capacity(res.output_files.len());
            for (rel, bytes) in res.output_files {
                let d = sha256_proto_digest(&bytes);
                if let Err(err) = state
                    .upstream
                    .put_blob(&dom, d.clone(), Bytes::from(bytes.clone()))
                    .await
                {
                    send_upstream_err(respond, err);
                    return;
                }
                output_files.push(OutputFile {
                    path: rel,
                    digest: Some(d),
                    is_executable: false,
                    contents: Vec::new(),
                });
            }

            let stdout_digest = if res.stdout.is_empty() {
                None
            } else {
                let d = sha256_proto_digest(&res.stdout);
                let _ = state
                    .upstream
                    .put_blob(&dom, d.clone(), Bytes::from(res.stdout.clone()))
                    .await;
                Some(d)
            };
            let stderr_digest = if res.stderr.is_empty() {
                None
            } else {
                let d = sha256_proto_digest(&res.stderr);
                let _ = state
                    .upstream
                    .put_blob(&dom, d.clone(), Bytes::from(res.stderr.clone()))
                    .await;
                Some(d)
            };

            let ar = ActionResult {
                output_files,
                exit_code: res.exit_code,
                stdout_raw: res.stdout,
                stdout_digest,
                stderr_raw: res.stderr,
                stderr_digest,
            };

            if !action_proto.do_not_cache && ar.exit_code == 0 {
                let _ = state
                    .upstream
                    .update_action_result_raw(&dom, action_digest, ar.encode_to_vec())
                    .await;
            }

            let exec_resp = ExecuteResponse {
                result: Some(ar),
                cached_result: res.cached,
                status: Some(ProtoStatus::ok()),
                message: String::new(),
            };
            Operation {
                name: op_rec.name.clone(),
                metadata: None,
                done: true,
                error: None,
                response: Some(ProtoAny {
                    type_url: "type.googleapis.com/build.bazel.remote.execution.v2.ExecuteResponse"
                        .to_string(),
                    value: exec_resp.encode_to_vec(),
                }),
            }
        }
        OperationState::Failed(msg) => Operation {
            name: op_rec.name.clone(),
            metadata: None,
            done: true,
            error: Some(ProtoStatus::error(GRPC_FAILED_PRECONDITION, msg)),
            response: None,
        },
        OperationState::Queued | OperationState::Executing => Operation {
            name: op_rec.name.clone(),
            metadata: None,
            done: false,
            error: None,
            response: None,
        },
    };

    let op_weight = proto_op
        .encoded_len()
        .saturating_add(op_rec.name.len())
        .saturating_add(64);
    state
        .operations
        .write()
        .await
        .insert(op_rec.name, proto_op.clone(), op_weight);
    send_grpc_ok_frames(respond, vec![encode_grpc_frame(&proto_op)]);
}

async fn handle_wait_execution(
    state: &ReapiGrpcState,
    frame: &[u8],
    respond: &mut SendResponse<Bytes>,
) {
    let Ok(req) = WaitExecutionRequest::decode(frame) else {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            "invalid WaitExecutionRequest",
        );
        return;
    };
    if let Some(op) = state.operations.read().await.get(&req.name).cloned() {
        send_grpc_ok_frames(respond, vec![encode_grpc_frame(&op)]);
    } else {
        send_grpc_error(respond, GRPC_NOT_FOUND, "operation not found");
    }
}

async fn handle_get_operation(
    state: &ReapiGrpcState,
    frame: &[u8],
    respond: &mut SendResponse<Bytes>,
) {
    let Ok(req) = GetOperationRequest::decode(frame) else {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            "invalid GetOperationRequest",
        );
        return;
    };
    if let Some(op) = state.operations.read().await.get(&req.name).cloned() {
        send_grpc_ok_frames(respond, vec![encode_grpc_frame(&op)]);
    } else {
        send_grpc_error(respond, GRPC_NOT_FOUND, "operation not found");
    }
}

/// Handles Bazel Remote Asset API v1 `build.bazel.remote.asset.v1.Fetch/FetchBlob`.
///
/// **Fail-closed security contract**:
/// - Every request **MUST** include a valid `checksum.sri` qualifier
///   (`sha256-<b64>`, `sha512-<b64>`, or `blake3-<b64>`). Requests without
///   `checksum.sri` are rejected with `GRPC_INVALID_ARGUMENT` before touching
///   `aos-net-proxy` (zero unverified fetches).
/// - Delegates verified fetching to [`FetchProxyClient`] (`aos-net-proxy`)
///   under the broker-attested `(sandbox_id, scope.domain, parent_network)`.
/// - Commits the verified bytes into the domain-partitioned REAPI CAS and
///   returns the SHA-256 `blob_digest`.
async fn handle_fetch_blob(
    state: &ReapiGrpcState,
    frame: &[u8],
    respond: &mut SendResponse<Bytes>,
) {
    let Ok(req) = FetchBlobRequest::decode(frame) else {
        send_grpc_error(respond, GRPC_INVALID_ARGUMENT, "invalid FetchBlobRequest");
        return;
    };
    let Some(sri) = req
        .qualifiers
        .iter()
        .find(|q| q.name == "checksum.sri")
        .map(|q| q.value.as_str())
    else {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            "FetchBlob requires a `checksum.sri` qualifier (unverified fetches are forbidden)",
        );
        return;
    };
    let Ok(expected_digest) = parse_sri_digest(sri) else {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            &format!("invalid `checksum.sri` value `{sri}`"),
        );
        return;
    };
    let Some(proxy) = &state.fetch_proxy else {
        send_grpc_error(
            respond,
            GRPC_FAILED_PRECONDITION,
            "RemoteAsset FetchBlob requires aos-net-proxy (--fetch-proxy-socket not configured)",
        );
        return;
    };

    let (sandbox_id, domain, allow_fod_network) = {
        let scope = state.scope.read().await;
        (
            scope.parent_sandbox_id,
            scope.domain.clone(),
            scope.allow_fod_network,
        )
    };
    let parent_network = state.effective_parent_network();
    let effective_allow_fod = allow_fod_network && !parent_network.is_offline();
    let ctx = FetchRequestContext {
        sandbox_id,
        disclosure_domain: domain.clone(),
        network: parent_network,
        allow_fetch_network: effective_allow_fod,
    };

    let Ok(_fetch_permit) = state.fetch_semaphore.acquire().await else {
        send_grpc_error(respond, GRPC_INTERNAL, "fetch semaphore closed");
        return;
    };

    let reply = match proxy
        .fetch_fd(
            &ctx,
            &req.uris,
            expected_digest.alg(),
            sri,
            FetchMode::VerifiedFlat,
        )
        .await
    {
        Ok(r) => r,
        Err(err) => {
            send_grpc_error(respond, GRPC_FAILED_PRECONDITION, &err.to_string());
            return;
        }
    };
    drop(_fetch_permit);

    // Stream the fetched FD in fixed-size 256 KiB chunks to compute its exact
    // SHA-256 digest without buffering the entire payload in RAM, then rewind
    // and stream directly into upstream CAS via `put_blob_from_fd`.
    let reply_size = reply.size;
    let (file, cas_digest) = match tokio::task::spawn_blocking(move || {
        let mut file = std::fs::File::from(reply.fd);
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; FETCH_FD_STREAM_CHUNK_BYTES];
        let mut total = 0u64;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > reply_size {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("fetched FD exceeded declared size {reply_size}"),
                ));
            }
            hasher.update(&buf[..n]);
        }
        if total != reply_size {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("fetched FD size mismatch: expected {reply_size}, read {total}"),
            ));
        }
        file.seek(SeekFrom::Start(0))?;
        let digest = ProtoDigest {
            hash: hex::encode(hasher.finalize()),
            size_bytes: i64::try_from(total).unwrap_or(i64::MAX),
        };
        Ok::<(std::fs::File, ProtoDigest), std::io::Error>((file, digest))
    })
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            send_grpc_error(respond, GRPC_INTERNAL, &format!("read fetched FD: {e}"));
            return;
        }
        Err(e) => {
            send_grpc_error(respond, GRPC_INTERNAL, &format!("join read FD task: {e}"));
            return;
        }
    };

    if let Err(err) = state
        .upstream
        .put_blob_from_fd(&domain, cas_digest.clone(), file)
        .await
    {
        send_upstream_err(respond, err);
        return;
    }

    let resp = FetchBlobResponse {
        status: Some(ProtoStatus::ok()),
        uri: req.uris.into_iter().next().unwrap_or_default(),
        qualifiers: req.qualifiers,
        blob_digest: Some(cas_digest),
        digest_function: DIGEST_FUNCTION_SHA256,
    };
    send_grpc_ok_frames(respond, vec![encode_grpc_frame(&resp)]);
}

#[derive(Default)]
struct InputTreeBudget {
    files: usize,
    dirs: usize,
    total_bytes: usize,
}

fn valid_dir_entry_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\0')
}

type LoadTreeFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), (i32, String)>> + Send + 'a>>;

fn load_directory_tree<'a>(
    upstream: &'a dyn ReapiUpstreamClient,
    domain: &'a str,
    digest: ProtoDigest,
    prefix: &'a str,
    depth: usize,
    budget: &'a mut InputTreeBudget,
    out: &'a mut BTreeMap<String, Vec<u8>>,
) -> LoadTreeFuture<'a> {
    Box::pin(async move {
        if depth > MAX_INPUT_TREE_DEPTH {
            return Err((
                GRPC_INVALID_ARGUMENT,
                "input directory tree exceeds depth limit".to_string(),
            ));
        }
        budget.dirs = budget.dirs.saturating_add(1);
        if budget.dirs > MAX_INPUT_DIRS {
            return Err((
                GRPC_INVALID_ARGUMENT,
                format!("input directory tree exceeds maximum directory count ({MAX_INPUT_DIRS})"),
            ));
        }
        let Some(raw) = upstream
            .get_blob(domain, digest)
            .await
            .map_err(|e| match e {
                ReapiUpstreamError::Grpc { code, message } => (code, message),
                ReapiUpstreamError::Transport(m) => (GRPC_INTERNAL, m),
            })?
        else {
            return Err((
                GRPC_FAILED_PRECONDITION,
                "Directory proto missing from CAS".to_string(),
            ));
        };
        let dir = Directory::decode(raw)
            .map_err(|e| (GRPC_INVALID_ARGUMENT, format!("decode Directory: {e}")))?;

        for f in dir.files {
            if !valid_dir_entry_name(&f.name) {
                return Err((
                    GRPC_INVALID_ARGUMENT,
                    format!("invalid file name `{}` in input Directory", f.name),
                ));
            }
            budget.files = budget.files.saturating_add(1);
            if budget.files > MAX_INPUT_FILES {
                return Err((
                    GRPC_INVALID_ARGUMENT,
                    format!("input directory tree exceeds maximum file count ({MAX_INPUT_FILES})"),
                ));
            }
            let rel = if prefix.is_empty() {
                f.name
            } else {
                format!("{prefix}/{}", f.name)
            };
            let Some(fd) = f.digest else {
                return Err((
                    GRPC_INVALID_ARGUMENT,
                    format!("file `{rel}` missing digest"),
                ));
            };
            let Ok(declared_len) = usize::try_from(fd.size_bytes) else {
                return Err((
                    GRPC_INVALID_ARGUMENT,
                    format!("file `{rel}` has negative size"),
                ));
            };
            if budget.total_bytes.saturating_add(declared_len) > MAX_INPUT_TOTAL_BYTES {
                return Err((
                    GRPC_INVALID_ARGUMENT,
                    "input directory tree exceeds 128 MiB cumulative byte budget".to_string(),
                ));
            }
            let Some(bytes) = upstream.get_blob(domain, fd).await.map_err(|e| match e {
                ReapiUpstreamError::Grpc { code, message } => (code, message),
                ReapiUpstreamError::Transport(m) => (GRPC_INTERNAL, m),
            })?
            else {
                return Err((
                    GRPC_FAILED_PRECONDITION,
                    format!("input file `{rel}` missing from CAS"),
                ));
            };
            budget.total_bytes = budget.total_bytes.saturating_add(bytes.len());
            if budget.total_bytes > MAX_INPUT_TOTAL_BYTES {
                return Err((
                    GRPC_INVALID_ARGUMENT,
                    "input directory tree exceeds 128 MiB cumulative byte budget".to_string(),
                ));
            }
            out.insert(rel, bytes.to_vec());
        }

        for sub in dir.directories {
            if !valid_dir_entry_name(&sub.name) {
                return Err((
                    GRPC_INVALID_ARGUMENT,
                    format!(
                        "invalid subdirectory name `{}` in input Directory",
                        sub.name
                    ),
                ));
            }
            let rel = if prefix.is_empty() {
                sub.name
            } else {
                format!("{prefix}/{}", sub.name)
            };
            let Some(dd) = sub.digest else {
                return Err((
                    GRPC_INVALID_ARGUMENT,
                    format!("subdir `{rel}` missing digest"),
                ));
            };
            load_directory_tree(upstream, domain, dd, &rel, depth + 1, budget, out).await?;
        }
        Ok(())
    })
}

fn parse_bytestream_blob_resource(resource: &str) -> Option<ProtoDigest> {
    let parts: Vec<&str> = resource.split('/').collect();
    let idx = parts.iter().position(|&p| p == "blobs")?;
    let hash = parts.get(idx + 1)?;
    let size_bytes = parts.get(idx + 2)?.parse::<i64>().ok()?;
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) || size_bytes < 0 {
        return None;
    }
    Some(ProtoDigest {
        hash: hash.to_ascii_lowercase(),
        size_bytes,
    })
}

fn send_upstream_err(respond: &mut SendResponse<Bytes>, err: ReapiUpstreamError) {
    match err {
        ReapiUpstreamError::Grpc { code, message } => send_grpc_error(respond, code, &message),
        ReapiUpstreamError::Transport(msg) => send_grpc_error(respond, GRPC_INTERNAL, &msg),
    }
}

fn send_grpc_ok_frames(respond: &mut SendResponse<Bytes>, frames: Vec<Vec<u8>>) {
    let Ok(resp) = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(())
    else {
        return;
    };
    let Ok(mut send_stream) = respond.send_response(resp, false) else {
        return;
    };
    for frame in frames {
        if send_stream.send_data(Bytes::from(frame), false).is_err() {
            return;
        }
    }
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("0"));
    let _ = send_stream.send_trailers(trailers);
}

fn send_grpc_error(respond: &mut SendResponse<Bytes>, code: i32, message: &str) {
    let sanitized: String = message
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(512)
        .collect();
    let Ok(resp) = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .header("grpc-status", code.to_string())
        .header("grpc-message", sanitized)
        .body(())
    else {
        return;
    };
    let _ = respond.send_response(resp, true);
}
