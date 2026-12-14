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
use std::io::Read as _;
use std::path::PathBuf;
use std::sync::Arc;

use aos_net_proxy::{FetchMode, FetchProxyClient, FetchRequestContext, parse_sri_digest};
use aos_sandbox_core::net_proxy::offline_network;
use aos_sandbox_core::spec::Network;
use bytes::Bytes;
use h2::server::SendResponse;
use http::{HeaderMap, HeaderValue, Response, StatusCode};
use prost::Message as _;
use terrane_surfaces::reapi::{BlobDigest, DigestAlg};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{RwLock, watch};

use crate::reapi_exec::{ActionRunner, OperationState, ReapiAction, ReapiExecutionBroker};
use crate::scope::BuildScope;

use super::proto::{
    Action, ActionResult, BatchReadBlobsRequest, BatchReadBlobsResponse,
    BatchReadBlobsResponseEntry, BatchUpdateBlobsRequest, BatchUpdateBlobsResponse,
    BatchUpdateBlobsResponseEntry, COMPRESSOR_IDENTITY, Command, DIGEST_FUNCTION_SHA256, Directory,
    ExecuteRequest, ExecuteResponse, FetchBlobRequest, FetchBlobResponse, FindMissingBlobsRequest,
    FindMissingBlobsResponse, GRPC_FAILED_PRECONDITION, GRPC_INTERNAL, GRPC_INVALID_ARGUMENT,
    GRPC_NOT_FOUND, GRPC_UNIMPLEMENTED, GetActionResultRequest, GetCapabilitiesRequest,
    GetOperationRequest, MAX_GRPC_BODY_BYTES, Operation, OutputFile, ProtoAny, ProtoDigest,
    ProtoStatus, RawUpdateActionResultRequest, ReadRequest, ReadResponse, WaitExecutionRequest,
    WriteRequest, WriteResponse, decode_grpc_frames, encode_grpc_frame, encode_raw_grpc_frame,
};
use super::upstream::{ReapiUpstreamClient, ReapiUpstreamError, sha256_proto_digest};

/// Maximum recursive directory depth walked when materializing `Action.input_root_digest`.
const MAX_INPUT_TREE_DEPTH: usize = 32;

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
    /// Static parent sandbox [`Network`] policy (overridden dynamically when
    /// `network_policy_path` is configured).
    pub parent_network: Network,
    /// Optional live `broker-network.json` path synced by `aos-sandboxd`.
    pub network_policy_path: Option<PathBuf>,
    /// Cached gRPC `Operation` responses keyed by operation name.
    operations: RwLock<BTreeMap<String, Operation>>,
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
        Self {
            scope,
            exec_broker,
            upstream,
            fetch_proxy: None,
            parent_network: offline_network(),
            network_policy_path: None,
            operations: RwLock::new(BTreeMap::new()),
        }
    }

    /// Attaches a [`FetchProxyClient`] (`aos-net-proxy`) for Bazel
    /// `build.bazel.remote.asset.v1.Fetch/FetchBlob`.
    #[must_use]
    pub fn with_fetch_proxy(mut self, proxy: Arc<dyn FetchProxyClient>) -> Self {
        self.fetch_proxy = Some(proxy);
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
/// # Errors
/// Returns an I/O error if accepting from `listener` fails fatally.
pub async fn serve_reapi_grpc_socket(
    listener: UnixListener,
    state: Arc<ReapiGrpcState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), std::io::Error> {
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return Ok(());
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let st = Arc::clone(&state);
                tokio::spawn(async move {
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
/// Returns an error string if the HTTP/2 handshake fails.
pub async fn serve_reapi_grpc_connection(
    stream: UnixStream,
    state: Arc<ReapiGrpcState>,
) -> Result<(), String> {
    let mut conn = h2::server::handshake(stream)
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
        Ok(caps) => send_grpc_ok_frames(respond, vec![encode_grpc_frame(&caps)]),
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
    let dom = state.authoritative_domain().await;
    let mut responses = Vec::with_capacity(req.digests.len());
    for digest in req.digests {
        match state.upstream.get_blob(&dom, digest.clone()).await {
            Ok(Some(bytes)) => responses.push(BatchReadBlobsResponseEntry {
                digest: Some(digest),
                data: bytes.to_vec(),
                compressor: COMPRESSOR_IDENTITY,
                status: Some(ProtoStatus::ok()),
            }),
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
    let dom = state.authoritative_domain().await;
    match state.upstream.get_action_result_raw(&dom, digest).await {
        Ok(Some(raw)) => send_grpc_ok_frames(respond, vec![encode_raw_grpc_frame(&raw)]),
        Ok(None) => send_grpc_error(respond, GRPC_NOT_FOUND, "action result not found"),
        Err(err) => send_upstream_err(respond, err),
    }
}

async fn handle_update_action_result(
    state: &ReapiGrpcState,
    frame: &[u8],
    respond: &mut SendResponse<Bytes>,
) {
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
    let dom = state.authoritative_domain().await;
    match state
        .upstream
        .update_action_result_raw(&dom, digest, req.action_result)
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
                .unwrap_or(0)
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
    let mut resource_name = String::new();
    let mut data = Vec::new();
    for f in frames {
        let Ok(req) = WriteRequest::decode(*f) else {
            send_grpc_error(
                respond,
                GRPC_INVALID_ARGUMENT,
                "invalid ByteStream WriteRequest",
            );
            return;
        };
        if resource_name.is_empty() && !req.resource_name.is_empty() {
            resource_name = req.resource_name;
        }
        data.extend_from_slice(&req.data);
    }
    let Some(digest) = parse_bytestream_blob_resource(&resource_name) else {
        send_grpc_error(
            respond,
            GRPC_INVALID_ARGUMENT,
            "invalid ByteStream upload resource_name",
        );
        return;
    };
    let committed_size = i64::try_from(data.len()).unwrap_or(i64::MAX);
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
    if let Some(root_digest) = action_proto.input_root_digest
        && let Err((code, msg)) = load_directory_tree(
            state.upstream.as_ref(),
            &dom,
            root_digest,
            "",
            0,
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
    let reapi_action = ReapiAction {
        action_digest: BlobDigest {
            alg: DigestAlg::Sha256,
            hash: action_digest.hash.as_bytes().to_vec(),
            size: u64::try_from(action_digest.size_bytes).unwrap_or(0),
        },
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
    let op_rec = state.exec_broker.submit_operation(reapi_action).await;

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

    state
        .operations
        .write()
        .await
        .insert(op_rec.name, proto_op.clone());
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
    let ctx = FetchRequestContext {
        sandbox_id,
        disclosure_domain: domain.clone(),
        network: state.effective_parent_network(),
        allow_fetch_network: allow_fod_network,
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

    let raw_bytes = match tokio::task::spawn_blocking(move || {
        let mut file = std::fs::File::from(reply.fd);
        let mut buf = Vec::with_capacity(usize::try_from(reply.size).unwrap_or(0));
        file.read_to_end(&mut buf)?;
        Ok::<Vec<u8>, std::io::Error>(buf)
    })
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(e)) => {
            send_grpc_error(respond, GRPC_INTERNAL, &format!("read fetched FD: {e}"));
            return;
        }
        Err(e) => {
            send_grpc_error(respond, GRPC_INTERNAL, &format!("join read FD task: {e}"));
            return;
        }
    };

    let cas_digest = sha256_proto_digest(&raw_bytes);
    if let Err(err) = state
        .upstream
        .put_blob(&domain, cas_digest.clone(), Bytes::from(raw_bytes))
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

fn load_directory_tree<'a>(
    upstream: &'a dyn ReapiUpstreamClient,
    domain: &'a str,
    digest: ProtoDigest,
    prefix: &'a str,
    depth: usize,
    out: &'a mut BTreeMap<String, Vec<u8>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), (i32, String)>> + Send + 'a>> {
    Box::pin(async move {
        if depth > MAX_INPUT_TREE_DEPTH {
            return Err((
                GRPC_INVALID_ARGUMENT,
                "input directory tree exceeds depth limit".to_string(),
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
            out.insert(rel, bytes.to_vec());
        }

        for sub in dir.directories {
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
            load_directory_tree(upstream, domain, dd, &rel, depth + 1, out).await?;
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
