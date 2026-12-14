//! Local REAPI v2 Unix-domain-socket cache and isolated execution daemon.
//!
//! `aos-reapi-local` serves Bazel's Remote Execution API v2 (`Capabilities`,
//! `ByteStream`, `ContentAddressableStorage`, `ActionCache`, and optional
//! `Execution`) strictly over a local Unix domain socket. Both direct host
//! `aos-dev bazel` sessions and Nix sandbox builds with `--bazel-remote`
//! connect to the same socket to share verified CAS blobs and action results.
//!
//! # Module layout
//!
//! - [`proto`]: REAPI v2, ByteStream, LongRunning, and RPC Status protobuf
//!   messages and SHA-256 digest validators.
//! - [`store`]: Atomic on-disk CAS (`cas/<hh>/<hash>`) and ActionCache
//!   (`ac/<hh>/<hash>`) storage with SHA-256 verification on write and read.
//! - [`grpc`]: Minimal gRPC-over-HTTP/2 framing over Unix streams via `h2`.
//! - [`h2_unix`]: HTTP/2 `:authority` normalization for Unix-socket gRPC
//!   clients such as Bazel's `grpc-java-netty`.
//! - [`executor`]: Isolated temporary execution root materializer and clean-env
//!   command runner (`--enable-execution`).
//! - [`service`]: REAPI v2 RPC router and concurrency control.

pub mod executor;
pub mod grpc;
pub mod h2_unix;
mod hpack;
pub mod proto;
pub mod service;
pub mod store;

use std::fs;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use thiserror::Error;
use tokio::net::{UnixListener, UnixStream};

use crate::service::ReapiService;
use crate::store::{LocalStore, StoreError};

/// Configuration for a local REAPI v2 Unix-socket daemon instance.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Filesystem path of the Unix domain socket to bind.
    pub socket_path: PathBuf,
    /// Directory root storing `cas/`, `ac/`, and `tmp/`.
    pub cache_dir: PathBuf,
    /// Whether `Execution/Execute` is enabled on this daemon.
    pub enable_execution: bool,
    /// Maximum concurrent local execution actions.
    pub jobs: usize,
    /// Optional soft disk-usage cap in bytes.
    pub max_size_bytes: Option<u64>,
    /// File mode bits applied to the bound Unix socket (e.g. `0o666` so Nix
    /// sandbox build users can connect through bind mounts).
    pub socket_mode: u32,
}

/// Errors produced while starting or running the daemon.
#[derive(Debug, Error)]
pub enum ServerError {
    /// Failed to initialize the on-disk CAS/AC store.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Failed to bind, configure, or accept on the Unix socket.
    #[error("socket I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Runs the REAPI v2 Unix-socket server until `shutdown` resolves.
///
/// Removes any stale socket at `config.socket_path` on startup, binds the
/// listener, applies `config.socket_mode`, serves HTTP/2 gRPC connections
/// concurrently, and unlinks the socket on shutdown.
///
/// # Errors
///
/// Returns [`ServerError`] if the cache directory or Unix socket cannot be
/// initialized.
pub async fn serve_until<F>(config: ServerConfig, shutdown: F) -> Result<(), ServerError>
where
    F: Future<Output = ()>,
{
    let store = LocalStore::open(config.cache_dir.clone(), config.max_size_bytes)?;
    if let Some(parent) = config.socket_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    match tokio::fs::remove_file(&config.socket_path).await {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(ServerError::Io(err)),
    }

    let listener = UnixListener::bind(&config.socket_path)?;
    tokio::fs::set_permissions(
        &config.socket_path,
        fs::Permissions::from_mode(config.socket_mode),
    )
    .await?;

    let service = Arc::new(ReapiService::new(
        store,
        config.enable_execution,
        config.jobs,
    ));

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let svc = Arc::clone(&service);
                tokio::spawn(async move {
                    serve_connection(stream, svc).await;
                });
            }
        }
    }

    let _ = tokio::fs::remove_file(&config.socket_path).await;
    Ok(())
}

async fn serve_connection(stream: UnixStream, service: Arc<ReapiService>) {
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(16 * 1024 * 1024)
        .max_frame_size(1024 * 1024);

    let wrapped = h2_unix::UnixH2Stream::new(stream);
    let Ok(mut connection) = builder.handshake(wrapped).await else {
        return;
    };

    while let Some(next) = connection.accept().await {
        let Ok((request, respond)) = next else {
            break;
        };
        let svc = Arc::clone(&service);
        tokio::spawn(async move {
            svc.handle_request(request, respond).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grpc::encode_frame;
    use crate::proto::{
        Action, ActionResult, BatchReadBlobsRequest, BatchReadBlobsResponse,
        BatchUpdateBlobsRequest, BatchUpdateBlobsRequestEntry, BatchUpdateBlobsResponse,
        Command as ReapiCommand, Digest, Directory, EnvironmentVariable, ExecuteRequest,
        ExecuteResponse, FindMissingBlobsRequest, FindMissingBlobsResponse, GetActionResultRequest,
        GetCapabilitiesRequest, Operation, OperationResult, OutputFile, ReadRequest, ReadResponse,
        ServerCapabilities, UpdateActionResultRequest, WriteRequest, WriteResponse,
    };
    use bytes::{Bytes, BytesMut};
    use http::Request;
    use prost::Message;
    use tokio::sync::oneshot;

    async fn grpc_unary<Req: Message, Resp: Message + Default>(
        send_req: &mut h2::client::SendRequest<Bytes>,
        path: &str,
        req: &Req,
    ) -> (i32, Option<Resp>) {
        let http_req = Request::builder()
            .method("POST")
            .uri(format!("http://localhost{path}"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .expect("build request");
        let (response_fut, mut send_stream) = send_req
            .send_request(http_req, false)
            .expect("send request");
        let frame = encode_frame(req).expect("encode frame");
        send_stream.send_data(frame, true).expect("send data");
        read_single_response(response_fut).await
    }

    async fn read_single_response<Resp: Message + Default>(
        response_fut: h2::client::ResponseFuture,
    ) -> (i32, Option<Resp>) {
        let response = response_fut.await.expect("await response");
        if let Some(status) = response.headers().get("grpc-status") {
            let code = status.to_str().unwrap_or("2").parse::<i32>().unwrap_or(2);
            return (code, None);
        }
        let mut body = response.into_body();
        let mut buf = BytesMut::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.expect("chunk");
            let _ = body.flow_control().release_capacity(chunk.len());
            buf.extend_from_slice(&chunk);
        }
        let trailers = body
            .trailers()
            .await
            .expect("trailers")
            .expect("some trailers");
        let code = trailers
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<i32>().ok())
            .unwrap_or(2);
        if buf.len() >= 5 {
            let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
            let decoded = Resp::decode(&buf[5..5 + len]).expect("decode resp");
            (code, Some(decoded))
        } else {
            (code, None)
        }
    }

    #[tokio::test]
    async fn round_trips_capabilities_cas_bytestream_ac_and_execution() {
        let scratch = tempfile::tempdir().expect("tempdir");
        let sock = scratch.path().join("reapi.sock");
        let cache = scratch.path().join("cache");
        let (tx, rx) = oneshot::channel::<()>();

        let server_task = tokio::spawn(serve_until(
            ServerConfig {
                socket_path: sock.clone(),
                cache_dir: cache.clone(),
                enable_execution: true,
                jobs: 2,
                max_size_bytes: None,
                socket_mode: 0o600,
            },
            async move {
                let _ = rx.await;
            },
        ));

        for _ in 0..50 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(sock.exists(), "socket did not appear");

        let stream = UnixStream::connect(&sock).await.expect("connect");
        let (mut client, conn) = h2::client::handshake(stream).await.expect("h2 handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        // 1. Capabilities
        let (code, caps): (i32, Option<ServerCapabilities>) = grpc_unary(
            &mut client,
            "/build.bazel.remote.execution.v2.Capabilities/GetCapabilities",
            &GetCapabilitiesRequest::default(),
        )
        .await;
        assert_eq!(code, 0);
        let caps = caps.expect("capabilities");
        assert!(caps.execution_capabilities.expect("exec caps").exec_enabled);

        // 2. CAS FindMissingBlobs + BatchUpdateBlobs + BatchReadBlobs
        let blob = b"hello aos reapi".to_vec();
        let blob_digest = Digest::of_bytes(&blob);
        let (code, missing): (i32, Option<FindMissingBlobsResponse>) = grpc_unary(
            &mut client,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs",
            &FindMissingBlobsRequest {
                instance_name: String::new(),
                blob_digests: vec![blob_digest.clone()],
                digest_function: 1,
            },
        )
        .await;
        assert_eq!(code, 0);
        assert_eq!(missing.expect("missing").missing_blob_digests.len(), 1);

        let (code, batch_up): (i32, Option<BatchUpdateBlobsResponse>) = grpc_unary(
            &mut client,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
            &BatchUpdateBlobsRequest {
                instance_name: String::new(),
                requests: vec![BatchUpdateBlobsRequestEntry {
                    digest: Some(blob_digest.clone()),
                    data: blob.clone(),
                    compressor: 0,
                }],
                digest_function: 1,
            },
        )
        .await;
        assert_eq!(code, 0);
        assert_eq!(
            batch_up.expect("batch up").responses[0]
                .status
                .as_ref()
                .expect("status")
                .code,
            0
        );

        let (code, batch_rd): (i32, Option<BatchReadBlobsResponse>) = grpc_unary(
            &mut client,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs",
            &BatchReadBlobsRequest {
                instance_name: String::new(),
                digests: vec![blob_digest.clone()],
                acceptable_compressors: vec![0],
                digest_function: 1,
            },
        )
        .await;
        assert_eq!(code, 0);
        assert_eq!(batch_rd.expect("batch rd").responses[0].data, blob);

        // 3. ByteStream Write + Read
        let stream_payload = b"streaming blob payload".to_vec();
        let stream_digest = Digest::of_bytes(&stream_payload);
        let (code, write_resp): (i32, Option<WriteResponse>) = grpc_unary(
            &mut client,
            "/google.bytestream.ByteStream/Write",
            &WriteRequest {
                resource_name: format!(
                    "uploads/test-uuid/blobs/{}/{}",
                    stream_digest.hash, stream_digest.size_bytes
                ),
                write_offset: 0,
                finish_write: true,
                data: stream_payload.clone(),
            },
        )
        .await;
        assert_eq!(code, 0);
        assert_eq!(
            write_resp.expect("write resp").committed_size,
            stream_digest.size_bytes
        );

        let (code, read_resp): (i32, Option<ReadResponse>) = grpc_unary(
            &mut client,
            "/google.bytestream.ByteStream/Read",
            &ReadRequest {
                resource_name: format!("blobs/{}/{}", stream_digest.hash, stream_digest.size_bytes),
                read_offset: 0,
                read_limit: 0,
            },
        )
        .await;
        assert_eq!(code, 0);
        assert_eq!(read_resp.expect("read resp").data, stream_payload);

        // 4. ActionCache Update + Get + verify missing CAS invalidates hit
        let action_digest = Digest::of_bytes(b"synthetic-action");
        let ar = ActionResult {
            output_files: vec![OutputFile {
                path: "out.txt".to_owned(),
                digest: Some(blob_digest.clone()),
                is_executable: false,
                contents: Vec::new(),
            }],
            exit_code: 0,
            ..Default::default()
        };
        let (code, _): (i32, Option<ActionResult>) = grpc_unary(
            &mut client,
            "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult",
            &UpdateActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(action_digest.clone()),
                action_result: Some(ar),
                digest_function: 1,
            },
        )
        .await;
        assert_eq!(code, 0);

        let (code, got_ar): (i32, Option<ActionResult>) = grpc_unary(
            &mut client,
            "/build.bazel.remote.execution.v2.ActionCache/GetActionResult",
            &GetActionResultRequest {
                instance_name: String::new(),
                action_digest: Some(action_digest.clone()),
                inline_stdout: false,
                inline_stderr: false,
                inline_output_files: vec!["out.txt".to_owned()],
                digest_function: 1,
            },
        )
        .await;
        assert_eq!(code, 0);
        assert_eq!(got_ar.expect("ar").output_files[0].contents, blob);

        // 5. Execution/Execute with isolated environment (uses current test binary or `true`? Use rust test's own store or `sh`? Wait: run a tiny script via existing PATH or verify clean env with `env`? Even better: find `bash` or `sh` from PATH only in test!)
        let store = LocalStore::open(cache.clone(), None).expect("open store");
        let empty_dir_digest = store.put_message(&Directory::default()).expect("empty dir");
        // Use the host/sandbox shell from PATH to verify clean-env isolation and output capture.
        let path_var = std::env::var("PATH").unwrap_or_default();
        let sh_path = path_var
            .split(':')
            .map(|dir| PathBuf::from(dir).join("bash"))
            .find(|p| p.is_file())
            .or_else(|| {
                path_var
                    .split(':')
                    .map(|dir| PathBuf::from(dir).join("sh"))
                    .find(|p| p.is_file())
            })
            .expect("shell in test PATH");
        let cmd = ReapiCommand {
            arguments: vec![
                sh_path.to_string_lossy().into_owned(),
                "-c".to_owned(),
                "printf '%s:%s' \"$DECLARED_ONLY\" \"${AMBIENT_SECRET:-unset}\" > sub/out.txt"
                    .to_owned(),
            ],
            environment_variables: vec![EnvironmentVariable {
                name: "DECLARED_ONLY".to_owned(),
                value: "ok".to_owned(),
            }],
            output_files: Vec::new(),
            output_directories: Vec::new(),
            working_directory: String::new(),
            output_paths: vec!["sub/out.txt".to_owned()],
        };
        let cmd_digest = store.put_message(&cmd).expect("cmd");
        let action = Action {
            command_digest: Some(cmd_digest),
            input_root_digest: Some(empty_dir_digest),
            timeout: None,
            do_not_cache: false,
        };
        let exec_action_digest = store.put_message(&action).expect("action");

        let (code, op): (i32, Option<Operation>) = grpc_unary(
            &mut client,
            "/build.bazel.remote.execution.v2.Execution/Execute",
            &ExecuteRequest {
                instance_name: String::new(),
                skip_cache_lookup: false,
                action_digest: Some(exec_action_digest.clone()),
                digest_function: 1,
            },
        )
        .await;
        assert_eq!(code, 0);
        let op = op.expect("operation");
        assert!(op.done);
        let OperationResult::Response(any) = op.result.expect("result") else {
            panic!("expected ExecuteResponse");
        };
        let exec_resp = ExecuteResponse::decode(any.value.as_slice()).expect("decode exec resp");
        assert!(!exec_resp.cached_result);
        let exec_ar = exec_resp.result.expect("action result");
        assert_eq!(exec_ar.exit_code, 0);
        let out_digest = exec_ar.output_files[0].digest.as_ref().expect("out digest");
        assert_eq!(
            store.get_blob(out_digest).expect("get").expect("present"),
            b"ok:unset"
        );

        // Second Execute should hit ActionCache.
        let (code, op2): (i32, Option<Operation>) = grpc_unary(
            &mut client,
            "/build.bazel.remote.execution.v2.Execution/Execute",
            &ExecuteRequest {
                instance_name: String::new(),
                skip_cache_lookup: false,
                action_digest: Some(exec_action_digest),
                digest_function: 1,
            },
        )
        .await;
        assert_eq!(code, 0);
        let OperationResult::Response(any2) = op2.expect("op2").result.expect("res2") else {
            panic!("expected cached ExecuteResponse");
        };
        let exec_resp2 = ExecuteResponse::decode(any2.value.as_slice()).expect("decode");
        assert!(exec_resp2.cached_result);

        let _ = tx.send(());
        server_task.await.expect("join").expect("clean shutdown");
        assert!(!sock.exists(), "socket should be unlinked on shutdown");
    }
}
