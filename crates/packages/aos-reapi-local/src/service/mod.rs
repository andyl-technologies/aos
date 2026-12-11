//! REAPI v2 RPC method dispatch and handlers.
//!
//! Routes incoming gRPC-over-HTTP/2 paths to `Capabilities`, `ByteStream`,
//! `ContentAddressableStorage`, `ActionCache`, and optional `Execution`
//! services backed by [`LocalStore`].

mod action_cache;
mod bytestream;
mod capabilities;
mod cas;
mod execution;

#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use bytes::Bytes;
use h2::RecvStream;
use h2::server::SendResponse;
use http::Request;
use tokio::sync::Semaphore;

use crate::grpc::{GrpcCode, GrpcError, GrpcFrameReader, send_error, send_unary_ok};
use crate::proto::WaitExecutionRequest;
use crate::store::{LocalStore, StoreError};

/// Shared state for all gRPC connections served by a daemon instance.
pub struct ReapiService {
    pub(super) store: LocalStore,
    pub(super) enable_execution: bool,
    pub(super) exec_permits: Arc<Semaphore>,
    pub(super) next_operation_id: AtomicU64,
}

impl ReapiService {
    /// Creates a new REAPI v2 service state with concurrency limit `jobs`.
    #[must_use]
    pub fn new(store: LocalStore, enable_execution: bool, jobs: usize) -> Self {
        Self {
            store,
            enable_execution,
            exec_permits: Arc::new(Semaphore::new(jobs.max(1))),
            next_operation_id: AtomicU64::new(1),
        }
    }

    /// Dispatches a single incoming HTTP/2 gRPC request stream.
    pub async fn handle_request(
        self: Arc<Self>,
        request: Request<RecvStream>,
        respond: SendResponse<Bytes>,
    ) {
        let path = request.uri().path().to_owned();
        let mut reader = GrpcFrameReader::new(request.into_body());

        match path.as_str() {
            "/build.bazel.remote.execution.v2.Capabilities/GetCapabilities" => {
                match self.get_capabilities(&mut reader).await {
                    Ok(resp) => send_unary_ok(respond, &resp).await,
                    Err(err) => send_error(respond, err),
                }
            }
            "/google.bytestream.ByteStream/Read" => {
                self.bytestream_read(&mut reader, respond).await;
            }
            "/google.bytestream.ByteStream/Write" => {
                match self.bytestream_write(&mut reader).await {
                    Ok(resp) => send_unary_ok(respond, &resp).await,
                    Err(err) => send_error(respond, err),
                }
            }
            "/google.bytestream.ByteStream/QueryWriteStatus" => {
                match self.bytestream_query_write_status(&mut reader).await {
                    Ok(resp) => send_unary_ok(respond, &resp).await,
                    Err(err) => send_error(respond, err),
                }
            }
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs" => {
                match self.find_missing_blobs(&mut reader).await {
                    Ok(resp) => send_unary_ok(respond, &resp).await,
                    Err(err) => send_error(respond, err),
                }
            }
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs" => {
                match self.batch_update_blobs(&mut reader).await {
                    Ok(resp) => send_unary_ok(respond, &resp).await,
                    Err(err) => send_error(respond, err),
                }
            }
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs" => {
                match self.batch_read_blobs(&mut reader).await {
                    Ok(resp) => send_unary_ok(respond, &resp).await,
                    Err(err) => send_error(respond, err),
                }
            }
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/GetTree" => {
                self.get_tree(&mut reader, respond).await;
            }
            "/build.bazel.remote.execution.v2.ActionCache/GetActionResult" => {
                match self.get_action_result(&mut reader).await {
                    Ok(resp) => send_unary_ok(respond, &resp).await,
                    Err(err) => send_error(respond, err),
                }
            }
            "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult" => {
                match self.update_action_result(&mut reader).await {
                    Ok(resp) => send_unary_ok(respond, &resp).await,
                    Err(err) => send_error(respond, err),
                }
            }
            "/build.bazel.remote.execution.v2.Execution/Execute" => {
                self.execute(&mut reader, respond).await;
            }
            "/build.bazel.remote.execution.v2.Execution/WaitExecution" => {
                let _ = reader.read_unary::<WaitExecutionRequest>().await;
                send_error(
                    respond,
                    GrpcError::new(
                        GrpcCode::NotFound,
                        "WaitExecution operation is not active on this local worker",
                    ),
                );
            }
            _ => {
                send_error(
                    respond,
                    GrpcError::new(
                        GrpcCode::Unimplemented,
                        format!("unsupported gRPC method: {path}"),
                    ),
                );
            }
        }
    }
}

pub(super) fn map_store_error(err: StoreError) -> GrpcError {
    match err {
        StoreError::Proto(proto_err) => {
            GrpcError::new(GrpcCode::InvalidArgument, proto_err.to_string())
        }
        StoreError::DigestMismatch { .. } => {
            GrpcError::new(GrpcCode::InvalidArgument, err.to_string())
        }
        StoreError::Decode(decode_err) => GrpcError::new(
            GrpcCode::InvalidArgument,
            format!("invalid protobuf: {decode_err}"),
        ),
        StoreError::Io(io_err) => {
            GrpcError::new(GrpcCode::Internal, format!("store I/O error: {io_err}"))
        }
    }
}
