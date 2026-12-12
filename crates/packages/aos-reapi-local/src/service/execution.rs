//! REAPI v2 `Execution` RPC handler.

use std::sync::atomic::Ordering;

use bytes::Bytes;
use h2::server::SendResponse;
use prost::Message;

use crate::executor::{ExecError, execute_action};
use crate::grpc::{
    GrpcCode, GrpcError, GrpcFrameReader, finish_server_stream, open_server_stream, send_error,
    send_stream_message,
};
use crate::proto::{
    Action, Any, EXECUTION_STAGE_COMPLETED, ExecuteOperationMetadata, ExecuteRequest,
    ExecuteResponse, Operation, OperationResult, RpcStatus, validate_digest_function,
};

use super::{ReapiService, map_store_error};

impl ReapiService {
    pub(super) async fn execute(&self, reader: &mut GrpcFrameReader, respond: SendResponse<Bytes>) {
        if !self.enable_execution {
            send_error(
                respond,
                GrpcError::new(
                    GrpcCode::Unimplemented,
                    "local execution is disabled; restart aos-reapi-local with --enable-execution",
                ),
            );
            return;
        }
        let req: ExecuteRequest = match reader.read_unary().await {
            Ok(req) => req,
            Err(err) => {
                send_error(respond, err);
                return;
            }
        };
        if let Err(err) = validate_digest_function(req.digest_function) {
            send_error(
                respond,
                GrpcError::new(GrpcCode::InvalidArgument, err.to_string()),
            );
            return;
        }
        let Some(action_digest) = req.action_digest else {
            send_error(
                respond,
                GrpcError::new(
                    GrpcCode::InvalidArgument,
                    "missing ExecuteRequest.action_digest",
                ),
            );
            return;
        };

        let action = match self.store.get_message::<Action>(&action_digest) {
            Ok(Some(action)) => action,
            Ok(None) => {
                send_error(
                    respond,
                    GrpcError::new(
                        GrpcCode::FailedPrecondition,
                        format!("missing Action blob: {}", action_digest.hash),
                    ),
                );
                return;
            }
            Err(err) => {
                send_error(respond, map_store_error(err));
                return;
            }
        };

        let op_id = self.next_operation_id.fetch_add(1, Ordering::Relaxed);
        let op_name = format!("aos-reapi-local/operations/{op_id}");

        let (result, cached_result) = if !req.skip_cache_lookup && !action.do_not_cache {
            match self.store.get_action_result(&action_digest) {
                Ok(Some(cached)) => (Ok(cached), true),
                Ok(None) => {
                    let _permit = match self.exec_permits.acquire().await {
                        Ok(permit) => permit,
                        Err(_) => {
                            send_error(
                                respond,
                                GrpcError::new(GrpcCode::Internal, "worker semaphore closed"),
                            );
                            return;
                        }
                    };
                    (execute_action(&self.store, &action).await, false)
                }
                Err(err) => {
                    send_error(respond, map_store_error(err));
                    return;
                }
            }
        } else {
            let _permit = match self.exec_permits.acquire().await {
                Ok(permit) => permit,
                Err(_) => {
                    send_error(
                        respond,
                        GrpcError::new(GrpcCode::Internal, "worker semaphore closed"),
                    );
                    return;
                }
            };
            (execute_action(&self.store, &action).await, false)
        };

        let mut stream = match open_server_stream(respond) {
            Ok(stream) => stream,
            Err(_) => return,
        };

        let operation = match result {
            Ok(action_result) => {
                if !cached_result
                    && !action.do_not_cache
                    && action_result.exit_code == 0
                    && let Err(err) = self.store.put_action_result(&action_digest, &action_result)
                {
                    eprintln!(
                        "aos-reapi-local: warning: failed to cache action result {}: {err}",
                        action_digest.hash
                    );
                }
                let exec_response = ExecuteResponse {
                    result: Some(action_result),
                    cached_result,
                    status: Some(RpcStatus::ok()),
                    message: String::new(),
                };
                Operation {
                    name: op_name,
                    metadata: Some(Any {
                        type_url: "type.googleapis.com/build.bazel.remote.execution.v2.ExecuteOperationMetadata".to_owned(),
                        value: ExecuteOperationMetadata {
                            stage: EXECUTION_STAGE_COMPLETED,
                            action_digest: Some(action_digest),
                        }
                        .encode_to_vec(),
                    }),
                    done: true,
                    result: Some(OperationResult::Response(Any {
                        type_url: "type.googleapis.com/build.bazel.remote.execution.v2.ExecuteResponse".to_owned(),
                        value: exec_response.encode_to_vec(),
                    })),
                }
            }
            Err(exec_err) => {
                let (code, msg) = match exec_err {
                    ExecError::MissingBlob(hash) => (
                        GrpcCode::FailedPrecondition,
                        format!("missing input blob: {hash}"),
                    ),
                    ExecError::InvalidInput(msg) => (GrpcCode::InvalidArgument, msg),
                    ExecError::Timeout(dur) => (
                        GrpcCode::DeadlineExceeded,
                        format!("action timed out after {dur:?}"),
                    ),
                    ExecError::Store(err) => {
                        let mapped = map_store_error(err);
                        (mapped.code, mapped.message)
                    }
                    ExecError::Io(err) => (GrpcCode::Internal, format!("worker I/O error: {err}")),
                };
                Operation {
                    name: op_name,
                    metadata: Some(Any {
                        type_url: "type.googleapis.com/build.bazel.remote.execution.v2.ExecuteOperationMetadata".to_owned(),
                        value: ExecuteOperationMetadata {
                            stage: EXECUTION_STAGE_COMPLETED,
                            action_digest: Some(action_digest),
                        }
                        .encode_to_vec(),
                    }),
                    done: true,
                    result: Some(OperationResult::Error(RpcStatus::error(code as i32, msg))),
                }
            }
        };

        if let Err(err) = send_stream_message(&mut stream, &operation).await {
            finish_server_stream(&mut stream, err.code, Some(&err.message));
            return;
        }
        finish_server_stream(&mut stream, GrpcCode::Ok, None);
    }
}
