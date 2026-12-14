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
    Action, ActionResult, Any, Digest, EXECUTION_STAGE_COMPLETED, ExecuteOperationMetadata,
    ExecuteRequest, ExecuteResponse, Operation, OperationResult, RpcStatus,
    validate_digest_function,
};

use super::{ReapiService, map_store_error};

impl ReapiService {
    pub(super) async fn execute(&self, reader: &mut GrpcFrameReader, respond: SendResponse<Bytes>) {
        let (req, action_digest, action) = match self.validate_execute_request(reader).await {
            Ok(validated) => validated,
            Err(err) => {
                send_error(respond, err);
                return;
            }
        };

        let op_id = self.next_operation_id.fetch_add(1, Ordering::Relaxed);
        let op_name = format!("aos-reapi-local/operations/{op_id}");

        let outcome = match self
            .lookup_or_run_action(&action_digest, &action, req.skip_cache_lookup)
            .await
        {
            Ok(outcome) => outcome,
            Err(err) => {
                send_error(respond, err);
                return;
            }
        };

        let mut stream = match open_server_stream(respond) {
            Ok(stream) => stream,
            Err(_) => return,
        };

        let operation = self.finalize_execute_operation(op_name, action_digest, &action, outcome);

        if let Err(err) = send_stream_message(&mut stream, &operation).await {
            finish_server_stream(&mut stream, err.code, Some(&err.message));
            return;
        }
        finish_server_stream(&mut stream, GrpcCode::Ok, None);
    }

    /// Reads and validates an `ExecuteRequest` and loads its `Action` from CAS.
    async fn validate_execute_request(
        &self,
        reader: &mut GrpcFrameReader,
    ) -> Result<(ExecuteRequest, Digest, Action), GrpcError> {
        if !self.enable_execution {
            return Err(GrpcError::new(
                GrpcCode::Unimplemented,
                "local execution is disabled; restart aos-reapi-local with --enable-execution",
            ));
        }

        let req: ExecuteRequest = reader.read_unary().await?;
        validate_digest_function(req.digest_function)
            .map_err(|err| GrpcError::new(GrpcCode::InvalidArgument, err.to_string()))?;

        let action_digest = req.action_digest.clone().ok_or_else(|| {
            GrpcError::new(
                GrpcCode::InvalidArgument,
                "missing ExecuteRequest.action_digest",
            )
        })?;

        let action = self
            .store
            .get_message::<Action>(&action_digest)
            .map_err(map_store_error)?
            .ok_or_else(|| {
                GrpcError::new(
                    GrpcCode::FailedPrecondition,
                    format!("missing Action blob: {}", action_digest.hash),
                )
            })?;

        Ok((req, action_digest, action))
    }

    /// Checks the action cache when permitted, otherwise executes the action
    /// under a worker permit.
    async fn lookup_or_run_action(
        &self,
        action_digest: &Digest,
        action: &Action,
        skip_cache_lookup: bool,
    ) -> Result<(Result<ActionResult, ExecError>, bool), GrpcError> {
        if !skip_cache_lookup
            && !action.do_not_cache
            && let Some(cached) = self
                .store
                .get_action_result(action_digest)
                .map_err(map_store_error)?
        {
            return Ok((Ok(cached), true));
        }

        let _permit = self
            .exec_permits
            .acquire()
            .await
            .map_err(|_| GrpcError::new(GrpcCode::Internal, "worker semaphore closed"))?;
        Ok((execute_action(&self.store, action).await, false))
    }

    /// Persists cacheable successful results and builds the completed REAPI `Operation`.
    fn finalize_execute_operation(
        &self,
        op_name: String,
        action_digest: Digest,
        action: &Action,
        outcome: (Result<ActionResult, ExecError>, bool),
    ) -> Operation {
        let (result, cached_result) = outcome;
        let operation_result = match result {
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
                OperationResult::Response(Any {
                    type_url: "type.googleapis.com/build.bazel.remote.execution.v2.ExecuteResponse"
                        .to_owned(),
                    value: exec_response.encode_to_vec(),
                })
            }
            Err(exec_err) => {
                let (code, msg) = map_exec_error(exec_err);
                OperationResult::Error(RpcStatus::error(code as i32, msg))
            }
        };

        Operation {
            name: op_name,
            metadata: Some(Any {
                type_url:
                    "type.googleapis.com/build.bazel.remote.execution.v2.ExecuteOperationMetadata"
                        .to_owned(),
                value: ExecuteOperationMetadata {
                    stage: EXECUTION_STAGE_COMPLETED,
                    action_digest: Some(action_digest),
                }
                .encode_to_vec(),
            }),
            done: true,
            result: Some(operation_result),
        }
    }
}

/// Maps local sandbox execution failures to REAPI gRPC status codes and messages.
fn map_exec_error(exec_err: ExecError) -> (GrpcCode, String) {
    match exec_err {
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
    }
}
