//! REAPI v2 RPC method dispatch and handlers.
//!
//! Routes incoming gRPC-over-HTTP/2 paths to `Capabilities`, `ByteStream`,
//! `ContentAddressableStorage`, `ActionCache`, and optional `Execution`
//! services backed by [`LocalStore`].

use std::io::{Read as _, Seek as _, SeekFrom};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use h2::RecvStream;
use h2::server::SendResponse;
use http::Request;
use prost::Message;
use sha2::{Digest as _, Sha256};
use tokio::sync::Semaphore;

use crate::executor::{ExecError, execute_action};
use crate::grpc::{
    GrpcCode, GrpcError, GrpcFrameReader, finish_server_stream, open_server_stream, send_error,
    send_stream_message, send_unary_ok,
};
use crate::proto::{
    Action, ActionCacheUpdateCapabilities, ActionResult, Any, BatchReadBlobsRequest,
    BatchReadBlobsResponse, BatchReadBlobsResponseEntry, BatchUpdateBlobsRequest,
    BatchUpdateBlobsResponse, BatchUpdateBlobsResponseEntry, COMPRESSOR_IDENTITY,
    CacheCapabilities, DIGEST_FUNCTION_SHA256, Digest, EXECUTION_STAGE_COMPLETED,
    ExecuteOperationMetadata, ExecuteRequest, ExecuteResponse, ExecutionCapabilities,
    FindMissingBlobsRequest, FindMissingBlobsResponse, GetActionResultRequest,
    GetCapabilitiesRequest, GetTreeRequest, GetTreeResponse, MAX_BATCH_TOTAL_SIZE_BYTES, Operation,
    OperationResult, QueryWriteStatusRequest, QueryWriteStatusResponse, ReadRequest, ReadResponse,
    RpcStatus, SYMLINK_ABSOLUTE_PATH_ALLOWED, SemVer, ServerCapabilities,
    UpdateActionResultRequest, WaitExecutionRequest, WriteRequest, WriteResponse,
    parse_read_resource, parse_write_resource, validate_digest_function,
};
use crate::store::{LocalStore, StoreError};

/// Chunk size used when streaming blobs over `ByteStream/Read`.
const READ_CHUNK_BYTES: usize = 256 * 1024;

/// Shared state for all gRPC connections served by a daemon instance.
pub struct ReapiService {
    store: LocalStore,
    enable_execution: bool,
    exec_permits: Arc<Semaphore>,
    next_operation_id: AtomicU64,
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

    async fn get_capabilities(
        &self,
        reader: &mut GrpcFrameReader,
    ) -> Result<ServerCapabilities, GrpcError> {
        let _req: GetCapabilitiesRequest = reader.read_unary().await?;
        Ok(ServerCapabilities {
            cache_capabilities: Some(CacheCapabilities {
                digest_functions: vec![DIGEST_FUNCTION_SHA256],
                action_cache_update_capabilities: Some(ActionCacheUpdateCapabilities {
                    update_enabled: true,
                }),
                max_batch_total_size_bytes: MAX_BATCH_TOTAL_SIZE_BYTES,
                symlink_absolute_path_strategy: SYMLINK_ABSOLUTE_PATH_ALLOWED,
                supported_compressors: vec![COMPRESSOR_IDENTITY],
                supported_batch_update_compressors: vec![COMPRESSOR_IDENTITY],
            }),
            execution_capabilities: Some(ExecutionCapabilities {
                digest_function: DIGEST_FUNCTION_SHA256,
                exec_enabled: self.enable_execution,
                digest_functions: vec![DIGEST_FUNCTION_SHA256],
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
    }

    async fn bytestream_read(
        &self,
        reader: &mut GrpcFrameReader,
        respond: SendResponse<Bytes>,
    ) {
        let req: ReadRequest = match reader.read_unary().await {
            Ok(req) => req,
            Err(err) => {
                send_error(respond, err);
                return;
            }
        };
        let digest = match parse_read_resource(&req.resource_name) {
            Ok(digest) => digest,
            Err(err) => {
                send_error(respond, GrpcError::new(GrpcCode::InvalidArgument, err.to_string()));
                return;
            }
        };
        if req.read_offset < 0 || req.read_limit < 0 {
            send_error(
                respond,
                GrpcError::new(GrpcCode::InvalidArgument, "negative read offset or limit"),
            );
            return;
        }
        let mut opened = match self.store.open_blob(&digest) {
            Ok(Some(opened)) => opened,
            Ok(None) => {
                send_error(
                    respond,
                    GrpcError::new(GrpcCode::NotFound, format!("blob not found: {}", digest.hash)),
                );
                return;
            }
            Err(err) => {
                send_error(respond, map_store_error(err));
                return;
            }
        };

        let offset = u64::try_from(req.read_offset).unwrap_or(u64::MAX);
        if offset > opened.size_bytes {
            send_error(
                respond,
                GrpcError::new(GrpcCode::InvalidArgument, "read_offset exceeds blob size"),
            );
            return;
        }
        let available = opened.size_bytes.saturating_sub(offset);
        let mut remaining = if req.read_limit > 0 {
            let limit = u64::try_from(req.read_limit).unwrap_or(available);
            limit.min(available)
        } else {
            available
        };

        if let Some(file) = opened.file.as_mut()
            && offset > 0
            && let Err(err) = file.seek(SeekFrom::Start(offset))
        {
            send_error(
                respond,
                GrpcError::new(GrpcCode::Internal, format!("seeking blob: {err}")),
            );
            return;
        }

        let mut stream = match open_server_stream(respond) {
            Ok(stream) => stream,
            Err(_) => return,
        };

        if remaining == 0 {
            let _ = send_stream_message(&mut stream, &ReadResponse { data: Vec::new() }).await;
            finish_server_stream(&mut stream, GrpcCode::Ok, None);
            return;
        }

        let verify_full_hash = offset == 0 && remaining == opened.size_bytes;
        let mut hasher = verify_full_hash.then(Sha256::new);
        let mut buf = vec![0u8; READ_CHUNK_BYTES];

        if let Some(file) = opened.file.as_mut() {
            while remaining > 0 {
                let to_read = usize::try_from(remaining)
                    .unwrap_or(READ_CHUNK_BYTES)
                    .min(READ_CHUNK_BYTES);
                match file.read(&mut buf[..to_read]) {
                    Ok(0) => {
                        if let Some(path) = &opened.path {
                            let _ = std::fs::remove_file(path);
                        }
                        finish_server_stream(
                            &mut stream,
                            GrpcCode::Internal,
                            Some("unexpected EOF while streaming blob"),
                        );
                        return;
                    }
                    Ok(n) => {
                        if let Some(h) = hasher.as_mut() {
                            h.update(&buf[..n]);
                        }
                        remaining = remaining.saturating_sub(n as u64);
                        let msg = ReadResponse {
                            data: buf[..n].to_vec(),
                        };
                        if let Err(err) = send_stream_message(&mut stream, &msg).await {
                            finish_server_stream(&mut stream, err.code, Some(&err.message));
                            return;
                        }
                    }
                    Err(err) => {
                        finish_server_stream(
                            &mut stream,
                            GrpcCode::Internal,
                            Some(&format!("reading blob: {err}")),
                        );
                        return;
                    }
                }
            }
        }

        if let Some(h) = hasher {
            let actual_hash = hex::encode(h.finalize());
            if actual_hash != digest.hash {
                if let Some(path) = &opened.path {
                    let _ = std::fs::remove_file(path);
                }
                finish_server_stream(
                    &mut stream,
                    GrpcCode::Internal,
                    Some("corrupted CAS blob detected during streaming read"),
                );
                return;
            }
        }

        finish_server_stream(&mut stream, GrpcCode::Ok, None);
    }

    async fn bytestream_write(
        &self,
        reader: &mut GrpcFrameReader,
    ) -> Result<WriteResponse, GrpcError> {
        let mut expected_digest: Option<Digest> = None;
        let mut writer: Option<crate::store::StreamingBlobWriter> = None;
        let mut finished = false;

        while let Some(chunk) = reader.next_message::<WriteRequest>().await? {
            if expected_digest.is_none() {
                if chunk.resource_name.is_empty() {
                    return Err(GrpcError::new(
                        GrpcCode::InvalidArgument,
                        "first WriteRequest must include resource_name",
                    ));
                }
                let digest = parse_write_resource(&chunk.resource_name)
                    .map_err(|err| GrpcError::new(GrpcCode::InvalidArgument, err.to_string()))?;
                let blob_writer = self.store.begin_blob_write(&digest).map_err(map_store_error)?;
                expected_digest = Some(digest);
                writer = Some(blob_writer);
            }

            let Some(blob_writer) = writer.as_mut() else {
                return Err(GrpcError::new(
                    GrpcCode::Internal,
                    "missing streaming blob writer",
                ));
            };
            let expected_offset = i64::try_from(blob_writer.written()).unwrap_or(i64::MAX);
            if chunk.write_offset != expected_offset {
                return Err(GrpcError::new(
                    GrpcCode::InvalidArgument,
                    format!(
                        "non-contiguous write_offset: expected {expected_offset}, got {}",
                        chunk.write_offset
                    ),
                ));
            }
            blob_writer.write_chunk(&chunk.data).map_err(map_store_error)?;
            if chunk.finish_write {
                finished = true;
                break;
            }
        }

        let digest = expected_digest.ok_or_else(|| {
            GrpcError::new(GrpcCode::InvalidArgument, "empty ByteStream/Write stream")
        })?;
        let blob_writer = writer.ok_or_else(|| {
            GrpcError::new(GrpcCode::InvalidArgument, "empty ByteStream/Write stream")
        })?;
        if !finished {
            return Err(GrpcError::new(
                GrpcCode::InvalidArgument,
                "ByteStream/Write ended without finish_write=true",
            ));
        }

        blob_writer.finish().map_err(map_store_error)?;
        Ok(WriteResponse {
            committed_size: digest.size_bytes,
        })
    }

    async fn bytestream_query_write_status(
        &self,
        reader: &mut GrpcFrameReader,
    ) -> Result<QueryWriteStatusResponse, GrpcError> {
        let req: QueryWriteStatusRequest = reader.read_unary().await?;
        let digest = parse_write_resource(&req.resource_name)
            .map_err(|err| GrpcError::new(GrpcCode::InvalidArgument, err.to_string()))?;
        if self.store.has_blob(&digest).map_err(map_store_error)? {
            Ok(QueryWriteStatusResponse {
                committed_size: digest.size_bytes,
                complete: true,
            })
        } else {
            Ok(QueryWriteStatusResponse {
                committed_size: 0,
                complete: false,
            })
        }
    }

    async fn find_missing_blobs(
        &self,
        reader: &mut GrpcFrameReader,
    ) -> Result<FindMissingBlobsResponse, GrpcError> {
        let req: FindMissingBlobsRequest = reader.read_unary().await?;
        validate_digest_function(req.digest_function)
            .map_err(|err| GrpcError::new(GrpcCode::InvalidArgument, err.to_string()))?;

        let mut missing = Vec::new();
        for digest in req.blob_digests {
            if !self.store.has_blob(&digest).map_err(map_store_error)? {
                missing.push(digest);
            }
        }
        Ok(FindMissingBlobsResponse {
            missing_blob_digests: missing,
        })
    }

    async fn batch_update_blobs(
        &self,
        reader: &mut GrpcFrameReader,
    ) -> Result<BatchUpdateBlobsResponse, GrpcError> {
        let req: BatchUpdateBlobsRequest = reader.read_unary().await?;
        validate_digest_function(req.digest_function)
            .map_err(|err| GrpcError::new(GrpcCode::InvalidArgument, err.to_string()))?;

        let mut responses = Vec::with_capacity(req.requests.len());
        for entry in req.requests {
            let status = if entry.compressor != COMPRESSOR_IDENTITY {
                RpcStatus::error(
                    GrpcCode::Unimplemented as i32,
                    "compressed batch uploads are not supported",
                )
            } else if let Some(digest) = &entry.digest {
                match self.store.put_blob(digest, &entry.data) {
                    Ok(()) => RpcStatus::ok(),
                    Err(err) => {
                        let mapped = map_store_error(err);
                        RpcStatus::error(mapped.code as i32, mapped.message)
                    }
                }
            } else {
                RpcStatus::error(GrpcCode::InvalidArgument as i32, "missing digest")
            };
            responses.push(BatchUpdateBlobsResponseEntry {
                digest: entry.digest,
                status: Some(status),
            });
        }
        Ok(BatchUpdateBlobsResponse { responses })
    }

    async fn batch_read_blobs(
        &self,
        reader: &mut GrpcFrameReader,
    ) -> Result<BatchReadBlobsResponse, GrpcError> {
        let req: BatchReadBlobsRequest = reader.read_unary().await?;
        validate_digest_function(req.digest_function)
            .map_err(|err| GrpcError::new(GrpcCode::InvalidArgument, err.to_string()))?;

        let mut responses = Vec::with_capacity(req.digests.len());
        for digest in req.digests {
            match self.store.get_blob(&digest) {
                Ok(Some(data)) => responses.push(BatchReadBlobsResponseEntry {
                    digest: Some(digest),
                    data,
                    status: Some(RpcStatus::ok()),
                    compressor: COMPRESSOR_IDENTITY,
                }),
                Ok(None) => responses.push(BatchReadBlobsResponseEntry {
                    digest: Some(digest),
                    data: Vec::new(),
                    status: Some(RpcStatus::error(GrpcCode::NotFound as i32, "blob not found")),
                    compressor: COMPRESSOR_IDENTITY,
                }),
                Err(err) => {
                    let mapped = map_store_error(err);
                    responses.push(BatchReadBlobsResponseEntry {
                        digest: Some(digest),
                        data: Vec::new(),
                        status: Some(RpcStatus::error(mapped.code as i32, mapped.message)),
                        compressor: COMPRESSOR_IDENTITY,
                    });
                }
            }
        }
        Ok(BatchReadBlobsResponse { responses })
    }

    async fn get_tree(&self, reader: &mut GrpcFrameReader, respond: SendResponse<Bytes>) {
        let req: GetTreeRequest = match reader.read_unary().await {
            Ok(req) => req,
            Err(err) => {
                send_error(respond, err);
                return;
            }
        };
        if let Err(err) = validate_digest_function(req.digest_function) {
            send_error(respond, GrpcError::new(GrpcCode::InvalidArgument, err.to_string()));
            return;
        }
        let Some(root_digest) = req.root_digest else {
            send_error(
                respond,
                GrpcError::new(GrpcCode::InvalidArgument, "missing GetTreeRequest.root_digest"),
            );
            return;
        };

        let directories = match self.store.collect_tree_directories(&root_digest) {
            Ok(Some(dirs)) => dirs,
            Ok(None) => {
                send_error(
                    respond,
                    GrpcError::new(GrpcCode::NotFound, format!("tree root not found: {}", root_digest.hash)),
                );
                return;
            }
            Err(err) => {
                send_error(respond, map_store_error(err));
                return;
            }
        };

        let mut stream = match open_server_stream(respond) {
            Ok(stream) => stream,
            Err(_) => return,
        };
        let resp = GetTreeResponse {
            directories,
            next_page_token: String::new(),
        };
        if let Err(err) = send_stream_message(&mut stream, &resp).await {
            finish_server_stream(&mut stream, err.code, Some(&err.message));
            return;
        }
        finish_server_stream(&mut stream, GrpcCode::Ok, None);
    }

    async fn get_action_result(
        &self,
        reader: &mut GrpcFrameReader,
    ) -> Result<ActionResult, GrpcError> {
        let req: GetActionResultRequest = reader.read_unary().await?;
        validate_digest_function(req.digest_function)
            .map_err(|err| GrpcError::new(GrpcCode::InvalidArgument, err.to_string()))?;
        let action_digest = req.action_digest.ok_or_else(|| {
            GrpcError::new(GrpcCode::InvalidArgument, "missing action_digest")
        })?;
        let mut result = self
            .store
            .get_action_result(&action_digest)
            .map_err(map_store_error)?
            .ok_or_else(|| {
                GrpcError::new(
                    GrpcCode::NotFound,
                    format!("action result not found: {}", action_digest.hash),
                )
            })?;

        if req.inline_stdout
            && result.stdout_raw.is_empty()
            && let Some(digest) = &result.stdout_digest
            && let Some(bytes) = self.store.get_blob(digest).map_err(map_store_error)?
        {
            result.stdout_raw = bytes;
        }
        if req.inline_stderr
            && result.stderr_raw.is_empty()
            && let Some(digest) = &result.stderr_digest
            && let Some(bytes) = self.store.get_blob(digest).map_err(map_store_error)?
        {
            result.stderr_raw = bytes;
        }
        if !req.inline_output_files.is_empty() {
            for file in &mut result.output_files {
                if req.inline_output_files.iter().any(|p| p == &file.path)
                    && file.contents.is_empty()
                    && let Some(digest) = &file.digest
                    && let Some(bytes) = self.store.get_blob(digest).map_err(map_store_error)?
                {
                    file.contents = bytes;
                }
            }
        }
        Ok(result)
    }

    async fn update_action_result(
        &self,
        reader: &mut GrpcFrameReader,
    ) -> Result<ActionResult, GrpcError> {
        let req: UpdateActionResultRequest = reader.read_unary().await?;
        validate_digest_function(req.digest_function)
            .map_err(|err| GrpcError::new(GrpcCode::InvalidArgument, err.to_string()))?;
        let action_digest = req.action_digest.ok_or_else(|| {
            GrpcError::new(GrpcCode::InvalidArgument, "missing action_digest")
        })?;
        let result = req.action_result.ok_or_else(|| {
            GrpcError::new(GrpcCode::InvalidArgument, "missing action_result")
        })?;
        self.store
            .put_action_result(&action_digest, &result)
            .map_err(map_store_error)?;
        Ok(result)
    }

    async fn execute(&self, reader: &mut GrpcFrameReader, respond: SendResponse<Bytes>) {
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
            send_error(respond, GrpcError::new(GrpcCode::InvalidArgument, err.to_string()));
            return;
        }
        let Some(action_digest) = req.action_digest else {
            send_error(
                respond,
                GrpcError::new(GrpcCode::InvalidArgument, "missing ExecuteRequest.action_digest"),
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
                if !cached_result && !action.do_not_cache && action_result.exit_code == 0 {
                    let _ = self.store.put_action_result(&action_digest, &action_result);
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
                    ExecError::MissingBlob(hash) => {
                        (GrpcCode::FailedPrecondition, format!("missing input blob: {hash}"))
                    }
                    ExecError::InvalidInput(msg) => (GrpcCode::InvalidArgument, msg),
                    ExecError::Timeout(dur) => {
                        (GrpcCode::DeadlineExceeded, format!("action timed out after {dur:?}"))
                    }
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

fn map_store_error(err: StoreError) -> GrpcError {
    match err {
        StoreError::Proto(proto_err) => {
            GrpcError::new(GrpcCode::InvalidArgument, proto_err.to_string())
        }
        StoreError::DigestMismatch { .. } => {
            GrpcError::new(GrpcCode::InvalidArgument, err.to_string())
        }
        StoreError::Decode(decode_err) => {
            GrpcError::new(GrpcCode::InvalidArgument, format!("invalid protobuf: {decode_err}"))
        }
        StoreError::Io(io_err) => {
            GrpcError::new(GrpcCode::Internal, format!("store I/O error: {io_err}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grpc::encode_frame;
    use crate::proto::ProtoError;
    use bytes::BytesMut;
    use tokio::net::UnixStream;

    async fn spawn_in_memory_service(
        enable_execution: bool,
    ) -> (
        tempfile::TempDir,
        h2::client::SendRequest<Bytes>,
        tokio::task::JoinHandle<()>,
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = LocalStore::open(dir.path().to_path_buf(), None).expect("open store");
        let service = Arc::new(ReapiService::new(store, enable_execution, 1));
        let (client_io, server_io) = UnixStream::pair().expect("socketpair");

        let server_task = tokio::spawn(async move {
            let mut conn = match h2::server::handshake(server_io).await {
                Ok(conn) => conn,
                Err(_) => return,
            };
            while let Some(Ok((req, respond))) = conn.accept().await {
                let svc = Arc::clone(&service);
                tokio::spawn(async move {
                    svc.handle_request(req, respond).await;
                });
            }
        });

        let (client, client_conn) = h2::client::handshake(client_io)
            .await
            .expect("client h2 handshake");
        tokio::spawn(async move {
            let _ = client_conn.await;
        });

        (dir, client, server_task)
    }

    async fn read_grpc_status(response_fut: h2::client::ResponseFuture) -> (i32, BytesMut) {
        let response = response_fut.await.expect("await response");
        if let Some(status) = response.headers().get("grpc-status") {
            let code = status.to_str().unwrap_or("2").parse::<i32>().unwrap_or(2);
            return (code, BytesMut::new());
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
        (code, buf)
    }

    async fn call_unary<Req: Message>(
        client: &mut h2::client::SendRequest<Bytes>,
        path: &str,
        req: &Req,
    ) -> i32 {
        let http_req = Request::builder()
            .method("POST")
            .uri(format!("http://localhost{path}"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .expect("build request");
        let (resp_fut, mut send) = client.send_request(http_req, false).expect("send");
        let frame = encode_frame(req).expect("encode");
        send.send_data(frame, true).expect("send data");
        read_grpc_status(resp_fut).await.0
    }

    #[test]
    fn map_store_error_maps_all_variants_to_expected_grpc_codes() {
        let proto = map_store_error(StoreError::Proto(ProtoError::NegativeSize(-1)));
        assert_eq!(proto.code, GrpcCode::InvalidArgument);

        let mismatch = map_store_error(StoreError::DigestMismatch {
            expected_hash: "a".repeat(64),
            expected_size: 4,
            actual_hash: "b".repeat(64),
            actual_size: 4,
        });
        assert_eq!(mismatch.code, GrpcCode::InvalidArgument);

        let decode_err = Digest::decode(&[0xff_u8][..]).expect_err("invalid protobuf");
        let decode = map_store_error(StoreError::Decode(decode_err));
        assert_eq!(decode.code, GrpcCode::InvalidArgument);

        let io = map_store_error(StoreError::Io(std::io::Error::other("disk full")));
        assert_eq!(io.code, GrpcCode::Internal);
    }

    #[tokio::test]
    async fn unknown_path_wait_execution_and_disabled_execute_return_expected_codes() {
        let (_dir, mut client, server_task) = spawn_in_memory_service(false).await;

        let unknown = call_unary(
            &mut client,
            "/example.UnknownService/Nope",
            &GetCapabilitiesRequest::default(),
        )
        .await;
        assert_eq!(unknown, GrpcCode::Unimplemented as i32);

        let wait = call_unary(
            &mut client,
            "/build.bazel.remote.execution.v2.Execution/WaitExecution",
            &WaitExecutionRequest {
                name: "op/1".to_owned(),
            },
        )
        .await;
        assert_eq!(wait, GrpcCode::NotFound as i32);

        let exec_disabled = call_unary(
            &mut client,
            "/build.bazel.remote.execution.v2.Execution/Execute",
            &ExecuteRequest::default(),
        )
        .await;
        assert_eq!(exec_disabled, GrpcCode::Unimplemented as i32);

        server_task.abort();
    }

    #[tokio::test]
    async fn bytestream_write_error_cases_return_invalid_argument() {
        let (_dir, mut client, server_task) = spawn_in_memory_service(false).await;
        let payload = b"hello world";
        let digest = Digest::of_bytes(payload);
        let valid_resource = format!("uploads/u1/blobs/{}/{}", digest.hash, digest.size_bytes);

        // Missing resource_name on first WriteRequest.
        let code = call_unary(
            &mut client,
            "/google.bytestream.ByteStream/Write",
            &WriteRequest {
                resource_name: String::new(),
                write_offset: 0,
                finish_write: true,
                data: payload.to_vec(),
            },
        )
        .await;
        assert_eq!(code, GrpcCode::InvalidArgument as i32);

        // Non-contiguous write_offset.
        let code = call_unary(
            &mut client,
            "/google.bytestream.ByteStream/Write",
            &WriteRequest {
                resource_name: valid_resource.clone(),
                write_offset: 3,
                finish_write: true,
                data: payload.to_vec(),
            },
        )
        .await;
        assert_eq!(code, GrpcCode::InvalidArgument as i32);

        // Stream closed without finish_write=true.
        let code = call_unary(
            &mut client,
            "/google.bytestream.ByteStream/Write",
            &WriteRequest {
                resource_name: valid_resource.clone(),
                write_offset: 0,
                finish_write: false,
                data: payload.to_vec(),
            },
        )
        .await;
        assert_eq!(code, GrpcCode::InvalidArgument as i32);

        // Digest mismatch on finish.
        let code = call_unary(
            &mut client,
            "/google.bytestream.ByteStream/Write",
            &WriteRequest {
                resource_name: valid_resource,
                write_offset: 0,
                finish_write: true,
                data: b"wrong bytes".to_vec(),
            },
        )
        .await;
        assert_eq!(code, GrpcCode::InvalidArgument as i32);

        server_task.abort();
    }

    #[tokio::test]
    async fn bytestream_read_error_cases_return_invalid_argument_and_not_found() {
        let (_dir, mut client, server_task) = spawn_in_memory_service(false).await;
        let payload = b"abcdef";
        let digest = Digest::of_bytes(payload);

        // Upload valid blob first so offset-past-EOF can be exercised.
        let write_code = call_unary(
            &mut client,
            "/google.bytestream.ByteStream/Write",
            &WriteRequest {
                resource_name: format!("uploads/u2/blobs/{}/{}", digest.hash, digest.size_bytes),
                write_offset: 0,
                finish_write: true,
                data: payload.to_vec(),
            },
        )
        .await;
        assert_eq!(write_code, GrpcCode::Ok as i32);

        // Malformed resource name.
        let bad_res = call_unary(
            &mut client,
            "/google.bytestream.ByteStream/Read",
            &ReadRequest {
                resource_name: "not-a-valid-resource".to_owned(),
                read_offset: 0,
                read_limit: 0,
            },
        )
        .await;
        assert_eq!(bad_res, GrpcCode::InvalidArgument as i32);

        // Negative read_offset / read_limit.
        let neg_offset = call_unary(
            &mut client,
            "/google.bytestream.ByteStream/Read",
            &ReadRequest {
                resource_name: format!("blobs/{}/{}", digest.hash, digest.size_bytes),
                read_offset: -1,
                read_limit: 0,
            },
        )
        .await;
        assert_eq!(neg_offset, GrpcCode::InvalidArgument as i32);

        // Missing blob returns NotFound.
        let missing = Digest::of_bytes(b"never-uploaded");
        let not_found = call_unary(
            &mut client,
            "/google.bytestream.ByteStream/Read",
            &ReadRequest {
                resource_name: format!("blobs/{}/{}", missing.hash, missing.size_bytes),
                read_offset: 0,
                read_limit: 0,
            },
        )
        .await;
        assert_eq!(not_found, GrpcCode::NotFound as i32);

        // read_offset past EOF returns InvalidArgument.
        let past_eof = call_unary(
            &mut client,
            "/google.bytestream.ByteStream/Read",
            &ReadRequest {
                resource_name: format!("blobs/{}/{}", digest.hash, digest.size_bytes),
                read_offset: digest.size_bytes + 1,
                read_limit: 0,
            },
        )
        .await;
        assert_eq!(past_eof, GrpcCode::InvalidArgument as i32);

        server_task.abort();
    }
}
