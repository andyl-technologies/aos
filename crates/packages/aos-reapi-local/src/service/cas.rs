//! REAPI v2 `ContentAddressableStorage` RPC handlers.

use bytes::Bytes;
use h2::server::SendResponse;

use crate::grpc::{
    GrpcCode, GrpcError, GrpcFrameReader, finish_server_stream, open_server_stream, send_error,
    send_stream_message,
};
use crate::proto::{
    BatchReadBlobsRequest, BatchReadBlobsResponse, BatchReadBlobsResponseEntry,
    BatchUpdateBlobsRequest, BatchUpdateBlobsResponse, BatchUpdateBlobsResponseEntry,
    COMPRESSOR_IDENTITY, FindMissingBlobsRequest, FindMissingBlobsResponse, GetTreeRequest,
    GetTreeResponse, RpcStatus, validate_digest_function,
};

use super::{ReapiService, map_store_error};

impl ReapiService {
    pub(super) async fn find_missing_blobs(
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

    pub(super) async fn batch_update_blobs(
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

    pub(super) async fn batch_read_blobs(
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
                    status: Some(RpcStatus::error(
                        GrpcCode::NotFound as i32,
                        "blob not found",
                    )),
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

    pub(super) async fn get_tree(
        &self,
        reader: &mut GrpcFrameReader,
        respond: SendResponse<Bytes>,
    ) {
        let req: GetTreeRequest = match reader.read_unary().await {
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
        let Some(root_digest) = req.root_digest else {
            send_error(
                respond,
                GrpcError::new(
                    GrpcCode::InvalidArgument,
                    "missing GetTreeRequest.root_digest",
                ),
            );
            return;
        };

        let directories = match self.store.collect_tree_directories(&root_digest) {
            Ok(Some(dirs)) => dirs,
            Ok(None) => {
                send_error(
                    respond,
                    GrpcError::new(
                        GrpcCode::NotFound,
                        format!("tree root not found: {}", root_digest.hash),
                    ),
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
}
