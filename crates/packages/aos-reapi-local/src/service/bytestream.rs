//! `google.bytestream.ByteStream` RPC handlers (`Read`, `Write`, `QueryWriteStatus`).

use std::io::SeekFrom;

use bytes::Bytes;
use h2::server::SendResponse;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};

use crate::grpc::{
    GrpcCode, GrpcError, GrpcFrameReader, finish_server_stream, open_server_stream, send_error,
    send_stream_message,
};
use crate::proto::{
    Digest, QueryWriteStatusRequest, QueryWriteStatusResponse, ReadRequest, ReadResponse,
    WriteRequest, WriteResponse, parse_read_resource, parse_write_resource,
};

use super::{ReapiService, map_store_error};

/// Chunk size used when streaming blobs over `ByteStream/Read`.
const READ_CHUNK_BYTES: usize = 256 * 1024;

impl ReapiService {
    pub(super) async fn bytestream_read(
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
                send_error(
                    respond,
                    GrpcError::new(GrpcCode::InvalidArgument, err.to_string()),
                );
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
        let store = self.store.clone();
        let open_digest = digest.clone();
        let mut opened =
            match tokio::task::spawn_blocking(move || store.open_blob(&open_digest)).await {
                Ok(Ok(Some(opened))) => opened,
                Ok(Ok(None)) => {
                    send_error(
                        respond,
                        GrpcError::new(
                            GrpcCode::NotFound,
                            format!("blob not found: {}", digest.hash),
                        ),
                    );
                    return;
                }
                Ok(Err(err)) => {
                    send_error(respond, map_store_error(err));
                    return;
                }
                Err(err) => {
                    send_error(
                        respond,
                        GrpcError::new(
                            GrpcCode::Internal,
                            format!("opening blob task failed: {err}"),
                        ),
                    );
                    return;
                }
            };

        let mut async_file = opened.file.take().map(tokio::fs::File::from_std);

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

        if let Some(file) = async_file.as_mut()
            && offset > 0
            && let Err(err) = file.seek(SeekFrom::Start(offset)).await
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

        if let Some(file) = async_file.as_mut() {
            while remaining > 0 {
                let to_read = usize::try_from(remaining)
                    .unwrap_or(READ_CHUNK_BYTES)
                    .min(READ_CHUNK_BYTES);
                match file.read(&mut buf[..to_read]).await {
                    Ok(0) => {
                        if let Some(path) = &opened.path {
                            let _ = tokio::fs::remove_file(path).await;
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
                    let _ = tokio::fs::remove_file(path).await;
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

    pub(super) async fn bytestream_write(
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
                let blob_writer = self
                    .store
                    .begin_blob_write(&digest)
                    .map_err(map_store_error)?;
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
            blob_writer
                .write_chunk(&chunk.data)
                .map_err(map_store_error)?;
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

    pub(super) async fn bytestream_query_write_status(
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
}
