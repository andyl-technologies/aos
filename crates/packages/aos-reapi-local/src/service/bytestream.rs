//! `google.bytestream.ByteStream` RPC handlers (`Read`, `Write`, `QueryWriteStatus`).

use std::io::SeekFrom;
use std::path::Path;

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
use crate::store::{OpenedBlob, StreamingBlobWriter};

use super::{ReapiService, map_store_error};

/// Chunk size used when streaming blobs over `ByteStream/Read`.
const READ_CHUNK_BYTES: usize = 256 * 1024;

impl ReapiService {
    pub(super) async fn bytestream_read(
        &self,
        reader: &mut GrpcFrameReader,
        respond: SendResponse<Bytes>,
    ) {
        let (digest, opened, offset, remaining) = match self.prepare_read(reader).await {
            Ok(prepared) => prepared,
            Err(err) => {
                send_error(respond, err);
                return;
            }
        };

        let mut async_file = opened.file.map(tokio::fs::File::from_std);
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
        let hasher = match stream_blob_chunks(
            async_file.as_mut(),
            opened.path.as_deref(),
            remaining,
            verify_full_hash,
            &mut stream,
        )
        .await
        {
            Ok(hasher) => hasher,
            Err((code, message)) => {
                finish_server_stream(&mut stream, code, Some(&message));
                return;
            }
        };

        if let Some(hasher) = hasher
            && let Err(message) =
                verify_streamed_hash(hasher, &digest, opened.path.as_deref()).await
        {
            finish_server_stream(&mut stream, GrpcCode::Internal, Some(&message));
            return;
        }

        finish_server_stream(&mut stream, GrpcCode::Ok, None);
    }

    async fn prepare_read(
        &self,
        reader: &mut GrpcFrameReader,
    ) -> Result<(Digest, OpenedBlob, u64, u64), GrpcError> {
        let req: ReadRequest = reader.read_unary().await?;
        let digest = parse_read_resource(&req.resource_name)
            .map_err(|err| GrpcError::new(GrpcCode::InvalidArgument, err.to_string()))?;
        if req.read_offset < 0 || req.read_limit < 0 {
            return Err(GrpcError::new(
                GrpcCode::InvalidArgument,
                "negative read offset or limit",
            ));
        }

        let opened = self.open_blob_for_read(&digest).await?;
        let (offset, remaining) =
            compute_read_window(opened.size_bytes, req.read_offset, req.read_limit)?;
        Ok((digest, opened, offset, remaining))
    }

    async fn open_blob_for_read(&self, digest: &Digest) -> Result<OpenedBlob, GrpcError> {
        let store = self.store.clone();
        let open_digest = digest.clone();
        match tokio::task::spawn_blocking(move || store.open_blob(&open_digest)).await {
            Ok(Ok(Some(opened))) => Ok(opened),
            Ok(Ok(None)) => Err(GrpcError::new(
                GrpcCode::NotFound,
                format!("blob not found: {}", digest.hash),
            )),
            Ok(Err(err)) => Err(map_store_error(err)),
            Err(err) => Err(GrpcError::new(
                GrpcCode::Internal,
                format!("opening blob task failed: {err}"),
            )),
        }
    }

    pub(super) async fn bytestream_write(
        &self,
        reader: &mut GrpcFrameReader,
    ) -> Result<WriteResponse, GrpcError> {
        let mut expected_digest: Option<Digest> = None;
        let mut writer: Option<StreamingBlobWriter> = None;
        let mut finished = false;

        while let Some(chunk) = reader.next_message::<WriteRequest>().await? {
            if expected_digest.is_none() {
                let (digest, blob_writer) = self.begin_write_session(&chunk.resource_name)?;
                expected_digest = Some(digest);
                writer = Some(blob_writer);
            }

            let blob_writer = writer.as_mut().ok_or_else(|| {
                GrpcError::new(GrpcCode::Internal, "missing streaming blob writer")
            })?;
            append_write_chunk(blob_writer, &chunk)?;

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

    fn begin_write_session(
        &self,
        resource_name: &str,
    ) -> Result<(Digest, StreamingBlobWriter), GrpcError> {
        if resource_name.is_empty() {
            return Err(GrpcError::new(
                GrpcCode::InvalidArgument,
                "first WriteRequest must include resource_name",
            ));
        }
        let digest = parse_write_resource(resource_name)
            .map_err(|err| GrpcError::new(GrpcCode::InvalidArgument, err.to_string()))?;
        let blob_writer = self
            .store
            .begin_blob_write(&digest)
            .map_err(map_store_error)?;
        Ok((digest, blob_writer))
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

/// Validates `read_offset` against `size_bytes` and returns `(offset, remaining)`.
fn compute_read_window(
    size_bytes: u64,
    read_offset: i64,
    read_limit: i64,
) -> Result<(u64, u64), GrpcError> {
    let offset = u64::try_from(read_offset).unwrap_or(u64::MAX);
    if offset > size_bytes {
        return Err(GrpcError::new(
            GrpcCode::InvalidArgument,
            "read_offset exceeds blob size",
        ));
    }
    let available = size_bytes.saturating_sub(offset);
    let remaining = if read_limit > 0 {
        let limit = u64::try_from(read_limit).unwrap_or(available);
        limit.min(available)
    } else {
        available
    };
    Ok((offset, remaining))
}

/// Streams `remaining` bytes from `file` onto `stream`, optionally accumulating
/// a SHA-256 digest when reading the entire blob from byte 0.
async fn stream_blob_chunks(
    file: Option<&mut tokio::fs::File>,
    blob_path: Option<&Path>,
    mut remaining: u64,
    verify_full_hash: bool,
    stream: &mut h2::SendStream<Bytes>,
) -> Result<Option<Sha256>, (GrpcCode, String)> {
    let mut hasher = verify_full_hash.then(Sha256::new);
    let Some(file) = file else {
        return Ok(hasher);
    };

    let mut buf = vec![0u8; READ_CHUNK_BYTES];
    while remaining > 0 {
        let to_read = usize::try_from(remaining)
            .unwrap_or(READ_CHUNK_BYTES)
            .min(READ_CHUNK_BYTES);
        match file.read(&mut buf[..to_read]).await {
            Ok(0) => {
                if let Some(path) = blob_path {
                    let _ = tokio::fs::remove_file(path).await;
                }
                return Err((
                    GrpcCode::Internal,
                    "unexpected EOF while streaming blob".to_string(),
                ));
            }
            Ok(n) => {
                if let Some(h) = hasher.as_mut() {
                    h.update(&buf[..n]);
                }
                remaining = remaining.saturating_sub(n as u64);
                let msg = ReadResponse {
                    data: buf[..n].to_vec(),
                };
                if let Err(err) = send_stream_message(stream, &msg).await {
                    return Err((err.code, err.message));
                }
            }
            Err(err) => {
                return Err((GrpcCode::Internal, format!("reading blob: {err}")));
            }
        }
    }

    Ok(hasher)
}

/// Compares the full-blob SHA-256 digest observed during streaming against
/// `digest`, deleting the corrupted CAS entry on mismatch.
async fn verify_streamed_hash(
    hasher: Sha256,
    digest: &Digest,
    blob_path: Option<&Path>,
) -> Result<(), String> {
    let actual_hash = hex::encode(hasher.finalize());
    if actual_hash != digest.hash {
        if let Some(path) = blob_path {
            let _ = tokio::fs::remove_file(path).await;
        }
        return Err("corrupted CAS blob detected during streaming read".to_string());
    }
    Ok(())
}

/// Validates contiguous write offset and appends one `WriteRequest` chunk.
fn append_write_chunk(
    blob_writer: &mut StreamingBlobWriter,
    chunk: &WriteRequest,
) -> Result<(), GrpcError> {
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
        .map_err(map_store_error)
}
