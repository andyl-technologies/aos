//! S3 GetObject downloads (buffered and streaming) with ranged resume support.

use std::path::Path;

use anyhow::{Context, Result};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use super::multipart::{s3_operation_error, s3_target};
use super::{S3Protocol, etag_header};
use crate::auth::Credential;
use crate::protocol::ByteStream;
use crate::types::{TransferOutput, TransferRequest, TransferResult, TransferSink};

/// Default upper bound for in-memory S3 `GetObject` downloads (256 MiB) when
/// [`TransferRequest::maximum_bytes`] is not explicitly specified.
pub(crate) const DEFAULT_MAX_MEMORY_BYTES: u64 = 256 * 1024 * 1024;

/// Chunk size used when streaming S3 `GetObject` bodies.
const S3_GET_CHUNK_BYTES: usize = 64 * 1024;

/// Response metadata and body stream opened by an S3 `GetObject` call.
struct OpenedS3Get {
    body: aws_sdk_s3::primitives::ByteStream,
    content_length: Option<u64>,
    headers: Vec<(String, String)>,
    resume_offset: u64,
    resumed: bool,
}

/// Reads an async body into memory while enforcing a hard byte ceiling.
///
/// Reads at most `max_bytes + 1` bytes so oversized responses fail closed
/// without unbounded allocation even when `Content-Length` is absent or wrong.
///
/// # Errors
///
/// Returns an error if reading from `reader` fails or if the stream yields
/// more than `max_bytes` bytes.
async fn read_memory_body_bounded<R>(reader: R, max_bytes: u64) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .await
        .context("reading S3 object body")?;
    if buf.len() as u64 > max_bytes {
        anyhow::bail!("S3 response exceeds the {max_bytes} byte limit");
    }
    Ok(buf)
}

/// Reads an S3 body into memory while validating both `Content-Length` and the
/// actual streamed byte count against `limit`.
async fn read_body_to_memory<R>(
    body_reader: R,
    content_length: Option<u64>,
    maximum_bytes: Option<u64>,
) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let limit = maximum_bytes.unwrap_or(DEFAULT_MAX_MEMORY_BYTES);
    if let Some(len) = content_length
        && len > limit
    {
        anyhow::bail!("S3 response content-length {len} exceeds the {limit} byte limit");
    }
    read_memory_body_bounded(body_reader, limit).await
}

/// Streams an S3 body in 64 KiB chunks to a local file, appending when resuming.
async fn write_body_to_file<R>(mut body_reader: R, path: &Path, resumed: bool) -> Result<u64>
where
    R: AsyncRead + Unpin,
{
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }

    let mut file = if resumed {
        tokio::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .await?
    } else {
        tokio::fs::File::create(path).await?
    };

    let mut bytes_written: u64 = 0;
    let mut chunk_buf = vec![0u8; S3_GET_CHUNK_BYTES];

    loop {
        let n = body_reader
            .read(&mut chunk_buf)
            .await
            .context("reading S3 object chunk")?;
        if n == 0 {
            break;
        }
        file.write_all(&chunk_buf[..n]).await?;
        bytes_written += n as u64;
    }

    file.flush().await?;
    Ok(bytes_written)
}

/// Streams an S3 body in 64 KiB chunks into a caller-provided callback.
async fn write_body_to_callback<R, F>(mut body_reader: R, cb: &F) -> Result<u64>
where
    R: AsyncRead + Unpin,
    F: Fn(&[u8]) -> Result<()> + ?Sized,
{
    let mut bytes_transferred: u64 = 0;
    let mut chunk_buf = vec![0u8; S3_GET_CHUNK_BYTES];

    loop {
        let n = body_reader
            .read(&mut chunk_buf)
            .await
            .context("reading S3 object chunk")?;
        if n == 0 {
            break;
        }
        cb(&chunk_buf[..n])?;
        bytes_transferred += n as u64;
    }

    Ok(bytes_transferred)
}

/// Streams an S3 body in 64 KiB chunks into a [`TransferSink`].
async fn write_body_to_sink<R>(
    mut body_reader: R,
    sink: &dyn TransferSink,
    resume_offset: u64,
) -> Result<u64>
where
    R: AsyncRead + Unpin,
{
    let mut bytes_transferred = resume_offset;
    let mut chunk_buf = vec![0u8; S3_GET_CHUNK_BYTES];

    loop {
        let n = body_reader
            .read(&mut chunk_buf)
            .await
            .context("reading S3 object chunk")?;
        if n == 0 {
            break;
        }
        sink.write(&chunk_buf[..n])?;
        bytes_transferred = bytes_transferred
            .checked_add(n as u64)
            .context("S3 sink byte count overflow")?;
    }
    sink.flush()?;

    Ok(bytes_transferred)
}

impl S3Protocol {
    /// Opens an S3 `GetObject` request with optional ranged resume headers.
    async fn open_get_object(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<OpenedS3Get> {
        let (client, _, _) = self.build_client(auth).await?;
        let (bucket, key) = Self::parse_url(&request.url)?;
        let target = s3_target(auth);

        let mut get_builder = client.get_object().bucket(&bucket).key(&key);
        let mut resumed = false;
        let mut resume_offset: u64 = 0;

        if request.resume {
            let existing_size = Self::resume_offset(&request.output).await?;
            if existing_size > 0 {
                get_builder = get_builder.range(format!("bytes={existing_size}-"));
                resume_offset = existing_size;
                resumed = true;
            }
        }

        let resp = get_builder
            .send()
            .await
            .map_err(|e| s3_operation_error("GetObject", &format!("{bucket}/{key}"), &target, e))?;

        let content_length = resp.content_length().map(|l| l as u64);
        let headers = etag_header(resp.e_tag());

        Ok(OpenedS3Get {
            body: resp.body,
            content_length,
            headers,
            resume_offset,
            resumed,
        })
    }

    /// Buffering GetObject: reads the body in 64 KiB chunks into the
    /// request's output (memory, file with optional ranged resume, callback, or
    /// sink).
    pub(super) async fn do_get(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        let opened = self.open_get_object(request, auth).await?;
        let body_reader = opened.body.into_async_read();

        let (bytes_transferred, body) = match &request.output {
            TransferOutput::Memory => {
                let buf =
                    read_body_to_memory(body_reader, opened.content_length, request.maximum_bytes)
                        .await?;
                (buf.len() as u64 + opened.resume_offset, Some(buf))
            }
            TransferOutput::File(path) => {
                let written = write_body_to_file(body_reader, path, opened.resumed).await?;
                (written + opened.resume_offset, None)
            }
            TransferOutput::Callback(cb) => {
                let written = write_body_to_callback(body_reader, cb.as_ref()).await?;
                (written + opened.resume_offset, None)
            }
            TransferOutput::Sink(sink) => {
                let total =
                    write_body_to_sink(body_reader, sink.as_ref(), opened.resume_offset).await?;
                (total, None)
            }
        };

        Ok(TransferResult {
            status: 200,
            headers: opened.headers,
            bytes_transferred,
            content_length: opened.content_length,
            body,
            hash: None,
            resumed: opened.resumed,
        })
    }

    /// Streaming GET -- returns metadata + byte stream.
    pub(super) async fn do_get_stream(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<(TransferResult, ByteStream)> {
        let opened = self.open_get_object(request, auth).await?;

        let result = TransferResult {
            status: 200,
            headers: opened.headers,
            bytes_transferred: opened.resume_offset,
            content_length: opened.content_length,
            body: None,
            hash: None,
            resumed: opened.resumed,
        };

        // Convert SDK byte stream into our ByteStream.
        let stream: ByteStream = Box::pin(futures_util::stream::unfold(
            opened.body.into_async_read(),
            |mut reader| async move {
                let mut buf = vec![0u8; S3_GET_CHUNK_BYTES];
                match reader.read(&mut buf).await {
                    Ok(0) => None,
                    Ok(n) => {
                        buf.truncate(n);
                        Some((Ok(Bytes::from(buf)), reader))
                    }
                    Err(e) => Some((Err(anyhow::anyhow!("reading S3 object chunk: {e}")), reader)),
                }
            },
        ));

        Ok((result, stream))
    }

    /// Returns the committed range offset for an S3 file or replayable sink.
    async fn resume_offset(output: &TransferOutput) -> Result<u64> {
        match output {
            TransferOutput::File(path) => match tokio::fs::metadata(path).await {
                Ok(metadata) => Ok(metadata.len()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
                Err(error) => Err(error.into()),
            },
            TransferOutput::Sink(sink) => sink.position(),
            TransferOutput::Memory | TransferOutput::Callback(_) => Ok(0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn read_memory_body_bounded_accepts_bodies_within_limit() -> Result<()> {
        let exact = read_memory_body_bounded(std::io::Cursor::new(b"12345"), 5).await?;
        assert_eq!(exact, b"12345");

        let smaller = read_memory_body_bounded(std::io::Cursor::new(b"123"), 5).await?;
        assert_eq!(smaller, b"123");

        let empty = read_memory_body_bounded(std::io::Cursor::new(b""), 0).await?;
        assert!(empty.is_empty());

        Ok(())
    }

    #[tokio::test]
    async fn read_memory_body_bounded_rejects_oversized_body_without_unbounded_read() -> Result<()>
    {
        let payload = vec![b'x'; 1024];
        let mut cursor = std::io::Cursor::new(payload);
        let err = match read_memory_body_bounded(&mut cursor, 16).await {
            Ok(_) => anyhow::bail!("expected oversized S3 memory read to fail"),
            Err(err) => err,
        };

        assert!(
            err.to_string().contains("exceeds the 16 byte limit"),
            "unexpected error: {err:#}"
        );
        // Verify the reader stopped at limit + 1 bytes instead of draining the stream.
        assert_eq!(cursor.position(), 17);
        Ok(())
    }
}
