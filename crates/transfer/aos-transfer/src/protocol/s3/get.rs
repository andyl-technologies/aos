//! S3 GetObject downloads (buffered and streaming) with ranged resume support.

use anyhow::{Context, Result};
use bytes::Bytes;
use tokio::io::AsyncReadExt;

use super::multipart::{s3_operation_error, s3_target};
use super::{S3Protocol, etag_header};
use crate::auth::Credential;
use crate::protocol::ByteStream;
use crate::types::{TransferOutput, TransferRequest, TransferResult};

/// Default upper bound for in-memory S3 `GetObject` downloads (256 MiB) when
/// [`TransferRequest::maximum_bytes`] is not explicitly specified.
pub(crate) const DEFAULT_MAX_MEMORY_BYTES: u64 = 256 * 1024 * 1024;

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
    R: tokio::io::AsyncRead + Unpin,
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

impl S3Protocol {
    /// Buffering GetObject: reads the body in 64KB chunks into the
    /// request's output (memory, file with optional ranged resume, or
    /// callback).
    pub(super) async fn do_get(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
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

        // Stream the body in chunks via the SDK's async reader.
        let mut body_reader = resp.body.into_async_read();

        match &request.output {
            TransferOutput::Memory => {
                let limit = request.maximum_bytes.unwrap_or(DEFAULT_MAX_MEMORY_BYTES);
                if let Some(len) = content_length
                    && len > limit
                {
                    anyhow::bail!(
                        "S3 response content-length {len} exceeds the {limit} byte limit"
                    );
                }
                let buf = read_memory_body_bounded(body_reader, limit).await?;
                let bytes_transferred = buf.len() as u64 + resume_offset;

                Ok(TransferResult {
                    status: 200,
                    headers,
                    bytes_transferred,
                    content_length,
                    body: Some(buf),
                    hash: None,
                    resumed,
                })
            }
            TransferOutput::File(path) => {
                use tokio::io::AsyncWriteExt;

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
                let mut chunk_buf = vec![0u8; 64 * 1024]; // 64KB chunks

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

                Ok(TransferResult {
                    status: 200,
                    headers,
                    bytes_transferred: bytes_written + resume_offset,
                    content_length,
                    body: None,
                    hash: None,
                    resumed,
                })
            }
            TransferOutput::Callback(cb) => {
                let mut bytes_transferred: u64 = 0;
                let mut chunk_buf = vec![0u8; 64 * 1024];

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

                Ok(TransferResult {
                    status: 200,
                    headers,
                    bytes_transferred: bytes_transferred + resume_offset,
                    content_length,
                    body: None,
                    hash: None,
                    resumed,
                })
            }
            TransferOutput::Sink(sink) => {
                let mut bytes_transferred = resume_offset;
                let mut chunk_buf = vec![0u8; 64 * 1024];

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

                Ok(TransferResult {
                    status: 200,
                    headers,
                    bytes_transferred,
                    content_length,
                    body: None,
                    hash: None,
                    resumed,
                })
            }
        }
    }

    /// Streaming GET -- returns metadata + byte stream.
    pub(super) async fn do_get_stream(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<(TransferResult, ByteStream)> {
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

        let result = TransferResult {
            status: 200,
            headers: etag_header(resp.e_tag()),
            bytes_transferred: resume_offset,
            content_length,
            body: None,
            hash: None,
            resumed,
        };

        // Convert SDK byte stream into our ByteStream.
        let body_stream = resp.body;
        let stream: ByteStream = Box::pin(futures_util::stream::unfold(
            body_stream.into_async_read(),
            |mut reader| async move {
                let mut buf = vec![0u8; 64 * 1024];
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
