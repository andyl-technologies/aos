//! S3 GetObject downloads (buffered and streaming) with ranged resume support.

use anyhow::{Context, Result};
use bytes::Bytes;
use tokio::io::AsyncReadExt;

use super::multipart::{s3_operation_error, s3_target};
use super::{S3Protocol, etag_header};
use crate::auth::Credential;
use crate::protocol::ByteStream;
use crate::types::{TransferOutput, TransferRequest, TransferResult};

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
                let mut buf = Vec::new();
                body_reader
                    .read_to_end(&mut buf)
                    .await
                    .context("reading S3 object body")?;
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
