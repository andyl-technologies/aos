//! Streaming RPC helpers for [`AosClient`]: NAR upload/download, pack upload,
//! and build event consumption.

use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use anyhow::{Context, Result, bail};
use connectrpc::client::{ClientTransport, HttpClient, ServerStream};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use aos_build_api::aos::build::v1::*;
use aos_build_api::aos::cache::v1::*;

use super::{AosClient, validate_filename, validate_store_hash};

/// Maximum payload buffered in memory by [`AosClient::download`].
///
/// Larger artifacts must stream directly to disk via [`AosClient::download_to_writer`].
const MAX_IN_MEMORY_DOWNLOAD_BYTES: usize = 256 * 1024 * 1024;

impl AosClient {
    /// Streams a single store path as a NAR export from an async reader.
    ///
    /// Reads in 1 MiB chunks with bounded channel backpressure so large NARs
    /// never need to be buffered completely in memory. Returns the resulting
    /// store path on the server.
    ///
    /// # Errors
    ///
    /// Returns an error if `store_hash` is not a canonical Nix store hash, if
    /// reading from `reader` fails, or if the streaming `CacheService.Upload`
    /// RPC fails.
    pub async fn upload_from_reader<R: AsyncRead + Unpin>(
        &self,
        store_hash: &str,
        mut reader: R,
    ) -> Result<String> {
        validate_store_hash(store_hash)?;

        // Leave room for protobuf metadata below the RPC message-size limit.
        const CHUNK_SIZE: usize = 1024 * 1024;

        let view = &self.view;
        let (sender, receiver) = tokio::sync::mpsc::channel(1);

        let produce = async move {
            let mut offset = 0_i64;
            let mut current = read_chunk(&mut reader, CHUNK_SIZE).await?;
            while !current.is_empty() {
                let next = read_chunk(&mut reader, CHUNK_SIZE).await?;
                let chunk_len =
                    i64::try_from(current.len()).context("upload chunk length overflows i64")?;
                let is_final = next.is_empty();
                let message = UploadChunk {
                    view: view.clone(),
                    store_hash: store_hash.into(),
                    data: current,
                    offset,
                    is_final,
                    ..Default::default()
                };
                if sender.send(message).await.is_err() {
                    break;
                }
                offset = offset
                    .checked_add(chunk_len)
                    .context("upload byte offset overflow")?;
                current = next;
            }
            Result::<()>::Ok(())
        };

        let stream = tokio_stream::wrappers::ReceiverStream::new(receiver);
        let (read_result, response) = tokio::join!(produce, self.cache.upload(stream));
        read_result?;
        let resp = response.map_err(|e| anyhow::anyhow!("upload failed: {e}"))?;

        Ok(resp.into_owned().store_path)
    }

    /// Upload a single store path as a NAR export via client streaming.
    ///
    /// Thin wrapper over [`Self::upload_from_reader`]. Returns the resulting
    /// store path on the server.
    ///
    /// # Errors
    ///
    /// Returns an error if `store_hash` is not a canonical Nix store hash,
    /// or if the streaming `CacheService.Upload` RPC fails.
    pub async fn upload(&self, store_hash: &str, nar_data: &[u8]) -> Result<String> {
        self.upload_from_reader(store_hash, nar_data).await
    }

    /// Streams a NAR file from the server directly into `writer`.
    ///
    /// `offset` specifies the byte offset to resume from (0 for a fresh
    /// download). Returns the number of bytes written.
    ///
    /// # Errors
    ///
    /// Returns an error if `filename` is empty or contains path-traversal or
    /// control characters, if `offset` is negative, if the
    /// `CacheService.Download` RPC or its response stream fails, or if
    /// writing to `writer` fails.
    pub async fn download_to_writer<W: AsyncWrite + Unpin>(
        &self,
        filename: &str,
        offset: i64,
        writer: &mut W,
    ) -> Result<u64> {
        validate_filename(filename)?;
        if offset < 0 {
            bail!("download offset must not be negative: {offset}");
        }

        let mut stream = self
            .cache
            .download(DownloadRequest {
                view: self.view.clone(),
                filename: filename.into(),
                offset,
                ..Default::default()
            })
            .await
            .map_err(|e| anyhow::anyhow!("download failed: {e}"))?;

        let mut written = 0_u64;
        while let Some(chunk) = stream
            .message()
            .await
            .map_err(|e| anyhow::anyhow!("download stream error: {e}"))?
        {
            let data: &[u8] = chunk.data();
            writer
                .write_all(data)
                .await
                .context("writing downloaded NAR chunk")?;
            let chunk_len =
                u64::try_from(data.len()).context("downloaded chunk length overflows u64")?;
            written = written
                .checked_add(chunk_len)
                .context("downloaded byte count overflow")?;
        }
        writer.flush().await.context("flushing downloaded NAR")?;

        Ok(written)
    }

    /// Download a NAR file via server streaming.
    ///
    /// `offset` specifies the byte offset to resume from (0 for a fresh
    /// download). Thin wrapper over [`Self::download_to_writer`] that buffers
    /// the full body in memory up to `MAX_IN_MEMORY_DOWNLOAD_BYTES` (256 MiB).
    ///
    /// # Errors
    ///
    /// Returns an error if `filename` is empty or contains path-traversal or
    /// control characters, if `offset` is negative, if the response exceeds
    /// the in-memory size limit, or if the `CacheService.Download` RPC or its
    /// response stream fails.
    pub async fn download(&self, filename: &str, offset: i64) -> Result<Vec<u8>> {
        let mut writer = BoundedVecWriter::new(MAX_IN_MEMORY_DOWNLOAD_BYTES);
        self.download_to_writer(filename, offset, &mut writer)
            .await?;
        Ok(writer.into_inner())
    }

    /// Upload a pack of multiple store paths via client streaming.
    ///
    /// Chunks are produced lazily via an iterator. The pack format
    /// (created by `aos_nar::pack`) bundles many small NARs into a
    /// single stream; the server unpacks it and returns the imported
    /// store paths.
    ///
    /// # Errors
    ///
    /// Returns an error if the streaming `CacheService.UploadPack` RPC
    /// fails.
    pub async fn upload_pack(&self, pack_data: &[u8]) -> Result<Vec<String>> {
        // Leave room for protobuf metadata below the RPC message-size limit.
        const CHUNK_SIZE: usize = 1024 * 1024;

        let view = &self.view;

        // The RPC stream owns its channel while the producer borrows the input.
        // Backpressure limits queued data without copying the entire payload.
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        let produce = async move {
            let mut chunks = pack_data.chunks(CHUNK_SIZE).peekable();
            while let Some(slice) = chunks.next() {
                let chunk = PackChunk {
                    view: view.clone(),
                    data: slice.to_vec(),
                    is_final: chunks.peek().is_none(),
                    ..Default::default()
                };
                if sender.send(chunk).await.is_err() {
                    break;
                }
            }
        };
        let stream = tokio_stream::wrappers::ReceiverStream::new(receiver);
        let (_, response) = tokio::join!(produce, self.cache.upload_pack(stream));
        let resp = response.map_err(|e| anyhow::anyhow!("upload_pack failed: {e}"))?;

        Ok(resp.into_owned().paths)
    }

    // Build operations

    /// Trigger a remote build and return a stream of build events.
    ///
    /// The callback receives each [`BuildEvent`] and returns `true` to
    /// continue or `false` to stop consuming the stream early (the
    /// method still returns `Ok`).
    ///
    /// # Errors
    ///
    /// Returns an error if the `BuildService.Build` RPC fails to start
    /// or if the event stream is interrupted mid-flight. A build that
    /// fails on the server is reported through an `"error"` event, not
    /// through this method's `Result`.
    pub async fn build(
        &self,
        drv_path: &str,
        on_event: impl FnMut(&BuildEvent) -> bool,
    ) -> Result<()> {
        let stream = self
            .build_svc
            .build(BuildRequest {
                view: self.view.clone(),
                derivation: drv_path.into(),
                ..Default::default()
            })
            .await
            .map_err(|e| anyhow::anyhow!("build RPC failed: {e}"))?;

        consume_build_events(stream, "build", on_event).await
    }

    /// Trigger a closure build (multiple derivations) and stream events.
    ///
    /// Semantics match [`AosClient::build`]: the callback returns `true`
    /// to keep consuming events, `false` to stop early.
    ///
    /// # Errors
    ///
    /// Returns an error if the `BuildService.BuildClosure` RPC fails to
    /// start or if the event stream is interrupted mid-flight.
    pub async fn build_closure(
        &self,
        drvs: &[String],
        on_event: impl FnMut(&BuildEvent) -> bool,
    ) -> Result<()> {
        let stream = self
            .build_svc
            .build_closure(ClosureRequest {
                view: self.view.clone(),
                derivations: drvs.to_vec(),
                ..Default::default()
            })
            .await
            .map_err(|e| anyhow::anyhow!("build_closure RPC failed: {e}"))?;

        consume_build_events(stream, "build_closure", on_event).await
    }
}

/// Consumes a server-streaming [`BuildEvent`] RPC response until EOF or until
/// `on_event` returns `false`.
async fn consume_build_events(
    mut stream: ServerStream<
        <HttpClient as ClientTransport>::ResponseBody,
        BuildEventView<'static>,
    >,
    rpc_name: &str,
    mut on_event: impl FnMut(&BuildEvent) -> bool,
) -> Result<()> {
    while let Some(event) = stream
        .message()
        .await
        .map_err(|e| anyhow::anyhow!("{rpc_name} stream error: {e}"))?
    {
        // `event` is an OwnedView<BuildEventView>; convert to owned for the callback.
        let owned: BuildEvent = event.to_owned_message();
        if !on_event(&owned) {
            break;
        }
    }

    Ok(())
}

/// `AsyncWrite` buffer that fails closed if total written bytes exceed `limit`.
pub(super) struct BoundedVecWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl BoundedVecWriter {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
        }
    }

    pub(super) fn into_inner(self) -> Vec<u8> {
        self.buf
    }
}

impl AsyncWrite for BoundedVecWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        let next_len = self.buf.len().checked_add(src.len());
        match next_len {
            Some(total) if total <= self.limit => {
                self.buf.extend_from_slice(src);
                Poll::Ready(Ok(src.len()))
            }
            _ => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "in-memory download exceeds limit of {} bytes; use download_to_writer for large payloads",
                    self.limit
                ),
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Reads up to `max_bytes` from `reader`, returning an empty vector only at EOF.
async fn read_chunk<R: AsyncRead + Unpin>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>> {
    let mut chunk = Vec::new();
    let mut buffer = [0_u8; 64 * 1024];
    while chunk.len() < max_bytes {
        let remaining = max_bytes - chunk.len();
        let to_read = remaining.min(buffer.len());
        let n = reader
            .read(&mut buffer[..to_read])
            .await
            .context("reading upload payload")?;
        if n == 0 {
            break;
        }
        chunk.extend_from_slice(&buffer[..n]);
    }
    Ok(chunk)
}
