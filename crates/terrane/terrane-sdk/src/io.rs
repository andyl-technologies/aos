//! Zero-copy streaming blob I/O ([`BlobChunk`] and [`BlobReader`]).
//!
//! All blob reads stream cryptographically verified chunks with bounded
//! `O(1 chunk)` memory. [`BlobReader`] implements [`tokio::io::AsyncRead`]
//! alongside [`BlobReader::next_chunk`] and a strictly size-capped
//! [`BlobReader::read_bytes`] helper — there is intentionally **no** unbounded
//! in-memory reader.

use std::fmt;
use std::ops::Deref;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::{Stream, StreamExt as _};
use tokio::io::{AsyncRead, ReadBuf};

use crate::error::{Error, ErrorKind, Result};

/// Opaque zero-copy byte chunk returned by streaming blob and object reads.
///
/// Cloning is O(1) reference-counted without copying payload bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct BlobChunk {
    inner: Bytes,
}

impl BlobChunk {
    /// Returns the chunk length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when this chunk contains zero bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Borrows the chunk payload as a byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.inner
    }

    /// Consumes the chunk and returns its bytes in an owned [`Vec<u8>`].
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.inner.to_vec()
    }

    pub(crate) const fn from_bytes(inner: Bytes) -> Self {
        Self { inner }
    }

    pub(crate) fn into_bytes(self) -> Bytes {
        self.inner
    }
}

impl Deref for BlobChunk {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl AsRef<[u8]> for BlobChunk {
    fn as_ref(&self) -> &[u8] {
        &self.inner
    }
}

impl fmt::Debug for BlobChunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobChunk")
            .field("len", &self.inner.len())
            .finish()
    }
}

pub(crate) type ChunkStream = Pin<Box<dyn Stream<Item = Result<BlobChunk>> + Send>>;

/// Streaming verified blob reader implementing [`tokio::io::AsyncRead`],
/// [`Unpin`], and [`Send`].
pub struct BlobReader {
    stream: ChunkStream,
    content_length: Option<u64>,
    current: Option<(Bytes, usize)>,
}

impl BlobReader {
    pub(crate) fn new(stream: ChunkStream, content_length: Option<u64>) -> Self {
        Self {
            stream,
            content_length,
            current: None,
        }
    }

    pub(crate) fn from_single_chunk(chunk: BlobChunk) -> Self {
        let len = chunk.len() as u64;
        let stream: ChunkStream = Box::pin(futures_util::stream::once(async move { Ok(chunk) }));
        Self::new(stream, Some(len))
    }

    /// Returns the verified total byte length of the stream, when known up front.
    #[must_use]
    pub const fn content_length(&self) -> Option<u64> {
        self.content_length
    }

    /// Pulls the next verified [`BlobChunk`] from the stream, returning
    /// `Ok(None)` cleanly at EOF.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if fetching, decompressing, or cryptographically
    /// verifying the next chunk fails.
    pub async fn next_chunk(&mut self) -> Result<Option<BlobChunk>> {
        if let Some((buf, offset)) = self.current.take()
            && offset < buf.len()
        {
            return Ok(Some(BlobChunk::from_bytes(buf.slice(offset..))));
        }

        loop {
            match self.stream.next().await {
                Some(Ok(chunk)) if chunk.is_empty() => continue,
                Some(Ok(chunk)) => return Ok(Some(chunk)),
                Some(Err(err)) => return Err(err),
                None => return Ok(None),
            }
        }
    }

    /// Reads the entire remaining stream into memory provided it does not
    /// exceed `max_bytes`.
    ///
    /// Fails immediately with [`ErrorKind::TooLarge`] before allocating if
    /// [`Self::content_length`] already exceeds `max_bytes`, or mid-stream as
    /// soon as cumulative received bytes exceed `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::TooLarge`] if the blob exceeds `max_bytes`, or any
    /// underlying transport or verification error.
    pub async fn read_bytes(mut self, max_bytes: usize) -> Result<Vec<u8>> {
        if let Some(len) = self.content_length
            && len > max_bytes as u64
        {
            return Err(Error::new(
                ErrorKind::TooLarge,
                format!("blob length {len} exceeds caller cap of {max_bytes} bytes"),
            )
            .with_operation("read_blob_bytes"));
        }

        let initial_cap = self
            .content_length
            .and_then(|len| usize::try_from(len).ok())
            .map_or(0, |len| len.min(max_bytes).min(64 * 1024));
        let mut out = Vec::with_capacity(initial_cap);

        while let Some(chunk) = self.next_chunk().await? {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(Error::new(
                    ErrorKind::TooLarge,
                    format!("blob stream exceeded caller cap of {max_bytes} bytes"),
                )
                .with_operation("read_blob_bytes"));
            }
            out.extend_from_slice(&chunk);
        }

        Ok(out)
    }
}

impl fmt::Debug for BlobReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobReader")
            .field("content_length", &self.content_length)
            .finish()
    }
}

impl AsyncRead for BlobReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if let Some((ref chunk, ref mut offset)) = self.current {
                let remaining = &chunk[*offset..];
                if !remaining.is_empty() {
                    let take = remaining.len().min(buf.remaining());
                    buf.put_slice(&remaining[..take]);
                    *offset += take;
                    if *offset >= chunk.len() {
                        self.current = None;
                    }
                    return Poll::Ready(Ok(()));
                }
                self.current = None;
            }

            match self.stream.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(err))) => {
                    let io_kind = match err.kind() {
                        ErrorKind::NotFound => std::io::ErrorKind::NotFound,
                        ErrorKind::Unauthorized => std::io::ErrorKind::PermissionDenied,
                        ErrorKind::Timeout => std::io::ErrorKind::TimedOut,
                        ErrorKind::InvalidInput => std::io::ErrorKind::InvalidInput,
                        _ => std::io::ErrorKind::Other,
                    };
                    return Poll::Ready(Err(std::io::Error::new(io_kind, err)));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.current = Some((chunk.into_bytes(), 0));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt as _;

    use super::*;

    #[tokio::test]
    async fn blob_reader_streams_via_async_read_and_enforces_max_bytes() {
        let chunks = vec![
            Ok(BlobChunk::from_bytes(Bytes::from_static(b"hello "))),
            Ok(BlobChunk::from_bytes(Bytes::from_static(b"terrane"))),
        ];
        let mut reader = BlobReader::new(Box::pin(futures_util::stream::iter(chunks)), Some(13));
        assert_eq!(reader.content_length(), Some(13));

        let mut buf = [0u8; 4];
        let Ok(n1) = reader.read(&mut buf).await else {
            panic!("read 1");
        };
        assert_eq!(&buf[..n1], b"hell");

        let mut rest = Vec::new();
        assert!(reader.read_to_end(&mut rest).await.is_ok());
        assert_eq!(rest, b"o terrane");

        // `read_bytes` fails immediately when content_length > max_bytes.
        let oversized =
            BlobReader::from_single_chunk(BlobChunk::from_bytes(Bytes::from_static(b"0123456789")));
        let err = oversized.read_bytes(5).await;
        assert!(matches!(err, Err(ref e) if e.kind() == ErrorKind::TooLarge));
    }
}
