//! Bounded `std::io` stream adapters and SHA-256 hashing writers.
//!
//! These primitives enforce hard byte caps on untrusted reads, writes, and
//! copies without performing filesystem, network, or process I/O, so they
//! compile cleanly for both native and WebAssembly targets.
//!
//! - [`LimitedWriter`] wraps any [`Write`] sink (or [`io::Sink`] via
//!   [`LimitedWriter::counting`]) and rejects writes that would exceed a
//!   configured byte limit without writing past the cap.
//! - [`Sha256Writer`] wraps any [`Write`] sink (or [`io::Sink`] via
//!   [`Sha256Writer::sink`]) and computes a [`Sha256Digest`] alongside an exact
//!   byte count as bytes are written.
//! - [`CountingReader`] wraps any [`Read`] source and tracks the exact number
//!   of bytes read.
//! - [`read_bounded`], [`read_bounded_draining`], [`copy_bounded`],
//!   [`hash_reader`], and [`hash_reader_bounded`] bound streaming reads,
//!   copies, and SHA-256 hashing without relying on untrusted size hints.

use std::fmt;
use std::io::{self, Read, Write};

use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::digest::Sha256Digest;

/// Stack buffer size used by bounded draining reads and bounded copies.
///
/// Kept at 16 KiB so stack frames remain small on WebAssembly targets as well
/// as native worker threads.
const STREAM_BUFFER_BYTES: usize = 16 * 1024;

/// Inner payload attached to [`io::Error`] when a [`LimitedWriter`] rejects a
/// write that would exceed its configured byte cap.
///
/// Callers receiving an [`io::Error`] (including through serialization layers
/// such as `serde_json::to_writer`) can inspect either
/// [`LimitedWriter::exceeded`] or
/// `error.get_ref().and_then(|e| e.downcast_ref::<LimitExceeded>())`.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("write exceeds the {limit}-byte limit")]
pub struct LimitExceeded {
    /// Maximum number of bytes permitted by the writer.
    pub limit: u64,
}

/// Reports why [`read_bounded`] failed.
#[derive(Debug, Error)]
pub enum BoundedReadError {
    /// The stream yielded more than `limit` bytes.
    #[error("input exceeds the {limit}-byte limit")]
    ExceedsLimit {
        /// Maximum permitted byte length.
        limit: usize,
    },
    /// Reading from the underlying stream failed.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Reports why [`copy_bounded`] or [`hash_reader_bounded`] failed.
#[derive(Debug, Error)]
pub enum BoundedCopyError {
    /// The source stream yielded more than `limit` bytes.
    #[error("stream copy exceeds the {limit}-byte limit")]
    ExceedsLimit {
        /// Maximum permitted byte count.
        limit: u64,
    },
    /// Reading from the source stream failed.
    #[error("reading bounded stream: {0}")]
    Read(io::Error),
    /// Writing to the destination stream failed.
    #[error("writing bounded stream: {0}")]
    Write(io::Error),
}

/// A [`Write`] adapter that enforces a hard byte limit before forwarding writes.
///
/// Any write whose length would push [`Self::bytes_written`] above
/// [`Self::limit`] is rejected with [`io::ErrorKind::FileTooLarge`] wrapping
/// [`LimitExceeded`], without forwarding any part of the overflowing buffer to
/// the inner writer.
#[derive(Debug)]
pub struct LimitedWriter<W = io::Sink> {
    inner: W,
    max_bytes: u64,
    bytes_written: u64,
    exceeded: bool,
}

impl<W> LimitedWriter<W> {
    /// Wraps `inner` and permits at most `max_bytes` total bytes to be written.
    #[must_use]
    pub const fn new(inner: W, max_bytes: u64) -> Self {
        Self {
            inner,
            max_bytes,
            bytes_written: 0,
            exceeded: false,
        }
    }

    /// Returns the number of bytes accepted and forwarded so far.
    #[must_use]
    pub const fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Returns the configured byte limit.
    #[must_use]
    pub const fn limit(&self) -> u64 {
        self.max_bytes
    }

    /// Returns the number of bytes that may still be written before hitting the
    /// configured limit.
    #[must_use]
    pub const fn remaining(&self) -> u64 {
        self.max_bytes.saturating_sub(self.bytes_written)
    }

    /// Reports whether any write was rejected for exceeding [`Self::limit`].
    #[must_use]
    pub const fn exceeded(&self) -> bool {
        self.exceeded
    }

    /// Returns a shared reference to the wrapped writer.
    #[must_use]
    pub const fn inner(&self) -> &W {
        &self.inner
    }

    /// Returns a mutable reference to the wrapped writer.
    pub fn inner_mut(&mut self) -> &mut W {
        &mut self.inner
    }

    /// Consumes the adapter and returns the wrapped writer.
    #[must_use]
    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl LimitedWriter<io::Sink> {
    /// Creates a byte-counting writer that discards accepted bytes and fails if
    /// more than `max_bytes` are written.
    #[must_use]
    pub fn counting(max_bytes: u64) -> Self {
        Self::new(io::sink(), max_bytes)
    }
}

impl<W: Write> Write for LimitedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        if self
            .bytes_written
            .checked_add(len)
            .is_none_or(|next| next > self.max_bytes)
        {
            self.exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                LimitExceeded {
                    limit: self.max_bytes,
                },
            ));
        }

        let written = self.inner.write(buf)?;
        self.bytes_written = self.bytes_written.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// A [`Write`] adapter that hashes every written byte with SHA-256 while
/// tracking the exact byte count.
///
/// Only the bytes actually accepted by the inner writer (the `usize` returned
/// by `inner.write`) are hashed and counted, so short writes never double-hash
/// or lose track of stream length.
pub struct Sha256Writer<W = io::Sink> {
    inner: W,
    hasher: Sha256,
    bytes_written: u64,
}

impl<W: fmt::Debug> fmt::Debug for Sha256Writer<W> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Sha256Writer")
            .field("inner", &self.inner)
            .field("bytes_written", &self.bytes_written)
            .finish_non_exhaustive()
    }
}

impl<W> Sha256Writer<W> {
    /// Wraps `inner` with a fresh SHA-256 hasher and zero byte count.
    #[must_use]
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes_written: 0,
        }
    }

    /// Returns the exact number of bytes written and hashed so far.
    #[must_use]
    pub const fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Returns a shared reference to the wrapped writer.
    #[must_use]
    pub const fn inner(&self) -> &W {
        &self.inner
    }

    /// Returns a mutable reference to the wrapped writer.
    pub fn inner_mut(&mut self) -> &mut W {
        &mut self.inner
    }

    /// Finalizes the SHA-256 hash and returns `(inner, digest, bytes_written)`.
    #[must_use]
    pub fn finalize(self) -> (W, Sha256Digest, u64) {
        let digest = Sha256Digest::from_bytes(self.hasher.finalize().into());
        (self.inner, digest, self.bytes_written)
    }

    /// Finalizes the SHA-256 hash, discards the inner writer, and returns the
    /// computed digest.
    #[must_use]
    pub fn finalize_digest(self) -> Sha256Digest {
        Sha256Digest::from_bytes(self.hasher.finalize().into())
    }
}

impl Sha256Writer<io::Sink> {
    /// Creates a hashing writer that discards accepted bytes after updating its
    /// SHA-256 state.
    #[must_use]
    pub fn sink() -> Self {
        Self::new(io::sink())
    }
}

impl<W: Write> Write for Sha256Writer<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.hasher.update(&buf[..written]);
        self.bytes_written = self
            .bytes_written
            .checked_add(written as u64)
            .ok_or_else(|| io::Error::other("hashed byte count overflow"))?;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// A [`Read`] adapter that tracks the exact number of bytes read from an inner
/// reader.
#[derive(Debug)]
pub struct CountingReader<R> {
    inner: R,
    bytes_read: u64,
}

impl<R> CountingReader<R> {
    /// Wraps `inner` with a zero byte counter.
    #[must_use]
    pub const fn new(inner: R) -> Self {
        Self {
            inner,
            bytes_read: 0,
        }
    }

    /// Returns the total number of bytes read so far.
    #[must_use]
    pub const fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Returns a shared reference to the wrapped reader.
    #[must_use]
    pub const fn inner(&self) -> &R {
        &self.inner
    }

    /// Returns a mutable reference to the wrapped reader.
    pub fn inner_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Consumes the adapter and returns the wrapped reader.
    #[must_use]
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buf)?;
        self.bytes_read = self
            .bytes_read
            .checked_add(count as u64)
            .ok_or_else(|| io::Error::other("read byte count overflow"))?;
        Ok(count)
    }
}

/// Reads at most `max_bytes` from `reader`, failing if any additional byte is
/// present.
///
/// Uses `reader.take(max_bytes + 1)` so an oversized stream is rejected without
/// buffering more than `max_bytes + 1` bytes.
///
/// # Errors
///
/// Returns [`BoundedReadError::ExceedsLimit`] when `reader` yields more than
/// `max_bytes`, or [`BoundedReadError::Io`] on underlying read errors.
pub fn read_bounded<R: Read>(reader: R, max_bytes: usize) -> Result<Vec<u8>, BoundedReadError> {
    let probe_limit = (max_bytes as u64).saturating_add(1);
    let mut output = Vec::new();
    reader.take(probe_limit).read_to_end(&mut output)?;
    if output.len() > max_bytes {
        return Err(BoundedReadError::ExceedsLimit { limit: max_bytes });
    }
    Ok(output)
}

/// Reads `reader` completely to EOF while retaining at most `max_bytes` in
/// memory.
///
/// Returns `(retained, truncated)`, where `truncated` is `true` if any bytes
/// beyond `max_bytes` were observed and discarded. Always draining to EOF
/// prevents subprocess stdout/stderr pipes from deadlocking on a full kernel
/// pipe buffer while keeping memory bounded.
///
/// # Errors
///
/// Returns any underlying [`io::Error`] reported by `reader`.
pub fn read_bounded_draining<R: Read>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<(Vec<u8>, bool)> {
    let mut retained = Vec::new();
    let mut buffer = [0_u8; STREAM_BUFFER_BYTES];
    let mut truncated = false;

    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let remaining = max_bytes.saturating_sub(retained.len());
        let accepted = remaining.min(count);
        retained.extend_from_slice(&buffer[..accepted]);
        truncated |= accepted < count;
    }

    Ok((retained, truncated))
}

/// Copies at most `max_bytes` from `reader` into `writer`, failing before any
/// byte beyond `max_bytes` is written.
///
/// Returns the exact number of bytes copied on success.
///
/// # Errors
///
/// Returns [`BoundedCopyError::ExceedsLimit`] when `reader` yields more than
/// `max_bytes`, [`BoundedCopyError::Read`] on source read failures, or
/// [`BoundedCopyError::Write`] on destination write failures.
pub fn copy_bounded<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    max_bytes: u64,
) -> Result<u64, BoundedCopyError> {
    let mut total = 0_u64;
    let mut buffer = [0_u8; STREAM_BUFFER_BYTES];

    loop {
        let count = reader.read(&mut buffer).map_err(BoundedCopyError::Read)?;
        if count == 0 {
            break;
        }
        let next = total
            .checked_add(count as u64)
            .ok_or(BoundedCopyError::ExceedsLimit { limit: max_bytes })?;
        if next > max_bytes {
            return Err(BoundedCopyError::ExceedsLimit { limit: max_bytes });
        }
        writer
            .write_all(&buffer[..count])
            .map_err(BoundedCopyError::Write)?;
        total = next;
    }

    Ok(total)
}

/// Streams all bytes from `reader` and returns `(digest, bytes_read)`.
///
/// # Errors
///
/// Returns any underlying [`io::Error`] reported while reading `reader` (or if
/// the total byte count overflows `u64`).
pub fn hash_reader<R: Read>(mut reader: R) -> io::Result<(Sha256Digest, u64)> {
    let mut writer = Sha256Writer::sink();
    io::copy(&mut reader, &mut writer)?;
    let (_, digest, bytes) = writer.finalize();
    Ok((digest, bytes))
}

/// Streams at most `max_bytes` from `reader`, returning `(digest, bytes_read)`
/// or failing before hashing past the configured limit.
///
/// # Errors
///
/// Returns [`BoundedCopyError::ExceedsLimit`] when `reader` yields more than
/// `max_bytes`, or [`BoundedCopyError::Read`] on underlying read errors.
pub fn hash_reader_bounded<R: Read>(
    mut reader: R,
    max_bytes: u64,
) -> Result<(Sha256Digest, u64), BoundedCopyError> {
    let mut writer = Sha256Writer::sink();
    let total = copy_bounded(&mut reader, &mut writer, max_bytes)?;
    let (_, digest, _) = writer.finalize();
    Ok((digest, total))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::io::Cursor;

    use super::*;

    struct ShortWriter {
        bytes: Vec<u8>,
        max_per_write: usize,
    }

    impl Write for ShortWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let take = buf.len().min(self.max_per_write);
            self.bytes.extend_from_slice(&buf[..take]);
            Ok(take)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn limited_writer_accepts_up_to_cap_and_rejects_overflow_without_partial_write() {
        let mut writer = LimitedWriter::new(Vec::new(), 5);
        assert_eq!(writer.limit(), 5);
        assert_eq!(writer.remaining(), 5);
        assert!(!writer.exceeded());

        writer.write_all(b"abc").unwrap();
        assert_eq!(writer.bytes_written(), 3);
        assert_eq!(writer.remaining(), 2);

        let err = writer.write(b"def").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::FileTooLarge);
        assert_eq!(
            err.get_ref()
                .and_then(|e| e.downcast_ref::<LimitExceeded>()),
            Some(&LimitExceeded { limit: 5 })
        );
        assert!(writer.exceeded());
        assert_eq!(writer.bytes_written(), 3);
        assert_eq!(writer.into_inner(), b"abc");
    }

    #[test]
    fn limited_writer_counting_tracks_bytes_and_flags_overflow() {
        let mut counter = LimitedWriter::counting(4);
        counter.write_all(b"1234").unwrap();
        assert_eq!(counter.bytes_written(), 4);
        assert!(!counter.exceeded());

        assert!(counter.write_all(b"5").is_err());
        assert!(counter.exceeded());
        assert_eq!(counter.bytes_written(), 4);
    }

    #[test]
    fn sha256_writer_hashes_only_accepted_bytes_across_short_writes() {
        let sink = ShortWriter {
            bytes: Vec::new(),
            max_per_write: 2,
        };
        let mut writer = Sha256Writer::new(sink);
        writer.write_all(b"hello world").unwrap();
        writer.flush().unwrap();

        let (inner, digest, total) = writer.finalize();
        assert_eq!(inner.bytes, b"hello world");
        assert_eq!(total, 11);
        assert_eq!(digest, Sha256Digest::of_bytes(b"hello world"));
    }

    #[test]
    fn sha256_writer_sink_and_limited_writer_compose() {
        let mut writer = LimitedWriter::new(Sha256Writer::sink(), 10);
        writer.write_all(b"0123456789").unwrap();
        assert!(writer.write_all(b"!").is_err());
        assert!(writer.exceeded());

        let (_, digest, count) = writer.into_inner().finalize();
        assert_eq!(count, 10);
        assert_eq!(digest, Sha256Digest::of_bytes(b"0123456789"));
    }

    #[test]
    fn counting_reader_tracks_exact_bytes_across_reads() {
        let mut reader = CountingReader::new(Cursor::new(b"abcdef".as_slice()));
        let mut first = [0_u8; 2];
        assert_eq!(reader.read(&mut first).unwrap(), 2);
        assert_eq!(reader.bytes_read(), 2);

        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, b"cdef");
        assert_eq!(reader.bytes_read(), 6);
    }

    #[test]
    fn read_bounded_enforces_exact_cap() {
        assert_eq!(read_bounded(Cursor::new(b"abc"), 3).unwrap(), b"abc");
        assert_eq!(read_bounded(Cursor::new(b""), 0).unwrap(), b"");

        let err = read_bounded(Cursor::new(b"abcd"), 3).unwrap_err();
        assert!(matches!(err, BoundedReadError::ExceedsLimit { limit: 3 }));
    }

    #[test]
    fn read_bounded_draining_retains_prefix_and_drains_remaining_stream() {
        let mut exact = Cursor::new(b"hello".as_slice());
        let (bytes, truncated) = read_bounded_draining(&mut exact, 5).unwrap();
        assert_eq!(bytes, b"hello");
        assert!(!truncated);
        assert_eq!(exact.position(), 5);

        let payload = vec![b'x'; 40_000];
        let mut oversized = Cursor::new(payload.as_slice());
        let (bytes, truncated) = read_bounded_draining(&mut oversized, 10).unwrap();
        assert_eq!(bytes, vec![b'x'; 10]);
        assert!(truncated);
        assert_eq!(oversized.position(), 40_000);
    }

    #[test]
    fn copy_bounded_copies_up_to_cap_and_rejects_overflow() {
        let mut source = Cursor::new(b"hello world".as_slice());
        let mut dest = Vec::new();
        let copied = copy_bounded(&mut source, &mut dest, 11).unwrap();
        assert_eq!(copied, 11);
        assert_eq!(dest, b"hello world");

        let mut oversized = Cursor::new(b"hello world!".as_slice());
        let mut partial = Vec::new();
        let err = copy_bounded(&mut oversized, &mut partial, 11).unwrap_err();
        assert!(matches!(err, BoundedCopyError::ExceedsLimit { limit: 11 }));
        assert!(partial.len() <= 11);
    }

    #[test]
    fn hash_reader_and_hash_reader_bounded_compute_exact_digest_and_enforce_limit() {
        let payload = b"streaming digest payload";
        let (digest, count) = hash_reader(Cursor::new(payload.as_slice())).unwrap();
        assert_eq!(count, payload.len() as u64);
        assert_eq!(digest, Sha256Digest::of_bytes(payload));

        let (bounded_digest, bounded_count) =
            hash_reader_bounded(Cursor::new(payload.as_slice()), payload.len() as u64).unwrap();
        assert_eq!(bounded_count, payload.len() as u64);
        assert_eq!(bounded_digest, digest);

        let err = hash_reader_bounded(Cursor::new(payload.as_slice()), (payload.len() - 1) as u64)
            .unwrap_err();
        assert!(matches!(
            err,
            BoundedCopyError::ExceedsLimit { limit } if limit == (payload.len() - 1) as u64
        ));
    }
}
