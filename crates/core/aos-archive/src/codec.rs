//! Bounded streaming decompression codecs and hashing helpers.
//!
//! Every decompression entry point enforces an explicit [`DecodeLimits`] output
//! cap before writing or buffering past the ceiling, preventing decompression
//! bombs from exhausting host memory or disk space. When `xz` is enabled,
//! decoding always configures liblzma's streaming memory limit (defaulting to
//! [`DEFAULT_XZ_DECODER_MEMORY_BYTES`]) alongside `CONCATENATED` so
//! multi-stream `.xz` archives decode cleanly while dictionary memory bombs
//! fail closed.

use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};

use aos_core::Sha256Digest;
use aos_core::io::Sha256Writer;
use thiserror::Error;

/// Default maximum dictionary/state memory permitted for XZ decoding (256 MiB).
pub const DEFAULT_XZ_DECODER_MEMORY_BYTES: u64 = 256 * 1024 * 1024;

/// Stack buffer size used for streaming decompression copies.
///
/// Kept at 16 KiB so stack frames remain modest on WebAssembly targets as well
/// as native worker threads.
const STREAM_BUFFER_BYTES: usize = 16 * 1024;

/// Supported archive and transport compression codecs.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Codec {
    /// Raw uncompressed byte stream.
    None,
    /// Zstandard stream (requires the `zstd` feature).
    Zstd,
    /// Single-member gzip stream (requires the `flate2` feature).
    Gzip,
    /// Concatenated multi-member gzip stream (requires the `flate2` feature).
    MultiGzip,
    /// Zlib stream (requires the `flate2` feature).
    Zlib,
    /// XZ / LZMA2 stream with concatenated-stream support (requires the `xz` feature).
    Xz,
}

impl Codec {
    /// Parses a narinfo `Compression` header value (`"none"`, `""`, `"zstd"`,
    /// or `"xz"`).
    ///
    /// # Errors
    ///
    /// Returns [`ArchiveError::UnsupportedCodec`] when `s` is not one of the
    /// recognized NAR compression spellings.
    pub fn from_nar_compression(s: &str) -> Result<Self, ArchiveError> {
        match s {
            "none" | "" => Ok(Self::None),
            "zstd" => Ok(Self::Zstd),
            "xz" => Ok(Self::Xz),
            other => Err(ArchiveError::UnsupportedCodec {
                codec: other.to_owned(),
            }),
        }
    }

    /// Returns the canonical lowercase name of this codec.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Zstd => "zstd",
            Self::Gzip => "gzip",
            Self::MultiGzip => "multi-gzip",
            Self::Zlib => "zlib",
            Self::Xz => "xz",
        }
    }
}

impl fmt::Display for Codec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// Resource and framing limits applied while decoding a compressed stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodeLimits {
    /// Hard upper bound on decompressed output bytes.
    pub max_output_bytes: u64,
    /// Optional upper bound on decoder dictionary/state memory in bytes.
    ///
    /// Applied to XZ decoders (which default to
    /// [`DEFAULT_XZ_DECODER_MEMORY_BYTES`] when `None`).
    pub max_decoder_memory_bytes: Option<u64>,
    /// When `true`, rejects any unread input bytes remaining after the
    /// compressed stream reaches its logical end.
    pub reject_trailing_bytes: bool,
}

impl DecodeLimits {
    /// Creates decode limits enforcing `max_output_bytes`, default decoder
    /// memory bounds, and permissive trailing-byte handling.
    #[must_use]
    pub const fn new(max_output_bytes: u64) -> Self {
        Self {
            max_output_bytes,
            max_decoder_memory_bytes: None,
            reject_trailing_bytes: false,
        }
    }

    /// Sets an explicit upper bound on decoder memory usage in bytes.
    #[must_use]
    pub const fn with_max_memory(mut self, bytes: u64) -> Self {
        self.max_decoder_memory_bytes = Some(bytes);
        self
    }

    /// Controls whether trailing bytes after the compressed stream are rejected
    /// with [`ArchiveError::TrailingData`].
    #[must_use]
    pub const fn reject_trailing(mut self, reject: bool) -> Self {
        self.reject_trailing_bytes = reject;
        self
    }
}

/// Errors produced by bounded decompression and tar archive operations.
#[derive(Debug, Error)]
pub enum ArchiveError {
    /// Decompressed output or archive payload exceeded the configured byte cap.
    #[error("output exceeds the {limit}-byte limit")]
    ExceedsOutputLimit {
        /// Maximum permitted byte count.
        limit: u64,
    },
    /// Compressed input contained unread bytes after the logical end of stream.
    #[error("compressed stream contains trailing data")]
    TrailingData,
    /// Requested codec is unknown or disabled at compile time.
    #[error("unsupported archive codec '{codec}'")]
    UnsupportedCodec {
        /// Name of the unsupported codec.
        codec: String,
    },
    /// An archive entry path failed relative-path safety validation.
    #[error("invalid archive path '{path}': {reason}")]
    InvalidPath {
        /// Offending archive entry path.
        path: String,
        /// Explanation of why the path was rejected.
        reason: &'static str,
    },
    /// An archive contained two entries targeting the same normalized path.
    #[error("duplicate archive entry path '{path}'")]
    DuplicateEntry {
        /// Duplicated relative path.
        path: String,
    },
    /// An archive contained an entry type disallowed by extraction policy.
    #[error("disallowed archive entry type '{kind}' at '{path}'")]
    DisallowedEntryType {
        /// Offending archive entry path.
        path: String,
        /// Human-readable description of the rejected entry kind.
        kind: String,
    },
    /// An archive exceeded its configured entry-count limit.
    #[error("archive exceeds the {limit}-entry limit")]
    TooManyEntries {
        /// Maximum permitted entry count.
        limit: usize,
    },
    /// Underlying I/O or codec failure.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Inner concrete decoder stream wrapped by [`BoundedDecoder`].
enum DecoderStream<R: Read> {
    None(BufReader<R>),
    #[cfg(feature = "flate2")]
    Gzip(flate2::bufread::GzDecoder<BufReader<R>>),
    #[cfg(feature = "flate2")]
    MultiGzip(flate2::bufread::MultiGzDecoder<BufReader<R>>),
    #[cfg(feature = "flate2")]
    Zlib(flate2::bufread::ZlibDecoder<BufReader<R>>),
    #[cfg(feature = "zstd")]
    Zstd(zstd::stream::read::Decoder<'static, BufReader<R>>),
    #[cfg(feature = "xz")]
    Xz(xz2::bufread::XzDecoder<BufReader<R>>),
}

impl<R: Read> DecoderStream<R> {
    fn open(reader: R, codec: Codec, limits: DecodeLimits) -> Result<Self, ArchiveError> {
        let buffered = BufReader::new(reader);
        match codec {
            Codec::None => Ok(Self::None(buffered)),
            Codec::Gzip => {
                #[cfg(feature = "flate2")]
                {
                    Ok(Self::Gzip(flate2::bufread::GzDecoder::new(buffered)))
                }
                #[cfg(not(feature = "flate2"))]
                {
                    let _ = (buffered, limits);
                    Err(ArchiveError::UnsupportedCodec {
                        codec: codec.name().to_owned(),
                    })
                }
            }
            Codec::MultiGzip => {
                #[cfg(feature = "flate2")]
                {
                    Ok(Self::MultiGzip(flate2::bufread::MultiGzDecoder::new(
                        buffered,
                    )))
                }
                #[cfg(not(feature = "flate2"))]
                {
                    let _ = (buffered, limits);
                    Err(ArchiveError::UnsupportedCodec {
                        codec: codec.name().to_owned(),
                    })
                }
            }
            Codec::Zlib => {
                #[cfg(feature = "flate2")]
                {
                    Ok(Self::Zlib(flate2::bufread::ZlibDecoder::new(buffered)))
                }
                #[cfg(not(feature = "flate2"))]
                {
                    let _ = (buffered, limits);
                    Err(ArchiveError::UnsupportedCodec {
                        codec: codec.name().to_owned(),
                    })
                }
            }
            Codec::Zstd => {
                #[cfg(feature = "zstd")]
                {
                    let _ = limits;
                    let decoder = zstd::stream::read::Decoder::with_buffer(buffered)?;
                    Ok(Self::Zstd(decoder))
                }
                #[cfg(not(feature = "zstd"))]
                {
                    let _ = (buffered, limits);
                    Err(ArchiveError::UnsupportedCodec {
                        codec: codec.name().to_owned(),
                    })
                }
            }
            Codec::Xz => {
                #[cfg(feature = "xz")]
                {
                    let memlimit = limits
                        .max_decoder_memory_bytes
                        .unwrap_or(DEFAULT_XZ_DECODER_MEMORY_BYTES);
                    let stream = xz2::stream::Stream::new_auto_decoder(
                        memlimit,
                        xz2::stream::TELL_NO_CHECK | xz2::stream::CONCATENATED,
                    )
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
                    Ok(Self::Xz(xz2::bufread::XzDecoder::new_stream(
                        buffered, stream,
                    )))
                }
                #[cfg(not(feature = "xz"))]
                {
                    let _ = (buffered, limits);
                    Err(ArchiveError::UnsupportedCodec {
                        codec: codec.name().to_owned(),
                    })
                }
            }
        }
    }

    fn read_chunk(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::None(reader) => reader.read(buf),
            #[cfg(feature = "flate2")]
            Self::Gzip(decoder) => decoder.read(buf),
            #[cfg(feature = "flate2")]
            Self::MultiGzip(decoder) => decoder.read(buf),
            #[cfg(feature = "flate2")]
            Self::Zlib(decoder) => decoder.read(buf),
            #[cfg(feature = "zstd")]
            Self::Zstd(decoder) => decoder.read(buf),
            #[cfg(feature = "xz")]
            Self::Xz(decoder) => decoder.read(buf),
        }
    }

    fn has_trailing_bytes(&mut self) -> io::Result<bool> {
        let inner = match self {
            Self::None(reader) => reader,
            #[cfg(feature = "flate2")]
            Self::Gzip(decoder) => decoder.get_mut(),
            #[cfg(feature = "flate2")]
            Self::MultiGzip(decoder) => decoder.get_mut(),
            #[cfg(feature = "flate2")]
            Self::Zlib(decoder) => decoder.get_mut(),
            #[cfg(feature = "zstd")]
            Self::Zstd(decoder) => decoder.get_mut(),
            #[cfg(feature = "xz")]
            Self::Xz(decoder) => decoder.get_mut(),
        };
        Ok(!inner.fill_buf()?.is_empty())
    }
}

/// A streaming [`Read`] adapter enforcing [`DecodeLimits`] over a codec decoder.
///
/// If the decoded stream yields more than `limits.max_output_bytes`, [`Read::read`]
/// fails with an [`io::Error`] of kind [`io::ErrorKind::FileTooLarge`] wrapping
/// [`ArchiveError::ExceedsOutputLimit`]. When `limits.reject_trailing_bytes` is
/// enabled and unread input bytes remain after logical EOF, [`Read::read`] fails
/// with [`io::ErrorKind::InvalidData`] wrapping [`ArchiveError::TrailingData`].
pub struct BoundedDecoder<R: Read> {
    inner: DecoderStream<R>,
    limits: DecodeLimits,
    bytes_read: u64,
    eof_checked: bool,
}

impl<R: Read> BoundedDecoder<R> {
    /// Returns the exact number of decompressed bytes read so far.
    #[must_use]
    pub const fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Returns the configured [`DecodeLimits`].
    #[must_use]
    pub const fn limits(&self) -> DecodeLimits {
        self.limits
    }

    fn verify_eof(&mut self) -> io::Result<()> {
        if !self.eof_checked && self.limits.reject_trailing_bytes {
            if self.inner.has_trailing_bytes()? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    ArchiveError::TrailingData,
                ));
            }
            self.eof_checked = true;
        }
        Ok(())
    }
}

impl<R: Read> Read for BoundedDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        let remaining = self.limits.max_output_bytes.saturating_sub(self.bytes_read);
        if remaining == 0 {
            let mut probe = [0_u8; 1];
            let count = self.inner.read_chunk(&mut probe)?;
            if count > 0 {
                return Err(io::Error::new(
                    io::ErrorKind::FileTooLarge,
                    ArchiveError::ExceedsOutputLimit {
                        limit: self.limits.max_output_bytes,
                    },
                ));
            }
            self.verify_eof()?;
            return Ok(0);
        }

        let max_read = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let count = self.inner.read_chunk(&mut buf[..max_read])?;
        if count == 0 {
            self.verify_eof()?;
            return Ok(0);
        }

        self.bytes_read = self.bytes_read.saturating_add(count as u64);
        Ok(count)
    }
}

/// Opens a streaming [`BoundedDecoder`] for `codec` under `limits`.
///
/// # Errors
///
/// Returns [`ArchiveError::UnsupportedCodec`] if `codec` is not enabled by
/// Cargo features, or [`ArchiveError::Io`] if decoder initialization fails.
pub fn open_decoder<R: Read>(
    reader: R,
    codec: Codec,
    limits: DecodeLimits,
) -> Result<BoundedDecoder<R>, ArchiveError> {
    let inner = DecoderStream::open(reader, codec, limits)?;
    Ok(BoundedDecoder {
        inner,
        limits,
        bytes_read: 0,
        eof_checked: false,
    })
}

/// Streams decompressed bytes from `reader` into `writer` under `limits`.
///
/// Writes at most `limits.max_output_bytes` bytes to `writer`. If the decoded
/// stream produces even a single byte beyond `limits.max_output_bytes`, this
/// function fails with [`ArchiveError::ExceedsOutputLimit`] without writing
/// past the limit.
///
/// Returns the exact number of decompressed bytes written.
///
/// # Errors
///
/// Returns [`ArchiveError::UnsupportedCodec`] when `codec` is disabled at
/// compile time, [`ArchiveError::ExceedsOutputLimit`] when output exceeds
/// `limits.max_output_bytes`, [`ArchiveError::TrailingData`] when
/// `limits.reject_trailing_bytes` is enabled and unread input bytes remain, or
/// [`ArchiveError::Io`] on underlying read, decode, or write failures.
pub fn decompress_to_writer<R: Read, W: Write>(
    reader: R,
    writer: &mut W,
    codec: Codec,
    limits: DecodeLimits,
) -> Result<u64, ArchiveError> {
    let mut stream = DecoderStream::open(reader, codec, limits)?;
    let total = copy_bounded_stream(
        &mut |buf| stream.read_chunk(buf),
        writer,
        limits.max_output_bytes,
    )?;

    if limits.reject_trailing_bytes && stream.has_trailing_bytes()? {
        return Err(ArchiveError::TrailingData);
    }

    Ok(total)
}

/// Decompresses `reader` into a [`Vec<u8>`] under `limits`.
///
/// # Errors
///
/// Returns [`ArchiveError::UnsupportedCodec`] when `codec` is disabled at
/// compile time, [`ArchiveError::ExceedsOutputLimit`] when output exceeds
/// `limits.max_output_bytes`, [`ArchiveError::TrailingData`] when
/// `limits.reject_trailing_bytes` is enabled and unread input bytes remain, or
/// [`ArchiveError::Io`] on underlying read or decode failures.
pub fn decompress_to_vec<R: Read>(
    reader: R,
    codec: Codec,
    limits: DecodeLimits,
) -> Result<Vec<u8>, ArchiveError> {
    let mut output = Vec::new();
    decompress_to_writer(reader, &mut output, codec, limits)?;
    Ok(output)
}

/// Decompresses `reader` with `codec` under `limits` while computing its
/// SHA-256 digest and exact decompressed byte count without buffering the
/// payload in memory.
///
/// # Errors
///
/// Returns [`ArchiveError::UnsupportedCodec`] when `codec` is disabled at
/// compile time, [`ArchiveError::ExceedsOutputLimit`] when output exceeds
/// `limits.max_output_bytes`, [`ArchiveError::TrailingData`] when
/// `limits.reject_trailing_bytes` is enabled and unread input bytes remain, or
/// [`ArchiveError::Io`] on underlying read or decode failures.
pub fn hash_decompressed<R: Read>(
    reader: R,
    codec: Codec,
    limits: DecodeLimits,
) -> Result<(Sha256Digest, u64), ArchiveError> {
    let mut hasher = Sha256Writer::sink();
    let written = decompress_to_writer(reader, &mut hasher, codec, limits)?;
    let (_, digest, hashed) = hasher.finalize();
    debug_assert_eq!(written, hashed);
    Ok((digest, written))
}

/// Streams zstd-decompressed bytes from `reader` into `writer` with an optional
/// pre-trained dictionary under `limits`.
///
/// When `dict` is `None`, behaves identically to
/// [`decompress_to_writer`] with [`Codec::Zstd`].
///
/// # Errors
///
/// Returns [`ArchiveError::ExceedsOutputLimit`] when output exceeds
/// `limits.max_output_bytes`, [`ArchiveError::TrailingData`] when
/// `limits.reject_trailing_bytes` is enabled and unread input bytes remain, or
/// [`ArchiveError::Io`] on underlying read, decode, or write failures.
#[cfg(feature = "zstd")]
pub fn decompress_zstd_with_dictionary<R: Read, W: Write>(
    reader: R,
    dict: Option<&[u8]>,
    writer: &mut W,
    limits: DecodeLimits,
) -> Result<u64, ArchiveError> {
    let buffered = BufReader::new(reader);
    match dict {
        Some(dictionary) => {
            let mut decoder = zstd::stream::read::Decoder::with_dictionary(buffered, dictionary)?;
            let total = copy_bounded_stream(
                &mut |buf| decoder.read(buf),
                writer,
                limits.max_output_bytes,
            )?;
            if limits.reject_trailing_bytes && !decoder.get_mut().fill_buf()?.is_empty() {
                return Err(ArchiveError::TrailingData);
            }
            Ok(total)
        }
        None => decompress_to_writer(buffered, writer, Codec::Zstd, limits),
    }
}

/// Copies at most `limit` bytes from `read_chunk` into `writer`, probing one
/// additional byte at `limit` so exact-size streams reach true EOF (verifying
/// codec trailers/checksums) while any overflow is caught without writing past
/// `limit`.
fn copy_bounded_stream<F, W>(
    read_chunk: &mut F,
    writer: &mut W,
    limit: u64,
) -> Result<u64, ArchiveError>
where
    F: FnMut(&mut [u8]) -> io::Result<usize>,
    W: Write,
{
    let mut total = 0_u64;
    let mut buffer = [0_u8; STREAM_BUFFER_BYTES];

    loop {
        let remaining = limit.saturating_sub(total);
        if remaining == 0 {
            let mut probe = [0_u8; 1];
            let count = read_chunk(&mut probe)?;
            if count > 0 {
                return Err(ArchiveError::ExceedsOutputLimit { limit });
            }
            break;
        }

        let max_read = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(buffer.len());
        let count = read_chunk(&mut buffer[..max_read])?;
        if count == 0 {
            break;
        }

        writer.write_all(&buffer[..count])?;
        total = total
            .checked_add(count as u64)
            .ok_or(ArchiveError::ExceedsOutputLimit { limit })?;
    }

    Ok(total)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn from_nar_compression_parses_known_values_and_rejects_unknown() {
        assert_eq!(Codec::from_nar_compression("none").unwrap(), Codec::None);
        assert_eq!(Codec::from_nar_compression("").unwrap(), Codec::None);
        assert_eq!(Codec::from_nar_compression("zstd").unwrap(), Codec::Zstd);
        assert_eq!(Codec::from_nar_compression("xz").unwrap(), Codec::Xz);

        let err = Codec::from_nar_compression("lz4").unwrap_err();
        assert!(matches!(
            err,
            ArchiveError::UnsupportedCodec { codec } if codec == "lz4"
        ));
    }

    #[test]
    fn uncompressed_codec_enforces_exact_cap_and_hashes() {
        let payload = b"hello aos-archive";
        let decoded =
            decompress_to_vec(Cursor::new(payload), Codec::None, DecodeLimits::new(17)).unwrap();
        assert_eq!(decoded, payload);

        let mut sink = Vec::new();
        let err = decompress_to_writer(
            Cursor::new(payload),
            &mut sink,
            Codec::None,
            DecodeLimits::new(16),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ArchiveError::ExceedsOutputLimit { limit: 16 }
        ));
        assert_eq!(sink.len(), 16);

        let (digest, len) =
            hash_decompressed(Cursor::new(payload), Codec::None, DecodeLimits::new(17)).unwrap();
        assert_eq!(len, 17);
        assert_eq!(digest, Sha256Digest::of_bytes(payload));
    }

    #[test]
    fn zero_byte_limit_accepts_empty_and_rejects_nonempty() {
        let decoded =
            decompress_to_vec(Cursor::new(b""), Codec::None, DecodeLimits::new(0)).unwrap();
        assert!(decoded.is_empty());

        let mut sink = Vec::new();
        let err = decompress_to_writer(
            Cursor::new(b"x"),
            &mut sink,
            Codec::None,
            DecodeLimits::new(0),
        )
        .unwrap_err();
        assert!(matches!(err, ArchiveError::ExceedsOutputLimit { limit: 0 }));
        assert!(sink.is_empty());
    }

    #[cfg(feature = "flate2")]
    mod flate2_tests {
        use super::*;

        fn gzip_bytes(data: &[u8]) -> Vec<u8> {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
            encoder.write_all(data).unwrap();
            encoder.finish().unwrap()
        }

        fn zlib_bytes(data: &[u8]) -> Vec<u8> {
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
            encoder.write_all(data).unwrap();
            encoder.finish().unwrap()
        }

        #[test]
        fn gzip_round_trips_enforces_limit_and_rejects_trailing_bytes() {
            let payload = vec![b'A'; 64 * 1024];
            let compressed = gzip_bytes(&payload);
            assert!(compressed.len() < 1024, "fixture should compress sharply");

            let decoded = decompress_to_vec(
                compressed.as_slice(),
                Codec::Gzip,
                DecodeLimits::new(payload.len() as u64).reject_trailing(true),
            )
            .unwrap();
            assert_eq!(decoded, payload);

            // Bomb exceeding limit must fail without writing past the cap.
            let mut sink = Vec::new();
            let err = decompress_to_writer(
                compressed.as_slice(),
                &mut sink,
                Codec::Gzip,
                DecodeLimits::new(1024),
            )
            .unwrap_err();
            assert!(matches!(
                err,
                ArchiveError::ExceedsOutputLimit { limit: 1024 }
            ));
            assert_eq!(sink.len(), 1024);

            // Trailing bytes rejected when requested, accepted otherwise.
            let mut with_trailing = gzip_bytes(b"clean");
            with_trailing.extend_from_slice(b"trailing");
            assert_eq!(
                decompress_to_vec(
                    with_trailing.as_slice(),
                    Codec::Gzip,
                    DecodeLimits::new(64).reject_trailing(false),
                )
                .unwrap(),
                b"clean"
            );
            let err = decompress_to_vec(
                with_trailing.as_slice(),
                Codec::Gzip,
                DecodeLimits::new(64).reject_trailing(true),
            )
            .unwrap_err();
            assert!(matches!(err, ArchiveError::TrailingData));
        }

        #[test]
        fn multi_gzip_decodes_concatenated_members_and_rejects_garbage_or_bombs() {
            let mut combined = gzip_bytes(b"member-one-");
            combined.extend_from_slice(&gzip_bytes(b"member-two"));
            let decoded = decompress_to_vec(
                combined.as_slice(),
                Codec::MultiGzip,
                DecodeLimits::new(64).reject_trailing(true),
            )
            .unwrap();
            assert_eq!(decoded, b"member-one-member-two");

            let (digest, size) = hash_decompressed(
                combined.as_slice(),
                Codec::MultiGzip,
                DecodeLimits::new(64).reject_trailing(true),
            )
            .unwrap();
            assert_eq!(size, 21);
            assert_eq!(digest, Sha256Digest::of_bytes(b"member-one-member-two"));

            let mut garbage = combined.clone();
            garbage.extend_from_slice(b"not-gzip");
            assert!(
                decompress_to_vec(
                    garbage.as_slice(),
                    Codec::MultiGzip,
                    DecodeLimits::new(64).reject_trailing(true),
                )
                .is_err()
            );

            let bomb = gzip_bytes(&vec![0_u8; 128 * 1024]);
            let err = hash_decompressed(bomb.as_slice(), Codec::MultiGzip, DecodeLimits::new(4096))
                .unwrap_err();
            assert!(matches!(
                err,
                ArchiveError::ExceedsOutputLimit { limit: 4096 }
            ));
        }

        #[test]
        fn zlib_enforces_limit_and_trailing_byte_policy() {
            let payload = vec![b'Z'; 32 * 1024];
            let compressed = zlib_bytes(&payload);

            let decoded = decompress_to_vec(
                compressed.as_slice(),
                Codec::Zlib,
                DecodeLimits::new(payload.len() as u64).reject_trailing(true),
            )
            .unwrap();
            assert_eq!(decoded, payload);

            let err = decompress_to_vec(
                compressed.as_slice(),
                Codec::Zlib,
                DecodeLimits::new(payload.len() as u64 - 1),
            )
            .unwrap_err();
            assert!(matches!(err, ArchiveError::ExceedsOutputLimit { .. }));

            let mut with_trailing = zlib_bytes(b"ok");
            with_trailing.push(0xff);
            let err = decompress_to_vec(
                with_trailing.as_slice(),
                Codec::Zlib,
                DecodeLimits::new(16).reject_trailing(true),
            )
            .unwrap_err();
            assert!(matches!(err, ArchiveError::TrailingData));
        }
    }

    #[cfg(feature = "zstd")]
    mod zstd_tests {
        use super::*;

        #[test]
        fn zstd_enforces_bomb_limit_and_hashes() {
            let payload = vec![b'B'; 256 * 1024];
            let compressed = zstd::stream::encode_all(payload.as_slice(), 3).unwrap();
            assert!(compressed.len() < 1024);

            let (digest, size) = hash_decompressed(
                compressed.as_slice(),
                Codec::Zstd,
                DecodeLimits::new(payload.len() as u64),
            )
            .unwrap();
            assert_eq!(size, payload.len() as u64);
            assert_eq!(digest, Sha256Digest::of_bytes(&payload));

            let mut sink = Vec::new();
            let err = decompress_to_writer(
                compressed.as_slice(),
                &mut sink,
                Codec::Zstd,
                DecodeLimits::new(2048),
            )
            .unwrap_err();
            assert!(matches!(
                err,
                ArchiveError::ExceedsOutputLimit { limit: 2048 }
            ));
            assert_eq!(sink.len(), 2048);
        }

        #[test]
        fn zstd_dictionary_round_trip_and_limit() {
            let dict = b"repeated-aos-registry-pack-dictionary-prefix-0123456789";
            let payload = b"repeated-aos-registry-pack-dictionary-prefix-payload";

            let mut encoder =
                zstd::stream::write::Encoder::with_dictionary(Vec::new(), 1, dict).unwrap();
            encoder.write_all(payload).unwrap();
            let compressed = encoder.finish().unwrap();

            let mut out = Vec::new();
            let written = decompress_zstd_with_dictionary(
                compressed.as_slice(),
                Some(dict),
                &mut out,
                DecodeLimits::new(payload.len() as u64),
            )
            .unwrap();
            assert_eq!(written, payload.len() as u64);
            assert_eq!(out, payload);

            let mut small = Vec::new();
            let err = decompress_zstd_with_dictionary(
                compressed.as_slice(),
                Some(dict),
                &mut small,
                DecodeLimits::new(10),
            )
            .unwrap_err();
            assert!(matches!(
                err,
                ArchiveError::ExceedsOutputLimit { limit: 10 }
            ));
            assert_eq!(small.len(), 10);
        }

        #[test]
        fn bounded_decoder_enforces_limit_as_read_adapter() {
            let payload = vec![b'R'; 32 * 1024];
            let compressed = zstd::stream::encode_all(payload.as_slice(), 1).unwrap();

            let mut reader =
                open_decoder(compressed.as_slice(), Codec::Zstd, DecodeLimits::new(100)).unwrap();
            let mut out = Vec::new();
            let err = reader.read_to_end(&mut out).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::FileTooLarge);
            assert_eq!(out.len(), 100);
        }
    }

    #[cfg(feature = "xz")]
    mod xz_tests {
        use super::*;

        fn xz_bytes(data: &[u8]) -> Vec<u8> {
            let mut encoder = xz2::write::XzEncoder::new(Vec::new(), 1);
            encoder.write_all(data).unwrap();
            encoder.finish().unwrap()
        }

        #[test]
        fn xz_decodes_concatenated_streams_and_blocks_output_and_memory_bombs() {
            let mut combined = xz_bytes(b"first-stream-");
            combined.extend_from_slice(&xz_bytes(b"second-stream"));

            let decoded =
                decompress_to_vec(combined.as_slice(), Codec::Xz, DecodeLimits::new(64)).unwrap();
            assert_eq!(decoded, b"first-stream-second-stream");

            let bomb = xz_bytes(&vec![b'X'; 128 * 1024]);
            let mut sink = Vec::new();
            let err = decompress_to_writer(
                bomb.as_slice(),
                &mut sink,
                Codec::Xz,
                DecodeLimits::new(1024),
            )
            .unwrap_err();
            assert!(matches!(
                err,
                ArchiveError::ExceedsOutputLimit { limit: 1024 }
            ));
            assert_eq!(sink.len(), 1024);

            // Impossibly tiny liblzma memory budget must reject the stream.
            let mem_err = decompress_to_vec(
                bomb.as_slice(),
                Codec::Xz,
                DecodeLimits::new(256 * 1024).with_max_memory(1024),
            )
            .unwrap_err();
            assert!(matches!(mem_err, ArchiveError::Io(_)));
        }

        #[test]
        fn xz_rejects_check_none_stream() {
            let stream =
                xz2::stream::Stream::new_easy_encoder(1, xz2::stream::Check::None).unwrap();
            let mut encoder = xz2::write::XzEncoder::new_stream(Vec::new(), stream);
            encoder.write_all(b"no-check-payload").unwrap();
            let compressed = encoder.finish().unwrap();

            let err = decompress_to_vec(compressed.as_slice(), Codec::Xz, DecodeLimits::new(64))
                .unwrap_err();
            assert!(matches!(err, ArchiveError::Io(_)));
        }

        #[test]
        fn xz_rejects_trailing_garbage() {
            let mut with_garbage = xz_bytes(b"valid");
            with_garbage.extend_from_slice(b"trailing-garbage");

            assert!(
                decompress_to_vec(
                    with_garbage.as_slice(),
                    Codec::Xz,
                    DecodeLimits::new(64).reject_trailing(true),
                )
                .is_err()
            );
        }
    }
}
