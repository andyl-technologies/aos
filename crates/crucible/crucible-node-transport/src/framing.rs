//! Length-prefixed canonical JCS JSON control framing and bounded streaming
//! BLAKE3-verified blob transfer over `SOCK_STREAM` byte streams.
//!
//! ```text
//! Control frame:  u32be(len) || jcs_utf8_bytes[len]
//! Blob stream:    (u32be(chunk_len) || chunk[chunk_len])* || u32be(0)
//! ```

use std::io::{Read, Write};

use crucible_node_format::{BLOB_HASH_DOMAIN, CnpEnvelope, ContentRef, Validate};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::TransportError;

/// Default maximum control-frame payload size (1 MiB).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Hard upper ceiling on negotiated control-frame payloads (16 MiB).
pub const HARD_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum streaming blob payload size (64 MiB).
pub const DEFAULT_MAX_BLOB_BYTES: u64 = 64 * 1024 * 1024;

/// Hard upper ceiling on negotiated streaming blobs (1 GiB).
pub const HARD_MAX_BLOB_BYTES: u64 = 1024 * 1024 * 1024;

/// Default chunk size emitted when streaming blobs (64 KiB).
pub const DEFAULT_BLOB_CHUNK_BYTES: usize = 64 * 1024;

/// Explicit frame and streaming-blob byte caps enforced on a CNP/1 connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransportLimits {
    /// Maximum serialized byte length of a single control-plane JCS envelope.
    pub max_frame_bytes: usize,
    /// Maximum total byte length of a single streamed blob.
    pub max_blob_bytes: u64,
    /// Maximum single chunk size accepted during blob streaming.
    pub max_chunk_bytes: usize,
}

impl Default for TransportLimits {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
            max_chunk_bytes: DEFAULT_BLOB_CHUNK_BYTES,
        }
    }
}

impl TransportLimits {
    /// Validates that configured ceilings are positive and within hard bounds.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::FrameLimit`] if any cap is zero or exceeds
    /// the hard transport ceilings.
    pub fn validate(self) -> Result<(), TransportError> {
        if self.max_frame_bytes == 0 || self.max_frame_bytes > HARD_MAX_FRAME_BYTES {
            return Err(TransportError::FrameLimit {
                reason: format!(
                    "max_frame_bytes {} outside 1..={HARD_MAX_FRAME_BYTES}",
                    self.max_frame_bytes
                ),
            });
        }
        if self.max_blob_bytes == 0 || self.max_blob_bytes > HARD_MAX_BLOB_BYTES {
            return Err(TransportError::FrameLimit {
                reason: format!(
                    "max_blob_bytes {} outside 1..={HARD_MAX_BLOB_BYTES}",
                    self.max_blob_bytes
                ),
            });
        }
        if self.max_chunk_bytes == 0 || self.max_chunk_bytes > HARD_MAX_FRAME_BYTES {
            return Err(TransportError::FrameLimit {
                reason: format!(
                    "max_chunk_bytes {} outside 1..={HARD_MAX_FRAME_BYTES}",
                    self.max_chunk_bytes
                ),
            });
        }
        Ok(())
    }

    /// Computes the fail-closed intersection of local and peer limits.
    ///
    /// # Errors
    ///
    /// Rejects zero ceilings from either peer.
    pub fn negotiate(self, peer_frame: u64, peer_blob: u64) -> Result<Self, TransportError> {
        self.validate()?;
        if peer_frame == 0 || peer_blob == 0 {
            return Err(TransportError::FrameLimit {
                reason: "peer proposed zero frame or blob ceiling".to_owned(),
            });
        }
        let peer_frame_usize = usize::try_from(peer_frame).unwrap_or(HARD_MAX_FRAME_BYTES);
        let max_frame_bytes = self
            .max_frame_bytes
            .min(peer_frame_usize)
            .min(HARD_MAX_FRAME_BYTES);
        let max_blob_bytes = self.max_blob_bytes.min(peer_blob).min(HARD_MAX_BLOB_BYTES);
        let max_chunk_bytes = self.max_chunk_bytes.min(max_frame_bytes);
        Ok(Self {
            max_frame_bytes,
            max_blob_bytes,
            max_chunk_bytes,
        })
    }
}

/// Encodes and writes one length-prefixed canonical JCS JSON [`CnpEnvelope`]
/// synchronously.
///
/// # Errors
///
/// Returns [`TransportError`] if validation fails, the encoded frame exceeds
/// `max_frame_bytes`, or writing to `writer` fails.
pub fn write_frame_sync(
    writer: &mut impl Write,
    envelope: &CnpEnvelope,
    max_frame_bytes: usize,
) -> Result<(), TransportError> {
    let body = encode_bounded_frame(envelope, max_frame_bytes)?;
    let len = u32::try_from(body.len()).map_err(|_| TransportError::FrameLimit {
        reason: "frame length exceeds u32 header".to_owned(),
    })?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(&body)?;
    writer.flush()?;
    Ok(())
}

/// Reads, bounds-checks, and canonically validates one CNP/1 [`CnpEnvelope`]
/// synchronously.
///
/// # Errors
///
/// Fails closed before allocating on zero-length or oversized frames, and
/// rejects non-canonical JSON, unknown fields, or schema violations.
pub fn read_frame_sync(
    reader: &mut impl Read,
    max_frame_bytes: usize,
) -> Result<CnpEnvelope, TransportError> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header)?;
    let len = check_incoming_frame_len(u32::from_be_bytes(header), max_frame_bytes)?;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    Ok(CnpEnvelope::from_canonical_json(&body, max_frame_bytes)?)
}

/// Encodes and writes one length-prefixed canonical JCS JSON [`CnpEnvelope`]
/// asynchronously.
///
/// # Errors
///
/// Returns [`TransportError`] if validation fails, the encoded frame exceeds
/// `max_frame_bytes`, or writing fails.
pub async fn write_frame_async(
    writer: &mut (impl AsyncWrite + Unpin),
    envelope: &CnpEnvelope,
    max_frame_bytes: usize,
) -> Result<(), TransportError> {
    let body = encode_bounded_frame(envelope, max_frame_bytes)?;
    let len = u32::try_from(body.len()).map_err(|_| TransportError::FrameLimit {
        reason: "frame length exceeds u32 header".to_owned(),
    })?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&body).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads, bounds-checks, and canonically validates one CNP/1 [`CnpEnvelope`]
/// asynchronously.
///
/// # Errors
///
/// Fails closed before allocating on zero-length or oversized frames, and
/// rejects non-canonical JSON or invalid envelopes.
pub async fn read_frame_async(
    reader: &mut (impl AsyncRead + Unpin),
    max_frame_bytes: usize,
) -> Result<CnpEnvelope, TransportError> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await?;
    let len = check_incoming_frame_len(u32::from_be_bytes(header), max_frame_bytes)?;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    Ok(CnpEnvelope::from_canonical_json(&body, max_frame_bytes)?)
}

/// Streams a bounded blob synchronously using chunked `u32be` framing
/// terminated by a zero-length chunk.
///
/// # Errors
///
/// Fails closed if `data` exceeds `limits.max_blob_bytes` or socket I/O fails.
pub fn write_blob_sync(
    writer: &mut impl Write,
    data: &[u8],
    limits: TransportLimits,
) -> Result<(), TransportError> {
    limits.validate()?;
    let total = u64::try_from(data.len()).map_err(|_| TransportError::BlobVerification {
        reason: "blob length overflows u64".to_owned(),
    })?;
    if total > limits.max_blob_bytes {
        return Err(TransportError::BlobVerification {
            reason: format!(
                "outgoing blob size {total} exceeds cap {}",
                limits.max_blob_bytes
            ),
        });
    }
    for chunk in data.chunks(limits.max_chunk_bytes) {
        let len = u32::try_from(chunk.len()).map_err(|_| TransportError::FrameLimit {
            reason: "chunk size overflows u32".to_owned(),
        })?;
        writer.write_all(&len.to_be_bytes())?;
        writer.write_all(chunk)?;
    }
    writer.write_all(&0u32.to_be_bytes())?;
    writer.flush()?;
    Ok(())
}

/// Receives a chunked streaming blob synchronously while enforcing byte caps
/// and verifying exact length and domain-separated BLAKE3-256 digest against
/// `expected`.
///
/// # Errors
///
/// Fails closed on cap breach, oversized chunk, premature EOF, length mismatch,
/// or BLAKE3 digest mismatch.
pub fn read_blob_sync(
    reader: &mut impl Read,
    expected: &ContentRef,
    limits: TransportLimits,
) -> Result<Vec<u8>, TransportError> {
    limits.validate()?;
    expected.validate()?;
    let expected_len = check_expected_blob_header(expected, limits)?;
    let mut hasher = new_blob_hasher(expected_len)?;
    let mut output = Vec::new();
    let mut received: u64 = 0;

    loop {
        let mut header = [0u8; 4];
        reader.read_exact(&mut header)?;
        let chunk_len = u32::from_be_bytes(header) as usize;
        if chunk_len == 0 {
            break;
        }
        if chunk_len > limits.max_chunk_bytes {
            return Err(TransportError::BlobVerification {
                reason: format!(
                    "blob chunk size {chunk_len} exceeds chunk cap {}",
                    limits.max_chunk_bytes
                ),
            });
        }
        let next_total = received.checked_add(chunk_len as u64).ok_or_else(|| {
            TransportError::BlobVerification {
                reason: "received blob byte count overflowed".to_owned(),
            }
        })?;
        if next_total > limits.max_blob_bytes || next_total > expected_len {
            return Err(TransportError::BlobVerification {
                reason: format!(
                    "streamed blob exceeded declared/allowed byte cap ({next_total} > min({}, {expected_len}))",
                    limits.max_blob_bytes
                ),
            });
        }

        let start = output.len();
        output.resize(start + chunk_len, 0);
        reader.read_exact(&mut output[start..])?;
        hasher.update(&output[start..]);
        received = next_total;
    }

    finalize_blob_verification(received, expected_len, hasher, expected)?;
    Ok(output)
}

/// Streams a bounded blob asynchronously using chunked `u32be` framing.
///
/// # Errors
///
/// Fails closed if `data` exceeds `limits.max_blob_bytes` or async I/O fails.
pub async fn write_blob_async(
    writer: &mut (impl AsyncWrite + Unpin),
    data: &[u8],
    limits: TransportLimits,
) -> Result<(), TransportError> {
    limits.validate()?;
    let total = u64::try_from(data.len()).map_err(|_| TransportError::BlobVerification {
        reason: "blob length overflows u64".to_owned(),
    })?;
    if total > limits.max_blob_bytes {
        return Err(TransportError::BlobVerification {
            reason: format!(
                "outgoing blob size {total} exceeds cap {}",
                limits.max_blob_bytes
            ),
        });
    }
    for chunk in data.chunks(limits.max_chunk_bytes) {
        let len = u32::try_from(chunk.len()).map_err(|_| TransportError::FrameLimit {
            reason: "chunk size overflows u32".to_owned(),
        })?;
        writer.write_all(&len.to_be_bytes()).await?;
        writer.write_all(chunk).await?;
    }
    writer.write_all(&0u32.to_be_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

/// Receives a chunked streaming blob asynchronously while enforcing byte caps
/// and verifying exact length and BLAKE3-256 digest against `expected`.
///
/// # Errors
///
/// Fails closed on cap breach, oversized chunk, premature EOF, length mismatch,
/// or digest mismatch.
pub async fn read_blob_async(
    reader: &mut (impl AsyncRead + Unpin),
    expected: &ContentRef,
    limits: TransportLimits,
) -> Result<Vec<u8>, TransportError> {
    limits.validate()?;
    expected.validate()?;
    let expected_len = check_expected_blob_header(expected, limits)?;
    let mut hasher = new_blob_hasher(expected_len)?;
    let mut output = Vec::new();
    let mut received: u64 = 0;

    loop {
        let mut header = [0u8; 4];
        reader.read_exact(&mut header).await?;
        let chunk_len = u32::from_be_bytes(header) as usize;
        if chunk_len == 0 {
            break;
        }
        if chunk_len > limits.max_chunk_bytes {
            return Err(TransportError::BlobVerification {
                reason: format!(
                    "blob chunk size {chunk_len} exceeds chunk cap {}",
                    limits.max_chunk_bytes
                ),
            });
        }
        let next_total = received.checked_add(chunk_len as u64).ok_or_else(|| {
            TransportError::BlobVerification {
                reason: "received blob byte count overflowed".to_owned(),
            }
        })?;
        if next_total > limits.max_blob_bytes || next_total > expected_len {
            return Err(TransportError::BlobVerification {
                reason: format!(
                    "streamed blob exceeded declared/allowed byte cap ({next_total} > min({}, {expected_len}))",
                    limits.max_blob_bytes
                ),
            });
        }

        let start = output.len();
        output.resize(start + chunk_len, 0);
        reader.read_exact(&mut output[start..]).await?;
        hasher.update(&output[start..]);
        received = next_total;
    }

    finalize_blob_verification(received, expected_len, hasher, expected)?;
    Ok(output)
}

fn encode_bounded_frame(
    envelope: &CnpEnvelope,
    max_frame_bytes: usize,
) -> Result<Vec<u8>, TransportError> {
    let body = envelope.to_canonical_json()?;
    if body.is_empty() || body.len() > max_frame_bytes {
        return Err(TransportError::FrameLimit {
            reason: format!(
                "outgoing frame size {} outside 1..={max_frame_bytes}",
                body.len()
            ),
        });
    }
    Ok(body)
}

fn check_incoming_frame_len(raw_len: u32, max_frame_bytes: usize) -> Result<usize, TransportError> {
    let len = raw_len as usize;
    if len == 0 {
        return Err(TransportError::FrameLimit {
            reason: "zero-length control frame is forbidden".to_owned(),
        });
    }
    if len > max_frame_bytes {
        return Err(TransportError::FrameLimit {
            reason: format!("incoming frame size {len} exceeds ceiling {max_frame_bytes}"),
        });
    }
    Ok(len)
}

fn check_expected_blob_header(
    expected: &ContentRef,
    limits: TransportLimits,
) -> Result<u64, TransportError> {
    if expected.hash.domain != BLOB_HASH_DOMAIN {
        return Err(TransportError::BlobVerification {
            reason: format!(
                "expected blob hash domain `{BLOB_HASH_DOMAIN}`, got `{}`",
                expected.hash.domain
            ),
        });
    }
    let expected_len = expected.length.get();
    if expected_len > limits.max_blob_bytes {
        return Err(TransportError::BlobVerification {
            reason: format!(
                "declared blob length {expected_len} exceeds cap {}",
                limits.max_blob_bytes
            ),
        });
    }
    Ok(expected_len)
}

fn new_blob_hasher(expected_len: u64) -> Result<blake3::Hasher, TransportError> {
    let domain_len =
        u32::try_from(BLOB_HASH_DOMAIN.len()).map_err(|_| TransportError::BlobVerification {
            reason: "blob hash domain length overflow".to_owned(),
        })?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"CNP/1\0");
    hasher.update(&domain_len.to_be_bytes());
    hasher.update(BLOB_HASH_DOMAIN.as_bytes());
    hasher.update(&expected_len.to_be_bytes());
    Ok(hasher)
}

fn finalize_blob_verification(
    received: u64,
    expected_len: u64,
    hasher: blake3::Hasher,
    expected: &ContentRef,
) -> Result<(), TransportError> {
    if received != expected_len {
        return Err(TransportError::BlobVerification {
            reason: format!("blob length mismatch: received {received}, expected {expected_len}"),
        });
    }
    let actual_digest = hasher.finalize().to_hex().to_string();
    if actual_digest != expected.hash.digest {
        return Err(TransportError::BlobVerification {
            reason: format!(
                "blob BLAKE3 digest mismatch: received {actual_digest}, expected {}",
                expected.hash.digest
            ),
        });
    }
    Ok(())
}
