//! Zstd codecs (including hardened RFC 8878 single-frame decompression) and
//! full pack verification (`Terrane.Format.Pack`, `Terrane.Format.PackIndex`).

use terrane_core::base::{Digest, Kind};
use terrane_core::ident::object_id;
use thiserror::Error;

use crate::index::{PackIndex, encode_index, index_for_pack_id_borrowed};
#[cfg(feature = "zstd")]
use crate::pack::MAX_ZSTD_WINDOW_LOG;
use crate::pack::{BorrowedFrame, PackBody, PackCodec, PackRefusal, PackScanner, max_decompressed};

/// Standard RFC 8878 zstd frame magic number (`0xFD2FB528`, little-endian `[28, B5, 2F, FD]`).
#[cfg(feature = "zstd")]
const ZSTD_MAGIC: u32 = 0xFD2F_B528;

/// Failure returned by a [`ZstdCodec`] implementation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ZstdError {
    /// Input was shorter than the minimum RFC 8878 frame header or truncated mid-frame.
    #[error("truncated zstd frame")]
    TruncatedFrame,

    /// Input did not begin with the standard RFC 8878 zstd magic (`0xFD2FB528`),
    /// including skippable frames (`0x184D2A50..=5F`).
    #[error("invalid or non-standard zstd frame magic")]
    InvalidMagic,

    /// Frame header set reserved or unused descriptor bits.
    #[error("invalid zstd frame header descriptor bits")]
    InvalidHeaderDescriptor,

    /// Frame header declared a dictionary ID (`Dictionary_ID_Flag != 0`), which is forbidden.
    #[error("zstd dictionary IDs are forbidden")]
    DictionaryForbidden,

    /// Frame required a decoding window larger than `1 << MAX_ZSTD_WINDOW_LOG` (8 MiB).
    #[error("zstd decoding window size {window_size} exceeds maximum {max_window_size}")]
    WindowTooLarge {
        /// Declared window size in bytes.
        window_size: u64,
        /// Maximum permitted window size in bytes (`1 << 23`).
        max_window_size: u64,
    },

    /// Decompressed payload exceeded the caller-enforced hard cap `max_size`.
    #[error("decompressed size exceeds limit {max_size}")]
    DecompressedLimitExceeded {
        /// Maximum permitted decompressed byte count.
        max_size: usize,
    },

    /// Extra bytes (trailing garbage or concatenated additional frame) followed the first frame.
    #[error("trailing bytes or concatenated frames after single zstd frame")]
    TrailingBytes,

    /// Underlying compression or decompression engine error.
    #[error("zstd codec error: {detail}")]
    Codec {
        /// Diagnostic error detail from the codec engine.
        detail: String,
    },
}

/// Pluggable zstd compression and bounded decompression codec interface.
pub trait ZstdCodec {
    /// Compresses `input` into a single standard RFC 8878 zstd frame.
    ///
    /// # Errors
    ///
    /// Returns [`ZstdError`] if compression fails.
    fn compress(&self, input: &[u8]) -> Result<Vec<u8>, ZstdError>;

    /// Decompresses `input`, enforcing a strict upper bound of `max_size` output bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ZstdError`] if `input` is malformed, exceeds `max_size`, or
    /// violates framing restrictions.
    fn decompress_bounded(&self, input: &[u8], max_size: usize) -> Result<Vec<u8>, ZstdError>;
}

/// Identity stand-in codec for replaying formal Lean specification vectors
/// (`Reference.Packs`, where `decompress = some`).
///
/// **Not for production use.** Treats stored bytes verbatim as decoded bytes
/// while still enforcing `input.len() <= max_size`.
#[derive(Debug, Default, Clone, Copy)]
pub struct IdentityCodec;

impl ZstdCodec for IdentityCodec {
    fn compress(&self, input: &[u8]) -> Result<Vec<u8>, ZstdError> {
        Ok(input.to_vec())
    }

    fn decompress_bounded(&self, input: &[u8], max_size: usize) -> Result<Vec<u8>, ZstdError> {
        if input.len() > max_size {
            return Err(ZstdError::DecompressedLimitExceeded { max_size });
        }
        Ok(input.to_vec())
    }
}

/// Production hardened RFC 8878 single-frame zstd codec (`Terrane.Format.Pack`).
///
/// Before and during decompression, enforces:
///
/// - Exact standard RFC 8878 frame magic (`0xFD2FB528`), rejecting skippable
///   frames (`0x184D2A50..=5F`) and arbitrary garbage.
/// - Zero unused/reserved descriptor bits and zero `Dictionary_ID_Flag`.
/// - Decoding window size `<= 1 << 23` (`8 MiB`, `WindowLog <= 23`).
/// - Streaming hard cap `<= max_size`, aborting immediately on decompression
///   bombs before allocating unbounded memory.
/// - Exact single-frame termination with zero trailing bytes (rejecting
///   concatenated multi-frame streams and trailing garbage).
#[cfg(feature = "zstd")]
#[derive(Debug, Clone, Copy)]
pub struct HardenedZstdCodec {
    level: i32,
}

#[cfg(feature = "zstd")]
impl Default for HardenedZstdCodec {
    fn default() -> Self {
        Self::new(3)
    }
}

#[cfg(feature = "zstd")]
impl HardenedZstdCodec {
    /// Creates a hardened zstd codec configured with compression `level`.
    #[must_use]
    pub const fn new(level: i32) -> Self {
        Self { level }
    }

    /// Inspects the RFC 8878 frame header directly, validating magic,
    /// descriptor flags, dictionary absence, window size `<= 8 MiB`, and
    /// declared frame content size `<= max_size`.
    ///
    /// Returns the parsed `Frame_Content_Size`, if declared in the header.
    fn inspect_frame_header(input: &[u8], max_size: usize) -> Result<Option<u64>, ZstdError> {
        if input.len() < 5 {
            return Err(ZstdError::TruncatedFrame);
        }

        let magic = u32::from_le_bytes([input[0], input[1], input[2], input[3]]);
        if magic != ZSTD_MAGIC {
            return Err(ZstdError::InvalidMagic);
        }

        let fhd = input[4];
        let fcs_flag = (fhd >> 6) & 0b11;
        let single_segment = ((fhd >> 5) & 1) != 0;
        let unused_or_reserved = fhd & 0b0001_1000;
        let did_flag = fhd & 0b11;

        if unused_or_reserved != 0 {
            return Err(ZstdError::InvalidHeaderDescriptor);
        }
        if did_flag != 0 {
            return Err(ZstdError::DictionaryForbidden);
        }

        let max_window_size = 1u64 << u32::from(MAX_ZSTD_WINDOW_LOG);
        let mut cursor = 5usize;

        if !single_segment {
            let wd = *input.get(cursor).ok_or(ZstdError::TruncatedFrame)?;
            cursor += 1;

            let exponent = wd >> 3;
            let mantissa = wd & 0b111;
            let window_log = 10u32 + u32::from(exponent);
            if window_log > u32::from(MAX_ZSTD_WINDOW_LOG) {
                let window_size = if window_log < 64 {
                    1u64 << window_log
                } else {
                    u64::MAX
                };
                return Err(ZstdError::WindowTooLarge {
                    window_size,
                    max_window_size,
                });
            }

            let window_base = 1u64 << window_log;
            let window_add = (window_base >> 3) * u64::from(mantissa);
            let window_size = window_base.saturating_add(window_add);
            if window_size > max_window_size {
                return Err(ZstdError::WindowTooLarge {
                    window_size,
                    max_window_size,
                });
            }
        }

        let fcs: Option<u64> = match (fcs_flag, single_segment) {
            (0, false) => None,
            (0, true) => {
                let byte = *input.get(cursor).ok_or(ZstdError::TruncatedFrame)?;
                Some(u64::from(byte))
            }
            (1, _) => {
                let slice = input
                    .get(cursor..cursor + 2)
                    .ok_or(ZstdError::TruncatedFrame)?;
                Some(u64::from(u16::from_le_bytes([slice[0], slice[1]])) + 256)
            }
            (2, _) => {
                let slice = input
                    .get(cursor..cursor + 4)
                    .ok_or(ZstdError::TruncatedFrame)?;
                Some(u64::from(u32::from_le_bytes([
                    slice[0], slice[1], slice[2], slice[3],
                ])))
            }
            (3, _) => {
                let slice = input
                    .get(cursor..cursor + 8)
                    .ok_or(ZstdError::TruncatedFrame)?;
                Some(u64::from_le_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]))
            }
            _ => return Err(ZstdError::InvalidHeaderDescriptor),
        };

        if let Some(declared_size) = fcs {
            if declared_size > max_size as u64 {
                return Err(ZstdError::DecompressedLimitExceeded { max_size });
            }
            // RFC 8878: when Single_Segment_Flag is 1, Window_Size == Frame_Content_Size.
            if single_segment && declared_size > max_window_size {
                return Err(ZstdError::WindowTooLarge {
                    window_size: declared_size,
                    max_window_size,
                });
            }
        }

        Ok(fcs)
    }
}

#[cfg(feature = "zstd")]
thread_local! {
    static ZSTD_CCTX: std::cell::RefCell<Option<zstd::zstd_safe::CCtx<'static>>> =
        const { std::cell::RefCell::new(None) };
    static ZSTD_DECODER: std::cell::RefCell<Option<zstd::stream::raw::Decoder<'static>>> =
        const { std::cell::RefCell::new(None) };
    static ZSTD_SCRATCH: std::cell::RefCell<Vec<u8>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(feature = "zstd")]
impl ZstdCodec for HardenedZstdCodec {
    fn compress(&self, input: &[u8]) -> Result<Vec<u8>, ZstdError> {
        use zstd::zstd_safe::{CParameter, ResetDirective, compress_bound};

        let level = self.level;
        ZSTD_CCTX.with(|cell| {
            let mut slot = cell.borrow_mut();
            let cctx = match slot.as_mut() {
                Some(existing) => {
                    existing
                        .reset(ResetDirective::SessionOnly)
                        .map_err(|code| ZstdError::Codec {
                            detail: zstd::zstd_safe::get_error_name(code).to_owned(),
                        })?;
                    existing
                }
                None => {
                    let created =
                        zstd::zstd_safe::CCtx::try_create().ok_or_else(|| ZstdError::Codec {
                            detail: "failed to allocate ZSTD_CCtx".to_owned(),
                        })?;
                    slot.insert(created)
                }
            };
            cctx.set_parameter(CParameter::CompressionLevel(level))
                .map_err(|code| ZstdError::Codec {
                    detail: zstd::zstd_safe::get_error_name(code).to_owned(),
                })?;
            cctx.set_parameter(CParameter::WindowLog(u32::from(MAX_ZSTD_WINDOW_LOG)))
                .map_err(|code| ZstdError::Codec {
                    detail: zstd::zstd_safe::get_error_name(code).to_owned(),
                })?;

            let mut out = Vec::with_capacity(compress_bound(input.len()));
            cctx.compress2(&mut out, input)
                .map_err(|code| ZstdError::Codec {
                    detail: zstd::zstd_safe::get_error_name(code).to_owned(),
                })?;
            Ok(out)
        })
    }

    fn decompress_bounded(&self, input: &[u8], max_size: usize) -> Result<Vec<u8>, ZstdError> {
        use zstd::stream::raw::{Decoder, InBuffer, Operation, OutBuffer};
        use zstd::zstd_safe::DParameter;

        // Cap speculative upfront allocation from untrusted Frame_Content_Size
        // headers so a tiny truncated frame declaring 16 MiB cannot trigger a
        // 16 MiB allocation before any bytes are actually decompressed.
        const MAX_SPECULATIVE_DECOMPRESS_CAP: usize = 64 * 1024;
        let fcs = Self::inspect_frame_header(input, max_size)?;
        let initial_cap = fcs
            .and_then(|s| usize::try_from(s).ok())
            .map_or(0, |s| s.min(max_size).min(MAX_SPECULATIVE_DECOMPRESS_CAP));

        ZSTD_DECODER.with(|dec_cell| {
            ZSTD_SCRATCH.with(|scratch_cell| {
                let mut dec_slot = dec_cell.borrow_mut();
                let decoder = match dec_slot.as_mut() {
                    Some(existing) => {
                        existing.reinit().map_err(|err| ZstdError::Codec {
                            detail: err.to_string(),
                        })?;
                        existing
                    }
                    None => {
                        let created = Decoder::new().map_err(|err| ZstdError::Codec {
                            detail: err.to_string(),
                        })?;
                        dec_slot.insert(created)
                    }
                };
                decoder
                    .set_parameter(DParameter::WindowLogMax(u32::from(MAX_ZSTD_WINDOW_LOG)))
                    .map_err(|err| ZstdError::Codec {
                        detail: err.to_string(),
                    })?;

                let mut scratch = scratch_cell.borrow_mut();
                if scratch.len() < 64 * 1024 {
                    scratch.resize(64 * 1024, 0u8);
                }

                let mut output = Vec::with_capacity(initial_cap);
                let mut in_buf = InBuffer::around(input);

                loop {
                    let prev_in_pos = in_buf.pos;
                    let mut out_buf = OutBuffer::around(&mut scratch[..]);

                    let status =
                        decoder
                            .run(&mut in_buf, &mut out_buf)
                            .map_err(|err| ZstdError::Codec {
                                detail: err.to_string(),
                            })?;

                    let produced = out_buf.as_slice();
                    let Some(new_len) = output.len().checked_add(produced.len()) else {
                        return Err(ZstdError::DecompressedLimitExceeded { max_size });
                    };
                    if new_len > max_size {
                        return Err(ZstdError::DecompressedLimitExceeded { max_size });
                    }
                    output.extend_from_slice(produced);

                    if status == 0 {
                        // First standard frame finished completely; reject any trailing bytes
                        // or concatenated second frame.
                        if in_buf.pos != input.len() {
                            return Err(ZstdError::TrailingBytes);
                        }
                        return Ok(output);
                    }

                    if in_buf.pos == prev_in_pos && produced.is_empty() {
                        return Err(ZstdError::TruncatedFrame);
                    }
                }
            })
        })
    }
}

/// Default aggregate decompressed byte budget permitted across all frames in a
/// single pack (`256 MiB`).
///
/// Caps total CPU and memory amplification when a pack combines many
/// individually valid compressed frames that each stay below their per-kind
/// [`max_decompressed`] cap.
pub const DEFAULT_MAX_PACK_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;

/// Verifies a single zero-copy [`BorrowedFrame`] against its per-kind decoded
/// size cap, remaining aggregate budget, and domain-separated BLAKE3
/// identifier without cloning stored frame payloads.
fn verify_borrowed_frame_within_budget<C: ZstdCodec>(
    frame: &BorrowedFrame<'_>,
    codec: &C,
    remaining_budget: usize,
) -> Result<usize, PackRefusal> {
    let limit = max_decompressed(frame.kind).min(remaining_budget);
    match frame.codec {
        PackCodec::Raw => {
            if frame.stored.len() > limit || object_id(frame.kind, frame.stored) != frame.id {
                return Err(PackRefusal::WrongBody);
            }
            Ok(frame.stored.len())
        }
        PackCodec::Zstd => {
            let decoded = codec
                .decompress_bounded(frame.stored, limit)
                .map_err(|_| PackRefusal::WrongBody)?;
            if decoded.len() > limit || object_id(frame.kind, &decoded) != frame.id {
                return Err(PackRefusal::WrongBody);
            }
            Ok(decoded.len())
        }
    }
}

/// Decodes and verifies a single [`PackBody`] against its per-kind decoded
/// size cap, a caller-supplied remaining aggregate budget, and its
/// domain-separated BLAKE3 identifier (`Terrane.Format.Pack.Body.sound`).
fn decode_and_verify_body_within_budget<C: ZstdCodec>(
    body: &PackBody,
    codec: &C,
    remaining_budget: usize,
) -> Result<Vec<u8>, PackRefusal> {
    let limit = max_decompressed(body.kind).min(remaining_budget);
    let decoded = match body.codec {
        PackCodec::Raw => {
            if body.stored.len() > limit {
                return Err(PackRefusal::WrongBody);
            }
            body.stored.clone()
        }
        PackCodec::Zstd => codec
            .decompress_bounded(&body.stored, limit)
            .map_err(|_| PackRefusal::WrongBody)?,
    };

    if decoded.len() > limit || object_id(body.kind, &decoded) != body.id {
        return Err(PackRefusal::WrongBody);
    }

    Ok(decoded)
}

/// Decodes and verifies a single [`PackBody`] against its per-kind decoded
/// size cap and domain-separated BLAKE3 identifier (`Terrane.Format.Pack.Body.sound`).
///
/// # Errors
///
/// Returns [`PackRefusal::WrongBody`] if decompression fails, decoded size
/// exceeds `max_decompressed(body.kind)`, or the decoded bytes do not hash to
/// `body.id`.
pub fn decode_and_verify_body<C: ZstdCodec>(
    body: &PackBody,
    codec: &C,
) -> Result<Vec<u8>, PackRefusal> {
    decode_and_verify_body_within_budget(body, codec, max_decompressed(body.kind))
}

/// Full pack upload verifier (`Terrane.Format.Pack.verify`).
///
/// Enforces both per-kind decoded body limits (`max_decompressed(kind)`) and an
/// aggregate decompressed byte budget across all frames in a single pack
/// (defaulting to [`DEFAULT_MAX_PACK_DECOMPRESSED_BYTES`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackVerifier {
    max_decompressed_total: usize,
}

impl Default for PackVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl PackVerifier {
    /// Creates a verifier with the default aggregate decompressed byte budget
    /// ([`DEFAULT_MAX_PACK_DECOMPRESSED_BYTES`]).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_decompressed_total: DEFAULT_MAX_PACK_DECOMPRESSED_BYTES,
        }
    }

    /// Creates a verifier enforcing a custom aggregate decompressed byte budget
    /// across all frames in a single pack.
    #[must_use]
    pub const fn with_max_decompressed_total(max_decompressed_total: usize) -> Self {
        Self {
            max_decompressed_total,
        }
    }

    /// Returns the configured aggregate decompressed byte budget for one pack.
    #[must_use]
    pub const fn max_decompressed_total(self) -> usize {
        self.max_decompressed_total
    }

    /// Verifies `pack_bytes` against `claimed_id` and `codec` using the default
    /// aggregate decompressed byte budget, returning the derived canonical
    /// [`PackIndex`] if every check succeeds.
    ///
    /// Checks run in specification priority order:
    /// 1. Structural scan (`Malformed`, `Mixed`, or `Unordered`).
    /// 2. Every body decodes within `max_decompressed(kind)` and the aggregate
    ///    pack budget, and hashes to its declared identifier (`WrongBody`).
    /// 3. Full pack bytes hash to `claimed_id` (`WrongPackId`).
    ///
    /// # Errors
    ///
    /// Returns the first failing [`PackRefusal`].
    pub fn verify<C: ZstdCodec>(
        claimed_id: Digest,
        pack_bytes: &[u8],
        codec: &C,
    ) -> Result<PackIndex, PackRefusal> {
        Self::new().verify_pack(claimed_id, pack_bytes, codec)
    }

    /// Verifies both `pack_bytes` and uploaded `index_bytes` against `claimed_id`
    /// (`Terrane.Format.Pack.verify`) using the default aggregate decompressed
    /// byte budget, returning the verified bodies and index.
    ///
    /// # Errors
    ///
    /// Returns the first failing [`PackRefusal`] in specification order:
    /// scan refusal -> `WrongBody` -> `WrongPackId` -> `WrongIndex`.
    pub fn verify_with_index<C: ZstdCodec>(
        claimed_id: Digest,
        pack_bytes: &[u8],
        index_bytes: &[u8],
        codec: &C,
    ) -> Result<(Vec<PackBody>, PackIndex), PackRefusal> {
        Self::new().verify_pack_with_index(claimed_id, pack_bytes, index_bytes, codec)
    }

    /// Verifies `pack_bytes` against `claimed_id` and `codec` under `self`'s
    /// aggregate decompressed byte budget, returning the canonical [`PackIndex`].
    ///
    /// # Errors
    ///
    /// Returns the first failing [`PackRefusal`], failing closed with
    /// [`PackRefusal::WrongBody`] if cumulative decompressed bytes exceed
    /// `self.max_decompressed_total()`.
    pub fn verify_pack<C: ZstdCodec>(
        self,
        claimed_id: Digest,
        pack_bytes: &[u8],
        codec: &C,
    ) -> Result<PackIndex, PackRefusal> {
        let frames = PackScanner::scan_borrowed(pack_bytes)?;
        self.verify_borrowed_frames(&frames, codec)?;

        if object_id(Kind::Pack, pack_bytes) != claimed_id {
            return Err(PackRefusal::WrongPackId);
        }

        index_for_pack_id_borrowed(claimed_id, &frames)
    }

    /// Verifies both `pack_bytes` and uploaded `index_bytes` against `claimed_id`
    /// under `self`'s aggregate decompressed byte budget.
    ///
    /// # Errors
    ///
    /// Returns the first failing [`PackRefusal`] in specification order:
    /// scan refusal -> `WrongBody` -> `WrongPackId` -> `WrongIndex`.
    pub fn verify_pack_with_index<C: ZstdCodec>(
        self,
        claimed_id: Digest,
        pack_bytes: &[u8],
        index_bytes: &[u8],
        codec: &C,
    ) -> Result<(Vec<PackBody>, PackIndex), PackRefusal> {
        let frames = PackScanner::scan_borrowed(pack_bytes)?;
        self.verify_borrowed_frames(&frames, codec)?;

        if object_id(Kind::Pack, pack_bytes) != claimed_id {
            return Err(PackRefusal::WrongPackId);
        }

        let expected_index = index_for_pack_id_borrowed(claimed_id, &frames)?;
        let expected_bytes = encode_index(&expected_index)?;
        if index_bytes != expected_bytes {
            return Err(PackRefusal::WrongIndex);
        }

        let bodies = frames.iter().map(BorrowedFrame::to_owned_body).collect();
        Ok((bodies, expected_index))
    }

    /// Verifies both `pack_bytes` and uploaded `index_bytes` against `claimed_id`
    /// without cloning stored frame payloads, returning zero-copy
    /// [`BorrowedFrame`]s and the canonical [`PackIndex`].
    ///
    /// # Errors
    ///
    /// Returns the first failing [`PackRefusal`] in specification order:
    /// scan refusal -> `WrongBody` -> `WrongPackId` -> `WrongIndex`.
    pub fn verify_pack_with_index_borrowed<'a, C: ZstdCodec>(
        self,
        claimed_id: Digest,
        pack_bytes: &'a [u8],
        index_bytes: &[u8],
        codec: &C,
    ) -> Result<(Vec<BorrowedFrame<'a>>, PackIndex), PackRefusal> {
        let frames = PackScanner::scan_borrowed(pack_bytes)?;
        self.verify_borrowed_frames(&frames, codec)?;

        if object_id(Kind::Pack, pack_bytes) != claimed_id {
            return Err(PackRefusal::WrongPackId);
        }

        let expected_index = index_for_pack_id_borrowed(claimed_id, &frames)?;
        let expected_bytes = encode_index(&expected_index)?;
        if index_bytes != expected_bytes {
            return Err(PackRefusal::WrongIndex);
        }

        Ok((frames, expected_index))
    }

    fn verify_borrowed_frames<C: ZstdCodec>(
        self,
        frames: &[BorrowedFrame<'_>],
        codec: &C,
    ) -> Result<(), PackRefusal> {
        let mut remaining_budget = self.max_decompressed_total;
        for frame in frames {
            let decoded_len = verify_borrowed_frame_within_budget(frame, codec, remaining_budget)?;
            remaining_budget = remaining_budget
                .checked_sub(decoded_len)
                .ok_or(PackRefusal::WrongBody)?;
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "zstd"))]
mod tests {
    use std::io::Write;

    use super::*;
    use crate::pack::PackBuilder;

    #[test]
    fn hardened_zstd_round_trip_and_pack_verify() {
        let codec = HardenedZstdCodec::default();
        for payload in [
            Vec::new(),
            b"hello terrane".to_vec(),
            vec![0x5Au8; 64 * 1024],
        ] {
            let Ok(compressed) = codec.compress(&payload) else {
                panic!("compress");
            };
            let Ok(decompressed) = codec.decompress_bounded(&compressed, 128 * 1024) else {
                panic!("decompress");
            };
            assert_eq!(decompressed, payload);
        }

        let data = b"verified zstd chunk payload".repeat(128);
        let Ok(compressed) = codec.compress(&data) else {
            panic!("compress");
        };
        let body = PackBody {
            kind: Kind::Chunk,
            id: object_id(Kind::Chunk, &data),
            codec: PackCodec::Zstd,
            stored: compressed,
        };
        let mut builder = PackBuilder::new();
        assert_eq!(builder.add(body), Ok(()));
        let Ok(pack_bytes) = builder.close() else {
            panic!("close pack");
        };
        let pack_id = object_id(Kind::Pack, &pack_bytes);
        let verified = PackVerifier::verify(pack_id, &pack_bytes, &codec);
        assert!(verified.is_ok());
    }

    #[test]
    fn hardened_zstd_rejects_decompression_bomb_without_oom() {
        let codec = HardenedZstdCodec::default();

        // Stream 2 MiB of zeros without pledging content size so FCS is absent,
        // forcing the streaming cap to trigger mid-decompression.
        let mut encoder = match zstd::stream::write::Encoder::new(Vec::new(), 3) {
            Ok(enc) => enc,
            Err(err) => panic!("encoder: {err}"),
        };
        let block = vec![0u8; 64 * 1024];
        for _ in 0..32 {
            assert!(encoder.write_all(&block).is_ok());
        }
        let Ok(bomb) = encoder.finish() else {
            panic!("finish bomb");
        };
        assert!(bomb.len() < 4096);

        // Hard cap of 64 KiB must abort the 2 MiB bomb cleanly.
        assert_eq!(
            codec.decompress_bounded(&bomb, 64 * 1024),
            Err(ZstdError::DecompressedLimitExceeded {
                max_size: 64 * 1024
            })
        );

        // Also test PackVerifier rejecting a commit body exceeding max_decompressed(Commit) = 1 MiB.
        let oversized_commit = vec![0u8; max_decompressed(Kind::Commit) + 1];
        let Ok(compressed_commit) = codec.compress(&oversized_commit) else {
            panic!("compress commit bomb");
        };
        let body = PackBody {
            kind: Kind::Commit,
            id: object_id(Kind::Commit, &oversized_commit),
            codec: PackCodec::Zstd,
            stored: compressed_commit,
        };
        let mut builder = PackBuilder::new();
        assert_eq!(builder.add(body), Ok(()));
        let Ok(pack_bytes) = builder.close() else {
            panic!("close");
        };
        let pack_id = object_id(Kind::Pack, &pack_bytes);
        assert_eq!(
            PackVerifier::verify(pack_id, &pack_bytes, &codec),
            Err(PackRefusal::WrongBody)
        );
    }

    #[test]
    fn hardened_zstd_rejects_multiframe_skippable_trailing_dict_and_oversized_window() {
        let codec = HardenedZstdCodec::default();
        let Ok(frame1) = codec.compress(b"first frame") else {
            panic!("compress 1");
        };
        let Ok(frame2) = codec.compress(b"second frame") else {
            panic!("compress 2");
        };

        // 1. Concatenated multi-frame zstd.
        let mut multi = frame1.clone();
        multi.extend_from_slice(&frame2);
        assert_eq!(
            codec.decompress_bounded(&multi, 4096),
            Err(ZstdError::TrailingBytes)
        );

        // 2. Trailing garbage byte after single valid frame.
        let mut trailing = frame1.clone();
        trailing.push(0x00);
        assert_eq!(
            codec.decompress_bounded(&trailing, 4096),
            Err(ZstdError::TrailingBytes)
        );

        // 3. Skippable frame (magic 0x184D2A50, length 4, 4 bytes payload).
        let mut skippable = Vec::new();
        skippable.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
        skippable.extend_from_slice(&4u32.to_le_bytes());
        skippable.extend_from_slice(b"skip");
        assert_eq!(
            codec.decompress_bounded(&skippable, 4096),
            Err(ZstdError::InvalidMagic)
        );

        // Skippable frame prepended to valid frame.
        let mut skip_then_valid = skippable;
        skip_then_valid.extend_from_slice(&frame1);
        assert_eq!(
            codec.decompress_bounded(&skip_then_valid, 4096),
            Err(ZstdError::InvalidMagic)
        );

        // 4. Dictionary ID present (DID_Field_Size != 0).
        let dict_frame = [
            0x28, 0xB5, 0x2F, 0xFD, // standard magic
            0x01, // FHD: did_flag = 1 (1-byte dictionary ID), single_segment = 0
            0x00, // Window_Descriptor: windowLog = 10 (1 KiB)
            0x42, // Dictionary ID
        ];
        assert_eq!(
            codec.decompress_bounded(&dict_frame, 4096),
            Err(ZstdError::DictionaryForbidden)
        );

        // 5. Oversized WindowLog = 24 (16 MiB > 8 MiB limit) produced by real zstd encoder.
        let mut wide_encoder = match zstd::stream::write::Encoder::new(Vec::new(), 3) {
            Ok(enc) => enc,
            Err(err) => panic!("wide encoder: {err}"),
        };
        assert!(wide_encoder.window_log(24).is_ok());
        assert!(wide_encoder.write_all(b"wide window payload").is_ok());
        let Ok(wide_frame) = wide_encoder.finish() else {
            panic!("finish wide");
        };
        assert!(matches!(
            codec.decompress_bounded(&wide_frame, 4096),
            Err(ZstdError::WindowTooLarge { .. })
        ));

        // 6. WindowLog = 23 with mantissa = 1 (9 MiB > 8 MiB limit).
        let mantissa_overflow = [
            0x28,
            0xB5,
            0x2F,
            0xFD,          // standard magic
            0x00,          // FHD: single_segment = 0, did_flag = 0
            (13 << 3) | 1, // windowLog = 10 + 13 = 23, mantissa = 1 -> 9 MiB
        ];
        assert!(matches!(
            codec.decompress_bounded(&mantissa_overflow, 4096),
            Err(ZstdError::WindowTooLarge {
                window_size: 9_437_184,
                max_window_size: 8_388_608,
            })
        ));
    }

    #[test]
    fn pack_verifier_enforces_aggregate_decompressed_byte_budget() {
        let codec = HardenedZstdCodec::default();
        let mut builder = PackBuilder::new();

        // Build 3 distinct compressible chunks of 64 KiB each (192 KiB total),
        // each far below the 4 MiB per-chunk limit.
        for tag in [1u8, 2u8, 3u8] {
            let mut payload = vec![0u8; 64 * 1024];
            payload[0] = tag;
            let Ok(compressed) = codec.compress(&payload) else {
                panic!("compress chunk");
            };
            assert!(compressed.len() < 1024);
            let body = PackBody {
                kind: Kind::Chunk,
                id: object_id(Kind::Chunk, &payload),
                codec: PackCodec::Zstd,
                stored: compressed,
            };
            assert_eq!(builder.add(body), Ok(()));
        }
        let Ok(pack_bytes) = builder.close() else {
            panic!("close pack");
        };
        let pack_id = object_id(Kind::Pack, &pack_bytes);

        // Default 256 MiB budget accepts the 192 KiB pack.
        assert!(PackVerifier::verify(pack_id, &pack_bytes, &codec).is_ok());

        // Exact 192 KiB aggregate budget accepts the pack.
        let exact = PackVerifier::with_max_decompressed_total(3 * 64 * 1024);
        assert!(exact.verify_pack(pack_id, &pack_bytes, &codec).is_ok());

        // 192 KiB - 1 aggregate budget fails closed with PackRefusal::WrongBody
        // before decompressing past the cap.
        let tight = PackVerifier::with_max_decompressed_total(3 * 64 * 1024 - 1);
        assert_eq!(
            tight.verify_pack(pack_id, &pack_bytes, &codec),
            Err(PackRefusal::WrongBody)
        );
        assert_eq!(
            tight.verify_pack_with_index(pack_id, &pack_bytes, b"", &codec),
            Err(PackRefusal::WrongBody)
        );
    }

    #[test]
    fn hardened_zstd_rejects_truncated_large_fcs_frame_without_overallocating() {
        let codec = HardenedZstdCodec::default();
        // 10-byte truncated frame declaring WindowLog = 23 (8 MiB) and 4-byte
        // Frame_Content_Size = 16 MiB, with no compressed block data.
        let mut truncated = vec![
            0x28,
            0xB5,
            0x2F,
            0xFD,    // RFC 8878 magic
            0x80,    // FHD: fcs_flag = 2 (4-byte FCS), single_segment = 0, did = 0
            13 << 3, // Window_Descriptor: windowLog = 23 (8 MiB)
        ];
        truncated.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());

        let result = codec.decompress_bounded(&truncated, 32 * 1024 * 1024);
        assert!(
            matches!(
                result,
                Err(ZstdError::TruncatedFrame | ZstdError::Codec { .. })
            ),
            "truncated frame with huge FCS must fail cleanly: {result:?}"
        );
    }
}
