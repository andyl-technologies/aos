//! FastCDC gear-hash content chunker and production profile (`Terrane.Chunker`, `Terrane.Format.Gear`).
//!
//! A [`ChunkerProfile`] cuts any byte stream deterministically into chunks
//! bounded by `min`, `target`, and `max`:
//!
//! 1. If at most `min` bytes remain, they form the final chunk unhashed.
//! 2. Otherwise initialize `fp = 0`, skip the first `min` bytes unhashed, and
//!    for each byte `b` at index `i >= min` update
//!    `fp = (fp << 1).wrapping_add(gear[b])`. Cut at length `len = i + 1` when
//!    `len >= max` or `(fp & mask) == 0`, using `mask_small` while
//!    `len <= target` and `mask_large` after.
//! 3. An empty input yields one empty chunk `[&[]]`; a cut landing exactly on
//!    EOF never emits a trailing empty chunk.

use std::io::{self, Read};
use std::sync::OnceLock;

use thiserror::Error;

use crate::ident::blake3_xof;

/// Seed domain for deriving the production 256-entry gear table (with trailing NUL).
pub const GEAR_SEED: &[u8] = b"terrane-gear-v1\0";

/// Production minimum chunk size (256 KiB).
pub const PRODUCTION_MIN: usize = 262_144;

/// Production target chunk size (1 MiB).
pub const PRODUCTION_TARGET: usize = 1_048_576;

/// Production maximum chunk size (4 MiB).
pub const PRODUCTION_MAX: usize = 4_194_304;

/// Production mask applied while `len <= target` (22 bits set).
pub const PRODUCTION_MASK_SMALL: u64 = 0x0000_b6db_6db7_0000;

/// Production mask applied when `len > target` (18 bits set).
pub const PRODUCTION_MASK_LARGE: u64 = 0x0000_aab5_56ab_0000;

/// Error returned when constructing an ill-formed [`ChunkerProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ChunkerError {
    /// The profile sizes violate `0 < min <= target <= max` and `min < max`.
    #[error(
        "invalid chunker profile (min={min}, target={target}, max={max}): need 0 < min <= target <= max and min < max"
    )]
    InvalidProfile {
        /// Configured minimum chunk size.
        min: usize,
        /// Configured target chunk size.
        target: usize,
        /// Configured maximum chunk size.
        max: usize,
    },
}

/// Returns a static reference to the canonical 256-word production gear table
/// derived from `BLAKE3-XOF("terrane-gear-v1\0", 2048)` without copying 2 KiB.
#[must_use]
pub fn production_gear_table_ref() -> &'static [u64; 256] {
    static TABLE: OnceLock<[u64; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let bytes = blake3_xof(GEAR_SEED, 256 * 8);
        let mut table = [0u64; 256];
        for (i, slot) in table.iter_mut().enumerate() {
            let offset = i * 8;
            *slot = u64::from_le_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
                bytes[offset + 4],
                bytes[offset + 5],
                bytes[offset + 6],
                bytes[offset + 7],
            ]);
        }
        table
    })
}

/// Derives the canonical 256-word production gear table from `BLAKE3-XOF("terrane-gear-v1\0", 2048)`.
///
/// Entry `b` is the little-endian `u64` at byte offset `8 * b`.
#[must_use]
pub fn production_gear_table() -> [u64; 256] {
    *production_gear_table_ref()
}

/// Validated FastCDC chunker profile obeying `Terrane.Chunker.Profile.WellFormed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkerProfile {
    min: usize,
    target: usize,
    max: usize,
    mask_small: u64,
    mask_large: u64,
    gear: [u64; 256],
}

impl ChunkerProfile {
    /// Constructs a validated chunker profile.
    ///
    /// # Errors
    ///
    /// Returns [`ChunkerError::InvalidProfile`] unless
    /// `0 < min && min <= target && target <= max && min < max`.
    pub fn new(
        min: usize,
        target: usize,
        max: usize,
        mask_small: u64,
        mask_large: u64,
        gear: [u64; 256],
    ) -> Result<Self, ChunkerError> {
        if min == 0 || min > target || target > max || min >= max {
            return Err(ChunkerError::InvalidProfile { min, target, max });
        }
        Ok(Self {
            min,
            target,
            max,
            mask_small,
            mask_large,
            gear,
        })
    }

    /// Returns a static reference to the canonical production chunker profile
    /// (`Terrane.Format.Gear.profile`) without copying the 2 KiB gear table.
    #[must_use]
    pub fn production_ref() -> &'static Self {
        static PROFILE: OnceLock<ChunkerProfile> = OnceLock::new();
        PROFILE.get_or_init(|| Self {
            min: PRODUCTION_MIN,
            target: PRODUCTION_TARGET,
            max: PRODUCTION_MAX,
            mask_small: PRODUCTION_MASK_SMALL,
            mask_large: PRODUCTION_MASK_LARGE,
            gear: *production_gear_table_ref(),
        })
    }

    /// Returns the canonical production chunker profile (`Terrane.Format.Gear.profile`).
    #[must_use]
    pub fn production() -> Self {
        Self::production_ref().clone()
    }

    /// Returns the unhashed prefix size `min`.
    #[must_use]
    pub const fn min(&self) -> usize {
        self.min
    }

    /// Returns the threshold `target` up to which `mask_small` applies.
    #[must_use]
    pub const fn target(&self) -> usize {
        self.target
    }

    /// Returns the maximum chunk size `max`.
    #[must_use]
    pub const fn max(&self) -> usize {
        self.max
    }

    /// Returns the mask applied while `len <= target`.
    #[must_use]
    pub const fn mask_small(&self) -> u64 {
        self.mask_small
    }

    /// Returns the mask applied once `len > target`.
    #[must_use]
    pub const fn mask_large(&self) -> u64 {
        self.mask_large
    }

    /// Returns the 256-entry gear hash table.
    #[must_use]
    pub const fn gear(&self) -> &[u64; 256] {
        &self.gear
    }

    /// Returns the mask applicable when a chunk would have length `len`.
    #[must_use]
    pub const fn mask(&self, len: usize) -> u64 {
        if len <= self.target {
            self.mask_small
        } else {
            self.mask_large
        }
    }

    /// Advances the rolling fingerprint by one byte.
    #[must_use]
    pub const fn roll(&self, fp: u64, byte: u8) -> u64 {
        (fp << 1).wrapping_add(self.gear[byte as usize])
    }

    /// Returns whether the cut rule fires for fingerprint `fp` at chunk length `len`.
    #[must_use]
    pub const fn cuts_at(&self, fp: u64, len: usize) -> bool {
        len >= self.max || (fp & self.mask(len)) == 0
    }

    /// Finds the first cut point in `bytes`, or `None` if all of `bytes` is a single un-cut chunk.
    ///
    /// A return value of `Some(bytes.len())` indicates a cut that fired exactly
    /// on the final byte.
    #[must_use]
    pub fn cut_point(&self, bytes: &[u8]) -> Option<usize> {
        if bytes.len() <= self.min {
            return None;
        }

        // Split the rolling scan into two branch-free slice phases:
        //   1. `min..small_end` with `mask_small` (`len <= target` and `len < max`)
        //   2. `small_end..limit` with `mask_large` (`target < len < max`)
        // If neither triggers and `bytes.len() >= max`, the cut unconditionally
        // fires at `len == max`.
        let limit = bytes.len().min(self.max - 1);
        let small_end = limit.min(self.target);
        let gear = &self.gear;
        let mask_small = self.mask_small;
        let mask_large = self.mask_large;

        let mut fp = 0u64;
        if let Some(cut) = scan_phase(
            &bytes[self.min..small_end],
            self.min,
            gear,
            mask_small,
            &mut fp,
        ) {
            return Some(cut);
        }

        if let Some(cut) = scan_phase(
            &bytes[small_end..limit],
            small_end,
            gear,
            mask_large,
            &mut fp,
        ) {
            return Some(cut);
        }

        if bytes.len() >= self.max {
            Some(self.max)
        } else {
            None
        }
    }

    /// Computes the ordered chunk lengths for `bytes` (`Terrane.Chunker.chunkLengths`).
    ///
    /// Empty input returns `vec![0]`.
    #[must_use]
    pub fn chunk_lengths(&self, bytes: &[u8]) -> Vec<usize> {
        let mut lengths = Vec::new();
        let mut start = 0;

        loop {
            let remaining = &bytes[start..];
            match self.cut_point(remaining) {
                Some(n) if n > 0 && n < remaining.len() => {
                    lengths.push(n);
                    start += n;
                }
                _ => {
                    lengths.push(remaining.len());
                    break;
                }
            }
        }

        lengths
    }

    /// Splits `bytes` into canonical chunk slices (`Terrane.Chunker.chunk`).
    #[must_use]
    pub fn chunk<'a>(&self, bytes: &'a [u8]) -> Vec<&'a [u8]> {
        let lengths = self.chunk_lengths(bytes);
        let mut chunks = Vec::with_capacity(lengths.len());
        let mut start = 0;

        for len in lengths {
            chunks.push(&bytes[start..start + len]);
            start += len;
        }

        chunks
    }

    /// Checks whether `chunks` is the exact canonical chunking of its concatenation
    /// (`Terrane.Chunker.validChunking`).
    #[must_use]
    pub fn valid_chunking(&self, chunks: &[&[u8]]) -> bool {
        let Some((last, interior)) = chunks.split_last() else {
            return false;
        };

        for chunk in interior {
            if self.cut_point(chunk) != Some(chunk.len()) {
                return false;
            }
        }

        if !interior.is_empty() && last.is_empty() {
            return false;
        }

        let last_cut = self.cut_point(last);
        last_cut.is_none() || last_cut == Some(last.len())
    }

    /// Returns whether the chunking of `bytes` ends on a cut rule trigger
    /// (`Terrane.Chunker.endsAtCut`).
    #[must_use]
    pub fn ends_at_cut(&self, bytes: &[u8]) -> bool {
        let chunks = self.chunk(bytes);
        match chunks.last() {
            Some(last) => self.cut_point(last) == Some(last.len()),
            None => false,
        }
    }
}

/// 4x-unrolled FastCDC rolling gear scan for one mask phase (`min..target` or
/// `target..max`), checking every byte sequentially for bit-for-bit identical
/// cut points without per-byte bounds checks.
#[inline]
fn scan_phase(
    slice: &[u8],
    base: usize,
    gear: &[u64; 256],
    mask: u64,
    fp_slot: &mut u64,
) -> Option<usize> {
    let mut fp = *fp_slot;
    let (chunks, remainder) = slice.as_chunks::<4>();
    let mut pos = base;

    for &[b0, b1, b2, b3] in chunks {
        fp = (fp << 1).wrapping_add(gear[b0 as usize]);
        if (fp & mask) == 0 {
            *fp_slot = fp;
            return Some(pos + 1);
        }
        fp = (fp << 1).wrapping_add(gear[b1 as usize]);
        if (fp & mask) == 0 {
            *fp_slot = fp;
            return Some(pos + 2);
        }
        fp = (fp << 1).wrapping_add(gear[b2 as usize]);
        if (fp & mask) == 0 {
            *fp_slot = fp;
            return Some(pos + 3);
        }
        fp = (fp << 1).wrapping_add(gear[b3 as usize]);
        if (fp & mask) == 0 {
            *fp_slot = fp;
            return Some(pos + 4);
        }
        pos += 4;
    }

    for &byte in remainder {
        fp = (fp << 1).wrapping_add(gear[byte as usize]);
        pos += 1;
        if (fp & mask) == 0 {
            *fp_slot = fp;
            return Some(pos);
        }
    }

    *fp_slot = fp;
    None
}

/// Default read buffer size (64 KiB) used by [`StreamingChunker::chunk_reader`].
const STREAM_READ_BUF_SIZE: usize = 64 * 1024;

/// Incremental FastCDC chunker that emits bit-for-bit identical chunk boundaries
/// to [`ChunkerProfile::chunk`] using at most `profile.max()` bytes of buffered
/// state.
///
/// Feed arbitrarily sized byte slices via [`Self::push`] / [`Self::try_push`]
/// (or stream any [`std::io::Read`] via [`Self::chunk_reader`]) and call
/// [`Self::finish`] / [`Self::try_finish`] at EOF.
#[derive(Debug, Clone)]
pub struct StreamingChunker<'a> {
    profile: &'a ChunkerProfile,
    buf: Vec<u8>,
    fp: u64,
    emitted_any: bool,
}

impl<'a> StreamingChunker<'a> {
    /// Creates a new streaming chunker configured with `profile`.
    #[must_use]
    pub fn new(profile: &'a ChunkerProfile) -> Self {
        Self {
            profile,
            buf: Vec::new(),
            fp: 0,
            emitted_any: false,
        }
    }

    /// Returns the underlying [`ChunkerProfile`].
    #[must_use]
    pub const fn profile(&self) -> &'a ChunkerProfile {
        self.profile
    }

    /// Returns the number of bytes currently buffered in the in-progress chunk.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Feeds `data` into the chunker, invoking `on_chunk` for every completed
    /// chunk boundary encountered.
    pub fn push<F>(&mut self, data: &[u8], mut on_chunk: F)
    where
        F: FnMut(Vec<u8>),
    {
        let _ = self.try_push(data, |chunk| -> Result<(), std::convert::Infallible> {
            on_chunk(chunk);
            Ok(())
        });
    }

    /// Fallible variant of [`Self::push`], stopping immediately and returning
    /// the callback error if `on_chunk` fails.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by `on_chunk`.
    pub fn try_push<E, F>(&mut self, mut remaining: &[u8], mut on_chunk: F) -> Result<(), E>
    where
        F: FnMut(Vec<u8>) -> Result<(), E>,
    {
        let min = self.profile.min;
        let max = self.profile.max;
        let small_end = self.profile.target.min(max - 1);
        let gear = &self.profile.gear;
        let mask_small = self.profile.mask_small;
        let mask_large = self.profile.mask_large;

        while !remaining.is_empty() {
            let cur_len = self.buf.len();

            if cur_len < min {
                let take = (min - cur_len).min(remaining.len());
                self.buf.extend_from_slice(&remaining[..take]);
                remaining = &remaining[take..];
                continue;
            }

            if cur_len < small_end {
                let room = small_end - cur_len;
                let slice = &remaining[..remaining.len().min(room)];
                if let Some(cut_len) = scan_phase(slice, cur_len, gear, mask_small, &mut self.fp) {
                    let take = cut_len - cur_len;
                    self.buf.extend_from_slice(&slice[..take]);
                    remaining = &remaining[take..];
                    let completed = std::mem::take(&mut self.buf);
                    self.fp = 0;
                    self.emitted_any = true;
                    on_chunk(completed)?;
                } else {
                    self.buf.extend_from_slice(slice);
                    remaining = &remaining[slice.len()..];
                }
                continue;
            }

            if cur_len < max - 1 {
                let room = (max - 1) - cur_len;
                let slice = &remaining[..remaining.len().min(room)];
                if let Some(cut_len) = scan_phase(slice, cur_len, gear, mask_large, &mut self.fp) {
                    let take = cut_len - cur_len;
                    self.buf.extend_from_slice(&slice[..take]);
                    remaining = &remaining[take..];
                    let completed = std::mem::take(&mut self.buf);
                    self.fp = 0;
                    self.emitted_any = true;
                    on_chunk(completed)?;
                } else {
                    self.buf.extend_from_slice(slice);
                    remaining = &remaining[slice.len()..];
                }
                continue;
            }

            // `cur_len == max - 1`: appending one byte triggers the hard `max` cut.
            self.buf.push(remaining[0]);
            remaining = &remaining[1..];
            let completed = std::mem::take(&mut self.buf);
            self.fp = 0;
            self.emitted_any = true;
            on_chunk(completed)?;
        }

        Ok(())
    }

    /// Flushes any trailing buffered bytes at EOF, invoking `on_chunk` with the
    /// final chunk (or a single empty chunk if zero bytes were ever pushed).
    ///
    /// A cut that landed cleanly on the final byte does not emit a trailing
    /// empty chunk.
    pub fn finish<F>(&mut self, mut on_chunk: F)
    where
        F: FnMut(Vec<u8>),
    {
        let _ = self.try_finish(|chunk| -> Result<(), std::convert::Infallible> {
            on_chunk(chunk);
            Ok(())
        });
    }

    /// Fallible variant of [`Self::finish`].
    ///
    /// # Errors
    ///
    /// Propagates any error returned by `on_chunk`.
    pub fn try_finish<E, F>(&mut self, mut on_chunk: F) -> Result<(), E>
    where
        F: FnMut(Vec<u8>) -> Result<(), E>,
    {
        if !self.buf.is_empty() || !self.emitted_any {
            let final_chunk = std::mem::take(&mut self.buf);
            self.fp = 0;
            self.emitted_any = true;
            on_chunk(final_chunk)?;
        }
        Ok(())
    }

    /// Streams all bytes from `reader` through `profile`, emitting each chunk
    /// to `on_chunk` and returning the total number of bytes read.
    ///
    /// # Errors
    ///
    /// Returns any [`io::Error`] produced by `reader` or `on_chunk`.
    pub fn chunk_reader<R, F>(
        profile: &'a ChunkerProfile,
        mut reader: R,
        mut on_chunk: F,
    ) -> io::Result<u64>
    where
        R: Read,
        F: FnMut(Vec<u8>) -> io::Result<()>,
    {
        let mut chunker = Self::new(profile);
        let mut scratch = vec![0u8; STREAM_READ_BUF_SIZE];
        let mut total = 0u64;

        loop {
            match reader.read(&mut scratch) {
                Ok(0) => break,
                Ok(n) => {
                    let read_u64 = u64::try_from(n).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "read length overflow")
                    })?;
                    total = total.checked_add(read_u64).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "stream byte length overflow")
                    })?;
                    chunker.try_push(&scratch[..n], &mut on_chunk)?;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }

        chunker.try_finish(&mut on_chunk)?;
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_validation() {
        let gear = production_gear_table();
        assert!(ChunkerProfile::new(0, 4, 8, 1, 1, gear).is_err());
        assert!(ChunkerProfile::new(4, 4, 4, 1, 1, gear).is_err());
        assert!(ChunkerProfile::new(5, 4, 8, 1, 1, gear).is_err());
        assert!(ChunkerProfile::new(4, 9, 8, 1, 1, gear).is_err());
        assert!(ChunkerProfile::new(4, 4, 8, 1, 1, gear).is_ok());
    }

    #[test]
    fn empty_input_produces_single_empty_chunk() {
        let profile = ChunkerProfile::production();
        assert_eq!(profile.chunk_lengths(b""), vec![0]);
        assert_eq!(profile.chunk(b""), vec![&b""[..]]);
        assert!(profile.valid_chunking(&[b""]));
        assert!(!profile.valid_chunking(&[]));
        assert!(!profile.ends_at_cut(b""));
    }

    #[test]
    fn streaming_chunker_matches_slice_chunker_bit_for_bit() {
        let gear = production_gear_table();
        let Ok(small_profile) = ChunkerProfile::new(16, 48, 128, 0x000f, 0x0003, gear) else {
            panic!("valid small profile");
        };
        let Ok(equal_target_max) = ChunkerProfile::new(8, 32, 32, 0x0007, 0x0001, gear) else {
            panic!("valid target==max profile");
        };

        // Deterministic pseudo-random payload via BLAKE3 XOF.
        let payload = blake3_xof(b"streaming-chunker-parity-test", 8192);

        for profile in [&small_profile, &equal_target_max] {
            for len in [
                0usize, 1, 7, 8, 15, 16, 17, 31, 32, 33, 48, 127, 128, 129, 500, 4096, 8192,
            ] {
                let input = &payload[..len];
                let expected: Vec<Vec<u8>> =
                    profile.chunk(input).into_iter().map(Vec::from).collect();

                // Verify across multiple arbitrary streaming feed granularities (1, 3, 7, 19, 64, 513).
                for step in [1usize, 3, 7, 19, 64, 513] {
                    let mut chunker = StreamingChunker::new(profile);
                    let mut actual = Vec::new();
                    for piece in input.chunks(step) {
                        chunker.push(piece, |c| actual.push(c));
                    }
                    chunker.finish(|c| actual.push(c));
                    assert_eq!(
                        actual,
                        expected,
                        "mismatch for len={len}, step={step}, min={}, target={}, max={}",
                        profile.min(),
                        profile.target(),
                        profile.max()
                    );
                }

                // Verify `chunk_reader` too.
                let mut from_reader = Vec::new();
                let Ok(total) =
                    StreamingChunker::chunk_reader(profile, std::io::Cursor::new(input), |c| {
                        from_reader.push(c);
                        Ok(())
                    })
                else {
                    panic!("chunk_reader");
                };
                assert_eq!(total, len as u64);
                assert_eq!(from_reader, expected);
            }
        }

        // Also test production profile over a multi-chunk 5 MiB stream.
        let prod = ChunkerProfile::production_ref();
        let big = blake3_xof(b"streaming-prod-parity", 5 * 1024 * 1024 + 137);
        let expected_lens = prod.chunk_lengths(&big);
        let mut got_lens = Vec::new();
        let Ok(total) = StreamingChunker::chunk_reader(prod, std::io::Cursor::new(&big), |c| {
            got_lens.push(c.len());
            Ok(())
        }) else {
            panic!("prod chunk_reader");
        };
        assert_eq!(total, big.len() as u64);
        assert_eq!(got_lens, expected_lens);
    }
}
