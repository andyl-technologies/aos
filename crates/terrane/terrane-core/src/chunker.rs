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

/// Derives the canonical 256-word production gear table from `BLAKE3-XOF("terrane-gear-v1\0", 2048)`.
///
/// Entry `b` is the little-endian `u64` at byte offset `8 * b`.
#[must_use]
pub fn production_gear_table() -> [u64; 256] {
    static TABLE: OnceLock<[u64; 256]> = OnceLock::new();
    *TABLE.get_or_init(|| {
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

    /// Returns the canonical production chunker profile (`Terrane.Format.Gear.profile`).
    #[must_use]
    pub fn production() -> Self {
        Self {
            min: PRODUCTION_MIN,
            target: PRODUCTION_TARGET,
            max: PRODUCTION_MAX,
            mask_small: PRODUCTION_MASK_SMALL,
            mask_large: PRODUCTION_MASK_LARGE,
            gear: production_gear_table(),
        }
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

        let mut fp = 0u64;
        for (idx, &byte) in bytes.iter().enumerate().skip(self.min) {
            fp = self.roll(fp, byte);
            let len = idx + 1;
            if self.cuts_at(fp, len) {
                return Some(len);
            }
        }

        None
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
}
