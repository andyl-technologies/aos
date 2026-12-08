//! Nix base-32 encoding and decoding (`Terrane.Nix.Base32`).
//!
//! Nix writes digests in its own 32-character alphabet
//! `0123456789abcdfghijklmnpqrsvwxyz` (lowercase ASCII digits and letters
//! omitting `e`, `o`, `t`, and `u`).
//!
//! Digest bytes are interpreted as a single unsigned integer in **little-endian**
//! byte order and formatted in base 32 **most-significant digit first**, using
//! `encoded_len(size) = (8 * size + 4) / 5` characters:
//!
//! ```text
//! bytes  00 00 ... 00 (32 bytes) -> 0000000000000000000000000000000000000000000000000000
//! bytes  01 00 ... 00            -> 0000000000000000000000000000000000000000000000000001
//! bytes  00 00 ... 80            -> 1000000000000000000000000000000000000000000000000000
//! ```
//!
//! [`decode`] is strict: it rejects wrong lengths, characters outside the
//! alphabet (including uppercase), and non-zero leftover top bits so every
//! digest has a single canonical text form.

/// The Nix base-32 alphabet in ascending value order (`0`..`31`).
pub const ALPHABET: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";

/// Returns the number of Nix base-32 characters required to encode a digest of
/// `size` bytes (`Terrane.Nix.Base32.length`).
#[must_use]
pub const fn encoded_len(size: usize) -> usize {
    (8 * size).div_ceil(5)
}

/// Returns the numeric value (`0..=31`) of a Nix base-32 byte, or `None` if
/// outside the alphabet (`Terrane.Nix.Base32.value`).
#[must_use]
pub const fn char_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'd' => Some(c - b'a' + 10),
        b'f'..=b'n' => Some(c - b'f' + 14),
        b'p'..=b's' => Some(c - b'p' + 23),
        b'v'..=b'z' => Some(c - b'v' + 27),
        _ => None,
    }
}

/// Returns whether `c` belongs to the Nix base-32 alphabet
/// (`Terrane.Nix.Base32.isChar`).
#[must_use]
pub const fn is_char(c: u8) -> bool {
    char_value(c).is_some()
}

/// Encodes `digest` bytes into canonical Nix base-32 ASCII bytes
/// (`Terrane.Nix.Base32.encode`).
#[must_use]
pub fn encode(digest: &[u8]) -> Vec<u8> {
    let out_len = encoded_len(digest.len());
    let mut out = vec![0u8; out_len];

    for digit_idx in 0..out_len {
        let bit_pos = digit_idx * 5;
        let byte_idx = bit_pos / 8;
        let bit_off = bit_pos % 8;

        let low = if byte_idx < digest.len() {
            digest[byte_idx] >> bit_off
        } else {
            0
        };
        let high = if bit_off > 3 && byte_idx + 1 < digest.len() {
            digest[byte_idx + 1] << (8 - bit_off)
        } else {
            0
        };
        let digit = usize::from((low | high) & 0x1F);
        out[out_len - 1 - digit_idx] = ALPHABET[digit];
    }

    out
}

/// Encodes `digest` bytes into a canonical Nix base-32 UTF-8 [`String`].
#[must_use]
pub fn encode_string(digest: &[u8]) -> String {
    let bytes = encode(digest);
    // All bytes come directly from `ALPHABET`, which is pure ASCII.
    String::from_utf8(bytes).unwrap_or_default()
}

/// Decodes Nix base-32 `text` into a digest of exactly `size` bytes
/// (`Terrane.Nix.Base32.decode`).
///
/// Returns `None` if `text.len() != encoded_len(size)`, if any byte is outside
/// [`ALPHABET`], or if any unused top bit above `8 * size` bits is non-zero.
#[must_use]
pub fn decode(size: usize, text: &[u8]) -> Option<Vec<u8>> {
    let expected_len = encoded_len(size);
    if text.len() != expected_len {
        return None;
    }

    let mut out = vec![0u8; size];

    for digit_idx in 0..expected_len {
        let ch = text[expected_len - 1 - digit_idx];
        let digit = char_value(ch)?;

        let bit_pos = digit_idx * 5;
        let byte_idx = bit_pos / 8;
        let bit_off = bit_pos % 8;

        if byte_idx >= size {
            if digit != 0 {
                return None;
            }
            continue;
        }

        out[byte_idx] |= digit << bit_off;

        if bit_off > 3 {
            let overflow = digit >> (8 - bit_off);
            if byte_idx + 1 < size {
                out[byte_idx + 1] |= overflow;
            } else if overflow != 0 {
                return None;
            }
        }
    }

    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_examples_and_top_bit_check() {
        let zeros = [0u8; 32];
        assert_eq!(encode(&zeros), vec![b'0'; 52]);
        assert_eq!(decode(32, &[b'0'; 52]), Some(zeros.to_vec()));

        let mut low_one = [0u8; 32];
        low_one[0] = 0x01;
        let mut expected_low = vec![b'0'; 52];
        expected_low[51] = b'1';
        assert_eq!(encode(&low_one), expected_low);
        assert_eq!(decode(32, &expected_low), Some(low_one.to_vec()));

        let mut top_bit = [0u8; 32];
        top_bit[31] = 0x80;
        let mut expected_top = vec![b'0'; 52];
        expected_top[0] = b'1';
        assert_eq!(encode(&top_bit), expected_top);
        assert_eq!(decode(32, &expected_top), Some(top_bit.to_vec()));

        // Digit `2` in top character sets bit 256 -> overflow for 32-byte digest.
        let mut overflow = vec![b'0'; 52];
        overflow[0] = b'2';
        assert_eq!(decode(32, &overflow), None);

        // Forbidden characters e, o, t, u and uppercase rejected.
        for &bad in b"eotuA" {
            assert!(!is_char(bad));
        }
    }
}
