//! Nix's canonical base32 alphabet and codec (`nix32`).
//!
//! Nix uses a 32-character lowercase alphabet omitting `e`, `o`, `t`, and `u`
//! to avoid accidental words and ambiguous glyphs, with little-endian bit
//! packing emitted most-significant digit first.

/// Nix's custom base32 alphabet (`0-9`, `a-z` omitting `e`, `o`, `t`, `u`).
pub const NIX_BASE32: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";

/// Exact length of a SHA-256 digest encoded in [`NIX_BASE32`].
pub const SHA256_NIX32_LENGTH: usize = 52;

/// Reports whether a single ASCII byte belongs to [`NIX_BASE32`].
#[must_use]
pub fn is_nix_base32_byte(byte: u8) -> bool {
    decode_digit(byte).is_some()
}

/// Reports whether `hash` is a 32-character Nix store hash in [`NIX_BASE32`].
#[must_use]
pub fn is_store_hash(hash: &str) -> bool {
    hash.len() == 32 && hash.bytes().all(is_nix_base32_byte)
}

/// Reports whether `value` is a 52-character SHA-256 digest in [`NIX_BASE32`].
#[must_use]
pub fn is_sha256_nix32(value: &str) -> bool {
    value.len() == SHA256_NIX32_LENGTH && value.bytes().all(is_nix_base32_byte)
}

/// Reports whether `name` is a valid Nix store object name (the portion after
/// `<32-char-hash>-`).
#[must_use]
pub fn is_valid_store_name(name: &str) -> bool {
    crate::store_path::is_valid_store_name(name)
}

/// Reports whether `entry` is a valid `<32-nix32-hash>-<name>` store basename.
#[must_use]
pub fn validate_store_entry_name(entry: &str) -> bool {
    let Some((hash, name)) = entry.split_once('-') else {
        return false;
    };
    is_store_hash(hash) && is_valid_store_name(name)
}

/// Reports whether `path` is a canonical `/nix/store/<32-nix32-hash>-<name>`
/// store object root (no trailing slash or nested path components).
#[must_use]
pub fn validate_store_path(path: &str) -> bool {
    crate::store_path::StorePathRef::parse_root(path).is_ok()
}

/// Reports whether `path` is a canonical path beneath a Nix store root,
/// `/nix/store/<32-nix32-hash>-<name>/<relative-path>`, with no empty, `.`, or
/// `..` segments.
#[must_use]
pub fn validate_store_subpath(path: &str) -> bool {
    crate::store_path::StorePathRef::parse_root_or_subpath(path)
        .is_ok_and(|parsed| parsed.subpath.is_some())
}

/// Encodes bytes in Nix's base32 variant: little-endian bit order,
/// most-significant digit first, using the [`NIX_BASE32`] alphabet.
///
/// Matches `nix hash convert --to nix32`.
#[must_use]
pub fn encode_nix_base32(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }

    let len = (bytes.len() * 8).div_ceil(5);
    let mut out = String::with_capacity(len);
    for n in (0..len).rev() {
        let bit = n * 5;
        let i = bit / 8;
        let j = bit % 8;
        let mut c = u16::from(bytes[i] >> j);
        if i + 1 < bytes.len() {
            c |= u16::from(bytes[i + 1]) << (8 - j);
        }
        out.push(char::from(NIX_BASE32[usize::from(c & 0x1f)]));
    }
    out
}

/// Decodes Nix's base32 variant (the inverse of [`encode_nix_base32`]).
///
/// Returns `None` for characters outside [`NIX_BASE32`], for an encoding whose
/// spare high bits are non-zero (which no valid Nix encoder produces), or for
/// a length that does not round-trip a whole number of bytes (e.g. lengths
/// `1, 3, 6, ...` where the top digit would have no byte to land in). The
/// output length is `encoded.len() * 5 / 8` bytes — pass a 52-character digest
/// to obtain the 32 bytes of a SHA-256 hash.
///
/// Never panics: every buffer index is bounds-checked rather than indexed
/// directly, so malformed or wrong-length input fails with `None`.
#[must_use]
pub fn decode_nix_base32(encoded: &str) -> Option<Vec<u8>> {
    if !encoded.is_ascii() {
        return None;
    }

    let len = encoded.len().checked_mul(5)? / 8;
    let mut out = vec![0_u8; len];

    for (n, byte) in encoded.bytes().rev().enumerate() {
        let digit = u16::from(decode_digit(byte)?);
        let bit = n.checked_mul(5)?;
        let i = bit / 8;
        let j = bit % 8;
        // The lowest (8 - j) bits land in byte i; the rest carry into i + 1.
        // A digit whose low bits have no byte (i >= len) is an invalid length,
        // and any non-zero carry past the end of `out` is non-zero spare bits.
        *out.get_mut(i)? |= (digit << j) as u8;
        let carry = (digit >> (8 - j)) as u8;
        if let Some(next) = out.get_mut(i + 1) {
            *next |= carry;
        } else if carry != 0 {
            return None;
        }
    }

    Some(out)
}

const fn decode_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'd' => Some(10 + (byte - b'a')),
        b'f'..=b'n' => Some(14 + (byte - b'f')),
        b'p'..=b's' => Some(23 + (byte - b'p')),
        b'v'..=b'z' => Some(27 + (byte - b'v')),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_digit_matches_alphabet_positions() {
        for (index, &byte) in NIX_BASE32.iter().enumerate() {
            assert_eq!(decode_digit(byte), Some(index as u8));
            assert!(is_nix_base32_byte(byte));
        }
        for rejected in *b"eotuAZ- " {
            assert_eq!(decode_digit(rejected), None);
            assert!(!is_nix_base32_byte(rejected));
        }
    }

    #[test]
    fn nix_base32_matches_stock_nix_hash_convert() {
        let bytes: [u8; 20] = [
            0x80, 0x0d, 0x59, 0xcf, 0xcd, 0x3c, 0x05, 0xe9, 0x00, 0xcb, 0x4e, 0x21, 0x4b, 0xe4,
            0x8f, 0x6b, 0x88, 0x6a, 0x08, 0xdf,
        ];
        assert_eq!(
            encode_nix_base32(&bytes),
            "vw46m23bizj4n8afrc0fj19wrp7mj3c0"
        );
    }

    #[test]
    fn decode_roundtrips_all_byte_lengths_and_rejects_malformed() {
        for n in 0_u8..=40 {
            let bytes: Vec<u8> = (0..n).map(|b| b.wrapping_mul(7).wrapping_add(3)).collect();
            let encoded = encode_nix_base32(&bytes);
            assert_eq!(
                decode_nix_base32(&encoded).as_deref(),
                Some(bytes.as_slice()),
                "round-trip failed at {n} bytes",
            );
        }

        for len in 0..80 {
            let input = "1".repeat(len);
            let _ = decode_nix_base32(&input);
        }
        assert!(decode_nix_base32("1").is_none());
        assert!(decode_nix_base32("111").is_none());
        assert!(decode_nix_base32("é").is_none());
    }

    #[test]
    fn validate_store_path_and_subpath_enforce_canonical_grammar() {
        let valid_root = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-foo-1.2+bar_baz=qux";
        assert!(validate_store_path(valid_root));
        assert!(!validate_store_subpath(valid_root));

        let valid_sub = "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-foo/bin/tool";
        assert!(!validate_store_path(valid_sub));
        assert!(validate_store_subpath(valid_sub));

        for invalid in [
            "",
            "/tmp/0123456789abcdfghijklmnpqrsvwxyz-foo",
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz",
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-",
            "/nix/store/0123456789abcdfghijklmnpqrsvwxy-foo",
            "/nix/store/e123456789abcdfghijklmnpqrsvwxyz-foo",
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-foo/",
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-foo/bin/../etc",
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-foo/./bin",
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-foo//bin",
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-bad name",
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-.",
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-..",
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-.-foo",
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-..-foo",
        ] {
            assert!(!validate_store_path(invalid), "path should fail: {invalid}");
            assert!(
                !validate_store_subpath(invalid),
                "subpath should fail: {invalid}"
            );
        }
    }

    #[test]
    fn is_sha256_nix32_checks_length_and_alphabet() {
        let encoded = encode_nix_base32(&[0x5a_u8; 32]);
        assert_eq!(encoded.len(), 52);
        assert!(is_sha256_nix32(&encoded));
        assert!(!is_sha256_nix32(&encoded[..51]));
        assert!(!is_sha256_nix32(&format!("e{}", &encoded[1..])));
    }
}
