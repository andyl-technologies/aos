//! Constant-time byte comparison primitives.
//!
//! These helpers prevent timing side channels when comparing MACs, CSRF tokens,
//! shared secrets, and cryptographic digests without pulling in external
//! dependencies or using `unsafe` code. They compile cleanly on native and
//! WebAssembly targets.

use core::hint::black_box;

/// Compares two byte slices in constant time with respect to their contents.
///
/// Returns `false` immediately when `a.len() != b.len()`. Use this helper when
/// both lengths are fixed or public (for example, 32-byte HMAC tags or
/// fixed-length hex digests). When comparing variable-length secrets where an
/// early length rejection is undesirable, prefer [`constant_time_secret_eq`].
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }

    let mut diff = 0_u8;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        diff |= lhs ^ rhs;
    }

    black_box(diff) == 0
}

/// Compares two secret byte slices without early-returning on a length mismatch
/// before scanning the buffers.
///
/// Folds `a.len() ^ b.len()` into the difference accumulator and scans
/// `0..max(a.len(), b.len())` bytes without short-circuiting, returning `true`
/// if and only if `a == b`. Empty slices are handled without panicking (`&[] ==
/// &[]` returns `true`; callers that must fail closed on an unconfigured empty
/// secret should reject empty expected secrets explicitly).
///
/// Runtime scales linearly with `max(a.len(), b.len())`, so guesses shorter
/// than a fixed-length secret perform the same number of byte operations as a
/// full-length comparison.
#[must_use]
pub fn constant_time_secret_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();

    for index in 0..max_len {
        let lhs = if index < a.len() { a[index] } else { 0 };
        let rhs = if index < b.len() { b[index] } else { 0 };
        diff |= usize::from(lhs ^ rhs);
    }

    black_box(diff) == 0
}

/// Compares two byte slices in constant time with branchless ASCII
/// case-insensitive folding.
///
/// ASCII uppercase letters `A..=Z` are normalized to `a..=z` before XORing so
/// mixed-case hexadecimal digests and case-insensitive ASCII tokens can be
/// verified without data-dependent branches. Returns `false` immediately when
/// `a.len() != b.len()`.
#[must_use]
pub fn constant_time_eq_ascii_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }

    let mut diff = 0_u8;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        diff |= fold_ascii_lower(lhs) ^ fold_ascii_lower(rhs);
    }

    black_box(diff) == 0
}

/// Normalizes ASCII uppercase bytes (`A..=Z`) to lowercase (`a..=z`) without
/// data-dependent branches.
#[inline]
const fn fold_ascii_lower(byte: u8) -> u8 {
    #[allow(clippy::manual_range_contains)]
    let is_upper = ((byte >= b'A') & (byte <= b'Z')) as u8;
    byte | (is_upper << 5)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_handles_equal_differing_and_mismatched_lengths() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-tokeN"));
        assert!(!constant_time_eq(b"secret-token", b"Secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-toke"));
        assert!(!constant_time_eq(b"", b"x"));
        assert!(!constant_time_eq(b"x", b""));
    }

    #[test]
    fn constant_time_secret_eq_handles_empty_equal_and_mismatched_slices() {
        assert!(constant_time_secret_eq(b"", b""));
        assert!(constant_time_secret_eq(b"token-123", b"token-123"));
        assert!(!constant_time_secret_eq(b"token-123", b"token-124"));
        assert!(!constant_time_secret_eq(b"token-123", b"token-12"));
        assert!(!constant_time_secret_eq(b"token-12", b"token-123"));
        assert!(!constant_time_secret_eq(b"token-123", b""));
        assert!(!constant_time_secret_eq(b"", b"token-123"));
        // Trailing NUL byte must not match shorter slice padded with 0.
        assert!(!constant_time_secret_eq(b"abc", b"abc\0"));
        assert!(!constant_time_secret_eq(b"abc\0", b"abc"));
    }

    #[test]
    fn constant_time_eq_ascii_case_folds_ascii_only() {
        assert!(constant_time_eq_ascii_case(b"", b""));
        assert!(constant_time_eq_ascii_case(
            b"deadbeef0123",
            b"DEADBEEF0123"
        ));
        assert!(constant_time_eq_ascii_case(b"abcXYZ", b"ABCxyz"));
        assert!(!constant_time_eq_ascii_case(
            b"deadbeef0123",
            b"deadbeef0124"
        ));
        assert!(!constant_time_eq_ascii_case(
            b"deadbeef0123",
            b"eeadbeef0123"
        ));
        assert!(!constant_time_eq_ascii_case(b"deadbeef", b"deadbee"));
        // Characters adjacent to A..=Z (`@` = 0x40, `[` = 0x5B) must not fold.
        assert!(!constant_time_eq_ascii_case(b"@", b"`"));
        assert!(!constant_time_eq_ascii_case(b"[", b"{"));
    }
}
