//! Fallible OS/WebCrypto CSPRNG random-byte and nonce helpers.
//!
//! All helpers draw directly from [`rand::rngs::OsRng`] through
//! [`rand::TryRngCore::try_fill_bytes`], so entropy failures return a typed
//! [`NonceError`] instead of panicking. Temporary random byte buffers used to
//! produce encoded hex or base64url strings are zeroized before returning.
//!
//! On native targets `OsRng` reads from the operating system CSPRNG. On
//! `wasm32-unknown-unknown` it routes through `getrandom` 0.3's `wasm_js`
//! backend (`crypto.getRandomValues`).

use std::collections::BTreeSet;

use aos_core::digest::encode_hex;
use aos_core::encoding::encode_base64url;
use rand::TryRngCore as _;
use rand::rngs::OsRng;
use thiserror::Error;
use zeroize::Zeroize as _;

const UNIQUE_NONCE_MAX_ATTEMPTS: usize = 8;

/// Errors returned while generating CSPRNG random bytes or nonces.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum NonceError {
    /// The platform CSPRNG failed to supply random bytes.
    #[error("CSPRNG entropy source unavailable")]
    EntropyUnavailable,

    /// Repeated random draws all collided with already-seen nonces.
    #[error("could not allocate a unique random nonce")]
    DuplicateExhausted,
}

/// Fills `dest` with cryptographically secure random bytes from the platform
/// CSPRNG.
///
/// # Errors
///
/// Returns [`NonceError::EntropyUnavailable`] if the OS or WebCrypto CSPRNG
/// reports an error.
pub fn try_fill_random_bytes(dest: &mut [u8]) -> Result<(), NonceError> {
    OsRng
        .try_fill_bytes(dest)
        .map_err(|_| NonceError::EntropyUnavailable)
}

/// Generates a fixed-size array of `N` cryptographically secure random bytes.
///
/// # Errors
///
/// Returns [`NonceError::EntropyUnavailable`] if the platform CSPRNG fails.
pub fn try_random_bytes<const N: usize>() -> Result<[u8; N], NonceError> {
    let mut bytes = [0_u8; N];
    try_fill_random_bytes(&mut bytes)?;
    Ok(bytes)
}

/// Generates `N` CSPRNG bytes and encodes them as `2 * N` lowercase hexadecimal
/// characters.
///
/// # Errors
///
/// Returns [`NonceError::EntropyUnavailable`] if the platform CSPRNG fails.
pub fn try_random_hex_fixed<const N: usize>() -> Result<String, NonceError> {
    let mut bytes = try_random_bytes::<N>()?;
    let encoded = encode_hex(&bytes);
    bytes.zeroize();
    Ok(encoded)
}

/// Generates `byte_len` CSPRNG bytes and encodes them as `2 * byte_len`
/// lowercase hexadecimal characters.
///
/// # Errors
///
/// Returns [`NonceError::EntropyUnavailable`] if the platform CSPRNG fails.
pub fn try_random_hex(byte_len: usize) -> Result<String, NonceError> {
    let mut bytes = vec![0_u8; byte_len];
    try_fill_random_bytes(&mut bytes)?;
    let encoded = encode_hex(&bytes);
    bytes.zeroize();
    Ok(encoded)
}

/// Generates `N` CSPRNG bytes and encodes them as canonical unpadded base64url.
///
/// # Errors
///
/// Returns [`NonceError::EntropyUnavailable`] if the platform CSPRNG fails.
pub fn try_random_base64url_fixed<const N: usize>() -> Result<String, NonceError> {
    let mut bytes = try_random_bytes::<N>()?;
    let encoded = encode_base64url(&bytes);
    bytes.zeroize();
    Ok(encoded)
}

/// Generates a fresh lowercase hexadecimal nonce of `N` random bytes that is
/// not yet present in `seen`, recording the returned value in `seen`.
///
/// # Errors
///
/// Returns [`NonceError::EntropyUnavailable`] if the platform CSPRNG fails, or
/// [`NonceError::DuplicateExhausted`] if `8` consecutive draws collide with
/// entries in `seen`.
pub fn try_unique_random_hex<const N: usize>(
    seen: &mut BTreeSet<String>,
) -> Result<String, NonceError> {
    for _ in 0..UNIQUE_NONCE_MAX_ATTEMPTS {
        let nonce = try_random_hex_fixed::<N>()?;
        if seen.insert(nonce.clone()) {
            return Ok(nonce);
        }
    }
    Err(NonceError::DuplicateExhausted)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use aos_core::digest::is_lower_hex_len;

    use super::*;

    #[test]
    fn generates_distinct_lowercase_hex_and_base64url_nonces() {
        let a = try_random_hex_fixed::<32>().unwrap();
        let b = try_random_hex_fixed::<32>().unwrap();
        assert!(is_lower_hex_len(&a, 64));
        assert!(is_lower_hex_len(&b, 64));
        assert_ne!(a, b);

        let dynamic = try_random_hex(16).unwrap();
        assert!(is_lower_hex_len(&dynamic, 32));

        let b64u = try_random_base64url_fixed::<32>().unwrap();
        assert_eq!(b64u.len(), 43);
        assert!(!b64u.contains('='));
    }

    #[test]
    fn unique_random_hex_records_nonce_in_seen_set() {
        let mut seen = BTreeSet::new();
        let first = try_unique_random_hex::<32>(&mut seen).unwrap();
        let second = try_unique_random_hex::<32>(&mut seen).unwrap();
        assert_ne!(first, second);
        assert!(seen.contains(&first));
        assert!(seen.contains(&second));
    }
}
