//! Canonical CBOR commit layout, signing preimage, and strict RFC 8032 Ed25519
//! verification (`Terrane.Format.Commit`).
//!
//! # Wire format
//!
//! ```text
//! commit    = [tree, [parent, ...], author, time, message, tokenId, signerKey, signature]
//! tree      = bytes (32)   root node identifier of the commit's directory
//! parent    = bytes (32)   parent commit identifier; order is preserved
//! author    = text         UTF-8 subject of the authoring token
//! time      = uint         Unix timestamp in seconds
//! message   = text         UTF-8 commit message
//! tokenId   = bytes (32)   identifier of the authoring token
//! signerKey = bytes        public key bytes (32 bytes for Ed25519)
//! signature = bytes        signature bytes (64 bytes for Ed25519)
//! ```
//!
//! The signed [`preimage`] prefixes `"terrane-commit-v1\0"` to the canonical
//! CBOR encoding of the 7-item array (all fields except `signature`). Because
//! the commit identity hashes `"terrane-commit-v1\0"` followed by the 8-item
//! array, the signing preimage and commit identity preimage never collide.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::{Digest, Kind};
use terrane_core::history::Commit;
use terrane_core::ident::object_id;

use crate::error::FormatError;

/// A stored commit whose tree is referenced by its 32-byte root node [`Digest`]
/// (`Terrane.Format.Commit.Commit`).
pub type StoredCommit = Commit<Digest, Digest>;

/// Byte length of an Ed25519 public key (and secret seed).
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Byte length of an Ed25519 signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;

fn covered_fields(commit: &StoredCommit) -> Vec<CborValue> {
    let parents = commit
        .parents
        .iter()
        .map(|parent| CborValue::Bytes(parent.as_bytes().to_vec()))
        .collect();

    vec![
        CborValue::Bytes(commit.tree.as_bytes().to_vec()),
        CborValue::Array(parents),
        CborValue::text_from_str(&commit.author),
        CborValue::Uint(commit.time),
        CborValue::text_from_str(&commit.message),
        CborValue::Bytes(commit.token.as_bytes().to_vec()),
        CborValue::Bytes(commit.signer.clone()),
    ]
}

/// Converts a [`StoredCommit`] into its canonical 8-item [`CborValue`].
#[must_use]
pub fn commit_to_cbor(commit: &StoredCommit) -> CborValue {
    let mut items = covered_fields(commit);
    items.push(CborValue::Bytes(commit.signature.clone()));
    CborValue::Array(items)
}

/// Decodes a [`StoredCommit`] from a canonical [`CborValue`].
///
/// # Errors
///
/// Returns [`FormatError::InvalidLayout`] if the array shape or digest lengths
/// are wrong, or [`FormatError::InvalidUtf8`] if `author` or `message` is not
/// valid UTF-8.
pub fn commit_from_cbor(value: &CborValue) -> Result<StoredCommit, FormatError> {
    let items = value
        .as_array()
        .ok_or(FormatError::InvalidLayout { kind: "commit" })?;
    if items.len() != 8 {
        return Err(FormatError::InvalidLayout { kind: "commit" });
    }

    let tree_bytes = items[0]
        .as_bytes()
        .ok_or(FormatError::InvalidLayout { kind: "commit" })?;
    let tree =
        Digest::try_from(tree_bytes).map_err(|_| FormatError::InvalidLayout { kind: "commit" })?;

    let raw_parents = items[1]
        .as_array()
        .ok_or(FormatError::InvalidLayout { kind: "commit" })?;
    let mut parents = Vec::with_capacity(raw_parents.len());
    for raw_parent in raw_parents {
        let parent_bytes = raw_parent
            .as_bytes()
            .ok_or(FormatError::InvalidLayout { kind: "commit" })?;
        let parent = Digest::try_from(parent_bytes)
            .map_err(|_| FormatError::InvalidLayout { kind: "commit" })?;
        parents.push(parent);
    }

    let author = items[2]
        .read_utf8_text()
        .map_err(|_| FormatError::InvalidUtf8 {
            field: "commit.author",
        })?
        .to_owned();
    let time = items[3]
        .as_uint()
        .ok_or(FormatError::InvalidLayout { kind: "commit" })?;
    let message = items[4]
        .read_utf8_text()
        .map_err(|_| FormatError::InvalidUtf8 {
            field: "commit.message",
        })?
        .to_owned();

    let token_bytes = items[5]
        .as_bytes()
        .ok_or(FormatError::InvalidLayout { kind: "commit" })?;
    let token =
        Digest::try_from(token_bytes).map_err(|_| FormatError::InvalidLayout { kind: "commit" })?;

    let signer = items[6]
        .as_bytes()
        .ok_or(FormatError::InvalidLayout { kind: "commit" })?
        .to_vec();
    let signature = items[7]
        .as_bytes()
        .ok_or(FormatError::InvalidLayout { kind: "commit" })?
        .to_vec();

    Ok(Commit {
        tree,
        parents,
        author,
        time,
        message,
        token,
        signer,
        signature,
    })
}

/// Encodes `commit` into canonical CBOR bytes (`Terrane.Format.Commit.encode`).
///
/// # Errors
///
/// Returns [`FormatError::Cbor`] if encoding fails.
pub fn encode_commit(commit: &StoredCommit) -> Result<Vec<u8>, FormatError> {
    Ok(cbor_encode(&commit_to_cbor(commit))?)
}

/// Decodes canonical CBOR bytes into a [`StoredCommit`] (`Terrane.Format.Commit.decode`).
///
/// # Errors
///
/// Returns [`FormatError`] on any CBOR, layout, digest-length, or UTF-8 violation.
pub fn decode_commit(bytes: &[u8]) -> Result<StoredCommit, FormatError> {
    let value = cbor_decode(bytes)?;
    commit_from_cbor(&value)
}

/// Computes the domain-separated commit identifier (`Terrane.Format.Commit.id`).
///
/// # Errors
///
/// Returns [`FormatError`] if encoding fails.
pub fn commit_id(commit: &StoredCommit) -> Result<Digest, FormatError> {
    Ok(object_id(Kind::Commit, &encode_commit(commit)?))
}

/// Computes the domain-separated signing preimage for `commit`
/// (`Terrane.Format.Commit.preimage`): `"terrane-commit-v1\0"` followed by the
/// canonical CBOR 7-item array of all fields except `signature`.
///
/// # Errors
///
/// Returns [`FormatError::Cbor`] if encoding the 7-item array fails.
pub fn preimage(commit: &StoredCommit) -> Result<Vec<u8>, FormatError> {
    let unsigned = CborValue::Array(covered_fields(commit));
    let encoded = cbor_encode(&unsigned)?;
    let domain = Kind::Commit.domain_bytes();

    let mut out = Vec::with_capacity(domain.len() + 1 + encoded.len());
    out.extend_from_slice(domain);
    out.push(0x00);
    out.extend_from_slice(&encoded);
    Ok(out)
}

/// Returns whether `commit` carries Ed25519-sized key (32 bytes) and signature
/// (64 bytes) fields (`Terrane.Format.Commit.ed25519Sized`).
#[must_use]
pub fn ed25519_sized(commit: &StoredCommit) -> bool {
    commit.signer.len() == ED25519_PUBLIC_KEY_LEN && commit.signature.len() == ED25519_SIGNATURE_LEN
}

/// Signature scheme interface for commit signing and verification
/// (`Terrane.Format.Commit.Scheme`).
pub trait SignatureScheme {
    /// Derives the public key bytes corresponding to `secret`.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKeyMaterial`] if `secret` is malformed.
    fn public_key(&self, secret: &[u8]) -> Result<Vec<u8>, FormatError>;

    /// Produces a signature over `message` using `secret`.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidKeyMaterial`] if `secret` is malformed.
    fn sign(&self, secret: &[u8], message: &[u8]) -> Result<Vec<u8>, FormatError>;

    /// Verifies `signature` over `message` under `public_key`.
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool;
}

/// Production strict RFC 8032 Ed25519 signature scheme (`Terrane.Format.Commit.Scheme.Ed25519Strict`).
///
/// Enforces exact 32-byte public keys and 64-byte signatures, rejects weak /
/// small-order public key points `A` and signature points `R`, rejects
/// non-canonical compressed point encodings, and rejects non-canonical
/// signature scalars `S >= L` via [`VerifyingKey::verify_strict`].
#[derive(Debug, Default, Clone, Copy)]
pub struct Ed25519StrictScheme;

impl SignatureScheme for Ed25519StrictScheme {
    fn public_key(&self, secret: &[u8]) -> Result<Vec<u8>, FormatError> {
        let seed: [u8; ED25519_PUBLIC_KEY_LEN] =
            secret
                .try_into()
                .map_err(|_| FormatError::InvalidKeyMaterial {
                    reason: "Ed25519 secret key seed must be 32 bytes",
                })?;
        let signing_key = SigningKey::from_bytes(&seed);
        Ok(signing_key.verifying_key().to_bytes().to_vec())
    }

    fn sign(&self, secret: &[u8], message: &[u8]) -> Result<Vec<u8>, FormatError> {
        let seed: [u8; ED25519_PUBLIC_KEY_LEN] =
            secret
                .try_into()
                .map_err(|_| FormatError::InvalidKeyMaterial {
                    reason: "Ed25519 secret key seed must be 32 bytes",
                })?;
        let signing_key = SigningKey::from_bytes(&seed);
        Ok(signing_key.sign(message).to_bytes().to_vec())
    }

    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let Ok(pk_bytes): Result<[u8; ED25519_PUBLIC_KEY_LEN], _> = public_key.try_into() else {
            return false;
        };
        let Ok(sig_bytes): Result<[u8; ED25519_SIGNATURE_LEN], _> = signature.try_into() else {
            return false;
        };
        let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_bytes) else {
            return false;
        };
        // Reject small-order public key points explicitly in addition to `verify_strict`.
        if verifying_key.is_weak() {
            return false;
        }
        let sig = Signature::from_bytes(&sig_bytes);
        verifying_key.verify_strict(message, &sig).is_ok()
    }
}

/// Signs `commit` using `scheme` and `secret` (`Terrane.Format.Commit.sign`).
///
/// Sets `signer` to `scheme.public_key(secret)`, computes [`preimage`], and
/// sets `signature` to the resulting signature. Any prior `signature` is ignored.
///
/// # Errors
///
/// Returns [`FormatError`] if key derivation, preimage encoding, or signing fails.
pub fn sign_commit<S: SignatureScheme>(
    scheme: &S,
    secret: &[u8],
    commit: &StoredCommit,
) -> Result<StoredCommit, FormatError> {
    let mut signed = commit.clone();
    signed.signer = scheme.public_key(secret)?;
    let msg = preimage(&signed)?;
    signed.signature = scheme.sign(secret, &msg)?;
    Ok(signed)
}

/// Verifies `commit`'s signature under `scheme` (`Terrane.Format.Commit.verify`).
///
/// # Errors
///
/// Returns [`FormatError`] if encoding the commit's [`preimage`] fails.
pub fn verify_commit<S: SignatureScheme>(
    scheme: &S,
    commit: &StoredCommit,
) -> Result<bool, FormatError> {
    let msg = preimage(commit)?;
    Ok(scheme.verify(&commit.signer, &msg, &commit.signature))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_commit() -> StoredCommit {
        Commit {
            tree: Digest::new([0x11; 32]),
            parents: vec![Digest::new([0x22; 32])],
            author: "alice@example.org".to_owned(),
            time: 1_700_000_000,
            message: "initial import".to_owned(),
            token: Digest::new([0x33; 32]),
            signer: Vec::new(),
            signature: Vec::new(),
        }
    }

    #[test]
    fn ed25519_strict_round_trip_and_tamper_rejection() {
        let secret = [0x42u8; 32];
        let scheme = Ed25519StrictScheme;
        let base = sample_commit();

        let Ok(signed) = sign_commit(&scheme, &secret, &base) else {
            panic!("sign_commit");
        };
        assert!(ed25519_sized(&signed));
        assert_eq!(verify_commit(&scheme, &signed), Ok(true));

        let Ok(encoded) = encode_commit(&signed) else {
            panic!("encode_commit");
        };
        let Ok(decoded) = decode_commit(&encoded) else {
            panic!("decode_commit");
        };
        assert_eq!(decoded, signed);
        assert_eq!(verify_commit(&scheme, &decoded), Ok(true));

        // Modifying any signed field invalidates verification.
        let mut tampered = signed.clone();
        tampered.message.push('!');
        assert_eq!(verify_commit(&scheme, &tampered), Ok(false));

        // Signing preimage and commit identity preimage never coincide.
        let Ok(signed_preimage) = preimage(&signed) else {
            panic!("preimage");
        };
        let mut identity_preimage = Kind::Commit.domain_bytes().to_vec();
        identity_preimage.push(0x00);
        identity_preimage.extend_from_slice(&encoded);
        assert_ne!(signed_preimage, identity_preimage);
    }

    #[test]
    fn ed25519_strict_rejects_small_order_malleable_and_wrong_lengths() {
        let scheme = Ed25519StrictScheme;
        let secret = [0x07u8; 32];
        let Ok(signed) = sign_commit(&scheme, &secret, &sample_commit()) else {
            panic!("sign");
        };

        // 1. All-zero / identity small-order public key and small-order R (order-1 point: 0x01 || 0..0).
        let mut small_order_zero = signed.clone();
        small_order_zero.signer = vec![0x00; 32];
        assert_eq!(verify_commit(&scheme, &small_order_zero), Ok(false));

        let mut identity_point = vec![0x00; 32];
        identity_point[0] = 0x01;
        let mut small_order_id = signed.clone();
        small_order_id.signer = identity_point.clone();
        small_order_id.signature = [identity_point.as_slice(), &[0x00; 32]].concat();
        assert_eq!(verify_commit(&scheme, &small_order_id), Ok(false));

        // 2. Malleable signature with S >= L (add subgroup order L to S).
        // L = 2^252 + 27742317777372353535851937790883648493 (little-endian).
        const L_LE: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let mut malleable = signed.clone();
        let mut carry = 0u16;
        for (sig_byte, l_byte) in malleable.signature[32..].iter_mut().zip(L_LE.iter()) {
            let sum = u16::from(*sig_byte) + u16::from(*l_byte) + carry;
            *sig_byte = (sum & 0xFF) as u8;
            carry = sum >> 8;
        }
        assert_eq!(verify_commit(&scheme, &malleable), Ok(false));

        // 3. Wrong-length public key and wrong-length signature.
        let mut short_key = signed.clone();
        short_key.signer.pop();
        assert!(!ed25519_sized(&short_key));
        assert_eq!(verify_commit(&scheme, &short_key), Ok(false));

        let mut short_sig = signed.clone();
        short_sig.signature.pop();
        assert!(!ed25519_sized(&short_sig));
        assert_eq!(verify_commit(&scheme, &short_sig), Ok(false));

        assert!(scheme.public_key(&[0u8; 31]).is_err());
        assert!(scheme.sign(&[0u8; 33], b"msg").is_err());
    }
}
