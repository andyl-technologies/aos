//! Strict pure-Rust, `wasm32`-clean Ed25519 OpenSSH SSHSIG verification and signing.
//!
//! OpenSSH SSHSIG armored signatures encode the following wire structure:
//!
//! ```text
//! -----BEGIN SSH SIGNATURE-----
//! <base64(
//!   byte[6]  "SSHSIG"
//!   uint32   version (1)
//!   string   public key blob   = string "ssh-ed25519" + string key(32)
//!   string   namespace
//!   string   reserved          = "" (must be empty)
//!   string   hash algorithm    = "sha512" | "sha256"
//!   string   signature blob    = string "ssh-ed25519" + string sig(64)
//! )>
//! -----END SSH SIGNATURE-----
//! ```
//!
//! The Ed25519 signature covers:
//!
//! ```text
//! "SSHSIG" || string(namespace) || string("") || string(hash_alg) || string(H(payload))
//! ```
//!
//! Trusted keys use AOS's canonical `name:Ed25519:<base64>` representation,
//! where `<base64>` encodes the full SSH wire public-key blob.
//!
//! This crate enforces strict canonical framing:
//! - Exact `-----BEGIN SSH SIGNATURE-----` and `-----END SSH SIGNATURE-----`
//!   delimiters with no leading or trailing non-whitespace content.
//! - Empty `reserved` field.
//! - Zero trailing bytes in the outer SSHSIG blob, inner public-key blob, and
//!   inner signature blob.
//! - Exact `Ed25519` algorithm tag on named trusted-key lines.

#![forbid(unsafe_code)]

use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use sha2::{Digest as _, Sha256, Sha512};
use thiserror::Error;

mod armor;
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
mod wire;

pub use wire::{decode_ed25519_key_blob, ed25519_key_blob};

use armor::{encode_armor_blob, extract_strict_armor_body};
use wire::{KEY_TYPE, decode_ed25519_sig_blob, read_string, read_u32, take, write_string};

const MAGIC: &[u8; 6] = b"SSHSIG";
const TRUSTED_ALGORITHM: &str = "Ed25519";

/// Errors returned while parsing, validating, or verifying SSHSIG artifacts.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum SshSigError {
    /// Armor delimiters were missing, duplicated, empty, or had trailing data.
    #[error("malformed SSH signature armor: {reason}")]
    MalformedArmor {
        /// Specific framing violation.
        reason: &'static str,
    },

    /// Base64 decoding of an armored signature or key blob failed.
    #[error("invalid base64 in {context}")]
    InvalidBase64 {
        /// Label identifying which base64 field failed.
        context: &'static str,
    },

    /// Wire payload ended before an expected field completed.
    #[error("truncated SSH wire data while reading {field}")]
    Truncated {
        /// Wire field name.
        field: &'static str,
    },

    /// Unconsumed trailing bytes remained after parsing a wire structure.
    #[error("unexpected trailing bytes in {context}")]
    TrailingBytes {
        /// Wire structure containing extra bytes.
        context: &'static str,
    },

    /// SSHSIG header did not start with `b"SSHSIG"`.
    #[error("bad SSHSIG magic")]
    BadMagic,

    /// SSHSIG version was not `1`.
    #[error("unsupported SSHSIG version {version}")]
    UnsupportedVersion {
        /// Encountered version number.
        version: u32,
    },

    /// SSHSIG `reserved` field was non-empty.
    #[error("SSHSIG reserved field must be empty")]
    NonEmptyReserved,

    /// A UTF-8 text field inside the SSHSIG blob was not valid UTF-8.
    #[error("SSHSIG {field} is not valid UTF-8")]
    InvalidUtf8 {
        /// Wire field name.
        field: &'static str,
    },

    /// Public key or signature algorithm inside the SSH wire blob was not `ssh-ed25519`.
    #[error("unsupported {kind} type '{found}'")]
    UnsupportedWireType {
        /// Whether this was a public key or signature blob.
        kind: &'static str,
        /// Encountered algorithm identifier.
        found: String,
    },

    /// Raw Ed25519 key or signature byte slice had the wrong length.
    #[error("Ed25519 {kind} must be {expected} bytes, got {actual}")]
    InvalidByteLength {
        /// Whether this was a public key or signature.
        kind: &'static str,
        /// Expected exact byte length.
        expected: usize,
        /// Observed byte length.
        actual: usize,
    },

    /// The 32-byte Ed25519 public key was not a valid curve point.
    #[error("invalid Ed25519 public key")]
    InvalidPublicKey,

    /// SSHSIG declared a hash algorithm other than `sha512` or `sha256`.
    #[error("unsupported SSHSIG hash algorithm '{algorithm}'")]
    UnsupportedHashAlgorithm {
        /// Encountered hash algorithm name.
        algorithm: String,
    },

    /// Expected namespace was empty or differed from the signature's namespace.
    #[error("unexpected SSHSIG namespace '{actual}'; expected '{expected}'")]
    NamespaceMismatch {
        /// Expected namespace.
        expected: String,
        /// Namespace embedded in the signature.
        actual: String,
    },

    /// Cryptographic verification of the Ed25519 signature failed.
    #[error("SSH signature verification failed")]
    VerificationFailed,

    /// Verification was called with an empty trusted key set.
    #[error("cannot verify signature: trusted key set is empty")]
    EmptyTrustedKeys,

    /// The cryptographic signature verified, but its embedded key is not trusted.
    #[error("signature is valid but the signing key is not trusted")]
    UntrustedKey,

    /// A trusted-key line was malformed or used a non-`Ed25519` algorithm tag.
    #[error("invalid trusted Ed25519 key: {reason}")]
    InvalidTrustedKey {
        /// Specific key-format violation.
        reason: &'static str,
    },
}

/// A validated Ed25519 trust anchor in `name:Ed25519:<base64>` form.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedEd25519Key {
    name: String,
    public_key: [u8; 32],
    wire_blob: Vec<u8>,
    base64_blob: String,
}

impl TrustedEd25519Key {
    /// Parses a strict `name:Ed25519:<base64>` trust-anchor line.
    ///
    /// Rejects empty names, any algorithm tag other than `Ed25519`, malformed
    /// base64, non-`ssh-ed25519` wire blobs, trailing wire bytes, or invalid
    /// Ed25519 public-key points.
    ///
    /// # Errors
    ///
    /// Returns [`SshSigError`] if the line or embedded public key is invalid.
    pub fn parse(line: &str) -> Result<Self, SshSigError> {
        let trimmed = line.trim();
        let (name, rest) = trimmed
            .split_once(':')
            .ok_or(SshSigError::InvalidTrustedKey {
                reason: "expected 'name:Ed25519:<base64>'",
            })?;
        let (algorithm, encoded) = rest.split_once(':').ok_or(SshSigError::InvalidTrustedKey {
            reason: "expected 'name:Ed25519:<base64>'",
        })?;
        if name.is_empty() {
            return Err(SshSigError::InvalidTrustedKey {
                reason: "key name must not be empty",
            });
        }
        if algorithm != TRUSTED_ALGORITHM {
            return Err(SshSigError::InvalidTrustedKey {
                reason: "algorithm must be 'Ed25519'",
            });
        }
        if encoded.is_empty() || encoded.contains(':') {
            return Err(SshSigError::InvalidTrustedKey {
                reason: "key material must be a single non-empty base64 field",
            });
        }

        Self::from_base64_blob(name.to_owned(), encoded)
    }

    /// Parses either a strict `name:Ed25519:<base64>` line or a bare `<base64>`
    /// SSH wire public-key blob (yielding an empty name).
    ///
    /// Any input containing `:` is parsed strictly through [`Self::parse`], so
    /// a non-`Ed25519` algorithm tag is always rejected.
    ///
    /// # Errors
    ///
    /// Returns [`SshSigError`] if the input is malformed or carries an invalid
    /// Ed25519 public key.
    pub fn parse_bare_or_named(input: &str) -> Result<Self, SshSigError> {
        let trimmed = input.trim();
        if trimmed.contains(':') {
            Self::parse(trimmed)
        } else {
            if trimmed.is_empty() {
                return Err(SshSigError::InvalidTrustedKey {
                    reason: "key material must not be empty",
                });
            }
            Self::from_base64_blob(String::new(), trimmed)
        }
    }

    /// Parses an OpenSSH public-key line (`ssh-ed25519 <base64>[ comment]`).
    ///
    /// # Errors
    ///
    /// Returns [`SshSigError`] if the line does not start with `ssh-ed25519 `
    /// or contains an invalid wire blob.
    pub fn parse_openssh(line: &str) -> Result<Self, SshSigError> {
        let trimmed = line.trim();
        let rest = trimmed
            .strip_prefix("ssh-ed25519 ")
            .ok_or(SshSigError::InvalidTrustedKey {
                reason: "expected 'ssh-ed25519 <base64>'",
            })?;
        let encoded = rest
            .split_whitespace()
            .next()
            .filter(|value| !value.is_empty())
            .ok_or(SshSigError::InvalidTrustedKey {
                reason: "missing base64 public-key material",
            })?;
        Self::from_base64_blob(String::new(), encoded)
    }

    /// Constructs a trusted key from a validated [`VerifyingKey`].
    #[must_use]
    pub fn from_verifying_key(name: impl Into<String>, key: &VerifyingKey) -> Self {
        let wire_blob = ed25519_key_blob(key);
        let base64_blob = base64::engine::general_purpose::STANDARD.encode(&wire_blob);
        Self {
            name: name.into(),
            public_key: *key.as_bytes(),
            wire_blob,
            base64_blob,
        }
    }

    fn from_base64_blob(name: String, encoded: &str) -> Result<Self, SshSigError> {
        let wire_blob = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| SshSigError::InvalidBase64 {
                context: "trusted Ed25519 key",
            })?;
        let public_key = decode_ed25519_key_blob(&wire_blob)?;
        // Validate the point eagerly so invalid curve points fail at parse time.
        let _ = VerifyingKey::from_bytes(&public_key).map_err(|_| SshSigError::InvalidPublicKey)?;
        let base64_blob = base64::engine::general_purpose::STANDARD.encode(&wire_blob);
        Ok(Self {
            name,
            public_key,
            wire_blob,
            base64_blob,
        })
    }

    /// Returns the trust-anchor name (empty when constructed from a bare blob).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the raw 32-byte Ed25519 public key.
    #[must_use]
    pub const fn public_key_bytes(&self) -> &[u8; 32] {
        &self.public_key
    }

    /// Returns the canonical SSH wire public-key blob.
    #[must_use]
    pub fn wire_blob(&self) -> &[u8] {
        &self.wire_blob
    }

    /// Returns the base64-encoded SSH wire public-key blob.
    #[must_use]
    pub fn base64_blob(&self) -> &str {
        &self.base64_blob
    }

    /// Renders this key in canonical `name:Ed25519:<base64>` form.
    #[must_use]
    pub fn key_line(&self) -> String {
        format!("{}:{TRUSTED_ALGORITHM}:{}", self.name, self.base64_blob)
    }

    /// Returns the validated [`VerifyingKey`].
    ///
    /// # Errors
    ///
    /// Returns [`SshSigError::InvalidPublicKey`] if the key bytes fail point
    /// decompression.
    pub fn verifying_key(&self) -> Result<VerifyingKey, SshSigError> {
        VerifyingKey::from_bytes(&self.public_key).map_err(|_| SshSigError::InvalidPublicKey)
    }

    /// Computes the short 8-hex-character SHA-256 fingerprint of the SSH wire blob.
    #[must_use]
    pub fn fingerprint_hex8(&self) -> String {
        let digest = Sha256::digest(&self.wire_blob);
        aos_core::digest::encode_hex(&digest[..4])
    }
}

/// A strictly parsed OpenSSH Ed25519 SSHSIG signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SshSig {
    /// The full SSH wire public-key blob embedded in the signature.
    pub public_key_blob: Vec<u8>,
    /// The raw 32-byte Ed25519 public key.
    pub public_key: [u8; 32],
    /// The signature namespace (e.g. `git`, `aos-config`).
    pub namespace: String,
    /// The declared payload hash algorithm (`sha512` or `sha256`).
    pub hash_algorithm: String,
    /// The raw 64-byte Ed25519 signature.
    pub signature: [u8; 64],
}

impl SshSig {
    /// Parses an armored SSHSIG block with strict framing and wire checks.
    ///
    /// # Errors
    ///
    /// Returns [`SshSigError`] for malformed armor, missing or extra lines,
    /// invalid base64, wrong magic/version, non-empty `reserved`, trailing
    /// wire bytes at any layer, unsupported algorithms, or invalid Ed25519
    /// public-key bytes.
    pub fn parse_armored(armored: &str) -> Result<Self, SshSigError> {
        let body = extract_strict_armor_body(armored)?;
        let blob = base64::engine::general_purpose::STANDARD
            .decode(body)
            .map_err(|_| SshSigError::InvalidBase64 {
                context: "SSH signature armor",
            })?;

        let mut cursor = blob.as_slice();
        let magic = take(&mut cursor, 6, "magic")?;
        if magic != MAGIC {
            return Err(SshSigError::BadMagic);
        }
        let version = read_u32(&mut cursor, "version")?;
        if version != 1 {
            return Err(SshSigError::UnsupportedVersion { version });
        }

        let public_key_blob = read_string(&mut cursor, "public key")?.to_vec();
        let namespace_bytes = read_string(&mut cursor, "namespace")?;
        let namespace = String::from_utf8(namespace_bytes.to_vec())
            .map_err(|_| SshSigError::InvalidUtf8 { field: "namespace" })?;
        let reserved = read_string(&mut cursor, "reserved")?;
        if !reserved.is_empty() {
            return Err(SshSigError::NonEmptyReserved);
        }
        let hash_bytes = read_string(&mut cursor, "hash algorithm")?;
        let hash_algorithm =
            String::from_utf8(hash_bytes.to_vec()).map_err(|_| SshSigError::InvalidUtf8 {
                field: "hash algorithm",
            })?;
        if !matches!(hash_algorithm.as_str(), "sha512" | "sha256") {
            return Err(SshSigError::UnsupportedHashAlgorithm {
                algorithm: hash_algorithm,
            });
        }
        let signature_blob = read_string(&mut cursor, "signature")?;
        if !cursor.is_empty() {
            return Err(SshSigError::TrailingBytes {
                context: "SSHSIG outer envelope",
            });
        }

        let public_key = decode_ed25519_key_blob(&public_key_blob)?;
        // Validate the embedded curve point eagerly.
        let _ = VerifyingKey::from_bytes(&public_key).map_err(|_| SshSigError::InvalidPublicKey)?;
        let signature = decode_ed25519_sig_blob(signature_blob)?;

        Ok(Self {
            public_key_blob,
            public_key,
            namespace,
            hash_algorithm,
            signature,
        })
    }

    /// Returns the embedded public key in base64 SSH wire-blob form.
    #[must_use]
    pub fn public_key_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(&self.public_key_blob)
    }

    /// Cryptographically verifies this signature over `payload` in `namespace`
    /// using its embedded Ed25519 key.
    ///
    /// Callers MUST also verify that [`Self::public_key_blob`] matches a
    /// trusted key before accepting the payload; prefer
    /// [`verify_armored_namespace`] when verifying against a trust roster.
    ///
    /// # Errors
    ///
    /// Returns [`SshSigError::NamespaceMismatch`],
    /// [`SshSigError::UnsupportedHashAlgorithm`],
    /// [`SshSigError::InvalidPublicKey`], or
    /// [`SshSigError::VerificationFailed`].
    pub fn verify_namespace(&self, payload: &[u8], namespace: &str) -> Result<(), SshSigError> {
        if namespace.is_empty() || self.namespace != namespace {
            return Err(SshSigError::NamespaceMismatch {
                expected: namespace.to_owned(),
                actual: self.namespace.clone(),
            });
        }

        let hashed: Vec<u8> = match self.hash_algorithm.as_str() {
            "sha512" => Sha512::digest(payload).to_vec(),
            "sha256" => Sha256::digest(payload).to_vec(),
            other => {
                return Err(SshSigError::UnsupportedHashAlgorithm {
                    algorithm: other.to_owned(),
                });
            }
        };

        let mut signed_data = Vec::with_capacity(hashed.len() + 64);
        signed_data.extend_from_slice(MAGIC);
        write_string(&mut signed_data, namespace.as_bytes());
        write_string(&mut signed_data, b"");
        write_string(&mut signed_data, self.hash_algorithm.as_bytes());
        write_string(&mut signed_data, &hashed);

        let key = VerifyingKey::from_bytes(&self.public_key)
            .map_err(|_| SshSigError::InvalidPublicKey)?;
        let signature = Signature::from_bytes(&self.signature);
        key.verify_strict(&signed_data, &signature)
            .map_err(|_| SshSigError::VerificationFailed)
    }
}

/// Parses an armored SSHSIG block.
///
/// # Errors
///
/// Returns [`SshSigError`] on malformed armor or invalid wire encoding.
pub fn parse_armored(armored: &str) -> Result<SshSig, SshSigError> {
    SshSig::parse_armored(armored)
}

/// Verifies an armored SSHSIG over `payload` in `namespace` against validated
/// trusted keys, returning the matched [`TrustedEd25519Key`].
///
/// # Errors
///
/// Returns [`SshSigError`] when `trusted_keys` is empty, armor or wire parsing
/// fails, the namespace mismatches, cryptographic verification fails, or the
/// embedded key is not present in `trusted_keys`.
pub fn verify_armored_namespace<'a>(
    armored: &str,
    payload: &[u8],
    trusted_keys: &'a [TrustedEd25519Key],
    namespace: &str,
) -> Result<&'a TrustedEd25519Key, SshSigError> {
    if trusted_keys.is_empty() {
        return Err(SshSigError::EmptyTrustedKeys);
    }

    let sig = SshSig::parse_armored(armored)?;
    sig.verify_namespace(payload, namespace)?;

    trusted_keys
        .iter()
        .find(|trusted| trusted.wire_blob == sig.public_key_blob)
        .ok_or(SshSigError::UntrustedKey)
}

/// Verifies an armored SSHSIG over `payload` in `namespace` against string
/// trusted-key entries (`name:Ed25519:<base64>` or bare `<base64>`), returning
/// the matched base64 public-key blob.
///
/// Any entry containing `:` is strictly validated to carry the `Ed25519`
/// algorithm tag.
///
/// # Errors
///
/// Returns [`SshSigError`] if `trusted_keys` is empty, any trusted key is
/// malformed, or signature parsing/verification/trust matching fails.
pub fn verify_armored_key_strings(
    armored: &str,
    payload: &[u8],
    trusted_keys: &[String],
    namespace: &str,
) -> Result<String, SshSigError> {
    if trusted_keys.is_empty() {
        return Err(SshSigError::EmptyTrustedKeys);
    }

    let parsed: Vec<TrustedEd25519Key> = trusted_keys
        .iter()
        .map(|entry| TrustedEd25519Key::parse_bare_or_named(entry))
        .collect::<Result<_, _>>()?;
    let matched = verify_armored_namespace(armored, payload, &parsed, namespace)?;
    Ok(matched.base64_blob.clone())
}

/// Signs `payload` as an armored SSHSIG in namespace `git`.
#[must_use]
pub fn sign_armored(payload: &[u8], signing_key: &SigningKey) -> String {
    sign_armored_namespace(payload, signing_key, "git")
}

/// Signs `payload` as an armored SSHSIG in one exact `namespace`.
#[must_use]
pub fn sign_armored_namespace(payload: &[u8], signing_key: &SigningKey, namespace: &str) -> String {
    let hashed = Sha512::digest(payload);
    let mut signed_data = Vec::with_capacity(96);
    signed_data.extend_from_slice(MAGIC);
    write_string(&mut signed_data, namespace.as_bytes());
    write_string(&mut signed_data, b"");
    write_string(&mut signed_data, b"sha512");
    write_string(&mut signed_data, &hashed);
    let signature = signing_key.sign(&signed_data);

    let key_blob = ed25519_key_blob(&signing_key.verifying_key());
    let mut sig_blob = Vec::with_capacity(4 + KEY_TYPE.len() + 4 + 64);
    write_string(&mut sig_blob, KEY_TYPE.as_bytes());
    write_string(&mut sig_blob, &signature.to_bytes());

    let mut blob = Vec::new();
    blob.extend_from_slice(MAGIC);
    blob.extend_from_slice(&1_u32.to_be_bytes());
    write_string(&mut blob, &key_blob);
    write_string(&mut blob, namespace.as_bytes());
    write_string(&mut blob, b"");
    write_string(&mut blob, b"sha512");
    write_string(&mut blob, &sig_blob);

    encode_armor_blob(&blob)
}

/// Renders a verifying key in canonical `name:Ed25519:<base64>` form.
#[must_use]
pub fn trusted_key_line(name: &str, key: &VerifyingKey) -> String {
    TrustedEd25519Key::from_verifying_key(name, key).key_line()
}
