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

const ARMOR_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const ARMOR_END: &str = "-----END SSH SIGNATURE-----";
const MAGIC: &[u8; 6] = b"SSHSIG";
const KEY_TYPE: &str = "ssh-ed25519";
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
        let mut out = String::with_capacity(8);
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        for &byte in &digest[..4] {
            out.push(char::from(DIGITS[usize::from(byte >> 4)]));
            out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
        }
        out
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
        let namespace =
            String::from_utf8(namespace_bytes.to_vec()).map_err(|_| SshSigError::InvalidUtf8 {
                field: "namespace",
            })?;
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

        let key =
            VerifyingKey::from_bytes(&self.public_key).map_err(|_| SshSigError::InvalidPublicKey)?;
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
pub fn sign_armored_namespace(
    payload: &[u8],
    signing_key: &SigningKey,
    namespace: &str,
) -> String {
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

    let body = base64::engine::general_purpose::STANDARD.encode(&blob);
    let mut armored = String::from(ARMOR_BEGIN);
    armored.push('\n');
    for chunk in body.as_bytes().chunks(70) {
        armored.extend(chunk.iter().map(|&byte| char::from(byte)));
        armored.push('\n');
    }
    armored.push_str(ARMOR_END);
    armored
}

/// Encodes a verifying key as the canonical SSH wire public-key blob
/// (`string "ssh-ed25519" || string key(32)`).
#[must_use]
pub fn ed25519_key_blob(key: &VerifyingKey) -> Vec<u8> {
    let mut blob = Vec::with_capacity(4 + KEY_TYPE.len() + 4 + 32);
    write_string(&mut blob, KEY_TYPE.as_bytes());
    write_string(&mut blob, key.as_bytes());
    blob
}

/// Decodes a canonical SSH wire `ssh-ed25519` public-key blob, rejecting
/// wrong key types, wrong lengths, and trailing bytes.
///
/// # Errors
///
/// Returns [`SshSigError`] if `blob` is truncated, has trailing bytes, uses an
/// algorithm other than `ssh-ed25519`, or does not contain a 32-byte key.
pub fn decode_ed25519_key_blob(blob: &[u8]) -> Result<[u8; 32], SshSigError> {
    let mut cursor = blob;
    let key_type = read_string(&mut cursor, "public key type")?;
    if key_type != KEY_TYPE.as_bytes() {
        return Err(SshSigError::UnsupportedWireType {
            kind: "public key",
            found: String::from_utf8_lossy(key_type).into_owned(),
        });
    }
    let key_bytes = read_string(&mut cursor, "public key bytes")?;
    if !cursor.is_empty() {
        return Err(SshSigError::TrailingBytes {
            context: "SSHSIG public key blob",
        });
    }
    key_bytes
        .try_into()
        .map_err(|_| SshSigError::InvalidByteLength {
            kind: "public key",
            expected: 32,
            actual: key_bytes.len(),
        })
}

/// Renders a verifying key in canonical `name:Ed25519:<base64>` form.
#[must_use]
pub fn trusted_key_line(name: &str, key: &VerifyingKey) -> String {
    TrustedEd25519Key::from_verifying_key(name, key).key_line()
}

fn decode_ed25519_sig_blob(blob: &[u8]) -> Result<[u8; 64], SshSigError> {
    let mut cursor = blob;
    let sig_type = read_string(&mut cursor, "signature type")?;
    if sig_type != KEY_TYPE.as_bytes() {
        return Err(SshSigError::UnsupportedWireType {
            kind: "signature",
            found: String::from_utf8_lossy(sig_type).into_owned(),
        });
    }
    let sig_bytes = read_string(&mut cursor, "signature bytes")?;
    if !cursor.is_empty() {
        return Err(SshSigError::TrailingBytes {
            context: "SSHSIG signature blob",
        });
    }
    sig_bytes
        .try_into()
        .map_err(|_| SshSigError::InvalidByteLength {
            kind: "signature",
            expected: 64,
            actual: sig_bytes.len(),
        })
}

fn extract_strict_armor_body(armored: &str) -> Result<String, SshSigError> {
    let mut lines = armored.lines().map(str::trim);

    // Allow only blank lines before ARMOR_BEGIN.
    let mut saw_begin = false;
    for line in lines.by_ref() {
        if line.is_empty() {
            continue;
        }
        if line == ARMOR_BEGIN {
            saw_begin = true;
            break;
        }
        return Err(SshSigError::MalformedArmor {
            reason: "unexpected content before BEGIN SSH SIGNATURE",
        });
    }
    if !saw_begin {
        return Err(SshSigError::MalformedArmor {
            reason: "missing BEGIN SSH SIGNATURE delimiter",
        });
    }

    let mut body = String::new();
    let mut saw_end = false;
    for line in lines.by_ref() {
        if line == ARMOR_END {
            saw_end = true;
            break;
        }
        if line == ARMOR_BEGIN {
            return Err(SshSigError::MalformedArmor {
                reason: "duplicate BEGIN SSH SIGNATURE delimiter",
            });
        }
        if line.is_empty() {
            return Err(SshSigError::MalformedArmor {
                reason: "blank line inside armored signature body",
            });
        }
        body.push_str(line);
    }

    if !saw_end {
        return Err(SshSigError::MalformedArmor {
            reason: "missing END SSH SIGNATURE delimiter",
        });
    }
    if body.is_empty() {
        return Err(SshSigError::MalformedArmor {
            reason: "empty armored signature body",
        });
    }

    for trailing in lines {
        if !trailing.is_empty() {
            return Err(SshSigError::MalformedArmor {
                reason: "unexpected trailing content after END SSH SIGNATURE",
            });
        }
    }

    Ok(body)
}

fn take<'a>(cursor: &mut &'a [u8], n: usize, field: &'static str) -> Result<&'a [u8], SshSigError> {
    if cursor.len() < n {
        return Err(SshSigError::Truncated { field });
    }
    let (head, rest) = cursor.split_at(n);
    *cursor = rest;
    Ok(head)
}

fn read_u32(cursor: &mut &[u8], field: &'static str) -> Result<u32, SshSigError> {
    let bytes = take(cursor, 4, field)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_string<'a>(cursor: &mut &'a [u8], field: &'static str) -> Result<&'a [u8], SshSigError> {
    let len = read_u32(cursor, field)? as usize;
    take(cursor, len, field)
}

fn write_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn test_key() -> SigningKey {
        SigningKey::from_bytes(&[7_u8; 32])
    }

    fn armor_blob(blob: &[u8]) -> String {
        let body = base64::engine::general_purpose::STANDARD.encode(blob);
        format!("{ARMOR_BEGIN}\n{body}\n{ARMOR_END}")
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let key = test_key();
        let trusted = TrustedEd25519Key::from_verifying_key("test", &key.verifying_key());
        let armored = sign_armored_namespace(b"payload", &key, "aos-test");

        let matched =
            verify_armored_namespace(&armored, b"payload", std::slice::from_ref(&trusted), "aos-test")
                .unwrap();
        assert_eq!(matched, &trusted);
        assert!(matches!(
            verify_armored_namespace(&armored, b"payload", &[trusted], "git"),
            Err(SshSigError::NamespaceMismatch { .. })
        ));
    }

    #[test]
    fn rejects_missing_end_delimiter_and_trailing_armor_content() {
        let key = test_key();
        let armored = sign_armored(b"payload", &key);

        let without_end = armored.strip_suffix(ARMOR_END).unwrap();
        assert!(matches!(
            parse_armored(without_end),
            Err(SshSigError::MalformedArmor { .. })
        ));

        let with_trailing = format!("{armored}\nextra junk\n");
        assert!(matches!(
            parse_armored(&with_trailing),
            Err(SshSigError::MalformedArmor { .. })
        ));

        let with_leading = format!("leading junk\n{armored}");
        assert!(matches!(
            parse_armored(&with_leading),
            Err(SshSigError::MalformedArmor { .. })
        ));
    }

    #[test]
    fn rejects_non_empty_reserved_and_trailing_wire_bytes_at_all_layers() {
        let key = test_key();
        let armored = sign_armored(b"payload", &key);
        let body = extract_strict_armor_body(&armored).unwrap();
        let valid_blob = base64::engine::general_purpose::STANDARD
            .decode(body)
            .unwrap();

        // 1. Trailing bytes in outer SSHSIG blob.
        let mut outer_trailing = valid_blob.clone();
        outer_trailing.push(0x00);
        assert_eq!(
            parse_armored(&armor_blob(&outer_trailing)),
            Err(SshSigError::TrailingBytes {
                context: "SSHSIG outer envelope"
            })
        );

        // 2. Non-empty reserved field.
        let parsed = parse_armored(&armored).unwrap();
        let mut sig_blob = Vec::new();
        write_string(&mut sig_blob, KEY_TYPE.as_bytes());
        write_string(&mut sig_blob, &parsed.signature);

        let mut with_reserved = Vec::new();
        with_reserved.extend_from_slice(MAGIC);
        with_reserved.extend_from_slice(&1_u32.to_be_bytes());
        write_string(&mut with_reserved, &parsed.public_key_blob);
        write_string(&mut with_reserved, b"git");
        write_string(&mut with_reserved, b"non-empty");
        write_string(&mut with_reserved, b"sha512");
        write_string(&mut with_reserved, &sig_blob);
        assert_eq!(
            parse_armored(&armor_blob(&with_reserved)),
            Err(SshSigError::NonEmptyReserved)
        );

        // 3. Trailing bytes inside public key blob.
        let mut bad_key_blob = parsed.public_key_blob.clone();
        bad_key_blob.push(0x42);
        let mut with_key_trailing = Vec::new();
        with_key_trailing.extend_from_slice(MAGIC);
        with_key_trailing.extend_from_slice(&1_u32.to_be_bytes());
        write_string(&mut with_key_trailing, &bad_key_blob);
        write_string(&mut with_key_trailing, b"git");
        write_string(&mut with_key_trailing, b"");
        write_string(&mut with_key_trailing, b"sha512");
        write_string(&mut with_key_trailing, &sig_blob);
        assert_eq!(
            parse_armored(&armor_blob(&with_key_trailing)),
            Err(SshSigError::TrailingBytes {
                context: "SSHSIG public key blob"
            })
        );

        // 4. Trailing bytes inside signature blob.
        let mut bad_sig_blob = sig_blob;
        bad_sig_blob.push(0x99);
        let mut with_sig_trailing = Vec::new();
        with_sig_trailing.extend_from_slice(MAGIC);
        with_sig_trailing.extend_from_slice(&1_u32.to_be_bytes());
        write_string(&mut with_sig_trailing, &parsed.public_key_blob);
        write_string(&mut with_sig_trailing, b"git");
        write_string(&mut with_sig_trailing, b"");
        write_string(&mut with_sig_trailing, b"sha512");
        write_string(&mut with_sig_trailing, &bad_sig_blob);
        assert_eq!(
            parse_armored(&armor_blob(&with_sig_trailing)),
            Err(SshSigError::TrailingBytes {
                context: "SSHSIG signature blob"
            })
        );
    }

    #[test]
    fn trusted_key_rejects_non_ed25519_algorithm_tags() {
        let key = test_key();
        let b64 = base64::engine::general_purpose::STANDARD
            .encode(ed25519_key_blob(&key.verifying_key()));

        assert!(TrustedEd25519Key::parse(&format!("reg:Ed25519:{b64}")).is_ok());
        assert!(TrustedEd25519Key::parse(&format!("reg:RSA2048:{b64}")).is_err());
        assert!(TrustedEd25519Key::parse(&format!("reg:ed25519:{b64}")).is_err());
        assert!(TrustedEd25519Key::parse_bare_or_named(&format!("reg:RSA2048:{b64}")).is_err());
        assert!(TrustedEd25519Key::parse_bare_or_named(&b64).is_ok());
    }
}
