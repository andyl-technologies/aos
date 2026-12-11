//! AEAD secret sealing: the [`SecretSealer`] seam and its implementations.
//!
//! The hub stores OIDC client secrets and the isolated instance draft-signing
//! seed **sealed**, unsealing them only when used. Live signing-key generations
//! keep private material in explicit external secret-provider custody. This
//! module owns the pure, runtime-agnostic sealing crypto shared by the native
//! hub and the Cloudflare Worker: the [`SecretSealer`] trait, the production
//! [`AesGcmSealer`] (supporting single keys and multi-key rotation keyrings),
//! the dev/test placeholder [`XorSealer`], and the [`parse_key`] /
//! [`parse_keyring_or_single_key`] decoders.
//!
//! The IO-bound key *loading* (read/create `secret.key` on disk, or honor the
//! `AOS_HUB_SECRET_KEY_FILE` env var) stays in the native hub's `auth::seal`
//! module; on the Worker the instance key is supplied from a binding. The
//! crypto here touches neither the filesystem nor the environment.
//!
//! # Sealed wire format
//!
//! New seals emitted by [`AesGcmSealer`] use versioned key-ID framing so keys
//! can be rotated cleanly without guessing which key encrypted a row:
//!
//! ```text
//! sealed = "v1:" || key_id || ":" || base64url( nonce[12] || ciphertext || tag[16] )
//! ```
//!
//! Legacy unversioned ciphertexts (`base64url(nonce[12] || ciphertext || tag[16])`)
//! remain readable by [`AesGcmSealer::unseal`] (trying the active key first and
//! then retained keyring entries) for seamless upgrades and online re-sealing.
//!
//! A fresh 96-bit random nonce is drawn per seal, so two seals of the same
//! plaintext differ. Unsealing splits off the nonce, then AES-256-GCM decrypts
//! and verifies the 128-bit authentication tag; any tampering with the version,
//! key ID, ciphertext, tag, or nonce makes unsealing fail.

use std::collections::BTreeMap;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use rand::Rng as _;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

/// Size of the AES-256 instance key, in bytes.
pub const KEY_LEN: usize = 32;

/// Legacy key identifier emitted by single-key sealers prior to deterministic
/// key-fingerprint derivation.
///
/// Retained for backward-compatible unsealing of legacy `v1:default:...`
/// envelopes; new single-key sealers use [`derived_key_id`].
pub const DEFAULT_KEY_ID: &str = "default";

/// Derives a deterministic, wire-safe key identifier from raw key material
/// (`"sha256-<16-lowercase-hex>"`).
///
/// Two distinct single-key files therefore produce distinct key identifiers
/// instead of colliding under [`DEFAULT_KEY_ID`], ensuring online secret
/// rotation never skips rows sealed under an older key.
#[must_use]
pub fn derived_key_id(key: &[u8]) -> String {
    let digest = Sha256::digest(key);
    format!("sha256-{}", hex::encode(&digest[..8]))
}

/// Prefix for version 1 key-ID-framed sealed ciphertexts.
const SEAL_FORMAT_V1: &str = "v1";

/// Maximum length of a sealing key identifier.
const MAX_KEY_ID_LEN: usize = 64;

/// Size of the AES-GCM nonce, in bytes (96 bits).
const NONCE_LEN: usize = 12;

/// Seals and unseals client secrets at rest.
///
/// The hub stores OIDC client secrets *sealed* and unseals them only at the
/// instant of the token exchange. Production uses [`AesGcmSealer`]; the
/// placeholder [`XorSealer`] is reachable only under `--dev` and in tests.
pub trait SecretSealer: Send + Sync {
    /// Seals a plaintext secret into the at-rest form stored in
    /// `org_idp_configs.client_secret_enc`.
    ///
    /// # Errors
    ///
    /// Returns an error if sealing fails (never, for [`XorSealer`]).
    fn seal(&self, plaintext: &str) -> Result<String>;

    /// Unseals an at-rest secret back to plaintext.
    ///
    /// # Errors
    ///
    /// Returns an error if the sealed value is malformed or cannot be
    /// unsealed.
    fn unseal(&self, sealed: &str) -> Result<String>;

    /// Returns the active sealing key identifier when the sealer uses
    /// versioned key-ID framing.
    fn active_key_id(&self) -> Option<&str> {
        None
    }

    /// Reports whether `key_id` is loaded on this sealer's keyring for
    /// decryption (including retained non-active rotation keys).
    fn has_key_id(&self, key_id: &str) -> bool {
        self.active_key_id() == Some(key_id)
    }

    /// Returns whether `sealed` is framed under [`Self::active_key_id`] AND
    /// cryptographically authenticates under the current active key material.
    ///
    /// Prevents online secret rotation from silently skipping rows when an
    /// operator reuses a JSON keyring label (such as `"k1"` or `"default"`)
    /// with newly rotated key bytes.
    fn is_sealed_with_active_key(&self, sealed: &str) -> bool {
        let Some(target_kid) = self.active_key_id() else {
            return false;
        };
        sealed_key_id(sealed) == Some(target_kid) && self.unseal(sealed).is_ok()
    }
}

/// Validates a sealing key identifier (`[A-Za-z0-9._-]`, 1..=64 bytes).
///
/// # Errors
///
/// Returns an error if `key_id` is empty, exceeds 64 bytes, or contains
/// characters outside `[A-Za-z0-9._-]`.
pub fn validate_key_id(key_id: &str) -> Result<()> {
    ensure!(
        !key_id.is_empty() && key_id.len() <= MAX_KEY_ID_LEN,
        "sealing key id must be 1..={MAX_KEY_ID_LEN} bytes"
    );
    ensure!(
        key_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')),
        "sealing key id contains unsupported characters"
    );
    Ok(())
}

/// Extracts the key identifier from a versioned (`v1:<kid>:<payload>`) sealed
/// ciphertext, or returns `None` for legacy unversioned values.
#[must_use]
pub fn sealed_key_id(sealed: &str) -> Option<&str> {
    let rest = sealed.strip_prefix("v1:")?;
    let (kid, payload) = rest.split_once(':')?;
    if !kid.is_empty() && !payload.is_empty() && !payload.contains(':') {
        Some(kid)
    } else {
        None
    }
}

/// A production [`SecretSealer`] using AES-256-GCM with an active sealing key
/// and optional retained decryption keys for zero-downtime rotation.
///
/// Each seal draws a fresh 96-bit nonce and frames the output as
/// `v1:<kid>:<base64url>`. Unsealing dispatches versioned ciphertexts by `<kid>`
/// and retains backward compatibility with legacy unversioned base64url
/// ciphertexts. See the [module docs](self) for the on-disk wire format.
pub struct AesGcmSealer {
    active_key_id: String,
    keys: BTreeMap<String, Aes256Gcm>,
}

impl AesGcmSealer {
    /// Builds a single-key sealer from a 256-bit instance key using a
    /// deterministic key fingerprint ([`derived_key_id`]).
    ///
    /// Legacy envelopes framed under `v1:default:...` remain readable by
    /// [`Self::unseal`] for backward compatibility.
    ///
    /// # Errors
    ///
    /// Returns an error if `key` is not exactly 32 bytes.
    pub fn new(key: &[u8]) -> Result<AesGcmSealer> {
        Self::with_key_id(derived_key_id(key), key)
    }

    /// Builds a single-key sealer with an explicit key identifier.
    ///
    /// # Errors
    ///
    /// Returns an error if `key_id` is invalid or `key` is not exactly 32 bytes.
    pub fn with_key_id(key_id: impl Into<String>, key: &[u8]) -> Result<AesGcmSealer> {
        let key_id = key_id.into();
        let mut keys = BTreeMap::new();
        keys.insert(key_id.clone(), key.to_vec());
        Self::with_keyring(key_id, keys)
    }

    /// Builds a multi-key sealer that encrypts under `active_key_id` and can
    /// decrypt ciphertexts sealed by any key in `keys`.
    ///
    /// # Errors
    ///
    /// Returns an error if `active_key_id` or any entry's key identifier is
    /// invalid, if `active_key_id` is absent from `keys`, or if any key is not
    /// exactly 32 bytes.
    pub fn with_keyring(
        active_key_id: impl Into<String>,
        keys: BTreeMap<String, Vec<u8>>,
    ) -> Result<AesGcmSealer> {
        let active_key_id = active_key_id.into();
        validate_key_id(&active_key_id)?;
        ensure!(
            keys.contains_key(&active_key_id),
            "active sealing key id '{active_key_id}' is not present in keyring"
        );
        let mut ciphers = BTreeMap::new();
        for (kid, raw) in keys {
            validate_key_id(&kid)?;
            if raw.len() != KEY_LEN {
                bail!(
                    "AES-256 instance key '{kid}' must be {KEY_LEN} bytes, got {}",
                    raw.len()
                );
            }
            let key = Key::<Aes256Gcm>::from_slice(&raw);
            ciphers.insert(kid, Aes256Gcm::new(key));
        }
        Ok(AesGcmSealer {
            active_key_id,
            keys: ciphers,
        })
    }

    /// Returns the number of decryption keys loaded in this keyring.
    #[must_use]
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Iterates over all sealing key identifiers loaded on this keyring.
    pub fn key_ids(&self) -> impl Iterator<Item = &str> {
        self.keys.keys().map(String::as_str)
    }

    /// Seals `plaintext` using the active key without a `v1:<kid>:` prefix,
    /// returning raw unpadded base64url `(nonce || ciphertext || tag)`.
    ///
    /// Use this only for frozen wire formats (such as `aos.hub.snapshot-archive/v1`)
    /// that already carry an explicit external `key_id` field and require raw
    /// base64url payloads.
    ///
    /// # Errors
    ///
    /// Returns an error if the active key is missing or AES-GCM encryption fails.
    pub fn seal_unversioned(&self, plaintext: &str) -> Result<String> {
        let cipher = self
            .keys
            .get(&self.active_key_id)
            .context("active sealing key is missing from keyring")?;
        let nonce_bytes: [u8; NONCE_LEN] = rand::rng().random();
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|e| anyhow::anyhow!("AES-GCM seal failed: {e}"))?;
        let mut framed = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        framed.extend_from_slice(&nonce_bytes);
        framed.extend_from_slice(&ciphertext);
        Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(framed))
    }

    /// Unseals `sealed` using **only** the currently active sealing key,
    /// requiring versioned framing (`v1:<active_key_id>:<payload>`) and never
    /// falling back to retained non-active keys.
    ///
    /// # Errors
    ///
    /// Returns an error if `sealed` is not framed with `self.active_key_id`,
    /// if the active key is missing, or if AES-256-GCM authentication fails.
    pub fn unseal_with_active_key(&self, sealed: &str) -> Result<String> {
        let rest = sealed
            .strip_prefix("v1:")
            .context("sealed secret is not v1-framed")?;
        let (kid, encoded) = rest
            .split_once(':')
            .context("malformed versioned sealed secret")?;
        ensure!(
            kid == self.active_key_id && !encoded.is_empty() && !encoded.contains(':'),
            "sealed secret is not framed under active sealing key"
        );
        let active = self
            .keys
            .get(&self.active_key_id)
            .context("active sealing key is missing from keyring")?;
        Self::decrypt_payload(active, encoded)
    }

    fn decrypt_payload(cipher: &Aes256Gcm, encoded: &str) -> Result<String> {
        let framed = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .context("decoding sealed secret")?;
        if framed.len() < NONCE_LEN {
            bail!("sealed secret is too short to contain a nonce");
        }
        let (nonce_bytes, ciphertext) = framed.split_at(NONCE_LEN);
        let nonce = Nonce::from_slice(nonce_bytes);
        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| anyhow::anyhow!("AES-GCM unseal failed: authentication tag mismatch"))?;
        String::from_utf8(plaintext).context("unsealed secret is not valid UTF-8")
    }
    fn decrypt_across_keyring(&self, encoded: &str) -> Result<String> {
        if let Some(active) = self.keys.get(&self.active_key_id)
            && let Ok(plaintext) = Self::decrypt_payload(active, encoded)
        {
            return Ok(plaintext);
        }
        for (kid, cipher) in &self.keys {
            if kid == &self.active_key_id {
                continue;
            }
            if let Ok(plaintext) = Self::decrypt_payload(cipher, encoded) {
                return Ok(plaintext);
            }
        }
        bail!("AES-GCM unseal failed: authentication tag mismatch")
    }
}

impl SecretSealer for AesGcmSealer {
    fn seal(&self, plaintext: &str) -> Result<String> {
        let encoded = self.seal_unversioned(plaintext)?;
        Ok(format!("{SEAL_FORMAT_V1}:{}:{encoded}", self.active_key_id))
    }

    fn unseal(&self, sealed: &str) -> Result<String> {
        if sealed.contains(':') {
            let mut parts = sealed.splitn(3, ':');
            let version = parts.next().unwrap_or_default();
            let kid = parts.next().unwrap_or_default();
            let encoded = parts.next().unwrap_or_default();
            ensure!(
                version == SEAL_FORMAT_V1 && !kid.is_empty() && !encoded.is_empty(),
                "malformed versioned sealed secret"
            );
            if let Some(cipher) = self.keys.get(kid) {
                return Self::decrypt_payload(cipher, encoded);
            }
            // Backward compatibility: single-key sealers previously framed
            // envelopes as `v1:default:<payload>`. When no explicit `default`
            // key is loaded, fall back across the active and retained keys.
            if kid == DEFAULT_KEY_ID {
                return self.decrypt_across_keyring(encoded);
            }
            bail!("unknown sealing key id '{kid}'");
        }

        // Legacy unversioned base64url ciphertext: try the active key first,
        // then fall back across retained keys in the keyring.
        self.decrypt_across_keyring(sealed)
    }

    fn active_key_id(&self) -> Option<&str> {
        Some(&self.active_key_id)
    }

    fn has_key_id(&self, key_id: &str) -> bool {
        self.keys.contains_key(key_id)
    }

    fn is_sealed_with_active_key(&self, sealed: &str) -> bool {
        self.unseal_with_active_key(sealed).is_ok()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KeyringFile {
    active_key_id: String,
    keys: BTreeMap<String, String>,
}

/// Parses either a JSON keyring or a legacy single instance key into an
/// [`AesGcmSealer`].
///
/// Supported formats:
/// - A JSON object:
///   ```json
///   {"activeKeyId": "k2", "keys": {"k1": "<64-hex>", "k2": "<64-hex>"}}
///   ```
/// - A legacy single key: 32 raw bytes or 64 ASCII hex characters (loaded
///   under [`DEFAULT_KEY_ID`]).
///
/// # Errors
///
/// Returns an error if the input is neither a valid keyring JSON document nor
/// a valid single 256-bit key.
pub fn parse_keyring_or_single_key(raw: &[u8]) -> Result<AesGcmSealer> {
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        if trimmed.starts_with('{') {
            let parsed: KeyringFile =
                serde_json::from_str(trimmed).context("parsing sealing keyring JSON")?;
            let mut decoded = BTreeMap::new();
            for (kid, key_hex) in parsed.keys {
                let bytes = parse_key(key_hex.as_bytes())
                    .with_context(|| format!("parsing sealing key '{kid}'"))?;
                decoded.insert(kid, bytes);
            }
            return AesGcmSealer::with_keyring(parsed.active_key_id, decoded);
        }
    }
    let key = parse_key(raw)?;
    AesGcmSealer::new(&key)
}

/// A **placeholder** [`SecretSealer`]: XOR with an instance key, base64url.
///
/// # ⚠️ Not real encryption
///
/// This is **not** confidentiality-grade. XOR with a repeating key is trivially
/// reversible by anyone who can read both the database and the instance key,
/// and offers no integrity. It exists only so client secrets can be stored in a
/// *non-plaintext* form behind the [`SecretSealer`] seam. It is **test/dev-only**:
/// production `serve` uses [`AesGcmSealer`] instead, and `XorSealer` is reachable
/// only under `--dev` (where reproducibility, not confidentiality, is the goal)
/// and in tests via [`dev_sealer`].
#[derive(Debug, Clone)]
pub struct XorSealer {
    key: Vec<u8>,
}

impl XorSealer {
    /// Builds a placeholder sealer from an instance key.
    ///
    /// The key should be high-entropy and at least a few bytes; an empty key
    /// is rejected so a misconfiguration cannot produce a no-op "seal".
    ///
    /// # Errors
    ///
    /// Returns an error when `key` is empty.
    pub fn new(key: &[u8]) -> Result<XorSealer> {
        if key.is_empty() {
            bail!("XorSealer instance key must not be empty");
        }
        Ok(XorSealer { key: key.to_vec() })
    }

    fn xor(&self, bytes: &[u8]) -> Vec<u8> {
        bytes
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ self.key[i % self.key.len()])
            .collect()
    }
}

impl SecretSealer for XorSealer {
    fn seal(&self, plaintext: &str) -> Result<String> {
        Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.xor(plaintext.as_bytes())))
    }

    fn unseal(&self, sealed: &str) -> Result<String> {
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(sealed)
            .context("decoding sealed client secret")?;
        String::from_utf8(self.xor(&bytes)).context("unsealed client secret is not valid UTF-8")
    }
}

/// The fixed instance key the dev/test placeholder sealer uses.
const DEV_SEALER_KEY: &[u8] = b"aos-hub-dev-instance-key";

/// Builds the placeholder [`XorSealer`] used in dev mode and tests.
///
/// Uses a fixed non-empty instance key, so construction is infallible and no
/// panic path is introduced. **Never** use this in production — see
/// [`XorSealer`] for the (large) caveat.
#[must_use]
pub fn dev_sealer() -> std::sync::Arc<dyn SecretSealer> {
    std::sync::Arc::new(XorSealer {
        key: DEV_SEALER_KEY.to_vec(),
    })
}

/// Interprets a key file's bytes as either 32 raw bytes or 64 hex characters.
///
/// Surrounding ASCII whitespace (so a trailing newline on a hex file is fine)
/// is trimmed before the hex interpretation is attempted.
///
/// # Errors
///
/// Returns an error if the input is neither 32 raw bytes nor a 64-character
/// hex string.
pub fn parse_key(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.len() == KEY_LEN {
        return Ok(raw.to_vec());
    }
    let trimmed = std::str::from_utf8(raw).map(str::trim).unwrap_or_default();
    if trimmed.len() == KEY_LEN * 2
        && let Ok(bytes) = hex::decode(trimmed)
    {
        return Ok(bytes);
    }
    bail!(
        "instance key must be {KEY_LEN} raw bytes or {} hex chars",
        KEY_LEN * 2
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; KEY_LEN] = [7u8; KEY_LEN];

    #[test]
    fn seal_unseal_roundtrip() {
        let sealer = AesGcmSealer::new(&KEY).unwrap();
        let expected_kid = derived_key_id(&KEY);
        assert!(expected_kid.starts_with("sha256-"));
        assert_ne!(expected_kid, DEFAULT_KEY_ID);
        let sealed = sealer.seal("super-secret").unwrap();
        assert!(sealed.starts_with(&format!("v1:{expected_kid}:")));
        assert_eq!(sealed_key_id(&sealed), Some(expected_kid.as_str()));
        assert_eq!(sealer.active_key_id(), Some(expected_kid.as_str()));
        assert_eq!(sealer.unseal(&sealed).unwrap(), "super-secret");

        // Distinct single keys derive distinct key identifiers.
        let other = AesGcmSealer::new(&[8u8; KEY_LEN]).unwrap();
        assert_ne!(sealer.active_key_id(), other.active_key_id());

        // Legacy `v1:default:...` envelopes remain readable by single-key sealers.
        let legacy_sealer = AesGcmSealer::with_key_id(DEFAULT_KEY_ID, &KEY).unwrap();
        let legacy_sealed = legacy_sealer.seal("legacy-default-secret").unwrap();
        assert!(legacy_sealed.starts_with("v1:default:"));
        assert_eq!(
            sealer.unseal(&legacy_sealed).unwrap(),
            "legacy-default-secret"
        );
        assert!(other.unseal(&legacy_sealed).is_err());
    }

    #[test]
    fn nonce_makes_repeated_seals_differ() {
        let sealer = AesGcmSealer::new(&KEY).unwrap();
        let a = sealer.seal("same").unwrap();
        let b = sealer.seal("same").unwrap();
        assert_ne!(a, b, "fresh nonce must randomize the ciphertext");
        assert_eq!(sealer.unseal(&a).unwrap(), "same");
        assert_eq!(sealer.unseal(&b).unwrap(), "same");
    }

    #[test]
    fn tampering_is_detected() {
        let sealer = AesGcmSealer::new(&KEY).unwrap();
        let kid = derived_key_id(&KEY);
        let prefix = format!("v1:{kid}:");
        let sealed = sealer.seal("integrity").unwrap();
        let payload = sealed.strip_prefix(&prefix).unwrap();
        let mut bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap();
        // Flip a byte in the ciphertext region (past the 12-byte nonce).
        let idx = bytes.len() - 1;
        bytes[idx] ^= 0x01;
        let tampered = format!(
            "{prefix}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes)
        );
        assert!(sealer.unseal(&tampered).is_err());
        assert!(sealer.unseal(&format!("v2:{kid}:abc")).is_err());
        assert!(sealer.unseal("v1:unknown:abc").is_err());
    }

    #[test]
    fn legacy_unversioned_ciphertext_unseals_and_rotates_with_keyring() {
        let old_key = [7u8; KEY_LEN];
        let new_key = [11u8; KEY_LEN];

        // Synthesize a legacy unversioned ciphertext: base64url(nonce || ct || tag).
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&old_key));
        let nonce_bytes = [42u8; NONCE_LEN];
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), b"legacy-secret".as_ref())
            .unwrap();
        let mut framed = Vec::new();
        framed.extend_from_slice(&nonce_bytes);
        framed.extend_from_slice(&ct);
        let legacy_sealed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(framed);
        assert_eq!(sealed_key_id(&legacy_sealed), None);

        // Single-key sealer decrypts legacy unversioned ciphertext.
        let single = AesGcmSealer::new(&old_key).unwrap();
        assert_eq!(single.unseal(&legacy_sealed).unwrap(), "legacy-secret");

        // Multi-key keyring encrypts with k2 and decrypts both legacy and k1.
        let mut keys = BTreeMap::new();
        keys.insert("k1".to_string(), old_key.to_vec());
        keys.insert("k2".to_string(), new_key.to_vec());
        let keyring = AesGcmSealer::with_keyring("k2", keys).unwrap();
        assert_eq!(keyring.active_key_id(), Some("k2"));
        assert_eq!(keyring.key_count(), 2);
        assert_eq!(keyring.unseal(&legacy_sealed).unwrap(), "legacy-secret");

        let k1_sealer = AesGcmSealer::with_key_id("k1", &old_key).unwrap();
        let sealed_k1 = k1_sealer.seal("rotated-secret").unwrap();
        assert_eq!(sealed_key_id(&sealed_k1), Some("k1"));
        assert_eq!(keyring.unseal(&sealed_k1).unwrap(), "rotated-secret");

        let sealed_k2 = keyring.seal("fresh-secret").unwrap();
        assert_eq!(sealed_key_id(&sealed_k2), Some("k2"));
        assert_eq!(keyring.unseal(&sealed_k2).unwrap(), "fresh-secret");
        assert!(k1_sealer.unseal(&sealed_k2).is_err());
    }

    #[test]
    fn parse_keyring_or_single_key_supports_json_and_legacy() {
        let k1 = hex::encode([1u8; KEY_LEN]);
        let k2 = hex::encode([2u8; KEY_LEN]);
        let json = format!(r#"{{"activeKeyId":"k2","keys":{{"k1":"{k1}","k2":"{k2}"}}}}"#);
        let sealer = parse_keyring_or_single_key(json.as_bytes()).unwrap();
        assert_eq!(sealer.active_key_id(), Some("k2"));
        assert_eq!(sealer.key_count(), 2);

        let single = parse_keyring_or_single_key(k1.as_bytes()).unwrap();
        let expected_k1_id = derived_key_id(&[1u8; KEY_LEN]);
        assert_eq!(single.active_key_id(), Some(expected_k1_id.as_str()));
        assert_eq!(single.key_count(), 1);

        let bad = format!(r#"{{"activeKeyId":"missing","keys":{{"k1":"{k1}"}}}}"#);
        assert!(parse_keyring_or_single_key(bad.as_bytes()).is_err());
    }

    #[test]
    fn wrong_key_fails() {
        let sealer = AesGcmSealer::new(&KEY).unwrap();
        let sealed = sealer.seal("for-key-a").unwrap();
        let other = AesGcmSealer::new(&[9u8; KEY_LEN]).unwrap();
        assert!(other.unseal(&sealed).is_err());
    }

    #[test]
    fn rejects_bad_key_length() {
        assert!(AesGcmSealer::new(b"too-short").is_err());
    }

    #[test]
    fn parse_key_accepts_raw_and_hex() {
        let raw = vec![3u8; KEY_LEN];
        assert_eq!(parse_key(&raw).unwrap(), raw);
        let hexed = hex::encode(&raw);
        assert_eq!(parse_key(hexed.as_bytes()).unwrap(), raw);
        // Trailing newline on the hex form is tolerated.
        let with_nl = format!("{hexed}\n");
        assert_eq!(parse_key(with_nl.as_bytes()).unwrap(), raw);
        assert!(parse_key(b"nope").is_err());
    }

    #[test]
    fn xor_sealer_roundtrips() {
        let sealer = XorSealer::new(b"instance-key-0123456789").unwrap();
        let sealed = sealer.seal("super-secret-client-secret").unwrap();
        assert_ne!(sealed, "super-secret-client-secret");
        assert_eq!(
            sealer.unseal(&sealed).unwrap(),
            "super-secret-client-secret"
        );
    }

    #[test]
    fn xor_sealer_rejects_empty_key() {
        assert!(XorSealer::new(b"").is_err());
    }
}
