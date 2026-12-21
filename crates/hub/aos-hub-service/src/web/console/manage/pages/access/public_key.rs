//! Reads an Ed25519 public key in any form people are likely to paste.
//!
//! ```text
//! name:Ed25519:base64            AOS (raw key, or the longer SSH encoding)
//! name:base64                    Nix binary cache
//! ssh-ed25519 base64 comment     OpenSSH
//! -----BEGIN PUBLIC KEY-----     PEM
//! base64                         the bare key
//! ```
//!
//! Private keys come in similar shapes, so the likely ones are recognized and
//! refused with advice instead of a generic format error.

use aos_crypto::ed25519;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use sha2::{Digest as _, Sha256};

const PRIVATE: &str = "This is a private key. Remove it, and paste the public half instead. If it has been anywhere but the machine that signs, replace it: anyone who has it can sign as you.";
const UNRECOGNIZED: &str =
    "This isn't an Ed25519 public key. Paste the whole line from your public key file.";

/// One valid public key, in the forms the service stores.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct PublicKey {
    /// Name carried by the pasted text, if any.
    pub(super) name: Option<String>,
    /// Unpadded base64 of the 32 raw key bytes.
    pub(super) encoded: String,
    /// Lowercase SHA-256 of the raw key bytes.
    pub(super) fingerprint: String,
}

/// Parses pasted key text.
///
/// # Errors
///
/// Returns advice for the person who pasted it when the text is a private key,
/// uses another algorithm, or isn't a key at all.
pub(super) fn parse(input: &str) -> Result<PublicKey, String> {
    let text = input.trim();
    if text.is_empty() {
        return Err("Paste the public key.".to_string());
    }
    if text.contains("PRIVATE KEY") {
        return Err(PRIVATE.to_string());
    }
    if text.starts_with("-----BEGIN PUBLIC KEY") {
        let key = ed25519::parse_verifying_key_pem(text).map_err(|_| UNRECOGNIZED.to_string())?;
        return Ok(describe(None, key.as_bytes()));
    }
    if text.starts_with("ssh-ed25519 ") {
        let key =
            ed25519::parse_verifying_key_openssh(text).map_err(|_| UNRECOGNIZED.to_string())?;
        return Ok(describe(None, key.as_bytes()));
    }
    if text.starts_with("ssh-") || text.starts_with("ecdsa-") {
        return Err(
            "Only Ed25519 keys are supported. Create one with ssh-keygen -t ed25519.".into(),
        );
    }

    let parts: Vec<&str> = text.split(':').map(str::trim).collect();
    let (name, encoded) = match parts.as_slice() {
        [encoded] => (None, *encoded),
        [name, encoded] => (Some(*name), *encoded),
        [name, algorithm, encoded] if algorithm.eq_ignore_ascii_case("ed25519") => {
            (Some(*name), *encoded)
        }
        [_, algorithm, _] => {
            return Err(format!(
                "“{algorithm}” keys aren't supported. Use an Ed25519 key."
            ));
        }
        _ => return Err(UNRECOGNIZED.to_string()),
    };
    if name.is_some_and(str::is_empty) {
        return Err("The key's name, before the first colon, is missing.".to_string());
    }
    Ok(describe(name, &decode(encoded)?))
}

/// Decodes raw or SSH-encoded key bytes and checks they are a usable key.
fn decode(encoded: &str) -> Result<[u8; 32], String> {
    let bytes = STANDARD_NO_PAD
        .decode(encoded.trim_end_matches('='))
        .map_err(|_| UNRECOGNIZED.to_string())?;
    let key = match bytes.len() {
        32 => ed25519::parse_verifying_key_bytes(&bytes),
        // The SSH encoding prefixes the key with its algorithm name.
        51 => ed25519::parse_verifying_key_openssh(&format!(
            "ssh-ed25519 {}",
            STANDARD.encode(&bytes)
        )),
        // Nix and libsodium secret keys are the seed followed by the public key.
        64 => return Err(PRIVATE.to_string()),
        _ => return Err(UNRECOGNIZED.to_string()),
    };
    key.map(|key| *key.as_bytes())
        .map_err(|_| UNRECOGNIZED.to_string())
}

fn describe(name: Option<&str>, key: &[u8; 32]) -> PublicKey {
    PublicKey {
        name: name.map(str::to_string),
        encoded: STANDARD_NO_PAD.encode(key),
        fingerprint: hex::encode(Sha256::digest(key)),
    }
}

/// Returns whether the service accepts a key name.
pub(super) fn is_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Public key of the RFC 8032 section 7.1 first test vector.
    const RAW: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];

    fn ssh_blob() -> Vec<u8> {
        let mut blob = vec![0, 0, 0, 11];
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&[0, 0, 0, 32]);
        blob.extend_from_slice(&RAW);
        blob
    }

    #[test]
    fn every_public_form_yields_the_same_key() {
        let padded = STANDARD.encode(RAW);
        let bare = STANDARD_NO_PAD.encode(RAW);
        let ssh = STANDARD.encode(ssh_blob());
        for text in [
            padded.clone(),
            bare.clone(),
            format!("cache-1:{padded}"),
            format!("release:Ed25519:{bare}"),
            format!("release:Ed25519:{ssh}"),
            format!("ssh-ed25519 {ssh} ada@laptop"),
        ] {
            let key = parse(&text).expect(&text);
            assert_eq!(key.encoded, bare, "{text}");
            assert_eq!(key.fingerprint, hex::encode(Sha256::digest(RAW)));
        }
        assert_eq!(
            parse(&format!("cache-1:{padded}")).unwrap().name.as_deref(),
            Some("cache-1")
        );
    }

    #[test]
    fn a_private_key_is_named_as_one() {
        let nix_secret = format!("cache-1:{}", STANDARD.encode([7_u8; 64]));
        for text in ["-----BEGIN OPENSSH PRIVATE KEY-----\nabc", &nix_secret] {
            assert!(parse(text).unwrap_err().contains("private key"), "{text}");
        }
    }

    #[test]
    fn other_algorithms_and_noise_are_refused() {
        assert!(parse("ssh-rsa AAAA").unwrap_err().contains("Ed25519"));
        assert!(parse("k:RSA:AAAA").unwrap_err().contains("RSA"));
        assert!(parse("hello").is_err());
        assert!(parse(":Ed25519:AAAA").unwrap_err().contains("name"));
    }

    #[test]
    fn names_follow_the_service_rule() {
        assert!(is_name("release-2026.q1_a"));
        assert!(!is_name(""));
        assert!(!is_name("has space"));
        assert!(!is_name(&"a".repeat(65)));
    }
}
