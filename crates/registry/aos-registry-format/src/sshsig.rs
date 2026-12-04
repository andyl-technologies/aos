//! Pure-Rust SSHSIG verification for registry signatures.
//!
//! Delegates strict armor framing, wire parsing, Ed25519 verification, and
//! trusted-key validation to [`aos_sshsig`], preserving the `anyhow::Result`
//! convenience signatures consumed across registry and Hub crates.

use anyhow::Result;

pub use aos_sshsig::{
    SshSig, TrustedEd25519Key, ed25519_key_blob, sign_armored, sign_armored_namespace,
    trusted_key_line,
};

/// Parses an armored SSHSIG block.
///
/// # Errors
///
/// Returns an error on malformed armor, bad magic/version, non-empty reserved
/// bytes, trailing wire bytes, non-`ssh-ed25519` key or signature types, or
/// truncated wire data.
pub fn parse_armored(armored: &str) -> Result<SshSig> {
    aos_sshsig::parse_armored(armored).map_err(Into::into)
}

/// Verifies an armored SSHSIG over `payload` in the `git` namespace against a
/// trusted key set (`name:Ed25519:<base64>` or bare `<base64>`).
///
/// Returns the matched trusted-key base64 blob.
///
/// # Errors
///
/// Returns an error when `trusted_keys` is empty, any trusted key is
/// malformed, the armor or signature is invalid, the namespace is not `git`,
/// cryptographic verification fails, or the signing key is untrusted.
pub fn verify_armored(armored: &str, payload: &[u8], trusted_keys: &[String]) -> Result<String> {
    verify_armored_namespace(armored, payload, trusted_keys, "git")
}

/// Verifies an armored SSHSIG in one exact namespace against trusted keys.
///
/// # Errors
///
/// Returns an error when the trusted set is empty, any trusted key is
/// malformed, the signature is malformed, its namespace differs, cryptographic
/// verification fails, or its embedded key is not trusted.
pub fn verify_armored_namespace(
    armored: &str,
    payload: &[u8],
    trusted_keys: &[String],
    namespace: &str,
) -> Result<String> {
    aos_sshsig::verify_armored_key_strings(armored, payload, trusted_keys, namespace)
        .map_err(Into::into)
}

/// Decodes a `name:Ed25519:<base64>` (or bare `<base64>`) trusted key into its
/// name and raw 32-byte Ed25519 public key.
///
/// # Errors
///
/// Returns an error when the input is malformed, uses an algorithm tag other
/// than `Ed25519`, or does not decode to a valid 32-byte `ssh-ed25519` wire
/// public-key blob.
pub fn trusted_key_ed25519(trusted: &str) -> Result<(String, [u8; 32])> {
    let parsed = TrustedEd25519Key::parse_bare_or_named(trusted)?;
    Ok((parsed.name().to_owned(), *parsed.public_key_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32])
    }

    #[test]
    fn sign_verify_roundtrip() {
        let key = test_key();
        let trusted = trusted_key_line("test", &key.verifying_key());
        let armored = sign_armored(b"payload bytes", &key);
        let matched =
            verify_armored(&armored, b"payload bytes", std::slice::from_ref(&trusted)).unwrap();
        assert_eq!(matched, trusted.rsplit(':').next().unwrap());
    }

    #[test]
    fn namespaced_signatures_are_domain_separated() {
        let key = test_key();
        let trusted = trusted_key_line("test", &key.verifying_key());
        let armored = sign_armored_namespace(b"PAE", &key, "aos-container-signature-dsse-v1");
        assert_eq!(
            verify_armored_namespace(
                &armored,
                b"PAE",
                std::slice::from_ref(&trusted),
                "aos-container-signature-dsse-v1",
            )
            .unwrap(),
            trusted.rsplit(':').next().unwrap(),
        );
        assert!(verify_armored(&armored, b"PAE", &[trusted]).is_err());
    }

    #[test]
    fn trusted_key_ed25519_unwraps_name_and_raw_key() {
        let key = test_key();
        let trusted = trusted_key_line("demo", &key.verifying_key());
        let (name, raw) = trusted_key_ed25519(&trusted).unwrap();
        assert_eq!(name, "demo");
        assert_eq!(&raw, key.verifying_key().as_bytes());
        assert!(trusted_key_ed25519("not:a:realkey").is_err());
    }

    #[test]
    fn verify_rejects_tampered_payload() {
        let key = test_key();
        let trusted = trusted_key_line("test", &key.verifying_key());
        let armored = sign_armored(b"payload", &key);
        assert!(verify_armored(&armored, b"tampered", &[trusted]).is_err());
    }

    #[test]
    fn verify_rejects_untrusted_signer() {
        let signer = test_key();
        let other = ed25519_dalek::SigningKey::from_bytes(&[9_u8; 32]);
        let trusted = trusted_key_line("other", &other.verifying_key());
        let armored = sign_armored(b"payload", &signer);
        let err = verify_armored(&armored, b"payload", &[trusted]).unwrap_err();
        assert!(err.to_string().contains("not trusted"));
    }

    #[test]
    fn verify_requires_trusted_keys() {
        let key = test_key();
        let armored = sign_armored(b"p", &key);
        assert!(verify_armored(&armored, b"p", &[]).is_err());
    }

    #[test]
    fn trusted_key_line_matches_openssh_prefix() {
        let line = trusted_key_line("x", &test_key().verifying_key());
        let b64 = line.rsplit(':').next().unwrap();
        assert!(b64.starts_with("AAAAC3NzaC1lZDI1NTE5"));
    }
}
