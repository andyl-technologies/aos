//! Unit tests and test-only signing helpers for upstream signature verification.

use anyhow::Result;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest as _, Sha256};

use super::checksums::{parse_sha256sums_manifest, verify_sha256sums_entry};
use super::openpgp::{dearmor_pgp_public_keys, pgp_crc24};
use super::{verify_detached_ed25519, verify_detached_sshsig};

/// Test helper constructing an OpenSSH SSHSIG PEM block using pure Rust
/// (`aos-sshsig`) so unit tests exercise real verification without external
/// processes.
pub(in super::super) fn sign_test_sshsig(
    signing_key: &SigningKey,
    namespace: &str,
    payload: &[u8],
) -> (String, String) {
    let pubkey_blob = aos_sshsig::ed25519_key_blob(&signing_key.verifying_key());
    let pubkey_line = format!(
        "ssh-ed25519 {}",
        base64::engine::general_purpose::STANDARD.encode(pubkey_blob)
    );
    let pem = format!(
        "{}\n",
        aos_sshsig::sign_armored_namespace(payload, signing_key, namespace)
    );
    (pubkey_line, pem)
}

#[test]
fn verifies_detached_sshsig_and_rejects_tampering_or_wrong_key() -> Result<()> {
    let key = SigningKey::from_bytes(&[11_u8; 32]);
    let wrong_key = SigningKey::from_bytes(&[22_u8; 32]);
    let payload = b"authentic upstream tarball bytes\n";

    let (pubkey_line, sig_pem) = sign_test_sshsig(&key, "file", payload);
    let (wrong_pubkey_line, _) = sign_test_sshsig(&wrong_key, "file", payload);

    // Valid signature passes with OpenSSH key format.
    verify_detached_sshsig(
        payload,
        sig_pem.as_bytes(),
        "file",
        std::slice::from_ref(&pubkey_line),
    )?;

    // Valid signature also passes when pinned as `ed25519:<hex>`.
    let hex_key = format!("ed25519:{}", hex::encode(key.verifying_key().to_bytes()));
    verify_detached_sshsig(payload, sig_pem.as_bytes(), "file", &[hex_key])?;

    // Tampered payload fails closed.
    assert!(
        verify_detached_sshsig(
            b"tampered tarball bytes\n",
            sig_pem.as_bytes(),
            "file",
            std::slice::from_ref(&pubkey_line),
        )
        .is_err()
    );

    // Wrong namespace fails closed.
    assert!(
        verify_detached_sshsig(
            payload,
            sig_pem.as_bytes(),
            "release",
            std::slice::from_ref(&pubkey_line),
        )
        .is_err()
    );

    // Wrong key fails closed.
    assert!(
        verify_detached_sshsig(payload, sig_pem.as_bytes(), "file", &[wrong_pubkey_line]).is_err()
    );
    Ok(())
}

#[test]
fn verifies_detached_ed25519_in_raw_base64_and_hex_forms() -> Result<()> {
    let key = SigningKey::from_bytes(&[33_u8; 32]);
    let payload = b"ed25519 signed payload";
    let sig = key.sign(payload);
    let pub_b64 = format!(
        "ed25519:{}",
        base64::engine::general_purpose::STANDARD.encode(key.verifying_key().to_bytes())
    );

    // Raw 64 bytes.
    verify_detached_ed25519(payload, &sig.to_bytes(), std::slice::from_ref(&pub_b64))?;

    // Base64 text.
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
    verify_detached_ed25519(payload, sig_b64.as_bytes(), std::slice::from_ref(&pub_b64))?;

    // Hex text.
    let sig_hex = hex::encode(sig.to_bytes());
    verify_detached_ed25519(payload, sig_hex.as_bytes(), std::slice::from_ref(&pub_b64))?;

    // Tampered payload fails closed.
    assert!(verify_detached_ed25519(b"tampered", &sig.to_bytes(), &[pub_b64]).is_err());
    Ok(())
}

#[test]
fn parses_gnu_and_bsd_sha256sums_and_rejects_conflicts() -> Result<()> {
    let payload = b"tarball-content-v1";
    let digest = hex::encode(Sha256::digest(payload));
    let other = "0".repeat(64);
    let manifest = format!(
        "# release checksums\n\
         {digest}  ./demo-1.0.0.tar.xz\n\
         {other} *other-1.0.0.tar.gz\n\
         SHA256 (bsd-1.0.0.tar.zst) = {digest}\n"
    );

    verify_sha256sums_entry(manifest.as_bytes(), "demo-1.0.0.tar.xz", &digest)?;
    verify_sha256sums_entry(manifest.as_bytes(), "bsd-1.0.0.tar.zst", &digest)?;
    assert!(verify_sha256sums_entry(manifest.as_bytes(), "demo-1.0.0.tar.xz", &other).is_err());
    assert!(verify_sha256sums_entry(manifest.as_bytes(), "missing.tar.xz", &digest).is_err());

    // Conflicting duplicate entry fails closed.
    let conflict = format!("{digest}  demo-1.0.0.tar.xz\n{other}  demo-1.0.0.tar.xz\n");
    assert!(parse_sha256sums_manifest(conflict.as_bytes()).is_err());
    Ok(())
}

#[test]
fn dearmors_pgp_block_and_verifies_crc24() -> Result<()> {
    let payload = b"synthetic-pgp-packet-bytes";
    let crc = pgp_crc24(payload);
    let crc_bytes = [(crc >> 16) as u8, (crc >> 8) as u8, crc as u8];
    let body_b64 = base64::engine::general_purpose::STANDARD.encode(payload);
    let crc_b64 = base64::engine::general_purpose::STANDARD.encode(crc_bytes);
    let armored = format!(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\
         Comment: test key\n\
         \n\
         {body_b64}\n\
         ={crc_b64}\n\
         -----END PGP PUBLIC KEY BLOCK-----\n"
    );

    assert_eq!(dearmor_pgp_public_keys(&armored)?, payload);

    // Corrupted CRC-24 must fail closed.
    let bad_crc = armored.replace(&format!("={crc_b64}"), "=AAAA");
    assert!(dearmor_pgp_public_keys(&bad_crc).is_err());
    Ok(())
}
