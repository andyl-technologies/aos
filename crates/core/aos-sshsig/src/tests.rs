//! Unit tests for OpenSSH SSHSIG armor, wire framing, and signature verification.

use super::*;
use crate::armor::{ARMOR_BEGIN, ARMOR_END};
use crate::wire::{KEY_TYPE, write_string};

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

    let matched = verify_armored_namespace(
        &armored,
        b"payload",
        std::slice::from_ref(&trusted),
        "aos-test",
    )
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
    let b64 =
        base64::engine::general_purpose::STANDARD.encode(ed25519_key_blob(&key.verifying_key()));

    assert!(TrustedEd25519Key::parse(&format!("reg:Ed25519:{b64}")).is_ok());
    assert!(TrustedEd25519Key::parse(&format!("reg:RSA2048:{b64}")).is_err());
    assert!(TrustedEd25519Key::parse(&format!("reg:ed25519:{b64}")).is_err());
    assert!(TrustedEd25519Key::parse_bare_or_named(&format!("reg:RSA2048:{b64}")).is_err());
    assert!(TrustedEd25519Key::parse_bare_or_named(&b64).is_ok());
}
