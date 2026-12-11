//! Tests for TPM quote nonces, bundle snapshots, identity enrollment, and PCR parsers.

use super::*;

#[test]
fn quote_nonce_parser_normalizes_hex() {
    assert_eq!(parse_quote_nonce_hex("A0b1").expect("nonce"), "a0b1");
}

#[test]
fn quote_nonce_parser_rejects_invalid_hex() {
    let odd = parse_quote_nonce_hex("abc").unwrap_err();
    assert!(format!("{odd:#}").contains("even-length"));

    let non_hex = parse_quote_nonce_hex("zz").unwrap_err();
    assert!(format!("{non_hex:#}").contains("only hex"));
}

#[test]
fn quote_bundle_verifier_rejects_invalid_nonce_before_tools() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let err = verify_attestation_quote_bundle(tmp.path(), "zz", &[]).unwrap_err();

    assert!(format!("{err:#}").contains("only hex"));
}

#[test]
fn quote_bundle_snapshot_copies_members_to_private_dir() {
    let tmp = tempfile::tempdir().expect("tempdir");
    for name in [
        "ak.pub",
        "quote.msg",
        "quote.sig",
        "quote.pcrs",
        "ek.pub",
        "ek.name",
        "ek.qname",
        "ak.name",
        "ak.qname",
    ] {
        fs::write(tmp.path().join(name), name).expect("bundle member");
    }

    let snapshot = private_quote_bundle_snapshot(tmp.path(), true).expect("snapshot");

    assert_ne!(snapshot.parent(), Some(tmp.path()));
    assert_eq!(
        fs::metadata(&snapshot)
            .expect("snapshot metadata")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    for name in [
        "ak.pub",
        "quote.msg",
        "quote.sig",
        "quote.pcrs",
        "ek.pub",
        "ek.name",
        "ek.qname",
        "ak.name",
        "ak.qname",
    ] {
        let copied = fs::read_to_string(snapshot.join(name)).expect("copied member");
        assert_eq!(copied, name);
    }
    fs::remove_dir_all(snapshot).expect("cleanup snapshot");
}

#[test]
fn quote_identity_catalog_accepts_matching_identity() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_quote_identity_fixture(tmp.path(), "node-a");
    let identity = quote_identity_digests(tmp.path()).expect("identity");
    let identity_file = tmp.path().join("identity.json");
    fs::write(
        &identity_file,
        serde_json::json!({
            "version": 1,
            "anchors": [{
                "label": "node-a",
                "identity": identity,
            }],
        })
        .to_string(),
    )
    .expect("identity catalog");

    let anchor = verify_quote_bundle_trust(tmp.path(), &[identity_file]).expect("pinned identity");

    assert_eq!(
        anchor,
        Some(PackageQuoteTrustMatch {
            label: "node-a".into(),
            ak_ek_trusted: false,
        })
    );
}

#[test]
fn quote_identity_enrollment_writes_catalog_and_marks_trusted() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_quote_identity_fixture(tmp.path(), "node-a");
    let catalog = tmp.path().join("quote-identity.json");
    let evidence = tmp.path().join("credential-activation.txt");
    fs::write(&evidence, "credential activation transcript").expect("evidence");

    let enrolled = enroll_quote_identity(
        tmp.path(),
        &catalog,
        "node-a",
        "credential-activation",
        &evidence,
    )
    .expect("enroll identity");

    assert_eq!(enrolled.label, "node-a");
    assert_eq!(enrolled.method, "credential-activation");
    assert!(enrolled.evidence_sha256.starts_with("sha256:"));

    let trust =
        verify_quote_bundle_trust(tmp.path(), &[catalog.clone()]).expect("enrolled identity");
    assert_eq!(
        trust,
        Some(PackageQuoteTrustMatch {
            label: "node-a".into(),
            ak_ek_trusted: true,
        })
    );
    let duplicate = enroll_quote_identity(
        tmp.path(),
        &catalog,
        "node-a-again",
        "credential-activation",
        &evidence,
    )
    .unwrap_err();
    assert!(format!("{duplicate:#}").contains("already contains this AK/EK identity"));
}

#[test]
fn quote_identity_enrollment_wins_over_duplicate_legacy_pin() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_quote_identity_fixture(tmp.path(), "node-a");
    let identity = quote_identity_digests(tmp.path()).expect("identity");
    let legacy_pin = tmp.path().join("legacy-pin.json");
    fs::write(
        &legacy_pin,
        serde_json::json!({
            "version": 1,
            "anchors": [{
                "label": "legacy-node-a",
                "identity": identity,
            }],
        })
        .to_string(),
    )
    .expect("legacy pin catalog");
    let enrolled_catalog = tmp.path().join("enrolled.json");
    let evidence = tmp.path().join("credential-activation.txt");
    fs::write(&evidence, "credential activation transcript").expect("evidence");
    enroll_quote_identity(
        tmp.path(),
        &enrolled_catalog,
        "enrolled-node-a",
        "credential-activation",
        &evidence,
    )
    .expect("enroll identity");

    let trust = verify_quote_bundle_trust(tmp.path(), &[legacy_pin, enrolled_catalog])
        .expect("enrolled identity");

    assert_eq!(
        trust,
        Some(PackageQuoteTrustMatch {
            label: "enrolled-node-a".into(),
            ak_ek_trusted: true,
        })
    );
}

#[test]
fn quote_identity_enrollment_rejects_unknown_method() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_quote_identity_fixture(tmp.path(), "node-a");
    let evidence = tmp.path().join("evidence.txt");
    fs::write(&evidence, "proof").expect("evidence");

    let err = enroll_quote_identity(
        tmp.path(),
        &tmp.path().join("quote-identity.json"),
        "node-a",
        "web-of-trust",
        &evidence,
    )
    .unwrap_err();

    assert!(format!("{err:#}").contains("credential-activation"));
}

#[test]
fn quote_identity_catalog_rejects_mismatched_identity() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let bundle = tmp.path().join("bundle");
    let enrolled = tmp.path().join("enrolled");
    fs::create_dir_all(&bundle).expect("bundle dir");
    fs::create_dir_all(&enrolled).expect("enrolled dir");
    write_quote_identity_fixture(&bundle, "node-a");
    write_quote_identity_fixture(&enrolled, "node-b");
    let identity = quote_identity_digests(&enrolled).expect("identity");
    let identity_file = tmp.path().join("identity.json");
    fs::write(
        &identity_file,
        serde_json::json!({
            "version": 1,
            "anchors": [{
                "label": "node-b",
                "identity": identity,
            }],
        })
        .to_string(),
    )
    .expect("identity catalog");

    let err = verify_quote_bundle_trust(&bundle, &[identity_file]).unwrap_err();

    assert!(format!("{err:#}").contains("did not match any pinned identity"));
}

#[test]
fn quote_identity_catalog_validates_all_requested_files_before_matching() {
    let tmp = tempfile::tempdir().expect("tempdir");
    write_quote_identity_fixture(tmp.path(), "node-a");
    let identity = quote_identity_digests(tmp.path()).expect("identity");
    let matching_file = tmp.path().join("matching.json");
    let malformed_file = tmp.path().join("malformed.json");
    fs::write(
        &matching_file,
        serde_json::json!({
            "version": 1,
            "anchors": [{
                "label": "node-a",
                "identity": identity,
            }],
        })
        .to_string(),
    )
    .expect("matching identity catalog");
    let mut malformed_identity = quote_identity_digests(tmp.path()).expect("identity");
    malformed_identity.ak_public_sha256 = "sha256:not-a-digest".to_string();
    fs::write(
        &malformed_file,
        serde_json::json!({
            "version": 1,
            "anchors": [{
                "label": "bad",
                "identity": malformed_identity,
            }],
        })
        .to_string(),
    )
    .expect("malformed identity catalog");

    let err = verify_quote_bundle_trust(tmp.path(), &[matching_file, malformed_file]).unwrap_err();

    assert!(format!("{err:#}").contains("ak_public_sha256"));
}

#[test]
fn trusted_tpm2_tool_path_requires_absolute_expected_binary() {
    let path = validate_trusted_tpm2_tool_path(
        "AOS_TPM2_QUOTE",
        "tpm2_quote",
        "/nix/store/hash-tpm2-tools-5.7/bin/tpm2_quote",
    )
    .expect("trusted path");
    assert_eq!(
        path,
        PathBuf::from("/nix/store/hash-tpm2-tools-5.7/bin/tpm2_quote")
    );

    let relative =
        validate_trusted_tpm2_tool_path("AOS_TPM2_QUOTE", "tpm2_quote", "bin/tpm2_quote")
            .unwrap_err();
    assert!(format!("{relative:#}").contains("absolute tpm2_quote"));

    let wrong =
        validate_trusted_tpm2_tool_path("AOS_TPM2_QUOTE", "tpm2_quote", "/usr/bin/tpm2_pcrread")
            .unwrap_err();
    assert!(format!("{wrong:#}").contains("absolute tpm2_quote"));
}

#[test]
fn quote_pcr_values_extracts_pcr15() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("quote.pcrs");
    let mut values = Vec::new();
    values.extend([0x07; 32]);
    values.extend([0x0b; 32]);
    values.extend([0x0c; 32]);
    values.extend([0x15; 32]);
    fs::write(&path, values).expect("pcr values");

    let pcr15 = quoted_pcr15_from_values_file(&path).expect("quoted pcr15");

    assert_eq!(pcr15, "15".repeat(32));
}

#[test]
fn quote_pcr_values_rejects_unexpected_size() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("quote.pcrs");
    fs::write(&path, [0u8; 31]).expect("pcr values");

    let err = quoted_pcr15_from_values_file(&path).unwrap_err();

    assert!(format!("{err:#}").contains("expected 128"));
}

#[test]
fn tpm2_pcrread_parser_extracts_pcr15() {
    let output = format!(
        "sha256:\n  7 : 0x{}\n  15 : 0x{}\n",
        "07".repeat(32),
        "ab".repeat(32)
    );

    let pcr15 = parse_tpm2_pcrread_pcr15(&output).expect("pcr15");
    let pcr7 = parse_tpm2_pcrread_value(&output, 7).expect("pcr7");

    assert_eq!(pcr15, format!("sha256:{}", "ab".repeat(32)));
    assert_eq!(pcr7, format!("sha256:{}", "07".repeat(32)));
}

#[test]
fn quote_output_dir_must_be_new_absolute_and_private() {
    let parent = tempfile::tempdir().expect("tempdir");
    let output_dir = parent.path().join("quote");

    create_private_quote_output_dir(&output_dir).expect("private output dir");
    let metadata = fs::symlink_metadata(&output_dir).expect("metadata");
    assert!(metadata.is_dir());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o700);

    let reused = create_private_quote_output_dir(&output_dir).unwrap_err();
    assert!(format!("{reused:#}").contains("must not already exist"));

    let relative = create_private_quote_output_dir(Path::new("relative-quote")).unwrap_err();
    assert!(format!("{relative:#}").contains("absolute path"));
}

#[test]
fn quote_output_dir_rejects_symlink_parent() {
    let parent = tempfile::tempdir().expect("tempdir");
    let real_parent = parent.path().join("real");
    let link_parent = parent.path().join("link");
    fs::create_dir(&real_parent).expect("real parent");
    std::os::unix::fs::symlink(&real_parent, &link_parent).expect("symlink parent");

    let err = create_private_quote_output_dir(&link_parent.join("quote")).unwrap_err();
    assert!(format!("{err:#}").contains("parent must be a real directory"));
}
