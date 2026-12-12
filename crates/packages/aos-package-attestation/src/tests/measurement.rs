//! Tests for PCR extension transport, package measurements, and golden catalogs.

use super::*;

#[test]
fn pcr_extension_transports_large_records_as_exact_bounded_digest_arguments() {
    // This is a real process/argv witness, not a simulated TPM proof.
    let tmp = tempfile::tempdir().expect("fixture");
    let (executable, capture) = pcr_extension_witness(tmp.path(), 0);
    let event = large_generation_event();
    assert!(event.word.len() > 2 * 1024 * 1024);
    append_event_log(tmp.path(), std::slice::from_ref(&event)).expect("durable CEL");
    let cel_path = tmp.path().join(AOS_PACKAGE_CEL_REL);
    let before = fs::read(&cel_path).expect("original CEL bytes");

    extend_pcr15(&executable, std::slice::from_ref(&event)).expect("bounded process transport");

    let argument = format!(
        "15:sha256={}",
        hex::encode(Sha256::digest(event.word.as_bytes()))
    );
    assert_eq!(
        fs::read_to_string(capture).unwrap(),
        format!("1\n{argument}\n")
    );
    assert!(argument.len() < 128);
    assert_eq!(fs::read(&cel_path).unwrap(), before);
    let record: OwnedEventLogRecord = serde_json::from_slice(&before).expect("CEL event");
    assert_eq!(record.event, event.word);
    assert_eq!(record.digest, event.digest);

    let recovery =
        generation_measurement_recovery(tmp.path(), &event).expect("recover exact event");
    let mut expected = Sha256::new();
    expected.update([0u8; 32]);
    expected.update(Sha256::digest(event.word.as_bytes()));
    assert_eq!(recovery.before, format!("sha256:{}", "0".repeat(64)));
    assert_eq!(
        recovery.after,
        format!("sha256:{}", hex::encode(expected.finalize()))
    );
    assert_eq!(recovery.replayed, recovery.after);
    assert!(recovery.found && !recovery.has_later_extends);
    let log = String::from_utf8(before).unwrap();
    verify_package_event_log_against_measurement_catalog(&log, &recovery.after, None, &[])
        .expect("unchanged full-record CEL verifies");
}

#[test]
fn pcr_extension_rejects_digest_mismatch_before_starting_the_process() {
    let tmp = tempfile::tempdir().expect("fixture");
    let (executable, capture) = pcr_extension_witness(tmp.path(), 0);
    let mut event = large_generation_event();
    event.digest = format!("sha256:{}", "0".repeat(64));

    let error = extend_pcr15(&executable, &[event]).expect_err("mismatched event");

    assert!(
        error
            .to_string()
            .contains("differs from its exact recorded bytes")
    );
    assert!(
        !capture.exists(),
        "the helper must not run for a mismatched digest"
    );
}

#[test]
fn pcr_extension_failure_preserves_durable_cel_and_recovery_prefix() {
    let tmp = tempfile::tempdir().expect("fixture");
    let (executable, capture) = pcr_extension_witness(tmp.path(), 23);
    let event = large_generation_event();
    append_event_log(tmp.path(), std::slice::from_ref(&event))
        .expect("durable CEL before extension");
    let cel_path = tmp.path().join(AOS_PACKAGE_CEL_REL);
    let before = fs::read(&cel_path).unwrap();
    let prefix = generation_measurement_recovery(tmp.path(), &event).unwrap();

    extend_pcr15(&executable, std::slice::from_ref(&event)).expect_err("failed process witness");

    assert!(capture.exists(), "the real helper process ran and failed");
    assert_eq!(fs::read(&cel_path).unwrap(), before);
    let recovery = generation_measurement_recovery(tmp.path(), &event).unwrap();
    assert_eq!(recovery.before, prefix.before);
    assert_eq!(recovery.after, prefix.after);
    assert!(recovery.found && !recovery.has_later_extends);
    // A TPM-less retry reads the original event rather than appending it.
    assert!(
        !measure_generation_attestation(
            tmp.path(),
            event.generation_id.as_deref().unwrap(),
            event.activation_id.as_deref().unwrap(),
            event.word.as_bytes(),
        )
        .unwrap()
    );
    assert_eq!(fs::read(&cel_path).unwrap(), before);
}

#[test]
fn package_measurement_includes_root_and_manifest_digests() {
    let tmp = TempDir::new().expect("tempdir");
    let installed = installed_fixture(br#"{"package":"web","network":"private"}"#);
    let expected_root_digest = package_root_digest(installed.apm.as_ref().expect("apm metadata"))
        .expect("package root digest");

    let events = measurement_events(tmp.path(), &[installed]).expect("events");

    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type, PACKAGE_SET_EVENT_TYPE);
    let package = events[1].package.as_ref().expect("package event");
    assert_eq!(package.name, "web");
    assert_eq!(package.root_digest, expected_root_digest);
    assert_eq!(
        package.manifest_digest,
        format!(
            "sha256:{}",
            digest_hex(br#"{"package":"web","network":"private"}"#)
        )
    );
    assert!(events[1].word.contains("name=3:web"));
}

#[test]
fn package_measurement_uses_authenticated_payload_root_digest() {
    let tmp = TempDir::new().expect("tempdir");
    let mut installed = installed_fixture(br#"{"package":"web","network":"private"}"#);
    installed
        .apm
        .as_mut()
        .unwrap()
        .deployment
        .as_mut()
        .unwrap()
        .nar_hash = format!("sha256:{}", "b".repeat(64));
    let expected_root_digest = package_root_digest(installed.apm.as_ref().expect("apm metadata"))
        .expect("package root digest");

    let events = measurement_events(tmp.path(), &[installed]).expect("events");

    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type, PACKAGE_SET_EVENT_TYPE);
    assert_eq!(events[0].package_count, Some(1));
    let package = events[1].package.as_ref().expect("package event");
    assert_eq!(package.root_digest, expected_root_digest);
    assert_eq!(package.root_digest, format!("sha256:{}", "a".repeat(64)));
}

#[test]
fn native_companion_commitments_change_package_measurements() {
    let baseline = installed_fixture(br#"{"package":"web"}"#);
    let baseline_apm = baseline.apm.as_ref().unwrap();
    let original = package_manifest_digest(baseline_apm).unwrap();
    let companion = NativeArtifactMeta {
        store_path: format!("/nix/store/{}-web-companion", "1".repeat(32)),
        nar_hash: format!("sha256:{}", "c".repeat(64)),
        nar_size: 100,
        document_sha256: format!("sha256:{}", "d".repeat(64)),
        document_size: 50,
        references: Vec::new(),
    };

    let mut with_docs = baseline_apm.clone();
    with_docs.module_documentation = Some(companion.clone());
    let mut with_qualification = baseline_apm.clone();
    with_qualification.qualification = Some(companion);

    let docs_digest = package_manifest_digest(&with_docs).unwrap();
    let qualification_digest = package_manifest_digest(&with_qualification).unwrap();
    assert_ne!(original, docs_digest);
    assert_ne!(original, qualification_digest);
    assert_ne!(docs_digest, qualification_digest);

    with_qualification
        .qualification
        .as_mut()
        .unwrap()
        .document_sha256 = "invalid".into();
    assert!(package_manifest_digest(&with_qualification).is_err());
}

#[test]
fn package_measurement_changes_when_manifest_changes() {
    let tmp = TempDir::new().expect("tempdir");
    let first = installed_fixture(br#"{"package":"web","network":"private"}"#);
    let first_digest = measurement_events(tmp.path(), &[first]).expect("first")[1]
        .digest
        .clone();
    let second = installed_fixture(br#"{"package":"web","network":"host"}"#);
    let second_digest = measurement_events(tmp.path(), &[second]).expect("second")[1]
        .digest
        .clone();

    assert_ne!(first_digest, second_digest);
}

#[test]
fn package_measurement_accepts_matching_registry_measurement() {
    let tmp = TempDir::new().expect("tempdir");
    let manifest = br#"{"package":"web","network":"private"}"#;
    let mut installed = installed_fixture(manifest);
    let apm = installed.apm.as_mut().expect("apm metadata");
    let root_hash = package_root_digest(apm).expect("package root digest");
    let manifest_digest = package_manifest_digest_bytes(manifest);
    apm.attestation = AttestationMeta {
        root_digest: Some(root_hash.clone()),
        root_hash: Some(root_hash.clone()),
        root_hash_sig: Some("root.roothash.p7s".into()),
        provenance: None,
        measurement: Some(package_measurement_digest(
            &apm.name,
            &apm.version,
            &root_hash,
            &manifest_digest,
        )),
    };

    measurement_events(tmp.path(), &[installed]).expect("matching measurement");
}

#[test]
fn package_measurement_rejects_mismatched_registry_measurement() {
    let tmp = TempDir::new().expect("tempdir");
    let manifest = br#"{"package":"web","network":"private"}"#;
    let mut installed = installed_fixture(manifest);
    let apm = installed.apm.as_mut().expect("apm metadata");
    apm.attestation = AttestationMeta {
        root_digest: Some(
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        ),
        root_hash: Some(
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        ),
        root_hash_sig: Some("root.roothash.p7s".into()),
        provenance: None,
        measurement: Some(
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
        ),
    };

    let err = measurement_events(tmp.path(), &[installed]).unwrap_err();
    assert!(format!("{err:#}").contains("does not match installed metadata"));
}

#[test]
fn package_measurement_catalog_entries_round_trip_through_json() {
    let tmp = TempDir::new().expect("tempdir");
    let manifest = br#"{"package":"web","network":"private"}"#;
    let installed = installed_fixture(manifest);
    let apm = installed.apm.as_ref().expect("apm metadata");
    let root_hash = package_root_digest(apm).expect("package root digest");
    let manifest_digest = package_manifest_digest_bytes(manifest);
    let measurement =
        package_measurement_digest(&apm.name, &apm.version, &root_hash, &manifest_digest);

    append_event_log(
        tmp.path(),
        &measurement_events(tmp.path(), &[installed]).expect("events"),
    )
    .expect("write events");
    let log = fs::read_to_string(tmp.path().join(AOS_PACKAGE_CEL_REL)).expect("log");
    let pcr15 = replay_package_event_log_pcr15(&log).expect("pcr replay");
    let json = serde_json::to_string(&vec![PackageMeasurementCatalogEntry {
        name: "web".into(),
        version: "1.0".into(),
        root_digest: root_hash,
        measurement,
    }])
    .expect("serialize catalog");
    let catalog =
        serde_json::from_str::<Vec<PackageMeasurementCatalogEntry>>(&json).expect("catalog");

    let verified =
        verify_package_event_log_against_measurement_catalog(&log, &pcr15, None, &catalog)
            .expect("verify seed catalog");

    assert_eq!(verified.package_count, 1);
}

#[test]
fn canonical_package_measurement_catalog_dedupes_matching_entries() {
    let entry = PackageMeasurementCatalogEntry {
        name: "web".into(),
        version: "1.0".into(),
        root_digest: "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            .into(),
        measurement: "sha256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
            .into(),
    };

    let catalog =
        canonical_package_measurement_catalog(&[entry.clone(), entry]).expect("canonical catalog");

    assert_eq!(catalog.len(), 1);
    assert_eq!(
        catalog[0].root_digest,
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert_eq!(
        catalog[0].measurement,
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    );
}

#[test]
fn canonical_package_measurement_catalog_rejects_conflicts() {
    let first = PackageMeasurementCatalogEntry {
        name: "web".into(),
        version: "1.0".into(),
        root_digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .into(),
        measurement: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            .into(),
    };
    let second = PackageMeasurementCatalogEntry {
        measurement: "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
            .into(),
        ..first.clone()
    };

    let err = canonical_package_measurement_catalog(&[first, second]).unwrap_err();

    assert!(format!("{err:#}").contains("conflicting golden measurements"));
}
