//! Tests for package event log decoding, replay, and generation attestation verification.

use super::*;

#[test]
fn package_event_log_verifier_accepts_catalog_match() {
    let tmp = TempDir::new().expect("tempdir");
    let (log, root_hash, measurement) =
        measured_fixture_log(&tmp, br#"{"package":"web","network":"private"}"#);
    let pcr15 = replay_package_event_log_pcr15(&log).expect("pcr replay");
    let catalog = vec![catalog_meta(&root_hash, &measurement)];

    let verified =
        verify_package_event_log_against_catalog(&log, &pcr15, &catalog).expect("verify log");

    assert_eq!(verified.pcr15, pcr15);
    assert_eq!(verified.package_count, 1);
    assert_eq!(verified.current_packages.len(), 1);
    assert_eq!(verified.current_packages[0].name, "web");
    assert_eq!(verified.current_packages[0].version, "1.0");
    assert_eq!(verified.current_packages[0].root_digest, root_hash);
    assert_eq!(
        verified.current_packages[0].measurement,
        measurement.trim_start_matches("sha256:")
    );
}

#[test]
fn package_event_log_decoder_accepts_jsonl_bytes() {
    let tmp = TempDir::new().expect("tempdir");
    let (log, _, _) = measured_fixture_log(&tmp, br#"{"package":"web","network":"private"}"#);

    let decoded = decode_package_event_log_bytes(log.as_bytes()).expect("jsonl decode");

    assert_eq!(decoded, log);
}

#[test]
fn package_event_log_decoder_accepts_tcg_pcr_event2_binary_profile() {
    let tmp = TempDir::new().expect("tempdir");
    let (log, root_hash, measurement) =
        measured_fixture_log(&tmp, br#"{"package":"web","network":"private"}"#);
    let pcr15 = replay_package_event_log_pcr15(&log).expect("pcr replay");
    let catalog = vec![catalog_meta(&root_hash, &measurement)];
    let binary = tcg_pcr_event2_log_from_jsonl(&log);

    let decoded = decode_package_event_log_bytes(&binary).expect("binary decode");
    let verified = verify_package_event_log_against_catalog(&decoded, &pcr15, &catalog)
        .expect("verify binary event log");

    assert_eq!(decoded, log);
    assert_eq!(verified.pcr15, pcr15);
    assert_eq!(verified.package_count, 1);
}

#[test]
fn package_event_log_decoder_rejects_unsupported_tcg_digest_count() {
    let tmp = TempDir::new().expect("tempdir");
    let (log, _, _) = measured_fixture_log(&tmp, br#"{"package":"web","network":"private"}"#);
    let mut binary = tcg_pcr_event2_log_from_jsonl(&log);
    binary[8..12].copy_from_slice(&2u32.to_le_bytes());

    let err = decode_package_event_log_bytes(&binary).unwrap_err();

    assert!(format!("{err:#}").contains("digest entries"));
}

#[test]
fn package_event_log_verifier_accepts_legacy_record_shape() {
    let tmp = TempDir::new().expect("tempdir");
    let (log, root_hash, measurement) =
        measured_fixture_log(&tmp, br#"{"package":"web","network":"private"}"#);
    let legacy_log = legacy_event_log_without_pcr_event_fields(&log);
    let pcr15 = replay_package_event_log_pcr15(&legacy_log).expect("pcr replay");
    let catalog = vec![catalog_meta(&root_hash, &measurement)];

    let verified = verify_package_event_log_against_catalog(&legacy_log, &pcr15, &catalog)
        .expect("verify legacy log");

    assert_eq!(verified.pcr15, pcr15);
    assert_eq!(verified.package_count, 1);
}

#[test]
fn package_event_log_verifier_replays_from_pcr_baseline() {
    let tmp = TempDir::new().expect("tempdir");
    let manifest = br#"{"package":"web","network":"private"}"#;
    let installed = installed_fixture(manifest);
    let apm = installed.apm.as_ref().expect("apm metadata");
    let root_hash = package_root_digest(apm).expect("package root digest");
    let manifest_digest = package_manifest_digest_bytes(manifest);
    let measurement =
        package_measurement_digest(&apm.name, &apm.version, &root_hash, &manifest_digest);
    let baseline = format!("sha256:{}", "11".repeat(32));
    let mut events = vec![pcr_baseline_event(&baseline)];
    events.extend(measurement_events(tmp.path(), &[installed]).expect("events"));
    append_event_log(tmp.path(), &events).expect("append log");
    let log = fs::read_to_string(tmp.path().join(AOS_PACKAGE_CEL_REL)).expect("log");
    let pcr15 = replay_package_event_log_pcr15(&log).expect("pcr replay");
    let catalog =
        package_measurement_catalog_from_package_meta(&[catalog_meta(&root_hash, &measurement)])
            .expect("catalog");

    let verified = verify_package_event_log_against_measurement_catalog(
        &log,
        &pcr15,
        Some(&baseline),
        &catalog,
    )
    .expect("verify log");

    assert_eq!(verified.pcr15, pcr15);
    assert_eq!(verified.package_count, 1);
    assert_ne!(
        pcr15,
        "0000000000000000000000000000000000000000000000000000000000000000"
    );
}

#[test]
fn append_event_log_continues_sequence_numbers() {
    let tmp = TempDir::new().expect("tempdir");
    let manifest = br#"{"package":"web","network":"private"}"#;
    let installed = installed_fixture(manifest);
    let events = measurement_events(tmp.path(), &[installed]).expect("events");

    append_event_log(tmp.path(), &events[..1]).expect("append first event");
    append_event_log(tmp.path(), &events[1..]).expect("append remaining events");

    let log = fs::read_to_string(tmp.path().join(AOS_PACKAGE_CEL_REL)).expect("log");
    let sequence_numbers = log
        .lines()
        .map(|line| {
            let record: serde_json::Value = serde_json::from_str(line).expect("record json");
            record["sequence_number"].as_u64().expect("sequence number")
        })
        .collect::<Vec<_>>();
    assert_eq!(sequence_numbers, [1, 2]);
}

#[test]
fn generation_attestation_event_is_replayable_and_identity_bound() {
    let tmp = TempDir::new().expect("tempdir");
    let generation_id = format!("1:sha256:{}", "c".repeat(64));
    let record = serde_json::json!({
        "schema": crate::GENERATION_SCHEMA,
        "activation_id": format!("sha256:{}", "a".repeat(64)),
        "sequence": 1,
        "profile_generation": 1,
        "content": format!("sha256:{}", "c".repeat(64)),
        "evaluation_sha256": "sha256:manifest",
        "inputs": {},
        "eval_mode": "pure-eval",
        "quote_status": "quoted"
    });
    let canonical =
        String::from_utf8(aos_core::json::canonical_json(&record).expect("canonical record"))
            .expect("canonical JSON is UTF-8");
    let activation_a = format!("sha256:{}", "a".repeat(64));
    assert!(
        !measure_generation_attestation(
            tmp.path(),
            &generation_id,
            &activation_a,
            canonical.as_bytes(),
        )
        .expect("measure fixture")
    );
    assert!(
        !measure_generation_attestation(
            tmp.path(),
            &generation_id,
            &activation_a,
            canonical.as_bytes(),
        )
        .expect("replay measured fixture idempotently")
    );
    let log = fs::read_to_string(tmp.path().join(AOS_PACKAGE_CEL_REL)).expect("event log");
    assert_eq!(
        log.lines().count(),
        1,
        "retry must not duplicate the PCR event"
    );
    let recovery_event = MeasurementEvent {
        event_type: GENERATION_EVENT_TYPE,
        digest: format!("sha256:{}", digest_for_word(&canonical)),
        word: canonical.clone(),
        extends_pcr: true,
        pcr_value: None,
        package: None,
        package_count: None,
        generation_id: Some(generation_id.clone()),
        activation_id: Some(activation_a.clone()),
    };
    let recovery = generation_measurement_recovery(tmp.path(), &recovery_event)
        .expect("recover generation measurement");
    assert!(recovery.before.starts_with("sha256:"));
    assert!(recovery.after.starts_with("sha256:"));
    assert!(recovery.replayed.starts_with("sha256:"));
    let digest = Sha256::digest(canonical.as_bytes());
    let mut pcr_hasher = Sha256::new();
    pcr_hasher.update([0_u8; 32]);
    pcr_hasher.update(digest);
    let expected_pcr = hex::encode(pcr_hasher.finalize());
    let verified =
        verify_package_event_log_against_measurement_catalog(&log, &expected_pcr, None, &[])
            .expect("verify generation event");
    assert_eq!(
        verified.generation_attestations.get(&activation_a),
        Some(&format!("sha256:{}", hex::encode(digest)))
    );

    let conflicting = canonical.replace("sha256:manifest", "sha256:other");
    let error = measure_generation_attestation(
        tmp.path(),
        &generation_id,
        &activation_a,
        conflicting.as_bytes(),
    )
    .expect_err("same activation id with different record must fail");
    assert!(error.to_string().contains("disagrees"));

    let activation_b = format!("sha256:{}", "b".repeat(64));
    let second = conflicting.replace(&activation_a, &activation_b);
    assert!(
        !measure_generation_attestation(
            tmp.path(),
            &generation_id,
            &activation_b,
            second.as_bytes(),
        )
        .expect("a new activation of the same generation must append")
    );
    let log = fs::read_to_string(tmp.path().join(AOS_PACKAGE_CEL_REL)).expect("event log");
    assert_eq!(log.lines().count(), 2);
    let pcr15 = replay_package_event_log_pcr15(&log).expect("replay repeated activation");
    let verified = verify_package_event_log_against_measurement_catalog(&log, &pcr15, None, &[])
        .expect("verify repeated activation events");
    assert_eq!(verified.generation_attestations.len(), 2);
    assert_eq!(
        verified
            .generation_attestation_prefix_digests
            .get(&activation_b)
            .map(Vec::len),
        Some(1)
    );
}

#[test]
fn package_event_log_verifier_rejects_pcr_mismatch() {
    let tmp = TempDir::new().expect("tempdir");
    let (log, root_hash, measurement) =
        measured_fixture_log(&tmp, br#"{"package":"web","network":"private"}"#);
    let catalog = vec![catalog_meta(&root_hash, &measurement)];
    let wrong_pcr = "0000000000000000000000000000000000000000000000000000000000000000";

    let err = verify_package_event_log_against_catalog(&log, wrong_pcr, &catalog).unwrap_err();

    assert!(format!("{err:#}").contains("replayed PCR 15"));
}

#[test]
fn package_event_log_verifier_rejects_digest_list_mismatch() {
    let tmp = TempDir::new().expect("tempdir");
    let (log, root_hash, measurement) =
        measured_fixture_log(&tmp, br#"{"package":"web","network":"private"}"#);
    let pcr15 = replay_package_event_log_pcr15(&log).expect("pcr replay");
    let mut lines = log.lines().collect::<Vec<_>>();
    let mut package: serde_json::Value = serde_json::from_str(lines[1]).expect("package event");
    package["digests"][0]["digest"] =
        serde_json::Value::String(format!("sha256:{}", "bb".repeat(32)));
    let rewritten_package = serde_json::to_string(&package).expect("package json");
    lines[1] = &rewritten_package;
    let tampered = lines.join("\n") + "\n";
    let catalog = vec![catalog_meta(&root_hash, &measurement)];

    let err = verify_package_event_log_against_catalog(&tampered, &pcr15, &catalog).unwrap_err();

    assert!(format!("{err:#}").contains("digest list does not match"));
}

#[test]
fn package_event_log_verifier_rejects_partial_pcr_event_shape() {
    let tmp = TempDir::new().expect("tempdir");
    let (log, root_hash, measurement) =
        measured_fixture_log(&tmp, br#"{"package":"web","network":"private"}"#);
    let pcr15 = replay_package_event_log_pcr15(&log).expect("pcr replay");
    let mut lines = log.lines().collect::<Vec<_>>();
    let mut package_set: serde_json::Value = serde_json::from_str(lines[0]).expect("set event");
    package_set
        .as_object_mut()
        .expect("set event object")
        .remove("digests");
    let rewritten_set = serde_json::to_string(&package_set).expect("set json");
    lines[0] = &rewritten_set;
    let tampered = lines.join("\n") + "\n";
    let catalog = vec![catalog_meta(&root_hash, &measurement)];

    let err = verify_package_event_log_against_catalog(&tampered, &pcr15, &catalog).unwrap_err();

    assert!(format!("{err:#}").contains("missing digests"));
}

#[test]
fn package_event_log_verifier_rejects_null_pcr_event_field() {
    let tmp = TempDir::new().expect("tempdir");
    let (log, root_hash, measurement) =
        measured_fixture_log(&tmp, br#"{"package":"web","network":"private"}"#);
    let pcr15 = replay_package_event_log_pcr15(&log).expect("pcr replay");
    let mut lines = log.lines().collect::<Vec<_>>();
    let mut package_set: serde_json::Value = serde_json::from_str(lines[0]).expect("set event");
    package_set["digests"] = serde_json::Value::Null;
    let rewritten_set = serde_json::to_string(&package_set).expect("set json");
    lines[0] = &rewritten_set;
    let tampered = lines.join("\n") + "\n";
    let catalog = vec![catalog_meta(&root_hash, &measurement)];

    let err = verify_package_event_log_against_catalog(&tampered, &pcr15, &catalog).unwrap_err();

    assert!(format!("{err:#}").contains("invalid type: null"));
}

#[test]
fn package_event_log_verifier_rejects_sequence_number_mismatch() {
    let tmp = TempDir::new().expect("tempdir");
    let (log, root_hash, measurement) =
        measured_fixture_log(&tmp, br#"{"package":"web","network":"private"}"#);
    let pcr15 = replay_package_event_log_pcr15(&log).expect("pcr replay");
    let mut lines = log.lines().collect::<Vec<_>>();
    let mut package_set: serde_json::Value = serde_json::from_str(lines[0]).expect("set event");
    package_set["sequence_number"] = serde_json::Value::from(2);
    let rewritten_set = serde_json::to_string(&package_set).expect("set json");
    lines[0] = &rewritten_set;
    let tampered = lines.join("\n") + "\n";
    let catalog = vec![catalog_meta(&root_hash, &measurement)];

    let err = verify_package_event_log_against_catalog(&tampered, &pcr15, &catalog).unwrap_err();

    assert!(format!("{err:#}").contains("sequence_number"));
}

#[test]
fn package_event_log_verifier_rejects_catalog_mismatch() {
    let tmp = TempDir::new().expect("tempdir");
    let (log, root_hash, _) =
        measured_fixture_log(&tmp, br#"{"package":"web","network":"private"}"#);
    let pcr15 = replay_package_event_log_pcr15(&log).expect("pcr replay");
    let catalog = vec![catalog_meta(
        &root_hash,
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    )];

    let err = verify_package_event_log_against_catalog(&log, &pcr15, &catalog).unwrap_err();

    assert!(format!("{err:#}").contains("registry golden measurement"));
}

#[test]
fn package_event_log_verifier_rejects_empty_log() {
    let err = verify_package_event_log_against_catalog(
        "",
        "0000000000000000000000000000000000000000000000000000000000000000",
        &[],
    )
    .unwrap_err();

    assert!(format!("{err:#}").contains("no package-set event"));
}

#[test]
fn package_event_log_verifier_accepts_empty_package_set_event() {
    let tmp = TempDir::new().expect("tempdir");
    append_event_log(
        tmp.path(),
        &measurement_events(tmp.path(), &[]).expect("events"),
    )
    .expect("write events");
    let log = fs::read_to_string(tmp.path().join(AOS_PACKAGE_CEL_REL)).expect("log");
    let pcr15 = replay_package_event_log_pcr15(&log).expect("pcr replay");

    let verified = verify_package_event_log_against_catalog(&log, &pcr15, &[]).expect("verify log");

    assert_eq!(verified.package_count, 0);
    assert!(verified.current_packages.is_empty());
}

#[test]
fn package_event_log_verifier_reports_latest_package_set() {
    let tmp = TempDir::new().expect("tempdir");
    let manifest = br#"{"package":"web","network":"private"}"#;
    let installed = installed_fixture(manifest);
    let root_hash = package_root_digest(installed.apm.as_ref().expect("apm metadata"))
        .expect("package root digest");
    let manifest_digest = package_manifest_digest_bytes(manifest);
    let measurement = package_measurement_digest("web", "1.0", &root_hash, &manifest_digest);
    append_event_log(
        tmp.path(),
        &measurement_events(tmp.path(), &[installed]).expect("events"),
    )
    .expect("write events");
    append_event_log(
        tmp.path(),
        &measurement_events(tmp.path(), &[]).expect("events"),
    )
    .expect("write events");
    let log = fs::read_to_string(tmp.path().join(AOS_PACKAGE_CEL_REL)).expect("log");
    let pcr15 = replay_package_event_log_pcr15(&log).expect("pcr replay");
    let catalog = vec![catalog_meta(&root_hash, &measurement)];

    let verified =
        verify_package_event_log_against_catalog(&log, &pcr15, &catalog).expect("verify log");

    assert_eq!(verified.package_count, 1);
    assert!(verified.current_packages.is_empty());
}

#[test]
fn package_event_log_verifier_rejects_package_set_digest_mismatch() {
    let tmp = TempDir::new().expect("tempdir");
    let (log, root_hash, measurement) =
        measured_fixture_log(&tmp, br#"{"package":"web","network":"private"}"#);
    let mut lines = log.lines().collect::<Vec<_>>();
    let mut package_set: serde_json::Value = serde_json::from_str(lines[0]).expect("set event");
    let wrong_digest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let wrong_word = length_prefixed_word(
        "aos-package-set-v1",
        &[
            ("package-count", "1".to_string()),
            ("package-digests", wrong_digest.to_string()),
        ],
    );
    package_set["event"] = serde_json::Value::String(wrong_word.clone());
    package_set["digest"] =
        serde_json::Value::String(format!("sha256:{}", digest_for_word(&wrong_word)));
    refresh_json_record_pcr_event_fields(&mut package_set);
    let rewritten_set = serde_json::to_string(&package_set).expect("set json");
    lines[0] = &rewritten_set;
    let tampered = lines.join("\n") + "\n";
    let pcr15 = replay_package_event_log_pcr15(&tampered).expect("pcr replay");
    let catalog = vec![catalog_meta(&root_hash, &measurement)];

    let err = verify_package_event_log_against_catalog(&tampered, &pcr15, &catalog).unwrap_err();

    assert!(format!("{err:#}").contains("package-set digest list"));
}

#[test]
fn package_event_log_verifier_rejects_package_set_count_mismatch() {
    let tmp = TempDir::new().expect("tempdir");
    let (log, root_hash, measurement) =
        measured_fixture_log(&tmp, br#"{"package":"web","network":"private"}"#);
    let mut lines = log.lines().collect::<Vec<_>>();
    let mut package_set: serde_json::Value = serde_json::from_str(lines[0]).expect("set event");
    package_set["package_count"] = serde_json::Value::from(0);
    let rewritten_set = serde_json::to_string(&package_set).expect("set json");
    lines[0] = &rewritten_set;
    let tampered = lines.join("\n") + "\n";
    let pcr15 = replay_package_event_log_pcr15(&tampered).expect("pcr replay");
    let catalog = vec![catalog_meta(&root_hash, &measurement)];

    let err = verify_package_event_log_against_catalog(&tampered, &pcr15, &catalog).unwrap_err();

    assert!(format!("{err:#}").contains("package_count does not match"));
}

#[test]
fn empty_package_set_still_has_replayable_set_event() {
    let tmp = TempDir::new().expect("tempdir");

    let events = measurement_events(tmp.path(), &[]).expect("events");

    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, PACKAGE_SET_EVENT_TYPE);
    assert_eq!(events[0].package_count, Some(0));
}
