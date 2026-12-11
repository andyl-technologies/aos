//! Shared test fixtures for package attestation, event logs, and TPM quotes.

use super::*;

pub(super) fn pcr_extension_witness(directory: &Path, exit_status: u8) -> (PathBuf, PathBuf) {
    let bash = std::env::split_paths(&std::env::var_os("PATH").expect("tool PATH"))
        .filter(|directory| directory.starts_with("/nix/store"))
        .map(|directory| directory.join("bash"))
        .find(|path| path.is_file())
        .expect("source-built AOS Bash must be in PATH");
    let bash = fs::canonicalize(bash).expect("resolve source-built Bash");
    assert!(bash.starts_with("/nix/store"));

    let executable = directory.join("pcrextend-witness");
    let capture = directory.join("arguments");
    let quoted_capture = capture.display().to_string().replace('\'', "'\\''");
    fs::write(
        &executable,
        format!(
            "#!{}\nprintf '%s\\n' \"$#\" \"$@\" > '{}'\nexit {}\n",
            bash.display(),
            quoted_capture,
            exit_status
        ),
    )
    .expect("write process witness");
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))
        .expect("make process witness executable");
    (executable, capture)
}

pub(super) fn large_generation_event() -> MeasurementEvent {
    let content = format!("sha256:{}", "c".repeat(64));
    let activation_id = format!("sha256:{}", "a".repeat(64));
    let record = serde_json::json!({
        "schema": crate::GENERATION_SCHEMA,
        "sequence": 1,
        "profile_generation": 1,
        "content": content,
        "activation_id": activation_id,
        "quote": "",
        "inputs": {"retained-evidence": "x".repeat(2 * 1024 * 1024)}
    });
    let word =
        String::from_utf8(aos_core::json::canonical_json(&record).expect("canonical generation"))
            .expect("canonical JSON is UTF-8");
    MeasurementEvent {
        event_type: GENERATION_EVENT_TYPE,
        digest: format!("sha256:{}", digest_for_word(&word)),
        word,
        extends_pcr: true,
        pcr_value: None,
        package: None,
        package_count: None,
        generation_id: Some(format!("1:{content}")),
        activation_id: Some(activation_id),
    }
}

pub(super) fn installed_fixture(manifest: &[u8]) -> InstalledPackageRecord {
    let document_digest = package_manifest_digest_bytes(manifest);
    let deployment = NativeArtifactMeta {
        store_path: format!("/nix/store/{}-web-deployment", "0".repeat(32)),
        nar_hash: format!("sha256:{}", "a".repeat(64)),
        nar_size: manifest.len() as u64,
        document_sha256: document_digest,
        document_size: manifest.len() as u64,
        references: Vec::new(),
    };
    InstalledPackageRecord {
        store_path: "/nix/store/hash-web-1.0".into(),
        pushed_at: 1,
        pushed_by: "apm".into(),
        expires_at: None,
        is_root: true,
        last_accessed: 1,
        access_count: 0,
        apm: Some(PackageInventoryDetails {
            name: "web".into(),
            version: "1.0".into(),
            explicit: true,
            registry: "test".into(),
            installed_at: "2026-06-18T00:00:00Z".into(),
            held: false,
            source_drv: String::new(),
            source_nar_hash: "sha256:nar".into(),
            deployment: Some(deployment),
            module_documentation: None,
            qualification: None,
            attestation: AttestationMeta {
                root_digest: Some(format!("sha256:{}", "a".repeat(64))),
                ..Default::default()
            },
        }),
    }
}

pub(super) fn write_quote_identity_fixture(dir: &Path, seed: &str) {
    for name in [
        "ek.pub", "ek.name", "ek.qname", "ak.pub", "ak.name", "ak.qname",
    ] {
        fs::write(dir.join(name), format!("{seed}:{name}")).expect("identity member");
    }
}

pub(super) fn catalog_meta(root_hash: &str, measurement: &str) -> PackageMeta {
    PackageMeta {
        named_outputs: Default::default(),
        version_requirement: None,
        os_version: None,
        module_dependencies: Vec::new(),
        name: "web".into(),
        version: "1.0".into(),
        description: "Web package".into(),
        homepage: None,
        license: "MIT".into(),
        maintainer: "aos-team".into(),
        platform: "x86_64-linux".into(),
        store_path: "/nix/store/hash-web-1.0".into(),
        nar_hash: "sha256:nar".into(),
        nar_size: 1,
        references: Vec::new(),
        source_drv: String::new(),
        source_nar_hash: "sha256:nar".into(),
        closure_size: 1,
        sysroot: false,
        previous: None,
        images: Vec::new(),
        min_format: Some(PACKAGE_META_FORMAT),
        requires_features: vec!["attestation-v1".into()],
        deployment: None,
        module_documentation: None,
        qualification: None,
        attestation: AttestationMeta {
            root_digest: Some(root_hash.into()),
            root_hash: Some(root_hash.into()),
            root_hash_sig: Some("root.roothash.p7s".into()),
            provenance: None,
            measurement: Some(measurement.into()),
        },
    }
}

pub(super) fn measured_fixture_log(tmp: &TempDir, manifest: &[u8]) -> (String, String, String) {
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
    (log, root_hash, measurement)
}

pub(super) fn legacy_event_log_without_pcr_event_fields(log: &str) -> String {
    let lines = log
        .lines()
        .map(|line| {
            let mut record: serde_json::Value = serde_json::from_str(line).expect("record");
            let object = record.as_object_mut().expect("record object");
            object.remove("sequence_number");
            object.remove("pcr_index");
            object.remove("digests");
            object.remove("event_size");
            serde_json::to_string(&record).expect("legacy record")
        })
        .collect::<Vec<_>>();
    lines.join("\n") + "\n"
}

pub(super) fn refresh_json_record_pcr_event_fields(record: &mut serde_json::Value) {
    let digest = record["digest"].as_str().expect("digest").to_string();
    let event_size = record["event"].as_str().expect("event").len();
    if record.get("event_size").is_some() {
        record["event_size"] = serde_json::Value::from(event_size);
    }
    if let Some(digests) = record
        .get_mut("digests")
        .and_then(|value| value.as_array_mut())
    {
        assert_eq!(digests.len(), 1);
        digests[0]["algorithm"] = serde_json::Value::String(PCR_BANK.into());
        digests[0]["digest"] = serde_json::Value::String(digest);
    }
}

pub(super) fn tcg_pcr_event2_log_from_jsonl(log: &str) -> Vec<u8> {
    let mut binary = Vec::new();
    for (index, line) in log.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let record: OwnedEventLogRecord = serde_json::from_str(line).expect("record");
        validate_event_record_shape(index + 1, &record).expect("record shape");
        let event_type = match record.event_type.as_str() {
            PCR_BASELINE_EVENT_TYPE => TCG_EV_NO_ACTION,
            PACKAGE_SET_EVENT_TYPE | PACKAGE_EVENT_TYPE => TCG_EV_EVENT_TAG,
            other => panic!("unsupported event type {other}"),
        };
        let pcr_index = record.pcr_index.value.expect("pcr_index");
        let digest =
            parse_prefixed_sha256_hex("event digest", &record.digest).expect("event digest");
        let digest = hex::decode(digest).expect("event digest bytes");
        binary.extend_from_slice(&u32::from(pcr_index).to_le_bytes());
        binary.extend_from_slice(&event_type.to_le_bytes());
        binary.extend_from_slice(&1u32.to_le_bytes());
        binary.extend_from_slice(&TCG_ALG_SHA256.to_le_bytes());
        binary.extend_from_slice(&digest);
        binary.extend_from_slice(&(record.event.len() as u32).to_le_bytes());
        binary.extend_from_slice(record.event.as_bytes());
    }
    binary
}
