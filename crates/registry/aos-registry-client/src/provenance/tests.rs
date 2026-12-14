//! Unit tests for SLSA provenance statements, DSSE verification, and transparency logs.

use super::*;
use std::fs;

use crate::types::{AttestationMeta, PackageMeta};
use tempfile::TempDir;

const REGISTRY: &str = "aos-core";
const KEY_ID: &str = "builder";
const ROOT_HASH: &str =
    "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const MANIFEST_DIGEST: &str =
    "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

struct TestProvenanceKey {
    _tmp: TempDir,
    private_key: std::path::PathBuf,
    trusted_key: String,
}

impl TestProvenanceKey {
    fn trusted(&self) -> Vec<TrustedProvenanceKey> {
        vec![TrustedProvenanceKey {
            key_id: KEY_ID.to_string(),
            key: self.trusted_key.clone(),
            retired_before_sequence: None,
        }]
    }
}

fn test_key() -> TestProvenanceKey {
    let tmp = TempDir::new().unwrap();
    let keypair = crate::sshkey::Ed25519Keypair::from_seed([42_u8; 32]);
    let private_key = tmp.path().join("builder_ed25519");
    fs::write(&private_key, keypair.to_openssh_private_key(REGISTRY)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&private_key, fs::Permissions::from_mode(0o600)).unwrap();
    }
    TestProvenanceKey {
        _tmp: tmp,
        private_key,
        trusted_key: keypair.trust_key_line(REGISTRY),
    }
}

fn signed_statement(statement: serde_json::Value, key: &TestProvenanceKey) -> String {
    sign_statement_dsse_jsonl(&statement, KEY_ID, &key.private_key).unwrap()
}

fn sample_meta() -> PackageMeta {
    let measurement = aos_registry_format::measurement::package_measurement_digest(
        "webapp",
        "1.0.0",
        ROOT_HASH,
        MANIFEST_DIGEST,
    );
    let measurement_hex = measurement.trim_start_matches("sha256:");
    PackageMeta {
        named_outputs: Default::default(),
        version_requirement: None,
        os_version: None,
        module_dependencies: Vec::new(),
        name: "webapp".to_string(),
        version: "1.0.0".to_string(),
        description: String::new(),
        homepage: None,
        license: "MIT".to_string(),
        maintainer: "test".to_string(),
        platform: "x86_64-linux".to_string(),
        store_path: "/nix/store/abc123-webapp-1.0.0".to_string(),
        nar_hash: "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
        nar_size: 1,
        references: Vec::new(),
        source_drv: "/nix/store/srcdrv-webapp-1.0.0.drv".to_string(),
        source_nar_hash: "sha256-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".to_string(),
        closure_size: 1,
        sysroot: false,
        previous: None,
        images: Vec::new(),
        min_format: None,
        requires_features: Vec::new(),
        deployment: None,
        module_documentation: None,
        qualification: None,
        attestation: AttestationMeta {
            root_digest: Some(ROOT_HASH.to_string()),
            root_hash: Some(ROOT_HASH.to_string()),
            root_hash_sig: Some("root.roothash.p7s".to_string()),
            provenance: Some(format!(
                "provenance/w/webapp/x86_64-linux/{measurement_hex}.intoto.jsonl"
            )),
            measurement: Some(measurement),
        },
    }
}

fn statement_for(meta: &PackageMeta) -> serde_json::Value {
    let attestation = &meta.attestation;
    let measurement = attestation.measurement.as_deref().unwrap();
    let provenance = attestation.provenance.as_deref().unwrap();
    let root_digest = attestation.root_digest.as_deref().unwrap();
    let root_hash = attestation.root_hash.as_deref().unwrap();
    let root_hash_sig = attestation.root_hash_sig.as_deref().unwrap();
    let source_uri = format!("nix:{}", meta.source_drv);
    serde_json::json!({
        "_type": STATEMENT_TYPE,
        "subject": [
            {
                "name": meta.store_path.as_str(),
                "digest": digest_map(&meta.nar_hash),
            },
            {
                "name": format!(
                    "aos:package-runtime-binding:{}:{}:{}",
                    meta.name, meta.version, meta.platform
                ),
                "digest": digest_map(MANIFEST_DIGEST),
            },
            {
                "name": format!(
                    "aos:package-measurement:{}:{}:{}",
                    meta.name, meta.version, meta.platform
                ),
                "digest": digest_map(measurement),
            },
        ],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": BUILD_TYPE,
                "externalParameters": {
                    "package": meta.name.as_str(),
                    "version": meta.version.as_str(),
                    "platform": meta.platform.as_str(),
                    "store_path": meta.store_path.as_str(),
                    "root_digest": root_digest,
                    "root_hash": root_hash,
                    "root_hash_sig": root_hash_sig,
                    "provenance": provenance,
                },
                "resolvedDependencies": [
                    {
                        "uri": source_uri,
                        "digest": digest_map(&meta.source_nar_hash),
                    },
                ],
            },
            "runDetails": {
                "builder": {
                    "id": builder_id(REGISTRY, KEY_ID),
                },
            },
        },
    })
}

fn non_verity_meta() -> PackageMeta {
    let root_digest = "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let measurement = aos_registry_format::measurement::package_measurement_digest(
        "webapp",
        "1.0.0",
        root_digest,
        MANIFEST_DIGEST,
    );
    let measurement_hex = measurement.trim_start_matches("sha256:");
    let mut meta = sample_meta();
    meta.attestation = AttestationMeta {
        root_digest: Some(root_digest.to_string()),
        root_hash: None,
        root_hash_sig: None,
        provenance: Some(format!(
            "provenance/w/webapp/x86_64-linux/{measurement_hex}.intoto.jsonl"
        )),
        measurement: Some(measurement),
    };
    meta
}

fn non_verity_statement_for(meta: &PackageMeta) -> serde_json::Value {
    let attestation = &meta.attestation;
    let measurement = attestation.measurement.as_deref().unwrap();
    let provenance = attestation.provenance.as_deref().unwrap();
    let root_digest = attestation.root_digest.as_deref().unwrap();
    serde_json::json!({
        "_type": STATEMENT_TYPE,
        "subject": [
            {
                "name": meta.store_path.as_str(),
                "digest": digest_map(&meta.nar_hash),
            },
            {
                "name": format!(
                    "aos:package-runtime-binding:{}:{}:{}",
                    meta.name, meta.version, meta.platform
                ),
                "digest": digest_map(MANIFEST_DIGEST),
            },
            {
                "name": format!(
                    "aos:package-measurement:{}:{}:{}",
                    meta.name, meta.version, meta.platform
                ),
                "digest": digest_map(measurement),
            },
        ],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": BUILD_TYPE,
                "externalParameters": {
                    "package": meta.name.as_str(),
                    "version": meta.version.as_str(),
                    "platform": meta.platform.as_str(),
                    "store_path": meta.store_path.as_str(),
                    "root_digest": root_digest,
                    "provenance": provenance,
                },
                "resolvedDependencies": [
                    {
                        "uri": format!("nix:{}", meta.source_drv),
                        "digest": digest_map(&meta.source_nar_hash),
                    },
                ],
            },
            "runDetails": {
                "builder": {
                    "id": builder_id(REGISTRY, KEY_ID),
                },
            },
        },
    })
}

#[test]
fn digest_map_uses_nix_nar_hash_for_sri_values() {
    let map = digest_map("sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");

    assert_eq!(
        map["nix:narHash"].as_str(),
        Some("sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    );
    assert!(map.get("sha256").is_none());
}

#[test]
fn digest_map_uses_sha256_for_hex_values() {
    let map =
        digest_map("sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");

    assert_eq!(
        map["sha256"].as_str(),
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    );
    assert!(map.get("nix:narHash").is_none());
}

#[test]
fn ensure_digest_matches_accepts_equivalent_nar_hash_encodings() {
    // The provenance statement keeps the NAR hash in its `nix path-info`
    // SRI spelling, while the loaded registry meta normalizes it to the
    // canonical `sha256:<nix32>` form. Both encode the same digest and must
    // compare equal.
    let sri = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let nix32 = normalize_sha256_nix32(sri);
    assert_ne!(
        sri, nix32,
        "the two spellings must differ for the test to bite"
    );

    let digest = match digest_map(sri) {
        serde_json::Value::Object(map) => map
            .into_iter()
            .map(|(key, value)| {
                (
                    key,
                    value
                        .as_str()
                        .expect("digest values are strings")
                        .to_string(),
                )
            })
            .collect::<BTreeMap<String, String>>(),
        other => panic!("digest_map must return an object, got {other:?}"),
    };

    ensure_digest_matches("package NAR", &digest, &nix32)
        .expect("base32 meta hash must match an SRI statement digest");
}

#[test]
fn verify_package_statement_accepts_bound_slsa_statement() {
    let key = test_key();
    let meta = sample_meta();
    let statement = signed_statement(statement_for(&meta), &key);

    verify_package_statement(&meta, REGISTRY, &statement, &key.trusted()).unwrap();
}

#[test]
fn verify_statement_dsse_rejects_duplicate_trusted_key_material() {
    let key = test_key();
    let meta = sample_meta();
    let statement = signed_statement(statement_for(&meta), &key);
    let mut trusted = key.trusted();
    trusted.push(TrustedProvenanceKey {
        key_id: "alias".to_string(),
        key: key.trusted_key.clone(),
        retired_before_sequence: None,
    });

    let err = verify_statement_dsse_jsonl(&statement, &trusted).unwrap_err();

    assert!(format!("{err:#}").contains("trusted key material"));
}

#[test]
fn retired_provenance_key_is_limited_by_transparency_sequence() {
    let key = test_key();
    let trusted = vec![TrustedProvenanceKey {
        key_id: KEY_ID.to_string(),
        key: key.trusted_key.clone(),
        retired_before_sequence: Some(3),
    }];

    verify_key_allowed_for_transparency_sequence(&trusted, KEY_ID, 2).unwrap();
    let err = verify_key_allowed_for_transparency_sequence(&trusted, KEY_ID, 3).unwrap_err();

    assert!(format!("{err:#}").contains("was retired before transparency sequence 3"));
}

#[test]
fn verify_package_statement_accepts_non_verity_root_digest() {
    let key = test_key();
    let meta = non_verity_meta();
    let statement = signed_statement(non_verity_statement_for(&meta), &key);

    verify_package_statement(&meta, REGISTRY, &statement, &key.trusted()).unwrap();
}

#[test]
fn verify_package_statement_rejects_unsigned_statement() {
    let key = test_key();
    let meta = sample_meta();
    let statement = format!(
        "{}\n",
        serde_json::to_string(&statement_for(&meta)).unwrap()
    );

    let err =
        verify_package_statement(&meta, REGISTRY, &statement, &key.trusted()).unwrap_err();

    assert!(format!("{err:#}").contains("deserializing provenance DSSE envelope"));
}

#[test]
fn verify_package_statement_rejects_wrong_builder_identity() {
    let key = test_key();
    let meta = sample_meta();
    let mut statement = statement_for(&meta);
    statement["predicate"]["runDetails"]["builder"]["id"] =
        serde_json::json!(builder_id(REGISTRY, "other-key"));
    let statement = signed_statement(statement, &key);

    let err =
        verify_package_statement(&meta, REGISTRY, &statement, &key.trusted()).unwrap_err();

    assert!(err.to_string().contains("builder id mismatch"));
}

#[test]
fn verify_package_statement_rejects_runtime_binding_measurement_mismatch() {
    let key = test_key();
    let meta = sample_meta();
    let mut statement = statement_for(&meta);
    statement["subject"][1]["digest"]["sha256"] =
        serde_json::json!("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
    let statement = signed_statement(statement, &key);

    let err =
        verify_package_statement(&meta, REGISTRY, &statement, &key.trusted()).unwrap_err();

    assert!(
        err.to_string()
            .contains("runtime binding digest does not match registry measurement")
    );
}

#[test]
fn verify_package_statement_rejects_source_digest_mismatch() {
    let key = test_key();
    let mut meta = sample_meta();
    let statement = signed_statement(statement_for(&meta), &key);
    meta.source_nar_hash = "sha256-CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=".to_string();

    let err =
        verify_package_statement(&meta, REGISTRY, &statement, &key.trusted()).unwrap_err();

    assert!(
        err.to_string()
            .contains("source derivation NAR nix:narHash digest mismatch")
    );
}

#[test]
fn verify_package_statement_rejects_duplicate_subjects() {
    let key = test_key();
    let meta = sample_meta();
    let mut statement = statement_for(&meta);
    let duplicate = statement["subject"][0].clone();
    statement["subject"].as_array_mut().unwrap().push(duplicate);
    let statement = signed_statement(statement, &key);

    let err =
        verify_package_statement(&meta, REGISTRY, &statement, &key.trusted()).unwrap_err();

    assert!(format!("{err:#}").contains("duplicate subject"));
}

#[test]
fn verify_package_statement_rejects_duplicate_source_dependencies() {
    let key = test_key();
    let meta = sample_meta();
    let mut statement = statement_for(&meta);
    let duplicate =
        statement["predicate"]["buildDefinition"]["resolvedDependencies"][0].clone();
    statement["predicate"]["buildDefinition"]["resolvedDependencies"]
        .as_array_mut()
        .unwrap()
        .push(duplicate);
    let statement = signed_statement(statement, &key);

    let err =
        verify_package_statement(&meta, REGISTRY, &statement, &key.trusted()).unwrap_err();

    assert!(err.to_string().contains("duplicate source dependency"));
}
