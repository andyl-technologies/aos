//! Provenance, transparency-log, and secondary-artifact verification tests.

use super::*;

fn attested_sample_package() -> PackageMeta {
    let root_hash = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let binding_digest = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    let measurement = aos_registry_format::measurement::package_measurement_digest(
        "web",
        "1.0.0",
        root_hash,
        binding_digest,
    );
    let measurement_hex = measurement.trim_start_matches("sha256:");
    let mut meta = sample_package("web", "1.0.0", "/nix/store/abc123-web-1.0.0");
    meta.nar_hash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string();
    meta.source_drv = "/nix/store/srcdrv-web-1.0.0.drv".to_string();
    meta.source_nar_hash = "sha256-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".to_string();
    meta.attestation = AttestationMeta {
        root_digest: Some(root_hash.to_string()),
        root_hash: Some(root_hash.to_string()),
        root_hash_sig: Some("root.roothash.p7s".to_string()),
        provenance: Some(format!(
            "provenance/w/web/x86_64-linux/{measurement_hex}.intoto.jsonl"
        )),
        measurement: Some(measurement),
    };
    meta
}

fn write_test_provenance_keys(root: &Path, registry_name: &str) {
    let registry_root = root.join(registry_name);
    std::fs::create_dir_all(&registry_root).unwrap();
    std::fs::write(
        registry_root.join("registry.toml"),
        format!("[registry]\nname = {registry_name:?}\n"),
    )
    .unwrap();
    let keypair = aos_registry_client::sshkey::Ed25519Keypair::from_seed([42_u8; 32]);
    keys::write_keys_toml(
        &registry_root,
        &keys::KeysToml {
            active: vec![keys::RosterKey {
                id: TEST_PROVENANCE_KEY_ID.to_string(),
                key: keypair.trust_key_line(registry_name),
            }],
            ..keys::KeysToml::default()
        },
    )
    .unwrap();
}

fn provenance_statement(meta: &PackageMeta) -> String {
    let root_digest = meta.attestation.root_digest.as_deref().unwrap();
    let root_hash = meta.attestation.root_hash.as_deref().unwrap();
    let root_hash_sig = meta.attestation.root_hash_sig.as_deref().unwrap();
    let provenance = meta.attestation.provenance.as_deref().unwrap();
    let measurement = meta.attestation.measurement.as_deref().unwrap();
    let binding_digest = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    let source_uri = format!("nix:{}", meta.source_drv);
    let statement = serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": meta.store_path.as_str(),
                "digest": aos_registry_client::provenance::digest_map(&meta.nar_hash),
            },
            {
                "name": format!(
                    "aos:package-runtime-binding:{}:{}:{}",
                    meta.name, meta.version, meta.platform
                ),
                "digest": aos_registry_client::provenance::digest_map(binding_digest),
            },
            {
                "name": format!(
                    "aos:package-measurement:{}:{}:{}",
                    meta.name, meta.version, meta.platform
                ),
                "digest": aos_registry_client::provenance::digest_map(measurement),
            },
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://andyl.com/aos/apr-publish/v1",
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
                        "digest": aos_registry_client::provenance::digest_map(&meta.source_nar_hash),
                    },
                ],
            },
            "runDetails": {
                "builder": {
                    "id": aos_registry_client::provenance::builder_id("test-reg", TEST_PROVENANCE_KEY_ID),
                },
            },
        },
    });
    let keypair = aos_registry_client::sshkey::Ed25519Keypair::from_seed([42_u8; 32]);
    let private_key =
        ssh_key::PrivateKey::from_openssh(keypair.to_openssh_private_key("test-reg").trim())
            .unwrap();
    use base64::Engine as _;

    let payload = serde_json::to_vec(&statement).unwrap();
    let pae = aos_registry_format::provenance::dsse_pae(
        aos_registry_format::provenance::DSSE_PAYLOAD_TYPE,
        &payload,
    );
    let sig = private_key
        .sign(
            aos_registry_format::provenance::DSSE_SIGNATURE_NAMESPACE,
            ssh_key::HashAlg::Sha512,
            &pae,
        )
        .unwrap()
        .to_pem(ssh_key::LineEnding::LF)
        .unwrap();
    let envelope = serde_json::json!({
        "payloadType": aos_registry_format::provenance::DSSE_PAYLOAD_TYPE,
        "payload": base64::engine::general_purpose::STANDARD.encode(&payload),
        "signatures": [{
            "keyid": TEST_PROVENANCE_KEY_ID,
            "sig": base64::engine::general_purpose::STANDARD.encode(sig.as_bytes()),
        }],
    });
    format!("{}\n", serde_json::to_string(&envelope).unwrap())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TestTransparencyLogEntry {
    body: TestTransparencyLogBody,
    entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TestTransparencyLogBody {
    schema: String,
    sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_entry_hash: Option<String>,
    package: String,
    version: String,
    platform: String,
    store_path: String,
    nar_hash: String,
    nar_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_hash_sig: Option<String>,
    provenance: String,
    measurement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source: Option<TestTransparencySource>,
    statement: TestTransparencyStatement,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TestTransparencySource {
    store_path: String,
    nar_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TestTransparencyStatement {
    path: String,
    jsonl_sha256: String,
}

fn write_transparency_log(root: &Path, registry_name: &str, meta: &PackageMeta, jsonl: &str) {
    let provenance_ref = meta.attestation.provenance.as_deref().unwrap();
    let body = TestTransparencyLogBody {
        schema: "https://andyl.com/aos/transparency/package-provenance/v1".to_string(),
        sequence: 0,
        previous_entry_hash: None,
        package: meta.name.clone(),
        version: meta.version.clone(),
        platform: meta.platform.clone(),
        store_path: meta.store_path.clone(),
        nar_hash: meta.nar_hash.clone(),
        nar_size: meta.nar_size,
        root_digest: meta.attestation.root_digest.clone(),
        root_hash: meta.attestation.root_hash.clone(),
        root_hash_sig: meta.attestation.root_hash_sig.clone(),
        provenance: provenance_ref.to_string(),
        measurement: meta.attestation.measurement.clone().unwrap(),
        source: Some(TestTransparencySource {
            store_path: meta.source_drv.clone(),
            nar_hash: meta.source_nar_hash.clone(),
        }),
        statement: TestTransparencyStatement {
            path: provenance_ref.to_string(),
            jsonl_sha256: format!("sha256:{}", test_sha256_hex(jsonl.as_bytes())),
        },
    };
    let payload = serde_json::to_vec(&body).unwrap();
    let entry = TestTransparencyLogEntry {
        body,
        entry_hash: format!("sha256:{}", test_sha256_hex(&payload)),
    };
    let path = root
        .join(registry_name)
        .join(crate::provenance::PACKAGE_PROVENANCE_TRANSPARENCY_LOG);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        &path,
        format!("{}\n", serde_json::to_string(&entry).unwrap()),
    )
    .unwrap();
}

fn test_sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}
#[test]
fn verify_install_provenance_from_cache_reads_registry_artifact() {
    let tmp = TempDir::new().unwrap();
    let meta = attested_sample_package();
    let provenance = meta.attestation.provenance.as_deref().unwrap();
    let path = tmp.path().join("test-reg").join(provenance);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let jsonl = provenance_statement(&meta);
    std::fs::write(&path, &jsonl).unwrap();
    write_test_provenance_keys(tmp.path(), "test-reg");
    write_transparency_log(tmp.path(), "test-reg", &meta, &jsonl);

    let count = verify_install_provenance_from_cache(
        tmp.path(),
        &[sample_closure(meta.clone(), vec![meta])],
    )
    .unwrap();

    assert_eq!(count, 1);
}

fn aliased_provenance_fixture(root: &Path) -> PackageMeta {
    let meta = attested_sample_package();
    let registry_root = root.join("test-reg");
    let path = registry_root.join(meta.attestation.provenance.as_deref().unwrap());
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let jsonl = provenance_statement(&meta);
    std::fs::write(path, &jsonl).unwrap();
    write_test_provenance_keys(root, "test-reg");
    write_transparency_log(root, "test-reg", &meta, &jsonl);
    std::fs::rename(registry_root, root.join("local-alias")).unwrap();
    meta
}

fn verify_aliased_provenance(root: &Path, meta: PackageMeta) -> Result<usize> {
    let mut closure = sample_closure(meta.clone(), vec![meta]);
    closure.registry_name = "local-alias".to_string();
    verify_install_provenance_from_cache(root, &[closure])
}

#[test]
fn verify_install_provenance_uses_committed_identity_for_local_alias() {
    let tmp = TempDir::new().unwrap();
    let meta = aliased_provenance_fixture(tmp.path());

    assert_eq!(verify_aliased_provenance(tmp.path(), meta).unwrap(), 1);
}

#[test]
fn verify_install_provenance_rejects_foreign_key_namespace_under_alias() {
    let tmp = TempDir::new().unwrap();
    let meta = aliased_provenance_fixture(tmp.path());
    std::fs::write(
        tmp.path().join("local-alias/registry.toml"),
        "[registry]\nname = \"foreign-reg\"\n",
    )
    .unwrap();

    let error = verify_aliased_provenance(tmp.path(), meta).unwrap_err();
    assert!(error.to_string().contains("expected 'foreign-reg'"));
}

#[test]
fn verify_install_provenance_rejects_foreign_builder_identity_under_alias() {
    let tmp = TempDir::new().unwrap();
    let meta = aliased_provenance_fixture(tmp.path());
    // The same public key is trusted in another registry, but the signed
    // builder still names test-reg. A valid signature cannot cross domains.
    write_test_provenance_keys(tmp.path(), "local-alias");

    let error = verify_aliased_provenance(tmp.path(), meta).unwrap_err();
    assert!(format!("{error:#}").contains("builder"), "{error:#}");
}

#[test]
fn verify_install_provenance_rejects_missing_manifest_under_alias() {
    let tmp = TempDir::new().unwrap();
    let meta = aliased_provenance_fixture(tmp.path());
    std::fs::remove_file(tmp.path().join("local-alias/registry.toml")).unwrap();

    let error = verify_aliased_provenance(tmp.path(), meta).unwrap_err();
    assert!(error.to_string().contains("reading registry manifest"));
}

#[test]
fn verify_install_provenance_rejects_symlink_manifest_under_alias() {
    let tmp = TempDir::new().unwrap();
    let meta = aliased_provenance_fixture(tmp.path());
    let manifest = tmp.path().join("local-alias/registry.toml");
    let outside = tmp.path().join("outside.toml");
    std::fs::rename(&manifest, &outside).unwrap();
    std::os::unix::fs::symlink(outside, manifest).unwrap();

    let error = verify_aliased_provenance(tmp.path(), meta).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("registry manifest path 'registry.toml' must not contain symlinks"),
        "{error:#}",
    );
}

#[test]
fn verify_install_provenance_from_cache_rejects_missing_artifact() {
    let tmp = TempDir::new().unwrap();
    let meta = attested_sample_package();
    std::fs::create_dir_all(tmp.path().join("test-reg")).unwrap();

    let err = verify_install_provenance_from_cache(
        tmp.path(),
        &[sample_closure(meta.clone(), vec![meta])],
    )
    .unwrap_err();

    assert!(err.to_string().contains("reading provenance artifact"));
}

#[test]
fn verify_install_provenance_from_cache_rejects_unsafe_ref() {
    let tmp = TempDir::new().unwrap();
    let mut meta = attested_sample_package();
    meta.attestation.provenance = Some("../evil.jsonl".to_string());

    let err = verify_install_provenance_from_cache(
        tmp.path(),
        &[sample_closure(meta.clone(), vec![meta])],
    )
    .unwrap_err();

    assert!(
        err.to_string()
            .contains("must not contain '.', '..', or prefixes")
    );
}

#[test]
fn verify_install_provenance_from_cache_rejects_cache_owned_ref() {
    let tmp = TempDir::new().unwrap();
    let mut meta = attested_sample_package();
    meta.attestation.provenance = Some("packages/w/web.provenance.jsonl".to_string());
    let provenance = meta.attestation.provenance.as_deref().unwrap();
    let path = tmp.path().join("test-reg").join(provenance);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, provenance_statement(&meta)).unwrap();

    let err = verify_install_provenance_from_cache(
        tmp.path(),
        &[sample_closure(meta.clone(), vec![meta])],
    )
    .unwrap_err();

    assert!(
        format!("{err:#}").contains("must not target a cache-owned subtree"),
        "{err:#}",
    );
}

#[test]
fn verify_install_provenance_from_cache_rejects_symlink_parent() {
    let tmp = TempDir::new().unwrap();
    let meta = attested_sample_package();
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(tmp.path().join("test-reg")).unwrap();
    symlink(&outside, tmp.path().join("test-reg").join("provenance")).unwrap();

    let err = verify_install_provenance_from_cache(
        tmp.path(),
        &[sample_closure(meta.clone(), vec![meta])],
    )
    .unwrap_err();

    assert!(err.to_string().contains("must not contain symlinks"));
}

#[test]
fn verify_install_provenance_from_cache_rejects_symlink_file() {
    let tmp = TempDir::new().unwrap();
    let meta = attested_sample_package();
    let provenance = meta.attestation.provenance.as_deref().unwrap();
    let path = tmp.path().join("test-reg").join(provenance);
    let outside = tmp.path().join("outside.jsonl");
    std::fs::write(&outside, provenance_statement(&meta)).unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    symlink(&outside, &path).unwrap();

    let err = verify_install_provenance_from_cache(
        tmp.path(),
        &[sample_closure(meta.clone(), vec![meta])],
    )
    .unwrap_err();

    assert!(err.to_string().contains("must not contain symlinks"));
}
#[test]
fn verify_secondary_artifact_downloads_rejects_image_references() {
    let result = crate::download::DownloadResult {
        narinfo: aos_nar::info::NarInfo {
            store_path: "/var/lib/store/image-web".to_string(),
            url: "nar/image.nar.zst".to_string(),
            compression: "zstd".to_string(),
            file_hash: Some("sha256:download".to_string()),
            file_size: None,
            nar_hash: "sha256:image".to_string(),
            nar_size: 0,
            references: vec!["/var/lib/store/ref-dep".to_string()],
            deriver: None,
            signatures: Vec::new(),
        },
        store_path: "/var/lib/store/image-web".to_string(),
        local_path: std::path::PathBuf::from("/does/not/exist"),
        download_hash: "sha256:download".to_string(),
        nar_hash: "sha256:image".to_string(),
        compression: "zstd".to_string(),
        references: vec!["/var/lib/store/ref-dep".to_string()],
        deriver: None,
    };
    let artifact = SecondaryArtifactDownload {
        registry_name: "test-reg".to_string(),
        store_path: "/var/lib/store/image-web".to_string(),
        nar_hash: "sha256:image".to_string(),
        trust_graph_root: false,
        requires_empty_references: true,
    };

    let err = verify_secondary_artifact_downloads(&[result], &[artifact])
        .expect_err("secondary artifact with references should be rejected");

    assert!(err.to_string().contains("empty reference set"));
}
