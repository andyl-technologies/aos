//! Unit tests for user-scope package installation.

use super::*;
use std::os::unix::fs::symlink;
use tempfile::TempDir;

use crate::profile::Generation;
use aos_registry_format::consumer::AttestationMeta;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const TEST_PROVENANCE_KEY_ID: &str = "builder";

fn summary_download(store_path: &str, file_size: Option<u64>) -> ResolvedDownload {
    let mut info = narinfo::parse(&format!(
        "StorePath: {store_path}\nURL: nar/test.nar\nNarHash: sha256:test\nNarSize: 656\n"
    ))
    .unwrap();
    info.file_size = file_size;
    ResolvedDownload {
        req: DownloadRequest {
            store_path: store_path.to_string(),
            mirror_url: "https://cache.example.test".to_string(),
            fallback_mirrors: Vec::new(),
        },
        narinfo: info,
    }
}

#[test]
fn base_provided_root_does_not_skip_other_requested_roots_or_split_json() {
    let base = sample_package("curl", "1.0.0", "/nix/store/base-curl");
    let added = sample_package("nginx", "1.0.0", "/nix/store/added-nginx");
    let mut closures = vec![
        sample_closure(base.clone(), vec![base]),
        sample_closure(added.clone(), vec![added]),
    ];

    let provided = partition_base_provided_closures(&mut closures, |closure| {
        (closure.root.name == "curl").then(|| ("aos".into(), "1".into()))
    });

    assert_eq!(provided.len(), 1);
    assert_eq!(closures.len(), 1);
    assert_eq!(closures[0].root.name, "nginx");
    let result = install_result_json(
        "installed",
        &["curl".into(), "nginx".into()],
        &closures,
        false,
        false,
        false,
        false,
        &[],
        0,
        0,
        None,
    );
    let encoded = serde_json::to_string(&result).expect("one install result");
    let decoded: serde_json::Value = serde_json::from_str(&encoded).expect("one JSON document");
    assert_eq!(decoded["requested"], serde_json::json!(["curl", "nginx"]));
}

#[test]
fn install_summary_explains_documentation_only_downloads_and_local_reuse() {
    let mut package = sample_package("xz", "5.8.3", "/nix/store/root-xz");
    package.nar_size = 993336;
    let docs = summary_download("/nix/store/docs-xz.json", Some(656));

    let summary = install_size_summary(&[docs], &[&package]);

    assert_eq!(
        summary,
        "Need to download 656 B.\nPackage size including dependencies: 970.1 KiB.\nReusing 1 package(s) already available locally.",
    );
}

#[test]
fn install_summary_does_not_claim_downloaded_packages_are_reused() {
    let package = sample_package("xz", "5.8.3", "/nix/store/root-xz");
    let download = summary_download(&package.store_path, Some(332180));

    let summary = install_size_summary(&[download], &[&package]);

    assert!(summary.starts_with("Need to download 324.4 KiB."));
    assert!(!summary.contains("Reusing"));
}

#[test]
fn install_summary_reports_unknown_download_sizes_instead_of_zero() {
    let download = summary_download("/nix/store/root-xz", None);

    assert!(install_size_summary(&[download], &[]).starts_with("Need to download unknown."));
}

#[test]
fn format_size_bytes() {
    assert_eq!(format_size(500), "500 B");
}

#[test]
fn format_size_zero() {
    assert_eq!(format_size(0), "0 B");
}

#[test]
fn format_size_kib() {
    assert_eq!(format_size(2048), "2.0 KiB");
}

#[test]
fn format_size_mib() {
    assert_eq!(format_size(3_300_000), "3.1 MiB");
}

#[test]
fn format_size_gib() {
    assert_eq!(format_size(2_147_483_648), "2.0 GiB");
}

#[test]
fn format_size_boundary_1024() {
    // Exactly 1024 bytes should display as KiB.
    assert_eq!(format_size(1024), "1.0 KiB");
}

#[test]
fn platform_returns_valid() {
    let p = native_platform();
    aos_registry_format::consumer::validate_platform_name(&p).unwrap();
}

fn sample_package(name: &str, version: &str, store_path: &str) -> PackageMeta {
    PackageMeta {
        name: name.to_string(),
        version: version.to_string(),
        description: String::new(),
        homepage: None,
        license: "MIT".to_string(),
        maintainer: "test".to_string(),
        platform: "x86_64-linux".to_string(),
        store_path: store_path.to_string(),
        nar_hash: "sha256:test".to_string(),
        nar_size: 1,
        references: Vec::new(),
        source_drv: String::new(),
        source_nar_hash: String::new(),
        named_outputs: std::collections::BTreeMap::new(),
        version_requirement: None,
        os_version: None,
        module_dependencies: Vec::new(),
        closure_size: 1,
        sysroot: false,
        previous: None,
        images: Vec::new(),
        min_format: None,
        requires_features: Vec::new(),
        deployment: None,
        module_documentation: None,
        qualification: None,
        attestation: Default::default(),
    }
}

fn sample_installed(name: &str, version: &str, store_path: &str) -> InstalledPackageRecord {
    sample_installed_with_explicit(name, version, store_path, true)
}

fn sample_installed_with_explicit(
    name: &str,
    version: &str,
    store_path: &str,
    explicit: bool,
) -> InstalledPackageRecord {
    InstalledPackageRecord {
        store_path: store_path.to_string(),
        pushed_at: 1,
        pushed_by: "apm".to_string(),
        expires_at: None,
        is_root: true,
        last_accessed: 1,
        access_count: 0,
        apm: Some(PackageInventoryDetails {
            name: name.to_string(),
            version: version.to_string(),
            explicit,
            registry: "test-reg".to_string(),
            installed_at: "2026-06-09T00:00:00Z".to_string(),
            held: false,
            source_drv: String::new(),
            source_nar_hash: String::new(),
            deployment: None,
            module_documentation: None,
            qualification: None,
            attestation: Default::default(),
        }),
    }
}

fn sample_installed_with_flags(
    name: &str,
    version: &str,
    store_path: &str,
    explicit: bool,
    held: bool,
) -> InstalledPackageRecord {
    let mut meta = sample_installed_with_explicit(name, version, store_path, explicit);
    meta.apm.as_mut().unwrap().held = held;
    meta
}

fn sample_installed_from_registry(
    name: &str,
    version: &str,
    registry: &str,
    store_path: &str,
) -> InstalledPackageRecord {
    sample_installed_from_registry_with_flags(name, version, registry, store_path, true, false)
}

fn sample_installed_from_registry_with_flags(
    name: &str,
    version: &str,
    registry: &str,
    store_path: &str,
    explicit: bool,
    held: bool,
) -> InstalledPackageRecord {
    let mut meta = sample_installed_with_flags(name, version, store_path, explicit, held);
    meta.apm.as_mut().unwrap().registry = registry.to_string();
    meta
}

fn sample_closure(root: PackageMeta, closure: Vec<PackageMeta>) -> ResolvedClosure {
    ResolvedClosure {
        registry_name: "test-reg".to_string(),
        root,
        closure,
        total_nar_size: 1,
    }
}
fn attested_sample_package() -> PackageMeta {
    let root_hash = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let binding_digest =
        "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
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
    let binding_digest =
        "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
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
    let private_key = ssh_key::PrivateKey::from_openssh(
        keypair.to_openssh_private_key("test-reg").trim(),
    )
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
        .join(provenance::PACKAGE_PROVENANCE_TRANSPARENCY_LOG);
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

fn package_toml(name: &str, version: &str, store_path: &str) -> String {
    format!(
        r#"[package]
name = "{name}"
description = "test package"
license = "MIT"
maintainer = "test"

[[versions]]
version = "{version}"

[versions.platforms.x86_64-linux]
store_path = "{store_path}"
nar_hash = "sha256-test"
nar_size = 1
closure_size = 1
references = []
source_drv = ""
source_nar_hash = ""
"#
    )
}

#[test]
fn reinstall_resolution_preserves_installed_source_registry() {
    let tmp = TempDir::new().unwrap();
    let high_path = "/nix/store/hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh-switch-tool-1.0.0";
    let low_path = "/nix/store/llllllllllllllllllllllllllllllll-switch-tool-1.0.0";
    let high_toml = package_toml("switch-tool", "1.0.0", high_path);
    let low_toml = package_toml("switch-tool", "1.0.0", low_path);
    let high = aos_registry_client::registry::test_support::make_registry(
        &tmp,
        "high-priority",
        900,
        &[("switch-tool", high_toml.as_str())],
    );
    let low = aos_registry_client::registry::test_support::make_registry(
        &tmp,
        "low-priority",
        100,
        &[("switch-tool", low_toml.as_str())],
    );
    let registries = RegistrySet::new(vec![high, low]);
    let installed = vec![sample_installed_from_registry(
        "switch-tool",
        "1.0.0",
        "low-priority",
        low_path,
    )];
    let packages = vec!["switch-tool".to_string()];

    let closures =
        resolve_install_closures(&registries, &packages, None, true, &installed).unwrap();

    assert_eq!(closures.len(), 1);
    assert_eq!(closures[0].registry_name, "low-priority");
    assert_eq!(closures[0].root.store_path, low_path);
}

#[test]
fn reinstall_resolution_prefers_explicit_duplicate_source_registry() {
    let tmp = TempDir::new().unwrap();
    let high_path = "/nix/store/hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh-priority-tool-2.0.0";
    let low_path = "/nix/store/llllllllllllllllllllllllllllllll-priority-tool-9.0.0";
    let high_toml = package_toml("priority-tool", "2.0.0", high_path);
    let low_toml = package_toml("priority-tool", "9.0.0", low_path);
    let high = aos_registry_client::registry::test_support::make_registry(
        &tmp,
        "high-priority",
        900,
        &[("priority-tool", high_toml.as_str())],
    );
    let low = aos_registry_client::registry::test_support::make_registry(
        &tmp,
        "low-priority",
        100,
        &[("priority-tool", low_toml.as_str())],
    );
    let registries = RegistrySet::new(vec![high, low]);
    let installed = vec![
        sample_installed_from_registry_with_flags(
            "priority-tool",
            "9.0.0",
            "low-priority",
            low_path,
            false,
            false,
        ),
        sample_installed_from_registry_with_flags(
            "priority-tool",
            "2.0.0",
            "high-priority",
            high_path,
            true,
            true,
        ),
    ];
    let packages = vec!["priority-tool".to_string()];

    let closures =
        resolve_install_closures(&registries, &packages, None, true, &installed).unwrap();

    assert_eq!(closures.len(), 1);
    assert_eq!(closures[0].registry_name, "high-priority");
    assert_eq!(closures[0].root.store_path, high_path);
}

#[test]
fn requested_closures_already_installed_matches_exact_closure() {
    let root_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-idempkg-1.0.0";
    let dep_path = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-libdep-1.0.0";
    let root = sample_package("idempkg", "1.0.0", root_path);
    let dep = sample_package("libdep", "1.0.0", dep_path);
    let closure = sample_closure(root.clone(), vec![dep.clone(), root]);
    let installed = vec![
        sample_installed("idempkg", "1.0.0", root_path),
        sample_installed("libdep", "1.0.0", dep_path),
    ];

    assert!(requested_closures_already_installed(&[closure], &installed));
}

#[test]
fn requested_closures_already_installed_requires_dependencies() {
    let root_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-idempkg-1.0.0";
    let dep_path = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-libdep-1.0.0";
    let root = sample_package("idempkg", "1.0.0", root_path);
    let dep = sample_package("libdep", "1.0.0", dep_path);
    let closure = sample_closure(root.clone(), vec![dep, root]);
    let installed = vec![sample_installed("idempkg", "1.0.0", root_path)];

    assert!(!requested_closures_already_installed(
        &[closure],
        &installed
    ));
}

#[test]
fn requested_closures_already_installed_requires_explicit_root() {
    let root_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-idempkg-1.0.0";
    let root = sample_package("idempkg", "1.0.0", root_path);
    let closure = sample_closure(root.clone(), vec![root]);
    let installed = vec![sample_installed_with_explicit(
        "idempkg", "1.0.0", root_path, false,
    )];

    assert!(!requested_closures_already_installed(
        &[closure],
        &installed
    ));
}

#[test]
fn requested_closures_already_installed_detects_changed_store_hash() {
    let old_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-idempkg-1.0.0";
    let new_path = "/nix/store/cccccccccccccccccccccccccccccccc-idempkg-1.0.0";
    let root = sample_package("idempkg", "1.0.0", new_path);
    let closure = sample_closure(root.clone(), vec![root]);
    let installed = vec![sample_installed("idempkg", "1.0.0", old_path)];

    assert!(!requested_closures_already_installed(
        &[closure],
        &installed
    ));
}

#[test]
fn installed_flags_by_hash_preserves_explicit_and_held_state() {
    let installed = vec![sample_installed_with_flags(
        "idempkg",
        "1.0.0",
        "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-idempkg-1.0.0",
        true,
        true,
    )];

    let flags = installed_flags_by_hash(&installed);
    let entry = flags.get("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    assert!(entry.explicit);
    assert!(entry.held);
}

#[test]
fn installed_flags_by_name_preserves_explicit_and_held_state() {
    let installed = vec![sample_installed_with_flags(
        "switch-tool",
        "1.0.0",
        "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-switch-tool-1.0.0",
        true,
        true,
    )];

    let flags = installed_flags_by_name(&installed);
    let entry = flags.get("switch-tool").unwrap();
    assert!(entry.explicit);
    assert!(entry.held);
}

#[test]
fn installed_flags_by_name_prefers_explicit_duplicate_name() {
    let installed = vec![
        sample_installed_from_registry_with_flags(
            "priority-tool",
            "9.0.0",
            "low-priority",
            "/nix/store/llllllllllllllllllllllllllllllll-priority-tool-9.0.0",
            false,
            false,
        ),
        sample_installed_from_registry_with_flags(
            "priority-tool",
            "2.0.0",
            "high-priority",
            "/nix/store/hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh-priority-tool-2.0.0",
            true,
            true,
        ),
    ];

    let flags = installed_flags_by_name(&installed);
    let entry = flags.get("priority-tool").unwrap();
    assert!(entry.explicit);
    assert!(entry.held);
}

#[test]
fn prune_dependency_members_keeps_only_requested_roots() {
    let root_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-wrapper-1.0.0";
    let dep_path = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-libdep-1.0.0";
    let root = sample_package("wrapper", "1.0.0", root_path);
    let dep = sample_package("libdep", "1.0.0", dep_path);
    let mut closures = vec![sample_closure(root.clone(), vec![dep, root])];

    prune_dependency_members(&mut closures);

    assert_eq!(closures[0].closure.len(), 1);
    assert_eq!(closures[0].closure[0].name, "wrapper");
    assert_eq!(closures[0].total_nar_size, 1);
}

#[test]
fn obsolete_installed_hashes_drops_entries_outside_needed_set() {
    let mut old_switch_tool = sample_installed(
        "switch-tool",
        "1.0.0",
        "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-switch-tool-1.0.0",
    );
    old_switch_tool.apm.as_mut().unwrap().source_drv =
        "/nix/store/cccccccccccccccccccccccccccccccc-switch-tool-src.drv".to_string();

    let installed = vec![
        sample_installed(
            "switch-lib",
            "1.0.0",
            "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-switch-lib-1.0.0",
        ),
        old_switch_tool,
        sample_installed(
            "kept-tool",
            "1.0.0",
            "/nix/store/dddddddddddddddddddddddddddddddd-kept-tool-1.0.0",
        ),
    ];
    let needed = HashSet::from([
        "dddddddddddddddddddddddddddddddd".to_string(),
        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string(),
    ]);
    let hashes = obsolete_installed_hashes(&installed, &needed);

    assert!(hashes.contains("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    assert!(hashes.contains("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
    assert!(hashes.contains("cccccccccccccccccccccccccccccccc"));
    assert!(!hashes.contains("dddddddddddddddddddddddddddddddd"));
    assert!(!hashes.contains("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"));
}

#[test]
fn chrono_iso8601_epoch() {
    let result = chrono_iso8601(0);
    assert_eq!(result, "1970-01-01T00:00:00Z");
}

#[test]
fn chrono_iso8601_known_date() {
    // 2026-02-16T00:00:00Z = 1771200000 (approximate, we just check format).
    let result = chrono_iso8601(1771200000);
    assert!(result.starts_with("2026-"));
    assert!(result.ends_with('Z'));
    assert_eq!(result.len(), 20); // "YYYY-MM-DDTHH:MM:SSZ"
}

#[test]
fn copy_roots_copies_symlinks() {
    let tmp = TempDir::new().unwrap();

    // Set up "from" generation with usr/ and src/ symlinks.
    let from_path = tmp.path().join("gen-1");
    let from_usr = from_path.join("usr");
    let from_src = from_path.join("src");
    std::fs::create_dir_all(&from_usr).unwrap();
    std::fs::create_dir_all(&from_src).unwrap();
    symlink("/var/lib/store/abc123-curl-8.5.0", from_usr.join("abc123")).unwrap();
    symlink(
        "/var/lib/store/def456-curl-8.5.0.drv",
        from_src.join("def456"),
    )
    .unwrap();

    let from_gen = Generation {
        number: 1,
        path: from_path,
    };

    // Set up "to" generation (empty).
    let to_path = tmp.path().join("gen-2");
    std::fs::create_dir_all(&to_path).unwrap();

    let to_gen = Generation {
        number: 2,
        path: to_path.clone(),
    };

    copy_roots_except_hashes(&from_gen, &to_gen, &HashSet::new()).unwrap();

    // Verify usr/ root was copied.
    let usr_link = to_path.join("usr/abc123");
    assert!(
        usr_link
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::read_link(&usr_link).unwrap().to_string_lossy(),
        "/var/lib/store/abc123-curl-8.5.0"
    );

    // Verify src/ root was copied.
    let src_link = to_path.join("src/def456");
    assert!(
        src_link
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::read_link(&src_link).unwrap().to_string_lossy(),
        "/var/lib/store/def456-curl-8.5.0.drv"
    );
}

#[test]
fn copy_roots_from_empty_generation() {
    let tmp = TempDir::new().unwrap();

    let from_path = tmp.path().join("gen-1");
    std::fs::create_dir_all(&from_path).unwrap();
    let from_gen = Generation {
        number: 1,
        path: from_path,
    };

    let to_path = tmp.path().join("gen-2");
    std::fs::create_dir_all(&to_path).unwrap();
    let to_gen = Generation {
        number: 2,
        path: to_path.clone(),
    };

    // Should succeed even when from has no usr/ or src/ dirs.
    copy_roots_except_hashes(&from_gen, &to_gen, &HashSet::new()).unwrap();

    // to should have empty usr/ and src/ dirs.
    assert!(to_path.join("usr").is_dir());
    assert!(to_path.join("src").is_dir());
}

#[test]
fn copy_roots_does_not_overwrite_existing() {
    let tmp = TempDir::new().unwrap();

    // From generation: abc123 -> /store/old
    let from_path = tmp.path().join("gen-1");
    let from_usr = from_path.join("usr");
    std::fs::create_dir_all(&from_usr).unwrap();
    symlink("/var/lib/store/old-target", from_usr.join("abc123")).unwrap();

    let from_gen = Generation {
        number: 1,
        path: from_path,
    };

    // To generation already has abc123 -> /store/new
    let to_path = tmp.path().join("gen-2");
    let to_usr = to_path.join("usr");
    std::fs::create_dir_all(&to_usr).unwrap();
    symlink("/var/lib/store/new-target", to_usr.join("abc123")).unwrap();

    let to_gen = Generation {
        number: 2,
        path: to_path.clone(),
    };

    copy_roots_except_hashes(&from_gen, &to_gen, &HashSet::new()).unwrap();

    // Existing symlink in "to" should NOT be overwritten.
    let target = std::fs::read_link(to_path.join("usr/abc123")).unwrap();
    assert_eq!(target.to_string_lossy(), "/var/lib/store/new-target");
}

#[test]
fn copy_roots_except_hashes_skips_replaced_roots() {
    let tmp = TempDir::new().unwrap();

    let from_path = tmp.path().join("gen-1");
    let from_usr = from_path.join("usr");
    let from_src = from_path.join("src");
    std::fs::create_dir_all(&from_usr).unwrap();
    std::fs::create_dir_all(&from_src).unwrap();
    symlink(
        "/var/lib/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-switch-tool-1.0.0",
        from_usr.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    )
    .unwrap();
    symlink(
        "/var/lib/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-kept-tool-1.0.0",
        from_usr.join("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
    )
    .unwrap();
    symlink(
        "/var/lib/store/cccccccccccccccccccccccccccccccc-switch-tool.drv",
        from_src.join("cccccccccccccccccccccccccccccccc"),
    )
    .unwrap();

    let from_gen = Generation {
        number: 1,
        path: from_path,
    };
    let to_path = tmp.path().join("gen-2");
    std::fs::create_dir_all(&to_path).unwrap();
    let to_gen = Generation {
        number: 2,
        path: to_path.clone(),
    };
    let skip_hashes = HashSet::from(["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()]);

    copy_roots_except_hashes(&from_gen, &to_gen, &skip_hashes).unwrap();

    assert!(
        to_path
            .join("usr/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .symlink_metadata()
            .is_err()
    );
    assert!(
        to_path
            .join("usr/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
            .symlink_metadata()
            .is_ok()
    );
    assert!(
        to_path
            .join("src/cccccccccccccccccccccccccccccccc")
            .symlink_metadata()
            .is_ok()
    );
}

#[test]
fn days_to_ymd_epoch() {
    assert_eq!(aos_core::time::format_iso8601_utc(0), "1970-01-01T00:00:00Z");
}

#[test]
fn days_to_ymd_known_date() {
    // 2000-01-01 is day 10957 since epoch.
    assert_eq!(
        aos_core::time::format_iso8601_utc(10_957 * 86_400),
        "2000-01-01T00:00:00Z"
    );
}
