//! Unit tests for registry package TOML parsing, version selection, and layout checks.

use super::*;

const ATTESTATION_TOML: &str = r#"
[package]
name = "verity-app"
description = "Package root with verity attestation"
license = "MIT"
maintainer = "aos-team"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/var/lib/store/verityhash12-verity-app-1.0.0"
nar_hash = "sha256:abc123"
nar_size = 1024
closure_size = 1024
source_drv = ""
source_nar_hash = ""

root_hash = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
root_hash_sig = "attestation/verity-app.roothash.p7s"
provenance = "attestation/verity-app.provenance.jsonl"
measurement = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

[versions.platforms.x86_64-linux.references]
hashes = []
min-format = 1
requires-features = ["attestation-v1"]
"#;

const MULTI_VERSION_CALVER_TOML: &str = r#"
[package]
name = "server"
description = "Multi-version system package"
license = "MIT"
maintainer = "aos-team"
sysroot = true

[[versions]]
version = "2026.03"

[versions.platforms.x86_64-linux]
store_path = "/var/lib/store/calverold111-server-2026.03"
nar_hash = "sha256:abc123"
nar_size = 128
closure_size = 128
source_drv = ""
source_nar_hash = ""
references = []

[[versions]]
version = "2026.04"
previous = "2026.03"

[versions.platforms.x86_64-linux]
store_path = "/var/lib/store/calvernew222-server-2026.04"
nar_hash = "sha256:def456"
nar_size = 256
closure_size = 256
source_drv = ""
source_nar_hash = ""
references = []
"#;

fn direct_image_toml(format: &str) -> String {
    let image_sha256 = "a".repeat(64);
    let info_sha256 = "b".repeat(64);
    let (extension, media_type, compression, targets) = match format {
        "raw" => (
            "img.zst",
            "application/vnd.aos.disk-image.raw+zstd",
            "zstd",
            "\"bare-metal\"",
        ),
        "raw-xz" => (
            "raw.xz",
            "application/vnd.aos.disk-image.raw+xz",
            "xz",
            "\"bare-metal\"",
        ),
        "qcow2" => (
            "qcow2",
            "application/vnd.aos.disk-image.qcow2",
            "none",
            "\"qemu-kvm\", \"openstack\"",
        ),
        "qcow2-xz" => (
            "qcow2.xz",
            "application/vnd.aos.disk-image.qcow2+xz",
            "xz",
            "\"qemu-kvm\", \"openstack\"",
        ),
        "vmdk" => ("vmdk", "application/x-vmdk", "none", "\"vmware\""),
        "vmdk-xz" => (
            "vmdk.xz",
            "application/vnd.aos.disk-image.vmdk+xz",
            "xz",
            "\"vmware\"",
        ),
        "vhd" => (
            "vhd",
            "application/vnd.aos.disk-image.vhd",
            "none",
            "\"hyper-v\"",
        ),
        "vhd-xz" => (
            "vhd.xz",
            "application/vnd.aos.disk-image.vhd+xz",
            "xz",
            "\"hyper-v\"",
        ),
        other => panic!("unsupported fixture format {other}"),
    };
    let filename = format!("aos-server.{extension}");
    let object_key = immutable_image_object_key(&image_sha256, &filename);
    let info_key =
        immutable_image_contract_object_key(&image_sha256, &info_sha256, "image-info.json");
    format!(
        r#"
[package]
name = "server"
description = "AOS server"
license = "MIT"
maintainer = "aos-team"
sysroot = true

[[versions]]
version = "2026.08"

[versions.platforms.x86_64-linux]
store_path = "/aos/store/serverhash-server-2026.08"
closure_size = 1
source_drv = ""
source_nar_hash = ""

[versions.platforms.x86_64-linux.references]
hashes = []
min-format = 1
requires-features = ["image-artifact-contract-v1"]

[[versions.platforms.x86_64-linux.images]]
format = "{format}"
store_path = "/aos/store/00000000000000000000000000000000-server-{format}"
nar_hash = "sha256:0000000000000000000000000000000000000000000000000000"
nar_size = 10

[versions.platforms.x86_64-linux.images.delivery]
schema_version = 1
release = "2026.08"
platform = "x86_64-linux"
architecture = "x86_64"
logical_image_id = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
logical_disk_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
filename = "{filename}"
object_key = "{object_key}"
media_type = "{media_type}"
compression = "{compression}"
byte_size = 10
sha256 = "{image_sha256}"
compatible_targets = [{targets}]

[versions.platforms.x86_64-linux.images.delivery.artifact_contract]
schema = "aos.test.boot-artifacts/v1"

[versions.platforms.x86_64-linux.images.delivery.artifact_contract.document]
filename = "image-info.json"
object_key = "{info_key}"
media_type = "application/vnd.aos.image-info+json"
byte_size = 20
sha256 = "{info_sha256}"
"#
    )
}

#[test]
fn complete_signed_image_entries_parse_for_every_supported_format() {
    for (format, expected_compression) in [
        ("raw", aos_registry_format::manifest::ImageCompression::Zstd),
        (
            "raw-xz",
            aos_registry_format::manifest::ImageCompression::Xz,
        ),
        (
            "qcow2",
            aos_registry_format::manifest::ImageCompression::None,
        ),
        (
            "qcow2-xz",
            aos_registry_format::manifest::ImageCompression::Xz,
        ),
        (
            "vmdk",
            aos_registry_format::manifest::ImageCompression::None,
        ),
        (
            "vmdk-xz",
            aos_registry_format::manifest::ImageCompression::Xz,
        ),
        ("vhd", aos_registry_format::manifest::ImageCompression::None),
        (
            "vhd-xz",
            aos_registry_format::manifest::ImageCompression::Xz,
        ),
    ] {
        let meta = parse_package_toml(&direct_image_toml(format), "x86_64-linux")
            .unwrap()
            .unwrap();
        let delivery = &meta.images[0].delivery;
        assert_eq!(delivery.release, "2026.08");
        assert_eq!(delivery.platform, "x86_64-linux");
        assert_eq!(delivery.architecture, "x86_64");
        assert_eq!(delivery.compression, expected_compression);
    }
}

#[test]
fn signed_image_entry_rejects_tamper_and_path_traversal() {
    let base = direct_image_toml("raw");
    for (name, tampered) in [
        (
            "release mismatch",
            base.replace("release = \"2026.08\"", "release = \"2026.07\""),
        ),
        (
            "invalid digest",
            base.replace("sha256 = \"aaaaaaaa", "sha256 = \"Aaaaaaaa"),
        ),
        (
            "path traversal",
            base.replace(
                "filename = \"aos-server.img.zst\"",
                "filename = \"../server.img.zst\"",
            ),
        ),
        (
            "incompatible target",
            base.replace(
                "compatible_targets = [\"bare-metal\"]",
                "compatible_targets = [\"vmware\"]",
            ),
        ),
    ] {
        assert_ne!(tampered, base, "{name} fixture mutation must change input");
        assert!(parse_package_file(&tampered).is_err(), "{name}");
    }
}

#[test]
fn parse_curl_x86() {
    let meta = parse_package_toml(CURL_TOML, "x86_64-linux")
        .unwrap()
        .unwrap();
    assert_eq!(meta.name, "curl");
    assert_eq!(meta.version, "8.5.0");
    assert_eq!(
        meta.description,
        "Command-line tool and library for URL transfers"
    );
    assert_eq!(meta.homepage.as_deref(), Some("https://curl.se"));
    assert_eq!(meta.license, "MIT");
    assert_eq!(meta.platform, "x86_64-linux");
    assert_eq!(meta.nar_size, 3145728);
    assert_eq!(meta.references.len(), 4);
    assert_eq!(meta.references[0], "xr5is7by89v3q");
}

#[test]
fn parse_curl_aarch64() {
    let meta = parse_package_toml(CURL_TOML, "aarch64-linux")
        .unwrap()
        .unwrap();
    assert_eq!(meta.platform, "aarch64-linux");
    assert_eq!(meta.nar_size, 3200000);
}

#[test]
fn parse_curl_unknown_platform() {
    let meta = parse_package_toml(CURL_TOML, "riscv64-linux").unwrap();
    assert!(meta.is_none());
}

#[test]
fn parse_zlib_leaf() {
    let meta = parse_package_toml(ZLIB_TOML, "x86_64-linux")
        .unwrap()
        .unwrap();
    assert_eq!(meta.name, "zlib");
    assert!(meta.references.is_empty());
}

#[test]
fn parse_attestation_metadata() {
    let meta = parse_package_toml(ATTESTATION_TOML, "x86_64-linux")
        .unwrap()
        .unwrap();

    assert_eq!(meta.min_format, Some(1));
    assert_eq!(meta.requires_features, vec!["attestation-v1"]);
    assert_eq!(
        meta.attestation.root_hash.as_deref(),
        Some("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    );
    assert_eq!(
        meta.attestation.root_hash_sig.as_deref(),
        Some("attestation/verity-app.roothash.p7s")
    );
    assert_eq!(
        meta.attestation.provenance.as_deref(),
        Some("attestation/verity-app.provenance.jsonl")
    );
    assert_eq!(
        meta.attestation.measurement.as_deref(),
        Some("sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
    );
}

#[test]
fn parse_attestation_metadata_requires_structural_gate() {
    let content = ATTESTATION_TOML.replace(
        r#"[versions.platforms.x86_64-linux.references]
hashes = []
min-format = 1
requires-features = ["attestation-v1"]
"#,
        r#"references = []
min-format = 1
requires-features = ["attestation-v1"]
"#,
    );

    let err = parse_package_toml(&content, "x86_64-linux").unwrap_err();
    assert!(format!("{err:#}").contains("structural references gate"));
}

#[test]
fn parse_attestation_metadata_requires_own_feature_gate() {
    let content = ATTESTATION_TOML.replace(
        "requires-features = [\"attestation-v1\"]",
        "requires-features = []",
    );

    let err = parse_package_toml(&content, "x86_64-linux").unwrap_err();
    assert!(format!("{err:#}").contains("attestation-v1"));
}

#[test]
fn parse_package_toml_rejects_path_like_package_name() {
    let content = CURL_TOML.replace("name = \"curl\"", "name = \"../curl\"");
    let err = parse_package_toml(&content, "x86_64-linux").unwrap_err();
    assert!(err.to_string().contains("package name"));
}

#[test]
fn parse_package_toml_selects_newest_semver_version() {
    let meta = parse_package_toml(MULTI_VERSION_TOML, "x86_64-linux")
        .unwrap()
        .unwrap();
    assert_eq!(meta.version, "2.0.0");
    assert_eq!(store_path_hash(&meta.store_path), "newhash222222");
}

#[test]
fn parse_package_toml_selects_newest_non_semver_version() {
    let meta = parse_package_toml(MULTI_VERSION_CALVER_TOML, "x86_64-linux")
        .unwrap()
        .unwrap();
    assert_eq!(meta.version, "2026.04");
    assert_eq!(meta.previous.as_deref(), Some("2026.03"));
    assert_eq!(store_path_hash(&meta.store_path), "calvernew222");
}

#[test]
fn store_path_hash_extraction() {
    assert_eq!(
        store_path_hash("/var/lib/store/h7j3k8l2m9n4-curl-8.5.0"),
        "h7j3k8l2m9n4"
    );
    assert_eq!(
        store_path_hash("/var/lib/store/r4q1m2kp8v3x-zlib-1.3.1"),
        "r4q1m2kp8v3x"
    );
}

#[test]
fn hash_index_maps_package_hash_to_exact_metadata() {
    let curl = parse_package_toml(CURL_TOML, "x86_64-linux")
        .unwrap()
        .unwrap();
    let zlib = parse_package_toml(ZLIB_TOML, "x86_64-linux")
        .unwrap()
        .unwrap();

    let index = build_hash_index(&[curl, zlib]);

    assert_eq!(index.get("h7j3k8l2m9n4").unwrap().name, "curl");
    assert_eq!(index.get("r4q1m2kp8v3x").unwrap().name, "zlib");
}

#[test]
fn hash_index_keeps_multiple_versions_distinct() {
    let versions = parse_package_toml_versions(MULTI_VERSION_TOML, "x86_64-linux")
        .unwrap()
        .into_iter()
        .collect::<Vec<_>>();

    let index = build_hash_index(&versions);

    assert_eq!(index.get("oldhash111111").unwrap().version, "1.0.0");
    assert_eq!(index.get("newhash222222").unwrap().version, "2.0.0");
}

#[test]
fn parse_registry_filters_versions_by_semver_constraint() {
    let tmp = tempfile::TempDir::new().unwrap();
    let packages_dir = tmp.path().join("packages").join("t");
    std::fs::create_dir_all(&packages_dir).unwrap();
    std::fs::write(packages_dir.join("tool.toml"), MULTI_VERSION_TOML).unwrap();

    let req = semver::VersionReq::parse("^1.0").unwrap();
    let (packages, index, versions) =
        parse_registry_matching(tmp.path(), "x86_64-linux", Some(&req)).unwrap();

    assert_eq!(packages.get("tool").unwrap().version, "1.0.0");
    assert!(index.contains_key("oldhash111111"));
    assert!(!index.contains_key("newhash222222"));
    assert_eq!(versions.len(), 1);
}

#[test]
fn parse_registry_skips_future_format_versions_outside_constraint() {
    let tmp = tempfile::TempDir::new().unwrap();
    let packages_dir = tmp.path().join("packages").join("t");
    std::fs::create_dir_all(&packages_dir).unwrap();
    let content = MULTI_VERSION_TOML.replace(
        "store_path = \"/var/lib/store/newhash222222-tool-2.0.0\"",
        "store_path = \"/var/lib/store/newhash222222-tool-2.0.0\"\nmin-format = 99",
    );
    std::fs::write(packages_dir.join("tool.toml"), content).unwrap();

    let req = semver::VersionReq::parse("^1.0").unwrap();
    let (packages, index, versions) =
        parse_registry_matching(tmp.path(), "x86_64-linux", Some(&req)).unwrap();

    assert_eq!(packages.get("tool").unwrap().version, "1.0.0");
    assert!(index.contains_key("oldhash111111"));
    assert!(!index.contains_key("newhash222222"));
    assert_eq!(versions.len(), 1);
}

#[test]
fn parse_registry_dir() {
    let tmp = tempfile::TempDir::new().unwrap();
    let packages_dir = tmp.path().join("packages");

    // Create structure: packages/c/curl.toml, packages/z/zlib.toml
    let c_dir = packages_dir.join("c");
    let z_dir = packages_dir.join("z");
    std::fs::create_dir_all(&c_dir).unwrap();
    std::fs::create_dir_all(&z_dir).unwrap();
    std::fs::write(c_dir.join("curl.toml"), CURL_TOML).unwrap();
    std::fs::write(z_dir.join("zlib.toml"), ZLIB_TOML).unwrap();

    let (packages, index) = parse_registry(tmp.path(), "x86_64-linux").unwrap();
    assert_eq!(packages.len(), 2);
    assert!(packages.contains_key("curl"));
    assert!(packages.contains_key("zlib"));
    assert!(index.contains_key("h7j3k8l2m9n4")); // curl hash
    assert!(index.contains_key("r4q1m2kp8v3x")); // zlib hash
}

#[test]
fn parse_registry_rejects_package_file_name_mismatch() {
    let tmp = tempfile::TempDir::new().unwrap();
    let packages_dir = tmp.path().join("packages").join("c");
    std::fs::create_dir_all(&packages_dir).unwrap();
    std::fs::write(packages_dir.join("not-curl.toml"), CURL_TOML).unwrap();

    let err = parse_registry(tmp.path(), "x86_64-linux").unwrap_err();
    assert!(format!("{err:#}").contains("package file name"));
}

#[test]
fn parse_registry_rejects_package_bucket_mismatch() {
    let tmp = tempfile::TempDir::new().unwrap();
    let packages_dir = tmp.path().join("packages").join("z");
    std::fs::create_dir_all(&packages_dir).unwrap();
    std::fs::write(packages_dir.join("curl.toml"), CURL_TOML).unwrap();

    let err = parse_registry(tmp.path(), "x86_64-linux").unwrap_err();
    assert!(format!("{err:#}").contains("package bucket"));
}

#[test]
fn parse_empty_registry() {
    let tmp = tempfile::TempDir::new().unwrap();
    let (packages, index) = parse_registry(tmp.path(), "x86_64-linux").unwrap();
    assert!(packages.is_empty());
    assert!(index.is_empty());
}
