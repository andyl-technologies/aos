//! Unit tests for image delivery contracts and package-manifest image validation.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde::Serialize;

use super::*;

#[test]
fn catalog_digest_binds_registry_and_is_order_independent() {
    let first = [
        ("images/b", "disk", 2, "b"),
        ("images/a", "image-info", 1, "a"),
    ];
    let reversed = [first[1], first[0]];
    let digest = image_catalog_digest("andyl", first);
    assert_eq!(digest, image_catalog_digest("andyl", reversed));
    assert_ne!(digest, image_catalog_digest("another", first));
    assert_ne!(
        digest,
        image_catalog_digest("andyl", [("images/b", "disk", 3, "b"), first[1]])
    );
}

fn delivery(format: &str) -> ImageDelivery {
    let image_sha256 = "a".repeat(64);
    let info_sha256 = "b".repeat(64);
    let spec = direct_image_format_spec(format)
        .unwrap_or_else(|| panic!("unsupported fixture format {format}"));
    let filename = format!("aos-server.{}", spec.extensions[0]);
    ImageDelivery {
        schema_version: 1,
        release: "2026.08".to_string(),
        platform: "x86_64-linux".to_string(),
        architecture: "x86_64".to_string(),
        logical_image_id: "c".repeat(64),
        logical_disk_sha256: image_sha256.clone(),
        filename: filename.clone(),
        object_key: immutable_image_object_key(&image_sha256, &filename),
        media_type: spec.media_type.to_string(),
        compression: spec.compression,
        byte_size: 4096,
        sha256: image_sha256.clone(),
        compatible_targets: spec.compatible_targets.to_vec(),
        artifact_contract: ImageArtifactContractReference {
            schema: "aos.test-image/v1".to_string(),
            document: ImageArtifactContractDocumentReference {
                filename: "image-info.json".to_string(),
                object_key: immutable_image_contract_object_key(
                    &image_sha256,
                    &info_sha256,
                    "image-info.json",
                ),
                store_path: String::new(),
                nar_hash: String::new(),
                nar_size: 0,
                media_type: "application/vnd.aos.image-info+json".to_string(),
                byte_size: 512,
                sha256: info_sha256,
            },
            artifacts: None,
        },
    }
}

fn package_with_images(images: &str) -> String {
    format!(
        r#"[package]
name = "server"
description = "test"
license = "MIT"
maintainer = "test"
sysroot = true

[[versions]]
version = "2026.08"

[versions.platforms.x86_64-linux]
store_path = "/aos/store/server"
closure_size = 1
source_drv = ""
source_nar_hash = ""
{images}
"#
    )
}

fn raw_image_block(with_delivery: bool) -> String {
    #[derive(Serialize)]
    struct DeliveryWrapper<'a> {
        delivery: &'a ImageDelivery,
    }
    let image = delivery("raw");
    let base = r#"
[[versions.platforms.x86_64-linux.images]]
format = "raw"
store_path = "/aos/store/00000000000000000000000000000000-server-raw"
nar_hash = "sha256:0000000000000000000000000000000000000000000000000000"
nar_size = 1
"#;
    if with_delivery {
        let encoded = toml::to_string(&DeliveryWrapper { delivery: &image })
            .unwrap()
            .replace(
                "[delivery]",
                "[versions.platforms.x86_64-linux.images.delivery]",
            )
            .replace(
                "[delivery.artifact_contract]",
                "[versions.platforms.x86_64-linux.images.delivery.artifact_contract]",
            )
            .replace(
                "[delivery.artifact_contract.document]",
                "[versions.platforms.x86_64-linux.images.delivery.artifact_contract.document]",
            );
        format!("{base}\n{}", encoded)
    } else {
        base.to_string()
    }
}

#[test]
fn every_supported_format_has_one_canonical_target_mapping() {
    for format in [
        "raw", "raw-xz", "qcow2", "qcow2-xz", "vmdk", "vmdk-xz", "vhd", "vhd-xz",
    ] {
        delivery(format)
            .validate(format, "2026.08", "x86_64-linux")
            .unwrap();
    }
}

#[test]
fn delivery_contract_round_trips_without_losing_integrity_fields() {
    let original = delivery("qcow2");
    let encoded = toml::to_string(&original).unwrap();
    let decoded: ImageDelivery = toml::from_str(&encoded).unwrap();
    assert_eq!(decoded, original);
}

#[test]
fn store_backed_delivery_requires_metadata_nar_identity_and_no_direct_keys() {
    let mut image = delivery("qcow2");
    image.schema_version = 2;
    image.object_key.clear();
    image.artifact_contract.document.object_key.clear();
    image.artifact_contract.document.store_path =
        "/nix/store/11111111111111111111111111111111-image-info".to_string();
    image.artifact_contract.document.nar_hash =
        "sha256:1111111111111111111111111111111111111111111111111111".to_string();
    image.artifact_contract.document.nar_size = 512;
    image.artifact_contract.artifacts = Some(ImageStoreReference {
        store_path: "/nix/store/22222222222222222222222222222222-image-artifacts".to_string(),
        nar_hash: format!("sha256:{}", "2".repeat(52)),
        nar_size: 4096,
    });
    image.validate("qcow2", "2026.08", "x86_64-linux").unwrap();

    image.object_key = immutable_image_object_key(&image.sha256, &image.filename);
    assert!(image.validate("qcow2", "2026.08", "x86_64-linux").is_err());
}

#[test]
fn store_backed_delivery_authenticates_artifact_contract_identity() {
    let mut image = delivery("raw");
    image.schema_version = 2;
    image.object_key.clear();
    image.artifact_contract.document.object_key.clear();
    image.artifact_contract.document.store_path =
        "/nix/store/11111111111111111111111111111111-image-info".to_string();
    image.artifact_contract.document.nar_hash = format!("sha256:{}", "1".repeat(52));
    image.artifact_contract.document.nar_size = 512;
    image.artifact_contract.artifacts = Some(ImageStoreReference {
        store_path: "/nix/store/22222222222222222222222222222222-update-payload".to_string(),
        nar_hash: format!("sha256:{}", "2".repeat(52)),
        nar_size: 4096,
    });
    image.validate("raw", "2026.08", "x86_64-linux").unwrap();

    image.artifact_contract.artifacts.as_mut().unwrap().nar_size = 0;
    assert!(image.validate("raw", "2026.08", "x86_64-linux").is_err());
}

#[test]
fn delivery_contract_rejects_path_traversal_and_tampering() {
    let mut traversal = delivery("raw");
    traversal.filename = "../server.img".to_string();
    assert!(
        traversal
            .validate("raw", "2026.08", "x86_64-linux")
            .is_err()
    );

    let mut tampered = delivery("raw");
    tampered.sha256 = "A".repeat(64);
    assert!(tampered.validate("raw", "2026.08", "x86_64-linux").is_err());

    let mut wrong_target = delivery("qcow2");
    wrong_target.compatible_targets = vec![ImageTarget::BareMetal];
    assert!(
        wrong_target
            .validate("qcow2", "2026.08", "x86_64-linux")
            .is_err()
    );

    let mut uncompressed_raw = delivery("raw");
    uncompressed_raw.compression = ImageCompression::None;
    assert!(
        uncompressed_raw
            .validate("raw", "2026.08", "x86_64-linux")
            .is_err()
    );

    let mut compressed_qcow2 = delivery("qcow2");
    compressed_qcow2.compression = ImageCompression::Zstd;
    assert!(
        compressed_qcow2
            .validate("qcow2", "2026.08", "x86_64-linux")
            .is_err()
    );

    let mut wrong_xz_compression = delivery("qcow2-xz");
    wrong_xz_compression.compression = ImageCompression::None;
    assert!(
        wrong_xz_compression
            .validate("qcow2-xz", "2026.08", "x86_64-linux")
            .is_err()
    );

    let mut wrong_xz_extension = delivery("raw-xz");
    wrong_xz_extension.filename = "aos-server.img.zst".to_string();
    wrong_xz_extension.object_key =
        immutable_image_object_key(&wrong_xz_extension.sha256, &wrong_xz_extension.filename);
    assert!(
        wrong_xz_extension
            .validate("raw-xz", "2026.08", "x86_64-linux")
            .is_err()
    );
}

#[test]
fn delivery_contract_rejects_parent_identity_drift() {
    let contract = delivery("vmdk");
    assert!(
        contract
            .validate("vmdk", "2026.09", "x86_64-linux")
            .is_err()
    );
    assert!(
        contract
            .validate("vmdk", "2026.08", "aarch64-linux")
            .is_err()
    );
}

#[test]
fn shared_parser_accepts_store_only_entries_but_rejects_duplicate_formats() {
    let without_delivery = raw_image_block(false);
    let legacy = package_with_images(&without_delivery);
    let parsed = parse_package_file(&legacy).unwrap();
    let image = &parsed.versions[0].platforms["x86_64-linux"].images[0];
    assert!(image.delivery.is_store_only());
    assert!(!toml::to_string(&parsed).unwrap().contains("delivery"));

    let duplicate = package_with_images(&format!("{without_delivery}{without_delivery}"));
    assert!(parse_package_file(&duplicate).is_err());

    let direct = raw_image_block(true);
    let mixed = package_with_images(&format!("{without_delivery}{direct}"));
    assert!(parse_package_file(&mixed).is_err());
}

#[test]
fn shared_parser_validates_named_output_identity() {
    let valid = package_with_images(
        r#"
[versions.platforms.x86_64-linux.named_outputs]
dev = {store_path = "/aos/store/server-dev"}
tools = {store_path = "/aos/store/server-tools"}
"#,
    );
    let parsed = parse_package_file(&valid).expect("valid named outputs");
    assert_eq!(
        parsed.versions[0].platforms["x86_64-linux"]
            .named_outputs
            .len(),
        2
    );

    let reserved = valid.replace("dev =", "out =");
    assert!(parse_package_file(&reserved).is_err());

    let repeated = valid.replace("/aos/store/server-dev", "/aos/store/server");
    assert!(parse_package_file(&repeated).is_err());
}

#[test]
fn shared_parser_requires_one_logical_identity_across_encodings() {
    let raw = raw_image_block(true);
    let qcow2 = raw_image_block(true)
        .replace("format = \"raw\"", "format = \"qcow2\"")
        .replace("server-raw", "server-qcow2")
        .replace("aos-server.img.zst", "aos-server.qcow2")
        .replace(
            "application/vnd.aos.disk-image.raw+zstd",
            "application/vnd.aos.disk-image.qcow2",
        )
        .replace("compression = \"zstd\"", "compression = \"none\"")
        .replace(
            "compatible_targets = [\"bare-metal\"]",
            "compatible_targets = [\"qemu-kvm\", \"openstack\"]",
        );
    assert!(parse_package_file(&package_with_images(&format!("{raw}{qcow2}"))).is_ok());

    let drifted = qcow2.replace(
        &format!("logical_image_id = \"{}\"", "c".repeat(64)),
        &format!("logical_image_id = \"{}\"", "e".repeat(64)),
    );
    let error = parse_package_file(&package_with_images(&format!("{raw}{drifted}"))).unwrap_err();
    assert!(format!("{error:#}").contains("different logical identities"));
}

#[test]
fn filename_policy_rejects_header_and_url_ambiguity() {
    for filename in [
        "server%2fescape.img",
        "server;attachment.img",
        "server?.img",
        "server#.img",
        "server\".img",
        "sérver.img",
        "CON.img",
    ] {
        let mut contract = delivery("raw");
        contract.filename = filename.to_string();
        contract.object_key = immutable_image_object_key(&contract.sha256, filename);
        assert!(contract.validate("raw", "2026.08", "x86_64-linux").is_err());
    }
}

fn canonical_release_delivery(format: &str) -> ImageDelivery {
    let image_sha256 = "a".repeat(64);
    let info_sha256 = "b".repeat(64);
    let spec = direct_image_format_spec(format)
        .unwrap_or_else(|| panic!("unsupported fixture format {format}"));
    let filename = match format {
        "raw" => "aos.raw.zst",
        "raw-xz" => "aos.raw.xz",
        "qcow2" => "aos.qcow2",
        "qcow2-xz" => "aos.qcow2.xz",
        "vmdk" => "aos.vmdk",
        "vmdk-xz" => "aos.vmdk.xz",
        "vhd" => "aos.vhd",
        "vhd-xz" => "aos.vhd.xz",
        other => panic!("unsupported fixture format {other}"),
    };
    ImageDelivery {
        schema_version: 3,
        release: "2026.9.0-dev.20260929.1".to_string(),
        platform: "x86_64-linux".to_string(),
        architecture: "x86_64".to_string(),
        logical_image_id: "c".repeat(64),
        logical_disk_sha256: "c".repeat(64),
        filename: filename.to_string(),
        object_key: canonical_release_image_object_key(
            "edge",
            "2026.9.0-dev.20260929.1",
            "server",
            "x86_64-linux",
            format,
        )
        .unwrap(),
        media_type: spec.media_type.to_string(),
        compression: spec.compression,
        byte_size: 4096,
        sha256: image_sha256,
        compatible_targets: spec.compatible_targets.to_vec(),
        artifact_contract: ImageArtifactContractReference {
            schema: "aos.image.metadata/v2".to_string(),
            document: ImageArtifactContractDocumentReference {
                filename: "image-info.json".to_string(),
                object_key: canonical_release_image_metadata_object_key(
                    "edge",
                    "2026.9.0-dev.20260929.1",
                    "server",
                    "x86_64-linux",
                )
                .unwrap(),
                store_path: String::new(),
                nar_hash: String::new(),
                nar_size: 0,
                media_type: "application/vnd.aos.image-info+json".to_string(),
                byte_size: 512,
                sha256: info_sha256,
            },
            artifacts: None,
        },
    }
}

#[test]
fn canonical_release_surface_delivery_validates_all_formats() {
    for format in [
        "raw", "raw-xz", "qcow2", "qcow2-xz", "vmdk", "vmdk-xz", "vhd", "vhd-xz",
    ] {
        let delivery = canonical_release_delivery(format);
        assert!(delivery.is_release_surface_direct());
        assert!(!delivery.is_store_backed());
        assert!(!delivery.is_store_only());
        delivery
            .validate(format, "2026.9.0-dev.20260929.1", "x86_64-linux")
            .unwrap();
    }
    let mut raw_img_ext = canonical_release_delivery("raw");
    raw_img_ext.filename = "aos.img.zst".to_string();
    raw_img_ext
        .validate("raw", "2026.9.0-dev.20260929.1", "x86_64-linux")
        .unwrap();

    let mut raw_xz_img_ext = canonical_release_delivery("raw-xz");
    raw_xz_img_ext.filename = "aos.img.xz".to_string();
    raw_xz_img_ext
        .validate("raw-xz", "2026.9.0-dev.20260929.1", "x86_64-linux")
        .unwrap();
}

#[test]
fn canonical_release_surface_delivery_rejects_traversal_and_path_drift() {
    for bad_key in [
        "releases/nightly/2026.9.0/images/server/x86_64-linux/raw",
        "releases/stable/../2026.9.0/images/server/x86_64-linux/raw",
        "releases/stable/2026.9.0/images/server/x86_64-linux/raw/extra",
        "releases/stable/2026.9.0/images/server/x86_64-linux/logical-disk",
        "releases/stable/2026.9.0/images/server/x86_64/raw",
        "images/sha256/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/aos.raw.zst",
    ] {
        assert!(
            parse_canonical_release_image_object_key(bad_key).is_err(),
            "{bad_key}"
        );
    }

    let mut mismatched_meta = canonical_release_delivery("qcow2");
    mismatched_meta.artifact_contract.document.object_key =
        canonical_release_image_metadata_object_key(
            "stable",
            "2026.9.0-dev.20260929.1",
            "server",
            "x86_64-linux",
        )
        .unwrap();
    assert!(
        mismatched_meta
            .validate("qcow2", "2026.9.0-dev.20260929.1", "x86_64-linux")
            .is_err()
    );

    let mut wrong_format_leaf = canonical_release_delivery("qcow2");
    wrong_format_leaf.object_key = canonical_release_image_object_key(
        "edge",
        "2026.9.0-dev.20260929.1",
        "server",
        "x86_64-linux",
        "vmdk",
    )
    .unwrap();
    assert!(
        wrong_format_leaf
            .validate("qcow2", "2026.9.0-dev.20260929.1", "x86_64-linux")
            .is_err()
    );

    let mut with_store = canonical_release_delivery("qcow2");
    with_store.artifact_contract.document.store_path =
        "/nix/store/11111111111111111111111111111111-meta".to_string();
    assert!(
        with_store
            .validate("qcow2", "2026.9.0-dev.20260929.1", "x86_64-linux")
            .is_err()
    );

    let entry = ImageEntry {
        format: "qcow2".to_string(),
        store_path: "/nix/store/00000000000000000000000000000000-server-qcow2".to_string(),
        nar_hash: format!("sha256:{}", "0".repeat(52)),
        nar_size: 4096,
        delivery: canonical_release_delivery("qcow2"),
    };
    assert!(
        entry
            .validate_delivery("2026.9.0-dev.20260929.1", "x86_64-linux")
            .is_err(),
        "PackageToml ImageEntry must reject schema v3 release-surface delivery"
    );
}
