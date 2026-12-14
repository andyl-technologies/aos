//! Unit tests for local package store staging, caching, and metadata verification.

use std::os::unix::fs::PermissionsExt as _;

use super::*;
use tempfile::TempDir;

#[tokio::test]
async fn staged_import_cache_preserves_signed_metadata_and_isolates_payload() {
    let source = TempDir::new().unwrap();
    let payload = source.path().join("download.nar.zst");
    std::fs::write(&payload, b"verified compressed payload").unwrap();
    let info = NarInfo {
        store_path: "/var/lib/aos/store/abc123-package".to_string(),
        url: "nar/original.nar.zst".to_string(),
        compression: "zstd".to_string(),
        file_hash: Some("sha256:file-hash".to_string()),
        file_size: Some(27),
        nar_hash: "sha256:nar-hash".to_string(),
        nar_size: 512,
        references: vec!["dep123-library".to_string(), "abc123-package".to_string()],
        deriver: Some("drv123-package.drv".to_string()),
        signatures: vec![
            "trusted.test:signature-one".to_string(),
            "other.test:signature-two".to_string(),
        ],
    };

    let cache = stage_import_cache(&payload, &info).await.unwrap();
    let cached_info =
        narinfo::parse(&std::fs::read_to_string(cache.path().join("abc123.narinfo")).unwrap())
            .unwrap();
    std::fs::write(&payload, b"changed after staging").unwrap();

    assert_eq!(cached_info.store_path, info.store_path);
    assert_eq!(cached_info.nar_hash, info.nar_hash);
    assert_eq!(cached_info.nar_size, info.nar_size);
    assert_eq!(cached_info.references, info.references);
    assert_eq!(cached_info.deriver, info.deriver);
    assert_eq!(cached_info.signatures, info.signatures);
    assert_eq!(cached_info.compression, info.compression);
    assert_eq!(cached_info.file_hash, info.file_hash);
    assert_eq!(cached_info.file_size, info.file_size);
    assert_eq!(cached_info.url, "payload.nar");
    assert_eq!(
        std::fs::read(cache.path().join(&cached_info.url)).unwrap(),
        b"verified compressed payload",
    );
    assert_eq!(
        std::fs::read_to_string(cache.path().join("nix-cache-info")).unwrap(),
        aos_nar::cache::nix_cache_info("/var/lib/aos/store", 40),
    );
    assert_eq!(
        std::fs::metadata(cache.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    let staged_path = cache.path().to_path_buf();
    drop(cache);
    assert!(!staged_path.exists());
}

// Helper: build a PackageMeta for testing
fn test_package(name: &str, hash: &str, source_drv: &str) -> PackageMeta {
    PackageMeta {
        named_outputs: Default::default(),
        version_requirement: None,
        os_version: None,
        module_dependencies: Vec::new(),
        name: name.into(),
        version: "1.0.0".into(),
        description: format!("{name} test package"),
        homepage: None,
        license: "MIT".into(),
        maintainer: "test".into(),
        platform: "x86_64-linux".into(),
        store_path: format!("/var/lib/store/{hash}-{name}-1.0.0"),
        nar_hash: "sha256:0000".into(),
        nar_size: 1024,
        references: vec![],
        source_drv: source_drv.into(),
        source_nar_hash: "sha256:2222".into(),
        closure_size: 2048,
        sysroot: false,
        previous: None,
        images: vec![],
        min_format: None,
        requires_features: Vec::new(),
        deployment: None,
        module_documentation: None,
        qualification: None,
        attestation: Default::default(),
    }
}

// create_gc_roots tests

#[test]
fn create_gc_roots_creates_usr_and_src_dirs() {
    let tmp = TempDir::new().unwrap();
    let gen_dir = tmp.path().join("gen-1");

    let packages = vec![test_package(
        "curl",
        "abc123",
        "/var/lib/store/def456-curl-1.0.0.drv",
    )];

    create_gc_roots(&gen_dir, &packages).unwrap();

    assert!(gen_dir.join("usr").is_dir());
    assert!(gen_dir.join("src").is_dir());
}

#[test]
fn create_gc_roots_creates_correct_usr_symlink() {
    let tmp = TempDir::new().unwrap();
    let gen_dir = tmp.path().join("gen-1");

    let packages = vec![test_package(
        "curl",
        "abc123",
        "/var/lib/store/def456-curl-1.0.0.drv",
    )];

    create_gc_roots(&gen_dir, &packages).unwrap();

    let usr_link = gen_dir.join("usr/abc123");
    assert!(
        usr_link
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let target = std::fs::read_link(&usr_link).unwrap();
    assert_eq!(target.to_string_lossy(), "/var/lib/store/abc123-curl-1.0.0");
}

#[test]
fn create_gc_roots_creates_correct_src_symlink() {
    let tmp = TempDir::new().unwrap();
    let gen_dir = tmp.path().join("gen-1");

    let packages = vec![test_package(
        "curl",
        "abc123",
        "/var/lib/store/def456-curl-1.0.0.drv",
    )];

    create_gc_roots(&gen_dir, &packages).unwrap();

    let src_link = gen_dir.join("src/def456");
    assert!(
        src_link
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let target = std::fs::read_link(&src_link).unwrap();
    assert_eq!(
        target.to_string_lossy(),
        "/var/lib/store/def456-curl-1.0.0.drv"
    );
}

#[test]
fn create_gc_roots_skips_empty_source_drv() {
    let tmp = TempDir::new().unwrap();
    let gen_dir = tmp.path().join("gen-1");

    let packages = vec![test_package("zlib", "xyz789", "")];

    create_gc_roots(&gen_dir, &packages).unwrap();

    // usr symlink should exist
    let usr_link = gen_dir.join("usr/xyz789");
    assert!(usr_link.symlink_metadata().is_ok());

    // src directory should exist but be empty (no source drv)
    let src_dir = gen_dir.join("src");
    assert!(src_dir.is_dir());
    let entries: Vec<_> = std::fs::read_dir(&src_dir).unwrap().collect();
    assert!(entries.is_empty());
}

#[test]
fn create_gc_roots_multiple_packages() {
    let tmp = TempDir::new().unwrap();
    let gen_dir = tmp.path().join("gen-1");

    let packages = vec![
        test_package("curl", "abc123", "/var/lib/store/def456-curl-1.0.0.drv"),
        test_package("zlib", "ghi789", "/var/lib/store/jkl012-zlib-1.0.0.drv"),
    ];

    create_gc_roots(&gen_dir, &packages).unwrap();

    // Both usr symlinks should exist
    assert!(gen_dir.join("usr/abc123").symlink_metadata().is_ok());
    assert!(gen_dir.join("usr/ghi789").symlink_metadata().is_ok());

    // Both src symlinks should exist
    assert!(gen_dir.join("src/def456").symlink_metadata().is_ok());
    assert!(gen_dir.join("src/jkl012").symlink_metadata().is_ok());
}

#[test]
fn create_gc_roots_idempotent() {
    let tmp = TempDir::new().unwrap();
    let gen_dir = tmp.path().join("gen-1");

    let packages = vec![test_package(
        "curl",
        "abc123",
        "/var/lib/store/def456-curl-1.0.0.drv",
    )];

    // Run twice — should succeed both times.
    create_gc_roots(&gen_dir, &packages).unwrap();
    create_gc_roots(&gen_dir, &packages).unwrap();

    let usr_link = gen_dir.join("usr/abc123");
    let target = std::fs::read_link(&usr_link).unwrap();
    assert_eq!(target.to_string_lossy(), "/var/lib/store/abc123-curl-1.0.0");
}

// Symlink naming convention tests

#[test]
fn usr_symlink_uses_store_path_hash() {
    let tmp = TempDir::new().unwrap();
    let gen_dir = tmp.path().join("gen-1");

    let packages = vec![test_package(
        "curl",
        "h7j3k8l2m9n4",
        "/var/lib/store/i8k4l9m3n0o5-curl-1.0.0.drv",
    )];

    create_gc_roots(&gen_dir, &packages).unwrap();

    // The usr symlink name should be the hash extracted from the store path.
    let usr_link = gen_dir.join("usr/h7j3k8l2m9n4");
    assert!(usr_link.symlink_metadata().is_ok());
}

#[test]
fn src_symlink_uses_drv_path_hash() {
    let tmp = TempDir::new().unwrap();
    let gen_dir = tmp.path().join("gen-1");

    let packages = vec![test_package(
        "curl",
        "h7j3k8l2m9n4",
        "/var/lib/store/i8k4l9m3n0o5-curl-1.0.0.drv",
    )];

    create_gc_roots(&gen_dir, &packages).unwrap();

    // The src symlink name should be the hash extracted from the drv path.
    let src_link = gen_dir.join("src/i8k4l9m3n0o5");
    assert!(src_link.symlink_metadata().is_ok());
}

// parse_import_output tests

#[test]
fn parse_import_output_single_path() {
    let output = "/var/lib/store/abc123-curl-8.5.0\n";
    let path = parse_import_output(output).unwrap();
    assert_eq!(path, "/var/lib/store/abc123-curl-8.5.0");
}

#[test]
fn parse_import_output_multiple_paths() {
    let output = "/var/lib/store/dep1-zlib-1.3.1\n\
                   /var/lib/store/dep2-openssl-3.2.0\n\
                   /var/lib/store/abc123-curl-8.5.0\n";
    let path = parse_import_output(output).unwrap();
    assert_eq!(path, "/var/lib/store/abc123-curl-8.5.0");
}

#[test]
fn parse_import_output_trailing_whitespace() {
    let output = "  /var/lib/store/abc123-curl-8.5.0  \n\n";
    let path = parse_import_output(output).unwrap();
    assert_eq!(path, "/var/lib/store/abc123-curl-8.5.0");
}

#[test]
fn parse_import_output_empty() {
    let result = parse_import_output("");
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("no output"));
}

#[test]
fn parse_import_output_unexpected() {
    let result = parse_import_output("some unexpected output\n");
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("unexpected"));
}

// parse_path_lines tests

#[test]
fn parse_path_lines_basic() {
    let output = "/var/lib/store/aaa-foo-1.0\n\
                   /var/lib/store/bbb-bar-2.0\n\
                   /var/lib/store/ccc-baz-3.0\n";
    let paths = parse_path_lines(output);
    assert_eq!(paths.len(), 3);
    assert_eq!(paths[0], "/var/lib/store/aaa-foo-1.0");
    assert_eq!(paths[1], "/var/lib/store/bbb-bar-2.0");
    assert_eq!(paths[2], "/var/lib/store/ccc-baz-3.0");
}

#[test]
fn parse_path_lines_empty() {
    let paths = parse_path_lines("");
    assert!(paths.is_empty());
}

#[test]
fn parse_path_lines_with_blank_lines() {
    let output = "/var/lib/store/aaa-foo-1.0\n\n\n/var/lib/store/bbb-bar-2.0\n\n";
    let paths = parse_path_lines(output);
    assert_eq!(paths.len(), 2);
}

#[test]
fn parse_path_lines_trims_whitespace() {
    let output = "  /var/lib/store/aaa-foo-1.0  \n  /var/lib/store/bbb-bar-2.0\t\n";
    let paths = parse_path_lines(output);
    assert_eq!(paths[0], "/var/lib/store/aaa-foo-1.0");
    assert_eq!(paths[1], "/var/lib/store/bbb-bar-2.0");
}

// atomic_symlink tests

#[test]
fn atomic_symlink_creates_new() {
    let tmp = TempDir::new().unwrap();
    let link = tmp.path().join("mylink");

    atomic_symlink("/some/target", &link).unwrap();

    let target = std::fs::read_link(&link).unwrap();
    assert_eq!(target.to_string_lossy(), "/some/target");
}

#[test]
fn atomic_symlink_replaces_existing() {
    let tmp = TempDir::new().unwrap();
    let link = tmp.path().join("mylink");

    // Create initial symlink.
    atomic_symlink("/old/target", &link).unwrap();
    assert_eq!(
        std::fs::read_link(&link).unwrap().to_string_lossy(),
        "/old/target"
    );

    // Replace with new target.
    atomic_symlink("/new/target", &link).unwrap();
    assert_eq!(
        std::fs::read_link(&link).unwrap().to_string_lossy(),
        "/new/target"
    );
}

#[test]
fn atomic_symlink_noop_when_same_target() {
    let tmp = TempDir::new().unwrap();
    let link = tmp.path().join("mylink");

    atomic_symlink("/same/target", &link).unwrap();
    atomic_symlink("/same/target", &link).unwrap();

    let target = std::fs::read_link(&link).unwrap();
    assert_eq!(target.to_string_lossy(), "/same/target");
}

fn test_boot_provider_state() -> crate::types::BootProviderState {
    crate::types::BootProviderState {
        schema: "aos.test.boot-generation-state/v1".to_string(),
        evidence: serde_json::json!({}),
    }
}

fn image_generation(number: u32, library: u32) -> crate::types::ImageGeneration {
    crate::types::ImageGeneration {
        number,
        boot_artifact_contract: format!("/nix/store/{number:032}-boot-contract"),
        boot_provider_state: test_boot_provider_state(),
        toplevel: format!("/nix/store/{number:032}-toplevel"),
        package_name: "aos-system".to_string(),
        version: number.to_string(),
        state_version: "1".into(),
        native_executor_ref: format!("/nix/store/{number:032}-executor"),
        registry: "core".to_string(),
        kernel_path: None,
        module_library: crate::types::ModuleLibraryIdentity {
            store_path: format!("/nix/store/{library:032}-library"),
            nar_hash: format!("sha256:{}", "0".repeat(64)),
            nar_size: 1,
        },
        evaluation_descriptor: format!("/nix/store/{number:032}-evaluation/evaluation.json"),
        created_at: "2026-08-04T00:00:00Z".to_string(),
    }
}

fn image_state(
    generations: Vec<crate::types::ImageGeneration>,
) -> crate::types::ImageGenerationState {
    crate::types::ImageGenerationState {
        schema: "aos.image-generation-state/v1".into(),
        running: generations.last().unwrap().number,
        pending: None,
        boot_provider_state: test_boot_provider_state(),
        active_rollout: None,
        last_rollout: None,
        generations,
    }
}

#[test]
fn image_retention_does_not_keep_all_releases_of_one_library() {
    let images = image_state(vec![
        image_generation(1, 7),
        image_generation(2, 7),
        image_generation(3, 7),
    ]);

    let keep = retained_image_generations(&images, &Default::default());

    assert_eq!(keep, [3].into_iter().collect());
}

#[test]
fn image_retention_preserves_exact_inputs_and_latest_distinct_library() {
    let images = image_state(vec![
        image_generation(1, 1),
        image_generation(2, 2),
        image_generation(3, 2),
        image_generation(4, 3),
    ]);
    let inputs = ["/nix/store/00000000000000000000000000000001-evaluation".to_string()]
        .into_iter()
        .collect();

    let keep = retained_image_generations(&images, &inputs);

    assert_eq!(keep, [1, 3, 4].into_iter().collect());
}

#[test]
fn image_retention_rejects_string_prefix_matches() {
    let images = image_state(vec![image_generation(1, 7), image_generation(2, 7)]);
    let inputs = ["/nix/store/00000000000000000000000000000001-evaluatio".to_string()]
        .into_iter()
        .collect();

    let keep = retained_image_generations(&images, &inputs);

    assert_eq!(keep, [2].into_iter().collect());
}

#[test]
fn image_reconciliation_preserves_pending_and_removes_only_owned_roots() {
    let temp = TempDir::new().unwrap();
    let profile = temp.path().join("image");
    let mut images = image_state(vec![
        image_generation(1, 7),
        image_generation(2, 7),
        image_generation(3, 7),
    ]);
    let library = temp.path().join("library");
    std::fs::create_dir(&library).unwrap();
    for image in &mut images.generations {
        image.module_library.store_path = library.to_string_lossy().into_owned();
        for field in [
            &mut image.toplevel,
            &mut image.native_executor_ref,
            &mut image.boot_artifact_contract,
            &mut image.evaluation_descriptor,
        ] {
            let path = temp
                .path()
                .join(format!("input-{}", field.replace('/', "_")));
            std::fs::write(&path, b"retained").unwrap();
            *field = path.to_string_lossy().into_owned();
        }
        create_image_gc_roots(&profile.join(format!("image-gen-{}", image.number)), image).unwrap();
    }
    images.pending = Some(2);
    std::fs::write(profile.join("image-gen-1/other"), b"untouched").unwrap();

    reconcile_image_gc_roots(&profile, &images, &Default::default()).unwrap();

    for (name, _) in image_roots(&images.generations[0]) {
        assert!(
            profile
                .join("image-gen-1")
                .join(name)
                .symlink_metadata()
                .is_err()
        );
        assert!(profile.join("image-gen-2").join(name).is_symlink());
        assert!(profile.join("image-gen-3").join(name).is_symlink());
    }
    assert_eq!(
        std::fs::read(profile.join("image-gen-1/other")).unwrap(),
        b"untouched"
    );
}

#[test]
fn stream_privileged_nar_export_supports_xz_zstd_and_none() {
    use std::io::Write as _;

    let dir = TempDir::new().unwrap();
    let payload = b"sample-nar-bytes-for-xz-streaming-check";
    let trailer = ExportTrailer::new(
        "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-demo",
        vec![],
        None,
    );
    let mut expected = Vec::new();
    trailer.write_import_stream(&mut expected, payload).unwrap();

    let limit = payload.len() as u64;

    // xz (including concatenated xz streams)
    let xz_path = dir.path().join("demo.nar.xz");
    let mut encoder = xz2::write::XzEncoder::new(Vec::new(), 1);
    encoder.write_all(&payload[..10]).unwrap();
    let mut combined_xz = encoder.finish().unwrap();
    let mut encoder2 = xz2::write::XzEncoder::new(Vec::new(), 1);
    encoder2.write_all(&payload[10..]).unwrap();
    combined_xz.extend_from_slice(&encoder2.finish().unwrap());
    std::fs::write(&xz_path, combined_xz).unwrap();
    let mut xz_out = Vec::new();
    stream_privileged_nar_export(&xz_path, "xz", limit, &trailer, &mut xz_out).unwrap();
    assert_eq!(xz_out, expected);

    // zstd
    let zst_path = dir.path().join("demo.nar.zst");
    let compressed = zstd::stream::encode_all(&payload[..], 1).unwrap();
    std::fs::write(&zst_path, compressed).unwrap();
    let mut zst_out = Vec::new();
    stream_privileged_nar_export(&zst_path, "zstd", limit, &trailer, &mut zst_out).unwrap();
    assert_eq!(zst_out, expected);

    // none
    let raw_path = dir.path().join("demo.nar");
    std::fs::write(&raw_path, payload).unwrap();
    let mut raw_out = Vec::new();
    stream_privileged_nar_export(&raw_path, "none", limit, &trailer, &mut raw_out).unwrap();
    assert_eq!(raw_out, expected);

    // output cap rejects decompression bombs for zstd and xz
    let mut bomb_out = Vec::new();
    assert!(
        stream_privileged_nar_export(&zst_path, "zstd", limit - 1, &trailer, &mut bomb_out)
            .is_err()
    );
    let mut xz_bomb_out = Vec::new();
    assert!(
        stream_privileged_nar_export(&xz_path, "xz", limit - 1, &trailer, &mut xz_bomb_out)
            .is_err()
    );

    // unsupported
    let mut bad_out = Vec::new();
    assert!(
        stream_privileged_nar_export(&raw_path, "bzip2", limit, &trailer, &mut bad_out).is_err()
    );
}
