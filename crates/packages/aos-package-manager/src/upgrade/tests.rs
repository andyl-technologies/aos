//! Unit tests for upgrade candidate detection, filtering, and obsolescence calculation.

use std::collections::HashSet;
use std::fs;
use tempfile::TempDir;

use aos_deployment_format::inventory::{InstalledPackageRecord, PackageInventoryDetails};
use aos_registry_client::registry::parse::CURL_TOML;
use aos_registry_client::registry::{Registry, RegistrySet};
use aos_registry_format::consumer::{PackageMeta, RegistryConfig};

use crate::install::{SecondaryArtifactDownload, verify_secondary_artifact_downloads};

use super::UpgradeCandidate;
use super::plan::{filter_held_and_excluded, find_upgradable, obsolete_installed_hashes};

/// Helper: create a registry in a temp directory from TOML test fixtures.
fn make_registry(
    tmp: &TempDir,
    name: &str,
    priority: u32,
    toml_files: &[(&str, &str)],
) -> Registry {
    let reg_dir = tmp.path().join(name).join("packages");
    for (pkg_name, content) in toml_files {
        let first_letter = &pkg_name[..1];
        let dir = reg_dir.join(first_letter);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(format!("{pkg_name}.toml")), content).unwrap();
    }

    let config = RegistryConfig {
        name: name.to_string(),
        url: format!("https://registry.example.com/{name}"),
        priority,
        enabled: true,
        commit: None,
        branch: None,
        channel: None,
        tag: None,
        version: None,
        pin: None,
        max_staleness_seconds: None,
        caches: Vec::new(),
        cache: Default::default(),
        upload_auth: None,
        signing_keys: Default::default(),
        signing: None,
    };

    Registry::load(tmp.path(), &config, "x86_64-linux").unwrap()
}

/// Build a sample `InstalledPackageRecord` for testing.
fn sample_installed(
    name: &str,
    version: &str,
    hash: &str,
    registry: &str,
    held: bool,
) -> InstalledPackageRecord {
    sample_installed_with_flags(name, version, hash, registry, true, held)
}

pub(super) fn sample_installed_with_flags(
    name: &str,
    version: &str,
    hash: &str,
    registry: &str,
    explicit: bool,
    held: bool,
) -> InstalledPackageRecord {
    InstalledPackageRecord {
        store_path: format!("/var/lib/store/{hash}-{name}-{version}"),
        pushed_at: 1707800000,
        pushed_by: "apm".into(),
        expires_at: None,
        is_root: true,
        last_accessed: 1707800000,
        access_count: 0,
        apm: Some(PackageInventoryDetails {
            name: name.into(),
            version: version.into(),
            explicit,
            registry: registry.into(),
            installed_at: "2026-02-16T00:00:00Z".into(),
            held,
            source_drv: String::new(),
            source_nar_hash: String::new(),
            deployment: None,
            module_documentation: None,
            qualification: None,
            attestation: Default::default(),
        }),
    }
}

fn sample_candidate(
    name: &str,
    old_version: &str,
    new_version: &str,
    old_store_hash: &str,
    new_store_path: &str,
) -> UpgradeCandidate {
    UpgradeCandidate {
        name: name.into(),
        old_version: old_version.into(),
        new_version: new_version.into(),
        old_store_hash: old_store_hash.into(),
        new_meta: PackageMeta {
            name: name.into(),
            version: new_version.into(),
            description: String::new(),
            homepage: None,
            license: String::new(),
            maintainer: String::new(),
            platform: "x86_64-linux".into(),
            store_path: new_store_path.into(),
            nar_hash: String::new(),
            nar_size: 0,
            references: vec![],
            source_drv: String::new(),
            source_nar_hash: String::new(),
            named_outputs: std::collections::BTreeMap::new(),
            version_requirement: None,
            os_version: None,
            module_dependencies: Vec::new(),
            closure_size: 0,
            sysroot: false,
            previous: None,
            images: vec![],
            min_format: None,
            requires_features: Vec::new(),
            deployment: None,
            module_documentation: None,
            qualification: None,
            attestation: Default::default(),
        },
        registry: "aos-core".into(),
    }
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

// A newer version of curl for the registry (different hash).
const CURL_TOML_NEWER: &str = r#"
[package]
name = "curl"
description = "Command-line tool and library for URL transfers"
homepage = "https://curl.se"
license = "MIT"
maintainer = "aos-team"

[[versions]]
version = "8.6.0"

[versions.platforms.x86_64-linux]
store_path = "/var/lib/store/newh4sh99xx-curl-8.6.0"
nar_hash = "sha256:newnar"
nar_size = 3200000
closure_size = 53000000
source_drv = "/var/lib/store/newsrc-curl-8.6.0.drv"
source_nar_hash = "sha256:newsrc"
references = []
"#;

// 1. find_upgradable detects newer version in registry (different hash).
#[test]
fn find_upgradable_detects_newer_version() {
    let tmp = TempDir::new().unwrap();
    let core = make_registry(&tmp, "aos-core", 500, &[("curl", CURL_TOML_NEWER)]);
    let set = RegistrySet::new(vec![core]);

    let installed = vec![sample_installed(
        "curl",
        "8.5.0",
        "h7j3k8l2m9n4",
        "aos-core",
        false,
    )];

    let candidates = find_upgradable(&installed, &set, &[]);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].name, "curl");
    assert_eq!(candidates[0].old_version, "8.5.0");
    assert_eq!(candidates[0].new_version, "8.6.0");
    assert_eq!(candidates[0].old_store_hash, "h7j3k8l2m9n4");
    assert_eq!(candidates[0].registry, "aos-core");
}

// 2. find_upgradable skips up-to-date packages (same hash).
#[test]
fn find_upgradable_skips_up_to_date() {
    let tmp = TempDir::new().unwrap();
    // Registry has same version/hash as installed.
    let core = make_registry(&tmp, "aos-core", 500, &[("curl", CURL_TOML)]);
    let set = RegistrySet::new(vec![core]);

    let installed = vec![sample_installed(
        "curl",
        "8.5.0",
        "h7j3k8l2m9n4",
        "aos-core",
        false,
    )];

    let candidates = find_upgradable(&installed, &set, &[]);
    assert!(candidates.is_empty());
}

// 3. find_upgradable with filter only checks named packages.
#[test]
fn find_upgradable_with_filter() {
    let tmp = TempDir::new().unwrap();
    let core = make_registry(&tmp, "aos-core", 500, &[("curl", CURL_TOML_NEWER)]);
    let set = RegistrySet::new(vec![core]);

    let installed = vec![
        sample_installed("curl", "8.5.0", "h7j3k8l2m9n4", "aos-core", false),
        sample_installed("zlib", "1.3.0", "oldzlibhash1", "aos-core", false),
    ];

    // Filter to only "zlib" -- curl should not appear even though it's upgradable.
    let filter = vec!["zlib".to_string()];
    let candidates = find_upgradable(&installed, &set, &filter);
    // zlib is not in this registry with a different hash, so nothing upgradable.
    assert!(candidates.is_empty());

    // Filter to "curl" -- should find the upgrade.
    let filter = vec!["curl".to_string()];
    let candidates = find_upgradable(&installed, &set, &filter);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].name, "curl");
}

#[test]
fn find_upgradable_skips_auto_installed_dependencies() {
    let tmp = TempDir::new().unwrap();
    let core = make_registry(&tmp, "aos-core", 500, &[("curl", CURL_TOML_NEWER)]);
    let set = RegistrySet::new(vec![core]);

    let installed = vec![sample_installed_with_flags(
        "curl",
        "8.5.0",
        "h7j3k8l2m9n4",
        "aos-core",
        false,
        false,
    )];

    let candidates = find_upgradable(&installed, &set, &[]);

    assert!(candidates.is_empty());
}

// 4. find_upgradable skips packages without apm metadata.
#[test]
fn find_upgradable_skips_non_apm() {
    let tmp = TempDir::new().unwrap();
    let core = make_registry(&tmp, "aos-core", 500, &[("curl", CURL_TOML_NEWER)]);
    let set = RegistrySet::new(vec![core]);

    let installed = vec![InstalledPackageRecord {
        store_path: "/var/lib/store/h7j3k8l2m9n4-curl-8.5.0".into(),
        pushed_at: 1707800000,
        pushed_by: "cache".into(),
        expires_at: None,
        is_root: true,
        last_accessed: 1707800000,
        access_count: 0,
        apm: None, // No apm metadata.
    }];

    let candidates = find_upgradable(&installed, &set, &[]);
    assert!(candidates.is_empty());
}

#[test]
fn obsolete_installed_hashes_skips_only_unneeded_apm_roots() {
    let mut old_tool =
        sample_installed_with_flags("tool", "1.0.0", "oldtoolhash", "aos-core", true, false);
    old_tool.apm.as_mut().unwrap().source_drv =
        "/var/lib/store/oldsourcehash-tool-src.drv".to_string();

    let installed = vec![
        old_tool,
        sample_installed_with_flags(
            "runtime",
            "1.0.0",
            "oldruntimehash",
            "aos-core",
            false,
            false,
        ),
        sample_installed_with_flags("kept", "1.0.0", "keptroot", "aos-core", true, false),
        InstalledPackageRecord {
            store_path: "/var/lib/store/nonapmroot-foreign-1.0.0".into(),
            pushed_at: 1707800000,
            pushed_by: "cache".into(),
            expires_at: None,
            is_root: true,
            last_accessed: 1707800000,
            access_count: 0,
            apm: None,
        },
    ];
    let needed = HashSet::from(["keptroot".to_string(), "newruntimehash".to_string()]);

    let obsolete = obsolete_installed_hashes(&installed, &needed);

    assert!(obsolete.contains("oldtoolhash"));
    assert!(obsolete.contains("oldsourcehash"));
    assert!(obsolete.contains("oldruntimehash"));
    assert!(!obsolete.contains("keptroot"));
    assert!(!obsolete.contains("nonapmroot"));
}

// 5. filter_held_and_excluded separates held packages.
#[test]
fn filter_separates_held() {
    let installed = vec![
        sample_installed("curl", "8.5.0", "hash1", "aos-core", true), // held
        sample_installed("zlib", "1.3.0", "hash2", "aos-core", false),
    ];

    let candidates = vec![
        sample_candidate(
            "curl",
            "8.5.0",
            "8.6.0",
            "hash1",
            "/var/lib/store/newhash-curl-8.6.0",
        ),
        sample_candidate(
            "zlib",
            "1.3.0",
            "1.3.1",
            "hash2",
            "/var/lib/store/newhash-zlib-1.3.1",
        ),
    ];

    let (to_upgrade, held_back) = filter_held_and_excluded(candidates, &installed, &[]);
    assert_eq!(to_upgrade.len(), 1);
    assert_eq!(to_upgrade[0].name, "zlib");
    assert_eq!(held_back.len(), 1);
    assert_eq!(held_back[0].name, "curl");
}

// 6. filter_held_and_excluded separates excluded packages.
#[test]
fn filter_separates_excluded() {
    let installed = vec![
        sample_installed("curl", "8.5.0", "hash1", "aos-core", false),
        sample_installed("zlib", "1.3.0", "hash2", "aos-core", false),
    ];

    let candidates = vec![
        sample_candidate(
            "curl",
            "8.5.0",
            "8.6.0",
            "hash1",
            "/var/lib/store/newhash-curl-8.6.0",
        ),
        sample_candidate(
            "zlib",
            "1.3.0",
            "1.3.1",
            "hash2",
            "/var/lib/store/newhash-zlib-1.3.1",
        ),
    ];

    let exclude = vec!["curl".to_string()];
    let (to_upgrade, held_back) = filter_held_and_excluded(candidates, &installed, &exclude);
    assert_eq!(to_upgrade.len(), 1);
    assert_eq!(to_upgrade[0].name, "zlib");
    assert_eq!(held_back.len(), 1);
    assert_eq!(held_back[0].name, "curl");
}

// 7. filter_held_and_excluded passes through non-held, non-excluded.
#[test]
fn filter_passes_through_normal() {
    let installed = vec![
        sample_installed("curl", "8.5.0", "hash1", "aos-core", false),
        sample_installed("zlib", "1.3.0", "hash2", "aos-core", false),
    ];

    let candidates = vec![
        sample_candidate(
            "curl",
            "8.5.0",
            "8.6.0",
            "hash1",
            "/var/lib/store/newhash-curl-8.6.0",
        ),
        sample_candidate(
            "zlib",
            "1.3.0",
            "1.3.1",
            "hash2",
            "/var/lib/store/newhash-zlib-1.3.1",
        ),
    ];

    let (to_upgrade, held_back) = filter_held_and_excluded(candidates, &installed, &[]);
    assert_eq!(to_upgrade.len(), 2);
    assert!(held_back.is_empty());
}

// 8. Empty candidates returns empty results.
#[test]
fn empty_candidates_returns_empty() {
    let installed = vec![sample_installed(
        "curl", "8.5.0", "hash1", "aos-core", false,
    )];

    let (to_upgrade, held_back) = filter_held_and_excluded(Vec::new(), &installed, &[]);
    assert!(to_upgrade.is_empty());
    assert!(held_back.is_empty());
}
