//! Unit tests for `apm source` and `apm verify` resolution and metadata lookups.

use aos_deployment_format::inventory::{InstalledPackageRecord, PackageInventoryDetails};
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::parse::CURL_TOML;
use aos_registry_client::types::{ApmSettings, ProfileScope};
use aos_registry_format::consumer::RegistryConfig;
use tempfile::TempDir;

use super::*;

/// Helper: build a minimal ApmConfig with a temp cache dir containing
/// a registry with specified packages.
fn make_config_with_registry(tmp: &TempDir, packages: &[(&str, &str)]) -> ApmConfig {
    // Set up the registry cache at tmp/remote/test-reg/packages/{letter}/{name}.toml
    let cache_dir = tmp.path().join("remote");
    let reg_dir = cache_dir.join("test-reg").join("packages");
    for (name, content) in packages {
        let first_letter = &name[..1];
        let dir = reg_dir.join(first_letter);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{name}.toml")), content).unwrap();
    }

    // Set up the config dir with a registry TOML
    let config_dir = tmp.path().join("config");
    let registries_dir = config_dir.join("registries.d");
    std::fs::create_dir_all(&registries_dir).unwrap();
    std::fs::write(
        registries_dir.join("test-reg.toml"),
        r#"[registry]
name = "test-reg"
url = "https://registry.example.com/test"
priority = 500
"#,
    )
    .unwrap();

    ApmConfig {
        settings: ApmSettings::default(),
        registries: vec![(
            RegistryConfig {
                name: "test-reg".into(),
                url: "https://registry.example.com/test".into(),
                priority: 500,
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
            },
            None,
        )],
        scope: ProfileScope::User,
    }
}

/// Helper: write installed metadata to a profile.
fn write_installed_meta(profile_dir: &std::path::Path, hash: &str, name: &str) {
    let meta_dir = profile_dir.join("meta");
    std::fs::create_dir_all(&meta_dir).unwrap();

    let meta = InstalledPackageRecord {
        store_path: format!("/var/lib/store/{hash}-{name}-1.0"),
        pushed_at: 1707800000,
        pushed_by: "apm".into(),
        expires_at: None,
        is_root: true,
        last_accessed: 1707800000,
        access_count: 0,
        apm: Some(PackageInventoryDetails {
            name: name.into(),
            version: "1.0".into(),
            explicit: true,
            registry: "test-reg".into(),
            installed_at: "2026-02-16T00:00:00Z".into(),
            held: false,
            source_drv: String::new(),
            source_nar_hash: String::new(),
            deployment: None,
            module_documentation: None,
            qualification: None,
            attestation: Default::default(),
        }),
    };

    let json = serde_json::to_string_pretty(&meta).unwrap();
    std::fs::write(meta_dir.join(format!("{hash}.json")), &json).unwrap();
}

// -- source: show drv path -----------------------------------------------

#[tokio::test]
async fn source_shows_drv_path() {
    let tmp = TempDir::new().unwrap();
    let config = make_config_with_registry(&tmp, &[("curl", CURL_TOML)]);

    // Override cache_path by adjusting config.scope — we'll test via
    // RegistrySet::load directly since config.cache_path() is derived from scope.
    // Instead, test the registry resolution part.
    let enabled = config.enabled_registries();
    let cache_dir = tmp.path().join("remote");
    let reg_set = RegistrySet::load(&cache_dir, &enabled, "x86_64-linux").unwrap();

    let (reg, meta) = reg_set.resolve("curl").unwrap();
    assert_eq!(
        meta.source_drv,
        "/var/lib/store/i8k4l9m3n0o5-curl-8.5.0.drv"
    );
    assert_eq!(meta.source_nar_hash, "sha256:112233");
    assert_eq!(reg.config.name, "test-reg");
}

// -- source: missing source_drv ------------------------------------------

#[tokio::test]
async fn source_no_source_drv_errors() {
    // Create a package TOML where source_drv is empty.
    let toml_with_empty_source = r#"
[package]
name = "nosrc"
description = "A package with no source"
license = "MIT"
maintainer = "test"

[[versions]]
version = "1.0"

[versions.platforms.x86_64-linux]
store_path = "/var/lib/store/abc123-nosrc-1.0"
nar_hash = "sha256:aabb"
nar_size = 1024
closure_size = 1024
source_drv = ""
source_nar_hash = ""
references = []
"#;

    let tmp = TempDir::new().unwrap();
    let config = make_config_with_registry(&tmp, &[("nosrc", toml_with_empty_source)]);

    let cache_dir = tmp.path().join("remote");
    let enabled = config.enabled_registries();
    let reg_set = RegistrySet::load(&cache_dir, &enabled, "x86_64-linux").unwrap();

    let (_, meta) = reg_set.resolve("nosrc").unwrap();
    assert!(meta.source_drv.is_empty());
}

// -- source: package not found -------------------------------------------

#[tokio::test]
async fn source_package_not_found() {
    let tmp = TempDir::new().unwrap();
    let config = make_config_with_registry(&tmp, &[("curl", CURL_TOML)]);

    let enabled = config.enabled_registries();
    let cache_dir = tmp.path().join("remote");
    let reg_set = RegistrySet::load(&cache_dir, &enabled, "x86_64-linux").unwrap();

    assert!(reg_set.resolve("nonexistent").is_none());
}

// -- verify: hash comparison logic (unit test) ---------------------------

#[test]
fn verify_hash_comparison_match() {
    let data: &[u8] = b"test NAR content";
    let hash = aos_nar::verify::sha256_stream(data).unwrap();
    // Verify the same data produces the same hash.
    let hash2 = aos_nar::verify::sha256_stream(b"test NAR content".as_slice()).unwrap();
    assert_eq!(hash, hash2);
}

#[test]
fn verify_hash_comparison_mismatch() {
    let hash1 = aos_nar::verify::sha256_stream(b"content A".as_slice()).unwrap();
    let hash2 = aos_nar::verify::sha256_stream(b"content B".as_slice()).unwrap();
    assert_ne!(hash1, hash2);
}

#[test]
fn verify_resolves_installed_store_hash_not_latest_candidate() {
    let tmp = TempDir::new().unwrap();
    let verify_tool_toml = r#"
[package]
name = "verifytool"
description = "verify test"
license = "MIT"
maintainer = "test"

[[versions]]
version = "1.0.0"

[versions.platforms.x86_64-linux]
store_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-verifytool-1.0.0"
nar_hash = "sha256:v1"
nar_size = 1
closure_size = 1
source_drv = ""
source_nar_hash = ""
references = []

[[versions]]
version = "2.0.0"

[versions.platforms.x86_64-linux]
store_path = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-verifytool-2.0.0"
nar_hash = "sha256:v2"
nar_size = 2
closure_size = 2
source_drv = ""
source_nar_hash = ""
references = []
"#;
    let config = make_config_with_registry(&tmp, &[("verifytool", verify_tool_toml)]);
    let enabled = config.enabled_registries();
    let reg_set = RegistrySet::load(&tmp.path().join("remote"), &enabled, "x86_64-linux").unwrap();
    let (_, latest) = reg_set.resolve("verifytool").unwrap();
    assert_eq!(latest.version, "2.0.0");

    let installed = InstalledPackageRecord {
        store_path: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-verifytool-1.0.0".into(),
        pushed_at: 1707800000,
        pushed_by: "apm".into(),
        expires_at: None,
        is_root: true,
        last_accessed: 1707800000,
        access_count: 0,
        apm: Some(PackageInventoryDetails {
            name: "verifytool".into(),
            version: "1.0.0".into(),
            explicit: true,
            registry: "test-reg".into(),
            installed_at: "2026-02-16T00:00:00Z".into(),
            held: false,
            source_drv: String::new(),
            source_nar_hash: String::new(),
            deployment: None,
            module_documentation: None,
            qualification: None,
            attestation: Default::default(),
        }),
    };

    let selected = resolve_installed_package_meta(&reg_set, "verifytool", &installed).unwrap();
    assert_eq!(selected.version, "1.0.0");
    assert_eq!(selected.nar_hash, "sha256:v1");
}

#[test]
fn source_verify_uses_installed_source_metadata_without_registry_entry() {
    let reg_set = RegistrySet::new(Vec::new());
    let installed = InstalledPackageRecord {
        store_path: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-verifytool-1.0.0".into(),
        pushed_at: 1707800000,
        pushed_by: "apm".into(),
        expires_at: None,
        is_root: true,
        last_accessed: 1707800000,
        access_count: 0,
        apm: Some(PackageInventoryDetails {
            name: "verifytool".into(),
            version: "1.0.0".into(),
            explicit: true,
            registry: "test-reg".into(),
            installed_at: "2026-02-16T00:00:00Z".into(),
            held: false,
            source_drv: "/nix/store/srcsrcsrcsrcsrcsrcsrcsrcsrcsrcsrcsrc-src.drv".into(),
            source_nar_hash: "sha256:source".into(),
            deployment: None,
            module_documentation: None,
            qualification: None,
            attestation: Default::default(),
        }),
    };

    let selected = resolve_installed_source_metadata(&reg_set, "verifytool", &installed).unwrap();

    assert_eq!(selected.registry_name, "test-reg");
    assert_eq!(
        selected.source_drv,
        "/nix/store/srcsrcsrcsrcsrcsrcsrcsrcsrcsrcsrcsrc-src.drv"
    );
    assert_eq!(selected.source_nar_hash, "sha256:source");
}

#[test]
fn source_lookup_prefers_installed_package_name() {
    let installed = vec![InstalledPackageRecord {
        store_path: "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-sourceful-1.0.0".into(),
        pushed_at: 1707800000,
        pushed_by: "apm".into(),
        expires_at: None,
        is_root: true,
        last_accessed: 1707800000,
        access_count: 0,
        apm: Some(PackageInventoryDetails {
            name: "sourceful".into(),
            version: "1.0.0".into(),
            explicit: true,
            registry: "test-reg".into(),
            installed_at: "2026-02-16T00:00:00Z".into(),
            held: false,
            source_drv: "/nix/store/srcsrcsrcsrcsrcsrcsrcsrcsrcsrcsrcsrc-sourceful-src".into(),
            source_nar_hash: "sha256:source".into(),
            deployment: None,
            module_documentation: None,
            qualification: None,
            attestation: Default::default(),
        }),
    }];

    let selected = find_installed_package(&installed, "sourceful")
        .and_then(|meta| meta.apm.as_ref())
        .unwrap();
    assert_eq!(selected.registry, "test-reg");
    assert_eq!(selected.version, "1.0.0");
    assert!(find_installed_package(&installed, "other").is_none());
}

// -- verify: installed meta lookup (unit test) ---------------------------

#[test]
fn verify_finds_installed_package_meta() {
    let tmp = TempDir::new().unwrap();
    let profile = Profile::open_at(tmp.path().to_path_buf(), ProfileScope::User).unwrap();

    write_installed_meta(tmp.path(), "abc123", "curl");

    let all_meta = meta::list_meta(&profile).unwrap();
    let found = all_meta
        .iter()
        .find(|m| m.apm.as_ref().is_some_and(|a| a.name == "curl"));
    assert!(found.is_some());
    assert!(found.unwrap().store_path.contains("curl"));
}

#[test]
fn verify_missing_package_not_found() {
    let tmp = TempDir::new().unwrap();
    let profile = Profile::open_at(tmp.path().to_path_buf(), ProfileScope::User).unwrap();

    let all_meta = meta::list_meta(&profile).unwrap();
    let found = all_meta
        .iter()
        .find(|m| m.apm.as_ref().is_some_and(|a| a.name == "nonexistent"));
    assert!(found.is_none());
}
