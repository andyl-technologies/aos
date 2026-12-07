//! Unit tests for package search, show, list, and orphan queries.

use super::*;
use super::list::*;
use std::fs;
use tempfile::TempDir;

use aos_deployment_format::inventory::{InstalledPackageRecord, PackageInventoryDetails};
use aos_registry_client::registry::Registry;
use aos_registry_client::registry::parse::{CURL_TOML, ZLIB_TOML};
use aos_registry_format::consumer::RegistryConfig;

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

fn sample_installed_meta(
    name: &str,
    version: &str,
    registry: &str,
    store_path: &str,
    held: bool,
) -> InstalledPackageRecord {
    sample_installed_meta_with_explicit(name, version, registry, store_path, true, held)
}

fn sample_installed_meta_with_explicit(
    name: &str,
    version: &str,
    registry: &str,
    store_path: &str,
    explicit: bool,
    held: bool,
) -> InstalledPackageRecord {
    InstalledPackageRecord {
        store_path: store_path.into(),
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

// 1. search_finds_by_name
#[test]
fn search_finds_by_name() {
    let tmp = TempDir::new().unwrap();
    let reg = make_registry(
        &tmp,
        "aos-core",
        500,
        &[("curl", CURL_TOML), ("zlib", ZLIB_TOML)],
    );

    let results = reg.search("curl", false);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].name, "curl");
}

// 2. search_finds_by_description
#[test]
fn search_finds_by_description() {
    let tmp = TempDir::new().unwrap();
    let reg = make_registry(
        &tmp,
        "aos-core",
        500,
        &[("curl", CURL_TOML), ("zlib", ZLIB_TOML)],
    );

    // "compression" is in zlib's description
    let results = reg.search("compression", false);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].name, "zlib");
}

// 3. search_names_only_skips_description
#[test]
fn search_names_only_skips_description() {
    let tmp = TempDir::new().unwrap();
    let reg = make_registry(
        &tmp,
        "aos-core",
        500,
        &[("curl", CURL_TOML), ("zlib", ZLIB_TOML)],
    );

    // "compression" only appears in zlib's description, not name
    let results = reg.search("compression", true);
    assert!(results.is_empty());
}

// 4. resolve_dependency_names_resolves_known
#[test]
fn resolve_dependency_names_resolves_known() {
    let tmp = TempDir::new().unwrap();
    let reg = make_registry(
        &tmp,
        "aos-core",
        500,
        &[("curl", CURL_TOML), ("zlib", ZLIB_TOML)],
    );

    let curl_meta = reg.get("curl").unwrap();
    let dep_names = resolve_dependency_names(curl_meta, &reg);

    // r4q1m2kp8v3x is zlib's hash, so it should resolve to "zlib"
    assert!(dep_names.contains(&"zlib".to_string()));
}

// 5. resolve_dependency_names_unknown_stays_hash
#[test]
fn resolve_dependency_names_unknown_stays_hash() {
    let tmp = TempDir::new().unwrap();
    // Only load curl, not zlib -- so zlib's hash and others won't resolve.
    let reg = make_registry(&tmp, "aos-core", 500, &[("curl", CURL_TOML)]);

    let curl_meta = reg.get("curl").unwrap();
    let dep_names = resolve_dependency_names(curl_meta, &reg);

    // curl has references: ["xr5is7by89v3q", "r4q1m2kp8v3x", "q8mn2pv73w0x", "kl9m3n0o5p6q"]
    // None of these resolve to a named package (zlib not loaded), but
    // some may resolve via hash_index to "curl" itself. The ones that
    // don't resolve at all should stay as raw hashes.
    // At minimum, we should have 4 entries (one per reference).
    assert_eq!(dep_names.len(), 4);

    // xr5is7by89v3q is not zlib, so in a curl-only registry it maps
    // via hash_index fallback to "curl" (the indexer inserts reference
    // hashes pointing back to the referencing package). Check that at
    // least some entries are either "curl" or raw hashes.
    for name in &dep_names {
        assert!(
            name == "curl" || name.chars().all(|c| c.is_alphanumeric()),
            "unexpected dep name: {name}"
        );
    }
}

// 6. format_size_units
#[test]
fn format_size_units() {
    assert_eq!(format_size(0), "0 B");
    assert_eq!(format_size(512), "512 B");
    assert_eq!(format_size(1023), "1023 B");
    assert_eq!(format_size(1024), "1.0 KiB");
    assert_eq!(format_size(1536), "1.5 KiB");
    assert_eq!(format_size(1048576), "1.0 MiB");
    assert_eq!(format_size(14_893_056), "14.2 MiB");
    assert_eq!(format_size(1_073_741_824), "1.0 GiB");
    assert_eq!(format_size(2_684_354_560), "2.5 GiB");
}

// 7. list_installed_filters_correctly
#[test]
fn list_installed_filters_correctly() {
    let tmp = TempDir::new().unwrap();
    let reg = make_registry(
        &tmp,
        "aos-core",
        500,
        &[("curl", CURL_TOML), ("zlib", ZLIB_TOML)],
    );
    let registries = RegistrySet::new(vec![reg]);

    // Simulate installed: only curl is installed.
    let curl_installed = sample_installed_meta(
        "curl",
        "8.5.0",
        "aos-core",
        "/var/lib/store/h7j3k8l2m9n4-curl-8.5.0",
        false,
    );

    let installed = vec![curl_installed];
    let installed_by_source_map = installed_by_source(&installed);

    // Filter: only installed packages.
    let mut entries = Vec::new();
    for reg in registries.registries() {
        let mut names: Vec<&str> = reg.names();
        names.sort();
        for name in names {
            let meta = reg.get(name).unwrap();
            let installed = installed_by_source_map
                .get(&(name.to_string(), reg.config.name.clone()))
                .copied();
            let is_installed = installed.is_some();

            // installed_only filter
            if !is_installed {
                continue;
            }

            entries.push((name.to_string(), meta.version.clone()));
        }
    }

    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, "curl");
}

// 8. list_upgradable_detects_changes
#[test]
fn list_upgradable_detects_changes() {
    let tmp = TempDir::new().unwrap();
    let reg = make_registry(
        &tmp,
        "aos-core",
        500,
        &[("curl", CURL_TOML), ("zlib", ZLIB_TOML)],
    );
    let registries = RegistrySet::new(vec![reg]);

    // curl installed with a different hash (simulating older version)
    let curl_installed = sample_installed_meta(
        "curl",
        "8.4.0",
        "aos-core",
        "/var/lib/store/oldhash12345-curl-8.4.0",
        false,
    );
    // zlib installed with a different hash, but as an auto-installed
    // dependency it should not be advertised as an independent upgrade.
    let zlib_installed = sample_installed_meta_with_explicit(
        "zlib",
        "1.3.0",
        "aos-core",
        "/var/lib/store/oldzlibhash1-zlib-1.3.0",
        false,
        false,
    );

    let installed = vec![curl_installed, zlib_installed];
    let installed_by_source_map = installed_by_source(&installed);

    let mut upgradable = Vec::new();
    for reg in registries.registries() {
        for name in reg.names() {
            let meta = reg.get(name).unwrap();
            if let Some(inst) = installed_by_source_map
                .get(&(name.to_string(), reg.config.name.clone()))
                .copied()
            {
                if is_upgradable_installed_root(inst, meta) {
                    upgradable.push(name.to_string());
                }
            }
        }
    }

    assert_eq!(upgradable.len(), 1);
    assert_eq!(upgradable[0], "curl");
}

#[test]
fn running_sysroot_is_an_installed_upgrade_source() {
    let tmp = TempDir::new().unwrap();
    let registry = make_registry(&tmp, "production", 900, &[("curl", CURL_TOML)]);
    let mut candidate = registry.get("curl").unwrap().clone();
    candidate.name = "aos".to_string();
    candidate.sysroot = true;
    candidate.version = "test-2".to_string();
    let running = ("aos".to_string(), "0.1.0".to_string());

    let installed_version = matching_running_sysroot_version(Some(&running), "aos", &candidate);

    assert_eq!(installed_version.map(String::as_str), Some("0.1.0"));
    assert_ne!(installed_version, Some(&candidate.version));
}

#[test]
fn installed_by_source_keeps_same_name_registries_distinct() {
    let low = sample_installed_meta(
        "priority-tool",
        "9.0.0",
        "low-priority",
        "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-priority-tool-9.0.0",
        false,
    );
    let installed = vec![low];
    let by_source = installed_by_source(&installed);

    assert!(
        by_source
            .get(&("priority-tool".to_string(), "high-priority".to_string()))
            .is_none()
    );
    assert_eq!(
        by_source
            .get(&("priority-tool".to_string(), "low-priority".to_string()))
            .and_then(|m| m.apm.as_ref())
            .map(|apm| apm.version.as_str()),
        Some("9.0.0")
    );
}

// 9. search_with_registry_filter
#[test]
fn search_with_registry_filter() {
    let tmp = TempDir::new().unwrap();
    let core = make_registry(
        &tmp,
        "aos-core",
        500,
        &[("curl", CURL_TOML), ("zlib", ZLIB_TOML)],
    );
    let extra = make_registry(&tmp, "aos-extra", 400, &[("curl", CURL_TOML)]);

    let registries = RegistrySet::new(vec![core, extra]);

    // Search only in aos-extra: should find curl but not zlib.
    let mut results = Vec::new();
    for reg in registries.registries() {
        if reg.config.name != "aos-extra" {
            continue;
        }
        let matches = reg.search("", false);
        for m in matches {
            results.push(m.name.clone());
        }
    }

    assert_eq!(results.len(), 1);
    assert_eq!(results[0], "curl");
}

// 10. show_formats_package_info
#[test]
fn show_formats_package_info() {
    let tmp = TempDir::new().unwrap();
    let reg = make_registry(
        &tmp,
        "aos-core",
        500,
        &[("curl", CURL_TOML), ("zlib", ZLIB_TOML)],
    );

    let meta = reg.get("curl").unwrap();

    // Verify key fields are present and correct.
    assert_eq!(meta.name, "curl");
    assert_eq!(meta.version, "8.5.0");
    assert_eq!(
        meta.description,
        "Command-line tool and library for URL transfers"
    );
    assert_eq!(meta.homepage.as_deref(), Some("https://curl.se"));
    assert_eq!(meta.license, "MIT");
    assert_eq!(meta.platform, "x86_64-linux");
    assert_eq!(meta.maintainer, "aos-team");
    assert!(!meta.store_path.is_empty());
    assert!(!meta.source_drv.is_empty());
    assert!(meta.nar_size > 0);

    // Verify format_size for this package.
    let size_str = format_size(meta.nar_size);
    assert_eq!(size_str, "3.0 MiB");

    // Verify dependency resolution.
    let dep_names = resolve_dependency_names(meta, &reg);
    assert!(dep_names.contains(&"zlib".to_string()));
}

/// Minimal enabled registry config carrying only the name (the field
/// [`unsynced_registry_names_in`] inspects).
fn bare_reg_config(name: &str) -> RegistryConfig {
    RegistryConfig {
        name: name.to_string(),
        url: format!("https://registry.example.com/{name}"),
        priority: 50,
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
    }
}

#[test]
fn unsynced_names_flags_registry_without_packages_dir() {
    let tmp = TempDir::new().unwrap();
    // "synced" has a packages/ dir; "fresh" does not.
    fs::create_dir_all(tmp.path().join("synced").join("packages")).unwrap();

    let synced = bare_reg_config("synced");
    let fresh = bare_reg_config("fresh");
    let enabled = [&synced, &fresh];

    let unsynced = unsynced_registry_names_in(tmp.path(), &enabled);
    assert_eq!(unsynced, vec!["fresh".to_string()]);
}

#[test]
fn unsynced_names_empty_when_all_synced() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("andyl").join("packages")).unwrap();

    let andyl = bare_reg_config("andyl");
    let enabled = [&andyl];

    assert!(unsynced_registry_names_in(tmp.path(), &enabled).is_empty());
}
