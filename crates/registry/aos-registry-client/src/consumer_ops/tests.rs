//! Unit tests for consumer registry lifecycle and trust-store helpers.

use std::fs;

use aos_registry_format::consumer::{RegistryConfig, RegistryFile, RegistryState};
use tempfile::TempDir;

use crate::config::ApmConfig;
use crate::types::{ApmSettings, ProfileScope};

use super::registry::{
    RegistryAddConfigToml, registry_add_config_toml, registry_config_path_for_removal,
};
use super::*;

fn make_config(registries: Vec<(RegistryConfig, Option<RegistryState>)>) -> ApmConfig {
    ApmConfig {
        settings: ApmSettings::default(),
        registries,
        scope: ProfileScope::User,
    }
}

fn reg_config(name: &str, priority: u32) -> RegistryConfig {
    RegistryConfig {
        name: name.into(),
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
    }
}

#[test]
fn derive_registry_name_handles_urls() {
    assert_eq!(
        derive_registry_name("https://registry.aos.dev/core"),
        "core"
    );
    assert_eq!(
        derive_registry_name("git+https://github.com/andyl/registry.git"),
        "registry"
    );
    assert_eq!(
        derive_registry_name("https://registry.aos.dev/extra/"),
        "extra"
    );
}

#[test]
fn registry_add_config_toml_escapes_url_and_tracking_fields() {
    let content = registry_add_config_toml(RegistryAddConfigToml {
        name: "quoted-url",
        url: "file:///tmp/registry with \"quotes\"\nand newline",
        priority: 750,
        commit: None,
        branch: Some("feature/quoted-url"),
        channel: None,
        tag: None,
        version: None,
        trusted_key: None,
        no_verify: true,
    })
    .unwrap();

    let parsed: RegistryFile = toml::from_str(&content).unwrap();
    assert_eq!(parsed.registry.name.as_deref(), Some("quoted-url"));
    assert_eq!(
        parsed.registry.url.as_deref(),
        Some("file:///tmp/registry with \"quotes\"\nand newline")
    );
    assert_eq!(parsed.registry.priority, 750);
    assert!(parsed.registry.enabled);
    assert_eq!(
        parsed.registry.branch.as_deref(),
        Some("feature/quoted-url")
    );
    assert!(!parsed.registry.signing.unwrap().required);
}

#[test]
fn registry_add_rejects_duplicate() {
    let config = make_config(vec![(reg_config("core", 500), None)]);
    let req = RegistryAddRequest {
        url: "https://registry.aos.dev/core",
        name_override: None,
        priority: 500,
        commit: None,
        branch: None,
        channel: None,
        tag: None,
        version: None,
        trust_keys: &[],
        no_verify: false,
        clone: false,
    };
    let err = registry_add_persist(&config, &req).unwrap_err().to_string();
    assert!(err.contains("already exists"), "got: {err}");
}

#[test]
fn registry_remove_not_found() {
    let config = make_config(vec![]);
    let err = registry_remove(&config, "nonexistent", false, false)
        .unwrap_err()
        .to_string();
    assert!(err.contains("not found"), "got: {err}");
}

#[test]
fn registry_config_path_for_removal_targets_writable_layer() {
    let config = make_config(vec![]);
    let path = registry_config_path_for_removal(&config, "operator-added-xyz").unwrap();
    assert!(path.starts_with(config.scope.writable_config_dir()));
    assert!(path.ends_with("registries.d/operator-added-xyz.toml"));
}

#[test]
fn count_packages_counts_sharded_toml_files() {
    let tmp = TempDir::new().unwrap();
    assert_eq!(count_packages_in_dir(tmp.path()), 0);

    let c_dir = tmp.path().join("c");
    fs::create_dir_all(&c_dir).unwrap();
    fs::write(c_dir.join("curl.toml"), "test").unwrap();

    let z_dir = tmp.path().join("z");
    fs::create_dir_all(&z_dir).unwrap();
    fs::write(z_dir.join("zlib.toml"), "test").unwrap();
    fs::write(z_dir.join("zstd.toml"), "test").unwrap();

    assert_eq!(count_packages_in_dir(tmp.path()), 3);
}
