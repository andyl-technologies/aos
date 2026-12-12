//! Unit tests for layered APM configuration loading and deep merging.

use std::fs;
use std::path::{Path, PathBuf};

use tempfile::TempDir;

use super::loader::{deep_merge, load_registries, load_settings};
use super::*;

fn write_file(dir: &Path, name: &str, content: &str) {
    let path = dir.join(name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

/// Ordered layer list from `TempDir`s, lowest precedence first.
fn layers(dirs: &[&TempDir]) -> Vec<PathBuf> {
    dirs.iter().map(|d| d.path().to_path_buf()).collect()
}

/// Find the loaded registry named `name`, panicking when absent.
fn find<'a>(
    regs: &'a [(RegistryConfig, Option<RegistryState>)],
    name: &str,
) -> &'a (RegistryConfig, Option<RegistryState>) {
    regs.iter()
        .find(|(cfg, _)| cfg.name == name)
        .expect("expected registry present")
}

#[test]
fn load_settings_from_single_layer() {
    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "apm.conf",
        r#"
[settings]
assume_yes = true
parallel_downloads = 16
"#,
    );
    let settings = load_settings(&layers(&[&tmp])).unwrap();
    assert!(settings.assume_yes);
    assert_eq!(settings.parallel_downloads, 16);
}

#[test]
fn load_settings_deep_merges_layers_per_field() {
    let seed = TempDir::new().unwrap();
    let writable = TempDir::new().unwrap();
    // Seed sets two fields; the higher layer overrides one and leaves the
    // other to inherit.
    write_file(
        seed.path(),
        "apm.conf",
        r#"
[settings]
assume_yes = true
parallel_downloads = 2
"#,
    );
    write_file(
        writable.path(),
        "apm.conf",
        r#"
[settings]
parallel_downloads = 8
"#,
    );
    // layers = [seed, writable], writable wins per field.
    let settings = load_settings(&layers(&[&seed, &writable])).unwrap();
    assert_eq!(settings.parallel_downloads, 8); // overridden
    assert!(settings.assume_yes); // inherited from the seed
}

#[test]
fn load_settings_defaults_when_missing() {
    let tmp = TempDir::new().unwrap();
    let settings = load_settings(&layers(&[&tmp])).unwrap();
    assert!(!settings.assume_yes);
    assert_eq!(settings.parallel_downloads, 4);
}

#[test]
fn load_settings_rejects_zero_parallel_downloads() {
    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "apm.conf",
        r#"
[settings]
parallel_downloads = 0
"#,
    );

    let err = load_settings(&layers(&[&tmp])).unwrap_err();
    assert!(
        err.to_string()
            .contains("parallel_downloads must be at least 1")
    );
}

#[test]
fn load_registries_from_dir() {
    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "registries.d/aos-core.toml",
        r#"
[registry]
name = "aos-core"
url = "https://registry.aos.dev/core"
priority = 500
"#,
    );
    write_file(
        tmp.path(),
        "registries.d/aos-extra.toml",
        r#"
[registry]
name = "aos-extra"
url = "https://registry.aos.dev/extra"
priority = 400
"#,
    );

    let registries = load_registries(&layers(&[&tmp])).unwrap();
    assert_eq!(registries.len(), 2);
    // Sorted by priority descending
    assert_eq!(registries[0].0.name, "aos-core");
    assert_eq!(registries[1].0.name, "aos-extra");
}

#[test]
fn load_registries_keys_by_file_stem_not_name_field() {
    let tmp = TempDir::new().unwrap();
    // No `name` field: identity comes from the file stem.
    write_file(
        tmp.path(),
        "registries.d/aos-core.toml",
        r#"
[registry]
url = "https://registry.aos.dev/core"
"#,
    );
    let registries = load_registries(&layers(&[&tmp])).unwrap();
    assert_eq!(registries.len(), 1);
    assert_eq!(registries[0].0.name, "aos-core");
}

#[test]
fn load_registries_rejects_name_stem_mismatch() {
    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "registries.d/aos-core.toml",
        r#"
[registry]
name = "other"
url = "https://registry.aos.dev/core"
"#,
    );
    let err = load_registries(&layers(&[&tmp])).unwrap_err();
    assert!(err.to_string().contains("must match the file stem"));
}

#[test]
fn load_registries_rejects_invalid_stem() {
    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "registries.d/bad name.toml",
        r#"
[registry]
url = "https://registry.aos.dev/core"
"#,
    );
    let err = load_registries(&layers(&[&tmp])).unwrap_err();
    assert!(err.to_string().contains("validating registry name"));
}

#[test]
fn writable_layer_overrides_seed_per_field() {
    let seed = TempDir::new().unwrap();
    let writable = TempDir::new().unwrap();

    write_file(
        seed.path(),
        "registries.d/aos-core.toml",
        r#"
[registry]
name = "aos-core"
url = "https://registry.aos.dev/core"
priority = 500
"#,
    );
    // Higher layer overrides only priority; url is inherited from the seed.
    write_file(
        writable.path(),
        "registries.d/aos-core.toml",
        r#"
[registry]
priority = 600
"#,
    );

    let registries = load_registries(&layers(&[&seed, &writable])).unwrap();
    assert_eq!(registries.len(), 1);
    let (cfg, _) = find(&registries, "aos-core");
    assert_eq!(cfg.url, "https://registry.aos.dev/core"); // inherited seed url
    assert_eq!(cfg.priority, 600); // overridden by writable layer
}

#[test]
fn state_overlay_merges_onto_seed_definition() {
    let seed = TempDir::new().unwrap();
    let writable = TempDir::new().unwrap();

    write_file(
        seed.path(),
        "registries.d/aos-core.toml",
        r#"
[registry]
name = "aos-core"
url = "https://registry.aos.dev/core"

[registry.signing]
required = true
public_key = "aos-core:Ed25519:abc123"
"#,
    );
    // A minimal /var delta: just sync state, no identity boilerplate.
    write_file(
        writable.path(),
        "registries.d/aos-core.toml",
        r#"
[registry.state]
last_commit = "deadbeef"
floor = "1.2.0"
bucket = 10
"#,
    );

    let registries = load_registries(&layers(&[&seed, &writable])).unwrap();
    let (cfg, state) = find(&registries, "aos-core");
    // Seed-defined fields survive.
    assert_eq!(cfg.url, "https://registry.aos.dev/core");
    assert!(cfg.signing.is_some());
    // Overlay state is picked up.
    let state = state.as_ref().expect("state present");
    assert_eq!(state.last_commit.as_deref(), Some("deadbeef"));
    assert_eq!(state.floor.as_deref(), Some("1.2.0"));
    assert_eq!(state.bucket, Some(10));
}

#[test]
fn seed_url_bump_takes_effect_over_existing_overlay() {
    // The central property: a later image bump that changes the seeded url
    // still takes effect, because the /var overlay only carries the fields
    // the runtime touched (here, state) — never a shadowing url copy.
    let seed = TempDir::new().unwrap();
    let writable = TempDir::new().unwrap();
    write_file(
        seed.path(),
        "registries.d/aos-core.toml",
        r#"
[registry]
name = "aos-core"
url = "https://cdn-v2.aos.dev/core"
"#,
    );
    write_file(
        writable.path(),
        "registries.d/aos-core.toml",
        r#"
[registry.state]
last_commit = "deadbeef"
"#,
    );
    let registries = load_registries(&layers(&[&seed, &writable])).unwrap();
    let (cfg, _) = find(&registries, "aos-core");
    assert_eq!(cfg.url, "https://cdn-v2.aos.dev/core");
}

#[test]
fn enabled_overlay_flips_seeded_registry() {
    let seed = TempDir::new().unwrap();
    let writable = TempDir::new().unwrap();
    write_file(
        seed.path(),
        "registries.d/aos-core.toml",
        r#"
[registry]
name = "aos-core"
url = "https://registry.aos.dev/core"
enabled = true
"#,
    );
    write_file(
        writable.path(),
        "registries.d/aos-core.toml",
        r#"
[registry]
enabled = false
"#,
    );
    let registries = load_registries(&layers(&[&seed, &writable])).unwrap();
    let (cfg, _) = find(&registries, "aos-core");
    assert!(!cfg.enabled);
}

#[test]
fn caches_concatenate_then_dedupe_by_url() {
    let seed = TempDir::new().unwrap();
    let writable = TempDir::new().unwrap();
    write_file(
        seed.path(),
        "registries.d/aos-core.toml",
        r#"
[registry]
name = "aos-core"
url = "https://registry.aos.dev/core"

[[registry.caches]]
url = "https://cache-a.aos.dev"
priority = 100
"#,
    );
    write_file(
        writable.path(),
        "registries.d/aos-core.toml",
        r#"
[[registry.caches]]
url = "https://cache-b.aos.dev"
priority = 200

[[registry.caches]]
url = "https://cache-a.aos.dev"
priority = 300
"#,
    );
    let registries = load_registries(&layers(&[&seed, &writable])).unwrap();
    let (cfg, _) = find(&registries, "aos-core");
    // cache-a is deduped to a single entry keeping the highest priority.
    assert_eq!(cfg.caches.len(), 2);
    let cache_a = cfg
        .caches
        .iter()
        .find(|c| c.url == "https://cache-a.aos.dev")
        .unwrap();
    assert_eq!(cache_a.priority, 300);
}

#[test]
fn blank_seed_file_is_ignored() {
    let seed = TempDir::new().unwrap();
    // An emptied seed (the operator blanked it through host.nix) contributes
    // nothing and is never an error.
    write_file(seed.path(), "registries.d/aos-core.toml", "\n");
    let registries = load_registries(&layers(&[&seed])).unwrap();
    assert!(registries.is_empty());
}

#[test]
fn orphaned_overlay_without_url_is_dropped() {
    // A /var overlay whose seed has been blanked merges to a url-less
    // result and is dropped rather than resurrecting stale state.
    let writable = TempDir::new().unwrap();
    write_file(
        writable.path(),
        "registries.d/aos-core.toml",
        r#"
[registry.state]
last_commit = "deadbeef"
floor = "9.9.9"
"#,
    );
    let registries = load_registries(&layers(&[&writable])).unwrap();
    assert!(registries.is_empty());
}

#[test]
fn malformed_layer_file_is_skipped() {
    let seed = TempDir::new().unwrap();
    write_file(
        seed.path(),
        "registries.d/aos-core.toml",
        r#"
[registry]
name = "aos-core"
url = "https://registry.aos.dev/core"
"#,
    );
    // A second registry file is malformed; it must not fail the whole load.
    write_file(
        seed.path(),
        "registries.d/broken.toml",
        "this is = = not toml",
    );
    let registries = load_registries(&layers(&[&seed])).unwrap();
    assert_eq!(registries.len(), 1);
    assert_eq!(registries[0].0.name, "aos-core");
}

#[test]
fn registry_with_channel_loads() {
    let tmp = TempDir::new().unwrap();
    write_file(
        tmp.path(),
        "registries.d/aos-core.toml",
        r#"
[registry]
name = "aos-core"
url = "https://registry.aos.dev/core"
channel = "stable"
max_staleness_seconds = 604800
"#,
    );
    let registries = load_registries(&layers(&[&tmp])).unwrap();
    let (config, state) = find(&registries, "aos-core");
    assert_eq!(config.channel.as_deref(), Some("stable"));
    assert_eq!(config.max_staleness_seconds, Some(604800));
    assert!(state.is_none());
}

#[test]
fn deep_merge_combines_tables_arrays_and_scalars() {
    let mut base: toml::Value = toml::from_str(
        r#"
scalar = 1
[table]
keep = "base"
override = "base"
[[array]]
v = 1
"#,
    )
    .unwrap();
    let overlay: toml::Value = toml::from_str(
        r#"
scalar = 2
[table]
override = "overlay"
added = "overlay"
[[array]]
v = 2
"#,
    )
    .unwrap();
    deep_merge(&mut base, overlay);
    assert_eq!(base["scalar"].as_integer(), Some(2)); // scalar overridden
    assert_eq!(base["table"]["keep"].as_str(), Some("base")); // inherited
    assert_eq!(base["table"]["override"].as_str(), Some("overlay"));
    assert_eq!(base["table"]["added"].as_str(), Some("overlay"));
    // arrays concatenate, base entries first
    let array = base["array"].as_array().unwrap();
    assert_eq!(array.len(), 2);
    assert_eq!(array[0]["v"].as_integer(), Some(1));
    assert_eq!(array[1]["v"].as_integer(), Some(2));
}

#[test]
fn enabled_registries_filter() {
    let config = ApmConfig {
        settings: ApmSettings::default(),
        registries: vec![
            (
                RegistryConfig {
                    name: "enabled".into(),
                    url: "https://a.dev".into(),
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
            ),
            (
                RegistryConfig {
                    name: "disabled".into(),
                    url: "https://b.dev".into(),
                    priority: 400,
                    enabled: false,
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
            ),
        ],
        scope: ProfileScope::User,
    };
    let enabled = config.enabled_registries();
    assert_eq!(enabled.len(), 1);
    assert_eq!(enabled[0].name, "enabled");
}
