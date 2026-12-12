//! Layered consumer registry configuration, sync, and enable/disable operations.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use aos_registry_format::consumer::{
    validate_branch_name, validate_channel_name, validate_commit_hash, validate_git_ref_name,
    validate_registry_name,
};
use aos_transfer::TransferObserver;

use crate::config::{self, ApmConfig};
use crate::registry::{git, state};
use crate::security::{KeySource, KeyStore, TrustedKey, key_fingerprint, parse_signing_key};

use super::{
    InitialSyncOutcome, RegistryAddOutcome, RegistryAddPersisted, RegistryAddRequest,
    RegistryEnabledOutcome, RegistryRemoveOutcome, RegistrySummary,
};

const MAX_REGISTRY_CONFIG_BYTES: usize = 4 * 1024 * 1024;

/// Collects structured summaries for all configured consumer registries.
#[must_use]
pub fn registry_list(config: &ApmConfig) -> Vec<RegistrySummary> {
    let cache_dir = config.cache_path();
    config
        .registries
        .iter()
        .map(|(reg_config, state)| {
            let tracking = reg_config
                .tracking_mode()
                .map(|m| m.to_string())
                .unwrap_or_else(|_| "invalid".to_string());
            let packages_dir = cache_dir.join(&reg_config.name).join("packages");
            RegistrySummary {
                name: reg_config.name.clone(),
                url: reg_config.url.clone(),
                priority: reg_config.priority,
                enabled: reg_config.enabled,
                transport: format!("{:?}", reg_config.transport()),
                tracking,
                packages: count_packages_in_dir(&packages_dir),
                last_update: state.as_ref().and_then(|s| s.last_update.clone()),
                last_commit: state.as_ref().and_then(|s| s.last_commit.clone()),
                signing_required: reg_config.signing.as_ref().map(|s| s.required),
            }
        })
        .collect()
}

/// Validates and persists a new registry definition to the writable
/// `registries.d/<name>.toml` layer and pins any supplied `--trust-key` entries.
///
/// # Errors
///
/// Returns an error if the derived or overridden name is invalid or already
/// exists, any tracking argument or signing key is malformed, or writing the
/// configuration or trust pins fails.
pub fn registry_add_persist(
    config: &ApmConfig,
    req: &RegistryAddRequest<'_>,
) -> Result<RegistryAddPersisted> {
    let name = req
        .name_override
        .map(ToString::to_string)
        .unwrap_or_else(|| derive_registry_name(req.url));
    validate_registry_name(&name)?;

    if config.find_registry(&name).is_some() {
        bail!("registry '{name}' already exists. Remove it first before re-adding.");
    }

    if let Some(c) = req.commit {
        validate_commit_hash(c)?;
    }
    if let Some(v) = req.version {
        semver::VersionReq::parse(v)
            .map_err(|e| anyhow::anyhow!("invalid version constraint '{v}': {e}"))?;
    }
    if let Some(b) = req.branch {
        validate_branch_name(b)?;
    }
    if let Some(c) = req.channel {
        validate_channel_name(c)?;
    }
    if let Some(t) = req.tag {
        validate_git_ref_name(t)?;
    }

    let trusted_keys = req
        .trust_keys
        .iter()
        .map(|key| {
            let (registry, algorithm, public_key) = parse_signing_key(key)?;
            if registry != name {
                bail!("--trust-key belongs to registry '{registry}', expected '{name}'");
            }
            Ok(TrustedKey {
                registry,
                algorithm,
                fingerprint: key_fingerprint(&public_key),
                public_key,
                source: KeySource::Tofu,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let tracking = if let Some(c) = req.commit {
        format!("commit:{}", c.chars().take(12).collect::<String>())
    } else if let Some(b) = req.branch {
        format!("branch:{b}")
    } else if let Some(c) = req.channel {
        format!("channel:{c}")
    } else if let Some(t) = req.tag {
        format!("tag:{t}")
    } else if let Some(v) = req.version {
        format!("version:{v}")
    } else {
        "default".to_string()
    };

    // A brand-new registry is written to the writable config layer, never to a
    // read-only image seed such as `/etc/apm`.
    let registries_dir = config.scope.writable_config_dir().join("registries.d");
    fs::create_dir_all(&registries_dir)
        .with_context(|| format!("creating {}", registries_dir.display()))?;
    let toml_path = registries_dir.join(format!("{name}.toml"));

    let toml_content = registry_add_config_toml(RegistryAddConfigToml {
        name: &name,
        url: req.url,
        priority: req.priority,
        commit: req.commit,
        branch: req.branch,
        channel: req.channel,
        tag: req.tag,
        version: req.version,
        trusted_key: trusted_keys.first(),
        no_verify: req.no_verify,
    })?;
    aos_fs::write_atomic(
        &toml_path,
        toml_content.as_bytes(),
        aos_fs::AtomicWriteOptions::new().mode(0o644),
    )
    .with_context(|| format!("writing {}", toml_path.display()))?;

    for key in &trusted_keys {
        KeyStore::new(config.scope.trusted_keys_dirs()).store(key)?;
    }

    Ok(RegistryAddPersisted {
        name,
        tracking,
        config_path: toml_path,
        trusted_keys_pinned: trusted_keys.len(),
    })
}

/// Refreshes metadata for a single newly registered origin and prunes orphaned overlays.
///
/// # Errors
///
/// Returns an error if the registry is absent from `config`, state locking or
/// persistence fails, or metadata synchronization fails.
pub async fn initial_sync(
    config: &ApmConfig,
    name: &str,
    observer: &dyn TransferObserver,
) -> Result<InitialSyncOutcome> {
    let (registry, existing_state) = config.find_registry(name).with_context(|| {
        format!("newly registered origin '{name}' is absent after reloading configuration")
    })?;
    let tracking = registry.tracking_mode()?;
    let state_path = config.registry_overlay_path(name);
    let _transaction_lock = state::RegistryStateLock::acquire(&state_path)
        .await
        .with_context(|| format!("locking state for registry '{name}'"))?;
    let mut current_state = state::load_state(&state_path)?
        .or_else(|| existing_state.clone())
        .unwrap_or_default();

    let result = git::sync_git(
        registry,
        &tracking,
        &config.cache_path(),
        &config.scope.registries_path(),
        &config.scope.trusted_keys_dirs(),
        &mut current_state,
        observer,
    )
    .await?;

    state::save_state(&state_path, &current_state)
        .with_context(|| format!("saving state for registry '{name}'"))?;

    let (pruned_overlays, prune_warning) =
        match crate::cleanup::prune_orphaned_overlays(config.scope) {
            Ok(pruned) => (pruned, None),
            Err(error) => (Vec::new(), Some(error.to_string())),
        };

    Ok(InitialSyncOutcome {
        packages_count: result.packages_count,
        packages_added: result.packages_added,
        packages_updated: result.packages_updated,
        packages_removed: result.packages_removed,
        new_commit: result.new_commit,
        pruned_overlays,
        prune_warning,
    })
}

/// Registers a layered consumer registry and optionally performs its initial sync.
///
/// Initial sync failures are reported non-fatally inside [`RegistryAddOutcome`]
/// while retaining the newly persisted configuration.
///
/// # Errors
///
/// Returns an error for invalid request parameters, duplicate registry names,
/// invalid trust pins, or configuration persistence failures.
pub async fn registry_add(
    config: &ApmConfig,
    req: &RegistryAddRequest<'_>,
    observer: &dyn TransferObserver,
) -> Result<RegistryAddOutcome> {
    let persisted = registry_add_persist(config, req)?;
    if !req.clone {
        return Ok(RegistryAddOutcome {
            persisted,
            synced: false,
            sync_error: None,
            sync_details: None,
            packages: 0,
            last_commit: None,
        });
    }

    let reloaded = ApmConfig::load(config.scope)?;
    let packages_dir = config.cache_path().join(&persisted.name).join("packages");
    match initial_sync(&reloaded, &persisted.name, observer).await {
        Ok(details) => {
            let after = ApmConfig::load(config.scope)?;
            let last_commit = after
                .registries
                .iter()
                .find(|(cfg, _)| cfg.name == persisted.name)
                .and_then(|(_, state)| state.as_ref())
                .and_then(|state| state.last_commit.clone());
            Ok(RegistryAddOutcome {
                persisted,
                synced: true,
                sync_error: None,
                sync_details: Some(details),
                packages: count_packages_in_dir(&packages_dir),
                last_commit,
            })
        }
        Err(error) => Ok(RegistryAddOutcome {
            persisted,
            synced: false,
            sync_error: Some(error.to_string()),
            sync_details: None,
            packages: count_packages_in_dir(&packages_dir),
            last_commit: None,
        }),
    }
}

/// Deletes a registry's writable config file, metadata cache, local clone
/// (unless `keep_local` is true), and pinned trusted keys.
///
/// Refuses to remove a registry defined by a read-only lower seed layer.
///
/// # Errors
///
/// Returns an error if `name` is invalid, the registry does not exist, it is
/// defined by a read-only seed layer, or file/trust-store removal fails.
pub fn registry_remove(
    config: &ApmConfig,
    name: &str,
    keep_local: bool,
    _force: bool,
) -> Result<RegistryRemoveOutcome> {
    validate_registry_name(name)?;
    let clone_dir = config.scope.registries_path().join(name);

    if config.find_registry(name).is_none() && !clone_dir.is_dir() {
        bail!("registry '{name}' not found");
    }

    let toml_path = registry_config_path_for_removal(config, name)?;
    let toml_existed = toml_path.exists();

    if toml_existed {
        fs::remove_file(&toml_path).with_context(|| format!("removing {}", toml_path.display()))?;
    }

    let mut cache_removed = false;
    let mut local_removed = false;
    if !keep_local {
        let cache_dir = config.cache_path().join(name);
        if cache_dir.exists() {
            let _ = fs::remove_dir_all(&cache_dir);
            cache_removed = !cache_dir.exists();
        }

        if clone_dir.exists() {
            let _ = fs::remove_dir_all(&clone_dir);
            local_removed = !clone_dir.exists();
        }
    }

    let trusted_keys_removed = KeyStore::new(config.scope.trusted_keys_dirs()).remove(name)?;

    Ok(RegistryRemoveOutcome {
        name: name.to_string(),
        config_removed: toml_existed && !toml_path.exists(),
        config_path: toml_path,
        local_path: clone_dir,
        local_removed,
        cache_removed,
        trusted_keys_removed,
    })
}

/// Toggles whether a configured registry participates in resolution and updates.
///
/// # Errors
///
/// Returns an error if `name` is invalid or unconfigured, or if the writable
/// overlay file cannot be updated.
pub fn registry_set_enabled(
    config: &ApmConfig,
    name: &str,
    enabled: bool,
) -> Result<RegistryEnabledOutcome> {
    validate_registry_name(name)?;
    let (reg_config, _) = config
        .find_registry(name)
        .ok_or_else(|| anyhow::anyhow!("registry '{name}' not found"))?;

    let toml_path = config.registry_overlay_path(name);
    let previous_enabled = reg_config.enabled;
    write_registry_enabled(&toml_path, enabled)?;

    let packages_dir = config.cache_path().join(name).join("packages");
    Ok(RegistryEnabledOutcome {
        name: name.to_string(),
        enabled,
        previous_enabled,
        config_path: toml_path,
        packages: count_packages_in_dir(&packages_dir),
    })
}

/// Derives a registry name from its URL: the last path segment with any
/// trailing `/` or `.git` stripped, filtered to `[A-Za-z0-9_-]`.
#[must_use]
pub fn derive_registry_name(url: &str) -> String {
    let cleaned = url.trim_end_matches('/').trim_end_matches(".git");
    let name = cleaned.rsplit('/').next().unwrap_or("unknown");
    name.chars()
        .filter(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
        .collect()
}

/// Counts package TOML files in a registry's sharded `packages/` directory
/// (`packages/<first-letter>/<name>.toml`). Unreadable directories count as 0.
#[must_use]
pub fn count_packages_in_dir(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };

    let mut count = 0;
    for letter_entry in entries.flatten() {
        let letter_path = letter_entry.path();
        if !letter_path.is_dir() {
            continue;
        }
        let Ok(sub) = fs::read_dir(&letter_path) else {
            continue;
        };
        for entry in sub.flatten() {
            if entry.path().extension().is_some_and(|ext| ext == "toml") {
                count += 1;
            }
        }
    }
    count
}

pub(super) struct RegistryAddConfigToml<'a> {
    pub(super) name: &'a str,
    pub(super) url: &'a str,
    pub(super) priority: u32,
    pub(super) commit: Option<&'a str>,
    pub(super) branch: Option<&'a str>,
    pub(super) channel: Option<&'a str>,
    pub(super) tag: Option<&'a str>,
    pub(super) version: Option<&'a str>,
    pub(super) trusted_key: Option<&'a TrustedKey>,
    pub(super) no_verify: bool,
}

pub(super) fn registry_add_config_toml(config: RegistryAddConfigToml<'_>) -> Result<String> {
    let mut registry = toml::map::Map::new();
    registry.insert("name".into(), toml::Value::String(config.name.to_string()));
    registry.insert("url".into(), toml::Value::String(config.url.to_string()));
    registry.insert(
        "priority".into(),
        toml::Value::Integer(config.priority.into()),
    );
    registry.insert("enabled".into(), toml::Value::Boolean(true));

    if let Some(commit) = config.commit {
        registry.insert("commit".into(), toml::Value::String(commit.to_string()));
    } else if let Some(branch) = config.branch {
        registry.insert("branch".into(), toml::Value::String(branch.to_string()));
    } else if let Some(channel) = config.channel {
        registry.insert("channel".into(), toml::Value::String(channel.to_string()));
    } else if let Some(tag) = config.tag {
        registry.insert("tag".into(), toml::Value::String(tag.to_string()));
    } else if let Some(version) = config.version {
        registry.insert("version".into(), toml::Value::String(version.to_string()));
    }

    if let Some(key) = config.trusted_key {
        let mut signing = toml::map::Map::new();
        signing.insert("required".into(), toml::Value::Boolean(true));
        signing.insert(
            "public_key".into(),
            toml::Value::String(format!(
                "{}:{}:{}",
                key.registry, key.algorithm, key.public_key
            )),
        );
        registry.insert("signing".into(), toml::Value::Table(signing));
    } else if config.no_verify {
        let mut signing = toml::map::Map::new();
        signing.insert("required".into(), toml::Value::Boolean(false));
        registry.insert("signing".into(), toml::Value::Table(signing));
    }

    let mut root = toml::map::Map::new();
    root.insert("registry".into(), toml::Value::Table(registry));
    Ok(toml::to_string_pretty(&toml::Value::Table(root))?)
}

fn write_registry_enabled(path: &Path, enabled: bool) -> Result<()> {
    let mut root: toml::Value = match aos_fs::read_regular_optional(
        path,
        aos_fs::RegularReadOptions::nofollow(MAX_REGISTRY_CONFIG_BYTES),
    )
    .with_context(|| format!("reading {}", path.display()))?
    {
        Some(bytes) => {
            let content = String::from_utf8(bytes)
                .with_context(|| format!("reading {} as UTF-8", path.display()))?;
            toml::from_str(&content).with_context(|| format!("parsing {}", path.display()))?
        }
        None => toml::Value::Table(toml::map::Map::new()),
    };

    let table = root
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("{}: top level is not a TOML table", path.display()))?;
    let registry = table
        .entry("registry".to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("{}: [registry] is not a TOML table", path.display()))?;
    registry.insert("enabled".to_string(), toml::Value::Boolean(enabled));

    let rendered = toml::to_string_pretty(&root)?;
    aos_fs::write_atomic(
        path,
        rendered.as_bytes(),
        aos_fs::AtomicWriteOptions::new()
            .mode(0o644)
            .create_parents(true),
    )
    .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

pub(super) fn registry_config_path_for_removal(config: &ApmConfig, name: &str) -> Result<PathBuf> {
    if registry_defined_by_seed(config, name) {
        bail!(
            "registry '{name}' is defined by a read-only seed (e.g. /etc/apm) that apm \
             cannot modify. To remove a seeded registry, blank its seed file \
             (replace the contents of registries.d/{name}.toml) through signed host.nix."
        );
    }

    Ok(config
        .scope
        .writable_config_dir()
        .join("registries.d")
        .join(format!("{name}.toml")))
}

fn registry_defined_by_seed(config: &ApmConfig, name: &str) -> bool {
    let layers = config.scope.config_layers();
    let seed_layers = &layers[..layers.len().saturating_sub(1)];
    seed_layers.iter().any(|layer| {
        config::registry_file_has_url(&layer.join("registries.d").join(format!("{name}.toml")))
    })
}
