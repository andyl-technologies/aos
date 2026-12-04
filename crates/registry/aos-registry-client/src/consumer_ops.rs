//! Consumer-side registry lifecycle and trust-store operations.
//!
//! Owns layered `registries.d/` mutations, initial metadata synchronization,
//! enable/disable overlays, and pinned trusted-key operations (`trusted-keys.d`)
//! without terminal or authoring dependencies. Both `apm` (consumer) and `apr`
//! (authoring) call into this module and format the structured outcomes for
//! their respective CLI surfaces.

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

/// Typed parameters for registering a new consumer package registry.
#[derive(Clone, Debug)]
pub struct RegistryAddRequest<'a> {
    /// Source URL (`https://`, `http://`, `file://`, `git+ssh://`, etc.).
    pub url: &'a str,
    /// Optional explicit registry name; derived from `url` when absent.
    pub name_override: Option<&'a str>,
    /// Resolution priority (higher wins).
    pub priority: u32,
    /// Optional pinned commit hash.
    pub commit: Option<&'a str>,
    /// Optional tracked branch name.
    pub branch: Option<&'a str>,
    /// Optional tracked channel name.
    pub channel: Option<&'a str>,
    /// Optional pinned tag name.
    pub tag: Option<&'a str>,
    /// Optional SemVer version requirement.
    pub version: Option<&'a str>,
    /// Public signing keys (`<registry>:Ed25519:<base64>`) to pin immediately.
    pub trust_keys: &'a [String],
    /// Explicitly opt out of signature verification when no trust keys are pinned.
    pub no_verify: bool,
    /// Whether to perform the initial metadata sync immediately after persisting.
    pub clone: bool,
}

/// Summary of one configured consumer registry.
#[derive(Clone, Debug)]
pub struct RegistrySummary {
    /// Registry name.
    pub name: String,
    /// Configured source URL.
    pub url: String,
    /// Resolution priority.
    pub priority: u32,
    /// Whether this registry participates in resolution and updates.
    pub enabled: bool,
    /// Transport description (`Git`, `Http`, etc.).
    pub transport: String,
    /// Resolved tracking mode description (or `"invalid"` if misconfigured).
    pub tracking: String,
    /// Number of cached package TOML files under the registry cache directory.
    pub packages: usize,
    /// Last successful update timestamp, if synced.
    pub last_update: Option<String>,
    /// Last verified commit hash, if synced.
    pub last_commit: Option<String>,
    /// Explicit signing requirement override from config, if set.
    pub signing_required: Option<bool>,
}

/// Result of persisting a new `registries.d/<name>.toml` file and trust pins.
#[derive(Clone, Debug)]
pub struct RegistryAddPersisted {
    /// Resolved registry name.
    pub name: String,
    /// Human-readable tracking description (e.g. `"channel:stable"` or `"default"`).
    pub tracking: String,
    /// Path to the newly written TOML file in the writable config layer.
    pub config_path: PathBuf,
    /// Number of trusted keys pinned during registration.
    pub trusted_keys_pinned: usize,
}

/// Outcome of the initial sync immediately following registry registration.
#[derive(Clone, Debug)]
pub struct InitialSyncOutcome {
    /// Total package records present in the cache after sync.
    pub packages_count: usize,
    /// Packages added during the sync.
    pub packages_added: usize,
    /// Packages updated during the sync.
    pub packages_updated: usize,
    /// Packages removed during the sync.
    pub packages_removed: usize,
    /// Newly selected commit hash.
    pub new_commit: String,
    /// Names of orphaned registry overlays pruned after sync.
    pub pruned_overlays: Vec<String>,
    /// Optional non-fatal warning from overlay pruning.
    pub prune_warning: Option<String>,
}

/// Complete structured result of [`registry_add`].
#[derive(Clone, Debug)]
pub struct RegistryAddOutcome {
    /// Persisted registration metadata.
    pub persisted: RegistryAddPersisted,
    /// Whether an initial sync succeeded.
    pub synced: bool,
    /// Non-fatal error message when `clone` was requested but initial sync failed.
    pub sync_error: Option<String>,
    /// Sync statistics when `synced` is `true`.
    pub sync_details: Option<InitialSyncOutcome>,
    /// Number of cached packages visible after registration/sync.
    pub packages: usize,
    /// Last verified commit recorded in reloaded state, if synced.
    pub last_commit: Option<String>,
}

/// Structured result of [`registry_remove`].
#[derive(Clone, Debug)]
pub struct RegistryRemoveOutcome {
    /// Removed registry name.
    pub name: String,
    /// Path to the writable-layer config file.
    pub config_path: PathBuf,
    /// Whether the config file existed and was deleted.
    pub config_removed: bool,
    /// Path to the local registry clone directory.
    pub local_path: PathBuf,
    /// Whether the local clone directory was deleted.
    pub local_removed: bool,
    /// Whether the metadata cache directory was deleted.
    pub cache_removed: bool,
    /// Whether pinned trusted keys were removed or masked.
    pub trusted_keys_removed: bool,
}

/// Structured result of [`registry_set_enabled`].
#[derive(Clone, Debug)]
pub struct RegistryEnabledOutcome {
    /// Registry name.
    pub name: String,
    /// Requested enabled state.
    pub enabled: bool,
    /// Prior enabled state before the update.
    pub previous_enabled: bool,
    /// Path to the writable-layer overlay file that was updated.
    pub config_path: PathBuf,
    /// Number of cached packages under this registry.
    pub packages: usize,
}

/// Structured result of [`trust_pin`].
#[derive(Clone, Debug)]
pub struct TrustPinOutcome {
    /// Registry name.
    pub registry: String,
    /// Parsed trusted key that was pinned (or would be pinned in dry-run).
    pub trusted_key: TrustedKey,
    /// Whether `--replace` was requested.
    pub replace: bool,
    /// Whether dry-run prevented writing to disk.
    pub dry_run: bool,
}

/// Pinned trusted keys for a single registry returned by [`trust_list`].
#[derive(Clone, Debug)]
pub struct RegistryTrustEntry {
    /// Registry name.
    pub registry: String,
    /// All currently active pinned keys for this registry.
    pub keys: Vec<TrustedKey>,
}

/// Structured result of [`trust_remove`].
#[derive(Clone, Debug)]
pub struct TrustRemoveOutcome {
    /// Registry name.
    pub registry: String,
    /// Whether any pinned or bootstrap keys were removed (or would be removed in dry-run).
    pub removed: bool,
    /// Whether dry-run prevented writing to disk.
    pub dry_run: bool,
}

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
    fs::write(&toml_path, &toml_content)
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

/// Parses a `<registry>:Ed25519:<base64>` public key line and validates that it
/// matches `registry`.
///
/// # Errors
///
/// Returns an error if the key string does not parse or names a different
/// registry.
pub fn trusted_key_from_line(registry: &str, key: &str) -> Result<TrustedKey> {
    let (parsed_registry, algorithm, public_key) = parse_signing_key(key)?;
    if parsed_registry != registry {
        bail!("signing key belongs to registry '{parsed_registry}', expected '{registry}'");
    }
    Ok(TrustedKey {
        registry: parsed_registry,
        algorithm,
        fingerprint: key_fingerprint(&public_key),
        public_key,
        source: KeySource::Tofu,
    })
}

/// Pins a trusted registry signing key in `trusted-keys.d`.
///
/// # Errors
///
/// Returns an error if `registry` or `key` is invalid or the key store cannot
/// be written.
pub fn trust_pin(
    config: &ApmConfig,
    registry: &str,
    key: &str,
    replace: bool,
) -> Result<TrustPinOutcome> {
    validate_registry_name(registry)?;
    let trusted = trusted_key_from_line(registry, key)?;

    if crate::dry_run::active() {
        return Ok(TrustPinOutcome {
            registry: registry.to_string(),
            trusted_key: trusted,
            replace,
            dry_run: true,
        });
    }

    let store = KeyStore::new(config.scope.trusted_keys_dirs());
    if replace {
        store.replace(&trusted)?;
    } else {
        store.store(&trusted)?;
    }

    Ok(TrustPinOutcome {
        registry: registry.to_string(),
        trusted_key: trusted,
        replace,
        dry_run: false,
    })
}

/// Lists pinned trusted keys for one registry or all configured registries.
///
/// # Errors
///
/// Returns an error if an explicit `registry` name is invalid.
pub fn trust_list(config: &ApmConfig, registry: Option<&str>) -> Result<Vec<RegistryTrustEntry>> {
    let store = KeyStore::new(config.scope.trusted_keys_dirs());
    let registries = match registry {
        Some(name) => {
            validate_registry_name(name)?;
            vec![name.to_string()]
        }
        None => config
            .registries
            .iter()
            .map(|(cfg, _)| cfg.name.clone())
            .collect(),
    };

    Ok(registries
        .into_iter()
        .map(|name| {
            let keys = store.lookup_all(&name);
            RegistryTrustEntry {
                registry: name,
                keys,
            }
        })
        .collect())
}

/// Removes pinned trusted keys for a registry (and masks any bootstrap key).
///
/// # Errors
///
/// Returns an error if `registry` is invalid or the key store cannot be updated.
pub fn trust_remove(config: &ApmConfig, registry: &str) -> Result<TrustRemoveOutcome> {
    validate_registry_name(registry)?;
    let store = KeyStore::new(config.scope.trusted_keys_dirs());
    let bootstrap_keys = config
        .find_registry(registry)
        .and_then(|(reg, _)| reg.signing.as_ref())
        .and_then(|signing| signing.public_key.clone())
        .into_iter()
        .collect::<Vec<_>>();

    if crate::dry_run::active() {
        let pinned = !store.lookup_all(registry).is_empty()
            || (!store.bootstrap_disabled(registry)? && !bootstrap_keys.is_empty());
        return Ok(TrustRemoveOutcome {
            registry: registry.to_string(),
            removed: pinned,
            dry_run: true,
        });
    }

    let removed = store.remove_with_bootstrap_keys(registry, &bootstrap_keys)?;
    Ok(TrustRemoveOutcome {
        registry: registry.to_string(),
        removed,
        dry_run: false,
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
            if entry
                .path()
                .extension()
                .is_some_and(|ext| ext == "toml")
            {
                count += 1;
            }
        }
    }
    count
}

struct RegistryAddConfigToml<'a> {
    name: &'a str,
    url: &'a str,
    priority: u32,
    commit: Option<&'a str>,
    branch: Option<&'a str>,
    channel: Option<&'a str>,
    tag: Option<&'a str>,
    version: Option<&'a str>,
    trusted_key: Option<&'a TrustedKey>,
    no_verify: bool,
}

fn registry_add_config_toml(config: RegistryAddConfigToml<'_>) -> Result<String> {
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
    let mut root: toml::Value = if path.exists() {
        let content =
            fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&content).with_context(|| format!("parsing {}", path.display()))?
    } else {
        let parent = path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("{} has no parent directory", path.display()))?;
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        toml::Value::Table(toml::map::Map::new())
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
    fs::write(path, rendered).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn registry_config_path_for_removal(config: &ApmConfig, name: &str) -> Result<PathBuf> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ApmSettings, ProfileScope};
    use aos_registry_format::consumer::{RegistryConfig, RegistryFile, RegistryState};
    use tempfile::TempDir;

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
}
