//! Loading apm configuration from disk.
//!
//! Configuration is assembled from an ordered list of **layers** (lowest to
//! highest precedence), reported by [`ProfileScope::config_layers`]:
//!
//! - **System**: `[/etc/apm, /var/lib/apm/config]`.
//! - **User**: `[/etc/apm, /var/lib/apm/config, ~/.config/apm]`.
//!
//! `/etc/apm` is a read-only image *seed* (its tmpfs `/etc` upper is discarded
//! on reboot); `/var/lib/apm/config` is the persistent *writable* layer where
//! `apm` records runtime config and sync state. Each layer holds the same
//! shape: an `apm.conf` and a `registries.d/` directory of per-registry TOML
//! files.
//!
//! Layers merge **field by field**, not wholesale:
//!
//! - A registry's identity is its file name (`registries.d/<stem>.toml`), not
//!   a TOML field. Files of the same stem across layers are deep-merged: nested
//!   tables (`[registry.signing]`, `[registry.state]`, …) merge key by key,
//!   scalars in a higher layer override the lower one, and arrays concatenate
//!   (lower-layer entries first). The same deep-merge applies to `[settings]`
//!   in `apm.conf`.
//! - This lets a writable-layer file be a **minimal delta**: an `apm update`
//!   fragment is just `[registry.state]`, an `enable`/`disable` toggle is just
//!   `enabled = …`, and a seeded registry's `url`/signing keep inheriting from
//!   `/etc`.
//!
//! Robustness rules keep one bad layer from failing the whole invocation: an
//! empty or `[registry]`-less file is skipped (this is how blanking an `/etc`
//! seed removes a registry), a malformed or unreadable file is warned about and
//! skipped, and a merged registry that still lacks a `url` is an orphaned
//! override that is dropped (and becomes prune-eligible — see the package manager cleanup policy).

mod loader;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::types::{ApmSettings, ProfileScope, RegistryConfig, RegistryState};

/// Loaded APM configuration for the current session.
#[derive(Debug, Clone)]
pub struct ApmConfig {
    /// Global settings from `apm.conf` (or defaults when absent).
    pub settings: ApmSettings,
    /// All configured registries with their last-sync state, sorted by
    /// priority descending. Includes disabled registries; use
    /// [`ApmConfig::enabled_registries`] to filter.
    pub registries: Vec<(RegistryConfig, Option<RegistryState>)>,
    /// The profile scope (user or system) this configuration was loaded for.
    pub scope: ProfileScope,
}

impl ApmConfig {
    /// Load configuration for the given scope.
    ///
    /// Reads every layer of [`ProfileScope::config_layers`] and merges them
    /// field by field (see the module docs). Missing files are not errors:
    /// absent settings fall back to [`ApmSettings::default`], and absent
    /// `registries.d/` directories contribute nothing.
    ///
    /// # Errors
    ///
    /// Returns an error if the merged `[settings]` are invalid, or if a merged
    /// registry config sets a `name` that disagrees with its file stem or has
    /// a stem that is not a valid registry name. Individual malformed or
    /// unreadable layer files are skipped with a warning rather than failing
    /// the load.
    pub fn load(scope: ProfileScope) -> Result<Self> {
        let layers = scope.config_layers();
        let settings = loader::load_settings(&layers)?;
        let registries = loader::load_registries(&layers)?;

        Ok(Self {
            settings,
            registries,
            scope,
        })
    }

    /// Return the profile base path for this session's scope.
    pub fn profile_path(&self) -> PathBuf {
        self.scope.profile_path()
    }

    /// Return the registry cache path for this session's scope.
    pub fn cache_path(&self) -> PathBuf {
        self.scope.cache_path()
    }

    /// Return the NAR download cache path.
    pub fn nar_cache_path(&self) -> PathBuf {
        self.scope.nar_cache_path()
    }

    /// Return the internal static-cache staging path for `registry`.
    pub fn registry_cache_path(&self, registry: &str) -> PathBuf {
        self.scope.registry_cache_path(registry)
    }

    /// Return registries sorted by priority (highest first), only enabled
    /// ones.
    pub fn enabled_registries(&self) -> Vec<&RegistryConfig> {
        self.registries
            .iter()
            .filter(|(cfg, _)| cfg.enabled)
            .map(|(cfg, _)| cfg)
            .collect()
    }

    /// Find a registry (and its sync state) by name, enabled or not.
    pub fn find_registry(&self, name: &str) -> Option<&(RegistryConfig, Option<RegistryState>)> {
        self.registries.iter().find(|(cfg, _)| cfg.name == name)
    }

    /// Return the writable-layer overlay file for `name`.
    ///
    /// Consumer mutations — `apm update` sync state and `registry`
    /// `enable`/`disable` — write a minimal delta here: always
    /// [`ProfileScope::writable_config_dir`] (`/var/lib/apm/config` for system
    /// scope), never the read-only `/etc/apm` seed. The file may not exist yet
    /// (callers create it); for a seeded registry the delta merges over the
    /// seed, so url/signing keep inheriting from `/etc`.
    pub fn registry_overlay_path(&self, name: &str) -> PathBuf {
        self.scope
            .writable_config_dir()
            .join("registries.d")
            .join(format!("{name}.toml"))
    }

    /// Return the existing config file a producer command edits in place.
    ///
    /// Unlike [`ApmConfig::registry_overlay_path`] (which always targets the
    /// writable overlay), the `apr` maintainer commands (`origin config`,
    /// `keys generate`/`register`) edit a registry's *definition* where it
    /// already lives: the user file when present, otherwise a writable system
    /// config file when the registry came only from system config. If neither
    /// exists this returns the primary path so callers can report a precise
    /// missing-config error.
    pub fn registry_config_path_for_update(&self, name: &str) -> PathBuf {
        let primary = self
            .scope
            .config_dir()
            .join("registries.d")
            .join(format!("{name}.toml"));
        if primary.exists() || self.scope != ProfileScope::User {
            return primary;
        }

        let fallback = ProfileScope::System
            .config_dir()
            .join("registries.d")
            .join(format!("{name}.toml"));
        if fallback.exists()
            && std::fs::OpenOptions::new()
                .write(true)
                .open(&fallback)
                .is_ok()
        {
            fallback
        } else {
            primary
        }
    }
}

/// Whether the registry config file at `path` exists and contributes a `url`.
///
/// A `url`-bearing file *defines* a registry (a seed or a self-sufficient
/// writable-layer definition); a file without one is a pure overlay that only
/// adjusts an inherited definition. Returns `false` for a missing, unreadable,
/// or malformed file. Used to decide registry removal
/// ([`ApmConfig::registry_config_path_for_update`] is the mutation counterpart)
/// and orphaned-overlay pruning (see the package manager cleanup policy).
pub fn registry_file_has_url(path: &Path) -> bool {
    let Ok(content) = aos_fs::read_regular_to_string(
        path,
        aos_fs::RegularReadOptions::follow(loader::MAX_CONFIG_FILE_BYTES),
    ) else {
        return false;
    };
    toml::from_str::<toml::Value>(&content)
        .ok()
        .and_then(|value| {
            value
                .get("registry")
                .and_then(toml::Value::as_table)
                .map(|table| table.contains_key("url"))
        })
        .unwrap_or(false)
}
