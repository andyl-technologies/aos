//! Consumer-side registry lifecycle and trust-store operations.
//!
//! Owns layered `registries.d/` mutations, initial metadata synchronization,
//! enable/disable overlays, and pinned trusted-key operations (`trusted-keys.d`)
//! without terminal or authoring dependencies. Both `apm` (consumer) and `apr`
//! (authoring) call into this module and format the structured outcomes for
//! their respective CLI surfaces.

mod registry;
#[cfg(test)]
mod tests;
mod trust;

use std::path::PathBuf;

use crate::security::TrustedKey;

pub use registry::{
    count_packages_in_dir, derive_registry_name, initial_sync, registry_add, registry_add_persist,
    registry_list, registry_remove, registry_set_enabled,
};
pub use trust::{trust_list, trust_pin, trust_remove, trusted_key_from_line};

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
