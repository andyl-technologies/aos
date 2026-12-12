//! Layered TOML configuration loading and field-by-field deep merging.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::types::{
    ApmConfFile, ApmSettings, CacheEntry, RegistryConfig, RegistryFile, RegistryState,
    validate_registry_name,
};

pub(super) const MAX_CONFIG_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Load and deep-merge `apm.conf` `[settings]` across all layers.
///
/// Each layer's `apm.conf` is parsed as a [`toml::Value`] and merged into
/// the accumulator in precedence order, so a higher layer overrides
/// individual fields of a lower one. A malformed or unreadable `apm.conf`
/// is skipped with a warning. When no layer defines settings, the defaults
/// apply.
pub(super) fn load_settings(layers: &[PathBuf]) -> Result<ApmSettings> {
    let mut merged: Option<toml::Value> = None;
    for layer in layers {
        let path = layer.join("apm.conf");
        // Seed layers under `/etc/apm` may be symlinks into `/nix/store`.
        let Some(bytes) = (match aos_fs::read_regular_optional(
            &path,
            aos_fs::RegularReadOptions::follow(MAX_CONFIG_FILE_BYTES),
        ) {
            Ok(bytes) => bytes,
            Err(err) => {
                eprintln!("warning: skipping unreadable {}: {err}", path.display());
                continue;
            }
        }) else {
            continue;
        };
        let content = match String::from_utf8(bytes) {
            Ok(content) => content,
            Err(err) => {
                eprintln!("warning: skipping unreadable {}: {err}", path.display());
                continue;
            }
        };
        match toml::from_str::<toml::Value>(&content) {
            Ok(value) => match merged.as_mut() {
                Some(base) => deep_merge(base, value),
                None => merged = Some(value),
            },
            Err(err) => {
                eprintln!("warning: skipping malformed {}: {err}", path.display());
            }
        }
    }

    let settings = match merged {
        Some(value) => {
            let conf: ApmConfFile = value
                .try_into()
                .context("deserializing merged apm.conf settings")?;
            conf.settings
        }
        None => ApmSettings::default(),
    };
    validate_settings(&settings)?;
    Ok(settings)
}

/// Validate the merged `apm.conf` settings before command dispatch.
fn validate_settings(settings: &ApmSettings) -> Result<()> {
    if settings.parallel_downloads == 0 {
        anyhow::bail!("apm.conf: [settings].parallel_downloads must be at least 1");
    }
    Ok(())
}

/// Scan every layer's `registries.d/` and deep-merge per file stem.
///
/// Files sharing a stem across layers are merged lowest-to-highest into a
/// single registry; see the module docs for the merge and robustness
/// rules. The result is sorted by priority, highest first.
pub(super) fn load_registries(
    layers: &[PathBuf],
) -> Result<Vec<(RegistryConfig, Option<RegistryState>)>> {
    // Collect, per file stem, the ordered list of file values from each
    // layer that defines it (lowest precedence first). A `BTreeMap` keeps
    // iteration deterministic.
    let mut by_stem: BTreeMap<String, Vec<toml::Value>> = BTreeMap::new();
    for layer in layers {
        let dir = layer.join("registries.d");
        if dir.is_dir() {
            collect_registry_layer(&dir, &mut by_stem)?;
        }
    }

    let mut registries = Vec::new();
    for (stem, fragments) in by_stem {
        if let Some(entry) = merge_registry_fragments(&stem, fragments)? {
            registries.push(entry);
        }
    }
    // Sort by priority descending (highest priority first).
    registries.sort_by_key(|a| std::cmp::Reverse(a.0.priority));

    Ok(registries)
}

/// Read one layer's `registries.d/` directory, appending each non-blank
/// file's parsed value under its stem.
///
/// Empty files and files without a non-empty `[registry]` table are
/// skipped silently (this is how blanking an `/etc` seed removes a
/// registry). Malformed or unreadable files are skipped with a warning.
fn collect_registry_layer(
    dir: &Path,
    by_stem: &mut BTreeMap<String, Vec<toml::Value>>,
) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.path()
                .extension()
                .map(|ext| ext == "toml")
                .unwrap_or(false)
        })
        .collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()).map(str::to_owned) else {
            continue;
        };
        // Seed layers under `/etc/apm/registries.d` may be symlinks into `/nix/store`.
        let content = match aos_fs::read_regular_to_string(
            &path,
            aos_fs::RegularReadOptions::follow(MAX_CONFIG_FILE_BYTES),
        ) {
            Ok(content) => content,
            Err(err) => {
                eprintln!(
                    "warning: skipping unreadable registry config {}: {err}",
                    path.display()
                );
                continue;
            }
        };
        let value: toml::Value = match toml::from_str(&content) {
            Ok(value) => value,
            Err(err) => {
                eprintln!(
                    "warning: skipping malformed registry config {}: {err}",
                    path.display()
                );
                continue;
            }
        };
        // A blank or `[registry]`-less file is an intentionally emptied
        // seed: ignore it rather than treating it as a definition.
        let has_registry = value
            .get("registry")
            .and_then(toml::Value::as_table)
            .is_some_and(|table| !table.is_empty());
        if !has_registry {
            continue;
        }
        by_stem.entry(stem).or_default().push(value);
    }

    Ok(())
}

/// Deep-merge a stem's layered file values into a single registry config.
///
/// Returns `Ok(None)` when the fragments merge to an orphaned override —
/// one with no `url`, whose defining layer is gone — which is dropped with
/// a warning so it cannot resurrect stale sync state.
fn merge_registry_fragments(
    stem: &str,
    fragments: Vec<toml::Value>,
) -> Result<Option<(RegistryConfig, Option<RegistryState>)>> {
    let mut merged: Option<toml::Value> = None;
    for fragment in fragments {
        match merged.as_mut() {
            Some(base) => deep_merge(base, fragment),
            None => merged = Some(fragment),
        }
    }
    let Some(merged) = merged else {
        return Ok(None);
    };

    let rf: RegistryFile = merged
        .try_into()
        .with_context(|| format!("deserializing merged registry config '{stem}'"))?;
    let inner = rf.registry;

    // Identity is the file stem; an explicit `name` must agree with it.
    if let Some(name) = inner.name.as_deref()
        && name != stem
    {
        anyhow::bail!(
            "registry config '{stem}.toml' sets name = \"{name}\"; \
             the name must match the file stem"
        );
    }
    validate_registry_name(stem).with_context(|| format!("validating registry name '{stem}'"))?;

    // No url after merging means the defining layer is gone: drop the
    // orphaned override (it becomes prune-eligible via `apm gc`).
    let Some(url) = inner.url else {
        eprintln!(
            "warning: ignoring registry '{stem}': no url after merging config layers \
             (orphaned override)"
        );
        return Ok(None);
    };

    let mut caches = inner.caches;
    dedupe_caches(&mut caches);
    let mut upload_auth = inner.upload_auth;
    if let Some(auth) = upload_auth.as_mut() {
        dedupe_strings(&mut auth.upload_urls);
    }

    let config = RegistryConfig {
        name: stem.to_string(),
        url,
        priority: inner.priority,
        enabled: inner.enabled,
        commit: inner.commit,
        branch: inner.branch,
        channel: inner.channel,
        tag: inner.tag,
        version: inner.version,
        pin: inner.pin,
        max_staleness_seconds: inner.max_staleness_seconds,
        caches,
        cache: inner.cache,
        upload_auth,
        signing_keys: inner.signing_keys,
        signing: inner.signing,
    };

    Ok(Some((config, inner.state)))
}

/// Recursively merge `overlay` into `base`, with `overlay` taking precedence.
///
/// - Two tables merge key by key, recursing into shared keys.
/// - Two arrays concatenate, with `base` (lower-layer) entries first.
/// - Any other pairing replaces `base` with `overlay`, so a scalar in a higher
///   layer overrides the lower layer's value.
pub(super) fn deep_merge(base: &mut toml::Value, overlay: toml::Value) {
    match (base, overlay) {
        (toml::Value::Table(base_table), toml::Value::Table(overlay_table)) => {
            for (key, value) in overlay_table {
                match base_table.get_mut(&key) {
                    Some(slot) => deep_merge(slot, value),
                    None => {
                        base_table.insert(key, value);
                    }
                }
            }
        }
        (toml::Value::Array(base_array), toml::Value::Array(overlay_array)) => {
            base_array.extend(overlay_array);
        }
        (slot, value) => *slot = value,
    }
}

/// Drop duplicate cache entries by URL, keeping the highest priority seen.
///
/// Arrays concatenate across layers, so a cache present in several layers would
/// otherwise accumulate. Cache resolution sorts by priority, so the surviving
/// order is immaterial; this only bounds growth.
fn dedupe_caches(caches: &mut Vec<CacheEntry>) {
    let mut result: Vec<CacheEntry> = Vec::new();
    for entry in caches.drain(..) {
        if let Some(existing) = result.iter_mut().find(|e| e.url == entry.url) {
            existing.priority = existing.priority.max(entry.priority);
        } else {
            result.push(entry);
        }
    }
    *caches = result;
}

/// Drop duplicate strings in place, keeping the first occurrence.
fn dedupe_strings(values: &mut Vec<String>) {
    let mut seen = HashSet::new();
    values.retain(|value| seen.insert(value.clone()));
}
