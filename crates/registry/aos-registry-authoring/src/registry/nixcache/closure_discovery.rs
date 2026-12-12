//! Registry root discovery, Nix store closure traversal, and path-info queries.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use aos_nar::info::{basename, store_hash};
use aos_nix::{aos_nix_env, run_nix_bounded};
use serde_json::Value as JsonValue;
use toml::Value as TomlValue;

use super::{CachePathInfo, CacheRootInventory};

const NIX_QUERY_TIMEOUT: Duration = Duration::from_secs(300);
const NIX_VALIDITY_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_NIX_QUERY_STDOUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_NIX_PATH_INFO_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_NIX_SMALL_STDOUT_BYTES: usize = 64 * 1024;
const MAX_NIX_STDERR_BYTES: usize = 256 * 1024;

/// Returns whether the registry references at least one cacheable store path.
///
/// # Errors
///
/// Returns an error when package metadata cannot be read or parsed.
pub fn registry_has_store_roots(registry_dir: &Path) -> Result<bool> {
    Ok(!collect_static_cache_roots(registry_dir)?.is_empty())
}

/// Collect the sorted root store paths the registry references.
///
/// Roots are the paths directly recorded in package TOML metadata: runtime
/// outputs, source derivations, image outputs, configuration outputs, and
/// configuration evaluation base libraries. Closure expansion happens later so
/// remote root membership can skip entire closures.
///
/// # Errors
///
/// Returns an error when package metadata cannot be read or parsed.
pub fn collect_static_cache_roots(registry_dir: &Path) -> Result<Vec<String>> {
    Ok(collect_static_cache_root_inventory(registry_dir)?
        .roots
        .into_iter()
        .collect())
}

/// Collects cache roots and semantic companions requiring plain NAR transport.
pub(super) fn collect_static_cache_root_inventory(
    registry_dir: &Path,
) -> Result<CacheRootInventory> {
    let packages = registry_dir.join("packages");
    if !packages.exists() {
        return Ok(CacheRootInventory::default());
    }
    let mut inventory = CacheRootInventory::default();
    collect_store_paths_from_dir(&packages, &mut inventory)?;

    Ok(inventory)
}

/// Collect the sorted closure of the selected root store paths.
pub(super) fn collect_store_path_closures(roots: &[String]) -> Result<Vec<String>> {
    let mut paths = BTreeSet::new();
    for root in roots {
        collect_store_path_closure(root, &mut paths)?;
    }
    Ok(paths.into_iter().collect())
}

/// Determine the single store directory shared by all paths.
///
/// A static cache advertises one `StoreDir`, so mixed store roots cannot be
/// served from the same cache and are rejected.
pub(super) fn common_store_dir(paths: &[String]) -> Result<String> {
    let first = paths
        .first()
        .ok_or_else(|| anyhow::anyhow!("registry contains no store paths to cache"))?;
    let store_dir = store_dir_of(first)?;

    for path in &paths[1..] {
        let candidate = store_dir_of(path)?;
        if candidate != store_dir {
            bail!(
                "cannot generate one static cache for mixed store directories: {store_dir} and {candidate}"
            );
        }
    }

    Ok(store_dir)
}

/// Return the parent (store) directory of a store path.
pub(super) fn store_dir_of(store_path: &str) -> Result<String> {
    Path::new(store_path)
        .parent()
        .map(|path| path.display().to_string())
        .ok_or_else(|| anyhow::anyhow!("store path has no parent directory: {store_path}"))
}

/// Expand a root path to its runtime closure via `nix-store -qR`, re-rooting
/// every member onto the root's store directory. Falls back to the root
/// alone if the query returns nothing.
pub(super) fn collect_store_path_closure(
    store_path: &str,
    paths: &mut BTreeSet<String>,
) -> Result<()> {
    let store_dir = store_dir_of(store_path)?;
    let mut command = Command::new("nix-store");
    command.envs(aos_nix_env()).args(["-qR", store_path]);
    let output = run_nix_bounded(
        command,
        Some(NIX_QUERY_TIMEOUT),
        MAX_NIX_QUERY_STDOUT_BYTES,
        MAX_NIX_STDERR_BYTES,
        &format!("running nix-store -qR {store_path}"),
    )?;
    if !output.status.success() {
        bail!(
            "nix-store -qR failed for {store_path}: {}",
            String::from_utf8_lossy(&output.stderr).trim(),
        );
    }

    let mut found = false;
    for path in String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|path| !path.is_empty())
    {
        paths.insert(re_root_store_path(path, &store_dir)?);
        found = true;
    }

    if !found {
        paths.insert(store_path.to_string());
    }

    Ok(())
}

/// Recursively scan a packages directory for TOML files and harvest their
/// store paths.
pub(super) fn collect_store_paths_from_dir(
    dir: &Path,
    inventory: &mut CacheRootInventory,
) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_store_paths_from_dir(&path, inventory)?;
            continue;
        }
        if path.extension().and_then(|ext| ext.to_str()) != Some("toml") {
            continue;
        }
        const MAX_PACKAGE_TOML_BYTES: usize = 4 * 1024 * 1024;
        let content = crate::fs_io::read_bounded_utf8(&path, MAX_PACKAGE_TOML_BYTES)?;
        let value: TomlValue =
            toml::from_str(&content).with_context(|| format!("parsing {}", path.display()))?;
        collect_store_paths_from_package(&value, inventory);
    }
    Ok(())
}

/// Harvest every cacheable store root from one parsed package TOML document.
pub(super) fn collect_store_paths_from_package(
    value: &TomlValue,
    inventory: &mut CacheRootInventory,
) {
    let Some(versions) = value.get("versions").and_then(TomlValue::as_array) else {
        return;
    };
    for version in versions {
        let Some(platforms) = version.get("platforms").and_then(TomlValue::as_table) else {
            continue;
        };
        for platform in platforms.values() {
            if let Some(path) = platform.get("store_path").and_then(TomlValue::as_str) {
                inventory.roots.insert(path.to_string());
            }
            if let Some(outputs) = platform.get("named_outputs").and_then(TomlValue::as_table) {
                for output in outputs.values() {
                    if let Some(path) = output.get("store_path").and_then(TomlValue::as_str) {
                        inventory.roots.insert(path.to_string());
                    }
                    collect_native_companion_roots(output, inventory);
                }
            }
            if let Some(path) = platform.get("source_drv").and_then(TomlValue::as_str)
                && !path.is_empty()
            {
                inventory.roots.insert(path.to_string());
            }
            if let Some(images) = platform.get("images").and_then(TomlValue::as_array) {
                for image in images {
                    if let Some(path) = image.get("store_path").and_then(TomlValue::as_str) {
                        inventory.roots.insert(path.to_string());
                    }
                    if let Some(path) = image
                        .get("delivery")
                        .and_then(|delivery| delivery.get("artifact_contract"))
                        .and_then(|contract| contract.get("document"))
                        .and_then(|metadata| metadata.get("store_path"))
                        .and_then(TomlValue::as_str)
                        .filter(|path| !path.is_empty())
                    {
                        inventory.roots.insert(path.to_string());
                    }
                    if let Some(path) = image
                        .get("delivery")
                        .and_then(|delivery| delivery.get("artifact_contract"))
                        .and_then(|contract| contract.get("artifacts"))
                        .and_then(|payload| payload.get("store_path"))
                        .and_then(TomlValue::as_str)
                        .filter(|path| !path.is_empty())
                    {
                        inventory.roots.insert(path.to_string());
                    }
                }
            }
            collect_native_companion_roots(platform, inventory);
        }
    }
}

// Native companions are independently authenticated roots, including named
// output envelopes. Keep their bounded source documents directly readable.
pub(super) fn collect_native_companion_roots(
    value: &TomlValue,
    inventory: &mut CacheRootInventory,
) {
    for key in ["deployment", "module_documentation", "qualification"] {
        if let Some(path) = value
            .get(key)
            .and_then(|artifact| artifact.get("store_path"))
            .and_then(TomlValue::as_str)
            .filter(|path| !path.is_empty())
        {
            inventory.roots.insert(path.to_owned());
            inventory.uncompressed.insert(path.to_owned());
        }
    }
}

/// Assert that a store path is valid in the local Nix store.
pub(super) fn check_store_path_valid(path: &str) -> Result<()> {
    let mut command = Command::new("nix-store");
    command.envs(aos_nix_env()).args(["--check-validity", path]);
    let output = run_nix_bounded(
        command,
        Some(NIX_VALIDITY_TIMEOUT),
        MAX_NIX_SMALL_STDOUT_BYTES,
        MAX_NIX_STDERR_BYTES,
        &format!("running nix-store --check-validity {path}"),
    )?;
    if !output.status.success() {
        bail!("registry store path {path} is not present in the local Nix store");
    }
    Ok(())
}

/// Query NAR metadata for one path via `nix path-info --json`.
pub(super) fn query_path_info(path: &str) -> Result<CachePathInfo> {
    let mut command = Command::new("nix");
    command
        .envs(aos_nix_env())
        .args(["path-info", "--json", path]);
    let output = run_nix_bounded(
        command,
        Some(NIX_QUERY_TIMEOUT),
        MAX_NIX_PATH_INFO_STDOUT_BYTES,
        MAX_NIX_STDERR_BYTES,
        &format!("running nix path-info on {path}"),
    )?;
    if !output.status.success() {
        bail!(
            "nix path-info failed for {path}: {}",
            String::from_utf8_lossy(&output.stderr).trim(),
        );
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let json: JsonValue = serde_json::from_str(&stdout)
        .with_context(|| format!("parsing nix path-info JSON for {path}"))?;
    path_info_from_json(path, &json)
}

/// Convert `nix path-info` JSON into [`CachePathInfo`] for `requested_path`.
///
/// Validates that the reported path's hash matches the request, re-roots the
/// path, references, and deriver onto the requested store directory, and
/// drops self-references.
pub(super) fn path_info_from_json(requested_path: &str, json: &JsonValue) -> Result<CachePathInfo> {
    let info = select_path_info(json);
    let store_dir = store_dir_of(requested_path)?;
    let requested_hash = store_hash(requested_path);
    let reported_path = info
        .get("path")
        .and_then(JsonValue::as_str)
        .unwrap_or(requested_path);

    if store_hash(reported_path) != requested_hash {
        bail!("nix path-info returned {reported_path} for requested {requested_path}");
    }

    let nar_hash = info
        .get("narHash")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| anyhow::anyhow!("nix path-info missing narHash for {requested_path}"))?
        .to_string();
    let nar_size = info
        .get("narSize")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| anyhow::anyhow!("nix path-info missing narSize for {requested_path}"))?;
    let path = re_root_store_path(reported_path, &store_dir)?;
    let references = info
        .get("references")
        .and_then(JsonValue::as_array)
        .map(|refs| {
            refs.iter()
                .filter_map(JsonValue::as_str)
                .filter(|reference| store_hash(reference) != requested_hash)
                .map(|reference| re_root_store_path(reference, &store_dir))
                .collect::<Result<Vec<_>>>()
        })
        .transpose()?
        .unwrap_or_default();
    let deriver = info
        .get("deriver")
        .or_else(|| info.get("deriverPath"))
        .and_then(JsonValue::as_str)
        .filter(|deriver| !deriver.is_empty())
        .map(|deriver| re_root_store_path(deriver, &store_dir))
        .transpose()?;

    Ok(CachePathInfo {
        path,
        nar_hash,
        nar_size,
        references,
        deriver,
    })
}

/// Rewrite a store path's directory prefix, keeping its basename.
pub(super) fn re_root_store_path(store_path: &str, store_dir: &str) -> Result<String> {
    let name = basename(store_path);
    if name.is_empty() {
        bail!("store path has no basename: {store_path}");
    }
    Ok(format!("{store_dir}/{name}"))
}

/// Normalize the `nix path-info --json` output shape, which varies across
/// Nix versions: an array of entries, a direct info object, or an object
/// keyed by store path.
pub(super) fn select_path_info(json: &JsonValue) -> JsonValue {
    if let Some(array) = json.as_array() {
        return array.first().cloned().unwrap_or_else(|| json.clone());
    }
    if let Some(object) = json.as_object() {
        if object.contains_key("path")
            || object.contains_key("narHash")
            || object.contains_key("narSize")
        {
            return json.clone();
        }
        return object
            .values()
            .next()
            .cloned()
            .unwrap_or_else(|| json.clone());
    }
    json.clone()
}
