//! In-place drift detection and atomic refresh for `native-inventory.json`.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context as _, Result, bail};

use super::super::NATIVE_INVENTORY_REL_PATH;
use super::super::nix_recipe::{parse_nix_backports, read_nix_literal_version};
use super::super::snapshot::atomic_write_file;
use super::{
    InventoryDriftChange, InventoryRefreshReport, load_cargo_lock_packages, load_native_inventory,
    resolve_repo_relative_path, sha256_file_hex,
};

/// Recomputes native component versions and patch hashes from recipes in `repo`.
///
/// When `check_only` is `false` and drift is found, writes the refreshed file
/// atomically back to `security/advisories/native-inventory.json`.
///
/// # Errors
///
/// Returns an error if the inventory or any referenced recipe/lock/patch file
/// cannot be read or parsed, or if atomic writeback fails.
pub fn refresh_native_inventory(repo: &Path, check_only: bool) -> Result<InventoryRefreshReport> {
    let (mut inventory, _) = load_native_inventory(repo)?;
    let mut lock_cache = BTreeMap::new();
    let mut changes = Vec::new();
    let mut warnings = Vec::new();

    for component in &mut inventory.components {
        let mut recipe_path = None;
        match component.kind.as_str() {
            "nix-literal" => {
                let path = component
                    .path
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("{} is missing path", component.name))?;
                let field = component
                    .field
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("{} is missing field", component.name))?;
                let occurrence = component.occurrence.unwrap_or(1);
                let (observed, resolved) = read_nix_literal_version(repo, path, field, occurrence)?;
                if observed != component.version {
                    changes.push(InventoryDriftChange {
                        component: component.name.clone(),
                        field: "version".to_string(),
                        previous: component.version.clone(),
                        observed: observed.clone(),
                    });
                    component.version = observed;
                }
                recipe_path = Some(resolved);
            }
            "cargo-package" => {
                let lock = component
                    .lock
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("{} is missing lock", component.name))?;
                let package = component
                    .package
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("{} is missing package", component.name))?;
                let current_pkg_ver = component.package_version.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("{} is missing package_version", component.name)
                })?;
                if !lock_cache.contains_key(lock) {
                    lock_cache.insert(lock.to_string(), load_cargo_lock_packages(repo, lock)?);
                }
                let versions = lock_cache
                    .get(lock)
                    .and_then(|pkgs| pkgs.get(package))
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "native component {} package {package} is absent from {lock}",
                            component.name
                        )
                    })?;
                if !versions.iter().any(|v| v == current_pkg_ver) {
                    if versions.len() != 1 {
                        bail!(
                            "native component {} package {package} has multiple versions in {lock} ({}); resolve manually",
                            component.name,
                            versions.join(", ")
                        );
                    }
                    let observed_pkg_ver = versions[0].clone();
                    let derived_version = derive_upstream_version(
                        &component.version,
                        current_pkg_ver,
                        &observed_pkg_ver,
                    );
                    changes.push(InventoryDriftChange {
                        component: component.name.clone(),
                        field: "package_version".to_string(),
                        previous: current_pkg_ver.to_string(),
                        observed: observed_pkg_ver.clone(),
                    });
                    component.package_version = Some(observed_pkg_ver);
                    if let Some(new_ver) = derived_version {
                        if new_ver != component.version {
                            changes.push(InventoryDriftChange {
                                component: component.name.clone(),
                                field: "version".to_string(),
                                previous: component.version.clone(),
                                observed: new_ver.clone(),
                            });
                            component.version = new_ver;
                        }
                    } else {
                        warnings.push(format!(
                            "could not automatically derive upstream version for {}; review component.version manually",
                            component.name
                        ));
                    }
                }
            }
            other => bail!(
                "native component {} has unsupported kind {other:?}",
                component.name
            ),
        }

        let recipe_backports = recipe_path
            .as_deref()
            .map(|path| parse_nix_backports(path, repo))
            .transpose()?
            .unwrap_or_default();

        for patch in &mut component.patches {
            let recipe_entry = recipe_backports.get(&patch.identity);
            let patch_file = if let Some(declared_path) = patch.path.as_deref() {
                resolve_repo_relative_path(
                    repo,
                    declared_path,
                    &format!(
                        "native component {} patch {}.path",
                        component.name, patch.identity
                    ),
                )?
            } else if let Some(backport) = recipe_entry {
                changes.push(InventoryDriftChange {
                    component: component.name.clone(),
                    field: format!("patches[{}].path", patch.identity),
                    previous: "<omitted>".to_string(),
                    observed: backport.relative_path.clone(),
                });
                patch.path = Some(backport.relative_path.clone());
                backport.file.clone()
            } else {
                bail!(
                    "native component {} patch {} cannot be resolved to a patch file",
                    component.name,
                    patch.identity
                );
            };

            if !patch_file.is_file() {
                bail!(
                    "native component {} patch {} file is missing: {}",
                    component.name,
                    patch.identity,
                    patch_file.display()
                );
            }
            let observed_hash = sha256_file_hex(&patch_file)?;
            if observed_hash != patch.sha256 {
                changes.push(InventoryDriftChange {
                    component: component.name.clone(),
                    field: format!("patches[{}].sha256", patch.identity),
                    previous: patch.sha256.clone(),
                    observed: observed_hash.clone(),
                });
                patch.sha256 = observed_hash;
            }
        }
    }

    let drifted = !changes.is_empty();
    let updated = if drifted && !check_only {
        let mut rendered = serde_json::to_string_pretty(&inventory)
            .context("serializing refreshed native-inventory.json")?;
        rendered.push('\n');
        atomic_write_file(&repo.join(NATIVE_INVENTORY_REL_PATH), rendered.as_bytes())?;
        true
    } else {
        false
    };

    Ok(InventoryRefreshReport {
        check_only,
        drifted,
        updated,
        changes,
        warnings,
    })
}

fn derive_upstream_version(
    previous_version: &str,
    previous_pkg_version: &str,
    observed_pkg_version: &str,
) -> Option<String> {
    if previous_pkg_version == previous_version {
        return Some(observed_pkg_version.to_string());
    }
    let (_, prev_meta) = previous_pkg_version.split_once('+')?;
    let (_, obs_meta) = observed_pkg_version.split_once('+')?;
    let prefix = prev_meta.strip_suffix(previous_version)?;
    obs_meta.strip_prefix(prefix).map(str::to_string)
}
