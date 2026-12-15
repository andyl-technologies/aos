//! Upgrade candidate selection, closure resolution, sysroot-lock checks,
//! obsolescence calculation, and download request assembly.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result};
use aos_deployment_format::inventory::InstalledPackageRecord;
use aos_registry_format::consumer::PackageMeta;

use crate::config::ApmConfig;
use crate::download::{DownloadRequest, resolve_mirror_chain, split_mirror_chain};
use crate::install::{SecondaryArtifactDownload, push_secondary_artifact};
use crate::registry::{RegistrySet, store_path_hash};
use crate::remove::retained_installed_indexes;
use crate::resolve::{ResolvedClosure, resolve_multiple};
use crate::store::closure_paths;
use crate::sysroot_lock::{self, IgnoreSysrootLock};

use super::super::UpgradeCandidate;

pub(super) type ResolvedUpgradeClosures = (
    Vec<PackageMeta>,
    Vec<(String, Vec<PackageMeta>)>,
    Vec<ResolvedClosure>,
);

/// Seeds trust-graph totality over every upgraded root and trust-rooted secondary artifact.
pub(super) fn collect_upgrade_trust_roots(
    to_upgrade: &[UpgradeCandidate],
    secondary_artifacts: &[SecondaryArtifactDownload],
) -> Vec<(String, String)> {
    to_upgrade
        .iter()
        .map(|c| {
            (
                c.registry.clone(),
                store_path_hash(&c.new_meta.store_path).to_string(),
            )
        })
        .chain(
            secondary_artifacts
                .iter()
                .filter(|artifact| artifact.trust_graph_root)
                .map(|artifact| {
                    (
                        artifact.registry_name.clone(),
                        store_path_hash(&artifact.store_path).to_string(),
                    )
                }),
        )
        .collect()
}

pub(super) fn resolve_upgrade_closures(
    registries: &RegistrySet,
    to_upgrade: &[UpgradeCandidate],
) -> Result<ResolvedUpgradeClosures> {
    let mut all_new_metas: Vec<PackageMeta> = Vec::new();
    let mut upgrade_closures: Vec<(String, Vec<PackageMeta>)> = Vec::new();
    let mut native_closures = Vec::new();

    for candidate in to_upgrade {
        let closures = resolve_multiple(
            registries,
            std::slice::from_ref(&candidate.name),
            Some(&candidate.registry),
        )
        .with_context(|| format!("resolving upgrade for '{}'", candidate.name))?;
        for closure in closures {
            for meta in &closure.closure {
                let hash = store_path_hash(&meta.store_path).to_string();
                if !all_new_metas
                    .iter()
                    .any(|m| store_path_hash(&m.store_path) == hash)
                {
                    all_new_metas.push(meta.clone());
                }
            }
            upgrade_closures.push((closure.registry_name.clone(), closure.closure.clone()));
            native_closures.push(closure);
        }
    }

    Ok((all_new_metas, upgrade_closures, native_closures))
}

pub(super) fn enforce_upgrade_sysroot_lock(
    config: &ApmConfig,
    upgrade_closures: &[(String, Vec<PackageMeta>)],
    ignore_lock: &IgnoreSysrootLock,
) -> Result<()> {
    if matches!(ignore_lock, IgnoreSysrootLock::All) {
        return Ok(());
    }
    let Some((sysroot_refs, sys_name, sys_version)) = sysroot_lock::get_sysroot_references(config)?
    else {
        return Ok(());
    };
    let lookup = sysroot_lock::build_registry_lookup(config)?;
    for (_reg_name, closure_metas) in upgrade_closures {
        let pkg_refs: Vec<String> = closure_metas
            .iter()
            .map(|m| store_path_hash(&m.store_path).to_string())
            .collect();

        let violations = sysroot_lock::check_sysroot_lock(&sysroot_refs, &pkg_refs, &lookup);
        let remaining = ignore_lock.filter(violations);
        if !remaining.is_empty() {
            let msg = sysroot_lock::format_violation_error(&remaining, &sys_name, &sys_version);
            anyhow::bail!(msg);
        }
    }
    Ok(())
}

/// Compare installed packages against registries to find upgradable ones.
///
/// A package is upgradable when:
/// 1. It has apm metadata (was installed via apm)
/// 2. The registry has an entry for the same name
/// 3. The registry entry has a DIFFERENT store path hash (new version/rebuild)
///
/// If `filter` is non-empty, only check those package names.
pub fn find_upgradable(
    installed: &[InstalledPackageRecord],
    registries: &RegistrySet,
    filter: &[String],
) -> Vec<UpgradeCandidate> {
    let mut candidates = Vec::new();
    for meta in installed {
        let Some(apm) = &meta.apm else { continue };
        if !apm.explicit {
            continue;
        }

        // If filter is non-empty, skip packages not in filter.
        if !filter.is_empty() && !filter.iter().any(|f| f == &apm.name) {
            continue;
        }

        // Look up in registry (same registry as original install).
        let Some(reg) = registries.get_registry(&apm.registry) else {
            continue;
        };
        let Some(reg_meta) = reg.get(&apm.name) else {
            continue;
        };

        // Compare store path hashes -- different hash means new version/rebuild.
        let old_hash = store_path_hash(&meta.store_path);
        let new_hash = store_path_hash(&reg_meta.store_path);
        if old_hash != new_hash {
            candidates.push(UpgradeCandidate {
                name: apm.name.clone(),
                old_version: apm.version.clone(),
                new_version: reg_meta.version.clone(),
                old_store_hash: old_hash.to_string(),
                new_meta: reg_meta.clone(),
                registry: apm.registry.clone(),
            });
        }
    }
    candidates
}

/// Filter out held and excluded packages from upgrade candidates.
///
/// Returns `(to_upgrade, held_back)` where `held_back` includes both
/// held packages and explicitly excluded ones.
pub fn filter_held_and_excluded(
    candidates: Vec<UpgradeCandidate>,
    installed: &[InstalledPackageRecord],
    exclude: &[String],
) -> (Vec<UpgradeCandidate>, Vec<UpgradeCandidate>) {
    let held_names: HashSet<String> = installed
        .iter()
        .filter_map(|m| m.apm.as_ref())
        .filter(|a| a.held)
        .map(|a| a.name.clone())
        .collect();

    let exclude_set: HashSet<&str> = exclude.iter().map(|s| s.as_str()).collect();

    let mut to_upgrade = Vec::new();
    let mut held_back = Vec::new();

    for c in candidates {
        if held_names.contains(&c.name) || exclude_set.contains(c.name.as_str()) {
            held_back.push(c);
        } else {
            to_upgrade.push(c);
        }
    }

    (to_upgrade, held_back)
}

/// Compute the set of store-path hashes the profile still needs after the
/// upgrade: every new closure member plus the live closures of all explicit
/// packages that are not being upgraded.
pub(super) async fn needed_hashes_after_upgrade(
    installed: &[InstalledPackageRecord],
    to_upgrade: &[UpgradeCandidate],
    new_metas: &[PackageMeta],
) -> Result<HashSet<String>> {
    let mut needed: HashSet<String> = new_metas
        .iter()
        .map(|meta| store_path_hash(&meta.store_path).to_string())
        .collect();
    let upgraded_names: HashSet<&str> = to_upgrade.iter().map(|c| c.name.as_str()).collect();
    let pending_remove_hashes = hashes_for_installed_names(installed, &upgraded_names);

    for index in retained_installed_indexes(installed, &pending_remove_hashes) {
        let meta = &installed[index];
        let Some(apm) = meta.apm.as_ref() else {
            continue;
        };

        for path in closure_paths(&meta.store_path)
            .await
            .with_context(|| format!("querying closure for installed package {}", apm.name))?
        {
            needed.insert(store_path_hash(&path).to_string());
        }
    }

    Ok(needed)
}

fn hashes_for_installed_names(
    installed: &[InstalledPackageRecord],
    names: &HashSet<&str>,
) -> HashSet<String> {
    installed
        .iter()
        .filter_map(|meta| {
            let apm = meta.apm.as_ref()?;
            names
                .contains(apm.name.as_str())
                .then(|| store_path_hash(&meta.store_path).to_string())
        })
        .collect()
}

/// Hashes of every root owned by installed entries absent from the needed set.
pub(in crate::upgrade) fn obsolete_installed_hashes(
    installed: &[InstalledPackageRecord],
    needed_hashes: &HashSet<String>,
) -> HashSet<String> {
    let mut hashes = HashSet::new();
    for meta in installed {
        let Some(apm) = meta.apm.as_ref() else {
            continue;
        };

        let hash = store_path_hash(&meta.store_path).to_string();
        if needed_hashes.contains(&hash) {
            continue;
        }

        hashes.insert(hash);
        if !apm.source_drv.is_empty() {
            hashes.insert(store_path_hash(&apm.source_drv).to_string());
        }
    }
    hashes
}

/// Build download requests for the upgraded packages.
pub(super) fn build_download_requests(
    closures: &[(String, Vec<PackageMeta>)],
    to_download: &[&PackageMeta],
    config: &ApmConfig,
) -> Result<Vec<DownloadRequest>> {
    // Build a map of registry_name -> mirror chain (primary + fallbacks).
    let registries_base = config.scope.registries_path();
    let mirror_map: HashMap<String, Vec<String>> = closures
        .iter()
        .map(|(registry_name, _)| {
            let reg_config = config
                .registries
                .iter()
                .find(|(cfg, _)| cfg.name == *registry_name)
                .map(|(cfg, _)| cfg);
            let chain = if let Some(cfg) = reg_config {
                resolve_mirror_chain(&registries_base, cfg)
            } else {
                vec![format!("https://registry.aos.dev/{}", registry_name)]
            };
            (registry_name.clone(), chain)
        })
        .collect();

    // Build a map of store_path_hash -> registry_name.
    let mut hash_to_registry: HashMap<String, String> = HashMap::new();
    for (registry_name, closure) in closures {
        for meta in closure {
            let hash = store_path_hash(&meta.store_path).to_string();
            hash_to_registry
                .entry(hash)
                .or_insert_with(|| registry_name.clone());
        }
    }

    let mut requests = Vec::with_capacity(to_download.len());
    for meta in to_download {
        let hash = store_path_hash(&meta.store_path).to_string();
        let registry_name = hash_to_registry
            .get(&hash)
            .context("internal error: missing registry for package")?;
        let chain = mirror_map
            .get(registry_name)
            .context("internal error: missing mirror for registry")?;
        let (mirror_url, fallback_mirrors) = split_mirror_chain(chain);

        requests.push(DownloadRequest {
            store_path: meta.store_path.clone(),
            mirror_url,
            fallback_mirrors,
        });
    }

    Ok(requests)
}

pub(super) fn collect_closure_secondary_artifacts(
    closures: &[(String, Vec<PackageMeta>)],
    artifacts: &mut Vec<SecondaryArtifactDownload>,
) -> Result<()> {
    let mut seen = artifacts
        .iter()
        .enumerate()
        .map(|(index, artifact)| (artifact.store_path.clone(), index))
        .collect::<HashMap<_, _>>();
    for (registry_name, packages) in closures {
        for package in packages {
            for artifact in [&package.deployment, &package.module_documentation]
                .into_iter()
                .flatten()
            {
                push_secondary_artifact(
                    artifacts,
                    &mut seen,
                    registry_name,
                    &artifact.store_path,
                    &artifact.nar_hash,
                    true,
                    false,
                )?;
            }
        }
    }
    Ok(())
}
