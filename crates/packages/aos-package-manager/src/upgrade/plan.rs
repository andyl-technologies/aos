//! Upgrade candidate detection, closure planning, and obsolescence calculation.

use std::collections::{BTreeSet, HashMap, HashSet};

use anyhow::{Context, Result};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_deployment_format::inventory::InstalledPackageRecord;
use aos_registry_format::consumer::PackageMeta;

use crate::config::ApmConfig;
use crate::download::{
    DownloadRequest, ResolvedDownload, default_engine, fetch_narinfo_closure_for_trust,
    resolve_mirror_chain, split_mirror_chain,
};
use crate::install::{
    SecondaryArtifactDownload, build_secondary_artifact_download_requests,
    dedupe_download_requests, load_registries, push_secondary_artifact,
};
use crate::profile::Profile;
use crate::profile::meta::list_meta;
use crate::registry::{RegistrySet, store_path_hash};
use crate::remove::retained_installed_indexes;
use crate::resolve::{ResolvedClosure, resolve_multiple};
use crate::store::{closure_paths, filter_missing};
use crate::sysroot_lock::{self, IgnoreSysrootLock};

use super::module_upgrade;
use super::output::{print_held_back, print_upgrade_summary, upgrade_result_json};
use super::{PlannedUpgrade, UpgradeCandidate, UpgradePlanOutcome, UpgradeRequest};

pub(super) async fn plan_upgrade(
    request: &UpgradeRequest<'_>,
    printer: &Printer,
) -> Result<UpgradePlanOutcome> {
    printer.step(1, 7, "Loading installed packages...");
    let inspect_profile = Profile::open_readonly(request.config.scope);
    let profile_guard = if !request.dry_run {
        Some(inspect_profile.lock_mutation()?)
    } else {
        None
    };
    if !request.dry_run {
        crate::install::native::recover(&inspect_profile)?;
    }
    let installed = list_meta(&inspect_profile)?;

    printer.step(2, 7, "Loading registries...");
    let registries = load_registries(request.config)?;

    let candidates = find_upgradable(&installed, &registries, request.packages);
    let (to_upgrade, held_back) = filter_held_and_excluded(candidates, &installed, request.exclude);
    let allowed_names =
        module_upgrade::refresh_names(&installed, request.packages, request.exclude);

    if to_upgrade.is_empty() {
        handle_interface_only_upgrade(
            request,
            &inspect_profile,
            &registries,
            &installed,
            &held_back,
            &allowed_names,
            printer,
        )
        .await?;
        return Ok(UpgradePlanOutcome::EarlyReturn);
    }

    if let Some(candidate) = to_upgrade
        .iter()
        .find(|candidate| candidate.new_meta.sysroot)
    {
        anyhow::bail!(
            "'{}' is an operating-system image; use `apm image upgrade`",
            candidate.name
        );
    }

    print_upgrade_summary(&to_upgrade, &held_back, printer);

    printer.step(3, 7, "Resolving dependencies...");
    let (all_new_metas, upgrade_closures, native_closures) =
        resolve_upgrade_closures(&registries, &to_upgrade)?;

    crate::install::verify_package_provenance_entries_from_cache_with_policy(
        request.config,
        upgrade_closures
            .iter()
            .flat_map(|(registry_name, closure)| {
                closure.iter().map(|meta| (registry_name.as_str(), meta))
            }),
    )?;
    let needed_hashes = needed_hashes_after_upgrade(&installed, &to_upgrade, &all_new_metas)
        .await
        .context("computing post-upgrade profile roots")?;
    let obsolete_hashes = obsolete_installed_hashes(&installed, &needed_hashes);
    let mut secondary_artifacts = Vec::new();
    collect_closure_secondary_artifacts(&upgrade_closures, &mut secondary_artifacts)?;

    enforce_upgrade_sysroot_lock(request.config, &upgrade_closures, request.ignore_lock)?;

    let trust_roots_owned = collect_upgrade_trust_roots(&to_upgrade, &secondary_artifacts);
    let trust_root_refs: Vec<(&str, &str)> = trust_roots_owned
        .iter()
        .map(|(registry, hash)| (registry.as_str(), hash.as_str()))
        .collect();
    let trust_ctx = registries.trust_context_for_roots(&trust_root_refs);
    trust_ctx.enforce_totality()?;
    crate::install::native::validate_package_envelopes(&installed, &native_closures)?;

    let (store_paths, temporary_roots) =
        retain_upgrade_temporary_roots(request.dry_run, &all_new_metas, &secondary_artifacts)?;
    let resolved = plan_upgrade_downloads(
        &UpgradeDownloadPlanContext {
            request,
            registries: &registries,
            upgrade_closures: &upgrade_closures,
            all_new_metas: &all_new_metas,
            secondary_artifacts: &secondary_artifacts,
            store_paths: &store_paths,
            trust_ctx: &trust_ctx,
        },
        printer,
    )
    .await?;

    if request.dry_run {
        report_upgrade_dry_run(request, &to_upgrade, &held_back, &resolved, printer);
        return Ok(UpgradePlanOutcome::EarlyReturn);
    }

    if !request.yes && !request.config.settings.assume_yes {
        crate::confirm::confirm()?;
    }

    Ok(UpgradePlanOutcome::Ready(Box::new(PlannedUpgrade {
        inspect_profile,
        _profile_guard: profile_guard,
        installed,
        registries,
        to_upgrade,
        held_back,
        allowed_names,
        all_new_metas,
        upgrade_closures,
        native_closures,
        obsolete_hashes,
        secondary_artifacts,
        temporary_roots,
        trust_roots: trust_roots_owned,
        resolved,
    })))
}

/// Seeds trust-graph totality over every upgraded root and trust-rooted secondary artifact.
fn collect_upgrade_trust_roots(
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

/// Collects all target store paths and retains temporary GC roots for non-dry-run upgrades.
fn retain_upgrade_temporary_roots(
    dry_run: bool,
    all_new_metas: &[PackageMeta],
    secondary_artifacts: &[SecondaryArtifactDownload],
) -> Result<(
    Vec<String>,
    Option<aos_deployment::store::temp_roots::TemporaryRoots>,
)> {
    let mut store_paths: Vec<String> = all_new_metas.iter().map(|m| m.store_path.clone()).collect();
    store_paths.extend(
        secondary_artifacts
            .iter()
            .map(|artifact| artifact.store_path.clone()),
    );
    let temporary_roots = if !dry_run {
        let mut lease = aos_deployment::store::temp_roots::TemporaryRoots::open(
            &crate::install::native::packaged_path("AOS_NIX_STORE")?,
            &Default::default(),
        )?;
        lease.retain(store_paths.iter().cloned(), &Default::default())?;
        Some(lease)
    } else {
        None
    };
    Ok((store_paths, temporary_roots))
}

/// Borrowed planning inputs for resolving missing upgrade downloads.
struct UpgradeDownloadPlanContext<'a> {
    request: &'a UpgradeRequest<'a>,
    registries: &'a RegistrySet,
    upgrade_closures: &'a [(String, Vec<PackageMeta>)],
    all_new_metas: &'a [PackageMeta],
    secondary_artifacts: &'a [SecondaryArtifactDownload],
    store_paths: &'a [String],
    trust_ctx: &'a crate::registry::store::TrustContext<'a>,
}

/// Determines missing store paths and fetches their trusted narinfo closure.
async fn plan_upgrade_downloads(
    ctx: &UpgradeDownloadPlanContext<'_>,
    printer: &Printer,
) -> Result<Vec<ResolvedDownload>> {
    let missing = filter_missing(ctx.store_paths).await?;
    let missing_set: HashSet<&str> = missing.iter().map(|s| s.as_str()).collect();
    let to_download: Vec<&PackageMeta> = ctx
        .all_new_metas
        .iter()
        .filter(|m| missing_set.contains(m.store_path.as_str()))
        .collect();

    let mut requests =
        build_download_requests(ctx.upgrade_closures, &to_download, ctx.request.config)?;
    requests.extend(build_secondary_artifact_download_requests(
        ctx.registries,
        ctx.secondary_artifacts,
        &missing,
        false,
        ctx.request.config,
    )?);
    dedupe_download_requests(&mut requests);

    if requests.is_empty() {
        return Ok(Vec::new());
    }

    printer.step(4, 7, "Planning downloads...");
    let engine = std::sync::Arc::new(default_engine());
    fetch_narinfo_closure_for_trust(
        std::sync::Arc::clone(&engine),
        &requests,
        ctx.request.config.settings.parallel_downloads,
        printer,
        ctx.trust_ctx,
    )
    .await
}

/// Emits dry-run upgrade output in JSON or human-readable form.
fn report_upgrade_dry_run(
    request: &UpgradeRequest<'_>,
    to_upgrade: &[UpgradeCandidate],
    held_back: &[UpgradeCandidate],
    resolved: &[ResolvedDownload],
    printer: &Printer,
) {
    if printer.mode() == OutputMode::Json {
        printer.json(&upgrade_result_json(&super::output::UpgradeResultSummary {
            status: "planned",
            packages: request.packages,
            exclude: request.exclude,
            upgrades: to_upgrade,
            held_back,
            dry_run: true,
            generation: None,
            planned_downloads: resolved,
            downloaded: 0,
            imported: 0,
        }));
    }
    printer.info("Dry run -- no changes made.");
}

async fn handle_interface_only_upgrade(
    request: &UpgradeRequest<'_>,
    inspect_profile: &Profile,
    registries: &RegistrySet,
    installed: &[InstalledPackageRecord],
    held_back: &[UpgradeCandidate],
    allowed_names: &BTreeSet<String>,
    printer: &Printer,
) -> Result<()> {
    let json_mode = printer.mode() == OutputMode::Json;
    let prepared = crate::install::native::prepare_module_upgrade(
        request.config,
        inspect_profile,
        registries,
        installed,
        allowed_names,
        printer,
    )
    .await?;

    if let Some(prepared) = prepared {
        if !held_back.is_empty() {
            print_held_back(held_back, printer);
        }
        printer.info("Compatible interface dependency upgrades are available.");
        let generation = if request.dry_run {
            None
        } else {
            if !request.yes && !request.config.settings.assume_yes {
                crate::confirm::confirm()?;
            }
            let profile = Profile::open(request.config.scope)?;
            Some(module_upgrade::commit(&profile, installed, prepared, printer)?.number)
        };
        if json_mode {
            let mut result = upgrade_result_json(&super::output::UpgradeResultSummary {
                status: if request.dry_run {
                    "planned"
                } else {
                    "upgraded"
                },
                packages: request.packages,
                exclude: request.exclude,
                upgrades: &[],
                held_back,
                dry_run: request.dry_run,
                generation,
                planned_downloads: &[],
                downloaded: 0,
                imported: 0,
            });
            // Companion discovery has its own download accounting; this
            // branch must not report zero downloads as an observed count.
            result
                .as_object_mut()
                .context("upgrade result is not an object")?
                .remove("downloads");
            result["interface_dependencies_changed"] = true.into();
            result["interface_refresh_scope"] = serde_json::to_value(allowed_names)?;
            printer.json(&result);
        }
        if let Some(generation) = generation {
            printer.success(&format!(
                "Upgraded interface dependencies in generation {generation}."
            ));
        } else {
            printer.info("Dry run -- no changes made.");
        }
        return Ok(());
    }

    if !held_back.is_empty() {
        print_held_back(held_back, printer);
    }
    if json_mode {
        let status = if held_back.is_empty() {
            "current"
        } else {
            "held_back"
        };
        printer.json(&upgrade_result_json(&super::output::UpgradeResultSummary {
            status,
            packages: request.packages,
            exclude: request.exclude,
            upgrades: &[],
            held_back,
            dry_run: request.dry_run,
            generation: None,
            planned_downloads: &[],
            downloaded: 0,
            imported: 0,
        }));
    }
    printer.info("All packages are up to date.");
    Ok(())
}

type ResolvedUpgradeClosures = (
    Vec<PackageMeta>,
    Vec<(String, Vec<PackageMeta>)>,
    Vec<ResolvedClosure>,
);

fn resolve_upgrade_closures(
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

fn enforce_upgrade_sysroot_lock(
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
async fn needed_hashes_after_upgrade(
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
pub(super) fn obsolete_installed_hashes(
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
fn build_download_requests(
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

fn collect_closure_secondary_artifacts(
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
