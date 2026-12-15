//! Upgrade planning orchestration, interface-only upgrade handling, and
//! download closure planning.
//!
//! Candidate detection, closure resolution, sysroot-lock enforcement, and
//! obsolescence calculation live in [`selection`].

mod selection;

use std::collections::{BTreeSet, HashSet};

use anyhow::{Context, Result};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_deployment_format::inventory::InstalledPackageRecord;
use aos_registry_format::consumer::PackageMeta;

use crate::download::{ResolvedDownload, default_engine, fetch_narinfo_closure_for_trust};
use crate::install::{
    SecondaryArtifactDownload, build_secondary_artifact_download_requests,
    dedupe_download_requests, load_registries,
};
use crate::profile::Profile;
use crate::profile::meta::list_meta;
use crate::registry::RegistrySet;
use crate::store::filter_missing;

use super::module_upgrade;
use super::output::{print_held_back, print_upgrade_summary, upgrade_result_json};
use super::{PlannedUpgrade, UpgradeCandidate, UpgradePlanOutcome, UpgradeRequest};

pub use selection::{filter_held_and_excluded, find_upgradable};
pub(super) use selection::obsolete_installed_hashes;

use selection::{
    build_download_requests, collect_closure_secondary_artifacts, collect_upgrade_trust_roots,
    enforce_upgrade_sysroot_lock, needed_hashes_after_upgrade, resolve_upgrade_closures,
};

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
