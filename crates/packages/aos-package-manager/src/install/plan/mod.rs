//! Install closure resolution, secondary-artifact tracking, and profile-root planning helpers.

mod closures;
mod downloads;

use std::collections::HashSet;

use anyhow::{Context, Result, ensure};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_format::consumer::PackageMeta;

use crate::config::ApmConfig;
use crate::download::{
    ResolvedDownload, default_engine, fetch_narinfo_closure_for_trust, fetch_narinfos,
    order_resolved_downloads,
};
use crate::platform::native_platform;
use crate::profile::Profile;
use crate::profile::meta::list_meta;
use crate::registry::{RegistrySet, store_path_hash};
use crate::resolve::{ResolvedClosure, collect_unique_metas};
use crate::store::filter_missing;
use crate::sysroot_lock::{self, IgnoreSysrootLock};

use super::native;
use super::output::{InstallResultSummary, install_result_json, print_summary};
use super::provenance::verify_install_provenance_from_cache_with_policy;
use super::{InstallOptions, InstallPlanOutcome, PlannedInstall};

#[cfg(test)]
pub(super) use closures::obsolete_installed_hashes;
pub(crate) use closures::{InstalledFlags, copy_roots_except_hashes, installed_flags_by_name};
pub(super) use closures::{
    ensure_narinfo_references_present, ensure_reinstall_targets_installed,
    ensure_skipped_dependencies_present, installed_flags_by_hash,
    obsolete_installed_hashes_after_install, partition_base_provided_closures,
    prune_dependency_members, requested_closures_already_installed, resolve_install_closures,
};
pub(crate) use downloads::{
    SecondaryArtifactDownload, build_secondary_artifact_download_requests,
    dedupe_download_requests, push_secondary_artifact, verify_secondary_artifact_downloads,
};
pub(super) use downloads::{build_download_requests, collect_secondary_artifacts};

/// Load registries from the config's cache directory.
///
/// # Errors
///
/// Returns an error when enabled registries cannot be read or validated from
/// the cache directory for the native platform.
pub fn load_registries(config: &ApmConfig) -> Result<RegistrySet> {
    let reg_configs = config.enabled_registries();
    RegistrySet::load_for_package_operations(&config.cache_path(), &reg_configs, &native_platform())
}

/// Stage 1: load registries, resolve closures, verify provenance and
/// sysroot-lock policy, fetch narinfos, print the plan, and confirm.
pub(super) async fn plan_install(
    config: &ApmConfig,
    packages: &[String],
    options: &InstallOptions<'_>,
    printer: &Printer,
) -> Result<InstallPlanOutcome> {
    if packages.is_empty() {
        emit_no_packages(options, printer);
        return Ok(InstallPlanOutcome::EarlyReturn);
    }

    printer.step(1, 7, "Loading registries...");
    let registries = load_registries(config)?;

    let inspect_profile = Profile::open_readonly(config.scope);
    let profile_guard = if !options.dry_run && !options.download_only {
        Some(inspect_profile.lock_mutation()?)
    } else {
        None
    };
    if !options.dry_run && !options.download_only {
        native::recover(&inspect_profile)?;
    }
    let installed = list_meta(&inspect_profile)?;
    if options.require_installed || options.reinstall {
        ensure_reinstall_targets_installed(packages, &installed)?;
    }

    printer.step(2, 7, "Resolving dependencies...");
    let Some(closures) =
        resolve_and_verify_closures(config, packages, options, &registries, &installed, printer)
            .await?
    else {
        return Ok(InstallPlanOutcome::EarlyReturn);
    };

    let all_metas = collect_unique_metas(&closures);
    for meta in &all_metas {
        ensure!(
            meta.deployment.is_some(),
            "package {}@{} has no native deployment envelope",
            meta.name,
            meta.version
        );
    }
    let secondary_artifacts = collect_secondary_artifacts(&closures)?;
    let store_paths = collect_required_store_paths(&all_metas, &secondary_artifacts);
    let temporary_roots = retain_temporary_roots(options, &store_paths)?;
    let missing = if options.reinstall {
        Vec::new()
    } else {
        filter_missing(&store_paths).await?
    };

    if !options.reinstall
        && missing.is_empty()
        && requested_closures_already_installed(&closures, &installed)
    {
        verify_and_report_already_installed(
            &inspect_profile,
            packages,
            &closures,
            options,
            printer,
        )?;
        return Ok(InstallPlanOutcome::EarlyReturn);
    }

    enforce_sysroot_lock(config, &closures, options.ignore_lock)?;

    let (trust_roots_owned, engine, resolved) = prepare_trust_and_downloads(
        &DownloadPlanInputs {
            config,
            registries: &registries,
            closures: &closures,
            all_metas: &all_metas,
            secondary_artifacts: &secondary_artifacts,
            missing: &missing,
            options,
        },
        printer,
    )
    .await?;

    print_summary(
        &closures,
        packages,
        &resolved,
        &all_metas,
        options.reinstall,
        options.download_only,
        printer,
    );

    if options.dry_run {
        emit_dry_run_plan(packages, &closures, options, &resolved, printer);
        return Ok(InstallPlanOutcome::EarlyReturn);
    }

    if !options.yes && !config.settings.assume_yes {
        crate::confirm::confirm()?;
    }

    Ok(InstallPlanOutcome::Ready(Box::new(PlannedInstall {
        registries,
        _profile_guard: profile_guard,
        installed,
        closures,
        secondary_artifacts,
        temporary_roots,
        trust_roots: trust_roots_owned,
        engine,
        resolved,
    })))
}

fn emit_no_packages(options: &InstallOptions<'_>, printer: &Printer) {
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": if options.reinstall { "reinstall" } else { "install" },
            "status": "no_packages",
            "requested": [],
        }));
    } else {
        printer.info("No packages specified.");
    }
}

async fn resolve_and_verify_closures(
    config: &ApmConfig,
    packages: &[String],
    options: &InstallOptions<'_>,
    registries: &RegistrySet,
    installed: &[aos_deployment_format::inventory::InstalledPackageRecord],
    printer: &Printer,
) -> Result<Option<Vec<ResolvedClosure>>> {
    let mut closures = resolve_install_closures(
        registries,
        packages,
        options.registry_filter,
        options.reinstall && options.registry_filter.is_none(),
        installed,
    )?;
    // Images have boot and authentication invariants that runtime profiles cannot satisfy.
    if let Some(closure) = closures.iter().find(|closure| closure.root.sysroot) {
        anyhow::bail!(
            "'{}' is an operating-system image; use `apm image install {}`",
            closure.root.name,
            closure.root.name
        );
    }

    if options.no_deps {
        ensure_skipped_dependencies_present(&closures).await?;
        prune_dependency_members(&mut closures);
    }
    verify_install_provenance_from_cache_with_policy(config, &closures)?;

    let json_mode = printer.mode() == OutputMode::Json;
    // Base-provided roots need no profile entry, but must not skip other requested packages.
    let provided = partition_base_provided_closures(&mut closures, |closure| {
        let (name, version) =
            crate::sysroot_info::check_sysroot_containment(&closure.root, config)?;
        if !json_mode {
            printer.info(&format!(
                "{} {} already provided by sysroot {} {}",
                closure.root.name, closure.root.version, name, version,
            ));
        }
        Some((name, version))
    });
    if closures.is_empty() {
        if json_mode && let Some((closure, name, version)) = provided.first() {
            printer.json(&serde_json::json!({
                "action": if options.reinstall { "reinstall" } else { "install" },
                "status": "sysroot_provided",
                "requested": packages,
                "package": closure,
                "sysroot": { "name": name, "version": version },
            }));
        }
        return Ok(None);
    }

    Ok(Some(closures))
}

fn collect_required_store_paths(
    all_metas: &[&PackageMeta],
    secondary_artifacts: &[SecondaryArtifactDownload],
) -> Vec<String> {
    let mut store_paths: Vec<String> = all_metas.iter().map(|m| m.store_path.clone()).collect();
    store_paths.extend(
        secondary_artifacts
            .iter()
            .map(|artifact| artifact.store_path.clone()),
    );
    store_paths
}

fn retain_temporary_roots(
    options: &InstallOptions<'_>,
    store_paths: &[String],
) -> Result<Option<aos_deployment::store::temp_roots::TemporaryRoots>> {
    if options.dry_run || options.download_only {
        return Ok(None);
    }
    let mut lease = aos_deployment::store::temp_roots::TemporaryRoots::open(
        &crate::install::native::packaged_path("AOS_NIX_STORE")?,
        &Default::default(),
    )?;
    lease.retain(store_paths.iter().cloned(), &Default::default())?;
    Ok(Some(lease))
}

fn verify_and_report_already_installed(
    inspect_profile: &Profile,
    packages: &[String],
    closures: &[ResolvedClosure],
    options: &InstallOptions<'_>,
    printer: &Printer,
) -> Result<()> {
    let committed =
        crate::profile::deployment::current_committed_generation(&inspect_profile.path)?
            .context("installed packages have no committed native profile generation")?;
    ensure!(
        inspect_profile
            .current_generation()?
            .is_some_and(|generation| generation.number == committed),
        "installed package pointer differs from committed native profile generation"
    );
    if printer.mode() == OutputMode::Json {
        printer.json(&install_result_json(&InstallResultSummary {
            status: "current",
            packages,
            closures,
            options,
            dry_run: false,
            resolved_downloads: &[],
            downloaded: 0,
            imported: 0,
            generation: None,
        }));
    }
    printer.info("All requested packages are already installed. No changes made.");
    Ok(())
}

struct DownloadPlanInputs<'a> {
    config: &'a ApmConfig,
    registries: &'a RegistrySet,
    closures: &'a [ResolvedClosure],
    all_metas: &'a [&'a PackageMeta],
    secondary_artifacts: &'a [SecondaryArtifactDownload],
    missing: &'a [String],
    options: &'a InstallOptions<'a>,
}

async fn prepare_trust_and_downloads(
    inputs: &DownloadPlanInputs<'_>,
    printer: &Printer,
) -> Result<(
    Vec<(String, String)>,
    std::sync::Arc<aos_transfer::TransferEngine>,
    Vec<ResolvedDownload>,
)> {
    let to_download: Vec<&PackageMeta> = if inputs.options.reinstall {
        inputs.all_metas.to_vec()
    } else {
        let missing_set: HashSet<&str> = inputs.missing.iter().map(|s| s.as_str()).collect();
        inputs
            .all_metas
            .iter()
            .filter(|m| missing_set.contains(m.store_path.as_str()))
            .copied()
            .collect()
    };

    // Trust-graph totality: seed the context from the WHOLE graph closure of
    // each root (every reachable member, including anonymous non-package store
    // paths), so a stripped or partial graph fails loudly and every byte that
    // gets imported is enforced - not just the resolved packages.
    let trust_roots: Vec<(&str, &str)> = inputs
        .closures
        .iter()
        .map(|closure| {
            (
                closure.registry_name.as_str(),
                store_path_hash(&closure.root.store_path),
            )
        })
        .chain(
            inputs
                .secondary_artifacts
                .iter()
                .filter(|artifact| artifact.trust_graph_root)
                .map(|artifact| {
                    (
                        artifact.registry_name.as_str(),
                        store_path_hash(&artifact.store_path),
                    )
                }),
        )
        .collect();
    let trust_ctx = inputs.registries.trust_context_for_roots(&trust_roots);
    trust_ctx.enforce_totality()?;

    let mut requests = build_download_requests(inputs.closures, &to_download, inputs.config)?;
    requests.extend(build_secondary_artifact_download_requests(
        inputs.registries,
        inputs.secondary_artifacts,
        inputs.missing,
        inputs.options.reinstall,
        inputs.config,
    )?);
    dedupe_download_requests(&mut requests);
    let engine = std::sync::Arc::new(default_engine());
    let resolved: Vec<ResolvedDownload> = if requests.is_empty() {
        Vec::new()
    } else if inputs.options.no_deps {
        let resolved = fetch_narinfos(
            std::sync::Arc::clone(&engine),
            &requests,
            inputs.config.settings.parallel_downloads,
            printer,
        )
        .await?;
        ensure_narinfo_references_present(&resolved).await?;
        order_resolved_downloads(&requests, resolved)?
    } else {
        fetch_narinfo_closure_for_trust(
            std::sync::Arc::clone(&engine),
            &requests,
            inputs.config.settings.parallel_downloads,
            printer,
            &trust_ctx,
        )
        .await?
    };

    let trust_roots_owned: Vec<(String, String)> = trust_roots
        .iter()
        .map(|(registry, hash)| ((*registry).to_string(), (*hash).to_string()))
        .collect();
    Ok((trust_roots_owned, engine, resolved))
}

fn emit_dry_run_plan(
    packages: &[String],
    closures: &[ResolvedClosure],
    options: &InstallOptions<'_>,
    resolved: &[ResolvedDownload],
    printer: &Printer,
) {
    if printer.mode() == OutputMode::Json {
        printer.json(&install_result_json(&InstallResultSummary {
            status: "planned",
            packages,
            closures,
            options,
            dry_run: true,
            resolved_downloads: resolved,
            downloaded: 0,
            imported: 0,
            generation: None,
        }));
    }
    printer.info("Dry run -- no changes made.");
}

fn enforce_sysroot_lock(
    config: &ApmConfig,
    closures: &[ResolvedClosure],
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
    for closure in closures {
        let pkg_refs: Vec<String> = closure
            .closure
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
