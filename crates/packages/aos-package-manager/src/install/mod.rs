//! User-scope package installation (`apm install`, `apm reinstall`).
//!
//! [`run`] implements the full consumer install pipeline against the active
//! profile:
//!
//! 1. **Resolve** — load registry metadata from the scope's cache and resolve
//!    each requested package to a [`ResolvedClosure`] (root plus transitive
//!    dependencies). With `--no-deps` the closure is pruned to the roots and
//!    the skipped dependencies must already be present in the store.
//! 2. **Guard** — short-circuit when everything is already installed, when a
//!    package is already provided by the system sysroot, or when the
//!    sysroot-lock check finds the closure would diverge from sysroot-pinned
//!    store paths (bypassable via `--ignore-sysroot-lock`).
//! 3. **Download and import** — fetch narinfos for the missing store paths,
//!    print the summary, confirm, download the NARs, verify both the
//!    compressed download hash and the NAR hash, and import into the store.
//!    `--download-only` stops here.
//! 4. **Switch generations** — create the next profile generation, carry
//!    forward GC roots from the previous one (minus obsolete closure members),
//!    write per-path [`InstalledPackageRecord`] records (explicit/held flags are
//!    preserved across reinstalls), build the merged FHS tree, and atomically
//!    switch the profile's `current` link.
//!
//! Image/sysroot installs (`apm image install`) are handled by
//! `aos-image-rollout`. Profile installs handled here can still target the
//! system profile.
//!
//! Submodules:
//! - `plan`: closure resolution, secondary-artifact tracking, and profile-root helpers.
//! - `provenance`: cached provenance, transparency log, and signing-key checks.
//! - `output`: human summaries and JSON result payloads.
//! - `acquire`: shared acquisition helpers.
//! - [`native`]: native deployment module preparation and profile commit.

use std::collections::HashSet;

use anyhow::{Context, Result, ensure};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_deployment_format::inventory::{InstalledPackageRecord, PackageInventoryDetails};
use aos_registry_format::consumer::PackageMeta;

use super::config::ApmConfig;
use super::download::{
    ResolvedDownload, default_engine, fetch_narinfo_closure_for_trust, fetch_narinfos,
    order_resolved_downloads,
};
use super::profile::Profile;
use super::profile::merge::build_generation_fhs_tree;
use super::profile::meta::{delete_meta, list_meta, write_meta};
use super::registry::{RegistrySet, store_path_hash};
use super::resolve::{ResolvedClosure, collect_unique_metas};
use super::store::{create_gc_roots, filter_missing};
use super::sysroot_lock::{self, IgnoreSysrootLock};
use super::verify::verify_downloads;

pub(crate) mod acquire;
pub mod native;
mod output;
mod plan;
mod provenance;

pub use plan::load_registries;
pub(crate) use plan::{
    InstalledFlags, SecondaryArtifactDownload, build_secondary_artifact_download_requests,
    copy_roots_except_hashes, dedupe_download_requests, installed_flags_by_name,
    push_secondary_artifact, verify_secondary_artifact_downloads,
};
pub(crate) use provenance::verify_package_provenance_entries_from_cache_with_policy;

use output::{InstallResultSummary, install_result_json, print_summary};
use plan::{
    build_download_requests, collect_secondary_artifacts, ensure_narinfo_references_present,
    ensure_reinstall_targets_installed, ensure_skipped_dependencies_present,
    installed_flags_by_hash, obsolete_installed_hashes_after_install,
    partition_base_provided_closures, prune_dependency_members,
    requested_closures_already_installed, resolve_install_closures,
};
use provenance::verify_install_provenance_from_cache_with_policy;

#[cfg(test)]
use {
    crate::download::DownloadRequest,
    crate::platform::native_platform,
    aos_nar::info as narinfo,
    output::install_size_summary,
    plan::obsolete_installed_hashes,
    provenance::verify_install_provenance_from_cache,
    std::path::Path,
};

static ENFORCE_SYSROOT_LOCK: IgnoreSysrootLock = IgnoreSysrootLock::Enforce;

/// Configuration options for [`run`].
///
/// Groups the install behavioral switches by name so callers never pass
/// positional boolean flags.
#[derive(Debug, Clone)]
pub struct InstallOptions<'a> {
    /// Restrict resolution to a single named registry.
    pub registry_filter: Option<&'a str>,
    /// Re-resolve and re-download every requested package even if already present.
    pub reinstall: bool,
    /// Require every requested package to already be installed.
    pub require_installed: bool,
    /// Download and verify archives without importing or updating the profile.
    pub download_only: bool,
    /// Skip transitive dependencies (they must already exist in the store).
    pub no_deps: bool,
    /// Plan the install and print the summary without modifying disk or store.
    pub dry_run: bool,
    /// Skip interactive confirmation prompts.
    pub yes: bool,
    /// Policy controlling sysroot-lock divergence checks.
    pub ignore_lock: &'a IgnoreSysrootLock,
}

impl Default for InstallOptions<'_> {
    fn default() -> Self {
        Self {
            registry_filter: None,
            reinstall: false,
            require_installed: false,
            download_only: false,
            no_deps: false,
            dry_run: false,
            yes: false,
            ignore_lock: &ENFORCE_SYSROOT_LOCK,
        }
    }
}

/// Resolved install plan handed from [`plan_install`] to [`acquire_install`]
/// and [`commit_install`].
struct PlannedInstall {
    registries: RegistrySet,
    _profile_guard: Option<crate::profile::ProfileMutationGuard>,
    installed: Vec<InstalledPackageRecord>,
    closures: Vec<ResolvedClosure>,
    secondary_artifacts: Vec<SecondaryArtifactDownload>,
    temporary_roots: Option<aos_deployment::store::temp_roots::TemporaryRoots>,
    trust_roots: Vec<(String, String)>,
    engine: std::sync::Arc<aos_transfer::TransferEngine>,
    resolved: Vec<ResolvedDownload>,
}

#[allow(clippy::large_enum_variant)]
enum InstallPlanOutcome {
    EarlyReturn,
    Ready(PlannedInstall),
}

struct AcquiredInstall {
    downloaded_count: usize,
    imported_count: usize,
    realized_modules: Vec<(String, PackageMeta)>,
}

enum AcquireOutcome {
    DownloadOnlyDone,
    Acquired(AcquiredInstall),
}

/// Run `apm install <packages>`.
///
/// Full pipeline: [`plan_install`] -> [`acquire_install`] ->
/// [`commit_install`] (see the module docs for the step-by-step description).
/// With `options.reinstall` every requested package must already be installed
/// and is re-resolved from its original source registry;
/// `options.require_installed` enforces the same precondition without forcing
/// a re-download decision. In JSON output mode a machine-readable result
/// object is emitted alongside the human output.
///
/// # Errors
///
/// Returns an error when:
///
/// - a requested package cannot be resolved, or (for reinstalls) is not
///   currently installed;
/// - the sysroot-lock check finds un-ignored violations;
/// - `--no-deps` is given but a skipped dependency is missing from the store;
/// - narinfo fetch, NAR download, hash verification, or store import fails;
/// - profile generation creation, metadata writes, FHS-tree construction, or
///   the final generation switch fails;
/// - the user declines the confirmation prompt
///   ([`crate::error::PackageError::UserCancelled`]).
pub async fn run(
    config: &ApmConfig,
    packages: &[String],
    options: &InstallOptions<'_>,
    printer: &Printer,
) -> Result<()> {
    let mut plan = match plan_install(config, packages, options, printer).await? {
        InstallPlanOutcome::EarlyReturn => return Ok(()),
        InstallPlanOutcome::Ready(plan) => plan,
    };

    let acquired = match acquire_install(config, packages, options, &mut plan, printer).await? {
        AcquireOutcome::DownloadOnlyDone => return Ok(()),
        AcquireOutcome::Acquired(acquired) => acquired,
    };

    commit_install(config, packages, options, plan, acquired, printer).await
}

/// Stage 1: load registries, resolve closures, verify provenance and
/// sysroot-lock policy, fetch narinfos, print the plan, and confirm.
async fn plan_install(
    config: &ApmConfig,
    packages: &[String],
    options: &InstallOptions<'_>,
    printer: &Printer,
) -> Result<InstallPlanOutcome> {
    let json_mode = printer.mode() == OutputMode::Json;
    if packages.is_empty() {
        if json_mode {
            printer.json(&serde_json::json!({
                "action": if options.reinstall { "reinstall" } else { "install" },
                "status": "no_packages",
                "requested": [],
            }));
        } else {
            printer.info("No packages specified.");
        }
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
    let mut closures = resolve_install_closures(
        &registries,
        packages,
        options.registry_filter,
        options.reinstall && options.registry_filter.is_none(),
        &installed,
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

    // Base-provided roots need no profile entry, but must not skip other requested packages.
    let provided = partition_base_provided_closures(&mut closures, |closure| {
        let (name, version) = crate::sysroot_info::check_sysroot_containment(&closure.root, config)?;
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
        return Ok(InstallPlanOutcome::EarlyReturn);
    }

    let all_metas = collect_unique_metas(&closures);
    for meta in &all_metas {
        anyhow::ensure!(
            meta.deployment.is_some(),
            "package {}@{} has no native deployment envelope",
            meta.name,
            meta.version
        );
    }
    let secondary_artifacts = collect_secondary_artifacts(&closures)?;
    let mut store_paths: Vec<String> = all_metas.iter().map(|m| m.store_path.clone()).collect();
    store_paths.extend(
        secondary_artifacts
            .iter()
            .map(|artifact| artifact.store_path.clone()),
    );
    let temporary_roots = if !options.dry_run && !options.download_only {
        let mut lease = aos_deployment::store::temp_roots::TemporaryRoots::open(
            &crate::install::native::packaged_path("AOS_NIX_STORE")?,
            &Default::default(),
        )?;
        lease.retain(store_paths.iter().cloned(), &Default::default())?;
        Some(lease)
    } else {
        None
    };
    let missing = if options.reinstall {
        Vec::new()
    } else {
        filter_missing(&store_paths).await?
    };
    if !options.reinstall
        && missing.is_empty()
        && requested_closures_already_installed(&closures, &installed)
    {
        let committed =
            crate::profile::deployment::current_committed_generation(&inspect_profile.path)?
                .context("installed packages have no committed native profile generation")?;
        ensure!(
            inspect_profile
                .current_generation()?
                .is_some_and(|generation| generation.number == committed),
            "installed package pointer differs from committed native profile generation"
        );
        if json_mode {
            printer.json(&install_result_json(&InstallResultSummary {
                status: "current",
                packages,
                closures: &closures,
                options,
                dry_run: false,
                resolved_downloads: &[],
                downloaded: 0,
                imported: 0,
                generation: None,
            }));
        }
        printer.info("All requested packages are already installed. No changes made.");
        return Ok(InstallPlanOutcome::EarlyReturn);
    }

    enforce_sysroot_lock(config, &closures, options.ignore_lock)?;

    let to_download: Vec<&PackageMeta> = if options.reinstall {
        all_metas.clone()
    } else {
        let missing_set: HashSet<&str> = missing.iter().map(|s| s.as_str()).collect();
        all_metas
            .iter()
            .filter(|m| missing_set.contains(m.store_path.as_str()))
            .copied()
            .collect()
    };

    // Trust-graph totality: seed the context from the WHOLE graph closure of
    // each root (every reachable member, including anonymous non-package store
    // paths), so a stripped or partial graph fails loudly and every byte that
    // gets imported is enforced - not just the resolved packages.
    let trust_roots: Vec<(&str, &str)> = closures
        .iter()
        .map(|closure| {
            (
                closure.registry_name.as_str(),
                store_path_hash(&closure.root.store_path),
            )
        })
        .chain(
            secondary_artifacts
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
    let trust_ctx = registries.trust_context_for_roots(&trust_roots);
    trust_ctx.enforce_totality()?;

    let mut requests = build_download_requests(&closures, &to_download, config)?;
    requests.extend(build_secondary_artifact_download_requests(
        &registries,
        &secondary_artifacts,
        &missing,
        options.reinstall,
        config,
    )?);
    dedupe_download_requests(&mut requests);
    let engine = std::sync::Arc::new(default_engine());
    let resolved: Vec<ResolvedDownload> = if requests.is_empty() {
        Vec::new()
    } else if options.no_deps {
        let resolved = fetch_narinfos(
            std::sync::Arc::clone(&engine),
            &requests,
            config.settings.parallel_downloads,
            printer,
        )
        .await?;
        ensure_narinfo_references_present(&resolved).await?;
        order_resolved_downloads(&requests, resolved)?
    } else {
        fetch_narinfo_closure_for_trust(
            std::sync::Arc::clone(&engine),
            &requests,
            config.settings.parallel_downloads,
            printer,
            &trust_ctx,
        )
        .await?
    };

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
        if json_mode {
            printer.json(&install_result_json(&InstallResultSummary {
                status: "planned",
                packages,
                closures: &closures,
                options,
                dry_run: true,
                resolved_downloads: &resolved,
                downloaded: 0,
                imported: 0,
                generation: None,
            }));
        }
        printer.info("Dry run -- no changes made.");
        return Ok(InstallPlanOutcome::EarlyReturn);
    }

    if !options.yes && !config.settings.assume_yes {
        crate::confirm::confirm()?;
    }

    let trust_roots_owned: Vec<(String, String)> = trust_roots
        .iter()
        .map(|(registry, hash)| ((*registry).to_string(), (*hash).to_string()))
        .collect();

    Ok(InstallPlanOutcome::Ready(PlannedInstall {
        registries,
        _profile_guard: profile_guard,
        installed,
        closures,
        secondary_artifacts,
        temporary_roots,
        trust_roots: trust_roots_owned,
        engine,
        resolved,
    }))
}

fn enforce_sysroot_lock(
    config: &ApmConfig,
    closures: &[ResolvedClosure],
    ignore_lock: &IgnoreSysrootLock,
) -> Result<()> {
    if matches!(ignore_lock, IgnoreSysrootLock::All) {
        return Ok(());
    }
    let Some((sysroot_refs, sys_name, sys_version)) =
        sysroot_lock::get_sysroot_references(config)?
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

/// Stage 2: download missing NARs, verify hashes against the trust graph,
/// import into the store (unless `download_only`), and realize native modules.
async fn acquire_install(
    config: &ApmConfig,
    packages: &[String],
    options: &InstallOptions<'_>,
    plan: &mut PlannedInstall,
    printer: &Printer,
) -> Result<AcquireOutcome> {
    let json_mode = printer.mode() == OutputMode::Json;
    let mut downloaded_count = 0;
    let mut imported_count = 0;

    if !plan.resolved.is_empty() {
        printer.step(3, 7, "Downloading packages...");

        let cache_dir = config.nar_cache_path();
        let results = crate::download::download_nars_with_engine(
            std::sync::Arc::clone(&plan.engine),
            &plan.resolved,
            &cache_dir,
            config.settings.parallel_downloads,
            printer,
        )
        .await?;
        downloaded_count = results.len();

        printer.step(4, 7, "Verifying downloads...");
        let trust_root_refs: Vec<(&str, &str)> = plan
            .trust_roots
            .iter()
            .map(|(registry, hash)| (registry.as_str(), hash.as_str()))
            .collect();
        let trust_ctx = plan.registries.trust_context_for_roots(&trust_root_refs);
        verify_downloads(&results, &trust_ctx, printer)?;
        verify_secondary_artifact_downloads(&results, &plan.secondary_artifacts)?;

        if options.download_only {
            native::realize_modules(
                config,
                &plan.registries,
                &plan.closures,
                printer,
                true,
                &mut plan.temporary_roots,
            )
            .await?;
            if json_mode {
                printer.json(&install_result_json(&InstallResultSummary {
                    status: "downloaded",
                    packages,
                    closures: &plan.closures,
                    options,
                    dry_run: false,
                    resolved_downloads: &plan.resolved,
                    downloaded: downloaded_count,
                    imported: 0,
                    generation: None,
                }));
            }
            printer.success(&format!(
                "Downloaded {} NAR(s); no profile changes made.",
                results.len(),
            ));
            return Ok(AcquireOutcome::DownloadOnlyDone);
        }

        printer.step(5, 7, "Importing packages...");
        if let Some(lease) = plan.temporary_roots.as_mut() {
            lease.retain(
                results.iter().map(|result| result.store_path.clone()),
                &Default::default(),
            )?;
        }
        for result in &results {
            crate::store::import_nar(&result.local_path, &result.narinfo)
                .await
                .with_context(|| format!("importing {}", result.store_path))?;
        }
        imported_count = results.len();
    } else {
        printer.info("All packages already in store, skipping download.");
        if options.download_only {
            native::realize_modules(
                config,
                &plan.registries,
                &plan.closures,
                printer,
                true,
                &mut plan.temporary_roots,
            )
            .await?;
            if json_mode {
                printer.json(&install_result_json(&InstallResultSummary {
                    status: "downloaded",
                    packages,
                    closures: &plan.closures,
                    options,
                    dry_run: false,
                    resolved_downloads: &[],
                    downloaded: 0,
                    imported: 0,
                    generation: None,
                }));
            }
            printer.info("Download only -- no profile changes made.");
            return Ok(AcquireOutcome::DownloadOnlyDone);
        }
    }

    let realized_modules = native::realize_modules(
        config,
        &plan.registries,
        &plan.closures,
        printer,
        false,
        &mut plan.temporary_roots,
    )
    .await?;

    Ok(AcquireOutcome::Acquired(AcquiredInstall {
        downloaded_count,
        imported_count,
        realized_modules,
    }))
}

/// Stage 3: assemble the next profile generation, carry forward GC roots and
/// inventory metadata, build the FHS tree, and atomically commit the switch.
async fn commit_install(
    config: &ApmConfig,
    packages: &[String],
    options: &InstallOptions<'_>,
    plan: PlannedInstall,
    acquired: AcquiredInstall,
    printer: &Printer,
) -> Result<()> {
    let json_mode = printer.mode() == OutputMode::Json;
    let PlannedInstall {
        registries,
        _profile_guard,
        installed,
        closures,
        resolved,
        ..
    } = plan;
    let AcquiredInstall {
        downloaded_count,
        imported_count,
        realized_modules,
    } = acquired;

    printer.step(6, 7, "Updating profile...");
    let profile = Profile::open(config.scope)?;
    let prev_gen = profile.current_generation()?;
    let explicit_names: HashSet<&str> = packages.iter().map(|s| s.as_str()).collect();
    let obsolete_hashes =
        obsolete_installed_hashes_after_install(&installed, &explicit_names, &closures)
            .await
            .context("computing post-install profile roots")?;
    let native = native::prepare(
        config,
        &profile,
        &registries,
        &installed,
        &closures,
        &realized_modules,
        &obsolete_hashes,
        None,
    )?;
    let new_gen = profile.new_generation()?;

    if let Some(ref prev) = prev_gen {
        copy_roots_except_hashes(prev, &new_gen, &obsolete_hashes)?;
    }

    let all_closure_metas: Vec<PackageMeta> = closures
        .iter()
        .flat_map(|c| c.closure.iter().cloned())
        .chain(native.additional.iter().map(|(_, meta)| meta.clone()))
        .collect();
    let unique_for_roots: Vec<PackageMeta> = {
        let mut seen = HashSet::new();
        all_closure_metas
            .into_iter()
            .filter(|m| seen.insert(store_path_hash(&m.store_path).to_string()))
            .collect()
    };
    create_gc_roots(&new_gen.path, &unique_for_roots)?;

    let metadata_profile = {
        let selected = native.selected_paths();
        for (hash, path) in new_gen.roots()? {
            if !selected.contains(path.to_str().context("profile root is not UTF-8")?) {
                std::fs::remove_file(new_gen.path.join("usr").join(hash))?;
            }
        }
        let staged = Profile {
            path: new_gen.path.clone(),
            scope: profile.scope,
        };
        for meta in &installed {
            if selected.contains(meta.store_path.as_str()) {
                write_meta(&staged, store_path_hash(&meta.store_path), meta)?;
            }
        }
        staged
    };

    for hash in &obsolete_hashes {
        delete_meta(&metadata_profile, hash)?;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let now_iso = aos_core::time::format_iso8601_utc_signed(now);
    let installed_flags_by_hash = installed_flags_by_hash(&installed);
    let installed_flags_by_name = installed_flags_by_name(&installed);

    let entries = closures
        .iter()
        .flat_map(|closure| {
            closure
                .closure
                .iter()
                .map(|meta| (closure.registry_name.as_str(), meta))
        })
        .chain(
            native
                .additional
                .iter()
                .map(|(registry, meta)| (registry.as_str(), meta)),
        );
    for (registry_name, meta) in entries {
        let hash = store_path_hash(&meta.store_path).to_string();
        let hash_flags = installed_flags_by_hash
            .get(hash.as_str())
            .copied()
            .unwrap_or_default();
        let name_flags = if explicit_names.contains(meta.name.as_str()) {
            installed_flags_by_name
                .get(meta.name.as_str())
                .copied()
                .unwrap_or_default()
        } else {
            InstalledFlags::default()
        };
        let existing_flags = InstalledFlags {
            explicit: hash_flags.explicit || name_flags.explicit,
            held: hash_flags.held || name_flags.held,
        };
        let is_explicit = explicit_names.contains(meta.name.as_str()) || existing_flags.explicit;

        let installed = InstalledPackageRecord {
            store_path: meta.store_path.clone(),
            pushed_at: now,
            pushed_by: "apm".into(),
            expires_at: None,
            is_root: true,
            last_accessed: now,
            access_count: 0,
            apm: Some(PackageInventoryDetails {
                name: meta.name.clone(),
                version: meta.version.clone(),
                explicit: is_explicit,
                registry: registry_name.to_owned(),
                installed_at: now_iso.clone(),
                held: existing_flags.held,
                source_drv: meta.source_drv.clone(),
                source_nar_hash: meta.source_nar_hash.clone(),
                deployment: meta.deployment.clone(),
                module_documentation: meta.module_documentation.clone(),
                qualification: meta.qualification.clone(),
                attestation: meta.attestation.clone(),
            }),
        };

        write_meta(&metadata_profile, &hash, &installed)?;
    }

    build_generation_fhs_tree(&new_gen, printer)?;
    native.commit(&profile, &new_gen)?;

    let committed =
        crate::profile::deployment::committed_generation(&profile.path, new_gen.number)?;
    let startup_pending = &committed.deferred;

    printer.step(7, 7, "Done!");
    let verb = if options.reinstall {
        "Reinstalled"
    } else {
        "Installed"
    };
    let completion = if startup_pending.is_empty() {
        format!(
            "{verb} {} package(s) in generation {}.",
            packages.len(),
            new_gen.number
        )
    } else {
        format!(
            "{verb} files for {} package(s) in generation {}; startup activation pending for {} effect(s).",
            packages.len(),
            new_gen.number,
            startup_pending.len(),
        )
    };
    printer.success(&completion);

    if json_mode {
        let mut result = install_result_json(&InstallResultSummary {
            status: if options.reinstall {
                "reinstalled"
            } else {
                "installed"
            },
            packages,
            closures: &closures,
            options,
            dry_run: false,
            resolved_downloads: &resolved,
            downloaded: downloaded_count,
            imported: imported_count,
            generation: Some(new_gen.number),
        });
        result["startup_pending"] = serde_json::json!(startup_pending);
        printer.json(&result);
    }

    Ok(())
}

#[cfg(test)]
mod tests;
