//! Install closure resolution, secondary-artifact tracking, and profile-root planning helpers.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, ensure};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_deployment_format::inventory::{InstalledPackageRecord, PackageInventoryDetails};
use aos_nar::info as narinfo;
use aos_registry_format::consumer::PackageMeta;

use crate::config::ApmConfig;
use crate::download::{
    DownloadRequest, ResolvedDownload, default_engine, fetch_narinfo_closure_for_trust,
    fetch_narinfos, order_resolved_downloads, reference_store_path, resolve_mirror_chain,
    split_mirror_chain,
};
use crate::platform::native_platform;
use crate::profile::Profile;
use crate::profile::meta::list_meta;
use crate::registry::{RegistrySet, store_path_hash};
use crate::remove::retained_installed_indexes;
use crate::resolve::{ResolvedClosure, collect_unique_metas, resolve_multiple};
use crate::store::{closure_paths, filter_missing};
use crate::sysroot_lock::{self, IgnoreSysrootLock};

use super::native;
use super::output::{
    InstallResultSummary, install_package_json, install_result_json, print_summary,
};
use super::provenance::verify_install_provenance_from_cache_with_policy;
use super::{InstallOptions, InstallPlanOutcome, PlannedInstall};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SecondaryArtifactDownload {
    pub(crate) registry_name: String,
    pub(crate) store_path: String,
    pub(crate) nar_hash: String,
    pub(crate) trust_graph_root: bool,
    pub(crate) requires_empty_references: bool,
}

/// The user-controlled flags carried across reinstalls: whether the package
/// was explicitly installed and whether it is held from upgrades.
#[derive(Clone, Copy, Default)]
pub(crate) struct InstalledFlags {
    pub(crate) explicit: bool,
    pub(crate) held: bool,
}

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

/// Collect authenticated secondary artifacts needed by the resolved closure.
pub(super) fn collect_secondary_artifacts(
    closures: &[ResolvedClosure],
) -> Result<Vec<SecondaryArtifactDownload>> {
    let mut artifacts = Vec::new();
    let mut seen = HashMap::<String, usize>::new();

    for closure in closures {
        for package in &closure.closure {
            for artifact in [&package.deployment, &package.module_documentation]
                .into_iter()
                .flatten()
            {
                artifact.validate()?;
                push_secondary_artifact(
                    &mut artifacts,
                    &mut seen,
                    &closure.registry_name,
                    &artifact.store_path,
                    &artifact.nar_hash,
                    true,
                    false,
                )?;
            }
        }
    }

    Ok(artifacts)
}

pub(crate) fn push_secondary_artifact(
    artifacts: &mut Vec<SecondaryArtifactDownload>,
    seen: &mut HashMap<String, usize>,
    registry_name: &str,
    store_path: &str,
    nar_hash: &str,
    trust_graph_root: bool,
    requires_empty_references: bool,
) -> Result<()> {
    if let Some(previous_index) = seen.get(store_path).copied() {
        let previous = &artifacts[previous_index];
        if previous.nar_hash != nar_hash {
            anyhow::bail!(
                "secondary artifact store path '{}' has conflicting signed NAR hashes",
                store_path
            );
        }
        if previous.trust_graph_root != trust_graph_root
            || previous.requires_empty_references != requires_empty_references
        {
            anyhow::bail!(
                "secondary artifact store path '{}' is declared with incompatible roles",
                store_path
            );
        }
        return Ok(());
    }
    seen.insert(store_path.to_string(), artifacts.len());
    artifacts.push(SecondaryArtifactDownload {
        registry_name: registry_name.to_string(),
        store_path: store_path.to_string(),
        nar_hash: nar_hash.to_string(),
        trust_graph_root,
        requires_empty_references,
    });
    Ok(())
}

pub(crate) fn verify_secondary_artifact_downloads(
    results: &[crate::download::DownloadResult],
    artifacts: &[SecondaryArtifactDownload],
) -> Result<()> {
    let expected = artifacts
        .iter()
        .map(|artifact| (artifact.store_path.as_str(), artifact))
        .collect::<HashMap<_, _>>();

    for result in results {
        let Some(artifact) = expected.get(result.store_path.as_str()) else {
            continue;
        };
        if artifact.requires_empty_references && !result.references.is_empty() {
            anyhow::bail!(
                "secondary artifact '{}' must have an empty reference set",
                result.store_path
            );
        }
        crate::verify::verify_nar_hash_with_compression(
            &result.local_path,
            &artifact.nar_hash,
            &result.compression,
        )
        .with_context(|| format!("verifying signed NAR for {}", result.store_path))?;
    }

    Ok(())
}

/// Build NAR download requests for missing secondary artifacts.
pub(crate) fn build_secondary_artifact_download_requests(
    registries: &RegistrySet,
    artifacts: &[SecondaryArtifactDownload],
    missing_store_paths: &[String],
    download_all: bool,
    config: &ApmConfig,
) -> Result<Vec<DownloadRequest>> {
    let missing = missing_store_paths
        .iter()
        .map(String::as_str)
        .collect::<HashSet<_>>();
    let mut requests = Vec::new();

    for artifact in artifacts {
        if !download_all && !missing.contains(artifact.store_path.as_str()) {
            continue;
        }
        let registry = registries
            .get_registry(&artifact.registry_name)
            .with_context(|| format!("registry '{}' not loaded", artifact.registry_name))?;
        let chain = resolve_mirror_chain(&config.scope.registries_path(), &registry.config);
        requests.push(DownloadRequest {
            store_path: artifact.store_path.clone(),
            mirror_url: chain.first().cloned().unwrap_or_default(),
            fallback_mirrors: chain.into_iter().skip(1).collect(),
        });
    }

    Ok(requests)
}

/// Deduplicate download requests by store path while preserving first-seen order.
pub(crate) fn dedupe_download_requests(requests: &mut Vec<DownloadRequest>) {
    let mut seen = HashSet::new();
    requests.retain(|request| seen.insert(request.store_path.clone()));
}

/// Build `DownloadRequest`s for the missing packages.
///
/// The mirror URL is determined from the registry config that provided
/// each package.
pub(super) fn build_download_requests(
    closures: &[ResolvedClosure],
    to_download: &[&PackageMeta],
    config: &ApmConfig,
) -> Result<Vec<DownloadRequest>> {
    let registries_base = config.scope.registries_path();
    let mirror_map: HashMap<String, Vec<String>> = closures
        .iter()
        .map(|c| {
            let reg_config = config
                .registries
                .iter()
                .find(|(cfg, _)| cfg.name == c.registry_name)
                .map(|(cfg, _)| cfg);
            let chain = if let Some(cfg) = reg_config {
                resolve_mirror_chain(&registries_base, cfg)
            } else {
                vec![format!("https://registry.aos.dev/{}", c.registry_name)]
            };
            (c.registry_name.clone(), chain)
        })
        .collect();

    let mut hash_to_registry: HashMap<String, String> = HashMap::new();
    for closure in closures {
        for meta in &closure.closure {
            let hash = store_path_hash(&meta.store_path).to_string();
            hash_to_registry
                .entry(hash)
                .or_insert_with(|| closure.registry_name.clone());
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

/// Resolve a closure per requested package.
///
/// With `preserve_installed_sources` (a reinstall without an explicit
/// `--registry`), each package is re-resolved from the registry it was
/// originally installed from instead of the highest-priority provider, so a
/// reinstall cannot silently switch a package's source.
pub(super) fn resolve_install_closures(
    registries: &RegistrySet,
    packages: &[String],
    registry_filter: Option<&str>,
    preserve_installed_sources: bool,
    installed: &[InstalledPackageRecord],
) -> Result<Vec<ResolvedClosure>> {
    if !preserve_installed_sources {
        return resolve_multiple(registries, packages, registry_filter);
    }

    let mut closures = Vec::with_capacity(packages.len());
    for package in packages {
        let registry_name = installed_source_registry(package, installed)
            .ok_or_else(|| anyhow::anyhow!("package not installed: {package}"))?;
        let resolved = resolve_multiple(
            registries,
            std::slice::from_ref(package),
            Some(registry_name),
        )
        .with_context(|| format!("resolving package '{package}'"))?;
        closures.extend(resolved);
    }
    Ok(closures)
}

/// The registry an installed package was originally installed from, if any.
fn installed_source_registry<'a>(
    package: &str,
    installed: &'a [InstalledPackageRecord],
) -> Option<&'a str> {
    let mut fallback = None;

    for meta in installed {
        let Some(apm) = meta.apm.as_ref() else {
            continue;
        };
        if apm.name != package {
            continue;
        }

        if apm.explicit {
            return Some(apm.registry.as_str());
        }
        if fallback.is_none() {
            fallback = Some(apm.registry.as_str());
        }
    }

    fallback
}

/// Partition base-provided roots out of `closures` while retaining every other
/// requested root for profile installation.
pub(super) fn partition_base_provided_closures(
    closures: &mut Vec<ResolvedClosure>,
    mut provided_by: impl FnMut(&ResolvedClosure) -> Option<(String, String)>,
) -> Vec<(serde_json::Value, String, String)> {
    let mut provided = Vec::new();
    closures.retain(|closure| {
        let Some((name, version)) = provided_by(closure) else {
            return true;
        };
        provided.push((
            install_package_json(&closure.registry_name, &closure.root, true),
            name,
            version,
        ));
        false
    });
    provided
}

/// Whether the install would be a no-op: every requested root is already
/// installed explicitly *at the same store hash*, and every closure member
/// has an installed-metadata record.
pub(super) fn requested_closures_already_installed(
    closures: &[ResolvedClosure],
    installed: &[InstalledPackageRecord],
) -> bool {
    if closures.is_empty() {
        return false;
    }

    closures.iter().all(|closure| {
        let root_hash = store_path_hash(&closure.root.store_path);
        let root_explicit =
            installed_apm_for_hash(installed, root_hash).is_some_and(|apm| apm.explicit);

        root_explicit
            && closure.closure.iter().all(|meta| {
                installed_apm_for_hash(installed, store_path_hash(&meta.store_path)).is_some()
            })
    })
}

/// Fail with a "package(s) not installed" error when any requested name has
/// no installed-metadata record (reinstall precondition).
pub(super) fn ensure_reinstall_targets_installed(
    packages: &[String],
    installed: &[InstalledPackageRecord],
) -> Result<()> {
    let installed_names: HashSet<&str> = installed
        .iter()
        .filter_map(|meta| meta.apm.as_ref().map(|apm| apm.name.as_str()))
        .collect();
    let missing: Vec<&str> = packages
        .iter()
        .map(String::as_str)
        .filter(|package| !installed_names.contains(package))
        .collect();

    match missing.as_slice() {
        [] => Ok(()),
        [package] => anyhow::bail!("package not installed: {package}"),
        packages => anyhow::bail!("packages not installed: {}", packages.join(", ")),
    }
}

/// Look up the apm metadata record for a store-path hash, if installed.
fn installed_apm_for_hash<'a>(
    installed: &'a [InstalledPackageRecord],
    hash: &str,
) -> Option<&'a PackageInventoryDetails> {
    installed.iter().find_map(|meta| {
        if store_path_hash(&meta.store_path) == hash {
            meta.apm.as_ref()
        } else {
            None
        }
    })
}

/// Index existing explicit/held flags by store-path hash, so an unchanged
/// path keeps its flags when its metadata is rewritten.
pub(super) fn installed_flags_by_hash(
    installed: &[InstalledPackageRecord],
) -> HashMap<&str, InstalledFlags> {
    installed
        .iter()
        .filter_map(|meta| {
            let apm = meta.apm.as_ref()?;
            Some((
                store_path_hash(&meta.store_path),
                InstalledFlags {
                    explicit: apm.explicit,
                    held: apm.held,
                },
            ))
        })
        .collect()
}

/// Index existing explicit/held flags by package name, so a package whose
/// store path changed (reinstall from another registry) still keeps them.
pub(crate) fn installed_flags_by_name(
    installed: &[InstalledPackageRecord],
) -> HashMap<&str, InstalledFlags> {
    let mut flags: HashMap<&str, InstalledFlags> = HashMap::new();

    for meta in installed {
        let Some(apm) = meta.apm.as_ref() else {
            continue;
        };
        let incoming = InstalledFlags {
            explicit: apm.explicit,
            held: apm.held,
        };
        match flags.get(apm.name.as_str()) {
            Some(current) if current.explicit => {}
            Some(_) if !incoming.explicit => {}
            _ => {
                flags.insert(apm.name.as_str(), incoming);
            }
        }
    }

    flags
}

/// `--no-deps`: shrink each closure to just its root package and fix up the
/// total NAR size accordingly.
pub(super) fn prune_dependency_members(closures: &mut [ResolvedClosure]) {
    for closure in closures {
        let root_hash = store_path_hash(&closure.root.store_path).to_string();
        closure
            .closure
            .retain(|meta| store_path_hash(&meta.store_path) == root_hash);

        if closure.closure.is_empty() {
            closure.closure.push(closure.root.clone());
        }

        closure.total_nar_size = closure.closure.iter().map(|m| m.nar_size).sum();
    }
}

/// `--no-deps` safety check against registry metadata: every dependency
/// that would normally be installed must already exist in the local store,
/// otherwise installing only the roots would leave dangling references.
pub(super) async fn ensure_skipped_dependencies_present(
    closures: &[ResolvedClosure],
) -> Result<()> {
    let requested_hashes: HashSet<String> = closures
        .iter()
        .map(|closure| store_path_hash(&closure.root.store_path).to_string())
        .collect();
    let mut seen = HashSet::new();
    let mut skipped = Vec::new();

    for closure in closures {
        for meta in &closure.closure {
            let hash = store_path_hash(&meta.store_path).to_string();
            if requested_hashes.contains(&hash) || !seen.insert(hash) {
                continue;
            }
            skipped.push(meta);
        }
    }

    if skipped.is_empty() {
        return Ok(());
    }

    let store_paths: Vec<String> = skipped.iter().map(|meta| meta.store_path.clone()).collect();
    let missing = filter_missing(&store_paths).await?;
    if missing.is_empty() {
        return Ok(());
    }

    let missing_set: HashSet<&str> = missing.iter().map(|path| path.as_str()).collect();
    let labels: Vec<String> = skipped
        .iter()
        .filter(|meta| missing_set.contains(meta.store_path.as_str()))
        .map(|meta| format!("{} ({})", meta.name, meta.store_path))
        .collect();

    anyhow::bail!(
        "--no-deps requested but dependency store path(s) are missing: {}",
        labels.join(", ")
    );
}

/// `--no-deps` safety check against fetched narinfos: the references the
/// binary cache reports for each root (which can be more current than the
/// registry metadata) must also be present locally before import.
pub(super) async fn ensure_narinfo_references_present(resolved: &[ResolvedDownload]) -> Result<()> {
    let requested_hashes: HashSet<String> = resolved
        .iter()
        .map(|item| narinfo::store_hash(&item.narinfo.store_path).to_string())
        .collect();
    let mut seen = HashSet::new();
    let mut references = Vec::new();

    for item in resolved {
        let parent_hash = narinfo::store_hash(&item.narinfo.store_path);

        for reference in &item.narinfo.references {
            let reference_hash = narinfo::store_hash(reference);
            if reference_hash == parent_hash
                || requested_hashes.contains(reference_hash)
                || !seen.insert(reference_hash.to_string())
            {
                continue;
            }

            references.push(reference_store_path(reference, &item.narinfo.store_path));
        }
    }

    if references.is_empty() {
        return Ok(());
    }

    let missing = filter_missing(&references).await?;
    if missing.is_empty() {
        return Ok(());
    }

    anyhow::bail!(
        "--no-deps requested but dependency store path(s) are missing: {}",
        missing.join(", ")
    );
}

/// Store-path hashes no longer needed after an install or reinstall.
///
/// The new closure is always needed. Live closures of unrelated explicit
/// packages are also needed so their shared implicit dependencies remain
/// rooted. Other APM-installed entries can be dropped from the next
/// generation.
pub(super) async fn obsolete_installed_hashes_after_install(
    installed: &[InstalledPackageRecord],
    explicit_names: &HashSet<&str>,
    closures: &[ResolvedClosure],
) -> Result<HashSet<String>> {
    let mut needed = HashSet::new();
    for closure in closures {
        for meta in &closure.closure {
            needed.insert(store_path_hash(&meta.store_path).to_string());
            if !meta.source_drv.is_empty() {
                needed.insert(store_path_hash(&meta.source_drv).to_string());
            }
        }
    }

    let pending_remove_hashes = hashes_for_installed_names(installed, explicit_names);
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
        if !apm.source_drv.is_empty() {
            needed.insert(store_path_hash(&apm.source_drv).to_string());
        }
    }

    Ok(obsolete_installed_hashes(installed, &needed))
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

/// Copies profile GC-root symlinks into a replacement generation.
///
/// Hashes in `skip_hashes` belong to replaced packages. Existing destination
/// links are preserved.
pub(crate) fn copy_roots_except_hashes(
    from: &crate::profile::Generation,
    to: &crate::profile::Generation,
    skip_hashes: &HashSet<String>,
) -> Result<()> {
    use std::os::unix::fs::symlink;

    for directory in ["usr", "src", "docs", "abilities"] {
        let source = from.path.join(directory);
        let destination = to.path.join(directory);
        std::fs::create_dir_all(&destination)
            .with_context(|| format!("creating {}", destination.display()))?;

        if source.is_dir() {
            for entry in std::fs::read_dir(&source)? {
                let entry = entry?;
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if skip_hashes.contains(name_str.as_ref()) {
                    continue;
                }
                let target = std::fs::read_link(entry.path())?;
                let dest = destination.join(&name);
                if dest.symlink_metadata().is_err() {
                    symlink(&target, &dest).with_context(|| {
                        format!("copying root {} -> {}", dest.display(), target.display())
                    })?;
                }
            }
        }
    }

    Ok(())
}

/// Stage 1: load registries, resolve closures, verify provenance and
/// sysroot-lock policy, fetch narinfos, print the plan, and confirm.
pub(super) async fn plan_install(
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
        return Ok(InstallPlanOutcome::EarlyReturn);
    }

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
