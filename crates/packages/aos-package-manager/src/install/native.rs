//! Native evaluation and transaction publication for signed registry installs.

pub(crate) mod configuration;
mod discovery;
mod module_upgrade;

#[cfg(test)]
use module_upgrade::module_selection_changed;
pub(crate) use module_upgrade::{prepare_module_upgrade, realize_module_upgrades};

use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};

use crate::native_deployment::EvaluationInputs;
use crate::native_registry::{NativeRegistry, VerifiedRegistryRoots};
use crate::profile::deployment::ProfileDeployment;
use crate::profile::{Generation, Profile};
use crate::resolve::ResolvedClosure;
use aos_deployment::evaluation::Evaluation;
use aos_deployment::retention::ArtifactAdmission;
use aos_deployment::retention::NixStore;
use aos_deployment::transaction::journal_limits;
use aos_deployment_format::input::EvaluationInput;
use aos_deployment_format::inventory::InstalledPackageRecord;
use aos_deployment_format::model::Deployment;
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::{RegistrySet, store_path_hash};
use aos_registry_format::consumer::PackageMeta;

/// Realizes pinned module companions before invoking the pure package resolver.
///
/// Exact admitted catalogs from the current profile satisfy runtime bindings
/// even when their original registry is no longer configured.
///
/// # Errors
/// Returns an error for invalid retained native context, unresolved authenticated
/// companions, failed transport or artifact admission, or cancellation.
pub(crate) async fn realize_modules(
    config: &ApmConfig,
    registries: &RegistrySet,
    closures: &[ResolvedClosure],
    printer: &aos_cli_ui::output::Printer,
    download_only: bool,
    temporary_roots: &mut Option<aos_deployment::store::temp_roots::TemporaryRoots>,
) -> Result<Vec<(String, PackageMeta)>> {
    let profile = Profile::open_readonly(config.scope);
    let retained_artifacts = match discovery::RetainedDiscovery::read(&profile)? {
        Some(retained) => {
            let installed = crate::profile::meta::list_meta(&profile)?;
            retained.authenticate(registries, &installed)?.artifacts
        }
        None => Vec::new(),
    };
    discover_modules(
        config,
        registries,
        closures,
        &[],
        &retained_artifacts,
        printer,
        download_only,
        temporary_roots,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn discover_modules(
    config: &ApmConfig,
    registries: &RegistrySet,
    closures: &[ResolvedClosure],
    original_envelopes: &[aos_deployment_format::model::Envelope],
    retained_artifacts: &[aos_deployment_format::model::Artifact],
    printer: &aos_cli_ui::output::Printer,
    download_only: bool,
    temporary_roots: &mut Option<aos_deployment::store::temp_roots::TemporaryRoots>,
) -> Result<Vec<(String, PackageMeta)>> {
    let mut pending = closures
        .iter()
        .flat_map(|closure| {
            closure.closure.iter().filter_map(|meta| {
                meta.deployment
                    .as_ref()
                    .map(|_| (closure.registry_name.clone(), meta.clone()))
            })
        })
        .collect::<Vec<_>>();
    let required = pending
        .iter()
        .map(|(_, meta)| {
            (
                meta.name.clone(),
                meta.version.clone(),
                meta.store_path.clone(),
            )
        })
        .collect::<BTreeSet<_>>();
    let mut unavailable = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut discovered = Vec::new();
    let mut original_envelopes = original_envelopes.to_vec();
    while !pending.is_empty() || !original_envelopes.is_empty() {
        let (envelope, requester_key, required_requester) =
            if let Some(envelope) = original_envelopes.pop() {
                let key = (
                    envelope.package.name.clone(),
                    envelope.package.version.clone(),
                    envelope.package.canonical_catalog().path,
                );
                (envelope, key, true)
            } else {
                let (registry_name, meta) = pending.pop().context("discovery queue is empty")?;
                if !seen.insert((
                    meta.name.clone(),
                    meta.version.clone(),
                    meta.store_path.clone(),
                )) {
                    continue;
                }
                ensure!(
                    seen.len() <= 16_384,
                    "native module companion closure exceeds its bound"
                );
                let artifact = meta
                    .deployment
                    .as_ref()
                    .context("native companion has no envelope")?;
                let envelope = if download_only {
                    let results = realize_companions(
                        config,
                        registries,
                        &registry_name,
                        &meta,
                        printer,
                        true,
                        temporary_roots,
                    )
                    .await?;
                    cached_envelope(artifact, &meta, &results)?
                } else {
                    aos_deployment::artifact::read_envelope(
                        artifact,
                        &meta.name,
                        &meta.version,
                        &meta.platform,
                    )?
                };
                envelope.verify_catalog_resolution(
                    meta.version_requirement.as_deref(),
                    meta.os_version.as_deref(),
                    &meta.module_dependencies,
                )?;
                let requester_key = (
                    meta.name.clone(),
                    meta.version.clone(),
                    meta.store_path.clone(),
                );
                let required_requester = required.contains(&requester_key);
                (envelope, requester_key, required_requester)
            };
        for dependency in envelope.module_dependencies {
            let source = dependency.seed();
            let candidates = registries
                .all_versions(&source.name)
                .into_iter()
                .filter(|(registry, meta)| {
                    registry.release_trust().is_some()
                        && registry.store_map().is_present()
                        && (dependency.is_ranged() || meta.version == source.version)
                        && meta.deployment.is_some()
                })
                .map(|(registry, meta)| (registry.config.name.clone(), meta.clone()))
                .collect::<Vec<_>>();
            let mut selected = None;
            let mut selected_envelope = None;
            for (registry_name, meta) in candidates {
                if dependency.is_ranged() {
                    let mut catalog_source = source.clone();
                    catalog_source.version = meta.version.clone();
                    if !dependency.accepts(&catalog_source, &meta.version)? {
                        continue;
                    }
                }
                let results = realize_companions(
                    config,
                    registries,
                    &registry_name,
                    &meta,
                    printer,
                    download_only,
                    temporary_roots,
                )
                .await?;
                let artifact = meta
                    .deployment
                    .as_ref()
                    .context("native dependency has no envelope")?;
                let candidate = if download_only {
                    cached_envelope(artifact, &meta, &results)?
                } else {
                    aos_deployment::artifact::read_envelope(
                        artifact,
                        &meta.name,
                        &meta.version,
                        &meta.platform,
                    )?
                };
                candidate.verify_catalog_resolution(
                    meta.version_requirement.as_deref(),
                    meta.os_version.as_deref(),
                    &meta.module_dependencies,
                )?;
                let compatible = match &candidate.module {
                    Some(module) => dependency.accepts(module, &candidate.package.version)?,
                    None => false,
                };
                if compatible {
                    if dependency.is_ranged() {
                        discovered.push((registry_name.clone(), meta.clone()));
                        pending.push((registry_name, meta));
                        continue;
                    }
                    if let Some(previous) = &selected_envelope {
                        ensure!(
                            crate::native_registry::same_package_context(previous, &candidate),
                            "pinned native module source has ambiguous authenticated artifact contexts"
                        );
                    } else {
                        selected_envelope = Some(candidate);
                        selected = Some((registry_name, meta));
                    }
                }
            }
            if dependency.is_ranged() {
                // An empty alternative domain is a solver conflict, not a failure
                // of discovery: another parent release can still be viable.
                continue;
            }
            let Some(selected) = selected else {
                continue;
            };
            discovered.push(selected.clone());
            pending.push(selected);
        }
        for dependency in envelope.runtime_dependencies.values() {
            if retained_artifacts
                .iter()
                .any(|artifact| selected_artifact_matches(artifact, dependency))
            {
                continue;
            }
            if seen.iter().any(|(name, version, path)| {
                name == &dependency.name
                    && version == &dependency.version
                    && path == &dependency.path
            }) {
                continue;
            }
            let candidates = registries
                .all_versions(&dependency.name)
                .into_iter()
                .filter(|(registry, meta)| {
                    registry.release_trust().is_some()
                        && registry.store_map().is_present()
                        && meta.version == dependency.version
                        && meta.deployment.is_some()
                })
                .map(|(registry, meta)| (registry.config.name.clone(), meta.clone()))
                .collect::<Vec<_>>();
            let mut selected = None;
            let mut selected_envelope = None;
            for (registry, meta) in candidates {
                let results = realize_companions(
                    config,
                    registries,
                    &registry,
                    &meta,
                    printer,
                    download_only,
                    temporary_roots,
                )
                .await?;
                let artifact = meta
                    .deployment
                    .as_ref()
                    .context("native runtime package lacks its envelope")?;
                let candidate = if download_only {
                    cached_envelope(artifact, &meta, &results)?
                } else {
                    aos_deployment::artifact::read_envelope(
                        artifact,
                        &meta.name,
                        &meta.version,
                        &meta.platform,
                    )?
                };
                if selected_artifact_matches(&candidate.package, dependency) {
                    if let Some(previous) = &selected_envelope {
                        ensure!(
                            crate::native_registry::same_package_context(previous, &candidate),
                            "native runtime artifact has ambiguous authenticated package contexts"
                        );
                    } else {
                        selected_envelope = Some(candidate);
                        selected = Some((registry, meta));
                    }
                }
            }
            let Some(selected) = selected else {
                ensure!(
                    !required_requester,
                    "required native runtime dependency {}@{} lacks an authenticated exact envelope",
                    dependency.name,
                    dependency.version
                );
                unavailable.insert(requester_key.clone());
                continue;
            };
            discovered.push(selected.clone());
            pending.push(selected);
        }
    }
    discovered.retain(|(_, meta)| {
        !unavailable.contains(&(
            meta.name.clone(),
            meta.version.clone(),
            meta.store_path.clone(),
        ))
    });
    Ok(discovered)
}

async fn realize_companions(
    config: &ApmConfig,
    registries: &RegistrySet,
    registry_name: &str,
    meta: &PackageMeta,
    printer: &aos_cli_ui::output::Printer,
    download_only: bool,
    temporary_roots: &mut Option<aos_deployment::store::temp_roots::TemporaryRoots>,
) -> Result<Vec<crate::download::DownloadResult>> {
    let registry = registries
        .get_registry(registry_name)
        .context("native companion registry is unavailable")?;
    ensure!(
        registry.release_trust().is_some() && registry.store_map().is_present(),
        "native companion discovery requires an authenticated signed release graph"
    );
    let artifacts = [&meta.deployment, &meta.module_documentation]
        .into_iter()
        .flatten()
        .map(|artifact| super::SecondaryArtifactDownload {
            registry_name: registry_name.to_owned(),
            store_path: artifact.store_path.clone(),
            nar_hash: artifact.nar_hash.clone(),
            trust_graph_root: true,
            requires_empty_references: false,
        })
        .collect::<Vec<_>>();
    let paths = artifacts
        .iter()
        .map(|artifact| artifact.store_path.clone())
        .collect::<Vec<_>>();
    let missing = if download_only {
        paths
    } else {
        crate::store::filter_missing(&paths).await?
    };
    let requests = super::build_secondary_artifact_download_requests(
        registries,
        &artifacts,
        &missing,
        download_only,
        config,
    )?;
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    let roots = artifacts
        .iter()
        .map(|artifact| (registry_name, store_path_hash(&artifact.store_path)))
        .collect::<Vec<_>>();
    let trust = registries.trust_context_for_roots(&roots);
    trust.enforce_totality()?;
    let resolved = crate::download::fetch_narinfo_closure_for_trust(
        std::sync::Arc::new(crate::download::default_engine()),
        &requests,
        config.settings.parallel_downloads,
        printer,
        &trust,
    )
    .await?;
    let results = crate::download::download_nars(
        &resolved,
        &config.nar_cache_path(),
        config.settings.parallel_downloads,
        printer,
    )
    .await?;
    crate::verify::verify_downloads(&results, &trust, printer)?;
    super::verify_secondary_artifact_downloads(&results, &artifacts)?;
    if download_only {
        return Ok(results);
    }
    if let Some(lease) = temporary_roots.as_mut() {
        lease.retain(
            results.iter().map(|result| result.store_path.clone()),
            &Default::default(),
        )?;
    }
    for result in &results {
        crate::store::import_nar(&result.local_path, &result.narinfo).await?;
    }
    Ok(results)
}

fn cached_envelope(
    artifact: &aos_registry_format::consumer::NativeArtifactMeta,
    package: &PackageMeta,
    results: &[crate::download::DownloadResult],
) -> Result<aos_deployment_format::model::Envelope> {
    use std::io::Read;
    let result = results
        .iter()
        .find(|result| result.store_path == artifact.store_path)
        .context("native envelope cache result is absent")?;
    ensure!(
        artifact.nar_size <= 16 * 1024 * 1024,
        "native envelope NAR exceeds its document boundary"
    );
    crate::verify::verify_nar_identity_with_compression(
        &result.local_path,
        &artifact.nar_hash,
        artifact.nar_size,
        &result.compression,
    )?;
    let file = std::fs::File::open(&result.local_path)?;
    let reader: Box<dyn Read> = match result.compression.as_str() {
        "none" => Box::new(file),
        "zstd" => Box::new(zstd::stream::read::Decoder::new(file)?),
        compression => anyhow::bail!("unsupported native envelope compression {compression}"),
    };
    let mut nar = Vec::new();
    reader.take(artifact.nar_size + 1).read_to_end(&mut nar)?;
    ensure!(
        nar.len() as u64 == artifact.nar_size,
        "native envelope NAR size changed"
    );
    let document = aos_module_docs::decode_native_artifact_nar(&nar, "deployment.json")?;
    ensure!(
        document.len() as u64 == artifact.document_size
            && aos_core::Sha256Digest::of_bytes(document).to_string() == artifact.document_sha256,
        "native envelope document differs from authenticated metadata"
    );
    let envelope = aos_deployment_format::model::Envelope::decode(document)?;
    envelope.verify_catalog_resolution(
        package.version_requirement.as_deref(),
        package.os_version.as_deref(),
        &package.module_dependencies,
    )?;
    ensure!(
        envelope.package.name == package.name
            && envelope.package.version == package.version
            && envelope.system == package.platform,
        "cached native envelope has another package coordinate"
    );
    Ok(envelope)
}

fn select_payload(
    payloads: &mut Vec<aos_deployment_format::model::Artifact>,
    envelope: &aos_deployment_format::model::Envelope,
    path: &str,
) -> Result<()> {
    ensure!(
        envelope
            .package
            .outputs
            .values()
            .any(|output| output == path),
        "selected output is absent from its authenticated native envelope"
    );
    let mut selected = envelope.package.clone();
    selected.path = path.into();
    payloads.push(selected);
    Ok(())
}

// A selected named output carries the canonical package identity and output
// map. Only its payload locator changes; its envelope and module remain exact.
fn selected_artifact_matches(
    canonical: &aos_deployment_format::model::Artifact,
    selected: &aos_deployment_format::model::Artifact,
) -> bool {
    if !canonical
        .outputs
        .values()
        .any(|path| path == &selected.path)
    {
        return false;
    }
    let mut expected = canonical.clone();
    expected.path.clone_from(&selected.path);
    expected == *selected
}

#[cfg(test)]
fn resolve_scope_packages(
    system: &str,
    modules: Vec<aos_deployment_format::model::Envelope>,
    payloads: Vec<aos_deployment_format::model::Artifact>,
    resolver: &mut impl aos_deployment::evaluation::PackageResolver,
) -> Result<aos_deployment_format::model::ResolvedPackages> {
    let resolved = aos_deployment::evaluation::resolve_packages(system, modules, resolver)?;
    select_scope_payloads(resolved, payloads)
}

fn select_scope_payloads(
    mut resolved: aos_deployment_format::model::ResolvedPackages,
    payloads: Vec<aos_deployment_format::model::Artifact>,
) -> Result<aos_deployment_format::model::ResolvedPackages> {
    // Module imports supply availability catalogs. Installation is determined
    // independently by the caller's selected payloads, including aliases.
    resolved.artifacts.clear();
    for payload in payloads {
        if let Some(previous) = resolved
            .artifacts
            .iter()
            .find(|artifact| artifact.path == payload.path)
        {
            ensure!(
                previous == &payload,
                "selected payload has conflicting native artifact identities"
            );
        } else {
            resolved.artifacts.push(payload);
        }
    }
    resolved
        .artifacts
        .sort_by(|left, right| left.path.cmp(&right.path));
    Ok(resolved)
}

pub(crate) struct Prepared {
    config: ApmConfig,
    deployment: Deployment,
    admission: VerifiedRegistryRoots,
    executable: PathBuf,
    evaluation_input: PathBuf,
    observer: serde_json::Value,
    _temporary_roots: aos_deployment::store::temp_roots::TemporaryRoots,
    pub(crate) additional: Vec<(String, PackageMeta)>,
}

pub(crate) fn recover(profile: &Profile) -> Result<()> {
    if !profile
        .path
        .join("deployment/generations.journal")
        .is_file()
    {
        ensure!(
            !profile.path.join("deployment/effects.journal").exists(),
            "native profile journal is partially initialized"
        );
        return Ok(());
    }
    let executable = packaged_path("AOS_NIX_STORE")?;
    let admission = VerifiedRegistryRoots::new(
        executable.clone(),
        &profile.path.join("deployment/registry-admissions"),
    )?;
    let store = NixStore::open(
        executable.clone(),
        profile.path.join("deployment/roots"),
        admission,
    )?;
    let mut consumer = ProfileDeployment::open(profile, store, journal_limits())?;
    let cancellation = crate::cancellation::AbilityCancellationGuard::install()?;
    ensure!(
        crate::container_environment::policy()?
            != aos_activation::activation::ExecutionPolicy::Installation
            || consumer.pending_policy()
                != Some(aos_activation::activation::ExecutionPolicy::Complete),
        "startup activation needs recovery; start the selected container init before changing packages"
    );
    if let Some((descriptor_path, pending)) = consumer.recovery_evaluation()? {
        // Recovery can execute a different desired generation than the committed
        // profile. Check its exact staged descriptor against one current snapshot.
        let current_os_release = crate::environment::os_release()?;
        let (_, descriptor) = crate::native_deployment::read_retained_evaluation_in(
            &descriptor_path,
            &pending,
            &executable,
            cancellation.token(),
        )?;
        crate::native_deployment::validate_target_os(
            &descriptor,
            current_os_release,
            &executable,
            cancellation.token(),
        )?;
    }
    crate::native_deployment::configure_profile_observer(
        &mut consumer,
        profile,
        None,
        cancellation.token(),
    )?;
    consumer.recover(cancellation.token())
}

/// Refuses legacy package metadata before opening a store connection or importing bytes.
///
/// # Errors
/// Returns an error if a selected or installed package lacks a Native deployment envelope.
pub(crate) fn validate_package_envelopes(
    installed: &[InstalledPackageRecord],
    closures: &[ResolvedClosure],
) -> Result<()> {
    for meta in closures.iter().flat_map(|closure| &closure.closure) {
        ensure!(
            meta.deployment.is_some(),
            "package {}@{} has no native deployment envelope",
            meta.name,
            meta.version
        );
    }
    for meta in installed {
        ensure!(
            meta.apm
                .as_ref()
                .is_some_and(|package| package.deployment.is_some()),
            "installed root {} has no authenticated native package envelope",
            meta.store_path
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare(
    config: &ApmConfig,
    profile: &Profile,
    registries: &RegistrySet,
    installed: &[InstalledPackageRecord],
    closures: &[ResolvedClosure],
    realized_modules: &[(String, PackageMeta)],
    obsolete: &HashSet<String>,
    refresh_names: Option<&BTreeSet<String>>,
) -> Result<Prepared> {
    prepare_with_inputs(
        config,
        profile,
        registries,
        installed,
        closures,
        realized_modules,
        obsolete,
        refresh_names,
        None,
        None,
        &BTreeSet::new(),
    )
}

#[allow(clippy::too_many_arguments)]
fn prepare_with_inputs(
    config: &ApmConfig,
    profile: &Profile,
    registries: &RegistrySet,
    installed: &[InstalledPackageRecord],
    closures: &[ResolvedClosure],
    realized_modules: &[(String, PackageMeta)],
    obsolete: &HashSet<String>,
    refresh_names: Option<&BTreeSet<String>>,
    runtime: Option<&crate::runtime_modules::RuntimeModuleSnapshot>,
    base: Option<(EvaluationInput, Deployment)>,
    configured_names: &BTreeSet<String>,
) -> Result<Prepared> {
    validate_package_envelopes(installed, closures)?;

    let executable = packaged_path("AOS_NIX_STORE")?;
    let mut temporary_roots =
        aos_deployment::store::temp_roots::TemporaryRoots::open(&executable, &Default::default())?;

    let mut admission = VerifiedRegistryRoots::new(
        executable.clone(),
        &profile.path.join("deployment/registry-admissions"),
    )?;
    // A mutation snapshots the currently selected target once. Historical
    // descriptors remain unchanged for replay; their release is not a new solve's host.
    let current_os_release = crate::environment::os_release()?;
    let mut retained_modules = BTreeSet::new();
    let mut retained_context = None;
    let retained = match base {
        Some(retained) => Some(retained),
        None => match profile.current_generation()? {
            Some(generation) if generation.path.join("native-deployment.json").is_file() => {
                let committed = crate::profile::deployment::committed_generation(
                    &profile.path,
                    generation.number,
                )?;
                let (_, descriptor) = crate::native_deployment::read_retained_evaluation_in(
                    &generation.path.join("evaluation.json"),
                    &committed.deployment,
                    &executable,
                    &aos_activation::adapter::CancellationToken::default(),
                )?;
                Some((descriptor, committed.deployment))
            }
            _ => None,
        },
    };
    let mut evaluation_inputs = match retained {
        Some((descriptor, desired)) => {
            retained_modules.extend(
                descriptor
                    .packages
                    .modules
                    .iter()
                    .map(|module| module.name.clone()),
            );
            retained_context = Some((descriptor.clone(), desired));
            let inputs = EvaluationInputs {
                os_release: descriptor.os_release,
                library: descriptor.library,
                configuration: descriptor.configuration,
                runtime_configuration: descriptor.runtime_configuration,
                supplemental_inputs: descriptor.supplemental_inputs,
            };
            for path in std::iter::once(&inputs.library)
                .chain(&inputs.configuration)
                .chain(&inputs.runtime_configuration)
                .chain(&inputs.supplemental_inputs)
            {
                let (root, _) = aos_deployment::nix::store_root_and_suffix(path)?;
                admission.admit(root.to_str().context("evaluation input is not UTF-8")?)?;
            }
            inputs
        }
        _ => {
            let library = packaged_path("AOS_PACKAGE_MODULE_LIBRARY")?;
            let (root, _) = aos_deployment::nix::store_root_and_suffix(&library)?;
            admission.trust_runtime_input(root.to_str().context("module library is not UTF-8")?)?;
            EvaluationInputs {
                os_release: current_os_release.clone(),
                library,
                configuration: Vec::new(),
                runtime_configuration: Vec::new(),
                supplemental_inputs: Vec::new(),
            }
        }
    };
    evaluation_inputs.os_release = current_os_release;
    if let Some(runtime) = runtime {
        admission.trust_runtime_input(
            runtime
                .store_path
                .to_str()
                .context("runtime snapshot is not UTF-8")?,
        )?;
        evaluation_inputs.runtime_configuration = runtime.entrypoints.clone();
    }
    let mut resolver = NativeRegistry::new(registries, admission);
    if let Some((descriptor, desired)) = &retained_context {
        resolver.retain_modules(descriptor, desired)?;
    }
    let mut original_packages = Vec::new();
    for meta in installed {
        let envelope = resolver.installed(meta)?;
        if retained_modules.contains(&envelope.package.name)
            || (envelope.module.is_none()
                && !envelope.module_dependencies.is_empty()
                && meta.apm.as_ref().is_some_and(|package| package.explicit))
        {
            original_packages.push(envelope);
        }
    }
    let mut roots = Vec::new();
    let mut payloads = Vec::new();
    let mut selected = BTreeSet::new();
    for closure in closures {
        for meta in &closure.closure {
            let explicit_module = meta.store_path == closure.root.store_path;
            if selected.insert(meta.store_path.clone()) || explicit_module {
                let envelope = resolver.package(&closure.registry_name, meta)?;
                if explicit_module {
                    roots.push(envelope.clone());
                }
                select_payload(&mut payloads, &envelope, &meta.store_path)?;
            }
        }
    }
    for meta in installed {
        if !obsolete.contains(store_path_hash(&meta.store_path))
            && selected.insert(meta.store_path.clone())
        {
            let envelope = resolver.installed(meta)?;
            if (retained_modules.contains(&envelope.package.name)
                && meta.apm.as_ref().is_some_and(|meta| meta.explicit))
                || configured_names.contains(&envelope.package.name)
                || (envelope.module.is_none()
                    && !envelope.module_dependencies.is_empty()
                    && meta.apm.as_ref().is_some_and(|meta| meta.explicit))
            {
                roots.push(envelope.clone());
            }
            select_payload(&mut payloads, &envelope, &meta.store_path)?;
        }
    }
    for envelope in resolver.retained_roots(&original_packages)? {
        if roots
            .iter()
            .any(|selected| selected.package.name == envelope.package.name)
            || envelope
                .package
                .outputs
                .values()
                .any(|path| obsolete.contains(store_path_hash(path)))
        {
            continue;
        }
        roots.push(envelope);
    }
    for (registry, meta) in realized_modules {
        // Companions populate the authenticated resolver and retention catalog.
        // Runtime payload metadata does not make its optional module a root.
        resolver.package(registry, meta)?;
    }
    let solver_cancellation = crate::cancellation::AbilityCancellationGuard::install()?;
    let (packages, resolution_lock) = resolver.resolve_scope(
        &aos_registry_format::platform::native_platform(),
        roots,
        &payloads,
        !closures.is_empty() || refresh_names.is_some(),
        refresh_names,
        solver_cancellation.token(),
        evaluation_inputs.os_release.as_ref(),
    )?;
    let packages = select_scope_payloads(packages, payloads)?;
    let additional = packages
        .artifacts
        .iter()
        .filter(|artifact| !selected.contains(&artifact.path))
        .map(|artifact| resolver.metadata(&artifact.path))
        .collect::<Result<Vec<_>>>()?;
    let scope = vec![
        "profile".into(),
        match profile.scope {
            aos_registry_client::types::ProfileScope::System => "system".into(),
            aos_registry_client::types::ProfileScope::User => profile
                .path
                .to_str()
                .context("profile path is not UTF-8")?
                .into(),
        },
    ];
    let retained_inputs: Vec<PathBuf> = resolver
        .retained_inputs()
        .into_iter()
        .chain(evaluation_inputs.supplemental_inputs.iter().cloned())
        .chain(runtime.map(|snapshot| snapshot.store_path.clone()))
        .collect();
    let module_envelopes = resolver.module_envelopes(&packages)?;
    let package_envelopes = resolver.package_envelopes(&packages)?;
    let chosen_companions = module_envelopes
        .values()
        .chain(package_envelopes.values())
        .chain(
            resolution_lock
                .iter()
                .flat_map(|lock| lock.requesters.values()),
        )
        .collect::<BTreeSet<_>>();
    super::verify_package_provenance_entries_from_cache_with_policy(
        config,
        realized_modules
            .iter()
            .filter(|(_, meta)| {
                meta.deployment.as_ref().is_some_and(|artifact| {
                    chosen_companions.contains(&PathBuf::from(&artifact.store_path))
                })
            })
            .map(|(registry, meta)| (registry.as_str(), meta)),
    )?;
    let mut admission = resolver.into_admission();
    let (library_root, _) = aos_deployment::nix::store_root_and_suffix(&evaluation_inputs.library)?;
    let (library_nar_hash, _) = aos_deployment::store::verification::dump_store_path_identity_in(
        library_root
            .to_str()
            .context("module library root is not UTF-8")?,
        Some(&executable),
    )?;
    let descriptor = EvaluationInput {
        os_release: evaluation_inputs.os_release.clone(),
        package_envelopes,
        schema: "aos.package.evaluation-input".into(),
        library: evaluation_inputs.library.clone(),
        library_nar_hash,
        scope: scope.clone(),
        packages: packages.clone(),
        module_envelopes,
        resolution_lock,
        configuration: evaluation_inputs.configuration.clone(),
        runtime_configuration: evaluation_inputs.runtime_configuration.clone(),
        supplemental_inputs: evaluation_inputs.supplemental_inputs.clone(),
    };
    let staging = tempfile::tempdir_in(&profile.path)?;
    let cancellation = crate::cancellation::AbilityCancellationGuard::install()?;
    temporary_roots.retain(
        retained_inputs
            .iter()
            .chain([&evaluation_inputs.library])
            .chain(evaluation_inputs.configuration.iter())
            .chain(evaluation_inputs.runtime_configuration.iter())
            .map(|path| {
                aos_deployment::nix::store_root_and_suffix(path).and_then(|(root, _)| {
                    Ok(root
                        .to_str()
                        .context("evaluation root is not UTF-8")?
                        .to_owned())
                })
            })
            .collect::<Result<Vec<_>>>()?,
        cancellation.token(),
    )?;
    let evaluation_input = aos_deployment::input::import_evaluation_input_retained(
        &descriptor,
        &executable,
        staging.path(),
        cancellation.token(),
        &mut temporary_roots,
    )?;
    admission.trust_runtime_input(
        evaluation_input
            .to_str()
            .context("evaluation descriptor is not UTF-8")?,
    )?;
    let declarations = crate::native_deployment::validated_declarations(
        &descriptor,
        &executable,
        cancellation.token(),
    )?;
    let evaluation = Evaluation {
        os_release: descriptor.os_release.clone(),
        os_requirements: declarations.os_requirements,
        package_releases: declarations.package_releases,
        module_requirements: descriptor
            .resolution_lock
            .as_ref()
            .map_or_else(Vec::new, |lock| lock.module_requirements()),
        nix_store: executable.clone(),
        library: descriptor.library,
        scope,
        packages,
        configuration: descriptor
            .configuration
            .into_iter()
            .chain(descriptor.runtime_configuration)
            .collect(),
        retained_inputs,
        evaluation_input: Some(evaluation_input.clone()),
    };
    let evaluated =
        evaluation.evaluate_with_observer(staging.path(), 60_000, cancellation.token())?;
    ensure!(
        profile.scope == config.scope,
        "native install profile differs from configured scope"
    );
    Ok(Prepared {
        config: config.clone(),
        deployment: evaluated.deployment,
        admission,
        executable,
        evaluation_input,
        observer: evaluated.observer,
        _temporary_roots: temporary_roots,
        additional,
    })
}

impl Prepared {
    pub(crate) fn selected_paths(&self) -> BTreeSet<&str> {
        self.deployment
            .artifacts()
            .iter()
            .map(|artifact| artifact.path.as_str())
            .collect()
    }

    pub(crate) fn commit(mut self, profile: &Profile, generation: &Generation) -> Result<()> {
        let cancellation = crate::cancellation::AbilityCancellationGuard::install()?;
        self.admission.realize_deployment(
            &self.config,
            &self.deployment,
            &mut self._temporary_roots,
            cancellation.token(),
        )?;
        EvaluationInputs::retain_descriptor(&self.evaluation_input, generation)?;
        // Authorization must be durable before a transaction can become pending.
        self.admission
            .persist(&profile.path.join("deployment/registry-admissions"))?;
        let store = NixStore::open(
            self.executable,
            profile.path.join("deployment/roots"),
            self.admission,
        )?;
        let mut consumer = ProfileDeployment::open(profile, store, journal_limits())?;
        crate::native_deployment::configure_profile_observer_projected(
            &mut consumer,
            profile,
            Some((&self.evaluation_input, &self.deployment)),
            Some(&self.observer),
            cancellation.token(),
        )?;
        consumer.apply_with_policy(
            &self.deployment,
            generation,
            crate::container_environment::policy_for_deployment(&self.deployment)?,
            cancellation.token(),
        )
    }
}

/// Evaluates and optionally commits a replacement operator worktree snapshot.
pub(crate) fn reconfigure(
    config: &ApmConfig,
    runtime: &crate::runtime_modules::RuntimeModuleSnapshot,
    dry_run: bool,
    printer: &aos_cli_ui::output::Printer,
) -> Result<()> {
    let profile = Profile::open_readonly(config.scope);
    reconfigure_at(config, &profile, runtime, dry_run, printer)
}

/// Reuses normal native source replacement for an explicit profile owner.
///
/// # Errors
///
/// Returns an error if `profile.scope` disagrees with `config.scope`, profile
/// locking or journal recovery fails, there is no active committed generation,
/// required packages cannot be acquired or evaluated, or staging and commit
/// fail.
pub fn reconfigure_at(
    config: &ApmConfig,
    profile: &Profile,
    runtime: &crate::runtime_modules::RuntimeModuleSnapshot,
    dry_run: bool,
    printer: &aos_cli_ui::output::Printer,
) -> Result<()> {
    ensure!(
        profile.scope == config.scope,
        "native profile scope differs from operator scope"
    );
    let _profile_guard = if dry_run {
        None
    } else {
        Some(profile.lock_mutation()?)
    };
    if !dry_run {
        recover(profile)?;
    }
    let current = profile
        .current_generation()?
        .context("native configuration requires an active profile")?;
    let base = crate::profile::deployment::committed_generation(&profile.path, current.number)?;
    let installed = crate::profile::meta::list_meta(profile)?;
    let (_, mut descriptor) = crate::native_deployment::read_retained_evaluation_in(
        &current.path.join("evaluation.json"),
        &base.deployment,
        &packaged_path("AOS_NIX_STORE")?,
        &Default::default(),
    )?;
    descriptor.runtime_configuration = runtime.entrypoints.clone();
    let names = configuration::selected_packages(
        &descriptor,
        &packaged_path("AOS_NIX_STORE")?,
        &Default::default(),
    )?;
    if dry_run {
        let absent = names
            .iter()
            .filter(|name| {
                !installed.iter().any(|entry| {
                    entry
                        .apm
                        .as_ref()
                        .is_some_and(|package| &package.name == *name)
                })
            })
            .collect::<Vec<_>>();
        if !absent.is_empty() {
            if printer.mode() == aos_cli_ui::output::OutputMode::Json {
                printer
                    .json(&serde_json::json!({"action":"switch", "dry_run":true,"acquire":absent}));
            } else {
                printer.info(&format!(
                    "Configuration requires acquiring packages before full evaluation: {}.",
                    absent.into_iter().cloned().collect::<Vec<_>>().join(", ")
                ));
            }
            return Ok(());
        }
    }
    let packages = configuration::acquire(config, names, &installed, printer)?;
    let prepared = prepare_with_inputs(
        config,
        profile,
        &packages.registries,
        &installed,
        &packages.closures,
        &packages.modules,
        &HashSet::new(),
        None,
        Some(runtime),
        None,
        &packages.names,
    )?;
    let before: BTreeSet<_> = base.deployment.graph().graph().nodes.keys().collect();
    let after: BTreeSet<_> = prepared.deployment.graph().graph().nodes.keys().collect();
    let changed = after
        .intersection(&before)
        .filter(|key| {
            base.deployment.graph().graph().nodes[**key].revision
                != prepared.deployment.graph().graph().nodes[**key].revision
        })
        .collect::<Vec<_>>();
    if printer.mode() == aos_cli_ui::output::OutputMode::Json {
        printer.json(&serde_json::json!({"action":"switch","dry_run":dry_run,
            "before":base.content,"after":prepared.deployment.id()?,
            "added":after.difference(&before).collect::<Vec<_>>(),
            "removed":before.difference(&after).collect::<Vec<_>>(), "changed":changed}));
    } else {
        printer.info(&format!(
            "Native configuration: {} added, {} changed, {} removed effects.",
            after.difference(&before).count(),
            changed.len(),
            before.difference(&after).count()
        ));
    }
    if dry_run {
        return Ok(());
    }
    let generation = profile.new_generation()?;
    configuration::stage(&generation, profile, &installed, &packages, &prepared)?;
    crate::profile::merge::build_generation_fhs_tree(&generation, printer)?;
    prepared.commit(profile, &generation)?;
    printer.success(&format!("Configured generation {}.", generation.number));
    Ok(())
}

/// Appends an authored operator snapshot after the existing ordered runtime sources.
///
/// # Errors
///
/// Returns an error if profile locking, recovery, retained evaluation decoding,
/// or native evaluation fails, if the appended snapshot requires packages not
/// already present in the committed profile, or if staging and committing the
/// new generation fails.
pub fn append_runtime_snapshot(
    config: &ApmConfig,
    snapshot: &crate::runtime_modules::RuntimeModuleSnapshot,
    printer: &aos_cli_ui::output::Printer,
) -> Result<(Generation, Deployment)> {
    let inspection = Profile::open_readonly(config.scope);
    let _profile_guard = inspection.lock_mutation()?;
    let profile = Profile::open(config.scope)?;
    recover(&profile)?;
    let current = profile
        .current_generation()?
        .context("native source append requires a committed profile")?;
    let committed =
        crate::profile::deployment::committed_generation(&profile.path, current.number)?;
    let (_, input) = crate::native_deployment::read_retained_evaluation_in(
        &current.path.join("evaluation.json"),
        &committed.deployment,
        &packaged_path("AOS_NIX_STORE")?,
        &aos_activation::adapter::CancellationToken::default(),
    )?;
    let mut combined = snapshot.clone();
    combined.entrypoints = input
        .runtime_configuration
        .into_iter()
        .chain(snapshot.entrypoints.iter().cloned())
        .collect();
    let installed = crate::profile::meta::list_meta(&profile)?;
    let prepared = prepare_with_inputs(
        config,
        &profile,
        &RegistrySet::new(Vec::new()),
        &installed,
        &[],
        &[],
        &HashSet::new(),
        None,
        Some(&combined),
        None,
        &BTreeSet::new(),
    )?;
    ensure!(
        prepared.additional.is_empty(),
        "native source append requires packages absent from the committed profile"
    );
    let desired = prepared.deployment.clone();
    let generation = profile.new_generation()?;
    super::copy_roots_except_hashes(&current, &generation, &HashSet::new())?;
    let staged = Profile {
        path: generation.path.clone(),
        scope: profile.scope,
    };
    for meta in &installed {
        crate::profile::meta::write_meta(&staged, store_path_hash(&meta.store_path), meta)?;
    }
    crate::profile::merge::build_generation_fhs_tree(&generation, printer)?;
    prepared.commit(&profile, &generation)?;
    Ok((generation, desired))
}

/// Checks original admission for a retained native rollback target without effects.
///
/// # Errors
///
/// Returns an error if the committed generation record or its retained
/// `evaluation.json` cannot be read, if the descriptor disagrees with the
/// committed deployment, or if any input or artifact root fails admission.
pub fn probe_rollback(profile: &Profile, target: &Generation) -> Result<Deployment> {
    let committed = crate::profile::deployment::committed_generation(&profile.path, target.number)?;
    let descriptor = target.path.join("evaluation.json");
    let (_, input) = crate::native_deployment::read_retained_evaluation_in(
        &descriptor,
        &committed.deployment,
        &packaged_path("AOS_NIX_STORE")?,
        &aos_activation::adapter::CancellationToken::default(),
    )?;
    ensure!(
        input.scope == committed.deployment.scope()
            && input.packages == committed.deployment.resolved(),
        "rollback descriptor differs from its committed native deployment"
    );
    let mut admission = VerifiedRegistryRoots::new(
        packaged_path("AOS_NIX_STORE")?,
        &profile.path.join("deployment/registry-admissions"),
    )?;
    EvaluationInputs::read(&descriptor)?.admit(&committed.deployment, &mut admission)?;
    for root in committed.deployment.inputs().iter().chain(
        committed
            .deployment
            .artifacts()
            .iter()
            .map(|artifact| &artifact.path),
    ) {
        admission.admit(root)?;
    }
    Ok(committed.deployment)
}

/// Reconciles an old checked desired deployment as a new profile transaction.
///
/// # Errors
///
/// Returns an error if locking the profile, probing rollback admission,
/// validating target-OS compatibility, staging the rollback generation, or
/// applying the deployment transaction fails.
pub fn rollback(
    profile: &Profile,
    target: &Generation,
    printer: &aos_cli_ui::output::Printer,
) -> Result<Generation> {
    let _profile_guard = profile.lock_mutation()?;
    rollback_locked(profile, target, printer)
}

/// Reconciles a rollback while its caller retains profile mutation ownership.
pub(crate) fn rollback_locked(
    profile: &Profile,
    target: &Generation,
    printer: &aos_cli_ui::output::Printer,
) -> Result<Generation> {
    let desired = probe_rollback(profile, target)?;
    let executable = packaged_path("AOS_NIX_STORE")?;
    let (_, descriptor) = crate::native_deployment::read_retained_evaluation_in(
        &target.path.join("evaluation.json"),
        &desired,
        &executable,
        &Default::default(),
    )?;
    // Applying retained choices requires compatibility with today's target;
    // replay and the descriptor published by rollback keep their original release.
    crate::native_deployment::validate_target_os(
        &descriptor,
        crate::environment::os_release()?,
        &executable,
        &Default::default(),
    )?;
    let evaluation = EvaluationInputs::read(&target.path.join("evaluation.json"))?;
    let mut admission = VerifiedRegistryRoots::new(
        executable.clone(),
        &profile.path.join("deployment/registry-admissions"),
    )?;
    evaluation.admit(&desired, &mut admission)?;
    let generation = profile.new_generation()?;
    super::copy_roots_except_hashes(target, &generation, &HashSet::new())?;
    let staged = Profile {
        path: generation.path.clone(),
        scope: profile.scope,
    };
    for (hash, _) in target.roots()? {
        let metadata = crate::profile::meta::read_generation_meta(target, &hash)?
            .context("native rollback payload metadata is absent")?;
        crate::profile::meta::write_meta(&staged, &hash, &metadata)?;
    }
    crate::profile::merge::build_generation_fhs_tree(&generation, printer)?;
    EvaluationInputs::retain_descriptor(&target.path.join("evaluation.json"), &generation)?;
    let store = NixStore::open(executable, profile.path.join("deployment/roots"), admission)?;
    let mut consumer = ProfileDeployment::open(profile, store, journal_limits())?;
    let cancellation = crate::cancellation::AbilityCancellationGuard::install()?;
    crate::native_deployment::configure_profile_observer(
        &mut consumer,
        profile,
        Some((&target.path.join("evaluation.json"), &desired)),
        cancellation.token(),
    )?;
    consumer.apply_with_policy(
        &desired,
        &generation,
        crate::container_environment::policy_for_deployment(&desired)?,
        cancellation.token(),
    )?;
    Ok(generation)
}

/// Releases a retained native generation before its profile tree is deleted.
pub(crate) fn prune(profile: &Profile, generation: &Generation) -> Result<()> {
    let executable = packaged_path("AOS_NIX_STORE")?;
    let admission = VerifiedRegistryRoots::new(
        executable.clone(),
        &profile.path.join("deployment/registry-admissions"),
    )?;
    let store = NixStore::open(executable, profile.path.join("deployment/roots"), admission)?;
    let mut consumer = ProfileDeployment::open(profile, store, journal_limits())?;
    consumer.prune(generation)
}

/// Reads an absolute packaged runtime input path from environment variable `variable`.
///
/// # Errors
///
/// Returns an error if `variable` is unset or does not hold an absolute path.
pub fn packaged_path(variable: &str) -> Result<PathBuf> {
    let path = PathBuf::from(
        std::env::var_os(variable)
            .with_context(|| format!("packaged native runtime omitted {variable}"))?,
    );
    ensure!(
        path.is_absolute(),
        "{variable} must identify an absolute packaged input"
    );
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_deployment::evaluation::PackageResolver;
    use aos_deployment_format::model::{Artifact, Envelope, ModuleDependency, ModuleSource};
    use std::collections::BTreeMap;

    struct NoModuleDependencies;

    impl PackageResolver for NoModuleDependencies {
        fn resolve(&mut self, _: &ModuleDependency) -> Result<Envelope> {
            anyhow::bail!("test package has no module dependency")
        }
    }

    fn package(name: &str, hash: char) -> Envelope {
        let root = format!("/nix/store/{}-{name}", hash.to_string().repeat(32));
        Envelope {
            schema: "aos.package.deployment".into(),
            system: "x86_64-linux".into(),
            package: Artifact {
                name: name.into(),
                version: "1.0.0".into(),
                path: root.clone(),
                outputs: BTreeMap::from([("out".into(), root)]),
                main_program: None,
            },
            module: Some(ModuleSource {
                name: name.into(),
                version: "1.0.0".into(),
                source: format!("/nix/store/{}-{name}-module", "f".repeat(32)),
                entrypoint: "module.nix".into(),
            }),
            runtime_dependencies: BTreeMap::new(),
            version_requirement: None,
            os_version: None,
            module_dependencies: Vec::new(),
        }
    }

    #[test]
    fn retained_runtime_catalog_matches_without_current_registry_discovery() {
        let original = package("library", 'b');
        let mut different_build = original.package.clone();
        different_build.path = format!("/nix/store/{}-other-library", "c".repeat(32));
        different_build
            .outputs
            .insert("out".into(), different_build.path.clone());
        assert!(selected_artifact_matches(
            &original.package,
            &original.package
        ));
        assert!(!selected_artifact_matches(
            &original.package,
            &different_build
        ));
        let mut changed_catalog = original.package.clone();
        changed_catalog.main_program = Some("other-tool".into());
        assert!(!selected_artifact_matches(
            &original.package,
            &changed_catalog
        ));
    }

    async fn discover_retained_runtime(
        requester: aos_deployment_format::model::Envelope,
        retained: &[aos_deployment_format::model::Artifact],
    ) -> Result<Vec<(String, PackageMeta)>> {
        let config = ApmConfig {
            settings: Default::default(),
            registries: Vec::new(),
            scope: aos_registry_client::types::ProfileScope::User,
        };
        discover_modules(
            &config,
            &RegistrySet::new(Vec::new()),
            &[],
            &[requester],
            retained,
            &aos_cli_ui::output::Printer::new(0, true, false),
            false,
            &mut None,
        )
        .await
    }

    #[tokio::test]
    async fn exact_retained_runtime_satisfies_discovery_without_a_registry() {
        let runtime = package("runtime", 'b').package;
        let mut requester = package("requester", 'a');
        requester
            .runtime_dependencies
            .insert("runtime".into(), runtime.clone());
        let mut retained = Vec::new();
        discovery::extend_runtime_artifacts(&mut retained, &[requester.clone()], |artifact| {
            Ok(artifact == &runtime)
        })
        .unwrap();

        assert!(
            discover_retained_runtime(requester, &retained)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn runtime_discovery_rejects_different_outputs_and_missing_authority() {
        let runtime = package("runtime", 'b').package;
        let mut requester = package("requester", 'a');
        requester
            .runtime_dependencies
            .insert("runtime".into(), runtime.clone());
        let mut retained = Vec::new();
        discovery::extend_runtime_artifacts(&mut retained, &[requester.clone()], |_| Ok(false))
            .unwrap();
        let error = discover_retained_runtime(requester.clone(), &retained)
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("lacks an authenticated exact envelope")
        );

        let mut different_output = runtime.clone();
        different_output.path = format!("/nix/store/{}-runtime", "c".repeat(32));
        different_output
            .outputs
            .insert("out".into(), different_output.path.clone());
        let error = discover_retained_runtime(requester, &[different_output])
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("lacks an authenticated exact envelope")
        );
    }

    #[test]
    fn equivalent_lock_order_does_not_publish_an_interface_generation() {
        let provider = package("provider", 'b');
        let other = package("other", 'c');
        let application = package("application", 'a');
        let edge = |dependency: &Envelope| aos_deployment_format::resolution_lock::LockedEdge {
            requester: application.package.clone(),
            requirement: ModuleDependency::Exact(dependency.module.clone().unwrap()),
            selected: dependency.module.clone().unwrap(),
        };
        let original = Some(aos_deployment_format::resolution_lock::ResolutionLock {
            schema: "aos.package.resolution-lock".into(),
            edges: vec![edge(&provider), edge(&other)],
            requesters: BTreeMap::from([(
                application.package.path.clone(),
                PathBuf::from(format!(
                    "/nix/store/{}-application-envelope",
                    "d".repeat(32)
                )),
            )]),
        });
        let mut reordered = original.clone();
        reordered.as_mut().unwrap().edges.reverse();
        let packages = aos_deployment_format::model::ResolvedPackages {
            system: "x86_64-linux".into(),
            modules: vec![
                application.module_record().unwrap(),
                provider.module_record().unwrap(),
                other.module_record().unwrap(),
            ],
            artifacts: vec![application.package],
        };
        assert!(!module_selection_changed(&packages, &original, &packages, &reordered).unwrap());
        reordered.as_mut().unwrap().edges[0].selected.source =
            format!("/nix/store/{}-changed-module", "f".repeat(32));
        assert!(module_selection_changed(&packages, &original, &packages, &reordered).unwrap());
    }

    #[test]
    fn interface_upgrade_changes_modules_without_selecting_provider_payloads() {
        let provider = package("provider", 'b');
        let mut newer = provider.clone();
        newer.package.version = "2.0.0".into();
        newer.package.path = format!("/nix/store/{}-provider-2", "c".repeat(32));
        newer
            .package
            .outputs
            .insert("out".into(), newer.package.path.clone());
        let source = newer.module.as_mut().unwrap();
        source.version = "2.0.0".into();
        source.source = format!("/nix/store/{}-provider-2-module", "d".repeat(32));
        let mut application = package("application", 'a');
        application
            .module_dependencies
            .push(ModuleDependency::Ranged {
                package: provider.module.clone().unwrap(),
                package_version: ">=1, <3".into(),
            });
        let cancellation = aos_activation::adapter::CancellationToken::default();
        let refreshed = BTreeSet::from(["application".to_owned()]);
        let solution = crate::native_registry::solver::solve(
            &[application.clone()],
            &[newer.clone(), provider],
            None,
            &[],
            Some(&refreshed),
            &cancellation,
            None,
        )
        .unwrap();
        assert_eq!(
            solution
                .envelopes
                .iter()
                .find(|envelope| envelope.package.name == "provider")
                .unwrap()
                .package
                .version,
            "2.0.0"
        );
        let modules = solution
            .envelopes
            .iter()
            .filter_map(Envelope::module_record)
            .collect();
        let resolved = aos_deployment_format::model::ResolvedPackages {
            system: "x86_64-linux".into(),
            modules,
            artifacts: vec![application.package.clone()],
        };
        let selected = select_scope_payloads(resolved, vec![application.package.clone()]).unwrap();
        assert_eq!(selected.artifacts, vec![application.package]);
        assert!(
            !module_selection_changed(&selected, &solution.lock, &selected, &solution.lock)
                .unwrap()
        );
        let mut reordered = solution.lock.clone();
        reordered.as_mut().unwrap().edges.reverse();
        assert!(
            !module_selection_changed(&selected, &solution.lock, &selected, &reordered).unwrap()
        );
        let mut original = selected.clone();
        original
            .modules
            .iter_mut()
            .find(|module| module.name == "provider")
            .unwrap()
            .version = "1.0.0".into();
        assert!(
            module_selection_changed(&original, &solution.lock, &selected, &solution.lock).unwrap()
        );
    }

    #[test]
    fn runtime_payload_with_optional_module_requires_explicit_module_selection() {
        let dependency = package("optional-service", 'b');
        let mut selected = package("application", 'a');
        selected
            .runtime_dependencies
            .insert("helper".into(), dependency.package.clone());
        let payloads = vec![selected.package.clone(), dependency.package.clone()];
        let mut resolver = NoModuleDependencies;

        let resolved = resolve_scope_packages(
            "x86_64-linux",
            vec![selected.clone()],
            payloads.clone(),
            &mut resolver,
        )
        .unwrap();
        assert_eq!(resolved.artifacts.len(), 2);
        assert_eq!(
            resolved
                .modules
                .iter()
                .map(|module| module.name.as_str())
                .collect::<Vec<_>>(),
            vec!["application"]
        );

        let explicit = resolve_scope_packages(
            "x86_64-linux",
            vec![selected, dependency],
            payloads,
            &mut resolver,
        )
        .unwrap();
        assert_eq!(
            explicit
                .modules
                .iter()
                .map(|module| module.name.as_str())
                .collect::<Vec<_>>(),
            vec!["application", "optional-service"]
        );
    }

    #[test]
    fn selected_named_output_preserves_module_context_without_selecting_other_outputs() {
        let mut envelope = package("library", 'a');
        let development = format!("/nix/store/{}-library-dev", "b".repeat(32));
        envelope
            .package
            .outputs
            .insert("dev".into(), development.clone());
        let original = envelope.clone();
        let mut selected = envelope.package.clone();
        selected.path.clone_from(&development);
        assert!(selected_artifact_matches(&envelope.package, &selected));
        selected.version = "2.0.0".into();
        assert!(!selected_artifact_matches(&envelope.package, &selected));

        let mut payloads = Vec::new();
        select_payload(&mut payloads, &envelope, &development).unwrap();

        let resolved = resolve_scope_packages(
            "x86_64-linux",
            vec![envelope.clone()],
            payloads,
            &mut NoModuleDependencies,
        )
        .unwrap();
        assert_eq!(envelope, original);
        assert_eq!(resolved.artifacts.len(), 1);
        assert!(
            resolved
                .artifacts
                .iter()
                .any(|artifact| artifact.path == development)
        );
        assert!(
            !resolved
                .artifacts
                .iter()
                .any(|artifact| artifact.path == original.package.path)
        );
        assert_eq!(resolved.modules.len(), 1);
    }
}
