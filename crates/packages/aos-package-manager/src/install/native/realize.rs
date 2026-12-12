//! Companion module and runtime-dependency realization prior to native solving.

use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::{RegistrySet, store_path_hash};
use aos_registry_format::consumer::PackageMeta;

use crate::profile::Profile;
use crate::resolve::ResolvedClosure;

use super::discovery;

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
        &ModuleDiscoveryRequest {
            config,
            registries,
            closures,
            original_envelopes: &[],
            retained_artifacts: &retained_artifacts,
            download_only,
        },
        printer,
        temporary_roots,
    )
    .await
}

pub(super) struct ModuleDiscoveryRequest<'a> {
    pub(super) config: &'a ApmConfig,
    pub(super) registries: &'a RegistrySet,
    pub(super) closures: &'a [ResolvedClosure],
    pub(super) original_envelopes: &'a [aos_deployment_format::model::Envelope],
    pub(super) retained_artifacts: &'a [aos_deployment_format::model::Artifact],
    pub(super) download_only: bool,
}

type PackageKey = (String, String, String);

struct DiscoveryState {
    pending: Vec<(String, PackageMeta)>,
    original_envelopes: Vec<aos_deployment_format::model::Envelope>,
    required: BTreeSet<PackageKey>,
    unavailable: BTreeSet<PackageKey>,
    seen: BTreeSet<PackageKey>,
    discovered: Vec<(String, PackageMeta)>,
}

impl DiscoveryState {
    fn from_request(request: &ModuleDiscoveryRequest<'_>) -> Self {
        let pending = request
            .closures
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
            .map(|(_, meta)| package_key(meta))
            .collect::<BTreeSet<_>>();
        Self {
            pending,
            original_envelopes: request.original_envelopes.to_vec(),
            required,
            unavailable: BTreeSet::new(),
            seen: BTreeSet::new(),
            discovered: Vec::new(),
        }
    }
}

fn package_key(meta: &PackageMeta) -> PackageKey {
    (
        meta.name.clone(),
        meta.version.clone(),
        meta.store_path.clone(),
    )
}

pub(super) async fn discover_modules(
    request: &ModuleDiscoveryRequest<'_>,
    printer: &aos_cli_ui::output::Printer,
    temporary_roots: &mut Option<aos_deployment::store::temp_roots::TemporaryRoots>,
) -> Result<Vec<(String, PackageMeta)>> {
    let mut state = DiscoveryState::from_request(request);

    while let Some((envelope, requester_key, required_requester)) =
        next_discovery_item(request, &mut state, printer, temporary_roots).await?
    {
        discover_module_dependencies(
            request,
            &mut state,
            envelope.module_dependencies,
            printer,
            temporary_roots,
        )
        .await?;
        discover_runtime_dependencies(
            request,
            &mut state,
            envelope.runtime_dependencies.values(),
            &requester_key,
            required_requester,
            printer,
            temporary_roots,
        )
        .await?;
    }

    state
        .discovered
        .retain(|(_, meta)| !state.unavailable.contains(&package_key(meta)));
    Ok(state.discovered)
}

async fn next_discovery_item(
    request: &ModuleDiscoveryRequest<'_>,
    state: &mut DiscoveryState,
    printer: &aos_cli_ui::output::Printer,
    temporary_roots: &mut Option<aos_deployment::store::temp_roots::TemporaryRoots>,
) -> Result<Option<(aos_deployment_format::model::Envelope, PackageKey, bool)>> {
    loop {
        if let Some(envelope) = state.original_envelopes.pop() {
            let key = (
                envelope.package.name.clone(),
                envelope.package.version.clone(),
                envelope.package.canonical_catalog().path,
            );
            return Ok(Some((envelope, key, true)));
        }

        let Some((registry_name, meta)) = state.pending.pop() else {
            return Ok(None);
        };
        let requester_key = package_key(&meta);
        if !state.seen.insert(requester_key.clone()) {
            continue;
        }
        ensure!(
            state.seen.len() <= 16_384,
            "native module companion closure exceeds its bound"
        );
        let envelope = load_envelope(
            request,
            &registry_name,
            &meta,
            request.download_only,
            true,
            printer,
            temporary_roots,
        )
        .await?;
        let required_requester = state.required.contains(&requester_key);
        return Ok(Some((envelope, requester_key, required_requester)));
    }
}

async fn discover_module_dependencies(
    request: &ModuleDiscoveryRequest<'_>,
    state: &mut DiscoveryState,
    dependencies: Vec<aos_deployment_format::model::ModuleDependency>,
    printer: &aos_cli_ui::output::Printer,
    temporary_roots: &mut Option<aos_deployment::store::temp_roots::TemporaryRoots>,
) -> Result<()> {
    for dependency in dependencies {
        let source = dependency.seed();
        let candidates = request
            .registries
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
            let candidate = load_envelope(
                request,
                &registry_name,
                &meta,
                true,
                true,
                printer,
                temporary_roots,
            )
            .await?;
            let compatible = match &candidate.module {
                Some(module) => dependency.accepts(module, &candidate.package.version)?,
                None => false,
            };
            if compatible {
                if dependency.is_ranged() {
                    state.discovered.push((registry_name.clone(), meta.clone()));
                    state.pending.push((registry_name, meta));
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
        if let Some(selected) = selected {
            state.discovered.push(selected.clone());
            state.pending.push(selected);
        }
    }
    Ok(())
}

async fn discover_runtime_dependencies<'a>(
    request: &ModuleDiscoveryRequest<'_>,
    state: &mut DiscoveryState,
    dependencies: impl Iterator<Item = &'a aos_deployment_format::model::Artifact>,
    requester_key: &PackageKey,
    required_requester: bool,
    printer: &aos_cli_ui::output::Printer,
    temporary_roots: &mut Option<aos_deployment::store::temp_roots::TemporaryRoots>,
) -> Result<()> {
    for dependency in dependencies {
        if request
            .retained_artifacts
            .iter()
            .any(|artifact| selected_artifact_matches(artifact, dependency))
        {
            continue;
        }
        if state.seen.iter().any(|(name, version, path)| {
            name == &dependency.name && version == &dependency.version && path == &dependency.path
        }) {
            continue;
        }

        let candidates = request
            .registries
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
            let candidate = load_envelope(
                request,
                &registry,
                &meta,
                true,
                false,
                printer,
                temporary_roots,
            )
            .await?;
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
            state.unavailable.insert(requester_key.clone());
            continue;
        };
        state.discovered.push(selected.clone());
        state.pending.push(selected);
    }
    Ok(())
}

async fn load_envelope(
    request: &ModuleDiscoveryRequest<'_>,
    registry_name: &str,
    meta: &PackageMeta,
    realize_before_read: bool,
    verify_catalog: bool,
    printer: &aos_cli_ui::output::Printer,
    temporary_roots: &mut Option<aos_deployment::store::temp_roots::TemporaryRoots>,
) -> Result<aos_deployment_format::model::Envelope> {
    let results = if realize_before_read {
        realize_companions(
            request.config,
            request.registries,
            registry_name,
            meta,
            printer,
            request.download_only,
            temporary_roots,
        )
        .await?
    } else {
        Vec::new()
    };
    let artifact = meta
        .deployment
        .as_ref()
        .context("native companion has no envelope")?;
    let envelope = if request.download_only {
        cached_envelope(artifact, meta, &results)?
    } else {
        aos_deployment::artifact::read_envelope(
            artifact,
            &meta.name,
            &meta.version,
            &meta.platform,
        )?
    };
    if verify_catalog {
        envelope.verify_catalog_resolution(
            meta.version_requirement.as_deref(),
            meta.os_version.as_deref(),
            &meta.module_dependencies,
        )?;
    }
    Ok(envelope)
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
        .map(|artifact| super::super::SecondaryArtifactDownload {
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
    let requests = super::super::build_secondary_artifact_download_requests(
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
    super::super::verify_secondary_artifact_downloads(&results, &artifacts)?;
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
    let codec = match result.compression.as_str() {
        "none" => aos_archive::Codec::None,
        "zstd" => aos_archive::Codec::Zstd,
        compression => anyhow::bail!("unsupported native envelope compression {compression}"),
    };
    let file = std::fs::File::open(&result.local_path)?;
    let nar = aos_archive::decompress_to_vec(
        file,
        codec,
        aos_archive::DecodeLimits::new(artifact.nar_size),
    )
    .map_err(|error| match error {
        aos_archive::ArchiveError::ExceedsOutputLimit { .. } => {
            anyhow::anyhow!("native envelope NAR size changed")
        }
        other => anyhow::Error::new(other),
    })?;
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

// A selected named output carries the canonical package identity and output
// map. Only its payload locator changes; its envelope and module remain exact.
pub(super) fn selected_artifact_matches(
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
