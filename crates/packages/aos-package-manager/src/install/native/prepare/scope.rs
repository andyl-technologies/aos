//! Native scope selection, retained evaluation loading, companion provenance
//! checks, and payload filtering.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use aos_deployment::retention::ArtifactAdmission;
use aos_deployment_format::input::EvaluationInput;
use aos_deployment_format::inventory::InstalledPackageRecord;
use aos_deployment_format::model::Deployment;
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::store_path_hash;
use aos_registry_format::consumer::PackageMeta;

use crate::native_deployment::EvaluationInputs;
use crate::native_registry::{NativeRegistry, VerifiedRegistryRoots};
use crate::profile::Profile;
use crate::resolve::ResolvedClosure;

use super::super::lifecycle::packaged_path;

pub(super) struct EvaluationContext {
    pub(super) evaluation_inputs: EvaluationInputs,
    pub(super) retained_modules: BTreeSet<String>,
    pub(super) retained_context: Option<(EvaluationInput, Deployment)>,
}

pub(super) struct ScopeSelection {
    pub(super) roots: Vec<aos_deployment_format::model::Envelope>,
    pub(super) payloads: Vec<aos_deployment_format::model::Artifact>,
    pub(super) selected: BTreeSet<String>,
}

pub(super) fn load_evaluation_context(
    profile: &Profile,
    executable: &Path,
    admission: &mut VerifiedRegistryRoots,
    base: Option<(EvaluationInput, Deployment)>,
    runtime: Option<&crate::runtime_modules::RuntimeModuleSnapshot>,
) -> Result<EvaluationContext> {
    // A mutation snapshots the currently selected target once. Historical
    // descriptors remain unchanged for replay; their release is not a new solve's host.
    let current_os_release = crate::environment::os_release()?;
    let mut retained_modules = BTreeSet::new();
    let mut retained_context = None;
    let retained = match base {
        Some(retained) => Some(retained),
        None => load_profile_retained_evaluation(profile, executable)?,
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
        None => {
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

    Ok(EvaluationContext {
        evaluation_inputs,
        retained_modules,
        retained_context,
    })
}

fn load_profile_retained_evaluation(
    profile: &Profile,
    executable: &Path,
) -> Result<Option<(EvaluationInput, Deployment)>> {
    match profile.current_generation()? {
        Some(generation) if generation.path.join("native-deployment.json").is_file() => {
            let committed =
                crate::profile::deployment::committed_generation(&profile.path, generation.number)?;
            let (_, descriptor) = crate::native_deployment::read_retained_evaluation_in(
                &generation.path.join("evaluation.json"),
                &committed.deployment,
                executable,
                &aos_activation::adapter::CancellationToken::default(),
            )?;
            Ok(Some((descriptor, committed.deployment)))
        }
        _ => Ok(None),
    }
}

pub(super) fn collect_scope_selection(
    resolver: &mut NativeRegistry<'_>,
    installed: &[InstalledPackageRecord],
    closures: &[ResolvedClosure],
    realized_modules: &[(String, PackageMeta)],
    obsolete: &HashSet<String>,
    retained_modules: &BTreeSet<String>,
    configured_names: &BTreeSet<String>,
) -> Result<ScopeSelection> {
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

    Ok(ScopeSelection {
        roots,
        payloads,
        selected,
    })
}

pub(super) fn profile_scope_components(profile: &Profile) -> Result<Vec<String>> {
    Ok(vec![
        "profile".into(),
        match profile.scope {
            aos_registry_client::types::ProfileScope::System => "system".into(),
            aos_registry_client::types::ProfileScope::User => profile
                .path
                .to_str()
                .context("profile path is not UTF-8")?
                .into(),
        },
    ])
}

pub(super) fn verify_chosen_companions(
    config: &ApmConfig,
    realized_modules: &[(String, PackageMeta)],
    module_envelopes: &BTreeMap<String, PathBuf>,
    package_envelopes: &BTreeMap<String, PathBuf>,
    resolution_lock: Option<&aos_deployment_format::resolution_lock::ResolutionLock>,
) -> Result<()> {
    let chosen_companions = module_envelopes
        .values()
        .chain(package_envelopes.values())
        .chain(
            resolution_lock
                .iter()
                .flat_map(|lock| lock.requesters.values()),
        )
        .collect::<BTreeSet<_>>();
    crate::install::verify_package_provenance_entries_from_cache_with_policy(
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
    Ok(())
}

pub(in crate::install::native) fn select_payload(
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

#[cfg(test)]
pub(in crate::install::native) fn resolve_scope_packages(
    system: &str,
    modules: Vec<aos_deployment_format::model::Envelope>,
    payloads: Vec<aos_deployment_format::model::Artifact>,
    resolver: &mut impl aos_deployment::evaluation::PackageResolver,
) -> Result<aos_deployment_format::model::ResolvedPackages> {
    let resolved = aos_deployment::evaluation::resolve_packages(system, modules, resolver)?;
    select_scope_payloads(resolved, payloads)
}

pub(in crate::install::native) fn select_scope_payloads(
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
