//! Native deployment preparation, evaluation, and transaction commit.
//!
//! Evaluation context loading, scope selection, companion verification, and
//! payload filtering live in [`scope`].

mod scope;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use aos_deployment::evaluation::Evaluation;
use aos_deployment::retention::NixStore;
use aos_deployment::transaction::journal_limits;
use aos_deployment_format::input::EvaluationInput;
use aos_deployment_format::inventory::InstalledPackageRecord;
use aos_deployment_format::model::Deployment;
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::RegistrySet;
use aos_registry_format::consumer::PackageMeta;

use crate::native_deployment::EvaluationInputs;
use crate::native_registry::{NativeRegistry, VerifiedRegistryRoots};
use crate::profile::deployment::ProfileDeployment;
use crate::profile::{Generation, Profile};
use crate::resolve::ResolvedClosure;

use super::lifecycle::packaged_path;

#[cfg(test)]
pub(super) use scope::{resolve_scope_packages, select_payload, select_scope_payloads};

use scope::{
    collect_scope_selection, load_evaluation_context, profile_scope_components,
    select_scope_payloads as filter_scope_payloads, verify_chosen_companions,
};

pub(crate) struct Prepared {
    config: ApmConfig,
    pub(super) deployment: Deployment,
    admission: VerifiedRegistryRoots,
    pub(super) executable: PathBuf,
    pub(super) evaluation_input: PathBuf,
    observer: serde_json::Value,
    _temporary_roots: aos_deployment::store::temp_roots::TemporaryRoots,
    pub(crate) additional: Vec<(String, PackageMeta)>,
}

/// Refuses legacy package metadata before opening a store connection or importing bytes.
///
/// # Errors
///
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

pub(crate) struct PrepareRequest<'a> {
    pub(crate) config: &'a ApmConfig,
    pub(crate) profile: &'a Profile,
    pub(crate) registries: &'a RegistrySet,
    pub(crate) installed: &'a [InstalledPackageRecord],
    pub(crate) closures: &'a [ResolvedClosure],
    pub(crate) realized_modules: &'a [(String, PackageMeta)],
    pub(crate) obsolete: &'a HashSet<String>,
    pub(crate) refresh_names: Option<&'a BTreeSet<String>>,
}

pub(super) struct PrepareInputs<'a> {
    pub(super) runtime: Option<&'a crate::runtime_modules::RuntimeModuleSnapshot>,
    pub(super) base: Option<(EvaluationInput, Deployment)>,
    pub(super) configured_names: &'a BTreeSet<String>,
}

pub(crate) fn prepare(request: &PrepareRequest<'_>) -> Result<Prepared> {
    let configured_names = BTreeSet::new();
    prepare_with_inputs(
        request,
        PrepareInputs {
            runtime: None,
            base: None,
            configured_names: &configured_names,
        },
    )
}

pub(super) fn prepare_with_inputs(
    request: &PrepareRequest<'_>,
    inputs: PrepareInputs<'_>,
) -> Result<Prepared> {
    let PrepareRequest {
        config,
        profile,
        registries,
        installed,
        closures,
        realized_modules,
        obsolete,
        refresh_names,
    } = *request;
    let PrepareInputs {
        runtime,
        base,
        configured_names,
    } = inputs;
    validate_package_envelopes(installed, closures)?;

    let executable = packaged_path("AOS_NIX_STORE")?;
    let temporary_roots =
        aos_deployment::store::temp_roots::TemporaryRoots::open(&executable, &Default::default())?;
    let mut admission = VerifiedRegistryRoots::new(
        executable.clone(),
        &profile.path.join("deployment/registry-admissions"),
    )?;

    let context = load_evaluation_context(profile, &executable, &mut admission, base, runtime)?;
    let mut resolver = NativeRegistry::new(registries, admission);
    if let Some((descriptor, desired)) = &context.retained_context {
        resolver.retain_modules(descriptor, desired)?;
    }

    let selection = collect_scope_selection(
        &mut resolver,
        installed,
        closures,
        realized_modules,
        obsolete,
        &context.retained_modules,
        configured_names,
    )?;

    let solver_cancellation = crate::cancellation::AbilityCancellationGuard::install()?;
    let system = aos_registry_format::platform::native_platform();
    let (packages, resolution_lock) =
        resolver.resolve_scope(crate::native_registry::ScopeResolutionRequest {
            system: &system,
            roots: selection.roots,
            payloads: &selection.payloads,
            allow_resolution: !closures.is_empty() || refresh_names.is_some(),
            refresh_names,
            cancellation: solver_cancellation.token(),
            os_release: context.evaluation_inputs.os_release.as_ref(),
        })?;
    let packages = filter_scope_payloads(packages, selection.payloads)?;
    let additional = packages
        .artifacts
        .iter()
        .filter(|artifact| !selection.selected.contains(&artifact.path))
        .map(|artifact| resolver.metadata(&artifact.path))
        .collect::<Result<Vec<_>>>()?;

    let scope = profile_scope_components(profile)?;
    let retained_inputs: Vec<PathBuf> = resolver
        .retained_inputs()
        .into_iter()
        .chain(
            context
                .evaluation_inputs
                .supplemental_inputs
                .iter()
                .cloned(),
        )
        .chain(runtime.map(|snapshot| snapshot.store_path.clone()))
        .collect();
    let module_envelopes = resolver.module_envelopes(&packages)?;
    let package_envelopes = resolver.package_envelopes(&packages)?;
    verify_chosen_companions(
        config,
        realized_modules,
        &module_envelopes,
        &package_envelopes,
        resolution_lock.as_ref(),
    )?;

    let admission = resolver.into_admission();
    evaluate_and_assemble_prepared(EvaluationAssembly {
        config,
        profile,
        executable,
        temporary_roots,
        admission,
        evaluation_inputs: context.evaluation_inputs,
        scope,
        packages,
        module_envelopes,
        package_envelopes,
        resolution_lock,
        retained_inputs,
        additional,
    })
}

struct EvaluationAssembly<'a> {
    config: &'a ApmConfig,
    profile: &'a Profile,
    executable: PathBuf,
    temporary_roots: aos_deployment::store::temp_roots::TemporaryRoots,
    admission: VerifiedRegistryRoots,
    evaluation_inputs: EvaluationInputs,
    scope: Vec<String>,
    packages: aos_deployment_format::model::ResolvedPackages,
    module_envelopes: BTreeMap<String, PathBuf>,
    package_envelopes: BTreeMap<String, PathBuf>,
    resolution_lock: Option<aos_deployment_format::resolution_lock::ResolutionLock>,
    retained_inputs: Vec<PathBuf>,
    additional: Vec<(String, PackageMeta)>,
}

fn evaluate_and_assemble_prepared(assembly: EvaluationAssembly<'_>) -> Result<Prepared> {
    let EvaluationAssembly {
        config,
        profile,
        executable,
        mut temporary_roots,
        mut admission,
        evaluation_inputs,
        scope,
        packages,
        module_envelopes,
        package_envelopes,
        resolution_lock,
        retained_inputs,
        additional,
    } = assembly;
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
