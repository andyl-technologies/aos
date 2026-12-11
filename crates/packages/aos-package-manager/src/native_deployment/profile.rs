//! System-profile application and bootstrap source reconciliation for native deployments.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use aos_activation::adapter::CancellationToken;
use aos_deployment::input::import_evaluation_input_retained;
use aos_deployment::retention::{ArtifactAdmission, NixStore};
use aos_deployment::transaction::journal_limits;
use aos_deployment_format::inventory::InstalledPackageRecord;
use aos_deployment_format::model::Deployment;
use aos_module_format::graph::GRAPH_LIMITS;
use aos_registry_client::types::ProfileScope;

use crate::profile::{Profile, deployment::ProfileDeployment};

use super::bootstrap::{self, BootstrapSources, RecoveredPublication};
use super::evaluate::retained_declarations;
use super::observer::{configure_profile_observer, configure_profile_observer_projected};
use super::trust::TrustedRoots;
use super::{
    EvaluationInputs, NativeDeploymentCommand, read_regular_document, read_retained_evaluation_in,
};

pub(super) struct ProfileApplyRequest<'a> {
    pub(super) path: &'a Path,
    pub(super) deployment: &'a Deployment,
    pub(super) image_admission: TrustedRoots,
    pub(super) image_evaluation: &'a EvaluationInputs,
    pub(super) cancellation: &'a CancellationToken,
    pub(super) sources: Option<BootstrapSources<'a>>,
    pub(super) recovered: Option<&'a RecoveredPublication>,
}

pub(super) fn apply_profile(
    command: &NativeDeploymentCommand,
    request: ProfileApplyRequest<'_>,
) -> Result<()> {
    let ProfileApplyRequest {
        path,
        deployment,
        image_admission: _image_admission,
        image_evaluation,
        cancellation,
        mut sources,
        recovered,
    } = request;
    ensure!(
        deployment.scope() == ["profile", "system"],
        "host deployment must use the system profile scope"
    );
    let inspection = Profile {
        path: path.to_owned(),
        scope: ProfileScope::System,
    };
    let _profile_guard = inspection.lock_mutation()?;
    let profile = Profile::open_at(path.to_owned(), ProfileScope::System)?;
    let admission = crate::native_registry::VerifiedRegistryRoots::new(
        command.nix_store.clone(),
        &command.state_directory.join("registry-admissions"),
    )?;
    let store = NixStore::open(
        command.nix_store.clone(),
        command.state_directory.join("roots"),
        admission,
    )?;
    let mut consumer = ProfileDeployment::open(&profile, store, journal_limits())?;
    configure_profile_observer(&mut consumer, &profile, None, cancellation)?;
    let recovering_reconciliation = consumer.pending_reconciliation();
    consumer.recover(cancellation)?;
    // The image seeds an empty profile. Subsequent boots reconcile the latest
    // committed package desired state, preserving operator installs and removals.
    let mut source_descriptor = match consumer.current() {
        Some(_) => profile
            .current_generation()?
            .context("committed profile pointer is absent")?
            .path
            .join("evaluation.json"),
        None => command.input.join("evaluation.json"),
    };
    let mut projected_observer = None;
    let (mut deployment, installed, mut evaluation) = match consumer.current() {
        Some(committed) => {
            let generation = profile
                .current_generation()?
                .context("committed profile pointer is absent")?;
            (
                committed.deployment.clone(),
                crate::profile::meta::list_meta(&profile)?,
                EvaluationInputs::read(&generation.path.join("evaluation.json"))?,
            )
        }
        None => {
            let installed: Vec<InstalledPackageRecord> = GRAPH_LIMITS.decode(
                &read_regular_document(&command.input.join("installed.json"))?,
                "image installed package metadata",
            )?;
            (deployment.clone(), installed, image_evaluation.clone())
        }
    };
    let mut admission = crate::native_registry::VerifiedRegistryRoots::new(
        command.nix_store.clone(),
        &command.state_directory.join("registry-admissions"),
    )?;
    let (identity, mut descriptor) = read_retained_evaluation_in(
        &source_descriptor,
        &deployment,
        &command.nix_store,
        cancellation,
    )?;
    source_descriptor = identity;
    ensure!(
        descriptor.scope == deployment.scope() && descriptor.packages == deployment.resolved(),
        "retained evaluation descriptor differs from native desired packages"
    );
    let mut temporary_roots =
        aos_deployment::store::temp_roots::TemporaryRoots::open(&command.nix_store, cancellation)?;
    temporary_roots.retain(
        deployment.inputs().iter().cloned().chain(
            deployment
                .artifacts()
                .iter()
                .map(|artifact| artifact.path.clone()),
        ),
        cancellation,
    )?;
    if let Some(sources) = sources.as_mut() {
        sources.authority.verify_integrity()?;
        let proof_root = bootstrap::root(&sources.authority.proof)?;
        if consumer.current().is_some() {
            ensure!(
                descriptor.supplemental_inputs.contains(&proof_root)
                    && admission.has_source_authority(&proof_root, &sources.authority),
                "committed profile has a different bootstrap source authority"
            );
        } else {
            let added_roots = sources
                .configuration
                .iter()
                .chain(&sources.runtime.entrypoints)
                .chain(sources.supplemental_inputs)
                .chain([&sources.runtime.store_path, &proof_root])
                .map(|path| bootstrap::root(path))
                .collect::<Result<BTreeSet<_>>>()?;
            temporary_roots.retain(
                added_roots
                    .iter()
                    .map(|root| {
                        root.to_str()
                            .context("bootstrap root is not UTF-8")
                            .map(str::to_owned)
                    })
                    .collect::<Result<Vec<_>>>()?,
                cancellation,
            )?;
            for root in &added_roots {
                let root = root.to_str().context("bootstrap root is not UTF-8")?;
                sources.admission.admit(root)?;
                admission.trust_authorized_input(root, &sources.authority)?;
            }
            descriptor
                .configuration
                .extend(sources.configuration.iter().cloned());
            descriptor.runtime_configuration = sources.runtime.entrypoints.clone();
            descriptor.supplemental_inputs.extend(
                sources
                    .supplemental_inputs
                    .iter()
                    .map(|path| bootstrap::root(path))
                    .collect::<Result<Vec<_>>>()?,
            );
            descriptor.supplemental_inputs.push(proof_root);
            descriptor
                .supplemental_inputs
                .push(sources.runtime.store_path.clone());
            descriptor.supplemental_inputs.sort();
            descriptor.supplemental_inputs.dedup();
            let staging = tempfile::tempdir_in(&profile.path)?;
            source_descriptor = import_evaluation_input_retained(
                &descriptor,
                &command.nix_store,
                staging.path(),
                cancellation,
                &mut temporary_roots,
            )?;
            admission.trust_runtime_input(
                source_descriptor
                    .to_str()
                    .context("bootstrap descriptor is not UTF-8")?,
            )?;
            let supplemental = descriptor
                .supplemental_inputs
                .iter()
                .map(|path| {
                    bootstrap::root(path).and_then(|root| {
                        Ok(root
                            .to_str()
                            .context("bootstrap root is not UTF-8")?
                            .to_owned())
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            let retained_inputs = deployment
                .inputs()
                .iter()
                .cloned()
                .chain(supplemental)
                .map(PathBuf::from)
                .collect();
            let declarations = retained_declarations(
                &descriptor.package_envelopes,
                descriptor.os_release.as_ref(),
                &command.nix_store,
            )?;
            let evaluator = aos_deployment::evaluation::Evaluation {
                os_release: descriptor.os_release.clone(),
                os_requirements: declarations.os_requirements,
                package_releases: declarations.package_releases,
                module_requirements: descriptor
                    .resolution_lock
                    .as_ref()
                    .map_or_else(Vec::new, |lock| lock.module_requirements()),
                nix_store: command.nix_store.clone(),
                library: descriptor.library.clone(),
                scope: descriptor.scope.clone(),
                packages: descriptor.packages.clone(),
                configuration: descriptor
                    .configuration
                    .iter()
                    .chain(&descriptor.runtime_configuration)
                    .cloned()
                    .collect(),
                retained_inputs,
                evaluation_input: Some(source_descriptor.clone()),
            };
            let mut session = evaluator.session(staging.path());
            let names: BTreeSet<String> = session
                .selected_packages(cancellation)?
                .into_iter()
                .collect();
            if !names.is_empty() {
                // Metadata authorizes only these source bytes. Package roots
                // are acquired separately under their original registry release.
                admission.persist(&command.state_directory.join("registry-admissions"))?;
                drop(consumer);
                let config = aos_registry_client::config::ApmConfig::load(ProfileScope::System)?;
                return crate::install::native::configuration::apply_from_descriptor(
                    crate::install::native::configuration::DescriptorApplyRequest {
                        config: &config,
                        profile: &profile,
                        installed: &installed,
                        descriptor,
                        baseline: deployment,
                        names,
                        cancellation,
                    },
                    &aos_cli_ui::output::Printer::new(0, true, false),
                );
            }
            let projected = session.evaluate_with_observer(60_000, cancellation)?;
            deployment = projected.deployment;
            projected_observer = Some(projected.observer);
            evaluation = EvaluationInputs::read(&source_descriptor)?;
            admission.persist(&command.state_directory.join("registry-admissions"))?;
        }
    }
    let (descriptor_root, _) = aos_deployment::nix::store_root_and_suffix(&source_descriptor)?;
    let descriptor_root = descriptor_root
        .to_str()
        .context("descriptor root is not UTF-8")?;
    ensure!(
        deployment
            .inputs()
            .iter()
            .any(|root| root == descriptor_root),
        "evaluation descriptor is not retained"
    );
    admission.admit(descriptor_root)?;
    evaluation.admit(&deployment, &mut admission)?;
    let selected: BTreeSet<_> = deployment
        .artifacts()
        .iter()
        .map(|artifact| artifact.path.as_str())
        .collect();
    let paths: BTreeSet<_> = installed
        .iter()
        .map(|meta| meta.store_path.as_str())
        .collect();
    ensure!(
        paths.len() == installed.len() && paths == selected,
        "image installed metadata differs from native payloads"
    );
    for meta in &installed {
        let package = meta
            .apm
            .as_ref()
            .context("image package lacks native metadata")?;
        let artifact = package
            .deployment
            .as_ref()
            .context("image package lacks its native envelope")?;
        ensure!(
            deployment.inputs().contains(&artifact.store_path),
            "image envelope is not retained"
        );
        admission.admit(&artifact.store_path)?;
        let envelope = aos_deployment::artifact::read_envelope_in(
            artifact,
            &package.name,
            &package.version,
            &aos_registry_format::platform::native_platform(),
            &command.nix_store,
            cancellation,
        )?;
        ensure!(
            envelope
                .package
                .outputs
                .values()
                .any(|path| path == &meta.store_path),
            "image envelope differs from installed payload"
        );
        for documentation in [&package.module_documentation].into_iter().flatten() {
            ensure!(
                deployment.inputs().contains(&documentation.store_path),
                "image documentation is not retained"
            );
            admission.admit(&documentation.store_path)?;
        }
    }
    // Refresh admission after evaluation while keeping the authoritative
    // journals locked and replayed. Source receipts precede any new graph intent.
    let store = NixStore::open(
        command.nix_store.clone(),
        command.state_directory.join("roots"),
        admission,
    )?;
    consumer.replace_store(store);
    configure_profile_observer_projected(
        &mut consumer,
        &profile,
        Some((&source_descriptor, &deployment)),
        projected_observer.as_ref(),
        cancellation,
    )?;
    if let Some(current) = consumer.current()
        && current.deployment.id()? == deployment.id()?
    {
        // Recovery already completed the original durable attempt. A fresh
        // attempt here would repeat transaction-scoped work during that retry.
        let number = profile
            .current_generation()?
            .context("committed profile pointer is absent")?
            .number;
        if recovering_reconciliation
            || recovered.is_some_and(|recovered| {
                recovered.matches_live(number, current.sequence, &current.content)
            })
        {
            return Ok(());
        }
        return consumer.reconcile_current(cancellation);
    }

    let generation = profile.new_generation()?;
    let staged = Profile {
        path: generation.path.clone(),
        scope: profile.scope,
    };
    fs::create_dir_all(generation.path.join("usr"))?;
    for meta in &installed {
        let hash = aos_registry_client::registry::store_path_hash(&meta.store_path);
        std::os::unix::fs::symlink(&meta.store_path, generation.path.join("usr").join(hash))?;
        crate::profile::meta::write_meta(&staged, hash, meta)?;
    }
    crate::profile::merge::build_generation_fhs_tree(
        &generation,
        &aos_cli_ui::output::Printer::new(0, true, false),
    )?;
    EvaluationInputs::retain_descriptor(&source_descriptor, &generation)?;
    consumer.apply(&deployment, &generation, cancellation)
}
