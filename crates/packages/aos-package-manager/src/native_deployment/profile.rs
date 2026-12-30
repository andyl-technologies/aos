//! System-profile application and bootstrap source reconciliation for native deployments.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use aos_activation::adapter::CancellationToken;
use aos_deployment::input::import_evaluation_input_retained;
use aos_deployment::retention::{ArtifactAdmission, NixStore};
use aos_deployment::store::temp_roots::TemporaryRoots;
use aos_deployment::transaction::journal_limits;
use aos_deployment_format::input::EvaluationInput;
use aos_deployment_format::inventory::InstalledPackageRecord;
use aos_deployment_format::model::Deployment;
use aos_module_format::graph::GRAPH_LIMITS;
use aos_registry_client::types::ProfileScope;

use crate::native_registry::VerifiedRegistryRoots;
use crate::profile::{Generation, Profile, deployment::ProfileDeployment};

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

struct BaselineProfileState {
    source_descriptor: PathBuf,
    deployment: Deployment,
    installed: Vec<InstalledPackageRecord>,
    evaluation: EvaluationInputs,
    descriptor: EvaluationInput,
    admission: VerifiedRegistryRoots,
    temporary_roots: TemporaryRoots,
    projected_observer: Option<serde_json::Value>,
}

pub(super) fn apply_profile(
    command: &NativeDeploymentCommand,
    request: ProfileApplyRequest<'_>,
) -> Result<()> {
    let ProfileApplyRequest {
        path,
        deployment,
        image_admission,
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
    let (mut consumer, recovering_reconciliation) =
        open_and_recover_consumer(command, &profile, &image_admission, cancellation)?;

    let mut baseline = load_baseline_state(
        command,
        &profile,
        &consumer,
        deployment,
        &image_admission,
        image_evaluation,
        cancellation,
    )?;

    if let Some(sources) = sources.as_mut()
        && let Some(selection) = reconcile_bootstrap_sources(
            command,
            &profile,
            consumer.current().is_some(),
            &mut baseline,
            sources,
            cancellation,
        )?
    {
        // Metadata authorizes only these source bytes. Package roots
        // are acquired separately under their original registry release.
        drop(consumer);
        let config = aos_registry_client::config::ApmConfig::load(ProfileScope::System)?;
        let effective_config = crate::install::native::configuration::with_extra_caches(
            &config,
            &selection.extra_caches,
        );
        return crate::install::native::configuration::apply_from_descriptor(
            crate::install::native::configuration::DescriptorApplyRequest {
                config: &effective_config,
                profile: &profile,
                installed: &baseline.installed,
                descriptor: baseline.descriptor,
                baseline: baseline.deployment,
                names: selection.packages.into_iter().collect(),
                cancellation,
            },
            &aos_cli_ui::output::Printer::new(0, true, false),
        );
    }

    verify_profile_admissions(command, &mut baseline, cancellation)?;

    // Refresh admission after evaluation while keeping the authoritative
    // journals locked and replayed. Source receipts precede any new graph intent.
    let store = NixStore::open(
        command.nix_store.clone(),
        command.state_directory.join("roots"),
        baseline.admission,
    )?;
    consumer.replace_store(store);
    configure_profile_observer_projected(
        &mut consumer,
        &profile,
        Some((&baseline.source_descriptor, &baseline.deployment)),
        baseline.projected_observer.as_ref(),
        cancellation,
    )?;

    if let Some(current) = consumer.current()
        && current.deployment.id()? == baseline.deployment.id()?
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

    let generation =
        stage_profile_generation(&profile, &baseline.installed, &baseline.source_descriptor)?;
    consumer.apply(&baseline.deployment, &generation, cancellation)
}

fn open_and_recover_consumer<'a>(
    command: &NativeDeploymentCommand,
    profile: &'a Profile,
    image_admission: &TrustedRoots,
    cancellation: &CancellationToken,
) -> Result<(ProfileDeployment<'a, NixStore<VerifiedRegistryRoots>>, bool)> {
    let mut admission = VerifiedRegistryRoots::new(
        command.nix_store.clone(),
        &command.state_directory.join("registry-admissions"),
    )?;
    admission.inherit_image_verified_from(image_admission);
    let store = NixStore::open(
        command.nix_store.clone(),
        command.state_directory.join("roots"),
        admission,
    )?;
    let mut consumer = ProfileDeployment::open(profile, store, journal_limits())?;
    configure_profile_observer(&mut consumer, profile, None, cancellation)?;
    let recovering_reconciliation = consumer.pending_reconciliation();
    consumer.recover(cancellation)?;
    Ok((consumer, recovering_reconciliation))
}

fn load_baseline_state(
    command: &NativeDeploymentCommand,
    profile: &Profile,
    consumer: &ProfileDeployment<'_, NixStore<VerifiedRegistryRoots>>,
    image_deployment: &Deployment,
    image_admission: &TrustedRoots,
    image_evaluation: &EvaluationInputs,
    cancellation: &CancellationToken,
) -> Result<BaselineProfileState> {
    // The image seeds an empty profile. Subsequent boots reconcile the latest
    // committed package desired state, preserving operator installs and removals.
    let (source_descriptor, deployment, installed, evaluation) = match consumer.current() {
        Some(committed) => {
            let generation = profile
                .current_generation()?
                .context("committed profile pointer is absent")?;
            (
                generation.path.join("evaluation.json"),
                committed.deployment.clone(),
                crate::profile::meta::list_meta(profile)?,
                EvaluationInputs::read(&generation.path.join("evaluation.json"))?,
            )
        }
        None => {
            let installed: Vec<InstalledPackageRecord> = GRAPH_LIMITS.decode(
                &read_regular_document(&command.input.join("installed.json"))?,
                "image installed package metadata",
            )?;
            (
                command.input.join("evaluation.json"),
                image_deployment.clone(),
                installed,
                image_evaluation.clone(),
            )
        }
    };

    let mut admission = VerifiedRegistryRoots::new(
        command.nix_store.clone(),
        &command.state_directory.join("registry-admissions"),
    )?;
    admission.inherit_image_verified_from(image_admission);
    let (source_descriptor, descriptor) = read_retained_evaluation_in(
        &source_descriptor,
        &deployment,
        &command.nix_store,
        cancellation,
    )?;
    ensure!(
        descriptor.scope == deployment.scope() && descriptor.packages == deployment.resolved(),
        "retained evaluation descriptor differs from native desired packages"
    );

    let mut temporary_roots = TemporaryRoots::open(&command.nix_store, cancellation)?;
    temporary_roots.retain(
        deployment.inputs().iter().cloned().chain(
            deployment
                .artifacts()
                .iter()
                .map(|artifact| artifact.path.clone()),
        ),
        cancellation,
    )?;

    Ok(BaselineProfileState {
        source_descriptor,
        deployment,
        installed,
        evaluation,
        descriptor,
        admission,
        temporary_roots,
        projected_observer: None,
    })
}

fn reconcile_bootstrap_sources(
    command: &NativeDeploymentCommand,
    profile: &Profile,
    has_committed_profile: bool,
    baseline: &mut BaselineProfileState,
    sources: &mut BootstrapSources<'_>,
    cancellation: &CancellationToken,
) -> Result<Option<aos_deployment::evaluation::HostPackageSelection>> {
    sources.authority.verify_integrity()?;
    let proof_root = bootstrap::root(&sources.authority.proof)?;
    if has_committed_profile {
        ensure!(
            baseline
                .descriptor
                .supplemental_inputs
                .contains(&proof_root)
                && baseline
                    .admission
                    .has_source_authority(&proof_root, &sources.authority),
            "committed profile has a different bootstrap source authority"
        );
        return Ok(None);
    }

    admit_bootstrap_inputs(baseline, sources, proof_root, cancellation)?;

    let staging = tempfile::tempdir_in(&profile.path)?;
    baseline.source_descriptor = import_evaluation_input_retained(
        &baseline.descriptor,
        &command.nix_store,
        staging.path(),
        cancellation,
        &mut baseline.temporary_roots,
    )?;
    baseline.admission.trust_runtime_input(
        baseline
            .source_descriptor
            .to_str()
            .context("bootstrap descriptor is not UTF-8")?,
    )?;

    let evaluator = build_bootstrap_evaluator(command, baseline)?;
    let mut session = evaluator.session(staging.path());
    let selection = session.host_package_selection(cancellation)?;
    if !selection.packages.is_empty() {
        baseline
            .admission
            .persist(&command.state_directory.join("registry-admissions"))?;
        return Ok(Some(selection));
    }

    let projected = session.evaluate_with_observer(60_000, cancellation)?;
    baseline.deployment = projected.deployment;
    baseline.projected_observer = Some(projected.observer);
    baseline.evaluation = EvaluationInputs::read(&baseline.source_descriptor)?;
    baseline
        .admission
        .persist(&command.state_directory.join("registry-admissions"))?;
    Ok(None)
}

fn admit_bootstrap_inputs(
    baseline: &mut BaselineProfileState,
    sources: &mut BootstrapSources<'_>,
    proof_root: PathBuf,
    cancellation: &CancellationToken,
) -> Result<()> {
    let added_roots = sources
        .configuration
        .iter()
        .chain(&sources.runtime.entrypoints)
        .chain(sources.supplemental_inputs)
        .chain([&sources.runtime.store_path, &proof_root])
        .map(|path| bootstrap::root(path))
        .collect::<Result<BTreeSet<_>>>()?;
    baseline.temporary_roots.retain(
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
        baseline
            .admission
            .trust_authorized_input(root, &sources.authority)?;
    }
    baseline
        .descriptor
        .configuration
        .extend(sources.configuration.iter().cloned());
    baseline.descriptor.runtime_configuration = sources.runtime.entrypoints.clone();
    baseline.descriptor.supplemental_inputs.extend(
        sources
            .supplemental_inputs
            .iter()
            .map(|path| bootstrap::root(path))
            .collect::<Result<Vec<_>>>()?,
    );
    baseline.descriptor.supplemental_inputs.push(proof_root);
    baseline
        .descriptor
        .supplemental_inputs
        .push(sources.runtime.store_path.clone());
    baseline.descriptor.supplemental_inputs.sort();
    baseline.descriptor.supplemental_inputs.dedup();
    Ok(())
}

fn build_bootstrap_evaluator(
    command: &NativeDeploymentCommand,
    baseline: &BaselineProfileState,
) -> Result<aos_deployment::evaluation::Evaluation> {
    let supplemental = baseline
        .descriptor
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
    let retained_inputs = baseline
        .deployment
        .inputs()
        .iter()
        .cloned()
        .chain(supplemental)
        .map(PathBuf::from)
        .collect();
    let declarations = retained_declarations(
        &baseline.descriptor.package_envelopes,
        baseline.descriptor.os_release.as_ref(),
        &command.nix_store,
    )?;
    Ok(aos_deployment::evaluation::Evaluation {
        os_release: baseline.descriptor.os_release.clone(),
        os_requirements: declarations.os_requirements,
        package_releases: declarations.package_releases,
        module_requirements: baseline
            .descriptor
            .resolution_lock
            .as_ref()
            .map_or_else(Vec::new, |lock| lock.module_requirements()),
        nix_store: command.nix_store.clone(),
        library: baseline.descriptor.library.clone(),
        scope: baseline.descriptor.scope.clone(),
        packages: baseline.descriptor.packages.clone(),
        configuration: baseline
            .descriptor
            .configuration
            .iter()
            .chain(&baseline.descriptor.runtime_configuration)
            .cloned()
            .collect(),
        retained_inputs,
        evaluation_input: Some(baseline.source_descriptor.clone()),
    })
}

fn verify_profile_admissions(
    command: &NativeDeploymentCommand,
    baseline: &mut BaselineProfileState,
    cancellation: &CancellationToken,
) -> Result<()> {
    let (descriptor_root, _) =
        aos_deployment::nix::store_root_and_suffix(&baseline.source_descriptor)?;
    let descriptor_root = descriptor_root
        .to_str()
        .context("descriptor root is not UTF-8")?;
    ensure!(
        baseline
            .deployment
            .inputs()
            .iter()
            .any(|root| root == descriptor_root),
        "evaluation descriptor is not retained"
    );
    let selected: BTreeSet<_> = baseline
        .deployment
        .artifacts()
        .iter()
        .map(|artifact| artifact.path.as_str())
        .collect();
    let paths: BTreeSet<_> = baseline
        .installed
        .iter()
        .map(|meta| meta.store_path.as_str())
        .collect();
    ensure!(
        paths.len() == baseline.installed.len() && paths == selected,
        "image installed metadata differs from native payloads"
    );

    let mut roots_to_admit: BTreeSet<&str> = BTreeSet::new();
    roots_to_admit.insert(descriptor_root);
    for meta in &baseline.installed {
        let package = meta
            .apm
            .as_ref()
            .context("image package lacks native metadata")?;
        let artifact = package
            .deployment
            .as_ref()
            .context("image package lacks its native envelope")?;
        ensure!(
            baseline.deployment.inputs().contains(&artifact.store_path),
            "image envelope is not retained"
        );
        roots_to_admit.insert(artifact.store_path.as_str());
        for documentation in [&package.module_documentation].into_iter().flatten() {
            ensure!(
                baseline
                    .deployment
                    .inputs()
                    .contains(&documentation.store_path),
                "image documentation is not retained"
            );
            roots_to_admit.insert(documentation.store_path.as_str());
        }
    }
    let ordered_roots: Vec<&str> = roots_to_admit.into_iter().collect();
    baseline.admission.admit_batch(&ordered_roots)?;
    baseline
        .evaluation
        .admit(&baseline.deployment, &mut baseline.admission)?;

    for meta in &baseline.installed {
        let package = meta
            .apm
            .as_ref()
            .context("image package lacks native metadata")?;
        let artifact = package
            .deployment
            .as_ref()
            .context("image package lacks its native envelope")?;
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
    }
    Ok(())
}

fn stage_profile_generation(
    profile: &Profile,
    installed: &[InstalledPackageRecord],
    source_descriptor: &Path,
) -> Result<Generation> {
    let generation = profile.new_generation()?;
    let staged = Profile {
        path: generation.path.clone(),
        scope: profile.scope,
    };
    fs::create_dir_all(generation.path.join("usr"))?;
    for meta in installed {
        let hash = aos_registry_client::registry::store_path_hash(&meta.store_path);
        std::os::unix::fs::symlink(&meta.store_path, generation.path.join("usr").join(hash))?;
        crate::profile::meta::write_meta(&staged, hash, meta)?;
    }
    crate::profile::merge::build_generation_fhs_tree(
        &generation,
        &aos_cli_ui::output::Printer::new(0, true, false),
    )?;
    EvaluationInputs::retain_descriptor(source_descriptor, &generation)?;
    Ok(generation)
}
