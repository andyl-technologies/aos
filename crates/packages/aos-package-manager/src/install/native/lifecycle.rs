//! Native profile recovery, reconfiguration, runtime snapshots, rollback, and pruning.

use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use aos_deployment::retention::{ArtifactAdmission, NixStore};
use aos_deployment::transaction::journal_limits;
use aos_deployment_format::model::Deployment;
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::{RegistrySet, store_path_hash};

use crate::native_deployment::EvaluationInputs;
use crate::native_registry::VerifiedRegistryRoots;
use crate::profile::deployment::ProfileDeployment;
use crate::profile::{Generation, Profile};

use super::configuration;
use super::prepare::prepare_with_inputs;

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
    let selection = configuration::host_package_selection(
        &descriptor,
        &packaged_path("AOS_NIX_STORE")?,
        &Default::default(),
    )?;
    let names: BTreeSet<String> = selection.packages.into_iter().collect();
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
    let effective_config = configuration::with_extra_caches(config, &selection.extra_caches);
    let packages = configuration::acquire(&effective_config, names, &installed, printer)?;
    let obsolete = HashSet::new();
    let prepared = prepare_with_inputs(
        &super::PrepareRequest {
            config,
            profile,
            registries: &packages.registries,
            installed: &installed,
            closures: &packages.closures,
            realized_modules: &packages.modules,
            obsolete: &obsolete,
            refresh_names: None,
        },
        super::PrepareInputs {
            runtime: Some(runtime),
            base: None,
            configured_names: &packages.names,
        },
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
    let registries = RegistrySet::new(Vec::new());
    let obsolete = HashSet::new();
    let configured_names = BTreeSet::new();
    let prepared = prepare_with_inputs(
        &super::PrepareRequest {
            config,
            profile: &profile,
            registries: &registries,
            installed: &installed,
            closures: &[],
            realized_modules: &[],
            obsolete: &obsolete,
            refresh_names: None,
        },
        super::PrepareInputs {
            runtime: Some(&combined),
            base: None,
            configured_names: &configured_names,
        },
    )?;
    ensure!(
        prepared.additional.is_empty(),
        "native source append requires packages absent from the committed profile"
    );
    let desired = prepared.deployment.clone();
    let generation = profile.new_generation()?;
    super::super::copy_roots_except_hashes(&current, &generation, &HashSet::new())?;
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
    super::super::copy_roots_except_hashes(target, &generation, &HashSet::new())?;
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
