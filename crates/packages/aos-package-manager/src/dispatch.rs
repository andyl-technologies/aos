//! Top-level `apm` command dispatch and consumer registry/trust subcommands.
//!
//! Validates runtime boundaries and transition flags, loads [`aos_registry_client::config::ApmConfig`],
//! and routes each [`crate::cli::PackageCommand`] variant to its owning module.

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::Printer;
use aos_registry_client::cli_presentation::{self, RegistryCliMode};
use aos_registry_client::config;

use crate::attestation_cli::{
    clear_attestation_result, read_attestation_baseline, read_attestation_measurement,
    read_attestation_nonce, run_enroll_package_attestation_quote, run_package_attestation_catalog,
    run_produce_package_attestation_quote, run_verify_package_attestation,
};
use crate::cli::{ApmRegistryCommand, AttestCommand, ImageCommand, PackageCommand};
use crate::runtime_config::{apply_runtime_worktree, run_runtime_config_command};
use crate::{
    cancellation, clean, container_environment, container_runtime, credential, deployment, deps,
    desired, hold, install, native_deployment, profile, query, remove, rollback, runtime_boundary,
    source, sysroot_lock, update, upgrade,
};

/// Validates transition flags before loading package-manager state.
///
/// Immutable A/B image transitions can either remain staged or request a full
/// reboot. Kexec cannot select the newly written root slot, and a userspace-only
/// switch would violate the image/config authority split. Configuration-axis
/// rollback has no boot transition at all.
///
/// # Errors
///
/// Returns an error if unsupported transition flags (`--kexec`, `--live`, or
/// `--drain` without `--reboot`) are supplied for an image transition.
pub fn validate_system_transition_options(command: &PackageCommand) -> Result<()> {
    let validate_image_transition = |kexec: bool, reboot: bool, live: bool, drain: bool| {
        if kexec {
            bail!(
                "--kexec is not supported for immutable A/B image transitions; use --reboot or omit the transition flag to stage for a later reboot"
            );
        }
        if live {
            bail!(
                "--live is not supported for immutable A/B image transitions; staging never replaces userspace on the running image"
            );
        }
        if drain && !reboot {
            bail!("--drain requires --reboot for an immutable A/B image transition");
        }
        Ok(())
    };

    if let PackageCommand::Image { command } = command {
        let transition = match command {
            ImageCommand::Install { transition, .. }
            | ImageCommand::Upgrade { transition }
            | ImageCommand::Rollback { transition, .. } => Some(transition),
            ImageCommand::Prepare { .. } | ImageCommand::List | ImageCommand::Download { .. } => {
                None
            }
        };
        if let Some(options) = transition {
            validate_image_transition(options.kexec, options.reboot, options.live, options.drain)?;
        }
    }

    Ok(())
}

/// Validates runtime boundaries and prepares container environment state for a command.
///
/// # Errors
///
/// Returns an error when runtime environment, container read-only checks, or
/// command runtime requirements fail.
pub fn prepare_command_environment(command: &PackageCommand) -> Result<()> {
    runtime_boundary::validate_environment(command)?;
    if !command.is_runtime_internal() {
        container_environment::prepare()?;
    }
    runtime_boundary::validate(command)?;
    command.runtime_requirement().validate()?;
    Ok(())
}

/// Main entry point for package-consumer and private runtime operations.
///
/// Loads the [`config::ApmConfig`] for the scope implied by the command
/// (`--system` selects [`aos_registry_client::types::ProfileScope::System`] on machines and aliases the
/// image's user profile in containers) and dispatches to the
/// matching module. Private configuration evaluation, materialization,
/// checked activation, and stage commands are dispatched before generic
/// package configuration loading because they authenticate and load their
/// own scoped runtime inputs.
///
/// # Errors
///
/// Returns an error before configuration loading when the process runtime
/// prohibits host boot or TPM operations, or when read-only container state
/// prohibits a mutation. It also returns an error when configuration loading
/// fails or when the dispatched subcommand fails (resolution, download,
/// verification, activation, registry operations, ...). User cancellation at
/// a confirmation prompt is reported as
/// [`crate::error::PackageError::UserCancelled`].
pub async fn run(
    command: &PackageCommand,
    dry_run: bool,
    yes: bool,
    printer: &Printer,
) -> Result<()> {
    prepare_command_environment(command)?;

    let load_config =
        || config::ApmConfig::load(runtime_boundary::profile_scope(command.is_system()));

    match command {
        PackageCommand::ContainerStartup(_)
        | PackageCommand::ApplyDeployment(_)
        | PackageCommand::VerifyDeployment(_)
        | PackageCommand::DeploymentCurrent { .. }
        | PackageCommand::DeploymentRetainedEffects { .. }
        | PackageCommand::DeploymentResult { .. } => dispatch_deployment_command(command),

        PackageCommand::Config { command } => {
            run_runtime_config_command(command, dry_run, printer).await
        }
        PackageCommand::Switch {
            worktree,
            eval_root,
            dry_run: switch_dry_run,
        } => {
            apply_runtime_worktree(
                worktree,
                eval_root,
                false,
                dry_run || *switch_dry_run,
                printer,
            )
            .await
        }

        // Documentation commands are owned by `aos-package-docs-lsp` so this
        // crate stays free of Hub API/client dependencies.
        PackageCommand::Docs { .. }
        | PackageCommand::Options { .. }
        | PackageCommand::Schema { .. } => {
            bail!("documentation commands must be dispatched through aos-package-docs-lsp")
        }
        PackageCommand::Image { .. } => {
            validate_system_transition_options(command)?;
            bail!("image rollout commands must be dispatched through aos-image-rollout")
        }

        PackageCommand::Attest { command } => {
            dispatch_attestation_command(command, &load_config, printer)
        }
        PackageCommand::Credential(command) => credential::run(command, printer),

        PackageCommand::Install { .. }
        | PackageCommand::Apply { .. }
        | PackageCommand::Remove { .. }
        | PackageCommand::Autoremove { .. }
        | PackageCommand::Reinstall { .. }
        | PackageCommand::Update { .. }
        | PackageCommand::Upgrade { .. }
        | PackageCommand::FullUpgrade { .. }
        | PackageCommand::Clean { .. }
        | PackageCommand::Gc { .. }
        | PackageCommand::Rollback { .. } => {
            let config = load_config()?;
            dispatch_lifecycle_command(&config, command, dry_run, yes, printer).await
        }

        PackageCommand::Search { .. }
        | PackageCommand::Show { .. }
        | PackageCommand::List { .. }
        | PackageCommand::Depends { .. }
        | PackageCommand::Rdepends { .. }
        | PackageCommand::Policy { .. }
        | PackageCommand::Files { .. }
        | PackageCommand::Hold { .. }
        | PackageCommand::Unhold { .. }
        | PackageCommand::Held { .. }
        | PackageCommand::Orphans { .. }
        | PackageCommand::Verify { .. }
        | PackageCommand::Source { .. } => {
            let config = load_config()?;
            dispatch_inspection_command(&config, command, printer).await
        }

        PackageCommand::Registry { command, .. } => {
            let config = load_config()?;
            run_apm_registry(&config, command, printer).await
        }
    }
}

/// Dispatches private runtime and native deployment inspection commands.
fn dispatch_deployment_command(command: &PackageCommand) -> Result<()> {
    match command {
        PackageCommand::ContainerStartup(arguments) => {
            let cancellation = cancellation::AbilityCancellationGuard::install()?;
            container_runtime::run(arguments, cancellation.token())
        }
        PackageCommand::ApplyDeployment(arguments) => {
            let cancellation = cancellation::AbilityCancellationGuard::install()?;
            native_deployment::apply(&arguments.command()?, cancellation.token())
        }
        PackageCommand::VerifyDeployment(arguments) => {
            native_deployment::verify(&arguments.command()?)
        }
        PackageCommand::DeploymentCurrent {
            profile,
            committed_during_recovery,
        } => {
            let generation = profile::deployment::current_committed_generation(profile)?;
            if !*committed_during_recovery && let Some(generation) = generation {
                profile::deployment::committed_generation(profile, generation)?;
            }
            println!("{}", serde_json::json!({"generation": generation}));
            Ok(())
        }
        PackageCommand::DeploymentRetainedEffects { profile } => {
            let bytes = deployment::retained::export(profile)?;
            println!("{}", std::str::from_utf8(&bytes)?);
            Ok(())
        }
        PackageCommand::DeploymentResult {
            profile,
            generation,
            effect,
            committed_during_recovery,
        } => {
            let result = if *committed_during_recovery {
                profile::deployment::committed_generation_during_recovery(profile, *generation)?
                    .outputs
                    .get(effect)
                    .cloned()
                    .context("selected effect has no committed result")?
            } else {
                profile::deployment::committed_result(profile, *generation, effect)?
            };
            println!("{}", serde_json::to_string(&result)?);
            Ok(())
        }
        _ => unreachable!("dispatch_deployment_command only handles deployment variants"),
    }
}

/// Dispatches `apm attest` quote, enrollment, verification, and catalog commands.
fn dispatch_attestation_command(
    command: &AttestCommand,
    load_config: &impl Fn() -> Result<config::ApmConfig>,
    printer: &Printer,
) -> Result<()> {
    match command {
        // TPM quoting and verifier enrollment use explicit inputs. Neither
        // needs mutable registry state, which may not exist on a
        // verifier-only machine.
        AttestCommand::Quote {
            nonce,
            nonce_file,
            output_dir,
        } => {
            let nonce = read_attestation_nonce(nonce, nonce_file)?;
            run_produce_package_attestation_quote(&nonce, output_dir, printer)
        }
        AttestCommand::Enroll {
            quote_dir,
            label,
            method,
            evidence_file,
            catalog_file,
        } => run_enroll_package_attestation_quote(
            quote_dir,
            catalog_file,
            label,
            *method,
            evidence_file,
            printer,
        ),
        AttestCommand::Verify {
            event_log,
            pcr15,
            quote_dir,
            nonce,
            nonce_file,
            quote_identity_files,
            catalog_files,
            pcr15_baseline,
            pcr15_baseline_file,
            result_file,
            generation_attestation,
            generation_policy_file,
            ..
        } => {
            let config = load_config()?;
            if let Some(path) = result_file.as_deref() {
                clear_attestation_result(path)?;
            }
            let pcr15_baseline = match (pcr15_baseline, pcr15_baseline_file) {
                (Some(value), None) => Some(value.clone()),
                (None, Some(path)) => Some(read_attestation_baseline(path)?),
                (None, None) => None,
                (Some(_), Some(_)) => {
                    bail!("inline and file-backed PCR 15 baselines are mutually exclusive")
                }
            };
            let measurement = read_attestation_measurement(
                pcr15,
                quote_dir,
                nonce,
                nonce_file,
                quote_identity_files,
            )?;
            run_verify_package_attestation(
                &config,
                crate::attestation_cli::VerifyPackageAttestationRequest {
                    event_log,
                    measurement,
                    catalog_files,
                    pcr15_baseline: &pcr15_baseline,
                    generation_attestation: generation_attestation.as_deref(),
                    generation_policy_file: generation_policy_file.as_deref(),
                    result_file: result_file.as_deref(),
                },
                printer,
            )
        }
        AttestCommand::Catalog { catalog_files, .. } => {
            let config = load_config()?;
            run_package_attestation_catalog(&config, catalog_files, printer)
        }
    }
}

/// Dispatches profile-mutating package lifecycle, cleanup, and rollback commands.
async fn dispatch_lifecycle_command(
    config: &config::ApmConfig,
    command: &PackageCommand,
    dry_run: bool,
    yes: bool,
    printer: &Printer,
) -> Result<()> {
    match command {
        PackageCommand::Install {
            packages,
            registry,
            download_only,
            no_deps,
            reinstall,
            ignore_sysroot_lock,
            ..
        } => {
            let ignore = sysroot_lock::IgnoreSysrootLock::parse(ignore_sysroot_lock.as_deref());
            install::run(
                config,
                packages,
                &install::InstallOptions {
                    registry_filter: registry.as_deref(),
                    reinstall: *reinstall,
                    require_installed: false,
                    download_only: *download_only,
                    no_deps: *no_deps,
                    dry_run,
                    yes,
                    ignore_lock: &ignore,
                },
                printer,
            )
            .await
        }
        PackageCommand::Apply { from, .. } => {
            desired::reconcile_from_file(config, from, dry_run, yes, printer).await
        }
        PackageCommand::Remove {
            packages,
            autoremove,
            ..
        } => {
            let auto_remove = *autoremove || config.settings.auto_autoremove;
            let outcome = remove::run(config, packages, auto_remove, dry_run, yes, printer).await?;
            if config.settings.auto_gc && auto_remove && !dry_run && outcome.orphan_count > 0 {
                clean::run_gc_after_mutation(config.scope, printer).await?;
            }
            Ok(())
        }
        PackageCommand::Autoremove { .. } => {
            let outcome = remove::run_autoremove(config, dry_run, yes, printer).await?;
            if config.settings.auto_gc && !dry_run && outcome.orphan_count > 0 {
                clean::run_gc_after_mutation(config.scope, printer).await?;
            }
            Ok(())
        }
        PackageCommand::Reinstall {
            packages,
            ignore_sysroot_lock,
            ..
        } => {
            let ignore = sysroot_lock::IgnoreSysrootLock::parse(ignore_sysroot_lock.as_deref());
            install::run(
                config,
                packages,
                &install::InstallOptions {
                    reinstall: true,
                    require_installed: true,
                    dry_run,
                    yes,
                    ignore_lock: &ignore,
                    ..install::InstallOptions::default()
                },
                printer,
            )
            .await
        }
        PackageCommand::Update { registry, .. } => {
            update::run(config, registry.as_deref(), printer).await
        }
        PackageCommand::Upgrade {
            packages,
            exclude,
            ignore_sysroot_lock,
            ..
        } => {
            let ignore = sysroot_lock::IgnoreSysrootLock::parse(ignore_sysroot_lock.as_deref());
            upgrade::run(config, packages, exclude, dry_run, yes, &ignore, printer).await
        }
        PackageCommand::FullUpgrade { .. } => {
            let ignore = sysroot_lock::IgnoreSysrootLock::Enforce;
            upgrade::run(config, &[], &[], dry_run, yes, &ignore, printer).await
        }
        PackageCommand::Clean {
            generations, keep, ..
        } => clean::run(config, *generations, *keep, printer).await,
        PackageCommand::Gc { .. } => clean::run_gc(config.scope, printer).await,
        PackageCommand::Rollback {
            generation, list, ..
        } => {
            if *list {
                rollback::list(config, printer).await
            } else {
                rollback::run(config, *generation, dry_run, printer).await
            }
        }
        _ => unreachable!("dispatch_lifecycle_command only handles lifecycle variants"),
    }
}

/// Dispatches read-only package query, dependency, hold, verify, and source commands.
async fn dispatch_inspection_command(
    config: &config::ApmConfig,
    command: &PackageCommand,
    printer: &Printer,
) -> Result<()> {
    match command {
        PackageCommand::Search {
            pattern,
            names_only,
            installed,
            registry,
            ..
        } => {
            query::search(
                config,
                pattern,
                *names_only,
                *installed,
                registry.as_deref(),
                printer,
            )
            .await
        }
        PackageCommand::Show {
            package, registry, ..
        } => query::show(config, package, registry.as_deref(), printer).await,
        PackageCommand::List {
            installed,
            upgradable,
            held,
            registry,
            ..
        } => {
            query::list(
                config,
                *installed,
                *upgradable,
                *held,
                registry.as_deref(),
                printer,
            )
            .await
        }
        PackageCommand::Depends { package, .. } => deps::depends(config, package, printer).await,
        PackageCommand::Rdepends { package, .. } => deps::rdepends(config, package, printer).await,
        PackageCommand::Policy { package, .. } => deps::policy(config, package, printer).await,
        PackageCommand::Files { package, .. } => deps::files(config, package, printer).await,
        PackageCommand::Hold { package, .. } => hold::run_hold(config, package, printer).await,
        PackageCommand::Unhold { package, .. } => hold::run_unhold(config, package, printer).await,
        PackageCommand::Held { .. } => hold::run_held(config, printer).await,
        PackageCommand::Orphans { .. } => query::orphans(config, printer).await,
        PackageCommand::Verify { package, .. } => {
            source::run_verify(config, package, printer).await
        }
        PackageCommand::Source {
            package,
            show_drv,
            fetch,
            verify,
            ..
        } => source::run_source(config, package, *show_drv, *fetch, *verify, printer).await,
        _ => unreachable!("dispatch_inspection_command only handles inspection variants"),
    }
}

// Registry subcommands

/// Dispatches an `apm registry` consumer command through `aos-registry-client`.
async fn run_apm_registry(
    config: &config::ApmConfig,
    command: &ApmRegistryCommand,
    printer: &Printer,
) -> Result<()> {
    use aos_registry_client::consumer_ops::RegistryAddRequest;

    match command {
        ApmRegistryCommand::List => {
            cli_presentation::registry_list(config, RegistryCliMode::Consumer, printer)
        }
        ApmRegistryCommand::Add {
            url,
            name,
            priority,
            commit,
            branch,
            channel,
            tag,
            version,
            trust_key,
            no_verify,
            no_clone,
        } => {
            let request = RegistryAddRequest {
                url,
                name_override: name.as_deref(),
                priority: *priority,
                commit: commit.as_deref(),
                branch: branch.as_deref(),
                channel: channel.as_deref(),
                tag: tag.as_deref(),
                version: version.as_deref(),
                trust_keys: trust_key,
                no_verify: *no_verify,
                clone: !no_clone,
            };
            cli_presentation::registry_add(config, &request, RegistryCliMode::Consumer, printer)
                .await
        }
        ApmRegistryCommand::Remove {
            name,
            keep_local,
            force,
        } => cli_presentation::registry_remove(config, name, *keep_local, *force, printer),
        ApmRegistryCommand::Enable { name } => {
            cli_presentation::registry_set_enabled(config, name, true, printer)
        }
        ApmRegistryCommand::Disable { name } => {
            cli_presentation::registry_set_enabled(config, name, false, printer)
        }
        ApmRegistryCommand::Trust { command } => {
            cli_presentation::run_trust(config, command, printer)
        }
    }
}
