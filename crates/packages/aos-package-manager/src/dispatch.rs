//! Top-level `apm` command dispatch and consumer registry/trust subcommands.
//!
//! Validates runtime boundaries and transition flags, loads [`aos_registry_client::config::ApmConfig`],
//! and routes each [`crate::cli::PackageCommand`] variant to its owning module.

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config;

use crate::attestation_cli::{
    clear_attestation_result, read_attestation_baseline, read_attestation_measurement,
    read_attestation_nonce, run_enroll_package_attestation_quote, run_package_attestation_catalog,
    run_produce_package_attestation_quote, run_verify_package_attestation,
};
use crate::cli::{ApmRegistryCommand, AttestCommand, ImageCommand, PackageCommand, TrustCommand};
use crate::runtime_config::{apply_runtime_worktree, run_runtime_config_command};
use crate::sysroot::SystemTransitionMode;
use crate::{
    cancellation, clean, container_environment, container_runtime, credential, deployment, deps,
    desired, documentation, hold, install, native_deployment, profile, query, remove, rollback,
    runtime_boundary, source, sysroot, sysroot_lock, update, upgrade,
};

/// Validates transition flags before loading package-manager state.
///
/// Immutable A/B image transitions can either remain staged or request a full
/// reboot. Kexec cannot select the newly written root slot, and a userspace-only
/// switch would violate the image/config authority split. Configuration-axis
/// rollback has no boot transition at all.
pub(crate) fn validate_system_transition_options(command: &PackageCommand) -> Result<()> {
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

/// Converts a validated reboot flag into a system transition mode.
pub(crate) fn parse_system_transition_mode(reboot: bool) -> SystemTransitionMode {
    if reboot {
        SystemTransitionMode::Reboot
    } else {
        SystemTransitionMode::Advisory
    }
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
    runtime_boundary::validate_environment(command)?;
    if !command.is_runtime_internal() {
        container_environment::prepare()?;
    }
    runtime_boundary::validate(command)?;
    command.runtime_requirement().validate()?;

    if let PackageCommand::ContainerStartup(arguments) = command {
        let cancellation = cancellation::AbilityCancellationGuard::install()?;
        return container_runtime::run(arguments, cancellation.token());
    }
    if let PackageCommand::ApplyDeployment(arguments) = command {
        let cancellation = cancellation::AbilityCancellationGuard::install()?;
        return native_deployment::apply(&arguments.command()?, cancellation.token());
    }
    if let PackageCommand::VerifyDeployment(arguments) = command {
        return native_deployment::verify(&arguments.command()?);
    }
    if let PackageCommand::DeploymentCurrent {
        profile,
        committed_during_recovery,
    } = command
    {
        let generation = profile::deployment::current_committed_generation(profile)?;
        if !*committed_during_recovery {
            if let Some(generation) = generation {
                profile::deployment::committed_generation(profile, generation)?;
            }
        }
        println!("{}", serde_json::json!({"generation": generation}));
        return Ok(());
    }
    if let PackageCommand::DeploymentRetainedEffects { profile } = command {
        let bytes = deployment::retained::export(profile)?;
        println!("{}", std::str::from_utf8(&bytes)?);
        return Ok(());
    }
    if let PackageCommand::DeploymentResult {
        profile,
        generation,
        effect,
        committed_during_recovery,
    } = command
    {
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
        return Ok(());
    }

    if let PackageCommand::Config { command } = command {
        return run_runtime_config_command(command, dry_run, printer).await;
    }

    if let PackageCommand::Switch {
        worktree,
        eval_root,
        dry_run: switch_dry_run,
    } = command
    {
        return apply_runtime_worktree(
            worktree,
            eval_root,
            false,
            dry_run || *switch_dry_run,
            printer,
        )
        .await;
    }

    // TPM quoting and verifier enrollment use explicit inputs. Neither needs
    // mutable registry state, which may not exist on a verifier-only machine.
    if let PackageCommand::Attest { command } = command {
        match command {
            AttestCommand::Quote {
                nonce,
                nonce_file,
                output_dir,
            } => {
                let nonce = read_attestation_nonce(nonce, nonce_file)?;
                return run_produce_package_attestation_quote(&nonce, output_dir, printer);
            }
            AttestCommand::Enroll {
                quote_dir,
                label,
                method,
                evidence_file,
                catalog_file,
            } => {
                return run_enroll_package_attestation_quote(
                    quote_dir,
                    catalog_file,
                    label,
                    *method,
                    evidence_file,
                    printer,
                );
            }
            AttestCommand::Verify { .. } | AttestCommand::Catalog { .. } => {}
        }
    }

    // Documentation reads retained installed objects or the public Hub API and
    // needs neither mutable registry checkout state nor a writable profile.
    if let PackageCommand::Docs { command } = command {
        return documentation::run(command, printer).await;
    }
    if let PackageCommand::Options { command } = command {
        return documentation::run_options(command, printer).await;
    }
    if let PackageCommand::Schema {
        package,
        hub,
        registry,
        version,
        platform,
        token,
        system,
    } = command
    {
        return documentation::run_schema(
            package,
            hub.as_deref(),
            registry.as_deref(),
            version.as_deref(),
            platform.as_deref(),
            token.as_deref(),
            *system,
        )
        .await;
    }

    validate_system_transition_options(command)?;

    let scope = runtime_boundary::profile_scope(command.is_system());

    let config = config::ApmConfig::load(scope)?;

    match command {
        PackageCommand::Image {
            command:
                ImageCommand::Prepare {
                    package,
                    registry,
                    qualified,
                },
        } => {
            let options = sysroot::ImagePrepareOptions {
                package: package.clone(),
                registry: registry.clone(),
                purpose: if *qualified {
                    sysroot::ImagePreparationPurpose::Qualified
                } else {
                    sysroot::ImagePreparationPurpose::Ordinary
                },
                dry_run,
                yes,
            };
            if let Some(candidate) = sysroot::prepare_image(&config, &options, printer).await? {
                printer.json(&serde_json::to_value(candidate)?);
            }
            Ok(())
        }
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
                &config,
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
            desired::reconcile_from_file(&config, from, dry_run, yes, printer).await
        }
        PackageCommand::Image { command } => match command {
            ImageCommand::Prepare { .. } => unreachable!("Image preparation is handled above"),
            ImageCommand::Install {
                package,
                registry,
                transition,
            } => {
                sysroot::install_system(
                    &config,
                    std::slice::from_ref(package),
                    registry.as_deref(),
                    None,
                    None,
                    dry_run,
                    yes,
                    parse_system_transition_mode(transition.reboot),
                    transition.drain,
                    printer,
                )
                .await
            }
            ImageCommand::Download {
                package,
                registry,
                format,
                output,
                ..
            } => {
                sysroot::install_system(
                    &config,
                    std::slice::from_ref(package),
                    registry.as_deref(),
                    Some(format),
                    output.as_deref(),
                    dry_run,
                    yes,
                    SystemTransitionMode::Advisory,
                    false,
                    printer,
                )
                .await
            }
            ImageCommand::Upgrade { transition } => {
                sysroot::upgrade_system(
                    &config,
                    dry_run,
                    yes,
                    parse_system_transition_mode(transition.reboot),
                    transition.drain,
                    printer,
                )
                .await
            }
            ImageCommand::Rollback {
                generation,
                transition,
            } => {
                sysroot::rollback_image_generation(
                    &config,
                    *generation,
                    false,
                    dry_run,
                    parse_system_transition_mode(transition.reboot),
                    transition.drain,
                    printer,
                )
                .await
            }
            ImageCommand::List => {
                sysroot::rollback_image_generation(
                    &config,
                    None,
                    true,
                    dry_run,
                    SystemTransitionMode::Advisory,
                    false,
                    printer,
                )
                .await
            }
        },
        PackageCommand::Remove {
            packages,
            autoremove,
            ..
        } => {
            let auto_remove = *autoremove || config.settings.auto_autoremove;
            let outcome =
                remove::run(&config, packages, auto_remove, dry_run, yes, printer).await?;
            if config.settings.auto_gc && auto_remove && !dry_run && outcome.orphan_count > 0 {
                clean::run_gc_after_mutation(config.scope, printer).await?;
            }
            Ok(())
        }
        PackageCommand::Autoremove { .. } => {
            let outcome = remove::run_autoremove(&config, dry_run, yes, printer).await?;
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
                &config,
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
            update::run(&config, registry.as_deref(), printer).await
        }
        PackageCommand::Upgrade {
            packages,
            exclude,
            ignore_sysroot_lock,
            ..
        } => {
            let ignore = sysroot_lock::IgnoreSysrootLock::parse(ignore_sysroot_lock.as_deref());
            upgrade::run(&config, packages, exclude, dry_run, yes, &ignore, printer).await
        }
        PackageCommand::FullUpgrade { .. } => {
            let ignore = sysroot_lock::IgnoreSysrootLock::Enforce;
            upgrade::run(&config, &[], &[], dry_run, yes, &ignore, printer).await
        }
        PackageCommand::Search {
            pattern,
            names_only,
            installed,
            registry,
            ..
        } => {
            query::search(
                &config,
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
        } => query::show(&config, package, registry.as_deref(), printer).await,
        PackageCommand::List {
            installed,
            upgradable,
            held,
            registry,
            ..
        } => {
            query::list(
                &config,
                *installed,
                *upgradable,
                *held,
                registry.as_deref(),
                printer,
            )
            .await
        }
        PackageCommand::Depends { package, .. } => deps::depends(&config, package, printer).await,
        PackageCommand::Rdepends { package, .. } => deps::rdepends(&config, package, printer).await,
        PackageCommand::Policy { package, .. } => deps::policy(&config, package, printer).await,
        PackageCommand::Files { package, .. } => deps::files(&config, package, printer).await,
        PackageCommand::Attest {
            command:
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
                },
        } => {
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
                event_log,
                measurement,
                catalog_files,
                &pcr15_baseline,
                generation_attestation.as_deref(),
                generation_policy_file.as_deref(),
                result_file.as_deref(),
                printer,
            )
        }
        PackageCommand::Attest {
            command: AttestCommand::Catalog { catalog_files, .. },
        } => run_package_attestation_catalog(&config, catalog_files, printer),
        PackageCommand::Attest {
            command: AttestCommand::Quote { .. },
        } => unreachable!("AttestCommand::Quote is handled before ApmConfig::load"),
        PackageCommand::Attest {
            command: AttestCommand::Enroll { .. },
        } => unreachable!("AttestCommand::Enroll is handled before ApmConfig::load"),
        PackageCommand::Hold { package, .. } => hold::run_hold(&config, package, printer).await,
        PackageCommand::Unhold { package, .. } => hold::run_unhold(&config, package, printer).await,
        PackageCommand::Held { .. } => hold::run_held(&config, printer).await,
        PackageCommand::Orphans { .. } => query::orphans(&config, printer).await,
        PackageCommand::Clean {
            generations, keep, ..
        } => clean::run(&config, *generations, *keep, printer).await,
        PackageCommand::Gc { .. } => clean::run_gc(config.scope, printer).await,
        PackageCommand::Verify { package, .. } => {
            source::run_verify(&config, package, printer).await
        }
        PackageCommand::Source {
            package,
            show_drv,
            fetch,
            verify,
            ..
        } => source::run_source(&config, package, *show_drv, *fetch, *verify, printer).await,
        PackageCommand::Credential(command) => credential::run(command, printer),
        PackageCommand::Rollback {
            generation, list, ..
        } => {
            if *list {
                rollback::list(&config, printer).await
            } else {
                rollback::run(&config, *generation, dry_run, printer).await
            }
        }
        PackageCommand::Registry { command, .. } => {
            run_apm_registry(&config, command, printer).await
        }

        PackageCommand::ContainerStartup(..)
        | PackageCommand::ApplyDeployment(..)
        | PackageCommand::VerifyDeployment(..)
        | PackageCommand::DeploymentCurrent { .. }
        | PackageCommand::DeploymentRetainedEffects { .. }
        | PackageCommand::DeploymentResult { .. } => {
            unreachable!("Native deployment is handled before ApmConfig::load")
        }

        PackageCommand::Switch { .. } => {
            unreachable!("Switch is handled before ApmConfig::load")
        }
        PackageCommand::Config { .. } => {
            unreachable!("Config is handled before ApmConfig::load")
        }
        PackageCommand::Docs { .. } => {
            unreachable!("Docs is handled before ApmConfig::load")
        }
        PackageCommand::Options { .. } => {
            unreachable!("Options is handled before ApmConfig::load")
        }
        PackageCommand::Schema { .. } => {
            unreachable!("Schema is handled before ApmConfig::load")
        }
    }
}


// ---------------------------------------------------------------------------
// Registry subcommands
// ---------------------------------------------------------------------------

/// Dispatches an `apm registry` consumer command through `aos-registry-client`.
async fn run_apm_registry(
    config: &config::ApmConfig,
    command: &ApmRegistryCommand,
    printer: &Printer,
) -> Result<()> {
    use aos_registry_client::consumer_ops::{self, RegistryAddRequest};

    match command {
        ApmRegistryCommand::List => {
            let summaries = consumer_ops::registry_list(config);
            if printer.mode() == OutputMode::Json {
                let registries = summaries
                    .iter()
                    .map(|summary| {
                        serde_json::json!({
                            "name": &summary.name,
                            "url": &summary.url,
                            "priority": summary.priority,
                            "enabled": summary.enabled,
                            "status": if summary.enabled { "enabled" } else { "disabled" },
                            "transport": &summary.transport,
                            "tracking": &summary.tracking,
                            "packages": summary.packages,
                            "last_update": &summary.last_update,
                            "last_commit": &summary.last_commit,
                            "signing_required": summary.signing_required,
                        })
                    })
                    .collect::<Vec<_>>();
                printer.json(&serde_json::json!(registries));
                return Ok(());
            }

            if summaries.is_empty() {
                printer.info(&format!(
                    "No registries configured. Add one with `{} registry add <url>`.",
                    aos_cli_ui::invocation::package_manager_command()
                ));
                return Ok(());
            }

            printer.header("Configured registries:");
            printer.plain("");
            for summary in &summaries {
                let status = if summary.enabled {
                    "enabled"
                } else {
                    "disabled"
                };
                printer.header(&format!(
                    "  {} (priority {})",
                    summary.name, summary.priority
                ));
                printer.kv("URL", &summary.url);
                printer.kv("Status", status);
                printer.kv("Transport", &summary.transport);
                printer.kv("Tracking", &summary.tracking);
                printer.kv("Packages", &format!("{}", summary.packages));
                if summary.last_update.is_some() || summary.last_commit.is_some() {
                    if let Some(ref ts) = summary.last_update {
                        printer.kv("Last update", ts);
                    }
                    if let Some(ref commit) = summary.last_commit {
                        let short = &commit[..commit.len().min(12)];
                        printer.kv("Last commit", short);
                    }
                } else {
                    printer.kv(
                        "Last update",
                        &format!(
                            "never (run `{} update`)",
                            aos_cli_ui::invocation::package_manager_command()
                        ),
                    );
                }
                if let Some(required) = summary.signing_required {
                    printer.kv("Signing", &format!("required={required}"));
                }
                printer.plain("");
            }
            Ok(())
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
            let sync_printer = if printer.mode() == OutputMode::Json {
                Printer::new(0, true, false)
            } else {
                printer.clone()
            };
            let outcome = consumer_ops::registry_add(config, &request, &sync_printer).await?;
            let persisted = &outcome.persisted;
            let pkg_cmd = aos_cli_ui::invocation::package_manager_command();

            if printer.mode() == OutputMode::Json {
                let mut payload = serde_json::json!({
                    "action": "registry_add",
                    "status": "added",
                    "registry": &persisted.name,
                    "name": &persisted.name,
                    "url": url,
                    "priority": *priority,
                    "enabled": true,
                    "tracking": &persisted.tracking,
                    "clone": request.clone,
                    "synced": outcome.synced,
                    "config": persisted.config_path.to_string_lossy(),
                    "signing_required": !*no_verify,
                    "verification_disabled": *no_verify,
                    "trusted_key_pinned": persisted.trusted_keys_pinned > 0,
                    "trusted_keys_pinned": persisted.trusted_keys_pinned,
                });
                if request.clone
                    && let Some(map) = payload.as_object_mut()
                {
                    map.insert(
                        "sync_error".to_string(),
                        serde_json::json!(outcome.sync_error),
                    );
                    map.insert("packages".to_string(), serde_json::json!(outcome.packages));
                    if outcome.synced {
                        map.insert(
                            "last_commit".to_string(),
                            serde_json::json!(outcome.last_commit),
                        );
                    }
                }
                printer.json(&payload);
                return Ok(());
            }

            printer.header(&format!("Adding registry '{}'...", persisted.name));
            printer.kv("URL", url);
            printer.kv("Priority", &priority.to_string());
            if persisted.tracking != "default" {
                printer.kv("Tracking", &persisted.tracking);
            }
            if *no_verify && persisted.trusted_keys_pinned == 0 {
                printer.kv("Signing", "verification disabled (--no-verify)");
            }
            if persisted.trusted_keys_pinned > 0 {
                printer.kv(
                    "Signing",
                    &format!("{} trusted key(s) pinned", persisted.trusted_keys_pinned),
                );
            }
            if !request.clone {
                printer.success(&format!(
                    "Registry '{}' added. Run `{pkg_cmd} update --registry {}` to sync package metadata.",
                    persisted.name, persisted.name
                ));
                return Ok(());
            }
            printer.success(&format!("Registry '{}' added.", persisted.name));
            if let Some(details) = outcome.sync_details {
                printer.success(&format!(
                    "Registry '{}': done ({} packages; {} added, {} updated, {} removed; commit {})",
                    persisted.name,
                    details.packages_count,
                    details.packages_added,
                    details.packages_updated,
                    details.packages_removed,
                    &details.new_commit[..details.new_commit.len().min(12)]
                ));
                if !details.pruned_overlays.is_empty() {
                    printer.info(&format!(
                        "Pruned {} orphaned registry overlay(s): {}",
                        details.pruned_overlays.len(),
                        details.pruned_overlays.join(", ")
                    ));
                }
                if let Some(warning) = details.prune_warning {
                    printer.warning(&format!("could not prune orphaned overlays: {warning}"));
                }
            } else if let Some(sync_error) = outcome.sync_error {
                printer.warning(&format!(
                    "Registry '{}' was added, but the initial sync failed: {sync_error}\n\
                     Retry with `{pkg_cmd} update --registry {}`.",
                    persisted.name, persisted.name
                ));
            }
            Ok(())
        }
        ApmRegistryCommand::Remove {
            name,
            keep_local,
            force,
        } => {
            let outcome = consumer_ops::registry_remove(config, name, *keep_local, *force)?;
            if printer.mode() == OutputMode::Json {
                printer.json(&serde_json::json!({
                    "action": "registry_remove",
                    "status": "removed",
                    "registry": name,
                    "name": name,
                    "keep_local": *keep_local,
                    "force": *force,
                    "config": outcome.config_path.to_string_lossy(),
                    "config_removed": outcome.config_removed,
                    "local": outcome.local_path.to_string_lossy(),
                    "local_removed": outcome.local_removed,
                    "cache_removed": outcome.cache_removed,
                    "trusted_keys_removed": outcome.trusted_keys_removed,
                    "orphan_command": format!("{} orphans", aos_cli_ui::invocation::package_manager_command()),
                }));
                return Ok(());
            }
            printer.success(&format!("Registry '{name}' removed."));
            printer.info(&format!(
                "Any packages installed from '{name}' are now orphaned; review them with `{} orphans`.",
                aos_cli_ui::invocation::package_manager_command()
            ));
            Ok(())
        }
        ApmRegistryCommand::Enable { name } => {
            run_apm_registry_set_enabled(config, name, true, printer)
        }
        ApmRegistryCommand::Disable { name } => {
            run_apm_registry_set_enabled(config, name, false, printer)
        }
        ApmRegistryCommand::Trust { command } => run_apm_trust(config, command, printer),
    }
}

fn run_apm_registry_set_enabled(
    config: &config::ApmConfig,
    name: &str,
    enabled: bool,
    printer: &Printer,
) -> Result<()> {
    let outcome = aos_registry_client::consumer_ops::registry_set_enabled(config, name, enabled)?;
    let action = if enabled {
        "registry_enable"
    } else {
        "registry_disable"
    };
    let status = if outcome.previous_enabled == enabled {
        "unchanged"
    } else if enabled {
        "enabled"
    } else {
        "disabled"
    };

    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": action,
            "status": status,
            "registry": name,
            "name": name,
            "enabled": enabled,
            "previous_enabled": outcome.previous_enabled,
            "changed": outcome.previous_enabled != enabled,
            "config": outcome.config_path.to_string_lossy(),
            "packages": outcome.packages,
        }));
        return Ok(());
    }

    match (enabled, outcome.previous_enabled == enabled) {
        (true, true) => printer.info(&format!("Registry '{name}' is already enabled.")),
        (true, false) => printer.success(&format!("Registry '{name}' enabled.")),
        (false, true) => printer.info(&format!("Registry '{name}' is already disabled.")),
        (false, false) => printer.success(&format!("Registry '{name}' disabled.")),
    }
    Ok(())
}

fn run_apm_trust(
    config: &config::ApmConfig,
    command: &TrustCommand,
    printer: &Printer,
) -> Result<()> {
    use aos_registry_client::consumer_ops;

    match command {
        TrustCommand::Pin {
            registry,
            key,
            replace,
        } => {
            let outcome = consumer_ops::trust_pin(config, registry, key, *replace)?;
            if outcome.dry_run {
                let verb = if *replace {
                    "Would re-pin"
                } else {
                    "Would pin"
                };
                printer.info(&format!(
                    "{verb} trust key for registry '{registry}' ({})",
                    outcome.trusted_key.fingerprint
                ));
                if *replace {
                    printer.info("  --replace: any existing pinned key would be removed first.");
                }
                printer.info("Dry run: the trusted-key store is unchanged.");
                return Ok(());
            }
            if printer.mode() == OutputMode::Json {
                printer.json(&serde_json::json!({
                    "action": "trust_pin",
                    "status": if *replace { "replaced" } else { "pinned" },
                    "registry": registry,
                    "replace": *replace,
                    "key": key,
                    "algorithm": outcome.trusted_key.algorithm,
                    "fingerprint": outcome.trusted_key.fingerprint,
                    "source": format!("{:?}", outcome.trusted_key.source),
                }));
                return Ok(());
            }
            let action = if *replace { "Re-pinned" } else { "Pinned" };
            printer.success(&format!(
                "{action} trust key for registry '{}' ({})",
                registry, outcome.trusted_key.fingerprint
            ));
            Ok(())
        }
        TrustCommand::List { registry } => {
            let entries = consumer_ops::trust_list(config, registry.as_deref())?;
            if printer.mode() == OutputMode::Json {
                let rendered = entries
                    .iter()
                    .map(|entry| {
                        let keys = entry
                            .keys
                            .iter()
                            .map(|key| {
                                serde_json::json!({
                                    "algorithm": &key.algorithm,
                                    "fingerprint": &key.fingerprint,
                                    "source": format!("{:?}", key.source),
                                })
                            })
                            .collect::<Vec<_>>();
                        serde_json::json!({
                            "registry": &entry.registry,
                            "keys": keys,
                        })
                    })
                    .collect::<Vec<_>>();
                printer.json(&serde_json::json!(rendered));
                return Ok(());
            }
            if entries.is_empty() {
                printer.info("No configured registries to inspect.");
                return Ok(());
            }
            for entry in entries {
                if entry.keys.is_empty() {
                    printer.plain(&format!("{}: no pinned keys", entry.registry));
                    continue;
                }
                for key in entry.keys {
                    printer.plain(&format!(
                        "{}: {} {} ({:?})",
                        entry.registry, key.algorithm, key.fingerprint, key.source
                    ));
                }
            }
            Ok(())
        }
        TrustCommand::Remove { registry } => {
            let outcome = consumer_ops::trust_remove(config, registry)?;
            if outcome.dry_run {
                if outcome.removed {
                    printer.info(&format!(
                        "Would remove pinned trust keys for registry '{registry}'"
                    ));
                } else {
                    printer.info(&format!(
                        "No pinned trust keys found for registry '{registry}'; nothing would change."
                    ));
                }
                printer.info("Dry run: the trusted-key store is unchanged.");
                return Ok(());
            }
            if printer.mode() == OutputMode::Json {
                printer.json(&serde_json::json!({
                    "action": "trust_remove",
                    "status": if outcome.removed { "removed" } else { "current" },
                    "registry": registry,
                    "removed": outcome.removed,
                }));
                return Ok(());
            }
            if outcome.removed {
                printer.success(&format!(
                    "Removed pinned trust keys for registry '{registry}'"
                ));
            } else {
                printer.info(&format!(
                    "No pinned trust keys found for registry '{registry}'"
                ));
            }
            Ok(())
        }
    }
}

