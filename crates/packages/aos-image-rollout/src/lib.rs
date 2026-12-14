//! A/B system image rollout, boot configuration adoption, and rollout handlers.
//!
//! This crate separates immutable image lifecycle transitions (`sysroot`) and
//! authenticated host boot-configuration adoption (`boot_configuration`) from
//! core profile package management in `aos-package-manager`.
//!
//! - [`sysroot`] owns candidate image preparation, A/B staging, rollout state
//!   transitions, boot commit finalization, observer inspection, and provider
//!   execution.
//! - [`boot_configuration`] adopts image-authorized platform metadata before
//!   the first host deployment and verifies retained host bindings on recovery.
//! - [`run_package_command`] dispatches [`PackageCommand::Image`] operations
//!   through [`sysroot`] and delegates all other package commands to
//!   [`aos_package_manager::run`].

pub mod boot_configuration;
pub mod sysroot;

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_package_manager::{ImageCommand, PackageCommand, RuntimeConfigCommand};
use aos_registry_client::config;

use crate::sysroot::SystemTransitionMode;

/// Converts a validated `--reboot` flag into a [`SystemTransitionMode`].
#[must_use]
pub fn parse_system_transition_mode(reboot: bool) -> SystemTransitionMode {
    if reboot {
        SystemTransitionMode::Reboot
    } else {
        SystemTransitionMode::Advisory
    }
}

/// Runs a parsed `apm` [`PackageCommand`], handling image rollout commands
/// locally and delegating all other commands to [`aos_package_manager::run`].
///
/// # Errors
///
/// Returns an error if runtime boundary validation, transition flag checks,
/// configuration loading, or the dispatched image/package operation fails.
pub async fn run_package_command(
    command: &PackageCommand,
    dry_run: bool,
    yes: bool,
    printer: &Printer,
) -> Result<()> {
    if let PackageCommand::Config {
        command: RuntimeConfigCommand::Rollback { generation, list },
    } = command
    {
        aos_package_manager::prepare_command_environment(command)?;
        let config =
            config::ApmConfig::load(aos_package_manager::runtime_boundary::configuration_scope())?;
        return sysroot::rollback_system(&config, *generation, *list, dry_run, printer).await;
    }

    let PackageCommand::Image {
        command: image_command,
    } = command
    else {
        return aos_package_manager::run(command, dry_run, yes, printer).await;
    };

    aos_package_manager::prepare_command_environment(command)?;
    aos_package_manager::validate_system_transition_options(command)?;

    let scope = aos_package_manager::runtime_boundary::profile_scope(command.is_system());
    let config = config::ApmConfig::load(scope)?;

    match image_command {
        ImageCommand::Prepare {
            package,
            registry,
            qualified,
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
        ImageCommand::Install {
            package,
            registry,
            transition,
        } => {
            sysroot::install_system(
                &config,
                std::slice::from_ref(package),
                &sysroot::InstallSystemOptions {
                    registry_filter: registry.as_deref(),
                    image_format: None,
                    image_output: None,
                    dry_run,
                    yes,
                    transition_mode: parse_system_transition_mode(transition.reboot),
                    drain: transition.drain,
                },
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
                &sysroot::InstallSystemOptions {
                    registry_filter: registry.as_deref(),
                    image_format: Some(format),
                    image_output: output.as_deref(),
                    dry_run,
                    yes,
                    transition_mode: SystemTransitionMode::Advisory,
                    drain: false,
                },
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
    }
}
