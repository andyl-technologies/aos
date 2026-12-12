//! Package catalog subcommand dispatch for `apr` (`publish`, `unpublish`,
//! `show`, `packages`, `verify`, `validate`).

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_registry_client::config;

use crate::commands::{RegistryCommand, RegistryPublishArgs};
use crate::registry_ops;

/// Dispatches package-oriented `apr` subcommands to [`registry_ops`].
pub(crate) async fn dispatch_package(
    config: &config::ApmConfig,
    command: &RegistryCommand,
    printer: &Printer,
) -> Result<()> {
    match command {
        RegistryCommand::Publish(args) => dispatch_publish(config, args, printer).await,
        RegistryCommand::Unpublish {
            package,
            version,
            platform,
            no_commit,
            message,
            key,
            key_id,
            registry,
        } => {
            registry_ops::unpublish(
                config,
                &registry_ops::UnpublishRequest {
                    package,
                    version: version.as_deref(),
                    platform: platform.as_deref(),
                    no_commit: *no_commit,
                    message: message.as_deref(),
                    key: key.as_deref(),
                    key_id: key_id.as_deref(),
                    registry: registry.as_deref(),
                },
                printer,
            )
            .await
        }
        RegistryCommand::Show {
            package,
            version,
            raw,
            registry,
        } => {
            registry_ops::show(
                config,
                package,
                version.as_deref(),
                *raw,
                registry.as_deref(),
                printer,
            )
            .await
        }
        RegistryCommand::Packages {
            platform,
            outdated,
            registry,
        } => {
            registry_ops::packages(
                config,
                platform.as_deref(),
                *outdated,
                registry.as_deref(),
                printer,
            )
            .await
        }
        RegistryCommand::Verify {
            package,
            fix,
            registry,
        } => {
            registry_ops::verify(
                config,
                package.as_deref(),
                *fix,
                registry.as_deref(),
                printer,
            )
            .await
        }
        RegistryCommand::Validate {
            package,
            platform,
            fix,
            jobs,
            registry,
        } => {
            registry_ops::validate(
                config,
                package.as_deref(),
                platform.as_deref(),
                *fix,
                *jobs,
                registry.as_deref(),
                printer,
            )
            .await
        }
        _ => unreachable!("non-package command routed to dispatch_package"),
    }
}

async fn dispatch_publish(
    config: &config::ApmConfig,
    args: &RegistryPublishArgs,
    printer: &Printer,
) -> Result<()> {
    let RegistryPublishArgs {
        store_path,
        name,
        version,
        platform,
        description,
        homepage,
        license,
        maintainer,
        sysroot,
        previous,
        source_drv,
        image_payloads,
        image_disks,
        image_infos,
        image_formats,
        image_contract_schemas,
        bless,
        no_ca,
        no_commit,
        message,
        key,
        key_id,
        registry,
    } = args;
    let request = registry_ops::PublishRequest {
        store_path,
        name_override: name.as_deref(),
        version_override: version.as_deref(),
        platform_override: platform.as_deref(),
        description: description.as_deref(),
        homepage: homepage.as_deref(),
        license: license.as_deref(),
        maintainer: maintainer.as_deref(),
        sysroot: *sysroot,
        previous: previous.as_deref(),
        source_drv: source_drv.as_deref(),
        image_payload_paths: image_payloads,
        image_disk_paths: image_disks,
        image_info_paths: image_infos,
        image_formats,
        image_contract_schemas,
        bless: *bless,
        no_ca: *no_ca,
        no_commit: *no_commit,
        message: message.as_deref(),
        key: key.as_deref(),
        key_id: key_id.as_deref(),
        registry: registry.as_deref(),
    };
    registry_ops::publish(config, &request, printer).await
}
