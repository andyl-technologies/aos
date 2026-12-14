//! Release, tagging, signing, channel, and staging subcommand dispatch for `apr`.

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_registry_client::config;

use crate::commands::{RegistryCommand, RegistryReleaseArgs};
use crate::registry_ops;

/// Dispatches release-lifecycle `apr` subcommands to [`registry_ops`].
pub(crate) async fn dispatch_release(
    config: &config::ApmConfig,
    command: &RegistryCommand,
    printer: &Printer,
) -> Result<()> {
    match command {
        RegistryCommand::Release(args) => dispatch_release_command(config, args, printer).await,
        RegistryCommand::Tag {
            name,
            message,
            key,
            key_id,
            registry,
        } => {
            registry_ops::tag(
                config,
                name,
                message.as_deref(),
                key.as_deref(),
                key_id.as_deref(),
                registry.as_deref(),
                printer,
            )
            .await
        }
        RegistryCommand::Sign {
            tag,
            key,
            key_id,
            registry,
        } => {
            registry_ops::sign(
                config,
                tag.as_deref(),
                key.as_deref(),
                key_id.as_deref(),
                registry.as_deref(),
                printer,
            )
            .await
        }
        RegistryCommand::Channel { command } => {
            registry_ops::run_channel(config, command, printer).await
        }
        RegistryCommand::Stage { command } => {
            registry_ops::run_stage(config, command, printer).await
        }
        _ => unreachable!("non-release command routed to dispatch_release"),
    }
}

async fn dispatch_release_command(
    config: &config::ApmConfig,
    args: &RegistryReleaseArgs,
    printer: &Printer,
) -> Result<()> {
    let RegistryReleaseArgs {
        semver,
        stage,
        stage_revision,
        from_stage,
        container_release,
        container_signature_input,
        container_layout,
        container_repository,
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
        message,
        channel,
        init_channel,
        count,
        partitions,
        key,
        key_id,
        rotate_from,
        cache_key,
        cache_url,
        cache_priority,
        no_skip,
        upload_urls,
        auth,
        dry_run,
        resume,
        registry,
        jobs,
    } = args;
    registry_ops::release(
        config,
        &registry_ops::ReleaseRequest {
            semver,
            container_release: container_release.as_deref(),
            container_signature_input: container_signature_input.as_deref(),
            store_path: store_path.as_deref(),
            name: name.as_deref(),
            version_override: version.as_deref(),
            platform: platform.as_deref(),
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
            message: message.as_deref(),
            channel: channel.as_deref(),
            init_channel: *init_channel,
            count: *count,
            partitions: partitions.as_deref(),
            key: key.as_deref(),
            key_id: key_id.as_deref(),
            rotate_from: rotate_from.as_deref(),
            cache_key: cache_key.as_deref(),
            cache_url: cache_url.as_deref(),
            cache_priority: *cache_priority,
            no_skip: *no_skip,
            upload_urls,
            auth,
            dry_run: *dry_run,
            resume: *resume,
            registry: registry.as_deref(),
            jobs: *jobs,
            container_layout: container_layout.as_deref(),
            container_repository: container_repository.as_deref(),
            stage: stage.as_deref(),
            stage_revision: *stage_revision,
            from_stage: from_stage.as_deref(),
        },
        printer,
    )
    .await
}
