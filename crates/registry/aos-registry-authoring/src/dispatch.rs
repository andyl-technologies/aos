//! Top-level `apr` subcommand classification, dry-run gating, and dispatch.

use anyhow::{Result, bail};
use aos_cli_ui::output::Printer;
use aos_registry_client::config;
use aos_registry_client::consumer_ops::RegistryAddRequest;

use crate::authoring_clone::{registry_add, registry_list, registry_remove, registry_set_enabled};
use crate::commands::*;
use crate::registry_ops;

/// Returns whether an `apr` registry-authoring command is strictly read-only
/// with respect to registry configuration and workspace state.
///
/// The match is exhaustive so new subcommands must explicitly classify their
/// mutability for read-only container enforcement.
#[must_use]
pub fn is_read_only(command: &RegistryCommand) -> bool {
    match command {
        RegistryCommand::Stage { command } => matches!(
            command,
            RegistryStageCommand::List { .. } | RegistryStageCommand::Show { .. }
        ),
        RegistryCommand::List
        | RegistryCommand::Show { .. }
        | RegistryCommand::Packages { .. }
        | RegistryCommand::Diff { .. }
        | RegistryCommand::Status { .. }
        | RegistryCommand::Log { .. }
        | RegistryCommand::Store {
            command: StoreCommand::Verify { .. },
        }
        | RegistryCommand::Trust {
            command: TrustCommand::List { .. },
        }
        | RegistryCommand::Keys {
            command: KeysCommand::List { .. },
        }
        | RegistryCommand::Branch {
            command: BranchCommand::List { .. },
        }
        | RegistryCommand::Channel {
            command: ChannelCommand::Status { .. },
        }
        | RegistryCommand::Change {
            command: ChangeCommand::List { .. } | ChangeCommand::Show { .. },
        } => true,
        RegistryCommand::Verify { fix, .. } | RegistryCommand::Validate { fix, .. } => !*fix,
        RegistryCommand::Cache {
            command: CacheCommand::Gc { dry_run, .. },
        } => *dry_run,
        RegistryCommand::Release(args) => args.dry_run,
        RegistryCommand::Origin {
            command:
                OriginCommand::Config {
                    upload_urls,
                    token,
                    view,
                    http_user,
                    http_password,
                    header,
                    s3_region,
                    s3_profile,
                    s3_endpoint,
                    ssh_key,
                    ssh_password,
                    ssh_ask_pass,
                    unset,
                    ..
                },
        } => {
            upload_urls.is_empty()
                && token.is_none()
                && view.is_none()
                && http_user.is_none()
                && http_password.is_none()
                && header.is_empty()
                && s3_region.is_none()
                && s3_profile.is_none()
                && s3_endpoint.is_none()
                && ssh_key.is_none()
                && ssh_password.is_none()
                && !*ssh_ask_pass
                && unset.is_empty()
        }
        RegistryCommand::Create { .. }
        | RegistryCommand::Add { .. }
        | RegistryCommand::Remove { .. }
        | RegistryCommand::Enable { .. }
        | RegistryCommand::Disable { .. }
        | RegistryCommand::Trust { .. }
        | RegistryCommand::Keys { .. }
        | RegistryCommand::Publish(..)
        | RegistryCommand::Unpublish { .. }
        | RegistryCommand::Commit { .. }
        | RegistryCommand::Branch { .. }
        | RegistryCommand::Push { .. }
        | RegistryCommand::Pull { .. }
        | RegistryCommand::Merge { .. }
        | RegistryCommand::Channel { .. }
        | RegistryCommand::Change { .. }
        | RegistryCommand::Cache { .. }
        | RegistryCommand::Store { .. }
        | RegistryCommand::Origin { .. }
        | RegistryCommand::Web { .. }
        | RegistryCommand::Tag { .. }
        | RegistryCommand::Sign { .. } => false,
    }
}

/// Reports whether a registry subcommand honors the global `--dry-run` flag.
///
/// `--dry-run` is a promise that nothing is written, so a command that accepts
/// the flag and mutates anyway breaks it in the most damaging direction. The
/// dispatcher refuses the flag for anything absent from this list rather than
/// silently ignoring it, and [`aos_registry_client::dry_run`] enforces the promise beneath
/// the handlers.
///
/// Read-only subcommands are absent on purpose. `--dry-run` means nothing for
/// them, and accepting it would suggest the flag had been considered where it
/// had not; refusing says plainly that the command never writes anyway.
///
/// `release` is accepted only when its explicit preview option is set.
/// Clap propagates that option into the global flag as well, so rejecting
/// the global value would also reject valid release previews.
fn implements_global_dry_run(command: &RegistryCommand) -> bool {
    matches!(
        command,
        RegistryCommand::Add { .. }
            | RegistryCommand::Branch { .. }
            | RegistryCommand::Cache { .. }
            | RegistryCommand::Change { .. }
            | RegistryCommand::Channel { .. }
            | RegistryCommand::Commit { .. }
            | RegistryCommand::Create { .. }
            | RegistryCommand::Disable { .. }
            | RegistryCommand::Enable { .. }
            | RegistryCommand::Keys { .. }
            | RegistryCommand::Merge { .. }
            | RegistryCommand::Origin { .. }
            | RegistryCommand::Publish(..)
            | RegistryCommand::Pull { .. }
            | RegistryCommand::Push { .. }
            | RegistryCommand::Remove { .. }
            | RegistryCommand::Sign { .. }
            | RegistryCommand::Store { .. }
            | RegistryCommand::Tag { .. }
            | RegistryCommand::Trust { .. }
            | RegistryCommand::Unpublish { .. }
            | RegistryCommand::Web { .. }
    ) || matches!(command, RegistryCommand::Release(args) if args.dry_run)
}

/// Dispatch an `apr` subcommand to its handler.
///
/// The consumer-facing lifecycle commands (`list`, `add`, `remove`) live in
/// [`crate::authoring_clone`]; everything else delegates to [`registry_ops`].
///
/// # Errors
///
/// Returns an error if `--dry-run` is requested for a subcommand that does not
/// implement global dry-run mode, or if the dispatched subcommand fails.
pub async fn run(
    config: &config::ApmConfig,
    command: &RegistryCommand,
    dry_run: bool,
    printer: &Printer,
) -> Result<()> {
    if dry_run && !implements_global_dry_run(command) {
        bail!("--dry-run is not implemented for this apr subcommand");
    }

    match command {
        RegistryCommand::List
        | RegistryCommand::Add { .. }
        | RegistryCommand::Remove { .. }
        | RegistryCommand::Enable { .. }
        | RegistryCommand::Disable { .. }
        | RegistryCommand::Create { .. } => dispatch_lifecycle(config, command, printer).await,

        RegistryCommand::Trust { .. } | RegistryCommand::Keys { .. } => {
            dispatch_keys(config, command, printer)
        }

        RegistryCommand::Publish(..)
        | RegistryCommand::Unpublish { .. }
        | RegistryCommand::Show { .. }
        | RegistryCommand::Packages { .. }
        | RegistryCommand::Verify { .. }
        | RegistryCommand::Validate { .. } => dispatch_package(config, command, printer).await,

        RegistryCommand::Diff { .. }
        | RegistryCommand::Status { .. }
        | RegistryCommand::Commit { .. }
        | RegistryCommand::Log { .. }
        | RegistryCommand::Branch { .. }
        | RegistryCommand::Push { .. }
        | RegistryCommand::Pull { .. }
        | RegistryCommand::Merge { .. } => dispatch_workflow(config, command, printer).await,

        RegistryCommand::Change { command } => dispatch_changes(config, command, printer).await,

        RegistryCommand::Store { .. }
        | RegistryCommand::Cache { .. }
        | RegistryCommand::Origin { .. }
        | RegistryCommand::Web { .. } => dispatch_store(config, command, dry_run, printer).await,

        RegistryCommand::Release(..)
        | RegistryCommand::Tag { .. }
        | RegistryCommand::Sign { .. }
        | RegistryCommand::Channel { .. }
        | RegistryCommand::Stage { .. } => dispatch_release(config, command, printer).await,
    }
}

async fn dispatch_lifecycle(
    config: &config::ApmConfig,
    command: &RegistryCommand,
    printer: &Printer,
) -> Result<()> {
    match command {
        RegistryCommand::List => registry_list(config, printer).await,
        RegistryCommand::Add {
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
            registry_add(config, &request, printer).await
        }
        RegistryCommand::Remove {
            name,
            keep_local,
            force,
        } => registry_remove(config, name, *keep_local, *force, printer).await,
        RegistryCommand::Enable { name } => registry_set_enabled(config, name, true, printer).await,
        RegistryCommand::Disable { name } => {
            registry_set_enabled(config, name, false, printer).await
        }
        RegistryCommand::Create {
            name,
            remote,
            trust_key,
            trust_key_id,
            roster_key,
            key,
            key_id,
        } => {
            let roster = registry_ops::InitialRoster {
                trust_key: trust_key.as_deref(),
                trust_key_id: trust_key_id.as_deref(),
                roster_keys: roster_key,
            };
            registry_ops::create(
                config,
                name,
                remote.as_deref(),
                &roster,
                key.as_deref(),
                key_id.as_deref(),
                printer,
            )
            .await
        }
        _ => unreachable!("non-lifecycle command routed to dispatch_lifecycle"),
    }
}

fn dispatch_keys(
    config: &config::ApmConfig,
    command: &RegistryCommand,
    printer: &Printer,
) -> Result<()> {
    match command {
        RegistryCommand::Trust { command } => registry_ops::run_trust(config, command, printer),
        RegistryCommand::Keys { command } => registry_ops::run_keys(config, command, printer),
        _ => unreachable!("non-key command routed to dispatch_keys"),
    }
}

async fn dispatch_package(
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
    args: &crate::commands::RegistryPublishArgs,
    printer: &Printer,
) -> Result<()> {
    let crate::commands::RegistryPublishArgs {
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

async fn dispatch_workflow(
    config: &config::ApmConfig,
    command: &RegistryCommand,
    printer: &Printer,
) -> Result<()> {
    match command {
        RegistryCommand::Diff {
            stat,
            remote,
            registry,
        } => registry_ops::diff(config, *stat, *remote, registry.as_deref(), printer).await,
        RegistryCommand::Status { registry } => {
            registry_ops::status(config, registry.as_deref(), printer).await
        }
        RegistryCommand::Commit {
            paths,
            message,
            key,
            key_id,
            registry,
        } => {
            registry_ops::commit_changes(
                config,
                paths,
                message,
                key.as_deref(),
                key_id.as_deref(),
                registry.as_deref(),
                printer,
            )
            .await
        }
        RegistryCommand::Log {
            package,
            n,
            registry,
        } => registry_ops::log(config, package.as_deref(), *n, registry.as_deref(), printer).await,
        RegistryCommand::Branch { command } => {
            registry_ops::run_branch(config, command, printer).await
        }
        RegistryCommand::Push {
            branch,
            set_upstream,
            force,
            registry,
        } => {
            registry_ops::push(
                config,
                branch.as_deref(),
                *set_upstream,
                *force,
                registry.as_deref(),
                printer,
            )
            .await
        }
        RegistryCommand::Pull { rebase, registry } => {
            registry_ops::pull(config, *rebase, registry.as_deref(), printer).await
        }
        RegistryCommand::Merge {
            branch,
            no_ff,
            squash,
            registry,
        } => {
            registry_ops::merge(
                config,
                branch,
                *no_ff,
                *squash,
                registry.as_deref(),
                printer,
            )
            .await
        }
        _ => unreachable!("non-workflow command routed to dispatch_workflow"),
    }
}

async fn dispatch_changes(
    config: &config::ApmConfig,
    command: &ChangeCommand,
    printer: &Printer,
) -> Result<()> {
    registry_ops::run_change(config, command, printer).await
}

async fn dispatch_store(
    config: &config::ApmConfig,
    command: &RegistryCommand,
    dry_run: bool,
    printer: &Printer,
) -> Result<()> {
    match command {
        RegistryCommand::Store { command } => {
            registry_ops::run_store(config, command, printer).await
        }
        RegistryCommand::Cache { command } => {
            registry_ops::run_cache(config, command, dry_run, printer).await
        }
        RegistryCommand::Origin { command } => {
            registry_ops::run_origin(config, command, printer).await
        }
        RegistryCommand::Web { command } => registry_ops::run_web(config, command, printer).await,
        _ => unreachable!("non-store command routed to dispatch_store"),
    }
}

async fn dispatch_release(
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
    args: &crate::commands::RegistryReleaseArgs,
    printer: &Printer,
) -> Result<()> {
    let crate::commands::RegistryReleaseArgs {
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
