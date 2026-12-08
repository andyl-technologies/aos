//! Native AOS registry authoring, signing, release staging, and publication.
//!
//! Consumer acquisition and verification live in `aos-registry-client`; this
//! crate owns mutations and the APR command vocabulary without package runtime policy.
//! Command workflows use terminal presentation; signing adapters and local stage
//! operations expose domain inputs independently of that presentation.

mod commands;

pub use commands::*;

/// DSSE provenance signing adapters and envelope creation.
pub mod provenance;

/// Producer private-key loading and OpenSSH detached signing.
pub mod security;

/// Generates and serializes registry maintainer Ed25519 keys.
pub use aos_registry_client::sshkey;

pub mod registry;
pub mod registry_ops;
#[cfg(feature = "test-support")]
pub mod test_fixture;
use aos_registry_client::config;
use aos_registry_client::consumer_ops::{self, RegistryAddRequest};
#[cfg(test)]
use aos_registry_client::testutil;
use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_format::consumer::*;
use std::fs;
use std::path::Path;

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
/// The consumer-facing lifecycle commands (`list`, `add`, `remove`) are
/// implemented in this module; everything else delegates to [`registry_ops`].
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
        RegistryCommand::Trust { command } => registry_ops::run_trust(config, command, printer),
        RegistryCommand::Keys { command } => registry_ops::run_keys(config, command, printer),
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
        RegistryCommand::Publish(args) => {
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
            } = args.as_ref();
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
                package,
                version.as_deref(),
                platform.as_deref(),
                *no_commit,
                message.as_deref(),
                key.as_deref(),
                key_id.as_deref(),
                registry.as_deref(),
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
        RegistryCommand::Diff {
            stat,
            remote,
            registry,
        } => registry_ops::diff(config, *stat, *remote, registry.as_deref(), printer).await,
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
        RegistryCommand::Channel { command } => {
            registry_ops::run_channel(config, command, printer).await
        }
        RegistryCommand::Change { command } => {
            registry_ops::run_change(config, command, printer).await
        }
        RegistryCommand::Cache { command } => {
            registry_ops::run_cache(config, command, dry_run, printer).await
        }
        RegistryCommand::Store { command } => {
            registry_ops::run_store(config, command, printer).await
        }
        RegistryCommand::Origin { command } => {
            registry_ops::run_origin(config, command, printer).await
        }
        RegistryCommand::Web { command } => registry_ops::run_web(config, command, printer).await,
        RegistryCommand::Stage { command } => {
            registry_ops::run_stage(config, command, printer).await
        }
        RegistryCommand::Release(args) => {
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
            } = args.as_ref();
            registry_ops::release(
                config,
                semver,
                container_release.as_deref(),
                container_signature_input.as_deref(),
                store_path.as_deref(),
                name.as_deref(),
                version.as_deref(),
                platform.as_deref(),
                description.as_deref(),
                homepage.as_deref(),
                license.as_deref(),
                maintainer.as_deref(),
                *sysroot,
                previous.as_deref(),
                source_drv.as_deref(),
                image_payloads,
                image_disks,
                image_infos,
                image_formats,
                image_contract_schemas,
                *bless,
                message.as_deref(),
                channel.as_deref(),
                *init_channel,
                *count,
                partitions.as_deref(),
                key.as_deref(),
                key_id.as_deref(),
                rotate_from.as_deref(),
                cache_key.as_deref(),
                cache_url.as_deref(),
                *cache_priority,
                *no_skip,
                upload_urls,
                auth,
                *dry_run,
                *resume,
                registry.as_deref(),
                *jobs,
                container_layout.as_deref(),
                container_repository.as_deref(),
                stage.as_deref(),
                *stage_revision,
                from_stage.as_deref(),
                printer,
            )
            .await
        }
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
    }
}

/// `apr list` — print every configured registry (name, URL, priority,
/// transport, tracking mode, package count, sync state), plus any local
/// authoring clones that have no `registries.d/` entry.
///
/// # Errors
///
/// Returns an error if formatting or outputting registry status fails.
pub async fn registry_list(config: &config::ApmConfig, printer: &Printer) -> Result<()> {
    let configured_names: Vec<&str> = config
        .registries
        .iter()
        .map(|(cfg, _)| cfg.name.as_str())
        .collect();
    let local = registry_ops::local_registries(&config.scope.registries_path(), &configured_names);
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
            "No registries configured. Add one with `{} add <url>`.",
            aos_cli_ui::invocation::package_registry_command()
        ));
        print_local_registries(&local, printer);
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
        printer.kv("Packages", &summary.packages.to_string());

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

    print_local_registries(&local, printer);

    Ok(())
}

/// Print the `apr list` section for local clones that have no
/// `registries.d/` entry — typically registries authored with `apr create`,
/// which are otherwise invisible to consumer-side commands.
fn print_local_registries(local: &[registry_ops::LocalRegistry], printer: &Printer) {
    if local.is_empty() {
        return;
    }

    printer.header("Local registries (not configured):");
    printer.plain("");

    for reg in local {
        printer.header(&format!("  {}", reg.name));
        printer.kv("Path", &reg.path.display().to_string());
        if let Some(ref origin) = reg.origin {
            printer.kv("Remote", origin);
        }
        printer.kv("Packages", &reg.packages.to_string());
        printer.plain("");
    }

    printer.info(&format!(
        "Local registries are not used for installs until configured with `{} add <url>`.",
        aos_cli_ui::invocation::package_registry_command()
    ));
}

/// Adds a layered registry source and performs its initial refresh (plus
/// authoring clone materialization when invoked via `apr`).
///
/// # Errors
///
/// Returns an error for invalid source or tracking arguments, duplicate names,
/// invalid trust pins, configuration persistence failures, or authoring clone
/// failures. Initial metadata refresh failures are reported non-fatally while
/// retaining the new source configuration.
pub async fn registry_add(
    config: &config::ApmConfig,
    request: &RegistryAddRequest<'_>,
    printer: &Printer,
) -> Result<()> {
    let persisted = consumer_ops::registry_add_persist(config, request)?;
    let name = &persisted.name;

    printer.header(&format!("Adding registry '{name}'..."));
    printer.kv("URL", request.url);
    printer.kv("Priority", &request.priority.to_string());
    if persisted.tracking != "default" {
        printer.kv("Tracking", &persisted.tracking);
    }
    if request.no_verify && persisted.trusted_keys_pinned == 0 {
        printer.kv("Signing", "verification disabled (--no-verify)");
    }
    if persisted.trusted_keys_pinned > 0 {
        printer.kv(
            "Signing",
            &format!("{} trusted key(s) pinned", persisted.trusted_keys_pinned),
        );
    }

    let pkg_cmd = aos_cli_ui::invocation::package_manager_command();

    if !request.clone {
        if printer.mode() == OutputMode::Json {
            printer.json(&serde_json::json!({
                "action": "registry_add",
                "status": "added",
                "registry": name,
                "name": name,
                "url": request.url,
                "priority": request.priority,
                "enabled": true,
                "tracking": &persisted.tracking,
                "clone": false,
                "synced": false,
                "config": persisted.config_path.to_string_lossy(),
                "signing_required": !request.no_verify,
                "verification_disabled": request.no_verify,
                "trusted_key_pinned": persisted.trusted_keys_pinned > 0,
                "trusted_keys_pinned": persisted.trusted_keys_pinned,
            }));
            return Ok(());
        }
        printer.success(&format!(
            "Registry '{name}' added. Run `{pkg_cmd} update --registry {name}` to sync package metadata."
        ));
        return Ok(());
    }

    printer.success(&format!("Registry '{name}' added."));

    if aos_cli_ui::invocation::binary_name() == "apr" {
        materialize_authoring_clone(
            config,
            name,
            request.url,
            request.branch,
            request.tag,
            request.commit,
            printer,
        )?;
    }

    let synced = config::ApmConfig::load(config.scope)?;
    let sync_printer = if printer.mode() == OutputMode::Json {
        Printer::new(0, true, false)
    } else {
        printer.clone()
    };
    let sync_result = consumer_ops::initial_sync(&synced, name, &sync_printer).await;
    match sync_result {
        Ok(outcome) => {
            sync_printer.success(&format!(
                "Registry '{}': done ({} packages; {} added, {} updated, {} removed; commit {})",
                name,
                outcome.packages_count,
                outcome.packages_added,
                outcome.packages_updated,
                outcome.packages_removed,
                &outcome.new_commit[..outcome.new_commit.len().min(12)]
            ));
            if !outcome.pruned_overlays.is_empty() {
                sync_printer.info(&format!(
                    "Pruned {} orphaned registry overlay(s): {}",
                    outcome.pruned_overlays.len(),
                    outcome.pruned_overlays.join(", ")
                ));
            }
            if let Some(warning) = outcome.prune_warning {
                sync_printer.warning(&format!("could not prune orphaned overlays: {warning}"));
            }
            if printer.mode() == OutputMode::Json {
                let reloaded = config::ApmConfig::load(config.scope)?;
                let state = reloaded
                    .registries
                    .iter()
                    .find(|(cfg, _)| cfg.name == *name)
                    .and_then(|(_, state)| state.as_ref());
                let packages_dir = config.cache_path().join(name).join("packages");
                printer.json(&serde_json::json!({
                    "action": "registry_add",
                    "status": "added",
                    "registry": name,
                    "name": name,
                    "url": request.url,
                    "priority": request.priority,
                    "enabled": true,
                    "tracking": &persisted.tracking,
                    "clone": true,
                    "synced": true,
                    "sync_error": null,
                    "packages": consumer_ops::count_packages_in_dir(&packages_dir),
                    "last_commit": state.and_then(|state| state.last_commit.as_ref()),
                    "config": persisted.config_path.to_string_lossy(),
                    "signing_required": !request.no_verify,
                    "verification_disabled": request.no_verify,
                    "trusted_key_pinned": persisted.trusted_keys_pinned > 0,
                    "trusted_keys_pinned": persisted.trusted_keys_pinned,
                }));
            }
        }
        Err(e) => {
            if printer.mode() == OutputMode::Json {
                let packages_dir = config.cache_path().join(name).join("packages");
                printer.json(&serde_json::json!({
                    "action": "registry_add",
                    "status": "added",
                    "registry": name,
                    "name": name,
                    "url": request.url,
                    "priority": request.priority,
                    "enabled": true,
                    "tracking": &persisted.tracking,
                    "clone": true,
                    "synced": false,
                    "sync_error": e.to_string(),
                    "packages": consumer_ops::count_packages_in_dir(&packages_dir),
                    "config": persisted.config_path.to_string_lossy(),
                    "signing_required": !request.no_verify,
                    "verification_disabled": request.no_verify,
                    "trusted_key_pinned": persisted.trusted_keys_pinned > 0,
                    "trusted_keys_pinned": persisted.trusted_keys_pinned,
                }));
                return Ok(());
            }
            printer.warning(&format!(
                "Registry '{name}' was added, but the initial sync failed: {e}\n\
                 Retry with `{pkg_cmd} update --registry {name}`."
            ));
        }
    }

    Ok(())
}

/// Materializes the writable producer clone used by `apr add`.
fn materialize_authoring_clone(
    config: &config::ApmConfig,
    name: &str,
    url: &str,
    branch: Option<&str>,
    tag: Option<&str>,
    commit: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let clone_dir = config.scope.registries_path().join(name);
    if clone_dir.join(".git").is_dir() {
        return Ok(());
    }
    if clone_dir.exists() {
        fs::remove_dir_all(&clone_dir).with_context(|| {
            format!(
                "removing consumer metadata tree before cloning {}",
                clone_dir.display()
            )
        })?;
    }
    if let Some(parent) = clone_dir.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }

    let normalized = url.strip_prefix("git+").unwrap_or(url);
    clone_authoring_registry(&clone_dir, normalized, branch, tag, commit)
        .with_context(|| format!("cloning registry '{name}' from {url}"))?;

    printer.info(&format!("Authoring clone ready at {}", clone_dir.display()));
    Ok(())
}

/// Clone `url` into `clone_dir` for authoring, then check out the requested
/// ref, using libgit2 for smart transports (local, `git://`, `ssh://`) and the
/// pure-Rust dumb-HTTP reader for static `http(s)://` origins.
fn clone_authoring_registry(
    clone_dir: &std::path::Path,
    url: &str,
    branch: Option<&str>,
    tag: Option<&str>,
    commit: Option<&str>,
) -> Result<()> {
    if url.starts_with("http://") || url.starts_with("https://") {
        // libgit2 cannot read the static dumb-HTTP object tree; init locally
        // and fetch through the pure-Rust reader.
        let repo = init_sha256_authoring_repository(clone_dir)?;
        repo.remote("origin", url).context("adding origin remote")?;
        let refspecs = vec![
            "+refs/heads/*:refs/remotes/origin/*".to_string(),
            "+refs/tags/*:refs/tags/*".to_string(),
            // Capture the origin's default branch so a bare clone can check it
            // out, mirroring `RepoBuilder`/`git clone` on smart transports.
            "+HEAD:refs/remotes/origin/HEAD".to_string(),
        ];
        let dir = clone_dir.to_path_buf();
        let fetch_url = url.to_string();
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(aos_registry_client::registry::repo::fetch(
                &dir, &fetch_url, &refspecs,
            ))
        })
        .context("fetching registry objects")?;

        // With no explicit ref, dumb-HTTP has no worktree checked out yet;
        // resolve and check out the origin's default branch.
        let default_branch;
        let effective_branch = if branch.is_none() && tag.is_none() && commit.is_none() {
            default_branch = default_remote_branch(&repo);
            default_branch.as_deref()
        } else {
            branch
        };
        return checkout_authoring_ref(&repo, effective_branch, tag, commit);
    }

    let mut callbacks = git2::RemoteCallbacks::new();
    callbacks.credentials(aos_registry_client::registry::repo::credentials);
    let mut fetch_options = git2::FetchOptions::new();
    fetch_options.remote_callbacks(callbacks);
    let mut builder = git2::build::RepoBuilder::new();
    builder.fetch_options(fetch_options);
    // RepoBuilder checks out the remote HEAD; only an explicit ref needs more.
    let repo = builder
        .clone(url, clone_dir)
        .with_context(|| format!("cloning {url}"))?;
    checkout_authoring_ref(&repo, branch, tag, commit)
}

/// Initializes the non-bare SHA-256 repository used by a producer clone.
fn init_sha256_authoring_repository(clone_dir: &Path) -> Result<git2::Repository> {
    let mut options = git2::RepositoryInitOptions::new();
    options.object_format(git2::ObjectFormat::Sha256);
    git2::Repository::init_opts(clone_dir, &options)
        .with_context(|| format!("initializing {}", clone_dir.display()))
}

/// Resolve the origin's default branch (the branch its `HEAD` points at) from
/// the fetched `refs/remotes/origin/*`, by matching the captured
/// `refs/remotes/origin/HEAD` object id. Returns `None` for an empty origin.
fn default_remote_branch(repo: &git2::Repository) -> Option<String> {
    let head_oid = repo.refname_to_id("refs/remotes/origin/HEAD").ok()?;
    let references = repo.references_glob("refs/remotes/origin/*").ok()?;
    for reference in references {
        let Ok(reference) = reference else { continue };
        let Ok(name) = reference.name() else { continue };
        if name.ends_with("/HEAD") {
            continue;
        }
        if reference.target() == Some(head_oid) {
            return name
                .strip_prefix("refs/remotes/origin/")
                .map(ToString::to_string);
        }
    }
    None
}

/// Check out the branch, tag, commit, or remote HEAD an authoring clone wants.
fn checkout_authoring_ref(
    repo: &git2::Repository,
    branch: Option<&str>,
    tag: Option<&str>,
    commit: Option<&str>,
) -> Result<()> {
    if let Some(branch) = branch {
        let remote_ref = format!("refs/remotes/origin/{branch}");
        let object = repo
            .revparse_single(&remote_ref)
            .with_context(|| format!("resolving origin/{branch}"))?;
        let target = object
            .peel_to_commit()
            .context("remote branch is not a commit")?;
        repo.branch(branch, &target, true)
            .with_context(|| format!("creating local branch '{branch}'"))?;
        repo.checkout_tree(&object, None)
            .with_context(|| format!("checking out '{branch}'"))?;
        repo.set_head(&format!("refs/heads/{branch}"))
            .with_context(|| format!("switching to '{branch}'"))?;
    } else if let Some(spec) = tag.or(commit) {
        let object = repo
            .revparse_single(spec)
            .with_context(|| format!("resolving '{spec}'"))?;
        let target = object.peel_to_commit().context("target is not a commit")?;
        repo.checkout_tree(&object, None)
            .with_context(|| format!("checking out '{spec}'"))?;
        repo.set_head_detached(target.id())
            .with_context(|| format!("detaching HEAD at '{spec}'"))?;
    }
    // No branch resolved (e.g. an empty origin): nothing to check out. For
    // smart transports `RepoBuilder` has already checked out the remote HEAD.
    Ok(())
}

/// Version-control summary of the git repository at or above `dir`: the short
/// `HEAD` commit, the branch name, and whether the working tree has
/// uncommitted tracked changes.
///
/// Reads through libgit2, so it works without the `git` CLI on `PATH`. Every
/// field degrades to `None`/`false` when it cannot be determined; this drives
/// the best-effort `aos describe` output.
pub fn local_git_info(dir: &Path) -> (Option<String>, Option<String>, bool) {
    let Ok(repo) = git2::Repository::discover(dir) else {
        return (None, None, false);
    };
    let head = repo.head().ok();
    let branch = head
        .as_ref()
        .and_then(|h| h.shorthand().ok())
        .map(ToString::to_string);
    let commit = head
        .as_ref()
        .and_then(|h| h.peel_to_commit().ok())
        .and_then(|c| {
            let short = c.as_object().short_id().ok()?;
            short.as_str().ok().map(ToString::to_string)
        });
    let mut opts = git2::StatusOptions::new();
    opts.include_untracked(false);
    let dirty = repo
        .statuses(Some(&mut opts))
        .map(|statuses| !statuses.is_empty())
        .unwrap_or(false);
    (commit, branch, dirty)
}

/// `apr remove` — delete a registry's config file, metadata cache, local
/// clone (unless `--keep-local`), and pinned trusted keys.
///
/// Refuses to delete an authoring clone with uncommitted or unpushed work
/// unless `--force` is passed. Installed packages are deliberately left
/// untouched; they become orphans visible via `apm orphans`.
///
/// # Errors
///
/// Returns an error if `name` is invalid or unknown, if an authoring clone has
/// uncommitted or unpushed work without `force`, or if deleting registry files
/// fails.
pub async fn registry_remove(
    config: &config::ApmConfig,
    name: &str,
    keep_local: bool,
    force: bool,
    printer: &Printer,
) -> Result<()> {
    validate_registry_name(name)?;
    let clone_dir = config.scope.registries_path().join(name);

    if config.find_registry(name).is_none() && !clone_dir.is_dir() {
        bail!("registry error: registry '{name}' not found");
    }

    if !keep_local
        && !force
        && let Some(reason) = registry_ops::authoring_clone_precious(&clone_dir)?
    {
        bail!(
            "registry error: registry '{name}' has a local authoring clone at {} with {reason}.\n\
             Push it first, keep it with --keep-local, or delete it anyway with --force.",
            clone_dir.display(),
        );
    }

    let outcome = consumer_ops::registry_remove(config, name, keep_local, force)?;

    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "registry_remove",
            "status": "removed",
            "registry": name,
            "name": name,
            "keep_local": keep_local,
            "force": force,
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

/// `apr enable|disable` — toggle whether a registry participates in
/// resolution and updates, while keeping its config, local clone, cache, and
/// trusted keys intact.
///
/// # Errors
///
/// Returns an error if `name` is invalid or not configured, or if updating the
/// registry configuration file fails.
pub async fn registry_set_enabled(
    config: &config::ApmConfig,
    name: &str,
    enabled: bool,
    printer: &Printer,
) -> Result<()> {
    let outcome = consumer_ops::registry_set_enabled(config, name, enabled)?;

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

#[cfg(test)]
mod tests {
    use super::*;
    use aos_registry_client::config::ApmConfig;
    use aos_registry_client::types::{ApmSettings, ProfileScope};
    use tempfile::TempDir;

    #[test]
    fn authoring_repository_uses_sha256_object_format() {
        let clone_dir = TempDir::new().unwrap();
        let repo = init_sha256_authoring_repository(clone_dir.path()).unwrap();

        assert!(!repo.is_bare());
        assert_eq!(repo.object_format(), git2::ObjectFormat::Sha256);
        assert_eq!(repo.path(), clone_dir.path().join(".git"));
    }

    fn make_config(
        tmp: &TempDir,
        registries: Vec<(
            RegistryConfig,
            Option<aos_registry_format::consumer::RegistryState>,
        )>,
    ) -> ApmConfig {
        let config_dir = tmp.path().join("config");
        let registries_dir = config_dir.join("registries.d");
        fs::create_dir_all(&registries_dir).unwrap();

        for (reg_config, _) in &registries {
            let content = format!(
                "[registry]\nname = \"{}\"\nurl = \"{}\"\npriority = {}\n",
                reg_config.name, reg_config.url, reg_config.priority,
            );
            fs::write(
                registries_dir.join(format!("{}.toml", reg_config.name)),
                &content,
            )
            .unwrap();
        }

        let profile_dir = tmp.path().join("profile");
        fs::create_dir_all(profile_dir.join("meta")).unwrap();
        fs::write(
            profile_dir.join("state.json"),
            r#"{"current_generation": 0, "next_generation": 1}"#,
        )
        .unwrap();

        ApmConfig {
            settings: ApmSettings::default(),
            registries,
            scope: ProfileScope::User,
        }
    }

    fn reg_config(name: &str, priority: u32) -> RegistryConfig {
        RegistryConfig {
            name: name.into(),
            url: format!("https://registry.example.com/{name}"),
            priority,
            enabled: true,
            commit: None,
            branch: None,
            channel: None,
            tag: None,
            version: None,
            pin: None,
            max_staleness_seconds: None,
            caches: Vec::new(),
            cache: Default::default(),
            upload_auth: None,
            signing_keys: Default::default(),
            signing: None,
        }
    }

    #[tokio::test]
    async fn registry_add_rejects_duplicate() {
        let tmp = TempDir::new().unwrap();
        let config = make_config(&tmp, vec![(reg_config("core", 500), None)]);

        let printer = Printer::new(0, true, false);
        let request = RegistryAddRequest {
            url: "https://registry.aos.dev/core",
            name_override: None,
            priority: 500,
            commit: None,
            branch: None,
            channel: None,
            tag: None,
            version: None,
            trust_keys: &[],
            no_verify: false,
            clone: false,
        };
        let result = registry_add(&config, &request, &printer).await;
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("already exists"), "got: {err}");
    }

    #[tokio::test]
    async fn registry_remove_not_found() {
        let tmp = TempDir::new().unwrap();
        let config = make_config(&tmp, vec![]);

        let printer = Printer::new(0, true, false);
        let result = registry_remove(&config, "nonexistent", false, false, &printer).await;
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("not found"), "got: {err}");
    }

    #[test]
    fn is_read_only_classifies_registry_authoring_commands() {
        use clap::Parser;

        #[derive(Parser)]
        struct TestRegistryCli {
            #[command(subcommand)]
            command: RegistryCommand,
        }

        let parse = |arguments: &[&str]| {
            TestRegistryCli::try_parse_from(std::iter::once("apr").chain(arguments.iter().copied()))
                .expect("test registry command parses")
                .command
        };

        for arguments in [
            &["list"][..],
            &["verify"][..],
            &["branch", "list"][..],
            &["cache", "gc", "--dry-run"][..],
            &["stage", "list"][..],
            &["stage", "show", "candidate-1"][..],
        ] {
            assert!(is_read_only(&parse(arguments)));
        }

        assert!(!is_read_only(&parse(&[
            "stage",
            "discard",
            "candidate-1",
            "--stage-revision",
            "1",
        ])));
        assert!(!is_read_only(&parse(&["create", "example"])));
    }

    #[test]
    fn cache_upload_auth_args_preserve_explicit_hub_selectors_from_config_and_cli() {
        let config = RegistryUploadAuthConfig {
            hub_origin: Some("https://configured-hub.example.test".into()),
            hub_registry: Some("configured-registry".into()),
            upload_urls: vec!["https://unrelated.example.test/static".into()],
            ..Default::default()
        };
        let from_config = CacheUploadAuthArgs::default().auth_options_with_config(Some(&config));
        assert_eq!(from_config.hub_origin, config.hub_origin);
        assert_eq!(from_config.hub_registry, config.hub_registry);

        let args = CacheUploadAuthArgs {
            hub_origin: Some("https://selected-hub.example.test".into()),
            ..Default::default()
        };
        let merged = args.auth_options_with_config(Some(&config));
        assert_eq!(merged.hub_origin, args.hub_origin);
        assert_eq!(merged.hub_registry, config.hub_registry);

        let explicit = CacheUploadAuthArgs {
            hub_origin: args.hub_origin.clone(),
            hub_registry: Some("selected-registry".into()),
            ..Default::default()
        };
        let from_cli = explicit.auth_options();
        assert_eq!(from_cli.hub_origin, explicit.hub_origin);
        assert_eq!(from_cli.hub_registry, explicit.hub_registry);

        let generic = RegistryUploadAuthConfig {
            upload_urls: config.upload_urls.clone(),
            ..Default::default()
        };
        let generic = CacheUploadAuthArgs::default().auth_options_with_config(Some(&generic));
        assert!(generic.hub_origin.is_none() && generic.hub_registry.is_none());
    }

    #[test]
    fn cache_upload_auth_args_map_to_backend_options() {
        let args = CacheUploadAuthArgs {
            token: Some("token".into()),
            view: Some("ops".into()),
            http_user: Some("user".into()),
            http_password: Some("pass".into()),
            header: vec!["X-Test: yes".into()],
            s3_region: Some("us-west-2".into()),
            s3_profile: Some("prod".into()),
            s3_endpoint: Some("https://minio.example".into()),
            ssh_key: Some("/tmp/key".into()),
            ssh_password: Some("ssh-pass".into()),
            ssh_ask_pass: true,
            ..Default::default()
        };

        let auth = args.auth_options();
        assert_eq!(auth.token.as_deref(), Some("token"));
        assert_eq!(auth.view, "ops");
        assert_eq!(auth.http_user.as_deref(), Some("user"));
        assert_eq!(auth.http_password.as_deref(), Some("pass"));
        assert_eq!(auth.headers, vec!["X-Test: yes"]);
        assert_eq!(auth.s3_region.as_deref(), Some("us-west-2"));
        assert_eq!(auth.s3_profile.as_deref(), Some("prod"));
        assert_eq!(auth.s3_endpoint.as_deref(), Some("https://minio.example"));
        assert_eq!(auth.ssh_key.as_deref(), Some("/tmp/key"));
        assert_eq!(auth.ssh_password.as_deref(), Some("ssh-pass"));
        assert!(auth.ssh_ask_pass);
    }

    #[test]
    fn cache_upload_auth_args_merge_config_defaults_and_overrides() {
        let config = RegistryUploadAuthConfig {
            upload_urls: Vec::new(),
            token: Some("config-token".into()),
            view: Some("prod".into()),
            http_user: Some("config-user".into()),
            http_password: Some("config-pass".into()),
            headers: vec!["X-Config: yes".into()],
            s3_region: Some("us-east-1".into()),
            s3_profile: Some("default".into()),
            s3_endpoint: Some("https://config-minio.example".into()),
            ssh_key: Some("/etc/apm/config-key".into()),
            ssh_password: Some("config-ssh-pass".into()),
            ssh_ask_pass: true,
            ..Default::default()
        };
        let args = CacheUploadAuthArgs {
            token: Some("cli-token".into()),
            view: None,
            http_user: None,
            http_password: Some("cli-pass".into()),
            header: vec!["X-Cli: yes".into()],
            s3_region: None,
            s3_profile: Some("cli-profile".into()),
            s3_endpoint: None,
            ssh_key: Some("/tmp/cli-key".into()),
            ssh_password: None,
            ssh_ask_pass: false,
            ..Default::default()
        };

        let auth = args.auth_options_with_config(Some(&config));
        assert_eq!(auth.token.as_deref(), Some("cli-token"));
        assert_eq!(auth.view, "prod");
        assert_eq!(auth.http_user.as_deref(), Some("config-user"));
        assert_eq!(auth.http_password.as_deref(), Some("cli-pass"));
        assert_eq!(auth.headers, vec!["X-Cli: yes"]);
        assert_eq!(auth.s3_region.as_deref(), Some("us-east-1"));
        assert_eq!(auth.s3_profile.as_deref(), Some("cli-profile"));
        assert_eq!(
            auth.s3_endpoint.as_deref(),
            Some("https://config-minio.example")
        );
        assert_eq!(auth.ssh_key.as_deref(), Some("/tmp/cli-key"));
        assert_eq!(auth.ssh_password.as_deref(), Some("config-ssh-pass"));
        assert!(auth.ssh_ask_pass);
    }
}
