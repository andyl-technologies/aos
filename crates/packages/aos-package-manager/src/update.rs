//! Package command orchestration for verified registry metadata refresh.
//!
//! Selects configured registries, persists consumer state overlays, aggregates
//! refresh failures, and renders `apm update` diagnostics and JSON results.
//! Transport and verification belong to `aos-registry-client`.

use anyhow::{Context, Result};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::{git, state};
use aos_registry_client::sync::{RegistrySyncError, RegistryVerificationError, SyncResult};
use aos_registry_client::types::ProfileScope;
use aos_registry_format::consumer::{TrackingMode, Transport};
use serde_json::json;

/// Formats the human-readable package delta for one completed registry sync.
fn format_sync_summary(registry: &str, result: &SyncResult) -> String {
    format!(
        "Registry '{}': done ({} packages; {} added, {} updated, {} removed; commit {})",
        registry,
        result.packages_count,
        result.packages_added,
        result.packages_updated,
        result.packages_removed,
        aos_core::text::truncate_chars(&result.new_commit, 12),
    )
}

// Public entry point

/// Run `apm update` — sync all (or one) registry.
///
/// Iterates the enabled registries (or just `registry_filter` when given),
/// skips registries whose commit-pinned tracking target is already cached,
/// performs a git-native sync for the rest, and persists the updated sync
/// state next to each registry's config file.
///
/// When syncing all registries, a per-registry failure is reported without
/// aborting the remaining syncs. The command still returns an error after all
/// registries have been attempted so automation cannot mistake a partial or
/// wholly failed refresh for success. When a single registry was requested,
/// its failure is propagated immediately.
///
/// # Errors
///
/// Returns an error if `registry_filter` names a registry that does not
/// exist or is not enabled, if the filtered registry's tracking config is
/// invalid, any registry's sync fails (signature verification, network, or git
/// failures), or if the post-sync state file cannot be written.
struct SyncContext<'a> {
    config: &'a ApmConfig,
    cache_dir: std::path::PathBuf,
    registries_dir: std::path::PathBuf,
    trusted_key_dirs: Vec<std::path::PathBuf>,
    config_dir: std::path::PathBuf,
    json_mode: bool,
}

enum RegistrySyncOutcome {
    Done(Option<serde_json::Value>),
    Failed {
        error: anyhow::Error,
        json: Option<serde_json::Value>,
    },
}

async fn run_with_options(
    config: &ApmConfig,
    registry_filter: Option<&str>,
    printer: &Printer,
    suggest_system_scope: bool,
) -> Result<()> {
    // If a specific registry was requested, validate it exists.
    if let Some(name) = registry_filter
        && config.find_registry(name).is_none()
    {
        return Err(RegistrySyncError {
            message: format!("registry '{name}' not found"),
        }
        .into());
    }

    let ctx = SyncContext {
        config,
        cache_dir: config.cache_path(),
        registries_dir: config.scope.registries_path(),
        trusted_key_dirs: config.scope.trusted_keys_dirs(),
        config_dir: config.scope.config_dir(),
        json_mode: printer.mode() == OutputMode::Json,
    };

    let mut any_synced = false;
    let mut failed_registries = Vec::new();
    // Set when a system-provisioned registry (one with no user-level config
    // file) is synced through the user-scope fallback while running as root.
    // Such a sync lands clones and state in the user tree rather than
    // `/var/lib/apm` + `/etc/apm`; nudge the operator toward `--system`.
    let mut nudge_system = false;
    let mut json_registries = Vec::new();

    for (reg_config, existing_state) in &config.registries {
        if !reg_config.enabled {
            continue;
        }
        if let Some(name) = registry_filter
            && reg_config.name != name
        {
            continue;
        }

        any_synced = true;
        if should_nudge_system(config, &ctx.config_dir, &reg_config.name) {
            nudge_system = true;
        }

        match sync_single_registry(&ctx, reg_config, existing_state.as_ref(), printer).await? {
            RegistrySyncOutcome::Done(entry) => {
                if let Some(entry) = entry {
                    json_registries.push(entry);
                }
            }
            RegistrySyncOutcome::Failed { error, json } => {
                if let Some(entry) = json {
                    json_registries.push(entry);
                }
                if registry_filter.is_some() {
                    return Err(error);
                }
                failed_registries.push(reg_config.name.clone());
            }
        }
    }

    finalize_update(
        config,
        registry_filter,
        printer,
        any_synced,
        nudge_system && suggest_system_scope,
        &failed_registries,
        json_registries,
    )
}

fn should_nudge_system(
    config: &ApmConfig,
    config_dir: &std::path::Path,
    registry_name: &str,
) -> bool {
    // A user-scope sync of a registry that only exists in the system config
    // (no user-level `registries.d/<name>.toml`) is the fallback path, not a
    // true system update.
    config.scope == ProfileScope::User
        && running_as_root()
        && !config_dir
            .join("registries.d")
            .join(format!("{registry_name}.toml"))
            .exists()
}

async fn sync_single_registry(
    ctx: &SyncContext<'_>,
    reg_config: &aos_registry_format::consumer::RegistryConfig,
    existing_state: Option<&aos_registry_format::consumer::RegistryState>,
    printer: &Printer,
) -> Result<RegistrySyncOutcome> {
    let state_path = ctx.config.registry_overlay_path(&reg_config.name);
    let _transaction_lock = state::RegistryStateLock::acquire(&state_path)
        .await
        .with_context(|| format!("locking state for registry '{}'", reg_config.name))?;
    let mut current_state = state::load_state(&state_path)?
        .or_else(|| existing_state.cloned())
        .unwrap_or_default();

    let tracking_mode = match reg_config.tracking_mode() {
        Ok(mode) => mode,
        Err(error) => {
            let json = if ctx.json_mode {
                Some(json!({
                    "registry": &reg_config.name,
                    "status": "error",
                    "error": format!("invalid tracking config: {error}"),
                }))
            } else {
                printer.error(&format!(
                    "Registry '{}': invalid tracking config: {}",
                    reg_config.name, error
                ));
                None
            };
            return Ok(RegistrySyncOutcome::Failed { error, json });
        }
    };
    let tracking = tracking_mode.to_string();

    if let TrackingMode::Commit(hash) = &tracking_mode
        && current_state.last_commit.as_deref() == Some(hash.as_str())
    {
        let json = if ctx.json_mode {
            Some(json!({
                "registry": &reg_config.name,
                "status": "current",
                "tracking": tracking,
                "commit": hash,
            }))
        } else {
            printer.info(&format!(
                "Registry '{}': already at commit {}",
                reg_config.name,
                &hash[..hash.len().min(12)],
            ));
            None
        };
        return Ok(RegistrySyncOutcome::Done(json));
    }

    let result = match reg_config.transport() {
        Transport::Http | Transport::Git => {
            git::sync_git(
                reg_config,
                &tracking_mode,
                &ctx.cache_dir,
                &ctx.registries_dir,
                &ctx.trusted_key_dirs,
                &mut current_state,
                printer,
            )
            .await
        }
    };

    match result {
        Ok(sync_result) => {
            // Persist the updated sync state as a minimal delta in the
            // writable config layer (`/var/lib/apm/config` for `--system`),
            // never in the read-only `/etc/apm` seed. For a seeded registry
            // this is a `[registry.state]`-only overlay; the registry's
            // url/signing keep inheriting from the seed.
            state::save_state(&state_path, &current_state)
                .with_context(|| format!("saving state for registry '{}'", reg_config.name))?;

            let json = if ctx.json_mode {
                Some(json!({
                    "registry": &reg_config.name,
                    "status": "updated",
                    "tracking": tracking,
                    "commit": &sync_result.new_commit,
                    "packages": sync_result.packages_count,
                    "added": sync_result.packages_added,
                    "updated": sync_result.packages_updated,
                    "removed": sync_result.packages_removed,
                }))
            } else {
                printer.success(&format_sync_summary(&reg_config.name, &sync_result));
                None
            };
            Ok(RegistrySyncOutcome::Done(json))
        }
        Err(error) => {
            let message = error
                .downcast_ref::<RegistryVerificationError>()
                .map(verification_message)
                .unwrap_or_else(|| error.to_string());
            let json = if ctx.json_mode {
                Some(json!({
                    "registry": &reg_config.name,
                    "status": "error",
                    "tracking": tracking,
                    "error": message,
                }))
            } else {
                printer.error(&format!(
                    "Failed to sync registry '{}': {}",
                    reg_config.name, message
                ));
                None
            };
            Ok(RegistrySyncOutcome::Failed { error, json })
        }
    }
}

fn finalize_update(
    config: &ApmConfig,
    registry_filter: Option<&str>,
    printer: &Printer,
    any_synced: bool,
    nudge_system: bool,
    failed_registries: &[String],
    json_registries: Vec<serde_json::Value>,
) -> Result<()> {
    let json_mode = printer.mode() == OutputMode::Json;

    if !any_synced {
        if let Some(name) = registry_filter {
            return Err(RegistrySyncError {
                message: format!("registry '{name}' is not enabled"),
            }
            .into());
        }
        printer.warning(&format!(
            "No enabled registries found. Add one with `{} add`.",
            aos_cli_ui::invocation::package_registry_command()
        ));
    }

    // Opportunistically prune orphaned writable-layer overlays: a seeded
    // registry whose seed was blanked leaves a url-less state delta behind that
    // could otherwise resurrect stale anti-rollback state on re-add. Cleanup
    // failures must not fail the sync, so they are only warned about.
    match aos_registry_client::cleanup::prune_orphaned_overlays(config.scope) {
        Ok(pruned) if !pruned.is_empty() && !json_mode => {
            printer.info(&format!(
                "Pruned {} orphaned registry overlay(s): {}",
                pruned.len(),
                pruned.join(", ")
            ));
        }
        Ok(_) => {}
        Err(error) => printer.warning(&format!("could not prune orphaned overlays: {error}")),
    }

    // Containers intentionally inherit their system-provisioned registry into
    // user scope; recommending --system would suggest an unavailable operation.
    if nudge_system && !json_mode {
        printer.warning(
            "Synced a system registry into the root user's tree; \
             pass --system to update /var/lib/apm with state in /etc/apm.",
        );
    }

    if !failed_registries.is_empty() {
        return Err(RegistrySyncError {
            message: format!(
                "failed to update {} registry(s): {}",
                failed_registries.len(),
                failed_registries.join(", ")
            ),
        }
        .into());
    }

    if json_mode {
        let updated = json_registries
            .iter()
            .filter(|entry| {
                entry.get("status").and_then(|status| status.as_str()) == Some("updated")
            })
            .count();
        printer.json(&json!({
            "action": "update",
            "registry": registry_filter,
            "updated": updated,
            "registries": json_registries,
        }));
    }

    Ok(())
}

/// Formats a registry verification refusal with command-line recovery guidance.
///
/// The client reports typed security reasons without prescribing an application.
/// This presentation adapter supplies the existing package and registry command
/// hints while retaining the fail-closed reason for the refusal.
pub fn verification_message(error: &RegistryVerificationError) -> String {
    match error {
        RegistryVerificationError::MissingTrustedKey { registry } => format!(
            "{error}.\n\
             Pin a maintainer key with `apr trust pin {registry} <{registry}:Ed25519:base64key>`, or set\n\
             [registry.signing] public_key in the registry config.\n\
             (Setting [registry.signing] required = false disables verification.)"
        ),
        RegistryVerificationError::MissingTrustRoster { .. }
        | RegistryVerificationError::EmptyTrustRoster { .. } => format!(
            "{error}.\n\
             Publish a roster with `apr keys add`, or set [registry.signing] required = false."
        ),
        RegistryVerificationError::MissingChannelTrustedKey { .. } => {
            format!("{error}: pin one with `apr trust pin` or set [registry.signing] public_key")
        }
        RegistryVerificationError::NonFastForward {
            previous_commit,
            selected_commit,
        } => format!(
            "registry downgrade detected: commit {selected_commit} is not a \
             descendant of previously verified commit {previous_commit}.\n\n\
             This could indicate a downgrade attack or a force-pushed \
             registry. If you trust this change, delete the registry state \
             and run `{} update` again.",
            aos_cli_ui::invocation::package_manager_command()
        ),
    }
}

/// Returns `true` when the process is running with an effective uid of 0.
///
/// Used only to decide whether to print the `--system` discoverability hint;
/// it never gates behavior, so a stale value is harmless.
fn running_as_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// Refreshes registries with the hint appropriate to this package runtime.
///
/// # Errors
///
/// Returns an error when registry selection, verification, transport, or
/// persistence fails.
pub async fn run(
    config: &ApmConfig,
    registry_filter: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    run_with_options(
        config,
        registry_filter,
        printer,
        !crate::runtime_boundary::is_container(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::{SyncResult, format_sync_summary};

    #[test]
    fn sync_summary_reports_every_package_delta() {
        let result = SyncResult {
            new_commit: String::from(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            packages_count: 1,
            packages_added: 0,
            packages_updated: 1,
            packages_removed: 2,
        };

        assert_eq!(
            format_sync_summary("stable", &result),
            "Registry 'stable': done (1 packages; 0 added, 1 updated, 2 removed; commit 0123456789ab)"
        );
    }
}
