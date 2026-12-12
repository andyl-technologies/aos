//! Shared CLI presentation and command definitions for consumer registry and trust operations.
//!
//! Both `apm registry` (consumer) and `apr` (registry authoring) expose the same
//! layered registry configuration and pinned trust-store workflows. Gating this
//! module behind the optional `cli` feature keeps non-CLI consumers of
//! `aos-registry-client` free of `clap` and terminal-UI dependencies while
//! keeping flags, human-readable output, and JSON payloads consistent across
//! both command surfaces.

use anyhow::Result;
use aos_cli_ui::output::{OutputMode, Printer};
use clap::Subcommand;

use crate::config::ApmConfig;
use crate::consumer_ops::{self, RegistryAddPersisted, RegistryAddRequest, RegistryRemoveOutcome};

/// Selects the invoking CLI surface for registry presentation hints.
///
/// Passing this explicitly avoids runtime `argv[0]` sniffing so tests and
/// library callers remain deterministic regardless of process name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistryCliMode {
    /// Package-consumer surface (`apm registry ...`).
    Consumer,
    /// Registry-authoring surface (`apr ...`).
    Authoring,
}

impl RegistryCliMode {
    const fn add_command_hint(self) -> &'static str {
        match self {
            Self::Consumer => "apm registry add <url>",
            Self::Authoring => "apr add <url>",
        }
    }
}

/// Consumer registry trust-store operations (`apm registry trust` / `apr trust`).
#[derive(Subcommand)]
pub enum TrustCommand {
    /// Pin a trusted registry signing key in trusted-keys.d
    Pin {
        /// Registry name
        registry: String,
        /// Public key to pin, in <registry>:Ed25519:<base64> form
        #[arg(value_name = "PUBLIC_KEY")]
        key: String,
        /// Replace existing pinned keys for this registry before pinning
        #[arg(long)]
        replace: bool,
    },
    /// List pinned trusted keys
    List {
        /// Registry name to inspect
        registry: Option<String>,
    },
    /// Remove pinned trusted keys for a registry
    #[command(alias = "unpin")]
    Remove {
        /// Registry name
        registry: String,
    },
}

/// Lists configured registries in human-readable or JSON format.
///
/// # Errors
///
/// Currently infallible; returns `Result<()>` to match sibling command entry points.
pub fn registry_list(config: &ApmConfig, mode: RegistryCliMode, printer: &Printer) -> Result<()> {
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
            "No registries configured. Add one with `{}`.",
            mode.add_command_hint()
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
        printer.kv("Packages", &summary.packages.to_string());
        if summary.last_update.is_some() || summary.last_commit.is_some() {
            if let Some(ref ts) = summary.last_update {
                printer.kv("Last update", ts);
            }
            if let Some(ref commit) = summary.last_commit {
                printer.kv("Last commit", short_commit(commit));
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

/// Registers a layered consumer registry, performs its initial sync when
/// requested, and renders the outcome.
///
/// # Errors
///
/// Returns an error for invalid request parameters, duplicate names, invalid
/// trust pins, or configuration persistence failures. Initial metadata sync
/// failures are reported non-fatally while retaining the new configuration.
pub async fn registry_add(
    config: &ApmConfig,
    request: &RegistryAddRequest<'_>,
    mode: RegistryCliMode,
    printer: &Printer,
) -> Result<()> {
    registry_add_with_hook(config, request, mode, printer, |_| Ok(())).await
}

/// Registers a layered registry, invokes `post_persist` before initial sync
/// when `request.clone` is true (used by `apr` to materialize a writable
/// authoring clone), performs initial sync, and renders the outcome.
///
/// # Errors
///
/// Returns an error for invalid request parameters, duplicate names, invalid
/// trust pins, configuration persistence failures, or `post_persist` failures.
/// Initial metadata sync failures are reported non-fatally while retaining the
/// new configuration.
pub async fn registry_add_with_hook<F>(
    config: &ApmConfig,
    request: &RegistryAddRequest<'_>,
    _mode: RegistryCliMode,
    printer: &Printer,
    post_persist: F,
) -> Result<()>
where
    F: FnOnce(&RegistryAddPersisted) -> Result<()>,
{
    let persisted = consumer_ops::registry_add_persist(config, request)?;
    let name = &persisted.name;
    let pkg_cmd = aos_cli_ui::invocation::package_manager_command();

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

    if !request.clone {
        if printer.mode() == OutputMode::Json {
            printer.json(&registry_add_json(
                request, &persisted, false, None, 0, None,
            ));
            return Ok(());
        }
        printer.success(&format!(
            "Registry '{name}' added. Run `{pkg_cmd} update --registry {name}` to sync package metadata."
        ));
        return Ok(());
    }

    printer.success(&format!("Registry '{name}' added."));
    post_persist(&persisted)?;

    let reloaded = ApmConfig::load(config.scope)?;
    let sync_printer = if printer.mode() == OutputMode::Json {
        Printer::new(0, true, false)
    } else {
        printer.clone()
    };
    let packages_dir = config.cache_path().join(name).join("packages");
    match consumer_ops::initial_sync(&reloaded, name, &sync_printer).await {
        Ok(details) => {
            if printer.mode() == OutputMode::Json {
                let after = ApmConfig::load(config.scope)?;
                let last_commit = after
                    .registries
                    .iter()
                    .find(|(cfg, _)| cfg.name == *name)
                    .and_then(|(_, state)| state.as_ref())
                    .and_then(|state| state.last_commit.as_deref());
                printer.json(&registry_add_json(
                    request,
                    &persisted,
                    true,
                    None,
                    consumer_ops::count_packages_in_dir(&packages_dir),
                    last_commit,
                ));
                return Ok(());
            }

            printer.success(&format!(
                "Registry '{}': done ({} packages; {} added, {} updated, {} removed; commit {})",
                name,
                details.packages_count,
                details.packages_added,
                details.packages_updated,
                details.packages_removed,
                short_commit(&details.new_commit)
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
        }
        Err(error) => {
            if printer.mode() == OutputMode::Json {
                let sync_error = error.to_string();
                printer.json(&registry_add_json(
                    request,
                    &persisted,
                    false,
                    Some(sync_error.as_str()),
                    consumer_ops::count_packages_in_dir(&packages_dir),
                    None,
                ));
                return Ok(());
            }
            printer.warning(&format!(
                "Registry '{name}' was added, but the initial sync failed: {error}\n\
                 Retry with `{pkg_cmd} update --registry {name}`."
            ));
        }
    }

    Ok(())
}

fn registry_add_json(
    request: &RegistryAddRequest<'_>,
    persisted: &RegistryAddPersisted,
    synced: bool,
    sync_error: Option<&str>,
    packages: usize,
    last_commit: Option<&str>,
) -> serde_json::Value {
    let mut payload = serde_json::json!({
        "action": "registry_add",
        "status": "added",
        "registry": &persisted.name,
        "name": &persisted.name,
        "url": request.url,
        "priority": request.priority,
        "enabled": true,
        "tracking": &persisted.tracking,
        "clone": request.clone,
        "synced": synced,
        "config": persisted.config_path.to_string_lossy(),
        "signing_required": !request.no_verify,
        "verification_disabled": request.no_verify,
        "trusted_key_pinned": persisted.trusted_keys_pinned > 0,
        "trusted_keys_pinned": persisted.trusted_keys_pinned,
    });
    if request.clone
        && let Some(map) = payload.as_object_mut()
    {
        map.insert("sync_error".to_string(), serde_json::json!(sync_error));
        map.insert("packages".to_string(), serde_json::json!(packages));
        if synced {
            map.insert("last_commit".to_string(), serde_json::json!(last_commit));
        }
    }
    payload
}

/// Removes a configured consumer registry and renders the outcome.
///
/// # Errors
///
/// Returns an error if `name` is invalid or unknown, or if removing files fails.
pub fn registry_remove(
    config: &ApmConfig,
    name: &str,
    keep_local: bool,
    force: bool,
    printer: &Printer,
) -> Result<()> {
    let outcome = consumer_ops::registry_remove(config, name, keep_local, force)?;
    render_registry_remove(name, keep_local, force, &outcome, printer);
    Ok(())
}

/// Renders a completed [`RegistryRemoveOutcome`] in JSON or human-readable form.
pub fn render_registry_remove(
    name: &str,
    keep_local: bool,
    force: bool,
    outcome: &RegistryRemoveOutcome,
    printer: &Printer,
) {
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
        return;
    }

    printer.success(&format!("Registry '{name}' removed."));
    printer.info(&format!(
        "Any packages installed from '{name}' are now orphaned; review them with `{} orphans`.",
        aos_cli_ui::invocation::package_manager_command()
    ));
}

/// Enables or disables a configured registry and renders the outcome.
///
/// # Errors
///
/// Returns an error if `name` is invalid or not configured, or if updating the
/// configuration overlay fails.
pub fn registry_set_enabled(
    config: &ApmConfig,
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

/// Executes consumer-side pinned trust-store commands (`pin`, `list`, `remove`).
///
/// # Errors
///
/// Returns an error when the registry name is invalid for trusted-key storage,
/// the key string does not parse or targets a different registry, or the trust
/// store cannot be read or written.
pub fn run_trust(config: &ApmConfig, command: &TrustCommand, printer: &Printer) -> Result<()> {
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

fn short_commit(commit: &str) -> &str {
    aos_core::text::truncate_chars(commit, 12)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::path::PathBuf;

    use clap::Parser;

    use super::*;

    #[derive(Parser)]
    struct TrustCli {
        #[command(subcommand)]
        command: TrustCommand,
    }

    #[test]
    fn trust_command_parses_pin_list_remove_and_unpin_alias() {
        let pin =
            TrustCli::try_parse_from(["trust", "pin", "core", "core:Ed25519:AAAA", "--replace"])
                .unwrap();
        assert!(matches!(
            pin.command,
            TrustCommand::Pin {
                ref registry,
                ref key,
                replace: true
            } if registry == "core" && key == "core:Ed25519:AAAA"
        ));

        let list = TrustCli::try_parse_from(["trust", "list", "core"]).unwrap();
        assert!(matches!(
            list.command,
            TrustCommand::List {
                registry: Some(ref registry)
            } if registry == "core"
        ));

        let unpin = TrustCli::try_parse_from(["trust", "unpin", "core"]).unwrap();
        assert!(matches!(
            unpin.command,
            TrustCommand::Remove { ref registry } if registry == "core"
        ));
    }

    #[test]
    fn registry_add_json_omits_sync_fields_when_no_clone_and_omits_last_commit_on_failure() {
        let persisted = RegistryAddPersisted {
            name: "core".to_string(),
            tracking: "default".to_string(),
            config_path: PathBuf::from("/etc/apm/registries.d/core.toml"),
            trusted_keys_pinned: 1,
        };
        let no_clone = RegistryAddRequest {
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
        let payload = registry_add_json(&no_clone, &persisted, false, None, 0, None);
        assert_eq!(payload["action"], "registry_add");
        assert_eq!(payload["clone"], false);
        assert!(payload.get("sync_error").is_none());
        assert!(payload.get("last_commit").is_none());

        let with_clone = RegistryAddRequest {
            clone: true,
            ..no_clone
        };
        let failed = registry_add_json(
            &with_clone,
            &persisted,
            false,
            Some("network down"),
            0,
            None,
        );
        assert_eq!(failed["synced"], false);
        assert_eq!(failed["sync_error"], "network down");
        assert!(failed.get("last_commit").is_none());

        let ok = registry_add_json(&with_clone, &persisted, true, None, 12, Some("abc123"));
        assert_eq!(ok["synced"], true);
        assert_eq!(ok["packages"], 12);
        assert_eq!(ok["last_commit"], "abc123");
    }

    #[test]
    fn registry_cli_mode_hints_are_explicit() {
        assert_eq!(
            RegistryCliMode::Consumer.add_command_hint(),
            "apm registry add <url>"
        );
        assert_eq!(
            RegistryCliMode::Authoring.add_command_hint(),
            "apr add <url>"
        );
    }

    #[test]
    fn short_commit_truncates_multibyte_utf8_without_panicking() {
        // 11 ASCII bytes followed by a multi-byte UTF-8 character straddling byte 12.
        let multibyte = "12345678901éabcdef";
        assert_eq!(short_commit(multibyte), "12345678901é");

        let cjk = "日本語テストコミットハッシュ長文";
        assert_eq!(short_commit(cjk), "日本語テストコミットハッ");
        assert_eq!(short_commit("abc"), "abc");
    }
}
