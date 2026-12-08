//! Trust pins, committed signing-key rosters, and retirement re-signing.

mod keys_cli;
mod retire;
mod roster;

#[cfg(test)]
mod tests;

use anyhow::{Context, Result};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config::ApmConfig;
use aos_registry_client::security::{key_fingerprint, parse_signing_key};

use crate::registry_ops::config::resolve_registry_name;
use crate::{KeysCommand, TrustCommand};

pub(in crate::registry_ops) use roster::{
    derive_trust_key, load_committed_roster, resolve_roster_commit_key, validate_roster_key_id,
};

#[cfg(test)]
use retire::{
    RetirementOptions, execute_retirement_resign, plan_retirement_resign, retire_committed_key,
    verify_partition_signature,
};
#[cfg(test)]
use roster::retire_roster_key;

/// `apr trust` subcommands for the consumer-side pinned trust store.
///
/// `pin` stores a `registry:Ed25519:<base64>` public key for a registry
/// (`--replace` drops existing pins first), `list` shows the pinned keys
/// per registry, and `remove` deletes a registry's pins.
///
/// # Errors
///
/// Fails when the registry name is not safe for trusted-key path use, the key
/// line does not parse or names a different registry, or the trust store
/// cannot be read or written.
pub fn run_trust(config: &ApmConfig, command: &TrustCommand, printer: &Printer) -> Result<()> {
    match command {
        TrustCommand::Pin {
            registry,
            key,
            replace,
        } => {
            let outcome =
                aos_registry_client::consumer_ops::trust_pin(config, registry, key, *replace)?;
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
            let entries =
                aos_registry_client::consumer_ops::trust_list(config, registry.as_deref())?;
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
            let outcome = aos_registry_client::consumer_ops::trust_remove(config, registry)?;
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

/// `apr keys` subcommands for the committed `keys.toml` signing roster.
///
/// `list` prints active and revoked keys with fingerprints; `generate`
/// creates a new maintainer keypair; `register` adopts an externally-held
/// key without persisting key material; `add` appends a public key to the
/// active roster; `retire` moves a key to the revoked list and refreshes
/// affected channel partition signatures. Retirement fails before mutation
/// when a release would lose trust: released SemVer tag objects are immutable.
/// `--no-resign` explicitly revokes the key while preserving those objects and
/// reports the releases and partitions that no longer verify.
///
/// Roster-changing commits must be signed by an active maintainer key
/// whenever the roster was already non-empty, because clients verify
/// head-commit signatures against the keys they currently trust.
///
/// # Errors
///
/// Fails when a key id is invalid, duplicated, or revoked; when a
/// retirement would leave no active survivor key; when the commit signing
/// key cannot be resolved; when default retirement would invalidate an immutable
/// release; or when the roster write, commit, partition re-signing,
/// or object-store refresh fails.
pub fn run_keys(config: &ApmConfig, command: &KeysCommand, printer: &Printer) -> Result<()> {
    match command {
        KeysCommand::List { registry } => {
            let registry_name = resolve_registry_name(config, registry.as_deref())?;
            let dir = config.scope.registries_path().join(&registry_name);
            let roster = load_committed_roster(&dir)?;
            if printer.mode() == OutputMode::Json {
                let active = roster
                    .active
                    .iter()
                    .map(|entry| {
                        let (_registry, algorithm, public_key) = parse_signing_key(&entry.key)
                            .with_context(|| format!("invalid active key '{}'", entry.id))?;
                        Ok(serde_json::json!({
                            "id": &entry.id,
                            "algorithm": algorithm,
                            "fingerprint": key_fingerprint(&public_key),
                            "key": &entry.key,
                        }))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let revoked = roster
                    .revoked
                    .iter()
                    .map(|entry| {
                        serde_json::json!({
                            "id": &entry.id,
                            "reason": &entry.reason,
                        })
                    })
                    .collect::<Vec<_>>();
                printer.json(&serde_json::json!({
                    "registry": registry_name,
                    "active": active,
                    "revoked": revoked,
                }));
                return Ok(());
            }
            if roster.active.is_empty() && roster.revoked.is_empty() {
                printer.info(&format!(
                    "Registry '{registry_name}' has no keys in keys.toml."
                ));
                return Ok(());
            }

            printer.header(&format!("keys.toml for registry '{registry_name}'"));
            if roster.active.is_empty() {
                printer.plain("active: none");
            } else {
                printer.plain("active:");
                for entry in &roster.active {
                    let (_registry, algorithm, public_key) = parse_signing_key(&entry.key)
                        .with_context(|| format!("invalid active key '{}'", entry.id))?;
                    printer.plain(&format!(
                        "  {}: {} {}",
                        entry.id,
                        algorithm,
                        key_fingerprint(&public_key),
                    ));
                }
            }

            if roster.revoked.is_empty() {
                printer.plain("revoked: none");
            } else {
                printer.plain("revoked:");
                for entry in &roster.revoked {
                    if let Some(reason) = &entry.reason {
                        printer.plain(&format!("  {}: {}", entry.id, reason));
                    } else {
                        printer.plain(&format!("  {}", entry.id));
                    }
                }
            }
            Ok(())
        }
        KeysCommand::Generate {
            id,
            add,
            no_commit,
            signing_key,
            signing_key_id,
            registry,
        } => keys_cli::generate_roster_key(
            config,
            id,
            *add,
            *no_commit,
            signing_key.as_deref(),
            signing_key_id.as_deref(),
            registry.as_deref(),
            printer,
        ),
        KeysCommand::Register {
            id,
            key,
            key_command,
            registry,
        } => keys_cli::register_roster_key(
            config,
            id,
            key.as_deref(),
            key_command.as_deref(),
            registry.as_deref(),
            printer,
        ),
        KeysCommand::Add {
            id,
            key,
            no_commit,
            signing_key,
            signing_key_id,
            registry,
        } => {
            let registry_name = resolve_registry_name(config, registry.as_deref())?;
            let dir = config.scope.registries_path().join(&registry_name);
            let mut roster = load_committed_roster(&dir)?;
            let commit_key = if *no_commit {
                None
            } else {
                resolve_roster_commit_key(
                    config,
                    &dir,
                    &registry_name,
                    &roster,
                    signing_key.as_deref(),
                    signing_key_id.as_deref(),
                )?
            };
            roster::add_roster_key(&mut roster, &registry_name, id, key)?;

            if aos_registry_client::dry_run::active() {
                printer.info(&format!(
                    "Would add signing key '{id}' to the roster of registry '{registry_name}'"
                ));
                printer.kv("Key", key);
                printer.kv("Active keys after", &roster.active.len().to_string());
                printer.info(if *no_commit {
                    "  --no-commit: keys.toml would be written without committing."
                } else {
                    "  A signed commit would record the roster change."
                });
                printer.info("Dry run: the roster is unchanged.");
                return Ok(());
            }

            roster::persist_committed_roster(
                &dir,
                &roster,
                *no_commit,
                &format!("registry: add signing key {id}"),
                commit_key.as_ref().map(|k| k.path()),
            )?;
            if printer.mode() == OutputMode::Json {
                printer.json(&serde_json::json!({
                    "action": "keys_add",
                    "status": "added",
                    "registry": registry_name,
                    "id": id,
                    "key": key,
                    "committed": !*no_commit,
                }));
                return Ok(());
            }
            printer.success(&format!(
                "Added active signing key '{id}' to registry '{registry_name}'."
            ));
            Ok(())
        }
        KeysCommand::Retire {
            id,
            reason,
            vouched_by,
            no_commit,
            signing_key,
            signing_key_id,
            no_resign,
            registry,
        } => {
            let registry_name = resolve_registry_name(config, registry.as_deref())?;
            let dir = config.scope.registries_path().join(&registry_name);
            retire::retire_committed_key(
                config,
                &dir,
                &registry_name,
                retire::RetirementOptions {
                    id,
                    reason: reason.as_deref(),
                    vouched_by,
                    no_commit: *no_commit,
                    signing_key: signing_key.as_deref(),
                    signing_key_id: signing_key_id.as_deref(),
                    no_resign: *no_resign,
                },
                printer,
            )
        }
    }
}
