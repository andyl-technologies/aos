//! Realisation graph maintenance and store signing-key selection.

use crate::StoreCommand;
use crate::registry::store;
use crate::registry::store::StoreMap;
use crate::registry_ops::config::{registry_content_addressed, resolve_registry_name};
use crate::registry_ops::git::{commit_registry_paths, refresh_registry_object_store};
use crate::registry_ops::publish::{RegistryPublishLock, ensure_writable_registry_clone};
use crate::registry_ops::signing::{
    ResolvedSigningKey, registry_config_by_name, resolve_producer_signing_key,
};
use crate::registry_ops::store_paths::{
    StoreQueries, StoreWriteReport, collect_package_store_paths, extract_hash,
    introspect_closure_nars, write_store_files,
};
use crate::registry_ops::trust::load_committed_roster;
use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config::ApmConfig;
use std::collections::HashSet;
use std::path::Path;

struct StoreMutationArgs<'a> {
    no_commit: bool,
    message: Option<&'a str>,
    key: Option<&'a str>,
    key_id: Option<&'a str>,
    registry: Option<&'a str>,
}

/// `apr store` - maintains the registry's `store/` realisation graph.
///
/// The graph is append-mostly: `bless` adds a realisation computed from the
/// local Nix store, `revoke` removes one (a security event with the same
/// review weight as a key retirement), `verify` checks graph health and
/// coverage, and `backfill` records every published closure in one pass so an
/// existing registry becomes fully covered.
///
/// # Errors
///
/// Fails when the registry cannot be resolved, the referenced store paths
/// are not valid in the local Nix store, a record cannot be read or written,
/// a blessing conflicts without `--bless`, verification finds errors, or the
/// commit fails.
pub async fn run_store(
    config: &ApmConfig,
    command: &StoreCommand,
    printer: &Printer,
) -> Result<()> {
    match command {
        StoreCommand::Bless {
            store_path,
            no_commit,
            message,
            key,
            key_id,
            registry,
        } => store_bless(
            config,
            store_path,
            &StoreMutationArgs {
                no_commit: *no_commit,
                message: message.as_deref(),
                key: key.as_deref(),
                key_id: key_id.as_deref(),
                registry: registry.as_deref(),
            },
            printer,
        ),
        StoreCommand::Revoke {
            store_path,
            realisation,
            no_commit,
            message,
            key,
            key_id,
            registry,
        } => store_revoke(
            config,
            store_path,
            realisation.as_deref(),
            &StoreMutationArgs {
                no_commit: *no_commit,
                message: message.as_deref(),
                key: key.as_deref(),
                key_id: key_id.as_deref(),
                registry: registry.as_deref(),
            },
            printer,
        ),
        StoreCommand::Verify { deep, registry } => {
            let registry_name = resolve_registry_name(config, registry.as_deref())?;
            let dir = config.scope.registries_path().join(&registry_name);
            store_verify(&dir, &registry_name, *deep, printer)
        }
        StoreCommand::Backfill {
            bless,
            no_commit,
            message,
            key,
            key_id,
            registry,
        } => store_backfill(
            config,
            *bless,
            &StoreMutationArgs {
                no_commit: *no_commit,
                message: message.as_deref(),
                key: key.as_deref(),
                key_id: key_id.as_deref(),
                registry: registry.as_deref(),
            },
            printer,
        ),
    }
}

fn store_bless(
    config: &ApmConfig,
    store_path: &str,
    args: &StoreMutationArgs<'_>,
    printer: &Printer,
) -> Result<()> {
    let registry_name = resolve_registry_name(config, args.registry)?;
    let dir = config.scope.registries_path().join(&registry_name);
    ensure_writable_registry_clone(&registry_name, &dir)?;
    let signing_key =
        resolve_optional_signing_key(config, &dir, &registry_name, args.key, args.key_id)?;
    let content_addressed = registry_content_addressed(&dir);

    if aos_registry_client::dry_run::active() {
        printer.info(&format!(
            "Would bless the closure of {store_path} into registry '{registry_name}'"
        ));
        printer.info("  Every closure member would get a store/ record, committed as one change.");
        printer.info("Dry run: the store graph is unchanged.");
        return Ok(());
    }

    let _publish_lock = RegistryPublishLock::acquire(&dir)?;

    // Bless the whole closure of the path (records every member).
    let store = StoreQueries::new();
    let report = write_store_files(&store, &dir, store_path, content_addressed, true, printer)
        .with_context(|| format!("writing store/ records for {store_path}"))?;

    printer.kv("Store graph", &report.summary());
    let changed = report.created + report.blessed > 0;
    let committed = if changed && !args.no_commit {
        let default_msg = format!("store: bless {store_path}");
        commit_store_graph_change(
            &dir,
            args.message.unwrap_or(&default_msg),
            signing_key.as_ref(),
            "store bless",
            printer,
        )?;
        true
    } else {
        if !changed {
            printer.info("Graph already covers this content; nothing to commit.");
        }
        false
    };

    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "store_bless",
            "registry": registry_name,
            "store_path": store_path,
            "created": report.created,
            "blessed": report.blessed,
            "unchanged": report.unchanged,
            "content_addressed": report.content_addressed,
            "committed": committed,
        }));
    }
    Ok(())
}

fn store_revoke(
    config: &ApmConfig,
    store_path: &str,
    realisation: Option<&str>,
    args: &StoreMutationArgs<'_>,
    printer: &Printer,
) -> Result<()> {
    let registry_name = resolve_registry_name(config, args.registry)?;
    let dir = config.scope.registries_path().join(&registry_name);
    ensure_writable_registry_clone(&registry_name, &dir)?;
    let signing_key =
        resolve_optional_signing_key(config, &dir, &registry_name, args.key, args.key_id)?;
    let ia_hash = extract_hash(store_path);

    if aos_registry_client::dry_run::active() {
        printer.info(&format!(
            "Would revoke {} for {ia_hash} in registry '{registry_name}'",
            realisation.unwrap_or("all realisations"),
        ));
        printer.info("Dry run: the store graph is unchanged.");
        return Ok(());
    }

    let _publish_lock = RegistryPublishLock::acquire(&dir)?;

    if !store::remove_realisations(&dir, ia_hash, realisation)? {
        bail!("no matching store/ realisation for {ia_hash}; nothing to revoke");
    }

    printer.success(&format!(
        "Revoked {} for {ia_hash}.",
        realisation.unwrap_or("all realisations"),
    ));
    let committed = if !args.no_commit {
        let default_msg = format!("store: revoke {ia_hash}");
        commit_store_graph_change(
            &dir,
            args.message.unwrap_or(&default_msg),
            signing_key.as_ref(),
            "store revoke",
            printer,
        )?;
        true
    } else {
        false
    };

    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "store_revoke",
            "registry": registry_name,
            "ia_hash": ia_hash,
            "realisation": realisation,
            "committed": committed,
        }));
    }
    Ok(())
}

fn store_backfill(
    config: &ApmConfig,
    bless: bool,
    args: &StoreMutationArgs<'_>,
    printer: &Printer,
) -> Result<()> {
    let registry_name = resolve_registry_name(config, args.registry)?;
    let dir = config.scope.registries_path().join(&registry_name);
    ensure_writable_registry_clone(&registry_name, &dir)?;
    let signing_key =
        resolve_optional_signing_key(config, &dir, &registry_name, args.key, args.key_id)?;
    let content_addressed = registry_content_addressed(&dir);

    let roots = collect_package_store_paths(&dir)?;
    if roots.is_empty() {
        bail!("registry has no published store paths to backfill");
    }

    if aos_registry_client::dry_run::active() {
        printer.info(&format!(
            "Would backfill the realisation graph of registry '{registry_name}'"
        ));
        printer.kv("Closures", &roots.len().to_string());
        if bless {
            printer.info("  --bless: every recorded member would also be blessed.");
        }
        printer.info("Dry run: the store graph is unchanged.");
        return Ok(());
    }

    let _publish_lock = RegistryPublishLock::acquire(&dir)?;

    // Closures of published roots overlap; share their metadata.
    let store = StoreQueries::new();
    let mut report = StoreWriteReport::default();
    for root in &roots {
        printer.info(&format!("Recording closure of {root}"));
        report.merge(
            write_store_files(&store, &dir, root, content_addressed, bless, printer)
                .with_context(|| format!("writing store/ records for {root}"))?,
        );
    }
    printer.kv("Roots", &roots.len().to_string());
    printer.kv("Store graph", &report.summary());

    let changed = report.created + report.blessed > 0;
    let committed = if changed && !args.no_commit {
        let default_msg = format!(
            "store: backfill realisation graph ({} closures)",
            roots.len(),
        );
        commit_store_graph_change(
            &dir,
            args.message.unwrap_or(&default_msg),
            signing_key.as_ref(),
            "store backfill",
            printer,
        )?;
        true
    } else {
        if !changed {
            printer.info("Graph already covers every published closure.");
        }
        false
    };

    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "store_backfill",
            "registry": registry_name,
            "roots": roots.len(),
            "created": report.created,
            "blessed": report.blessed,
            "unchanged": report.unchanged,
            "content_addressed": report.content_addressed,
            "committed": committed,
        }));
    }
    Ok(())
}

fn commit_store_graph_change(
    dir: &Path,
    msg: &str,
    signing_key: Option<&ResolvedSigningKey>,
    operation: &str,
    printer: &Printer,
) -> Result<()> {
    commit_registry_paths(
        dir,
        msg,
        &[dir.join(store::STORE_DIR)],
        signing_key.map(ResolvedSigningKey::path),
    )?;
    refresh_registry_object_store(dir)
        .with_context(|| format!("refreshing dumb-HTTP object store after {operation}"))?;
    printer.success(&format!("Committed: {msg}"));
    Ok(())
}

/// Resolve a producer signing key only when `--key`/`--key-id` was given
/// (the `apr publish` convention).
fn resolve_optional_signing_key(
    config: &ApmConfig,
    dir: &Path,
    registry_name: &str,
    key: Option<&str>,
    key_id: Option<&str>,
) -> Result<Option<ResolvedSigningKey>> {
    if key.is_some() || key_id.is_some() {
        Ok(Some(resolve_producer_signing_key(
            config,
            dir,
            registry_name,
            key,
            key_id,
        )?))
    } else {
        Ok(None)
    }
}

/// Resolves the signing key for a committed cache-pointer update.
///
/// A registry without a trust roster may retain the unsigned local-development
/// behavior. Once active roster keys exist, however, publishing an unsigned
/// head would make the registry unusable to verifying consumers. Explicit
/// options win; otherwise a sole locally configured active key is selected.
pub(in crate::registry_ops) fn resolve_cache_pointer_signing_key(
    config: &ApmConfig,
    dir: &Path,
    registry_name: &str,
    key: Option<&str>,
    key_id: Option<&str>,
) -> Result<Option<ResolvedSigningKey>> {
    if key.is_some() || key_id.is_some() {
        return resolve_producer_signing_key(config, dir, registry_name, key, key_id).map(Some);
    }

    let roster = load_committed_roster(dir)?;
    if roster.active.is_empty() {
        return Ok(None);
    }
    let registry_config = registry_config_by_name(config, registry_name).ok_or_else(|| {
        anyhow::anyhow!(
            "registry '{registry_name}' has an active trust roster but no producer configuration"
        )
    })?;
    let candidates = roster
        .active
        .iter()
        .filter(|entry| registry_config.signing_keys.contains_key(&entry.id))
        .map(|entry| entry.id.as_str())
        .collect::<Vec<_>>();
    match candidates.as_slice() {
        [key_id] => {
            resolve_producer_signing_key(config, dir, registry_name, None, Some(key_id)).map(Some)
        }
        [] => bail!(
            "registry '{registry_name}' has active trust keys but none has local private key material; pass --registry-key or configure one under [registry.signing_keys]"
        ),
        _ => bail!(
            "registry '{registry_name}' has multiple locally configured active keys; select one with --registry-key-id"
        ),
    }
}

/// `apr store verify` - checks graph health: record parseability, coverage of
/// every published closure member (reachable via dependency edges), and (with
/// `deep`) agreement with the local Nix store's actual NAR hashes.
fn store_verify(dir: &Path, registry_name: &str, deep: bool, printer: &Printer) -> Result<()> {
    let graph = StoreMap::load(dir).context("loading store/ graph")?;
    if !graph.is_present() {
        bail!(
            "registry '{registry_name}' publishes no store/ realisation graph; \
             run `apr store backfill` to create one"
        );
    }

    let mut errors = 0u32;
    let mut members_checked = 0u32;

    // Coverage: every member reachable from every published package root has a
    // record with a blessed NAR.
    for root in collect_package_store_paths(dir)? {
        let mut seen = HashSet::new();
        let mut stack = vec![extract_hash(&root).to_string()];
        while let Some(hash) = stack.pop() {
            if !seen.insert(hash.clone()) {
                continue;
            }
            members_checked += 1;
            match graph.get(&hash) {
                None => {
                    printer.warning(&format!("closure member {hash} has no store/ record"));
                    errors += 1;
                }
                Some(record) if record.blessed_nars().is_empty() => {
                    printer.warning(&format!("store/ record {hash} has no blessed NAR"));
                    errors += 1;
                }
                Some(_) => stack.extend(graph.direct_deps(&hash)),
            }
        }
    }

    // Deep: recompute every locally-available closure member's NAR hash and
    // require it to match a blessed NAR in the record.
    let mut deep_checked = 0u32;
    if deep {
        for root in collect_package_store_paths(dir)? {
            let members = match introspect_closure_nars(&root) {
                Ok(members) => members,
                Err(err) => {
                    printer.warning(&format!(
                        "skipping deep check for {root} (not introspectable locally): {err:#}"
                    ));
                    continue;
                }
            };
            for member in members {
                deep_checked += 1;
                let ia_hash = extract_hash(&member.path);
                let blessed = graph.blessed_nars(ia_hash);
                if blessed.is_empty() {
                    printer.warning(&format!("{}: no store/ record for {ia_hash}", member.path));
                    errors += 1;
                    continue;
                }
                if !blessed
                    .iter()
                    .any(|nar| nar.matches(&member.nar_hash, member.nar_size))
                {
                    printer.error(&format!(
                        "{}: local store content is NOT blessed (local {} / {} bytes)",
                        member.path, member.nar_hash, member.nar_size,
                    ));
                    errors += 1;
                }
            }
        }
    }

    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "store_verify",
            "registry": registry_name,
            "records": graph.len(),
            "members_checked": members_checked,
            "deep_checked": deep_checked,
            "errors": errors,
        }));
    }

    if errors > 0 {
        bail!("store/ graph verification failed with {errors} error(s)");
    }
    printer.success(&format!(
        "Graph OK: {} record(s), {members_checked} closure member(s) covered{}.",
        graph.len(),
        if deep {
            format!(", {deep_checked} deep-checked")
        } else {
            String::new()
        },
    ));
    Ok(())
}

#[cfg(test)]
mod tests;
