//! `aos gc` — garbage collection across host, view, and remote stores.
//!
//! Subcommands select one explicit mode:
//!
//! - `host` — local `nix-collect-garbage` deleting generations older than
//!   `--older-than` (default `7d`, or `all` for `-d`).
//! - `generations` — list local system generations.
//! - `view` — server-style view GC on the local AOS store: expire TTL roots,
//!   score and report eviction candidates, optionally decommission all roots
//!   (`--all`), run `nix-store --gc` (`--collect`), or create a permanent root
//!   (`--pin PATH`).
//! - `remote` — delegate GC to a remote AOS build server over ConnectRPC
//!   (requires `--token`, `AOS_BUILD_TOKEN`, or `AOS_TOKEN`).

use anyhow::{Context, Result, bail};

use crate::cli::GcCmd;
use crate::error::CliError;
use aos_build_client::AosClient;
use aos_cli_ui::output::Printer;
use aos_nix::NixRunner;
use aos_nix_cache::bandwidth;

/// Runs `aos gc` for local subcommands that use [`NixRunner`].
///
/// # Errors
///
/// Returns an error if the local store database is absent in view mode, if a
/// store path or duration is invalid, or if the underlying GC operation fails.
pub async fn run_local(nix: &NixRunner, printer: &Printer, cmd: &GcCmd) -> Result<()> {
    match cmd {
        GcCmd::Host { older_than } => collect_host(nix, printer, older_than),
        GcCmd::Generations => show_generations(nix, printer),
        GcCmd::View {
            view,
            collect,
            dry_run,
            all,
            pin,
        } => {
            if let Some(pin_path) = pin {
                return pin_root(printer, view, pin_path);
            }
            run_view_gc(nix, printer, view, *collect, *dry_run, *all)
        }
        GcCmd::Remote {
            remote,
            view,
            token,
            collect,
            dry_run,
            max_size,
        } => {
            run_remote(
                printer,
                remote,
                view,
                token.as_deref(),
                *collect,
                *dry_run,
                max_size.as_deref(),
            )
            .await
        }
    }
}

/// Remote GC: call the server's GC endpoint without requiring a local repository checkout.
///
/// # Errors
///
/// Returns an error if no token is provided, if `--max-size` cannot be parsed,
/// or if authentication or the `GcService.Collect` RPC fails.
pub async fn run_remote(
    printer: &Printer,
    url: &str,
    view: &str,
    token: Option<&str>,
    collect: bool,
    dry_run: bool,
    max_size: Option<&str>,
) -> Result<()> {
    if url.trim().is_empty() {
        return Err(CliError::invalid_argument("--remote URL must not be empty"));
    }
    if view.trim().is_empty() {
        return Err(CliError::invalid_argument("--view must not be empty"));
    }

    let resolved_token = token
        .map(str::to_owned)
        .or_else(|| std::env::var("AOS_TOKEN").ok().filter(|v| !v.is_empty()));
    let token = resolved_token.as_deref().ok_or_else(|| {
        CliError::invalid_argument(
            "--token (or AOS_BUILD_TOKEN / AOS_TOKEN) is required for remote GC",
        )
    })?;

    let max_size_bytes = max_size
        .map(|raw| {
            bandwidth::parse_size(raw).map_err(|err| {
                CliError::invalid_argument(format!("invalid --max-size '{raw}': {err}"))
            })
        })
        .transpose()?;

    let spinner = printer.activity("authenticating with remote server");
    let client = AosClient::connect(url, view, token).await?;
    spinner.finish_and_clear();

    let spinner = printer.activity(&format!("running GC on view '{view}'"));
    let resp = client.gc(dry_run, collect, max_size_bytes).await?;
    spinner.finish_and_clear();

    if printer.json_if_active(&serde_json::json!({
        "action": "remote-gc",
        "remote": url,
        "view": view,
        "dry_run": resp.dry_run,
        "expired": resp.expired,
        "evicted": resp.evicted,
        "collected_bytes": resp.collected_bytes,
        "eviction_candidates": resp.eviction_candidates.iter().map(|c| serde_json::json!({
            "hash": c.hash,
            "store_path": c.store_path,
            "score": c.score,
            "age_days": c.age_days,
            "unique_size": c.unique_size,
        })).collect::<Vec<_>>(),
    })) {
        return Ok(());
    }

    if resp.dry_run {
        printer.info("[dry run]");
    }

    printer.info(&format!("Expired {} TTL roots", resp.expired));

    if resp.eviction_candidates.is_empty() {
        printer.info("No eviction candidates");
    } else {
        printer.header(&format!("Eviction candidates ({} total):", resp.evicted));
        for c in &resp.eviction_candidates {
            let size_mb = c.unique_size as f64 / (1024.0 * 1024.0);
            printer.plain(&format!(
                "  {}: score={:.0} age={:.1}d unique={size_mb:.1}MB {}",
                c.hash, c.score, c.age_days, c.store_path
            ));
        }
    }

    if let Some(freed) = resp.collected_bytes {
        let freed_mb = freed as f64 / (1024.0 * 1024.0);
        printer.info(&format!(
            "Collected: {freed_mb:.1} MB freed by nix-store --gc"
        ));
    }

    printer.success("Remote GC complete");
    Ok(())
}

/// View-local GC: expire TTL roots, then either remove all roots
/// (`--all`, decommission mode) or score and report eviction candidates;
/// finally run `nix-store --gc` if `--collect` was given.
fn run_view_gc(
    nix: &NixRunner,
    printer: &Printer,
    view: &str,
    collect: bool,
    dry_run: bool,
    all: bool,
) -> Result<()> {
    use aos_build_server::evict;
    use aos_build_server::store::NixStore;
    use aos_build_server::views::ViewManager;

    if view.trim().is_empty() {
        return Err(CliError::invalid_argument("view name must not be empty"));
    }

    let root = aos_build_server::aos_root();
    let db_path = root.join("var/nix/db/db.sqlite");

    if !db_path.exists() {
        bail!(
            "Nix store database not found at {}. Is this an AOS server?",
            db_path.display()
        );
    }

    let store = NixStore::open(&db_path).context("opening Nix store database")?;

    // Minimal ViewManager with just the target view.
    let view_config = aos_build_server::config::ViewConfig {
        name: view.to_string(),
        ttl: None,
        source_ttl: None,
        source_mirror: true,
        anonymous_read: false,
        max_concurrent_builds: 4,
        max_store_size: None,
        max_paths: None,
    };
    let view_mgr = ViewManager::new(root.clone(), vec![view_config])?;

    // Step 1: Expire TTL roots (read-only when --dry-run is set).
    let spinner = printer.activity("checking TTL expiry");
    let expired = if dry_run {
        evict::find_expired_ttl_roots(&view_mgr, view)?
    } else {
        evict::expire_ttl_roots(&view_mgr, view)?
    };
    spinner.finish_and_clear();

    if !expired.is_empty() {
        if dry_run {
            printer.info(&format!("Would expire {} TTL roots (dry run)", expired.len()));
            for hash in &expired {
                printer.plain(&format!("  would expire: {hash}"));
            }
        } else {
            printer.info(&format!("Expired {} TTL roots", expired.len()));
            for hash in &expired {
                printer.plain(&format!("  expired: {hash}"));
            }
        }
    }

    let mut removed_all = None;
    let mut failed_all = 0usize;
    let mut candidates_json = Vec::new();

    if all {
        // Remove ALL roots for this view (decommission mode)
        printer.info(&format!("Removing all roots for view '{view}'..."));
        let roots = evict::scan_roots(&view_mgr, view)?;
        if dry_run {
            removed_all = Some(roots.len());
            printer.info(&format!("Would remove {} roots (dry run)", roots.len()));
            for root_info in &roots {
                printer.plain(&format!(
                    "  would remove: {} ({})",
                    root_info.hash, root_info.store_path
                ));
            }
        } else {
            let (removed, failed) = remove_all_view_roots(&view_mgr, view, &roots, printer);
            removed_all = Some(removed);
            failed_all = failed;
            if failed == 0 {
                printer.success(&format!("Removed {removed} roots from view '{view}'"));
            } else {
                printer.warning(&format!(
                    "Removed {removed} roots from view '{view}' ({failed} failed)"
                ));
            }
        }
    } else {
        // Step 2: Score and report eviction candidates
        let spinner = printer.activity("scoring eviction candidates");
        let roots = evict::scan_roots(&view_mgr, view)?;
        let candidates = evict::score_candidates(&store, &roots)?;
        spinner.finish_and_clear();

        for c in &candidates {
            candidates_json.push(serde_json::json!({
                "hash": c.hash,
                "store_path": c.store_path,
                "score": c.score,
                "age_days": c.age_days,
                "unique_size": c.unique_size,
            }));
        }

        if candidates.is_empty() {
            printer.info("No eviction candidates found");
        } else {
            printer.header("Eviction candidates (highest score first):");
            for c in &candidates {
                let size_mb = c.unique_size as f64 / (1024.0 * 1024.0);
                printer.plain(&format!(
                    "  {}: score={:.0} age={:.1}d unique={:.1}MB {}",
                    c.hash, c.score, c.age_days, size_mb, c.store_path
                ));
            }
        }
    }

    // Step 3: Run nix-store --gc if requested and all root removals succeeded
    let collected = collect && !dry_run && failed_all == 0;
    if collected {
        printer.info("Running nix-store --gc...");
        let spinner = printer.activity("collecting garbage");
        nix.collect_garbage(None)?;
        spinner.finish_and_clear();
        printer.success("Garbage collection complete");
    }

    if printer.json_if_active(&serde_json::json!({
        "action": "view-gc",
        "view": view,
        "dry_run": dry_run,
        "expired": expired,
        "removed_all": removed_all,
        "failed_all": failed_all,
        "eviction_candidates": candidates_json,
        "collected": collected,
    })) {
        if failed_all > 0 {
            return Err(CliError::AlreadyReported { exit_code: 1 }.into());
        }
        return Ok(());
    }

    if failed_all > 0 {
        bail!("failed to remove {failed_all} root(s) from view '{view}'");
    }

    Ok(())
}

/// Removes every GC root symlink and optional metadata file in `roots`.
///
/// Returns `(removed, failed)`. Missing metadata files (`NotFound`) are not
/// treated as failures because roots may legitimately exist without metadata.
fn remove_all_view_roots(
    view_mgr: &aos_build_server::views::ViewManager,
    view: &str,
    roots: &[aos_build_server::evict::RootInfo],
    printer: &Printer,
) -> (usize, usize) {
    let mut removed = 0usize;
    let mut failed = 0usize;

    for root_info in roots {
        let link = view_mgr
            .root()
            .join("gcroots")
            .join(view)
            .join("bin")
            .join(&root_info.hash);
        let meta = view_mgr
            .root()
            .join("meta")
            .join(view)
            .join("bin")
            .join(format!("{}.json", root_info.hash));

        let mut root_failed = false;
        if let Err(e) = std::fs::remove_file(&link) {
            printer.warning(&format!("failed to remove gc root {}: {e}", link.display()));
            root_failed = true;
        }
        if let Err(e) = std::fs::remove_file(&meta)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            printer.warning(&format!(
                "failed to remove gc metadata {}: {e}",
                meta.display()
            ));
            root_failed = true;
        }

        if root_failed {
            failed += 1;
        } else {
            removed += 1;
        }
    }

    (removed, failed)
}

/// Host mode: local `nix-collect-garbage` with a configurable retention window.
fn collect_host(nix: &NixRunner, printer: &Printer, older_than: &str) -> Result<()> {
    let older_than = older_than.trim();
    if older_than.is_empty() {
        return Err(CliError::invalid_argument(
            "--older-than must not be empty (e.g. '7d' or 'all')",
        ));
    }

    let age = if older_than.eq_ignore_ascii_case("all") {
        None
    } else {
        Some(older_than)
    };

    if let Some(window) = age {
        printer.info(&format!(
            "Collecting garbage (deleting generations older than {window})..."
        ));
    } else {
        printer.info("Collecting garbage (deleting all old generations)...");
    }

    let spinner = printer.activity("collecting garbage");
    nix.collect_garbage(age).context("garbage collection")?;
    spinner.finish_and_clear();

    if printer.json_if_active(&serde_json::json!({
        "action": "gc",
        "older_than": older_than,
        "status": "complete",
    })) {
        return Ok(());
    }

    printer.success("Garbage collection complete");

    Ok(())
}

/// Pin a store path as a permanent GC root (no TTL expiry) in a view.
fn pin_root(printer: &Printer, view: &str, store_path: &str) -> Result<()> {
    use aos_build_server::views::ViewManager;
    use std::time::{SystemTime, UNIX_EPOCH};

    if view.trim().is_empty() {
        return Err(CliError::invalid_argument("view name must not be empty"));
    }

    let hash = aos_nix::StoreHash::from_store_path(store_path).map_err(|err| {
        CliError::invalid_argument(format!(
            "invalid store path '{store_path}' for --pin: {err}"
        ))
    })?;

    let root = aos_build_server::aos_root();

    let view_config = aos_build_server::config::ViewConfig {
        name: view.to_string(),
        ttl: None,
        source_ttl: None,
        source_mirror: true,
        anonymous_read: false,
        max_concurrent_builds: 4,
        max_store_size: None,
        max_paths: None,
    };
    let view_mgr = ViewManager::new(root.clone(), vec![view_config])?;

    // Create the GC root symlink.
    view_mgr.create_gc_root(view, "bin", &hash, store_path)?;

    // Write metadata with no expires_at (permanent).
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock error")?
        .as_secs() as i64;

    let meta = serde_json::json!({
        "store_path": store_path,
        "pushed_at": now,
        "access_count": 0,
        "pinned": true,
    });
    view_mgr.write_metadata(view, "bin", &hash, &meta)?;

    if printer.json_if_active(&serde_json::json!({
        "action": "pin",
        "view": view,
        "store_path": store_path,
        "pinned": true,
    })) {
        return Ok(());
    }

    printer.success(&format!(
        "Pinned {store_path} in view '{view}' (permanent, no TTL)"
    ));
    Ok(())
}

/// `aos gc generations`: print the local system generation list.
fn show_generations(nix: &NixRunner, printer: &Printer) -> Result<()> {
    printer.info("Listing system generations...");

    let output = nix
        .list_generations()
        .context("listing system generations")?;

    if printer.json_if_active(&serde_json::json!({
        "action": "list-generations",
        "output": output.trim(),
    })) {
        return Ok(());
    }

    printer.header("System generations:");
    printer.plain(output.trim());

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aos_build_server::config::ViewConfig;
    use aos_build_server::evict;
    use aos_build_server::views::ViewManager;

    fn make_view_manager(root: &std::path::Path, view: &str) -> ViewManager {
        ViewManager::new(
            root.to_path_buf(),
            vec![ViewConfig {
                name: view.to_string(),
                ttl: None,
                source_ttl: None,
                source_mirror: true,
                anonymous_read: false,
                max_concurrent_builds: 4,
                max_store_size: None,
                max_paths: None,
            }],
        )
        .unwrap()
    }

    #[test]
    fn remove_all_view_roots_counts_removed_and_failed_accurately() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::create_dir_all(dir.path().join("gcroots/prod/bin")).unwrap();
        let views = make_view_manager(dir.path(), "prod");
        let printer = Printer::new(0, true, false);

        let hash_ok: aos_nix::StoreHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".parse().unwrap();
        let hash_missing = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let target_ok = store.join(format!("{hash_ok}-ok"));
        std::fs::write(&target_ok, b"payload").unwrap();
        views
            .create_gc_root("prod", "bin", &hash_ok, target_ok.to_str().unwrap())
            .unwrap();

        let roots = vec![
            evict::RootInfo {
                hash: hash_ok.as_str().to_string(),
                store_path: target_ok.to_string_lossy().into_owned(),
                last_accessed: 0,
                access_count: 0,
                is_root: true,
            },
            evict::RootInfo {
                hash: hash_missing.to_string(),
                store_path: format!("/nix/store/{hash_missing}-missing"),
                last_accessed: 0,
                access_count: 0,
                is_root: true,
            },
        ];

        let (removed, failed) = remove_all_view_roots(&views, "prod", &roots, &printer);
        assert_eq!(removed, 1);
        assert_eq!(failed, 1);
        assert!(
            dir.path()
                .join("gcroots/prod/bin")
                .join(hash_ok.as_str())
                .symlink_metadata()
                .is_err()
        );
    }
}
