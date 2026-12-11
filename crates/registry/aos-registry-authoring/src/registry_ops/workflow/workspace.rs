//! Working-tree inspection, history, and signed path commits (`diff`, `status`, `commit`, `log`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config::ApmConfig;
use aos_registry_format::consumer::validate_package_name;

use crate::registry_ops::config::{registry_dir, resolve_registry_name};
use crate::registry_ops::git::{
    commit_registry_paths, current_git_branch, current_git_head, diff_name_status, diff_text,
    log_commits, ref_exists, refresh_registry_object_store, staged_changed_paths, status_entries,
    untracked_files, upstream_branch,
};
use crate::registry_ops::publish::ensure_writable_registry_clone;
use crate::registry_ops::signing::ResolvedSigningKey;
use crate::registry_ops::store_paths::first_letter;
use crate::registry_ops::trust::{load_committed_roster, resolve_roster_commit_key};

/// `apr diff` — shows pending changes in the registry clone.
///
/// By default diffs the working tree against the index and lists untracked
/// files, so newly-published package metadata appears in the maintainer's
/// changeset before it has been staged. With `--remote`, diffs the remote
/// tracking base (the configured upstream, then `origin/<current-branch>`,
/// then `origin/HEAD`) against `HEAD`, showing committed work that has not
/// been pushed. `--stat` prints a diffstat instead of the patch.
///
/// # Errors
///
/// Fails when `--remote` is given but no remote tracking ref can be
/// determined, or when git fails.
pub async fn diff(
    config: &ApmConfig,
    stat: bool,
    remote: bool,
    registry: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let dir = registry_dir(config, registry)?;

    if remote {
        let base = remote_diff_base(&dir)?;
        let output = diff_text(&dir, Some((&base, "HEAD")), stat)?;
        // `clean` must come from the name-status entries, not `output`: with
        // `--stat`, libgit2's diffstat emits a `0 files changed, ...` summary
        // line even when nothing changed, so `output.is_empty()` is never true
        // for a stat diff and would wrongly report a clean tree as dirty.
        let changed_files = diff_name_status_entries(&dir, Some((&base, "HEAD")))?;
        let clean = changed_files.is_empty();
        if printer.mode() == OutputMode::Json {
            printer.json(&serde_json::json!({
                "remote": true,
                "base": base,
                "stat": stat,
                "clean": clean,
                "changed_files": changed_files,
                "output": output,
            }));
            return Ok(());
        }
        if clean {
            printer.info("No pending changes.");
        } else {
            printer.plain(&output);
        }
    } else {
        let output = diff_text(&dir, None, stat)?;
        let untracked = untracked_files(&dir)?;
        let clean = output.is_empty() && untracked.is_empty();
        let output = diff_output_with_untracked(output, &untracked);
        if printer.mode() == OutputMode::Json {
            printer.json(&serde_json::json!({
                "remote": false,
                "base": serde_json::Value::Null,
                "stat": stat,
                "clean": clean,
                "changed_files": diff_name_status_entries_with_untracked(&dir, &untracked)?,
                "output": output,
            }));
            return Ok(());
        }
        if output.is_empty() {
            printer.info("No pending changes.");
        } else {
            printer.plain(&output);
        }
    }

    Ok(())
}

/// Pick the remote ref `apr diff --remote` compares against: the
/// configured upstream first, then `origin/<current-branch>`, then
/// `origin/HEAD`.
pub(super) fn remote_diff_base(dir: &Path) -> Result<String> {
    if let Some(upstream) = upstream_branch(dir)?
        && !upstream.is_empty()
    {
        return Ok(upstream);
    }

    let current_branch = current_git_branch(dir)?;
    if current_branch != "HEAD" {
        let remote_branch = format!("origin/{current_branch}");
        if git_ref_exists(dir, &remote_branch)? {
            return Ok(remote_branch);
        }
    }

    if git_ref_exists(dir, "origin/HEAD")? {
        return Ok("origin/HEAD".to_string());
    }

    bail!(
        "no remote tracking ref found for diff; push the current branch or set an upstream first"
    );
}

pub(super) fn git_ref_exists(dir: &Path, reference: &str) -> Result<bool> {
    ref_exists(dir, reference)
}

fn diff_output_with_untracked(mut output: String, untracked: &[String]) -> String {
    if untracked.is_empty() {
        return output;
    }

    if !output.is_empty() {
        output.push('\n');
    }
    output.push_str("Untracked files:\n");
    for path in untracked {
        output.push_str("  A ");
        output.push_str(path);
        output.push('\n');
    }
    output.trim_end().to_string()
}

/// `apr status` — prints `git status --short` for the registry clone,
/// including untracked files.
///
/// # Errors
///
/// Fails when the registry cannot be resolved or git fails.
pub async fn status(config: &ApmConfig, registry: Option<&str>, printer: &Printer) -> Result<()> {
    let dir = registry_dir(config, registry)?;
    let entries = status_entries(&dir)?;
    if printer.mode() == OutputMode::Json {
        let json_entries: Vec<_> = entries
            .iter()
            .map(|entry| {
                serde_json::json!({
                    "index": entry.index.to_string(),
                    "worktree": entry.worktree.to_string(),
                    "status": format!("{}{}", entry.index, entry.worktree),
                    "path": entry.path,
                })
            })
            .collect();
        printer.json(&serde_json::json!({
            "clean": json_entries.is_empty(),
            "entries": json_entries,
        }));
        return Ok(());
    }
    let text = entries
        .iter()
        .map(|entry| entry.short_line())
        .collect::<Vec<_>>()
        .join("\n");
    printer.plain(text.trim());
    Ok(())
}

/// `apr commit` stages explicit registry-relative paths and creates one commit
/// with AOS's in-process SSH signer.
///
/// The command refuses a pre-populated index so a caller cannot accidentally
/// include paths staged by an earlier operation. Registries with an active
/// trust roster require `--key` or `--key-id`; an unsigned commit is permitted
/// only while the roster is empty.
///
/// # Errors
///
/// Fails when a path is absolute or escapes the registry, the index already
/// contains staged changes, the signing key is missing or invalid, registry
/// validation fails, or the commit/object-store refresh fails.
pub async fn commit_changes(
    config: &ApmConfig,
    paths: &[PathBuf],
    message: &str,
    key: Option<&str>,
    key_id: Option<&str>,
    registry: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    if message.trim().is_empty() {
        bail!("commit message must not be empty");
    }

    let registry_name = resolve_registry_name(config, registry)?;
    let dir = config.scope.registries_path().join(&registry_name);
    ensure_writable_registry_clone(&registry_name, &dir)?;

    let staged = staged_changed_paths(&dir)?;
    if !staged.is_empty() {
        bail!(
            "registry '{registry_name}' already has staged changes; commit or unstage them before `apr commit`"
        );
    }

    let mut absolute_paths = Vec::with_capacity(paths.len());
    for path in paths {
        if path.as_os_str().is_empty()
            || path.is_absolute()
            || path
                .components()
                .any(|component| !matches!(component, std::path::Component::Normal(_)))
        {
            bail!(
                "commit path must be a non-empty registry-relative path without '.' or '..': {}",
                path.display()
            );
        }
        absolute_paths.push(dir.join(path));
    }

    let roster = load_committed_roster(&dir)?;
    let signing_key =
        resolve_roster_commit_key(config, &dir, &registry_name, &roster, key, key_id)?;

    if aos_registry_client::dry_run::active() {
        printer.info(&format!(
            "Would commit to registry '{registry_name}': {message}"
        ));
        for path in paths {
            printer.kv("Path", &path.display().to_string());
        }
        printer.kv("Signed", if signing_key.is_some() { "yes" } else { "no" });
        printer.info("Dry run: nothing was committed.");
        return Ok(());
    }

    commit_registry_paths(
        &dir,
        message,
        &absolute_paths,
        signing_key.as_ref().map(ResolvedSigningKey::path),
    )?;
    refresh_registry_object_store(&dir)
        .context("refreshing dumb-HTTP object store after explicit commit")?;

    let head = current_git_head(&dir)?;
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "commit",
            "registry": registry_name,
            "commit": head,
            "message": message,
            "paths": paths,
            "signed": signing_key.is_some(),
        }));
        return Ok(());
    }
    printer.success(&format!("Committed {head}: {message}"));
    Ok(())
}

/// `apr log` — prints the last `n` commits of the registry clone, one line
/// each, optionally restricted to the history of a single package's TOML
/// file.
///
/// # Errors
///
/// Fails when the registry cannot be resolved, the package filter is not a
/// safe package name, or git fails.
pub async fn log(
    config: &ApmConfig,
    package: Option<&str>,
    n: u32,
    registry: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let dir = registry_dir(config, registry)?;
    let path_filter = match package {
        Some(pkg) => {
            validate_package_name(pkg)?;
            let letter = first_letter(pkg);
            Some(format!("packages/{letter}/{pkg}.toml"))
        }
        None => None,
    };

    let records = log_commits(&dir, None, path_filter.as_deref(), Some(n as usize))?;
    if printer.mode() == OutputMode::Json {
        let commits: Vec<_> = records
            .iter()
            .map(|record| {
                serde_json::json!({
                    "hash": record.hash,
                    "short_hash": record.short_hash,
                    "subject": record.subject,
                    "timestamp": record.timestamp,
                })
            })
            .collect();
        printer.json(&serde_json::json!({
            "package": package,
            "limit": n,
            "commits": commits,
        }));
        return Ok(());
    }
    if records.is_empty() {
        printer.info("No commits found.");
    } else {
        let output = records
            .iter()
            .map(|record| format!("{} {}", record.short_hash, record.subject))
            .collect::<Vec<_>>()
            .join("\n");
        printer.plain(output.trim());
    }

    Ok(())
}

fn diff_name_status_entries(
    dir: &Path,
    range: Option<(&str, &str)>,
) -> Result<Vec<serde_json::Value>> {
    Ok(diff_name_status(dir, range)?
        .into_iter()
        .map(|entry| {
            serde_json::json!({
                "status": entry.status.to_string(),
                "path": entry.path,
            })
        })
        .collect())
}

fn diff_name_status_entries_with_untracked(
    dir: &Path,
    untracked: &[String],
) -> Result<Vec<serde_json::Value>> {
    let mut entries = diff_name_status_entries(dir, None)?;
    entries.extend(untracked.iter().map(|path| {
        serde_json::json!({
            "status": "A",
            "path": path,
            "untracked": true,
        })
    }));
    Ok(entries)
}
