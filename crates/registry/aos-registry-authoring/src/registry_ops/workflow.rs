//! Registry status, changes, branches, commits, and remote synchronization.

use crate::registry_ops::channels::{CHANGE_ID_TRAILER, HUB_CHANGES_NS};
use crate::registry_ops::config::{registry_dir, resolve_registry_name};
pub(in crate::registry_ops) use crate::registry_ops::git::current_git_branch;
use crate::registry_ops::git::{
    commit_registry_paths, commit_staged_registry, create_branch,
    current_git_head, delete_branch, diff_name_status, diff_text, fetch_refspecs, is_ancestor,
    list_branches, list_refs, log_commits, merge_branch, pull_origin, push_branch, ref_exists,
    refresh_registry_object_store, reset_worktree_to_tree, rev_parse_oid, staged_changed_paths,
    status_entries, switch_branch, untracked_files, upstream_branch,
};
use crate::registry_ops::publish::ensure_writable_registry_clone;
use crate::registry_ops::signing::{ResolvedSigningKey, resolve_producer_signing_key};
use crate::registry_ops::store_paths::first_letter;
use crate::registry_ops::trust::{load_committed_roster, resolve_roster_commit_key};
use crate::{BranchCommand, ChangeCommand};
use anyhow::{Context, Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config::ApmConfig;
use aos_registry_format::consumer::{validate_branch_name, validate_package_name};
use std::path::{Path, PathBuf};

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
fn remote_diff_base(dir: &Path) -> Result<String> {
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

fn git_ref_exists(dir: &Path, reference: &str) -> Result<bool> {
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

/// `apr branch` subcommands: list, create, switch to, and delete branches
/// in the registry clone.
///
/// # Errors
///
/// Fails when the registry cannot be resolved, a branch name is not safe to
/// use as a Git ref, or when the underlying git command fails (e.g. deleting
/// an unmerged branch or switching with a dirty working tree).
pub async fn run_branch(
    config: &ApmConfig,
    command: &BranchCommand,
    printer: &Printer,
) -> Result<()> {
    match command {
        BranchCommand::List { registry } => {
            let dir = registry_dir(config, registry.as_deref())?;
            if printer.mode() == OutputMode::Json {
                printer.json(&serde_json::json!({
                    "branches": git_branch_entries(&dir)?,
                }));
                return Ok(());
            }
            let branches = list_branches(&dir, true)?;
            let output = branches
                .iter()
                .map(|branch| {
                    let marker = if branch.is_head { "* " } else { "  " };
                    format!("{marker}{}", branch.name)
                })
                .collect::<Vec<_>>()
                .join("\n");
            printer.plain(output.trim());
            Ok(())
        }
        BranchCommand::Create { name, registry } => {
            validate_branch_name(name)?;
            let dir = registry_dir(config, registry.as_deref())?;
            if aos_registry_client::dry_run::active() {
                printer.info(&format!(
                    "Would create branch '{name}' in {}",
                    dir.display()
                ));
                printer.info("Dry run: no branch was created.");
                return Ok(());
            }
            create_branch(&dir, name)?;
            if printer.mode() == OutputMode::Json {
                printer.json(&serde_json::json!({
                    "action": "create",
                    "branch": name,
                    "current": current_git_branch(&dir)?,
                    "branches": git_branch_entries(&dir)?,
                }));
                return Ok(());
            }
            printer.success(&format!("Created branch '{name}'."));
            Ok(())
        }
        BranchCommand::Switch { name, registry } => {
            validate_branch_name(name)?;
            let dir = registry_dir(config, registry.as_deref())?;
            if aos_registry_client::dry_run::active() {
                printer.info(&format!(
                    "Would switch {} to branch '{name}'",
                    dir.display()
                ));
                printer.info("Dry run: the checked-out branch is unchanged.");
                return Ok(());
            }
            switch_branch(&dir, name)?;
            if printer.mode() == OutputMode::Json {
                printer.json(&serde_json::json!({
                    "action": "switch",
                    "branch": name,
                    "current": current_git_branch(&dir)?,
                    "branches": git_branch_entries(&dir)?,
                }));
                return Ok(());
            }
            printer.success(&format!("Switched to branch '{name}'."));
            Ok(())
        }
        BranchCommand::Delete { name, registry } => {
            validate_branch_name(name)?;
            let dir = registry_dir(config, registry.as_deref())?;
            if aos_registry_client::dry_run::active() {
                printer.info(&format!(
                    "Would delete branch '{name}' from {}",
                    dir.display()
                ));
                printer.info("Dry run: no branch was deleted.");
                return Ok(());
            }
            delete_branch(&dir, name, false)?;
            if printer.mode() == OutputMode::Json {
                printer.json(&serde_json::json!({
                    "action": "delete",
                    "branch": name,
                    "current": current_git_branch(&dir)?,
                    "branches": git_branch_entries(&dir)?,
                }));
                return Ok(());
            }
            printer.success(&format!("Deleted branch '{name}'."));
            Ok(())
        }
    }
}

/// Collect local and remote branch records (name, ref, commit, flags) for
/// JSON output.
pub(in crate::registry_ops) fn git_branch_entries(dir: &Path) -> Result<Vec<serde_json::Value>> {
    let current = current_git_branch(dir)?;
    Ok(list_refs(dir, &["refs/heads", "refs/remotes"])?
        .into_iter()
        .filter(|entry| !entry.refname.is_empty() && !entry.short_name.is_empty())
        .map(|entry| {
            let remote = entry.refname.starts_with("refs/remotes/");
            let is_current = !remote && entry.short_name == current;
            serde_json::json!({
                "name": entry.short_name,
                "ref": entry.refname,
                "commit": entry.oid,
                "remote": remote,
                "current": is_current,
            })
        })
        .collect())
}

/// Dispatch the `apr change` subcommands for git-backed change requests.
///
/// A hub commits web edits to committed config as change requests under
/// `refs/hub/changes/<id>`, signed by a non-roster draft-signing key. These
/// subcommands let a maintainer review and **promote** them locally:
///
/// - `list` fetches the remote's `refs/hub/changes/*` and lists each draft.
/// - `show` fetches one draft and diffs it against the current branch HEAD.
/// - `merge` fetches one draft, verifies it is a fast-forward of HEAD, replays
///   its tree as a new commit re-signed with a roster key, and pushes — the
///   draft (hub-signed, non-roster) becomes roster-signed state consumers
///   accept. The hub's draft-signing key is **not** a roster key, so a draft
///   never verifies for consumers until this promotion.
///
/// # Errors
///
/// Returns an error on a missing registry/clone, a fetch/push failure, an
/// unknown change id, a non-fast-forwardable draft, a missing signing key, or
/// any underlying git failure.
pub async fn run_change(
    config: &ApmConfig,
    command: &ChangeCommand,
    printer: &Printer,
) -> Result<()> {
    match command {
        ChangeCommand::List { registry } => change_list(config, registry.as_deref(), printer).await,
        ChangeCommand::Show { id, stat, registry } => {
            change_show(config, id, *stat, registry.as_deref(), printer).await
        }
        ChangeCommand::Merge {
            id,
            key,
            key_id,
            registry,
        } => {
            change_merge(
                config,
                id,
                key.as_deref(),
                key_id.as_deref(),
                registry.as_deref(),
                printer,
            )
            .await
        }
    }
}

/// Fetch the remote's `refs/hub/changes/*` into the local clone, mirroring them
/// under the same namespace.
fn fetch_change_refs(dir: &Path) -> Result<()> {
    let refspec = format!("+{HUB_CHANGES_NS}*:{HUB_CHANGES_NS}*");
    fetch_refspecs(dir, "origin", &[refspec.as_str()])
}

/// The local ref path for change request `id`.
fn change_ref(id: &str) -> String {
    format!("{HUB_CHANGES_NS}{id}")
}

/// One change request discovered in the local `refs/hub/changes/*` mirror.
struct DiscoveredChange {
    id: String,
    commit: String,
    summary: String,
    change_id_trailer: Option<String>,
}

/// List the change requests mirrored under `refs/hub/changes/*`.
fn discover_changes(dir: &Path) -> Result<Vec<DiscoveredChange>> {
    let mut out = Vec::new();
    for entry in list_refs(dir, &[HUB_CHANGES_NS])? {
        let id = entry
            .refname
            .strip_prefix(HUB_CHANGES_NS)
            .unwrap_or(&entry.refname)
            .to_string();
        let body = log_commits(dir, Some(&entry.oid), None, Some(1))
            .ok()
            .and_then(|mut commits| commits.pop())
            .map(|commit| commit.message)
            .unwrap_or_default();
        let change_id_trailer = body.lines().find_map(|line| {
            line.trim()
                .strip_prefix(&format!("{CHANGE_ID_TRAILER}:"))
                .map(|rest| rest.trim().to_string())
        });
        out.push(DiscoveredChange {
            id,
            commit: entry.oid,
            summary: entry.subject,
            change_id_trailer,
        });
    }
    Ok(out)
}

/// `apr change list` — fetch and list the registry's open change requests.
async fn change_list(config: &ApmConfig, registry: Option<&str>, printer: &Printer) -> Result<()> {
    let dir = registry_dir(config, registry)?;
    fetch_change_refs(&dir)?;
    let changes = discover_changes(&dir)?;

    if printer.mode() == OutputMode::Json {
        let rows: Vec<_> = changes
            .iter()
            .map(|c| {
                serde_json::json!({
                    "id": c.id,
                    "commit": c.commit,
                    "summary": c.summary,
                    "change_id": c.change_id_trailer,
                })
            })
            .collect();
        printer.json(&serde_json::json!({ "change_requests": rows }));
        return Ok(());
    }
    if changes.is_empty() {
        printer.info("No open change requests.");
        return Ok(());
    }
    for change in &changes {
        printer.plain(&format!(
            "{}  {}  {}",
            &change.commit[..change.commit.len().min(12)],
            change.id,
            change.summary
        ));
    }
    Ok(())
}

/// `apr change show <id>` — diff a change request vs the current branch HEAD.
async fn change_show(
    config: &ApmConfig,
    id: &str,
    stat: bool,
    registry: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let dir = registry_dir(config, registry)?;
    fetch_change_refs(&dir)?;
    let reference = change_ref(id);
    if !git_ref_exists(&dir, &reference)? {
        bail!("no change request '{id}' (looked for {reference})");
    }
    let output = diff_text(&dir, Some(("HEAD", reference.as_str())), stat)?;
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "id": id,
            "ref": reference,
            "stat": stat,
            "clean": output.is_empty(),
            "output": output,
        }));
        return Ok(());
    }
    if output.is_empty() {
        printer.info("Change request matches the current branch (no diff).");
    } else {
        printer.plain(&output);
    }
    Ok(())
}

/// `apr change merge <id>` — promote a change request onto the tracked branch.
///
/// Fetches the draft, verifies it is a fast-forward of the current HEAD (so its
/// tree cleanly replaces the branch tip), replays its tree as a new commit
/// re-signed with the maintainer's roster key, refreshes the static object
/// store, and pushes. The promotion turns a non-roster, hub-signed draft into
/// roster-signed state consumers accept.
async fn change_merge(
    config: &ApmConfig,
    id: &str,
    key: Option<&str>,
    key_id: Option<&str>,
    registry: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let registry_name = resolve_registry_name(config, registry)?;
    let dir = config.scope.registries_path().join(&registry_name);
    fetch_change_refs(&dir)?;
    let reference = change_ref(id);
    if !git_ref_exists(&dir, &reference)? {
        bail!("no change request '{id}' (looked for {reference})");
    }

    // The draft must be a fast-forward of HEAD: the current tip is an ancestor
    // of the draft, so replaying its tree is an unambiguous promotion (not a
    // merge). A stale draft (HEAD moved on past its base) is rejected.
    if !is_ancestor(&dir, "HEAD", &reference)? {
        bail!(
            "change request '{id}' is not a fast-forward of the current branch HEAD; \
             it was branched from an older commit — re-create the change against the \
             current tip before merging"
        );
    }

    // Show the diff so the maintainer reviews exactly what they are signing.
    let diff = diff_text(&dir, Some(("HEAD", reference.as_str())), false)?;
    if !diff.is_empty() {
        printer.plain(&diff);
    }

    // Resolve the roster signing key (the same producer signing path the rest
    // of `apr` uses).
    let signing_key = resolve_producer_signing_key(config, &dir, &registry_name, key, key_id)?;

    // The diff above is the whole point of a preview here, so the dry run stops
    // only once the maintainer has seen exactly what promoting would sign.
    if aos_registry_client::dry_run::active() {
        printer.info(&format!(
            "Would promote change request '{id}' into '{}' of registry '{registry_name}', \
             re-signed with {}",
            current_git_branch(&dir)?,
            signing_key.path()
        ));
        printer.info("Dry run: nothing was committed or pushed.");
        return Ok(());
    }

    // Replay the draft's tree onto the working tree + index, then commit it as a
    // fresh, roster-signed child of HEAD (a cherry-pick of the change).
    let change_commit = rev_parse_oid(&dir, &reference)?;
    reset_worktree_to_tree(&dir, &change_commit)?;
    let subject = log_commits(&dir, Some(&reference), None, Some(1))?
        .into_iter()
        .next()
        .map(|commit| commit.subject)
        .unwrap_or_default();
    let message = format!("{subject}\n\npromoted from change request {id}");
    commit_staged_registry(&dir, &message, Some(signing_key.path()))?;

    // Refresh the dumb-HTTP object store so the new commit is fetchable, then
    // push the branch.
    refresh_registry_object_store(&dir)?;
    let branch = current_git_branch(&dir)?;
    push_branch(&dir, "origin", Some(&branch), false)?;

    let new_commit = current_git_head(&dir)?;
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "id": id,
            "branch": branch,
            "commit": new_commit,
            "promoted_from": change_commit,
        }));
        return Ok(());
    }
    printer.info(&format!(
        "Promoted change request {id} as {} on {branch} (pushed).",
        &new_commit[..new_commit.len().min(12)]
    ));
    Ok(())
}

/// `apr push` — pushes the current (or named) branch of the registry clone
/// to `origin`.
///
/// Runs as a network transport, so the host git configuration (credential
/// helpers, proxies) stays visible. `--set-upstream` passes `-u origin`
/// with the selected branch, using the current branch when `--branch` is not
/// supplied; `--force` force-pushes.
///
/// # Errors
///
/// Fails when a supplied branch name is not safe to use as a Git ref, when
/// no remote or upstream is configured for the branch, or when the remote
/// rejects the push.
pub async fn push(
    config: &ApmConfig,
    branch: Option<&str>,
    set_upstream: bool,
    force: bool,
    registry: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let dir = registry_dir(config, registry)?;
    let current = current_git_branch(&dir)?;
    if let Some(branch) = branch {
        validate_branch_name(branch)?;
    }
    let pushed_branch = branch
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| current.clone());

    if aos_registry_client::dry_run::active() {
        printer.info(&format!(
            "Would push branch '{pushed_branch}' of {} to origin",
            dir.display()
        ));
        if force {
            printer.info("  --force: the remote branch would be overwritten.");
        }
        if set_upstream {
            printer.info("  --set-upstream: the branch would start tracking origin.");
        }
        printer.info("Dry run: nothing was pushed.");
        return Ok(());
    }

    let push_target = branch.or(set_upstream.then_some(current.as_str()));
    push_branch(&dir, "origin", push_target, force)?;
    let output = String::new();
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "push",
            "branch": pushed_branch,
            "set_upstream": set_upstream,
            "force": force,
            "current": current,
            "head": current_git_head(&dir)?,
            "branches": git_branch_entries(&dir)?,
            "output": output,
        }));
        return Ok(());
    }
    printer.success("Pushed.");

    Ok(())
}

/// `apr pull` — pulls the current branch of the registry clone from its
/// upstream, rebasing local commits instead of merging when `--rebase` is
/// given.
///
/// # Errors
///
/// Fails when no upstream is configured or the pull cannot complete
/// cleanly (e.g. merge conflicts).
pub async fn pull(
    config: &ApmConfig,
    rebase: bool,
    registry: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let dir = registry_dir(config, registry)?;

    if aos_registry_client::dry_run::active() {
        let strategy = if rebase { "rebasing onto" } else { "merging" };
        printer.info(&format!(
            "Would pull origin into {}, {strategy} the upstream branch",
            dir.display()
        ));
        printer.info("Dry run: nothing was fetched or merged.");
        return Ok(());
    }

    let output = pull_origin(&dir, rebase)?;
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "pull",
            "rebase": rebase,
            "current": current_git_branch(&dir)?,
            "head": current_git_head(&dir)?,
            "branches": git_branch_entries(&dir)?,
            "output": output,
        }));
        return Ok(());
    }
    printer.plain(&output);

    Ok(())
}

/// `apr merge <BRANCH>` — merges `branch` into the current branch of the
/// registry clone.
///
/// `--no-ff` always creates a merge commit; `--squash` stages the combined
/// changes without committing them.
///
/// # Errors
///
/// Fails when the branch name is not safe to use as a Git ref, when the
/// branch does not exist, or when the merge conflicts.
pub async fn merge(
    config: &ApmConfig,
    branch: &str,
    no_ff: bool,
    squash: bool,
    registry: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let dir = registry_dir(config, registry)?;
    validate_branch_name(branch)?;

    if aos_registry_client::dry_run::active() {
        printer.info(&format!(
            "Would merge '{branch}' into '{}' in {}",
            current_git_branch(&dir)?,
            dir.display()
        ));
        if no_ff {
            printer.info("  --no-ff: a merge commit would be created.");
        }
        if squash {
            printer.info("  --squash: changes would be staged without committing.");
        }
        printer.info("Dry run: nothing was merged.");
        return Ok(());
    }

    let output = merge_branch(&dir, branch, no_ff, squash)?;
    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "action": "merge",
            "branch": branch,
            "no_ff": no_ff,
            "squash": squash,
            "current": current_git_branch(&dir)?,
            "head": current_git_head(&dir)?,
            "branches": git_branch_entries(&dir)?,
            "output": output,
        }));
        return Ok(());
    }
    printer.plain(&output);
    printer.success(&format!("Merged '{branch}'."));

    Ok(())
}

#[cfg(test)]
mod tests;
