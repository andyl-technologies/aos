//! Remote synchronization and branch merging (`apr push`, `apr pull`, `apr merge`).

use anyhow::Result;
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config::ApmConfig;
use aos_registry_format::consumer::validate_branch_name;

use crate::registry_ops::config::registry_dir;
use crate::registry_ops::git::{
    current_git_branch, current_git_head, merge_branch, pull_origin, push_branch,
};

use super::branch::git_branch_entries;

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
