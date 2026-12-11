//! Registry clone branch listing, creation, switching, and deletion (`apr branch`).

use std::path::Path;

use anyhow::Result;
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config::ApmConfig;
use aos_registry_format::consumer::validate_branch_name;

use crate::BranchCommand;
use crate::registry_ops::config::registry_dir;
use crate::registry_ops::git::{
    create_branch, current_git_branch, delete_branch, list_branches, list_refs, switch_branch,
};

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
