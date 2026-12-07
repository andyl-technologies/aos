//! Run abandonment and clean managed-worktree removal handlers.
//!
//! Ensures active or ready-for-PR runs cannot lose unsubmitted work before
//! explicit abandonment or PR publication, and refuses to remove dirty
//! worktrees.

use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandDisposition, EffectClass, NextAction,
};
use aos_package_maintenance::workflow::{ActorClass, RunState};

use crate::options::{Cli, MaintainArgs};

use super::super::{current_store, resolve_run, run_view_completion, state};
use super::confirm_or_preview;

pub(crate) fn abandon_command(
    args: &MaintainArgs,
    command: &crate::options::MaintainRunIdentityArgs,
) -> Result<CommandCompletion> {
    let (store, _) = current_store(args)?;
    let mut run = resolve_run(&store, &command.run)?;
    let _operation_lease = store.acquire_operation_lease(run.plan_id.as_str())?;
    if !run.state.is_terminal() {
        store.transition(
            &mut run,
            RunState::Abandoned,
            ActorClass::Maintainer,
            state::now_unix()?,
        )?;
    }
    run_view_completion("abandon", &store, run, None)
}

pub(crate) fn can_clean_run_state(state: RunState) -> bool {
    state.is_terminal()
        || matches!(
            state,
            RunState::PrPublished
                | RunState::AwaitingRemoteAuthorization
                | RunState::MergeEligibleObserved
                | RunState::MergedObserved
        )
}

pub(crate) fn clean_command(
    cli: &Cli,
    args: &MaintainArgs,
    command: &crate::options::MaintainCleanArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let (store, coordinates) = current_store(args)?;
    let mut run = resolve_run(&store, &command.run)?;
    let _operation_lease = store.acquire_operation_lease(run.plan_id.as_str())?;
    if run.worktree_cleaned {
        return run_view_completion("clean", &store, run, None);
    }
    if !can_clean_run_state(run.state) {
        let message = if run.state == RunState::ReadyForPr {
            "A ready-for-pr run cannot be cleaned before publishing; run `publish-pr` or `abandon` first"
        } else {
            "Only published, merged, or terminal runs can be cleaned"
        };
        return run_view_completion(
            "clean",
            &store,
            run,
            Some((CommandDisposition::ActionRequired, message)),
        );
    }
    if command.confirm.as_deref() != Some(run.run_id.as_str()) {
        let mut preview = run_view_completion(
            "clean",
            &store,
            run.clone(),
            Some((
                CommandDisposition::ActionRequired,
                "Review the exact target and repeat its run ID with --confirm",
            )),
        )?;
        preview.result.next_actions = vec![NextAction {
            label: "Remove the clean managed worktree".to_string(),
            argv: vec![
                "aos".to_string(),
                "maintain".to_string(),
                "clean".to_string(),
                run.run_id.to_string(),
                "--confirm".to_string(),
                run.run_id.to_string(),
            ],
            reason: "cleanup retains the branch and durable evidence".to_string(),
            prerequisites: vec!["clean managed worktree".to_string()],
            effect_class: EffectClass::HumanDecision,
            bound_context: Some(run.plan_digest.to_string()),
        }];
        let preview = CommandCompletion::new(preview.result)?;
        if let Some(stopped) = confirm_or_preview(
            cli,
            args,
            printer,
            command.confirm.as_deref(),
            run.run_id.as_str(),
            "removing managed worktree",
            preview,
        )? {
            return Ok(stopped);
        }
    }
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(&run.worktree)
        .args(["status", "--porcelain=v2", "-z"])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .context("checking cleanup worktree")?;
    if !status.status.success() || !status.stdout.is_empty() {
        return run_view_completion(
            "clean",
            &store,
            run,
            Some((
                CommandDisposition::ActionRequired,
                "The managed worktree has uncommitted changes and was not removed",
            )),
        );
    }
    let removed = std::process::Command::new("git")
        .arg("-C")
        .arg(coordinates.root)
        .args(["worktree", "remove"])
        .arg(&run.worktree)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .context("removing managed maintenance worktree")?;
    if !removed.status.success() {
        let stderr = String::from_utf8_lossy(&removed.stderr);
        anyhow::bail!(
            "Git refused to remove the managed worktree: {}",
            stderr.trim().chars().take(2048).collect::<String>()
        );
    }
    run.worktree_cleaned = true;
    run.updated_at_unix = state::now_unix()?;
    store.write_run(&run)?;
    run_view_completion("clean", &store, run, None)
}
