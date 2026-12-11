//! Non-interactive and hermetic Git subprocess builders.
//!
//! [`noninteractive_git`] disables system-wide Git configuration and terminal
//! prompts while still allowing the caller's global user configuration (for
//! example, maintainer commit identity or branch-prefix settings).
//! [`hermetic_git`] additionally sets `GIT_CONFIG_GLOBAL=/dev/null` so Git
//! behavior depends solely on repository-local configuration and explicit
//! command-line flags.

use std::path::Path;
use std::process::Command;

use crate::error::ProcError;
use crate::run::{CommandLimits, CommandOutput, run_bounded};

/// Builds `git -C <repo_root>` with `GIT_CONFIG_NOSYSTEM=1` and
/// `GIT_TERMINAL_PROMPT=0`, preserving user global Git configuration.
#[must_use]
pub fn noninteractive_git(repo_root: &Path) -> Command {
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(repo_root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0");
    command
}

/// Builds a hermetic `git -C <repo_root>` command isolated from both system
/// and global Git configuration (`GIT_CONFIG_NOSYSTEM=1`,
/// `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`).
#[must_use]
pub fn hermetic_git(repo_root: &Path) -> Command {
    let mut command = noninteractive_git(repo_root);
    command.env("GIT_CONFIG_GLOBAL", "/dev/null");
    command
}

/// Runs a hermetic Git command (`GIT_CONFIG_GLOBAL=/dev/null`) with
/// [`run_bounded`].
///
/// # Errors
///
/// Returns any [`ProcError`] produced while spawning, timing out, cancelling,
/// or capturing output from `git`.
pub fn run_git_bounded(
    repo_root: &Path,
    args: &[&str],
    limits: &CommandLimits<'_>,
) -> Result<CommandOutput, ProcError> {
    let mut command = hermetic_git(repo_root);
    command.args(args);
    run_bounded(command, limits)
}

/// Runs a non-interactive Git command (preserving user global Git
/// configuration) with [`run_bounded`].
///
/// # Errors
///
/// Returns any [`ProcError`] produced while spawning, timing out, cancelling,
/// or capturing output from `git`.
pub fn run_noninteractive_git_bounded(
    repo_root: &Path,
    args: &[&str],
    limits: &CommandLimits<'_>,
) -> Result<CommandOutput, ProcError> {
    let mut command = noninteractive_git(repo_root);
    command.args(args);
    run_bounded(command, limits)
}
