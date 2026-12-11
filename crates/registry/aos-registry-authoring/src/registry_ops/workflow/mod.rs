//! Registry status, changes, branches, commits, and remote synchronization.
//!
//! Submodules separate the producer git workflow by responsibility:
//! - [`workspace`] for `diff`, `status`, `commit`, and `log`;
//! - [`branch`] for `apr branch` subcommands and JSON branch listings;
//! - [`change`] for `apr change` draft-review and promotion commands;
//! - [`remote`] for `push`, `pull`, and `merge`.

mod branch;
mod change;
mod remote;
mod workspace;

pub(in crate::registry_ops) use crate::registry_ops::git::current_git_branch;

pub(in crate::registry_ops) use branch::git_branch_entries;
pub use branch::run_branch;
pub use change::run_change;
pub use remote::{merge, pull, push};
pub use workspace::{commit_changes, diff, log, status};

#[cfg(test)]
use workspace::{git_ref_exists, remote_diff_base};

#[cfg(test)]
mod tests;
