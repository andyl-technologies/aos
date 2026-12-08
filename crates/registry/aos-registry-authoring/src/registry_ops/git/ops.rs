//! Typed libgit2 operations for registry authoring.
//!
//! Replaces CLI argument-vector dispatch with direct, typed `libgit2` helpers.
//! Every mutating helper enforces the [`aos_registry_client::dry_run`] write
//! barrier before touching repository or working-tree state.

mod branch;
mod refs;
mod worktree;

use std::path::Path;

use anyhow::{Context, Result};
use aos_registry_client::dry_run;
use git2::Repository;

pub(in crate::registry_ops) use branch::{
    add_remote, create_branch, delete_branch, fetch_refspecs, list_branches, merge_branch,
    pull_origin, push_branch, remote_names, remote_url, switch_branch,
};
pub(in crate::registry_ops) use refs::{
    current_git_branch, is_ancestor, list_refs, ref_exists, resolve_commit_oid, rev_parse_oid,
    rev_parse_optional, tag_names, unpushed_commit_count, update_ref, upstream_branch,
};
pub(in crate::registry_ops) use worktree::{
    commit_index_unsigned, diff_name_status, diff_text, index_files_with_prefix, log_commits,
    read_tree_or_index_blob, reset_worktree_to_tree, stage_paths, staged_changed_paths,
    status_entries, tree_files_with_prefix, untracked_files,
};

/// One entry in a working-tree status report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::registry_ops) struct StatusEntry {
    /// Index-vs-HEAD status indicator (` `, `A`, `M`, `D`, `R`, `T`, or `?`).
    pub index: char,
    /// Worktree-vs-index status indicator (` `, `M`, `D`, `R`, `T`, or `?`).
    pub worktree: char,
    /// Repository-relative file path.
    pub path: String,
}

impl StatusEntry {
    /// Formats the entry as a two-character short status line (`XY path`).
    pub(in crate::registry_ops) fn short_line(&self) -> String {
        format!("{}{} {}", self.index, self.worktree, self.path)
    }
}

/// One changed path in a name-status diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::registry_ops) struct DiffNameStatus {
    /// Single-letter Git delta status (`A`, `D`, `M`, `R`, `C`, or `T`).
    pub status: char,
    /// Repository-relative path of the changed file.
    pub path: String,
}

/// Metadata extracted from one commit during a revision walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::registry_ops) struct CommitRecord {
    /// Full hexadecimal commit object ID.
    pub hash: String,
    /// Abbreviated hexadecimal commit object ID.
    pub short_hash: String,
    /// First line of the commit message.
    pub subject: String,
    /// Full commit message body.
    pub message: String,
    /// Commit timestamp in Unix seconds.
    pub timestamp: u64,
}

/// One Git reference returned by [`list_refs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::registry_ops) struct RefEntry {
    /// Full reference name (for example `refs/heads/stable`).
    pub refname: String,
    /// Shortened display name (for example `stable` or `origin`).
    pub short_name: String,
    /// Resolved target object ID as hex.
    pub oid: String,
    /// First line of the pointed-to commit or annotated tag message.
    pub subject: String,
}

/// One local or remote branch entry returned by [`list_branches`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::registry_ops) struct BranchEntry {
    /// Branch shorthand name.
    pub name: String,
    /// Whether this branch is currently checked out as `HEAD`.
    pub is_head: bool,
}

/// Opens the Git repository at `dir` (or discovers an enclosing repository).
pub(in crate::registry_ops) fn open_repo(dir: &Path) -> Result<Repository> {
    Repository::open(dir)
        .or_else(|_| Repository::discover(dir))
        .with_context(|| format!("opening git repository at {}", dir.display()))
}

/// Resolves a lenient commit identity from repo config, env vars, or a default.
fn commit_identity_lenient(repo: &Repository) -> Result<git2::Signature<'static>> {
    if let Ok(sig) = repo.signature() {
        return Ok(sig);
    }
    let name = std::env::var("GIT_AUTHOR_NAME")
        .or_else(|_| std::env::var("GIT_COMMITTER_NAME"))
        .unwrap_or_else(|_| "AOS Registry".to_string());
    let email = std::env::var("GIT_AUTHOR_EMAIL")
        .or_else(|_| std::env::var("GIT_COMMITTER_EMAIL"))
        .unwrap_or_else(|_| "registry@localhost".to_string());
    git2::Signature::now(&name, &email).context("building commit identity")
}

/// Initializes a new Git repository at `dir`.
pub(in crate::registry_ops) fn init_repo(
    dir: &Path,
    sha256: bool,
    bare: bool,
    initial_branch: Option<&str>,
) -> Result<()> {
    dry_run::refuse_mutation("initialize a git repository")?;
    let mut opts = git2::RepositoryInitOptions::new();
    opts.bare(bare);
    if sha256 {
        opts.object_format(git2::ObjectFormat::Sha256);
    }
    if let Some(branch) = initial_branch {
        opts.initial_head(&format!("refs/heads/{branch}"));
    }
    Repository::init_opts(dir, &opts)
        .with_context(|| format!("initializing git repository at {}", dir.display()))?;
    Ok(())
}

/// Points `HEAD` symbolically at `target` (for example `refs/heads/stable`).
pub(in crate::registry_ops) fn set_head_symbolic(dir: &Path, target: &str) -> Result<()> {
    dry_run::refuse_mutation("update HEAD symbolic ref")?;
    open_repo(dir)?
        .set_head(target)
        .with_context(|| format!("setting HEAD to {target}"))?;
    Ok(())
}

/// Reports whether `dir` is inside a non-bare Git working tree.
pub(in crate::registry_ops) fn is_inside_work_tree(dir: &Path) -> bool {
    open_repo(dir).is_ok_and(|repo| !repo.is_bare())
}

/// Reports whether the repository at `dir` is bare.
pub(in crate::registry_ops) fn is_bare_repo(dir: &Path) -> Result<bool> {
    Ok(open_repo(dir)?.is_bare())
}

/// Reads a Git configuration value from `dir`'s repository config.
pub(in crate::registry_ops) fn config_get(dir: &Path, key: &str) -> Result<Option<String>> {
    let repo = open_repo(dir)?;
    let config = repo.config().context("opening git config")?;
    Ok(config.get_string(key).ok())
}

/// Sets a Git configuration value in `dir`'s repository config.
pub(in crate::registry_ops) fn config_set(dir: &Path, key: &str, value: &str) -> Result<()> {
    dry_run::refuse_mutation("modify git configuration")?;
    let repo = open_repo(dir)?;
    let mut config = repo.config().context("opening git config")?;
    config
        .set_str(key, value)
        .with_context(|| format!("setting git config {key}"))?;
    Ok(())
}
