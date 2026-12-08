//! Branch lifecycle, merging, remote management, and fetch/push/pull helpers.

use std::path::Path;

use anyhow::{Context, Result, bail};
use aos_registry_client::dry_run;

use super::{BranchEntry, commit_identity_lenient, open_repo};

/// Lists all configured remote names in the repository.
pub(in crate::registry_ops) fn remote_names(dir: &Path) -> Result<Vec<String>> {
    let repo = open_repo(dir)?;
    let remotes = repo.remotes().context("listing remotes")?;
    Ok(remotes
        .iter()
        .flatten()
        .flatten()
        .map(ToString::to_string)
        .collect())
}

/// Returns the URL of remote `name`, or `None` when no such remote exists.
pub(in crate::registry_ops) fn remote_url(dir: &Path, name: &str) -> Result<Option<String>> {
    let repo = open_repo(dir)?;
    Ok(repo
        .find_remote(name)
        .ok()
        .map(|remote| remote.url().unwrap_or("").to_string()))
}

/// Adds a named remote pointing at `url`.
pub(in crate::registry_ops) fn add_remote(dir: &Path, name: &str, url: &str) -> Result<()> {
    dry_run::refuse_mutation("add a git remote")?;
    open_repo(dir)?
        .remote(name, url)
        .with_context(|| format!("adding remote {name}"))?;
    Ok(())
}

/// Lists local (and optionally remote-tracking) branches in the repository.
pub(in crate::registry_ops) fn list_branches(
    dir: &Path,
    include_remote: bool,
) -> Result<Vec<BranchEntry>> {
    let repo = open_repo(dir)?;
    let filter = (!include_remote).then_some(git2::BranchType::Local);
    let mut out = Vec::new();
    for item in repo.branches(filter).context("listing branches")? {
        let (branch, _) = item?;
        if let Some(name) = branch.name().ok().flatten() {
            out.push(BranchEntry {
                name: name.to_string(),
                is_head: branch.is_head(),
            });
        }
    }
    Ok(out)
}

/// Creates a new local branch at `HEAD`.
pub(in crate::registry_ops) fn create_branch(dir: &Path, name: &str) -> Result<()> {
    dry_run::refuse_mutation("create a git branch")?;
    let repo = open_repo(dir)?;
    let head = repo
        .head()
        .context("resolving HEAD")?
        .peel_to_commit()
        .context("reading HEAD commit")?;
    repo.branch(name, &head, false)
        .with_context(|| format!("creating branch {name}"))?;
    Ok(())
}

/// Checks out an existing local branch and updates `HEAD`.
pub(in crate::registry_ops) fn switch_branch(dir: &Path, name: &str) -> Result<()> {
    dry_run::refuse_mutation("switch git branches")?;
    let repo = open_repo(dir)?;
    let refname = format!("refs/heads/{name}");
    let object = repo
        .revparse_single(&refname)
        .with_context(|| format!("resolving branch {name}"))?;
    repo.checkout_tree(&object, None)
        .with_context(|| format!("checking out {name}"))?;
    repo.set_head(&refname)
        .with_context(|| format!("switching HEAD to {name}"))?;
    Ok(())
}

/// Deletes a local branch, refusing unmerged branches unless `force` is true.
pub(in crate::registry_ops) fn delete_branch(dir: &Path, name: &str, force: bool) -> Result<()> {
    dry_run::refuse_mutation("delete a git branch")?;
    let repo = open_repo(dir)?;
    let mut branch = repo
        .find_branch(name, git2::BranchType::Local)
        .with_context(|| format!("finding branch {name}"))?;
    if !force {
        let branch_oid = branch
            .get()
            .peel_to_commit()
            .with_context(|| format!("reading branch {name} tip"))?
            .id();
        let head_oid = repo
            .head()
            .context("resolving HEAD")?
            .peel_to_commit()
            .context("reading HEAD commit")?
            .id();
        let merged = branch_oid == head_oid
            || repo
                .graph_descendant_of(head_oid, branch_oid)
                .unwrap_or(false);
        if !merged {
            bail!("the branch '{name}' is not fully merged");
        }
    }
    branch
        .delete()
        .with_context(|| format!("deleting branch {name}"))?;
    Ok(())
}

/// Merges `name` into the current branch, supporting `--no-ff` and `--squash`.
pub(in crate::registry_ops) fn merge_branch(
    dir: &Path,
    name: &str,
    no_ff: bool,
    squash: bool,
) -> Result<String> {
    dry_run::refuse_mutation("merge a git branch")?;
    let repo = open_repo(dir)?;
    let their_commit = repo
        .revparse_single(name)
        .with_context(|| format!("resolving {name}"))?
        .peel_to_commit()
        .context("merge source is not a commit")?;
    let their_annotated = repo
        .find_annotated_commit(their_commit.id())
        .context("annotating merge source")?;
    let (analysis, _) = repo
        .merge_analysis(&[&their_annotated])
        .context("merge analysis")?;

    let head = repo.head().context("resolving HEAD")?;
    let head_commit = head.peel_to_commit().context("reading HEAD commit")?;

    if analysis.is_up_to_date() {
        return Ok("Already up to date.".to_string());
    }
    if analysis.is_fast_forward() && !no_ff && !squash {
        let refname = head.name().context("HEAD has no name")?.to_string();
        repo.reference(&refname, their_commit.id(), true, "apr merge ff")
            .context("fast-forwarding")?;
        let object = repo
            .find_object(their_commit.id(), None)
            .context("merge target")?;
        // Force the working tree/index to the fast-forward target after
        // advancing HEAD so git2's SAFE checkout does not skip updated files.
        let mut checkout = git2::build::CheckoutBuilder::new();
        checkout.force();
        repo.checkout_tree(&object, Some(&mut checkout))
            .context("checking out merge result")?;
        return Ok("Fast-forward".to_string());
    }

    let mut their_tree_index = repo
        .merge_commits(&head_commit, &their_commit, None)
        .context("merging commits")?;
    if their_tree_index.has_conflicts() {
        bail!("merge has conflicts");
    }
    let tree_oid = their_tree_index
        .write_tree_to(&repo)
        .context("writing merged tree")?;
    let tree = repo.find_tree(tree_oid).context("reading merged tree")?;
    let merged = repo
        .find_object(tree_oid, None)
        .context("merge tree object")?;
    repo.checkout_tree(&merged, None)
        .context("checking out merged tree")?;

    if squash {
        let mut index = repo.index().context("opening index")?;
        index
            .read_tree(&tree)
            .context("reading merged tree into index")?;
        index.write().context("writing index")?;
        return Ok("Squash commit -- not updating HEAD".to_string());
    }

    let sig = commit_identity_lenient(&repo)?;
    let message = format!("Merge branch '{name}'");
    repo.commit(
        Some("HEAD"),
        &sig,
        &sig,
        &message,
        &tree,
        &[&head_commit, &their_commit],
    )
    .context("creating merge commit")?;
    Ok("Merge made by the 'recursive' strategy.".to_string())
}

/// Fetches `refspecs` from `remote_name` without modifying local branches or worktree.
///
/// Allowed during `--dry-run` previews because it only fetches objects and
/// updates remote-tracking/draft refs needed to compute diffs.
pub(in crate::registry_ops) fn fetch_refspecs(
    dir: &Path,
    remote_name: &str,
    refspecs: &[&str],
) -> Result<()> {
    let repo = open_repo(dir)?;
    let mut remote = repo
        .find_remote(remote_name)
        .with_context(|| format!("finding remote {remote_name}"))?;
    let mut callbacks = git2::RemoteCallbacks::new();
    callbacks.credentials(aos_registry_client::registry::repo::credentials);
    let mut fetch_opts = git2::FetchOptions::new();
    fetch_opts.remote_callbacks(callbacks);
    remote
        .fetch(refspecs, Some(&mut fetch_opts), None)
        .with_context(|| format!("fetching from remote {remote_name}"))?;
    Ok(())
}

/// Pushes `branch` (or the current branch) to `remote_name`.
pub(in crate::registry_ops) fn push_branch(
    dir: &Path,
    remote_name: &str,
    branch: Option<&str>,
    force: bool,
) -> Result<()> {
    dry_run::refuse_mutation("push to a git remote")?;
    let repo = open_repo(dir)?;
    let branch_name = match branch {
        Some(name) => name.to_string(),
        None => repo
            .head()
            .context("resolving HEAD")?
            .shorthand()
            .context("HEAD is not a branch")?
            .to_string(),
    };
    let prefix = if force { "+" } else { "" };
    let refspec = format!("{prefix}refs/heads/{branch_name}:refs/heads/{branch_name}");

    let mut remote = repo
        .find_remote(remote_name)
        .with_context(|| format!("finding remote {remote_name}"))?;
    let mut callbacks = git2::RemoteCallbacks::new();
    callbacks.credentials(aos_registry_client::registry::repo::credentials);
    let mut opts = git2::PushOptions::new();
    opts.remote_callbacks(callbacks);
    remote
        .push(&[refspec.as_str()], Some(&mut opts))
        .with_context(|| format!("pushing {branch_name} to {remote_name}"))?;
    Ok(())
}

/// Pulls from `origin` into the current branch, rebasing when `rebase` is true.
pub(in crate::registry_ops) fn pull_origin(dir: &Path, rebase: bool) -> Result<String> {
    dry_run::refuse_mutation("pull from a git remote")?;
    let repo = open_repo(dir)?;
    let mut remote = repo
        .find_remote("origin")
        .context("finding remote origin")?;
    let mut callbacks = git2::RemoteCallbacks::new();
    callbacks.credentials(aos_registry_client::registry::repo::credentials);
    let mut fetch_opts = git2::FetchOptions::new();
    fetch_opts.remote_callbacks(callbacks);
    let empty: [&str; 0] = [];
    remote
        .fetch(&empty, Some(&mut fetch_opts), None)
        .context("fetching from origin")?;

    let fetch_head = repo
        .find_reference("FETCH_HEAD")
        .context("reading FETCH_HEAD")?;
    let fetched = repo
        .reference_to_annotated_commit(&fetch_head)
        .context("annotating FETCH_HEAD")?;
    let (analysis, _) = repo.merge_analysis(&[&fetched]).context("merge analysis")?;

    if analysis.is_up_to_date() {
        return Ok("Already up to date.".to_string());
    }
    if analysis.is_fast_forward() {
        let mut head = repo.head().context("resolving HEAD")?;
        let refname = head.name().context("HEAD has no name")?.to_string();
        head.set_target(fetched.id(), "apr pull ff")
            .with_context(|| format!("fast-forwarding {refname}"))?;
        repo.set_head(&refname).context("updating HEAD")?;
        repo.checkout_head(Some(git2::build::CheckoutBuilder::new().force()))
            .context("checking out pulled tree")?;
        return Ok("Fast-forward".to_string());
    }

    let sig = commit_identity_lenient(&repo)?;
    if rebase {
        let head_ann = {
            let head = repo.head().context("resolving HEAD")?;
            repo.reference_to_annotated_commit(&head)
                .context("annotating HEAD")?
        };
        let mut rb = repo
            .rebase(Some(&head_ann), Some(&fetched), None, None)
            .context("starting rebase")?;
        while let Some(op) = rb.next() {
            op.context("rebase operation")?;
            if repo.index().context("rebase index")?.has_conflicts() {
                let _ = rb.abort();
                bail!("pull --rebase has conflicts");
            }
            rb.commit(None, &sig, None)
                .context("committing rebased change")?;
        }
        rb.finish(None).context("finishing rebase")?;
        return Ok("Rebased".to_string());
    }

    let head_commit = repo
        .head()
        .context("HEAD")?
        .peel_to_commit()
        .context("HEAD commit")?;
    let their_commit = repo.find_commit(fetched.id()).context("fetched commit")?;
    let mut merged = repo
        .merge_commits(&head_commit, &their_commit, None)
        .context("merging")?;
    if merged.has_conflicts() {
        bail!("pull merge has conflicts");
    }
    let tree_oid = merged.write_tree_to(&repo).context("writing merged tree")?;
    let tree = repo.find_tree(tree_oid).context("merged tree")?;
    repo.commit(
        Some("HEAD"),
        &sig,
        &sig,
        "Merge remote-tracking branch 'origin'",
        &tree,
        &[&head_commit, &their_commit],
    )
    .context("merge commit")?;
    let merged_obj = repo.find_object(tree_oid, None).context("merged object")?;
    let mut checkout = git2::build::CheckoutBuilder::new();
    checkout.force();
    repo.checkout_tree(&merged_obj, Some(&mut checkout))
        .context("checking out merge")?;
    Ok("Merge made by the 'recursive' strategy.".to_string())
}
