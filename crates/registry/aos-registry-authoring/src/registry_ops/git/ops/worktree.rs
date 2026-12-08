//! Working-tree status, staging, commits, tree/index inspection, diffs, and logs.

use std::path::Path;

use anyhow::{Context, Result};
use aos_registry_client::dry_run;
use git2::{Repository, Status};

use super::{CommitRecord, DiffNameStatus, StatusEntry, commit_identity_lenient, open_repo};

/// Stages additions, modifications, and deletions matching `specs` (or all paths when empty/`["."]`).
pub(in crate::registry_ops) fn stage_paths(dir: &Path, specs: &[&str]) -> Result<()> {
    dry_run::refuse_mutation("stage files in git index")?;
    let repo = open_repo(dir)?;
    let mut index = repo.index().context("opening index")?;
    let effective: Vec<&str> = if specs.is_empty() || specs == ["."] {
        vec!["*"]
    } else {
        specs.to_vec()
    };
    index
        .add_all(effective.iter(), git2::IndexAddOption::DEFAULT, None)
        .context("staging changes")?;
    index.write().context("writing index")?;
    Ok(())
}

/// Creates an unsigned commit from the current index and advances `HEAD`.
pub(in crate::registry_ops) fn commit_index_unsigned(dir: &Path, message: &str) -> Result<String> {
    dry_run::refuse_mutation("commit to the registry")?;
    let repo = open_repo(dir)?;
    let mut index = repo.index().context("opening index")?;
    let tree_oid = index.write_tree().context("writing tree")?;
    let tree = repo.find_tree(tree_oid).context("reading tree")?;
    let sig = commit_identity_lenient(&repo)?;
    let parents = match repo.head() {
        Ok(head) => vec![head.peel_to_commit().context("reading HEAD commit")?],
        Err(_) => Vec::new(),
    };
    let parent_refs: Vec<&git2::Commit> = parents.iter().collect();
    let oid = repo
        .commit(Some("HEAD"), &sig, &sig, message, &tree, &parent_refs)
        .context("creating commit")?;
    Ok(oid.to_string())
}

/// Resets both the working tree and index to `treeish`, removing untracked files.
pub(in crate::registry_ops) fn reset_worktree_to_tree(dir: &Path, treeish: &str) -> Result<()> {
    dry_run::refuse_mutation("reset working tree and index")?;
    let repo = open_repo(dir)?;
    let tree = repo
        .revparse_single(treeish)
        .with_context(|| format!("resolving {treeish}"))?
        .peel_to_tree()
        .with_context(|| format!("{treeish} is not a tree"))?;
    let mut checkout = git2::build::CheckoutBuilder::new();
    checkout.force().remove_untracked(true);
    repo.checkout_tree(tree.as_object(), Some(&mut checkout))
        .context("resetting working tree to tree")?;
    let mut index = repo.index().context("opening index")?;
    index.read_tree(&tree).context("reading tree into index")?;
    index.write().context("writing index")?;
    Ok(())
}

/// Maps a libgit2 [`Status`] to a two-character `(index, worktree)` code.
fn status_code(status: Status) -> (char, char) {
    if status.contains(Status::WT_NEW) && !status.intersects(Status::INDEX_NEW) {
        return ('?', '?');
    }
    let index = if status.contains(Status::INDEX_NEW) {
        'A'
    } else if status.contains(Status::INDEX_MODIFIED) {
        'M'
    } else if status.contains(Status::INDEX_DELETED) {
        'D'
    } else if status.contains(Status::INDEX_RENAMED) {
        'R'
    } else if status.contains(Status::INDEX_TYPECHANGE) {
        'T'
    } else {
        ' '
    };
    let worktree = if status.contains(Status::WT_MODIFIED) {
        'M'
    } else if status.contains(Status::WT_DELETED) {
        'D'
    } else if status.contains(Status::WT_RENAMED) {
        'R'
    } else if status.contains(Status::WT_TYPECHANGE) {
        'T'
    } else {
        ' '
    };
    (index, worktree)
}

/// Lists all dirty and untracked entries in the working tree.
pub(in crate::registry_ops) fn status_entries(dir: &Path) -> Result<Vec<StatusEntry>> {
    let repo = open_repo(dir)?;
    let mut opts = git2::StatusOptions::new();
    opts.include_untracked(true).recurse_untracked_dirs(true);
    let statuses = repo.statuses(Some(&mut opts)).context("computing status")?;
    let mut out = Vec::new();
    for entry in statuses.iter() {
        let (index, worktree) = status_code(entry.status());
        let path = entry.path().unwrap_or("").to_string();
        out.push(StatusEntry {
            index,
            worktree,
            path,
        });
    }
    Ok(out)
}

/// Lists untracked, non-ignored files in the working tree.
pub(in crate::registry_ops) fn untracked_files(dir: &Path) -> Result<Vec<String>> {
    let repo = open_repo(dir)?;
    let mut opts = git2::StatusOptions::new();
    opts.include_untracked(true)
        .recurse_untracked_dirs(true)
        .include_ignored(false);
    let statuses = repo
        .statuses(Some(&mut opts))
        .context("listing untracked files")?;
    let mut out = Vec::new();
    for entry in statuses.iter() {
        if entry.status().contains(Status::WT_NEW)
            && let Ok(path) = entry.path()
        {
            out.push(path.to_string());
        }
    }
    Ok(out)
}

/// Lists tracked index paths whose path starts with `prefix`.
pub(in crate::registry_ops) fn index_files_with_prefix(
    dir: &Path,
    prefix: &str,
) -> Result<Vec<String>> {
    let repo = open_repo(dir)?;
    let index = repo.index().context("opening index")?;
    let mut out = Vec::new();
    for entry in index.iter() {
        let path = String::from_utf8_lossy(&entry.path);
        if path.starts_with(prefix) {
            out.push(path.into_owned());
        }
    }
    Ok(out)
}

/// Lists blob paths under `treeish` starting with `prefix`, or empty when `treeish` does not resolve.
pub(in crate::registry_ops) fn tree_files_with_prefix(
    dir: &Path,
    treeish: &str,
    prefix: &str,
) -> Result<Vec<String>> {
    let repo = open_repo(dir)?;
    let Ok(object) = repo.revparse_single(treeish) else {
        return Ok(Vec::new());
    };
    let tree = object
        .peel_to_tree()
        .with_context(|| format!("{treeish} has no tree"))?;
    let mut paths = Vec::new();
    tree.walk(git2::TreeWalkMode::PreOrder, |root, entry| {
        if entry.kind() == Some(git2::ObjectType::Blob)
            && let Ok(name) = entry.name()
        {
            let full = format!("{root}{name}");
            if full.starts_with(prefix) {
                paths.push(full);
            }
        }
        git2::TreeWalkResult::Ok
    })
    .context("walking tree")?;
    Ok(paths)
}

/// Reads a blob from the stage-0 index (when `treeish` is empty) or from `treeish:path`.
pub(in crate::registry_ops) fn read_tree_or_index_blob(
    dir: &Path,
    treeish: &str,
    path: &str,
) -> Result<Option<Vec<u8>>> {
    let repo = open_repo(dir)?;
    if treeish.is_empty() {
        let index = repo.index().context("opening index")?;
        return match index.get_path(Path::new(path), 0) {
            Some(entry) => {
                let odb = repo.odb().context("opening object database")?;
                let raw = odb.read(entry.id).context("reading staged object")?;
                Ok(Some(raw.data().to_vec()))
            }
            None => Ok(None),
        };
    }

    let spec = format!("{treeish}:{path}");
    match repo.revparse_single(&spec) {
        Ok(object) => {
            let odb = repo.odb().context("opening object database")?;
            let raw = odb.read(object.id()).context("reading object")?;
            Ok(Some(raw.data().to_vec()))
        }
        Err(_) => Ok(None),
    }
}

/// Lists repository-relative paths staged in the index relative to `HEAD`.
pub(in crate::registry_ops) fn staged_changed_paths(dir: &Path) -> Result<Vec<String>> {
    let repo = open_repo(dir)?;
    let head_tree = repo.head().ok().and_then(|head| head.peel_to_tree().ok());
    let mut opts = git2::DiffOptions::new();
    let diff = repo
        .diff_tree_to_index(head_tree.as_ref(), None, Some(&mut opts))
        .context("diffing index against HEAD")?;
    let mut paths = Vec::new();
    diff.foreach(
        &mut |delta, _| {
            if let Some(path) = delta.new_file().path().and_then(|p| p.to_str()) {
                paths.push(path.to_string());
            }
            true
        },
        None,
        None,
        None,
    )
    .context("walking staged diff")?;
    Ok(paths)
}

/// Builds a libgit2 [`git2::Diff`] for `range` (`base..head`) or index-to-workdir when `None`.
fn compute_diff<'a>(repo: &'a Repository, range: Option<(&str, &str)>) -> Result<git2::Diff<'a>> {
    let mut diff_opts = git2::DiffOptions::new();
    match range {
        Some((base_spec, head_spec)) => {
            let base = repo
                .revparse_single(base_spec)
                .with_context(|| format!("resolving {base_spec}"))?
                .peel_to_tree()
                .with_context(|| format!("{base_spec} has no tree"))?;
            let head = repo
                .revparse_single(head_spec)
                .with_context(|| format!("resolving {head_spec}"))?
                .peel_to_tree()
                .with_context(|| format!("{head_spec} has no tree"))?;
            repo.diff_tree_to_tree(Some(&base), Some(&head), Some(&mut diff_opts))
                .context("diffing two trees")
        }
        None => repo
            .diff_index_to_workdir(None, Some(&mut diff_opts))
            .context("diffing worktree"),
    }
}

/// Renders a unified patch or `--stat` summary for `range` (or worktree when `None`).
pub(in crate::registry_ops) fn diff_text(
    dir: &Path,
    range: Option<(&str, &str)>,
    stat: bool,
) -> Result<String> {
    let repo = open_repo(dir)?;
    let diff = compute_diff(&repo, range)?;
    if stat {
        let stats = diff.stats().context("computing diff stats")?;
        let buf = stats
            .to_buf(git2::DiffStatsFormat::FULL, 80)
            .context("formatting diff stats")?;
        return Ok(String::from_utf8_lossy(&buf).trim().to_string());
    }

    let mut patch = Vec::new();
    diff.print(git2::DiffFormat::Patch, |_, _, line| {
        if matches!(line.origin(), '+' | '-' | ' ') {
            patch.push(line.origin() as u8);
        }
        patch.extend_from_slice(line.content());
        true
    })
    .context("printing diff")?;
    Ok(String::from_utf8_lossy(&patch).trim().to_string())
}

/// Lists changed files and single-letter statuses for `range` (or worktree when `None`).
pub(in crate::registry_ops) fn diff_name_status(
    dir: &Path,
    range: Option<(&str, &str)>,
) -> Result<Vec<DiffNameStatus>> {
    let repo = open_repo(dir)?;
    let diff = compute_diff(&repo, range)?;
    let mut entries = Vec::new();
    diff.foreach(
        &mut |delta, _| {
            let status = match delta.status() {
                git2::Delta::Added => 'A',
                git2::Delta::Deleted => 'D',
                git2::Delta::Modified => 'M',
                git2::Delta::Renamed => 'R',
                git2::Delta::Copied => 'C',
                git2::Delta::Typechange => 'T',
                _ => 'M',
            };
            if let Some(path) = delta.new_file().path().and_then(|p| p.to_str()) {
                entries.push(DiffNameStatus {
                    status,
                    path: path.to_string(),
                });
            }
            true
        },
        None,
        None,
        None,
    )
    .context("walking diff")?;
    Ok(entries)
}

/// Walks commits from `rev` (or `HEAD`), optionally filtered by `path` and capped at `limit`.
pub(in crate::registry_ops) fn log_commits(
    dir: &Path,
    rev: Option<&str>,
    path: Option<&str>,
    limit: Option<usize>,
) -> Result<Vec<CommitRecord>> {
    let repo = open_repo(dir)?;
    let mut walk = repo.revwalk().context("creating revwalk")?;
    match rev {
        None => {
            if walk.push_head().is_err() {
                return Ok(Vec::new());
            }
        }
        Some(spec) => {
            let commit = repo
                .revparse_single(spec)
                .with_context(|| format!("resolving {spec}"))?
                .peel_to_commit()
                .with_context(|| format!("{spec} is not a commit"))?;
            walk.push(commit.id()).context("seeding revwalk")?;
        }
    }

    let mut records = Vec::new();
    for oid in walk {
        if limit.is_some_and(|max| records.len() >= max) {
            break;
        }
        let oid = oid?;
        let commit = repo.find_commit(oid).context("reading commit")?;
        if let Some(filter_path) = path
            && !commit_touches_path(&repo, &commit, filter_path)?
        {
            continue;
        }
        let hash = commit.id().to_string();
        let short_hash = commit
            .as_object()
            .short_id()
            .ok()
            .and_then(|buf| buf.as_str().ok().map(ToString::to_string))
            .unwrap_or_else(|| hash.clone());
        let subject = commit.summary().ok().flatten().unwrap_or("").to_string();
        let message = commit.message().ok().unwrap_or("").to_string();
        let timestamp = u64::try_from(commit.time().seconds()).unwrap_or_default();
        records.push(CommitRecord {
            hash,
            short_hash,
            subject,
            message,
            timestamp,
        });
    }
    Ok(records)
}

/// Reports whether `commit` changed `path` relative to its first parent.
fn commit_touches_path(repo: &Repository, commit: &git2::Commit<'_>, path: &str) -> Result<bool> {
    let tree = commit.tree().context("reading commit tree")?;
    let parent_tree = match commit.parent(0) {
        Ok(parent) => Some(parent.tree().context("reading parent tree")?),
        Err(_) => None,
    };
    let mut opts = git2::DiffOptions::new();
    opts.pathspec(path);
    let diff = repo
        .diff_tree_to_tree(parent_tree.as_ref(), Some(&tree), Some(&mut opts))
        .context("diffing commit against parent")?;
    Ok(diff.deltas().len() > 0)
}
