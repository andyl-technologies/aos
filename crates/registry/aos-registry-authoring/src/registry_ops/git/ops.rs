//! Typed libgit2 operations for registry authoring.
//!
//! Replaces CLI argument-vector dispatch with direct, typed `libgit2` helpers.
//! Every mutating helper enforces the [`aos_registry_client::dry_run`] write
//! barrier before touching repository or working-tree state.

use std::path::Path;

use anyhow::{Context, Result, bail};
use aos_registry_client::dry_run;
use git2::{Repository, Status};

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

/// Resolves a Git revision specifier to its object ID hex string.
pub(in crate::registry_ops) fn rev_parse_oid(dir: &Path, spec: &str) -> Result<String> {
    let repo = open_repo(dir)?;
    let object = repo
        .revparse_single(spec)
        .with_context(|| format!("resolving revision '{spec}'"))?;
    Ok(object.id().to_string())
}

/// Resolves a Git revision specifier to its object ID if it exists.
pub(in crate::registry_ops) fn rev_parse_optional(dir: &Path, spec: &str) -> Result<Option<String>> {
    let repo = open_repo(dir)?;
    Ok(repo
        .revparse_single(spec)
        .ok()
        .map(|object| object.id().to_string()))
}

/// Resolves a Git revision specifier and peels it to its commit OID hex string.
pub(in crate::registry_ops) fn resolve_commit_oid(dir: &Path, spec: &str) -> Result<String> {
    let repo = open_repo(dir)?;
    let object = repo
        .revparse_single(spec)
        .with_context(|| format!("resolving revision '{spec}'"))?;
    let commit = object
        .peel_to_commit()
        .with_context(|| format!("peeling '{spec}' to a commit"))?;
    Ok(commit.id().to_string())
}

/// Reports whether `spec` resolves to a Git object in `dir`.
pub(in crate::registry_ops) fn ref_exists(dir: &Path, spec: &str) -> Result<bool> {
    Ok(rev_parse_optional(dir, spec)?.is_some())
}

/// Returns the shorthand name of the checked-out branch, or `"HEAD"` when detached/unborn.
pub(in crate::registry_ops) fn current_git_branch(dir: &Path) -> Result<String> {
    let repo = open_repo(dir)?;
    Ok(match repo.head() {
        Ok(head) => head.shorthand().unwrap_or("HEAD").to_string(),
        Err(_) => "HEAD".to_string(),
    })
}

/// Returns the short name (`origin/main`) of the current branch's upstream, if set.
pub(in crate::registry_ops) fn upstream_branch(dir: &Path) -> Result<Option<String>> {
    let repo = open_repo(dir)?;
    let Ok(head) = repo.head() else {
        return Ok(None);
    };
    if !head.is_branch() {
        return Ok(None);
    }
    let branch = git2::Branch::wrap(head);
    let Ok(upstream) = branch.upstream() else {
        return Ok(None);
    };
    Ok(upstream.name().ok().flatten().map(ToString::to_string))
}

/// Reports whether `ancestor` is reachable from `descendant` (or equal to it).
pub(in crate::registry_ops) fn is_ancestor(
    dir: &Path,
    ancestor: &str,
    descendant: &str,
) -> Result<bool> {
    let repo = open_repo(dir)?;
    let resolve = |spec: &str| -> Result<git2::Oid> {
        Ok(repo
            .revparse_single(spec)
            .with_context(|| format!("resolving {spec}"))?
            .peel_to_commit()
            .with_context(|| format!("{spec} is not a commit"))?
            .id())
    };
    let ancestor_oid = resolve(ancestor)?;
    let descendant_oid = resolve(descendant)?;
    Ok(ancestor_oid == descendant_oid
        || repo
            .graph_descendant_of(descendant_oid, ancestor_oid)
            .unwrap_or(false))
}

/// Counts commits reachable from any local branch but from no remote-tracking ref.
pub(in crate::registry_ops) fn unpushed_commit_count(dir: &Path) -> Result<u64> {
    let repo = open_repo(dir)?;
    let mut walk = repo.revwalk().context("creating revwalk")?;
    for item in repo
        .branches(Some(git2::BranchType::Local))
        .context("listing branches")?
    {
        let (branch, _) = item?;
        if let Some(oid) = branch.get().target() {
            let _ = walk.push(oid);
        }
    }
    for reference in repo
        .references_glob("refs/remotes/**")
        .context("listing remote refs")?
    {
        if let Some(oid) = reference?.target() {
            let _ = walk.hide(oid);
        }
    }
    let count = walk.filter_map(std::result::Result::ok).count();
    Ok(u64::try_from(count).unwrap_or(u64::MAX))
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

/// Lists all tag names in the repository.
pub(in crate::registry_ops) fn tag_names(dir: &Path) -> Result<Vec<String>> {
    let repo = open_repo(dir)?;
    let names = repo.tag_names(None).context("listing tags")?;
    Ok(names
        .iter()
        .flatten()
        .flatten()
        .map(ToString::to_string)
        .collect())
}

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

/// Points `refname` directly at the object resolved by `target_spec`.
pub(in crate::registry_ops) fn update_ref(
    dir: &Path,
    refname: &str,
    target_spec: &str,
) -> Result<()> {
    dry_run::refuse_mutation("update a git reference")?;
    let repo = open_repo(dir)?;
    let target = repo
        .revparse_single(target_spec)
        .with_context(|| format!("resolving {target_spec}"))?
        .id();
    repo.reference(refname, target, true, "apr update-ref")
        .with_context(|| format!("updating ref {refname}"))?;
    Ok(())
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

/// Lists references under any of `prefixes`, sorted ascending by full refname.
pub(in crate::registry_ops) fn list_refs(dir: &Path, prefixes: &[&str]) -> Result<Vec<RefEntry>> {
    let repo = open_repo(dir)?;
    let mut entries = Vec::new();
    for reference in repo.references().context("listing references")? {
        let reference = reference?;
        let Ok(name) = reference.name() else {
            continue;
        };
        let under_prefix = prefixes.iter().any(|pattern| {
            let prefix = pattern.trim_end_matches('/');
            name == prefix || name.starts_with(&format!("{prefix}/"))
        });
        if !under_prefix {
            continue;
        }
        let Some(oid) = reference
            .target()
            .or_else(|| reference.resolve().ok().and_then(|resolved| resolved.target()))
        else {
            continue;
        };
        // git shortens `refs/remotes/<remote>/HEAD` to just `<remote>`;
        // git2's `shorthand` keeps the trailing `/HEAD`.
        let short_name = name
            .strip_prefix("refs/remotes/")
            .and_then(|rest| rest.strip_suffix("/HEAD"))
            .unwrap_or_else(|| reference.shorthand().unwrap_or(name))
            .to_string();
        let subject = ref_subject(&repo, oid);
        entries.push(RefEntry {
            refname: name.to_string(),
            short_name,
            oid: oid.to_string(),
            subject,
        });
    }
    entries.sort_by(|a, b| a.refname.cmp(&b.refname));
    Ok(entries)
}

/// Extracts the first line of the commit or annotated tag message at `oid`.
fn ref_subject(repo: &Repository, oid: git2::Oid) -> String {
    let Ok(object) = repo.find_object(oid, None) else {
        return String::new();
    };
    if let Some(tag) = object.as_tag() {
        return first_line(tag.message().ok().flatten());
    }
    match object.peel_to_commit() {
        Ok(commit) => first_line(commit.message().ok()),
        Err(_) => String::new(),
    }
}

/// Returns the trimmed first line of an optional message.
fn first_line(message: Option<&str>) -> String {
    message
        .unwrap_or_default()
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_string()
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
