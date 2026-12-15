//! git2-backed SHA-256 repository operations for the apm/apr registry.
//!
//! This module is the single seam between the registry code and libgit2. It
//! replaces the historical shell-outs to the `git` CLI: local object and ref
//! access, the `git://` and `ssh://` smart-transport fetch, tag resolution,
//! fast-forward checks, and tree extraction all run through libgit2 (built
//! with `-DEXPERIMENTAL_SHA256=ON`). The registry is SHA-256-only, so every
//! repository this module opens or creates uses the SHA-256 object format.
//!
//! libgit2 speaks only the *smart* HTTP protocol, but AOS registries are
//! served as a static *dumb*-HTTP(S) object tree; that transport lives in the
//! sibling [`crate::registry::dumb_http`] module and is dispatched from
//! [`fetch`] by URL scheme.
//!
//! # Blocking and async
//!
//! libgit2 is synchronous. Each public function here is `async` only as a
//! convenience for the (async) registry call sites: the libgit2 work runs on a
//! [`tokio::task::spawn_blocking`] worker so it never stalls the runtime. A
//! fresh [`git2::Repository`] handle is opened per operation, keeping the
//! non-`Send` handle confined to one blocking closure. Catalog and artifact
//! batches share a handle so pack indexes and decoded objects stay cached.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use aos_transfer::progress::TransferProgress;

use crate::registry::dumb_http;

mod extract;
mod graph;
mod refs;
#[cfg(test)]
mod tests;

pub use extract::extract_tree_dir;
pub use graph::{VerifiedObjectGraph, missing_objects_blocking};
pub use refs::{
    commit_signature, hash_tag_object, is_ancestor, is_ancestor_blocking, object_body_blocking,
    rev_parse, rev_parse_blocking, rev_parse_commit, semver_tag_object_map,
    semver_tag_object_map_blocking, set_reference, tag_names, tag_signature,
};

/// Open the SHA-256 repository at `repo_dir` on the current thread.
///
/// Registry repositories are bare, but [`git2::Repository::open`] also accepts
/// a non-bare repository directory (as the registry's own tests create), so it
/// is used in preference to the bare-only opener.
///
/// # Errors
///
/// Returns an error if no git repository exists at `repo_dir` or it cannot be
/// opened.
pub(super) fn open(repo_dir: &Path) -> Result<git2::Repository> {
    git2::Repository::open(repo_dir)
        .with_context(|| format!("opening git repository at {}", repo_dir.display()))
}

/// Resolve a hex object id to a [`git2::Oid`] using the repository's hash
/// algorithm.
///
/// [`git2::Oid::from_str`] assumes SHA-1 and rejects 64-character SHA-256 ids,
/// so a SHA-256 id must be resolved through the repository. The object must
/// already exist, which holds for every caller — fast-forward checks and
/// signature reads operate on fetched commits, and refs are set immediately
/// after their target object is written.
pub(super) fn resolve_oid(repo: &git2::Repository, hex: &str) -> Result<git2::Oid> {
    let object = repo
        .revparse_single(hex)
        .with_context(|| format!("resolving object {hex}"))?;
    Ok(object.id())
}

/// Run a blocking libgit2 closure on a `spawn_blocking` worker.
///
/// The closure receives the path it was given so it can open its own
/// repository handle; nothing `!Send` crosses the await point.
pub(super) async fn blocking<T, F>(repo_dir: &Path, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&Path) -> Result<T> + Send + 'static,
{
    let dir = repo_dir.to_path_buf();
    tokio::task::spawn_blocking(move || f(&dir))
        .await
        .context("git worker task panicked")?
}

/// `true` if a git repository already exists at `repo_dir`.
pub fn exists(repo_dir: &Path) -> bool {
    repo_dir.join("HEAD").exists()
}

/// Initialize a bare SHA-256 repository at `repo_dir` if one does not exist.
///
/// Mirrors the historical `git init --bare --object-format=sha256`. Existing
/// repositories are left untouched.
///
/// # Errors
///
/// Returns an error if the directory cannot be created or libgit2 cannot
/// initialize the repository.
pub async fn init_bare_sha256(repo_dir: &Path) -> Result<()> {
    blocking(repo_dir, |dir| {
        if exists(dir) {
            return Ok(());
        }
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let mut opts = git2::RepositoryInitOptions::new();
        opts.bare(true)
            .mkpath(true)
            .object_format(git2::ObjectFormat::Sha256);
        git2::Repository::init_opts(dir, &opts).with_context(|| {
            format!(
                "git init --bare --object-format=sha256 at {}",
                dir.display()
            )
        })?;
        Ok(())
    })
    .await
}

/// Read the bytes of the blob at `commit:tree_path`.
///
/// Returns `None` when the path is absent from the commit (the historical
/// `git show` "missing path" case). Mirrors `git show <commit>:<path>`.
///
/// # Errors
///
/// Returns an error if the commit cannot be resolved, or the path names a
/// non-blob object.
pub async fn read_blob_at(
    repo_dir: &Path,
    commit: &str,
    tree_path: &str,
) -> Result<Option<Vec<u8>>> {
    let commit = commit.to_string();
    let tree_path = tree_path.to_string();
    blocking(repo_dir, move |dir| {
        read_blob_at_blocking(dir, &commit, &tree_path)
    })
    .await
}

/// Synchronous form of [`read_blob_at`] for sync callers (trust-roster load).
///
/// # Errors
///
/// Returns an error if the commit cannot be resolved, or the path names a
/// non-blob object.
pub fn read_blob_at_blocking(
    repo_dir: &Path,
    commit: &str,
    tree_path: &str,
) -> Result<Option<Vec<u8>>> {
    let repo = open(repo_dir)?;
    let tree = commit_tree(&repo, commit)?;
    let entry = match tree.get_path(Path::new(tree_path)) {
        Ok(entry) => entry,
        Err(e) if e.code() == git2::ErrorCode::NotFound => return Ok(None),
        Err(e) => {
            return Err(e).with_context(|| format!("looking up {commit}:{tree_path}"));
        }
    };
    if entry.kind() != Some(git2::ObjectType::Blob) {
        bail!("{commit}:{tree_path} is not a file");
    }
    let object = entry
        .to_object(&repo)
        .with_context(|| format!("reading {commit}:{tree_path}"))?;
    let blob = object
        .as_blob()
        .with_context(|| format!("{commit}:{tree_path} is not a blob"))?;
    Ok(Some(blob.content().to_vec()))
}

/// `true` when `commit:tree_path` resolves to an object (`git cat-file -e`).
///
/// Synchronous, for TUF metadata presence checks.
///
/// # Errors
///
/// Returns an error if the commit cannot be resolved.
pub fn tree_path_exists_blocking(repo_dir: &Path, commit: &str, tree_path: &str) -> Result<bool> {
    let repo = open(repo_dir)?;
    let tree = commit_tree(&repo, commit)?;
    match tree.get_path(Path::new(tree_path)) {
        Ok(_) => Ok(true),
        Err(e) if e.code() == git2::ErrorCode::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("looking up {commit}:{tree_path}")),
    }
}

/// Visit every blob using one repository handle and its shared object cache.
///
/// # Errors
///
/// Returns an error if the tree cannot be read, a blob fails content-address
/// verification, or the visitor rejects a blob.
pub fn visit_tree_blobs_blocking(
    repo_dir: &Path,
    commit: &str,
    mut visitor: impl FnMut(&str, &[u8]) -> Result<()>,
) -> Result<()> {
    let repo = open(repo_dir)?;
    let tree = commit_tree(&repo, commit)?;
    let mut failure = None;
    let walked = tree.walk(git2::TreeWalkMode::PreOrder, |root, entry| {
        if entry.kind() != Some(git2::ObjectType::Blob) {
            return git2::TreeWalkResult::Ok;
        }
        let result = (|| {
            let name = entry.name().context("non-UTF-8 tree entry name")?;
            let bytes = graph::read_blob_content(&repo, entry.id())?;
            visitor(&format!("{root}{name}"), &bytes)
        })();
        match result {
            Ok(()) => git2::TreeWalkResult::Ok,
            Err(error) => {
                failure = Some(error);
                git2::TreeWalkResult::Abort
            }
        }
    });

    if let Some(error) = failure {
        return Err(error);
    }
    walked.with_context(|| format!("walking blobs of {commit}"))
}

/// Read required artifact blobs with one repository handle and commit tree.
///
/// # Errors
///
/// Returns an error if any declared artifact is missing, is not a blob, or
/// fails content-address verification.
pub async fn read_required_blobs_at(
    repo_dir: &Path,
    commit: &str,
    paths: &[String],
) -> Result<BTreeMap<String, Vec<u8>>> {
    let commit = commit.to_string();
    let paths = paths.to_vec();
    blocking(repo_dir, move |dir| {
        let repo = open(dir)?;
        let tree = commit_tree(&repo, &commit)?;
        let mut blobs = BTreeMap::new();
        for path in paths {
            let entry = tree.get_path(Path::new(&path)).with_context(|| {
                format!("registry artifact '{path}' declared by package metadata is missing from commit {commit}")
            })?;
            if entry.kind() != Some(git2::ObjectType::Blob) {
                bail!("registry artifact '{path}' is not a file");
            }
            let bytes = graph::read_blob_content(&repo, entry.id())
                .with_context(|| format!("reading registry artifact {path}"))?;
            blobs.insert(path, bytes);
        }
        Ok(blobs)
    })
    .await
}

/// Resolve a commit revspec to its [`git2::Tree`].
pub(super) fn commit_tree<'a>(repo: &'a git2::Repository, commit: &str) -> Result<git2::Tree<'a>> {
    let object = repo
        .revparse_single(commit)
        .with_context(|| format!("resolving {commit}"))?;
    let commit = object
        .peel_to_commit()
        .with_context(|| format!("{commit} does not name a commit"))?;
    commit.tree().context("reading commit tree")
}

// Transport

/// Fetch `refspecs` from `url` into the repository at `repo_dir`.
///
/// Dispatches by URL scheme: `git://` and `ssh://` use libgit2's smart
/// transport, while `http(s)://` registries (served as a static dumb-HTTP
/// object tree, which libgit2 cannot read) use the pure-Rust loose-object
/// walker in [`crate::registry::dumb_http`].
///
/// `url` must already be normalized (no `git+` prefix).
///
/// # Errors
///
/// Returns an error if the transport fails or a requested ref is unavailable.
pub async fn fetch(repo_dir: &Path, url: &str, refspecs: &[String]) -> Result<()> {
    fetch_with_progress(repo_dir, url, refspecs, None).await
}

/// Fetches refs while reporting aggregate network bytes to the caller.
///
/// # Errors
///
/// Returns an error under the same transport and ref-resolution conditions as
/// [`fetch`].
pub async fn fetch_with_progress(
    repo_dir: &Path,
    url: &str,
    refspecs: &[String],
    progress: Option<TransferProgress>,
) -> Result<()> {
    if super::transport::uses_static_git_reader(url) {
        return match progress.as_ref() {
            Some(progress) => {
                dumb_http::fetch_with_progress(repo_dir, url, refspecs, Some(progress)).await
            }
            None => dumb_http::fetch(repo_dir, url, refspecs).await,
        };
    }
    let mut verified = VerifiedObjectGraph::new(repo_dir);
    fetch_with_verified_graph(repo_dir, url, refspecs, progress, &mut verified).await
}

/// Fetches refs with a verification cache shared by the current sync.
///
/// # Errors
///
/// Returns the same transport and reference errors as [`fetch_with_progress`],
/// or an error if the verification cache belongs to another repository.
pub async fn fetch_with_verified_graph(
    repo_dir: &Path,
    url: &str,
    refspecs: &[String],
    progress: Option<TransferProgress>,
    verified: &mut VerifiedObjectGraph,
) -> Result<()> {
    anyhow::ensure!(
        repo_dir == verified.repo_dir,
        "verification cache belongs to a different repository"
    );
    if super::transport::uses_static_git_reader(url) {
        return dumb_http::fetch_with_verified_graph(
            repo_dir,
            url,
            refspecs,
            progress.as_ref(),
            verified,
        )
        .await;
    }
    let url = url.to_string();
    let refspecs = refspecs.to_vec();
    blocking(repo_dir, move |dir| {
        let repo = open(dir)?;
        let mut remote = repo
            .remote_anonymous(&url)
            .with_context(|| format!("creating remote for {url}"))?;
        let mut callbacks = git2::RemoteCallbacks::new();
        callbacks.credentials(credentials);
        if let Some(progress) = progress {
            let previous = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            callbacks.transfer_progress(move |stats| {
                let received = stats.received_bytes() as u64;
                let previous = previous.swap(received, std::sync::atomic::Ordering::Relaxed);
                progress.inc(received.saturating_sub(previous));
                true
            });
        }
        let mut options = git2::FetchOptions::new();
        options.remote_callbacks(callbacks);
        options.download_tags(git2::AutotagOption::None);
        let refs: Vec<&str> = refspecs.iter().map(String::as_str).collect();
        remote
            .fetch(&refs, Some(&mut options), None)
            .with_context(|| format!("git fetch {url}"))?;
        Ok(())
    })
    .await
}

/// libgit2 credential callback for `ssh://` transports.
///
/// Tries the ssh-agent for the requested username, falling back to the
/// default key. `git://` and `http(s)://` never invoke this. Username/password
/// (HTTP basic) and default-credential requests are declined.
///
/// # Errors
///
/// Returns a [`git2::Error`] if `allowed` does not permit SSH agent or username
/// credentials, or if libgit2 cannot construct the requested credential.
pub fn credentials(
    _url: &str,
    username: Option<&str>,
    allowed: git2::CredentialType,
) -> std::result::Result<git2::Cred, git2::Error> {
    if allowed.contains(git2::CredentialType::SSH_KEY) {
        let user = username.unwrap_or("git");
        return git2::Cred::ssh_key_from_agent(user);
    }
    if allowed.contains(git2::CredentialType::USERNAME) {
        return git2::Cred::username(username.unwrap_or("git"));
    }
    Err(git2::Error::from_str(
        "no supported credential type available",
    ))
}

/// Returns the on-disk object database used by the repository.
///
/// Resolving the path through libgit2 is required because bare repositories
/// store objects below `<repo>/objects`, while authoring worktrees store them
/// below `<repo>/.git/objects`.
///
/// # Errors
///
/// Returns an error when `repo_dir` is not an accessible Git repository.
pub fn objects_dir(repo_dir: &Path) -> Result<PathBuf> {
    let repo = open(repo_dir)?;
    Ok(repo.path().join("objects"))
}

/// Index downloaded packfiles into the repository's object store.
///
/// Each entry of `packs` is the raw bytes of a `.pack` file. libgit2's pack
/// indexer (equivalent to `git index-pack`) regenerates the `.idx`; the graph
/// walk in [`missing_objects_blocking`] independently verifies reconstructed
/// object bytes against their SHA-256 ids before trusting them. The server's
/// `.idx` therefore never has to be downloaded or trusted.
///
/// # Errors
///
/// Returns an error if a pack cannot be written or fails indexing/verification.
pub fn index_packs_blocking(repo_dir: &Path, packs: &[Vec<u8>]) -> Result<()> {
    use std::io::Write as _;
    let repo = open(repo_dir)?;
    let odb = repo.odb().context("opening object database")?;
    for pack in packs {
        let mut writer = odb.packwriter().context("creating pack writer")?;
        writer.write_all(pack).context("writing pack data")?;
        writer.commit().context("indexing pack")?;
    }
    Ok(())
}
