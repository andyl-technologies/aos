//! Git catalog snapshotting and published TUF metadata version history.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use aos_registry_format::tuf::{
    Envelope, ROOT_JSON, RootSigned, SNAPSHOT_JSON, SnapshotSigned, TARGETS_JSON, TIMESTAMP_JSON,
    TUF_DIR, TargetsSigned, TimestampSigned, TufFileMeta,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::CommitMetadataFiles;
use super::envelope::{
    ensure_replaced_metadata_version_advances, file_meta, parse_envelope, signed_payload_bytes,
};

/// Creates an unreferenced candidate commit for worktree verification.
///
/// Updates the index and writes a candidate tree and commit without moving
/// any repository ref.
///
/// # Errors
///
/// Returns an error when the repository, index, base commit, or candidate
/// tree cannot be read or written.
pub fn snapshot_worktree(repo_dir: &Path) -> Result<git2::Oid> {
    let repo = git2::Repository::open(repo_dir)?;
    let base = repo.head()?.peel_to_commit()?;
    let mut index = repo.index()?;
    index.add_all(["*"], git2::IndexAddOption::DEFAULT, None)?;
    index.update_all(["*"], None)?;
    let tree_id = index.write_tree()?;
    let tree = repo.find_tree(tree_id)?;
    let identity = base.author();
    repo.commit(
        None,
        &identity,
        &identity,
        "catalog metadata verification snapshot",
        &tree,
        &[&base],
    )
    .context("snapshotting candidate catalog without moving a ref")
}

/// Collects byte commitments for all committed files outside the TUF directory.
///
/// # Errors
///
/// Returns an error when the selected commit or its tree blobs cannot be read.
pub fn collect_commit_catalog(
    repo_dir: &Path,
    commit: &str,
) -> Result<BTreeMap<String, TufFileMeta>> {
    let mut catalog = BTreeMap::new();
    crate::registry::repo::visit_tree_blobs_blocking(repo_dir, commit, |path, bytes| {
        if !path.starts_with("tuf/") {
            catalog.insert(path.to_string(), file_meta(bytes));
        }
        Ok(())
    })?;
    Ok(catalog)
}

pub(super) fn load_commit_metadata(
    repo_dir: &Path,
    commit: &str,
) -> Result<Option<CommitMetadataFiles>> {
    let paths = [ROOT_JSON, TARGETS_JSON, SNAPSHOT_JSON, TIMESTAMP_JSON];
    let mut present = Vec::new();
    for path in paths {
        present.push(commit_path_exists(repo_dir, commit, path)?);
    }
    if present.iter().all(|value| !*value) {
        return Ok(None);
    }
    if present.iter().any(|value| !*value) {
        bail!("registry commit {commit} has partial TUF metadata under {TUF_DIR}/");
    }
    Ok(Some(CommitMetadataFiles {
        root: read_commit_blob(repo_dir, commit, ROOT_JSON)?,
        targets: read_commit_blob(repo_dir, commit, TARGETS_JSON)?,
        snapshot: read_commit_blob(repo_dir, commit, SNAPSHOT_JSON)?,
        timestamp: read_commit_blob(repo_dir, commit, TIMESTAMP_JSON)?,
    }))
}

/// Loads published metadata envelopes and merges their highest version floors.
///
/// # Errors
///
/// Returns an error when release tags or their committed catalog envelopes
/// cannot be resolved, read, or parsed.
pub fn published_metadata_history(
    repo_dir: &Path,
    candidate: Option<&semver::Version>,
) -> Result<Option<(String, CommitMetadataFiles)>> {
    let repo = git2::Repository::open(repo_dir)?;
    let mut history: Option<(String, CommitMetadataFiles)> = None;
    for version in semver_tag_versions(repo_dir)?.into_iter().rev() {
        if candidate == Some(&version) {
            continue;
        }
        let reference = format!("refs/tags/{version}");
        let tag = repo
            .find_reference(&reference)?
            .peel_to_tag()
            .with_context(|| {
                format!("published catalog predecessor {version} is not an annotated tag")
            })?;
        let commit = tag.target()?.peel_to_commit()?.id().to_string();
        if let Some(files) = load_commit_metadata(repo_dir, &commit)? {
            if let Some((root_commit, retained)) = &mut history {
                // SemVer ordering is independent of publication chronology:
                // a hotfix on an older release line may carry a newer root.
                if merge_metadata_floor::<RootSigned>(
                    &mut retained.root,
                    &files.root,
                    ROOT_JSON,
                    |value| value.version,
                )? {
                    *root_commit = commit;
                }
                merge_metadata_floor::<TargetsSigned>(
                    &mut retained.targets,
                    &files.targets,
                    TARGETS_JSON,
                    |value| value.version,
                )?;
                merge_metadata_floor::<SnapshotSigned>(
                    &mut retained.snapshot,
                    &files.snapshot,
                    SNAPSHOT_JSON,
                    |value| value.version,
                )?;
                merge_metadata_floor::<TimestampSigned>(
                    &mut retained.timestamp,
                    &files.timestamp,
                    TIMESTAMP_JSON,
                    |value| value.version,
                )?;
            } else {
                history = Some((commit, files));
            }
        }
    }
    Ok(history)
}

fn merge_metadata_floor<T: DeserializeOwned + Serialize>(
    retained: &mut Vec<u8>,
    candidate: &[u8],
    path: &str,
    version: fn(&T) -> u64,
) -> Result<bool> {
    let existing: Envelope<T> = parse_envelope(retained, path)?;
    let incoming: Envelope<T> = parse_envelope(candidate, path)?;
    if version(&incoming.signed) > version(&existing.signed) {
        *retained = candidate.to_vec();
        return Ok(true);
    }
    if version(&incoming.signed) == version(&existing.signed)
        && signed_payload_bytes(&incoming.signed)? != signed_payload_bytes(&existing.signed)?
    {
        bail!(
            "published {path} identities conflict at metadata version {}",
            version(&incoming.signed)
        );
    }
    Ok(false)
}

pub(super) fn require_history_floor<T: DeserializeOwned + Serialize>(
    historical: &[u8],
    candidate: &[u8],
    path: &str,
    version: fn(&T) -> u64,
) -> Result<()> {
    let previous: Envelope<T> = parse_envelope(historical, path)?;
    let current: Envelope<T> = parse_envelope(candidate, path)?;
    ensure_replaced_metadata_version_advances(
        path,
        version(&previous.signed),
        &signed_payload_bytes(&previous.signed)?,
        version(&current.signed),
        &signed_payload_bytes(&current.signed)?,
    )
}

fn commit_path_exists(repo_dir: &Path, commit: &str, path: &str) -> Result<bool> {
    crate::registry::repo::tree_path_exists_blocking(repo_dir, commit, path)
        .with_context(|| format!("checking {commit}:{path}"))
}

/// Read the blob at `commit:path` from the registry repository via libgit2.
fn read_commit_blob(repo_dir: &Path, commit: &str, path: &str) -> Result<Vec<u8>> {
    crate::registry::repo::read_blob_at_blocking(repo_dir, commit, path)
        .with_context(|| format!("reading {commit}:{path}"))?
        .ok_or_else(|| anyhow::anyhow!("{commit}:{path} is missing"))
}

/// Lists parseable semver tags in ascending version order.
///
/// # Errors
///
/// Returns an error when the Git repository or its tag names cannot be read.
pub fn semver_tag_versions(directory: &Path) -> Result<Vec<semver::Version>> {
    let repo = git2::Repository::open(directory)?;
    let mut versions = repo
        .tag_names(None)?
        .iter()
        .flatten()
        .filter_map(|tag| tag.and_then(|name| semver::Version::parse(name).ok()))
        .collect::<Vec<_>>();
    versions.sort();
    versions.dedup();
    Ok(versions)
}
