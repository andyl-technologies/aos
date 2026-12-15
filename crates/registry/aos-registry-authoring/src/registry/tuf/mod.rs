//! Signed catalog generation for registry publication candidates.

mod roles;
pub mod signer;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use aos_registry_client::registry::tuf::*;
use aos_registry_format::tuf::*;
use futures_util::FutureExt as _;

pub use signer::{MetadataSigningIdentity, MetadataSigningRequest, RegistryMetadataSigner};

use roles::{
    ExistingMetadataHistory, MetadataContext, RoleSigningContext, sign_and_verify_root,
    sign_and_verify_snapshot, sign_and_verify_targets, sign_and_verify_timestamp,
};
use signer::FileMetadataSigner;

#[cfg(test)]
use std::collections::BTreeMap;

/// Local private key material available for signing TUF metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataSigningKey {
    /// Key id as named in `tuf/root.json` role specifications.
    pub key_id: String,
    /// Path to the OpenSSH private key used for detached signatures.
    pub key_path: PathBuf,
    /// Public trust line in `registry:Ed25519:<base64>` form.
    pub key: String,
    /// Whether this key belongs to the new root role policy.
    pub role_key: bool,
}

struct PreparedTufMetadata {
    root: Vec<u8>,
    targets: Vec<u8>,
    snapshot: Vec<u8>,
    timestamp: Vec<u8>,
}

/// Generate and write release TUF metadata in a registry authoring clone.
///
/// The catalog covers every file in the current worktree except `tuf/`.
/// The caller commits the returned changes before creating the release tag,
/// so the signed tag covers both the catalog and the generated metadata.
///
/// # Errors
///
/// Returns an error if existing metadata is malformed, the signing key is
/// not authorized for every role it must sign, threshold verification fails,
/// catalog files cannot be read, or metadata files cannot be written.
pub fn write_release_metadata_worktree(
    repo_dir: &Path,
    registry: &str,
    release: &semver::Version,
    signing_keys: &[MetadataSigningKey],
) -> Result<bool> {
    let mut signer = FileMetadataSigner { keys: signing_keys };
    // The file adapter performs synchronous signing and cannot yield. Keeping
    // this wrapper synchronous preserves APR's existing producer API without
    // starting or nesting an async runtime.
    let prepared = sign_metadata_with_signer(repo_dir, registry, release, &mut signer, true)
        .now_or_never()
        .context("synchronous catalog metadata signer unexpectedly yielded")??;
    write_tuf_files_sync(&repo_dir.join(TUF_DIR), &prepared)
}

/// Regenerates catalog metadata over an isolated candidate's current files.
///
/// The candidate's `HEAD` may still name its frozen base. The producer hashes
/// the current worktree, signs all four catalog roles, verifies current and
/// previous root thresholds, and writes metadata before review digests freeze.
///
/// # Errors
///
/// Returns an error for invalid or incomplete root authorization, signing or
/// threshold failures, malformed prior metadata, or unreadable candidate files.
pub async fn write_release_metadata_worktree_with_signer(
    repo_dir: &Path,
    registry: &str,
    release: &semver::Version,
    signer: &mut dyn RegistryMetadataSigner,
) -> Result<bool> {
    let prepared = sign_metadata_with_signer(repo_dir, registry, release, signer, true).await?;
    write_tuf_files_async(&repo_dir.join(TUF_DIR), &prepared).await
}

async fn sign_metadata_with_signer(
    repo_dir: &Path,
    registry: &str,
    release: &semver::Version,
    signer: &mut dyn RegistryMetadataSigner,
    current_worktree: bool,
) -> Result<PreparedTufMetadata> {
    let signing_keys = signer.signing_identities();
    if signing_keys.is_empty() {
        bail!("at least one TUF metadata signing key is required");
    }
    if !signing_keys.iter().any(|signer| signer.role_key) {
        bail!("at least one TUF metadata role key is required");
    }

    let metadata = MetadataContext { registry, release };
    let history = ExistingMetadataHistory::load(repo_dir, release)?;
    let ctx = RoleSigningContext {
        history: &history,
        signing_keys: &signing_keys,
        metadata: &metadata,
        now: unix_now_secs(),
    };

    let (root, root_bytes) = sign_and_verify_root(&ctx, signer).await?;
    let (targets, targets_bytes) =
        sign_and_verify_targets(repo_dir, current_worktree, &ctx, &root, signer).await?;
    let (snapshot, snapshot_bytes) = sign_and_verify_snapshot(
        &ctx,
        &root,
        &root_bytes,
        targets.signed.version,
        &targets_bytes,
        signer,
    )
    .await?;
    let timestamp_bytes = sign_and_verify_timestamp(
        &ctx,
        &root,
        snapshot.signed.version,
        &snapshot_bytes,
        signer,
    )
    .await?;

    Ok(PreparedTufMetadata {
        root: root_bytes,
        targets: targets_bytes,
        snapshot: snapshot_bytes,
        timestamp: timestamp_bytes,
    })
}

fn write_tuf_files_sync(tuf_dir: &Path, prepared: &PreparedTufMetadata) -> Result<bool> {
    fs::create_dir_all(tuf_dir).with_context(|| format!("creating {}", tuf_dir.display()))?;
    let mut changed = false;
    changed |= write_if_changed(&tuf_dir.join("root.json"), &prepared.root)?;
    changed |= write_if_changed(&tuf_dir.join("targets.json"), &prepared.targets)?;
    changed |= write_if_changed(&tuf_dir.join("snapshot.json"), &prepared.snapshot)?;
    changed |= write_if_changed(&tuf_dir.join("timestamp.json"), &prepared.timestamp)?;
    Ok(changed)
}

async fn write_tuf_files_async(tuf_dir: &Path, prepared: &PreparedTufMetadata) -> Result<bool> {
    tokio::fs::create_dir_all(tuf_dir)
        .await
        .with_context(|| format!("creating {}", tuf_dir.display()))?;
    let mut changed = false;
    changed |= write_if_changed_async(&tuf_dir.join("root.json"), &prepared.root).await?;
    changed |= write_if_changed_async(&tuf_dir.join("targets.json"), &prepared.targets).await?;
    changed |= write_if_changed_async(&tuf_dir.join("snapshot.json"), &prepared.snapshot).await?;
    changed |= write_if_changed_async(&tuf_dir.join("timestamp.json"), &prepared.timestamp).await?;
    Ok(changed)
}

const MAX_TUF_METADATA_BYTES: usize = 4 * 1024 * 1024;

fn write_if_changed(path: &Path, bytes: &[u8]) -> Result<bool> {
    if let Some(existing) = aos_fs::read_regular_optional(
        path,
        aos_fs::RegularReadOptions::nofollow(MAX_TUF_METADATA_BYTES),
    )
    .with_context(|| format!("reading {}", path.display()))?
        && existing == bytes
    {
        return Ok(false);
    }
    aos_fs::write_atomic(path, bytes, aos_fs::AtomicWriteOptions::new().mode(0o644))
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(true)
}

async fn write_if_changed_async(path: &Path, bytes: &[u8]) -> Result<bool> {
    let target = path.to_path_buf();
    let payload = bytes.to_vec();
    tokio::task::spawn_blocking(move || write_if_changed(&target, &payload))
        .await
        .context("joining TUF metadata write task")?
}

#[cfg(test)]
mod tests;
