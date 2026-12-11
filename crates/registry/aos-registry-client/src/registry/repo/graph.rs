//! Verified Git object graph traversal and persistent integrity cache.
//!
//! Tracks SHA-256 (and legacy SHA-1) object content-address verification across
//! local object-database walks so complete graphs can be reused within a sync
//! transaction and optionally persisted when the underlying object database
//! bytes remain unchanged.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::open;
use crate::registry::verified_cache;

/// Memoizes complete object graphs, optionally bound to a persistent database digest.
///
/// Incomplete walks are never memoized. Persistent proofs require identical
/// object database bytes; release trust and freshness remain separate checks.
pub struct VerifiedObjectGraph {
    pub(super) repo_dir: PathBuf,
    pub(super) verified: HashSet<git2::Oid>,
    database: Option<String>,
    persisted_objects: Option<usize>,
}

impl VerifiedObjectGraph {
    /// Starts an empty verification cache for one repository transaction.
    pub fn new(repo_dir: &Path) -> Self {
        Self {
            repo_dir: repo_dir.to_path_buf(),
            verified: HashSet::new(),
            database: None,
            persisted_objects: None,
        }
    }

    /// Loads prior integrity work only after hashing the current database bytes.
    ///
    /// Unsupported databases and invalid receipts fall back to a full graph scan.
    pub async fn load(repo_dir: &Path) -> Self {
        let path = repo_dir.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let mut cache = Self::new(&path);
            cache.database = verified_cache::fingerprint(&path).ok();
            if let Some(database) = &cache.database
                && let Ok(verified) = verified_cache::load(&path, database)
            {
                cache.persisted_objects = Some(verified.len());
                cache.verified = verified;
            }
            cache
        })
        .await
        .unwrap_or_else(|_| Self::new(repo_dir))
    }

    /// Saves successful integrity work only if database bytes stayed unchanged.
    ///
    /// Receipt failures merely disable reuse on the next update.
    pub async fn persist(&self) {
        if self.persisted_objects == Some(self.verified.len()) {
            return;
        }
        let Some(database) = self.database.clone() else {
            return;
        };
        let path = self.repo_dir.clone();
        let verified = self.verified.clone();
        let _ = tokio::task::spawn_blocking(move || {
            if verified_cache::fingerprint(&path).ok().as_ref() == Some(&database) {
                let _ = verified_cache::save(&path, database, &verified);
            }
        })
        .await;
    }

    /// Invalidates prior reads before downloaded objects can change pack lookup.
    pub fn invalidate(&mut self) {
        self.verified.clear();
        self.database = None;
        self.persisted_objects = None;
    }

    /// Finds missing objects while reusing complete graphs verified in this sync.
    ///
    /// # Errors
    ///
    /// Returns an error if references or objects cannot be read, or the worker fails.
    pub async fn missing_objects(&mut self, targets: &[String]) -> Result<Vec<String>> {
        let repo_dir = self.repo_dir.clone();
        let targets = targets.to_vec();
        let mut verified = std::mem::take(&mut self.verified);
        let database = self.database.take();
        let (verified, database, result) = tokio::task::spawn_blocking(move || {
            let database = database.or_else(|| verified_cache::fingerprint(&repo_dir).ok());
            let result = walk_missing_objects(&repo_dir, &targets, &mut verified);
            (verified, database, result)
        })
        .await
        .context("object verification task panicked")?;
        self.verified = verified;
        self.database = database;
        result
    }
}

/// Walk the object graph reachable from `targets` over the *local* object
/// store and return the hex OIDs that are absent or whose reconstructed bytes
/// do not match their content address.
///
/// Traversal uses libgit2 objects (commit -> tree + parents, tree -> entries,
/// tag -> target), so every OID originates from git2 and is never parsed from
/// a hex string. Objects already present and valid — whether in a pack or loose
/// — are traversed in place with no network access. Invalid packed objects are
/// part of the returned frontier so the dumb-HTTP fetcher replaces them with
/// the origin's individually hash-verified loose object before traversal
/// resumes.
///
/// # Errors
///
/// Returns an error if a target cannot be resolved (other than not-found) or an
/// object read fails for a reason other than absence.
pub fn missing_objects_blocking(repo_dir: &Path, targets: &[String]) -> Result<Vec<String>> {
    walk_missing_objects(repo_dir, targets, &mut HashSet::new())
}

/// Records a graph only after every reachable object has passed verification.
fn walk_missing_objects(
    repo_dir: &Path,
    targets: &[String],
    verified: &mut HashSet<git2::Oid>,
) -> Result<Vec<String>> {
    let repo = open(repo_dir)?;
    let odb = repo.odb().context("opening object database")?;
    let mut missing: HashSet<String> = HashSet::new();
    let mut visited: HashSet<git2::Oid> = HashSet::new();
    let mut stack: Vec<git2::Oid> = Vec::new();

    for hex in targets {
        match repo.revparse_single(hex) {
            Ok(object) => stack.push(object.id()),
            Err(e) if e.code() == git2::ErrorCode::NotFound => {
                missing.insert(hex.clone());
            }
            Err(e) => return Err(e).with_context(|| format!("resolving {hex}")),
        }
    }

    while let Some(oid) = stack.pop() {
        if verified.contains(&oid) || !visited.insert(oid) {
            continue;
        }
        let raw = match odb.read(oid) {
            Ok(raw) => raw,
            Err(e) if e.code() == git2::ErrorCode::NotFound => {
                missing.insert(oid.to_string());
                continue;
            }
            Err(e) => return Err(e).with_context(|| format!("reading raw object {oid}")),
        };
        if !object_matches_oid(oid, raw.kind(), raw.data()) {
            missing.insert(oid.to_string());
            continue;
        }

        // Blobs have no outgoing references; avoid decoding their bytes twice.
        if raw.kind() == git2::ObjectType::Blob {
            continue;
        }
        let object = match repo.find_object(oid, None) {
            Ok(object) => object,
            Err(e) if e.code() == git2::ErrorCode::NotFound => {
                missing.insert(oid.to_string());
                continue;
            }
            Err(e) => return Err(e).with_context(|| format!("reading object {oid}")),
        };
        match object.kind() {
            Some(git2::ObjectType::Commit) => {
                if let Some(commit) = object.as_commit() {
                    stack.push(commit.tree_id());
                    for parent in commit.parent_ids() {
                        stack.push(parent);
                    }
                }
            }
            Some(git2::ObjectType::Tree) => {
                if let Some(tree) = object.as_tree() {
                    for entry in tree.iter() {
                        stack.push(entry.id());
                    }
                }
            }
            Some(git2::ObjectType::Tag) => {
                if let Some(tag) = object.as_tag() {
                    stack.push(tag.target_id());
                }
            }
            // Blobs are leaves; anything else carries no references we follow.
            _ => {}
        }
    }
    if missing.is_empty() {
        verified.extend(visited);
    }
    Ok(missing.into_iter().collect())
}

/// Read blob bytes directly from the object database.
///
/// libgit2's experimental SHA-256 support can construct a zero-length object
/// view for a non-empty delta-compressed blob received in a pack. Extraction
/// verifies the reconstructed bytes against the tree entry's content address
/// and fails closed if the fetch layer did not repair the object from the
/// registry's loose-object correctness floor.
pub(super) fn read_blob_content(repo: &git2::Repository, oid: git2::Oid) -> Result<Vec<u8>> {
    let odb = repo.odb().context("opening object database")?;
    let object = odb
        .read(oid)
        .with_context(|| format!("reading object {oid}"))?;
    if object.kind() != git2::ObjectType::Blob {
        bail!(
            "tree entry {oid} resolved to {:?}, not a blob",
            object.kind()
        );
    }
    if !object_matches_oid(oid, object.kind(), object.data()) {
        bail!("blob {oid} content does not match its SHA-256 object id");
    }
    Ok(object.data().to_vec())
}

/// Verify raw object bytes against their Git content address.
pub(super) fn object_matches_oid(oid: git2::Oid, kind: git2::ObjectType, data: &[u8]) -> bool {
    let kind = match kind {
        git2::ObjectType::Commit => "commit",
        git2::ObjectType::Tree => "tree",
        git2::ObjectType::Blob => "blob",
        git2::ObjectType::Tag => "tag",
        _ => return false,
    };
    let header = format!("{kind} {}\0", data.len());
    match oid.as_bytes().len() {
        20 => {
            let mut hasher = Sha1::new();
            hasher.update(header.as_bytes());
            hasher.update(data);
            hasher.finalize().as_slice() == oid.as_bytes()
        }
        32 => {
            let mut hasher = Sha256::new();
            hasher.update(header.as_bytes());
            hasher.update(data);
            hasher.finalize().as_slice() == oid.as_bytes()
        }
        _ => false,
    }
}
