//! High-level streaming tree, ref, commit, checkout, history, and replication
//! APIs over [`DomainClient`] and [`TerraneClient`], plus a thin synchronous
//! [`SyncTerraneClient`] bridge for non-async callers.
//!
//! # Streaming & bounded-memory guarantees
//!
//! - [`DomainClient::resolve_tree`] downloads **zero** file chunks: it resolves
//!   only the target ref, commit, and reachable Prolly directory nodes, and
//!   computes a validated [`LoadedIndex`] lazily via [`ResolvedTree::compile_index`]
//!   streaming `O(1 chunk)` RAM per regular file.
//! - [`WriteSession::ingest_directory`] streams filesystem ingestion through
//!   `terrane-checkout::scan_directory_streaming` and bounded batches into
//!   `TRNPACK` delta packs (`O(SEAL_AT)` RAM).
//! - [`DomainClient::checkout_tree`] streams verified chunks directly to disk
//!   via `execute_checkout_streaming` (`O(1 chunk)` RAM).
//! - [`TerraneClient::promote`] and [`DomainClient::sync_to`] perform streaming
//!   closure walks with tag-immutability, fast-forward ancestry, bidirectional
//!   recall enforcement, and `Has` deduplication without materializing file
//!   chunk closures in memory.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use terrane_catalog::provenance::{
    ScopedLabel as CatalogScopedLabel, Tier as CatalogTier, TierOutcome, Variant as CatalogVariant,
    active_tier_tombstones, classify_empty_tier, pick_best_variant, select_tiered, sort_tiers_desc,
    variant_better,
};
use terrane_catalog::recall::{RecallSet, RecallTarget as CatalogRecallTarget, is_recalled};
use terrane_catalog::refs::{RefBinding, active_heads, pick_earliest_variant};
use terrane_catalog::retention::tombstone_supersedes;
use terrane_catalog::wal::EntryKind;
use terrane_checkout::{
    CheckoutError, execute_checkout_streaming, ingest_root, scan_directory_streaming,
};
use terrane_core::algebra::{
    Change as CoreChange, MergePolicy as CoreMergePolicy, diff as diff_trees,
    merge as core_merge_trees,
};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::chunker::ChunkerProfile;
use terrane_core::history::{History, MergeBaseResult};
use terrane_core::ident::FILE_DOMAIN;
use terrane_core::refs::{REFS_NAMESPACE, RefOp, RefSpace, decode_ref_op, encode_ref_op};
use terrane_core::tree::Node;
use terrane_format::commit::{
    Ed25519StrictScheme, SignatureScheme as _, StoredCommit, decode_commit,
    preimage as commit_preimage,
};
use terrane_format::manifest::decode_manifest;
use terrane_format::node::{StoredEntry, StoredNode, decode_node};
use terrane_format::tree_id::{root_id, written_nodes};
use terrane_format::tree_load::tree_load;
use tokio::sync::OnceCell;

use crate::client::{
    AccessMode, DomainClient, ReadOnly, ReadOnlyDomainClient, ReadWrite, StoreInfo, TerraneClient,
    WalEntrySpec, WalPublishReceipt, WriteSession,
};
use crate::error::{Error, ErrorKind, Result};
use crate::index::{IndexBuilder, LoadedIndex};
use crate::io::BlobReader;
use crate::types::crypto::PublicKey;
use crate::types::ids::{BlobId, CommitId, FileId, ObjectDigest, ObjectKind, TreeId};
use crate::types::naming::{Domain, EntryPath, Namespace, RefName};
use crate::types::provenance::Selector;
pub use crate::types::tree::{TreeEntry, TreeNode};

/// Maximum Prolly directory nesting depth accepted when loading a tree.
const MAX_TREE_DEPTH: usize = 128;

/// Batch size for `has_objects` deduplication probes during streaming
/// `promote` and `sync_to`.
const SYNC_HAS_BATCH_SIZE: usize = 256;

/// Batch item limit when streaming directory ingestion off the blocking thread.
const INGEST_BATCH_MAX_ITEMS: usize = 64;

/// Batch byte limit (2 MiB) when streaming directory ingestion off the blocking thread.
const INGEST_BATCH_MAX_BYTES: usize = 2 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Public DTOs
// ---------------------------------------------------------------------------

/// Revision specifier targeting either a mutable/immutable [`RefName`] or a
/// pinned [`CommitId`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Rev {
    /// Named reference (`heads/<path>`, `tags/<path>`, or `jobs/<path>`).
    Ref(RefName),
    /// Pinned content-addressed commit identifier (`blake3:<64-hex>`).
    Commit(CommitId),
}

impl Rev {
    /// Parses a revision string as either a canonical `blake3:<64-hex>`
    /// [`CommitId`] or a canonical [`RefName`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `raw` matches neither grammar.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.starts_with("blake3:") {
            return Ok(Self::Commit(CommitId::parse(raw)?));
        }
        Ok(Self::Ref(RefName::parse(raw)?))
    }
}

impl fmt::Display for Rev {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ref(name) => write!(f, "{name}"),
            Self::Commit(cid) => write!(f, "{cid}"),
        }
    }
}

impl FromStr for Rev {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl From<RefName> for Rev {
    fn from(name: RefName) -> Self {
        Self::Ref(name)
    }
}

impl From<CommitId> for Rev {
    fn from(commit: CommitId) -> Self {
        Self::Commit(commit)
    }
}

/// Tree view selecting a [`Rev`] and an optional relative subdirectory
/// [`EntryPath`] (`<rev>` or `<rev>:<subpath>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct TreeView {
    /// Target commit or reference.
    pub rev: Rev,
    /// Relative subpath inside the resolved commit's root tree (`""` for root).
    pub subpath: EntryPath,
}

impl TreeView {
    /// Creates a [`TreeView`] targeting `subpath` within `rev`.
    #[must_use]
    pub const fn new(rev: Rev, subpath: EntryPath) -> Self {
        Self { rev, subpath }
    }

    /// Creates a [`TreeView`] targeting the root tree of `rev`.
    #[must_use]
    pub const fn root(rev: Rev) -> Self {
        Self {
            rev,
            subpath: EntryPath::root(),
        }
    }

    /// Parses `<rev>` or `<rev>:<subpath>` (handling `blake3:<64-hex>:<subpath>`
    /// cleanly).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if either the revision or subpath is
    /// malformed.
    pub fn parse(raw: &str) -> Result<Self> {
        if let Some(after_scheme) = raw.strip_prefix("blake3:") {
            if let Some((hex, sub)) = after_scheme.split_once(':') {
                let commit = CommitId::parse(&format!("blake3:{hex}"))?;
                let subpath = EntryPath::parse(sub)?;
                return Ok(Self::new(Rev::Commit(commit), subpath));
            }
            return Ok(Self::root(Rev::Commit(CommitId::parse(raw)?)));
        }

        if let Some((rev_part, sub)) = raw.split_once(':') {
            let rev = Rev::Ref(RefName::parse(rev_part)?);
            let subpath = EntryPath::parse(sub)?;
            return Ok(Self::new(rev, subpath));
        }

        Ok(Self::root(Rev::parse(raw)?))
    }
}

impl fmt::Display for TreeView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.subpath.is_root() {
            write!(f, "{}", self.rev)
        } else {
            write!(f, "{}:{}", self.rev, self.subpath)
        }
    }
}

impl FromStr for TreeView {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// Decoded metadata for one verified signed Terrane commit.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct CommitInfo {
    /// Content-addressed commit identifier.
    pub commit_id: CommitId,
    /// Root Prolly-tree identifier referenced by this commit.
    pub tree_id: TreeId,
    /// Ordered parent commit identifiers.
    pub parents: Vec<CommitId>,
    /// UTF-8 commit author name.
    pub author: String,
    /// Authoring Unix timestamp in seconds.
    pub time: u64,
    /// UTF-8 commit message.
    pub message: String,
    /// Authoring capability token digest embedded in the signed commit.
    pub signer_token_id: ObjectDigest,
    /// Verified Ed25519 public key that signed this commit.
    pub signer: PublicKey,
}

impl CommitInfo {
    fn from_stored(commit_id: CommitId, stored: StoredCommit) -> Result<Self> {
        let signer_bytes: [u8; 32] = stored.signer.as_slice().try_into().map_err(|_| {
            Error::new(
                ErrorKind::IntegrityViolation,
                format!("commit {commit_id} has invalid signer key length"),
            )
            .with_operation("load_commit")
            .with_subject(commit_id.to_string())
        })?;
        let signer = PublicKey::from_bytes(signer_bytes)?;
        Ok(Self {
            commit_id,
            tree_id: TreeId::from_core(stored.tree),
            parents: stored
                .parents
                .into_iter()
                .map(CommitId::from_core)
                .collect(),
            author: stored.author,
            time: stored.time,
            message: stored.message,
            signer_token_id: ObjectDigest::from_core(stored.token),
            signer,
        })
    }
}

/// Authoring metadata passed to [`WriteSession::stage_signed_commit`] or
/// [`DomainClient::commit_tree`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommitMetadata {
    /// UTF-8 author identifier.
    pub author: String,
    /// UTF-8 commit message.
    pub message: String,
    /// Ordered parent commit IDs (`None` lets [`DomainClient::commit_tree`]
    /// inherit the target ref's current heads automatically).
    pub parents: Option<Vec<CommitId>>,
    /// Optional explicit Unix timestamp in seconds (defaults to client clock).
    pub time: Option<u64>,
}

impl CommitMetadata {
    /// Creates commit metadata with `author` and `message`, inheriting target
    /// ref parents and client clock time by default.
    #[must_use]
    pub fn new(author: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            author: author.into(),
            message: message.into(),
            parents: None,
            time: None,
        }
    }

    /// Sets explicit parent commits instead of inheriting current ref heads.
    #[must_use]
    pub fn with_parents(mut self, parents: Vec<CommitId>) -> Self {
        self.parents = Some(parents);
        self
    }

    /// Sets an explicit Unix timestamp in seconds.
    #[must_use]
    pub const fn with_time(mut self, unix_secs: u64) -> Self {
        self.time = Some(unix_secs);
        self
    }
}

/// Single structural change reported by [`DomainClient::diff`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TreeChange {
    /// Entry was added in the new tree.
    Added {
        /// Relative path of the added entry.
        path: EntryPath,
        /// Newly introduced node.
        node: TreeNode,
    },
    /// Entry existed in both trees with different content or type.
    Changed {
        /// Relative path of the modified entry.
        path: EntryPath,
        /// Previous node in the old tree.
        old: TreeNode,
        /// Replacement node in the new tree.
        new: TreeNode,
    },
    /// Entry was removed from the old tree.
    Removed {
        /// Relative path of the removed entry.
        path: EntryPath,
    },
}

/// Blame attribution returned by [`DomainClient::blame`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BlameInfo {
    /// Relative path evaluated within the view's commit root.
    pub path: EntryPath,
    /// Commit that originally introduced the entry's current value.
    pub introduced: CommitInfo,
    /// Commits carrying the entry along the merge history from `introduced`.
    pub carried_by: Vec<CommitId>,
}

/// Conflict-resolution policy for three-way [`DomainClient::merge_ref`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum MergePolicy {
    /// Fail closed with [`ErrorKind::Conflict`] on any concurrent edit conflict.
    #[default]
    Fail,
    /// Prefer the target ref's (`ours`) version on conflict.
    Ours,
    /// Prefer the incoming (`theirs`) version on conflict.
    Theirs,
}

impl MergePolicy {
    const fn to_core(self) -> CoreMergePolicy {
        match self {
            Self::Fail => CoreMergePolicy::Fail,
            Self::Ours => CoreMergePolicy::Ours,
            Self::Theirs => CoreMergePolicy::Theirs,
        }
    }
}

/// Performs a pure three-way structural merge of `ours` and `theirs` against
/// common ancestor `base` under `policy`.
///
/// # Errors
///
/// Returns [`ErrorKind::Conflict`] listing conflicting relative paths when
/// `policy` is [`MergePolicy::Fail`] and concurrent modifications collide.
pub fn merge_trees(
    policy: MergePolicy,
    base: &TreeNode,
    ours: &TreeNode,
    theirs: &TreeNode,
) -> Result<TreeNode> {
    let merged = terrane_core::algebra::merge(
        policy.to_core(),
        &base.to_core(),
        &ours.to_core(),
        &theirs.to_core(),
    )
    .map_err(|paths| {
        let rendered: Vec<String> = paths
            .iter()
            .map(|p| {
                p.iter()
                    .map(|seg| String::from_utf8_lossy(seg))
                    .collect::<Vec<_>>()
                    .join("/")
            })
            .collect();
        Error::new(
            ErrorKind::Conflict,
            format!("merge conflicts at: {}", rendered.join(", ")),
        )
        .with_operation("merge_trees")
    })?;
    Ok(TreeNode::from_core(merged))
}

/// Policy options governing [`DomainClient::checkout_tree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct CheckoutOptions {
    /// When `true`, normalizes all materialized regular files to `0o444` /
    /// `0o555` and directories to `0o555` (bottom-up after materialization) to
    /// match read-only Terrane mounts.
    pub readonly_normalized: bool,
}

impl CheckoutOptions {
    /// Returns options materializing files and directories with canonical
    /// read-only modes (`0o444` non-executable files, `0o555` executable files
    /// and directories).
    #[must_use]
    pub const fn readonly_normalized() -> Self {
        Self {
            readonly_normalized: true,
        }
    }
}

/// Receipt returned by [`DomainClient::checkout_tree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CheckoutReceipt {
    /// Canonical [`TreeId`] of the checked-out tree.
    pub tree_id: TreeId,
    /// Number of filesystem checkout operations executed.
    pub operations: usize,
}

/// Result of streaming a local directory into a [`WriteSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IngestedDirectory {
    /// Canonical directory [`TreeNode`] constructed from the scanned directory.
    pub tree: TreeNode,
    /// Canonical Prolly-tree root [`TreeId`].
    pub tree_id: TreeId,
    /// Total number of regular files ingested.
    pub file_count: u64,
    /// Total uncompressed regular-file bytes ingested.
    pub total_bytes: u64,
}

/// Receipt returned by [`DomainClient::commit_directory`],
/// [`DomainClient::commit_tree`], and [`DomainClient::merge_ref`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommitReceipt {
    /// Content-addressed identifier of the newly signed commit.
    pub commit_id: CommitId,
    /// Canonical root [`TreeId`] referenced by the commit.
    pub tree_id: TreeId,
    /// Target reference advanced by this commit.
    pub ref_name: RefName,
    /// Resulting sequential WAL segment number.
    pub wal_seq: u64,
    /// Number of regular files in the committed tree.
    pub file_count: u64,
    /// Total uncompressed regular-file bytes in the committed tree.
    pub total_bytes: u64,
}

/// Receipt returned by [`TerraneClient::promote`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PromoteReceipt {
    /// Promoted commit identifier.
    pub commit_id: CommitId,
    /// Source disclosure domain.
    pub from_domain: Domain,
    /// Target disclosure domain.
    pub into_domain: Domain,
    /// Target reference updated in `into_domain`.
    pub target_ref: RefName,
    /// WAL sequence number published in `into_domain`.
    pub wal_seq: u64,
    /// Count of deduplicated missing objects streamed into `into_domain`.
    pub objects_transferred: usize,
    /// Number of WAL delta packs uploaded into `into_domain`.
    pub packs_uploaded: usize,
}

/// Receipt returned by [`DomainClient::sync_to`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SyncReceipt {
    /// Number of target references advanced.
    pub refs_updated: usize,
    /// Total deduplicated missing objects streamed into the destination domain.
    pub objects_transferred: usize,
    /// Number of WAL delta packs uploaded into the destination domain.
    pub packs_uploaded: usize,
}

/// Lazily backed resolved Terrane tree returned by [`DomainClient::resolve_tree`].
///
/// Resolving a [`ResolvedTree`] downloads **zero** file chunks — only the
/// commit and reachable Prolly directory nodes are fetched. Calling
/// [`Self::compile_index`] lazily streams file blobs `O(1 chunk)` at a time to
/// compute canonical `file_id`s and caches the validated [`LoadedIndex`] inside
/// a [`OnceCell`].
#[derive(Clone)]
pub struct ResolvedTree {
    commit_id: Option<CommitId>,
    tree_id: TreeId,
    tree: TreeNode,
    domain: ReadOnlyDomainClient,
    index: Arc<OnceCell<LoadedIndex>>,
}

impl ResolvedTree {
    /// Returns the resolved [`CommitId`], when resolved from a commit or ref.
    #[must_use]
    pub const fn commit_id(&self) -> Option<CommitId> {
        self.commit_id
    }

    /// Returns the canonical root [`TreeId`] of this resolved tree or subtree.
    #[must_use]
    pub const fn tree_id(&self) -> TreeId {
        self.tree_id
    }

    /// Borrows the canonical [`TreeNode`].
    #[must_use]
    pub const fn tree(&self) -> &TreeNode {
        &self.tree
    }

    /// Opens a verified streaming [`BlobReader`] for the regular file at `path`
    /// without hydrating any other file in the tree.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if `path` is absent,
    /// [`ErrorKind::InvalidInput`] if `path` is not a regular file, or another
    /// [`Error`] on transport/verification failure.
    pub async fn open_file(&self, path: &EntryPath) -> Result<BlobReader> {
        let node = self.tree.lookup(path).ok_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                format!("path `{path}` not found in resolved tree {}", self.tree_id),
            )
            .with_operation("open_tree_file")
            .with_subject(path.to_string())
        })?;
        match node {
            TreeNode::File { blob_id, .. } => self.domain.open_blob(*blob_id).await,
            TreeNode::Dir { .. } | TreeNode::Symlink { .. } => Err(Error::invalid_input(format!(
                "path `{path}` is not a regular file"
            ))
            .with_operation("open_tree_file")
            .with_subject(path.to_string())),
        }
    }

    /// Lazily compiles and caches a validated `TRNINDEX` [`LoadedIndex`] for
    /// this tree, computing canonical `file_id`s (`BLAKE3("terrane-file-v1\0" || bytes)`)
    /// by streaming `O(1 chunk)` RAM per distinct regular-file [`BlobId`].
    ///
    /// Subsequent calls return the cached [`LoadedIndex`] in `O(1)` time.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if fetching any blob chunk, verifying integrity, or
    /// compiling the structural index fails.
    pub async fn compile_index(&self) -> Result<&LoadedIndex> {
        self.index
            .get_or_try_init(|| async {
                let mut sealed_ids: BTreeMap<BlobId, FileId> = BTreeMap::new();
                let mut stack = vec![&self.tree];
                while let Some(node) = stack.pop() {
                    match node {
                        TreeNode::Dir { entries } => {
                            for entry in entries {
                                stack.push(&entry.node);
                            }
                        }
                        TreeNode::File { blob_id, .. } => {
                            if sealed_ids.contains_key(blob_id) {
                                continue;
                            }
                            let fid = self.domain.compute_sealed_file_id(*blob_id).await?;
                            sealed_ids.insert(*blob_id, fid);
                        }
                        TreeNode::Symlink { .. } => {}
                    }
                }

                IndexBuilder::compile(&self.tree, |blob_id| {
                    sealed_ids
                        .get(&blob_id)
                        .copied()
                        .unwrap_or_else(|| FileId::from_bytes(blob_id.digest().into_bytes()))
                })
            })
            .await
    }
}

impl fmt::Debug for ResolvedTree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedTree")
            .field("commit_id", &self.commit_id)
            .field("tree_id", &self.tree_id)
            .field("index_compiled", &self.index.initialized())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Read tree/ref/history/sync methods on DomainClient<M>
// ---------------------------------------------------------------------------

impl<M: AccessMode> DomainClient<M> {
    /// Resolves all active commit heads for `name`, applying multi-tier
    /// [`Selector`] evaluation, tombstone suppression, recall filtering,
    /// earliest-wins tag semantics, and commit-DAG antichain resolution
    /// uniformly across Direct and Gateway transports.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or commit verification failure.
    pub async fn resolve_ref_heads(
        &self,
        name: &RefName,
        selector: Option<&Selector>,
    ) -> Result<Vec<CommitId>> {
        let rt = self.client().read_transport();
        let eff_sel = rt.effective_catalog_selector(selector);
        let ordered_tiers = sort_tiers_desc(&eff_sel.tiers);
        let key_bytes = name.as_str().as_bytes();

        let (all_variants, recalls) = rt
            .load_raw_catalog_variants(self.domain(), REFS_NAMESPACE, key_bytes, selector)
            .await?;
        if all_variants.is_empty() {
            return Ok(Vec::new());
        }

        let core_name = name.to_core();
        let mut named = Vec::with_capacity(all_variants.len());
        for variant in &all_variants {
            if let Ok(op) = decode_ref_op(&variant.metadata) {
                named.push(RefBinding {
                    name: core_name.clone(),
                    op,
                    variant: variant.clone(),
                });
            }
        }
        if named.is_empty() {
            return Ok(Vec::new());
        }

        if core_name.space() == RefSpace::Tags {
            let chosen = select_tiered(
                |tier| {
                    let tier_all: Vec<CatalogVariant> = named
                        .iter()
                        .filter(|b| {
                            matches!(b.op, RefOp::Advance { .. })
                                && b.variant.kind == EntryKind::Live
                                && b.variant.satisfies_tier(&eff_sel.required_local, tier)
                        })
                        .map(|b| b.variant.clone())
                        .collect();
                    let tier_admitted: Vec<CatalogVariant> = tier_all
                        .iter()
                        .filter(|v| !is_recalled(&recalls, v))
                        .cloned()
                        .collect();
                    match pick_earliest_variant(&tier_admitted) {
                        Some(win) => TierOutcome::Selected(win),
                        None if tier_all.is_empty() => TierOutcome::Missed,
                        None => TierOutcome::Recalled,
                    }
                },
                &ordered_tiers,
            );
            return Ok(chosen
                .into_iter()
                .map(|v| CommitId::from_core(v.content_id))
                .collect());
        }

        let seeds: Vec<Digest> = named
            .iter()
            .filter_map(|b| match b.op {
                RefOp::Advance { commit_id, .. } => Some(commit_id),
                RefOp::Delete { .. } => None,
            })
            .collect();
        let ancestors = self.load_commit_ancestors(&seeds).await?;
        let ancestors_of =
            |cid: &Digest| -> Vec<Digest> { ancestors.get(cid).cloned().unwrap_or_default() };

        let heads = resolve_branch_heads_from_tiers(
            &eff_sel.required_local,
            &recalls,
            &ancestors_of,
            &all_variants,
            &named,
            &ordered_tiers,
        );
        Ok(heads.into_iter().map(CommitId::from_core).collect())
    }

    /// Resolves the primary active [`CommitId`] of `name`, returning `Ok(None)`
    /// if the reference does not exist, was deleted, or was recalled.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or verification failure.
    pub async fn resolve_ref(
        &self,
        name: &RefName,
        selector: Option<&Selector>,
    ) -> Result<Option<CommitId>> {
        let heads = self.resolve_ref_heads(name, selector).await?;
        Ok(heads.into_iter().next())
    }

    /// Lists all active `(RefName, CommitId)` bindings in this domain using
    /// keyset-paginated catalog prefix scans.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or verification failure.
    pub async fn list_refs(&self, selector: Option<&Selector>) -> Result<Vec<(RefName, CommitId)>> {
        let refs_ns = Namespace::parse("refs")?;
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        let mut after: Option<Vec<u8>> = None;

        loop {
            let page = self
                .catalog_scan_page(&refs_ns, b"", after.as_deref(), 512, selector)
                .await?;
            for entry in page.entries {
                let Ok(name_str) = std::str::from_utf8(&entry.key) else {
                    continue;
                };
                if !seen.insert(name_str.to_owned()) {
                    continue;
                }
                let Ok(name) = RefName::parse(name_str) else {
                    continue;
                };
                if let Some(cid) = self.resolve_ref(&name, selector).await? {
                    out.push((name, cid));
                }
            }
            match page.next_after {
                Some(cursor) if !cursor.is_empty() => after = Some(cursor),
                _ => break,
            }
        }

        Ok(out)
    }

    /// Resolves a [`Rev`] (`Ref` or `Commit`) to a verified [`CommitId`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if the reference or commit is absent, or
    /// another [`Error`] on transport or verification failure.
    pub async fn resolve_rev(&self, rev: &Rev, selector: Option<&Selector>) -> Result<CommitId> {
        match rev {
            Rev::Commit(cid) => {
                // Verify the commit object actually exists and decodes cleanly.
                let _ = self.load_commit(*cid).await?;
                Ok(*cid)
            }
            Rev::Ref(name) => self.resolve_ref(name, selector).await?.ok_or_else(|| {
                Error::new(
                    ErrorKind::NotFound,
                    format!("ref `{name}` not found in domain `{}`", self.domain()),
                )
                .with_operation("resolve_rev")
                .with_subject(name.to_string())
            }),
        }
    }

    /// Loads and decodes a verified signed commit object by [`CommitId`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if absent, [`ErrorKind::IntegrityViolation`]
    /// if CBOR decoding fails, or another [`Error`] on transport failure.
    pub async fn load_commit(&self, commit_id: CommitId) -> Result<CommitInfo> {
        let stored = self.load_stored_commit(commit_id.to_core()).await?;
        CommitInfo::from_stored(commit_id, stored)
    }

    /// Loads a canonical Prolly directory [`TreeNode`] by its root [`TreeId`],
    /// downloading only directory metadata nodes (zero file chunks).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if any node is missing,
    /// [`ErrorKind::IntegrityViolation`] if any node fails Prolly validation,
    /// or another [`Error`] on transport failure.
    pub async fn load_tree(&self, tree_id: TreeId) -> Result<TreeNode> {
        let core_root = self.load_core_tree(tree_id.to_core()).await?;
        Ok(TreeNode::from_core(core_root))
    }

    /// Loads the root [`TreeNode`] of `commit_id` (downloading zero file chunks).
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if the commit or any reachable Prolly node is absent
    /// or corrupt.
    pub async fn load_commit_tree(&self, commit_id: CommitId) -> Result<TreeNode> {
        let commit = self.load_commit(commit_id).await?;
        self.load_tree(commit.tree_id).await
    }

    /// Resolves `view` (`<rev>` or `<rev>:<subpath>`) to `(CommitId, TreeNode)`,
    /// downloading zero file chunks.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if the rev or subpath does not exist, or
    /// another [`Error`] on transport or integrity failure.
    pub async fn resolve_view(
        &self,
        view: &TreeView,
        selector: Option<&Selector>,
    ) -> Result<(CommitId, TreeNode)> {
        let cid = self.resolve_rev(&view.rev, selector).await?;
        let root = self.load_commit_tree(cid).await?;
        if view.subpath.is_root() {
            return Ok((cid, root));
        }
        let sub = root.lookup(&view.subpath).cloned().ok_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                format!("subpath `{}` not found at commit {cid}", view.subpath),
            )
            .with_operation("resolve_view")
            .with_subject(view.to_string())
        })?;
        Ok((cid, sub))
    }

    /// Resolves `view` into a lazily backed [`ResolvedTree`], downloading
    /// **zero** file chunks and deferring structural index compilation until
    /// [`ResolvedTree::compile_index`] is invoked.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if the revision, commit, Prolly nodes, or subpath
    /// cannot be resolved.
    pub async fn resolve_tree(
        &self,
        view: &TreeView,
        selector: Option<&Selector>,
    ) -> Result<ResolvedTree> {
        let (cid, tree) = self.resolve_view(view, selector).await?;
        let tree_id = tree.tree_id()?;
        Ok(ResolvedTree {
            commit_id: Some(cid),
            tree_id,
            tree,
            domain: self.read_only(),
            index: Arc::new(OnceCell::new()),
        })
    }

    /// Streams verified file chunks (`O(1 chunk)` RAM) to materialize `tree`
    /// into `dest` using `terrane-checkout::execute_checkout_streaming`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::CheckoutRefused`] if the target directory fails
    /// safety checks, [`ErrorKind::NotFound`] if any referenced blob is absent,
    /// or [`ErrorKind::Io`] on filesystem failure.
    pub async fn checkout_tree(
        &self,
        tree: &TreeNode,
        dest: &Path,
        options: CheckoutOptions,
    ) -> Result<CheckoutReceipt> {
        let tree_id = tree.tree_id()?;
        let core_tree = tree.to_core();
        let dest_owned = dest.to_path_buf();
        let domain = self.read_only();
        let rt_handle = tokio::runtime::Handle::current();

        let op_count = tokio::task::spawn_blocking(move || -> Result<usize> {
            let ops = execute_checkout_streaming(&dest_owned, &core_tree, |cref, file| {
                let blob_id = BlobId::from_core(*cref);
                rt_handle.block_on(async {
                    let mut reader = domain
                        .open_blob(blob_id)
                        .await
                        .map_err(|err| CheckoutError::Content(err.to_string()))?;
                    let mut written = 0u64;
                    while let Some(chunk) = reader
                        .next_chunk()
                        .await
                        .map_err(|err| CheckoutError::Content(err.to_string()))?
                    {
                        file.write_all(&chunk).map_err(|source| CheckoutError::Io {
                            path: dest_owned.clone(),
                            source,
                        })?;
                        written = written.saturating_add(chunk.len() as u64);
                    }
                    Ok(written)
                })
            })
            .map_err(map_checkout_error)?;

            if options.readonly_normalized {
                normalize_readonly_tree(&dest_owned, &core_tree)?;
            }

            Ok(ops.len())
        })
        .await
        .map_err(|err| {
            Error::new(
                ErrorKind::Internal,
                format!("checkout worker task failed: {err}"),
            )
            .with_operation("checkout_tree")
        })??;

        Ok(CheckoutReceipt {
            tree_id,
            operations: op_count,
        })
    }

    /// Computes the canonical sealed [`FileId`]
    /// (`BLAKE3("terrane-file-v1\0" || file_bytes)`) by streaming `blob_id` one
    /// verified chunk at a time (`O(1 chunk)` RAM).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if the blob is absent, or another
    /// [`Error`] on transport or integrity failure.
    pub async fn compute_sealed_file_id(&self, blob_id: BlobId) -> Result<FileId> {
        let mut reader = self.open_blob(blob_id).await?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(FILE_DOMAIN.as_bytes());
        hasher.update(&[0x00]);
        while let Some(chunk) = reader.next_chunk().await? {
            hasher.update(&chunk);
        }
        Ok(FileId::from_bytes(*hasher.finalize().as_bytes()))
    }

    /// Computes the structural diff between `old` and `new` tree views without
    /// downloading file payloads.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if either view cannot be resolved.
    pub async fn diff(
        &self,
        old: &TreeView,
        new: &TreeView,
        selector: Option<&Selector>,
    ) -> Result<Vec<TreeChange>> {
        let (_, old_tree) = self.resolve_view(old, selector).await?;
        let (_, new_tree) = self.resolve_view(new, selector).await?;
        let raw_changes = diff_trees(&old_tree.to_core(), &new_tree.to_core());
        let mut out = Vec::with_capacity(raw_changes.len());
        for change in raw_changes {
            match change {
                CoreChange::Added { path, node } => out.push(TreeChange::Added {
                    path: EntryPath::from_raw_segments(&path)?,
                    node: TreeNode::from_core(node),
                }),
                CoreChange::Changed { path, node } => {
                    let entry_path = EntryPath::from_raw_segments(&path)?;
                    let old = old_tree
                        .lookup(&entry_path)
                        .cloned()
                        .unwrap_or_else(TreeNode::empty_dir);
                    out.push(TreeChange::Changed {
                        path: entry_path,
                        old,
                        new: TreeNode::from_core(node),
                    });
                }
                CoreChange::Removed { path } => out.push(TreeChange::Removed {
                    path: EntryPath::from_raw_segments(&path)?,
                }),
            }
        }
        Ok(out)
    }

    /// Walks commit history reachable from `rev`, sorted descending by commit
    /// timestamp (with commit digest tie-breaker), optionally capped at `limit`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if `rev` cannot be resolved or commits cannot be loaded.
    pub async fn log(
        &self,
        rev: &Rev,
        limit: Option<usize>,
        selector: Option<&Selector>,
    ) -> Result<Vec<CommitInfo>> {
        let head = self.resolve_rev(rev, selector).await?;
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        let mut entries = Vec::new();
        visited.insert(head);
        queue.push_back(head);

        while let Some(cid) = queue.pop_front() {
            let info = self.load_commit(cid).await?;
            for &parent in &info.parents {
                if visited.insert(parent) {
                    queue.push_back(parent);
                }
            }
            entries.push(info);
        }

        entries.sort_by(|a, b| {
            b.time
                .cmp(&a.time)
                .then_with(|| a.commit_id.cmp(&b.commit_id))
        });
        if let Some(cap) = limit {
            entries.truncate(cap);
        }
        Ok(entries)
    }

    /// Attributes the current entry at `path` within `view` to the commit that
    /// originally introduced it.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if the view or `path` is absent, or
    /// another [`Error`] on transport or verification failure.
    pub async fn blame(
        &self,
        view: &TreeView,
        path: &EntryPath,
        selector: Option<&Selector>,
    ) -> Result<BlameInfo> {
        let head_cid = self.resolve_rev(&view.rev, selector).await?;
        let mut full_segments = view.subpath.to_raw_segments();
        full_segments.extend(path.to_raw_segments());
        let full_path = EntryPath::from_raw_segments(&full_segments)?;

        let history = self.build_commit_history_trees(head_cid.to_core()).await?;
        let blame_res = history
            .blame(
                |tree, p| tree.lookup(p).cloned(),
                &head_cid.to_core(),
                &full_segments,
            )
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::NotFound,
                    format!("path `{full_path}` not found at commit {head_cid}"),
                )
                .with_operation("blame")
                .with_subject(full_path.to_string())
            })?;

        let introduced = self
            .load_commit(CommitId::from_core(blame_res.introduced))
            .await?;
        let carried_by = blame_res
            .carried_by
            .into_iter()
            .map(CommitId::from_core)
            .collect();

        Ok(BlameInfo {
            path: full_path,
            introduced,
            carried_by,
        })
    }

    /// Streams missing object closures for `refs` (or all live refs in this
    /// domain when `refs` is empty) into `target`, enforcing tag immutability,
    /// fast-forward ancestry, bidirectional recall checks, and `Has`
    /// deduplication with `O(SEAL_AT)` peak RAM.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Conflict`] on tag collision or non-fast-forward
    /// branch update, [`ErrorKind::Recalled`] if any object or authoring token
    /// in the closure is recalled in either domain, or another [`Error`] on
    /// transport failure.
    pub async fn sync_to(
        &self,
        target: &DomainClient<ReadWrite>,
        refs: &[RefName],
        selector: Option<&Selector>,
    ) -> Result<SyncReceipt> {
        let refs_to_sync: Vec<(RefName, CommitId)> = if refs.is_empty() {
            self.list_refs(selector).await?
        } else {
            let mut selected = Vec::with_capacity(refs.len());
            for name in refs {
                let cid = self.resolve_ref(name, selector).await?.ok_or_else(|| {
                    Error::new(
                        ErrorKind::NotFound,
                        format!(
                            "source ref `{name}` not found in domain `{}`",
                            self.domain()
                        ),
                    )
                    .with_operation("sync_to")
                    .with_subject(name.to_string())
                })?;
                selected.push((name.clone(), cid));
            }
            selected
        };

        let src_recalls = self
            .client()
            .read_transport()
            .load_recall_set(self.domain())
            .await?;
        let dst_recalls = target
            .client()
            .read_transport()
            .load_recall_set(target.domain())
            .await?;

        let mut pending_updates: Vec<(RefName, CommitId, Vec<CommitId>)> = Vec::new();
        let mut session = target.begin_write()?;
        let mut transferred_ids: BTreeSet<Digest> = BTreeSet::new();
        let mut objects_transferred = 0usize;

        for (name, src_cid) in refs_to_sync {
            let dst_heads = target.resolve_ref_heads(&name, selector).await?;
            if dst_heads.contains(&src_cid) {
                continue;
            }
            if name.is_tag() && !dst_heads.is_empty() {
                return Err(Error::new(
                    ErrorKind::Conflict,
                    format!(
                        "cannot overwrite immutable tag `{name}`: destination points to {}",
                        dst_heads[0]
                    ),
                )
                .with_operation("sync_to")
                .with_subject(name.to_string()));
            }

            let transferred = self
                .stream_commit_closure_to(
                    "sync_to",
                    src_cid,
                    &name,
                    &dst_heads,
                    target,
                    &mut session,
                    &[&src_recalls, &dst_recalls],
                    &mut transferred_ids,
                )
                .await?;
            objects_transferred = objects_transferred.saturating_add(transferred);

            let parents = if name.is_tag() { Vec::new() } else { dst_heads };
            pending_updates.push((name, src_cid, parents));
        }

        if pending_updates.is_empty() {
            return Ok(SyncReceipt {
                refs_updated: 0,
                objects_transferred: 0,
                packs_uploaded: 0,
            });
        }

        let delta = session.finish().await?;
        let packs_uploaded = delta.packs.len();
        let refs_updated = pending_updates.len();
        let refs_ns = Namespace::parse("refs")?;

        let mut wal_entries = Vec::with_capacity(pending_updates.len());
        for (name, commit_id, parents) in pending_updates {
            let op = RefOp::Advance {
                commit_id: commit_id.to_core(),
                parents: parents.into_iter().map(CommitId::to_core).collect(),
            };
            let meta = encode_ref_op(&op).map_err(|err| {
                Error::new(ErrorKind::Internal, format!("encode ref op: {err}"))
                    .with_operation("sync_to")
            })?;
            wal_entries.push(WalEntrySpec::live(
                refs_ns.clone(),
                name.as_str().as_bytes().to_vec(),
                ObjectDigest::from_bytes(commit_id.into_bytes()),
                meta,
            ));
        }

        let _ = target.publish_wal(&delta, &wal_entries).await?;

        Ok(SyncReceipt {
            refs_updated,
            objects_transferred,
            packs_uploaded,
        })
    }

    // -----------------------------------------------------------------------
    // Internal async helpers on DomainClient<M>
    // -----------------------------------------------------------------------

    async fn load_stored_commit(&self, id: Digest) -> Result<StoredCommit> {
        let cid = CommitId::from_core(id);
        let raw = self
            .get_object(ObjectKind::Commit, ObjectDigest::from_core(id))
            .await?
            .ok_or_else(|| {
                Error::new(ErrorKind::NotFound, format!("commit {cid} not found"))
                    .with_operation("load_commit")
                    .with_subject(cid.to_string())
            })?;
        let stored = decode_commit(&raw).map_err(|err| {
            Error::new(
                ErrorKind::IntegrityViolation,
                format!("decode commit {cid}: {err}"),
            )
            .with_operation("load_commit")
            .with_subject(cid.to_string())
        })?;
        let pre = commit_preimage(&stored).map_err(|err| {
            Error::new(
                ErrorKind::IntegrityViolation,
                format!("commit {cid} signing preimage failed: {err}"),
            )
            .with_operation("load_commit")
            .with_subject(cid.to_string())
        })?;
        if !Ed25519StrictScheme.verify(&stored.signer, &pre, &stored.signature) {
            return Err(Error::new(
                ErrorKind::IntegrityViolation,
                format!("commit {cid} failed strict Ed25519 signature verification"),
            )
            .with_operation("load_commit")
            .with_subject(cid.to_string()));
        }
        Ok(stored)
    }

    async fn load_commit_ancestors(
        &self,
        seeds: &[Digest],
    ) -> Result<BTreeMap<Digest, Vec<Digest>>> {
        let mut commits: BTreeMap<Digest, Vec<Digest>> = BTreeMap::new();
        let mut queue: VecDeque<Digest> = VecDeque::new();
        for &seed in seeds {
            if !commits.contains_key(&seed) {
                queue.push_back(seed);
            }
        }
        while let Some(cid) = queue.pop_front() {
            if commits.contains_key(&cid) {
                continue;
            }
            let Ok(commit) = self.load_stored_commit(cid).await else {
                commits.insert(cid, Vec::new());
                continue;
            };
            for &parent in &commit.parents {
                if !commits.contains_key(&parent) {
                    queue.push_back(parent);
                }
            }
            commits.insert(cid, commit.parents);
        }

        let mut ancestors: BTreeMap<Digest, Vec<Digest>> = BTreeMap::new();
        for &cid in commits.keys() {
            let mut visited = BTreeSet::new();
            let mut bfs = VecDeque::new();
            if let Some(parents) = commits.get(&cid) {
                for &p in parents {
                    if visited.insert(p) {
                        bfs.push_back(p);
                    }
                }
            }
            while let Some(cur) = bfs.pop_front() {
                if let Some(parents) = commits.get(&cur) {
                    for &p in parents {
                        if visited.insert(p) {
                            bfs.push_back(p);
                        }
                    }
                }
            }
            ancestors.insert(cid, visited.into_iter().collect());
        }
        Ok(ancestors)
    }

    async fn load_core_tree(&self, root_digest: Digest) -> Result<Node> {
        let mut nodes: BTreeMap<Digest, Vec<u8>> = BTreeMap::new();
        let mut queue: VecDeque<Digest> = VecDeque::new();
        queue.push_back(root_digest);

        while let Some(nid) = queue.pop_front() {
            if nodes.contains_key(&nid) {
                continue;
            }
            let raw = self
                .get_object(ObjectKind::Node, ObjectDigest::from_core(nid))
                .await?
                .ok_or_else(|| {
                    Error::new(
                        ErrorKind::NotFound,
                        format!("tree node {} not found", ObjectDigest::from_core(nid)),
                    )
                    .with_operation("load_tree")
                    .with_subject(ObjectDigest::from_core(nid).to_string())
                })?;
            let decoded = decode_node(&raw).map_err(|err| {
                Error::new(
                    ErrorKind::IntegrityViolation,
                    format!("decode tree node {}: {err}", ObjectDigest::from_core(nid)),
                )
                .with_operation("load_tree")
            })?;
            match decoded {
                StoredNode::Leaf(entries) => {
                    for (_, entry) in entries {
                        if let StoredEntry::Dir(sub_id) = entry
                            && !nodes.contains_key(&sub_id)
                        {
                            queue.push_back(sub_id);
                        }
                    }
                }
                StoredNode::Inner { children, .. } => {
                    for child in children {
                        if !nodes.contains_key(&child.id) {
                            queue.push_back(child.id);
                        }
                    }
                }
            }
            nodes.insert(nid, raw.into_vec());
        }

        tree_load(
            &mut |id| nodes.get(id).cloned(),
            &root_digest,
            MAX_TREE_DEPTH,
        )
        .map_err(|err| {
            Error::new(
                ErrorKind::IntegrityViolation,
                format!(
                    "validate Prolly tree {}: {err}",
                    TreeId::from_core(root_digest)
                ),
            )
            .with_operation("load_tree")
        })
    }

    async fn build_commit_history_digests(
        &self,
        seeds: &[Digest],
    ) -> Result<History<Digest, Digest>> {
        let mut map = BTreeMap::new();
        let mut queue: VecDeque<Digest> = seeds.iter().copied().collect();
        while let Some(cid) = queue.pop_front() {
            if map.contains_key(&cid) {
                continue;
            }
            let commit = self.load_stored_commit(cid).await?;
            for &parent in &commit.parents {
                if !map.contains_key(&parent) {
                    queue.push_back(parent);
                }
            }
            map.insert(cid, commit);
        }
        build_topological_history(map)
    }

    async fn build_commit_history_trees(&self, head: Digest) -> Result<History<Node, Digest>> {
        let mut map = BTreeMap::new();
        let mut queue = VecDeque::new();
        queue.push_back(head);
        while let Some(cid) = queue.pop_front() {
            if map.contains_key(&cid) {
                continue;
            }
            let commit = self.load_stored_commit(cid).await?;
            let tree = self.load_core_tree(commit.tree).await?;
            for &parent in &commit.parents {
                if !map.contains_key(&parent) {
                    queue.push_back(parent);
                }
            }
            map.insert(
                cid,
                terrane_core::history::Commit {
                    tree,
                    parents: commit.parents,
                    author: commit.author,
                    time: commit.time,
                    message: commit.message,
                    token: commit.token,
                    signer: commit.signer,
                    signature: commit.signature,
                },
            );
        }
        build_topological_history(map)
    }

    /// Streams one commit's reachable object closure into `session` on `target`
    /// without materializing file chunks in RAM:
    ///
    /// 1. Walks the commit DAG first (tiny metadata) to enforce fast-forward
    ///    ancestry and recall checks on commits and authoring tokens.
    /// 2. Walks reachable Prolly directory nodes, deduplicating against `target`
    ///    via `has_objects`, checking recalls on every digest, and streaming
    ///    missing file chunks one chunk at a time into `session`.
    #[allow(clippy::too_many_arguments)]
    async fn stream_commit_closure_to(
        &self,
        action: &'static str,
        root_commit: CommitId,
        target_ref: &RefName,
        dst_heads: &[CommitId],
        target: &DomainClient<ReadWrite>,
        session: &mut WriteSession,
        recall_sets: &[&RecallSet],
        transferred_ids: &mut BTreeSet<Digest>,
    ) -> Result<usize> {
        let mut transferred_count = 0usize;

        // Pass 1: Walk commit DAG (metadata only) for fast-forward ancestry & recalls.
        let mut commit_bytes: Vec<(Digest, Vec<u8>)> = Vec::new();
        let mut tree_roots: Vec<Digest> = Vec::new();
        let mut visited_commits: BTreeSet<Digest> = BTreeSet::new();
        let mut commit_queue: VecDeque<Digest> = VecDeque::new();
        commit_queue.push_back(root_commit.to_core());

        while let Some(cid) = commit_queue.pop_front() {
            if !visited_commits.insert(cid) {
                continue;
            }
            check_digest_not_recalled(action, root_commit, cid, recall_sets)?;

            let raw = self
                .get_object(ObjectKind::Commit, ObjectDigest::from_core(cid))
                .await?
                .ok_or_else(|| {
                    Error::new(
                        ErrorKind::NotFound,
                        format!(
                            "commit {} not found during `{action}`",
                            CommitId::from_core(cid)
                        ),
                    )
                    .with_operation(action)
                })?;
            let decoded = decode_commit(&raw).map_err(|err| {
                Error::new(
                    ErrorKind::IntegrityViolation,
                    format!("decode commit {}: {err}", CommitId::from_core(cid)),
                )
                .with_operation(action)
            })?;

            if decoded.token != Digest::ZERO {
                check_token_not_recalled(action, root_commit, cid, decoded.token, recall_sets)?;
            }

            tree_roots.push(decoded.tree);
            for &parent in &decoded.parents {
                if !visited_commits.contains(&parent) {
                    commit_queue.push_back(parent);
                }
            }
            commit_bytes.push((cid, raw.into_vec()));
        }

        // Enforce fast-forward ancestry for non-tag refs.
        if !target_ref.is_tag() {
            for &dst_head in dst_heads {
                if !visited_commits.contains(&dst_head.to_core()) {
                    return Err(Error::new(
                        ErrorKind::Conflict,
                        format!(
                            "non-fast-forward `{action}` on `{target_ref}`: destination head \
                             {dst_head} is not an ancestor of {root_commit}"
                        ),
                    )
                    .with_operation(action)
                    .with_subject(target_ref.to_string()));
                }
            }
        }

        // Pass 2: Stream Prolly tree nodes and file chunks (one chunk at a time).
        let mut seen_nodes: BTreeSet<Digest> = BTreeSet::new();
        let mut seen_files: BTreeSet<ContentRef> = BTreeSet::new();
        let mut node_queue: VecDeque<Digest> = tree_roots.into_iter().collect();

        while let Some(nid) = node_queue.pop_front() {
            if !seen_nodes.insert(nid) {
                continue;
            }
            check_digest_not_recalled(action, root_commit, nid, recall_sets)?;

            let raw_node = self
                .get_object(ObjectKind::Node, ObjectDigest::from_core(nid))
                .await?
                .ok_or_else(|| {
                    Error::new(
                        ErrorKind::NotFound,
                        format!(
                            "tree node {} not found during `{action}`",
                            ObjectDigest::from_core(nid)
                        ),
                    )
                    .with_operation(action)
                })?;
            let decoded_node = decode_node(&raw_node).map_err(|err| {
                Error::new(
                    ErrorKind::IntegrityViolation,
                    format!("decode tree node {}: {err}", ObjectDigest::from_core(nid)),
                )
                .with_operation(action)
            })?;

            match decoded_node {
                StoredNode::Leaf(entries) => {
                    let mut batch_inline: Vec<Digest> = Vec::new();
                    let mut batch_manifests: Vec<Digest> = Vec::new();

                    for (_, entry) in entries {
                        match entry {
                            StoredEntry::Dir(sub_id) => {
                                if !seen_nodes.contains(&sub_id) {
                                    node_queue.push_back(sub_id);
                                }
                            }
                            StoredEntry::File { content, .. } => {
                                if !seen_files.insert(content) {
                                    continue;
                                }
                                match content {
                                    ContentRef::Inline(chunk_id) => {
                                        check_digest_not_recalled(
                                            action,
                                            root_commit,
                                            chunk_id,
                                            recall_sets,
                                        )?;
                                        batch_inline.push(chunk_id);
                                    }
                                    ContentRef::Chunked(manifest_id) => {
                                        check_digest_not_recalled(
                                            action,
                                            root_commit,
                                            manifest_id,
                                            recall_sets,
                                        )?;
                                        batch_manifests.push(manifest_id);
                                    }
                                }
                            }
                            StoredEntry::Symlink(_) => {}
                        }
                    }

                    // Stream missing inline chunks one by one after batch `Has` dedup.
                    transferred_count = transferred_count.saturating_add(
                        self.stream_missing_objects(
                            action,
                            ObjectKind::Chunk,
                            &batch_inline,
                            target,
                            session,
                            transferred_ids,
                        )
                        .await?,
                    );

                    // Stream each chunked manifest's missing chunks one by one.
                    for manifest_id in batch_manifests {
                        let raw_manifest = self
                            .get_object(ObjectKind::Manifest, ObjectDigest::from_core(manifest_id))
                            .await?
                            .ok_or_else(|| {
                                Error::new(
                                    ErrorKind::NotFound,
                                    format!(
                                        "manifest {} not found during `{action}`",
                                        ObjectDigest::from_core(manifest_id)
                                    ),
                                )
                                .with_operation(action)
                            })?;
                        let manifest = decode_manifest(&raw_manifest).map_err(|err| {
                            Error::new(
                                ErrorKind::IntegrityViolation,
                                format!("decode manifest: {err}"),
                            )
                            .with_operation(action)
                        })?;

                        let mut chunk_ids = Vec::with_capacity(manifest.chunks.len());
                        for (chunk_id, _) in manifest.chunks {
                            check_digest_not_recalled(action, root_commit, chunk_id, recall_sets)?;
                            chunk_ids.push(chunk_id);
                        }

                        transferred_count = transferred_count.saturating_add(
                            self.stream_missing_objects(
                                action,
                                ObjectKind::Chunk,
                                &chunk_ids,
                                target,
                                session,
                                transferred_ids,
                            )
                            .await?,
                        );

                        if transferred_ids.insert(manifest_id) {
                            let exists = target
                                .has_objects(&[(
                                    ObjectKind::Manifest,
                                    ObjectDigest::from_core(manifest_id),
                                )])
                                .await?;
                            if !exists.first().copied().unwrap_or(false) {
                                let _ = session
                                    .put_object(ObjectKind::Manifest, &raw_manifest)
                                    .await?;
                                transferred_count = transferred_count.saturating_add(1);
                            }
                        }
                    }
                }
                StoredNode::Inner { children, .. } => {
                    for child in children {
                        if !seen_nodes.contains(&child.id) {
                            node_queue.push_back(child.id);
                        }
                    }
                }
            }

            if transferred_ids.insert(nid) {
                let exists = target
                    .has_objects(&[(ObjectKind::Node, ObjectDigest::from_core(nid))])
                    .await?;
                if !exists.first().copied().unwrap_or(false) {
                    let _ = session.put_object(ObjectKind::Node, &raw_node).await?;
                    transferred_count = transferred_count.saturating_add(1);
                }
            }
        }

        // Pass 3: Push missing commits into the metadata lane.
        let commit_checks: Vec<(ObjectKind, ObjectDigest)> = commit_bytes
            .iter()
            .map(|(id, _)| (ObjectKind::Commit, ObjectDigest::from_core(*id)))
            .collect();
        let present = if commit_checks.is_empty() {
            Vec::new()
        } else {
            target.has_objects(&commit_checks).await?
        };
        for ((cid, raw), exists) in commit_bytes.into_iter().zip(present) {
            if !exists && transferred_ids.insert(cid) {
                let _ = session.put_object(ObjectKind::Commit, &raw).await?;
                transferred_count = transferred_count.saturating_add(1);
            }
        }

        Ok(transferred_count)
    }

    async fn stream_missing_objects(
        &self,
        action: &'static str,
        kind: ObjectKind,
        ids: &[Digest],
        target: &DomainClient<ReadWrite>,
        session: &mut WriteSession,
        transferred_ids: &mut BTreeSet<Digest>,
    ) -> Result<usize> {
        let mut candidates: Vec<Digest> = Vec::new();
        for &id in ids {
            if !transferred_ids.contains(&id) {
                candidates.push(id);
            }
        }
        if candidates.is_empty() {
            return Ok(0);
        }

        let mut transferred = 0usize;
        for batch in candidates.chunks(SYNC_HAS_BATCH_SIZE) {
            let query: Vec<(ObjectKind, ObjectDigest)> = batch
                .iter()
                .map(|&id| (kind, ObjectDigest::from_core(id)))
                .collect();
            let present = target.has_objects(&query).await?;
            for (&id, exists) in batch.iter().zip(present) {
                if exists || !transferred_ids.insert(id) {
                    continue;
                }
                let raw = self
                    .get_object(kind, ObjectDigest::from_core(id))
                    .await?
                    .ok_or_else(|| {
                        Error::new(
                            ErrorKind::NotFound,
                            format!(
                                "{kind} object {} missing during `{action}`",
                                ObjectDigest::from_core(id)
                            ),
                        )
                        .with_operation(action)
                    })?;
                let _ = session.put_object(kind, &raw).await?;
                transferred = transferred.saturating_add(1);
            }
        }

        Ok(transferred)
    }
}

// ---------------------------------------------------------------------------
// Write methods on WriteSession, DomainClient<ReadWrite>, TerraneClient<ReadWrite>
// ---------------------------------------------------------------------------

impl WriteSession {
    /// Streams `source_dir` through `terrane-checkout::scan_directory_streaming`,
    /// uploads deduplicated chunks, manifests, and canonical Prolly directory
    /// nodes with `O(SEAL_AT)` peak RAM, and returns [`IngestedDirectory`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `source_dir` contains unsupported
    /// entries, [`ErrorKind::Io`] on filesystem errors, or another [`Error`] on
    /// upload failure.
    pub async fn ingest_directory(&mut self, source_dir: &Path) -> Result<IngestedDirectory> {
        type ObjBatch = Vec<(Kind, Vec<u8>)>;

        let (tx, mut rx) = tokio::sync::mpsc::channel::<ObjBatch>(4);
        let dir_owned = source_dir.to_path_buf();

        let scan_join = tokio::task::spawn_blocking(move || {
            let mut pending: ObjBatch = Vec::new();
            let mut pending_bytes = 0usize;
            let found =
                scan_directory_streaming(&dir_owned, ChunkerProfile::production_ref(), |obj| {
                    pending_bytes = pending_bytes.saturating_add(obj.body.len());
                    pending.push((obj.kind, obj.body));
                    if pending.len() >= INGEST_BATCH_MAX_ITEMS
                        || pending_bytes >= INGEST_BATCH_MAX_BYTES
                    {
                        let batch = std::mem::take(&mut pending);
                        pending_bytes = 0;
                        tx.blocking_send(batch).map_err(|_| {
                            CheckoutError::Content(
                                "object upload channel closed during directory ingest".to_owned(),
                            )
                        })?;
                    }
                    Ok(())
                })?;
            if !pending.is_empty() {
                tx.blocking_send(pending).map_err(|_| {
                    CheckoutError::Content(
                        "object upload channel closed during directory ingest".to_owned(),
                    )
                })?;
            }
            Ok::<_, CheckoutError>(found)
        });

        let mut upload_err: Option<Error> = None;
        while let Some(batch) = rx.recv().await {
            if upload_err.is_some() {
                continue;
            }
            for (kind, body) in batch {
                if let Err(err) = self.put_object(kind_from_core(kind), &body).await {
                    upload_err = Some(err);
                    break;
                }
            }
        }

        let found = scan_join
            .await
            .map_err(|err| {
                Error::new(
                    ErrorKind::Internal,
                    format!("directory ingest worker panicked: {err}"),
                )
                .with_operation("ingest_directory")
            })?
            .map_err(map_checkout_error)?;

        if let Some(err) = upload_err {
            return Err(err);
        }

        let core_tree = ingest_root(&found).map_err(|bad_path| {
            let joined = bad_path
                .iter()
                .map(|seg| String::from_utf8_lossy(seg))
                .collect::<Vec<_>>()
                .join("/");
            Error::invalid_input(format!(
                "directory contains unsupported entry `{joined}` for Terrane tree"
            ))
            .with_operation("ingest_directory")
            .with_subject(source_dir.display().to_string())
        })?;

        let tree = TreeNode::from_core(core_tree);
        let tree_id = self.stage_tree(&tree).await?;
        let file_count = tree.file_count();
        let total_bytes = tree.total_file_bytes();

        Ok(IngestedDirectory {
            tree,
            tree_id,
            file_count,
            total_bytes,
        })
    }

    /// Encodes and stages all canonical Prolly directory nodes for `tree` into
    /// this session's metadata pack lane, returning its canonical [`TreeId`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `tree` is non-canonical, or
    /// another [`Error`] on upload failure.
    pub async fn stage_tree(&mut self, tree: &TreeNode) -> Result<TreeId> {
        let core_tree = tree.to_core();
        let tid = root_id(&core_tree).map_err(|err| {
            Error::invalid_input(format!("compute Prolly root ID: {err}"))
                .with_operation("stage_tree")
        })?;
        let nodes = written_nodes(&core_tree).map_err(|err| {
            Error::invalid_input(format!("encode Prolly tree nodes: {err}"))
                .with_operation("stage_tree")
        })?;
        for obj in nodes {
            let _ = self.put_object(ObjectKind::Node, &obj.body).await?;
        }
        Ok(TreeId::from_core(tid))
    }

    /// Signs a canonical Terrane commit pointing at `tree_id` using this
    /// session's writer credentials, stages the commit object into the metadata
    /// lane, and returns its [`CommitId`].
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on signing, encoding, or upload failure.
    pub async fn stage_signed_commit(
        &mut self,
        tree_id: TreeId,
        meta: &CommitMetadata,
    ) -> Result<CommitId> {
        let parents = meta.parents.clone().unwrap_or_default();
        let (commit_id, encoded) = self.write_transport().build_signed_commit(
            self.writer_id(),
            tree_id,
            parents,
            &meta.author,
            &meta.message,
            meta.time,
        )?;
        let _ = self.put_object(ObjectKind::Commit, &encoded).await?;
        Ok(commit_id)
    }
}

impl DomainClient<ReadWrite> {
    /// Streams `source_dir` into this domain, signs a commit inheriting the
    /// current heads of `ref_name`, and publishes the updated ref atomically.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `ref_name` is a `tags/` ref, or
    /// another [`Error`] on ingestion, signing, or WAL publication failure.
    pub async fn commit_directory(
        &self,
        ref_name: &RefName,
        source_dir: &Path,
        author: &str,
        message: &str,
    ) -> Result<CommitReceipt> {
        if ref_name.is_tag() {
            return Err(Error::invalid_input(format!(
                "cannot commit directly to immutable tag `{ref_name}`"
            ))
            .with_operation("commit_directory")
            .with_subject(ref_name.to_string()));
        }

        let mut session = self.begin_write()?;
        let ingested = session.ingest_directory(source_dir).await?;
        let parents = self.resolve_ref_heads(ref_name, None).await?;
        let meta = CommitMetadata::new(author, message).with_parents(parents.clone());
        let commit_id = session.stage_signed_commit(ingested.tree_id, &meta).await?;
        let delta = session.finish().await?;

        let wal = self
            .publish_ref_advance(&delta, ref_name, commit_id, parents)
            .await?;

        Ok(CommitReceipt {
            commit_id,
            tree_id: ingested.tree_id,
            ref_name: ref_name.clone(),
            wal_seq: wal.seq,
            file_count: ingested.file_count,
            total_bytes: ingested.total_bytes,
        })
    }

    /// Stages `tree` and a signed commit into this domain and advances
    /// `ref_name` atomically.
    ///
    /// All blobs referenced by regular files inside `tree` must already exist
    /// in this domain (or be uploaded via [`WriteSession`] first).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `ref_name` is a `tags/` ref or
    /// `tree` is non-canonical, or another [`Error`] on upload or WAL failure.
    pub async fn commit_tree(
        &self,
        ref_name: &RefName,
        tree: &TreeNode,
        meta: CommitMetadata,
    ) -> Result<CommitReceipt> {
        if ref_name.is_tag() {
            return Err(Error::invalid_input(format!(
                "cannot commit directly to immutable tag `{ref_name}`"
            ))
            .with_operation("commit_tree")
            .with_subject(ref_name.to_string()));
        }

        let parents = match meta.parents {
            Some(p) => p,
            None => self.resolve_ref_heads(ref_name, None).await?,
        };
        let eff_meta = CommitMetadata {
            author: meta.author,
            message: meta.message,
            parents: Some(parents.clone()),
            time: meta.time,
        };

        let mut session = self.begin_write()?;
        let tree_id = session.stage_tree(tree).await?;
        let commit_id = session.stage_signed_commit(tree_id, &eff_meta).await?;
        let delta = session.finish().await?;

        let wal = self
            .publish_ref_advance(&delta, ref_name, commit_id, parents)
            .await?;

        Ok(CommitReceipt {
            commit_id,
            tree_id,
            ref_name: ref_name.clone(),
            wal_seq: wal.seq,
            file_count: tree.file_count(),
            total_bytes: tree.total_file_bytes(),
        })
    }

    /// Creates a new `heads/` branch `new_ref` pointing at `from`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `new_ref` is not under `heads/`,
    /// [`ErrorKind::Conflict`] if `new_ref` already exists, [`ErrorKind::NotFound`]
    /// if `from` does not exist, or another [`Error`] on WAL failure.
    pub async fn fork_ref(
        &self,
        new_ref: &RefName,
        from: &Rev,
        selector: Option<&Selector>,
    ) -> Result<CommitId> {
        let (cid, _) = self.fork_ref_receipt(new_ref, from, selector).await?;
        Ok(cid)
    }

    /// Creates a new `heads/` branch `new_ref` pointing at `from`, returning
    /// both the resolved [`CommitId`] and the [`WalPublishReceipt`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `new_ref` is not under `heads/`,
    /// [`ErrorKind::Conflict`] if `new_ref` already exists, [`ErrorKind::NotFound`]
    /// if `from` does not exist, or another [`Error`] on WAL failure.
    pub async fn fork_ref_receipt(
        &self,
        new_ref: &RefName,
        from: &Rev,
        selector: Option<&Selector>,
    ) -> Result<(CommitId, WalPublishReceipt)> {
        if !new_ref.is_head() {
            return Err(Error::invalid_input(format!(
                "fork target `{new_ref}` must live under `heads/`"
            ))
            .with_operation("fork_ref")
            .with_subject(new_ref.to_string()));
        }
        if self.resolve_ref(new_ref, selector).await?.is_some() {
            return Err(Error::new(
                ErrorKind::Conflict,
                format!("ref `{new_ref}` already exists"),
            )
            .with_operation("fork_ref")
            .with_subject(new_ref.to_string()));
        }

        let cid = self.resolve_rev(from, selector).await?;
        let delta = self.begin_write()?.finish().await?;
        let receipt = self
            .publish_ref_advance(&delta, new_ref, cid, Vec::new())
            .await?;
        Ok((cid, receipt))
    }

    /// Creates an immutable `tags/` reference `tag` pointing at `target`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `tag` is not under `tags/`,
    /// [`ErrorKind::Conflict`] if `tag` already exists, [`ErrorKind::NotFound`]
    /// if `target` does not exist, or another [`Error`] on WAL failure.
    pub async fn tag_ref(
        &self,
        tag: &RefName,
        target: &Rev,
        selector: Option<&Selector>,
    ) -> Result<CommitId> {
        let (cid, _) = self.tag_ref_receipt(tag, target, selector).await?;
        Ok(cid)
    }

    /// Creates an immutable `tags/` reference `tag` pointing at `target`,
    /// returning both the resolved [`CommitId`] and the [`WalPublishReceipt`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `tag` is not under `tags/`,
    /// [`ErrorKind::Conflict`] if `tag` already exists, [`ErrorKind::NotFound`]
    /// if `target` does not exist, or another [`Error`] on WAL failure.
    pub async fn tag_ref_receipt(
        &self,
        tag: &RefName,
        target: &Rev,
        selector: Option<&Selector>,
    ) -> Result<(CommitId, WalPublishReceipt)> {
        if !tag.is_tag() {
            return Err(Error::invalid_input(format!(
                "tag target `{tag}` must live under `tags/`"
            ))
            .with_operation("tag_ref")
            .with_subject(tag.to_string()));
        }
        if self.resolve_ref(tag, selector).await?.is_some() {
            return Err(Error::new(
                ErrorKind::Conflict,
                format!("immutable tag `{tag}` already exists"),
            )
            .with_operation("tag_ref")
            .with_subject(tag.to_string()));
        }

        let cid = self.resolve_rev(target, selector).await?;
        let delta = self.begin_write()?.finish().await?;
        let receipt = self
            .publish_ref_advance(&delta, tag, cid, Vec::new())
            .await?;
        Ok((cid, receipt))
    }

    /// Deletes a live non-tag reference by publishing a superseding
    /// `RefOp::Delete` WAL entry.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `ref_name` is a `tags/` ref,
    /// [`ErrorKind::NotFound`] if `ref_name` is absent, or another [`Error`]
    /// on WAL failure.
    pub async fn delete_ref(
        &self,
        ref_name: &RefName,
        selector: Option<&Selector>,
    ) -> Result<WalPublishReceipt> {
        if ref_name.is_tag() {
            return Err(
                Error::invalid_input(format!("cannot delete immutable tag `{ref_name}`"))
                    .with_operation("delete_ref")
                    .with_subject(ref_name.to_string()),
            );
        }

        let heads = self.resolve_ref_heads(ref_name, selector).await?;
        if heads.is_empty() {
            return Err(
                Error::new(ErrorKind::NotFound, format!("ref `{ref_name}` not found"))
                    .with_operation("delete_ref")
                    .with_subject(ref_name.to_string()),
            );
        }

        let op = RefOp::Delete {
            supersedes: heads.into_iter().map(CommitId::to_core).collect(),
        };
        let meta = encode_ref_op(&op).map_err(|err| {
            Error::new(ErrorKind::Internal, format!("encode ref delete op: {err}"))
                .with_operation("delete_ref")
        })?;
        let refs_ns = Namespace::parse("refs")?;
        let entry = WalEntrySpec::live(
            refs_ns,
            ref_name.as_str().as_bytes().to_vec(),
            ObjectDigest::ZERO,
            meta,
        );
        let delta = self.begin_write()?.finish().await?;
        self.publish_wal(&delta, &[entry]).await
    }

    /// Performs a three-way structural tree merge of `other` into `target_ref`
    /// under `policy`, signs a merge commit, and advances `target_ref`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] if `target_ref` or `other` is absent,
    /// [`ErrorKind::Conflict`] on ambiguous merge base or unresolved merge
    /// conflicts under [`MergePolicy::Fail`], or another [`Error`] on failure.
    pub async fn merge_ref(
        &self,
        target_ref: &RefName,
        other: &Rev,
        policy: MergePolicy,
        author: &str,
        message: &str,
        selector: Option<&Selector>,
    ) -> Result<CommitReceipt> {
        if target_ref.is_tag() {
            return Err(Error::invalid_input(format!(
                "cannot merge into immutable tag `{target_ref}`"
            ))
            .with_operation("merge_ref")
            .with_subject(target_ref.to_string()));
        }

        let ours_heads = self.resolve_ref_heads(target_ref, selector).await?;
        let Some(&ours_cid) = ours_heads.first() else {
            return Err(Error::new(
                ErrorKind::NotFound,
                format!("target ref `{target_ref}` not found"),
            )
            .with_operation("merge_ref")
            .with_subject(target_ref.to_string()));
        };
        let theirs_cid = self.resolve_rev(other, selector).await?;

        let ours_commit = self.load_commit(ours_cid).await?;
        let theirs_commit = self.load_commit(theirs_cid).await?;
        let ours_tree = self.load_core_tree(ours_commit.tree_id.to_core()).await?;
        let theirs_tree = self.load_core_tree(theirs_commit.tree_id.to_core()).await?;

        let history = self
            .build_commit_history_digests(&[ours_cid.to_core(), theirs_cid.to_core()])
            .await?;
        let base_tree = match history.merge_base(&ours_cid.to_core(), &theirs_cid.to_core()) {
            MergeBaseResult::Unique(base_cid) => {
                let base_commit = self.load_stored_commit(base_cid).await?;
                self.load_core_tree(base_commit.tree).await?
            }
            MergeBaseResult::None => Node::empty_dir(),
            MergeBaseResult::Ambiguous(bases) => {
                return Err(Error::new(
                    ErrorKind::Conflict,
                    format!("ambiguous merge base ({} candidates)", bases.len()),
                )
                .with_operation("merge_ref")
                .with_subject(target_ref.to_string()));
            }
        };

        let merged_core = core_merge_trees(policy.to_core(), &base_tree, &ours_tree, &theirs_tree)
            .map_err(|paths| {
                let rendered: Vec<String> = paths
                    .iter()
                    .map(|p| {
                        p.iter()
                            .map(|seg| String::from_utf8_lossy(seg))
                            .collect::<Vec<_>>()
                            .join("/")
                    })
                    .collect();
                Error::new(
                    ErrorKind::Conflict,
                    format!("merge conflicts at: {}", rendered.join(", ")),
                )
                .with_operation("merge_ref")
                .with_subject(target_ref.to_string())
            })?;

        let mut parents = ours_heads;
        if !parents.contains(&theirs_cid) {
            parents.push(theirs_cid);
        }

        let merged_tree = TreeNode::from_core(merged_core);
        let meta = CommitMetadata::new(author, message).with_parents(parents);
        self.commit_tree(target_ref, &merged_tree, meta).await
    }

    async fn publish_ref_advance(
        &self,
        delta: &crate::client::SealedDelta,
        ref_name: &RefName,
        commit_id: CommitId,
        parents: Vec<CommitId>,
    ) -> Result<WalPublishReceipt> {
        let op = RefOp::Advance {
            commit_id: commit_id.to_core(),
            parents: parents.into_iter().map(CommitId::to_core).collect(),
        };
        let meta = encode_ref_op(&op).map_err(|err| {
            Error::new(ErrorKind::Internal, format!("encode ref advance op: {err}"))
                .with_operation("publish_ref")
        })?;
        let refs_ns = Namespace::parse("refs")?;
        let entry = WalEntrySpec::live(
            refs_ns,
            ref_name.as_str().as_bytes().to_vec(),
            ObjectDigest::from_bytes(commit_id.into_bytes()),
            meta,
        );
        self.publish_wal(delta, &[entry]).await
    }
}

impl TerraneClient<ReadWrite> {
    /// Streams the transitive object closure reachable from `rev` in
    /// `from_domain` into `into_domain` and advances `target_ref`, enforcing
    /// distinct domains, tag immutability, fast-forward ancestry, bidirectional
    /// recall filtering, and `Has` deduplication with `O(SEAL_AT)` peak RAM.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `from_domain == into_domain`,
    /// [`ErrorKind::Conflict`] on tag collision or non-fast-forward update,
    /// [`ErrorKind::Recalled`] if any object or authoring token in the closure
    /// is recalled in either domain, or another [`Error`] on failure.
    pub async fn promote(
        &self,
        from_domain: &Domain,
        rev: &Rev,
        into_domain: &Domain,
        target_ref: &RefName,
        selector: Option<&Selector>,
    ) -> Result<PromoteReceipt> {
        if from_domain == into_domain {
            return Err(Error::invalid_input(
                "promote requires distinct source and target disclosure domains",
            )
            .with_operation("promote"));
        }

        let src = self.domain(from_domain.clone());
        let dst = self.domain(into_domain.clone());

        let commit_id = src.resolve_rev(rev, selector).await?;
        let dst_heads = dst.resolve_ref_heads(target_ref, None).await?;

        if target_ref.is_tag()
            && let Some(&existing) = dst_heads.first()
            && existing != commit_id
        {
            return Err(Error::new(
                ErrorKind::Conflict,
                format!(
                    "immutable tag `{target_ref}` already exists in `{into_domain}` pointing to {existing}"
                ),
            )
            .with_operation("promote")
            .with_subject(target_ref.to_string()));
        }

        let from_recalls = self.read_transport().load_recall_set(from_domain).await?;
        let into_recalls = self.read_transport().load_recall_set(into_domain).await?;

        let mut session = dst.begin_write()?;
        let mut transferred_ids = BTreeSet::new();
        let objects_transferred = src
            .stream_commit_closure_to(
                "promote",
                commit_id,
                target_ref,
                &dst_heads,
                &dst,
                &mut session,
                &[&from_recalls, &into_recalls],
                &mut transferred_ids,
            )
            .await?;

        let delta = session.finish().await?;
        let packs_uploaded = delta.packs.len();
        let parents = if target_ref.is_tag() {
            Vec::new()
        } else {
            dst_heads
        };
        let wal = dst
            .publish_ref_advance(&delta, target_ref, commit_id, parents)
            .await?;

        Ok(PromoteReceipt {
            commit_id,
            from_domain: from_domain.clone(),
            into_domain: into_domain.clone(),
            target_ref: target_ref.clone(),
            wal_seq: wal.seq,
            objects_transferred,
            packs_uploaded,
        })
    }
}

// ---------------------------------------------------------------------------
// SyncTerraneClient bridge for synchronous callers (e.g. aos-sandbox)
// ---------------------------------------------------------------------------

struct BridgeRuntime {
    handle: tokio::runtime::Handle,
    runtime: Option<tokio::runtime::Runtime>,
}

impl BridgeRuntime {
    fn new(runtime: tokio::runtime::Runtime) -> Self {
        let handle = runtime.handle().clone();
        Self {
            handle,
            runtime: Some(runtime),
        }
    }

    fn block_on<F: std::future::Future>(&self, fut: F) -> F::Output {
        self.handle.block_on(fut)
    }
}

impl Drop for BridgeRuntime {
    fn drop(&mut self) {
        if let Some(rt) = self.runtime.take() {
            // Dropping a Tokio runtime inside an active Tokio worker thread
            // panics unless `shutdown_background` is used.
            if tokio::runtime::Handle::try_current().is_ok() {
                rt.shutdown_background();
            } else {
                drop(rt);
            }
        }
    }
}

/// Thin synchronous facade wrapping a [`TerraneClient<M>`] with a dedicated
/// Tokio runtime bridge so synchronous callers can execute Terrane operations
/// safely without managing an async runtime.
pub struct SyncTerraneClient<M: AccessMode = ReadWrite> {
    client: TerraneClient<M>,
    runtime: Arc<BridgeRuntime>,
}

impl<M: AccessMode> Clone for SyncTerraneClient<M> {
    fn clone(&self) -> Self {
        Self {
            client: self.client.clone(),
            runtime: Arc::clone(&self.runtime),
        }
    }
}

impl<M: AccessMode> fmt::Debug for SyncTerraneClient<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncTerraneClient")
            .field("client", &self.client)
            .finish()
    }
}

impl<M: AccessMode> SyncTerraneClient<M> {
    /// Wraps an existing async [`TerraneClient<M>`] with a dedicated background
    /// Tokio runtime.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::Internal`] if constructing the Tokio runtime fails.
    pub fn from_client(client: TerraneClient<M>) -> Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|err| {
                Error::new(
                    ErrorKind::Internal,
                    format!("build SyncTerraneClient Tokio runtime: {err}"),
                )
                .with_operation("sync_client_new")
                .with_source(err)
            })?;
        Ok(Self {
            client,
            runtime: Arc::new(BridgeRuntime::new(runtime)),
        })
    }

    /// Borrows the underlying async [`TerraneClient<M>`].
    #[must_use]
    pub const fn inner(&self) -> &TerraneClient<M> {
        &self.client
    }

    /// Downgrades this synchronous handle to a read-only [`SyncTerraneClient<ReadOnly>`].
    #[must_use]
    pub fn read_only(&self) -> SyncTerraneClient<ReadOnly> {
        SyncTerraneClient {
            client: self.client.read_only(),
            runtime: Arc::clone(&self.runtime),
        }
    }

    /// Runs an async future on the bridge's dedicated Tokio runtime, safely
    /// cooperating if the caller is already executing inside a Tokio worker
    /// thread.
    pub fn block_on<F>(&self, fut: F) -> F::Output
    where
        F: std::future::Future + Send,
        F::Output: Send,
    {
        if tokio::runtime::Handle::try_current().is_ok() {
            let rt = Arc::clone(&self.runtime);
            std::thread::scope(|scope| {
                let handle = scope.spawn(move || rt.block_on(fut));
                match handle.join() {
                    Ok(output) => output,
                    Err(payload) => std::panic::resume_unwind(payload),
                }
            })
        } else {
            self.runtime.block_on(fut)
        }
    }

    /// Synchronously fetches the store's `STORE` descriptor metadata.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, missing descriptor, or integrity failure.
    pub fn store_info(&self) -> Result<StoreInfo> {
        let client = self.client.clone();
        self.block_on(async move { client.store_info().await })
    }

    /// Synchronously loads and verifies a signed commit object by [`CommitId`].
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if absent or if signature/CBOR verification fails.
    pub fn load_commit(&self, domain: &Domain, commit_id: CommitId) -> Result<CommitInfo> {
        let dom = self.client.domain(domain.clone());
        self.block_on(async move { dom.load_commit(commit_id).await })
    }

    /// Synchronously resolves a [`RefName`] in `domain`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or verification failure.
    pub fn resolve_ref(
        &self,
        domain: &Domain,
        name: &RefName,
        selector: Option<&Selector>,
    ) -> Result<Option<CommitId>> {
        let dom = self.client.domain(domain.clone());
        let name = name.clone();
        let sel = selector.cloned();
        self.block_on(async move { dom.resolve_ref(&name, sel.as_ref()).await })
    }

    /// Synchronously resolves a [`TreeView`] into a [`ResolvedTree`].
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if the view cannot be resolved.
    pub fn resolve_tree(
        &self,
        domain: &Domain,
        view: &TreeView,
        selector: Option<&Selector>,
    ) -> Result<ResolvedTree> {
        let dom = self.client.domain(domain.clone());
        let view = view.clone();
        let sel = selector.cloned();
        self.block_on(async move { dom.resolve_tree(&view, sel.as_ref()).await })
    }

    /// Synchronously compiles (or retrieves) the cached [`LoadedIndex`] for a
    /// [`ResolvedTree`].
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if compiling the structural index fails.
    pub fn compile_resolved_index(&self, resolved: &ResolvedTree) -> Result<LoadedIndex> {
        let resolved = resolved.clone();
        self.block_on(async move { resolved.compile_index().await.cloned() })
    }

    /// Synchronously checks out `tree` into `dest`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on checkout refusal, missing blob, or I/O failure.
    pub fn checkout_tree(
        &self,
        domain: &Domain,
        tree: &TreeNode,
        dest: &Path,
        options: CheckoutOptions,
    ) -> Result<CheckoutReceipt> {
        let dom = self.client.domain(domain.clone());
        let tree = tree.clone();
        let dest = dest.to_path_buf();
        self.block_on(async move { dom.checkout_tree(&tree, &dest, options).await })
    }
}

impl SyncTerraneClient<ReadWrite> {
    /// Synchronously streams `source_dir` and commits it to `ref_name` in `domain`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on ingestion, signing, or WAL publication failure.
    pub fn commit_directory(
        &self,
        domain: &Domain,
        ref_name: &RefName,
        source_dir: &Path,
        author: &str,
        message: &str,
    ) -> Result<CommitReceipt> {
        let dom = self.client.domain(domain.clone());
        let ref_name = ref_name.clone();
        let source_dir = source_dir.to_path_buf();
        let author = author.to_owned();
        let message = message.to_owned();
        self.block_on(async move {
            dom.commit_directory(&ref_name, &source_dir, &author, &message)
                .await
        })
    }

    /// Synchronously promotes `rev` from `from_domain` into `into_domain`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on domain, conflict, recall, or transport failure.
    pub fn promote(
        &self,
        from_domain: &Domain,
        rev: &Rev,
        into_domain: &Domain,
        target_ref: &RefName,
        selector: Option<&Selector>,
    ) -> Result<PromoteReceipt> {
        let client = self.client.clone();
        let from_domain = from_domain.clone();
        let rev = rev.clone();
        let into_domain = into_domain.clone();
        let target_ref = target_ref.clone();
        let sel = selector.cloned();
        self.block_on(async move {
            client
                .promote(&from_domain, &rev, &into_domain, &target_ref, sel.as_ref())
                .await
        })
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn resolve_branch_heads_from_tiers<F>(
    required_local: &[CatalogScopedLabel],
    recalls: &RecallSet,
    ancestors_of: &F,
    all_key_variants: &[CatalogVariant],
    named: &[RefBinding],
    tiers: &[CatalogTier],
) -> Vec<Digest>
where
    F: Fn(&Digest) -> Vec<Digest>,
{
    select_tiered(
        |tier| {
            let tier_bindings: Vec<RefBinding> = named
                .iter()
                .filter(|b| b.variant.satisfies_tier(required_local, tier))
                .cloned()
                .collect();
            let tier_raw: Vec<&CatalogVariant> = all_key_variants
                .iter()
                .filter(|v| v.satisfies_tier(required_local, tier))
                .collect();
            let tier_tombs =
                active_tier_tombstones(required_local, recalls, tier, all_key_variants);

            let live_bindings: Vec<RefBinding> = tier_bindings
                .iter()
                .filter(|b| {
                    !tier_tombs
                        .iter()
                        .any(|tomb| tombstone_supersedes(tomb, &b.variant))
                })
                .cloned()
                .collect();

            let heads: Vec<RefBinding> = active_heads(ancestors_of, recalls, &live_bindings)
                .into_iter()
                .filter(|h| {
                    !tier_tombs
                        .iter()
                        .any(|tomb| variant_better(tomb, &h.variant))
                })
                .collect();

            let head_variants: Vec<CatalogVariant> =
                heads.iter().map(|h| h.variant.clone()).collect();
            match pick_best_variant(&head_variants) {
                Some(winner) => {
                    let mut out = vec![winner.content_id];
                    for binding in &heads {
                        if let RefOp::Advance { commit_id, .. } = binding.op
                            && !out.contains(&commit_id)
                        {
                            out.push(commit_id);
                        }
                    }
                    TierOutcome::Selected(out)
                }
                None => {
                    let had_delete = live_bindings.iter().any(|b| match b.op {
                        RefOp::Delete { .. } => {
                            !is_recalled(recalls, &b.variant) && b.variant.kind == EntryKind::Live
                        }
                        RefOp::Advance { .. } => false,
                    });
                    let had_recalled = tier_bindings.iter().any(|b| match b.op {
                        RefOp::Advance { .. } => is_recalled(recalls, &b.variant),
                        RefOp::Delete { .. } => false,
                    }) || tier_raw.iter().any(|v| is_recalled(recalls, v));
                    classify_empty_tier(had_delete || !tier_tombs.is_empty(), had_recalled)
                }
            }
        },
        tiers,
    )
    .unwrap_or_default()
}

fn check_digest_not_recalled(
    action: &'static str,
    root_commit: CommitId,
    digest: Digest,
    recall_sets: &[&RecallSet],
) -> Result<()> {
    for recalls in recall_sets {
        let matched = recalls.entries.iter().any(|r| {
            matches!(
                r.target,
                CatalogRecallTarget::ContentDigest(d) | CatalogRecallTarget::UnsignedPayload(d)
                    if d == digest
            )
        });
        if matched {
            return Err(Error::new(
                ErrorKind::Recalled,
                format!(
                    "cannot `{action}` {root_commit}: object {} is permanently recalled",
                    ObjectDigest::from_core(digest)
                ),
            )
            .with_operation(action)
            .with_subject(ObjectDigest::from_core(digest).to_string()));
        }
    }
    Ok(())
}

fn check_token_not_recalled(
    action: &'static str,
    root_commit: CommitId,
    commit_id: Digest,
    token_id: Digest,
    recall_sets: &[&RecallSet],
) -> Result<()> {
    for recalls in recall_sets {
        let matched = recalls.entries.iter().any(|r| {
            matches!(
                r.target,
                CatalogRecallTarget::TokenId { id, .. } if id == token_id
            )
        });
        if matched {
            return Err(Error::new(
                ErrorKind::Recalled,
                format!(
                    "cannot `{action}` {root_commit}: commit {} was authored by recalled token {}",
                    CommitId::from_core(commit_id),
                    ObjectDigest::from_core(token_id)
                ),
            )
            .with_operation(action)
            .with_subject(CommitId::from_core(commit_id).to_string()));
        }
    }
    Ok(())
}

const fn kind_from_core(kind: Kind) -> ObjectKind {
    match kind {
        Kind::Chunk => ObjectKind::Chunk,
        Kind::Manifest => ObjectKind::Manifest,
        Kind::Node => ObjectKind::Node,
        Kind::Commit => ObjectKind::Commit,
        Kind::Pack => ObjectKind::Pack,
        Kind::Token => ObjectKind::Token,
    }
}

fn build_topological_history<T>(
    mut commits: BTreeMap<Digest, terrane_core::history::Commit<T, Digest>>,
) -> Result<History<T, Digest>> {
    let mut history = History::new();
    while !commits.is_empty() {
        let ready: Vec<Digest> = commits
            .iter()
            .filter(|(_, commit)| commit.parents.iter().all(|p| history.contains(p)))
            .map(|(cid, _)| *cid)
            .collect();
        if ready.is_empty() {
            return Err(Error::new(
                ErrorKind::IntegrityViolation,
                "commit DAG contains a cycle or missing parent commit",
            )
            .with_operation("build_commit_history"));
        }
        for cid in ready {
            if let Some(commit) = commits.remove(&cid) {
                history.add(cid, commit).map_err(|_| {
                    Error::new(
                        ErrorKind::IntegrityViolation,
                        "failed to insert commit into DAG history",
                    )
                    .with_operation("build_commit_history")
                })?;
            }
        }
    }
    Ok(history)
}

fn map_checkout_error(err: CheckoutError) -> Error {
    let kind = match &err {
        CheckoutError::Refused(_) | CheckoutError::NotCanonical => ErrorKind::CheckoutRefused,
        CheckoutError::Content(_) | CheckoutError::SizeMismatch { .. } => {
            ErrorKind::IntegrityViolation
        }
        CheckoutError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
            ErrorKind::NotFound
        }
        CheckoutError::Io { .. } => ErrorKind::Io,
    };
    Error::new(kind, err.to_string())
        .with_operation("checkout")
        .with_source(err)
}

fn normalize_readonly_tree(root: &Path, node: &Node) -> Result<()> {
    // Explicit post-order stack so child files/dirs are normalized before
    // sealing their parent directory `0o555`.
    let mut stack: Vec<(PathBuf, &Node, bool)> = vec![(root.to_path_buf(), node, false)];
    while let Some((path, cur, visited)) = stack.pop() {
        match cur {
            Node::Dir(entries) => {
                if visited {
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o555)).map_err(
                        |err| {
                            Error::from_io(
                                "checkout_readonly_normalize",
                                Some(path.display().to_string()),
                                err,
                            )
                        },
                    )?;
                } else {
                    stack.push((path.clone(), cur, true));
                    for (name, child) in entries {
                        let child_name = std::str::from_utf8(name).map_err(|_| {
                            Error::invalid_input("non-UTF-8 entry name during checkout")
                        })?;
                        stack.push((path.join(child_name), child, false));
                    }
                }
            }
            Node::File { executable, .. } => {
                let mode = if *executable { 0o555 } else { 0o444 };
                fs::set_permissions(&path, fs::Permissions::from_mode(mode)).map_err(|err| {
                    Error::from_io(
                        "checkout_readonly_normalize",
                        Some(path.display().to_string()),
                        err,
                    )
                })?;
            }
            Node::Symlink(_) => {}
        }
    }
    Ok(())
}
