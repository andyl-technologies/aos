//! REAPI v2 content-addressable store (CAS), Action Cache (AC), capabilities,
//! transitive output verification, and retention
//! (`Terrane.Cache.Reapi`, `Terrane.Cache.Retention.Reapi`).
//!
//! # Tree layout
//!
//! ```text
//! cas/sha256/<64 lowercase hex>    one SHA-256 blob
//! cas/blake3/<64 lowercase hex>    one BLAKE3 blob
//! ac/sha256/<64 lowercase hex>     one SHA-256 action result
//! ac/blake3/<64 lowercase hex>     one BLAKE3 action result
//! ```

use std::collections::BTreeSet;

use prost::Message as _;
use terrane_authz::Verb;
use terrane_cache_core::layout::{
    CacheContents, blake3_hex, bytes_of, dir_at, erase_entry, file_at, insert_entry, set_entry,
    sha256_hex, valid_hash,
};
use terrane_cache_core::retention::{Forgets, retain};
use terrane_cache_core::side::{EntryPath, Side, expired, side_of, squash_tree};
use terrane_core::tree::Node;
use thiserror::Error;

use crate::reapi_proto;

/// Top-level blob directory name (`cas`).
pub const CAS_DIR: &[u8] = b"cas";

/// Top-level action result directory name (`ac`).
pub const AC_DIR: &[u8] = b"ac";

/// Supported REAPI v2 digest algorithms (`Terrane.Cache.Reapi.DigestAlg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum DigestAlg {
    /// SHA-256 (`DigestFunction.Value.SHA256`).
    #[default]
    Sha256,
    /// BLAKE3 (`DigestFunction.Value.BLAKE3`).
    Blake3,
}

impl DigestAlg {
    /// Every supported digest algorithm in canonical order.
    pub const ALL: [Self; 2] = [Self::Sha256, Self::Blake3];

    /// Returns the subdirectory name for this algorithm (`sha256` or `blake3`).
    #[must_use]
    pub const fn dir(self) -> &'static [u8] {
        match self {
            Self::Sha256 => b"sha256",
            Self::Blake3 => b"blake3",
        }
    }

    /// Returns the canonical ASCII name (`"sha256"` or `"blake3"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
        }
    }

    /// Computes the 64 lowercase hexadecimal digest of `bytes` under `self`.
    #[must_use]
    pub fn hash_hex(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => sha256_hex(bytes),
            Self::Blake3 => blake3_hex(bytes),
        }
    }
}

/// Supported REAPI v2 compressors (`Terrane.Cache.Reapi.Compressor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Compressor {
    /// Uncompressed (`IDENTITY`).
    Identity,
    /// Zstandard (`ZSTD`).
    Zstd,
}

impl Compressor {
    /// Returns the canonical lowercase compressor name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Zstd => "zstd",
        }
    }
}

/// REAPI v2 `ServerCapabilities` (`Terrane.Cache.Reapi.Capabilities`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    /// The `instance_name` served by this cache instance.
    pub instance_name: Vec<u8>,
    /// Supported digest functions.
    pub digest_functions: Vec<DigestAlg>,
    /// Supported CAS compressors.
    pub supported_compressors: Vec<Compressor>,
    /// Whether `UpdateActionResult` is permitted on this instance.
    pub action_cache_update_enabled: bool,
}

/// Gateway settings for one REAPI cache instance (`Terrane.Cache.Reapi.Config`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The REAPI v2 `instance_name` served on this ref.
    pub instance_name: Vec<u8>,
    /// Whether `UpdateActionResult` is enabled.
    pub action_cache_update_enabled: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            instance_name: Vec::new(),
            action_cache_update_enabled: true,
        }
    }
}

/// Computes the advertised [`Capabilities`] for `cfg`
/// (`Terrane.Cache.Reapi.capabilities`).
#[must_use]
pub fn capabilities(cfg: &Config) -> Capabilities {
    Capabilities {
        instance_name: cfg.instance_name.clone(),
        digest_functions: DigestAlg::ALL.to_vec(),
        supported_compressors: vec![Compressor::Identity, Compressor::Zstd],
        action_cache_update_enabled: cfg.action_cache_update_enabled,
    }
}

/// A REAPI v2 digest: algorithm, 64 lowercase hex digits, and byte size
/// (`Terrane.Cache.Reapi.BlobDigest`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlobDigest {
    /// Digest algorithm (`sha256` or `blake3`).
    pub alg: DigestAlg,
    /// Lowercase 64-char hex digest.
    pub hash: Vec<u8>,
    /// Byte length of the hashed payload.
    pub size: u64,
}

/// Computes the [`BlobDigest`] of `bytes` under `alg`
/// (`Terrane.Cache.Reapi.digestOf`).
#[must_use]
pub fn digest_of(alg: DigestAlg, bytes: &[u8]) -> BlobDigest {
    BlobDigest {
        alg,
        hash: alg.hash_hex(bytes),
        size: bytes.len() as u64,
    }
}

/// Returns the digest of the empty blob under `alg`
/// (`Terrane.Cache.Reapi.emptyDigest`).
#[must_use]
pub fn empty_digest(alg: DigestAlg) -> BlobDigest {
    digest_of(alg, b"")
}

/// REAPI surface write operation (`Terrane.Cache.Reapi.Op`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Store a blob verified against `digest`.
    WriteBlob {
        /// Expected blob digest.
        digest: BlobDigest,
        /// Raw blob bytes.
        bytes: Vec<u8>,
    },
    /// Record an `ActionResult` under `action`.
    UpdateActionResult {
        /// Action digest.
        action: BlobDigest,
        /// Serialized `ActionResult` payload.
        result: Vec<u8>,
    },
    /// Evict a CAS blob (issued only by retention).
    EvictBlob {
        /// Digest algorithm namespace.
        alg: DigestAlg,
        /// 64-char lowercase hex digest.
        hash: Vec<u8>,
    },
    /// Evict an Action Cache entry (issued only by retention).
    EvictResult {
        /// Digest algorithm namespace.
        alg: DigestAlg,
        /// 64-char lowercase hex action digest.
        action: Vec<u8>,
    },
}

/// Reason a REAPI request was refused (`Terrane.Cache.Reapi.Error`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ReapiError {
    /// Blob bytes did not match the declared digest and size.
    #[error("blob digest or size mismatch")]
    DigestMismatch,

    /// Action digest hash was not 64 lowercase hexadecimal digits.
    #[error("invalid digest hash")]
    InvalidDigest,

    /// Entry to evict was not present.
    #[error("entry not found")]
    NotFound,

    /// Request `instance_name` did not match the configured instance.
    #[error("unknown instance_name")]
    InvalidInstance,

    /// `UpdateActionResult` is disabled on this instance.
    #[error("action cache updates are disabled")]
    PermissionDenied,
}

impl ReapiError {
    /// Returns the canonical error name used in conformance vectors.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DigestMismatch => "digestMismatch",
            Self::InvalidDigest => "invalidDigest",
            Self::NotFound => "notFound",
            Self::InvalidInstance => "invalidInstance",
            Self::PermissionDenied => "permissionDenied",
        }
    }
}

/// One REAPI v2 RPC call (`Terrane.Cache.Reapi.Call`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    /// `Capabilities.GetCapabilities`.
    GetCapabilities,
    /// `ContentAddressableStorage.FindMissingBlobs`.
    FindMissing(Vec<BlobDigest>),
    /// `BatchReadBlobs` / `ByteStream.Read` for one blob.
    ReadBlob(BlobDigest),
    /// `ActionCache.GetActionResult`.
    GetActionResult(BlobDigest),
    /// Any surface write (`WriteBlob`, `UpdateActionResult`, or retention eviction).
    Write(Op),
}

impl Call {
    /// Returns the Terrane authorization verb required for this call
    /// (`Terrane.Cache.Reapi.Call.verb`).
    #[must_use]
    pub const fn verb(&self) -> Verb {
        match self {
            Self::Write(_) => Verb::Commit,
            Self::GetCapabilities
            | Self::FindMissing(_)
            | Self::ReadBlob(_)
            | Self::GetActionResult(_) => Verb::Read,
        }
    }
}

/// A REAPI v2 request carrying its `instance_name` (`Terrane.Cache.Reapi.Request`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Target REAPI `instance_name`.
    pub instance_name: Vec<u8>,
    /// RPC call payload.
    pub call: Call,
}

/// Answer to one REAPI v2 request (`Terrane.Cache.Reapi.Response`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// `ServerCapabilities` payload.
    Capabilities(Capabilities),
    /// Digests missing from the CAS, in request order.
    Missing(Vec<BlobDigest>),
    /// Blob bytes, or `None` if not found.
    Blob(Option<Vec<u8>>),
    /// Action result bytes, or `None` if absent or missing any output.
    ActionResult(Option<Vec<u8>>),
    /// Write succeeded.
    Written,
    /// Request refused.
    Refused(ReapiError),
}

/// Direct and directory-tree outputs extracted from an `ActionResult`
/// (`Terrane.Cache.Reapi.ActionOutputs`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionOutputs {
    /// Directly referenced output files, stdout, and stderr blob digests.
    pub direct_blobs: Vec<BlobDigest>,
    /// Root `Tree` or `Directory` proto digests from `output_directories`.
    pub output_trees: Vec<BlobDigest>,
}

fn set_alg_entry(tree: &Node, top: &[u8], alg: DigestAlg, hash: &[u8], node: Node) -> Node {
    let inner = dir_at(tree, &[top, alg.dir()]);
    set_entry(
        tree,
        top,
        alg.dir(),
        Node::Dir(insert_entry(inner, hash, node)),
    )
}

fn drop_alg_entry(tree: &Node, top: &[u8], alg: DigestAlg, hash: &[u8]) -> Node {
    let inner = dir_at(tree, &[top, alg.dir()]);
    set_entry(tree, top, alg.dir(), Node::Dir(erase_entry(inner, hash)))
}

/// Reads a blob from `tree`, always serving the empty blob for `digest.alg`
/// (`Terrane.Cache.Reapi.readBlob`).
#[must_use]
pub fn read_blob<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    digest: &BlobDigest,
) -> Option<Vec<u8>> {
    if *digest == empty_digest(digest.alg) {
        return Some(Vec::new());
    }
    let bytes = file_at(contents, tree, &[CAS_DIR, digest.alg.dir(), &digest.hash])?;
    if bytes.len() as u64 == digest.size {
        Some(bytes)
    } else {
        None
    }
}

/// Returns whether `digest` is present in `tree` and `contents` without
/// decoding the full blob payload.
#[must_use]
pub fn blob_exists<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    digest: &BlobDigest,
) -> bool {
    if *digest == empty_digest(digest.alg) {
        return true;
    }
    match tree.lookup(&[CAS_DIR, digest.alg.dir(), &digest.hash]) {
        Some(Node::File { size, content, .. }) => *size == digest.size && contents.exists(content),
        _ => false,
    }
}

/// Returns all digests in `digests` that [`blob_exists`] cannot serve, in
/// request order (`Terrane.Cache.Reapi.findMissing`).
#[must_use]
pub fn find_missing<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    digests: &[BlobDigest],
) -> Vec<BlobDigest> {
    digests
        .iter()
        .filter(|digest| !blob_exists(contents, tree, digest))
        .cloned()
        .collect()
}

fn digest_visit_key(digest: &BlobDigest) -> Vec<u8> {
    let mut key = Vec::with_capacity(digest.alg.dir().len() + 1 + digest.hash.len());
    key.extend_from_slice(digest.alg.dir());
    key.push(b':');
    key.extend_from_slice(&digest.hash);
    key
}

/// Expands a frontier of `Tree` / `Directory` proto digests up to `depth`
/// levels using `children` (`Terrane.Cache.Reapi.expandTrees`), deduplicating
/// visited nodes with a `BTreeSet<Vec<u8>>` so diamond DAGs cannot trigger
/// exponential blowup.
#[must_use]
pub fn expand_trees<C, F>(
    contents: &C,
    tree: &Node,
    children: &F,
    depth: usize,
    frontier: &[BlobDigest],
) -> Vec<BlobDigest>
where
    C: CacheContents + ?Sized,
    F: Fn(&[u8]) -> Vec<BlobDigest>,
{
    let mut visited: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut collected: Vec<BlobDigest> = Vec::new();
    let mut current: Vec<BlobDigest> = Vec::new();

    for digest in frontier {
        if visited.insert(digest_visit_key(digest)) {
            collected.push(digest.clone());
            current.push(digest.clone());
        }
    }

    for _ in 0..depth {
        if current.is_empty() {
            break;
        }
        let mut next_frontier = Vec::new();
        for digest in &current {
            if let Some(bytes) = read_blob(contents, tree, digest) {
                for child in children(&bytes) {
                    if visited.insert(digest_visit_key(&child)) {
                        collected.push(child.clone());
                        next_frontier.push(child);
                    }
                }
            }
        }
        current = next_frontier;
    }

    collected
}

/// Default maximum directory nesting depth traversed by
/// [`extract_action_result_outputs`].
pub const DEFAULT_MAX_TREE_DEPTH: usize = 64;

fn collect_directory_digests(
    alg: DigestAlg,
    dir: &reapi_proto::Directory,
    out: &mut Vec<BlobDigest>,
) -> Option<()> {
    for file in &dir.files {
        let d = file.digest.as_ref()?;
        let blob = d.clone().into_blob(alg)?;
        out.push(blob);
    }
    for sub in &dir.directories {
        let d = sub.digest.as_ref()?;
        let blob = d.clone().into_blob(alg)?;
        out.push(blob);
    }
    Some(())
}

/// Extracts every CAS blob digest transitively required by a decoded REAPI v2
/// [`reapi_proto::ActionResult`], including direct output files, stdout/stderr,
/// and all file/directory digests inside `output_directories` (`Tree` and
/// `Directory` protobufs).
///
/// Fails closed (returns `None`) if any digest is invalid, any referenced
/// `Tree` or `Directory` protobuf fails to decode, or directory nesting
/// exceeds [`DEFAULT_MAX_TREE_DEPTH`].
#[must_use]
pub fn extract_action_result_outputs<C: CacheContents + ?Sized>(
    alg: DigestAlg,
    result: &reapi_proto::ActionResult,
    contents: &C,
    tree: &Node,
) -> Option<Vec<BlobDigest>> {
    let mut visited: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut out: Vec<BlobDigest> = Vec::new();
    let mut push_unique = |digest: BlobDigest| {
        if visited.insert(digest_visit_key(&digest)) {
            out.push(digest);
        }
    };

    for file in &result.output_files {
        if let Some(d) = &file.digest {
            let blob = d.clone().into_blob(alg)?;
            push_unique(blob);
        }
    }
    if let Some(d) = &result.stdout_digest {
        let blob = d.clone().into_blob(alg)?;
        push_unique(blob);
    }
    if let Some(d) = &result.stderr_digest {
        let blob = d.clone().into_blob(alg)?;
        push_unique(blob);
    }

    let mut dir_roots: Vec<BlobDigest> = Vec::new();

    for out_dir in &result.output_directories {
        if let Some(td) = &out_dir.tree_digest {
            let tree_blob = td.clone().into_blob(alg)?;
            push_unique(tree_blob.clone());
            if let Some(raw_tree) = read_blob(contents, tree, &tree_blob) {
                let parsed_tree = reapi_proto::Tree::decode(raw_tree.as_slice()).ok()?;
                let mut tree_children = Vec::new();
                if let Some(root) = &parsed_tree.root {
                    collect_directory_digests(alg, root, &mut tree_children)?;
                }
                for child_dir in &parsed_tree.children {
                    collect_directory_digests(alg, child_dir, &mut tree_children)?;
                }
                for d in tree_children {
                    push_unique(d);
                }
            }
        }

        if let Some(rd) = &out_dir.root_directory_digest {
            let root_blob = rd.clone().into_blob(alg)?;
            dir_roots.push(root_blob);
        }
    }

    if !dir_roots.is_empty() {
        let mut dir_visited: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut dir_frontier: Vec<BlobDigest> = Vec::new();
        for root_blob in dir_roots {
            push_unique(root_blob.clone());
            if dir_visited.insert(digest_visit_key(&root_blob)) {
                dir_frontier.push(root_blob);
            }
        }

        for _ in 0..DEFAULT_MAX_TREE_DEPTH {
            if dir_frontier.is_empty() {
                break;
            }
            let mut next_frontier = Vec::new();
            for dir_blob in &dir_frontier {
                let Some(raw_dir) = read_blob(contents, tree, dir_blob) else {
                    continue;
                };
                let parsed_dir = reapi_proto::Directory::decode(raw_dir.as_slice()).ok()?;
                for file in &parsed_dir.files {
                    let d = file.digest.as_ref()?;
                    let blob = d.clone().into_blob(alg)?;
                    push_unique(blob);
                }
                for sub in &parsed_dir.directories {
                    let d = sub.digest.as_ref()?;
                    let blob = d.clone().into_blob(alg)?;
                    push_unique(blob.clone());
                    if dir_visited.insert(digest_visit_key(&blob)) {
                        next_frontier.push(blob);
                    }
                }
            }
            dir_frontier = next_frontier;
        }

        if !dir_frontier.is_empty() {
            return None;
        }
    }

    Some(out)
}

/// Decodes raw protobuf `ActionResult` bytes and extracts all transitive CAS
/// output digests via [`extract_action_result_outputs`].
///
/// Fails closed (returns `None`) if `raw_result` cannot be decoded as a valid
/// [`reapi_proto::ActionResult`] or if any transitive output protobuf is
/// corrupt.
#[must_use]
pub fn extract_action_result_outputs_bytes<C: CacheContents + ?Sized>(
    alg: DigestAlg,
    raw_result: &[u8],
    contents: &C,
    tree: &Node,
) -> Option<Vec<BlobDigest>> {
    let parsed = reapi_proto::ActionResult::decode(raw_result).ok()?;
    extract_action_result_outputs(alg, &parsed, contents, tree)
}

/// Computes the transitive set of all CAS digests required by `result`: every
/// direct blob, every `output_directories` `Tree`/`Directory` proto digest, and
/// every nested file/subdirectory digest reachable within `depth`
/// (`Terrane.Cache.Reapi.transitiveOutputs`).
#[must_use]
pub fn transitive_outputs<C, FD, FC>(
    contents: &C,
    tree: &Node,
    direct: &FD,
    children: &FC,
    depth: usize,
    result: &[u8],
) -> Vec<BlobDigest>
where
    C: CacheContents + ?Sized,
    FD: Fn(&[u8]) -> ActionOutputs,
    FC: Fn(&[u8]) -> Vec<BlobDigest>,
{
    let out = direct(result);
    let mut all = out.direct_blobs;
    all.extend(expand_trees(
        contents,
        tree,
        children,
        depth,
        &out.output_trees,
    ));
    all
}

/// Serves an action result only when `outputs(result)` succeeds (`Some(needed)`)
/// and every digest in `needed` is readable via [`blob_exists`].
///
/// Fails closed (returns `None`) when `outputs(result)` returns `None`, for
/// example on corrupt `ActionResult`, `Tree`, or `Directory` protobufs.
#[must_use]
pub fn get_action_result_checked<C, F>(
    contents: &C,
    tree: &Node,
    outputs: &F,
    action: &BlobDigest,
) -> Option<Vec<u8>>
where
    C: CacheContents + ?Sized,
    F: Fn(&[u8]) -> Option<Vec<BlobDigest>>,
{
    let result = file_at(contents, tree, &[AC_DIR, action.alg.dir(), &action.hash])?;
    let needed = outputs(&result)?;
    if needed
        .iter()
        .all(|digest| blob_exists(contents, tree, digest))
    {
        Some(result)
    } else {
        None
    }
}

/// Serves an action result only when every digest returned by `outputs(result)`
/// is readable via [`read_blob`] (`Terrane.Cache.Reapi.getActionResult`).
#[must_use]
pub fn get_action_result<C, F>(
    contents: &C,
    tree: &Node,
    outputs: &F,
    action: &BlobDigest,
) -> Option<Vec<u8>>
where
    C: CacheContents + ?Sized,
    F: Fn(&[u8]) -> Vec<BlobDigest>,
{
    get_action_result_checked(contents, tree, &|raw| Some(outputs(raw)), action)
}

/// Applies one REAPI surface write to `tree` (`Terrane.Cache.Reapi.apply`).
///
/// # Errors
///
/// Returns [`ReapiError`] on digest mismatch, invalid action digest, or missing
/// eviction target.
pub fn apply<C: CacheContents + ?Sized>(
    contents: &mut C,
    op: &Op,
    tree: &Node,
) -> Result<Node, ReapiError> {
    match op {
        Op::WriteBlob { digest, bytes } => {
            if digest_of(digest.alg, bytes) != *digest {
                return Err(ReapiError::DigestMismatch);
            }
            if bytes.is_empty() {
                return Ok(tree.clone());
            }
            let file_node = contents.file(bytes);
            Ok(set_alg_entry(
                tree,
                CAS_DIR,
                digest.alg,
                &digest.hash,
                file_node,
            ))
        }
        Op::UpdateActionResult { action, result } => {
            if !valid_hash(&action.hash) {
                return Err(ReapiError::InvalidDigest);
            }
            let file_node = contents.file(result);
            Ok(set_alg_entry(
                tree,
                AC_DIR,
                action.alg,
                &action.hash,
                file_node,
            ))
        }
        Op::EvictBlob { alg, hash } => {
            if file_at(contents, tree, &[CAS_DIR, alg.dir(), hash]).is_some() {
                Ok(drop_alg_entry(tree, CAS_DIR, *alg, hash))
            } else {
                Err(ReapiError::NotFound)
            }
        }
        Op::EvictResult { alg, action } => {
            if file_at(contents, tree, &[AC_DIR, alg.dir(), action]).is_some() {
                Ok(drop_alg_entry(tree, AC_DIR, *alg, action))
            } else {
                Err(ReapiError::NotFound)
            }
        }
    }
}

/// Serves one REAPI request against `cfg` and `tree` (`Terrane.Cache.Reapi.serve`).
pub fn serve<C, F>(
    cfg: &Config,
    contents: &mut C,
    outputs: &F,
    req: &Request,
    tree: &Node,
) -> (Response, Node)
where
    C: CacheContents + ?Sized,
    F: Fn(&[u8]) -> Vec<BlobDigest>,
{
    if req.instance_name != cfg.instance_name {
        return (Response::Refused(ReapiError::InvalidInstance), tree.clone());
    }

    match &req.call {
        Call::GetCapabilities => (Response::Capabilities(capabilities(cfg)), tree.clone()),
        Call::FindMissing(digests) => (
            Response::Missing(find_missing(contents, tree, digests)),
            tree.clone(),
        ),
        Call::ReadBlob(digest) => (
            Response::Blob(read_blob(contents, tree, digest)),
            tree.clone(),
        ),
        Call::GetActionResult(action) => (
            Response::ActionResult(get_action_result(contents, tree, outputs, action)),
            tree.clone(),
        ),
        Call::Write(op) => {
            if matches!(op, Op::UpdateActionResult { .. }) && !cfg.action_cache_update_enabled {
                return (
                    Response::Refused(ReapiError::PermissionDenied),
                    tree.clone(),
                );
            }
            match apply(contents, op, tree) {
                Ok(next) => (Response::Written, next),
                Err(err) => (Response::Refused(err), tree.clone()),
            }
        }
    }
}

/// Decides REAPI well-formedness: canonical tree and every readable blob under
/// `cas/<alg>/` is named by its `<alg>` hex digest (`Terrane.Cache.Reapi.check`).
#[must_use]
pub fn check<C: CacheContents + ?Sized>(contents: &C, tree: &Node) -> bool {
    if !tree.is_canonical() {
        return false;
    }
    for alg in DigestAlg::ALL {
        for (hash, node) in dir_at(tree, &[CAS_DIR, alg.dir()]) {
            if let Some(bytes) = bytes_of(contents, Some(node))
                && *hash != alg.hash_hex(&bytes)
            {
                return false;
            }
        }
    }
    true
}

/// A REAPI cache entry subject to retention (`Terrane.Cache.Retention.ReapiEntry`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReapiEntry {
    /// CAS blob `cas/<alg>/<hash>`.
    Blob {
        /// Digest algorithm namespace.
        alg: DigestAlg,
        /// Lowercase 64-char hex digest.
        hash: Vec<u8>,
    },
    /// Action result `ac/<alg>/<action>`.
    Result {
        /// Digest algorithm namespace.
        alg: DigestAlg,
        /// Lowercase 64-char hex action digest.
        action: Vec<u8>,
    },
}

impl ReapiEntry {
    /// Returns this entry's canonical tree path (`Terrane.Cache.Retention.ReapiEntry.path`).
    #[must_use]
    pub fn path(&self) -> EntryPath {
        match self {
            Self::Blob { alg, hash } => {
                vec![CAS_DIR.to_vec(), alg.dir().to_vec(), hash.clone()]
            }
            Self::Result { alg, action } => {
                vec![AC_DIR.to_vec(), alg.dir().to_vec(), action.clone()]
            }
        }
    }

    /// Returns the eviction operation that removes this entry.
    #[must_use]
    pub fn delete_op(&self) -> Op {
        match self {
            Self::Blob { alg, hash } => Op::EvictBlob {
                alg: *alg,
                hash: hash.clone(),
            },
            Self::Result { alg, action } => Op::EvictResult {
                alg: *alg,
                action: action.clone(),
            },
        }
    }
}

/// Enumerates every REAPI entry across all supported digest algorithms
/// (`Terrane.Cache.Retention.reapiEntries`).
#[must_use]
pub fn reapi_entries(tree: &Node) -> Vec<ReapiEntry> {
    let mut entries = Vec::new();
    for alg in DigestAlg::ALL {
        for (hash, _) in dir_at(tree, &[CAS_DIR, alg.dir()]) {
            entries.push(ReapiEntry::Blob {
                alg,
                hash: hash.clone(),
            });
        }
    }
    for alg in DigestAlg::ALL {
        for (action, _) in dir_at(tree, &[AC_DIR, alg.dir()]) {
            entries.push(ReapiEntry::Result {
                alg,
                action: action.clone(),
            });
        }
    }
    entries
}

/// Retention adapter for the REAPI cache surface implementing [`Forgets`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ReapiRetention;

impl<C: CacheContents + ?Sized> Forgets<C> for ReapiRetention {
    type Key = ReapiEntry;
    type Op = Op;
    type Error = ReapiError;

    fn delete_op(&self, key: &Self::Key) -> Self::Op {
        key.delete_op()
    }

    fn rank(&self, _contents: &C, _tree: &Node, _key: &Self::Key) -> usize {
        0
    }

    fn candidates(&self, _contents: &C, tree: &Node) -> Vec<Self::Key> {
        reapi_entries(tree)
    }

    fn entry_path(&self, key: &Self::Key) -> EntryPath {
        key.path()
    }

    fn apply(&self, contents: &mut C, op: Self::Op, tree: &Node) -> Result<Node, Self::Error> {
        apply(contents, &op, tree)
    }
}

/// Sweeps expired REAPI entries (`Terrane.Cache.Retention.reapiRetain`).
pub fn reapi_retain<C, F>(
    contents: &mut C,
    age: u64,
    now: u64,
    side: &Side,
    added: &F,
    tree: &Node,
) -> (Vec<ReapiEntry>, Node)
where
    C: CacheContents + ?Sized,
    F: Fn(&[Vec<u8>]) -> Option<u64>,
{
    let candidates = reapi_entries(tree);
    retain(
        |op, current| apply(contents, &op, current),
        ReapiEntry::delete_op,
        |entry| expired(age, now, side, added, &entry.path()),
        &candidates,
        tree,
    )
}

/// Runs a complete REAPI retention commit, failing closed (`None`) if
/// `.terrane/used` is corrupt (`Terrane.Cache.Retention.reapiCommit`).
pub fn reapi_commit<C, F>(
    contents: &mut C,
    age: u64,
    now: u64,
    added: &F,
    tree: &Node,
) -> Option<(Vec<ReapiEntry>, Node)>
where
    C: CacheContents + ?Sized,
    F: Fn(&[Vec<u8>]) -> Option<u64>,
{
    let side = side_of(contents, tree)?;
    let (removed, swept) = reapi_retain(contents, age, now, &side, added, tree);
    let survivor_paths: Vec<EntryPath> = reapi_entries(&swept)
        .into_iter()
        .map(|entry| entry.path())
        .collect();
    let published = squash_tree(contents, &side, added, &survivor_paths, &swept);
    Some((removed, published))
}

#[cfg(test)]
mod tests {
    use terrane_cache_core::layout::InMemoryContents;

    use super::*;
    use crate::reapi_proto::{
        ActionResult, Directory, DirectoryNode, FileNode, OutputDirectory, OutputFile, ProtoDigest,
        Tree,
    };

    #[test]
    fn expand_trees_deduplicates_diamond_dag() {
        let mut contents = InMemoryContents::new();
        let mut tree = Node::empty_dir();

        // Build a 32-level diamond DAG where each level points twice to the next level.
        // Without visited-set deduplication, expanding 32 levels would visit 2^32 nodes!
        let leaf_bytes = b"leaf".to_vec();
        let mut prev = digest_of(DigestAlg::Sha256, &leaf_bytes);
        tree = apply(
            &mut contents,
            &Op::WriteBlob {
                digest: prev.clone(),
                bytes: leaf_bytes,
            },
            &tree,
        )
        .unwrap_or_else(|e| panic!("write leaf: {e}"));

        let mut dir_digests = vec![prev.clone()];
        for level in 0..32usize {
            let dir = Directory {
                files: Vec::new(),
                directories: vec![
                    DirectoryNode {
                        name: format!("a{level}"),
                        digest: Some(ProtoDigest::from_blob(&prev)),
                    },
                    DirectoryNode {
                        name: format!("b{level}"),
                        digest: Some(ProtoDigest::from_blob(&prev)),
                    },
                ],
                symlinks: Vec::new(),
            };
            let encoded = dir.encode_to_vec();
            let d = digest_of(DigestAlg::Sha256, &encoded);
            tree = apply(
                &mut contents,
                &Op::WriteBlob {
                    digest: d.clone(),
                    bytes: encoded,
                },
                &tree,
            )
            .unwrap_or_else(|e| panic!("write dir: {e}"));
            prev = d.clone();
            dir_digests.push(d);
        }

        let expanded = expand_trees(
            &contents,
            &tree,
            &|raw| {
                let Ok(dir) = Directory::decode(raw) else {
                    return Vec::new();
                };
                let mut out = Vec::new();
                let _ = collect_directory_digests(DigestAlg::Sha256, &dir, &mut out);
                out
            },
            64,
            &[prev],
        );
        assert_eq!(expanded.len(), dir_digests.len());
    }

    #[test]
    fn extract_action_result_outputs_parses_tree_and_directory_protos() {
        let mut contents = InMemoryContents::new();
        let mut tree = Node::empty_dir();

        let file_a = b"output file a".to_vec();
        let file_a_d = digest_of(DigestAlg::Sha256, &file_a);
        let file_b = b"nested file b".to_vec();
        let file_b_d = digest_of(DigestAlg::Sha256, &file_b);
        let tree_proto = Tree {
            root: Some(Directory {
                files: vec![FileNode {
                    name: "b.txt".to_owned(),
                    digest: Some(ProtoDigest::from_blob(&file_b_d)),
                    is_executable: false,
                }],
                directories: Vec::new(),
                symlinks: Vec::new(),
            }),
            children: Vec::new(),
        };
        let tree_bytes = tree_proto.encode_to_vec();
        let tree_d = digest_of(DigestAlg::Sha256, &tree_bytes);

        for (d, b) in [
            (file_a_d.clone(), file_a),
            (file_b_d.clone(), file_b),
            (tree_d.clone(), tree_bytes),
        ] {
            tree = apply(
                &mut contents,
                &Op::WriteBlob {
                    digest: d,
                    bytes: b,
                },
                &tree,
            )
            .unwrap_or_else(|e| panic!("write blob: {e}"));
        }

        let ar = ActionResult {
            output_files: vec![OutputFile {
                path: "a.txt".to_owned(),
                digest: Some(ProtoDigest::from_blob(&file_a_d)),
                is_executable: false,
                contents: Vec::new(),
            }],
            output_directories: vec![OutputDirectory {
                path: "out_dir".to_owned(),
                tree_digest: Some(ProtoDigest::from_blob(&tree_d)),
                is_topologically_sorted: true,
                root_directory_digest: None,
            }],
            exit_code: 0,
            stdout_raw: Vec::new(),
            stdout_digest: None,
            stderr_raw: Vec::new(),
            stderr_digest: None,
        };

        let Some(outputs) = extract_action_result_outputs(DigestAlg::Sha256, &ar, &contents, &tree)
        else {
            panic!("expected valid action result outputs");
        };
        assert!(outputs.contains(&file_a_d));
        assert!(outputs.contains(&tree_d));
        assert!(outputs.contains(&file_b_d));
    }

    #[test]
    fn corrupt_action_result_tree_and_directory_fail_closed() {
        let mut contents = InMemoryContents::new();
        let mut tree = Node::empty_dir();

        // 1. Corrupt ActionResult protobuf bytes stored in AC must fail closed.
        let corrupt_ar_bytes = vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        let action_corrupt_ar = digest_of(DigestAlg::Sha256, b"action-corrupt-ar");
        tree = apply(
            &mut contents,
            &Op::UpdateActionResult {
                action: action_corrupt_ar.clone(),
                result: corrupt_ar_bytes.clone(),
            },
            &tree,
        )
        .unwrap_or_else(|e| panic!("write corrupt ar: {e}"));

        assert!(
            extract_action_result_outputs_bytes(
                DigestAlg::Sha256,
                &corrupt_ar_bytes,
                &contents,
                &tree,
            )
            .is_none()
        );
        assert!(
            get_action_result_checked(
                &contents,
                &tree,
                &|raw| {
                    extract_action_result_outputs_bytes(DigestAlg::Sha256, raw, &contents, &tree)
                },
                &action_corrupt_ar,
            )
            .is_none()
        );

        // 2. Corrupt Tree protobuf referenced by output_directories.tree_digest must fail closed.
        let corrupt_tree_bytes = vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        let corrupt_tree_d = digest_of(DigestAlg::Sha256, &corrupt_tree_bytes);
        tree = apply(
            &mut contents,
            &Op::WriteBlob {
                digest: corrupt_tree_d.clone(),
                bytes: corrupt_tree_bytes,
            },
            &tree,
        )
        .unwrap_or_else(|e| panic!("write corrupt tree blob: {e}"));

        let ar_corrupt_tree = ActionResult {
            output_files: Vec::new(),
            output_directories: vec![OutputDirectory {
                path: "out_dir".to_owned(),
                tree_digest: Some(ProtoDigest::from_blob(&corrupt_tree_d)),
                is_topologically_sorted: true,
                root_directory_digest: None,
            }],
            exit_code: 0,
            stdout_raw: Vec::new(),
            stdout_digest: None,
            stderr_raw: Vec::new(),
            stderr_digest: None,
        };
        let action_corrupt_tree = digest_of(DigestAlg::Sha256, b"action-corrupt-tree");
        tree = apply(
            &mut contents,
            &Op::UpdateActionResult {
                action: action_corrupt_tree.clone(),
                result: ar_corrupt_tree.encode_to_vec(),
            },
            &tree,
        )
        .unwrap_or_else(|e| panic!("write ar corrupt tree: {e}"));

        assert!(
            extract_action_result_outputs(DigestAlg::Sha256, &ar_corrupt_tree, &contents, &tree)
                .is_none()
        );
        assert!(
            get_action_result_checked(
                &contents,
                &tree,
                &|raw| {
                    extract_action_result_outputs_bytes(DigestAlg::Sha256, raw, &contents, &tree)
                },
                &action_corrupt_tree,
            )
            .is_none()
        );

        // 3. Corrupt Directory protobuf referenced by root_directory_digest must fail closed.
        let ar_corrupt_dir = ActionResult {
            output_files: Vec::new(),
            output_directories: vec![OutputDirectory {
                path: "out_root_dir".to_owned(),
                tree_digest: None,
                is_topologically_sorted: false,
                root_directory_digest: Some(ProtoDigest::from_blob(&corrupt_tree_d)),
            }],
            exit_code: 0,
            stdout_raw: Vec::new(),
            stdout_digest: None,
            stderr_raw: Vec::new(),
            stderr_digest: None,
        };
        assert!(
            extract_action_result_outputs(DigestAlg::Sha256, &ar_corrupt_dir, &contents, &tree)
                .is_none()
        );
    }
}
