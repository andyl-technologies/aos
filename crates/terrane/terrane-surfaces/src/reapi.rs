//! Unified REAPI v2 cache (CAS + ActionCache + Capabilities + Provenance +
//! Compaction Retention) over the WAL and L1 labeled multimap
//! (`Terrane.Cache.Reapi`).
//!
//! # Multimap namespaces & layouts
//!
//! ```text
//! ns = "reapi-cas"  key = <alg>/<64-hex>/<20-digit-size>  metadata = [contentRef]
//! ns = "reapi-ac"   key = <alg>/<64-hex>/<20-digit-size>  metadata = [contentRef]
//! ```

use std::collections::{BTreeMap, BTreeSet};

use prost::Message as _;
use terrane_authz::{
    AuthzRequest, Token, TokenSignatureScheme, Verb, authorize, catalog_read_path, encode_token,
    well_formed, within_limits,
};
use terrane_cache_core::layout::{blake3_hex, sha256_hex, valid_hash};
use terrane_catalog::hotcache::{Hotcache, hotcache_digest, hotcache_lookup};
use terrane_catalog::multimap::{
    Manifest, Record, is_canonical, is_valid_multimap, manifest_hash, merge_records, multimap_root,
    normalize_records, overlay_attributed, record_of_attributed,
};
use terrane_catalog::provenance::{
    Endorsement, QuorumPolicy, RouterEnv, Selector, Tier, TierOutcome, Variant,
    active_tier_tombstones, classify_empty_tier, collect_validated_wal_entries,
    freshness_policy_allowed, select_tiered, selector_admitted_by_token, sort_tiers_desc,
    variant_better, variant_of_record,
};
use terrane_catalog::recall::{
    RecallSet, Snapshot, Timestamp, check_freshness, effective_recalls, is_recalled,
};
use terrane_catalog::retention::{
    AccessTouch, NsRetention, RetentionPlan, RetentionPolicy, plan_compaction_retention,
};
use terrane_catalog::wal::{Budget, EntryKind, ListedWalObject, MicroBatch, WalEntry};
use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::{ContentRef, Digest};
use terrane_core::ident::blake3_hash;
use terrane_format::commit::SignatureScheme;
use terrane_format::manifest::store_file;
use terrane_format::node::{content_from_cbor, content_to_cbor};
use thiserror::Error;

use crate::reapi_proto;

/// Multimap namespace for REAPI CAS blobs (`Terrane.Cache.Reapi.reapiCasNamespace`).
pub const REAPI_CAS_NAMESPACE: &[u8] = b"reapi-cas";

/// Domain separation tag for REAPI CAS blob catalog `contentId` digests
/// (`Terrane.Cache.Reapi.casBlobContentDomain`).
pub const CAS_BLOB_CONTENT_DOMAIN: &[u8] = b"terrane-reapi-cas-blob-v1";

/// Multimap namespace for REAPI ActionCache results (`Terrane.Cache.Reapi.reapiAcNamespace`).
pub const REAPI_AC_NAMESPACE: &[u8] = b"reapi-ac";

/// Domain separation tag for REAPI ActionResult catalog `contentId` digests
/// (`Terrane.Cache.Reapi.actionResultContentDomain`).
pub const ACTION_RESULT_CONTENT_DOMAIN: &[u8] = b"terrane-reapi-action-result-v1";

/// Default maximum directory nesting depth traversed by
/// [`extract_action_result_outputs`].
pub const DEFAULT_MAX_TREE_DEPTH: usize = 64;

/// Computes the domain-separated BLAKE3 catalog `contentId` for a REAPI CAS
/// blob payload (`Terrane.Cache.Reapi.casBlobContentId`).
#[must_use]
pub fn cas_blob_content_id(bytes: &[u8]) -> Digest {
    let mut preimage = Vec::with_capacity(CAS_BLOB_CONTENT_DOMAIN.len() + 1 + bytes.len());
    preimage.extend_from_slice(CAS_BLOB_CONTENT_DOMAIN);
    preimage.push(0x00);
    preimage.extend_from_slice(bytes);
    Digest::new(blake3_hash(&preimage))
}

/// Computes the domain-separated BLAKE3 catalog `contentId` for a REAPI
/// `ActionResult` protobuf payload (`Terrane.Cache.Reapi.actionResultContentId`).
#[must_use]
pub fn action_result_content_id(result_bytes: &[u8]) -> Digest {
    let mut preimage =
        Vec::with_capacity(ACTION_RESULT_CONTENT_DOMAIN.len() + 1 + result_bytes.len());
    preimage.extend_from_slice(ACTION_RESULT_CONTENT_DOMAIN);
    preimage.push(0x00);
    preimage.extend_from_slice(result_bytes);
    Digest::new(blake3_hash(&preimage))
}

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

    /// Returns the subdirectory/key prefix name (`b"sha256"` or `b"blake3"`).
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
    /// The REAPI v2 `instance_name` served on this exposure.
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

/// Encodes a REAPI [`BlobDigest`] into its canonical multimap key
/// `<alg>/<hash>/<20-digit-size>` (`Terrane.Cache.Reapi.actionKey`).
#[must_use]
pub fn action_key(action: &BlobDigest) -> Vec<u8> {
    let size_text = format!("{:020}", action.size);
    let mut key = Vec::with_capacity(action.alg.dir().len() + 1 + action.hash.len() + 1 + 20);
    key.extend_from_slice(action.alg.dir());
    key.push(b'/');
    key.extend_from_slice(&action.hash);
    key.push(b'/');
    key.extend_from_slice(size_text.as_bytes());
    key
}

/// Decodes a canonical `<alg>/<64-hex>/<20-digit-size>` multimap key back into
/// a [`BlobDigest`].
#[must_use]
pub fn parse_action_key(raw: &[u8]) -> Option<BlobDigest> {
    let mut parts = raw.split(|&b| b == b'/');
    let alg_bytes = parts.next()?;
    let hash_bytes = parts.next()?;
    let size_bytes = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let alg = match alg_bytes {
        b"sha256" => DigestAlg::Sha256,
        b"blake3" => DigestAlg::Blake3,
        _ => return None,
    };
    if !valid_hash(hash_bytes) || size_bytes.len() != 20 {
        return None;
    }
    let size_str = std::str::from_utf8(size_bytes).ok()?;
    let size = size_str.parse::<u64>().ok()?;
    Some(BlobDigest {
        alg,
        hash: hash_bytes.to_vec(),
        size,
    })
}

/// Encodes a `ns = "reapi-cas"` blob `metadata` payload (`[contentValue(ref)]`)
/// (`Terrane.Cache.Reapi.reapiBlobMetaLayout`).
///
/// # Errors
///
/// Returns `None` if canonical CBOR encoding fails.
#[must_use]
pub fn encode_reapi_blob_meta(content_ref: &ContentRef) -> Option<Vec<u8>> {
    cbor_encode(&CborValue::Array(vec![content_to_cbor(content_ref)])).ok()
}

/// Encodes a `ns = "reapi-cas"` blob `metadata` payload carrying its logical
/// byte size (`[contentValue(ref), uint(size)]`).
#[must_use]
pub fn encode_reapi_blob_meta_with_size(content_ref: &ContentRef, size: u64) -> Option<Vec<u8>> {
    cbor_encode(&CborValue::Array(vec![
        content_to_cbor(content_ref),
        CborValue::Uint(size),
    ]))
    .ok()
}

/// Decodes a `ns = "reapi-cas"` blob `metadata` payload along with its optional
/// logical byte size (accepting both 1-element legacy and 2-element sized forms).
#[must_use]
pub fn decode_reapi_blob_meta_with_size(bytes: &[u8]) -> Option<(ContentRef, Option<u64>)> {
    let val = cbor_decode(bytes).ok()?;
    let items = val.as_array()?;
    if !matches!(items.len(), 1..=2) {
        return None;
    }
    let cref = content_from_cbor(&items[0]).ok()?;
    let size = if items.len() == 2 {
        Some(items[1].as_uint()?)
    } else {
        None
    };
    Some((cref, size))
}

/// Decodes a `ns = "reapi-cas"` blob `metadata` payload (`[contentValue(ref)]`
/// or `[contentValue(ref), uint(size)]`) (`Terrane.Cache.Reapi.reapiBlobMetaLayout`).
#[must_use]
pub fn decode_reapi_blob_meta(bytes: &[u8]) -> Option<ContentRef> {
    decode_reapi_blob_meta_with_size(bytes).map(|(cref, _)| cref)
}

/// Encodes a `ns = "reapi-ac"` `ActionResult` `metadata` payload
/// (`[contentValue(ref)]`) (`Terrane.Cache.Reapi.reapiActionMetaLayout`).
#[must_use]
pub fn encode_reapi_action_meta(content_ref: &ContentRef) -> Option<Vec<u8>> {
    encode_reapi_blob_meta(content_ref)
}

/// Encodes a `ns = "reapi-ac"` `ActionResult` `metadata` payload carrying its
/// serialized size and the catalog keys (`<alg>:<hex>`) of referenced CAS blobs
/// (`[contentValue(ref), uint(size), [bytes(cas_key), ...]]`).
#[must_use]
pub fn encode_reapi_action_meta_with_details(
    content_ref: &ContentRef,
    size: u64,
    cas_keys: &[Vec<u8>],
) -> Option<Vec<u8>> {
    cbor_encode(&CborValue::Array(vec![
        content_to_cbor(content_ref),
        CborValue::Uint(size),
        CborValue::Array(
            cas_keys
                .iter()
                .map(|k| CborValue::Bytes(k.clone()))
                .collect(),
        ),
    ]))
    .ok()
}

/// Decodes a `ns = "reapi-ac"` `ActionResult` `metadata` payload along with its
/// optional byte size and referenced CAS catalog keys (accepting 1-, 2-, or
/// 3-element canonical CBOR arrays).
#[must_use]
pub fn decode_reapi_action_meta_details(
    bytes: &[u8],
) -> Option<(ContentRef, Option<u64>, Vec<Vec<u8>>)> {
    let val = cbor_decode(bytes).ok()?;
    let items = val.as_array()?;
    if !matches!(items.len(), 1..=3) {
        return None;
    }
    let cref = content_from_cbor(&items[0]).ok()?;
    let size = if items.len() >= 2 {
        Some(items[1].as_uint()?)
    } else {
        None
    };
    let cas_keys = if items.len() == 3 {
        items[2]
            .as_array()?
            .iter()
            .map(|v| v.as_bytes().map(Vec::from))
            .collect::<Option<Vec<_>>>()?
    } else {
        Vec::new()
    };
    Some((cref, size, cas_keys))
}

/// Decodes a `ns = "reapi-ac"` `ActionResult` `metadata` payload
/// (`Terrane.Cache.Reapi.reapiActionMetaLayout`).
#[must_use]
pub fn decode_reapi_action_meta(bytes: &[u8]) -> Option<ContentRef> {
    decode_reapi_action_meta_details(bytes).map(|(cref, _, _)| cref)
}

/// Observable CAS + ActionCache state (`Terrane.Cache.Reapi.Store`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Store {
    /// Stored CAS blob bytes keyed by `(alg, hash)`.
    pub blobs: BTreeMap<(DigestAlg, Vec<u8>), Vec<u8>>,
    /// Stored ActionResult bytes keyed by `(alg, action_hash)`.
    pub results: BTreeMap<(DigestAlg, Vec<u8>), Vec<u8>>,
}

impl Store {
    /// Creates an empty [`Store`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a CAS blob directly into the store.
    pub fn insert_blob(&mut self, alg: DigestAlg, hash: Vec<u8>, bytes: Vec<u8>) {
        self.blobs.insert((alg, hash), bytes);
    }

    /// Inserts an ActionResult directly into the store.
    pub fn insert_result(&mut self, alg: DigestAlg, hash: Vec<u8>, bytes: Vec<u8>) {
        self.results.insert((alg, hash), bytes);
    }

    /// Returns stored CAS blob bytes for `(alg, hash)`.
    #[must_use]
    pub fn blob(&self, alg: DigestAlg, hash: &[u8]) -> Option<&[u8]> {
        self.blobs.get(&(alg, hash.to_vec())).map(Vec::as_slice)
    }

    /// Returns stored ActionResult bytes for `(alg, hash)`.
    #[must_use]
    pub fn result(&self, alg: DigestAlg, hash: &[u8]) -> Option<&[u8]> {
        self.results.get(&(alg, hash.to_vec())).map(Vec::as_slice)
    }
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

    /// A required output blob or entry was not found.
    #[error("entry not found")]
    NotFound,

    /// Request `instance_name` did not match the configured instance.
    #[error("unknown instance_name")]
    InvalidInstance,

    /// Operation is not permitted (e.g. `actionCacheUpdateEnabled = false`).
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

/// Direct and directory-tree outputs parsed from an `ActionResult` protobuf
/// (`Terrane.Cache.Reapi.ActionOutputs`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionOutputs {
    /// Direct output file, stdout, and stderr blob digests.
    pub direct_blobs: Vec<BlobDigest>,
    /// Output directory `Tree` / root `Directory` proto digests.
    pub output_trees: Vec<BlobDigest>,
}

/// Reads a blob from `store`, always serving the empty blob for `digest.alg`
/// (`Terrane.Cache.Reapi.readBlob`).
#[must_use]
pub fn read_blob(store: &Store, digest: &BlobDigest) -> Option<Vec<u8>> {
    if *digest == empty_digest(digest.alg) {
        return Some(Vec::new());
    }
    let bytes = store.blob(digest.alg, &digest.hash)?;
    if bytes.len() as u64 == digest.size {
        Some(bytes.to_vec())
    } else {
        None
    }
}

/// Returns all digests in `digests` that [`read_blob`] cannot serve, in request
/// order (`Terrane.Cache.Reapi.findMissing`).
#[must_use]
pub fn find_missing(store: &Store, digests: &[BlobDigest]) -> Vec<BlobDigest> {
    digests
        .iter()
        .filter(|d| read_blob(store, d).is_none())
        .cloned()
        .collect()
}

/// Serves `GetActionResult` from a [`Store`], returning `Some(result)` only
/// when `outputs(result) = Some(needed)` and every required digest is readable
/// in `store` (`Terrane.Cache.Reapi.getActionResult`).
#[must_use]
pub fn get_action_result<F>(store: &Store, outputs: &F, action: &BlobDigest) -> Option<Vec<u8>>
where
    F: Fn(&[u8]) -> Option<Vec<BlobDigest>>,
{
    let result = store.result(action.alg, &action.hash)?;
    let needed = outputs(result)?;
    if needed.iter().all(|d| read_blob(store, d).is_some()) {
        Some(result.to_vec())
    } else {
        None
    }
}

fn read_level_dirs<P>(
    cas: &Store,
    parse_dir: &P,
    roots: &[BlobDigest],
) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>
where
    P: Fn(&[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>,
{
    let mut all_files = Vec::new();
    let mut all_subdirs = Vec::new();
    for d in roots {
        let bytes = read_blob(cas, d)?;
        let (files, subdirs) = parse_dir(&bytes)?;
        all_files.extend(files);
        all_subdirs.extend(subdirs);
    }
    Some((all_files, all_subdirs))
}

/// Fail-closed bounded directory tree expansion using fallible `parse_dir`
/// (`Terrane.Cache.Reapi.expandTreesChecked`).
///
/// - At `depth == 0`: reads and parses every directory in `roots`; succeeds
///   with `Some(roots ++ files)` only when `subdirs` is empty (failing closed
///   on missing directory, corrupt protobuf, or unexpanded subdirectories).
/// - At `depth > 0`: expands `subdirs` recursively at `depth - 1` and returns
///   `Some(roots ++ files ++ sub)`.
#[must_use]
pub fn expand_trees_checked<P>(
    cas: &Store,
    parse_dir: &P,
    depth: usize,
    roots: &[BlobDigest],
) -> Option<Vec<BlobDigest>>
where
    P: Fn(&[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>,
{
    if roots.is_empty() {
        return Some(Vec::new());
    }
    let (files, subdirs) = read_level_dirs(cas, parse_dir, roots)?;
    if depth == 0 {
        if subdirs.is_empty() {
            let mut out = Vec::with_capacity(roots.len() + files.len());
            out.extend_from_slice(roots);
            out.extend(files);
            Some(out)
        } else {
            None
        }
    } else {
        let sub = expand_trees_checked(cas, parse_dir, depth - 1, &subdirs)?;
        let mut out = Vec::with_capacity(roots.len() + files.len() + sub.len());
        out.extend_from_slice(roots);
        out.extend(files);
        out.extend(sub);
        Some(out)
    }
}

/// Fail-closed transitive output set for an `ActionResult`
/// (`Terrane.Cache.Reapi.transitiveOutputsChecked`).
///
/// Returns `None` if `direct` fails or any directory in `output_trees` is
/// missing, corrupt, or exceeds `depth`.
#[must_use]
pub fn transitive_outputs_checked<D, P>(
    cas: &Store,
    direct: &D,
    parse_dir: &P,
    depth: usize,
    result_bytes: &[u8],
) -> Option<Vec<BlobDigest>>
where
    D: Fn(&[u8]) -> Option<ActionOutputs>,
    P: Fn(&[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>,
{
    let out = direct(result_bytes)?;
    let tree_blobs = expand_trees_checked(cas, parse_dir, depth, &out.output_trees)?;
    let mut all = Vec::with_capacity(out.direct_blobs.len() + tree_blobs.len());
    all.extend(out.direct_blobs);
    all.extend(tree_blobs);
    Some(all)
}

/// One candidate ActionCache realization in the labeled multimap
/// (`Terrane.Cache.Reapi.ActionBinding`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionBinding {
    /// Action digest bound to this result.
    pub action: BlobDigest,
    /// Raw `ActionResult` protobuf bytes.
    pub result_bytes: Vec<u8>,
    /// Underlying catalog provenance variant.
    pub variant: Variant,
}

/// Well-formedness check run before tier selection
/// (`Terrane.Cache.Reapi.ActionBindingValid`).
#[must_use]
pub fn action_binding_valid(action: &BlobDigest, binding: &ActionBinding) -> bool {
    valid_hash(&action.hash)
        && binding.action == *action
        && binding.variant.ns == REAPI_AC_NAMESPACE
        && binding.variant.kind == EntryKind::Live
        && binding.variant.key == action_key(action)
        && binding.variant.content_id == action_result_content_id(&binding.result_bytes)
}

/// Returns `true` iff `binding.result_bytes` parses cleanly via `outputs` and
/// every required CAS digest is present in `cas`
/// (`Terrane.Cache.Reapi.bindingComplete`).
#[must_use]
pub fn binding_complete<F>(outputs: &F, cas: &Store, binding: &ActionBinding) -> bool
where
    F: Fn(&[u8]) -> Option<Vec<BlobDigest>>,
{
    match outputs(&binding.result_bytes) {
        None => false,
        Some(reqs) => find_missing(cas, &reqs).is_empty(),
    }
}

/// Picks the best [`ActionBinding`] under [`variant_better`]
/// (`Terrane.Cache.Reapi.pickBestBinding`).
#[must_use]
pub fn pick_best_binding(bindings: &[ActionBinding]) -> Option<ActionBinding> {
    let mut iter = bindings.iter();
    let mut best = iter.next()?;
    for cand in iter {
        if variant_better(&cand.variant, &best.variant) {
            best = cand;
        }
    }
    Some(best.clone())
}

/// Evaluates permitted tiers in descending priority order for REAPI ActionCache
/// (`Terrane.Cache.Reapi.selectCompleteFromTiers`).
///
/// Filters valid/CAS-complete bindings before choosing the winning sibling in
/// each tier while evaluating recall barriers over unfiltered `all_key_variants`
/// so a scrubbed/corrupted recalled higher-tier record cannot bypass
/// `allow_fallback_on_recall = false`.
#[must_use]
pub fn select_complete_from_tiers<F>(
    required_local: &[terrane_catalog::provenance::ScopedLabel],
    recalls: &RecallSet,
    outputs: &F,
    cas: &Store,
    all_key_variants: &[Variant],
    valid: &[ActionBinding],
    ordered_tiers: &[Tier],
) -> Option<ActionBinding>
where
    F: Fn(&[u8]) -> Option<Vec<BlobDigest>>,
{
    select_tiered(
        |tier| {
            let tier_raw: Vec<&Variant> = all_key_variants
                .iter()
                .filter(|v| v.satisfies_tier(required_local, tier))
                .collect();
            let tier_tombs =
                active_tier_tombstones(required_local, recalls, tier, all_key_variants);
            let tier_all: Vec<&ActionBinding> = valid
                .iter()
                .filter(|b| b.variant.satisfies_tier(required_local, tier))
                .collect();
            let tier_complete: Vec<ActionBinding> = tier_all
                .iter()
                .filter(|b| !is_recalled(recalls, &b.variant) && binding_complete(outputs, cas, b))
                .map(|b| (*b).clone())
                .collect();
            match pick_best_binding(&tier_complete) {
                Some(win) => {
                    if tier_tombs.iter().any(|t| variant_better(t, &win.variant)) {
                        TierOutcome::Blocked
                    } else {
                        TierOutcome::Selected(win)
                    }
                }
                None => {
                    let any_recalled = tier_all.iter().any(|b| is_recalled(recalls, &b.variant))
                        || tier_raw.iter().any(|v| is_recalled(recalls, v));
                    classify_empty_tier(!tier_tombs.is_empty(), any_recalled)
                }
            }
        },
        ordered_tiers,
    )
}

/// Selects an `ActionResult` for `action` given both unfiltered overlaid
/// variants (`all_variants`) and decoded candidate `bindings`, honoring
/// immediate uncompacted `extra_recalls` alongside `snap.recalls`
/// (`Terrane.Cache.Reapi.selectActionResultWithVariants`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn select_action_result_with_variants<S, A, F>(
    env: &RouterEnv<'_, S, A>,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    all_variants: &[Variant],
    bindings: &[ActionBinding],
    sel: &Selector,
    outputs: &F,
    cas: &Store,
    action: &BlobDigest,
    extra_recalls: &RecallSet,
) -> Option<Vec<u8>>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    F: Fn(&[u8]) -> Option<Vec<BlobDigest>>,
{
    if !freshness_policy_allowed(env.min_freshness, sel.freshness) {
        return None;
    }
    if !check_freshness(
        env.sig_scheme,
        env.snapshot_keys,
        env.ts_keys,
        env.catalog_id,
        &env.domain,
        sel.freshness,
        sel.local_floor_seq,
        env.now,
        snap,
        ts,
    ) {
        return None;
    }
    let a_key = action_key(action);
    let key_variants: Vec<Variant> = all_variants
        .iter()
        .filter(|v| v.ns == REAPI_AC_NAMESPACE && v.key == a_key)
        .cloned()
        .collect();
    let valid: Vec<ActionBinding> = bindings
        .iter()
        .filter(|b| action_binding_valid(action, b))
        .cloned()
        .collect();
    let recalls = effective_recalls(snap, extra_recalls);
    let ordered = sort_tiers_desc(&sel.tiers);
    select_complete_from_tiers(
        &sel.required_local,
        &recalls,
        outputs,
        cas,
        &key_variants,
        &valid,
        &ordered,
    )
    .map(|b| b.result_bytes)
}

/// Selects an `ActionResult` for `action` using `bindings`' variants as the
/// recall-barrier set (`Terrane.Cache.Reapi.selectActionResult`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn select_action_result<S, A, F>(
    env: &RouterEnv<'_, S, A>,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    bindings: &[ActionBinding],
    sel: &Selector,
    outputs: &F,
    cas: &Store,
    action: &BlobDigest,
    extra_recalls: &RecallSet,
) -> Option<Vec<u8>>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    F: Fn(&[u8]) -> Option<Vec<BlobDigest>>,
{
    let all_variants: Vec<Variant> = bindings.iter().map(|b| b.variant.clone()).collect();
    select_action_result_with_variants(
        env,
        snap,
        ts,
        &all_variants,
        bindings,
        sel,
        outputs,
        cas,
        action,
        extra_recalls,
    )
}

/// Provenance-routed `GetActionResult` with unfiltered recall-barrier variants,
/// fallible `direct`, fail-closed transitive output-tree CAS checking, and
/// immediate uncompacted `extra_recalls`
/// (`Terrane.Cache.Reapi.selectActionResultTransitiveWithVariants`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn select_action_result_transitive_with_variants<S, A, D, P>(
    env: &RouterEnv<'_, S, A>,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    all_variants: &[Variant],
    bindings: &[ActionBinding],
    sel: &Selector,
    direct: &D,
    parse_dir: &P,
    depth: usize,
    cas: &Store,
    action: &BlobDigest,
    extra_recalls: &RecallSet,
) -> Option<Vec<u8>>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    D: Fn(&[u8]) -> Option<ActionOutputs>,
    P: Fn(&[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>,
{
    let outputs = |raw: &[u8]| transitive_outputs_checked(cas, direct, parse_dir, depth, raw);
    select_action_result_with_variants(
        env,
        snap,
        ts,
        all_variants,
        bindings,
        sel,
        &outputs,
        cas,
        action,
        extra_recalls,
    )
}

/// Provenance-routed `GetActionResult` with fallible `direct` and fail-closed
/// transitive output-tree CAS checking
/// (`Terrane.Cache.Reapi.selectActionResultTransitive`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn select_action_result_transitive<S, A, D, P>(
    env: &RouterEnv<'_, S, A>,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    bindings: &[ActionBinding],
    sel: &Selector,
    direct: &D,
    parse_dir: &P,
    depth: usize,
    cas: &Store,
    action: &BlobDigest,
    extra_recalls: &RecallSet,
) -> Option<Vec<u8>>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    D: Fn(&[u8]) -> Option<ActionOutputs>,
    P: Fn(&[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>,
{
    let outputs = |raw: &[u8]| transitive_outputs_checked(cas, direct, parse_dir, depth, raw);
    select_action_result(
        env,
        snap,
        ts,
        bindings,
        sel,
        &outputs,
        cas,
        action,
        extra_recalls,
    )
}

fn decode_action_record<S, A, L, C, Dec>(
    env: &RouterEnv<'_, S, A>,
    policies: &[QuorumPolicy],
    local_labels: &L,
    endorsements: &[Endorsement],
    closure_of: &C,
    decode_action: &Dec,
    rec: &Record,
) -> Option<ActionBinding>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    L: Fn(&Record) -> Vec<(Vec<u8>, Vec<u8>)>,
    C: Fn(&Record) -> Option<Digest>,
    Dec: Fn(&Record, &Variant) -> Option<ActionBinding>,
{
    let v = variant_of_record(env, policies, local_labels, endorsements, closure_of, rec);
    let b = decode_action(rec, &v)?;
    if b.variant == v { Some(b) } else { None }
}

/// End-to-end authorized transitive REAPI ActionCache selection
/// (`Terrane.Cache.Reapi.authorizedSelectActionResultTransitive`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn authorized_select_action_result_transitive<S, A, L, C, Dec, D, P>(
    env: &RouterEnv<'_, S, A>,
    token: &Token,
    possession: &[u8],
    manifest: &Manifest,
    l1: &[Record],
    budget: &Budget,
    pulled_by_writer: &[(Vec<u8>, Vec<ListedWalObject>)],
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    policies: &[QuorumPolicy],
    local_labels: &L,
    endorsements: &[Endorsement],
    closure_of: &C,
    decode_action: &Dec,
    sel: &Selector,
    direct: &D,
    parse_dir: &P,
    depth: usize,
    cas: &Store,
    action: &BlobDigest,
    reloaded_after_gap: bool,
    extra_recalls: &RecallSet,
) -> Option<Vec<u8>>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    L: Fn(&Record) -> Vec<(Vec<u8>, Vec<u8>)>,
    C: Fn(&Record) -> Option<Digest>,
    Dec: Fn(&Record, &Variant) -> Option<ActionBinding>,
    D: Fn(&[u8]) -> Option<ActionOutputs>,
    P: Fn(&[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>,
{
    let encoded_len = encode_token(token).ok()?.len();
    if !well_formed(token) || !within_limits(token, encoded_len) {
        return None;
    }
    let read_path = catalog_read_path(REAPI_AC_NAMESPACE, &[]);
    if !authorize(
        env.auth_scheme,
        env.issuers,
        env.now,
        token,
        &AuthzRequest {
            domain: env.domain.clone(),
            ref_name: Some(read_path?),
            verb: Verb::Read,
        },
        possession,
    ) {
        return None;
    }
    if !selector_admitted_by_token(token, sel) {
        return None;
    }
    if !freshness_policy_allowed(env.min_freshness, sel.freshness) {
        return None;
    }
    let m_hash = manifest_hash(manifest).ok()?;
    let l1_root = multimap_root(l1).ok()?;
    if !manifest.is_well_formed()
        || manifest.catalog_id != env.catalog_id
        || manifest.domain != env.domain
        || snap.catalog_id != env.catalog_id
        || snap.domain != env.domain
        || snap.manifest_seq != manifest.seq
        || snap.catalog_root != manifest.tree_root
        || snap.recall_root != manifest.recall_root
        || snap.manifest_hash != m_hash
        || l1_root != manifest.tree_root
        || !is_canonical(l1)
        || !is_valid_multimap(l1)
    {
        return None;
    }

    let l0_entries = collect_validated_wal_entries(
        env.sig_scheme,
        env.auth_scheme,
        env.issuers,
        *budget,
        env.catalog_id,
        &env.domain,
        manifest,
        pulled_by_writer,
        reloaded_after_gap,
    )?;
    let overlaid = overlay_attributed(env.auth_scheme, l1, &l0_entries).ok()?;
    let all_variants: Vec<Variant> = overlaid
        .iter()
        .map(|r| variant_of_record(env, policies, local_labels, endorsements, closure_of, r))
        .collect();
    let bindings: Vec<ActionBinding> = overlaid
        .iter()
        .filter_map(|r| {
            decode_action_record(
                env,
                policies,
                local_labels,
                endorsements,
                closure_of,
                decode_action,
                r,
            )
        })
        .collect();
    select_action_result_transitive_with_variants(
        env,
        snap,
        ts,
        &all_variants,
        &bindings,
        sel,
        direct,
        parse_dir,
        depth,
        cas,
        action,
        extra_recalls,
    )
}

/// Hotcache fast-path end-to-end authorized transitive REAPI ActionCache
/// selection (`Terrane.Cache.Reapi.hotcacheAuthorizedSelectActionResultTransitive`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn hotcache_authorized_select_action_result_transitive<S, A, F, L, C, Dec, D, P>(
    env: &RouterEnv<'_, S, A>,
    token: &Token,
    possession: &[u8],
    manifest: &Manifest,
    hc: &Hotcache,
    fetch_shard: &F,
    budget: &Budget,
    pulled_by_writer: &[(Vec<u8>, Vec<ListedWalObject>)],
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    policies: &[QuorumPolicy],
    local_labels: &L,
    endorsements: &[Endorsement],
    closure_of: &C,
    decode_action: &Dec,
    sel: &Selector,
    direct: &D,
    parse_dir: &P,
    depth: usize,
    cas: &Store,
    action: &BlobDigest,
    reloaded_after_gap: bool,
    extra_recalls: &RecallSet,
) -> Option<Vec<u8>>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    F: Fn(&Digest) -> Option<Vec<Record>>,
    L: Fn(&Record) -> Vec<(Vec<u8>, Vec<u8>)>,
    C: Fn(&Record) -> Option<Digest>,
    Dec: Fn(&Record, &Variant) -> Option<ActionBinding>,
    D: Fn(&[u8]) -> Option<ActionOutputs>,
    P: Fn(&[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>,
{
    let encoded_len = encode_token(token).ok()?.len();
    if !well_formed(token) || !within_limits(token, encoded_len) {
        return None;
    }
    let read_path = catalog_read_path(REAPI_AC_NAMESPACE, &[]);
    if !authorize(
        env.auth_scheme,
        env.issuers,
        env.now,
        token,
        &AuthzRequest {
            domain: env.domain.clone(),
            ref_name: Some(read_path?),
            verb: Verb::Read,
        },
        possession,
    ) {
        return None;
    }
    if !selector_admitted_by_token(token, sel) {
        return None;
    }
    if !freshness_policy_allowed(env.min_freshness, sel.freshness) {
        return None;
    }
    let m_hash = manifest_hash(manifest).ok()?;
    let hc_digest = hotcache_digest(hc).ok()?;
    if !manifest.is_well_formed()
        || manifest.catalog_id != env.catalog_id
        || manifest.domain != env.domain
        || snap.catalog_id != env.catalog_id
        || snap.domain != env.domain
        || snap.manifest_seq != manifest.seq
        || snap.catalog_root != manifest.tree_root
        || snap.recall_root != manifest.recall_root
        || snap.manifest_hash != m_hash
        || hc_digest != manifest.hotcache_hash
    {
        return None;
    }

    let a_key = action_key(action);
    let l1_key_recs = hotcache_lookup(
        manifest,
        hc,
        |d| fetch_shard(&d),
        REAPI_AC_NAMESPACE,
        &a_key,
    )?;
    let l0_entries = collect_validated_wal_entries(
        env.sig_scheme,
        env.auth_scheme,
        env.issuers,
        *budget,
        env.catalog_id,
        &env.domain,
        manifest,
        pulled_by_writer,
        reloaded_after_gap,
    )?;
    let raw_l0: Vec<Record> = l0_entries
        .iter()
        .filter(|ae| ae.entry.ns == REAPI_AC_NAMESPACE && ae.entry.key == a_key)
        .map(|ae| record_of_attributed(env.auth_scheme, ae))
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let l0_key_recs = normalize_records(&raw_l0);
    let key_recs = merge_records(&l1_key_recs, &l0_key_recs);
    let key_variants: Vec<Variant> = key_recs
        .iter()
        .map(|r| variant_of_record(env, policies, local_labels, endorsements, closure_of, r))
        .collect();
    let key_bindings: Vec<ActionBinding> = key_recs
        .iter()
        .filter_map(|r| {
            decode_action_record(
                env,
                policies,
                local_labels,
                endorsements,
                closure_of,
                decode_action,
                r,
            )
        })
        .collect();
    select_action_result_transitive_with_variants(
        env,
        snap,
        ts,
        &key_variants,
        &key_bindings,
        sel,
        direct,
        parse_dir,
        depth,
        cas,
        action,
        extra_recalls,
    )
}

/// Unified WAL/L1 state for serving REAPI v2 CAS and ActionCache directly over
/// `ns = "reapi-cas"`, `ns = "reapi-ac"`, and [`MicroBatch`]
/// (`Terrane.Cache.Reapi.CatalogState`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogState {
    /// Materialized live CAS blobs (`ns = "reapi-cas"`).
    pub cas_blobs: BTreeMap<(DigestAlg, Vec<u8>), Vec<u8>>,
    /// Materialized live ActionResults (`ns = "reapi-ac"`), keyed by full
    /// `(alg, hash, size)` matching [`action_key`].
    pub ac_results: BTreeMap<(DigestAlg, Vec<u8>, u64), Vec<u8>>,
    /// Exposure WAL micro-batch accumulating `reapi-cas` and `reapi-ac` entries.
    pub batch: MicroBatch,
    /// Gateway clock in seconds.
    pub now: u64,
}

impl Default for CatalogState {
    fn default() -> Self {
        Self::empty(256, 65_536)
    }
}

impl CatalogState {
    /// Creates an empty [`CatalogState`] with the given micro-batch limits
    /// (`Terrane.Cache.Reapi.CatalogState.empty`).
    #[must_use]
    pub fn empty(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            cas_blobs: BTreeMap::new(),
            ac_results: BTreeMap::new(),
            batch: MicroBatch::empty(max_entries, max_bytes, 16),
            now: 0,
        }
    }

    /// Projects this catalog state to a [`Store`] for CAS/ActionCache reads
    /// (`Terrane.Cache.Reapi.CatalogState.toStore`).
    #[must_use]
    pub fn to_store(&self) -> Store {
        let mut results = BTreeMap::new();
        for ((alg, hash, _size), bytes) in &self.ac_results {
            results
                .entry((*alg, hash.clone()))
                .or_insert_with(|| bytes.clone());
        }
        Store {
            blobs: self.cas_blobs.clone(),
            results,
        }
    }

    /// Exact `(alg, hash, size)`-keyed `GetActionResult` over this state
    /// (`Terrane.Cache.Reapi.CatalogState.getActionResultExact`).
    #[must_use]
    pub fn get_action_result_exact<F>(&self, outputs: &F, action: &BlobDigest) -> Option<Vec<u8>>
    where
        F: Fn(&[u8]) -> Option<Vec<BlobDigest>>,
    {
        let result = self
            .ac_results
            .get(&(action.alg, action.hash.clone(), action.size))?;
        let needed = outputs(result)?;
        let store = self.to_store();
        if needed.iter().all(|d| read_blob(&store, d).is_some()) {
            Some(result.clone())
        } else {
            None
        }
    }
}

/// Writes a CAS blob directly onto the unified WAL/L1 path
/// (`Terrane.Cache.Reapi.writeBlob`).
///
/// # Errors
///
/// Returns [`ReapiError::DigestMismatch`] if `bytes` do not match `digest`.
pub fn write_blob(
    st: &CatalogState,
    digest: &BlobDigest,
    bytes: &[u8],
) -> Result<CatalogState, ReapiError> {
    if digest_of(digest.alg, bytes) != *digest {
        return Err(ReapiError::DigestMismatch);
    }
    if bytes.is_empty() {
        return Ok(st.clone());
    }
    let (content_ref, _) = store_file(bytes).map_err(|_| ReapiError::DigestMismatch)?;
    let metadata = encode_reapi_blob_meta(&content_ref).ok_or(ReapiError::DigestMismatch)?;
    let entry = WalEntry {
        ns: REAPI_CAS_NAMESPACE.to_vec(),
        key: action_key(digest),
        content_id: cas_blob_content_id(bytes),
        metadata,
        attested_at: st.now,
        kind: EntryKind::Live,
    };
    let mut next = st.clone();
    next.cas_blobs
        .insert((digest.alg, digest.hash.clone()), bytes.to_vec());
    next.batch.stage_entry(entry, &[]);
    Ok(next)
}

/// Records an `ActionResult` directly onto the unified WAL/L1 path
/// (`Terrane.Cache.Reapi.updateActionResult`).
///
/// # Errors
///
/// Returns [`ReapiError::InvalidDigest`] if `action.hash` is not 64 lowercase
/// hex digits.
pub fn update_action_result(
    st: &CatalogState,
    action: &BlobDigest,
    result: &[u8],
) -> Result<CatalogState, ReapiError> {
    if !valid_hash(&action.hash) {
        return Err(ReapiError::InvalidDigest);
    }
    let (content_ref, _) = store_file(result).map_err(|_| ReapiError::InvalidDigest)?;
    let metadata = encode_reapi_action_meta(&content_ref).ok_or(ReapiError::InvalidDigest)?;
    let entry = WalEntry {
        ns: REAPI_AC_NAMESPACE.to_vec(),
        key: action_key(action),
        content_id: action_result_content_id(result),
        metadata,
        attested_at: st.now,
        kind: EntryKind::Live,
    };
    let mut next = st.clone();
    next.ac_results.insert(
        (action.alg, action.hash.clone(), action.size),
        result.to_vec(),
    );
    next.batch.stage_entry(entry, &[]);
    Ok(next)
}

/// Transitive-checked `UpdateActionResult` verifying every direct and
/// transitive CAS blob before staging `ns = "reapi-ac"`
/// (`Terrane.Cache.Reapi.updateActionResultChecked`).
///
/// # Errors
///
/// Returns [`ReapiError::InvalidDigest`] if `action.hash` is invalid, or
/// [`ReapiError::NotFound`] if `result` fails parsing or any required CAS blob
/// is absent.
pub fn update_action_result_checked<D, P>(
    st: &CatalogState,
    direct: &D,
    parse_dir: &P,
    depth: usize,
    action: &BlobDigest,
    result: &[u8],
) -> Result<CatalogState, ReapiError>
where
    D: Fn(&[u8]) -> Option<ActionOutputs>,
    P: Fn(&[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>,
{
    if !valid_hash(&action.hash) {
        return Err(ReapiError::InvalidDigest);
    }
    let store = st.to_store();
    let Some(needed) = transitive_outputs_checked(&store, direct, parse_dir, depth, result) else {
        return Err(ReapiError::NotFound);
    };
    if find_missing(&store, &needed).is_empty() {
        update_action_result(st, action, result)
    } else {
        Err(ReapiError::NotFound)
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
    /// `BatchUpdateBlobs` / `ByteStream.Write` for one blob.
    WriteBlob {
        /// Expected blob digest.
        digest: BlobDigest,
        /// Raw blob bytes.
        bytes: Vec<u8>,
    },
    /// `ActionCache.GetActionResult`.
    GetActionResult(BlobDigest),
    /// `ActionCache.UpdateActionResult`.
    UpdateActionResult {
        /// Action digest.
        action: BlobDigest,
        /// Serialized `ActionResult` bytes.
        result: Vec<u8>,
    },
}

impl Call {
    /// Returns the Terrane authorization verb required for this call
    /// (`Terrane.Cache.Reapi.Call.verb`).
    #[must_use]
    pub const fn verb(&self) -> Verb {
        match self {
            Self::GetCapabilities
            | Self::FindMissing(_)
            | Self::ReadBlob(_)
            | Self::GetActionResult(_) => Verb::Read,
            Self::WriteBlob { .. } | Self::UpdateActionResult { .. } => Verb::Commit,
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

/// Serves one REAPI request directly against the unified WAL/L1 [`CatalogState`]
/// (`Terrane.Cache.Reapi.serve`).
#[must_use]
pub fn serve<D, P>(
    cfg: &Config,
    direct: &D,
    parse_dir: &P,
    depth: usize,
    req: &Request,
    st: &CatalogState,
) -> (Response, CatalogState)
where
    D: Fn(&[u8]) -> Option<ActionOutputs>,
    P: Fn(&[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>,
{
    if req.instance_name != cfg.instance_name {
        return (Response::Refused(ReapiError::InvalidInstance), st.clone());
    }
    let store = st.to_store();
    match &req.call {
        Call::GetCapabilities => (Response::Capabilities(capabilities(cfg)), st.clone()),
        Call::FindMissing(digests) => {
            (Response::Missing(find_missing(&store, digests)), st.clone())
        }
        Call::ReadBlob(digest) => (Response::Blob(read_blob(&store, digest)), st.clone()),
        Call::GetActionResult(action) => {
            let outputs =
                |raw: &[u8]| transitive_outputs_checked(&store, direct, parse_dir, depth, raw);
            (
                Response::ActionResult(st.get_action_result_exact(&outputs, action)),
                st.clone(),
            )
        }
        Call::WriteBlob { digest, bytes } => match write_blob(st, digest, bytes) {
            Ok(next) => (Response::Written, next),
            Err(err) => (Response::Refused(err), st.clone()),
        },
        Call::UpdateActionResult { action, result } => {
            if !cfg.action_cache_update_enabled {
                (Response::Refused(ReapiError::PermissionDenied), st.clone())
            } else {
                match update_action_result_checked(st, direct, parse_dir, depth, action, result) {
                    Ok(next) => (Response::Written, next),
                    Err(err) => (Response::Refused(err), st.clone()),
                }
            }
        }
    }
}

/// Dependency protection predicate for REAPI compaction retention
/// (`Terrane.Cache.Reapi.reapiProtectedByLive`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn reapi_protected_by_live<D, P, R, B, T>(
    cas: &Store,
    direct: &D,
    parse_dir: &P,
    depth: usize,
    result_bytes_of: &R,
    blob_digest_of: &B,
    is_trusted_variant: &T,
    live: &[Variant],
    v: &Variant,
) -> bool
where
    D: Fn(&[u8]) -> Option<ActionOutputs>,
    P: Fn(&[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>,
    R: Fn(&Variant) -> Option<Vec<u8>>,
    B: Fn(&Variant) -> Option<BlobDigest>,
    T: Fn(&Variant) -> bool,
{
    if v.ns != REAPI_CAS_NAMESPACE || v.kind != EntryKind::Live {
        return false;
    }
    let Some(d) = blob_digest_of(v) else {
        return false;
    };
    live.iter().any(|ac| {
        if ac.ns != REAPI_AC_NAMESPACE || ac.kind != EntryKind::Live || !is_trusted_variant(ac) {
            return false;
        }
        let Some(res_bytes) = result_bytes_of(ac) else {
            return true;
        };
        let Some(deps) = transitive_outputs_checked(cas, direct, parse_dir, depth, &res_bytes)
        else {
            return true;
        };
        deps.iter()
            .any(|dep| dep.alg == d.alg && dep.hash == d.hash)
    })
}

/// Evaluates [`plan_compaction_retention`] under REAPI's dependency-ranked
/// retention policy (`Terrane.Cache.Reapi.reapiRetentionPolicy`):
/// sweeps `reapi-ac` (rank `0`) before `reapi-cas` (rank `1`), protects live
/// CAS blobs referenced by live trusted `reapi-ac` results (fail-closed on
/// corrupt trusted results), and assigns trusted variants priority `1` vs `0`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn plan_reapi_retention<D, P, R, B, S, T>(
    cas: &Store,
    direct: &D,
    parse_dir: &P,
    depth: usize,
    result_bytes_of: &R,
    blob_digest_of: &B,
    ac_retention: NsRetention,
    cas_retention: NsRetention,
    size_of: &S,
    is_trusted_variant: &T,
    recalls: &RecallSet,
    touches: &[AccessTouch],
    now: u64,
    variants: &[Variant],
) -> RetentionPlan
where
    D: Fn(&[u8]) -> Option<ActionOutputs>,
    P: Fn(&[u8]) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)>,
    R: Fn(&Variant) -> Option<Vec<u8>>,
    B: Fn(&Variant) -> Option<BlobDigest>,
    S: Fn(&Variant) -> u64,
    T: Fn(&Variant) -> bool,
{
    let by_ns = |ns: &[u8]| {
        if ns == REAPI_AC_NAMESPACE {
            ac_retention
        } else if ns == REAPI_CAS_NAMESPACE {
            cas_retention
        } else {
            NsRetention::default()
        }
    };
    let ns_rank = |ns: &[u8]| {
        if ns == REAPI_AC_NAMESPACE {
            0
        } else if ns == REAPI_CAS_NAMESPACE {
            1
        } else {
            2
        }
    };
    let eff_size = |v: &Variant| {
        if v.kind == EntryKind::Tombstone {
            0
        } else {
            size_of(v)
        }
    };
    let protected = |live: &[Variant], v: &Variant| {
        reapi_protected_by_live(
            cas,
            direct,
            parse_dir,
            depth,
            result_bytes_of,
            blob_digest_of,
            is_trusted_variant,
            live,
            v,
        )
    };
    let prio = |v: &Variant| u64::from(is_trusted_variant(v));

    let pol = RetentionPolicy {
        by_ns: &by_ns,
        ns_rank: &ns_rank,
        size_of: &eff_size,
        protected_by_live: &protected,
        eviction_priority: &prio,
    };
    plan_compaction_retention(&pol, recalls, touches, now, variants)
}

fn digest_visit_key(digest: &BlobDigest) -> Vec<u8> {
    let mut key = Vec::with_capacity(digest.alg.dir().len() + 1 + digest.hash.len());
    key.extend_from_slice(digest.alg.dir());
    key.push(b':');
    key.extend_from_slice(&digest.hash);
    key
}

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

/// Parses a REAPI v2 `Directory` protobuf into `(file_digests, subdir_digests)`.
#[must_use]
pub fn parse_directory_proto(
    alg: DigestAlg,
    raw: &[u8],
) -> Option<(Vec<BlobDigest>, Vec<BlobDigest>)> {
    let dir = reapi_proto::Directory::decode(raw).ok()?;
    let mut files = Vec::with_capacity(dir.files.len());
    for file in &dir.files {
        let d = file.digest.as_ref()?;
        files.push(d.clone().into_blob(alg)?);
    }
    let mut subdirs = Vec::with_capacity(dir.directories.len());
    for sub in &dir.directories {
        let d = sub.digest.as_ref()?;
        subdirs.push(d.clone().into_blob(alg)?);
    }
    Some((files, subdirs))
}

/// Extracts every CAS blob digest transitively required by a decoded REAPI v2
/// [`reapi_proto::ActionResult`] against a [`Store`], failing closed on any
/// invalid digest, corrupt `Tree`/`Directory` protobuf, or depth overflow.
#[must_use]
pub fn extract_action_result_outputs(
    alg: DigestAlg,
    result: &reapi_proto::ActionResult,
    store: &Store,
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
            push_unique(d.clone().into_blob(alg)?);
        }
    }
    if let Some(d) = &result.stdout_digest {
        push_unique(d.clone().into_blob(alg)?);
    }
    if let Some(d) = &result.stderr_digest {
        push_unique(d.clone().into_blob(alg)?);
    }

    let mut dir_roots: Vec<BlobDigest> = Vec::new();
    for out_dir in &result.output_directories {
        if let Some(td) = &out_dir.tree_digest {
            let tree_blob = td.clone().into_blob(alg)?;
            push_unique(tree_blob.clone());
            if let Some(raw_tree) = read_blob(store, &tree_blob) {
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
            dir_roots.push(rd.clone().into_blob(alg)?);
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
                let Some(raw_dir) = read_blob(store, dir_blob) else {
                    continue;
                };
                let (files, subdirs) = parse_directory_proto(alg, &raw_dir)?;
                for f in files {
                    push_unique(f);
                }
                for sub in subdirs {
                    push_unique(sub.clone());
                    if dir_visited.insert(digest_visit_key(&sub)) {
                        next_frontier.push(sub);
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

/// Decodes raw `ActionResult` protobuf bytes and delegates to
/// [`extract_action_result_outputs`].
#[must_use]
pub fn extract_action_result_outputs_bytes(
    alg: DigestAlg,
    raw: &[u8],
    store: &Store,
) -> Option<Vec<BlobDigest>> {
    let parsed = reapi_proto::ActionResult::decode(raw).ok()?;
    extract_action_result_outputs(alg, &parsed, store)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reapi_proto::{
        ActionResult, Directory, FileNode, OutputDirectory, OutputFile, ProtoDigest, Tree,
    };

    #[test]
    fn write_blob_and_action_result_stage_content_refs() -> Result<(), Box<dyn std::error::Error>> {
        let st = CatalogState::default();
        let payload = b"hello reapi".to_vec();
        let digest = digest_of(DigestAlg::Sha256, &payload);
        let st = write_blob(&st, &digest, &payload)?;
        assert_eq!(st.batch.entries.len(), 1);
        assert_eq!(st.batch.entries[0].ns, REAPI_CAS_NAMESPACE);
        assert!(decode_reapi_blob_meta(&st.batch.entries[0].metadata).is_some());

        let act = digest_of(DigestAlg::Sha256, b"action-1");
        let st = update_action_result(&st, &act, b"result-bytes")?;
        assert_eq!(st.batch.entries.len(), 2);
        assert_eq!(st.batch.entries[1].ns, REAPI_AC_NAMESPACE);
        assert!(decode_reapi_action_meta(&st.batch.entries[1].metadata).is_some());
        Ok(())
    }

    #[test]
    fn extract_outputs_parses_tree_and_fails_closed_on_corrupt()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut st = CatalogState::default();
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
                    ..Default::default()
                }],
                directories: Vec::new(),
                symlinks: Vec::new(),
                ..Default::default()
            }),
            children: Vec::new(),
        };
        let tree_bytes = tree_proto.encode_to_vec();
        let tree_d = digest_of(DigestAlg::Sha256, &tree_bytes);

        st = write_blob(&st, &file_a_d, &file_a)?;
        st = write_blob(&st, &file_b_d, &file_b)?;
        st = write_blob(&st, &tree_d, &tree_bytes)?;

        let ar = ActionResult {
            output_files: vec![OutputFile {
                path: "a.txt".to_owned(),
                digest: Some(ProtoDigest::from_blob(&file_a_d)),
                is_executable: false,
                contents: Vec::new(),
                ..Default::default()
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
            ..Default::default()
        };
        let store = st.to_store();
        let outputs = extract_action_result_outputs(DigestAlg::Sha256, &ar, &store)
            .ok_or("expected valid outputs")?;
        assert!(outputs.contains(&file_a_d));
        assert!(outputs.contains(&tree_d));
        assert!(outputs.contains(&file_b_d));

        assert!(
            extract_action_result_outputs_bytes(DigestAlg::Sha256, &[0xFF; 10], &store).is_none()
        );
        Ok(())
    }
}
