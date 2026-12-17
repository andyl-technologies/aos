//! Nix multi-realization catalog, authorized closure canonicalization,
//! `TRNPACK` `ContentRef` metadata codecs, and read-only virtual `/nix/store`
//! projection (`Terrane.Nix.Catalog`).
//!
//! # Wire layouts
//!
//! ```text
//! nix_binding_payload  = [bytes(storePath.hash), bytes(storePath.name),
//!                         bytes(narinfo), [[bytes(h), bytes(n), bytes(d)], ...],
//!                         content_ref(narContentRef)]
//! nix_binding_wal_meta = [content_ref(payloadContentRef),
//!                         content_ref(narContentRef),
//!                         bytes(metadataDigest(32))]
//! ```

use terrane_authz::token::encode_token;
use terrane_authz::{
    AuthzRequest, Token, TokenSignatureScheme, Verb, authorize, catalog_read_path, well_formed,
    within_limits,
};
use terrane_cache_core::layout::{CacheContents, find_entry, insert_entry};
use terrane_catalog::{
    Budget, Endorsement, EntryKind, Hotcache, ListedWalObject, Manifest, QuorumPolicy, RecallSet,
    Record, RouterEnv, ScopedLabel, Selector, Snapshot, Tier, TierOutcome, Timestamp, Variant,
    active_tier_tombstones, check_freshness, classify_empty_tier, collect_validated_wal_entries,
    domain_hash, effective_recalls, freshness_policy_allowed, hotcache_digest, hotcache_lookup,
    is_canonical, is_recalled, is_valid_multimap, manifest_hash, merge_records, multimap_root,
    normalize_records, overlay_attributed, record_of_attributed, select_tiered,
    selector_admitted_by_token, sort_tiers_desc, variant_better, variant_of_record,
};
use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::{ContentRef, Digest};
use terrane_core::ident::sha256_hash;
use terrane_core::tree::Node;
use terrane_format::commit::SignatureScheme;
use terrane_format::node::{content_from_cbor, content_to_cbor};
use terrane_nar::base32;
use terrane_nar::nar::{self, Lit};
use terrane_nar::narinfo::{self, Facts, KEY_SIG, Narinfo, Problem as NarinfoProblem};
use terrane_nar::store_path::{DEFAULT_STORE_DIR, StorePath};
use thiserror::Error;

/// Top-level directory holding projected Nix store paths (`store`).
pub const STORE_DIR_NAME: &[u8] = b"store";

/// Top-level directory holding projected `.narinfo` files (`narinfo`).
pub const INFO_DIR_NAME: &[u8] = b"narinfo";

/// Multimap namespace for Nix realizations (`Terrane.Nix.Catalog.nixNamespace`).
pub const NIX_NAMESPACE: &[u8] = b"nix";

/// Domain-separation tag for Nix NAR catalog `contentId` digests
/// (`Terrane.Nix.Catalog.narContentDomain`).
pub const NAR_CONTENT_DOMAIN: &[u8] = b"terrane-nar-v1";

/// Domain-separation tag binding `(storePath, narinfo, refs)` into
/// `Variant.metadata` (`Terrane.Nix.Catalog.nixBindingMetaDomain`).
pub const NIX_BINDING_META_DOMAIN: &[u8] = b"terrane-nix-binding-meta-v1";

/// Default per-`(storePathHash, narHash)` staged narinfo cap.
pub const DEFAULT_MAX_STAGED_PER_KEY: usize = 4;

/// Default global staged narinfo cap.
pub const DEFAULT_MAX_STAGED_INFOS: usize = 1024;

/// Default global staged NAR archive cap.
pub const DEFAULT_MAX_STAGED_NARS: usize = 1024;

/// Configuration of one Nix binary cache (`Terrane.Nix.Catalog.Config`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Store directory prefix (stock Nix uses `/nix/store`).
    pub store_dir: Vec<u8>,
    /// Priority advertised in `/nix-cache-info` (lower is preferred).
    pub priority: u64,
    /// Whether narinfos may reference store paths absent from the cache.
    pub allow_dangling: bool,
    /// Maximum number of conflicting staged narinfo fingerprints per
    /// `(storePathHash, narHash)` key before returning [`NixError::StagingFull`].
    pub max_staged_per_key: usize,
    /// Maximum total staged narinfo entries queued across all keys.
    pub max_staged_infos: usize,
    /// Maximum total staged NAR archives queued across all keys.
    pub max_staged_nars: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            store_dir: DEFAULT_STORE_DIR.to_vec(),
            priority: 40,
            allow_dangling: false,
            max_staged_per_key: DEFAULT_MAX_STAGED_PER_KEY,
            max_staged_infos: DEFAULT_MAX_STAGED_INFOS,
            max_staged_nars: DEFAULT_MAX_STAGED_NARS,
        }
    }
}

/// Reason a Nix binary-cache upload, delete, or HTTP request was refused
/// (`Terrane.Nix.Catalog.Error`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NixError {
    /// The uploaded narinfo failed parsing or validation.
    #[error("narinfo error: {0}")]
    Narinfo(#[from] NarinfoProblem),

    /// A compressed archive body failed decompression or was unsupported.
    #[error("failed to decompress archive body")]
    BadCompression,

    /// The archive was not a canonical NAR.
    #[error("archive is not a canonical NAR")]
    NotCanonical,

    /// The archive's SHA-256 did not match the expected hash.
    #[error("archive hash mismatch")]
    HashMismatch,

    /// The uncompressed archive byte length did not match `NarSize`.
    #[error("archive size mismatch")]
    SizeMismatch,

    /// A narinfo was uploaded under a hash part other than its own `StorePath`.
    #[error("narinfo uploaded under mismatched store-path hash")]
    WrongName,

    /// A referenced store path (given by base name) is missing from the cache.
    #[error("referenced store path is missing")]
    MissingReference(Vec<u8>),

    /// The requested store path does not exist in the cache.
    #[error("store path is absent")]
    Absent,

    /// Another store path still references the path being deleted.
    #[error("store path is still referenced")]
    Referenced,

    /// A signature value is empty, contains a newline, or lacks `:`.
    #[error("malformed signature value")]
    BadSignature,

    /// The signature is already present on the stored narinfo.
    #[error("signature already present")]
    SignaturePresent,

    /// Staging capacity (per-key or global) was exceeded (`429`).
    #[error("upload staging capacity reached")]
    StagingFull,

    /// The binding, content digest, or signer token is quarantined by an active
    /// recall (`410`).
    #[error("binding or content is permanently recalled")]
    Recalled,
}

/// What a projected Nix binary cache serves for one store path
/// (`Terrane.Nix.Catalog.Entry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Served narinfo text (`narinfo::serve`).
    pub narinfo: Vec<u8>,
    /// Uncompressed canonical NAR archive bytes.
    pub nar: Vec<u8>,
}

/// Renders `/nix-cache-info` for `cfg` (`Terrane.Nix.Catalog.cacheInfo`).
#[must_use]
pub fn cache_info(cfg: &Config) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"StoreDir: ");
    out.extend_from_slice(&cfg.store_dir);
    out.extend_from_slice(b"\nWantMassQuery: 1\nPriority: ");
    out.extend_from_slice(cfg.priority.to_string().as_bytes());
    out.push(b'\n');
    out
}

fn dir_at_root<'a>(name: &[u8], tree: &'a Node) -> &'a [(Vec<u8>, Node)] {
    match tree.child(name) {
        Some(Node::Dir(entries)) => entries.as_slice(),
        _ => &[],
    }
}

/// Returns the entries of `store/` in a projected virtual tree
/// (`Terrane.Nix.Catalog.storeEntries`).
#[must_use]
pub fn store_entries(tree: &Node) -> &[(Vec<u8>, Node)] {
    dir_at_root(STORE_DIR_NAME, tree)
}

/// Returns the entries of `narinfo/` in a projected virtual tree
/// (`Terrane.Nix.Catalog.infoEntries`).
#[must_use]
pub fn info_entries(tree: &Node) -> &[(Vec<u8>, Node)] {
    dir_at_root(INFO_DIR_NAME, tree)
}

fn rebuild(tree: &Node, infos: Vec<(Vec<u8>, Node)>, store: Vec<(Vec<u8>, Node)>) -> Node {
    match tree {
        Node::Dir(root) => {
            let with_store = insert_entry(root, STORE_DIR_NAME, Node::Dir(store));
            let with_infos = insert_entry(&with_store, INFO_DIR_NAME, Node::Dir(infos));
            Node::Dir(with_infos)
        }
        other => other.clone(),
    }
}

/// Returns whether a projected virtual tree holds a narinfo entry for `hash`
/// (`Terrane.Nix.Catalog.holds`).
#[must_use]
pub fn holds(tree: &Node, hash: &[u8]) -> bool {
    find_entry(info_entries(tree), hash).is_some()
}

/// Reads the raw narinfo text at `narinfo/<hash>` in a projected virtual tree
/// (`Terrane.Nix.Catalog.stored`).
#[must_use]
pub fn stored<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    hash: &[u8],
) -> Option<Vec<u8>> {
    match tree.lookup(&[INFO_DIR_NAME, hash]) {
        Some(Node::File { content, .. }) => contents.read(content),
        _ => None,
    }
}

/// Reads and validates the narinfo stored under `hash` in a projected tree
/// (`Terrane.Nix.Catalog.record`).
#[must_use]
pub fn record<C: CacheContents + ?Sized>(
    cfg: &Config,
    contents: &C,
    tree: &Node,
    hash: &[u8],
) -> Option<(Narinfo, Facts)> {
    let text = stored(contents, tree, hash)?;
    narinfo::read(&cfg.store_dir, &text).ok()
}

/// Serializes the projected store path `store/<base>` into canonical NAR bytes
/// (`Terrane.Nix.Catalog.archive`).
#[must_use]
pub fn archive<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    base: &[u8],
) -> Option<Vec<u8>> {
    let node = find_entry(store_entries(tree), base)?;
    nar::serialize(|content_ref| contents.read(content_ref), node)
}

/// What a projected virtual tree serves for a store-path hash part
/// (`Terrane.Nix.Catalog.entry`).
#[must_use]
pub fn entry<C: CacheContents + ?Sized>(
    cfg: &Config,
    contents: &C,
    tree: &Node,
    hash: &[u8],
) -> Option<Entry> {
    let (info, facts) = record(cfg, contents, tree, hash)?;
    let nar = archive(contents, tree, &facts.path.base())?;
    Some(Entry {
        narinfo: narinfo::serve(&info),
        nar,
    })
}

/// Projected `GET /<hash>.narinfo` (`Terrane.Nix.Catalog.getNarinfo`).
#[must_use]
pub fn get_narinfo<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    hash: &[u8],
) -> Option<Vec<u8>> {
    let text = stored(contents, tree, hash)?;
    let info = narinfo::parse(&text)?;
    Some(narinfo::serve(&info))
}

/// Projected `GET /nar/<narhash>.nar` (`Terrane.Nix.Catalog.getNar`).
#[must_use]
pub fn get_nar<C: CacheContents + ?Sized>(
    cfg: &Config,
    contents: &C,
    tree: &Node,
    nar_hash: &[u8],
) -> Option<Vec<u8>> {
    for (hash_part, _) in info_entries(tree) {
        if let Some((_, facts)) = record(cfg, contents, tree, hash_part)
            && facts.nar_hash.as_slice() == nar_hash
            && let Some(nar) = archive(contents, tree, &facts.path.base())
        {
            return Some(nar);
        }
    }
    None
}

/// Validates a `(narinfo, nar)` upload without consulting cache state: checks
/// narinfo syntax/semantics, canonical NAR form, well-formed `Sig:` lines
/// (before hash/size), SHA-256 `NarHash`, and `NarSize`
/// (`Terrane.Nix.Catalog.admit`).
///
/// # Errors
///
/// Returns the first [`NixError`] failing validation.
pub fn admit(
    cfg: &Config,
    text: &[u8],
    nar_bytes: &[u8],
) -> Result<(Narinfo, Facts, Lit), NixError> {
    let (info, facts) = narinfo::read(&cfg.store_dir, text).map_err(NixError::Narinfo)?;
    let lit = nar::parse(nar_bytes).ok_or(NixError::NotCanonical)?;
    if !narinfo::values(KEY_SIG, &info.lines)
        .into_iter()
        .all(|sig| narinfo::valid_signature(&sig))
    {
        return Err(NixError::BadSignature);
    }
    if base32::encode(&sha256_hash(nar_bytes)) != facts.nar_hash {
        return Err(NixError::HashMismatch);
    }
    let nar_len = u64::try_from(nar_bytes.len()).map_err(|_| NixError::SizeMismatch)?;
    if nar_len != facts.nar_size {
        return Err(NixError::SizeMismatch);
    }
    Ok((info, facts, lit))
}

/// Returns the first reference base name (other than `facts.path`) absent under
/// `present`, or `None` when `cfg.allow_dangling` is true
/// (`Terrane.Nix.Catalog.missing`).
#[must_use]
pub fn missing<F>(cfg: &Config, present: F, facts: &Facts) -> Option<Vec<u8>>
where
    F: Fn(&[u8]) -> bool,
{
    if cfg.allow_dangling {
        return None;
    }
    facts
        .references
        .iter()
        .find(|reference| reference.hash != facts.path.hash && !present(&reference.hash))
        .map(StorePath::base)
}

/// Projects one store path (`narinfo/<hash>` and `store/<base>`) into a
/// read-only virtual `/nix/store` tree (`Terrane.Nix.Catalog.written`).
#[must_use]
pub fn written<C: CacheContents + ?Sized>(
    contents: &mut C,
    tree: &Node,
    facts: &Facts,
    text: &[u8],
    lit: &Lit,
) -> Node {
    let info_file = contents.file(text);
    let unpacked = nar::store(&mut |b| contents.write(b), lit);
    let new_infos = insert_entry(info_entries(tree), &facts.path.hash, info_file);
    let new_store = insert_entry(store_entries(tree), &facts.path.base(), unpacked);
    rebuild(tree, new_infos, new_store)
}

/// Domain-separated BLAKE3 digest for a Nix NAR payload used as the catalog
/// `contentId` (`Terrane.Nix.Catalog.narContentId`).
#[must_use]
pub fn nar_content_id(nar: &[u8]) -> Digest {
    domain_hash(NAR_CONTENT_DOMAIN, nar)
}

/// Canonical CBOR value committed by [`nix_binding_metadata_digest`]
/// (`Terrane.Nix.Catalog.nixBindingMetadataValue`).
#[must_use]
pub fn nix_binding_metadata_value(
    store_path: &StorePath,
    narinfo: &[u8],
    refs: &[(StorePath, Digest)],
) -> CborValue {
    CborValue::Array(vec![
        CborValue::Bytes(store_path.hash.clone()),
        CborValue::Bytes(store_path.name.clone()),
        CborValue::Bytes(narinfo.to_vec()),
        CborValue::Array(
            refs.iter()
                .map(|(rp, rd)| {
                    CborValue::Array(vec![
                        CborValue::Bytes(rp.hash.clone()),
                        CborValue::Bytes(rp.name.clone()),
                        CborValue::Bytes(rd.as_bytes().to_vec()),
                    ])
                })
                .collect(),
        ),
    ])
}

/// Domain-separated BLAKE3 digest binding `(storePath, narinfo, refs)` into
/// `Variant.metadata` (`Terrane.Nix.Catalog.nixBindingMetadataDigest`).
#[must_use]
pub fn nix_binding_metadata_digest(
    store_path: &StorePath,
    narinfo: &[u8],
    refs: &[(StorePath, Digest)],
) -> Vec<u8> {
    let val = nix_binding_metadata_value(store_path, narinfo, refs);
    let encoded = cbor_encode(&val).unwrap_or_default();
    domain_hash(NIX_BINDING_META_DOMAIN, &encoded)
        .as_bytes()
        .to_vec()
}

/// One content-pinned Nix realization binding stored in the labeled multimap
/// (`Terrane.Nix.Catalog.NixBinding`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NixBinding {
    /// Validated Nix store path (`<32-char-hash>-<name>`).
    pub store_path: StorePath,
    /// Domain-separated BLAKE3 `nar_content_id` of the NAR archive.
    pub nar_hash: Digest,
    /// Uncompressed NAR size in bytes.
    pub nar_size: u64,
    /// Content-pinned transitive references `(refStorePath, refNarHash)`.
    pub refs: Vec<(StorePath, Digest)>,
    /// Raw `.narinfo` bytes associated with this realization.
    pub narinfo: Vec<u8>,
    /// Underlying provenance variant in the labeled multimap.
    pub variant: Variant,
}

/// Persistent Nix realization payload stored as a `TRNPACK` chunk/manifest via
/// `terrane_format::manifest::store_file` (`Terrane.Nix.Catalog.NixBindingPayload`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NixBindingPayload {
    /// Validated Nix store path (`<32-char-hash>-<name>`).
    pub store_path: StorePath,
    /// Raw `.narinfo` bytes for this realization.
    pub narinfo: Vec<u8>,
    /// Content-pinned transitive references `(refStorePath, refNarHash)`.
    pub refs: Vec<(StorePath, Digest)>,
    /// `TRNPACK` [`ContentRef`] (inline chunk or chunked manifest) of the NAR bytes.
    pub nar_content_ref: ContentRef,
}

impl NixBindingPayload {
    /// Converts this payload into its canonical 5-item [`CborValue`]
    /// (`nixBindingPayloadLayout`).
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.store_path.hash.clone()),
            CborValue::Bytes(self.store_path.name.clone()),
            CborValue::Bytes(self.narinfo.clone()),
            CborValue::Array(
                self.refs
                    .iter()
                    .map(|(rp, rd)| {
                        CborValue::Array(vec![
                            CborValue::Bytes(rp.hash.clone()),
                            CborValue::Bytes(rp.name.clone()),
                            CborValue::Bytes(rd.as_bytes().to_vec()),
                        ])
                    })
                    .collect(),
            ),
            content_to_cbor(&self.nar_content_ref),
        ])
    }

    /// Encodes this payload into canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`terrane_cbor::CborError`] if CBOR encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, terrane_cbor::CborError> {
        cbor_encode(&self.to_cbor())
    }

    /// Decodes a [`NixBindingPayload`] from canonical CBOR bytes.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let value = cbor_decode(bytes).ok()?;
        let items = value.as_array()?;
        if items.len() != 5 {
            return None;
        }
        let hash = items[0].as_bytes()?.to_vec();
        let name = items[1].as_bytes()?.to_vec();
        let narinfo = items[2].as_bytes()?.to_vec();
        let raw_refs = items[3].as_array()?;
        let mut refs = Vec::with_capacity(raw_refs.len());
        for raw_ref in raw_refs {
            let parts = raw_ref.as_array()?;
            if parts.len() != 3 {
                return None;
            }
            let rh = parts[0].as_bytes()?.to_vec();
            let rn = parts[1].as_bytes()?.to_vec();
            let rd = Digest::try_from(parts[2].as_bytes()?).ok()?;
            refs.push((StorePath { hash: rh, name: rn }, rd));
        }
        let nar_content_ref = content_from_cbor(&items[4]).ok()?;
        Some(Self {
            store_path: StorePath { hash, name },
            narinfo,
            refs,
            nar_content_ref,
        })
    }
}

/// Compact WAL/multimap `metadata` record for a `ns = "nix"` realization,
/// carrying both `TRNPACK` [`ContentRef`]s and the 32-byte metadata digest
/// (`Terrane.Nix.Catalog.NixBindingWalMeta`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NixBindingWalMeta {
    /// `TRNPACK` [`ContentRef`] of the [`NixBindingPayload`] bytes.
    pub payload_content_ref: ContentRef,
    /// `TRNPACK` [`ContentRef`] of the NAR archive bytes.
    pub nar_content_ref: ContentRef,
    /// 32-byte `nix_binding_metadata_digest(store_path, narinfo, refs)`.
    pub metadata_digest: Vec<u8>,
}

impl NixBindingWalMeta {
    /// Converts this record into its canonical 3-item [`CborValue`]
    /// (`nixBindingWalMetaLayout`).
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            content_to_cbor(&self.payload_content_ref),
            content_to_cbor(&self.nar_content_ref),
            CborValue::Bytes(self.metadata_digest.clone()),
        ])
    }

    /// Encodes this record into canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`terrane_cbor::CborError`] if CBOR encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, terrane_cbor::CborError> {
        cbor_encode(&self.to_cbor())
    }

    /// Decodes a [`NixBindingWalMeta`] from canonical CBOR bytes, enforcing
    /// `metadata_digest.len() == 32`. Accepts both the base 3-element layout
    /// and extended 4/5-element layouts carrying `(nar_size, ref_hashes)`.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        decode_nix_wal_meta_details(bytes).map(|(meta, _, _)| meta)
    }
}

/// Encodes [`NixBindingWalMeta`] along with logical uncompressed `nar_size`
/// bytes and referenced store-path 32-character hashes (`ref_hashes`) in a
/// backwards-compatible 5-element canonical CBOR array.
///
/// # Errors
///
/// Returns [`terrane_cbor::CborError`] if CBOR encoding fails.
pub fn encode_nix_wal_meta_with_details(
    meta: &NixBindingWalMeta,
    nar_size: u64,
    ref_hashes: &[Vec<u8>],
) -> Result<Vec<u8>, terrane_cbor::CborError> {
    cbor_encode(&CborValue::Array(vec![
        content_to_cbor(&meta.payload_content_ref),
        content_to_cbor(&meta.nar_content_ref),
        CborValue::Bytes(meta.metadata_digest.clone()),
        CborValue::Uint(nar_size),
        CborValue::Array(
            ref_hashes
                .iter()
                .map(|h| CborValue::Bytes(h.clone()))
                .collect(),
        ),
    ]))
}

/// Decodes [`NixBindingWalMeta`] along with optional `nar_size` and referenced
/// store-path hashes (`ref_hashes`) from 3-, 4-, or 5-element canonical CBOR.
#[must_use]
pub fn decode_nix_wal_meta_details(
    bytes: &[u8],
) -> Option<(NixBindingWalMeta, Option<u64>, Vec<Vec<u8>>)> {
    let value = cbor_decode(bytes).ok()?;
    let items = value.as_array()?;
    if !matches!(items.len(), 3..=5) {
        return None;
    }
    let payload_content_ref = content_from_cbor(&items[0]).ok()?;
    let nar_content_ref = content_from_cbor(&items[1]).ok()?;
    let metadata_digest = items[2].as_bytes()?.to_vec();
    if metadata_digest.len() != 32 {
        return None;
    }
    let nar_size = if items.len() >= 4 {
        Some(items[3].as_uint()?)
    } else {
        None
    };
    let ref_hashes = if items.len() == 5 {
        items[4]
            .as_array()?
            .iter()
            .map(|v| v.as_bytes().map(Vec::from))
            .collect::<Option<Vec<_>>>()?
    } else {
        Vec::new()
    };
    Some((
        NixBindingWalMeta {
            payload_content_ref,
            nar_content_ref,
            metadata_digest,
        },
        nar_size,
        ref_hashes,
    ))
}

/// Extracts the 32-byte `nix_binding_metadata_digest` from `Variant.metadata`:
/// decodes [`NixBindingWalMeta`] when present, falling back to raw `meta_bytes`
/// for digest-only fixtures (`Terrane.Nix.Catalog.metadataDigestOf`).
#[must_use]
pub fn metadata_digest_of(meta_bytes: &[u8]) -> Vec<u8> {
    match NixBindingWalMeta::decode(meta_bytes) {
        Some(wm) => wm.metadata_digest,
        None => meta_bytes.to_vec(),
    }
}

/// Disjoint key prefix in `ns = "nix"` for content-addressed build
/// realisations (`/realisations/<drv-output-id>.doi`).
pub const NIX_REALISATION_KEY_PREFIX: &[u8] = b"r/";

/// Disjoint key prefix in `ns = "nix"` for derivation build logs
/// (`/log/<drv-name>.drv`).
pub const NIX_LOG_KEY_PREFIX: &[u8] = b"l/";

/// Domain-separation tag for Nix realisation catalog `contentId` digests.
pub const NIX_REALISATION_DOMAIN: &[u8] = b"terrane-nix-realisation-v1";

/// Domain-separation tag for Nix build log catalog `contentId` digests.
pub const NIX_LOG_DOMAIN: &[u8] = b"terrane-nix-log-v1";

/// Maximum accepted length of a Nix realisation ID or build-log derivation name.
pub const MAX_NIX_AUX_ID_LEN: usize = 256;

/// Validates a Nix realisation identifier (`<drv-output-id>` before `.doi`):
/// non-empty printable ASCII without `/`, `..`, NUL, or whitespace.
#[must_use]
pub fn valid_realisation_id(id: &[u8]) -> bool {
    !id.is_empty()
        && id.len() <= MAX_NIX_AUX_ID_LEN
        && id.iter().all(|&b| (0x21..=0x7E).contains(&b) && b != b'/')
        && !id.windows(2).any(|w| w == b"..")
}

/// Validates a Nix derivation log name (`<drv-name>.drv` after `/log/`):
/// non-empty printable ASCII ending with `.drv` without `/`, `..`, NUL, or whitespace.
#[must_use]
pub fn valid_log_name(name: &[u8]) -> bool {
    let Some(stem) = name.strip_suffix(b".drv") else {
        return false;
    };
    !stem.is_empty()
        && name.len() <= MAX_NIX_AUX_ID_LEN
        && name
            .iter()
            .all(|&b| (0x21..=0x7E).contains(&b) && b != b'/')
        && !name.windows(2).any(|w| w == b"..")
}

/// Builds the disjoint `ns = "nix"` multimap key `r/<drv-output-id>` for a
/// content-addressed derivation realisation.
#[must_use]
pub fn realisation_key(drv_output_id: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(NIX_REALISATION_KEY_PREFIX.len() + drv_output_id.len());
    out.extend_from_slice(NIX_REALISATION_KEY_PREFIX);
    out.extend_from_slice(drv_output_id);
    out
}

/// Builds the disjoint `ns = "nix"` multimap key `l/<drv-name>.drv` for a
/// derivation build log.
#[must_use]
pub fn log_key(drv_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(NIX_LOG_KEY_PREFIX.len() + drv_name.len());
    out.extend_from_slice(NIX_LOG_KEY_PREFIX);
    out.extend_from_slice(drv_name);
    out
}

/// Computes a domain-separated BLAKE3 `contentId` for a Nix auxiliary payload
/// (realisation `.doi` or build log `.drv`).
#[must_use]
pub fn nix_aux_content_id(domain_tag: &[u8], payload: &[u8]) -> Digest {
    domain_hash(domain_tag, payload)
}

/// Compact `TRNPACK` metadata stored in `WalEntry.metadata` for auxiliary Nix
/// entries (`r/<drv-output-id>` realisations and `l/<drv-name>.drv` build logs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NixAuxMeta {
    /// Stored payload byte length.
    pub size: u64,
    /// `TRNPACK` [`ContentRef`] storing the raw realisation JSON or log bytes.
    pub content_ref: ContentRef,
    /// Optional HTTP `Content-Encoding` header value (e.g. `br`, `gzip`, `zstd`)
    /// preserved for compressed Nix build logs.
    pub content_encoding: Option<Vec<u8>>,
}

impl NixAuxMeta {
    /// Encodes this metadata into canonical CBOR `[uint(size), content_ref, bytes(encoding)]`.
    ///
    /// # Errors
    ///
    /// Returns [`terrane_cbor::CborError`] if CBOR encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, terrane_cbor::CborError> {
        let enc = self.content_encoding.clone().unwrap_or_default();
        cbor_encode(&CborValue::Array(vec![
            CborValue::Uint(self.size),
            content_to_cbor(&self.content_ref),
            CborValue::Bytes(enc),
        ]))
    }

    /// Decodes a [`NixAuxMeta`] from canonical CBOR bytes.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let val = cbor_decode(bytes).ok()?;
        let items = val.as_array()?;
        if items.len() != 3 {
            return None;
        }
        let size = items[0].as_uint()?;
        let content_ref = content_from_cbor(&items[1]).ok()?;
        let enc_bytes = items[2].as_bytes()?;
        let content_encoding = if enc_bytes.is_empty() {
            None
        } else {
            Some(enc_bytes.to_vec())
        };
        Some(Self {
            size,
            content_ref,
            content_encoding,
        })
    }
}

/// Pre-selection well-formedness check for a [`NixBinding`]
/// (`Terrane.Nix.Catalog.BindingValid`).
#[must_use]
pub fn binding_valid(cfg: &Config, b: &NixBinding) -> bool {
    if !b.store_path.is_valid()
        || b.variant.ns != NIX_NAMESPACE
        || b.variant.kind != EntryKind::Live
        || b.variant.key != b.store_path.hash
        || b.variant.content_id != b.nar_hash
    {
        return false;
    }
    let meta_val = nix_binding_metadata_value(&b.store_path, &b.narinfo, &b.refs);
    if !meta_val.is_well_formed() {
        return false;
    }
    let expected_digest = nix_binding_metadata_digest(&b.store_path, &b.narinfo, &b.refs);
    if metadata_digest_of(&b.variant.metadata) != expected_digest {
        return false;
    }
    if !b.refs.iter().all(|(rp, _)| rp.is_valid()) {
        return false;
    }
    let Ok((_, facts)) = narinfo::read(&cfg.store_dir, &b.narinfo) else {
        return false;
    };
    facts.path == b.store_path
        && facts.nar_size == b.nar_size
        && facts
            .references
            .iter()
            .all(|rf| b.refs.iter().any(|(rp, _)| rp == rf))
}

/// Failure modes when canonicalizing a Nix DAG closure
/// (`Terrane.Nix.Catalog.ClosureError`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ClosureError {
    /// A root or transitive reference had no admitted non-recalled variant.
    #[error("missing store path in closure")]
    Missing(Vec<u8>),

    /// An admitted variant exists for `store_hash`, but not with the pinned
    /// `(StorePath, narHash)`.
    #[error("content pin mismatch in closure")]
    PinMismatch {
        /// Store-path 32-char hash part.
        store_hash: Vec<u8>,
        /// Pinned NAR content digest.
        expected: Digest,
        /// Admitted unpinned NAR content digest.
        actual: Digest,
    },

    /// Diamond conflict: two edges pinned the same `store_hash` to different
    /// `StorePath`s or `narHash`es.
    #[error("diamond realization conflict in closure")]
    Conflict {
        /// Store-path 32-char hash part.
        store_hash: Vec<u8>,
        /// Previously accepted NAR content digest.
        first: Digest,
        /// Conflicting newly requested NAR content digest.
        second: Digest,
    },

    /// Closure walk exceeded its explicit fuel budget.
    #[error("closure canonicalization fuel exhausted")]
    FuelExhausted,

    /// Authorization, freshness, manifest/snapshot binding, Hotcache, or WAL
    /// chain verification failed.
    #[error("unauthorized or invalid catalog state")]
    Unauthorized,
}

/// Canonicalized Nix closure mapping each reachable store-path hash to one
/// unique [`NixBinding`] (`Terrane.Nix.Catalog.CanonicalClosure`).
pub type CanonicalClosure = Vec<(Vec<u8>, NixBinding)>;

/// Looks up a store-path hash inside a [`CanonicalClosure`]
/// (`Terrane.Nix.Catalog.closureLookup`).
#[must_use]
pub fn closure_lookup<'a>(
    closure: &'a [(Vec<u8>, NixBinding)],
    store_hash: &[u8],
) -> Option<&'a NixBinding> {
    closure
        .iter()
        .find(|(h, _)| h.as_slice() == store_hash)
        .map(|(_, b)| b)
}

/// Picks the best [`NixBinding`] under [`variant_better`]
/// (`Terrane.Nix.Catalog.pickBestNixBinding`).
#[must_use]
pub fn pick_best_nix_binding(bindings: &[NixBinding]) -> Option<NixBinding> {
    let (first, rest) = bindings.split_first()?;
    let mut best = first;
    for cand in rest {
        if variant_better(&cand.variant, &best.variant) {
            best = cand;
        }
    }
    Some(best.clone())
}

/// Walks tiers in descending priority order, enforcing tombstone barriers,
/// live unpinned higher-tier pin barriers (`has_live_valid_unpinned` BEFORE
/// `any_recalled`), and unfiltered recall barriers
/// (`Terrane.Nix.Catalog.selectBindingFromTiers`).
#[must_use]
pub fn select_binding_from_tiers(
    required_local: &[ScopedLabel],
    recalls: &RecallSet,
    all_key_variants: &[Variant],
    valid_all: &[NixBinding],
    valid: &[NixBinding],
    tiers: &[Tier],
) -> Option<NixBinding> {
    select_tiered(
        |tier| {
            let tier_raw: Vec<&Variant> = all_key_variants
                .iter()
                .filter(|v| v.satisfies_tier(required_local, tier))
                .collect();
            let tier_tombs =
                active_tier_tombstones(required_local, recalls, tier, all_key_variants);
            let tier_admitted: Vec<NixBinding> = valid
                .iter()
                .filter(|b| {
                    b.variant.satisfies_tier(required_local, tier)
                        && !is_recalled(recalls, &b.variant)
                })
                .cloned()
                .collect();
            match pick_best_nix_binding(&tier_admitted) {
                Some(win) => {
                    if tier_tombs.iter().any(|t| variant_better(t, &win.variant)) {
                        TierOutcome::Blocked
                    } else {
                        TierOutcome::Selected(win)
                    }
                }
                None => {
                    let any_recalled = tier_raw.iter().any(|v| is_recalled(recalls, v));
                    let has_live_valid_unpinned = valid_all.iter().any(|b| {
                        b.variant.satisfies_tier(required_local, tier)
                            && !is_recalled(recalls, &b.variant)
                    });
                    classify_empty_tier(
                        !tier_tombs.is_empty() || has_live_valid_unpinned,
                        any_recalled,
                    )
                }
            }
        },
        tiers,
    )
}

/// Selects a valid [`NixBinding`] for `store_hash` (matching `pinned` when
/// provided) with explicit unfiltered `all_variants` and immediate
/// `extra_recalls` (`Terrane.Nix.Catalog.selectBindingWithVariants`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn select_binding_with_variants<S: SignatureScheme, A: TokenSignatureScheme>(
    cfg: &Config,
    env: &RouterEnv<'_, S, A>,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    all_variants: &[Variant],
    bindings: &[NixBinding],
    sel: &Selector,
    store_hash: &[u8],
    pinned: Option<(&StorePath, Digest)>,
    extra_recalls: &RecallSet,
) -> Option<NixBinding> {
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

    let all_key_variants: Vec<Variant> = all_variants
        .iter()
        .filter(|v| v.ns == NIX_NAMESPACE && v.key == store_hash)
        .cloned()
        .collect();
    let valid_all: Vec<NixBinding> = bindings
        .iter()
        .filter(|b| binding_valid(cfg, b) && b.store_path.hash == store_hash)
        .cloned()
        .collect();
    let valid: Vec<NixBinding> = valid_all
        .iter()
        .filter(|b| match pinned {
            None => true,
            Some((exp_path, exp_nar)) => b.store_path == *exp_path && b.nar_hash == exp_nar,
        })
        .cloned()
        .collect();
    let recalls = effective_recalls(snap, extra_recalls);
    let tiers = sort_tiers_desc(&sel.tiers);
    select_binding_from_tiers(
        &sel.required_local,
        &recalls,
        &all_key_variants,
        &valid_all,
        &valid,
        &tiers,
    )
}

/// Selects a valid [`NixBinding`] for `store_hash`, using `bindings`'s
/// unfiltered variants for recall barriers (`Terrane.Nix.Catalog.selectBinding`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn select_binding<S: SignatureScheme, A: TokenSignatureScheme>(
    cfg: &Config,
    env: &RouterEnv<'_, S, A>,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    bindings: &[NixBinding],
    sel: &Selector,
    store_hash: &[u8],
    pinned: Option<(&StorePath, Digest)>,
    extra_recalls: &RecallSet,
) -> Option<NixBinding> {
    let all_variants: Vec<Variant> = bindings.iter().map(|b| b.variant.clone()).collect();
    select_binding_with_variants(
        cfg,
        env,
        snap,
        ts,
        &all_variants,
        bindings,
        sel,
        store_hash,
        pinned,
        extra_recalls,
    )
}

type WorkItem = (Vec<u8>, Option<(StorePath, Digest)>);

fn canonicalize_loop_fallible<F>(
    resolve: &F,
    mut fuel: usize,
    roots: &[Vec<u8>],
) -> Result<CanonicalClosure, ClosureError>
where
    F: Fn(&[u8], Option<(&StorePath, Digest)>) -> Result<Option<NixBinding>, ClosureError>,
{
    let mut closure: CanonicalClosure = Vec::new();
    let mut queue: Vec<WorkItem> = roots.iter().map(|r| (r.clone(), None)).collect();
    let mut head = 0usize;

    while head < queue.len() {
        if fuel == 0 {
            return Err(ClosureError::FuelExhausted);
        }
        fuel -= 1;
        let (h, pinned) = queue[head].clone();
        head += 1;

        if let Some(existing) = closure_lookup(&closure, &h) {
            if let Some((exp_path, exp_nar)) = pinned
                && (existing.store_path != exp_path || existing.nar_hash != exp_nar)
            {
                return Err(ClosureError::Conflict {
                    store_hash: h,
                    first: existing.nar_hash,
                    second: exp_nar,
                });
            }
            continue;
        }

        let pin_ref = pinned.as_ref().map(|(p, d)| (p, *d));
        match resolve(&h, pin_ref)? {
            Some(b) => {
                if let Some((exp_path, exp_nar)) = pinned
                    && (b.store_path != exp_path || b.nar_hash != exp_nar)
                {
                    return Err(ClosureError::PinMismatch {
                        store_hash: h,
                        expected: exp_nar,
                        actual: b.nar_hash,
                    });
                }
                for (rp, rd) in &b.refs {
                    queue.push((rp.hash.clone(), Some((rp.clone(), *rd))));
                }
                // Match Lean's `(h, b) :: closure` prepend order.
                closure.insert(0, (h, b));
            }
            None => match pinned {
                None => return Err(ClosureError::Missing(h)),
                Some((_, exp_nar)) => match resolve(&h, None)? {
                    Some(actual) => {
                        return Err(ClosureError::PinMismatch {
                            store_hash: h,
                            expected: exp_nar,
                            actual: actual.nar_hash,
                        });
                    }
                    None => return Err(ClosureError::Missing(h)),
                },
            },
        }
    }

    Ok(closure)
}

/// Fixpoint closure canonicalization with explicit unfiltered `all_variants`
/// and immediate `extra_recalls`, checking freshness upfront even when
/// `roots` is empty (`Terrane.Nix.Catalog.canonicalizeClosureWithVariants`).
///
/// # Errors
///
/// Returns [`ClosureError`] on freshness failure, missing/mismatched/conflicting
/// bindings, or fuel exhaustion.
#[allow(clippy::too_many_arguments)]
pub fn canonicalize_closure_with_variants<S: SignatureScheme, A: TokenSignatureScheme>(
    cfg: &Config,
    env: &RouterEnv<'_, S, A>,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    all_variants: &[Variant],
    bindings: &[NixBinding],
    sel: &Selector,
    fuel: usize,
    roots: &[Vec<u8>],
    extra_recalls: &RecallSet,
) -> Result<CanonicalClosure, ClosureError> {
    if !freshness_policy_allowed(env.min_freshness, sel.freshness) {
        return Err(ClosureError::Unauthorized);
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
        return Err(ClosureError::Unauthorized);
    }
    canonicalize_loop_fallible(
        &|h, pin| {
            Ok(select_binding_with_variants(
                cfg,
                env,
                snap,
                ts,
                all_variants,
                bindings,
                sel,
                h,
                pin,
                extra_recalls,
            ))
        },
        fuel,
        roots,
    )
}

/// Fixpoint closure canonicalization over `bindings`
/// (`Terrane.Nix.Catalog.canonicalizeClosure`).
///
/// # Errors
///
/// Returns [`ClosureError`] on freshness failure, missing/mismatched/conflicting
/// bindings, or fuel exhaustion.
#[allow(clippy::too_many_arguments)]
pub fn canonicalize_closure<S: SignatureScheme, A: TokenSignatureScheme>(
    cfg: &Config,
    env: &RouterEnv<'_, S, A>,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    bindings: &[NixBinding],
    sel: &Selector,
    fuel: usize,
    roots: &[Vec<u8>],
    extra_recalls: &RecallSet,
) -> Result<CanonicalClosure, ClosureError> {
    let all_variants: Vec<Variant> = bindings.iter().map(|b| b.variant.clone()).collect();
    canonicalize_closure_with_variants(
        cfg,
        env,
        snap,
        ts,
        &all_variants,
        bindings,
        sel,
        fuel,
        roots,
        extra_recalls,
    )
}

fn check_nix_auth_and_manifest<S: SignatureScheme, A: TokenSignatureScheme>(
    env: &RouterEnv<'_, S, A>,
    token: &Token,
    possession: &[u8],
    manifest: &Manifest,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    sel: &Selector,
) -> bool {
    let Ok(tok_bytes) = encode_token(token) else {
        return false;
    };
    if !well_formed(token) || !within_limits(token, tok_bytes.len()) {
        return false;
    }
    let Some(ref_path) = catalog_read_path(NIX_NAMESPACE, b"") else {
        return false;
    };
    if !authorize(
        env.auth_scheme,
        env.issuers,
        env.now,
        token,
        &AuthzRequest {
            domain: env.domain.clone(),
            ref_name: Some(ref_path),
            verb: Verb::Read,
        },
        possession,
    ) {
        return false;
    }
    if !selector_admitted_by_token(token, sel) {
        return false;
    }
    if !freshness_policy_allowed(env.min_freshness, sel.freshness) {
        return false;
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
        return false;
    }
    let Ok(m_hash) = manifest_hash(manifest) else {
        return false;
    };
    manifest.is_well_formed()
        && manifest.catalog_id == env.catalog_id
        && manifest.domain == env.domain
        && snap.catalog_id == env.catalog_id
        && snap.domain == env.domain
        && snap.manifest_seq == manifest.seq
        && snap.catalog_root == manifest.tree_root
        && snap.recall_root == manifest.recall_root
        && snap.manifest_hash == m_hash
}

/// End-to-end authorized Nix closure canonicalization over full L1 + L0 WAL
/// (`Terrane.Nix.Catalog.authorizedCanonicalizeClosure`).
///
/// # Errors
///
/// Returns [`ClosureError::Unauthorized`] on auth/freshness/manifest/WAL failure
/// or the specific [`ClosureError`] from closure resolution.
#[allow(clippy::too_many_arguments)]
pub fn authorized_canonicalize_closure<S, A, L, C, D>(
    cfg: &Config,
    env: &RouterEnv<'_, S, A>,
    token: &Token,
    possession: &[u8],
    manifest: &Manifest,
    l1: &[Record],
    budget: Budget,
    pulled_by_writer: &[(Vec<u8>, Vec<ListedWalObject>)],
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    policies: &[QuorumPolicy],
    local_labels: L,
    endorsements: &[Endorsement],
    closure_of: C,
    decode_nix: D,
    sel: &Selector,
    fuel: usize,
    roots: &[Vec<u8>],
    reloaded_after_gap: bool,
    extra_recalls: &RecallSet,
) -> Result<CanonicalClosure, ClosureError>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    L: Fn(&Record) -> Vec<(Vec<u8>, Vec<u8>)>,
    C: Fn(&Record) -> Option<Digest>,
    D: Fn(&Record, &Variant) -> Option<NixBinding>,
{
    if !check_nix_auth_and_manifest(env, token, possession, manifest, snap, ts, sel) {
        return Err(ClosureError::Unauthorized);
    }
    let Ok(l1_root) = multimap_root(l1) else {
        return Err(ClosureError::Unauthorized);
    };
    if l1_root != manifest.tree_root || !is_canonical(l1) || !is_valid_multimap(l1) {
        return Err(ClosureError::Unauthorized);
    }
    let Some(l0_entries) = collect_validated_wal_entries(
        env.sig_scheme,
        env.auth_scheme,
        env.issuers,
        budget,
        env.catalog_id,
        &env.domain,
        manifest,
        pulled_by_writer,
        reloaded_after_gap,
    ) else {
        return Err(ClosureError::Unauthorized);
    };
    let Ok(overlaid) = overlay_attributed(env.auth_scheme, l1, &l0_entries) else {
        return Err(ClosureError::Unauthorized);
    };
    let all_variants: Vec<Variant> = overlaid
        .iter()
        .map(|r| variant_of_record(env, policies, &local_labels, endorsements, &closure_of, r))
        .collect();
    let bindings: Vec<NixBinding> = overlaid
        .iter()
        .filter_map(|r| {
            let v = variant_of_record(env, policies, &local_labels, endorsements, &closure_of, r);
            decode_nix(r, &v).filter(|b| b.variant == v)
        })
        .collect();
    canonicalize_closure_with_variants(
        cfg,
        env,
        snap,
        ts,
        &all_variants,
        &bindings,
        sel,
        fuel,
        roots,
        extra_recalls,
    )
}

/// Hotcache-accelerated end-to-end authorized Nix closure canonicalization
/// (`Terrane.Nix.Catalog.hotcacheAuthorizedCanonicalizeClosure`).
///
/// # Errors
///
/// Returns [`ClosureError::Unauthorized`] on auth/freshness/manifest/Hotcache/shard/WAL
/// failure or the specific [`ClosureError`] from closure resolution.
#[allow(clippy::too_many_arguments)]
pub fn hotcache_authorized_canonicalize_closure<S, A, F, L, C, D>(
    cfg: &Config,
    env: &RouterEnv<'_, S, A>,
    token: &Token,
    possession: &[u8],
    manifest: &Manifest,
    hc: &Hotcache,
    fetch_shard: F,
    budget: Budget,
    pulled_by_writer: &[(Vec<u8>, Vec<ListedWalObject>)],
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    policies: &[QuorumPolicy],
    local_labels: L,
    endorsements: &[Endorsement],
    closure_of: C,
    decode_nix: D,
    sel: &Selector,
    fuel: usize,
    roots: &[Vec<u8>],
    reloaded_after_gap: bool,
    extra_recalls: &RecallSet,
) -> Result<CanonicalClosure, ClosureError>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    F: Fn(Digest) -> Option<Vec<Record>>,
    L: Fn(&Record) -> Vec<(Vec<u8>, Vec<u8>)>,
    C: Fn(&Record) -> Option<Digest>,
    D: Fn(&Record, &Variant) -> Option<NixBinding>,
{
    if !check_nix_auth_and_manifest(env, token, possession, manifest, snap, ts, sel) {
        return Err(ClosureError::Unauthorized);
    }
    let Ok(hc_digest) = hotcache_digest(hc) else {
        return Err(ClosureError::Unauthorized);
    };
    if hc.root != manifest.tree_root
        || hc_digest != manifest.hotcache_hash
        || !hc.is_well_formed()
        || !hc.bloom_is_well_formed()
    {
        return Err(ClosureError::Unauthorized);
    }
    let Some(l0_entries) = collect_validated_wal_entries(
        env.sig_scheme,
        env.auth_scheme,
        env.issuers,
        budget,
        env.catalog_id,
        &env.domain,
        manifest,
        pulled_by_writer,
        reloaded_after_gap,
    ) else {
        return Err(ClosureError::Unauthorized);
    };

    canonicalize_loop_fallible(
        &|store_hash, pinned| {
            let Some(l1_key_recs) =
                hotcache_lookup(manifest, hc, &fetch_shard, NIX_NAMESPACE, store_hash)
            else {
                return Err(ClosureError::Unauthorized);
            };
            let mut l0_raw = Vec::new();
            for ae in &l0_entries {
                if ae.entry.ns == NIX_NAMESPACE && ae.entry.key == store_hash {
                    let rec = record_of_attributed(env.auth_scheme, ae)
                        .map_err(|_| ClosureError::Unauthorized)?;
                    l0_raw.push(rec);
                }
            }
            let l0_key_recs = normalize_records(&l0_raw);
            let key_recs = merge_records(&l1_key_recs, &l0_key_recs);
            let key_variants: Vec<Variant> = key_recs
                .iter()
                .map(|r| {
                    variant_of_record(env, policies, &local_labels, endorsements, &closure_of, r)
                })
                .collect();
            let key_bindings: Vec<NixBinding> = key_recs
                .iter()
                .filter_map(|r| {
                    let v = variant_of_record(
                        env,
                        policies,
                        &local_labels,
                        endorsements,
                        &closure_of,
                        r,
                    );
                    decode_nix(r, &v).filter(|b| b.variant == v)
                })
                .collect();
            Ok(select_binding_with_variants(
                cfg,
                env,
                snap,
                ts,
                &key_variants,
                &key_bindings,
                sel,
                store_hash,
                pinned,
                extra_recalls,
            ))
        },
        fuel,
        roots,
    )
}

/// Projects a [`CanonicalClosure`] into a read-only virtual `/nix/store`
/// [`Node`] tree (`narinfo/<hash>` + `store/<base>`), verifying both
/// [`nar_content_id`] and [`admit`] for every entry
/// (`Terrane.Nix.Catalog.buildCacheTree`).
#[must_use]
pub fn build_cache_tree<C, F>(
    cfg: &Config,
    contents: &mut C,
    nar_payload: F,
    closure: &[(Vec<u8>, NixBinding)],
) -> Option<Node>
where
    C: CacheContents + ?Sized,
    F: Fn(Digest) -> Option<Vec<u8>>,
{
    let mut tree = Node::empty_dir();
    for (h, b) in closure.iter().rev() {
        let nar = nar_payload(b.nar_hash)?;
        if nar_content_id(&nar) != b.nar_hash {
            return None;
        }
        let (_, facts, lit) = admit(cfg, &b.narinfo, &nar).ok()?;
        if facts.path.hash != *h {
            return None;
        }
        tree = written(contents, &tree, &facts, &b.narinfo, &lit);
    }
    Some(tree)
}
