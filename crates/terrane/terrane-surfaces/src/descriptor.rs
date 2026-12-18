//! Unified [`SurfaceCatalogDescriptor`] trait, `O(N log N)` [`ProtectionIndex`],
//! and [`SurfaceRegistry`] covering every Terrane unified catalog namespace
//! (`nix`, `reapi-cas`, `reapi-ac`, `oci`, `actions`, `refs`, `jobs`, `access`).
//!
//! Eliminates duplicated per-surface dispatch tables across `terrane-compact`,
//! `terrane-gc`, `terraned`, and protocol handlers by describing each namespace's:
//!
//! - Logical payload byte size (`payload_size_bytes`)
//! - Pinned `TRNPACK` closure root digests (`closure_roots`)
//! - Eviction stratum ordering (`ns_rank` — e.g., `reapi-ac` before `reapi-cas`)
//! - Surface-specific eviction priority (`eviction_priority` — e.g., Actions
//!   baseline branch retention and OCI 6-stratum tags/referrers -> manifests -> blobs)
//! - Live cross-record dependency protection (`protected_by_live` and
//!   [`ProtectionIndex`]).

use std::collections::BTreeSet;

use terrane_catalog::{ACCESS_NAMESPACE, EntryKind, Variant};
use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::{ContentRef, Digest};
use terrane_format::node::{content_from_cbor, content_to_cbor};
use thiserror::Error;

use crate::actions::{ACTIONS_NAMESPACE, decode_actions_meta_with_size, is_baseline_variant};
use crate::nix::{
    NIX_LOG_KEY_PREFIX, NIX_NAMESPACE, NIX_REALISATION_KEY_PREFIX, NixAuxMeta,
    decode_nix_wal_meta_details,
};
use crate::oci::{
    OCI_NAMESPACE, OciKey, decode_blob_meta, decode_manifest_meta_with_size, decode_referrer_meta,
    decode_repo_blob_key, decode_tag_meta,
};
use crate::reapi::{
    REAPI_AC_NAMESPACE, REAPI_CAS_NAMESPACE, decode_reapi_action_meta_details,
    decode_reapi_blob_meta_with_size,
};

/// Catalog namespace storing Git/VCS branch and tag refs (`b"refs"`).
pub const REFS_NAMESPACE: &[u8] = b"refs";

/// Catalog namespace storing sharded resumable tree-job progress (`b"jobs"`).
pub const JOBS_NAMESPACE: &[u8] = b"jobs";

/// Canonical magic tag identifying a self-describing [`GenericCacheMeta`] v1
/// CBOR metadata envelope (`b"TRNCACHE1"`).
pub const GENERIC_CACHE_META_MAGIC: &[u8] = b"TRNCACHE1";

/// Maximum opaque `user_metadata` byte length accepted in [`GenericCacheMeta`]
/// (64 KiB).
pub const MAX_GENERIC_USER_METADATA_BYTES: usize = 64 * 1024;

/// Maximum cross-entry `(ns, key)` reference count accepted in
/// [`GenericCacheMeta`] (`4_096`).
pub const MAX_GENERIC_REFS: usize = 4_096;

/// Errors returned while encoding or decoding [`GenericCacheMeta`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GenericCacheMetaError {
    /// Underlying canonical CBOR encoding or decoding failed.
    #[error("canonical CBOR error: {0}")]
    Cbor(String),

    /// Encoded array arity, magic tag, or field types did not match `TRNCACHE1`.
    #[error("invalid TRNCACHE1 metadata layout: {0}")]
    InvalidLayout(&'static str),

    /// `eviction_priority` exceeded `u8::MAX`.
    #[error("eviction priority {0} exceeds maximum 255")]
    PriorityOutOfRange(u64),

    /// `refs` exceeded [`MAX_GENERIC_REFS`].
    #[error("reference count {len} exceeds limit {MAX_GENERIC_REFS}")]
    TooManyRefs {
        /// Observed reference count.
        len: usize,
    },

    /// `user_metadata` exceeded [`MAX_GENERIC_USER_METADATA_BYTES`].
    #[error("user metadata length {len} exceeds limit {MAX_GENERIC_USER_METADATA_BYTES} bytes")]
    UserMetadataTooLarge {
        /// Observed user metadata byte length.
        len: usize,
    },

    /// A `(ns, key)` reference contained an empty namespace or key.
    #[error("generic cache reference namespace and key must both be non-empty")]
    EmptyRefComponent,

    /// Decoded `refs` were not strictly sorted and deduplicated in canonical order.
    #[error("decoded TRNCACHE1 refs are not strictly sorted and deduplicated")]
    NonCanonicalRefs,
}

/// Self-describing v1 (`TRNCACHE1`) metadata envelope for arbitrary custom
/// catalog cache namespaces outside the 8 builtin Terrane surfaces.
///
/// # Canonical CBOR layout
///
/// ```text
/// [
///   bytes("TRNCACHE1"),                  // 0: format version magic
///   contentRef,                          // 1: Inline(chunk) | Chunked(manifest)
///   uint(payload_size_bytes),            // 2: logical payload size for quota accounting
///   uint(eviction_priority),             // 3: 0..=255 (higher evicts later)
///   [ [bytes(ns), bytes(key)], ... ],    // 4: strictly sorted unique cross-entry refs (<= 4096)
///   bytes(user_metadata),                // 5: opaque caller metadata (<= 64 KiB)
/// ]
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenericCacheMeta {
    /// Content-addressed payload root (`Inline` chunk or `Chunked` manifest).
    pub content_ref: ContentRef,
    /// Logical uncompressed payload size in bytes enforced against namespace `quota_bytes`.
    pub payload_size_bytes: u64,
    /// Eviction retention priority (`0` evicts first, `255` evicts last).
    pub eviction_priority: u8,
    /// Canonical sorted, deduplicated `(ns, key)` cross-entry references protected
    /// from compaction eviction by [`ProtectionIndex`].
    pub refs: Vec<(Vec<u8>, Vec<u8>)>,
    /// Opaque user-supplied metadata bytes (at most [`MAX_GENERIC_USER_METADATA_BYTES`]).
    pub user_metadata: Vec<u8>,
}

impl GenericCacheMeta {
    /// Encodes this metadata envelope into canonical deterministic CBOR bytes.
    ///
    /// References are sorted and deduplicated in canonical lexicographical
    /// `(ns, key)` order before encoding.
    ///
    /// # Errors
    ///
    /// Returns [`GenericCacheMetaError`] if `refs.len() > MAX_GENERIC_REFS`,
    /// `user_metadata.len() > MAX_GENERIC_USER_METADATA_BYTES`, any reference
    /// contains an empty namespace or key, or canonical CBOR encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, GenericCacheMetaError> {
        if self.refs.len() > MAX_GENERIC_REFS {
            return Err(GenericCacheMetaError::TooManyRefs {
                len: self.refs.len(),
            });
        }
        if self.user_metadata.len() > MAX_GENERIC_USER_METADATA_BYTES {
            return Err(GenericCacheMetaError::UserMetadataTooLarge {
                len: self.user_metadata.len(),
            });
        }

        let mut canonical_refs = self.refs.clone();
        for (ns, key) in &canonical_refs {
            if ns.is_empty() || key.is_empty() {
                return Err(GenericCacheMetaError::EmptyRefComponent);
            }
        }
        canonical_refs.sort();
        canonical_refs.dedup();

        let refs_cbor = CborValue::Array(
            canonical_refs
                .into_iter()
                .map(|(ns, key)| {
                    CborValue::Array(vec![CborValue::Bytes(ns), CborValue::Bytes(key)])
                })
                .collect(),
        );

        let value = CborValue::Array(vec![
            CborValue::Bytes(GENERIC_CACHE_META_MAGIC.to_vec()),
            content_to_cbor(&self.content_ref),
            CborValue::Uint(self.payload_size_bytes),
            CborValue::Uint(u64::from(self.eviction_priority)),
            refs_cbor,
            CborValue::Bytes(self.user_metadata.clone()),
        ]);

        cbor_encode(&value).map_err(|err| GenericCacheMetaError::Cbor(err.to_string()))
    }

    /// Decodes and strictly validates a `TRNCACHE1` [`GenericCacheMeta`] from
    /// canonical CBOR bytes.
    ///
    /// Enforces the `TRNCACHE1` magic tag, canonical CBOR framing, `ContentRef`
    /// structure, `u8` eviction priority range, `MAX_GENERIC_REFS` and
    /// `MAX_GENERIC_USER_METADATA_BYTES` bounds, non-empty `(ns, key)`
    /// components, and strictly ascending unique `refs` ordering.
    ///
    /// # Errors
    ///
    /// Returns [`GenericCacheMetaError`] if any structural, bound, magic, or
    /// canonical-ordering invariant is violated.
    pub fn decode(bytes: &[u8]) -> Result<Self, GenericCacheMetaError> {
        let value =
            cbor_decode(bytes).map_err(|err| GenericCacheMetaError::Cbor(err.to_string()))?;
        let items = value
            .as_array()
            .ok_or(GenericCacheMetaError::InvalidLayout("expected CBOR array"))?;
        if items.len() != 6 {
            return Err(GenericCacheMetaError::InvalidLayout(
                "expected 6-element TRNCACHE1 array",
            ));
        }

        let magic = items[0]
            .as_bytes()
            .ok_or(GenericCacheMetaError::InvalidLayout("magic must be bytes"))?;
        if magic != GENERIC_CACHE_META_MAGIC {
            return Err(GenericCacheMetaError::InvalidLayout(
                "magic tag mismatch (expected TRNCACHE1)",
            ));
        }

        let content_ref = content_from_cbor(&items[1])
            .map_err(|_| GenericCacheMetaError::InvalidLayout("invalid ContentRef"))?;
        let payload_size_bytes = items[2]
            .as_uint()
            .ok_or(GenericCacheMetaError::InvalidLayout(
                "payload_size_bytes must be uint",
            ))?;
        let raw_priority = items[3]
            .as_uint()
            .ok_or(GenericCacheMetaError::InvalidLayout(
                "eviction_priority must be uint",
            ))?;
        let eviction_priority = u8::try_from(raw_priority)
            .map_err(|_| GenericCacheMetaError::PriorityOutOfRange(raw_priority))?;

        let raw_refs = items[4]
            .as_array()
            .ok_or(GenericCacheMetaError::InvalidLayout("refs must be array"))?;
        if raw_refs.len() > MAX_GENERIC_REFS {
            return Err(GenericCacheMetaError::TooManyRefs {
                len: raw_refs.len(),
            });
        }

        let mut refs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(raw_refs.len());
        for entry in raw_refs {
            let pair = entry
                .as_array()
                .ok_or(GenericCacheMetaError::InvalidLayout(
                    "ref entry must be 2-element array",
                ))?;
            if pair.len() != 2 {
                return Err(GenericCacheMetaError::InvalidLayout(
                    "ref entry must have length 2",
                ));
            }
            let ns = pair[0]
                .as_bytes()
                .ok_or(GenericCacheMetaError::InvalidLayout(
                    "ref namespace must be bytes",
                ))?;
            let key = pair[1]
                .as_bytes()
                .ok_or(GenericCacheMetaError::InvalidLayout(
                    "ref key must be bytes",
                ))?;
            if ns.is_empty() || key.is_empty() {
                return Err(GenericCacheMetaError::EmptyRefComponent);
            }
            if let Some((prev_ns, prev_key)) = refs.last()
                && (prev_ns.as_slice(), prev_key.as_slice()) >= (ns, key)
            {
                return Err(GenericCacheMetaError::NonCanonicalRefs);
            }
            refs.push((ns.to_vec(), key.to_vec()));
        }

        let user_metadata = items[5]
            .as_bytes()
            .ok_or(GenericCacheMetaError::InvalidLayout(
                "user_metadata must be bytes",
            ))?;
        if user_metadata.len() > MAX_GENERIC_USER_METADATA_BYTES {
            return Err(GenericCacheMetaError::UserMetadataTooLarge {
                len: user_metadata.len(),
            });
        }

        Ok(Self {
            content_ref,
            payload_size_bytes,
            eviction_priority,
            refs,
            user_metadata: user_metadata.to_vec(),
        })
    }
}

fn is_builtin_namespace(ns: &[u8]) -> bool {
    ns == NIX_NAMESPACE
        || ns == REAPI_AC_NAMESPACE
        || ns == REAPI_CAS_NAMESPACE
        || ns == OCI_NAMESPACE
        || ns == ACTIONS_NAMESPACE
        || ns == REFS_NAMESPACE
        || ns == JOBS_NAMESPACE
        || ns == ACCESS_NAMESPACE
}

const fn content_ref_digest(cref: &ContentRef) -> Digest {
    match cref {
        ContentRef::Inline(d) | ContentRef::Chunked(d) => *d,
    }
}

/// Unified descriptor defining size accounting, `TRNPACK` root pinning,
/// eviction ordering, and dependency protection for one catalog namespace.
pub trait SurfaceCatalogDescriptor: Send + Sync {
    /// Canonical catalog namespace bytes (e.g., `b"nix"`, `b"oci"`).
    fn namespace(&self) -> &'static [u8];

    /// Extracts the logical payload byte size accounted against namespace quotas.
    ///
    /// Tombstones and touch records always account `0` bytes. When legacy
    /// metadata omits an explicit size, falls back to `variant.metadata.len()`.
    fn payload_size_bytes(&self, variant: &Variant) -> u64;

    /// Returns the `TRNPACK` root object [`Digest`]s directly pinned by `variant`.
    fn closure_roots(&self, variant: &Variant) -> Vec<Digest>;

    /// Eviction stratum rank for namespace sweep order (lower ranks are swept
    /// before higher ranks, e.g. `reapi-ac` before `reapi-cas`).
    fn ns_rank(&self) -> u64;

    /// Surface-specific eviction priority (lower priorities are evicted before
    /// higher priorities within the same stratum, e.g. feature branches before
    /// baseline branches in Actions or OCI tags/referrers before manifests
    /// before blobs).
    fn eviction_priority(&self, variant: &Variant) -> u64;

    /// Returns whether `candidate` is protected from eviction by any live
    /// variant in `live_variants`.
    ///
    /// For batch compaction sweeps over many variants, prefer constructing a
    /// [`ProtectionIndex`] once (`O(N log N)`) and querying
    /// [`ProtectionIndex::is_protected`] (`O(log N)`).
    fn protected_by_live(&self, live_variants: &[Variant], candidate: &Variant) -> bool {
        ProtectionIndex::build(live_variants).is_protected(candidate)
    }
}

/// Precomputed `O(N log N)` index of live cross-variant references across all
/// unified surfaces so compaction retention can answer `is_protected` in
/// `O(log N)` per candidate instead of `O(N^2)`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ProtectionIndex {
    /// `reapi-cas` keys (`<alg>:<hex>`) referenced by live `reapi-ac` results.
    reapi_cas_keys: BTreeSet<Vec<u8>>,
    /// Nix 32-char store-path hashes referenced by live `nix` realizations.
    nix_ref_hashes: BTreeSet<Vec<u8>>,
    /// OCI blob hashes (`<64-hex>`) referenced by live OCI manifests.
    oci_blobs: BTreeSet<Vec<u8>>,
    /// OCI `(repo, blob_hash)` links referenced by live OCI manifests in `repo`.
    oci_repo_blobs: BTreeSet<(Vec<u8>, Vec<u8>)>,
    /// OCI `(repo, digest)` manifests referenced by live tags, image indexes, or
    /// referrer entries.
    oci_manifests: BTreeSet<(Vec<u8>, Vec<u8>)>,
    /// OCI `(repo, subject, referrer)` entries whose subject or referrer
    /// manifest is live.
    oci_referrers: BTreeSet<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    /// Arbitrary `(ns, key)` targets referenced by live custom-namespace
    /// [`GenericCacheMeta`] entries.
    generic_refs: BTreeSet<(Vec<u8>, Vec<u8>)>,
}

impl ProtectionIndex {
    /// Scans `live_variants` once (`O(N log N)`) and indexes all protected
    /// targets across REAPI, Nix, and OCI surfaces.
    #[must_use]
    pub fn build(live_variants: &[Variant]) -> Self {
        let mut idx = Self::default();

        for v in live_variants {
            if v.kind != EntryKind::Live {
                continue;
            }

            if v.ns.as_slice() == REAPI_AC_NAMESPACE {
                if let Some((_, _, cas_keys)) = decode_reapi_action_meta_details(&v.metadata) {
                    for key in cas_keys {
                        idx.reapi_cas_keys.insert(key);
                    }
                }
            } else if v.ns.as_slice() == NIX_NAMESPACE {
                if let Some((_, _, ref_hashes)) = decode_nix_wal_meta_details(&v.metadata) {
                    for hash in ref_hashes {
                        // A store path may list itself in References; never self-protect.
                        if hash != v.key {
                            idx.nix_ref_hashes.insert(hash);
                        }
                    }
                }
            } else if v.ns.as_slice() == OCI_NAMESPACE {
                match OciKey::decode(&v.key) {
                    Some(OciKey::Tag { repo, .. }) => {
                        if let Some(target_digest) = decode_tag_meta(&v.metadata) {
                            idx.oci_manifests.insert((repo, target_digest));
                        }
                    }
                    Some(OciKey::Manifest { repo, digest }) => {
                        if let Some((meta, _)) = decode_manifest_meta_with_size(&v.metadata) {
                            for blob_hash in meta.blob_refs {
                                idx.oci_blobs.insert(blob_hash.clone());
                                idx.oci_repo_blobs.insert((repo.clone(), blob_hash));
                            }
                            for child_digest in meta.manifest_refs {
                                idx.oci_manifests.insert((repo.clone(), child_digest));
                            }
                            if let Some(subject) = meta.subject {
                                idx.oci_manifests.insert((repo.clone(), subject.clone()));
                                idx.oci_referrers.insert((repo, subject, digest));
                            }
                        }
                    }
                    Some(OciKey::Referrer {
                        repo,
                        subject,
                        referrer,
                    }) => {
                        idx.oci_manifests.insert((repo.clone(), subject));
                        idx.oci_manifests.insert((repo, referrer));
                    }
                    _ => {}
                }
            } else if !is_builtin_namespace(&v.ns)
                && let Ok(meta) = GenericCacheMeta::decode(&v.metadata)
            {
                for (ref_ns, ref_key) in meta.refs {
                    // Never allow an entry to protect itself from compaction eviction.
                    if ref_ns == v.ns && ref_key == v.key {
                        continue;
                    }
                    idx.generic_refs.insert((ref_ns, ref_key));
                }
            }
        }

        idx
    }

    /// Returns whether `candidate` is protected by at least one live variant
    /// indexed in `self` (`O(log N)`).
    #[must_use]
    pub fn is_protected(&self, candidate: &Variant) -> bool {
        if candidate.kind != EntryKind::Live {
            return false;
        }

        if !self.generic_refs.is_empty()
            && self
                .generic_refs
                .contains(&(candidate.ns.clone(), candidate.key.clone()))
        {
            return true;
        }

        if candidate.ns.as_slice() == REAPI_CAS_NAMESPACE {
            return self.reapi_cas_keys.contains(&candidate.key);
        }

        if candidate.ns.as_slice() == NIX_NAMESPACE {
            return self.nix_ref_hashes.contains(&candidate.key);
        }

        if candidate.ns.as_slice() == OCI_NAMESPACE {
            return match OciKey::decode(&candidate.key) {
                Some(OciKey::Blob(hash)) => self.oci_blobs.contains(&hash),
                Some(OciKey::Manifest { repo, digest }) => {
                    self.oci_manifests.contains(&(repo, digest))
                }
                Some(OciKey::Referrer {
                    repo,
                    subject,
                    referrer,
                }) => self.oci_referrers.contains(&(repo, subject, referrer)),
                _ => decode_repo_blob_key(&candidate.key)
                    .is_some_and(|pair| self.oci_repo_blobs.contains(&pair)),
            };
        }

        false
    }
}

/// Descriptor for `ns = "nix"` binary-cache realizations.
#[derive(Debug, Default, Clone, Copy)]
pub struct NixDescriptor;

impl SurfaceCatalogDescriptor for NixDescriptor {
    fn namespace(&self) -> &'static [u8] {
        NIX_NAMESPACE
    }

    fn payload_size_bytes(&self, variant: &Variant) -> u64 {
        if variant.kind != EntryKind::Live {
            return 0;
        }
        if variant.key.starts_with(NIX_REALISATION_KEY_PREFIX)
            || variant.key.starts_with(NIX_LOG_KEY_PREFIX)
        {
            return NixAuxMeta::decode(&variant.metadata)
                .map_or(variant.metadata.len() as u64, |m| m.size);
        }
        decode_nix_wal_meta_details(&variant.metadata)
            .and_then(|(_, nar_size, _)| nar_size)
            .unwrap_or(variant.metadata.len() as u64)
    }

    fn closure_roots(&self, variant: &Variant) -> Vec<Digest> {
        if variant.kind != EntryKind::Live {
            return Vec::new();
        }
        if variant.key.starts_with(NIX_REALISATION_KEY_PREFIX)
            || variant.key.starts_with(NIX_LOG_KEY_PREFIX)
        {
            return NixAuxMeta::decode(&variant.metadata)
                .map(|m| vec![content_ref_digest(&m.content_ref)])
                .unwrap_or_default();
        }
        match decode_nix_wal_meta_details(&variant.metadata) {
            Some((wm, _, _)) => vec![
                content_ref_digest(&wm.payload_content_ref),
                content_ref_digest(&wm.nar_content_ref),
            ],
            None => Vec::new(),
        }
    }

    fn ns_rank(&self) -> u64 {
        4
    }

    fn eviction_priority(&self, _variant: &Variant) -> u64 {
        0
    }
}

/// Descriptor for `ns = "reapi-ac"` Action Cache entries (swept before `reapi-cas`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ReapiAcDescriptor;

impl SurfaceCatalogDescriptor for ReapiAcDescriptor {
    fn namespace(&self) -> &'static [u8] {
        REAPI_AC_NAMESPACE
    }

    fn payload_size_bytes(&self, variant: &Variant) -> u64 {
        if variant.kind != EntryKind::Live {
            return 0;
        }
        decode_reapi_action_meta_details(&variant.metadata)
            .and_then(|(_, size, _)| size)
            .unwrap_or(variant.metadata.len() as u64)
    }

    fn closure_roots(&self, variant: &Variant) -> Vec<Digest> {
        if variant.kind != EntryKind::Live {
            return Vec::new();
        }
        match decode_reapi_action_meta_details(&variant.metadata) {
            Some((cref, _, _)) => vec![content_ref_digest(&cref)],
            None => Vec::new(),
        }
    }

    fn ns_rank(&self) -> u64 {
        0
    }

    fn eviction_priority(&self, _variant: &Variant) -> u64 {
        0
    }
}

/// Descriptor for `ns = "reapi-cas"` Content-Addressable Storage blobs.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReapiCasDescriptor;

impl SurfaceCatalogDescriptor for ReapiCasDescriptor {
    fn namespace(&self) -> &'static [u8] {
        REAPI_CAS_NAMESPACE
    }

    fn payload_size_bytes(&self, variant: &Variant) -> u64 {
        if variant.kind != EntryKind::Live {
            return 0;
        }
        decode_reapi_blob_meta_with_size(&variant.metadata)
            .and_then(|(_, size)| size)
            .unwrap_or(variant.metadata.len() as u64)
    }

    fn closure_roots(&self, variant: &Variant) -> Vec<Digest> {
        if variant.kind != EntryKind::Live {
            return Vec::new();
        }
        match decode_reapi_blob_meta_with_size(&variant.metadata) {
            Some((cref, _)) => vec![content_ref_digest(&cref)],
            None => Vec::new(),
        }
    }

    fn ns_rank(&self) -> u64 {
        1
    }

    fn eviction_priority(&self, _variant: &Variant) -> u64 {
        0
    }
}

/// Descriptor for `ns = "oci"` Distribution Spec v1.1 records (`t/`, `r/`, `m/`, `b/`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OciDescriptor;

impl SurfaceCatalogDescriptor for OciDescriptor {
    fn namespace(&self) -> &'static [u8] {
        OCI_NAMESPACE
    }

    fn payload_size_bytes(&self, variant: &Variant) -> u64 {
        if variant.kind != EntryKind::Live {
            return 0;
        }
        match OciKey::decode(&variant.key) {
            Some(OciKey::Blob(_)) => decode_blob_meta(&variant.metadata)
                .map(|bm| bm.size)
                .unwrap_or(variant.metadata.len() as u64),
            Some(OciKey::Manifest { .. }) => decode_manifest_meta_with_size(&variant.metadata)
                .and_then(|(_, size)| size)
                .unwrap_or(variant.metadata.len() as u64),
            Some(OciKey::Referrer { .. }) => decode_referrer_meta(&variant.metadata)
                .map(|rm| rm.size)
                .unwrap_or(variant.metadata.len() as u64),
            Some(OciKey::Tag { .. }) => variant.metadata.len() as u64,
            None => variant.metadata.len() as u64,
        }
    }

    fn closure_roots(&self, variant: &Variant) -> Vec<Digest> {
        if variant.kind != EntryKind::Live {
            return Vec::new();
        }
        match OciKey::decode(&variant.key) {
            Some(OciKey::Blob(_)) => decode_blob_meta(&variant.metadata)
                .map(|bm| vec![content_ref_digest(&bm.content_ref)])
                .unwrap_or_default(),
            Some(OciKey::Manifest { .. }) => decode_manifest_meta_with_size(&variant.metadata)
                .map(|(mm, _)| vec![content_ref_digest(&mm.content_ref)])
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    }

    fn ns_rank(&self) -> u64 {
        2
    }

    /// 6-stratum OCI eviction priority: tags (`0`) -> referrers (`1`) ->
    /// referrer manifests (`2`) -> indexes (`3`) -> image manifests (`4`) ->
    /// blobs (`5`).
    fn eviction_priority(&self, variant: &Variant) -> u64 {
        match OciKey::decode(&variant.key) {
            Some(OciKey::Tag { .. }) => 0,
            Some(OciKey::Referrer { .. }) => 1,
            Some(OciKey::Manifest { .. }) => {
                match decode_manifest_meta_with_size(&variant.metadata) {
                    Some((meta, _)) if meta.subject.is_some() => 2,
                    Some((meta, _)) if !meta.manifest_refs.is_empty() => 3,
                    _ => 4,
                }
            }
            Some(OciKey::Blob(_)) => 5,
            None => {
                if decode_repo_blob_key(&variant.key).is_some() {
                    // Repo blob links evict after manifests (4) and before global blobs (5).
                    4
                } else {
                    0
                }
            }
        }
    }
}

/// Descriptor for `ns = "actions"` GitHub Actions Cache v2 archives.
#[derive(Debug, Default, Clone)]
pub struct ActionsDescriptor {
    /// Optional baseline branch name (e.g. `b"refs/heads/main"`) elevated to
    /// eviction priority `1` over feature branches (`0`).
    pub baseline_branch: Option<Vec<u8>>,
}

impl SurfaceCatalogDescriptor for ActionsDescriptor {
    fn namespace(&self) -> &'static [u8] {
        ACTIONS_NAMESPACE
    }

    fn payload_size_bytes(&self, variant: &Variant) -> u64 {
        if variant.kind != EntryKind::Live {
            return 0;
        }
        decode_actions_meta_with_size(&variant.metadata)
            .and_then(|(_, size)| size)
            .unwrap_or(variant.metadata.len() as u64)
    }

    fn closure_roots(&self, variant: &Variant) -> Vec<Digest> {
        if variant.kind != EntryKind::Live {
            return Vec::new();
        }
        match decode_actions_meta_with_size(&variant.metadata) {
            Some((cref, _)) => vec![content_ref_digest(&cref)],
            None => Vec::new(),
        }
    }

    fn ns_rank(&self) -> u64 {
        3
    }

    fn eviction_priority(&self, variant: &Variant) -> u64 {
        match &self.baseline_branch {
            Some(branch) => u64::from(is_baseline_variant(branch, variant)),
            None => 0,
        }
    }
}

/// Descriptor for `ns = "refs"` VCS branch and tag heads.
#[derive(Debug, Default, Clone, Copy)]
pub struct RefsDescriptor;

impl SurfaceCatalogDescriptor for RefsDescriptor {
    fn namespace(&self) -> &'static [u8] {
        REFS_NAMESPACE
    }

    fn payload_size_bytes(&self, variant: &Variant) -> u64 {
        if variant.kind != EntryKind::Live {
            0
        } else {
            variant.metadata.len() as u64
        }
    }

    fn closure_roots(&self, variant: &Variant) -> Vec<Digest> {
        if variant.kind != EntryKind::Live {
            Vec::new()
        } else {
            vec![variant.content_id]
        }
    }

    fn ns_rank(&self) -> u64 {
        5
    }

    fn eviction_priority(&self, _variant: &Variant) -> u64 {
        0
    }
}

/// Descriptor for `ns = "jobs"` sharded tree-job progress records.
#[derive(Debug, Default, Clone, Copy)]
pub struct JobsDescriptor;

impl SurfaceCatalogDescriptor for JobsDescriptor {
    fn namespace(&self) -> &'static [u8] {
        JOBS_NAMESPACE
    }

    fn payload_size_bytes(&self, variant: &Variant) -> u64 {
        if variant.kind != EntryKind::Live {
            0
        } else {
            variant.metadata.len() as u64
        }
    }

    fn closure_roots(&self, variant: &Variant) -> Vec<Digest> {
        if variant.kind != EntryKind::Live {
            Vec::new()
        } else {
            vec![variant.content_id]
        }
    }

    fn ns_rank(&self) -> u64 {
        6
    }

    fn eviction_priority(&self, _variant: &Variant) -> u64 {
        0
    }
}

/// Descriptor for `ns = "access"` LRU touch records.
#[derive(Debug, Default, Clone, Copy)]
pub struct AccessDescriptor;

impl SurfaceCatalogDescriptor for AccessDescriptor {
    fn namespace(&self) -> &'static [u8] {
        ACCESS_NAMESPACE
    }

    fn payload_size_bytes(&self, _variant: &Variant) -> u64 {
        0
    }

    fn closure_roots(&self, _variant: &Variant) -> Vec<Digest> {
        Vec::new()
    }

    fn ns_rank(&self) -> u64 {
        7
    }

    fn eviction_priority(&self, _variant: &Variant) -> u64 {
        0
    }
}

/// Registry holding [`SurfaceCatalogDescriptor`] implementations for all 8
/// canonical Terrane catalog namespaces (`nix`, `reapi-cas`, `reapi-ac`, `oci`,
/// `actions`, `refs`, `jobs`, `access`).
#[derive(Debug, Clone)]
pub struct SurfaceRegistry {
    nix: NixDescriptor,
    reapi_ac: ReapiAcDescriptor,
    reapi_cas: ReapiCasDescriptor,
    oci: OciDescriptor,
    actions: ActionsDescriptor,
    refs: RefsDescriptor,
    jobs: JobsDescriptor,
    access: AccessDescriptor,
}

impl Default for SurfaceRegistry {
    fn default() -> Self {
        Self::standard()
    }
}

impl SurfaceRegistry {
    /// Creates the standard registry covering all 8 unified Terrane namespaces.
    #[must_use]
    pub fn standard() -> Self {
        Self::with_actions_baseline(None)
    }

    /// Creates a registry configuring an optional Actions baseline branch
    /// elevated in [`Self::eviction_priority`].
    #[must_use]
    pub fn with_actions_baseline(baseline_branch: Option<Vec<u8>>) -> Self {
        Self {
            nix: NixDescriptor,
            reapi_ac: ReapiAcDescriptor,
            reapi_cas: ReapiCasDescriptor,
            oci: OciDescriptor,
            actions: ActionsDescriptor { baseline_branch },
            refs: RefsDescriptor,
            jobs: JobsDescriptor,
            access: AccessDescriptor,
        }
    }

    /// Looks up the [`SurfaceCatalogDescriptor`] for `ns`, if registered.
    #[must_use]
    pub fn descriptor(&self, ns: &[u8]) -> Option<&dyn SurfaceCatalogDescriptor> {
        if ns == NIX_NAMESPACE {
            Some(&self.nix)
        } else if ns == REAPI_AC_NAMESPACE {
            Some(&self.reapi_ac)
        } else if ns == REAPI_CAS_NAMESPACE {
            Some(&self.reapi_cas)
        } else if ns == OCI_NAMESPACE {
            Some(&self.oci)
        } else if ns == ACTIONS_NAMESPACE {
            Some(&self.actions)
        } else if ns == REFS_NAMESPACE {
            Some(&self.refs)
        } else if ns == JOBS_NAMESPACE {
            Some(&self.jobs)
        } else if ns == ACCESS_NAMESPACE {
            Some(&self.access)
        } else {
            None
        }
    }

    /// Returns the logical payload byte size accounted for `variant`.
    ///
    /// For any non-builtin namespace carrying a valid `TRNCACHE1`
    /// [`GenericCacheMeta`] envelope, returns its declared `payload_size_bytes`.
    #[must_use]
    pub fn payload_size_bytes(&self, variant: &Variant) -> u64 {
        if variant.kind != EntryKind::Live {
            return 0;
        }
        if let Some(d) = self.descriptor(&variant.ns) {
            return d.payload_size_bytes(variant);
        }
        GenericCacheMeta::decode(&variant.metadata)
            .map_or(variant.metadata.len() as u64, |m| m.payload_size_bytes)
    }

    /// Returns the `TRNPACK` closure roots pinned by `variant`.
    ///
    /// For any non-builtin namespace carrying a valid `TRNCACHE1`
    /// [`GenericCacheMeta`] envelope, pins its [`ContentRef`] object digest.
    #[must_use]
    pub fn closure_roots(&self, variant: &Variant) -> Vec<Digest> {
        if variant.kind != EntryKind::Live {
            return Vec::new();
        }
        if let Some(d) = self.descriptor(&variant.ns) {
            return d.closure_roots(variant);
        }
        GenericCacheMeta::decode(&variant.metadata)
            .map(|m| vec![content_ref_digest(&m.content_ref)])
            .unwrap_or_default()
    }

    /// Returns the eviction stratum rank for namespace `ns` (unknown namespaces
    /// sort last at rank `8`).
    #[must_use]
    pub fn ns_rank(&self, ns: &[u8]) -> u64 {
        self.descriptor(ns)
            .map_or(8, SurfaceCatalogDescriptor::ns_rank)
    }

    /// Returns the surface-specific eviction priority for `variant`.
    ///
    /// For any non-builtin namespace carrying a valid `TRNCACHE1`
    /// [`GenericCacheMeta`] envelope, returns its declared `eviction_priority`.
    #[must_use]
    pub fn eviction_priority(&self, variant: &Variant) -> u64 {
        if let Some(d) = self.descriptor(&variant.ns) {
            return d.eviction_priority(variant);
        }
        GenericCacheMeta::decode(&variant.metadata).map_or(0, |m| u64::from(m.eviction_priority))
    }

    /// Builds an `O(N log N)` [`ProtectionIndex`] from `live_variants`.
    #[must_use]
    pub fn protection_index(&self, live_variants: &[Variant]) -> ProtectionIndex {
        ProtectionIndex::build(live_variants)
    }

    /// Returns whether `candidate` is protected by any live variant in
    /// `live_variants`.
    #[must_use]
    pub fn protected_by_live(&self, live_variants: &[Variant], candidate: &Variant) -> bool {
        ProtectionIndex::build(live_variants).is_protected(candidate)
    }
}

#[cfg(test)]
mod tests {
    use terrane_catalog::{ScopedLabel, TrustScope};

    use super::*;
    use crate::actions::{ORIGIN_BRANCH_KEY, encode_actions_meta_with_size};
    use crate::nix::{
        NixBindingWalMeta, compress_zstd_stream, decompress_nar_stream, decompress_zstd_stream,
        encode_nix_wal_meta_with_details,
    };
    use crate::oci::{
        BlobMeta, ManifestMeta, encode_blob_meta, encode_manifest_meta_with_size, encode_tag_meta,
    };
    use crate::reapi::{encode_reapi_action_meta_with_details, encode_reapi_blob_meta_with_size};

    fn mk_variant(ns: &[u8], key: &[u8], content_id: Digest, metadata: Vec<u8>) -> Variant {
        Variant {
            ns: ns.to_vec(),
            key: key.to_vec(),
            variant_id: Digest::new([0x01; 32]),
            kind: EntryKind::Live,
            content_id,
            metadata,
            unsigned_payload_hash: Digest::ZERO,
            writer_token_id: Digest::new([0x02; 32]),
            attested_at: 1000,
            labels: Vec::new(),
            raw_signature: Vec::new(),
        }
    }

    #[test]
    fn registry_decodes_payload_sizes_closure_roots_ranks_and_priorities() {
        let reg = SurfaceRegistry::with_actions_baseline(Some(b"refs/heads/main".to_vec()));

        // REAPI-AC sweeps before REAPI-CAS.
        assert!(reg.ns_rank(REAPI_AC_NAMESPACE) < reg.ns_rank(REAPI_CAS_NAMESPACE));

        // Nix: payload size + 2 closure roots + ref protection.
        let p_id = Digest::new([0x10; 32]);
        let n_id = Digest::new([0x11; 32]);
        let nix_wm = NixBindingWalMeta {
            payload_content_ref: ContentRef::Inline(p_id),
            nar_content_ref: ContentRef::Chunked(n_id),
            metadata_digest: vec![0xAA; 32],
        };
        let Ok(nix_meta) = encode_nix_wal_meta_with_details(
            &nix_wm,
            9_876_543,
            &[b"dep00000000000000000000000000000".to_vec()],
        ) else {
            panic!("encode nix meta");
        };
        let v_nix = mk_variant(
            NIX_NAMESPACE,
            b"app00000000000000000000000000000",
            Digest::ZERO,
            nix_meta,
        );
        let v_nix_dep = mk_variant(
            NIX_NAMESPACE,
            b"dep00000000000000000000000000000",
            Digest::ZERO,
            Vec::new(),
        );
        assert_eq!(reg.payload_size_bytes(&v_nix), 9_876_543);
        assert_eq!(reg.closure_roots(&v_nix), vec![p_id, n_id]);

        // REAPI CAS & AC: payload sizes + CAS protection from live AC.
        let cas_id = Digest::new([0x20; 32]);
        let ac_id = Digest::new([0x21; 32]);
        let Some(cas_meta) = encode_reapi_blob_meta_with_size(&ContentRef::Chunked(cas_id), 4_096)
        else {
            panic!("encode reapi cas");
        };
        let Some(ac_meta) = encode_reapi_action_meta_with_details(
            &ContentRef::Inline(ac_id),
            512,
            &[b"sha256:abcd".to_vec()],
        ) else {
            panic!("encode reapi ac");
        };
        let v_cas = mk_variant(REAPI_CAS_NAMESPACE, b"sha256:abcd", Digest::ZERO, cas_meta);
        let v_cas_unreferenced = mk_variant(
            REAPI_CAS_NAMESPACE,
            b"sha256:9999",
            Digest::ZERO,
            Vec::new(),
        );
        let v_ac = mk_variant(REAPI_AC_NAMESPACE, b"sha256:act1", Digest::ZERO, ac_meta);
        assert_eq!(reg.payload_size_bytes(&v_cas), 4_096);
        assert_eq!(reg.payload_size_bytes(&v_ac), 512);
        assert_eq!(reg.closure_roots(&v_cas), vec![cas_id]);
        assert_eq!(reg.closure_roots(&v_ac), vec![ac_id]);

        // OCI: blob size, manifest size, stratum priorities, and tag -> manifest -> blob protection.
        let blob_hash = "a".repeat(64).into_bytes();
        let man_digest = format!("sha256:{}", "b".repeat(64)).into_bytes();
        let oci_blob_id = Digest::new([0x30; 32]);
        let oci_man_id = Digest::new([0x31; 32]);
        let Some(blob_meta) = encode_blob_meta(&BlobMeta {
            size: 123_456,
            content_ref: ContentRef::Chunked(oci_blob_id),
        }) else {
            panic!("encode oci blob");
        };
        let Some(man_meta) = encode_manifest_meta_with_size(
            &ManifestMeta {
                media_type: b"application/vnd.oci.image.manifest.v1+json".to_vec(),
                blob_refs: vec![blob_hash.clone()],
                manifest_refs: Vec::new(),
                subject: None,
                content_ref: ContentRef::Inline(oci_man_id),
            },
            2_048,
        ) else {
            panic!("encode oci manifest");
        };
        let v_oci_blob = mk_variant(
            OCI_NAMESPACE,
            &[b"b/".as_slice(), &blob_hash].concat(),
            Digest::ZERO,
            blob_meta,
        );
        let v_oci_man = mk_variant(
            OCI_NAMESPACE,
            &[b"m/repo:".as_slice(), &man_digest].concat(),
            Digest::ZERO,
            man_meta,
        );
        let v_oci_tag = mk_variant(
            OCI_NAMESPACE,
            b"t/repo:latest",
            Digest::ZERO,
            encode_tag_meta(&man_digest),
        );
        assert_eq!(reg.payload_size_bytes(&v_oci_blob), 123_456);
        assert_eq!(reg.payload_size_bytes(&v_oci_man), 2_048);
        assert!(reg.eviction_priority(&v_oci_tag) < reg.eviction_priority(&v_oci_man));
        assert!(reg.eviction_priority(&v_oci_man) < reg.eviction_priority(&v_oci_blob));

        // Actions: archive size + baseline branch priority.
        let act_id = Digest::new([0x40; 32]);
        let Some(act_meta) = encode_actions_meta_with_size(&ContentRef::Chunked(act_id), 8_192)
        else {
            panic!("encode actions meta");
        };
        let mut v_act_main = mk_variant(ACTIONS_NAMESPACE, b"v1/k", Digest::ZERO, act_meta.clone());
        v_act_main.labels.push(ScopedLabel {
            scope: TrustScope::Origin,
            key: ORIGIN_BRANCH_KEY.to_vec(),
            value: b"refs/heads/main".to_vec(),
        });
        let v_act_feat = mk_variant(ACTIONS_NAMESPACE, b"v1/f", Digest::ZERO, act_meta);
        assert_eq!(reg.payload_size_bytes(&v_act_main), 8_192);
        assert!(reg.eviction_priority(&v_act_main) > reg.eviction_priority(&v_act_feat));

        // ProtectionIndex protects transitive dependencies across all surfaces in O(log N).
        let live = vec![v_nix, v_ac, v_oci_man.clone(), v_oci_tag];
        let idx = reg.protection_index(&live);
        assert!(idx.is_protected(&v_nix_dep));
        assert!(idx.is_protected(&v_cas));
        assert!(!idx.is_protected(&v_cas_unreferenced));
        assert!(idx.is_protected(&v_oci_man));
        assert!(idx.is_protected(&v_oci_blob));

        // Refs, Jobs, Access namespaces are all registered.
        assert!(reg.descriptor(REFS_NAMESPACE).is_some());
        assert!(reg.descriptor(JOBS_NAMESPACE).is_some());
        assert!(reg.descriptor(ACCESS_NAMESPACE).is_some());
    }

    #[test]
    fn nix_streaming_zstd_compress_and_decompress_enforce_bounds() {
        let payload = vec![0x3Cu8; 256 * 1024];
        let mut compressed = Vec::new();
        let Ok(comp_len) = compress_zstd_stream(std::io::Cursor::new(&payload), &mut compressed, 3)
        else {
            panic!("compress_zstd_stream");
        };
        assert_eq!(comp_len, compressed.len() as u64);
        assert!(compressed.len() < payload.len());

        let mut restored = Vec::new();
        let Ok(decomp_len) = decompress_zstd_stream(
            std::io::Cursor::new(&compressed),
            &mut restored,
            payload.len() as u64,
        ) else {
            panic!("decompress_zstd_stream");
        };
        assert_eq!(decomp_len, payload.len() as u64);
        assert_eq!(restored, payload);

        // Exceeding max_bytes fails closed cleanly.
        let mut too_small = Vec::new();
        assert!(
            decompress_nar_stream(
                crate::nix::Compression::Zstd,
                std::io::Cursor::new(&compressed),
                &mut too_small,
                1024,
            )
            .is_err()
        );
    }

    #[test]
    fn generic_cache_meta_cbor_validation_registry_and_cross_namespace_protection() {
        let root_a = Digest::new([0xA1; 32]);
        let root_b = Digest::new([0xB2; 32]);
        let root_self = Digest::new([0xC3; 32]);

        // Unsorted + duplicate refs are canonicalized deterministically on encode().
        let meta = GenericCacheMeta {
            content_ref: ContentRef::Chunked(root_a),
            payload_size_bytes: 12_345_678,
            eviction_priority: 42,
            refs: vec![
                (b"custom-blobs".to_vec(), b"blob-2".to_vec()),
                (b"custom-blobs".to_vec(), b"blob-1".to_vec()),
                (b"custom-blobs".to_vec(), b"blob-1".to_vec()),
                (b"other-ns".to_vec(), b"k/1".to_vec()),
            ],
            user_metadata: b"{\"compiler\":\"rustc\"}".to_vec(),
        };
        let Ok(encoded) = meta.encode() else {
            panic!("encode GenericCacheMeta");
        };
        let Ok(decoded) = GenericCacheMeta::decode(&encoded) else {
            panic!("decode GenericCacheMeta");
        };
        assert_eq!(decoded.content_ref, ContentRef::Chunked(root_a));
        assert_eq!(decoded.payload_size_bytes, 12_345_678);
        assert_eq!(decoded.eviction_priority, 42);
        assert_eq!(
            decoded.refs,
            vec![
                (b"custom-blobs".to_vec(), b"blob-1".to_vec()),
                (b"custom-blobs".to_vec(), b"blob-2".to_vec()),
                (b"other-ns".to_vec(), b"k/1".to_vec()),
            ]
        );
        assert_eq!(decoded.user_metadata, b"{\"compiler\":\"rustc\"}");
        // Re-encoding decoded bytes is bit-identical.
        assert_eq!(decoded.encode().ok(), Some(encoded));

        // Reject oversize user_metadata (> 64 KiB).
        let oversize_user = GenericCacheMeta {
            content_ref: ContentRef::Inline(root_a),
            payload_size_bytes: 1,
            eviction_priority: 0,
            refs: Vec::new(),
            user_metadata: vec![0u8; MAX_GENERIC_USER_METADATA_BYTES + 1],
        };
        assert!(matches!(
            oversize_user.encode(),
            Err(GenericCacheMetaError::UserMetadataTooLarge { .. })
        ));

        // Reject oversize refs (> 4096).
        let too_many_refs = GenericCacheMeta {
            content_ref: ContentRef::Inline(root_a),
            payload_size_bytes: 1,
            eviction_priority: 0,
            refs: (0..=MAX_GENERIC_REFS)
                .map(|i| (b"ns".to_vec(), format!("k-{i:05}").into_bytes()))
                .collect(),
            user_metadata: Vec::new(),
        };
        assert!(matches!(
            too_many_refs.encode(),
            Err(GenericCacheMetaError::TooManyRefs { .. })
        ));

        // Reject empty ref ns/key.
        let empty_ref = GenericCacheMeta {
            content_ref: ContentRef::Inline(root_a),
            payload_size_bytes: 1,
            eviction_priority: 0,
            refs: vec![(Vec::new(), b"k".to_vec())],
            user_metadata: Vec::new(),
        };
        assert!(matches!(
            empty_ref.encode(),
            Err(GenericCacheMetaError::EmptyRefComponent)
        ));

        // Reject invalid magic on decode.
        let bad_magic = cbor_encode(&CborValue::Array(vec![
            CborValue::Bytes(b"BADMAGIC1".to_vec()),
            content_to_cbor(&ContentRef::Inline(root_a)),
            CborValue::Uint(10),
            CborValue::Uint(0),
            CborValue::Array(Vec::new()),
            CborValue::Bytes(Vec::new()),
        ]))
        .unwrap_or_default();
        assert!(matches!(
            GenericCacheMeta::decode(&bad_magic),
            Err(GenericCacheMetaError::InvalidLayout(_))
        ));

        // Reject unsorted or duplicate refs on decode.
        let unsorted_refs = cbor_encode(&CborValue::Array(vec![
            CborValue::Bytes(GENERIC_CACHE_META_MAGIC.to_vec()),
            content_to_cbor(&ContentRef::Inline(root_a)),
            CborValue::Uint(10),
            CborValue::Uint(0),
            CborValue::Array(vec![
                CborValue::Array(vec![
                    CborValue::Bytes(b"ns".to_vec()),
                    CborValue::Bytes(b"b".to_vec()),
                ]),
                CborValue::Array(vec![
                    CborValue::Bytes(b"ns".to_vec()),
                    CborValue::Bytes(b"a".to_vec()),
                ]),
            ]),
            CborValue::Bytes(Vec::new()),
        ]))
        .unwrap_or_default();
        assert!(matches!(
            GenericCacheMeta::decode(&unsorted_refs),
            Err(GenericCacheMetaError::NonCanonicalRefs)
        ));

        // Reject priority > 255 on decode.
        let bad_prio = cbor_encode(&CborValue::Array(vec![
            CborValue::Bytes(GENERIC_CACHE_META_MAGIC.to_vec()),
            content_to_cbor(&ContentRef::Inline(root_a)),
            CborValue::Uint(10),
            CborValue::Uint(256),
            CborValue::Array(Vec::new()),
            CborValue::Bytes(Vec::new()),
        ]))
        .unwrap_or_default();
        assert!(matches!(
            GenericCacheMeta::decode(&bad_prio),
            Err(GenericCacheMetaError::PriorityOutOfRange(256))
        ));

        // SurfaceRegistry & ProtectionIndex integration for arbitrary custom namespaces!
        let reg = SurfaceRegistry::standard();
        let Ok(enc_parent) = decoded.encode() else {
            panic!("encode parent");
        };
        let v_parent = mk_variant(b"custom-index", b"entry-1", Digest::ZERO, enc_parent);
        assert_eq!(reg.ns_rank(b"custom-index"), 8);
        assert_eq!(reg.payload_size_bytes(&v_parent), 12_345_678);
        assert_eq!(reg.closure_roots(&v_parent), vec![root_a]);
        assert_eq!(reg.eviction_priority(&v_parent), 42);

        // Self-referencing custom entry MUST NOT protect itself!
        let self_ref_meta = GenericCacheMeta {
            content_ref: ContentRef::Inline(root_self),
            payload_size_bytes: 500,
            eviction_priority: 5,
            refs: vec![(b"custom-blobs".to_vec(), b"self-key".to_vec())],
            user_metadata: Vec::new(),
        };
        let Ok(enc_self) = self_ref_meta.encode() else {
            panic!("encode self");
        };
        let v_self = mk_variant(b"custom-blobs", b"self-key", Digest::ZERO, enc_self);
        let v_blob1 = mk_variant(b"custom-blobs", b"blob-1", root_b, Vec::new());
        let v_other = mk_variant(b"other-ns", b"k/1", root_b, Vec::new());
        let v_unreferenced = mk_variant(b"custom-blobs", b"orphan", root_b, Vec::new());

        let idx = reg.protection_index(&[v_parent, v_self.clone()]);
        assert!(idx.is_protected(&v_blob1));
        assert!(idx.is_protected(&v_other));
        assert!(
            !idx.is_protected(&v_self),
            "self-ref must never self-protect"
        );
        assert!(!idx.is_protected(&v_unreferenced));
    }
}
