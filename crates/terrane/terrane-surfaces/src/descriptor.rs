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
use terrane_core::base::{ContentRef, Digest};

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
    #[must_use]
    pub fn payload_size_bytes(&self, variant: &Variant) -> u64 {
        if variant.kind != EntryKind::Live {
            return 0;
        }
        self.descriptor(&variant.ns)
            .map_or(variant.metadata.len() as u64, |d| {
                d.payload_size_bytes(variant)
            })
    }

    /// Returns the `TRNPACK` closure roots pinned by `variant`.
    #[must_use]
    pub fn closure_roots(&self, variant: &Variant) -> Vec<Digest> {
        self.descriptor(&variant.ns)
            .map_or_else(Vec::new, |d| d.closure_roots(variant))
    }

    /// Returns the eviction stratum rank for namespace `ns` (unknown namespaces
    /// sort last at rank `8`).
    #[must_use]
    pub fn ns_rank(&self, ns: &[u8]) -> u64 {
        self.descriptor(ns)
            .map_or(8, SurfaceCatalogDescriptor::ns_rank)
    }

    /// Returns the surface-specific eviction priority for `variant`.
    #[must_use]
    pub fn eviction_priority(&self, variant: &Variant) -> u64 {
        self.descriptor(&variant.ns)
            .map_or(0, |d| d.eviction_priority(variant))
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
}
