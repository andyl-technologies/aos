//! Unified WAL + L1 multimap protocol surfaces: Nix binary cache, REAPI v2,
//! OCI Distribution Spec v1.1, and GitHub Actions Cache v2.
//!
//! Every surface emits canonical [`terrane_catalog::WalEntry`] writes carrying
//! real `TRNPACK` [`terrane_core::base::ContentRef`] metadata, enforces
//! provenance-routed selection and fail-closed recall filtering via
//! [`terrane_catalog`], and defines its compaction-driven retention policy via
//! [`terrane_catalog::RetentionPolicy`].
//!
//! # Module map
//!
//! - [`nix`]: Nix multi-realization catalog, authorized closure canonicalization,
//!   read-only `/nix/store` projection, and bounded HTTP staging/serving
//!   (`Terrane.Nix.Catalog`, `Terrane.Nix.Serve`).
//! - [`reapi`]: REAPI v2 CAS + Action Cache over `ns = "reapi-cas"` /
//!   `ns = "reapi-ac"`, fail-closed transitive directory expansion, authorized
//!   ActionCache selection, and compaction retention (`Terrane.Cache.Reapi`).
//! - [`oci`]: OCI Distribution Spec v1.1 registry over `ns = "oci"` with four
//!   disjoint key families (`b/`, `m/`, `t/`, `r/`), recall-filtered serving,
//!   and 6-stratum acyclic compaction retention (`Terrane.Cache.Oci`).
//! - [`actions`]: GitHub Actions Cache v2 over `ns = "actions"` with `%00`/`%25`/`%2F`
//!   escaping, native `prefix_scan` restore lookup, cryptographic `origin.branch`
//!   isolation, and priority-LRU compaction retention (`Terrane.Cache.Actions`).
//! - [`reapi_proto`]: Wire-compatible REAPI v2 and ByteStream `prost` definitions.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod actions;
pub mod nix;
pub mod oci;
pub mod reapi;
pub mod reapi_proto;

use terrane_catalog::{EntryKind, Variant};
use terrane_core::base::{ContentRef, Digest};

const fn content_ref_digest(cref: &ContentRef) -> Digest {
    match cref {
        ContentRef::Inline(d) | ContentRef::Chunked(d) => *d,
    }
}

/// Extracts the concrete `TRNPACK` root object [`Digest`]s pinned by one
/// catalog [`Variant`] across every unified surface namespace
/// (`Terrane.Collect.Catalog.catalogVariantObjects`).
///
/// - Tombstones and `ns = "access"` touch records pin no `TRNPACK` objects.
/// - `ns = "refs"` and `ns = "jobs"` pin `[v.content_id]`.
/// - `ns = "nix"` pins `[payload_content_ref, nar_content_ref]` decoded from
///   [`nix::NixBindingWalMeta`].
/// - `ns = "reapi-cas"`, `ns = "reapi-ac"`, and `ns = "actions"` pin their
///   decoded [`ContentRef`] object ID.
/// - `ns = "oci"` pins the [`ContentRef`] object ID from `b/` (`BlobMeta`) and
///   `m/` (`ManifestMeta`) entries; `t/` tags and `r/` referrers pin nothing.
#[must_use]
pub fn catalog_variant_objects(v: &Variant) -> Vec<Digest> {
    if v.kind != EntryKind::Live {
        return Vec::new();
    }
    if v.ns.as_slice() == b"access" {
        return Vec::new();
    }
    if v.ns.as_slice() == b"refs" || v.ns.as_slice() == b"jobs" {
        return vec![v.content_id];
    }
    if v.ns.as_slice() == nix::NIX_NAMESPACE {
        return match nix::NixBindingWalMeta::decode(&v.metadata) {
            Some(wm) => vec![
                content_ref_digest(&wm.payload_content_ref),
                content_ref_digest(&wm.nar_content_ref),
            ],
            None => Vec::new(),
        };
    }
    if v.ns.as_slice() == reapi::REAPI_CAS_NAMESPACE {
        return match reapi::decode_reapi_blob_meta(&v.metadata) {
            Some(cref) => vec![content_ref_digest(&cref)],
            None => Vec::new(),
        };
    }
    if v.ns.as_slice() == reapi::REAPI_AC_NAMESPACE {
        return match reapi::decode_reapi_action_meta(&v.metadata) {
            Some(cref) => vec![content_ref_digest(&cref)],
            None => Vec::new(),
        };
    }
    if v.ns.as_slice() == oci::OCI_NAMESPACE {
        return match oci::OciKey::decode(&v.key) {
            Some(oci::OciKey::Blob(_)) => match oci::decode_blob_meta(&v.metadata) {
                Some(bm) => vec![content_ref_digest(&bm.content_ref)],
                None => Vec::new(),
            },
            Some(oci::OciKey::Manifest { .. }) => match oci::decode_manifest_meta(&v.metadata) {
                Some(mm) => vec![content_ref_digest(&mm.content_ref)],
                None => Vec::new(),
            },
            _ => Vec::new(),
        };
    }
    if v.ns.as_slice() == actions::ACTIONS_NAMESPACE {
        return match actions::decode_actions_meta(&v.metadata) {
            Some(cref) => vec![content_ref_digest(&cref)],
            None => Vec::new(),
        };
    }
    Vec::new()
}
