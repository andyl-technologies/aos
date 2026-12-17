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
//! - [`descriptor`]: unified [`SurfaceCatalogDescriptor`] trait, `O(N log N)`
//!   [`ProtectionIndex`], and [`SurfaceRegistry`] across all 8 catalog
//!   namespaces.
//! - [`reapi_proto`]: Wire-compatible REAPI v2 and ByteStream `prost` definitions.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod actions;
pub mod descriptor;
pub mod nix;
pub mod oci;
pub mod reapi;
pub mod reapi_proto;

pub use descriptor::{
    AccessDescriptor, ActionsDescriptor, GENERIC_CACHE_META_MAGIC, GenericCacheMeta,
    GenericCacheMetaError, JOBS_NAMESPACE, JobsDescriptor, MAX_GENERIC_REFS,
    MAX_GENERIC_USER_METADATA_BYTES, NixDescriptor, OciDescriptor, ProtectionIndex, REFS_NAMESPACE,
    ReapiAcDescriptor, ReapiCasDescriptor, RefsDescriptor, SurfaceCatalogDescriptor,
    SurfaceRegistry,
};

use terrane_catalog::Variant;
use terrane_core::base::Digest;

/// Extracts the concrete `TRNPACK` root object [`Digest`]s pinned by one
/// catalog [`Variant`] across every unified surface namespace
/// (`Terrane.Collect.Catalog.catalogVariantObjects`).
///
/// Delegates to [`SurfaceRegistry::closure_roots`]:
///
/// - Tombstones and `ns = "access"` touch records pin no `TRNPACK` objects.
/// - `ns = "refs"` and `ns = "jobs"` pin `[v.content_id]`.
/// - `ns = "nix"` pins `[payload_content_ref, nar_content_ref]` decoded from
///   [`nix::NixBindingWalMeta`].
/// - `ns = "reapi-cas"`, `ns = "reapi-ac"`, and `ns = "actions"` pin their
///   decoded [`terrane_core::base::ContentRef`] object ID.
/// - `ns = "oci"` pins the [`terrane_core::base::ContentRef`] object ID from
///   `b/` (`BlobMeta`) and `m/` (`ManifestMeta`) entries; `t/` tags and `r/`
///   referrers pin nothing.
#[must_use]
pub fn catalog_variant_objects(v: &Variant) -> Vec<Digest> {
    SurfaceRegistry::standard().closure_roots(v)
}
