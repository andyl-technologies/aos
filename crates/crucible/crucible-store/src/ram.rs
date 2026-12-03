//! Page-granular durable RAM storage and lazy authenticated restore.
//!
//! This module bridges [`crucible_ram`]'s portable 4 KiB logical RAM identities
//! (`PageDigest`, `RegionTree`, `RamSnapshot`, `RootRecord`) with
//! `crucible-store`'s [`crate::content_store::ImmutableBlobBackend`] and
//! [`DecodeBudget`] bounds.
//!
//! Layout and invariants:
//! - Every 4 KiB logical guest RAM page (or shorter final tail page) is stored
//!   as an immutable [`crate::content_store::ObjectKind::RamExtent`] blob at
//!   schema version [`RAM_PAGE_SCHEMA_VERSION`], deduplicated by BLAKE3-256
//!   [`PageDigest`] and content identity across both intra-snapshot identical
//!   pages and multiple checkpoints.
//! - Snapshot metadata is stored as a compact canonical [`RamSnapshotManifest`]
//!   under [`crate::content_store::ObjectKind::ExactManifest`] at schema
//!   version [`RAM_MANIFEST_SCHEMA_VERSION`], pairing a
//!   [`crucible_ram::RootRecord`] with a sorted unique-page palette and
//!   run-length encoded region page tables.
//! - [`LazyRamRestorer`] opens and authenticates only the manifest and its
//!   Merkle [`crucible_ram::RegionTree`] commitments; page blobs are fetched
//!   strictly on demand for requested page indices and verified against both
//!   their Merkle [`PageDigest`] and [`ContentId`].
//! - All manifest and page reads enforce caller-supplied [`DecodeBudget`]
//!   bounds and fail closed before allocating oversized inputs.
//!
//! Module map:
//! - `codec` owns the canonical big-endian wire codec for
//!   [`RamSnapshotManifest`].
//! - `manifest` owns [`RamSnapshotManifest`], run-length page tables, and
//!   Merkle `RegionTree` verification.
//! - `store` owns [`PageGranularRamStore`] for full and incremental
//!   page-deduplicated snapshot persistence.
//! - `restorer` owns [`LazyRamRestorer`] for on-demand authenticated 4 KiB
//!   page restoration.

mod codec;
mod manifest;
mod restorer;
mod store;

#[cfg(test)]
mod tests;

use thiserror::Error;

use crate::content_store::{BlobHandle, ContentId, StoreError};
use crate::decode_budget::{DecodeBudget, DecodeBudgetError};
use crucible_ram::{PageDigest, RamError, RamRootDigest, RegionTreeDigest};

pub use manifest::{PageBlobRef, PageRun, RamSnapshotManifest, RegionPageTable};
pub use restorer::LazyRamRestorer;
pub use store::{
    DirtyRegionUpdate, PageGranularRamStore, PageWriteSummary, PersistedRamSnapshot, RegionInput,
};

/// Schema version for 4 KiB logical guest RAM page blobs stored under
/// [`crate::content_store::ObjectKind::RamExtent`].
pub const RAM_PAGE_SCHEMA_VERSION: u32 = 1;

/// Schema version for canonical [`RamSnapshotManifest`] blobs stored under
/// [`crate::content_store::ObjectKind::ExactManifest`].
pub const RAM_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Default metadata byte ceiling for in-memory `crucible-ram` Merkle trees
/// constructed by [`PageGranularRamStore`] and [`LazyRamRestorer`] (64 MiB).
pub const DEFAULT_RAM_METADATA_BUDGET_BYTES: u64 = 64 * 1024 * 1024;

/// Failure returned by page-granular RAM storage and lazy restore operations.
#[derive(Debug, Error)]
pub enum RamStoreError {
    /// Underlying immutable content-store failure.
    #[error("RAM content-store error: {0}")]
    Store(#[from] StoreError),
    /// Logical RAM topology, tree, digest, or metadata-budget error.
    #[error("logical RAM error: {0}")]
    Ram(#[from] RamError),
    /// Caller decode budget was exhausted before completing a read or decode.
    #[error("RAM decode budget exceeded: {0}")]
    Budget(#[from] DecodeBudgetError),
    /// Encoded manifest bytes violated canonical format or invariants.
    #[error("invalid RAM snapshot manifest: {reason}")]
    InvalidManifest {
        /// Stable validation failure reason.
        reason: &'static str,
    },
    /// A logical page did not match its declared geometry byte length.
    #[error("invalid logical RAM page length: expected {expected} B, observed {observed} B")]
    InvalidPageLength {
        /// Required byte length for the page coordinate.
        expected: usize,
        /// Observed byte length.
        observed: usize,
    },
    /// A supplied region byte buffer did not match its descriptor length.
    #[error(
        "region {region_id:?} byte length mismatch: expected {expected} B, observed {observed} B"
    )]
    RegionLengthMismatch {
        /// Canonical region identifier.
        region_id: String,
        /// Descriptor logical byte length.
        expected: u64,
        /// Supplied buffer length.
        observed: u64,
    },
    /// A requested region identifier is absent from the snapshot topology.
    #[error("unknown logical RAM region: {region_id:?}")]
    UnknownRegion {
        /// Requested region identifier.
        region_id: String,
    },
    /// Decoded manifest root digest did not match the caller's expected root.
    #[error("RAM snapshot root digest mismatch: expected {expected}, observed {observed}")]
    RootDigestMismatch {
        /// Caller-expected root digest.
        expected: RamRootDigest,
        /// Manifest root digest.
        observed: RamRootDigest,
    },
    /// Reconstructed Merkle region tree did not match the `RootRecord` root.
    #[error("region {region_id:?} Merkle root mismatch: expected {expected}, observed {observed}")]
    RegionRootMismatch {
        /// Canonical region identifier.
        region_id: String,
        /// Region tree digest committed by `RootRecord`.
        expected: RegionTreeDigest,
        /// Region tree digest reconstructed from manifest page entries.
        observed: RegionTreeDigest,
    },
    /// Fetched page bytes failed BLAKE3-256 `PageDigest` authentication.
    #[error(
        "page digest mismatch for region {region_id:?} page {page_index}: expected {expected}, observed {observed}"
    )]
    PageDigestMismatch {
        /// Canonical region identifier.
        region_id: String,
        /// Logical 4 KiB page index within the region.
        page_index: u64,
        /// Expected Merkle-committed BLAKE3-256 page digest.
        expected: PageDigest,
        /// Digest computed over the fetched bytes.
        observed: PageDigest,
    },
    /// Fetched page bytes did not authenticate under their manifest `ContentId`.
    #[error(
        "page content id mismatch for region {region_id:?} page {page_index}: expected {expected}"
    )]
    PageContentIdMismatch {
        /// Canonical region identifier.
        region_id: String,
        /// Logical 4 KiB page index within the region.
        page_index: u64,
        /// Expected `ObjectKind::RamExtent` content identity.
        expected: ContentId,
    },
}

/// Reads a complete [`BlobHandle`] into memory while charging `budget` before
/// allocating, preserving [`DecodeBudgetError`] on overflow.
pub(crate) fn read_blob_budgeted(
    handle: &BlobHandle,
    budget: &mut DecodeBudget,
) -> Result<Vec<u8>, RamStoreError> {
    let declared = handle.logical_length();
    budget.charge_bytes(declared)?;
    Ok(handle.read_all(declared)?)
}
