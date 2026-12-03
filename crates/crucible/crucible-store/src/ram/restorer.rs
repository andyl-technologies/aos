//! Lazy on-demand authenticated 4 KiB RAM page restoration.
//!
//! [`LazyRamRestorer`] opens and authenticates a [`RamSnapshotManifest`] and
//! its Merkle [`RegionTree`] commitments without eagerly fetching any guest RAM
//! page blobs. Callers then request only the specific `(region_id, page_index)`
//! coordinates needed (for example on page-in or partial inspection), and every
//! fetched page is bounded by [`DecodeBudget`] and verified against its
//! Merkle-committed BLAKE3-256 [`PageDigest`] and [`ContentId`].

use crucible_ram::{
    LOGICAL_PAGE_SIZE, Limits, MetadataBudget, PageDigest, RamRootDigest, RamSnapshot, RegionTree,
    RootRecord,
};

use crate::content_store::{ContentId, ImmutableBlobBackend, ObjectKind, StoreError};
use crate::decode_budget::DecodeBudget;
use crate::ram::manifest::RamSnapshotManifest;
use crate::ram::{RAM_MANIFEST_SCHEMA_VERSION, RamStoreError, read_blob_budgeted};

/// On-demand 4 KiB page restorer authenticated against a verified
/// [`RamSnapshotManifest`] and its [`crucible_ram::RegionTree`] commitments.
#[derive(Debug)]
pub struct LazyRamRestorer<'a, B: ImmutableBlobBackend> {
    backend: &'a B,
    manifest_id: ContentId,
    manifest: RamSnapshotManifest,
    snapshot: RamSnapshot,
}

impl<'a, B: ImmutableBlobBackend> LazyRamRestorer<'a, B> {
    /// Opens a lazy restorer for `manifest_id` without fetching any page blobs.
    ///
    /// Authenticates `manifest_id`, decodes the [`RamSnapshotManifest`] under
    /// `budget`, checks `expected_root` when provided, and reconstructs every
    /// [`RegionTree`] to verify that the manifest page table reproduces every
    /// region commitment in the [`RootRecord`].
    ///
    /// # Errors
    ///
    /// Returns [`RamStoreError::Budget`] if reading, decoding, or tree
    /// verification exceeds `budget`, [`RamStoreError::RootDigestMismatch`] if
    /// `expected_root` disagrees, [`RamStoreError::RegionRootMismatch`] if the
    /// manifest page table disagrees with its `RootRecord`, or
    /// [`RamStoreError::Store`] / [`RamStoreError::InvalidManifest`] on
    /// corruption or absence.
    pub fn open(
        backend: &'a B,
        manifest_id: ContentId,
        expected_root: Option<RamRootDigest>,
        limits: Limits,
        metadata_budget_bytes: u64,
        budget: &mut DecodeBudget,
    ) -> Result<Self, RamStoreError> {
        if manifest_id.kind() != ObjectKind::ExactManifest
            || manifest_id.schema_version() != RAM_MANIFEST_SCHEMA_VERSION
        {
            return Err(RamStoreError::InvalidManifest {
                reason: "manifest content id must use ExactManifest schema version 1",
            });
        }

        let handle = backend.read(manifest_id, None)?;
        let bytes = read_blob_budgeted(&handle, budget)?;
        if !manifest_id.authenticates(&bytes) {
            return Err(RamStoreError::Store(StoreError::Corrupt {
                id: manifest_id,
            }));
        }

        let manifest = RamSnapshotManifest::decode_charged(&bytes, limits, budget)?;
        if let Some(expected) = expected_root
            && manifest.root_digest() != expected
        {
            return Err(RamStoreError::RootDigestMismatch {
                expected,
                observed: manifest.root_digest(),
            });
        }

        let metadata_budget = MetadataBudget::new(metadata_budget_bytes);
        let snapshot = manifest.build_verified_snapshot(&metadata_budget, budget)?;

        Ok(Self {
            backend,
            manifest_id,
            manifest,
            snapshot,
        })
    }

    /// Returns the content identity of the opened [`RamSnapshotManifest`].
    #[must_use]
    pub const fn manifest_id(&self) -> ContentId {
        self.manifest_id
    }

    /// Returns the authenticated [`RamSnapshotManifest`].
    #[must_use]
    pub const fn manifest(&self) -> &RamSnapshotManifest {
        &self.manifest
    }

    /// Returns the committed `Scope::Exact` [`RootRecord`].
    #[must_use]
    pub const fn root_record(&self) -> &RootRecord {
        self.manifest.root_record()
    }

    /// Returns the scoped BLAKE3-256 RAM root commitment.
    #[must_use]
    pub const fn root_digest(&self) -> RamRootDigest {
        self.manifest.root_digest()
    }

    /// Returns the verified `crucible-ram` snapshot holding all authenticated
    /// [`RegionTree`] instances.
    #[must_use]
    pub const fn snapshot(&self) -> &RamSnapshot {
        &self.snapshot
    }

    /// Looks up the authenticated Merkle [`RegionTree`] for `region_id`.
    #[must_use]
    pub fn region_tree(&self, region_id: &str) -> Option<&RegionTree> {
        self.snapshot.region_tree(region_id)
    }

    /// Returns the Merkle-committed BLAKE3-256 [`PageDigest`] for
    /// `(region_id, page_index)` without fetching page bytes from storage.
    ///
    /// # Errors
    ///
    /// Returns [`RamStoreError::UnknownRegion`] for an unknown region or
    /// [`RamStoreError::Ram`] (`OutOfRange`) for an invalid page coordinate.
    pub fn page_digest(
        &self,
        region_id: &str,
        page_index: u64,
    ) -> Result<PageDigest, RamStoreError> {
        let tree =
            self.snapshot
                .region_tree(region_id)
                .ok_or_else(|| RamStoreError::UnknownRegion {
                    region_id: region_id.to_owned(),
                })?;
        Ok(tree.page_digest(page_index)?)
    }

    /// Lazily fetches and authenticates one logical page under a default
    /// single-page [`DecodeBudget`] (`4096` bytes, 1 item, depth 1).
    ///
    /// # Errors
    ///
    /// Returns [`RamStoreError::UnknownRegion`], [`RamStoreError::Ram`],
    /// [`RamStoreError::Budget`], [`RamStoreError::InvalidPageLength`],
    /// [`RamStoreError::PageDigestMismatch`],
    /// [`RamStoreError::PageContentIdMismatch`], or [`RamStoreError::Store`].
    pub fn read_page(&self, region_id: &str, page_index: u64) -> Result<Vec<u8>, RamStoreError> {
        let mut budget = DecodeBudget::new(u64::from(LOGICAL_PAGE_SIZE), 1, 1);
        self.read_page_with_budget(region_id, page_index, &mut budget)
    }

    /// Lazily fetches and authenticates one logical page while charging
    /// `budget` before allocating.
    ///
    /// Every fetched page is checked against:
    /// 1. `budget` item and byte ceilings (failing closed before reading
    ///    oversized blobs),
    /// 2. the region geometry's exact valid length for `page_index`,
    /// 3. the Merkle-committed BLAKE3-256 [`PageDigest`] from [`RegionTree`],
    ///    and
    /// 4. the manifest's `ObjectKind::RamExtent` [`ContentId`].
    ///
    /// # Errors
    ///
    /// Returns [`RamStoreError::Budget`] if `budget` is exceeded,
    /// [`RamStoreError::PageDigestMismatch`] if the fetched bytes do not hash
    /// to the Merkle-committed [`PageDigest`],
    /// [`RamStoreError::PageContentIdMismatch`] if the `ContentId` disagrees,
    /// [`RamStoreError::InvalidPageLength`] on length mismatch, or a region /
    /// backend error.
    pub fn read_page_with_budget(
        &self,
        region_id: &str,
        page_index: u64,
        budget: &mut DecodeBudget,
    ) -> Result<Vec<u8>, RamStoreError> {
        let tree =
            self.snapshot
                .region_tree(region_id)
                .ok_or_else(|| RamStoreError::UnknownRegion {
                    region_id: region_id.to_owned(),
                })?;
        let expected_digest = tree.page_digest(page_index)?;
        let expected_len = tree.geometry().valid_length(page_index)? as usize;

        let page_ref = self.manifest.page_ref(region_id, page_index)?;
        if page_ref.page_digest != expected_digest {
            return Err(RamStoreError::PageDigestMismatch {
                region_id: region_id.to_owned(),
                page_index,
                expected: expected_digest,
                observed: page_ref.page_digest,
            });
        }

        budget.charge_items(1)?;
        let handle = self.backend.read(page_ref.content_id, None)?;
        let bytes = read_blob_budgeted(&handle, budget)?;

        if bytes.len() != expected_len {
            return Err(RamStoreError::InvalidPageLength {
                expected: expected_len,
                observed: bytes.len(),
            });
        }

        let observed_digest = PageDigest::hash(&bytes)?;
        if observed_digest != expected_digest {
            return Err(RamStoreError::PageDigestMismatch {
                region_id: region_id.to_owned(),
                page_index,
                expected: expected_digest,
                observed: observed_digest,
            });
        }

        if !page_ref.content_id.authenticates(&bytes) {
            return Err(RamStoreError::PageContentIdMismatch {
                region_id: region_id.to_owned(),
                page_index,
                expected: page_ref.content_id,
            });
        }

        Ok(bytes)
    }

    /// Lazily fetches and authenticates only the requested `page_indices` in
    /// order, sharing a single [`DecodeBudget`] across the batch.
    ///
    /// # Errors
    ///
    /// Fails closed on the first missing, oversized, or unauthenticated page.
    pub fn read_pages_with_budget(
        &self,
        region_id: &str,
        page_indices: &[u64],
        budget: &mut DecodeBudget,
    ) -> Result<Vec<Vec<u8>>, RamStoreError> {
        let mut pages = Vec::with_capacity(page_indices.len());
        for &page_index in page_indices {
            pages.push(self.read_page_with_budget(region_id, page_index, budget)?);
        }
        Ok(pages)
    }

    /// Lazily fetches and authenticates one logical page and copies it directly
    /// into `destination`, returning the exact byte count written.
    ///
    /// # Errors
    ///
    /// Returns [`RamStoreError::InvalidPageLength`] if `destination.len()` does
    /// not match the page's valid byte length, or any error from
    /// [`Self::read_page_with_budget`].
    pub fn read_page_into_with_budget(
        &self,
        region_id: &str,
        page_index: u64,
        destination: &mut [u8],
        budget: &mut DecodeBudget,
    ) -> Result<usize, RamStoreError> {
        let tree =
            self.snapshot
                .region_tree(region_id)
                .ok_or_else(|| RamStoreError::UnknownRegion {
                    region_id: region_id.to_owned(),
                })?;
        let expected_len = tree.geometry().valid_length(page_index)? as usize;
        if destination.len() != expected_len {
            return Err(RamStoreError::InvalidPageLength {
                expected: expected_len,
                observed: destination.len(),
            });
        }
        let bytes = self.read_page_with_budget(region_id, page_index, budget)?;
        destination.copy_from_slice(&bytes);
        Ok(bytes.len())
    }
}
