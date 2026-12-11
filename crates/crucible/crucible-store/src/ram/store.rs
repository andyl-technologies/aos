//! Page-granular durable RAM snapshot store backed by [`ImmutableBlobBackend`].
//!
//! [`PageGranularRamStore`] splits logical guest RAM regions into canonical
//! 4 KiB pages (with a shorter tail page when a region length is not a multiple
//! of 4096), hashes each page with `crucible-ram`'s BLAKE3-256 [`PageDigest`],
//! deduplicates pages against both the current batch and already-stored
//! [`ObjectKind::RamExtent`] blobs, and publishes a compact canonical
//! [`RamSnapshotManifest`] under [`ObjectKind::ExactManifest`].

use std::collections::BTreeMap;
use std::sync::LazyLock;

use crucible_ram::{
    LOGICAL_PAGE_SIZE, Limits, MetadataBudget, PageDigest, RamRootDigest, RamSnapshot,
    RegionDescriptor, RegionTree, RootRecord, Scope, Topology,
};

use crate::content_store::{BlobHandle, ContentId, ImmutableBlobBackend, ObjectKind, StoreError};
use crate::decode_budget::DecodeBudget;
use crate::ram::manifest::{PageBlobRef, RamSnapshotManifest};
use crate::ram::restorer::LazyRamRestorer;
use crate::ram::{
    DEFAULT_RAM_METADATA_BUDGET_BYTES, RAM_MANIFEST_SCHEMA_VERSION, RAM_PAGE_SCHEMA_VERSION,
    RamStoreError, read_blob_budgeted,
};

const ZERO_4K_PAGE: [u8; LOGICAL_PAGE_SIZE as usize] = [0_u8; LOGICAL_PAGE_SIZE as usize];
const FALLBACK_PAGE_BATCH_CHUNK: usize = 64;

static ZERO_4K_PAGE_DIGEST: LazyLock<PageDigest> = LazyLock::new(|| {
    // 4096 is in 1..=LOGICAL_PAGE_SIZE, so `PageDigest::hash` succeeds;
    // compute the canonical preimage in the unreachable error arm to keep
    // production code free of `.unwrap()`/`.expect()`.
    match PageDigest::hash(&ZERO_4K_PAGE) {
        Ok(digest) => digest,
        Err(_) => {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"crucible.ram.page.v1\0");
            hasher.update(&(ZERO_4K_PAGE.len() as u32).to_be_bytes());
            hasher.update(&ZERO_4K_PAGE);
            PageDigest::from_bytes(*hasher.finalize().as_bytes())
        }
    }
});

static ZERO_4K_CONTENT_ID: LazyLock<ContentId> = LazyLock::new(|| {
    ContentId::for_bytes(
        ObjectKind::RamExtent,
        RAM_PAGE_SCHEMA_VERSION,
        &ZERO_4K_PAGE,
    )
});

#[inline]
fn is_all_zero(bytes: &[u8]) -> bool {
    let mut chunks = bytes.chunks_exact(8);
    let words_zero = chunks.by_ref().all(|word| {
        u64::from_ne_bytes([
            word[0], word[1], word[2], word[3], word[4], word[5], word[6], word[7],
        ]) == 0
    });
    words_zero && chunks.remainder().iter().all(|&byte| byte == 0)
}

/// One logical RAM region descriptor paired with its exact contiguous bytes.
#[derive(Clone, Debug)]
pub struct RegionInput<'a> {
    /// Canonical `crucible-ram` region descriptor.
    pub descriptor: RegionDescriptor,
    /// Exact region bytes; length must equal `descriptor.logical_length()`.
    pub bytes: &'a [u8],
}

/// Dirty 4 KiB page updates for one named region during incremental snapshot
/// persistence.
#[derive(Clone, Copy, Debug)]
pub struct DirtyRegionUpdate<'a> {
    /// Canonical `crucible-ram` region identifier.
    pub region_id: &'a str,
    /// Ordered or unordered `(page_index, page_bytes)` replacements; duplicate
    /// coordinates are rejected.
    pub pages: &'a [(u64, &'a [u8])],
}

/// Deduplication accounting produced while persisting a RAM snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageWriteSummary {
    /// Total logical pages across all regions in the snapshot.
    pub total_pages: u64,
    /// Distinct BLAKE3-256 pages referenced by the snapshot.
    pub unique_pages: u64,
    /// New page blobs actually written to the underlying blob backend.
    pub pages_written: u64,
    /// Logical pages satisfied by intra-snapshot or cross-checkpoint deduplication.
    pub pages_reused: u64,
    /// Logical bytes written for newly placed page blobs.
    pub bytes_written: u64,
    /// Logical bytes avoided through page deduplication.
    pub bytes_reused: u64,
}

/// Result of persisting one complete RAM snapshot into [`PageGranularRamStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedRamSnapshot {
    /// Content identity of the persisted [`RamSnapshotManifest`] blob
    /// (`ObjectKind::ExactManifest`).
    pub manifest_id: ContentId,
    /// Canonical `Scope::Exact` root record for the snapshot.
    pub root_record: RootRecord,
    /// Scoped BLAKE3-256 RAM root digest (`root_record.digest()`).
    pub root_digest: RamRootDigest,
    /// Canonical manifest describing all regions and deduplicated page refs.
    pub manifest: RamSnapshotManifest,
    /// Page-level write and deduplication accounting.
    pub summary: PageWriteSummary,
}

/// Durable 4 KiB page-granular RAM store layered over any [`ImmutableBlobBackend`].
#[derive(Clone, Debug)]
pub struct PageGranularRamStore<B: ImmutableBlobBackend> {
    backend: B,
    limits: Limits,
    metadata_budget_bytes: u64,
}

impl<B: ImmutableBlobBackend> PageGranularRamStore<B> {
    /// Creates a store using default `crucible-ram` limits and a 64 MiB tree
    /// metadata ceiling.
    #[must_use]
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            limits: Limits::default(),
            metadata_budget_bytes: DEFAULT_RAM_METADATA_BUDGET_BYTES,
        }
    }

    /// Creates a store with explicit `crucible-ram` topology/record limits and
    /// Merkle-tree metadata budget.
    #[must_use]
    pub const fn with_limits(backend: B, limits: Limits, metadata_budget_bytes: u64) -> Self {
        Self {
            backend,
            limits,
            metadata_budget_bytes,
        }
    }

    /// Returns a shared reference to the underlying immutable blob backend.
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Consumes this wrapper and returns the underlying immutable blob backend.
    #[must_use]
    pub fn into_backend(self) -> B {
        self.backend
    }

    /// Persists one logical RAM page (`1..=4096` bytes) under
    /// [`ObjectKind::RamExtent`], skipping backend placement when the exact
    /// content-addressed blob is already present.
    ///
    /// Returns `(page_ref, was_written)` where `was_written` is `true` only
    /// when a new blob was written to `self.backend`.
    ///
    /// # Errors
    ///
    /// Returns [`RamStoreError::Ram`] if `page_bytes` is empty or exceeds
    /// `4096` bytes, or [`RamStoreError::Store`] if presence check or placement
    /// fails.
    pub fn put_page(&self, page_bytes: &[u8]) -> Result<(PageBlobRef, bool), RamStoreError> {
        let (page_digest, content_id) = if page_bytes.len() == LOGICAL_PAGE_SIZE as usize
            && is_all_zero(page_bytes)
        {
            (*ZERO_4K_PAGE_DIGEST, *ZERO_4K_CONTENT_ID)
        } else {
            let digest = PageDigest::hash(page_bytes)?;
            let id =
                ContentId::for_bytes(ObjectKind::RamExtent, RAM_PAGE_SCHEMA_VERSION, page_bytes);
            (digest, id)
        };
        let page_ref = PageBlobRef::new(page_digest, content_id)?;

        if self.backend.contains(content_id)? {
            return Ok((page_ref, false));
        }

        let handle = BlobHandle::from_bytes(page_bytes.to_vec());
        self.backend.put_if_absent(content_id, &handle)?;
        Ok((page_ref, true))
    }

    /// Persists a complete multi-region RAM snapshot with 4 KiB page-level
    /// BLAKE3-256 deduplication and publishes its [`RamSnapshotManifest`].
    ///
    /// Regions may be supplied in any order; they are sorted into canonical
    /// [`Topology`] order before building Merkle trees and the manifest.
    ///
    /// # Errors
    ///
    /// Returns [`RamStoreError::RegionLengthMismatch`] if any buffer length
    /// disagrees with its descriptor, [`RamStoreError::Ram`] for invalid
    /// topology or metadata exhaustion, or [`RamStoreError::Store`] on backend
    /// failure.
    pub fn persist_snapshot(
        &self,
        regions: &[RegionInput<'_>],
    ) -> Result<PersistedRamSnapshot, RamStoreError> {
        let mut descriptors = Vec::with_capacity(regions.len());
        let mut bytes_by_id: BTreeMap<&str, &[u8]> = BTreeMap::new();

        for input in regions {
            let expected = input.descriptor.logical_length();
            let observed = input.bytes.len() as u64;
            if observed != expected {
                return Err(RamStoreError::RegionLengthMismatch {
                    region_id: input.descriptor.id().to_owned(),
                    expected,
                    observed,
                });
            }
            descriptors.push(input.descriptor.clone());
            bytes_by_id.insert(input.descriptor.id(), input.bytes);
        }

        let topology = Topology::new(descriptors, self.limits)?;
        let metadata_budget = MetadataBudget::new(self.metadata_budget_bytes);

        let mut batch_cache: BTreeMap<PageDigest, ContentId> = BTreeMap::new();
        let mut pending_puts: BTreeMap<ContentId, BlobHandle> = BTreeMap::new();
        let mut summary = PageWriteSummary::default();
        let mut region_trees = Vec::with_capacity(topology.regions().len());
        let mut region_page_refs = Vec::with_capacity(topology.regions().len());

        for descriptor in topology.regions() {
            let region_bytes =
                bytes_by_id
                    .get(descriptor.id())
                    .ok_or_else(|| RamStoreError::UnknownRegion {
                        region_id: descriptor.id().to_owned(),
                    })?;
            let geometry = descriptor.geometry();
            let page_count = usize::try_from(geometry.page_count())
                .map_err(|_| RamStoreError::Ram(crucible_ram::RamError::Overflow))?;

            let mut page_digests = Vec::with_capacity(page_count);
            let mut page_refs = Vec::with_capacity(page_count);

            for (idx, chunk) in region_bytes.chunks(LOGICAL_PAGE_SIZE as usize).enumerate() {
                let page_index = idx as u64;
                let expected_len = geometry.valid_length(page_index)? as usize;
                if chunk.len() != expected_len {
                    return Err(RamStoreError::InvalidPageLength {
                        expected: expected_len,
                        observed: chunk.len(),
                    });
                }

                let page_ref = self.stage_page_deduplicated(
                    chunk,
                    &mut batch_cache,
                    &mut pending_puts,
                    &mut summary,
                )?;
                page_digests.push(page_ref.page_digest);
                page_refs.push(page_ref);
            }

            let tree = RegionTree::from_page_digests(
                descriptor.logical_length(),
                &page_digests,
                &metadata_budget,
            )?;
            region_trees.push(tree);
            region_page_refs.push(page_refs);
        }

        summary.unique_pages = batch_cache.len() as u64;
        self.flush_pending_pages(pending_puts)?;
        self.publish_snapshot(
            topology,
            region_trees,
            &region_page_refs,
            &metadata_budget,
            summary,
        )
    }

    /// Persists a multi-region RAM snapshot directly from sparse non-zero pages
    /// without allocating a dense zero-filled region buffer for omitted pages.
    ///
    /// Any logical page omitted from `nonzero_pages` is treated as all-zero
    /// bytes of its exact geometry valid length (4 KiB for full pages, or a
    /// shorter zero tail page for non-4KiB-aligned regions). Full 4 KiB omitted
    /// pages reuse the precomputed zero-page digest and content identity,
    /// storing the single 4 KiB zero blob once if any region references it.
    ///
    /// The resulting [`RamSnapshotManifest`], [`RamRootDigest`], and
    /// [`PageWriteSummary`] are bit-for-bit identical to
    /// [`Self::persist_snapshot`] on the equivalent dense buffers.
    ///
    /// # Errors
    ///
    /// Returns [`RamStoreError::UnknownRegion`] if `nonzero_pages` names a
    /// region absent from `descriptors`, [`RamStoreError::InvalidPageLength`]
    /// if any supplied page slice disagrees with its geometry valid length,
    /// [`RamStoreError::Ram`] on invalid topology, out-of-bounds page indices,
    /// or metadata exhaustion, or [`RamStoreError::Store`] on backend failure.
    pub fn persist_sparse_snapshot(
        &self,
        descriptors: &[RegionDescriptor],
        nonzero_pages: &BTreeMap<String, BTreeMap<u64, &[u8]>>,
    ) -> Result<PersistedRamSnapshot, RamStoreError> {
        let topology = Topology::new(descriptors.to_vec(), self.limits)?;
        let metadata_budget = MetadataBudget::new(self.metadata_budget_bytes);

        for (region_id, pages) in nonzero_pages {
            let descriptor =
                topology
                    .region(region_id)
                    .ok_or_else(|| RamStoreError::UnknownRegion {
                        region_id: region_id.clone(),
                    })?;
            let geometry = descriptor.geometry();
            for (&page_index, &page_bytes) in pages {
                let expected_len = geometry.valid_length(page_index)? as usize;
                if page_bytes.len() != expected_len {
                    return Err(RamStoreError::InvalidPageLength {
                        expected: expected_len,
                        observed: page_bytes.len(),
                    });
                }
            }
        }

        let mut batch_cache: BTreeMap<PageDigest, ContentId> = BTreeMap::new();
        let mut pending_puts: BTreeMap<ContentId, BlobHandle> = BTreeMap::new();
        let mut zero_4k_ref: Option<PageBlobRef> = None;
        let mut summary = PageWriteSummary::default();
        let mut region_trees = Vec::with_capacity(topology.regions().len());
        let mut region_page_refs = Vec::with_capacity(topology.regions().len());

        for descriptor in topology.regions() {
            let geometry = descriptor.geometry();
            let page_count = usize::try_from(geometry.page_count())
                .map_err(|_| RamStoreError::Ram(crucible_ram::RamError::Overflow))?;
            let region_pages = nonzero_pages.get(descriptor.id());

            let mut page_digests = Vec::with_capacity(page_count);
            let mut page_refs = Vec::with_capacity(page_count);

            for page_index in 0..geometry.page_count() {
                let expected_len = geometry.valid_length(page_index)? as usize;
                let page_ref =
                    if let Some(&page_bytes) = region_pages.and_then(|p| p.get(&page_index)) {
                        self.stage_page_deduplicated(
                            page_bytes,
                            &mut batch_cache,
                            &mut pending_puts,
                            &mut summary,
                        )?
                    } else if expected_len == LOGICAL_PAGE_SIZE as usize {
                        self.stage_zero_4k_page(
                            &mut batch_cache,
                            &mut pending_puts,
                            &mut summary,
                            &mut zero_4k_ref,
                        )?
                    } else {
                        self.stage_page_deduplicated(
                            &ZERO_4K_PAGE[..expected_len],
                            &mut batch_cache,
                            &mut pending_puts,
                            &mut summary,
                        )?
                    };
                page_digests.push(page_ref.page_digest);
                page_refs.push(page_ref);
            }

            let tree = RegionTree::from_page_digests(
                descriptor.logical_length(),
                &page_digests,
                &metadata_budget,
            )?;
            region_trees.push(tree);
            region_page_refs.push(page_refs);
        }

        summary.unique_pages = batch_cache.len() as u64;
        self.flush_pending_pages(pending_puts)?;
        self.publish_snapshot(
            topology,
            region_trees,
            &region_page_refs,
            &metadata_budget,
            summary,
        )
    }

    /// Persists an incremental checkpoint derived from `base_manifest` by
    /// hashing and placing only the supplied dirty `(page_index, bytes)`
    /// updates while reusing all unchanged pages without re-reading them.
    ///
    /// # Errors
    ///
    /// Returns [`RamStoreError::UnknownRegion`] if a dirty region identifier
    /// does not exist in `base_manifest`, [`RamStoreError::InvalidPageLength`]
    /// if a dirty page slice does not match its geometry valid length,
    /// [`RamStoreError::Ram`] on invalid/duplicate coordinates or tree errors,
    /// or [`RamStoreError::Store`] on backend failure.
    pub fn persist_incremental_snapshot(
        &self,
        base_manifest: &RamSnapshotManifest,
        dirty_regions: &[DirtyRegionUpdate<'_>],
        decode_budget: &mut DecodeBudget,
    ) -> Result<PersistedRamSnapshot, RamStoreError> {
        let topology = base_manifest.root_record().topology().clone();
        let metadata_budget = MetadataBudget::new(self.metadata_budget_bytes);
        let mut snapshot =
            base_manifest.build_verified_snapshot(&metadata_budget, decode_budget)?;

        // Validate every dirty region identifier up front before mutating state.
        let mut updates_by_region: BTreeMap<&str, &[(u64, &[u8])]> = BTreeMap::new();
        for update in dirty_regions {
            if topology.region(update.region_id).is_none() {
                return Err(RamStoreError::UnknownRegion {
                    region_id: update.region_id.to_owned(),
                });
            }
            if updates_by_region
                .insert(update.region_id, update.pages)
                .is_some()
            {
                return Err(RamStoreError::Ram(crucible_ram::RamError::InvalidOrder));
            }
        }

        let mut batch_cache: BTreeMap<PageDigest, ContentId> = BTreeMap::new();
        let mut pending_puts: BTreeMap<ContentId, BlobHandle> = BTreeMap::new();
        let mut summary = PageWriteSummary::default();
        let mut region_page_refs = Vec::with_capacity(topology.regions().len());

        for descriptor in topology.regions() {
            let geometry = descriptor.geometry();
            let page_count = usize::try_from(geometry.page_count())
                .map_err(|_| RamStoreError::Ram(crucible_ram::RamError::Overflow))?;

            let mut page_refs = Vec::with_capacity(page_count);
            for page_index in 0..geometry.page_count() {
                let existing = base_manifest.page_ref(descriptor.id(), page_index)?;
                page_refs.push(existing);
            }

            let mut dirty_override: BTreeMap<u64, PageBlobRef> = BTreeMap::new();
            if let Some(&dirty_pages) = updates_by_region.get(descriptor.id()) {
                let mut tree_updates = Vec::with_capacity(dirty_pages.len());
                for &(page_index, page_bytes) in dirty_pages {
                    let expected_len = geometry.valid_length(page_index)? as usize;
                    if page_bytes.len() != expected_len {
                        return Err(RamStoreError::InvalidPageLength {
                            expected: expected_len,
                            observed: page_bytes.len(),
                        });
                    }
                    let page_ref = self.stage_page_deduplicated(
                        page_bytes,
                        &mut batch_cache,
                        &mut pending_puts,
                        &mut summary,
                    )?;
                    if dirty_override.insert(page_index, page_ref).is_some() {
                        return Err(RamStoreError::Ram(crucible_ram::RamError::InvalidOrder));
                    }
                    tree_updates.push((page_index, page_ref.page_digest));
                }
                snapshot = snapshot.updated(descriptor.id(), &tree_updates)?;
            }

            // Account for unchanged pages reused from the base manifest.
            for (idx, slot) in page_refs.iter_mut().enumerate() {
                let page_index = idx as u64;
                if let Some(&updated_ref) = dirty_override.get(&page_index) {
                    *slot = updated_ref;
                } else {
                    let page_len = u64::from(geometry.valid_length(page_index)?);
                    summary.total_pages = summary.total_pages.saturating_add(1);
                    summary.pages_reused = summary.pages_reused.saturating_add(1);
                    summary.bytes_reused = summary.bytes_reused.saturating_add(page_len);
                    batch_cache
                        .entry(slot.page_digest)
                        .or_insert(slot.content_id);
                }
            }

            region_page_refs.push(page_refs);
        }

        summary.unique_pages = batch_cache.len() as u64;
        self.flush_pending_pages(pending_puts)?;
        let trees = snapshot.region_trees().to_vec();
        self.publish_snapshot(
            topology,
            trees,
            &region_page_refs,
            &metadata_budget,
            summary,
        )
    }

    /// Loads and decodes a [`RamSnapshotManifest`] from `self.backend` under
    /// `budget` without fetching any page blobs.
    ///
    /// # Errors
    ///
    /// Returns [`RamStoreError::InvalidManifest`] if `manifest_id` does not
    /// have kind [`ObjectKind::ExactManifest`] and schema version
    /// [`RAM_MANIFEST_SCHEMA_VERSION`], [`RamStoreError::Budget`] if `budget`
    /// is exceeded, [`RamStoreError::Store`] if the blob is missing or corrupt,
    /// or [`RamStoreError::Ram`] if the embedded root record is invalid.
    pub fn load_manifest(
        &self,
        manifest_id: ContentId,
        budget: &mut DecodeBudget,
    ) -> Result<RamSnapshotManifest, RamStoreError> {
        if manifest_id.kind() != ObjectKind::ExactManifest
            || manifest_id.schema_version() != RAM_MANIFEST_SCHEMA_VERSION
        {
            return Err(RamStoreError::InvalidManifest {
                reason: "manifest content id must use ExactManifest schema version 1",
            });
        }
        let handle = self.backend.read(manifest_id, None)?;
        let bytes = read_blob_budgeted(&handle, budget)?;
        if !manifest_id.authenticates(&bytes) {
            return Err(RamStoreError::Store(
                crate::content_store::StoreError::Corrupt { id: manifest_id },
            ));
        }
        RamSnapshotManifest::decode_charged(&bytes, self.limits, budget)
    }

    /// Opens a [`LazyRamRestorer`] for `manifest_id`, authenticating the
    /// manifest and all Merkle [`RegionTree`] commitments under `budget`
    /// without fetching any 4 KiB page blobs.
    ///
    /// # Errors
    ///
    /// Returns any error produced by [`LazyRamRestorer::open`].
    pub fn open_restorer(
        &self,
        manifest_id: ContentId,
        expected_root: Option<RamRootDigest>,
        budget: &mut DecodeBudget,
    ) -> Result<LazyRamRestorer<'_, B>, RamStoreError> {
        LazyRamRestorer::open(
            &self.backend,
            manifest_id,
            expected_root,
            self.limits,
            self.metadata_budget_bytes,
            budget,
        )
    }

    fn stage_zero_4k_page(
        &self,
        batch_cache: &mut BTreeMap<PageDigest, ContentId>,
        pending_puts: &mut BTreeMap<ContentId, BlobHandle>,
        summary: &mut PageWriteSummary,
        zero_4k_ref: &mut Option<PageBlobRef>,
    ) -> Result<PageBlobRef, RamStoreError> {
        let page_len = u64::from(LOGICAL_PAGE_SIZE);
        summary.total_pages = summary.total_pages.saturating_add(1);
        if let Some(page_ref) = *zero_4k_ref {
            summary.pages_reused = summary.pages_reused.saturating_add(1);
            summary.bytes_reused = summary.bytes_reused.saturating_add(page_len);
            return Ok(page_ref);
        }

        let page_digest = *ZERO_4K_PAGE_DIGEST;
        let content_id = *ZERO_4K_CONTENT_ID;
        let page_ref = PageBlobRef::new(page_digest, content_id)?;

        if batch_cache.contains_key(&page_digest) || self.backend.contains(content_id)? {
            summary.pages_reused = summary.pages_reused.saturating_add(1);
            summary.bytes_reused = summary.bytes_reused.saturating_add(page_len);
        } else {
            pending_puts
                .entry(content_id)
                .or_insert_with(|| BlobHandle::from_bytes(ZERO_4K_PAGE.to_vec()));
            summary.pages_written = summary.pages_written.saturating_add(1);
            summary.bytes_written = summary.bytes_written.saturating_add(page_len);
        }

        batch_cache.insert(page_digest, content_id);
        *zero_4k_ref = Some(page_ref);
        Ok(page_ref)
    }

    fn stage_page_deduplicated(
        &self,
        page_bytes: &[u8],
        batch_cache: &mut BTreeMap<PageDigest, ContentId>,
        pending_puts: &mut BTreeMap<ContentId, BlobHandle>,
        summary: &mut PageWriteSummary,
    ) -> Result<PageBlobRef, RamStoreError> {
        let is_zero_4k = page_bytes.len() == LOGICAL_PAGE_SIZE as usize && is_all_zero(page_bytes);
        let page_digest = if is_zero_4k {
            *ZERO_4K_PAGE_DIGEST
        } else {
            PageDigest::hash(page_bytes)?
        };
        let page_len = page_bytes.len() as u64;
        summary.total_pages = summary.total_pages.saturating_add(1);

        if let Some(&content_id) = batch_cache.get(&page_digest) {
            summary.pages_reused = summary.pages_reused.saturating_add(1);
            summary.bytes_reused = summary.bytes_reused.saturating_add(page_len);
            return PageBlobRef::new(page_digest, content_id);
        }

        let content_id = if is_zero_4k {
            *ZERO_4K_CONTENT_ID
        } else {
            ContentId::for_bytes(ObjectKind::RamExtent, RAM_PAGE_SCHEMA_VERSION, page_bytes)
        };
        let page_ref = PageBlobRef::new(page_digest, content_id)?;

        if self.backend.contains(content_id)? {
            summary.pages_reused = summary.pages_reused.saturating_add(1);
            summary.bytes_reused = summary.bytes_reused.saturating_add(page_len);
        } else {
            pending_puts
                .entry(content_id)
                .or_insert_with(|| BlobHandle::from_bytes(page_bytes.to_vec()));
            summary.pages_written = summary.pages_written.saturating_add(1);
            summary.bytes_written = summary.bytes_written.saturating_add(page_len);
        }

        batch_cache.insert(page_digest, content_id);
        Ok(page_ref)
    }

    fn flush_pending_pages(
        &self,
        pending_puts: BTreeMap<ContentId, BlobHandle>,
    ) -> Result<(), RamStoreError> {
        if pending_puts.is_empty() {
            return Ok(());
        }
        let batch: Vec<(ContentId, BlobHandle)> = pending_puts.into_iter().collect();
        match self.backend.put_many_if_absent(&batch) {
            Ok(_) => Ok(()),
            Err(StoreError::Quota) if batch.len() > FALLBACK_PAGE_BATCH_CHUNK => {
                // Backends such as SQLite cap a single batch at 64 objects;
                // fall back to bounded batch chunks while still preserving
                // genuine byte-quota failures.
                for chunk in batch.chunks(FALLBACK_PAGE_BATCH_CHUNK) {
                    self.backend.put_many_if_absent(chunk)?;
                }
                Ok(())
            }
            Err(error) => Err(RamStoreError::Store(error)),
        }
    }

    fn publish_snapshot(
        &self,
        topology: Topology,
        trees: Vec<RegionTree>,
        region_page_refs: &[Vec<PageBlobRef>],
        metadata_budget: &MetadataBudget,
        summary: PageWriteSummary,
    ) -> Result<PersistedRamSnapshot, RamStoreError> {
        let snapshot = RamSnapshot::new(topology, trees, metadata_budget)?;
        let root_record: RootRecord = snapshot.root_record(Scope::Exact)?;
        let root_digest = root_record.digest();
        let manifest =
            RamSnapshotManifest::from_region_pages(root_record.clone(), region_page_refs)?;
        let encoded_manifest = manifest.encode()?;
        let manifest_id = ContentId::for_bytes(
            ObjectKind::ExactManifest,
            RAM_MANIFEST_SCHEMA_VERSION,
            &encoded_manifest,
        );

        if !self.backend.contains(manifest_id)? {
            let handle = BlobHandle::from_bytes(encoded_manifest);
            self.backend.put_if_absent(manifest_id, &handle)?;
        }

        Ok(PersistedRamSnapshot {
            manifest_id,
            root_record,
            root_digest,
            manifest,
            summary,
        })
    }
}
