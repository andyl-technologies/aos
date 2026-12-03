//! Canonical compact RAM snapshot manifests and Merkle region verification.
//!
//! A [`RamSnapshotManifest`] binds a complete [`crucible_ram::RootRecord`]
//! (`Scope::Exact`) to content-addressed 4 KiB [`ObjectKind::RamExtent`] blobs
//! via a sorted unique-page palette and run-length encoded region page tables.
//!
//! Canonicality rules enforced on construction and decode:
//! - `root_record.scope()` must be [`Scope::Exact`].
//! - Palette entries are strictly ascending by `page_digest`, every entry is
//!   referenced by at least one run, and every `content_id` has kind
//!   [`ObjectKind::RamExtent`] and schema version [`RAM_PAGE_SCHEMA_VERSION`].
//! - Regions appear in exact `root_record.topology().regions()` order.
//! - Each region's runs are non-empty, have `page_count >= 1`, coalesce
//!   adjacent runs with identical `palette_index`, and sum exactly to
//!   `region.geometry().page_count()`.

use std::collections::BTreeMap;

use crucible_ram::{
    Geometry, LOGICAL_PAGE_SIZE, Limits, MetadataBudget, PageDigest, RamRootDigest, RamSnapshot,
    RegionTree, RootRecord, Scope,
};

use crate::content_store::{ContentId, ObjectKind};
use crate::decode_budget::DecodeBudget;
use crate::ram::codec::{decode_manifest_charged, encode_manifest};
use crate::ram::{RAM_PAGE_SCHEMA_VERSION, RamStoreError};

/// Content-addressed reference to one immutable 4 KiB logical RAM page blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PageBlobRef {
    /// BLAKE3-256 logical page digest (`crucible.ram.page.v1`).
    pub page_digest: PageDigest,
    /// Domain-separated immutable store identity (`ObjectKind::RamExtent`).
    pub content_id: ContentId,
}

impl PageBlobRef {
    /// Validates and constructs a page reference.
    ///
    /// # Errors
    ///
    /// Returns [`RamStoreError::InvalidManifest`] if `content_id` is not an
    /// [`ObjectKind::RamExtent`] at [`RAM_PAGE_SCHEMA_VERSION`].
    pub fn new(page_digest: PageDigest, content_id: ContentId) -> Result<Self, RamStoreError> {
        if content_id.kind() != ObjectKind::RamExtent
            || content_id.schema_version() != RAM_PAGE_SCHEMA_VERSION
        {
            return Err(RamStoreError::InvalidManifest {
                reason: "page blob reference must use RamExtent schema version 1",
            });
        }
        Ok(Self {
            page_digest,
            content_id,
        })
    }
}

/// One contiguous run of identical pages referencing an entry in the manifest
/// palette.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageRun {
    /// Zero-based index into [`RamSnapshotManifest::palette`].
    pub palette_index: u32,
    /// Number of consecutive logical pages covered by this run (`>= 1`).
    pub page_count: u64,
}

/// Compact run-length encoded page table for one region in a snapshot manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionPageTable {
    region_id: String,
    geometry: Geometry,
    runs: Vec<PageRun>,
    run_starts: Vec<u64>,
}

impl RegionPageTable {
    /// Returns the canonical region identifier.
    #[must_use]
    pub fn region_id(&self) -> &str {
        &self.region_id
    }

    /// Returns the validated logical geometry for this region.
    #[must_use]
    pub const fn geometry(&self) -> Geometry {
        self.geometry
    }

    /// Returns the coalesced page runs covering `0..geometry.page_count()`.
    #[must_use]
    pub fn runs(&self) -> &[PageRun] {
        &self.runs
    }

    /// Looks up the palette entry covering `page_index` in `O(log runs)` time.
    ///
    /// # Errors
    ///
    /// Returns [`RamStoreError::Ram`] (`OutOfRange`) if `page_index` exceeds
    /// the region's page count, or [`RamStoreError::InvalidManifest`] if the
    /// palette index is out of bounds.
    pub fn lookup(
        &self,
        page_index: u64,
        palette: &[PageBlobRef],
    ) -> Result<PageBlobRef, RamStoreError> {
        self.geometry.valid_length(page_index)?;
        let run_idx = match self.run_starts.binary_search(&page_index) {
            Ok(exact) => exact,
            Err(insert_pos) => insert_pos
                .checked_sub(1)
                .ok_or(RamStoreError::InvalidManifest {
                    reason: "region run table does not start at page 0",
                })?,
        };
        let run = self
            .runs
            .get(run_idx)
            .ok_or(RamStoreError::InvalidManifest {
                reason: "region run table index out of range",
            })?;
        palette
            .get(run.palette_index as usize)
            .copied()
            .ok_or(RamStoreError::InvalidManifest {
                reason: "palette index out of range",
            })
    }

    pub(crate) fn from_runs(
        region_id: String,
        geometry: Geometry,
        runs: Vec<PageRun>,
        palette_len: usize,
    ) -> Result<Self, RamStoreError> {
        if runs.is_empty() {
            return Err(RamStoreError::InvalidManifest {
                reason: "region run table must not be empty",
            });
        }
        let mut run_starts = Vec::with_capacity(runs.len());
        let mut cursor = 0_u64;
        let mut previous_palette: Option<u32> = None;

        for run in &runs {
            if run.page_count == 0 {
                return Err(RamStoreError::InvalidManifest {
                    reason: "region page run must cover at least one page",
                });
            }
            if (run.palette_index as usize) >= palette_len {
                return Err(RamStoreError::InvalidManifest {
                    reason: "region page run references missing palette entry",
                });
            }
            if previous_palette == Some(run.palette_index) {
                return Err(RamStoreError::InvalidManifest {
                    reason: "adjacent region page runs must be coalesced",
                });
            }
            previous_palette = Some(run.palette_index);
            run_starts.push(cursor);
            cursor = cursor
                .checked_add(run.page_count)
                .ok_or(RamStoreError::InvalidManifest {
                    reason: "region page run count overflowed u64",
                })?;
        }

        if cursor != geometry.page_count() {
            return Err(RamStoreError::InvalidManifest {
                reason: "region run table does not match region page count",
            });
        }

        Ok(Self {
            region_id,
            geometry,
            runs,
            run_starts,
        })
    }
}

/// Compact canonical metadata tying a [`RootRecord`] to deduplicated 4 KiB
/// logical RAM page blobs in an [`crate::content_store::ImmutableBlobBackend`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RamSnapshotManifest {
    root_record: RootRecord,
    palette: Vec<PageBlobRef>,
    regions: Vec<RegionPageTable>,
}

impl RamSnapshotManifest {
    pub(crate) const fn from_decoded(
        root_record: RootRecord,
        palette: Vec<PageBlobRef>,
        regions: Vec<RegionPageTable>,
    ) -> Self {
        Self {
            root_record,
            palette,
            regions,
        }
    }

    /// Constructs a canonical manifest from an exact [`RootRecord`] and one
    /// ordered list of [`PageBlobRef`] entries per region in topology order.
    ///
    /// # Errors
    ///
    /// Returns [`RamStoreError::InvalidManifest`] if `root_record` is not
    /// [`Scope::Exact`], if region/page counts mismatch, or if two entries
    /// claim the same [`PageDigest`] with conflicting [`ContentId`]s.
    pub fn from_region_pages(
        root_record: RootRecord,
        region_pages: &[Vec<PageBlobRef>],
    ) -> Result<Self, RamStoreError> {
        if root_record.scope() != Scope::Exact {
            return Err(RamStoreError::InvalidManifest {
                reason: "RAM snapshot manifest requires Scope::Exact root record",
            });
        }
        let descriptors = root_record.topology().regions();
        if region_pages.len() != descriptors.len() {
            return Err(RamStoreError::InvalidManifest {
                reason: "region page tables do not match topology region count",
            });
        }

        // Build canonical palette sorted strictly ascending by PageDigest.
        let mut by_digest: BTreeMap<PageDigest, ContentId> = BTreeMap::new();
        for (descriptor, pages) in descriptors.iter().zip(region_pages) {
            if pages.len() as u64 != descriptor.geometry().page_count() {
                return Err(RamStoreError::InvalidManifest {
                    reason: "region page count does not match geometry",
                });
            }
            for page in pages {
                PageBlobRef::new(page.page_digest, page.content_id)?;
                if let Some(existing) = by_digest.insert(page.page_digest, page.content_id)
                    && existing != page.content_id
                {
                    return Err(RamStoreError::InvalidManifest {
                        reason: "conflicting content id for identical page digest",
                    });
                }
            }
        }

        let palette_len = by_digest.len();
        if palette_len > u32::MAX as usize {
            return Err(RamStoreError::InvalidManifest {
                reason: "manifest palette exceeds u32 index range",
            });
        }

        let mut palette = Vec::with_capacity(palette_len);
        let mut index_by_digest: BTreeMap<PageDigest, u32> = BTreeMap::new();
        for (index, (page_digest, content_id)) in by_digest.into_iter().enumerate() {
            let palette_index =
                u32::try_from(index).map_err(|_| RamStoreError::InvalidManifest {
                    reason: "manifest palette index overflow",
                })?;
            palette.push(PageBlobRef {
                page_digest,
                content_id,
            });
            index_by_digest.insert(page_digest, palette_index);
        }

        let mut regions = Vec::with_capacity(descriptors.len());
        for (descriptor, pages) in descriptors.iter().zip(region_pages) {
            let mut runs: Vec<PageRun> = Vec::new();
            for page in pages {
                let palette_index = *index_by_digest.get(&page.page_digest).ok_or(
                    RamStoreError::InvalidManifest {
                        reason: "page digest missing from canonical palette",
                    },
                )?;
                if let Some(last) = runs.last_mut()
                    && last.palette_index == palette_index
                {
                    last.page_count =
                        last.page_count
                            .checked_add(1)
                            .ok_or(RamStoreError::InvalidManifest {
                                reason: "page run length overflow",
                            })?;
                } else {
                    runs.push(PageRun {
                        palette_index,
                        page_count: 1,
                    });
                }
            }
            regions.push(RegionPageTable::from_runs(
                descriptor.id().to_owned(),
                descriptor.geometry(),
                runs,
                palette.len(),
            )?);
        }

        Ok(Self {
            root_record,
            palette,
            regions,
        })
    }

    /// Returns the committed `crucible-ram` exact root record.
    #[must_use]
    pub const fn root_record(&self) -> &RootRecord {
        &self.root_record
    }

    /// Returns the scoped BLAKE3-256 RAM root commitment.
    #[must_use]
    pub const fn root_digest(&self) -> RamRootDigest {
        self.root_record.digest()
    }

    /// Returns the deduplicated canonical page palette sorted by [`PageDigest`].
    #[must_use]
    pub fn palette(&self) -> &[PageBlobRef] {
        &self.palette
    }

    /// Returns all region page tables in canonical topology order.
    #[must_use]
    pub fn regions(&self) -> &[RegionPageTable] {
        &self.regions
    }

    /// Looks up a region page table by canonical region identifier.
    #[must_use]
    pub fn region(&self, region_id: &str) -> Option<&RegionPageTable> {
        self.regions
            .binary_search_by(|region| region.region_id.as_bytes().cmp(region_id.as_bytes()))
            .ok()
            .map(|idx| &self.regions[idx])
    }

    /// Resolves the [`PageBlobRef`] for `(region_id, page_index)`.
    ///
    /// # Errors
    ///
    /// Returns [`RamStoreError::UnknownRegion`] if the region is absent, or
    /// [`RamStoreError::Ram`] (`OutOfRange`) if `page_index` is out of bounds.
    pub fn page_ref(&self, region_id: &str, page_index: u64) -> Result<PageBlobRef, RamStoreError> {
        let region = self
            .region(region_id)
            .ok_or_else(|| RamStoreError::UnknownRegion {
                region_id: region_id.to_owned(),
            })?;
        region.lookup(page_index, &self.palette)
    }

    /// Encodes this manifest into its canonical big-endian wire representation.
    ///
    /// # Errors
    ///
    /// Returns [`RamStoreError::InvalidManifest`] if any table count exceeds
    /// the wire `u32` range.
    pub fn encode(&self) -> Result<Vec<u8>, RamStoreError> {
        encode_manifest(self)
    }

    /// Decodes a canonical manifest from `bytes`, charging bytes, items, and
    /// nesting depth against `budget`.
    ///
    /// # Errors
    ///
    /// Returns [`RamStoreError::Budget`] if `budget` is exceeded,
    /// [`RamStoreError::Ram`] if the embedded [`RootRecord`] fails validation,
    /// or [`RamStoreError::InvalidManifest`] for framing or canonicality errors.
    pub fn decode_with_budget(
        bytes: &[u8],
        limits: Limits,
        budget: &mut DecodeBudget,
    ) -> Result<Self, RamStoreError> {
        budget.charge_bytes(bytes.len() as u64)?;
        Self::decode_charged(bytes, limits, budget)
    }

    /// Decodes a canonical manifest whose raw byte length has already been
    /// charged to `budget`.
    pub(crate) fn decode_charged(
        bytes: &[u8],
        limits: Limits,
        budget: &mut DecodeBudget,
    ) -> Result<Self, RamStoreError> {
        decode_manifest_charged(bytes, limits, budget)
    }

    /// Reconstructs and authenticates every [`RegionTree`] against the
    /// manifest's [`RootRecord`], returning a verified [`RamSnapshot`].
    ///
    /// Non-zero pages are charged against `decode_budget` before allocation so
    /// a compact run-length manifest cannot trigger unbounded expansion.
    ///
    /// # Errors
    ///
    /// Returns [`RamStoreError::Budget`] if expansion exceeds `decode_budget`,
    /// [`RamStoreError::RegionRootMismatch`] if any reconstructed tree differs
    /// from its `RootRecord` commitment, or [`RamStoreError::Ram`] on metadata
    /// exhaustion.
    pub fn build_verified_snapshot(
        &self,
        metadata_budget: &MetadataBudget,
        decode_budget: &mut DecodeBudget,
    ) -> Result<RamSnapshot, RamStoreError> {
        let zero_page = [0_u8; LOGICAL_PAGE_SIZE as usize];
        let full_zero_digest = PageDigest::hash(&zero_page)?;
        let descriptors = self.root_record.topology().regions();
        let mut trees = Vec::with_capacity(descriptors.len());

        for (descriptor, table) in descriptors.iter().zip(&self.regions) {
            let expected_root = self.root_record.region_root(descriptor.id()).ok_or(
                RamStoreError::InvalidManifest {
                    reason: "exact root record missing region commitment",
                },
            )?;

            let page_count = descriptor.geometry().page_count();
            let last_page_idx = page_count - 1;
            let last_page_len = descriptor.geometry().valid_length(last_page_idx)? as usize;
            let last_zero_digest = if last_page_len == LOGICAL_PAGE_SIZE as usize {
                full_zero_digest
            } else {
                PageDigest::hash(&zero_page[..last_page_len])?
            };

            let mut non_zero_updates: Vec<(u64, PageDigest)> = Vec::new();
            let mut cursor = 0_u64;

            for run in &table.runs {
                let entry = self.palette.get(run.palette_index as usize).ok_or(
                    RamStoreError::InvalidManifest {
                        reason: "palette index out of range during verification",
                    },
                )?;
                let run_end =
                    cursor
                        .checked_add(run.page_count)
                        .ok_or(RamStoreError::InvalidManifest {
                            reason: "region run cursor overflow",
                        })?;

                let covers_only_full_pages = run_end <= last_page_idx;
                if covers_only_full_pages && entry.page_digest == full_zero_digest {
                    cursor = run_end;
                    continue;
                }

                // Count non-zero coordinates in this run and charge the decode
                // budget before allocating update entries.
                let mut non_zero_in_run = 0_u64;
                if entry.page_digest != full_zero_digest {
                    let full_in_run = if run_end > last_page_idx {
                        last_page_idx.saturating_sub(cursor)
                    } else {
                        run.page_count
                    };
                    non_zero_in_run = non_zero_in_run.checked_add(full_in_run).ok_or(
                        RamStoreError::InvalidManifest {
                            reason: "non-zero page count overflow",
                        },
                    )?;
                }
                if run_end > last_page_idx && entry.page_digest != last_zero_digest {
                    non_zero_in_run =
                        non_zero_in_run
                            .checked_add(1)
                            .ok_or(RamStoreError::InvalidManifest {
                                reason: "non-zero page count overflow",
                            })?;
                }

                if non_zero_in_run > 0 {
                    decode_budget.charge_items(non_zero_in_run)?;
                    let reserve = usize::try_from(non_zero_in_run).map_err(|_| {
                        RamStoreError::InvalidManifest {
                            reason: "non-zero update count exceeds addressable memory",
                        }
                    })?;
                    non_zero_updates
                        .try_reserve(reserve)
                        .map_err(crucible_ram::RamError::Allocation)?;
                    for page_index in cursor..run_end {
                        let zero_for_page = if page_index == last_page_idx {
                            last_zero_digest
                        } else {
                            full_zero_digest
                        };
                        if entry.page_digest != zero_for_page {
                            non_zero_updates.push((page_index, entry.page_digest));
                        }
                    }
                }
                cursor = run_end;
            }

            let base_tree = RegionTree::zeroed(descriptor.logical_length(), metadata_budget)?;
            let tree = if non_zero_updates.is_empty() {
                base_tree
            } else {
                base_tree.updated(&non_zero_updates)?
            };

            let observed_root = tree.digest();
            if observed_root != expected_root {
                return Err(RamStoreError::RegionRootMismatch {
                    region_id: descriptor.id().to_owned(),
                    expected: expected_root,
                    observed: observed_root,
                });
            }
            trees.push(tree);
        }

        Ok(RamSnapshot::new(
            self.root_record.topology().clone(),
            trees,
            metadata_budget,
        )?)
    }
}
