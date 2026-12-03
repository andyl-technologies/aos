//! Canonical big-endian wire codec for [`RamSnapshotManifest`].
//!
//! Wire format:
//! ```text
//! "CRUCRM01"
//! version: u32 (= 1)
//! root_record_len: u32 | root_record_bytes
//! palette_count: u32   | (page_digest: [u8; 32] | content_id: [u8; 37])*
//! region_count: u32    | (run_count: u32 | (palette_index: u32 | page_count: u64)*)*
//! ```

use crucible_ram::{Geometry, Limits, PageDigest, RootRecord, Scope};

use crate::content_store::ContentId;
use crate::decode_budget::DecodeBudget;
use crate::ram::manifest::{PageBlobRef, PageRun, RamSnapshotManifest, RegionPageTable};
use crate::ram::{RAM_MANIFEST_SCHEMA_VERSION, RamStoreError};

const MANIFEST_MAGIC: &[u8; 8] = b"CRUCRM01";
const PALETTE_ENTRY_BYTES: usize = 32 + 37;
const RUN_ENTRY_BYTES: usize = 4 + 8;

/// Encodes `manifest` into its canonical big-endian wire representation.
pub(crate) fn encode_manifest(manifest: &RamSnapshotManifest) -> Result<Vec<u8>, RamStoreError> {
    let root_bytes = manifest.root_record().encode();
    let root_len = u32::try_from(root_bytes.len()).map_err(|_| RamStoreError::InvalidManifest {
        reason: "encoded root record exceeds u32 length",
    })?;
    let palette_count =
        u32::try_from(manifest.palette().len()).map_err(|_| RamStoreError::InvalidManifest {
            reason: "palette length exceeds u32 count",
        })?;
    let region_count =
        u32::try_from(manifest.regions().len()).map_err(|_| RamStoreError::InvalidManifest {
            reason: "region count exceeds u32",
        })?;

    let total_runs: usize = manifest
        .regions()
        .iter()
        .map(|region| region.runs().len())
        .sum();
    let estimated = 8
        + 4
        + 4
        + root_bytes.len()
        + 4
        + manifest.palette().len().saturating_mul(PALETTE_ENTRY_BYTES)
        + 4
        + manifest.regions().len().saturating_mul(4)
        + total_runs.saturating_mul(RUN_ENTRY_BYTES);

    let mut out = Vec::with_capacity(estimated);
    out.extend_from_slice(MANIFEST_MAGIC);
    out.extend_from_slice(&RAM_MANIFEST_SCHEMA_VERSION.to_be_bytes());
    out.extend_from_slice(&root_len.to_be_bytes());
    out.extend_from_slice(&root_bytes);
    out.extend_from_slice(&palette_count.to_be_bytes());

    for entry in manifest.palette() {
        out.extend_from_slice(entry.page_digest.as_bytes());
        out.extend_from_slice(&entry.content_id.to_fixed_bytes());
    }

    out.extend_from_slice(&region_count.to_be_bytes());
    for region in manifest.regions() {
        let run_count =
            u32::try_from(region.runs().len()).map_err(|_| RamStoreError::InvalidManifest {
                reason: "region run count exceeds u32",
            })?;
        out.extend_from_slice(&run_count.to_be_bytes());
        for run in region.runs() {
            out.extend_from_slice(&run.palette_index.to_be_bytes());
            out.extend_from_slice(&run.page_count.to_be_bytes());
        }
    }

    Ok(out)
}

/// Decodes a canonical manifest whose raw byte length has already been charged
/// against `budget`.
pub(crate) fn decode_manifest_charged(
    bytes: &[u8],
    limits: Limits,
    budget: &mut DecodeBudget,
) -> Result<RamSnapshotManifest, RamStoreError> {
    budget.enter_depth()?;
    let result = decode_manifest_body(bytes, limits, budget);
    budget.leave_depth();
    result
}

fn decode_manifest_body(
    bytes: &[u8],
    limits: Limits,
    budget: &mut DecodeBudget,
) -> Result<RamSnapshotManifest, RamStoreError> {
    let mut cursor = SliceReader::new(bytes);

    let magic = cursor.take(8)?;
    if magic != MANIFEST_MAGIC {
        return Err(RamStoreError::InvalidManifest {
            reason: "unrecognized RAM manifest magic",
        });
    }

    let version = cursor.u32()?;
    if version != RAM_MANIFEST_SCHEMA_VERSION {
        return Err(RamStoreError::InvalidManifest {
            reason: "unsupported RAM manifest version",
        });
    }

    let root_len = cursor.u32()? as usize;
    let root_bytes = cursor.take(root_len)?;
    budget.charge_items(1)?;
    let root_record = RootRecord::decode(root_bytes, limits)?;
    if root_record.scope() != Scope::Exact {
        return Err(RamStoreError::InvalidManifest {
            reason: "RAM snapshot manifest root record must have Scope::Exact",
        });
    }

    let palette_count = cursor.u32()? as usize;
    cursor.require_remaining(palette_count, PALETTE_ENTRY_BYTES)?;
    budget.charge_items(palette_count as u64)?;

    let mut palette = Vec::with_capacity(palette_count);
    let mut prev_digest: Option<PageDigest> = None;
    for _ in 0..palette_count {
        let digest_bytes = cursor.take_array::<32>()?;
        let page_digest = PageDigest::from_bytes(digest_bytes);
        if prev_digest.is_some_and(|prev| prev >= page_digest) {
            return Err(RamStoreError::InvalidManifest {
                reason: "manifest palette is not strictly sorted by page digest",
            });
        }
        prev_digest = Some(page_digest);

        let id_bytes = cursor.take_array::<37>()?;
        let content_id =
            ContentId::from_fixed_bytes(&id_bytes).ok_or(RamStoreError::InvalidManifest {
                reason: "malformed content id in manifest palette",
            })?;
        palette.push(PageBlobRef::new(page_digest, content_id)?);
    }

    let region_count = cursor.u32()? as usize;
    let descriptors = root_record.topology().regions();
    if region_count != descriptors.len() {
        return Err(RamStoreError::InvalidManifest {
            reason: "manifest region count does not match root record topology",
        });
    }

    let mut referenced = vec![false; palette_count];
    let mut regions = Vec::with_capacity(region_count);

    for descriptor in descriptors {
        budget.enter_depth()?;
        let region_result = decode_region_table(
            &mut cursor,
            descriptor.id(),
            descriptor.geometry(),
            palette_count,
            &mut referenced,
            budget,
        );
        budget.leave_depth();
        regions.push(region_result?);
    }

    if !cursor.is_empty() {
        return Err(RamStoreError::InvalidManifest {
            reason: "trailing bytes after RAM snapshot manifest",
        });
    }
    if referenced.iter().any(|used| !*used) {
        return Err(RamStoreError::InvalidManifest {
            reason: "manifest palette contains unreferenced page entries",
        });
    }

    Ok(RamSnapshotManifest::from_decoded(
        root_record,
        palette,
        regions,
    ))
}

fn decode_region_table(
    cursor: &mut SliceReader<'_>,
    region_id: &str,
    geometry: Geometry,
    palette_count: usize,
    referenced: &mut [bool],
    budget: &mut DecodeBudget,
) -> Result<RegionPageTable, RamStoreError> {
    budget.charge_items(1)?;
    let run_count = cursor.u32()? as usize;
    cursor.require_remaining(run_count, RUN_ENTRY_BYTES)?;
    budget.charge_items(run_count as u64)?;

    let mut runs = Vec::with_capacity(run_count);
    for _ in 0..run_count {
        let palette_index = cursor.u32()?;
        let page_count = cursor.u64()?;
        if let Some(slot) = referenced.get_mut(palette_index as usize) {
            *slot = true;
        }
        runs.push(PageRun {
            palette_index,
            page_count,
        });
    }

    RegionPageTable::from_runs(region_id.to_owned(), geometry, runs, palette_count)
}

struct SliceReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> SliceReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }

    const fn is_empty(&self) -> bool {
        self.offset == self.bytes.len()
    }

    fn require_remaining(&self, count: usize, item_bytes: usize) -> Result<(), RamStoreError> {
        let required = count
            .checked_mul(item_bytes)
            .ok_or(RamStoreError::InvalidManifest {
                reason: "manifest table byte length overflowed",
            })?;
        if required > self.remaining() {
            return Err(RamStoreError::InvalidManifest {
                reason: "truncated RAM snapshot manifest table",
            });
        }
        Ok(())
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], RamStoreError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(RamStoreError::InvalidManifest {
                reason: "manifest slice offset overflow",
            })?;
        let slice = self
            .bytes
            .get(self.offset..end)
            .ok_or(RamStoreError::InvalidManifest {
                reason: "truncated RAM snapshot manifest",
            })?;
        self.offset = end;
        Ok(slice)
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], RamStoreError> {
        let slice = self.take(N)?;
        let mut array = [0_u8; N];
        array.copy_from_slice(slice);
        Ok(array)
    }

    fn u32(&mut self) -> Result<u32, RamStoreError> {
        Ok(u32::from_be_bytes(self.take_array::<4>()?))
    }

    fn u64(&mut self) -> Result<u64, RamStoreError> {
        Ok(u64::from_be_bytes(self.take_array::<8>()?))
    }
}
