//! Ordered, bounded pages of storage-local native documentation projections.
//!
//! Batched documentation inspection verifies up to
//! [`MAX_DOCUMENTATION_INSPECTION_BATCH`] signed documentation artifacts inside
//! one Worker plan and packs their derived search rows into bounded response
//! pages that stay within both [`MAX_DOCUMENTATION_PAGE_BYTES`] and
//! [`MAX_RESULT_BYTES`]:
//!
//! ```json
//! {
//!   "entries": [
//!     {
//!       "item_index": 0,
//!       "document_sha256": "sha256:...",
//!       "search": [],
//!       "total_rows": 0,
//!       "row_cursor": 0,
//!       "complete": true
//!     }
//!   ],
//!   "next_cursor": null
//! }
//! ```
//!
//! Each item is authenticated against its exact signed `NativeArtifactMeta`
//! identity beside object storage. Large documents split cleanly across pages
//! using `(item_index, row_cursor)` without dropping or reordering rows.

use anyhow::{Context as _, Result};
use aos_hub_model::storage::DocumentationInspection;
use serde::{Deserialize, Serialize};

use super::{
    MAX_DOCUMENTATION_INSPECTION_BATCH, MAX_DOCUMENTATION_PAGE_BYTES, MAX_DOCUMENTATION_ROWS,
    MAX_METADATA_BYTES, MAX_RESULT_BYTES, StorageWorkOperation, StorageWorkOutcome,
    StorageWorkPlan, StorageWorkResult,
};

/// One signed documentation artifact requested inside a batch inspection plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageDocumentationItem {
    /// Exact package name from the signed release manifest.
    pub package_name: String,
    /// Exact package version from the signed release manifest.
    pub package_version: String,
    /// Exact platform from the signed release manifest.
    pub platform: String,
    /// Signed immutable NAR and document identity.
    pub artifact: aos_registry_format::manifest::NativeArtifactMeta,
}

/// Exact position within a batched documentation inspection plan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageDocumentationBatchCursor {
    /// Zero-based index into the plan's `items` slice.
    pub item_index: usize,
    /// Zero-based row position within `items[item_index]`'s search rows.
    pub row_cursor: usize,
}

/// One complete or partial search-row slice for an item in a documentation batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageDocumentationBatchEntry {
    /// Zero-based index into the issued plan's `items` slice.
    pub item_index: usize,
    /// Digest of the exact document bytes retained by the signed artifact.
    pub document_sha256: String,
    /// Contiguous search rows starting at `row_cursor`.
    pub search: Vec<aos_module_docs::SearchDocument>,
    /// Total rows in the complete verified projection for this item.
    pub total_rows: usize,
    /// Zero-based index of the first row included in `search`.
    pub row_cursor: usize,
    /// Whether this entry reaches `total_rows` for `item_index`.
    pub complete: bool,
}

/// One bounded response page for [`StorageWorkOperation::InspectDocumentationObjects`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageDocumentationBatchPage {
    /// Contiguous entries starting at the plan's requested cursor.
    pub entries: Vec<StorageDocumentationBatchEntry>,
    /// Next `(item_index, row_cursor)` to request, or `None` when the batch is complete.
    pub next_cursor: Option<StorageDocumentationBatchCursor>,
}

impl StorageDocumentationBatchPage {
    /// Validates contiguous cursor progression, digest binding, and source-byte bounds.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsupported plan, empty or out-of-order entries,
    /// mismatched document digests, invalid pagination cursors, or source-byte
    /// accounting outside the signed artifact bounds.
    pub fn validate(&self, plan: &StorageWorkPlan, source_bytes: u64) -> Result<()> {
        let (items, requested_cursor) = batch_selector(plan)?;
        anyhow::ensure!(
            !self.entries.is_empty(),
            "storage documentation batch page returned no entries"
        );

        let mut expected_item = requested_cursor.item_index;
        let mut expected_row = requested_cursor.row_cursor;
        let mut min_returned_source_bytes = 0_u64;

        for (position, entry) in self.entries.iter().enumerate() {
            anyhow::ensure!(
                entry.item_index == expected_item
                    && entry.item_index < items.len()
                    && entry.row_cursor == expected_row,
                "storage documentation batch entry is out of order or skipped a cursor"
            );
            let item = &items[entry.item_index];
            let row_count = entry.search.len();
            let end_row = entry
                .row_cursor
                .checked_add(row_count)
                .context("documentation batch row cursor overflowed")?;
            let is_complete = end_row == entry.total_rows;
            anyhow::ensure!(
                entry.document_sha256 == item.artifact.document_sha256
                    && entry.total_rows <= MAX_DOCUMENTATION_ROWS
                    && entry.row_cursor <= entry.total_rows
                    && (entry.row_cursor == 0 || entry.row_cursor < entry.total_rows)
                    && end_row <= entry.total_rows
                    && (row_count > 0 || entry.total_rows == 0)
                    && entry.complete == is_complete,
                "storage documentation batch entry disagrees with its signed artifact"
            );
            min_returned_source_bytes = min_returned_source_bytes
                .checked_add(item.artifact.nar_size)
                .context("documentation batch minimum source bytes overflowed")?;

            if is_complete {
                expected_item = expected_item
                    .checked_add(1)
                    .context("documentation batch item cursor overflowed")?;
                expected_row = 0;
            } else {
                // Only the final entry in a page may be incomplete.
                anyhow::ensure!(
                    position + 1 == self.entries.len(),
                    "storage documentation batch placed another item after an incomplete entry"
                );
                expected_row = end_row;
            }
        }

        let expected_next = if expected_item < items.len() {
            Some(StorageDocumentationBatchCursor {
                item_index: expected_item,
                row_cursor: expected_row,
            })
        } else {
            None
        };
        anyhow::ensure!(
            self.next_cursor == expected_next,
            "storage documentation batch continuation cursor is invalid"
        );

        let max_source_bytes =
            items[requested_cursor.item_index..]
                .iter()
                .try_fold(0_u64, |sum, item| {
                    sum.checked_add(item.artifact.nar_size)
                        .and_then(|total| total.checked_add(MAX_METADATA_BYTES as u64))
                        .context("documentation batch maximum source bytes overflowed")
                })?;
        anyhow::ensure!(
            source_bytes >= min_returned_source_bytes && source_bytes <= max_source_bytes,
            "storage documentation batch source byte accounting is outside signed bounds"
        );

        Ok(())
    }
}

/// Packs verified documentation projections starting at the plan cursor into
/// one bounded [`StorageWorkResult`].
///
/// `inspections` must correspond 1-to-1 with `items[cursor.item_index..]`.
/// Rows are packed greedily up to [`MAX_DOCUMENTATION_PAGE_BYTES`] while
/// ensuring the complete serialized [`StorageWorkResult`] never exceeds
/// [`MAX_RESULT_BYTES`].
///
/// # Errors
///
/// Returns an error for an invalid plan selector, mismatched inspection count
/// or digest, an oversized single search row, or byte overflow.
pub fn paged_documentation_result(
    plan: &StorageWorkPlan,
    inspections: &[DocumentationInspection],
    source_bytes: u64,
) -> Result<StorageWorkResult> {
    let (items, requested_cursor) = batch_selector(plan)?;
    let remaining = items.len() - requested_cursor.item_index;
    anyhow::ensure!(
        !inspections.is_empty() && inspections.len() <= remaining,
        "documentation batch omitted requested inspections"
    );

    let mut page = StorageDocumentationBatchPage {
        entries: Vec::new(),
        next_cursor: None,
    };
    let mut used_bytes =
        serde_json::to_vec(&result_for_page(plan, &page, source_bytes))?.len() + 64;
    let payload_budget = MAX_DOCUMENTATION_PAGE_BYTES.min(MAX_RESULT_BYTES.saturating_sub(4096));

    let mut next_item = requested_cursor.item_index;
    let mut next_row = requested_cursor.row_cursor;
    let mut page_filled = false;

    for (offset, inspection) in inspections.iter().enumerate() {
        let item_index = requested_cursor.item_index + offset;
        let item = &items[item_index];
        let total_rows = inspection.search.len();
        let start_row = if offset == 0 {
            requested_cursor.row_cursor
        } else {
            0
        };
        anyhow::ensure!(
            inspection.document_sha256 == item.artifact.document_sha256
                && total_rows <= MAX_DOCUMENTATION_ROWS
                && start_row <= total_rows
                && (start_row == 0 || start_row < total_rows),
            "documentation inspection disagrees with its signed batch item"
        );

        let entry_overhead = 128 + inspection.document_sha256.len();
        if !page.entries.is_empty() && used_bytes.saturating_add(entry_overhead) > payload_budget {
            next_item = item_index;
            next_row = start_row;
            page_filled = true;
            break;
        }

        let mut rows = Vec::new();
        let mut entry_bytes = entry_overhead;
        for row in &inspection.search[start_row..] {
            let row_bytes = serde_json::to_vec(row)?.len().saturating_add(4);
            let candidate_bytes = used_bytes
                .checked_add(entry_bytes)
                .and_then(|total| total.checked_add(row_bytes))
                .context("documentation batch page size overflowed")?;
            if candidate_bytes > payload_budget {
                break;
            }
            rows.push(row.clone());
            entry_bytes = entry_bytes
                .checked_add(row_bytes)
                .context("documentation batch entry size overflowed")?;
        }

        if rows.is_empty() && total_rows > 0 {
            if !page.entries.is_empty() {
                // Defer this item to the next page so it gets a fresh budget.
                next_item = item_index;
                next_row = start_row;
                page_filled = true;
                break;
            }
            anyhow::bail!("documentation row exceeds the batch page budget");
        }

        let end_row = start_row + rows.len();
        let complete = end_row == total_rows;
        page.entries.push(StorageDocumentationBatchEntry {
            item_index,
            document_sha256: inspection.document_sha256.clone(),
            search: rows,
            total_rows,
            row_cursor: start_row,
            complete,
        });
        used_bytes = used_bytes
            .checked_add(entry_bytes)
            .context("documentation batch total byte count overflowed")?;

        if complete {
            next_item = item_index + 1;
            next_row = 0;
        } else {
            next_item = item_index;
            next_row = end_row;
            page_filled = true;
            break;
        }
    }

    anyhow::ensure!(
        inspections.len() == remaining || page_filled,
        "documentation batch omitted requested inspections before filling the page"
    );

    page.next_cursor = (next_item < items.len()).then_some(StorageDocumentationBatchCursor {
        item_index: next_item,
        row_cursor: next_row,
    });

    // Final exact serialized-size guard against MAX_RESULT_BYTES.
    let mut result = result_for_page(plan, &page, source_bytes);
    while serde_json::to_vec(&result)?.len() > MAX_RESULT_BYTES {
        let Some(last) = page.entries.last_mut() else {
            anyhow::bail!("documentation batch result exceeds MAX_RESULT_BYTES");
        };
        if last.search.len() > 1 {
            last.search.pop();
            last.complete = false;
            let end_row = last.row_cursor + last.search.len();
            page.next_cursor = Some(StorageDocumentationBatchCursor {
                item_index: last.item_index,
                row_cursor: end_row,
            });
        } else if page.entries.len() > 1 {
            let popped = page.entries.pop();
            if let Some(popped) = popped {
                page.next_cursor = Some(StorageDocumentationBatchCursor {
                    item_index: popped.item_index,
                    row_cursor: popped.row_cursor,
                });
            }
        } else {
            anyhow::bail!("single documentation row exceeds MAX_RESULT_BYTES");
        }
        result = result_for_page(plan, &page, source_bytes);
    }

    page.validate(plan, source_bytes)?;
    Ok(result)
}

pub(super) fn validate_documentation_selection(
    package_name: &str,
    package_version: &str,
    platform: &str,
    artifact: &aos_registry_format::manifest::NativeArtifactMeta,
) -> bool {
    let valid_selection = [package_name, package_version, platform]
        .iter()
        .all(|value| {
            !value.is_empty() && value.len() <= 255 && !value.chars().any(char::is_control)
        });
    let valid_artifact = artifact.validate().is_ok()
        && artifact.nar_size <= 32 * 1024 * 1024
        && artifact.document_size <= aos_module_docs::MAX_DOCUMENT_BYTES as u64;
    valid_selection && valid_artifact
}

fn batch_selector(
    plan: &StorageWorkPlan,
) -> Result<(&[StorageDocumentationItem], StorageDocumentationBatchCursor)> {
    let StorageWorkOperation::InspectDocumentationObjects { items, cursor } = &plan.operation
    else {
        anyhow::bail!("documentation batch paging requires an inspect_documentation_objects plan");
    };
    anyhow::ensure!(
        !items.is_empty()
            && items.len() <= MAX_DOCUMENTATION_INSPECTION_BATCH
            && cursor.item_index < items.len()
            && cursor.row_cursor <= MAX_DOCUMENTATION_ROWS
            && items.iter().all(|item| {
                validate_documentation_selection(
                    &item.package_name,
                    &item.package_version,
                    &item.platform,
                    &item.artifact,
                )
            }),
        "documentation batch plan has an invalid item list or cursor"
    );
    Ok((items, *cursor))
}

fn result_for_page(
    plan: &StorageWorkPlan,
    page: &StorageDocumentationBatchPage,
    source_bytes: u64,
) -> StorageWorkResult {
    StorageWorkResult {
        versioned_sources: Vec::new(),
        plan_id: plan.plan_id.clone(),
        placement_id: plan.placement_id,
        placement_resource_version: plan.placement_resource_version,
        binding_id: plan.binding_id,
        binding_resource_version: plan.binding_resource_version,
        source_bytes,
        outcome: StorageWorkOutcome::DocumentationObjects { page: page.clone() },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn artifact(tag: char, nar_size: u64) -> aos_registry_format::manifest::NativeArtifactMeta {
        aos_registry_format::manifest::NativeArtifactMeta {
            store_path: format!("/nix/store/{}-docs", tag.to_string().repeat(32)),
            nar_hash: format!("sha256:{}", "a".repeat(64)),
            nar_size,
            document_sha256: format!("sha256:{}", tag.to_string().repeat(64)),
            document_size: 256,
            references: Vec::new(),
        }
    }

    fn sample_item(name: &str, tag: char, nar_size: u64) -> StorageDocumentationItem {
        StorageDocumentationItem {
            package_name: name.into(),
            package_version: "1.0.0".into(),
            platform: "x86_64-linux".into(),
            artifact: artifact(tag, nar_size),
        }
    }

    fn plan(
        items: Vec<StorageDocumentationItem>,
        cursor: StorageDocumentationBatchCursor,
    ) -> StorageWorkPlan {
        StorageWorkPlan {
            version: 1,
            plan_id: "a".repeat(32),
            operation_id: None,
            deployment_id: "doc-batch-test".into(),
            issued_at: 100,
            expires_at: 130,
            placement_id: 1,
            placement_resource_version: 2,
            binding_id: 3,
            binding_resource_version: 4,
            binding_kind: "deployment_r2".into(),
            binding_snapshot_revision: None,
            credential_references: Vec::new(),
            placement_prefix: "tenant".into(),
            operation: StorageWorkOperation::InspectDocumentationObjects { items, cursor },
        }
    }

    fn search_row(id: &str, body_len: usize) -> aos_module_docs::SearchDocument {
        aos_module_docs::SearchDocument {
            key: id.into(),
            kind: "option".into(),
            title: id.into(),
            summary: "x".repeat(body_len),
            terms: std::collections::BTreeMap::from([(id.into(), 1)]),
            owner: None,
            path: None,
        }
    }

    #[test]
    fn packs_multiple_items_into_one_page_and_paginates_large_documents() {
        let items = vec![
            sample_item("pkg-a", '1', 512),
            sample_item("pkg-b", '2', 1024),
            sample_item("pkg-c", '3', 768),
        ];
        let inspections = vec![
            DocumentationInspection {
                document_sha256: items[0].artifact.document_sha256.clone(),
                search: vec![search_row("a.opt1", 100)],
            },
            DocumentationInspection {
                document_sha256: items[1].artifact.document_sha256.clone(),
                search: (0..12)
                    .map(|index| search_row(&format!("b.opt{index}"), 12_000))
                    .collect(),
            },
            DocumentationInspection {
                document_sha256: items[2].artifact.document_sha256.clone(),
                search: Vec::new(),
            },
        ];
        let source_bytes = 512 + 1024 + 768 + 600;

        let mut cursor = StorageDocumentationBatchCursor::default();
        let mut assembled: Vec<Vec<aos_module_docs::SearchDocument>> =
            vec![Vec::new(); items.len()];
        let mut pages = 0;

        loop {
            let p = plan(items.clone(), cursor);
            let result =
                paged_documentation_result(&p, &inspections[cursor.item_index..], source_bytes)
                    .unwrap();
            assert!(serde_json::to_vec(&result).unwrap().len() <= MAX_RESULT_BYTES);
            let StorageWorkOutcome::DocumentationObjects { page } = result.outcome else {
                panic!("expected DocumentationObjects outcome");
            };
            pages += 1;
            for entry in page.entries {
                assembled[entry.item_index].extend(entry.search);
            }
            match page.next_cursor {
                Some(next) => cursor = next,
                None => break,
            }
        }

        assert!(pages >= 2);
        for (expected, actual) in inspections.iter().zip(&assembled) {
            assert_eq!(expected.search, *actual);
        }
    }

    #[test]
    fn validation_rejects_mismatched_digests_reordering_and_bad_source_bounds() {
        let items = vec![
            sample_item("pkg-a", '1', 512),
            sample_item("pkg-b", '2', 1024),
        ];
        let p = plan(items.clone(), StorageDocumentationBatchCursor::default());
        let inspections = vec![
            DocumentationInspection {
                document_sha256: items[0].artifact.document_sha256.clone(),
                search: vec![search_row("a.opt", 32)],
            },
            DocumentationInspection {
                document_sha256: items[1].artifact.document_sha256.clone(),
                search: vec![search_row("b.opt", 32)],
            },
        ];
        let result = paged_documentation_result(&p, &inspections, 2000).unwrap();
        let StorageWorkOutcome::DocumentationObjects { page } = result.outcome else {
            panic!("expected DocumentationObjects");
        };
        assert!(page.validate(&p, 2000).is_ok());

        let mut wrong_digest = page.clone();
        wrong_digest.entries[0].document_sha256 = format!("sha256:{}", "f".repeat(64));
        assert!(wrong_digest.validate(&p, 2000).is_err());

        let mut swapped = page.clone();
        swapped.entries.swap(0, 1);
        assert!(swapped.validate(&p, 2000).is_err());

        // Under-reported and over-reported source bytes must fail closed.
        assert!(page.validate(&p, 100).is_err());
        assert!(
            page.validate(&p, 512 + 1024 + 2 * (MAX_METADATA_BYTES as u64) + 1)
                .is_err()
        );
    }
}
