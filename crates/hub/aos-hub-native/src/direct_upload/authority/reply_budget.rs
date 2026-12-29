//! Sizes advertised hybrid batches against execution waves and private replies.
//!
//! External placements carry complete read and write authority snapshots. A
//! small public Begin request can therefore produce a much larger private
//! reply. Discovery accounts for those snapshots and admits at most one Native
//! authority execution wave within each fixed foreground budget.
//!
//! Inline batches are sized separately against the inline control bound: an
//! InlineAuthorize reply carries each item's admission and one signed
//! permission per placement.

use super::*;

// Leave room for the signed context and batch bookkeeping. The per-item
// allowance covers both copies of the bounded owner/path declaration, session
// identity, counters, and authorization fields. Placement snapshots and their
// public status projections are counted separately from actual resolved data.
const ENVELOPE_RESERVE_BYTES: usize = 32 * 1024;
const ITEM_METADATA_RESERVE_BYTES: usize = 8 * 1024;

// A later object's final key can contain a 1024-byte path with JSON escapes,
// whereas discovery resolves only a short probe path under the same prefix.
const PLACEMENT_PATH_RESERVE_BYTES: usize = 2 * 1024;

// One signed inline permission: identities, digests, a condition ETag of up
// to 1 KiB with JSON escapes, and its signature.
const INLINE_PERMISSION_RESERVE_BYTES: usize = 4 * 1024;

// One PublishInlineBatch runs InlineAuthorize, every placement's guarded
// conditional PUT, and InlineCommit inside a single 30-second foreground
// budget. Capping advertised batches at 48 items keeps all three phases well
// inside that deadline even under concurrent bulk load.
const MAX_INLINE_FOREGROUND_ITEMS: usize = 48;

#[derive(Default)]
pub(super) struct ReplyBudget {
    placement_bytes: usize,
    placements: usize,
}

impl ReplyBudget {
    pub(super) fn include(&mut self, placement: &DirectPlacement, deployment: &str) -> Result<()> {
        let private_bytes = encode_direct_control(placement)?.len();
        let public_bytes = encode_direct_control(&placement.public_ref(deployment)?)?.len();
        self.placement_bytes = self
            .placement_bytes
            .checked_add(private_bytes)
            .and_then(|bytes| bytes.checked_add(public_bytes))
            .and_then(|bytes| bytes.checked_add(PLACEMENT_PATH_RESERVE_BYTES))
            .context("direct reply placement budget overflow")?;
        self.placements += 1;
        Ok(())
    }

    pub(super) fn maximum_items(&self) -> Result<u32> {
        let item_bytes = self
            .placement_bytes
            .checked_add(ITEM_METADATA_RESERVE_BYTES)
            .context("direct reply item budget overflow")?;
        let count = (MAX_DIRECT_LOGICAL_CONTROL_BYTES - ENVELOPE_RESERVE_BYTES) / item_bytes;
        ensure!(count > 0, "direct placement reply exceeds control budget");
        Ok(count
            .min(MAX_DIRECT_BATCH_ITEMS)
            .min(aos_hub_service::direct_upload::MAX_AUTHORITY_ITEM_CONCURRENCY) as u32)
    }

    /// Returns the inline items whose InlineAuthorize reply fits the inline bound.
    ///
    /// Zero means even one item cannot be answered, so inline publication is
    /// not advertised.
    pub(super) fn maximum_inline_items(&self) -> Result<usize> {
        let permission_bytes = self
            .placements
            .checked_mul(INLINE_PERMISSION_RESERVE_BYTES)
            .context("direct inline permission budget overflow")?;
        let item_bytes = self
            .placement_bytes
            .checked_add(permission_bytes)
            .and_then(|bytes| bytes.checked_add(ITEM_METADATA_RESERVE_BYTES))
            .context("direct inline item budget overflow")?;
        let count = (MAX_DIRECT_INLINE_CONTROL_BYTES - ENVELOPE_RESERVE_BYTES) / item_bytes;
        Ok(count
            .min(MAX_DIRECT_INLINE_ITEMS)
            .min(MAX_INLINE_FOREGROUND_ITEMS))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maximum_items_reaches_authority_concurrency_for_single_placement_and_shrinks_for_large() {
        let typical_single = ReplyBudget {
            placement_bytes: 4 * 1024,
            placements: 1,
        };
        assert_eq!(
            typical_single.maximum_items().unwrap(),
            aos_hub_service::direct_upload::MAX_AUTHORITY_ITEM_CONCURRENCY as u32
        );
        assert_eq!(typical_single.maximum_items().unwrap(), 32);

        let multi_large = ReplyBudget {
            placement_bytes: 24 * 1024,
            placements: 4,
        };
        let items = multi_large.maximum_items().unwrap() as usize;
        assert!(
            items > 0 && items < aos_hub_service::direct_upload::MAX_AUTHORITY_ITEM_CONCURRENCY
        );

        let oversized = ReplyBudget {
            placement_bytes: MAX_DIRECT_LOGICAL_CONTROL_BYTES,
            placements: 1,
        };
        assert!(oversized.maximum_items().is_err());
    }

    #[test]
    fn inline_items_shrink_with_placement_snapshots_and_may_vanish() {
        let small = ReplyBudget {
            placement_bytes: 1024,
            placements: 1,
        };
        assert_eq!(
            small.maximum_inline_items().unwrap(),
            MAX_INLINE_FOREGROUND_ITEMS
        );

        let large = ReplyBudget {
            placement_bytes: 256 * 1024,
            placements: 8,
        };
        let items = large.maximum_inline_items().unwrap();
        assert!(items > 0 && items < MAX_INLINE_FOREGROUND_ITEMS);

        let oversized = ReplyBudget {
            placement_bytes: MAX_DIRECT_INLINE_CONTROL_BYTES,
            placements: 1,
        };
        assert_eq!(oversized.maximum_inline_items().unwrap(), 0);
    }
}
