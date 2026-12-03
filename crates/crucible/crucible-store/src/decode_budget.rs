//! Lightweight allocation and streaming-read bounds for content-store decoding.
//!
//! [`DecodeBudget`] bounds total bytes, decoded item counts, and structural
//! nesting depth across CBOR, snapshot, content-envelope, and packed-index
//! decode paths so malformed or adversarial inputs fail closed before
//! exhausting host RAM.

use std::io::{self, Read};

use thiserror::Error;

/// Default byte ceiling for decoding a single canonical content envelope (64 MiB).
pub const DEFAULT_ENVELOPE_DECODE_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Default item ceiling for decoding a single canonical content envelope.
pub const DEFAULT_ENVELOPE_DECODE_MAX_ITEMS: u64 = 65_536;

/// Default nesting depth ceiling for canonical content envelopes.
pub const DEFAULT_ENVELOPE_DECODE_MAX_DEPTH: u32 = 16;

/// Default byte ceiling for decoding one packed B-tree index page or manifest (16 MiB).
pub const DEFAULT_INDEX_DECODE_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Default item ceiling for decoding one packed B-tree index page or manifest.
pub const DEFAULT_INDEX_DECODE_MAX_ITEMS: u64 = 65_536;

/// Default nesting depth ceiling for packed B-tree traversal.
pub const DEFAULT_INDEX_DECODE_MAX_DEPTH: u32 = 16;

/// Default byte ceiling for streaming CBOR or snapshot decodes (32 MiB).
pub const DEFAULT_SNAPSHOT_DECODE_MAX_BYTES: u64 = 32 * 1024 * 1024;

/// Default item ceiling for streaming CBOR or snapshot decodes.
pub const DEFAULT_SNAPSHOT_DECODE_MAX_ITEMS: u64 = 262_144;

/// Default nesting depth ceiling for streaming CBOR or snapshot decodes.
pub const DEFAULT_SNAPSHOT_DECODE_MAX_DEPTH: u32 = 32;

/// Failure returned when a decode operation would exceed its [`DecodeBudget`].
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum DecodeBudgetError {
    /// Decoded or streamed bytes exceeded `limit`.
    #[error(
        "decode byte budget exceeded: requested {requested} B with {consumed}/{limit} B consumed"
    )]
    ByteLimitExceeded {
        /// Bytes requested by the failing charge.
        requested: u64,
        /// Bytes already consumed before this charge.
        consumed: u64,
        /// Configured byte ceiling.
        limit: u64,
    },
    /// Decoded items (entries, children, fields, or nodes) exceeded `limit`.
    #[error(
        "decode item budget exceeded: requested {requested} items with {consumed}/{limit} consumed"
    )]
    ItemLimitExceeded {
        /// Items requested by the failing charge.
        requested: u64,
        /// Items already consumed before this charge.
        consumed: u64,
        /// Configured item ceiling.
        limit: u64,
    },
    /// Nesting depth exceeded `limit`.
    #[error("decode depth budget exceeded: depth {depth} exceeds limit {limit}")]
    DepthLimitExceeded {
        /// Nesting depth attempted.
        depth: u32,
        /// Configured depth ceiling.
        limit: u32,
    },
    /// Byte or item accounting overflowed `u64` / `u32`.
    #[error("decode budget accounting overflowed")]
    Overflow,
}

/// Stateful byte, item, and nesting-depth budget for bounded decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeBudget {
    max_bytes: u64,
    consumed_bytes: u64,
    max_items: u64,
    consumed_items: u64,
    max_depth: u32,
    current_depth: u32,
}

impl DecodeBudget {
    /// Creates a new decode budget with explicit byte, item, and depth limits.
    #[must_use]
    pub const fn new(max_bytes: u64, max_items: u64, max_depth: u32) -> Self {
        Self {
            max_bytes,
            consumed_bytes: 0,
            max_items,
            consumed_items: 0,
            max_depth,
            current_depth: 0,
        }
    }

    /// Returns the standard budget for decoding one canonical content envelope.
    #[must_use]
    pub const fn for_content_envelope() -> Self {
        Self::new(
            DEFAULT_ENVELOPE_DECODE_MAX_BYTES,
            DEFAULT_ENVELOPE_DECODE_MAX_ITEMS,
            DEFAULT_ENVELOPE_DECODE_MAX_DEPTH,
        )
    }

    /// Returns the standard budget for packed B-tree index pages and manifests.
    #[must_use]
    pub const fn for_packed_index() -> Self {
        Self::new(
            DEFAULT_INDEX_DECODE_MAX_BYTES,
            DEFAULT_INDEX_DECODE_MAX_ITEMS,
            DEFAULT_INDEX_DECODE_MAX_DEPTH,
        )
    }

    /// Returns the standard budget for streaming CBOR and snapshot decoding.
    #[must_use]
    pub const fn for_cbor_snapshot() -> Self {
        Self::new(
            DEFAULT_SNAPSHOT_DECODE_MAX_BYTES,
            DEFAULT_SNAPSHOT_DECODE_MAX_ITEMS,
            DEFAULT_SNAPSHOT_DECODE_MAX_DEPTH,
        )
    }

    /// Charges `bytes` against the byte ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeBudgetError::ByteLimitExceeded`] if the cumulative total
    /// would exceed `max_bytes`, or [`DecodeBudgetError::Overflow`] on overflow.
    pub fn charge_bytes(&mut self, bytes: u64) -> Result<(), DecodeBudgetError> {
        let next = self
            .consumed_bytes
            .checked_add(bytes)
            .ok_or(DecodeBudgetError::Overflow)?;
        if next > self.max_bytes {
            return Err(DecodeBudgetError::ByteLimitExceeded {
                requested: bytes,
                consumed: self.consumed_bytes,
                limit: self.max_bytes,
            });
        }
        self.consumed_bytes = next;
        Ok(())
    }

    /// Charges `items` against the decoded item ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeBudgetError::ItemLimitExceeded`] if the cumulative total
    /// would exceed `max_items`, or [`DecodeBudgetError::Overflow`] on overflow.
    pub fn charge_items(&mut self, items: u64) -> Result<(), DecodeBudgetError> {
        let next = self
            .consumed_items
            .checked_add(items)
            .ok_or(DecodeBudgetError::Overflow)?;
        if next > self.max_items {
            return Err(DecodeBudgetError::ItemLimitExceeded {
                requested: items,
                consumed: self.consumed_items,
                limit: self.max_items,
            });
        }
        self.consumed_items = next;
        Ok(())
    }

    /// Enters one nested decode scope, failing closed when `max_depth` is exceeded.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeBudgetError::DepthLimitExceeded`] if entering would
    /// exceed `max_depth`, or [`DecodeBudgetError::Overflow`] on overflow.
    pub fn enter_depth(&mut self) -> Result<(), DecodeBudgetError> {
        let next = self
            .current_depth
            .checked_add(1)
            .ok_or(DecodeBudgetError::Overflow)?;
        if next > self.max_depth {
            return Err(DecodeBudgetError::DepthLimitExceeded {
                depth: next,
                limit: self.max_depth,
            });
        }
        self.current_depth = next;
        Ok(())
    }

    /// Leaves one nested decode scope.
    pub const fn leave_depth(&mut self) {
        self.current_depth = self.current_depth.saturating_sub(1);
    }

    /// Returns the configured byte ceiling.
    #[must_use]
    pub const fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Returns the total bytes consumed so far.
    #[must_use]
    pub const fn consumed_bytes(&self) -> u64 {
        self.consumed_bytes
    }

    /// Returns the remaining byte allowance.
    #[must_use]
    pub const fn remaining_bytes(&self) -> u64 {
        self.max_bytes.saturating_sub(self.consumed_bytes)
    }

    /// Returns the configured item ceiling.
    #[must_use]
    pub const fn max_items(&self) -> u64 {
        self.max_items
    }

    /// Returns the total items consumed so far.
    #[must_use]
    pub const fn consumed_items(&self) -> u64 {
        self.consumed_items
    }

    /// Returns the remaining item allowance.
    #[must_use]
    pub const fn remaining_items(&self) -> u64 {
        self.max_items.saturating_sub(self.consumed_items)
    }

    /// Returns the current nesting depth.
    #[must_use]
    pub const fn current_depth(&self) -> u32 {
        self.current_depth
    }

    /// Wraps a [`Read`] stream so every byte read is charged to this budget.
    pub fn wrap_reader<R: Read>(&mut self, reader: R) -> BudgetedReader<'_, R> {
        BudgetedReader {
            reader,
            budget: self,
        }
    }
}

/// Streaming [`Read`] adapter that charges every read byte to a [`DecodeBudget`].
///
/// If the underlying stream yields more bytes than remain in the budget,
/// reading fails closed with [`io::ErrorKind::InvalidData`] wrapping
/// [`DecodeBudgetError::ByteLimitExceeded`].
pub struct BudgetedReader<'a, R> {
    reader: R,
    budget: &'a mut DecodeBudget,
}

impl<R: Read> Read for BudgetedReader<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        let remaining = self.budget.remaining_bytes();
        // Read at most `remaining + 1` bytes so we can detect overflow past the
        // exact boundary without buffering unbounded trailing input.
        let probe_limit = remaining
            .checked_add(1)
            .and_then(|limit| usize::try_from(limit).ok())
            .unwrap_or(output.len())
            .min(output.len());
        let read = self.reader.read(&mut output[..probe_limit])?;
        if read == 0 {
            return Ok(0);
        }
        self.budget
            .charge_bytes(read as u64)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(read)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn decode_budget_enforces_bytes_items_and_depth_bounds() {
        let mut budget = DecodeBudget::new(100, 3, 2);
        budget.charge_bytes(40).expect("40 B within budget");
        budget.charge_bytes(60).expect("exact 100 B within budget");
        assert_eq!(budget.remaining_bytes(), 0);
        assert_eq!(
            budget.charge_bytes(1),
            Err(DecodeBudgetError::ByteLimitExceeded {
                requested: 1,
                consumed: 100,
                limit: 100,
            })
        );

        budget.charge_items(2).expect("2 items within budget");
        assert_eq!(
            budget.charge_items(2),
            Err(DecodeBudgetError::ItemLimitExceeded {
                requested: 2,
                consumed: 2,
                limit: 3,
            })
        );
        budget.charge_items(1).expect("exact 3 items within budget");

        budget.enter_depth().expect("depth 1");
        budget.enter_depth().expect("depth 2");
        assert_eq!(
            budget.enter_depth(),
            Err(DecodeBudgetError::DepthLimitExceeded { depth: 3, limit: 2 })
        );
        budget.leave_depth();
        assert_eq!(budget.current_depth(), 1);
    }

    #[test]
    fn budgeted_reader_fails_closed_on_oversized_stream() {
        let exact_payload = vec![0xAB_u8; 64];
        let mut exact_budget = DecodeBudget::new(64, 1, 1);
        let mut exact_out = Vec::new();
        exact_budget
            .wrap_reader(Cursor::new(&exact_payload))
            .read_to_end(&mut exact_out)
            .expect("exact payload fits budget");
        assert_eq!(exact_out, exact_payload);
        assert_eq!(exact_budget.remaining_bytes(), 0);

        let oversized_payload = vec![0xCD_u8; 65];
        let mut tight_budget = DecodeBudget::new(64, 1, 1);
        let mut tight_out = Vec::new();
        let error = tight_budget
            .wrap_reader(Cursor::new(&oversized_payload))
            .read_to_end(&mut tight_out)
            .expect_err("oversized stream must fail closed");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
