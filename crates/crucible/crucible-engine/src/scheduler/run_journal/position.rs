//! Compact `JournalPosition` capture coordinates and `Send + Sync` reader handles.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::RunJournalError;
use super::digest::{CausalPrefixDigest, EntryPrefixDigest, SegmentChainDigest};
use super::segment::{RunJournalSegmentRef, RunJournalSegmentStore, decode_segment};
use crate::scheduler::SchedulerEventLogEntry;
use crate::{ContentHash, EventLogOffset};

/// Serializable position of a Run Journal at a checkpoint, pause, or fork boundary.
///
/// Captures carry the sealed segment references by unified `ContentId` and at
/// most one open tail (`<= 8 MiB`) by value. Because checkpoint, pause, and fork
/// never force a seal, restoring or forking from a `JournalPosition` reproduces
/// the exact same segment boundaries and identities as an uninterrupted run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalPosition {
    /// Running O(1) entry-prefix digest across all entries (sealed + open tail).
    pub entry_prefix: EntryPrefixDigest,
    /// Running O(1) causal digest across causal entries (sealed + open tail).
    pub causal_prefix: CausalPrefixDigest,
    /// Running evidence chain hash across sealed segments only.
    pub segment_chain: SegmentChainDigest,
    /// Hash-only per-append offset projection.
    pub offset: EventLogOffset,
    /// Ordered references to every immutable sealed segment preceding the open tail.
    pub sealed_segments: Vec<RunJournalSegmentRef>,
    /// Open unsealed tail entries carried by value (empty when sealed at stop).
    pub open_tail: Vec<SchedulerEventLogEntry>,
    /// Starting dense sequence number for this journal (0 for a fresh run).
    pub base_sequence: u64,
}

impl JournalPosition {
    /// Returns the total entry count covered by this position.
    #[must_use]
    pub const fn entry_count(&self) -> u64 {
        self.entry_prefix.entry_count()
    }

    /// Returns the entry-prefix digest at this position.
    #[must_use]
    pub const fn entry_prefix_digest(&self) -> ContentHash {
        self.entry_prefix.digest()
    }

    /// Returns the causal-prefix digest at this position.
    #[must_use]
    pub const fn causal_digest(&self) -> ContentHash {
        self.causal_prefix.digest()
    }

    /// Returns a compact hash-only position dropping the open tail entries.
    #[must_use]
    pub fn without_open_tail(&self) -> Self {
        Self {
            open_tail: Vec::new(),
            ..self.clone()
        }
    }
}

/// Shared, cheap-to-clone `Send + Sync` read handle onto one Run Journal snapshot.
///
/// Drivers, observers, session hubs, debuggers, and finding runners consume
/// `RunJournalHandle` without blocking the scheduler writer or holding a second
/// full-log copy in memory.
#[derive(Clone)]
pub struct RunJournalHandle {
    entry_prefix: EntryPrefixDigest,
    causal_prefix: CausalPrefixDigest,
    segment_chain: SegmentChainDigest,
    offset: EventLogOffset,
    base_sequence: u64,
    sealed_segments: Arc<[RunJournalSegmentRef]>,
    open_tail: Arc<[SchedulerEventLogEntry]>,
    store: Arc<dyn RunJournalSegmentStore>,
}

impl std::fmt::Debug for RunJournalHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunJournalHandle")
            .field("entry_count", &self.entry_prefix.entry_count())
            .field("causal_count", &self.causal_prefix.causal_count())
            .field("sealed_segments", &self.sealed_segments.len())
            .field("open_tail_len", &self.open_tail.len())
            .finish()
    }
}

impl RunJournalHandle {
    pub(super) fn from_position(
        position: JournalPosition,
        store: Arc<dyn RunJournalSegmentStore>,
    ) -> Self {
        Self {
            entry_prefix: position.entry_prefix,
            causal_prefix: position.causal_prefix,
            segment_chain: position.segment_chain,
            offset: position.offset,
            base_sequence: position.base_sequence,
            sealed_segments: Arc::from(position.sealed_segments),
            open_tail: Arc::from(position.open_tail),
            store,
        }
    }

    /// Returns the total entry count visible through this handle.
    #[must_use]
    pub const fn entry_count(&self) -> u64 {
        self.entry_prefix.entry_count()
    }

    /// Returns the running entry-prefix digest.
    #[must_use]
    pub const fn entry_prefix(&self) -> EntryPrefixDigest {
        self.entry_prefix
    }

    /// Returns the running causal-prefix digest.
    #[must_use]
    pub const fn causal_prefix(&self) -> CausalPrefixDigest {
        self.causal_prefix
    }

    /// Returns the sealed segment chain digest.
    #[must_use]
    pub const fn segment_chain(&self) -> SegmentChainDigest {
        self.segment_chain
    }

    /// Returns the hash-only per-append offset projection.
    #[must_use]
    pub const fn offset(&self) -> EventLogOffset {
        self.offset
    }

    /// Returns the immutable slice of sealed segment references.
    #[must_use]
    pub fn sealed_segments(&self) -> &[RunJournalSegmentRef] {
        &self.sealed_segments
    }

    /// Returns the immutable slice of currently unsealed open-tail entries.
    #[must_use]
    pub fn open_tail(&self) -> &[SchedulerEventLogEntry] {
        &self.open_tail
    }

    /// Captures a serializable [`JournalPosition`] from this handle.
    #[must_use]
    pub fn position(&self) -> JournalPosition {
        JournalPosition {
            entry_prefix: self.entry_prefix,
            causal_prefix: self.causal_prefix,
            segment_chain: self.segment_chain,
            offset: self.offset,
            sealed_segments: self.sealed_segments.to_vec(),
            open_tail: self.open_tail.to_vec(),
            base_sequence: self.base_sequence,
        }
    }

    /// Streams every entry (sealed segments first, then open tail) without
    /// materializing the full log in memory.
    ///
    /// # Errors
    ///
    /// Returns [`RunJournalError`] if any sealed segment is missing or fails
    /// content-identity authentication.
    pub fn visit_entries<F>(&self, mut visitor: F) -> Result<(), RunJournalError>
    where
        F: FnMut(&SchedulerEventLogEntry),
    {
        for segment in self.sealed_segments.iter() {
            let bytes = self.store.get_segment(segment.id)?;
            let entries = decode_segment(segment.id, &bytes)?;
            for entry in &entries {
                visitor(entry);
            }
        }
        for entry in self.open_tail.iter() {
            visitor(entry);
        }
        Ok(())
    }

    /// Returns at most the newest `limit` entries without loading unrelated segments.
    ///
    /// # Errors
    ///
    /// Returns [`RunJournalError`] if a needed sealed segment is missing or corrupt.
    pub fn tail_window(
        &self,
        limit: usize,
    ) -> Result<Vec<SchedulerEventLogEntry>, RunJournalError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        if self.open_tail.len() >= limit {
            let start = self.open_tail.len() - limit;
            return Ok(self.open_tail[start..].to_vec());
        }
        let mut needed = limit - self.open_tail.len();
        let mut chunks: Vec<Vec<SchedulerEventLogEntry>> = Vec::new();
        for segment in self.sealed_segments.iter().rev() {
            let bytes = self.store.get_segment(segment.id)?;
            let entries = decode_segment(segment.id, &bytes)?;
            if entries.len() >= needed {
                let start = entries.len() - needed;
                chunks.push(entries[start..].to_vec());
                needed = 0;
                break;
            }
            needed -= entries.len();
            chunks.push(entries);
        }
        let mut out = Vec::with_capacity(limit.saturating_sub(needed));
        for chunk in chunks.into_iter().rev() {
            out.extend(chunk);
        }
        out.extend(self.open_tail.iter().cloned());
        Ok(out)
    }
}
