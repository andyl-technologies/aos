//! Unified single-writer Run Journal with size-and-stop-only sealing and O(1) digests.
//!
//! Each run owns one [`RunJournal`] writer controlled exclusively by the
//! scheduler. Every other consumer reads through a lightweight `Send + Sync`
//! [`RunJournalHandle`] or references a [`JournalPosition`].
//!
//! Sealing obeys two rules only:
//! 1. Seal the open tail strictly before appending an entry that would push
//!    the canonical segment encoding past the 8 MiB target
//!    ([`RUN_JOURNAL_SEAL_TARGET_BYTES`]).
//! 2. Seal any non-empty open tail at the attempt's modeled stop via
//!    [`RunJournal::seal_at_modeled_stop`].
//!
//! Checkpoint, pause, fork, retention, and materialization never seal; captures
//! carry the open tail (`<= 8 MiB`) by value in [`JournalPosition`], so segment
//! identities (`ContentId(ObjectKind::Trace, 1, _)`) and running digests are
//! invariant to checkpoint, pause, and fork boundaries.

use std::sync::Arc;

use crucible_store::content_store::ContentId;

use crate::scheduler::SchedulerEventLogEntry;
use crate::scheduler::event_codec::{
    scheduler_event_log_empty_prefix, scheduler_event_log_prefix_after_append,
    scheduler_event_log_prefix_for_resume, scheduler_event_log_segment_bytes,
};
use crate::{ContentHash, EventLogOffset};

mod digest;
mod position;
mod segment;
#[cfg(test)]
mod tests;

pub use digest::{CausalPrefixDigest, EntryPrefixDigest, SegmentChainDigest};
pub use position::{JournalPosition, RunJournalHandle};
pub use segment::{
    DEFAULT_MAXIMUM_EVENT_LOG_BYTES, DirectoryRunJournalSegmentStore,
    MAX_RUN_JOURNAL_SEALED_SEGMENTS, MemoryRunJournalSegmentStore, RUN_JOURNAL_SEAL_TARGET_BYTES,
    RUN_JOURNAL_SEGMENT_HARD_MAX_BYTES, RUN_JOURNAL_SEGMENT_SCHEMA_VERSION, RunJournalSegmentRef,
    RunJournalSegmentStore, SealReceipt, decode_segment, encode_segment, segment_content_id,
};
use segment::{encoded_entry_size, encoded_segment_size};

/// Failure while appending, sealing, persisting, or restoring a [`RunJournal`].
#[derive(Debug, thiserror::Error)]
pub enum RunJournalError {
    /// Attempted to encode or decode a segment with zero entries.
    #[error("run journal segment must contain at least one entry")]
    EmptySegment,
    /// Appended or decoded entry violated dense monotonic sequence ordering.
    #[error("run journal expected sequence {expected}, got {actual}")]
    NonDenseSequence {
        /// Expected dense sequence number.
        expected: u64,
        /// Observed sequence number.
        actual: u64,
    },
    /// Sequence or byte accounting overflowed `u64`.
    #[error("run journal sequence or byte counter overflow")]
    SequenceOverflow,
    /// A single entry exceeded the 8 MiB seal target and cannot fit any segment.
    #[error(
        "single run journal entry ({entry_bytes} bytes) exceeds seal target ({seal_target_bytes} bytes)"
    )]
    EntryExceedsSealTarget {
        /// Canonical encoded size of the offending entry.
        entry_bytes: usize,
        /// Configured seal target byte ceiling.
        seal_target_bytes: usize,
    },
    /// Encoded segment exceeded the 16 MiB hard ceiling.
    #[error(
        "run journal segment ({encoded_bytes} bytes) exceeds hard maximum ({maximum_bytes} bytes)"
    )]
    SegmentExceedsHardLimit {
        /// Encoded segment byte length.
        encoded_bytes: usize,
        /// Hard segment ceiling.
        maximum_bytes: usize,
    },
    /// Sealed segment count exceeded the manifest bound (4,095 segments).
    #[error("run journal sealed segment count exceeds maximum ({maximum})")]
    SegmentManifestLimitExceeded {
        /// Maximum sealed segments allowed in one manifest.
        maximum: usize,
    },
    /// Operational event-log byte quota was exhausted.
    #[error(
        "run journal quota exceeded: charged={charged_bytes}, requested={requested_bytes}, max={maximum_bytes}"
    )]
    QuotaExceeded {
        /// Bytes already charged to distinct sealed segments.
        charged_bytes: u64,
        /// Encoded bytes of the new segment.
        requested_bytes: u64,
        /// Configured operational byte ceiling.
        maximum_bytes: u64,
    },
    /// Restored position or tail failed internal consistency checks.
    #[error("invalid run journal position: {reason}")]
    InvalidPosition {
        /// Specific verification failure.
        reason: &'static str,
    },
    /// Canonical segment bytes failed content-identity verification.
    #[error("run journal segment identity mismatch: expected {expected}, actual {actual}")]
    SegmentIdentityMismatch {
        /// Expected unified `ContentId`.
        expected: ContentId,
        /// Actual content identity computed from bytes.
        actual: ContentId,
    },
    /// A referenced sealed segment was absent from the segment store.
    #[error("run journal segment not found: {id}")]
    SegmentNotFound {
        /// Missing segment content identity.
        id: ContentId,
    },
    /// Canonical segment encoding or decoding failed.
    #[error("run journal codec error: {message}")]
    Codec {
        /// Diagnostic error detail.
        message: String,
    },
    /// Underlying segment store I/O or lock error.
    #[error("run journal store error: {message}")]
    Store {
        /// Diagnostic error detail.
        message: String,
    },
}

/// Summary returned by one [`RunJournal::append_entries`] batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunJournalAppendSummary {
    /// Newly sealed segments produced by size roll-over during this append.
    pub sealed_segments: Vec<RunJournalSegmentRef>,
    /// Updated running entry-prefix digest after the batch.
    pub entry_prefix: EntryPrefixDigest,
    /// Updated running causal-prefix digest after the batch.
    pub causal_prefix: CausalPrefixDigest,
    /// Updated hash-only per-append offset projection.
    pub offset: EventLogOffset,
}

/// Single-writer unified event journal for one run.
#[derive(Clone)]
pub struct RunJournal {
    store: Arc<dyn RunJournalSegmentStore>,
    seal_target_bytes: usize,
    base_sequence: u64,
    next_sequence: u64,
    entry_prefix: EntryPrefixDigest,
    causal_prefix: CausalPrefixDigest,
    segment_chain: SegmentChainDigest,
    offset_prefix: ContentHash,
    offset: EventLogOffset,
    sealed_segments: Arc<Vec<RunJournalSegmentRef>>,
    open_tail: crate::chunked_vec::ChunkedVec<SchedulerEventLogEntry, 64>,
    open_tail_encoded_bytes: usize,
}

impl std::fmt::Debug for RunJournal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunJournal")
            .field("base_sequence", &self.base_sequence)
            .field("next_sequence", &self.next_sequence)
            .field("sealed_segments", &self.sealed_segments.len())
            .field("open_tail_len", &self.open_tail.len())
            .field("open_tail_encoded_bytes", &self.open_tail_encoded_bytes)
            .finish()
    }
}

impl RunJournal {
    /// Creates an empty journal backed by an in-memory segment store with the
    /// canonical 8 MiB seal target.
    #[must_use]
    pub fn new() -> Self {
        Self::with_store(Arc::new(MemoryRunJournalSegmentStore::new()))
    }

    /// Creates an empty journal backed by `store` with the canonical 8 MiB seal target.
    #[must_use]
    pub fn with_store(store: Arc<dyn RunJournalSegmentStore>) -> Self {
        Self::with_store_and_seal_target(store, RUN_JOURNAL_SEAL_TARGET_BYTES)
    }

    /// Creates an empty journal with an explicit seal target (clamped to
    /// `1..=RUN_JOURNAL_SEAL_TARGET_BYTES`).
    #[must_use]
    pub fn with_store_and_seal_target(
        store: Arc<dyn RunJournalSegmentStore>,
        seal_target_bytes: usize,
    ) -> Self {
        let prefix = scheduler_event_log_empty_prefix();
        Self {
            store,
            seal_target_bytes: seal_target_bytes.clamp(1, RUN_JOURNAL_SEAL_TARGET_BYTES),
            base_sequence: 0,
            next_sequence: 0,
            entry_prefix: EntryPrefixDigest::empty(),
            causal_prefix: CausalPrefixDigest::empty(),
            segment_chain: SegmentChainDigest::empty(),
            offset_prefix: prefix,
            offset: EventLogOffset::new(prefix, 0, 0),
            sealed_segments: Arc::new(Vec::new()),
            open_tail: crate::chunked_vec::ChunkedVec::new(),
            open_tail_encoded_bytes: 0,
        }
    }

    /// Creates an offset-resumed journal starting at `offset` (used when
    /// resuming from a legacy offset-only continuation without an open tail).
    #[must_use]
    pub fn from_offset(offset: EventLogOffset, store: Arc<dyn RunJournalSegmentStore>) -> Self {
        let offset_prefix = scheduler_event_log_prefix_for_resume(offset);
        Self {
            store,
            seal_target_bytes: RUN_JOURNAL_SEAL_TARGET_BYTES,
            base_sequence: offset.events,
            next_sequence: offset.events,
            entry_prefix: EntryPrefixDigest::from_parts(
                EntryPrefixDigest::empty().digest(),
                offset.events,
            ),
            causal_prefix: CausalPrefixDigest::empty(),
            segment_chain: SegmentChainDigest::empty(),
            offset_prefix,
            offset,
            sealed_segments: Arc::new(Vec::new()),
            open_tail: crate::chunked_vec::ChunkedVec::new(),
            open_tail_encoded_bytes: 0,
        }
    }

    /// Restores or forks a journal from a captured [`JournalPosition`].
    ///
    /// Sealed segments are shared by reference without copying bytes, and the
    /// carried open tail (`<= seal_target_bytes`) is installed verbatim so
    /// subsequent appends seal at the exact same boundaries as an uninterrupted run.
    ///
    /// # Errors
    ///
    /// Returns [`RunJournalError`] when `position` fails sequence, chain, or
    /// open-tail validation.
    pub fn restore_from_position(
        position: JournalPosition,
        store: Arc<dyn RunJournalSegmentStore>,
    ) -> Result<Self, RunJournalError> {
        Self::restore_from_position_with_seal_target(position, store, RUN_JOURNAL_SEAL_TARGET_BYTES)
    }

    /// Restores or forks a journal from `position` using an explicit seal target.
    ///
    /// # Errors
    ///
    /// Returns [`RunJournalError`] when `position` violates dense sequencing,
    /// chain authentication, or open-tail size bounds.
    pub fn restore_from_position_with_seal_target(
        position: JournalPosition,
        store: Arc<dyn RunJournalSegmentStore>,
        seal_target_bytes: usize,
    ) -> Result<Self, RunJournalError> {
        let seal_target_bytes = seal_target_bytes.clamp(1, RUN_JOURNAL_SEAL_TARGET_BYTES);
        if position.sealed_segments.len() > MAX_RUN_JOURNAL_SEALED_SEGMENTS {
            return Err(RunJournalError::SegmentManifestLimitExceeded {
                maximum: MAX_RUN_JOURNAL_SEALED_SEGMENTS,
            });
        }
        let mut expected_sequence = position.base_sequence;
        let mut recomputed_chain = SegmentChainDigest::empty();
        for segment in &position.sealed_segments {
            if segment.first_sequence != expected_sequence || segment.entry_count == 0 {
                return Err(RunJournalError::InvalidPosition {
                    reason: "sealed segment sequence range is not dense",
                });
            }
            expected_sequence = expected_sequence
                .checked_add(segment.entry_count)
                .ok_or(RunJournalError::SequenceOverflow)?;
            recomputed_chain.advance(
                segment.id,
                segment.first_sequence,
                segment.entry_count,
                segment.encoded_bytes,
            );
        }
        if recomputed_chain != position.segment_chain {
            return Err(RunJournalError::InvalidPosition {
                reason: "segment chain digest does not match sealed segment references",
            });
        }

        let open_tail_encoded_bytes = if position.open_tail.is_empty() {
            0
        } else {
            let encoded_len = encoded_segment_size(&position.open_tail)?;
            if encoded_len > seal_target_bytes {
                return Err(RunJournalError::InvalidPosition {
                    reason: "carried open tail exceeds seal target bytes",
                });
            }
            for entry in &position.open_tail {
                if entry.sequence() != expected_sequence {
                    return Err(RunJournalError::NonDenseSequence {
                        expected: expected_sequence,
                        actual: entry.sequence(),
                    });
                }
                expected_sequence = expected_sequence
                    .checked_add(1)
                    .ok_or(RunJournalError::SequenceOverflow)?;
            }
            encoded_len
        };

        let expected_count = expected_sequence
            .checked_sub(position.base_sequence)
            .ok_or(RunJournalError::InvalidPosition {
                reason: "journal sequence regressed below base sequence",
            })?;
        if position.base_sequence == 0 && expected_count != position.entry_prefix.entry_count() {
            return Err(RunJournalError::InvalidPosition {
                reason: "entry-prefix count disagrees with sealed prefix plus open tail",
            });
        }

        let offset_prefix = scheduler_event_log_prefix_for_resume(position.offset);
        Ok(Self {
            store,
            seal_target_bytes,
            base_sequence: position.base_sequence,
            next_sequence: expected_sequence,
            entry_prefix: position.entry_prefix,
            causal_prefix: position.causal_prefix,
            segment_chain: position.segment_chain,
            offset_prefix,
            offset: position.offset,
            sealed_segments: Arc::new(position.sealed_segments),
            open_tail: crate::chunked_vec::ChunkedVec::from_vec(position.open_tail),
            open_tail_encoded_bytes,
        })
    }

    /// Appends a dense batch of entries in O(batch) time.
    ///
    /// Seals the current open tail strictly before an entry that would push the
    /// canonical segment encoding past `seal_target_bytes` (8 MiB by default).
    /// Maintains the running entry-prefix digest, running causal digest, and
    /// hash-only per-append offset chain incrementally.
    ///
    /// # Errors
    ///
    /// Returns [`RunJournalError`] on non-dense sequences, single entries
    /// larger than the seal target, manifest overflow, or storage quota errors.
    pub fn append_entries(
        &mut self,
        entries: &[SchedulerEventLogEntry],
    ) -> Result<RunJournalAppendSummary, RunJournalError> {
        if entries.is_empty() {
            return Ok(RunJournalAppendSummary {
                sealed_segments: Vec::new(),
                entry_prefix: self.entry_prefix,
                causal_prefix: self.causal_prefix,
                offset: self.offset,
            });
        }

        // Validate dense sequencing and single-entry size up front so errors are atomic.
        // Upper bound on the canonical segment envelope around one entry
        // (24-byte magic + map/key/version/sequence/array headers).
        const SINGLE_ENTRY_ENVELOPE_UPPER_BOUND: usize = 96;
        let mut entry_footprints = Vec::with_capacity(entries.len());
        for (offset, entry) in entries.iter().enumerate() {
            let offset_u64 =
                u64::try_from(offset).map_err(|_| RunJournalError::SequenceOverflow)?;
            let expected = self
                .next_sequence
                .checked_add(offset_u64)
                .ok_or(RunJournalError::SequenceOverflow)?;
            if entry.sequence() != expected {
                return Err(RunJournalError::NonDenseSequence {
                    expected,
                    actual: entry.sequence(),
                });
            }
            let footprint = encoded_entry_size(entry)?;
            if footprint.saturating_add(SINGLE_ENTRY_ENVELOPE_UPPER_BOUND) >= self.seal_target_bytes
            {
                let single_bytes = match encode_segment(std::slice::from_ref(entry)) {
                    Ok(encoded) => encoded.len(),
                    Err(RunJournalError::SegmentExceedsHardLimit { encoded_bytes, .. }) => {
                        return Err(RunJournalError::EntryExceedsSealTarget {
                            entry_bytes: encoded_bytes,
                            seal_target_bytes: self.seal_target_bytes,
                        });
                    }
                    Err(other) => return Err(other),
                };
                if single_bytes > self.seal_target_bytes {
                    return Err(RunJournalError::EntryExceedsSealTarget {
                        entry_bytes: single_bytes,
                        seal_target_bytes: self.seal_target_bytes,
                    });
                }
            }
            entry_footprints.push(footprint);
        }

        let mut newly_sealed = Vec::new();
        for (entry, entry_footprint) in entries.iter().zip(entry_footprints) {
            let projected_size = if self.open_tail.is_empty() {
                entry_footprint.saturating_add(SINGLE_ENTRY_ENVELOPE_UPPER_BOUND)
            } else {
                self.open_tail_encoded_bytes.saturating_add(entry_footprint)
            };

            // Before sealing on the fast estimate, confirm with exact encoding when near the target
            // so seal points are an exact pure function of canonical segment bytes.
            if !self.open_tail.is_empty() && projected_size > self.seal_target_bytes {
                let mut probe = self.open_tail.to_vec();
                probe.push(entry.clone());
                let exact_size = encode_segment(&probe)?.len();
                if exact_size > self.seal_target_bytes {
                    let sealed = self.seal_open_tail_inner()?;
                    newly_sealed.push(sealed);
                } else {
                    self.open_tail_encoded_bytes = exact_size;
                    self.open_tail.push(entry.clone());
                    self.entry_prefix.advance(entry);
                    self.causal_prefix.advance(entry);
                    self.next_sequence = self
                        .next_sequence
                        .checked_add(1)
                        .ok_or(RunJournalError::SequenceOverflow)?;
                    continue;
                }
            }

            if self.open_tail.is_empty() {
                self.open_tail_encoded_bytes =
                    entry_footprint.saturating_add(SINGLE_ENTRY_ENVELOPE_UPPER_BOUND);
            } else {
                self.open_tail_encoded_bytes =
                    self.open_tail_encoded_bytes.saturating_add(entry_footprint);
            }
            self.open_tail.push(entry.clone());
            self.entry_prefix.advance(entry);
            self.causal_prefix.advance(entry);
            self.next_sequence = self
                .next_sequence
                .checked_add(1)
                .ok_or(RunJournalError::SequenceOverflow)?;
        }

        // Maintain hash-only per-append EventLogOffset without storing per-append blobs.
        let batch_bytes = scheduler_event_log_segment_bytes(self.offset_prefix, entries);
        let batch_hash = ContentHash::from_bytes(&batch_bytes);
        let appended_bytes =
            u64::try_from(batch_bytes.len()).map_err(|_| RunJournalError::SequenceOverflow)?;
        let appended_events =
            u64::try_from(entries.len()).map_err(|_| RunJournalError::SequenceOverflow)?;
        let total_bytes = self
            .offset
            .bytes
            .checked_add(appended_bytes)
            .ok_or(RunJournalError::SequenceOverflow)?;
        let total_events = self
            .offset
            .events
            .checked_add(appended_events)
            .ok_or(RunJournalError::SequenceOverflow)?;
        let current_offset = EventLogOffset::with_appended_segment(
            self.offset_prefix,
            total_bytes,
            total_events,
            batch_hash,
        );
        self.offset_prefix = scheduler_event_log_prefix_after_append(
            self.offset_prefix,
            batch_hash,
            total_bytes,
            total_events,
        );
        self.offset = current_offset;

        Ok(RunJournalAppendSummary {
            sealed_segments: newly_sealed,
            entry_prefix: self.entry_prefix,
            causal_prefix: self.causal_prefix,
            offset: self.offset,
        })
    }

    /// Seals any non-empty open tail at the attempt's modeled stop.
    ///
    /// This is the only explicit seal operation; checkpoint, pause, and fork
    /// must call [`Self::capture_position`] instead.
    ///
    /// # Errors
    ///
    /// Returns [`RunJournalError`] if manifest or storage limits fail.
    pub fn seal_at_modeled_stop(
        &mut self,
    ) -> Result<Option<RunJournalSegmentRef>, RunJournalError> {
        if self.open_tail.is_empty() {
            return Ok(None);
        }
        self.seal_open_tail_inner().map(Some)
    }

    fn seal_open_tail_inner(&mut self) -> Result<RunJournalSegmentRef, RunJournalError> {
        if self.sealed_segments.len() >= MAX_RUN_JOURNAL_SEALED_SEGMENTS {
            return Err(RunJournalError::SegmentManifestLimitExceeded {
                maximum: MAX_RUN_JOURNAL_SEALED_SEGMENTS,
            });
        }
        let first_sequence = self
            .open_tail
            .first()
            .ok_or(RunJournalError::EmptySegment)?
            .sequence();
        let entry_count =
            u64::try_from(self.open_tail.len()).map_err(|_| RunJournalError::SequenceOverflow)?;
        let bytes = encode_segment(self.open_tail.as_slice())?;
        let receipt = self.store.seal_segment(&bytes)?;
        let seg_ref = RunJournalSegmentRef {
            id: receipt.id,
            first_sequence,
            entry_count,
            encoded_bytes: receipt.encoded_bytes,
        };
        self.segment_chain.advance(
            seg_ref.id,
            seg_ref.first_sequence,
            seg_ref.entry_count,
            seg_ref.encoded_bytes,
        );
        Arc::make_mut(&mut self.sealed_segments).push(seg_ref);
        self.open_tail.clear();
        self.open_tail_encoded_bytes = 0;
        Ok(seg_ref)
    }

    /// Captures the current [`JournalPosition`] without sealing the open tail.
    #[must_use]
    pub fn capture_position(&self) -> JournalPosition {
        JournalPosition {
            entry_prefix: self.entry_prefix,
            causal_prefix: self.causal_prefix,
            segment_chain: self.segment_chain,
            offset: self.offset,
            sealed_segments: (*self.sealed_segments).clone(),
            open_tail: self.open_tail.to_vec(),
            base_sequence: self.base_sequence,
        }
    }

    /// Produces a cheap `Send + Sync` shared reader handle for this journal's current point.
    #[must_use]
    pub fn reader_handle(&self) -> RunJournalHandle {
        RunJournalHandle::from_position(self.capture_position(), Arc::clone(&self.store))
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

    /// Returns the running sealed-segment chain digest.
    #[must_use]
    pub const fn segment_chain(&self) -> SegmentChainDigest {
        self.segment_chain
    }

    /// Returns the hash-only per-append offset projection.
    #[must_use]
    pub const fn offset(&self) -> EventLogOffset {
        self.offset
    }

    /// Returns the immutable sealed segment references accumulated so far.
    #[must_use]
    pub fn sealed_segments(&self) -> &[RunJournalSegmentRef] {
        &self.sealed_segments
    }

    /// Returns the current unsealed open tail entries.
    #[must_use]
    pub fn open_tail(&self) -> &[SchedulerEventLogEntry] {
        self.open_tail.as_slice()
    }

    /// Returns the underlying durable segment store handle.
    #[must_use]
    pub fn segment_store(&self) -> &Arc<dyn RunJournalSegmentStore> {
        &self.store
    }

    /// Replaces the backing segment store when no sealed segments depend on the prior store.
    pub(in crate::scheduler) fn rebind_store_if_unsealed(
        &mut self,
        store: Arc<dyn RunJournalSegmentStore>,
    ) {
        if self.sealed_segments.is_empty() {
            self.store = store;
        }
    }
}

impl Default for RunJournal {
    fn default() -> Self {
        Self::new()
    }
}
