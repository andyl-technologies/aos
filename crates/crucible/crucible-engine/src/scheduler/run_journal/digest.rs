//! Incremental O(1) BLAKE3 digests for the unified Run Journal.
//!
//! Every digest uses length-prefixed domain separation (`u64be(len) || bytes`)
//! so field boundaries are unambiguous. Running digests update in O(1) per
//! appended entry, eliminating whole-log rescans at checkpoints and stops.

use crucible_store::content_store::ContentId;
use serde::{Deserialize, Serialize};

use crate::ContentHash;
use crate::scheduler::event_codec::scheduler_event_log_entry_with_material;
use crate::scheduler::{SchedulerEventLogClass, SchedulerEventLogEntry};

const ENTRY_PREFIX_DOMAIN: &[u8] = b"crucible.run-journal.entry-prefix.v1";
const CAUSAL_PREFIX_DOMAIN: &[u8] = b"crucible.run-journal.causal-prefix.v1";
const SEGMENT_CHAIN_DOMAIN: &[u8] = b"crucible.attempt.event-log.chain.v1";

/// Computes length-prefixed domain-separated BLAKE3 over `tag` and `fields`.
#[must_use]
pub(crate) fn domain_hash(tag: &[u8], fields: &[&[u8]]) -> ContentHash {
    let mut hasher = blake3::Hasher::new();
    update_length_prefixed(&mut hasher, tag);
    for field in fields {
        update_length_prefixed(&mut hasher, field);
    }
    ContentHash {
        bytes: *hasher.finalize().as_bytes(),
    }
}

fn update_length_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&length.to_be_bytes());
    hasher.update(bytes);
}

/// Running BLAKE3 digest over every journal entry in dense sequence order.
///
/// ```text
/// digest_0 = H("crucible.run-journal.entry-prefix.v1", "empty")
/// digest_n = H("crucible.run-journal.entry-prefix.v1", digest_(n-1),
///              u64be(sequence), entry.content_hash)
/// ```
///
/// The digest depends only on the entry sequence and never on segment seal
/// points, append batching, or checkpoint/pause/fork boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EntryPrefixDigest {
    digest: ContentHash,
    entry_count: u64,
}

impl EntryPrefixDigest {
    /// Returns the canonical empty-journal entry-prefix digest.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            digest: domain_hash(ENTRY_PREFIX_DOMAIN, &[b"empty"]),
            entry_count: 0,
        }
    }

    /// Reconstructs an entry-prefix digest from persisted fields.
    #[must_use]
    pub const fn from_parts(digest: ContentHash, entry_count: u64) -> Self {
        Self {
            digest,
            entry_count,
        }
    }

    /// Advances the digest in O(1) for one appended entry.
    pub fn advance(&mut self, entry: &SchedulerEventLogEntry) {
        let sequence = entry.sequence().to_be_bytes();
        let entry_hash = entry.content_hash().bytes;
        self.digest = domain_hash(
            ENTRY_PREFIX_DOMAIN,
            &[&self.digest.bytes, &sequence, &entry_hash],
        );
        self.entry_count = self.entry_count.saturating_add(1);
    }

    /// Computes the exact digest by folding `entries` from genesis.
    #[must_use]
    pub fn from_entries(entries: &[SchedulerEventLogEntry]) -> Self {
        let mut running = Self::empty();
        for entry in entries {
            running.advance(entry);
        }
        running
    }

    /// Returns the current 32-byte BLAKE3 digest.
    #[must_use]
    pub const fn digest(self) -> ContentHash {
        self.digest
    }

    /// Returns the total number of folded entries.
    #[must_use]
    pub const fn entry_count(self) -> u64 {
        self.entry_count
    }
}

impl Default for EntryPrefixDigest {
    fn default() -> Self {
        Self::empty()
    }
}

/// Running BLAKE3 digest over renumbered causal entries only.
///
/// Observational entries are ignored, and each causal entry is hashed under
/// its dense zero-based causal index so observational interleavings never
/// perturb the causal digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CausalPrefixDigest {
    digest: ContentHash,
    causal_count: u64,
}

impl CausalPrefixDigest {
    /// Returns the canonical empty causal-prefix digest.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            digest: domain_hash(CAUSAL_PREFIX_DOMAIN, &[b"empty"]),
            causal_count: 0,
        }
    }

    /// Reconstructs a causal-prefix digest from persisted fields.
    #[must_use]
    pub const fn from_parts(digest: ContentHash, causal_count: u64) -> Self {
        Self {
            digest,
            causal_count,
        }
    }

    /// Advances the digest in O(1) when `entry` is causal; ignores observational entries.
    pub fn advance(&mut self, entry: &SchedulerEventLogEntry) {
        if entry.class() != SchedulerEventLogClass::Causal {
            return;
        }
        let renumbered = scheduler_event_log_entry_with_material(
            self.causal_count,
            entry.time().clone(),
            entry.source().clone(),
            entry.level(),
            SchedulerEventLogClass::Causal,
            entry.event_payload().clone(),
            entry.payload().clone(),
        );
        let causal_index = self.causal_count.to_be_bytes();
        let entry_hash = renumbered.content_hash().bytes;
        self.digest = domain_hash(
            CAUSAL_PREFIX_DOMAIN,
            &[&self.digest.bytes, &causal_index, &entry_hash],
        );
        self.causal_count = self.causal_count.saturating_add(1);
    }

    /// Computes the exact causal digest by folding `entries` from genesis.
    #[must_use]
    pub fn from_entries(entries: &[SchedulerEventLogEntry]) -> Self {
        let mut running = Self::empty();
        for entry in entries {
            running.advance(entry);
        }
        running
    }

    /// Returns the current 32-byte BLAKE3 causal digest.
    #[must_use]
    pub const fn digest(self) -> ContentHash {
        self.digest
    }

    /// Returns the number of causal entries folded so far.
    #[must_use]
    pub const fn causal_count(self) -> u64 {
        self.causal_count
    }
}

impl Default for CausalPrefixDigest {
    fn default() -> Self {
        Self::empty()
    }
}

/// Running evidence chain hash over sealed journal segments.
///
/// ```text
/// chain_0 = H("crucible.attempt.event-log.chain.v1", "empty")
/// chain_i = H("crucible.attempt.event-log.chain.v1",
///             chain_(i-1), segment_i ContentId,
///             u64be(first_sequence), u64be(entry_count), u64be(encoded_bytes))
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SegmentChainDigest {
    digest: ContentHash,
    sealed_segments: u64,
}

impl SegmentChainDigest {
    /// Returns the empty segment-chain digest before any segment is sealed.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            digest: domain_hash(SEGMENT_CHAIN_DOMAIN, &[b"empty"]),
            sealed_segments: 0,
        }
    }

    /// Reconstructs a segment-chain digest from persisted fields.
    #[must_use]
    pub const fn from_parts(digest: ContentHash, sealed_segments: u64) -> Self {
        Self {
            digest,
            sealed_segments,
        }
    }

    /// Advances the chain digest for one newly sealed segment.
    pub fn advance(
        &mut self,
        segment_id: ContentId,
        first_sequence: u64,
        entry_count: u64,
        encoded_bytes: u64,
    ) {
        let id_text = segment_id.to_string();
        let first_seq = first_sequence.to_be_bytes();
        let count = entry_count.to_be_bytes();
        let bytes = encoded_bytes.to_be_bytes();
        self.digest = domain_hash(
            SEGMENT_CHAIN_DOMAIN,
            &[
                &self.digest.bytes,
                id_text.as_bytes(),
                &first_seq,
                &count,
                &bytes,
            ],
        );
        self.sealed_segments = self.sealed_segments.saturating_add(1);
    }

    /// Returns the current 32-byte BLAKE3 chain digest.
    #[must_use]
    pub const fn digest(self) -> ContentHash {
        self.digest
    }

    /// Returns the number of sealed segments folded into the chain.
    #[must_use]
    pub const fn sealed_segments(self) -> u64 {
        self.sealed_segments
    }
}

impl Default for SegmentChainDigest {
    fn default() -> Self {
        Self::empty()
    }
}
