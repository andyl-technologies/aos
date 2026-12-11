//! Causal, determinism, coverage, and assertion-proximity projections over unified event logs.

use super::projection_material::*;
use super::*;

/// One causal entry retained by the event-log determinism projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventLogCausalProjectionEntry {
    /// Index of the entry in the original unified event log before filtering.
    pub raw_index: usize,
    /// Renumbered causal entry used for canonical comparison.
    pub entry: SchedulerEventLogEntry,
}

/// Canonical causal-subsequence projection used by determinism gates.
///
/// The projection strips observational entries, renumbers surviving causal
/// entries from zero, and serializes those renumbered entries with the same
/// versioned binary segment encoder used for stored event-log segments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventLogCausalProjection {
    pub(in crate::scheduler) entries: Vec<EventLogCausalProjectionEntry>,
    pub(in crate::scheduler) canonical_bytes: Vec<u8>,
    pub(in crate::scheduler) content_hash: ContentHash,
}

impl EventLogCausalProjection {
    /// Returns the renumbered causal entries retained by the projection.
    #[must_use]
    pub fn entries(&self) -> &[EventLogCausalProjectionEntry] {
        &self.entries
    }

    /// Returns the canonical binary bytes compared by determinism gates.
    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_bytes
    }

    /// Returns the content hash of [`Self::canonical_bytes`].
    #[must_use]
    pub fn content_hash(&self) -> ContentHash {
        self.content_hash
    }

    /// Returns the number of causal entries retained by the projection.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the projection contains no causal entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Event-log coordinate for the first differing causal entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventLogCausalDivergencePoint {
    /// Index of the entry in the original unified event log before filtering.
    pub raw_index: usize,
    /// Icount-stamped location that pins the divergence to a node, when node-local.
    pub at: EventLogTickStamp,
    /// Closed source that emitted the differing entry.
    pub source: EventSource,
    /// Open-set payload kind for the differing entry.
    pub kind: String,
}

/// First causal-subsequence difference found by an event-log comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventLogDeterminismMismatch {
    /// Renumbered causal index at which comparison first diverged.
    pub causal_index: usize,
    /// Raw unified-log index on the expected side, when present.
    pub expected_raw_index: Option<usize>,
    /// Raw unified-log index on the reproduced side, when present.
    pub reproduced_raw_index: Option<usize>,
    /// Expected-side coordinate for the first differing causal entry.
    pub expected_location: Option<EventLogCausalDivergencePoint>,
    /// Reproduced-side coordinate for the first differing causal entry.
    pub reproduced_location: Option<EventLogCausalDivergencePoint>,
    /// Expected renumbered causal entry at `causal_index`, when present.
    pub expected_entry: Option<SchedulerEventLogEntry>,
    /// Reproduced renumbered causal entry at `causal_index`, when present.
    pub reproduced_entry: Option<SchedulerEventLogEntry>,
}

impl EventLogDeterminismMismatch {
    /// Returns the first available side-specific event-log localization point.
    #[must_use]
    pub fn first_location(&self) -> Option<&EventLogCausalDivergencePoint> {
        self.expected_location
            .as_ref()
            .or(self.reproduced_location.as_ref())
    }
}

/// Result of comparing two unified event logs for deterministic equality.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventLogDeterminismComparison {
    pub(in crate::scheduler) expected: EventLogCausalProjection,
    pub(in crate::scheduler) reproduced: EventLogCausalProjection,
    pub(in crate::scheduler) byte_identical: bool,
    pub(in crate::scheduler) mismatch: Option<EventLogDeterminismMismatch>,
}

impl EventLogDeterminismComparison {
    /// Returns the expected run's causal projection.
    #[must_use]
    pub fn expected(&self) -> &EventLogCausalProjection {
        &self.expected
    }

    /// Returns the reproduced run's causal projection.
    #[must_use]
    pub fn reproduced(&self) -> &EventLogCausalProjection {
        &self.reproduced
    }

    /// Returns whether both canonical causal projections are byte-identical.
    #[must_use]
    pub fn byte_identical(&self) -> bool {
        self.byte_identical
    }

    /// Returns the first entry-level causal mismatch, when one is localized.
    #[must_use]
    pub fn mismatch(&self) -> Option<&EventLogDeterminismMismatch> {
        self.mismatch.as_ref()
    }

    /// Returns whether both causal projections are byte-identical.
    #[must_use]
    pub fn passes(&self) -> bool {
        self.byte_identical
    }
}

/// Builds the canonical causal-subsequence projection for `entries`.
#[must_use]
pub fn event_log_causal_projection(entries: &[SchedulerEventLogEntry]) -> EventLogCausalProjection {
    let entries = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.class() == SchedulerEventLogClass::Causal)
        .enumerate()
        .map(
            |(causal_index, (raw_index, entry))| EventLogCausalProjectionEntry {
                raw_index,
                entry: scheduler_event_log_entry_with_material(
                    causal_index as u64,
                    entry.time().clone(),
                    entry.source().clone(),
                    entry.level(),
                    SchedulerEventLogClass::Causal,
                    entry.event_payload().clone(),
                    entry.payload().clone(),
                ),
            },
        )
        .collect::<Vec<_>>();
    let canonical_entries = entries
        .iter()
        .map(|entry| entry.entry.clone())
        .collect::<Vec<_>>();
    let canonical_bytes =
        scheduler_event_log_segment_bytes(scheduler_event_log_empty_prefix(), &canonical_entries);
    let content_hash = ContentHash::from_bytes(&canonical_bytes);
    EventLogCausalProjection {
        entries,
        canonical_bytes,
        content_hash,
    }
}

/// Compares two unified event logs by their canonical causal subsequence.
///
/// Observational entries are excluded before comparison. Surviving causal
/// entries are renumbered independently on both sides, so different
/// observational interleavings do not perturb the comparison.
#[must_use]
pub fn compare_event_log_determinism(
    expected: &[SchedulerEventLogEntry],
    reproduced: &[SchedulerEventLogEntry],
) -> EventLogDeterminismComparison {
    let expected = event_log_causal_projection(expected);
    let reproduced = event_log_causal_projection(reproduced);
    let byte_identical = expected.canonical_bytes == reproduced.canonical_bytes;
    let mismatch = if byte_identical {
        None
    } else {
        event_log_determinism_mismatch(&expected, &reproduced)
    };
    EventLogDeterminismComparison {
        expected,
        reproduced,
        byte_identical,
        mismatch,
    }
}

pub(in crate::scheduler) fn event_log_determinism_mismatch(
    expected: &EventLogCausalProjection,
    reproduced: &EventLogCausalProjection,
) -> Option<EventLogDeterminismMismatch> {
    let max_len = expected.entries.len().max(reproduced.entries.len());
    for causal_index in 0..max_len {
        let expected_entry = expected.entries.get(causal_index);
        let reproduced_entry = reproduced.entries.get(causal_index);
        let entries_match = match (expected_entry, reproduced_entry) {
            (Some(expected), Some(reproduced)) => expected.entry == reproduced.entry,
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
        };
        if !entries_match {
            return Some(EventLogDeterminismMismatch {
                causal_index,
                expected_raw_index: expected_entry.map(|entry| entry.raw_index),
                reproduced_raw_index: reproduced_entry.map(|entry| entry.raw_index),
                expected_location: expected_entry.map(event_log_causal_divergence_point),
                reproduced_location: reproduced_entry.map(event_log_causal_divergence_point),
                expected_entry: expected_entry.map(|entry| entry.entry.clone()),
                reproduced_entry: reproduced_entry.map(|entry| entry.entry.clone()),
            });
        }
    }
    None
}

pub(in crate::scheduler) fn event_log_causal_divergence_point(
    entry: &EventLogCausalProjectionEntry,
) -> EventLogCausalDivergencePoint {
    EventLogCausalDivergencePoint {
        raw_index: entry.raw_index,
        at: entry.entry.time().stamp.clone(),
        source: entry.entry.source().clone(),
        kind: entry.entry.event_payload().kind().to_owned(),
    }
}

/// One coverage observation retained by the event-log coverage projection.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EventLogCoverageObservation {
    /// A TCG basic-block execution observation.
    BasicBlock {
        /// Node that executed the block.
        node: NodeId,
        /// Guest program counter for the translated block.
        guest_pc: u64,
        /// Translated block length supplied by QEMU.
        block_len: u32,
    },
    /// A white-box named coverage marker observation.
    Named {
        /// Node that emitted the marker.
        node: NodeId,
        /// Stable marker identity carried by the doorbell payload.
        marker: MarkerId,
    },
}

impl EventLogCoverageObservation {
    /// Returns the deterministic identity of this semantic coverage point.
    ///
    /// The identity excludes event position and source metadata so repeated
    /// observations of one basic block or named marker collapse to one
    /// grow-only coverage identity.
    #[must_use]
    pub fn content_hash(&self) -> ContentHash {
        ContentHash::from_canonical_material(
            "crucible.scheduler.event-log.coverage-observation.v1",
            &event_log_coverage_observation_material(self),
        )
    }
}

/// One event-log entry retained by the coverage projection.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EventLogCoverageProjectionEntry {
    /// Index of the entry in the original unified event log before filtering.
    pub raw_index: usize,
    /// Icount-stamped location where the coverage observation occurred.
    pub at: EventLogTickStamp,
    /// Closed source that emitted the coverage entry.
    pub source: EventSource,
    /// Coverage observation carried by this entry.
    pub observation: EventLogCoverageObservation,
}

/// Coverage projection used by search/fuzzing feedback and checkpoint fingerprints.
///
/// The projection keeps coverage entries in event-log order for consumers that
/// need stream context, while the content hash is computed from the sorted unique
/// observation set so duplicate basic-block hits do not perturb feedback identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventLogCoverageProjection {
    pub(in crate::scheduler) entries: Vec<EventLogCoverageProjectionEntry>,
    pub(in crate::scheduler) content_hash: ContentHash,
}

impl EventLogCoverageProjection {
    /// Returns coverage entries in original event-log order.
    #[must_use]
    pub fn entries(&self) -> &[EventLogCoverageProjectionEntry] {
        &self.entries
    }

    /// Returns the deterministic coverage fingerprint for this projection.
    #[must_use]
    pub fn content_hash(&self) -> ContentHash {
        self.content_hash
    }

    /// Returns the number of coverage entries retained by the projection.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the projection contains no coverage entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Builds the coverage projection for `entries`.
#[must_use]
pub fn event_log_coverage_projection(
    entries: &[SchedulerEventLogEntry],
) -> EventLogCoverageProjection {
    let entries = entries
        .iter()
        .enumerate()
        .filter_map(|(raw_index, entry)| event_log_coverage_entry(raw_index, entry))
        .collect::<Vec<_>>();
    let unique_material = entries
        .iter()
        .map(|entry| event_log_coverage_observation_material(&entry.observation))
        .collect::<BTreeSet<_>>();
    let content_hash = if unique_material.is_empty() {
        ContentHash::default()
    } else {
        ContentHash::from_canonical_material(
            "crucible.scheduler.event-log.coverage-projection.v1",
            &unique_material.into_iter().collect::<Vec<_>>().join("\n"),
        )
    };
    EventLogCoverageProjection {
        entries,
        content_hash,
    }
}

/// Returns the checkpoint coverage fingerprint derived from `entries`.
#[must_use]
pub fn coverage_fingerprint_from_event_log(entries: &[SchedulerEventLogEntry]) -> ContentHash {
    event_log_coverage_projection(entries).content_hash()
}

/// A consumer of the shared event-log coverage feedback signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventLogCoverageFeedbackConsumer {
    /// State-space search frontier ordering.
    Search,
    /// Coverage-guided fuzzing corpus and energy decisions.
    CoverageGuidedFuzzing,
}

/// The single coverage feedback signal read by search and fuzzing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventLogCoverageFeedback {
    pub(in crate::scheduler) projection: EventLogCoverageProjection,
}

impl EventLogCoverageFeedback {
    /// Builds coverage feedback from the unified event log.
    #[must_use]
    pub fn from_event_log(entries: &[SchedulerEventLogEntry]) -> Self {
        Self {
            projection: event_log_coverage_projection(entries),
        }
    }

    /// Returns the shared coverage projection backing every consumer view.
    #[must_use]
    pub const fn projection(&self) -> &EventLogCoverageProjection {
        &self.projection
    }

    /// Returns the deterministic coverage fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> ContentHash {
        self.projection.content_hash()
    }

    /// Returns the deterministic feedback fingerprint for one consumer.
    ///
    /// Search and coverage-guided fuzzing intentionally receive the same digest:
    /// both are readers of the event-log coverage projection, not owners of a
    /// parallel coverage record.
    #[must_use]
    pub fn fingerprint_for(&self, consumer: EventLogCoverageFeedbackConsumer) -> ContentHash {
        match consumer {
            EventLogCoverageFeedbackConsumer::Search
            | EventLogCoverageFeedbackConsumer::CoverageGuidedFuzzing => self.fingerprint(),
        }
    }
}

/// One event-log entry retained by the assertion-proximity projection.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EventLogAssertionProximityProjectionEntry {
    /// Index of the entry in the original unified event log before filtering.
    pub raw_index: usize,
    /// Icount-stamped location where the proximity observation occurred.
    pub at: EventLogTickStamp,
    /// Closed source that emitted the proximity entry.
    pub source: EventSource,
    /// Assertion whose predicate produced this distance.
    pub assertion: AssertionId,
    /// Assertion quantifier that owns the steering obligation.
    pub quantifier: AssertionQuantifierKind,
    /// Non-negative structural distance; zero means satisfied.
    pub distance: u128,
    /// Optional node associated with the distance.
    pub node: Option<NodeId>,
}

/// Assertion-proximity projection used by guided-search steering feedback.
///
/// The projection keeps every `assertion_proximity` entry in event-log order for
/// consumers that need stream context. Its content hash is derived from the
/// minimum distance per `(assertion, quantifier, node)` tuple, making it the
/// deterministic per-checkpoint steering fingerprint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventLogAssertionProximityProjection {
    pub(in crate::scheduler) entries: Vec<EventLogAssertionProximityProjectionEntry>,
    pub(in crate::scheduler) content_hash: ContentHash,
}

impl EventLogAssertionProximityProjection {
    /// Returns assertion-proximity entries in original event-log order.
    #[must_use]
    pub fn entries(&self) -> &[EventLogAssertionProximityProjectionEntry] {
        &self.entries
    }

    /// Returns the deterministic assertion-proximity fingerprint.
    #[must_use]
    pub fn content_hash(&self) -> ContentHash {
        self.content_hash
    }

    /// Returns the number of proximity entries retained by the projection.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns whether the projection contains no proximity entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Builds the assertion-proximity projection for `entries`.
#[must_use]
pub fn event_log_assertion_proximity_projection(
    entries: &[SchedulerEventLogEntry],
) -> EventLogAssertionProximityProjection {
    let entries = entries
        .iter()
        .enumerate()
        .filter_map(|(raw_index, entry)| event_log_assertion_proximity_entry(raw_index, entry))
        .collect::<Vec<_>>();
    let mut minimums = BTreeMap::new();
    for entry in &entries {
        let key = (
            entry.assertion.clone(),
            entry.quantifier,
            entry.node.clone(),
        );
        match minimums.get(&key) {
            Some(current) if assertion_proximity_entry_is_better(entry, current) => {
                minimums.insert(key, entry.clone());
            }
            None => {
                minimums.insert(key, entry.clone());
            }
            Some(_) => {}
        }
    }
    let content_hash = if minimums.is_empty() {
        ContentHash::default()
    } else {
        ContentHash::from_canonical_material(
            "crucible.scheduler.event-log.assertion-proximity-projection.v1",
            &minimums
                .values()
                .map(event_log_assertion_proximity_minimum_material)
                .collect::<Vec<_>>()
                .join("\n"),
        )
    };
    EventLogAssertionProximityProjection {
        entries,
        content_hash,
    }
}

/// Returns the checkpoint assertion-proximity fingerprint derived from `entries`.
#[must_use]
pub fn assertion_proximity_fingerprint_from_event_log(
    entries: &[SchedulerEventLogEntry],
) -> ContentHash {
    event_log_assertion_proximity_projection(entries).content_hash()
}
