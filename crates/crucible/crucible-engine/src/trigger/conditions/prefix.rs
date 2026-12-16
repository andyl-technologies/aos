//! Checked event-log prefixes, observed-state views, and ordering facts.

use super::*;

/// Error returned when constructing a deterministic condition-evaluation prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConditionEvaluationError {
    /// A scheduler event-log prefix contained no entries.
    EmptyEventLogPrefix,
    /// A scheduler event-log entry does not continue the dense prefix sequence.
    NonPrefixEventLogSequence {
        /// Sequence number expected at this prefix offset.
        expected: u64,
        /// Sequence number carried by the entry.
        actual: u64,
    },
    /// A scheduler event-log entry's content hash does not match its material.
    InvalidEventLogEntryHash {
        /// Sequence number carried by the invalid entry.
        sequence: u64,
    },
    /// A required black-box observation regressed relative to the previous one.
    OutOfOrderEventLogEntry {
        /// Sequence number carried by the previous black-box observation entry.
        previous_sequence: u64,
        /// Time of the previous black-box observation entry.
        previous_at: VirtualTime,
        /// Sequence number carried by the out-of-order black-box observation.
        sequence: u64,
        /// Time of the out-of-order black-box observation.
        event_at: VirtualTime,
    },
    /// An event-log entry occurs after the derived evaluation point.
    FutureEventLogEntry {
        /// Deterministic evaluation point.
        point: VirtualTime,
        /// Sequence number carried by the future entry.
        sequence: u64,
        /// Time of the future event-log entry.
        event_at: VirtualTime,
    },
    /// A required black-box observation was not logged as observational.
    InvalidBlackBoxObservationClass {
        /// Sequence number carried by the invalid entry.
        sequence: u64,
        /// Required black-box surface kind reconstructed from the payload.
        kind: BlackBoxObservationKind,
        /// Class recorded by the event-log entry.
        class: SchedulerEventLogClass,
    },
    /// A required black-box observation's icount stamp does not match its payload.
    InvalidBlackBoxObservationStamp {
        /// Sequence number carried by the invalid entry.
        sequence: u64,
        /// Required black-box surface kind reconstructed from the payload.
        kind: BlackBoxObservationKind,
        /// Expected icount stamp for the payload at this event-log time.
        expected: EventLogTickStamp,
        /// Icount stamp recorded by the event-log entry.
        actual: EventLogTickStamp,
    },
}

impl fmt::Display for ConditionEvaluationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyEventLogPrefix => write!(
                formatter,
                "scheduler event-log prefix must contain at least one entry"
            ),
            Self::NonPrefixEventLogSequence { expected, actual } => write!(
                formatter,
                "scheduler event-log prefix expected sequence {expected}, found {actual}"
            ),
            Self::InvalidEventLogEntryHash { sequence } => write!(
                formatter,
                "scheduler event-log entry {sequence} has an invalid content hash"
            ),
            Self::OutOfOrderEventLogEntry {
                previous_sequence,
                previous_at,
                sequence,
                event_at,
            } => write!(
                formatter,
                "black-box observation entry {sequence} at {} is before entry {previous_sequence} at {}",
                event_at.ticks, previous_at.ticks
            ),
            Self::FutureEventLogEntry {
                point,
                sequence,
                event_at,
            } => write!(
                formatter,
                "event-log entry {sequence} at {} is after evaluation point {}",
                event_at.ticks, point.ticks
            ),
            Self::InvalidBlackBoxObservationClass {
                sequence,
                kind,
                class,
            } => write!(
                formatter,
                "black-box observation {kind:?} at event-log entry {sequence} has class {class:?}"
            ),
            Self::InvalidBlackBoxObservationStamp {
                sequence,
                kind,
                expected,
                actual,
            } => write!(
                formatter,
                "black-box observation {kind:?} at event-log entry {sequence} has icount stamp {actual:?}, expected {expected:?}"
            ),
        }
    }
}

impl Error for ConditionEvaluationError {}

/// Tracks the contiguous tail of monotonic observable events at the latest timestamp.
///
/// When observable timestamps are non-decreasing (the normal scheduler order),
/// boundary predicates checking `event.at() == at` only scan from
/// `last_at_start` instead of scanning the entire historical log. Any
/// out-of-order timestamp disables the shortcut and falls back to index 0 so
/// predicate semantics remain exact in every case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::trigger) struct ObservableTimeTailIndex {
    monotonic: bool,
    last_at: Option<VirtualTime>,
    last_at_start: usize,
}

impl ObservableTimeTailIndex {
    pub(in crate::trigger) const fn new() -> Self {
        Self {
            monotonic: true,
            last_at: None,
            last_at_start: 0,
        }
    }

    pub(in crate::trigger) fn record_event(&mut self, index: usize, at: VirtualTime) {
        if !self.monotonic {
            return;
        }
        match self.last_at {
            None => {
                self.last_at = Some(at);
                self.last_at_start = index;
            }
            Some(last) if at > last => {
                self.last_at = Some(at);
                self.last_at_start = index;
            }
            Some(last) if at == last => {}
            Some(_) => {
                self.monotonic = false;
                self.last_at_start = 0;
            }
        }
    }

    pub(in crate::trigger) const fn start_index_for_at(
        self,
        at: VirtualTime,
        total_len: usize,
    ) -> usize {
        if !self.monotonic {
            return 0;
        }
        match self.last_at {
            None => total_len,
            Some(last) if at.ticks > last.ticks => total_len,
            Some(last) if at.ticks == last.ticks => self.last_at_start,
            Some(_) => 0,
        }
    }
}

/// Non-serialized cursor recording how many leading entries and observable
/// events in a growing [`ConditionEventLogPrefix`] have already been observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservablePrefixCursor {
    pub(in crate::trigger) base_sequence: u64,
    pub(in crate::trigger) scheduler_len: usize,
    pub(in crate::trigger) observable_len: usize,
    pub(in crate::trigger) first_entry_hash: Option<ContentHash>,
    pub(in crate::trigger) last_entry_hash: Option<ContentHash>,
}

impl ObservablePrefixCursor {
    pub(in crate::trigger) fn from_prefix(prefix: &ConditionEventLogPrefix) -> Self {
        let scheduler_len = prefix.scheduler_entries_len();
        let first_entry_hash = prefix.scheduler_entry_hash_at(0);
        let last_entry_hash = scheduler_len
            .checked_sub(1)
            .and_then(|last| prefix.scheduler_entry_hash_at(last));
        Self {
            base_sequence: prefix.base_sequence,
            scheduler_len,
            observable_len: prefix.observable_events_len(),
            first_entry_hash,
            last_entry_hash,
        }
    }

    pub(in crate::trigger) fn start_index_for(self, prefix: &ConditionEventLogPrefix) -> usize {
        self.extension_start_index_for(prefix).unwrap_or(0)
    }

    pub(in crate::trigger) fn extension_start_index_for(
        self,
        prefix: &ConditionEventLogPrefix,
    ) -> Option<usize> {
        self.extension_start_index_for_lookup(
            prefix.base_sequence,
            prefix.scheduler_entries_len(),
            prefix.observable_events_len(),
            |index| prefix.scheduler_entry_hash_at(index),
        )
    }

    pub(in crate::trigger) fn extension_start_index_for_lookup(
        self,
        base_sequence: u64,
        scheduler_len: usize,
        observable_len: usize,
        entry_hash_at: impl Fn(usize) -> Option<ContentHash>,
    ) -> Option<usize> {
        if self.base_sequence != base_sequence
            || self.scheduler_len > scheduler_len
            || self.observable_len > observable_len
        {
            return None;
        }
        if self.scheduler_len == 0 {
            return Some(0);
        }
        let first_matches = entry_hash_at(0) == self.first_entry_hash;
        let last_matches =
            self.scheduler_len.checked_sub(1).and_then(entry_hash_at) == self.last_entry_hash;
        if first_matches && last_matches {
            Some(self.observable_len)
        } else {
            None
        }
    }
}

/// Observable event-log prefix visible at one deterministic evaluation point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionEventLogPrefix {
    pub(in crate::trigger) point: EventEvaluationPoint,
    pub(in crate::trigger) base_sequence: u64,
    pub(in crate::trigger) event_log_offset: EventLogOffset,
    pub(in crate::trigger) prefix_offsets: BTreeMap<u64, EventLogOffset>,
    pub(in crate::trigger) scheduler_entries:
        crate::chunked_vec::ChunkedVec<SchedulerEventLogEntry, 64>,
    pub(super) last_black_box_observation: Option<(u64, VirtualTime)>,
    pub(super) max_entry_ticks: u64,
    pub(in crate::trigger) observable_events: crate::chunked_vec::ChunkedVec<ObservableEvent, 128>,
    pub(in crate::trigger) deferred_observable_indices:
        Option<crate::chunked_vec::ChunkedVec<usize, 64>>,
    pub(super) open_batch_observable_start: usize,
    pub(super) trailing_batch_observable_start: usize,
    pub(in crate::trigger) observable_tail_index: ObservableTimeTailIndex,
    pub(in crate::trigger) black_box_observation_kinds: BTreeSet<BlackBoxObservationKind>,
    pub(in crate::trigger) event_firings: std::sync::Arc<BTreeMap<EventId, VirtualTime>>,
    pub(in crate::trigger) timer_fires: std::sync::Arc<BTreeMap<TimerId, VirtualTime>>,
    pub(in crate::trigger) ordering_facts:
        crate::chunked_vec::ChunkedVec<ObservedOrderingFact, 128>,
}

impl ConditionEventLogPrefix {
    /// Builds the run-start genesis prefix.
    #[must_use]
    pub fn genesis() -> Self {
        Self {
            point: EventEvaluationPoint::genesis(),
            base_sequence: 0,
            event_log_offset: EventLogOffset::default(),
            prefix_offsets: BTreeMap::new(),
            scheduler_entries: crate::chunked_vec::ChunkedVec::new(),
            last_black_box_observation: None,
            max_entry_ticks: 0,
            observable_events: crate::chunked_vec::ChunkedVec::new(),
            deferred_observable_indices: None,
            open_batch_observable_start: 0,
            trailing_batch_observable_start: 0,
            observable_tail_index: ObservableTimeTailIndex::new(),
            black_box_observation_kinds: BTreeSet::new(),
            event_firings: std::sync::Arc::new(BTreeMap::new()),
            timer_fires: std::sync::Arc::new(BTreeMap::new()),
            ordering_facts: crate::chunked_vec::ChunkedVec::new(),
        }
    }

    /// Builds a checked condition prefix from scheduler event-log entries.
    ///
    /// The evaluation point is derived from the final log entry: explicit
    /// scheduler evaluation-boundary payloads produce quantum or rendezvous
    /// points, while all other entries produce event-log-entry points. The
    /// observable prefix is likewise derived from `Observable` payloads rather
    /// than supplied by the caller.
    ///
    /// # Errors
    ///
    /// Returns [`ConditionEvaluationError::EmptyEventLogPrefix`] when no
    /// scheduler entries are supplied,
    /// [`ConditionEvaluationError::NonPrefixEventLogSequence`] when the entries
    /// are not a dense prefix starting at zero,
    /// [`ConditionEvaluationError::InvalidEventLogEntryHash`] when any entry's
    /// content hash does not match its canonical material,
    /// [`ConditionEvaluationError::OutOfOrderEventLogEntry`] when required
    /// black-box observations are not ordered by event-log time,
    /// [`ConditionEvaluationError::FutureEventLogEntry`] when an entry occurs
    /// after the derived evaluation point, or a black-box observation error
    /// when a required surface observation is not observational or carries an
    /// invalid icount stamp.
    pub fn from_scheduler_event_log_entries(
        entries: Vec<SchedulerEventLogEntry>,
    ) -> Result<Self, ConditionEvaluationError> {
        Self::from_scheduler_event_log_entries_with_base(entries, 0)
    }

    /// Builds a checked condition prefix from a scheduler event-log segment.
    ///
    /// This is the same validation path as
    /// [`Self::from_scheduler_event_log_entries`], but the dense sequence check
    /// starts at `base_sequence`. It is intended for live consumers that hold the
    /// prefix length separately and evaluate a newly emitted segment at its
    /// deterministic boundary.
    ///
    /// # Errors
    ///
    /// Returns the same validation errors as
    /// [`Self::from_scheduler_event_log_entries`], with sequence-prefix checks
    /// relative to `base_sequence`.
    pub fn from_scheduler_event_log_entries_with_base_sequence(
        entries: Vec<SchedulerEventLogEntry>,
        base_sequence: u64,
    ) -> Result<Self, ConditionEvaluationError> {
        Self::from_scheduler_event_log_entries_with_base(entries, base_sequence)
    }

    /// Builds a checked condition prefix with an in-memory evaluation boundary.
    ///
    /// The supplied entries are treated as the canonical event-log prefix and the
    /// synthesized boundary is appended only for this evaluation pass. This lets
    /// live consumers evaluate scheduler-owned evidence for no-entry boundaries
    /// without mutating the canonical log.
    ///
    /// # Errors
    ///
    /// Returns the same validation errors as
    /// [`Self::from_scheduler_event_log_entries`] after appending the synthesized
    /// boundary entry.
    pub fn from_scheduler_event_log_entries_with_evaluation_boundary(
        mut entries: Vec<SchedulerEventLogEntry>,
        sequence: u64,
        at: VirtualTime,
        kind: SchedulerEvaluationBoundaryKind,
    ) -> Result<Self, ConditionEvaluationError> {
        entries.push(SchedulerEventLogEntry::evaluation_boundary(
            sequence, at, kind,
        ));
        Self::from_scheduler_event_log_entries_with_base(entries, 0).map(|prefix| {
            prefix.with_event_log_offset(EventLogOffset::new(ContentHash::default(), 0, sequence))
        })
    }

    /// Builds an in-memory evaluation-boundary prefix.
    ///
    /// This creates a checked boundary point for consumers that need to evaluate
    /// scheduler-owned evidence, such as quiescence, even when the scheduler did
    /// not append a canonical event-log entry at that boundary.
    ///
    /// # Errors
    ///
    /// Returns [`ConditionEvaluationError`] if the synthesized boundary entry is
    /// not a valid dense prefix at `sequence`.
    pub fn from_evaluation_boundary(
        sequence: u64,
        at: VirtualTime,
        kind: SchedulerEvaluationBoundaryKind,
    ) -> Result<Self, ConditionEvaluationError> {
        Self::from_scheduler_event_log_entries_with_base(
            vec![SchedulerEventLogEntry::evaluation_boundary(
                sequence, at, kind,
            )],
            sequence,
        )
        .map(|prefix| {
            prefix.with_event_log_offset(EventLogOffset::new(ContentHash::default(), 0, sequence))
        })
    }

    pub(crate) fn from_scheduler_event_log_entries_with_base(
        entries: Vec<SchedulerEventLogEntry>,
        base_sequence: u64,
    ) -> Result<Self, ConditionEvaluationError> {
        let mut prefix = Self::genesis().with_base_sequence(base_sequence);
        prefix.append_scheduler_entries(entries)?;
        Ok(prefix)
    }

    pub(crate) fn with_event_log_offset(mut self, event_log_offset: EventLogOffset) -> Self {
        self.event_log_offset = event_log_offset;
        self
    }

    pub(crate) fn with_base_sequence(mut self, base_sequence: u64) -> Self {
        self.base_sequence = base_sequence;
        self
    }

    pub(crate) fn with_prefix_offsets(
        mut self,
        prefix_offsets: BTreeMap<u64, EventLogOffset>,
    ) -> Self {
        self.prefix_offsets = prefix_offsets;
        self
    }

    pub(crate) fn with_point(mut self, point: EventEvaluationPoint) -> Self {
        self.point = point;
        self
    }

    pub(crate) fn with_facts_through_point(&self, point: EventEvaluationPoint) -> Option<Self> {
        let through = point.at().ticks;
        let entries = self
            .scheduler_entries
            .iter()
            .take_while(|entry| entry.at().ticks <= through)
            .cloned()
            .collect::<Vec<_>>();
        let prefix_len = u64::try_from(entries.len()).ok()?;
        if entries.is_empty() {
            let mut prefix = Self::genesis();
            if !self.prefix_offsets.is_empty() {
                let prefix_events = self.base_sequence.checked_add(prefix_len)?;
                prefix = prefix.with_event_log_offset(*self.prefix_offsets.get(&prefix_events)?);
            }
            return Some(
                prefix
                    .with_base_sequence(self.base_sequence)
                    .with_prefix_offsets(self.prefix_offsets.clone())
                    .with_point(point),
            );
        }
        let prefix_events = self.base_sequence.checked_add(prefix_len)?;
        let mut prefix =
            Self::from_scheduler_event_log_entries_with_base(entries, self.base_sequence).ok()?;
        if !self.prefix_offsets.is_empty() {
            prefix = prefix.with_event_log_offset(*self.prefix_offsets.get(&prefix_events)?);
        }
        Some(
            prefix
                .with_prefix_offsets(self.prefix_offsets.clone())
                .with_point(point),
        )
    }

    /// Returns the deterministic evaluation point this prefix is visible at.
    #[must_use]
    pub fn point(&self) -> EventEvaluationPoint {
        self.point
    }

    /// Returns the event-log prefix identity this condition prefix was derived from.
    #[must_use]
    pub fn event_log_offset(&self) -> EventLogOffset {
        self.event_log_offset
    }

    /// Returns observable event-log entries visible at [`Self::point`].
    #[must_use]
    pub fn observable_events(&self) -> &[ObservableEvent] {
        self.observable_events.as_slice()
    }

    /// Iterates over observable event-log entries without materializing a flat slice.
    pub(crate) fn observable_events_iter(
        &self,
    ) -> crate::chunked_vec::ChunkedVecIter<'_, ObservableEvent> {
        self.observable_events.iter()
    }

    /// Iterates over observable event-log entries starting at `start` in O(1) setup time.
    pub(crate) fn observable_events_iter_from(
        &self,
        start: usize,
    ) -> crate::chunked_vec::ChunkedVecIter<'_, ObservableEvent> {
        self.observable_events.iter_from(start)
    }

    /// Returns the number of observable events recorded in this prefix.
    pub(crate) const fn observable_events_len(&self) -> usize {
        self.observable_events.len()
    }

    /// Returns the number of scheduler entries recorded in this prefix.
    pub(crate) const fn scheduler_entries_len(&self) -> usize {
        self.scheduler_entries.len()
    }

    /// Returns the canonical content hash of the scheduler entry at `index`, if in bounds.
    pub(crate) fn scheduler_entry_hash_at(&self, index: usize) -> Option<ContentHash> {
        self.scheduler_entries
            .get(index)
            .map(SchedulerEventLogEntry::content_hash)
    }

    /// Returns the starting observable index of the most recent batch of entries.
    pub(in crate::trigger) fn default_active_deferred_start(&self) -> usize {
        if self.scheduler_entries.last().is_some_and(|entry| {
            matches!(
                entry.payload(),
                SchedulerEventLogPayload::EvaluationBoundary(_)
            )
        }) {
            self.trailing_batch_observable_start
        } else {
            self.open_batch_observable_start
        }
    }

    /// Returns the highest deferred observable index in this prefix, if any.
    pub(in crate::trigger) fn last_deferred_observable_index(&self) -> Option<usize> {
        self.deferred_observable_indices
            .as_ref()
            .and_then(|indices| indices.last().copied())
    }

    /// Returns `Some(start)` when at least one deferred observable exists at
    /// index `>= start`, or `None` when none can match.
    pub(in crate::trigger) fn active_deferred_start_from(&self, start: usize) -> Option<usize> {
        self.last_deferred_observable_index()
            .is_some_and(|last| last >= start)
            .then_some(start)
    }

    /// Returns the required black-box observation categories present in this prefix.
    #[must_use]
    pub fn black_box_observation_kinds(&self) -> &BTreeSet<BlackBoxObservationKind> {
        &self.black_box_observation_kinds
    }

    /// Returns cross-node ordering facts visible at [`Self::point`].
    #[must_use]
    pub fn ordering_facts(&self) -> &[ObservedOrderingFact] {
        self.ordering_facts.as_slice()
    }

    /// Returns a read-only observed-state view materialized from this checked prefix.
    #[must_use]
    pub fn observed_state(&self) -> ObservedState<'_> {
        ObservedState {
            point: self.point,
            event_log_offset: self.event_log_offset,
            observable_events: ObservedCollection::from_chunked(&self.observable_events),
            deferred_observable_indices: self
                .deferred_observable_indices
                .as_ref()
                .map(ObservedCollection::from_chunked),
            observable_tail_index: self.observable_tail_index,
            ordering_facts: ObservedCollection::from_chunked(&self.ordering_facts),
        }
    }
}

/// Read-only observable run state at one deterministic evaluation point.
///
/// The view is derived only from a checked scheduler event-log prefix. It
/// exposes black-box observable events plus explicit ordering facts;
/// raw scheduler entries, RNG draws, app-random draws, host-worker state, and
/// wall-clock data are not part of this API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedState<'log> {
    pub(in crate::trigger) point: EventEvaluationPoint,
    pub(in crate::trigger) event_log_offset: EventLogOffset,
    pub(in crate::trigger) observable_events: ObservedCollection<'log, ObservableEvent, 128>,
    pub(in crate::trigger) deferred_observable_indices: Option<ObservedCollection<'log, usize, 64>>,
    pub(in crate::trigger) observable_tail_index: ObservableTimeTailIndex,
    pub(in crate::trigger) ordering_facts: ObservedCollection<'log, ObservedOrderingFact, 128>,
}

pub(in crate::trigger) fn deferred_indices_contain(
    indices: Option<ObservedCollection<'_, usize, 64>>,
    target: usize,
) -> bool {
    let Some(collection) = indices else {
        return false;
    };
    let mut low = 0;
    let mut high = collection.len();
    while low < high {
        let mid = low + (high - low) / 2;
        match collection.get(mid).copied() {
            Some(value) if value < target => low = mid + 1,
            Some(value) if value > target => high = mid,
            Some(_) => return true,
            None => return false,
        }
    }
    false
}

impl<'log> ObservedState<'log> {
    /// Returns the deterministic evaluation point for this view.
    #[must_use]
    pub fn point(self) -> EventEvaluationPoint {
        self.point
    }

    /// Returns the virtual time where this view is evaluated.
    #[must_use]
    pub fn at(self) -> VirtualTime {
        self.point.at()
    }

    /// Returns the event-log prefix identity backing this view.
    #[must_use]
    pub fn event_log_offset(self) -> EventLogOffset {
        self.event_log_offset
    }

    /// Returns black-box observable events in deterministic log order.
    #[must_use]
    pub fn observable_events(self) -> &'log [ObservableEvent] {
        self.observable_events.as_slice()
    }

    /// Iterates over black-box observable events in deterministic log order
    /// without materializing a contiguous slice.
    pub fn observable_events_iter(
        self,
    ) -> impl DoubleEndedIterator<Item = &'log ObservableEvent> + ExactSizeIterator {
        self.observable_events.iter()
    }

    /// Returns scheduler ordering facts in deterministic log order.
    #[must_use]
    pub fn ordering_facts(self) -> &'log [ObservedOrderingFact] {
        self.ordering_facts.as_slice()
    }

    /// Iterates over scheduler ordering facts in deterministic log order
    /// without materializing a contiguous slice.
    pub fn ordering_facts_iter(
        self,
    ) -> impl DoubleEndedIterator<Item = &'log ObservedOrderingFact> + ExactSizeIterator {
        self.ordering_facts.iter()
    }
}

/// Cross-node ordering information exposed to property predicates.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ObservedOrderingFact {
    /// A scheduled event was resolved at this prefix position.
    ResolvedHappening {
        /// Dense event-log sequence where the fact was recorded.
        sequence: u64,
        /// Virtual time of the event-log entry.
        at: VirtualTime,
        /// Deterministic scheduler key for the resolved event.
        key: ScheduledEventKey,
        /// Resolve class without payload-specific data.
        class: ScheduledEventResolveClass,
    },
    /// A total delivery order was chosen for one virtual time.
    DeliveryOrder {
        /// Dense event-log sequence where the fact was recorded.
        sequence: u64,
        /// Virtual time of the event-log entry.
        at: VirtualTime,
        /// Ordered event keys recorded by the delivery decision.
        order: Vec<EventKey>,
    },
}
