//! Offline assertion checking, recorded assertion logs, and formal trace export.

use super::*;

/// Deterministic trace artifact intended for external formal tooling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalFormalTraceExport {
    bytes: Vec<u8>,
    content_hash: ContentHash,
    entry_count: u64,
}

impl ExternalFormalTraceExport {
    /// Returns the stable export format label.
    #[must_use]
    pub fn format(&self) -> &'static str {
        "crucible.external-formal-trace.v1"
    }

    /// Returns deterministic trace bytes for external consumers.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the content address of [`Self::bytes`].
    #[must_use]
    pub fn content_hash(&self) -> ContentHash {
        self.content_hash
    }

    /// Returns the number of scheduler event-log entries exported.
    #[must_use]
    pub fn entry_count(&self) -> u64 {
        self.entry_count
    }
}

/// Exporter for external formal trace consumers.
///
/// This type only serializes a retained scheduler event log. It does not load,
/// interpret, or evaluate an external specification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExternalFormalTraceExporter;

impl ExternalFormalTraceExporter {
    /// Exports a retained scheduler event log as deterministic trace bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ConditionEvaluationError`] when the entries are not a dense,
    /// hash-valid scheduler log prefix.
    pub fn export_event_log(
        entries: &[SchedulerEventLogEntry],
    ) -> Result<ExternalFormalTraceExport, ConditionEvaluationError> {
        validate_recorded_event_log_entries(entries)?;
        let entry_count = u64::try_from(entries.len()).map_err(|_| {
            ConditionEvaluationError::NonPrefixEventLogSequence {
                expected: u64::MAX,
                actual: u64::MAX,
            }
        })?;
        let bytes = external_formal_trace_bytes(entries);
        let content_hash = ContentHash::from_bytes(&bytes);
        Ok(ExternalFormalTraceExport {
            bytes,
            content_hash,
            entry_count,
        })
    }
}

/// Offline assertion checker for a retained scheduler event log.
///
/// The checker never drives guests or scheduler state. It reconstructs checked
/// [`ConditionEventLogPrefix`] values from recorded [`SchedulerEventLogEntry`]
/// values and feeds them through [`HostAssertionEvaluator`], so amended property
/// sets can be graded against retained runs.
#[derive(Clone, Debug, Default)]
pub struct OfflineAssertionChecker {
    white_box_policies: BTreeMap<NodeId, WhiteBoxPolicy>,
    guest_assertion_catalog: Vec<GuestAssertionMarker>,
    code_points: BTreeMap<(NodeId, CodePoint), ResolvedCodePoint>,
    mem_places: BTreeMap<(NodeId, MemPlace), ResolvedMemPlace>,
    terminal_quiescence: Option<SchedulerQuiescence>,
}

impl OfflineAssertionChecker {
    /// Builds an offline checker with no white-box marker policy.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds authoritative white-box opt-in policies for guest marker evaluation.
    #[must_use]
    pub fn with_white_box_policies(
        mut self,
        policies: impl IntoIterator<Item = (NodeId, WhiteBoxPolicy)>,
    ) -> Self {
        self.white_box_policies = policies.into_iter().collect();
        self
    }

    /// Adds authoritative white-box opt-in policies from a world definition.
    #[must_use]
    pub fn with_world_white_box_policies(self, world: &World) -> Self {
        self.with_white_box_policies(
            world
                .vm_nodes()
                .iter()
                .map(|node| (node.id.clone(), node.white_box)),
        )
    }

    /// Adds catalog-declared guest assertion markers for offline finalization.
    #[must_use]
    pub fn with_guest_assertion_catalog(
        mut self,
        catalog: impl IntoIterator<Item = GuestAssertionMarker>,
    ) -> Self {
        self.guest_assertion_catalog = catalog.into_iter().collect();
        self
    }

    /// Adds host-side code point resolutions visible to coverage predicates.
    #[must_use]
    pub fn with_resolved_code_points(
        mut self,
        code_points: impl IntoIterator<Item = ((NodeId, CodePoint), ResolvedCodePoint)>,
    ) -> Self {
        self.code_points = code_points.into_iter().collect();
        self
    }

    /// Adds host-side memory place resolutions visible to memory predicates.
    #[must_use]
    pub fn with_resolved_mem_places(
        mut self,
        mem_places: impl IntoIterator<Item = ((NodeId, MemPlace), ResolvedMemPlace)>,
    ) -> Self {
        self.mem_places = mem_places.into_iter().collect();
        self
    }

    /// Populates both resolved code points and memory places from a host
    /// [`ResolvedScenarioSymbols`] table produced by [`resolve_scenario_symbols`].
    #[must_use]
    pub fn with_resolved_scenario_symbols(mut self, resolved: &ResolvedScenarioSymbols) -> Self {
        self.code_points.extend(
            resolved
                .code_points
                .iter()
                .map(|(key, value)| (key.clone(), *value)),
        );
        self.mem_places.extend(
            resolved
                .mem_places
                .iter()
                .map(|(key, value)| (key.clone(), value.clone())),
        );
        self
    }

    /// Adds terminal scheduler-quiescence evidence for after-quiescence checks.
    #[must_use]
    pub fn with_terminal_scheduler_quiescence(mut self, quiescence: SchedulerQuiescence) -> Self {
        self.terminal_quiescence = Some(quiescence);
        self
    }

    /// Grades `properties` against a retained event log using the black-box oracle.
    ///
    /// This entry point is for built-in black-box predicates and guest markers.
    /// Named host predicates that inspect [`ObservedState::event_log_offset`]
    /// should use [`Self::check_run_with_oracle`] with a [`RecordedAssertionLog`]
    /// carrying the exact recorded prefix offsets.
    ///
    /// # Errors
    ///
    /// Returns [`OfflineAssertionCheckError::ConditionEvaluation`] when the
    /// recorded entries are not a dense, hash-valid scheduler log prefix.
    pub fn check_run(
        &self,
        properties: &Properties,
        event_log: &[SchedulerEventLogEntry],
    ) -> Result<HostAssertionReport, OfflineAssertionCheckError> {
        let mut oracle = BlackBoxHostOracle;
        let recorded = RecordedAssertionLog::from_entries(event_log.to_vec());
        self.check_run_internal(properties, &recorded, &mut oracle, false, true)
    }

    /// Grades `properties` against a non-terminal retained event-log prefix.
    ///
    /// Event-backed safety violations and already-satisfied liveness assertions
    /// produce terminal outcomes identically to [`Self::check_run`], while
    /// unsatisfied end-of-run assertions (`Sometimes`, `Reachable`,
    /// `AfterQuiescence`, and non-expired `Eventually`) remain non-terminal.
    ///
    /// # Errors
    ///
    /// Returns [`OfflineAssertionCheckError::ConditionEvaluation`] when the
    /// recorded entries are not a dense, hash-valid scheduler log prefix.
    pub fn check_prefix(
        &self,
        properties: &Properties,
        event_log: &[SchedulerEventLogEntry],
    ) -> Result<HostAssertionReport, OfflineAssertionCheckError> {
        let mut oracle = BlackBoxHostOracle;
        let recorded = RecordedAssertionLog::from_entries(event_log.to_vec());
        self.check_run_internal(properties, &recorded, &mut oracle, false, false)
    }

    /// Grades `properties` against a retained event log using `oracle`.
    ///
    /// The event log is read-only input. Evaluation observes every valid
    /// recorded prefix except the terminal prefix. An observable prefix that
    /// falls behind an earlier evaluation point is deferred only when a trailing
    /// scheduler evaluation boundary proves it belongs to an atomic batch. The
    /// checker then lets
    /// [`HostAssertionEvaluator::finalize_prefix`] observe that terminal prefix
    /// exactly once before applying end-of-run policies. Each observed point is
    /// reconstructed as a [`ConditionEventLogPrefix`] before evaluation. The
    /// supplied [`RecordedAssertionLog`] should carry exact event-log offsets for
    /// every prefix that can be observed by a named host predicate. A retained
    /// offset makes its prefix an authoritative published boundary even when it
    /// ends in an observable entry. Intermediate prefixes without retained
    /// offsets are skipped for custom-oracle checks; the terminal prefix must
    /// always have an exact offset.
    ///
    /// # Errors
    ///
    /// Returns [`OfflineAssertionCheckError::ConditionEvaluation`] when the
    /// recorded entries are not a dense, hash-valid scheduler log prefix,
    /// [`OfflineAssertionCheckError::MissingEventLogOffset`] when the terminal
    /// prefix has no recorded offset, or
    /// [`OfflineAssertionCheckError::EventLogOffsetMismatch`] when a supplied
    /// offset's event count does not match the evaluated prefix length.
    pub fn check_run_with_oracle<O>(
        &self,
        properties: &Properties,
        recorded_log: &RecordedAssertionLog,
        oracle: &mut O,
    ) -> Result<HostAssertionReport, OfflineAssertionCheckError>
    where
        O: HostAssertionOracle + ?Sized,
    {
        self.check_run_internal(properties, recorded_log, oracle, true, true)
    }

    fn check_run_internal<O>(
        &self,
        properties: &Properties,
        recorded_log: &RecordedAssertionLog,
        oracle: &mut O,
        require_recorded_offsets: bool,
        finalize_terminal: bool,
    ) -> Result<HostAssertionReport, OfflineAssertionCheckError>
    where
        O: HostAssertionOracle + ?Sized,
    {
        let mut evaluator = HostAssertionEvaluator::new(properties)
            .with_white_box_policies(self.white_box_policies.clone())
            .with_guest_assertion_catalog(self.guest_assertion_catalog.clone())
            .with_resolved_code_points(
                self.code_points
                    .iter()
                    .map(|(key, value)| ((key.0.clone(), key.1.clone()), *value)),
            )
            .with_resolved_mem_places(
                self.mem_places
                    .iter()
                    .map(|(key, value)| ((key.0.clone(), key.1.clone()), value.clone())),
            );
        if let Some(quiescence) = self.terminal_quiescence.clone() {
            evaluator = evaluator.with_terminal_scheduler_quiescence(quiescence);
        }
        let event_log = recorded_log.entries();
        let terminal_prefix_len = event_log.len();
        let terminal_prefix = condition_prefix_from_recorded_log(
            recorded_log,
            terminal_prefix_len,
            require_recorded_offsets,
        )?;

        // With no host assertion states, only new enabled guest assertion
        // markers can change intermediate outcomes (whether guest assertions
        // were pre-declared in `properties`/`guest_assertion_catalog` or
        // discovered dynamically). Reapplying retained marker payloads is
        // idempotent; guest marker states have no deadlines or lifecycle
        // triggers. Prove temporal eligibility first, retaining the original
        // loop for recorded offsets and invalid or unsupported atomic
        // histories.
        let observe_new_markers_only = !require_recorded_offsets
            && recorded_log.prefix_offsets.is_empty()
            && evaluator.states.is_empty()
            && intermediate_prefix_times_are_visible_or_atomic(event_log);
        let mut pending_enabled_marker = false;
        let mut latest_entry_ticks = 0;
        let mut running_prefix = ConditionEventLogPrefix::genesis();
        let mut pending_start = 0_usize;
        let mut running_max_ticks = 0_u64;

        for index in 0..event_log.len() {
            let prefix_len = index + 1;
            if prefix_len == terminal_prefix_len {
                continue;
            }
            let entry = &event_log[index];
            running_max_ticks = running_max_ticks.max(entry.at().ticks);
            if observe_new_markers_only {
                latest_entry_ticks = latest_entry_ticks.max(entry.at().ticks);
                pending_enabled_marker |= matches!(
                    entry.payload(),
                    SchedulerEventLogPayload::Observable(
                        ObservableEventPayload::GuestAssertionMarker { node, .. }
                    ) if self.white_box_policies.get(node) == Some(&WhiteBoxPolicy::Enabled)
                );
                // An atomic batch can hide a marker until a later visible entry.
                // Observe its first valid original prefix, even before the batch's
                // closing boundary, so violation coordinates remain unchanged.
                if !pending_enabled_marker
                    || latest_entry_ticks > EventEvaluationPoint::event_log_entry(entry).at().ticks
                {
                    continue;
                }
            }

            let prefix_len_u64 = u64::try_from(prefix_len)
                .map_err(|_| OfflineAssertionCheckError::PrefixLengthOverflow { prefix_len })?;
            let recorded_offset = recorded_log.event_log_offset(prefix_len_u64);
            if require_recorded_offsets && recorded_offset.is_none() {
                continue;
            }
            // Avoid cloning and rescanning deferred entries inside a multi-VM
            // atomic batch; the closing evaluation boundary appends the whole
            // batch atomically once `point.at().ticks >= running_max_ticks`.
            if running_max_ticks > EventEvaluationPoint::event_log_entry(entry).at().ticks
                && entry_awaits_atomic_evaluation_boundary(event_log, index)
                && (!require_recorded_offsets || recorded_offset.is_none())
            {
                continue;
            }
            match running_prefix.append_scheduler_entries(event_log[pending_start..=index].to_vec())
            {
                Ok(()) => {
                    pending_start = prefix_len;
                    if !recorded_log.prefix_offsets.is_empty() {
                        running_prefix.prefix_offsets = recorded_log.prefix_offsets.clone();
                    }
                    if let Some(offset) = recorded_offset {
                        if offset.events != prefix_len_u64 {
                            return Err(OfflineAssertionCheckError::EventLogOffsetMismatch {
                                prefix_len: prefix_len_u64,
                                offset_events: offset.events,
                            });
                        }
                        running_prefix.set_event_log_offset(offset);
                    }
                }
                Err(ConditionEvaluationError::FutureEventLogEntry { .. })
                    if entry_awaits_atomic_evaluation_boundary(event_log, index)
                        && (!require_recorded_offsets || recorded_offset.is_none()) =>
                {
                    continue;
                }
                Err(error) => return Err(error.into()),
            }
            evaluator.observe_prefix(&running_prefix, oracle);
            pending_enabled_marker = false;
        }

        if finalize_terminal {
            Ok(evaluator.finalize_prefix(&terminal_prefix, oracle))
        } else {
            Ok(evaluator.finalize_non_terminal_prefix(&terminal_prefix, oracle))
        }
    }
}

/// Proves that intermediate prefixes are visible or deferred by the original atomic rule.
///
/// A hidden observable prefix requires its first non-observable successor to be
/// an evaluation boundary. A hidden causal prefix permits causal and observable
/// successors until that boundary. Resolve these obligations at their first
/// incompatible payload, even if later entries are temporally visible. This
/// authenticates no new facts and visits each already authenticated entry once.
fn intermediate_prefix_times_are_visible_or_atomic(event_log: &[SchedulerEventLogEntry]) -> bool {
    let mut latest_entry_ticks = 0;
    let mut awaiting_observable_boundary = false;
    let mut awaiting_causal_boundary = false;
    let mut awaiting_fault_observation_boundary = false;

    for entry in event_log {
        match entry.payload() {
            SchedulerEventLogPayload::EvaluationBoundary(_) => {
                awaiting_observable_boundary = false;
                awaiting_causal_boundary = false;
                awaiting_fault_observation_boundary = false;
            }
            SchedulerEventLogPayload::Observable(_) => {
                if awaiting_fault_observation_boundary {
                    return false;
                }
            }
            SchedulerEventLogPayload::FaultObservation(_) => {
                if awaiting_observable_boundary || awaiting_causal_boundary {
                    return false;
                }
            }
            SchedulerEventLogPayload::ResolvedHappening(_)
            | SchedulerEventLogPayload::Decision(_) => {
                if awaiting_observable_boundary || awaiting_fault_observation_boundary {
                    return false;
                }
            }
            _ => {
                if awaiting_observable_boundary
                    || awaiting_causal_boundary
                    || awaiting_fault_observation_boundary
                {
                    return false;
                }
            }
        }

        latest_entry_ticks = latest_entry_ticks.max(entry.at().ticks);
        if latest_entry_ticks > EventEvaluationPoint::event_log_entry(entry).at().ticks {
            match entry.payload() {
                SchedulerEventLogPayload::Observable(_) => awaiting_observable_boundary = true,
                SchedulerEventLogPayload::FaultObservation(_) => {
                    awaiting_fault_observation_boundary = true;
                }
                SchedulerEventLogPayload::ResolvedHappening(_)
                | SchedulerEventLogPayload::Decision(_) => {
                    awaiting_causal_boundary = true;
                }
                _ => return false,
            }
        }
    }

    !awaiting_observable_boundary
        && !awaiting_causal_boundary
        && !awaiting_fault_observation_boundary
}

/// Reports whether an unpublished entry belongs to a completed atomic batch.
fn entry_awaits_atomic_evaluation_boundary(
    event_log: &[SchedulerEventLogEntry],
    index: usize,
) -> bool {
    let trailing_batch = &event_log[index + 1..];
    match event_log[index].payload() {
        SchedulerEventLogPayload::Observable(_) => trailing_batch
            .iter()
            .find(|entry| !matches!(entry.payload(), SchedulerEventLogPayload::Observable(_)))
            .is_some_and(|entry| {
                matches!(
                    entry.payload(),
                    SchedulerEventLogPayload::EvaluationBoundary(_)
                )
            }),
        SchedulerEventLogPayload::FaultObservation(_) => trailing_batch
            .iter()
            .find(|entry| {
                !matches!(
                    entry.payload(),
                    SchedulerEventLogPayload::FaultObservation(_)
                )
            })
            .is_some_and(|entry| {
                matches!(
                    entry.payload(),
                    SchedulerEventLogPayload::EvaluationBoundary(_)
                )
            }),
        SchedulerEventLogPayload::ResolvedHappening(_) | SchedulerEventLogPayload::Decision(_) => {
            // Quantum EMIT publishes causal entries and their evaluation boundary
            // in one segment. A physical delivery can precede the prior point,
            // but no reader can observe its intermediate flat prefix.
            trailing_batch
                .iter()
                .find(|entry| {
                    !matches!(
                        entry.payload(),
                        SchedulerEventLogPayload::ResolvedHappening(_)
                            | SchedulerEventLogPayload::Decision(_)
                            | SchedulerEventLogPayload::Observable(_)
                    )
                })
                .is_some_and(|entry| {
                    matches!(
                        entry.payload(),
                        SchedulerEventLogPayload::EvaluationBoundary(_)
                    )
                })
        }
        _ => false,
    }
}

/// Retained assertion-checking view of a recorded scheduler event log.
///
/// Custom host predicate oracles can inspect [`ObservedState::event_log_offset`].
/// To make those predicates byte-identical online and offline, this value stores
/// the scheduler entries plus offsets reconstructed from retained event-log
/// segments using the scheduler's canonical segment and prefix hashing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedAssertionLog {
    pub(in crate::trigger) entries: Vec<SchedulerEventLogEntry>,
    pub(in crate::trigger) prefix_offsets: BTreeMap<u64, EventLogOffset>,
}

impl RecordedAssertionLog {
    /// Builds a recorded log from scheduler entries without segment offsets.
    ///
    /// This is sufficient for [`OfflineAssertionChecker::check_run`], whose
    /// default black-box oracle cannot inspect event-log offsets. Custom host
    /// oracles should use [`Self::from_segments`] so evaluated prefixes carry the
    /// same offsets the scheduler observed online.
    #[must_use]
    pub fn from_entries(entries: Vec<SchedulerEventLogEntry>) -> Self {
        Self {
            entries,
            prefix_offsets: BTreeMap::new(),
        }
    }

    /// Builds a recorded log and appends one terminal quantum evaluation boundary.
    #[must_use]
    pub fn from_entries_with_quantum_evaluation_boundary(
        mut entries: Vec<SchedulerEventLogEntry>,
        sequence: u64,
        at: VirtualTime,
    ) -> Self {
        entries.push(SchedulerEventLogEntry::evaluation_boundary(
            sequence,
            at,
            SchedulerEvaluationBoundaryKind::Quantum,
        ));
        Self::from_entries(entries)
    }

    /// Builds a recorded log from retained scheduler event-log segments.
    ///
    /// Each segment is folded in order with the same canonical segment bytes and
    /// prefix hash material used by scheduler EMIT. Offsets are recorded at every
    /// segment boundary, including the zero-entry genesis prefix.
    ///
    /// # Errors
    ///
    /// Returns [`OfflineAssertionCheckError::EventLogSegmentLengthOverflow`] when
    /// a segment byte length cannot fit in `u64`,
    /// [`OfflineAssertionCheckError::EventLogByteOffsetOverflow`] when cumulative
    /// bytes overflow, or [`OfflineAssertionCheckError::EventLogEventCountOverflow`]
    /// when cumulative event count overflows.
    pub fn from_segments(
        segments: impl IntoIterator<Item = Vec<SchedulerEventLogEntry>>,
    ) -> Result<Self, OfflineAssertionCheckError> {
        let mut entries = Vec::new();
        let mut prefix_offsets = BTreeMap::new();
        let mut prefix = scheduler_event_log_empty_prefix();
        let mut bytes = 0_u64;
        let mut events = 0_u64;
        prefix_offsets.insert(events, EventLogOffset::new(prefix, bytes, events));

        for segment in segments {
            if segment.is_empty() {
                continue;
            }
            let segment_bytes = scheduler_event_log_segment_bytes(prefix, &segment);
            let segment_hash = ContentHash::from_bytes(&segment_bytes);
            let previous_prefix = prefix;
            let appended_bytes = u64::try_from(segment_bytes.len()).map_err(|_| {
                OfflineAssertionCheckError::EventLogSegmentLengthOverflow {
                    segment_len: segment_bytes.len(),
                }
            })?;
            bytes = bytes.checked_add(appended_bytes).ok_or(
                OfflineAssertionCheckError::EventLogByteOffsetOverflow {
                    bytes,
                    appended_bytes,
                },
            )?;
            let appended_events = u64::try_from(segment.len()).map_err(|_| {
                OfflineAssertionCheckError::EventLogEventCountOverflow {
                    events,
                    appended_events: u64::MAX,
                }
            })?;
            events = events.checked_add(appended_events).ok_or(
                OfflineAssertionCheckError::EventLogEventCountOverflow {
                    events,
                    appended_events,
                },
            )?;
            let prefix_material = format!(
                "previous_prefix={}\nappended_segment={}\nbytes={bytes}\nevents={events}",
                previous_prefix.to_hex(),
                segment_hash.to_hex(),
            );
            prefix = ContentHash::from_canonical_material(
                "crucible.scheduler.event-log.prefix.v2",
                &prefix_material,
            );
            prefix_offsets.insert(
                events,
                EventLogOffset::with_appended_segment(previous_prefix, bytes, events, segment_hash),
            );
            entries.extend(segment);
        }

        Ok(Self {
            entries,
            prefix_offsets,
        })
    }

    /// Returns retained scheduler event-log entries.
    #[must_use]
    pub fn entries(&self) -> &[SchedulerEventLogEntry] {
        &self.entries
    }

    /// Returns the reconstructed event-log offset for `prefix_len`, if retained.
    #[must_use]
    pub fn event_log_offset(&self, prefix_len: u64) -> Option<EventLogOffset> {
        self.prefix_offsets.get(&prefix_len).copied()
    }
}

/// Error returned by offline assertion checking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfflineAssertionCheckError {
    /// A recorded scheduler prefix failed condition-prefix validation.
    ConditionEvaluation(ConditionEvaluationError),
    /// A custom-oracle check lacks the exact event-log offset for a prefix.
    MissingEventLogOffset {
        /// Number of scheduler entries visible in the evaluated prefix.
        prefix_len: u64,
    },
    /// A supplied event-log offset does not describe the evaluated prefix.
    EventLogOffsetMismatch {
        /// Number of scheduler entries visible in the evaluated prefix.
        prefix_len: u64,
        /// Event count stored in the supplied offset.
        offset_events: u64,
    },
    /// The platform prefix length could not be represented in the recorded format.
    PrefixLengthOverflow {
        /// Number of scheduler entries visible in the evaluated prefix.
        prefix_len: usize,
    },
    /// A retained event-log segment's canonical byte length exceeded `u64`.
    EventLogSegmentLengthOverflow {
        /// Segment byte length that could not be represented.
        segment_len: usize,
    },
    /// Cumulative event-log byte offsets overflowed.
    EventLogByteOffsetOverflow {
        /// Cumulative bytes before the segment was folded.
        bytes: u64,
        /// Bytes appended by the segment.
        appended_bytes: u64,
    },
    /// Cumulative event-log event counts overflowed.
    EventLogEventCountOverflow {
        /// Cumulative events before the segment was folded.
        events: u64,
        /// Events appended by the segment.
        appended_events: u64,
    },
}

impl fmt::Display for OfflineAssertionCheckError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConditionEvaluation(error) => write!(formatter, "{error}"),
            Self::MissingEventLogOffset { prefix_len } => write!(
                formatter,
                "offline assertion log is missing event-log offset for prefix length {prefix_len}"
            ),
            Self::EventLogOffsetMismatch {
                prefix_len,
                offset_events,
            } => write!(
                formatter,
                "offline assertion log offset for prefix length {prefix_len} carries event count {offset_events}"
            ),
            Self::PrefixLengthOverflow { prefix_len } => write!(
                formatter,
                "offline assertion log prefix length {prefix_len} does not fit in u64"
            ),
            Self::EventLogSegmentLengthOverflow { segment_len } => write!(
                formatter,
                "offline assertion log segment length {segment_len} does not fit in u64"
            ),
            Self::EventLogByteOffsetOverflow {
                bytes,
                appended_bytes,
            } => write!(
                formatter,
                "offline assertion log byte offset overflow: bytes={bytes} appended_bytes={appended_bytes}"
            ),
            Self::EventLogEventCountOverflow {
                events,
                appended_events,
            } => write!(
                formatter,
                "offline assertion log event count overflow: events={events} appended_events={appended_events}"
            ),
        }
    }
}

impl Error for OfflineAssertionCheckError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ConditionEvaluation(error) => Some(error),
            Self::MissingEventLogOffset { .. }
            | Self::EventLogOffsetMismatch { .. }
            | Self::PrefixLengthOverflow { .. }
            | Self::EventLogSegmentLengthOverflow { .. }
            | Self::EventLogByteOffsetOverflow { .. }
            | Self::EventLogEventCountOverflow { .. } => None,
        }
    }
}

impl From<ConditionEvaluationError> for OfflineAssertionCheckError {
    fn from(error: ConditionEvaluationError) -> Self {
        Self::ConditionEvaluation(error)
    }
}
