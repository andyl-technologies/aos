//! Streaming host-side assertion evaluator and checkpoint serialization.

use super::*;

/// Streaming host-side assertion evaluator over checked observable state.
#[derive(Clone, Debug)]
pub struct HostAssertionEvaluator {
    pub(super) states: Vec<HostAssertionState>,
    pub(super) guest_marker_states: Vec<GuestMarkerAssertionState>,
    once_latches: Vec<Condition>,
    white_box_policies: BTreeMap<NodeId, WhiteBoxPolicy>,
    code_points: BTreeMap<(NodeId, CodePoint), ResolvedCodePoint>,
    mem_places: BTreeMap<(NodeId, MemPlace), ResolvedMemPlace>,
    terminal_quiescence: Option<SchedulerQuiescence>,
    last_position: Option<HostAssertionPrefixPosition>,
    observed_observable_cursor: Option<HostAssertionObservableCursor>,
    formal_sink: crate::formal_trace::FormalSinkSlot,
}

// Deadline crossing needs only the prior point; checkpoint binding needs its
// offset. Retaining the full checked history here would copy it on every live
// observation even though evaluation uses the newly supplied prefix's facts.
#[derive(Clone, Copy, Debug)]
struct HostAssertionPrefixPosition {
    point: EventEvaluationPoint,
    offset: EventLogOffset,
}

impl HostAssertionPrefixPosition {
    fn from_prefix(prefix: &ConditionEventLogPrefix) -> Self {
        Self {
            point: prefix.point(),
            offset: prefix.event_log_offset(),
        }
    }
}

// Non-serialized cursor recording how many leading observable events in the
// current growing prefix have already been folded into `guest_marker_states`.
// Reconstructed directly from `current_prefix` on checkpoint restore.
#[derive(Clone, Copy, Debug)]
struct HostAssertionObservableCursor {
    base_sequence: u64,
    scheduler_len: usize,
    observable_len: usize,
    first_entry_hash: Option<ContentHash>,
    last_entry_hash: Option<ContentHash>,
}

impl HostAssertionObservableCursor {
    fn from_prefix(prefix: &ConditionEventLogPrefix) -> Self {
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

    fn start_index_for(self, prefix: &ConditionEventLogPrefix) -> usize {
        if self.base_sequence != prefix.base_sequence
            || self.scheduler_len > prefix.scheduler_entries_len()
            || self.observable_len > prefix.observable_events_len()
        {
            return 0;
        }
        if self.observable_len == 0 {
            return 0;
        }
        let first_matches = prefix.scheduler_entry_hash_at(0) == self.first_entry_hash;
        let last_matches = self
            .scheduler_len
            .checked_sub(1)
            .and_then(|last| prefix.scheduler_entry_hash_at(last))
            == self.last_entry_hash;
        if first_matches && last_matches {
            self.observable_len
        } else {
            0
        }
    }
}

const HOST_ASSERTION_CHECKPOINT_MAGIC: &[u8] = b"crucible.host-assertion-continuation.v2\0";
const HOST_ASSERTION_CHECKPOINT_MAX_BYTES: usize = 268_435_456;

/// Process-independent continuation of the streaming host assertion evaluator.
#[derive(Clone, Debug)]
pub struct HostAssertionEvaluatorCheckpoint {
    wire: HostAssertionEvaluatorWire,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HostAssertionEvaluatorWire {
    states: Vec<HostAssertionStateWire>,
    guest_marker_states: Vec<GuestMarkerAssertionState>,
    once_latches: Vec<Vec<u8>>,
    terminal_quiescence: Option<SchedulerQuiescence>,
    last_prefix: Option<EventLogOffset>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HostAssertionStateWire {
    assertion: AssertionId,
    lifecycle: PropertyLifecycleState,
    terminal: Option<HostAssertionTerminal>,
    evaluated: bool,
    eventually_triggered: bool,
    eventually_satisfied_at: Option<VirtualTime>,
    pending_eventually: Vec<EventuallyObligation>,
    proximity: Option<HostAssertionProximityMinimum>,
}

impl HostAssertionEvaluator {
    /// Captures every mutable assertion-evaluation field at the current prefix.
    #[must_use]
    pub fn checkpoint(&self) -> HostAssertionEvaluatorCheckpoint {
        HostAssertionEvaluatorCheckpoint {
            wire: HostAssertionEvaluatorWire {
                states: self
                    .states
                    .iter()
                    .map(|state| HostAssertionStateWire {
                        assertion: state.assertion.id.clone(),
                        lifecycle: state.lifecycle,
                        terminal: state.terminal.clone(),
                        evaluated: state.evaluated,
                        eventually_triggered: state.eventually_triggered,
                        eventually_satisfied_at: state.eventually_satisfied_at,
                        pending_eventually: state.pending_eventually.clone(),
                        proximity: state.proximity.clone(),
                    })
                    .collect(),
                guest_marker_states: self.guest_marker_states.clone(),
                once_latches: self
                    .once_latches
                    .iter()
                    .map(Predicate::to_compact_binary)
                    .collect(),
                terminal_quiescence: self.terminal_quiescence.clone(),
                last_prefix: self.last_position.map(|position| position.offset),
            },
        }
    }
}

impl HostAssertionEvaluatorCheckpoint {
    /// Encodes the complete assertion continuation canonically.
    ///
    /// # Errors
    ///
    /// Returns [`HostAssertionCheckpointError`] when the checkpoint is malformed
    /// or exceeds its hard encoded-size ceiling.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, HostAssertionCheckpointError> {
        validate_host_assertion_wire(&self.wire)?;
        let mut payload = Vec::new();
        ciborium::ser::into_writer(&self.wire, &mut payload)
            .map_err(|_| HostAssertionCheckpointError::Malformed)?;
        if payload.len() > HOST_ASSERTION_CHECKPOINT_MAX_BYTES {
            return Err(HostAssertionCheckpointError::Limit);
        }
        let mut bytes = Vec::with_capacity(HOST_ASSERTION_CHECKPOINT_MAGIC.len() + payload.len());
        bytes.extend_from_slice(HOST_ASSERTION_CHECKPOINT_MAGIC);
        bytes.extend_from_slice(&payload);
        Ok(bytes)
    }

    /// Decodes and validates one canonical assertion continuation.
    ///
    /// # Errors
    ///
    /// Returns [`HostAssertionCheckpointError`] for unsupported, malformed,
    /// noncanonical, or over-limit input.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, HostAssertionCheckpointError> {
        let payload = bytes
            .strip_prefix(HOST_ASSERTION_CHECKPOINT_MAGIC)
            .ok_or(HostAssertionCheckpointError::Version)?;
        if payload.len() > HOST_ASSERTION_CHECKPOINT_MAX_BYTES {
            return Err(HostAssertionCheckpointError::Limit);
        }
        let wire: HostAssertionEvaluatorWire = ciborium::de::from_reader(payload)
            .map_err(|_| HostAssertionCheckpointError::Malformed)?;
        let checkpoint = Self { wire };
        if checkpoint.canonical_bytes()?.as_slice() != bytes {
            return Err(HostAssertionCheckpointError::Noncanonical);
        }
        Ok(checkpoint)
    }

    /// Restores this continuation into an evaluator built from the same properties.
    ///
    /// # Errors
    ///
    /// Returns [`HostAssertionCheckpointError`] when assertion identities or the
    /// current event-log prefix do not match the checkpoint.
    pub fn restore_into(
        &self,
        evaluator: &mut HostAssertionEvaluator,
        current_prefix: &ConditionEventLogPrefix,
    ) -> Result<(), HostAssertionCheckpointError> {
        validate_host_assertion_wire(&self.wire)?;
        if self.wire.states.len() != evaluator.states.len()
            || self
                .wire
                .states
                .iter()
                .zip(&evaluator.states)
                .any(|(wire, state)| wire.assertion != state.assertion.id)
            || self.wire.last_prefix.is_some()
                && self.wire.last_prefix != Some(current_prefix.event_log_offset())
        {
            return Err(HostAssertionCheckpointError::Binding);
        }
        let once_latches = self
            .wire
            .once_latches
            .iter()
            .map(|bytes| Predicate::from_compact_binary(bytes))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| HostAssertionCheckpointError::Malformed)?;
        let mut staged = evaluator.clone();
        for (state, wire) in staged.states.iter_mut().zip(&self.wire.states) {
            state.lifecycle = wire.lifecycle;
            state.terminal = wire.terminal.clone();
            state.evaluated = wire.evaluated;
            state.eventually_triggered = wire.eventually_triggered;
            state.eventually_satisfied_at = wire.eventually_satisfied_at;
            state.pending_eventually = wire.pending_eventually.clone();
            state.proximity = wire.proximity.clone();
        }
        staged.guest_marker_states = self.wire.guest_marker_states.clone();
        staged.once_latches = once_latches;
        staged.terminal_quiescence = self.wire.terminal_quiescence.clone();
        staged.last_position = self
            .wire
            .last_prefix
            .map(|_| HostAssertionPrefixPosition::from_prefix(current_prefix));
        staged.observed_observable_cursor = self
            .wire
            .last_prefix
            .map(|_| HostAssertionObservableCursor::from_prefix(current_prefix));
        *evaluator = staged;
        Ok(())
    }
}

fn validate_host_assertion_wire(
    wire: &HostAssertionEvaluatorWire,
) -> Result<(), HostAssertionCheckpointError> {
    if !wire
        .states
        .windows(2)
        .all(|pair| pair[0].assertion < pair[1].assertion)
        || !wire
            .guest_marker_states
            .windows(2)
            .all(|pair| pair[0].id < pair[1].id)
    {
        return Err(HostAssertionCheckpointError::Noncanonical);
    }
    for predicate in &wire.once_latches {
        Predicate::from_compact_binary(predicate)
            .map_err(|_| HostAssertionCheckpointError::Malformed)?;
    }
    Ok(())
}

/// Error returned by host-assertion continuation encoding and restore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostAssertionCheckpointError {
    /// The envelope semantic version is unsupported.
    Version,
    /// The payload is malformed.
    Malformed,
    /// The payload is valid but not canonical.
    Noncanonical,
    /// The payload exceeds its hard bound.
    Limit,
    /// The continuation does not bind to the admitted properties or log prefix.
    Binding,
}

impl fmt::Display for HostAssertionCheckpointError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version => formatter.write_str("unsupported host-assertion checkpoint version"),
            Self::Malformed => formatter.write_str("malformed host-assertion checkpoint"),
            Self::Noncanonical => formatter.write_str("noncanonical host-assertion checkpoint"),
            Self::Limit => formatter.write_str("host-assertion checkpoint exceeds its size limit"),
            Self::Binding => formatter.write_str("host-assertion checkpoint binding mismatch"),
        }
    }
}

impl Error for HostAssertionCheckpointError {}

impl HostAssertionEvaluator {
    /// Builds an evaluator for the assertions in canonical property order.
    #[must_use]
    pub fn new(properties: &Properties) -> Self {
        let (states, guest_marker_states) = partition_declared_assertions(properties);
        Self {
            states,
            guest_marker_states,
            once_latches: Vec::new(),
            white_box_policies: BTreeMap::new(),
            code_points: BTreeMap::new(),
            mem_places: BTreeMap::new(),
            terminal_quiescence: None,
            last_position: None,
            observed_observable_cursor: None,
            formal_sink: crate::formal_trace::FormalSinkSlot::none(),
        }
    }

    /// Attaches an observational [`FormalEventSink`](crate::formal_trace::FormalEventSink)
    /// for zero-perturbation `TRIGGERS` lifecycle and obligation tracing.
    #[must_use]
    pub fn with_formal_sink(
        mut self,
        sink: std::sync::Arc<dyn crate::formal_trace::FormalEventSink>,
    ) -> Self {
        self.set_formal_sink(Some(sink));
        self
    }

    /// Replaces or clears the observational [`FormalEventSink`](crate::formal_trace::FormalEventSink)
    /// attached to this host assertion evaluator.
    pub fn set_formal_sink(
        &mut self,
        sink: Option<std::sync::Arc<dyn crate::formal_trace::FormalEventSink>>,
    ) {
        self.formal_sink.set(sink);
    }

    /// Adds authoritative white-box opt-in policies for guest marker evaluation.
    #[must_use]
    pub fn with_white_box_policies(
        mut self,
        policies: impl IntoIterator<Item = (NodeId, WhiteBoxPolicy)>,
    ) -> Self {
        self.white_box_policies = policies.into_iter().collect();
        self.observed_observable_cursor = None;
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

    /// Adds catalog-declared guest assertion markers before event-log evaluation.
    #[must_use]
    pub fn with_guest_assertion_catalog(
        mut self,
        catalog: impl IntoIterator<Item = GuestAssertionMarker>,
    ) -> Self {
        for marker in catalog {
            let _ = guest_marker_assertion_state_for(&mut self.guest_marker_states, &marker);
        }
        self.observed_observable_cursor = None;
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

    /// Adds terminal scheduler-quiescence evidence for after-quiescence checks.
    #[must_use]
    pub fn with_terminal_scheduler_quiescence(mut self, quiescence: SchedulerQuiescence) -> Self {
        self.terminal_quiescence = Some(quiescence);
        self
    }

    /// Observes one checked event-log prefix and returns newly terminal outcomes.
    pub fn observe_prefix<O>(
        &mut self,
        prefix: &ConditionEventLogPrefix,
        oracle: &mut O,
    ) -> Vec<HostAssertionOutcome>
    where
        O: HostAssertionOracle + ?Sized,
    {
        let mut outcomes = Vec::new();
        outcomes.extend(self.observe_due_eventually_deadlines(prefix, oracle));
        let once_latches = &mut self.once_latches;
        for state in &mut self.states {
            if let Some(outcome) = observe_host_assertion_state(
                state,
                prefix,
                oracle,
                once_latches,
                &self.white_box_policies,
                &self.code_points,
                &self.mem_places,
                &self.formal_sink,
            ) {
                outcomes.push(outcome);
            }
        }
        let start_index = self
            .observed_observable_cursor
            .map_or(0, |cursor| cursor.start_index_for(prefix));
        let guest_before = if self
            .formal_sink
            .is_enabled(crate::formal_trace::TraceChannel::TRIGGERS)
        {
            Some(
                self.guest_marker_states
                    .iter()
                    .map(|state| (state.id.clone(), state.lifecycle))
                    .collect::<BTreeMap<_, _>>(),
            )
        } else {
            None
        };
        outcomes.extend(observe_guest_marker_assertions(
            &mut self.guest_marker_states,
            prefix,
            start_index,
            &self.white_box_policies,
        ));
        if let Some(before_map) = guest_before {
            let boundary = prefix.point().at().ticks;
            for state in &self.guest_marker_states {
                let from = before_map
                    .get(&state.id)
                    .copied()
                    .unwrap_or(PropertyLifecycleState::Declared);
                emit_trigger_assertion_transition(
                    &self.formal_sink,
                    &state.id,
                    guest_assertion_quantifier_kind(state.kind),
                    from,
                    state.lifecycle,
                    boundary,
                );
            }
        }
        self.last_position = Some(HostAssertionPrefixPosition::from_prefix(prefix));
        self.observed_observable_cursor = Some(HostAssertionObservableCursor::from_prefix(prefix));
        sort_host_assertion_outcomes(&mut outcomes);
        outcomes
    }

    /// Returns current lifecycle states in canonical assertion order.
    #[must_use]
    pub fn lifecycle_states(&self) -> Vec<HostAssertionLifecycle> {
        let mut states = self
            .states
            .iter()
            .map(HostAssertionState::lifecycle)
            .chain(
                self.guest_marker_states
                    .iter()
                    .map(GuestMarkerAssertionState::lifecycle),
            )
            .collect::<Vec<_>>();
        states.sort_by(|left, right| {
            left.assertion
                .cmp(&right.assertion)
                .then_with(|| left.state.cmp(&right.state))
        });
        states
    }

    fn observe_due_eventually_deadlines<O>(
        &mut self,
        prefix: &ConditionEventLogPrefix,
        oracle: &mut O,
    ) -> Vec<HostAssertionOutcome>
    where
        O: HostAssertionOracle + ?Sized,
    {
        let Some(previous_position) = self.last_position else {
            return Vec::new();
        };
        let previous_at = previous_position.point.at().ticks;
        let next_at = prefix.point().at().ticks;
        if next_at <= previous_at {
            return Vec::new();
        }

        let mut deadlines = BTreeSet::new();
        for state in &self.states {
            if state.terminal.is_some() {
                continue;
            }
            for obligation in &state.pending_eventually {
                if obligation.deadline.ticks > previous_at && obligation.deadline.ticks < next_at {
                    deadlines.insert(obligation.deadline);
                }
            }
        }

        let mut outcomes = Vec::new();
        for deadline in deadlines {
            let Some(deadline_prefix) =
                prefix.with_facts_through_point(EventEvaluationPoint::assertion_deadline(deadline))
            else {
                continue;
            };
            let once_latches = &mut self.once_latches;
            for state in &mut self.states {
                if let Some(outcome) = observe_eventually_deadline_state(
                    state,
                    &deadline_prefix,
                    oracle,
                    once_latches,
                    &self.white_box_policies,
                    &self.code_points,
                    &self.mem_places,
                    &self.formal_sink,
                ) {
                    outcomes.push(outcome);
                }
            }
        }
        outcomes
    }

    /// Finalizes all assertions at the supplied terminal event-log prefix.
    pub fn finalize_prefix<O>(
        &mut self,
        prefix: &ConditionEventLogPrefix,
        oracle: &mut O,
    ) -> HostAssertionReport
    where
        O: HostAssertionOracle + ?Sized,
    {
        self.finalize_prefix_with_mode(prefix, oracle, true)
    }

    /// Summarizes assertion outcomes at a non-terminal event-log prefix.
    ///
    /// Event-backed safety violations and already-satisfied liveness assertions
    /// are retained, while unsatisfied end-of-run assertions (`Sometimes`,
    /// `Reachable`, `AfterQuiescence`, and non-expired `Eventually`) remain
    /// non-terminal and are omitted from the report until a terminal boundary.
    pub fn finalize_non_terminal_prefix<O>(
        &mut self,
        prefix: &ConditionEventLogPrefix,
        oracle: &mut O,
    ) -> HostAssertionReport
    where
        O: HostAssertionOracle + ?Sized,
    {
        self.finalize_prefix_with_mode(prefix, oracle, false)
    }

    fn finalize_prefix_with_mode<O>(
        &mut self,
        prefix: &ConditionEventLogPrefix,
        oracle: &mut O,
        is_terminal: bool,
    ) -> HostAssertionReport
    where
        O: HostAssertionOracle + ?Sized,
    {
        self.observe_prefix(prefix, oracle);
        let once_latches = &mut self.once_latches;
        let context = HostConditionContext {
            white_box_policies: &self.white_box_policies,
            code_points: &self.code_points,
            mem_places: &self.mem_places,
            scheduler_quiescence: self.terminal_quiescence.as_ref(),
        };
        for state in &mut self.states {
            if is_terminal {
                finalize_host_assertion_state(
                    state,
                    prefix,
                    oracle,
                    once_latches,
                    context,
                    &self.formal_sink,
                );
            } else {
                finalize_non_terminal_host_assertion_state(
                    state,
                    prefix,
                    &self.white_box_policies,
                    &self.formal_sink,
                );
            }
        }
        let boundary = prefix.point().at().ticks;
        for state in &mut self.guest_marker_states {
            let from = state.lifecycle;
            if is_terminal {
                finalize_guest_marker_assertion_state(state, prefix.point().at());
            } else {
                finalize_non_terminal_guest_marker_assertion_state(state, prefix.point().at());
            }
            emit_trigger_assertion_transition(
                &self.formal_sink,
                &state.id,
                guest_assertion_quantifier_kind(state.kind),
                from,
                state.lifecycle,
                boundary,
            );
        }
        let outcomes = self
            .states
            .iter()
            .filter_map(HostAssertionState::outcome)
            .chain(
                self.guest_marker_states
                    .iter()
                    .filter_map(GuestMarkerAssertionState::outcome),
            )
            .collect::<Vec<_>>();
        let mut outcomes = outcomes;
        sort_host_assertion_outcomes(&mut outcomes);
        let failures = outcomes
            .iter()
            .filter(|outcome| host_assertion_outcome_fails_run(outcome.kind))
            .map(|outcome| {
                AssertionVerdictFailure::new(
                    outcome.assertion.clone(),
                    outcome.at,
                    outcome.reason.clone(),
                )
            })
            .collect::<Vec<_>>();
        let reproduction_artifact = assertion_reproduction_artifact_from_prefix(prefix);
        let violations =
            host_assertion_violations_from_outcomes(&outcomes, prefix, reproduction_artifact);
        let mut proximities = self
            .states
            .iter()
            .filter_map(HostAssertionState::proximity)
            .collect::<Vec<_>>();
        sort_host_assertion_proximities(&mut proximities);
        HostAssertionReport {
            outcomes,
            violations,
            proximities,
            verdict: AssertionRunVerdict::failed(failures),
        }
    }
}
