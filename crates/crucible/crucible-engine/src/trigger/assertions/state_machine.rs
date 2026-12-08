//! Per-assertion lifecycle state machines and prefix observation/finalization.

use super::*;

#[derive(Clone, Debug)]
pub(in crate::trigger) struct HostAssertionState {
    pub(super) assertion: AssertionDef,
    pub(super) lifecycle: PropertyLifecycleState,
    pub(super) terminal: Option<HostAssertionTerminal>,
    pub(super) evaluated: bool,
    pub(super) eventually_triggered: bool,
    pub(super) eventually_satisfied_at: Option<VirtualTime>,
    pub(super) pending_eventually: Vec<EventuallyObligation>,
    pub(super) proximity: Option<HostAssertionProximityMinimum>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(in crate::trigger) struct GuestMarkerAssertionState {
    pub(in crate::trigger) id: AssertionId,
    pub(in crate::trigger) lifecycle: PropertyLifecycleState,
    pub(in crate::trigger) message: String,
    pub(in crate::trigger) kind: GuestAssertionKind,
    pub(in crate::trigger) must_hit: bool,
    pub(in crate::trigger) details: Vec<GuestAssertionDetail>,
    pub(in crate::trigger) location: String,
    pub(in crate::trigger) observed_true: bool,
    pub(in crate::trigger) last_icount: Option<Icount>,
    pub(in crate::trigger) last_node: Option<NodeId>,
    pub(in crate::trigger) terminal: Option<HostAssertionTerminal>,
    pub(in crate::trigger) declared_message: Option<String>,
}

impl GuestMarkerAssertionState {
    pub(in crate::trigger) fn new(marker: &GuestAssertionMarker) -> Self {
        Self {
            id: marker.id.clone(),
            lifecycle: PropertyLifecycleState::Declared,
            message: marker.message.clone(),
            kind: marker.kind,
            must_hit: marker.must_hit,
            details: marker.details.clone(),
            location: marker.location.clone(),
            observed_true: false,
            last_icount: None,
            last_node: None,
            terminal: None,
            declared_message: None,
        }
    }

    pub(super) fn lifecycle(&self) -> HostAssertionLifecycle {
        HostAssertionLifecycle {
            assertion: self.id.clone(),
            state: self.lifecycle,
        }
    }

    pub(super) fn outcome(&self) -> Option<HostAssertionOutcome> {
        self.terminal.as_ref().map(|terminal| HostAssertionOutcome {
            assertion: self.id.clone(),
            quantifier: guest_assertion_quantifier_kind(self.kind),
            at: terminal.at,
            kind: terminal.kind,
            lifecycle: terminal.lifecycle,
            message: self.message.clone(),
            reason: terminal.reason.clone(),
            evidence: terminal.evidence.clone(),
        })
    }

    pub(in crate::trigger) fn terminal(
        &mut self,
        kind: HostAssertionOutcomeKind,
        at: VirtualTime,
        reason: impl Into<String>,
    ) -> Option<HostAssertionOutcome> {
        self.terminal_with_evidence(kind, at, reason, None)
    }

    pub(in crate::trigger) fn terminal_with_evidence(
        &mut self,
        kind: HostAssertionOutcomeKind,
        at: VirtualTime,
        reason: impl Into<String>,
        evidence: Option<HostAssertionViolationEvidence>,
    ) -> Option<HostAssertionOutcome> {
        if self.terminal.is_some() {
            return None;
        }
        let lifecycle = lifecycle_for_outcome_kind(kind);
        self.lifecycle = lifecycle;
        self.terminal = Some(HostAssertionTerminal {
            kind,
            lifecycle,
            at,
            reason: reason.into(),
            evidence,
        });
        self.outcome()
    }
}

impl HostAssertionState {
    pub(in crate::trigger) fn new(assertion: &AssertionDef) -> Self {
        Self {
            assertion: assertion.clone(),
            lifecycle: PropertyLifecycleState::Declared,
            terminal: None,
            evaluated: false,
            eventually_triggered: false,
            eventually_satisfied_at: None,
            pending_eventually: Vec::new(),
            proximity: None,
        }
    }

    pub(super) fn lifecycle(&self) -> HostAssertionLifecycle {
        HostAssertionLifecycle {
            assertion: self.assertion.id.clone(),
            state: self.lifecycle,
        }
    }

    pub(super) fn outcome(&self) -> Option<HostAssertionOutcome> {
        self.terminal.as_ref().map(|terminal| HostAssertionOutcome {
            assertion: self.assertion.id.clone(),
            quantifier: property_quantifier_kind(&self.assertion.property),
            at: terminal.at,
            kind: terminal.kind,
            lifecycle: terminal.lifecycle,
            message: self.assertion.message.clone(),
            reason: terminal.reason.clone(),
            evidence: terminal.evidence.clone(),
        })
    }

    fn terminal(
        &mut self,
        kind: HostAssertionOutcomeKind,
        at: VirtualTime,
        reason: impl Into<String>,
    ) -> Option<HostAssertionOutcome> {
        self.terminal_with_evidence(kind, at, reason, None)
    }

    fn terminal_with_evidence(
        &mut self,
        kind: HostAssertionOutcomeKind,
        at: VirtualTime,
        reason: impl Into<String>,
        evidence: Option<HostAssertionViolationEvidence>,
    ) -> Option<HostAssertionOutcome> {
        if self.terminal.is_some() {
            return None;
        }
        let lifecycle = lifecycle_for_outcome_kind(kind);
        self.lifecycle = lifecycle;
        self.terminal = Some(HostAssertionTerminal {
            kind,
            lifecycle,
            at,
            reason: reason.into(),
            evidence,
        });
        self.outcome()
    }

    fn observe_proximity(&mut self, prefix: &ConditionEventLogPrefix, distance: u128) {
        let candidate = HostAssertionProximityMinimum {
            distance,
            at: prefix.point().at(),
            event_log_offset: prefix.event_log_offset(),
        };
        let should_replace = match self.proximity.as_ref() {
            Some(current) => candidate.is_better_than(current),
            None => true,
        };
        if should_replace {
            self.proximity = Some(candidate);
        }
    }

    pub(super) fn proximity(&self) -> Option<HostAssertionProximity> {
        let terminal = self.terminal.as_ref()?;
        if !property_proximity_is_reportable(
            &self.assertion.property,
            terminal.kind,
            self.eventually_triggered,
        ) {
            return None;
        }
        let minimum = self.proximity.as_ref()?;
        Some(HostAssertionProximity {
            assertion: self.assertion.id.clone(),
            quantifier: property_quantifier_kind(&self.assertion.property),
            distance: minimum.distance,
            at: minimum.at,
            event_log_offset: minimum.event_log_offset,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(in crate::trigger) struct HostAssertionTerminal {
    pub(super) kind: HostAssertionOutcomeKind,
    pub(super) lifecycle: PropertyLifecycleState,
    pub(super) at: VirtualTime,
    pub(super) reason: String,
    pub(super) evidence: Option<HostAssertionViolationEvidence>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(in crate::trigger) struct HostAssertionProximityMinimum {
    pub(super) distance: u128,
    pub(super) at: VirtualTime,
    pub(super) event_log_offset: EventLogOffset,
}

impl HostAssertionProximityMinimum {
    fn is_better_than(&self, current: &Self) -> bool {
        self.distance
            .cmp(&current.distance)
            .then_with(|| self.at.ticks.cmp(&current.at.ticks))
            .then_with(|| {
                self.event_log_offset
                    .events
                    .cmp(&current.event_log_offset.events)
            })
            .then_with(|| {
                self.event_log_offset
                    .bytes
                    .cmp(&current.event_log_offset.bytes)
            })
            .is_lt()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(in crate::trigger) struct EventuallyObligation {
    pub(super) triggered_at: VirtualTime,
    pub(super) deadline: VirtualTime,
}

pub(in crate::trigger) fn observe_host_assertion_state<O>(
    state: &mut HostAssertionState,
    prefix: &ConditionEventLogPrefix,
    oracle: &mut O,
    once_latches: &mut Vec<Condition>,
    white_box_policies: &BTreeMap<NodeId, WhiteBoxPolicy>,
    code_points: &BTreeMap<(NodeId, CodePoint), ResolvedCodePoint>,
    mem_places: &BTreeMap<(NodeId, MemPlace), ResolvedMemPlace>,
) -> Option<HostAssertionOutcome>
where
    O: HostAssertionOracle + ?Sized,
{
    if state.terminal.is_some() {
        return None;
    }

    let at = prefix.point().at();
    let property = state.assertion.property.clone();
    match property {
        Property::Always { predicate } => {
            if prefix.event_log_offset().events == 0 {
                return None;
            }
            state.evaluated = true;
            state.lifecycle = PropertyLifecycleState::Passing;
            if host_condition_is_true(
                prefix,
                &predicate,
                oracle,
                once_latches,
                white_box_policies,
                code_points,
                mem_places,
                None,
            ) {
                None
            } else {
                state.terminal_with_evidence(
                    HostAssertionOutcomeKind::Violated,
                    at,
                    "always predicate was false",
                    Some(condition_violation_evidence(
                        prefix,
                        &predicate,
                        false,
                        white_box_policies,
                    )),
                )
            }
        }
        Property::Sometimes { predicate } => {
            state.evaluated = true;
            state.lifecycle = PropertyLifecycleState::Passing;
            let mut leaf_cache = HostConditionEvaluationCache::new();
            let satisfied = host_condition_is_true_with_cache(
                prefix,
                &predicate,
                oracle,
                once_latches,
                &mut leaf_cache,
                white_box_policies,
                code_points,
                mem_places,
                None,
            );
            let distance = host_condition_distance_to_satisfaction(
                prefix,
                &predicate,
                oracle,
                once_latches,
                &mut leaf_cache,
                white_box_policies,
                code_points,
                mem_places,
                None,
            );
            state.observe_proximity(prefix, distance);
            if satisfied {
                state.terminal(
                    HostAssertionOutcomeKind::Satisfied,
                    at,
                    "sometimes predicate became true",
                )
            } else {
                None
            }
        }
        Property::Eventually {
            trigger,
            property,
            deadline,
        } => {
            let mut leaf_cache = HostConditionEvaluationCache::new();
            observe_eventually_assertion(
                state,
                prefix,
                oracle,
                &trigger,
                &property,
                deadline,
                once_latches,
                &mut leaf_cache,
                white_box_policies,
                code_points,
                mem_places,
            )
        }
        Property::AfterQuiescence { .. } => None,
        Property::Reachable {
            predicate,
            expectation,
        } => observe_reachability_assertion(
            state,
            prefix,
            oracle,
            once_latches,
            white_box_policies,
            code_points,
            mem_places,
            &predicate,
            expectation,
        ),
    }
}

// crucible-lint: allow rust-allow -- local exception is documented at the allow site.
#[allow(clippy::too_many_arguments)]
pub(in crate::trigger) fn observe_eventually_assertion<O>(
    state: &mut HostAssertionState,
    prefix: &ConditionEventLogPrefix,
    oracle: &mut O,
    trigger: &Condition,
    property: &Condition,
    deadline: VirtualTime,
    once_latches: &mut Vec<Condition>,
    leaf_cache: &mut HostConditionEvaluationCache,
    white_box_policies: &BTreeMap<NodeId, WhiteBoxPolicy>,
    code_points: &BTreeMap<(NodeId, CodePoint), ResolvedCodePoint>,
    mem_places: &BTreeMap<(NodeId, MemPlace), ResolvedMemPlace>,
) -> Option<HostAssertionOutcome>
where
    O: HostAssertionOracle + ?Sized,
{
    let at = prefix.point().at();
    state.evaluated = true;
    if state.lifecycle == PropertyLifecycleState::Declared {
        state.lifecycle = PropertyLifecycleState::Passing;
    }
    if let Some(expired) = state
        .pending_eventually
        .iter()
        .copied()
        .find(|obligation| at.ticks > obligation.deadline.ticks)
    {
        return state.terminal_with_evidence(
            HostAssertionOutcomeKind::Violated,
            expired.deadline,
            format!(
                "eventually deadline expired after trigger at {}",
                expired.triggered_at.ticks
            ),
            Some(condition_violation_evidence_at(
                prefix,
                EventEvaluationPoint::assertion_deadline(expired.deadline),
                property,
                false,
                white_box_policies,
            )),
        );
    }

    if !state.eventually_triggered
        && host_condition_is_true_with_cache(
            prefix,
            trigger,
            oracle,
            once_latches,
            leaf_cache,
            white_box_policies,
            code_points,
            mem_places,
            None,
        )
    {
        state.eventually_triggered = true;
        state.lifecycle = PropertyLifecycleState::Failing;
        state.pending_eventually.push(EventuallyObligation {
            triggered_at: at,
            deadline: eventually_deadline(at, deadline),
        });
    }

    let property_satisfied = !state.pending_eventually.is_empty()
        && host_condition_is_true_with_cache(
            prefix,
            property,
            oracle,
            once_latches,
            leaf_cache,
            white_box_policies,
            code_points,
            mem_places,
            None,
        );
    if !state.pending_eventually.is_empty() {
        let distance = host_condition_distance_to_satisfaction(
            prefix,
            property,
            oracle,
            once_latches,
            leaf_cache,
            white_box_policies,
            code_points,
            mem_places,
            None,
        );
        state.observe_proximity(prefix, distance);
    }
    if property_satisfied {
        state.pending_eventually.clear();
        state.eventually_satisfied_at = Some(at);
        return state.terminal(
            HostAssertionOutcomeKind::Satisfied,
            at,
            "eventually predicate became true",
        );
    } else if let Some(expired) = state
        .pending_eventually
        .iter()
        .copied()
        .find(|obligation| at.ticks >= obligation.deadline.ticks)
    {
        return state.terminal_with_evidence(
            HostAssertionOutcomeKind::Violated,
            expired.deadline,
            format!(
                "eventually deadline expired after trigger at {}",
                expired.triggered_at.ticks
            ),
            Some(condition_violation_evidence_at(
                prefix,
                EventEvaluationPoint::assertion_deadline(expired.deadline),
                property,
                false,
                white_box_policies,
            )),
        );
    }

    None
}

pub(in crate::trigger) fn observe_eventually_deadline_state<O>(
    state: &mut HostAssertionState,
    prefix: &ConditionEventLogPrefix,
    oracle: &mut O,
    once_latches: &mut Vec<Condition>,
    white_box_policies: &BTreeMap<NodeId, WhiteBoxPolicy>,
    code_points: &BTreeMap<(NodeId, CodePoint), ResolvedCodePoint>,
    mem_places: &BTreeMap<(NodeId, MemPlace), ResolvedMemPlace>,
) -> Option<HostAssertionOutcome>
where
    O: HostAssertionOracle + ?Sized,
{
    if state.terminal.is_some() || state.pending_eventually.is_empty() {
        return None;
    }

    let Property::Eventually { property, .. } = state.assertion.property.clone() else {
        return None;
    };
    let at = prefix.point().at();
    state.lifecycle = PropertyLifecycleState::Failing;
    let mut leaf_cache = HostConditionEvaluationCache::new();
    if host_condition_is_true_with_cache(
        prefix,
        &property,
        oracle,
        once_latches,
        &mut leaf_cache,
        white_box_policies,
        code_points,
        mem_places,
        None,
    ) {
        state.pending_eventually.clear();
        state.eventually_satisfied_at = Some(at);
        return state.terminal(
            HostAssertionOutcomeKind::Satisfied,
            at,
            "eventually predicate became true",
        );
    }
    let distance = host_condition_distance_to_satisfaction(
        prefix,
        &property,
        oracle,
        once_latches,
        &mut leaf_cache,
        white_box_policies,
        code_points,
        mem_places,
        None,
    );
    state.observe_proximity(prefix, distance);

    let expired = state
        .pending_eventually
        .iter()
        .copied()
        .find(|obligation| at.ticks >= obligation.deadline.ticks)?;
    state.terminal_with_evidence(
        HostAssertionOutcomeKind::Violated,
        expired.deadline,
        format!(
            "eventually deadline expired after trigger at {}",
            expired.triggered_at.ticks
        ),
        Some(condition_violation_evidence(
            prefix,
            &property,
            false,
            white_box_policies,
        )),
    )
}

// crucible-lint: allow rust-allow -- local exception is documented at the allow site.
#[allow(clippy::too_many_arguments)]
pub(in crate::trigger) fn observe_reachability_assertion<O>(
    state: &mut HostAssertionState,
    prefix: &ConditionEventLogPrefix,
    oracle: &mut O,
    once_latches: &mut Vec<Condition>,
    white_box_policies: &BTreeMap<NodeId, WhiteBoxPolicy>,
    code_points: &BTreeMap<(NodeId, CodePoint), ResolvedCodePoint>,
    mem_places: &BTreeMap<(NodeId, MemPlace), ResolvedMemPlace>,
    predicate: &Condition,
    expectation: ReachabilityExpectation,
) -> Option<HostAssertionOutcome>
where
    O: HostAssertionOracle + ?Sized,
{
    state.evaluated = true;
    state.lifecycle = PropertyLifecycleState::Passing;
    let mut leaf_cache = HostConditionEvaluationCache::new();
    let reached = host_condition_is_true_with_cache(
        prefix,
        predicate,
        oracle,
        once_latches,
        &mut leaf_cache,
        white_box_policies,
        code_points,
        mem_places,
        None,
    );
    if matches!(expectation, ReachabilityExpectation::Reachable { .. }) {
        let distance = host_condition_distance_to_satisfaction(
            prefix,
            predicate,
            oracle,
            once_latches,
            &mut leaf_cache,
            white_box_policies,
            code_points,
            mem_places,
            None,
        );
        state.observe_proximity(prefix, distance);
    }
    match (expectation, reached) {
        (ReachabilityExpectation::Reachable { .. }, true) => state.terminal(
            HostAssertionOutcomeKind::Satisfied,
            prefix.point().at(),
            "reachable predicate became true",
        ),
        (ReachabilityExpectation::Unreachable, true) => state.terminal_with_evidence(
            HostAssertionOutcomeKind::Violated,
            prefix.point().at(),
            "unreachable predicate became true",
            Some(condition_violation_evidence(
                prefix,
                predicate,
                true,
                white_box_policies,
            )),
        ),
        (
            ReachabilityExpectation::Reachable { .. } | ReachabilityExpectation::Unreachable,
            false,
        ) => None,
    }
}

// crucible-lint: allow rust-allow -- local exception is documented at the allow site.
#[allow(clippy::too_many_arguments)]
pub(in crate::trigger) fn finalize_host_assertion_state<O>(
    state: &mut HostAssertionState,
    prefix: &ConditionEventLogPrefix,
    oracle: &mut O,
    once_latches: &mut Vec<Condition>,
    white_box_policies: &BTreeMap<NodeId, WhiteBoxPolicy>,
    code_points: &BTreeMap<(NodeId, CodePoint), ResolvedCodePoint>,
    mem_places: &BTreeMap<(NodeId, MemPlace), ResolvedMemPlace>,
    terminal_quiescence: Option<&SchedulerQuiescence>,
) where
    O: HostAssertionOracle + ?Sized,
{
    if state.terminal.is_some() {
        return;
    }

    let at = prefix.point().at();
    let property = state.assertion.property.clone();
    match property {
        Property::Always { .. } => {
            if state.evaluated {
                state.terminal(
                    HostAssertionOutcomeKind::Passed,
                    at,
                    "always predicate stayed true",
                );
            } else {
                state.terminal(
                    HostAssertionOutcomeKind::NeverEvaluated,
                    at,
                    "always predicate scope was never evaluated",
                );
            }
        }
        Property::Sometimes { predicate } => {
            state.terminal_with_evidence(
                HostAssertionOutcomeKind::Violated,
                at,
                "sometimes predicate never became true",
                Some(condition_violation_evidence(
                    prefix,
                    &predicate,
                    false,
                    white_box_policies,
                )),
            );
        }
        Property::Eventually {
            trigger, property, ..
        } => {
            finalize_eventually_assertion(state, prefix, &trigger, &property, white_box_policies);
        }
        Property::AfterQuiescence { predicate } => {
            if host_condition_is_true(
                prefix,
                &predicate,
                oracle,
                once_latches,
                white_box_policies,
                code_points,
                mem_places,
                terminal_quiescence,
            ) {
                state.terminal(
                    HostAssertionOutcomeKind::Passed,
                    at,
                    "after-quiescence predicate was true",
                );
            } else {
                state.terminal_with_evidence(
                    HostAssertionOutcomeKind::Violated,
                    at,
                    "after-quiescence predicate was false",
                    Some(condition_violation_evidence(
                        prefix,
                        &predicate,
                        false,
                        white_box_policies,
                    )),
                );
            }
        }
        Property::Reachable {
            predicate,
            expectation,
        } => match expectation {
            ReachabilityExpectation::Reachable { on_unreached } => match on_unreached {
                ReachableDisposition::Warn => {
                    state.terminal(
                        HostAssertionOutcomeKind::NeverReachedWarn,
                        at,
                        "reachable predicate was never reached",
                    );
                }
                ReachableDisposition::Fail => {
                    state.terminal_with_evidence(
                        HostAssertionOutcomeKind::NeverReachedFail,
                        at,
                        "reachable predicate was never reached",
                        Some(condition_violation_evidence(
                            prefix,
                            &predicate,
                            false,
                            white_box_policies,
                        )),
                    );
                }
            },
            ReachabilityExpectation::Unreachable => {
                state.terminal(
                    HostAssertionOutcomeKind::Passed,
                    at,
                    "unreachable predicate stayed false",
                );
            }
        },
    }
}

pub(in crate::trigger) fn finalize_non_terminal_host_assertion_state(
    state: &mut HostAssertionState,
    prefix: &ConditionEventLogPrefix,
    white_box_policies: &BTreeMap<NodeId, WhiteBoxPolicy>,
) {
    if state.terminal.is_some() {
        return;
    }

    let at = prefix.point().at();
    match &state.assertion.property {
        Property::Always { .. } => {
            if state.evaluated {
                state.terminal(
                    HostAssertionOutcomeKind::Passed,
                    at,
                    "always predicate stayed true",
                );
            } else {
                state.terminal(
                    HostAssertionOutcomeKind::NeverEvaluated,
                    at,
                    "always predicate scope was never evaluated",
                );
            }
        }
        Property::Reachable {
            expectation: ReachabilityExpectation::Unreachable,
            ..
        } => {
            state.terminal(
                HostAssertionOutcomeKind::Passed,
                at,
                "unreachable predicate stayed false",
            );
        }
        Property::Eventually { property, .. } => {
            if let Some(expired) = state
                .pending_eventually
                .iter()
                .copied()
                .find(|obligation| at.ticks > obligation.deadline.ticks)
            {
                let property = property.clone();
                state.terminal_with_evidence(
                    HostAssertionOutcomeKind::Violated,
                    expired.deadline,
                    format!(
                        "eventually deadline expired after trigger at {}",
                        expired.triggered_at.ticks
                    ),
                    Some(condition_violation_evidence_at(
                        prefix,
                        EventEvaluationPoint::assertion_deadline(expired.deadline),
                        &property,
                        false,
                        white_box_policies,
                    )),
                );
            }
        }
        Property::Sometimes { .. }
        | Property::AfterQuiescence { .. }
        | Property::Reachable {
            expectation: ReachabilityExpectation::Reachable { .. },
            ..
        } => {}
    }
}

pub(in crate::trigger) fn finalize_eventually_assertion(
    state: &mut HostAssertionState,
    prefix: &ConditionEventLogPrefix,
    trigger: &Condition,
    property: &Condition,
    white_box_policies: &BTreeMap<NodeId, WhiteBoxPolicy>,
) {
    let at = prefix.point().at();
    if let Some(expired) = state
        .pending_eventually
        .iter()
        .copied()
        .find(|obligation| at.ticks > obligation.deadline.ticks)
    {
        state.terminal_with_evidence(
            HostAssertionOutcomeKind::Violated,
            expired.deadline,
            format!(
                "eventually deadline expired after trigger at {}",
                expired.triggered_at.ticks
            ),
            Some(condition_violation_evidence_at(
                prefix,
                EventEvaluationPoint::assertion_deadline(expired.deadline),
                property,
                false,
                white_box_policies,
            )),
        );
    } else if !state.pending_eventually.is_empty() {
        state.terminal_with_evidence(
            HostAssertionOutcomeKind::Violated,
            at,
            "eventually run ended while triggered",
            Some(condition_violation_evidence(
                prefix,
                property,
                false,
                white_box_policies,
            )),
        );
    } else if let Some(satisfied_at) = state.eventually_satisfied_at {
        state.terminal(
            HostAssertionOutcomeKind::Satisfied,
            satisfied_at,
            "eventually predicate became true",
        );
    } else if state.eventually_triggered {
        state.terminal_with_evidence(
            HostAssertionOutcomeKind::Violated,
            at,
            "eventually trigger fired without a satisfiable obligation",
            Some(condition_violation_evidence(
                prefix,
                trigger,
                true,
                white_box_policies,
            )),
        );
    } else {
        state.terminal(
            HostAssertionOutcomeKind::NeverTriggered,
            at,
            "eventually trigger never fired",
        );
    }
}
