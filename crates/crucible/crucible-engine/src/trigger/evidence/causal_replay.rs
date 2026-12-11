//! Causal event-log projection, replay prefix divergence, and violation-site evidence.

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::trigger) struct CausalEventLogPrefixDivergence {
    pub(in crate::trigger) expected_last_matching_event_prefix_len: usize,
    pub(in crate::trigger) expected_first_different_event_prefix_len: usize,
    pub(in crate::trigger) reproduced_first_different_event_prefix_len: usize,
}

impl CausalEventLogPrefixDivergence {
    pub(in crate::trigger) fn terminal(
        expected_log: &RecordedAssertionLog,
        reproduced_log: &RecordedAssertionLog,
    ) -> Self {
        Self {
            expected_last_matching_event_prefix_len: expected_log.entries().len(),
            expected_first_different_event_prefix_len: expected_log.entries().len(),
            reproduced_first_different_event_prefix_len: reproduced_log.entries().len(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::trigger) struct ProjectedCausalEventLogEntry<'log> {
    raw_index: usize,
    entry: &'log SchedulerEventLogEntry,
}

impl<'log> ProjectedCausalEventLogEntry<'log> {
    fn raw_prefix_len(self) -> usize {
        self.raw_index.saturating_add(1)
    }
}

pub(in crate::trigger) fn first_different_assertion_replay_prefix(
    expected_log: &RecordedAssertionLog,
    reproduced_log: &RecordedAssertionLog,
) -> CausalEventLogPrefixDivergence {
    let expected = event_log_causal_projection(expected_log.entries());
    let reproduced = event_log_causal_projection(reproduced_log.entries());
    let max_len = expected.len().max(reproduced.len());
    if max_len == 0 {
        return CausalEventLogPrefixDivergence::terminal(expected_log, reproduced_log);
    }
    let mut low = 0;
    let mut high = max_len;
    while low < high {
        let middle = low + (high - low) / 2;
        if event_log_causal_projection_prefixes_match(&expected, &reproduced, middle) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    CausalEventLogPrefixDivergence {
        expected_last_matching_event_prefix_len: event_log_raw_prefix_for_causal_prefix(
            &expected,
            low.saturating_sub(1),
            expected_log.entries().len(),
        ),
        expected_first_different_event_prefix_len: event_log_raw_prefix_for_causal_prefix(
            &expected,
            low,
            expected_log.entries().len(),
        ),
        reproduced_first_different_event_prefix_len: event_log_raw_prefix_for_causal_prefix(
            &reproduced,
            low,
            reproduced_log.entries().len(),
        ),
    }
}

pub(in crate::trigger) fn event_log_causal_projection(
    entries: &[SchedulerEventLogEntry],
) -> Vec<ProjectedCausalEventLogEntry<'_>> {
    entries
        .iter()
        .enumerate()
        .filter_map(|(raw_index, entry)| {
            (entry.class() == SchedulerEventLogClass::Causal)
                .then_some(ProjectedCausalEventLogEntry { raw_index, entry })
        })
        .collect()
}

pub(in crate::trigger) fn event_log_raw_prefix_for_causal_prefix(
    projection: &[ProjectedCausalEventLogEntry<'_>],
    causal_prefix_len: usize,
    total_entries: usize,
) -> usize {
    if causal_prefix_len == 0 {
        return 0;
    }
    projection
        .get(causal_prefix_len - 1)
        .map(|entry| entry.raw_prefix_len())
        .unwrap_or_else(|| total_entries.saturating_add(1))
}

pub(in crate::trigger) fn event_log_causal_projection_prefixes_match(
    expected: &[ProjectedCausalEventLogEntry<'_>],
    reproduced: &[ProjectedCausalEventLogEntry<'_>],
    causal_prefix_len: usize,
) -> bool {
    let Some(expected_entries) = expected.get(..causal_prefix_len) else {
        return false;
    };
    let Some(reproduced_entries) = reproduced.get(..causal_prefix_len) else {
        return false;
    };
    let expected_entries = expected_entries
        .iter()
        .map(|entry| entry.entry.clone())
        .collect::<Vec<_>>();
    let reproduced_entries = reproduced_entries
        .iter()
        .map(|entry| entry.entry.clone())
        .collect::<Vec<_>>();
    compare_event_log_determinism(&expected_entries, &reproduced_entries).passes()
}

pub(in crate::trigger) fn event_log_causal_projections_match(
    expected: &[SchedulerEventLogEntry],
    reproduced: &[SchedulerEventLogEntry],
) -> bool {
    compare_event_log_determinism(expected, reproduced).passes()
}

pub(in crate::trigger) fn assertion_replay_report_for_prefix(
    artifact: ContentHash,
    properties: &Properties,
    world: &World,
    recorded_log: &RecordedAssertionLog,
    prefix_len: usize,
) -> Result<HostAssertionReport, OfflineAssertionCheckError> {
    let prefix_len = prefix_len.min(recorded_log.entries().len());
    let prefix_log =
        RecordedAssertionLog::from_entries(recorded_log.entries()[..prefix_len].to_vec());
    let report = OfflineAssertionChecker::new()
        .with_world_white_box_policies(world)
        .check_run(properties, prefix_log.entries())?;
    Ok(host_assertion_report_with_reproduction_artifact(
        report, artifact,
    ))
}

pub(in crate::trigger) fn first_differing_violation(
    expected: &[HostAssertionViolation],
    reproduced: &[HostAssertionViolation],
) -> Option<(
    Option<HostAssertionViolation>,
    Option<HostAssertionViolation>,
)> {
    let max_len = expected.len().max(reproduced.len());
    (0..max_len).find_map(|index| {
        let expected = expected.get(index).cloned();
        let reproduced = reproduced.get(index).cloned();
        (expected != reproduced).then_some((expected, reproduced))
    })
}

pub(in crate::trigger) fn first_different_decision_prefix_len(
    expected_log: &RecordedAssertionLog,
    reproduced_log: &RecordedAssertionLog,
) -> Option<usize> {
    let expected = scheduler_decisions(expected_log);
    let reproduced = scheduler_decisions(reproduced_log);
    let max_len = expected.len().max(reproduced.len());
    (0..max_len).find_map(|index| {
        let expected = expected.get(index);
        let reproduced = reproduced.get(index);
        (expected != reproduced).then_some(index + 1)
    })
}

pub(in crate::trigger) fn scheduler_decisions(
    recorded_log: &RecordedAssertionLog,
) -> Vec<Decision> {
    recorded_log
        .entries()
        .iter()
        .filter_map(|entry| match entry.payload() {
            SchedulerEventLogPayload::Decision(decision) => Some(decision.clone()),
            SchedulerEventLogPayload::ResolvedHappening(_)
            | SchedulerEventLogPayload::Observable(_)
            | SchedulerEventLogPayload::EvaluationBoundary(_)
            | SchedulerEventLogPayload::TriggerFired(_)
            | SchedulerEventLogPayload::TriggerActionApplied(_)
            | SchedulerEventLogPayload::FaultObservation(_)
            | SchedulerEventLogPayload::Diagnostic(_) => None,
        })
        .collect()
}

pub(in crate::trigger) fn engine_error_message(error: &EngineError) -> String {
    error.to_string()
}

pub(in crate::trigger) fn observable_event_violation_site(
    event: &ObservableEvent,
) -> Option<(Option<Icount>, Option<NodeId>)> {
    match event.payload() {
        ObservableEventPayload::CoverageBlock {
            execution_icount,
            node,
            ..
        } => Some((Some(*execution_icount), Some(node.clone()))),
        ObservableEventPayload::MemorySample {
            sample_icount,
            node,
            ..
        } => Some((Some(*sample_icount), Some(node.clone()))),
        ObservableEventPayload::GuestMarker {
            retired_icount,
            node,
            ..
        }
        | ObservableEventPayload::GuestMeasurement {
            retired_icount,
            node,
            ..
        }
        | ObservableEventPayload::GuestSemanticMarker {
            retired_icount,
            node,
            ..
        }
        | ObservableEventPayload::CoverageMarker {
            retired_icount,
            node,
            ..
        }
        | ObservableEventPayload::GuestAssertionMarker {
            retired_icount,
            node,
            ..
        } => Some((Some(*retired_icount), Some(node.clone()))),
        ObservableEventPayload::ConsoleOutput { node, .. }
        | ObservableEventPayload::IoCompletion { node, .. }
        | ObservableEventPayload::NodeState { node, .. } => Some((None, Some(node.clone()))),
        ObservableEventPayload::NetworkDelivered { .. }
        | ObservableEventPayload::AssertionStateChanged { .. }
        | ObservableEventPayload::AssertionEvaluated { .. }
        | ObservableEventPayload::AssertionProximity { .. } => None,
    }
}

pub(in crate::trigger) fn observable_event_evidence(
    event: &ObservableEvent,
    observed: impl Into<String>,
) -> HostAssertionViolationEvidence {
    let (at_icount, node) = observable_event_violation_site(event).unwrap_or((None, None));
    HostAssertionViolationEvidence {
        at_icount: at_icount.or(Some(Icount {
            retired: event.at().ticks,
        })),
        node,
        observed: observed.into(),
    }
}

pub(in crate::trigger) fn evaluation_point_evidence(
    point: EventEvaluationPoint,
    observed: impl Into<String>,
) -> HostAssertionViolationEvidence {
    HostAssertionViolationEvidence {
        at_icount: Some(Icount {
            retired: point.at().ticks,
        }),
        node: None,
        observed: observed.into(),
    }
}

pub(in crate::trigger) fn outcome_point_evidence(
    prefix: &ConditionEventLogPrefix,
    outcome: &HostAssertionOutcome,
) -> HostAssertionViolationEvidence {
    evaluation_point_evidence(
        EventEvaluationPoint::assertion_deadline(outcome.at),
        format!(
            "assertion outcome reason=\"{}\" entries={}",
            outcome.reason,
            prefix.scheduler_entries.len()
        ),
    )
}

pub(in crate::trigger) fn violation_detail(
    outcome: &HostAssertionOutcome,
    evidence: &HostAssertionViolationEvidence,
) -> String {
    format!(
        "expected={}; observed={}; reason={}",
        violation_expectation(outcome),
        evidence.observed,
        outcome.reason
    )
}

pub(in crate::trigger) fn violation_expectation(outcome: &HostAssertionOutcome) -> &'static str {
    match (outcome.quantifier, outcome.kind) {
        (AssertionQuantifierKind::Always, _) => "always predicate remains true",
        (AssertionQuantifierKind::Sometimes, _) => "sometimes predicate becomes true",
        (AssertionQuantifierKind::Eventually, _) => "eventually property satisfies before deadline",
        (AssertionQuantifierKind::AfterQuiescence, _) => {
            "after-quiescence predicate is true at terminal quiescence"
        }
        (AssertionQuantifierKind::Reachable, HostAssertionOutcomeKind::NeverReachedFail) => {
            "reachable predicate is reached"
        }
        (AssertionQuantifierKind::Reachable, _) => "unreachable predicate remains unreached",
        (AssertionQuantifierKind::GuestAlways, _) => "guest always marker remains true",
        (AssertionQuantifierKind::GuestSometimes, _) => "guest sometimes marker becomes true",
        (AssertionQuantifierKind::GuestReachable, HostAssertionOutcomeKind::NeverReachedFail) => {
            "guest reachable marker is reached"
        }
        (AssertionQuantifierKind::GuestReachable, _) => "guest reachable marker remains consistent",
        (AssertionQuantifierKind::GuestUnreachable, _) => "guest unreachable marker remains false",
    }
}
