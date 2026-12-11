//! Guest-marker assertion observation, finalization, outcome sorting, and lifecycle mapping.

use super::*;

pub(in crate::trigger) fn condition_prefix_from_recorded_log(
    recorded_log: &RecordedAssertionLog,
    prefix_len: usize,
    require_recorded_offset: bool,
) -> Result<ConditionEventLogPrefix, OfflineAssertionCheckError> {
    let entries = &recorded_log.entries()[..prefix_len];
    let prefix = condition_prefix_from_recorded_entries(entries)?
        .with_prefix_offsets(recorded_log.prefix_offsets.clone());
    let prefix_len = u64::try_from(prefix_len)
        .map_err(|_| OfflineAssertionCheckError::PrefixLengthOverflow { prefix_len })?;
    let Some(offset) = recorded_log.event_log_offset(prefix_len) else {
        return if require_recorded_offset {
            Err(OfflineAssertionCheckError::MissingEventLogOffset { prefix_len })
        } else {
            Ok(prefix)
        };
    };
    if offset.events != prefix_len {
        return Err(OfflineAssertionCheckError::EventLogOffsetMismatch {
            prefix_len,
            offset_events: offset.events,
        });
    }
    Ok(prefix.with_event_log_offset(offset))
}

pub(in crate::trigger) fn observe_guest_marker_assertions(
    states: &mut Vec<GuestMarkerAssertionState>,
    prefix: &ConditionEventLogPrefix,
    start_index: usize,
    white_box_policies: &BTreeMap<NodeId, WhiteBoxPolicy>,
) -> Vec<HostAssertionOutcome> {
    let mut outcomes = Vec::new();
    let at = prefix.point().at();
    for event in prefix.observable_events_iter_from(start_index) {
        let ObservableEventPayload::GuestAssertionMarker {
            retired_icount,
            node,
            marker,
        } = event.payload()
        else {
            continue;
        };
        if white_box_policies.get(node) != Some(&WhiteBoxPolicy::Enabled) {
            continue;
        }
        let state = guest_marker_assertion_state_for(states, marker);
        if state.terminal.is_some() {
            continue;
        }
        state.observe_payload(*retired_icount, node, marker);
        if let Some(outcome) = observe_guest_marker_assertion_state(state, at, event, marker) {
            outcomes.push(outcome);
        }
    }
    outcomes
}

pub(in crate::trigger) fn guest_marker_assertion_state_for<'a>(
    states: &'a mut Vec<GuestMarkerAssertionState>,
    marker: &GuestAssertionMarker,
) -> &'a mut GuestMarkerAssertionState {
    match states.binary_search_by(|state| state.id.cmp(&marker.id)) {
        Ok(index) => &mut states[index],
        Err(index) => {
            states.insert(index, GuestMarkerAssertionState::new(marker));
            &mut states[index]
        }
    }
}

pub(in crate::trigger) fn finalize_guest_marker_assertion_state(
    state: &mut GuestMarkerAssertionState,
    at: VirtualTime,
) -> Option<HostAssertionOutcome> {
    if state.terminal.is_some() {
        return None;
    }

    match state.kind {
        GuestAssertionKind::Always => state.terminal(
            HostAssertionOutcomeKind::Passed,
            at,
            guest_marker_reason(state, "guest always marker stayed true"),
        ),
        GuestAssertionKind::Sometimes => state.terminal_with_evidence(
            HostAssertionOutcomeKind::Violated,
            at,
            guest_marker_reason(state, "guest sometimes marker never became true"),
            Some(guest_assertion_state_evidence(state, at)),
        ),
        GuestAssertionKind::Reachable if state.observed_true => state.terminal(
            HostAssertionOutcomeKind::Satisfied,
            at,
            guest_marker_reason(state, "guest reachable marker was reached"),
        ),
        GuestAssertionKind::Reachable if state.must_hit => state.terminal_with_evidence(
            HostAssertionOutcomeKind::NeverReachedFail,
            at,
            guest_marker_reason(state, "guest reachable marker was never reached"),
            Some(guest_assertion_state_evidence(state, at)),
        ),
        GuestAssertionKind::Reachable => state.terminal(
            HostAssertionOutcomeKind::NeverReachedWarn,
            at,
            guest_marker_reason(state, "guest reachable marker was never reached"),
        ),
        GuestAssertionKind::Unreachable => state.terminal(
            HostAssertionOutcomeKind::Passed,
            at,
            guest_marker_reason(state, "guest unreachable marker stayed unreached"),
        ),
    }
}

pub(in crate::trigger) fn finalize_non_terminal_guest_marker_assertion_state(
    state: &mut GuestMarkerAssertionState,
    at: VirtualTime,
) -> Option<HostAssertionOutcome> {
    if state.terminal.is_some() {
        return None;
    }

    match state.kind {
        GuestAssertionKind::Always => state.terminal(
            HostAssertionOutcomeKind::Passed,
            at,
            guest_marker_reason(state, "guest always marker stayed true"),
        ),
        GuestAssertionKind::Unreachable => state.terminal(
            HostAssertionOutcomeKind::Passed,
            at,
            guest_marker_reason(state, "guest unreachable marker stayed unreached"),
        ),
        GuestAssertionKind::Reachable if state.observed_true => state.terminal(
            HostAssertionOutcomeKind::Satisfied,
            at,
            guest_marker_reason(state, "guest reachable marker was reached"),
        ),
        GuestAssertionKind::Sometimes | GuestAssertionKind::Reachable => None,
    }
}

pub(in crate::trigger) fn guest_marker_reason(
    state: &GuestMarkerAssertionState,
    summary: &str,
) -> String {
    let details = details_reason(&state.details);
    format!("{summary}; location={}; details={details}", state.location)
}

pub(in crate::trigger) fn guest_marker_payload_reason(
    marker: &GuestAssertionMarker,
    summary: &str,
) -> String {
    let details = details_reason(&marker.details);
    format!("{summary}; location={}; details={details}", marker.location)
}

pub(in crate::trigger) fn details_reason(details: &[GuestAssertionDetail]) -> String {
    details
        .iter()
        .map(|detail| format!("{}={}", detail.key, detail.value))
        .collect::<Vec<_>>()
        .join(",")
}

pub(in crate::trigger) fn sort_host_assertion_outcomes(outcomes: &mut [HostAssertionOutcome]) {
    outcomes.sort_by(|left, right| {
        left.assertion
            .cmp(&right.assertion)
            .then_with(|| left.at.cmp(&right.at))
            .then_with(|| {
                host_assertion_outcome_kind_rank(left.kind)
                    .cmp(&host_assertion_outcome_kind_rank(right.kind))
            })
            .then_with(|| left.reason.cmp(&right.reason))
    });
}

pub(in crate::trigger) fn sort_host_assertion_proximities(
    proximities: &mut [HostAssertionProximity],
) {
    proximities.sort_by(|left, right| {
        left.assertion
            .cmp(&right.assertion)
            .then_with(|| left.quantifier.cmp(&right.quantifier))
            .then_with(|| left.distance.cmp(&right.distance))
            .then_with(|| left.at.cmp(&right.at))
            .then_with(|| {
                left.event_log_offset
                    .events
                    .cmp(&right.event_log_offset.events)
            })
            .then_with(|| {
                left.event_log_offset
                    .bytes
                    .cmp(&right.event_log_offset.bytes)
            })
    });
}

pub(in crate::trigger) fn lifecycle_for_outcome_kind(
    kind: HostAssertionOutcomeKind,
) -> PropertyLifecycleState {
    match kind {
        HostAssertionOutcomeKind::Passed
        | HostAssertionOutcomeKind::Warning
        | HostAssertionOutcomeKind::NeverTriggered
        | HostAssertionOutcomeKind::NeverReachedWarn => PropertyLifecycleState::Passing,
        HostAssertionOutcomeKind::Satisfied => PropertyLifecycleState::Satisfied,
        HostAssertionOutcomeKind::NeverEvaluated => PropertyLifecycleState::Declared,
        HostAssertionOutcomeKind::Violated | HostAssertionOutcomeKind::NeverReachedFail => {
            PropertyLifecycleState::Violated
        }
    }
}

pub(in crate::trigger) fn host_assertion_outcome_kind_rank(kind: HostAssertionOutcomeKind) -> u8 {
    match kind {
        HostAssertionOutcomeKind::Passed => 0,
        HostAssertionOutcomeKind::Satisfied => 1,
        HostAssertionOutcomeKind::Warning => 2,
        HostAssertionOutcomeKind::NeverEvaluated => 3,
        HostAssertionOutcomeKind::NeverTriggered => 4,
        HostAssertionOutcomeKind::NeverReachedWarn => 5,
        HostAssertionOutcomeKind::NeverReachedFail => 6,
        HostAssertionOutcomeKind::Violated => 7,
    }
}

pub(in crate::trigger) fn host_assertion_outcome_fails_run(kind: HostAssertionOutcomeKind) -> bool {
    matches!(
        kind,
        HostAssertionOutcomeKind::Violated | HostAssertionOutcomeKind::NeverReachedFail
    )
}
