//! Condition violation evidence formatting, observed state summaries, and label helpers.

use super::*;

pub(in crate::trigger) fn assertion_reproduction_artifact_from_prefix(
    prefix: &ConditionEventLogPrefix,
) -> ContentHash {
    ContentHash::from_bytes(&external_formal_trace_bytes(
        prefix.scheduler_entries.as_slice(),
    ))
}

pub(in crate::trigger) fn condition_violation_evidence(
    prefix: &ConditionEventLogPrefix,
    condition: &Condition,
    actual: bool,
    white_box_policies: &BTreeMap<NodeId, WhiteBoxPolicy>,
    code_points: &BTreeMap<(NodeId, CodePoint), ResolvedCodePoint>,
    mem_places: &BTreeMap<(NodeId, MemPlace), ResolvedMemPlace>,
) -> HostAssertionViolationEvidence {
    condition_violation_evidence_at(
        prefix,
        prefix.point(),
        condition,
        actual,
        white_box_policies,
        code_points,
        mem_places,
    )
}

pub(in crate::trigger) fn condition_violation_evidence_at(
    prefix: &ConditionEventLogPrefix,
    point: EventEvaluationPoint,
    condition: &Condition,
    actual: bool,
    white_box_policies: &BTreeMap<NodeId, WhiteBoxPolicy>,
    code_points: &BTreeMap<(NodeId, CodePoint), ResolvedCodePoint>,
    mem_places: &BTreeMap<(NodeId, MemPlace), ResolvedMemPlace>,
) -> HostAssertionViolationEvidence {
    let scoped_prefix = condition_prefix_for_evidence_at(prefix, point);
    condition_observed_evidence(
        &scoped_prefix,
        condition,
        actual,
        white_box_policies,
        code_points,
        mem_places,
    )
    .unwrap_or_else(|| {
        evaluation_point_evidence(
            point,
            format!(
                "predicate {} at virtual_time={} entries={}",
                bool_observed_label(actual),
                point.at().ticks,
                scoped_prefix.scheduler_entries.len()
            ),
        )
    })
}

pub(in crate::trigger) fn condition_prefix_for_evidence_at(
    prefix: &ConditionEventLogPrefix,
    point: EventEvaluationPoint,
) -> ConditionEventLogPrefix {
    let through = point.at().ticks;
    let entries = prefix
        .scheduler_entries
        .iter()
        .take_while(|entry| entry.at().ticks <= through)
        .cloned()
        .collect::<Vec<_>>();
    if entries.is_empty() {
        return ConditionEventLogPrefix::genesis().with_point(point);
    }
    ConditionEventLogPrefix::from_scheduler_event_log_entries(entries)
        .map(|prefix| prefix.with_point(point))
        .unwrap_or_else(|_| prefix.clone().with_point(point))
}

pub(in crate::trigger) fn condition_observed_evidence(
    prefix: &ConditionEventLogPrefix,
    condition: &Condition,
    actual: bool,
    white_box_policies: &BTreeMap<NodeId, WhiteBoxPolicy>,
    code_points: &BTreeMap<(NodeId, CodePoint), ResolvedCodePoint>,
    mem_places: &BTreeMap<(NodeId, MemPlace), ResolvedMemPlace>,
) -> Option<HostAssertionViolationEvidence> {
    match condition {
        Condition::Not { predicate } => {
            let mut evidence = condition_observed_evidence(
                prefix,
                predicate,
                !actual,
                white_box_policies,
                code_points,
                mem_places,
            )?;
            evidence.observed = format!("not predicate was {actual}; inner {}", evidence.observed);
            Some(evidence)
        }
        Condition::AllOf { predicates } => {
            let predicate = predicates.iter().find(|predicate| {
                logged_condition_truth(
                    prefix,
                    predicate,
                    white_box_policies,
                    code_points,
                    mem_places,
                ) == actual
            })?;
            condition_observed_evidence(
                prefix,
                predicate,
                actual,
                white_box_policies,
                code_points,
                mem_places,
            )
        }
        Condition::AnyOf { predicates } => {
            let predicate = predicates.iter().find(|predicate| {
                logged_condition_truth(
                    prefix,
                    predicate,
                    white_box_policies,
                    code_points,
                    mem_places,
                ) == actual
            })?;
            condition_observed_evidence(
                prefix,
                predicate,
                actual,
                white_box_policies,
                code_points,
                mem_places,
            )
        }
        Condition::Once { predicate } => condition_observed_evidence(
            prefix,
            predicate,
            actual,
            white_box_policies,
            code_points,
            mem_places,
        ),
        Condition::NetworkMatch { link, predicate } if actual => prefix
            .observable_events_iter()
            .find(|event| {
                event.at() == prefix.point().at()
                    && network_event_matches(event.payload(), link.as_ref(), predicate)
            })
            .map(|event| {
                observable_event_evidence(
                    event,
                    format!(
                        "network frame matched link={} payload_event",
                        optional_link_label(link.as_ref())
                    ),
                )
            }),
        Condition::ConsoleMatch { node, regex } if actual => prefix
            .observable_events_iter()
            .find(|event| {
                event.at() == prefix.point().at()
                    && matches!(
                        event.payload(),
                        ObservableEventPayload::ConsoleOutput {
                            node: observed_node,
                            ..
                        } if observed_node == node
                    )
            })
            .map(|event| {
                observable_event_evidence(
                    event,
                    format!(
                        "console output on node={} matched regex={}",
                        node.name, regex.pattern
                    ),
                )
            }),
        Condition::CoveragePoint { node, point } if actual => {
            let resolved = match point {
                CodePoint::GuestAddress { address } => {
                    Some(ResolvedCodePoint::guest_address(*address))
                }
                CodePoint::Symbol { .. } => {
                    code_points.get(&(node.clone(), point.clone())).copied()
                }
            }?;
            prefix
                .observable_events_iter()
                .find(|event| {
                    event.at() == prefix.point().at()
                        && coverage_event_matches(event.payload(), node, resolved)
                })
                .map(|event| {
                    observable_event_evidence(
                        event,
                        format!(
                            "coverage point node={} address={}",
                            node.name,
                            resolved.address()
                        ),
                    )
                })
        }
        Condition::MemoryPredicate {
            node,
            place,
            cmp,
            value,
        } if actual => {
            let resolved = resolved_mem_place_for_evidence(node, place, mem_places)?;
            prefix
                .observable_events_iter()
                .find(|event| {
                    event.at() == prefix.point().at()
                        && memory_event_matches(event.payload(), node, &resolved, *cmp, *value)
                })
                .map(|event| {
                    observable_event_evidence(
                        event,
                        format!(
                            "memory predicate node={} place={} cmp={} expected={}",
                            node.name,
                            resolved_mem_place_label(&resolved),
                            memory_cmp_label(*cmp),
                            value
                        ),
                    )
                })
        }
        Condition::IoPattern { node, kind } if actual => prefix
            .observable_events_iter()
            .find(|event| {
                event.at() == prefix.point().at() && io_event_matches(event.payload(), node, *kind)
            })
            .map(|event| {
                observable_event_evidence(
                    event,
                    format!(
                        "io completion node={} kind={}",
                        node.name,
                        io_kind_label(*kind)
                    ),
                )
            }),
        Condition::NodeState { node, state } if actual => prefix
            .observable_events_iter()
            .find(|event| {
                event.at() == prefix.point().at()
                    && node_state_event_matches(event.payload(), node, *state)
            })
            .map(|event| {
                observable_event_evidence(
                    event,
                    format!(
                        "node state node={} state={}",
                        node.name,
                        external_node_lifecycle_label(*state)
                    ),
                )
            }),
        Condition::AssertionState { name, state } if actual => prefix
            .observable_events_iter()
            .find(|event| {
                event.at() == prefix.point().at()
                    && assertion_state_event_matches(event.payload(), name, *state)
            })
            .map(|event| {
                observable_event_evidence(
                    event,
                    format!(
                        "assertion state assertion={} state={}",
                        name.name,
                        external_assertion_phase_label(*state)
                    ),
                )
            }),
        Condition::GuestMarker { marker } if actual => prefix
            .observable_events_iter()
            .find(|event| {
                event.at() == prefix.point().at()
                    && guest_marker_event_matches_policies(
                        event.payload(),
                        marker,
                        white_box_policies,
                    )
            })
            .map(|event| {
                observable_event_evidence(
                    event,
                    format!("guest marker marker={} matched", marker.name),
                )
            }),
        Condition::Named { name, nodes } => Some(evaluation_point_evidence(
            prefix.point(),
            format!(
                "named predicate name={} nodes={} returned {}",
                name,
                nodes.len(),
                actual
            ),
        )),
        Condition::At { at } => Some(evaluation_point_evidence(
            prefix.point(),
            format!(
                "time predicate expected={} actual={} returned {}",
                at.ticks,
                prefix.point().at().ticks,
                actual
            ),
        )),
        Condition::After { duration, of } => Some(evaluation_point_evidence(
            prefix.point(),
            format!(
                "after predicate event={} duration={} returned {}",
                of.name, duration.ticks, actual
            ),
        )),
        Condition::Timer { name } => Some(evaluation_point_evidence(
            prefix.point(),
            format!("timer predicate name={} returned {}", name.name, actual),
        )),
        Condition::Quiescent => Some(evaluation_point_evidence(
            prefix.point(),
            format!("quiescence predicate returned {actual}"),
        )),
        Condition::NetworkMatch { .. }
        | Condition::ConsoleMatch { .. }
        | Condition::CoveragePoint { .. }
        | Condition::MemoryPredicate { .. }
        | Condition::IoPattern { .. }
        | Condition::NodeState { .. }
        | Condition::AssertionState { .. }
        | Condition::GuestMarker { .. } => Some(evaluation_point_evidence(
            prefix.point(),
            false_observed_condition_summary(condition, prefix.point().at()),
        )),
    }
}

pub(in crate::trigger) fn logged_condition_truth(
    prefix: &ConditionEventLogPrefix,
    condition: &Condition,
    white_box_policies: &BTreeMap<NodeId, WhiteBoxPolicy>,
    code_points: &BTreeMap<(NodeId, CodePoint), ResolvedCodePoint>,
    mem_places: &BTreeMap<(NodeId, MemPlace), ResolvedMemPlace>,
) -> bool {
    let mut evaluation = ConditionEvaluation::from_log_prefix_ref(prefix, false_condition_leaf)
        .with_white_box_policies(white_box_policies.clone())
        .with_resolved_code_points(code_points.iter().map(|(k, v)| (k.clone(), *v)))
        .with_resolved_mem_places(mem_places.iter().map(|(k, v)| (k.clone(), v.clone())));
    evaluation.evaluate_condition(condition)
}

pub(in crate::trigger) fn false_condition_leaf(_leaf: ConditionLeaf<'_>) -> bool {
    false
}

pub(in crate::trigger) fn guest_marker_event_matches_policies(
    event: &ObservableEventPayload,
    expected_marker: &MarkerId,
    white_box_policies: &BTreeMap<NodeId, WhiteBoxPolicy>,
) -> bool {
    match event {
        ObservableEventPayload::GuestMarker { node, marker, .. } => {
            marker == expected_marker
                && white_box_policies.get(node) == Some(&WhiteBoxPolicy::Enabled)
        }
        ObservableEventPayload::GuestSemanticMarker { node, marker, .. } => {
            marker == &expected_marker.name
                && white_box_policies.get(node) == Some(&WhiteBoxPolicy::Enabled)
        }
        ObservableEventPayload::GuestAssertionMarker { .. }
        | ObservableEventPayload::GuestMeasurement { .. }
        | ObservableEventPayload::NetworkDelivered { .. }
        | ObservableEventPayload::ConsoleOutput { .. }
        | ObservableEventPayload::CoverageBlock { .. }
        | ObservableEventPayload::CoverageMarker { .. }
        | ObservableEventPayload::MemorySample { .. }
        | ObservableEventPayload::IoCompletion { .. }
        | ObservableEventPayload::NodeState { .. }
        | ObservableEventPayload::AssertionStateChanged { .. }
        | ObservableEventPayload::AssertionEvaluated { .. }
        | ObservableEventPayload::AssertionProximity { .. } => false,
    }
}

pub(in crate::trigger) fn resolved_mem_place_for_evidence(
    node: &NodeId,
    place: &MemPlace,
    mem_places: &BTreeMap<(NodeId, MemPlace), ResolvedMemPlace>,
) -> Option<ResolvedMemPlace> {
    match place {
        MemPlace::PhysicalAddress { address, width } => {
            Some(ResolvedMemPlace::physical_address(*address, width.bytes()))
        }
        MemPlace::Register { name, width } => {
            Some(ResolvedMemPlace::register(name.clone(), width.bytes()))
        }
        MemPlace::VirtualAddress { .. } | MemPlace::Symbol { .. } => {
            mem_places.get(&(node.clone(), place.clone())).cloned()
        }
    }
}

pub(in crate::trigger) fn false_observed_condition_summary(
    condition: &Condition,
    at: VirtualTime,
) -> String {
    match condition {
        Condition::NetworkMatch { .. } => {
            format!("no matching network frame at virtual_time={}", at.ticks)
        }
        Condition::ConsoleMatch { node, regex } => format!(
            "no console output match node={} regex={} at virtual_time={}",
            node.name, regex.pattern, at.ticks
        ),
        Condition::CoveragePoint { node, .. } => format!(
            "no matching coverage point node={} at virtual_time={}",
            node.name, at.ticks
        ),
        Condition::MemoryPredicate { node, .. } => format!(
            "no matching memory sample node={} at virtual_time={}",
            node.name, at.ticks
        ),
        Condition::IoPattern { node, kind } => format!(
            "no matching io completion node={} kind={} at virtual_time={}",
            node.name,
            io_kind_label(*kind),
            at.ticks
        ),
        Condition::NodeState { node, state } => format!(
            "no node state node={} state={} at virtual_time={}",
            node.name,
            external_node_lifecycle_label(*state),
            at.ticks
        ),
        Condition::AssertionState { name, state } => format!(
            "no assertion state assertion={} state={} at virtual_time={}",
            name.name,
            external_assertion_phase_label(*state),
            at.ticks
        ),
        Condition::GuestMarker { marker } => format!(
            "no guest marker marker={} at virtual_time={}",
            marker.name, at.ticks
        ),
        Condition::At { .. }
        | Condition::After { .. }
        | Condition::Timer { .. }
        | Condition::Quiescent
        | Condition::Named { .. }
        | Condition::AllOf { .. }
        | Condition::AnyOf { .. }
        | Condition::Once { .. }
        | Condition::Not { .. } => {
            format!("predicate was false at virtual_time={}", at.ticks)
        }
    }
}

pub(in crate::trigger) fn guest_assertion_marker_event_evidence(
    event: &ObservableEvent,
    marker: &GuestAssertionMarker,
) -> HostAssertionViolationEvidence {
    observable_event_evidence(
        event,
        format!(
            "guest assertion marker id={} kind={} condition={} location={} details={}",
            marker.id.name,
            external_guest_assertion_kind_label(marker.kind),
            marker.condition,
            marker.location,
            details_reason(&marker.details)
        ),
    )
}

pub(in crate::trigger) fn guest_assertion_state_evidence(
    state: &GuestMarkerAssertionState,
    at: VirtualTime,
) -> HostAssertionViolationEvidence {
    HostAssertionViolationEvidence {
        at_icount: state.last_icount.or(Some(Icount { retired: at.ticks })),
        node: state.last_node.clone(),
        observed: format!(
            "guest assertion marker id={} kind={} observed_true={} location={} details={}",
            state.id.name,
            external_guest_assertion_kind_label(state.kind),
            state.observed_true,
            state.location,
            details_reason(&state.details)
        ),
    }
}

pub(in crate::trigger) fn bool_observed_label(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

pub(in crate::trigger) fn optional_link_label(link: Option<&LinkId>) -> String {
    link.map(|link| link.name.clone())
        .unwrap_or_else(|| String::from("*"))
}

pub(in crate::trigger) fn resolved_mem_place_label(place: &ResolvedMemPlace) -> String {
    match place {
        ResolvedMemPlace::PhysicalAddress { address, bytes } => {
            format!("physical:{address}:{bytes}")
        }
        ResolvedMemPlace::VirtualAddress { address, bytes } => {
            format!("virtual:{address}:{bytes}")
        }
        ResolvedMemPlace::Register { name, bytes } => format!("register:{name}:{bytes}"),
    }
}

pub(in crate::trigger) fn memory_cmp_label(cmp: MemoryCmp) -> &'static str {
    match cmp {
        MemoryCmp::Eq => "eq",
        MemoryCmp::Ne => "ne",
        MemoryCmp::Lt => "lt",
        MemoryCmp::Le => "le",
        MemoryCmp::Gt => "gt",
        MemoryCmp::Ge => "ge",
    }
}

pub(in crate::trigger) fn io_kind_label(kind: IoEventKind) -> &'static str {
    match kind {
        IoEventKind::Any => "any",
        IoEventKind::BlockRead => "block-read",
        IoEventKind::BlockWrite => "block-write",
        IoEventKind::Fsync => "fsync",
        IoEventKind::NineP => "9p",
        IoEventKind::Network => "network",
    }
}

pub(in crate::trigger) fn eventually_deadline(
    triggered_at: VirtualTime,
    deadline: VirtualTime,
) -> VirtualTime {
    VirtualTime {
        ticks: triggered_at.ticks.saturating_add(deadline.ticks),
    }
}

pub(in crate::trigger) fn condition_prefix_from_recorded_entries(
    entries: &[SchedulerEventLogEntry],
) -> Result<ConditionEventLogPrefix, ConditionEvaluationError> {
    if entries.is_empty() {
        Ok(ConditionEventLogPrefix::genesis())
    } else {
        ConditionEventLogPrefix::from_scheduler_event_log_entries(entries.to_vec())
    }
}

pub(in crate::trigger) fn validate_recorded_event_log_entries(
    entries: &[SchedulerEventLogEntry],
) -> Result<(), ConditionEvaluationError> {
    if entries.is_empty() {
        return Ok(());
    }
    ConditionEventLogPrefix::from_scheduler_event_log_entries(entries.to_vec()).map(|_| ())
}
