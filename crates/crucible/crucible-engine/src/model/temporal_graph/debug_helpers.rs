//! Debug target resolution and checkpoint-coordinate helpers.

use super::*;
use crate::{GuestAssertionKind, GuestAssertionMarker};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::model) struct DebugResolvedReverseStepTarget {
    pub(in crate::model) configuration: Configuration,
    pub(in crate::model) event_sequence: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::model) struct DebugCheckpointCoordinateCandidate {
    pub(in crate::model) configuration: Configuration,
    pub(in crate::model) virtual_time: VirtualTime,
    pub(in crate::model) node_icounts: BTreeMap<NodeId, Icount>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::model) struct DebugScopedNodeMaterial {
    pub(in crate::model) target_configuration: ContentHash,
    pub(in crate::model) node_icount: Icount,
    pub(in crate::model) node_blob: NodeBlobRef,
    pub(in crate::model) goto: DebugPerNodeGotoReport,
}

pub(in crate::model) struct DebugReverseContinueLeafOracle<'a, F> {
    pub(in crate::model) prefix: &'a [SchedulerEventLogEntry],
    pub(in crate::model) entry: &'a SchedulerEventLogEntry,
    pub(in crate::model) leaf_oracle: &'a mut F,
}

impl<F> ConditionLeafOracle for DebugReverseContinueLeafOracle<'_, F>
where
    F: for<'leaf> FnMut(
        &[SchedulerEventLogEntry],
        &SchedulerEventLogEntry,
        ConditionLeaf<'leaf>,
    ) -> bool,
{
    fn leaf_is_true(&mut self, leaf: ConditionLeaf<'_>) -> bool {
        (self.leaf_oracle)(self.prefix, self.entry, leaf)
    }
}

pub(in crate::model) fn debug_reverse_continue_white_box_policies(
    request: &DebugReverseContinueRequest,
) -> BTreeMap<NodeId, WhiteBoxPolicy> {
    if !request.white_box_policies.is_empty() {
        return request.white_box_policies.clone();
    }

    // When a caller does not attach an explicit policy map, nodes that have
    // already emitted white-box observations into the checked event log were
    // admitted under an enabled white-box policy at runtime.
    let mut inferred = BTreeMap::new();
    for entry in &request.event_log {
        if let SchedulerEventLogPayload::Observable(
            ObservableEventPayload::GuestMarker { node, .. }
            | ObservableEventPayload::GuestSemanticMarker { node, .. }
            | ObservableEventPayload::CoverageMarker { node, .. }
            | ObservableEventPayload::GuestAssertionMarker { node, .. },
        ) = entry.payload()
        {
            inferred.insert(node.clone(), WhiteBoxPolicy::Enabled);
        }
    }
    inferred
}

pub(in crate::model) fn debug_reverse_continue_default_leaf_matches(
    prefix: &[SchedulerEventLogEntry],
    entry: &SchedulerEventLogEntry,
    leaf: ConditionLeaf<'_>,
    white_box_policies: &BTreeMap<NodeId, WhiteBoxPolicy>,
) -> bool {
    match leaf {
        ConditionLeaf::GuestMarker { marker } => {
            entry_matches_marker(entry, &marker.name, &[], white_box_policies)
        }
        ConditionLeaf::Named { name, nodes } => {
            if let Some(needle) = name.strip_prefix("console:") {
                return entry_matches_console_text(prefix, entry, needle, nodes);
            }
            if let Some(marker_name) = name.strip_prefix("marker:") {
                return entry_matches_marker(entry, marker_name, nodes, white_box_policies);
            }
            if let Some(assertion_spec) = name.strip_prefix("assertion:") {
                return entry_matches_assertion(entry, assertion_spec, nodes);
            }
            if let Some(frame_spec) = name.strip_prefix("frame:") {
                return entry_matches_frame(entry, frame_spec);
            }
            entry_matches_plain_named(entry, name, nodes, white_box_policies)
        }
    }
}

fn node_filter_matches(nodes: &[NodeId], node: &NodeId) -> bool {
    nodes.is_empty() || nodes.iter().any(|candidate| candidate == node)
}

fn white_box_enabled_for_node(
    white_box_policies: &BTreeMap<NodeId, WhiteBoxPolicy>,
    node: &NodeId,
) -> bool {
    white_box_policies.get(node) == Some(&WhiteBoxPolicy::Enabled)
}

fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn entry_matches_console_text(
    prefix: &[SchedulerEventLogEntry],
    entry: &SchedulerEventLogEntry,
    needle: &str,
    nodes: &[NodeId],
) -> bool {
    if needle.is_empty() {
        return false;
    }
    let SchedulerEventLogPayload::Observable(ObservableEventPayload::ConsoleOutput { node, bytes }) =
        entry.payload()
    else {
        return false;
    };
    if !node_filter_matches(nodes, node) {
        return false;
    }
    let needle_bytes = needle.as_bytes();
    if bytes_contain(bytes, needle_bytes) {
        return true;
    }

    // Also detect matches that finish in `entry` after starting in an earlier
    // `ConsoleOutput` chunk from the same node.
    let overlap = needle_bytes.len().saturating_sub(1);
    if overlap == 0 || prefix.len() <= 1 {
        return false;
    }
    let mut prior_tail = Vec::new();
    for prior in prefix[..prefix.len() - 1].iter().rev() {
        let SchedulerEventLogPayload::Observable(ObservableEventPayload::ConsoleOutput {
            node: prior_node,
            bytes: prior_bytes,
        }) = prior.payload()
        else {
            continue;
        };
        if prior_node != node {
            continue;
        }
        let needed = overlap.saturating_sub(prior_tail.len());
        if needed == 0 {
            break;
        }
        let take_from = prior_bytes.len().saturating_sub(needed);
        prior_tail.splice(0..0, prior_bytes[take_from..].iter().copied());
        if prior_tail.len() >= overlap {
            break;
        }
    }
    if prior_tail.is_empty() {
        return false;
    }
    let mut combined = Vec::with_capacity(prior_tail.len().saturating_add(bytes.len()));
    combined.extend_from_slice(&prior_tail);
    combined.extend_from_slice(bytes);
    bytes_contain(&combined, needle_bytes)
}

fn entry_matches_marker(
    entry: &SchedulerEventLogEntry,
    marker_name: &str,
    nodes: &[NodeId],
    white_box_policies: &BTreeMap<NodeId, WhiteBoxPolicy>,
) -> bool {
    match entry.payload() {
        SchedulerEventLogPayload::Observable(ObservableEventPayload::GuestMarker {
            node,
            marker,
            ..
        })
        | SchedulerEventLogPayload::Observable(ObservableEventPayload::CoverageMarker {
            node,
            marker,
            ..
        }) => {
            marker.name == marker_name
                && node_filter_matches(nodes, node)
                && white_box_enabled_for_node(white_box_policies, node)
        }
        SchedulerEventLogPayload::Observable(ObservableEventPayload::GuestSemanticMarker {
            node,
            marker,
            ..
        }) => {
            marker == marker_name
                && node_filter_matches(nodes, node)
                && white_box_enabled_for_node(white_box_policies, node)
        }
        _ => false,
    }
}

fn guest_assertion_is_violated(marker: &GuestAssertionMarker) -> bool {
    match marker.kind {
        GuestAssertionKind::Always
        | GuestAssertionKind::Sometimes
        | GuestAssertionKind::Reachable => !marker.condition,
        GuestAssertionKind::Unreachable => marker.condition,
    }
}

fn assertion_spec_parts(spec: &str) -> (&str, Option<AssertionPhase>) {
    if let Some(id) = spec.strip_suffix(":violated") {
        return (id, Some(AssertionPhase::Violated));
    }
    if let Some(id) = spec.strip_suffix(":failed") {
        return (id, Some(AssertionPhase::Violated));
    }
    if let Some(id) = spec.strip_suffix(":satisfied") {
        return (id, Some(AssertionPhase::Satisfied));
    }
    (spec, None)
}

fn entry_matches_assertion(entry: &SchedulerEventLogEntry, spec: &str, nodes: &[NodeId]) -> bool {
    if spec.is_empty() {
        return false;
    }
    let (trimmed_id, required_phase) = assertion_spec_parts(spec);
    match entry.payload() {
        SchedulerEventLogPayload::Observable(ObservableEventPayload::AssertionStateChanged {
            name,
            state,
        }) => {
            if name.name == spec {
                return true;
            }
            required_phase.is_some_and(|phase| name.name == trimmed_id && *state == phase)
        }
        SchedulerEventLogPayload::Observable(ObservableEventPayload::AssertionEvaluated {
            name,
            condition,
            ..
        }) => {
            if name.name == spec {
                return true;
            }
            required_phase.is_some_and(|phase| {
                name.name == trimmed_id
                    && match phase {
                        AssertionPhase::Satisfied => *condition,
                        AssertionPhase::Violated => !*condition,
                    }
            })
        }
        SchedulerEventLogPayload::Observable(ObservableEventPayload::GuestAssertionMarker {
            node,
            marker,
            ..
        }) => {
            if !node_filter_matches(nodes, node) {
                return false;
            }
            if marker.id.name == spec {
                return true;
            }
            required_phase.is_some_and(|phase| {
                marker.id.name == trimmed_id
                    && match phase {
                        AssertionPhase::Violated => guest_assertion_is_violated(marker),
                        AssertionPhase::Satisfied => !guest_assertion_is_violated(marker),
                    }
            })
        }
        _ => false,
    }
}

fn decode_hex_bytes(encoded: &str) -> Option<Vec<u8>> {
    if encoded.is_empty() || !encoded.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(encoded.len() / 2);
    for pair in encoded.as_bytes().as_chunks::<2>().0 {
        let high = hex_nibble(pair[0])?;
        let low = hex_nibble(pair[1])?;
        bytes.push((high << 4) | low);
    }
    Some(bytes)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn entry_matches_frame(entry: &SchedulerEventLogEntry, spec: &str) -> bool {
    if spec.is_empty() {
        return false;
    }
    let SchedulerEventLogPayload::Observable(ObservableEventPayload::NetworkDelivered {
        payload,
        ..
    }) = entry.payload()
    else {
        return false;
    };
    if let Some(hex) = spec
        .strip_prefix("0x")
        .or_else(|| spec.strip_prefix("hex:"))
    {
        return decode_hex_bytes(hex).is_some_and(|needle| bytes_contain(payload, &needle));
    }
    if let Some(text) = spec.strip_prefix("text:") {
        return bytes_contain(payload, text.as_bytes());
    }
    decode_hex_bytes(spec).is_some_and(|needle| bytes_contain(payload, &needle))
        || bytes_contain(payload, spec.as_bytes())
}

fn entry_matches_plain_named(
    entry: &SchedulerEventLogEntry,
    name: &str,
    nodes: &[NodeId],
    white_box_policies: &BTreeMap<NodeId, WhiteBoxPolicy>,
) -> bool {
    if entry_matches_marker(entry, name, nodes, white_box_policies)
        || entry_matches_assertion(entry, name, nodes)
    {
        return true;
    }
    match entry.payload() {
        SchedulerEventLogPayload::TriggerFired(firing) => firing.event().name == name,
        SchedulerEventLogPayload::Diagnostic(diagnostic) => diagnostic.name == name,
        _ => false,
    }
}

pub(in crate::model) fn debug_validate_same_scenario(
    current: &Configuration,
    target: &Configuration,
) -> Result<(), EngineError> {
    if current.def.id == target.def.id {
        Ok(())
    } else {
        Err(EngineError::DebugGotoScenarioMismatch {
            current: current.id(),
            target: target.id(),
        })
    }
}

pub(in crate::model) fn debug_configuration_is_ancestor_or_self(
    candidate: &Configuration,
    current: &Configuration,
) -> bool {
    candidate.def.id == current.def.id
        && candidate.schedule.len() <= current.schedule.len()
        && current
            .schedule
            .decisions()
            .starts_with(candidate.schedule.decisions())
}

pub(in crate::model) fn debug_configurations_are_linearly_related(
    candidate: &Configuration,
    current: &Configuration,
) -> bool {
    candidate.def.id == current.def.id
        && (current
            .schedule
            .decisions()
            .starts_with(candidate.schedule.decisions())
            || candidate
                .schedule
                .decisions()
                .starts_with(current.schedule.decisions()))
}

pub(in crate::model) fn debug_runtime_node_material(
    runtime: &RuntimeState,
    node: &NodeId,
    configuration: ContentHash,
) -> Result<(Icount, NodeBlobRef), EngineError> {
    let icount = runtime.node_icounts.get(node).copied().ok_or_else(|| {
        EngineError::DebugTimeTravelUnknownNode {
            node: node.clone(),
            configuration,
        }
    })?;
    let blob = runtime.node_blobs.get(node).cloned().ok_or_else(|| {
        EngineError::DebugTimeTravelUnknownNode {
            node: node.clone(),
            configuration,
        }
    })?;
    Ok((icount, blob))
}

pub(in crate::model) fn debug_checkpoint_node_material(
    checkpoint: &Checkpoint,
    node: &NodeId,
    configuration: ContentHash,
) -> Result<(Icount, NodeBlobRef), EngineError> {
    let icount = checkpoint.node_icounts.get(node).copied().ok_or_else(|| {
        EngineError::DebugTimeTravelUnknownNode {
            node: node.clone(),
            configuration,
        }
    })?;
    let blob = checkpoint.node_blobs.get(node).cloned().ok_or_else(|| {
        EngineError::DebugTimeTravelUnknownNode {
            node: node.clone(),
            configuration,
        }
    })?;
    Ok((icount, blob))
}

pub(in crate::model) fn maps_equal_except_key<T: PartialEq>(
    left: &BTreeMap<NodeId, T>,
    right: &BTreeMap<NodeId, T>,
    excluded: &NodeId,
) -> bool {
    left.iter()
        .filter(|(node, _)| *node != excluded)
        .all(|(node, value)| right.get(node) == Some(value))
        && right
            .iter()
            .filter(|(node, _)| *node != excluded)
            .all(|(node, value)| left.get(node) == Some(value))
}

pub(in crate::model) fn debug_configuration_prefix(
    configuration: &Configuration,
    len: usize,
) -> Result<Configuration, EngineError> {
    Ok(Configuration {
        def: configuration.def.clone(),
        schedule: configuration
            .schedule
            .prefix(len)
            .map_err(EngineError::SchedulePrefix)?,
    })
}

pub(in crate::model) fn debug_cached_prefix_matches_replay_oracle(
    graph: &TemporalGraph,
    configuration: &Configuration,
) -> Result<bool, EngineError> {
    let checkpoint = if configuration.is_genesis() {
        graph
            .genesis_snapshot(&configuration.def)
            .map(|genesis| genesis.checkpoint.clone())
    } else {
        graph.cached_snapshot(configuration).cloned()
    };
    let Some(checkpoint) = checkpoint else {
        return Ok(true);
    };
    match graph.replay_checkpoint(configuration, &checkpoint) {
        Ok(_) => Ok(true),
        Err(EngineError::ReplayOracleMismatch { .. }) => Ok(false),
        Err(error) => Err(error),
    }
}

pub(in crate::model) fn debug_reverse_step_target(
    request: &DebugReverseStepRequest,
) -> Result<DebugResolvedReverseStepTarget, EngineError> {
    if request.grain == DebugReverseStepGrain::Decision {
        if request.current.schedule.is_empty() {
            return Err(EngineError::DebugTimeTravelNoEarlierCoordinate {
                grain: request.grain,
                current: request.current.id(),
            });
        }
        let target = debug_configuration_prefix(
            &request.current,
            request.current.schedule.len().saturating_sub(1),
        )?;
        return Ok(DebugResolvedReverseStepTarget {
            configuration: target,
            event_sequence: None,
        });
    }

    let Some(entry) = request.event_log.iter().rev().find(|entry| {
        entry.sequence() < request.current_event_sequence_limit()
            && debug_entry_matches_reverse_grain(entry, request.grain)
    }) else {
        return Err(EngineError::DebugTimeTravelNoEarlierCoordinate {
            grain: request.grain,
            current: request.current.id(),
        });
    };
    let configuration = request
        .event_coordinates
        .get(&entry.sequence())
        .cloned()
        .ok_or_else(|| EngineError::DebugTimeTravelMissingEventCoordinate {
            sequence: entry.sequence(),
        })?;
    Ok(DebugResolvedReverseStepTarget {
        configuration,
        event_sequence: Some(entry.sequence()),
    })
}

pub(in crate::model) fn debug_entry_matches_reverse_grain(
    entry: &SchedulerEventLogEntry,
    grain: DebugReverseStepGrain,
) -> bool {
    match (grain, entry.payload()) {
        (
            DebugReverseStepGrain::Quantum,
            SchedulerEventLogPayload::EvaluationBoundary(
                crate::scheduler::SchedulerEvaluationBoundaryKind::Quantum,
            ),
        ) => true,
        (DebugReverseStepGrain::Event, payload) => debug_payload_is_event_grain(payload),
        (DebugReverseStepGrain::Assertion, payload) => debug_payload_is_assertion_grain(payload),
        (DebugReverseStepGrain::Timer, payload) => debug_payload_is_timer_grain(payload),
        (DebugReverseStepGrain::Instruction | DebugReverseStepGrain::Decision, _) => false,
        _ => false,
    }
}

pub(in crate::model) fn debug_payload_is_event_grain(payload: &SchedulerEventLogPayload) -> bool {
    matches!(
        payload,
        SchedulerEventLogPayload::ResolvedHappening(_)
            | SchedulerEventLogPayload::Observable(_)
            | SchedulerEventLogPayload::TriggerFired(_)
            | SchedulerEventLogPayload::TriggerActionApplied(_)
    )
}

pub(in crate::model) fn debug_payload_is_assertion_grain(
    payload: &SchedulerEventLogPayload,
) -> bool {
    match payload {
        SchedulerEventLogPayload::Observable(observable) => {
            matches!(
                observable,
                ObservableEventPayload::AssertionEvaluated { .. }
                    | ObservableEventPayload::GuestAssertionMarker { .. }
            )
        }
        SchedulerEventLogPayload::TriggerFired(_)
        | SchedulerEventLogPayload::TriggerActionApplied(_) => true,
        _ => false,
    }
}

pub(in crate::model) fn debug_payload_is_timer_grain(payload: &SchedulerEventLogPayload) -> bool {
    match payload {
        SchedulerEventLogPayload::ResolvedHappening(event) => {
            matches!(event.payload, ScheduledEventPayload::IoCompletion(_))
        }
        SchedulerEventLogPayload::TriggerActionApplied(application) => {
            matches!(
                application.action,
                Action::ArmTimer { .. } | Action::CancelTimer { .. }
            )
        }
        _ => false,
    }
}
