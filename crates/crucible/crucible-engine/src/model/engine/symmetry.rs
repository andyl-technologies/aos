//! Canonical symmetry reduction key derivation over checkpoints and scheduler state.

use super::*;

pub(in crate::model) fn checkpoint_symmetry_reduction_key(
    checkpoint: &Checkpoint,
    classes: &SymmetryReductionClasses,
) -> Option<SymmetryReductionKey> {
    if checkpoint.coverage_fingerprint == ContentHash::default() || classes.is_empty() {
        return None;
    }
    let state = checkpoint.state.as_ref()?;
    let labels = canonical_symmetry_node_labels(checkpoint, state, classes)?;

    let mut lines = vec![
        format!("scenario_ref={}", content_hash_hex(checkpoint.scenario_ref)),
        format!(
            "coverage_fingerprint={}",
            content_hash_hex(checkpoint.coverage_fingerprint)
        ),
        format!("virtual_time_ticks={}", checkpoint.virtual_time.ticks),
    ];
    push_symmetry_checkpoint_lines(checkpoint, &labels, &mut lines)?;
    push_symmetry_materialized_state_lines(state, &labels, &mut lines)?;
    Some(SymmetryReductionKey {
        fingerprint: ContentHash::from_canonical_material(
            "crucible.model.symmetry-reduction.v1",
            &lines.join("\n"),
        ),
    })
}

pub(in crate::model) fn canonical_symmetry_node_labels(
    checkpoint: &Checkpoint,
    state: &MaterializedState,
    classes: &SymmetryReductionClasses,
) -> Option<BTreeMap<NodeId, String>> {
    let mut labels = BTreeMap::new();
    let mut class_members: BTreeMap<&SymmetryClassId, Vec<(String, NodeId)>> = BTreeMap::new();
    for node in symmetry_nodes(checkpoint, state) {
        if let Some(class) = classes.classes.get(&node) {
            class_members.entry(class).or_default().push((
                symmetry_node_local_signature(checkpoint, state, &node),
                node,
            ));
        } else {
            labels.insert(
                node.clone(),
                format!("node:{}:{}", node.name.len(), node.name),
            );
        }
    }

    for (class, mut members) in class_members {
        members.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
        for pair in members.windows(2) {
            if pair[0].0 == pair[1].0 {
                return None;
            }
        }
        for (index, (_, node)) in members.into_iter().enumerate() {
            labels.insert(
                node,
                format!("class:{}:{}:{index}", class.name.len(), class.name),
            );
        }
    }

    Some(labels)
}

pub(in crate::model) fn symmetry_nodes(
    checkpoint: &Checkpoint,
    state: &MaterializedState,
) -> BTreeSet<NodeId> {
    let mut nodes = BTreeSet::new();
    nodes.extend(checkpoint.node_blobs.keys().cloned());
    nodes.extend(checkpoint.node_icounts.keys().cloned());
    nodes.extend(state.vm_snapshots.keys().cloned());
    nodes.extend(state.scheduler.horizons.keys().cloned());
    nodes.extend(state.scheduler.pending_frames.keys().cloned());
    for frames in state.scheduler.pending_frames.values() {
        nodes.extend(frames.iter().map(|frame| frame.source.clone()));
    }
    for sequence in state.scheduler.event_sequences.next.keys() {
        nodes.insert(sequence.producer.node.clone());
        nodes.insert(sequence.consumer.node.clone());
    }
    for edge in &state.scheduler.effective_topology_edges {
        nodes.insert(edge.from.node.clone());
        nodes.insert(edge.to.node.clone());
    }
    for change in &state.scheduler.pending_topology_changes {
        use crate::scheduler::SchedulerTopologyChangeEffect;
        match &change.effect {
            SchedulerTopologyChangeEffect::ReplaceEffectiveEdges(edges)
            | SchedulerTopologyChangeEffect::UpdateEffectiveEdges(edges)
            | SchedulerTopologyChangeEffect::RestoreEffectiveEdges(edges) => {
                for edge in edges {
                    nodes.insert(edge.from.node.clone());
                    nodes.insert(edge.to.node.clone());
                }
            }
            SchedulerTopologyChangeEffect::RemoveEffectiveEdges(endpoints) => {
                for endpoint in endpoints {
                    nodes.insert(endpoint.from.node.clone());
                    nodes.insert(endpoint.to.node.clone());
                }
            }
        }
    }
    nodes.extend(
        state
            .scheduler
            .timers
            .timers
            .values()
            .map(|timer| timer.owner.clone()),
    );
    nodes
}

pub(in crate::model) fn symmetry_node_local_signature(
    checkpoint: &Checkpoint,
    state: &MaterializedState,
    node: &NodeId,
) -> String {
    let mut lines = Vec::new();
    match checkpoint.node_icounts.get(node) {
        Some(icount) => lines.push(format!("checkpoint.icount={}", icount.retired)),
        None => lines.push(String::from("checkpoint.icount=none")),
    }
    match checkpoint.node_blobs.get(node) {
        Some(blob) => push_node_blob_ref_lines("checkpoint.blob", blob, &mut lines),
        None => lines.push(String::from("checkpoint.blob=none")),
    }
    match state.vm_snapshots.get(node) {
        Some(snapshot) => {
            push_node_blob_ref_lines("state.vm.blob", &snapshot.blob, &mut lines);
            lines.push(format!("state.vm.icount={}", snapshot.icount.retired));
        }
        None => lines.push(String::from("state.vm=none")),
    }
    lines.join("\n")
}

pub(in crate::model) fn push_symmetry_checkpoint_lines(
    checkpoint: &Checkpoint,
    labels: &BTreeMap<NodeId, String>,
    lines: &mut Vec<String>,
) -> Option<()> {
    let mut icount_lines = Vec::new();
    for (node, icount) in &checkpoint.node_icounts {
        icount_lines.push(format!(
            "checkpoint.icount.node={}\ncheckpoint.icount.retired={}",
            labels.get(node)?,
            icount.retired
        ));
    }
    icount_lines.sort();
    lines.push(format!("checkpoint.icounts={}", icount_lines.len()));
    lines.extend(icount_lines);

    let mut blob_lines = Vec::new();
    for (node, blob) in &checkpoint.node_blobs {
        let mut entry = vec![format!("checkpoint.blob.node={}", labels.get(node)?)];
        push_node_blob_ref_lines("checkpoint.blob", blob, &mut entry);
        blob_lines.push(entry.join("\n"));
    }
    blob_lines.sort();
    lines.push(format!("checkpoint.blobs={}", blob_lines.len()));
    lines.extend(blob_lines);
    Some(())
}

pub(in crate::model) fn push_symmetry_materialized_state_lines(
    state: &MaterializedState,
    labels: &BTreeMap<NodeId, String>,
    lines: &mut Vec<String>,
) -> Option<()> {
    let mut vm_lines = Vec::new();
    for (node, snapshot) in &state.vm_snapshots {
        let mut entry = vec![format!("state.vm.node={}", labels.get(node)?)];
        push_node_blob_ref_lines("state.vm.blob", &snapshot.blob, &mut entry);
        entry.push(format!("state.vm.icount={}", snapshot.icount.retired));
        vm_lines.push(entry.join("\n"));
    }
    vm_lines.sort();
    lines.push(format!("state.vm_snapshots={}", vm_lines.len()));
    lines.extend(vm_lines);

    let mut overlay_lines = Vec::new();
    for (device, overlay) in &state.device_overlays {
        let mut entry = vec![
            format!("state.overlay.device_len={}", device.name.len()),
            format!("state.overlay.device={}", device.name),
            format!("state.overlay.parent={}", content_hash_hex(overlay.parent)),
            format!("state.overlay.delta={}", content_hash_hex(overlay.delta)),
            format!(
                "state.overlay.resolved={}",
                content_hash_hex(overlay.resolved)
            ),
        ];
        push_symmetry_device_rng_lines("state.overlay.rng", &overlay.rng, &mut entry);
        overlay_lines.push(entry.join("\n"));
    }
    overlay_lines.sort();
    lines.push(format!("state.device_overlays={}", overlay_lines.len()));
    lines.extend(overlay_lines);

    push_symmetry_scheduler_lines(&state.scheduler, labels, lines)?;
    push_symmetry_decision_rng_lines("state.decision_rng", &state.decision_rng, lines);
    push_symmetry_event_log_lines(state.event_log, lines);
    Some(())
}

pub(in crate::model) fn scheduling_node_kind_label(kind: SchedulingNodeKind) -> &'static str {
    match kind {
        SchedulingNodeKind::Vm => "vm",
        SchedulingNodeKind::Disk => "disk",
        SchedulingNodeKind::NineP => "ninep",
        SchedulingNodeKind::Network => "network",
        SchedulingNodeKind::ControlPlane => "control-plane",
    }
}

pub(in crate::model) fn push_symmetry_scheduler_lines(
    scheduler: &SchedulerState,
    labels: &BTreeMap<NodeId, String>,
    lines: &mut Vec<String>,
) -> Option<()> {
    let mut horizon_lines = Vec::new();
    for (node, horizon) in &scheduler.horizons {
        horizon_lines.push(format!(
            "scheduler.horizon.node={}\nscheduler.horizon.ticks={}",
            labels.get(node)?,
            horizon.ticks
        ));
    }
    horizon_lines.sort();
    lines.push(format!("scheduler.horizons={}", horizon_lines.len()));
    lines.extend(horizon_lines);

    let mut pending_lines = Vec::new();
    for (node, frames) in &scheduler.pending_frames {
        let mut entry = vec![
            format!("scheduler.pending.node={}", labels.get(node)?),
            format!("scheduler.pending.frames={}", frames.len()),
        ];
        for frame in frames {
            entry.push(format!(
                "scheduler.pending.source={}",
                labels.get(&frame.source)?
            ));
            entry.push(format!("scheduler.pending.sequence={}", frame.sequence));
            entry.push(format!(
                "scheduler.pending.delivery_icount={}",
                frame.delivery_icount.retired
            ));
            entry.push(format!(
                "scheduler.pending.payload={}",
                content_hash_hex(frame.payload)
            ));
        }
        pending_lines.push(entry.join("\n"));
    }
    pending_lines.sort();
    lines.push(format!("scheduler.pending={}", pending_lines.len()));
    lines.extend(pending_lines);

    lines.push(format!(
        "scheduler.network_link_cursors={}",
        scheduler.network_link_cursors.len()
    ));
    for (link, cursor) in &scheduler.network_link_cursors {
        lines.push(format!(
            "scheduler.network_link.name_len={}\nscheduler.network_link.name={}\nscheduler.network_link.current_icount={}\nscheduler.network_link.next_sequence={}\nscheduler.network_link.rng_position={}\nscheduler.network_link.inflight={}",
            link.name.len(),
            link.name,
            cursor.current_icount,
            cursor.next_sequence,
            cursor.rng_position,
            cursor.inflight.len(),
        ));
        for pending in &cursor.inflight {
            lines.push(format!(
                "scheduler.network_link.pending.sequence={}\nscheduler.network_link.pending.delivery_icount={}\nscheduler.network_link.pending.frame_id={}\nscheduler.network_link.pending.payload={}",
                pending.sequence,
                pending.delivery_icount.retired,
                pending.frame_id,
                content_hash_hex(pending.payload),
            ));
        }
    }

    lines.push(format!(
        "scheduler.pending_device_decisions={}",
        scheduler.pending_device_decisions.len()
    ));
    for (index, decision) in scheduler.pending_device_decisions.iter().enumerate() {
        push_decision_lines(index, decision, lines);
    }

    let mut sequence_lines = Vec::new();
    for (key, next) in &scheduler.event_sequences.next {
        sequence_lines.push(format!(
            "scheduler.sequence.producer={}:{}\nscheduler.sequence.consumer={}:{}\nscheduler.sequence.next={}",
            labels.get(&key.producer.node)?,
            scheduling_node_kind_label(key.producer.kind),
            labels.get(&key.consumer.node)?,
            scheduling_node_kind_label(key.consumer.kind),
            next
        ));
    }
    sequence_lines.sort();
    lines.push(format!(
        "scheduler.event_sequences={}",
        sequence_lines.len()
    ));
    lines.extend(sequence_lines);
    lines.push(format!(
        "scheduler.topology_epoch={}",
        scheduler.topology_epoch
    ));
    lines.push(format!(
        "scheduler.effective_topology_edges={}",
        scheduler.effective_topology_edges.len()
    ));
    for edge in &scheduler.effective_topology_edges {
        push_symmetry_topology_edge_lines("scheduler.effective_topology", edge, labels, lines)?;
    }
    lines.push(format!(
        "scheduler.pending_topology_changes={}",
        scheduler.pending_topology_changes.len()
    ));
    for change in &scheduler.pending_topology_changes {
        push_symmetry_topology_change_lines(change, labels, lines)?;
    }

    let mut timer_lines = Vec::new();
    for (timer, state) in &scheduler.timers.timers {
        timer_lines.push(format!(
            "scheduler.timer.name_len={}\nscheduler.timer.name={}\nscheduler.timer.owner={}\nscheduler.timer.armed_at={}\nscheduler.timer.fire_at={}\nscheduler.timer.fire_icount={}",
            timer.name.len(),
            timer.name,
            labels.get(&state.owner)?,
            state.armed_at.ticks,
            state.fire_at.ticks,
            state.fire_icount.retired
        ));
    }
    timer_lines.sort();
    lines.push(format!("scheduler.timers={}", timer_lines.len()));
    lines.extend(timer_lines);

    let mut search_frontier_lines = Vec::new();
    for (index, choice) in scheduler.search_frontier.choices().iter().enumerate() {
        let mut entry = Vec::new();
        entry.push(format!(
            "choice[{index}].decisions={}",
            choice.decisions().len()
        ));
        for (decision_index, decision) in choice.decisions().iter().enumerate() {
            push_decision_lines(decision_index, decision, &mut entry);
        }
        search_frontier_lines.push(entry.join("\n"));
    }
    search_frontier_lines.sort();
    lines.push(format!(
        "scheduler.search_frontier.decisions={}",
        search_frontier_lines.len()
    ));
    lines.extend(search_frontier_lines);
    Some(())
}

pub(in crate::model) fn push_symmetry_topology_edge_lines(
    prefix: &str,
    edge: &crate::scheduler::SchedulerLookaheadEdge,
    labels: &BTreeMap<NodeId, String>,
    lines: &mut Vec<String>,
) -> Option<()> {
    lines.push(format!(
        "{prefix}.from={}:{}\n{prefix}.to={}:{}\n{prefix}.minimum_latency_ns={}",
        labels.get(&edge.from.node)?,
        scheduling_node_kind_label(edge.from.kind),
        labels.get(&edge.to.node)?,
        scheduling_node_kind_label(edge.to.kind),
        edge.minimum_latency.ticks,
    ));
    Some(())
}

pub(in crate::model) fn push_symmetry_topology_change_lines(
    change: &crate::scheduler::SchedulerTopologyChange,
    labels: &BTreeMap<NodeId, String>,
    lines: &mut Vec<String>,
) -> Option<()> {
    use crate::scheduler::{SchedulerTopologyChangeEffect, SchedulerTopologyChangeTrigger};

    lines.push(format!(
        "scheduler.pending_topology.sequence={}\nscheduler.pending_topology.trigger={}\nscheduler.pending_topology.activation_ns={}",
        change.sequence,
        match change.trigger {
            SchedulerTopologyChangeTrigger::EdgeRemoval => "edge-removal",
            SchedulerTopologyChangeTrigger::EdgeRestore => "edge-restore",
            SchedulerTopologyChangeTrigger::LatencyChange => "latency-change",
        },
        change
            .activation_time
            .map_or_else(|| String::from("none"), |at| at.ticks.to_string()),
    ));
    match &change.effect {
        SchedulerTopologyChangeEffect::ReplaceEffectiveEdges(edges)
        | SchedulerTopologyChangeEffect::UpdateEffectiveEdges(edges)
        | SchedulerTopologyChangeEffect::RestoreEffectiveEdges(edges) => {
            lines.push(format!(
                "scheduler.pending_topology.effect={}\nscheduler.pending_topology.edges={}",
                match &change.effect {
                    SchedulerTopologyChangeEffect::ReplaceEffectiveEdges(_) => "replace",
                    SchedulerTopologyChangeEffect::UpdateEffectiveEdges(_) => "update",
                    SchedulerTopologyChangeEffect::RestoreEffectiveEdges(_) => "restore",
                    SchedulerTopologyChangeEffect::RemoveEffectiveEdges(_) => return None,
                },
                edges.len(),
            ));
            for edge in edges {
                push_symmetry_topology_edge_lines(
                    "scheduler.pending_topology.edge",
                    edge,
                    labels,
                    lines,
                )?;
            }
        }
        SchedulerTopologyChangeEffect::RemoveEffectiveEdges(endpoints) => {
            lines.push(format!(
                "scheduler.pending_topology.effect=remove\nscheduler.pending_topology.edges={}",
                endpoints.len()
            ));
            for endpoint in endpoints {
                lines.push(format!(
                    "scheduler.pending_topology.edge.from={}:{}\nscheduler.pending_topology.edge.to={}:{}",
                    labels.get(&endpoint.from.node)?,
                    scheduling_node_kind_label(endpoint.from.kind),
                    labels.get(&endpoint.to.node)?,
                    scheduling_node_kind_label(endpoint.to.kind),
                ));
            }
        }
    }
    Some(())
}

pub(in crate::model) fn push_symmetry_device_rng_lines(
    prefix: &str,
    state: &DeviceRngState,
    lines: &mut Vec<String>,
) {
    lines.push(format!("{prefix}.streams={}", state.streams.len()));
    for (stream, position) in &state.streams {
        push_rng_stream_lines(prefix, stream, lines);
        lines.push(format!("{prefix}.draws={}", position.draws));
    }
}

pub(in crate::model) fn push_symmetry_decision_rng_lines(
    prefix: &str,
    state: &DecisionRngState,
    lines: &mut Vec<String>,
) {
    lines.push(format!("{prefix}.positions={}", state.positions.len()));
    for (stream, position) in &state.positions {
        push_rng_stream_lines(prefix, stream, lines);
        lines.push(format!("{prefix}.draws={}", position.draws));
    }
}

pub(in crate::model) fn push_rng_stream_lines(
    prefix: &str,
    stream: &RngStreamId,
    lines: &mut Vec<String>,
) {
    lines.push(format!(
        "{prefix}.stream_domain_len={}",
        stream.domain.len()
    ));
    lines.push(format!("{prefix}.stream_domain={}", stream.domain));
    lines.push(format!("{prefix}.stream_len={}", stream.name.len()));
    lines.push(format!("{prefix}.stream={}", stream.name));
}

pub(in crate::model) fn push_symmetry_event_log_lines(
    event_log: EventLogOffset,
    lines: &mut Vec<String>,
) {
    lines.push(format!(
        "event_log.prefix={}",
        content_hash_hex(event_log.prefix)
    ));
    lines.push(format!(
        "event_log.appended_segment={}",
        event_log
            .appended_segment
            .map(content_hash_hex)
            .unwrap_or_else(|| String::from("none"))
    ));
    lines.push(format!("event_log.bytes={}", event_log.bytes));
    lines.push(format!("event_log.events={}", event_log.events));
}
