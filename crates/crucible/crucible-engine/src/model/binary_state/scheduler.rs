//! Canonical binary codecs for scheduler state, topology changes, frontier choices, and metadata.

use super::*;

pub(in crate::model) fn write_scheduler_state_binary(
    state: &SchedulerState,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_count(state.horizons.len());
    for (node, horizon) in &state.horizons {
        writer.write_string(&node.name);
        writer.write_u64(horizon.ticks);
    }
    writer.write_count(state.pending_frames.len());
    for (node, frames) in &state.pending_frames {
        writer.write_string(&node.name);
        writer.write_count(frames.len());
        for frame in frames {
            writer.write_string(&frame.source.name);
            writer.write_u64(frame.sequence);
            writer.write_u64(frame.delivery_icount.retired);
            writer.write_hash(frame.payload);
        }
    }
    writer.write_count(state.network_link_cursors.len());
    for (link, cursor) in &state.network_link_cursors {
        writer.write_string(&link.name);
        writer.write_u64(cursor.current_icount);
        writer.write_u32(cursor.next_sequence);
        writer.write_u64(cursor.rng_position);
        writer.write_count(cursor.inflight.len());
        for pending in &cursor.inflight {
            writer.write_u32(pending.sequence);
            writer.write_u64(pending.delivery_icount.retired);
            writer.write_u32(pending.frame_id);
            writer.write_hash(pending.payload);
        }
    }
    writer.write_count(state.event_sequences.next.len());
    for (key, next) in &state.event_sequences.next {
        write_scheduler_node_id_binary(&key.producer, writer);
        write_scheduler_node_id_binary(&key.consumer, writer);
        writer.write_u64(*next);
    }
    writer.write_u64(state.topology_epoch);
    writer.write_count(state.effective_topology_edges.len());
    for edge in &state.effective_topology_edges {
        write_scheduler_lookahead_edge_binary(edge, writer);
    }
    writer.write_count(state.pending_topology_changes.len());
    for change in &state.pending_topology_changes {
        write_scheduler_topology_change_binary(change, writer);
    }
    writer.write_count(state.timers.timers.len());
    for (id, timer) in &state.timers.timers {
        writer.write_string(&id.name);
        writer.write_string(&timer.owner.name);
        writer.write_u64(timer.armed_at.ticks);
        writer.write_u64(timer.fire_at.ticks);
        writer.write_u64(timer.fire_icount.retired);
    }
    writer.write_count(state.pending_device_decisions.len());
    for decision in &state.pending_device_decisions {
        write_decision_binary(decision, writer);
    }
    write_search_frontier_choices_binary(&state.search_frontier, writer);
}

pub(in crate::model) fn read_scheduler_state_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<SchedulerState, EngineError> {
    let horizon_count = reader.read_collection_count("scheduler-state.horizon")?;
    let mut horizons = BTreeMap::new();
    for _ in 0..horizon_count {
        horizons.insert(
            NodeId {
                name: reader.read_string()?,
            },
            VirtualTime {
                ticks: reader.read_u64()?,
            },
        );
    }

    let pending_count = reader.read_collection_count("scheduler-state.pending-frame-node")?;
    let mut pending_frames = BTreeMap::new();
    for _ in 0..pending_count {
        let node = NodeId {
            name: reader.read_string()?,
        };
        let frame_count = reader.read_collection_count("scheduler-state.pending-frame")?;
        let mut frames = Vec::with_capacity(frame_count);
        for _ in 0..frame_count {
            frames.push(PendingFrame {
                source: NodeId {
                    name: reader.read_string()?,
                },
                sequence: reader.read_u64()?,
                delivery_icount: Icount {
                    retired: reader.read_u64()?,
                },
                payload: reader.read_hash()?,
            });
        }
        pending_frames.insert(node, frames);
    }

    let network_cursor_count =
        reader.read_collection_count("scheduler-state.network-link-cursor")?;
    let mut network_link_cursors = BTreeMap::new();
    for _ in 0..network_cursor_count {
        network_link_cursors.insert(
            DeviceId {
                name: reader.read_string()?,
            },
            NetworkLinkRuntimeCursor {
                current_icount: reader.read_u64()?,
                next_sequence: reader.read_u32()?,
                rng_position: reader.read_u64()?,
                inflight: {
                    let count =
                        reader.read_collection_count("scheduler-state.network-link-inflight")?;
                    let mut inflight = Vec::with_capacity(count);
                    for _ in 0..count {
                        inflight.push(NetworkLinkPendingFrame {
                            sequence: reader.read_u32()?,
                            delivery_icount: Icount {
                                retired: reader.read_u64()?,
                            },
                            frame_id: reader.read_u32()?,
                            payload: reader.read_hash()?,
                        });
                    }
                    inflight
                },
            },
        );
    }

    let sequence_count = reader.read_collection_count("scheduler-state.event-sequence")?;
    let mut event_sequences = EventSequenceState::empty();
    for _ in 0..sequence_count {
        event_sequences.next.insert(
            EventSequenceKey {
                producer: read_scheduler_node_id_binary(reader)?,
                consumer: read_scheduler_node_id_binary(reader)?,
            },
            reader.read_u64()?,
        );
    }
    let topology_epoch = reader.read_u64()?;
    let effective_topology_edge_count =
        reader.read_collection_count("scheduler-state.effective-topology-edge")?;
    let mut effective_topology_edges = Vec::with_capacity(effective_topology_edge_count);
    for _ in 0..effective_topology_edge_count {
        effective_topology_edges.push(read_scheduler_lookahead_edge_binary(reader)?);
    }
    let pending_topology_change_count =
        reader.read_collection_count("scheduler-state.pending-topology-change")?;
    let mut pending_topology_changes = Vec::with_capacity(pending_topology_change_count);
    for _ in 0..pending_topology_change_count {
        pending_topology_changes.push(read_scheduler_topology_change_binary(reader)?);
    }

    let timer_count = reader.read_collection_count("scheduler-state.timer")?;
    let mut timers = TimerRegistry::empty();
    for _ in 0..timer_count {
        timers.timers.insert(
            TimerId {
                name: reader.read_string()?,
            },
            TimerState {
                owner: NodeId {
                    name: reader.read_string()?,
                },
                armed_at: VirtualTime {
                    ticks: reader.read_u64()?,
                },
                fire_at: VirtualTime {
                    ticks: reader.read_u64()?,
                },
                fire_icount: Icount {
                    retired: reader.read_u64()?,
                },
            },
        );
    }

    let pending_device_decision_count =
        reader.read_collection_count("scheduler-state.pending-device-decision")?;
    let mut pending_device_decisions = Vec::with_capacity(pending_device_decision_count);
    for _ in 0..pending_device_decision_count {
        pending_device_decisions.push(read_decision_binary(reader)?);
    }
    let search_frontier = read_search_frontier_choices_binary(reader)?;

    Ok(SchedulerState {
        horizons,
        pending_frames,
        network_link_cursors,
        event_sequences,
        topology_epoch,
        effective_topology_edges,
        pending_topology_changes,
        timers,
        pending_device_decisions,
        search_frontier,
    })
}

pub(in crate::model) fn write_scheduler_lookahead_edge_binary(
    edge: &crate::scheduler::SchedulerLookaheadEdge,
    writer: &mut ScenarioBinaryWriter,
) {
    write_scheduler_node_id_binary(&edge.from, writer);
    write_scheduler_node_id_binary(&edge.to, writer);
    writer.write_u64(edge.minimum_latency.ticks);
}

pub(in crate::model) fn read_scheduler_lookahead_edge_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<crate::scheduler::SchedulerLookaheadEdge, EngineError> {
    Ok(crate::scheduler::SchedulerLookaheadEdge::new(
        read_scheduler_node_id_binary(reader)?,
        read_scheduler_node_id_binary(reader)?,
        SimDuration {
            ticks: reader.read_u64()?,
        },
    ))
}

pub(in crate::model) fn write_scheduler_topology_change_binary(
    change: &crate::scheduler::SchedulerTopologyChange,
    writer: &mut ScenarioBinaryWriter,
) {
    use crate::scheduler::{SchedulerTopologyChangeEffect, SchedulerTopologyChangeTrigger};

    writer.write_u64(change.sequence);
    writer.write_u8(match change.trigger {
        SchedulerTopologyChangeTrigger::EdgeRemoval => 0,
        SchedulerTopologyChangeTrigger::EdgeRestore => 1,
        SchedulerTopologyChangeTrigger::LatencyChange => 2,
    });
    match change.activation_time {
        Some(at) => {
            writer.write_u8(1);
            writer.write_u64(at.ticks);
        }
        None => writer.write_u8(0),
    }
    match &change.effect {
        SchedulerTopologyChangeEffect::ReplaceEffectiveEdges(edges) => {
            writer.write_u8(0);
            writer.write_count(edges.len());
            for edge in edges {
                write_scheduler_lookahead_edge_binary(edge, writer);
            }
        }
        SchedulerTopologyChangeEffect::UpdateEffectiveEdges(edges) => {
            writer.write_u8(1);
            writer.write_count(edges.len());
            for edge in edges {
                write_scheduler_lookahead_edge_binary(edge, writer);
            }
        }
        SchedulerTopologyChangeEffect::RemoveEffectiveEdges(endpoints) => {
            writer.write_u8(2);
            writer.write_count(endpoints.len());
            for endpoint in endpoints {
                write_scheduler_node_id_binary(&endpoint.from, writer);
                write_scheduler_node_id_binary(&endpoint.to, writer);
            }
        }
        SchedulerTopologyChangeEffect::RestoreEffectiveEdges(edges) => {
            writer.write_u8(3);
            writer.write_count(edges.len());
            for edge in edges {
                write_scheduler_lookahead_edge_binary(edge, writer);
            }
        }
    }
}

pub(in crate::model) fn read_scheduler_topology_change_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<crate::scheduler::SchedulerTopologyChange, EngineError> {
    use crate::scheduler::{
        SchedulerLookaheadEdgeEndpoint, SchedulerTopologyChange, SchedulerTopologyChangeEffect,
        SchedulerTopologyChangeTrigger,
    };

    let sequence = reader.read_u64()?;
    let trigger = match reader.read_u8()? {
        0 => SchedulerTopologyChangeTrigger::EdgeRemoval,
        1 => SchedulerTopologyChangeTrigger::EdgeRestore,
        2 => SchedulerTopologyChangeTrigger::LatencyChange,
        _ => {
            return Err(scenario_serialization_error(
                "invalid topology-change trigger tag",
            ));
        }
    };
    let activation_time = match reader.read_u8()? {
        0 => None,
        1 => Some(SimInstant {
            ticks: reader.read_u64()?,
        }),
        _ => {
            return Err(scenario_serialization_error(
                "invalid topology-change time tag",
            ));
        }
    };
    let effect_tag = reader.read_u8()?;
    let count = reader.read_collection_count("scheduler-state.topology-change-effect")?;
    let effect = match effect_tag {
        0 | 1 | 3 => {
            let mut edges = Vec::with_capacity(count);
            for _ in 0..count {
                edges.push(read_scheduler_lookahead_edge_binary(reader)?);
            }
            match effect_tag {
                0 => SchedulerTopologyChangeEffect::ReplaceEffectiveEdges(edges),
                1 => SchedulerTopologyChangeEffect::UpdateEffectiveEdges(edges),
                3 => SchedulerTopologyChangeEffect::RestoreEffectiveEdges(edges),
                _ => {
                    return Err(scenario_serialization_error(
                        "invalid topology-change effect tag",
                    ));
                }
            }
        }
        2 => {
            let mut endpoints = Vec::with_capacity(count);
            for _ in 0..count {
                endpoints.push(SchedulerLookaheadEdgeEndpoint::new(
                    read_scheduler_node_id_binary(reader)?,
                    read_scheduler_node_id_binary(reader)?,
                ));
            }
            SchedulerTopologyChangeEffect::RemoveEffectiveEdges(endpoints)
        }
        _ => {
            return Err(scenario_serialization_error(
                "invalid topology-change effect tag",
            ));
        }
    };
    Ok(SchedulerTopologyChange {
        sequence,
        trigger,
        activation_time,
        effect,
    })
}

pub(in crate::model) fn write_search_frontier_choices_binary(
    frontier: &SearchFrontierChoices,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_count(frontier.choices.len());
    for choice in &frontier.choices {
        write_decision_binary(&choice.decision, writer);
        writer.write_count(choice.decisions.len());
        for decision in &choice.decisions {
            write_decision_binary(decision, writer);
        }
    }
}

pub(in crate::model) fn read_search_frontier_choices_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<SearchFrontierChoices, EngineError> {
    let count = reader.read_collection_count("scheduler-state.search-frontier-choice")?;
    let mut choices = Vec::with_capacity(count);
    for _ in 0..count {
        let decision = read_decision_binary(reader)?;
        let decision_count =
            reader.read_collection_count("scheduler-state.search-frontier-choice.decision")?;
        let mut decisions = Vec::with_capacity(decision_count);
        for _ in 0..decision_count {
            decisions.push(read_decision_binary(reader)?);
        }
        choices.push(SearchFrontierChoice {
            decision,
            decisions,
        });
    }
    let decisions = choices
        .iter()
        .map(|choice| choice.decision.clone())
        .collect();
    Ok(SearchFrontierChoices { choices, decisions })
}

pub(in crate::model) fn write_checkpoint_metadata_binary(
    metadata: &CheckpointMeta,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_count(metadata.labels.len());
    for (key, value) in &metadata.labels {
        writer.write_string(key);
        writer.write_string(value);
    }
}

pub(in crate::model) fn read_checkpoint_metadata_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<CheckpointMeta, EngineError> {
    let count = reader.read_collection_count("checkpoint.metadata-label")?;
    let mut labels = BTreeMap::new();
    for _ in 0..count {
        labels.insert(reader.read_string()?, reader.read_string()?);
    }
    Ok(CheckpointMeta { labels })
}
