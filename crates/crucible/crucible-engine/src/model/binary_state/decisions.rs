//! Canonical binary codecs for decisions, RNG draw addresses, scheduler node IDs, and preemptions.

use super::*;

/// Retired decision tag of an RNG draw that recorded only its stream and value.
///
/// Readers refuse it rather than infer an address, so an artifact written
/// before draw addresses existed is never silently re-interpreted.
const UNADDRESSED_RNG_DRAW_DECISION_TAG: u8 = 1;

/// Decision tag of an RNG draw recorded with its stream, address, and value.
const ADDRESSED_RNG_DRAW_DECISION_TAG: u8 = 6;

/// Draw-address tag of an ordinal on a single-owner stream.
const RNG_DRAW_ADDRESS_ORDINAL_TAG: u8 = 0;

/// Draw-address tag of a role-indexed draw of one link frame.
const RNG_DRAW_ADDRESS_LINK_FRAME_TAG: u8 = 1;

/// Encodes a draw address.
///
/// ```text
/// ordinal     u8 0, u64 ordinal
/// link frame  u8 1, u8 direction, u64 producer-sequence, u64 role
/// ```
pub(in crate::model) fn write_rng_draw_address_binary(
    address: RngDrawAddress,
    writer: &mut ScenarioBinaryWriter,
) {
    match address {
        RngDrawAddress::Ordinal { ordinal } => {
            writer.write_u8(RNG_DRAW_ADDRESS_ORDINAL_TAG);
            writer.write_u64(ordinal);
        }
        RngDrawAddress::LinkFrame {
            direction,
            producer_sequence,
            role,
        } => {
            writer.write_u8(RNG_DRAW_ADDRESS_LINK_FRAME_TAG);
            writer.write_u8(direction.code());
            writer.write_u64(producer_sequence);
            writer.write_u64(role);
        }
    }
}

pub(in crate::model) fn read_rng_draw_address_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<RngDrawAddress, EngineError> {
    match reader.read_u8()? {
        RNG_DRAW_ADDRESS_ORDINAL_TAG => Ok(RngDrawAddress::Ordinal {
            ordinal: reader.read_u64()?,
        }),
        RNG_DRAW_ADDRESS_LINK_FRAME_TAG => {
            let direction = crate::NetworkLinkDirection::from_code(reader.read_u8()?)
                .ok_or_else(|| scenario_serialization_error("invalid rng draw link direction"))?;
            Ok(RngDrawAddress::LinkFrame {
                direction,
                producer_sequence: reader.read_u64()?,
                role: reader.read_u64()?,
            })
        }
        _ => Err(scenario_serialization_error("invalid rng draw address tag")),
    }
}

pub(in crate::model) fn write_decision_binary(
    decision: &Decision,
    writer: &mut ScenarioBinaryWriter,
) {
    match decision {
        Decision::DeliveryOrder(order) => {
            writer.write_u8(0);
            writer.write_u64(order.at.ticks);
            writer.write_count(order.order.len());
            for event in &order.order {
                writer.write_u64(event.virtual_time.ticks);
                write_scheduler_node_id_binary(&event.consumer, writer);
                write_scheduler_node_id_binary(&event.producer, writer);
                writer.write_u64(event.sequence);
            }
        }
        Decision::RngDraw(draw) => {
            writer.write_u8(ADDRESSED_RNG_DRAW_DECISION_TAG);
            write_rng_stream_binary(&draw.stream, writer);
            write_rng_draw_address_binary(draw.address, writer);
            writer.write_u64(draw.value);
        }
        Decision::Override(override_decision) => {
            writer.write_u8(2);
            writer.write_string(&override_decision.point.key);
            writer.write_string(&override_decision.choice.name);
        }
        Decision::Preemption(preemption) => {
            writer.write_u8(3);
            writer.write_string(&preemption.node.name);
            writer.write_u64(preemption.at.ticks);
            write_preemption_kind_binary(&preemption.kind, writer);
        }
        Decision::Selection(selection) => {
            writer.write_u8(5);
            writer.write_binary_blob(selection.canonical_bytes());
            if let Some(config) = selection.preemption_config() {
                writer.write_u8(1);
                writer.write_string(&config.node.name);
                writer.write_u64(config.deadline.ticks);
                writer.write_u64(config.horizon.ticks);
                writer.write_u64(config.step);
                writer.write_u32(config.switch_from_vcpu.index);
                writer.write_u32(config.switch_to_vcpu.index);
                writer.write_u32(config.target_vcpu.index);
                writer.write_u32(config.irq.vector);
            } else {
                writer.write_u8(0);
            }
        }
    }
}

pub(in crate::model) fn read_decision_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<Decision, EngineError> {
    match reader.read_u8()? {
        0 => {
            let at = VirtualTime {
                ticks: reader.read_u64()?,
            };
            let count = reader.read_collection_count("decision.delivery-order.event")?;
            let mut order = Vec::with_capacity(count);
            for _ in 0..count {
                order.push(EventKey {
                    virtual_time: VirtualTime {
                        ticks: reader.read_u64()?,
                    },
                    consumer: read_scheduler_node_id_binary(reader)?,
                    producer: read_scheduler_node_id_binary(reader)?,
                    sequence: reader.read_u64()?,
                });
            }
            Ok(Decision::DeliveryOrder(DeliveryOrderDecision { at, order }))
        }
        UNADDRESSED_RNG_DRAW_DECISION_TAG => Err(scenario_serialization_error(
            "rng draw without a draw address is a retired decision encoding and is refused",
        )),
        ADDRESSED_RNG_DRAW_DECISION_TAG => Ok(Decision::RngDraw(RngDecision {
            stream: read_rng_stream_binary(reader)?,
            address: read_rng_draw_address_binary(reader)?,
            value: reader.read_u64()?,
        })),
        2 => Ok(Decision::Override(OverrideDecision {
            point: SchedulingPoint {
                key: reader.read_string()?,
            },
            choice: ChoiceTag {
                name: reader.read_string()?,
            },
        })),
        3 => Ok(Decision::Preemption(PreemptionDecision {
            node: NodeId {
                name: reader.read_string()?,
            },
            at: SimInstant {
                ticks: reader.read_u64()?,
            },
            kind: read_preemption_kind_binary(reader)?,
        })),
        5 => read_selection_decision_binary(reader).map(Decision::Selection),
        _ => Err(scenario_serialization_error("invalid decision tag")),
    }
}

fn read_selection_decision_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<SelectionDecision, EngineError> {
    let selection =
        SelectionDecision::from_canonical_bytes(reader.read_binary_blob_bounded(
            "campaign selection decision",
            MAX_SELECTION_DECISION_BYTES,
        )?)
        .map_err(|error| {
            scenario_serialization_error(format!("invalid campaign selection decision: {error}"))
        })?;
    match reader.read_u8()? {
        0 => Ok(selection),
        1 => {
            let config = PreemptionBranchConfig {
                node: NodeId {
                    name: reader.read_string()?,
                },
                deadline: SimInstant {
                    ticks: reader.read_u64()?,
                },
                horizon: SimInstant {
                    ticks: reader.read_u64()?,
                },
                step: reader.read_u64()?,
                switch_from_vcpu: VcpuId {
                    index: reader.read_u32()?,
                },
                switch_to_vcpu: VcpuId {
                    index: reader.read_u32()?,
                },
                target_vcpu: VcpuId {
                    index: reader.read_u32()?,
                },
                irq: IrqVector {
                    vector: reader.read_u32()?,
                },
            };
            if !config.has_bounded_domain() {
                return Err(scenario_serialization_error(
                    "invalid preemption producer domain",
                ));
            }
            let selection = selection.selection().map_err(|error| {
                scenario_serialization_error(format!(
                    "invalid campaign selection decision: {error}"
                ))
            })?;
            SelectionDecision::new_preemption_branch(&selection, &config).map_err(|error| {
                scenario_serialization_error(format!(
                    "invalid preemption producer evidence: {error}"
                ))
            })
        }
        _ => Err(scenario_serialization_error(
            "invalid preemption producer evidence tag",
        )),
    }
}

pub(in crate::model) fn write_rng_stream_binary(
    stream: &RngStreamId,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_string(&stream.domain);
    writer.write_string(&stream.name);
}

pub(in crate::model) fn read_rng_stream_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<RngStreamId, EngineError> {
    Ok(RngStreamId::new(
        reader.read_string()?,
        reader.read_string()?,
    ))
}

pub(in crate::model) fn write_scheduler_node_id_binary(
    node: &SchedulerNodeId,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_string(&node.node.name);
    write_scheduling_node_kind_binary(node.kind, writer);
}

pub(in crate::model) fn read_scheduler_node_id_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<SchedulerNodeId, EngineError> {
    Ok(SchedulerNodeId {
        node: NodeId {
            name: reader.read_string()?,
        },
        kind: read_scheduling_node_kind_binary(reader)?,
    })
}

pub(in crate::model) fn write_scheduling_node_kind_binary(
    kind: SchedulingNodeKind,
    writer: &mut ScenarioBinaryWriter,
) {
    let tag = match kind {
        SchedulingNodeKind::Vm => 0,
        SchedulingNodeKind::Disk => 1,
        SchedulingNodeKind::NineP => 2,
        SchedulingNodeKind::Network => 3,
        SchedulingNodeKind::ControlPlane => 4,
    };
    writer.write_u8(tag);
}

pub(in crate::model) fn read_scheduling_node_kind_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<SchedulingNodeKind, EngineError> {
    match reader.read_u8()? {
        0 => Ok(SchedulingNodeKind::Vm),
        1 => Ok(SchedulingNodeKind::Disk),
        2 => Ok(SchedulingNodeKind::NineP),
        3 => Ok(SchedulingNodeKind::Network),
        4 => Ok(SchedulingNodeKind::ControlPlane),
        _ => Err(scenario_serialization_error(
            "invalid scheduling-node-kind tag",
        )),
    }
}

pub(in crate::model) fn write_preemption_kind_binary(
    kind: &PreemptionKind,
    writer: &mut ScenarioBinaryWriter,
) {
    match kind {
        PreemptionKind::VcpuSwitch { from_vcpu, to_vcpu } => {
            writer.write_u8(0);
            writer.write_u32(from_vcpu.index);
            writer.write_u32(to_vcpu.index);
        }
        PreemptionKind::InterruptAt { target_vcpu, irq } => {
            writer.write_u8(1);
            writer.write_u32(target_vcpu.index);
            writer.write_u32(irq.vector);
        }
    }
}

pub(in crate::model) fn read_preemption_kind_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<PreemptionKind, EngineError> {
    match reader.read_u8()? {
        0 => Ok(PreemptionKind::VcpuSwitch {
            from_vcpu: VcpuId {
                index: reader.read_u32()?,
            },
            to_vcpu: VcpuId {
                index: reader.read_u32()?,
            },
        }),
        1 => Ok(PreemptionKind::InterruptAt {
            target_vcpu: VcpuId {
                index: reader.read_u32()?,
            },
            irq: IrqVector {
                vector: reader.read_u32()?,
            },
        }),
        _ => Err(scenario_serialization_error("invalid preemption-kind tag")),
    }
}
