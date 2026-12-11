//! Canonical binary codecs for worlds, VM/IO nodes, links, ready points, and plans.

use super::*;

pub(in crate::model) fn write_world_binary(world: &World, writer: &mut ScenarioBinaryWriter) {
    writer.write_hash(world.id());
    writer.write_count(world.nodes().len());
    for node in world.nodes() {
        match node {
            WorldNodeDef::Vm(node) => {
                writer.write_u8(0);
                write_world_node_binary(node, writer);
            }
            WorldNodeDef::Io(node) => write_world_io_node_binary(node, writer),
        }
    }
    writer.write_count(world.links().len());
    for link in world.links() {
        write_link_binary(link, writer);
    }
    writer.write_binary_blob(&world.fault_topology_wire);
}

pub(in crate::model) fn read_world_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<World, EngineError> {
    let id = reader.read_hash()?;
    let node_count = reader.read_collection_count("world.node")?;
    let mut nodes = Vec::with_capacity(node_count);
    for _ in 0..node_count {
        nodes.push(match reader.read_u8()? {
            0 => WorldNodeDef::Vm(read_world_node_binary(reader)?),
            1 => WorldNodeDef::Io(read_world_block_node_binary(reader)?),
            2 => WorldNodeDef::Io(read_world_ninep_node_binary(reader)?),
            _ => return Err(scenario_serialization_error("invalid world node kind tag")),
        });
    }
    let link_count = reader.read_collection_count("world.link")?;
    let mut links = Vec::with_capacity(link_count);
    for _ in 0..link_count {
        links.push(read_link_binary(reader)?);
    }
    let topology_bytes = reader.read_binary_blob("world fault topology")?;
    let topology = if topology_bytes.is_empty() {
        WorldFaultTopology::default()
    } else {
        serde_json::from_slice(topology_bytes).map_err(|source| {
            scenario_serialization_error(format!("decode world fault topology: {source}"))
        })?
    };
    let world = World::from_recorded_node_defs_and_links(id, nodes, links)?
        .with_fault_topology(topology)
        .map_err(|error| scenario_serialization_error(error.to_string()))?;
    validate_serialized_id("world", id, serialized_world_identity(&world))?;
    Ok(world)
}

pub(in crate::model) fn write_world_io_node_binary(
    node: &WorldIoNode,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_u8(match &node.kind {
        WorldIoNodeKind::Block { .. } => 1,
        WorldIoNodeKind::NineP { .. } => 2,
    });
    writer.write_string(&node.id.name);
    writer.write_string(&node.owner.name);
    match &node.kind {
        WorldIoNodeKind::Block {
            base_image,
            base_length,
            latency,
        } => {
            writer.write_hash(base_image.hash());
            writer.write_u64(*base_length);
            writer.write_u64(latency.read_base_ns);
            writer.write_u64(latency.write_base_ns);
            writer.write_u64(latency.flush_ns);
            writer.write_u64(latency.get_length_ns);
            writer.write_u64(latency.per_byte_ns);
        }
        WorldIoNodeKind::NineP { tree, latency } => {
            writer.write_hash(tree.hash());
            writer.write_u64(latency.control_ns);
            writer.write_u64(latency.data_ns);
            writer.write_u64(latency.per_byte_ns);
        }
    }
}

pub(in crate::model) fn read_world_io_node_header(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<(NodeId, NodeId, WorldIoCoreConfig), EngineError> {
    let id = NodeId {
        name: reader.read_string()?,
    };
    let owner = NodeId {
        name: reader.read_string()?,
    };
    let core = WorldIoCoreConfig::new();
    Ok((id, owner, core))
}

pub(in crate::model) fn read_world_block_node_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<WorldIoNode, EngineError> {
    let (id, owner, core) = read_world_io_node_header(reader)?;
    Ok(WorldIoNode::block(
        id,
        owner,
        core,
        ContentAddressedBlobRef::from_hash(reader.read_hash()?),
        reader.read_u64()?,
        WorldBlockLatency::new(
            reader.read_u64()?,
            reader.read_u64()?,
            reader.read_u64()?,
            reader.read_u64()?,
            reader.read_u64()?,
        ),
    ))
}

pub(in crate::model) fn read_world_ninep_node_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<WorldIoNode, EngineError> {
    let (id, owner, core) = read_world_io_node_header(reader)?;
    Ok(WorldIoNode::ninep(
        id,
        owner,
        core,
        ContentAddressedBlobRef::from_hash(reader.read_hash()?),
        WorldNinePLatency::new(reader.read_u64()?, reader.read_u64()?, reader.read_u64()?),
    ))
}

pub(in crate::model) fn write_world_node_binary(
    node: &WorldNode,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_string(&node.id.name);
    write_vm_arch_binary(node.arch, writer);
    writer.write_u32(node.memory_mib);
    writer.write_string(&node.cmdline);
    writer.write_u32(u32::from(node.smp_vcpus));
    writer.write_optional_blob_ref(node.kernel);
    writer.write_optional_blob_ref(node.root_image);
    writer.write_optional_blob_ref(node.initrd);
    write_ready_point_binary(&node.ready_point, writer);
    writer.write_u8(match node.white_box {
        WhiteBoxPolicy::Disabled => 0,
        WhiteBoxPolicy::Enabled => 1,
    });
}

pub(in crate::model) fn read_world_node_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<WorldNode, EngineError> {
    let id = NodeId {
        name: reader.read_string()?,
    };
    let arch = read_vm_arch_binary(reader)?;
    let memory_mib = reader.read_u32()?;
    let cmdline = reader.read_string()?;
    let smp_vcpus = u16::try_from(reader.read_u32()?)
        .map_err(|_error| scenario_serialization_error("world node vCPU count overflows u16"))?;
    let kernel = reader.read_optional_blob_ref()?;
    let root_image = reader.read_optional_blob_ref()?;
    let initrd = reader.read_optional_blob_ref()?;
    let ready_point = read_ready_point_binary(reader)?;
    let white_box = match reader.read_u8()? {
        0 => WhiteBoxPolicy::Disabled,
        1 => WhiteBoxPolicy::Enabled,
        _ => return Err(scenario_serialization_error("invalid white-box policy tag")),
    };
    Ok(WorldNode {
        id,
        arch,
        memory_mib,
        cmdline,
        ready_point,
        white_box,
        smp_vcpus,
        kernel,
        root_image,
        initrd,
    })
}

pub(in crate::model) fn write_vm_arch_binary(
    arch: VmArchitecture,
    writer: &mut ScenarioBinaryWriter,
) {
    writer.write_u8(match arch {
        VmArchitecture::X86_64 => 0,
        VmArchitecture::Aarch64 => 1,
    });
}

pub(in crate::model) fn read_vm_arch_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<VmArchitecture, EngineError> {
    match reader.read_u8()? {
        0 => Ok(VmArchitecture::X86_64),
        1 => Ok(VmArchitecture::Aarch64),
        _ => Err(scenario_serialization_error(
            "invalid virtual-machine architecture tag",
        )),
    }
}

pub(in crate::model) fn write_ready_point_binary(
    ready_point: &ReadyPoint,
    writer: &mut ScenarioBinaryWriter,
) {
    match ready_point {
        ReadyPoint::FixedIcount { icount } => {
            writer.write_u8(0);
            writer.write_u64(icount.retired);
        }
        ReadyPoint::NetworkIdle { window } => {
            writer.write_u8(1);
            writer.write_u64(window.ticks);
        }
        ReadyPoint::ConsoleMarker { marker } => {
            writer.write_u8(2);
            writer.write_string(marker);
        }
        ReadyPoint::AgentSignal => {
            writer.write_u8(3);
        }
    }
}

pub(in crate::model) fn read_ready_point_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<ReadyPoint, EngineError> {
    match reader.read_u8()? {
        0 => Ok(ReadyPoint::FixedIcount {
            icount: Icount {
                retired: reader.read_u64()?,
            },
        }),
        1 => Ok(ReadyPoint::NetworkIdle {
            window: SimDuration {
                ticks: reader.read_u64()?,
            },
        }),
        2 => Ok(ReadyPoint::ConsoleMarker {
            marker: reader.read_string()?,
        }),
        3 => Ok(ReadyPoint::AgentSignal),
        _ => Err(scenario_serialization_error("invalid ready-point tag")),
    }
}

pub(in crate::model) fn write_link_binary(link: &LinkDef, writer: &mut ScenarioBinaryWriter) {
    let (endpoint_a, endpoint_b) = link.endpoints();
    writer.write_string(&endpoint_a.name);
    writer.write_string(&endpoint_b.name);
    writer.write_u64(link.latency().ticks);
    writer.write_u64(link.jitter().ticks);
    writer.write_u32(link.loss().millionths());
    match link.bandwidth_bps() {
        Some(bandwidth) => {
            writer.write_u8(1);
            writer.write_u64(bandwidth);
        }
        None => writer.write_u8(0),
    }
}

pub(in crate::model) fn read_link_binary(
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<LinkDef, EngineError> {
    let endpoint_a = NodeId {
        name: reader.read_string()?,
    };
    let endpoint_b = NodeId {
        name: reader.read_string()?,
    };
    let latency = SimDuration {
        ticks: reader.read_u64()?,
    };
    let jitter = SimDuration {
        ticks: reader.read_u64()?,
    };
    let loss = LinkLossProbability::from_millionths(reader.read_u32()?)?;
    let bandwidth_bps = match reader.read_u8()? {
        0 => None,
        1 => Some(reader.read_u64()?),
        _ => return Err(scenario_serialization_error("invalid bandwidth tag")),
    };
    LinkDef::with_transport(endpoint_a, endpoint_b, latency, jitter, loss, bandwidth_bps)
}

pub(in crate::model) fn write_plan_binary(plan: &Plan, writer: &mut ScenarioBinaryWriter) {
    writer.write_hash(plan.content_hash());
    writer.write_count(plan.graph.events().len());
    for event in plan.graph.events() {
        write_event_binary(event, writer);
    }
    writer.write_binary_blob(plan.fault_signals().wire_bytes());
}

pub(in crate::model) fn read_plan_binary(
    world: &World,
    assertions: impl IntoIterator<Item = AssertionId>,
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<Plan, EngineError> {
    read_plan_binary_inner(
        world,
        Some(assertions.into_iter().collect::<Vec<_>>()),
        reader,
    )
}

pub(in crate::model) fn read_plan_binary_for_scenario(
    world: &World,
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<Plan, EngineError> {
    read_plan_binary_inner(world, None, reader)
}

pub(in crate::model) fn read_plan_binary_inner(
    world: &World,
    assertions: Option<Vec<AssertionId>>,
    reader: &mut ScenarioBinaryReader<'_>,
) -> Result<Plan, EngineError> {
    let id = reader.read_hash()?;
    let count = reader.read_collection_count("plan.event")?;
    let mut events = Vec::with_capacity(count);
    for _ in 0..count {
        events.push(read_event_binary(reader)?);
    }
    let assertions = assertions.unwrap_or_else(|| event_graph_assertion_references(&events));
    let graph = EventGraph::from_unchecked_events_for_model(events);
    let plan = Plan::from_event_graph_with_assertions_for_world(world, assertions, graph)?;
    let fault_signals =
        FaultSignalPlan::from_wire_bytes(reader.read_binary_blob("plan.fault_signals")?)
            .map_err(|error| scenario_serialization_error(error.to_string()))?;
    fault_signals
        .validate_for_world(world)
        .map_err(|error| scenario_serialization_error(error.to_string()))?;
    let plan = plan.with_fault_signals(fault_signals);
    validate_serialized_id("plan", id, plan.content_hash())?;
    Ok(plan)
}
