//! Scenario header, world topology, node, link, and selectable TOML conversions.

use std::collections::{BTreeMap, BTreeSet};

use crucible_campaign::{
    AlternativeId, BooleanDomain, CampaignHash, ChoiceClassContext, ChoiceDomain, ChoiceSource,
    ChoiceValue, DiscreteAlternative, DiscreteDomain, ExactRational, IntegerDomain,
    IntegerRepresentation, IntegerValue,
};
use crucible_qemu_protocol::SELECTABLE_PROTOCOL_VERSION;

use super::*;

pub(in crate::model) fn scenario_form_to_toml(
    form: &ScenarioDefForm,
) -> Result<ScenarioDefToml, EngineError> {
    Ok(ScenarioDefToml {
        schema: ScenarioSchemaV8,
        scenario: ScenarioHeaderToml {
            id: Some(format_content_hash_ref(form.id())),
            seed: format_seed_ref(form.seed),
            app_random_draw_cap: Some(form.app_random_draw_cap),
            selectable_declarations_per_node: Some(
                form.selectables.limits().declarations_per_node(),
            ),
            selectable_declarations_per_world: Some(
                form.selectables.limits().declarations_per_world(),
            ),
            selectable_requests_per_selectable: Some(
                form.selectables.limits().requests_per_selectable(),
            ),
            selectable_requests_per_node: Some(form.selectables.limits().requests_per_node()),
        },
        world: world_to_toml(&form.world)?,
        plan: plan_to_toml(&form.plan)?,
        properties: properties_to_toml(&form.properties)?,
        measurement: form.measurements.definitions().to_vec(),
        selectable: form
            .selectables
            .declarations()
            .values()
            .map(|declaration| {
                SelectableDeclarationToml::from_canonical_hex(bytes_hex(
                    &declaration.canonical_bytes(),
                ))
            })
            .collect(),
    })
}

pub(in crate::model) fn scenario_form_from_toml_with_policy(
    toml: ScenarioDefToml,
    policy: TomlIdPolicy,
) -> Result<ScenarioDefForm, EngineError> {
    let selectable_limits = match policy {
        TomlIdPolicy::VerifyExact => ScenarioSelectableLimits::new(
            toml.scenario
                .selectable_declarations_per_node
                .ok_or_else(|| {
                    scenario_serialization_error(
                        "scenario v9 is missing selectable_declarations_per_node",
                    )
                })?,
            toml.scenario
                .selectable_declarations_per_world
                .ok_or_else(|| {
                    scenario_serialization_error(
                        "scenario v9 is missing selectable_declarations_per_world",
                    )
                })?,
            toml.scenario
                .selectable_requests_per_selectable
                .ok_or_else(|| {
                    scenario_serialization_error(
                        "scenario v9 is missing selectable_requests_per_selectable",
                    )
                })?,
            toml.scenario.selectable_requests_per_node.ok_or_else(|| {
                scenario_serialization_error("scenario v9 is missing selectable_requests_per_node")
            })?,
        )?,
        TomlIdPolicy::Recompute => {
            let defaults = ScenarioSelectableLimits::default();
            ScenarioSelectableLimits::new(
                toml.scenario
                    .selectable_declarations_per_node
                    .unwrap_or_else(|| defaults.declarations_per_node()),
                toml.scenario
                    .selectable_declarations_per_world
                    .unwrap_or_else(|| defaults.declarations_per_world()),
                toml.scenario
                    .selectable_requests_per_selectable
                    .unwrap_or_else(|| defaults.requests_per_selectable()),
                toml.scenario
                    .selectable_requests_per_node
                    .unwrap_or_else(|| defaults.requests_per_node()),
            )?
        }
    };
    let app_random_draw_cap = match policy {
        TomlIdPolicy::VerifyExact => toml.scenario.app_random_draw_cap.ok_or_else(|| {
            scenario_serialization_error("scenario v9 is missing app_random_draw_cap")
        })?,
        TomlIdPolicy::Recompute => toml.scenario.app_random_draw_cap.unwrap_or(0),
    };
    let world = world_from_toml_with_policy(toml.world, policy)?;
    let (properties_id, assertions) =
        properties_assertions_from_toml_with_policy(toml.properties, policy)?;
    let plan = plan_from_toml_with_assertions_and_policy(
        &world,
        assertions.iter().map(|assertion| assertion.id.clone()),
        toml.plan,
        policy,
    )?;
    let raw_properties = Properties::from_assertions_for_world(&world, assertions)?;
    let properties = resolve_properties_dsl_for_context(&world, &plan, &raw_properties)?;
    if let Some(expected_properties_id) = properties_id {
        validate_serialized_id(
            "properties",
            expected_properties_id,
            properties.content_hash(),
        )?;
    }
    let seed = parse_seed_ref(&toml.scenario.seed)?;
    let measurements = MeasurementDefinitions::from_decoded_definitions(
        &world,
        &plan,
        &properties,
        toml.measurement,
    )?;
    let declarations = toml
        .selectable
        .into_iter()
        .map(|declaration| selectable_declaration_from_toml(declaration, policy))
        .collect::<Result<Vec<_>, EngineError>>()?;
    let selectables = ScenarioSelectables::new(&world, selectable_limits, declarations)?;
    let form = ScenarioDefForm::from_components_with_measurements_and_app_random_draw_cap(
        &world,
        &plan,
        &properties,
        &measurements,
        seed,
        app_random_draw_cap,
    )?
    .with_selectables(selectables)?;
    if policy == TomlIdPolicy::VerifyExact {
        let expected = require_toml_id("scenario.id", toml.scenario.id.as_deref())?;
        validate_serialized_id("scenario", expected, form.id())?;
    }
    Ok(form)
}

pub(in crate::model) fn world_to_toml(world: &World) -> Result<WorldToml, EngineError> {
    let fault_topology = world.fault_topology();
    Ok(WorldToml {
        id: Some(format_content_hash_ref(world.id())),
        node: world
            .nodes()
            .iter()
            .map(world_node_def_to_toml)
            .collect::<Result<_, _>>()?,
        link: world
            .links()
            .iter()
            .map(link_to_toml)
            .collect::<Result<_, _>>()?,
        fault_domain: fault_topology.fault_domains.clone(),
        network_interface: fault_topology.network_interfaces.clone(),
        network_segment: fault_topology.network_segments.clone(),
        network_medium: fault_topology.network_media.clone(),
        network_forwarder: fault_topology.network_forwarders.clone(),
        network_queue: fault_topology.network_queues.clone(),
        network_path: fault_topology.network_paths.clone(),
        network_attachment: fault_topology.network_attachments.clone(),
        network_contact_plan: fault_topology.network_contact_plans.clone(),
        network_policy_artifact: fault_topology.network_policy_artifacts.clone(),
        mobile_endpoint: fault_topology.mobile_endpoints.clone(),
        storage_device: fault_topology.storage_devices.clone(),
        storage_controller: fault_topology.storage_controllers.clone(),
        storage_array: fault_topology.storage_arrays.clone(),
        storage_policy_artifact: fault_topology.storage_policy_artifacts.clone(),
        node_fault_capabilities: fault_topology.node_capabilities.clone(),
    })
}

pub(in crate::model) fn world_from_toml(toml: WorldToml) -> Result<World, EngineError> {
    world_from_toml_with_policy(toml, TomlIdPolicy::VerifyExact)
}

pub(in crate::model) fn world_from_toml_with_policy(
    toml: WorldToml,
    policy: TomlIdPolicy,
) -> Result<World, EngineError> {
    let fault_topology = WorldFaultTopology {
        fault_domains: toml.fault_domain,
        network_interfaces: toml.network_interface,
        network_segments: toml.network_segment,
        network_media: toml.network_medium,
        network_forwarders: toml.network_forwarder,
        network_queues: toml.network_queue,
        network_paths: toml.network_path,
        network_attachments: toml.network_attachment,
        network_contact_plans: toml.network_contact_plan,
        network_policy_artifacts: toml.network_policy_artifact,
        mobile_endpoints: toml.mobile_endpoint,
        storage_devices: toml.storage_device,
        storage_controllers: toml.storage_controller,
        storage_arrays: toml.storage_array,
        storage_policy_artifacts: toml.storage_policy_artifact,
        node_capabilities: toml.node_fault_capabilities,
    };
    let topology_nodes = toml
        .node
        .into_iter()
        .map(world_node_def_from_toml)
        .collect::<Result<Vec<_>, _>>()?;
    let links = toml
        .link
        .into_iter()
        .map(link_from_toml)
        .collect::<Result<Vec<_>, _>>()?;
    match policy {
        TomlIdPolicy::VerifyExact => {
            let id = require_toml_id("world.id", toml.id.as_deref())?;
            let world = World::from_recorded_node_defs_and_links(id, topology_nodes, links)?
                .with_fault_topology(fault_topology)
                .map_err(|error| scenario_serialization_error(error.to_string()))?;
            validate_serialized_id("world", id, serialized_world_identity(&world))?;
            Ok(world)
        }
        TomlIdPolicy::Recompute => World::from_node_defs_and_links(topology_nodes, links)?
            .with_fault_topology(fault_topology)
            .map_err(|error| scenario_serialization_error(error.to_string())),
    }
}

pub(in crate::model) fn world_node_def_to_toml(
    node: &WorldNodeDef,
) -> Result<WorldNodeDefToml, EngineError> {
    Ok(match node {
        WorldNodeDef::Vm(node) => WorldNodeDefToml::Vm(world_node_to_toml(node)?),
        WorldNodeDef::Io(node) => WorldNodeDefToml::Io(world_io_node_to_toml(node)),
    })
}

pub(in crate::model) fn world_node_def_from_toml(
    toml: WorldNodeDefToml,
) -> Result<WorldNodeDef, EngineError> {
    match toml {
        WorldNodeDefToml::Vm(node) => world_node_from_toml(node).map(WorldNodeDef::Vm),
        WorldNodeDefToml::Io(node) => world_io_node_from_toml(node).map(WorldNodeDef::Io),
    }
}

pub(in crate::model) fn world_io_node_to_toml(node: &WorldIoNode) -> WorldIoNodeToml {
    match &node.kind {
        WorldIoNodeKind::Block {
            base_image,
            base_length,
            latency,
        } => WorldIoNodeToml::Block {
            id: node.id.name.clone(),
            owner: node.owner.name.clone(),
            artifact: base_image.to_uri(),
            artifact_length: *base_length,
            read_base_ns: latency.read_base_ns,
            write_base_ns: latency.write_base_ns,
            flush_ns: latency.flush_ns,
            get_length_ns: latency.get_length_ns,
            per_byte_ns: latency.per_byte_ns,
        },
        WorldIoNodeKind::NineP { tree, latency } => WorldIoNodeToml::NineP {
            id: node.id.name.clone(),
            owner: node.owner.name.clone(),
            artifact: tree.to_uri(),
            control_ns: latency.control_ns,
            data_ns: latency.data_ns,
            per_byte_ns: latency.per_byte_ns,
        },
    }
}

pub(in crate::model) fn world_io_node_from_toml(
    toml: WorldIoNodeToml,
) -> Result<WorldIoNode, EngineError> {
    Ok(match toml {
        WorldIoNodeToml::Block {
            id,
            owner,
            artifact,
            artifact_length,
            read_base_ns,
            write_base_ns,
            flush_ns,
            get_length_ns,
            per_byte_ns,
        } => WorldIoNode::block(
            NodeId { name: id },
            NodeId { name: owner },
            WorldIoCoreConfig::new(),
            ContentAddressedBlobRef::parse("world.node.block.artifact", &artifact)?,
            artifact_length,
            WorldBlockLatency::new(
                read_base_ns,
                write_base_ns,
                flush_ns,
                get_length_ns,
                per_byte_ns,
            ),
        ),
        WorldIoNodeToml::NineP {
            id,
            owner,
            artifact,
            control_ns,
            data_ns,
            per_byte_ns,
        } => WorldIoNode::ninep(
            NodeId { name: id },
            NodeId { name: owner },
            WorldIoCoreConfig::new(),
            ContentAddressedBlobRef::parse("world.node.ninep.artifact", &artifact)?,
            WorldNinePLatency::new(control_ns, data_ns, per_byte_ns),
        ),
    })
}

pub(in crate::model) fn world_node_to_toml(node: &WorldNode) -> Result<WorldNodeToml, EngineError> {
    Ok(WorldNodeToml {
        id: node.id.name.clone(),
        arch: vm_arch_to_toml(node.arch),
        memory_mib: node.memory_mib,
        cmdline: node.cmdline.clone(),
        smp_vcpus: node.smp_vcpus,
        kernel: node.kernel.map(ContentAddressedBlobRef::to_uri),
        root_image: node.root_image.map(ContentAddressedBlobRef::to_uri),
        initrd: node.initrd.map(ContentAddressedBlobRef::to_uri),
        ready_point: ready_point_to_toml(&node.ready_point)?,
        white_box: white_box_to_toml(node.white_box),
    })
}

pub(in crate::model) fn world_node_from_toml(
    toml: WorldNodeToml,
) -> Result<WorldNode, EngineError> {
    let kernel = parse_optional_blob_ref("kernel", toml.kernel)?;
    let root_image = parse_optional_blob_ref("root_image", toml.root_image)?;
    let initrd = parse_optional_blob_ref("initrd", toml.initrd)?;
    Ok(WorldNode {
        id: NodeId { name: toml.id },
        arch: vm_arch_from_toml(toml.arch),
        memory_mib: toml.memory_mib,
        cmdline: toml.cmdline,
        ready_point: ready_point_from_toml(toml.ready_point)?,
        white_box: white_box_from_toml(toml.white_box),
        smp_vcpus: toml.smp_vcpus,
        kernel,
        root_image,
        initrd,
    })
}

pub(in crate::model) fn default_vm_arch_toml() -> VmArchitectureToml {
    vm_arch_to_toml(NodeTemplate::DEFAULT_ARCH)
}

pub(in crate::model) fn default_world_node_memory_mib() -> u32 {
    NodeTemplate::DEFAULT_MEMORY_MIB
}

pub(in crate::model) fn vm_arch_to_toml(arch: VmArchitecture) -> VmArchitectureToml {
    match arch {
        VmArchitecture::X86_64 => VmArchitectureToml::X86_64,
        VmArchitecture::Aarch64 => VmArchitectureToml::Aarch64,
    }
}

pub(in crate::model) fn vm_arch_from_toml(toml: VmArchitectureToml) -> VmArchitecture {
    match toml {
        VmArchitectureToml::X86_64 => VmArchitecture::X86_64,
        VmArchitectureToml::Aarch64 => VmArchitecture::Aarch64,
    }
}

pub(in crate::model) fn ready_point_to_toml(
    ready_point: &ReadyPoint,
) -> Result<ReadyPointToml, EngineError> {
    Ok(match ready_point {
        ReadyPoint::FixedIcount { icount } => ReadyPointToml::FixedIcount {
            retired: icount.retired,
        },
        ReadyPoint::NetworkIdle { window } => ReadyPointToml::NetworkIdle {
            window_nanos: authored_duration_to_nanos(*window)?,
        },
        ReadyPoint::ConsoleMarker { marker } => ReadyPointToml::ConsoleMarker {
            marker: marker.clone(),
        },
        ReadyPoint::AgentSignal => ReadyPointToml::AgentSignal,
    })
}

pub(in crate::model) fn ready_point_from_toml(
    toml: ReadyPointToml,
) -> Result<ReadyPoint, EngineError> {
    Ok(match toml {
        ReadyPointToml::FixedIcount { retired } => ReadyPoint::FixedIcount {
            icount: Icount { retired },
        },
        ReadyPointToml::NetworkIdle { window_nanos } => ReadyPoint::NetworkIdle {
            window: authored_duration_from_nanos(window_nanos)?,
        },
        ReadyPointToml::ConsoleMarker { marker } => ReadyPoint::ConsoleMarker { marker },
        ReadyPointToml::AgentSignal => ReadyPoint::AgentSignal,
    })
}

pub(in crate::model) fn white_box_to_toml(policy: WhiteBoxPolicy) -> WhiteBoxToml {
    match policy {
        WhiteBoxPolicy::Disabled => WhiteBoxToml::Disabled,
        WhiteBoxPolicy::Enabled => WhiteBoxToml::Enabled,
    }
}

pub(in crate::model) fn white_box_from_toml(toml: WhiteBoxToml) -> WhiteBoxPolicy {
    match toml {
        WhiteBoxToml::Disabled => WhiteBoxPolicy::Disabled,
        WhiteBoxToml::Enabled => WhiteBoxPolicy::Enabled,
    }
}

pub(in crate::model) fn link_to_toml(link: &LinkDef) -> Result<LinkToml, EngineError> {
    let (endpoint_a, endpoint_b) = link.endpoints();
    Ok(LinkToml {
        endpoint_a: endpoint_a.name.clone(),
        endpoint_b: endpoint_b.name.clone(),
        latency_nanos: authored_duration_to_nanos(link.latency())?,
        jitter_nanos: authored_duration_to_nanos(link.jitter())?,
        loss_millionths: link.loss().millionths(),
        bandwidth_bps: link.bandwidth_bps(),
    })
}

pub(in crate::model) fn link_from_toml(toml: LinkToml) -> Result<LinkDef, EngineError> {
    LinkDef::with_transport(
        NodeId {
            name: toml.endpoint_a,
        },
        NodeId {
            name: toml.endpoint_b,
        },
        authored_duration_from_nanos(toml.latency_nanos)?,
        authored_duration_from_nanos(toml.jitter_nanos)?,
        LinkLossProbability::from_millionths(toml.loss_millionths)?,
        toml.bandwidth_bps,
    )
}

fn selectable_declaration_from_toml(
    declaration: SelectableDeclarationToml,
    policy: TomlIdPolicy,
) -> Result<SelectableDeclaration, EngineError> {
    if let Some(canonical_hex) = declaration.canonical_hex.as_deref() {
        if declaration.has_authored_fields() {
            return Err(scenario_serialization_error(
                "scenario selectable entry cannot mix `canonical_hex` with human-readable fields",
            ));
        }
        let bytes = parse_hex_bytes("scenario selectable canonical bytes", canonical_hex)?;
        return SelectableDeclaration::from_canonical_bytes(&bytes).map_err(|error| {
            scenario_serialization_error(format!("decode scenario selectable declaration: {error}"))
        });
    }

    if policy == TomlIdPolicy::VerifyExact {
        return Err(scenario_serialization_error(
            "canonical scenario v9 selectable entry requires `canonical_hex` (seal human-readable selectables with `crucible scenario seal`)",
        ));
    }

    if !declaration.has_authored_fields() {
        return Err(scenario_serialization_error(
            "scenario selectable entry must specify `canonical_hex` or human-readable fields (`node`, `name`, `kind`, `default`)",
        ));
    }

    authored_selectable_declaration_from_toml(declaration)
}

fn authored_selectable_declaration_from_toml(
    declaration: SelectableDeclarationToml,
) -> Result<SelectableDeclaration, EngineError> {
    let node = declaration.node.ok_or_else(|| {
        scenario_serialization_error("human-readable selectable entry is missing `node`")
    })?;
    let name = declaration.name.ok_or_else(|| {
        scenario_serialization_error("human-readable selectable entry is missing `name`")
    })?;
    let kind = declaration.kind.ok_or_else(|| {
        scenario_serialization_error(format!(
            "human-readable selectable `{name}` is missing `kind`"
        ))
    })?;
    let default_raw = declaration.default.ok_or_else(|| {
        scenario_serialization_error(format!(
            "human-readable selectable `{name}` is missing `default`"
        ))
    })?;
    let required = declaration.required.unwrap_or(false);

    let (domain, default) = match kind {
        SelectableKindToml::Bool => build_bool_selectable_domain(
            &name,
            &default_raw,
            declaration.min.is_some(),
            declaration.max.is_some(),
            declaration.step.is_some(),
            declaration.unit.is_some(),
            declaration.alternatives.is_some(),
        )?,
        SelectableKindToml::U64 => build_u64_selectable_domain(
            &name,
            &default_raw,
            declaration.min.as_ref(),
            declaration.max.as_ref(),
            declaration.step,
            declaration.unit,
            declaration.alternatives.is_some(),
        )?,
        SelectableKindToml::I64 => build_i64_selectable_domain(
            &name,
            &default_raw,
            declaration.min.as_ref(),
            declaration.max.as_ref(),
            declaration.step,
            declaration.unit,
            declaration.alternatives.is_some(),
        )?,
        SelectableKindToml::Discrete => build_discrete_selectable_domain(
            &name,
            &default_raw,
            declaration.alternatives,
            declaration.min.is_some(),
            declaration.max.is_some(),
            declaration.step.is_some(),
            declaration.unit.is_some(),
        )?,
    };

    let class_context = ChoiceClassContext::new(BTreeSet::new()).map_err(|error| {
        scenario_serialization_error(format!("build selectable `{name}` class context: {error}"))
    })?;
    let source = ChoiceSource::Guest {
        node,
        protocol_version: u32::from(SELECTABLE_PROTOCOL_VERSION),
    };
    SelectableDeclaration::new(
        name.clone(),
        source,
        domain,
        default,
        class_context,
        BTreeSet::new(),
        required,
    )
    .map_err(|error| {
        scenario_serialization_error(format!(
            "invalid human-readable selectable `{name}`: {error}"
        ))
    })
}

fn build_bool_selectable_domain(
    name: &str,
    default_raw: &toml::Value,
    has_min: bool,
    has_max: bool,
    has_step: bool,
    has_unit: bool,
    has_alternatives: bool,
) -> Result<(ChoiceDomain, ChoiceValue), EngineError> {
    if has_min || has_max || has_step || has_unit || has_alternatives {
        return Err(scenario_serialization_error(format!(
            "bool selectable `{name}` does not accept `min`, `max`, `step`, `unit`, or `alternatives`"
        )));
    }

    let default = parse_bool_toml_value(&format!("selectable `{name}` default"), default_raw)?;
    let domain = BooleanDomain::new(1).map_err(|error| {
        scenario_serialization_error(format!("build bool selectable `{name}` domain: {error}"))
    })?;
    Ok((ChoiceDomain::Boolean(domain), ChoiceValue::Boolean(default)))
}

fn build_u64_selectable_domain(
    name: &str,
    default_raw: &toml::Value,
    min_raw: Option<&toml::Value>,
    max_raw: Option<&toml::Value>,
    step: Option<u64>,
    unit: Option<String>,
    has_alternatives: bool,
) -> Result<(ChoiceDomain, ChoiceValue), EngineError> {
    if has_alternatives {
        return Err(scenario_serialization_error(format!(
            "u64 selectable `{name}` does not accept `alternatives`"
        )));
    }

    let min_value = min_raw.ok_or_else(|| {
        scenario_serialization_error(format!("u64 selectable `{name}` is missing `min`"))
    })?;
    let max_value = max_raw.ok_or_else(|| {
        scenario_serialization_error(format!("u64 selectable `{name}` is missing `max`"))
    })?;
    let min = parse_u64_toml_value(&format!("selectable `{name}` min"), min_value)?;
    let max = parse_u64_toml_value(&format!("selectable `{name}` max"), max_value)?;
    let default = parse_u64_toml_value(&format!("selectable `{name}` default"), default_raw)?;
    let step = step.unwrap_or(1);
    let scale = ExactRational::new(1, 1).map_err(|error| {
        scenario_serialization_error(format!("build u64 selectable `{name}` scale: {error}"))
    })?;

    let domain = IntegerDomain::new(
        1,
        IntegerRepresentation::Unsigned64,
        IntegerValue::Unsigned(min),
        IntegerValue::Unsigned(max),
        step,
        unit,
        scale,
        Vec::new(),
    )
    .map_err(|error| {
        scenario_serialization_error(format!("invalid u64 selectable `{name}` domain: {error}"))
    })?;
    Ok((
        ChoiceDomain::Integer(domain),
        ChoiceValue::Integer(IntegerValue::Unsigned(default)),
    ))
}

fn build_i64_selectable_domain(
    name: &str,
    default_raw: &toml::Value,
    min_raw: Option<&toml::Value>,
    max_raw: Option<&toml::Value>,
    step: Option<u64>,
    unit: Option<String>,
    has_alternatives: bool,
) -> Result<(ChoiceDomain, ChoiceValue), EngineError> {
    if has_alternatives {
        return Err(scenario_serialization_error(format!(
            "i64 selectable `{name}` does not accept `alternatives`"
        )));
    }

    let min_value = min_raw.ok_or_else(|| {
        scenario_serialization_error(format!("i64 selectable `{name}` is missing `min`"))
    })?;
    let max_value = max_raw.ok_or_else(|| {
        scenario_serialization_error(format!("i64 selectable `{name}` is missing `max`"))
    })?;
    let min = parse_i64_toml_value(&format!("selectable `{name}` min"), min_value)?;
    let max = parse_i64_toml_value(&format!("selectable `{name}` max"), max_value)?;
    let default = parse_i64_toml_value(&format!("selectable `{name}` default"), default_raw)?;
    let step = step.unwrap_or(1);
    let scale = ExactRational::new(1, 1).map_err(|error| {
        scenario_serialization_error(format!("build i64 selectable `{name}` scale: {error}"))
    })?;

    let domain = IntegerDomain::new(
        1,
        IntegerRepresentation::Signed64,
        IntegerValue::Signed(min),
        IntegerValue::Signed(max),
        step,
        unit,
        scale,
        Vec::new(),
    )
    .map_err(|error| {
        scenario_serialization_error(format!("invalid i64 selectable `{name}` domain: {error}"))
    })?;
    Ok((
        ChoiceDomain::Integer(domain),
        ChoiceValue::Integer(IntegerValue::Signed(default)),
    ))
}

fn build_discrete_selectable_domain(
    name: &str,
    default_raw: &toml::Value,
    alternatives_raw: Option<Vec<SelectableAlternativeToml>>,
    has_min: bool,
    has_max: bool,
    has_step: bool,
    has_unit: bool,
) -> Result<(ChoiceDomain, ChoiceValue), EngineError> {
    if has_min || has_max || has_step || has_unit {
        return Err(scenario_serialization_error(format!(
            "discrete selectable `{name}` does not accept `min`, `max`, `step`, or `unit`"
        )));
    }

    let raw_alternatives = alternatives_raw.ok_or_else(|| {
        scenario_serialization_error(format!(
            "discrete selectable `{name}` is missing `alternatives`"
        ))
    })?;
    let default_str =
        parse_string_toml_value(&format!("selectable `{name}` default"), default_raw)?;

    let mut alternatives = BTreeMap::new();
    for entry in raw_alternatives {
        let (id, label, description) = match entry {
            SelectableAlternativeToml::Label(label) => {
                let id = authored_discrete_alternative_id(name, &label);
                (id, label, None)
            }
            SelectableAlternativeToml::Detailed(detail) => {
                let id = match detail.id {
                    Some(raw_id) => AlternativeId::parse(&raw_id).map_err(|error| {
                        scenario_serialization_error(format!(
                            "discrete selectable `{name}` alternative `{}` has invalid `id`: {error}",
                            detail.label
                        ))
                    })?,
                    None => authored_discrete_alternative_id(name, &detail.label),
                };
                (id, detail.label, detail.description)
            }
        };
        let alternative =
            DiscreteAlternative::new(id, label.clone(), description).map_err(|error| {
                scenario_serialization_error(format!(
                    "discrete selectable `{name}` alternative `{label}` is invalid: {error}"
                ))
            })?;
        if alternatives.insert(id, alternative).is_some() {
            return Err(scenario_serialization_error(format!(
                "discrete selectable `{name}` contains duplicate alternative `{label}` (id `{}`)",
                id.to_hex()
            )));
        }
    }

    let domain = DiscreteDomain::new(1, alternatives).map_err(|error| {
        scenario_serialization_error(format!(
            "invalid discrete selectable `{name}` domain: {error}"
        ))
    })?;

    let default_id = resolve_discrete_default(name, default_str, domain.alternatives())?;
    Ok((
        ChoiceDomain::Discrete(domain),
        ChoiceValue::Discrete(default_id),
    ))
}

fn resolve_discrete_default(
    name: &str,
    default_str: &str,
    alternatives: &BTreeMap<AlternativeId, DiscreteAlternative>,
) -> Result<AlternativeId, EngineError> {
    if let Ok(parsed_id) = AlternativeId::parse(default_str)
        && alternatives.contains_key(&parsed_id)
    {
        return Ok(parsed_id);
    }

    let mut matching_ids = alternatives
        .iter()
        .filter_map(|(id, alternative)| (alternative.label() == default_str).then_some(*id));
    let Some(first_match) = matching_ids.next() else {
        return Err(scenario_serialization_error(format!(
            "discrete selectable `{name}` default `{default_str}` does not match any declared alternative"
        )));
    };
    if matching_ids.next().is_some() {
        return Err(scenario_serialization_error(format!(
            "discrete selectable `{name}` default label `{default_str}` is ambiguous; specify its 64-character hex alternative `id`"
        )));
    }
    Ok(first_match)
}

fn authored_discrete_alternative_id(selectable_name: &str, label: &str) -> AlternativeId {
    // Length-prefix both components so distinct `(name, label)` pairs cannot collide.
    let mut material = Vec::with_capacity(16 + selectable_name.len() + label.len());
    material.extend_from_slice(&(selectable_name.len() as u64).to_be_bytes());
    material.extend_from_slice(selectable_name.as_bytes());
    material.extend_from_slice(&(label.len() as u64).to_be_bytes());
    material.extend_from_slice(label.as_bytes());
    AlternativeId::from_hash(CampaignHash::derive(
        "crucible.scenario.selectable.discrete-alternative.v1",
        &material,
    ))
}

fn parse_bool_toml_value(field: &str, value: &toml::Value) -> Result<bool, EngineError> {
    value
        .as_bool()
        .ok_or_else(|| scenario_serialization_error(format!("{field} must be a boolean")))
}

fn parse_u64_toml_value(field: &str, value: &toml::Value) -> Result<u64, EngineError> {
    match value {
        toml::Value::Integer(integer) => u64::try_from(*integer).map_err(|_| {
            scenario_serialization_error(format!("{field} must be a non-negative u64 integer"))
        }),
        toml::Value::String(text) => parse_wide_u64_string(text).map_err(|error| {
            scenario_serialization_error(format!("{field} has invalid u64 value: {error}"))
        }),
        _ => Err(scenario_serialization_error(format!(
            "{field} must be a non-negative integer or canonical `u64:<decimal>` string"
        ))),
    }
}

fn parse_i64_toml_value(field: &str, value: &toml::Value) -> Result<i64, EngineError> {
    value.as_integer().ok_or_else(|| {
        scenario_serialization_error(format!("{field} must be a signed 64-bit integer"))
    })
}

fn parse_string_toml_value<'a>(
    field: &str,
    value: &'a toml::Value,
) -> Result<&'a str, EngineError> {
    value
        .as_str()
        .ok_or_else(|| scenario_serialization_error(format!("{field} must be a string")))
}
