//! Properties, assertions, predicates, reachability, and seed TOML conversions.

use super::*;

pub(in crate::model) fn properties_to_toml(
    properties: &Properties,
) -> Result<PropertiesToml, EngineError> {
    Ok(PropertiesToml {
        id: Some(format_content_hash_ref(properties.content_hash())),
        assertion: properties
            .assertions()
            .iter()
            .map(assertion_to_toml)
            .collect::<Result<_, _>>()?,
    })
}

pub(in crate::model) fn properties_from_toml(
    world: &World,
    toml: PropertiesToml,
) -> Result<Properties, EngineError> {
    let (id, assertions) = properties_assertions_from_toml(toml)?;
    let properties = Properties::from_assertions_for_world(world, assertions)?;
    validate_serialized_id("properties", id, properties.content_hash())?;
    Ok(properties)
}

pub(in crate::model) fn properties_from_toml_with_plan(
    world: &World,
    plan: &Plan,
    toml: PropertiesToml,
) -> Result<Properties, EngineError> {
    let (id, assertions) = properties_assertions_from_toml(toml)?;
    let properties = Properties::from_assertions_for_world_and_plan(world, plan, assertions)?;
    validate_serialized_id("properties", id, properties.content_hash())?;
    Ok(properties)
}

pub(in crate::model) fn properties_assertions_from_toml(
    toml: PropertiesToml,
) -> Result<(ContentHash, Vec<AssertionDef>), EngineError> {
    let id = require_toml_id("properties.id", toml.id.as_deref())?;
    let assertions = toml
        .assertion
        .into_iter()
        .map(assertion_from_toml)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((id, assertions))
}

pub(in crate::model) fn properties_assertions_from_toml_with_policy(
    toml: PropertiesToml,
    policy: TomlIdPolicy,
) -> Result<(Option<ContentHash>, Vec<AssertionDef>), EngineError> {
    let id = match policy {
        TomlIdPolicy::VerifyExact => Some(require_toml_id("properties.id", toml.id.as_deref())?),
        TomlIdPolicy::Recompute => None,
    };
    let assertions = toml
        .assertion
        .into_iter()
        .map(assertion_from_toml)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((id, assertions))
}

pub(in crate::model) fn assertion_to_toml(
    assertion: &AssertionDef,
) -> Result<AssertionToml, EngineError> {
    Ok(AssertionToml {
        id: assertion.id.name.clone(),
        message: assertion.message.clone(),
        property: property_to_toml(&assertion.property)?,
    })
}

pub(in crate::model) fn assertion_from_toml(
    toml: AssertionToml,
) -> Result<AssertionDef, EngineError> {
    Ok(AssertionDef {
        id: AssertionId { name: toml.id },
        message: toml.message,
        property: property_from_toml(toml.property)?,
    })
}

pub(in crate::model) fn property_to_toml(property: &Property) -> Result<PropertyToml, EngineError> {
    Ok(match property {
        Property::Always { predicate } => PropertyToml {
            kind: property.kind().toml_kind().to_owned(),
            predicate: Some(predicate_to_toml(predicate)?),
            trigger: None,
            property: None,
            deadline_ticks: None,
            expectation: None,
        },
        Property::Sometimes { predicate } => PropertyToml {
            kind: property.kind().toml_kind().to_owned(),
            predicate: Some(predicate_to_toml(predicate)?),
            trigger: None,
            property: None,
            deadline_ticks: None,
            expectation: None,
        },
        Property::Eventually {
            trigger,
            property,
            deadline,
        } => PropertyToml {
            kind: PropertyKind::Eventually.toml_kind().to_owned(),
            predicate: None,
            trigger: Some(predicate_to_toml(trigger)?),
            property: Some(predicate_to_toml(property)?),
            deadline_ticks: Some(deadline.ticks),
            expectation: None,
        },
        Property::AfterQuiescence { predicate } => PropertyToml {
            kind: property.kind().toml_kind().to_owned(),
            predicate: Some(predicate_to_toml(predicate)?),
            trigger: None,
            property: None,
            deadline_ticks: None,
            expectation: None,
        },
        Property::Reachable {
            predicate,
            expectation,
        } => PropertyToml {
            kind: property.kind().toml_kind().to_owned(),
            predicate: Some(predicate_to_toml(predicate)?),
            trigger: None,
            property: None,
            deadline_ticks: None,
            expectation: Some(reachability_expectation_to_toml(*expectation)),
        },
    })
}

pub(in crate::model) fn property_from_toml(toml: PropertyToml) -> Result<Property, EngineError> {
    let PropertyToml {
        kind,
        predicate,
        trigger,
        property,
        deadline_ticks,
        expectation,
    } = toml;
    let kind = PropertyKind::from_toml_kind(&kind)
        .ok_or_else(|| scenario_serialization_error(format!("invalid property kind `{kind}`")))?;
    Ok(match kind {
        PropertyKind::Always => {
            reject_property_toml_field(kind, "trigger", trigger)?;
            reject_property_toml_field(kind, "property", property)?;
            reject_property_toml_field(kind, "deadline_ticks", deadline_ticks)?;
            reject_property_toml_field(kind, "expectation", expectation)?;
            Property::Always {
                predicate: predicate_from_toml(require_property_toml_field(
                    kind,
                    "predicate",
                    predicate,
                )?)?,
            }
        }
        PropertyKind::Sometimes => {
            reject_property_toml_field(kind, "trigger", trigger)?;
            reject_property_toml_field(kind, "property", property)?;
            reject_property_toml_field(kind, "deadline_ticks", deadline_ticks)?;
            reject_property_toml_field(kind, "expectation", expectation)?;
            Property::Sometimes {
                predicate: predicate_from_toml(require_property_toml_field(
                    kind,
                    "predicate",
                    predicate,
                )?)?,
            }
        }
        PropertyKind::Eventually => {
            reject_property_toml_field(kind, "predicate", predicate)?;
            reject_property_toml_field(kind, "expectation", expectation)?;
            Property::Eventually {
                trigger: predicate_from_toml(require_property_toml_field(
                    kind, "trigger", trigger,
                )?)?,
                property: predicate_from_toml(require_property_toml_field(
                    kind, "property", property,
                )?)?,
                deadline: VirtualTime {
                    ticks: require_property_toml_field(kind, "deadline_ticks", deadline_ticks)?,
                },
            }
        }
        PropertyKind::AfterQuiescence => {
            reject_property_toml_field(kind, "trigger", trigger)?;
            reject_property_toml_field(kind, "property", property)?;
            reject_property_toml_field(kind, "deadline_ticks", deadline_ticks)?;
            reject_property_toml_field(kind, "expectation", expectation)?;
            Property::AfterQuiescence {
                predicate: predicate_from_toml(require_property_toml_field(
                    kind,
                    "predicate",
                    predicate,
                )?)?,
            }
        }
        PropertyKind::Reachable => {
            reject_property_toml_field(kind, "trigger", trigger)?;
            reject_property_toml_field(kind, "property", property)?;
            reject_property_toml_field(kind, "deadline_ticks", deadline_ticks)?;
            Property::Reachable {
                predicate: predicate_from_toml(require_property_toml_field(
                    kind,
                    "predicate",
                    predicate,
                )?)?,
                expectation: reachability_expectation_from_toml(require_property_toml_field(
                    kind,
                    "expectation",
                    expectation,
                )?),
            }
        }
    })
}

pub(in crate::model) fn require_property_toml_field<T>(
    kind: PropertyKind,
    field_name: &'static str,
    value: Option<T>,
) -> Result<T, EngineError> {
    value.ok_or_else(|| {
        scenario_serialization_error(format!(
            "property kind `{}` missing `{field_name}`",
            kind.toml_kind()
        ))
    })
}

pub(in crate::model) fn reject_property_toml_field<T>(
    kind: PropertyKind,
    field_name: &'static str,
    value: Option<T>,
) -> Result<(), EngineError> {
    if value.is_some() {
        Err(scenario_serialization_error(format!(
            "property kind `{}` has unexpected `{field_name}`",
            kind.toml_kind()
        )))
    } else {
        Ok(())
    }
}

pub(in crate::model) fn predicate_to_toml(
    predicate: &Predicate,
) -> Result<PredicateToml, EngineError> {
    Ok(PredicateToml::Structured(match predicate {
        Predicate::At { at } => PredicateTomlKind::At { at_ticks: at.ticks },
        Predicate::After { duration, of } => PredicateTomlKind::After {
            duration_ticks: duration.ticks,
            of: of.name.clone(),
        },
        Predicate::Timer { name } => PredicateTomlKind::Timer {
            name: name.name.clone(),
        },
        Predicate::NetworkMatch { link, predicate } => PredicateTomlKind::NetworkMatch {
            link: link.as_ref().map(|link| link.name.clone()),
            predicate: frame_predicate_to_toml(predicate),
        },
        Predicate::ConsoleMatch { node, regex } => PredicateTomlKind::ConsoleMatch {
            node: node.name.clone(),
            regex: regex.pattern.clone(),
        },
        Predicate::CoveragePoint { node, point } => PredicateTomlKind::CoveragePoint {
            node: node.name.clone(),
            point: code_point_to_toml(point),
        },
        Predicate::MemoryPredicate {
            node,
            place,
            cmp,
            value,
        } => PredicateTomlKind::MemoryPredicate {
            node: node.name.clone(),
            place: mem_place_to_toml(place),
            cmp: memory_cmp_to_toml(*cmp),
            value: *value,
        },
        Predicate::IoPattern { node, kind } => PredicateTomlKind::IoPattern {
            node: node.name.clone(),
            io_kind: io_event_kind_to_toml(*kind),
        },
        Predicate::NodeState { node, state } => PredicateTomlKind::NodeState {
            node: node.name.clone(),
            state: node_lifecycle_to_toml(*state),
        },
        Predicate::AssertionState { name, state } => PredicateTomlKind::AssertionState {
            name: name.name.clone(),
            state: assertion_phase_to_toml(*state),
        },
        Predicate::Quiescent => PredicateTomlKind::Quiescent,
        Predicate::Named { name, nodes } => PredicateTomlKind::Named {
            name: name.clone(),
            nodes: nodes.iter().map(|node| node.name.clone()).collect(),
        },
        Predicate::GuestMarker { marker } => PredicateTomlKind::GuestMarker {
            marker: marker.name.clone(),
        },
        Predicate::AllOf { predicates } => PredicateTomlKind::AllOf {
            predicates: predicates
                .iter()
                .map(predicate_to_toml)
                .collect::<Result<_, _>>()?,
        },
        Predicate::AnyOf { predicates } => PredicateTomlKind::AnyOf {
            predicates: predicates
                .iter()
                .map(predicate_to_toml)
                .collect::<Result<_, _>>()?,
        },
        Predicate::Once { predicate } => PredicateTomlKind::Once {
            predicate: Box::new(predicate_to_toml(predicate)?),
        },
        Predicate::Not { predicate } => PredicateTomlKind::Not {
            predicate: Box::new(predicate_to_toml(predicate)?),
        },
    }))
}

pub(in crate::model) fn predicate_from_toml(toml: PredicateToml) -> Result<Predicate, EngineError> {
    let toml = match toml {
        PredicateToml::Dsl(name) => {
            return Ok(Predicate::Named {
                name,
                nodes: Vec::new(),
            });
        }
        PredicateToml::Structured(toml) => toml,
    };
    Ok(match toml {
        PredicateTomlKind::At { at_ticks } => Predicate::At {
            at: VirtualTime { ticks: at_ticks },
        },
        PredicateTomlKind::After { duration_ticks, of } => Predicate::After {
            duration: SimDuration {
                ticks: duration_ticks,
            },
            of: EventId { name: of },
        },
        PredicateTomlKind::Timer { name } => Predicate::Timer {
            name: TimerId { name },
        },
        PredicateTomlKind::NetworkMatch { link, predicate } => Predicate::NetworkMatch {
            link: link.map(|name| LinkId { name }),
            predicate: frame_predicate_from_toml(predicate)?,
        },
        PredicateTomlKind::ConsoleMatch { node, regex } => Predicate::ConsoleMatch {
            node: NodeId { name: node },
            regex: RegexProgram { pattern: regex },
        },
        PredicateTomlKind::CoveragePoint { node, point } => Predicate::CoveragePoint {
            node: NodeId { name: node },
            point: code_point_from_toml(point),
        },
        PredicateTomlKind::MemoryPredicate {
            node,
            place,
            cmp,
            value,
        } => Predicate::MemoryPredicate {
            node: NodeId { name: node },
            place: mem_place_from_toml(place),
            cmp: memory_cmp_from_toml(cmp),
            value,
        },
        PredicateTomlKind::IoPattern { node, io_kind } => Predicate::IoPattern {
            node: NodeId { name: node },
            kind: io_event_kind_from_toml(io_kind),
        },
        PredicateTomlKind::NodeState { node, state } => Predicate::NodeState {
            node: NodeId { name: node },
            state: node_lifecycle_from_toml(state),
        },
        PredicateTomlKind::AssertionState { name, state } => Predicate::AssertionState {
            name: AssertionId { name },
            state: assertion_phase_from_toml(state),
        },
        PredicateTomlKind::Quiescent => Predicate::Quiescent,
        PredicateTomlKind::Named { name, nodes } => Predicate::Named {
            name,
            nodes: nodes.into_iter().map(|name| NodeId { name }).collect(),
        },
        PredicateTomlKind::GuestMarker { marker } => Predicate::GuestMarker {
            marker: MarkerId { name: marker },
        },
        PredicateTomlKind::AllOf { predicates } => Predicate::AllOf {
            predicates: predicates
                .into_iter()
                .map(predicate_from_toml)
                .collect::<Result<Vec<_>, _>>()?,
        },
        PredicateTomlKind::AnyOf { predicates } => Predicate::AnyOf {
            predicates: predicates
                .into_iter()
                .map(predicate_from_toml)
                .collect::<Result<Vec<_>, _>>()?,
        },
        PredicateTomlKind::Once { predicate } => Predicate::Once {
            predicate: Box::new(predicate_from_toml(*predicate)?),
        },
        PredicateTomlKind::Not { predicate } => Predicate::Not {
            predicate: Box::new(predicate_from_toml(*predicate)?),
        },
    })
}

pub(in crate::model) fn frame_predicate_to_toml(predicate: &FramePredicate) -> FramePredicateToml {
    match predicate {
        FramePredicate::Any => FramePredicateToml::Any,
        FramePredicate::Exact(bytes) => FramePredicateToml::Exact {
            bytes_hex: bytes_hex(bytes),
        },
        FramePredicate::Contains(bytes) => FramePredicateToml::Contains {
            needle_hex: bytes_hex(bytes),
        },
        FramePredicate::Prefix(bytes) => FramePredicateToml::Prefix {
            prefix_hex: bytes_hex(bytes),
        },
    }
}

pub(in crate::model) fn frame_predicate_from_toml(
    toml: FramePredicateToml,
) -> Result<FramePredicate, EngineError> {
    Ok(match toml {
        FramePredicateToml::Any => FramePredicate::Any,
        FramePredicateToml::Exact { bytes_hex } => {
            FramePredicate::Exact(parse_hex_bytes("frame exact bytes", &bytes_hex)?)
        }
        FramePredicateToml::Contains { needle_hex } => {
            FramePredicate::Contains(parse_hex_bytes("frame contains bytes", &needle_hex)?)
        }
        FramePredicateToml::Prefix { prefix_hex } => {
            FramePredicate::Prefix(parse_hex_bytes("frame prefix bytes", &prefix_hex)?)
        }
    })
}

pub(in crate::model) fn code_point_to_toml(point: &CodePoint) -> CodePointToml {
    match point {
        CodePoint::GuestAddress { address } => CodePointToml::GuestAddress { address: *address },
        CodePoint::Symbol { name } => CodePointToml::Symbol { name: name.clone() },
    }
}

pub(in crate::model) fn code_point_from_toml(toml: CodePointToml) -> CodePoint {
    match toml {
        CodePointToml::GuestAddress { address } => CodePoint::GuestAddress { address },
        CodePointToml::Symbol { name } => CodePoint::Symbol { name },
    }
}

pub(in crate::model) fn mem_place_to_toml(place: &MemPlace) -> MemPlaceToml {
    match place {
        MemPlace::PhysicalAddress { address, width } => MemPlaceToml::PhysicalAddress {
            address: *address,
            width: memory_width_to_toml(*width),
        },
        MemPlace::VirtualAddress { address, width } => MemPlaceToml::VirtualAddress {
            address: *address,
            width: memory_width_to_toml(*width),
        },
        MemPlace::Symbol { name, width } => MemPlaceToml::Symbol {
            name: name.clone(),
            width: memory_width_to_toml(*width),
        },
        MemPlace::Register { name, width } => MemPlaceToml::Register {
            name: name.clone(),
            width: memory_width_to_toml(*width),
        },
    }
}

pub(in crate::model) fn mem_place_from_toml(toml: MemPlaceToml) -> MemPlace {
    match toml {
        MemPlaceToml::PhysicalAddress { address, width } => MemPlace::PhysicalAddress {
            address,
            width: memory_width_from_toml(width),
        },
        MemPlaceToml::VirtualAddress { address, width } => MemPlace::VirtualAddress {
            address,
            width: memory_width_from_toml(width),
        },
        MemPlaceToml::Symbol { name, width } => MemPlace::Symbol {
            name,
            width: memory_width_from_toml(width),
        },
        MemPlaceToml::Register { name, width } => MemPlace::Register {
            name,
            width: memory_width_from_toml(width),
        },
    }
}

pub(in crate::model) fn memory_width_to_toml(width: MemoryWidth) -> MemoryWidthToml {
    match width {
        MemoryWidth::U8 => MemoryWidthToml::U8,
        MemoryWidth::U16 => MemoryWidthToml::U16,
        MemoryWidth::U32 => MemoryWidthToml::U32,
        MemoryWidth::U64 => MemoryWidthToml::U64,
    }
}

pub(in crate::model) fn memory_width_from_toml(toml: MemoryWidthToml) -> MemoryWidth {
    match toml {
        MemoryWidthToml::U8 => MemoryWidth::U8,
        MemoryWidthToml::U16 => MemoryWidth::U16,
        MemoryWidthToml::U32 => MemoryWidth::U32,
        MemoryWidthToml::U64 => MemoryWidth::U64,
    }
}

pub(in crate::model) fn memory_cmp_to_toml(cmp: MemoryCmp) -> MemoryCmpToml {
    match cmp {
        MemoryCmp::Eq => MemoryCmpToml::Eq,
        MemoryCmp::Ne => MemoryCmpToml::Ne,
        MemoryCmp::Lt => MemoryCmpToml::Lt,
        MemoryCmp::Le => MemoryCmpToml::Le,
        MemoryCmp::Gt => MemoryCmpToml::Gt,
        MemoryCmp::Ge => MemoryCmpToml::Ge,
    }
}

pub(in crate::model) fn memory_cmp_from_toml(toml: MemoryCmpToml) -> MemoryCmp {
    match toml {
        MemoryCmpToml::Eq => MemoryCmp::Eq,
        MemoryCmpToml::Ne => MemoryCmp::Ne,
        MemoryCmpToml::Lt => MemoryCmp::Lt,
        MemoryCmpToml::Le => MemoryCmp::Le,
        MemoryCmpToml::Gt => MemoryCmp::Gt,
        MemoryCmpToml::Ge => MemoryCmp::Ge,
    }
}

pub(in crate::model) fn io_event_kind_to_toml(kind: IoEventKind) -> IoEventKindToml {
    match kind {
        IoEventKind::Any => IoEventKindToml::Any,
        IoEventKind::BlockRead => IoEventKindToml::BlockRead,
        IoEventKind::BlockWrite => IoEventKindToml::BlockWrite,
        IoEventKind::Fsync => IoEventKindToml::Fsync,
        IoEventKind::NineP => IoEventKindToml::NineP,
        IoEventKind::Network => IoEventKindToml::Network,
    }
}

pub(in crate::model) fn io_event_kind_from_toml(toml: IoEventKindToml) -> IoEventKind {
    match toml {
        IoEventKindToml::Any => IoEventKind::Any,
        IoEventKindToml::BlockRead => IoEventKind::BlockRead,
        IoEventKindToml::BlockWrite => IoEventKind::BlockWrite,
        IoEventKindToml::Fsync => IoEventKind::Fsync,
        IoEventKindToml::NineP => IoEventKind::NineP,
        IoEventKindToml::Network => IoEventKind::Network,
    }
}

pub(in crate::model) fn node_lifecycle_to_toml(state: NodeLifecycle) -> NodeLifecycleToml {
    match state {
        NodeLifecycle::Started => NodeLifecycleToml::Started,
        NodeLifecycle::Crashed => NodeLifecycleToml::Crashed,
        NodeLifecycle::Hung => NodeLifecycleToml::Hung,
        NodeLifecycle::Exited => NodeLifecycleToml::Exited,
    }
}

pub(in crate::model) fn node_lifecycle_from_toml(toml: NodeLifecycleToml) -> NodeLifecycle {
    match toml {
        NodeLifecycleToml::Started => NodeLifecycle::Started,
        NodeLifecycleToml::Crashed => NodeLifecycle::Crashed,
        NodeLifecycleToml::Hung => NodeLifecycle::Hung,
        NodeLifecycleToml::Exited => NodeLifecycle::Exited,
    }
}

pub(in crate::model) fn assertion_phase_to_toml(state: AssertionPhase) -> AssertionPhaseToml {
    match state {
        AssertionPhase::Satisfied => AssertionPhaseToml::Satisfied,
        AssertionPhase::Violated => AssertionPhaseToml::Violated,
    }
}

pub(in crate::model) fn assertion_phase_from_toml(toml: AssertionPhaseToml) -> AssertionPhase {
    match toml {
        AssertionPhaseToml::Satisfied => AssertionPhase::Satisfied,
        AssertionPhaseToml::Violated => AssertionPhase::Violated,
    }
}

pub(in crate::model) fn reachability_expectation_to_toml(
    expectation: ReachabilityExpectation,
) -> ReachabilityExpectationToml {
    match expectation {
        ReachabilityExpectation::Reachable { on_unreached } => {
            ReachabilityExpectationToml::Reachable {
                on_unreached: reachable_disposition_to_toml(on_unreached),
            }
        }
        ReachabilityExpectation::Unreachable => ReachabilityExpectationToml::Unreachable,
    }
}

pub(in crate::model) fn reachability_expectation_from_toml(
    toml: ReachabilityExpectationToml,
) -> ReachabilityExpectation {
    match toml {
        ReachabilityExpectationToml::Reachable { on_unreached } => {
            ReachabilityExpectation::Reachable {
                on_unreached: reachable_disposition_from_toml(on_unreached),
            }
        }
        ReachabilityExpectationToml::Unreachable => ReachabilityExpectation::Unreachable,
    }
}

pub(in crate::model) fn reachable_disposition_to_toml(
    disposition: ReachableDisposition,
) -> ReachableDispositionToml {
    match disposition {
        ReachableDisposition::Warn => ReachableDispositionToml::Warn,
        ReachableDisposition::Fail => ReachableDispositionToml::Fail,
    }
}

pub(in crate::model) fn reachable_disposition_from_toml(
    toml: ReachableDispositionToml,
) -> ReachableDisposition {
    match toml {
        ReachableDispositionToml::Warn => ReachableDisposition::Warn,
        ReachableDispositionToml::Fail => ReachableDisposition::Fail,
    }
}

pub(in crate::model) fn seed_to_toml(seed: Seed) -> SeedToml {
    SeedToml {
        bytes: format_seed_ref(seed),
    }
}

pub(in crate::model) fn seed_from_toml(toml: &SeedToml) -> Result<Seed, EngineError> {
    parse_seed_ref(&toml.bytes)
}
