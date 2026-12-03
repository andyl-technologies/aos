//! Event-log timestamps, sources, levels, and canonical material formatters.

use super::*;

pub(in crate::scheduler) fn scheduler_event_log_time(
    at: VirtualTime,
    payload: &SchedulerEventLogPayload,
) -> EventLogTime {
    EventLogTime {
        virtual_time: at,
        stamp: scheduler_event_log_payload_stamp(at, payload),
    }
}

pub(in crate::scheduler) fn scheduler_event_log_payload_stamp(
    at: VirtualTime,
    payload: &SchedulerEventLogPayload,
) -> EventLogTickStamp {
    match payload {
        SchedulerEventLogPayload::ResolvedHappening(event) => {
            scheduled_event_payload_stamp(at, &event.payload)
        }
        SchedulerEventLogPayload::Decision(decision) => decision_stamp(at, decision),
        SchedulerEventLogPayload::Observable(observable) => {
            observable_payload_stamp(at, observable)
        }
        SchedulerEventLogPayload::EvaluationBoundary(_)
        | SchedulerEventLogPayload::TriggerFired(_)
        | SchedulerEventLogPayload::TriggerActionApplied(_)
        | SchedulerEventLogPayload::FaultObservation(_)
        | SchedulerEventLogPayload::Diagnostic(_) => boundary_stamp(at),
    }
}

pub(in crate::scheduler) fn scheduled_event_payload_stamp(
    at: VirtualTime,
    payload: &ScheduledEventPayload,
) -> EventLogTickStamp {
    match payload {
        ScheduledEventPayload::BackendInput(input) => node_boundary_stamp(at, &input.node),
        ScheduledEventPayload::IoCompletion(completion) => EventLogTickStamp {
            node: Some(completion.target.clone()),
            tick: completion.delivery_tick,
            retired: None,
        },
        ScheduledEventPayload::Control(_) => boundary_stamp(at),
    }
}

pub(in crate::scheduler) fn decision_stamp(
    at: VirtualTime,
    decision: &Decision,
) -> EventLogTickStamp {
    match decision {
        Decision::Preemption(preemption) => EventLogTickStamp {
            node: Some(preemption.node.clone()),
            tick: preemption.at,
            retired: None,
        },
        Decision::DeliveryOrder(_)
        | Decision::RngDraw(_)
        | Decision::Override(_)
        | Decision::Selection(_) => boundary_stamp(at),
    }
}

pub(in crate::scheduler) fn observable_payload_stamp(
    at: VirtualTime,
    observable: &ObservableEventPayload,
) -> EventLogTickStamp {
    match observable {
        ObservableEventPayload::ConsoleOutput { node, .. }
        | ObservableEventPayload::IoCompletion { node, .. }
        | ObservableEventPayload::NodeState { node, .. } => node_boundary_stamp(at, node),
        ObservableEventPayload::CoverageBlock {
            execution_icount,
            node,
            ..
        }
        | ObservableEventPayload::CoverageMarker {
            retired_icount: execution_icount,
            node,
            ..
        } => EventLogTickStamp {
            node: Some(node.clone()),
            tick: SimInstant { ticks: at.ticks },
            retired: Some(*execution_icount),
        },
        ObservableEventPayload::MemorySample {
            sample_icount,
            node,
            ..
        } => EventLogTickStamp {
            node: Some(node.clone()),
            tick: SimInstant { ticks: at.ticks },
            retired: Some(*sample_icount),
        },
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
        | ObservableEventPayload::GuestAssertionMarker {
            retired_icount,
            node,
            ..
        } => EventLogTickStamp {
            node: Some(node.clone()),
            tick: SimInstant { ticks: at.ticks },
            retired: Some(*retired_icount),
        },
        ObservableEventPayload::NetworkDelivered { .. }
        | ObservableEventPayload::AssertionProximity { .. }
        | ObservableEventPayload::AssertionStateChanged { .. }
        | ObservableEventPayload::AssertionEvaluated { .. } => boundary_stamp(at),
    }
}

pub(in crate::scheduler) fn boundary_stamp(at: VirtualTime) -> EventLogTickStamp {
    EventLogTickStamp {
        node: None,
        tick: SimInstant { ticks: at.ticks },
        retired: None,
    }
}

pub(in crate::scheduler) fn node_boundary_stamp(
    at: VirtualTime,
    node: &NodeId,
) -> EventLogTickStamp {
    EventLogTickStamp {
        node: Some(node.clone()),
        tick: SimInstant { ticks: at.ticks },
        retired: None,
    }
}

pub(in crate::scheduler) fn scheduler_event_log_payload_source(
    payload: &SchedulerEventLogPayload,
) -> EventSource {
    match payload {
        SchedulerEventLogPayload::ResolvedHappening(event) => scheduled_event_source(event),
        SchedulerEventLogPayload::Decision(decision) => decision_source(decision),
        SchedulerEventLogPayload::Observable(observable) => observable_payload_source(observable),
        SchedulerEventLogPayload::EvaluationBoundary(_) => EventSource::Engine,
        SchedulerEventLogPayload::TriggerFired(firing) => EventSource::Scenario {
            event: firing.event().clone(),
        },
        SchedulerEventLogPayload::TriggerActionApplied(application) => EventSource::Scenario {
            event: application.event.clone(),
        },
        SchedulerEventLogPayload::FaultObservation(_) => EventSource::Engine,
        SchedulerEventLogPayload::Diagnostic(_) => EventSource::Engine,
    }
}

pub(in crate::scheduler) fn scheduled_event_source(event: &ScheduledEvent) -> EventSource {
    match &event.payload {
        ScheduledEventPayload::Control(operation) => EventSource::Command {
            command_id: operation.sequence,
        },
        payload => scheduled_event_payload_source(payload),
    }
}

pub(in crate::scheduler) fn scheduled_event_payload_source(
    payload: &ScheduledEventPayload,
) -> EventSource {
    match payload {
        ScheduledEventPayload::BackendInput(input) => EventSource::Node {
            node: input.node.clone(),
        },
        ScheduledEventPayload::IoCompletion(completion) => EventSource::Node {
            node: completion.target.clone(),
        },
        ScheduledEventPayload::Control(operation) => EventSource::Command {
            command_id: operation.sequence,
        },
    }
}

pub(in crate::scheduler) fn decision_source(decision: &Decision) -> EventSource {
    match decision {
        Decision::Preemption(preemption) => EventSource::Node {
            node: preemption.node.clone(),
        },
        Decision::DeliveryOrder(_)
        | Decision::RngDraw(_)
        | Decision::Override(_)
        | Decision::Selection(_) => EventSource::Engine,
    }
}

pub(in crate::scheduler) fn observable_payload_source(
    observable: &ObservableEventPayload,
) -> EventSource {
    match observable {
        ObservableEventPayload::ConsoleOutput { node, .. }
        | ObservableEventPayload::MemorySample { node, .. }
        | ObservableEventPayload::IoCompletion { node, .. }
        | ObservableEventPayload::NodeState { node, .. } => {
            EventSource::Node { node: node.clone() }
        }
        ObservableEventPayload::GuestMarker { node, .. }
        | ObservableEventPayload::CoverageMarker { node, .. }
        | ObservableEventPayload::GuestMeasurement { node, .. }
        | ObservableEventPayload::GuestSemanticMarker { node, .. }
        | ObservableEventPayload::GuestAssertionMarker { node, .. } => {
            EventSource::Guest { node: node.clone() }
        }
        ObservableEventPayload::NetworkDelivered { .. }
        | ObservableEventPayload::CoverageBlock { .. }
        | ObservableEventPayload::AssertionProximity { .. }
        | ObservableEventPayload::AssertionStateChanged { .. }
        | ObservableEventPayload::AssertionEvaluated { .. } => EventSource::Engine,
    }
}

pub(in crate::scheduler) fn scheduler_event_log_payload_level(
    payload: &SchedulerEventLogPayload,
) -> EventLevel {
    match payload {
        SchedulerEventLogPayload::ResolvedHappening(_) => EventLevel::Info,
        SchedulerEventLogPayload::Decision(Decision::RngDraw(_)) => EventLevel::Trace,
        SchedulerEventLogPayload::Decision(_) => EventLevel::Debug,
        SchedulerEventLogPayload::Observable(observable) => observable_payload_level(observable),
        SchedulerEventLogPayload::EvaluationBoundary(_) => EventLevel::Trace,
        SchedulerEventLogPayload::TriggerFired(_) => EventLevel::Debug,
        SchedulerEventLogPayload::TriggerActionApplied(application) => {
            trigger_action_application_level(application)
        }
        SchedulerEventLogPayload::FaultObservation(observation) => {
            fault_observation_level(observation.kind)
        }
        SchedulerEventLogPayload::Diagnostic(diagnostic) => diagnostic.level,
    }
}

pub(in crate::scheduler) fn observable_payload_level(
    observable: &ObservableEventPayload,
) -> EventLevel {
    match observable {
        ObservableEventPayload::CoverageBlock { .. } => EventLevel::Trace,
        ObservableEventPayload::MemorySample { .. } => EventLevel::Debug,
        ObservableEventPayload::AssertionProximity { .. } => EventLevel::Debug,
        ObservableEventPayload::ConsoleOutput { .. }
        | ObservableEventPayload::NetworkDelivered { .. }
        | ObservableEventPayload::IoCompletion { .. }
        | ObservableEventPayload::NodeState { .. }
        | ObservableEventPayload::AssertionStateChanged { .. }
        | ObservableEventPayload::AssertionEvaluated { .. }
        | ObservableEventPayload::CoverageMarker { .. }
        | ObservableEventPayload::GuestMarker { .. }
        | ObservableEventPayload::GuestMeasurement { .. }
        | ObservableEventPayload::GuestSemanticMarker { .. }
        | ObservableEventPayload::GuestAssertionMarker { .. } => EventLevel::Info,
    }
}

pub(in crate::scheduler) fn trigger_action_application_level(
    application: &TriggerActionApplication,
) -> EventLevel {
    match &application.action {
        Action::Log { level, .. } => event_level_from_trigger_log(*level),
        Action::Fail { .. } => EventLevel::Error,
        Action::ArmTimer { .. }
        | Action::CancelTimer { .. }
        | Action::StartNode { .. }
        | Action::StopNode { .. }
        | Action::CreateSavepoint { .. }
        | Action::Fork { .. }
        | Action::Pass
        | Action::Group(_) => EventLevel::Info,
    }
}

pub(in crate::scheduler) fn event_level_from_trigger_log(level: LogLevel) -> EventLevel {
    match level {
        LogLevel::Debug => EventLevel::Debug,
        LogLevel::Info => EventLevel::Info,
        LogLevel::Warn => EventLevel::Warn,
        LogLevel::Error => EventLevel::Error,
    }
}

pub(in crate::scheduler) fn scheduler_event_log_source_material(
    prefix: &str,
    source: &EventSource,
) -> String {
    match source {
        EventSource::Scenario { event } => format!(
            "{prefix}=scenario\n{prefix}.event_len={}\n{prefix}.event={}",
            event.name.len(),
            event.name
        ),
        EventSource::Engine => format!("{prefix}=engine"),
        EventSource::Node { node } => format!(
            "{prefix}=node\n{prefix}.node_len={}\n{prefix}.node={}",
            node.name.len(),
            node.name
        ),
        EventSource::Guest { node } => format!(
            "{prefix}=guest\n{prefix}.node_len={}\n{prefix}.node={}",
            node.name.len(),
            node.name
        ),
        EventSource::Command { command_id } => {
            format!("{prefix}=command\n{prefix}.command_id={command_id}")
        }
    }
}

pub(in crate::scheduler) fn event_level_label(level: EventLevel) -> &'static str {
    match level {
        EventLevel::Trace => "trace",
        EventLevel::Debug => "debug",
        EventLevel::Info => "info",
        EventLevel::Warn => "warn",
        EventLevel::Error => "error",
    }
}

pub(in crate::scheduler) fn assertion_quantifier_kind_label(
    kind: AssertionQuantifierKind,
) -> &'static str {
    match kind {
        AssertionQuantifierKind::Always => "always",
        AssertionQuantifierKind::Sometimes => "sometimes",
        AssertionQuantifierKind::Eventually => "eventually",
        AssertionQuantifierKind::AfterQuiescence => "after-quiescence",
        AssertionQuantifierKind::Reachable => "reachable",
        AssertionQuantifierKind::GuestAlways => "guest-always",
        AssertionQuantifierKind::GuestSometimes => "guest-sometimes",
        AssertionQuantifierKind::GuestReachable => "guest-reachable",
        AssertionQuantifierKind::GuestUnreachable => "guest-unreachable",
    }
}

pub(in crate::scheduler) fn event_class_label(class: SchedulerEventLogClass) -> &'static str {
    match class {
        SchedulerEventLogClass::Causal => "causal",
        SchedulerEventLogClass::Observational => "observational",
    }
}

pub(in crate::scheduler) fn event_payload_material(prefix: &str, payload: &EventPayload) -> String {
    let mut lines = Vec::new();
    lines.push(format!("{prefix}.kind_len={}", payload.kind().len()));
    lines.push(format!("{prefix}.kind={}", payload.kind()));
    lines.push(format!(
        "{prefix}.attributes={}",
        payload.attributes().len()
    ));
    for (name, value) in payload.attributes() {
        lines.push(format!("{prefix}.attribute.{name}.name_len={}", name.len()));
        lines.push(format!("{prefix}.attribute.{name}.name={name}"));
        lines.push(event_attribute_value_material(
            &format!("{prefix}.attribute.{name}.value"),
            value,
        ));
    }
    lines.join("\n")
}

pub(in crate::scheduler) fn event_attribute_value_material(
    prefix: &str,
    value: &EventAttributeValue,
) -> String {
    match value {
        EventAttributeValue::Bool(value) => format!("{prefix}.type=bool\n{prefix}.value={value}"),
        EventAttributeValue::U64(value) => format!("{prefix}.type=u64\n{prefix}.value={value}"),
        EventAttributeValue::U128(value) => format!("{prefix}.type=u128\n{prefix}.value={value}"),
        EventAttributeValue::String(value) => format!(
            "{prefix}.type=string\n{prefix}.len={}\n{prefix}.value={value}",
            value.len()
        ),
        EventAttributeValue::Bytes(value) => format!(
            "{prefix}.type=bytes\n{prefix}.len={}\n{prefix}.value={}",
            value.len(),
            hex_bytes(value)
        ),
        EventAttributeValue::Node(value) => format!(
            "{prefix}.type=node\n{prefix}.name_len={}\n{prefix}.name={}",
            value.name.len(),
            value.name
        ),
        EventAttributeValue::Event(value) => format!(
            "{prefix}.type=event\n{prefix}.name_len={}\n{prefix}.name={}",
            value.name.len(),
            value.name
        ),
        EventAttributeValue::VirtualTime(value) => {
            format!("{prefix}.type=virtual-time\n{prefix}.ticks={}", value.ticks)
        }
        EventAttributeValue::Icount(value) => {
            format!("{prefix}.type=icount\n{prefix}.retired={}", value.retired)
        }
        EventAttributeValue::Level(value) => {
            format!(
                "{prefix}.type=level\n{prefix}.value={}",
                event_level_label(*value)
            )
        }
    }
}

pub(in crate::scheduler) fn diagnostic_payload_material(
    diagnostic: &EventDiagnosticPayload,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!("diagnostic.name_len={}", diagnostic.name.len()));
    lines.push(format!("diagnostic.name={}", diagnostic.name));
    lines.push(format!(
        "diagnostic.level={}",
        event_level_label(diagnostic.level)
    ));
    lines.push(event_payload_material(
        "diagnostic.event_payload",
        &diagnostic.event_payload(),
    ));
    lines.join("\n")
}

pub(in crate::scheduler) fn fault_observation_material(observation: &FaultObservation) -> String {
    observation.canonical_material()
}

pub(in crate::scheduler) fn fault_observation_event_payload(
    observation: &FaultObservation,
) -> EventPayload {
    let mut attributes = BTreeMap::new();
    attributes.insert(
        String::from("semantic_version"),
        EventAttributeValue::U64(u64::from(observation.semantic_version)),
    );
    attributes.insert(
        String::from("coordinate"),
        EventAttributeValue::VirtualTime(VirtualTime {
            ticks: observation.coordinate.virtual_ticks,
        }),
    );
    if let Some(retired) = observation.coordinate.retired_instructions {
        attributes.insert(
            String::from("retired_instructions"),
            EventAttributeValue::U64(retired),
        );
    }
    if let Some(binding) = &observation.binding {
        attributes.insert(
            String::from("binding"),
            EventAttributeValue::String(binding.as_str().to_owned()),
        );
    }
    if let Some(target) = &observation.target {
        attributes.insert(
            String::from("target_kind"),
            EventAttributeValue::String(target.kind().as_str().to_owned()),
        );
        attributes.insert(
            String::from("target"),
            EventAttributeValue::String(target.canonical_material()),
        );
    }
    if let Some(opportunity) = observation.opportunity {
        attributes.insert(
            String::from("opportunity"),
            EventAttributeValue::String(opportunity.to_hex()),
        );
    }
    attributes.insert(
        String::from("evidence"),
        EventAttributeValue::String(observation.evidence.to_hex()),
    );
    EventPayload::new(observation.kind.as_str(), attributes)
}

pub(in crate::scheduler) const fn fault_observation_level(
    kind: FaultObservationKind,
) -> EventLevel {
    match kind {
        FaultObservationKind::SignalSample | FaultObservationKind::FaultOpportunity => {
            EventLevel::Trace
        }
        FaultObservationKind::EffectChoice | FaultObservationKind::EffectCombined => {
            EventLevel::Debug
        }
        FaultObservationKind::EffectRejected => EventLevel::Error,
        FaultObservationKind::SignalTransition
        | FaultObservationKind::SignalStateTransition
        | FaultObservationKind::BindingActivation
        | FaultObservationKind::BindingDeactivation
        | FaultObservationKind::EffectCommitted
        | FaultObservationKind::EffectApplied
        | FaultObservationKind::NetworkProfile
        | FaultObservationKind::AssociationTransition
        | FaultObservationKind::TraceAlignment => EventLevel::Info,
    }
}

pub(in crate::scheduler) fn evaluation_boundary_kind_label(
    kind: SchedulerEvaluationBoundaryKind,
) -> &'static str {
    match kind {
        SchedulerEvaluationBoundaryKind::Quantum => "quantum",
        SchedulerEvaluationBoundaryKind::Rendezvous => "rendezvous",
    }
}

pub(in crate::scheduler) fn preemption_kind_label(kind: &PreemptionKind) -> &'static str {
    match kind {
        PreemptionKind::VcpuSwitch { .. } => "vcpu-switch",
        PreemptionKind::InterruptAt { .. } => "interrupt-at",
    }
}

pub(in crate::scheduler) fn trigger_action_kind_label(action: &Action) -> &'static str {
    match action {
        Action::ArmTimer { .. } => "arm-timer",
        Action::CancelTimer { .. } => "cancel-timer",
        Action::StartNode { .. } => "start-node",
        Action::StopNode { .. } => "stop-node",
        Action::CreateSavepoint { .. } => "create-savepoint",
        Action::Fork { .. } => "fork",
        Action::Pass => "pass",
        Action::Fail { .. } => "fail",
        Action::Log { .. } => "log",
        Action::Group(_) => "group",
    }
}

pub(in crate::scheduler) fn event_kind_catalog_class_for_entry_construction(
    payload: &EventPayload,
) -> SchedulerEventLogClass {
    match event_kind_catalog_class(payload) {
        Some(class) => class,
        None => SchedulerEventLogClass::Observational,
    }
}

pub(in crate::scheduler) fn event_kind_catalog_class(
    payload: &EventPayload,
) -> Option<SchedulerEventLogClass> {
    crate::event_catalog::event_kind_catalog_class(payload.kind())
}
