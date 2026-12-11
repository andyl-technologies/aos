//! External formal-trace encoding for scheduler event-log entries and observable payloads.

use super::*;

pub(in crate::trigger) fn external_formal_trace_bytes(
    entries: &[SchedulerEventLogEntry],
) -> Vec<u8> {
    let previous_prefix = scheduler_event_log_empty_prefix();
    let mut lines = Vec::new();
    lines.push(String::from("format=crucible.external-formal-trace.v1"));
    lines.push(format!(
        "scheduler_event_log_previous_prefix={}",
        previous_prefix.to_hex()
    ));
    lines.push(format!("entries={}", entries.len()));
    for entry in entries {
        lines.push(external_formal_trace_entry_material(entry));
    }
    lines.join("\n").into_bytes()
}

pub(in crate::trigger) fn external_formal_trace_entry_material(
    entry: &SchedulerEventLogEntry,
) -> String {
    let mut lines = Vec::new();
    lines.push(String::from("entry_begin"));
    lines.push(format!("entry.sequence={}", entry.sequence()));
    lines.push(format!("entry.at_ticks={}", entry.at().ticks));
    lines.push(format!(
        "entry.class={}",
        external_scheduler_event_log_class_label(entry.class())
    ));
    lines.push(format!("entry.hash={}", entry.content_hash().to_hex()));
    lines.push(String::from("entry.payload_begin"));
    lines.push(external_scheduler_event_log_payload_material(
        entry.payload(),
    ));
    lines.push(String::from("entry.payload_end"));
    lines.push(String::from("entry_end"));
    lines.join("\n")
}

pub(in crate::trigger) fn external_scheduler_event_log_class_label(
    class: SchedulerEventLogClass,
) -> &'static str {
    match class {
        SchedulerEventLogClass::Causal => "causal",
        SchedulerEventLogClass::Observational => "observational",
    }
}

pub(in crate::trigger) fn external_scheduler_event_log_payload_material(
    payload: &SchedulerEventLogPayload,
) -> String {
    let mut lines = Vec::new();
    match payload {
        SchedulerEventLogPayload::ResolvedHappening(event) => {
            lines.push(String::from("payload=resolved-happening"));
            lines.push(external_scheduled_event_material(event));
        }
        SchedulerEventLogPayload::Decision(decision) => {
            lines.push(String::from("payload=decision"));
            lines.push(external_decision_material(decision));
        }
        SchedulerEventLogPayload::Observable(observable) => {
            lines.push(String::from("payload=observable"));
            lines.push(external_observable_event_payload_material(observable));
        }
        SchedulerEventLogPayload::EvaluationBoundary(kind) => {
            lines.push(String::from("payload=evaluation-boundary"));
            lines.push(format!(
                "boundary.kind={}",
                external_scheduler_evaluation_boundary_kind_label(*kind)
            ));
        }
        SchedulerEventLogPayload::TriggerFired(firing) => {
            lines.push(String::from("payload=trigger-fired"));
            lines.push(external_event_firing_material(firing));
        }
        SchedulerEventLogPayload::TriggerActionApplied(application) => {
            lines.push(String::from("payload=trigger-action-applied"));
            lines.push(external_trigger_action_application_material(application));
        }
        SchedulerEventLogPayload::FaultObservation(observation) => {
            lines.push(String::from("payload=fault-observation"));
            lines.push(observation.canonical_material());
        }
        SchedulerEventLogPayload::Diagnostic(diagnostic) => {
            lines.push(String::from("payload=diagnostic"));
            lines.push(external_string_material(
                "diagnostic.name",
                &diagnostic.name,
            ));
            lines.push(format!(
                "diagnostic.level={}",
                external_event_level_label(diagnostic.level)
            ));
            lines.push(format!("diagnostic.details={}", diagnostic.details.len()));
            for (index, (name, value)) in diagnostic.details.iter().enumerate() {
                lines.push(external_string_material(
                    &format!("diagnostic.detail.{index}.name"),
                    name,
                ));
                lines.push(external_event_attribute_value_material(
                    &format!("diagnostic.detail.{index}.value"),
                    value,
                ));
            }
        }
    }
    lines.join("\n")
}

pub(in crate::trigger) fn external_event_attribute_value_material(
    prefix: &str,
    value: &EventAttributeValue,
) -> String {
    let mut lines = Vec::new();
    match value {
        EventAttributeValue::Bool(value) => {
            lines.push(format!("{prefix}.type=bool"));
            lines.push(format!("{prefix}.bool={value}"));
        }
        EventAttributeValue::U64(value) => {
            lines.push(format!("{prefix}.type=u64"));
            lines.push(format!("{prefix}.u64={value}"));
        }
        EventAttributeValue::U128(value) => {
            lines.push(format!("{prefix}.type=u128"));
            lines.push(format!("{prefix}.u128={value}"));
        }
        EventAttributeValue::String(value) => {
            lines.push(format!("{prefix}.type=string"));
            lines.push(external_string_material(&format!("{prefix}.string"), value));
        }
        EventAttributeValue::Bytes(value) => {
            lines.push(format!("{prefix}.type=bytes"));
            lines.push(format!("{prefix}.bytes_len={}", value.len()));
            lines.push(format!("{prefix}.bytes={}", external_hex_bytes(value)));
        }
        EventAttributeValue::Node(value) => {
            lines.push(format!("{prefix}.type=node"));
            lines.push(external_node_id_material(&format!("{prefix}.node"), value));
        }
        EventAttributeValue::Event(value) => {
            lines.push(format!("{prefix}.type=event"));
            lines.push(external_event_id_material(
                &format!("{prefix}.event"),
                value,
            ));
        }
        EventAttributeValue::VirtualTime(value) => {
            lines.push(format!("{prefix}.type=virtual-time"));
            lines.push(format!("{prefix}.ticks={}", value.ticks));
        }
        EventAttributeValue::Icount(value) => {
            lines.push(format!("{prefix}.type=icount"));
            lines.push(format!("{prefix}.retired={}", value.retired));
        }
        EventAttributeValue::Level(value) => {
            lines.push(format!("{prefix}.type=level"));
            lines.push(format!(
                "{prefix}.level={}",
                external_event_level_label(*value)
            ));
        }
    }
    lines.join("\n")
}

pub(in crate::trigger) fn external_scheduled_event_material(event: &ScheduledEvent) -> String {
    let mut lines = Vec::new();
    lines.push(external_scheduled_event_key_material(&event.key));
    lines.push(format!(
        "event.resolve_class={}",
        external_scheduled_event_resolve_class_label(scheduled_event_resolve_class(event))
    ));
    lines.push(external_scheduled_event_payload_material(&event.payload));
    lines.join("\n")
}

pub(in crate::trigger) fn external_scheduled_event_key_material(key: &ScheduledEventKey) -> String {
    let mut lines = Vec::new();
    lines.push(format!("event.time_ticks={}", key.virtual_time().ticks));
    lines.push(external_scheduler_node_material(
        "event.consumer",
        key.consumer(),
    ));
    lines.push(external_scheduler_node_material(
        "event.producer",
        key.producer(),
    ));
    lines.push(format!("event.sequence={}", key.sequence()));
    lines.join("\n")
}

pub(in crate::trigger) fn external_scheduled_event_payload_material(
    payload: &ScheduledEventPayload,
) -> String {
    let mut lines = Vec::new();
    match payload {
        ScheduledEventPayload::BackendInput(input) => {
            lines.push(String::from("event.payload=backend-input"));
            lines.push(external_node_id_material("event.payload.node", &input.node));
            lines.push(format!(
                "event.payload.bytes={}",
                external_hex_bytes(&input.payload)
            ));
        }
        ScheduledEventPayload::IoCompletion(completion) => {
            lines.push(String::from("event.payload=io-completion"));
            lines.push(external_scheduler_node_material(
                "event.payload.sub_node",
                &completion.sub_node,
            ));
            lines.push(external_node_id_material(
                "event.payload.target",
                &completion.target,
            ));
            lines.push(format!(
                "event.payload.delivery_tick={}",
                completion.delivery_tick.ticks
            ));
            lines.push(format!(
                "event.payload.bytes={}",
                external_hex_bytes(&completion.payload)
            ));
        }
        ScheduledEventPayload::Control(operation) => {
            lines.push(String::from("event.payload=control"));
            lines.push(format!(
                "event.payload.control.sequence={}",
                operation.sequence
            ));
            lines.push(external_control_operation_kind_material(
                "event.payload.control.kind",
                &operation.kind,
            ));
        }
    }
    lines.join("\n")
}

pub(in crate::trigger) fn external_decision_material(decision: &Decision) -> String {
    use Decision as D;

    let mut lines = Vec::new();
    match decision {
        D::DeliveryOrder(order) => {
            lines.push(String::from("decision=delivery-order"));
            lines.push(format!("decision.at_ticks={}", order.at.ticks));
            lines.push(format!("decision.events={}", order.order.len()));
            for (index, event) in order.order.iter().enumerate() {
                lines.push(external_event_key_material(
                    &format!("decision.event.{index}"),
                    event,
                ));
            }
        }
        D::RngDraw(draw) => {
            lines.push(String::from("decision=rng-draw"));
            lines.push(external_rng_stream_material(
                "decision.stream",
                &draw.stream,
            ));
            lines.push(format!("decision.{}", draw.address.canonical_material()));
            lines.push(format!("decision.value={}", draw.value));
        }
        D::Override(override_decision) => {
            lines.push(String::from("decision=override"));
            lines.push(external_string_material(
                "decision.point",
                &override_decision.point.key,
            ));
            lines.push(external_string_material(
                "decision.choice",
                &override_decision.choice.name,
            ));
        }
        D::Preemption(preemption) => {
            lines.push(String::from("decision=preemption"));
            lines.push(external_node_id_material("decision.node", &preemption.node));
            lines.push(format!("decision.at_tick={}", preemption.at.ticks));
            lines.push(external_preemption_kind_material(
                "decision.preemption",
                &preemption.kind,
            ));
        }
        D::Selection(selection) => {
            lines.push(String::from("decision=campaign-selection"));
            lines.push(format!(
                "decision.canonical_selection={}",
                external_hex_bytes(selection.canonical_bytes())
            ));
        }
    }
    lines.join("\n")
}

pub(in crate::trigger) fn external_observable_event_payload_material(
    observable: &ObservableEventPayload,
) -> String {
    let mut lines = Vec::new();
    match observable {
        ObservableEventPayload::NetworkDelivered { link, payload } => {
            lines.push(String::from("observable=network-delivered"));
            lines.push(external_optional_link_material("observable.link", link));
            lines.push(format!(
                "observable.payload_bytes={}",
                external_hex_bytes(payload)
            ));
        }
        ObservableEventPayload::ConsoleOutput { node, bytes } => {
            lines.push(String::from("observable=console-output"));
            lines.push(external_node_id_material("observable.node", node));
            lines.push(format!("observable.bytes={}", external_hex_bytes(bytes)));
        }
        ObservableEventPayload::CoverageBlock {
            execution_icount,
            node,
            guest_pc,
            block_len,
        } => {
            lines.push(String::from("observable=coverage-block"));
            lines.push(format!(
                "observable.execution_icount={}",
                execution_icount.retired
            ));
            lines.push(external_node_id_material("observable.node", node));
            lines.push(format!("observable.guest_pc={guest_pc}"));
            lines.push(format!("observable.block_len={block_len}"));
        }
        ObservableEventPayload::CoverageMarker {
            retired_icount,
            node,
            marker,
        } => {
            lines.push(String::from("observable=coverage-marker"));
            lines.push(format!(
                "observable.retired_icount={}",
                retired_icount.retired
            ));
            lines.push(external_node_id_material("observable.node", node));
            lines.push(external_marker_id_material("observable.marker", marker));
        }
        ObservableEventPayload::MemorySample {
            sample_icount,
            node,
            place,
            value,
        } => {
            lines.push(String::from("observable=memory-sample"));
            lines.push(format!(
                "observable.sample_icount={}",
                sample_icount.retired
            ));
            lines.push(external_node_id_material("observable.node", node));
            lines.push(external_resolved_mem_place_material(
                "observable.place",
                place,
            ));
            lines.push(format!("observable.value={value}"));
        }
        ObservableEventPayload::IoCompletion {
            node,
            kind,
            payload,
        } => {
            lines.push(String::from("observable=io-completion"));
            lines.push(external_node_id_material("observable.node", node));
            lines.push(format!(
                "observable.kind={}",
                external_io_event_kind_label(*kind)
            ));
            lines.push(format!(
                "observable.payload_bytes={}",
                external_hex_bytes(payload)
            ));
        }
        ObservableEventPayload::NodeState { node, state } => {
            lines.push(String::from("observable=node-state"));
            lines.push(external_node_id_material("observable.node", node));
            lines.push(format!(
                "observable.state={}",
                external_node_lifecycle_label(*state)
            ));
        }
        ObservableEventPayload::AssertionStateChanged { name, state } => {
            lines.push(String::from("observable=assertion-state-changed"));
            lines.push(external_assertion_id_material("observable.assertion", name));
            lines.push(format!(
                "observable.state={}",
                external_assertion_phase_label(*state)
            ));
        }
        ObservableEventPayload::AssertionEvaluated {
            name,
            flavor,
            condition,
            message,
            details,
        } => {
            lines.push(String::from("observable=assertion-evaluated"));
            lines.push(external_assertion_id_material("observable.assertion", name));
            lines.push(format!(
                "observable.flavor={}",
                external_assertion_quantifier_label(*flavor)
            ));
            lines.push(format!("observable.condition={condition}"));
            lines.push(external_string_material("observable.message", message));
            lines.push(format!("observable.details={}", details.len()));
            for (index, detail) in details.iter().enumerate() {
                lines.push(external_string_material(
                    &format!("observable.detail.{index}.key"),
                    &detail.key,
                ));
                lines.push(external_string_material(
                    &format!("observable.detail.{index}.value"),
                    &detail.value,
                ));
            }
        }
        ObservableEventPayload::AssertionProximity {
            assertion,
            quantifier,
            distance,
            node,
        } => {
            lines.push(String::from("observable=assertion-proximity"));
            lines.push(external_assertion_id_material(
                "observable.assertion",
                assertion,
            ));
            lines.push(format!(
                "observable.quantifier={}",
                external_assertion_quantifier_label(*quantifier)
            ));
            lines.push(format!("observable.distance={distance}"));
            lines.push(external_optional_node_id_material("observable.node", node));
        }
        ObservableEventPayload::GuestMarker {
            retired_icount,
            node,
            marker,
        } => {
            lines.push(String::from("observable=guest-marker"));
            lines.push(format!(
                "observable.retired_icount={}",
                retired_icount.retired
            ));
            lines.push(external_node_id_material("observable.node", node));
            lines.push(external_marker_id_material("observable.marker", marker));
        }
        ObservableEventPayload::GuestMeasurement {
            retired_icount,
            node,
            event,
        } => {
            lines.push(format!(
                "observable.retired_icount={}",
                retired_icount.retired
            ));
            lines.push(external_node_id_material("observable.node", node));
            match event {
                GuestMeasurementEvent::Begin {
                    measurement,
                    instance,
                } => {
                    lines.push(String::from("observable=guest-measurement-begin"));
                    lines.push(external_string_material(
                        "observable.measurement",
                        measurement,
                    ));
                    lines.push(external_string_material("observable.instance", instance));
                }
                GuestMeasurementEvent::Sample {
                    measurement,
                    instance,
                    metric,
                    value,
                } => {
                    lines.push(String::from("observable=guest-metric-sample"));
                    lines.push(external_string_material(
                        "observable.measurement",
                        measurement,
                    ));
                    lines.push(external_string_material("observable.instance", instance));
                    lines.push(external_string_material("observable.metric", metric));
                    lines.extend(external_guest_measurement_value_material(
                        "observable.value",
                        value,
                    ));
                }
                GuestMeasurementEvent::End {
                    measurement,
                    instance,
                } => {
                    lines.push(String::from("observable=guest-measurement-end"));
                    lines.push(external_string_material(
                        "observable.measurement",
                        measurement,
                    ));
                    lines.push(external_string_material("observable.instance", instance));
                }
            }
        }
        ObservableEventPayload::GuestSemanticMarker {
            retired_icount,
            node,
            marker,
            instance,
            details,
        } => {
            lines.push(String::from("observable=guest-semantic-marker"));
            lines.push(format!(
                "observable.retired_icount={}",
                retired_icount.retired
            ));
            lines.push(external_node_id_material("observable.node", node));
            lines.push(external_string_material("observable.marker", marker));
            lines.push(external_string_material("observable.instance", instance));
            lines.push(format!("observable.details={}", details.len()));
            for (index, detail) in details.iter().enumerate() {
                lines.push(external_string_material(
                    &format!("observable.detail.{index}.key"),
                    &detail.key,
                ));
                lines.extend(external_guest_measurement_value_material(
                    &format!("observable.detail.{index}.value"),
                    &detail.value,
                ));
            }
        }
        ObservableEventPayload::GuestAssertionMarker {
            retired_icount,
            node,
            marker,
        } => {
            lines.push(String::from("observable=guest-assertion-marker"));
            lines.push(format!(
                "observable.retired_icount={}",
                retired_icount.retired
            ));
            lines.push(external_node_id_material("observable.node", node));
            lines.push(external_assertion_id_material(
                "observable.marker.id",
                &marker.id,
            ));
            lines.push(external_string_material(
                "observable.marker.message",
                &marker.message,
            ));
            lines.push(format!(
                "observable.marker.kind={}",
                external_guest_assertion_kind_label(marker.kind)
            ));
            lines.push(format!("observable.marker.condition={}", marker.condition));
            lines.push(format!("observable.marker.must_hit={}", marker.must_hit));
            lines.push(format!(
                "observable.marker.details={}",
                marker.details.len()
            ));
            for (index, detail) in marker.details.iter().enumerate() {
                lines.push(external_string_material(
                    &format!("observable.marker.detail.{index}.key"),
                    &detail.key,
                ));
                lines.push(external_string_material(
                    &format!("observable.marker.detail.{index}.value"),
                    &detail.value,
                ));
            }
            lines.push(external_string_material(
                "observable.marker.location",
                &marker.location,
            ));
        }
    }
    lines.join("\n")
}

fn external_guest_measurement_value_material(
    prefix: &str,
    value: &GuestMeasurementValue,
) -> Vec<String> {
    let mut lines = Vec::new();
    match value {
        GuestMeasurementValue::Signed(value) => {
            lines.push(format!("{prefix}.kind=signed"));
            lines.push(format!("{prefix}.value={value}"));
        }
        GuestMeasurementValue::Unsigned(value) => {
            lines.push(format!("{prefix}.kind=unsigned"));
            lines.push(format!("{prefix}.value={value}"));
        }
        GuestMeasurementValue::Rational(value) => {
            lines.push(format!("{prefix}.kind=rational"));
            lines.push(format!("{prefix}.negative={}", value.negative));
            lines.push(format!("{prefix}.numerator={}", value.numerator));
            lines.push(format!("{prefix}.denominator={}", value.denominator));
        }
        GuestMeasurementValue::Boolean(value) => {
            lines.push(format!("{prefix}.kind=boolean"));
            lines.push(format!("{prefix}.value={value}"));
        }
        GuestMeasurementValue::Enumerated(value) => {
            lines.push(format!("{prefix}.kind=enumerated"));
            lines.push(external_string_material(&format!("{prefix}.value"), value));
        }
        GuestMeasurementValue::SignedVector(values) => {
            lines.push(format!("{prefix}.kind=signed-vector"));
            lines.push(format!("{prefix}.elements={}", values.len()));
            lines.extend(
                values
                    .iter()
                    .enumerate()
                    .map(|(index, value)| format!("{prefix}.element.{index}={value}")),
            );
        }
        GuestMeasurementValue::UnsignedVector(values) => {
            lines.push(format!("{prefix}.kind=unsigned-vector"));
            lines.push(format!("{prefix}.elements={}", values.len()));
            lines.extend(
                values
                    .iter()
                    .enumerate()
                    .map(|(index, value)| format!("{prefix}.element.{index}={value}")),
            );
        }
    }
    lines
}
