//! Structured event-payload builders for scheduler, decision, and observable events.

use super::*;

pub(in crate::scheduler) fn event_payload_from_scheduler_payload(
    payload: &SchedulerEventLogPayload,
) -> EventPayload {
    match payload {
        SchedulerEventLogPayload::ResolvedHappening(event) => {
            resolved_happening_event_payload(event)
        }
        SchedulerEventLogPayload::Decision(decision) => decision_event_payload(decision),
        SchedulerEventLogPayload::Observable(observable) => observable_event_payload(observable),
        SchedulerEventLogPayload::EvaluationBoundary(kind) => {
            let mut attributes = BTreeMap::new();
            attributes.insert(
                String::from("boundary"),
                EventAttributeValue::String(evaluation_boundary_kind_label(*kind).to_owned()),
            );
            EventPayload::new("evaluation_boundary", attributes)
        }
        SchedulerEventLogPayload::TriggerFired(firing) => {
            let mut attributes = BTreeMap::new();
            attributes.insert(
                String::from("event"),
                EventAttributeValue::Event(firing.event().clone()),
            );
            attributes.insert(
                String::from("condition"),
                EventAttributeValue::String(firing.condition_summary().to_owned()),
            );
            attributes.insert(
                String::from("at"),
                EventAttributeValue::VirtualTime(firing.at()),
            );
            attributes.insert(
                String::from("action"),
                EventAttributeValue::String(trigger_action_kind_label(firing.action()).to_owned()),
            );
            EventPayload::new("trigger_fired", attributes)
        }
        SchedulerEventLogPayload::TriggerActionApplied(application) => {
            trigger_action_application_event_payload(application)
        }
        SchedulerEventLogPayload::FaultObservation(observation) => {
            fault_observation_event_payload(observation)
        }
        SchedulerEventLogPayload::Diagnostic(diagnostic) => diagnostic.event_payload(),
    }
}

pub(in crate::scheduler) fn resolved_happening_event_payload(
    event: &ScheduledEvent,
) -> EventPayload {
    let mut attributes = BTreeMap::new();
    attributes.insert(
        String::from("virtual_time"),
        EventAttributeValue::VirtualTime(event.key.virtual_time()),
    );
    attributes.insert(
        String::from("consumer"),
        EventAttributeValue::Node(event.key.consumer().node.clone()),
    );
    attributes.insert(
        String::from("producer"),
        EventAttributeValue::Node(event.key.producer().node.clone()),
    );
    attributes.insert(
        String::from("sequence"),
        EventAttributeValue::U64(event.key.sequence()),
    );
    match &event.payload {
        ScheduledEventPayload::BackendInput(input) => {
            attributes.insert(
                String::from("node"),
                EventAttributeValue::Node(input.node.clone()),
            );
            attributes.insert(
                String::from("payload"),
                EventAttributeValue::Bytes(input.payload.clone()),
            );
            EventPayload::new("backend_input", attributes)
        }
        ScheduledEventPayload::IoCompletion(completion) => {
            attributes.insert(
                String::from("node"),
                EventAttributeValue::Node(completion.target.clone()),
            );
            attributes.insert(
                String::from("delivery_tick"),
                EventAttributeValue::VirtualTime(VirtualTime {
                    ticks: completion.delivery_tick.ticks,
                }),
            );
            attributes.insert(
                String::from("payload"),
                EventAttributeValue::Bytes(completion.payload.clone()),
            );
            attributes.insert(
                String::from("source_delivery_tick"),
                EventAttributeValue::U64(completion.source_delivery.delivery_icount),
            );
            attributes.insert(
                String::from("source_node"),
                EventAttributeValue::U64(u64::from(completion.source_delivery.src_node)),
            );
            attributes.insert(
                String::from("source_sequence"),
                EventAttributeValue::U64(u64::from(completion.source_delivery.seq)),
            );
            EventPayload::new("io_completion", attributes)
        }
        ScheduledEventPayload::Control(operation) => {
            attributes.insert(
                String::from("command_id"),
                EventAttributeValue::U64(operation.sequence),
            );
            attributes.insert(
                String::from("command"),
                EventAttributeValue::String(
                    control_operation_kind_label(&operation.kind).to_owned(),
                ),
            );
            EventPayload::new("control", attributes)
        }
    }
}

/// Adds a draw's address to its `rng_draw` event attributes.
fn insert_rng_draw_address_attributes(
    attributes: &mut BTreeMap<String, EventAttributeValue>,
    address: crate::RngDrawAddress,
) {
    match address {
        crate::RngDrawAddress::Ordinal { ordinal } => {
            attributes.insert(
                String::from("address"),
                EventAttributeValue::String(String::from("ordinal")),
            );
            attributes.insert(String::from("ordinal"), EventAttributeValue::U64(ordinal));
        }
        crate::RngDrawAddress::LinkFrame {
            direction,
            producer_sequence,
            role,
        } => {
            attributes.insert(
                String::from("address"),
                EventAttributeValue::String(String::from("link-frame")),
            );
            attributes.insert(
                String::from("direction"),
                EventAttributeValue::String(String::from(direction.label())),
            );
            attributes.insert(
                String::from("producer_sequence"),
                EventAttributeValue::U64(producer_sequence),
            );
            attributes.insert(String::from("role"), EventAttributeValue::U64(role));
        }
    }
}

pub(in crate::scheduler) fn decision_event_payload(decision: &Decision) -> EventPayload {
    let mut attributes = BTreeMap::new();
    match decision {
        Decision::DeliveryOrder(order) => {
            attributes.insert(
                String::from("at"),
                EventAttributeValue::VirtualTime(order.at),
            );
            attributes.insert(
                String::from("events"),
                EventAttributeValue::U64(order.order.len() as u64),
            );
            EventPayload::new("delivery_order", attributes)
        }
        Decision::RngDraw(draw) => {
            attributes.insert(
                String::from("stream_domain"),
                EventAttributeValue::String(draw.stream.domain.clone()),
            );
            attributes.insert(
                String::from("stream_name"),
                EventAttributeValue::String(draw.stream.name.clone()),
            );
            insert_rng_draw_address_attributes(&mut attributes, draw.address);
            attributes.insert(String::from("value"), EventAttributeValue::U64(draw.value));
            EventPayload::new("rng_draw", attributes)
        }
        Decision::Override(override_decision) => {
            attributes.insert(
                String::from("point"),
                EventAttributeValue::String(override_decision.point.key.clone()),
            );
            attributes.insert(
                String::from("choice"),
                EventAttributeValue::String(override_decision.choice.name.clone()),
            );
            EventPayload::new("override", attributes)
        }
        Decision::Preemption(preemption) => {
            attributes.insert(
                String::from("node"),
                EventAttributeValue::Node(preemption.node.clone()),
            );
            attributes.insert(
                String::from("at"),
                EventAttributeValue::VirtualTime(VirtualTime {
                    ticks: preemption.at.ticks,
                }),
            );
            attributes.insert(
                String::from("kind"),
                EventAttributeValue::String(preemption_kind_label(&preemption.kind).to_owned()),
            );
            EventPayload::new("preemption", attributes)
        }
        Decision::Selection(selection) => {
            attributes.insert(
                String::from("canonical_selection"),
                EventAttributeValue::Bytes(selection.canonical_bytes().to_vec()),
            );
            EventPayload::new("campaign_selection", attributes)
        }
    }
}

pub(in crate::scheduler) fn observable_event_payload(
    observable: &ObservableEventPayload,
) -> EventPayload {
    let mut attributes = BTreeMap::new();
    match observable {
        ObservableEventPayload::NetworkDelivered { link, payload } => {
            if let Some(link) = link {
                attributes.insert(
                    String::from("link"),
                    EventAttributeValue::String(link.name.clone()),
                );
            }
            attributes.insert(
                String::from("payload"),
                EventAttributeValue::Bytes(payload.clone()),
            );
            EventPayload::new("network_delivered", attributes)
        }
        ObservableEventPayload::ConsoleOutput { node, bytes } => {
            attributes.insert(
                String::from("node"),
                EventAttributeValue::Node(node.clone()),
            );
            attributes.insert(
                String::from("bytes"),
                EventAttributeValue::Bytes(bytes.clone()),
            );
            EventPayload::new("console_output", attributes)
        }
        ObservableEventPayload::CoverageBlock {
            execution_icount,
            node,
            guest_pc,
            block_len,
        } => {
            attributes.insert(
                String::from("kind"),
                EventAttributeValue::String(String::from("basic_block")),
            );
            attributes.insert(
                String::from("node"),
                EventAttributeValue::Node(node.clone()),
            );
            attributes.insert(
                String::from("execution_icount"),
                EventAttributeValue::Icount(*execution_icount),
            );
            attributes.insert(
                String::from("guest_pc"),
                EventAttributeValue::U64(*guest_pc),
            );
            attributes.insert(
                String::from("block_len"),
                EventAttributeValue::U64(u64::from(*block_len)),
            );
            attributes.insert(
                String::from("block"),
                EventAttributeValue::String(format!("{guest_pc:#x}+{block_len:#x}")),
            );
            EventPayload::new("coverage", attributes)
        }
        ObservableEventPayload::CoverageMarker {
            retired_icount,
            node,
            marker,
        } => {
            attributes.insert(
                String::from("kind"),
                EventAttributeValue::String(String::from("named")),
            );
            attributes.insert(
                String::from("node"),
                EventAttributeValue::Node(node.clone()),
            );
            attributes.insert(
                String::from("retired_icount"),
                EventAttributeValue::Icount(*retired_icount),
            );
            attributes.insert(
                String::from("id"),
                EventAttributeValue::String(marker.name.clone()),
            );
            EventPayload::new("coverage", attributes)
        }
        ObservableEventPayload::AssertionProximity {
            assertion,
            quantifier,
            distance,
            node,
        } => {
            attributes.insert(
                String::from("id"),
                EventAttributeValue::String(assertion.name.clone()),
            );
            attributes.insert(
                String::from("quantifier"),
                EventAttributeValue::String(
                    assertion_quantifier_kind_label(*quantifier).to_owned(),
                ),
            );
            attributes.insert(
                String::from("distance"),
                EventAttributeValue::U128(*distance),
            );
            if let Some(node) = node {
                attributes.insert(
                    String::from("node"),
                    EventAttributeValue::Node(node.clone()),
                );
            }
            EventPayload::new("assertion_proximity", attributes)
        }
        ObservableEventPayload::MemorySample {
            sample_icount,
            node,
            place,
            value,
        } => {
            attributes.insert(
                String::from("node"),
                EventAttributeValue::Node(node.clone()),
            );
            attributes.insert(
                String::from("sample_icount"),
                EventAttributeValue::Icount(*sample_icount),
            );
            attributes.insert(
                String::from("place"),
                EventAttributeValue::String(format!("{place:?}")),
            );
            attributes.insert(String::from("value"), EventAttributeValue::U64(*value));
            EventPayload::new("memory_sample", attributes)
        }
        ObservableEventPayload::IoCompletion {
            node,
            kind,
            payload,
        } => {
            attributes.insert(
                String::from("node"),
                EventAttributeValue::Node(node.clone()),
            );
            attributes.insert(
                String::from("kind"),
                EventAttributeValue::String(format!("{kind:?}")),
            );
            attributes.insert(
                String::from("payload"),
                EventAttributeValue::Bytes(payload.clone()),
            );
            EventPayload::new("observed_io_completion", attributes)
        }
        ObservableEventPayload::NodeState { node, state } => {
            attributes.insert(
                String::from("node"),
                EventAttributeValue::Node(node.clone()),
            );
            attributes.insert(
                String::from("state"),
                EventAttributeValue::String(format!("{state:?}")),
            );
            EventPayload::new("node_state", attributes)
        }
        ObservableEventPayload::AssertionStateChanged { name, state } => {
            attributes.insert(
                String::from("id"),
                EventAttributeValue::String(name.name.clone()),
            );
            attributes.insert(
                String::from("new_state"),
                EventAttributeValue::String(format!("{state:?}")),
            );
            EventPayload::new("assertion_state_changed", attributes)
        }
        ObservableEventPayload::AssertionEvaluated {
            name,
            flavor,
            condition,
            message,
            details,
        } => {
            attributes.insert(
                String::from("id"),
                EventAttributeValue::String(name.name.clone()),
            );
            attributes.insert(
                String::from("flavor"),
                EventAttributeValue::String(format!("{flavor:?}")),
            );
            attributes.insert(
                String::from("condition"),
                EventAttributeValue::Bool(*condition),
            );
            attributes.insert(
                String::from("message"),
                EventAttributeValue::String(message.clone()),
            );
            insert_guest_assertion_details(&mut attributes, details);
            EventPayload::new("assertion_evaluated", attributes)
        }
        ObservableEventPayload::GuestMarker {
            retired_icount,
            node,
            marker,
        } => {
            attributes.insert(
                String::from("marker_kind"),
                EventAttributeValue::String(String::from("event")),
            );
            attributes.insert(
                String::from("node"),
                EventAttributeValue::Node(node.clone()),
            );
            attributes.insert(
                String::from("marker"),
                EventAttributeValue::String(marker.name.clone()),
            );
            attributes.insert(
                String::from("retired_icount"),
                EventAttributeValue::Icount(*retired_icount),
            );
            EventPayload::new("guest_marker", attributes)
        }
        ObservableEventPayload::GuestMeasurement {
            retired_icount,
            node,
            event,
        } => {
            attributes.insert(
                String::from("node"),
                EventAttributeValue::Node(node.clone()),
            );
            attributes.insert(
                String::from("retired_icount"),
                EventAttributeValue::Icount(*retired_icount),
            );
            match event {
                GuestMeasurementEvent::Begin {
                    measurement,
                    instance,
                } => {
                    insert_guest_measurement_basis(&mut attributes, measurement, instance);
                    EventPayload::new("guest_measurement_begin", attributes)
                }
                GuestMeasurementEvent::Sample {
                    measurement,
                    instance,
                    metric,
                    value,
                } => {
                    insert_guest_measurement_basis(&mut attributes, measurement, instance);
                    attributes.insert(
                        String::from("metric"),
                        EventAttributeValue::String(metric.clone()),
                    );
                    insert_guest_measurement_value(&mut attributes, "value", value);
                    EventPayload::new("guest_metric_sample", attributes)
                }
                GuestMeasurementEvent::End {
                    measurement,
                    instance,
                } => {
                    insert_guest_measurement_basis(&mut attributes, measurement, instance);
                    EventPayload::new("guest_measurement_end", attributes)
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
            attributes.insert(
                String::from("node"),
                EventAttributeValue::Node(node.clone()),
            );
            attributes.insert(
                String::from("retired_icount"),
                EventAttributeValue::Icount(*retired_icount),
            );
            attributes.insert(
                String::from("marker"),
                EventAttributeValue::String(marker.clone()),
            );
            attributes.insert(
                String::from("instance"),
                EventAttributeValue::String(instance.clone()),
            );
            attributes.insert(
                String::from("details_len"),
                EventAttributeValue::U64(u64::try_from(details.len()).unwrap_or(u64::MAX)),
            );
            for (index, detail) in details.iter().enumerate() {
                attributes.insert(
                    format!("detail.{index}.key"),
                    EventAttributeValue::String(detail.key.clone()),
                );
                insert_guest_measurement_value(
                    &mut attributes,
                    &format!("detail.{index}.value"),
                    &detail.value,
                );
            }
            EventPayload::new("guest_semantic_marker", attributes)
        }
        ObservableEventPayload::GuestAssertionMarker {
            retired_icount,
            node,
            marker,
        } => {
            attributes.insert(
                String::from("marker_kind"),
                EventAttributeValue::String(String::from("assert")),
            );
            attributes.insert(
                String::from("node"),
                EventAttributeValue::Node(node.clone()),
            );
            attributes.insert(
                String::from("retired_icount"),
                EventAttributeValue::Icount(*retired_icount),
            );
            attributes.insert(
                String::from("assertion"),
                EventAttributeValue::String(marker.id.name.clone()),
            );
            attributes.insert(
                String::from("flavor"),
                EventAttributeValue::String(format!("{:?}", marker.kind)),
            );
            attributes.insert(
                String::from("condition"),
                EventAttributeValue::Bool(marker.condition),
            );
            attributes.insert(
                String::from("must_hit"),
                EventAttributeValue::Bool(marker.must_hit),
            );
            attributes.insert(
                String::from("message"),
                EventAttributeValue::String(marker.message.clone()),
            );
            attributes.insert(
                String::from("location"),
                EventAttributeValue::String(marker.location.clone()),
            );
            insert_guest_assertion_details(&mut attributes, &marker.details);
            EventPayload::new("guest_marker", attributes)
        }
    }
}

fn insert_guest_measurement_basis(
    attributes: &mut BTreeMap<String, EventAttributeValue>,
    measurement: &str,
    instance: &str,
) {
    attributes.insert(
        String::from("measurement"),
        EventAttributeValue::String(measurement.to_owned()),
    );
    attributes.insert(
        String::from("instance"),
        EventAttributeValue::String(instance.to_owned()),
    );
}

fn insert_guest_measurement_value(
    attributes: &mut BTreeMap<String, EventAttributeValue>,
    prefix: &str,
    value: &GuestMeasurementValue,
) {
    let (kind, elements) = match value {
        GuestMeasurementValue::Signed(value) => {
            attributes.insert(
                format!("{prefix}.signed"),
                EventAttributeValue::String(value.to_string()),
            );
            ("signed", None)
        }
        GuestMeasurementValue::Unsigned(value) => {
            attributes.insert(
                format!("{prefix}.unsigned"),
                EventAttributeValue::U64(*value),
            );
            ("unsigned", None)
        }
        GuestMeasurementValue::Rational(value) => {
            attributes.insert(
                format!("{prefix}.negative"),
                EventAttributeValue::Bool(value.negative),
            );
            attributes.insert(
                format!("{prefix}.numerator"),
                EventAttributeValue::U128(value.numerator),
            );
            attributes.insert(
                format!("{prefix}.denominator"),
                EventAttributeValue::U128(value.denominator),
            );
            ("rational", None)
        }
        GuestMeasurementValue::Boolean(value) => {
            attributes.insert(
                format!("{prefix}.boolean"),
                EventAttributeValue::Bool(*value),
            );
            ("boolean", None)
        }
        GuestMeasurementValue::Enumerated(value) => {
            attributes.insert(
                format!("{prefix}.enumerated"),
                EventAttributeValue::String(value.clone()),
            );
            ("enumerated", None)
        }
        GuestMeasurementValue::SignedVector(values) => {
            for (index, value) in values.iter().enumerate() {
                attributes.insert(
                    format!("{prefix}.element.{index}"),
                    EventAttributeValue::String(value.to_string()),
                );
            }
            ("signed_vector", Some(values.len()))
        }
        GuestMeasurementValue::UnsignedVector(values) => {
            for (index, value) in values.iter().enumerate() {
                attributes.insert(
                    format!("{prefix}.element.{index}"),
                    EventAttributeValue::U64(*value),
                );
            }
            ("unsigned_vector", Some(values.len()))
        }
    };
    attributes.insert(
        format!("{prefix}.kind"),
        EventAttributeValue::String(kind.to_owned()),
    );
    if let Some(elements) = elements {
        attributes.insert(
            format!("{prefix}.elements"),
            EventAttributeValue::U64(u64::try_from(elements).unwrap_or(u64::MAX)),
        );
    }
}

pub(in crate::scheduler) fn insert_guest_assertion_details(
    attributes: &mut BTreeMap<String, EventAttributeValue>,
    details: &[crate::trigger::GuestAssertionDetail],
) {
    let details_len = u64::try_from(details.len()).unwrap_or(u64::MAX);
    attributes.insert(
        String::from("details_len"),
        EventAttributeValue::U64(details_len),
    );
    for (index, detail) in details.iter().enumerate() {
        attributes.insert(
            format!("detail.{index}.key"),
            EventAttributeValue::String(detail.key.clone()),
        );
        attributes.insert(
            format!("detail.{index}.value"),
            EventAttributeValue::String(detail.value.clone()),
        );
    }
}

pub(in crate::scheduler) fn trigger_action_application_event_payload(
    application: &TriggerActionApplication,
) -> EventPayload {
    if let Action::Log { level, message } = &application.action {
        let mut details = BTreeMap::new();
        details.insert(
            String::from("event"),
            EventAttributeValue::Event(application.event.clone()),
        );
        details.insert(
            String::from("level"),
            EventAttributeValue::Level(event_level_from_trigger_log(*level)),
        );
        details.insert(
            String::from("message"),
            EventAttributeValue::String(message.clone()),
        );
        return EventPayload::diagnostic("trigger.log", details);
    }

    let mut attributes = BTreeMap::new();
    attributes.insert(
        String::from("event"),
        EventAttributeValue::Event(application.event.clone()),
    );
    attributes.insert(
        String::from("at"),
        EventAttributeValue::VirtualTime(application.at),
    );
    attributes.insert(
        String::from("sequence"),
        EventAttributeValue::U64(application.sequence),
    );
    attributes.insert(
        String::from("action"),
        EventAttributeValue::String(trigger_action_kind_label(&application.action).to_owned()),
    );
    EventPayload::new("trigger_action_applied", attributes)
}
