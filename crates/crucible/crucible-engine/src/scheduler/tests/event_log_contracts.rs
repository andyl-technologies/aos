//! Event-log catalog admission and canonical segment regressions.

use super::*;

#[test]
fn event_log_append_rejects_class_catalog_mismatch() {
    let mut entry = scheduler_event_log_entry(
        0,
        VirtualTime { ticks: 0 },
        SchedulerEventLogPayload::Decision(Decision::RngDraw(RngDecision::ordinal(
            RngStreamId::from_name("class-catalog-mismatch"),
            0,
            17,
        ))),
    );
    Arc::make_mut(&mut entry.inner).class = SchedulerEventLogClass::Observational;

    let error = EventLog::new()
        .append_entries(vec![entry])
        .expect_err("append must reject class/catalog mismatches");

    assert!(matches!(
        error,
        SchedulerError::BoundaryViolation { message }
            if message.contains("class observational does not match catalog class causal")
                && message.contains("payload kind rng_draw")
    ));
}

#[test]
fn event_log_append_rejects_typed_kind_catalog_drift() {
    let mut entry = scheduler_event_log_entry(
        0,
        VirtualTime { ticks: 0 },
        SchedulerEventLogPayload::Decision(Decision::RngDraw(RngDecision::ordinal(
            RngStreamId::from_name("typed-kind-catalog-drift"),
            0,
            23,
        ))),
    );
    let attributes = entry.event_payload().attributes().clone();
    Arc::make_mut(&mut entry.inner).event_payload = EventPayload::new("diagnostic", attributes);

    let error = EventLog::new()
        .append_entries(vec![entry])
        .expect_err("append must reject typed payload kind/catalog drift");

    assert!(matches!(
        error,
        SchedulerError::BoundaryViolation { message }
            if message.contains("class causal does not match catalog class observational")
                && message.contains("payload kind diagnostic")
    ));
}

#[test]
fn event_log_append_rejects_unknown_typed_kind() {
    let mut entry = scheduler_event_log_entry(
        0,
        VirtualTime { ticks: 0 },
        SchedulerEventLogPayload::Decision(Decision::RngDraw(RngDecision::ordinal(
            RngStreamId::from_name("unknown-typed-kind"),
            0,
            31,
        ))),
    );
    let attributes = entry.event_payload().attributes().clone();
    Arc::make_mut(&mut entry.inner).event_payload =
        EventPayload::new("unregistered_kind", attributes);

    let error = EventLog::new()
        .append_entries(vec![entry])
        .expect_err("append must reject unknown typed payload kinds");

    assert!(matches!(
        error,
        SchedulerError::BoundaryViolation { message }
            if message.contains("payload kind unregistered_kind is not in the event-kind catalog")
    ));
}

#[test]
fn event_log_segment_binary_round_trips_to_same_bytes() {
    let previous_prefix = scheduler_event_log_empty_prefix();
    let entry = scheduler_event_log_entry(
        0,
        VirtualTime { ticks: 9 },
        SchedulerEventLogPayload::Decision(Decision::RngDraw(RngDecision::ordinal(
            RngStreamId::from_name("segment-round-trip"),
            0,
            41,
        ))),
    );
    let entries = vec![entry];
    let segment = scheduler_event_log_segment_material(previous_prefix, &entries);
    let bytes = segment.encode();

    let decoded = decode_scheduler_event_log_segment(&bytes)
        .unwrap_or_else(|error| panic!("segment should decode: {error:?}"));

    assert_eq!(decoded, segment);
    assert_eq!(decoded.encode(), bytes);
    assert_eq!(decoded.text_view(), segment.text_view());
    assert!(decoded.text_view().contains("entry.payload.kind=rng_draw"));
    assert!(
        decoded.entries[0]
            .entry_material
            .contains("rng_address=ordinal:0")
    );
}

#[test]
fn event_log_v6_rejects_prior_versions_and_missing_or_wrong_backend_input_stamp() {
    let consumer = SchedulerNodeId {
        node: NodeId {
            name: String::from("consumer"),
        },
        kind: SchedulingNodeKind::Vm,
    };
    let producer = SchedulerNodeId {
        node: NodeId {
            name: String::from("producer"),
        },
        kind: SchedulingNodeKind::Vm,
    };
    let event = ScheduledEvent {
        key: ScheduledEventKey::new(
            SharedTimelineKey {
                virtual_time: SimInstant { ticks: 7 },
                node: consumer.clone(),
                sequence: 1,
            },
            producer,
        ),
        payload: ScheduledEventPayload::BackendInput(BackendInput {
            node: consumer.node.clone(),
            payload: vec![1, 2, 3],
        }),
    };
    let entry = scheduler_event_log_entry_with_physical_icount(
        0,
        VirtualTime { ticks: 7 },
        SchedulerEventLogPayload::ResolvedHappening(event.clone()),
        consumer.node.clone(),
        Icount { retired: 107 },
    );
    let different_counter = scheduler_event_log_entry_with_physical_icount(
        0,
        VirtualTime { ticks: 7 },
        SchedulerEventLogPayload::ResolvedHappening(event),
        consumer.node,
        Icount { retired: 108 },
    );
    assert!(entry.has_valid_content_hash());
    assert!(different_counter.has_valid_content_hash());
    assert_ne!(entry.content_hash(), different_counter.content_hash());

    let material =
        scheduler_event_log_segment_material(scheduler_event_log_empty_prefix(), &[entry]);

    // Version 5 entries recorded RNG draws without their draw address.
    for version in [3_u32, 4, 5] {
        let mut old_version = material.encode();
        old_version[16..20].copy_from_slice(&version.to_le_bytes());
        assert!(matches!(
            decode_scheduler_event_log_segment(&old_version),
            Err(SchedulerEventLogSegmentDecodeError::UnsupportedVersion {
                version: decoded
            }) if decoded == version
        ));
    }

    for stamp_node in [None, Some(String::from("wrong-node"))] {
        let mut malformed = material.clone();
        malformed.entries[0].at_node = stamp_node;
        assert!(matches!(
            decode_scheduler_event_log_segment(&malformed.encode()),
            Err(SchedulerEventLogSegmentDecodeError::InvalidBackendInputStamp { sequence: 0 })
        ));
    }
}

#[test]
fn idle_jump_preserves_exact_tick_and_unchanged_raw_retirement_in_event_stamp() {
    let node = NodeId {
        name: String::from("idle-vm"),
    };
    let scheduler_node = SchedulerNodeId {
        node: node.clone(),
        kind: SchedulingNodeKind::Vm,
    };
    let event = ScheduledEvent {
        key: ScheduledEventKey::new(
            SharedTimelineKey {
                virtual_time: SimInstant { ticks: 1001 },
                node: scheduler_node.clone(),
                sequence: 0,
            },
            scheduler_node,
        ),
        payload: ScheduledEventPayload::BackendInput(BackendInput {
            node: node.clone(),
            payload: vec![1],
        }),
    };
    let entry = scheduler_event_log_entry_with_physical_icount(
        0,
        VirtualTime { ticks: 1001 },
        SchedulerEventLogPayload::ResolvedHappening(event),
        node.clone(),
        Icount { retired: 0 },
    );

    assert_eq!(entry.time().stamp.tick, SimInstant { ticks: 1001 });
    assert_eq!(entry.time().stamp.retired, Some(Icount { retired: 0 }));
    assert_eq!(entry.time().stamp.node, Some(node));

    let material =
        scheduler_event_log_segment_material(scheduler_event_log_empty_prefix(), &[entry]);
    assert_eq!(material.entries[0].at_tick, 1001);
    assert_eq!(material.entries[0].at_raw_retired, Some(0));
    assert_eq!(
        decode_scheduler_event_log_segment(&material.encode()),
        Ok(material)
    );
}
