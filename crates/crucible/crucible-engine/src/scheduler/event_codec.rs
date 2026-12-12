//! Event-log hashing, entry construction, payload encoding, and binary segment codecs.

use super::*;

mod metadata;
mod payloads;
mod segment;
mod triggers;

pub(super) use metadata::*;
pub(super) use payloads::*;
pub(super) use segment::*;
pub(super) use triggers::*;

pub(crate) fn scheduler_event_log_segment_bytes(
    previous_prefix: ContentHash,
    entries: &[SchedulerEventLogEntry],
) -> Vec<u8> {
    let bytes = scheduler_event_log_segment_material(previous_prefix, entries).encode();
    debug_assert!(
        decode_scheduler_event_log_segment(&bytes)
            .map(|decoded| decoded.encode() == bytes)
            .unwrap_or(false)
    );
    bytes
}

pub(crate) fn scheduler_event_log_empty_prefix() -> ContentHash {
    ContentHash::from_canonical_material("crucible.scheduler.event-log.prefix.v2", "empty=true")
}

pub(crate) fn scheduler_event_log_prefix_for_resume(offset: EventLogOffset) -> ContentHash {
    match offset.appended_segment {
        Some(appended_segment) => scheduler_event_log_prefix_after_append(
            offset.prefix,
            appended_segment,
            offset.bytes,
            offset.events,
        ),
        None => offset.prefix,
    }
}

pub(super) fn scheduler_event_log_prefix_after_append(
    previous_prefix: ContentHash,
    appended_segment: ContentHash,
    bytes: u64,
    events: u64,
) -> ContentHash {
    let prefix_material = format!(
        "previous_prefix={}\nappended_segment={}\nbytes={bytes}\nevents={events}",
        previous_prefix.to_hex(),
        appended_segment.to_hex(),
    );
    ContentHash::from_canonical_material("crucible.scheduler.event-log.prefix.v2", &prefix_material)
}

pub(super) fn scheduler_event_log_sequence(
    base: u64,
    offset: usize,
) -> Result<u64, SchedulerError> {
    let offset = u64::try_from(offset).map_err(|_| SchedulerError::BoundaryViolation {
        message: String::from("scheduler event-log entry offset exceeds u64"),
    })?;
    base.checked_add(offset)
        .ok_or_else(|| SchedulerError::BoundaryViolation {
            message: String::from("scheduler event-log sequence overflow"),
        })
}

/// Builds a retained assertion log from a search configuration schedule.
///
/// # Errors
///
/// Returns [`OfflineAssertionCheckError`] when the schedule length cannot be
/// represented as event-log sequence numbers.
pub(crate) fn recorded_assertion_log_from_schedule_for_search(
    schedule: &Schedule,
) -> Result<RecordedAssertionLog, OfflineAssertionCheckError> {
    let mut entries = Vec::with_capacity(schedule.len().saturating_add(1));
    let mut terminal_ticks = 0_u64;
    for (index, decision) in schedule.decisions().iter().enumerate() {
        let sequence = u64::try_from(index)
            .map_err(|_| OfflineAssertionCheckError::PrefixLengthOverflow { prefix_len: index })?;
        let at = search_schedule_decision_event_time(decision, sequence);
        terminal_ticks = terminal_ticks.max(at.ticks);
        entries.push(scheduler_event_log_entry(
            sequence,
            at,
            SchedulerEventLogPayload::Decision(decision.clone()),
        ));
    }

    let boundary_index = entries.len();
    let boundary_sequence = u64::try_from(boundary_index).map_err(|_| {
        OfflineAssertionCheckError::PrefixLengthOverflow {
            prefix_len: boundary_index,
        }
    })?;
    let boundary_ticks = if entries.is_empty() {
        terminal_ticks
    } else {
        terminal_ticks.saturating_add(1)
    };
    entries.push(scheduler_event_log_entry(
        boundary_sequence,
        VirtualTime {
            ticks: boundary_ticks,
        },
        SchedulerEventLogPayload::EvaluationBoundary(SchedulerEvaluationBoundaryKind::Quantum),
    ));

    RecordedAssertionLog::from_segments(vec![entries])
}

pub(super) fn search_schedule_decision_event_time(
    decision: &Decision,
    fallback_sequence: u64,
) -> VirtualTime {
    match decision {
        Decision::DeliveryOrder(order) => order.at,
        Decision::Preemption(preemption) => VirtualTime {
            ticks: preemption.at.ticks,
        },
        Decision::RngDraw(_) | Decision::Override(_) | Decision::Selection(_) => VirtualTime {
            ticks: fallback_sequence,
        },
    }
}

pub(super) fn scheduler_event_log_entry(
    sequence: u64,
    at: VirtualTime,
    payload: SchedulerEventLogPayload,
) -> SchedulerEventLogEntry {
    let event_payload = event_payload_from_scheduler_payload(&payload);
    let class = event_kind_catalog_class_for_entry_construction(&event_payload);
    scheduler_event_log_entry_with_class(sequence, at, class, event_payload, payload)
}

pub(super) fn scheduler_event_log_entry_with_physical_icount(
    sequence: u64,
    at: VirtualTime,
    payload: SchedulerEventLogPayload,
    node: NodeId,
    icount: Icount,
) -> SchedulerEventLogEntry {
    let event_payload = event_payload_from_scheduler_payload(&payload);
    let class = event_kind_catalog_class_for_entry_construction(&event_payload);
    let time = scheduler_event_log_time(at, &payload).with_icount(node, icount);
    scheduler_event_log_entry_with_time(sequence, time, class, event_payload, payload)
}

pub(super) fn scheduler_event_log_entry_with_class(
    sequence: u64,
    at: VirtualTime,
    class: SchedulerEventLogClass,
    event_payload: EventPayload,
    payload: SchedulerEventLogPayload,
) -> SchedulerEventLogEntry {
    let time = scheduler_event_log_time(at, &payload);
    scheduler_event_log_entry_with_time(sequence, time, class, event_payload, payload)
}

pub(super) fn scheduler_event_log_entry_with_time(
    sequence: u64,
    time: EventLogTime,
    class: SchedulerEventLogClass,
    event_payload: EventPayload,
    payload: SchedulerEventLogPayload,
) -> SchedulerEventLogEntry {
    let source = scheduler_event_log_payload_source(&payload);
    let level = scheduler_event_log_payload_level(&payload);
    let content_hash = ContentHash::from_canonical_material(
        "crucible.scheduler.event-log.entry.v5",
        &scheduler_event_log_entry_material(
            sequence,
            &time,
            &source,
            level,
            class,
            &event_payload,
            &payload,
        ),
    );
    SchedulerEventLogEntry {
        inner: Arc::new(SchedulerEventLogEntryInner {
            sequence,
            at: time,
            source,
            level,
            class,
            event_payload,
            payload,
            content_hash,
            provenance: SchedulerEventLogEntryProvenance,
        }),
    }
}

pub(crate) fn scheduler_event_log_entry_with_material(
    sequence: u64,
    at: EventLogTime,
    source: EventSource,
    level: EventLevel,
    class: SchedulerEventLogClass,
    event_payload: EventPayload,
    payload: SchedulerEventLogPayload,
) -> SchedulerEventLogEntry {
    let content_hash = ContentHash::from_canonical_material(
        "crucible.scheduler.event-log.entry.v5",
        &scheduler_event_log_entry_material(
            sequence,
            &at,
            &source,
            level,
            class,
            &event_payload,
            &payload,
        ),
    );
    SchedulerEventLogEntry {
        inner: Arc::new(SchedulerEventLogEntryInner {
            sequence,
            at,
            source,
            level,
            class,
            event_payload,
            payload,
            content_hash,
            provenance: SchedulerEventLogEntryProvenance,
        }),
    }
}

pub(super) fn scheduler_event_log_entry_material(
    sequence: u64,
    at: &EventLogTime,
    source: &EventSource,
    level: EventLevel,
    class: SchedulerEventLogClass,
    event_payload: &EventPayload,
    payload: &SchedulerEventLogPayload,
) -> String {
    let mut lines = Vec::new();
    lines.push(format!("sequence={sequence}"));
    lines.push(format!("at_virtual_time_ticks={}", at.virtual_time.ticks));
    lines.push(format!("at_tick={}", at.stamp.tick.ticks));
    match at.stamp.retired {
        Some(retired) => lines.push(format!("at_raw_retired={}", retired.retired)),
        None => lines.push(String::from("at_raw_retired=none")),
    }
    match &at.stamp.node {
        Some(node) => {
            lines.push(String::from("at_node=some"));
            lines.push(format!("at_node_len={}", node.name.len()));
            lines.push(format!("at_node_name={}", node.name));
        }
        None => lines.push(String::from("at_node=none")),
    }
    lines.push(scheduler_event_log_source_material("source", source));
    lines.push(format!("level={}", event_level_label(level)));
    lines.push(format!("class={}", event_class_label(class)));
    lines.push(event_payload_material("event_payload", event_payload));
    match payload {
        SchedulerEventLogPayload::ResolvedHappening(event) => {
            lines.push(String::from("payload=resolved-happening"));
            lines.push(scheduled_event_material(event));
        }
        SchedulerEventLogPayload::Decision(decision) => {
            lines.push(String::from("payload=decision"));
            lines.push(scheduler_decision_material(decision));
        }
        SchedulerEventLogPayload::Observable(observable) => {
            lines.push(String::from("payload=observable"));
            lines.push(format!("observable={observable:?}"));
        }
        SchedulerEventLogPayload::EvaluationBoundary(kind) => {
            lines.push(String::from("payload=evaluation-boundary"));
            lines.push(format!("kind={kind:?}"));
        }
        SchedulerEventLogPayload::TriggerFired(firing) => {
            lines.push(String::from("payload=trigger_fired"));
            lines.push(trigger_firing_material(firing));
        }
        SchedulerEventLogPayload::TriggerActionApplied(application) => {
            lines.push(String::from("payload=trigger_action_applied"));
            lines.push(trigger_action_application_material(application));
        }
        SchedulerEventLogPayload::FaultObservation(observation) => {
            lines.push(String::from("payload=fault_observation"));
            lines.push(fault_observation_material(observation));
        }
        SchedulerEventLogPayload::Diagnostic(diagnostic) => {
            lines.push(String::from("payload=diagnostic"));
            lines.push(diagnostic_payload_material(diagnostic));
        }
    }
    lines.join("\n")
}

#[cfg(any(debug_assertions, feature = "test-support"))]
pub(crate) fn decode_scheduler_event_log_segment_summary_for_test(
    bytes: &[u8],
) -> Result<
    (
        ContentHash,
        Vec<(u64, String, SchedulerEventLogClass, ContentHash)>,
    ),
    String,
> {
    use SchedulerEventLogSegmentDecodeError as ErrKind;
    match decode_scheduler_event_log_segment(bytes) {
        Ok(seg) => {
            let entries = seg
                .entries
                .into_iter()
                .map(|e| (e.sequence, e.payload_kind, e.class, e.content_hash))
                .collect();
            Ok((seg.previous_prefix, entries))
        }
        Err(err) => Err(match err {
            ErrKind::InvalidMagic => String::from("invalid_magic"),
            ErrKind::UnsupportedVersion { version } => {
                format!("unsupported_version:{version}")
            }
            ErrKind::Truncated { field } => format!("truncated:{field}"),
            ErrKind::InvalidUtf8 { field } => format!("invalid_utf8:{field}"),
            ErrKind::InvalidFlag { field, value } => format!("invalid_flag:{field}:{value}"),
            ErrKind::InvalidLevel { value } => format!("invalid_level:{value}"),
            ErrKind::InvalidClass { value } => format!("invalid_class:{value}"),
            ErrKind::UnknownEventKind { kind } => format!("unknown_event_kind:{kind}"),
            ErrKind::ClassCatalogMismatch { kind } => {
                format!("class_catalog_mismatch:{kind}")
            }
            ErrKind::InvalidBackendInputStamp { sequence } => {
                format!("invalid_backend_input_stamp:{sequence}")
            }
            ErrKind::LengthTooLarge { field, len } => {
                format!("length_too_large:{field}:{len}")
            }
            ErrKind::TrailingBytes { remaining } => format!("trailing_bytes:{remaining}"),
        }),
    }
}
