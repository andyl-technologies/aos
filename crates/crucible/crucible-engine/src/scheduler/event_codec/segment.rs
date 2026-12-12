//! Binary event-log segment codec and canonical decision material encoding.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::scheduler) struct SchedulerEventLogSegmentMaterial {
    pub(in crate::scheduler) previous_prefix: ContentHash,
    pub(in crate::scheduler) entries: Vec<SchedulerEventLogSegmentEntryMaterial>,
}

impl SchedulerEventLogSegmentMaterial {
    pub(in crate::scheduler) fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(EVENT_LOG_SEGMENT_BINARY_MAGIC);
        bytes.extend_from_slice(&EVENT_LOG_SEGMENT_BINARY_VERSION.to_le_bytes());
        bytes.extend_from_slice(&self.previous_prefix.bytes);
        write_u64_le(&mut bytes, self.entries.len() as u64);
        for entry in &self.entries {
            write_u64_le(&mut bytes, entry.sequence);
            write_u64_le(&mut bytes, entry.at_virtual_time_ticks);
            write_u64_le(&mut bytes, entry.at_tick);
            write_optional_u64(&mut bytes, entry.at_raw_retired);
            write_optional_string(&mut bytes, entry.at_node.as_deref());
            write_string(&mut bytes, &entry.source_material);
            bytes.push(event_level_code(entry.level));
            bytes.push(event_class_code(entry.class));
            write_string(&mut bytes, &entry.payload_kind);
            write_u64_le(&mut bytes, entry.payload_attribute_count);
            bytes.extend_from_slice(&entry.content_hash.bytes);
            write_string(&mut bytes, &entry.entry_material);
        }
        bytes
    }

    pub(in crate::scheduler) fn text_view(&self) -> String {
        let mut lines = Vec::new();
        lines.push(String::from(
            "format=crucible.scheduler.event-log.segment-text.v5",
        ));
        lines.push(String::from(
            "canonical_format=crucible.scheduler.event-log.segment.v5",
        ));
        lines.push(format!("schema_version={EVENT_LOG_SEGMENT_BINARY_VERSION}"));
        lines.push(format!("previous_prefix={}", self.previous_prefix.to_hex()));
        lines.push(format!("entries={}", self.entries.len()));
        for entry in &self.entries {
            lines.push(format!("entry.sequence={}", entry.sequence));
            lines.push(format!(
                "entry.at_virtual_time_ticks={}",
                entry.at_virtual_time_ticks
            ));
            lines.push(format!("entry.at_tick={}", entry.at_tick));
            match entry.at_raw_retired {
                Some(retired) => lines.push(format!("entry.at_raw_retired={retired}")),
                None => lines.push(String::from("entry.at_raw_retired=none")),
            }
            match &entry.at_node {
                Some(node) => {
                    lines.push(String::from("entry.at_node=some"));
                    lines.push(format!("entry.at_node_name={node}"));
                }
                None => lines.push(String::from("entry.at_node=none")),
            }
            lines.push(entry.source_material.clone());
            lines.push(format!("entry.level={}", event_level_label(entry.level)));
            lines.push(format!("entry.class={}", event_class_label(entry.class)));
            lines.push(format!("entry.payload.kind={}", entry.payload_kind));
            lines.push(format!(
                "entry.payload.attributes={}",
                entry.payload_attribute_count
            ));
            lines.push(format!("entry.hash={}", entry.content_hash.to_hex()));
            lines.push(format!("entry.bytes={}", entry.entry_material.len()));
            lines.push(String::from("entry.material_begin"));
            lines.push(entry.entry_material.clone());
            lines.push(String::from("entry.material_end"));
        }
        lines.join("\n")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::scheduler) struct SchedulerEventLogSegmentEntryMaterial {
    pub(in crate::scheduler) sequence: u64,
    pub(in crate::scheduler) at_virtual_time_ticks: u64,
    pub(in crate::scheduler) at_tick: u64,
    pub(in crate::scheduler) at_raw_retired: Option<u64>,
    pub(in crate::scheduler) at_node: Option<String>,
    pub(in crate::scheduler) source_material: String,
    pub(in crate::scheduler) level: EventLevel,
    pub(in crate::scheduler) class: SchedulerEventLogClass,
    pub(in crate::scheduler) payload_kind: String,
    pub(in crate::scheduler) payload_attribute_count: u64,
    pub(in crate::scheduler) content_hash: ContentHash,
    pub(in crate::scheduler) entry_material: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::scheduler) enum SchedulerEventLogSegmentDecodeError {
    InvalidMagic,
    UnsupportedVersion { version: u32 },
    Truncated { field: &'static str },
    InvalidUtf8 { field: &'static str },
    InvalidFlag { field: &'static str, value: u8 },
    InvalidLevel { value: u8 },
    InvalidClass { value: u8 },
    UnknownEventKind { kind: String },
    ClassCatalogMismatch { kind: String },
    InvalidBackendInputStamp { sequence: u64 },
    LengthTooLarge { field: &'static str, len: u64 },
    TrailingBytes { remaining: usize },
}

pub(in crate::scheduler) struct SchedulerEventLogSegmentCursor<'a> {
    pub(in crate::scheduler) bytes: &'a [u8],
    pub(in crate::scheduler) offset: usize,
}

impl<'a> SchedulerEventLogSegmentCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn read_exact(
        &mut self,
        field: &'static str,
        len: usize,
    ) -> Result<&'a [u8], SchedulerEventLogSegmentDecodeError> {
        let end = self.offset.checked_add(len).ok_or(
            SchedulerEventLogSegmentDecodeError::LengthTooLarge {
                field,
                len: len as u64,
            },
        )?;
        let Some(slice) = self.bytes.get(self.offset..end) else {
            return Err(SchedulerEventLogSegmentDecodeError::Truncated { field });
        };
        self.offset = end;
        Ok(slice)
    }

    fn read_u8(&mut self, field: &'static str) -> Result<u8, SchedulerEventLogSegmentDecodeError> {
        Ok(self.read_exact(field, 1)?[0])
    }

    fn read_u32_le(
        &mut self,
        field: &'static str,
    ) -> Result<u32, SchedulerEventLogSegmentDecodeError> {
        let mut word = [0; 4];
        word.copy_from_slice(self.read_exact(field, 4)?);
        Ok(u32::from_le_bytes(word))
    }

    fn read_u64_le(
        &mut self,
        field: &'static str,
    ) -> Result<u64, SchedulerEventLogSegmentDecodeError> {
        let mut word = [0; 8];
        word.copy_from_slice(self.read_exact(field, 8)?);
        Ok(u64::from_le_bytes(word))
    }

    fn read_optional_u64(
        &mut self,
        field: &'static str,
    ) -> Result<Option<u64>, SchedulerEventLogSegmentDecodeError> {
        match self.read_u8(field)? {
            EVENT_LOG_SEGMENT_NODE_ABSENT => Ok(None),
            EVENT_LOG_SEGMENT_NODE_PRESENT => self.read_u64_le(field).map(Some),
            value => Err(SchedulerEventLogSegmentDecodeError::InvalidFlag { field, value }),
        }
    }

    fn read_string(
        &mut self,
        field: &'static str,
    ) -> Result<String, SchedulerEventLogSegmentDecodeError> {
        let len = self.read_u64_le(field)?;
        let len = usize::try_from(len)
            .map_err(|_| SchedulerEventLogSegmentDecodeError::LengthTooLarge { field, len })?;
        let bytes = self.read_exact(field, len)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| SchedulerEventLogSegmentDecodeError::InvalidUtf8 { field })
    }

    fn read_optional_string(
        &mut self,
        field: &'static str,
    ) -> Result<Option<String>, SchedulerEventLogSegmentDecodeError> {
        match self.read_u8(field)? {
            EVENT_LOG_SEGMENT_NODE_ABSENT => Ok(None),
            EVENT_LOG_SEGMENT_NODE_PRESENT => Ok(Some(self.read_string(field)?)),
            value => Err(SchedulerEventLogSegmentDecodeError::InvalidFlag { field, value }),
        }
    }

    fn read_content_hash(
        &mut self,
        field: &'static str,
    ) -> Result<ContentHash, SchedulerEventLogSegmentDecodeError> {
        let mut bytes = [0; 32];
        bytes.copy_from_slice(self.read_exact(field, 32)?);
        Ok(ContentHash { bytes })
    }

    fn finish(&self) -> Result<(), SchedulerEventLogSegmentDecodeError> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(SchedulerEventLogSegmentDecodeError::TrailingBytes {
                remaining: self.bytes.len() - self.offset,
            })
        }
    }
}

pub(in crate::scheduler) fn scheduler_event_log_segment_material(
    previous_prefix: ContentHash,
    entries: &[SchedulerEventLogEntry],
) -> SchedulerEventLogSegmentMaterial {
    let entries = entries
        .iter()
        .map(|entry| {
            let entry = entry.inner.as_ref();
            let entry_material = scheduler_event_log_entry_material(
                entry.sequence,
                &entry.at,
                &entry.source,
                entry.level,
                entry.class,
                &entry.event_payload,
                &entry.payload,
            );
            SchedulerEventLogSegmentEntryMaterial {
                sequence: entry.sequence,
                at_virtual_time_ticks: entry.at.virtual_time.ticks,
                at_tick: entry.at.stamp.tick.ticks,
                at_raw_retired: entry.at.stamp.retired.map(|count| count.retired),
                at_node: entry.at.stamp.node.as_ref().map(|node| node.name.clone()),
                source_material: scheduler_event_log_source_material("entry.source", &entry.source),
                level: entry.level,
                class: entry.class,
                payload_kind: entry.event_payload.kind().to_owned(),
                payload_attribute_count: entry.event_payload.attributes().len() as u64,
                content_hash: entry.content_hash,
                entry_material,
            }
        })
        .collect();
    SchedulerEventLogSegmentMaterial {
        previous_prefix,
        entries,
    }
}

pub(in crate::scheduler) fn decode_scheduler_event_log_segment(
    bytes: &[u8],
) -> Result<SchedulerEventLogSegmentMaterial, SchedulerEventLogSegmentDecodeError> {
    let mut cursor = SchedulerEventLogSegmentCursor::new(bytes);
    if cursor.read_exact("magic", EVENT_LOG_SEGMENT_BINARY_MAGIC.len())?
        != EVENT_LOG_SEGMENT_BINARY_MAGIC
    {
        return Err(SchedulerEventLogSegmentDecodeError::InvalidMagic);
    }
    let version = cursor.read_u32_le("version")?;
    if version != EVENT_LOG_SEGMENT_BINARY_VERSION {
        return Err(SchedulerEventLogSegmentDecodeError::UnsupportedVersion { version });
    }
    let previous_prefix = cursor.read_content_hash("previous_prefix")?;
    let entry_count = cursor.read_u64_le("entries")?;
    let entry_count = usize::try_from(entry_count).map_err(|_| {
        SchedulerEventLogSegmentDecodeError::LengthTooLarge {
            field: "entries",
            len: entry_count,
        }
    })?;
    let mut entries = Vec::with_capacity(entry_count);
    for _ in 0..entry_count {
        let sequence = cursor.read_u64_le("entry.sequence")?;
        let at_virtual_time_ticks = cursor.read_u64_le("entry.at_virtual_time_ticks")?;
        let at_tick = cursor.read_u64_le("entry.at_tick")?;
        let at_raw_retired = cursor.read_optional_u64("entry.at_raw_retired")?;
        let at_node = cursor.read_optional_string("entry.at_node")?;
        let source_material = cursor.read_string("entry.source")?;
        let level = event_level_from_code(cursor.read_u8("entry.level")?)?;
        let class = event_class_from_code(cursor.read_u8("entry.class")?)?;
        let payload_kind = cursor.read_string("entry.payload.kind")?;
        let Some(catalog_class) = crate::event_catalog::event_kind_catalog_class(&payload_kind)
        else {
            return Err(SchedulerEventLogSegmentDecodeError::UnknownEventKind {
                kind: payload_kind,
            });
        };
        if catalog_class != class {
            return Err(SchedulerEventLogSegmentDecodeError::ClassCatalogMismatch {
                kind: payload_kind,
            });
        }
        let entry = SchedulerEventLogSegmentEntryMaterial {
            sequence,
            at_virtual_time_ticks,
            at_tick,
            at_raw_retired,
            at_node,
            source_material,
            level,
            class,
            payload_kind,
            payload_attribute_count: cursor.read_u64_le("entry.payload.attributes")?,
            content_hash: cursor.read_content_hash("entry.hash")?,
            entry_material: cursor.read_string("entry.material")?,
        };
        if entry.payload_kind == "backend_input" {
            let valid_source = entry.at_node.as_ref().is_some_and(|node| {
                entry.source_material
                    == scheduler_event_log_source_material(
                        "entry.source",
                        &EventSource::Node {
                            node: NodeId { name: node.clone() },
                        },
                    )
            });
            if !valid_source || entry.at_raw_retired.is_none() {
                return Err(
                    SchedulerEventLogSegmentDecodeError::InvalidBackendInputStamp {
                        sequence: entry.sequence,
                    },
                );
            }
        }
        entries.push(entry);
    }
    cursor.finish()?;
    Ok(SchedulerEventLogSegmentMaterial {
        previous_prefix,
        entries,
    })
}

pub(in crate::scheduler) fn write_u64_le(bytes: &mut Vec<u8>, value: u64) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

pub(in crate::scheduler) fn write_string(bytes: &mut Vec<u8>, value: &str) {
    write_u64_le(bytes, value.len() as u64);
    bytes.extend_from_slice(value.as_bytes());
}

pub(in crate::scheduler) fn write_optional_string(bytes: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(value) => {
            bytes.push(EVENT_LOG_SEGMENT_NODE_PRESENT);
            write_string(bytes, value);
        }
        None => bytes.push(EVENT_LOG_SEGMENT_NODE_ABSENT),
    }
}

pub(in crate::scheduler) fn write_optional_u64(bytes: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(value) => {
            bytes.push(EVENT_LOG_SEGMENT_NODE_PRESENT);
            write_u64_le(bytes, value);
        }
        None => bytes.push(EVENT_LOG_SEGMENT_NODE_ABSENT),
    }
}

pub(in crate::scheduler) fn event_level_code(level: EventLevel) -> u8 {
    match level {
        EventLevel::Trace => EVENT_LOG_LEVEL_TRACE,
        EventLevel::Debug => EVENT_LOG_LEVEL_DEBUG,
        EventLevel::Info => EVENT_LOG_LEVEL_INFO,
        EventLevel::Warn => EVENT_LOG_LEVEL_WARN,
        EventLevel::Error => EVENT_LOG_LEVEL_ERROR,
    }
}

pub(in crate::scheduler) fn event_level_from_code(
    value: u8,
) -> Result<EventLevel, SchedulerEventLogSegmentDecodeError> {
    match value {
        EVENT_LOG_LEVEL_TRACE => Ok(EventLevel::Trace),
        EVENT_LOG_LEVEL_DEBUG => Ok(EventLevel::Debug),
        EVENT_LOG_LEVEL_INFO => Ok(EventLevel::Info),
        EVENT_LOG_LEVEL_WARN => Ok(EventLevel::Warn),
        EVENT_LOG_LEVEL_ERROR => Ok(EventLevel::Error),
        value => Err(SchedulerEventLogSegmentDecodeError::InvalidLevel { value }),
    }
}

pub(in crate::scheduler) fn event_class_code(class: SchedulerEventLogClass) -> u8 {
    match class {
        SchedulerEventLogClass::Causal => EVENT_LOG_CLASS_CAUSAL,
        SchedulerEventLogClass::Observational => EVENT_LOG_CLASS_OBSERVATIONAL,
    }
}

pub(in crate::scheduler) fn event_class_from_code(
    value: u8,
) -> Result<SchedulerEventLogClass, SchedulerEventLogSegmentDecodeError> {
    match value {
        EVENT_LOG_CLASS_CAUSAL => Ok(SchedulerEventLogClass::Causal),
        EVENT_LOG_CLASS_OBSERVATIONAL => Ok(SchedulerEventLogClass::Observational),
        value => Err(SchedulerEventLogSegmentDecodeError::InvalidClass { value }),
    }
}

pub(in crate::scheduler) fn scheduler_ordered_decisions(
    decisions: Vec<Decision>,
    fallback: SimInstant,
    preemption_times: &[(PreemptionDecision, SimInstant)],
) -> Result<Vec<Decision>, SchedulerError> {
    let mut keyed = Vec::with_capacity(decisions.len());
    for (index, decision) in decisions.into_iter().enumerate() {
        keyed.push((
            scheduler_decision_event_log_time(&decision, fallback, preemption_times)?,
            index,
            decision,
        ));
    }
    keyed.sort_by(|left, right| {
        left.0
            .ticks
            .cmp(&right.0.ticks)
            .then_with(|| left.1.cmp(&right.1))
    });

    Ok(keyed.into_iter().map(|(_, _, decision)| decision).collect())
}

pub(in crate::scheduler) fn scheduler_decision_event_log_time(
    decision: &Decision,
    fallback: SimInstant,
    preemption_times: &[(PreemptionDecision, SimInstant)],
) -> Result<VirtualTime, SchedulerError> {
    match decision {
        Decision::DeliveryOrder(order) => Ok(order.at),
        Decision::Preemption(preemption) => {
            if let Some((_, virtual_time)) = preemption_times
                .iter()
                .find(|(decision, _)| decision == preemption)
            {
                Ok(VirtualTime {
                    ticks: virtual_time.ticks,
                })
            } else {
                Ok(VirtualTime {
                    ticks: preemption.at.ticks,
                })
            }
        }
        Decision::RngDraw(_) | Decision::Override(_) | Decision::Selection(_) => Ok(VirtualTime {
            ticks: fallback.ticks,
        }),
    }
}

pub(in crate::scheduler) fn scheduler_decision_material(decision: &Decision) -> String {
    let mut lines = Vec::new();
    match decision {
        Decision::DeliveryOrder(order) => {
            lines.push(String::from("decision=delivery-order"));
            lines.push(format!("decision_at={}", order.at.ticks));
            lines.push(format!("decision_events={}", order.order.len()));
            for event in &order.order {
                lines.push(format!("event_time={}", event.virtual_time.ticks));
                lines.push(format!(
                    "event_consumer:\n{}",
                    scheduler_node_material(&event.consumer)
                ));
                lines.push(format!(
                    "event_producer:\n{}",
                    scheduler_node_material(&event.producer)
                ));
                lines.push(format!("event_sequence={}", event.sequence));
            }
        }
        Decision::RngDraw(draw) => {
            lines.push(String::from("decision=rng-draw"));
            lines.push(format!("stream_domain_len={}", draw.stream.domain.len()));
            lines.push(format!("stream_domain={}", draw.stream.domain));
            lines.push(format!("stream_name_len={}", draw.stream.name.len()));
            lines.push(format!("stream_name={}", draw.stream.name));
            lines.push(draw.address.canonical_material());
            lines.push(format!("value={}", draw.value));
        }
        Decision::Override(override_decision) => {
            lines.push(String::from("decision=override"));
            lines.push(format!("point_len={}", override_decision.point.key.len()));
            lines.push(format!("point={}", override_decision.point.key));
            lines.push(format!(
                "choice_len={}",
                override_decision.choice.name.len()
            ));
            lines.push(format!("choice={}", override_decision.choice.name));
        }
        Decision::Preemption(preemption) => {
            lines.push(String::from("decision=preemption"));
            lines.push(format!("node_len={}", preemption.node.name.len()));
            lines.push(format!("node={}", preemption.node.name));
            lines.push(format!("at_tick={}", preemption.at.ticks));
            match &preemption.kind {
                PreemptionKind::VcpuSwitch { from_vcpu, to_vcpu } => {
                    lines.push(String::from("preemption_kind=vcpu-switch"));
                    lines.push(format!("from_vcpu={}", from_vcpu.index));
                    lines.push(format!("to_vcpu={}", to_vcpu.index));
                }
                PreemptionKind::InterruptAt { target_vcpu, irq } => {
                    lines.push(String::from("preemption_kind=interrupt-at"));
                    lines.push(format!("target_vcpu={}", target_vcpu.index));
                    lines.push(format!("irq={}", irq.vector));
                }
            }
        }
        Decision::Selection(selection) => {
            lines.push(String::from("decision=campaign-selection"));
            lines.push(format!(
                "canonical_selection={}",
                scheduler_hex_bytes(selection.canonical_bytes())
            ));
        }
    }
    lines.join("\n")
}

fn scheduler_hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}
