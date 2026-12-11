//! Replay schedule and observation encoding/decoding for the example corpus.

use super::*;

pub(super) fn happy_path_schedule(
    observations: &[ObservableEvent],
) -> Result<Schedule, ExampleCorpusError> {
    example_schedule(
        HAPPY_PATH_SCENARIO_NAME,
        &happy_path_replay_steps(observations),
    )
}

pub(super) fn example_schedule(
    scenario_name: &str,
    steps: &[ExampleReplayStep],
) -> Result<Schedule, ExampleCorpusError> {
    let mut schedule = Schedule::empty();
    for (index, step) in steps.iter().enumerate() {
        schedule = schedule.appended(Decision::Override(OverrideDecision {
            point: SchedulingPoint {
                key: example_replay_step_point(scenario_name, index),
            },
            choice: ChoiceTag {
                name: encode_replay_step(scenario_name, step)?,
            },
        }));
    }
    Ok(schedule)
}

pub(super) fn example_script_from_schedule(
    scenario_name: &str,
    schedule: &Schedule,
) -> Result<Vec<ExampleReplayStep>, ExampleCorpusError> {
    let mut steps = Vec::new();
    let expected_prefix = format!("{EXAMPLE_REPLAY_STEP_POINT_PREFIX}{scenario_name}/");
    for decision in schedule.decisions() {
        let Decision::Override(override_decision) = decision else {
            return Err(invalid_replay_schedule(
                scenario_name,
                "schedule contains a non-override decision",
            ));
        };
        let Some(index) = override_decision.point.key.strip_prefix(&expected_prefix) else {
            return Err(invalid_replay_schedule(
                scenario_name,
                format!(
                    "unknown replay scheduling point `{}`",
                    override_decision.point.key
                ),
            ));
        };
        let expected_index = steps.len().to_string();
        if index != expected_index {
            return Err(invalid_replay_schedule(
                scenario_name,
                format!("step index `{index}` did not follow `{expected_index}`"),
            ));
        }
        steps.push(decode_replay_step(
            scenario_name,
            &override_decision.choice.name,
        )?);
    }
    if steps.is_empty() {
        return Err(invalid_replay_schedule(
            scenario_name,
            "schedule is missing replay steps",
        ));
    }
    Ok(steps)
}

pub(super) fn example_replay_step_point(scenario_name: &str, index: usize) -> String {
    format!("{EXAMPLE_REPLAY_STEP_POINT_PREFIX}{scenario_name}/{index}")
}

pub(super) fn encode_replay_step(
    scenario_name: &str,
    step: &ExampleReplayStep,
) -> Result<String, ExampleCorpusError> {
    match step {
        ExampleReplayStep::Observations(observations) => {
            let mut encoded = Vec::with_capacity(observations.len());
            for observation in observations {
                encoded.push(encode_observation(scenario_name, observation)?);
            }
            Ok(format!("observations|{}", encoded.join(";")))
        }
        ExampleReplayStep::QuantumBoundary(ticks) => Ok(format!("quantum-boundary|{ticks}")),
    }
}

pub(super) fn decode_replay_step(
    scenario_name: &str,
    encoded: &str,
) -> Result<ExampleReplayStep, ExampleCorpusError> {
    if let Some(observations) = encoded.strip_prefix("observations|") {
        let observations = if observations.is_empty() {
            Vec::new()
        } else {
            observations
                .split(';')
                .map(|observation| decode_observation(scenario_name, observation))
                .collect::<Result<Vec<_>, _>>()?
        };
        return Ok(ExampleReplayStep::Observations(observations));
    }
    Ok(ExampleReplayStep::QuantumBoundary(decode_boundary_ticks(
        scenario_name,
        encoded,
    )?))
}

pub(super) fn encode_observation(
    scenario_name: &str,
    observation: &ObservableEvent,
) -> Result<String, ExampleCorpusError> {
    match observation.payload() {
        ObservableEventPayload::ConsoleOutput { node, bytes } => Ok(format!(
            "console-output|{}|{}|{}",
            observation.at().ticks,
            node.name,
            bytes_hex(bytes)
        )),
        ObservableEventPayload::CoverageBlock {
            execution_icount,
            node,
            guest_pc,
            block_len,
        } => Ok(format!(
            "coverage-block|{}|{}|{}|{}",
            execution_icount.retired, node.name, guest_pc, block_len
        )),
        ObservableEventPayload::IoCompletion {
            node,
            kind,
            payload,
        } => Ok(format!(
            "io-completion|{}|{}|{}|{}",
            observation.at().ticks,
            node.name,
            encode_io_event_kind(*kind),
            bytes_hex(payload)
        )),
        ObservableEventPayload::NodeState { node, state } => Ok(format!(
            "node-state|{}|{}|{}",
            observation.at().ticks,
            node.name,
            encode_node_lifecycle(*state)
        )),
        ObservableEventPayload::GuestAssertionMarker {
            retired_icount,
            node,
            marker,
        } => Ok(format!(
            "guest-assertion-marker|{}|{}|{}",
            retired_icount.retired,
            node.name,
            encode_guest_assertion_marker(scenario_name, marker)?,
        )),
        ObservableEventPayload::NetworkDelivered { .. }
        | ObservableEventPayload::AssertionStateChanged { .. }
        | ObservableEventPayload::CoverageMarker { .. }
        | ObservableEventPayload::MemorySample { .. }
        | ObservableEventPayload::AssertionProximity { .. }
        | ObservableEventPayload::AssertionEvaluated { .. }
        | ObservableEventPayload::GuestMarker { .. }
        | ObservableEventPayload::GuestMeasurement { .. }
        | ObservableEventPayload::GuestSemanticMarker { .. } => Err(invalid_replay_schedule(
            scenario_name,
            "unsupported observation kind in example replay script",
        )),
    }
}

pub(super) fn decode_observation(
    scenario_name: &str,
    encoded: &str,
) -> Result<ObservableEvent, ExampleCorpusError> {
    let parts = encoded.split('|').collect::<Vec<_>>();
    match parts.as_slice() {
        ["console-output", ticks, node_name, bytes] => Ok(ObservableEvent::console_output(
            decode_ticks(scenario_name, ticks)?,
            node(node_name),
            bytes_from_hex(scenario_name, bytes)?,
        )),
        ["node-state", ticks, node_name, state] => Ok(ObservableEvent::node_state(
            decode_ticks(scenario_name, ticks)?,
            node(node_name),
            decode_node_lifecycle(scenario_name, state)?,
        )),
        ["coverage-block", retired, node_name, guest_pc, block_len] => {
            Ok(ObservableEvent::coverage_block(
                Icount {
                    retired: decode_u64(scenario_name, retired, "coverage icount")?,
                },
                node(node_name),
                decode_u64(scenario_name, guest_pc, "coverage guest pc")?,
                decode_u32(scenario_name, block_len, "coverage block length")?,
            ))
        }
        ["io-completion", ticks, node_name, kind, payload] => Ok(ObservableEvent::io_completion(
            decode_ticks(scenario_name, ticks)?,
            node(node_name),
            decode_io_event_kind(scenario_name, kind)?,
            bytes_from_hex(scenario_name, payload)?,
        )),
        ["guest-assertion-marker", retired, node_name, marker] => {
            Ok(ObservableEvent::guest_assertion_marker(
                Icount {
                    retired: decode_u64(scenario_name, retired, "guest assertion icount")?,
                },
                node(node_name),
                decode_guest_assertion_marker(scenario_name, marker)?,
            ))
        }
        _ => Err(invalid_replay_schedule(
            scenario_name,
            format!("invalid observation record `{encoded}`"),
        )),
    }
}

pub(super) fn decode_boundary_ticks(
    scenario_name: &str,
    encoded: &str,
) -> Result<u64, ExampleCorpusError> {
    let parts = encoded.split('|').collect::<Vec<_>>();
    match parts.as_slice() {
        ["quantum-boundary", ticks] => decode_u64(scenario_name, ticks, "boundary ticks"),
        _ => Err(invalid_replay_schedule(
            scenario_name,
            format!("invalid boundary record `{encoded}`"),
        )),
    }
}

pub(super) fn decode_ticks(
    scenario_name: &str,
    ticks: &str,
) -> Result<VirtualTime, ExampleCorpusError> {
    Ok(VirtualTime {
        ticks: decode_u64(scenario_name, ticks, "observation ticks")?,
    })
}

pub(super) fn decode_u64(
    scenario_name: &str,
    value: &str,
    label: &str,
) -> Result<u64, ExampleCorpusError> {
    value.parse::<u64>().map_err(|_| {
        invalid_replay_schedule(
            scenario_name,
            format!("{label} `{value}` is not an unsigned integer"),
        )
    })
}

pub(super) fn decode_u32(
    scenario_name: &str,
    value: &str,
    label: &str,
) -> Result<u32, ExampleCorpusError> {
    value.parse::<u32>().map_err(|_| {
        invalid_replay_schedule(
            scenario_name,
            format!("{label} `{value}` is not an unsigned integer"),
        )
    })
}

pub(super) fn encode_node_lifecycle(state: NodeLifecycle) -> &'static str {
    match state {
        NodeLifecycle::Started => "started",
        NodeLifecycle::Crashed => "crashed",
        NodeLifecycle::Hung => "hung",
        NodeLifecycle::Exited => "exited",
    }
}

pub(super) fn encode_io_event_kind(kind: IoEventKind) -> &'static str {
    match kind {
        IoEventKind::Any => "any",
        IoEventKind::BlockRead => "block-read",
        IoEventKind::BlockWrite => "block-write",
        IoEventKind::Fsync => "fsync",
        IoEventKind::NineP => "ninep",
        IoEventKind::Network => "network",
    }
}

pub(super) fn decode_io_event_kind(
    scenario_name: &str,
    kind: &str,
) -> Result<IoEventKind, ExampleCorpusError> {
    match kind {
        "any" => Ok(IoEventKind::Any),
        "block-read" => Ok(IoEventKind::BlockRead),
        "block-write" => Ok(IoEventKind::BlockWrite),
        "fsync" => Ok(IoEventKind::Fsync),
        "ninep" => Ok(IoEventKind::NineP),
        "network" => Ok(IoEventKind::Network),
        _ => Err(invalid_replay_schedule(
            scenario_name,
            format!("unknown I/O event kind `{kind}`"),
        )),
    }
}

pub(super) fn decode_node_lifecycle(
    scenario_name: &str,
    state: &str,
) -> Result<NodeLifecycle, ExampleCorpusError> {
    match state {
        "started" => Ok(NodeLifecycle::Started),
        "crashed" => Ok(NodeLifecycle::Crashed),
        "hung" => Ok(NodeLifecycle::Hung),
        "exited" => Ok(NodeLifecycle::Exited),
        _ => Err(invalid_replay_schedule(
            scenario_name,
            format!("unknown node lifecycle `{state}`"),
        )),
    }
}

pub(super) fn encode_guest_assertion_marker(
    scenario_name: &str,
    marker: &GuestAssertionMarker,
) -> Result<String, ExampleCorpusError> {
    let payload = WhiteboxMarkerPayload::Assertion(WhiteboxAssertionMarkerBody {
        flavor: guest_assertion_flavor(marker.kind),
        condition: marker.condition,
        must_hit: marker.must_hit,
        id: marker.id.name.clone(),
        message: marker.message.clone(),
        location: marker.location.clone(),
        details: marker
            .details
            .iter()
            .map(|detail| WhiteboxMarkerDetail::new(&detail.key, &detail.value))
            .collect(),
    });
    encode_whitebox_marker_frame(&payload)
        .map(|frame| bytes_hex(&frame))
        .map_err(|error| invalid_replay_schedule(scenario_name, error.to_string()))
}

pub(super) fn decode_guest_assertion_marker(
    scenario_name: &str,
    marker: &str,
) -> Result<GuestAssertionMarker, ExampleCorpusError> {
    let frame = WhiteboxDoorbellFrame::decode(&bytes_from_hex(scenario_name, marker)?)
        .map_err(|error| invalid_replay_schedule(scenario_name, error.to_string()))?;
    let WhiteboxMarkerPayload::Assertion(body) = decode_whitebox_marker_payload(&frame)
        .map_err(|error| invalid_replay_schedule(scenario_name, error.to_string()))?
    else {
        return Err(invalid_replay_schedule(
            scenario_name,
            "guest assertion record carries a non-assertion doorbell frame",
        ));
    };
    Ok(guest_assertion_marker_from_whitebox_body(&body))
}

pub(super) fn guest_assertion_flavor(kind: GuestAssertionKind) -> WhiteboxAssertionMarkerFlavor {
    match kind {
        GuestAssertionKind::Always => WhiteboxAssertionMarkerFlavor::Always,
        GuestAssertionKind::Sometimes => WhiteboxAssertionMarkerFlavor::Sometimes,
        GuestAssertionKind::Reachable => WhiteboxAssertionMarkerFlavor::Reachable,
        GuestAssertionKind::Unreachable => WhiteboxAssertionMarkerFlavor::Unreachable,
    }
}

pub(super) fn bytes_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

pub(super) fn bytes_from_hex(
    scenario_name: &str,
    hex: &str,
) -> Result<Vec<u8>, ExampleCorpusError> {
    if !hex.len().is_multiple_of(2) {
        return Err(invalid_replay_schedule(
            scenario_name,
            "hex payload has an odd length",
        ));
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks(2) {
        let high = hex_nibble(scenario_name, pair[0])?;
        let low = hex_nibble(scenario_name, pair[1])?;
        bytes.push((high << 4) | low);
    }
    Ok(bytes)
}

pub(super) fn hex_nibble(scenario_name: &str, byte: u8) -> Result<u8, ExampleCorpusError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(invalid_replay_schedule(
            scenario_name,
            "hex payload contains a non-lowercase-hex byte",
        )),
    }
}

pub(super) fn invalid_replay_schedule(
    scenario_name: &str,
    reason: impl Into<String>,
) -> ExampleCorpusError {
    ExampleCorpusError::ReplayScheduleInvalid {
        scenario: scenario_name.to_owned(),
        reason: reason.into(),
    }
}
