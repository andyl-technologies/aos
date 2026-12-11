//! Client-side wire field parsers backed by `crucible_control_api::wire_parse`.

use std::collections::BTreeMap;

use crucible_control_api::event_log_stream::EventLogCursor;
use crucible_control_api::lifecycle::{
    ReproductionCommandPayload, ReproductionCommandRecord, ReproductionCommandResult, SessionId,
    SessionRef,
};
use crucible_control_api::open_set::{
    OpenSetAttributeValue, OpenSetEventSource, session_command_for_open_set_command_kind,
};
use crucible_control_api::rpc_abi::{
    ProtocolVersion, RPC_OPEN_SET_PAYLOAD_KINDS, RPC_PROTOCOL_VERSION, RpcStatusCode,
    rpc_status_code_from_wire_name,
};
use crucible_control_api::session_mapping::API_COMMAND_MAPPINGS;
use crucible_control_api::streaming::{
    AttachSnapshot, CommandRejectionKind, CommandResultStatus, StateUpdate, StreamingCapabilitySet,
    StreamingCommandCapability,
};
use crucible_control_api::wire_parse as api_wire;
use crucible_engine::{
    Action, Checkpoint, ContentHash, ControlOperationKind, EventLevel, Predicate, Seed,
    SimDuration, VirtualTime,
};
use crucible_session::{
    BreakpointDisposition, BreakpointFiring, BreakpointId, EngineState, LifecycleStateKind,
    LiveStateKind, Outcome, OutcomeKind, PauseReason, SavepointInfo, SessionCommandKind, StepMode,
};

use super::error::ControlClientError;
use super::query_result::rpc_decode;

pub(super) fn response_text(body: &[u8]) -> Result<&str, ControlClientError> {
    std::str::from_utf8(body).map_err(|error| ControlClientError::RpcDecode {
        message: error.to_string(),
    })
}

pub(super) fn expect_header(
    line: Option<&str>,
    expected: &'static str,
) -> Result<(), ControlClientError> {
    Ok(api_wire::expect_header(line, expected, "response")?)
}

pub(super) fn parse_prefixed_line<'a>(
    line: Option<&'a str>,
    prefix: &'static str,
) -> Result<&'a str, ControlClientError> {
    Ok(api_wire::parse_prefixed_line(line, prefix)?)
}

pub(super) fn parse_session_ref<'a, I>(lines: &mut I) -> Result<SessionRef, ControlClientError>
where
    I: Iterator<Item = &'a str>,
{
    Ok(api_wire::parse_session_ref(lines)?)
}

pub(super) fn parse_u64_line(
    line: Option<&str>,
    prefix: &'static str,
) -> Result<u64, ControlClientError> {
    Ok(api_wire::parse_u64_line(line, prefix)?)
}

pub(super) fn parse_optional_u64_line(
    line: Option<&str>,
    prefix: &'static str,
) -> Result<Option<u64>, ControlClientError> {
    Ok(api_wire::parse_optional_u64_line(line, prefix)?)
}

pub(super) fn parse_u64_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<u64, ControlClientError> {
    Ok(api_wire::parse_u64_field(value, label)?)
}

pub(super) fn parse_usize_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<usize, ControlClientError> {
    Ok(api_wire::parse_usize_field(value, label)?)
}

pub(super) fn parse_hex_string_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<String, ControlClientError> {
    Ok(api_wire::parse_hex_string_field(value, label)?)
}

pub(super) fn parse_seed_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<Seed, ControlClientError> {
    Ok(api_wire::parse_seed_field(value, label)?)
}

pub(super) fn parse_optional_hex_string_line(
    line: Option<&str>,
    prefix: &'static str,
) -> Result<Option<String>, ControlClientError> {
    Ok(api_wire::parse_optional_hex_string_line(line, prefix)?)
}

pub(super) fn parse_hex_string_line(
    line: Option<&str>,
    prefix: &'static str,
) -> Result<String, ControlClientError> {
    Ok(api_wire::parse_hex_string_line(line, prefix)?)
}

pub(super) fn parse_bool_line(
    line: Option<&str>,
    prefix: &'static str,
) -> Result<bool, ControlClientError> {
    Ok(api_wire::parse_bool_line(line, prefix)?)
}

pub(super) fn parse_hex_string(value: &str) -> Result<String, ControlClientError> {
    Ok(api_wire::parse_hex_string(value)?)
}

pub(super) fn parse_hex_bytes(value: &str) -> Result<Vec<u8>, ControlClientError> {
    Ok(api_wire::parse_hex_bytes(value)?)
}

pub(super) fn parse_content_hash_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<Option<ContentHash>, ControlClientError> {
    Ok(api_wire::parse_content_hash_field(value, label)?)
}

pub(super) fn parse_required_content_hash_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<ContentHash, ControlClientError> {
    Ok(api_wire::parse_required_content_hash_field(value, label)?)
}

pub(super) fn parse_event_source_line(
    line: Option<&str>,
) -> Result<OpenSetEventSource, ControlClientError> {
    let value = parse_prefixed_line(line, "source=")?;
    let mut fields = value.split('|');
    let source = match fields
        .next()
        .ok_or_else(|| rpc_decode("missing event source tag"))?
    {
        "engine" => OpenSetEventSource::Engine,
        "scenario" => OpenSetEventSource::Scenario {
            event: parse_hex_string_field(fields.next(), "scenario event")?,
        },
        "node" => OpenSetEventSource::Node {
            node: parse_hex_string_field(fields.next(), "node")?,
        },
        "guest" => OpenSetEventSource::Guest {
            node: parse_hex_string_field(fields.next(), "guest node")?,
        },
        "command" => OpenSetEventSource::Command {
            command_id: parse_u64_field(fields.next(), "command id")?,
        },
        tag => return Err(rpc_decode(format!("unknown event source tag `{tag}`"))),
    };
    if fields.next().is_some() {
        return Err(rpc_decode("unexpected extra event source fields"));
    }
    Ok(source)
}

pub(super) fn parse_event_level_line(line: Option<&str>) -> Result<EventLevel, ControlClientError> {
    match parse_prefixed_line(line, "level=")? {
        "trace" => Ok(EventLevel::Trace),
        "debug" => Ok(EventLevel::Debug),
        "info" => Ok(EventLevel::Info),
        "warn" => Ok(EventLevel::Warn),
        "error" => Ok(EventLevel::Error),
        value => Err(rpc_decode(format!("unknown event level `{value}`"))),
    }
}

pub(super) fn parse_event_attributes<'a, I>(
    lines: I,
) -> Result<BTreeMap<String, OpenSetAttributeValue>, ControlClientError>
where
    I: Iterator<Item = &'a str>,
{
    let mut attributes = BTreeMap::new();
    for line in lines {
        let value = parse_prefixed_line(Some(line), "attribute=")?;
        let (name, attribute) = parse_event_attribute(value)?;
        attributes.insert(name, attribute);
    }
    Ok(attributes)
}

fn parse_event_attribute(
    value: &str,
) -> Result<(String, OpenSetAttributeValue), ControlClientError> {
    let mut fields = value.split('|');
    let name = parse_hex_string_field(fields.next(), "attribute name")?;
    let type_name = fields
        .next()
        .ok_or_else(|| rpc_decode("missing attribute type"))?;
    let wire_value = fields
        .next()
        .ok_or_else(|| rpc_decode("missing attribute value"))?;
    if fields.next().is_some() {
        return Err(rpc_decode("unexpected extra attribute fields"));
    }
    let attribute = match type_name {
        "bool" => {
            OpenSetAttributeValue::Bool(api_wire::parse_bool_field(wire_value, "attribute bool")?)
        }
        "int" => {
            OpenSetAttributeValue::Int(api_wire::parse_i64_field(wire_value, "attribute int")?)
        }
        "uint" => OpenSetAttributeValue::Uint(parse_u64_field(Some(wire_value), "attribute uint")?),
        "uint128" => OpenSetAttributeValue::Uint128(api_wire::parse_u128_field(
            wire_value,
            "attribute uint128",
        )?),
        "float64bits" => OpenSetAttributeValue::Float64Bits(parse_u64_field(
            Some(wire_value),
            "attribute float64bits",
        )?),
        "string" => OpenSetAttributeValue::String(parse_hex_string(wire_value)?),
        "bytes" => OpenSetAttributeValue::Bytes(parse_hex_bytes(wire_value)?),
        value => return Err(rpc_decode(format!("unknown attribute type `{value}`"))),
    };
    Ok((name, attribute))
}

pub(super) fn parse_state_line(line: Option<&str>) -> Result<LiveStateKind, ControlClientError> {
    parse_state_field(Some(parse_prefixed_line(line, "state=")?), "state")
}

pub(super) fn parse_state_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<LiveStateKind, ControlClientError> {
    match value.ok_or_else(|| rpc_decode(format!("missing {label}")))? {
        "loaded" => Ok(LiveStateKind::Loaded),
        "running" => Ok(LiveStateKind::Running),
        "paused" => Ok(LiveStateKind::Paused),
        "stopped" => Ok(LiveStateKind::Stopped),
        value => Err(rpc_decode(format!("invalid {label} `{value}`"))),
    }
}

pub(super) fn parse_lifecycle_state_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<LifecycleStateKind, ControlClientError> {
    match value.ok_or_else(|| rpc_decode(format!("missing {label}")))? {
        "loaded" => Ok(LifecycleStateKind::Loaded),
        "running" => Ok(LifecycleStateKind::Running),
        "paused" => Ok(LifecycleStateKind::Paused),
        "stopped" => Ok(LifecycleStateKind::Stopped),
        value => Err(rpc_decode(format!("invalid {label} `{value}`"))),
    }
}

pub(super) fn parse_outcome_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<Option<OutcomeKind>, ControlClientError> {
    match value.ok_or_else(|| rpc_decode(format!("missing {label}")))? {
        "none" => Ok(None),
        "passed" => Ok(Some(OutcomeKind::Passed)),
        "failed" => Ok(Some(OutcomeKind::Failed)),
        "timeout" => Ok(Some(OutcomeKind::Timeout)),
        "crashed" => Ok(Some(OutcomeKind::Crashed)),
        "stopped" => Ok(Some(OutcomeKind::Stopped)),
        value => Err(rpc_decode(format!("invalid {label} `{value}`"))),
    }
}

pub(super) fn parse_capabilities_line(
    line: Option<&str>,
) -> Result<StreamingCapabilitySet, ControlClientError> {
    let value = parse_prefixed_line(line, "commands=")?;
    if value.is_empty() {
        return Ok(StreamingCapabilitySet {
            commands: Vec::new(),
            snapshot_on_attach: true,
        });
    }

    let mut commands = Vec::new();
    for command_kind_wire in value.split(',') {
        let command_kind = session_command_for_open_set_command_kind(command_kind_wire)
            .ok_or_else(|| {
                rpc_decode(format!("unknown command capability `{command_kind_wire}`"))
            })?;
        commands.push(StreamingCommandCapability {
            command_name: command_name_from_open_set_kind(command_kind_wire)?,
            command_kind,
        });
    }
    Ok(StreamingCapabilitySet {
        commands,
        snapshot_on_attach: true,
    })
}

pub(super) fn parse_attach_snapshot_line(
    line: Option<&str>,
) -> Result<Option<AttachSnapshot>, ControlClientError> {
    let value = parse_prefixed_line(line, "snapshot=")?;
    if value == "none" {
        return Ok(None);
    }
    let mut fields = value.split('|');
    let through = parse_u64_field(fields.next(), "snapshot.through")?;
    let event_count = parse_u64_field(fields.next(), "snapshot.events")?;
    let causal_event_count = parse_u64_field(fields.next(), "snapshot.causal")?;
    let observational_event_count = parse_u64_field(fields.next(), "snapshot.observational")?;
    let last_sequence =
        match fields
            .next()
            .ok_or_else(|| rpc_decode("missing snapshot.last"))?
        {
            "none" => None,
            value => Some(value.parse::<u64>().map_err(|error| {
                rpc_decode(format!("invalid snapshot.last `{value}`: {error}"))
            })?),
        };
    if fields.next().is_some() {
        return Err(rpc_decode("trailing snapshot fields"));
    }
    Ok(Some(AttachSnapshot {
        through: EventLogCursor::new(through),
        event_count,
        causal_event_count,
        observational_event_count,
        last_sequence,
        reproduction: Vec::new(),
    }))
}

pub(super) fn parse_reproduction_records_line(
    line: Option<&str>,
) -> Result<Vec<ReproductionCommandRecord>, ControlClientError> {
    let value = parse_prefixed_line(line, "reproduction=")?;
    if value == "none" || value.is_empty() {
        return Ok(Vec::new());
    }
    value
        .split(';')
        .map(parse_reproduction_record)
        .collect::<Result<Vec<_>, _>>()
}

pub(super) fn parse_reproduction_records<'a, I>(
    lines: I,
) -> Result<Vec<ReproductionCommandRecord>, ControlClientError>
where
    I: Iterator<Item = &'a str>,
{
    let mut records = Vec::new();
    for line in lines {
        let value = parse_prefixed_line(Some(line), "command=")?;
        records.push(parse_reproduction_record(value)?);
    }
    Ok(records)
}

fn parse_reproduction_record(value: &str) -> Result<ReproductionCommandRecord, ControlClientError> {
    let mut fields = value.split('|');
    let sequence = parse_u64_field(fields.next(), "reproduction sequence")?;
    let command = parse_command_kind_field(fields.next(), "reproduction command")?;
    let virtual_time_ticks = parse_u64_field(fields.next(), "reproduction virtual time")?;
    let quanta = parse_u64_field(fields.next(), "reproduction quanta")?;
    let at_sequence = parse_u64_field(fields.next(), "reproduction at-sequence")?;
    let result = parse_reproduction_result_field(fields.next())?;
    let observational_order = parse_u64_field(fields.next(), "reproduction observational order")?;
    let scheduler_batch = parse_u64_field(fields.next(), "reproduction scheduler batch")?;
    let scheduler_control = parse_reproduction_scheduler_control(fields.next())?;
    let command_payload = parse_hex_string_field(fields.next(), "reproduction command payload")?;
    if fields.next().is_some() {
        return Err(rpc_decode("unexpected extra reproduction command fields"));
    }
    Ok(ReproductionCommandRecord {
        sequence,
        payload: ReproductionCommandPayload {
            command,
            command_payload,
            scheduler_batch,
            scheduler_control,
        },
        virtual_time: VirtualTime {
            ticks: virtual_time_ticks,
        },
        quanta,
        at_sequence,
        result,
        observational_order,
    })
}

fn parse_command_kind_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<SessionCommandKind, ControlClientError> {
    let value = value.ok_or_else(|| rpc_decode(format!("missing {label}")))?;
    session_command_for_open_set_command_kind(value)
        .ok_or_else(|| rpc_decode(format!("unknown {label} `{value}`")))
}

fn parse_reproduction_result_field(
    value: Option<&str>,
) -> Result<ReproductionCommandResult, ControlClientError> {
    match value.ok_or_else(|| rpc_decode("missing reproduction result"))? {
        "accepted" => Ok(ReproductionCommandResult::Accepted),
        value => Err(rpc_decode(format!("unknown reproduction result `{value}`"))),
    }
}

fn parse_reproduction_scheduler_control(
    value: Option<&str>,
) -> Result<Option<String>, ControlClientError> {
    match value.ok_or_else(|| rpc_decode("missing reproduction scheduler control"))? {
        "none" => Ok(None),
        value => parse_hex_string(value).map(Some),
    }
}

pub(super) fn parse_command_kind_line(
    line: Option<&str>,
    prefix: &'static str,
) -> Result<SessionCommandKind, ControlClientError> {
    let command_kind = parse_prefixed_line(line, prefix)?;
    session_command_for_open_set_command_kind(command_kind)
        .ok_or_else(|| rpc_decode(format!("unknown command `{command_kind}`")))
}

pub(super) fn parse_command_status_line(
    line: Option<&str>,
) -> Result<CommandResultStatus, ControlClientError> {
    let value = parse_prefixed_line(line, "status=")?;
    if value == "accepted" {
        return Ok(CommandResultStatus::Accepted);
    }
    let Some(rejected) = value.strip_prefix("rejected:") else {
        return Err(rpc_decode(format!("unknown command status `{value}`")));
    };
    let status = rpc_status_code_from_wire_name(rejected)
        .ok_or_else(|| rpc_decode(format!("unknown command rejection status `{rejected}`")))?;
    let reason = CommandRejectionKind::try_from(status)
        .map_err(|()| rpc_decode("accepted status cannot be a command rejection"))?;
    Ok(CommandResultStatus::Rejected { reason })
}

pub(super) fn parse_rpc_status_line(
    line: Option<&str>,
) -> Result<RpcStatusCode, ControlClientError> {
    let value = parse_prefixed_line(line, "status=")?;
    rpc_status_code_from_wire_name(value)
        .ok_or_else(|| rpc_decode(format!("unknown RPC status `{value}`")))
}

pub(super) fn parse_state_update_line(
    line: Option<&str>,
) -> Result<Option<StateUpdate>, ControlClientError> {
    let value = parse_prefixed_line(line, "state-update=")?;
    if value == "none" {
        return Ok(None);
    }
    let mut fields = value.split('|');
    let id = parse_u64_field(fields.next(), "state update session id")?;
    let epoch = parse_u64_field(fields.next(), "state update session epoch")?;
    let seed = parse_seed_field(fields.next(), "state update session seed")?;
    let state = parse_state_field(fields.next(), "state update state")?;
    if fields.next().is_some() {
        return Err(rpc_decode("unexpected extra state update fields"));
    }
    Ok(Some(StateUpdate {
        session: SessionRef::new(SessionId::new(id), epoch, seed),
        state,
    }))
}

pub(super) fn parse_breakpoint_firings_fields<'a, I>(
    fields: &mut I,
) -> Result<Vec<BreakpointFiring>, ControlClientError>
where
    I: Iterator<Item = &'a str>,
{
    let count = parse_usize_field(fields.next(), "query result breakpoint firing count")?;
    let mut firings = Vec::new();
    firings
        .try_reserve(count)
        .map_err(|error| rpc_decode(format!("breakpoint firing count is too large: {error}")))?;
    for _ in 0..count {
        let sequence = parse_u64_field(fields.next(), "query result breakpoint firing sequence")?;
        let id = parse_u64_field(fields.next(), "query result breakpoint firing id")?;
        let frontier = VirtualTime {
            ticks: parse_u64_field(fields.next(), "query result breakpoint firing frontier")?,
        };
        let quanta = parse_u64_field(fields.next(), "query result breakpoint firing quanta")?;
        let predicate =
            parse_predicate_field(fields.next(), "query result breakpoint firing predicate")?;
        let disposition = parse_breakpoint_disposition_field(fields.next())?;
        let control_count = parse_usize_field(
            fields.next(),
            "query result breakpoint firing scheduler control count",
        )?;
        let mut scheduler_controls = Vec::new();
        scheduler_controls
            .try_reserve(control_count)
            .map_err(|error| {
                rpc_decode(format!(
                    "breakpoint firing scheduler control count is too large: {error}"
                ))
            })?;
        for _ in 0..control_count {
            scheduler_controls.push(parse_control_operation_kind_field(
                fields.next(),
                "query result breakpoint firing scheduler control",
            )?);
        }
        firings.push(BreakpointFiring {
            sequence,
            id,
            predicate,
            disposition,
            frontier,
            quanta,
            scheduler_controls,
        });
    }
    Ok(firings)
}

fn parse_predicate_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<Predicate, ControlClientError> {
    let bytes = parse_hex_bytes_field(value, label)?;
    Predicate::from_compact_binary(&bytes)
        .map_err(|error| rpc_decode(format!("invalid {label}: {error}")))
}

fn parse_breakpoint_disposition_field(
    value: Option<&str>,
) -> Result<BreakpointDisposition, ControlClientError> {
    let value = value.ok_or_else(|| rpc_decode("missing query result breakpoint disposition"))?;
    if value == "suspend" {
        return Ok(BreakpointDisposition::Suspend);
    }
    if value == "trace" {
        return Ok(BreakpointDisposition::Trace);
    }
    let Some(action) = value.strip_prefix("action:") else {
        return Err(rpc_decode(format!(
            "unknown query result breakpoint disposition `{value}`"
        )));
    };
    let bytes = parse_hex_bytes(action)?;
    let action = Action::from_compact_binary(&bytes).map_err(|error| {
        rpc_decode(format!(
            "invalid query result breakpoint action disposition: {error}"
        ))
    })?;
    Ok(BreakpointDisposition::Action(action))
}

fn parse_control_operation_kind_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<ControlOperationKind, ControlClientError> {
    let bytes = parse_hex_bytes_field(value, label)?;
    ControlOperationKind::from_compact_binary(&bytes)
        .map_err(|error| rpc_decode(format!("invalid {label}: {error}")))
}

pub(super) fn parse_hex_bytes_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<Vec<u8>, ControlClientError> {
    let value = value.ok_or_else(|| rpc_decode(format!("missing {label}")))?;
    parse_hex_bytes(value)
}

pub(super) fn reject_extra_query_result_fields(
    field: Option<&str>,
) -> Result<(), ControlClientError> {
    if field.is_some() {
        return Err(rpc_decode("unexpected extra query result fields"));
    }
    Ok(())
}

pub(super) fn parse_breakpoint_id_line(
    line: Option<&str>,
) -> Result<Option<BreakpointId>, ControlClientError> {
    match parse_prefixed_line(line, "breakpoint-id=")? {
        "none" => Ok(None),
        value => value
            .parse::<BreakpointId>()
            .map(Some)
            .map_err(|error| rpc_decode(format!("invalid breakpoint id `{value}`: {error}"))),
    }
}

pub(super) fn parse_savepoint_info_line(
    line: Option<&str>,
) -> Result<Option<SavepointInfo>, ControlClientError> {
    let value = parse_prefixed_line(line, "savepoint-info=")?;
    if value == "none" {
        return Ok(None);
    }
    let mut fields = value.split('|');
    match fields
        .next()
        .ok_or_else(|| rpc_decode("missing savepoint-info kind"))?
    {
        "savepoint" => {
            let label = parse_hex_string_field(fields.next(), "savepoint label")?;
            let configuration =
                parse_required_content_hash_field(fields.next(), "savepoint configuration")?;
            let checkpoint_bytes = parse_hex_bytes_field(fields.next(), "savepoint checkpoint")?;
            reject_extra_query_result_fields(fields.next())?;
            let checkpoint = Checkpoint::from_compact_binary(&checkpoint_bytes)
                .map_err(|error| rpc_decode(format!("invalid savepoint checkpoint: {error}")))?;
            Ok(Some(SavepointInfo {
                label,
                configuration,
                checkpoint,
            }))
        }
        kind => Err(rpc_decode(format!("unknown savepoint-info kind `{kind}`"))),
    }
}

pub(super) fn parse_optional_checkpoint_field(
    value: &str,
    label: &'static str,
) -> Result<Option<Checkpoint>, ControlClientError> {
    if value == "none" {
        return Ok(None);
    }
    let bytes = parse_hex_bytes(value)?;
    Checkpoint::from_compact_binary(&bytes)
        .map(Some)
        .map_err(|error| rpc_decode(format!("invalid {label}: {error}")))
}

pub(super) fn parse_engine_state_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<EngineState, ControlClientError> {
    let value = value.ok_or_else(|| rpc_decode(format!("missing {label}")))?;
    if value == "loaded" {
        return Ok(EngineState::Loaded);
    }
    if value == "running" {
        return Ok(EngineState::Running);
    }
    if let Some(reason) = value.strip_prefix("paused:") {
        return Ok(EngineState::Paused {
            reason: parse_pause_reason_field(reason, label)?,
        });
    }
    if let Some(outcome) = value.strip_prefix("stopped:") {
        return Ok(EngineState::Stopped {
            outcome: parse_snapshot_outcome_field(outcome, label)?,
        });
    }
    Err(rpc_decode(format!("invalid {label} `{value}`")))
}

fn parse_pause_reason_field(
    value: &str,
    label: &'static str,
) -> Result<PauseReason, ControlClientError> {
    if value == "instantiated" {
        return Ok(PauseReason::Instantiated);
    }
    if value == "user-requested" {
        return Ok(PauseReason::UserRequested);
    }
    if let Some(id) = value.strip_prefix("breakpoint:") {
        return Ok(PauseReason::Breakpoint {
            id: id
                .parse::<u64>()
                .map_err(|error| rpc_decode(format!("invalid {label} breakpoint id: {error}")))?,
        });
    }
    if let Some(mode) = value.strip_prefix("step:") {
        return Ok(PauseReason::StepComplete {
            mode: parse_step_mode_field(mode, label)?,
        });
    }
    if let Some(encoded) = value.strip_prefix("oracle-violation:") {
        let bytes = parse_hex_bytes(encoded)?;
        let violation = crucible_session::FormalOracleViolation::from_json_bytes(&bytes)
            .map_err(|error| rpc_decode(format!("invalid {label} oracle violation: {error}")))?;
        return Ok(PauseReason::OracleViolation(Box::new(violation)));
    }
    Err(rpc_decode(format!(
        "invalid {label} pause reason `{value}`"
    )))
}

pub(super) fn parse_step_mode_field(
    value: &str,
    label: &'static str,
) -> Result<StepMode, ControlClientError> {
    match value {
        "quantum" => Ok(StepMode::Quantum),
        "event" => Ok(StepMode::Event),
        "assertion" => Ok(StepMode::Assertion),
        "timer" => Ok(StepMode::Timer),
        value => {
            let Some(ticks) = value.strip_prefix("duration-ticks:") else {
                return Err(rpc_decode(format!("invalid {label} step mode `{value}`")));
            };
            Ok(StepMode::Duration(SimDuration {
                ticks: ticks.parse::<u64>().map_err(|error| {
                    rpc_decode(format!("invalid {label} step duration: {error}"))
                })?,
            }))
        }
    }
}

fn parse_snapshot_outcome_field(
    value: &str,
    label: &'static str,
) -> Result<Outcome, ControlClientError> {
    match value {
        "passed" => Ok(Outcome::Passed),
        "timeout" => Ok(Outcome::Timeout),
        "stopped" => Ok(Outcome::Stopped),
        value => {
            if let Some(detail) = value.strip_prefix("crashed:") {
                return Ok(Outcome::Crashed {
                    detail: parse_hex_string_field(Some(detail), label)?,
                });
            }
            if let Some(violations) = value.strip_prefix("failed:") {
                let violations = if violations.is_empty() {
                    Vec::new()
                } else {
                    violations
                        .split(',')
                        .map(|violation| parse_hex_string_field(Some(violation), label))
                        .collect::<Result<Vec<_>, _>>()?
                };
                return Ok(Outcome::Failed { violations });
            }
            Err(rpc_decode(format!("invalid {label} outcome `{value}`")))
        }
    }
}

pub(super) fn reject_trailing(line: Option<&str>) -> Result<(), ControlClientError> {
    if line.is_some() {
        return Err(rpc_decode("unexpected trailing fields in RPC response"));
    }
    Ok(())
}

fn command_name_from_static(value: &str) -> Result<&'static str, ControlClientError> {
    API_COMMAND_MAPPINGS
        .iter()
        .find(|mapping| mapping.command_name == value)
        .map(|mapping| mapping.command_name)
        .ok_or_else(|| rpc_decode(format!("unknown command name `{value}`")))
}

fn command_name_from_open_set_kind(value: &str) -> Result<&'static str, ControlClientError> {
    let Some(command_name) = value.strip_prefix("crucible.cmd.") else {
        return Err(rpc_decode(format!("unknown command kind `{value}`")));
    };
    command_name_from_static(command_name)
}

pub(super) fn parse_current_version_line(
    line: Option<&str>,
) -> Result<ProtocolVersion, ControlClientError> {
    let value = parse_prefixed_line(line, "version=")?;
    let expected = format!(
        "{}.{}.{}+{}",
        RPC_PROTOCOL_VERSION.major,
        RPC_PROTOCOL_VERSION.minor,
        RPC_PROTOCOL_VERSION.patch,
        RPC_PROTOCOL_VERSION.build
    );
    if value != expected {
        return Err(ControlClientError::RpcDecode {
            message: format!("unsupported hello version `{value}`"),
        });
    }
    Ok(RPC_PROTOCOL_VERSION)
}

pub(super) fn parse_payload_kinds_line(
    line: Option<&str>,
) -> Result<&'static [&'static str], ControlClientError> {
    let value = parse_prefixed_line(line, "payload-kinds=")?;
    let expected = RPC_OPEN_SET_PAYLOAD_KINDS.join(",");
    if value != expected {
        return Err(ControlClientError::RpcDecode {
            message: format!("unsupported payload kind set `{value}`"),
        });
    }
    Ok(RPC_OPEN_SET_PAYLOAD_KINDS)
}

#[cfg(test)]
mod exact_tick_wire_tests {
    use super::*;

    #[test]
    fn duration_pause_reason_requires_exact_tick_wire_name() -> Result<(), ControlClientError> {
        assert_eq!(
            parse_step_mode_field("duration-ticks:3", "pause reason")?,
            StepMode::Duration(SimDuration { ticks: 3 })
        );
        assert!(parse_step_mode_field("duration:3", "pause reason").is_err());

        Ok(())
    }
}
