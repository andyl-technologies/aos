//! Inbound HTTP/2 RPC response and streaming-frame wire decoders.

use crucible_control_api::event_log_stream::EventLogCursor;
use crucible_control_api::lifecycle::{
    CreateSessionResponse, DestroySessionResponse, GetReproductionResponse, LifecycleApiError,
    ListScenariosResponse, ListSessionsResponse, ResumeSessionResponse, ScenarioSummary, SessionId,
    SessionRef, SessionSummary,
};
use crucible_control_api::open_set::{OpenSetEventEnvelope, OpenSetEventTime, OpenSetPayload};
use crucible_control_api::rpc_abi::{RpcStatusCode, rpc_status_code_wire_name};
use crucible_control_api::streaming::{
    Attached, CommandResult, SendResponse, StreamingApiError, StreamingEventFrame,
    StreamingStateUpdateFrame,
};
use crucible_control_api::wire_model::{ControlTransportKind, HelloResponse};
use crucible_engine::VirtualTime;
use crucible_session::{DebugClientId, DebugControllerLease};

use super::error::ControlClientError;
use super::query_result::{parse_query_result_line, rpc_decode};
use super::resource_limit;
use super::transport::RpcStreamingFrame;
use super::wire_parse::{
    expect_header, parse_attach_snapshot_line, parse_bool_line, parse_breakpoint_id_line,
    parse_capabilities_line, parse_command_kind_line, parse_command_status_line,
    parse_content_hash_field, parse_current_version_line, parse_event_attributes,
    parse_event_level_line, parse_event_source_line, parse_hex_bytes, parse_hex_string_line,
    parse_optional_hex_string_line, parse_optional_u64_line, parse_outcome_field,
    parse_payload_kinds_line, parse_prefixed_line, parse_reproduction_records,
    parse_reproduction_records_line, parse_required_content_hash_field, parse_rpc_status_line,
    parse_savepoint_info_line, parse_seed_field, parse_session_ref, parse_state_field,
    parse_state_line, parse_state_update_line, parse_u64_field, parse_u64_line, reject_trailing,
    response_text,
};

pub(super) fn decode_hello_response(
    body: &[u8],
    transport: ControlTransportKind,
) -> Result<HelloResponse, ControlClientError> {
    let text = response_text(body)?;
    let mut lines = text.lines();
    expect_header(lines.next(), "crucible.rpc/hello-response")?;

    let version = parse_current_version_line(lines.next())?;
    let server_name = parse_prefixed_line(lines.next(), "server=")?;
    let payload_kinds = parse_payload_kinds_line(lines.next())?;
    if lines.next().is_some() {
        return Err(ControlClientError::RpcDecode {
            message: String::from("unexpected trailing fields in hello response"),
        });
    }

    Ok(HelloResponse::new(
        server_name,
        version,
        payload_kinds,
        transport,
    ))
}

pub(super) fn decode_list_scenarios_response(
    body: &[u8],
) -> Result<ListScenariosResponse, ControlClientError> {
    let text = response_text(body)?;
    let mut lines = text.lines();
    expect_header(lines.next(), "crucible.rpc/list-scenarios-response")?;
    let mut scenarios = Vec::new();
    for line in lines {
        let value = parse_prefixed_line(Some(line), "scenario=")?;
        let mut fields = value.splitn(3, '|');
        let name = fields
            .next()
            .ok_or_else(|| rpc_decode("missing scenario name"))?;
        let description = fields
            .next()
            .ok_or_else(|| rpc_decode("missing scenario description"))?;
        let source_id = fields
            .next()
            .ok_or_else(|| rpc_decode("missing scenario source id"))?;
        scenarios.push(ScenarioSummary {
            name: name.to_owned(),
            description: description.to_owned(),
            source_id: source_id.to_owned(),
        });
    }
    Ok(ListScenariosResponse { scenarios })
}

pub(super) fn decode_debug_controller_acquire_response(
    body: &[u8],
) -> Result<DebugControllerLease, ControlClientError> {
    let text = response_text(body)?;
    let mut lines = text.lines();
    expect_header(
        lines.next(),
        "crucible.rpc/debug-controller-acquire-response",
    )?;
    let client = DebugClientId::new(parse_hex_string_line(lines.next(), "client=")?)
        .map_err(|error| rpc_decode(format!("invalid debug controller identity: {error}")))?;
    let generation = parse_u64_line(lines.next(), "generation=")?;
    reject_trailing(lines.next())?;
    Ok(DebugControllerLease { client, generation })
}

pub(super) fn decode_debug_relay_read_response(
    body: &[u8],
) -> Result<crate::DebugRelayChunk, ControlClientError> {
    let text = response_text(body)?;
    let mut lines = text.lines();
    expect_header(lines.next(), "crucible.rpc/debug-relay-read-response")?;
    let eof = parse_bool_line(lines.next(), "eof=")?;
    let bytes = parse_hex_bytes(parse_prefixed_line(lines.next(), "data=")?)?;
    reject_trailing(lines.next())?;
    Ok(crate::DebugRelayChunk { bytes, eof })
}

pub(super) fn decode_create_session_response(
    body: &[u8],
) -> Result<CreateSessionResponse, ControlClientError> {
    let text = response_text(body)?;
    let mut lines = text.lines();
    expect_header(lines.next(), "crucible.rpc/create-session-response")?;
    let session = parse_session_ref(&mut lines)?;
    let state = parse_state_line(lines.next())?;
    reject_trailing(lines.next())?;
    Ok(CreateSessionResponse { session, state })
}

pub(super) fn decode_resume_session_response(
    body: &[u8],
) -> Result<ResumeSessionResponse, ControlClientError> {
    let text = response_text(body)?;
    let mut lines = text.lines();
    expect_header(lines.next(), "crucible.rpc/resume-session-response")?;
    let session = parse_session_ref(&mut lines)?;
    let state = parse_state_line(lines.next())?;
    let checkpoint = parse_required_content_hash_field(
        Some(parse_prefixed_line(lines.next(), "checkpoint=")?),
        "resume checkpoint",
    )?;
    let configuration = parse_required_content_hash_field(
        Some(parse_prefixed_line(lines.next(), "configuration=")?),
        "resume configuration",
    )?;
    reject_trailing(lines.next())?;
    Ok(ResumeSessionResponse {
        session,
        state,
        checkpoint,
        configuration,
    })
}

pub(super) fn decode_list_sessions_response(
    body: &[u8],
) -> Result<ListSessionsResponse, ControlClientError> {
    let text = response_text(body)?;
    let mut lines = text.lines();
    expect_header(lines.next(), "crucible.rpc/list-sessions-response")?;
    let mut sessions = Vec::new();
    for line in lines {
        let value = parse_prefixed_line(Some(line), "session=")?;
        let mut fields = value.split('|');
        let id = parse_u64_field(fields.next(), "session id")?;
        let epoch = parse_u64_field(fields.next(), "session epoch")?;
        let seed = parse_seed_field(fields.next(), "session seed")?;
        let state = parse_state_field(fields.next(), "session state")?;
        let event_log_len = parse_u64_field(fields.next(), "event log length")?;
        let frontier_ticks = parse_u64_field(fields.next(), "session frontier ticks")?;
        let quanta_stepped = parse_u64_field(fields.next(), "session quanta stepped")?;
        let outcome = parse_outcome_field(fields.next(), "session outcome")?;
        let terminal_savepoint =
            parse_content_hash_field(fields.next(), "session terminal savepoint")?;
        if fields.next().is_some() {
            return Err(rpc_decode("unexpected extra session summary fields"));
        }
        sessions.push(SessionSummary {
            session: SessionRef::new(SessionId::new(id), epoch, seed),
            state,
            outcome,
            terminal_savepoint,
            frontier: VirtualTime {
                ticks: frontier_ticks,
            },
            event_log_len,
            quanta_stepped,
        });
    }
    Ok(ListSessionsResponse { sessions })
}

pub(super) fn decode_destroy_session_response(
    body: &[u8],
) -> Result<DestroySessionResponse, ControlClientError> {
    let text = response_text(body)?;
    let mut lines = text.lines();
    expect_header(lines.next(), "crucible.rpc/destroy-session-response")?;
    let session = parse_session_ref(&mut lines)?;
    let already_absent = parse_bool_line(lines.next(), "already-absent=")?;
    let stopped = parse_bool_line(lines.next(), "stopped=")?;
    reject_trailing(lines.next())?;
    Ok(DestroySessionResponse {
        session,
        already_absent,
        stopped,
    })
}

pub(super) fn decode_get_reproduction_response(
    body: &[u8],
) -> Result<GetReproductionResponse, ControlClientError> {
    let text = response_text(body)?;
    let mut lines = text.lines();
    expect_header(lines.next(), "crucible.rpc/get-reproduction-response")?;
    let session = parse_session_ref(&mut lines)?;
    let commands = parse_reproduction_records(lines)?;
    Ok(GetReproductionResponse { session, commands })
}

pub(super) fn decode_error_response(body: &[u8]) -> Result<ControlClientError, ControlClientError> {
    let text = response_text(body)?;
    let mut lines = text.lines();
    expect_header(lines.next(), "crucible.rpc/error")?;
    let status = parse_rpc_status_line(lines.next())?;
    if status == RpcStatusCode::Ok {
        return Err(rpc_decode("RPC error response used success status"));
    }
    match parse_prefixed_line(lines.next(), "reason=")? {
        "epoch-mismatch" => decode_lifecycle_epoch_mismatch(status, lines),
        "streaming-epoch-mismatch" => decode_streaming_epoch_mismatch(status, lines),
        "scenario-not-found" => decode_scenario_not_found(status, lines),
        "lifecycle-session-not-found" => decode_lifecycle_session_not_found(status, lines),
        "streaming-session-not-found" => decode_streaming_session_not_found(status, lines),
        "resume-replay-closure" => decode_resume_replay_closure_error(status, lines),
        "resume-observation-source" => decode_resume_observation_source_error(status, lines),
        "resource-limit" => resource_limit::decode_lifecycle_resource_limit(status, lines),
        reason => decode_generic_rpc_status(status, reason, lines),
    }
}

fn decode_resume_observation_source_error<'a, I>(
    status: RpcStatusCode,
    mut lines: I,
) -> Result<ControlClientError, ControlClientError>
where
    I: Iterator<Item = &'a str>,
{
    require_rpc_error_status(
        status,
        RpcStatusCode::InvalidArgument,
        "resume-observation-source",
    )?;
    let message = parse_hex_string_line(lines.next(), "message=")?;
    reject_trailing(lines.next())?;
    Ok(ControlClientError::Lifecycle {
        source: LifecycleApiError::ResumeObservationSource { message },
    })
}

fn decode_resume_replay_closure_error<'a, I>(
    status: RpcStatusCode,
    mut lines: I,
) -> Result<ControlClientError, ControlClientError>
where
    I: Iterator<Item = &'a str>,
{
    require_rpc_error_status(
        status,
        RpcStatusCode::InvalidArgument,
        "resume-replay-closure",
    )?;
    let message = parse_hex_string_line(lines.next(), "message=")?;
    reject_trailing(lines.next())?;
    Ok(ControlClientError::Lifecycle {
        source: LifecycleApiError::ResumeReplayClosure { message },
    })
}

fn decode_lifecycle_epoch_mismatch<'a, I>(
    status: RpcStatusCode,
    mut lines: I,
) -> Result<ControlClientError, ControlClientError>
where
    I: Iterator<Item = &'a str>,
{
    require_rpc_error_status(status, RpcStatusCode::InvalidState, "epoch-mismatch")?;
    let session_id = SessionId::new(parse_u64_line(lines.next(), "session-id=")?);
    let expected = parse_u64_line(lines.next(), "expected=")?;
    let actual = parse_u64_line(lines.next(), "actual=")?;
    reject_trailing(lines.next())?;
    Ok(ControlClientError::Lifecycle {
        source: LifecycleApiError::EpochMismatch {
            session_id,
            expected,
            actual,
        },
    })
}

fn decode_streaming_epoch_mismatch<'a, I>(
    status: RpcStatusCode,
    mut lines: I,
) -> Result<ControlClientError, ControlClientError>
where
    I: Iterator<Item = &'a str>,
{
    require_rpc_error_status(
        status,
        RpcStatusCode::InvalidState,
        "streaming-epoch-mismatch",
    )?;
    let expected = parse_u64_line(lines.next(), "expected=")?;
    let actual = parse_u64_line(lines.next(), "actual=")?;
    reject_trailing(lines.next())?;
    Ok(ControlClientError::Streaming {
        source: StreamingApiError::EpochMismatch { expected, actual },
    })
}

fn decode_scenario_not_found<'a, I>(
    status: RpcStatusCode,
    mut lines: I,
) -> Result<ControlClientError, ControlClientError>
where
    I: Iterator<Item = &'a str>,
{
    require_rpc_error_status(status, RpcStatusCode::NotFound, "scenario-not-found")?;
    let name = parse_hex_string_line(lines.next(), "name=")?;
    reject_trailing(lines.next())?;
    Ok(ControlClientError::Lifecycle {
        source: LifecycleApiError::ScenarioNotFound { name },
    })
}

fn decode_lifecycle_session_not_found<'a, I>(
    status: RpcStatusCode,
    mut lines: I,
) -> Result<ControlClientError, ControlClientError>
where
    I: Iterator<Item = &'a str>,
{
    require_rpc_error_status(
        status,
        RpcStatusCode::NotFound,
        "lifecycle-session-not-found",
    )?;
    let session = parse_session_ref(&mut lines)?;
    reject_trailing(lines.next())?;
    Ok(ControlClientError::Lifecycle {
        source: LifecycleApiError::SessionNotFound { session },
    })
}

fn decode_streaming_session_not_found<'a, I>(
    status: RpcStatusCode,
    mut lines: I,
) -> Result<ControlClientError, ControlClientError>
where
    I: Iterator<Item = &'a str>,
{
    require_rpc_error_status(
        status,
        RpcStatusCode::NotFound,
        "streaming-session-not-found",
    )?;
    let session = parse_session_ref(&mut lines)?;
    reject_trailing(lines.next())?;
    Ok(ControlClientError::Streaming {
        source: StreamingApiError::SessionNotFound { session },
    })
}

fn decode_generic_rpc_status<'a, I>(
    status: RpcStatusCode,
    reason: &str,
    mut lines: I,
) -> Result<ControlClientError, ControlClientError>
where
    I: Iterator<Item = &'a str>,
{
    let message = match lines.next() {
        Some(line) => parse_hex_string_line(Some(line), "message=")?,
        None => reason.to_owned(),
    };
    reject_trailing(lines.next())?;
    Ok(ControlClientError::RpcStatus { status, message })
}

pub(super) fn require_rpc_error_status(
    actual: RpcStatusCode,
    expected: RpcStatusCode,
    reason: &'static str,
) -> Result<(), ControlClientError> {
    if actual != expected {
        return Err(rpc_decode(format!(
            "RPC error `{reason}` used status `{}` instead of `{}`",
            rpc_status_code_wire_name(actual),
            rpc_status_code_wire_name(expected),
        )));
    }
    Ok(())
}

pub(super) fn decode_attached_response(body: &[u8]) -> Result<Attached, ControlClientError> {
    let text = response_text(body)?;
    let mut lines = text.lines();
    expect_header(lines.next(), "crucible.rpc/attached-response")?;
    let session = parse_session_ref(&mut lines)?;
    let event_log_len = parse_u64_line(lines.next(), "event-log-len=")?;
    let state = parse_state_line(lines.next())?;
    let version = parse_current_version_line(lines.next())?;
    let capabilities = parse_capabilities_line(lines.next())?;
    let mut snapshot = parse_attach_snapshot_line(lines.next())?;
    let trailing = lines.next();
    let reproduction = match trailing {
        Some(line) if line.starts_with("reproduction=") => {
            parse_reproduction_records_line(Some(line))?
        }
        Some(_) => {
            return Err(rpc_decode("unexpected trailing fields in RPC response"));
        }
        None => Vec::new(),
    };
    if let Some(snapshot) = &mut snapshot {
        snapshot.reproduction = reproduction;
    } else if !reproduction.is_empty() {
        return Err(rpc_decode(
            "attached response carried reproduction without snapshot",
        ));
    }
    reject_trailing(lines.next())?;
    Ok(Attached {
        session,
        event_log_len,
        state,
        version,
        capabilities,
        snapshot,
    })
}

pub(super) fn decode_send_response(body: &[u8]) -> Result<SendResponse, ControlClientError> {
    let text = response_text(body)?;
    let mut lines = text.lines();
    expect_header(lines.next(), "crucible.rpc/send-response")?;
    let command_id = parse_u64_line(lines.next(), "command-id=")?;
    let command_kind = parse_command_kind_line(lines.next(), "command=")?;
    let status = parse_command_status_line(lines.next())?;
    let state_update = parse_state_update_line(lines.next())?;
    let query_result = parse_query_result_line(lines.next())?;
    let next = lines.next();
    let (breakpoint_id, savepoint_line) = match next {
        Some(line) if line.starts_with("breakpoint-id=") => {
            (parse_breakpoint_id_line(Some(line))?, lines.next())
        }
        Some(line) if line.starts_with("savepoint-info=") => (None, Some(line)),
        Some(_) => return Err(rpc_decode("unexpected trailing fields in RPC response")),
        None => (None, None),
    };
    let savepoint_info = match savepoint_line {
        Some(line) if line.starts_with("savepoint-info=") => parse_savepoint_info_line(Some(line))?,
        Some(_) => return Err(rpc_decode("unexpected trailing fields in RPC response")),
        None => None,
    };
    reject_trailing(lines.next())?;
    Ok(SendResponse {
        result: CommandResult {
            command_id,
            command_kind,
            status,
        },
        state_update,
        query_result,
        breakpoint_id,
        savepoint_info,
    })
}

pub(super) fn decode_streaming_frame(body: &[u8]) -> Result<RpcStreamingFrame, ControlClientError> {
    let text = response_text(body)?;
    match text.lines().next() {
        Some("crucible.rpc/event-frame") => {
            decode_streaming_event_frame(body).map(RpcStreamingFrame::Event)
        }
        Some("crucible.rpc/state-update-frame") => {
            decode_streaming_state_update_frame(body).map(RpcStreamingFrame::StateUpdate)
        }
        Some(header) => Err(rpc_decode(format!(
            "unexpected RPC stream message header `{header}`"
        ))),
        None => Err(rpc_decode("empty RPC stream message")),
    }
}

pub(super) fn decode_streaming_event_frame(
    body: &[u8],
) -> Result<StreamingEventFrame, ControlClientError> {
    let text = response_text(body)?;
    let mut lines = text.lines();
    expect_header(lines.next(), "crucible.rpc/event-frame")?;
    let generation = parse_u64_line(lines.next(), "generation=")?;
    let cursor = EventLogCursor::new(parse_u64_line(lines.next(), "cursor=")?);
    let next_cursor = EventLogCursor::new(parse_u64_line(lines.next(), "next-cursor=")?);
    let sequence = parse_u64_line(lines.next(), "sequence=")?;
    let virtual_time_ticks = parse_u64_line(lines.next(), "virtual-time-ticks=")?;
    let stamp_tick = parse_u64_line(lines.next(), "stamp-tick=")?;
    let stamp_retired = parse_optional_u64_line(lines.next(), "stamp-retired=")?;
    let stamp_node = parse_optional_hex_string_line(lines.next(), "stamp-node=")?;
    let source = parse_event_source_line(lines.next())?;
    let level = parse_event_level_line(lines.next())?;
    let observational = parse_bool_line(lines.next(), "observational=")?;
    let kind = parse_prefixed_line(lines.next(), "kind=")?.to_owned();
    let attributes = parse_event_attributes(lines)?;
    Ok(StreamingEventFrame {
        generation,
        cursor,
        next_cursor,
        event: OpenSetEventEnvelope {
            sequence,
            at: OpenSetEventTime {
                virtual_time_ticks,
                stamp_tick,
                stamp_retired,
                stamp_node,
            },
            source,
            level,
            observational,
            payload: OpenSetPayload::new(kind, attributes),
        },
    })
}

fn decode_streaming_state_update_frame(
    body: &[u8],
) -> Result<StreamingStateUpdateFrame, ControlClientError> {
    let text = response_text(body)?;
    let mut lines = text.lines();
    expect_header(lines.next(), "crucible.rpc/state-update-frame")?;
    let sequence = parse_u64_line(lines.next(), "sequence=")?;
    let Some(update) = parse_state_update_line(lines.next())? else {
        return Err(rpc_decode("state-update-frame carried no state update"));
    };
    reject_trailing(lines.next())?;
    Ok(StreamingStateUpdateFrame { sequence, update })
}
