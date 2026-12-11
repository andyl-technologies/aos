//! Inbound HTTP/2 RPC request wire parsers backed by `crucible_control_api::wire_parse`.

use crucible_control_api::lifecycle::{
    CreateSessionRequest, DestroySessionRequest, GetReproductionRequest,
    RESUME_OBSERVATION_SOURCE_MAX_BYTES, RESUME_REPLAY_CLOSURE_MAX_BYTES, ResumeObservationSource,
    ResumeReplayClosure, ResumeSessionRequest, SessionRef,
};
use crucible_control_api::open_set::session_command_for_open_set_command_kind;
use crucible_control_api::rpc_abi::{ProtocolVersion, RPC_PROTOCOL_BUILD};
use crucible_control_api::streaming::{AttachRequest, SendRequest};
use crucible_control_api::wire_model::HelloRequest;
use crucible_control_api::wire_parse as api_wire;
use crucible_engine::{Checkpoint, ContentHash, ScenarioDefForm, Schedule, Seed};
use crucible_session::{
    BreakpointDisposition, BreakpointPolicy, BreakpointSpec, SessionCommand, SessionCommandKind,
};

use crate::event_log_stream::EventLogCursor;

use super::query_wire::parse_query_kind_line;

pub(super) fn parse_hello_request(body: &[u8]) -> Result<HelloRequest, String> {
    let text = std::str::from_utf8(body).map_err(|error| error.to_string())?;
    let mut lines = text.lines();
    expect_wire_header(lines.next(), "crucible.rpc/hello-request")?;
    let version = parse_version_line(lines.next(), "version=")?;
    let client_name = parse_wire_line(lines.next(), "client=")?.to_owned();
    reject_extra_line(lines.next())?;
    Ok(HelloRequest::new(client_name, version))
}

fn parse_inline_scenario_lines<'a>(
    lines: &mut impl Iterator<Item = &'a str>,
) -> Result<ScenarioDefForm, String> {
    let id = parse_content_hash_line(lines.next(), "scenario-id=")?;
    let scenario_seed = parse_seed_line(lines.next(), "scenario-seed=")?;
    let app_random_draw_cap = parse_u64_line(lines.next(), "app-random-draw-cap=")?;
    let scenario = parse_scenario_form_line(lines.next(), "scenario-payload=")?;
    let scenario_def = scenario.scenario_def();
    if scenario_def.id() != id {
        return Err(format!(
            "scenario payload id {} did not match request scenario id {}",
            scenario_def.id().to_hex(),
            id.to_hex()
        ));
    }
    if scenario.seed() != scenario_seed {
        return Err(format!(
            "scenario payload seed {} did not match request scenario seed {}",
            scenario.seed().to_hex(),
            scenario_seed.to_hex()
        ));
    }
    if scenario.app_random_draw_cap() != app_random_draw_cap {
        return Err(format!(
            "scenario payload app-random draw cap {} did not match request cap {}",
            scenario.app_random_draw_cap(),
            app_random_draw_cap
        ));
    }
    Ok(scenario)
}

pub(super) fn parse_create_session_request(body: &[u8]) -> Result<CreateSessionRequest, String> {
    let text = std::str::from_utf8(body).map_err(|error| error.to_string())?;
    let mut lines = text.lines();
    expect_wire_header(lines.next(), "crucible.rpc/create-session-request")?;
    match parse_wire_line(lines.next(), "source=")? {
        "scenario-ref" => {
            let name = parse_wire_line(lines.next(), "name=")?.to_owned();
            let seed = parse_seed_line(lines.next(), "seed=")?;
            let start_paused = parse_bool_line(lines.next(), "start-paused=")?;
            reject_extra_line(lines.next())?;
            Ok(CreateSessionRequest::scenario_ref(name, seed).with_start_paused(start_paused))
        }
        "inline" => {
            let scenario = parse_inline_scenario_lines(&mut lines)?;
            let seed = parse_seed_line(lines.next(), "seed=")?;
            let start_paused = parse_bool_line(lines.next(), "start-paused=")?;
            reject_extra_line(lines.next())?;
            Ok(CreateSessionRequest::inline(scenario, seed).with_start_paused(start_paused))
        }
        source => Err(format!("unexpected create-session source `{source}`")),
    }
}

pub(super) fn parse_resume_session_request(body: &[u8]) -> Result<ResumeSessionRequest, String> {
    let text = std::str::from_utf8(body).map_err(|error| error.to_string())?;
    let mut lines = text.lines();
    expect_wire_header(lines.next(), "crucible.rpc/resume-session-request")?;
    let scenario = parse_inline_scenario_lines(&mut lines)?;
    let seed = parse_seed_line(lines.next(), "seed=")?;
    let schedule = parse_schedule_line(lines.next(), "schedule=")?;
    let checkpoint = parse_checkpoint_line(lines.next(), "checkpoint=")?;
    let (replay_closure, first_observation_line) = parse_optional_resume_replay_closure(
        &scenario,
        &schedule,
        &checkpoint,
        lines.next(),
        &mut lines,
    )?;
    let observation_source = parse_resume_observation_source(
        &scenario,
        &schedule,
        &checkpoint,
        first_observation_line,
        &mut lines,
    )?;
    let mut request =
        ResumeSessionRequest::new(scenario, schedule, checkpoint, seed, observation_source);
    if let Some(replay_closure) = replay_closure {
        request = request.with_replay_closure(replay_closure);
    }
    Ok(request)
}

fn parse_optional_resume_replay_closure<'a>(
    scenario: &ScenarioDefForm,
    schedule: &Schedule,
    checkpoint: &Checkpoint,
    first: Option<&'a str>,
    lines: &mut impl Iterator<Item = &'a str>,
) -> Result<(Option<ResumeReplayClosure>, Option<&'a str>), String> {
    let Some(first) = first else {
        return Ok((None, None));
    };
    if first.starts_with("campaign-observation-source-version=") {
        return Ok((None, Some(first)));
    }
    let version = parse_u64_line(Some(first), "campaign-replay-closure-version=")?;
    let version = u32::try_from(version)
        .map_err(|_| String::from("campaign replay closure version exceeds u32"))?;
    let expected_identity =
        parse_content_hash_line(lines.next(), "campaign-replay-closure-identity=")?;
    let expected_size = parse_u64_line(lines.next(), "campaign-replay-closure-size=")?;
    let max_size = u64::try_from(RESUME_REPLAY_CLOSURE_MAX_BYTES)
        .map_err(|_| String::from("campaign replay closure byte bound cannot be represented"))?;
    if expected_size > max_size {
        return Err(format!(
            "campaign replay closure has {expected_size} bytes, maximum is {RESUME_REPLAY_CLOSURE_MAX_BYTES}"
        ));
    }
    let payload_hex = parse_wire_line(lines.next(), "campaign-replay-closure-payload=")?;
    let expected_hex_size = usize::try_from(expected_size)
        .ok()
        .and_then(|size| size.checked_mul(2))
        .ok_or_else(|| String::from("campaign replay closure hex size overflowed"))?;
    if payload_hex.len() != expected_hex_size {
        return Err(format!(
            "campaign replay closure payload has {} hex bytes, expected {expected_hex_size}",
            payload_hex.len()
        ));
    }
    let payload = parse_hex_bytes(payload_hex)?;

    let actual_size = u64::try_from(payload.len())
        .map_err(|_| String::from("campaign replay closure size cannot be represented"))?;
    if actual_size != expected_size {
        return Err(format!(
            "campaign replay closure size {actual_size} did not match bound size {expected_size}"
        ));
    }
    let closure = ResumeReplayClosure::new(scenario, schedule, checkpoint, version, payload)
        .map_err(|error| error.to_string())?;
    if closure.identity() != expected_identity {
        return Err(format!(
            "campaign replay closure identity {} did not match bound identity {}",
            closure.identity().to_hex(),
            expected_identity.to_hex(),
        ));
    }
    Ok((Some(closure), lines.next()))
}

fn parse_resume_observation_source<'a>(
    scenario: &ScenarioDefForm,
    schedule: &Schedule,
    checkpoint: &Checkpoint,
    first: Option<&'a str>,
    lines: &mut impl Iterator<Item = &'a str>,
) -> Result<ResumeObservationSource, String> {
    let first = first.ok_or_else(|| {
        String::from("resume request is missing an authenticated campaign observation source")
    })?;
    let version = parse_u64_line(Some(first), "campaign-observation-source-version=")?;
    let version = u32::try_from(version)
        .map_err(|_| String::from("campaign observation source version exceeds u32"))?;
    let expected_identity =
        parse_content_hash_line(lines.next(), "campaign-observation-source-identity=")?;
    let proof_size = parse_u64_line(lines.next(), "campaign-observation-source-proof-size=")?;
    let proof_hex = parse_wire_line(lines.next(), "campaign-observation-source-proof=")?;
    let evidence_size = parse_u64_line(lines.next(), "campaign-observation-source-evidence-size=")?;
    let evidence_hex = parse_wire_line(lines.next(), "campaign-observation-source-evidence=")?;
    reject_extra_line(lines.next())?;

    let maximum = u64::try_from(RESUME_OBSERVATION_SOURCE_MAX_BYTES)
        .map_err(|_| String::from("campaign observation source bound cannot be represented"))?;
    let total = proof_size
        .checked_add(evidence_size)
        .ok_or_else(|| String::from("campaign observation source size overflowed"))?;
    if total > maximum {
        return Err(format!(
            "campaign observation source has {total} bytes, maximum is {RESUME_OBSERVATION_SOURCE_MAX_BYTES}"
        ));
    }
    let proof =
        parse_sized_hex_payload(proof_hex, proof_size, "campaign observation source proof")?;
    let evidence = parse_sized_hex_payload(
        evidence_hex,
        evidence_size,
        "campaign observation source evidence",
    )?;
    let source =
        ResumeObservationSource::new(scenario, schedule, checkpoint, version, proof, evidence)
            .map_err(|error| error.to_string())?;
    if source.identity() != expected_identity {
        return Err(format!(
            "campaign observation source identity {} did not match bound identity {}",
            source.identity().to_hex(),
            expected_identity.to_hex(),
        ));
    }
    Ok(source)
}

fn parse_sized_hex_payload(
    encoded: &str,
    expected_size: u64,
    name: &str,
) -> Result<Vec<u8>, String> {
    let expected_hex_size = usize::try_from(expected_size)
        .ok()
        .and_then(|size| size.checked_mul(2))
        .ok_or_else(|| format!("{name} hex size overflowed"))?;
    if encoded.len() != expected_hex_size {
        return Err(format!(
            "{name} has {} hex bytes, expected {expected_hex_size}",
            encoded.len()
        ));
    }
    let payload = parse_hex_bytes(encoded)?;
    let actual_size =
        u64::try_from(payload.len()).map_err(|_| format!("{name} size cannot be represented"))?;
    if actual_size != expected_size {
        return Err(format!(
            "{name} size {actual_size} did not match bound size {expected_size}"
        ));
    }
    Ok(payload)
}

pub(super) fn parse_destroy_session_request(body: &[u8]) -> Result<DestroySessionRequest, String> {
    let text = std::str::from_utf8(body).map_err(|error| error.to_string())?;
    let mut lines = text.lines();
    expect_wire_header(lines.next(), "crucible.rpc/destroy-session-request")?;
    let session = parse_session_ref(&mut lines)?;
    let expected_epoch = parse_optional_epoch_line(lines.next(), "expected-epoch=")?;
    reject_extra_line(lines.next())?;
    let mut request = DestroySessionRequest::new(session);
    if let Some(expected_epoch) = expected_epoch {
        request = request.with_expected_epoch(expected_epoch);
    }
    Ok(request)
}

pub(super) fn parse_get_reproduction_request(
    body: &[u8],
) -> Result<GetReproductionRequest, String> {
    let text = std::str::from_utf8(body).map_err(|error| error.to_string())?;
    let mut lines = text.lines();
    expect_wire_header(lines.next(), "crucible.rpc/get-reproduction-request")?;
    let session = parse_session_ref(&mut lines)?;
    let expected_epoch = parse_optional_epoch_line(lines.next(), "expected-epoch=")?;
    reject_extra_line(lines.next())?;
    let mut request = GetReproductionRequest::new(session);
    if let Some(expected_epoch) = expected_epoch {
        request = request.with_expected_epoch(expected_epoch);
    }
    Ok(request)
}

pub(super) fn parse_attach_request(body: &[u8]) -> Result<AttachRequest, String> {
    let text = std::str::from_utf8(body).map_err(|error| error.to_string())?;
    let mut lines = text.lines();
    expect_wire_header(lines.next(), "crucible.rpc/attach-request")?;
    let session = parse_session_ref(&mut lines)?;
    let expected_epoch = parse_optional_epoch_line(lines.next(), "expected-epoch=")?;
    let from = EventLogCursor::new(parse_u64_line(lines.next(), "from-seq=")?);
    let client_name = parse_wire_line(lines.next(), "client-name=")?.to_owned();
    reject_extra_line(lines.next())?;
    let mut request = AttachRequest::new(session)
        .with_cursor(from)
        .with_client_name(client_name);
    if let Some(expected_epoch) = expected_epoch {
        request = request.with_expected_epoch(expected_epoch);
    }
    Ok(request)
}

pub(super) fn parse_send_request(body: &[u8]) -> Result<SendRequest, String> {
    let text = std::str::from_utf8(body).map_err(|error| error.to_string())?;
    let mut lines = text.lines();
    expect_wire_header(lines.next(), "crucible.rpc/send-request")?;
    let session = parse_session_ref(&mut lines)?;
    let expected_epoch = parse_optional_epoch_line(lines.next(), "expected-epoch=")?;
    let command_id = parse_u64_line(lines.next(), "command-id=")?;
    let command_line = lines.next();
    let mut query_line = None;
    let mut savepoint_label_line = None;
    let mut step_duration_line = None;
    let mut breakpoint_predicate_line = None;
    let mut breakpoint_disposition_line = None;
    let mut breakpoint_policy_line = None;
    for line in lines {
        if line.starts_with("query=") {
            set_unique_payload_line(&mut query_line, line, "query")?;
        } else if line.starts_with("savepoint-label=") {
            set_unique_payload_line(&mut savepoint_label_line, line, "savepoint label")?;
        } else if line.starts_with("step-duration-ticks=") {
            set_unique_payload_line(&mut step_duration_line, line, "step duration")?;
        } else if line.starts_with("breakpoint-predicate=") {
            set_unique_payload_line(&mut breakpoint_predicate_line, line, "breakpoint predicate")?;
        } else if line.starts_with("breakpoint-disposition=") {
            set_unique_payload_line(
                &mut breakpoint_disposition_line,
                line,
                "breakpoint disposition",
            )?;
        } else if line.starts_with("breakpoint-policy=") {
            set_unique_payload_line(&mut breakpoint_policy_line, line, "breakpoint policy")?;
        } else {
            return Err(format!("unexpected trailing RPC request field `{line}`"));
        }
    }
    let command = parse_session_command(
        command_line,
        "command=",
        query_line,
        savepoint_label_line,
        step_duration_line,
        breakpoint_predicate_line,
        breakpoint_disposition_line,
        breakpoint_policy_line,
    )?;
    let mut request = SendRequest::new(session, command_id, command);
    if let Some(expected_epoch) = expected_epoch {
        request = request.with_expected_epoch(expected_epoch);
    }
    Ok(request)
}

fn set_unique_payload_line<'a>(
    slot: &mut Option<&'a str>,
    line: &'a str,
    label: &'static str,
) -> Result<(), String> {
    if slot.replace(line).is_some() {
        return Err(format!("duplicate {label} payload"));
    }
    Ok(())
}

pub(super) fn parse_session_ref<'a, I>(lines: &mut I) -> Result<SessionRef, String>
where
    I: Iterator<Item = &'a str>,
{
    Ok(api_wire::parse_session_ref(lines)?)
}

fn parse_version_line(line: Option<&str>, prefix: &'static str) -> Result<ProtocolVersion, String> {
    let value = parse_wire_line(line, prefix)?;
    let Some((semver, build)) = value.split_once('+') else {
        return Err(format!("version `{value}` is missing build metadata"));
    };
    if build != RPC_PROTOCOL_BUILD {
        return Err(format!("unsupported RPC build `{build}`"));
    }
    let mut fields = semver.split('.');
    let major = api_wire::parse_u16_field(fields.next(), "version major")?;
    let minor = api_wire::parse_u16_field(fields.next(), "version minor")?;
    let patch = api_wire::parse_u16_field(fields.next(), "version patch")?;
    if fields.next().is_some() {
        return Err(format!("version `{value}` has too many fields"));
    }
    Ok(ProtocolVersion {
        major,
        minor,
        patch,
        build: RPC_PROTOCOL_BUILD,
    })
}

pub(super) fn parse_u64_line(line: Option<&str>, prefix: &'static str) -> Result<u64, String> {
    Ok(api_wire::parse_u64_line(line, prefix)?)
}

fn parse_optional_epoch_line(
    line: Option<&str>,
    prefix: &'static str,
) -> Result<Option<u64>, String> {
    Ok(api_wire::parse_optional_u64_line(line, prefix)?)
}

// crucible-lint: allow rust-allow -- local exception is documented at the allow site.
#[allow(clippy::too_many_arguments)]
fn parse_session_command(
    line: Option<&str>,
    prefix: &'static str,
    query_line: Option<&str>,
    savepoint_label_line: Option<&str>,
    step_duration_line: Option<&str>,
    breakpoint_predicate_line: Option<&str>,
    breakpoint_disposition_line: Option<&str>,
    breakpoint_policy_line: Option<&str>,
) -> Result<SessionCommand, String> {
    let command_kind_wire = parse_wire_line(line, prefix)?;
    let command_kind = session_command_for_open_set_command_kind(command_kind_wire)
        .ok_or_else(|| format!("unknown command `{command_kind_wire}`"))?;
    if command_kind == SessionCommandKind::Query {
        if savepoint_label_line.is_some() {
            return Err(format!(
                "command `{command_kind_wire}` does not accept a savepoint label"
            ));
        }
        if step_duration_line.is_some() {
            return Err(format!(
                "command `{command_kind_wire}` does not accept a step duration"
            ));
        }
        reject_breakpoint_payload_fields(
            command_kind_wire,
            breakpoint_predicate_line,
            breakpoint_disposition_line,
            breakpoint_policy_line,
        )?;
        let query_line = query_line
            .ok_or_else(|| format!("command `{command_kind_wire}` requires a query payload"))?;
        return Ok(SessionCommand::Query {
            kind: parse_query_kind_line(Some(query_line))?,
            reply: crucible_session::CommandReply::discard(),
        });
    } else if command_kind == SessionCommandKind::CreateSavepoint {
        if query_line.is_some() {
            return Err(format!(
                "command `{command_kind_wire}` does not accept a query payload"
            ));
        }
        if step_duration_line.is_some() {
            return Err(format!(
                "command `{command_kind_wire}` does not accept a step duration"
            ));
        }
        reject_breakpoint_payload_fields(
            command_kind_wire,
            breakpoint_predicate_line,
            breakpoint_disposition_line,
            breakpoint_policy_line,
        )?;
        let label = match savepoint_label_line {
            Some(line) => parse_hex_string_field(
                Some(parse_wire_line(Some(line), "savepoint-label=")?),
                "savepoint label",
            )?,
            None => String::from("lifecycle-model"),
        };
        return Ok(SessionCommand::CreateSavepoint {
            label,
            reply: crucible_session::CommandReply::discard(),
        });
    } else if command_kind == SessionCommandKind::StepDuration {
        if query_line.is_some() {
            return Err(format!(
                "command `{command_kind_wire}` does not accept a query payload"
            ));
        }
        if savepoint_label_line.is_some() {
            return Err(format!(
                "command `{command_kind_wire}` does not accept a savepoint label"
            ));
        }
        reject_breakpoint_payload_fields(
            command_kind_wire,
            breakpoint_predicate_line,
            breakpoint_disposition_line,
            breakpoint_policy_line,
        )?;
        let ticks = match step_duration_line {
            Some(line) => parse_u64_line(Some(line), "step-duration-ticks=")?,
            None => crucible_session::StepMode::DEFAULT_DURATION.ticks,
        };
        return Ok(SessionCommand::Step {
            mode: crucible_session::StepMode::Duration(crucible_engine::SimDuration { ticks }),
        });
    } else if command_kind == SessionCommandKind::SetBreakpoint {
        if query_line.is_some() {
            return Err(format!(
                "command `{command_kind_wire}` does not accept a query payload"
            ));
        }
        if savepoint_label_line.is_some() {
            return Err(format!(
                "command `{command_kind_wire}` does not accept a savepoint label"
            ));
        }
        if step_duration_line.is_some() {
            return Err(format!(
                "command `{command_kind_wire}` does not accept a step duration"
            ));
        }
        let spec = parse_breakpoint_spec_lines(
            command_kind_wire,
            breakpoint_predicate_line,
            breakpoint_disposition_line,
            breakpoint_policy_line,
        )?;
        return Ok(SessionCommand::SetBreakpoint {
            spec,
            reply: crucible_session::CommandReply::discard(),
        });
    } else if query_line.is_some() {
        return Err(format!(
            "command `{command_kind_wire}` does not accept a query payload"
        ));
    } else if savepoint_label_line.is_some() {
        return Err(format!(
            "command `{command_kind_wire}` does not accept a savepoint label"
        ));
    } else if step_duration_line.is_some() {
        return Err(format!(
            "command `{command_kind_wire}` does not accept a step duration"
        ));
    } else {
        reject_breakpoint_payload_fields(
            command_kind_wire,
            breakpoint_predicate_line,
            breakpoint_disposition_line,
            breakpoint_policy_line,
        )?;
    }
    command_kind
        .representative_command()
        .ok_or_else(|| format!("command `{command_kind_wire}` has no representative payload"))
}

fn reject_breakpoint_payload_fields(
    command_kind_wire: &str,
    breakpoint_predicate_line: Option<&str>,
    breakpoint_disposition_line: Option<&str>,
    breakpoint_policy_line: Option<&str>,
) -> Result<(), String> {
    if breakpoint_predicate_line.is_some()
        || breakpoint_disposition_line.is_some()
        || breakpoint_policy_line.is_some()
    {
        return Err(format!(
            "command `{command_kind_wire}` does not accept a breakpoint payload"
        ));
    }
    Ok(())
}

fn parse_breakpoint_spec_lines(
    command_kind_wire: &str,
    predicate_line: Option<&str>,
    disposition_line: Option<&str>,
    policy_line: Option<&str>,
) -> Result<BreakpointSpec, String> {
    let predicate_line = predicate_line
        .ok_or_else(|| format!("command `{command_kind_wire}` requires a breakpoint predicate"))?;
    let disposition_line = disposition_line.ok_or_else(|| {
        format!("command `{command_kind_wire}` requires a breakpoint disposition")
    })?;
    let policy_line = policy_line
        .ok_or_else(|| format!("command `{command_kind_wire}` requires a breakpoint policy"))?;
    let predicate = parse_breakpoint_predicate_line(Some(predicate_line))?;
    let disposition = parse_breakpoint_disposition_line(Some(disposition_line))?;
    let policy = parse_breakpoint_policy_line(Some(policy_line))?;
    Ok(BreakpointSpec {
        predicate,
        disposition,
        policy,
    })
}

fn parse_breakpoint_predicate_line(
    line: Option<&str>,
) -> Result<crucible_engine::Predicate, String> {
    let value = parse_wire_line(line, "breakpoint-predicate=")?;
    let bytes = parse_hex_bytes(value)?;
    crucible_engine::Predicate::from_compact_binary(&bytes)
        .map_err(|error| format!("invalid breakpoint predicate: {error}"))
}

fn parse_breakpoint_disposition_line(line: Option<&str>) -> Result<BreakpointDisposition, String> {
    let value = parse_wire_line(line, "breakpoint-disposition=")?;
    if value == "suspend" {
        return Ok(BreakpointDisposition::Suspend);
    }
    if value == "trace" {
        return Ok(BreakpointDisposition::Trace);
    }
    let Some(action) = value.strip_prefix("action:") else {
        return Err(format!("invalid breakpoint disposition `{value}`"));
    };
    let bytes = parse_hex_bytes(action)?;
    let action = crucible_engine::Action::from_compact_binary(&bytes)
        .map_err(|error| format!("invalid breakpoint action disposition: {error}"))?;
    Ok(BreakpointDisposition::Action(action))
}

fn parse_breakpoint_policy_line(line: Option<&str>) -> Result<BreakpointPolicy, String> {
    match parse_wire_line(line, "breakpoint-policy=")? {
        "one-shot" => Ok(BreakpointPolicy::OneShot),
        "repeatable" => Ok(BreakpointPolicy::Repeatable),
        value => Err(format!("invalid breakpoint policy `{value}`")),
    }
}

pub(super) fn reject_extra_query_field(field: Option<&str>) -> Result<(), String> {
    if field.is_some() {
        return Err(String::from("unexpected extra query fields"));
    }
    Ok(())
}

fn parse_seed_line(line: Option<&str>, prefix: &'static str) -> Result<Seed, String> {
    Ok(api_wire::parse_seed_line(line, prefix)?)
}

fn parse_content_hash_line(
    line: Option<&str>,
    prefix: &'static str,
) -> Result<ContentHash, String> {
    Ok(api_wire::parse_content_hash_line(line, prefix)?)
}

fn parse_schedule_line(line: Option<&str>, prefix: &'static str) -> Result<Schedule, String> {
    let value = parse_wire_line(line, prefix)?;
    let bytes = parse_hex_bytes(value)?;
    Schedule::from_compact_binary(&bytes).map_err(|error| format!("invalid schedule: {error}"))
}

fn parse_scenario_form_line(
    line: Option<&str>,
    prefix: &'static str,
) -> Result<ScenarioDefForm, String> {
    let value = parse_wire_line(line, prefix)?;
    let bytes = parse_hex_bytes(value)?;
    ScenarioDefForm::from_compact_binary(&bytes)
        .map_err(|error| format!("invalid scenario form: {error}"))
}

fn parse_checkpoint_line(line: Option<&str>, prefix: &'static str) -> Result<Checkpoint, String> {
    let value = parse_wire_line(line, prefix)?;
    let bytes = parse_hex_bytes(value)?;
    Checkpoint::from_compact_binary(&bytes).map_err(|error| format!("invalid checkpoint: {error}"))
}

pub(super) fn parse_hex_string_field(
    value: Option<&str>,
    label: &'static str,
) -> Result<String, String> {
    Ok(api_wire::parse_hex_string_field(value, label)?)
}

pub(super) fn parse_hex_bytes(value: &str) -> Result<Vec<u8>, String> {
    Ok(api_wire::parse_hex_bytes(value)?)
}

pub(super) fn parse_bool_line(line: Option<&str>, prefix: &'static str) -> Result<bool, String> {
    Ok(api_wire::parse_bool_line(line, prefix)?)
}

// crucible-lint: allow stringly-error -- this private wire parser returns bounded diagnostics that its typed transport boundary immediately encodes.
pub(super) fn expect_wire_header(line: Option<&str>, expected: &'static str) -> Result<(), String> {
    Ok(api_wire::expect_header(line, expected, "request")?)
}

// crucible-lint: allow stringly-error -- this private wire parser returns bounded diagnostics that its typed transport boundary immediately encodes.
pub(super) fn parse_wire_line<'a>(
    line: Option<&'a str>,
    prefix: &'static str,
) -> Result<&'a str, String> {
    Ok(api_wire::parse_prefixed_line(line, prefix)?)
}

#[derive(Debug, thiserror::Error)]
#[error("unexpected trailing RPC request field `{field}`")]
pub(super) struct UnexpectedRpcRequestField {
    field: String,
}

impl From<UnexpectedRpcRequestField> for String {
    fn from(error: UnexpectedRpcRequestField) -> Self {
        error.to_string()
    }
}

pub(super) fn reject_extra_line(line: Option<&str>) -> Result<(), UnexpectedRpcRequestField> {
    if let Some(line) = line {
        return Err(UnexpectedRpcRequestField {
            field: line.to_owned(),
        });
    }
    Ok(())
}
