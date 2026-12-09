//! Outbound HTTP/2 RPC request wire encoders.

use crucible_control_api::lifecycle::{
    CreateSessionRequest, CreateSessionSource, DestroySessionRequest, GetReproductionRequest,
    ResumeSessionRequest,
};
use crucible_control_api::open_set::open_set_command_kind;
use crucible_control_api::streaming::{AttachRequest, SendRequest};
use crucible_session::{
    BreakpointDisposition, BreakpointPolicy, QueryKind, SessionCommand, SessionCommandKind,
    StepMode,
};

use super::error::ControlClientError;
use super::query_result::{command_kind_name, hex_encode, push_line, push_session_ref};

pub(super) fn encode_create_session_request(request: &CreateSessionRequest) -> Vec<u8> {
    let mut output = String::new();
    output.push_str("crucible.rpc/create-session-request\n");
    match &request.source {
        CreateSessionSource::ScenarioRef { name } => {
            push_line(&mut output, "source", "scenario-ref");
            push_line(&mut output, "name", name);
        }
        CreateSessionSource::Inline { scenario } => {
            let scenario_def = scenario.scenario_def();
            push_line(&mut output, "source", "inline");
            push_line(&mut output, "scenario-id", &scenario_def.id().to_hex());
            push_line(&mut output, "scenario-seed", &scenario_def.seed().to_hex());
            push_line(
                &mut output,
                "app-random-draw-cap",
                &scenario_def.app_random_draw_cap().to_string(),
            );
            push_line(
                &mut output,
                "scenario-payload",
                &hex_encode(&scenario.to_compact_binary()),
            );
        }
    }
    push_line(&mut output, "seed", &request.seed.to_hex());
    push_line(
        &mut output,
        "start-paused",
        if request.start_paused {
            "true"
        } else {
            "false"
        },
    );
    output.into_bytes()
}

pub(super) fn encode_resume_session_request(
    request: &ResumeSessionRequest,
) -> Result<Vec<u8>, ControlClientError> {
    let scenario_binary = request.scenario.to_compact_binary();
    let schedule_binary = request.schedule.to_compact_binary();
    let checkpoint_binary = request.checkpoint.to_compact_binary();
    let model_wire_bytes = scenario_binary
        .len()
        .saturating_add(schedule_binary.len())
        .saturating_add(checkpoint_binary.len())
        .saturating_mul(2);
    crucible_control_api::validate_inline_resume_payload_bytes(
        "resume-model-envelope",
        model_wire_bytes,
        crucible_control_api::RESUME_INLINE_MODEL_ENVELOPE_MAX_BYTES,
    )?;

    let mut output = String::new();
    output.push_str("crucible.rpc/resume-session-request\n");
    push_line(&mut output, "scenario-id", &request.scenario.id().to_hex());
    push_line(
        &mut output,
        "scenario-seed",
        &request.scenario.seed().to_hex(),
    );
    push_line(
        &mut output,
        "app-random-draw-cap",
        &request.scenario.app_random_draw_cap().to_string(),
    );
    push_line(
        &mut output,
        "scenario-payload",
        &hex_encode(&scenario_binary),
    );
    push_line(&mut output, "seed", &request.seed.to_hex());
    push_line(&mut output, "schedule", &hex_encode(&schedule_binary));
    push_line(&mut output, "checkpoint", &hex_encode(&checkpoint_binary));
    if let Some(closure) = &request.replay_closure {
        crucible_control_api::validate_inline_resume_payload_bytes(
            "resume-replay-closure",
            closure.payload_len(),
            crucible_control_api::RESUME_REPLAY_CLOSURE_MAX_BYTES,
        )?;
        push_line(
            &mut output,
            "campaign-replay-closure-version",
            &closure.schema_version().to_string(),
        );
        push_line(
            &mut output,
            "campaign-replay-closure-identity",
            &closure.identity().to_hex(),
        );
        push_line(
            &mut output,
            "campaign-replay-closure-size",
            &closure.payload_len().to_string(),
        );
        push_line(
            &mut output,
            "campaign-replay-closure-payload",
            &hex_encode(closure.payload()),
        );
    }
    let source = &request.observation_source;
    crucible_control_api::validate_inline_resume_payload_bytes(
        "resume-observation-source",
        source.payload_len(),
        crucible_control_api::RESUME_OBSERVATION_SOURCE_MAX_BYTES,
    )?;
    push_line(
        &mut output,
        "campaign-observation-source-version",
        &source.schema_version().to_string(),
    );
    push_line(
        &mut output,
        "campaign-observation-source-identity",
        &source.identity().to_hex(),
    );
    push_line(
        &mut output,
        "campaign-observation-source-proof-size",
        &source.proof().len().to_string(),
    );
    push_line(
        &mut output,
        "campaign-observation-source-proof",
        &hex_encode(source.proof()),
    );
    push_line(
        &mut output,
        "campaign-observation-source-evidence-size",
        &source.evidence().len().to_string(),
    );
    push_line(
        &mut output,
        "campaign-observation-source-evidence",
        &hex_encode(source.evidence()),
    );
    let bytes = output.into_bytes();
    crucible_control_api::validate_inline_resume_payload_bytes(
        "resume-session-rpc-body",
        bytes.len(),
        crucible_control_api::RESUME_SESSION_RPC_INLINE_MAX_BYTES,
    )?;
    Ok(bytes)
}

pub(super) fn encode_destroy_session_request(request: &DestroySessionRequest) -> Vec<u8> {
    let mut output = String::new();
    output.push_str("crucible.rpc/destroy-session-request\n");
    push_session_ref(&mut output, request.session);
    match request.expected_epoch {
        Some(epoch) => push_line(&mut output, "expected-epoch", &epoch.to_string()),
        None => push_line(&mut output, "expected-epoch", "none"),
    }
    output.into_bytes()
}

pub(super) fn encode_get_reproduction_request(request: &GetReproductionRequest) -> Vec<u8> {
    let mut output = String::new();
    output.push_str("crucible.rpc/get-reproduction-request\n");
    push_session_ref(&mut output, request.session);
    match request.expected_epoch {
        Some(epoch) => push_line(&mut output, "expected-epoch", &epoch.to_string()),
        None => push_line(&mut output, "expected-epoch", "none"),
    }
    output.into_bytes()
}

pub(super) fn encode_attach_request(request: &AttachRequest) -> Vec<u8> {
    let mut output = String::new();
    output.push_str("crucible.rpc/attach-request\n");
    push_session_ref(&mut output, request.session);
    match request.expected_epoch {
        Some(epoch) => push_line(&mut output, "expected-epoch", &epoch.to_string()),
        None => push_line(&mut output, "expected-epoch", "none"),
    }
    push_line(
        &mut output,
        "from-seq",
        &request.from.next_sequence.to_string(),
    );
    push_line(&mut output, "client-name", &request.client_name);
    output.into_bytes()
}

pub(super) fn encode_send_request(request: &SendRequest) -> Vec<u8> {
    let mut output = String::new();
    output.push_str("crucible.rpc/send-request\n");
    push_session_ref(&mut output, request.session);
    match request.expected_epoch {
        Some(epoch) => push_line(&mut output, "expected-epoch", &epoch.to_string()),
        None => push_line(&mut output, "expected-epoch", "none"),
    }
    push_line(&mut output, "command-id", &request.command_id.to_string());
    let command_kind = SessionCommandKind::from(&request.command);
    let command_kind = open_set_command_kind(command_kind)
        .unwrap_or_else(|| format!("crucible.cmd.{}", command_kind_name(command_kind)));
    push_line(&mut output, "command", &command_kind);
    if let SessionCommand::Query { kind, .. } = &request.command {
        push_line(&mut output, "query", &query_kind_request_wire(kind));
    } else if let SessionCommand::SetBreakpoint { spec, .. } = &request.command {
        push_line(
            &mut output,
            "breakpoint-predicate",
            &hex_encode(&spec.predicate.to_compact_binary()),
        );
        push_line(
            &mut output,
            "breakpoint-disposition",
            &breakpoint_disposition_request_wire(&spec.disposition),
        );
        push_line(
            &mut output,
            "breakpoint-policy",
            breakpoint_policy_request_wire(spec.policy),
        );
    } else if let SessionCommand::CreateSavepoint { label, .. } = &request.command {
        push_line(
            &mut output,
            "savepoint-label",
            &hex_encode(label.as_bytes()),
        );
    } else if let SessionCommand::Step {
        mode: StepMode::Duration(duration),
    } = &request.command
    {
        push_line(
            &mut output,
            "step-duration-ticks",
            &duration.ticks.to_string(),
        );
    }
    output.into_bytes()
}

pub(super) fn validate_rpc_send_request(_request: &SendRequest) -> Result<(), ControlClientError> {
    Ok(())
}

fn query_kind_request_wire(kind: &QueryKind) -> String {
    match kind {
        QueryKind::Snapshot => String::from("snapshot"),
        QueryKind::BreakpointFirings => String::from("breakpoint-firings"),
        QueryKind::State => String::from("state"),
        QueryKind::EventLogLength => String::from("event-log-length"),
        QueryKind::SearchFrontier => String::from("search-frontier"),
        QueryKind::ResolvedEffectTrace => String::from("resolved-effect-trace"),
        QueryKind::ExecutionFingerprint { node } => {
            format!("execution-fingerprint|{}", hex_encode(node.name.as_bytes()))
        }
        QueryKind::DebugOperatorEndpoint => String::from("debug-operator-endpoint"),
    }
}

fn breakpoint_disposition_request_wire(disposition: &BreakpointDisposition) -> String {
    match disposition {
        BreakpointDisposition::Suspend => String::from("suspend"),
        BreakpointDisposition::Trace => String::from("trace"),
        BreakpointDisposition::Action(action) => {
            format!("action:{}", hex_encode(&action.to_compact_binary()))
        }
    }
}

fn breakpoint_policy_request_wire(policy: BreakpointPolicy) -> &'static str {
    match policy {
        BreakpointPolicy::OneShot => "one-shot",
        BreakpointPolicy::Repeatable => "repeatable",
    }
}
