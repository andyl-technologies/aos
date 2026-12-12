//! Watch status formatting, session command labels, and canonical outcome logs.

use super::*;

pub(in super::super) fn canonical_debug_session_ref(
    session: crucible_control_api::SessionRef,
) -> String {
    format!(
        "{}:{}:{}",
        session.id.value,
        session.epoch,
        session.seed.to_hex()
    )
}

// crucible-lint: allow host-nondeterminism-state -- formatting a validated API summary cannot admit host-derived engine state.
pub(in super::super) fn run_watch_status(session: &crucible_control_api::SessionSummary) -> String {
    format!(
        "state={}\tfrontier_ticks={}\tquanta={}\toutcome={}\tsavepoint={}",
        format!("{:?}", session.state).to_ascii_lowercase(),
        session.frontier.ticks,
        session.quanta_stepped,
        terminal_outcome_label(session.outcome),
        session
            .terminal_savepoint
            .map(format_content_hash_ref)
            .unwrap_or_else(|| String::from("none"))
    )
}

pub(super) fn run_snapshot_watch_status(
    snapshot: &crucible_session::EngineSnapshot,
    outcome: Option<OutcomeKind>,
) -> String {
    format!(
        "state=stopped\tfrontier_ticks={}\tquanta={}\toutcome={}\tsavepoint={}",
        snapshot.frontier.ticks,
        snapshot.quanta,
        terminal_outcome_label(outcome),
        snapshot
            .terminal_savepoint
            .as_ref()
            .map(|checkpoint| format_content_hash_ref(checkpoint.id))
            .unwrap_or_else(|| String::from("none"))
    )
}

pub(in super::super) fn terminal_final_state(
    run_plan: &RunInvocationPlan,
    outcome: Option<OutcomeKind>,
) -> String {
    match run_plan.terminal_condition {
        RunTerminalCondition::Quiescence => match outcome {
            Some(OutcomeKind::Passed) => String::from("quiescent"),
            _ => terminal_outcome_label(outcome).to_string(),
        },
        RunTerminalCondition::VirtualTime => match outcome {
            Some(OutcomeKind::Passed) => String::from("stopped-before-virtual-time"),
            _ => terminal_outcome_label(outcome).to_string(),
        },
        RunTerminalCondition::Stopped => match outcome {
            Some(OutcomeKind::Passed) => String::from("stopped-passed"),
            _ => terminal_outcome_label(outcome).to_string(),
        },
        RunTerminalCondition::Property => match outcome {
            Some(OutcomeKind::Failed) => String::from("property-failed"),
            Some(OutcomeKind::Passed) | None => String::from("property-missing"),
            _ => terminal_outcome_label(outcome).to_string(),
        },
    }
}

pub(in super::super) fn terminal_outcome_label(outcome: Option<OutcomeKind>) -> &'static str {
    match outcome {
        Some(OutcomeKind::Passed) => "passed",
        Some(OutcomeKind::Failed) => "failed",
        Some(OutcomeKind::Timeout) => "timeout",
        Some(OutcomeKind::Crashed) => "crashed",
        Some(OutcomeKind::Stopped) => "stopped",
        None => "unknown",
    }
}

pub(in super::super) fn append_local_double_run_entries(
    outcome: &mut BackendCommandOutcome,
    run_plan: &RunInvocationPlan,
    report: &RunWorkflowReport,
) {
    outcome.canonical_log.push(CanonicalLogEntry {
        sequence: outcome.canonical_log.len() as u64,
        virtual_time_ticks: outcome.canonical_log.len() as u64,
        node: String::from("scenario"),
        kind: String::from("run_scenario"),
        summary: format!("id={}", run_plan.scenario.scenario_id().to_hex()),
    });
    let request_seed = run_plan
        .request_seed
        .unwrap_or_else(|| run_plan.scenario.scenario_def().seed());
    outcome.canonical_log.push(CanonicalLogEntry {
        sequence: outcome.canonical_log.len() as u64,
        virtual_time_ticks: outcome.canonical_log.len() as u64,
        node: String::from("session"),
        kind: String::from("run_seed"),
        summary: request_seed.to_hex(),
    });
    outcome.canonical_log.push(CanonicalLogEntry {
        sequence: outcome.canonical_log.len() as u64,
        virtual_time_ticks: outcome.canonical_log.len() as u64,
        node: String::from("session"),
        kind: String::from("run_terminal_condition"),
        summary: format!("{:?}", run_plan.terminal_condition),
    });
    for state in &report.state_updates {
        outcome.canonical_log.push(CanonicalLogEntry {
            sequence: outcome.canonical_log.len() as u64,
            virtual_time_ticks: outcome.canonical_log.len() as u64,
            node: String::from("session"),
            kind: String::from("run_state_update"),
            summary: state.clone(),
        });
    }
    for event in &report.streamed_events {
        outcome.canonical_log.push(CanonicalLogEntry {
            sequence: outcome.canonical_log.len() as u64,
            virtual_time_ticks: outcome.canonical_log.len() as u64,
            node: String::from("event-log"),
            kind: String::from("run_stream_event"),
            summary: event.clone(),
        });
    }
    for command in &report.acknowledged_commands {
        outcome.canonical_log.push(CanonicalLogEntry {
            sequence: outcome.canonical_log.len() as u64,
            virtual_time_ticks: outcome.canonical_log.len() as u64,
            node: String::from("control"),
            kind: String::from("interactive_ack"),
            summary: session_command_name(*command).to_string(),
        });
    }
    for status in &report.watch_statuses {
        outcome.canonical_log.push(CanonicalLogEntry {
            sequence: outcome.canonical_log.len() as u64,
            virtual_time_ticks: outcome.canonical_log.len() as u64,
            node: String::from("session"),
            kind: String::from("run_watch_status"),
            summary: status.clone(),
        });
    }
    outcome.canonical_log_digest = canonical_log_digest(&outcome.canonical_log);
}

pub(in super::super) fn session_command_name(command: SessionCommandKind) -> &'static str {
    match command {
        SessionCommandKind::Start => "start",
        SessionCommandKind::Continue => "continue",
        SessionCommandKind::Pause => "pause",
        SessionCommandKind::StepQuantum => "step-quantum",
        SessionCommandKind::StepEvent => "step-event",
        SessionCommandKind::StepAssertion => "step-assertion",
        SessionCommandKind::StepTimer => "step-timer",
        SessionCommandKind::StepDuration => "step-duration",
        SessionCommandKind::SetBreakpoint => "set-breakpoint",
        SessionCommandKind::RemoveBreakpoint => "remove-breakpoint",
        SessionCommandKind::CreateSavepoint => "create-savepoint",
        SessionCommandKind::Fork => "fork",
        SessionCommandKind::Query => "query",
        SessionCommandKind::Stop => "stop",
        SessionCommandKind::ExhaustBudget => "exhaust-budget",
        SessionCommandKind::AttachGdb => "attach-gdb",
        SessionCommandKind::DebugGoto => "debug-goto",
        SessionCommandKind::DebugReverseStep => "debug-reverse-step",
        SessionCommandKind::DebugReverseContinue => "debug-reverse-continue",
        SessionCommandKind::DebugForkNonCanonical => "debug-fork-non-canonical",
        SessionCommandKind::GuestIntrospection => "guest-introspection",
    }
}

// crucible-lint: allow host-nondeterminism-state -- this boundary converts a typed transport failure without constructing session state.
pub(in super::super) fn control_client_error(
    error: crucible_control_client::ControlClientError,
) -> CliError {
    backend_error(format!("control API error: {error}"))
}

pub(in super::super) fn backend_command_outcome(
    thin_plan: &CliThinWrapperPlan,
    backend_plan: &BackendSelectionPlan,
    ergonomics_plan: Option<&DeterminismErgonomicsPlan>,
) -> BackendCommandOutcome {
    let canonical_log = backend_canonical_log_entries(thin_plan, backend_plan, ergonomics_plan);
    let canonical_log_digest = canonical_log_digest(&canonical_log);
    let artifact_digest = content_address_bytes(
        format!(
            "artifact\n{:?}\n{}\nseed={}\n",
            thin_plan.subcommand,
            canonical_log_digest,
            ergonomics_plan
                .map(|plan| format_seed(plan.seed.value))
                .unwrap_or_else(|| String::from("artifact-or-savepoint-owned"))
        )
        .as_bytes(),
    );

    BackendCommandOutcome {
        subcommand: backend_plan.subcommand,
        status: BackendCommandStatus::Passed,
        exit_code: 0,
        stdout: vec![format!(
            "outcome\t{:?}\t{}",
            thin_plan.subcommand, canonical_log_digest
        )],
        stderr: Vec::new(),
        canonical_log,
        canonical_log_digest,
        artifact_digest,
        terminal_savepoint: None,
        savepoint_oracle: None,
        save_boundary_evidence: None,
        savepoint_replay_closure: None,
        savepoint_exact_checkpoint: None,
        reproduction_artifact: None,
        side_reproduction_artifacts: Vec::new(),
        host_scheduler_preemption: Vec::new(),
    }
}

pub(in super::super) fn backend_canonical_log_entries(
    thin_plan: &CliThinWrapperPlan,
    backend_plan: &BackendSelectionPlan,
    ergonomics_plan: Option<&DeterminismErgonomicsPlan>,
) -> Vec<CanonicalLogEntry> {
    let mut entries = Vec::new();
    let seed_summary = ergonomics_plan
        .map(|plan| {
            format!(
                "seed={} source={:?}",
                format_seed(plan.seed.value),
                plan.seed.source
            )
        })
        .unwrap_or_else(|| String::from("seed=artifact-or-savepoint-owned"));
    entries.push(CanonicalLogEntry {
        sequence: entries.len() as u64,
        virtual_time_ticks: 0,
        node: String::from("cli"),
        kind: String::from("run_identity"),
        summary: seed_summary,
    });
    entries.push(CanonicalLogEntry {
        sequence: entries.len() as u64,
        virtual_time_ticks: 0,
        node: String::from("cli"),
        kind: String::from("backend_fidelity"),
        summary: format!("{:?}", backend_plan.requested_backend),
    });
    for command in &thin_plan.session_commands {
        entries.push(CanonicalLogEntry {
            sequence: entries.len() as u64,
            virtual_time_ticks: entries.len() as u64,
            node: String::from("session"),
            kind: String::from("session_command"),
            summary: format!("{command:?}"),
        });
    }
    for call in &thin_plan.api_calls {
        entries.push(CanonicalLogEntry {
            sequence: entries.len() as u64,
            virtual_time_ticks: entries.len() as u64,
            node: String::from("api"),
            kind: String::from("api_call"),
            summary: call.control_client_method().to_string(),
        });
    }
    entries
}
