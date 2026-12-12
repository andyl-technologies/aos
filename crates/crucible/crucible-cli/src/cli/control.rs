//! Save control-client workflows, interactive run control, and outcome projection.

use super::*;

#[path = "control/formatting.rs"]
mod formatting;
pub(super) use formatting::*;

#[path = "control/interactive.rs"]
mod interactive;
pub(super) use interactive::*;

#[path = "control/interactive_terminal.rs"]
mod interactive_terminal;
use interactive_terminal::*;

#[path = "control/observation.rs"]
mod observation;
pub(super) use observation::*;

#[path = "control/save_boundary.rs"]
mod save_boundary;
pub(super) use save_boundary::*;

#[path = "control/save_validation.rs"]
mod save_validation;
pub(super) use save_validation::*;

#[path = "control/save_workflow.rs"]
mod save_workflow;
pub(super) use save_workflow::*;

#[path = "control/streaming_events.rs"]
mod streaming_events;
pub(crate) use streaming_events::*;

/// Mutable command counter, acknowledgements, and observed state transitions.
pub(super) struct ControlCommandTrace<'a> {
    pub(super) command_id: &'a mut u64,
    pub(super) acknowledged_commands: &'a mut Vec<SessionCommandKind>,
    pub(super) state_updates: &'a mut Vec<String>,
}

pub(super) async fn run_control_client_workflow_stdin_async<C>(
    client: &C,
    run_plan: &RunInvocationPlan,
    announce_remote_session: bool,
    collect_terminal_fingerprints: bool,
) -> Result<RunWorkflowReport, CliError>
where
    C: ControlClient + Sync,
{
    run_control_client_workflow_with_interactive_driver(
        client,
        run_plan,
        InteractiveCommandDriver::Stdin,
        announce_remote_session,
        false,
        collect_terminal_fingerprints,
    )
    .await
}

pub(super) async fn run_control_client_workflow_with_interactive_driver<C>(
    client: &C,
    run_plan: &RunInvocationPlan,
    interactive_driver: InteractiveCommandDriver<'_>,
    announce_remote_session: bool,
    reject_pending_branch_choices: bool,
    collect_terminal_fingerprints: bool,
) -> Result<RunWorkflowReport, CliError>
where
    C: ControlClient + Sync,
{
    let seed = run_plan
        .request_seed
        .unwrap_or_else(|| run_plan.scenario.scenario_def().seed());
    let request = CreateSessionRequest::inline(run_plan.scenario.scenario_form().clone(), seed)
        .with_start_paused(true);
    let created = client
        .create_session(request)
        .await
        .map_err(control_client_error)?;
    if announce_remote_session {
        eprintln!(
            "crucible: live-session\tref={}",
            canonical_debug_session_ref(created.session)
        );
    }
    let mut control = client
        .control_attach(
            AttachRequest::new(created.session)
                .with_expected_epoch(created.session.epoch)
                .with_client_name("crucible-cli-run"),
        )
        .await
        .map_err(control_client_error)?;

    let mut acknowledged_commands = Vec::new();
    let mut execution_fingerprints = Vec::new();
    let mut command_id = 1;
    acknowledge_stream_command(
        &control,
        &mut command_id,
        SessionCommandKind::Query,
        &mut acknowledged_commands,
    )
    .await?;
    if run_plan.collect_execution_fingerprints {
        query_execution_fingerprint(
            &control,
            &mut command_id,
            run_plan,
            &mut acknowledged_commands,
            &mut execution_fingerprints,
        )
        .await?;
        acknowledge_stream_command(
            &control,
            &mut command_id,
            SessionCommandKind::StepQuantum,
            &mut acknowledged_commands,
        )
        .await?;
        // StepQuantum only transitions the actor to Running before replying;
        // wait for the stepped quantum to reach Paused or Stopped so per-node
        // fingerprint queries cannot race with quantum execution under load.
        wait_for_save_workflow_summary(
            client,
            created.session,
            |summary| {
                matches!(summary.state, LiveStateKind::Stopped)
                    || (matches!(summary.state, LiveStateKind::Paused)
                        && summary.quanta_stepped >= 1)
            },
            "completed execution-fingerprint probe quantum",
            Duration::from_millis(RUN_INTERACTIVE_ACK_QUANTA_BOUND),
        )
        .await?;
        query_execution_fingerprint(
            &control,
            &mut command_id,
            run_plan,
            &mut acknowledged_commands,
            &mut execution_fingerprints,
        )
        .await?;
    }

    let interactive_terminal_evidence = match run_plan.execution_mode {
        RunExecutionMode::ToCompletion => {
            // Budget boundaries are replay evidence. Drive them one quantum at
            // a time so frontend observation latency cannot add a final quantum.
            if run_plan.max_quanta.is_some() || run_plan.max_virtual_time_ticks.is_some() {
                drive_run_to_exact_budget(
                    client,
                    &control,
                    created.session,
                    run_plan.max_virtual_time_ticks,
                    run_plan.max_quanta,
                    &mut command_id,
                    &mut acknowledged_commands,
                )
                .await?;
            } else {
                let probe_boundary = wait_for_save_workflow_summary(
                    client,
                    created.session,
                    |summary| {
                        matches!(
                            summary.state,
                            LiveStateKind::Paused | LiveStateKind::Stopped
                        )
                    },
                    "completed execution-fingerprint probe boundary",
                    Duration::from_millis(RUN_INTERACTIVE_ACK_QUANTA_BOUND),
                )
                .await?;
                if should_continue_after_probe(probe_boundary.state) {
                    acknowledge_stream_command(
                        &control,
                        &mut command_id,
                        SessionCommandKind::Continue,
                        &mut acknowledged_commands,
                    )
                    .await?;
                }
            }
            None
        }
        RunExecutionMode::Interactive => {
            let sampling_plan = collect_terminal_fingerprints.then_some(run_plan);
            let result = match interactive_driver {
                InteractiveCommandDriver::Preparsed(commands) => {
                    async {
                        let mut terminal_evidence = None;
                        for command in commands {
                            let fingerprints = if *command == SessionCommandKind::Stop {
                                interactive_terminal_fingerprints(
                                    &control,
                                    &mut command_id,
                                    &mut acknowledged_commands,
                                    sampling_plan,
                                )
                                .await?
                            } else {
                                Vec::new()
                            };
                            let resolved_effect_trace = if *command == SessionCommandKind::Stop {
                                query_resolved_effect_trace(
                                    &control,
                                    &mut command_id,
                                    &mut acknowledged_commands,
                                )
                                .await?
                            } else {
                                None
                            };
                            let response = acknowledge_stream_command_payload(
                                &control,
                                &mut command_id,
                                cli_stream_command(*command)?,
                                &mut acknowledged_commands,
                            )
                            .await?;
                            if *command == SessionCommandKind::Stop {
                                terminal_evidence = Some(InteractiveTerminalEvidence {
                                    snapshot: terminal_snapshot_from_stop_response(response)?,
                                    resolved_effect_trace,
                                    fingerprints,
                                });
                                break;
                            }
                        }
                        Ok(terminal_evidence)
                    }
                    .await
                }
                InteractiveCommandDriver::Stdin => {
                    drive_interactive_stdin_commands(
                        &control,
                        &mut command_id,
                        &mut acknowledged_commands,
                        sampling_plan,
                    )
                    .await
                }
            };
            finish_interactive_capture(client, created.session, result).await?
        }
    };

    let mut state_updates = Vec::new();
    let mut streamed_events = Vec::new();
    let mut streamed_event_frames = Vec::new();
    let mut coverage_events = Vec::new();
    let mut streamed_event_cursor = 0;
    let observation = {
        let mut command_trace = ControlCommandTrace {
            command_id: &mut command_id,
            acknowledged_commands: &mut acknowledged_commands,
            state_updates: &mut state_updates,
        };
        let mut stream_state = ControlStreamState {
            streamed_events: &mut streamed_events,
            streamed_event_frames: &mut streamed_event_frames,
            coverage_events: &mut coverage_events,
            streamed_event_cursor: &mut streamed_event_cursor,
        };
        observe_run_final_state(
            client,
            &mut control,
            run_plan,
            created.session,
            &mut command_trace,
            &mut stream_state,
            interactive_terminal_evidence
                .as_ref()
                .map(|evidence| evidence.snapshot.as_ref()),
        )
        .await?
    };
    if reject_pending_branch_choices {
        reject_unconsumed_run_branch_choices(
            client,
            &control,
            created.session,
            &mut command_id,
            &mut acknowledged_commands,
        )
        .await?;
    }
    if let Some(evidence) = interactive_terminal_evidence.as_ref() {
        execution_fingerprints.extend(evidence.fingerprints.iter().cloned());
    }
    if interactive_terminal_evidence.is_some() && run_plan.collect_execution_fingerprints {
        query_execution_fingerprint(
            &control,
            &mut command_id,
            run_plan,
            &mut acknowledged_commands,
            &mut execution_fingerprints,
        )
        .await?;
    }
    let final_snapshot = interactive_terminal_evidence
        .as_ref()
        .map(|evidence| (*evidence.snapshot).clone());
    let resolved_effect_trace = if let Some(evidence) = interactive_terminal_evidence {
        evidence.resolved_effect_trace
    } else {
        query_resolved_effect_trace(&control, &mut command_id, &mut acknowledged_commands).await?
    };
    let reproduction = client
        .get_reproduction(
            crucible_control_api::GetReproductionRequest::new(created.session)
                .with_expected_epoch(created.session.epoch),
        )
        .await;
    let destroyed = client
        .destroy_session(
            DestroySessionRequest::new(created.session).with_expected_epoch(created.session.epoch),
        )
        .await;
    let reproduction = reproduction.map_err(control_client_error)?;
    destroyed.map_err(control_client_error)?;
    if reproduction.session != created.session {
        return Err(CliError::Identity(format!(
            "reproduction context session {:?} did not match live session {:?}",
            reproduction.session, created.session
        )));
    }
    if state_updates.last() != Some(&observation.final_state) {
        state_updates.push(observation.final_state.clone());
    }
    let status = run_status_from_observation(run_plan, &observation)?;

    Ok(RunWorkflowReport {
        status,
        execution_owner: RunExecutionOwner::Session,
        campaign_replay_closure: None,
        created_state: format!("{:?}", created.state).to_ascii_lowercase(),
        final_state: observation.final_state,
        outcome: observation.outcome,
        terminal_savepoint: observation.terminal_savepoint,
        terminal_configuration: Some(observation.terminal_configuration),
        final_snapshot,
        final_frontier_ticks: observation.frontier_ticks,
        final_quanta: observation.quanta,
        budget_timed_out: observation.budget_timed_out,
        state_updates,
        streamed_events,
        streamed_event_frames,
        coverage_feedback: coverage_feedback_from_streamed_events(coverage_events)?,
        execution_fingerprints,
        resolved_effect_trace,
        acknowledged_commands,
        reproduction_commands: reproduction.commands,
        watch_statuses: observation.watch_statuses,
    })
}

async fn query_resolved_effect_trace(
    control: &crucible_control_client::ClientControlStream,
    command_id: &mut u64,
    acknowledged_commands: &mut Vec<SessionCommandKind>,
) -> Result<Option<Vec<u8>>, CliError> {
    let response = acknowledge_stream_command_payload(
        control,
        command_id,
        SessionCommand::Query {
            kind: QueryKind::ResolvedEffectTrace,
            reply: CommandReply::discard(),
        },
        acknowledged_commands,
    )
    .await?;
    match response.query_result {
        Some(QueryResult::ResolvedEffectTrace(trace)) => Ok(trace),
        Some(other) => Err(backend_error(format!(
            "resolved-effect trace query returned {other:?}"
        ))),
        None => Err(backend_error(
            "resolved-effect trace query returned no result",
        )),
    }
}

async fn reject_unconsumed_run_branch_choices<C>(
    client: &C,
    control: &crucible_control_client::ClientControlStream,
    session: crucible_control_api::SessionRef,
    command_id: &mut u64,
    acknowledged_commands: &mut Vec<SessionCommandKind>,
) -> Result<(), CliError>
where
    C: ControlClient + Sync,
{
    let response = acknowledge_stream_command_payload(
        control,
        command_id,
        SessionCommand::Query {
            kind: QueryKind::SearchFrontier,
            reply: CommandReply::discard(),
        },
        acknowledged_commands,
    )
    .await?;
    let pending = match response.query_result {
        Some(QueryResult::SearchFrontier {
            pending_branch_choices,
            ..
        }) => pending_branch_choices,
        Some(other) => {
            return Err(backend_error(format!(
                "replay branch validation returned unexpected query payload: {other:?}"
            )));
        }
        None => {
            return Err(backend_error(
                "replay branch validation returned no search-frontier payload",
            ));
        }
    };
    if pending == 0 {
        return Ok(());
    }

    let _cleanup = client
        .destroy_session(DestroySessionRequest::new(session).with_expected_epoch(session.epoch))
        .await;
    Err(artifact_error(format!(
        "replay stopped with {pending} unconsumed branch choice(s); the recorded scheduling point was not reached"
    )))
}

fn should_continue_after_probe(state: LiveStateKind) -> bool {
    state == LiveStateKind::Paused
}

async fn drive_run_to_exact_budget<C>(
    client: &C,
    control: &crucible_control_client::ClientControlStream,
    session: crucible_control_api::SessionRef,
    virtual_time_budget: Option<u64>,
    quantum_budget: Option<u64>,
    command_id: &mut u64,
    acknowledged_commands: &mut Vec<SessionCommandKind>,
) -> Result<(), CliError>
where
    C: ControlClient + Sync,
{
    let mut boundary = current_remote_resume_summary(client, session).await?;
    while boundary.state != LiveStateKind::Stopped
        && quantum_budget.is_none_or(|budget| boundary.quanta_stepped < budget)
        && virtual_time_budget.is_none_or(|budget| boundary.frontier.ticks < budget)
    {
        if boundary.state != LiveStateKind::Paused {
            boundary = wait_for_save_workflow_summary(
                client,
                session,
                |summary| {
                    matches!(
                        summary.state,
                        LiveStateKind::Paused | LiveStateKind::Stopped
                    )
                },
                "paused bounded-run quantum boundary",
                Duration::from_millis(RUN_INTERACTIVE_ACK_QUANTA_BOUND),
            )
            .await?;
            continue;
        }

        let before = boundary;
        acknowledge_stream_command(
            control,
            command_id,
            SessionCommandKind::StepQuantum,
            acknowledged_commands,
        )
        .await?;
        boundary = wait_for_save_workflow_summary(
            client,
            session,
            |summary| {
                summary.state == LiveStateKind::Stopped
                    || (summary.state == LiveStateKind::Paused
                        && summary.quanta_stepped > before.quanta_stepped)
            },
            "completed bounded-run quantum boundary",
            Duration::from_millis(RUN_INTERACTIVE_ACK_QUANTA_BOUND),
        )
        .await?;
    }
    Ok(())
}

pub(super) async fn acknowledge_stream_command(
    control: &crucible_control_client::ClientControlStream,
    command_id: &mut u64,
    command: SessionCommandKind,
    acknowledged_commands: &mut Vec<SessionCommandKind>,
) -> Result<(), CliError> {
    let model_command = cli_stream_command(command)?;
    acknowledge_stream_command_payload(control, command_id, model_command, acknowledged_commands)
        .await
        .map(|_| ())
}

pub(super) async fn acknowledge_stream_command_payload(
    control: &crucible_control_client::ClientControlStream,
    command_id: &mut u64,
    model_command: SessionCommand,
    acknowledged_commands: &mut Vec<SessionCommandKind>,
) -> Result<crucible_control_api::SendResponse, CliError> {
    let command = SessionCommandKind::from(&model_command);
    let response = control
        .send_command(*command_id, model_command)
        .await
        .map_err(control_client_error)?;
    *command_id = command_id.saturating_add(1);
    match response.result.status {
        CommandResultStatus::Accepted => {
            acknowledged_commands.push(command);
            Ok(response)
        }
        CommandResultStatus::Rejected { reason } => Err(backend_error(format!(
            "session command `{}` was rejected: {reason:?}",
            session_command_name(command)
        ))),
    }
}

pub(super) fn cli_stream_command(command: SessionCommandKind) -> Result<SessionCommand, CliError> {
    if command == SessionCommandKind::Query {
        return Ok(SessionCommand::Query {
            kind: QueryKind::State,
            reply: CommandReply::discard(),
        });
    }
    command.representative_command().ok_or_else(|| {
        backend_error(format!(
            "session command `{}` is not supported",
            session_command_name(command)
        ))
    })
}

#[cfg(test)]
mod completion_probe_tests {
    use super::*;

    #[test]
    fn fingerprint_probe_continues_only_from_paused_boundary() {
        assert!(!should_continue_after_probe(LiveStateKind::Loaded));
        assert!(!should_continue_after_probe(LiveStateKind::Running));
        assert!(!should_continue_after_probe(LiveStateKind::Stopped));
        assert!(should_continue_after_probe(LiveStateKind::Paused));
    }
}
