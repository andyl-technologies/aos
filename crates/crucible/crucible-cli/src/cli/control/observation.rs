//! Live run observation loop, host-pressure perturbation, and fingerprint queries.

use super::*;

pub(in super::super) async fn observe_run_final_state<C>(
    client: &C,
    control: &mut crucible_control_client::ClientControlStream,
    run_plan: &RunInvocationPlan,
    session_ref: crucible_control_api::SessionRef,
    command_trace: &mut ControlCommandTrace<'_>,
    stream_state: &mut ControlStreamState<'_>,
    interactive_terminal_snapshot: Option<&crucible_session::EngineSnapshot>,
) -> Result<RunObservation, CliError>
where
    C: ControlClient + Sync,
{
    let mut watch_statuses = Vec::new();
    let mut poll_round = 0_u64;
    loop {
        apply_verify_host_pressure(run_plan.host_profile, poll_round).await?;
        if run_plan.host_profile.host_io_stall_ms > 0 {
            tokio::time::sleep(Duration::from_millis(
                run_plan.host_profile.host_io_stall_ms,
            ))
            .await;
        }
        let randomized_yields = run_plan.host_profile.randomized_yields(poll_round);
        for _ in 0..run_plan
            .host_profile
            .pre_poll_yields
            .saturating_add(randomized_yields)
        {
            tokio::task::yield_now().await;
        }
        let event_timeout_ms = run_plan
            .host_profile
            .jittered_timeout_ms(run_plan.host_profile.event_timeout_ms, poll_round);
        let state_timeout_ms = run_plan
            .host_profile
            .jittered_timeout_ms(run_plan.host_profile.state_timeout_ms, poll_round);
        let mut stream_ended = false;
        match run_plan.host_profile.poll_order {
            VerifyPollOrder::EventThenState => {
                if observe_next_event(control, event_timeout_ms, stream_state).await? {
                    stream_ended = true;
                }
                if !stream_ended
                    && observe_next_state_update(
                        control,
                        state_timeout_ms,
                        command_trace.state_updates,
                    )
                    .await?
                {
                    stream_ended = true;
                }
            }
            VerifyPollOrder::StateThenEvent => {
                if observe_next_state_update(control, state_timeout_ms, command_trace.state_updates)
                    .await?
                {
                    stream_ended = true;
                }
                if !stream_ended
                    && observe_next_event(control, event_timeout_ms, stream_state).await?
                {
                    stream_ended = true;
                }
            }
        }
        let sessions = client.list_sessions().await.map_err(control_client_error)?;
        let Some(session) = sessions
            .sessions
            .iter()
            .find(|summary| summary.session == session_ref)
        else {
            if let Some(snapshot) = interactive_terminal_snapshot {
                let outcome = match &snapshot.state {
                    crucible_session::EngineState::Stopped { outcome } => {
                        Some(OutcomeKind::from(outcome))
                    }
                    state => {
                        return Err(backend_error(format!(
                            "run session disappeared after stop returned non-terminal state {state:?}"
                        )));
                    }
                };
                let terminal_event_log_len =
                    u64::try_from(snapshot.event_log_len).map_err(|_| {
                        backend_error(
                            "terminal event-log length exceeded the supported cursor range",
                        )
                    })?;
                drain_terminal_event_log(
                    control,
                    terminal_event_log_len,
                    event_timeout_ms,
                    stream_state,
                )
                .await?;
                if run_plan.watch_streams_live_status {
                    watch_statuses.push(run_snapshot_watch_status(snapshot, outcome));
                }
                return Ok(RunObservation {
                    final_state: terminal_final_state(run_plan, outcome),
                    outcome,
                    terminal_savepoint: snapshot.terminal_savepoint.as_ref().map(|value| value.id),
                    terminal_configuration: snapshot.configuration.clone(),
                    frontier_ticks: snapshot.frontier.ticks,
                    quanta: snapshot.quanta,
                    budget_timed_out: outcome == Some(OutcomeKind::Timeout),
                    watch_statuses,
                });
            }
            return Err(backend_error(
                "run session disappeared before the engine reported an outcome",
            ));
        };
        if run_plan.watch_streams_live_status {
            watch_statuses.push(run_watch_status(session));
        }
        let virtual_time_timed_out = run_plan
            .max_virtual_time_ticks
            .is_some_and(|budget| session.frontier.ticks >= budget);
        let quantum_timed_out = run_plan.max_quanta.is_some_and(|budget| {
            session.quanta_stepped >= budget && session.state != LiveStateKind::Stopped
        });
        if virtual_time_timed_out {
            return stop_budget_timed_out_session(
                client,
                control,
                command_trace,
                BudgetTimeoutStopRequest {
                    final_state: String::from("virtual-time"),
                    initial: session.clone(),
                    watch_statuses,
                    watch_streams_live_status: run_plan.watch_streams_live_status,
                    event_timeout_ms,
                },
                stream_state,
            )
            .await;
        }
        if quantum_timed_out {
            return stop_budget_timed_out_session(
                client,
                control,
                command_trace,
                BudgetTimeoutStopRequest {
                    final_state: String::from("timeout"),
                    initial: session.clone(),
                    watch_statuses,
                    watch_streams_live_status: run_plan.watch_streams_live_status,
                    event_timeout_ms,
                },
                stream_state,
            )
            .await;
        }
        if session.state == LiveStateKind::Stopped {
            drain_terminal_event_log(
                control,
                session.event_log_len,
                event_timeout_ms,
                stream_state,
            )
            .await?;
            let terminal_configuration = query_run_terminal_configuration(
                control,
                command_trace.command_id,
                command_trace.acknowledged_commands,
            )
            .await?;
            return Ok(RunObservation {
                final_state: terminal_final_state(run_plan, session.outcome),
                outcome: session.outcome,
                terminal_savepoint: session.terminal_savepoint,
                terminal_configuration,
                frontier_ticks: session.frontier.ticks,
                quanta: session.quanta_stepped,
                budget_timed_out: session.outcome == Some(OutcomeKind::Timeout),
                watch_statuses,
            });
        }
        if stream_ended {
            return Err(backend_error(format!(
                "run observation stream ended while session remained running at frontier {} after {} quanta",
                session.frontier.ticks, session.quanta_stepped
            )));
        }
        for _ in 0..run_plan.host_profile.post_poll_yields {
            tokio::task::yield_now().await;
        }
        poll_round = poll_round.saturating_add(1);
    }
}

async fn apply_verify_host_pressure(
    profile: VerifyHostProfile,
    poll_round: u64,
) -> Result<(), CliError> {
    if profile.priority_pressure_iterations == 0 {
        return Ok(());
    }

    tokio::task::spawn_blocking(move || {
        let mut accumulator = profile.scheduling_seed ^ poll_round.rotate_left(23);
        for iteration in 0..profile.priority_pressure_iterations {
            accumulator =
                accumulator.rotate_left(5) ^ iteration.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            std::hint::spin_loop();
            if iteration.is_multiple_of(profile.priority_yield_every) {
                std::thread::yield_now();
            }
        }
        std::hint::black_box(accumulator);
    })
    .await
    .map_err(|error| backend_error(format!("verify host pressure worker failed: {error}")))?;
    Ok(())
}

pub(in super::super) async fn query_execution_fingerprint(
    control: &crucible_control_client::ClientControlStream,
    command_id: &mut u64,
    run_plan: &RunInvocationPlan,
    acknowledged_commands: &mut Vec<SessionCommandKind>,
    execution_fingerprints: &mut Vec<crucible_engine::FingerprintSample>,
) -> Result<(), CliError> {
    let mut nodes = run_plan
        .scenario
        .scenario_form()
        .world()
        .vm_nodes()
        .iter()
        .map(|node| node.id.clone())
        .collect::<Vec<_>>();
    nodes.sort_by(|left, right| left.name.cmp(&right.name));
    if nodes.is_empty() {
        return Err(backend_error(
            "verify requires at least one scenario node for execution fingerprint sampling",
        ));
    }
    for node in nodes {
        let response = control
            .send_command(
                *command_id,
                SessionCommand::Query {
                    kind: QueryKind::ExecutionFingerprint { node: node.clone() },
                    reply: CommandReply::discard(),
                },
            )
            .await
            .map_err(control_client_error)?;
        *command_id = command_id.saturating_add(1);
        match response.result.status {
            CommandResultStatus::Accepted => {
                acknowledged_commands.push(SessionCommandKind::Query);
            }
            CommandResultStatus::Rejected { reason } => {
                return Err(backend_error(format!(
                    "execution fingerprint query for node `{}` was rejected: {reason:?}",
                    node.name
                )));
            }
        }
        match response.query_result {
            Some(QueryResult::ExecutionFingerprint(sample)) => {
                execution_fingerprints.push(sample);
            }
            Some(other) => {
                return Err(backend_error(format!(
                    "execution fingerprint query for node `{}` returned unexpected payload: {other:?}",
                    node.name
                )));
            }
            None => {
                return Err(backend_error(format!(
                    "execution fingerprint query for node `{}` returned no payload",
                    node.name
                )));
            }
        }
    }
    Ok(())
}

pub(in super::super) async fn observe_next_state_update(
    control: &mut crucible_control_client::ClientControlStream,
    timeout_ms: u64,
    state_updates: &mut Vec<String>,
) -> Result<bool, CliError> {
    match tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        control.recv_state_update(),
    )
    .await
    {
        Ok(Ok(Some(frame))) => {
            state_updates.push(format!("{:?}", frame.update.state).to_ascii_lowercase());
            Ok(false)
        }
        Ok(Ok(None)) => Ok(true),
        Ok(Err(error)) => Err(control_client_error(error)),
        Err(_) => Ok(false),
    }
}
