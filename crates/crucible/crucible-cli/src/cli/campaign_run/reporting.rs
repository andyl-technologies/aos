//! Campaign-backed run outcome projection, status labels, and error formatting.

use super::*;

pub(super) fn campaign_run_error_message(message: impl Into<String>) -> CliError {
    backend_error(format!(
        "campaign-backed QEMU execution failed: {}",
        message.into()
    ))
}

pub(super) struct CampaignRunOutcomeContext<'a> {
    pub(super) thin_plan: &'a CliThinWrapperPlan,
    pub(super) backend_plan: &'a BackendSelectionPlan,
    pub(super) ergonomics_plan: Option<&'a DeterminismErgonomicsPlan>,
    pub(super) run_plan: &'a RunInvocationPlan,
    pub(super) backend: &'a ResolvedLocalBackend,
}

pub(super) fn campaign_run_outcome(
    context: CampaignRunOutcomeContext<'_>,
    campaign: GuardedDefaultCampaignRun,
) -> Result<BackendCommandOutcome, CliError> {
    let CampaignRunOutcomeContext {
        thin_plan,
        backend_plan,
        ergonomics_plan,
        run_plan,
        backend,
    } = context;
    let terminal = campaign.terminal();
    let observation = terminal.observation();
    let configuration = campaign.terminal_configuration();
    let (status, terminal_outcome) = campaign_terminal_status(run_plan, &campaign)?;
    let report = campaign_run_report(run_plan, &campaign, terminal_outcome, status)?;
    let mut outcome = finish_run_workflow_outcome_without_artifact(
        thin_plan,
        backend_plan,
        ergonomics_plan,
        run_plan,
        &report,
    )?;
    append_qemu_control_plane_execution_proof(
        &mut outcome,
        backend,
        backend_plan.custody_tier,
        "run-campaign-default-path",
    );
    outcome.stdout.push(format!(
        "campaign-run\tcampaign={}\tsnapshot={}\tobservation={}\tconfiguration={}\tstop={}\tattempts={}\tdefaults={}",
        campaign.campaign().as_str(),
        campaign.final_snapshot(),
        terminal.id(),
        observation.child(),
        campaign_stop_label(observation.stop()),
        campaign.observations().len(),
        campaign.branch_request_count(),
    ));
    for (index, accepted) in campaign.observations().iter().enumerate() {
        let observation_ordinal = u64::try_from(index)
            .map_err(|_| backend_error("campaign observation ordinal overflowed"))?;
        outcome.canonical_log.push(CanonicalLogEntry {
            sequence: outcome.canonical_log.len() as u64,
            virtual_time_ticks: accepted.virtual_time_ticks(),
            node: String::from("campaign"),
            kind: String::from("authenticated_observation"),
            summary: format!(
                "ordinal={} observation={} attempt={} child={} stop={}",
                observation_ordinal,
                accepted.id(),
                accepted.observation().attempt(),
                accepted.observation().child(),
                campaign_stop_label(accepted.observation().stop()),
            ),
        });
    }
    outcome.canonical_log.push(CanonicalLogEntry {
        sequence: outcome.canonical_log.len() as u64,
        virtual_time_ticks: configuration
            .schedule
            .recorded_virtual_time()
            .unwrap_or_default()
            .ticks,
        node: String::from("campaign"),
        kind: String::from("campaign_completed"),
        summary: format!(
            "campaign={} snapshot={} observation={} configuration={} decisions={} defaults={} frontier_ticks={} quanta={}",
            campaign.campaign().as_str(),
            campaign.final_snapshot(),
            terminal.id(),
            observation.child(),
            configuration.schedule.len(),
            campaign.branch_request_count(),
            campaign.evidence().frontier().ticks,
            campaign.evidence().quanta(),
        ),
    });
    outcome.canonical_log_digest = canonical_log_digest(&outcome.canonical_log);
    // Build the reproduction artifact after appending the campaign canonical log
    // entries so `--trace` and `replay --check` observe byte-identical traces.
    attach_run_reproduction_artifact(
        backend_plan,
        ergonomics_plan,
        run_plan,
        &report,
        &mut outcome,
    )?;
    Ok(outcome)
}

pub(super) fn campaign_terminal_status(
    run_plan: &RunInvocationPlan,
    campaign: &GuardedDefaultCampaignRun,
) -> Result<(BackendCommandStatus, OutcomeKind), CliError> {
    campaign_stop_status(run_plan, campaign.terminal().observation().stop())
}

pub(super) fn campaign_stop_status(
    run_plan: &RunInvocationPlan,
    stop: &StopOutcome,
) -> Result<(BackendCommandStatus, OutcomeKind), CliError> {
    Ok(match stop {
        StopOutcome::TerminalSuccess => (BackendCommandStatus::Passed, OutcomeKind::Passed),
        StopOutcome::ModeledTimeout(_)
        | StopOutcome::BoundedPrimaryTimeout { .. }
        | StopOutcome::PolicyTimeout { .. } => {
            (BackendCommandStatus::Timeout, OutcomeKind::Timeout)
        }
        StopOutcome::GuestCrash(_) => (BackendCommandStatus::Crashed, OutcomeKind::Crashed),
        StopOutcome::AssertionFailure(_) => (BackendCommandStatus::Failed, OutcomeKind::Failed),
        StopOutcome::ScenarioFailure(_) => (BackendCommandStatus::Failed, OutcomeKind::Failed),
        StopOutcome::Reached(stop) | StopOutcome::BoundedPrimaryReached { stop, .. }
            if campaign_run_primary_boundary_matches(run_plan, stop.primary()) =>
        {
            (BackendCommandStatus::Timeout, OutcomeKind::Timeout)
        }
        StopOutcome::Reached(_) | StopOutcome::BoundedPrimaryReached { .. } => {
            return Err(backend_error(
                "campaign default run ended at an unexpected nonterminal boundary",
            ));
        }
        StopOutcome::ObservationReached(_) => {
            return Err(backend_error(
                "campaign default run ended at an unsupported observation boundary",
            ));
        }
    })
}

pub(super) fn campaign_run_primary_boundary_matches(
    run_plan: &RunInvocationPlan,
    stop: &StopCondition,
) -> bool {
    match stop {
        StopCondition::VirtualTimePicoseconds(deadline) => {
            run_plan.max_virtual_time_ticks == Some(*deadline)
        }
        StopCondition::ExecutionQuanta(bound) => run_plan.max_quanta == Some(*bound),
        StopCondition::VirtualTimeOrExecutionQuanta {
            virtual_time_picoseconds,
            execution_quanta,
        } => {
            run_plan.max_virtual_time_ticks == Some(*virtual_time_picoseconds)
                && run_plan.max_quanta == Some(*execution_quanta)
        }
        _ => false,
    }
}

pub(crate) fn campaign_run_report(
    run_plan: &RunInvocationPlan,
    campaign: &GuardedDefaultCampaignRun,
    terminal_outcome: OutcomeKind,
    status: BackendCommandStatus,
) -> Result<RunWorkflowReport, CliError> {
    let mut report = campaign_run_report_with_state(
        campaign,
        terminal_outcome,
        status,
        terminal_final_state(run_plan, Some(terminal_outcome)),
        run_plan.watch_streams_live_status,
    )?;
    let needs_outcome_savepoint = match run_plan.save_policy {
        RunSavePolicy::Always => true,
        RunSavePolicy::OnFail => status.is_non_passing(),
        RunSavePolicy::Never => false,
    };
    if needs_outcome_savepoint {
        let checkpoint = recorded_checkpoint_for_configuration(
            campaign.terminal_configuration(),
            campaign.evidence().frontier(),
        )
        .map_err(|error| campaign_run_error("build recorded logical terminal savepoint", error))?;
        report.terminal_savepoint = Some(checkpoint.id);
    }
    Ok(report)
}

pub(super) fn campaign_run_report_with_state(
    campaign: &GuardedDefaultCampaignRun,
    terminal_outcome: OutcomeKind,
    status: BackendCommandStatus,
    final_state: String,
    watch_streams_live_status: bool,
) -> Result<RunWorkflowReport, CliError> {
    let evidence = campaign.evidence();
    let configuration = campaign.terminal_configuration();
    let execution_fingerprints = campaign_execution_fingerprints(
        evidence.execution_fingerprints(),
        evidence.terminal_fingerprints(),
    )?;
    let streamed_events = evidence
        .event_log_entries()
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| campaign_run_error("encode scheduler event evidence", error))?;
    let streamed_event_frames = evidence
        .event_log_entries()
        .iter()
        .map(|entry| {
            canonical_streaming_event_frame_bytes(&campaign_output_api::StreamingEventFrame {
                generation: 0,
                cursor: campaign_output_api::EventLogCursor::new(entry.sequence()),
                next_cursor: campaign_output_api::EventLogCursor::new(
                    entry.sequence().saturating_add(1),
                ),
                event: campaign_output_api::open_set_event_envelope_from_entry(entry),
            })
        })
        .collect();
    let watch_statuses = if watch_streams_live_status {
        campaign
            .watch_frames()
            .iter()
            .map(|frame| campaign_watch_status(frame, campaign.final_snapshot(), terminal_outcome))
            .collect()
    } else {
        Vec::new()
    };
    Ok(RunWorkflowReport {
        status,
        execution_owner: RunExecutionOwner::Campaign,
        campaign_replay_closure: Some(
            campaign
                .replay_closure()
                .to_canonical_bytes()
                .map_err(|error| campaign_run_error("encode replay closure", error))?,
        ),
        created_state: String::from("created"),
        final_state,
        outcome: Some(terminal_outcome),
        terminal_savepoint: None,
        terminal_configuration: Some(configuration.clone()),
        final_snapshot: None,
        final_frontier_ticks: evidence.frontier().ticks,
        final_quanta: evidence.quanta(),
        budget_timed_out: terminal_outcome == OutcomeKind::Timeout,
        state_updates: campaign
            .state_updates()
            .iter()
            .copied()
            .map(campaign_state_label)
            .collect(),
        streamed_events,
        streamed_event_frames,
        coverage_feedback: crucible_engine::EventLogCoverageFeedback::from_event_log(
            evidence.event_log_entries(),
        ),
        execution_fingerprints,
        resolved_effect_trace: evidence.resolved_effect_trace().map(ToOwned::to_owned),
        acknowledged_commands: Vec::new(),
        reproduction_commands: Vec::new(),
        watch_statuses,
    })
}

pub(super) fn campaign_execution_fingerprints(
    diagnostics: &[crucible_engine::FingerprintSample],
    terminal: Option<&[crucible_engine::FingerprintSample]>,
) -> Result<Vec<crucible_engine::FingerprintSample>, CliError> {
    let terminal = terminal.ok_or_else(|| {
        backend_error("campaign default run completed without terminal fingerprint evidence")
    })?;
    let mut execution_fingerprints = diagnostics.to_vec();
    execution_fingerprints.extend_from_slice(terminal);
    Ok(execution_fingerprints)
}

pub(super) fn campaign_watch_status(
    frame: &GuardedDefaultCampaignWatchFrame,
    final_snapshot: crucible_campaign::CampaignSnapshotId,
    terminal_outcome: OutcomeKind,
) -> String {
    let outcome = (frame.snapshot() == final_snapshot).then_some(terminal_outcome);
    let observation = frame
        .observation()
        .map(|observation| observation.to_string())
        .unwrap_or_else(|| String::from("none"));
    format!(
        "state={}\tfrontier_ticks={}\tquanta={}\toutcome={}\tsavepoint=none\towner=campaign\tcampaign={}\tsnapshot={}\tobservation={observation}",
        campaign_state_label(frame.state()),
        frame.frontier().ticks,
        frame.quanta(),
        terminal_outcome_label(outcome),
        frame.campaign().as_str(),
        frame.snapshot(),
    )
}

pub(super) fn campaign_stop_label(stop: &StopOutcome) -> String {
    match stop {
        StopOutcome::Reached(boundary) => format!("reached:{boundary:?}"),
        StopOutcome::BoundedPrimaryReached { stop, proof } => format!(
            "bounded-primary-reached:{:?}:frontier-ps={}:quanta={}",
            stop.primary(),
            proof.frontier_picoseconds(),
            proof.completed_quanta()
        ),
        StopOutcome::BoundedPrimaryTimeout { stop, proof } => format!(
            "bounded-primary-timeout:{:?}:frontier-ps={}:quanta={}",
            stop.primary(),
            proof.frontier_picoseconds(),
            proof.completed_quanta()
        ),
        StopOutcome::PolicyTimeout { stop, kind, proof } => format!(
            "policy-timeout:{kind:?}:{:?}:frontier-ps={}:quanta={}",
            stop.primary(),
            proof.frontier_picoseconds(),
            proof.completed_quanta()
        ),
        StopOutcome::TerminalSuccess => String::from("terminal-success"),
        StopOutcome::ModeledTimeout(name) => format!("timeout:{name}"),
        StopOutcome::GuestCrash(class) => format!("crash:{class}"),
        StopOutcome::AssertionFailure(property) => format!("assertion:{property}"),
        StopOutcome::ScenarioFailure(reasons) => {
            format!("scenario-failure:{}", reasons.join(" | "))
        }
        StopOutcome::ObservationReached(proof) => match proof.condition() {
            ObservationCondition::SchedulerQuiescent => {
                String::from("observation-reached:scheduler-quiescent")
            }
            ObservationCondition::AssertionViolationTransition(assertion) => {
                format!("observation-reached:assertion-violation-transition:{assertion}")
            }
            ObservationCondition::AnyAssertionViolationTransition => {
                let assertion = proof
                    .assertion_witness()
                    .map_or("unknown", |witness| witness.assertion());
                format!("observation-reached:any-assertion-violation-transition:{assertion}")
            }
            ObservationCondition::SchedulerQuiescentOrExecutionQuanta { execution_quanta } => {
                let satisfaction = match proof.satisfaction() {
                    ObservationStopSatisfaction::SchedulerQuiescent => "scheduler-quiescent",
                    ObservationStopSatisfaction::ExecutionQuanta => "execution-quanta",
                    ObservationStopSatisfaction::AssertionViolationTransition => {
                        "invalid-assertion-transition"
                    }
                };
                format!(
                    "observation-reached:scheduler-quiescent-or-execution-quanta:{execution_quanta}:{satisfaction}"
                )
            }
        },
    }
}

pub(super) fn campaign_state_label(state: CampaignState) -> String {
    match state {
        CampaignState::Created => String::from("created"),
        CampaignState::Running => String::from("running"),
        CampaignState::Paused => String::from("paused"),
        CampaignState::Completed => String::from("completed"),
        CampaignState::Sealed => String::from("sealed"),
    }
}

pub(crate) fn format_error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut message = error.to_string();
    let mut current = error.source();
    while let Some(source) = current {
        let detail = source.to_string();
        if !message.contains(&detail) {
            message.push_str(": ");
            message.push_str(&detail);
        }
        current = source.source();
    }
    message
}

pub(super) fn campaign_run_error(
    context: &str,
    error: impl std::error::Error + 'static,
) -> CliError {
    backend_error(format!(
        "campaign default run could not {context}: {}",
        format_error_chain(&error)
    ))
}
