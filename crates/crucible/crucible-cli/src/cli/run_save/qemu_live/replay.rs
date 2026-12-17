//! Packaged-QEMU artifact replay planning and branch reconstruction.

use super::*;

/// Optional authenticated resources carried by a live-QEMU replay artifact.
pub(crate) struct LiveQemuReplayResources {
    pub(crate) campaign_closure:
        Option<crucible_daemon::qemu_campaign_lifecycle::GuardedCampaignReplayClosure>,
    pub(crate) effect_trace: Option<crucible_engine::ResolvedEffectTrace>,
    pub(crate) lifecycle_artifacts: Option<std::sync::Arc<dyn crucible_engine::DagStore>>,
    pub(crate) bounded_scheduler_preemption:
        Option<crucible_daemon::BoundedSchedulerPreemptionEvidence>,
    pub(crate) formal_oracle: FormalOracleArgs,
    pub(crate) guest_assets: GuestAssetOverrides,
    pub(crate) max_virtual_time_ticks: Option<u64>,
    pub(crate) max_quanta: Option<u64>,
    pub(crate) execution_limits: ExecutionLimitOverrides,
}

/// Re-executes an artifact through a fresh packaged-QEMU lifecycle session.
///
/// # Errors
///
/// Returns [`CliError`] when the contract is invalid, its branch recipe cannot
/// be reconstructed from the typed schedule, or the QEMU lifecycle fails.
pub(crate) fn run_live_qemu_artifact_replay(
    backend: &ResolvedLocalBackend,
    campaign_deployment: Option<&Path>,
    artifact_dir: &Path,
    scenario: crucible_engine::ScenarioDefForm,
    schedule: &crucible_engine::Schedule,
    contract: &LiveQemuReplayContract,
    resources: LiveQemuReplayResources,
) -> Result<(RunInvocationPlan, RunWorkflowReport), CliError> {
    let terminal_condition = match contract.terminal_condition.as_str() {
        "quiescence" => RunTerminalCondition::Quiescence,
        "virtual-time" => RunTerminalCondition::VirtualTime,
        "property" => RunTerminalCondition::Property,
        "stopped" => RunTerminalCondition::Stopped,
        other => {
            return Err(artifact_error(format!(
                "live-QEMU replay contract has unknown terminal condition `{other}`"
            )));
        }
    };
    let scenario_def = scenario.scenario_def();
    let mut startup_commands = contract
        .startup_controls
        .iter()
        .filter_map(|control| match control.command.as_str() {
            "start" => Some(SessionCommandKind::Start),
            "continue" => Some(SessionCommandKind::Continue),
            "step-quantum" => Some(SessionCommandKind::StepQuantum),
            _ => None,
        })
        .collect::<Vec<_>>();
    if startup_commands.is_empty() {
        startup_commands = vec![SessionCommandKind::Start, SessionCommandKind::Continue];
    }
    let initial_control_commands = contract
        .initial_controls
        .iter()
        .map(|_| SessionCommandKind::Query)
        .collect();
    let run_plan = RunInvocationPlan {
        request_seed: Some(scenario_def.seed()),
        save_store_root: None,
        artifact_dir: artifact_dir.to_path_buf(),
        campaign_deployment: campaign_deployment.map(Path::to_path_buf),
        scenario: RunScenarioRef::BuiltInExample {
            name: String::from("artifact-replay"),
            form: scenario.clone(),
            scenario: scenario_def.clone(),
        },
        terminal_condition,
        max_virtual_time: resources
            .max_virtual_time_ticks
            .or(contract.max_virtual_time_ticks)
            .map(|ticks| ticks.to_string()),
        max_virtual_time_ticks: resources
            .max_virtual_time_ticks
            .or(contract.max_virtual_time_ticks),
        max_quanta: resources.max_quanta.or(contract.max_quanta),
        execution_mode: contract.execution_mode,
        save_policy: RunSavePolicy::Never,
        watch_streams_live_status: false,
        startup_commands,
        initial_control_commands,
        accepted_interactive_commands: if contract.execution_mode == RunExecutionMode::Interactive {
            run_interactive_session_command_set()
        } else {
            Vec::new()
        },
        host_profile: VERIFY_BASELINE_PROFILE,
        collect_execution_fingerprints: true,
        bounded_ack_quanta: RUN_INTERACTIVE_ACK_QUANTA_BOUND,
        outcome_exit_codes: vec![
            (BackendCommandStatus::Passed, 0),
            (BackendCommandStatus::Failed, 1),
            (BackendCommandStatus::Timeout, 2),
            (BackendCommandStatus::Crashed, 3),
        ],
        invalid_scenario_exit_code: 4,
        formal_oracle: resources.formal_oracle.clone(),
        guest_assets: resources.guest_assets.clone(),
        execution_limits: resources.execution_limits,
        campaign_limits: crucible_daemon::GuardedCampaignRunLimits::default(),
        resource_limits: UnprivilegedResourceOverrides::default(),
    };
    let formal_oracles = if resources.formal_oracle.is_active() {
        let resolved = resources.formal_oracle.spawn_and_resolve()?;
        let shared_sink = resolved.new_shared_sink();
        Some((resolved, shared_sink))
    } else {
        None
    };
    let default_run_state = default_run_state_root(artifact_dir)?;
    let mut config =
        production_qemu_lifecycle_config(backend, &resources.guest_assets, &default_run_state)?;
    if let Some((_, shared_sink)) = &formal_oracles {
        config = config
            .with_formal_sink(Arc::clone(shared_sink) as Arc<dyn crucible_engine::FormalEventSink>);
    }
    let effective_virtual_time_ticks = resources
        .max_virtual_time_ticks
        .or(contract.max_virtual_time_ticks);
    let run_ceiling_ticks = match contract.run_ceiling_ticks {
        Some(recorded) => match effective_virtual_time_ticks {
            Some(deadline) => recorded.max(deadline.saturating_add(1)),
            None => recorded,
        },
        None => resolved_run_ceiling_ticks(&scenario, effective_virtual_time_ticks),
    };
    config = config.with_run_ceiling_ticks(run_ceiling_ticks);
    let effective_max_quanta = resources.max_quanta.or(contract.max_quanta);
    let quantum_budget = match contract.lifecycle_quantum_budget {
        Some(recorded) => match effective_max_quanta {
            Some(requested) => recorded.max(requested),
            None => recorded,
        },
        None => resolved_quantum_budget(effective_max_quanta),
    };
    let effective_max_quantum_ticks = resources
        .execution_limits
        .max_quantum_ticks
        .or(contract.max_quantum_ticks);
    config = config
        .with_quantum_budget(quantum_budget)
        .with_max_quantum_ticks_opt(effective_max_quantum_ticks);
    config = resources.execution_limits.apply_to_lifecycle(config);
    if let Some(lifecycle_artifacts) = resources.lifecycle_artifacts {
        config = config
            .with_world_artifacts(lifecycle_artifacts.clone())
            .with_signal_artifacts(lifecycle_artifacts);
    }
    if let Some(evidence) = resources.bounded_scheduler_preemption {
        config = config.with_bounded_scheduler_preemption(evidence);
    }
    if contract.execution_mode == RunExecutionMode::Interactive {
        if resources.campaign_closure.is_some() {
            return Err(artifact_error(
                "interactive session replay cannot carry a campaign replay closure",
            ));
        }
        if !matches!(contract.branch, LiveQemuReplayBranch::None) {
            return Err(artifact_error(
                "interactive session replay cannot carry a campaign branch recipe",
            ));
        }
        if let Some(trace) = resources.effect_trace {
            config = config.with_fault_replay(trace);
        }
        let report = run_interactive_control_artifact_replay(
            backend,
            campaign_deployment,
            artifact_dir,
            &scenario,
            schedule,
            contract,
            config,
        )?;
        if let Some((resolved, shared_sink)) = formal_oracles {
            let _evaluation = resolved.drain_and_evaluate(&shared_sink, report.final_quanta)?;
        }
        return Ok((run_plan, report));
    }
    validate_live_qemu_campaign_owner(contract, schedule, resources.campaign_closure.is_some())?;
    match &contract.branch {
        LiveQemuReplayBranch::None => {}
        LiveQemuReplayBranch::Resume {
            base_decisions,
            frontier_ticks,
        } => {
            let base = replay_branch_base(&scenario_def, schedule, *base_decisions)?;
            validate_campaign_replay_branch_base(&base, *frontier_ticks)?;
        }
        LiveQemuReplayBranch::Reseed {
            base_decisions,
            frontier_ticks,
            seed,
        } => {
            let base = replay_branch_base(&scenario_def, schedule, *base_decisions)?;
            config = config.with_branch_reseed(
                base,
                VirtualTime {
                    ticks: *frontier_ticks,
                },
                crucible_engine::Seed::from_u64(*seed),
            );
        }
    }
    let network_choices =
        replay_indexed_network_choices(schedule, &contract.network_choice_indices)?;
    if !network_choices.is_empty() {
        config = config.with_branch_network_choices(network_choices);
    }
    if contract.coverage {
        config = crucible_daemon::with_production_qemu_coverage(config, true);
    }
    if let Some(trace) = resources.effect_trace {
        config = config.with_fault_replay(trace);
    }
    let replay_closure =
        campaign_owner_replay_closure(&contract.producer, resources.campaign_closure)?;
    let report = crate::cli_verify_serve::run_local_qemu_campaign_replay(
        backend,
        &run_plan,
        config,
        schedule.clone(),
        replay_closure,
    )?;
    if let Some((resolved, shared_sink)) = formal_oracles {
        let _evaluation = resolved.drain_and_evaluate(&shared_sink, report.final_quanta)?;
    }
    Ok((run_plan, report))
}

fn run_interactive_control_artifact_replay(
    _backend: &ResolvedLocalBackend,
    campaign_deployment: Option<&Path>,
    artifact_dir: &Path,
    scenario: &crucible_engine::ScenarioDefForm,
    terminal_schedule: &crucible_engine::Schedule,
    contract: &LiveQemuReplayContract,
    config: crucible_daemon::ProductionVmLifecycleConfig,
) -> Result<RunWorkflowReport, CliError> {
    let captured_scenario =
        crucible_engine::ScenarioDefForm::from_compact_binary(&contract.initial_scenario)
            .map_err(|error| artifact_error(format!("decode initial scenario: {error}")))?;
    if &captured_scenario != scenario {
        return Err(artifact_error(
            "interactive replay initial scenario does not match the authenticated model scenario",
        ));
    }
    let initial_schedule =
        crucible_engine::Schedule::from_compact_binary(&contract.initial_schedule)
            .map_err(|error| artifact_error(format!("decode initial configuration: {error}")))?;
    if !initial_schedule.is_empty() {
        return Err(artifact_error(
            "fresh interactive replay requires a genesis initial schedule",
        ));
    }
    let initial_configuration = crucible_engine::Configuration {
        def: captured_scenario.scenario_def(),
        schedule: initial_schedule,
    };
    if format_content_hash_ref(initial_configuration.id()) != contract.initial_configuration {
        return Err(artifact_error(
            "interactive replay initial configuration identity does not match its schedule",
        ));
    }
    let final_schedule =
        crucible_engine::Schedule::from_compact_binary(&contract.final_schedule)
            .map_err(|error| artifact_error(format!("decode final configuration: {error}")))?;
    if &final_schedule != terminal_schedule {
        return Err(artifact_error(
            "interactive replay final schedule does not match the authenticated model schedule",
        ));
    }
    let final_configuration = crucible_engine::Configuration {
        def: captured_scenario.scenario_def(),
        schedule: final_schedule,
    };
    if format_content_hash_ref(final_configuration.id()) != contract.terminal_configuration {
        return Err(artifact_error(
            "interactive replay final configuration identity does not match its schedule",
        ));
    }
    if contract.terminal_outcome != "stopped" {
        return Err(artifact_error(
            "interactive replay requires an operator-stopped final snapshot",
        ));
    }
    let terminal_savepoint = contract
        .terminal_savepoint
        .as_deref()
        .map(crucible_engine::Checkpoint::from_compact_binary)
        .transpose()
        .map_err(|error| artifact_error(format!("decode terminal savepoint: {error}")))?;
    if let Some(checkpoint) = &terminal_savepoint
        && (checkpoint.configuration != final_configuration.id()
            || checkpoint.scenario_ref != captured_scenario.id()
            || checkpoint.virtual_time.ticks != contract.final_frontier_ticks)
    {
        return Err(artifact_error(
            "interactive replay terminal savepoint does not match the final snapshot identity",
        ));
    }
    let event_log_len = usize::try_from(contract.final_event_log_len)
        .map_err(|_| artifact_error("final event-log length cannot be represented"))?;
    let final_snapshot = crucible_session::EngineSnapshot {
        state: crucible_session::EngineState::Stopped {
            outcome: crucible_session::Outcome::Stopped,
        },
        configuration: final_configuration,
        terminal_savepoint,
        frontier: crucible_engine::VirtualTime {
            ticks: contract.final_frontier_ticks,
        },
        event_log_len,
        quanta: contract.final_quanta,
    };
    let control_log = contract
        .reproduction_commands
        .iter()
        .cloned()
        .map(crucible_session::SessionControlLogEntry::try_from)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| artifact_error(error.to_string()))?;
    let replay_artifact = crucible_session::SessionControlReplayArtifact {
        initial_configuration: initial_configuration.clone(),
        final_snapshot: final_snapshot.clone(),
        control_log,
    };

    let deployment = resolve_cli_attempt_deployment(campaign_deployment, artifact_dir)?;
    let resources = crate::cli_verify_serve::campaign_run::guarded_run_resources(
        deployment.resources,
        Some(contract.final_quanta),
    )?;
    let quantum_loop = crucible_daemon::build_guarded_interactive_qemu_session(
        &initial_configuration.def,
        &captured_scenario,
        config,
        deployment.host,
        resources,
    )
    .map_err(|error| backend_error(format!("build guarded interactive replay session: {error}")))?;
    let nodes = captured_scenario
        .world()
        .vm_nodes()
        .iter()
        .map(|node| node.id.clone())
        .collect::<Vec<_>>();
    let replay = crucible_daemon::prepare_interactive_replay(
        initial_configuration,
        quantum_loop,
        &replay_artifact,
        &nodes,
    )
    .map_err(|error| match error {
        crucible_daemon::InteractiveReplayError::Genesis(_)
        | crucible_daemon::InteractiveReplayError::Graph(_) => artifact_error(error.to_string()),
        _ => backend_error(error.to_string()),
    })?;
    let execution_fingerprints = replay.execution_fingerprints().to_vec();

    let event_log = replay.event_log();
    let mut stream = event_log.subscribe(crucible_session::EventLogCursor::default());
    let mut streamed_event_frames = Vec::with_capacity(event_log_len);
    for _ in 0..event_log_len {
        let frame = stream
            .try_recv()
            .map_err(|error| backend_error(format!("read replayed event log: {error}")))?
            .ok_or_else(|| backend_error("replayed event log ended before its final snapshot"))?;
        let frame = crucible_control_api::StreamingEventFrame::from(frame);
        streamed_event_frames.push(canonical_streaming_event_frame_bytes(&frame));
    }
    let reproduction_commands = replay
        .reproduction_commands()
        .into_iter()
        .map(crucible_control_api::ReproductionCommandRecord::from)
        .collect::<Vec<_>>();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime
        .block_on(replay.shutdown())
        .map_err(|error| backend_error(error.to_string()))?;

    Ok(RunWorkflowReport {
        status: BackendCommandStatus::Passed,
        execution_owner: RunExecutionOwner::Session,
        campaign_replay_closure: None,
        created_state: String::from("loaded"),
        final_state: String::from("stopped"),
        outcome: Some(OutcomeKind::Stopped),
        terminal_savepoint: final_snapshot
            .terminal_savepoint
            .as_ref()
            .map(|checkpoint| checkpoint.id),
        terminal_configuration: Some(final_snapshot.configuration.clone()),
        final_snapshot: Some(final_snapshot.clone()),
        final_frontier_ticks: final_snapshot.frontier.ticks,
        final_quanta: final_snapshot.quanta,
        budget_timed_out: false,
        state_updates: vec![String::from("stopped")],
        streamed_events: Vec::new(),
        streamed_event_frames,
        coverage_feedback: crucible_engine::EventLogCoverageFeedback::from_event_log(&[]),
        execution_fingerprints,
        resolved_effect_trace: None,
        acknowledged_commands: Vec::new(),
        reproduction_commands,
        watch_statuses: Vec::new(),
    })
}

#[cfg(test)]
use crucible_daemon::replay_interactive_terminal_actor;

pub(crate) fn validate_live_qemu_campaign_owner(
    contract: &LiveQemuReplayContract,
    schedule: &crucible_engine::Schedule,
    has_campaign_closure: bool,
) -> Result<(), CliError> {
    if contract.producer == "campaign-run" || contract.producer == "campaign-search" {
        if !matches!(contract.branch, LiveQemuReplayBranch::None)
            && (!has_campaign_closure || !campaign_branch_replay_eligible(contract, schedule))
        {
            return Err(artifact_error(
                "campaign-owned branch replay contract has an unsupported execution shape",
            ));
        }
        return Ok(());
    }
    Err(artifact_error(format!(
        "live-QEMU replay contract has unsupported producer `{}`",
        contract.producer
    )))
}

fn campaign_branch_replay_eligible(
    contract: &LiveQemuReplayContract,
    // crucible-lint: allow host-nondeterminism-state -- replay routing reads authenticated artifact evidence without modifying semantic state.
    schedule: &crucible_engine::Schedule,
) -> bool {
    let supported_schedule = schedule.decisions().iter().all(|decision| {
        matches!(
            decision,
            // crucible-lint: allow host-nondeterminism-state -- replay routing inspects authenticated scheduler evidence only to select its execution owner.
            crucible_engine::Decision::DeliveryOrder(_)
                // crucible-lint: allow host-nondeterminism-state -- replay routing inspects authenticated scheduler evidence only to select its execution owner.
                | crucible_engine::Decision::RngDraw(_)
                // crucible-lint: allow host-nondeterminism-state -- replay routing inspects authenticated scheduler evidence only to select its execution owner.
                | crucible_engine::Decision::Preemption(_)
                // crucible-lint: allow host-nondeterminism-state -- replay routing inspects authenticated scheduler evidence only to select its execution owner.
                | crucible_engine::Decision::Selection(_)
        )
    }) && schedule.decisions().iter().all(|decision| {
        // crucible-lint: allow host-nondeterminism-state -- replay routing rejects unsupported typed selection origins before execution.
        let crucible_engine::Decision::Selection(decision) = decision else {
            return true;
        };
        decision.selection().is_ok_and(|selection| {
            !matches!(
                selection.origin(),
                crucible_campaign::SelectionOrigin::ModelSample(_)
            )
        })
    });
    let supported_terminal = matches!(
        contract.terminal_condition.as_str(),
        "quiescence" | "virtual-time" | "stopped"
    ) && (contract.terminal_condition != "virtual-time"
        || contract.max_virtual_time_ticks.is_some());

    replay_control_commands(&contract.startup_controls) == ["start", "continue"]
        && replay_control_commands(&contract.initial_controls) == ["query"]
        && contract.controls.is_empty()
        && supported_terminal
        && !contract.coverage
        && contract.fingerprint_scope == LiveQemuFingerprintScope::TerminalAllNodes
        && matches!(contract.branch, LiveQemuReplayBranch::Resume { .. })
        && supported_schedule
}

fn replay_control_commands(controls: &[LiveQemuReplayControl]) -> Vec<&str> {
    controls
        .iter()
        .map(|control| control.command.as_str())
        .collect()
}

/// Resolves the authenticated closure required by a campaign-owned artifact replay.
///
/// # Errors
///
/// Returns [`CliError`] when the producer requires a missing closure, carries a
/// closure under session-owned semantics.
pub(crate) fn campaign_owner_replay_closure(
    producer: &str,
    embedded: Option<crucible_daemon::qemu_campaign_lifecycle::GuardedCampaignReplayClosure>,
) -> Result<crucible_daemon::qemu_campaign_lifecycle::GuardedCampaignReplayClosure, CliError> {
    match (producer, embedded) {
        ("campaign-run" | "campaign-search", Some(closure)) => Ok(closure),
        ("campaign-run", None) => Err(artifact_error(
            "campaign-run replay requires its authenticated choice closure",
        )),
        ("campaign-search", None) => Err(artifact_error(
            "campaign-owned search replay requires its authenticated choice closure",
        )),
        (_, _) => Err(artifact_error(
            "only campaign-owned artifacts use campaign replay",
        )),
    }
}

fn validate_campaign_replay_branch_base(
    configuration: &crucible_engine::Configuration,
    frontier_ticks: u64,
) -> Result<(), CliError> {
    let frontier = validate_resume_handle_frontier(&configuration.schedule, frontier_ticks)?;
    checkpoint_for_resume_configuration(configuration, frontier)?;
    Ok(())
}

pub(crate) fn replay_branch_base(
    scenario: &crucible_engine::ScenarioDef,
    schedule: &crucible_engine::Schedule,
    decisions: u64,
) -> Result<crucible_engine::Configuration, CliError> {
    let decisions = usize::try_from(decisions)
        .map_err(|_| artifact_error("live-QEMU branch base length cannot be represented"))?;
    let prefix = schedule.prefix(decisions).map_err(|error| {
        artifact_error(format!("construct live-QEMU replay branch prefix: {error}"))
    })?;
    Ok(crucible_engine::Configuration {
        def: scenario.clone(),
        schedule: prefix,
    })
}

pub(crate) fn replay_indexed_network_choices(
    schedule: &crucible_engine::Schedule,
    indices: &[u64],
) -> Result<Vec<crucible_engine::SelectionDecision>, CliError> {
    indices
        .iter()
        .map(|index| {
            let index = usize::try_from(*index)
                .map_err(|_| artifact_error("network choice index cannot be represented"))?;
            match schedule.decisions().get(index) {
                Some(crucible_engine::Decision::Selection(decision))
                    if decision.selection().is_ok_and(|selection| {
                        decision.is_campaign_branch()
                            && crucible_engine::is_live_world_network_selection(&selection)
                    }) =>
                {
                    Ok(decision.clone())
                }
                _ => Err(artifact_error(
                    "network choice index does not identify a typed live-world network selection",
                )),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_campaign_owner(
        contract: &LiveQemuReplayContract,
        schedule: &Schedule,
        has_campaign_closure: bool,
    ) {
        validate_live_qemu_campaign_owner(contract, schedule, has_campaign_closure)
            .unwrap_or_else(|error| panic!("current replay contract should be accepted: {error}"));
    }

    fn campaign_run_contract() -> LiveQemuReplayContract {
        let scenario = crucible_engine::happy_path_scenario()
            .unwrap_or_else(|error| panic!("build campaign replay scenario: {error}"))
            .scenario;
        LiveQemuReplayContract {
            producer: String::from("campaign-run"),
            execution_owner: RunExecutionOwner::Campaign,
            execution_mode: RunExecutionMode::ToCompletion,
            initial_configuration: String::from("blake3:initial"),
            initial_scenario: scenario.to_compact_binary(),
            initial_schedule: Schedule::empty().to_compact_binary(),
            terminal_condition: String::from("quiescence"),
            terminal_status: String::from("failed"),
            terminal_outcome: String::from("failed"),
            terminal_configuration: String::from("blake3:terminal"),
            final_frontier_ticks: 1,
            final_quanta: 1,
            final_event_log_len: 0,
            final_schedule: Schedule::empty().to_compact_binary(),
            terminal_savepoint: None,
            budget_timed_out: false,
            max_virtual_time_ticks: None,
            max_quanta: None,
            run_ceiling_ticks: Some(PRODUCTION_CLI_RUN_CEILING_TICKS),
            lifecycle_quantum_budget: Some(PRODUCTION_CLI_QUANTUM_BUDGET),
            max_quantum_ticks: Some(PRODUCTION_CLI_MAX_QUANTUM_TICKS),
            coverage: false,
            fingerprint_scope: LiveQemuFingerprintScope::FullExecution,
            branch: LiveQemuReplayBranch::None,
            network_choice_indices: Vec::new(),
            startup_controls: vec![
                LiveQemuReplayControl {
                    sequence: 0,
                    command: String::from("start"),
                },
                LiveQemuReplayControl {
                    sequence: 1,
                    command: String::from("continue"),
                },
            ],
            initial_controls: vec![LiveQemuReplayControl {
                sequence: 0,
                command: String::from("query"),
            }],
            controls: Vec::new(),
            reproduction_commands: Vec::new(),
        }
    }

    fn campaign_resume_contract() -> LiveQemuReplayContract {
        let mut contract = campaign_run_contract();
        contract.fingerprint_scope = LiveQemuFingerprintScope::TerminalAllNodes;
        contract.branch = LiveQemuReplayBranch::Resume {
            base_decisions: 1,
            frontier_ticks: 1,
        };
        contract
    }

    #[test]
    fn campaign_artifacts_route_to_the_campaign_owner() {
        let supported = Schedule::from_decisions([crucible_engine::Decision::DeliveryOrder(
            crucible_engine::DeliveryOrderDecision {
                at: VirtualTime { ticks: 1 },
                order: Vec::new(),
            },
        )]);
        let campaign_run = campaign_run_contract();
        assert_campaign_owner(&campaign_run, &supported, true);
        assert_campaign_owner(&campaign_run, &supported, false);
        let mut search = campaign_run.clone();
        search.producer = String::from("campaign-search");
        assert_campaign_owner(&search, &supported, true);
        let mut unsupported = campaign_run.clone();
        unsupported.producer = String::from("unsupported-producer");
        assert!(validate_live_qemu_campaign_owner(&unsupported, &supported, false).is_err());
    }

    #[test]
    fn campaign_owned_replay_requires_its_embedded_closure() {
        for producer in ["campaign-run", "campaign-search"] {
            let error = match campaign_owner_replay_closure(producer, None) {
                Ok(_) => panic!("campaign-owned replay without its closure must fail closed"),
                Err(error) => error,
            };

            assert!(
                error
                    .to_string()
                    .contains("requires its authenticated choice closure")
            );
        }
    }

    #[test]
    fn campaign_resume_artifacts_route_by_authenticated_campaign_closure() {
        let schedule = Schedule::from_decisions([crucible_engine::Decision::DeliveryOrder(
            crucible_engine::DeliveryOrderDecision {
                at: VirtualTime { ticks: 1 },
                order: Vec::new(),
            },
        )]);
        let contract = campaign_resume_contract();

        assert_campaign_owner(&contract, &schedule, true);
        assert!(validate_live_qemu_campaign_owner(&contract, &schedule, false).is_err());

        let closure = match crucible_daemon::qemu_campaign_lifecycle::GuardedCampaignReplayClosure::from_canonical_bytes(b"CCRC\0\0\0\x01\0\0\0\0") {
            Ok(closure) => closure,
            Err(error) => panic!("selection-free resume closure failed: {error}"),
        };
        let accepted = match campaign_owner_replay_closure("campaign-run", Some(closure.clone())) {
            Ok(closure) => closure,
            Err(error) => panic!("campaign-owned resume closure failed: {error}"),
        };
        assert_eq!(accepted, closure);
        assert!(campaign_owner_replay_closure("campaign-run", None).is_err());

        let mut reseeded = contract.clone();
        reseeded.branch = LiveQemuReplayBranch::Reseed {
            base_decisions: 1,
            frontier_ticks: 1,
            seed: 7,
        };
        assert!(
            validate_live_qemu_campaign_owner(&reseeded, &schedule, true).is_err(),
            "campaign-owned reseeded branch must fail instead of falling back",
        );

        let mut property = contract;
        property.terminal_condition = String::from("property");
        assert!(
            validate_live_qemu_campaign_owner(&property, &schedule, true).is_err(),
            "campaign-owned property branch must fail instead of falling back",
        );
    }

    #[test]
    fn campaign_owned_contracts_do_not_fall_back_to_the_session_owner() {
        let schedule = Schedule::empty();
        let mut contract = campaign_run_contract();
        contract.terminal_condition = String::from("property");

        assert_campaign_owner(&contract, &schedule, false);
    }

    #[test]
    fn branch_replay_rejects_frontier_beyond_retained_prefix() -> Result<(), Box<dyn Error>> {
        let scenario = crucible_engine::happy_path_scenario()?.scenario;
        let schedule = Schedule::from_decisions([crucible_engine::Decision::DeliveryOrder(
            crucible_engine::DeliveryOrderDecision {
                at: VirtualTime { ticks: 1 },
                order: Vec::new(),
            },
        )]);
        let base = replay_branch_base(&scenario.scenario_def(), &schedule, 1)?;
        let campaign_error = match validate_campaign_replay_branch_base(&base, 2) {
            Ok(()) => panic!("campaign branch accepted an unrecorded frontier"),
            Err(error) => error,
        };
        assert!(
            campaign_error
                .to_string()
                .contains("exceeded the latest recorded")
        );
        Ok(())
    }
}

#[cfg(test)]
#[path = "replay/terminal_tests.rs"]
mod terminal_tests;
