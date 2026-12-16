//! Guarded campaign-backed resume, continuation, and replay workflows.

use super::*;

/// Returns whether the shared campaign owner can resume this logical checkpoint exactly.
pub(in super::super) fn guarded_campaign_resume_eligible(
    plan: &ResumeInvocationPlan,
    evidence: &ResumeHandleEvidence,
) -> bool {
    let mode_and_commands_ok = match plan.execution_mode {
        RunExecutionMode::ToCompletion => {
            plan.startup_commands == [SessionCommandKind::Start, SessionCommandKind::Continue]
                && plan.accepted_interactive_commands.is_empty()
                && guarded_resume_stop(plan, evidence).is_ok()
        }
        RunExecutionMode::Interactive => {
            plan.startup_commands == [SessionCommandKind::Start]
                && !plan.accepted_interactive_commands.is_empty()
        }
    };
    mode_and_commands_ok
        && plan.initial_control_commands == [SessionCommandKind::Query]
        && campaign_resume_evidence_supported(evidence)
}

pub(super) fn campaign_resume_evidence_supported(evidence: &ResumeHandleEvidence) -> bool {
    evidence.schedule.decisions().iter().all(|decision| {
        matches!(
            decision,
            crucible_engine::Decision::DeliveryOrder(_)
                | crucible_engine::Decision::RngDraw(_)
                | crucible_engine::Decision::Preemption(_)
                | crucible_engine::Decision::Selection(_)
        )
    }) && evidence.schedule.decisions().iter().all(|decision| {
        let crucible_engine::Decision::Selection(decision) = decision else {
            return true;
        };
        decision.selection().is_ok_and(|selection| {
            !matches!(
                selection.origin(),
                crucible_campaign::SelectionOrigin::ModelSample(_)
            )
        })
    }) && evidence
        .replay_closure
        .validate_for_schedule(&evidence.scenario_form, &evidence.schedule)
        .is_ok()
}

/// Resumes one local-QEMU checkpoint through durable exact restore or campaign genesis fallback.
pub(crate) fn run_local_qemu_campaign_resume_workflow(
    backend: &ResolvedLocalBackend,
    resume_plan: &ResumeInvocationPlan,
    evidence: &ResumeHandleEvidence,
) -> Result<ResumeWorkflowReport, CliError> {
    if !guarded_campaign_resume_eligible(resume_plan, evidence) {
        return Err(backend_error(
            "the requested checkpoint, stop, or control mode does not have an exact campaign-backed QEMU resume adapter",
        ));
    }

    let deployment = resolve_cli_attempt_deployment(
        resume_plan.campaign_deployment.as_deref(),
        &resume_plan.artifact_dir,
    )?;
    let resources = guarded_run_resources(deployment.resources, resume_plan.max_quanta)?;

    match lookup_durable_exact_checkpoint(resume_plan, evidence, resources.maximum_disk_bytes()) {
        DurableCheckpointLookup::Available {
            checkpoints,
            checkpoint_id,
            ..
        } => run_local_qemu_direct_exact_resume_workflow(
            backend,
            resume_plan,
            evidence,
            &checkpoints,
            checkpoint_id,
            deployment.host,
            resources,
        ),
        DurableCheckpointLookup::MissingFallback { notice } => {
            eprintln!("{notice}");
            if resume_plan.execution_mode == RunExecutionMode::Interactive {
                run_local_qemu_interactive_fallback_resume_workflow(
                    backend,
                    resume_plan,
                    evidence,
                    deployment,
                    resources,
                )
            } else {
                run_local_qemu_campaign_continuation_workflow(backend, resume_plan, evidence)
            }
        }
    }
}

pub(super) fn resolved_resume_run_ceiling_ticks(
    resume_plan: &ResumeInvocationPlan,
    evidence: &ResumeHandleEvidence,
) -> u64 {
    let checkpoint_floor = evidence
        .checkpoint
        .virtual_time
        .ticks
        .saturating_add(PRODUCTION_CLI_RUN_CEILING_TICKS);
    let requested_deadline = resume_plan
        .max_virtual_time_ticks
        .map(|deadline| deadline.max(evidence.checkpoint.virtual_time.ticks));
    resolved_run_ceiling_ticks(&evidence.scenario_form, requested_deadline).max(checkpoint_floor)
}

pub(super) fn run_local_qemu_direct_exact_resume_workflow(
    backend: &ResolvedLocalBackend,
    resume_plan: &ResumeInvocationPlan,
    evidence: &ResumeHandleEvidence,
    checkpoints: &ExactCheckpointStore,
    checkpoint_id: crucible_campaign::ExactCheckpointId,
    host: crucible_daemon::QemuAttemptHostConfig,
    resources: AttemptResourceLimits,
) -> Result<ResumeWorkflowReport, CliError> {
    let artifacts: Arc<dyn crucible_engine::DagStore> =
        Arc::new(crucible_engine::LocalDagStore::new(&resume_plan.store_root));
    let default_run_state = default_run_state_root(&resume_plan.artifact_dir)?;
    let mut lifecycle =
        production_qemu_lifecycle_config(backend, &resume_plan.guest_assets, &default_run_state)?
            .with_run_ceiling_ticks(resolved_resume_run_ceiling_ticks(resume_plan, evidence))
            .with_world_artifacts(Arc::clone(&artifacts))
            .with_signal_artifacts(artifacts);
    if let Some(max_quanta) = resume_plan.max_quanta {
        lifecycle = lifecycle.with_quantum_budget(resolved_quantum_budget(Some(max_quanta)));
    }
    let lifecycle = resume_plan.execution_limits.apply_to_lifecycle(lifecycle);
    let resumed_loop = crucible_daemon::build_guarded_resumed_qemu_session(
        checkpoints,
        checkpoint_id,
        &evidence.scenario,
        &evidence.scenario_form,
        &evidence.configuration,
        lifecycle,
        host,
        resources,
    )
    .map_err(|error| campaign_run_error("restore durable exact checkpoint for resume", error))?;
    let driver = if resume_plan.execution_mode == RunExecutionMode::Interactive {
        ResumeInteractiveCommandDriver::Stdin
    } else {
        ResumeInteractiveCommandDriver::Preparsed(&[])
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(run_resumed_loop_actor_with_driver_async(
        resume_plan,
        evidence.clone(),
        resumed_loop,
        driver,
    ))
}

pub(super) fn run_local_qemu_interactive_fallback_resume_workflow(
    backend: &ResolvedLocalBackend,
    resume_plan: &ResumeInvocationPlan,
    evidence: &ResumeHandleEvidence,
    deployment: super::packaged_executor::CliAttemptDeployment,
    resources: AttemptResourceLimits,
) -> Result<ResumeWorkflowReport, CliError> {
    let qemu_build_id = match backend {
        ResolvedLocalBackend::Qemu { qemu_build_id, .. } => qemu_build_id.clone(),
        #[cfg(any(test, feature = "test-double"))]
        ResolvedLocalBackend::Double => {
            return Err(backend_error(
                "interactive QEMU resume requires a resolved production backend",
            ));
        }
    };
    let artifacts: Arc<dyn crucible_engine::DagStore> =
        Arc::new(crucible_engine::LocalDagStore::new(&resume_plan.store_root));
    let mut lifecycle = production_qemu_lifecycle_config(
        backend,
        &resume_plan.guest_assets,
        &deployment.run_state_root,
    )?
    .with_run_ceiling_ticks(resolved_resume_run_ceiling_ticks(resume_plan, evidence))
    .with_world_artifacts(Arc::clone(&artifacts))
    .with_signal_artifacts(artifacts);
    if let Some(max_quanta) = resume_plan.max_quanta {
        lifecycle = lifecycle.with_quantum_budget(resolved_quantum_budget(Some(max_quanta)));
    }
    let lifecycle = deployment.apply_lifecycle_overrides(
        lifecycle,
        &resume_plan.execution_limits,
        &UnprivilegedResourceOverrides::default(),
    );
    let checkpoint_directory = tempfile::Builder::new()
        .prefix("crucible-interactive-resume-")
        .tempdir()
        .map_err(|error| campaign_run_error("create transient exact checkpoint store", error))?;
    let checkpoint_root = checkpoint_directory.path().to_path_buf();
    let checkpoint_backend: Arc<dyn ImmutableBlobBackend> = Arc::new(DirectoryBlobBackend::new(
        "interactive-resume-fallback-checkpoints",
        &checkpoint_root,
    ));
    let checkpoints = Arc::new(
        ExactCheckpointStore::new(checkpoint_backend, resources.maximum_disk_bytes())
            .map_err(|error| campaign_run_error("open exact checkpoint store", error))?,
    );
    let request = GuardedDefaultCampaignRunRequest::new(
        evidence.scenario_form.clone(),
        evidence.scenario.seed(),
        env!("CARGO_PKG_VERSION"),
        qemu_build_id,
        lifecycle.clone(),
        deployment.host.clone(),
        resources,
    );
    let request =
        apply_guarded_campaign_determinism_policy(request, deployment.verify_determinism_findings);
    let request = if let (Some(proof), Some(source_evidence)) = (
        evidence.source_observation_proof.as_deref(),
        evidence.source_observation_evidence.as_deref(),
    ) {
        request.with_observation_resume_source_capture_only(
            evidence.schedule.clone(),
            evidence.replay_closure.clone(),
            evidence.checkpoint.clone(),
            GuardedDefaultCampaignObservationSource::new(proof.clone(), source_evidence.clone()),
            Arc::clone(&checkpoints),
        )
    } else {
        request.with_resume_source_capture_only(
            evidence.schedule.clone(),
            evidence.replay_closure.clone(),
            evidence.checkpoint.clone(),
            Arc::clone(&checkpoints),
        )
    };
    let result = run_guarded_default_campaign(request)
        .map_err(|error| {
            campaign_run_error("replay savepoint source for interactive resume", error)
        })
        .and_then(|campaign| {
            let captured = campaign
                .resume()
                .and_then(|proof| proof.source_savepoint())
                .ok_or_else(|| {
                    campaign_run_error_message(
                        "interactive resume fallback did not capture an exact checkpoint",
                    )
                })?;
            run_local_qemu_direct_exact_resume_workflow(
                backend,
                resume_plan,
                evidence,
                &checkpoints,
                captured.checkpoint(),
                deployment.host,
                resources,
            )
        });
    complete_transient_checkpoint_workflow(
        checkpoints,
        checkpoint_directory,
        &checkpoint_root,
        result,
    )
}

pub(super) fn run_local_qemu_campaign_continuation_workflow(
    backend: &ResolvedLocalBackend,
    resume_plan: &ResumeInvocationPlan,
    evidence: &ResumeHandleEvidence,
) -> Result<ResumeWorkflowReport, CliError> {
    let deployment = resolve_cli_attempt_deployment(
        resume_plan.campaign_deployment.as_deref(),
        &resume_plan.artifact_dir,
    )?;
    let resources = guarded_run_resources(deployment.resources, resume_plan.max_quanta)?;
    let verify_determinism_findings = deployment.verify_determinism_findings;
    let qemu_build_id = match backend {
        ResolvedLocalBackend::Qemu { qemu_build_id, .. } => qemu_build_id.clone(),
        #[cfg(any(test, feature = "test-double"))]
        ResolvedLocalBackend::Double => {
            return Err(backend_error(
                "campaign QEMU resume requires a resolved production backend",
            ));
        }
    };
    let artifacts: Arc<dyn crucible_engine::DagStore> =
        Arc::new(crucible_engine::LocalDagStore::new(&resume_plan.store_root));
    let mut lifecycle = production_qemu_lifecycle_config(
        backend,
        &resume_plan.guest_assets,
        &deployment.run_state_root,
    )?
    .with_run_ceiling_ticks(resolved_resume_run_ceiling_ticks(resume_plan, evidence))
    .with_world_artifacts(Arc::clone(&artifacts))
    .with_signal_artifacts(artifacts);
    if let Some(max_quanta) = resume_plan.max_quanta {
        lifecycle = lifecycle.with_quantum_budget(resolved_quantum_budget(Some(max_quanta)));
    }
    let lifecycle = deployment.apply_lifecycle_overrides(
        lifecycle,
        &resume_plan.execution_limits,
        &UnprivilegedResourceOverrides::default(),
    );
    let final_stop = guarded_resume_stop(resume_plan, evidence)?;
    let checkpoint_directory = tempfile::Builder::new()
        .prefix("crucible-campaign-resume-")
        .tempdir()
        .map_err(|error| campaign_run_error("create transient exact checkpoint store", error))?;
    let checkpoint_root = checkpoint_directory.path().to_path_buf();
    let checkpoint_backend: Arc<dyn ImmutableBlobBackend> = Arc::new(DirectoryBlobBackend::new(
        "guarded-campaign-resume-checkpoints",
        &checkpoint_root,
    ));
    let checkpoints = Arc::new(
        ExactCheckpointStore::new(checkpoint_backend, resources.maximum_disk_bytes())
            .map_err(|error| campaign_run_error("open exact checkpoint store", error))?,
    );
    let request = GuardedDefaultCampaignRunRequest::new(
        evidence.scenario_form.clone(),
        evidence.scenario.seed(),
        env!("CARGO_PKG_VERSION"),
        qemu_build_id,
        lifecycle,
        deployment.host,
        resources,
    );
    let request = apply_guarded_campaign_determinism_policy(request, verify_determinism_findings);
    let request =
        attach_guarded_resume_source(request, evidence, final_stop, Arc::clone(&checkpoints));
    let request = if resume_plan.watch_streams_live_status {
        request.with_watch_frames()
    } else {
        request
    };
    let result = run_guarded_default_campaign(request)
        .map_err(|error| campaign_run_error("resume through shared campaign owner", error))
        .and_then(|campaign| campaign_resume_workflow_report(resume_plan, evidence, &campaign));
    complete_transient_checkpoint_workflow(
        checkpoints,
        checkpoint_directory,
        &checkpoint_root,
        result,
    )
}

pub(super) fn attach_guarded_resume_source(
    request: GuardedDefaultCampaignRunRequest,
    evidence: &ResumeHandleEvidence,
    final_stop: StopCondition,
    checkpoints: Arc<ExactCheckpointStore>,
) -> GuardedDefaultCampaignRunRequest {
    if let (Some(proof), Some(source_evidence)) = (
        evidence.source_observation_proof.as_deref(),
        evidence.source_observation_evidence.as_deref(),
    ) {
        let source =
            GuardedDefaultCampaignObservationSource::new(proof.clone(), source_evidence.clone());
        return request.with_observation_resume_source(
            evidence.schedule.clone(),
            evidence.replay_closure.clone(),
            evidence.checkpoint.clone(),
            source,
            final_stop,
            checkpoints,
        );
    }

    request.with_resume_source(
        evidence.schedule.clone(),
        evidence.replay_closure.clone(),
        evidence.checkpoint.clone(),
        final_stop,
        checkpoints,
    )
}

pub(super) fn guarded_resume_stop(
    plan: &ResumeInvocationPlan,
    evidence: &ResumeHandleEvidence,
) -> Result<StopCondition, CliError> {
    guarded_continuation_stop(
        plan.terminal_condition,
        plan.max_virtual_time_ticks,
        &evidence.scenario_form,
    )
}

pub(super) fn guarded_continuation_stop(
    terminal_condition: RunTerminalCondition,
    max_virtual_time_ticks: Option<u64>,
    scenario: &crucible_engine::ScenarioDefForm,
) -> Result<StopCondition, CliError> {
    match terminal_condition {
        RunTerminalCondition::Quiescence => Ok(StopCondition::Observation(
            ObservationCondition::SchedulerQuiescent,
        )),
        RunTerminalCondition::VirtualTime => max_virtual_time_ticks
            .map(StopCondition::VirtualTimePicoseconds)
            .ok_or_else(|| usage_error("resume --until virtual-time requires --max-virtual-time")),
        RunTerminalCondition::Stopped => Ok(StopCondition::Terminal),
        RunTerminalCondition::Property if scenario.properties().assertions().is_empty() => {
            Err(invalid_scenario(format!(
                "resume --until property requires scenario {} to declare at least one assertion",
                scenario.id().to_hex()
            )))
        }
        RunTerminalCondition::Property => Ok(StopCondition::Observation(
            ObservationCondition::AnyAssertionViolationTransition,
        )),
    }
}

pub(in super::super) fn run_local_qemu_campaign_replay(
    backend: &ResolvedLocalBackend,
    run_plan: &RunInvocationPlan,
    lifecycle: crucible_daemon::ProductionVmLifecycleConfig,
    schedule: crucible_engine::Schedule,
    replay_closure: GuardedCampaignReplayClosure,
) -> Result<RunWorkflowReport, CliError> {
    let deployment = resolve_cli_attempt_deployment_with_overrides(
        run_plan.campaign_deployment.as_deref(),
        &run_plan.artifact_dir,
        &run_plan.resource_limits,
    )?;
    let lifecycle = deployment.apply_lifecycle_overrides(
        lifecycle,
        &run_plan.execution_limits,
        &run_plan.resource_limits,
    );
    let resources = guarded_run_resources(deployment.resources, run_plan.max_quanta)?;
    let verify_determinism_findings = deployment.verify_determinism_findings;
    let qemu_build_id = match backend {
        ResolvedLocalBackend::Qemu { qemu_build_id, .. } => qemu_build_id.clone(),
        #[cfg(any(test, feature = "test-double"))]
        ResolvedLocalBackend::Double => {
            return Err(backend_error(
                "campaign QEMU replay requires a resolved production backend",
            ));
        }
    };
    let scenario = run_plan.scenario.scenario_form().clone();
    let seed = run_plan
        .request_seed
        .unwrap_or_else(|| scenario.scenario_def().seed());
    let request = GuardedDefaultCampaignRunRequest::new(
        scenario,
        seed,
        env!("CARGO_PKG_VERSION"),
        qemu_build_id,
        lifecycle,
        deployment.host,
        resources,
    )
    .with_limits(run_plan.campaign_limits)
    .with_discovery_stop(guarded_discovery_stop(run_plan)?)
    .with_initial_replay(schedule, Some(replay_closure));
    let request = apply_guarded_campaign_determinism_policy(request, verify_determinism_findings);
    let request = if run_plan.watch_streams_live_status {
        request.with_watch_frames()
    } else {
        request
    };
    let campaign = run_guarded_default_campaign(request)
        .map_err(|error| campaign_run_error("replay through shared campaign owner", error))?;
    let (status, terminal_outcome) = campaign_terminal_status(run_plan, &campaign)?;
    campaign_run_report(run_plan, &campaign, terminal_outcome, status)
}

pub(super) fn campaign_resume_workflow_report(
    resume_plan: &ResumeInvocationPlan,
    evidence: &ResumeHandleEvidence,
    campaign: &GuardedDefaultCampaignRun,
) -> Result<ResumeWorkflowReport, CliError> {
    let resume = campaign.resume().ok_or_else(|| {
        campaign_run_error_message("campaign completed without authenticated resume evidence")
    })?;
    if resume.source_checkpoint() != evidence.checkpoint.id
        || resume.source_configuration().as_hash().as_bytes() != evidence.configuration.id().bytes
        || resume.source_frontier() != evidence.checkpoint.virtual_time
        || !campaign
            .observations()
            .iter()
            .any(|observation| observation.id() == resume.source_observation())
    {
        return Err(CliError::Identity(String::from(
            "campaign resume source proof differs from the requested checkpoint",
        )));
    }
    match (
        resume.source_savepoint(),
        resume.ready(),
        resume.selection(),
        resume.continuation(),
    ) {
        (Some(_), Some(_), Some(_), Some(_)) | (None, None, None, None) => {}
        _ => {
            return Err(CliError::Identity(String::from(
                "campaign resume continuation lost its exact capture or typed selection proof",
            )));
        }
    }
    validate_replayed_source_observation(evidence, campaign, resume.source_observation())?;

    let configuration = campaign.terminal_configuration();
    validate_resume_terminal_source_ancestor(evidence, configuration)?;
    let frontier = campaign.evidence().frontier();
    let stop = campaign.terminal().observation().stop();
    let (status, terminal_outcome) = campaign_resume_status(resume_plan, stop)?;
    validate_campaign_resume_frontier(resume_plan, resume.source_frontier(), stop, frontier)?;
    let checkpoint = recorded_checkpoint_for_configuration(configuration, frontier)
        .map_err(|error| campaign_run_error("build resumed terminal checkpoint", error))?;
    let terminal_oracle = validate_checkpoint_with_replay_oracle_anchored(
        "resume",
        &evidence.scenario,
        [(&evidence.configuration, &evidence.checkpoint)],
        configuration,
        &checkpoint,
        frontier,
    )?;
    let final_state = campaign_resume_final_state(resume_plan, stop, terminal_outcome);
    let mut run = campaign_run_report_with_state(
        campaign,
        terminal_outcome,
        status,
        final_state,
        resume_plan.watch_streams_live_status,
    )?;
    run.terminal_savepoint = Some(terminal_oracle.fat_checkpoint);

    Ok(ResumeWorkflowReport {
        run,
        source_checkpoint: evidence.checkpoint.id,
        resumed_configuration: evidence.configuration.id(),
        terminal_configuration: configuration.clone(),
        scenario_label: resume_plan.savepoint.label(),
        terminal_oracle,
    })
}

pub(super) fn validate_replayed_source_observation(
    evidence: &ResumeHandleEvidence,
    campaign: &GuardedDefaultCampaignRun,
    source_observation: crucible_campaign::ObservationId,
) -> Result<(), CliError> {
    let (Some(expected), Some(expected_evidence)) = (
        evidence.source_observation_proof.as_deref(),
        evidence.source_observation_evidence.as_deref(),
    ) else {
        return Ok(());
    };
    let actual = campaign
        .observations()
        .iter()
        .find(|observation| observation.id() == source_observation)
        .ok_or_else(|| {
            CliError::Identity(String::from(
                "campaign resume omitted the replayed source observation",
            ))
        })?;
    if !matches!(
        actual.observation().stop(),
        StopOutcome::ObservationReached(proof) if proof.as_ref() == expected
    ) {
        return Err(CliError::Identity(String::from(
            "campaign resume did not reproduce the portable source observation proof",
        )));
    }
    let actual_evidence = actual.observation_evidence().ok_or_else(|| {
        CliError::Identity(String::from(
            "campaign resume omitted the replayed source observation evidence",
        ))
    })?;
    actual_evidence
        .verify_observation_stop_proof(expected)
        .map_err(|error| {
            campaign_run_error("authenticate replayed source observation evidence", error)
        })?;
    if actual_evidence != expected_evidence {
        return Err(CliError::Identity(String::from(
            "campaign resume did not reproduce the portable source observation evidence",
        )));
    }

    Ok(())
}

pub(super) fn campaign_resume_status(
    plan: &ResumeInvocationPlan,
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
        StopOutcome::AssertionFailure(_) | StopOutcome::ScenarioFailure(_) => {
            (BackendCommandStatus::Failed, OutcomeKind::Failed)
        }
        StopOutcome::Reached(stop) | StopOutcome::BoundedPrimaryReached { stop, .. }
            if matches!(stop.primary(), StopCondition::VirtualTimePicoseconds(deadline)
                if plan.terminal_condition == RunTerminalCondition::VirtualTime
                    && plan.max_virtual_time_ticks == Some(*deadline)) =>
        {
            (BackendCommandStatus::Passed, OutcomeKind::Passed)
        }
        StopOutcome::Reached(_) | StopOutcome::BoundedPrimaryReached { .. } => {
            return Err(campaign_run_error_message(
                "campaign resume ended at an unexpected nonterminal boundary",
            ));
        }
        StopOutcome::ObservationReached(proof)
            if plan.terminal_condition == RunTerminalCondition::Quiescence
                && proof.condition() == &ObservationCondition::SchedulerQuiescent
                && proof.satisfaction() == ObservationStopSatisfaction::SchedulerQuiescent =>
        {
            (BackendCommandStatus::Passed, OutcomeKind::Passed)
        }
        StopOutcome::ObservationReached(proof)
            if plan.terminal_condition == RunTerminalCondition::Property
                && proof.condition() == &ObservationCondition::AnyAssertionViolationTransition
                && proof.satisfaction()
                    == ObservationStopSatisfaction::AssertionViolationTransition =>
        {
            (BackendCommandStatus::Failed, OutcomeKind::Failed)
        }
        StopOutcome::ObservationReached(_) => {
            return Err(campaign_run_error_message(
                "campaign resume ended at an unexpected observation boundary",
            ));
        }
    })
}

pub(super) fn campaign_resume_final_state(
    plan: &ResumeInvocationPlan,
    stop: &StopOutcome,
    outcome: OutcomeKind,
) -> String {
    match (plan.terminal_condition, stop) {
        (RunTerminalCondition::Quiescence, StopOutcome::ObservationReached(_)) => {
            String::from("quiescent")
        }
        (RunTerminalCondition::Property, StopOutcome::ObservationReached(_)) => {
            String::from("property-failed")
        }
        (
            RunTerminalCondition::VirtualTime,
            StopOutcome::Reached(StopCondition::VirtualTimePicoseconds(_)),
        ) => String::from("virtual-time"),
        (RunTerminalCondition::VirtualTime, StopOutcome::BoundedPrimaryReached { stop, .. })
            if matches!(stop.primary(), StopCondition::VirtualTimePicoseconds(_)) =>
        {
            String::from("virtual-time")
        }
        (RunTerminalCondition::Stopped, _) if outcome == OutcomeKind::Passed => {
            String::from("stopped")
        }
        _ => terminal_outcome_label(Some(outcome)).to_owned(),
    }
}

pub(super) fn validate_campaign_resume_frontier(
    plan: &ResumeInvocationPlan,
    source_frontier: crucible_engine::VirtualTime,
    stop: &StopOutcome,
    frontier: crucible_engine::VirtualTime,
) -> Result<(), CliError> {
    if frontier.ticks < source_frontier.ticks {
        return Err(CliError::Identity(format!(
            "campaign resume terminal frontier {} precedes authenticated source frontier {}",
            frontier.ticks, source_frontier.ticks
        )));
    }

    if let StopOutcome::ObservationReached(proof) = stop {
        let proof_frontier = proof.boundary().frontier_picoseconds();
        if proof_frontier != frontier.ticks {
            return Err(CliError::Identity(format!(
                "campaign resume observation proof frontier {proof_frontier} differs from terminal frontier {}",
                frontier.ticks
            )));
        }
        return Ok(());
    }

    if let StopOutcome::BoundedPrimaryReached { proof, .. }
    | StopOutcome::BoundedPrimaryTimeout { proof, .. }
    | StopOutcome::PolicyTimeout { proof, .. } = stop
        && proof.frontier_picoseconds() != frontier.ticks
    {
        return Err(CliError::Identity(format!(
            "campaign resume bounded proof frontier {} differs from terminal frontier {}",
            proof.frontier_picoseconds(),
            frontier.ticks
        )));
    }

    let deadline = match stop {
        StopOutcome::Reached(StopCondition::VirtualTimePicoseconds(deadline)) => *deadline,
        StopOutcome::BoundedPrimaryReached { stop, .. } => {
            let StopCondition::VirtualTimePicoseconds(deadline) = stop.primary() else {
                return Ok(());
            };
            *deadline
        }
        _ => return Ok(()),
    };
    if plan.terminal_condition != RunTerminalCondition::VirtualTime
        || plan.max_virtual_time_ticks != Some(deadline)
    {
        return Ok(());
    }

    // Resuming cannot rewind an already-reached source. A deadline behind the
    // source applies to the continuation and therefore completes at the source.
    let expected_frontier = source_frontier.ticks.max(deadline);
    if frontier.ticks != expected_frontier {
        return Err(CliError::Identity(format!(
            "campaign resume virtual-time boundary produced frontier {}, expected {} from source {} and deadline {}",
            frontier.ticks, expected_frontier, source_frontier.ticks, deadline
        )));
    }

    Ok(())
}
