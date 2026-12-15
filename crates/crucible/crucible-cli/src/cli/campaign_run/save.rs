//! Guarded campaign-backed savepoint capture and boundary-proof validation.

use super::*;

/// Returns whether the shared campaign owner can capture this save exactly.
pub(super) fn guarded_campaign_save_eligible(plan: &SaveInvocationPlan) -> bool {
    guarded_campaign_save_stop(plan).is_ok()
        && plan.run_plan.save_policy == RunSavePolicy::Never
        && guarded_campaign_execution_shape_eligible(&plan.run_plan)
}

/// Runs one local-QEMU semantic save through campaign savepoint capture.
pub(in super::super) fn run_local_qemu_campaign_save_workflow(
    backend: &ResolvedLocalBackend,
    thin_plan: &CliThinWrapperPlan,
    backend_plan: &BackendSelectionPlan,
    ergonomics_plan: Option<&DeterminismErgonomicsPlan>,
    save_plan: &SaveInvocationPlan,
) -> Result<BackendCommandOutcome, CliError> {
    if !guarded_campaign_save_eligible(save_plan) {
        return Err(backend_error(
            "the requested save boundary or control mode does not have an exact campaign-backed QEMU adapter",
        ));
    }

    let run_plan = &save_plan.run_plan;
    let authority = resolve_cli_qemu_host_authority(
        run_plan.campaign_deployment.as_deref(),
        run_plan.local_developer_mode,
        &run_plan.artifact_dir,
    )?;
    let resources = guarded_run_resources(authority.resources(), run_plan.max_quanta)?;
    let qemu_build_id = match backend {
        ResolvedLocalBackend::Qemu { qemu_build_id, .. } => qemu_build_id.clone(),
        #[cfg(any(test, feature = "test-double"))]
        ResolvedLocalBackend::Double => {
            return Err(backend_error(
                "campaign QEMU save requires a resolved production backend",
            ));
        }
    };
    let stop = guarded_campaign_save_stop(save_plan)?;
    // Persist the physical exact checkpoint closure durably so subsequent
    // `crucible resume` invocations can restore directly without replaying from genesis.
    let checkpoint_root = resolve_save_checkpoint_store_root(save_plan);
    let checkpoints =
        open_durable_exact_checkpoint_store(&checkpoint_root, resources.maximum_disk_bytes())?;
    let mut lifecycle =
        qemu_lifecycle_config_for_authority(backend, &authority, &run_plan.guest_assets)?;
    if let Some(store_root) = &run_plan.save_store_root {
        let artifacts: Arc<dyn crucible_engine::DagStore> =
            Arc::new(crucible_engine::LocalDagStore::new(store_root));
        lifecycle = lifecycle
            .with_world_artifacts(Arc::clone(&artifacts))
            .with_signal_artifacts(artifacts);
    }
    let scenario = run_plan.scenario.scenario_form().clone();
    let seed = run_plan
        .request_seed
        .unwrap_or_else(|| scenario.scenario_def().seed());
    let report = run_default_campaign_with_authority(
        &authority,
        scenario,
        seed,
        env!("CARGO_PKG_VERSION"),
        qemu_build_id,
        lifecycle,
        resources,
        |request| {
            request
                .with_discovery_stop(stop.clone())
                .with_reached_stop_savepoint_capture(Arc::clone(&checkpoints))
        },
        |request| {
            request
                .with_discovery_stop(stop.clone())
                .with_reached_stop_savepoint_capture(Arc::clone(&checkpoints))
        },
    )
    .map_err(|error| campaign_run_error("capture savepoint through shared campaign owner", error))
    .and_then(|campaign| campaign_save_workflow_report(save_plan, &campaign, &stop))?;

    let mut outcome =
        finish_save_workflow_outcome(thin_plan, backend_plan, ergonomics_plan, save_plan, report)?;
    append_qemu_control_plane_execution_proof(
        &mut outcome,
        backend,
        backend_plan.custody_tier,
        "save-campaign-default-path",
    );
    Ok(outcome)
}

pub(super) fn complete_transient_checkpoint_workflow<T>(
    checkpoints: Arc<ExactCheckpointStore>,
    checkpoint_directory: tempfile::TempDir,
    checkpoint_root: &Path,
    result: Result<T, CliError>,
) -> Result<T, CliError> {
    drop(checkpoints);
    let cleanup = checkpoint_directory.close().map_err(|error| {
        campaign_run_error(
            &format!(
                "remove transient exact checkpoint store {}",
                checkpoint_root.display()
            ),
            error,
        )
    });
    match (result, cleanup) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(error),
    }
}

pub(super) fn campaign_save_workflow_report(
    save_plan: &SaveInvocationPlan,
    campaign: &GuardedDefaultCampaignRun,
    stop: &StopCondition,
) -> Result<SaveWorkflowReport, CliError> {
    let savepoint = campaign.savepoint().ok_or_else(|| {
        campaign_run_error_message("campaign completed without an exact savepoint")
    })?;
    validate_campaign_savepoint(campaign, savepoint, stop)?;

    let configuration = campaign.terminal_configuration();
    validate_portable_campaign_save_schedule(&configuration.schedule)?;
    let evidence = savepoint.evidence();
    let frontier = evidence.frontier();
    let checkpoint = recorded_checkpoint_for_configuration(configuration, frontier)
        .map_err(|error| campaign_run_error("build recorded logical checkpoint", error))?;
    let oracle = validate_savepoint_checkpoint(save_plan, configuration, &checkpoint, frontier)?;
    let mut run = campaign_run_report(
        &save_plan.run_plan,
        campaign,
        OutcomeKind::Passed,
        BackendCommandStatus::Passed,
    )?;
    run.final_state = save_plan.at.label().to_owned();
    run.outcome = Some(OutcomeKind::Passed);
    run.terminal_savepoint = Some(oracle.fat_checkpoint);
    run.final_frontier_ticks = frontier.ticks;
    run.final_quanta = evidence.quanta();
    run.budget_timed_out = false;

    Ok(SaveWorkflowReport {
        run,
        oracle,
        boundary_evidence: SaveBoundaryEvidence {
            at: save_plan.at,
            selector: save_plan.selector.clone(),
            frontier_ticks: frontier.ticks,
            quanta: evidence.quanta(),
            proof: campaign_save_boundary_proof(
                save_plan,
                campaign.terminal().observation().stop(),
                evidence,
                campaign.terminal().observation_evidence(),
            )?,
        },
        exact_checkpoint: Some(savepoint.checkpoint()),
    })
}

pub(super) fn validate_portable_campaign_save_schedule(
    schedule: &Schedule,
) -> Result<(), CliError> {
    let supports_portable_resume = schedule.decisions().iter().all(|decision| {
        matches!(
            decision,
            crucible_engine::Decision::DeliveryOrder(_)
                | crucible_engine::Decision::RngDraw(_)
                | crucible_engine::Decision::Preemption(_)
                | crucible_engine::Decision::Selection(_)
        )
    });
    if !supports_portable_resume {
        return Err(backend_error(
            "campaign-backed save cannot authenticate an Override decision from the portable savepoint handle",
        ));
    }
    Ok(())
}

pub(super) fn guarded_campaign_save_stop(
    plan: &SaveInvocationPlan,
) -> Result<StopCondition, CliError> {
    match (plan.at, plan.selector.as_ref()) {
        (SaveAtArg::VirtualTime, None) => plan
            .run_plan
            .max_virtual_time_ticks
            .map(StopCondition::VirtualTimePicoseconds)
            .ok_or_else(|| usage_error("save --at virtual-time requires --max-virtual-time <dur>")),
        (SaveAtArg::Marker, Some(SaveAtSelector::Marker { name })) => {
            Ok(StopCondition::NamedBoundary(name.clone()))
        }
        (SaveAtArg::Quiescence, None) => Ok(StopCondition::Observation(
            ObservationCondition::SchedulerQuiescent,
        )),
        (SaveAtArg::Property, Some(SaveAtSelector::PropertyViolation { assertion })) => {
            Ok(StopCondition::Observation(
                ObservationCondition::AssertionViolationTransition(assertion.clone()),
            ))
        }
        _ => Err(backend_error(
            "the requested save boundary does not have an exact campaign-backed QEMU adapter",
        )),
    }
}

pub(super) fn campaign_save_boundary_proof(
    plan: &SaveInvocationPlan,
    terminal: &StopOutcome,
    evidence: &crucible_daemon::qemu_campaign_lifecycle::QemuAttemptExecutionEvidenceSnapshot,
    observation_evidence: Option<&crucible_daemon::CrucibleMeasurementReplayEvidence>,
) -> Result<SaveBoundaryProof, CliError> {
    match (plan.at, plan.selector.as_ref(), terminal) {
        (SaveAtArg::VirtualTime, None, _) => return Ok(SaveBoundaryProof::Coordinate),
        (SaveAtArg::Quiescence, None, StopOutcome::ObservationReached(proof))
        | (
            SaveAtArg::Property,
            Some(SaveAtSelector::PropertyViolation { .. }),
            StopOutcome::ObservationReached(proof),
        ) => {
            let observation_evidence = observation_evidence.ok_or_else(|| {
                campaign_run_error_message(
                    "campaign observation save lost its authenticated raw boundary evidence",
                )
            })?;
            observation_evidence
                .verify_observation_stop_proof(proof)
                .map_err(|error| {
                    campaign_run_error(
                        "authenticate campaign observation save boundary evidence",
                        error,
                    )
                })?;
            return Ok(SaveBoundaryProof::CampaignObservation {
                proof: proof.clone(),
                evidence: observation_evidence.canonical_bytes().map_err(|error| {
                    campaign_run_error("encode campaign observation boundary evidence", error)
                })?,
            });
        }
        (SaveAtArg::Marker, Some(SaveAtSelector::Marker { .. }), _) => {}
        _ => {
            return Err(campaign_run_error_message(
                "campaign save terminal outcome does not carry its requested boundary proof",
            ));
        }
    };
    let Some(SaveAtSelector::Marker { name }) = plan.selector.as_ref() else {
        return Err(campaign_run_error_message(
            "campaign marker save has no marker selector",
        ));
    };
    let marker = crucible_engine::MarkerId::from_name(name);
    let entry = evidence
        .event_log_entries()
        .iter()
        .rev()
        .find(|entry| {
            matches!(
                entry.payload(),
                crucible_model::SchedulerEventLogPayload::Observable(_)
            ) && entry.event_payload().kind() == "guest_marker"
                && entry.event_payload().string("marker") == Some(name)
        })
        .ok_or_else(|| {
            campaign_run_error_message(format!(
                "campaign marker save reached `{name}` without its scheduler event proof"
            ))
        })?;

    // The campaign owner stops directly on NamedBoundary and does not register
    // a session breakpoint. Preserve the scheduler-owned marker identity so
    // the v6 handle cannot claim an actor-assigned breakpoint that never fired.
    if !entry.has_valid_content_hash() {
        return Err(campaign_run_error_message(
            "campaign marker proof has an invalid retained event content hash",
        ));
    }
    let node = entry.event_payload().node("node").ok_or_else(|| {
        campaign_run_error_message("campaign marker proof has no typed source node")
    })?;
    let retired_icount = entry
        .event_payload()
        .icount("retired_icount")
        .ok_or_else(|| {
            campaign_run_error_message("campaign marker proof has no typed retired icount")
        })?;
    Ok(SaveBoundaryProof::CampaignMarkerEvent {
        sequence: entry.sequence(),
        content_hash: entry.content_hash(),
        node: node.clone(),
        retired_icount: retired_icount.retired,
        marker,
    })
}

pub(super) fn validate_campaign_savepoint(
    campaign: &GuardedDefaultCampaignRun,
    savepoint: &GuardedDefaultCampaignSavepoint,
    stop: &StopCondition,
) -> Result<(), CliError> {
    let observation = campaign.terminal().observation();
    if !observation.stop().reaches(stop)
        || savepoint.attempt() != observation.attempt()
        || savepoint.configuration() != observation.child()
        || savepoint.stop() != stop
        || savepoint.evidence() != campaign.evidence()
    {
        return Err(campaign_run_error_message(
            "campaign savepoint proof differs from its terminal observation",
        ));
    }
    Ok(())
}
