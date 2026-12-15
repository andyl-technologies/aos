//! Guarded production campaign execution for local QEMU commands.

use super::*;

pub(super) fn execute_local_qemu_campaign(
    backend: &ResolvedLocalBackend,
    run_plan: &RunInvocationPlan,
    lifecycle: crucible_daemon::ProductionVmLifecycleConfig,
) -> Result<GuardedDefaultCampaignRun, CliError> {
    execute_local_qemu_campaign_with_cancellation(backend, run_plan, lifecycle, None)
}

pub(super) fn execute_local_qemu_campaign_with_cancellation(
    backend: &ResolvedLocalBackend,
    run_plan: &RunInvocationPlan,
    mut lifecycle: crucible_daemon::ProductionVmLifecycleConfig,
    cancellation: Option<crucible_daemon::ExecutionCancellation>,
) -> Result<GuardedDefaultCampaignRun, CliError> {
    if !batch_campaign_run_eligible(run_plan) {
        return Err(backend_error(
            "the requested run shape does not have an exact batch campaign QEMU adapter",
        ));
    }

    let formal_oracles = if run_plan.formal_oracle.is_active() {
        let resolved = run_plan.formal_oracle.spawn_and_resolve()?;
        let shared_sink = resolved.new_shared_sink();
        lifecycle =
            lifecycle.with_formal_sink(
                Arc::clone(&shared_sink) as Arc<dyn crucible_engine::FormalEventSink>
            );
        Some((resolved, shared_sink))
    } else {
        None
    };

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
                "campaign QEMU run requires a resolved production backend",
            ));
        }
    };
    let scenario = run_plan.scenario.scenario_form().clone();
    let seed = run_plan
        .request_seed
        .unwrap_or_else(|| scenario.scenario_def().seed());
    let stop = guarded_discovery_stop(run_plan)?;
    let watch = run_plan.watch_streams_live_status;

    let configure_request = |mut request: GuardedDefaultCampaignRunRequest<_>| {
        request = request.with_discovery_stop(stop.clone());
        if let Some(cancellation) = cancellation.clone() {
            request = request.with_execution_cancellation(cancellation);
        }
        if watch {
            request = request.with_watch_frames();
        }
        request
    };
    let campaign = run_default_campaign_with_authority(
        &authority,
        scenario,
        seed,
        env!("CARGO_PKG_VERSION"),
        qemu_build_id,
        lifecycle,
        resources,
        configure_request,
        |mut request| {
            request = request.with_discovery_stop(stop.clone());
            if let Some(cancellation) = cancellation.clone() {
                request = request.with_execution_cancellation(cancellation);
            }
            if watch {
                request = request.with_watch_frames();
            }
            request
        },
    )
    .map_err(|error| campaign_run_error("execute shared campaign owner", error))?;
    if let Some((resolved, shared_sink)) = formal_oracles {
        let _evaluation =
            resolved.drain_and_evaluate(&shared_sink, campaign.evidence().quanta())?;
    }
    Ok(campaign)
}
