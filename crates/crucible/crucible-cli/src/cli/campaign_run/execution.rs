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

    let deployment = resolve_cli_attempt_deployment_with_overrides(
        run_plan.campaign_deployment.as_deref(),
        &run_plan.artifact_dir,
        &run_plan.resource_limits,
    )?;
    lifecycle = deployment.apply_lifecycle_overrides(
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
                "campaign QEMU run requires a resolved production backend",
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
    .with_discovery_stop(guarded_discovery_stop(run_plan)?);
    let request = match cancellation {
        Some(cancellation) => request.with_execution_cancellation(cancellation),
        None => request,
    };
    let request = apply_guarded_campaign_determinism_policy(request, verify_determinism_findings);
    let request = if run_plan.watch_streams_live_status {
        request.with_watch_frames()
    } else {
        request
    };

    let campaign = run_guarded_default_campaign(request)
        .map_err(|error| campaign_run_error("execute shared campaign owner", error))?;
    if let Some((resolved, shared_sink)) = formal_oracles {
        let _evaluation =
            resolved.drain_and_evaluate(&shared_sink, campaign.evidence().quanta())?;
    }
    Ok(campaign)
}
