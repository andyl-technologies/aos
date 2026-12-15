//! Thin CLI projection for guarded campaign-backed runs.
//!
//! This module validates command compatibility, translates the deployment and
//! backend configuration into one shared daemon request, and renders the
//! daemon-owned campaign result through the existing run output contract.

use super::*;

use std::sync::Arc;

use super::packaged_executor::{
    default_run_state_root, resolve_cli_attempt_deployment,
    resolve_cli_attempt_deployment_with_overrides,
};
use crucible_campaign::{
    AttemptResourceLimits, CampaignState, ObservationCondition, ObservationStopSatisfaction,
    StopCondition, StopOutcome,
};
use crucible_control_api as campaign_output_api;
use crucible_control_server::InProcessLifecycleClient;
use crucible_daemon::ExactCheckpointStore;
use crucible_daemon::campaign_store_composition::{DirectoryBlobBackend, ImmutableBlobBackend};
use crucible_daemon::qemu_campaign_lifecycle::{
    GuardedCampaignReplayClosure, GuardedDefaultCampaignObservationSource,
    GuardedDefaultCampaignRun, GuardedDefaultCampaignRunRequest, GuardedDefaultCampaignSavepoint,
    GuardedDefaultCampaignWatchFrame, run_guarded_default_campaign,
};

#[path = "campaign_run/checkpoint_store.rs"]
pub(crate) mod checkpoint_store;
#[path = "campaign_run/execution.rs"]
mod execution;
use checkpoint_store::{
    DurableCheckpointLookup, lookup_durable_exact_checkpoint, open_durable_exact_checkpoint_store,
    resolve_save_checkpoint_store_root,
};
use execution::{execute_local_qemu_campaign, execute_local_qemu_campaign_with_cancellation};

#[path = "campaign_run/reporting.rs"]
mod reporting;
#[path = "campaign_run/resume.rs"]
mod resume;
#[path = "campaign_run/save.rs"]
mod save;

use reporting::*;
pub(crate) use reporting::{campaign_run_report, format_error_chain};
pub(crate) use resume::run_local_qemu_campaign_resume_workflow;
#[cfg(test)]
use resume::*;
pub(super) use resume::{guarded_campaign_resume_eligible, run_local_qemu_campaign_replay};
pub(super) use save::run_local_qemu_campaign_save_workflow;
use save::*;

/// Returns whether the shared batch campaign owner can execute this run exactly.
fn batch_campaign_run_eligible(plan: &RunInvocationPlan) -> bool {
    guarded_discovery_stop(plan).is_ok() && guarded_campaign_execution_shape_eligible(plan)
}

fn guarded_campaign_execution_shape_eligible(plan: &RunInvocationPlan) -> bool {
    plan.execution_mode == RunExecutionMode::ToCompletion
        && plan.startup_commands == [SessionCommandKind::Start, SessionCommandKind::Continue]
        && plan.initial_control_commands == [SessionCommandKind::Query]
        && plan.accepted_interactive_commands.is_empty()
        && plan.host_profile.is_valid()
        && !plan.collect_execution_fingerprints
}

/// Builds the local-QEMU lifecycle configuration for one `run` or `save` plan.
///
/// Propagates both the resolved virtual-time run ceiling and the explicit
/// quantum budget, and attaches the optional world/signal artifact store.
pub(super) fn run_qemu_lifecycle_config(
    backend: &ResolvedLocalBackend,
    run_plan: &RunInvocationPlan,
    default_run_state_root: &Path,
) -> Result<crucible_daemon::ProductionVmLifecycleConfig, CliError> {
    let mut lifecycle =
        production_qemu_lifecycle_config(backend, &run_plan.guest_assets, default_run_state_root)?
            .with_run_ceiling_ticks(resolved_run_ceiling_ticks(
                run_plan.scenario.scenario_form(),
                run_plan.max_virtual_time_ticks,
            ))
            .with_quantum_budget(resolved_quantum_budget(run_plan.max_quanta));
    if let Some(store_root) = &run_plan.save_store_root {
        let artifacts: Arc<dyn crucible_engine::DagStore> =
            Arc::new(crucible_engine::LocalDagStore::new(store_root));
        lifecycle = lifecycle
            .with_world_artifacts(Arc::clone(&artifacts))
            .with_signal_artifacts(artifacts);
    }
    let lifecycle = run_plan.execution_limits.apply_to_lifecycle(lifecycle);
    let lifecycle = run_plan.resource_limits.apply_to_lifecycle(lifecycle);
    Ok(lifecycle)
}

/// Runs one local-QEMU command through shared campaign ownership.
pub(super) fn run_local_qemu_campaign_workflow(
    backend: &ResolvedLocalBackend,
    thin_plan: &CliThinWrapperPlan,
    backend_plan: &BackendSelectionPlan,
    ergonomics_plan: Option<&DeterminismErgonomicsPlan>,
    run_plan: &RunInvocationPlan,
) -> Result<BackendCommandOutcome, CliError> {
    let default_run_state = default_run_state_root(&run_plan.artifact_dir)?;
    let lifecycle = run_qemu_lifecycle_config(backend, run_plan, &default_run_state)?;
    let campaign = execute_local_qemu_campaign(backend, run_plan, lifecycle)?;

    campaign_run_outcome(
        CampaignRunOutcomeContext {
            thin_plan,
            backend_plan,
            ergonomics_plan,
            run_plan,
            backend,
        },
        campaign,
    )
}

/// Runs a fresh interactive local-QEMU session through the guarded daemon owner.
pub(super) fn run_local_qemu_interactive_workflow(
    backend: &ResolvedLocalBackend,
    thin_plan: &CliThinWrapperPlan,
    backend_plan: &BackendSelectionPlan,
    ergonomics_plan: Option<&DeterminismErgonomicsPlan>,
    run_plan: &RunInvocationPlan,
) -> Result<BackendCommandOutcome, CliError> {
    if run_plan.execution_mode != RunExecutionMode::Interactive {
        return Err(backend_error(
            "guarded interactive QEMU execution requires --interactive",
        ));
    }

    let deployment = resolve_cli_attempt_deployment_with_overrides(
        run_plan.campaign_deployment.as_deref(),
        &run_plan.artifact_dir,
        &run_plan.resource_limits,
    )?;
    let resources = guarded_run_resources(deployment.resources, run_plan.max_quanta)?;
    let mut lifecycle = deployment.apply_lifecycle_overrides(
        run_qemu_lifecycle_config(backend, run_plan, &deployment.run_state_root)?,
        &run_plan.execution_limits,
        &run_plan.resource_limits,
    );
    let resolved_oracles = if run_plan.formal_oracle.is_active() {
        let resolved = Arc::new(run_plan.formal_oracle.spawn_and_resolve()?);
        let shared_sink = resolved.new_shared_sink();
        lifecycle =
            lifecycle.with_formal_sink(
                Arc::clone(&shared_sink) as Arc<dyn crucible_engine::FormalEventSink>
            );
        Some((resolved, shared_sink))
    } else {
        None
    };
    let host = deployment.host;
    let mut control_plane = LifecycleControlPlane::new_with_fallible_source_factory(
        "crucible-cli-interactive-qemu",
        Vec::new(),
        move |scenario, source, _seed| {
            let source =
                source.ok_or_else(|| crucible_control_api::LifecycleApiError::LoopFactory {
                    message: String::from(
                        "guarded interactive QEMU sessions require an inline scenario form",
                    ),
                })?;
            crucible_daemon::build_guarded_interactive_qemu_session(
                scenario,
                source,
                lifecycle.clone(),
                host.clone(),
                resources,
            )
            .map_err(
                |error| crucible_control_api::LifecycleApiError::LoopFactory {
                    message: error.to_string(),
                },
            )
        },
    )
    .with_terminal_session_retention(true);
    if let Some((resolved, shared_sink)) = resolved_oracles {
        control_plane = control_plane.with_engine_initializer(move |engine| {
            resolved.attach_to_engine(engine, Some(Arc::clone(&shared_sink)))
        });
    }
    let client = InProcessLifecycleClient::new(control_plane);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let report = runtime.block_on(run_control_client_workflow_stdin_async(
        &client, run_plan, false, true,
    ))?;
    let mut outcome =
        finish_run_workflow_outcome(thin_plan, backend_plan, ergonomics_plan, run_plan, report)?;
    append_qemu_control_plane_execution_proof(
        &mut outcome,
        backend,
        "interactive-session-default-path",
    );
    Ok(outcome)
}

/// Runs one local-QEMU reduction with an optional caller-owned cancellation handle.
pub(crate) fn run_local_qemu_campaign_report(
    backend: &ResolvedLocalBackend,
    run_plan: &RunInvocationPlan,
    lifecycle: crucible_daemon::ProductionVmLifecycleConfig,
    cancellation: Option<crucible_daemon::ExecutionCancellation>,
) -> Result<RunWorkflowReport, CliError> {
    let campaign =
        execute_local_qemu_campaign_with_cancellation(backend, run_plan, lifecycle, cancellation)?;
    let (status, terminal_outcome) = campaign_terminal_status(run_plan, &campaign)?;
    campaign_run_report(run_plan, &campaign, terminal_outcome, status)
}

pub(crate) fn guarded_run_resources(
    deployment: AttemptResourceLimits,
    requested_quanta: Option<u64>,
) -> Result<AttemptResourceLimits, CliError> {
    let admitted_quanta = resolved_quantum_budget(requested_quanta);
    if deployment.maximum_execution_quanta() < admitted_quanta {
        return Err(backend_error(format!(
            "campaign deployment admits {} execution quanta, below the run requirement of {admitted_quanta}",
            deployment.maximum_execution_quanta(),
        )));
    }
    AttemptResourceLimits::new(
        deployment.maximum_vcpus(),
        deployment.maximum_resident_bytes(),
        deployment.maximum_disk_bytes(),
        admitted_quanta,
    )
    .map_err(|error| campaign_run_error("build guarded execution limits", error))
}

fn guarded_discovery_stop(plan: &RunInvocationPlan) -> Result<StopCondition, CliError> {
    let virtual_time_deadline = match (&plan.max_virtual_time, plan.max_virtual_time_ticks) {
        (Some(_), Some(deadline)) => Some(deadline),
        (Some(_), None) | (None, Some(_)) => {
            return Err(backend_error(
                "the parsed virtual-time deadline is internally inconsistent",
            ));
        }
        (None, None) => None,
    };

    if plan.terminal_condition == RunTerminalCondition::Property {
        if plan
            .scenario
            .scenario_form()
            .properties()
            .assertions()
            .is_empty()
        {
            return Err(invalid_scenario(format!(
                "run --until property requires scenario {} to declare at least one assertion",
                plan.scenario.scenario_id().to_hex()
            )));
        }
        let primary =
            StopCondition::Observation(ObservationCondition::AnyAssertionViolationTransition);
        if virtual_time_deadline.is_some() || plan.max_quanta.is_some() {
            return StopCondition::bounded(primary, virtual_time_deadline, plan.max_quanta)
                .map_err(|error| campaign_run_error("build bounded property stop", error));
        }
        return Ok(primary);
    }

    match (virtual_time_deadline, plan.max_quanta) {
        (Some(virtual_time_picoseconds), Some(execution_quanta)) => {
            return Ok(StopCondition::VirtualTimeOrExecutionQuanta {
                virtual_time_picoseconds,
                execution_quanta,
            });
        }
        (Some(deadline), None) => {
            return Ok(StopCondition::VirtualTimePicoseconds(deadline));
        }
        (None, Some(bound)) => {
            return Ok(StopCondition::ExecutionQuanta(bound));
        }
        (None, None) => {}
    }

    match plan.terminal_condition {
        RunTerminalCondition::Quiescence => Ok(StopCondition::NextChoice),
        RunTerminalCondition::Stopped => Ok(StopCondition::Terminal),
        RunTerminalCondition::VirtualTime => Err(usage_error(
            "--until virtual-time requires --max-virtual-time",
        )),
        RunTerminalCondition::Property => Ok(StopCondition::Observation(
            ObservationCondition::AnyAssertionViolationTransition,
        )),
    }
}

#[cfg(test)]
#[path = "campaign_run/tests.rs"]
mod tests;
