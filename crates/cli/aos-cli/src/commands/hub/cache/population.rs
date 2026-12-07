//! Handles hub cache population commands and their domain-specific request validation.

use crate::cli::{
    HubCacheCoverageCmd, HubCacheCoverageOperationCmd, HubCachePopulationCmd,
    HubCachePopulationRemoveCmd, HubCachePopulationRunCmd, HubCachePopulationSetCmd,
};
use crate::commands::hub::cache::mutation::{apply_cache_mutation, plan_cache_mutation};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::{topology_operation_apply, topology_plan, topology_read};
use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{HubRpc, hub_rpc as HubTopologyMethod, hub_types};

/// Handles the hub cache population command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn cache_population(
    printer: &Printer,
    command: &HubCachePopulationCmd,
) -> Result<()> {
    match command {
        HubCachePopulationCmd::List {
            access,
            cache,
            pagination,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ListPopulationTargetsResponse>(
                printer,
                &client,
                HubTopologyMethod::ListPopulationTargets,
                &hub_types::ListPopulationTargetsRequest {
                    cache_id: cache.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubCachePopulationCmd::Set { command } => match command {
            HubCachePopulationSetCmd::Plan(crate::cli::HubCachePopulationSetPlanArgs {
                request,
                cache,
                registry,
                trigger,
                required,
                best_effort: _,
                placement_policy,
                validation_gate,
                if_version,
            }) => {
                plan_cache_mutation(
                    printer,
                    request,
                    HubTopologyMethod::PlanSetPopulationTarget,
                    &hub_types::PlanPopulationTargetRequest {
                        cache_id: cache.clone(),
                        registry_id: registry.clone(),
                        desired: Some(hub_types::PopulationTargetSpec {
                            trigger: trigger.clone(),
                            required: *required,
                            placement_policy_revision_id: placement_policy
                                .clone()
                                .unwrap_or_default(),
                            validation_gate: validation_gate
                                .clone()
                                .unwrap_or_else(|| "integrity".into()),
                        }),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                )
                .await
            }
            HubCachePopulationSetCmd::Apply(apply) => {
                apply_cache_mutation::<hub_types::PopulationTargetResponse>(
                    printer,
                    apply,
                    HubTopologyMethod::SetPopulationTarget,
                )
                .await
            }
        },
        HubCachePopulationCmd::Run { command } => match command {
            HubCachePopulationRunCmd::Plan(crate::cli::HubCachePopulationRunPlanArgs {
                request,
                cache,
                registry,
                release,
                if_version,
            }) => {
                anyhow::ensure!(
                    !if_version.is_empty(),
                    "population run requires a non-empty --if-version"
                );
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanRunPopulation,
                    &hub_types::PlanRunPopulationRequest {
                        cache_id: cache.clone(),
                        registry_id: registry.clone(),
                        release_tag: release.clone(),
                        idempotency_key: request.idempotency_key.clone(),
                        expected_resource_version: if_version.clone(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubCachePopulationRunCmd::Apply(apply) => {
                let client =
                    hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref())
                        .await?;
                topology_operation_apply(printer, &client, HubTopologyMethod::RunPopulation, apply)
                    .await
            }
        },
        HubCachePopulationCmd::Remove { command } => match command {
            HubCachePopulationRemoveCmd::Plan(crate::cli::HubCachePopulationRemovePlanArgs {
                request,
                cache,
                registry,
                if_version,
            }) => {
                plan_cache_mutation(
                    printer,
                    request,
                    HubTopologyMethod::PlanDeletePopulationTarget,
                    &hub_types::PlanDeletePopulationTargetRequest {
                        cache_id: cache.clone(),
                        registry_id: registry.clone(),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                )
                .await
            }
            HubCachePopulationRemoveCmd::Apply(apply) => {
                apply_cache_mutation::<hub_types::DeleteTopologyResourceResponse>(
                    printer,
                    apply,
                    HubTopologyMethod::DeletePopulationTarget,
                )
                .await
            }
        },
    }
}

/// Handles the hub cache coverage command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn cache_coverage(printer: &Printer, command: &HubCacheCoverageCmd) -> Result<()> {
    match command {
        HubCacheCoverageCmd::Show {
            access,
            cache,
            registry,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::CoverageResponse>(
                printer,
                &client,
                HubTopologyMethod::GetCoverage,
                &hub_types::GetPopulationTargetRequest {
                    cache_id: cache.clone(),
                    registry_id: registry.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubCacheCoverageCmd::Validate { command } => {
            run_coverage_operation(
                printer,
                command,
                HubTopologyMethod::PlanRunCoverageValidation,
                HubTopologyMethod::RunCoverageValidation,
            )
            .await
        }
        HubCacheCoverageCmd::Repair { command } => {
            run_coverage_operation(
                printer,
                command,
                HubTopologyMethod::PlanRunCoverageRepair,
                HubTopologyMethod::RunCoverageRepair,
            )
            .await
        }
    }
}

async fn run_coverage_operation(
    printer: &Printer,
    command: &HubCacheCoverageOperationCmd,
    plan_method: impl HubRpc<
        Request = hub_types::PlanCoverageOperationRequest,
        Response = hub_types::TopologyPlanResponse,
    >,
    apply_method: impl HubRpc<
        Request = hub_types::ApplyTopologyPlanRequest,
        Response = hub_types::OperationResponse,
    >,
) -> Result<()> {
    match command {
        HubCacheCoverageOperationCmd::Plan(crate::cli::HubCacheCoverageOperationPlanArgs {
            request,
            cache,
            registry,
            if_version,
        }) => {
            anyhow::ensure!(
                !if_version.is_empty(),
                "coverage operation requires a non-empty --if-version"
            );
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            topology_plan(
                printer,
                &client,
                plan_method,
                &hub_types::PlanCoverageOperationRequest {
                    cache_id: cache.clone(),
                    registry_id: registry.clone().unwrap_or_default(),
                    expected_resource_version: if_version.clone(),
                    idempotency_key: request.idempotency_key.clone(),
                },
                &request.idempotency_key,
            )
            .await
        }
        HubCacheCoverageOperationCmd::Apply(apply) => {
            let client =
                hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref()).await?;
            topology_operation_apply(printer, &client, apply_method, apply).await
        }
    }
}
