//! Instance-owned OCI root-route planning and application handlers.

use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{HubClient, HubRpc, hub_rpc as HubTopologyMethod, hub_types};

use crate::cli::{
    HubInstanceOciRouteAddCmd, HubInstanceOciRouteCmd, HubInstanceOciRouteConvertCmd,
    HubInstanceOciRouteRemoveCmd, HubInstanceOciRouteUpdateCmd, HubReviewedApplyArgs,
};
use crate::commands::hub::access_policy::{access_policy_args_present, build_access_policy};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::{
    apply_delete_topology_resource, plan_delete_topology_resource, run_apply, topology_plan,
    topology_read, topology_stable_id,
};

/// Handles `aos hub instance oci-route …` (instance-owned OCI root routes).
pub(super) async fn instance_oci_route(
    printer: &Printer,
    command: &HubInstanceOciRouteCmd,
) -> Result<()> {
    match command {
        HubInstanceOciRouteCmd::List { access } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ListInstanceOciRoutesResponse>(
                printer,
                &client,
                HubTopologyMethod::ListInstanceOciRoutes,
                &hub_types::ListInstanceOciRoutesRequest::default(),
            )
            .await
        }
        HubInstanceOciRouteCmd::Show { access, route } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::InstanceOciRouteResponse>(
                printer,
                &client,
                HubTopologyMethod::GetInstanceOciRoute,
                &hub_types::GetTopologyResourceRequest {
                    stable_id: route.clone(),
                },
            )
            .await
        }
        HubInstanceOciRouteCmd::Add { command } => instance_oci_route_add(printer, command).await,
        HubInstanceOciRouteCmd::Update { command } => {
            instance_oci_route_update(printer, command).await
        }
        HubInstanceOciRouteCmd::Remove { command } => {
            instance_oci_route_remove(printer, command).await
        }
        HubInstanceOciRouteCmd::Convert { command } => {
            instance_oci_route_convert(printer, command).await
        }
    }
}

async fn instance_oci_route_add(
    printer: &Printer,
    command: &HubInstanceOciRouteAddCmd,
) -> Result<()> {
    match command {
        HubInstanceOciRouteAddCmd::Plan(crate::cli::HubInstanceOciRouteAddPlanArgs {
            request,
            stable_id,
            endpoint,
            endpoint_generation,
            default_registry,
            enabled,
            bind_existing_reservation,
            policy,
        }) => {
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let access_policy = build_access_policy(policy, true)?
                .context("instance OCI route creation requires --access public or hub-auth")?;
            let endpoint_generation = match endpoint_generation {
                Some(generation) => {
                    i64::try_from(*generation).context("--endpoint-generation is out of range")?
                }
                None => current_endpoint_generation(&client, endpoint).await?,
            };
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanCreateInstanceOciRoute,
                &hub_types::PlanInstanceOciRouteMutationRequest {
                    stable_id: topology_stable_id(stable_id.as_deref(), "instance-oci-route"),
                    spec: Some(hub_types::InstanceOciRouteSpec {
                        endpoint_id: endpoint.clone(),
                        endpoint_generation,
                        access_policy: Some(access_policy),
                        default_registry: default_registry.clone().unwrap_or_default(),
                        enabled: *enabled,
                    }),
                    bind_existing_reservation: *bind_existing_reservation,
                    idempotency_key: idempotency_key.clone(),
                    ..Default::default()
                },
                &idempotency_key,
            )
            .await
        }
        HubInstanceOciRouteAddCmd::Apply(apply) => {
            apply_instance_oci_route(printer, apply, HubTopologyMethod::CreateInstanceOciRoute)
                .await
        }
    }
}

async fn instance_oci_route_update(
    printer: &Printer,
    command: &HubInstanceOciRouteUpdateCmd,
) -> Result<()> {
    match command {
        HubInstanceOciRouteUpdateCmd::Plan(crate::cli::HubInstanceOciRouteUpdatePlanArgs {
            request,
            route,
            endpoint_generation,
            default_registry,
            clear_default_registry,
            enable,
            disable,
            policy,
            if_version,
        }) => {
            anyhow::ensure!(
                !if_version.is_empty(),
                "instance OCI route update requires a non-empty --if-version"
            );
            let mut update_mask = Vec::new();
            let mut spec = hub_types::InstanceOciRouteSpec::default();
            if let Some(generation) = endpoint_generation {
                spec.endpoint_generation =
                    i64::try_from(*generation).context("--endpoint-generation is out of range")?;
                update_mask.push("spec.endpoint_generation".to_string());
            }
            if access_policy_args_present(policy) {
                spec.access_policy = build_access_policy(policy, true)?;
                update_mask.push("spec.access_policy".to_string());
            }
            if let Some(registry) = default_registry {
                spec.default_registry = registry.clone();
                update_mask.push("spec.default_registry".to_string());
            } else if *clear_default_registry {
                update_mask.push("spec.default_registry".to_string());
            }
            if *enable || *disable {
                spec.enabled = *enable;
                update_mask.push("spec.enabled".to_string());
            }
            anyhow::ensure!(
                !update_mask.is_empty(),
                "instance OCI route update requires at least one changed field"
            );
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanUpdateInstanceOciRoute,
                &hub_types::PlanInstanceOciRouteMutationRequest {
                    stable_id: route.clone(),
                    spec: Some(spec),
                    expected_resource_version: if_version.clone(),
                    update_mask,
                    idempotency_key: idempotency_key.clone(),
                    bind_existing_reservation: false,
                },
                &idempotency_key,
            )
            .await
        }
        HubInstanceOciRouteUpdateCmd::Apply(apply) => {
            apply_instance_oci_route(printer, apply, HubTopologyMethod::UpdateInstanceOciRoute)
                .await
        }
    }
}

async fn instance_oci_route_remove(
    printer: &Printer,
    command: &HubInstanceOciRouteRemoveCmd,
) -> Result<()> {
    match command {
        HubInstanceOciRouteRemoveCmd::Plan(crate::cli::HubInstanceOciRouteRemovePlanArgs {
            request,
            route,
            if_version,
        }) => {
            plan_delete_topology_resource(
                printer,
                request,
                route,
                if_version,
                HubTopologyMethod::PlanDeleteInstanceOciRoute,
            )
            .await
        }
        HubInstanceOciRouteRemoveCmd::Apply(apply) => {
            apply_delete_topology_resource(
                printer,
                apply,
                HubTopologyMethod::DeleteInstanceOciRoute,
            )
            .await
        }
    }
}

async fn instance_oci_route_convert(
    printer: &Printer,
    command: &HubInstanceOciRouteConvertCmd,
) -> Result<()> {
    match command {
        HubInstanceOciRouteConvertCmd::Plan(crate::cli::HubInstanceOciRouteConvertPlanArgs {
            request,
            route,
            stable_id,
            if_version,
        }) => {
            anyhow::ensure!(
                !if_version.is_empty(),
                "route conversion requires a non-empty --if-version"
            );
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanConvertRouteToInstanceOciRoute,
                &hub_types::PlanConvertRouteToInstanceOciRouteRequest {
                    route_id: route.clone(),
                    expected_resource_version: if_version.clone(),
                    stable_id: stable_id.clone().unwrap_or_default(),
                    idempotency_key: idempotency_key.clone(),
                },
                &idempotency_key,
            )
            .await
        }
        HubInstanceOciRouteConvertCmd::Apply(apply) => {
            apply_instance_oci_route(
                printer,
                apply,
                HubTopologyMethod::ConvertRouteToInstanceOciRoute,
            )
            .await
        }
    }
}

async fn apply_instance_oci_route(
    printer: &Printer,
    apply: &HubReviewedApplyArgs,
    apply_method: impl HubRpc<
        Request = hub_types::ApplyTopologyPlanRequest,
        Response = hub_types::InstanceOciRouteResponse,
    >,
) -> Result<()> {
    run_apply::<hub_types::ApplyTopologyPlanRequest, hub_types::InstanceOciRouteResponse>(
        printer,
        apply,
        apply_method,
    )
    .await
}

/// Reads the endpoint's desired generation so `add` can omit it.
async fn current_endpoint_generation(client: &HubClient, endpoint: &str) -> Result<i64> {
    let response: hub_types::EndpointResponse = client
        .call_topology(
            HubTopologyMethod::GetEndpoint,
            &hub_types::GetTopologyResourceRequest {
                stable_id: endpoint.to_string(),
            },
        )
        .await?;
    let endpoint = response.endpoint.context("the Hub returned no endpoint")?;
    anyhow::ensure!(
        endpoint.desired_generation > 0,
        "the endpoint has no desired generation; pass --endpoint-generation"
    );
    Ok(endpoint.desired_generation)
}
