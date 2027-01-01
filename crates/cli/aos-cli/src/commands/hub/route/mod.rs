//! Handles hub route commands and their domain-specific request validation.

mod spec;
#[cfg(test)]
mod tests;

use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{HubRpc, hub_rpc as HubTopologyMethod, hub_types};

use crate::cli::{
    HubAccessArgs, HubPaginationArgs, HubReviewedApplyArgs, HubRouteAddCmd, HubRouteAddPlanArgs,
    HubRouteCanonicalCmd, HubRouteCanonicalPlanArgs, HubRouteCmd, HubRouteDisableCmd,
    HubRouteDisablePlanArgs, HubRouteEnableCmd, HubRouteEnablePlanArgs, HubRouteRemoveCmd,
    HubRouteRemovePlanArgs, HubRouteReplaceCmd, HubRouteReplacePlanArgs, HubRouteUpdateCmd,
    HubRouteUpdatePlanArgs,
};
use crate::commands::hub::access_policy::access_policy_args_present;
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::{
    apply_delete_topology_resource, apply_topology_state_mutation, plan_delete_topology_resource,
    plan_topology_state_mutation, topology_apply, topology_plan, topology_read, topology_stable_id,
};

use spec::{merge_route_spec, route_spec, route_update_mask};
pub(super) use spec::{route_mode, surface_message};

/// Handles the hub route command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn route(printer: &Printer, command: &HubRouteCmd) -> Result<()> {
    match command {
        HubRouteCmd::List {
            access,
            surface_ref,
            pagination,
        } => route_list(printer, access, surface_ref, pagination).await,
        HubRouteCmd::Add { command } => route_add(printer, command).await,
        HubRouteCmd::Update { command } => route_update(printer, command).await,
        HubRouteCmd::Replace { command } => route_replace(printer, command).await,
        HubRouteCmd::Explain {
            access,
            route,
            path,
            access_class,
        } => route_explain(printer, access, route, path.as_deref(), access_class).await,
        HubRouteCmd::Enable { command } => route_enable(printer, command).await,
        HubRouteCmd::Disable { command } => route_disable(printer, command).await,
        HubRouteCmd::Remove { command } => route_remove(printer, command).await,
        HubRouteCmd::Canonical { command } => route_canonical(printer, command).await,
    }
}

async fn route_list(
    printer: &Printer,
    access: &HubAccessArgs,
    surface_ref: &str,
    pagination: &HubPaginationArgs,
) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read::<_, hub_types::ListRoutesResponse>(
        printer,
        &client,
        HubTopologyMethod::ListRoutes,
        &hub_types::ListRoutesRequest {
            surface: Some(surface_message(surface_ref)?),
            page_size: pagination.page_size.unwrap_or_default(),
            page_token: pagination.page_token.clone().unwrap_or_default(),
        },
    )
    .await
}

async fn route_add(printer: &Printer, command: &HubRouteAddCmd) -> Result<()> {
    match command {
        HubRouteAddCmd::Plan(HubRouteAddPlanArgs {
            request,
            surface_ref,
            stable_id,
            spec,
        }) => {
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanCreateRoute,
                &hub_types::PlanRouteMutationRequest {
                    stable_id: topology_stable_id(stable_id.as_deref(), "delivery-route"),
                    spec: Some(route_spec(Some(surface_ref), spec, true)?),
                    idempotency_key: idempotency_key.clone(),
                    ..Default::default()
                },
                &idempotency_key,
            )
            .await
        }
        HubRouteAddCmd::Apply(apply) => {
            apply_route_mutation(printer, apply, HubTopologyMethod::CreateRoute).await
        }
    }
}

async fn route_update(printer: &Printer, command: &HubRouteUpdateCmd) -> Result<()> {
    match command {
        HubRouteUpdateCmd::Plan(HubRouteUpdatePlanArgs {
            request,
            route,
            spec,
            if_version,
        }) => {
            if spec.mode.is_none()
                && spec.endpoint_generation.is_none()
                && spec.placement.is_none()
                && spec.placement_policy.is_none()
                && spec.gateway.is_none()
                && !access_policy_args_present(&spec.policy)
                && spec.serves.is_empty()
            {
                anyhow::bail!("route update requires at least one changed field");
            }
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let current: hub_types::RouteResponse = client
                .call_topology(
                    HubTopologyMethod::GetRoute,
                    &hub_types::GetTopologyResourceRequest {
                        stable_id: route.clone(),
                    },
                )
                .await?;
            let current_spec = current
                .route
                .and_then(|route| route.spec)
                .context("the Hub returned a route without a specification")?;
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanUpdateRoute,
                &hub_types::PlanRouteMutationRequest {
                    stable_id: route.clone(),
                    spec: Some(merge_route_spec(current_spec, spec)?),
                    expected_resource_version: if_version.clone().unwrap_or_default(),
                    idempotency_key: idempotency_key.clone(),
                    update_mask: route_update_mask(spec),
                },
                &idempotency_key,
            )
            .await
        }
        HubRouteUpdateCmd::Apply(apply) => {
            apply_route_mutation(printer, apply, HubTopologyMethod::UpdateRoute).await
        }
    }
}

async fn route_replace(printer: &Printer, command: &HubRouteReplaceCmd) -> Result<()> {
    match command {
        HubRouteReplaceCmd::Plan(HubRouteReplacePlanArgs {
            request,
            route,
            spec,
            if_version,
        }) => {
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let predecessor: hub_types::RouteResponse = client
                .call_topology(
                    HubTopologyMethod::GetRoute,
                    &hub_types::GetTopologyResourceRequest {
                        stable_id: route.clone(),
                    },
                )
                .await?;
            let surface = predecessor
                .route
                .and_then(|route| route.spec)
                .and_then(|spec| spec.surface)
                .context("the Hub returned a predecessor route without a surface")?;
            let mut replacement_spec = route_spec(None, spec, true)?;
            replacement_spec.surface = Some(surface);
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanReplaceRoute,
                &hub_types::PlanReplaceRouteRequest {
                    predecessor_route_id: route.clone(),
                    stable_id: topology_stable_id(None, "delivery-route"),
                    spec: Some(replacement_spec),
                    expected_resource_version: if_version.clone().unwrap_or_default(),
                    idempotency_key: idempotency_key.clone(),
                },
                &idempotency_key,
            )
            .await
        }
        HubRouteReplaceCmd::Apply(apply) => {
            apply_route_mutation(printer, apply, HubTopologyMethod::ReplaceRoute).await
        }
    }
}

async fn route_explain(
    printer: &Printer,
    access: &HubAccessArgs,
    route: &str,
    path: Option<&str>,
    access_class: &str,
) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read::<_, hub_types::ExplainRouteResponse>(
        printer,
        &client,
        HubTopologyMethod::ExplainRoute,
        &hub_types::ExplainRouteRequest {
            route_id: route.to_owned(),
            machine_path: path.unwrap_or_default().to_owned(),
            access_class: access_class.to_owned(),
        },
    )
    .await
}

async fn route_enable(printer: &Printer, command: &HubRouteEnableCmd) -> Result<()> {
    match command {
        HubRouteEnableCmd::Plan(HubRouteEnablePlanArgs {
            request,
            route,
            if_version,
        }) => {
            plan_topology_state_mutation(
                printer,
                request,
                route,
                if_version,
                HubTopologyMethod::PlanEnableRoute,
            )
            .await
        }
        HubRouteEnableCmd::Apply(apply) => {
            apply_topology_state_mutation::<hub_types::RouteResponse>(
                printer,
                apply,
                HubTopologyMethod::EnableRoute,
            )
            .await
        }
    }
}

async fn route_disable(printer: &Printer, command: &HubRouteDisableCmd) -> Result<()> {
    match command {
        HubRouteDisableCmd::Plan(HubRouteDisablePlanArgs {
            request,
            route,
            if_version,
        }) => {
            plan_topology_state_mutation(
                printer,
                request,
                route,
                if_version,
                HubTopologyMethod::PlanDisableRoute,
            )
            .await
        }
        HubRouteDisableCmd::Apply(apply) => {
            apply_topology_state_mutation::<hub_types::RouteResponse>(
                printer,
                apply,
                HubTopologyMethod::DisableRoute,
            )
            .await
        }
    }
}

async fn route_remove(printer: &Printer, command: &HubRouteRemoveCmd) -> Result<()> {
    match command {
        HubRouteRemoveCmd::Plan(HubRouteRemovePlanArgs {
            request,
            route,
            if_version,
        }) => {
            plan_delete_topology_resource(
                printer,
                request,
                route,
                if_version,
                HubTopologyMethod::PlanDeleteRoute,
            )
            .await
        }
        HubRouteRemoveCmd::Apply(apply) => {
            apply_delete_topology_resource(printer, apply, HubTopologyMethod::DeleteRoute).await
        }
    }
}

async fn route_canonical(printer: &Printer, command: &HubRouteCanonicalCmd) -> Result<()> {
    match command {
        HubRouteCanonicalCmd::Plan(HubRouteCanonicalPlanArgs {
            request,
            surface_ref,
            route,
            audience,
            if_version,
        }) => {
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanSetRouteAdvertisement,
                &hub_types::PlanRouteAdvertisementRequest {
                    surface: Some(surface_message(surface_ref)?),
                    audience: audience.clone(),
                    route_id: route.clone(),
                    expected_resource_version: if_version.clone().unwrap_or_default(),
                    idempotency_key: idempotency_key.clone(),
                },
                &idempotency_key,
            )
            .await
        }
        HubRouteCanonicalCmd::Apply(apply) => {
            let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
            topology_apply::<_, hub_types::RouteAdvertisementResponse, _>(
                printer,
                &client,
                HubTopologyMethod::SetRouteAdvertisement,
                apply,
                |plan_id, idempotency_key, confirmation_hash| {
                    hub_types::ApplyRouteAdvertisementRequest {
                        plan_id: plan_id.into(),
                        idempotency_key: idempotency_key.into(),
                        confirmation_hash: confirmation_hash.into(),
                    }
                },
            )
            .await
        }
    }
}

async fn apply_route_mutation(
    printer: &Printer,
    apply: &HubReviewedApplyArgs,
    apply_method: impl HubRpc<
        Request = hub_types::ApplyRouteMutationRequest,
        Response = hub_types::RouteResponse,
    >,
) -> Result<()> {
    let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
    topology_apply::<_, hub_types::RouteResponse, _>(
        printer,
        &client,
        apply_method,
        apply,
        |plan_id, idempotency_key, confirmation_hash| hub_types::ApplyRouteMutationRequest {
            plan_id: plan_id.into(),
            idempotency_key: idempotency_key.into(),
            confirmation_hash: confirmation_hash.into(),
        },
    )
    .await
}
