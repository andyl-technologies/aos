//! Handles hub gateway commands and their domain-specific request validation.

use crate::cli::{
    HubAccessArgs, HubGatewayAddCmd, HubGatewayAddPlanArgs, HubGatewayCmd, HubGatewayDisableCmd,
    HubGatewayDisablePlanArgs, HubGatewayEnableCmd, HubGatewayEnablePlanArgs, HubGatewayGrantCmd,
    HubGatewayGrantPlanArgs, HubGatewayRemoveCmd, HubGatewayRemovePlanArgs, HubGatewayRevokeCmd,
    HubGatewayRevokePlanArgs, HubGatewayUpdateCmd, HubGatewayUpdatePlanArgs, HubPaginationArgs,
    HubReviewedApplyArgs,
};
use crate::commands::hub::access_policy::build_access_policy;
use crate::commands::hub::binding::parse_binding_ref;
use crate::commands::hub::client::hub_client;
use crate::commands::hub::input::parse_generation_ref;
use crate::commands::hub::mutation::{
    ConsumerScopeMutationPlan, apply_consumer_scope_mutation, apply_delete_topology_resource,
    apply_topology_state_mutation, plan_consumer_scope_mutation, plan_delete_topology_resource,
    plan_topology_state_mutation, topology_apply, topology_plan, topology_read, topology_stable_id,
};
use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{HubRpc, hub_rpc as HubTopologyMethod, hub_types};

/// Handles the hub gateway command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn gateway(printer: &Printer, command: &HubGatewayCmd) -> Result<()> {
    match command {
        HubGatewayCmd::List {
            access,
            binding,
            scope,
            include_granted,
            pagination,
        } => {
            gateway_list(
                printer,
                access,
                binding.as_deref(),
                scope.as_deref(),
                *include_granted,
                pagination,
            )
            .await
        }
        HubGatewayCmd::Show { access, gateway } => gateway_show(printer, access, gateway).await,
        HubGatewayCmd::Add { command } => gateway_add(printer, command).await,
        HubGatewayCmd::Update { command } => gateway_update(printer, command).await,
        HubGatewayCmd::Grant { command } => gateway_grant(printer, command).await,
        HubGatewayCmd::Revoke { command } => gateway_revoke(printer, command).await,
        HubGatewayCmd::Preview { access, gateway } => {
            gateway_preview(printer, access, gateway).await
        }
        HubGatewayCmd::Enable { command } => gateway_enable(printer, command).await,
        HubGatewayCmd::Disable { command } => gateway_disable(printer, command).await,
        HubGatewayCmd::Remove { command } => gateway_remove(printer, command).await,
    }
}

async fn gateway_list(
    printer: &Printer,
    access: &HubAccessArgs,
    binding: Option<&str>,
    scope: Option<&str>,
    include_granted: bool,
    pagination: &HubPaginationArgs,
) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read::<_, hub_types::ListGatewaysResponse>(
        printer,
        &client,
        HubTopologyMethod::ListGateways,
        &hub_types::ListGatewaysRequest {
            binding: binding.map(parse_binding_ref).transpose()?,
            owner_scope_key: scope.unwrap_or_default().to_owned(),
            include_granted,
            page_size: pagination.page_size.unwrap_or_default(),
            page_token: pagination.page_token.clone().unwrap_or_default(),
        },
    )
    .await
}

async fn gateway_show(printer: &Printer, access: &HubAccessArgs, gateway: &str) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read::<_, hub_types::GatewayResponse>(
        printer,
        &client,
        HubTopologyMethod::GetGateway,
        &hub_types::GetTopologyResourceRequest {
            stable_id: gateway.to_owned(),
        },
    )
    .await
}

async fn gateway_preview(printer: &Printer, access: &HubAccessArgs, gateway: &str) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read::<_, hub_types::GatewayRoutePreviewResponse>(
        printer,
        &client,
        HubTopologyMethod::PreviewGatewayRoutes,
        &hub_types::GetTopologyResourceRequest {
            stable_id: gateway.to_owned(),
        },
    )
    .await
}

async fn gateway_add(printer: &Printer, command: &HubGatewayAddCmd) -> Result<()> {
    match command {
        HubGatewayAddCmd::Plan(HubGatewayAddPlanArgs {
            request,
            stable_id,
            binding,
            endpoint,
            client_base_path,
            origin_prefix,
            policy,
        }) => {
            if policy.access.is_none() {
                anyhow::bail!("gateway add requires --access");
            }
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let binding_response: hub_types::GetBindingResponse = client
                .call_topology(
                    HubTopologyMethod::GetBinding,
                    &hub_types::GetBindingRequest {
                        binding: Some(parse_binding_ref(binding)?),
                    },
                )
                .await?;
            let binding = binding_response
                .binding
                .context("Hub returned no binding")?;
            let owner_scope_key = binding.owner_scope_key;
            let binding_stable_id = binding.stable_id;
            let (endpoint_id, endpoint_generation) = endpoint
                .rsplit_once('@')
                .map(|(id, generation)| {
                    Ok::<_, anyhow::Error>((id.to_string(), generation.parse::<i64>()?))
                })
                .transpose()?
                .unwrap_or_else(|| (endpoint.clone(), 0));
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanCreateGateway,
                &hub_types::PlanGatewayMutationRequest {
                    stable_id: topology_stable_id(stable_id.as_deref(), "storage-gateway"),
                    owner_scope_key,
                    revision: Some(hub_types::GatewayRevisionSpec {
                        binding_id: binding_stable_id,
                        endpoint_id,
                        endpoint_generation,
                        client_base_path: client_base_path.clone(),
                        origin_prefix: origin_prefix.clone(),
                        access_policy: build_access_policy(policy, false)?,
                    }),
                    idempotency_key: request.idempotency_key.clone(),
                    ..Default::default()
                },
                &request.idempotency_key,
            )
            .await
        }
        HubGatewayAddCmd::Apply(apply) => {
            // Sealed apply never calls GetBinding; it submits only the reviewed plan.
            apply_gateway_mutation(printer, apply, HubTopologyMethod::CreateGateway).await
        }
    }
}

async fn gateway_update(printer: &Printer, command: &HubGatewayUpdateCmd) -> Result<()> {
    match command {
        HubGatewayUpdateCmd::Plan(HubGatewayUpdatePlanArgs {
            request,
            gateway,
            endpoint_generation,
            client_base_path,
            origin_prefix,
            policy,
            if_version,
        }) => {
            if endpoint_generation.is_none()
                && client_base_path.is_none()
                && origin_prefix.is_none()
                && policy.access.is_none()
            {
                anyhow::bail!("gateway update requires at least one changed field");
            }
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanUpdateGateway,
                &hub_types::PlanGatewayMutationRequest {
                    stable_id: gateway.clone(),
                    revision: Some(hub_types::GatewayRevisionSpec {
                        endpoint_generation: endpoint_generation
                            .map(i64::try_from)
                            .transpose()?
                            .unwrap_or_default(),
                        client_base_path: client_base_path.clone().unwrap_or_default(),
                        origin_prefix: origin_prefix.clone().unwrap_or_default(),
                        access_policy: build_access_policy(policy, false)?,
                        ..Default::default()
                    }),
                    expected_resource_version: if_version.clone().unwrap_or_default(),
                    idempotency_key: request.idempotency_key.clone(),
                    update_mask: [
                        endpoint_generation
                            .as_ref()
                            .map(|_| "revision.endpoint_generation"),
                        client_base_path
                            .as_ref()
                            .map(|_| "revision.client_base_path"),
                        origin_prefix.as_ref().map(|_| "revision.origin_prefix"),
                        policy.access.as_ref().map(|_| "revision.access_policy"),
                    ]
                    .into_iter()
                    .flatten()
                    .map(str::to_string)
                    .collect(),
                    ..Default::default()
                },
                &request.idempotency_key,
            )
            .await
        }
        HubGatewayUpdateCmd::Apply(apply) => {
            apply_gateway_mutation(printer, apply, HubTopologyMethod::UpdateGateway).await
        }
    }
}

async fn gateway_grant(printer: &Printer, command: &HubGatewayGrantCmd) -> Result<()> {
    match command {
        HubGatewayGrantCmd::Plan(HubGatewayGrantPlanArgs {
            request,
            gateway_generation,
            consumer_scope,
            if_version,
            pin_resolution_file,
        }) => {
            let (gateway_id, generation) = parse_generation_ref(gateway_generation, "gateway")?;
            plan_consumer_scope_mutation(
                printer,
                ConsumerScopeMutationPlan {
                    request,
                    resource_kind: "gateway",
                    resource_id: &gateway_id,
                    resource_generation: generation,
                    consumer_scope,
                    if_version: if_version.as_deref(),
                    pin_resolution_file: pin_resolution_file.as_deref(),
                },
                HubTopologyMethod::PlanGrantGatewayScope,
            )
            .await
        }
        HubGatewayGrantCmd::Apply(apply) => {
            apply_consumer_scope_mutation(printer, apply, HubTopologyMethod::GrantGatewayScope)
                .await
        }
    }
}

async fn gateway_revoke(printer: &Printer, command: &HubGatewayRevokeCmd) -> Result<()> {
    match command {
        HubGatewayRevokeCmd::Plan(HubGatewayRevokePlanArgs {
            request,
            gateway_generation,
            consumer_scope,
            if_version,
            pin_resolution_file,
        }) => {
            let (gateway_id, generation) = parse_generation_ref(gateway_generation, "gateway")?;
            plan_consumer_scope_mutation(
                printer,
                ConsumerScopeMutationPlan {
                    request,
                    resource_kind: "gateway",
                    resource_id: &gateway_id,
                    resource_generation: generation,
                    consumer_scope,
                    if_version: if_version.as_deref(),
                    pin_resolution_file: pin_resolution_file.as_deref(),
                },
                HubTopologyMethod::PlanRevokeGatewayScope,
            )
            .await
        }
        HubGatewayRevokeCmd::Apply(apply) => {
            apply_consumer_scope_mutation(printer, apply, HubTopologyMethod::RevokeGatewayScope)
                .await
        }
    }
}

async fn gateway_enable(printer: &Printer, command: &HubGatewayEnableCmd) -> Result<()> {
    match command {
        HubGatewayEnableCmd::Plan(HubGatewayEnablePlanArgs {
            request,
            gateway,
            if_version,
        }) => {
            plan_topology_state_mutation(
                printer,
                request,
                gateway,
                if_version,
                HubTopologyMethod::PlanEnableGateway,
            )
            .await
        }
        HubGatewayEnableCmd::Apply(apply) => {
            apply_topology_state_mutation::<hub_types::GatewayResponse>(
                printer,
                apply,
                HubTopologyMethod::EnableGateway,
            )
            .await
        }
    }
}

async fn gateway_disable(printer: &Printer, command: &HubGatewayDisableCmd) -> Result<()> {
    match command {
        HubGatewayDisableCmd::Plan(HubGatewayDisablePlanArgs {
            request,
            gateway,
            if_version,
        }) => {
            plan_topology_state_mutation(
                printer,
                request,
                gateway,
                if_version,
                HubTopologyMethod::PlanDisableGateway,
            )
            .await
        }
        HubGatewayDisableCmd::Apply(apply) => {
            apply_topology_state_mutation::<hub_types::GatewayResponse>(
                printer,
                apply,
                HubTopologyMethod::DisableGateway,
            )
            .await
        }
    }
}

async fn gateway_remove(printer: &Printer, command: &HubGatewayRemoveCmd) -> Result<()> {
    match command {
        HubGatewayRemoveCmd::Plan(HubGatewayRemovePlanArgs {
            request,
            gateway,
            if_version,
        }) => {
            plan_delete_topology_resource(
                printer,
                request,
                gateway,
                if_version,
                HubTopologyMethod::PlanDeleteGateway,
            )
            .await
        }
        HubGatewayRemoveCmd::Apply(apply) => {
            apply_delete_topology_resource(printer, apply, HubTopologyMethod::DeleteGateway).await
        }
    }
}

async fn apply_gateway_mutation(
    printer: &Printer,
    apply: &HubReviewedApplyArgs,
    apply_method: impl HubRpc<
        Request = hub_types::ApplyGatewayMutationRequest,
        Response = hub_types::GatewayResponse,
    >,
) -> Result<()> {
    let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
    topology_apply::<_, hub_types::GatewayResponse, _>(
        printer,
        &client,
        apply_method,
        apply,
        |plan_id, idempotency_key, confirmation_hash| hub_types::ApplyGatewayMutationRequest {
            plan_id: plan_id.into(),
            idempotency_key: idempotency_key.into(),
            confirmation_hash: confirmation_hash.into(),
        },
    )
    .await
}
