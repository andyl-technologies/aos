//! Instance- and organization-wide topology defaults planning and application handlers.

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{HubClient, HubRpc, hub_rpc as HubTopologyMethod, hub_types};

use crate::cli::{
    HubInstanceTopologyDefaultsClearCmd, HubInstanceTopologyDefaultsCmd,
    HubInstanceTopologyDefaultsSetCmd, HubOrgTopologyDefaultsClearCmd, HubOrgTopologyDefaultsCmd,
    HubOrgTopologyDefaultsSetCmd, HubReviewedApplyArgs,
};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::input::parse_generation_ref;
use crate::commands::hub::mutation::{topology_apply, topology_plan, topology_read};

fn set_generation_ref(
    value: Option<&String>,
    stable_id: &mut String,
    generation: &mut i64,
    kind: &str,
) -> Result<()> {
    if let Some(value) = value {
        if value.contains('@') {
            let (id, parsed_generation) = parse_generation_ref(value, kind)?;
            *stable_id = id;
            *generation = parsed_generation;
        } else {
            *stable_id = value.clone();
            *generation = 0;
        }
    }
    Ok(())
}

#[derive(Default)]
struct TopologyDefaultsPatch<'a> {
    binding: Option<&'a String>,
    domain: Option<&'a String>,
    endpoint: Option<&'a String>,
    gateway: Option<&'a String>,
    clear_binding: bool,
    clear_domain: bool,
    clear_endpoint: bool,
    clear_gateway: bool,
    if_version: Option<&'a str>,
    idempotency_key: String,
}

async fn plan_topology_defaults(
    printer: &Printer,
    client: &HubClient,
    mut defaults: hub_types::TopologyDefaults,
    patch: TopologyDefaultsPatch<'_>,
    plan_method: impl HubRpc<
        Request = hub_types::PlanSetTopologyDefaultsRequest,
        Response = hub_types::TopologyPlanResponse,
    >,
) -> Result<()> {
    if let Some(value) = patch.binding {
        defaults.binding_id = value.clone();
    }
    if let Some(value) = patch.domain {
        defaults.domain_id = value.clone();
    }
    set_generation_ref(
        patch.endpoint,
        &mut defaults.endpoint_id,
        &mut defaults.endpoint_generation,
        "endpoint",
    )?;
    set_generation_ref(
        patch.gateway,
        &mut defaults.gateway_id,
        &mut defaults.gateway_generation,
        "gateway",
    )?;
    if patch.clear_binding {
        defaults.binding_id.clear();
    }
    if patch.clear_domain {
        defaults.domain_id.clear();
    }
    if patch.clear_endpoint {
        defaults.endpoint_id.clear();
        defaults.endpoint_generation = 0;
    }
    if patch.clear_gateway {
        defaults.gateway_id.clear();
        defaults.gateway_generation = 0;
    }
    topology_plan(
        printer,
        client,
        plan_method,
        &hub_types::PlanSetTopologyDefaultsRequest {
            defaults: Some(defaults),
            expected_resource_version: patch.if_version.unwrap_or_default().into(),
            idempotency_key: patch.idempotency_key.clone(),
        },
        &patch.idempotency_key,
    )
    .await
}

async fn apply_topology_defaults_plan(
    printer: &Printer,
    apply: &HubReviewedApplyArgs,
    apply_method: impl HubRpc<
        Request = hub_types::ApplySetTopologyDefaultsRequest,
        Response = hub_types::TopologyDefaultsResponse,
    >,
) -> Result<()> {
    let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
    topology_apply(
        printer,
        &client,
        apply_method,
        apply,
        |plan_id, idempotency_key, confirmation_hash| hub_types::ApplySetTopologyDefaultsRequest {
            plan_id: plan_id.into(),
            idempotency_key: idempotency_key.into(),
            confirmation_hash: confirmation_hash.into(),
        },
    )
    .await
}

/// Plans or applies organization-wide topology defaults.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(in crate::commands::hub) async fn organization_topology_defaults(
    printer: &Printer,
    command: &HubOrgTopologyDefaultsCmd,
) -> Result<()> {
    match command {
        HubOrgTopologyDefaultsCmd::Show { access, org } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::TopologyDefaultsResponse>(
                printer,
                &client,
                HubTopologyMethod::GetOrganizationTopologyDefaults,
                &hub_types::GetOrganizationTopologyDefaultsRequest {
                    org_slug: org.clone(),
                },
            )
            .await
        }
        HubOrgTopologyDefaultsCmd::Set { command } => match command {
            HubOrgTopologyDefaultsSetCmd::Plan(crate::cli::HubOrgTopologyDefaultsSetPlanArgs {
                request,
                org,
                binding,
                domain,
                endpoint,
                gateway,
                if_version,
            }) => {
                if binding.is_none() && domain.is_none() && endpoint.is_none() && gateway.is_none()
                {
                    anyhow::bail!("topology-defaults set requires at least one default");
                }
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                let current: hub_types::TopologyDefaultsResponse = client
                    .call_topology(
                        HubTopologyMethod::GetOrganizationTopologyDefaults,
                        &hub_types::GetOrganizationTopologyDefaultsRequest {
                            org_slug: org.clone(),
                        },
                    )
                    .await?;
                plan_topology_defaults(
                    printer,
                    &client,
                    current.defaults.unwrap_or_default(),
                    TopologyDefaultsPatch {
                        binding: binding.as_ref(),
                        domain: domain.as_ref(),
                        endpoint: endpoint.as_ref(),
                        gateway: gateway.as_ref(),
                        if_version: if_version.as_deref(),
                        idempotency_key: request.resolved_idempotency_key(),
                        ..Default::default()
                    },
                    HubTopologyMethod::PlanSetOrganizationTopologyDefaults,
                )
                .await
            }
            HubOrgTopologyDefaultsSetCmd::Apply(apply) => {
                apply_topology_defaults_plan(
                    printer,
                    apply,
                    HubTopologyMethod::SetOrganizationTopologyDefaults,
                )
                .await
            }
        },
        HubOrgTopologyDefaultsCmd::Clear { command } => match command {
            HubOrgTopologyDefaultsClearCmd::Plan(
                crate::cli::HubOrgTopologyDefaultsClearPlanArgs {
                    request,
                    org,
                    binding,
                    domain,
                    endpoint,
                    gateway,
                    if_version,
                },
            ) => {
                if !*binding && !*domain && !*endpoint && !*gateway {
                    anyhow::bail!("topology-defaults clear requires at least one default");
                }
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                let current: hub_types::TopologyDefaultsResponse = client
                    .call_topology(
                        HubTopologyMethod::GetOrganizationTopologyDefaults,
                        &hub_types::GetOrganizationTopologyDefaultsRequest {
                            org_slug: org.clone(),
                        },
                    )
                    .await?;
                plan_topology_defaults(
                    printer,
                    &client,
                    current.defaults.unwrap_or_default(),
                    TopologyDefaultsPatch {
                        clear_binding: *binding,
                        clear_domain: *domain,
                        clear_endpoint: *endpoint,
                        clear_gateway: *gateway,
                        if_version: if_version.as_deref(),
                        idempotency_key: request.resolved_idempotency_key(),
                        ..Default::default()
                    },
                    HubTopologyMethod::PlanSetOrganizationTopologyDefaults,
                )
                .await
            }
            HubOrgTopologyDefaultsClearCmd::Apply(apply) => {
                apply_topology_defaults_plan(
                    printer,
                    apply,
                    HubTopologyMethod::SetOrganizationTopologyDefaults,
                )
                .await
            }
        },
    }
}

pub(super) async fn instance_topology_defaults(
    printer: &Printer,
    command: &HubInstanceTopologyDefaultsCmd,
) -> Result<()> {
    match command {
        HubInstanceTopologyDefaultsCmd::Show { access } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::TopologyDefaultsResponse>(
                printer,
                &client,
                HubTopologyMethod::GetInstanceTopologyDefaults,
                &hub_types::GetInstanceTopologyDefaultsRequest {},
            )
            .await
        }
        HubInstanceTopologyDefaultsCmd::Set { command } => match command {
            HubInstanceTopologyDefaultsSetCmd::Plan(
                crate::cli::HubInstanceTopologyDefaultsSetPlanArgs {
                    request,
                    domain,
                    endpoint,
                    gateway,
                    if_version,
                },
            ) => {
                if domain.is_none() && endpoint.is_none() && gateway.is_none() {
                    anyhow::bail!("topology-defaults set requires at least one default");
                }
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                let current: hub_types::TopologyDefaultsResponse = client
                    .call_topology(
                        HubTopologyMethod::GetInstanceTopologyDefaults,
                        &hub_types::GetInstanceTopologyDefaultsRequest {},
                    )
                    .await?;
                plan_topology_defaults(
                    printer,
                    &client,
                    current.defaults.unwrap_or_default(),
                    TopologyDefaultsPatch {
                        domain: domain.as_ref(),
                        endpoint: endpoint.as_ref(),
                        gateway: gateway.as_ref(),
                        if_version: if_version.as_deref(),
                        idempotency_key: request.resolved_idempotency_key(),
                        ..Default::default()
                    },
                    HubTopologyMethod::PlanSetInstanceTopologyDefaults,
                )
                .await
            }
            HubInstanceTopologyDefaultsSetCmd::Apply(apply) => {
                apply_topology_defaults_plan(
                    printer,
                    apply,
                    HubTopologyMethod::SetInstanceTopologyDefaults,
                )
                .await
            }
        },
        HubInstanceTopologyDefaultsCmd::Clear { command } => match command {
            HubInstanceTopologyDefaultsClearCmd::Plan(
                crate::cli::HubInstanceTopologyDefaultsClearPlanArgs {
                    request,
                    domain,
                    endpoint,
                    gateway,
                    if_version,
                },
            ) => {
                if !*domain && !*endpoint && !*gateway {
                    anyhow::bail!("topology-defaults clear requires at least one default");
                }
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                let current: hub_types::TopologyDefaultsResponse = client
                    .call_topology(
                        HubTopologyMethod::GetInstanceTopologyDefaults,
                        &hub_types::GetInstanceTopologyDefaultsRequest {},
                    )
                    .await?;
                plan_topology_defaults(
                    printer,
                    &client,
                    current.defaults.unwrap_or_default(),
                    TopologyDefaultsPatch {
                        clear_domain: *domain,
                        clear_endpoint: *endpoint,
                        clear_gateway: *gateway,
                        if_version: if_version.as_deref(),
                        idempotency_key: request.resolved_idempotency_key(),
                        ..Default::default()
                    },
                    HubTopologyMethod::PlanSetInstanceTopologyDefaults,
                )
                .await
            }
            HubInstanceTopologyDefaultsClearCmd::Apply(apply) => {
                apply_topology_defaults_plan(
                    printer,
                    apply,
                    HubTopologyMethod::SetInstanceTopologyDefaults,
                )
                .await
            }
        },
    }
}
