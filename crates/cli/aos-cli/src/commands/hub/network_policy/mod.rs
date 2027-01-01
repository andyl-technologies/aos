//! Handles hub network policy commands and their domain-specific request validation.

mod spec;

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

use self::spec::{
    build_network_policy_identity, build_revision_plan_request, canonical_network_policy_kind,
    initial_network_policy_revision,
};
use crate::cli::{
    HubAccessArgs, HubNetworkPolicyAddCmd, HubNetworkPolicyCmd, HubNetworkPolicyGrantCmd,
    HubNetworkPolicyGrantPlanArgs, HubNetworkPolicyRemoveCmd, HubNetworkPolicyRemovePlanArgs,
    HubNetworkPolicyReviseCmd, HubNetworkPolicyRevisionActivateCmd,
    HubNetworkPolicyRevisionActivatePlanArgs, HubNetworkPolicyRevisionCmd,
    HubNetworkPolicyRevisionRetireCmd, HubNetworkPolicyRevisionRetirePlanArgs,
    HubNetworkPolicyRevokeCmd, HubNetworkPolicyRevokePlanArgs, HubPaginationArgs,
};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::input::parse_generation_ref;
use crate::commands::hub::mutation::{
    BoundaryLifecycleMutationPlan, ConsumerScopeMutationPlan, apply_boundary_lifecycle_mutation,
    apply_consumer_scope_mutation, apply_delete_topology_resource,
    plan_boundary_lifecycle_mutation, plan_consumer_scope_mutation, plan_delete_topology_resource,
    run_read, topology_apply, topology_plan, topology_read, topology_stable_id,
};
use crate::commands::hub::organization::organization_scope_key;

/// Handles the hub network policy command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn network_policy(printer: &Printer, command: &HubNetworkPolicyCmd) -> Result<()> {
    match command {
        HubNetworkPolicyCmd::List {
            access,
            org,
            include_granted,
            pagination,
        } => {
            network_policy_list(
                printer,
                access,
                org.as_deref(),
                *include_granted,
                pagination,
            )
            .await
        }
        HubNetworkPolicyCmd::Show { access, boundary } => {
            network_policy_show(printer, access, boundary).await
        }
        HubNetworkPolicyCmd::Add { command } => network_policy_add(printer, command).await,
        HubNetworkPolicyCmd::Revise { command } => network_policy_revise(printer, command).await,
        HubNetworkPolicyCmd::Grant { command } => network_policy_grant(printer, command).await,
        HubNetworkPolicyCmd::Revoke { command } => network_policy_revoke(printer, command).await,
        HubNetworkPolicyCmd::Revision { command } => {
            network_policy_revision(printer, command).await
        }
        HubNetworkPolicyCmd::Remove { command } => network_policy_remove(printer, command).await,
    }
}

async fn network_policy_list(
    printer: &Printer,
    access: &HubAccessArgs,
    org: Option<&str>,
    include_granted: bool,
    pagination: &HubPaginationArgs,
) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read::<_, hub_types::ListNetworkPoliciesResponse>(
        printer,
        &client,
        HubTopologyMethod::ListNetworkPolicies,
        &hub_types::ListTopologyResourcesRequest {
            owner_scope_key: organization_scope_key(&client, org).await?,
            page_size: pagination.page_size.unwrap_or_default(),
            page_token: pagination.page_token.clone().unwrap_or_default(),
            include_granted,
        },
    )
    .await
}

async fn network_policy_show(
    printer: &Printer,
    access: &HubAccessArgs,
    boundary: &str,
) -> Result<()> {
    run_read::<_, hub_types::NetworkPolicyResponse>(
        printer,
        access,
        HubTopologyMethod::GetNetworkPolicy,
        &hub_types::GetTopologyResourceRequest {
            stable_id: boundary.to_owned(),
        },
    )
    .await
}

async fn network_policy_add(printer: &Printer, command: &HubNetworkPolicyAddCmd) -> Result<()> {
    match command {
        HubNetworkPolicyAddCmd::Plan(args) => {
            let identity = build_network_policy_identity(args)?;
            let canonical_kind = canonical_network_policy_kind(&args.kind);
            let client = hub_client(
                &args.request.access.hub,
                args.request.access.token.as_deref(),
            )
            .await?;
            let idempotency_key = args.request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanCreateNetworkPolicy,
                &hub_types::PlanNetworkPolicyMutationRequest {
                    stable_id: topology_stable_id(args.stable_id.as_deref(), "network-boundary"),
                    owner_scope_key: organization_scope_key(&client, args.org.as_deref()).await?,
                    name: args.name.clone(),
                    kind: canonical_kind.into(),
                    identity: Some(hub_types::NetworkPolicyIdentity {
                        identity: Some(identity),
                    }),
                    initial_revision: Some(initial_network_policy_revision(
                        &args.protected_transport,
                        &args.probe_location,
                    )),
                    idempotency_key: idempotency_key.clone(),
                    expected_resource_version: args.if_version.clone().unwrap_or_default(),
                },
                &idempotency_key,
            )
            .await
        }
        HubNetworkPolicyAddCmd::Apply(apply) => {
            let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
            topology_apply::<_, hub_types::NetworkPolicyResponse, _>(
                printer,
                &client,
                HubTopologyMethod::CreateNetworkPolicy,
                apply,
                |plan_id, idempotency_key, confirmation_hash| {
                    hub_types::ApplyNetworkPolicyMutationRequest {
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

async fn network_policy_revise(
    printer: &Printer,
    command: &HubNetworkPolicyReviseCmd,
) -> Result<()> {
    match command {
        HubNetworkPolicyReviseCmd::Plan(args) => {
            let request = build_revision_plan_request(args)?;
            let client = hub_client(
                &args.request.access.hub,
                args.request.access.token.as_deref(),
            )
            .await?;
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanReviseNetworkPolicy,
                &request,
                &request.idempotency_key,
            )
            .await
        }
        HubNetworkPolicyReviseCmd::Apply(apply) => {
            let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
            topology_apply::<_, hub_types::NetworkPolicyRevisionResponse, _>(
                printer,
                &client,
                HubTopologyMethod::ReviseNetworkPolicy,
                apply,
                |plan_id, idempotency_key, confirmation_hash| {
                    hub_types::ApplyNetworkPolicyRevisionRequest {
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

async fn network_policy_grant(printer: &Printer, command: &HubNetworkPolicyGrantCmd) -> Result<()> {
    match command {
        HubNetworkPolicyGrantCmd::Plan(HubNetworkPolicyGrantPlanArgs {
            request,
            boundary,
            consumer_scope,
            if_version,
            pin_resolution_file,
        }) => {
            plan_consumer_scope_mutation(
                printer,
                ConsumerScopeMutationPlan {
                    request,
                    resource_kind: "network_policy",
                    resource_id: boundary,
                    resource_generation: 0,
                    consumer_scope,
                    if_version: if_version.as_deref(),
                    pin_resolution_file: pin_resolution_file.as_deref(),
                },
                HubTopologyMethod::PlanGrantNetworkPolicyScope,
            )
            .await
        }
        HubNetworkPolicyGrantCmd::Apply(apply) => {
            apply_consumer_scope_mutation(
                printer,
                apply,
                HubTopologyMethod::GrantNetworkPolicyScope,
            )
            .await
        }
    }
}

async fn network_policy_revoke(
    printer: &Printer,
    command: &HubNetworkPolicyRevokeCmd,
) -> Result<()> {
    match command {
        HubNetworkPolicyRevokeCmd::Plan(HubNetworkPolicyRevokePlanArgs {
            request,
            boundary,
            consumer_scope,
            if_version,
            pin_resolution_file,
        }) => {
            plan_consumer_scope_mutation(
                printer,
                ConsumerScopeMutationPlan {
                    request,
                    resource_kind: "network_policy",
                    resource_id: boundary,
                    resource_generation: 0,
                    consumer_scope,
                    if_version: if_version.as_deref(),
                    pin_resolution_file: pin_resolution_file.as_deref(),
                },
                HubTopologyMethod::PlanRevokeNetworkPolicyScope,
            )
            .await
        }
        HubNetworkPolicyRevokeCmd::Apply(apply) => {
            apply_consumer_scope_mutation(
                printer,
                apply,
                HubTopologyMethod::RevokeNetworkPolicyScope,
            )
            .await
        }
    }
}

async fn network_policy_remove(
    printer: &Printer,
    command: &HubNetworkPolicyRemoveCmd,
) -> Result<()> {
    match command {
        HubNetworkPolicyRemoveCmd::Plan(HubNetworkPolicyRemovePlanArgs {
            request,
            boundary,
            if_version,
        }) => {
            plan_delete_topology_resource(
                printer,
                request,
                boundary,
                if_version,
                HubTopologyMethod::PlanDeleteNetworkPolicy,
            )
            .await
        }
        HubNetworkPolicyRemoveCmd::Apply(apply) => {
            apply_delete_topology_resource(printer, apply, HubTopologyMethod::DeleteNetworkPolicy)
                .await
        }
    }
}

async fn network_policy_revision(
    printer: &Printer,
    command: &HubNetworkPolicyRevisionCmd,
) -> Result<()> {
    match command {
        HubNetworkPolicyRevisionCmd::List {
            access,
            boundary,
            pagination,
        } => {
            run_read::<_, hub_types::ListNetworkPolicyRevisionsResponse>(
                printer,
                access,
                HubTopologyMethod::ListNetworkPolicyRevisions,
                &hub_types::ListNetworkPolicyRevisionsRequest {
                    boundary_id: boundary.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubNetworkPolicyRevisionCmd::Show {
            access,
            boundary_revision,
        } => {
            let (boundary_id, revision) =
                parse_generation_ref(boundary_revision, "network policy revision")?;
            run_read::<_, hub_types::NetworkPolicyRevisionResponse>(
                printer,
                access,
                HubTopologyMethod::GetNetworkPolicyRevision,
                &hub_types::GetNetworkPolicyRevisionRequest {
                    boundary_id,
                    revision,
                },
            )
            .await
        }
        HubNetworkPolicyRevisionCmd::Activate { command } => match command {
            HubNetworkPolicyRevisionActivateCmd::Plan(
                HubNetworkPolicyRevisionActivatePlanArgs {
                    request,
                    boundary_revision,
                    mode,
                    default_for_new_plans,
                    if_version,
                    pin_resolution_file,
                },
            ) => {
                plan_boundary_lifecycle_mutation(
                    printer,
                    BoundaryLifecycleMutationPlan {
                        request,
                        boundary_revision,
                        activation_mode: mode,
                        default_for_new_plans: default_for_new_plans == "yes",
                        if_version: if_version.as_deref(),
                        pin_resolution_file: pin_resolution_file.as_deref(),
                    },
                    HubTopologyMethod::PlanActivateNetworkPolicyRevision,
                )
                .await
            }
            HubNetworkPolicyRevisionActivateCmd::Apply(apply) => {
                apply_boundary_lifecycle_mutation(
                    printer,
                    apply,
                    HubTopologyMethod::ActivateNetworkPolicyRevision,
                )
                .await
            }
        },
        HubNetworkPolicyRevisionCmd::Retire { command } => match command {
            HubNetworkPolicyRevisionRetireCmd::Plan(HubNetworkPolicyRevisionRetirePlanArgs {
                request,
                boundary_revision,
                if_version,
                pin_resolution_file,
            }) => {
                plan_boundary_lifecycle_mutation(
                    printer,
                    BoundaryLifecycleMutationPlan {
                        request,
                        boundary_revision,
                        activation_mode: "",
                        default_for_new_plans: false,
                        if_version: if_version.as_deref(),
                        pin_resolution_file: pin_resolution_file.as_deref(),
                    },
                    HubTopologyMethod::PlanRetireNetworkPolicyRevision,
                )
                .await
            }
            HubNetworkPolicyRevisionRetireCmd::Apply(apply) => {
                apply_boundary_lifecycle_mutation(
                    printer,
                    apply,
                    HubTopologyMethod::RetireNetworkPolicyRevision,
                )
                .await
            }
        },
    }
}
