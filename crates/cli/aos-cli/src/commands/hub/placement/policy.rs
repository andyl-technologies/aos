//! Handles hub placement policy commands and their domain-specific request validation.

use crate::cli::{
    HubAccessArgs, HubPaginationArgs, HubPlacementPolicyCmd, HubPlacementPolicyMutationCmd,
    HubPlacementPolicyMutationPlanArgs,
};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::input::parse_generation_ref;
use crate::commands::hub::mutation::{
    apply_topology_plan, topology_apply, topology_plan, topology_read,
};
use crate::commands::hub::route::surface_message;
use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

fn placement_policy_spec(
    args: &HubPlacementPolicyMutationPlanArgs,
) -> Result<hub_types::PlacementPolicyRevisionSpec> {
    let selector = match args.kind.as_str() {
        "ordered-failover" => ordered_failover_selector(&args.members)?,
        "local-then-remote" => local_then_remote_selector(
            args.local_boundary.as_ref(),
            &args.local,
            &args.remote,
            args.allow_remote_fallback,
        )?,
        "hash-partition" => hash_partition_selector(&args.ranges, &args.complete_fallback)?,
        kind => anyhow::bail!("unsupported placement-policy kind '{kind}'"),
    };
    let retry_on = parse_retry_conditions(&args.retry_on)?;
    Ok(hub_types::PlacementPolicyRevisionSpec {
        selector: Some(selector),
        failure_contract: Some(hub_types::PolicyFailureContract { retry_on }),
    })
}

fn ordered_failover_selector(
    members: &[String],
) -> Result<hub_types::placement_policy_revision_spec::Selector> {
    if members.is_empty() {
        anyhow::bail!("ordered-failover requires at least one --member");
    }
    Ok(
        hub_types::placement_policy_revision_spec::Selector::OrderedFailover(
            hub_types::OrderedFailoverPlacementPolicy {
                replica_groups: members
                    .iter()
                    .map(|placement| hub_types::PlacementPolicyReplicaGroup {
                        placement_names: vec![placement.clone()],
                        access_class: hub_types::AccessClass::Unspecified as i32,
                        hash_range: None,
                    })
                    .collect(),
            },
        ),
    )
}

fn local_then_remote_selector(
    local_boundary: Option<&String>,
    local: &[String],
    remote: &[String],
    allow_remote_fallback: bool,
) -> Result<hub_types::placement_policy_revision_spec::Selector> {
    if local.is_empty() || remote.is_empty() {
        anyhow::bail!("local-then-remote requires --local and --remote members");
    }
    let (boundary_id, revision) = parse_generation_ref(
        local_boundary.context("local-then-remote requires --local-boundary name@revision")?,
        "local boundary",
    )?;
    let local_groups = local
        .iter()
        .map(|placement| hub_types::PlacementPolicyReplicaGroup {
            placement_names: vec![placement.clone()],
            access_class: hub_types::AccessClass::Local as i32,
            hash_range: None,
        });
    let remote_groups = remote
        .iter()
        .map(|placement| hub_types::PlacementPolicyReplicaGroup {
            placement_names: vec![placement.clone()],
            access_class: hub_types::AccessClass::Remote as i32,
            hash_range: None,
        });
    Ok(
        hub_types::placement_policy_revision_spec::Selector::LocalThenRemote(
            hub_types::LocalThenRemotePlacementPolicy {
                replica_groups: local_groups.chain(remote_groups).collect(),
                local_boundary: Some(hub_types::NetworkPolicyRevisionRef {
                    boundary_id,
                    revision,
                }),
                allow_remote_fallback,
            },
        ),
    )
}

fn hash_partition_selector(
    ranges: &[String],
    complete_fallback: &[String],
) -> Result<hub_types::placement_policy_revision_spec::Selector> {
    if ranges.is_empty() {
        anyhow::bail!("hash-partition requires at least one --range");
    }
    let mut replica_groups = Vec::new();
    for raw in ranges {
        let (bounds, placements) = raw
            .split_once('=')
            .context("--range must be <start>-<end>=<placement>[,<replica>...]")?;
        let (start, end) = bounds
            .split_once('-')
            .context("--range bounds must be <start>-<end>")?;
        let start: u32 = start.parse()?;
        let end: u32 = end.parse()?;
        if start >= end || end > 65_536 {
            anyhow::bail!("hash range must satisfy 0 <= start < end <= 65536");
        }
        let placement_names = placements
            .split(',')
            .map(str::to_string)
            .collect::<Vec<_>>();
        if placement_names.iter().any(String::is_empty) {
            anyhow::bail!("hash range placement names cannot be empty");
        }
        replica_groups.push(hub_types::PlacementPolicyReplicaGroup {
            placement_names,
            access_class: hub_types::AccessClass::Unspecified as i32,
            hash_range: Some(hub_types::HashRangeV1 { start, end }),
        });
    }
    Ok(
        hub_types::placement_policy_revision_spec::Selector::HashPartition(
            hub_types::HashPartitionPlacementPolicy {
                ranges: replica_groups,
                complete_fallback_placements: complete_fallback.to_vec(),
            },
        ),
    )
}

fn parse_retry_conditions(retry_on: &[String]) -> Result<Vec<i32>> {
    retry_on
        .iter()
        .map(|condition| match condition.as_str() {
            "connect-failure" => Ok(hub_types::PolicyRetryCondition::ConnectFailure as i32),
            "timeout-before-headers" => {
                Ok(hub_types::PolicyRetryCondition::TimeoutBeforeHeaders as i32)
            }
            "origin-429" => Ok(hub_types::PolicyRetryCondition::Origin429 as i32),
            "origin-502" => Ok(hub_types::PolicyRetryCondition::Origin502 as i32),
            "origin-503" => Ok(hub_types::PolicyRetryCondition::Origin503 as i32),
            "origin-504" => Ok(hub_types::PolicyRetryCondition::Origin504 as i32),
            "presence-mismatch" => Ok(hub_types::PolicyRetryCondition::PresenceMismatch as i32),
            "verified-corruption" => Ok(hub_types::PolicyRetryCondition::VerifiedCorruption as i32),
            other => anyhow::bail!("unsupported policy retry condition '{other}'"),
        })
        .collect()
}

/// Handles the hub placement policy command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(in crate::commands::hub) async fn placement_policy(
    printer: &Printer,
    command: &HubPlacementPolicyCmd,
) -> Result<()> {
    match command {
        HubPlacementPolicyCmd::List {
            access,
            surface,
            pagination,
        } => policy_list(printer, access, surface, pagination).await,
        HubPlacementPolicyCmd::Show {
            access,
            surface,
            policy,
            revision,
        } => policy_show(printer, access, surface, policy, *revision).await,
        HubPlacementPolicyCmd::Revisions {
            access,
            surface,
            policy,
            pagination,
        } => policy_revisions(printer, access, surface, policy, pagination).await,
        HubPlacementPolicyCmd::Create { command } => policy_create(printer, command).await,
        HubPlacementPolicyCmd::Revise { command } => policy_revise(printer, command).await,
        HubPlacementPolicyCmd::Test {
            access,
            surface,
            policy,
            revision,
            object,
            access_class,
        } => {
            policy_test(
                printer,
                PolicyTestRequest {
                    access,
                    surface,
                    policy,
                    revision: *revision,
                    object,
                    access_class: access_class.as_deref(),
                },
            )
            .await
        }
    }
}

async fn policy_list(
    printer: &Printer,
    access: &HubAccessArgs,
    surface: &str,
    pagination: &HubPaginationArgs,
) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read::<_, hub_types::ListPlacementPoliciesResponse>(
        printer,
        &client,
        HubTopologyMethod::ListPlacementPolicies,
        &hub_types::SurfaceListRequest {
            surface: Some(surface_message(surface)?),
            page_size: pagination.page_size.unwrap_or_default(),
            page_token: pagination.page_token.clone().unwrap_or_default(),
        },
    )
    .await
}

async fn policy_show(
    printer: &Printer,
    access: &HubAccessArgs,
    surface: &str,
    policy: &str,
    revision: Option<i64>,
) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    if let Some(revision) = revision {
        topology_read::<_, hub_types::PlacementPolicyRevisionResponse>(
            printer,
            &client,
            HubTopologyMethod::GetPlacementPolicyRevision,
            &hub_types::GetPlacementPolicyRevisionRequest {
                surface: Some(surface_message(surface)?),
                policy_id: policy.to_owned(),
                revision,
            },
        )
        .await
    } else {
        topology_read::<_, hub_types::PlacementPolicyResponse>(
            printer,
            &client,
            HubTopologyMethod::GetPlacementPolicy,
            &hub_types::GetPlacementPolicyRequest {
                surface: Some(surface_message(surface)?),
                policy_id: policy.to_owned(),
            },
        )
        .await
    }
}

async fn policy_revisions(
    printer: &Printer,
    access: &HubAccessArgs,
    surface: &str,
    policy: &str,
    pagination: &HubPaginationArgs,
) -> Result<()> {
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read::<_, hub_types::ListPlacementPolicyRevisionsResponse>(
        printer,
        &client,
        HubTopologyMethod::ListPlacementPolicyRevisions,
        &hub_types::ListPlacementPolicyRevisionsRequest {
            surface: Some(surface_message(surface)?),
            policy_id: policy.to_owned(),
            page_size: pagination.page_size.unwrap_or_default(),
            page_token: pagination.page_token.clone().unwrap_or_default(),
        },
    )
    .await
}

async fn policy_create(printer: &Printer, command: &HubPlacementPolicyMutationCmd) -> Result<()> {
    match command {
        HubPlacementPolicyMutationCmd::Plan(args) => {
            anyhow::ensure!(
                !args.if_version.is_empty(),
                "placement-policy creation requires a non-empty --if-version"
            );
            let client = hub_client(
                &args.request.access.hub,
                args.request.access.token.as_deref(),
            )
            .await?;
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanCreatePlacementPolicy,
                &hub_types::PlanPlacementPolicyMutationRequest {
                    surface: Some(surface_message(&args.surface)?),
                    policy_id: args.policy.clone(),
                    name: args.policy.clone(),
                    desired: Some(placement_policy_spec(args)?),
                    expected_resource_version: Some(args.if_version.clone()),
                    idempotency_key: args.request.idempotency_key.clone(),
                },
                &args.request.idempotency_key,
            )
            .await
        }
        HubPlacementPolicyMutationCmd::Apply(apply) => {
            let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
            topology_apply::<_, hub_types::PlacementPolicyResponse, _>(
                printer,
                &client,
                HubTopologyMethod::CreatePlacementPolicy,
                apply,
                apply_topology_plan,
            )
            .await
        }
    }
}

async fn policy_revise(printer: &Printer, command: &HubPlacementPolicyMutationCmd) -> Result<()> {
    match command {
        HubPlacementPolicyMutationCmd::Plan(args) => {
            anyhow::ensure!(
                !args.if_version.is_empty(),
                "placement-policy revision requires a non-empty --if-version"
            );
            let client = hub_client(
                &args.request.access.hub,
                args.request.access.token.as_deref(),
            )
            .await?;
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanRevisePlacementPolicy,
                &hub_types::PlanPlacementPolicyMutationRequest {
                    surface: Some(surface_message(&args.surface)?),
                    policy_id: args.policy.clone(),
                    name: String::new(),
                    desired: Some(placement_policy_spec(args)?),
                    expected_resource_version: Some(args.if_version.clone()),
                    idempotency_key: args.request.idempotency_key.clone(),
                },
                &args.request.idempotency_key,
            )
            .await
        }
        HubPlacementPolicyMutationCmd::Apply(apply) => {
            let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
            topology_apply::<_, hub_types::PlacementPolicyRevisionResponse, _>(
                printer,
                &client,
                HubTopologyMethod::RevisePlacementPolicy,
                apply,
                apply_topology_plan,
            )
            .await
        }
    }
}

struct PolicyTestRequest<'a> {
    access: &'a HubAccessArgs,
    surface: &'a str,
    policy: &'a str,
    revision: i64,
    object: &'a str,
    access_class: Option<&'a str>,
}

async fn policy_test(printer: &Printer, req: PolicyTestRequest<'_>) -> Result<()> {
    let client = hub_client(&req.access.hub, req.access.token.as_deref()).await?;
    topology_read::<_, hub_types::TestPlacementPolicyRevisionResponse>(
        printer,
        &client,
        HubTopologyMethod::TestPlacementPolicyRevision,
        &hub_types::TestPlacementPolicyRevisionRequest {
            surface: Some(surface_message(req.surface)?),
            policy_id: req.policy.to_owned(),
            revision: req.revision,
            object_ref: req.object.to_owned(),
            access_class: match req.access_class {
                Some("local") => hub_types::AccessClass::Local as i32,
                Some("remote") => hub_types::AccessClass::Remote as i32,
                Some(value) => anyhow::bail!("unsupported access class '{value}'"),
                None => hub_types::AccessClass::Unspecified as i32,
            },
        },
    )
    .await
}
