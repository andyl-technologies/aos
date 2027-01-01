//! Hub OCI container garbage-collection run and inspection commands.

use anyhow::{Context as _, Result};

use aos_cli_ui::output::Printer;
use aos_hub_client::hub_rpc as Method;
use aos_hub_client::hub_types;

use crate::cli::{HubAccessArgs, HubContainerGcCmd};

use crate::commands::hub::mutation::new_idempotency_key;

use super::super::{
    confirm_destructive, print_or_wait_operation, print_topology_message, topology_read,
};
use super::{client, purge_fence, untracked};

pub(super) async fn run(printer: &Printer, command: &HubContainerGcCmd) -> Result<()> {
    match command {
        HubContainerGcCmd::Plan {
            request,
            registry,
            if_version,
            retire_registry,
        } => {
            let client = client(&request.access).await?;
            let response: hub_types::ContainerGcPlanResponse = client
                .call_topology(
                    Method::PlanRunContainerGc,
                    &hub_types::PlanRunContainerGcRequest {
                        registry: registry.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: request.resolved_idempotency_key(),
                        retire_registry: *retire_registry,
                    },
                )
                .await?;
            print_topology_message(printer, &response)
        }
        HubContainerGcCmd::Apply(apply) => {
            if !confirm_destructive(
                apply.apply.yes,
                "reviewed container garbage-collection plan",
            )? {
                printer.info("container garbage-collection application cancelled");
                return Ok(());
            }
            let client = client(&apply.apply.access).await?;
            let response: hub_types::OperationResponse = client
                .call_topology(
                    Method::RunContainerGc,
                    &hub_types::ApplyContainerMutationRequest {
                        plan_id: apply.apply.plan_id.clone(),
                        idempotency_key: apply.apply.resolved_idempotency_key(),
                        confirmation_hash: apply.apply.confirm_hash.clone(),
                    },
                )
                .await?;
            print_or_wait_operation(printer, &client, &response, &apply.operation).await
        }
        HubContainerGcCmd::Cancel {
            access,
            registry,
            run_id,
            if_version,
            idempotency_key,
        } => {
            let client = client(access).await?;
            let response: hub_types::ContainerGcRunResponse = client
                .call_topology(
                    Method::CancelContainerGcRun,
                    &hub_types::CancelContainerGcRunRequest {
                        registry: registry.clone(),
                        run_id: run_id.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: idempotency_key
                            .clone()
                            .unwrap_or_else(new_idempotency_key),
                    },
                )
                .await?;
            print_topology_message(printer, &response)
        }
        HubContainerGcCmd::Requeue {
            access,
            registry,
            run_id,
            action_id,
            if_version,
            idempotency_key,
            yes,
        } => {
            if !confirm_destructive(*yes, "container garbage-collection action requeue")? {
                printer.info("container garbage-collection requeue cancelled");
                return Ok(());
            }
            let client = client(access).await?;
            let response: hub_types::ContainerGcPlacementActionResponse = client
                .call_topology(
                    Method::RequeueContainerGcPlacementAction,
                    &hub_types::RequeueContainerGcPlacementActionRequest {
                        registry: registry.clone(),
                        run_id: run_id.clone(),
                        action_id: action_id.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: idempotency_key
                            .clone()
                            .unwrap_or_else(new_idempotency_key),
                    },
                )
                .await?;
            print_topology_message(printer, &response)
        }
        HubContainerGcCmd::Untracked { command } => untracked::run(printer, command).await,
        HubContainerGcCmd::PurgeFence { command } => purge_fence::run(printer, command).await,
        HubContainerGcCmd::Get {
            access,
            registry,
            id,
        } => {
            let client = client(access).await?;
            topology_read::<_, hub_types::ContainerGcRunResponse>(
                printer,
                &client,
                Method::GetContainerGcRun,
                &hub_types::GetContainerGcRunRequest {
                    registry: registry.clone(),
                    run_id: id.clone(),
                },
            )
            .await
        }
        HubContainerGcCmd::List {
            access,
            registry,
            resource,
            run_id,
            state,
            pagination,
        } => {
            list(
                printer,
                ContainerGcListQuery {
                    access,
                    registry,
                    resource,
                    run_id: run_id.as_deref(),
                    state: state.as_deref(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.as_deref().unwrap_or_default(),
                },
            )
            .await
        }
    }
}

struct ContainerGcListQuery<'a> {
    access: &'a HubAccessArgs,
    registry: &'a str,
    resource: &'a str,
    run_id: Option<&'a str>,
    state: Option<&'a str>,
    page_size: u32,
    page_token: &'a str,
}

async fn list(printer: &Printer, query: ContainerGcListQuery<'_>) -> Result<()> {
    let client = client(query.access).await?;
    let page_token = query.page_token.to_string();

    match query.resource {
        "runs" => {
            if query.run_id.is_some() {
                anyhow::bail!("--run-id is invalid for --resource runs");
            }
            topology_read::<_, hub_types::ListContainerGcRunsResponse>(
                printer,
                &client,
                Method::ListContainerGcRuns,
                &hub_types::ListContainerGcRunsRequest {
                    registry: query.registry.to_string(),
                    state: query.state.unwrap_or_default().to_string(),
                    page_size: query.page_size,
                    page_token,
                },
            )
            .await
        }
        "candidates" => {
            let run_id = query.run_id.context("--run-id is required")?;
            if query.state.is_some() {
                anyhow::bail!("--state is valid only for runs and placement-actions");
            }
            topology_read::<_, hub_types::ListContainerGcCandidatesResponse>(
                printer,
                &client,
                Method::ListContainerGcCandidates,
                &hub_types::ListContainerGcCandidatesRequest {
                    registry: query.registry.to_string(),
                    run_id: run_id.to_string(),
                    page_size: query.page_size,
                    page_token,
                },
            )
            .await
        }
        "blockers" => {
            let run_id = query.run_id.context("--run-id is required")?;
            if query.state.is_some() {
                anyhow::bail!("blocker lists do not accept --state filters");
            }
            topology_read::<_, hub_types::ListContainerGcBlockersResponse>(
                printer,
                &client,
                Method::ListContainerGcBlockers,
                &hub_types::ListContainerGcBlockersRequest {
                    registry: query.registry.to_string(),
                    run_id: run_id.to_string(),
                    page_size: query.page_size,
                    page_token,
                },
            )
            .await
        }
        "placement-actions" => {
            let run_id = query.run_id.context("--run-id is required")?;
            topology_read::<_, hub_types::ListContainerGcPlacementActionsResponse>(
                printer,
                &client,
                Method::ListContainerGcPlacementActions,
                &hub_types::ListContainerGcPlacementActionsRequest {
                    registry: query.registry.to_string(),
                    run_id: run_id.to_string(),
                    state: query.state.unwrap_or_default().to_string(),
                    page_size: query.page_size,
                    page_token,
                },
            )
            .await
        }
        _ => unreachable!("clap validates GC list resources"),
    }
}
