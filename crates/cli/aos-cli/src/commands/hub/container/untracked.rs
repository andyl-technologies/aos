//! Hub OCI container untracked-object inventory and repair commands.

use anyhow::Result;

use aos_cli_ui::output::Printer;
use aos_hub_client::hub_rpc as Method;
use aos_hub_client::hub_types;

use crate::cli::{HubContainerGcUntrackedCmd, HubContainerGcUntrackedRepairCmd};

use super::super::{topology_apply, topology_plan, topology_read};
use super::client;

pub(super) async fn run(printer: &Printer, command: &HubContainerGcUntrackedCmd) -> Result<()> {
    match command {
        HubContainerGcUntrackedCmd::List {
            access,
            registry,
            pagination,
        } => {
            let client = client(access).await?;
            topology_read::<_, hub_types::ListContainerUntrackedInventoryResponse>(
                printer,
                &client,
                Method::ListContainerUntrackedInventory,
                &hub_types::ListContainerUntrackedInventoryRequest {
                    registry: registry.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubContainerGcUntrackedCmd::Repair { command } => match command {
            HubContainerGcUntrackedRepairCmd::Plan {
                request,
                registry,
                placement_id,
                inventory_generation_id,
                object_key,
                if_version,
            } => {
                let client = client(&request.access).await?;
                let idempotency_key = request.resolved_idempotency_key();
                topology_plan(
                    printer,
                    &client,
                    Method::PlanRepairContainerUntrackedObject,
                    &hub_types::PlanRepairContainerUntrackedObjectRequest {
                        registry: registry.clone(),
                        placement_id: *placement_id,
                        inventory_generation_id: inventory_generation_id.clone(),
                        object_key: object_key.clone(),
                        expected_resource_version: if_version.clone(),
                        idempotency_key: idempotency_key.clone(),
                    },
                    &idempotency_key,
                )
                .await
            }
            HubContainerGcUntrackedRepairCmd::Apply { apply, if_version } => {
                let client = client(&apply.access).await?;
                let expected_resource_version = if_version.clone();
                topology_apply::<_, hub_types::OperationResponse, _>(
                    printer,
                    &client,
                    Method::RepairContainerUntrackedObject,
                    apply,
                    move |plan_id, idempotency_key, confirmation_hash| {
                        repair_untracked_apply_request(
                            plan_id,
                            idempotency_key,
                            confirmation_hash,
                            expected_resource_version.clone(),
                        )
                    },
                )
                .await
            }
        },
        HubContainerGcUntrackedCmd::RepairStatus { access, plan_id } => {
            let client = client(access).await?;
            topology_read::<_, hub_types::ContainerUntrackedRepairResponse>(
                printer,
                &client,
                Method::GetContainerUntrackedRepair,
                &hub_types::GetContainerUntrackedRepairRequest {
                    plan_id: plan_id.clone(),
                },
            )
            .await
        }
    }
}

pub(super) fn repair_untracked_apply_request(
    plan_id: &str,
    idempotency_key: &str,
    confirmation_hash: &str,
    expected_resource_version: String,
) -> hub_types::RepairContainerUntrackedObjectRequest {
    hub_types::RepairContainerUntrackedObjectRequest {
        plan_id: plan_id.to_string(),
        idempotency_key: idempotency_key.to_string(),
        confirmation_hash: confirmation_hash.to_string(),
        expected_resource_version,
    }
}
