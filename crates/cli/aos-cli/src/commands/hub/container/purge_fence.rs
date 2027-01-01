//! Hub OCI container registry purge-fence commands.

use anyhow::Result;

use aos_cli_ui::output::Printer;
use aos_hub_client::hub_rpc as Method;
use aos_hub_client::hub_types;

use crate::cli::HubContainerGcPurgeFenceCmd;

use super::super::{confirm_destructive, topology_read};
use super::client;

pub(super) async fn run(printer: &Printer, command: &HubContainerGcPurgeFenceCmd) -> Result<()> {
    match command {
        HubContainerGcPurgeFenceCmd::Plan {
            request,
            registry,
            action,
            if_version,
        } => {
            let client = client(&request.access).await?;
            let action = match action.as_str() {
                "begin" => hub_types::ContainerRegistryPurgeFenceAction::Begin as i32,
                "abort" => hub_types::ContainerRegistryPurgeFenceAction::Abort as i32,
                _ => anyhow::bail!("purge-fence action must be begin or abort"),
            };
            topology_read::<_, hub_types::TopologyPlanResponse>(
                printer,
                &client,
                Method::PlanContainerRegistryPurgeFence,
                &hub_types::PlanContainerRegistryPurgeFenceRequest {
                    registry: registry.clone(),
                    action,
                    expected_resource_version: if_version.clone(),
                    idempotency_key: request.resolved_idempotency_key(),
                },
            )
            .await
        }
        HubContainerGcPurgeFenceCmd::Apply { apply, if_version } => {
            if !confirm_destructive(apply.yes, "registry purge-fence plan application")? {
                printer.info("registry purge-fence application cancelled");
                return Ok(());
            }
            let client = client(&apply.access).await?;
            topology_read::<_, hub_types::ContainerRegistryPurgeFenceResponse>(
                printer,
                &client,
                Method::ApplyContainerRegistryPurgeFence,
                &hub_types::ApplyContainerRegistryPurgeFenceRequest {
                    plan_id: apply.plan_id.clone(),
                    idempotency_key: apply.resolved_idempotency_key(),
                    confirmation_hash: apply.confirm_hash.clone(),
                    expected_resource_version: if_version.clone(),
                },
            )
            .await
        }
        HubContainerGcPurgeFenceCmd::Status { access, plan_id } => {
            let client = client(access).await?;
            topology_read::<_, hub_types::ContainerRegistryPurgeFenceResponse>(
                printer,
                &client,
                Method::GetContainerRegistryPurgeFence,
                &hub_types::GetContainerRegistryPurgeFenceRequest {
                    plan_id: plan_id.clone(),
                },
            )
            .await
        }
    }
}
