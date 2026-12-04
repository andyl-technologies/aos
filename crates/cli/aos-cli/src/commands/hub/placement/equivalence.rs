//! Handles hub placement equivalence commands and their domain-specific request validation.

use crate::cli::{
    HubPlacementEquivalenceCmd, HubPlacementEquivalenceConfirmCmd, HubPlacementEquivalenceRemoveCmd,
};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::{
    apply_delete_topology_resource, apply_topology_plan, plan_delete_topology_resource,
    topology_apply, topology_plan, topology_read,
};
use crate::commands::hub::route::surface_message;
use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{hub_rpc as HubTopologyMethod, hub_types};

/// Handles the hub placement equivalence command family through the public API.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(in crate::commands::hub) async fn placement_equivalence(
    printer: &Printer,
    command: &HubPlacementEquivalenceCmd,
) -> Result<()> {
    match command {
        HubPlacementEquivalenceCmd::List {
            access,
            surface,
            pagination,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ListPlacementEquivalencesResponse>(
                printer,
                &client,
                HubTopologyMethod::ListPlacementEquivalences,
                &hub_types::SurfaceListRequest {
                    surface: Some(surface_message(surface)?),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubPlacementEquivalenceCmd::Confirm { command } => match command {
            HubPlacementEquivalenceConfirmCmd::Plan(crate::cli::HubPlacementEquivalenceConfirmPlanArgs {
                request,
                surface,
                placement_a,
                placement_b,
                if_a_version,
                if_b_version,
                if_version,
            }) => {
                anyhow::ensure!(
                    !if_a_version.is_empty(),
                    "placement equivalence confirmation requires a non-empty --if-a-version"
                );
                anyhow::ensure!(
                    !if_b_version.is_empty(),
                    "placement equivalence confirmation requires a non-empty --if-b-version"
                );
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanConfirmPlacementEquivalence,
                    &hub_types::PlanPlacementEquivalenceRequest {
                        surface: Some(surface_message(surface)?),
                        placement_a: placement_a.clone(),
                        placement_b: placement_b.clone(),
                        expected_a_resource_version: Some(if_a_version.clone()),
                        expected_b_resource_version: Some(if_b_version.clone()),
                        idempotency_key: request.idempotency_key.clone(),
                        expected_resource_version: format!(
                            "{}|{}",
                            if_version.as_deref().unwrap_or(if_a_version),
                            if_b_version
                        ),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubPlacementEquivalenceConfirmCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                topology_apply::<_, hub_types::PlacementEquivalenceResponse, _>(
                    printer,
                    &client,
                    HubTopologyMethod::ConfirmPlacementEquivalence,
                    apply,
                    apply_topology_plan,
                )
                .await
            }
        },
        HubPlacementEquivalenceCmd::Remove { command } => match command {
            HubPlacementEquivalenceRemoveCmd::Plan(crate::cli::HubPlacementEquivalenceRemovePlanArgs {
                request,
                equivalence,
                if_version,
            }) => {
                plan_delete_topology_resource(
                    printer,
                    request,
                    equivalence,
                    if_version,
                    HubTopologyMethod::PlanDeletePlacementEquivalence,
                )
                .await
            }
            HubPlacementEquivalenceRemoveCmd::Apply(apply) => {
                apply_delete_topology_resource(
                    printer,
                    apply,
                    HubTopologyMethod::DeletePlacementEquivalence,
                )
                .await
            }
        },
    }
}
