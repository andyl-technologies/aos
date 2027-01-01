//! Handles hub placement equivalence commands and their domain-specific request validation.

use crate::cli::{
    HubPlacementEquivalenceCmd, HubPlacementEquivalenceConfirmCmd, HubPlacementEquivalenceRemoveCmd,
};
use crate::commands::hub::mutation::{
    apply_delete_topology_resource, plan_delete_topology_resource, run_apply, run_plan, run_read,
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
            run_read(
                printer,
                access,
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
            HubPlacementEquivalenceConfirmCmd::Plan(
                crate::cli::HubPlacementEquivalenceConfirmPlanArgs {
                    request,
                    surface,
                    placement_a,
                    placement_b,
                    if_a_version,
                    if_b_version,
                    if_version,
                },
            ) => {
                anyhow::ensure!(
                    !if_a_version.is_empty(),
                    "placement equivalence confirmation requires a non-empty --if-a-version"
                );
                anyhow::ensure!(
                    !if_b_version.is_empty(),
                    "placement equivalence confirmation requires a non-empty --if-b-version"
                );
                run_plan(
                    printer,
                    request,
                    HubTopologyMethod::PlanConfirmPlacementEquivalence,
                    &hub_types::PlanPlacementEquivalenceRequest {
                        surface: Some(surface_message(surface)?),
                        placement_a: placement_a.clone(),
                        placement_b: placement_b.clone(),
                        expected_a_resource_version: Some(if_a_version.clone()),
                        expected_b_resource_version: Some(if_b_version.clone()),
                        idempotency_key: request.resolved_idempotency_key(),
                        expected_resource_version: if_version
                            .clone()
                            .unwrap_or_else(|| format!("{if_a_version}|{if_b_version}")),
                    },
                )
                .await
            }
            HubPlacementEquivalenceConfirmCmd::Apply(apply) => {
                run_apply(
                    printer,
                    apply,
                    HubTopologyMethod::ConfirmPlacementEquivalence,
                )
                .await
            }
        },
        HubPlacementEquivalenceCmd::Remove { command } => match command {
            HubPlacementEquivalenceRemoveCmd::Plan(
                crate::cli::HubPlacementEquivalenceRemovePlanArgs {
                    request,
                    equivalence,
                    if_version,
                },
            ) => {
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
