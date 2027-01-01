//! Lifecycle and operational subcommand handlers for `aos hub placement`.

use crate::cli::{
    HubPlacementDrainCancelCmd, HubPlacementDrainCancelPlanArgs, HubPlacementDrainCmd,
    HubPlacementEvictionCmd, HubPlacementEvictionPlanArgs, HubPlacementPromoteCmd,
    HubPlacementPromotePlanArgs, HubPlacementPromotionCancelCmd,
    HubPlacementPromotionCancelPlanArgs, HubPlacementPromotionCmd, HubPlacementRemoveCmd,
    HubPlacementRemovePlanArgs, HubPlacementRepairCmd, HubPlacementRepairPlanArgs,
    HubPlacementReplicateCmd, HubPlacementReplicatePlanArgs, HubPlacementScanCmd,
    HubPlacementScanPlanArgs, HubPlacementWriteAuthorityCmd, HubPlacementWriteAuthorityRemoveCmd,
};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::{
    apply_topology_plan, topology_apply, topology_operation_apply, topology_plan, topology_read,
};
use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{HubSurfaceRef, hub_rpc as HubTopologyMethod, hub_types};

pub(super) async fn placement_scan(printer: &Printer, command: &HubPlacementScanCmd) -> Result<()> {
    match command {
        HubPlacementScanCmd::Plan(HubPlacementScanPlanArgs {
            request,
            surface,
            name,
            if_version,
        }) => {
            anyhow::ensure!(
                !if_version.is_empty(),
                "placement scan requires a non-empty --if-version"
            );
            let surface: HubSurfaceRef = surface.parse()?;
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanScanPlacement,
                &hub_types::PlanScanPlacementRequest {
                    surface: Some(surface.to_message()),
                    placement_name: name.clone(),
                    idempotency_key: idempotency_key.clone(),
                    expected_resource_version: if_version.clone(),
                },
                &idempotency_key,
            )
            .await
        }
        HubPlacementScanCmd::Apply(apply) => {
            let client =
                hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref()).await?;
            topology_operation_apply(printer, &client, HubTopologyMethod::ScanPlacement, apply)
                .await
        }
    }
}

pub(super) async fn placement_replicate(
    printer: &Printer,
    command: &HubPlacementReplicateCmd,
) -> Result<()> {
    match command {
        HubPlacementReplicateCmd::Plan(HubPlacementReplicatePlanArgs {
            request,
            surface,
            source,
            destination,
            if_version,
        }) => {
            anyhow::ensure!(
                !if_version.is_empty(),
                "placement replication requires a non-empty --if-version"
            );
            let surface: HubSurfaceRef = surface.parse()?;
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanReplicatePlacement,
                &hub_types::PlanReplicatePlacementRequest {
                    surface: Some(surface.to_message()),
                    source_placement_name: source.clone(),
                    destination_placement_name: destination.clone(),
                    idempotency_key: idempotency_key.clone(),
                    expected_resource_version: if_version.clone(),
                },
                &idempotency_key,
            )
            .await
        }
        HubPlacementReplicateCmd::Apply(apply) => {
            let client =
                hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref()).await?;
            topology_operation_apply(
                printer,
                &client,
                HubTopologyMethod::ReplicatePlacement,
                apply,
            )
            .await
        }
    }
}

pub(super) async fn placement_repair(
    printer: &Printer,
    command: &HubPlacementRepairCmd,
) -> Result<()> {
    match command {
        HubPlacementRepairCmd::Plan(HubPlacementRepairPlanArgs {
            request,
            surface,
            name,
            source,
            if_version,
        }) => {
            anyhow::ensure!(
                !if_version.is_empty(),
                "placement repair requires a non-empty --if-version"
            );
            let surface: HubSurfaceRef = surface.parse()?;
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanRepairPlacement,
                &hub_types::PlanRepairPlacementRequest {
                    surface: Some(surface.to_message()),
                    placement_name: name.clone(),
                    source_placement_name: source.clone().unwrap_or_default(),
                    idempotency_key: idempotency_key.clone(),
                    expected_resource_version: if_version.clone(),
                },
                &idempotency_key,
            )
            .await
        }
        HubPlacementRepairCmd::Apply(apply) => {
            let client =
                hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref()).await?;
            topology_operation_apply(printer, &client, HubTopologyMethod::RepairPlacement, apply)
                .await
        }
    }
}

pub(super) async fn placement_promote(
    printer: &Printer,
    command: &HubPlacementPromoteCmd,
) -> Result<()> {
    match command {
        HubPlacementPromoteCmd::Plan(HubPlacementPromotePlanArgs {
            request,
            surface,
            name,
            if_version,
        }) => {
            anyhow::ensure!(
                !if_version.is_empty(),
                "placement promotion requires a non-empty --if-version"
            );
            let surface: HubSurfaceRef = surface.parse()?;
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanPromotePlacement,
                &hub_types::PlacementMutationRequest {
                    surface: Some(surface.to_message()),
                    placement_name: name.clone(),
                    expected_resource_version: Some(if_version.clone()),
                    idempotency_key: idempotency_key.clone(),
                },
                &idempotency_key,
            )
            .await
        }
        HubPlacementPromoteCmd::Apply(apply) => {
            let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
            topology_apply::<_, hub_types::GetWriteAuthorityResponse, _>(
                printer,
                &client,
                HubTopologyMethod::PromotePlacement,
                apply,
                apply_topology_plan,
            )
            .await
        }
    }
}

pub(super) async fn placement_promotion(
    printer: &Printer,
    command: &HubPlacementPromotionCmd,
) -> Result<()> {
    let HubPlacementPromotionCmd::Cancel { command } = command;
    match command {
        HubPlacementPromotionCancelCmd::Plan(HubPlacementPromotionCancelPlanArgs {
            request,
            surface,
            if_version,
        }) => {
            anyhow::ensure!(
                !if_version.is_empty(),
                "placement promotion cancellation requires a non-empty --if-version"
            );
            let surface: HubSurfaceRef = surface.parse()?;
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanCancelPlacementPromotion,
                &hub_types::SurfaceMutationRequest {
                    surface: Some(surface.to_message()),
                    expected_resource_version: Some(if_version.clone()),
                    idempotency_key: idempotency_key.clone(),
                },
                &idempotency_key,
            )
            .await
        }
        HubPlacementPromotionCancelCmd::Apply(apply) => {
            let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
            topology_apply::<_, hub_types::GetWriteAuthorityResponse, _>(
                printer,
                &client,
                HubTopologyMethod::CancelPlacementPromotion,
                apply,
                apply_topology_plan,
            )
            .await
        }
    }
}

pub(super) async fn placement_drain(
    printer: &Printer,
    command: &HubPlacementDrainCmd,
) -> Result<()> {
    match command {
        HubPlacementDrainCmd::Plan {
            request,
            surface,
            name,
            if_version,
        } => {
            anyhow::ensure!(
                !if_version.is_empty(),
                "placement drain requires a non-empty --if-version"
            );
            let surface: HubSurfaceRef = surface.parse()?;
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanDrainPlacement,
                &hub_types::PlacementMutationRequest {
                    surface: Some(surface.to_message()),
                    placement_name: name.clone(),
                    expected_resource_version: Some(if_version.clone()),
                    idempotency_key: idempotency_key.clone(),
                },
                &idempotency_key,
            )
            .await
        }
        HubPlacementDrainCmd::Apply(apply) => {
            let client =
                hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref()).await?;
            topology_operation_apply(printer, &client, HubTopologyMethod::DrainPlacement, apply)
                .await
        }
        HubPlacementDrainCmd::Cancel { command } => placement_drain_cancel(printer, command).await,
    }
}

async fn placement_drain_cancel(
    printer: &Printer,
    command: &HubPlacementDrainCancelCmd,
) -> Result<()> {
    match command {
        HubPlacementDrainCancelCmd::Plan(HubPlacementDrainCancelPlanArgs {
            request,
            surface,
            name,
            if_version,
        }) => {
            anyhow::ensure!(
                !if_version.is_empty(),
                "placement drain cancellation requires a non-empty --if-version"
            );
            let surface: HubSurfaceRef = surface.parse()?;
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanCancelPlacementDrain,
                &hub_types::PlacementMutationRequest {
                    surface: Some(surface.to_message()),
                    placement_name: name.clone(),
                    expected_resource_version: Some(if_version.clone()),
                    idempotency_key: idempotency_key.clone(),
                },
                &idempotency_key,
            )
            .await
        }
        HubPlacementDrainCancelCmd::Apply(apply) => {
            let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
            topology_apply::<_, hub_types::PlacementResponse, _>(
                printer,
                &client,
                HubTopologyMethod::CancelPlacementDrain,
                apply,
                apply_topology_plan,
            )
            .await
        }
    }
}

pub(super) async fn placement_remove(
    printer: &Printer,
    command: &HubPlacementRemoveCmd,
) -> Result<()> {
    match command {
        HubPlacementRemoveCmd::Plan(HubPlacementRemovePlanArgs {
            request,
            surface,
            name,
            if_version,
        }) => {
            anyhow::ensure!(
                !if_version.is_empty(),
                "placement removal requires a non-empty --if-version"
            );
            let surface: HubSurfaceRef = surface.parse()?;
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let idempotency_key = request.resolved_idempotency_key();
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanDeletePlacement,
                &hub_types::PlacementMutationRequest {
                    surface: Some(surface.to_message()),
                    placement_name: name.clone(),
                    expected_resource_version: Some(if_version.clone()),
                    idempotency_key: idempotency_key.clone(),
                },
                &idempotency_key,
            )
            .await
        }
        HubPlacementRemoveCmd::Apply(apply) => {
            let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
            topology_apply::<_, hub_types::DeleteTopologyResourceResponse, _>(
                printer,
                &client,
                HubTopologyMethod::DeletePlacement,
                apply,
                apply_topology_plan,
            )
            .await
        }
    }
}

pub(super) async fn placement_write_authority(
    printer: &Printer,
    command: &HubPlacementWriteAuthorityCmd,
) -> Result<()> {
    match command {
        HubPlacementWriteAuthorityCmd::Show { access, surface } => {
            let surface: HubSurfaceRef = surface.parse()?;
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::GetWriteAuthorityResponse>(
                printer,
                &client,
                HubTopologyMethod::GetWriteAuthority,
                &hub_types::GetWriteAuthorityRequest {
                    surface: Some(surface.to_message()),
                },
            )
            .await
        }
        HubPlacementWriteAuthorityCmd::Remove { command } => match command {
            HubPlacementWriteAuthorityRemoveCmd::Plan {
                request,
                surface,
                if_version,
            } => {
                anyhow::ensure!(
                    !if_version.is_empty(),
                    "write-authority removal requires a non-empty --if-version"
                );
                let surface: HubSurfaceRef = surface.parse()?;
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                let idempotency_key = request.resolved_idempotency_key();
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanRemoveWriteAuthority,
                    &hub_types::SurfaceMutationRequest {
                        surface: Some(surface.to_message()),
                        expected_resource_version: Some(if_version.clone()),
                        idempotency_key: idempotency_key.clone(),
                    },
                    &idempotency_key,
                )
                .await
            }
            HubPlacementWriteAuthorityRemoveCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                topology_apply::<_, hub_types::RemoveWriteAuthorityResponse, _>(
                    printer,
                    &client,
                    HubTopologyMethod::RemoveWriteAuthority,
                    apply,
                    apply_topology_plan,
                )
                .await
            }
        },
    }
}

pub(super) async fn placement_eviction(
    printer: &Printer,
    command: &HubPlacementEvictionCmd,
) -> Result<()> {
    match command {
        HubPlacementEvictionCmd::Plan(HubPlacementEvictionPlanArgs {
            request,
            surface_ref,
            placement,
            if_version,
        }) => {
            let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
            let surface: HubSurfaceRef = surface_ref.parse()?;
            topology_read::<_, hub_types::TopologyPlanResponse>(
                printer,
                &client,
                HubTopologyMethod::PlanRunPlacementEviction,
                &hub_types::PlanRunPlacementEvictionRequest {
                    surface: Some(surface.to_message()),
                    placement_name: placement.clone(),
                    expected_resource_version: Some(if_version.clone()),
                    idempotency_key: request.resolved_idempotency_key(),
                },
            )
            .await
        }
        HubPlacementEvictionCmd::Apply(apply) => {
            let client =
                hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref()).await?;
            topology_operation_apply(
                printer,
                &client,
                HubTopologyMethod::RunPlacementEviction,
                apply,
            )
            .await
        }
    }
}
