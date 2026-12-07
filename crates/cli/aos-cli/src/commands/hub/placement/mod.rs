//! Handles hub placement commands and their domain-specific request validation.

pub(super) mod equivalence;
pub(super) mod policy;

use crate::cli::{
    HubPlacementAddCmd, HubPlacementCmd, HubPlacementDrainCancelCmd, HubPlacementDrainCmd,
    HubPlacementEvictionCmd, HubPlacementPromoteCmd, HubPlacementPromotionCancelCmd,
    HubPlacementPromotionCmd, HubPlacementRemoveCmd, HubPlacementRepairCmd,
    HubPlacementReplicateCmd, HubPlacementScanCmd, HubPlacementUpdateCmd,
    HubPlacementWriteAuthorityCmd, HubPlacementWriteAuthorityRemoveCmd,
};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::{
    apply_topology_plan, topology_apply, topology_operation_apply, topology_plan, topology_read,
};
use crate::commands::hub::output::print_hub_json;
use crate::commands::hub::route::surface_message;
use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_hub_client::{HubSurfaceRef, Placement, hub_rpc as HubTopologyMethod, hub_types};

/// Renders one placement as a stable public JSON object.
fn placement_json(placement: &Placement) -> Result<serde_json::Value> {
    let spec = placement
        .spec
        .as_ref()
        .context("the hub returned a placement without desired spec")?;
    let observation = placement
        .observation
        .as_ref()
        .context("the hub returned a placement without observation")?;
    let status = placement
        .status
        .as_ref()
        .context("the hub returned a placement without status projection")?;
    let hash_range = spec.hash_range.as_ref().map(|range| {
        serde_json::json!({
            "start": range.start,
            "end": range.end,
        })
    });
    Ok(serde_json::json!({
        "name": placement.name,
        "binding_name": placement.binding_name,
        "prefix": placement.prefix,
        "spec": {
            "kind": spec.kind,
            "desired_state": spec.desired_state,
            "desired_read_enabled": spec.desired_read_enabled,
            "read_order": spec.read_order,
            "write_spec_version": spec.write_spec_version,
            "requires_conditional_writes": spec.requires_conditional_writes,
            "hash_range": hash_range,
        },
        "observation": {
            "state": observation.state,
            "completeness": observation.completeness,
            "observed_at": observation.observed_at,
            "observation_version": observation.observation_version,
            "mutable_publication_id": observation.mutable_publication_id,
            "pending_publication_id": observation.pending_publication_id,
            "watermark_resource_version": observation.watermark_resource_version,
        },
        "status": {
            "derived_role": status.derived_role,
            "desired_writer": status.desired_writer,
            "observed_writer": status.observed_writer,
            "promotion_pending": status.promotion_pending,
            "effective_read_enabled": status.effective_read_enabled,
            "effective_write_enabled": status.effective_write_enabled,
        },
        "created_at": placement.created_at,
        "updated_at": placement.updated_at,
        "resource_version": placement.resource_version,
    }))
}

/// Handles `aos hub placement …` inventory and lifecycle operations.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(in crate::commands::hub) async fn placement(
    printer: &Printer,
    command: &HubPlacementCmd,
) -> Result<()> {
    match command {
        HubPlacementCmd::List {
            access,
            surface,
            pagination,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            let surface: HubSurfaceRef = surface.parse()?;
            let response: hub_types::ListPlacementsResponse = client
                .call_topology(
                    HubTopologyMethod::ListPlacements,
                    &hub_types::ListPlacementsRequest {
                        surface: Some(surface.to_message()),
                        page_size: pagination.page_size.unwrap_or_default(),
                        page_token: pagination.page_token.clone().unwrap_or_default(),
                    },
                )
                .await?;
            let placements = response.placements;
            let placements_json = placements
                .iter()
                .map(placement_json)
                .collect::<Result<Vec<_>>>()?;
            if print_hub_json(
                printer,
                "placement_list",
                serde_json::json!({
                    "surface": surface.to_string(),
                    "placements": placements_json,
                    "next_page_token": response.next_page_token,
                }),
            ) {
                return Ok(());
            }
            if placements.is_empty() {
                printer.info(&format!("no placements on {surface}"));
                return Ok(());
            }
            printer.header(&format!("{} placement(s) on {surface}", placements.len()));
            for placement in &placements {
                let spec = placement
                    .spec
                    .as_ref()
                    .context("the hub returned a placement without desired spec")?;
                let observation = placement
                    .observation
                    .as_ref()
                    .context("the hub returned a placement without observation")?;
                let status = placement
                    .status
                    .as_ref()
                    .context("the hub returned a placement without status projection")?;
                printer.plain(&format!(
                    "  {}  [{} / {} / {} / {}]  {}:{}  read-order={}",
                    placement.name,
                    status.derived_role,
                    spec.kind,
                    observation.state,
                    observation.completeness,
                    placement.binding_name,
                    placement.prefix,
                    spec.read_order,
                ));
            }
            Ok(())
        }
        HubPlacementCmd::Show {
            access,
            surface,
            name,
        } => {
            let surface: HubSurfaceRef = surface.parse()?;
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            let response: hub_types::GetPlacementResponse = client
                .call_topology(
                    HubTopologyMethod::GetPlacement,
                    &hub_types::GetPlacementRequest {
                        surface: Some(surface.to_message()),
                        name: name.clone(),
                    },
                )
                .await?;
            let placement = response
                .placement
                .context("the Hub returned GetPlacement without a placement")?;
            if print_hub_json(
                printer,
                "placement_show",
                serde_json::json!({
                    "surface": surface.to_string(),
                    "placement": placement_json(&placement)?,
                }),
            ) {
                return Ok(());
            }
            printer.header(&format!("{} on {surface}", placement.name));
            printer.kv("binding", &placement.binding_name);
            printer.kv("prefix", &placement.prefix);
            let spec = placement
                .spec
                .as_ref()
                .context("the hub returned a placement without desired spec")?;
            let observation = placement
                .observation
                .as_ref()
                .context("the hub returned a placement without observation")?;
            let status = placement
                .status
                .as_ref()
                .context("the hub returned a placement without status projection")?;
            printer.kv("kind", &spec.kind);
            printer.kv("desired state", &spec.desired_state);
            printer.kv("observed state", &observation.state);
            printer.kv("completeness", &observation.completeness);
            printer.kv("derived role", &status.derived_role);
            printer.kv(
                "desired read enabled",
                &spec.desired_read_enabled.to_string(),
            );
            printer.kv(
                "effective read enabled",
                &status.effective_read_enabled.to_string(),
            );
            printer.kv(
                "effective write enabled",
                &status.effective_write_enabled.to_string(),
            );
            printer.kv("read order", &spec.read_order.to_string());
            printer.kv("created at", &placement.created_at.to_string());
            printer.kv("updated at", &placement.updated_at.to_string());
            printer.kv("resource version", &placement.resource_version);
            Ok(())
        }
        HubPlacementCmd::Presence {
            access,
            surface,
            object,
            pagination,
        } => {
            let client = hub_client(&access.hub, access.token.as_deref()).await?;
            topology_read::<_, hub_types::ListObjectPresenceResponse>(
                printer,
                &client,
                HubTopologyMethod::ListObjectPresence,
                &hub_types::ListObjectPresenceRequest {
                    surface: Some(surface_message(surface)?),
                    object_ref: object.clone(),
                    page_size: pagination.page_size.unwrap_or_default(),
                    page_token: pagination.page_token.clone().unwrap_or_default(),
                },
            )
            .await
        }
        HubPlacementCmd::Add { command } => match command {
            HubPlacementAddCmd::Plan(crate::cli::HubPlacementAddPlanArgs {
                request,
                surface,
                name,
                binding,
                prefix,
                kind,
                desired_state,
                read,
                read_order,
                hash_range,
                if_version,
            }) => {
                let surface: HubSurfaceRef = surface.parse()?;
                let hash_range = hash_range
                    .as_deref()
                    .map(|raw| {
                        let (start, end) = raw
                            .split_once('-')
                            .context("--hash-range must be <start>-<end>")?;
                        let start: u32 = start.parse()?;
                        let end: u32 = end.parse()?;
                        if start >= end || end > 65_536 {
                            anyhow::bail!("hash range must satisfy 0 <= start < end <= 65536");
                        }
                        Ok(hub_types::HashRangeV1 { start, end })
                    })
                    .transpose()?;
                if kind == "shard" && hash_range.is_none() {
                    anyhow::bail!("shard placements require a hash range");
                }
                if kind != "shard" && hash_range.is_some() {
                    anyhow::bail!("only shard placements accept a hash range");
                }
                if kind == "archive" && read.as_deref() == Some("enabled") {
                    anyhow::bail!("archive placements cannot enable reads");
                }
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanCreatePlacement,
                    &hub_types::PlanCreatePlacementRequest {
                        surface: Some(surface.to_message()),
                        name: name.clone(),
                        binding_id: binding.clone(),
                        prefix: prefix.clone(),
                        kind: kind.clone(),
                        desired_state: desired_state.clone(),
                        desired_read_enabled: Some(
                            read.as_deref()
                                .map(|value| value == "enabled")
                                .unwrap_or(kind != "archive"),
                        ),
                        read_order: Some(*read_order),
                        hash_range,
                        requires_conditional_writes: false,
                        idempotency_key: request.idempotency_key.clone(),
                        expected_resource_version: if_version.clone().unwrap_or_default(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubPlacementAddCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                topology_apply::<_, hub_types::PlacementResponse, _>(
                    printer,
                    &client,
                    HubTopologyMethod::CreatePlacement,
                    apply,
                    apply_topology_plan,
                )
                .await
            }
        },
        HubPlacementCmd::Update { command } => match command {
            HubPlacementUpdateCmd::Plan(crate::cli::HubPlacementUpdatePlanArgs {
                request,
                surface,
                name,
                desired_state,
                read,
                read_order,
                if_version,
            }) => {
                anyhow::ensure!(
                    !if_version.is_empty(),
                    "placement update requires a non-empty --if-version"
                );
                let surface: HubSurfaceRef = surface.parse()?;
                let mut update_mask = Vec::new();
                if desired_state.is_some() {
                    update_mask.push("desired_state".into());
                }
                if read.is_some() {
                    update_mask.push("desired_read_enabled".into());
                }
                if read_order.is_some() {
                    update_mask.push("read_order".into());
                }
                if update_mask.is_empty() {
                    anyhow::bail!("placement update requires at least one changed field");
                }
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanUpdatePlacement,
                    &hub_types::PlanUpdatePlacementRequest {
                        surface: Some(surface.to_message()),
                        name: name.clone(),
                        expected_resource_version: if_version.clone(),
                        desired_state: desired_state.clone().unwrap_or_default(),
                        desired_read_enabled: read.as_deref().map(|value| value == "enabled"),
                        read_order: *read_order,
                        update_mask,
                        idempotency_key: request.idempotency_key.clone(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubPlacementUpdateCmd::Apply(apply) => {
                let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
                topology_apply::<_, hub_types::PlacementResponse, _>(
                    printer,
                    &client,
                    HubTopologyMethod::UpdatePlacement,
                    apply,
                    apply_topology_plan,
                )
                .await
            }
        },
        HubPlacementCmd::Scan { command } => match command {
            HubPlacementScanCmd::Plan(crate::cli::HubPlacementScanPlanArgs {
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
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanScanPlacement,
                    &hub_types::PlanScanPlacementRequest {
                        surface: Some(surface.to_message()),
                        placement_name: name.clone(),
                        idempotency_key: request.idempotency_key.clone(),
                        expected_resource_version: if_version.clone(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubPlacementScanCmd::Apply(apply) => {
                let client =
                    hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref())
                        .await?;
                topology_operation_apply(printer, &client, HubTopologyMethod::ScanPlacement, apply)
                    .await
            }
        },
        HubPlacementCmd::Replicate { command } => match command {
            HubPlacementReplicateCmd::Plan(crate::cli::HubPlacementReplicatePlanArgs {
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
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanReplicatePlacement,
                    &hub_types::PlanReplicatePlacementRequest {
                        surface: Some(surface.to_message()),
                        source_placement_name: source.clone(),
                        destination_placement_name: destination.clone(),
                        idempotency_key: request.idempotency_key.clone(),
                        expected_resource_version: if_version.clone(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubPlacementReplicateCmd::Apply(apply) => {
                let client =
                    hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref())
                        .await?;
                topology_operation_apply(
                    printer,
                    &client,
                    HubTopologyMethod::ReplicatePlacement,
                    apply,
                )
                .await
            }
        },
        HubPlacementCmd::Repair { command } => match command {
            HubPlacementRepairCmd::Plan(crate::cli::HubPlacementRepairPlanArgs {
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
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanRepairPlacement,
                    &hub_types::PlanRepairPlacementRequest {
                        surface: Some(surface.to_message()),
                        placement_name: name.clone(),
                        source_placement_name: source.clone().unwrap_or_default(),
                        idempotency_key: request.idempotency_key.clone(),
                        expected_resource_version: if_version.clone(),
                    },
                    &request.idempotency_key,
                )
                .await
            }
            HubPlacementRepairCmd::Apply(apply) => {
                let client =
                    hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref())
                        .await?;
                topology_operation_apply(
                    printer,
                    &client,
                    HubTopologyMethod::RepairPlacement,
                    apply,
                )
                .await
            }
        },
        HubPlacementCmd::Promote { command } => match command {
            HubPlacementPromoteCmd::Plan(crate::cli::HubPlacementPromotePlanArgs {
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
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanPromotePlacement,
                    &hub_types::PlacementMutationRequest {
                        surface: Some(surface.to_message()),
                        placement_name: name.clone(),
                        expected_resource_version: Some(if_version.clone()),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                    &request.idempotency_key,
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
        },
        HubPlacementCmd::Promotion { command } => placement_promotion(printer, command).await,
        HubPlacementCmd::Drain { command } => placement_drain(printer, command).await,
        HubPlacementCmd::Remove { command } => match command {
            HubPlacementRemoveCmd::Plan(crate::cli::HubPlacementRemovePlanArgs {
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
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanDeletePlacement,
                    &hub_types::PlacementMutationRequest {
                        surface: Some(surface.to_message()),
                        placement_name: name.clone(),
                        expected_resource_version: Some(if_version.clone()),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                    &request.idempotency_key,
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
        },
        HubPlacementCmd::WriteAuthority { command } => match command {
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
                    topology_plan(
                        printer,
                        &client,
                        HubTopologyMethod::PlanRemoveWriteAuthority,
                        &hub_types::SurfaceMutationRequest {
                            surface: Some(surface.to_message()),
                            expected_resource_version: Some(if_version.clone()),
                            idempotency_key: request.idempotency_key.clone(),
                        },
                        &request.idempotency_key,
                    )
                    .await
                }
                HubPlacementWriteAuthorityRemoveCmd::Apply(apply) => {
                    let client =
                        hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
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
        },
        HubPlacementCmd::Eviction { command } => placement_eviction(printer, command).await,
    }
}

async fn placement_promotion(printer: &Printer, command: &HubPlacementPromotionCmd) -> Result<()> {
    let HubPlacementPromotionCmd::Cancel { command } = command;
    match command {
        HubPlacementPromotionCancelCmd::Plan(crate::cli::HubPlacementPromotionCancelPlanArgs {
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
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanCancelPlacementPromotion,
                &hub_types::SurfaceMutationRequest {
                    surface: Some(surface.to_message()),
                    expected_resource_version: Some(if_version.clone()),
                    idempotency_key: request.idempotency_key.clone(),
                },
                &request.idempotency_key,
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

async fn placement_drain(printer: &Printer, command: &HubPlacementDrainCmd) -> Result<()> {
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
            topology_plan(
                printer,
                &client,
                HubTopologyMethod::PlanDrainPlacement,
                &hub_types::PlacementMutationRequest {
                    surface: Some(surface.to_message()),
                    placement_name: name.clone(),
                    expected_resource_version: Some(if_version.clone()),
                    idempotency_key: request.idempotency_key.clone(),
                },
                &request.idempotency_key,
            )
            .await
        }
        HubPlacementDrainCmd::Apply(apply) => {
            let client =
                hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref()).await?;
            topology_operation_apply(printer, &client, HubTopologyMethod::DrainPlacement, apply)
                .await
        }
        HubPlacementDrainCmd::Cancel { command } => match command {
            HubPlacementDrainCancelCmd::Plan(crate::cli::HubPlacementDrainCancelPlanArgs {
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
                let client =
                    hub_client(&request.access.hub, request.access.token.as_deref()).await?;
                topology_plan(
                    printer,
                    &client,
                    HubTopologyMethod::PlanCancelPlacementDrain,
                    &hub_types::PlacementMutationRequest {
                        surface: Some(surface.to_message()),
                        placement_name: name.clone(),
                        expected_resource_version: Some(if_version.clone()),
                        idempotency_key: request.idempotency_key.clone(),
                    },
                    &request.idempotency_key,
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
        },
    }
}

async fn placement_eviction(printer: &Printer, command: &HubPlacementEvictionCmd) -> Result<()> {
    match command {
        HubPlacementEvictionCmd::Plan(crate::cli::HubPlacementEvictionPlanArgs {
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
                    idempotency_key: request.idempotency_key.clone(),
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

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use aos_hub_client::{HashRangeV1, PlacementObservation, PlacementSpec, PlacementStatus};

    #[test]
    fn placement_json_keeps_the_normalized_snake_case_contract() {
        let placement = Placement {
            name: "west".to_string(),
            binding_name: "origin".to_string(),
            prefix: "registry/west".to_string(),
            spec: Some(PlacementSpec {
                kind: "shard".to_string(),
                desired_state: "active".to_string(),
                desired_read_enabled: true,
                read_order: 20,
                write_spec_version: 3,
                requires_conditional_writes: true,
                hash_range: Some(HashRangeV1 {
                    start: 0,
                    end: 32_768,
                }),
            }),
            observation: Some(PlacementObservation {
                state: "ready".to_string(),
                completeness: "partial".to_string(),
                observed_at: 100,
                observation_version: "4".to_string(),
                mutable_publication_id: "pub-1".to_string(),
                pending_publication_id: "pub-2".to_string(),
                watermark_resource_version: "9".to_string(),
            }),
            status: Some(PlacementStatus {
                derived_role: "replica".to_string(),
                desired_writer: false,
                observed_writer: false,
                promotion_pending: false,
                effective_read_enabled: true,
                effective_write_enabled: false,
            }),
            created_at: 90,
            updated_at: 100,
            resource_version: "5".to_string(),
        };

        assert_eq!(
            placement_json(&placement).unwrap(),
            serde_json::json!({
                "name": "west",
                "binding_name": "origin",
                "prefix": "registry/west",
                "spec": {
                    "kind": "shard",
                    "desired_state": "active",
                    "desired_read_enabled": true,
                    "read_order": 20,
                    "write_spec_version": 3,
                    "requires_conditional_writes": true,
                    "hash_range": { "start": 0, "end": 32768 },
                },
                "observation": {
                    "state": "ready",
                    "completeness": "partial",
                    "observed_at": 100,
                    "observation_version": "4",
                    "mutable_publication_id": "pub-1",
                    "pending_publication_id": "pub-2",
                    "watermark_resource_version": "9",
                },
                "status": {
                    "derived_role": "replica",
                    "desired_writer": false,
                    "observed_writer": false,
                    "promotion_pending": false,
                    "effective_read_enabled": true,
                    "effective_write_enabled": false,
                },
                "created_at": 90,
                "updated_at": 100,
                "resource_version": "5",
            })
        );
    }
}
