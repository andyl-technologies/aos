//! Handles hub cache mutation helpers for reviewed plan/apply RPCs.

use crate::cli::{HubReviewedApplyArgs, HubReviewedPlanArgs};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::mutation::{topology_apply, topology_plan};
use crate::commands::hub::output::HubCliResponse;
use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_hub_client::{HubRpc, hub_types};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Plans one cache control-plane mutation.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn plan_cache_mutation<PlanReq>(
    printer: &Printer,
    request: &HubReviewedPlanArgs,
    plan_method: impl HubRpc<Request = PlanReq, Response = hub_types::TopologyPlanResponse>,
    plan_request: &PlanReq,
) -> Result<()>
where
    PlanReq: Serialize + DeserializeOwned,
{
    let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
    let idempotency_key = request.resolved_idempotency_key();
    topology_plan(
        printer,
        &client,
        plan_method,
        plan_request,
        &idempotency_key,
    )
    .await
}

/// Applies one reviewed cache plan with sealed confirmation.
///
/// # Errors
///
/// Returns an error if confirmation, credential resolution, or a hub API call fails.
pub(super) async fn apply_cache_mutation<Resp>(
    printer: &Printer,
    apply: &HubReviewedApplyArgs,
    apply_method: impl HubRpc<Request = hub_types::ApplyCachePlanRequest, Response = Resp>,
) -> Result<()>
where
    Resp: DeserializeOwned + Serialize + HubCliResponse,
{
    let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
    topology_apply::<_, Resp, _>(
        printer,
        &client,
        apply_method,
        apply,
        |plan_id, idempotency_key, confirmation_hash| hub_types::ApplyCachePlanRequest {
            plan_id: plan_id.into(),
            confirmation_hash: confirmation_hash.into(),
            idempotency_key: idempotency_key.into(),
        },
    )
    .await
}
