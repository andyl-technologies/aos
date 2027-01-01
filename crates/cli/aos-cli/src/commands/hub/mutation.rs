//! Executes reviewed plan/apply protocols and shared topology lifecycle mutations.

use std::path::Path;

use crate::cli::{
    HubAccessArgs, HubReviewedApplyArgs, HubReviewedOperationApplyArgs, HubReviewedPlanArgs,
    ReviewedCmd,
};
use crate::commands::hub::client::hub_client;
use crate::commands::hub::input::parse_generation_ref;
use crate::commands::hub::operation::print_or_wait_operation;
use crate::commands::hub::output::{
    HubCliResponse, print_hub_json, print_topology_message, topology_message_kind,
};
use crate::commands::hub::pins::read_pin_resolutions_file;
use anyhow::{Context as _, Result};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_hub_client::{HubClient, HubRpc, hub_types};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Connects a Hub client and invokes [`topology_read`].
pub(super) async fn run_read<Req, Resp>(
    printer: &Printer,
    access: &HubAccessArgs,
    method: impl HubRpc<Request = Req, Response = Resp>,
    request: &Req,
) -> Result<()>
where
    Req: Serialize,
    Resp: DeserializeOwned + Serialize + HubCliResponse,
{
    let client = hub_client(&access.hub, access.token.as_deref()).await?;
    topology_read(printer, &client, method, request).await
}

/// Connects a Hub client and invokes [`topology_plan`].
pub(super) async fn run_plan<PlanReq>(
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

/// Reviewed plan-application envelopes sharing `(plan_id, idempotency_key, confirmation_hash)`.
pub(super) trait ReviewedApplyEnvelope: Serialize {
    /// Constructs the apply envelope from sealed plan confirmation material.
    fn from_reviewed(plan_id: &str, idempotency_key: &str, confirmation_hash: &str) -> Self;
}

macro_rules! impl_reviewed_apply_envelope {
    ($($ty:ident),* $(,)?) => {
        $(
            impl ReviewedApplyEnvelope for hub_types::$ty {
                fn from_reviewed(
                    plan_id: &str,
                    idempotency_key: &str,
                    confirmation_hash: &str,
                ) -> Self {
                    Self {
                        plan_id: plan_id.into(),
                        confirmation_hash: confirmation_hash.into(),
                        idempotency_key: idempotency_key.into(),
                    }
                }
            }
        )*
    };
}

impl_reviewed_apply_envelope!(
    ApplyBinaryCacheMutationRequest,
    ApplyBindingCredentialRequest,
    ApplyBindingMutationRequest,
    ApplyCachePlanRequest,
    ApplyConsumerScopeGrantRequest,
    ApplyContainerMutationRequest,
    ApplyDeleteTopologyResourceRequest,
    ApplyDeliveryDestinationRequest,
    ApplyDomainConfigurationRequest,
    ApplyDomainMutationRequest,
    ApplyEndpointGenerationRequest,
    ApplyEndpointMutationRequest,
    ApplyGatewayMutationRequest,
    ApplyNetworkPolicyLifecycleRequest,
    ApplyNetworkPolicyMutationRequest,
    ApplyNetworkPolicyRevisionRequest,
    ApplyOrganizationMutationRequest,
    ApplyProjectMutationRequest,
    ApplyRegistryMutationRequest,
    ApplyRouteAdvertisementRequest,
    ApplyRouteMutationRequest,
    ApplySetTopologyDefaultsRequest,
    ApplyTopologyPlanRequest,
    ApplyWebhookMutationRequest,
);

/// Connects a Hub client and applies a reviewed plan whose request implements
/// [`ReviewedApplyEnvelope`].
pub(super) async fn run_apply<ApplyReq, Resp>(
    printer: &Printer,
    apply: &HubReviewedApplyArgs,
    apply_method: impl HubRpc<Request = ApplyReq, Response = Resp>,
) -> Result<()>
where
    ApplyReq: ReviewedApplyEnvelope,
    Resp: DeserializeOwned + Serialize + HubCliResponse,
{
    let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
    topology_apply(
        printer,
        &client,
        apply_method,
        apply,
        ApplyReq::from_reviewed,
    )
    .await
}

/// Connects a Hub client and invokes [`topology_operation_apply`].
pub(super) async fn run_operation_apply(
    printer: &Printer,
    apply: &HubReviewedOperationApplyArgs,
    apply_method: impl HubRpc<
        Request = hub_types::ApplyTopologyPlanRequest,
        Response = hub_types::OperationResponse,
    >,
) -> Result<()> {
    let client = hub_client(&apply.apply.access.hub, apply.apply.access.token.as_deref()).await?;
    topology_operation_apply(printer, &client, apply_method, apply).await
}

/// Executes a [`ReviewedCmd`] (plan or sealed apply) using [`run_plan`] and [`run_apply`].
pub(super) async fn run_planned_mutation<P, PlanReq, ApplyReq, Resp>(
    printer: &Printer,
    command: &ReviewedCmd<P>,
    plan_method: impl HubRpc<Request = PlanReq, Response = hub_types::TopologyPlanResponse>,
    apply_method: impl HubRpc<Request = ApplyReq, Response = Resp>,
    build_plan: impl FnOnce(&P) -> Result<(&HubReviewedPlanArgs, PlanReq)>,
) -> Result<()>
where
    P: clap::Args,
    PlanReq: Serialize + DeserializeOwned,
    ApplyReq: ReviewedApplyEnvelope,
    Resp: DeserializeOwned + Serialize + HubCliResponse,
{
    match command {
        ReviewedCmd::Plan(args) => {
            let (request, plan_req) = build_plan(args)?;
            run_plan(printer, request, plan_method, &plan_req).await
        }
        ReviewedCmd::Apply(apply) => run_apply(printer, apply, apply_method).await,
    }
}

/// Builds the reviewed topology-plan application request.
pub(super) fn apply_topology_plan(
    plan_id: &str,
    idempotency_key: &str,
    confirmation_hash: &str,
) -> hub_types::ApplyTopologyPlanRequest {
    hub_types::ApplyTopologyPlanRequest::from_reviewed(plan_id, idempotency_key, confirmation_hash)
}

/// Builds the reviewed registry-plan application request.
pub(super) fn apply_registry_plan(
    plan_id: &str,
    idempotency_key: &str,
    confirmation_hash: &str,
) -> hub_types::ApplyRegistryMutationRequest {
    hub_types::ApplyRegistryMutationRequest::from_reviewed(
        plan_id,
        idempotency_key,
        confirmation_hash,
    )
}

/// Calls and prints one read-only topology RPC.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(in crate::commands) async fn topology_read<Req, Resp>(
    printer: &Printer,
    client: &HubClient,
    method: impl HubRpc<Request = Req, Response = Resp>,
    request: &Req,
) -> Result<()>
where
    Req: Serialize,
    Resp: DeserializeOwned + Serialize + HubCliResponse,
{
    let response: Resp = client.call_topology(method, request).await?;
    print_topology_message(printer, &response)
}

/// Executes one reviewed plan RPC with a caller-supplied idempotency key.
///
/// # Errors
///
/// Returns an error if request serialization or the Hub RPC fails, or if the
/// response omits the immutable plan payload.
pub(in crate::commands) async fn topology_plan<PlanReq>(
    printer: &Printer,
    client: &HubClient,
    plan_method: impl HubRpc<Request = PlanReq, Response = hub_types::TopologyPlanResponse>,
    plan_request: &PlanReq,
    idempotency_key: &str,
) -> Result<()>
where
    PlanReq: Serialize + DeserializeOwned,
{
    let mut plan_value = serde_json::to_value(plan_request)?;
    let plan_object = plan_value
        .as_object_mut()
        .context("Hub plan request must serialize as an object")?;
    plan_object.insert(
        "idempotencyKey".to_string(),
        serde_json::Value::String(idempotency_key.to_string()),
    );
    let plan_request: PlanReq = serde_json::from_value(plan_value)?;
    let planned: hub_types::TopologyPlanResponse =
        client.call_topology(plan_method, &plan_request).await?;
    let _plan = planned
        .plan
        .as_ref()
        .context("the Hub returned a topology plan response without a plan")?;
    print_topology_message(printer, &planned)
}

/// Applies one exact previously reviewed plan with sealed confirmation.
///
/// # Errors
///
/// Returns an error if interactive confirmation fails or the Hub rejects the apply.
pub(in crate::commands) async fn topology_apply<ApplyReq, Resp, BuildApply>(
    printer: &Printer,
    client: &HubClient,
    apply_method: impl HubRpc<Request = ApplyReq, Response = Resp>,
    apply: &HubReviewedApplyArgs,
    build_apply: BuildApply,
) -> Result<()>
where
    ApplyReq: Serialize,
    Resp: DeserializeOwned + Serialize + HubCliResponse,
    BuildApply: Fn(&str, &str, &str) -> ApplyReq,
{
    if !confirm_destructive(apply.yes, "reviewed Hub plan application")? {
        printer.info("plan application cancelled");
        return Ok(());
    }
    let idempotency_key = apply.resolved_idempotency_key();
    let response: Resp = client
        .call_topology(
            apply_method,
            &build_apply(&apply.plan_id, &idempotency_key, &apply.confirm_hash),
        )
        .await?;
    if printer.mode() == OutputMode::Json {
        let value = serde_json::json!({
            "plan_id": apply.plan_id,
            "applied": true,
            "result": serde_json::to_value(response)?,
        });
        print_hub_json(printer, topology_message_kind::<Resp>(), value);
        return Ok(());
    }
    print_topology_message(printer, &response)
}

/// Applies one reviewed plan that starts a long-running Hub operation and
/// optionally follows it to completion.
///
/// # Errors
///
/// Returns an error if confirmation, the apply RPC, or operation watching fails.
pub(super) async fn topology_operation_apply(
    printer: &Printer,
    client: &HubClient,
    apply_method: impl HubRpc<
        Request = hub_types::ApplyTopologyPlanRequest,
        Response = hub_types::OperationResponse,
    >,
    apply: &HubReviewedOperationApplyArgs,
) -> Result<()> {
    if !confirm_destructive(apply.apply.yes, "reviewed Hub plan application")? {
        printer.info("plan application cancelled");
        return Ok(());
    }
    let response = client
        .call_topology(
            apply_method,
            &hub_types::ApplyTopologyPlanRequest {
                plan_id: apply.apply.plan_id.clone(),
                confirmation_hash: apply.apply.confirm_hash.clone(),
                idempotency_key: apply.apply.resolved_idempotency_key(),
            },
        )
        .await?;
    print_or_wait_operation(printer, client, &response, &apply.operation).await
}

/// Creates a fresh idempotency key for a hub mutation.
pub(crate) fn new_idempotency_key() -> String {
    format!("aos-cli-{:032x}", rand::random::<u128>())
}

/// Derives a deterministic idempotency key for applying a sealed plan when the
/// operator omits `--idempotency-key`, so retrying the same apply is idempotent.
pub(crate) fn deterministic_apply_idempotency_key(plan_id: &str, confirm_hash: &str) -> String {
    use sha2::{Digest as _, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"aos-cli-apply-v1\0");
    hasher.update(plan_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(confirm_hash.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("aos-cli-apply-{}", &digest[..32])
}

/// Preserves an explicit identity or generates a typed stable identity.
pub(super) fn topology_stable_id(explicit: Option<&str>, kind: &str) -> String {
    explicit
        .map(str::to_string)
        .unwrap_or_else(|| format!("{kind}:{:032x}", rand::random::<u128>()))
}

/// Requests confirmation unless the caller supplied the affirmative CLI flag.
///
/// # Errors
///
/// Returns an error if confirmation requires a terminal or terminal I/O fails.
pub(in crate::commands) fn confirm_destructive(yes: bool, action: &str) -> Result<bool> {
    use std::io::{IsTerminal as _, Write as _};

    if yes {
        return Ok(true);
    }
    if !std::io::stdin().is_terminal() {
        anyhow::bail!("{action} requires confirmation on a terminal or --yes");
    }
    let mut stderr = std::io::stderr().lock();
    write!(stderr, "Confirm {action}? [y/N] ")?;
    stderr.flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// Parameters for planning a topology resource consumer-scope grant or revocation.
pub(super) struct ConsumerScopeMutationPlan<'a> {
    pub(super) request: &'a HubReviewedPlanArgs,
    pub(super) resource_kind: &'a str,
    pub(super) resource_id: &'a str,
    pub(super) resource_generation: i64,
    pub(super) consumer_scope: &'a str,
    pub(super) if_version: Option<&'a str>,
    pub(super) pin_resolution_file: Option<&'a Path>,
}

/// Plans a change to a topology resource consumer scope.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn plan_consumer_scope_mutation(
    printer: &Printer,
    plan: ConsumerScopeMutationPlan<'_>,
    plan_method: impl HubRpc<
        Request = hub_types::PlanConsumerScopeGrantRequest,
        Response = hub_types::TopologyPlanResponse,
    >,
) -> Result<()> {
    let client = hub_client(
        &plan.request.access.hub,
        plan.request.access.token.as_deref(),
    )
    .await?;
    let idempotency_key = plan.request.resolved_idempotency_key();
    topology_plan(
        printer,
        &client,
        plan_method,
        &hub_types::PlanConsumerScopeGrantRequest {
            resource_kind: plan.resource_kind.into(),
            resource_stable_id: plan.resource_id.into(),
            resource_generation: plan.resource_generation,
            consumer_scope_key: plan.consumer_scope.into(),
            expected_resource_version: plan.if_version.unwrap_or_default().into(),
            idempotency_key: idempotency_key.clone(),
            pin_resolutions: read_pin_resolutions_file(plan.pin_resolution_file)?,
        },
        &idempotency_key,
    )
    .await
}

/// Applies a reviewed consumer-scope grant or revocation plan.
///
/// # Errors
///
/// Returns an error if confirmation, credential resolution, or the Hub RPC fails.
pub(super) async fn apply_consumer_scope_mutation(
    printer: &Printer,
    apply: &HubReviewedApplyArgs,
    apply_method: impl HubRpc<
        Request = hub_types::ApplyConsumerScopeGrantRequest,
        Response = hub_types::ConsumerScopeGrantResponse,
    >,
) -> Result<()> {
    let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
    topology_apply(
        printer,
        &client,
        apply_method,
        apply,
        |plan_id, idempotency_key, confirmation_hash| hub_types::ApplyConsumerScopeGrantRequest {
            plan_id: plan_id.into(),
            idempotency_key: idempotency_key.into(),
            confirmation_hash: confirmation_hash.into(),
        },
    )
    .await
}

/// Plans deletion of a versioned topology resource.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn plan_delete_topology_resource(
    printer: &Printer,
    request: &HubReviewedPlanArgs,
    stable_id: &str,
    if_version: &str,
    plan_method: impl HubRpc<
        Request = hub_types::PlanDeleteTopologyResourceRequest,
        Response = hub_types::TopologyPlanResponse,
    >,
) -> Result<()> {
    anyhow::ensure!(
        !if_version.is_empty(),
        "topology resource deletion requires a non-empty --if-version"
    );
    let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
    let idempotency_key = request.resolved_idempotency_key();
    topology_plan(
        printer,
        &client,
        plan_method,
        &hub_types::PlanDeleteTopologyResourceRequest {
            stable_id: stable_id.into(),
            expected_resource_version: Some(if_version.into()),
            idempotency_key: idempotency_key.clone(),
        },
        &idempotency_key,
    )
    .await
}

/// Applies a reviewed deletion plan for a versioned topology resource.
///
/// # Errors
///
/// Returns an error if confirmation, credential resolution, or the Hub RPC fails.
pub(super) async fn apply_delete_topology_resource(
    printer: &Printer,
    apply: &HubReviewedApplyArgs,
    apply_method: impl HubRpc<
        Request = hub_types::ApplyDeleteTopologyResourceRequest,
        Response = hub_types::DeleteTopologyResourceResponse,
    >,
) -> Result<()> {
    let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
    topology_apply(
        printer,
        &client,
        apply_method,
        apply,
        |plan_id, idempotency_key, confirmation_hash| {
            hub_types::ApplyDeleteTopologyResourceRequest {
                plan_id: plan_id.into(),
                idempotency_key: idempotency_key.into(),
                confirmation_hash: confirmation_hash.into(),
            }
        },
    )
    .await
}

/// Parameters for planning a network-policy boundary revision lifecycle transition.
pub(super) struct BoundaryLifecycleMutationPlan<'a> {
    pub(super) request: &'a HubReviewedPlanArgs,
    pub(super) boundary_revision: &'a str,
    pub(super) activation_mode: &'a str,
    pub(super) default_for_new_plans: bool,
    pub(super) if_version: Option<&'a str>,
    pub(super) pin_resolution_file: Option<&'a Path>,
}

/// Plans a boundary resource lifecycle transition.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn plan_boundary_lifecycle_mutation(
    printer: &Printer,
    plan: BoundaryLifecycleMutationPlan<'_>,
    plan_method: impl HubRpc<
        Request = hub_types::PlanNetworkPolicyLifecycleRequest,
        Response = hub_types::TopologyPlanResponse,
    >,
) -> Result<()> {
    let (boundary_id, revision) =
        parse_generation_ref(plan.boundary_revision, "network policy revision")?;
    let client = hub_client(
        &plan.request.access.hub,
        plan.request.access.token.as_deref(),
    )
    .await?;
    let idempotency_key = plan.request.resolved_idempotency_key();
    topology_plan(
        printer,
        &client,
        plan_method,
        &hub_types::PlanNetworkPolicyLifecycleRequest {
            boundary_id,
            revision,
            activation_mode: plan.activation_mode.into(),
            default_for_new_plans: plan.default_for_new_plans,
            expected_resource_version: plan.if_version.unwrap_or_default().into(),
            idempotency_key: idempotency_key.clone(),
            pin_resolutions: read_pin_resolutions_file(plan.pin_resolution_file)?,
        },
        &idempotency_key,
    )
    .await
}

/// Applies a reviewed boundary lifecycle transition plan.
///
/// # Errors
///
/// Returns an error if confirmation, credential resolution, or the Hub RPC fails.
pub(super) async fn apply_boundary_lifecycle_mutation(
    printer: &Printer,
    apply: &HubReviewedApplyArgs,
    apply_method: impl HubRpc<
        Request = hub_types::ApplyNetworkPolicyLifecycleRequest,
        Response = hub_types::NetworkPolicyRevisionResponse,
    >,
) -> Result<()> {
    let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
    topology_apply(
        printer,
        &client,
        apply_method,
        apply,
        |plan_id, idempotency_key, confirmation_hash| {
            hub_types::ApplyNetworkPolicyLifecycleRequest {
                plan_id: plan_id.into(),
                idempotency_key: idempotency_key.into(),
                confirmation_hash: confirmation_hash.into(),
            }
        },
    )
    .await
}

/// Plans a topology resource enable/disable state transition.
///
/// # Errors
///
/// Returns an error if request validation, credential resolution, or a hub API call fails.
pub(super) async fn plan_topology_state_mutation(
    printer: &Printer,
    request: &HubReviewedPlanArgs,
    stable_id: &str,
    if_version: &str,
    plan_method: impl HubRpc<
        Request = hub_types::PlanDeleteTopologyResourceRequest,
        Response = hub_types::TopologyPlanResponse,
    >,
) -> Result<()> {
    anyhow::ensure!(
        !if_version.is_empty(),
        "topology state mutation requires a non-empty --if-version"
    );
    let client = hub_client(&request.access.hub, request.access.token.as_deref()).await?;
    let idempotency_key = request.resolved_idempotency_key();
    topology_plan(
        printer,
        &client,
        plan_method,
        &hub_types::PlanDeleteTopologyResourceRequest {
            stable_id: stable_id.into(),
            expected_resource_version: Some(if_version.into()),
            idempotency_key: idempotency_key.clone(),
        },
        &idempotency_key,
    )
    .await
}

/// Applies a reviewed topology resource enable/disable state transition.
///
/// # Errors
///
/// Returns an error if confirmation, credential resolution, or the Hub RPC fails.
pub(super) async fn apply_topology_state_mutation<Resp>(
    printer: &Printer,
    apply: &HubReviewedApplyArgs,
    apply_method: impl HubRpc<Request = hub_types::ApplyDeleteTopologyResourceRequest, Response = Resp>,
) -> Result<()>
where
    Resp: DeserializeOwned + Serialize + HubCliResponse,
{
    let client = hub_client(&apply.access.hub, apply.access.token.as_deref()).await?;
    topology_apply(
        printer,
        &client,
        apply_method,
        apply,
        |plan_id, idempotency_key, confirmation_hash| {
            hub_types::ApplyDeleteTopologyResourceRequest {
                plan_id: plan_id.into(),
                idempotency_key: idempotency_key.into(),
                confirmation_hash: confirmation_hash.into(),
            }
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topology_stable_ids_preserve_overrides_and_generate_typed_ids() {
        assert_eq!(
            topology_stable_id(Some("endpoint:operator-chosen"), "delivery-endpoint"),
            "endpoint:operator-chosen"
        );

        let generated = topology_stable_id(None, "delivery-endpoint");
        let suffix = generated
            .strip_prefix("delivery-endpoint:")
            .expect("generated endpoint identity has its resource prefix");
        assert_eq!(suffix.len(), 32);
        assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }

    #[test]
    fn deterministic_apply_idempotency_key_is_stable_for_same_plan_and_distinct_across_plans() {
        let first = deterministic_apply_idempotency_key("plan-1", "sha256:abc");
        let retry = deterministic_apply_idempotency_key("plan-1", "sha256:abc");
        let other = deterministic_apply_idempotency_key("plan-2", "sha256:abc");
        assert_eq!(first, retry);
        assert_ne!(first, other);
        assert!(first.starts_with("aos-cli-apply-"));
        assert!(first.len() <= 120);
    }
}
