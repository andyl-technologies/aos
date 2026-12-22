//! Connecting storage while creating a registry or cache.
//!
//! The service creates a resource and its first storage placement as two
//! separate changes. Asking for both in one form, then making the second only
//! after the first succeeds, spares people a resource that exists but can hold
//! nothing. If the second change fails, the new resource stays and the outcome
//! says how to finish.

use aos_hub_api as pb;
use maud::{Html, html};

use crate::service::RpcError;
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::form::{Choice, Field};
use crate::web::console::manage::problem::{PageError, sentence};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Name of the first placement, which later becomes the one that accepts writes.
const FIRST_PLACEMENT: &str = "primary";

/// Lists storage this organization owns or has been given.
pub(super) async fn available(
    cx: &Cx,
    owner_scope_key: &str,
) -> Result<Vec<pb::Binding>, RpcError> {
    if !cx.allows("binding.read") {
        return Ok(Vec::new());
    }
    collect(|page_token| async move {
        cx.svc
            .list_bindings_v1(
                cx.auth(),
                pb::ListBindingsRequest {
                    owner_scope_key: owner_scope_key.to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                    include_granted: true,
                },
            )
            .await
            .map(|page| (page.bindings, page.next_page_token))
    })
    .await
}

/// Returns a binding's display name.
pub(super) fn name(binding: &pb::Binding) -> &str {
    binding
        .spec
        .as_ref()
        .map_or(binding.stable_id.as_str(), |spec| spec.name.as_str())
}

fn describe(binding: &pb::Binding) -> String {
    use pb::binding_spec::Provider;

    let kind = match binding
        .spec
        .as_ref()
        .and_then(|spec| spec.provider.as_ref())
    {
        Some(Provider::LocalFilesystem(_)) => "Local disk",
        Some(Provider::S3(_)) => "S3",
        Some(Provider::R2(_) | Provider::DeploymentR2(_)) => "Cloudflare R2",
        None => "Storage",
    };
    let health = match binding.health.as_ref().map(|health| health.state.as_str()) {
        Some("valid" | "ready" | "healthy") => "Ready",
        Some("invalid" | "failed" | "unhealthy" | "error") => "Failed",
        _ => "Unchecked",
    };
    format!("{kind} · {health}")
}

/// Builds the storage selector for a single-page resource creation form.
pub(super) async fn field(cx: &Cx) -> Result<Field, PageError> {
    let bindings = available(cx, &cx.scope_key().await?).await?;
    if bindings.is_empty() || !cx.allows("placement.manage") {
        return Ok(Field::hidden("binding", ""));
    }

    let default = bindings
        .first()
        .map(|binding| binding.stable_id.clone())
        .unwrap_or_default();
    let mut choices: Vec<Choice> = bindings
        .iter()
        .map(|binding| Choice::new(&binding.stable_id, name(binding)).about(describe(binding)))
        .collect();
    choices.push(Choice::new("later", "Configure later"));
    Ok(Field::select("binding", "Storage", choices)
        .value(default)
        .required())
}

/// Finds the binding the draft selects, or `None` for "decide later".
pub(super) async fn selected(cx: &Cx, values: &Values) -> Result<Option<pb::Binding>, PageError> {
    let choice = values.get("binding");
    if matches!(choice, "" | "later") {
        return Ok(None);
    }
    Ok(available(cx, &cx.scope_key().await?)
        .await?
        .into_iter()
        .find(|binding| binding.stable_id == choice))
}

/// Connects the chosen storage to a resource that was just created.
///
/// `key` is derived from the creation's own idempotency key, so repeating the
/// whole apply never adds a second placement.
async fn attach(
    cx: &Cx,
    target: pb::surface_ref::Target,
    prefix: &str,
    binding_id: &str,
    key: &str,
) -> Result<(), RpcError> {
    let key = format!("{key}-storage");
    let plan = cx
        .svc
        .plan_create_placement(
            cx.auth(),
            pb::PlanCreatePlacementRequest {
                surface: Some(pb::SurfaceRef {
                    target: Some(target),
                }),
                name: FIRST_PLACEMENT.to_string(),
                binding_id: binding_id.to_string(),
                prefix: prefix.to_string(),
                kind: "complete".to_string(),
                desired_state: "active".to_string(),
                desired_read_enabled: Some(true),
                read_order: Some(0),
                hash_range: None,
                requires_conditional_writes: false,
                idempotency_key: key.clone(),
                expected_resource_version: String::new(),
            },
        )
        .await?
        .plan
        .ok_or_else(|| RpcError::Unavailable("the Hub omitted the storage plan".into()))?;
    cx.svc
        .apply_create_placement(
            cx.auth(),
            pb::ApplyTopologyPlanRequest {
                plan_id: plan.plan_id,
                idempotency_key: key,
                confirmation_hash: plan.confirmation_hash,
            },
        )
        .await?;
    Ok(())
}

/// Connects storage if the draft asked for it, and reports how that went.
///
/// Failure is an outcome rather than an error: the resource already exists, so
/// failing the whole change would misreport what happened.
pub(super) async fn finish(
    cx: &Cx,
    values: &Values,
    target: pb::surface_ref::Target,
    prefix: &str,
    key: &str,
) -> Html {
    let binding = values.get("binding");
    if matches!(binding, "" | "later") {
        return ui::note(
            Tone::Warn,
            "Storage not connected",
            html! { p { "Connect storage before publishing or uploading." } },
        );
    }
    match attach(cx, target, prefix, binding, key).await {
        Ok(()) => ui::note(
            Tone::Good,
            "Storage connected",
            html! { p { "Verification running. Promote it to primary once ready." } },
        ),
        Err(error) => ui::note(
            Tone::Bad,
            "Storage connection failed",
            html! {
                p { "Resource created. Connect storage from Replicas." }
                p.notice-detail { (sentence(error.message())) }
            },
        ),
    }
}
