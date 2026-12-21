//! Stopping new container uploads while a registry is prepared for deletion.

use aos_hub_api as pb;
use maud::{Html, html};

use super::view_href;
use crate::service::RpcError;
use crate::web::console::manage::action::{Action, Change, Confirmed, Meta, Receipt, Review, Risk};
use crate::web::console::manage::cx::{Cx, with_query};
use crate::web::console::manage::form::Form;
use crate::web::console::manage::problem::{ActionError, PageError, sentence};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// The versions that freezing and unfreezing are checked against.
struct Current {
    registry_version: String,
    /// Version of the freeze, when one is in place.
    freeze_version: Option<String>,
    /// What has to go before the service accepts a freeze.
    obstacles: Vec<&'static str>,
}

/// Reads the current freeze. The service can only look one up by the plan
/// that created it, which nobody has at hand.
async fn load(cx: &Cx) -> Result<Current, PageError> {
    let registry = cx.registry().await?;
    let record = cx
        .deps
        .db
        .registry_by_slug(cx.registry_slug()?)
        .await
        .map_err(RpcError::internal)?
        .ok_or(PageError::NotFound)?;
    let readiness = cx
        .deps
        .db
        .registry_deletion_readiness(record.id, aos_hub_model::clock::now_unix_secs())
        .await
        .map_err(RpcError::internal)?
        .ok_or(PageError::NotFound)?;
    let left = &readiness.blockers;
    Ok(Current {
        obstacles: obstacles(&[
            (
                left.repositories > 0,
                "Delete the container repositories first. Turn off container access, then clean up everything.",
            ),
            (
                left.catalog_objects > 0,
                "Image files are still recorded. Clean up everything and wait for it to finish.",
            ),
            (
                left.staged_container_objects > 0,
                "Discard the staged releases that hold container images.",
            ),
            (
                left.active_sessions > 0,
                "Wait for open container uploads to finish or expire.",
            ),
            (
                left.applying_gc_runs > 0 || left.pending_gc_actions > 0,
                "Wait for the running cleanup to finish.",
            ),
            (
                left.active_untracked_repairs > 0,
                "Wait for stray files to be deleted.",
            ),
        ]),
        registry_version: registry.resource_version,
        freeze_version: readiness
            .fence
            .map(|fence| fence.resource_version.to_string()),
    })
}

/// Keeps the advice for every condition that holds.
fn obstacles(conditions: &[(bool, &'static str)]) -> Vec<&'static str> {
    conditions
        .iter()
        .filter(|(holds, _)| *holds)
        .map(|(_, advice)| *advice)
        .collect()
}

/// Shows whether uploads are frozen.
pub(super) async fn section(cx: &Cx) -> Result<Html, PageError> {
    let current = load(cx).await?;
    let frozen = current.freeze_version.is_some();
    let plan = cx.query.get("freeze");
    Ok(html! {
        details.technical open[frozen || !plan.is_empty()] {
            summary { "Freeze uploads before deleting the registry" }
            p {
                "Once every image is gone, a freeze keeps new ones from arriving while the Hub proves that storage is empty. "
                "Deleting the registry does this by itself, so freeze by hand only to check storage beforehand."
            }
            @if frozen {
                (ui::note(Tone::Warn, "Uploads are frozen", html! {
                    p { "Nobody can push or publish images to this registry." }
                    (ui::button_secondary("Allow uploads again", &cx.action_href("container-unfreeze")))
                }))
            } @else {
                (ui::button_secondary("Freeze uploads", &cx.action_href("container-freeze")))
            }
            @if !plan.is_empty() { (progress(cx, plan).await?) }
            p { a href=(cx.page_href("danger")) { "See everything that has to happen before deletion" } }
        }
    })
}

async fn load_plan(cx: &Cx, plan_id: &str) -> Result<pb::ContainerRegistryPurgeFence, RpcError> {
    cx.svc
        .get_container_registry_purge_fence(
            cx.auth(),
            pb::GetContainerRegistryPurgeFenceRequest {
                plan_id: plan_id.to_string(),
            },
        )
        .await?
        .fence
        .ok_or_else(|| RpcError::not_found("upload freeze"))
}

async fn progress(cx: &Cx, plan_id: &str) -> Result<Html, PageError> {
    let fence = load_plan(cx, plan_id).await?;
    let blockers = fence.blockers.clone().unwrap_or_default();
    let remaining = [
        ("Repositories", blockers.repositories),
        ("Recorded image files", blockers.catalog_objects),
        ("Open uploads", blockers.active_sessions),
        ("Cleanup work", blockers.gc_work),
        ("Files in storage", blockers.tracked_provider_objects),
        (
            "Stray files in storage",
            blockers.untracked_provider_objects,
        ),
        (
            "Storage locations to check again",
            blockers.stale_or_missing_inventories,
        ),
        ("Image snapshots", blockers.snapshot_references),
    ];
    let left: Vec<_> = remaining
        .iter()
        .filter(|(_, amount)| *amount > 0)
        .map(|(label, amount)| vec![html! { (label) }, html! { (amount) }])
        .collect();
    let body = html! {
        (ui::facts(&[
            ("Freeze", html! {
                @match fence.fence_state.as_str() {
                    "collecting" => { "In place" }
                    "aborted" => { "Lifted" }
                    _ => { (ui::status(&fence.fence_state)) }
                }
            }),
            ("Storage checked since", html! { @if fence.post_fence_inventory_ready { "Yes" } @else { "Not yet" } }),
        ]))
        (ui::table("What's left", &["Left to remove", "Amount"], &left, html! { p { "Nothing is left to remove." } }))
        @if !fence.last_error.is_empty() { p { (sentence(&fence.last_error)) } }
    };
    Ok(ui::live(
        "freeze-status",
        fence.fence_state == "collecting" && !fence.post_fence_inventory_ready,
        body,
    ))
}

async fn plan_change(
    cx: &Cx,
    action: pb::ContainerRegistryPurgeFenceAction,
    version: String,
    key: &str,
) -> Result<pb::TopologyPlanResponse, PageError> {
    Ok(cx
        .svc
        .plan_container_registry_purge_fence(
            cx.auth(),
            pb::PlanContainerRegistryPurgeFenceRequest {
                registry: cx.registry_slug()?.to_string(),
                action: action as i32,
                expected_resource_version: version,
                idempotency_key: key.to_string(),
            },
        )
        .await?)
}

async fn apply_change(cx: &Cx, confirmed: &Confirmed) -> Result<(), RpcError> {
    // The apply call names the version of the stored plan itself.
    let plan = load_plan(cx, &confirmed.plan_id).await?;
    cx.svc
        .apply_container_registry_purge_fence(
            cx.auth(),
            pb::ApplyContainerRegistryPurgeFenceRequest {
                plan_id: confirmed.plan_id.clone(),
                idempotency_key: confirmed.idempotency_key.clone(),
                confirmation_hash: confirmed.confirmation_hash.clone(),
                expected_resource_version: plan.plan_resource_version,
            },
        )
        .await?;
    Ok(())
}

/// Stops new container uploads.
pub(super) struct Freeze;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Freeze {
    fn meta(&self) -> Meta {
        Meta {
            key: "container-freeze",
            permission: "registry.configure",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        Ok(Form::new(
            "Freeze container uploads",
            view_href(cx, "cleanup"),
        ))
    }

    async fn plan(&self, cx: &Cx, _values: &Values, key: &str) -> Result<Review, ActionError> {
        let summary = "stop all container uploads to this registry.";
        let current = load(cx).await?;
        if current.freeze_version.is_some() {
            return Ok(Review::direct(summary).blocker("Uploads are already frozen."));
        }
        if !current.obstacles.is_empty() {
            return Ok(current
                .obstacles
                .into_iter()
                .fold(Review::direct(summary), Review::blocker));
        }
        let response = plan_change(
            cx,
            pb::ContainerRegistryPurgeFenceAction::Begin,
            current.registry_version,
            key,
        )
        .await?;
        let mut review = Review::planned(response, summary)?
            .changes([Change::update("Container uploads", "Allowed", "Frozen")])
            .consequence(
                "Pushing and publishing images fails for everyone until you allow it again.",
            )
            .consequence("No images are deleted.")
            .confirm("Freeze uploads");
        review.warnings.clear();
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_change(cx, confirmed)
            .await
            .map_err(|error| match error {
                // An image can arrive between the review and this step. The
                // service then reports the failed database statement.
                RpcError::FailedPrecondition(_) => RpcError::FailedPrecondition(
                    "Something in this registry changed, or an image arrived in the meantime. Review it again."
                        .into(),
                ),
                other => other,
            })?;
        Ok(Receipt::done(
            "Uploads are frozen",
            with_query(
                &cx.page_href("containers"),
                &[("view", "cleanup"), ("freeze", &confirmed.plan_id)],
            ),
        ))
    }
}

/// Allows container uploads again.
pub(super) struct Unfreeze;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for Unfreeze {
    fn meta(&self) -> Meta {
        Meta {
            key: "container-unfreeze",
            permission: "registry.configure",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        Ok(Form::new(
            "Allow container uploads",
            view_href(cx, "cleanup"),
        ))
    }

    async fn plan(&self, cx: &Cx, _values: &Values, key: &str) -> Result<Review, ActionError> {
        let summary = "allow container uploads to this registry again.";
        let Some(version) = load(cx).await?.freeze_version else {
            return Ok(Review::direct(summary).blocker("Uploads aren't frozen."));
        };
        let response = plan_change(
            cx,
            pb::ContainerRegistryPurgeFenceAction::Abort,
            version,
            key,
        )
        .await?;
        let mut review = Review::planned(response, summary)?
            .changes([Change::update("Container uploads", "Frozen", "Allowed")])
            .consequence("People can push and publish images right away.")
            .consequence("If you delete the registry later, its storage has to be checked again.")
            .confirm("Allow uploads");
        review.warnings.clear();
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply_change(cx, confirmed).await?;
        Ok(Receipt::done(
            "Uploads are allowed again",
            view_href(cx, "cleanup"),
        ))
    }
}
