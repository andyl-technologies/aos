//! Deleting a registry.

use aos_hub_api as pb;
use maud::{Html, html};
use serde::Deserialize;

use super::super::Page;
use super::readiness;
use crate::registry_delete_controller::readiness_message;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError, sentence};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Shows what deletion needs, or the progress of a running deletion.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let operation = cx.query.get("operation");
    if !operation.is_empty() {
        return Ok(Page::new(
            "Deleting registry",
            progress(cx, operation).await?,
        ));
    }

    let readiness = load_readiness(cx).await?;
    let blocked = readiness.verdict == "blocked";
    let body = html! {
        @if readiness.purge_fence_held {
            (ui::note(Tone::Busy, "Publishing paused", html! {
                p { "Registry is preparing for deletion. " a href=(cx.page_href("operations")) { "Operations" } }
            }))
        }
        (ui::section_with(
            "Blockers",
            html! { @if blocked { (ui::button_secondary("Re-check", &cx.here_with(&[]))) } },
            html! {
                (readiness::blockers_table(cx, &readiness))
                p.dim { "Requires empty storage; re-verified during deletion." }
            },
        ))
        (ui::section_with(
            "Delete registry",
            html! { @if !blocked { (ui::button_danger("Delete registry", &cx.action_href("registry-delete"))) } },
            html! {
                p.dim { "Permanently removes slug, settings, grants, and publish history." }
            },
        ))
    };
    Ok(Page::new("Delete registry", body))
}

/// Reads readiness without recording a deletion plan.
///
/// The service reports readiness only together with a new plan, which would
/// leave an unused plan behind every time someone opens this page.
async fn load_readiness(cx: &Cx) -> Result<pb::RegistryDeletionReadiness, PageError> {
    let registry = cx
        .deps
        .db
        .registry_by_slug(cx.registry_slug()?)
        .await
        .map_err(RpcError::internal)?
        .ok_or(PageError::NotFound)?;
    let readiness = cx
        .deps
        .db
        .registry_deletion_readiness(registry.id, aos_hub_model::clock::now_unix_secs())
        .await
        .map_err(RpcError::internal)?
        .ok_or(PageError::NotFound)?;
    Ok(readiness_message(&readiness))
}

/// Detail the deletion controller records while it works.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Progress {
    message: String,
    readiness: Option<pb::RegistryDeletionReadiness>,
}

async fn progress(cx: &Cx, operation: &str) -> Result<Html, PageError> {
    let detail = cx
        .svc
        .get_operation(
            cx.auth(),
            pb::GetOperationRequest {
                operation_id: operation.to_string(),
            },
        )
        .await?
        .operation
        .unwrap_or_default();
    let state = detail
        .operation
        .map(|operation| operation.state)
        .unwrap_or_default();
    let active = matches!(state.as_str(), "pending" | "running");
    let progress: Progress = serde_json::from_str(&detail.detail_json).unwrap_or_default();
    let content = html! {
        (ui::facts(&[
            ("Status", ui::status(&state)),
            ("Stage", html! { @if progress.message.is_empty() { "Queued" } @else { (sentence(&progress.message)) } }),
            ("Updated", ui::time(detail.updated_at)),
        ]))
        @if !detail.error.is_empty() {
            (ui::note(Tone::Bad, "Deletion failed", html! {
                p { (sentence(&detail.error)) }
                p { a href=(cx.here_with(&[])) { "View blockers" } }
            }))
        }
        @if let Some(readiness) = &progress.readiness {
            (ui::section("Blockers", readiness::blockers_table(cx, readiness)))
        }
    };
    Ok(html! {
        (ui::live("deletion", active, content))
        @if active { p.dim { "Page disappears on completion; check organization registries." } }
        (ui::button_secondary("Registries", &format!("/-/org/{}/registries", cx.org_slug()?)))
    })
}

/// Deletes the registry in the background.
pub(super) struct DeleteRegistry;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for DeleteRegistry {
    fn meta(&self) -> Meta {
        Meta {
            key: "registry-delete",
            permission: "registry.configure",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let registry = cx.registry().await?;
        Ok(Form::new("Delete registry", cx.page_href("danger"))
            .field(Field::hidden("version", registry.resource_version)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let registry = cx.registry().await?;
        let response = cx
            .svc
            .plan_delete_registry(
                cx.auth(),
                pb::PlanDeleteTopologyResourceRequest {
                    stable_id: registry.stable_id.clone(),
                    expected_resource_version: Some(values.get("version").to_string()),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let readiness = response.readiness.unwrap_or_default();
        let blocking = readiness::blocking_titles(&readiness);

        let mut review = Review::planned(
            pb::TopologyPlanResponse {
                plan: response.plan,
            },
            format!("permanently delete {}.", registry.slug),
        )?
        .change(Change::remove("Registry", format!("/{}", registry.slug)))
        .consequence("Disables client downloads and updates immediately.")
        .consequence("Permanently removes slug, settings, grants, and publish history.")
        .consequence("Requires empty storage; re-verified during deletion.")
        .confirm("Delete registry")
        .type_to_confirm(registry.slug.clone());
        // The service's warnings restate the blockers and consequences.
        review.warnings.clear();
        for reason in &blocking {
            review = review.blocker(reason.clone());
        }
        Ok(if blocking.is_empty() {
            review
        } else {
            review.illustration(ui::section(
                "Blockers",
                readiness::blockers_table(cx, &readiness),
            ))
        })
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let response = cx
            .svc
            .apply_delete_registry(
                cx.auth(),
                confirm!(confirmed, ApplyDeleteTopologyResourceRequest),
            )
            .await?;
        let operation = response.operation.unwrap_or_default().operation_id;
        let progress = crate::web::console::manage::cx::with_query(
            &cx.page_href("danger"),
            &[("operation", &operation)],
        );
        Ok(Receipt::done("Deletion started", progress))
    }
}
