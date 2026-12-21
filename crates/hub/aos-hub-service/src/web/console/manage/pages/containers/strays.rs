//! Files in container storage that the Hub has no record of.

use aos_hub_api as pb;
use maud::{Html, html};

use super::{size, view_href};
use crate::service::RpcError;
use crate::web::console::manage::action::{Action, Change, Confirmed, Meta, Receipt, Review, Risk};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE};
use crate::web::console::manage::form::{Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError, sentence};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Lists stray files, and the outcome of a deletion when one is selected.
pub(super) async fn section(cx: &Cx) -> Result<Html, PageError> {
    let page = cx.query.get("strays");
    let result = cx
        .svc
        .list_container_untracked_inventory(
            cx.auth(),
            pb::ListContainerUntrackedInventoryRequest {
                registry: cx.registry_slug()?.to_string(),
                page_size: PAGE_SIZE,
                page_token: page.to_string(),
            },
        )
        .await;
    let body = match result {
        Ok(response) => table(cx, &response, page),
        // Without a complete inventory there is no trustworthy list. That
        // must not hide the rest of the page.
        Err(RpcError::FailedPrecondition(message)) => ui::note(
            Tone::Quiet,
            "The list isn't available yet",
            html! {
                p { "The Hub needs a recent, complete inventory of every storage location first. Run one on the storage page." }
                details.technical { summary { "Exact report" } p { (sentence(&message)) } }
            },
        ),
        Err(error) => return Err(error.into()),
    };
    let repair = cx.query.get("repair");
    Ok(ui::section(
        "Stray files",
        "Files in container storage that the Hub has no record of, such as leftovers of interrupted uploads. A normal cleanup doesn't touch them.",
        html! {
            @if !repair.is_empty() { (outcome(cx, repair).await?) }
            (body)
        },
    ))
}

fn table(cx: &Cx, response: &pb::ListContainerUntrackedInventoryResponse, page: &str) -> Html {
    let rows: Vec<_> = response
        .objects
        .iter()
        .map(|object| {
            let delete = cx.action_href_with(
                "container-stray-delete",
                &[
                    ("location", &object.placement_id.to_string()),
                    ("name", &object.placement_name),
                    ("inventory", &object.inventory_generation_id),
                    ("file", &object.object_key),
                    ("size", &object.byte_size.to_string()),
                    ("version", &response.inventory_epoch),
                ],
            );
            vec![
                html! {
                    code { (object.object_key) }
                    details.technical {
                        summary { "Exact file" }
                        (ui::facts(&[
                            ("Digest", ui::hash(&object.object_digest)),
                            ("Hash seen in storage", ui::hash(&object.observed_hash)),
                            ("ETag", html! { code { (object.strong_etag) } }),
                            ("Storage settings revision", html! { (object.binding_write_revision) }),
                            ("Credential generation", html! { (object.delete_credential_generation) }),
                        ]))
                    }
                },
                html! { (object.placement_name) },
                html! { (size(object.byte_size)) },
                html! { (ui::time(object.inventory_observed_at)) },
                html! { a href=(delete) { "Delete" span.sr-only { " " (object.object_key) } } },
            ]
        })
        .collect();
    let first = (!page.is_empty()).then(|| cx.here_with(&[("view", "cleanup")]));
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[("view", "cleanup"), ("strays", &response.next_page_token)]));
    html! {
        (ui::table("Stray files", &["File", "Storage location", "Size", "Last seen", "Actions"], &rows,
            html! { p.dim { "The latest inventory found none." } }))
        (ui::pager(first.as_deref(), next.as_deref()))
    }
}

async fn load(cx: &Cx, plan_id: &str) -> Result<pb::ContainerUntrackedRepair, RpcError> {
    cx.svc
        .get_container_untracked_repair(
            cx.auth(),
            pb::GetContainerUntrackedRepairRequest {
                plan_id: plan_id.to_string(),
            },
        )
        .await?
        .repair
        .ok_or_else(|| RpcError::not_found("stray file deletion"))
}

/// Shows how a requested deletion is going.
async fn outcome(cx: &Cx, plan_id: &str) -> Result<Html, PageError> {
    let repair = load(cx, plan_id).await?;
    let finished = repair.finished_at > 0;
    let body = html! {
        (ui::facts(&[
            ("File", html! { code { (repair.object_key) } }),
            ("Status", ui::status(&repair.state)),
            ("Finished", ui::time(repair.finished_at)),
        ]))
        @if !repair.last_error.is_empty() { p { (sentence(&repair.last_error)) } }
        @if let Some(evidence) = &repair.evidence {
            details.technical {
                summary { "Proof of deletion" }
                (ui::facts(&[
                    ("Outcome", html! { (ui::humanize(&evidence.outcome)) }),
                    ("Storage request", html! { code { (evidence.provider_request_id) } }),
                    ("Checked ETag", html! { code { (evidence.conditional_etag) } }),
                    ("Confirmed", ui::time(evidence.confirmed_at)),
                ]))
            }
        }
        @if finished { p.dim { "The file stays in the list below until the next inventory." } }
    };
    Ok(ui::live("stray-deletion", !finished, body))
}

/// Deletes one stray file, if it's still exactly the file that was listed.
pub(super) struct DeleteStray;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for DeleteStray {
    fn meta(&self) -> Meta {
        Meta {
            key: "container-stray-delete",
            permission: "registry.configure",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        if values.get("file").is_empty() {
            return Err(PageError::NotFound);
        }
        Ok(Form::new("Delete a stray file", view_href(cx, "cleanup"))
            .field(Field::hidden("location", values.get("location")))
            .field(Field::hidden("name", values.get("name")))
            .field(Field::hidden("inventory", values.get("inventory")))
            .field(Field::hidden("file", values.raw("file")))
            .field(Field::hidden("size", values.get("size")))
            .field(Field::hidden("version", values.get("version"))))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let placement_id = values
            .integer("location")
            .ok_or(ActionError::Page(PageError::NotFound))?;
        let response = cx
            .svc
            .plan_repair_container_untracked_object(
                cx.auth(),
                pb::PlanRepairContainerUntrackedObjectRequest {
                    registry: cx.registry_slug()?.to_string(),
                    placement_id,
                    inventory_generation_id: values.get("inventory").to_string(),
                    object_key: values.raw("file").to_string(),
                    expected_resource_version: values.get("version").to_string(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let bytes = values
            .integer("size")
            .and_then(|bytes| u64::try_from(bytes).ok())
            .unwrap_or_default();
        let mut review = Review::planned(response, "delete a file that the Hub has no record of.")?
            .change(Change::remove("File", values.raw("file")))
            .change(Change::remove("Size", size(bytes)))
            .change(Change::remove("Stored in", values.get("name")))
            .consequence("This can't be undone.")
            .consequence("No image in the Hub uses this file. If another program put it there, that program loses it.")
            .consequence("If the file changed since the last inventory, the Hub leaves it alone.")
            .confirm("Delete file");
        review.warnings.clear();
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        // The apply call names the version of the stored plan itself.
        let repair = load(cx, &confirmed.plan_id).await?;
        cx.svc
            .repair_container_untracked_object(
                cx.auth(),
                pb::RepairContainerUntrackedObjectRequest {
                    plan_id: confirmed.plan_id.clone(),
                    idempotency_key: confirmed.idempotency_key.clone(),
                    confirmation_hash: confirmed.confirmation_hash.clone(),
                    expected_resource_version: repair.resource_version,
                },
            )
            .await?;
        Ok(Receipt::done(
            "Deletion started",
            crate::web::console::manage::cx::with_query(
                &cx.page_href("containers"),
                &[("view", "cleanup"), ("repair", &confirmed.plan_id)],
            ),
        ))
    }
}
