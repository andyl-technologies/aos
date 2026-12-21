//! Deleting an organization.

use aos_hub_api as pb;
use maud::html;

use super::super::Page;
use super::shared::{self, counted};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Everything that stops working when the organization is deleted.
struct Contents {
    registries: Vec<String>,
    caches: Vec<String>,
}

impl Contents {
    async fn load(cx: &Cx, organization: &pb::Organization) -> Result<Self, PageError> {
        Ok(Self {
            registries: shared::registries(cx, &organization.slug)
                .await?
                .into_iter()
                .map(|registry| registry.slug)
                .collect(),
            caches: shared::caches(cx, &organization.authorization_scope_key)
                .await?
                .into_iter()
                .map(|cache| cache.slug)
                .collect(),
        })
    }

    fn is_empty(&self) -> bool {
        self.registries.is_empty() && self.caches.is_empty()
    }
}

/// Explains what deletion does before offering it.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let organization = cx.organization().await?;
    let contents = Contents::load(cx, &organization).await?;
    let body = html! {
        (ui::section_with(
            "Delete this organization",
            "Everything in it stops working at once.",
            ui::button_danger("Delete organization", &cx.action_href("organization-delete")),
            html! {
                @if contents.is_empty() {
                    p { "It has no registries or caches." }
                } @else {
                    p {
                        "It contains "
                        (counted(contents.registries.len(), "registry", "registries")) " and "
                        (counted(contents.caches.len(), "cache", "caches"))
                        ". Machines that use them will no longer get updates or downloads."
                    }
                }
                ul {
                    li { "Nobody can sign in to it, publish to it, or download from it any more." }
                    li { "Its data is erased 30 days later. There is no button to undo this." }
                    li { "Its address can't be used for a new organization during that time." }
                }
            },
        ))
        (ui::section("Something smaller?", "", html! {
            ul {
                li { "To stop one registry or cache, delete it from its own settings." }
                @if cx.allows("members.manage") {
                    li { "To remove someone, open " a href=(cx.page_href("members")) { "Members" } "." }
                    li { "To change only the name people see, " a href=(cx.action_href("organization-rename")) { "rename the organization" } "." }
                }
            }
        }))
    };
    Ok(Page::new("Delete organization", body))
}

/// Deletes the organization and everything in it.
pub(super) struct DeleteOrganization;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for DeleteOrganization {
    fn meta(&self) -> Meta {
        Meta {
            key: "organization-delete",
            permission: "iam.admin",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let organization = cx.organization().await?;
        Ok(Form::new("Delete organization", cx.page_href("danger"))
            .field(Field::hidden("version", organization.resource_version)))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let organization = cx.organization().await?;
        let contents = Contents::load(cx, &organization).await?;
        let response = cx
            .svc
            .plan_delete_organization(
                cx.auth(),
                pb::PlanDeleteOrganizationRequest {
                    slug: organization.slug.clone(),
                    expected_resource_version: values.get("version").to_string(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let mut review = Review::planned(
            response,
            format!("delete {} and everything in it.", organization.display_name),
        )?
        .change(Change::remove("Organization", &organization.slug))
        .consequence("Every member loses access immediately, including you.")
        .consequence("All access tokens and service accounts of the organization stop working.")
        .consequence("Its data is erased after 30 days. You can't undo this yourself.")
        .consequence(
            "Files in your own storage buckets may remain. Remove them there if you need them gone.",
        )
        .confirm("Delete organization")
        .type_to_confirm(&organization.slug);
        // The service's warnings repeat the consequences above in its own terms.
        review.warnings.clear();
        if !contents.is_empty() {
            review = review.warning(format!(
                "{} and {} go offline at once. Machines that use them stop getting updates.",
                counted(contents.registries.len(), "registry", "registries"),
                counted(contents.caches.len(), "cache", "caches"),
            ));
        }
        for (label, slugs) in [
            ("Registries", &contents.registries),
            ("Caches", &contents.caches),
        ] {
            if !slugs.is_empty() {
                review = review.change(Change::remove(label, slugs.join("\n")));
            }
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_delete_organization(
                cx.auth(),
                confirm!(confirmed, ApplyOrganizationMutationRequest),
            )
            .await?;
        Ok(
            Receipt::done("Organization deleted", "/-/orgs").page(ui::note(
                Tone::Good,
                "The organization is offline",
                html! { p { "Nobody can use it any more. Its data is erased in 30 days." } },
            )),
        )
    }
}
