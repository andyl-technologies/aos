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
use crate::web::console::manage::form::{Field, Form, Step};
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
        let (registries, caches) = futures_util::future::join(
            shared::registries(cx, &organization.slug),
            shared::caches(cx, &organization.authorization_scope_key),
        )
        .await;
        Ok(Self {
            registries: registries?
                .into_iter()
                .map(|registry| registry.slug)
                .collect(),
            caches: caches?.into_iter().map(|cache| cache.slug).collect(),
        })
    }

    fn is_empty(&self) -> bool {
        self.registries.is_empty() && self.caches.is_empty()
    }

    fn impact(&self) -> String {
        format!(
            "Immediately disables {} and {}; client downloads will fail.",
            counted(self.registries.len(), "registry", "registries"),
            counted(self.caches.len(), "cache", "caches"),
        )
    }
}

const PURGE_NOTICE: &str =
    "Irreversible. Data is purged after 30 days; slug stays reserved until then.";

/// Renders the organization danger zone.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let organization = cx.organization().await?;
    let contents = Contents::load(cx, &organization).await?;
    let body = ui::section_with(
        "Delete organization",
        ui::button_danger(
            "Delete organization",
            &cx.action_href("organization-delete"),
        ),
        html! {
            (ui::facts(&[
                ("Organization", html! { code { (organization.slug) } }),
                ("Registries", html! { (contents.registries.len()) }),
                ("Binary caches", html! { (contents.caches.len()) }),
            ]))
            ul {
                @if !contents.is_empty() {
                    li { (contents.impact()) }
                }
                li { "Revokes access for all members, tokens, and service accounts immediately." }
                li { (PURGE_NOTICE) }
            }
        },
    );
    Ok(Page::new("Danger zone", body))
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
        let contents = Contents::load(cx, &organization).await?;
        Ok(Form::new("Delete organization", cx.page_href("danger"))
            .step(
                Step::new("")
                    .aside(html! {
                        (ui::facts(&[
                            ("Organization", html! { code { (organization.slug) } }),
                            ("Registries", html! { (contents.registries.len()) }),
                            ("Binary caches", html! { (contents.caches.len()) }),
                        ]))
                        ul {
                            li { (contents.impact()) }
                            li { (PURGE_NOTICE) }
                        }
                    })
                    .field(Field::hidden("version", organization.resource_version)),
            )
            .submit("Delete organization"))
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
            format!("delete organization {}.", organization.slug),
        )?
        .change(Change::remove("Organization", &organization.slug))
        .consequence(contents.impact())
        .consequence("Revokes access for all members, tokens, and service accounts immediately.")
        .consequence(PURGE_NOTICE)
        .consequence("Files in external storage buckets are not deleted.")
        .confirm("Delete organization")
        .type_to_confirm(&organization.slug);
        review.warnings.clear();
        if !contents.is_empty() {
            review = review.warning(contents.impact());
        }
        for (label, slugs) in [
            ("Registries", &contents.registries),
            ("Binary caches", &contents.caches),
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
                "Organization offline",
                html! { p { (PURGE_NOTICE) } },
            )),
        )
    }
}
