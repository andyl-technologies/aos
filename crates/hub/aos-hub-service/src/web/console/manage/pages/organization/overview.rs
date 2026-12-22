//! Organization overview and its display name.

use aos_hub_api as pb;
use maud::html;

use super::super::Page;
use super::shared::{self, counted};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Field, Form, Rule};
use crate::web::console::manage::problem::{ActionError, PageError, sentence};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Longest display name offered; longer ones break page headings.
pub(in super::super) const NAME_LIMIT: usize = 120;

/// Renders what the organization contains and what needs attention.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let organization = cx.organization().await?;
    let (registries, caches, projects) = futures_util::future::join3(
        shared::registries(cx, &organization.slug),
        shared::caches(cx, &organization.authorization_scope_key),
        shared::projects(cx, &organization.slug),
    )
    .await;
    let (registries, caches, projects) = (registries?, caches?, projects?);
    let can_create = cx.allows("registry.configure");
    let setup_incomplete = registries.is_empty()
        || registries
            .iter()
            .any(|registry| registry.last_indexed_commit.is_empty());
    let failing: Vec<_> = registries
        .iter()
        .filter(|registry| registry.index_state == "failed")
        .collect();

    let rename = html! {
        @if cx.allows("members.manage") {
            (ui::button_secondary("Rename", &cx.action_href("organization-rename")))
        }
    };
    let body = html! {
        @for registry in &failing {
            (ui::note(Tone::Bad, &format!("{} index failed", registry.slug), html! {
                p { (sentence(&registry.index_error)) }
                p { a href=(shared::registry_href(&registry.slug, "overview")) { "Open registry" } }
            }))
        }
        (ui::section("Contents", ui::facts(&[
            ("Registries", html! { a href=(cx.page_href("registries")) { (counted(registries.len(), "registry", "registries")) } }),
            ("Binary caches", html! { a href=(cx.page_href("caches")) { (counted(caches.len(), "cache", "caches")) } }),
            ("Projects", html! { a href=(cx.page_href("projects")) { (counted(projects.len(), "project", "projects")) } }),
        ])))
        (ui::section_with("About", rename, ui::facts(&[
            ("Display name", html! { (organization.display_name) }),
            ("Slug", html! { code { (organization.slug) } }),
            ("Created", ui::time(organization.created_at)),
        ])))
    };
    let title = if organization.display_name.is_empty() {
        organization.slug
    } else {
        organization.display_name
    };
    Ok(Page::new(title, body)
        .action_if(
            can_create && setup_incomplete,
            ui::button_secondary("Setup", &cx.page_href("setup")),
        )
        .action_if(
            can_create,
            ui::button("Create registry", &cx.action_href("registry-create")),
        ))
}

/// Changes the organization's display name.
pub(super) struct RenameOrganization;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RenameOrganization {
    fn meta(&self) -> Meta {
        Meta {
            key: "organization-rename",
            permission: "members.manage",
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let organization = cx.organization().await?;
        Ok(Form::new("Rename organization", cx.page_href("overview"))
            .field(
                Field::text("display_name", "Display name")
                    .value(organization.display_name)
                    .required()
                    .rule(Rule::MaxLength(NAME_LIMIT)),
            )
            .field(Field::hidden("version", organization.resource_version))
            .submit("Save"))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let organization = cx.organization().await?;
        let name = values.get("display_name");
        let response = cx
            .svc
            .plan_update_organization(
                cx.auth(),
                pb::PlanUpdateOrganizationRequest {
                    slug: organization.slug.clone(),
                    display_name: name.to_string(),
                    expected_resource_version: values.get("version").to_string(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        Ok(Review::planned(
            response,
            format!("rename {} to “{name}”.", organization.slug),
        )?
        .changes([Change::update(
            "Display name",
            organization.display_name,
            name,
        )])
        .confirm("Save"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_update_organization(
                cx.auth(),
                confirm!(confirmed, ApplyOrganizationMutationRequest),
            )
            .await?;
        Ok(Receipt::done(
            "Organization renamed",
            cx.page_href("overview"),
        ))
    }
}
