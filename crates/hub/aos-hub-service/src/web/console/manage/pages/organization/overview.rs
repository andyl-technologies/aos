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
    let registries = shared::registries(cx, &organization.slug).await?;
    let caches = shared::caches(cx, &organization.authorization_scope_key).await?;
    let projects = shared::projects(cx, &organization.slug).await?;
    let can_create = cx.allows("registry.configure");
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
        @if registries.is_empty() && can_create {
            (ui::note(Tone::Quiet, "Set up your first registry", html! {
                p { "A registry is where you publish packages and releases. The checklist shows each step and remembers what's done." }
                p { (ui::button("Start setup", &cx.page_href("setup"))) }
            }))
        }
        @for registry in &failing {
            (ui::note(Tone::Bad, &format!("{} has a problem", registry.slug), html! {
                p { (sentence(&registry.index_error)) }
                p { a href=(shared::registry_href(&registry.slug, "overview")) { "Open the registry" } }
            }))
        }
        (ui::section_with("About", "", rename, ui::facts(&[
            ("Name", html! { (organization.display_name) }),
            ("Address", html! { code { (organization.slug) } " " span.dim { "Permanent. It appears in every link and command." } }),
            ("Created", ui::time(organization.created_at)),
        ])))
        (ui::section("Contents", "", ui::facts(&[
            ("Registries", html! { a href=(cx.page_href("registries")) { (counted(registries.len(), "registry", "registries")) } }),
            ("Binary caches", html! { a href=(cx.page_href("caches")) { (counted(caches.len(), "cache", "caches")) } }),
            ("Projects", html! { a href=(cx.page_href("projects")) { (counted(projects.len(), "project", "projects")) } }),
        ])))
    };
    let title = if organization.display_name.is_empty() {
        organization.slug
    } else {
        organization.display_name
    };
    Ok(Page::new(title, body).action_if(
        can_create && !registries.is_empty(),
        ui::button_secondary("Setup checklist", &cx.page_href("setup")),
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
        Ok(Form::new("Rename the organization", cx.page_href("overview"))
            .intro(format!(
                "Only the name people see changes. The address “{}” stays the same, so links and commands keep working.",
                organization.slug
            ))
            .field(
                Field::text("display_name", "Name")
                    .value(organization.display_name)
                    .required()
                    .rule(Rule::MaxLength(NAME_LIMIT)),
            )
            .field(Field::hidden("version", organization.resource_version))
            .submit("Save name"))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let organization = cx.organization().await?;
        let name = values.get("display_name");
        let response = cx
            .svc
            .plan_update_organization(
                cx.auth(),
                pb::PlanUpdateOrganizationRequest {
                    slug: organization.slug,
                    display_name: name.to_string(),
                    expected_resource_version: values.get("version").to_string(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        Ok(
            Review::planned(response, format!("rename the organization to “{name}”."))?
                .changes([Change::update("Name", organization.display_name, name)])
                .confirm("Save name"),
        )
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
