//! Inventories of organizations and caches, and creating an organization.

use aos_hub_api as pb;
use aos_hub_model::domain::iam;
use aos_hub_ui::ConsoleScope;
use maud::html;

use super::Page;
use super::organization::{caches, overview, shared};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE};
use crate::web::console::manage::form::{Errors, Field, Form, Rule};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui;
use crate::web::console::manage::values::Values;

/// Guided changes in this group.
pub(crate) static ACTIONS: &[&dyn Action] = &[&CreateOrganization];

/// Where organizations are created, from any scope.
const CREATE_HREF: &str = "/-/orgs/actions/organization-create";

/// Longest address offered; it also has to fit in host names.
const ADDRESS_LIMIT: usize = 63;

/// Renders the selected page.
///
/// # Errors
///
/// Returns not-found, permission, or service failures.
pub(crate) async fn page(cx: &Cx) -> Result<Page, PageError> {
    match (&cx.route.scope, cx.route.page.key) {
        (ConsoleScope::Caches, _) => cache_inventory(cx).await,
        (_, "new") => Ok(shared::start_page(
            "Create an organization",
            "An organization holds your registries, caches, and team.",
            &[
                "You become its owner and can invite others.",
                "Decide on a short name. It becomes a permanent part of every address.",
            ],
            "Create organization",
            CREATE_HREF,
        )),
        _ => inventory(cx).await,
    }
}

async fn inventory(cx: &Cx) -> Result<Page, PageError> {
    let response = cx
        .svc
        .list_organizations(
            cx.auth(),
            pb::ListOrganizationsRequest {
                page_size: PAGE_SIZE,
                page_token: cx.query.get("page").to_string(),
            },
        )
        .await?;
    let create = ui::button("Create organization", CREATE_HREF);
    let rows: Vec<_> = response
        .organizations
        .iter()
        .map(|organization| {
            let name = if organization.display_name.is_empty() {
                &organization.slug
            } else {
                &organization.display_name
            };
            vec![
                html! {
                    a href=(format!("/-/org/{}", organization.slug)) { (name) }
                    small { code { (organization.slug) } }
                },
                html! { (ui::time(organization.created_at)) },
            ]
        })
        .collect();
    let table = ui::table(
        "Organizations",
        &["Organization", "Created"],
        &rows,
        ui::empty(
            "You're not in an organization yet",
            "Create one to publish packages with your team, or ask a colleague for an invitation to theirs.",
            Some(create.clone()),
        ),
    );
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[("page", &response.next_page_token)]));
    let first = cx.query.contains("page").then(|| cx.here_with(&[]));
    Ok(Page::new(
        "Organizations",
        html! {
            (ui::filterable("organizations", rows.len(), table))
            (ui::pager(first.as_deref(), next.as_deref()))
        },
    )
    .lead("An organization holds registries, caches, and the people who manage them.")
    .action_if(!rows.is_empty(), create))
}

async fn cache_inventory(cx: &Cx) -> Result<Page, PageError> {
    // An empty owner asks for every cache the viewer can see.
    let response = cx
        .svc
        .list_binary_caches(
            cx.auth(),
            pb::ListBinaryCachesRequest {
                owner_scope_key: String::new(),
                page_size: PAGE_SIZE,
                page_token: cx.query.get("page").to_string(),
            },
        )
        .await?;
    let first_page = !cx.query.contains("page");
    let offering: Vec<_> = if first_page {
        shared::all_registries(cx)
            .await?
            .into_iter()
            .filter(|registry| !registry.consumer_cache_stack.is_empty())
            .collect()
    } else {
        Vec::new()
    };

    let table = ui::table(
        "Binary caches",
        caches::HEADERS,
        &caches::rows(&response.caches),
        ui::empty(
            "No caches to show",
            "A binary cache stores finished builds, so machines download them instead of building again. Caches belong to an organization.",
            Some(ui::button_secondary("Choose an organization", "/-/orgs")),
        ),
    );
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[("page", &response.next_page_token)]));
    let first = (!first_page).then(|| cx.here_with(&[]));
    let registry_rows: Vec<_> = offering
        .iter()
        .map(|registry| {
            vec![
                html! { a href=(format!("/{}", registry.slug)) { (registry.slug) } },
                html! { (shared::counted(registry.consumer_cache_stack.len(), "cache", "caches")) },
                html! { (shared::visibility_label(&registry.visibility)) },
            ]
        })
        .collect();

    Ok(Page::new(
        "Binary caches",
        html! {
            (ui::filterable("caches", response.caches.len(), table))
            (ui::pager(first.as_deref(), next.as_deref()))
            @if !registry_rows.is_empty() {
                (ui::section(
                    "Registries that come with a cache",
                    "Machines that use one of these registries get its caches automatically.",
                    ui::table("Registries that come with a cache", &["Registry", "Offers", "Visible to"], &registry_rows, html! {}),
                ))
            }
        },
    )
    .lead("Every cache you can see, across all organizations. To create one, open the organization it should belong to."))
}

/// Creates an organization owned by the viewer.
struct CreateOrganization;

/// Explains what is wrong with a proposed address.
fn address_problem(slug: &str) -> Option<String> {
    match iam::validate_org_slug(slug) {
        Err(iam::SlugError::Empty) => Some("Enter an address.".into()),
        Err(iam::SlugError::Reserved) => {
            Some("The Hub uses this name for its own pages. Choose another.".into())
        }
        Err(iam::SlugError::BadChar) => {
            Some("Use only lowercase letters, numbers, hyphens, and underscores.".into())
        }
        Ok(()) if slug.len() > ADDRESS_LIMIT => {
            Some(format!("Shorten this to {ADDRESS_LIMIT} characters."))
        }
        Ok(()) if !slug.starts_with(|first: char| first.is_ascii_alphanumeric()) => {
            Some("Start with a letter or number.".into())
        }
        Ok(()) => None,
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CreateOrganization {
    fn meta(&self) -> Meta {
        Meta {
            key: "organization-create",
            // The service applies the instance's own sign-up policy.
            permission: "read",
            risk: Risk::Review,
        }
    }

    async fn form(&self, _cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        Ok(Form::new("Create an organization", "/-/orgs")
            .intro("You'll be its owner. You can invite others right after.")
            .field(
                Field::text("display_name", "Name")
                    .hint("What people see. You can change it later.")
                    .placeholder("Acme Corporation")
                    .required()
                    .rule(Rule::MaxLength(overview::NAME_LIMIT)),
            )
            .field(
                Field::text("slug", "Address")
                    .hint("A short lowercase name, like “acme”. It's part of every link and command, and can't be changed.")
                    .placeholder("acme")
                    .required(),
            ))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        let slug = values.get("slug");
        if slug.is_empty() {
            return Ok(errors);
        }
        if let Some(problem) = address_problem(slug) {
            errors.insert("slug".to_string(), problem);
            return Ok(errors);
        }

        // This finds only organizations the viewer may see. Planning reports a
        // hidden one, after the service has checked who is asking.
        match cx
            .svc
            .get_organization(
                cx.auth(),
                pb::GetOrganizationRequest {
                    slug: slug.to_string(),
                },
            )
            .await
        {
            Ok(_) => {
                errors.insert("slug".to_string(), taken_message(slug));
            }
            Err(error) if matches!(error.code(), "not_found" | "permission_denied") => {}
            Err(error) => return Err(error.into()),
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let slug = values.get("slug");
        let name = values.get("display_name");
        let response = cx
            .svc
            .plan_create_organization(
                cx.auth(),
                pb::PlanCreateOrganizationRequest {
                    slug: slug.to_string(),
                    display_name: name.to_string(),
                    idempotency_key: key.to_string(),
                    expected_resource_version: String::new(),
                },
            )
            .await
            .map_err(|error| shared::taken(error, "slug", taken_message(slug)))?;
        Ok(
            Review::planned(response, format!("create the organization “{name}”."))?
                .change(Change::add("Name", name))
                .change(Change::add("Address", slug))
                .change(Change::add("Owner", &cx.email))
                .consequence("The address is permanent. The name can be changed at any time.")
                .confirm("Create organization"),
        )
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_create_organization(
                cx.auth(),
                confirm!(confirmed, ApplyOrganizationMutationRequest),
            )
            .await?;
        // Setup is the only useful next step for an empty organization.
        Ok(Receipt::done(
            "Organization created",
            format!("/-/org/{}/setup", values.get("slug")),
        ))
    }
}

fn taken_message(slug: &str) -> String {
    format!("“{slug}” is already in use. Choose another address.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_corrected_in_plain_words() {
        assert!(address_problem("acme-2").is_none());
        for slug in ["", "login", "Acme", "a.b", "-acme"] {
            assert!(address_problem(slug).is_some(), "{slug:?} was accepted");
        }
        assert!(address_problem(&"a".repeat(64)).is_some());
    }
}
