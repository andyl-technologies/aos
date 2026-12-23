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
            "Create organization",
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
        ui::empty("No organizations", Some(create.clone())),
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
    .action_if(!rows.is_empty(), create))
}

async fn cache_inventory(cx: &Cx) -> Result<Page, PageError> {
    // An empty owner asks for every cache the viewer can see.
    let (caches_res, orgs_res) = futures_util::future::join(
        cx.svc.list_binary_caches(
            cx.auth(),
            pb::ListBinaryCachesRequest {
                owner_scope_key: String::new(),
                page_size: PAGE_SIZE,
                page_token: cx.query.get("page").to_string(),
            },
        ),
        cx.svc.list_organizations(
            cx.auth(),
            pb::ListOrganizationsRequest {
                page_size: 2,
                page_token: String::new(),
            },
        ),
    )
    .await;
    let response = caches_res?;
    let first_page = !cx.query.contains("page");

    let create_href = match orgs_res {
        Ok(orgs) if orgs.organizations.len() == 1 => Some(format!(
            "/-/org/{}/actions/cache-create",
            orgs.organizations[0].slug
        )),
        Ok(orgs) if !orgs.organizations.is_empty() => Some("/-/orgs".to_string()),
        _ => None,
    };
    let create = create_href
        .as_deref()
        .map(|href| ui::button("Create cache", href));
    let empty_action = create
        .clone()
        .or_else(|| Some(ui::button("Create organization", CREATE_HREF)));

    let table = ui::table(
        "Binary caches",
        caches::HEADERS,
        &caches::rows(&response.caches),
        ui::empty("No caches", empty_action),
    );
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[("page", &response.next_page_token)]));
    let first = (!first_page).then(|| cx.here_with(&[]));

    let mut page = Page::new(
        "Binary caches",
        html! {
            (ui::filterable("caches", response.caches.len(), table))
            (ui::pager(first.as_deref(), next.as_deref()))
        },
    );
    if let Some(button) = create.filter(|_| !response.caches.is_empty()) {
        page = page.action(button);
    }
    Ok(page)
}

/// Creates an organization owned by the viewer.
struct CreateOrganization;

/// Validates a proposed organization slug.
fn address_problem(slug: &str) -> Option<String> {
    match iam::validate_org_slug(slug) {
        Err(iam::SlugError::Empty) => Some("Enter a slug.".into()),
        Err(iam::SlugError::Reserved) => Some("Reserved by the Hub. Choose another slug.".into()),
        Err(iam::SlugError::BadChar) => {
            Some("Use lowercase letters, numbers, hyphens, and underscores.".into())
        }
        Ok(()) if slug.len() > ADDRESS_LIMIT => {
            Some(format!("Maximum {ADDRESS_LIMIT} characters."))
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
        Ok(Form::new("Create organization", "/-/orgs")
            .field(
                Field::text("slug", "Slug")
                    .hint("Lowercase slug used in URLs and CLI. Permanent.")
                    .placeholder("acme")
                    .required(),
            )
            .field(
                Field::text("display_name", "Display name")
                    .placeholder("Acme Corporation")
                    .rule(Rule::MaxLength(overview::NAME_LIMIT)),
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
        let name = values
            .optional("display_name")
            .unwrap_or_else(|| slug.to_string());
        let response = cx
            .svc
            .plan_create_organization(
                cx.auth(),
                pb::PlanCreateOrganizationRequest {
                    slug: slug.to_string(),
                    display_name: name.clone(),
                    idempotency_key: key.to_string(),
                    expected_resource_version: String::new(),
                },
            )
            .await
            .map_err(|error| shared::taken(error, "slug", taken_message(slug)))?;
        Ok(
            Review::planned(response, format!("create organization {slug}."))?
                .change(Change::add("Slug", slug))
                .change(Change::add("Display name", &name))
                .change(Change::add("Owner", &cx.email))
                .consequence("Slug is permanent.")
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
        Ok(Receipt::done(
            "Organization created",
            format!("/-/org/{}/setup", values.get("slug")),
        ))
    }
}

fn taken_message(slug: &str) -> String {
    format!("“{slug}” is already in use. Choose another slug.")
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
