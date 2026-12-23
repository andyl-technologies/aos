//! Identity overview and service accounts.

use aos_hub_api as pb;
use maud::html;

use super::super::Page;
use super::super::organization::shared::taken;
use super::roles;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::form::{Errors, Field, Form, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Lists the organization's service accounts.
pub(super) async fn service_accounts(cx: &Cx) -> Result<Vec<pb::ServiceAccount>, PageError> {
    let organization = cx.org_slug()?;
    Ok(collect(|page_token| async move {
        cx.svc
            .list_service_accounts(
                cx.auth(),
                pb::ListServiceAccountsRequest {
                    org_slug: organization.to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.service_accounts, page.next_page_token))
    })
    .await?)
}

/// Explains who can act in the organization, and lists service accounts.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let accounts = service_accounts(cx).await?;
    let organization_key = cx.scope_key().await?;
    let can_edit = cx.allows("iam.admin");
    let create = ui::button(
        "Create service account",
        &cx.action_href("service-account-create"),
    );
    let rows: Vec<_> = accounts
        .iter()
        .map(|account| {
            let reference = reference(account);
            let owner = format!("service_account:{reference}");
            vec![
                html! { (account.name) },
                html! { (ui::time(account.created_at)) },
                html! {
                    a href=(cx.action_href_with("member-add", &[("kind", "service_account"), ("account", &reference), ("scope", &organization_key)]))
                        aria-label=(format!("Grant role to {}", account.name)) { "Grant role" }
                    " "
                    a href=(cx.action_href_with("token-create", &[("owner", &owner)]))
                        aria-label=(format!("Create token for {}", account.name)) { "Create token" }
                    @if can_edit {
                        " "
                        a href=(cx.action_href_with("service-account-rename", &[("name", &account.name)]))
                            aria-label=(format!("Rename {}", account.name)) { "Rename" }
                        " "
                        a href=(cx.action_href_with("service-account-delete", &[("name", &account.name)]))
                            aria-label=(format!("Delete {}", account.name)) { "Delete" }
                    }
                },
            ]
        })
        .collect();
    let table = ui::table(
        "Service accounts",
        &["Name", "Created", "Actions"],
        &rows,
        ui::empty("No service accounts", can_edit.then(|| create.clone())),
    );

    let body = html! {
        (ui::section(
            "People",
            html! {
                p {
                    a href=(cx.page_href("members")) { "Members & invitations" }
                    @if can_edit { " · " a href=(cx.page_href("sso")) { "Single sign-on" } }
                }
            },
        ))
        (ui::section(
            "Service accounts",
            ui::filterable("service accounts", rows.len(), table),
        ))
        (roles::reference())
    };
    Ok(Page::new("Identity & access", body).action_if(can_edit && !rows.is_empty(), create))
}

fn reference(account: &pb::ServiceAccount) -> String {
    format!("{}/{}", account.org_slug, account.name)
}

/// Explains what is wrong with a service-account name.
fn name_problem(name: &str) -> Option<&'static str> {
    if name.len() > 64 {
        return Some("Max 64 characters.");
    }
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.');
    (!name.bytes().all(allowed))
        .then_some("Use letters, numbers, hyphens, underscores, or periods.")
}

async fn check_name(cx: &Cx, name: &str, unchanged: &str) -> Result<Option<String>, PageError> {
    if name.is_empty() {
        return Ok(None);
    }
    if let Some(problem) = name_problem(name) {
        return Ok(Some(problem.to_string()));
    }
    if name == unchanged {
        return Ok(Some("Name unchanged.".to_string()));
    }
    Ok(service_accounts(cx)
        .await?
        .iter()
        .any(|account| account.name == name)
        .then(|| taken_message(name)))
}

fn taken_message(name: &str) -> String {
    format!("Service account {name} already exists.")
}

async fn load(cx: &Cx, name: &str) -> Result<pb::ServiceAccount, PageError> {
    service_accounts(cx)
        .await?
        .into_iter()
        .find(|account| account.name == name)
        .ok_or(PageError::NotFound)
}

/// Creates a service account.
pub(super) struct CreateServiceAccount;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CreateServiceAccount {
    fn meta(&self) -> Meta {
        Meta {
            key: "service-account-create",
            permission: "iam.admin",
            risk: Risk::Quick,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        Ok(
            Form::new("Create service account", cx.page_href("identity"))
                .field(
                    Field::text("name", "Name")
                        .hint("Letters, numbers, hyphens, underscores, periods. Max 64 chars.")
                        .help("Use one service account per pipeline for isolated audit trails and revocation.")
                        .placeholder("release-pipeline")
                        .required(),
                )
                .submit("Create service account"),
        )
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        Ok(check_name(cx, values.get("name"), "")
            .await?
            .map(|problem| ("name".to_string(), problem))
            .into_iter()
            .collect())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let name = values.get("name");
        let response = cx
            .svc
            .plan_create_service_account(
                cx.auth(),
                pb::PlanCreateServiceAccountRequest {
                    org_slug: cx.org_slug()?.to_string(),
                    name: name.to_string(),
                    expected_resource_version: String::new(),
                    idempotency_key: key.to_string(),
                },
            )
            .await
            .map_err(|error| taken(error, "name", taken_message(name)))?;
        Ok(
            Review::planned(response, format!("create service account {name}."))?
                .change(Change::add("Name", name))
                .confirm("Create service account"),
        )
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_create_service_account(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        let name = values.get("name");
        let reference = format!("{}/{name}", cx.org_slug().unwrap_or_default());
        Ok(
            Receipt::done("Service account created", cx.page_href("identity"))
                .page(ui::note(
                    Tone::Quiet,
                    "Next steps",
                    html! {
                        ol {
                            li { "Grant a role to " (name) "." }
                            li { "Create a token for CI." }
                        }
                    },
                ))
                .link(
                    "Grant role",
                    cx.action_href_with(
                        "member-add",
                        &[("kind", "service_account"), ("account", &reference)],
                    ),
                )
                .link(
                    "Create token",
                    cx.action_href_with(
                        "token-create",
                        &[("owner", &format!("service_account:{reference}"))],
                    ),
                ),
        )
    }
}

/// Renames a service account.
pub(super) struct RenameServiceAccount;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RenameServiceAccount {
    fn meta(&self) -> Meta {
        Meta {
            key: "service-account-rename",
            permission: "iam.admin",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let account = load(cx, values.get("name")).await?;
        Ok(
            Form::new(format!("Rename {}", account.name), cx.page_href("identity"))
                .field(Field::hidden("name", &account.name))
                .field(Field::hidden("version", account.resource_version))
                .field(
                    Field::text("new_name", "New name")
                        .value(account.name)
                        .required(),
                ),
        )
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        Ok(check_name(cx, values.get("new_name"), values.get("name"))
            .await?
            .map(|problem| ("new_name".to_string(), problem))
            .into_iter()
            .collect())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (name, new_name) = (values.get("name"), values.get("new_name"));
        let response = cx
            .svc
            .plan_update_service_account(
                cx.auth(),
                pb::PlanUpdateServiceAccountRequest {
                    org_slug: cx.org_slug()?.to_string(),
                    name: name.to_string(),
                    new_name: new_name.to_string(),
                    expected_resource_version: values.get("version").to_string(),
                    idempotency_key: key.to_string(),
                },
            )
            .await
            .map_err(|error| taken(error, "new_name", taken_message(new_name)))?;
        Ok(
            Review::planned(response, format!("rename service account {name}."))?
                .changes([Change::update("Name", name, new_name)])
                .consequence("Existing roles and tokens remain valid.")
                .consequence("Update scripts referencing the old name.")
                .confirm("Rename service account"),
        )
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_update_service_account(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done(
            "Service account renamed",
            cx.page_href("identity"),
        ))
    }
}

/// Deletes a service account.
pub(super) struct DeleteServiceAccount;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for DeleteServiceAccount {
    fn meta(&self) -> Meta {
        Meta {
            key: "service-account-delete",
            permission: "iam.admin",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let account = load(cx, values.get("name")).await?;
        Ok(
            Form::new("Delete service account", cx.page_href("identity")).step(
                Step::new("")
                    .aside(ui::facts(&[
                        ("Service account", html! { (account.name) }),
                        ("Organization", html! { (account.org_slug) }),
                    ]))
                    .field(Field::hidden("name", account.name))
                    .field(Field::hidden("version", account.resource_version)),
            ),
        )
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let name = values.get("name");
        let org = cx.org_slug()?;
        let response = cx
            .svc
            .plan_delete_service_account(
                cx.auth(),
                pb::PlanDeleteServiceAccountRequest {
                    org_slug: org.to_string(),
                    name: name.to_string(),
                    expected_resource_version: values.get("version").to_string(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        Ok(
            Review::planned(response, format!("delete service account {org}/{name}."))?
                .change(Change::remove("Service account", format!("{org}/{name}")))
                .consequence("Revokes all tokens immediately.")
                .consequence("Removes all role grants.")
                .confirm("Delete service account"),
        )
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_delete_service_account(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done(
            "Service account deleted",
            cx.page_href("identity"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_the_service_rules() {
        assert!(name_problem("Release_pipeline-2.0").is_none());
        assert!(name_problem("release pipeline").is_some());
        assert!(name_problem(&"a".repeat(65)).is_some());
    }
}
