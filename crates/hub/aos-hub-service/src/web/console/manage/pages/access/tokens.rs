//! Access tokens for command-line tools, CI, and other automation.

use aos_hub_api as pb;
use aos_hub_ui::ConsoleScope;
use maud::html;

use super::super::Page;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Step};
use crate::web::console::manage::permissions::{self, PERMISSIONS};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Longest lifetime the service accepts.
const LONGEST_LIFETIME_DAYS: i64 = 90;
const DAY: i64 = 86_400;

/// Names the current scope for tables, confirmations, and reviews.
fn scope_label(cx: &Cx) -> String {
    match &cx.route.scope {
        ConsoleScope::Organization { slug } => format!("Organization {slug}"),
        ConsoleScope::Registry { path } => format!("Registry {path}"),
        ConsoleScope::Cache { path } => format!("Cache {path}"),
        _ => "Instance".to_string(),
    }
}

/// Lists the scope's tokens.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let create = ui::button("Create token", &cx.action_href("token-create"));
    let page = Page::new("Access tokens", html! {});

    // Listing everyone's tokens is an administrator's job, but anyone who may
    // hold a token can still create one here.
    if !cx.allows("tokens.manage") {
        return Ok(Page {
            body: ui::empty(
                "Personal tokens are listed in Account",
                Some(html! { (create) " " (ui::button_secondary("Account", "/-/account#tokens")) }),
            ),
            ..page
        });
    }

    let response = cx
        .svc
        .list_access_tokens(
            cx.auth(),
            pb::ListAccessTokensRequest {
                scope: cx.scope_key().await?,
                page_size: PAGE_SIZE,
                page_token: cx.query.get("page").to_string(),
            },
        )
        .await?;
    let now = aos_hub_model::clock::now_unix_secs();
    let rows: Vec<_> = response
        .tokens
        .iter()
        .map(|token| {
            let (tone, state) = lifecycle(token, now);
            let display = if token.comment.is_empty() {
                "Unnamed token"
            } else {
                token.comment.as_str()
            };
            vec![
                html! {
                    (display)
                    small { code { (token.token_id) } }
                },
                html! { (owner_name(&token.owner)) },
                html! { (summarize(&token.permissions)) },
                html! { (ui::badge(tone, state)) small { @if state == "Active" || state == "Expires soon" { "Expires " (ui::time(token.expires_at)) } } },
                html! { (ui::time(token.last_used_at)) },
                html! {
                    @if token.resource_version == "active" {
                        a href=(cx.action_href_with("token-revoke", &[("id", &token.token_id), ("name", &token.comment)]))
                            aria-label=(format!("Revoke {display}")) { "Revoke" }
                    }
                },
            ]
        })
        .collect();
    let table = ui::table(
        "Access tokens",
        &[
            "Name",
            "Owner",
            "Permissions",
            "Status",
            "Last used",
            "Actions",
        ],
        &rows,
        ui::empty("No tokens", Some(create.clone())),
    );
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[("page", &response.next_page_token)]));
    let first = cx.query.contains("page").then(|| cx.here_with(&[]));

    Ok(Page {
        body: html! { (table) (ui::pager(first.as_deref(), next.as_deref())) },
        ..page.action_if(!rows.is_empty(), create)
    })
}

fn lifecycle(token: &pb::TokenInfo, now: i64) -> (Tone, &'static str) {
    match token.resource_version.as_str() {
        "rotated" => (Tone::Quiet, "Replaced"),
        "retired" => (Tone::Quiet, "Revoked"),
        _ if token.expires_at > 0 && token.expires_at <= now => (Tone::Quiet, "Expired"),
        _ if token.expires_at > 0 && token.expires_at - now < 7 * DAY => {
            (Tone::Warn, "Expires soon")
        }
        _ => (Tone::Good, "Active"),
    }
}

fn owner_name(owner: &str) -> String {
    match owner.split_once(':') {
        Some(("user", email)) => email.to_string(),
        Some(("service_account", name)) => format!("{name} (service account)"),
        Some(("deleted", _)) => "Deleted account".to_string(),
        _ => owner.to_string(),
    }
}

fn summarize(verbs: &[String]) -> String {
    let mut labels: Vec<&str> = verbs.iter().map(|verb| permissions::label(verb)).collect();
    let hidden = labels.len().saturating_sub(2);
    labels.truncate(2);
    let shown = labels.join(", ");
    if hidden == 0 {
        shown
    } else {
        format!("{shown} +{hidden}")
    }
}

/// Permission sets that cover the usual reasons to create a token.
const PRESETS: &[(&str, &str, &str, &[&str])] = &[
    (
        "download",
        "Read only",
        "Read packages, releases, and cache objects.",
        &["read"],
    ),
    (
        "publish",
        "Publish",
        "Read, publish releases/objects, and advance channels.",
        &["read", "publish", "channel.advance"],
    ),
];

fn selected_permissions(values: &Values) -> Vec<String> {
    let preset = values.get("access");
    PRESETS.iter().find(|(key, ..)| *key == preset).map_or_else(
        || values.list("permissions"),
        |(_, _, _, verbs)| verbs.iter().map(ToString::to_string).collect(),
    )
}

/// Creates a token and shows its secret once.
pub(super) struct CreateToken;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CreateToken {
    fn meta(&self) -> Meta {
        Meta {
            key: "token-create",
            permission: "tokens.self",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        // Offer only presets the viewer could actually grant.
        let mut access: Vec<Choice> = PRESETS
            .iter()
            .filter(|(_, _, _, verbs)| verbs.iter().all(|verb| cx.allows(verb)))
            .map(|(key, label, about, _)| Choice::new(*key, *label).about(*about))
            .collect();
        access.push(
            Choice::new("custom", "Choose permissions").about("Select individual permissions."),
        );
        let available = PERMISSIONS
            .iter()
            .filter(|permission| cx.allows(permission.verb))
            .map(|permission| {
                Choice::new(
                    permission.verb,
                    format!("{} — {}", permission.verb, permission.label),
                )
                .group(permission.group)
            })
            .collect();

        Ok(Form::new("Create token", cx.page_href("tokens"))
            .field(
                Field::text("comment", "Name")
                    .hint("Shown once upon creation.")
                    .placeholder("Release pipeline")
                    .required()
                    .rule(Rule::MaxLength(200)),
            )
            .field(owner_field(cx).await?)
            .field(
                Field::cards("access", "Permissions", access)
                    .value("download")
                    .required(),
            )
            .field(
                Field::checks("permissions", "Custom permissions", available)
                    .hint("Limited to permissions you hold.")
                    .required()
                    .when("access", &["custom"]),
            )
            .field(
                Field::duration("lifetime", "Expiration")
                    .hint(format!("Max {LONGEST_LIFETIME_DAYS} days."))
                    .help("Rotate before expiry to avoid CI failures.")
                    .base_units(30 * DAY)
                    .required(),
            ))
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        if let Some(lifetime) = values.quantity("lifetime")
            && !(1..=LONGEST_LIFETIME_DAYS * DAY).contains(&lifetime)
        {
            errors.insert(
                "lifetime".to_string(),
                format!("Choose between 1 second and {LONGEST_LIFETIME_DAYS} days."),
            );
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let permissions = selected_permissions(values);
        let lifetime = values
            .quantity("lifetime")
            .ok_or_else(|| ActionError::field("lifetime", "Enter a token lifetime."))?;
        let owner = values
            .optional("owner")
            .unwrap_or_else(|| format!("user:{}", cx.email));
        let name = values.get("comment").to_string();
        let changes_things = permissions
            .iter()
            .any(|verb| verb != "read" && !verb.ends_with(".read"));

        let response = cx
            .svc
            .plan_issue_access_token(
                cx.auth(),
                pb::PlanIssueAccessTokenRequest {
                    owner: owner.clone(),
                    scope: cx.scope_key().await?,
                    permissions: permissions.clone(),
                    ttl_secs: lifetime,
                    expected_resource_version: String::new(),
                    idempotency_key: key.to_string(),
                    comment: name.clone(),
                },
            )
            .await?;
        let labels = permissions
            .iter()
            .map(|verb| format!("{verb} — {}", permissions::label(verb)))
            .collect::<Vec<_>>()
            .join("\n");
        let mut review = Review::planned(response, format!("create token “{name}”."))?
            .change(Change::add("Owner", owner_name(&owner)))
            .change(Change::add("Scope", scope_label(cx)))
            .change(Change::add("Permissions", labels))
            .change(Change::add("Expiration", ui::duration(lifetime)))
            .consequence("Shown once upon creation.")
            .confirm("Create token");
        if changes_things {
            review = review.consequence("Store in CI secrets, never in a repository.");
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let issued = cx
            .svc
            .apply_issue_access_token(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(
            Receipt::done("Token created", cx.page_href("tokens")).page(html! {
                (ui::note(Tone::Warn, "Copy token now", html! {
                    p { "Shown once upon creation. If lost, revoke and create a new token." }
                }))
                div.secret-once { (ui::copyable(&issued.secret)) }
                (ui::section("CLI environment", html! {
                    (ui::copyable("export AOS_HUB_TOKEN=\"paste-the-token-here\""))
                }))
                (ui::facts(&[
                    ("Name", html! { (values.get("comment")) }),
                    ("Token ID", html! { code { (issued.token_id) } }),
                ]))
            }),
        )
    }
}

async fn owner_field(cx: &Cx) -> Result<Field, PageError> {
    let yourself = format!("user:{}", cx.email);
    // Only administrators may issue tokens for a service account, and those
    // exist only inside an organization.
    let organization = cx.org_slug().ok().filter(|_| cx.allows("tokens.manage"));
    let Some(organization) = organization else {
        return Ok(Field::hidden("owner", yourself));
    };

    let accounts = collect(|page_token| async move {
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
    .await?;
    let mut choices = vec![Choice::new(yourself.clone(), format!("You ({})", cx.email))];
    choices.extend(accounts.iter().map(|account| {
        let reference = format!("{}/{}", account.org_slug, account.name);
        Choice::new(
            format!("service_account:{reference}"),
            format!("{} (service account)", account.name),
        )
    }));
    Ok(Field::select("owner", "Owner", choices)
        .hint("Use a service account for CI so offboarding does not break pipelines.")
        .value(yourself)
        .required())
}

/// Revokes a token immediately.
pub(super) struct RevokeToken;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RevokeToken {
    fn meta(&self) -> Meta {
        Meta {
            key: "token-revoke",
            permission: "tokens.self",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let id = values.get("id");
        if id.is_empty() {
            return Err(PageError::NotFound);
        }
        let name = values
            .optional("name")
            .unwrap_or_else(|| "Unnamed token".to_string());
        let scope = scope_label(cx);
        Ok(Form::new("Revoke token", cx.page_href("tokens"))
            .step(
                Step::new("")
                    .aside(ui::facts(&[
                        ("Token", html! { (name) " " code { (id) } }),
                        ("Scope", html! { (scope) }),
                    ]))
                    .field(Field::hidden("id", id))
                    .field(Field::hidden("name", values.get("name"))),
            )
            .submit("Continue"))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let id = values.get("id");
        let name = values.optional("name").unwrap_or_else(|| id.to_string());
        let scope = scope_label(cx);
        let response = cx
            .svc
            .plan_retire_access_token(
                cx.auth(),
                pb::PlanRetireAccessTokenRequest {
                    token_id: id.to_string(),
                    expected_resource_version: "active".to_string(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        Ok(
            Review::planned(response, format!("revoke token “{name}” in {scope}."))?
                .change(Change::remove("Token", format!("{name} ({id})")))
                .change(Change::remove("Scope", scope))
                .consequence("Authentication fails immediately for clients using this token.")
                .confirm("Revoke token"),
        )
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_retire_access_token(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done("Token revoked", cx.page_href("tokens")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_and_custom_choices_yield_exact_permissions() {
        let preset = Values::from_body(b"access=publish&permissions=iam.admin");
        assert_eq!(
            selected_permissions(&preset),
            ["read", "publish", "channel.advance"]
        );
        let custom = Values::from_body(b"access=custom&permissions=read&permissions=audit.read");
        assert_eq!(selected_permissions(&custom), ["read", "audit.read"]);
    }

    #[test]
    fn an_expired_token_is_never_shown_as_active() {
        let token = pb::TokenInfo {
            resource_version: "active".into(),
            expires_at: 100,
            ..Default::default()
        };
        assert_eq!(lifecycle(&token, 100).1, "Expired");
        assert_eq!(lifecycle(&token, 99).1, "Expires soon");
    }
}
