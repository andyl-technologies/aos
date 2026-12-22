//! Single sign-on overview, and turning it off.

use aos_hub_api as pb;
use maud::html;

use super::super::Page;
use super::{email_domains, roles, sso_form};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, with_query};
use crate::web::console::manage::form::{Field, Form, Step};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

/// Loads the identity provider, or `None` when single sign-on is not set up.
pub(super) async fn provider(cx: &Cx) -> Result<Option<pb::IdentityProvider>, PageError> {
    let request = pb::GetIdentityProviderRequest {
        org_slug: cx.org_slug()?.to_string(),
    };
    match cx.svc.get_identity_provider(cx.auth(), request).await {
        Ok(response) => Ok(response.identity_provider),
        Err(error) if error.code() == "not_found" => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Returns the address the identity provider must send people back to.
pub(super) fn redirect_uri(cx: &Cx) -> String {
    crate::auth::oidc::redirect_uri(&cx.deps.external_url)
}

/// Shows how people sign in, and what is left to set up.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let provider = provider(cx).await?;
    let domains = email_domains::list(cx).await?;
    let verified = email_domains::any_verified(&domains);
    let configure = cx.action_href("sso-configure");

    let body = html! {
        @match &provider {
            None => {
                (ui::section(
                    "Identity provider",
                    ui::empty("No identity provider configured", None),
                ))
            }
            Some(provider) => {
                @if provider.enforce_sso && !verified {
                    (ui::note(Tone::Warn, "SSO required with no verified domains", html! {
                        p { "Verify an email domain below to enforce SSO." }
                    }))
                }
                (ui::section_with("Identity provider", html! {
                    (ui::button_secondary("Edit", &configure))
                    (ui::button_danger("Disable", &cx.action_href("sso-remove")))
                }, facts(provider)))
                (ui::section(
                    "SSO login URL",
                    ui::copyable(&with_query(
                        &format!("{}/auth/oidc/start", cx.deps.external_url.trim_end_matches('/')),
                        &[("org", cx.org_slug()?)],
                    )),
                ))
                (group_roles(provider))
            }
        }
        (email_domains::section(cx, &domains))
        (ui::section("Redirect URI", ui::copyable(&redirect_uri(cx))))
    };
    let page = Page::new("Single sign-on", body);
    Ok(page.action_if(provider.is_none(), ui::button("Configure SSO", &configure)))
}

fn facts(provider: &pb::IdentityProvider) -> maud::Html {
    ui::facts(&[
        (
            "Enforcement",
            html! {
                @if provider.enforce_sso { (ui::badge(Tone::Good, "Required")) }
                @else { (ui::badge(Tone::Quiet, "Optional")) }
            },
        ),
        ("Issuer URL", html! { (provider.issuer) }),
        ("Client ID", html! { code { (provider.client_id) } }),
        (
            "Client secret",
            html! { @if provider.client_secret_configured { "Configured" } @else { "None" } },
        ),
        (
            "Auto-create accounts",
            html! { @if provider.allow_jit { "Enabled" } @else { "Disabled" } },
        ),
        (
            "Default role",
            html! { (roles::label(&provider.default_role)) },
        ),
    ])
}

fn group_roles(provider: &pb::IdentityProvider) -> maud::Html {
    let rows: Vec<_> = sso_form::parse_role_map(&provider.role_map_json)
        .iter()
        .map(|(group, role)| vec![html! { (group) }, html! { (roles::label(role)) }])
        .collect();
    ui::section(
        "Group role mapping",
        html! {
            @if !provider.groups_claim.is_empty() {
                p.dim { "Claim: " code { (provider.groups_claim) } }
            }
            (ui::table(
                "Group role mapping",
                &["Group", "Role"],
                &rows,
                html! { p.dim { "No groups mapped." } },
            ))
        },
    )
}

/// Disconnects the identity provider.
pub(super) struct RemoveSso;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RemoveSso {
    fn meta(&self) -> Meta {
        Meta {
            key: "sso-remove",
            permission: "iam.admin",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let provider = provider(cx).await?.ok_or(PageError::NotFound)?;
        Ok(Form::new("Disable SSO", cx.page_href("sso")).step(
            Step::new("")
                .aside(ui::facts(&[
                    ("Issuer URL", html! { (provider.issuer) }),
                    ("Organization", html! { (cx.org_slug()?) }),
                ]))
                .field(Field::hidden("version", provider.resource_version)),
        ))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let provider = provider(cx).await?.ok_or(PageError::NotFound)?;
        let response = cx
            .svc
            .plan_remove_identity_provider(
                cx.auth(),
                pb::PlanRemoveIdentityProviderRequest {
                    org_slug: cx.org_slug()?.to_string(),
                    expected_resource_version: values.get("version").to_string(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let mut review = Review::planned(response, "disable single sign-on.")?
            .change(Change::remove("Issuer URL", &provider.issuer))
            .consequence("Existing accounts, roles, and verified domains remain.")
            .consequence("Deletes the stored client secret.")
            .confirm("Disable SSO");
        review.warnings.clear();
        Ok(review.warning("SSO-only users must sign in via email link or another method."))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_remove_identity_provider(
                cx.auth(),
                confirm!(confirmed, ApplyTopologyPlanRequest),
            )
            .await?;
        Ok(Receipt::done("SSO disabled", cx.page_href("sso")))
    }
}
