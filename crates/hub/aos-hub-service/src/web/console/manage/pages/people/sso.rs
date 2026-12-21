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
use crate::web::console::manage::form::{Field, Form};
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;
use crate::web::console::manage::viz::{Task, checklist};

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
                (ui::section("Set up single sign-on", "Let your team sign in with the account they already have at work, such as Okta, Microsoft Entra ID, or Google.", checklist(&[
                    Task {
                        title: "Connect your identity provider".into(),
                        about: "You need permission to add an application there.".into(),
                        done: false,
                        action: Some(("Start".into(), configure)),
                    },
                    domain_task(cx, verified),
                ])))
            }
            Some(provider) => {
                @if provider.enforce_sso && !verified {
                    (ui::note(Tone::Warn, "Single sign-on is required, but nobody is affected yet", html! {
                        p { "The Hub recognizes your team by their email domain. Verify at least one below." }
                    }))
                }
                (ui::section_with("Identity provider", "", html! {
                    (ui::button_secondary("Edit", &configure))
                    (ui::button_danger("Turn off", &cx.action_href("sso-remove")))
                }, facts(provider)))
                (ui::section(
                    "Try it",
                    "Test in a private browser window, so you stay signed in here if something is wrong.",
                    ui::copyable(&with_query(
                        &format!("{}/auth/oidc/start", cx.deps.external_url.trim_end_matches('/')),
                        &[("org", cx.org_slug()?)],
                    )),
                ))
                (group_roles(provider))
            }
        }
        (email_domains::section(cx, &domains))
        (ui::section("Redirect address", "Enter this at your identity provider as the allowed redirect or callback address.",
            ui::copyable(&redirect_uri(cx))))
    };
    Ok(Page::new("Single sign-on", body).lead("Decide how your team proves who they are."))
}

fn domain_task(cx: &Cx, verified: bool) -> Task {
    Task {
        title: "Verify your email domain".into(),
        about: "The Hub uses it to recognize your team when they sign in.".into(),
        done: verified,
        action: (!verified).then(|| ("Add domain".into(), cx.action_href("email-domain-claim"))),
    }
}

fn facts(provider: &pb::IdentityProvider) -> maud::Html {
    ui::facts(&[
        (
            "Requirement",
            html! {
                @if provider.enforce_sso { (ui::badge(Tone::Good, "Required")) " " span.dim { "People at your verified domains must use it. Owners can still sign in another way." } }
                @else { (ui::badge(Tone::Quiet, "Optional")) " " span.dim { "People can also use another way to sign in." } }
            },
        ),
        ("Issuer", html! { (provider.issuer) }),
        ("Client ID", html! { code { (provider.client_id) } }),
        (
            "Client secret",
            html! { @if provider.client_secret_configured { "Stored, and never shown" } @else { "None" } },
        ),
        (
            "New people",
            html! {
                @if provider.allow_jit { "Get an account when they first sign in" }
                @else { "Must already have an account" }
            },
        ),
        (
            "Role after signing in",
            html! { (roles::label(&provider.default_role)) ", unless a group below says otherwise" },
        ),
    ])
}

fn group_roles(provider: &pb::IdentityProvider) -> maud::Html {
    let rows: Vec<_> = sso_form::parse_role_map(&provider.role_map_json)
        .iter()
        .map(|(group, role)| vec![html! { (group) }, html! { (roles::label(role)) }])
        .collect();
    let about = if provider.groups_claim.is_empty() {
        "Groups aren't used. Everyone gets the default role.".to_string()
    } else {
        format!(
            "Read from the “{}” claim at every sign-in. If someone is in several groups, the most powerful role wins.",
            provider.groups_claim
        )
    };
    ui::section(
        "Roles from groups",
        &about,
        ui::table(
            "Roles from groups",
            &["Group", "Role"],
            &rows,
            html! { p.dim { "No groups are mapped." } },
        ),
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
        Ok(Form::new("Turn off single sign-on", cx.page_href("sso"))
            .field(Field::hidden("version", provider.resource_version)))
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
        let mut review = Review::planned(response, "turn off single sign-on.")?
            .change(Change::remove("Identity provider", &provider.issuer))
            .consequence("People keep their accounts and roles.")
            .consequence("Your verified email domains stay, ready for another provider.")
            .consequence("The stored client secret is deleted. You need it again to reconnect.")
            .confirm("Turn off single sign-on");
        review.warnings.clear();
        Ok(review.warning(
            "People who only ever signed in this way need another one, such as a sign-in link sent to their email address.",
        ))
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
        Ok(Receipt::done(
            "Single sign-on turned off",
            cx.page_href("sso"),
        ))
    }
}
