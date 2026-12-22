//! Invitations: single-use links that bring someone new into the organization.

use aos_hub_api as pb;
use maud::{Html, html};

use super::roles;
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect, with_query};
use crate::web::console::manage::form::{Errors, Field, Form, Rule, Step};
use crate::web::console::manage::pages::organization::places::Places;
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

const DAY: i64 = 86_400;
const DEFAULT_LIFETIME: i64 = 7 * DAY;
const LONGEST_LIFETIME: i64 = 30 * DAY;

/// Most past invitations shown; the audit log has the full history.
const HISTORY_LIMIT: usize = 50;

async fn list(cx: &Cx) -> Result<Vec<pb::Invitation>, PageError> {
    let organization = cx.org_slug()?;
    Ok(collect(|page_token| async move {
        cx.svc
            .list_invitations(
                cx.auth(),
                pb::ListInvitationsRequest {
                    org_slug: organization.to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.invitations, page.next_page_token))
    })
    .await?)
}

/// Renders open invitations, with past ones folded away.
pub(super) async fn section(cx: &Cx, places: &Places) -> Result<Html, PageError> {
    let (open, mut past): (Vec<_>, Vec<_>) = list(cx)
        .await?
        .into_iter()
        .partition(|invitation| invitation.state == "pending");
    past.sort_by_key(|invitation| std::cmp::Reverse(invitation.created_at));
    let shown = past.len().min(HISTORY_LIMIT);

    let open_rows: Vec<_> = open
        .iter()
        .map(|invitation| {
            let mut row = described(places, invitation);
            row.push(html! { (ui::time(invitation.expires_at)) });
            row.push(html! {
                a href=(cx.action_href_with("invitation-cancel", &[("id", &invitation.invitation_id.to_string())]))
                    aria-label=(format!("Cancel invitation for {}", invitation.email)) { "Cancel" }
            });
            row
        })
        .collect();
    let past_rows: Vec<_> = past
        .iter()
        .take(shown)
        .map(|invitation| {
            let (tone, state, at) = outcome(invitation);
            let mut row = described(places, invitation);
            row.push(html! { (ui::badge(tone, state)) small { (ui::time(at)) } });
            row
        })
        .collect();

    Ok(ui::section(
        "Invitations",
        html! {
            (ui::table(
                "Open invitations",
                &["Email", "Role", "Expires", "Actions"],
                &open_rows,
                html! { p.dim { "No open invitations." } },
            ))
            @if !past_rows.is_empty() {
                details.technical {
                    summary { "Past invitations (" (past.len()) ")" }
                    (ui::table("Past invitations", &["Email", "Role", "Outcome"], &past_rows, html! {}))
                    @if past.len() > shown { p.dim { "Showing latest " (shown) "." } }
                }
            }
        },
    ))
}

fn described(places: &Places, invitation: &pb::Invitation) -> Vec<Html> {
    vec![
        html! { (invitation.email) },
        html! { (roles::label(&invitation.role)) small { (places.describe(&invitation.scope)) } },
    ]
}

fn outcome(invitation: &pb::Invitation) -> (Tone, &'static str, i64) {
    match invitation.state.as_str() {
        "accepted" => (Tone::Good, "Accepted", invitation.accepted_at),
        "cancelled" => (Tone::Quiet, "Cancelled", invitation.cancelled_at),
        _ => (Tone::Quiet, "Expired", invitation.expires_at),
    }
}

/// Creates an invitation and shows its link once.
pub(super) struct CreateInvitation;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CreateInvitation {
    fn meta(&self) -> Meta {
        Meta {
            key: "invitation-create",
            permission: "members.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let places = Places::load(cx).await?;
        Ok(Form::new("Invite member", cx.page_href("members")).step(
            Step::new("")
                .aside(
                    html! { p.hint { "Generates an invite URL to share manually. Not emailed." } },
                )
                .field(
                    Field::text("email", "Email")
                        .hint("Recipient must sign in with this exact email.")
                        .placeholder("name@example.com")
                        .required()
                        .rule(Rule::Email),
                )
                .field(places.field())
                .field(roles::field(cx, ""))
                .field(
                    Field::duration("lifetime", "Expiration")
                        .hint("Max 30 days.")
                        .base_units(DEFAULT_LIFETIME)
                        .required(),
                ),
        ))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        if let Some(lifetime) = values.quantity("lifetime")
            && !(1..=LONGEST_LIFETIME).contains(&lifetime)
        {
            errors.insert("lifetime".into(), "Max 30 days.".into());
        }

        let places = Places::load(cx).await?;
        let place = places.selected(values.get("scope"))?;
        if values.get("role") == "owner" && place.key != places.organization_key() {
            errors.insert(
                "role".into(),
                "Owner applies only to the full organization. Choose another role or scope.".into(),
            );
        }

        let email = values.get("email");
        if !email.contains('@') {
            return Ok(errors);
        }
        let waiting = list(cx).await?.into_iter().any(|invitation| {
            invitation.state == "pending"
                && invitation.scope == place.key
                && invitation.email.eq_ignore_ascii_case(email)
        });
        if waiting {
            errors.insert(
                "email".into(),
                "Open invitation already exists for this scope. Cancel it first.".into(),
            );
            return Ok(errors);
        }
        // An unknown address is the usual case here, not a problem.
        match super::members::current(cx, "user", email, &place.key).await {
            Ok(member) if !member.role.is_empty() => {
                errors.insert(
                    "email".into(),
                    format!(
                        "Already holds {}. Change it from Members.",
                        roles::label(&member.role)
                    ),
                );
            }
            Err(error) if error.code() != "not_found" => return Err(error.into()),
            _ => {}
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let places = Places::load(cx).await?;
        let (email, role) = (values.get("email"), values.get("role"));
        let place = places.selected(values.get("scope"))?;
        let lifetime = values
            .quantity("lifetime")
            .ok_or_else(|| ActionError::field("lifetime", "Enter an expiration duration."))?;
        let response = cx
            .svc
            .plan_create_invitation(
                cx.auth(),
                pb::PlanCreateInvitationRequest {
                    org_slug: cx.org_slug()?.to_string(),
                    email: email.to_string(),
                    scope: place.key.clone(),
                    role: role.to_string(),
                    ttl_secs: lifetime,
                    expected_resource_version: String::new(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let mut review = Review::planned(response, format!("invite {email}."))?
            .change(Change::add("Email", email))
            .change(Change::add("Role", roles::label(role)))
            .change(Change::add("Scope", places.describe(&place.key)))
            .change(Change::add("Expiration", ui::duration(lifetime)))
            .consequence("Generates an invite URL to share manually. Not emailed.")
            .consequence(format!("Single-use for {email}."))
            .confirm("Create invitation");
        if role == "owner" {
            review = review
                .warning("Owners can remove other owners, edit SSO, and delete this organization.");
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        let created = cx
            .svc
            .apply_create_invitation(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        let organization = cx
            .org_slug()
            .map_err(|_| RpcError::Unavailable("the organization is no longer available".into()))?;
        let link = accept_link(&cx.deps.external_url, organization, &created.secret);
        let expires = created
            .invitation
            .map_or(0, |invitation| invitation.expires_at);
        Ok(
            Receipt::done("Invitation created", cx.page_href("members")).page(html! {
                (ui::note(Tone::Warn, "Copy invite URL now", html! {
                    p { "Shown once upon creation. If lost, cancel and create another invitation." }
                }))
                div.secret-once { (ui::copyable(&link)) }
                (ui::facts(&[
                    ("Email", html! { (values.get("email")) }),
                    ("Expires", ui::time(expires)),
                ]))
            }),
        )
    }
}

/// Builds the address where an invitation is accepted.
fn accept_link(external_url: &str, organization: &str, secret: &str) -> String {
    with_query(
        &format!(
            "{}/-/org/{organization}/invitations/accept",
            external_url.trim_end_matches('/')
        ),
        &[("token", secret)],
    )
}

/// Cancels an invitation nobody has accepted yet.
pub(super) struct CancelInvitation;

async fn load(cx: &Cx, values: &Values) -> Result<pb::Invitation, PageError> {
    let id = values.integer("id").ok_or(PageError::NotFound)?;
    list(cx)
        .await?
        .into_iter()
        .find(|invitation| invitation.invitation_id == id)
        .ok_or(PageError::NotFound)
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for CancelInvitation {
    fn meta(&self) -> Meta {
        Meta {
            key: "invitation-cancel",
            permission: "members.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let invitation = load(cx, values).await?;
        let places = Places::load(cx).await?;
        Ok(
            Form::new("Cancel invitation", cx.page_href("members")).step(
                Step::new("")
                    .aside(ui::facts(&[
                        ("Email", html! { (invitation.email) }),
                        ("Role", html! { (roles::label(&invitation.role)) }),
                        ("Scope", html! { (places.describe(&invitation.scope)) }),
                    ]))
                    .field(Field::hidden("id", invitation.invitation_id.to_string()))
                    .field(Field::hidden("version", invitation.resource_version)),
            ),
        )
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let invitation = load(cx, values).await?;
        let places = Places::load(cx).await?;
        let scope = places.describe(&invitation.scope);
        let response = cx
            .svc
            .plan_cancel_invitation(
                cx.auth(),
                pb::PlanCancelInvitationRequest {
                    org_slug: cx.org_slug()?.to_string(),
                    invitation_id: invitation.invitation_id,
                    expected_resource_version: values.get("version").to_string(),
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        Ok(Review::planned(
            response,
            format!("cancel invitation for {} in {scope}.", invitation.email),
        )?
        .change(Change::remove("Email", &invitation.email))
        .change(Change::remove("Role", roles::label(&invitation.role)))
        .change(Change::remove("Scope", scope))
        .consequence("Invite URL stops working immediately.")
        .confirm("Cancel invitation"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        cx.svc
            .apply_cancel_invitation(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
            .await?;
        Ok(Receipt::done(
            "Invitation cancelled",
            cx.page_href("members"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_link_survives_special_characters_in_the_secret() {
        assert_eq!(
            accept_link("https://hub.example.com/", "acme", "a+b/c="),
            "https://hub.example.com/-/org/acme/invitations/accept?token=a%2Bb%2Fc%3D"
        );
    }
}
