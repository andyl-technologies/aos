//! Who can do what, and changing it.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::Page;
use super::{invitations, roles};
use crate::service::RpcError;
use crate::web::console::manage::action::{
    Action, Change, Confirmed, Meta, Receipt, Review, Risk, confirm,
};
use crate::web::console::manage::cx::{Cx, PAGE_SIZE, collect};
use crate::web::console::manage::form::{Choice, Errors, Field, Form, Rule, Step, Suggestion};
use crate::web::console::manage::pages::organization::places::Places;
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

const PERSON: &str = "user";
const SERVICE_ACCOUNT: &str = "service_account";

/// Lists direct members of the selected place, and invitations.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let places = Places::load(cx).await?;
    let place = places.selected(cx.query.get("scope"))?;
    let whole_organization = place.key == places.organization_key();
    let response = cx
        .svc
        .list_memberships(
            cx.auth(),
            pb::ListMembershipsRequest {
                scope: place.key.clone(),
                principal_kind: String::new(),
                page_size: PAGE_SIZE,
                page_token: cx.query.get("page").to_string(),
            },
        )
        .await?;
    let rows: Vec<_> = response
        .memberships
        .iter()
        .map(|member| row(cx, member))
        .collect();
    let scope = place.key.as_str();
    let add = ui::button_secondary(
        "Grant role",
        &cx.action_href_with("member-add", &[("scope", scope)]),
    );
    let invite = ui::button(
        "Invite member",
        &cx.action_href_with("invitation-create", &[("scope", scope)]),
    );
    let table = ui::table(
        "Members",
        &["Member", "Role", "Actions"],
        &rows,
        ui::empty("No members", Some(add.clone())),
    );
    let next = (!response.next_page_token.is_empty())
        .then(|| cx.here_with(&[("scope", scope), ("page", &response.next_page_token)]));
    let first = cx
        .query
        .contains("page")
        .then(|| cx.here_with(&[("scope", scope)]));

    let owners = if whole_organization {
        owners(cx, places.organization_key()).await?.len()
    } else {
        0
    };
    let body = html! {
        (places.picker(cx, scope))
        @if owners == 1 {
            (ui::note(Tone::Warn, "Single owner", html! {
                p { "Single owner. Add a second to prevent lockout." }
            }))
        }
        (ui::section(
            if whole_organization { "Members" } else { "Direct roles" },
            html! { (ui::filterable("members", rows.len(), table)) (ui::pager(first.as_deref(), next.as_deref())) },
        ))
        (invitations::section(cx, &places).await?)
        (roles::reference())
    };
    Ok(Page::new("Members", body).action(invite).action(add))
}

fn row(cx: &Cx, member: &pb::MembershipResponse) -> Vec<Html> {
    let change = |key| {
        cx.action_href_with(
            key,
            &[
                ("kind", &member.principal_kind),
                ("who", &member.principal_ref),
                ("scope", &member.scope),
            ],
        )
    };
    let display = display_name(&member.principal_kind, &member.principal_ref);
    vec![
        html! {
            (display)
            @if is_viewer(cx, &member.principal_kind, &member.principal_ref) { " " (ui::badge(Tone::Quiet, "You")) }
            small { @if member.principal_kind == SERVICE_ACCOUNT { "Service account" } @else { "Member" } }
        },
        html! { (roles::label(&member.role)) },
        html! {
            // Only owners may touch owners; the service refuses anyone else.
            @if member.role != "owner" || cx.allows("iam.admin") {
                a href=(change("member-role")) aria-label=(format!("Change role for {display}")) { "Change role" }
                " "
                a href=(change("member-remove")) aria-label=(format!("Remove {display}")) { "Remove" }
            }
        },
    ]
}

/// Shows a service account by its own name, without the organization prefix.
fn display_name<'a>(kind: &str, reference: &'a str) -> &'a str {
    if kind == SERVICE_ACCOUNT {
        reference
            .split_once('/')
            .map_or(reference, |(_, name)| name)
    } else {
        reference
    }
}

fn is_viewer(cx: &Cx, kind: &str, reference: &str) -> bool {
    kind == PERSON && reference.eq_ignore_ascii_case(&cx.email)
}

/// Lists the people who own the organization directly.
async fn owners(cx: &Cx, organization_key: &str) -> Result<Vec<String>, RpcError> {
    let members = people(cx, organization_key).await?;
    Ok(members
        .into_iter()
        .filter(|member| member.role == "owner")
        .map(|member| member.principal_ref)
        .collect())
}

async fn people(cx: &Cx, scope: &str) -> Result<Vec<pb::MembershipResponse>, RpcError> {
    collect(|page_token| async move {
        cx.svc
            .list_memberships(
                cx.auth(),
                pb::ListMembershipsRequest {
                    scope: scope.to_string(),
                    principal_kind: PERSON.to_string(),
                    page_size: PAGE_SIZE,
                    page_token,
                },
            )
            .await
            .map(|page| (page.memberships, page.next_page_token))
    })
    .await
}

/// Loads one direct role; `role` is empty when there is none.
pub(super) async fn current(
    cx: &Cx,
    kind: &str,
    who: &str,
    scope: &str,
) -> Result<pb::MembershipResponse, RpcError> {
    cx.svc
        .get_membership(
            cx.auth(),
            pb::GetMembershipRequest {
                principal_kind: kind.to_string(),
                principal_ref: who.to_string(),
                scope: scope.to_string(),
            },
        )
        .await
}

/// One role to give, change, or take away.
struct RoleChange<'a> {
    kind: &'a str,
    who: &'a str,
    scope: &'a str,
    /// Empty to remove the role.
    role: &'a str,
}

impl RoleChange<'_> {
    /// Plans the change and adds the warnings the service does not give.
    async fn plan(&self, cx: &Cx, key: &str) -> Result<Review, ActionError> {
        let places = Places::load(cx).await?;
        places.selected(self.scope)?;
        let before = current(cx, self.kind, self.who, self.scope).await?;
        let owners = owners(cx, places.organization_key()).await?;
        let response = cx
            .svc
            .plan_set_membership(
                cx.auth(),
                pb::PlanSetMembershipRequest {
                    principal_kind: self.kind.to_string(),
                    principal_ref: self.who.to_string(),
                    scope: self.scope.to_string(),
                    role: self.role.to_string(),
                    expected_resource_version: before.resource_version,
                    idempotency_key: key.to_string(),
                },
            )
            .await?;
        let who = display_name(self.kind, self.who);
        let place = places.describe(self.scope);
        let summary = match (before.role.as_str(), self.role) {
            (_, "") => format!("remove {who} from {place}."),
            ("", role) => format!(
                "make {who} {} of {place}.",
                with_article(roles::label(role))
            ),
            (_, role) => format!(
                "change {who} to {} of {place}.",
                with_article(roles::label(role))
            ),
        };
        let mut review = Review::planned(response, summary)?;
        review = match (before.role.as_str(), self.role) {
            (from, "") => review
                .change(Change::remove("Member", who))
                .change(Change::remove("Scope", &place))
                .change(Change::remove("Role", roles::label(from)))
                .consequence("Access ends immediately, including active browser sessions."),
            ("", to) => review
                .change(Change::add("Member", who))
                .change(Change::add("Role", roles::label(to)))
                .change(Change::add("Scope", &place))
                .consequence(roles::about(to)),
            (from, to) => review
                .changes([Change::update("Role", roles::label(from), roles::label(to))])
                .consequence(roles::about(to)),
        };

        let organization_wide = self.scope == places.organization_key();
        if self.role.is_empty() {
            review = review.consequence(if organization_wide {
                "Direct roles on individual projects, registries, or caches remain."
            } else {
                "Organization-level roles remain unaffected."
            });
            if self.kind == SERVICE_ACCOUNT {
                review = review.consequence("Automation using this service account may fail.");
            }
        }
        let steps_down = before.role == "owner" && self.role != "owner";
        if steps_down && organization_wide && self.kind == PERSON && owners.len() <= 1 {
            review = review.blocker(format!(
                "{who} is the single owner. Add a second owner first."
            ));
        }
        if is_viewer(cx, self.kind, self.who) && before.role != self.role {
            review = review.warning(if self.role.is_empty() {
                "Removing your own access takes effect immediately and cannot be self-reversed."
            } else {
                "Changing your own role may prevent reversing it."
            });
        }
        if self.role == "owner" && before.role != "owner" {
            review = review
                .warning("Owners can remove other owners, edit SSO, and delete this organization.");
        }
        Ok(review)
    }
}

fn with_article(role: &str) -> String {
    let article = if role.starts_with(['A', 'E', 'I', 'O', 'U']) {
        "an"
    } else {
        "a"
    };
    format!("{article} {}", role.to_lowercase())
}

async fn apply(
    cx: &Cx,
    confirmed: &Confirmed,
    message: &str,
    scope: &str,
) -> Result<Receipt, RpcError> {
    cx.svc
        .apply_set_membership(cx.auth(), confirm!(confirmed, ApplyTopologyPlanRequest))
        .await?;
    let members =
        crate::web::console::manage::cx::with_query(&cx.page_href("members"), &[("scope", scope)]);
    Ok(Receipt::done(message, members))
}

/// Gives a role to an account that already exists.
pub(super) struct AddMember;

/// Returns the account the draft selects.
fn selected_account(values: &Values) -> (&str, &str) {
    if values.get("kind") == SERVICE_ACCOUNT {
        (SERVICE_ACCOUNT, values.get("account"))
    } else {
        (PERSON, values.get("email"))
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for AddMember {
    fn meta(&self) -> Meta {
        Meta {
            key: "member-add",
            permission: "members.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let places = Places::load(cx).await?;
        let accounts = super::identity::service_accounts(cx).await?;
        let mut form = Form::new("Grant role", cx.page_href("members"));
        // Without service accounts there is nothing to choose between.
        if accounts.is_empty() {
            form = form
                .field(Field::hidden("kind", PERSON))
                .field(email_field());
        } else {
            let choices = accounts
                .iter()
                .map(|account| {
                    Choice::new(
                        format!("{}/{}", account.org_slug, account.name),
                        &account.name,
                    )
                })
                .collect();
            form = form
                .field(
                    Field::cards(
                        "kind",
                        "Type",
                        vec![
                            Choice::new(PERSON, "Person"),
                            Choice::new(SERVICE_ACCOUNT, "Service account"),
                        ],
                    )
                    .value(PERSON)
                    .required(),
                )
                .field(email_field().when("kind", &[PERSON]))
                .field(
                    Field::select("account", "Service account", choices)
                        .required()
                        .when("kind", &[SERVICE_ACCOUNT]),
                );
        }
        Ok(form.field(places.field()).field(roles::field(cx, "")))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        let (kind, who) = selected_account(values);
        if who.is_empty() || (kind == PERSON && !who.contains('@')) {
            return Ok(errors);
        }
        let places = Places::load(cx).await?;
        let place = places.selected(values.get("scope"))?;
        let field = if kind == PERSON { "email" } else { "account" };
        match current(cx, kind, who, &place.key).await {
            Ok(member) if !member.role.is_empty() => {
                errors.insert(
                    field.to_string(),
                    format!(
                        "Already holds {} on {}. Change role from Members.",
                        roles::label(&member.role),
                        places.describe(&place.key)
                    ),
                );
            }
            Ok(_) => {}
            Err(error) if error.code() == "not_found" => {
                errors.insert(
                    field.to_string(),
                    "No account for this email. Send an invitation instead.".to_string(),
                );
            }
            Err(error) => return Err(error.into()),
        }
        Ok(errors)
    }

    async fn suggest(
        &self,
        cx: &Cx,
        field: &str,
        query: &str,
        _values: &Values,
    ) -> Result<Vec<Suggestion>, PageError> {
        if field != "email" {
            return Ok(Vec::new());
        }
        let query = query.to_lowercase();
        Ok(people(cx, &cx.scope_key().await?)
            .await?
            .into_iter()
            .filter(|member| member.principal_ref.to_lowercase().contains(&query))
            .take(10)
            .map(|member| Suggestion {
                label: member.principal_ref.clone(),
                about: format!("{} (organization)", roles::label(&member.role)),
                value: member.principal_ref,
            })
            .collect())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let (kind, who) = selected_account(values);
        let review = RoleChange {
            kind,
            who,
            scope: values.get("scope"),
            role: values.get("role"),
        }
        .plan(cx, key)
        .await?;
        Ok(review.confirm("Grant role"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply(cx, confirmed, "Role granted", values.get("scope")).await
    }
}

fn email_field() -> Field {
    Field::combobox("email", "Email")
        .hint("Account must already exist. Invite new users instead.")
        .placeholder("name@example.com")
        .required()
        .rule(Rule::Email)
}

/// Hidden fields that identify an existing role.
fn target_fields(form: Form, values: &Values) -> Form {
    form.field(Field::hidden("kind", values.get("kind")))
        .field(Field::hidden("who", values.get("who")))
        .field(Field::hidden("scope", values.get("scope")))
}

/// Loads an existing role named by the query, or reports it missing.
async fn existing(cx: &Cx, values: &Values) -> Result<pb::MembershipResponse, PageError> {
    let member = current(
        cx,
        values.get("kind"),
        values.get("who"),
        values.get("scope"),
    )
    .await?;
    if member.role.is_empty() {
        Err(PageError::NotFound)
    } else {
        Ok(member)
    }
}

/// Changes the role of a member.
pub(super) struct ChangeRole;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ChangeRole {
    fn meta(&self) -> Meta {
        Meta {
            key: "member-role",
            permission: "members.manage",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let member = existing(cx, values).await?;
        let places = Places::load(cx).await?;
        let who = display_name(&member.principal_kind, &member.principal_ref);
        let form = Form::new("Change role", cx.page_href("members")).step(
            Step::new("")
                .aside(ui::facts(&[
                    ("Member", html! { (who) }),
                    ("Scope", html! { (places.describe(&member.scope)) }),
                ]))
                .field(roles::field(cx, &member.role)),
        );
        Ok(target_fields(form, values))
    }

    async fn check(&self, cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let member = existing(cx, values).await?;
        Ok((member.role == values.get("role"))
            .then(|| {
                (
                    "role".to_string(),
                    "Already holds this role. Choose another.".to_string(),
                )
            })
            .into_iter()
            .collect())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let review = RoleChange {
            kind: values.get("kind"),
            who: values.get("who"),
            scope: values.get("scope"),
            role: values.get("role"),
        }
        .plan(cx, key)
        .await?;
        Ok(review.confirm("Change role"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply(cx, confirmed, "Role changed", values.get("scope")).await
    }
}

/// Takes a member's role away.
pub(super) struct RemoveMember;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for RemoveMember {
    fn meta(&self) -> Meta {
        Meta {
            key: "member-remove",
            permission: "members.manage",
            risk: Risk::Destructive,
        }
    }

    async fn form(&self, cx: &Cx, values: &Values) -> Result<Form, PageError> {
        let member = existing(cx, values).await?;
        let places = Places::load(cx).await?;
        let who = display_name(&member.principal_kind, &member.principal_ref);
        let form = Form::new("Remove member", cx.page_href("members")).step(Step::new("").aside(
            ui::facts(&[
                ("Member", html! { (who) }),
                ("Role", html! { (roles::label(&member.role)) }),
                ("Scope", html! { (places.describe(&member.scope)) }),
            ]),
        ));
        Ok(target_fields(form, values))
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let review = RoleChange {
            kind: values.get("kind"),
            who: values.get("who"),
            scope: values.get("scope"),
            role: "",
        }
        .plan(cx, key)
        .await?;
        Ok(review.confirm("Remove member"))
    }

    async fn apply(
        &self,
        cx: &Cx,
        values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        apply(cx, confirmed, "Member removed", values.get("scope")).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_read_naturally_in_a_sentence() {
        assert_eq!(with_article("Owner"), "an owner");
        assert_eq!(with_article("Viewer"), "a viewer");
    }

    #[test]
    fn the_hidden_account_field_never_wins() {
        let person = Values::from_body(b"kind=user&email=a@example.com&account=acme/ci");
        assert_eq!(selected_account(&person), (PERSON, "a@example.com"));
        let account =
            Values::from_body(b"kind=service_account&email=a@example.com&account=acme/ci");
        assert_eq!(selected_account(&account), (SERVICE_ACCOUNT, "acme/ci"));
    }

    #[test]
    fn service_accounts_are_shown_without_the_organization() {
        assert_eq!(display_name(SERVICE_ACCOUNT, "acme/ci"), "ci");
        assert_eq!(display_name(PERSON, "a@example.com"), "a@example.com");
    }
}
