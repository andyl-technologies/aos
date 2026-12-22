//! Who may start an organization, how people sign in, and who administers
//! the instance.

use aos_hub_api as pb;
use maud::{Html, html};

use super::super::access;
use super::settings::{self, session_label};
use crate::service::RpcError;
use crate::web::console::manage::action::{Action, Change, Confirmed, Meta, Receipt, Review, Risk};
use crate::web::console::manage::cx::Cx;
use crate::web::console::manage::form::{Choice, Errors, Field, Form};
use crate::web::console::manage::pages::Page;
use crate::web::console::manage::problem::{ActionError, PageError};
use crate::web::console::manage::ui::{self, Tone};
use crate::web::console::manage::values::Values;

const OPEN: &str = "open";
const INVITE_ONLY: &str = "invite_only";
const HOUR: i64 = 3_600;
const YEAR: i64 = 365 * 24 * HOUR;

/// Renders sign-up, sign-in, and instance administrators.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let (settings, members) =
        futures_util::future::join(settings::load(cx), access::members_at(cx, "instance")).await;
    let settings = settings?.values;
    let members = members?;
    let change = |key: &str| ui::button_secondary("Edit", &cx.action_href(key));

    let body = html! {
        (ui::section_with("Sign-up", change("signup-policy"), ui::facts(&[
            ("New organizations", html! { (policy_label(&settings.signup_policy)) }),
            ("Allowed domains", html! { (domains_label(&settings)) }),
        ])))
        (ui::section_with("Sign-in", change("signin-policy"), ui::facts(&[
            ("Password sign-in", sign_in_label(settings.password_login)),
            ("Always enabled", html! { "Passkeys, email links, and organization SSO" }),
            ("Session lifetime", html! { (session_label(settings.session_lifetime_secs)) }),
        ])))
        (administrators_section(cx, members))
    };
    Ok(Page::new("Identity and sign-up", body))
}

/// Renders the instance administrators table without a redundant inheritance column.
fn administrators_section(cx: &Cx, mut members: Vec<pb::MembershipResponse>) -> Html {
    let owners = access::human_owners(&members);
    members.sort_by(|left, right| {
        (left.principal_kind != "user", &left.principal_ref)
            .cmp(&(right.principal_kind != "user", &right.principal_ref))
    });
    let rows: Vec<Vec<Html>> = members
        .iter()
        .map(|member| {
            let is_self = member.principal_kind == "user"
                && member.principal_ref.eq_ignore_ascii_case(&cx.email);
            let subject = [
                ("kind", member.principal_kind.as_str()),
                ("who", member.principal_ref.as_str()),
                ("role", member.role.as_str()),
            ];
            vec![
                html! {
                    (member.principal_ref)
                    @if is_self { " " span.dim { "(you)" } }
                    @if member.principal_kind == "service_account" { small { "Service account" } }
                },
                html! { (role_label(&member.role)) },
                html! {
                    a href=(cx.action_href_with("access-change", &subject))
                        aria-label=(format!("Change role for {}", member.principal_ref)) {
                        "Change"
                    }
                    " "
                    a href=(cx.action_href_with("access-revoke", &subject[..2]))
                        aria-label=(format!("Remove {}", member.principal_ref)) {
                        "Remove"
                    }
                },
            ]
        })
        .collect();
    let add = ui::button("Add admin", &cx.action_href("access-grant"));
    ui::section_with(
        "Administrators",
        add.clone(),
        html! {
            @if owners == 1 {
                (ui::note(Tone::Warn, "Single owner", html! {
                    p { "Single owner. Add a second to prevent lockout." }
                }))
            }
            (ui::filterable(
                "administrators",
                rows.len(),
                ui::table(
                    "Administrators",
                    &["Member", "Role", "Actions"],
                    &rows,
                    ui::empty("No administrators", Some(add)),
                ),
            ))
        },
    )
}

fn role_label(role: &str) -> &str {
    match role {
        "owner" => "Owner",
        "admin" => "Admin",
        "maintainer" => "Maintainer",
        "developer" => "Developer",
        "viewer" => "Viewer",
        "" => "No access",
        other => other,
    }
}

pub(super) fn policy_label(policy: &str) -> &str {
    match policy {
        OPEN => "Open",
        INVITE_ONLY | "" => "Invite only",
        other => other,
    }
}

fn policy_about(policy: &str) -> &'static str {
    if policy == OPEN {
        "Any eligible email address can create an organization."
    } else {
        "Requires an invitation from an existing organization."
    }
}

fn domains_label(settings: &pb::InstanceSettings) -> String {
    if settings.signup_policy != OPEN {
        "Disabled (invite only)".to_string()
    } else if settings.signup_domains.is_empty() {
        "Any domain".to_string()
    } else {
        settings.signup_domains.join(", ")
    }
}

fn sign_in_label(password: bool) -> Html {
    if password {
        ui::badge(Tone::Good, "Enabled")
    } else {
        ui::badge(Tone::Quiet, "Disabled")
    }
}

/// Reads email domains, forgiving a leading "@" and mixed case.
fn domains(values: &Values) -> Vec<String> {
    let mut domains: Vec<String> = values
        .raw("domains")
        .split(|character: char| character == ',' || character.is_whitespace())
        .map(|domain| domain.trim_start_matches('@').to_lowercase())
        .filter(|domain| !domain.is_empty())
        .collect();
    domains.sort();
    domains.dedup();
    domains
}

fn is_domain(domain: &str) -> bool {
    domain.contains('.')
        && domain.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '-')
        })
}

/// Changes who may create an organization.
pub(super) struct ChangeSignUp;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ChangeSignUp {
    fn meta(&self) -> Meta {
        Meta {
            key: "signup-policy",
            permission: "iam.admin",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let settings = settings::load(cx).await?.values;
        let choices = [INVITE_ONLY, OPEN]
            .map(|policy| Choice::new(policy, policy_label(policy)).about(policy_about(policy)))
            .to_vec();
        Ok(Form::new("Sign-up policy", cx.page_href("identity"))
            .field(
                Field::cards("policy", "New organizations", choices)
                    .value(settings.signup_policy)
                    .required(),
            )
            .field(
                Field::area("domains", "Allowed domains", 4)
                    .hint("Exact domain match; list subdomains separately.")
                    .help("One domain per line. Blank allows any email domain.")
                    .placeholder("example.com")
                    .value(settings.signup_domains.join("\n"))
                    .when("policy", &[OPEN]),
            ))
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        if values.get("policy") != OPEN {
            return Ok(Errors::new());
        }
        Ok(domains(values)
            .into_iter()
            .find(|domain| !is_domain(domain))
            .map(|domain| {
                (
                    "domains".to_string(),
                    format!(
                        "“{domain}” is not a valid domain. Enter only the host, e.g. example.com."
                    ),
                )
            })
            .into_iter()
            .collect())
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let current = settings::load(cx).await?;
        let policy = values.get("policy");
        let mut writes = vec![("signup_policy", policy.to_string())];
        // The list is hidden while joining is by invitation, so keep it as it
        // is instead of clearing something the reader can't see.
        let allowed = if policy == OPEN {
            let allowed = domains(values);
            writes.push(("signup_domains", allowed.join(",")));
            allowed
        } else {
            current.values.signup_domains.clone()
        };
        let changed = policy != current.values.signup_policy || {
            let mut before = current.values.signup_domains.clone();
            before.sort();
            policy == OPEN && before != allowed
        };
        if !changed {
            return Err(ActionError::field("policy", "No changes to save."));
        }
        let response = settings::plan(cx, &current, key, &writes).await?;

        let after = pb::InstanceSettings {
            signup_policy: policy.to_string(),
            signup_domains: allowed.clone(),
            ..Default::default()
        };
        let mut review = Review::planned(response, "update sign-up policy.")?
            .changes([
                Change::update(
                    "New organizations",
                    policy_label(&current.values.signup_policy),
                    policy_label(policy),
                ),
                Change::update(
                    "Allowed domains",
                    domains_label(&current.values),
                    domains_label(&after),
                ),
            ])
            .consequence("Existing organizations and members are unchanged.");
        if policy != OPEN {
            review = review.consequence(
                "New users require an invitation. Admins can still create organizations.",
            );
        } else if allowed.is_empty() {
            review = review.warning(
                "any reachable email address can create an organization and use shared storage",
            );
        } else {
            review = review.consequence(format!("Sign-up restricted to: {}.", allowed.join(", ")));
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        settings::apply(cx, confirmed).await?;
        Ok(Receipt::done(
            "Sign-up settings saved",
            cx.page_href("identity"),
        ))
    }
}

/// Finds instance owners who would lose the only sign-in method the Hub can
/// see they have. They would then depend on a sign-in email arriving.
async fn password_only_owners(cx: &Cx) -> Result<Vec<String>, ActionError> {
    let members = access::members_at(cx, "instance").await?;
    let mut found = Vec::new();
    for owner in members
        .into_iter()
        .filter(|member| member.principal_kind == "user" && member.role == "owner")
    {
        let db = &cx.deps.db;
        let Some(user) = db
            .user_by_email(&owner.principal_ref)
            .await
            .map_err(RpcError::internal)?
        else {
            continue;
        };
        let has_passkey = !db
            .list_user_credentials(user)
            .await
            .map_err(RpcError::internal)?
            .is_empty();
        if !has_passkey {
            found.push(owner.principal_ref);
        }
    }
    Ok(found)
}

/// Changes password sign-in and session length.
pub(super) struct ChangeSignIn;

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Action for ChangeSignIn {
    fn meta(&self) -> Meta {
        Meta {
            key: "signin-policy",
            permission: "iam.admin",
            risk: Risk::Review,
        }
    }

    async fn form(&self, cx: &Cx, _values: &Values) -> Result<Form, PageError> {
        let settings = settings::load(cx).await?.values;
        Ok(Form::new("Sign-in policy", cx.page_href("identity"))
            .field(
                Field::switch("password", "Password sign-in")
                    .hint("Disable when all users use passkeys or SSO.")
                    .on(settings.password_login),
            )
            .field(
                Field::duration("session", "Session lifetime")
                    .hint(format!(
                        "Blank = {} default. Applies to new sessions only.",
                        ui::duration(aos_hub_model::auth::session::ABSOLUTE_LIFETIME_SECS)
                    ))
                    .base_units(settings.session_lifetime_secs),
            ))
    }

    async fn check(&self, _cx: &Cx, values: &Values) -> Result<Errors, PageError> {
        let mut errors = Errors::new();
        if values
            .quantity("session")
            .is_some_and(|seconds| seconds != 0 && !(300..=YEAR).contains(&seconds))
        {
            errors.insert(
                "session".to_string(),
                "Must be between 5 minutes and 365 days.".to_string(),
            );
        }
        Ok(errors)
    }

    async fn plan(&self, cx: &Cx, values: &Values, key: &str) -> Result<Review, ActionError> {
        let current = settings::load(cx).await?;
        let password = values.flag("password");
        let session = values.quantity("session").unwrap_or(0);
        if password == current.values.password_login
            && session == current.values.session_lifetime_secs
        {
            return Err(ActionError::field("session", "No changes to save."));
        }
        let response = settings::plan(
            cx,
            &current,
            key,
            &[
                ("password_login", settings::switch(password)),
                ("session_lifetime_secs", session.to_string()),
            ],
        )
        .await?;

        let allowed = |on: bool| if on { "Enabled" } else { "Disabled" };
        let mut review = Review::planned(response, "update sign-in policy.")?.changes([
            Change::update(
                "Password sign-in",
                allowed(current.values.password_login),
                allowed(password),
            ),
            Change::update(
                "Session lifetime",
                session_label(current.values.session_lifetime_secs),
                session_label(session),
            ),
        ]);
        if session != current.values.session_lifetime_secs {
            review = review
                .consequence("Applies to new sessions only; active sessions keep their expiry.");
        }
        if session != 0 && session < HOUR {
            review =
                review.warning("sessions shorter than 1 hour require frequent re-authentication");
        }
        if current.values.password_login && !password {
            review = review.consequence(
                "Users must sign in with passkeys, email links, or SSO. Stored passwords are preserved.",
            );
            let at_risk = password_only_owners(cx).await?;
            if !at_risk.is_empty() {
                review = review.warning(format!(
                    "owner lockout risk: {} lack passkeys and will depend on email links or SSO",
                    at_risk.join(", ")
                ));
            }
        }
        if password && !current.values.password_login {
            review = review.consequence("Users with stored passwords can sign in immediately.");
        }
        Ok(review)
    }

    async fn apply(
        &self,
        cx: &Cx,
        _values: &Values,
        confirmed: &Confirmed,
    ) -> Result<Receipt, RpcError> {
        settings::apply(cx, confirmed).await?;
        Ok(Receipt::done(
            "Sign-in settings saved",
            cx.page_href("identity"),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_forgive_common_ways_of_writing_them() {
        let values =
            Values::from_body(b"domains=%40Example.com%0D%0Aacme.dev%2C+example.com%0D%0A");
        assert_eq!(domains(&values), ["acme.dev", "example.com"]);
    }

    #[test]
    fn an_address_or_url_is_not_a_domain() {
        assert!(is_domain("mail.example.com"));
        for text in [
            "ada@example.com",
            "https://example.com",
            "example",
            "a..b",
            "-a.com",
        ] {
            assert!(!is_domain(text), "{text}");
        }
    }

    #[test]
    fn the_domain_list_is_not_presented_as_active_when_it_is_ignored() {
        let settings = pb::InstanceSettings {
            signup_policy: INVITE_ONLY.into(),
            signup_domains: vec!["example.com".into()],
            ..Default::default()
        };
        assert!(!domains_label(&settings).contains("example.com"));
    }
}
