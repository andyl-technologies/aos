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

/// Renders sign-up, sign-in, and the instance's administrators.
pub(super) async fn page(cx: &Cx) -> Result<Page, PageError> {
    let settings = settings::load(cx).await?.values;
    let change = |key: &str| ui::button_secondary("Change", &cx.action_href(key));

    let body = html! {
        (ui::section_with("Who can join", "Who may create an organization without being invited.", change("signup-policy"), ui::facts(&[
            ("New organizations", html! { strong { (policy_label(&settings.signup_policy)) } " " span.dim { (policy_about(&settings.signup_policy)) } }),
            ("Allowed email domains", html! { (domains_label(&settings)) }),
        ])))
        (ui::section_with("Signing in", "", change("signin-policy"), ui::facts(&[
            ("Passwords", sign_in_label(settings.password_login)),
            ("Always available", html! { "Passkeys, emailed sign-in links, and single sign-on where an organization has set it up" }),
            ("Stay signed in for", html! { (session_label(settings.session_lifetime_secs)) }),
        ])))
        (access::administrators(cx).await?)
    };
    Ok(Page::new("Identity and sign-up", body)
        .lead("Decide who can join this Hub, how they sign in, and who runs it."))
}

pub(super) fn policy_label(policy: &str) -> &str {
    match policy {
        OPEN => "Anyone",
        INVITE_ONLY | "" => "By invitation only",
        other => other,
    }
}

fn policy_about(policy: &str) -> &'static str {
    if policy == OPEN {
        "Anyone who can receive a sign-in email can create an organization."
    } else {
        "People join when an existing organization invites them."
    }
}

fn domains_label(settings: &pb::InstanceSettings) -> String {
    if settings.signup_policy != OPEN {
        "Not used while joining is by invitation".to_string()
    } else if settings.signup_domains.is_empty() {
        "Any domain".to_string()
    } else {
        settings.signup_domains.join(", ")
    }
}

fn sign_in_label(password: bool) -> Html {
    if password {
        ui::badge(Tone::Good, "Allowed")
    } else {
        ui::badge(Tone::Quiet, "Turned off")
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
        Ok(Form::new("Who can join", cx.page_href("identity"))
            .intro("This doesn't affect people who already belong to an organization, or anyone you invite.")
            .field(
                Field::cards("policy", "Who can create an organization?", choices)
                    .value(settings.signup_policy)
                    .required(),
            )
            .field(
                Field::area("domains", "Allowed email domains", 4)
                    .hint("One per line. Leave empty to allow every domain.")
                    .help("Limits first-time sign-ups to addresses you trust, such as your company's domain. Subdomains have to be listed separately.")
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
                    format!("“{domain}” isn't a domain. Enter only the part after the @, like example.com."),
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
            return Err(ActionError::field(
                "policy",
                "Nothing has changed yet. Choose something different to continue.",
            ));
        }
        let response = settings::plan(cx, &current, key, &writes).await?;

        let after = pb::InstanceSettings {
            signup_policy: policy.to_string(),
            signup_domains: allowed.clone(),
            ..Default::default()
        };
        let mut review = Review::planned(response, "change who can join this Hub.")?
            .changes([
                Change::update(
                    "Who can create an organization",
                    policy_label(&current.values.signup_policy),
                    policy_label(policy),
                ),
                Change::update(
                    "Allowed email domains",
                    domains_label(&current.values),
                    domains_label(&after),
                ),
            ])
            .consequence("Existing organizations and their members aren't affected.");
        if policy != OPEN {
            review = review.consequence(
                "New people need an invitation. Administrators can still create organizations.",
            );
        } else if allowed.is_empty() {
            review = review.warning(
                "anyone on the internet who can reach this Hub will be able to create an organization and use its storage",
            );
        } else {
            review = review.consequence(format!(
                "People with an address at {} can sign up on their own.",
                allowed.join(" or ")
            ));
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
        Ok(Form::new("Signing in", cx.page_href("identity"))
            .intro("Passkeys, emailed sign-in links, and single sign-on always stay available.")
            .field(
                Field::switch("password", "Allow signing in with a password")
                    .hint("Turn this off when everyone uses passkeys or single sign-on.")
                    .on(settings.password_login),
            )
            .field(
                Field::duration("session", "Stay signed in for")
                    .hint(format!("Leave blank for the Hub default, {}.", ui::duration(aos_hub_model::auth::session::ABSOLUTE_LIFETIME_SECS)))
                    .help("Shorter is safer on shared computers. Longer means signing in less often. People who are signed in now keep their current end time.")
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
                "Choose between 5 minutes and 365 days.".to_string(),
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
            return Err(ActionError::field(
                "session",
                "Nothing has changed yet. Change a setting to continue.",
            ));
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

        let allowed = |on: bool| if on { "Allowed" } else { "Turned off" };
        let mut review = Review::planned(response, "change how people sign in.")?.changes([
            Change::update(
                "Passwords",
                allowed(current.values.password_login),
                allowed(password),
            ),
            Change::update(
                "Stay signed in for",
                session_label(current.values.session_lifetime_secs),
                session_label(session),
            ),
        ]);
        if session != current.values.session_lifetime_secs {
            review = review
                .consequence("This applies the next time someone signs in. Current sessions keep their end time.");
        }
        if session != 0 && session < HOUR {
            review = review
                .warning("people will have to sign in again several times during a working day");
        }
        if current.values.password_login && !password {
            review = review.consequence("People who use a password must switch to a passkey, an emailed link, or single sign-on. Passwords are kept, so you can turn this back on.");
            let at_risk = password_only_owners(cx).await?;
            if !at_risk.is_empty() {
                review = review.warning(format!(
                    "administrators could be locked out: {} without a passkey will depend on sign-in emails or single sign-on. Test one of those in a private window first, or add a passkey",
                    at_risk.join(", ")
                ));
            }
        }
        if password && !current.values.password_login {
            review = review
                .consequence("People who have set a password can use it again straight away.");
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
