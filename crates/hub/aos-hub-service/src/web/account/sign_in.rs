//! The sign-in page and the steps that can follow it.
//!
//! One email field serves both the password and the email link, so nobody has
//! to work out which form is theirs. The password comes first where the Hub
//! allows it; otherwise the email link is the primary way in.

use aos_hub_model::clock::Instant;
use maud::{Html, html};

use super::destination::describe;
use super::passkeys::sign_in_button;
use super::{Width, alert, document, hidden, next_field, with_query};
use crate::web::chrome::SessionIndicator;
use crate::web::console::manage::ui;

/// What the sign-in page offers and has to explain.
#[derive(Clone, Debug, Default)]
pub(crate) struct SignIn<'a> {
    /// Why the previous attempt did not work.
    pub(crate) error: Option<&'a str>,
    /// Validated destination after signing in.
    pub(crate) next: Option<&'a str>,
    /// Whether this Hub accepts passwords.
    pub(crate) password: bool,
    /// Whether an email link was asked for explicitly. This skips the offer of
    /// optional single sign-on, never required single sign-on.
    pub(crate) email_link: bool,
    /// Whether any organization here has its own sign-in provider.
    pub(crate) sso: bool,
    /// Whether new accounts need an invitation before they can do anything.
    pub(crate) invite_only: bool,
    /// Address to start with.
    pub(crate) email: Option<&'a str>,
    /// Who this browser is already signed in as.
    pub(crate) session: SessionIndicator,
}

/// Renders the sign-in page.
pub(crate) fn page(options: &SignIn<'_>, started: Instant) -> String {
    let password_first = options.password && !options.email_link;
    let body = html! {
        h1 { "Sign in" }
        @if let Some(error) = options.error { (alert(error)) }
        (already_signed_in(options))
        (destination(options.next))

        @if password_first { (password_form(options)) } @else { (email_link_form(options)) }

        section.alternatives aria-label="Other ways to sign in" {
            p.divider { span { "or" } }
            (sign_in_button("Sign in with a passkey", options.next))
            @if options.password && options.email_link {
                a.button.secondary
                    href=(with_query("/login", &[("email", options.email), ("next", options.next)])) {
                    "Use a password"
                }
            }
            @if options.sso { (organization_form(options.next)) }
        }
        (first_time(options.invite_only))
    };
    document("Sign in", Width::Focused, &options.session, started, body)
}

fn already_signed_in(options: &SignIn<'_>) -> Html {
    html! {
        @if let Some(email) = &options.session.email {
            div.notice {
                strong.notice-title { "You're already signed in as " (email) }
                p {
                    a href=(options.next.unwrap_or("/")) { "Continue as " (email) }
                    ", sign in again below, or "
                    a href=(with_query("/logout", &[("next", options.next)])) { "sign out" }
                    " to use another account."
                }
            }
        }
    }
}

fn destination(next: Option<&str>) -> Html {
    html! {
        @if let Some(place) = next.and_then(describe) {
            p.lead { "After you sign in, you'll go to " strong { (place) } "." }
        }
    }
}

fn email_input(options: &SignIn<'_>) -> Html {
    html! {
        label.field-row {
            span.label { "Email" }
            input type="email" name="email" required maxlength="320" autocomplete="username"
                inputmode="email" autofocus[options.email.is_none()] value=[options.email];
        }
    }
}

fn password_form(options: &SignIn<'_>) -> Html {
    html! {
        form method="post" action="/login/password" {
            (next_field(options.next))
            (email_input(options))
            label.field-row {
                span.label { "Password" }
                input type="password" name="password" required maxlength="1024"
                    autocomplete="current-password" autofocus[options.email.is_some()];
            }
            div.actions {
                button.primary type="submit" { "Sign in" }
                // Skipping validation lets the shared form be sent without a
                // password; the server checks the address either way.
                button.secondary type="submit" formaction="/login" formnovalidate {
                    "Email me a sign-in link"
                }
            }
            p.hint {
                "No password, or forgot it? Enter your email and choose the link. "
                "It works once and expires in 15 minutes."
            }
        }
    }
}

fn email_link_form(options: &SignIn<'_>) -> Html {
    html! {
        form method="post" action="/login" {
            (next_field(options.next))
            @if options.email_link { (hidden("mode", "magic")) }
            (email_input(options))
            div.actions { button.primary type="submit" { "Email me a sign-in link" } }
            p.hint { "The link works once and expires in 15 minutes." }
        }
    }
}

fn organization_form(next: Option<&str>) -> Html {
    html! {
        details.disclosure {
            summary { "Sign in through your organization" }
            form method="post" action="/auth/sso" {
                (next_field(next))
                label.field-row {
                    span.label { "Organization name" }
                    input type="text" name="org" required autocomplete="organization"
                        autocapitalize="none" spellcheck="false" aria-describedby="sso-hint";
                }
                p.hint id="sso-hint" {
                    "The short name in the organization's address, such as "
                    code { "acme" } " in " code { "/-/org/acme" } "."
                }
                div.actions { button.secondary type="submit" { "Continue" } }
            }
        }
    }
}

fn first_time(invite_only: bool) -> Html {
    html! {
        p.hint.first-time {
            strong { "New here? " }
            "Ask for a sign-in link. Opening it creates your account. "
            @if invite_only {
                "Organizations on this Hub are by invitation, so ask an administrator to invite you."
            }
        }
    }
}

/// Renders the page shown after a sign-in link was requested.
///
/// The wording is the same whether or not the address has an account.
/// `dev_link` shows the link itself and is only set in development mode.
pub(crate) fn link_sent(
    email: &str,
    next: Option<&str>,
    dev_link: Option<&str>,
    session: &SessionIndicator,
    started: Instant,
) -> String {
    let again = with_query(
        "/login",
        &[
            ("mode", Some("magic")),
            ("email", Some(email)),
            ("next", next),
        ],
    );
    let body = html! {
        h1 { "Check your email" }
        p.lead { "If " strong { (email) } " can receive mail, a sign-in link is on its way." }
        ol.steps {
            li { "Open the message on the device you want to sign in on." }
            li { "Follow the link and choose " strong { "Continue signing in" } "." }
        }
        p.hint { "The link works once and expires in 15 minutes." }
        @if let Some(link) = dev_link {
            div.notice.notice-warn {
                strong.notice-title { "Development mode" }
                p { "No email was sent. " a href=(link) { "Open the sign-in link" } }
            }
        }
        section.alternatives {
            h2 { "No message after a few minutes?" }
            p {
                "Check your spam folder and the spelling of the address, then "
                a href=(again) { "try again" }
                ". If nothing arrives, ask the people who run this Hub whether it can send mail."
            }
        }
    };
    document("Check your email", Width::Focused, session, started, body)
}

/// Renders the choice between an organization's own sign-in and an email link.
///
/// Shown when the address belongs to an organization that offers, but does not
/// require, single sign-on.
pub(crate) fn organization_offer(
    email: &str,
    org_slug: &str,
    next: Option<&str>,
    session: &SessionIndicator,
    started: Instant,
) -> String {
    let email_link = with_query(
        "/login",
        &[
            ("mode", Some("magic")),
            ("email", Some(email)),
            ("next", next),
        ],
    );
    let body = html! {
        h1 { "Sign in with " (org_slug) }
        p.lead {
            strong { (email) } " can sign in through " (org_slug)
            "'s own sign-in page, with the account you use for work."
        }
        form method="post" action="/auth/sso" {
            (hidden("org", org_slug))
            (next_field(next))
            div.actions {
                button.primary type="submit" { "Continue to " (org_slug) }
                (ui::button_secondary("Use an email link instead", &email_link))
            }
        }
    };
    document("Sign in", Width::Focused, session, started, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn position(html: &str, needle: &str) -> usize {
        html.find(needle)
            .unwrap_or_else(|| panic!("missing {needle}: {html}"))
    }

    #[test]
    fn password_is_the_primary_way_in_when_the_hub_allows_it() {
        let html = page(
            &SignIn {
                password: true,
                next: Some("/-/org/acme"),
                ..Default::default()
            },
            Instant::now(),
        );

        let password = position(&html, "action=\"/login/password\"");
        let link = position(&html, "formaction=\"/login\"");
        let passkey = position(&html, "data-passkey=\"sign-in\"");
        assert!(password < link && link < passkey);
        assert_eq!(html.matches("name=\"email\"").count(), 1);
        assert!(html.contains("name=\"next\" value=\"/-/org/acme\""));
        assert!(html.contains("the organization acme"));
        assert!(!html.contains("action=\"/auth/sso\""));
    }

    #[test]
    fn email_link_is_primary_without_passwords_and_keeps_its_mode() {
        let html = page(
            &SignIn {
                email_link: true,
                email: Some("user@acme.example"),
                ..Default::default()
            },
            Instant::now(),
        );

        assert!(!html.contains("action=\"/login/password\""));
        assert!(!html.contains("Use a password"));
        assert!(html.contains("name=\"mode\" value=\"magic\""));
        assert!(html.contains("value=\"user@acme.example\""));
    }

    #[test]
    fn requesting_a_link_never_says_whether_an_account_exists() {
        let html = link_sent(
            "a@example.test",
            None,
            None,
            &SessionIndicator::anonymous(),
            Instant::now(),
        );

        assert!(!html.contains("has an account"));
        assert!(!html.contains("Development mode"));
    }
}
