//! Pages that ask for one deliberate confirmation.
//!
//! - Finishing an email-link sign-in. Opening the link changes nothing, because
//!   mail scanners open links too; the button on this page does.
//! - Confirming an identity again before a sensitive change.
//! - Signing out.

use aos_hub_model::clock::Instant;
use maud::html;

use super::destination::describe;
use super::passkeys::sign_in_button;
use super::{Width, alert, csrf_field, document, hidden, next_field, with_query};
use crate::web::chrome::SessionIndicator;
use crate::web::console::manage::ui;

/// An email link that is ready to be used.
#[derive(Clone, Debug)]
pub(crate) struct EmailLink<'a> {
    /// The one-time secret from the link.
    pub(crate) token: &'a str,
    /// Address the link was sent to.
    pub(crate) email: &'a str,
    /// Whether continuing creates the account.
    pub(crate) creates_account: bool,
    /// Validated destination after signing in.
    pub(crate) next: Option<&'a str>,
    /// Who this browser is already signed in as.
    pub(crate) session: SessionIndicator,
}

/// Renders the confirmation that finishes an email-link sign-in.
pub(crate) fn email_link(link: &EmailLink<'_>, started: Instant) -> String {
    let replaces = link
        .session
        .email
        .as_deref()
        .filter(|current| !current.eq_ignore_ascii_case(link.email));
    let title = if link.creates_account {
        "Create account"
    } else {
        "Confirm sign-in"
    };
    let body = html! {
        h1 { (title) }
        p.lead { strong { (link.email) } }
        @if let Some(place) = link.next.and_then(describe) {
            p { "Destination: " strong { (place) } }
        }
        @if let Some(current) = replaces {
            (ui::note(
                ui::Tone::Warn,
                &format!("Signed in as {current}"),
                html! { p { "Continuing switches this browser to " (link.email) "." } },
            ))
        }
        form method="post" action="/auth/magic" data-swap-form {
            (hidden("token", link.token))
            (next_field(link.next))
            div.actions {
                button.primary type="submit" autofocus { "Continue" }
                (ui::button_secondary("Cancel", "/"))
            }
        }
    };
    document(title, Width::Focused, &link.session, started, body)
}

/// Ways to confirm an identity, limited to what this account can use.
#[derive(Clone, Debug)]
pub(crate) struct Identity<'a> {
    /// The signed-in account.
    pub(crate) email: &'a str,
    /// Session-bound form token.
    pub(crate) csrf: &'a str,
    /// Validated page to return to.
    pub(crate) return_to: &'a str,
    /// Why the previous attempt did not work.
    pub(crate) error: Option<&'a str>,
    /// Whether the account has a password this Hub accepts.
    pub(crate) password: bool,
    /// Whether the account has a passkey.
    pub(crate) passkey: bool,
    /// Where to start the organization's sign-in, when it is required.
    pub(crate) required_sso: Option<&'a str>,
}

/// Renders the identity check that sensitive changes need.
pub(crate) fn identity(options: &Identity<'_>, started: Instant) -> String {
    let next = Some(options.return_to);
    let body = html! {
        h1 { "Confirm identity" }
        p.lead { "Requires authentication within the last 15 minutes." }
        @if let Some(error) = options.error { (alert(error)) }

        @if let Some(start) = options.required_sso {
            div.actions { (ui::button("Continue with SSO", start)) }
        } @else {
            @if options.password {
                form method="post" action="/-/reauth" {
                    (csrf_field(options.csrf))
                    (hidden("return_to", options.return_to))
                    // Lets password managers match the entry to this account.
                    input.visually-hidden type="email" value=(options.email) autocomplete="username"
                        readonly tabindex="-1" aria-hidden="true";
                    label.field-row {
                        span.label { "Password" }
                        input type="password" name="password" required maxlength="1024"
                            autocomplete="current-password" autofocus;
                    }
                    div.actions { button.primary type="submit" { "Confirm" } }
                }
                p.divider { span { "or" } }
            }
            @if options.passkey { (sign_in_button("Use passkey", next)) }
            form method="post" action="/login" {
                (hidden("email", options.email))
                (hidden("mode", "magic"))
                (next_field(next))
                div.actions {
                    button.secondary type="submit" { "Send email link" }
                }
            }
            p.hint {
                a href=(with_query("/login", &[("email", Some(options.email)), ("next", next)])) {
                    "Use organization SSO"
                }
            }
        }
    };
    document(
        "Confirm identity",
        Width::Focused,
        &SessionIndicator::signed_in(options.email),
        started,
        body,
    )
}

/// Renders the sign-out confirmation.
pub(crate) fn sign_out(email: &str, csrf: &str, next: Option<&str>, started: Instant) -> String {
    let body = html! {
        h1 { "Sign out" }
        p.lead { strong { (email) } }
        form method="post" action="/logout" {
            (csrf_field(csrf))
            (next_field(next))
            div.actions {
                button.primary type="submit" autofocus { "Sign out" }
                (ui::button_secondary("Cancel", next.unwrap_or("/")))
            }
        }
        p.hint {
            "Other browsers stay signed in. "
            a href="/-/account#sessions" { "Sign out everywhere" }
            "."
        }
    };
    document(
        "Sign out",
        Width::Focused,
        &SessionIndicator::signed_in(email),
        started,
        body,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(session: SessionIndicator) -> String {
        email_link(
            &EmailLink {
                token: "secret",
                email: "a@example.test",
                creates_account: false,
                next: None,
                session,
            },
            Instant::now(),
        )
    }

    #[test]
    fn email_links_are_finished_by_a_form_and_warn_before_switching_accounts() {
        let same = link(SessionIndicator::signed_in("A@example.test"));
        assert!(same.contains("method=\"post\" action=\"/auth/magic\""));
        assert!(!same.contains("Signed in as"));

        let other = link(SessionIndicator::signed_in("b@example.test"));
        assert!(other.contains("Signed in as b@example.test"));
    }

    #[test]
    fn required_single_sign_on_is_the_only_way_offered() {
        let html = identity(
            &Identity {
                email: "a@example.test",
                csrf: "token",
                return_to: "/-/account",
                error: None,
                password: true,
                passkey: true,
                required_sso: Some("/auth/oidc/start?org=acme"),
            },
            Instant::now(),
        );

        assert!(html.contains("href=\"/auth/oidc/start?org=acme\""));
        assert!(!html.contains("action=\"/-/reauth\""));
        assert!(!html.contains("data-passkey"));
    }
}
