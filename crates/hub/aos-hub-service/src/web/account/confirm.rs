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
    let body = html! {
        h1 { "Continue signing in" }
        p.lead {
            @if link.creates_account { "Create an account and sign in as " } @else { "Sign in as " }
            strong { (link.email) } "?"
        }
        @if let Some(place) = link.next.and_then(describe) {
            p { "You'll go to " strong { (place) } "." }
        }
        @if let Some(current) = replaces {
            (ui::note(
                ui::Tone::Warn,
                &format!("This browser is signed in as {current}"),
                html! { p { "Continuing switches it to " (link.email) "." } },
            ))
        }
        form method="post" action="/auth/magic" data-swap-form {
            (hidden("token", link.token))
            (next_field(link.next))
            div.actions {
                button.primary type="submit" autofocus { "Continue signing in" }
                (ui::button_secondary("Cancel", "/"))
            }
        }
        p.hint {
            "Didn't ask to sign in, or don't recognize this address? Close this page. "
            "Nothing happens until you continue."
        }
    };
    document(
        "Continue signing in",
        Width::Focused,
        &link.session,
        started,
        body,
    )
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
        h1 { "Confirm it's you" }
        p.lead {
            "This change needs a sign-in from the last 15 minutes. "
            "You'll come back to where you were. If you were changing something, repeat that step."
        }
        @if let Some(error) = options.error { (alert(error)) }

        @if let Some(start) = options.required_sso {
            div.actions { (ui::button("Continue to your organization's sign-in", start)) }
        } @else {
            @if options.password {
                form method="post" action="/-/reauth" {
                    (csrf_field(options.csrf))
                    (hidden("return_to", options.return_to))
                    // Lets password managers match the entry to this account.
                    input.visually-hidden type="email" value=(options.email) autocomplete="username"
                        readonly tabindex="-1" aria-hidden="true";
                    label.field-row {
                        span.label { "Password for " (options.email) }
                        input type="password" name="password" required maxlength="1024"
                            autocomplete="current-password" autofocus;
                    }
                    div.actions { button.primary type="submit" { "Confirm" } }
                }
                p.divider { span { "or" } }
            }
            @if options.passkey { (sign_in_button("Confirm with a passkey", next)) }
            form method="post" action="/login" {
                (hidden("email", options.email))
                (hidden("mode", "magic"))
                (next_field(next))
                div.actions {
                    button.secondary type="submit" { "Email a link to " (options.email) }
                }
            }
            p.hint {
                "Do you sign in through your organization? "
                a href=(with_query("/login", &[("email", Some(options.email)), ("next", next)])) {
                    "Sign in that way again"
                }
                "."
            }
        }
    };
    document(
        "Confirm it's you",
        Width::Focused,
        &SessionIndicator::signed_in(options.email),
        started,
        body,
    )
}

/// Renders the sign-out confirmation.
pub(crate) fn sign_out(email: &str, csrf: &str, next: Option<&str>, started: Instant) -> String {
    let body = html! {
        h1 { "Sign out?" }
        p.lead { "This browser is signed in as " strong { (email) } "." }
        form method="post" action="/logout" {
            (csrf_field(csrf))
            (next_field(next))
            div.actions {
                button.primary type="submit" autofocus { "Sign out" }
                (ui::button_secondary("Stay signed in", next.unwrap_or("/")))
            }
        }
        p.hint {
            "Other browsers stay signed in. To end those too, "
            a href="/-/account#sessions" { "sign out everywhere" }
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
        assert!(!same.contains("This browser is signed in as"));

        let other = link(SessionIndicator::signed_in("b@example.test"));
        assert!(other.contains("This browser is signed in as b@example.test"));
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
