//! Accepting an invitation to an organization.
//!
//! The invitation's secret reaches the Hub in a link, moves into a cookie, and
//! is only checked when someone accepts. These pages therefore describe the
//! invitations open for the signed-in address, and never say why another
//! address's invitation fails.

use aos_hub_model::clock::Instant;
use maud::{Html, html};

use super::{Width, csrf_field, document, with_query};
use crate::web::chrome::SessionIndicator;
use crate::web::console::manage::ui::{self, Tone};

/// An open invitation for the signed-in address.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct OpenInvitation {
    /// Wire name of the role it gives.
    pub(crate) role: String,
    /// Display path of where the role applies.
    pub(crate) scope: String,
    /// When it stops working.
    pub(crate) expires_at: i64,
}

/// Returns the plain meaning of a role.
pub(crate) fn role_summary(role: &str) -> (&'static str, &'static str) {
    match role {
        "owner" => ("Owner", "Full control, including members and deletion."),
        "admin" => (
            "Administrator",
            "Manages members, registries, delivery, storage, and signing keys.",
        ),
        "maintainer" => (
            "Maintainer",
            "Publishes releases and moves them through channels.",
        ),
        "developer" => (
            "Developer",
            "Views private content and creates tokens for personal use.",
        ),
        "viewer" => ("Viewer", "Views private content."),
        _ => ("Member", "Has access set by the organization."),
    }
}

/// Renders the invitation for review.
///
/// `open` holds the invitations for this address. When it is empty, accepting
/// can only fail, so the page explains that instead of offering the button.
pub(crate) fn review(
    email: &str,
    org_slug: &str,
    csrf: &str,
    open: &[OpenInvitation],
    started: Instant,
) -> String {
    if open.is_empty() {
        return refused(email, org_slug, started);
    }
    let action = accept_path(org_slug);
    let body = html! {
        h1 { "Join " (org_slug) "?" }
        p.lead { "You've been invited to the organization " strong { (org_slug) } "." }
        @if let [invitation] = open {
            (summary(email, invitation))
        } @else {
            p { "You have several open invitations. Accepting uses the one whose link you followed:" }
            ul {
                @for invitation in open {
                    li { strong { (role_summary(&invitation.role).0) } " for " (invitation.scope) }
                }
            }
        }
        form method="post" action=(action) data-swap-form {
            (csrf_field(csrf))
            div.actions {
                button.primary type="submit" { "Join " (org_slug) }
                (ui::button_secondary("Not now", "/"))
            }
        }
        p.hint {
            "The organization's administrators will see that you joined. "
            "The invitation works once and only for " (email) ". "
            a href=(switch_account(org_slug)) { "Use a different account" }
        }
    };
    page(email, started, body)
}

fn summary(email: &str, invitation: &OpenInvitation) -> Html {
    let (role, about) = role_summary(&invitation.role);
    ui::facts(&[
        ("You'll join as", html! { (email) }),
        ("Your role", html! { strong { (role) } br; (about) }),
        ("Where it applies", html! { (invitation.scope) }),
        ("Invitation expires", ui::time(invitation.expires_at)),
    ])
}

/// Renders the explanation for an invitation this account cannot accept.
pub(crate) fn refused(email: &str, org_slug: &str, started: Instant) -> String {
    let body = html! {
        h1 { "This invitation can't be used" }
        p.lead { "You're signed in as " strong { (email) } ". One of these is the reason:" }
        ul {
            li { "It was sent to a different email address." }
            li { "It was already accepted, or an administrator cancelled it." }
            li { "It expired." }
        }
        div.actions {
            (ui::button("Use a different account", &switch_account(org_slug)))
            (ui::button_secondary("Go to your organizations", "/-/orgs"))
        }
        p.hint {
            "If the message was sent to " (email) ", ask whoever invited you for a new invitation."
        }
    };
    page(email, started, body)
}

/// Renders the explanation for a visit without a followed invitation link.
pub(crate) fn link_missing(session: &SessionIndicator, started: Instant) -> String {
    let body = html! {
        h1 { "Open your invitation link again" }
        p.lead {
            "Follow the link in your invitation message, in this browser. "
            "For your security, the Hub only remembers it for 30 minutes."
        }
        (ui::note(Tone::Quiet, "Is the link incomplete?", html! {
            p { "Some mail programs break long links. Copy the whole address into your browser, or ask for a new invitation." }
        }))
        div.actions { (ui::button_secondary("Go to the home page", "/")) }
    };
    document("Invitation", Width::Focused, session, started, body)
}

/// Returns the invitation page for one organization, without its secret.
pub(crate) fn accept_path(org_slug: &str) -> String {
    format!(
        "/-/org/{}/invitations/accept",
        crate::web::listing::urlencode(org_slug)
    )
}

fn switch_account(org_slug: &str) -> String {
    with_query("/logout", &[("next", Some(&accept_path(org_slug)))])
}

fn page(email: &str, started: Instant, body: Html) -> String {
    document(
        "Invitation",
        Width::Focused,
        &SessionIndicator::signed_in(email),
        started,
        body,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_invitation_shows_its_role_and_place() {
        let open = [OpenInvitation {
            role: "maintainer".to_string(),
            scope: "acme".to_string(),
            expires_at: 4_000_000_000,
        }];
        let html = review("a@example.test", "acme", "csrf", &open, Instant::now());

        assert!(html.contains("Publishes releases"));
        assert!(html.contains("action=\"/-/org/acme/invitations/accept\""));
    }

    #[test]
    fn another_accounts_invitation_offers_a_switch_and_no_reason() {
        let html = review("b@example.test", "acme", "csrf", &[], Instant::now());

        assert!(!html.contains("Join acme"));
        assert!(html.contains("href=\"/logout?next=%2F-%2Forg%2Facme%2Finvitations%2Faccept\""));
        assert!(html.contains("different email address"));
    }
}
