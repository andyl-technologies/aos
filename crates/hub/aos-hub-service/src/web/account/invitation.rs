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
use crate::web::console::manage::ui;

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
        "owner" => (
            "Owner",
            "Full control, including owners, SSO, and deletion.",
        ),
        "admin" => (
            "Admin",
            "Settings, storage, and members. Cannot publish or manage signing keys.",
        ),
        "maintainer" => (
            "Maintainer",
            "Publish releases, advance channels, and manage signing keys.",
        ),
        "developer" => (
            "Developer",
            "Read, download, own tokens, and security scans.",
        ),
        "viewer" => ("Viewer", "Read-only access."),
        _ => ("Member", "Organization-defined access."),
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
        h1 { "Join " (org_slug) }
        @if let [invitation] = open {
            (summary(email, invitation))
        } @else {
            p.hint { "Accepting applies the invitation from this URL:" }
            ul {
                @for invitation in open {
                    li { strong { (role_summary(&invitation.role).0) } " — " (invitation.scope) }
                }
            }
        }
        form method="post" action=(action) data-swap-form {
            (csrf_field(csrf))
            div.actions {
                button.primary type="submit" { "Join " (org_slug) }
                (ui::button_secondary("Cancel", "/"))
            }
        }
        p.hint {
            "Single-use for " (email) ". "
            a href=(switch_account(org_slug)) { "Switch account" }
        }
    };
    page(email, started, body)
}

fn summary(email: &str, invitation: &OpenInvitation) -> Html {
    let (role, about) = role_summary(&invitation.role);
    ui::facts(&[
        ("Account", html! { (email) }),
        ("Role", html! { strong { (role) } br; (about) }),
        ("Scope", html! { (invitation.scope) }),
        ("Expires", ui::time(invitation.expires_at)),
    ])
}

/// Renders the explanation for an invitation this account cannot accept.
pub(crate) fn refused(email: &str, org_slug: &str, started: Instant) -> String {
    let body = html! {
        h1 { "Invitation unavailable" }
        p.lead { "Signed in as " strong { (email) } "." }
        ul {
            li { "Sent to a different email address." }
            li { "Already accepted or cancelled." }
            li { "Expired." }
        }
        div.actions {
            (ui::button("Switch account", &switch_account(org_slug)))
            (ui::button_secondary("Organizations", "/-/orgs"))
        }
        p.hint { "Request a new invitation if this was sent to " (email) "." }
    };
    page(email, started, body)
}

/// Renders the explanation for a visit without a followed invitation link.
pub(crate) fn link_missing(session: &SessionIndicator, started: Instant) -> String {
    let body = html! {
        h1 { "Reopen invitation URL" }
        p.lead { "Follow the complete invitation URL in this browser. Pending links expire after 30 minutes." }
        div.actions { (ui::button_secondary("Home", "/")) }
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

        assert!(html.contains("Publish releases"));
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
