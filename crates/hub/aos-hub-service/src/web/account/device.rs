//! Approving a command-line sign-in at `/activate`.
//!
//! Someone who approves the wrong request hands an attacker access to their
//! account, so the review page says who is asking, what they get, for how long,
//! and how to undo it, before it offers the button.

use aos_hub_model::auth::device::DEVICE_CODE_TTL_SECS;
use aos_hub_model::auth::token::{REFRESH_TOKEN_ABSOLUTE_TTL_SECS, REFRESH_TOKEN_IDLE_TTL_SECS};
use aos_hub_model::clock::Instant;
use maud::{Html, html};

use super::{Width, alert, csrf_field, document, hidden};
use crate::web::chrome::SessionIndicator;
use crate::web::console::manage::permissions::{PERMISSIONS, label};
use crate::web::console::manage::ui::{self, Tone};

/// Explains a code that cannot be approved.
pub(crate) const INVALID_CODE: &str = "Code unknown, used, or expired.";

/// A pending request, with its permissions split by what approval would grant.
#[derive(Clone, Debug)]
pub(crate) struct Request<'a> {
    /// Code shown by the command-line tool.
    pub(crate) user_code: &'a str,
    /// Display path of the scope, or `None` for the whole Hub.
    pub(crate) scope: Option<&'a str>,
    /// Requested permissions the approver holds there.
    pub(crate) granted: &'a [String],
    /// Requested permissions the approver does not hold, which are left out.
    pub(crate) withheld: &'a [String],
}

/// Puts a typed code into the form it was issued in, such as `ABCD-EFGH`.
///
/// People leave out the dash, add spaces, and type lowercase letters.
pub(crate) fn normalize_code(typed: &str) -> String {
    let compact: String = typed
        .chars()
        .filter(|character| !character.is_whitespace() && *character != '-')
        .collect::<String>()
        .to_ascii_uppercase();
    match compact.len() {
        8 if compact.is_ascii() => format!("{}-{}", &compact[..4], &compact[4..]),
        _ => typed.trim().to_string(),
    }
}

/// Renders the page that asks for a code.
pub(crate) fn enter_code(
    email: &str,
    code: &str,
    problem: Option<&str>,
    started: Instant,
) -> String {
    let body = html! {
        h1 { "Approve CLI sign-in" }
        @if let Some(problem) = problem {
            (alert(problem))
            p.hint { "Codes expire after " (ui::duration(DEVICE_CODE_TTL_SECS)) ". Re-run login to get a new code." }
        }
        form method="get" action="/activate" {
            label.field-row {
                span.label { "Device code" }
                input.code type="text" name="user_code" value=(code) required maxlength="32" placeholder="ABCD-EFGH"
                    autocomplete="off" autocapitalize="characters" spellcheck="false" autofocus;
            }
            div.actions { button.primary type="submit" { "Continue" } }
        }
        p.hint { "Only enter codes you generated. Never approve codes sent by others." }
    };
    page(email, started, body)
}

/// Renders the request for approval.
pub(crate) fn review(email: &str, csrf: &str, request: &Request<'_>, started: Instant) -> String {
    let place = request
        .scope
        .map_or_else(|| "Instance".to_string(), str::to_string);
    let decide = |children: Html| {
        html! {
            form method="post" action="/activate" data-swap-form {
                (csrf_field(csrf))
                (hidden("user_code", request.user_code))
                div.actions { (children) }
            }
        }
    };

    let body = html! {
        h1 { "Approve CLI sign-in" }
        p.lead { "Confirm this code matches your terminal." }
        p.device-code { span.visually-hidden { "Code: " } (request.user_code) }
        (ui::facts(&[
            ("Client", html! { "AOS CLI (" code { "aos" } " / " code { "apr" } ")" }),
            ("Account", html! { (email) }),
            ("Scope", html! { (place) }),
            ("Permissions", abilities(request)),
            ("Lifetime", html! {
                "Max " (ui::duration(REFRESH_TOKEN_ABSOLUTE_TTL_SECS)) "; expires after "
                (ui::duration(REFRESH_TOKEN_IDLE_TTL_SECS)) " idle."
            }),
            ("Revoke", html! {
                code { "aos hub logout" } " or " a href="/-/account#tokens" { "Account tokens" }
            }),
        ]))
        @if request.granted.is_empty() {
            (ui::note(Tone::Warn, "No grantable permissions", html! {
                p { "Your account lacks the requested permissions at this scope." }
            }))
            (decide(html! { button.secondary type="submit" name="decision" value="deny" { "Deny" } }))
        } @else {
            @if request.granted.iter().any(|verb| verb == "iam.admin") {
                (ui::note(Tone::Warn, "Full administrative access", html! {
                    p { "Includes member management and deletion. Use a scoped token for CI." }
                }))
            }
            (decide(html! {
                button.primary type="submit" name="decision" value="approve" { "Approve" }
                button.secondary type="submit" name="decision" value="deny" { "Deny" }
            }))
        }
    };
    page(email, started, body)
}

/// Lists permissions under the headings people see when they create tokens.
fn abilities(request: &Request<'_>) -> Html {
    if request.granted.is_empty() {
        return html! { "None" };
    }
    let grouped = grouped(request.granted);
    html! {
        details.disclosure open[request.granted.len() <= 8] {
            summary {
                (request.granted.len())
                @if request.granted.len() == 1 { " permission" } @else { " permissions" }
            }
            @for (group, labels) in &grouped {
                p.ability-group { strong { (group) } }
                ul { @for label in labels { li { (label) } } }
            }
        }
        @if !request.withheld.is_empty() {
            details.disclosure {
                summary { (request.withheld.len()) " withheld" }
                p.hint { "Omitted because your account does not hold these permissions." }
                ul { @for verb in request.withheld { li { (label(verb)) } } }
            }
        }
    }
}

fn grouped(verbs: &[String]) -> Vec<(&'static str, Vec<&'static str>)> {
    let mut groups: Vec<(&'static str, Vec<&'static str>)> = Vec::new();
    let requested = PERMISSIONS
        .iter()
        .filter(|permission| verbs.iter().any(|verb| verb == permission.verb));
    for permission in requested {
        match groups
            .iter_mut()
            .find(|(group, _)| *group == permission.group)
        {
            Some((_, labels)) => labels.push(permission.label),
            None => groups.push((permission.group, vec![permission.label])),
        }
    }
    groups
}

/// Renders the result of approving.
pub(crate) fn approved(email: &str, started: Instant) -> String {
    let body = html! {
        h1 { "Approved" }
        p.lead { "Return to your terminal. You can close this tab." }
        p.hint { "Revoke anytime under " a href="/-/account#tokens" { "Account tokens" } "." }
    };
    page(email, started, body)
}

/// Renders the result of denying.
pub(crate) fn denied(email: &str, started: Instant) -> String {
    let body = html! {
        h1 { "Denied" }
        p.lead { "CLI sign-in rejected." }
        div.actions { (ui::button_secondary("Account", "/-/account")) }
    };
    page(email, started, body)
}

fn page(email: &str, started: Instant, body: Html) -> String {
    document(
        "Approve CLI sign-in",
        Width::Focused,
        &SessionIndicator::signed_in(email),
        started,
        body,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verbs(names: &[&str]) -> Vec<String> {
        names.iter().map(ToString::to_string).collect()
    }

    fn render(granted: &[&str], withheld: &[&str]) -> String {
        review(
            "dev@example.test",
            "csrf",
            &Request {
                user_code: "ABCD-EFGH",
                scope: Some("acme"),
                granted: &verbs(granted),
                withheld: &verbs(withheld),
            },
            Instant::now(),
        )
    }

    #[test]
    fn codes_are_accepted_the_way_people_type_them() {
        assert_eq!(normalize_code(" abcd efgh "), "ABCD-EFGH");
        assert_eq!(normalize_code("ABCD-EFGH"), "ABCD-EFGH");
        assert_eq!(normalize_code("ABC"), "ABC");
        assert_eq!(normalize_code("ééééabcd"), "ééééabcd");
    }

    #[test]
    fn approval_states_who_what_how_long_and_how_to_undo() {
        let html = render(&["read", "publish"], &["iam.admin"]);

        for text in [
            "AOS CLI",
            "Publish releases and cache objects",
            "Max 90 days",
            "30 days idle",
            "aos hub logout",
            "1 withheld",
            "value=\"approve\"",
            "value=\"deny\"",
        ] {
            assert!(html.contains(text), "missing {text}: {html}");
        }
        assert!(!html.contains("Full administrative access"));
        assert!(render(&["iam.admin"], &[]).contains("Full administrative access"));
    }

    #[test]
    fn requests_that_would_grant_nothing_cannot_be_approved() {
        let html = render(&[], &["publish"]);

        assert!(!html.contains("value=\"approve\""));
        assert!(html.contains("value=\"deny\""));
    }
}
