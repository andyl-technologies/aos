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
pub(crate) const INVALID_CODE: &str = "That code is unknown, already used, or expired.";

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
        h1 { "Approve a command-line sign-in" }
        p.lead { "Enter the code shown in your terminal." }
        @if let Some(problem) = problem {
            (alert(problem))
            p { "Codes last " (ui::duration(DEVICE_CODE_TTL_SECS)) " and work once. Run the sign-in command again to get a new one." }
        }
        form method="get" action="/activate" {
            label.field-row {
                span.label { "Code" }
                input.code type="text" name="user_code" value=(code) required maxlength="32" placeholder="ABCD-EFGH"
                    autocomplete="off" autocapitalize="characters" spellcheck="false" autofocus;
            }
            div.actions { button.primary type="submit" { "Continue" } }
        }
        p.hint {
            "Didn't start this? Don't enter a code that someone sent you. "
            "It would sign them in as you."
        }
    };
    page(email, started, body)
}

/// Renders the request for approval.
pub(crate) fn review(email: &str, csrf: &str, request: &Request<'_>, started: Instant) -> String {
    let place = request
        .scope
        .map_or_else(|| "This whole Hub".to_string(), str::to_string);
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
        h1 { "Let the command line sign in as you?" }
        p.lead {
            "Someone using the AOS command line asked to use your account. "
            strong { "Approve only if you just started this" }
            " and your terminal shows the code below."
        }
        p.device-code { span.visually-hidden { "Code: " } (request.user_code) }
        (ui::facts(&[
            ("Who is asking", html! { "The AOS command line (" code { "aos" } " or " code { "apr" } "), on the computer showing this code" }),
            ("Signs in as", html! { (email) }),
            ("Where", html! { (place) }),
            ("What it can do", abilities(request)),
            ("For how long", html! {
                "Up to " (ui::duration(REFRESH_TOKEN_ABSOLUTE_TTL_SECS)) ". Ends sooner if unused for "
                (ui::duration(REFRESH_TOKEN_IDLE_TTL_SECS)) "."
            }),
            ("How to undo it", html! {
                "Run " code { "aos hub logout" } " on that computer, or revoke “Command-line sign-in” under Tokens in "
                a href="/-/account#tokens" { "your account" } "."
            }),
        ]))
        @if request.granted.is_empty() {
            (ui::note(Tone::Warn, "There is nothing to approve", html! {
                p { "Your account has none of the requested access here. Ask an administrator for access, or sign in with a different account." }
            }))
            (decide(html! { button.secondary type="submit" name="decision" value="deny" { "Deny" } }))
        } @else {
            @if request.granted.iter().any(|verb| verb == "iam.admin") {
                (ui::note(Tone::Warn, "This is full administrative access", html! {
                    p { "It includes managing people and deleting things. For automation, create a token with only the access it needs." }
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
        return html! { "Nothing" };
    }
    let grouped = grouped(request.granted);
    html! {
        details.disclosure open[request.granted.len() <= 8] {
            summary {
                (request.granted.len())
                @if request.granted.len() == 1 { " kind of access" } @else { " kinds of access" }
            }
            @for (group, labels) in &grouped {
                p.ability-group { strong { (group) } }
                ul { @for label in labels { li { (label) } } }
            }
        }
        @if !request.withheld.is_empty() {
            details.disclosure {
                summary { (request.withheld.len()) " more requested, but not given" }
                p.hint { "You don't have this access yourself, so approving leaves it out." }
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
        p.lead { "Return to your terminal. It finishes signing in within a few seconds, and you can close this page." }
        (ui::note(Tone::Quiet, "Changed your mind, or didn't start this?", html! {
            p { "Revoke “Command-line sign-in” under Tokens in " a href="/-/account#tokens" { "your account" } "." }
        }))
    };
    page(email, started, body)
}

/// Renders the result of denying.
pub(crate) fn denied(email: &str, started: Instant) -> String {
    let body = html! {
        h1 { "Denied" }
        p.lead { "The command line was not signed in." }
        p {
            "If you didn't start this request, someone may be trying to use your account. "
            "Denying it was the right choice, and nothing else is needed."
        }
        div.actions { (ui::button_secondary("Go to your account", "/-/account")) }
    };
    page(email, started, body)
}

fn page(email: &str, started: Instant, body: Html) -> String {
    document(
        "Approve a command-line sign-in",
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
            "The AOS command line",
            "Publish releases and cache objects",
            "Up to 90 days",
            "unused for 30 days",
            "aos hub logout",
            "1 more requested, but not given",
            "value=\"approve\"",
            "value=\"deny\"",
        ] {
            assert!(html.contains(text), "missing {text}: {html}");
        }
        assert!(!html.contains("full administrative access"));
        assert!(render(&["iam.admin"], &[]).contains("full administrative access"));
    }

    #[test]
    fn requests_that_would_grant_nothing_cannot_be_approved() {
        let html = render(&[], &["publish"]);

        assert!(!html.contains("value=\"approve\""));
        assert!(html.contains("value=\"deny\""));
    }
}
