//! Sign-in, account, device-approval, and invitation pages.
//!
//! These pages work before someone has a session, or change how they sign in,
//! so they are plain forms that need no JavaScript. Passkeys are the exception:
//! browsers only offer them to scripts, and `/_assets/passkey.js` drives them.
//!
//! - [`sign_in`]: choosing a way to sign in, and the steps that follow.
//! - [`confirm`]: confirming an email link, an identity, or signing out.
//! - [`overview`]: the account page.
//! - [`passkeys`]: passkey management and the passkey button.
//! - [`device`]: approving a command-line sign-in.
//! - [`invitation`]: joining an organization.
//! - [`destination`]: describing where someone goes after signing in.
//!
//! Every function is pure: handlers decide and look things up, these render.

pub(crate) mod confirm;
pub(crate) mod destination;
pub(crate) mod device;
pub(crate) mod invitation;
pub(crate) mod overview;
pub(crate) mod passkeys;
pub(crate) mod sign_in;

use aos_hub_model::clock::Instant;
use maud::{Html, html};

use super::chrome::{SessionIndicator, StateLine};
use super::shell::Document;

/// How wide a page's content column is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Width {
    /// One decision, such as signing in.
    Focused,
    /// Several sections, such as the account page.
    Full,
}

/// Wraps a page body in the shared shell.
pub(crate) fn document(
    title: &str,
    width: Width,
    session: &SessionIndicator,
    started: Instant,
    body: Html,
) -> String {
    let class = match width {
        Width::Focused => "identity focused",
        Width::Full => "identity",
    };
    Document {
        title,
        crumbs: &[],
        sidebar: None,
        body: html! { div class=(class) { (body) } },
        state: &StateLine::timed(started),
        session,
        flash: None,
        csrf: None,
    }
    .render()
}

/// Renders the hidden field that proves a form came from this session.
pub(crate) fn csrf_field(token: &str) -> Html {
    hidden("csrf", token)
}

/// Renders the hidden field that carries the destination through sign-in.
pub(crate) fn next_field(next: Option<&str>) -> Html {
    html! { @if let Some(next) = next { (hidden("next", next)) } }
}

/// Renders one hidden form field.
pub(crate) fn hidden(name: &str, value: &str) -> Html {
    html! { input type="hidden" name=(name) value=(value); }
}

/// Renders a failure that assistive technology announces at once.
pub(crate) fn alert(message: &str) -> Html {
    html! { div.notice.notice-bad role="alert" { strong.notice-title { (message) } } }
}

/// Adds query parameters to a path, percent-encoding each value.
pub(crate) fn with_query(path: &str, parameters: &[(&str, Option<&str>)]) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in parameters {
        if let Some(value) = value {
            query.append_pair(name, value);
        }
    }
    let query = query.finish();
    if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_values_are_encoded_and_absent_ones_are_dropped() {
        assert_eq!(with_query("/login", &[("next", None)]), "/login");
        assert_eq!(
            with_query(
                "/login",
                &[("next", Some("/a?b=c&d")), ("mode", Some("magic"))]
            ),
            "/login?next=%2Fa%3Fb%3Dc%26d&mode=magic"
        );
    }

    #[test]
    fn pages_escape_values_and_carry_no_inline_script_or_style() {
        let page = document(
            "Test",
            Width::Focused,
            &SessionIndicator::anonymous(),
            Instant::now(),
            html! { (next_field(Some("/\"><script>x"))) (alert("<b>no</b>")) },
        );

        assert!(!page.contains("<script>"), "{page}");
        assert!(!page.contains("<b>no</b>"), "{page}");
        assert!(!page.contains(" style="), "{page}");
    }
}
