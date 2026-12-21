//! Browser pages for missing, refused, and temporarily unavailable content.
//!
//! Each page says what happened and offers a next step. Responses keep the
//! HTTP status that describes the failure, are never cached, and vary by
//! credentials. Pages read no database or storage, so they still work when
//! loading the requested page has failed. Machine APIs keep their own errors.
//!
//! A page for missing content is the same whether the content is absent or
//! hidden, so it never reveals that something private exists.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use maud::{Html, html};

use super::account::with_query;
use super::chrome::{SessionIndicator, StateLine};
use super::console::manage::ui;
use super::shell::Document;

/// Seconds after which a browser or crawler may retry an unavailable page.
const UNAVAILABLE_RETRY_SECS: i64 = 30;

fn respond(status: StatusCode, title: &str, session: &SessionIndicator, body: Html) -> Response {
    let page = Document {
        title,
        crumbs: &[],
        sidebar: None,
        body: html! { div.identity.focused { h1 { (title) } (body) } },
        state: &StateLine::default(),
        session,
        flash: None,
        csrf: None,
    }
    .render();

    (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "private, no-store"),
            (header::VARY, "Authorization, Cookie"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'self'; frame-ancestors 'none'",
            ),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        page,
    )
        .into_response()
}

fn retry_after(mut response: Response, seconds: i64) -> Response {
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(seconds.max(1)));
    response
}

/// Explains that content cannot be loaded right now, with `503`.
///
/// `message` must describe a safe, user-facing state, never a raw database,
/// provider, or credential error.
#[must_use]
pub fn unavailable(message: &str) -> Response {
    let response = respond(
        StatusCode::SERVICE_UNAVAILABLE,
        "This page is unavailable",
        &SessionIndicator::default(),
        html! {
            p.lead { (message) }
            p { "Reload this page in a moment, or " a href="/" { "return to the Hub" } "." }
        },
    );
    retry_after(response, UNAVAILABLE_RETRY_SECS)
}

/// Explains that this Hub does not offer a feature, with `404`.
///
/// Unlike [`unavailable`], retrying will not help.
#[must_use]
pub fn not_offered(message: &str) -> Response {
    respond(
        StatusCode::NOT_FOUND,
        "Not available on this Hub",
        &SessionIndicator::default(),
        html! {
            p.lead { (message) }
            p { "An administrator of this Hub can turn it on. You can " a href="/" { "return to the Hub" } "." }
        },
    )
}

/// Explains that nothing was found at an address, with `404`.
///
/// `return_to` is the validated path to come back to after signing in.
#[must_use]
pub fn not_found(session: &SessionIndicator, return_to: Option<&str>) -> Response {
    respond(
        StatusCode::NOT_FOUND,
        "Page not found",
        session,
        html! {
            p.lead { "Nothing is here, or you don't have access to it." }
            @match &session.email {
                Some(email) => p {
                    "You're signed in as " strong { (email) } ". If you expected to see something, "
                    "ask its owner for access, or "
                    a href=(with_query("/logout", &[("next", return_to)])) { "use a different account" } "."
                },
                None => p { "If this is private, sign in with an account that can see it." },
            }
            div.actions {
                @if session.email.is_none() {
                    (ui::button("Sign in", &with_query("/login", &[("next", return_to)])))
                }
                (ui::button_secondary("Search", "/-/search"))
                (ui::button_secondary("Browse registries", "/"))
            }
        },
    )
}

/// Explains that a request was refused, with `403`.
#[must_use]
pub fn forbidden(title: &str, message: &str, session: &SessionIndicator) -> Response {
    respond(
        StatusCode::FORBIDDEN,
        title,
        session,
        html! {
            p.lead { (message) }
            div.actions {
                @if session.email.is_none() { (ui::button("Sign in", "/login")) }
                (ui::button_secondary("Go to the home page", "/"))
            }
        },
    )
}

/// Explains that a form can no longer be trusted, with `403`.
///
/// This happens when the session changed after the form was opened, or when
/// another site sent the form.
#[must_use]
pub fn expired_form() -> Response {
    respond(
        StatusCode::FORBIDDEN,
        "This page is out of date",
        &SessionIndicator::default(),
        html! {
            p.lead { "Nothing was changed. You may have signed in or out since you opened it." }
            p { "Go back, reload the page, and try again." }
            div.actions { (ui::button_secondary("Go to the home page", "/")) }
        },
    )
}

/// Explains that a request could not be understood, with `400`.
#[must_use]
pub fn bad_request(title: &str, message: &str) -> Response {
    respond(
        StatusCode::BAD_REQUEST,
        title,
        &SessionIndicator::default(),
        html! {
            p.lead { (message) }
            div.actions { (ui::button_secondary("Go to the home page", "/")) }
        },
    )
}

/// Explains that someone must wait before trying again, with `429`.
#[must_use]
pub fn rate_limited(seconds: i64) -> Response {
    let seconds = seconds.max(1);
    // A wait is easier to act on when rounded up to whole minutes.
    let wait = match seconds {
        1..=59 => ui::duration(seconds),
        _ => ui::duration((seconds + 59) / 60 * 60),
    };
    let response = respond(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many attempts",
        &SessionIndicator::default(),
        html! {
            p.lead { "Wait " strong { (wait) } ", then go back and try again." }
            p { "The limit protects accounts and keeps the Hub responsive. Nothing was changed." }
        },
    );
    retry_after(response, seconds)
}

/// Explains an unexpected failure, with `500`. The cause belongs in the log.
#[must_use]
pub fn internal_error() -> Response {
    respond(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Something went wrong",
        &SessionIndicator::default(),
        html! {
            p.lead { "The Hub couldn't finish this request." }
            p { "Go back and try again. If it keeps happening, tell the people who run this Hub what you were doing and when." }
            div.actions { (ui::button_secondary("Go to the home page", "/")) }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn text(response: Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[test]
    fn unavailable_pages_ask_for_a_retry_and_are_never_cached() {
        let response = unavailable("Try again later.");

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::RETRY_AFTER], "30");
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "private, no-store"
        );
        assert_eq!(response.headers()[header::VARY], "Authorization, Cookie");
    }

    #[test]
    fn features_that_are_turned_off_do_not_invite_a_retry() {
        let response = not_offered("Container browsing is not enabled for this Hub.");

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(!response.headers().contains_key(header::RETRY_AFTER));
    }

    #[tokio::test]
    async fn missing_pages_offer_sign_in_or_another_account() {
        let anonymous = not_found(&SessionIndicator::anonymous(), Some("/acme/main/"));
        assert_eq!(anonymous.status(), StatusCode::NOT_FOUND);
        let page = text(anonymous).await;
        assert!(page.contains("href=\"/login?next=%2Facme%2Fmain%2F\""));
        assert!(page.contains("href=\"/-/search\""));

        let page = text(not_found(
            &SessionIndicator::signed_in("a@example.test"),
            None,
        ))
        .await;
        assert!(page.contains("ask its owner for access"));
        assert!(!page.contains("\"/login"));
    }

    #[tokio::test]
    async fn waits_are_stated_in_words_and_in_the_header() {
        let response = rate_limited(61);

        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "61");
        assert!(text(response).await.contains("2 minutes"));
        assert_eq!(rate_limited(-5).headers()[header::RETRY_AFTER], "1");
    }
}
