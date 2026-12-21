//! Email-link sign-in and CSRF-protected sign-out handlers.
//!
//! An email link is finished in two steps. `GET` only checks the link and shows
//! who it signs in, because mail scanners, link previews, and browsers that
//! prefetch all open links on their own. `POST` consumes the link, and accepts
//! only requests sent from this Hub's own pages.

use aos_hub_db::db::SessionAuthentication;
use aos_hub_model::auth::session::{COOKIE_NAME, set_cookie_header};
use axum::extract::{Form, Query};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};

use crate::web::account::confirm::{self, EmailLink};
use crate::web::console::ports::ConsoleDeps;
use crate::web::status_pages;

use super::login_password::{
    SignInAttempt, authentication_policy_response, current_authentication_policy, safe_return_path,
    session_indicator, sign_in_response,
};
use super::session::{
    RequestStart, auth_html_response, check_csrf, effective_session_lifetime, internal_page,
    request_has_exact_origin, require_session,
};

/// A form carrying only the CSRF synchronizer token.
#[derive(serde::Deserialize)]
pub(crate) struct CsrfForm {
    #[serde(default)]
    pub(super) csrf: String,
}

/// The one-time secret and destination of an email link.
///
/// The emailed address carries them as a query, and the confirmation form
/// sends them back as its body.
#[derive(serde::Deserialize)]
pub(crate) struct MagicLink {
    #[serde(default)]
    pub(super) token: String,
    #[serde(default)]
    pub(super) next: Option<String>,
}

/// `GET /auth/magic?token=<secret>` — asks for confirmation, changing nothing.
pub(crate) async fn magic_review(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
    Query(link): Query<MagicLink>,
) -> Response {
    let response = magic_review_inner(&deps, &headers, started, &link)
        .await
        .unwrap_or_else(internal_page);
    conceal_token(response)
}

async fn magic_review_inner(
    deps: &ConsoleDeps,
    headers: &HeaderMap,
    started: aos_hub_model::clock::Instant,
    link: &MagicLink,
) -> anyhow::Result<Response> {
    let next = safe_return_path(link.next.as_deref());
    let Some(email) = deps.db.peek_magic_link(&link.token).await? else {
        return Ok(invalid_link(deps, headers, next, started).await);
    };
    let existing_user_id = deps.db.user_by_email(&email).await?;
    let policy = current_authentication_policy(deps, &email, existing_user_id).await?;
    if let Some(response) =
        authentication_policy_response(policy.decide(&SessionAuthentication::MagicLink), next)
    {
        return Ok(response);
    }

    let page = confirm::email_link(
        &EmailLink {
            token: &link.token,
            email: &email,
            creates_account: existing_user_id.is_none(),
            next,
            session: session_indicator(deps, headers).await,
        },
        started,
    );
    Ok(auth_html_response(StatusCode::OK, page))
}

/// Keeps the secret in the page's address out of `Referer` headers.
///
/// `strict-origin` sends only the origin. A stricter `no-referrer` would also
/// turn the form's `Origin` header into `null`, which the confirmation rejects.
fn conceal_token(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin"),
    );
    response
}

/// `POST /auth/magic` — consumes the link and signs the browser in.
pub(crate) async fn magic_consume(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
    Form(link): Form<MagicLink>,
) -> Response {
    magic_consume_inner(&deps, &headers, started, &link)
        .await
        .unwrap_or_else(internal_page)
}

async fn magic_consume_inner(
    deps: &ConsoleDeps,
    headers: &HeaderMap,
    started: aos_hub_model::clock::Instant,
    link: &MagicLink,
) -> anyhow::Result<Response> {
    let next = safe_return_path(link.next.as_deref());
    // There is no session yet to bind a form token to. The exact origin proves
    // that the form was ours, so another site cannot silently sign a visitor in
    // to an account it controls. The link stays usable after a refusal.
    if !request_has_exact_origin(headers, &deps.external_url) {
        return Ok(status_pages::forbidden(
            "Open the sign-in link again",
            "This request didn't come from this Hub, so you were not signed in. \
             Follow the link in your email again; it still works until it expires.",
            &session_indicator(deps, headers).await,
        ));
    }

    let Some(email) = deps.db.peek_magic_link(&link.token).await? else {
        return Ok(invalid_link(deps, headers, next, started).await);
    };
    let existing_user_id = deps.db.user_by_email(&email).await?;
    let policy = current_authentication_policy(deps, &email, existing_user_id).await?;
    if let Some(response) =
        authentication_policy_response(policy.decide(&SessionAuthentication::MagicLink), next)
    {
        return Ok(response);
    }

    let user_id = match existing_user_id {
        Some(user_id) => user_id,
        None => deps.db.find_or_create_user(&email).await?,
    };
    let lifetime = effective_session_lifetime(deps).await;
    let Some(secret) = deps
        .db
        .consume_magic_link_and_create_session(&link.token, user_id, lifetime, 1)
        .await?
    else {
        return Ok(invalid_link(deps, headers, next, started).await);
    };
    let cookie = set_cookie_header(&secret, lifetime);
    Ok((
        [(header::SET_COOKIE, cookie)],
        Redirect::to(next.unwrap_or("/")),
    )
        .into_response())
}

async fn invalid_link(
    deps: &ConsoleDeps,
    headers: &HeaderMap,
    next: Option<&str>,
    started: aos_hub_model::clock::Instant,
) -> Response {
    let attempt = SignInAttempt {
        error: Some("That sign-in link has expired or was already used. Ask for a new one."),
        next,
        ..SignInAttempt::default()
    };
    sign_in_response(deps, headers, attempt, started).await
}

/// `GET /logout` query: where to continue after signing in again.
#[derive(serde::Deserialize, Default)]
pub(crate) struct LogoutQuery {
    #[serde(default)]
    next: Option<String>,
}

/// `GET /logout` — shows the non-mutating sign-out confirmation form.
pub(crate) async fn logout_form(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
    Query(query): Query<LogoutQuery>,
) -> Response {
    let next = safe_return_path(query.next.as_deref());
    let session = match require_session(&deps, &headers).await {
        Ok(session) => session,
        Err(response) => return *response,
    };
    auth_html_response(
        StatusCode::OK,
        confirm::sign_out(&session.email, &session.csrf(), next, started),
    )
}

/// `POST /logout` body.
#[derive(serde::Deserialize)]
pub(crate) struct LogoutForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    next: Option<String>,
}

/// `POST /logout` — revokes the caller's session after CSRF validation.
pub(crate) async fn logout(
    deps: ConsoleDeps,
    headers: HeaderMap,
    Form(form): Form<LogoutForm>,
) -> Response {
    logout_inner(deps, headers, form)
        .await
        .unwrap_or_else(|resp| *resp)
}

async fn logout_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    form: LogoutForm,
) -> Result<Response, Box<Response>> {
    let session = require_session(&deps, &headers).await?;
    check_csrf(&session, &form.csrf)?;
    deps.db
        .revoke_session(&session.secret)
        .await
        .map_err(|err| Box::new(internal_page(err)))?;

    let cleared = format!("{COOKIE_NAME}=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
    let sign_in = crate::web::account::with_query(
        "/login",
        &[("next", safe_return_path(form.next.as_deref()))],
    );
    Ok(([(header::SET_COOKIE, cleared)], Redirect::to(&sign_in)).into_response())
}
