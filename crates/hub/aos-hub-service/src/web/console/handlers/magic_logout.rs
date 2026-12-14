//! Magic-link sign-in consumption and CSRF-protected logout handlers.

use aos_hub_db::db::SessionAuthentication;
use aos_hub_model::auth::session::{COOKIE_NAME, set_cookie_header};
use axum::extract::{Form, Query};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};

use crate::web::console::ports::ConsoleDeps;
use crate::web::console_render as console;
use crate::web::session::resolve_session_from_headers;

use super::login_password::{
    authentication_policy_response, current_authentication_policy, safe_return_path,
};
use super::passkeys::passkey_html_response;
use super::session::{
    RequestStart, auth_html_response, check_csrf, effective_session_lifetime, internal,
    password_login_enabled, require_session,
};

/// A form carrying only the CSRF synchronizer token.
#[derive(serde::Deserialize)]
pub(crate) struct CsrfForm {
    #[serde(default)]
    pub(super) csrf: String,
}

/// `GET /auth/magic?token=` query.
#[derive(serde::Deserialize)]
pub(crate) struct MagicQuery {
    token: String,
    #[serde(default)]
    next: Option<String>,
}

/// `GET /auth/magic?token=<secret>` — consume the link, sign the user in.
pub(crate) async fn magic_consume(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
    Query(query): Query<MagicQuery>,
) -> Response {
    magic_consume_inner(deps, headers, started, query)
        .await
        .unwrap_or_else(internal)
}

async fn invalid_magic_link_response(
    deps: &ConsoleDeps,
    headers: &HeaderMap,
    started: aos_hub_model::clock::Instant,
    next: Option<&str>,
) -> Response {
    let pw_enabled = password_login_enabled(deps).await;
    let nonce = crate::auth::webauthn::new_challenge();
    let session = match resolve_session_from_headers(&deps.db, headers).await {
        Ok(Some(resolved)) => console::SessionIndicator::signed_in(resolved.email),
        _ => console::SessionIndicator::anonymous(),
    };
    let html = console::login_page(
        &console::LoginPageOptions {
            error: Some("That sign-in link is invalid or expired. Request a new one."),
            passkey_nonce: Some(&nonce),
            next: safe_return_path(next),
            password_login_enabled: pw_enabled,
            magic_mode: false,
            email_prefill: None,
            session,
        },
        started,
    );
    passkey_html_response(html, &nonce)
}

async fn magic_consume_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    started: aos_hub_model::clock::Instant,
    query: MagicQuery,
) -> anyhow::Result<Response> {
    let Some(email) = deps.db.peek_magic_link(&query.token).await? else {
        return Ok(
            invalid_magic_link_response(&deps, &headers, started, query.next.as_deref()).await,
        );
    };
    let existing_user_id = deps.db.user_by_email(&email).await?;
    let policy = current_authentication_policy(&deps, &email, existing_user_id).await?;
    if let Some(response) = authentication_policy_response(
        policy.decide(&SessionAuthentication::MagicLink),
        safe_return_path(query.next.as_deref()),
    ) {
        return Ok(response);
    }
    let user_id = match existing_user_id {
        Some(user_id) => user_id,
        None => deps.db.find_or_create_user(&email).await?,
    };
    let lifetime = effective_session_lifetime(&deps).await;
    let Some(secret) = deps
        .db
        .consume_magic_link_and_create_session(&query.token, user_id, lifetime, 1)
        .await?
    else {
        return Ok(
            invalid_magic_link_response(&deps, &headers, started, query.next.as_deref()).await,
        );
    };
    let cookie = set_cookie_header(&secret, lifetime);
    let target = safe_return_path(query.next.as_deref()).unwrap_or("/");
    Ok(([(header::SET_COOKIE, cookie)], Redirect::to(target)).into_response())
}

/// `GET /logout` — shows the non-mutating logout confirmation form.
pub(crate) async fn logout_form(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
) -> Response {
    let session = match require_session(&deps, &headers).await {
        Ok(session) => session,
        Err(response) => return *response,
    };
    auth_html_response(
        StatusCode::OK,
        console::logout_page(&session.email, &session.csrf(), started),
    )
}

#[derive(serde::Deserialize)]
pub(crate) struct LogoutForm {
    #[serde(default)]
    csrf: String,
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
        .map_err(|err| Box::new(internal(err)))?;
    let cleared = format!("{COOKIE_NAME}=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
    Ok(([(header::SET_COOKIE, cleared)], Redirect::to("/login")).into_response())
}
