//! Magic-link sign-in consumption and CSRF-protected logout handlers.

use aos_hub_db::db::SessionAuthentication;
use aos_hub_model::auth::session::{set_cookie_header, COOKIE_NAME};
use axum::extract::{Form, Query};
use axum::http::{header, HeaderMap};
use axum::response::{Html, IntoResponse, Redirect, Response};

use crate::web::console::ports::ConsoleDeps;
use crate::web::console_render as console;

use super::login_password::{
    authentication_policy_response, current_authentication_policy, safe_return_path,
};
use super::session::{
    check_csrf, effective_session_lifetime, internal, password_login_enabled, require_session,
    RequestStart,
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
    RequestStart(started): RequestStart,
    Query(query): Query<MagicQuery>,
) -> Response {
    magic_consume_inner(deps, started, query)
        .await
        .unwrap_or_else(internal)
}

async fn magic_consume_inner(
    deps: ConsoleDeps,
    started: aos_hub_model::clock::Instant,
    query: MagicQuery,
) -> anyhow::Result<Response> {
    let Some(email) = deps.db.consume_magic_link(&query.token).await? else {
        let pw_enabled = password_login_enabled(&deps).await;
        return Ok(Html(console::login_page(
            &console::LoginPageOptions {
                error: Some("That sign-in link is invalid or expired. Request a new one."),
                passkey_nonce: None,
                next: safe_return_path(query.next.as_deref()),
                password_login_enabled: pw_enabled,
                magic_mode: false,
                email_prefill: None,
            },
            started,
        ))
        .into_response());
    };
    let user_id = deps.db.find_or_create_user(&email).await?;
    let policy = current_authentication_policy(&deps, &email, Some(user_id)).await?;
    if let Some(response) = authentication_policy_response(
        policy.decide(&SessionAuthentication::MagicLink),
        safe_return_path(query.next.as_deref()),
    ) {
        return Ok(response);
    }
    let lifetime = effective_session_lifetime(&deps).await;
    let secret = deps
        .db
        .create_session_with_authentication(user_id, lifetime, 1, &SessionAuthentication::MagicLink)
        .await?;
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
    Html(console::logout_page(
        &session.email,
        &session.csrf(),
        started,
    ))
    .into_response()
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
