//! Account profile, password management, and session revocation handlers.

use aos_hub_db::db::{Database, SessionAuthentication};
use aos_hub_model::auth::session::{set_cookie_header, COOKIE_NAME};
use aos_hub_model::clock::Instant;
use aos_hub_model::domain::Principal;
use axum::extract::Form;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};

use crate::web::console::ports::ConsoleDeps;
use crate::web::console_render as console;

use super::login_password::{current_authentication_policy, AuthenticationPolicyDecision};
use super::magic_logout::CsrfForm;
use super::session::{
    check_csrf, effective_session_lifetime, internal, require_session, require_sudo, RequestStart,
};

/// Resolves a principal's active tokens to human-readable scopes and canonical
/// token-management URLs for `/-/account`.
async fn resolve_account_tokens(
    db: &Database,
    principal: Principal,
) -> anyhow::Result<Vec<console::AccountTokenItem>> {
    let raw = db.list_tokens_for(principal).await?;
    let mut resolved = Vec::with_capacity(raw.len());
    for (id, scope_key, permissions) in raw {
        let display_path = db.authorization_scope_display_path(&scope_key).await?;
        let manage_href = console::token_manage_href(&scope_key, display_path.as_deref());
        let scope_label = display_path.unwrap_or(scope_key);
        resolved.push(console::AccountTokenItem {
            id,
            scope_label,
            manage_href,
            permissions,
        });
    }
    Ok(resolved)
}

/// `GET /-/account` — the profile page (email, sessions, tokens, passkeys).
pub(crate) async fn account(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
) -> Response {
    account_inner(deps, headers, started)
        .await
        .unwrap_or_else(|resp| *resp)
}

async fn account_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    started: Instant,
) -> Result<Response, Box<Response>> {
    let session = require_session(&deps, &headers).await?;
    let tokens = resolve_account_tokens(&deps.db, session.principal())
        .await
        .map_err(|err| Box::new(internal(err)))?;
    let password_set = deps
        .db
        .user_has_password(session.auth.user_id)
        .await
        .map_err(|err| Box::new(internal(err)))?;
    Ok(Html(console::account_page(
        &session.email,
        &session.csrf(),
        &tokens,
        password_set,
        None,
        started,
    ))
    .into_response())
}

/// `POST /-/account/password` body: the CSRF token and the new password.
#[derive(serde::Deserialize)]
pub(crate) struct SetPasswordForm {
    #[serde(default)]
    csrf: String,
    password: String,
}

/// `POST /-/account/password` — set or change the logged-in user's password.
///
/// Session-authed, CSRF-protected, and **sudo-gated**. A member of an
/// SSO-enforced org is refused. On success it revokes every session, then mints
/// a fresh sudo session for this browser.
pub(crate) async fn account_set_password(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
    Form(form): Form<SetPasswordForm>,
) -> Response {
    account_set_password_inner(deps, headers, started, form)
        .await
        .unwrap_or_else(|resp| *resp)
}

async fn account_set_password_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    started: Instant,
    form: SetPasswordForm,
) -> Result<Response, Box<Response>> {
    let session = require_session(&deps, &headers).await?;
    check_csrf(&session, &form.csrf)?;
    require_sudo(&deps, &session, &headers).await?;
    let policy = current_authentication_policy(&deps, &session.email, Some(session.auth.user_id))
        .await
        .map_err(|err| Box::new(internal(err)))?;
    if !matches!(
        policy.decide(&SessionAuthentication::Password),
        AuthenticationPolicyDecision::Allowed
    ) {
        let tokens = resolve_account_tokens(&deps.db, session.principal())
            .await
            .unwrap_or_default();
        let password_set = deps
            .db
            .user_has_password(session.auth.user_id)
            .await
            .unwrap_or(false);
        return Ok((
            StatusCode::FORBIDDEN,
            Html(console::account_page(
                &session.email,
                &session.csrf(),
                &tokens,
                password_set,
                Some(
                    "Your organization requires single sign-on; \
                     passwords cannot be set. Sign in through your identity provider.",
                ),
                started,
            )),
        )
            .into_response());
    }
    if form.password.is_empty() || form.password.len() > 1024 {
        let tokens = resolve_account_tokens(&deps.db, session.principal())
            .await
            .unwrap_or_default();
        let password_set = deps
            .db
            .user_has_password(session.auth.user_id)
            .await
            .unwrap_or(false);
        return Ok(Html(console::account_page(
            &session.email,
            &session.csrf(),
            &tokens,
            password_set,
            Some("Enter a password between 1 and 1024 characters."),
            started,
        ))
        .into_response());
    }
    let hash = aos_hub_model::auth::password::hash_password(&form.password)
        .map_err(|err| Box::new(internal(err)))?;
    deps.db
        .set_user_password(session.auth.user_id, &hash)
        .await
        .map_err(|err| Box::new(internal(err)))?;
    deps.db
        .revoke_all_user_sessions(session.auth.user_id)
        .await
        .map_err(|err| Box::new(internal(err)))?;
    let lifetime = effective_session_lifetime(&deps).await;
    let secret = deps
        .db
        .create_session_with_authentication(
            session.auth.user_id,
            lifetime,
            1,
            &SessionAuthentication::Password,
        )
        .await
        .map_err(|err| Box::new(internal(err)))?;
    let cookie = set_cookie_header(&secret, lifetime);
    Ok(([(header::SET_COOKIE, cookie)], Redirect::to("/-/account")).into_response())
}

/// `POST /-/account/sessions/revoke-all` — sign out of every browser.
pub(crate) async fn account_revoke_all_sessions(
    deps: ConsoleDeps,
    headers: HeaderMap,
    Form(form): Form<CsrfForm>,
) -> Response {
    account_revoke_all_sessions_inner(deps, headers, form)
        .await
        .unwrap_or_else(|resp| *resp)
}

async fn account_revoke_all_sessions_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    form: CsrfForm,
) -> Result<Response, Box<Response>> {
    let session = require_session(&deps, &headers).await?;
    check_csrf(&session, &form.csrf)?;
    deps.db
        .revoke_all_user_sessions(session.auth.user_id)
        .await
        .map_err(|err| Box::new(internal(err)))?;
    let cleared = format!("{COOKIE_NAME}=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
    Ok(([(header::SET_COOKIE, cleared)], Redirect::to("/login")).into_response())
}
