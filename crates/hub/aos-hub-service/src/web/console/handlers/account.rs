//! Account profile, password management, and session revocation handlers.

use aos_hub_db::db::{Database, SessionAuthentication};
use aos_hub_model::auth::session::{COOKIE_NAME, set_cookie_header};
use aos_hub_model::clock::Instant;
use aos_hub_model::domain::Principal;
use axum::extract::{Form, Query};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};

use crate::web::console::ports::ConsoleDeps;
use crate::web::console_render as console;

use super::login_password::{AuthenticationPolicyDecision, current_authentication_policy};
use super::magic_logout::CsrfForm;
use super::session::{
    RequestStart, auth_html_response, check_csrf, effective_session_lifetime, internal,
    password_login_enabled, require_session, require_session_with_return, require_sudo,
};

/// Minimum length (in bytes) required when setting or changing a local password.
const MIN_PASSWORD_LEN: usize = 12;
/// Maximum length (in bytes) accepted when setting or changing a local password.
const MAX_PASSWORD_LEN: usize = 1024;

/// `GET /-/account` query carrying closed confirmation status tokens.
#[derive(Default, serde::Deserialize)]
pub(crate) struct AccountQuery {
    #[serde(default)]
    status: Option<String>,
}

fn account_notice(status: Option<&str>) -> Option<&'static str> {
    match status {
        Some("password_updated") => {
            Some("Your password has been updated and other sessions have been signed out.")
        }
        _ => None,
    }
}

async fn password_disabled_reason(
    deps: &ConsoleDeps,
    email: &str,
    user_id: i64,
) -> anyhow::Result<Option<&'static str>> {
    if !password_login_enabled(deps).await {
        return Ok(Some(
            "Password login is disabled on this instance; local passwords cannot be set.",
        ));
    }
    let policy = current_authentication_policy(deps, email, Some(user_id)).await?;
    if !matches!(
        policy.decide(&SessionAuthentication::Password),
        AuthenticationPolicyDecision::Allowed
    ) {
        return Ok(Some(
            "Your organization requires single sign-on; \
             passwords cannot be set. Sign in through your identity provider.",
        ));
    }
    Ok(None)
}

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
    Query(query): Query<AccountQuery>,
) -> Response {
    account_inner(deps, headers, started, query)
        .await
        .unwrap_or_else(|resp| *resp)
}

async fn account_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    started: Instant,
    query: AccountQuery,
) -> Result<Response, Box<Response>> {
    let session = require_session_with_return(&deps, &headers, Some("/-/account")).await?;
    let tokens = resolve_account_tokens(&deps.db, session.principal())
        .await
        .map_err(|err| Box::new(internal(err)))?;
    let password_set = deps
        .db
        .user_has_password(session.auth.user_id)
        .await
        .map_err(|err| Box::new(internal(err)))?;
    let disabled_reason = password_disabled_reason(&deps, &session.email, session.auth.user_id)
        .await
        .map_err(|err| Box::new(internal(err)))?;
    let notice = account_notice(query.status.as_deref());
    Ok(auth_html_response(
        StatusCode::OK,
        console::account_page(
            &session.email,
            &session.csrf(),
            &tokens,
            &console::AccountPageOptions {
                password_set,
                password_disabled_reason: disabled_reason,
                notice,
                error: None,
            },
            started,
        ),
    ))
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
    let disabled_reason = password_disabled_reason(&deps, &session.email, session.auth.user_id)
        .await
        .map_err(|err| Box::new(internal(err)))?;
    if let Some(reason) = disabled_reason {
        let tokens = resolve_account_tokens(&deps.db, session.principal())
            .await
            .unwrap_or_default();
        let password_set = deps
            .db
            .user_has_password(session.auth.user_id)
            .await
            .unwrap_or(false);
        return Ok(auth_html_response(
            StatusCode::FORBIDDEN,
            console::account_page(
                &session.email,
                &session.csrf(),
                &tokens,
                &console::AccountPageOptions {
                    password_set,
                    password_disabled_reason: Some(reason),
                    notice: None,
                    error: Some(reason),
                },
                started,
            ),
        ));
    }
    if form.password.len() < MIN_PASSWORD_LEN || form.password.len() > MAX_PASSWORD_LEN {
        let tokens = resolve_account_tokens(&deps.db, session.principal())
            .await
            .unwrap_or_default();
        let password_set = deps
            .db
            .user_has_password(session.auth.user_id)
            .await
            .unwrap_or(false);
        return Ok(auth_html_response(
            StatusCode::BAD_REQUEST,
            console::account_page(
                &session.email,
                &session.csrf(),
                &tokens,
                &console::AccountPageOptions {
                    password_set,
                    password_disabled_reason: None,
                    notice: None,
                    error: Some("Enter a password between 12 and 1024 characters."),
                },
                started,
            ),
        ));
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
    Ok((
        [(header::SET_COOKIE, cookie)],
        Redirect::to("/-/account?status=password_updated"),
    )
        .into_response())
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
