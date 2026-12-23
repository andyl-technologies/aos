//! Account profile, password management, and session revocation handlers.

use std::collections::BTreeSet;

use aos_hub_db::db::SessionAuthentication;
use aos_hub_model::auth::session::{COOKIE_NAME, set_cookie_header};
use aos_hub_model::clock::Instant;
use axum::extract::{Form, Query};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};

use crate::web::account::overview::{
    self, Access, CurrentSession, MAX_PASSWORD_BYTES, MIN_PASSWORD_CHARS, Overview, Token,
};
use crate::web::console::ports::ConsoleDeps;

use super::login_password::{AuthenticationPolicyDecision, current_authentication_policy};
use super::magic_logout::CsrfForm;
use super::session::{
    RequestStart, Session, auth_html_response, check_csrf, effective_session_lifetime,
    internal_page, password_login_enabled, require_session, require_session_with_return,
    require_sudo,
};

/// `GET /-/account` query carrying closed confirmation status tokens.
#[derive(Default, serde::Deserialize)]
pub(crate) struct AccountQuery {
    #[serde(default)]
    status: Option<String>,
}

fn account_notice(status: Option<&str>) -> Option<&'static str> {
    match status {
        Some("password_updated") => {
            Some("Your password has been updated. Every other browser was signed out.")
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
            "This Hub doesn't accept passwords. Use one of the other ways to sign in.",
        ));
    }
    let policy = current_authentication_policy(deps, email, Some(user_id)).await?;
    if !matches!(
        policy.decide(&SessionAuthentication::Password),
        AuthenticationPolicyDecision::Allowed
    ) {
        return Ok(Some(
            "Your organization requires its own sign-in, so this account can't use a password.",
        ));
    }
    Ok(None)
}

/// What the account page adds after a change was made or refused.
#[derive(Clone, Copy, Debug, Default)]
struct AccountOutcome<'a> {
    notice: Option<&'a str>,
    password_error: Option<&'a str>,
}

/// Loads and renders the account page.
async fn account_response(
    deps: &ConsoleDeps,
    session: &Session,
    status: StatusCode,
    outcome: AccountOutcome<'_>,
    started: Instant,
) -> anyhow::Result<Response> {
    let user_id = session.auth.user_id;
    let policy = current_authentication_policy(deps, &session.email, Some(user_id)).await?;
    // An account whose organization has its own rules cannot use email links.
    let sso_required = !matches!(
        policy.decide(&SessionAuthentication::MagicLink),
        AuthenticationPolicyDecision::Allowed
    );

    let page = overview::page(
        &Overview {
            email: &session.email,
            csrf: &session.csrf(),
            session: CurrentSession {
                method: &session.auth.authentication,
                confirmed_at: session.auth.last_authenticated_at,
                ends_at: session.auth.expires_at,
            },
            access: &account_access(deps, session).await?,
            password_set: deps.db.user_has_password(user_id).await?,
            password_unavailable: password_disabled_reason(deps, &session.email, user_id).await?,
            passkeys: deps.db.list_user_credentials(user_id).await?.len(),
            sso_required,
            tokens: &account_tokens(deps, session).await?,
            notice: outcome.notice,
            password_error: outcome.password_error,
        },
        started,
    );
    Ok(auth_html_response(status, page))
}

/// Lists the places where the account has a role, under their current names.
async fn account_access(deps: &ConsoleDeps, session: &Session) -> anyhow::Result<Vec<Access>> {
    let mut access = Vec::new();
    for (scope, role) in session.grants(&deps.db).await? {
        let scope = if scope.as_str() == "instance" {
            None
        } else {
            let path = deps
                .db
                .authorization_scope_display_path(scope.as_str())
                .await?;
            // A retired scope grants nothing, so there is no access to list.
            let Some(path) = path else { continue };
            Some(path)
        };
        access.push(Access {
            scope,
            role: role.as_str().to_string(),
        });
    }
    Ok(access)
}

/// Lists the account's own active tokens with the details needed to judge them.
async fn account_tokens(deps: &ConsoleDeps, session: &Session) -> anyhow::Result<Vec<Token>> {
    let owned = deps.db.list_tokens_for(session.principal()).await?;
    let ids: BTreeSet<&str> = owned.iter().map(|(id, _, _)| id.as_str()).collect();
    let scopes: BTreeSet<&str> = owned.iter().map(|(_, scope, _)| scope.as_str()).collect();

    let mut tokens = Vec::with_capacity(owned.len());
    for scope_key in scopes {
        let path = deps.db.authorization_scope_display_path(scope_key).await?;
        let manage_href = overview::token_manage_href(scope_key, path.as_deref());
        let scope = match (&path, scope_key) {
            (_, "instance") => "This whole Hub".to_string(),
            (Some(path), _) => path.clone(),
            (None, _) => "Deleted resource".to_string(),
        };

        // The scope's list includes other people's tokens; keep only our own.
        let metadata = deps.db.list_access_token_metadata(scope_key).await?;
        let own = metadata
            .into_iter()
            .filter(|token| ids.contains(token.token_id.as_str()));
        tokens.extend(own.map(|token| {
            Token {
                id: token.token_id,
                comment: token.comment,
                scope: scope.clone(),
                manage_href: manage_href.clone(),
                permissions: token
                    .permissions
                    .iter()
                    .map(|permission| permission.as_str().to_string())
                    .collect(),
                created_at: token.created_at,
                expires_at: token.expires_at,
                last_used_at: token.last_used_at,
            }
        }));
    }
    tokens.sort_by(|left, right| right.created_at.cmp(&left.created_at));
    Ok(tokens)
}

/// `GET /-/account` — security overview, password, sessions, and tokens.
pub(crate) async fn account(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
    Query(query): Query<AccountQuery>,
) -> Response {
    let session = match require_session_with_return(&deps, &headers, Some("/-/account")).await {
        Ok(session) => session,
        Err(response) => return *response,
    };
    let outcome = AccountOutcome {
        notice: account_notice(query.status.as_deref()),
        ..AccountOutcome::default()
    };
    account_response(&deps, &session, StatusCode::OK, outcome, started)
        .await
        .unwrap_or_else(internal_page)
}

/// `POST /-/account/password` body: the CSRF token and the new password.
#[derive(serde::Deserialize)]
pub(crate) struct SetPasswordForm {
    #[serde(default)]
    csrf: String,
    password: String,
    /// The repeated password. Scripts that post only `password` may omit it.
    #[serde(default)]
    confirm: Option<String>,
}

/// Returns why a new password cannot be accepted.
fn password_problem(password: &str, confirm: Option<&str>) -> Option<&'static str> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Some("Use at least 12 characters.");
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Some("That password is too long. Use at most 1024 characters.");
    }
    if confirm.is_some_and(|confirm| confirm != password) {
        return Some("The two passwords don't match. Type both again.");
    }
    None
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
    let failed = |err| Box::new(internal_page(err));
    let session = require_session(&deps, &headers).await?;
    check_csrf(&session, &form.csrf)?;
    require_sudo(&deps, &session, &headers).await?;

    let user_id = session.auth.user_id;
    let unavailable = password_disabled_reason(&deps, &session.email, user_id)
        .await
        .map_err(failed)?;
    let refusal = match unavailable {
        Some(reason) => Some((StatusCode::FORBIDDEN, reason)),
        None => password_problem(&form.password, form.confirm.as_deref())
            .map(|problem| (StatusCode::BAD_REQUEST, problem)),
    };
    if let Some((status, reason)) = refusal {
        let outcome = AccountOutcome {
            password_error: Some(reason),
            ..AccountOutcome::default()
        };
        return account_response(&deps, &session, status, outcome, started)
            .await
            .map_err(failed);
    }

    let hash = aos_hub_model::auth::password::hash_password(&form.password).map_err(failed)?;
    deps.db
        .set_user_password(user_id, &hash)
        .await
        .map_err(failed)?;
    deps.db
        .revoke_all_user_sessions(user_id)
        .await
        .map_err(failed)?;

    let lifetime = effective_session_lifetime(&deps).await;
    let secret = deps
        .db
        .create_session_with_authentication(user_id, lifetime, 1, &SessionAuthentication::Password)
        .await
        .map_err(failed)?;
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
        .map_err(|err| Box::new(internal_page(err)))?;
    let cleared = format!("{COOKIE_NAME}=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
    Ok(([(header::SET_COOKIE, cleared)], Redirect::to("/login")).into_response())
}

#[cfg(test)]
mod tests {
    use super::password_problem;

    #[test]
    fn passwords_are_checked_for_length_and_repetition() {
        let good = "four unrelated words";

        assert_eq!(password_problem(good, None), None);
        assert_eq!(password_problem(good, Some(good)), None);
        assert!(password_problem(good, Some("other")).is_some());
        assert!(password_problem("short", None).is_some());
        // Eleven characters stay too short however many bytes they take.
        assert!(password_problem(&"\u{e9}".repeat(11), None).is_some());
        assert!(password_problem(&"a".repeat(1025), None).is_some());
    }
}
