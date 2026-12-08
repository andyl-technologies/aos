//! Per-organization OIDC authorization-code + PKCE login handlers.

use aos_hub_db::db::SessionAuthentication;
use aos_hub_model::auth::session::set_cookie_header;
use aos_hub_model::clock::Instant;
use axum::extract::{Form, Query};
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{Html, IntoResponse, Redirect, Response};

use crate::web::console::ports::ConsoleDeps;
use crate::web::console_render as console;
use crate::web::session::resolve_session_from_headers;

use super::login_password::{
    authentication_policy_response, current_authentication_policy, safe_return_path,
};
use super::session::{
    cookie_value, effective_session_lifetime, internal, resolved_client_ip, too_many_requests,
    RequestStart,
};

/// `POST /auth/sso` body: the org to begin an SSO login against.
#[derive(serde::Deserialize)]
pub(crate) struct SsoForm {
    org: String,
    #[serde(default)]
    next: Option<String>,
}

/// `POST /auth/sso` — the no-JS "Sign in with SSO" button target.
pub(crate) async fn login_sso(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
    Form(form): Form<SsoForm>,
) -> Response {
    begin_oidc(
        &deps,
        &headers,
        &form.org,
        safe_return_path(form.next.as_deref()),
        started,
    )
    .await
}

/// `GET /auth/oidc/start?org=` query.
#[derive(serde::Deserialize)]
pub(crate) struct OidcStartQuery {
    org: String,
    #[serde(default)]
    next: Option<String>,
}

/// `GET /auth/oidc/start?org=<slug>` — redirect into the org's IdP.
pub(crate) async fn oidc_start(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
    Query(query): Query<OidcStartQuery>,
) -> Response {
    begin_oidc(&deps, &headers, &query.org, query.next.as_deref(), started).await
}

/// Shared "begin OIDC login" helper for the `GET` and `POST` entry points.
async fn begin_oidc(
    deps: &ConsoleDeps,
    headers: &HeaderMap,
    org_slug: &str,
    next: Option<&str>,
    started: Instant,
) -> Response {
    begin_oidc_inner(deps, headers, org_slug, next, started)
        .await
        .unwrap_or_else(internal)
}

async fn begin_oidc_inner(
    deps: &ConsoleDeps,
    headers: &HeaderMap,
    org_slug: &str,
    next: Option<&str>,
    started: Instant,
) -> anyhow::Result<Response> {
    let next = safe_return_path(next);
    let Some(org) = deps.db.org_by_slug(org_slug).await? else {
        return Ok(sso_error("That organization does not exist.", started));
    };
    let rate_key = format!("{}:{}", org.id, resolved_client_ip(headers));
    if let crate::ratelimit::RateDecision::Limited { retry_after } = deps
        .ratelimit
        .check(
            crate::ratelimit::RateClass::OidcLogin,
            &rate_key,
            aos_hub_model::clock::now_unix_secs(),
        )
        .await
    {
        return Ok(too_many_requests(retry_after));
    }
    match crate::auth::oidc::begin_login(&deps.db, &deps.external_url, org.id, next).await {
        Ok(redirect) => {
            let cookie_name = crate::auth::oidc::browser_binding_cookie_name(&redirect.state)?;
            let cookie = oidc_browser_binding_cookie(&cookie_name, &redirect.browser_binding);
            let mut response = Redirect::to(&redirect.url).into_response();
            append_set_cookie(&mut response, &cookie)?;
            Ok(response)
        }
        Err(err) => {
            tracing::warn!(error = %format!("{err:#}"), org = %org_slug, "oidc begin failed");
            Ok(sso_error(
                "Single sign-on is not configured for that organization.",
                started,
            ))
        }
    }
}

/// `GET /auth/oidc/callback?code=&state=` — complete the OIDC login.
pub(crate) async fn oidc_callback(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
    Query(params): Query<crate::auth::oidc::CallbackParams>,
) -> Response {
    oidc_callback_inner(deps, headers, started, params)
        .await
        .unwrap_or_else(internal)
}

async fn oidc_callback_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    started: Instant,
    params: crate::auth::oidc::CallbackParams,
) -> anyhow::Result<Response> {
    let Ok(cookie_name) = crate::auth::oidc::browser_binding_cookie_name(&params.state) else {
        return Ok(sso_error(
            "Sign-in could not be completed. Please try again.",
            started,
        ));
    };
    let clear_binding = clear_oidc_browser_binding_cookie(&cookie_name);
    let Some(browser_binding) = cookie_value(&headers, &cookie_name) else {
        return Ok(oidc_callback_error(started, &clear_binding));
    };
    let login = match crate::auth::oidc::complete_login(
        &deps.db,
        deps.sealer.as_ref(),
        deps.http.as_ref(),
        &deps.external_url,
        &params,
        &browser_binding,
    )
    .await
    {
        Ok(login) => login,
        Err(err) => {
            tracing::warn!(error = %format!("{err:#}"), "oidc callback failed");
            return Ok(oidc_callback_error(started, &clear_binding));
        }
    };
    if let Some(session) = resolve_session_from_headers(&deps.db, &headers).await?
        && !allows_oidc_session_transition(Some(session.auth.user_id), login.user_id)
    {
        let mut response = sso_error(
            "Sign out before signing in as a different account.",
            started,
        );
        append_set_cookie(&mut response, &clear_binding)?;
        return Ok(response);
    }

    let Some(email) = deps.db.user_email(login.user_id).await? else {
        return Ok(sso_error(
            "Sign-in could not be completed. Please try again.",
            started,
        ));
    };
    let policy = current_authentication_policy(&deps, &email, Some(login.user_id)).await?;
    if let Some(mut response) = authentication_policy_response(
        policy.decide(&SessionAuthentication::Oidc(login.issuer.clone())),
        safe_return_path(login.redirect_after.as_deref()),
    ) {
        append_set_cookie(&mut response, &clear_binding)?;
        return Ok(response);
    }
    // A fresh SSO sign-in is a re-authentication: the session is sudo-capable.
    let lifetime = effective_session_lifetime(&deps).await;
    let secret = deps
        .db
        .create_session_with_authentication(
            login.user_id,
            lifetime,
            1,
            &SessionAuthentication::Oidc(login.issuer),
        )
        .await?;
    let cookie = set_cookie_header(&secret, lifetime);
    // Honor the staged redirect only for same-origin relative paths (a leading
    // single `/`), so a forged `next` can never bounce the browser off-site.
    let target = safe_return_path(login.redirect_after.as_deref()).unwrap_or("/");
    let mut response = Redirect::to(target).into_response();
    append_set_cookie(&mut response, &cookie)?;
    append_set_cookie(&mut response, &clear_binding)?;
    Ok(response)
}

pub(super) fn oidc_browser_binding_cookie(name: &str, binding: &str) -> String {
    format!(
        "{name}={binding}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={}",
        crate::auth::oidc::FLOW_TTL_SECS
    )
}

fn clear_oidc_browser_binding_cookie(name: &str) -> String {
    format!("{name}=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
}

fn append_set_cookie(response: &mut Response, cookie: &str) -> anyhow::Result<()> {
    response
        .headers_mut()
        .append(header::SET_COOKIE, HeaderValue::from_str(cookie)?);
    Ok(())
}

fn oidc_callback_error(started: Instant, clear_binding: &str) -> Response {
    let mut response = sso_error("Sign-in could not be completed. Please try again.", started);
    if let Err(err) = append_set_cookie(&mut response, clear_binding) {
        return internal(err);
    }
    response
}

pub(super) fn allows_oidc_session_transition(
    current_user_id: Option<i64>,
    login_user_id: i64,
) -> bool {
    current_user_id.is_none_or(|current_user_id| current_user_id == login_user_id)
}

/// Render a clean SSO error page (no stack traces).
fn sso_error(message: &str, started: Instant) -> Response {
    Html(console::login_page(
        &console::LoginPageOptions {
            error: Some(message),
            passkey_nonce: None,
            next: None,
            password_login_enabled: true,
            magic_mode: false,
            email_prefill: None,
        },
        started,
    ))
    .into_response()
}
