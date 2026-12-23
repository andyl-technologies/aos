//! Per-organization OIDC authorization-code + PKCE login handlers.

use aos_hub_db::db::SessionAuthentication;
use aos_hub_model::auth::session::set_cookie_header;
use aos_hub_model::clock::Instant;
use axum::extract::{Form, Query};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Redirect, Response};

use crate::web::console::ports::ConsoleDeps;
use crate::web::session::resolve_session_from_headers;
use crate::web::status_pages;

use super::login_password::{
    SignInAttempt, authentication_policy_response, current_authentication_policy, safe_return_path,
    sign_in_response,
};
use super::session::{
    RequestStart, cookie_value, effective_session_lifetime, internal_page, resolved_client_ip,
};

/// Shown for an unknown organization and one without a provider alike, so the
/// form does not reveal which organizations exist.
const NOT_CONFIGURED: &str =
    "That organization doesn't have its own sign-in here. Check the name, or sign in another way.";

/// Shown when the provider's answer could not be verified.
const SIGN_IN_FAILED: &str = "Your organization's sign-in didn't finish. Try again. If it keeps failing, ask your administrator to check it.";

/// Shown when the provider signed in someone other than the current account.
const OTHER_ACCOUNT: &str =
    "This browser is already signed in to a different account. Sign out first, then try again.";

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
        .unwrap_or_else(internal_page)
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
        return Ok(sso_error(deps, headers, NOT_CONFIGURED, next, started).await);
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
        return Ok(status_pages::rate_limited(retry_after));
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
            Ok(sso_error(deps, headers, NOT_CONFIGURED, next, started).await)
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
        .unwrap_or_else(internal_page)
}

async fn oidc_callback_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    started: Instant,
    params: crate::auth::oidc::CallbackParams,
) -> anyhow::Result<Response> {
    let rate_key = format!("callback:{}", resolved_client_ip(&headers));
    if let crate::ratelimit::RateDecision::Limited { retry_after } = deps
        .ratelimit
        .check(
            crate::ratelimit::RateClass::OidcLogin,
            &rate_key,
            aos_hub_model::clock::now_unix_secs(),
        )
        .await
    {
        return Ok(status_pages::rate_limited(retry_after));
    }
    let active_session = resolve_session_from_headers(&deps.db, &headers).await?;
    let Ok(cookie_name) = crate::auth::oidc::browser_binding_cookie_name(&params.state) else {
        return Ok(sso_error(&deps, &headers, SIGN_IN_FAILED, None, started).await);
    };
    let clear_binding = clear_oidc_browser_binding_cookie(&cookie_name);
    let Some(browser_binding) = cookie_value(&headers, &cookie_name) else {
        return Ok(oidc_callback_error(&deps, &headers, started, &clear_binding).await);
    };
    let active_user_id = active_session.as_ref().map(|session| session.auth.user_id);
    let verified = match crate::auth::oidc::verify_callback(
        &deps.db,
        deps.sealer.as_ref(),
        deps.http.as_ref(),
        &deps.external_url,
        &params,
        &browser_binding,
        active_user_id,
    )
    .await
    {
        Ok(verified) => verified,
        Err(err)
            if err
                .downcast_ref::<crate::auth::oidc::CrossAccountLoginError>()
                .is_some() =>
        {
            let mut response = sso_error(&deps, &headers, OTHER_ACCOUNT, None, started).await;
            append_set_cookie(&mut response, &clear_binding)?;
            return Ok(response);
        }
        Err(err) => {
            tracing::warn!(error = %format!("{err:#}"), "oidc callback failed");
            return Ok(oidc_callback_error(&deps, &headers, started, &clear_binding).await);
        }
    };
    if let Some(existing_user_id) = verified.existing_user_id()
        && !allows_oidc_session_transition(active_user_id, existing_user_id)
    {
        let mut response = sso_error(
            &deps,
            &headers,
            OTHER_ACCOUNT,
            safe_return_path(verified.redirect_after()),
            started,
        )
        .await;
        append_set_cookie(&mut response, &clear_binding)?;
        return Ok(response);
    }

    let Some(email) = verified.policy_email() else {
        return Ok(oidc_callback_error(&deps, &headers, started, &clear_binding).await);
    };
    let mut policy =
        current_authentication_policy(&deps, email, verified.existing_user_id()).await?;
    if verified.enforce_sso()
        && !policy
            .providers
            .iter()
            .any(|provider| provider.org_id == verified.org_id())
        && let Some(org) = deps.db.org_by_id(verified.org_id()).await?
    {
        policy.providers.push(aos_hub_db::db::EnforcedSsoProvider {
            org_id: org.id,
            org_slug: org.slug,
            issuer: verified.issuer().to_string(),
        });
    }
    if let Some(mut response) = authentication_policy_response(
        policy.decide(&SessionAuthentication::Oidc(verified.issuer().to_string())),
        safe_return_path(verified.redirect_after()),
    ) {
        append_set_cookie(&mut response, &clear_binding)?;
        return Ok(response);
    }
    // A fresh SSO sign-in is a re-authentication: the session is sudo-capable.
    // Consume the staged OIDC flow, persist the user/identity, and mint the
    // session in one atomic SQL checked batch (`IAM-12`).
    let lifetime = effective_session_lifetime(&deps).await;
    let (login, secret) = match crate::auth::oidc::commit_verified_login(
        &deps.db,
        verified,
        Some(aos_hub_db::db::OidcSessionSpec {
            ttl_secs: lifetime,
            auth_level: 1,
        }),
    )
    .await
    {
        Ok((login, Some(secret))) => (login, secret),
        Ok((_, None)) => {
            return Ok(oidc_callback_error(&deps, &headers, started, &clear_binding).await);
        }
        Err(err) => {
            tracing::warn!(error = %format!("{err:#}"), "oidc callback commit failed");
            return Ok(oidc_callback_error(&deps, &headers, started, &clear_binding).await);
        }
    };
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

async fn oidc_callback_error(
    deps: &ConsoleDeps,
    headers: &HeaderMap,
    started: Instant,
    clear_binding: &str,
) -> Response {
    let mut response = sso_error(deps, headers, SIGN_IN_FAILED, None, started).await;
    if let Err(err) = append_set_cookie(&mut response, clear_binding) {
        return internal_page(err);
    }
    response
}

pub(super) fn allows_oidc_session_transition(
    current_user_id: Option<i64>,
    login_user_id: i64,
) -> bool {
    current_user_id.is_none_or(|current_user_id| current_user_id == login_user_id)
}

/// Renders the sign-in page with a plain explanation of what went wrong.
async fn sso_error(
    deps: &ConsoleDeps,
    headers: &HeaderMap,
    message: &str,
    next: Option<&str>,
    started: Instant,
) -> Response {
    let attempt = SignInAttempt {
        error: Some(message),
        next,
        ..SignInAttempt::default()
    };
    sign_in_response(deps, headers, attempt, started).await
}
