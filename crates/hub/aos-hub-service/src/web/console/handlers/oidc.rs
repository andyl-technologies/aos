//! Per-organization OIDC authorization-code + PKCE login handlers.

use aos_hub_db::db::SessionAuthentication;
use aos_hub_model::auth::session::set_cookie_header;
use aos_hub_model::clock::Instant;
use axum::extract::{Form, Query};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Redirect, Response};

use crate::web::console::ports::ConsoleDeps;
use crate::web::console_render as console;
use crate::web::session::resolve_session_from_headers;

use super::login_password::{
    authentication_policy_response, current_authentication_policy, safe_return_path,
};
use super::passkeys::passkey_html_response;
use super::session::{
    RequestStart, cookie_value, effective_session_lifetime, internal, password_login_enabled,
    resolved_client_ip, too_many_requests,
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
    let session_indicator = current_session_indicator(deps, headers).await;
    let Some(org) = deps.db.org_by_slug(org_slug).await? else {
        return Ok(sso_error(
            deps,
            "That organization does not exist.",
            next,
            session_indicator,
            started,
        )
        .await);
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
                deps,
                "Single sign-on is not configured for that organization.",
                next,
                session_indicator,
                started,
            )
            .await)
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
        return Ok(too_many_requests(retry_after));
    }
    let active_session = resolve_session_from_headers(&deps.db, &headers).await?;
    let session_indicator = active_session
        .as_ref()
        .map_or_else(console::SessionIndicator::anonymous, |session| {
            console::SessionIndicator::signed_in(&session.email)
        });
    let Ok(cookie_name) = crate::auth::oidc::browser_binding_cookie_name(&params.state) else {
        return Ok(sso_error(
            &deps,
            "Sign-in could not be completed. Please try again.",
            None,
            session_indicator,
            started,
        )
        .await);
    };
    let clear_binding = clear_oidc_browser_binding_cookie(&cookie_name);
    let Some(browser_binding) = cookie_value(&headers, &cookie_name) else {
        return Ok(oidc_callback_error(&deps, session_indicator, started, &clear_binding).await);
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
            let mut response = sso_error(
                &deps,
                "Sign out before signing in as a different account.",
                None,
                session_indicator,
                started,
            )
            .await;
            append_set_cookie(&mut response, &clear_binding)?;
            return Ok(response);
        }
        Err(err) => {
            tracing::warn!(error = %format!("{err:#}"), "oidc callback failed");
            return Ok(
                oidc_callback_error(&deps, session_indicator, started, &clear_binding).await,
            );
        }
    };
    if let Some(existing_user_id) = verified.existing_user_id()
        && !allows_oidc_session_transition(active_user_id, existing_user_id)
    {
        let mut response = sso_error(
            &deps,
            "Sign out before signing in as a different account.",
            safe_return_path(verified.redirect_after()),
            session_indicator,
            started,
        )
        .await;
        append_set_cookie(&mut response, &clear_binding)?;
        return Ok(response);
    }

    let Some(email) = verified.policy_email() else {
        return Ok(oidc_callback_error(&deps, session_indicator, started, &clear_binding).await);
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
            return Ok(
                oidc_callback_error(&deps, session_indicator, started, &clear_binding).await,
            );
        }
        Err(err) => {
            tracing::warn!(error = %format!("{err:#}"), "oidc callback commit failed");
            return Ok(
                oidc_callback_error(&deps, session_indicator, started, &clear_binding).await,
            );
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

async fn current_session_indicator(
    deps: &ConsoleDeps,
    headers: &HeaderMap,
) -> console::SessionIndicator {
    match resolve_session_from_headers(&deps.db, headers).await {
        Ok(Some(session)) => console::SessionIndicator::signed_in(session.email),
        _ => console::SessionIndicator::anonymous(),
    }
}

async fn oidc_callback_error(
    deps: &ConsoleDeps,
    session: console::SessionIndicator,
    started: Instant,
    clear_binding: &str,
) -> Response {
    let mut response = sso_error(
        deps,
        "Sign-in could not be completed. Please try again.",
        None,
        session,
        started,
    )
    .await;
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

/// Render a clean SSO error page (no stack traces) honoring instance login
/// settings, passkey nonce, return destination, and active session indicator.
async fn sso_error(
    deps: &ConsoleDeps,
    message: &str,
    next: Option<&str>,
    session: console::SessionIndicator,
    started: Instant,
) -> Response {
    let nonce = crate::auth::webauthn::new_challenge();
    let pw_enabled = password_login_enabled(deps).await;
    let html = console::login_page(
        &console::LoginPageOptions {
            error: Some(message),
            passkey_nonce: Some(&nonce),
            next,
            password_login_enabled: pw_enabled,
            magic_mode: false,
            email_prefill: None,
            session,
        },
        started,
    );
    passkey_html_response(html, &nonce)
}
