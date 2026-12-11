//! Browser session resolution, CSRF verification, sudo re-authentication, and
//! the authenticated management application shell.

use aos_hub_model::clock::Instant;
use axum::Json;
use axum::extract::{Form, Query};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};

use crate::web::console::ports::ConsoleDeps;
use crate::web::console_render as console;
use crate::web::csrf::{connect_or_csrf_ok, mint_csrf_token, verify_csrf_token};
use crate::web::session::resolve_session_from_headers;
use aos_hub_db::db::{Database, SessionAuth as DbSession, SessionAuthentication};
use aos_hub_model::auth::session::ABSOLUTE_LIFETIME_SECS;
use aos_hub_model::domain::{Permission, Principal, Role, Scope, iam};

use super::login_password::{
    authentication_policy_response, current_authentication_policy, safe_return_path,
};

/// A per-request start instant, captured when the handler's arguments are
/// extracted (before its body runs) so the "rendered ... ms" footer reflects
/// real handler + DB time rather than ~0.
pub(crate) struct RequestStart(pub Instant);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for RequestStart {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        _parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(RequestStart(Instant::now()))
    }
}

/// Default strict Content-Security-Policy for auth and account HTML pages.
pub(super) const DEFAULT_HTML_CSP: &str = "default-src 'self'; frame-ancestors 'none'";

/// Wraps an auth or account HTML body with clickjacking, MIME-sniffing, and
/// non-cacheable headers shared across native and Worker shells.
pub(super) fn auth_html_response(status: StatusCode, html: String) -> Response {
    (
        status,
        [
            (header::CONTENT_SECURITY_POLICY, DEFAULT_HTML_CSP),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CACHE_CONTROL, "private, no-store"),
        ],
        Html(html),
    )
        .into_response()
}

/// A `500 Internal Server Error` response that logs the underlying cause.
///
/// The console's catch-all for an unexpected database or capability failure:
/// the cause is traced server-side and the client sees only a generic message.
pub(crate) fn internal(err: anyhow::Error) -> Response {
    tracing::error!(error = %format!("{err:#}"), "request failed");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
}

/// A resolved session: the secret (for CSRF minting), the user row, and the
/// user's email.
///
/// Built by [`require_session`] from the request's `__Host-aos_session` cookie.
pub(crate) struct Session {
    pub(super) secret: String,
    pub(super) auth: DbSession,
    pub(super) email: String,
}

/// Load and validate the request's session, or return a redirect to `/login`.
///
/// The browser console is human-only; an anonymous or invalid cookie is
/// bounced to the login page rather than `401`'d, so a logged-out click lands
/// somewhere useful. Delegates cookie parsing and validation to the
/// runtime-neutral [`resolve_session_from_headers`].
///
/// # Errors
///
/// Returns the boxed redirect/`500` response in the `Err` arm; `Ok` carries the
/// resolved [`Session`].
pub(crate) async fn require_session(
    deps: &ConsoleDeps,
    headers: &HeaderMap,
) -> Result<Session, Box<Response>> {
    require_session_with_return(deps, headers, None).await
}

/// Loads a session and preserves one validated destination through login.
pub(super) async fn require_session_with_return(
    deps: &ConsoleDeps,
    headers: &HeaderMap,
    return_to: Option<&str>,
) -> Result<Session, Box<Response>> {
    let resolved = match resolve_session_from_headers(&deps.db, headers).await {
        Ok(Some(resolved)) => resolved,
        Ok(None) => {
            let location = safe_return_path(return_to).map_or_else(
                || "/login".to_string(),
                |path| format!("/login?next={}", urlencode(path)),
            );
            return Err(Box::new(Redirect::to(&location).into_response()));
        }
        Err(err) => return Err(Box::new(internal(err))),
    };
    let policy = current_authentication_policy(deps, &resolved.email, Some(resolved.auth.user_id))
        .await
        .map_err(|err| Box::new(internal(err)))?;
    if let Some(response) = authentication_policy_response(
        policy.decide(&resolved.auth.authentication),
        safe_return_path(return_to),
    ) {
        deps.db
            .revoke_session(&resolved.secret)
            .await
            .map_err(|err| Box::new(internal(err)))?;
        return Err(Box::new(response));
    }

    Ok(Session {
        secret: resolved.secret,
        auth: resolved.auth,
        email: resolved.email,
    })
}

impl Session {
    /// This session user's principal.
    pub(super) fn principal(&self) -> Principal {
        Principal::user(self.auth.user_id)
    }

    /// The session's current effective grants.
    pub(super) async fn grants(&self, db: &Database) -> anyhow::Result<Vec<(Scope, Role)>> {
        db.effective_scopes(self.principal()).await
    }

    /// The CSRF synchronizer token bound to this session.
    pub(super) fn csrf(&self) -> String {
        mint_csrf_token(&self.secret)
    }

    // Only SessionAuth from genuine cookie validation supplies these pins.
    // Keeping the raw cookie solely in Session prevents it entering a JWT.
    pub(super) fn access_auth(&self) -> aos_hub_db::db::TokenAuth {
        aos_hub_db::db::TokenAuth {
            token_id: format!("browser-session-{}", self.auth.user_id),
            owner: self.principal(),
            owner_incarnation: Some(self.auth.owner_incarnation.clone()),
            browser_session_id_hash: Some(self.auth.session_id_hash.clone()),
            expires_at: Some(self.auth.expires_at),
            scope: Scope::root(),
            permissions: iam::role_grants(Role::Owner).to_vec(),
        }
    }

    pub(super) fn api_bearer(&self, deps: &ConsoleDeps) -> anyhow::Result<String> {
        let ttl = self
            .auth
            .expires_at
            .saturating_sub(aos_hub_model::clock::now_unix_secs())
            .clamp(1, BROWSER_ACCESS_TOKEN_TTL_SECS);
        let token = deps
            .jwt_keys
            .mint_browser_session(&self.access_auth(), ttl)?;
        Ok(format!("Bearer {token}"))
    }
}

/// Lifetime of a bearer minted from an authenticated browser session.
pub(crate) const BROWSER_ACCESS_TOKEN_TTL_SECS: i64 = 300;

/// Exchanges an authenticated browser session for a short-lived API bearer.
///
/// The ambient session cookie is accepted only with an exact same-origin
/// `Origin` header and the session-bound `x-aos-csrf` proof. The response is
/// explicitly non-cacheable, and callers must retain the bearer only in
/// memory.
pub(crate) async fn session_token(deps: ConsoleDeps, headers: HeaderMap) -> Response {
    session_token_inner(deps, headers)
        .await
        .unwrap_or_else(|resp| *resp)
}

async fn session_token_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
) -> Result<Response, Box<Response>> {
    let session = require_session(&deps, &headers)
        .await
        .map_err(|mut response| {
            if response.status().is_redirection() {
                *response.status_mut() = StatusCode::UNAUTHORIZED;
                response.headers_mut().remove(header::LOCATION);
            }
            response
        })?;
    if !request_has_exact_origin(&headers, &deps.external_url) {
        return Ok(observed_session_refusal(
            "invalid request origin",
            "session_origin_refused",
        ));
    }
    let csrf = headers
        .get("x-aos-csrf")
        .and_then(|value| value.to_str().ok());
    if !csrf.is_some_and(|token| verify_csrf_token(&session.secret, token)) {
        return Ok(observed_session_refusal(
            "invalid CSRF token",
            "session_csrf_refused",
        ));
    }

    let grants = session
        .grants(&deps.db)
        .await
        .map_err(|err| Box::new(internal(err)))?;
    let route_permissions = route_permissions(
        &deps.db,
        &grants,
        headers
            .get("x-aos-console-route")
            .and_then(|value| value.to_str().ok()),
    )
    .await
    .map_err(|err| Box::new(internal(err)))?;
    let auth = session.access_auth();
    let ttl = session
        .auth
        .expires_at
        .saturating_sub(aos_hub_model::clock::now_unix_secs())
        .clamp(1, BROWSER_ACCESS_TOKEN_TTL_SECS);
    let access_token = deps
        .jwt_keys
        .mint_browser_session(&auth, ttl)
        .map_err(|err| Box::new(internal(err)))?;
    let body = aos_hub_api::BrowserSessionTokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: ttl,
        principal: Some(aos_hub_api::BrowserSessionPrincipal {
            kind: "user".to_string(),
            id: session.auth.user_id,
            email: session.email,
        }),
        grants: grants
            .into_iter()
            .map(|(scope, role)| aos_hub_api::BrowserSessionGrant {
                scope: scope.as_str().to_string(),
                role: role.as_str().to_string(),
            })
            .collect(),
        route_permissions,
    };
    let evidence =
        aos_hub_db::application_body_observation::canonical(&body, 128 * 1024).map(|reply| {
            aos_hub_db::application_body_observation::BodyEvidence {
                constructor: "browser_session_token",
                constructor_source_sha256: aos_hub_db::application_body_observation::image(
                    include_bytes!("session.rs"),
                )
                .sha256,
                request: None,
                reply,
                required_projection: "actual_session_origin_csrf_and_bounded_grants_checks",
            }
        });
    let mut response = (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(body),
    )
        .into_response();
    if let Some(evidence) = evidence {
        response.extensions_mut().insert(evidence);
    }
    Ok(response)
}

async fn route_permissions(
    db: &Database,
    grants: &[(Scope, Role)],
    route: Option<&str>,
) -> anyhow::Result<Vec<String>> {
    let Some(route) = route.and_then(aos_hub_ui::ConsoleRoute::resolve) else {
        return Ok(Vec::new());
    };
    if matches!(
        route.scope,
        aos_hub_ui::ConsoleScope::Organizations | aos_hub_ui::ConsoleScope::Caches
    ) {
        let mut permissions = std::collections::BTreeSet::new();
        // The authenticated organization directory is also the bootstrap
        // surface for a user without memberships. Creation remains guarded by
        // the live invite and email-domain policies in OrganizationService;
        // this display capability must not make that API decision in advance.
        permissions.insert(Permission::Read.as_str().to_string());
        for (_, role) in grants {
            permissions.extend(
                iam::role_grants(*role)
                    .iter()
                    .map(|permission| permission.as_str().to_string()),
            );
        }
        return Ok(permissions.into_iter().collect());
    }
    let scope = match route.scope {
        aos_hub_ui::ConsoleScope::Instance => Some(Scope::root()),
        aos_hub_ui::ConsoleScope::Caches | aos_hub_ui::ConsoleScope::Organizations => None,
        aos_hub_ui::ConsoleScope::Organization { slug } => db
            .org_by_slug(&slug)
            .await?
            .map(|org| Scope::parse(&org.stable_id)),
        aos_hub_ui::ConsoleScope::Registry { path } => db
            .registry_by_slug(&path)
            .await?
            .map(|registry| Scope::parse(&registry.scope_key)),
        aos_hub_ui::ConsoleScope::Cache { path } => db
            .binary_cache_by_slug(&path)
            .await?
            .map(|cache| Scope::parse(&cache.scope_key)),
    };
    let Some(scope) = scope else {
        return Ok(Vec::new());
    };
    let Some(context) = db.authorization_context(scope.as_str()).await? else {
        return Ok(Vec::new());
    };
    Ok(iam::role_grants(Role::Owner)
        .iter()
        .copied()
        .filter(|permission| iam::allow(grants, *permission, &context))
        .map(|permission| permission.as_str().to_string())
        .collect())
}

/// Serves the authenticated browser-application shell for a route advertisement.
pub(crate) async fn management_app(
    deps: ConsoleDeps,
    headers: HeaderMap,
    uri: axum::http::Uri,
) -> Response {
    let return_to = uri
        .path_and_query()
        .map_or_else(|| uri.path(), axum::http::uri::PathAndQuery::as_str);
    let session = match require_session_with_return(&deps, &headers, Some(return_to)).await {
        Ok(session) => session,
        Err(response) => return *response,
    };
    let csrf = html_attribute(&session.csrf());
    let brand = html_attribute(&crate::web::console_render::effective_brand());
    let title = if brand.is_empty() { "AOS Hub" } else { &brand };
    let chrome = crate::web::console_render::site_chrome_snapshot();
    let tagline = html_attribute(&chrome.tagline);
    let announcement = html_attribute(&chrome.announcement);
    let tos_url = html_attribute(&chrome.tos_url);
    let privacy_url = html_attribute(&chrome.privacy_url);
    let support_url = html_attribute(&chrome.support_url);
    let app_version = html_attribute(crate::web::console_render::app_version());
    let container_gc_enabled = deps
        .control
        .as_ref()
        .is_some_and(|control| control.container_rollout.garbage_collection);
    let css = crate::web::assets::console_css_name();
    let bootstrap = crate::web::assets::console_bootstrap_name();
    let asset_version = crate::web::assets::asset_version();
    let html = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n\
         <meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{title}</title>\n\
         <meta name=\"aos-session-csrf\" content=\"{csrf}\">\n\
         <meta name=\"aos-site-brand\" content=\"{brand}\">\n\
         <meta name=\"aos-site-tagline\" content=\"{tagline}\">\n\
         <meta name=\"aos-site-announcement\" content=\"{announcement}\">\n\
         <meta name=\"aos-site-tos-url\" content=\"{tos_url}\">\n\
         <meta name=\"aos-site-privacy-url\" content=\"{privacy_url}\">\n\
         <meta name=\"aos-site-support-url\" content=\"{support_url}\">\n\
         <meta name=\"aos-app-version\" content=\"{app_version}\">\n\
         <meta name=\"aos-container-gc-enabled\" content=\"{container_gc_enabled}\">\n\
         <script src=\"/_assets/theme.js?v={asset_version}\"></script>\n\
         <link rel=\"stylesheet\" href=\"/_assets/style.css?v={asset_version}\">\n\
         <link rel=\"stylesheet\" href=\"/_assets/{css}\">\n\
         <script src=\"/_assets/app.js?v={asset_version}\" defer></script>\n\
         <script type=\"module\" src=\"/_assets/{bootstrap}\"></script>\n\
         </head>\n<body>\n\
         <noscript>The AOS Hub management console requires JavaScript. \
          <a href=\"/\">Browse registries</a> · \
          <a href=\"/-/account\">Account</a> · \
          <a href=\"/logout\">Log out</a></noscript>\n\
         </body>\n</html>\n"
    );
    let evidence = aos_hub_db::application_body_observation::produced_evidence(
        html.as_bytes(),
        "authenticated_management_app",
        include_bytes!("session.rs"),
        "current_console_template_and_bounded_chrome_projection",
    );
    let mut response = (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; frame-ancestors 'none'",
            ),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        html,
    )
        .into_response();
    if let Some(evidence) = evidence {
        response.extensions_mut().insert(evidence);
    }
    response
}

pub(super) fn html_attribute(value: &str) -> String {
    aos_core::text::escape_html(value)
}

pub(super) fn request_has_exact_origin(headers: &HeaderMap, external_url: &str) -> bool {
    let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let (Ok(origin), Ok(external)) = (url::Url::parse(origin), url::Url::parse(external_url))
    else {
        return false;
    };
    origin.scheme() == external.scheme()
        && origin.host_str() == external.host_str()
        && origin.port_or_known_default() == external.port_or_known_default()
        && origin.username().is_empty()
        && origin.password().is_none()
        && origin.path() == "/"
        && origin.query().is_none()
        && origin.fragment().is_none()
}

/// Verify the CSRF token in a submitted form against the session secret.
///
/// The hidden `csrf` form field is copied into the `x-aos-csrf` header shape
/// [`connect_or_csrf_ok`] checks; a mismatch is a `403`.
///
/// # Errors
///
/// Returns a boxed `403` response when the token is missing or wrong.
pub(super) fn check_csrf(session: &Session, csrf: &str) -> Result<(), Box<Response>> {
    let mut headers = HeaderMap::new();
    if let Ok(value) = csrf.parse() {
        headers.insert("x-aos-csrf", value);
    }
    if connect_or_csrf_ok(&headers, Some(&session.secret)) {
        Ok(())
    } else {
        Err(Box::new(
            (StatusCode::FORBIDDEN, "bad or missing CSRF token").into_response(),
        ))
    }
}

/// Builds the in-place re-authentication HTML response for `session`.
async fn reauth_html_response(
    deps: &ConsoleDeps,
    session: &Session,
    return_to: &str,
    error: Option<&str>,
    status: StatusCode,
    started: Instant,
) -> Response {
    let password_set = deps
        .db
        .user_has_password(session.auth.user_id)
        .await
        .unwrap_or(false);
    let password_enabled = password_set && password_login_enabled(deps).await;
    let has_passkeys = deps
        .db
        .list_user_credentials(session.auth.user_id)
        .await
        .is_ok_and(|creds| !creds.is_empty());
    let nonce = has_passkeys.then(crate::auth::webauthn::new_challenge);
    let page = console::reauth_page(
        &console::ReauthPageOptions {
            email: &session.email,
            csrf: &session.csrf(),
            return_to,
            error,
            password_enabled,
            passkey_nonce: nonce.as_deref(),
        },
        started,
    );
    match nonce {
        Some(nonce) => {
            let csp = format!(
                "default-src 'self'; script-src 'self' 'nonce-{nonce}'; frame-ancestors 'none'"
            );
            (
                status,
                [
                    (header::CONTENT_SECURITY_POLICY, csp),
                    (header::X_FRAME_OPTIONS, "DENY".to_string()),
                    (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
                    (header::CACHE_CONTROL, "private, no-store".to_string()),
                ],
                Html(page),
            )
                .into_response()
        }
        None => auth_html_response(status, page),
    }
}

/// Require that the session is **sudo** (recently re-authenticated).
///
/// # Errors
///
/// Returns the boxed re-authentication page — HTTP `403` carrying the
/// "confirm your identity" form — when the session is outside the sudo window.
pub(super) async fn require_sudo(
    deps: &ConsoleDeps,
    session: &Session,
    headers: &HeaderMap,
) -> Result<(), Box<Response>> {
    if session.auth.is_sudo(aos_hub_model::clock::now_unix_secs()) {
        return Ok(());
    }
    let return_to = same_origin_return_to(headers);
    Err(Box::new(
        reauth_html_response(
            deps,
            session,
            &return_to,
            None,
            StatusCode::FORBIDDEN,
            aos_hub_model::clock::Instant::now(),
        )
        .await,
    ))
}

/// Require that the session is **sudo** for JSON/fetch endpoints.
pub(super) fn require_sudo_json(
    session: &Session,
    headers: &HeaderMap,
) -> Result<(), Box<Response>> {
    if session.auth.is_sudo(aos_hub_model::clock::now_unix_secs()) {
        return Ok(());
    }
    let return_to = same_origin_return_to(headers);
    let reauth_url = format!("/-/reauth?return_to={}", urlencode(&return_to));
    Err(Box::new(
        (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "reauth_required",
                "reauth_url": reauth_url,
            })),
        )
            .into_response(),
    ))
}

/// Extract a safe same-origin return path from the request's `Referer`.
pub(super) fn same_origin_return_to(headers: &HeaderMap) -> String {
    headers
        .get(header::REFERER)
        .and_then(|v| v.to_str().ok())
        .and_then(|referer| {
            // A relative path is taken as-is; an absolute URL is reduced to its
            // path+query (dropping scheme/host).
            if let Some(stripped) = referer.strip_prefix('/') {
                Some(format!("/{stripped}"))
            } else {
                url::Url::parse(referer).ok().map(|u| {
                    let mut p = u.path().to_string();
                    if let Some(q) = u.query() {
                        p.push('?');
                        p.push_str(q);
                    }
                    p
                })
            }
        })
        .and_then(|p| safe_return_path(Some(&p)).map(str::to_string))
        .filter(|p| p != "/-/reauth" && !p.starts_with("/login"))
        .unwrap_or_else(|| "/".to_string())
}

/// `GET /-/reauth` query: optional validated destination after confirming identity.
#[derive(serde::Deserialize, Default)]
pub(crate) struct ReauthQuery {
    #[serde(default)]
    pub(super) return_to: Option<String>,
}

/// `GET /-/reauth` — render the sudo re-authentication ceremony.
pub(crate) async fn reauth_form(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
    Query(query): Query<ReauthQuery>,
) -> Response {
    let return_to = query
        .return_to
        .as_deref()
        .and_then(|p| safe_return_path(Some(p)))
        .filter(|p| *p != "/-/reauth" && !p.starts_with("/login"))
        .map_or_else(|| same_origin_return_to(&headers), str::to_string);
    let session = match require_session_with_return(&deps, &headers, Some(&return_to)).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    reauth_html_response(&deps, &session, &return_to, None, StatusCode::OK, started).await
}

/// `POST /-/reauth` form: the password to confirm identity, and where to return.
#[derive(serde::Deserialize)]
pub(crate) struct ReauthForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    return_to: String,
}

/// `POST /-/reauth` — re-authenticate the current session into the sudo window.
pub(crate) async fn reauth(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
    Form(form): Form<ReauthForm>,
) -> Response {
    reauth_inner(deps, headers, started, form)
        .await
        .unwrap_or_else(|resp| *resp)
}

async fn reauth_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    started: Instant,
    form: ReauthForm,
) -> Result<Response, Box<Response>> {
    let session = require_session(&deps, &headers).await?;
    check_csrf(&session, &form.csrf)?;
    let return_to = safe_return_path(Some(&form.return_to))
        .filter(|p| *p != "/-/reauth" && !p.starts_with("/login"))
        .unwrap_or("/")
        .to_string();
    let policy = current_authentication_policy(&deps, &session.email, Some(session.auth.user_id))
        .await
        .map_err(|err| Box::new(internal(err)))?;
    if let Some(response) = authentication_policy_response(
        policy.decide(&SessionAuthentication::Password),
        Some(&return_to),
    ) {
        return Ok(response);
    }
    if !password_login_enabled(&deps).await {
        return Ok(reauth_html_response(
            &deps,
            &session,
            &return_to,
            Some("Password login is disabled on this instance. Confirm with a passkey, email link, or SSO."),
            StatusCode::OK,
            started,
        )
        .await);
    }
    // Rate-limit password re-authentication on both the session account and
    // source IP before Argon2 verification.
    let now = aos_hub_model::clock::now_unix_secs();
    let ip = resolved_client_ip(&headers);
    let email = session.email.trim().to_lowercase();
    for (class, key) in [
        (crate::ratelimit::RateClass::PasswordEmail, email.as_str()),
        (crate::ratelimit::RateClass::PasswordIp, ip.as_str()),
    ] {
        if let crate::ratelimit::RateDecision::Limited { retry_after } =
            deps.ratelimit.check(class, key, now).await
        {
            return Ok(too_many_requests(retry_after));
        }
    }
    // Verify the password against the session's own user (never a different
    // account, even if the email somehow resolves elsewhere).
    let Some((user_id, hash)) = deps
        .db
        .user_for_password(&session.email)
        .await
        .map_err(|err| Box::new(internal(err)))?
    else {
        return Ok(reauth_html_response(
            &deps,
            &session,
            &return_to,
            Some("This account has no password set — confirm with a passkey, email link, or SSO."),
            StatusCode::OK,
            started,
        )
        .await);
    };
    if user_id != session.auth.user_id
        || !aos_hub_model::auth::password::verify_password(&form.password, &hash)
    {
        return Ok(reauth_html_response(
            &deps,
            &session,
            &return_to,
            Some("Incorrect password."),
            StatusCode::OK,
            started,
        )
        .await);
    }
    deps.db
        .elevate_session_with_authentication(&session.secret, &SessionAuthentication::Password)
        .await
        .map_err(|err| Box::new(internal(err)))?;
    Ok(Redirect::to(&return_to).into_response())
}

/// Percent-encode a string for a query component.
pub(super) use crate::web::console_render::urlencode;

/// The request header carrying the deployment-resolved client IP.
///
/// The pre-auth handlers (`login_submit`, `login_password`,
/// `passkey_login_begin`, and the `activate_form`/`activate_submit`
/// surface) rate-limit on the connecting client's IP, but the connecting peer
/// address and the reverse-proxy trust model are *runtime-specific* (a native
/// `ConnectInfo` socket on the hub, a `cf-connecting-ip` header on the Worker)
/// and so are not available to these wasm-clean handlers. Each shell resolves
/// the trusted IP in its own ingress layer and stamps it onto this header; the
/// handlers read it back through `resolved_client_ip`.
///
/// # Security invariant
///
/// This header's value is **shell-controlled, not client-controlled**. Each
/// deployment MUST *overwrite* this header on ingress — inserting the
/// shell-resolved value and replacing any inbound value of the same name —
/// *before* the shared console handlers run.
pub const CLIENT_IP_HEADER: &str = "x-aos-client-ip";

/// The deployment-resolved client IP from the request headers, or `""` when the
/// header is absent.
pub(crate) fn resolved_client_ip(headers: &HeaderMap) -> String {
    headers
        .get(CLIENT_IP_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

/// Extracts one named cookie value across all `Cookie` request headers.
pub(super) fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|cookies| {
            cookies
                .split(';')
                .map(str::trim)
                .find_map(|part| part.strip_prefix(&prefix).map(str::to_string))
        })
}

/// Returns a rate-limit response with a bounded positive retry interval.
pub(super) fn too_many_requests(retry_after: i64) -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, retry_after.max(1).to_string())],
        "rate limit exceeded",
    )
        .into_response()
}

/// Effective session lifetime in seconds from `instance_config`, falling back
/// to [`ABSOLUTE_LIFETIME_SECS`].
pub(super) async fn effective_session_lifetime(deps: &ConsoleDeps) -> i64 {
    match deps.db.instance_config_get("session_lifetime_secs").await {
        Ok(Some(value)) => value
            .parse::<i64>()
            .ok()
            .filter(|secs| *secs > 0)
            .unwrap_or(ABSOLUTE_LIFETIME_SECS),
        _ => ABSOLUTE_LIFETIME_SECS,
    }
}

/// Returns whether the instance permits local password authentication.
pub(super) async fn password_login_enabled(deps: &ConsoleDeps) -> bool {
    match deps.db.instance_config_get("password_login").await {
        Ok(Some(value)) => !matches!(value.as_str(), "off" | "false" | "0"),
        _ => true,
    }
}

fn observed_session_refusal(body: &'static str, constructor: &'static str) -> Response {
    let mut response = (StatusCode::FORBIDDEN, body).into_response();
    aos_hub_db::application_body_observation::produced(
        &mut response,
        body.as_bytes(),
        constructor,
        include_bytes!("session.rs"),
        "actual_refused_session_origin_or_csrf_branch",
    );
    response
}
