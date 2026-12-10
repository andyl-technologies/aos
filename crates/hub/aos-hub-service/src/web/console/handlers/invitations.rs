//! RFC 8628 device activation approval and organization invitation acceptance handlers.

use aos_hub_model::clock::Instant;
use axum::extract::{Form, Path, Query};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};

use crate::web::console::ports::ConsoleDeps;
use crate::web::console_render as console;

use super::session::{
    DEFAULT_HTML_CSP, RequestStart, Session, auth_html_response, check_csrf, cookie_value,
    internal, require_session, require_session_with_return, resolved_client_ip, too_many_requests,
    urlencode,
};

/// `GET /activate?user_code=` query.
///
/// Only closed `status` tokens map to fixed confirmation/error copy; arbitrary
/// query text is never reflected onto the page.
#[derive(Default, serde::Deserialize)]
pub(crate) struct ActivateQuery {
    user_code: Option<String>,
    #[serde(default)]
    status: Option<String>,
}

fn activate_status_message(status: Option<&str>) -> Option<&'static str> {
    match status {
        Some("approved") => Some("Approved. Return to your terminal — the CLI will continue."),
        Some("denied") => Some("Denied."),
        Some("invalid") => Some("That code is unknown, already resolved, or expired."),
        _ => None,
    }
}

fn is_valid_org_slug_segment(slug: &str) -> bool {
    !slug.is_empty()
        && slug != "."
        && slug != ".."
        && !slug.contains(['/', '\\'])
        && !slug.chars().any(char::is_control)
}

/// Rate-limit a device-activation request for the signed-in `session`.
async fn activate_rate_limited(
    deps: &ConsoleDeps,
    session: &Session,
    headers: &HeaderMap,
) -> Option<Response> {
    let ip = resolved_client_ip(headers);
    let key = format!("{}|{ip}", session.auth.user_id);
    match deps
        .ratelimit
        .check(
            crate::ratelimit::RateClass::DeviceActivate,
            &key,
            aos_hub_model::clock::now_unix_secs(),
        )
        .await
    {
        crate::ratelimit::RateDecision::Limited { retry_after } => {
            Some(too_many_requests(retry_after))
        }
        crate::ratelimit::RateDecision::Allowed => None,
    }
}

/// `GET /activate` — the device-approval page.
pub(crate) async fn activate_form(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
    Query(query): Query<ActivateQuery>,
) -> Response {
    activate_form_inner(deps, headers, started, query)
        .await
        .unwrap_or_else(|resp| *resp)
}

async fn activate_form_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    started: Instant,
    query: ActivateQuery,
) -> Result<Response, Box<Response>> {
    let user_code = query
        .user_code
        .as_deref()
        .map(str::trim)
        .unwrap_or_default()
        .to_string();
    let return_to = if user_code.is_empty() {
        "/activate".to_string()
    } else {
        format!("/activate?user_code={}", urlencode(&user_code))
    };
    let session = require_session_with_return(&deps, &headers, Some(&return_to)).await?;
    if let Some(resp) = activate_rate_limited(&deps, &session, &headers).await {
        return Ok(resp);
    }
    let request = if user_code.is_empty() {
        None
    } else if let Some((scope, permissions)) = deps
        .db
        .pending_device_request(&user_code)
        .await
        .map_err(|err| Box::new(internal(err)))?
    {
        let display = deps
            .db
            .authorization_scope_display_path(&scope)
            .await
            .map_err(|err| Box::new(internal(err)))?
            .unwrap_or(scope);
        Some((display, permissions))
    } else {
        None
    };
    let message = activate_status_message(query.status.as_deref()).or_else(|| {
        (!user_code.is_empty() && request.is_none())
            .then_some("That code is unknown, already resolved, or expired.")
    });
    let request_ref = request.as_ref().map(|(s, p)| (s.as_str(), p.as_slice()));
    Ok(auth_html_response(
        StatusCode::OK,
        console::activate_page(
            &session.email,
            &session.csrf(),
            &user_code,
            request_ref,
            message,
            started,
        ),
    ))
}

/// `POST /activate` form: the user code and the approve/deny decision.
#[derive(serde::Deserialize)]
pub(crate) struct ActivateForm {
    #[serde(default)]
    csrf: String,
    user_code: String,
    decision: String,
}

/// `POST /activate` — approve or deny a device grant.
pub(crate) async fn activate_submit(
    deps: ConsoleDeps,
    headers: HeaderMap,
    Form(form): Form<ActivateForm>,
) -> Response {
    activate_submit_inner(deps, headers, form)
        .await
        .unwrap_or_else(|resp| *resp)
}

async fn activate_submit_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    form: ActivateForm,
) -> Result<Response, Box<Response>> {
    let session = require_session(&deps, &headers).await?;
    if let Some(resp) = activate_rate_limited(&deps, &session, &headers).await {
        return Ok(resp);
    }
    check_csrf(&session, &form.csrf)?;
    let status = match form.decision.as_str() {
        "approve" => {
            let grants = session
                .grants(&deps.db)
                .await
                .map_err(|err| Box::new(internal(err)))?;
            if deps
                .db
                .approve_device(&form.user_code, session.principal(), &grants)
                .await
                .map_err(|err| Box::new(internal(err)))?
            {
                "approved"
            } else {
                "invalid"
            }
        }
        "deny" => {
            deps.db
                .deny_device(&form.user_code)
                .await
                .map_err(|err| Box::new(internal(err)))?;
            "denied"
        }
        _ => {
            return Ok(
                (StatusCode::BAD_REQUEST, "decision must be approve or deny").into_response(),
            );
        }
    };
    Ok(Redirect::to(&format!("/activate?status={status}")).into_response())
}

/// Query carried by a one-time invitation link.
#[derive(serde::Deserialize)]
pub(crate) struct InvitationAcceptQuery {
    #[serde(default)]
    token: Option<String>,
}

/// CSRF-protected invitation acceptance form.
#[derive(serde::Deserialize)]
pub(crate) struct InvitationAcceptForm {
    #[serde(default)]
    csrf: String,
}

pub(super) const INVITATION_HANDOFF_COOKIE: &str = "__Host-aos_invitation";
const INVITATION_HANDOFF_TTL_SECS: i64 = 30 * 60;

pub(super) fn invitation_handoff_cookie(secret: &str) -> String {
    format!(
        "{INVITATION_HANDOFF_COOKIE}={secret}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={INVITATION_HANDOFF_TTL_SECS}"
    )
}

pub(super) fn clear_invitation_handoff_cookie() -> String {
    format!("{INVITATION_HANDOFF_COOKIE}=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
}

fn sensitive_browser_response(mut response: Response, set_cookie: Option<&str>) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(DEFAULT_HTML_CSP),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if let Some(cookie) = set_cookie {
        let Ok(value) = HeaderValue::from_str(cookie) else {
            return internal(anyhow::anyhow!("invalid Set-Cookie header value"));
        };
        headers.append(header::SET_COOKIE, value);
    }
    response
}

/// Exchanges an invitation URL secret for an HttpOnly handoff and renders review.
pub(crate) async fn invitation_acceptance(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
    Path(org_slug): Path<String>,
    Query(query): Query<InvitationAcceptQuery>,
) -> Response {
    if !is_valid_org_slug_segment(&org_slug) {
        return sensitive_browser_response(
            (StatusCode::BAD_REQUEST, "invalid organization slug").into_response(),
            None,
        );
    }
    let encoded_org = urlencode(&org_slug);
    let clean_path = format!("/-/org/{encoded_org}/invitations/accept");
    if let Some(token) = query.token.as_deref().filter(|token| !token.is_empty()) {
        if !aos_hub_model::auth::token::is_invitation_token(token) {
            return sensitive_browser_response(
                (StatusCode::BAD_REQUEST, "invalid invitation credential").into_response(),
                None,
            );
        }
        return sensitive_browser_response(
            Redirect::to(&clean_path).into_response(),
            Some(&invitation_handoff_cookie(token)),
        );
    }
    let session = match require_session_with_return(&deps, &headers, Some(&clean_path)).await {
        Ok(session) => session,
        Err(response) => return *response,
    };
    if cookie_value(&headers, INVITATION_HANDOFF_COOKIE).is_none() {
        return sensitive_browser_response(
            (
                StatusCode::BAD_REQUEST,
                "invitation handoff is missing or expired",
            )
                .into_response(),
            None,
        );
    }
    sensitive_browser_response(
        Html(console::invitation_acceptance_page(
            &session.email,
            &org_slug,
            &session.csrf(),
            started,
        ))
        .into_response(),
        None,
    )
}

/// Accepts the reviewed invitation through the canonical identity service.
pub(crate) async fn accept_invitation(
    deps: ConsoleDeps,
    headers: HeaderMap,
    Path(org_slug): Path<String>,
    Form(form): Form<InvitationAcceptForm>,
) -> Response {
    accept_invitation_inner(deps, headers, org_slug, form)
        .await
        .unwrap_or_else(|resp| *resp)
}

async fn accept_invitation_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    org_slug: String,
    form: InvitationAcceptForm,
) -> Result<Response, Box<Response>> {
    if !is_valid_org_slug_segment(&org_slug) {
        return Ok(sensitive_browser_response(
            (StatusCode::BAD_REQUEST, "invalid organization slug").into_response(),
            None,
        ));
    }
    let session = require_session(&deps, &headers).await?;
    check_csrf(&session, &form.csrf)?;
    let Some(secret) = cookie_value(&headers, INVITATION_HANDOFF_COOKIE) else {
        return Ok((
            StatusCode::BAD_REQUEST,
            "invitation handoff is missing or expired",
        )
            .into_response());
    };
    let Some(control) = deps.control.as_ref() else {
        return Ok(StatusCode::SERVICE_UNAVAILABLE.into_response());
    };
    let bearer = session
        .api_bearer(&deps)
        .map_err(|err| Box::new(internal(err)))?;
    let encoded_org = urlencode(&org_slug);
    match control
        .accept_invitation(
            Some(&bearer),
            aos_hub_api::AcceptInvitationRequest { org_slug, secret },
        )
        .await
    {
        Ok(_) => Ok(sensitive_browser_response(
            Redirect::to(&format!("/-/org/{encoded_org}")).into_response(),
            Some(&clear_invitation_handoff_cookie()),
        )),
        Err(error) => Ok((StatusCode::BAD_REQUEST, error.to_string()).into_response()),
    }
}
