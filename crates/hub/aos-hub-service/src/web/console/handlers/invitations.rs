//! Organization invitation handlers.
//!
//! An invitation link carries a one-time secret. The first visit moves it into
//! a short-lived `HttpOnly` cookie and redirects to a clean address, so the
//! secret stays out of history, logs, and `Referer` headers.

use aos_hub_model::clock::Instant;
use axum::extract::{Form, Path, Query};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};

use crate::web::account::invitation::{self as pages, OpenInvitation};
use crate::web::console::ports::ConsoleDeps;
use crate::web::status_pages;

use super::login_password::session_indicator;
use super::session::{
    DEFAULT_HTML_CSP, RequestStart, Session, check_csrf, cookie_value, internal_page,
    require_session, require_session_with_return, urlencode,
};

fn is_valid_org_slug_segment(slug: &str) -> bool {
    !slug.is_empty()
        && slug != "."
        && slug != ".."
        && !slug.contains(['/', '\\'])
        && !slug.chars().any(char::is_control)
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
            return internal_page(anyhow::anyhow!("invalid Set-Cookie header value"));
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
        return sensitive_browser_response(unknown_address(), None);
    }
    let encoded_org = urlencode(&org_slug);
    let clean_path = format!("/-/org/{encoded_org}/invitations/accept");
    if let Some(token) = query.token.as_deref().filter(|token| !token.is_empty()) {
        if !aos_hub_model::auth::token::is_invitation_token(token) {
            return link_missing(&deps, &headers, started).await;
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
        return link_missing(&deps, &headers, started).await;
    }

    let open = match open_invitations(&deps, &session, &org_slug).await {
        Ok(open) => open,
        Err(err) => return internal_page(err),
    };
    let page = pages::review(&session.email, &org_slug, &session.csrf(), &open, started);
    sensitive_browser_response(Html(page).into_response(), None)
}

/// Lists the invitations to `org_slug` that this account could accept.
///
/// Only invitations for the account's own address are returned, so the page
/// cannot reveal who else was invited.
async fn open_invitations(
    deps: &ConsoleDeps,
    session: &Session,
    org_slug: &str,
) -> anyhow::Result<Vec<OpenInvitation>> {
    let Some(org) = deps.db.org_by_slug(org_slug).await? else {
        return Ok(Vec::new());
    };
    let now = aos_hub_model::clock::now_unix_secs();
    let mut open = Vec::new();
    for invitation in deps.db.list_invitations(org.id).await? {
        let usable = invitation.accepted_at.is_none()
            && invitation.cancelled_at.is_none()
            && invitation.expires_at > now;
        if !usable || !invitation.email.eq_ignore_ascii_case(&session.email) {
            continue;
        }

        let scope = deps
            .db
            .authorization_scope_display_path(&invitation.scope)
            .await?
            .unwrap_or_else(|| org_slug.to_string());
        open.push(OpenInvitation {
            role: invitation.role,
            scope,
            expires_at: invitation.expires_at,
        });
    }
    Ok(open)
}

fn unknown_address() -> Response {
    status_pages::bad_request(
        "This link isn't complete",
        "The address doesn't name an organization. Open the link in your invitation again.",
    )
}

async fn link_missing(deps: &ConsoleDeps, headers: &HeaderMap, started: Instant) -> Response {
    let session = session_indicator(deps, headers).await;
    let page = pages::link_missing(&session, started);
    sensitive_browser_response((StatusCode::BAD_REQUEST, Html(page)).into_response(), None)
}

/// Accepts the reviewed invitation through the canonical identity service.
pub(crate) async fn accept_invitation(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
    Path(org_slug): Path<String>,
    Form(form): Form<InvitationAcceptForm>,
) -> Response {
    accept_invitation_inner(deps, headers, started, org_slug, form)
        .await
        .unwrap_or_else(|resp| *resp)
}

async fn accept_invitation_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    started: Instant,
    org_slug: String,
    form: InvitationAcceptForm,
) -> Result<Response, Box<Response>> {
    if !is_valid_org_slug_segment(&org_slug) {
        return Ok(sensitive_browser_response(unknown_address(), None));
    }
    let session = require_session(&deps, &headers).await?;
    check_csrf(&session, &form.csrf)?;
    let Some(secret) = cookie_value(&headers, INVITATION_HANDOFF_COOKIE) else {
        return Ok(link_missing(&deps, &headers, started).await);
    };
    let Some(control) = deps.control.as_ref() else {
        return Ok(status_pages::unavailable(
            "Invitations can't be accepted right now. Your invitation is still valid.",
        ));
    };
    let bearer = session
        .api_bearer(&deps)
        .map_err(|err| Box::new(internal_page(err)))?;
    let organization = org_slug.clone();
    match control
        .accept_invitation(
            Some(&bearer),
            aos_hub_api::AcceptInvitationRequest { org_slug, secret },
        )
        .await
    {
        Ok(_) => Ok(sensitive_browser_response(
            Redirect::to(&format!("/-/org/{}", urlencode(&organization))).into_response(),
            Some(&clear_invitation_handoff_cookie()),
        )),
        Err(error) => Ok(accept_failure(&session, &organization, error, started)),
    }
}

/// Explains a refused acceptance without saying which check failed.
fn accept_failure(
    session: &Session,
    org_slug: &str,
    error: crate::service::RpcError,
    started: Instant,
) -> Response {
    match error.code() {
        "unavailable" | "resource_exhausted" => status_pages::unavailable(
            "The invitation couldn't be accepted right now. It is still valid.",
        ),
        "internal" | "unimplemented" => {
            internal_page(anyhow::anyhow!("accepting an invitation: {error}"))
        }
        _ => {
            let page = pages::refused(&session.email, org_slug, started);
            sensitive_browser_response((StatusCode::BAD_REQUEST, Html(page)).into_response(), None)
        }
    }
}
