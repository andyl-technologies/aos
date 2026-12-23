//! Approving command-line sign-ins at `/activate` (RFC 8628 device grants).
//!
//! The Hub cannot tell which computer started a request, so the page asks the
//! signed-in person to compare the code and shows exactly what approving would
//! grant. Approval clamps the grant again to the approver's current access.

use aos_hub_model::auth::permission_from_str;
use aos_hub_model::clock::Instant;
use aos_hub_model::domain::iam;
use axum::extract::{Form, Query};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};

use crate::web::account::device::{self, INVALID_CODE, Request, normalize_code};
use crate::web::console::ports::ConsoleDeps;
use crate::web::status_pages;

use super::session::{
    RequestStart, Session, auth_html_response, check_csrf, internal_page, require_session,
    require_session_with_return, resolved_client_ip, urlencode,
};

/// `GET /activate?user_code=` query.
///
/// Only closed `status` tokens map to fixed copy; other query text never
/// reaches the page, apart from the code itself in its own field.
#[derive(Default, serde::Deserialize)]
pub(crate) struct ActivateQuery {
    #[serde(default)]
    user_code: Option<String>,
    #[serde(default)]
    status: Option<String>,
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
            Some(status_pages::rate_limited(retry_after))
        }
        crate::ratelimit::RateDecision::Allowed => None,
    }
}

/// `GET /activate` — asks for a code, then for a decision.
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
    let user_code = normalize_code(query.user_code.as_deref().unwrap_or_default());
    let return_to = if user_code.is_empty() {
        "/activate".to_string()
    } else {
        format!("/activate?user_code={}", urlencode(&user_code))
    };
    let session = require_session_with_return(&deps, &headers, Some(&return_to)).await?;
    if let Some(resp) = activate_rate_limited(&deps, &session, &headers).await {
        return Ok(resp);
    }

    let page = if user_code.is_empty() {
        let email = &session.email;
        match query.status.as_deref() {
            Some("approved") => device::approved(email, started),
            Some("denied") => device::denied(email, started),
            Some("invalid") => device::enter_code(email, "", Some(INVALID_CODE), started),
            _ => device::enter_code(email, "", None, started),
        }
    } else {
        review_page(&deps, &session, &user_code, started)
            .await
            .map_err(|err| Box::new(internal_page(err)))?
    };
    Ok(auth_html_response(StatusCode::OK, page))
}

/// Renders a pending request, or the code form when there is none.
async fn review_page(
    deps: &ConsoleDeps,
    session: &Session,
    user_code: &str,
    started: Instant,
) -> anyhow::Result<String> {
    let Some((scope, requested)) = deps.db.pending_device_request(user_code).await? else {
        return Ok(device::enter_code(
            &session.email,
            user_code,
            Some(INVALID_CODE),
            started,
        ));
    };

    // Approval applies this same rule. A scope that no longer exists has no
    // context and grants nothing.
    let context = deps.db.authorization_context(&scope).await?;
    let grants = session.grants(&deps.db).await?;
    let (granted, withheld): (Vec<String>, Vec<String>) =
        requested
            .into_iter()
            .partition(|verb| match (&context, permission_from_str(verb)) {
                (Some(context), Some(permission)) => iam::allow(&grants, permission, context),
                _ => false,
            });

    let path = if scope == "instance" {
        None
    } else {
        let path = deps.db.authorization_scope_display_path(&scope).await?;
        Some(path.unwrap_or_else(|| "Something that was deleted".to_string()))
    };
    Ok(device::review(
        &session.email,
        &session.csrf(),
        &Request {
            user_code,
            scope: path.as_deref(),
            granted: &granted,
            withheld: &withheld,
        },
        started,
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
    let failed = |err| Box::new(internal_page(err));
    let session = require_session(&deps, &headers).await?;
    if let Some(resp) = activate_rate_limited(&deps, &session, &headers).await {
        return Ok(resp);
    }
    check_csrf(&session, &form.csrf)?;

    let user_code = normalize_code(&form.user_code);
    let status = match form.decision.as_str() {
        "approve" => {
            let grants = session.grants(&deps.db).await.map_err(failed)?;
            let approved = deps
                .db
                .approve_device(&user_code, session.principal(), &grants)
                .await
                .map_err(failed)?;
            if approved { "approved" } else { "invalid" }
        }
        "deny" => {
            deps.db.deny_device(&user_code).await.map_err(failed)?;
            "denied"
        }
        _ => {
            return Ok(status_pages::bad_request(
                "Choose whether to approve",
                "The form was incomplete, so nothing was approved. Go back and choose Approve or Deny.",
            ));
        }
    };
    Ok(Redirect::to(&format!("/activate?status={status}")).into_response())
}
