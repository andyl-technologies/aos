//! WebAuthn passkey enrollment, management, and passwordless sign-in handlers.

use aos_hub_db::db::SessionAuthentication;
use aos_hub_model::auth::session::set_cookie_header;
use aos_hub_model::clock::Instant;
use axum::Json;
use axum::extract::{Form, Query};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;

use crate::web::account::passkeys::{self as pages, MAX_LABEL_CHARS, PasskeyPage};
use crate::web::console::ports::ConsoleDeps;
use crate::web::session::resolve_session_from_headers;

use super::login_password::{
    AuthenticationPolicyDecision, current_authentication_policy, sso_start_path,
};
use super::session::{
    RequestStart, Session, auth_html_response, check_csrf, effective_session_lifetime, internal,
    internal_page, require_session, require_session_with_return, require_sudo, require_sudo_json,
    resolved_client_ip, too_many_requests,
};

/// `GET /-/account/passkeys` query carrying closed confirmation tokens.
#[derive(Default, serde::Deserialize)]
pub(crate) struct PasskeysQuery {
    #[serde(default)]
    status: Option<String>,
}

/// Maps a status token to fixed copy; query text is never shown.
fn passkeys_notice(status: Option<&str>) -> Option<&'static str> {
    match status {
        Some("added") => Some("Passkey added. You can use it the next time you sign in."),
        Some("renamed") => Some("Passkey renamed."),
        Some("removed") => Some("Passkey removed."),
        _ => None,
    }
}

/// `GET /-/account/passkeys` — list the user's passkeys and offer to add one.
pub(crate) async fn passkeys(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
    Query(query): Query<PasskeysQuery>,
) -> Response {
    passkeys_inner(deps, headers, started, query)
        .await
        .unwrap_or_else(|resp| *resp)
}

async fn passkeys_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    started: Instant,
    query: PasskeysQuery,
) -> Result<Response, Box<Response>> {
    let session = require_session_with_return(&deps, &headers, Some("/-/account/passkeys")).await?;
    let notice = passkeys_notice(query.status.as_deref());
    passkeys_response(&deps, &session, StatusCode::OK, notice, None, started).await
}

async fn passkeys_response(
    deps: &ConsoleDeps,
    session: &Session,
    status: StatusCode,
    notice: Option<&str>,
    error: Option<&str>,
    started: Instant,
) -> Result<Response, Box<Response>> {
    let credentials = deps
        .db
        .list_user_credentials(session.auth.user_id)
        .await
        .map_err(|err| Box::new(internal_page(err)))?;
    let policy = current_authentication_policy(deps, &session.email, Some(session.auth.user_id))
        .await
        .map_err(|err| Box::new(internal_page(err)))?;
    let allowed = matches!(
        policy.decide(&SessionAuthentication::Passkey),
        AuthenticationPolicyDecision::Allowed
    );

    let page = pages::page(
        &PasskeyPage {
            email: &session.email,
            csrf: &session.csrf(),
            credentials: &credentials,
            allowed,
            notice,
            error,
        },
        started,
    );
    Ok(auth_html_response(status, page))
}

/// A `POST /-/account/passkeys/rename` body.
#[derive(serde::Deserialize)]
pub(crate) struct PasskeyRenameForm {
    #[serde(default)]
    csrf: String,
    id: i64,
    #[serde(default)]
    label: String,
}

/// `POST /-/account/passkeys/rename` — rename one of the user's passkeys.
///
/// A name is only a reminder for its owner, so this needs no recent sign-in.
pub(crate) async fn passkeys_rename(
    deps: ConsoleDeps,
    headers: HeaderMap,
    Form(form): Form<PasskeyRenameForm>,
) -> Response {
    passkeys_rename_inner(deps, headers, form)
        .await
        .unwrap_or_else(|resp| *resp)
}

async fn passkeys_rename_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    form: PasskeyRenameForm,
) -> Result<Response, Box<Response>> {
    let started = Instant::now();
    let session = require_session(&deps, &headers).await?;
    check_csrf(&session, &form.csrf)?;

    let Some(label) = passkey_label(&form.label) else {
        let error = format!("Enter a name of up to {MAX_LABEL_CHARS} characters.");
        return passkeys_response(
            &deps,
            &session,
            StatusCode::BAD_REQUEST,
            None,
            Some(&error),
            started,
        )
        .await;
    };
    let renamed = deps
        .db
        .rename_webauthn_credential(session.auth.user_id, form.id, label)
        .await
        .map_err(|err| Box::new(internal_page(err)))?;
    if !renamed {
        return passkeys_response(
            &deps,
            &session,
            StatusCode::NOT_FOUND,
            None,
            Some("That passkey was already removed."),
            started,
        )
        .await;
    }
    Ok(Redirect::to("/-/account/passkeys?status=renamed").into_response())
}

/// Accepts a visible, bounded, single-line passkey name.
pub(super) fn passkey_label(label: &str) -> Option<&str> {
    let label = label.trim();
    let acceptable = !label.is_empty()
        && label.chars().count() <= MAX_LABEL_CHARS
        && !label.chars().any(char::is_control);
    acceptable.then_some(label)
}

/// A `POST /-/account/passkeys/remove` body: a CSRF token and the passkey id.
#[derive(serde::Deserialize)]
pub(crate) struct PasskeyRemoveForm {
    #[serde(default)]
    csrf: String,
    id: i64,
}

/// `POST /-/account/passkeys/remove` — delete one of the signed-in user's
/// passkeys, then return to the passkeys page.
pub(crate) async fn passkeys_remove(
    deps: ConsoleDeps,
    headers: HeaderMap,
    Form(form): Form<PasskeyRemoveForm>,
) -> Response {
    passkeys_remove_inner(deps, headers, form)
        .await
        .unwrap_or_else(|resp| *resp)
}

async fn passkeys_remove_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    form: PasskeyRemoveForm,
) -> Result<Response, Box<Response>> {
    let session = require_session(&deps, &headers).await?;
    check_csrf(&session, &form.csrf)?;
    require_sudo(&deps, &session, &headers).await?;
    deps.db
        .delete_webauthn_credential(session.auth.user_id, form.id)
        .await
        .map_err(|err| Box::new(internal_page(err)))?;
    Ok(Redirect::to("/-/account/passkeys?status=removed").into_response())
}

/// A passkey registration `begin` body: a CSRF token.
#[derive(serde::Deserialize)]
pub(crate) struct PasskeyBeginForm {
    #[serde(default)]
    pub(super) csrf: String,
}

/// `POST /-/account/passkeys/begin` — stage a session-bound registration
/// challenge after recent reauthentication (JSON).
pub(crate) async fn passkeys_begin(
    deps: ConsoleDeps,
    headers: HeaderMap,
    Form(form): Form<PasskeyBeginForm>,
) -> Response {
    passkeys_begin_inner(deps, headers, form)
        .await
        .unwrap_or_else(|resp| *resp)
}

async fn passkeys_begin_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    form: PasskeyBeginForm,
) -> Result<Response, Box<Response>> {
    let session = require_session(&deps, &headers).await?;
    check_csrf(&session, &form.csrf)?;
    require_sudo_json(&session, &headers)?;
    let policy = current_authentication_policy(&deps, &session.email, Some(session.auth.user_id))
        .await
        .map_err(|err| Box::new(internal(err)))?;
    if !matches!(
        policy.decide(&SessionAuthentication::Passkey),
        AuthenticationPolicyDecision::Allowed
    ) {
        return Ok((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Your organization requires single sign-on; passkeys cannot be enrolled."
            })),
        )
            .into_response());
    }
    let rp = crate::auth::webauthn::relying_party(&deps.external_url)
        .map_err(|err| Box::new(internal(err)))?;
    let brand = crate::web::console_render::effective_brand();
    let rp_name = if brand.is_empty() { "AOS Hub" } else { &brand };
    let challenge = crate::auth::webauthn::begin_registration(
        &deps.db,
        session.auth.user_id,
        &session.email,
        &rp.id,
        rp_name,
        &session.secret,
        session.auth.reauthentication_generation,
    )
    .await
    .map_err(|err| Box::new(internal(err)))?;
    Ok(Json(challenge).into_response())
}

/// A passkey registration `finish` body, with base64url binary fields.
#[derive(serde::Deserialize)]
pub(crate) struct PasskeyFinishBody {
    csrf: String,
    #[serde(default)]
    label: Option<String>,
    client_data_json: String,
    attestation_object: String,
}

/// `POST /-/account/passkeys/finish` — verify and persist the new credential
/// when the same recently reauthenticated session began the ceremony.
pub(crate) async fn passkeys_finish(
    deps: ConsoleDeps,
    headers: HeaderMap,
    Json(body): Json<PasskeyFinishBody>,
) -> Response {
    passkeys_finish_inner(deps, headers, body)
        .await
        .unwrap_or_else(|resp| *resp)
}

async fn passkeys_finish_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    body: PasskeyFinishBody,
) -> Result<Response, Box<Response>> {
    let session = require_session(&deps, &headers).await?;
    check_csrf(&session, &body.csrf)?;
    require_sudo_json(&session, &headers)?;
    let policy = current_authentication_policy(&deps, &session.email, Some(session.auth.user_id))
        .await
        .map_err(|err| Box::new(internal(err)))?;
    if !matches!(
        policy.decide(&SessionAuthentication::Passkey),
        AuthenticationPolicyDecision::Allowed
    ) {
        return Ok((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Your organization requires single sign-on; passkeys cannot be enrolled."
            })),
        )
            .into_response());
    }
    let rp = crate::auth::webauthn::relying_party(&deps.external_url)
        .map_err(|err| Box::new(internal(err)))?;
    let (Ok(client_data_json), Ok(attestation_object)) = (
        B64URL.decode(&body.client_data_json),
        B64URL.decode(&body.attestation_object),
    ) else {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "malformed base64url fields" })),
        )
            .into_response());
    };
    let response = crate::auth::webauthn::RegistrationResponse {
        client_data_json,
        attestation_object,
    };
    let label = body.label.as_deref().and_then(passkey_label);
    match crate::auth::webauthn::finish_registration(
        &deps.db,
        session.auth.user_id,
        &rp.id,
        &rp.origin,
        &session.secret,
        session.auth.reauthentication_generation,
        &response,
        label,
    )
    .await
    {
        Ok(credential_id) => {
            Ok(Json(serde_json::json!({ "credential_id": credential_id })).into_response())
        }
        Err(err) => {
            tracing::warn!(error = %format!("{err:#}"), "passkey registration rejected");
            Ok((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "The passkey wasn't added. Reload this page and try again." })),
            )
                .into_response())
        }
    }
}

/// A passkey login `finish` body, with base64url binary fields.
#[derive(serde::Deserialize)]
pub(crate) struct PasskeyLoginBody {
    credential_id: String,
    client_data_json: String,
    authenticator_data: String,
    signature: String,
}

/// `POST /auth/passkey/finish` — verify the assertion, sign the user in.
pub(crate) async fn passkey_login_finish(
    deps: ConsoleDeps,
    headers: HeaderMap,
    Json(body): Json<PasskeyLoginBody>,
) -> Response {
    passkey_login_finish_inner(deps, headers, body)
        .await
        .unwrap_or_else(internal)
}

async fn passkey_login_finish_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    body: PasskeyLoginBody,
) -> anyhow::Result<Response> {
    let now = aos_hub_model::clock::now_unix_secs();
    let ip = resolved_client_ip(&headers);
    if let crate::ratelimit::RateDecision::Limited { retry_after } = deps
        .ratelimit
        .check(crate::ratelimit::RateClass::PasswordIp, &ip, now)
        .await
    {
        return Ok(too_many_requests(retry_after));
    }
    let rp = crate::auth::webauthn::relying_party(&deps.external_url)?;
    let (Ok(client_data_json), Ok(authenticator_data), Ok(signature)) = (
        B64URL.decode(&body.client_data_json),
        B64URL.decode(&body.authenticator_data),
        B64URL.decode(&body.signature),
    ) else {
        return Ok((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "malformed base64url fields" })),
        )
            .into_response());
    };
    let response = crate::auth::webauthn::AssertionResponse {
        credential_id: body.credential_id,
        client_data_json,
        authenticator_data,
        signature,
    };
    let verified = match crate::auth::webauthn::verify_assertion(
        &deps.db, &rp.id, &rp.origin, &response,
    )
    .await
    {
        Ok(verified) => verified,
        Err(err) => {
            tracing::warn!(error = %format!("{err:#}"), "passkey assertion rejected");
            return Ok((
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "That passkey didn't work. Try again, or sign in another way." })),
            )
                .into_response());
        }
    };
    let user_id = verified.user_id();
    // Pin re-authentication to the active session's user rather than silently
    // switching accounts if another passkey is presented while signed in.
    if let Some(active_session) = resolve_session_from_headers(&deps.db, &headers).await?
        && active_session.auth.user_id != user_id
    {
        return Ok((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "That passkey belongs to a different account. Sign out first, then use it."
            })),
        )
            .into_response());
    }
    let Some(email) = deps.db.user_email(user_id).await? else {
        return Ok((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "That passkey didn't work. Try again, or sign in another way." })),
        )
            .into_response());
    };
    let policy = current_authentication_policy(&deps, &email, Some(user_id)).await?;
    match policy.decide(&SessionAuthentication::Passkey) {
        AuthenticationPolicyDecision::Allowed => {}
        AuthenticationPolicyDecision::RequireSso(org_slug) => {
            return Ok((
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "redirect": sso_start_path(org_slug, None) })),
            )
                .into_response());
        }
        AuthenticationPolicyDecision::IncompatibleProviders => {
            return Ok((
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "This account belongs to organizations with incompatible sign-in policies. Ask an administrator for help."
                })),
            )
                .into_response());
        }
    }
    let lifetime = effective_session_lifetime(&deps).await;
    let secret = match crate::auth::webauthn::commit_assertion_with_session(
        &deps.db, &verified, lifetime, 1,
    )
    .await
    {
        Ok(secret) => secret,
        Err(err) => {
            tracing::warn!(error = %format!("{err:#}"), "passkey assertion commit rejected");
            return Ok((
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "That passkey didn't work. Try again, or sign in another way." })),
            )
                .into_response());
        }
    };
    let cookie = set_cookie_header(&secret, lifetime);
    Ok((
        [(header::SET_COOKIE, cookie)],
        Json(serde_json::json!({ "ok": true })),
    )
        .into_response())
}

/// `POST /auth/passkey/begin` — stage a usernameless assertion challenge (JSON).
pub(crate) async fn passkey_login_begin(deps: ConsoleDeps, headers: HeaderMap) -> Response {
    passkey_login_begin_inner(deps, headers)
        .await
        .unwrap_or_else(internal)
}

async fn passkey_login_begin_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
) -> anyhow::Result<Response> {
    let now = aos_hub_model::clock::now_unix_secs();
    let ip = resolved_client_ip(&headers);
    if let crate::ratelimit::RateDecision::Limited { retry_after } = deps
        .ratelimit
        .check(crate::ratelimit::RateClass::MagicLinkIp, &ip, now)
        .await
    {
        return Ok(too_many_requests(retry_after));
    }
    let rp = crate::auth::webauthn::relying_party(&deps.external_url)?;
    let allow_credentials =
        if let Some(active) = resolve_session_from_headers(&deps.db, &headers).await? {
            deps.db
                .list_user_credentials(active.auth.user_id)
                .await?
                .into_iter()
                .map(|cred| cred.credential_id)
                .collect()
        } else {
            Vec::new()
        };
    let challenge = crate::auth::webauthn::begin_assertion_with_credentials(
        &deps.db,
        &rp.id,
        allow_credentials,
    )
    .await?;
    Ok(Json(challenge).into_response())
}
