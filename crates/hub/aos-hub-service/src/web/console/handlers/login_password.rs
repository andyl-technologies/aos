//! Email-first login, local password authentication, SSO enforcement policy,
//! and same-origin return-path validation.

use anyhow::Context as _;
use aos_hub_db::db::{EnforcedSsoProvider, SessionAuthentication, SignupPolicy};
use aos_hub_model::auth::session::set_cookie_header;
use axum::extract::{Form, Query};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};

use crate::web::account::sign_in::{self, SignIn};
use crate::web::chrome::SessionIndicator;
use crate::web::console::ports::ConsoleDeps;
use crate::web::session::resolve_session_from_headers;
use crate::web::status_pages;

use super::session::{
    RequestStart, auth_html_response, effective_session_lifetime, internal_page,
    password_login_enabled, resolved_client_ip, urlencode,
};

/// The parts of the sign-in page that depend on what was just attempted.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct SignInAttempt<'a> {
    /// Why the attempt did not work.
    pub(super) error: Option<&'a str>,
    /// Destination after signing in; validated again before use.
    pub(super) next: Option<&'a str>,
    /// Whether an email link was asked for explicitly.
    pub(super) email_link: bool,
    /// Address to keep in the form.
    pub(super) email: Option<&'a str>,
}

/// Renders the sign-in page for this Hub's settings.
///
/// The settings only shape the page. A failed lookup falls back to a page that
/// still works, because every sign-in route enforces the settings itself.
pub(super) async fn sign_in_response(
    deps: &ConsoleDeps,
    headers: &HeaderMap,
    attempt: SignInAttempt<'_>,
    started: aos_hub_model::clock::Instant,
) -> Response {
    let options = SignIn {
        error: attempt.error,
        next: safe_return_path(attempt.next),
        password: password_login_enabled(deps).await,
        email_link: attempt.email_link,
        // Someone may depend on this way in, so a failed lookup still offers it.
        sso: deps.db.has_idp_config().await.unwrap_or(true),
        invite_only: matches!(deps.db.signup_policy().await, Ok(SignupPolicy::InviteOnly)),
        email: attempt
            .email
            .map(str::trim)
            .filter(|email| !email.is_empty() && email.len() <= 320),
        session: session_indicator(deps, headers).await,
    };
    auth_html_response(StatusCode::OK, sign_in::page(&options, started))
}

/// Names the account this browser is signed in as, if any.
pub(super) async fn session_indicator(deps: &ConsoleDeps, headers: &HeaderMap) -> SessionIndicator {
    match resolve_session_from_headers(&deps.db, headers).await {
        Ok(Some(resolved)) => SessionIndicator::signed_in(resolved.email),
        _ => SessionIndicator::anonymous(),
    }
}

/// `GET /login` — the sign-in page.
pub(crate) async fn login_form(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
    Query(query): Query<LoginQuery>,
) -> Response {
    let attempt = SignInAttempt {
        next: query.next.as_deref(),
        email_link: query.mode.as_deref() == Some("magic"),
        email: query.email.as_deref(),
        ..SignInAttempt::default()
    };
    sign_in_response(&deps, &headers, attempt, started).await
}

/// Optional query parameters carried through browser authentication.
#[derive(serde::Deserialize, Default)]
pub(crate) struct LoginQuery {
    #[serde(default)]
    next: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    email: Option<String>,
}

/// `POST /login` body: the email to send a magic link to.
#[derive(serde::Deserialize)]
pub(crate) struct LoginForm {
    email: String,
    #[serde(default)]
    next: Option<String>,
    #[serde(default)]
    mode: Option<String>,
}

/// `POST /login` — route to SSO or issue a magic link.
pub(crate) async fn login_submit(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
    Form(form): Form<LoginForm>,
) -> Response {
    login_submit_inner(deps, headers, started, form)
        .await
        .unwrap_or_else(internal_page)
}

async fn login_submit_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    started: aos_hub_model::clock::Instant,
    form: LoginForm,
) -> anyhow::Result<Response> {
    let email = form.email.trim().to_lowercase();
    let next = safe_return_path(form.next.as_deref());
    let magic_mode = form.mode.as_deref() == Some("magic");
    if email.is_empty() || !email.contains('@') {
        let attempt = SignInAttempt {
            error: Some("Enter an email address, such as you@example.com."),
            next,
            email_link: magic_mode,
            email: Some(&email),
        };
        return Ok(sign_in_response(&deps, &headers, attempt, started).await);
    }
    // Rate-limit magic-link issuance on both the target email and the source IP.
    let now = aos_hub_model::clock::now_unix_secs();
    let ip = resolved_client_ip(&headers);
    use crate::ratelimit::RateClass;
    for (class, key) in [
        (RateClass::MagicLinkEmail, email.as_str()),
        (RateClass::MagicLinkIp, ip.as_str()),
    ] {
        if let crate::ratelimit::RateDecision::Limited { retry_after } =
            deps.ratelimit.check(class, key, now).await
        {
            return Ok(status_pages::rate_limited(retry_after));
        }
    }
    let user_id = deps.db.user_by_email(&email).await?;
    let policy = current_authentication_policy(&deps, &email, user_id).await?;
    if let Some(response) =
        authentication_policy_response(policy.decide(&SessionAuthentication::MagicLink), next)
    {
        return Ok(response);
    }

    // Domain capture: offer the org's IdP when one is configured but optional,
    // or redirect immediately when SSO is enforced (unless the caller is a
    // capturing-organization owner recovering via magic link).
    if let Some((org_slug, enforce_sso)) = sso_target(&deps, &email).await? {
        let start = sso_start_path(&org_slug, next);
        if enforce_sso && !policy.capturing_org_owner {
            return Ok(Redirect::to(&start).into_response());
        }
        if !magic_mode {
            return Ok(auth_html_response(
                StatusCode::OK,
                sign_in::organization_offer(
                    &email,
                    &org_slug,
                    next,
                    &session_indicator(&deps, &headers).await,
                    started,
                ),
            ));
        }
    }
    let secret = deps.db.create_magic_link(&email).await?;
    let mut link = format!(
        "{}/auth/magic?token={secret}",
        deps.external_url.trim_end_matches('/'),
    );
    if let Some(next) = next {
        link.push_str("&next=");
        link.push_str(&urlencode(next));
    }
    let brand = crate::web::console_render::effective_brand();
    let content = crate::email::magic_link_email(&brand, &link);
    if let Err(err) = deps.mailer.send_email(&email, &content).await {
        tracing::warn!(error = %format!("{err:#}"), "magic link delivery failed");
    }
    let dev_link = deps.dev.then_some(link.as_str());
    Ok(auth_html_response(
        StatusCode::OK,
        sign_in::link_sent(
            &email,
            next,
            dev_link,
            &session_indicator(&deps, &headers).await,
            started,
        ),
    ))
}

/// `POST /login/password` body: the email and password to authenticate.
#[derive(serde::Deserialize)]
pub(crate) struct PasswordLoginForm {
    email: String,
    password: String,
    #[serde(default)]
    next: Option<String>,
}

/// `POST /login/password` — authenticate an email + password, sign the user in.
pub(crate) async fn login_password(
    deps: ConsoleDeps,
    headers: HeaderMap,
    RequestStart(started): RequestStart,
    Form(form): Form<PasswordLoginForm>,
) -> Response {
    login_password_inner(deps, headers, started, form)
        .await
        .unwrap_or_else(internal_page)
}

async fn login_password_inner(
    deps: ConsoleDeps,
    headers: HeaderMap,
    started: aos_hub_model::clock::Instant,
    form: PasswordLoginForm,
) -> anyhow::Result<Response> {
    let email = form.email.trim().to_lowercase();
    let next = safe_return_path(form.next.as_deref());
    // The single generic failure render, used for every rejection path so the
    // endpoint is not an account-existence oracle.
    let invalid = || {
        let attempt = SignInAttempt {
            error: Some("Invalid email or password."),
            next,
            email: Some(&email),
            ..SignInAttempt::default()
        };
        sign_in_response(&deps, &headers, attempt, started)
    };
    if email.is_empty() || !email.contains('@') || form.password.is_empty() {
        return Ok(invalid().await);
    }
    if !password_login_enabled(&deps).await {
        let attempt = SignInAttempt {
            error: Some("This Hub doesn't accept passwords. Sign in another way."),
            next,
            email: Some(&email),
            ..SignInAttempt::default()
        };
        return Ok(sign_in_response(&deps, &headers, attempt, started).await);
    }
    // Rate-limit on both the target email and the source IP before doing the
    // (deliberately expensive) Argon2 verify, so a spray cannot burn CPU.
    let now = aos_hub_model::clock::now_unix_secs();
    let ip = resolved_client_ip(&headers);
    use crate::ratelimit::RateClass;
    for (class, key) in [
        (RateClass::PasswordEmail, email.as_str()),
        (RateClass::PasswordIp, ip.as_str()),
    ] {
        if let crate::ratelimit::RateDecision::Limited { retry_after } =
            deps.ratelimit.check(class, key, now).await
        {
            return Ok(status_pages::rate_limited(retry_after));
        }
    }
    let Some((user_id, hash)) = deps.db.user_for_password(&email).await? else {
        // Spend an Argon2id verify against a fixed dummy hash so the timing
        // matches an existing account and avoids an account-existence oracle.
        aos_hub_model::auth::password::spend_dummy_verify(&form.password);
        return Ok(invalid().await);
    };
    if !aos_hub_model::auth::password::verify_password(&form.password, &hash) {
        return Ok(invalid().await);
    }
    let policy = current_authentication_policy(&deps, &email, Some(user_id)).await?;
    if let Some(response) =
        authentication_policy_response(policy.decide(&SessionAuthentication::Password), next)
    {
        return Ok(response);
    }
    // A correct password is a re-authentication: the session is sudo-capable.
    let lifetime = effective_session_lifetime(&deps).await;
    let secret = deps
        .db
        .create_session_with_authentication(user_id, lifetime, 1, &SessionAuthentication::Password)
        .await?;
    let cookie = set_cookie_header(&secret, lifetime);
    let target = next.unwrap_or("/");
    Ok(([(header::SET_COOKIE, cookie)], Redirect::to(target)).into_response())
}

// -- SSO enforcement helpers (DB-only, shared with the hub auth flow) --------

pub(super) struct CurrentAuthenticationPolicy {
    pub(super) providers: Vec<EnforcedSsoProvider>,
    pub(super) instance_owner: bool,
    pub(super) capturing_org_owner: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum AuthenticationPolicyDecision<'a> {
    Allowed,
    RequireSso(&'a str),
    IncompatibleProviders,
}

impl CurrentAuthenticationPolicy {
    pub(super) fn decide<'a>(
        &'a self,
        authentication: &SessionAuthentication,
    ) -> AuthenticationPolicyDecision<'a> {
        if self.providers.is_empty() {
            return AuthenticationPolicyDecision::Allowed;
        }
        if self.instance_owner && matches!(authentication, SessionAuthentication::Password) {
            return AuthenticationPolicyDecision::Allowed;
        }
        // Capturing-organization owners retain magic-link recovery when SSO is
        // enforced so a broken IdP cannot lock out the people who can repair it
        // (`Hub.Iam.Signup.owner_can_always_recover`).
        if self.capturing_org_owner && matches!(authentication, SessionAuthentication::MagicLink) {
            return AuthenticationPolicyDecision::Allowed;
        }

        let first = &self.providers[0];
        let one_issuer = self
            .providers
            .iter()
            .all(|provider| provider.issuer == first.issuer);
        if let SessionAuthentication::Oidc(issuer) = authentication
            && one_issuer
            && issuer == &first.issuer
        {
            return AuthenticationPolicyDecision::Allowed;
        }
        if one_issuer {
            AuthenticationPolicyDecision::RequireSso(&first.org_slug)
        } else {
            AuthenticationPolicyDecision::IncompatibleProviders
        }
    }
}

pub(super) async fn current_authentication_policy(
    deps: &ConsoleDeps,
    email: &str,
    user_id: Option<i64>,
) -> anyhow::Result<CurrentAuthenticationPolicy> {
    let providers = deps.db.enforced_sso_providers(email, user_id).await?;
    let instance_owner = match user_id {
        Some(user_id) => deps.db.user_is_instance_owner(user_id).await?,
        None => false,
    };
    let capturing_org_owner = match user_id {
        Some(user_id) if !providers.is_empty() => {
            let org_ids: Vec<i64> = providers.iter().map(|provider| provider.org_id).collect();
            deps.db.user_owns_all_orgs(user_id, &org_ids).await?
        }
        _ => false,
    };

    Ok(CurrentAuthenticationPolicy {
        providers,
        instance_owner,
        capturing_org_owner,
    })
}

pub(super) fn authentication_policy_response(
    decision: AuthenticationPolicyDecision<'_>,
    next: Option<&str>,
) -> Option<Response> {
    match decision {
        AuthenticationPolicyDecision::Allowed => None,
        AuthenticationPolicyDecision::RequireSso(org_slug) => {
            Some(Redirect::to(&sso_start_path(org_slug, next)).into_response())
        }
        AuthenticationPolicyDecision::IncompatibleProviders => Some(status_pages::forbidden(
            "This account can't sign in",
            "It belongs to organizations with incompatible sign-in policies: each requires \
                 its own provider, and no single sign-in satisfies them all. Ask an administrator \
                 of one of the organizations to change its policy or remove this account.",
            &SessionIndicator::anonymous(),
        )),
    }
}

/// Resolve the org whose **verified** domain captures `email`, together with
/// whether that org has an OIDC IdP configured and enforces SSO.
async fn sso_target(deps: &ConsoleDeps, email: &str) -> anyhow::Result<Option<(String, bool)>> {
    let Some(domain) = email
        .rsplit_once('@')
        .map(|(_, domain)| domain.to_lowercase())
    else {
        return Ok(None);
    };
    let Some(org_id) = deps.db.org_for_domain(&domain).await? else {
        return Ok(None);
    };
    let Some(config) = deps.db.idp_config(org_id).await? else {
        return Ok(None);
    };
    let org = deps
        .db
        .org_by_id(org_id)
        .await?
        .context("captured-domain organization disappeared")?;
    Ok(Some((org.slug, config.enforce_sso)))
}

/// The OIDC start path that redirects a browser into an org's IdP login.
pub(super) fn sso_start_path(org_slug: &str, next: Option<&str>) -> String {
    let mut path = format!("/auth/oidc/start?org={}", urlencode(org_slug));
    if let Some(next) = safe_return_path(next) {
        path.push_str("&next=");
        path.push_str(&urlencode(next));
    }
    path
}

/// Accept only an absolute path on this origin as a post-authentication target.
pub(crate) fn safe_return_path(next: Option<&str>) -> Option<&str> {
    next.map(str::trim).filter(|path| {
        path.len() <= 2_048
            && path.starts_with('/')
            && !path.starts_with("//")
            && !path.contains('\\')
            && !path.chars().any(char::is_control)
    })
}
