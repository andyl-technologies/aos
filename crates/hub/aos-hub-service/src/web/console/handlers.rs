//! Shared authentication, account-security, and browser-app shell handlers.
//!
//! These transport-neutral `axum` handlers own login, OIDC, device approval,
//! account security, browser-session token exchange, and the authenticated
//! application shell. Resource management is intentionally absent: the
//! browser uses the same generated Connect methods and reviewed plans as the
//! CLI.
//!
//! Submodules divide the surface by ceremony:
//!
//! - [`session`] — cookie resolution, CSRF verification, sudo re-authentication,
//!   browser bearer exchange, and the authenticated shell.
//! - [`oauth`] — RFC 8628 device authorization, token exchange, and revocation.
//! - [`login_password`] — email-first login, local password verification, and
//!   SSO enforcement policy.
//! - [`oidc`] — per-org OIDC authorization-code + PKCE start and callback.
//! - [`magic_logout`] — magic-link consumption and CSRF-protected logout.
//! - [`account`] — account profile, password updates, and session revocation.
//! - [`passkeys`] — WebAuthn enrollment, removal, and passwordless sign-in.
//! - [`invitations`] — device-code approval and organization invitation handoff.

mod account;
mod invitations;
mod login_password;
mod magic_logout;
mod oauth;
mod oidc;
mod passkeys;
pub(in crate::web::console) mod session;

pub(crate) use account::{account, account_revoke_all_sessions, account_set_password};
pub(crate) use invitations::{
    accept_invitation, activate_form, activate_submit, invitation_acceptance,
};
pub(crate) use login_password::{login_form, login_password, login_submit};
pub(crate) use magic_logout::{logout, logout_form, magic_consume};
pub(crate) use oauth::{device_authorization, oauth_revoke, oauth_token};
pub(crate) use oidc::{login_sso, oidc_callback, oidc_start};
pub(crate) use passkeys::{
    passkey_login_begin, passkey_login_finish, passkeys, passkeys_begin, passkeys_finish,
    passkeys_remove,
};
pub use session::CLIENT_IP_HEADER;
pub(crate) use session::{
    RequestStart, reauth, reauth_form, resolved_client_ip, session_token,
};

#[cfg(all(test, not(target_arch = "wasm32")))]
use login_password::LoginQuery;
#[cfg(all(test, not(target_arch = "wasm32")))]
use passkeys::PasskeyBeginForm;
#[cfg(all(test, not(target_arch = "wasm32")))]
use session::{ReauthQuery, require_session};

#[cfg(all(test, not(target_arch = "wasm32")))]
use crate::web::console::ports::ConsoleDeps;
#[cfg(all(test, not(target_arch = "wasm32")))]
use crate::web::csrf::mint_csrf_token;
#[cfg(all(test, not(target_arch = "wasm32")))]
use aos_hub_db::db::Database;
#[cfg(all(test, not(target_arch = "wasm32")))]
use aos_hub_model::auth::session::COOKIE_NAME;
#[cfg(all(test, not(target_arch = "wasm32")))]
use aos_hub_model::clock::Instant;
#[cfg(all(test, not(target_arch = "wasm32")))]
use aos_hub_model::domain::{Principal, Role};
#[cfg(all(test, not(target_arch = "wasm32")))]
use axum::extract::{Form, Query};
#[cfg(all(test, not(target_arch = "wasm32")))]
use axum::http::{HeaderMap, StatusCode, header};

#[cfg(all(test, not(target_arch = "wasm32")))]
mod authentication_tests;

#[cfg(test)]
mod tests {
    use aos_hub_db::db::{EnforcedSsoProvider, SessionAuth as DbSession, SessionAuthentication};
    use axum::http::{HeaderMap, HeaderValue, StatusCode, header};

    use crate::web::csrf::mint_csrf_token;

    use super::invitations::{clear_invitation_handoff_cookie, invitation_handoff_cookie};
    use super::login_password::{
        AuthenticationPolicyDecision, CurrentAuthenticationPolicy, safe_return_path, sso_start_path,
    };
    use super::oidc::{allows_oidc_session_transition, oidc_browser_binding_cookie};
    use super::session::{
        CLIENT_IP_HEADER, Session, check_csrf, cookie_value, html_attribute,
        request_has_exact_origin, resolved_client_ip, same_origin_return_to,
    };

    fn test_session(secret: &str) -> Session {
        Session {
            secret: secret.to_string(),
            auth: DbSession {
                user_id: 42,
                owner_incarnation: "inc-42".to_string(),
                session_id_hash: "hash-42".to_string(),
                expires_at: 2_000_000_000,
                auth_level: 1,
                last_authenticated_at: 1_999_999_900,
                reauthentication_generation: 1,
                authentication: SessionAuthentication::Password,
            },
            email: "user@example.test".to_string(),
        }
    }

    #[test]
    fn return_paths_are_same_origin_and_bounded() {
        assert_eq!(safe_return_path(Some(" /settings ")), Some("/settings"));
        assert_eq!(
            safe_return_path(Some("/-/org/acme?tab=members")),
            Some("/-/org/acme?tab=members")
        );
        assert!(safe_return_path(Some("//other.example/path")).is_none());
        assert!(safe_return_path(Some("https://other.example/path")).is_none());
        assert!(safe_return_path(Some("/foo\\bar")).is_none());
        assert!(safe_return_path(Some("/foo\r\nbar")).is_none());
        assert!(safe_return_path(Some("/foo\0bar")).is_none());
        assert!(safe_return_path(Some("relative/path")).is_none());
        assert!(safe_return_path(Some("")).is_none());
        assert!(safe_return_path(Some(&format!("/{}", "a".repeat(2_048)))).is_none());
        assert_eq!(
            safe_return_path(Some(&format!("/{}", "a".repeat(2_047)))).map(str::len),
            Some(2_048)
        );
    }

    #[test]
    fn sso_start_path_encodes_org_and_drops_unsafe_next() {
        assert_eq!(
            sso_start_path("acme", Some("/-/org/acme")),
            "/auth/oidc/start?org=acme&next=%2F-%2Forg%2Facme"
        );
        assert_eq!(
            sso_start_path("acme", Some("//evil.example/phish")),
            "/auth/oidc/start?org=acme"
        );
    }

    #[test]
    fn same_origin_return_to_strips_origin_and_avoids_auth_loops() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::REFERER,
            HeaderValue::from_static("https://hub.example.test/-/account/passkeys?ok=1"),
        );
        assert_eq!(same_origin_return_to(&headers), "/-/account/passkeys?ok=1");

        headers.insert(
            header::REFERER,
            HeaderValue::from_static("//evil.example/x"),
        );
        assert_eq!(same_origin_return_to(&headers), "/");

        headers.insert(
            header::REFERER,
            HeaderValue::from_static("https://hub.example.test/-/reauth"),
        );
        assert_eq!(same_origin_return_to(&headers), "/");

        headers.insert(
            header::REFERER,
            HeaderValue::from_static("https://hub.example.test/login?next=/"),
        );
        assert_eq!(same_origin_return_to(&headers), "/");

        assert_eq!(same_origin_return_to(&HeaderMap::new()), "/");
    }

    #[test]
    fn exact_origin_check_rejects_mismatched_schemes_hosts_ports_paths_and_userinfo() {
        let check = |origin: Option<&str>, external: &str| {
            let mut headers = HeaderMap::new();
            if let Some(origin) = origin {
                headers.insert(header::ORIGIN, HeaderValue::from_str(origin).unwrap());
            }
            request_has_exact_origin(&headers, external)
        };

        assert!(check(
            Some("https://hub.example.test"),
            "https://hub.example.test"
        ));
        assert!(check(
            Some("https://hub.example.test:443"),
            "https://hub.example.test"
        ));
        assert!(check(
            Some("https://hub.example.test"),
            "https://hub.example.test/prefix"
        ));
        assert!(!check(None, "https://hub.example.test"));
        assert!(!check(
            Some("http://hub.example.test"),
            "https://hub.example.test"
        ));
        assert!(!check(
            Some("https://hub.example.test.evil.test"),
            "https://hub.example.test"
        ));
        assert!(!check(
            Some("https://hub.example.test:8443"),
            "https://hub.example.test"
        ));
        assert!(!check(
            Some("https://user@hub.example.test"),
            "https://hub.example.test"
        ));
        assert!(!check(
            Some("https://hub.example.test/path"),
            "https://hub.example.test"
        ));
        assert!(!check(
            Some("https://hub.example.test?a=1"),
            "https://hub.example.test"
        ));
        assert!(!check(
            Some("https://hub.example.test#frag"),
            "https://hub.example.test"
        ));
        assert!(!check(Some("null"), "https://hub.example.test"));
    }

    #[test]
    fn csrf_verification_binds_to_exact_session_secret() {
        let session = test_session("session-secret-a");
        let valid = mint_csrf_token("session-secret-a");
        let other = mint_csrf_token("session-secret-b");

        assert!(check_csrf(&session, &valid).is_ok());

        let missing = check_csrf(&session, "").unwrap_err();
        assert_eq!(missing.status(), StatusCode::FORBIDDEN);

        let wrong_session = check_csrf(&session, &other).unwrap_err();
        assert_eq!(wrong_session.status(), StatusCode::FORBIDDEN);

        let control_chars = check_csrf(&session, "bad\r\ntoken").unwrap_err();
        assert_eq!(control_chars.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn cookie_value_matches_exact_cookie_name() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("foo_bar=wrong; foo=right; empty="),
        );

        assert_eq!(cookie_value(&headers, "foo").as_deref(), Some("right"));
        assert_eq!(cookie_value(&headers, "foo_bar").as_deref(), Some("wrong"));
        assert_eq!(cookie_value(&headers, "empty").as_deref(), Some(""));
        assert!(cookie_value(&headers, "missing").is_none());
        assert!(cookie_value(&HeaderMap::new(), "foo").is_none());
    }

    #[test]
    fn invitation_handoff_cookies_keep_host_prefix_invariants() {
        let set = invitation_handoff_cookie("inv_secret_123");
        assert!(set.starts_with("__Host-aos_invitation=inv_secret_123;"));
        assert!(set.contains(" Secure;"));
        assert!(set.contains(" HttpOnly;"));
        assert!(set.contains(" SameSite=Lax;"));
        assert!(set.contains(" Path=/;"));
        assert!(!set.contains("Domain="));

        let clear = clear_invitation_handoff_cookie();
        assert!(clear.starts_with("__Host-aos_invitation=;"));
        assert!(clear.contains(" Max-Age=0"));
        assert!(!clear.contains("Domain="));
    }

    #[test]
    fn authentication_policy_enforces_sso_and_preserves_owner_password_break_glass() {
        let open = CurrentAuthenticationPolicy {
            providers: Vec::new(),
            instance_owner: false,
            capturing_org_owner: false,
        };
        assert_eq!(
            open.decide(&SessionAuthentication::Password),
            AuthenticationPolicyDecision::Allowed
        );

        let single_sso = CurrentAuthenticationPolicy {
            providers: vec![EnforcedSsoProvider {
                org_id: 1,
                org_slug: "acme".to_string(),
                issuer: "https://idp.acme.test".to_string(),
            }],
            instance_owner: false,
            capturing_org_owner: false,
        };
        assert_eq!(
            single_sso.decide(&SessionAuthentication::Oidc(
                "https://idp.acme.test".to_string()
            )),
            AuthenticationPolicyDecision::Allowed
        );
        assert_eq!(
            single_sso.decide(&SessionAuthentication::Oidc(
                "https://idp.other.test".to_string()
            )),
            AuthenticationPolicyDecision::RequireSso("acme")
        );
        assert_eq!(
            single_sso.decide(&SessionAuthentication::Password),
            AuthenticationPolicyDecision::RequireSso("acme")
        );
        assert_eq!(
            single_sso.decide(&SessionAuthentication::MagicLink),
            AuthenticationPolicyDecision::RequireSso("acme")
        );
        assert_eq!(
            single_sso.decide(&SessionAuthentication::Passkey),
            AuthenticationPolicyDecision::RequireSso("acme")
        );

        // Capturing-org owners keep magic-link recovery (`iam-signup/capturing-owner-keeps-magic-link`),
        // while password and passkey remain refused under enforced SSO.
        let capturing_owner = CurrentAuthenticationPolicy {
            providers: single_sso.providers.clone(),
            instance_owner: false,
            capturing_org_owner: true,
        };
        assert_eq!(
            capturing_owner.decide(&SessionAuthentication::MagicLink),
            AuthenticationPolicyDecision::Allowed
        );
        assert_eq!(
            capturing_owner.decide(&SessionAuthentication::Password),
            AuthenticationPolicyDecision::RequireSso("acme")
        );
        assert_eq!(
            capturing_owner.decide(&SessionAuthentication::Passkey),
            AuthenticationPolicyDecision::RequireSso("acme")
        );

        let owner_break_glass = CurrentAuthenticationPolicy {
            providers: vec![
                EnforcedSsoProvider {
                    org_id: 1,
                    org_slug: "acme".to_string(),
                    issuer: "https://idp.acme.test".to_string(),
                },
                EnforcedSsoProvider {
                    org_id: 2,
                    org_slug: "beta".to_string(),
                    issuer: "https://idp.beta.test".to_string(),
                },
            ],
            instance_owner: true,
            capturing_org_owner: false,
        };
        assert_eq!(
            owner_break_glass.decide(&SessionAuthentication::Password),
            AuthenticationPolicyDecision::Allowed
        );
        assert_eq!(
            owner_break_glass.decide(&SessionAuthentication::MagicLink),
            AuthenticationPolicyDecision::IncompatibleProviders
        );

        let incompatible = CurrentAuthenticationPolicy {
            providers: owner_break_glass.providers,
            instance_owner: false,
            capturing_org_owner: false,
        };
        assert_eq!(
            incompatible.decide(&SessionAuthentication::Password),
            AuthenticationPolicyDecision::IncompatibleProviders
        );
    }

    #[test]
    fn resolved_client_ip_fails_closed_to_empty_bucket_when_absent() {
        assert_eq!(resolved_client_ip(&HeaderMap::new()), "");

        let mut headers = HeaderMap::new();
        headers.insert(CLIENT_IP_HEADER, HeaderValue::from_static("203.0.113.7"));
        assert_eq!(resolved_client_ip(&headers), "203.0.113.7");
    }

    #[test]
    fn html_attribute_escapes_markup_delimiters() {
        assert_eq!(
            html_attribute("A & \"B\" <script>"),
            "A &amp; &quot;B&quot; &lt;script&gt;"
        );
    }

    #[test]
    fn oidc_flow_cookies_are_independent_and_host_only() {
        let first_state = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let second_state = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";
        let first_name = crate::auth::oidc::browser_binding_cookie_name(first_state).unwrap();
        let second_name = crate::auth::oidc::browser_binding_cookie_name(second_state).unwrap();
        let first = oidc_browser_binding_cookie(&first_name, "first-proof");

        assert_ne!(first_name, second_name);
        assert!(first.starts_with(&format!("__Host-aos_oidc_{first_state}=first-proof;")));
        assert!(first.contains(" Secure;"));
        assert!(first.contains(" HttpOnly;"));
        assert!(first.contains(" SameSite=Lax;"));
        assert!(first.contains(" Path=/;"));
        assert!(!first.contains("Domain="));

        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{first_name}=one; {second_name}=two")).unwrap(),
        );
        assert_eq!(cookie_value(&headers, &first_name).as_deref(), Some("one"));
        assert_eq!(cookie_value(&headers, &second_name).as_deref(), Some("two"));
        assert!(crate::auth::oidc::browser_binding_cookie_name("not a state").is_err());
    }

    #[test]
    fn oidc_login_does_not_replace_another_users_session() {
        assert!(allows_oidc_session_transition(None, 7));
        assert!(allows_oidc_session_transition(Some(7), 7));
        assert!(!allows_oidc_session_transition(Some(8), 7));
    }

    #[test]
    fn cookie_value_scans_multiple_http2_cookie_headers() {
        let mut headers = HeaderMap::new();
        headers.append(header::COOKIE, "first=alpha".parse().unwrap());
        headers.append(header::COOKIE, "second=beta".parse().unwrap());
        assert_eq!(cookie_value(&headers, "first").as_deref(), Some("alpha"));
        assert_eq!(cookie_value(&headers, "second").as_deref(), Some("beta"));
    }

    #[test]
    fn safe_return_path_rejects_backslashes_control_chars_and_overlong_paths() {
        assert_eq!(safe_return_path(Some("/-/account")), Some("/-/account"));
        assert_eq!(safe_return_path(Some("/\\evil.example")), None);
        assert_eq!(safe_return_path(Some("/foo\r\nbar")), None);
        let overlong = format!("/{}", "a".repeat(2050));
        assert_eq!(safe_return_path(Some(&overlong)), None);

        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("hub.example"));
        headers.insert(
            header::REFERER,
            HeaderValue::from_static("https://hub.example/\\evil.example"),
        );
        assert_eq!(same_origin_return_to(&headers), "/");
    }
}
