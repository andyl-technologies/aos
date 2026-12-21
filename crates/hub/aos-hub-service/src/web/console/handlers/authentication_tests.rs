//! Real cookie extraction and signed browser bearer lifecycle regressions.

use super::*;
use std::sync::Arc;

use crate::auth::magic::LogMailer;
use crate::coordinator::InMemoryCoordinator;
use crate::ratelimit::CoordinatorRateLimiter;
use crate::web::console::ports::HttpClient;
use aos_hub_model::auth::jwt::JwtKeys;
use aos_hub_model::auth::seal::AesGcmSealer;

struct NoOutboundHttp;

#[async_trait::async_trait]
impl HttpClient for NoOutboundHttp {
    async fn post_form(&self, _: &str, _: &[(String, String)]) -> anyhow::Result<Vec<u8>> {
        anyhow::bail!("unexpected outbound HTTP")
    }

    async fn get(&self, _: &str) -> anyhow::Result<Vec<u8>> {
        anyhow::bail!("unexpected outbound HTTP")
    }
}

async fn fixture() -> (ConsoleDeps, HeaderMap, String) {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let user = db.create_user("browser@example.test", None).await.unwrap();
    db.grant_membership("user", user, "instance", Role::Owner.as_str())
        .await
        .unwrap();
    let secret = db.create_session(user, 3600, 1).await.unwrap();
    let deps = ConsoleDeps {
        db,
        jwt_keys: JwtKeys::from_secret(b"browser-provenance-fixture-key"),
        external_url: "https://hub.example.test".into(),
        dev: false,
        ratelimit: Arc::new(CoordinatorRateLimiter::new(Arc::new(
            InMemoryCoordinator::new(),
        ))),
        mailer: Arc::new(LogMailer),
        sealer: Arc::new(AesGcmSealer::new(&[7; 32]).unwrap()),
        http: Arc::new(NoOutboundHttp),
        control: None,
    };
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        format!("{COOKIE_NAME}={secret}").parse().unwrap(),
    );
    headers.insert(header::ORIGIN, deps.external_url.parse().unwrap());
    headers.insert("x-aos-csrf", mint_csrf_token(&secret).parse().unwrap());
    (deps, headers, secret)
}

#[tokio::test]
async fn genuine_cookie_bridge_pins_live_uuid_and_hash_then_logout_revokes_bearer() {
    let (deps, headers, secret) = fixture().await;
    let response = session_token(deps.clone(), headers.clone()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let token = value["accessToken"].as_str().unwrap();
    let claims = deps.jwt_keys.verify(token).unwrap();
    assert_eq!(
        claims.browser_session_id_hash.as_deref(),
        Some(aos_hub_model::auth::token::sha256_hex(&secret).as_str())
    );
    assert_eq!(
        claims.owner_incarnation,
        deps.db
            .principal_incarnation(Principal::user(claims.owner_id))
            .await
            .unwrap()
    );
    assert!(!serde_json::to_string(&claims).unwrap().contains(&secret));
    assert!(
        deps.db
            .current_authenticated_actor(&claims)
            .await
            .unwrap()
            .is_some()
    );

    // The server-side page bridge shares exactly the authenticated pin source.
    let session = require_session(&deps, &headers).await.unwrap();
    let bearer = session.api_bearer(&deps).unwrap();
    let page_claims = deps
        .jwt_keys
        .verify(bearer.strip_prefix("Bearer ").unwrap())
        .unwrap();
    assert_eq!(page_claims.owner_incarnation, claims.owner_incarnation);
    assert_eq!(
        page_claims.browser_session_id_hash,
        claims.browser_session_id_hash
    );

    deps.db.revoke_session(&secret).await.unwrap();
    assert!(
        deps.db
            .current_authenticated_actor(&claims)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        deps.db
            .current_authenticated_actor(&page_claims)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        session_token(deps, headers).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn browser_exchange_rejects_missing_csrf_and_live_bearer_checks_session_expiry() {
    let (deps, mut headers, secret) = fixture().await;
    headers.remove("x-aos-csrf");
    assert_eq!(
        session_token(deps.clone(), headers.clone()).await.status(),
        StatusCode::FORBIDDEN
    );
    headers.insert("x-aos-csrf", mint_csrf_token(&secret).parse().unwrap());
    let session = require_session(&deps, &headers).await.unwrap();
    let token = deps
        .jwt_keys
        .mint_browser_session(&session.access_auth(), 300)
        .unwrap();
    let claims = deps.jwt_keys.verify(&token).unwrap();
    assert!(
        deps.db
            .current_authenticated_actor(&claims)
            .await
            .unwrap()
            .is_some()
    );

    deps.db
        .fixture_backend()
        .execute(
            "UPDATE sessions SET expires_at = ?2 WHERE id_hash = ?1",
            &[
                aos_hub_db::value::Value::Text(aos_hub_model::auth::token::sha256_hex(&secret)),
                aos_hub_db::value::Value::Int(aos_hub_model::clock::now_unix_secs()),
            ],
        )
        .await
        .unwrap();
    assert!(
        deps.db
            .current_authenticated_actor(&claims)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        session_token(deps, headers).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn deleted_browser_owner_slot_reuse_cannot_revive_retained_session_bearer() {
    let (deps, headers, secret) = fixture().await;
    let session = require_session(&deps, &headers).await.unwrap();
    let token = deps
        .jwt_keys
        .mint_browser_session(&session.access_auth(), 300)
        .unwrap();
    let old = deps.jwt_keys.verify(&token).unwrap();
    deps.db.delete_user(old.owner_id).await.unwrap();
    assert!(
        deps.db
            .current_authenticated_actor(&old)
            .await
            .unwrap()
            .is_none()
    );

    deps.db
        .fixture_backend()
        .execute(
            "DELETE FROM users WHERE id = ?1",
            &[aos_hub_db::value::Value::Int(old.owner_id)],
        )
        .await
        .unwrap();
    let replacement = crate::service::cache_upload_tests::recycled_user::replacement_user(
        &deps.db,
        old.owner_id,
        "replacement@example.test",
    )
    .await;
    assert_eq!(replacement, old.owner_id);
    let current_uuid = deps
        .db
        .principal_incarnation(Principal::user(replacement))
        .await
        .unwrap();
    assert!(current_uuid.is_some());
    assert_ne!(current_uuid, old.owner_incarnation);

    // Even an explicitly restored still-live session with the same hash and
    // numeric owner cannot change the account incarnation in retained claims.
    let now = aos_hub_model::clock::now_unix_secs();
    deps.db.fixture_backend().execute(
        "INSERT INTO sessions (id_hash, user_id, created_at, last_seen_at, expires_at, auth_level, last_authenticated_at)
         VALUES (?1, ?2, ?3, ?3, ?4, 1, ?3)",
        &[
            aos_hub_db::value::Value::Text(aos_hub_model::auth::token::sha256_hex(&secret)),
            aos_hub_db::value::Value::Int(replacement),
            aos_hub_db::value::Value::Int(now),
            aos_hub_db::value::Value::Int(now + 3600),
        ],
    ).await.unwrap();
    assert!(
        deps.db
            .current_authenticated_actor(&old)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn management_app_preserves_return_to_on_unauthenticated_redirect() {
    let (deps, _, _) = fixture().await;
    let uri: axum::http::Uri = "/-/org/acme/registries".parse().unwrap();
    let response = crate::web::console::manage::serve(
        deps,
        axum::http::Method::GET,
        uri,
        HeaderMap::new(),
        axum::body::Bytes::new(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response.headers().get(header::LOCATION).unwrap(),
        "/login?next=%2F-%2Forg%2Facme%2Fregistries"
    );
}

#[tokio::test]
async fn login_form_hides_password_form_when_disabled() {
    let (deps, _, _) = fixture().await;
    deps.db
        .instance_config_set("password_login", "off")
        .await
        .unwrap();
    let response = login_form(
        deps,
        HeaderMap::new(),
        RequestStart(Instant::now()),
        Query(LoginQuery::default()),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = String::from_utf8(
        axum::body::to_bytes(response.into_body(), 128 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!body.contains("action=\"/login/password\""));
    assert!(body.contains("action=\"/login\""));
}

#[tokio::test]
async fn passkeys_begin_outside_sudo_returns_structured_reauth_json() {
    let (deps, mut headers, secret) = fixture().await;
    let stale_auth = aos_hub_model::clock::now_unix_secs() - 3_600;
    deps.db
        .fixture_backend()
        .execute(
            "UPDATE sessions SET last_authenticated_at = ?2 WHERE id_hash = ?1",
            &[
                aos_hub_db::value::Value::Text(aos_hub_model::auth::token::sha256_hex(&secret)),
                aos_hub_db::value::Value::Int(stale_auth),
            ],
        )
        .await
        .unwrap();
    headers.insert(
        header::REFERER,
        "https://hub.example.test/-/account/passkeys"
            .parse()
            .unwrap(),
    );
    let response = passkeys_begin(
        deps,
        headers,
        Form(PasskeyBeginForm {
            csrf: mint_csrf_token(&secret),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"], "reauth_required");
    assert_eq!(
        body["reauth_url"],
        "/-/reauth?return_to=%2F-%2Faccount%2Fpasskeys"
    );
}

#[tokio::test]
async fn reauth_form_offers_magic_link_refresh_for_passwordless_user() {
    let (deps, headers, _) = fixture().await;
    let response = reauth_form(
        deps,
        headers,
        RequestStart(Instant::now()),
        Query(ReauthQuery {
            return_to: Some("/-/account/passkeys".to_string()),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = String::from_utf8(
        axum::body::to_bytes(response.into_body(), 128 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("name=\"mode\" value=\"magic\""));
    assert!(body.contains("name=\"next\" value=\"/-/account/passkeys\""));
    assert!(!body.contains("action=\"/-/reauth\""));
}

async fn page_text(response: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn invitation_page(deps: ConsoleDeps, mut headers: HeaderMap) -> String {
    let cookies = format!(
        "{}; {}=aosi_fixture",
        headers[header::COOKIE].to_str().unwrap(),
        super::invitations::INVITATION_HANDOFF_COOKIE,
    );
    headers.insert(header::COOKIE, cookies.parse().unwrap());
    let response = invitation_acceptance(
        deps,
        headers,
        RequestStart(Instant::now()),
        axum::extract::Path("acme".to_string()),
        Query(serde_json::from_str("{}").unwrap()),
    )
    .await;
    page_text(response).await
}

#[tokio::test]
async fn invitations_are_only_described_to_the_invited_address() {
    let (deps, headers, _) = fixture().await;
    let org = deps.db.create_org("acme", "Acme").await.unwrap();
    let scope = deps
        .db
        .org_by_slug("acme")
        .await
        .unwrap()
        .unwrap()
        .stable_id;
    let expires_at = aos_hub_model::clock::now_unix_secs() + 3_600;

    deps.db
        .create_invitation(
            org,
            "someone@example.test",
            &scope,
            "viewer",
            "hash-1",
            expires_at,
        )
        .await
        .unwrap();
    let other = invitation_page(deps.clone(), headers.clone()).await;
    assert!(other.contains("Use a different account"), "{other}");
    assert!(!other.contains("someone@example.test"));
    assert!(!other.contains("Viewer"));

    deps.db
        .create_invitation(
            org,
            "browser@example.test",
            &scope,
            "maintainer",
            "hash-2",
            expires_at,
        )
        .await
        .unwrap();
    let own = invitation_page(deps, headers).await;
    assert!(own.contains("Maintainer"), "{own}");
    assert!(own.contains("Join acme"), "{own}");
}

#[tokio::test]
async fn device_review_leaves_out_what_the_approver_cannot_grant() {
    let (deps, _, _) = fixture().await;
    deps.db.create_org("acme", "Acme").await.unwrap();
    let scope = deps
        .db
        .org_by_slug("acme")
        .await
        .unwrap()
        .unwrap()
        .stable_id;
    let viewer = deps
        .db
        .create_user("viewer@example.test", None)
        .await
        .unwrap();
    deps.db
        .grant_membership("user", viewer, &scope, "viewer")
        .await
        .unwrap();
    let secret = deps.db.create_session(viewer, 3600, 1).await.unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        format!("{COOKIE_NAME}={secret}").parse().unwrap(),
    );

    let requested =
        ["read", "publish"].map(|verb| aos_hub_model::auth::permission_from_str(verb).unwrap());
    let (_, user_code, _) = deps
        .db
        .start_device_authorization(&scope, &requested)
        .await
        .unwrap();
    let query = serde_json::json!({ "user_code": user_code.to_lowercase() });
    let response = activate_form(
        deps,
        headers,
        RequestStart(Instant::now()),
        Query(serde_json::from_value(query).unwrap()),
    )
    .await;

    let page = page_text(response).await;
    assert!(page.contains("1 kind of access"), "{page}");
    assert!(page.contains("1 more requested, but not given"), "{page}");
    assert!(page.contains("value=\"approve\""), "{page}");
}

#[tokio::test]
async fn passkeys_can_only_be_renamed_by_their_owner() {
    let (deps, headers, secret) = fixture().await;
    let owner = deps
        .db
        .user_by_email("browser@example.test")
        .await
        .unwrap()
        .unwrap();
    let other = deps
        .db
        .create_user("other@example.test", None)
        .await
        .unwrap();
    let mine = deps
        .db
        .add_webauthn_credential(owner, "mine", "key", 0, None, None)
        .await
        .unwrap();
    let theirs = deps
        .db
        .add_webauthn_credential(other, "theirs", "key", 0, None, None)
        .await
        .unwrap();

    let csrf = mint_csrf_token(&secret);
    let rename = |id: i64, label: &str, csrf: &str| {
        let form = serde_json::json!({ "csrf": csrf, "id": id, "label": label });
        passkeys_rename(
            deps.clone(),
            headers.clone(),
            Form(serde_json::from_value(form).unwrap()),
        )
    };
    assert_eq!(
        rename(mine, " Laptop ", &csrf).await.status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        rename(theirs, "Taken", &csrf).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        rename(mine, "  ", &csrf).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        rename(mine, "Forged", "wrong").await.status(),
        StatusCode::FORBIDDEN
    );

    let label =
        |credentials: Vec<aos_hub_db::db::WebauthnCredentialRecord>| credentials[0].label.clone();
    assert_eq!(
        label(deps.db.list_user_credentials(owner).await.unwrap()).as_deref(),
        Some("Laptop")
    );
    assert_eq!(
        label(deps.db.list_user_credentials(other).await.unwrap()),
        None
    );
}
