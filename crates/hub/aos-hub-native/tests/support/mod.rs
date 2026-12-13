//! Shared HTTP router, AppState, and ConnectRPC helpers for integration test suites.
//!
//! Kept separate from `common/mod.rs` so Bazel's `aos_hub_dialect_contract`
//! target (which compiles only `tests/dialect.rs` + `tests/common/mod.rs`)
//! does not need HTTP/tower dev-dependencies.

#![allow(dead_code)]

use std::sync::Arc;

use aos_hub_native::auth::extract::AuthState;
use aos_hub_native::auth::jwt::JwtKeys;
use aos_hub_native::db::Database;
use aos_hub_native::domain::{Permission, Principal};
use aos_hub_native::server::AppState;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use tower::ServiceExt as _;

/// Builds an [`AppState`] over `db` with deterministic HS256 JWT keys.
pub async fn app_state_with(db: Arc<Database>, jwt_secret: &[u8], dev: bool) -> Arc<AppState> {
    let auth = Arc::new(AuthState {
        db: Arc::clone(&db),
        jwt_keys: JwtKeys::from_secret(jwt_secret),
        access_token_ttl: 900,
        ratelimit: aos_hub_native::ratelimit::RateLimiter::new().into(),
        trusted_proxy: false,
    });
    Arc::new(AppState {
        db,
        external_url: "http://127.0.0.1:8420".into(),
        deployment_id: None,
        ratelimit: Arc::clone(&auth.ratelimit),
        trusted_proxy: false,
        auth,
        leases: Arc::new(aos_hub_service::lease::InMemoryLease::new()),
        sealer: aos_hub_native::auth::oidc::dev_sealer(),
        secret_versions: aos_hub_model::secret_version::EmptySecretVersionResolver::shared(),
        http: aos_hub_native::fetch::hardened_client().await,
        image_snapshots: None,
        mailer: Arc::new(aos_hub_native::auth::magic::LogMailer),
        dev,
        delivery_attestation_verifier: None,
        domain_probe_terminator: None,
        identity_domain_verifier: None,
        route_reservation_keyring: None,
        container_rollout: aos_hub_service::container_rollout::ContainerRollout::all_enabled(),
        release_evidence: None,
        supervisor: None,
        maintenance_jobs: None,
    })
}

/// Builds a non-dev [`AppState`] over `db` with deterministic HS256 JWT keys.
pub async fn app_state(db: Arc<Database>, jwt_secret: &[u8]) -> Arc<AppState> {
    app_state_with(db, jwt_secret, false).await
}

/// Mints a bearer JWT for `principal` scoped to `scope` with `perms`.
pub async fn bearer(
    db: &Database,
    jwt_secret: &[u8],
    principal: Principal,
    scope: &str,
    perms: &[Permission],
) -> String {
    crate::common::current_bearer(
        db,
        &JwtKeys::from_secret(jwt_secret),
        principal,
        scope,
        perms,
    )
    .await
}

/// Posts a Connect-JSON request to `/aos.hub.v1.{method}` against `app`.
pub async fn post_connect(
    app: &axum::Router,
    method: &str,
    json: serde_json::Value,
    auth: Option<&str>,
) -> (StatusCode, serde_json::Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri(format!("/aos.hub.v1.{method}"))
        .header(header::HOST, "127.0.0.1:8420")
        .header(header::CONTENT_TYPE, "application/json")
        .header("connect-protocol-version", "1");
    if let Some(auth) = auth {
        req = req.header(header::AUTHORIZATION, format!("Bearer {auth}"));
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::from(json.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let value: serde_json::Value =
        serde_json::from_slice(&body).unwrap_or_else(|_| serde_json::Value::Null);
    (status, value)
}
