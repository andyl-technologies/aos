//! Full-stack end-to-end verification of the Hub Web UI and Connect control plane.
//!
//! Exercises the real `aos-hub-native` router backed by SQLite across the six
//! core platform lifecycles using the exact HTTP and ProtoJSON contracts that
//! browsers and API clients use:
//!
//! 1. Auth, session bootstrap, sudo re-authentication, and security headers
//! 2. Public browse routing, channel redirects, and private non-disclosure
//! 3. Multi-tenant organization/project/registry/cache creation, canonical IAM
//!    scopes, and self-token retirement
//! 4. Topology and delivery contracts (bindings, network policies, domains,
//!    endpoints, consumer grants, placement policies, delivery destinations)
//! 5. Binary cache retention subscriptions, manual roots, GC policy, and
//!    registry-cache integrations
//! 6. Registry mirrors, assessment dispositions, OCI namespaces, signing keys,
//!    instance maintenance triggers, and instance OCI routes

use crate::common;

use std::sync::{Arc, Mutex};

use aos_hub_api as pb;
use aos_hub_native::auth::extract::{AuthState, mint_csrf_token};
use aos_hub_native::auth::jwt::JwtKeys;
use aos_hub_native::auth::password::hash_password;
use aos_hub_native::auth::session::COOKIE_NAME;
use aos_hub_native::db::{Database, SurfaceTarget};
use aos_hub_native::fetch::LocalFsFetch;
use aos_hub_native::indexer::index_and_record;
use aos_hub_native::server::{AppState, router};
use aos_hub_service::jobs::{Job, Queue};
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest as _, Sha256};
use tower::ServiceExt as _;

const TEST_JWT_SECRET: &[u8] = b"console-e2e-test-secret-32-bytes";
const ORIGIN: &str = "http://127.0.0.1:8420";
const HOST: &str = "127.0.0.1:8420";

/// In-memory maintenance job queue for verifying `TriggerInstanceMaintenance`.
#[derive(Default)]
struct RecordingQueue {
    jobs: Mutex<Vec<Job>>,
}

#[async_trait::async_trait]
impl Queue for RecordingQueue {
    async fn enqueue(&self, job: &Job) -> anyhow::Result<()> {
        self.jobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(job.clone());
        Ok(())
    }
}

struct HttpResp {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl HttpResp {
    fn header(&self, name: header::HeaderName) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }
}

async fn app_state_with_queue(db: Arc<Database>, queue: Option<Arc<dyn Queue>>) -> Arc<AppState> {
    let auth = Arc::new(AuthState {
        db: Arc::clone(&db),
        jwt_keys: JwtKeys::from_secret(TEST_JWT_SECRET),
        access_token_ttl: 900,
        ratelimit: aos_hub_native::ratelimit::RateLimiter::new().into(),
        trusted_proxy: false,
    });
    let keyring = aos_hub_service::service::ConfiguredRouteReservationKeyring::from_json(
        &serde_json::json!({
            "activeVersion": 1,
            "keys": [{
                "version": 1,
                "keyBase64": base64::engine::general_purpose::STANDARD.encode([9_u8; 32]),
            }],
        })
        .to_string(),
    )
    .expect("test route reservation keyring");
    Arc::new(AppState {
        db,
        external_url: ORIGIN.into(),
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
        dev: true,
        delivery_attestation_verifier: None,
        domain_probe_terminator: None,
        identity_domain_verifier: None,
        route_reservation_keyring: Some(Arc::new(keyring)),
        container_rollout: aos_hub_service::container_rollout::ContainerRollout::all_enabled(),
        release_evidence: None,
        supervisor: None,
        maintenance_jobs: queue,
    })
}

async fn send_http(
    app: &axum::Router,
    method: &str,
    uri: &str,
    cookies: &[&str],
    form: Option<&str>,
) -> HttpResp {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, HOST);
    for cookie in cookies {
        builder = builder.header(header::COOKIE, *cookie);
    }
    let body = match form {
        Some(form) => {
            builder = builder.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            Body::from(form.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).expect("valid HTTP request"))
        .await
        .expect("router response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 2 << 20)
        .await
        .expect("read body");
    HttpResp {
        status,
        headers,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

fn extract_session_cookie(set_cookie: &str) -> (String, String) {
    let prefix = format!("{COOKIE_NAME}=");
    let raw = set_cookie
        .strip_prefix(&prefix)
        .and_then(|rest| rest.split(';').next())
        .expect("session cookie value");
    (format!("{COOKIE_NAME}={raw}"), raw.to_string())
}

async fn provision_password_user(
    db: &Database,
    email: &str,
    password: &str,
    instance_role: Option<&str>,
) -> i64 {
    let user_id = db.create_user(email, None).await.expect("create user");
    let hash = hash_password(password).expect("hash password");
    db.set_user_password(user_id, &hash)
        .await
        .expect("set user password");
    if let Some(role) = instance_role {
        db.grant_membership("user", user_id, "instance", role)
            .await
            .expect("grant instance membership");
    }
    user_id
}

async fn password_login(app: &axum::Router, email: &str, password: &str) -> (String, String) {
    let form = format!("email={email}&password={password}");
    let resp = send_http(app, "POST", "/login/password", &[], Some(&form)).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let set_cookie = resp
        .header(header::SET_COOKIE)
        .expect("password login sets session cookie");
    extract_session_cookie(set_cookie)
}

async fn exchange_session_token(
    app: &axum::Router,
    cookie: &str,
    secret: &str,
    console_route: &str,
) -> pb::BrowserSessionTokenResponse {
    let csrf = mint_csrf_token(secret);
    let request = Request::builder()
        .method("POST")
        .uri("/-/auth/session-token")
        .header(header::HOST, HOST)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie)
        .header("x-aos-csrf", csrf)
        .header("x-aos-console-route", console_route)
        .body(Body::empty())
        .expect("session-token request");
    let response = app.clone().oneshot(request).await.expect("router response");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("read body");
    serde_json::from_slice(&body).expect("decode BrowserSessionTokenResponse")
}

async fn connect_raw<Req: Serialize>(
    app: &axum::Router,
    bearer: &str,
    path: &str,
    request: &Req,
) -> HttpResp {
    let payload = serde_json::to_string(request).expect("serialize ProtoJSON request");
    let req = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::HOST, HOST)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(
            pb::CONNECT_PROTOCOL_VERSION_HEADER,
            pb::CONNECT_PROTOCOL_VERSION,
        )
        .body(Body::from(payload))
        .expect("connect request");
    let response = app.clone().oneshot(req).await.expect("router response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 2 << 20)
        .await
        .expect("read body");
    HttpResp {
        status,
        headers,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    }
}

async fn connect_ok<Req: Serialize, Resp: DeserializeOwned>(
    app: &axum::Router,
    bearer: &str,
    path: &str,
    request: &Req,
) -> Resp {
    let resp = connect_raw(app, bearer, path, request).await;
    assert_eq!(
        resp.status,
        StatusCode::OK,
        "Connect RPC {path} failed with {}: {}",
        resp.status,
        resp.body
    );
    serde_json::from_str(&resp.body).unwrap_or_else(|error| {
        panic!(
            "Connect RPC {path} response failed strict decode: {error}\nbody: {}",
            resp.body
        )
    })
}

fn require_plan(response: pb::TopologyPlanResponse) -> pb::TopologyPlan {
    let plan = response.plan.expect("TopologyPlanResponse omitted plan");
    assert!(!plan.plan_id.is_empty(), "plan_id must be non-empty");
    assert!(
        !plan.confirmation_hash.is_empty(),
        "confirmation_hash must be non-empty"
    );
    plan
}

fn topology_apply(plan: &pb::TopologyPlan, idempotency_key: &str) -> pb::ApplyTopologyPlanRequest {
    pb::ApplyTopologyPlanRequest {
        plan_id: plan.plan_id.clone(),
        idempotency_key: idempotency_key.to_string(),
        confirmation_hash: plan.confirmation_hash.clone(),
    }
}

fn probe_configuration_json(seed: u8) -> String {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let pub_key =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes());
    format!(
        r#"{{"provider":"external","signerSecretRef":"secret:probe-{seed}","publicKey":"{pub_key}"}}"#
    )
}

async fn verify_and_activate_boundary(db: &Database, boundary_id: &str) {
    let rev = db
        .network_policy_revision(boundary_id, 1)
        .await
        .expect("load boundary revision")
        .expect("boundary revision 1");
    let verified = db
        .reconcile_network_policy_revision(
            boundary_id,
            1,
            "verified",
            rev.spec.protected_transport_required,
            "none",
            None,
            rev.resource_version,
        )
        .await
        .expect("mark boundary revision verified");
    db.activate_network_policy_revision(
        boundary_id,
        1,
        "overlap",
        None,
        verified.resource_version,
        "user",
        None,
        "e2e-test",
        None,
        &[],
        &[],
        &[],
    )
    .await
    .expect("activate boundary revision");
}

async fn create_org_project_registry_and_cache(
    app: &axum::Router,
    bearer: &str,
) -> (pb::Organization, pb::Registry, pb::BinaryCache) {
    // Organization
    let org_plan = require_plan(
        connect_ok(
            app,
            bearer,
            pb::ORGANIZATION_SERVICE_PLAN_CREATE_ORGANIZATION_PATH,
            &pb::PlanCreateOrganizationRequest {
                slug: "acme".to_string(),
                display_name: "Acme Corp".to_string(),
                idempotency_key: "e2e-org-acme".to_string(),
                expected_resource_version: String::new(),
            },
        )
        .await,
    );
    let org_resp: pb::OrganizationResponse = connect_ok(
        app,
        bearer,
        pb::ORGANIZATION_SERVICE_CREATE_ORGANIZATION_PATH,
        &pb::ApplyOrganizationMutationRequest {
            plan_id: org_plan.plan_id,
            idempotency_key: "e2e-org-acme".to_string(),
            confirmation_hash: org_plan.confirmation_hash,
        },
    )
    .await;
    let org = org_resp.organization.expect("created organization");

    // Project
    let proj_plan = require_plan(
        connect_ok(
            app,
            bearer,
            pb::PROJECT_SERVICE_PLAN_CREATE_PROJECT_PATH,
            &pb::PlanCreateProjectRequest {
                org_slug: "acme".to_string(),
                path: "platform".to_string(),
                name: "Platform".to_string(),
                idempotency_key: "e2e-proj-platform".to_string(),
                expected_resource_version: String::new(),
            },
        )
        .await,
    );
    let _proj_resp: pb::ProjectResponse = connect_ok(
        app,
        bearer,
        pb::PROJECT_SERVICE_CREATE_PROJECT_PATH,
        &pb::ApplyProjectMutationRequest {
            plan_id: proj_plan.plan_id,
            idempotency_key: "e2e-proj-platform".to_string(),
            confirmation_hash: proj_plan.confirmation_hash,
        },
    )
    .await;

    // Registry
    let reg_plan = require_plan(
        connect_ok(
            app,
            bearer,
            pb::REGISTRY_SERVICE_PLAN_CREATE_REGISTRY_PATH,
            &pb::PlanCreateRegistryRequest {
                org_slug: "acme".to_string(),
                project_path: "platform".to_string(),
                name: "core".to_string(),
                visibility: "public".to_string(),
                trust_keys: Vec::new(),
                idempotency_key: "e2e-reg-core".to_string(),
                expected_resource_version: String::new(),
            },
        )
        .await,
    );
    let reg_resp: pb::RegistryResponse = connect_ok(
        app,
        bearer,
        pb::REGISTRY_SERVICE_CREATE_REGISTRY_PATH,
        &pb::ApplyRegistryMutationRequest {
            plan_id: reg_plan.plan_id,
            idempotency_key: "e2e-reg-core".to_string(),
            confirmation_hash: reg_plan.confirmation_hash,
        },
    )
    .await;
    let registry = reg_resp.registry.expect("created registry");

    // Binary Cache
    let cache_plan = require_plan(
        connect_ok(
            app,
            bearer,
            pb::BINARY_CACHE_SERVICE_PLAN_CREATE_BINARY_CACHE_PATH,
            &pb::PlanBinaryCacheMutationRequest {
                stable_id: String::new(),
                desired: Some(pb::BinaryCacheSpec {
                    slug: "acme/build".to_string(),
                    name: "Acme Build Cache".to_string(),
                    owner_scope_key: org.owner_scope_key.clone(),
                    visibility: "private".to_string(),
                    nix_priority: 40,
                    compression: "zstd".to_string(),
                    want_mass_query: true,
                }),
                update_mask: Vec::new(),
                expected_resource_version: String::new(),
                idempotency_key: "e2e-cache-build".to_string(),
            },
        )
        .await,
    );
    let cache_resp: pb::BinaryCacheResponse = connect_ok(
        app,
        bearer,
        pb::BINARY_CACHE_SERVICE_CREATE_BINARY_CACHE_PATH,
        &pb::ApplyBinaryCacheMutationRequest {
            plan_id: cache_plan.plan_id,
            idempotency_key: "e2e-cache-build".to_string(),
            confirmation_hash: cache_plan.confirmation_hash,
        },
    )
    .await;
    let cache = cache_resp.cache.expect("created binary cache");

    (org, registry, cache)
}

#[tokio::test]
async fn auth_session_and_security_boundaries() {
    let db = Arc::new(Database::open_in_memory().await.expect("open db"));
    let app = router(app_state_with_queue(Arc::clone(&db), None).await).await;
    provision_password_user(
        &db,
        "admin@acme.test",
        "correct-horse-battery",
        Some("owner"),
    )
    .await;

    // Anonymous /activate?user_code=TEST-CODE preserves ?next= across login redirect.
    let activate_anon = send_http(&app, "GET", "/activate?user_code=TEST-CODE", &[], None).await;
    assert_eq!(activate_anon.status, StatusCode::SEE_OTHER);
    assert_eq!(
        activate_anon.header(header::LOCATION),
        Some("/login?next=%2Factivate%3Fuser_code%3DTEST-CODE")
    );

    // Password login -> session cookie.
    let (cookie, secret) = password_login(&app, "admin@acme.test", "correct-horse-battery").await;

    // HTTP/2 multi-Cookie header authentication.
    let account_multi_cookie = send_http(
        &app,
        "GET",
        "/-/account",
        &["theme=dark", &cookie, "other=value"],
        None,
    )
    .await;
    assert_eq!(account_multi_cookie.status, StatusCode::OK);
    assert!(account_multi_cookie.body.contains("admin@acme.test"));
    assert_eq!(
        account_multi_cookie.header(header::CACHE_CONTROL),
        Some("private, no-store")
    );
    assert_eq!(
        account_multi_cookie.header(header::X_FRAME_OPTIONS),
        Some("DENY")
    );
    assert_eq!(
        account_multi_cookie.header(header::X_CONTENT_TYPE_OPTIONS),
        Some("nosniff")
    );
    assert!(
        account_multi_cookie
            .header(header::CONTENT_SECURITY_POLICY)
            .is_some_and(|csp| csp.contains("frame-ancestors 'none'")),
        "missing frame-ancestors 'none' on /-/account"
    );

    // Console shell security headers.
    let shell = send_http(&app, "GET", "/-/instance", &[&cookie], None).await;
    assert_eq!(shell.status, StatusCode::OK);
    assert_eq!(shell.header(header::X_FRAME_OPTIONS), Some("DENY"));
    assert_eq!(
        shell.header(header::X_CONTENT_TYPE_OPTIONS),
        Some("nosniff")
    );
    assert!(
        shell
            .header(header::CONTENT_SECURITY_POLICY)
            .is_some_and(|csp| csp.contains("frame-ancestors 'none'")),
        "missing frame-ancestors 'none' on console shell"
    );

    // POST /-/auth/session-token JWT exchange & TTL clamping (<= 300s).
    let session_token = exchange_session_token(&app, &cookie, &secret, "/-/instance").await;
    assert!(!session_token.access_token.is_empty());
    assert!(
        session_token.expires_in > 0 && session_token.expires_in <= 300,
        "session token TTL must be clamped to <= 300s, got expires_in={}",
        session_token.expires_in
    );

    let whoami_resp = connect_raw(
        &app,
        &session_token.access_token,
        pb::IDENTITY_SERVICE_WHO_AM_I_PATH,
        &pb::WhoAmIRequest {},
    )
    .await;
    assert_eq!(whoami_resp.status, StatusCode::OK);
    assert_eq!(whoami_resp.header(header::X_FRAME_OPTIONS), Some("DENY"));
    assert_eq!(
        whoami_resp.header(header::X_CONTENT_TYPE_OPTIONS),
        Some("nosniff")
    );
    assert!(
        whoami_resp
            .header(header::CONTENT_SECURITY_POLICY)
            .is_some_and(|csp| csp.contains("frame-ancestors 'none'"))
    );

    // POST /-/reauth rejects `/\evil.com` open redirect and falls back to `/`.
    let csrf = mint_csrf_token(&secret);
    let open_redirect_form =
        format!("csrf={csrf}&password=correct-horse-battery&return_to=%2F%5Cevil.com");
    let reauth_ok = send_http(
        &app,
        "POST",
        "/-/reauth",
        &[&cookie],
        Some(&open_redirect_form),
    )
    .await;
    assert_eq!(reauth_ok.status, StatusCode::SEE_OTHER);
    assert_eq!(
        reauth_ok.header(header::LOCATION),
        Some("/"),
        "open redirect payload /\\evil.com must be rejected"
    );

    // Repeated wrong-password reauth failures are rate-limited with 429.
    let bad_form = format!("csrf={csrf}&password=wrong-password&return_to=%2F-%2Faccount");
    let mut saw_rate_limit = false;
    for _ in 0..25 {
        let resp = send_http(&app, "POST", "/-/reauth", &[&cookie], Some(&bad_form)).await;
        if resp.status == StatusCode::TOO_MANY_REQUESTS {
            saw_rate_limit = true;
            break;
        }
        assert_eq!(resp.status, StatusCode::OK);
    }
    assert!(
        saw_rate_limit,
        "repeated POST /-/reauth password failures must hit 429 rate limit"
    );
}

#[tokio::test]
async fn public_browse_routing_and_non_disclosure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let surface = dir.path().join("surface");
    std::fs::create_dir_all(&surface).expect("mkdir surface");
    let fixture = common::standard_registry(&surface);

    let db = Arc::new(Database::open_in_memory().await.expect("open db"));
    let app = router(app_state_with_queue(Arc::clone(&db), None).await).await;

    // Empty instance home does not advertise removed `aos-hub registry add` command.
    let empty_home = send_http(&app, "GET", "/", &[], None).await;
    assert_eq!(empty_home.status, StatusCode::OK);
    assert!(!empty_home.body.contains("aos-hub registry add"));

    // Register and index public `demo` registry + create a private `acme/secret` registry.
    db.register_registry("demo", std::slice::from_ref(&fixture.trust_key), true)
        .await
        .expect("register demo");
    let demo = db
        .registry_by_slug("demo")
        .await
        .expect("lookup demo")
        .expect("demo record");
    let binding =
        common::create_instance_local_binding(&db, "e2e-origin", surface.to_str().expect("utf8"))
            .await;
    let placement = common::create_ready_placement(
        &db,
        SurfaceTarget::Registry(demo.id),
        binding,
        "e2e-primary",
        "",
    )
    .await;
    common::configure_hub_route(
        &db,
        SurfaceTarget::Registry(demo.id),
        placement.id,
        &demo.owner_scope_key,
        "endpoint:e2e-browse",
        "route:e2e-browse",
        "/demo",
        "git",
    )
    .await;
    index_and_record(&db, &LocalFsFetch::new(&surface), &demo)
        .await
        .expect("index demo");

    // Private registry `acme/secret` (visibility = private by default).
    provision_password_user(&db, "browse-admin@acme.test", "secret-pass", Some("owner")).await;
    let (cookie, secret) = password_login(&app, "browse-admin@acme.test", "secret-pass").await;
    let bearer = exchange_session_token(&app, &cookie, &secret, "/-/orgs")
        .await
        .access_token;
    let org_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::ORGANIZATION_SERVICE_PLAN_CREATE_ORGANIZATION_PATH,
            &pb::PlanCreateOrganizationRequest {
                slug: "acme".to_string(),
                display_name: "Acme".to_string(),
                idempotency_key: "browse-org".to_string(),
                expected_resource_version: String::new(),
            },
        )
        .await,
    );
    let _: pb::OrganizationResponse = connect_ok(
        &app,
        &bearer,
        pb::ORGANIZATION_SERVICE_CREATE_ORGANIZATION_PATH,
        &pb::ApplyOrganizationMutationRequest {
            plan_id: org_plan.plan_id,
            idempotency_key: "browse-org".to_string(),
            confirmation_hash: org_plan.confirmation_hash,
        },
    )
    .await;
    let priv_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::REGISTRY_SERVICE_PLAN_CREATE_REGISTRY_PATH,
            &pb::PlanCreateRegistryRequest {
                org_slug: "acme".to_string(),
                project_path: String::new(),
                name: "secret".to_string(),
                visibility: "private".to_string(),
                trust_keys: Vec::new(),
                idempotency_key: "browse-priv".to_string(),
                expected_resource_version: String::new(),
            },
        )
        .await,
    );
    let _: pb::RegistryResponse = connect_ok(
        &app,
        &bearer,
        pb::REGISTRY_SERVICE_CREATE_REGISTRY_PATH,
        &pb::ApplyRegistryMutationRequest {
            plan_id: priv_plan.plan_id,
            idempotency_key: "browse-priv".to_string(),
            confirmation_hash: priv_plan.confirmation_hash,
        },
    )
    .await;

    // Public registry root & stable channel 307 redirect.
    let demo_root = send_http(&app, "GET", "/demo/", &[], None).await;
    assert_eq!(demo_root.status, StatusCode::OK);

    let stable_redirect =
        send_http(&app, "GET", "/demo/-/releases?release=stable", &[], None).await;
    assert_eq!(stable_redirect.status, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        stable_redirect.header(header::LOCATION),
        Some("/demo/-/releases/1.0.0")
    );

    // Public containers route redirects to the pinned release and renders 200.
    let containers = send_http(&app, "GET", "/demo/-/containers", &[], None).await;
    assert_eq!(containers.status, StatusCode::TEMPORARY_REDIRECT);
    let containers_target = containers
        .header(header::LOCATION)
        .expect("/demo/-/containers redirect Location");
    let containers_page = send_http(&app, "GET", containers_target, &[], None).await;
    assert_eq!(containers_page.status, StatusCode::OK);

    // Public abilities route is routed cleanly, pins the active release, and
    // renders an empty state when the release has no native ability documents.
    let abilities = send_http(&app, "GET", "/demo/-/abilities", &[], None).await;
    assert_eq!(abilities.status, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        abilities.header(header::LOCATION),
        Some("/demo/-/abilities?release=1.0.0")
    );
    let abilities_page = send_http(&app, "GET", "/demo/-/abilities?release=1.0.0", &[], None).await;
    assert_eq!(abilities_page.status, StatusCode::OK);
    assert!(abilities_page.body.contains("Native ability declarations"));
    assert!(
        abilities_page
            .body
            .contains("No native ability declarations have been published in this release.")
    );
    let missing_platform_abilities = send_http(
        &app,
        "GET",
        "/demo/-/abilities?release=1.0.0&platform=x86_64-linux",
        &[],
        None,
    )
    .await;
    assert_eq!(missing_platform_abilities.status, StatusCode::NOT_FOUND);
    let missing_release_abilities =
        send_http(&app, "GET", "/demo/-/abilities?release=9.9.9", &[], None).await;
    assert_eq!(missing_release_abilities.status, StatusCode::NOT_FOUND);

    // An empty public registry renders 200 on /-/abilities and 404 for unknown releases.
    db.register_registry("empty", &[], false)
        .await
        .expect("register empty");
    let empty_abilities = send_http(&app, "GET", "/empty/-/abilities", &[], None).await;
    assert_eq!(empty_abilities.status, StatusCode::OK);
    assert!(
        empty_abilities
            .body
            .contains("No native ability declarations have been published in this registry yet.")
    );
    let empty_unknown_release =
        send_http(&app, "GET", "/empty/-/abilities?release=1.0.0", &[], None).await;
    assert_eq!(empty_unknown_release.status, StatusCode::NOT_FOUND);

    // Non-disclosure for anonymous requests to private /{org}/{registry}.
    for private_path in [
        "/acme/secret/",
        "/acme/secret/-/packages",
        "/acme/secret/-/abilities",
        "/acme/secret/-/containers",
    ] {
        let resp = send_http(&app, "GET", private_path, &[], None).await;
        assert_eq!(
            resp.status,
            StatusCode::NOT_FOUND,
            "private path {private_path} must return 404 to anonymous callers"
        );
    }

    // Non-ASCII slug handling never panics and never emits raw non-ASCII Location headers.
    let non_ascii = send_http(&app, "GET", "/caf%C3%A9", &[], None).await;
    assert!(
        matches!(
            non_ascii.status,
            StatusCode::NOT_FOUND
                | StatusCode::BAD_REQUEST
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        ),
        "unexpected status for non-ASCII slug: {}",
        non_ascii.status
    );
    if let Some(loc) = non_ascii.header(header::LOCATION) {
        assert!(
            loc.is_ascii(),
            "Location header must remain pure ASCII: {loc}"
        );
    }
}

#[tokio::test]
async fn tenancy_iam_scopes_and_self_token_retirement() {
    let db = Arc::new(Database::open_in_memory().await.expect("open db"));
    let app = router(app_state_with_queue(Arc::clone(&db), None).await).await;
    provision_password_user(&db, "owner@acme.test", "owner-secret-pass", Some("owner")).await;
    let member_id =
        provision_password_user(&db, "member@acme.test", "member-secret-pass", None).await;

    let (owner_cookie, owner_secret) =
        password_login(&app, "owner@acme.test", "owner-secret-pass").await;
    let owner_bearer = exchange_session_token(&app, &owner_cookie, &owner_secret, "/-/instance")
        .await
        .access_token;

    let (org, registry, cache) = create_org_project_registry_and_cache(&app, &owner_bearer).await;
    assert_eq!(org.slug, "acme");
    assert!(
        org.owner_scope_key.starts_with("org:") && org.owner_scope_key.len() == 4 + 32,
        "expected canonical org:<32-hex> scope, got {}",
        org.owner_scope_key
    );
    assert_eq!(registry.slug, "acme/platform/core");
    assert_eq!(cache.slug, "acme/build");

    // ListMemberships & PlanCreateInvitation succeed with canonical `org:<32-hex>` and fail 400 with slug.
    let memberships_ok: pb::ListMembershipsResponse = connect_ok(
        &app,
        &owner_bearer,
        pb::IDENTITY_SERVICE_LIST_MEMBERSHIPS_PATH,
        &pb::ListMembershipsRequest {
            scope: org.owner_scope_key.clone(),
            principal_kind: String::new(),
            page_size: 50,
            page_token: String::new(),
        },
    )
    .await;
    assert!(!memberships_ok.memberships.is_empty());

    let memberships_slug = connect_raw(
        &app,
        &owner_bearer,
        pb::IDENTITY_SERVICE_LIST_MEMBERSHIPS_PATH,
        &pb::ListMembershipsRequest {
            scope: "org:acme".to_string(),
            principal_kind: String::new(),
            page_size: 50,
            page_token: String::new(),
        },
    )
    .await;
    assert_eq!(memberships_slug.status, StatusCode::BAD_REQUEST);

    let invite_ok: pb::TopologyPlanResponse = connect_ok(
        &app,
        &owner_bearer,
        pb::IDENTITY_SERVICE_PLAN_CREATE_INVITATION_PATH,
        &pb::PlanCreateInvitationRequest {
            org_slug: "acme".to_string(),
            email: "new-hire@acme.test".to_string(),
            scope: org.owner_scope_key.clone(),
            role: "developer".to_string(),
            ttl_secs: 3600,
            expected_resource_version: String::new(),
            idempotency_key: "e2e-invite-canonical".to_string(),
        },
    )
    .await;
    let _ = require_plan(invite_ok);

    let invite_slug = connect_raw(
        &app,
        &owner_bearer,
        pb::IDENTITY_SERVICE_PLAN_CREATE_INVITATION_PATH,
        &pb::PlanCreateInvitationRequest {
            org_slug: "acme".to_string(),
            email: "new-hire@acme.test".to_string(),
            scope: "org:acme".to_string(),
            role: "developer".to_string(),
            ttl_secs: 3600,
            expected_resource_version: String::new(),
            idempotency_key: "e2e-invite-slug".to_string(),
        },
    )
    .await;
    assert_eq!(invite_slug.status, StatusCode::BAD_REQUEST);

    // Grant member a non-admin developer role on the org (has `tokens.self`, NOT `tokens.manage`).
    db.grant_membership("user", member_id, &org.owner_scope_key, "developer")
        .await
        .expect("grant developer role");

    // Issue one token for the owner and one token for the member.
    let owner_tok_plan = require_plan(
        connect_ok(
            &app,
            &owner_bearer,
            pb::IDENTITY_SERVICE_PLAN_ISSUE_ACCESS_TOKEN_PATH,
            &pb::PlanIssueAccessTokenRequest {
                owner: "user:owner@acme.test".to_string(),
                scope: org.owner_scope_key.clone(),
                permissions: vec!["read".to_string()],
                ttl_secs: 3600,
                expected_resource_version: String::new(),
                idempotency_key: "e2e-tok-owner".to_string(),
                comment: "owner ci token".to_string(),
            },
        )
        .await,
    );
    let owner_token: pb::AccessTokenResponse = connect_ok(
        &app,
        &owner_bearer,
        pb::IDENTITY_SERVICE_ISSUE_ACCESS_TOKEN_PATH,
        &topology_apply(&owner_tok_plan, "e2e-tok-owner"),
    )
    .await;

    let (member_cookie, member_secret) =
        password_login(&app, "member@acme.test", "member-secret-pass").await;
    let member_bearer =
        exchange_session_token(&app, &member_cookie, &member_secret, "/-/org/acme/tokens")
            .await
            .access_token;

    let member_tok_plan = require_plan(
        connect_ok(
            &app,
            &member_bearer,
            pb::IDENTITY_SERVICE_PLAN_ISSUE_ACCESS_TOKEN_PATH,
            &pb::PlanIssueAccessTokenRequest {
                owner: "user:member@acme.test".to_string(),
                scope: org.owner_scope_key.clone(),
                permissions: vec!["read".to_string()],
                ttl_secs: 3600,
                expected_resource_version: String::new(),
                idempotency_key: "e2e-tok-member".to_string(),
                comment: "member personal token".to_string(),
            },
        )
        .await,
    );
    let member_token: pb::AccessTokenResponse = connect_ok(
        &app,
        &member_bearer,
        pb::IDENTITY_SERVICE_ISSUE_ACCESS_TOKEN_PATH,
        &topology_apply(&member_tok_plan, "e2e-tok-member"),
    )
    .await;

    // `tokens.self` user can retire their OWN token (HTTP 200).
    let retire_own_plan = require_plan(
        connect_ok(
            &app,
            &member_bearer,
            pb::IDENTITY_SERVICE_PLAN_RETIRE_ACCESS_TOKEN_PATH,
            &pb::PlanRetireAccessTokenRequest {
                token_id: member_token.token_id.clone(),
                expected_resource_version: "active".to_string(),
                idempotency_key: "e2e-retire-own".to_string(),
            },
        )
        .await,
    );
    let _retired: pb::AccessTokenRetirementResponse = connect_ok(
        &app,
        &member_bearer,
        pb::IDENTITY_SERVICE_RETIRE_ACCESS_TOKEN_PATH,
        &topology_apply(&retire_own_plan, "e2e-retire-own"),
    )
    .await;

    // `tokens.self` user CANNOT retire another user's token (HTTP 403).
    let retire_other = connect_raw(
        &app,
        &member_bearer,
        pb::IDENTITY_SERVICE_PLAN_RETIRE_ACCESS_TOKEN_PATH,
        &pb::PlanRetireAccessTokenRequest {
            token_id: owner_token.token_id,
            expected_resource_version: "active".to_string(),
            idempotency_key: "e2e-retire-other".to_string(),
        },
    )
    .await;
    assert_eq!(retire_other.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn topology_and_delivery_contracts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = Arc::new(Database::open_in_memory().await.expect("open db"));
    let app = router(app_state_with_queue(Arc::clone(&db), None).await).await;
    provision_password_user(&db, "topo@acme.test", "topo-pass-1234", Some("owner")).await;

    let (cookie, secret) = password_login(&app, "topo@acme.test", "topo-pass-1234").await;
    let bearer = exchange_session_token(&app, &cookie, &secret, "/-/instance")
        .await
        .access_token;

    let (org, _nested_registry, _cache) =
        create_org_project_registry_and_cache(&app, &bearer).await;
    // Create an org-root registry so its owner_scope_key equals `org.owner_scope_key`.
    let root_reg_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::REGISTRY_SERVICE_PLAN_CREATE_REGISTRY_PATH,
            &pb::PlanCreateRegistryRequest {
                org_slug: "acme".to_string(),
                project_path: String::new(),
                name: "root".to_string(),
                visibility: "public".to_string(),
                trust_keys: Vec::new(),
                idempotency_key: "e2e-reg-root".to_string(),
                expected_resource_version: String::new(),
            },
        )
        .await,
    );
    let root_reg_resp: pb::RegistryResponse = connect_ok(
        &app,
        &bearer,
        pb::REGISTRY_SERVICE_CREATE_REGISTRY_PATH,
        &pb::ApplyRegistryMutationRequest {
            plan_id: root_reg_plan.plan_id,
            idempotency_key: "e2e-reg-root".to_string(),
            confirmation_hash: root_reg_plan.confirmation_hash,
        },
    )
    .await;
    let registry = root_reg_resp.registry.expect("created org-root registry");
    let reg_owner_scope = org.owner_scope_key.clone();
    assert_eq!(registry.owner_scope_key, reg_owner_scope);

    // 1. Binding create (`update_mask: []`).
    let binding_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::BINDING_SERVICE_PLAN_CREATE_BINDING_PATH,
            &pb::PlanBindingMutationRequest {
                stable_id: "binding:e2e-local".to_string(),
                owner_scope_key: "instance".to_string(),
                spec: Some(pb::BindingSpec {
                    name: "e2e-local".to_string(),
                    provider: Some(pb::binding_spec::Provider::LocalFilesystem(
                        pb::LocalFilesystemStorageProvider {
                            root_path: dir.path().to_string_lossy().into_owned(),
                        },
                    )),
                }),
                expected_resource_version: String::new(),
                idempotency_key: "e2e-binding-create".to_string(),
                update_mask: Vec::new(),
            },
        )
        .await,
    );
    let binding_resp: pb::BindingResponse = connect_ok(
        &app,
        &bearer,
        pb::BINDING_SERVICE_CREATE_BINDING_PATH,
        &pb::ApplyBindingMutationRequest {
            plan_id: binding_plan.plan_id,
            idempotency_key: "e2e-binding-create".to_string(),
            confirmation_hash: binding_plan.confirmation_hash,
        },
    )
    .await;
    let binding = binding_resp.binding.expect("created binding");
    assert_eq!(binding.stable_id, "binding:e2e-local");

    // 2. Network policy create: `source_allowlist` and `vpc` without `listener_id`.
    let allowlist_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::NETWORK_POLICY_SERVICE_PLAN_CREATE_NETWORK_POLICY_PATH,
            &pb::PlanNetworkPolicyMutationRequest {
                stable_id: "boundary:e2e-allowlist".to_string(),
                owner_scope_key: "instance".to_string(),
                name: "Corp Allowlist".to_string(),
                kind: "source_allowlist".to_string(),
                identity: Some(pb::NetworkPolicyIdentity {
                    identity: Some(pb::network_policy_identity::Identity::SourceAllowlistId(
                        "allowlist:corp".to_string(),
                    )),
                }),
                initial_revision: Some(pb::NetworkPolicyRevisionSpec {
                    protected_transport_required: false,
                    trusted_ingress: Some(pb::TrustedIngressConfiguration {
                        configuration: Some(
                            pb::trusted_ingress_configuration::Configuration::None(true),
                        ),
                    }),
                    source_allowlist_cidrs: vec!["10.0.0.0/8".to_string()],
                    probe_location_configuration_ref: "probe-location:us-east-1".to_string(),
                }),
                idempotency_key: "e2e-np-allowlist".to_string(),
                expected_resource_version: String::new(),
            },
        )
        .await,
    );
    let allowlist_resp: pb::NetworkPolicyResponse = connect_ok(
        &app,
        &bearer,
        pb::NETWORK_POLICY_SERVICE_CREATE_NETWORK_POLICY_PATH,
        &pb::ApplyNetworkPolicyMutationRequest {
            plan_id: allowlist_plan.plan_id,
            idempotency_key: "e2e-np-allowlist".to_string(),
            confirmation_hash: allowlist_plan.confirmation_hash,
        },
    )
    .await;
    assert_eq!(
        allowlist_resp
            .network_policy
            .expect("allowlist policy")
            .stable_id,
        "boundary:e2e-allowlist"
    );

    let vpc_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::NETWORK_POLICY_SERVICE_PLAN_CREATE_NETWORK_POLICY_PATH,
            &pb::PlanNetworkPolicyMutationRequest {
                stable_id: "boundary:e2e-vpc".to_string(),
                owner_scope_key: "instance".to_string(),
                name: "Prod VPC".to_string(),
                kind: "vpc".to_string(),
                identity: Some(pb::NetworkPolicyIdentity {
                    identity: Some(pb::network_policy_identity::Identity::ProviderNetwork(
                        pb::ProviderNetworkIdentity {
                            provider: "aws".to_string(),
                            account_or_tenant: "123456789012".to_string(),
                            resource_id: "vpc-0123456789abcdef0".to_string(),
                            listener_id: String::new(),
                        },
                    )),
                }),
                initial_revision: Some(pb::NetworkPolicyRevisionSpec {
                    protected_transport_required: false,
                    trusted_ingress: Some(pb::TrustedIngressConfiguration {
                        configuration: Some(
                            pb::trusted_ingress_configuration::Configuration::None(true),
                        ),
                    }),
                    source_allowlist_cidrs: Vec::new(),
                    probe_location_configuration_ref: "probe-location:us-east-1".to_string(),
                }),
                idempotency_key: "e2e-np-vpc".to_string(),
                expected_resource_version: String::new(),
            },
        )
        .await,
    );
    let vpc_resp: pb::NetworkPolicyResponse = connect_ok(
        &app,
        &bearer,
        pb::NETWORK_POLICY_SERVICE_CREATE_NETWORK_POLICY_PATH,
        &pb::ApplyNetworkPolicyMutationRequest {
            plan_id: vpc_plan.plan_id,
            idempotency_key: "e2e-np-vpc".to_string(),
            confirmation_hash: vpc_plan.confirmation_hash,
        },
    )
    .await;
    let vpc_policy = vpc_resp.network_policy.expect("vpc policy");
    assert_eq!(vpc_policy.stable_id, "boundary:e2e-vpc");

    // 3. Domain create + VerifyDomain decoding strictly as OperationResponse.
    let domain_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::DOMAIN_SERVICE_PLAN_CREATE_DOMAIN_PATH,
            &pb::PlanDomainMutationRequest {
                owner_scope_key: "instance".to_string(),
                hostname: "cdn.e2e.example.test".to_string(),
                idempotency_key: "e2e-domain-create".to_string(),
                expected_resource_version: String::new(),
            },
        )
        .await,
    );
    let domain_resp: pb::DomainResponse = connect_ok(
        &app,
        &bearer,
        pb::DOMAIN_SERVICE_CREATE_DOMAIN_PATH,
        &pb::ApplyDomainMutationRequest {
            plan_id: domain_plan.plan_id,
            idempotency_key: "e2e-domain-create".to_string(),
            confirmation_hash: domain_plan.confirmation_hash,
        },
    )
    .await;
    let domain = domain_resp.domain.expect("created domain");

    let verify_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::DOMAIN_SERVICE_PLAN_VERIFY_DOMAIN_PATH,
            &pb::PlanVerifyDomainRequest {
                stable_id: domain.stable_id.clone(),
                expected_resource_version: domain.resource_version.clone(),
                idempotency_key: "e2e-domain-verify".to_string(),
            },
        )
        .await,
    );
    let verify_op: pb::OperationResponse = connect_ok(
        &app,
        &bearer,
        pb::DOMAIN_SERVICE_VERIFY_DOMAIN_PATH,
        &topology_apply(&verify_plan, "e2e-domain-verify"),
    )
    .await;
    assert!(
        verify_op.operation.is_some(),
        "VerifyDomain must decode strictly as OperationResponse"
    );

    // 4. Endpoint create (`update_mask: []`, HTTP `tls: None`) + Stage generation (leaf `update_mask`) + ActivateEndpointGeneration decoding strictly as `EndpointResponse`.
    verify_and_activate_boundary(&db, "boundary:e2e-allowlist").await;

    let ep_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::DELIVERY_SERVICE_PLAN_CREATE_ENDPOINT_PATH,
            &pb::PlanEndpointMutationRequest {
                stable_id: "endpoint:e2e-http".to_string(),
                owner_scope_key: "instance".to_string(),
                scheme: "http".to_string(),
                host: Some(pb::EndpointHost {
                    host: Some(pb::endpoint_host::Host::Ipv4(vec![127, 0, 0, 1])),
                }),
                effective_port: 8080,
                network_policy_id: "boundary:e2e-allowlist".to_string(),
                revision: Some(pb::EndpointRevisionSpec {
                    boundary_revision: 1,
                    ingress_kind: pb::EndpointIngressKind::Layer7 as i32,
                    listener_configuration_ref: "listener:http-v1".to_string(),
                    tls: None,
                    probe_configuration_ref: probe_configuration_json(1),
                }),
                carry_forward_consumer_scopes: Vec::new(),
                expected_resource_version: String::new(),
                idempotency_key: "e2e-ep-create".to_string(),
                update_mask: Vec::new(),
            },
        )
        .await,
    );
    let ep_resp: pb::EndpointResponse = connect_ok(
        &app,
        &bearer,
        pb::DELIVERY_SERVICE_CREATE_ENDPOINT_PATH,
        &pb::ApplyEndpointMutationRequest {
            plan_id: ep_plan.plan_id,
            idempotency_key: "e2e-ep-create".to_string(),
            confirmation_hash: ep_plan.confirmation_hash,
        },
    )
    .await;
    let endpoint = ep_resp.endpoint.expect("created endpoint");
    assert_eq!(endpoint.stable_id, "endpoint:e2e-http");

    let stage_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::DELIVERY_SERVICE_PLAN_STAGE_ENDPOINT_GENERATION_PATH,
            &pb::PlanStageEndpointGenerationRequest {
                endpoint_id: endpoint.stable_id.clone(),
                revision: Some(pb::EndpointRevisionSpec {
                    boundary_revision: 1,
                    ingress_kind: pb::EndpointIngressKind::Layer7 as i32,
                    listener_configuration_ref: "listener:http-v2".to_string(),
                    tls: None,
                    probe_configuration_ref: probe_configuration_json(2),
                }),
                carry_forward_consumer_scopes: Vec::new(),
                expected_resource_version: endpoint.resource_version.clone(),
                idempotency_key: "e2e-ep-stage".to_string(),
                update_mask: vec![
                    "revision.boundary_revision".to_string(),
                    "revision.ingress_kind".to_string(),
                    "revision.listener_configuration_ref".to_string(),
                    "revision.probe_configuration_ref".to_string(),
                ],
            },
        )
        .await,
    );
    let staged_resp: pb::EndpointGenerationResponse = connect_ok(
        &app,
        &bearer,
        pb::DELIVERY_SERVICE_STAGE_ENDPOINT_GENERATION_PATH,
        &pb::ApplyEndpointGenerationRequest {
            plan_id: stage_plan.plan_id,
            idempotency_key: "e2e-ep-stage".to_string(),
            confirmation_hash: stage_plan.confirmation_hash,
        },
    )
    .await;
    let staged_gen = staged_resp
        .generation
        .expect("staged generation")
        .generation;

    // Fetch current endpoint resource_version after staging.
    let ep_latest: pb::EndpointResponse = connect_ok(
        &app,
        &bearer,
        pb::DELIVERY_SERVICE_GET_ENDPOINT_PATH,
        &pb::GetTopologyResourceRequest {
            stable_id: endpoint.stable_id.clone(),
        },
    )
    .await;
    let ep_version = ep_latest.endpoint.expect("endpoint").resource_version;

    let activate_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::DELIVERY_SERVICE_PLAN_ACTIVATE_ENDPOINT_GENERATION_PATH,
            &pb::PlanActivateEndpointGenerationRequest {
                endpoint_id: endpoint.stable_id.clone(),
                generation: staged_gen,
                expected_resource_version: ep_version,
                idempotency_key: "e2e-ep-activate".to_string(),
            },
        )
        .await,
    );
    let activated_ep: pb::EndpointResponse = connect_ok(
        &app,
        &bearer,
        pb::DELIVERY_SERVICE_ACTIVATE_ENDPOINT_GENERATION_PATH,
        &pb::ApplyEndpointGenerationRequest {
            plan_id: activate_plan.plan_id,
            idempotency_key: "e2e-ep-activate".to_string(),
            confirmation_hash: activate_plan.confirmation_hash,
        },
    )
    .await;
    assert_eq!(
        activated_ep
            .endpoint
            .expect("ActivateEndpointGeneration must decode strictly as EndpointResponse")
            .desired_generation,
        staged_gen
    );

    // 5. Consumer-scope grant with `expected_resource_version: ""`.
    let grant_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::BINDING_SERVICE_PLAN_GRANT_BINDING_SCOPE_PATH,
            &pb::PlanConsumerScopeGrantRequest {
                resource_kind: "binding".to_string(),
                resource_stable_id: binding.stable_id.clone(),
                resource_generation: 0,
                consumer_scope_key: reg_owner_scope.clone(),
                expected_resource_version: String::new(),
                idempotency_key: "e2e-grant-binding".to_string(),
                pin_resolutions: Vec::new(),
            },
        )
        .await,
    );
    let grant_resp: pb::ConsumerScopeGrantResponse = connect_ok(
        &app,
        &bearer,
        pb::BINDING_SERVICE_GRANT_BINDING_SCOPE_PATH,
        &pb::ApplyConsumerScopeGrantRequest {
            plan_id: grant_plan.plan_id,
            idempotency_key: "e2e-grant-binding".to_string(),
            confirmation_hash: grant_plan.confirmation_hash,
        },
    )
    .await;
    assert_eq!(
        grant_resp.grant.expect("grant").consumer_scope_key,
        reg_owner_scope
    );

    // Also grant endpoint generation to the registry's owner scope so delivery destination can reference it.
    let ep_grant_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::DELIVERY_SERVICE_PLAN_GRANT_ENDPOINT_SCOPE_PATH,
            &pb::PlanConsumerScopeGrantRequest {
                resource_kind: "endpoint".to_string(),
                resource_stable_id: endpoint.stable_id.clone(),
                resource_generation: staged_gen,
                consumer_scope_key: reg_owner_scope.clone(),
                expected_resource_version: String::new(),
                idempotency_key: "e2e-grant-ep".to_string(),
                pin_resolutions: Vec::new(),
            },
        )
        .await,
    );
    let _: pb::ConsumerScopeGrantResponse = connect_ok(
        &app,
        &bearer,
        pb::DELIVERY_SERVICE_GRANT_ENDPOINT_SCOPE_PATH,
        &pb::ApplyConsumerScopeGrantRequest {
            plan_id: ep_grant_plan.plan_id,
            idempotency_key: "e2e-grant-ep".to_string(),
            confirmation_hash: ep_grant_plan.confirmation_hash,
        },
    )
    .await;

    // Create a placement on the registry so PlacementPolicy and DeliveryDestination can reference it.
    let surface_ref = pb::SurfaceRef {
        target: Some(pb::surface_ref::Target::RegistrySlug(registry.slug.clone())),
    };
    let place_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::TOPOLOGY_SERVICE_PLAN_CREATE_PLACEMENT_PATH,
            &pb::PlanCreatePlacementRequest {
                surface: Some(surface_ref.clone()),
                name: "primary".to_string(),
                binding_id: binding.stable_id.clone(),
                prefix: "core".to_string(),
                kind: "complete".to_string(),
                desired_state: "active".to_string(),
                desired_read_enabled: Some(true),
                read_order: Some(1),
                hash_range: None,
                requires_conditional_writes: false,
                expected_resource_version: String::new(),
                idempotency_key: "e2e-place-primary".to_string(),
            },
        )
        .await,
    );
    let _: pb::PlacementResponse = connect_ok(
        &app,
        &bearer,
        pb::TOPOLOGY_SERVICE_CREATE_PLACEMENT_PATH,
        &topology_apply(&place_plan, "e2e-place-primary"),
    )
    .await;

    // 6. Placement Policy create with `expected_resource_version: Some("0")`.
    let pp_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::TOPOLOGY_SERVICE_PLAN_CREATE_PLACEMENT_POLICY_PATH,
            &pb::PlanPlacementPolicyMutationRequest {
                surface: Some(surface_ref.clone()),
                policy_id: "policy:e2e-failover".to_string(),
                name: "Primary Failover".to_string(),
                desired: Some(pb::PlacementPolicyRevisionSpec {
                    selector: Some(
                        pb::placement_policy_revision_spec::Selector::OrderedFailover(
                            pb::OrderedFailoverPlacementPolicy {
                                replica_groups: vec![pb::PlacementPolicyReplicaGroup {
                                    placement_names: vec!["primary".to_string()],
                                    access_class: pb::AccessClass::Unspecified as i32,
                                    hash_range: None,
                                }],
                            },
                        ),
                    ),
                    failure_contract: Some(pb::PolicyFailureContract {
                        retry_on: vec![pb::PolicyRetryCondition::ConnectFailure as i32],
                    }),
                }),
                expected_resource_version: Some("0".to_string()),
                idempotency_key: "e2e-pp-create".to_string(),
            },
        )
        .await,
    );
    let pp_resp: pb::PlacementPolicyResponse = connect_ok(
        &app,
        &bearer,
        pb::TOPOLOGY_SERVICE_CREATE_PLACEMENT_POLICY_PATH,
        &topology_apply(&pp_plan, "e2e-pp-create"),
    )
    .await;
    assert_eq!(
        pp_resp.policy.expect("placement policy").stable_id,
        "policy:e2e-failover"
    );

    // 7. Delivery Destination rejects `"oci"` audience and accepts `["git", "web"]`.
    let oci_rejected = connect_raw(
        &app,
        &bearer,
        pb::DELIVERY_SERVICE_PLAN_DELIVERY_DESTINATION_PATH,
        &pb::PlanDeliveryDestinationRequest {
            intent: Some(pb::DeliveryDestinationIntent {
                surface: Some(surface_ref.clone()),
                owner_scope_key: reg_owner_scope.clone(),
                endpoint: Some(pb::delivery_destination_intent::Endpoint::ExistingEndpoint(
                    pb::DeliveryEndpointReference {
                        endpoint_id: endpoint.stable_id.clone(),
                        generation: staged_gen,
                    },
                )),
                placement_name: "primary".to_string(),
                client_base_path: "/cdn".to_string(),
                access_policy: Some(pb::DeliveryAccessPolicy {
                    policy: Some(pb::delivery_access_policy::Policy::Public(true)),
                }),
                capabilities: Some(pb::RouteCapabilities {
                    serves_git: true,
                    serves_cache: false,
                    serves_web: true,
                    serves_oci: true,
                }),
                audiences: vec!["oci".to_string()],
            }),
            idempotency_key: "e2e-dest-oci".to_string(),
            expected_resource_version: String::new(),
        },
    )
    .await;
    assert_eq!(
        oci_rejected.status,
        StatusCode::BAD_REQUEST,
        "DeliveryDestination must reject 'oci' audience"
    );

    let git_web_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::DELIVERY_SERVICE_PLAN_DELIVERY_DESTINATION_PATH,
            &pb::PlanDeliveryDestinationRequest {
                intent: Some(pb::DeliveryDestinationIntent {
                    surface: Some(surface_ref),
                    owner_scope_key: reg_owner_scope,
                    endpoint: Some(pb::delivery_destination_intent::Endpoint::ExistingEndpoint(
                        pb::DeliveryEndpointReference {
                            endpoint_id: endpoint.stable_id,
                            generation: staged_gen,
                        },
                    )),
                    placement_name: "primary".to_string(),
                    client_base_path: "/cdn".to_string(),
                    access_policy: Some(pb::DeliveryAccessPolicy {
                        policy: Some(pb::delivery_access_policy::Policy::Public(true)),
                    }),
                    capabilities: Some(pb::RouteCapabilities {
                        serves_git: true,
                        serves_cache: false,
                        serves_web: true,
                        serves_oci: false,
                    }),
                    audiences: vec!["git".to_string(), "web".to_string()],
                }),
                idempotency_key: "e2e-dest-git-web".to_string(),
                expected_resource_version: String::new(),
            },
        )
        .await,
    );
    assert!(!git_web_plan.plan_id.is_empty());
}

#[tokio::test]
async fn cache_gc_retention_and_integrations() {
    let db = Arc::new(Database::open_in_memory().await.expect("open db"));
    let app = router(app_state_with_queue(Arc::clone(&db), None).await).await;
    provision_password_user(&db, "cache@acme.test", "cache-pass-1234", Some("owner")).await;

    let (cookie, secret) = password_login(&app, "cache@acme.test", "cache-pass-1234").await;
    let bearer = exchange_session_token(&app, &cookie, &secret, "/-/instance")
        .await
        .access_token;

    let (_org, registry, cache) = create_org_project_registry_and_cache(&app, &bearer).await;

    // 1. Retention subscription with `removal_grace_seconds: 0`.
    let sub_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::CACHE_INTEGRATION_SERVICE_PLAN_SET_RETENTION_SUBSCRIPTION_PATH,
            &pb::PlanRetentionSubscriptionRequest {
                cache_id: cache.slug.clone(),
                registry_id: registry.slug.clone(),
                desired: Some(pb::RetentionSubscriptionSpec {
                    selector: Some(pb::RetentionSelector {
                        current_catalog: true,
                        ..Default::default()
                    }),
                    removal_grace_seconds: 0,
                }),
                expected_resource_version: String::new(),
                idempotency_key: "e2e-ret-sub".to_string(),
            },
        )
        .await,
    );
    let sub_resp: pb::RetentionSubscriptionResponse = connect_ok(
        &app,
        &bearer,
        pb::CACHE_INTEGRATION_SERVICE_SET_RETENTION_SUBSCRIPTION_PATH,
        &pb::ApplyCachePlanRequest {
            plan_id: sub_plan.plan_id,
            idempotency_key: "e2e-ret-sub".to_string(),
            confirmation_hash: sub_plan.confirmation_hash,
        },
    )
    .await;
    assert_eq!(
        sub_resp
            .subscription
            .expect("subscription")
            .desired
            .expect("desired")
            .removal_grace_seconds,
        0
    );

    // 2. Manual retention root create & list.
    let root_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::BINARY_CACHE_SERVICE_PLAN_CREATE_MANUAL_RETENTION_ROOT_PATH,
            &pb::PlanManualRetentionRootRequest {
                cache_id: cache.slug.clone(),
                store_hash: "00000000000000000000000000000001".to_string(),
                reason: "pin critical toolchain artifact".to_string(),
                lease_until: None,
                idempotency_key: "e2e-manual-root".to_string(),
                expected_resource_version: String::new(),
            },
        )
        .await,
    );
    let created_root: pb::RetentionRootResponse = connect_ok(
        &app,
        &bearer,
        pb::BINARY_CACHE_SERVICE_CREATE_MANUAL_RETENTION_ROOT_PATH,
        &pb::ApplyCachePlanRequest {
            plan_id: root_plan.plan_id,
            idempotency_key: "e2e-manual-root".to_string(),
            confirmation_hash: root_plan.confirmation_hash,
        },
    )
    .await;
    let root_id = created_root.root.expect("manual root").root_id;

    let roots_list: pb::ListRetentionRootsResponse = connect_ok(
        &app,
        &bearer,
        pb::BINARY_CACHE_SERVICE_LIST_RETENTION_ROOTS_PATH,
        &pb::ListRetentionRootsRequest {
            cache_id: cache.slug.clone(),
            page_size: 50,
            page_token: String::new(),
        },
    )
    .await;
    assert!(
        roots_list.roots.iter().any(|root| root.root_id == root_id),
        "created manual retention root must appear in ListRetentionRoots"
    );

    // 3. GC policy with `retry_max >= retry_initial` and `0` grace.
    let current_gc: pb::GetCacheGcPolicyResponse = connect_ok(
        &app,
        &bearer,
        pb::BINARY_CACHE_SERVICE_GET_CACHE_GC_POLICY_PATH,
        &pb::GetCacheGcPolicyRequest {
            cache_id: cache.slug.clone(),
        },
    )
    .await;
    let gc_version = current_gc
        .policy
        .expect("default GC policy")
        .resource_version;

    let gc_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::BINARY_CACHE_SERVICE_PLAN_SET_CACHE_GC_POLICY_PATH,
            &pb::PlanSetCacheGcPolicyRequest {
                cache_id: cache.slug.clone(),
                desired: Some(pb::CacheGcPolicy {
                    unreferenced_grace_seconds: 0,
                    soft_max_bytes: None,
                    soft_max_objects: None,
                    schedule: "3600".to_string(),
                    deletion_concurrency: 4,
                    retry_initial_seconds: 30,
                    retry_max_seconds: 300,
                    retry_max_attempts: 5,
                    tombstone_retention_seconds: 86_400,
                    policy_version: 0,
                    resource_version: String::new(),
                }),
                expected_resource_version: gc_version,
                idempotency_key: "e2e-gc-policy".to_string(),
                update_mask: Vec::new(),
            },
        )
        .await,
    );
    let updated_gc: pb::GetCacheGcPolicyResponse = connect_ok(
        &app,
        &bearer,
        pb::BINARY_CACHE_SERVICE_SET_CACHE_GC_POLICY_PATH,
        &pb::ApplyCachePlanRequest {
            plan_id: gc_plan.plan_id,
            idempotency_key: "e2e-gc-policy".to_string(),
            confirmation_hash: gc_plan.confirmation_hash,
        },
    )
    .await;
    let applied_policy = updated_gc.policy.expect("updated GC policy");
    assert_eq!(applied_policy.unreferenced_grace_seconds, 0);
    assert!(applied_policy.retry_max_seconds >= applied_policy.retry_initial_seconds);

    // 4. ListRegistryCacheIntegrations returns HTTP 200 with typed response containing the cache.
    let integrations: pb::ListCacheIntegrationsResponse = connect_ok(
        &app,
        &bearer,
        pb::CACHE_INTEGRATION_SERVICE_LIST_REGISTRY_CACHE_INTEGRATIONS_PATH,
        &pb::ListRegistryCacheIntegrationsRequest {
            registry_id: registry.slug,
            page_size: 50,
            page_token: String::new(),
        },
    )
    .await;
    assert!(
        integrations
            .integrations
            .iter()
            .any(|item| item.cache_id == cache.slug),
        "expected integration entry for {}",
        cache.slug
    );
}

#[tokio::test]
async fn registry_mirror_assessments_oci_signing_maintenance_and_instance_oci_routes() {
    let db = Arc::new(Database::open_in_memory().await.expect("open db"));
    let queue = Arc::new(RecordingQueue::default());
    let app = router(
        app_state_with_queue(Arc::clone(&db), Some(Arc::clone(&queue) as Arc<dyn Queue>)).await,
    )
    .await;
    provision_password_user(&db, "ops@acme.test", "ops-pass-1234", Some("owner")).await;

    let (cookie, secret) = password_login(&app, "ops@acme.test", "ops-pass-1234").await;
    let bearer = exchange_session_token(&app, &cookie, &secret, "/-/instance")
        .await
        .access_token;

    let (_org, registry, _cache) = create_org_project_registry_and_cache(&app, &bearer).await;

    // 1. Registry mirror: `signature_policy: "allow_unsigned"` + `pull-through` `interval_seconds: 0`.
    let mirror_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::REGISTRY_MIRROR_SERVICE_PLAN_SET_REGISTRY_MIRROR_PATH,
            &pb::PlanRegistryMirrorMutationRequest {
                registry_id: registry.slug.clone(),
                desired: Some(pb::RegistryMirrorSpec {
                    source_url: "https://upstream.example.test/registry.git".to_string(),
                    refspec: "refs/heads/*:refs/heads/*".to_string(),
                    auth_secret_ref: String::new(),
                    interval_seconds: 0,
                    signature_policy: "allow_unsigned".to_string(),
                    mode: pb::RegistryMirrorMode::PullThrough as i32,
                }),
                expected_resource_version: None,
                update_mask: Vec::new(),
                idempotency_key: "e2e-mirror-set".to_string(),
            },
        )
        .await,
    );
    let mirror_resp: pb::RegistryMirrorResponse = connect_ok(
        &app,
        &bearer,
        pb::REGISTRY_MIRROR_SERVICE_SET_REGISTRY_MIRROR_PATH,
        &topology_apply(&mirror_plan, "e2e-mirror-set"),
    )
    .await;
    let mirror = mirror_resp.mirror.expect("registry mirror");
    assert_eq!(mirror.signature_policy, "allow_unsigned");
    assert_eq!(mirror.interval_seconds, 0);

    // 2. Assessment disposition: rejects `"false_positive"`, accepts `"not-affected"`.
    let bad_disposition = connect_raw(
        &app,
        &bearer,
        pb::ASSESSMENT_SERVICE_PLAN_CREATE_ASSESSMENT_DISPOSITION_PATH,
        &pb::PlanCreateAssessmentDispositionRequest {
            registry_slug: registry.slug.clone(),
            subject_ref: "pkg:aos/curl@8.5.0".to_string(),
            advisory_id: "CVE-2026-0001".to_string(),
            decision: "false_positive".to_string(),
            justification: "not vulnerable in this configuration".to_string(),
            expires_at: aos_hub_model::clock::now_unix_secs() + 86_400,
            expected_resource_version: String::new(),
            idempotency_key: "e2e-disp-bad".to_string(),
        },
    )
    .await;
    assert_eq!(bad_disposition.status, StatusCode::BAD_REQUEST);

    let disp_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::ASSESSMENT_SERVICE_PLAN_CREATE_ASSESSMENT_DISPOSITION_PATH,
            &pb::PlanCreateAssessmentDispositionRequest {
                registry_slug: registry.slug.clone(),
                subject_ref: "pkg:aos/curl@8.5.0".to_string(),
                advisory_id: "CVE-2026-0001".to_string(),
                decision: "not-affected".to_string(),
                justification: "vulnerable feature disabled at compile time".to_string(),
                expires_at: aos_hub_model::clock::now_unix_secs() + 86_400,
                expected_resource_version: String::new(),
                idempotency_key: "e2e-disp-ok".to_string(),
            },
        )
        .await,
    );
    let disp_resp: pb::AssessmentDispositionResponse = connect_ok(
        &app,
        &bearer,
        pb::ASSESSMENT_SERVICE_CREATE_ASSESSMENT_DISPOSITION_PATH,
        &topology_apply(&disp_plan, "e2e-disp-ok"),
    )
    .await;
    assert_eq!(
        disp_resp.disposition.expect("disposition").decision,
        "not-affected"
    );

    // 3. GetContainerNamespace / SetContainerNamespace.
    let ns_before: pb::ContainerNamespaceResponse = connect_ok(
        &app,
        &bearer,
        pb::CONTAINER_SERVICE_GET_CONTAINER_NAMESPACE_PATH,
        &pb::GetContainerNamespaceRequest {
            registry: registry.slug.clone(),
        },
    )
    .await;
    let ns_state = ns_before.namespace.expect("namespace");
    assert!(!ns_state.enabled);

    let ns_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::CONTAINER_SERVICE_PLAN_SET_CONTAINER_NAMESPACE_PATH,
            &pb::PlanSetContainerNamespaceRequest {
                registry: registry.slug.clone(),
                enabled: true,
                expected_resource_version: ns_state.resource_version,
                idempotency_key: "e2e-ns-enable".to_string(),
            },
        )
        .await,
    );
    let ns_after: pb::ContainerNamespaceResponse = connect_ok(
        &app,
        &bearer,
        pb::CONTAINER_SERVICE_SET_CONTAINER_NAMESPACE_PATH,
        &topology_apply(&ns_plan, "e2e-ns-enable"),
    )
    .await;
    assert!(ns_after.namespace.expect("updated namespace").enabled);

    // 4. Signing key enrollment + `registry_publication` & `channel_frontier` usage.
    let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
    let pub_bytes = signing_key.verifying_key().to_bytes();
    let canonical_pub = base64::engine::general_purpose::STANDARD_NO_PAD.encode(pub_bytes);
    let fingerprint = hex::encode(Sha256::digest(pub_bytes));

    // Index a tiny signed fixture into the registry so its `stable` channel exists for `channel_frontier`.
    let dir = tempfile::tempdir().expect("tempdir");
    let surface = dir.path().join("surface");
    std::fs::create_dir_all(&surface).expect("mkdir surface");
    let fixture = common::standard_registry(&surface);
    let update_reg_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::REGISTRY_SERVICE_PLAN_UPDATE_REGISTRY_PATH,
            &pb::PlanUpdateRegistryRequest {
                slug: registry.slug.clone(),
                visibility: "public".to_string(),
                crawl_policy: String::new(),
                llms_txt_body: String::new(),
                trust_keys: vec![fixture.trust_key.clone()],
                update_mask: vec!["trust_keys".to_string()],
                expected_resource_version: registry.resource_version.clone(),
                idempotency_key: "e2e-reg-trust-key".to_string(),
            },
        )
        .await,
    );
    let _: pb::RegistryResponse = connect_ok(
        &app,
        &bearer,
        pb::REGISTRY_SERVICE_UPDATE_REGISTRY_PATH,
        &pb::ApplyRegistryMutationRequest {
            plan_id: update_reg_plan.plan_id,
            idempotency_key: "e2e-reg-trust-key".to_string(),
            confirmation_hash: update_reg_plan.confirmation_hash,
        },
    )
    .await;
    let reg_record = db
        .registry_by_slug(&registry.slug)
        .await
        .expect("lookup registry")
        .expect("registry record");
    index_and_record(&db, &LocalFsFetch::new(&surface), &reg_record)
        .await
        .expect("index signed fixture into registry");

    let enroll_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::SIGNING_KEY_SERVICE_PLAN_ENROLL_SIGNING_KEY_PATH,
            &pb::PlanSigningKeyMutationRequest {
                scope_key: reg_record.owner_scope_key.clone(),
                name: "release-key".to_string(),
                public_key: canonical_pub,
                public_key_fingerprint: fingerprint,
                custody: "external".to_string(),
                expected_resource_version: String::new(),
                idempotency_key: "e2e-key-enroll".to_string(),
            },
        )
        .await,
    );
    let enrolled: pb::SigningKeyResponse = connect_ok(
        &app,
        &bearer,
        pb::SIGNING_KEY_SERVICE_ENROLL_SIGNING_KEY_PATH,
        &topology_apply(&enroll_plan, "e2e-key-enroll"),
    )
    .await;
    let key = enrolled.signing_key.expect("enrolled signing key");

    let key_generation = key
        .latest_generation
        .as_ref()
        .expect("latest signing key generation")
        .generation;

    let channel_consumer_id = format!("channel:{}:stable", registry.stable_id);
    for (purpose, consumer_id) in [
        ("registry_publication", registry.stable_id.as_str()),
        ("channel_frontier", channel_consumer_id.as_str()),
    ] {
        let idem = format!("e2e-key-usage-{purpose}");
        let usage_plan = require_plan(
            connect_ok(
                &app,
                &bearer,
                pb::SIGNING_KEY_SERVICE_PLAN_SET_SIGNING_KEY_USAGE_PATH,
                &pb::PlanSigningKeyUsageRequest {
                    consumer_stable_id: consumer_id.to_string(),
                    purpose: purpose.to_string(),
                    signing_key_stable_id: key.stable_id.clone(),
                    signing_key_generation: key_generation,
                    state: "active".to_string(),
                    expected_resource_version: "absent".to_string(),
                    idempotency_key: idem.clone(),
                },
            )
            .await,
        );
        let usage_resp: pb::SigningKeyUsageResponse = connect_ok(
            &app,
            &bearer,
            pb::SIGNING_KEY_SERVICE_SET_SIGNING_KEY_USAGE_PATH,
            &topology_apply(&usage_plan, &idem),
        )
        .await;
        assert_eq!(usage_resp.usage.expect("signing usage").purpose, purpose);
    }

    // 5. TriggerInstanceMaintenance.
    let maint_resp: pb::InstanceMaintenanceTriggerResponse = connect_ok(
        &app,
        &bearer,
        pb::INSTANCE_SERVICE_TRIGGER_INSTANCE_MAINTENANCE_PATH,
        &pb::TriggerInstanceMaintenanceRequest {
            job: "run_topology_probes".to_string(),
        },
    )
    .await;
    assert_eq!(maint_resp.job, "run_topology_probes");
    assert_eq!(
        queue
            .jobs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len(),
        1
    );

    // 6. InstanceOciRoute list -> plan/create -> get -> list -> plan/update (disable) -> plan/delete -> list.
    // First create a hub endpoint for the instance OCI route.
    let np_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::NETWORK_POLICY_SERVICE_PLAN_CREATE_NETWORK_POLICY_PATH,
            &pb::PlanNetworkPolicyMutationRequest {
                stable_id: "boundary:e2e-oci".to_string(),
                owner_scope_key: "instance".to_string(),
                name: "OCI Ingress".to_string(),
                kind: "source_allowlist".to_string(),
                identity: Some(pb::NetworkPolicyIdentity {
                    identity: Some(pb::network_policy_identity::Identity::SourceAllowlistId(
                        "allowlist:oci".to_string(),
                    )),
                }),
                initial_revision: Some(pb::NetworkPolicyRevisionSpec {
                    protected_transport_required: true,
                    trusted_ingress: Some(pb::TrustedIngressConfiguration {
                        configuration: Some(
                            pb::trusted_ingress_configuration::Configuration::None(true),
                        ),
                    }),
                    source_allowlist_cidrs: Vec::new(),
                    probe_location_configuration_ref: "probe-location:us-east-1".to_string(),
                }),
                idempotency_key: "e2e-oci-np".to_string(),
                expected_resource_version: String::new(),
            },
        )
        .await,
    );
    let _: pb::NetworkPolicyResponse = connect_ok(
        &app,
        &bearer,
        pb::NETWORK_POLICY_SERVICE_CREATE_NETWORK_POLICY_PATH,
        &pb::ApplyNetworkPolicyMutationRequest {
            plan_id: np_plan.plan_id,
            idempotency_key: "e2e-oci-np".to_string(),
            confirmation_hash: np_plan.confirmation_hash,
        },
    )
    .await;
    verify_and_activate_boundary(&db, "boundary:e2e-oci").await;

    let ep_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::DELIVERY_SERVICE_PLAN_CREATE_ENDPOINT_PATH,
            &pb::PlanEndpointMutationRequest {
                stable_id: "endpoint:e2e-oci-root".to_string(),
                owner_scope_key: "instance".to_string(),
                scheme: "http".to_string(),
                host: Some(pb::EndpointHost {
                    host: Some(pb::endpoint_host::Host::Ipv4(vec![127, 0, 0, 1])),
                }),
                effective_port: 5000,
                network_policy_id: "boundary:e2e-oci".to_string(),
                revision: Some(pb::EndpointRevisionSpec {
                    boundary_revision: 1,
                    ingress_kind: pb::EndpointIngressKind::Hub as i32,
                    listener_configuration_ref: "listener:oci".to_string(),
                    tls: None,
                    probe_configuration_ref: probe_configuration_json(3),
                }),
                carry_forward_consumer_scopes: Vec::new(),
                expected_resource_version: String::new(),
                idempotency_key: "e2e-oci-ep".to_string(),
                update_mask: Vec::new(),
            },
        )
        .await,
    );
    let _: pb::EndpointResponse = connect_ok(
        &app,
        &bearer,
        pb::DELIVERY_SERVICE_CREATE_ENDPOINT_PATH,
        &pb::ApplyEndpointMutationRequest {
            plan_id: ep_plan.plan_id,
            idempotency_key: "e2e-oci-ep".to_string(),
            confirmation_hash: ep_plan.confirmation_hash,
        },
    )
    .await;

    let initial_routes: pb::ListInstanceOciRoutesResponse = connect_ok(
        &app,
        &bearer,
        pb::INSTANCE_SERVICE_LIST_INSTANCE_OCI_ROUTES_PATH,
        &pb::ListInstanceOciRoutesRequest {
            page_size: 50,
            page_token: String::new(),
        },
    )
    .await;
    assert!(initial_routes.routes.is_empty());

    let create_oci_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::INSTANCE_SERVICE_PLAN_CREATE_INSTANCE_OCI_ROUTE_PATH,
            &pb::PlanInstanceOciRouteMutationRequest {
                stable_id: "instance-oci:e2e".to_string(),
                spec: Some(pb::InstanceOciRouteSpec {
                    endpoint_id: "endpoint:e2e-oci-root".to_string(),
                    endpoint_generation: 1,
                    access_policy: Some(pb::DeliveryAccessPolicy {
                        policy: Some(pb::delivery_access_policy::Policy::Public(true)),
                    }),
                    default_registry: registry.slug.clone(),
                    enabled: true,
                }),
                expected_resource_version: String::new(),
                idempotency_key: "e2e-oci-create".to_string(),
                update_mask: Vec::new(),
                bind_existing_reservation: false,
            },
        )
        .await,
    );
    let created_oci: pb::InstanceOciRouteResponse = connect_ok(
        &app,
        &bearer,
        pb::INSTANCE_SERVICE_CREATE_INSTANCE_OCI_ROUTE_PATH,
        &topology_apply(&create_oci_plan, "e2e-oci-create"),
    )
    .await;
    let oci_route = created_oci.route.expect("created instance OCI route");
    assert_eq!(oci_route.stable_id, "instance-oci:e2e");

    let fetched_oci: pb::InstanceOciRouteResponse = connect_ok(
        &app,
        &bearer,
        pb::INSTANCE_SERVICE_GET_INSTANCE_OCI_ROUTE_PATH,
        &pb::GetTopologyResourceRequest {
            stable_id: "instance-oci:e2e".to_string(),
        },
    )
    .await;
    assert_eq!(
        fetched_oci.route.expect("fetched route").stable_id,
        "instance-oci:e2e"
    );

    let listed_oci: pb::ListInstanceOciRoutesResponse = connect_ok(
        &app,
        &bearer,
        pb::INSTANCE_SERVICE_LIST_INSTANCE_OCI_ROUTES_PATH,
        &pb::ListInstanceOciRoutesRequest {
            page_size: 50,
            page_token: String::new(),
        },
    )
    .await;
    assert_eq!(listed_oci.routes.len(), 1);

    // Disable & clear default_registry before deletion.
    let update_oci_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::INSTANCE_SERVICE_PLAN_UPDATE_INSTANCE_OCI_ROUTE_PATH,
            &pb::PlanInstanceOciRouteMutationRequest {
                stable_id: "instance-oci:e2e".to_string(),
                spec: Some(pb::InstanceOciRouteSpec {
                    endpoint_id: "endpoint:e2e-oci-root".to_string(),
                    endpoint_generation: 1,
                    access_policy: Some(pb::DeliveryAccessPolicy {
                        policy: Some(pb::delivery_access_policy::Policy::Public(true)),
                    }),
                    default_registry: String::new(),
                    enabled: false,
                }),
                expected_resource_version: oci_route.resource_version,
                idempotency_key: "e2e-oci-disable".to_string(),
                update_mask: vec![
                    "spec.default_registry".to_string(),
                    "spec.enabled".to_string(),
                ],
                bind_existing_reservation: false,
            },
        )
        .await,
    );
    let disabled_oci: pb::InstanceOciRouteResponse = connect_ok(
        &app,
        &bearer,
        pb::INSTANCE_SERVICE_UPDATE_INSTANCE_OCI_ROUTE_PATH,
        &topology_apply(&update_oci_plan, "e2e-oci-disable"),
    )
    .await;
    let disabled_route = disabled_oci.route.expect("disabled instance OCI route");
    assert!(!disabled_route.spec.as_ref().expect("spec").enabled);

    let delete_oci_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::INSTANCE_SERVICE_PLAN_DELETE_INSTANCE_OCI_ROUTE_PATH,
            &pb::PlanDeleteTopologyResourceRequest {
                stable_id: "instance-oci:e2e".to_string(),
                expected_resource_version: Some(disabled_route.resource_version),
                idempotency_key: "e2e-oci-delete".to_string(),
            },
        )
        .await,
    );
    let deleted_oci: pb::DeleteTopologyResourceResponse = connect_ok(
        &app,
        &bearer,
        pb::INSTANCE_SERVICE_DELETE_INSTANCE_OCI_ROUTE_PATH,
        &pb::ApplyDeleteTopologyResourceRequest {
            plan_id: delete_oci_plan.plan_id,
            idempotency_key: "e2e-oci-delete".to_string(),
            confirmation_hash: delete_oci_plan.confirmation_hash,
        },
    )
    .await;
    assert!(deleted_oci.deleted);

    let final_routes: pb::ListInstanceOciRoutesResponse = connect_ok(
        &app,
        &bearer,
        pb::INSTANCE_SERVICE_LIST_INSTANCE_OCI_ROUTES_PATH,
        &pb::ListInstanceOciRoutesRequest {
            page_size: 50,
            page_token: String::new(),
        },
    )
    .await;
    assert!(final_routes.routes.is_empty());
}

#[tokio::test]
async fn ability_deployment_reporter_and_overlay_admin_e2e() {
    let db = Arc::new(Database::open_in_memory().await.expect("open db"));
    let app = router(app_state_with_queue(Arc::clone(&db), None).await).await;
    provision_password_user(&db, "admin@acme.test", "admin-secret-pass", Some("owner")).await;
    provision_password_user(&db, "viewer@acme.test", "viewer-secret-pass", None).await;

    let (admin_cookie, admin_secret) =
        password_login(&app, "admin@acme.test", "admin-secret-pass").await;
    let admin_bearer = exchange_session_token(&app, &admin_cookie, &admin_secret, "/-/instance")
        .await
        .access_token;

    let (_, registry, _) = create_org_project_registry_and_cache(&app, &admin_bearer).await;

    // 1. PlanConfigureReporter -> ConfigureReporter (initial enrollment at version 0 -> 1).
    let enroll_plan = require_plan(
        connect_ok(
            &app,
            &admin_bearer,
            pb::ABILITY_DEPLOYMENT_SERVICE_PLAN_CONFIGURE_REPORTER_PATH,
            &pb::PlanConfigureAbilityDeploymentReporterRequest {
                registry: registry.slug.clone(),
                deployment: "production".to_string(),
                principal_kind: "user".to_string(),
                principal_ref: "admin@acme.test".to_string(),
                enabled: true,
                expected_resource_version: 0,
                idempotency_key: "e2e-ability-enroll".to_string(),
            },
        )
        .await,
    );
    let enrolled: pb::AbilityDeploymentReporter = connect_ok(
        &app,
        &admin_bearer,
        pb::ABILITY_DEPLOYMENT_SERVICE_CONFIGURE_REPORTER_PATH,
        &topology_apply(&enroll_plan, "e2e-ability-enroll"),
    )
    .await;
    assert_eq!(enrolled.registry, registry.slug);
    assert_eq!(enrolled.deployment, "production");
    assert_eq!(enrolled.principal_kind, "user");
    assert_eq!(enrolled.principal_ref, "admin@acme.test");
    assert!(enrolled.enabled);
    assert_eq!(enrolled.resource_version, 1);

    // 2. Stale expected_resource_version fails with failed_precondition (HTTP 400 in Connect).
    let stale_plan = connect_raw(
        &app,
        &admin_bearer,
        pb::ABILITY_DEPLOYMENT_SERVICE_PLAN_CONFIGURE_REPORTER_PATH,
        &pb::PlanConfigureAbilityDeploymentReporterRequest {
            registry: registry.slug.clone(),
            deployment: "production".to_string(),
            principal_kind: "user".to_string(),
            principal_ref: "admin@acme.test".to_string(),
            enabled: true,
            expected_resource_version: 0,
            idempotency_key: "e2e-ability-stale".to_string(),
        },
    )
    .await;
    assert_eq!(stale_plan.status, StatusCode::BAD_REQUEST);
    assert!(
        stale_plan.body.contains("failed_precondition"),
        "expected failed_precondition in Connect error body, got: {}",
        stale_plan.body
    );

    // 3. GetPackageOverlay returns 404 when no fresh overlay exists yet, and 403 for unprivileged callers.
    let missing_overlay = connect_raw(
        &app,
        &admin_bearer,
        pb::ABILITY_DEPLOYMENT_SERVICE_GET_PACKAGE_OVERLAY_PATH,
        &pb::GetPackageAbilityDeploymentRequest {
            registry: registry.slug.clone(),
            deployment: "production".to_string(),
            registry_commit: "0".repeat(64),
            package: "nginx".to_string(),
            version: "1.27.0".to_string(),
            platform: "x86_64-linux".to_string(),
        },
    )
    .await;
    assert_eq!(missing_overlay.status, StatusCode::NOT_FOUND);

    let (viewer_cookie, viewer_secret) =
        password_login(&app, "viewer@acme.test", "viewer-secret-pass").await;
    let viewer_bearer = exchange_session_token(&app, &viewer_cookie, &viewer_secret, "/-/instance")
        .await
        .access_token;
    let denied_overlay = connect_raw(
        &app,
        &viewer_bearer,
        pb::ABILITY_DEPLOYMENT_SERVICE_GET_PACKAGE_OVERLAY_PATH,
        &pb::GetPackageAbilityDeploymentRequest {
            registry: registry.slug.clone(),
            deployment: "production".to_string(),
            registry_commit: "0".repeat(64),
            package: "nginx".to_string(),
            version: "1.27.0".to_string(),
            platform: "x86_64-linux".to_string(),
        },
    )
    .await;
    assert_eq!(denied_overlay.status, StatusCode::FORBIDDEN);

    // 4. Revoke reporter enrollment using CAS version 1 -> version 2.
    let revoke_plan = require_plan(
        connect_ok(
            &app,
            &admin_bearer,
            pb::ABILITY_DEPLOYMENT_SERVICE_PLAN_CONFIGURE_REPORTER_PATH,
            &pb::PlanConfigureAbilityDeploymentReporterRequest {
                registry: registry.slug.clone(),
                deployment: "production".to_string(),
                principal_kind: "user".to_string(),
                principal_ref: "admin@acme.test".to_string(),
                enabled: false,
                expected_resource_version: enrolled.resource_version,
                idempotency_key: "e2e-ability-revoke".to_string(),
            },
        )
        .await,
    );
    let revoked: pb::AbilityDeploymentReporter = connect_ok(
        &app,
        &admin_bearer,
        pb::ABILITY_DEPLOYMENT_SERVICE_CONFIGURE_REPORTER_PATH,
        &topology_apply(&revoke_plan, "e2e-ability-revoke"),
    )
    .await;
    assert!(!revoked.enabled);
    assert_eq!(revoked.resource_version, 2);
}

#[tokio::test]
async fn container_publication_inspect_and_abort_recovery_e2e() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage_dir = dir.path().join("storage");
    std::fs::create_dir_all(&storage_dir).expect("mkdir storage");

    let db = Arc::new(Database::open_in_memory().await.expect("open db"));
    let app = router(app_state_with_queue(Arc::clone(&db), None).await).await;
    provision_password_user(&db, "pub@acme.test", "pub-secret-pass", Some("owner")).await;

    let (cookie, secret) = password_login(&app, "pub@acme.test", "pub-secret-pass").await;
    let bearer = exchange_session_token(&app, &cookie, &secret, "/-/instance")
        .await
        .access_token;
    let claims = JwtKeys::from_secret(TEST_JWT_SECRET)
        .verify(&bearer)
        .expect("verify session bearer");

    let (_, registry, _) = create_org_project_registry_and_cache(&app, &bearer).await;
    let reg_record = db
        .registry_by_slug(&registry.slug)
        .await
        .expect("lookup registry")
        .expect("registry record");

    // Create backing local-fs placement and OCI repository.
    let binding_id = common::create_instance_local_binding(
        &db,
        "e2e-oci-pub",
        storage_dir.to_str().expect("utf8 path"),
    )
    .await;
    let placement = common::create_ready_placement(
        &db,
        SurfaceTarget::Registry(reg_record.id),
        binding_id,
        "oci-primary",
        "",
    )
    .await;
    common::configure_write_authority(
        &db,
        SurfaceTarget::Registry(reg_record.id),
        binding_id,
        &placement,
        "e2e-oci-incarnation",
    )
    .await;
    let placement = db
        .surface_placement(placement.id)
        .await
        .expect("reload placement")
        .expect("placement record");
    let write_rev = db
        .placement_publication_write_revision(placement.id)
        .await
        .expect("load write revision")
        .expect("write revision");

    let create_repo_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::CONTAINER_SERVICE_PLAN_CREATE_CONTAINER_REPOSITORY_PATH,
            &pb::PlanCreateContainerRepositoryRequest {
                registry: registry.slug.clone(),
                repository: "app/runtime".to_string(),
                description: "Runtime image".to_string(),
                expected_resource_version: String::new(),
                idempotency_key: "e2e-oci-repo-create".to_string(),
            },
        )
        .await,
    );
    let _: pb::ContainerRepositoryResponse = connect_ok(
        &app,
        &bearer,
        pb::CONTAINER_SERVICE_CREATE_CONTAINER_REPOSITORY_PATH,
        &pb::ApplyContainerMutationRequest {
            plan_id: create_repo_plan.plan_id,
            idempotency_key: "e2e-oci-repo-create".to_string(),
            confirmation_hash: create_repo_plan.confirmation_hash,
        },
    )
    .await;
    let repo_name = aos_oci_types::RepositoryName::parse("app/runtime").expect("valid repo name");
    let repo_record = db
        .oci_repository(reg_record.id, &repo_name)
        .await
        .expect("lookup oci repository")
        .expect("oci repository record");

    // Seed an active "preparing" publication owned by this authenticated session.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("unix time")
        .as_secs() as i64;
    let root_digest = aos_oci_types::Sha256Digest::digest(b"e2e-root-manifest");
    let catalog_digest = aos_oci_types::Sha256Digest::digest(b"e2e-catalog");
    let seeded = db
        .begin_oci_publication(&aos_hub_db::db::BeginOciPublication {
            registry_id: reg_record.id,
            repository_id: repo_record.id,
            writer_id: claims.sub.clone(),
            token_id: claims.sub.clone(),
            target_tag: Some(aos_oci_types::Tag::parse("v1.0.0").expect("valid tag")),
            expected_tag_version: None,
            expected_tag_digest: None,
            root_digest,
            catalog_digest,
            release_tag: None,
            sidecar_sha256_hex: None,
            required_placements: vec![aos_hub_db::db::OciPublicationRequiredPlacement {
                placement_id: placement.id,
                placement_resource_version: placement.resource_version,
                placement_write_spec_version: placement.write_spec_version,
                placement_observation_version: placement
                    .observation_version
                    .expect("placement observation version"),
                binding_id: write_rev.binding_id,
                binding_write_revision: write_rev.revision,
                revision_fingerprint: write_rev.revision_fingerprint,
                capability_fingerprint: write_rev.capability_fingerprint,
            }],
            source_kind: "manual".to_string(),
            idempotency_key: "e2e-seed-container-pub".to_string(),
            now,
            expires_at: now + 600,
        })
        .await
        .expect("begin preparing container publication");

    // 1. ListContainerPublications returns the preparing publication.
    let listed: pb::ListContainerPublicationsResponse = connect_ok(
        &app,
        &bearer,
        pb::CONTAINER_SERVICE_LIST_CONTAINER_PUBLICATIONS_PATH,
        &pb::ListContainerPublicationsRequest {
            registry: registry.slug.clone(),
            repository: "app/runtime".to_string(),
            state: String::new(),
            page_size: 20,
            page_token: String::new(),
        },
    )
    .await;
    assert_eq!(listed.publications.len(), 1);
    assert_eq!(listed.publications[0].publication_id, seeded.id);
    assert_eq!(listed.publications[0].state, "preparing");

    // 2. GetContainerPublication (registry-scoped admin inspect) returns the live record.
    let inspected: pb::ContainerPublication = connect_ok(
        &app,
        &bearer,
        pb::CONTAINER_SERVICE_GET_CONTAINER_PUBLICATION_PATH,
        &pb::GetContainerPublicationRequest {
            publication_id: seeded.id.clone(),
            registry: registry.slug.clone(),
        },
    )
    .await;
    assert_eq!(inspected.publication_id, seeded.id);
    assert_eq!(inspected.repository, "app/runtime");
    assert_eq!(inspected.target_tag, "v1.0.0");
    assert_eq!(inspected.state, "preparing");
    assert_eq!(inspected.resource_version, "1");

    // 3. AbortContainerPublication transitions the transaction to "aborted" cleanly.
    let aborted: pb::ContainerPublication = connect_ok(
        &app,
        &bearer,
        pb::CONTAINER_SERVICE_ABORT_CONTAINER_PUBLICATION_PATH,
        &pb::AbortContainerPublicationRequest {
            publication_id: inspected.publication_id.clone(),
            expected_resource_version: inspected.resource_version.clone(),
            idempotency_key: "e2e-abort-container-pub".to_string(),
        },
    )
    .await;
    assert_eq!(aborted.state, "aborted");
    assert_eq!(aborted.resource_version, "2");

    // 4. Subsequent GetContainerPublication reflects the persisted "aborted" state.
    let reloaded: pb::ContainerPublication = connect_ok(
        &app,
        &bearer,
        pb::CONTAINER_SERVICE_GET_CONTAINER_PUBLICATION_PATH,
        &pb::GetContainerPublicationRequest {
            publication_id: seeded.id.clone(),
            registry: registry.slug.clone(),
        },
    )
    .await;
    assert_eq!(reloaded.state, "aborted");

    // 5. Aborting again with a different idempotency key fails with failed_precondition.
    let repeat_conflict = connect_raw(
        &app,
        &bearer,
        pb::CONTAINER_SERVICE_ABORT_CONTAINER_PUBLICATION_PATH,
        &pb::AbortContainerPublicationRequest {
            publication_id: seeded.id,
            expected_resource_version: "1".to_string(),
            idempotency_key: "e2e-abort-different-key".to_string(),
        },
    )
    .await;
    assert_eq!(repeat_conflict.status, StatusCode::BAD_REQUEST);
    assert!(
        repeat_conflict.body.contains("failed_precondition"),
        "expected failed_precondition in Connect error body, got: {}",
        repeat_conflict.body
    );
}

#[tokio::test]
async fn pin_resolutions_for_grant_revocation_and_coordinated_boundary_activation_e2e() {
    let db = Arc::new(Database::open_in_memory().await.expect("open db"));
    let app = router(app_state_with_queue(Arc::clone(&db), None).await).await;
    provision_password_user(&db, "net@acme.test", "net-secret-pass", Some("owner")).await;

    let (cookie, secret) = password_login(&app, "net@acme.test", "net-secret-pass").await;
    let bearer = exchange_session_token(&app, &cookie, &secret, "/-/instance")
        .await
        .access_token;

    let (org, _, _) = create_org_project_registry_and_cache(&app, &bearer).await;

    // Helper to create an active instance boundary + grant to `acme` + org endpoint pinned to rev 1.
    async fn setup_pinned_boundary(
        app: &axum::Router,
        db: &Database,
        bearer: &str,
        org_scope: &str,
        boundary_id: &str,
        endpoint_id: &str,
        port: u32,
        seed: u8,
    ) -> pb::Endpoint {
        let np_key = format!("e2e-np-{boundary_id}");
        let np_plan = require_plan(
            connect_ok(
                app,
                bearer,
                pb::NETWORK_POLICY_SERVICE_PLAN_CREATE_NETWORK_POLICY_PATH,
                &pb::PlanNetworkPolicyMutationRequest {
                    stable_id: boundary_id.to_string(),
                    owner_scope_key: "instance".to_string(),
                    name: format!("Boundary {boundary_id}"),
                    kind: "source_allowlist".to_string(),
                    identity: Some(pb::NetworkPolicyIdentity {
                        identity: Some(pb::network_policy_identity::Identity::SourceAllowlistId(
                            format!("allowlist:{boundary_id}"),
                        )),
                    }),
                    initial_revision: Some(pb::NetworkPolicyRevisionSpec {
                        protected_transport_required: false,
                        trusted_ingress: Some(pb::TrustedIngressConfiguration {
                            configuration: Some(
                                pb::trusted_ingress_configuration::Configuration::None(true),
                            ),
                        }),
                        source_allowlist_cidrs: Vec::new(),
                        probe_location_configuration_ref: "probe-location:us-east-1".to_string(),
                    }),
                    idempotency_key: np_key.clone(),
                    expected_resource_version: String::new(),
                },
            )
            .await,
        );
        let _: pb::NetworkPolicyResponse = connect_ok(
            app,
            bearer,
            pb::NETWORK_POLICY_SERVICE_CREATE_NETWORK_POLICY_PATH,
            &pb::ApplyNetworkPolicyMutationRequest {
                plan_id: np_plan.plan_id,
                idempotency_key: np_key,
                confirmation_hash: np_plan.confirmation_hash,
            },
        )
        .await;
        verify_and_activate_boundary(db, boundary_id).await;

        let grant_key = format!("e2e-grant-{boundary_id}");
        let grant_plan = require_plan(
            connect_ok(
                app,
                bearer,
                pb::NETWORK_POLICY_SERVICE_PLAN_GRANT_NETWORK_POLICY_SCOPE_PATH,
                &pb::PlanConsumerScopeGrantRequest {
                    resource_kind: "network_policy".to_string(),
                    resource_stable_id: boundary_id.to_string(),
                    resource_generation: 0,
                    consumer_scope_key: org_scope.to_string(),
                    expected_resource_version: String::new(),
                    idempotency_key: grant_key.clone(),
                    pin_resolutions: Vec::new(),
                },
            )
            .await,
        );
        let _: pb::ConsumerScopeGrantResponse = connect_ok(
            app,
            bearer,
            pb::NETWORK_POLICY_SERVICE_GRANT_NETWORK_POLICY_SCOPE_PATH,
            &pb::ApplyConsumerScopeGrantRequest {
                plan_id: grant_plan.plan_id,
                idempotency_key: grant_key,
                confirmation_hash: grant_plan.confirmation_hash,
            },
        )
        .await;

        let ep_key = format!("e2e-ep-{endpoint_id}");
        let ep_plan = require_plan(
            connect_ok(
                app,
                bearer,
                pb::DELIVERY_SERVICE_PLAN_CREATE_ENDPOINT_PATH,
                &pb::PlanEndpointMutationRequest {
                    stable_id: endpoint_id.to_string(),
                    owner_scope_key: org_scope.to_string(),
                    scheme: "http".to_string(),
                    host: Some(pb::EndpointHost {
                        host: Some(pb::endpoint_host::Host::Ipv4(vec![127, 0, 0, 1])),
                    }),
                    effective_port: port,
                    network_policy_id: boundary_id.to_string(),
                    revision: Some(pb::EndpointRevisionSpec {
                        boundary_revision: 1,
                        ingress_kind: pb::EndpointIngressKind::Hub as i32,
                        listener_configuration_ref: format!("listener:{endpoint_id}"),
                        tls: None,
                        probe_configuration_ref: probe_configuration_json(seed),
                    }),
                    carry_forward_consumer_scopes: Vec::new(),
                    expected_resource_version: String::new(),
                    idempotency_key: ep_key.clone(),
                    update_mask: Vec::new(),
                },
            )
            .await,
        );
        let ep_resp: pb::EndpointResponse = connect_ok(
            app,
            bearer,
            pb::DELIVERY_SERVICE_CREATE_ENDPOINT_PATH,
            &pb::ApplyEndpointMutationRequest {
                plan_id: ep_plan.plan_id,
                idempotency_key: ep_key,
                confirmation_hash: ep_plan.confirmation_hash,
            },
        )
        .await;
        ep_resp.endpoint.expect("created endpoint")
    }

    // --- Part A: Grant revocation with ReleasePinResolution ---
    let _ep_revoke = setup_pinned_boundary(
        &app,
        &db,
        &bearer,
        &org.owner_scope_key,
        "boundary:e2e-pin-revoke",
        "endpoint:e2e-pin-revoke",
        5101,
        11,
    )
    .await;

    let policies: pb::ListNetworkPoliciesResponse = connect_ok(
        &app,
        &bearer,
        pb::NETWORK_POLICY_SERVICE_LIST_NETWORK_POLICIES_PATH,
        &pb::ListTopologyResourcesRequest {
            owner_scope_key: "instance".to_string(),
            page_size: 100,
            page_token: String::new(),
            include_granted: false,
        },
    )
    .await;
    let revoke_boundary = policies
        .network_policies
        .iter()
        .find(|policy| policy.stable_id == "boundary:e2e-pin-revoke")
        .expect("revoke boundary listed");
    let active_grant = revoke_boundary
        .grants
        .iter()
        .find(|grant| grant.consumer_scope_key == org.owner_scope_key && grant.state == "active")
        .expect("active org grant");
    assert_eq!(active_grant.live_pin_count, 1);
    assert_eq!(active_grant.live_pin_impacts.len(), 1);
    let grant_pin = &active_grant.live_pin_impacts[0];
    assert_eq!(grant_pin.target_kind, "endpoint");
    assert_eq!(grant_pin.target_stable_id, "endpoint:e2e-pin-revoke");

    // Empty pin_resolutions is rejected when live pins exist.
    let missing_pins_resp = connect_raw(
        &app,
        &bearer,
        pb::NETWORK_POLICY_SERVICE_PLAN_REVOKE_NETWORK_POLICY_SCOPE_PATH,
        &pb::PlanConsumerScopeGrantRequest {
            resource_kind: active_grant.resource_kind.clone(),
            resource_stable_id: active_grant.resource_stable_id.clone(),
            resource_generation: active_grant.resource_generation,
            consumer_scope_key: active_grant.consumer_scope_key.clone(),
            expected_resource_version: active_grant.resource_version.clone(),
            idempotency_key: "e2e-revoke-missing-pins".to_string(),
            pin_resolutions: Vec::new(),
        },
    )
    .await;
    assert_eq!(missing_pins_resp.status, StatusCode::BAD_REQUEST);

    // Supplying an exact ReleasePinResolution plans and schedules coordinated revocation.
    let revoke_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::NETWORK_POLICY_SERVICE_PLAN_REVOKE_NETWORK_POLICY_SCOPE_PATH,
            &pb::PlanConsumerScopeGrantRequest {
                resource_kind: active_grant.resource_kind.clone(),
                resource_stable_id: active_grant.resource_stable_id.clone(),
                resource_generation: active_grant.resource_generation,
                consumer_scope_key: active_grant.consumer_scope_key.clone(),
                expected_resource_version: active_grant.resource_version.clone(),
                idempotency_key: "e2e-revoke-with-pin".to_string(),
                pin_resolutions: vec![pb::PinResolution {
                    pin_id: grant_pin.pin_id.clone(),
                    resolution: Some(pb::pin_resolution::Resolution::Release(
                        pb::ReleasePinResolution {
                            expected_source_resource_version: grant_pin
                                .expected_source_resource_version
                                .clone(),
                        },
                    )),
                }],
            },
        )
        .await,
    );
    let revoke_applied: pb::ConsumerScopeGrantResponse = connect_ok(
        &app,
        &bearer,
        pb::NETWORK_POLICY_SERVICE_REVOKE_NETWORK_POLICY_SCOPE_PATH,
        &pb::ApplyConsumerScopeGrantRequest {
            plan_id: revoke_plan.plan_id,
            idempotency_key: "e2e-revoke-with-pin".to_string(),
            confirmation_hash: revoke_plan.confirmation_hash,
        },
    )
    .await;
    assert!(
        revoke_applied.coordination_operation.is_some(),
        "coordinated grant revocation must schedule a durable coordination operation"
    );

    // --- Part B: Coordinated boundary revision activation with MoveEndpointPinResolution ---
    let ep_coord = setup_pinned_boundary(
        &app,
        &db,
        &bearer,
        &org.owner_scope_key,
        "boundary:e2e-pin-coord",
        "endpoint:e2e-pin-coord",
        5102,
        12,
    )
    .await;

    // Revise boundary to revision 2 and mark revision 2 verified.
    let coord_policies: pb::ListNetworkPoliciesResponse = connect_ok(
        &app,
        &bearer,
        pb::NETWORK_POLICY_SERVICE_LIST_NETWORK_POLICIES_PATH,
        &pb::ListTopologyResourcesRequest {
            owner_scope_key: "instance".to_string(),
            page_size: 100,
            page_token: String::new(),
            include_granted: false,
        },
    )
    .await;
    let coord_boundary = coord_policies
        .network_policies
        .iter()
        .find(|policy| policy.stable_id == "boundary:e2e-pin-coord")
        .expect("coord boundary");
    let revise_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::NETWORK_POLICY_SERVICE_PLAN_REVISE_NETWORK_POLICY_PATH,
            &pb::PlanNetworkPolicyRevisionRequest {
                boundary_id: coord_boundary.stable_id.clone(),
                spec: Some(pb::NetworkPolicyRevisionSpec {
                    protected_transport_required: false,
                    trusted_ingress: Some(pb::TrustedIngressConfiguration {
                        configuration: Some(
                            pb::trusted_ingress_configuration::Configuration::None(true),
                        ),
                    }),
                    source_allowlist_cidrs: vec!["10.0.0.0/8".to_string()],
                    probe_location_configuration_ref: "probe-location:us-east-1".to_string(),
                }),
                expected_resource_version: coord_boundary.resource_version.clone(),
                idempotency_key: "e2e-coord-revise-2".to_string(),
                update_mask: vec!["source_allowlist_cidrs".to_string()],
            },
        )
        .await,
    );
    let revised: pb::NetworkPolicyRevisionResponse = connect_ok(
        &app,
        &bearer,
        pb::NETWORK_POLICY_SERVICE_REVISE_NETWORK_POLICY_PATH,
        &pb::ApplyNetworkPolicyRevisionRequest {
            plan_id: revise_plan.plan_id,
            idempotency_key: "e2e-coord-revise-2".to_string(),
            confirmation_hash: revise_plan.confirmation_hash,
        },
    )
    .await;
    let rev2 = revised.revision.expect("revision 2");
    let rev2_version = rev2
        .lifecycle
        .as_ref()
        .expect("rev2 lifecycle")
        .resource_version
        .parse::<i64>()
        .expect("rev2 rv");
    let verified_rev2 = db
        .reconcile_network_policy_revision(
            "boundary:e2e-pin-coord",
            2,
            "verified",
            false,
            "none",
            None,
            rev2_version,
        )
        .await
        .expect("verify rev2");

    // Stage endpoint generation 2 pinned to boundary revision 2.
    let stage_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::DELIVERY_SERVICE_PLAN_STAGE_ENDPOINT_GENERATION_PATH,
            &pb::PlanStageEndpointGenerationRequest {
                endpoint_id: ep_coord.stable_id.clone(),
                revision: Some(pb::EndpointRevisionSpec {
                    boundary_revision: 2,
                    ingress_kind: pb::EndpointIngressKind::Hub as i32,
                    listener_configuration_ref: "listener:endpoint:e2e-pin-coord".to_string(),
                    tls: None,
                    probe_configuration_ref: probe_configuration_json(13),
                }),
                carry_forward_consumer_scopes: Vec::new(),
                expected_resource_version: ep_coord.resource_version.clone(),
                idempotency_key: "e2e-stage-ep-gen2".to_string(),
                update_mask: vec![
                    "revision.boundary_revision".to_string(),
                    "revision.ingress_kind".to_string(),
                    "revision.listener_configuration_ref".to_string(),
                    "revision.probe_configuration_ref".to_string(),
                ],
            },
        )
        .await,
    );
    let staged_gen: pb::EndpointGenerationResponse = connect_ok(
        &app,
        &bearer,
        pb::DELIVERY_SERVICE_STAGE_ENDPOINT_GENERATION_PATH,
        &pb::ApplyEndpointGenerationRequest {
            plan_id: stage_plan.plan_id,
            idempotency_key: "e2e-stage-ep-gen2".to_string(),
            confirmation_hash: stage_plan.confirmation_hash,
        },
    )
    .await;
    let ep_gen2 = staged_gen.generation.expect("endpoint generation 2");
    let refreshed_ep: pb::EndpointResponse = connect_ok(
        &app,
        &bearer,
        pb::DELIVERY_SERVICE_GET_ENDPOINT_PATH,
        &pb::GetTopologyResourceRequest {
            stable_id: ep_coord.stable_id.clone(),
        },
    )
    .await;
    let ep_rv = refreshed_ep
        .endpoint
        .expect("refreshed endpoint")
        .resource_version;

    // Look up the exact live serving pin ID for coordinated activation.
    let coord_impacts = db
        .network_policy_coordination_impacts("boundary:e2e-pin-coord", 2)
        .await
        .expect("coordination impacts");
    assert_eq!(coord_impacts.len(), 1);
    let serving_pin = &coord_impacts[0];

    // Coordinated activation without pin_resolutions is rejected.
    let missing_coord_pins = connect_raw(
        &app,
        &bearer,
        pb::NETWORK_POLICY_SERVICE_PLAN_ACTIVATE_NETWORK_POLICY_REVISION_PATH,
        &pb::PlanNetworkPolicyLifecycleRequest {
            boundary_id: "boundary:e2e-pin-coord".to_string(),
            revision: 2,
            activation_mode: "coordinated".to_string(),
            default_for_new_plans: true,
            expected_resource_version: verified_rev2.resource_version.to_string(),
            idempotency_key: "e2e-coord-missing".to_string(),
            pin_resolutions: Vec::new(),
        },
    )
    .await;
    assert_eq!(missing_coord_pins.status, StatusCode::BAD_REQUEST);

    // Coordinated activation with exact MoveEndpointPinResolution plans and schedules the operation.
    let coord_plan = require_plan(
        connect_ok(
            &app,
            &bearer,
            pb::NETWORK_POLICY_SERVICE_PLAN_ACTIVATE_NETWORK_POLICY_REVISION_PATH,
            &pb::PlanNetworkPolicyLifecycleRequest {
                boundary_id: "boundary:e2e-pin-coord".to_string(),
                revision: 2,
                activation_mode: "coordinated".to_string(),
                default_for_new_plans: true,
                expected_resource_version: verified_rev2.resource_version.to_string(),
                idempotency_key: "e2e-coord-activate-2".to_string(),
                pin_resolutions: vec![pb::PinResolution {
                    pin_id: serving_pin.pin_id.clone(),
                    resolution: Some(pb::pin_resolution::Resolution::MoveEndpoint(
                        pb::MoveEndpointPinResolution {
                            replacement_endpoint: Some(pb::PinResolutionTarget {
                                resource_kind: "endpoint".to_string(),
                                resource_stable_id: ep_coord.stable_id.clone(),
                                resource_generation: ep_gen2.generation,
                                configuration_digest: ep_gen2.content_digest.clone(),
                                expected_resource_version: ep_rv.clone(),
                            }),
                            expected_source_resource_version: ep_rv,
                        },
                    )),
                }],
            },
        )
        .await,
    );
    let activated: pb::NetworkPolicyRevisionResponse = connect_ok(
        &app,
        &bearer,
        pb::NETWORK_POLICY_SERVICE_ACTIVATE_NETWORK_POLICY_REVISION_PATH,
        &pb::ApplyNetworkPolicyLifecycleRequest {
            plan_id: coord_plan.plan_id,
            idempotency_key: "e2e-coord-activate-2".to_string(),
            confirmation_hash: coord_plan.confirmation_hash,
        },
    )
    .await;
    assert_eq!(
        activated
            .revision
            .as_ref()
            .and_then(|rev| rev.lifecycle.as_ref())
            .map(|lc| lc.state.as_str()),
        Some("activating")
    );
    assert!(
        activated.coordination_operation.is_some(),
        "coordinated boundary activation must return its durable coordination operation"
    );
}
