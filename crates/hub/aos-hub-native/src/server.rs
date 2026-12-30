//! Native Hub control-plane and typed router.
//!
//! The router combines the shared Connect-JSON API and Web console with native
//! health, metrics, authentication, and storage adapters. Registry and cache
//! bytes are never selected from URL slugs here: the shared delivery dispatcher
//! resolves an enabled domain/IP route and rewrites it to the typed internal
//! delivery handler. Native and Worker deployments therefore apply the same
//! route, authorization, placement, range, and response-header contracts.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine as _;
use tower_http::catch_panic::CatchPanicLayer;

mod hybrid_body;

/// Maximum inbound request-body size for the shared RPC surface (8 MiB).
///
/// Connect requests carry small JSON bodies; capping them well below the
/// process's memory budget keeps a hostile or buggy client from streaming an
/// unbounded body into a handler that buffers it. The value is owned by the
/// shared router so native and Worker enforce the same threshold.
pub const RPC_MAX_BODY_BYTES: usize = aos_hub_service::connect::CONNECT_REQUEST_BODY_LIMIT_BYTES;

use crate::auth::extract::AuthState;
use crate::db::Database;

/// Lifetime, in seconds, of a hub access token minted at `/oauth2/token`
/// (1 hour).
///
/// Kept in parity with the Worker
/// (`aos_hub_service::connect`'s `ACCESS_TOKEN_TTL_SECS`): an hour covers a bulk
/// publish while keeping the bearer short-lived; longer-running clients
/// re-exchange the provisioning token rather than relying on a long TTL.
const ACCESS_TOKEN_TTL_SECS: i64 = 3600;

/// Shared state for all handlers.
pub struct AppState {
    /// The hub database.
    pub db: Arc<Database>,
    /// The externally reachable base URL, used in setup snippets.
    pub external_url: String,
    /// Immutable deployment identity exposed by the well-known probe.
    pub deployment_id: Option<String>,
    /// Authentication state: JWT keys and the access-token TTL, shared with
    /// the `/oauth2/token` exchange and the mutating ConnectRPC services.
    pub auth: Arc<AuthState>,
    /// Leases serializing retained publication operations across the runtime.
    pub leases: Arc<dyn aos_hub_service::lease::PublishLease>,
    /// The mailer that delivers magic-link login emails.
    ///
    /// Defaults to [`crate::auth::magic::LogMailer`] (logs the link rather
    /// than sending it) for dev and tests.
    pub mailer: Arc<dyn crate::auth::magic::Mailer>,
    /// Dev mode: when set, the "check your email" page also shows the magic
    /// link inline (since [`LogMailer`] does not send mail). Off in
    /// production.
    ///
    /// [`LogMailer`]: crate::auth::magic::LogMailer
    pub dev: bool,
    /// Sealer for OIDC client secrets at rest (per-org SSO).
    ///
    /// Defaults to the placeholder [`crate::auth::oidc::XorSealer`]; a
    /// production deployment supplies a real AEAD/KMS sealer.
    pub sealer: Arc<dyn crate::auth::oidc::SecretSealer>,
    /// Provider-backed immutable secret versions for storage and webhooks.
    pub secret_versions: Arc<dyn aos_hub_model::secret_version::SecretVersionResolver>,
    /// Hardened HTTP client for hub-originated OIDC requests (token exchange,
    /// JWKS fetch), with the same timeouts as the surface fetcher.
    pub http: reqwest::Client,
    /// Hub-private immutable signed-image storage (native deployments only).
    pub image_snapshots: Option<Arc<crate::image_snapshot::ImageSnapshotStore>>,
    /// Process-local rate limiter for the pre-auth endpoints (device
    /// authorization, magic-link issuance, token exchange, browse/search).
    pub ratelimit: Arc<crate::ratelimit::RateLimiter>,
    /// Whether the hub is fronted by a reverse proxy whose `X-Forwarded-For`
    /// header may be trusted to carry the real client IP.
    ///
    /// `false` by default: a directly-exposed hub ignores the (forgeable)
    /// header and rate-limits on the real TCP peer address. Set `true` only
    /// when a proxy that strips inbound `X-Forwarded-For` and appends the true
    /// client hop sits in front. See [`crate::ratelimit`] for the trust model.
    pub trusted_proxy: bool,
    /// Verifier for short-lived assertions from an explicitly configured TLS,
    /// VPN, or layer-7 ingress adapter.
    pub delivery_attestation_verifier:
        Option<Arc<aos_hub_service::delivery_attestation::IngressAssertionVerifier>>,
    /// Runtime-owned signer material for the domain-probe well-known route.
    pub domain_probe_terminator:
        Option<Arc<dyn aos_hub_service::topology_probe::DomainProbeTerminatorProvider>>,
    /// DNS resolver used to verify organization email-domain TXT challenges.
    pub identity_domain_verifier:
        Option<Arc<dyn aos_hub_service::topology_probe::IdentityDomainVerifier>>,
    /// Active and retained privacy keys for permanent route URL reservations.
    pub route_reservation_keyring:
        Option<Arc<dyn aos_hub_service::service::RouteReservationKeyring>>,
    /// Independent, fail-closed OCI container rollout policy.
    pub container_rollout: aos_hub_service::container_rollout::ContainerRollout,
    /// Deployment-owned release receipt authority.
    pub release_evidence:
        Option<Arc<dyn aos_hub_service::release_receipt_signer::ReleaseEvidenceAuthority>>,
    /// Background task supervisor inspected by `/healthz` and `/-/health`.
    pub supervisor: Option<Arc<crate::supervisor::TaskSupervisor>>,
    /// In-process maintenance job queue backing `TriggerInstanceMaintenance`.
    pub maintenance_jobs: Option<Arc<dyn aos_hub_service::jobs::Queue>>,
}

impl AppState {
    /// Builds an [`AppState`] with ephemeral JWT keys and a [`LogMailer`].
    ///
    /// Convenience for dev mode and tests; production may construct the
    /// struct directly to supply stable keys (so minted access tokens
    /// survive a restart) and a real mailer.
    ///
    /// [`LogMailer`]: crate::auth::magic::LogMailer
    #[must_use]
    pub async fn new(db: Arc<Database>, external_url: String) -> AppState {
        let ratelimit = Arc::new(crate::ratelimit::RateLimiter::new());
        let auth = Arc::new(AuthState {
            db: Arc::clone(&db),
            jwt_keys: crate::auth::jwt::JwtKeys::random(),
            access_token_ttl: ACCESS_TOKEN_TTL_SECS,
            ratelimit: Arc::clone(&ratelimit),
            trusted_proxy: false,
        });
        AppState {
            db,
            external_url,
            deployment_id: None,
            auth,
            leases: Arc::new(aos_hub_service::lease::InMemoryLease::new()),
            mailer: Arc::new(crate::auth::magic::LogMailer),
            dev: false,
            // A deterministic placeholder sealer for dev/tests; production
            // supplies a real one via the struct literal.
            sealer: crate::auth::oidc::dev_sealer(),
            secret_versions: aos_hub_model::secret_version::EmptySecretVersionResolver::shared(),
            http: crate::fetch::hardened_client().await,
            image_snapshots: None,
            ratelimit,
            trusted_proxy: false,
            delivery_attestation_verifier: None,
            domain_probe_terminator: None,
            identity_domain_verifier: None,
            route_reservation_keyring: None,
            container_rollout: aos_hub_service::container_rollout::ContainerRollout::default(),
            release_evidence: None,
            supervisor: None,
            maintenance_jobs: None,
        }
    }

    /// Attaches the independently configured OCI capability rollout policy.
    #[must_use]
    pub fn with_container_rollout(
        mut self,
        rollout: aos_hub_service::container_rollout::ContainerRollout,
    ) -> Self {
        self.container_rollout = rollout;
        self
    }
}

/// Builds the native Hub control-plane and typed router.
///
/// Connect-JSON methods and the shared console own the control URL space.
/// Public registry and cache bytes are admitted only by the outer typed
/// delivery-route dispatcher, which rewrites a selected endpoint to the
/// internal delivery handler shared with the Worker runtime.
pub async fn router(state: Arc<AppState>) -> Router {
    router_with_transport(state, None).await
}

/// Builds a Native origin that accepts only signed requests from its hybrid Worker.
///
/// The signed public authority and client address replace transport headers
/// before the shared route dispatcher and authentication middleware run.
pub async fn router_with_hybrid_ingress(
    state: Arc<AppState>,
    key: Arc<aos_hub_db::hybrid_ingress::HybridIngressKey>,
    deployment_id: String,
    work: Arc<crate::storage_work::RemoteStorageWorkClient>,
) -> Router {
    router_with_hybrid_ingress_and_direct(state, key, deployment_id, work, None).await
}

/// Builds the paired Native origin with configured metadata-only direct upload.
///
/// The logical handler runs inside the verified ingress boundary and cannot
/// accept a request from a standalone Native listener or arbitrary public body.
pub async fn router_with_hybrid_ingress_and_direct(
    state: Arc<AppState>,
    key: Arc<aos_hub_db::hybrid_ingress::HybridIngressKey>,
    deployment_id: String,
    work: Arc<crate::storage_work::RemoteStorageWorkClient>,
    direct: Option<Arc<dyn crate::direct_upload::DirectUploadTransportFactory>>,
) -> Router {
    router_with_hybrid_upload_mode(
        state,
        key,
        deployment_id,
        work,
        direct,
        aos_hub_db::hybrid_upload::HybridUploadMode::default(),
    )
    .await
}

/// Builds a paired Native origin with an explicitly selected upload transport,
/// failing fast if router configuration is invalid.
///
/// Worker proxy mode changes client discovery only. Signed ingress, remote
/// storage execution, and rejection of bulk bodies at Native remain enforced.
///
/// # Errors
///
/// Returns an error if `state.deployment_id` is invalid or the direct-upload
/// transport factory cannot be constructed.
pub async fn try_router_with_hybrid_upload_mode(
    state: Arc<AppState>,
    key: Arc<aos_hub_db::hybrid_ingress::HybridIngressKey>,
    deployment_id: String,
    work: Arc<crate::storage_work::RemoteStorageWorkClient>,
    direct: Option<Arc<dyn crate::direct_upload::DirectUploadTransportFactory>>,
    upload_mode: aos_hub_db::hybrid_upload::HybridUploadMode,
) -> anyhow::Result<Router> {
    let surface: Arc<dyn aos_hub_service::fetch::SurfaceProvider> = Arc::new(
        crate::storage_work::HybridSurfaceProvider::new(Arc::clone(&state.db), Arc::clone(&work)),
    );
    let writes: Arc<dyn aos_hub_service::surface_write::SurfaceWriteProvider> = Arc::new(
        crate::storage_work::HybridSurfaceWrites::new(Arc::clone(&state.db), work),
    );
    let ingress_db = Arc::clone(&state.db);
    let control_url = state.external_url.clone();
    let app = router_with_ports(
        state,
        None,
        Some(surface),
        Some(writes),
        direct,
        upload_mode,
    )
    .await?;
    Ok(Router::new()
        .fallback_service(app)
        .layer(axum::middleware::from_fn(move |request, next| {
            let key = Arc::clone(&key);
            let deployment_id = deployment_id.clone();
            let ingress_db = Arc::clone(&ingress_db);
            let control_url = control_url.clone();
            async move {
                verify_hybrid_ingress(
                    key,
                    deployment_id,
                    control_url,
                    Some(ingress_db),
                    request,
                    next,
                )
                .await
            }
        })))
}

/// Builds a paired Native origin with an explicitly selected upload transport.
///
/// Worker proxy mode changes client discovery only. Signed ingress, remote
/// storage execution, and rejection of bulk bodies at Native remain enforced.
pub async fn router_with_hybrid_upload_mode(
    state: Arc<AppState>,
    key: Arc<aos_hub_db::hybrid_ingress::HybridIngressKey>,
    deployment_id: String,
    work: Arc<crate::storage_work::RemoteStorageWorkClient>,
    direct: Option<Arc<dyn crate::direct_upload::DirectUploadTransportFactory>>,
    upload_mode: aos_hub_db::hybrid_upload::HybridUploadMode,
) -> Router {
    match try_router_with_hybrid_upload_mode(state, key, deployment_id, work, direct, upload_mode)
        .await
    {
        Ok(app) => app,
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "hybrid router configuration is invalid");
            Router::new().fallback(|| async { StatusCode::SERVICE_UNAVAILABLE })
        }
    }
}

async fn verify_hybrid_ingress(
    key: Arc<aos_hub_db::hybrid_ingress::HybridIngressKey>,
    deployment_id: String,
    control_url: String,
    ingress_db: Option<Arc<Database>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    use aos_hub_db::hybrid_ingress::HYBRID_INGRESS_HEADER;

    let started_at = Instant::now();

    let values = request
        .headers()
        .get_all(HYBRID_INGRESS_HEADER)
        .iter()
        .collect::<Vec<_>>();
    if values.len() != 1 {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(compact) = values[0].to_str() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let compact = compact.to_owned();
    let method = request.method().as_str().to_owned();
    let path_and_query = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or(request.uri().path())
        .to_owned();
    // Authenticate the bounded envelope before looking up a route or polling
    // any body. This is routing evidence, not body/application authorization.
    let assertion = match key.authenticate_request(
        &compact,
        &deployment_id,
        &method,
        &path_and_query,
        aos_hub_model::clock::now_unix_secs(),
    ) {
        Ok(assertion) => assertion,
        Err(_) => {
            return StatusCode::UNAUTHORIZED.into_response();
        }
    };
    let limit = match hybrid_body::body_limit(
        ingress_db.as_deref(),
        &control_url,
        &assertion,
        request.method(),
        request.uri(),
        request.headers(),
    )
    .await
    {
        Ok(limit) => limit,
        Err(status) => {
            return status.into_response();
        }
    };
    let (mut parts, body) = request.into_parts();
    let Ok(body) = axum::body::to_bytes(body, limit).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let now = aos_hub_model::clock::now_unix_secs();
    let assertion = match key.verify(
        &compact,
        &deployment_id,
        &method,
        &path_and_query,
        &body,
        now,
    ) {
        Ok(assertion) => assertion,
        Err(error) => {
            tracing::warn!(error = %error, "rejecting hybrid ingress assertion");
            return StatusCode::UNAUTHORIZED.into_response();
        }
    };

    // RUN-14 / LIFE-13: reject envelopes from stale deployment incarnations on
    // every hybrid request, and refuse mutating hybrid requests while the
    // database is quarantined pending post-restore reconciliation.
    if let Some(db) = ingress_db.as_deref() {
        let current_incarnation = match db.deployment_incarnation().await {
            Ok(incarnation) => incarnation,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "failed to read durable deployment incarnation for hybrid ingress"
                );
                return StatusCode::UNAUTHORIZED.into_response();
            }
        };
        if assertion.effective_incarnation() != current_incarnation {
            tracing::warn!(
                request_id = %assertion.request_id,
                envelope_incarnation = assertion.effective_incarnation(),
                current_incarnation,
                "rejecting hybrid ingress envelope from mismatched deployment incarnation"
            );
            return StatusCode::UNAUTHORIZED.into_response();
        }
        if aos_hub_db::hybrid_ingress::is_mutating_method(&assertion.method) {
            match db.is_restore_reconciliation_pending().await {
                Ok(true) => {
                    tracing::warn!(
                        request_id = %assertion.request_id,
                        method = %assertion.method,
                        "rejecting mutating hybrid ingress request while post-restore quarantine is active"
                    );
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(
                        error = %error,
                        "failed to read post-restore quarantine status for hybrid ingress"
                    );
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
            }
        }
    }

    if aos_hub_db::hybrid_ingress::is_mutating_method(&assertion.method) {
        let Some(db) = ingress_db.as_deref() else {
            tracing::warn!("rejecting mutating hybrid ingress request without replay database");
            return StatusCode::UNAUTHORIZED.into_response();
        };
        match db.admit_hybrid_ingress_request(&assertion, now).await {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!(
                    request_id = %assertion.request_id,
                    method = %assertion.method,
                    "rejecting replayed mutating hybrid ingress envelope"
                );
                return StatusCode::UNAUTHORIZED.into_response();
            }
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "hybrid ingress replay-nonce admission failed"
                );
                return StatusCode::UNAUTHORIZED.into_response();
            }
        }
    }

    // Browser-supplied forwarding and transport evidence are never proof.
    // Application headers such as x-aos-csrf must reach the shared router.
    let untrusted_headers = parts
        .headers
        .keys()
        .filter(|name| aos_hub_db::hybrid_ingress::is_hybrid_transport_header(name.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    for name in untrusted_headers {
        parts.headers.remove(name);
    }
    let Ok(authority) = HeaderValue::from_str(&assertion.authority) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(client_ip) = HeaderValue::from_str(&assertion.client_ip) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    parts.headers.insert(header::HOST, authority);
    parts.headers.insert("x-forwarded-for", client_ip);
    parts
        .headers
        .insert("x-forwarded-proto", HeaderValue::from_static("https"));
    let Ok(client_ip) = assertion.client_ip.parse() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    parts
        .extensions
        .insert(ConnectInfo(SocketAddr::new(client_ip, 0)));
    parts
        .extensions
        .insert(aos_hub_db::hybrid_ingress::HybridOriginRequest);
    parts.extensions.insert(assertion.clone());
    let Ok(public_host) = aos_hub_service::connect::attested_authority_host(&assertion.authority)
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    // The public Worker terminates the layer-7 endpoint; Native is its origin.
    parts
        .extensions
        .insert(aos_hub_service::connect::VerifiedTransport {
            scheme: assertion.scheme.clone(),
            ingress_kind: "layer7".into(),
            tls_identity: Some(public_host),
        });

    let mut response = next
        .run(axum::http::Request::from_parts(parts, body.into()))
        .await;
    if let Some(target) = response
        .headers_mut()
        .remove(aos_hub_db::hybrid_ingress::live::HYBRID_LIVE_DELIVERY_HEADER)
    {
        if response.status() != StatusCode::OK
            || !matches!(method.as_str(), "GET" | "HEAD")
            || response
                .headers()
                .contains_key(aos_hub_db::hybrid_ingress::HYBRID_DELIVERY_HEADER)
        {
            return StatusCode::BAD_GATEWAY.into_response();
        }
        let signed = target
            .to_str()
            .ok()
            .and_then(|value| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(value)
                    .ok()
            })
            .filter(|bytes| bytes.len() <= 4096)
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .and_then(|target| key.sign_live_delivery(&assertion, target).ok())
            .and_then(|value| HeaderValue::from_str(&value).ok());
        let Some(signed) = signed else {
            return StatusCode::BAD_GATEWAY.into_response();
        };
        response.headers_mut().insert(
            aos_hub_db::hybrid_ingress::live::HYBRID_LIVE_DELIVERY_HEADER,
            signed,
        );
    }
    if let Some(target) = response
        .headers_mut()
        .remove(aos_hub_db::hybrid_ingress::HYBRID_DELIVERY_HEADER)
    {
        if response.status() != StatusCode::OK || !matches!(method.as_str(), "GET" | "HEAD") {
            return StatusCode::BAD_GATEWAY.into_response();
        }
        let signed = target
            .to_str()
            .ok()
            .and_then(|value| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(value)
                    .ok()
            })
            .filter(|value| value.len() <= 4096)
            .and_then(|value| serde_json::from_slice(&value).ok())
            .and_then(|target| key.sign_delivery(&assertion, target).ok());
        let Some(signed) = signed.and_then(|value| HeaderValue::from_str(&value).ok()) else {
            return StatusCode::BAD_GATEWAY.into_response();
        };
        response
            .headers_mut()
            .insert(aos_hub_db::hybrid_ingress::HYBRID_DELIVERY_HEADER, signed);
    }
    response
        .headers_mut()
        .insert("x-aos-hybrid-origin", HeaderValue::from_static("1"));
    // The Worker consumes this timing for hop diagnostics and strips it before
    // returning the response to the public client.
    if let Ok(duration) = HeaderValue::from_str(&started_at.elapsed().as_millis().to_string()) {
        response.headers_mut().insert(
            aos_hub_db::hybrid_ingress::HYBRID_NATIVE_DURATION_HEADER,
            duration,
        );
    }
    response
}

/// Builds the native router with optional listener-authenticated transport
/// evidence, failing fast when configuration is invalid.
///
/// # Errors
///
/// Returns an error if `state.deployment_id` is invalid,
/// `HUB_NATIVE_VERIFY_CONCURRENCY` cannot be parsed or is zero, or
/// direct-upload runtime initialization fails.
pub async fn try_router_with_transport(
    state: Arc<AppState>,
    transport: Option<aos_hub_service::connect::VerifiedTransport>,
) -> anyhow::Result<Router> {
    router_with_ports(
        state,
        transport,
        None,
        None,
        None,
        aos_hub_db::hybrid_upload::HybridUploadMode::default(),
    )
    .await
}

/// Builds the native router with optional listener-authenticated transport evidence.
///
/// # Examples
///
/// ```no_run
/// # use std::sync::Arc;
/// # use aos_hub_native::server::AppState;
/// # async fn example(state: Arc<AppState>) {
/// let router = aos_hub_native::server::router_with_transport(state, None).await;
/// # let _ = router;
/// # }
/// ```
pub async fn router_with_transport(
    state: Arc<AppState>,
    transport: Option<aos_hub_service::connect::VerifiedTransport>,
) -> Router {
    match try_router_with_transport(state, transport).await {
        Ok(app) => app,
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "native router configuration is invalid");
            Router::new().fallback(|| async { StatusCode::SERVICE_UNAVAILABLE })
        }
    }
}

async fn router_with_ports(
    state: Arc<AppState>,
    transport: Option<aos_hub_service::connect::VerifiedTransport>,
    surface_override: Option<Arc<dyn aos_hub_service::fetch::SurfaceProvider>>,
    write_override: Option<Arc<dyn aos_hub_service::surface_write::SurfaceWriteProvider>>,
    direct_factory: Option<Arc<dyn crate::direct_upload::DirectUploadTransportFactory>>,
    upload_mode: aos_hub_db::hybrid_upload::HybridUploadMode,
) -> anyhow::Result<Router> {
    let hybrid_delivery = surface_override.is_some();
    let surface: Arc<dyn aos_hub_service::fetch::SurfaceProvider> =
        surface_override.clone().unwrap_or_else(|| {
            Arc::new(
                crate::coreports::HubSurfaceProvider::new(
                    Arc::clone(&state.db),
                    state.http.clone(),
                    state.image_snapshots.clone(),
                )
                .with_credentials(Arc::clone(&state.secret_versions)),
            )
        });
    let image_index_surface: Arc<dyn aos_hub_service::fetch::SurfaceProvider> = surface_override
        .unwrap_or_else(|| {
            Arc::new(
                crate::coreports::HubSurfaceProvider::new(
                    Arc::clone(&state.db),
                    state.http.clone(),
                    state.image_snapshots.clone(),
                )
                .with_credentials(Arc::clone(&state.secret_versions))
                .for_image_indexing(),
            )
        });
    let writes: Arc<dyn aos_hub_service::surface_write::SurfaceWriteProvider> = write_override
        .unwrap_or_else(|| {
            Arc::new(
                crate::coreports::HubSurfaceWriteProvider::new(
                    Arc::clone(&state.db),
                    state.http.clone(),
                )
                .with_credentials(Arc::clone(&state.secret_versions)),
            )
        });

    // The shared Connect-JSON RPC service, built over the hub's database, signing
    // keys, and base URL (the same fields the old per-hub service held), with the
    // in-process limiter adapted to the core `RateLimiter` port and the native
    // surface provider (filesystem/HTTP fetchers chosen per a registry's storage
    // binding).
    let mut rpc_service = aos_hub_service::service::RpcService::new(
        Arc::clone(&state.db),
        state.auth.jwt_keys.clone(),
        state.external_url.clone(),
        Arc::clone(&state.ratelimit) as Arc<dyn aos_hub_service::ratelimit::RateLimiter>,
        surface,
        writes,
        // Publication pointer flips share the configured lease domain.
        Arc::clone(&state.leases),
        Arc::new(
            crate::coreports::HubReindexer::new(
                Arc::clone(&state.db),
                state.image_snapshots.clone(),
            )
            .with_surface_provider(image_index_surface),
        ),
        Arc::new(
            aos_hub_service::topology_probe::DatabaseTopologyProbeScheduler::new(Arc::clone(
                &state.db,
            )),
        ),
        Some(Arc::clone(&state.sealer)),
    )
    .with_container_rollout(state.container_rollout)
    .with_secret_versions(Arc::clone(&state.secret_versions))
    .with_origin_fetch(Arc::new(crate::coreports::ReqwestOriginFetch::new(
        state.http.clone(),
    )));
    rpc_service = rpc_service
        .with_deployment_id(state.deployment_id.clone())
        .map_err(|error| anyhow::anyhow!("configured deployment identity is invalid: {error}"))?;
    if hybrid_delivery {
        // This branch is reached only with the actual paired RemoteStorageWorkClient.
        rpc_service = rpc_service
            .with_hybrid_delivery()
            .with_hybrid_upload_mode(upload_mode)
            .with_managed_upload_origin(
                direct_factory
                    .as_ref()
                    .and_then(|factory| factory.managed_upload_origin()),
            )
            .with_worker_credential_registration();
    }
    if let Some(provider) = &state.domain_probe_terminator {
        rpc_service = rpc_service.with_domain_probe_terminator(Arc::clone(provider));
    }
    if let Some(verifier) = &state.identity_domain_verifier {
        rpc_service = rpc_service.with_identity_domain_verifier(Arc::clone(verifier));
    }
    if let Some(keyring) = &state.route_reservation_keyring {
        rpc_service = rpc_service.with_route_reservation_keyring(Arc::clone(keyring));
    }
    if let Some(authority) = &state.release_evidence {
        rpc_service = rpc_service.with_release_evidence(Arc::clone(authority));
    }
    if let Some(queue) = &state.maintenance_jobs {
        rpc_service = rpc_service.with_maintenance_jobs(Arc::clone(queue));
    }
    let rpc_service = Arc::new(rpc_service);
    let native_direct = if !hybrid_delivery {
        let maximum_parallel = std::env::var("HUB_NATIVE_VERIFY_CONCURRENCY")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(|value| {
                value.trim().parse::<usize>().map_err(|error| {
                    anyhow::anyhow!("HUB_NATIVE_VERIFY_CONCURRENCY must be an integer: {error}")
                })
            })
            .transpose()?
            .unwrap_or(4);
        let runtime = crate::direct_upload::native::NativeDirectUpload::new(
            Arc::clone(&state.db),
            Arc::clone(&rpc_service),
            state.auth.jwt_keys.clone(),
            state.deployment_id.clone(),
            Arc::clone(&state.secret_versions),
            state.http.clone(),
            maximum_parallel,
        )
        .map_err(|error| {
            anyhow::anyhow!("native direct upload configuration is invalid: {error:#}")
        })?;
        Some(runtime)
    } else {
        None
    };
    let direct = match (direct_factory, state.deployment_id.as_deref()) {
        (Some(factory), Some(deployment)) => Some(
            factory
                .build(
                    Arc::clone(&state.db),
                    Arc::clone(&rpc_service),
                    state.auth.jwt_keys.clone(),
                    deployment,
                )
                .map_err(|error| {
                    anyhow::anyhow!("direct upload runtime configuration is invalid: {error:#}")
                })?,
        ),
        (Some(_), None) => {
            anyhow::bail!("direct upload runtime requires a configured HUB_DEPLOYMENT_ID");
        }
        (None, _) => None,
    };
    // The shared router owns `/aos.hub.v1.*` and browse routes and carries its
    // own `Arc<RpcService>` state. It has no resource-slug delivery wildcard.
    // Kept for the outermost domain-routing layer below (it captures the service
    // directly, independent of the AppState-typed router's state).
    let dispatch_service = Arc::clone(&rpc_service);
    let console_deps = console_deps(&state, Some(Arc::clone(&rpc_service)));
    let rpc_router = aos_hub_service::connect::rpc_browse_router(rpc_service);

    // Public bytes never resolve from a resource slug. The outer delivery-route
    // dispatcher rewrites a matched endpoint to the typed internal delivery
    // handler; this router owns only control-plane routes and console pages.
    let router = Router::new()
        .route("/-/health", get(healthz))
        .route("/healthz", get(healthz))
        .route("/.well-known/aos-deployment", get(deployment_identity))
        .route("/metrics", get(metrics));
    // The shared browser boundary owns identity ceremonies and the management
    // application shell. Resource reads and mutations leave the shell through
    // the same canonical Connect API as the CLI. Nested registry deep links are
    // served by the shared dispatcher below.
    let nested_console_deps = console_deps.clone();
    // Seed the editable site chrome (title/banner/footer) from the database at
    // startup so the masthead reflects persisted branding; a branding save
    // refreshes it live via `set_site_chrome`.
    if let Ok(s) = state.db.instance_settings().await {
        aos_hub_service::web::console_render::set_site_chrome(
            s.site_title.as_deref(),
            s.tagline.as_deref(),
            s.announcement.as_deref(),
            s.tos_url.as_deref(),
            s.privacy_url.as_deref(),
            s.support_url.as_deref(),
        );
        aos_hub_service::web::console_render::set_caches_public(s.caches_public);
    }
    let console_router = aos_hub_service::web::console::console_router(console_deps);
    // Kept for the outermost client-IP injection layer below.
    let ip_state = Arc::clone(&state);
    let app = router
        .with_state(Arc::clone(&state))
        // The shared Connect-JSON router carries its own `Arc<RpcService>`
        // state, so it is merged after `with_state`.
        .merge(rpc_router)
        // The shared browser router carries its own `ConsoleDeps` state and is
        // merged after `with_state`; the outer security layers wrap it too.
        .merge(console_router)
        .layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let direct = direct.clone();
                let native_direct = native_direct.clone();
                async move {
                    if request
                        .uri()
                        .path()
                        .starts_with("/aos.hub.v1.DirectUploadService/")
                    {
                        if let Some(runtime) = native_direct {
                            return runtime.handle(request).await;
                        }
                        match direct {
                            Some(transport) => return transport.handle(request).await,
                            None => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
                        }
                    }
                    next.run(request).await
                }
            },
        ))
        // Dispatch nested registry settings before the shared browse wildcard
        // can claim `/{org}/{registry}/-/{*rest}`. The middleware passes every
        // non-console browse request through with its original body intact.
        .layer(axum::middleware::from_fn(move |request, next| {
            dispatch_nested_console(nested_console_deps.clone(), request, next)
        }))
        // Bound every control-plane request. Large object transfer uses typed
        // placement write tickets and backend upload URLs, not this router.
        .layer(DefaultBodyLimit::max(RPC_MAX_BODY_BYTES))
        // Panics become plain 500s instead of dropped connections; the
        // security-header layer wraps everything (including those 500s).
        .layer(CatchPanicLayer::new())
        .layer(axum::middleware::from_fn(security_headers))
        // The OUTERMOST layer: it runs first on the way in, so it stamps the
        // shell-resolved client IP onto the `x-aos-client-ip` header (overwriting
        // any inbound value) before any merged router — including the shared
        // console's pre-auth login routes — sees the request. See
        // [`inject_client_ip`] for the forge-resistance invariant.
        .layer(axum::middleware::from_fn_with_state(
            ip_state,
            inject_client_ip,
        ));
    // Typed domain/IP endpoints select the most-specific route before
    // any internal handler matches. Outermost so it runs first on the way in.
    let routed = match transport {
        Some(transport) => aos_hub_service::connect::with_route_dispatch_transport(
            app,
            dispatch_service,
            state.delivery_attestation_verifier.clone(),
            transport,
        ),
        None => aos_hub_service::connect::with_route_dispatch(
            app,
            dispatch_service,
            state.delivery_attestation_verifier.clone(),
        ),
    };
    Ok(routed)
}

/// Dispatches a nested registry console request ahead of browse wildcards.
///
/// Requests outside the shared console manifest continue through the normal
/// router. Body collection is limited to the same control-plane maximum that
/// wraps this middleware.
async fn dispatch_nested_console(
    deps: aos_hub_service::web::console::ConsoleDeps,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = request.uri().path().trim_start_matches('/');
    let nested_candidate = path
        .split_once("/-/")
        .is_some_and(|(registry, _)| registry.contains('/'));
    if !nested_candidate {
        return next.run(request).await;
    }

    let (parts, body) = request.into_parts();
    let body = match axum::body::to_bytes(body, RPC_MAX_BODY_BYTES).await {
        Ok(body) => body,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };
    if let Some(response) = aos_hub_service::web::console::dispatch_nested(
        deps,
        parts.method.clone(),
        parts.uri.clone(),
        parts.headers.clone(),
        body.clone(),
    )
    .await
    {
        return response;
    }
    next.run(axum::http::Request::from_parts(parts, body.into()))
        .await
}

/// Stamp the first-party security headers onto every response.
async fn security_headers(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    // Default policy is `default-src 'self'; frame-ancestors 'none'` (no inline
    // scripts, and the response may not be framed — anti-clickjacking for the
    // console and the device-approval `/activate` page). The passkey pages are
    // the one no-JS exception (WebAuthn requires `navigator.credentials`): they
    // set their own per-request CSP carrying a nonce in `script-src` before
    // this layer runs, so honor a handler-set CSP rather than clobbering it.
    // Producer machine-surface documents likewise set their own `sandbox` CSP
    // (which already forbids framing). Every other response gets the strict
    // default. `frame-ancestors` is the modern control; `X-Frame-Options:
    // DENY` is set unconditionally below as defense in depth, so even
    // a handler that supplies its own CSP without `frame-ancestors` stays
    // unframeable.
    headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert_with(|| HeaderValue::from_static("default-src 'self'; frame-ancestors 'none'"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}

/// Map an internal error into a 500 with a terse body.
pub(crate) fn internal(err: anyhow::Error) -> Response {
    tracing::error!(error = %format!("{err:#}"), "request failed");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
}

/// Resolve the request's client IP for rate-limiting from the TCP `peer`
/// address and, only when the deployment trusts its proxy, `X-Forwarded-For`.
///
/// `peer` is the real connecting address (from the `ConnectInfo` extractor);
/// it is the limiter key whenever `trusted_proxy` is `false`, so a forged
/// `X-Forwarded-For` cannot mint a fresh per-IP bucket. When `trusted_proxy`
/// is `true` the last forwarded hop is honored instead. See [`crate::ratelimit`]
/// for the trust model.
pub(crate) fn client_ip_for(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trusted_proxy: bool,
) -> String {
    let xff = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok());
    let peer = peer.map(|p| p.ip().to_string()).unwrap_or_default();
    crate::ratelimit::client_ip(xff, &peer, trusted_proxy)
}

/// Stamp the trusted client IP onto the runtime-neutral
/// [`CLIENT_IP_HEADER`](aos_hub_service::web::console::CLIENT_IP_HEADER) so the
/// shared console's pre-auth login handlers meter on it.
///
/// The shared `/login` and `/login/password` handlers are wasm-clean and cannot
/// read the native [`ConnectInfo`] peer socket or the per-deployment
/// reverse-proxy trust flag, so they read the connecting IP from a header
/// instead. This middleware resolves the *trusted* IP with the hub's existing
/// [`client_ip_for`] (the same resolution every other auth path uses — peer
/// socket by default, last forwarded hop only when `trusted_proxy`) and
/// **overwrites** the header with it, replacing any inbound value of the same
/// name.
///
/// # Security invariant
///
/// The overwrite (`insert`, not `append`) is load-bearing: a client could
/// otherwise supply its own `x-aos-client-ip` and forge a fresh per-IP
/// rate-limit bucket on the unauthenticated login paths. Because this is applied
/// as the **outermost** router layer (after every `.merge`), it covers the shared
/// console routes too, so a forged inbound value never survives to a handler. The
/// peer may be `None` under a test server with no connect-info; [`client_ip_for`]
/// resolves that to an empty string, which still meters (coarsely) rather than
/// failing open.
async fn inject_client_ip(
    State(state): State<Arc<AppState>>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0)
        .or_else(|| {
            request
                .extensions()
                .get::<ConnectInfo<crate::native_tls::NativeTlsPeer>>()
                .map(|ci| (ci.0).0)
        });
    let ip = client_ip_for(request.headers(), peer, state.trusted_proxy);
    if let Ok(value) = HeaderValue::from_str(&ip) {
        request
            .headers_mut()
            .insert(aos_hub_service::web::console::CLIENT_IP_HEADER, value);
    } else {
        // A resolved IP is always header-safe ASCII, but if it somehow is not,
        // remove any inbound value so a client cannot smuggle a forged bucket.
        request
            .headers_mut()
            .remove(aos_hub_service::web::console::CLIENT_IP_HEADER);
    }
    next.run(request).await
}

async fn healthz(State(state): State<Arc<AppState>>) -> Response {
    if let Err(err) = state.db.ping().await {
        return internal(err);
    }
    if let Err(err) = state.db.require_schema_identity().await {
        tracing::warn!(
            error = %format!("{err:#}"),
            "readiness probe detected schema identity or serving-window drift"
        );
        let mut response =
            (StatusCode::SERVICE_UNAVAILABLE, "degraded (schema drift)\n").into_response();
        response
            .headers_mut()
            .insert("x-aos-schema-drift", HeaderValue::from_static("1"));
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, max-age=0"),
        );
        return response;
    }
    let body = if let Some(supervisor) = &state.supervisor {
        let report = supervisor.health(aos_hub_model::clock::now_unix_secs());
        if !report.healthy {
            let body = if report.schema_drifted {
                "degraded (schema drift)\n".to_string()
            } else {
                format!(
                    "degraded (unhealthy tasks: {})\n",
                    report.unhealthy_tasks.join(", ")
                )
            };
            let mut response = (StatusCode::SERVICE_UNAVAILABLE, body).into_response();
            if report.schema_drifted {
                response
                    .headers_mut()
                    .insert("x-aos-schema-drift", HeaderValue::from_static("1"));
            }
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, max-age=0"),
            );
            return response;
        }
        format!("ok ({} tasks)\n", report.total_tasks)
    } else {
        "ok\n".to_string()
    };
    (StatusCode::OK, body).into_response()
}

async fn deployment_identity(State(state): State<Arc<AppState>>) -> Response {
    let Some(deployment_id) = state.deployment_id.as_deref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "deployment identity is not configured\n",
        )
            .into_response();
    };
    let Ok(value) = HeaderValue::from_str(deployment_id) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "deployment identity is invalid\n",
        )
            .into_response();
    };
    let mut response = (StatusCode::OK, deployment_id.to_owned()).into_response();
    response.headers_mut().insert("x-aos-deployment-id", value);
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    response
}

/// The Prometheus text-exposition `/metrics` endpoint.
///
/// Hand-formats the [exposition format] (no client dependency, per the
/// hermetic build) from live database counts: total registries and a
/// per-`state` breakdown, the webhook-delivery queue depth by lifecycle,
/// managed-cache totals, and bounded OCI catalog, provider-inventory, upload,
/// publication, placement, garbage-collection, and recovery aggregates. A
/// `build_info` gauge carries the crate version as a label. Every series is
/// preceded by its `# HELP`/`# TYPE` lines; OCI labels are fixed state/kind
/// classes rather than tenant or object identities.
///
/// [exposition format]: https://prometheus.io/docs/instrumenting/exposition_formats/
async fn metrics(State(state): State<Arc<AppState>>) -> Response {
    let body = match render_metrics(&state).await {
        Ok(body) => body,
        Err(err) => return internal(err),
    };
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

/// Render the `/metrics` exposition body from current database state.
///
/// # Errors
///
/// Returns an error on database failure.
async fn render_metrics(state: &AppState) -> Result<String, anyhow::Error> {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;

    let registries = state.db.list_registries().await?;
    let mut by_state: BTreeMap<String, u64> = BTreeMap::new();
    for registry in &registries {
        let label = state
            .db
            .index_status(registry.id)
            .await?
            .map(|s| s.state)
            .unwrap_or_else(|| "indexing".to_string());
        *by_state.entry(label).or_default() += 1;
    }
    let (pending, delivered, failed) = state.db.delivery_status_counts().await?;
    let oci_gc = state
        .db
        .oci_gc_metrics(aos_hub_model::clock::now_unix_secs())
        .await?;
    let oci = state
        .db
        .oci_operations_metrics(aos_hub_model::clock::now_unix_secs())
        .await?;
    let reused_objects = oci
        .catalog_logical_objects
        .saturating_sub(oci.catalog_unique_objects);
    let reused_bytes = oci
        .catalog_logical_bytes
        .saturating_sub(oci.catalog_unique_bytes);
    let reuse_ratio_micros = if oci.catalog_logical_bytes == 0 {
        0_u128
    } else {
        let logical = u128::from(oci.catalog_logical_bytes);
        (u128::from(reused_bytes) * 1_000_000 + logical / 2) / logical
    };
    let reuse_ratio = format!(
        "{}.{:06}",
        reuse_ratio_micros / 1_000_000,
        reuse_ratio_micros % 1_000_000
    );

    let mut out = String::new();
    let _ = writeln!(
        out,
        "# HELP aos_hub_registries_total Registered registries.\n\
         # TYPE aos_hub_registries_total gauge\n\
         aos_hub_registries_total {}",
        registries.len()
    );
    let _ = writeln!(
        out,
        "# HELP aos_hub_registries_by_state Registered registries by index state.\n\
         # TYPE aos_hub_registries_by_state gauge"
    );
    // Always emit the four known states (zero when absent) so a scrape never
    // loses a series, then any other state the index reports.
    for known in ["fresh", "indexing", "stale", "failed"] {
        let n = by_state.remove(known).unwrap_or(0);
        let _ = writeln!(out, "aos_hub_registries_by_state{{state=\"{known}\"}} {n}");
    }
    for (extra, n) in &by_state {
        let _ = writeln!(out, "aos_hub_registries_by_state{{state=\"{extra}\"}} {n}");
    }
    let _ = writeln!(
        out,
        "# HELP aos_hub_webhook_deliveries Webhook deliveries by status.\n\
         # TYPE aos_hub_webhook_deliveries gauge\n\
         aos_hub_webhook_deliveries{{status=\"pending\"}} {pending}\n\
         aos_hub_webhook_deliveries{{status=\"delivered\"}} {delivered}\n\
         aos_hub_webhook_deliveries{{status=\"failed\"}} {failed}"
    );
    let cm = state.db.cache_metrics().await?;
    let _ = writeln!(
        out,
        "# HELP aos_hub_caches_total Managed binary caches (live).\n\
         # TYPE aos_hub_caches_total gauge\n\
         aos_hub_caches_total {}\n\
         # HELP aos_hub_cache_objects_total Indexed cache objects across live caches.\n\
         # TYPE aos_hub_cache_objects_total gauge\n\
         aos_hub_cache_objects_total {}\n\
         # HELP aos_hub_cache_bytes_total Stored cache bytes across live caches.\n\
         # TYPE aos_hub_cache_bytes_total gauge\n\
         aos_hub_cache_bytes_total {}",
        cm.cache_count, cm.object_count, cm.used_bytes
    );
    let _ = writeln!(
        out,
        "# HELP aos_hub_cache_gc_runs Cache GC runs by outcome (lifetime).\n\
         # TYPE aos_hub_cache_gc_runs counter\n\
         aos_hub_cache_gc_runs{{status=\"ok\"}} {}\n\
         aos_hub_cache_gc_runs{{status=\"failed\"}} {}\n\
         # HELP aos_hub_cache_gc_freed_bytes Bytes reclaimed by cache GC (lifetime).\n\
         # TYPE aos_hub_cache_gc_freed_bytes counter\n\
         aos_hub_cache_gc_freed_bytes {}",
        cm.gc_runs_ok, cm.gc_runs_failed, cm.gc_freed_bytes
    );
    let _ = writeln!(
        out,
        "# HELP aos_hub_oci_rollout_enabled Whether an OCI capability is enabled.\n\
         # TYPE aos_hub_oci_rollout_enabled gauge\n\
         aos_hub_oci_rollout_enabled{{capability=\"pull\"}} {}\n\
         aos_hub_oci_rollout_enabled{{capability=\"push\"}} {}\n\
         aos_hub_oci_rollout_enabled{{capability=\"verified_publication\"}} {}\n\
         aos_hub_oci_rollout_enabled{{capability=\"administration\"}} {}\n\
         aos_hub_oci_rollout_enabled{{capability=\"garbage_collection\"}} {}",
        u8::from(state.container_rollout.pull),
        u8::from(state.container_rollout.push),
        u8::from(state.container_rollout.verified_publication),
        u8::from(state.container_rollout.administration),
        u8::from(state.container_rollout.garbage_collection)
    );
    let _ = writeln!(
        out,
        "# HELP aos_hub_oci_gc_runs Durable OCI garbage-collection runs by state.\n\
         # TYPE aos_hub_oci_gc_runs gauge\n\
         aos_hub_oci_gc_runs{{state=\"planned\"}} {}\n\
         aos_hub_oci_gc_runs{{state=\"applying\"}} {}\n\
         aos_hub_oci_gc_runs{{state=\"complete\"}} {}\n\
         aos_hub_oci_gc_runs{{state=\"failed_or_aborted\"}} {}\n\
         # HELP aos_hub_oci_gc_bytes OCI bytes reviewed or logically finalized.\n\
         # TYPE aos_hub_oci_gc_bytes gauge\n\
         aos_hub_oci_gc_bytes{{state=\"planned\"}} {}\n\
         aos_hub_oci_gc_bytes{{state=\"finalized\"}} {}\n\
         # HELP aos_hub_oci_gc_failed_actions Failed conditional-deletion placement actions.\n\
         # TYPE aos_hub_oci_gc_failed_actions gauge\n\
         aos_hub_oci_gc_failed_actions {}\n\
         # HELP aos_hub_oci_gc_blockers Durable fail-closed planning blockers.\n\
         # TYPE aos_hub_oci_gc_blockers gauge\n\
         aos_hub_oci_gc_blockers {}\n\
         # HELP aos_hub_oci_gc_stale_inventories Placements without a current complete inventory.\n\
         # TYPE aos_hub_oci_gc_stale_inventories gauge\n\
         aos_hub_oci_gc_stale_inventories {}",
        oci_gc.planned_runs,
        oci_gc.applying_runs,
        oci_gc.completed_runs,
        oci_gc.failed_runs,
        oci_gc.planned_bytes,
        oci_gc.finalized_bytes,
        oci_gc.failed_actions,
        oci_gc.blockers,
        oci_gc.stale_inventories
    );
    let _ = writeln!(
        out,
        "# HELP aos_hub_oci_catalog_objects OCI repository-object references and registry-unique objects.\n\
         # TYPE aos_hub_oci_catalog_objects gauge\n\
         aos_hub_oci_catalog_objects{{kind=\"logical\"}} {}\n\
         aos_hub_oci_catalog_objects{{kind=\"unique\"}} {}\n\
         aos_hub_oci_catalog_objects{{kind=\"reused\"}} {}\n\
         # HELP aos_hub_oci_catalog_bytes OCI logical, registry-unique, and reused catalog bytes.\n\
         # TYPE aos_hub_oci_catalog_bytes gauge\n\
         aos_hub_oci_catalog_bytes{{kind=\"logical\"}} {}\n\
         aos_hub_oci_catalog_bytes{{kind=\"unique\"}} {}\n\
         aos_hub_oci_catalog_bytes{{kind=\"reused\"}} {}\n\
         # HELP aos_hub_oci_reuse_ratio Fraction of logical catalog bytes reused through registry deduplication.\n\
         # TYPE aos_hub_oci_reuse_ratio gauge\n\
         aos_hub_oci_reuse_ratio {}\n\
         # HELP aos_hub_oci_provider_inventory_objects Physical objects in current complete provider inventory heads.\n\
         # TYPE aos_hub_oci_provider_inventory_objects gauge\n\
         aos_hub_oci_provider_inventory_objects {}\n\
         # HELP aos_hub_oci_provider_inventory_bytes Physical bytes in current complete provider inventory heads.\n\
         # TYPE aos_hub_oci_provider_inventory_bytes gauge\n\
         aos_hub_oci_provider_inventory_bytes {}",
        oci.catalog_logical_objects,
        oci.catalog_unique_objects,
        reused_objects,
        oci.catalog_logical_bytes,
        oci.catalog_unique_bytes,
        reused_bytes,
        reuse_ratio,
        oci.provider_inventory_objects,
        oci.provider_inventory_bytes
    );
    let _ = writeln!(
        out,
        "# HELP aos_hub_oci_uploads Durable OCI upload sessions by bounded state.\n\
         # TYPE aos_hub_oci_uploads gauge\n\
         aos_hub_oci_uploads{{state=\"active\"}} {}\n\
         aos_hub_oci_uploads{{state=\"completing\"}} {}\n\
         aos_hub_oci_uploads{{state=\"complete\"}} {}\n\
         aos_hub_oci_uploads{{state=\"failed\"}} {}\n\
         aos_hub_oci_uploads{{state=\"cancelled\"}} {}\n\
         aos_hub_oci_uploads{{state=\"expired_nonterminal\"}} {}\n\
         # HELP aos_hub_oci_publications Durable verified OCI publications by bounded state.\n\
         # TYPE aos_hub_oci_publications gauge\n\
         aos_hub_oci_publications{{state=\"preparing\"}} {}\n\
         aos_hub_oci_publications{{state=\"committing\"}} {}\n\
         aos_hub_oci_publications{{state=\"ready\"}} {}\n\
         aos_hub_oci_publications{{state=\"aborted\"}} {}\n\
         aos_hub_oci_publications{{state=\"failed\"}} {}\n\
         aos_hub_oci_publications{{state=\"stuck\"}} {}\n\
         # HELP aos_hub_oci_publication_ready_latency_seconds Time from publication creation to ready.\n\
         # TYPE aos_hub_oci_publication_ready_latency_seconds summary\n\
         aos_hub_oci_publication_ready_latency_seconds_sum {}\n\
         aos_hub_oci_publication_ready_latency_seconds_count {}",
        oci.uploads_active,
        oci.uploads_completing,
        oci.uploads_complete,
        oci.uploads_failed,
        oci.uploads_cancelled,
        oci.uploads_expired_nonterminal,
        oci.publications_preparing,
        oci.publications_committing,
        oci.publications_ready,
        oci.publications_aborted,
        oci.publications_failed,
        oci.publications_stuck_nonterminal,
        oci.publication_ready_latency_seconds_sum,
        oci.publication_ready_latency_count
    );
    let _ = writeln!(
        out,
        "# HELP aos_hub_oci_placements Enabled OCI placements by bounded health.\n\
         # TYPE aos_hub_oci_placements gauge\n\
         aos_hub_oci_placements{{health=\"ready\"}} {}\n\
         aos_hub_oci_placements{{health=\"unhealthy\"}} {}\n\
         # HELP aos_hub_oci_inventory_age_seconds Age of current complete provider inventories.\n\
         # TYPE aos_hub_oci_inventory_age_seconds gauge\n\
         aos_hub_oci_inventory_age_seconds{{stat=\"max\"}} {}\n\
         # HELP aos_hub_oci_inventory_events Durable provider-inventory recovery evidence.\n\
         # TYPE aos_hub_oci_inventory_events gauge\n\
         aos_hub_oci_inventory_events{{kind=\"failed\"}} {}\n\
         aos_hub_oci_inventory_events{{kind=\"takeover\"}} {}\n\
         # HELP aos_hub_oci_gc_recoveries Durable operator GC recovery actions.\n\
         # TYPE aos_hub_oci_gc_recoveries gauge\n\
         aos_hub_oci_gc_recoveries{{kind=\"action_requeue\"}} {}\n\
         # HELP aos_hub_oci_digest_mismatches Current inventory or catalog digest evidence mismatches.\n\
         # TYPE aos_hub_oci_digest_mismatches gauge\n\
         aos_hub_oci_digest_mismatches {}",
        oci.placements_ready,
        oci.placements_unhealthy,
        oci.max_inventory_age_seconds,
        oci.failed_inventory_generations,
        oci.inventory_takeover_count,
        oci.gc_requeue_count,
        oci.digest_mismatches
    );
    let _ = writeln!(
        out,
        "# HELP aos_hub_build_info Build information.\n\
         # TYPE aos_hub_build_info gauge\n\
         aos_hub_build_info{{version=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION")
    );
    Ok(out)
}

/// Build the shared [`ConsoleDeps`](aos_hub_service::web::console::ConsoleDeps) from
/// the hub's [`AppState`].
///
/// The native hub serves a nested-canonical registry's console pages through the
/// **shared** `aos_hub_service` console dispatcher (the single source of truth for
/// the console routing table), which needs these deps. The catch-all route
/// handlers carry only `state`, so this reconstructs the deps — all cheap `Arc`
/// clones over thin port wrappers — per call.
///
/// `default_storage_location` is `None` here: the nested dispatcher only serves
/// registry console pages, which never read it (it backs the instance-settings
/// page, served by the flat console router, where [`serve`] sets it explicitly).
fn console_deps(
    state: &Arc<AppState>,
    control: Option<Arc<aos_hub_service::service::RpcService>>,
) -> aos_hub_service::web::console::ConsoleDeps {
    aos_hub_service::web::console::ConsoleDeps {
        db: Arc::clone(&state.db),
        jwt_keys: state.auth.jwt_keys.clone(),
        external_url: state.external_url.clone(),
        dev: state.dev,
        ratelimit: Arc::clone(&state.ratelimit) as Arc<dyn aos_hub_service::ratelimit::RateLimiter>,
        mailer: Arc::clone(&state.mailer),
        sealer: Arc::clone(&state.sealer),
        http: Arc::new(crate::coreports::HubHttpClient::new(state.http.clone())),
        control,
    }
}

/// Builds native console dependencies for cross-shell request-contract tests.
///
/// This narrow adapter is compiled only with the non-default `test-support`
/// feature. Production hub and Worker builds therefore expose no constructor
/// whose sole purpose is a foreign crate's test harness.
#[cfg(feature = "test-support")]
#[must_use]
pub fn console_deps_for_worker_test(
    state: &Arc<AppState>,
) -> aos_hub_service::web::console::ConsoleDeps {
    console_deps(state, None)
}

#[cfg(test)]
mod hybrid_ingress_tests {
    use super::*;
    use aos_hub_db::hybrid_ingress::HYBRID_DELIVERY_HEADER;
    use aos_hub_db::hybrid_ingress::HYBRID_INGRESS_HEADER;
    use aos_hub_db::hybrid_ingress::HYBRID_NATIVE_DURATION_HEADER;
    use aos_hub_db::hybrid_ingress::HybridDeliveryTarget;
    use aos_hub_db::hybrid_ingress::HybridIngressAssertion;
    use aos_hub_db::hybrid_ingress::HybridIngressKey;
    use axum::http::Method;
    use sha2::{Digest as _, Sha256};
    use tower::ServiceExt as _;

    #[tokio::test]
    async fn both_hybrid_upload_modes_reject_bulk_before_polling_native_body() {
        use aos_hub_db::hybrid_ingress::HYBRID_UPLOAD_PHASE_HEADER;
        use aos_hub_db::hybrid_upload::HybridUploadMode;
        use std::sync::atomic::{AtomicBool, Ordering};

        for mode in [HybridUploadMode::Direct, HybridUploadMode::WorkerProxy] {
            let db = Arc::new(Database::open_in_memory().await.unwrap());
            let state = Arc::new(AppState::new(db, "https://hub.example.test".into()).await);
            let key = Arc::new(HybridIngressKey::new([9; 32]).unwrap());
            let work = Arc::new(
                crate::storage_work::RemoteStorageWorkClient::new(
                    "https://worker.example.test",
                    "deployment-1".into(),
                    &[8; 32],
                )
                .unwrap(),
            );
            let app = router_with_hybrid_upload_mode(
                state,
                Arc::clone(&key),
                "deployment-1".into(),
                work,
                None,
                mode,
            )
            .await;
            let path = "/aos.hub.v1.PublishService/UploadPart/ticket/1";
            let now = aos_hub_model::clock::now_unix_secs();
            let assertion = HybridIngressAssertion {
                version: 1,
                deployment_id: "deployment-1".into(),
                deployment_incarnation: None,
                issued_at: now,
                expires_at: now + 30,
                request_id: "bulk-body-refusal".into(),
                scheme: "https".into(),
                authority: "hub.example.test".into(),
                method: "PUT".into(),
                path_and_query: path.into(),
                body_sha256: hex::encode(Sha256::digest([])),
                upload_phase: Some("admit".into()),
                client_ip: "192.0.2.7".into(),
            };
            let polled = Arc::new(AtomicBool::new(false));
            let observed = Arc::clone(&polled);
            let body = axum::body::Body::from_stream(futures_util::stream::poll_fn(move |_| {
                observed.store(true, Ordering::SeqCst);
                std::task::Poll::Ready(None::<Result<axum::body::Bytes, std::io::Error>>)
            }));
            let request = axum::http::Request::builder()
                .method(Method::PUT)
                .uri(path)
                .header(HYBRID_INGRESS_HEADER, key.sign(&assertion).unwrap())
                .header(HYBRID_UPLOAD_PHASE_HEADER, "admit")
                .header(header::CONTENT_LENGTH, "2147483648")
                .body(body)
                .unwrap();

            let response = app.oneshot(request).await.unwrap();

            assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE, "{mode:?}");
            assert!(!polled.load(Ordering::SeqCst), "{mode:?}");
        }
    }

    #[tokio::test]
    async fn hybrid_origin_preserves_console_scope_and_replaces_transport_evidence() {
        let key = Arc::new(HybridIngressKey::new([9; 32]).unwrap());
        let app = Router::new()
            .route(
                "/header-probe",
                get(|headers: HeaderMap| async move {
                    assert_eq!(headers["x-aos-console-route"], "/-/instance");
                    assert_eq!(headers["x-aos-csrf"], "session-bound-proof");
                    assert_eq!(headers[header::ORIGIN], "https://hub.example.test");
                    assert_eq!(headers[header::HOST], "hub.example.test");
                    assert_eq!(headers["x-forwarded-for"], "192.0.2.7");
                    assert_eq!(headers["x-forwarded-proto"], "https");
                    for name in [
                        HYBRID_INGRESS_HEADER,
                        HYBRID_DELIVERY_HEADER,
                        HYBRID_NATIVE_DURATION_HEADER,
                        "x-aos-delivery-attestation",
                        "forwarded",
                    ] {
                        assert!(!headers.contains_key(name), "{name}");
                    }
                    StatusCode::NO_CONTENT
                }),
            )
            .layer(axum::middleware::from_fn({
                let key = Arc::clone(&key);
                move |request, next| {
                    let key = Arc::clone(&key);
                    async move {
                        verify_hybrid_ingress(
                            key,
                            "deployment-1".into(),
                            "https://hub.example.test".into(),
                            None,
                            request,
                            next,
                        )
                        .await
                    }
                }
            }));

        let now = aos_hub_model::clock::now_unix_secs();
        let assertion = HybridIngressAssertion {
            version: 1,
            deployment_id: "deployment-1".into(),
            deployment_incarnation: None,
            issued_at: now,
            expires_at: now + 30,
            request_id: "console-header-request".into(),
            scheme: "https".into(),
            authority: "hub.example.test".into(),
            method: "GET".into(),
            path_and_query: "/header-probe".into(),
            body_sha256: hex::encode(Sha256::digest([])),
            upload_phase: None,
            client_ip: "192.0.2.7".into(),
        };
        let request = axum::http::Request::builder()
            .uri("/header-probe")
            .header(HYBRID_INGRESS_HEADER, key.sign(&assertion).unwrap())
            .header("x-aos-console-route", "/-/instance")
            .header("x-aos-csrf", "session-bound-proof")
            .header(header::ORIGIN, "https://hub.example.test")
            .header(header::HOST, "spoofed.example.test")
            .header("x-forwarded-for", "203.0.113.1")
            .header("x-forwarded-proto", "http")
            .header(HYBRID_DELIVERY_HEADER, "caller-controlled")
            .header(HYBRID_NATIVE_DURATION_HEADER, "caller-controlled")
            .header("x-aos-delivery-attestation", "caller-controlled")
            .header("forwarded", "caller-controlled")
            .body(axum::body::Body::empty())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn canonical_health_preserves_alias_and_exact_signed_ingress() {
        aos_hub_model::domain::iam::validate_org_slug("health").unwrap();

        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let state = Arc::new(AppState::new(db, "https://hub.example.test".into()).await);
        let key = Arc::new(HybridIngressKey::new([9; 32]).unwrap());
        let work = Arc::new(
            crate::storage_work::RemoteStorageWorkClient::new(
                "https://worker.example.test",
                "deployment-1".into(),
                &[8; 32],
            )
            .unwrap(),
        );
        let app =
            router_with_hybrid_ingress(state, Arc::clone(&key), "deployment-1".into(), work).await;
        let now = aos_hub_model::clock::now_unix_secs();
        let assertion = HybridIngressAssertion {
            version: 1,
            deployment_id: "deployment-1".into(),
            deployment_incarnation: None,
            issued_at: now,
            expires_at: now + 30,
            request_id: "canonical-health-request".into(),
            scheme: "https".into(),
            authority: "hub.example.test".into(),
            method: "GET".into(),
            path_and_query: "/-/health".into(),
            body_sha256: hex::encode(Sha256::digest([])),
            upload_phase: None,
            client_ip: "192.0.2.7".into(),
        };

        for path in ["/-/health", "/healthz"] {
            let mut selected = assertion.clone();
            selected.path_and_query = path.into();
            let request = axum::http::Request::builder()
                .uri(path)
                .header(HYBRID_INGRESS_HEADER, key.sign(&selected).unwrap())
                .body(axum::body::Body::empty())
                .unwrap();

            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()["x-aos-hybrid-origin"], "1");
            let body = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap();
            assert_eq!(body.as_ref(), b"ok\n");
        }

        let unsigned = axum::http::Request::builder()
            .uri("/-/health")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = app.clone().oneshot(unsigned).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(!response.headers().contains_key("x-aos-hybrid-origin"));

        // Changing the path after signing cannot turn the legacy alias into
        // an authenticated canonical health request.
        let mut alias = assertion.clone();
        alias.path_and_query = "/healthz".into();
        let substituted = axum::http::Request::builder()
            .uri("/-/health")
            .header(HYBRID_INGRESS_HEADER, key.sign(&alias).unwrap())
            .body(axum::body::Body::empty())
            .unwrap();
        let response = app.clone().oneshot(substituted).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(!response.headers().contains_key("x-aos-hybrid-origin"));

        let mut foreign = assertion;
        foreign.authority = "other.example.test".into();
        let foreign = axum::http::Request::builder()
            .uri("/-/health")
            .header(HYBRID_INGRESS_HEADER, key.sign(&foreign).unwrap())
            .body(axum::body::Body::empty())
            .unwrap();
        let response = app.oneshot(foreign).await.unwrap();
        assert_eq!(response.status(), StatusCode::MISDIRECTED_REQUEST);
    }

    #[tokio::test]
    async fn hybrid_origin_rejects_direct_and_mismatched_requests() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let state = Arc::new(AppState::new(db, "https://hub.example.test".into()).await);
        let key = Arc::new(HybridIngressKey::new([9; 32]).unwrap());
        let work = Arc::new(
            crate::storage_work::RemoteStorageWorkClient::new(
                "https://worker.example.test",
                "deployment-1".into(),
                &[8; 32],
            )
            .unwrap(),
        );
        let app =
            router_with_hybrid_ingress(state, Arc::clone(&key), "deployment-1".into(), work).await;

        let direct = axum::http::Request::builder()
            .uri("/healthz")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = app.clone().oneshot(direct).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let now = aos_hub_model::clock::now_unix_secs();
        let assertion = HybridIngressAssertion {
            version: 1,
            deployment_id: "deployment-1".into(),
            deployment_incarnation: None,
            issued_at: now,
            expires_at: now + 30,
            request_id: "request-1".into(),
            scheme: "https".into(),
            authority: "hub.example.test".into(),
            method: "GET".into(),
            path_and_query: "/healthz".into(),
            body_sha256: hex::encode(Sha256::digest([])),
            upload_phase: None,
            client_ip: "192.0.2.7".into(),
        };
        let signed = key.sign(&assertion).unwrap();
        let authenticated = axum::http::Request::builder()
            .uri("/healthz")
            .header(HYBRID_INGRESS_HEADER, &signed)
            .body(axum::body::Body::empty())
            .unwrap();
        let response = app.clone().oneshot(authenticated).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["x-aos-hybrid-origin"], "1");
        assert!(
            response.headers()[HYBRID_NATIVE_DURATION_HEADER]
                .to_str()
                .unwrap()
                .parse::<u64>()
                .is_ok()
        );

        let upload_path = "/aos.hub.v1.BinaryCacheService/UploadObject/cache/ticket/bmFyL3g";
        let mut upload_assertion = assertion.clone();
        upload_assertion.method = "PUT".into();
        upload_assertion.path_and_query = upload_path.into();
        let upload = axum::http::Request::builder()
            .method(Method::PUT)
            .uri(upload_path)
            .header(HYBRID_INGRESS_HEADER, key.sign(&upload_assertion).unwrap())
            .body(axum::body::Body::empty())
            .unwrap();
        let response = app.clone().oneshot(upload).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        upload_assertion.upload_phase = Some("preflight".into());
        let preflight = axum::http::Request::builder()
            .method(Method::PUT)
            .uri(upload_path)
            .header(HYBRID_INGRESS_HEADER, key.sign(&upload_assertion).unwrap())
            .header(
                aos_hub_db::hybrid_ingress::HYBRID_UPLOAD_PHASE_HEADER,
                "preflight",
            )
            .body(axum::body::Body::empty())
            .unwrap();
        let response = app.clone().oneshot(preflight).await.unwrap();
        // A valid metadata phase reaches the real live cache/ticket lookup.
        // The nonexistent target is refused without admitting an upload.
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let mismatched_phase = axum::http::Request::builder()
            .method(Method::PUT)
            .uri(upload_path)
            .header(HYBRID_INGRESS_HEADER, key.sign(&upload_assertion).unwrap())
            .header(
                aos_hub_db::hybrid_ingress::HYBRID_UPLOAD_PHASE_HEADER,
                "admit",
            )
            .body(axum::body::Body::empty())
            .unwrap();
        let response = app.clone().oneshot(mismatched_phase).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let mismatched = axum::http::Request::builder()
            .uri("/metrics")
            .header(HYBRID_INGRESS_HEADER, signed)
            .body(axum::body::Body::empty())
            .unwrap();
        let response = app.oneshot(mismatched).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn hybrid_origin_signs_only_its_authorized_delivery_response() {
        let key = Arc::new(HybridIngressKey::new([9; 32]).unwrap());
        let target = HybridDeliveryTarget {
            object_key: "tenant/cache/nar/example.nar.zst".into(),
            external_binding: None,
            object_size: 64,
            object_etag: "\"object-version\"".into(),
            content_type: "application/octet-stream".into(),
            cache_control: "public, max-age=31536000, immutable".into(),
            producer_document: false,
            planned_response: None,
        };
        let target_header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&target).unwrap());
        let app = Router::new()
            .route(
                "/cache-object",
                get(move || {
                    let target_header = target_header.clone();
                    async move { ([(HYBRID_DELIVERY_HEADER, target_header)], "").into_response() }
                }),
            )
            .layer(axum::middleware::from_fn({
                let key = Arc::clone(&key);
                move |request, next| {
                    let key = Arc::clone(&key);
                    async move {
                        verify_hybrid_ingress(
                            key,
                            "deployment-1".into(),
                            "https://hub.example.test".into(),
                            None,
                            request,
                            next,
                        )
                        .await
                    }
                }
            }));
        let now = aos_hub_model::clock::now_unix_secs();
        let assertion = HybridIngressAssertion {
            version: 1,
            deployment_id: "deployment-1".into(),
            deployment_incarnation: None,
            issued_at: now,
            expires_at: now + 30,
            request_id: "delivery-request-1".into(),
            scheme: "https".into(),
            authority: "hub.example.test".into(),
            method: "GET".into(),
            path_and_query: "/cache-object".into(),
            body_sha256: hex::encode(Sha256::digest([])),
            upload_phase: None,
            client_ip: "192.0.2.7".into(),
        };
        let request = axum::http::Request::builder()
            .uri("/cache-object")
            .header(HYBRID_INGRESS_HEADER, key.sign(&assertion).unwrap())
            .body(axum::body::Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let compact = response.headers()[HYBRID_DELIVERY_HEADER].to_str().unwrap();
        assert_eq!(key.verify_delivery(compact, &assertion, now), Ok(target));
    }

    #[tokio::test]
    async fn live_delivery_origin_authenticates_exact_context_and_emits_no_body() {
        use aos_hub_db::hybrid_ingress::live::HYBRID_LIVE_DELIVERY_HEADER;
        use aos_hub_db::hybrid_ingress::live::HybridLiveDeliveryClass;
        use aos_hub_db::hybrid_ingress::live::HybridLiveDeliveryTarget;

        let key = Arc::new(HybridIngressKey::new([25; 32]).unwrap());
        let target = HybridLiveDeliveryTarget {
            registry_id: 1,
            registry_resource_version: 2,
            mirror_resource_version: 3,
            placement_id: 4,
            placement_resource_version: 5,
            write_spec_version: 6,
            placement_prefix: "live/main".into(),
            binding_id: 7,
            binding_resource_version: 8,
            protected_profile_digest: "11".repeat(32),
            upstream_base: "https://upstream.example.com/root".into(),
            path: "HEAD".into(),
            class: HybridLiveDeliveryClass::Metadata,
            maximum_bytes: 128 * 1024,
        };
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&target).unwrap());
        let app = Router::new()
            .route(
                "/live-object",
                get(move || {
                    let encoded = encoded.clone();
                    async move { ([(HYBRID_LIVE_DELIVERY_HEADER, encoded)], "").into_response() }
                }),
            )
            .layer(axum::middleware::from_fn({
                let key = key.clone();
                move |request, next| {
                    let key = key.clone();
                    async move {
                        verify_hybrid_ingress(
                            key,
                            "deployment-1".into(),
                            "https://hub.example.test".into(),
                            None,
                            request,
                            next,
                        )
                        .await
                    }
                }
            }));
        let now = aos_hub_model::clock::now_unix_secs();
        let original = HybridIngressAssertion {
            version: 1,
            deployment_id: "deployment-1".into(),
            deployment_incarnation: None,
            issued_at: now,
            expires_at: now + 30,
            request_id: "live-origin-1".into(),
            scheme: "https".into(),
            authority: "hub.example.test".into(),
            method: "GET".into(),
            path_and_query: "/live-object".into(),
            body_sha256: aos_hub_db::hybrid_ingress::body_sha256(&[]),
            upload_phase: None,
            client_ip: "192.0.2.7".into(),
        };

        let anonymous = axum::http::Request::builder()
            .uri("/live-object")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(anonymous).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        for method in ["GET", "HEAD"] {
            let mut original = original.clone();
            original.method = method.into();
            let request = axum::http::Request::builder()
                .uri("/live-object")
                .method(method)
                .header(HYBRID_INGRESS_HEADER, key.sign(&original).unwrap())
                .body(axum::body::Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let compact = response.headers()[HYBRID_LIVE_DELIVERY_HEADER]
                .to_str()
                .unwrap();
            assert_eq!(
                key.verify_live_delivery(compact, &original, now).unwrap(),
                target
            );
            assert!(key.verify_delivery(compact, &original, now).is_err());
            let mut foreign = original.clone();
            foreign.request_id.push('x');
            assert!(key.verify_live_delivery(compact, &foreign, now).is_err());
            assert!(
                axum::body::to_bytes(response.into_body(), 1)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[tokio::test]
    async fn hybrid_ingress_rejects_replayed_mutating_envelope_and_allows_safe_reads() {
        use aos_hub_db::hybrid_ingress::{
            HYBRID_INGRESS_HEADER, HybridIngressAssertion, HybridIngressKey,
        };
        use tower::ServiceExt as _;

        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let key = Arc::new(HybridIngressKey::new("9".repeat(64)).unwrap());
        let app = Router::new()
            .route(
                "/mutate",
                axum::routing::post(|| async { StatusCode::NO_CONTENT })
                    .get(|| async { StatusCode::OK }),
            )
            .layer(axum::middleware::from_fn({
                let key = Arc::clone(&key);
                let db = Arc::clone(&db);
                move |request, next| {
                    let key = Arc::clone(&key);
                    let db = Arc::clone(&db);
                    async move {
                        verify_hybrid_ingress(
                            key,
                            "deployment-1".into(),
                            "https://hub.example.test".into(),
                            Some(db),
                            request,
                            next,
                        )
                        .await
                    }
                }
            }));

        let now = aos_hub_model::clock::now_unix_secs();
        let body = br#"{"action":"create"}"#;
        let post_assertion = HybridIngressAssertion {
            version: 1,
            deployment_id: "deployment-1".into(),
            deployment_incarnation: None,
            issued_at: now,
            expires_at: now + 30,
            request_id: "mutating-req-001".into(),
            scheme: "https".into(),
            authority: "hub.example.test".into(),
            method: "POST".into(),
            path_and_query: "/mutate".into(),
            body_sha256: aos_hub_db::hybrid_ingress::body_sha256(body),
            upload_phase: None,
            client_ip: "192.0.2.8".into(),
        };
        let signed_post = key.sign(&post_assertion).unwrap();

        let make_post = |header: &str| {
            axum::http::Request::builder()
                .uri("/mutate")
                .method("POST")
                .header(HYBRID_INGRESS_HEADER, header)
                .body(axum::body::Body::from(body.as_slice()))
                .unwrap()
        };

        // First mutating request is admitted.
        let first = app.clone().oneshot(make_post(&signed_post)).await.unwrap();
        assert_eq!(first.status(), StatusCode::NO_CONTENT);

        // Captured mutating envelope replayed inside the 35s window is rejected.
        let replay = app.clone().oneshot(make_post(&signed_post)).await.unwrap();
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

        // A new request_id is admitted cleanly.
        let mut next_assertion = post_assertion.clone();
        next_assertion.request_id = "mutating-req-002".into();
        let signed_next = key.sign(&next_assertion).unwrap();
        let second = app.clone().oneshot(make_post(&signed_next)).await.unwrap();
        assert_eq!(second.status(), StatusCode::NO_CONTENT);

        // Safe GET requests are not blocked by mutating replay admission.
        let get_assertion = HybridIngressAssertion {
            method: "GET".into(),
            body_sha256: aos_hub_db::hybrid_ingress::body_sha256(&[]),
            request_id: "safe-get-001".into(),
            ..post_assertion.clone()
        };
        let signed_get = key.sign(&get_assertion).unwrap();
        for _ in 0..2 {
            let req = axum::http::Request::builder()
                .uri("/mutate")
                .method("GET")
                .header(HYBRID_INGRESS_HEADER, &signed_get)
                .body(axum::body::Body::empty())
                .unwrap();
            assert_eq!(
                app.clone().oneshot(req).await.unwrap().status(),
                StatusCode::OK
            );
        }

        // RUN-14 / LIFE-13: after snapshot restore bumps deployment_incarnation
        // and enters quarantine, pre-restore envelopes (incarnation 0) are
        // rejected even for fresh request IDs, mutating requests at the new
        // incarnation are refused with 503 while quarantined, and once
        // reconciliation completes, new-incarnation requests succeed cleanly.
        let fenced = db
            .apply_post_restore_fencing(&aos_hub_db::db::RestoreFencingOptions {
                restore_now: now,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(fenced.deployment_incarnation, 1);

        let mut stale_incarnation = post_assertion.clone();
        stale_incarnation.request_id = "pre-restore-001".into();
        let stale_signed = key.sign(&stale_incarnation).unwrap();
        assert_eq!(
            app.clone()
                .oneshot(make_post(&stale_signed))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        let mut quarantined_new = post_assertion.clone();
        quarantined_new.request_id = "post-restore-quarantined-001".into();
        quarantined_new.deployment_incarnation = Some(1);
        let quarantined_signed = key.sign(&quarantined_new).unwrap();
        assert_eq!(
            app.clone()
                .oneshot(make_post(&quarantined_signed))
                .await
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        db.reconcile_post_restore(&aos_hub_db::db::PostRestoreReconciliationEvidence {
            expected_incarnation: 1,
            reconciled_at: now + 1,
            revocation_log: Some(aos_hub_db::db::RestoreRevocationLog::default()),
            ..Default::default()
        })
        .await
        .unwrap();

        assert_eq!(
            app.clone()
                .oneshot(make_post(&quarantined_signed))
                .await
                .unwrap()
                .status(),
            StatusCode::NO_CONTENT
        );
        // Replaying the same post-restore envelope is still rejected.
        assert_eq!(
            app.clone()
                .oneshot(make_post(&quarantined_signed))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn hybrid_ingress_admits_120s_heavy_publication_control_rpc_and_rejects_replay() {
        use aos_hub_db::hybrid_ingress::{
            HYBRID_INGRESS_HEADER, HYBRID_UPLOAD_PHASE_HEADER, HybridIngressAssertion,
            HybridIngressKey, LONG_RPC_LIFETIME_SECONDS,
        };
        use tower::ServiceExt as _;

        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let key = Arc::new(HybridIngressKey::new("9".repeat(64)).unwrap());
        let app = Router::new()
            .route(
                "/aos.hub.v1.PublishService/CommitRegistryPublication",
                axum::routing::post(|| async { StatusCode::NO_CONTENT }),
            )
            .route(
                "/aos.hub.v1.DirectUploadService/CompleteBatch",
                axum::routing::post(|| async { StatusCode::NO_CONTENT }),
            )
            .layer(axum::middleware::from_fn({
                let key = Arc::clone(&key);
                let db = Arc::clone(&db);
                move |request, next| {
                    let key = Arc::clone(&key);
                    let db = Arc::clone(&db);
                    async move {
                        verify_hybrid_ingress(
                            key,
                            "deployment-1".into(),
                            "https://hub.example.test".into(),
                            Some(db),
                            request,
                            next,
                        )
                        .await
                    }
                }
            }));

        let now = aos_hub_model::clock::now_unix_secs();
        let body = br#"{}"#;

        for (path, upload_phase, request_id) in [
            (
                "/aos.hub.v1.PublishService/CommitRegistryPublication",
                None,
                "heavy-commit-001",
            ),
            (
                "/aos.hub.v1.DirectUploadService/CompleteBatch",
                Some("commit"),
                "heavy-complete-001",
            ),
        ] {
            let assertion = HybridIngressAssertion {
                version: 1,
                deployment_id: "deployment-1".into(),
                deployment_incarnation: None,
                issued_at: now,
                expires_at: now + LONG_RPC_LIFETIME_SECONDS,
                request_id: request_id.into(),
                scheme: "https".into(),
                authority: "hub.example.test".into(),
                method: "POST".into(),
                path_and_query: path.into(),
                body_sha256: aos_hub_db::hybrid_ingress::body_sha256(body),
                upload_phase: upload_phase.map(str::to_owned),
                client_ip: "192.0.2.8".into(),
            };
            let signed = key.sign(&assertion).unwrap();

            let build_request = || {
                let mut builder = axum::http::Request::builder()
                    .uri(path)
                    .method("POST")
                    .header(HYBRID_INGRESS_HEADER, &signed);
                if let Some(phase) = upload_phase {
                    builder = builder.header(HYBRID_UPLOAD_PHASE_HEADER, phase);
                }
                builder
                    .body(axum::body::Body::from(body.as_slice()))
                    .unwrap()
            };

            let first = app.clone().oneshot(build_request()).await.unwrap();
            assert_eq!(first.status(), StatusCode::NO_CONTENT, "{path}");

            let replay = app.clone().oneshot(build_request()).await.unwrap();
            assert_eq!(replay.status(), StatusCode::UNAUTHORIZED, "{path}");
        }
    }

    #[tokio::test]
    async fn try_router_fails_fast_on_invalid_deployment_id() {
        let db = Arc::new(Database::open_in_memory().await.unwrap());
        let mut state = AppState::new(db, "https://hub.example.test".into()).await;
        // Empty deployment_id is rejected by RpcService::with_deployment_id.
        state.deployment_id = Some(String::new());
        let err = try_router_with_transport(Arc::new(state), None)
            .await
            .err()
            .expect("empty deployment_id must fail fast instead of serving 503");
        assert!(
            format!("{err:#}").contains("deployment identity"),
            "unexpected error: {err:#}"
        );
    }

    #[tokio::test]
    async fn healthz_fails_readiness_with_503_on_schema_identity_or_floor_drift() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("healthz-drift.sqlite");
        let db = Arc::new(Database::open(&db_path).await.unwrap());
        let state = Arc::new(AppState::new(Arc::clone(&db), "http://127.0.0.1:8080".into()).await);
        let app = router(state).await;

        let make_health_req = |path: &str| {
            axum::http::Request::builder()
                .uri(path)
                .header(header::HOST, "127.0.0.1:8080")
                .body(axum::body::Body::empty())
                .unwrap()
        };

        for path in ["/healthz", "/-/health"] {
            let resp = app.clone().oneshot(make_health_req(path)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }

        // Raise minimum_serving_generation above this binary's generation -> immediate 503.
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "INSERT INTO instance_config (config_key, value) VALUES ('minimum_serving_generation', '999999')
             ON CONFLICT(config_key) DO UPDATE SET value = excluded.value",
            [],
        )
        .unwrap();
        for path in ["/healthz", "/-/health"] {
            let resp = app.clone().oneshot(make_health_req(path)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(resp.headers()["x-aos-schema-drift"], "1");
        }

        // Restore floor, then drift hub_schema_identity -> immediate 503.
        conn.execute(
            "DELETE FROM instance_config WHERE config_key = 'minimum_serving_generation'",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE hub_schema_identity SET identity = 'aos-hub/canonical-serving/999999'",
            [],
        )
        .unwrap();
        drop(conn);

        for path in ["/healthz", "/-/health"] {
            let resp = app.clone().oneshot(make_health_req(path)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(resp.headers()["x-aos-schema-drift"], "1");
        }
    }
}
