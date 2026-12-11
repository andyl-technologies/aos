//! Shared `axum::Router` construction for Worker fetch, sharded DO, and `do-e2e` runtimes.

use std::sync::Arc;

use axum::Router;
use wasm_bindgen::JsCast as _;
#[cfg(feature = "do-e2e")]
use worker::State;
use worker::{Env, Result};

use aos_hub_db::db::Database;
use aos_hub_model::auth::jwt::JwtKeys;
use aos_hub_service::ratelimit::RateLimiter;
use aos_hub_service::service::RpcService;
use aos_hub_service::web::console::{ConsoleDeps, console_router};

use crate::consoleports::{
    WorkerCloudflareControlPlaneClient, WorkerHttpClient, WorkerMailer,
    WorkerStorageCredentialProbeProvider, sealer_from_secret,
};

use super::{
    EMAIL_BINDING, HUB_CLOUDFLARE_API_TOKEN, HUB_DELIVERY_ATTESTATION_KEY, HUB_DEPLOYMENT_ID,
    HUB_DNS_JSON_ENDPOINT, HUB_DOMAIN_PROBE_SIGNER_MANIFEST, HUB_EMAIL_API_TOKEN,
    HUB_EMAIL_API_URL, HUB_EMAIL_FROM, HUB_EXTERNAL_URL, HUB_JWT_SECRET,
    HUB_RELEASE_EVIDENCE_CONFIG, HUB_ROUTE_PUBLICATION_MANIFEST, HUB_ROUTE_PUBLICATION_PUBLIC_KEY,
    HUB_ROUTE_RESERVATION_KEYRING, HUB_SEAL_KEY, container_rollout, worker_egress,
};

#[cfg(feature = "do-e2e")]
struct DoE2eReindexer;

#[cfg(feature = "do-e2e")]
#[async_trait::async_trait(?Send)]
impl aos_hub_service::reindex::Reindexer for DoE2eReindexer {
    async fn reindex(
        &self,
        _registry: &aos_hub_db::db::RegistryRecord,
    ) -> anyhow::Result<Option<String>> {
        Ok(None)
    }
}

/// Builds the complete shared router with the live-workerd storage adapter.
#[cfg(feature = "do-e2e")]
pub(super) async fn router_from_do_e2e(
    state: &State,
    env: &Env,
    db: Arc<Database>,
) -> Result<(Router, Arc<RpcService>, ConsoleDeps)> {
    let secret = env.secret(HUB_JWT_SECRET)?.to_string();
    let jwt_keys = JwtKeys::from_secret(secret.as_bytes());
    let external_url = env.var(HUB_EXTERNAL_URL)?.to_string();
    let coordinator: Arc<dyn aos_hub_service::coordinator::Coordinator> =
        Arc::new(crate::coordinatorobj::WorkerCoordinator::from_env(env)?);
    let rate_limiter: Arc<dyn RateLimiter> = Arc::new(
        aos_hub_service::ratelimit::CoordinatorRateLimiter::new(Arc::clone(&coordinator)),
    );
    let lease: Arc<dyn aos_hub_service::lease::PublishLease> = Arc::new(
        aos_hub_service::lease::CoordinatorLease::new(Arc::clone(&coordinator)),
    );
    let fetch: Arc<dyn aos_hub_service::fetch::SurfaceProvider> = Arc::new(
        crate::e2e_surface::DoE2eSurfaceProvider::new(state.storage().sql())
            .map_err(|error| worker::Error::RustError(format!("e2e storage: {error:#}")))?,
    );
    let write: Arc<dyn aos_hub_service::surface_write::SurfaceWriteProvider> = Arc::new(
        crate::e2e_surface::DoE2eSurfaceProvider::new(state.storage().sql())
            .map_err(|error| worker::Error::RustError(format!("e2e storage: {error:#}")))?,
    );
    let service = RpcService::new(
        Arc::clone(&db),
        jwt_keys.clone(),
        external_url.clone(),
        Arc::clone(&rate_limiter),
        fetch,
        write,
        lease,
        Arc::new(DoE2eReindexer),
        Arc::new(
            aos_hub_service::topology_probe::DatabaseTopologyProbeScheduler::new(Arc::clone(&db)),
        ),
        None,
    )
    .with_container_rollout(container_rollout(env)?)
    .with_deployment_id(
        env.var(HUB_DEPLOYMENT_ID)
            .ok()
            .map(|value| value.to_string()),
    )
    .map_err(|_| worker::Error::RustError("configured deployment identity is invalid".into()))?;

    let service = Arc::new(service);
    let egress = worker_egress(env)?;
    let sealer = sealer_from_secret(&env.secret(HUB_SEAL_KEY)?.to_string())
        .map_err(|error| worker::Error::RustError(format!("e2e sealer: {error:#}")))?;
    let console_deps = ConsoleDeps {
        db,
        jwt_keys,
        external_url,
        dev: false,
        ratelimit: rate_limiter,
        mailer: Arc::new(WorkerMailer::new(
            None,
            None,
            None,
            None,
            Arc::clone(&egress),
        )),
        sealer,
        http: Arc::new(WorkerHttpClient::new(egress)),
        control: Some(Arc::clone(&service)),
    };
    let router = aos_hub_service::connect::router(Arc::clone(&service))
        .merge(console_router(console_deps.clone()));
    Ok((router, service, console_deps))
}

/// Builds the shared `axum` router over a database backend and R2 bindings.
///
/// Constructs the runtime-neutral pieces once — a non-migrating [`Database`]
/// over the colocated-SQLite [`crate::sqldobackend`] (the schema is applied by the operator
/// `HubDb` schema bootstrap, the HS256 [`JwtKeys`],
/// the external URL, and the Durable-Object-backed rate limiter
/// ([`crate::coordinatorobj`]) — and wires them into **both** shared routers:
///
/// - the RPC + facade + browse router built from the [`RpcService`]
///   ([`aos_hub_service::connect::router`]), over the R2 surface provider
///   ([`crate::surface`]);
/// - the browser identity and application-shell router ([`console_router`])
///   built from [`ConsoleDeps`], the Worker's [`WorkerMailer`] and
///   [`WorkerHttpClient`], and the shared AES-GCM sealer from
///   `HUB_SEAL_KEY`.
///
/// Both routers carry their own state, so they merge into one `Router<()>`
/// exactly as the native hub composes them; the console's static paths win
/// over the facade wildcard by static-over-dynamic precedence.
///
/// # Errors
///
/// Returns an error if a binding is missing, the required external URL is
/// invalid, the `HUB_JWT_SECRET` or
/// `HUB_SEAL_KEY` secret is absent or empty, or the rate-limiter table cannot
/// be ensured.
///
/// The authoritative `HubDb` caller supplies a colocated
/// [`SqlDoBackend`](crate::sqldobackend). Resource-affine execution objects
/// supply the seal-gated [`RemoteHubBackend`](crate::remotebackend), which
/// keeps transaction ownership in `HubDb`. Everything else (JWT,
/// rate-limit bindings, surface, lease, reindexer, and KV projections) is
/// built from `env`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RouterRuntimeKind {
    Colocated,
    ExecutionShard,
}

pub(super) async fn router_from(
    env: &Env,
    db: Arc<Database>,
    runtime_kind: RouterRuntimeKind,
) -> Result<(
    Router,
    Arc<RpcService>,
    ConsoleDeps,
    Option<Arc<aos_hub_service::delivery_attestation::IngressAssertionVerifier>>,
)> {
    let secret = env.secret(HUB_JWT_SECRET)?.to_string();
    if secret.is_empty() {
        return Err(worker::Error::RustError(format!(
            "{HUB_JWT_SECRET} secret is empty; set it with `wrangler secret put {HUB_JWT_SECRET}`"
        )));
    }
    let jwt_keys = JwtKeys::from_secret(secret.as_bytes());

    // The canonical URL is also the exact trusted control-plane authority.
    // It must be deployment configuration: deriving it from the incoming
    // request origin would let an arbitrary `Host` gain access to the API,
    // console, or routes.
    let external_url = env
        .var(HUB_EXTERNAL_URL)
        .map_err(|_| {
            worker::Error::RustError(format!(
                "{HUB_EXTERNAL_URL} is required and must name the control-plane origin"
            ))
        })?
        .to_string();
    if external_url.is_empty() {
        return Err(worker::Error::RustError(format!(
            "{HUB_EXTERNAL_URL} must not be empty"
        )));
    }

    let seal_secret = env.secret(HUB_SEAL_KEY)?.to_string();
    if seal_secret.is_empty() {
        return Err(worker::Error::RustError(format!(
            "{HUB_SEAL_KEY} secret is empty; set it with `wrangler secret put {HUB_SEAL_KEY}`"
        )));
    }
    let sealer = sealer_from_secret(&seal_secret)
        .map_err(|err| worker::Error::RustError(format!("seal key: {err:#}")))?;
    let release_evidence = match env.secret(HUB_RELEASE_EVIDENCE_CONFIG).ok() {
        Some(config) => {
            let deployment_id = env.var(HUB_DEPLOYMENT_ID).map_err(|_| {
                worker::Error::RustError(format!(
                    "{HUB_DEPLOYMENT_ID} is required with release receipt signing"
                ))
            })?;
            Some(Arc::new(
                aos_hub_service::release_receipt_signer::Ed25519ReleaseEvidenceAuthority::from_json(
                    deployment_id.to_string(),
                    &config.to_string(),
                )
                .map_err(|error| {
                    worker::Error::RustError(format!(
                        "release evidence authority is invalid: {error:#}"
                    ))
                })?,
            )
                as Arc<
                    dyn aos_hub_service::release_receipt_signer::ReleaseEvidenceAuthority,
                >)
        }
        None => None,
    };
    let secret_versions = crate::secretversions::from_env(env)?;
    let route_reservation_secret = env
        .secret(HUB_ROUTE_RESERVATION_KEYRING)
        .map_err(|_| {
            worker::Error::RustError(format!(
                "{HUB_ROUTE_RESERVATION_KEYRING} is required for route management"
            ))
        })?
        .to_string();
    let route_reservation_keyring = Arc::new(
        aos_hub_service::service::ConfiguredRouteReservationKeyring::from_json(
            &route_reservation_secret,
        )
        .map_err(|error| {
            worker::Error::RustError(format!(
                "{HUB_ROUTE_RESERVATION_KEYRING} is invalid: {error:#}"
            ))
        })?,
    );
    if runtime_kind == RouterRuntimeKind::Colocated {
        route_reservation_keyring
            .validate_referenced_versions(&db)
            .await
            .map_err(|error| {
                worker::Error::RustError(format!(
                    "{HUB_ROUTE_RESERVATION_KEYRING} cannot open this database: {error:#}"
                ))
            })?;
    }
    let delivery_attestation_verifier = env
        .secret(HUB_DELIVERY_ATTESTATION_KEY)
        .ok()
        .map(|secret| {
            aos_hub_service::delivery_attestation::IngressAssertionVerifier::new(
                secret.to_string().as_bytes(),
            )
            .map(Arc::new)
            .map_err(|err| {
                worker::Error::RustError(format!(
                    "{HUB_DELIVERY_ATTESTATION_KEY} is invalid: {err}"
                ))
            })
        })
        .transpose()?;

    // Email delivery, in priority order (see `WorkerMailer`):
    //  1. the Cloudflare Email Service `EMAIL` binding + `HUB_EMAIL_FROM`,
    //  2. the `HUB_EMAIL_API_URL` HTTP relay (+ optional bearer),
    //  3. logging (dev/unconfigured).
    // The `EMAIL` binding is the structured Email Sending API, which has no
    // matching workers-rs wrapper (0.8's typed `SendEmail` is the raw-MIME
    // Email Routing product — see `WorkerMailer`), so it is read as a raw JS
    // object via Reflect and handed to the mailer for the JS interop call.
    let email_binding = js_sys::Reflect::get(
        env.as_ref(),
        &wasm_bindgen::JsValue::from_str(EMAIL_BINDING),
    )
    .ok()
    .filter(|v| !v.is_undefined())
    .and_then(|v| v.dyn_into::<js_sys::Object>().ok());
    let email_from = env.var(HUB_EMAIL_FROM).ok().map(|v| v.to_string());
    let email_api_url = env.var(HUB_EMAIL_API_URL).ok().map(|v| v.to_string());
    let email_api_token = env.secret(HUB_EMAIL_API_TOKEN).ok().map(|s| s.to_string());

    let egress = worker_egress(env)?;
    let cloudflare_api_token = env
        .secret(HUB_CLOUDFLARE_API_TOKEN)
        .map_err(|_| worker::Error::RustError(format!("{HUB_CLOUDFLARE_API_TOKEN} is required")))?
        .to_string();

    let dns_endpoint = env.var(HUB_DNS_JSON_ENDPOINT).map_err(|_| {
        worker::Error::RustError(format!(
            "{HUB_DNS_JSON_ENDPOINT} is required for domain verification"
        ))
    })?;
    let tls_probe_verifier = aos_hub_service::topology_probe::DomainTlsProbeVerifier::new();
    let signer_manifest = env
        .secret(HUB_DOMAIN_PROBE_SIGNER_MANIFEST)
        .map_err(|_| {
            worker::Error::RustError(format!(
                "{HUB_DOMAIN_PROBE_SIGNER_MANIFEST} is required for domain verification"
            ))
        })?
        .to_string();
    let domain_probe_terminator = Arc::new(
        aos_hub_service::topology_probe::ManifestDomainProbeTerminatorProvider::from_json(
            &signer_manifest,
            "worker_secret",
        )
        .map_err(|error| {
            worker::Error::RustError(format!(
                "{HUB_DOMAIN_PROBE_SIGNER_MANIFEST} is invalid: {error:#}"
            ))
        })?,
    );
    // Validate readiness while constructing the runtime, rather than
    // accepting verification work that a later queue consumer cannot run.
    let route_http: Arc<dyn aos_hub_service::web::console::ports::HttpClient> =
        Arc::new(WorkerHttpClient::new(Arc::clone(&egress)));
    let mut domain_probe_readiness = aos_hub_service::topology_probe::DomainProbeController::new(
        Arc::clone(&db),
        Arc::clone(&route_http),
        tls_probe_verifier,
        dns_endpoint.to_string(),
        "cloudflare-worker",
    )
    .map_err(|error| worker::Error::RustError(format!("domain probes: {error:#}")))?;
    let mut route_adapters =
        aos_hub_service::topology_probe::ControllerOwnedRouteObservationProvider::new()
            .with_external(Arc::new(
                aos_hub_service::topology_probe::CloudflareRouteControlPlane::new(
                    Arc::new(WorkerCloudflareControlPlaneClient::new(
                        Arc::clone(&egress),
                        cloudflare_api_token,
                    )),
                    Arc::clone(&route_http),
                ),
            ));
    domain_probe_readiness = domain_probe_readiness.with_storage_credential_probe(Arc::new(
        WorkerStorageCredentialProbeProvider::new(
            Arc::clone(&egress),
            Arc::clone(&secret_versions),
        ),
    ));
    match (
        env.secret(HUB_ROUTE_PUBLICATION_MANIFEST).ok(),
        env.var(HUB_ROUTE_PUBLICATION_PUBLIC_KEY).ok(),
    ) {
        (Some(manifest), Some(public_key)) => {
            let direct = aos_hub_service::topology_probe::SignedManifestRouteObservationProvider::from_signed_json(
                &manifest.to_string(),
                &public_key.to_string(),
                Arc::clone(&route_http),
            )
            .map_err(|error| worker::Error::RustError(format!("route publication manifest: {error:#}")))?;
            route_adapters = route_adapters.with_direct(Arc::new(direct));
        }
        (None, None) => {}
        _ => {
            return Err(worker::Error::RustError(format!(
                "{HUB_ROUTE_PUBLICATION_MANIFEST} and {HUB_ROUTE_PUBLICATION_PUBLIC_KEY} must be configured together"
            )));
        }
    }
    domain_probe_readiness = domain_probe_readiness.with_route_observer(Arc::new(route_adapters));
    drop(domain_probe_readiness);

    // Rate limiting uses the **edge-local** Rate Limiting bindings —
    // `limit({key})` increments a machine-local counter with no network
    // round-trip, so it adds nothing to the read path (the earlier Durable
    // Object limiter added a ~100 ms cross-region hop per request). The
    // publish lease keeps its DO backing (a write-path concern).
    let ratelimit: Arc<dyn RateLimiter> =
        Arc::new(crate::edgeratelimit::EdgeRateLimiter::from_env(env)?);
    // The DO coordinator now backs only the cross-isolate publish lease; its
    // hop is paid only on a publish, never on a read.
    let coordinator: Arc<dyn aos_hub_service::coordinator::Coordinator> =
        Arc::new(crate::coordinatorobj::WorkerCoordinator::from_env(env)?);

    let surface: Arc<dyn aos_hub_service::fetch::SurfaceProvider> =
        Arc::new(crate::surface::R2SurfaceProvider::new(
            env.bucket(crate::handlers::bindings::R2)?,
            Arc::clone(&db),
            Arc::clone(&secret_versions),
            Arc::clone(&egress),
        ));
    let surface_write: Arc<dyn aos_hub_service::surface_write::SurfaceWriteProvider> = Arc::new(
        crate::surface::R2SurfaceWriteProvider::new(
            env.bucket(crate::handlers::bindings::R2)?,
            Arc::clone(&db),
            Arc::clone(&secret_versions),
            Arc::clone(&egress),
        )
        .with_guard_env(env.clone()),
    );

    // The cross-isolate publish lease and queued reindexer back the
    // shared facade-write handler on the Worker. The lease lives in the
    // Durable Object coordinator (one serialized instance owns the lease);
    // indexing runs through the durable job consumer so a large registry
    // cannot extend an already-committed request beyond its client timeout.
    // The periodic Cron remains the backstop if queue admission fails.
    let lease: Arc<dyn aos_hub_service::lease::PublishLease> = Arc::new(
        aos_hub_service::lease::CoordinatorLease::new(Arc::clone(&coordinator)),
    );
    let queue: Arc<dyn aos_hub_service::jobs::Queue> = Arc::new(
        crate::workerqueue::WorkerQueue::from_env_with_db(env, Arc::clone(&db))?,
    );
    // Validate Worker-only startup coordination mechanism admissibility
    // fail-closed before admitting any request (`RUN-12`).
    crate::runtime_gate::validate_worker_startup_mechanisms(
        &crate::runtime_gate::WorkerMechanismWiring {
            hybrid: false,
            coordinator_publish_lease_wired: true,
            worker_jobs_sql_wired: true,
            hybrid_ingress_key_wired: false,
            storage_work_guard_wired: false,
        },
    )
    .map_err(|error| {
        worker::Error::RustError(format!(
            "worker coordination mechanism admissibility failed: {error:#}"
        ))
    })?;
    let reindexer: Arc<dyn aos_hub_service::reindex::Reindexer> = Arc::new(
        aos_hub_service::reindex::QueuedReindexer::new(Arc::clone(&queue)),
    );

    let mut service = RpcService::new(
        Arc::clone(&db),
        jwt_keys.clone(),
        external_url.clone(),
        Arc::clone(&ratelimit),
        Arc::clone(&surface),
        Arc::clone(&surface_write),
        Arc::clone(&lease),
        Arc::clone(&reindexer),
        Arc::new(
            aos_hub_service::topology_probe::DatabaseTopologyProbeScheduler::new(Arc::clone(&db))
                .with_wakeup(Arc::clone(&queue)),
        ),
        Some(Arc::clone(&sealer)),
    )
    .with_container_rollout(container_rollout(env)?)
    .with_secret_versions(Arc::clone(&secret_versions))
    .with_origin_fetch(Arc::new(crate::surface::WorkerOriginFetch::new(
        Arc::clone(&egress),
    )))
    .with_domain_probe_terminator(domain_probe_terminator)
    .with_identity_domain_verifier(Arc::new(
        aos_hub_service::topology_probe::DnsJsonIdentityDomainVerifier::new(
            Arc::clone(&route_http),
            dns_endpoint.to_string(),
        ),
    ))
    .with_route_reservation_keyring(route_reservation_keyring)
    .with_maintenance_jobs(queue)
    // Read-through cache hot point-key state (sessions/tokens/config/routing) off
    // the relational read path via Workers KV (the `SESSIONS` namespace). When the
    // binding is absent the service falls back to the database.
    .with_kv(Arc::new(crate::workerkv::WorkerKv::new(
        env.kv(crate::handlers::bindings::KV_SESSIONS)?,
    )));
    service = service
        .with_deployment_id(
            env.var(HUB_DEPLOYMENT_ID)
                .ok()
                .map(|value| value.to_string()),
        )
        .map_err(|_| {
            worker::Error::RustError("configured deployment identity is invalid".into())
        })?;
    if let Ok(keys) = env.var("HUB_REGISTRY_CACHE_PUBLIC_KEYS") {
        service = service
            .with_registry_cache_public_keys(serde_json::from_str(&keys.to_string()).map_err(
                |error| worker::Error::RustError(format!("registry cache public keys: {error}")),
            )?)
            .map_err(|error| {
                worker::Error::RustError(format!("registry cache public keys: {error:#}"))
            })?;
    }
    if let Some(authority) = release_evidence {
        service = service.with_release_evidence(authority);
    }
    let service = Arc::new(service);

    let console_deps = ConsoleDeps {
        db,
        jwt_keys,
        external_url,
        dev: false,
        ratelimit,
        mailer: Arc::new(WorkerMailer::new(
            email_binding,
            email_from,
            email_api_url,
            email_api_token,
            Arc::clone(&egress),
        )),
        sealer,
        http: Arc::new(WorkerHttpClient::new(Arc::clone(&egress))),
        control: Some(Arc::clone(&service)),
    };

    // The service is returned alongside the router so the bridge can run the
    // shared typed delivery-route decision before dispatch (the Worker's
    // `!Send` services preclude the native `from_fn` middleware). The
    // `ConsoleDeps` are cloned out before being moved into `console_router`
    // so the bridge can also run the shared nested-canonical console
    // dispatcher (the console routes capture only a single-segment slug, so
    // a nested registry's `/-/` pages need the explicit dispatcher).
    let router = aos_hub_service::connect::router(Arc::clone(&service))
        .merge(console_router(console_deps.clone()));
    Ok((router, service, console_deps, delivery_attestation_verifier))
}
