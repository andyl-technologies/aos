//! The Workers runtime entry points: the `fetch` and `scheduled` handlers.
//!
//! The `fetch` handler bridges **every** request to the shared `axum` router
//! ([`aos_hub_service::connect::router`]), built per request over the
//! Worker's HubDb/R2 bindings and bridged to the Workers
//! runtime by [`crate::bridge`]. That one router serves the
//! `aos.hub.v1.*` RPC surface, the machine-path facade, and the no-JS
//! browse UI + JSON read API ([`aos_hub_service::web`]), all single-sourced
//! with the native hub.
//!
//! Two layers sit in front of the router for read performance: an **edge
//! cache read-through** (`caches.default`) serves a previously-stored public
//! facade object — NAR/narinfo — straight from the colo without a HubDb
//! dispatch. Authenticated, non-cacheable, and write requests always reach
//! the Durable Object router.

mod durable_objects;
#[cfg(feature = "do-e2e")]
mod e2e;
mod jobs;
mod router;

// Durable Object classes are exported to the Workers JS runtime via
// `#[durable_object]` rather than referenced from Rust outside `entry`.
#[allow(unused_imports)]
pub use durable_objects::{
    HubCacheShard, HubControlShard, HubDb, HubRegistryShard, HubTenantShard,
};

use std::sync::Arc;

use futures_util::{StreamExt, stream};
use worker::{
    Cache, Context, Env, MessageExt, Method, Request, Response, Result, ScheduleContext,
    ScheduledEvent,
};

use aos_hub_service::kv::KvStore as _;

use crate::RequestShardingMode;
use crate::consoleports::WorkerEgressClient;

use self::jobs::{record_job_envelope, run_job_envelope};

/// The Wrangler secret holding the HS256 JWT signing secret.
pub(self) const HUB_JWT_SECRET: &str = "HUB_JWT_SECRET";
/// The Wrangler secret holding the at-rest secret-sealing key.
///
/// Hashed to a 256-bit AES-GCM instance key (see
/// [`sealer_from_secret`](crate::consoleports::sealer_from_secret)); the
/// console's OIDC token exchange unseals a tenant's client secret with it.
pub(self) const HUB_SEAL_KEY: &str = "HUB_SEAL_KEY";
/// Optional HMAC key shared with an authenticated upstream ingress adapter.
pub(self) const HUB_DELIVERY_ATTESTATION_KEY: &str = "HUB_DELIVERY_ATTESTATION_KEY";
/// JSON secret containing Worker TLS-terminator probe signer material.
pub(self) const HUB_DOMAIN_PROBE_SIGNER_MANIFEST: &str = "HUB_DOMAIN_PROBE_SIGNER_MANIFEST";
/// JSON secret containing active and retained route URL-reservation keys.
pub(self) const HUB_ROUTE_RESERVATION_KEYRING: &str = "HUB_ROUTE_RESERVATION_KEYRING";
/// Signed controller-owned publication manifest for direct-route probes.
pub(self) const HUB_ROUTE_PUBLICATION_MANIFEST: &str = "HUB_ROUTE_PUBLICATION_MANIFEST";
/// Pinned Ed25519 public key for the direct-route publication manifest.
pub(self) const HUB_ROUTE_PUBLICATION_PUBLIC_KEY: &str = "HUB_ROUTE_PUBLICATION_PUBLIC_KEY";
/// The Wrangler `[vars]` entry holding the hub's externally-reachable URL.
pub(self) const HUB_EXTERNAL_URL: &str = "HUB_EXTERNAL_URL";
pub(self) const HUB_LAYER7_DELIVERY_HOSTS: &str = "HUB_LAYER7_DELIVERY_HOSTS";
/// Immutable source/build identity used to attest the active deployment.
pub(self) const HUB_DEPLOYMENT_ID: &str = "HUB_DEPLOYMENT_ID";
/// Atomic JSON secret containing role-separated release evidence keys.
pub(self) const HUB_RELEASE_EVIDENCE_CONFIG: &str = "HUB_RELEASE_EVIDENCE_CONFIG";
/// Staged request-execution cutover: `off`, `read`, or `on`.
const HUB_REQUEST_SHARDING: &str = "HUB_REQUEST_SHARDING";
/// Explicit deployment topology: `worker_only` or `hybrid`.
const HUB_TOPOLOGY: &str = "HUB_TOPOLOGY";

/// Verifies the internal auth header (`x-hub-seal`) in constant time
/// against `HUB_INTERNAL_AUTH_TOKEN` (falling back to `HUB_SEAL_KEY` when
/// the dedicated internal auth token is not configured).
pub(self) fn verify_internal_auth(env: &Env, req: &Request) -> bool {
    let Ok(expected) = crate::remotebackend::resolve_internal_auth_token(env) else {
        return false;
    };
    let supplied = req
        .headers()
        .get("x-hub-seal")
        .ok()
        .flatten()
        .unwrap_or_default();
    crate::remoteprotocol::constant_time_secret_eq(&expected, &supplied)
}

pub(self) fn hybrid_mode(env: &Env) -> Result<bool> {
    match env.var(HUB_TOPOLOGY).map(|value| value.to_string()) {
        Err(_) => Ok(false),
        Ok(value) if value == "worker_only" => Ok(false),
        Ok(value) if value == "hybrid" => Ok(true),
        Ok(value) => Err(worker::Error::RustError(format!(
            "{HUB_TOPOLOGY} must be worker_only or hybrid; got {value:?}"
        ))),
    }
}
/// Optional fail-closed OCI Distribution pull rollout flag.
const HUB_OCI_PULL_ENABLED: &str = "HUB_OCI_PULL_ENABLED";
/// Optional fail-closed OCI Distribution push rollout flag.
const HUB_OCI_PUSH_ENABLED: &str = "HUB_OCI_PUSH_ENABLED";
/// Optional fail-closed verified container-publication rollout flag.
const HUB_OCI_VERIFIED_PUBLICATION_ENABLED: &str = "HUB_OCI_VERIFIED_PUBLICATION_ENABLED";
/// Optional fail-closed container-administration rollout flag.
const HUB_OCI_ADMINISTRATION_ENABLED: &str = "HUB_OCI_ADMINISTRATION_ENABLED";
/// Optional fail-closed container garbage-collection rollout flag.
const HUB_OCI_GC_ENABLED: &str = "HUB_OCI_GC_ENABLED";
/// Non-cacheable endpoint exposing [`HUB_DEPLOYMENT_ID`].
const DEPLOYMENT_ID_PATH: &str = "/.well-known/aos-deployment";
/// Optional `[vars]` entry: the email-relay endpoint magic links are
/// `POST`ed to. Unset → [`WorkerMailer`] logs the link instead.
pub(self) const HUB_EMAIL_API_URL: &str = "HUB_EMAIL_API_URL";
pub(self) const HUB_DNS_JSON_ENDPOINT: &str = "HUB_DNS_JSON_ENDPOINT";
/// Optional repository-owned native egress-router endpoint.
const HUB_EGRESS_GATEWAY_URL: &str = "HUB_EGRESS_GATEWAY_URL";

/// Optional shared authentication key for the egress router.
const HUB_EGRESS_GATEWAY_KEY: &str = "HUB_EGRESS_GATEWAY_KEY";
/// Scoped Cloudflare API token used by the control-plane observer.
pub(self) const HUB_CLOUDFLARE_API_TOKEN: &str = "HUB_CLOUDFLARE_API_TOKEN";
/// Optional secret: a `Bearer` token for the email relay above.
pub(self) const HUB_EMAIL_API_TOKEN: &str = "HUB_EMAIL_API_TOKEN";
/// The Cloudflare Email Service binding name (`[[send_email]]`).
///
/// Present only once the operator has onboarded a sender domain and deployed
/// with the binding; when present (with [`HUB_EMAIL_FROM`]) the
/// [`WorkerMailer`] sends through it, taking priority over the HTTP relay.
pub(self) const EMAIL_BINDING: &str = "EMAIL";
/// Optional `[vars]` entry: the verified sender address the Email Service
/// binding sends `from`. Required to use the [`EMAIL_BINDING`].
pub(self) const HUB_EMAIL_FROM: &str = "HUB_EMAIL_FROM";

fn request_sharding_mode(env: &Env) -> Result<RequestShardingMode> {
    match env
        .var(HUB_REQUEST_SHARDING)
        .map(|value| value.to_string())
        .unwrap_or_else(|_| "off".to_string())
        .as_str()
    {
        "off" => Ok(RequestShardingMode::Off),
        "read" => Ok(RequestShardingMode::ReadOnly),
        "on" => Ok(RequestShardingMode::On),
        value => Err(worker::Error::RustError(format!(
            "{HUB_REQUEST_SHARDING} must be off, read, or on; got {value:?}"
        ))),
    }
}

pub(self) fn container_rollout(
    env: &Env,
) -> Result<aos_hub_service::container_rollout::ContainerRollout> {
    Ok(aos_hub_service::container_rollout::ContainerRollout {
        pull: rollout_flag(env, HUB_OCI_PULL_ENABLED)?,
        push: rollout_flag(env, HUB_OCI_PUSH_ENABLED)?,
        verified_publication: rollout_flag(env, HUB_OCI_VERIFIED_PUBLICATION_ENABLED)?,
        administration: rollout_flag(env, HUB_OCI_ADMINISTRATION_ENABLED)?,
        garbage_collection: rollout_flag(env, HUB_OCI_GC_ENABLED)?,
    })
}

fn rollout_flag(env: &Env, name: &str) -> Result<bool> {
    let value = env.var(name).ok().map(|value| value.to_string());
    super::parse_oci_capability(value.as_deref()).ok_or_else(|| {
        worker::Error::RustError(format!("{name} must be true or false; got {value:?}"))
    })
}

fn request_shard_binding(kind: crate::requestshard::RequestShardKind) -> &'static str {
    use crate::requestshard::RequestShardKind;

    match kind {
        RequestShardKind::Control => crate::handlers::bindings::HUB_CONTROL_SHARDS,
        RequestShardKind::Tenant => crate::handlers::bindings::HUB_TENANT_SHARDS,
        RequestShardKind::Registry => crate::handlers::bindings::HUB_REGISTRY_SHARDS,
        RequestShardKind::Cache => crate::handlers::bindings::HUB_CACHE_SHARDS,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum AnonymousBrowseTarget {
    Instance,
    Registry(String),
}

fn anonymous_browse_target(req: &Request) -> Result<Option<AnonymousBrowseTarget>> {
    let url = req.url()?;
    let headers = req.headers();
    let accept = headers.get("accept")?;
    let authorization_present = headers.has("authorization")?;
    let session_cookie_present = headers
        .get("cookie")?
        .is_some_and(|cookie| cookie.contains("__Host-aos_session="));
    let route = crate::requestshard::anonymous_browse_route(
        req.method().as_ref(),
        url.path(),
        accept.as_deref(),
        authorization_present,
        session_cookie_present,
    );
    Ok(route.map(|route| match route {
        crate::requestshard::AnonymousBrowseRoute::Instance => AnonymousBrowseTarget::Instance,
        crate::requestshard::AnonymousBrowseRoute::Registry(slug) => {
            AnonymousBrowseTarget::Registry(slug.to_string())
        }
    }))
}

pub(crate) const BROWSE_INSTANCE_REVISION_KEY: &str = "__aos_browse_rev:instance";

pub(crate) fn browse_registry_revision_key(slug: &str) -> String {
    format!("__aos_browse_rev:registry:{slug}")
}

pub(crate) async fn read_kv_revision(env: &Env, key: &str) -> Option<String> {
    let kv = env.kv(crate::handlers::bindings::KV_SESSIONS).ok()?;
    let store = crate::workerkv::WorkerKv::new(kv);
    let bytes = store.get(key).await.ok().flatten()?;
    String::from_utf8(bytes)
        .ok()
        .filter(|value| !value.is_empty())
}

async fn anonymous_browse_cache_key(
    req: &Request,
    env: &Env,
    target: &AnonymousBrowseTarget,
) -> Result<Option<String>> {
    if req.method() != Method::Get {
        return Ok(None);
    }
    let Some(canonical_url) = crate::hybrid_front::canonical_browse_url(&req.url()?) else {
        return Ok(None);
    };
    let visibility_rev = read_kv_revision(env, BROWSE_INSTANCE_REVISION_KEY).await;
    let publication_rev = match target {
        AnonymousBrowseTarget::Instance => None,
        AnonymousBrowseTarget::Registry(slug) => {
            read_kv_revision(env, &browse_registry_revision_key(slug)).await
        }
    };
    let revision = crate::hybrid_front::BrowseCacheRevision {
        publication: publication_rev.as_deref(),
        visibility: visibility_rev.as_deref(),
    };
    browse_cache_key_url(canonical_url, env, revision).map(Some)
}

fn browse_cache_key_url(
    url: url::Url,
    env: &Env,
    revision: crate::hybrid_front::BrowseCacheRevision<'_>,
) -> Result<String> {
    let deployment = env
        .var(HUB_DEPLOYMENT_ID)
        .map(|value| value.to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    Ok(crate::hybrid_front::browse_cache_key_url(
        url,
        &deployment,
        revision,
    ))
}

pub(self) async fn purge_registry_browse_cache(env: &Env, slug: &str) -> Result<()> {
    // Capture the active KV revisions before advancing them so edge Cache API
    // deletes target the exact revisioned keys currently served to readers.
    let prior_visibility = read_kv_revision(env, BROWSE_INSTANCE_REVISION_KEY).await;
    let prior_publication = read_kv_revision(env, &browse_registry_revision_key(slug)).await;

    let kv = crate::workerkv::WorkerKv::new(env.kv(crate::handlers::bindings::KV_SESSIONS)?);
    let next_rev = uuid::Uuid::new_v4().simple().to_string();
    let _ = kv
        .put(
            &browse_registry_revision_key(slug),
            next_rev.as_bytes(),
            None,
        )
        .await;
    let _ = kv
        .put(BROWSE_INSTANCE_REVISION_KEY, next_rev.as_bytes(), None)
        .await;

    let origin = env
        .var(HUB_EXTERNAL_URL)
        .map_err(|_| worker::Error::RustError(format!("{HUB_EXTERNAL_URL} is required")))?;
    let origin_url = url::Url::parse(&origin.to_string())
        .map_err(|error| worker::Error::RustError(format!("browse cache origin: {error}")))?;
    let deployment = env
        .var(HUB_DEPLOYMENT_ID)
        .map(|value| value.to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let prior_revision = crate::hybrid_front::BrowseCacheRevision {
        publication: prior_publication.as_deref(),
        visibility: prior_visibility.as_deref(),
    };
    let cache = Cache::default();
    for key in crate::hybrid_front::registry_browse_purge_keys(
        &origin_url,
        &deployment,
        slug,
        prior_revision,
    ) {
        let _ = cache.delete(key, false).await?;
    }
    Ok(())
}

async fn request_execution_route(
    req: &Request,
    env: &Env,
) -> Result<Option<crate::requestshard::RequestShardRoute>> {
    if anonymous_browse_target(req)?.is_some() {
        return Ok(None);
    }
    let mode = request_sharding_mode(env)?;
    if !mode.allows(true) {
        return Ok(None);
    }
    let url = req.url()?;
    let path = url.path();
    let request_method = req.method();
    let method = request_method.as_ref();
    if path.starts_with("/_internal/")
        || path.starts_with("/_admin/")
        || path == "/healthz"
        || path == "/-/health"
    {
        return Ok(None);
    }
    if let Some(repository) = crate::requestshard::oci_repository_from_path(path) {
        let Some(authority) = crate::requestshard::canonical_oci_authority(&url) else {
            return Ok(None);
        };
        let projection_key = aos_hub_service::oci::oci_route_projection_key(&authority);
        let kv = crate::workerkv::WorkerKv::new(env.kv(crate::handlers::bindings::KV_SESSIONS)?);
        let Some(registry_stable_id) = kv
            .get_str(&projection_key)
            .await
            .map_err(|error| {
                worker::Error::RustError(format!(
                    "read OCI route projection {projection_key}: {error:#}"
                ))
            })?
            .filter(|stable_id| crate::requestshard::canonical_registry_stable_id(stable_id))
        else {
            // A cold/stale projection must not invent an authority-based
            // shard. HubDb resolves the route and writes through the exact
            // current stable registry incarnation for the next request.
            return Ok(None);
        };
        let route =
            crate::requestshard::classify_oci_repository(method, &registry_stable_id, &repository);
        return Ok(mode.allows(route.read_only).then_some(route));
    }
    let authority = url.host_str().unwrap_or_default();
    let initial = crate::requestshard::classify_request(method, path, authority, None);
    let content_length = req
        .headers()
        .get("content-length")?
        .and_then(|value| value.parse::<usize>().ok());
    let json_content = req
        .headers()
        .get("content-type")?
        .is_some_and(|value| value.starts_with("application/json"));
    let body = if !initial.resource_specific
        && method == "POST"
        && json_content
        && content_length.is_some_and(|length| length <= 512 * 1024)
    {
        let mut cloned = req.clone()?;
        cloned.bytes().await.ok()
    } else {
        None
    };
    let route = crate::requestshard::classify_request(method, path, authority, body.as_deref());
    Ok(mode.allows(route.read_only).then_some(route))
}

pub(self) fn worker_egress(env: &Env) -> worker::Result<Arc<WorkerEgressClient>> {
    match (
        env.var(HUB_EGRESS_GATEWAY_URL),
        env.secret(HUB_EGRESS_GATEWAY_KEY),
    ) {
        (Err(_), _) => Ok(Arc::new(WorkerEgressClient::direct())),
        (Ok(url), Ok(key)) => WorkerEgressClient::gateway(url.to_string(), &key.to_string())
            .map(Arc::new)
            .map_err(|error| worker::Error::RustError(format!("egress gateway: {error:#}"))),
        (Ok(_), Err(_)) => Err(worker::Error::RustError(format!(
            "{HUB_EGRESS_GATEWAY_KEY} is required when {HUB_EGRESS_GATEWAY_URL} is configured"
        ))),
    }
}

/// The HTTP entry point: bridge every request to the shared router.
///
/// The shared router ([`aos_hub_service::connect::router`]) owns the
/// entire request surface — the `aos.hub.v1` RPC methods, the
/// typed delivery-route dispatcher, and the no-JS
/// browse UI + JSON read API (the hub home `/` and the `/{slug}/-/…` pages),
/// all single-sourced with the native hub. The [`crate::surface`]
/// `SurfaceProvider` backs delivery and the `GitService` reads, and the
/// shared [`aos_hub_service::web`] browse reads the same `RpcService` read
/// methods. The schema is migrated inside the `HubDb` Durable Object on first
/// use; root bootstrap goes through the seal-gated `HubDb` endpoint — there is
/// no unauthenticated init path. A handler error is logged and returned as a
/// `500` so a binding/back-end failure never panics the isolate.
#[worker::event(fetch, respond_with_errors)]
async fn fetch(mut req: Request, env: Env, ctx: Context) -> Result<Response> {
    // Route the shared core's `tracing` events to the console so handler
    // errors land in Workers Logs (idempotent; see `crate::tracinglog`).
    crate::tracinglog::init();

    // Reserved stage objects have no public origin or object-store route.
    // This precedes every Native/service/bucket binding lookup.
    if crate::private_namespace::contains_private_namespace(req.url()?.path()) {
        return Response::error("not found", 404);
    }

    let hybrid = hybrid_mode(&env)?;
    #[cfg(not(feature = "do-e2e"))]
    if hybrid {
        return Response::error(
            "HUB_TOPOLOGY=hybrid requires the hybrid Worker bundle, not the worker-only bundle",
            503,
        );
    }
    #[cfg(feature = "do-e2e")]
    if hybrid && req.url()?.path() == DEPLOYMENT_ID_PATH {
        if !matches!(req.method(), Method::Get | Method::Head) {
            return Response::error("method not allowed", 405);
        }
        let expected = env.var(HUB_DEPLOYMENT_ID)?.to_string();
        let response = crate::hybrid::proxy(req, &env, &ctx).await?;
        if response.status_code() != 200
            || response.headers().get("x-aos-deployment-id")?.as_deref() != Some(expected.as_str())
        {
            return Response::error("hybrid origin deployment mismatch", 503);
        }
        return Ok(response);
    }

    // Manual jobs must have the same isolation as queue deliveries. R2
    // reads and hashing must not occupy the authoritative database turn.
    if req.method() == Method::Post && req.url()?.path() == "/_internal/job" {
        return match crate::worker_jobs::dispatch(hybrid, || async {
            if !verify_internal_auth(&env, &req) {
                return Response::error("forbidden", 403);
            }

            let envelope: aos_hub_service::jobs::JobEnvelope = match req.json().await {
                Ok(envelope) => envelope,
                Err(error) => return Response::error(format!("job decode: {error}"), 400),
            };
            if let Err(error) = record_job_envelope(&envelope, None, &env).await {
                return Response::error(format!("job: {error}"), 500);
            }
            match run_job_envelope(&envelope, None, &env).await {
                Ok(()) => Response::ok("ok"),
                Err(error) => Response::error(format!("job: {error}"), 500),
            }
        })
        .await
        {
            Ok(response) => response,
            Err(_) => Response::error("not found", 404),
        };
    }

    if req.url()?.path() == DEPLOYMENT_ID_PATH {
        if !matches!(req.method(), Method::Get | Method::Head) {
            return Response::error("method not allowed", 405);
        }
        let deployment_id = env
            .var(HUB_DEPLOYMENT_ID)
            .map_err(|_| {
                worker::Error::RustError(format!(
                    "{HUB_DEPLOYMENT_ID} is required for deployment verification"
                ))
            })?
            .to_string();
        let headers = worker::Headers::new();
        headers.set("cache-control", "no-store, max-age=0")?;
        headers.set("content-type", "text/plain; charset=utf-8")?;
        headers.set("x-aos-deployment-id", &deployment_id)?;
        headers.set("x-content-type-options", "nosniff")?;
        let response = if req.method() == Method::Head {
            Response::empty()?
        } else {
            Response::ok(deployment_id)?
        };
        return Ok(response.with_headers(headers));
    }

    #[cfg(feature = "do-e2e")]
    if req.method() == Method::Post && req.url()?.path() == "/_e2e/direct-guard" {
        return crate::direct_guard::conformance_fetch(req, &env).await;
    }

    #[cfg(feature = "do-e2e")]
    if req.method() == Method::Post && req.url()?.path() == "/_e2e/direct-journal" {
        return crate::direct_upload::storage::conformance::fetch(req, &env).await;
    }

    #[cfg(feature = "do-e2e")]
    if req.method() == Method::Post && req.url()?.path() == "/_e2e/direct-egress" {
        return match crate::consoleports::e2e_assert_direct_egress().await {
            Ok(()) => Response::ok("ok"),
            Err(error) => Response::error(format!("direct egress contract: {error:#}"), 500),
        };
    }

    #[cfg(feature = "do-e2e")]
    if hybrid {
        let ingress_key_wired = env
            .secret("HUB_HYBRID_INGRESS_KEY")
            .ok()
            .is_some_and(|secret| !secret.to_string().trim().is_empty());
        let storage_work_guard_wired = env
            .secret("HUB_STORAGE_WORK_KEY")
            .ok()
            .is_some_and(|secret| !secret.to_string().trim().is_empty())
            && env.durable_object("HYBRID_OBJECT_GUARD").is_ok();
        if let Err(error) = crate::runtime_gate::validate_worker_startup_mechanisms(
            &crate::runtime_gate::WorkerMechanismWiring {
                hybrid: true,
                coordinator_publish_lease_wired: false,
                worker_jobs_sql_wired: false,
                hybrid_ingress_key_wired: ingress_key_wired,
                storage_work_guard_wired,
            },
        ) {
            worker::console_error!("hybrid startup mechanism manifest refused: {error:#}");
            return Response::error("hybrid coordination mechanism manifest invalid", 503);
        }
        return crate::hybrid::fetch(req, &env, &ctx).await;
    }

    let browse_target = anonymous_browse_target(&req)?;
    let browse_cache_key = match browse_target.as_ref() {
        Some(target) => anonymous_browse_cache_key(&req, &env, target).await?,
        None => None,
    };
    if let Some(cache_key) = browse_cache_key.as_ref() {
        if let Some(response) = Cache::default().get(cache_key, false).await? {
            let headers = response.headers().clone();
            headers.set("cache-control", "private, no-store")?;
            headers.set("server-timing", "hubedgecache;dur=0;desc=\"hit\"")?;
            headers.set("x-aos-browse-cache", "hit")?;
            return Ok(response.with_headers(headers));
        }
    }

    // `HubDb` remains the only relational system of record. During the
    // staged execution-shard cutover, the outer Worker routes application
    // work to a control singleton or a resource-affine tenant, registry, or
    // cache object. Those objects run the shared router and use short,
    // seal-gated SQL calls into HubDb. `off` (and internal/admin requests)
    // retains the legacy direct HubDb path; `read` moves only read methods;
    // `on` moves the complete public request surface.
    let database_instance = env
        .var("HUB_DATABASE_INSTANCE")
        .map(|value| value.to_string())
        .unwrap_or_else(|_| "hub".to_string());
    let route = request_execution_route(&req, &env).await?;
    let (binding, instance_name, timing_name, shard_kind) = match route.as_ref() {
        Some(route) => (
            request_shard_binding(route.kind),
            route.instance_name(&database_instance),
            "hubshard",
            route.kind.as_str(),
        ),
        None => (
            crate::handlers::bindings::HUB_DB,
            database_instance,
            "hubdb",
            "database",
        ),
    };
    let invalidates_browse = req.url().ok().is_some_and(|url| {
        crate::requestshard::invalidates_browse_directory(req.method().as_ref(), url.path())
    });
    let stub = env
        .durable_object(binding)?
        .id_from_name(&instance_name)
        .and_then(|id| id.get_stub_with_location_hint("wnam"))?;
    let started_at = worker::Date::now().as_millis();
    let resp = stub.fetch_with_request(req).await?;
    let duration_ms = worker::Date::now().as_millis().saturating_sub(started_at);
    let prior_timing = resp
        .headers()
        .get("server-timing")?
        .filter(|value| !value.is_empty());
    let timing = prior_timing
        .map(|prior| format!("{prior}, {timing_name};dur={duration_ms}"))
        .unwrap_or_else(|| format!("{timing_name};dur={duration_ms}"));
    // Responses returned by Durable Object fetches carry the Fetch API's
    // immutable header guard. Replace that view with an owned header copy
    // before adding edge timing and routing evidence, while preserving the
    // original response body, status, and encoding configuration.
    let headers = resp.headers().clone();
    // Management form actions stamp an internal signal when a mutation commits
    // (which may return 303 See Other or 200 OK). Strip it before replying.
    let state_changed = headers.get("x-aos-state-changed")?.as_deref() == Some("1");
    if state_changed {
        let _ = headers.delete("x-aos-state-changed");
    }
    headers.set("server-timing", &timing)?;
    headers.set("x-aos-hub-shard", shard_kind)?;
    let mut resp = resp.with_headers(headers);
    if let Some(cache_key) = browse_cache_key {
        let content_type = resp.headers().get("content-type")?;
        let cache_control = resp.headers().get("cache-control")?;
        let has_set_cookie = resp.headers().has("set-cookie")?;
        if crate::hybrid_front::browse_response_cacheable(
            resp.status_code(),
            content_type.as_deref(),
            cache_control.as_deref(),
            has_set_cookie,
        ) {
            let cached = resp.cloned()?;
            let cached_headers = cached.headers().clone();
            cached_headers.set("cache-control", "public, max-age=10")?;
            cached_headers.set("x-aos-browse-cache", "stored")?;
            let cached = cached.with_headers(cached_headers);
            ctx.wait_until(async move {
                if let Err(error) = Cache::default().put(cache_key, cached).await {
                    worker::console_error!("browse cache put: {error}");
                }
            });
            let response_headers = resp.headers().clone();
            response_headers.set("cache-control", "private, no-store")?;
            response_headers.set("x-aos-browse-cache", "miss")?;
            resp = resp.with_headers(response_headers);
        }
    }
    if (invalidates_browse && (200..300).contains(&resp.status_code())) || state_changed {
        // Read the active visibility revision and await the KV bump + cache
        // invalidation BEFORE returning the 2xx mutation response so immediate
        // follow-up reads never observe stale pre-mutation public HTML.
        let prior_visibility = read_kv_revision(&env, BROWSE_INSTANCE_REVISION_KEY).await;
        let kv = crate::workerkv::WorkerKv::new(env.kv(crate::handlers::bindings::KV_SESSIONS)?);
        let next_rev = uuid::Uuid::new_v4().simple().to_string();
        if let Err(error) = kv
            .put(BROWSE_INSTANCE_REVISION_KEY, next_rev.as_bytes(), None)
            .await
        {
            worker::console_error!("browse visibility revision bump: {error:#}");
        }
        if let Err(error) = kv.delete(aos_hub_service::directory::DIRECTORY_KEY).await {
            worker::console_error!("browse directory invalidation: {error:#}");
        }
        let deployment = env
            .var(HUB_DEPLOYMENT_ID)
            .map(|value| value.to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        if let Some(root_cache_key) = env
            .var(HUB_EXTERNAL_URL)
            .ok()
            .and_then(|origin| url::Url::parse(&origin.to_string()).ok())
            .map(|origin_url| {
                crate::hybrid_front::instance_browse_purge_key(
                    &origin_url,
                    &deployment,
                    prior_visibility.as_deref(),
                )
            })
            && let Err(error) = Cache::default().delete(root_cache_key, false).await
        {
            worker::console_error!("browse root cache invalidation: {error}");
        }
    }
    worker::console_log!(
        "hub_edge_request status={} route={shard_kind} dispatch_ms={duration_ms}",
        resp.status_code()
    );

    Ok(resp)
}

/// Enqueues one short maintenance dispatcher for each Cron tick.
///
/// Bound to a Cron schedule in `wrangler.toml`; mirrors the native hub's
/// scheduled maintenance. The dispatcher reads topology only long enough
/// to fan out bounded per-resource queue jobs; provider I/O never runs in
/// the scheduled event.
#[worker::event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    crate::tracinglog::init();
    if hybrid_mode(&env).unwrap_or(true) {
        return;
    }
    use aos_hub_service::jobs::Queue as _;
    let result = match crate::workerqueue::WorkerQueue::from_env(&env) {
        Ok(queue) => {
            queue
                .enqueue(&aos_hub_service::jobs::Job::DispatchMaintenance)
                .await
        }
        Err(error) => Err(anyhow::anyhow!("maintenance queue binding: {error}")),
    };
    if let Err(error) = result {
        worker::console_error!("scheduled: enqueue maintenance: {error:#}");
    }
}

/// The Queue-trigger consumer: drain deferred post-write jobs.
///
/// Decodes each [`Job`](aos_hub_service::jobs::Job) in the batch and runs it.
/// Supported jobs execute network/provider work in the queue isolate and
/// send short SQL operations to HubDb. Messages are acknowledged independently so
/// one transient or malformed job cannot replay successful neighbors.
#[worker::event(queue)]
async fn queue(
    batch: worker::MessageBatch<aos_hub_service::jobs::JobEnvelope>,
    env: Env,
    _ctx: Context,
) -> Result<()> {
    crate::tracinglog::init();
    if hybrid_mode(&env)? {
        #[cfg(feature = "do-e2e")]
        return crate::direct_upload::verification::consume(&batch, &env).await;
        #[cfg(not(feature = "do-e2e"))]
        return Err(worker::Error::RustError(
            "HUB_TOPOLOGY=hybrid requires the hybrid Worker bundle, not the worker-only bundle"
                .into(),
        ));
    }
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum QueuedJobBody {
        Versioned(aos_hub_service::jobs::JobEnvelope),
        Legacy(aos_hub_service::jobs::Job),
    }

    // Raw iteration keeps decode failures scoped to their own message. The
    // queue's configured retry limit moves a persistent poison message to
    // the dead-letter queue without replaying successfully acknowledged
    // jobs from the same delivery batch.
    stream::iter(batch.raw_iter())
        .for_each_concurrent(4, |message| {
            let env = &env;
            async move {
                let message_id = message.id();
                let queued_at = message.timestamp().as_millis();
                let queue_age_ms = worker::Date::now().as_millis().saturating_sub(queued_at);
                let envelope =
                    match serde_wasm_bindgen::from_value(message.body()) {
                        Ok(QueuedJobBody::Versioned(envelope)) => envelope,
                        Ok(QueuedJobBody::Legacy(job)) => {
                            aos_hub_service::jobs::JobEnvelope::from_legacy(job, &message_id)
                        }
                        Err(error) => {
                            worker::console_error!(
                                "queue: message={message_id} age_ms={queue_age_ms} decode failed: {error}"
                            );
                            message.retry();
                            return;
                        }
                    };
                let operation_id = envelope.operation_id.clone();
                match run_job_envelope(&envelope, None, env).await {
                    Ok(()) => {
                        worker::console_log!(
                            "queue: message={message_id} operation={operation_id} age_ms={queue_age_ms} acknowledged"
                        );
                        message.ack();
                    }
                    Err(error) => {
                        worker::console_error!(
                            "queue: message={message_id} operation={operation_id} age_ms={queue_age_ms} failed: {error:#}"
                        );
                        message.retry();
                    }
                }
            }
        })
        .await;
    Ok(())
}
