//! Hybrid Worker ingress for Native-owned control requests.
//!
//! This adapter dispatches static console assets, authenticated storage-work
//! endpoints, OCI/registry/cache storage-local upload paths, and signed bounded
//! control-plane proxies to Native. Storage-work and byte-delivery routes have
//! no generic origin fallback: they are served by the Worker storage data
//! plane.
//!
//! # Submodules
//!
//! - [`oci_final`] — bounded External OCI final-body routing and streaming PATCH
//!   bridging.
//! - [`oci_projection`] — authenticated storage-side OCI metadata readback.
//! - [`oci_upload`] — OCI manifest puts, chunk appends, upload session creation,
//!   and upload finalization.
//! - [`proxy`] — signed origin forwarding, storage byte delivery, and bounded
//!   request/response body readers.
//! - [`storage_work`] — authenticated storage capabilities, credential probes,
//!   binding controls, frozen cleanup HEADs, and storage-work plan execution.
//! - [`uploads`] — registry and binary-cache object/part uploads and shared
//!   upload-phase request helpers.

mod oci_final;
mod oci_projection;
mod oci_upload;
mod proxy;
mod storage_work;
mod uploads;

use std::time::Duration;

use aos_hub_db::hybrid_ingress::HybridIngressKey;
use aos_hub_db::storage_work::{
    STORAGE_BINDING_CONTROL_PATH, STORAGE_CAPABILITIES_PATH, STORAGE_CREDENTIAL_PROBE_PATH,
    STORAGE_FROZEN_CLEANUP_PATH, STORAGE_WORK_PATH, StorageWorkKey,
};
use rand::Rng as _;
use worker::{Env, Request, Response, Result};

// Re-export the public and crate-internal hybrid proxy and body helpers so
// callers outside `hybrid` keep a single stable entry surface.
pub use proxy::proxy;
pub(crate) use proxy::{
    proxy_origin, proxy_upload_phase, read_bounded_body, read_bounded_response,
};
// Keep `super::is_forwarded_header` visible to sibling `oci_final`.
use proxy::is_forwarded_header;

const MAX_CONTROL_BODY_BYTES: usize = aos_hub_service::connect::CONNECT_REQUEST_BODY_LIMIT_BYTES;
const DEFAULT_ORIGIN_FETCH_TIMEOUT_SECS: u64 = 30;
const MIN_ORIGIN_FETCH_TIMEOUT_SECS: u64 = 5;
const MAX_ORIGIN_FETCH_TIMEOUT_SECS: u64 = 120;

// Cloudflare Workers isolates have a 128 MiB memory ceiling. Registry and
// binary-cache upload bodies are bounded at 8 MiB (`MAX_CONTROL_BODY_BYTES`),
// OCI manifests at 4 MiB, and OCI chunks at 20 MiB. Each handler holds its
// upload permit only across the buffered-body lifetime (from right before
// reading the request body until right after R2 storage writes finish).
// Bounding aggregate reserved bytes to 64 MiB while allowing up to 32 active
// leases lets 32 concurrent small publication uploads proceed without starving
// behind large objects, while keeping buffered memory comfortably inside the
// 128 MiB isolate ceiling.
const UPLOAD_GATE_MAX_BYTES: usize = aos_hub_api::limits::MAX_WORKER_PROXY_OBJECT_BYTES as usize;
const UPLOAD_GATE_MAX_ACTIVE: usize = 32;
const UPLOAD_GATE_MIN_RESERVATION_BYTES: usize = 64 * 1024;
// Reclaim leaked permits if `workerd` cancels a request at the JS/Wasm boundary
// without running Rust `Drop`. 90 seconds covers body read, hashing, and R2
// write round trips while preventing permanent isolate lockups.
const UPLOAD_PERMIT_LEASE_TTL_MS: u64 = 90_000;
// Bound how long a saturated isolate waits before returning 503 + Retry-After
// so callers retry cleanly instead of hanging until edge gateway 502 timeout.
const UPLOAD_PERMIT_WAIT_BUDGET_MS: u64 = 8_000;

thread_local! {
    static UPLOAD_GATE: crate::upload_gate::UploadGate = crate::upload_gate::UploadGate::new(
        UPLOAD_GATE_MAX_BYTES,
        UPLOAD_GATE_MAX_ACTIVE,
        UPLOAD_GATE_MIN_RESERVATION_BYTES,
    );
}

async fn acquire_upload_permit(expected_bytes: usize) -> Option<crate::upload_gate::UploadPermit> {
    if expected_bytes > UPLOAD_GATE_MAX_BYTES {
        return None;
    }

    let started_ms = worker::Date::now().as_millis();
    let mut waited_ms = 0_u64;
    let mut attempt = 0_usize;

    loop {
        // Workers may freeze `Date.now()` across timers when no external I/O
        // runs; advance monotonically by accumulated delay so both the wait
        // budget and lease expiry always make forward progress.
        let wall_now_ms = worker::Date::now().as_millis();
        let effective_now_ms = wall_now_ms.max(started_ms.saturating_add(waited_ms));
        if let Some(permit) = UPLOAD_GATE.with(|gate| {
            gate.try_acquire(expected_bytes, effective_now_ms, UPLOAD_PERMIT_LEASE_TTL_MS)
        }) {
            return Some(permit);
        }

        let elapsed_ms = effective_now_ms.saturating_sub(started_ms);
        if elapsed_ms >= UPLOAD_PERMIT_WAIT_BUDGET_MS {
            return None;
        }

        let remaining_ms = UPLOAD_PERMIT_WAIT_BUDGET_MS.saturating_sub(elapsed_ms);
        let jitter_sample: u64 = rand::rng().random();
        let delay_ms = crate::upload_gate::retry_delay_ms(attempt, jitter_sample)
            .min(remaining_ms)
            .max(1);
        attempt = attempt.saturating_add(1);
        waited_ms = waited_ms.saturating_add(delay_ms);

        // Sleep strictly within the caller's own IoContext; UploadGate never
        // stores or invokes cross-request Wakers.
        worker::Delay::from(Duration::from_millis(delay_ms)).await;
    }
}

fn upload_capacity_exhausted_response() -> Result<Response> {
    let mut response = Response::error("upload concurrency limit reached; retry shortly", 503)?;
    response.headers_mut().set("retry-after", "1")?;
    Ok(response)
}

/// Loads the active `HUB_HYBRID_INGRESS_KEY` plus an optional
/// `HUB_HYBRID_INGRESS_PREVIOUS_KEY` for zero-downtime key rotation.
pub(crate) fn load_hybrid_ingress_key(env: &Env) -> Result<HybridIngressKey> {
    let active = env.secret("HUB_HYBRID_INGRESS_KEY")?.to_string();
    let mut key = HybridIngressKey::from_utf8_secret(&active)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    if let Ok(previous) = env.secret("HUB_HYBRID_INGRESS_PREVIOUS_KEY") {
        let previous = previous.to_string();
        if !previous.trim().is_empty() {
            key = key
                .with_previous_utf8(&previous)
                .map_err(|error| worker::Error::RustError(error.to_string()))?;
        }
    }
    Ok(key)
}

/// Loads the active `HUB_STORAGE_WORK_KEY` plus an optional
/// `HUB_STORAGE_WORK_PREVIOUS_KEY` for zero-downtime key rotation.
pub(crate) fn load_storage_work_key(env: &Env) -> Result<StorageWorkKey> {
    let active = env.secret("HUB_STORAGE_WORK_KEY")?.to_string();
    let mut key = StorageWorkKey::from_utf8_secret(&active)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    if let Ok(previous) = env.secret("HUB_STORAGE_WORK_PREVIOUS_KEY") {
        let previous = previous.to_string();
        if !previous.trim().is_empty() {
            key = key
                .with_previous_utf8(&previous)
                .map_err(|error| worker::Error::RustError(error.to_string()))?;
        }
    }
    Ok(key)
}

pub(super) fn origin_fetch_timeout_for_route(env: &Env, method: &str, path: &str) -> Duration {
    let configured = env
        .var("HUB_ORIGIN_FETCH_TIMEOUT_SECS")
        .ok()
        .and_then(|value| value.to_string().trim().parse::<u64>().ok())
        .map(|secs| secs.clamp(MIN_ORIGIN_FETCH_TIMEOUT_SECS, MAX_ORIGIN_FETCH_TIMEOUT_SECS))
        .unwrap_or(DEFAULT_ORIGIN_FETCH_TIMEOUT_SECS);
    if method == "POST" && aos_hub_db::hybrid_ingress::is_long_publication_control_rpc(path) {
        let long_secs = u64::try_from(aos_hub_db::hybrid_ingress::LONG_RPC_LIFETIME_SECONDS)
            .unwrap_or(MAX_ORIGIN_FETCH_TIMEOUT_SECS);
        Duration::from_secs(configured.max(long_secs).min(MAX_ORIGIN_FETCH_TIMEOUT_SECS))
    } else {
        Duration::from_secs(configured)
    }
}

/// Dispatches hybrid control and authenticated storage-work requests.
///
/// # Errors
///
/// Returns an error for missing deployment bindings or a failed origin or
/// object-store operation.
pub async fn fetch(request: Request, env: &Env, context: &worker::Context) -> Result<Response> {
    let path = request.url()?.path().to_owned();
    if path == STORAGE_WORK_PATH {
        return storage_work::execute_storage_work(request, env, context).await;
    }
    if path == STORAGE_CAPABILITIES_PATH {
        return storage_work::storage_capabilities(request, env).await;
    }
    if path == STORAGE_BINDING_CONTROL_PATH {
        return storage_work::control_storage_binding(request, env).await;
    }
    if crate::binding_custody::is_path(&path) {
        return crate::binding_custody::fetch(request, env).await;
    }
    if path == STORAGE_CREDENTIAL_PROBE_PATH {
        return storage_work::probe_storage_credential(request, env).await;
    }
    if path == STORAGE_FROZEN_CLEANUP_PATH {
        return storage_work::frozen_cleanup_head(request, env).await;
    }
    if path == aos_hub_db::direct_upload::DIRECT_FINAL_GUARD_PATH
        || path == aos_hub_db::direct_upload::DIRECT_AUTHORITY_LOOKUP_PATH
    {
        return crate::direct_guard::fetch(request, env).await;
    }
    if path == aos_hub_db::oci_projection::guard::OCI_PROJECTION_PATH {
        return oci_projection::project_oci_document(request, env).await;
    }
    if path.starts_with("/_internal/storage/") {
        return Response::error("not found", 404);
    }
    if path.starts_with("/aos.hub.v1.DirectUploadService/") && !path.ends_with("/GetCapabilities") {
        return crate::direct_upload::fetch(request, env).await;
    }
    if path.starts_with("/aos.hub.v1.BinaryCacheService/UploadObject/") {
        return uploads::upload_cache_object(request, env).await;
    }
    if path.starts_with("/aos.hub.v1.BinaryCacheService/UploadPart/") {
        return uploads::upload_cache_part(request, env).await;
    }
    if path.starts_with("/aos.hub.v1.PublishService/UploadObject/") {
        return uploads::upload_registry_object(request, env).await;
    }
    if path.starts_with("/aos.hub.v1.PublishService/UploadPart/") {
        return uploads::upload_registry_part(request, env).await;
    }
    if request.method() == worker::Method::Post && oci_upload::is_oci_upload_collection(&path) {
        return oci_upload::begin_oci_upload(request, env).await;
    }
    if request.method() == worker::Method::Patch && oci_upload::is_oci_upload_session(&path) {
        return oci_upload::append_oci_upload_chunk(request, env).await;
    }
    if request.method() == worker::Method::Put && oci_upload::is_oci_upload_session(&path) {
        return oci_upload::finalize_oci_upload(request, env).await;
    }
    if request.method() == worker::Method::Put && oci_upload::is_oci_manifest(&path) {
        return oci_upload::put_oci_manifest(request, env, context).await;
    }
    if oci_upload::is_unrouted_oci_upload(&request.method(), &path) {
        return Response::error("hybrid storage upload is unavailable", 503);
    }
    proxy(request, env, context).await
}
