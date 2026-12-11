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
//! - [`oci_upload`] — OCI manifest puts, chunk appends, upload session creation,
//!   and upload finalization.
//! - [`proxy`] — signed origin forwarding, storage byte delivery, and bounded
//!   request/response body readers.
//! - [`storage_work`] — authenticated storage capabilities, credential probes,
//!   binding controls, frozen cleanup HEADs, and storage-work plan execution.
//! - [`uploads`] — registry and binary-cache object/part uploads and shared
//!   upload-phase request helpers.

mod oci_final;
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

thread_local! {
    // Buffered upload bodies share one isolate's memory. Cloudflare can run
    // other isolates in parallel, while a local workerd cannot absorb an
    // unbounded burst of large bodies in one instance.
    static UPLOAD_GATE: crate::upload_gate::UploadGate = crate::upload_gate::UploadGate::new(2);
}

async fn acquire_upload_permit() -> crate::upload_gate::UploadPermit {
    let acquire = UPLOAD_GATE.with(crate::upload_gate::UploadGate::acquire);
    let mut acquire = std::pin::pin!(acquire);
    loop {
        // Wake immediately in FIFO order when a permit drops; keep a coarse 1s
        // runtime timer only while waiting so workerd's IoContext does not
        // cancel a request queued behind another isolate turn.
        let keepalive = std::pin::pin!(worker::Delay::from(Duration::from_secs(1)));
        match futures_util::future::select(acquire.as_mut(), keepalive).await {
            futures_util::future::Either::Left((permit, _)) => return permit,
            futures_util::future::Either::Right(((), _)) => {}
        }
    }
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

pub(super) fn origin_fetch_timeout(env: &Env) -> Duration {
    let secs = env
        .var("HUB_ORIGIN_FETCH_TIMEOUT_SECS")
        .ok()
        .and_then(|value| value.to_string().trim().parse::<u64>().ok())
        .map(|secs| secs.clamp(MIN_ORIGIN_FETCH_TIMEOUT_SECS, MAX_ORIGIN_FETCH_TIMEOUT_SECS))
        .unwrap_or(DEFAULT_ORIGIN_FETCH_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

/// Dispatches hybrid control and authenticated storage-work requests.
///
/// # Errors
///
/// Returns an error for missing deployment bindings or a failed origin or
/// object-store operation.
pub async fn fetch(request: Request, env: &Env, context: &worker::Context) -> Result<Response> {
    let path = request.url()?.path().to_owned();
    if path == aos_hub_db::storage_authority::external_object::oci::cleanup::OCI_CLEANUP_PATH {
        return crate::external_object::fetch_oci_cleanup(request, env).await;
    }
    if path == aos_hub_db::storage_authority::external_object::oci::source::OCI_SOURCE_PATH {
        return crate::external_object::fetch_oci_source(request, env).await;
    }
    if path == aos_hub_db::storage_authority::external_object::oci::control::EXTERNAL_OCI_PATH {
        return crate::external_object::fetch_oci(request, env).await;
    }
    if path == aos_hub_db::storage_authority::external_object::stage::EXTERNAL_STAGE_PATH {
        return crate::external_object::fetch_stage(request, env).await;
    }
    if path == crate::external_object::PATH {
        return crate::external_object::fetch(request, env).await;
    }
    if path == aos_hub_db::storage_authority::external_object::copy::control::EXTERNAL_COPY_PATH {
        return crate::external_object::fetch_copy(request, env).await;
    }
    if path
        == aos_hub_db::storage_authority::external_object::copy::metadata::EXTERNAL_COPY_METADATA_PATH
    {
        return crate::external_object::fetch_copy_metadata(request, env).await;
    }
    if path == "/__hub/lease-scale-acquire" {
        #[cfg(feature = "do-e2e")]
        return crate::external_object::fetch_lease_scale(request, env).await;

        #[cfg(not(feature = "do-e2e"))]
        return Response::error("not found", 404);
    }
    if path == STORAGE_WORK_PATH {
        return storage_work::execute_storage_work(request, env, context).await;
    }
    if path == aos_hub_db::oci_projection::guard::OCI_PROJECTION_PATH {
        return crate::oci_projection::fetch(request, env).await;
    }
    if path == aos_hub_db::oci_cleanup::MANAGED_OCI_CLEANUP_PATH {
        return crate::oci_cleanup::fetch(request, env).await;
    }
    if path == aos_hub_db::hybrid_ingress::live::candidate::query::LIVE_QUERY_CANDIDATE_PATH {
        #[cfg(feature = "do-e2e")]
        return crate::mirror_live::candidate::query::fetch(request, env).await;

        #[cfg(not(feature = "do-e2e"))]
        return Response::error("not found", 404);
    }
    if path == aos_hub_db::hybrid_ingress::live::candidate::LIVE_CANDIDATE_PATH {
        #[cfg(feature = "do-e2e")]
        return crate::mirror_live::candidate::fetch(request, env).await;

        #[cfg(not(feature = "do-e2e"))]
        return Response::error("not found", 404);
    }
    if path == aos_hub_db::mirror_candidate::MIRROR_CANDIDATE_PATH {
        #[cfg(feature = "do-e2e")]
        return crate::mirror_import::candidate::fetch(request, env).await;

        #[cfg(not(feature = "do-e2e"))]
        return Response::error("not found", 404);
    }
    if path == aos_hub_db::mirror_candidate::query::MIRROR_CANDIDATE_QUERY_PATH {
        #[cfg(feature = "do-e2e")]
        return crate::mirror_import::membership::candidate_fetch(request, env).await;

        #[cfg(not(feature = "do-e2e"))]
        return Response::error("not found", 404);
    }
    if path == aos_hub_db::mirror_guard::MIRROR_EXTERNAL_FUNCTIONAL_GUARD_LOOKUP_PATH {
        #[cfg(feature = "do-e2e")]
        return crate::mirror_import::guard_proof::fetch(request, env, false).await;

        #[cfg(not(feature = "do-e2e"))]
        return Response::error("not found", 404);
    }
    if path == aos_hub_db::mirror_guard::batch::MIRROR_EXTERNAL_FUNCTIONAL_GUARD_BATCH_LOOKUP_PATH {
        #[cfg(feature = "do-e2e")]
        return crate::mirror_import::guard_proof::batch::fetch(request, env, false).await;

        #[cfg(not(feature = "do-e2e"))]
        return Response::error("not found", 404);
    }
    if path == aos_hub_db::mirror_guard::MIRROR_GUARD_LOOKUP_PATH {
        return crate::mirror_import::guard_proof::fetch(request, env, false).await;
    }
    if path == aos_hub_db::mirror_guard::batch::MIRROR_GUARD_BATCH_LOOKUP_PATH {
        return crate::mirror_import::guard_proof::batch::fetch(request, env, false).await;
    }
    if path == aos_hub_db::mirror_guard::batch::MIRROR_CANDIDATE_GUARD_BATCH_LOOKUP_PATH {
        #[cfg(feature = "do-e2e")]
        return crate::mirror_import::guard_proof::batch::fetch(request, env, true).await;

        #[cfg(not(feature = "do-e2e"))]
        return Response::error("not found", 404);
    }
    if path == aos_hub_db::mirror_guard::MIRROR_CANDIDATE_GUARD_LOOKUP_PATH {
        #[cfg(feature = "do-e2e")]
        return crate::mirror_import::guard_proof::fetch(request, env, true).await;

        #[cfg(not(feature = "do-e2e"))]
        return Response::error("not found", 404);
    }
    if path == STORAGE_CAPABILITIES_PATH {
        return storage_work::storage_capabilities(request, env).await;
    }
    if path == aos_hub_db::storage_authority::control::STORAGE_AUTHORITY_CONTROL_PATH {
        return crate::hybrid_authority::control(request, env).await;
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
    if path == crate::direct_upload::conformance::PATH {
        return crate::direct_upload::conformance::fetch(request, env).await;
    }
    if path == crate::direct_upload::qualification::QUALIFICATION_PATH {
        return crate::direct_upload::qualification::fetch(request, env).await;
    }
    if path == aos_hub_db::direct_upload::DIRECT_WORKER_DEPLOYMENT_PATH {
        return crate::direct_upload::deployment::fetch(request, env).await;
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
