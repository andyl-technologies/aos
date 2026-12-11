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

use std::cell::Cell;
use std::sync::Arc;
use std::time::Duration;

use aos_hub_db::storage_work::{
    STORAGE_BINDING_CONTROL_PATH, STORAGE_CAPABILITIES_PATH, STORAGE_CREDENTIAL_PROBE_PATH,
    STORAGE_FROZEN_CLEANUP_PATH, STORAGE_WORK_PATH,
};
use futures_util::lock::{Mutex, OwnedMutexGuard};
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

thread_local! {
    // Buffered upload bodies share one isolate's memory. Cloudflare can run
    // other isolates in parallel, while a local workerd cannot absorb an
    // unbounded burst of large bodies in one instance.
    static UPLOAD_GATES: [Arc<Mutex<()>>; 2] = [
        Arc::new(Mutex::new(())),
        Arc::new(Mutex::new(())),
    ];
    static NEXT_UPLOAD_GATE: Cell<usize> = const { Cell::new(0) };
}

async fn acquire_upload_permit() -> OwnedMutexGuard<()> {
    let gate = UPLOAD_GATES.with(|gates| {
        NEXT_UPLOAD_GATE.with(|next| {
            let index = next.get();
            next.set((index + 1) % gates.len());
            Arc::clone(&gates[index])
        })
    });
    loop {
        if let Some(permit) = gate.try_lock_owned() {
            return permit;
        }
        // Workerd cancels a request that only waits on an in-isolate future.
        // A runtime timer keeps the queued request alive until a slot opens.
        worker::Delay::from(Duration::from_millis(50)).await;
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
    if let Some(response) = serve_static_asset(&request, &path).await? {
        return Ok(response);
    }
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
    if path
        == aos_hub_db::storage_authority::external_object::observation::EXTERNAL_OBSERVATION_PATH
    {
        return crate::external_object::fetch_observation(request, env).await;
    }
    if path
        == aos_hub_db::storage_authority::external_object::observation::semantic::SEMANTIC_OBSERVATION_PATH
    {
        return crate::external_object::fetch_semantic_observation(request, env).await;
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
    proxy(request, env).await
}

async fn serve_static_asset(request: &Request, path: &str) -> Result<Option<Response>> {
    use aos_hub_service::web::assets;
    use axum::body::Body;
    use axum::extract::Path;

    if !matches!(request.method(), worker::Method::Get | worker::Method::Head) {
        return Ok(None);
    }

    let response = match path {
        "/_assets/style.css" => assets::stylesheet().await,
        "/_assets/app.js" => assets::app_js().await,
        "/_assets/theme.js" => assets::theme_js().await,
        "/_assets/runtime-documentation.js" => {
            aos_hub_service::web::runtime_documentation::script().await
        }
        "/_assets/geist-sans-variable.woff2" => assets::font_sans().await,
        "/_assets/geist-mono-variable.woff2" => assets::font_mono().await,
        "/_assets/OFL.txt" => assets::font_license().await,
        _ => {
            let Some(asset) = path.strip_prefix("/_assets/") else {
                return Ok(None);
            };
            if asset.is_empty() || asset.contains('/') || asset.contains('%') {
                return Ok(None);
            }
            assets::console_asset(Path(asset.to_owned())).await
        }
    };
    let response = crate::bridge_dispatch::stamp_security_headers(response);
    let response = if request.method() == worker::Method::Head {
        let (parts, _) = response.into_parts();
        http::Response::from_parts(parts, Body::empty())
    } else {
        response
    };
    crate::bridge::to_worker(response).await.map(Some)
}
