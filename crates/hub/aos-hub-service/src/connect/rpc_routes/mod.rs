//! Unified Connect-JSON RPC dispatcher for the shared `axum` router.
//!
//! Instead of registering ~470 individual `axum::routing::post` routes (each
//! monomorphizing its own `MethodRouter`, extractor stack, and unary async
//! wrapper), every unary `POST /aos.hub.v1.{Service}/{Method}` route flows
//! through a single dynamic dispatcher with exact 404/405 semantics.

mod assessment;
mod cache;
mod hybrid;
mod oci;
mod tenancy;
pub(super) mod topology;

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse as _, Response};

use crate::service::RpcService;

use super::browse_routes;
use super::transport::{
    CONNECT_REQUEST_BODY_LIMIT_BYTES, SharedState, auth_header, from_state, into_state,
    protected_direct_upload_required, send_bridge, validate_connect_headers,
};

fn is_direct_upload_control(service: &str, method: &str) -> bool {
    service == "DirectUploadService"
        && matches!(
            method,
            "GetCapabilities"
                | "BeginBatch"
                | "StatusBatch"
                | "GrantPartsBatch"
                | "ReportPartsBatch"
                | "CompleteBatch"
                | "Abort"
        )
}

pub(super) fn is_known_unary_rpc(service: &str, method: &str) -> bool {
    is_direct_upload_control(service, method)
        || tenancy::is_known(service, method)
        || topology::is_known(service, method)
        || oci::is_known(service, method)
        || assessment::is_known(service, method)
        || cache::is_known(service, method)
        || hybrid::is_known(service, method)
}

async fn dispatch_connect_rpc_inner(
    svc: Arc<RpcService>,
    http_method: Method,
    service: String,
    method: String,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    if !is_known_unary_rpc(&service, &method) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if http_method != Method::POST {
        return (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")]).into_response();
    }
    if is_direct_upload_control(&service, &method) {
        return protected_direct_upload_required(headers).await;
    }
    let body: Bytes = match axum::body::to_bytes(body, CONNECT_REQUEST_BODY_LIMIT_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };
    if let Err(response) = validate_connect_headers(&headers) {
        return response;
    }
    let auth = auth_header(&headers);
    let dispatched = tenancy::dispatch(
        &service,
        &method,
        Arc::clone(&svc),
        auth.clone(),
        body.clone(),
    )
    .or_else(|| {
        topology::dispatch(
            &service,
            &method,
            Arc::clone(&svc),
            auth.clone(),
            body.clone(),
        )
    })
    .or_else(|| {
        oci::dispatch(
            &service,
            &method,
            Arc::clone(&svc),
            auth.clone(),
            body.clone(),
        )
    })
    .or_else(|| {
        assessment::dispatch(
            &service,
            &method,
            Arc::clone(&svc),
            auth.clone(),
            body.clone(),
        )
    })
    .or_else(|| {
        cache::dispatch(
            &service,
            &method,
            Arc::clone(&svc),
            auth.clone(),
            body.clone(),
        )
    })
    .or_else(|| hybrid::dispatch(&service, &method, svc, auth, body));
    match dispatched {
        Some(fut) => fut.await,
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Intercepts unary Connect RPC paths (`/aos.hub.v1.<Service>/<Method>`) before
/// `matchit` route lookup so prefix-parameter rules never collide with browse
/// wildcards (`/{org}/{registry}/`) and ~470 unary routes share one handler.
async fn connect_rpc_middleware(
    State(state): State<SharedState>,
    request: Request,
    next: Next,
) -> Response {
    let parsed = request
        .uri()
        .path()
        .strip_prefix("/aos.hub.v1.")
        .and_then(|rest| rest.split_once('/'))
        .filter(|(service, method)| {
            !service.is_empty()
                && !method.is_empty()
                && !method.contains('/')
                && is_known_unary_rpc(service, method)
        })
        .map(|(service, method)| (service.to_owned(), method.to_owned()));
    let Some((service, method)) = parsed else {
        return next.run(request).await;
    };
    let (parts, body) = request.into_parts();
    let svc = from_state(state);
    send_bridge(dispatch_connect_rpc_inner(
        svc,
        parts.method,
        service,
        method,
        parts.headers,
        body,
    ))
    .await
}

/// Builds the shared router with optional browse and static control-plane surfaces.
///
/// `mount_browse` adds the no-JS browse routes (the hub home `/`, the `/{slug}`
/// redirect, the registry home `/{slug}/` and `/{slug}/-/`, the `/{slug}/-/`
/// pages, and the `/{slug}/-/api/` JSON read API).
pub(super) fn build(service: Arc<RpcService>, mount_browse: bool) -> Router {
    let mut r = hybrid::prelude();
    r = tenancy::mount_uploads(r);
    r = cache::mount_uploads(r);
    r = hybrid::mount_images(r);

    if mount_browse {
        r = browse_routes::mount_browse_routes(r);
    } else {
        r = r.fallback(|| async { StatusCode::NOT_FOUND });
    }

    let state = into_state(service);
    // Apply the same unary request ceiling and Connect RPC dispatcher in both runtimes.
    r.layer(axum::middleware::from_fn_with_state(
        state.clone(),
        connect_rpc_middleware,
    ))
    .layer(axum::extract::DefaultBodyLimit::max(
        CONNECT_REQUEST_BODY_LIMIT_BYTES,
    ))
    .with_state(state)
}
