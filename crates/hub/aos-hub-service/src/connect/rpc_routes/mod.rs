//! Per-service-group Connect RPC route registrars for the shared `axum` router.

mod assessment;
mod cache;
mod hybrid;
mod oci;
mod tenancy;
pub(super) mod topology;

use std::sync::Arc;

use axum::Router;

use crate::service::RpcService;

use super::browse_routes;
use super::transport::{into_state, CONNECT_REQUEST_BODY_LIMIT_BYTES};

/// Builds the shared router with optional browse and static control-plane surfaces.
///
/// `mount_browse` adds the no-JS browse routes (the hub home `/`, the `/{slug}`
/// redirect, the registry home `/{slug}/` and `/{slug}/-/`, the `/{slug}/-/`
/// pages, and the `/{slug}/-/api/` JSON read API).
pub(super) fn build(service: Arc<RpcService>, mount_browse: bool) -> Router {
    let mut r = hybrid::prelude();
    r = tenancy::mount(r);
    r = topology::mount(r);
    r = oci::mount(r);
    r = assessment::mount(r);
    r = cache::mount(r);
    r = hybrid::mount_controllers(r);

    if mount_browse {
        r = browse_routes::mount_browse_routes(r);
    }

    // Apply the same unary request ceiling in both runtimes.
    r.layer(axum::extract::DefaultBodyLimit::max(
        CONNECT_REQUEST_BODY_LIMIT_BYTES,
    ))
    .with_state(into_state(service))
}
