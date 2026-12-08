//! The shared Connect-JSON `axum` router for the `aos.hub.v1` API.
//!
//! The registry-hub RPC surface uses a single transport on both deployment
//! targets: **Connect-JSON** — the Connect protocol's JSON encoding — over
//! plain `axum` handlers. The native hub mounts this router via `axum::serve`;
//! the Cloudflare Worker mounts the *same* router via
//! `axum-cloudflare-adapter`. The `connectrpc` server runtime (hyper/tokio) is
//! not used on the registry path at all, so this compiles to
//! `wasm32-unknown-unknown`.
//!
//! # Wire format
//!
//! Each method is one route: `POST /aos.hub.v1.{Service}/{Method}`. The
//! request body is the JSON-encoded request message; the success response is
//! the JSON-encoded response message with `200 OK`. An error is the Connect
//! error envelope with the matching HTTP status:
//!
//! ```text
//! POST /aos.hub.v1.RegistryService/GetRegistry
//! Content-Type: application/json
//! Connect-Protocol-Version: 1
//! { "slug": "acme/cdn" }
//!   -> 200 { "registry": { "slug": "acme/cdn", ... } }
//!   -> 404 { "code": "not_found", "message": "registry not found" }
//! ```
//!
//! An empty request body is accepted and decoded as the default message (the
//! Connect convention for no-argument calls). The bearer JWT, when present,
//! rides in the `Authorization` header and is verified inside
//! [`RpcService`]; these handlers are pure transport glue.

mod browse_routes;
mod instance_oci;
mod routing;
mod rpc_routes;
mod transport;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

use std::sync::Arc;

use axum::Router;

use crate::service::RpcService;

pub use routing::{
    apply_delivery_attestation, attested_authority_host, hybrid_control_authority_matches,
    resolve_hybrid_oci_path, rewrite_for_route, DeliveryAudience, ResolvedRoute, VerifiedAccess,
    VerifiedTransport,
};
#[cfg(not(target_arch = "wasm32"))]
pub use routing::{with_route_dispatch, with_route_dispatch_transport};
pub use transport::CONNECT_REQUEST_BODY_LIMIT_BYTES;

/// Build the full shared `axum::Router` backed by `service`: every Connect-JSON
/// procedure plus the no-JS browse surface and read-only browse API.
pub fn router(service: Arc<RpcService>) -> Router {
    rpc_routes::build(service, true)
}

/// Build the shared `axum::Router` for Connect-JSON RPCs only (no browse
/// routes). Useful for callers that mount the browse surface separately or run
/// an API-only endpoint.
pub fn rpc_router(service: Arc<RpcService>) -> Router {
    rpc_routes::build(service, false)
}

/// Build the shared `axum::Router` for Connect-JSON RPCs plus the browse
/// surface.
pub fn rpc_browse_router(service: Arc<RpcService>) -> Router {
    rpc_routes::build(service, true)
}
