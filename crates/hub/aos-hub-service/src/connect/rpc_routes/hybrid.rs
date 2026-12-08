//! Internal delivery dispatch, domain probe, controller observation, and operation Connect RPC routes.

use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, Method};
use axum::routing::get;
use axum::Router;

use super::super::routing::{
    domain_probe_handler, internal_delivery_handler, serve_control_image, DomainProbeQuery,
    DOMAIN_PROBE_PATH,
};
use super::super::transport::{from_state, rpc_route, send_bridge, SharedState};
use super::topology::REPORT_WRITE_AUTHORITY_PATH;

/// Creates the base router with the internal delivery target and domain probe endpoint.
pub(super) fn prelude() -> Router<SharedState> {
    // The route-dispatch middleware targets this typed-only handler. A direct
    // external request has no `ResolvedRoute` extension and receives
    // 404, so the internal name is not an alternate public surface URL.
    Router::new()
        .route(
            "/_aos-internal/delivery",
            get(internal_delivery_handler)
                .head(internal_delivery_handler)
                .post(internal_delivery_handler)
                .patch(internal_delivery_handler)
                .put(internal_delivery_handler)
                .delete(internal_delivery_handler),
        )
        .route(
            DOMAIN_PROBE_PATH,
            get(
                |state: State<SharedState>, query: Query<DomainProbeQuery>, request: Request| {
                    send_bridge(domain_probe_handler(state, query, request))
                },
            ),
        )
}

/// Mounts controller-only observation services, operations, and control-image routes onto `r`.
pub(super) fn mount_controllers(mut r: Router<SharedState>) -> Router<SharedState> {
    // Controller-only observation services. Every handler independently
    // requires a service-account token and an exact lease/generation/version fence.
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingControllerService/ReportBindingWriteRevision",
        report_binding_write_revision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyControllerService/CompleteNetworkPolicyRevisionProbe",
        complete_network_policy_revision_probe
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyControllerService/ReportNetworkPolicyRevision",
        report_network_policy_revision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryControllerService/CompleteEndpointProbe",
        complete_endpoint_probe
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryControllerService/ReportEndpoint",
        report_endpoint
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryControllerService/ReportGateway",
        report_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RouteControllerService/CompleteRouteProbe",
        complete_route_probe
    );
    r = rpc_route!(r, REPORT_WRITE_AUTHORITY_PATH, report_write_authority);
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheUploadControllerService/ReportCacheUpload",
        report_cache_upload
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheUploadControllerService/ReportCacheNarinfos",
        report_cache_narinfos
    );

    // OperationService
    r = rpc_route!(
        r,
        "/aos.hub.v1.OperationService/GetOperation",
        get_operation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.OperationService/ListOperations",
        list_operations
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.OperationService/WatchOperation",
        watch_operation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.OperationService/CancelOperation",
        cancel_operation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.OperationService/RetryOperation",
        retry_operation
    );
    r = r.route(
        "/-/images/{registry_id}/{*path}",
        get(
            |State(state): State<SharedState>,
             method: Method,
             headers: HeaderMap,
             Path((registry_id, path)): Path<(i64, String)>| {
                let service = from_state(state);
                send_bridge(serve_control_image(
                    service,
                    method,
                    headers,
                    registry_id,
                    path,
                ))
            },
        )
        .head(
            |State(state): State<SharedState>,
             method: Method,
             headers: HeaderMap,
             Path((registry_id, path)): Path<(i64, String)>| {
                let service = from_state(state);
                send_bridge(serve_control_image(
                    service,
                    method,
                    headers,
                    registry_id,
                    path,
                ))
            },
        ),
    );
    r
}
