//! Internal delivery dispatch, domain probe, controller observation, and operation Connect RPC routes.

use std::sync::Arc;

use axum::body::Bytes;

use crate::service::RpcService;

use super::super::transport::{RpcFuture, rpc_dispatch, rpc_known};

use axum::Router;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, Method};
use axum::routing::get;

use super::super::routing::{
    DOMAIN_PROBE_PATH, DomainProbeQuery, domain_probe_handler, internal_delivery_handler,
    serve_control_image,
};
use super::super::transport::{SharedState, from_state, send_bridge};

macro_rules! routes {
    ($macro:ident $(, $arg:expr)*) => {
        $macro!($($arg,)* {
            ("BindingControllerService", "ReportBindingWriteRevision") => report_binding_write_revision,
            ("NetworkPolicyControllerService", "CompleteNetworkPolicyRevisionProbe") => complete_network_policy_revision_probe,
            ("NetworkPolicyControllerService", "ReportNetworkPolicyRevision") => report_network_policy_revision,
            ("DeliveryControllerService", "CompleteEndpointProbe") => complete_endpoint_probe,
            ("DeliveryControllerService", "ReportEndpoint") => report_endpoint,
            ("DeliveryControllerService", "ReportGateway") => report_gateway,
            ("RouteControllerService", "CompleteRouteProbe") => complete_route_probe,
            ("TopologyControllerService", "ReportWriteAuthority") => report_write_authority,
            ("BinaryCacheUploadControllerService", "ReportCacheUpload") => report_cache_upload,
            ("BinaryCacheUploadControllerService", "ReportCacheNarinfos") => report_cache_narinfos,
            ("OperationService", "GetOperation") => get_operation,
            ("OperationService", "ListOperations") => list_operations,
            ("OperationService", "WatchOperation") => watch_operation,
            ("OperationService", "CancelOperation") => cancel_operation,
            ("OperationService", "RetryOperation") => retry_operation,
        })
    };
}

pub(super) fn is_known(service: &str, method: &str) -> bool {
    routes!(rpc_known, service, method)
}

pub(super) fn dispatch(
    service: &str,
    method: &str,
    svc: Arc<RpcService>,
    auth: Option<String>,
    body: Bytes,
) -> Option<RpcFuture> {
    routes!(rpc_dispatch, service, method, svc, auth, body)
}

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

/// Mounts control-image delivery routes onto `r`.
pub(super) fn mount_images(mut r: Router<SharedState>) -> Router<SharedState> {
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
