//! Unit and router-contract tests for the shared Connect-JSON transport and routing layer.

use std::sync::Arc;

use axum::extract::Request;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use aos_hub_api::CONNECT_PROTOCOL_VERSION_HEADER;

use crate::service::RpcError;
use crate::web::browse::{self, Rendered};
use crate::web::host_delivery::HostRoutes;

use super::browse_routes::{
    apply_browse_cache_policy, apply_browse_resource_cache_policy, browse_dispatch,
    browse_page_response, browse_response,
};
use super::routing::{
    attestation_matches_route, attested_access_matches_route, canonical_request_path,
    configured_control_authority, delivery_audience, is_reserved_control_path,
    is_route_browse_path, private_control_response, public_browse_delivery_path,
    registry_document_path, request_endpoint, require_route_access, serve_resolved_delivery,
    RegistryDocument, DOMAIN_PROBE_PATH,
};
use super::rpc_routes::topology::*;
use super::transport::{error_response, validate_connect_headers};
use super::*;
use aos_hub_api as pb;

#[test]
fn topology_paths_use_the_public_hub_namespace() {
    assert_eq!(
        LIST_PLACEMENTS_PATH,
        "/aos.hub.v1.TopologyService/ListPlacements"
    );
    assert_eq!(
        GET_PLACEMENT_PATH,
        "/aos.hub.v1.TopologyService/GetPlacement"
    );
    assert_eq!(
        PLAN_CREATE_PLACEMENT_PATH,
        "/aos.hub.v1.TopologyService/PlanCreatePlacement"
    );
    assert_eq!(
        CREATE_PLACEMENT_PATH,
        "/aos.hub.v1.TopologyService/CreatePlacement"
    );
    assert_eq!(
        PLAN_UPDATE_PLACEMENT_PATH,
        "/aos.hub.v1.TopologyService/PlanUpdatePlacement"
    );
    assert_eq!(
        UPDATE_PLACEMENT_PATH,
        "/aos.hub.v1.TopologyService/UpdatePlacement"
    );
    assert_eq!(
        GET_WRITE_AUTHORITY_PATH,
        "/aos.hub.v1.TopologyService/GetWriteAuthority"
    );
    assert_eq!(
        PLAN_PROMOTE_PLACEMENT_PATH,
        "/aos.hub.v1.TopologyService/PlanPromotePlacement"
    );
    assert_eq!(
        PROMOTE_PLACEMENT_PATH,
        "/aos.hub.v1.TopologyService/PromotePlacement"
    );
    assert_eq!(
        REPORT_WRITE_AUTHORITY_PATH,
        "/aos.hub.v1.TopologyControllerService/ReportWriteAuthority"
    );
    assert_eq!(
        PLAN_REMOVE_WRITE_AUTHORITY_PATH,
        "/aos.hub.v1.TopologyService/PlanRemoveWriteAuthority"
    );
    assert_eq!(
        REMOVE_WRITE_AUTHORITY_PATH,
        "/aos.hub.v1.TopologyService/RemoveWriteAuthority"
    );
    assert_eq!(
        PLAN_DRAIN_PLACEMENT_PATH,
        "/aos.hub.v1.TopologyService/PlanDrainPlacement"
    );
    assert_eq!(
        DRAIN_PLACEMENT_PATH,
        "/aos.hub.v1.TopologyService/DrainPlacement"
    );
    assert_eq!(
        PLAN_CANCEL_PLACEMENT_DRAIN_PATH,
        "/aos.hub.v1.TopologyService/PlanCancelPlacementDrain"
    );
    assert_eq!(
        CANCEL_PLACEMENT_DRAIN_PATH,
        "/aos.hub.v1.TopologyService/CancelPlacementDrain"
    );
    assert_eq!(
        PLAN_DELETE_PLACEMENT_PATH,
        "/aos.hub.v1.TopologyService/PlanDeletePlacement"
    );
    assert_eq!(
        DELETE_PLACEMENT_PATH,
        "/aos.hub.v1.TopologyService/DeletePlacement"
    );
}

#[test]
fn public_schema_has_no_legacy_storage_binding_or_placement_contracts() {
    let schema = include_str!("../../../../../api/proto/aos/hub/v1/hub.proto");
    for forbidden in [
        "message StorageBinding {",
        "message CreateStorageBindingRequest {",
        "message ListStorageBindingsRequest {",
        "message CreatePlacementRequest {",
        "message UpdatePlacementRequest {",
        "message DeletePlacementRequest {",
        "message DrainPlacementRequest {",
        "message DrainPlacementResponse {",
        "message PlacementMutationPlan {",
        "rpc CreateStorageBinding(",
        "rpc ListStorageBindings(",
    ] {
        let remains = if forbidden.starts_with("message ") {
            schema.lines().any(|line| line.trim() == forbidden)
        } else {
            schema.contains(forbidden)
        };
        assert!(
            !remains,
            "legacy public contract remains in descriptor source: {forbidden}"
        );
    }
}

#[test]
fn every_descriptor_procedure_is_declared_by_the_shared_router() {
    let router_source = [
        include_str!("rpc_routes/tenancy.rs"),
        include_str!("rpc_routes/topology.rs"),
        include_str!("rpc_routes/oci.rs"),
        include_str!("rpc_routes/assessment.rs"),
        include_str!("rpc_routes/cache.rs"),
        include_str!("rpc_routes/hybrid.rs"),
    ]
    .join("\n");
    let missing = pb::EXPECTED_CONNECT_PATHS
        .iter()
        .copied()
        .filter(|path| !router_source.contains(&format!("\"{path}\"")))
        .collect::<Vec<_>>();
    assert!(
        missing.is_empty(),
        "Connect procedures missing from the shared native/Worker router: {missing:?}"
    );
}

#[test]
fn surface_ref_uses_canonical_camel_case_oneof_json() {
    let request = pb::ListPlacementsRequest {
        surface: Some(pb::SurfaceRef {
            target: Some(pb::surface_ref::Target::RegistrySlug(
                "andyl/main".to_string(),
            )),
        }),
        page_size: 25,
        page_token: "next".to_string(),
    };
    let json = serde_json::to_value(request).unwrap();
    assert_eq!(json["surface"]["registrySlug"], "andyl/main");
    assert_eq!(json["pageSize"], 25);
    assert_eq!(json["pageToken"], "next");
    assert!(json["surface"].get("target").is_none());
    assert!(json["surface"].get("registry_slug").is_none());
}

#[test]
fn connect_unary_headers_are_required_and_strict() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        "application/json; charset=utf-8".parse().unwrap(),
    );
    headers.insert(CONNECT_PROTOCOL_VERSION_HEADER, "1".parse().unwrap());
    assert!(validate_connect_headers(&headers).is_ok());

    let mut missing_version = headers.clone();
    missing_version.remove(CONNECT_PROTOCOL_VERSION_HEADER);
    assert!(validate_connect_headers(&missing_version).is_err());

    let mut wrong_version = headers.clone();
    wrong_version.insert(CONNECT_PROTOCOL_VERSION_HEADER, "2".parse().unwrap());
    assert!(validate_connect_headers(&wrong_version).is_err());

    let mut duplicate_version = headers.clone();
    duplicate_version.append(CONNECT_PROTOCOL_VERSION_HEADER, "1".parse().unwrap());
    assert!(validate_connect_headers(&duplicate_version).is_err());

    let mut wrong_content_type = headers;
    wrong_content_type.insert(header::CONTENT_TYPE, "application/proto".parse().unwrap());
    assert_eq!(
        validate_connect_headers(&wrong_content_type)
            .expect_err("unsupported codec must fail")
            .status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );

    let mut compressed = wrong_content_type;
    compressed.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    compressed.insert(header::CONTENT_ENCODING, "gzip".parse().unwrap());
    assert_eq!(
        validate_connect_headers(&compressed)
            .expect_err("unsupported compression must fail")
            .status(),
        StatusCode::NOT_IMPLEMENTED
    );
}

#[test]
fn raw_delivery_path_parser_rejects_ambiguous_ascii_encodings() {
    for invalid in [
        "/a%2fb", "/a%252fb", "/a%5cb", "/a%2eb", "/a%00b", "/a%", "/a%0g", "/a\\b", "/a//b",
        "/a/../b", "/a/./b",
    ] {
        assert!(
            canonical_request_path(invalid).is_err(),
            "accepted {invalid}"
        );
    }
    assert_eq!(canonical_request_path("/caf%C3%A9").as_deref(), Ok("/café"));
    assert_eq!(canonical_request_path("/café").as_deref(), Ok("/café"));
}

#[test]
fn private_control_responses_are_never_shared_cached() {
    let response = private_control_response(StatusCode::UNAUTHORIZED.into_response());
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("private, no-store"))
    );
    assert_eq!(
        response.headers().get(header::VARY),
        Some(&HeaderValue::from_static("Authorization, Cookie"))
    );
}

#[test]
fn credentialed_browse_responses_are_never_shared_cached() {
    let mut session_headers = HeaderMap::new();
    session_headers.insert(
        header::COOKIE,
        HeaderValue::from_static("__Host-aos_session=session-secret"),
    );
    let page = apply_browse_cache_policy(
        &session_headers,
        browse_response(Rendered::Html("<p>account home</p>".into())),
    );
    assert_eq!(page.headers()[header::CACHE_CONTROL], "private, no-store");
    assert_eq!(page.headers()[header::VARY], "Authorization, Cookie");

    let mut bearer_headers = HeaderMap::new();
    bearer_headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer token"),
    );
    for rendered in [
        Rendered::NotFound,
        Rendered::TemporaryRedirect("/private/-/docs?release=1.0.0".into()),
    ] {
        let response = apply_browse_cache_policy(&bearer_headers, browse_response(rendered));
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "private, no-store"
        );
        assert_eq!(response.headers()[header::VARY], "Authorization, Cookie");
    }

    let public = apply_browse_cache_policy(
        &HeaderMap::new(),
        browse_response(Rendered::Html("<p>public home</p>".into())),
    );
    assert!(!public.headers().contains_key(header::CACHE_CONTROL));
    assert!(!public.headers().contains_key(header::VARY));

    let restricted_redirect = apply_browse_resource_cache_policy(
        &HeaderMap::new(),
        browse_response(Rendered::Redirect("/private/".into())),
        true,
    );
    assert_eq!(
        restricted_redirect.headers()[header::CACHE_CONTROL],
        "private, no-store"
    );
    assert_eq!(
        restricted_redirect.headers()[header::VARY],
        "Authorization, Cookie"
    );
}

#[test]
fn unavailable_browser_pages_keep_machine_error_statuses_separate() {
    let page = browse_page_response(Rendered::ServiceUnavailable);
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(
        page.headers()[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
    assert_eq!(page.headers()[header::CACHE_CONTROL], "private, no-store");

    let api = browse_response(Rendered::ServiceUnavailable);
    assert_eq!(api.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[test]
fn documentation_responses_distinguish_mutable_selectors_from_content_addresses() {
    let children = browse_response(Rendered::PrivateJson("{}".into()));
    assert_eq!(
        children.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("private, no-store"))
    );
    assert_eq!(
        children.headers().get(header::VARY),
        Some(&HeaderValue::from_static("Cookie, Authorization"))
    );
    let initial = browse_response(Rendered::TemporaryRedirect(
        "/demo/-/docs?release=1.2.3".into(),
    ));
    assert_eq!(initial.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        initial.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );

    let selected = browse_response(Rendered::RevalidatedJson {
        body: "{}".into(),
        etag: "selected".into(),
    });
    assert_eq!(
        selected.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static(
            "public, max-age=60, must-revalidate"
        ))
    );
    assert_eq!(
        selected.headers().get(header::ETAG),
        Some(&HeaderValue::from_static("\"selected\""))
    );

    let content_addressed = browse_response(Rendered::ImmutableJson {
        body: "{}".into(),
        etag: "digest".into(),
    });
    assert_eq!(
        content_addressed.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static(
            "public, max-age=31536000, immutable"
        ))
    );
    assert_eq!(
        content_addressed.headers().get(header::ETAG),
        Some(&HeaderValue::from_static("\"digest\""))
    );
}

#[test]
fn authorized_deployment_html_is_private_and_varies_by_credentials() {
    let response = browse_response(Rendered::PrivateHtml(
        "<p>private deployment overlay</p>".into(),
    ));

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("private, no-store"))
    );
    assert_eq!(
        response.headers().get(header::VARY),
        Some(&HeaderValue::from_static("Cookie, Authorization"))
    );
    assert_eq!(
        response.headers().get(header::CONTENT_SECURITY_POLICY),
        Some(&HeaderValue::from_static(
            "default-src 'self'; frame-ancestors 'none'"
        ))
    );
}

#[test]
fn unconfigured_delivery_assertion_is_rejected_not_ignored() {
    let request = Request::builder()
        .method("GET")
        .uri("https://cache.example/nar/abc")
        .header(
            crate::delivery_attestation::DELIVERY_ATTESTATION_HEADER,
            "client-controlled-value",
        )
        .body(axum::body::Body::empty())
        .unwrap();
    let response = apply_delivery_attestation(request, None, 100)
        .expect_err("an assertion without a configured verifier must fail closed");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn attested_access_is_bound_to_exact_route_and_revision() {
    let route = aos_hub_db::db::InboundRouteRecord {
        id: "route-1".into(),
        configuration_generation: 3,
        configuration_digest:
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        base_path: "/cache".into(),
        surface: aos_hub_db::db::SurfaceTarget::BinaryCache(1),
        target_slug: "cache".into(),
        mode: "hub_proxy".into(),
        access_policy_kind: "private_network".into(),
        access_boundary_id: Some("boundary-1".into()),
        access_boundary_revision: Some(7),
        external_provider_kind: None,
        external_provider_resource_id: None,
        external_provider_revision: None,
        placement_id: Some(1),
        placement_policy_revision_id: None,
        serves_git: false,
        serves_cache: true,
        serves_web: false,
        serves_oci: false,
        ready: true,
    };
    let verified = crate::delivery_attestation::VerifiedIngressAssertion {
        transport: VerifiedTransport {
            scheme: "https".into(),
            ingress_kind: "layer7".into(),
            tls_identity: Some(aos_hub_db::db::InboundEndpointHost::Domain(
                "cache.example".into(),
            )),
        },
        access: VerifiedAccess {
            boundary: Some(("boundary-1".into(), 7)),
            external_provider: None,
        },
        route_id: "route-1".into(),
        route_configuration_digest: route.configuration_digest.clone(),
        nonce_digest: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
        expires_at: 130,
    };
    assert!(attestation_matches_route(&verified, &route));
    assert!(attested_access_matches_route(&verified.access, &route));

    let mut stale = verified.clone();
    stale.access.boundary = Some(("boundary-1".into(), 6));
    assert!(!attested_access_matches_route(&stale.access, &route));
    stale.access.boundary = Some(("boundary-2".into(), 7));
    assert!(!attested_access_matches_route(&stale.access, &route));
    stale.route_configuration_digest =
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into();
    assert!(!attestation_matches_route(&stale, &route));
}

#[test]
fn authority_requires_adapter_evidence_and_rejects_host_disagreement() {
    let no_evidence = Request::builder()
        .uri("https://cache.example/nix-cache-info")
        .body(axum::body::Body::empty())
        .unwrap();
    assert!(matches!(request_endpoint(&no_evidence), Ok(None)));

    let host = aos_hub_db::db::InboundEndpointHost::Domain("cache.example".into());
    let evidence = VerifiedTransport {
        scheme: "https".into(),
        ingress_kind: "hub".into(),
        tls_identity: Some(host.clone()),
    };
    let exact = Request::builder()
        .uri("https://cache.example/nix-cache-info")
        .header(header::HOST, "cache.example:443")
        .extension(evidence.clone())
        .body(axum::body::Body::empty())
        .unwrap();
    assert_eq!(
        request_endpoint(&exact),
        Ok(Some((host, 443, "https".into(), "hub".into())))
    );

    let mismatch = Request::builder()
        .uri("https://cache.example/nix-cache-info")
        .header(header::HOST, "other.example")
        .extension(evidence)
        .body(axum::body::Body::empty())
        .unwrap();
    assert!(request_endpoint(&mismatch).is_err());
}

#[test]
fn configured_control_authority_is_an_exact_origin() {
    let expected = (
        aos_hub_db::db::InboundEndpointHost::Domain("hub.example".into()),
        443,
        "https".to_string(),
    );
    assert_eq!(
        configured_control_authority("https://hub.example"),
        Ok(expected.clone())
    );
    assert_eq!(
        configured_control_authority("https://hub.example:443/"),
        Ok(expected)
    );
    assert_ne!(
        configured_control_authority("http://hub.example"),
        configured_control_authority("https://hub.example")
    );
    for invalid in [
        "https://user@hub.example",
        "https://hub.example/control",
        "https://hub.example?forwarded=evil.example",
        "https://hub.example./",
    ] {
        assert!(
            configured_control_authority(invalid).is_err(),
            "accepted {invalid}"
        );
    }
}

#[test]
fn only_control_plane_paths_bypass_delivery_resolution() {
    assert!(!is_reserved_control_path(DOMAIN_PROBE_PATH));
    for path in [
        "/",
        "/healthz",
        "/metrics",
        "/.well-known/aos-deployment",
        "/oauth2/token",
        "/aos.hub.v1.RouteService/ListRoutes",
        "/-/org/acme/caches",
        "/acme/main/-/settings/routes",
        "/_assets/style.css",
        "/robots.txt",
        "/llms.txt",
        "/acme/main/robots.txt",
        "/acme/main/llms.txt",
        "/acme/project/main/llms.txt",
    ] {
        assert!(is_reserved_control_path(path), "rejected {path}");
    }
    for serving_path in [
        "/acme/main",
        "/acme/main/",
        "/acme/main/-/docs",
        "/acme/main/-/docs/nginx/1.30.4/x86_64-linux",
        "/acme/main/-/api/v1/packages/nginx/documentation",
        "/objects/aa/bb",
        "/nar/archive.nar.zst",
        "/hash.narinfo",
        "/.well-known/aos-deployment/",
        "/.well-known/other",
    ] {
        assert!(
            !is_reserved_control_path(serving_path),
            "admitted legacy serving path {serving_path}"
        );
    }
}

#[test]
fn delivery_browse_paths_admit_reads_but_not_management() {
    assert_eq!(
        public_browse_delivery_path("/acme/main/-/docs"),
        Some("docs")
    );
    assert_eq!(
        public_browse_delivery_path("/acme/project/main/-/api/v1/packages"),
        Some("api/v1/packages")
    );
    assert_eq!(
        public_browse_delivery_path("/acme/main/-/settings/routes"),
        None
    );
}

#[test]
fn registry_documents_preserve_nested_slugs() {
    assert_eq!(
        registry_document_path("/acme/main/robots.txt"),
        Some(("acme/main", RegistryDocument::Robots))
    );
    assert_eq!(
        registry_document_path("/acme/project/main/llms.txt"),
        Some(("acme/project/main", RegistryDocument::Llms))
    );
    assert_eq!(registry_document_path("/llms.txt"), None);
    assert_eq!(registry_document_path("/acme/llms.txt"), None);
}

#[test]
fn capability_classifier_separates_registry_git_nix_and_web() {
    let registry = aos_hub_db::db::SurfaceTarget::Registry(1);
    assert_eq!(
        delivery_audience(registry, "objects/aa/bb"),
        DeliveryAudience::Git
    );
    assert_eq!(
        delivery_audience(registry, "abc.narinfo"),
        DeliveryAudience::NixCache
    );
    // Signed release metadata is machine data served from storage; the
    // browse renderer has no page for it.
    assert_eq!(
        delivery_audience(registry, "tuf/1.root.json"),
        DeliveryAudience::Git
    );
    assert_eq!(
        delivery_audience(registry, "publication-receipts/aa.json"),
        DeliveryAudience::Git
    );
    assert_eq!(
        delivery_audience(registry, "-/packages"),
        DeliveryAudience::Web
    );
    assert_eq!(
        delivery_audience(aos_hub_db::db::SurfaceTarget::BinaryCache(2), "objects/aa"),
        DeliveryAudience::Web
    );
}

#[test]
fn only_the_root_and_reserved_segment_are_a_routes_own_browse_pages() {
    assert!(is_route_browse_path(""));
    assert!(is_route_browse_path("-"));
    assert!(is_route_browse_path("-/packages"));
    assert!(!is_route_browse_path("acme/fresh/"));
    assert!(!is_route_browse_path("acme/fresh/-/packages"));
    assert!(!is_route_browse_path("index.html"));
}

const CONTROL_ORIGIN: &str = "https://route-probes.example.test";

/// Topology whose control host carries one root OCI route.
///
/// OCI routes always sit at the root base path and never serve Web, so on
/// this host every non-reserved path first matches the route of
/// `route-probes/route-probes`. `route-probes/fresh` is a visible registry
/// with no route anywhere, and `route-probes/hidden` is a private one.
struct ControlHostFixture {
    service: Arc<RpcService>,
}

impl ControlHostFixture {
    async fn new(oci_route_enabled: bool) -> Self {
        let db = control_host_topology(oci_route_enabled).await;
        let org = db.org_by_slug("route-probes").await.unwrap().unwrap();
        db.create_managed_registry(org.id, "", "fresh", "public", &[], false)
            .await
            .unwrap();
        db.create_managed_registry(org.id, "", "hidden", "private", &[], false)
            .await
            .unwrap();

        let (mut service, _) =
            crate::service::cache_upload_tests::delivery_test_service().await;
        service.db = Arc::new(db);
        service.external_url = CONTROL_ORIGIN.to_string();

        Self {
            service: Arc::new(service),
        }
    }

    /// Uses a different control origin, so the route's host is a pure
    /// delivery authority.
    fn into_delivery_host(self) -> Self {
        let mut service = Arc::into_inner(self.service).unwrap();
        service.external_url = "https://hub.example.test".to_string();
        Self {
            service: Arc::new(service),
        }
    }

    /// Runs route dispatch, reducing a refusal to its status code.
    async fn dispatch(
        &self,
        origin: &str,
        path: &str,
        accept: &str,
    ) -> Result<Request, StatusCode> {
        let url = url::Url::parse(&format!("{origin}{path}")).unwrap();
        let request = axum::http::Request::builder()
            .uri(url.as_str())
            .header(header::ACCEPT, accept)
            .extension(VerifiedTransport::from_verified_url(&url, "hub").unwrap())
            .body(axum::body::Body::empty())
            .unwrap();
        rewrite_for_route(&self.service, request)
            .await
            .map_err(|response| response.status())
    }

    /// Dispatches like the native and Worker pipelines, then renders the
    /// registry home the control router would serve for `slug`.
    async fn registry_home(&self, slug: &str, accept: &str) -> Response {
        let request = match self
            .dispatch(CONTROL_ORIGIN, &format!("/{slug}/"), accept)
            .await
        {
            Ok(request) => request,
            Err(status) => return status.into_response(),
        };
        assert_eq!(request.uri().path(), format!("/{slug}/"));

        let host_routes = request.extensions().get::<HostRoutes>().cloned();
        assert!(host_routes.is_some(), "control admission lacks host routes");
        browse_dispatch(
            Arc::clone(&self.service),
            request.headers().clone(),
            slug.to_string(),
            String::new(),
            None,
            host_routes,
        )
        .await
    }
}

/// Builds `route-probes/route-probes` with one root OCI route on the
/// `route-probes.example.test:443` endpoint, the shape the topology
/// controller creates for container delivery.
async fn control_host_topology(oci_route_enabled: bool) -> aos_hub_db::db::Database {
    use aos_hub_db::db::EndpointHostInput;
    use aos_hub_db::db::EndpointRevisionSpec;
    use aos_hub_db::db::GrantResource;
    use aos_hub_db::db::NewSurfacePlacementSpec;
    use aos_hub_db::db::RouteSpec;
    use aos_hub_db::db::SurfaceTarget;
    use sha2::{Digest as _, Sha256};

    let db = aos_hub_db::db::Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("route-probes", "Route probes").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    db.grant_consumer_scope(
        GrantResource::NetworkPolicy {
            id: "instance:public",
        },
        &org.stable_id,
        "explicit",
        "test",
        "request:control-host-public-boundary",
    )
    .await
    .unwrap();

    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "binding:route-probes",
            &org.stable_id,
            "route-probes",
            "r2",
            None,
            Some("route-probes"),
            Some("routes"),
            Some("https"),
            Some("dns"),
            Some(b"storage.example.invalid"),
            Some(443),
            Some("auto"),
            Some("private"),
        )
        .await
        .unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "route-probes", "public", &[], false)
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".to_string(),
            binding_id,
            prefix: "registry-route-probes".to_string(),
            kind: "complete".to_string(),
            desired_state: "active".to_string(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();

    let domain = db
        .create_delivery_domain(
            &org.stable_id,
            Some(org_id),
            "route-probes.example.test",
            "plan:control-host-domain",
        )
        .await
        .unwrap();
    db.create_endpoint(
        "endpoint:route-probes",
        &org.stable_id,
        Some(org_id),
        "https",
        &EndpointHostInput::Domain(domain.stable_id),
        443,
        "instance:public",
        &EndpointRevisionSpec {
            boundary_revision: 1,
            ingress_kind: "hub".to_string(),
            listener_configuration: "listener:route-probes".to_string(),
            tls_configuration: "{\"provider\":\"external\",\"certificate_ref\":\"secret:test\",\"require_client_certificate\":false}".to_string(),
            probe_configuration: "{\"provider\":\"native_file\",\"signerSecretRef\":\"test-probe-key\",\"publicKey\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}".to_string(),
        },
        None,
        "test",
        "request:endpoint-route-probes",
    )
    .await
    .unwrap();

    let access_policy_json = "{}".to_string();
    let reservation_digest = [7_u8; 32];
    db.create_route(
        "route:oci-control-root",
        SurfaceTarget::Registry(registry_id),
        &RouteSpec {
            consumer_scope_key: org.stable_id,
            endpoint_id: "endpoint:route-probes".to_string(),
            endpoint_generation: 1,
            endpoint_ingress_kind: "hub".to_string(),
            base_path: String::new(),
            mode: "hub_proxy".to_string(),
            access_policy_kind: "public".to_string(),
            access_policy_digest: hex::encode(Sha256::digest(access_policy_json.as_bytes())),
            access_policy_json,
            access_boundary_id: None,
            access_boundary_revision: None,
            external_provider_kind: None,
            external_provider_resource_id: None,
            external_provider_revision: None,
            gateway_id: None,
            gateway_generation: None,
            target_binding_id: None,
            gateway_client_base_path: None,
            target_placement_prefix: None,
            placement_id: Some(placement.id),
            placement_policy_revision_id: None,
            serves_git: false,
            serves_cache: false,
            serves_web: false,
            serves_oci: true,
            enabled: oci_route_enabled,
        },
        CONTROL_ORIGIN,
        1,
        &reservation_digest,
        &[(1, reservation_digest.to_vec())],
        None,
        "test",
    )
    .await
    .unwrap();

    db
}

async fn body_text(response: Response) -> String {
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

#[tokio::test]
async fn control_authority_renders_unrouted_registry_behind_a_root_route() {
    let fixture = ControlHostFixture::new(true).await;

    let response = fixture
        .registry_home("route-probes/fresh", "text/html")
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = body_text(response).await;
    assert!(html.contains("<h1>route-probes/fresh</h1>"), "{html}");
    assert!(html.contains("no public route on this host yet"), "{html}");
    assert!(html.contains("Signing keys"), "{html}");

    let packages = fixture
        .dispatch(
            CONTROL_ORIGIN,
            "/route-probes/fresh/-/packages",
            "text/html",
        )
        .await
        .unwrap();
    assert_eq!(packages.uri().path(), "/route-probes/fresh/-/packages");
    assert!(packages.extensions().get::<HostRoutes>().is_some());
}

#[tokio::test]
async fn control_authority_explains_a_registry_whose_route_is_disabled() {
    let fixture = ControlHostFixture::new(false).await;

    let response = fixture
        .registry_home("route-probes/route-probes", "text/html")
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let html = body_text(response).await;
    assert!(html.contains("delivery route is disabled"), "{html}");
    assert!(!html.contains("no public route on this host yet"), "{html}");
}

#[tokio::test]
async fn control_authority_keeps_absent_hidden_and_machine_requests_404() {
    let fixture = ControlHostFixture::new(true).await;

    for slug in ["route-probes/missing", "route-probes/hidden"] {
        let response = fixture.registry_home(slug, "text/html").await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{slug}");
    }

    // A machine client must not learn that an unrouted surface exists.
    let response = fixture
        .registry_home("route-probes/fresh", "application/json")
        .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn control_home_marks_registries_this_host_does_not_deliver() {
    let fixture = ControlHostFixture::new(true).await;

    let request = fixture
        .dispatch(CONTROL_ORIGIN, "/", "text/html")
        .await
        .unwrap();
    let host_routes = request.extensions().get::<HostRoutes>().cloned().unwrap();
    let Rendered::Html(html) = browse::home(
        &fixture.service,
        request.headers(),
        &browse::BrowseQuery::default(),
        Some(&host_routes),
    )
    .await
    else {
        panic!("the control home must render");
    };

    let fresh = html
        .split("<tr")
        .find(|row| row.contains("href=\"/route-probes/fresh/\""))
        .unwrap();
    assert!(fresh.contains("no route on this host"), "{fresh}");

    // The OCI route is enabled on this host but has no observations yet.
    let routed = html
        .split("<tr")
        .find(|row| row.contains("href=\"/route-probes/route-probes/\""))
        .unwrap();
    assert!(routed.contains("route not ready"), "{routed}");
    assert!(!routed.contains("no route on this host"), "{routed}");
}

#[tokio::test]
async fn delivery_authorities_still_require_an_explicit_route() {
    let fixture = ControlHostFixture::new(true).await.into_delivery_host();

    let routed_host = fixture
        .dispatch(CONTROL_ORIGIN, "/route-probes/fresh/", "text/html")
        .await
        .unwrap_err();
    assert_eq!(routed_host, StatusCode::NOT_FOUND);

    let unknown_host = fixture
        .dispatch(
            "https://elsewhere.example.test",
            "/route-probes/fresh/",
            "text/html",
        )
        .await
        .unwrap_err();
    assert_eq!(unknown_host, StatusCode::MISDIRECTED_REQUEST);
}

#[tokio::test]
async fn connect_error_response_emits_structured_details_and_retry_after() {
    let rate_limited = error_response(&RpcError::rate_limited("rate limit exceeded", 19));
    assert_eq!(rate_limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        rate_limited
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("19")
    );
    let bytes = axum::body::to_bytes(rate_limited.into_body(), 1024 * 16)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["code"], "resource_exhausted");
    assert_eq!(body["details"][0]["type"], "aos.hub.v1.ErrorDetail");
    assert!(body["details"][0]["value"].as_str().is_some_and(|v| !v.is_empty()));
    assert_eq!(body["details"][0]["debug"]["reason"], "RATE_LIMITED");
    assert_eq!(body["details"][0]["debug"]["retryAfterSeconds"], "19");

    let unavailable = error_response(&RpcError::unavailable_retry_after("try later", 7));
    assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        unavailable
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("7")
    );

    let stale = error_response(&RpcError::FailedPrecondition(
        "membership resource version is stale".into(),
    ));
    assert_eq!(stale.status(), StatusCode::BAD_REQUEST);
    assert!(stale.headers().get(header::RETRY_AFTER).is_none());
    let stale_bytes = axum::body::to_bytes(stale.into_body(), 1024 * 16)
        .await
        .unwrap();
    let stale_body: serde_json::Value = serde_json::from_slice(&stale_bytes).unwrap();
    assert_eq!(
        stale_body["details"][0]["debug"]["reason"],
        "STALE_RESOURCE_VERSION"
    );
}

#[tokio::test]
async fn hub_auth_route_on_public_surface_rejects_revoked_jwt() {
    use aos_hub_model::domain::{Permission, Principal, Role, Scope};

    let fixture = ControlHostFixture::new(false).await;
    let db = &fixture.service.db;
    let registry = db
        .registry_by_slug("route-probes/route-probes")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(registry.visibility, "public");

    let user_id = db
        .create_user("revoked-jwt@example.test", None)
        .await
        .unwrap();
    db.grant_membership(
        "user",
        user_id,
        Scope::root().as_str(),
        Role::Admin.as_str(),
    )
    .await
    .unwrap();
    let (token_id, secret) = db
        .create_token(
            Principal::user(user_id),
            Scope::root().as_str(),
            &[Permission::Read],
            Some("hub-auth-test"),
            None,
        )
        .await
        .unwrap();
    let token_auth = db.validate_token(&secret).await.unwrap().unwrap();
    let jwt = fixture.service.jwt_keys.mint(&token_auth, 3600).unwrap();

    let route = aos_hub_db::db::InboundRouteRecord {
        id: "route:hub-auth-public".into(),
        configuration_generation: 1,
        configuration_digest: "a".repeat(64),
        base_path: String::new(),
        surface: aos_hub_db::db::SurfaceTarget::Registry(registry.id),
        target_slug: registry.slug.clone(),
        mode: "hub_proxy".into(),
        access_policy_kind: "hub_auth".into(),
        access_boundary_id: None,
        access_boundary_revision: None,
        external_provider_kind: None,
        external_provider_resource_id: None,
        external_provider_revision: None,
        placement_id: None,
        placement_policy_revision_id: None,
        serves_git: true,
        serves_cache: false,
        serves_web: false,
        serves_oci: false,
        ready: true,
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {jwt}")).unwrap(),
    );
    assert!(
        require_route_access(&fixture.service, &route, headers.clone(), None)
            .await
            .is_ok(),
        "live token JWT must be admitted on a hub_auth route"
    );

    // Revoke the backing token; the still-unexpired JWT must now be
    // rejected even though the target surface has `visibility == "public"`.
    db.revoke_token(&token_id).await.unwrap();
    let err = require_route_access(&fixture.service, &route, headers, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, RpcError::Unauthenticated(_)),
        "revoked JWT must be rejected as Unauthenticated, got {err:?}"
    );
}

#[tokio::test]
async fn non_public_or_attested_route_on_public_surface_never_emits_public_cache_control() {
    let fixture = ControlHostFixture::new(false).await;
    let org = fixture
        .service
        .db
        .org_by_slug("route-probes")
        .await
        .unwrap()
        .unwrap();
    let cache_id = fixture
        .service
        .db
        .create_binary_cache(
            Some(org.id),
            "public-cache",
            "Public Cache",
            "public",
            40,
            "zstd",
            true,
        )
        .await
        .unwrap();
    let cache = fixture
        .service
        .db
        .binary_cache_by_id(cache_id)
        .await
        .unwrap()
        .unwrap();

    let make_resolved = |access_policy_kind: &str, attested: bool| ResolvedRoute {
        route: aos_hub_db::db::InboundRouteRecord {
            id: format!("route:{access_policy_kind}"),
            configuration_generation: 1,
            configuration_digest: "b".repeat(64),
            base_path: String::new(),
            surface: aos_hub_db::db::SurfaceTarget::BinaryCache(cache.id),
            target_slug: cache.slug.clone(),
            mode: "hub_proxy".into(),
            access_policy_kind: access_policy_kind.into(),
            access_boundary_id: None,
            access_boundary_revision: None,
            external_provider_kind: None,
            external_provider_resource_id: None,
            external_provider_revision: None,
            placement_id: None,
            placement_policy_revision_id: None,
            serves_git: false,
            serves_cache: true,
            serves_web: false,
            serves_oci: false,
            ready: true,
        },
        surface_path: "nix-cache-info".into(),
        audience: DeliveryAudience::NixCache,
        attested,
    };

    // Baseline: unattested public route on a public surface emits public Cache-Control.
    let public_resp = serve_resolved_delivery(
        Arc::clone(&fixture.service),
        Method::GET,
        HeaderMap::new(),
        make_resolved("public", false),
        None,
    )
    .await;
    assert_eq!(public_resp.status(), StatusCode::OK);
    let public_cc = public_resp.headers()[header::CACHE_CONTROL]
        .to_str()
        .unwrap();
    assert!(
        public_cc.contains("public"),
        "expected public cache-control on unattested public route, got {public_cc}"
    );

    // Non-public route postures or attested requests on the same public
    // surface with NO Authorization header must never emit `public`.
    for (policy, attested) in [
        ("private_network", true),
        ("private_network", false),
        ("external_provider", true),
        ("hub_auth", false),
        ("public", true),
    ] {
        let response = serve_resolved_delivery(
            Arc::clone(&fixture.service),
            Method::GET,
            HeaderMap::new(),
            make_resolved(policy, attested),
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "private, no-store",
            "policy={policy} attested={attested} must emit private, no-store"
        );
        assert_eq!(response.headers()[header::VARY], "Authorization, Cookie");
    }
}
