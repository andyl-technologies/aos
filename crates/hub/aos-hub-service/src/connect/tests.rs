//! Unit and router-contract tests for the shared Connect-JSON transport and routing layer.

use std::sync::Arc;

use aos_hub_api::CONNECT_PROTOCOL_VERSION_HEADER;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::service::RpcError;
use crate::web::browse::{self, Rendered};
use crate::web::host_delivery::HostRoutes;

use super::browse_routes::{
    apply_browse_cache_policy, apply_browse_resource_cache_policy, browse_dispatch,
    browse_page_response, browse_response, failing_page_response, search_response,
};
use super::routing::{
    DOMAIN_PROBE_PATH, RegistryDocument, attestation_matches_route, attested_access_matches_route,
    canonical_request_path, configured_control_authority, delivery_audience,
    is_reserved_control_path, is_route_browse_path, private_control_response,
    public_browse_delivery_path, registry_document_path, request_endpoint, require_route_access,
    serve_resolved_delivery, strip_route_base_path,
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
    let missing = pb::EXPECTED_CONNECT_METHODS
        .iter()
        .filter(|descriptor| !rpc_routes::is_known_unary_rpc(descriptor.service, descriptor.method))
        .map(|descriptor| descriptor.path)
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
        "/a%2fb",
        "/a%252fb",
        "/a%5cb",
        "/a%2eb",
        "/a%00b",
        "/a%",
        "/a%0g",
        "/a\\b",
        "/a//b",
        "/a/../b",
        "/a/./b",
        "/a/",
        "/acme/prod/",
        "/a#frag",
        "/#frag",
    ] {
        assert!(
            canonical_request_path(invalid).is_err(),
            "accepted {invalid}"
        );
    }
    assert_eq!(canonical_request_path("/").as_deref(), Ok("/"));
    assert_eq!(canonical_request_path("/caf%C3%A9").as_deref(), Ok("/café"));
    assert_eq!(canonical_request_path("/café").as_deref(), Ok("/café"));
    assert_eq!(strip_route_base_path("/acme", "/acme/"), None);
    assert_eq!(strip_route_base_path("/acme", "/acme"), Some(""));
    assert_eq!(strip_route_base_path("/acme", "/acme/HEAD"), Some("HEAD"));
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
    assert_eq!(page.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(page.headers().contains_key(header::RETRY_AFTER));
    assert_eq!(
        page.headers()[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
    assert_eq!(page.headers()[header::CACHE_CONTROL], "private, no-store");

    let api = browse_response(Rendered::ServiceUnavailable);
    assert_eq!(api.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!api.headers().contains_key(header::CONTENT_TYPE));
}

#[tokio::test]
async fn search_is_private_and_negotiates_a_page_or_json() {
    let (service, _db) = crate::service::cache_upload_tests::delivery_test_service().await;
    let mut palette = HeaderMap::new();
    palette.insert(header::ACCEPT, HeaderValue::from_static("application/json"));

    for (headers, content_type) in [
        (HeaderMap::new(), "text/html; charset=utf-8"),
        (palette, "application/json"),
    ] {
        let response = search_response(&service, &headers, Some("q=curl")).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], content_type);
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "private, no-store"
        );
        assert_eq!(
            response.headers()[header::VARY],
            "Accept, Authorization, Cookie"
        );
    }
}

#[tokio::test]
async fn an_unreadable_home_page_is_a_server_error() {
    let (service, db) = crate::service::cache_upload_tests::delivery_test_service().await;
    db.fixture_backend()
        .execute("DROP TABLE registry_index", &[])
        .await
        .unwrap();

    let query = crate::web::browse::BrowseQuery::default();
    let rendered = crate::web::browse::home(&service, &HeaderMap::new(), &query, None).await;
    let response = failing_page_response(rendered);

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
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
    assert_eq!(
        selected.headers().get("x-aos-publication-revision"),
        Some(&HeaderValue::from_static("selected"))
    );
    assert_eq!(
        selected.headers().get("x-aos-visibility-revision"),
        Some(&HeaderValue::from_static("public"))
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
    assert_eq!(
        content_addressed
            .headers()
            .get("x-aos-publication-revision"),
        Some(&HeaderValue::from_static("digest"))
    );
    assert_eq!(
        content_addressed.headers().get("x-aos-visibility-revision"),
        Some(&HeaderValue::from_static("public"))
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
        configuration_digest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .into(),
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
        "/-/search",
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
        public_browse_delivery_path("/acme/main/-/abilities"),
        Some("abilities")
    );
    assert_eq!(
        public_browse_delivery_path("/acme/main/-/containers/repository"),
        Some("containers/repository")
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
fn redirect_segment_encoding_rejects_control_bytes_and_encodes_non_ascii() {
    use super::browse_routes::encode_redirect_segment;

    assert_eq!(encode_redirect_segment("acme").as_deref(), Some("acme"));
    assert_eq!(
        encode_redirect_segment("caf\u{00e9}").as_deref(),
        Some("caf%C3%A9")
    );
    assert_eq!(encode_redirect_segment(""), None);
    assert_eq!(encode_redirect_segment(".."), None);
    assert_eq!(encode_redirect_segment("bad\r\nheader"), None);
    assert_eq!(encode_redirect_segment("bad\\path"), None);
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
    // Bare `/images`, `/tuf`, and `/publication-receipts` classify as Web so
    // Registry `GET /images` reaches the HTML browse page (`NEW-KER-2`).
    assert_eq!(delivery_audience(registry, "images"), DeliveryAudience::Web);
    assert_eq!(delivery_audience(registry, "tuf"), DeliveryAudience::Web);
    assert_eq!(
        delivery_audience(registry, "publication-receipts"),
        DeliveryAudience::Web
    );
    assert_eq!(
        delivery_audience(registry, "images/sha256/abc.qcow2"),
        DeliveryAudience::Git
    );
    assert_eq!(
        delivery_audience(aos_hub_db::db::SurfaceTarget::BinaryCache(2), "objects/aa"),
        DeliveryAudience::Web
    );

    // Live route classifier and model capability classifier must agree on every path.
    let cache = aos_hub_db::db::SurfaceTarget::BinaryCache(2);
    for path in [
        "v2",
        "v2/app/tags/list",
        "v2/token",
        "nix-cache-info",
        "query-paths",
        "nar",
        "nar/abc.nar.zst",
        "abc.narinfo",
        "HEAD",
        "info",
        "info/refs",
        "objects",
        "objects/aa/bb",
        "releases",
        "releases/1.0",
        "channels",
        "channels/stable",
        "images",
        "images/aos.qcow2",
        "tuf",
        "tuf/timestamp.json",
        "publication-receipts",
        "publication-receipts/aa.json",
        "-/packages",
        "",
    ] {
        for (surface, model_surface) in [
            (
                registry,
                aos_hub_model::delivery::DeliverySurfaceKind::Registry,
            ),
            (
                cache,
                aos_hub_model::delivery::DeliverySurfaceKind::BinaryCache,
            ),
        ] {
            let expected = match aos_hub_model::delivery::classify_capability(model_surface, path) {
                aos_hub_model::delivery::DeliveryCapability::Oci => DeliveryAudience::Oci,
                aos_hub_model::delivery::DeliveryCapability::Git => DeliveryAudience::Git,
                aos_hub_model::delivery::DeliveryCapability::NixCache => DeliveryAudience::NixCache,
                aos_hub_model::delivery::DeliveryCapability::Web => DeliveryAudience::Web,
            };
            assert_eq!(
                delivery_audience(surface, path),
                expected,
                "live-vs-model drift on {surface:?} {path:?}"
            );
        }
    }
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

        let (mut service, _) = crate::service::cache_upload_tests::delivery_test_service().await;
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
    assert!(
        body["details"][0]["value"]
            .as_str()
            .is_some_and(|v| !v.is_empty())
    );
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
        verified_local_boundary: None,
        scheme: Some("https".into()),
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

#[tokio::test]
async fn hub_redirect_enforces_boundary_https_method_presence_policy_and_preconditions() {
    use aos_hub_db::db::{
        CacheObjectPresenceObservation, NewSurfacePlacementSpec, PlacementPolicyRevisionSpec,
        SetSurfaceObject, SurfaceTarget,
    };
    use aos_hub_model::secret_version::BoundSecretVersionResolver;
    use sha2::{Digest as _, Sha256};

    let (mut service, db) = crate::service::cache_upload_tests::delivery_test_service().await;
    let secret_ref = "vault://redir/presign/v1";
    let secret_value = b"AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY:us-east-1";
    let fingerprint = hex::encode(Sha256::digest(secret_value));
    let resolver =
        BoundSecretVersionResolver::new_bytes([(secret_ref.to_owned(), secret_value.to_vec())])
            .unwrap();
    service = service.with_secret_versions(Arc::new(resolver));
    let svc = Arc::new(service);

    let org_id = db.create_org("redir", "Redir").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let cache_id = db
        .create_binary_cache(
            Some(org_id),
            "redir-cache",
            "Redir Cache",
            "public",
            40,
            "zstd",
            false,
        )
        .await
        .unwrap();

    // Create a primary HTTPS binding (with valid presign credentials) and a
    // second HTTPS binding without object presence so we can test policy
    // selection and presence-checked failover.
    let https_binding = db
        .create_topology_binding(
            Some(org_id),
            "binding:redir-https",
            &org.stable_id,
            "redir-https",
            "s3",
            None,
            Some("cache-bucket"),
            Some("root"),
            Some("https"),
            Some("dns"),
            Some(b"storage.example.test"),
            Some(443),
            Some("us-east-1"),
            Some("private"),
        )
        .await
        .unwrap();
    let cred = db
        .set_binding_credential_revision(
            https_binding,
            "presign",
            secret_ref,
            0,
            &fingerprint,
            "test",
        )
        .await
        .unwrap();
    db.validate_binding_credential_revision(
        https_binding,
        "presign",
        cred.generation,
        "valid",
        None,
        1,
    )
    .await
    .unwrap();

    let empty_binding = db
        .create_topology_binding(
            Some(org_id),
            "binding:redir-empty",
            &org.stable_id,
            "redir-empty",
            "s3",
            None,
            Some("cache-bucket"),
            Some("root"),
            Some("https"),
            Some("dns"),
            Some(b"empty.example.test"),
            Some(443),
            Some("us-east-1"),
            Some("private"),
        )
        .await
        .unwrap();
    let empty_cred = db
        .set_binding_credential_revision(
            empty_binding,
            "presign",
            secret_ref,
            0,
            &fingerprint,
            "test",
        )
        .await
        .unwrap();
    db.validate_binding_credential_revision(
        empty_binding,
        "presign",
        empty_cred.generation,
        "valid",
        None,
        1,
    )
    .await
    .unwrap();

    let https_placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::BinaryCache(cache_id),
            name: "https-primary".into(),
            binding_id: https_binding,
            prefix: "p1".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 1,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    db.observe_surface_placement(https_placement.id, "ready", "complete", 1)
        .await
        .unwrap();

    let empty_placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::BinaryCache(cache_id),
            name: "https-empty".into(),
            binding_id: empty_binding,
            prefix: "p2".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    db.observe_surface_placement(empty_placement.id, "ready", "complete", 1)
        .await
        .unwrap();

    // Inventory the object ONLY on `https_placement` (not `empty_placement`).
    let key = "nar/0123456789abcdef.nar.zst";
    let hash = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let object = db
        .create_surface_object(&SetSurfaceObject {
            surface: SurfaceTarget::BinaryCache(cache_id),
            object_key: key.into(),
            content_hash: Some(hash.into()),
            size: Some(100),
            object_kind: "immutable".into(),
            mutable_publication_id: None,
        })
        .await
        .unwrap();
    db.begin_cache_inventory_topology(cache_id, 2, 0, "redir-inv", 1, 100)
        .await
        .unwrap();
    for (placement, present) in [(&https_placement, true), (&empty_placement, false)] {
        if present {
            db.stage_cache_surface_object_identity(
                cache_id,
                2,
                placement.id,
                "redir-inv",
                &object.object_key,
                hash,
                100,
            )
            .await
            .unwrap();
            db.stage_cache_object_presence(
                "redir-inv",
                &CacheObjectPresenceObservation {
                    provider_version: None,
                    cache_id,
                    object_key: object.object_key.clone(),
                    placement_id: placement.id,
                    state: "present".into(),
                    observed_hash: Some(hash.into()),
                    observed_size: Some(100),
                    etag: Some("etag-1".into()),
                    inventory_generation: 2,
                    observed_at: 2,
                },
            )
            .await
            .unwrap();
        }
        db.stage_cache_inventory_manifest(
            cache_id,
            2,
            placement.id,
            "redir-inv",
            &format!("manifest-{}", placement.id),
            if present { 1 } else { 0 },
            3,
        )
        .await
        .unwrap();
    }
    db.publish_cache_inventory_topology(cache_id, 2, "redir-inv", "redir-agg", 0, "redir-pub", 4)
        .await
        .unwrap();

    // Publish an ordered_failover policy selecting `https-primary` explicitly.
    let policy = db
        .create_placement_policy_identity(
            SurfaceTarget::BinaryCache(cache_id),
            "policy:redir-https",
            "redir-https",
            "tok-redir",
        )
        .await
        .unwrap();
    let rev = db
        .begin_placement_policy_revision(
            &policy.id,
            &org.stable_id,
            &PlacementPolicyRevisionSpec {
                kind: "ordered_failover".into(),
                local_boundary_id: None,
                local_boundary_revision: None,
                allow_remote_fallback: None,
                hash_rule: None,
                expected_group_count: 1,
                expected_member_count: 1,
                retry_on: vec!["origin_503".into()],
            },
            policy.resource_version,
            "test",
        )
        .await
        .unwrap();
    let rev = db
        .add_placement_policy_group(&rev.id, rev.build_version, "g1", 0, "ordered", None, None)
        .await
        .unwrap();
    let rev = db
        .add_placement_policy_complete_member(
            &rev.id,
            rev.build_version,
            "g1",
            https_placement.id,
            0,
        )
        .await
        .unwrap();
    let published_policy = db
        .publish_placement_policy_revision(
            &rev.id,
            rev.build_version,
            policy.resource_version,
            "test",
        )
        .await
        .unwrap();

    let make_redirect = |access_policy_kind: &str,
                         placement_id: Option<i64>,
                         policy_rev_id: Option<String>,
                         path: &str| ResolvedRoute {
        route: aos_hub_db::db::InboundRouteRecord {
            id: "route:redir".into(),
            configuration_generation: 1,
            configuration_digest: "c".repeat(64),
            base_path: String::new(),
            surface: SurfaceTarget::BinaryCache(cache_id),
            target_slug: "redir-cache".into(),
            mode: "hub_redirect".into(),
            access_policy_kind: access_policy_kind.into(),
            access_boundary_id: None,
            access_boundary_revision: None,
            external_provider_kind: None,
            external_provider_resource_id: None,
            external_provider_revision: None,
            placement_id,
            placement_policy_revision_id: policy_rev_id,
            serves_git: false,
            serves_cache: true,
            serves_web: false,
            serves_oci: false,
            ready: true,
        },
        surface_path: path.into(),
        audience: DeliveryAudience::NixCache,
        attested: false,
        verified_local_boundary: None,
        scheme: Some("https".into()),
    };

    // 1. Boundary confinement: external_provider and unconfined private_network are refused.
    for policy_kind in ["external_provider", "private_network"] {
        let resp = serve_resolved_delivery(
            Arc::clone(&svc),
            Method::GET,
            HeaderMap::new(),
            make_redirect(policy_kind, Some(https_placement.id), None, key),
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{policy_kind}");
        assert!(resp.headers().get(header::LOCATION).is_none());
    }

    // 2. Presence verification & failover:
    // 2a. Pinned to `empty_placement` where the active object is absent -> fails closed
    // with 503 (never signs an unchecked redirect and never fabricates a false 404 for
    // an authoritatively present surface object).
    let absent_pinned = serve_resolved_delivery(
        Arc::clone(&svc),
        Method::GET,
        HeaderMap::new(),
        make_redirect("public", Some(empty_placement.id), None, key),
        None,
    )
    .await;
    assert_eq!(absent_pinned.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(absent_pinned.headers().get(header::LOCATION).is_none());

    // 2b. Default placement order (`empty_placement` order 0, `https_placement` order 1)
    // skips the absent copy and redirects over HTTPS to the verified present copy.
    let failover_resp = serve_resolved_delivery(
        Arc::clone(&svc),
        Method::GET,
        HeaderMap::new(),
        make_redirect("public", None, None, key),
        None,
    )
    .await;
    assert_eq!(failover_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let failover_loc = failover_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        failover_loc.starts_with("https://storage.example.test:443/cache-bucket/root/p1/"),
        "expected HTTPS redirect to present placement, got {failover_loc}"
    );

    // 2c. Completely absent object returns 404 instead of signing an unchecked copy.
    let absent_resp = serve_resolved_delivery(
        Arc::clone(&svc),
        Method::GET,
        HeaderMap::new(),
        make_redirect(
            "public",
            Some(https_placement.id),
            None,
            "nar/does-not-exist.nar.zst",
        ),
        None,
    )
    .await;
    assert_eq!(absent_resp.status(), StatusCode::NOT_FOUND);
    assert!(absent_resp.headers().get(header::LOCATION).is_none());

    // 4. Preconditions evaluated BEFORE redirecting:
    // 4a. Matching If-None-Match -> 304 Not Modified (no redirect).
    let mut inm_headers = HeaderMap::new();
    inm_headers.insert(
        header::IF_NONE_MATCH,
        HeaderValue::from_str(&format!("\"{hash}\"")).unwrap(),
    );
    let not_modified = serve_resolved_delivery(
        Arc::clone(&svc),
        Method::GET,
        inm_headers,
        make_redirect("public", Some(https_placement.id), None, key),
        None,
    )
    .await;
    assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);
    assert!(not_modified.headers().get(header::LOCATION).is_none());
    assert_eq!(
        not_modified
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok()),
        Some(format!("\"{hash}\"").as_str())
    );

    // 4b. Mismatched If-Match -> 412 Precondition Failed (no redirect).
    let mut im_headers = HeaderMap::new();
    im_headers.insert(header::IF_MATCH, HeaderValue::from_static("\"other-etag\""));
    let precond_failed = serve_resolved_delivery(
        Arc::clone(&svc),
        Method::GET,
        im_headers,
        make_redirect("public", Some(https_placement.id), None, key),
        None,
    )
    .await;
    assert_eq!(precond_failed.status(), StatusCode::PRECONDITION_FAILED);
    assert!(precond_failed.headers().get(header::LOCATION).is_none());

    // 4c. Unsatisfiable Range -> 416 Range Not Satisfiable (no redirect).
    let mut range_headers = HeaderMap::new();
    range_headers.insert(header::RANGE, HeaderValue::from_static("bytes=500-600"));
    let unsatisfiable = serve_resolved_delivery(
        Arc::clone(&svc),
        Method::GET,
        range_headers.clone(),
        make_redirect("public", Some(https_placement.id), None, key),
        None,
    )
    .await;
    assert_eq!(unsatisfiable.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert!(unsatisfiable.headers().get(header::LOCATION).is_none());
    assert_eq!(
        unsatisfiable.headers()[header::CONTENT_RANGE],
        "bytes */100"
    );

    // 4d. Unsatisfiable Range with non-matching If-Range ignores Range and redirects.
    range_headers.insert(header::IF_RANGE, HeaderValue::from_static("\"stale-etag\""));
    let ignored_range = serve_resolved_delivery(
        Arc::clone(&svc),
        Method::GET,
        range_headers,
        make_redirect("public", Some(https_placement.id), None, key),
        None,
    )
    .await;
    assert_eq!(ignored_range.status(), StatusCode::TEMPORARY_REDIRECT);

    // 5. Method scoping (HEAD vs GET) AND placement-policy selection:
    let get_resp = serve_resolved_delivery(
        Arc::clone(&svc),
        Method::GET,
        HeaderMap::new(),
        make_redirect("public", None, Some(published_policy.id.clone()), key),
        None,
    )
    .await;
    assert_eq!(get_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let get_location = get_resp.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(get_location.starts_with("https://storage.example.test:443/"));
    assert_eq!(
        get_resp.headers()[header::CACHE_CONTROL],
        "private, no-store"
    );
    assert_eq!(get_resp.headers()[header::REFERRER_POLICY], "no-referrer");

    let head_resp = serve_resolved_delivery(
        Arc::clone(&svc),
        Method::HEAD,
        HeaderMap::new(),
        make_redirect("public", None, Some(published_policy.id), key),
        None,
    )
    .await;
    assert_eq!(head_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let head_location = head_resp.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(head_location.starts_with("https://storage.example.test:443/"));

    // Extract X-Amz-Date from the HEAD URL and verify the signature matches
    // SigV4 HEAD (not GET!).
    let head_parsed = url::Url::parse(&head_location).unwrap();
    let amz_date = head_parsed
        .query_pairs()
        .find(|(k, _)| k == "X-Amz-Date")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let params = crate::sigv4::PresignParams {
        access_key: "AKIAIOSFODNN7EXAMPLE",
        secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        region: "us-east-1",
        service: "s3",
        scheme: "https",
        host: "storage.example.test:443",
        path: &format!("/cache-bucket/root/p1/{key}"),
        expires_secs: 300,
        amz_date: &amz_date,
    };
    let expected_head = crate::sigv4::presign_head_url(&params).unwrap();
    let expected_get = crate::sigv4::presign_get_url(&params).unwrap();
    assert_eq!(
        head_location, expected_head,
        "HEAD redirect must sign a HEAD SigV4 URL"
    );
    assert_ne!(
        head_location, expected_get,
        "HEAD redirect must never sign a GET SigV4 URL"
    );

    // 6. Inbound cleartext HTTP request on hub_redirect is refused at request time (KER-10).
    let mut http_route = make_redirect("public", Some(https_placement.id), None, key);
    http_route.scheme = Some("http".into());
    let http_resp = serve_resolved_delivery(
        Arc::clone(&svc),
        Method::GET,
        HeaderMap::new(),
        http_route,
        None,
    )
    .await;
    assert_eq!(http_resp.status(), StatusCode::FORBIDDEN);
    assert!(http_resp.headers().get(header::LOCATION).is_none());

    // 7. Duplicate conditional headers are combined/rejected properly (KER-10):
    // 7a. Multiple If-None-Match headers are combined (second header matches -> 304).
    let mut multi_inm = HeaderMap::new();
    multi_inm.append(header::IF_NONE_MATCH, HeaderValue::from_static("\"other\""));
    multi_inm.append(
        header::IF_NONE_MATCH,
        HeaderValue::from_str(&format!("\"{hash}\"")).unwrap(),
    );
    let multi_inm_resp = serve_resolved_delivery(
        Arc::clone(&svc),
        Method::GET,
        multi_inm,
        make_redirect("public", Some(https_placement.id), None, key),
        None,
    )
    .await;
    assert_eq!(multi_inm_resp.status(), StatusCode::NOT_MODIFIED);

    // 7b. Duplicate Range header is rejected with 400 Bad Request.
    let mut dup_range = HeaderMap::new();
    dup_range.append(header::RANGE, HeaderValue::from_static("bytes=0-10"));
    dup_range.append(header::RANGE, HeaderValue::from_static("bytes=20-30"));
    let dup_range_resp = serve_resolved_delivery(
        Arc::clone(&svc),
        Method::GET,
        dup_range,
        make_redirect("public", Some(https_placement.id), None, key),
        None,
    )
    .await;
    assert_eq!(dup_range_resp.status(), StatusCode::BAD_REQUEST);

    // 8. Missing object metadata refuses to mint 307 when preconditions are supplied (KER-10).
    let no_meta_key = "nar/no-meta-precondition.nar.zst";
    db.create_surface_object(&SetSurfaceObject {
        surface: SurfaceTarget::BinaryCache(cache_id),
        object_key: no_meta_key.into(),
        content_hash: None,
        size: None,
        object_kind: "immutable".into(),
        mutable_publication_id: None,
    })
    .await
    .unwrap();
    let mut missing_meta_headers = HeaderMap::new();
    missing_meta_headers.insert(header::IF_MATCH, HeaderValue::from_static("\"any\""));
    let missing_meta_resp = serve_resolved_delivery(
        Arc::clone(&svc),
        Method::GET,
        missing_meta_headers,
        make_redirect("public", Some(https_placement.id), None, no_meta_key),
        None,
    )
    .await;
    assert_eq!(missing_meta_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(missing_meta_resp.headers().get(header::LOCATION).is_none());
}

#[tokio::test]
async fn registry_hub_redirect_never_presigns_unverified_signed_image_path() {
    use aos_hub_db::db::{NewSurfacePlacementSpec, SetSurfaceObject, SurfaceTarget};
    use aos_hub_model::secret_version::BoundSecretVersionResolver;
    use sha2::{Digest as _, Sha256};

    let (mut service, db) = crate::service::cache_upload_tests::delivery_test_service().await;
    let secret_ref = "vault://img-redir/presign/v1";
    let secret_value = b"AKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY:us-east-1";
    let fingerprint = hex::encode(Sha256::digest(secret_value));
    let resolver =
        BoundSecretVersionResolver::new_bytes([(secret_ref.to_owned(), secret_value.to_vec())])
            .unwrap();
    service = service.with_secret_versions(Arc::new(resolver));
    let svc = Arc::new(service);

    let org_id = db.create_org("img-redir", "Img Redir").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "img-reg", "public", &[], false)
        .await
        .unwrap();
    let https_binding = db
        .create_topology_binding(
            Some(org_id),
            "binding:img-redir-https",
            &org.stable_id,
            "img-redir-https",
            "s3",
            None,
            Some("reg-bucket"),
            Some("root"),
            Some("https"),
            Some("dns"),
            Some(b"storage.example.test"),
            Some(443),
            Some("us-east-1"),
            Some("private"),
        )
        .await
        .unwrap();
    let cred = db
        .set_binding_credential_revision(
            https_binding,
            "presign",
            secret_ref,
            0,
            &fingerprint,
            "test",
        )
        .await
        .unwrap();
    db.validate_binding_credential_revision(
        https_binding,
        "presign",
        cred.generation,
        "valid",
        None,
        1,
    )
    .await
    .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id: https_binding,
            prefix: "p1".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    db.observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();

    // Seed a raw unpublished object under `images/sha256/...` without any
    // verified signed release / system image catalog row (NEW-KER-1).
    let unverified_path = format!("images/sha256/{}.qcow2", "a".repeat(64));
    db.create_surface_object(&SetSurfaceObject {
        surface: SurfaceTarget::Registry(registry_id),
        object_key: unverified_path.clone(),
        content_hash: Some(format!("sha256:{}", "a".repeat(64))),
        size: Some(128),
        object_kind: "immutable".into(),
        mutable_publication_id: None,
    })
    .await
    .unwrap();

    let resolved = ResolvedRoute {
        route: aos_hub_db::db::InboundRouteRecord {
            id: "route:img-redir".into(),
            configuration_generation: 1,
            configuration_digest: "d".repeat(64),
            base_path: String::new(),
            surface: SurfaceTarget::Registry(registry_id),
            target_slug: "img-reg".into(),
            mode: "hub_redirect".into(),
            access_policy_kind: "public".into(),
            access_boundary_id: None,
            access_boundary_revision: None,
            external_provider_kind: None,
            external_provider_resource_id: None,
            external_provider_revision: None,
            placement_id: Some(placement.id),
            placement_policy_revision_id: None,
            serves_git: true,
            serves_cache: false,
            serves_web: true,
            serves_oci: false,
            ready: true,
        },
        surface_path: unverified_path,
        audience: DeliveryAudience::Git,
        attested: false,
        verified_local_boundary: None,
        scheme: Some("https".into()),
    };

    let resp = serve_resolved_delivery(
        Arc::clone(&svc),
        Method::GET,
        HeaderMap::new(),
        resolved,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert!(
        resp.headers().get(header::LOCATION).is_none(),
        "Registry hub_redirect must never presign an unverified images/ path"
    );
}

async fn hybrid_layer7_oci_fixture(
    hostname: &str,
) -> (aos_hub_db::db::Database, i64, String, i64, String) {
    use aos_hub_db::db::{
        Database, EndpointHostInput, EndpointRevisionSpec, GrantResource, NewSurfacePlacementSpec,
        SurfaceTarget,
    };

    let db = Database::open_in_memory().await.unwrap();
    let org_id = db.create_org("acme", "Acme").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    db.grant_consumer_scope(
        GrantResource::NetworkPolicy {
            id: "instance:public",
        },
        &org.stable_id,
        "explicit",
        "test",
        "request:hybrid-oci-public-boundary",
    )
    .await
    .unwrap();

    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "binding:hybrid-oci",
            &org.stable_id,
            "hybrid-oci",
            "r2",
            None,
            Some("hybrid-oci"),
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
        .create_managed_registry(org_id, "", "main", "public", &[], false)
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".to_string(),
            binding_id,
            prefix: "acme/main".to_string(),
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
            hostname,
            "plan:hybrid-oci-domain",
        )
        .await
        .unwrap();
    let endpoint_id = "endpoint:hybrid-oci".to_string();
    db.create_endpoint(
        &endpoint_id,
        &org.stable_id,
        Some(org_id),
        "https",
        &EndpointHostInput::Domain(domain.stable_id),
        443,
        "instance:public",
        &EndpointRevisionSpec {
            boundary_revision: 1,
            ingress_kind: "layer7".to_string(),
            listener_configuration: "listener:hybrid-oci".to_string(),
            tls_configuration: r#"{"provider":"external","certificate_ref":"secret:test","require_client_certificate":false}"#.to_string(),
            probe_configuration: r#"{"provider":"native_file","signerSecretRef":"test-probe-key","publicKey":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#.to_string(),
        },
        None,
        "test",
        "request:endpoint-hybrid-oci",
    )
    .await
    .unwrap();

    (db, registry_id, org.stable_id, placement.id, endpoint_id)
}

#[tokio::test]
async fn resolve_hybrid_oci_path_accepts_instance_oci_routes_and_spec_trailing_slashes() {
    use aos_hub_db::db::{
        InstanceOciRouteReservation, InstanceOciRouteSpec, RouteSpec, SurfaceTarget,
    };
    use aos_oci_types::{ManifestReference, RepositoryName, Tag};
    use sha2::{Digest as _, Sha256};

    let authority = "oci.example.test";
    let canonical_url = format!("https://{authority}");
    let (db, registry_id, owner_stable_id, placement_id, endpoint_id) =
        hybrid_layer7_oci_fixture(authority).await;

    let access_policy_json = "{}".to_string();
    let access_policy_digest = hex::encode(Sha256::digest(access_policy_json.as_bytes()));

    // A non-OCI root route on the same endpoint must not shadow an enabled
    // instance OCI route for `/v2` paths.
    let route_reservation = [21_u8; 32];
    db.create_route(
        "route:non-oci-root",
        SurfaceTarget::Registry(registry_id),
        &RouteSpec {
            consumer_scope_key: owner_stable_id,
            endpoint_id: endpoint_id.clone(),
            endpoint_generation: 1,
            endpoint_ingress_kind: "layer7".to_string(),
            base_path: String::new(),
            mode: "hub_proxy".to_string(),
            access_policy_kind: "public".to_string(),
            access_policy_digest: access_policy_digest.clone(),
            access_policy_json: access_policy_json.clone(),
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
            placement_id: Some(placement_id),
            placement_policy_revision_id: None,
            serves_git: true,
            serves_cache: false,
            serves_web: false,
            serves_oci: false,
            enabled: true,
        },
        &canonical_url,
        1,
        &route_reservation,
        &[(1, route_reservation.to_vec())],
        None,
        "test",
    )
    .await
    .unwrap();

    let instance_candidates = vec![(1_i64, route_reservation.to_vec())];
    db.create_instance_oci_route(
        "instance-oci:hybrid",
        &InstanceOciRouteSpec {
            endpoint_id,
            endpoint_generation: 1,
            endpoint_ingress_kind: "layer7".to_string(),
            access_policy_kind: "public".to_string(),
            access_policy_digest,
            access_policy_json,
            default_registry_id: Some(registry_id),
            enabled: true,
        },
        &canonical_url,
        &InstanceOciRouteReservation {
            key_version: 1,
            digest: &instance_candidates[0].1,
            candidates: &instance_candidates,
            bind_existing: true,
        },
    )
    .await
    .unwrap();

    let repo = RepositoryName::parse("acme/main/app").unwrap();

    assert_eq!(
        resolve_hybrid_oci_path(&db, authority, "/v2/").await,
        Ok(Some(crate::oci::OciRequest::Ping))
    );
    assert_eq!(
        resolve_hybrid_oci_path(&db, authority, "/v2/acme/main/app/blobs/uploads/").await,
        Ok(Some(crate::oci::OciRequest::BlobUploadCollection {
            repository: repo.clone(),
        }))
    );
    assert_eq!(
        resolve_hybrid_oci_path(&db, authority, "/v2/acme/main/app/blobs/uploads/upload-1").await,
        Ok(Some(crate::oci::OciRequest::BlobUpload {
            repository: repo.clone(),
            upload_id: "upload-1".to_string(),
        }))
    );
    assert_eq!(
        resolve_hybrid_oci_path(&db, authority, "/v2/acme/main/app/manifests/latest").await,
        Ok(Some(crate::oci::OciRequest::Manifest {
            repository: repo,
            reference: ManifestReference::Tag(Tag::parse("latest").unwrap()),
        }))
    );

    // Non-OCI paths on the same host continue to return `Ok(None)`.
    assert_eq!(
        resolve_hybrid_oci_path(&db, authority, "/HEAD").await,
        Ok(None)
    );

    // Non-spec trailing slashes and non-canonical encodings remain rejected.
    for rejected in [
        "/v2/acme/main/app/manifests/latest/",
        "/other/",
        "/v2/acme/main/app/blobs/uploads//",
        "/v2/acme%2fmain/app/blobs/uploads/",
        "/v2/acme/../main/blobs/uploads/",
        "/v2/blobs/uploads/",
        "/v2/acme/main/app/blobs/uploads",
    ] {
        assert_eq!(
            resolve_hybrid_oci_path(&db, authority, rejected).await,
            Err(()),
            "expected rejection for {rejected}"
        );
    }
}

#[tokio::test]
async fn resolve_hybrid_oci_path_accepts_registry_oci_routes_and_rejects_non_oci_routes() {
    use aos_hub_db::db::{RouteSpec, SurfaceTarget};
    use aos_oci_types::{ManifestReference, RepositoryName, Tag};
    use sha2::{Digest as _, Sha256};

    let authority = "registry.example.test";
    let canonical_url = format!("https://{authority}");
    let (db, registry_id, owner_stable_id, placement_id, endpoint_id) =
        hybrid_layer7_oci_fixture(authority).await;

    let access_policy_json = "{}".to_string();
    let access_policy_digest = hex::encode(Sha256::digest(access_policy_json.as_bytes()));
    let reservation = [22_u8; 32];
    db.create_route(
        "route:registry-oci",
        SurfaceTarget::Registry(registry_id),
        &RouteSpec {
            consumer_scope_key: owner_stable_id.clone(),
            endpoint_id: endpoint_id.clone(),
            endpoint_generation: 1,
            endpoint_ingress_kind: "layer7".to_string(),
            base_path: String::new(),
            mode: "hub_proxy".to_string(),
            access_policy_kind: "public".to_string(),
            access_policy_digest: access_policy_digest.clone(),
            access_policy_json: access_policy_json.clone(),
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
            placement_id: Some(placement_id),
            placement_policy_revision_id: None,
            serves_git: false,
            serves_cache: false,
            serves_web: false,
            serves_oci: true,
            enabled: true,
        },
        &canonical_url,
        1,
        &reservation,
        &[(1, reservation.to_vec())],
        None,
        "test",
    )
    .await
    .unwrap();

    let repo = RepositoryName::parse("acme/main/app").unwrap();
    assert_eq!(
        resolve_hybrid_oci_path(&db, authority, "/v2/").await,
        Ok(Some(crate::oci::OciRequest::Ping))
    );
    assert_eq!(
        resolve_hybrid_oci_path(&db, authority, "/v2/acme/main/app/blobs/uploads/").await,
        Ok(Some(crate::oci::OciRequest::BlobUploadCollection {
            repository: repo.clone(),
        }))
    );
    assert_eq!(
        resolve_hybrid_oci_path(&db, authority, "/v2/acme/main/app/blobs/uploads/upload-2").await,
        Ok(Some(crate::oci::OciRequest::BlobUpload {
            repository: repo.clone(),
            upload_id: "upload-2".to_string(),
        }))
    );
    assert_eq!(
        resolve_hybrid_oci_path(&db, authority, "/v2/acme/main/app/manifests/v1").await,
        Ok(Some(crate::oci::OciRequest::Manifest {
            repository: repo,
            reference: ManifestReference::Tag(Tag::parse("v1").unwrap()),
        }))
    );
    for rejected in ["/v2/acme/main/app/manifests/v1/", "/other/"] {
        assert_eq!(
            resolve_hybrid_oci_path(&db, authority, rejected).await,
            Err(()),
            "expected rejection for {rejected}"
        );
    }

    // Switching the registry route to non-OCI must reject OCI paths again.
    db.update_route(
        "route:registry-oci",
        &RouteSpec {
            consumer_scope_key: owner_stable_id,
            endpoint_id,
            endpoint_generation: 1,
            endpoint_ingress_kind: "layer7".to_string(),
            base_path: String::new(),
            mode: "hub_proxy".to_string(),
            access_policy_kind: "public".to_string(),
            access_policy_digest,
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
            placement_id: Some(placement_id),
            placement_policy_revision_id: None,
            serves_git: true,
            serves_cache: false,
            serves_web: false,
            serves_oci: false,
            enabled: true,
        },
        &canonical_url,
        1,
        "test",
    )
    .await
    .unwrap();
    assert_eq!(
        resolve_hybrid_oci_path(&db, authority, "/v2/acme/main/app/blobs/uploads/").await,
        Err(())
    );
    assert_eq!(
        resolve_hybrid_oci_path(&db, authority, "/v2/acme/main/app/manifests/v1").await,
        Err(())
    );
}
