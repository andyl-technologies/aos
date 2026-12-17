//! Pre-body OCI admission tests for instance-owned and registry-bound OCI routes.

use super::*;
use aos_hub_db::db::{
    EndpointHostInput, EndpointRevisionSpec, GrantResource, InstanceOciRouteReservation,
    InstanceOciRouteSpec, NewSurfacePlacementSpec, RouteSpec, SurfaceTarget,
};
use sha2::{Digest as _, Sha256};

const CONTROL_URL: &str = "https://guard.example.test";
const TEST_AUTHORITY: &str = "oci.example.test";

enum OciRouteKind {
    Instance,
    Registry,
}

async fn db_with_oci_route(kind: OciRouteKind, enabled: bool) -> Arc<Database> {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let org_id = db.create_org("org", "Org").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    db.grant_consumer_scope(
        GrantResource::NetworkPolicy {
            id: "instance:public",
        },
        &org.stable_id,
        "explicit",
        "test",
        "hybrid-oci-admission-boundary",
    )
    .await
    .unwrap();

    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "binding:hybrid-oci-admission",
            &org.stable_id,
            "hybrid-oci-admission",
            "r2",
            None,
            Some("hybrid-oci-admission"),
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
        .create_managed_registry(org_id, "", "reg", "public", &[], false)
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id,
            prefix: "org/reg".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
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
            TEST_AUTHORITY,
            "plan:hybrid-oci-admission-domain",
        )
        .await
        .unwrap();
    let endpoint_id = "endpoint:hybrid-oci-admission";
    db.create_endpoint(
        endpoint_id,
        &org.stable_id,
        Some(org_id),
        "https",
        &EndpointHostInput::Domain(domain.stable_id),
        443,
        "instance:public",
        &EndpointRevisionSpec {
            boundary_revision: 1,
            ingress_kind: "layer7".into(),
            listener_configuration: "listener:hybrid-oci-admission".into(),
            tls_configuration: r#"{"provider":"external","certificate_ref":"secret:test","require_client_certificate":false}"#.into(),
            probe_configuration: r#"{"provider":"native_file","signerSecretRef":"test-probe-key","publicKey":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#.into(),
        },
        None,
        "test",
        "hybrid-oci-admission-endpoint",
    )
    .await
    .unwrap();

    let policy_json = "{}".to_string();
    let policy_digest = hex::encode(Sha256::digest(policy_json.as_bytes()));
    let canonical_url = format!("https://{TEST_AUTHORITY}");
    let reservation = [42_u8; 32];
    let candidates = vec![(1_i64, reservation.to_vec())];

    match kind {
        OciRouteKind::Instance => {
            db.create_instance_oci_route(
                "instance-oci:hybrid-admission",
                &InstanceOciRouteSpec {
                    endpoint_id: endpoint_id.into(),
                    endpoint_generation: 1,
                    endpoint_ingress_kind: "layer7".into(),
                    access_policy_kind: "public".into(),
                    access_policy_digest: policy_digest,
                    access_policy_json: policy_json,
                    default_registry_id: Some(registry_id),
                    enabled,
                },
                &canonical_url,
                &InstanceOciRouteReservation {
                    key_version: 1,
                    digest: &candidates[0].1,
                    candidates: &candidates,
                    bind_existing: false,
                },
            )
            .await
            .unwrap();
        }
        OciRouteKind::Registry => {
            db.create_route(
                "route:hybrid-admission",
                SurfaceTarget::Registry(registry_id),
                &RouteSpec {
                    consumer_scope_key: org.stable_id,
                    endpoint_id: endpoint_id.into(),
                    endpoint_generation: 1,
                    endpoint_ingress_kind: "layer7".into(),
                    base_path: String::new(),
                    mode: "hub_proxy".into(),
                    access_policy_kind: "public".into(),
                    access_policy_digest: policy_digest,
                    access_policy_json: policy_json,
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
                    enabled,
                },
                &canonical_url,
                1,
                &reservation,
                &candidates,
                None,
                "test",
            )
            .await
            .unwrap();
        }
    }

    db
}

async fn check_limit(
    db: &Database,
    method: Method,
    uri: &str,
    phase: Option<&str>,
    body: &[u8],
) -> Result<usize, StatusCode> {
    let mut signed = assertion(method.clone(), uri, phase, body);
    signed.authority = TEST_AUTHORITY.into();

    let mut headers = HeaderMap::new();
    if let Some(phase) = phase {
        headers.insert(HYBRID_UPLOAD_PHASE_HEADER, phase.parse().unwrap());
    }
    let parsed_uri: Uri = uri.parse().unwrap();

    body_limit(
        Some(db),
        CONTROL_URL,
        &signed,
        &method,
        &parsed_uri,
        &headers,
    )
    .await
}

async fn assert_oci_push_admission_contract(db: &Database) {
    let digest = format!("sha256:{}", "a".repeat(64));
    let manifest_complete_uri = "/v2/org/reg/repo/manifests/latest?aos_hybrid_manifest_upload=0123456789abcdef0123456789abcdef";

    // Start upload with OCI-spec trailing slash.
    assert_eq!(
        check_limit(
            db,
            Method::POST,
            "/v2/org/reg/repo/blobs/uploads/",
            None,
            &[]
        )
        .await,
        Ok(0)
    );

    // Chunked upload phases.
    assert_eq!(
        check_limit(
            db,
            Method::PATCH,
            "/v2/org/reg/repo/blobs/uploads/upload-1",
            Some("preflight"),
            &[],
        )
        .await,
        Ok(0)
    );
    assert_eq!(
        check_limit(
            db,
            Method::PATCH,
            "/v2/org/reg/repo/blobs/uploads/upload-1",
            Some("complete"),
            b"{\"parts\":[]}",
        )
        .await,
        Ok(16 * 1024)
    );
    assert_eq!(
        check_limit(
            db,
            Method::PATCH,
            &format!("/v2/org/reg/repo/blobs/uploads/upload-1?digest={digest}"),
            Some(aos_hub_db::hybrid_ingress::HYBRID_OCI_FINAL_AUTHORIZATION_PHASE),
            &[],
        )
        .await,
        Ok(0)
    );

    // Finalize blob upload.
    assert_eq!(
        check_limit(
            db,
            Method::PUT,
            &format!("/v2/org/reg/repo/blobs/uploads/upload-1?digest={digest}"),
            None,
            &[],
        )
        .await,
        Ok(0)
    );

    // Manifest upload phases.
    assert_eq!(
        check_limit(
            db,
            Method::PUT,
            "/v2/org/reg/repo/manifests/latest",
            Some("authorize"),
            &[],
        )
        .await,
        Ok(0)
    );
    assert_eq!(
        check_limit(
            db,
            Method::PUT,
            "/v2/org/reg/repo/manifests/latest",
            Some("preflight"),
            b"{\"digest\":\"sha256:00\"}",
        )
        .await,
        Ok(2048)
    );
    assert_eq!(
        check_limit(
            db,
            Method::PUT,
            manifest_complete_uri,
            Some("complete"),
            b"{}",
        )
        .await,
        Ok(MANIFEST_CONTROL_BYTES)
    );

    // Non-OCI trailing slashes remain rejected.
    for (method, uri, phase) in [
        (
            Method::PUT,
            "/v2/org/reg/repo/manifests/latest/",
            Some("authorize"),
        ),
        (Method::POST, "/other/", None),
        (
            Method::PATCH,
            "/v2/org/reg/repo/blobs/uploads/upload-1/",
            Some("complete"),
        ),
    ] {
        assert_eq!(
            check_limit(db, method, uri, phase, &[]).await,
            Err(StatusCode::BAD_REQUEST),
            "expected BAD_REQUEST for {uri}"
        );
    }
}

#[tokio::test]
async fn body_limit_admits_oci_push_flow_on_instance_oci_route() {
    let db = db_with_oci_route(OciRouteKind::Instance, true).await;
    assert_oci_push_admission_contract(&db).await;
}

#[tokio::test]
async fn body_limit_admits_oci_push_flow_on_registry_oci_route() {
    let db = db_with_oci_route(OciRouteKind::Registry, true).await;
    assert_oci_push_admission_contract(&db).await;
}

#[tokio::test]
async fn disabled_instance_oci_route_does_not_admit_hybrid_oci_writes() {
    let db = db_with_oci_route(OciRouteKind::Instance, false).await;

    for (method, uri, phase) in [
        (
            Method::PATCH,
            "/v2/org/reg/repo/blobs/uploads/upload-1",
            Some("preflight"),
        ),
        (
            Method::PUT,
            "/v2/org/reg/repo/manifests/latest",
            Some("authorize"),
        ),
    ] {
        assert_eq!(
            check_limit(&db, method, uri, phase, &[]).await,
            Err(StatusCode::BAD_REQUEST),
            "disabled instance OCI route must reject {uri}"
        );
    }
}
