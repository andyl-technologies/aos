//! Topology regression cases and contract checks.

use super::*;

#[tokio::test]
async fn viewer_operation_reads_expose_only_redacted_provider_failures() {
    let (service, db, _lease, _admin_auth) = injected_service(vec![], vec![]).await;
    let org_id = db
        .create_org("operation-reader", "Operation reader")
        .await
        .unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let viewer_id = db
        .create_user("operation-reader@example.test", None)
        .await
        .unwrap();
    db.grant_membership("user", viewer_id, &org.stable_id, Role::Viewer.as_str())
        .await
        .unwrap();
    let (_, token_secret) = db
        .create_token(
            Principal::user(viewer_id),
            &org.stable_id,
            &[Permission::Read, Permission::PlacementRead],
            None,
            None,
        )
        .await
        .unwrap();
    let viewer_token = db.validate_token(&token_secret).await.unwrap().unwrap();
    let viewer_auth = format!(
        "Bearer {}",
        service.jwt_keys.mint(&viewer_token, 3_600).unwrap()
    );
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            &uuid::Uuid::new_v4().simple().to_string(),
            &org.stable_id,
            "primary",
            "r2",
            None,
            Some("test-bucket"),
            Some("operation-reader/registry"),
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
        .create_managed_registry(org_id, "", "operation-reader", "public", &[], false)
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id,
            prefix: "operation-reader/registry".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    let operation = db
        .create_topology_operation(&aos_hub_db::db::NewTopologyOperation {
            operation_id: "viewer-redacted-provider-failure".into(),
            operation_kind: "scan_placement".into(),
            control_permission: Permission::StorageManage,
            targets: vec![aos_hub_db::db::NewTopologyOperationTarget {
                role: "primary".into(),
                target: aos_hub_db::db::NewTopologyOperationTargetRef::Placement(placement.id),
                generation_key: placement.resource_version,
                configuration_digest: String::new(),
            }],
            detail_json: serde_json::json!({"phase":"failed"}).to_string(),
            progress_total: None,
        })
        .await
        .unwrap();
    let marker = "signed-capability-marker";
    let failure = crate::jobs::redacted_operation_failure(&format!(
        "provider request failed: https://storage.example/object?X-Amz-Signature={marker}"
    ));
    let claimed = db
        .claim_surface_placement_scan_operation(
            &operation.operation_id,
            operation.resource_version,
            "viewer-redaction-claim",
            600,
        )
        .await
        .unwrap()
        .unwrap();
    db.update_topology_operation(
        &claimed.operation_id,
        claimed.resource_version,
        "failed",
        0,
        None,
        &claimed.detail_json,
        Some(&failure),
        claimed.started_at,
        Some(claimed.created_at),
    )
    .await
    .unwrap();

    let response = service
        .get_operation(
            Some(&viewer_auth),
            pb::GetOperationRequest {
                operation_id: operation.operation_id,
            },
        )
        .await
        .unwrap();
    let error = response.operation.unwrap().error;
    assert!(error.starts_with("operation failed; detail redacted; fingerprint="));
    assert!(!error.contains(marker));
    assert!(!error.contains("storage.example"));
}

#[tokio::test]
async fn registry_without_a_canonical_route_has_no_consumer_url() {
    let (service, db, _lease, _auth) = injected_service(vec![], vec![]).await;
    let binding = db
        .ensure_instance_default_binding(
            "deployment_r2",
            None,
            Some(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT),
        )
        .await
        .unwrap();
    let org_id = db.create_org("automatic", "Automatic").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    db.grant_consumer_scope(
        aos_hub_db::db::GrantResource::Binding {
            id: binding.id,
            stable_id: &binding.stable_id,
        },
        &org.stable_id,
        "explicit",
        "test",
        "request:automatic-binding-grant",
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
            name: "primary".into(),
            binding_id: binding.id,
            prefix: "automatic/main".into(),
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
    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();

    assert!(matches!(
        service.registry_consumer_url(&registry).await,
        Err(RpcError::FailedPrecondition(message))
            if message.contains("canonical Git route")
    ));
}

#[tokio::test]
async fn who_am_i_separates_live_grants_from_bearer_authority() {
    let (service, _db, _lease, auth) = injected_service(vec![], vec![]).await;

    let identity = service
        .who_am_i(Some(&auth), pb::WhoAmIRequest {})
        .await
        .unwrap();

    assert_eq!(identity.principal_kind, "user");
    assert_eq!(identity.principal_ref, "writer@example.test");
    assert_eq!(identity.email, "writer@example.test");
    assert_eq!(
        identity.grants,
        vec![pb::IdentityGrant {
            scope: "instance".into(),
            role: "owner".into(),
        }]
    );
    assert_eq!(identity.access_scope, "instance");
    assert_eq!(
        identity.access_permissions,
        vec![
            "registry.configure",
            "publish",
            "tokens.manage",
            "iam.admin",
            "members.manage"
        ]
    );
    assert!(identity.access_expires_at > aos_hub_model::clock::now_unix_secs());
}

#[test]
fn unset_topology_defaults_return_editable_empty_resources() {
    let instance = RpcService::topology_defaults_or_empty("instance", None);
    let organization = RpcService::topology_defaults_or_empty("org:defaults", None);

    assert_eq!(instance.scope_key, "instance");
    assert!(instance.resource_version.is_empty());
    assert!(instance.binding_id.is_empty());
    assert_eq!(organization.scope_key, "org:defaults");
    assert!(organization.resource_version.is_empty());
    assert!(organization.binding_id.is_empty());
}

#[test]
fn streamed_topology_read_does_not_expose_the_placement() {
    let response = RpcService::streamed_surface_response(
        "nar/example.nar",
        StreamedRead {
            body: axum::body::Body::from("data"),
            total: 4,
            range: None,
            strong_etag: None,
            snapshot_lease_id: None,
        },
        true,
    )
    .unwrap();
    assert!(!response.headers().contains_key("x-aos-placement"));
    assert_eq!(
        response.headers()[axum::http::header::CACHE_CONTROL],
        aos_hub_model::keymap::IMMUTABLE_CACHE_CONTROL
    );
    assert!(!response.headers().contains_key(axum::http::header::VARY));
}

#[test]
fn blocker_errors_are_stable_topology_preconditions() {
    let direct = RpcService::placement_route_pin_error(SurfacePlacementBlockers {
        direct_route: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(direct.code(), "failed_precondition");
    assert_eq!(direct.http_status(), 400);
    assert_eq!(direct.message(), "placement is pinned by a direct route");

    let routed = RpcService::placement_route_pin_error(SurfacePlacementBlockers {
        routed_policy: true,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        routed.message(),
        "placement is pinned by a delivery-route placement policy"
    );

    let cases = [
        (
            SurfacePlacementBlockers {
                direct_route: true,
                ..Default::default()
            },
            "placement is referenced by a direct route",
        ),
        (
            SurfacePlacementBlockers {
                policy_member: true,
                ..Default::default()
            },
            "placement is referenced by a placement policy",
        ),
        (
            SurfacePlacementBlockers {
                object_presence: true,
                ..Default::default()
            },
            "placement has object-presence inventory",
        ),
        (
            SurfacePlacementBlockers {
                publication: true,
                ..Default::default()
            },
            "placement has registry-publication state",
        ),
        (
            SurfacePlacementBlockers {
                active_publication: true,
                ..Default::default()
            },
            "placement has active registry-publication state",
        ),
        (
            SurfacePlacementBlockers {
                deletion_job: true,
                ..Default::default()
            },
            "placement has object-deletion jobs",
        ),
        (
            SurfacePlacementBlockers {
                topology_operation: true,
                ..Default::default()
            },
            "placement has topology operations",
        ),
    ];
    for (blockers, expected) in cases {
        let error = RpcService::placement_delete_blocker_error(blockers, false).unwrap();
        assert_eq!(error.code(), "failed_precondition");
        assert_eq!(error.message(), expected);
        assert!(!error.message().contains("FOREIGN KEY"));
    }

    assert!(
        RpcService::placement_delete_blocker_error(
            SurfacePlacementBlockers {
                object_presence: true,
                publication: true,
                ..Default::default()
            },
            true,
        )
        .is_none()
    );
    assert_eq!(
        RpcService::placement_delete_blocker_error(
            SurfacePlacementBlockers {
                active_publication: true,
                ..Default::default()
            },
            true,
        )
        .unwrap()
        .message(),
        "placement has active registry-publication state"
    );
}

#[tokio::test]
async fn hybrid_private_registry_grant_disables_shared_caching() {
    use crate::service::ReadAuthorization;
    use crate::service::RegistryServeOutcome;
    use aos_hub_db::hybrid_ingress::HYBRID_DELIVERY_HEADER;
    use aos_hub_db::hybrid_ingress::HybridDeliveryTarget;
    use aos_hub_model::delivery_http::DeliveryMethod;

    let bytes = b"registry object bytes".to_vec();
    let (service, db, _lease, _auth) = injected_service(
        vec![FetchBehavior::Evidence {
            bytes: bytes.clone(),
            strong_etag: "\"registry-version\"".into(),
        }],
        vec![],
    )
    .await;
    let service = service.with_hybrid_delivery();
    let binding = db
        .ensure_instance_default_binding(
            "deployment_r2",
            None,
            Some(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT),
        )
        .await
        .unwrap();
    let org_id = db.create_org("hybrid-serve", "Hybrid serve").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    db.grant_consumer_scope(
        aos_hub_db::db::GrantResource::Binding {
            id: binding.id,
            stable_id: &binding.stable_id,
        },
        &org.stable_id,
        "explicit",
        "test",
        "request:hybrid-serve-binding-grant",
    )
    .await
    .unwrap();
    let registry_id = db
        .create_managed_registry(org_id, "", "main", "private", &[], false)
        .await
        .unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(registry_id),
            name: "primary".into(),
            binding_id: binding.id,
            prefix: "hybrid-serve/main".into(),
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
    db.set_registry_mirror(
        registry_id,
        "https://example.org/source",
        "refs/heads/*",
        "",
        "pull_through",
        "allow_unsigned",
        0,
        None,
    )
    .await
    .unwrap();

    let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();
    let path = format!("objects/aa/{}", "0".repeat(62));
    assert!(
        service
            .registry_serve(
                ReadAuthorization::AuthorizationHeader(None),
                &registry,
                &path,
                image_http_request(DeliveryMethod::Get, None),
            )
            .await
            .is_err()
    );
    let response = service
        .registry_serve(
            ReadAuthorization::PreauthorizedSession,
            &registry,
            &path,
            image_http_request(DeliveryMethod::Get, None),
        )
        .await
        .unwrap();
    let RegistryServeOutcome::Response(response) = response else {
        panic!("hybrid registry object should produce a delivery grant");
    };
    let encoded = response.headers()[HYBRID_DELIVERY_HEADER].to_str().unwrap();
    let target: HybridDeliveryTarget = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(target.object_key, format!("hybrid-serve/main/{path}"));
    assert_eq!(target.object_size, bytes.len() as u64);
    assert_eq!(target.object_etag, "\"registry-version\"");
    assert_eq!(target.cache_control, "private, no-store");
    assert!(
        axum::body::to_bytes(response.into_body(), 1)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn private_cache_info_disables_shared_caching() {
    use crate::service::ReadAuthorization;

    let (service, db, _lease, _auth) = injected_service(vec![], vec![]).await;
    let org_id = db.create_org("private-info", "Private info").await.unwrap();
    let cache_id = db
        .create_binary_cache(
            Some(org_id),
            "private-info/cache",
            "Private cache",
            "private",
            40,
            "zstd",
            true,
        )
        .await
        .unwrap();
    let cache = db.binary_cache_by_id(cache_id).await.unwrap().unwrap();

    assert!(
        service
            .cache_serve(
                ReadAuthorization::AuthorizationHeader(None),
                &cache,
                "nix-cache-info",
                None,
            )
            .await
            .is_err()
    );
    let response = service
        .cache_serve(
            ReadAuthorization::PreauthorizedSession,
            &cache,
            "nix-cache-info",
            None,
        )
        .await
        .unwrap()
        .unwrap();

    assert_eq!(
        response.headers()[axum::http::header::CACHE_CONTROL],
        "private, no-store"
    );
    assert_eq!(
        response.headers()[axum::http::header::VARY],
        "Authorization, Cookie"
    );
}

#[test]
fn private_surface_response_disables_shared_caching() {
    let response = RpcService::streamed_surface_response(
        "nar/example.nar",
        StreamedRead {
            body: axum::body::Body::from("data"),
            total: 4,
            range: None,
            strong_etag: None,
            snapshot_lease_id: None,
        },
        false,
    )
    .unwrap();
    let response = RpcService::private_delivery_response(response);

    assert_eq!(
        response.headers()[axum::http::header::CACHE_CONTROL],
        "private, no-store"
    );
    assert_eq!(
        response.headers()[axum::http::header::VARY],
        "Authorization, Cookie"
    );
}

#[tokio::test]
async fn denied_route_apply_does_not_strand_plan_and_in_flight_reservation_conflicts() {
    let (service, db, _lease, _root_auth) = injected_service(vec![], vec![]).await;
    let org_id = db.create_org("route-authz", "Route Authz").await.unwrap();
    let org = db.org_by_id(org_id).await.unwrap().unwrap();
    let user_id = db
        .create_user("route-admin@example.test", Some("Route Admin"))
        .await
        .unwrap();
    db.grant_membership("user", user_id, &org.stable_id, Role::Admin.as_str())
        .await
        .unwrap();
    let token_authority = crate::service::authentication::provisioned_test_auth(
        &db,
        Principal::user(user_id),
        Scope::parse(&org.stable_id),
        &[Permission::Read, Permission::RouteManage],
    )
    .await;
    let admin_jwt = service.jwt_keys.mint(&token_authority, 3600).unwrap();
    let admin_auth = format!("Bearer {admin_jwt}");

    db.grant_consumer_scope(
        aos_hub_db::db::GrantResource::NetworkPolicy {
            id: "instance:public",
        },
        &org.stable_id,
        "explicit",
        "test",
        "req:route-authz-pub",
    )
    .await
    .unwrap();
    let binding_id = db
        .create_topology_binding(
            Some(org_id),
            "binding:route-authz",
            &org.stable_id,
            "route-authz",
            "r2",
            None,
            Some("route-authz"),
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
    let reg_id = db
        .create_managed_registry(org_id, "", "os", "public", &[], false)
        .await
        .unwrap();
    let reg = db.registry_by_id(reg_id).await.unwrap().unwrap();
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface: SurfaceTarget::Registry(reg_id),
            name: "primary".into(),
            binding_id,
            prefix: "os".into(),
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
            "route-authz.example.test",
            "plan:dom-authz",
        )
        .await
        .unwrap();
    let ep_spec = aos_hub_db::db::EndpointRevisionSpec {
        boundary_revision: 1,
        ingress_kind: "hub".into(),
        listener_configuration: "listener:route-authz".into(),
        tls_configuration: "{\"provider\":\"external\",\"certificate_ref\":\"secret:test\",\"require_client_certificate\":false}".into(),
        probe_configuration: "{\"provider\":\"native_file\",\"signerSecretRef\":\"test-probe-key\",\"publicKey\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}".into(),
    };
    db.create_endpoint(
        "endpoint:route-authz",
        &org.stable_id,
        Some(org_id),
        "https",
        &aos_hub_db::db::EndpointHostInput::Domain(domain.stable_id),
        443,
        "instance:public",
        &ep_spec,
        None,
        "test",
        "req:ep-authz",
    )
    .await
    .unwrap();
    let access_policy_json = "{}".to_owned();
    let route_spec = aos_hub_db::db::RouteSpec {
        consumer_scope_key: org.stable_id.clone(),
        endpoint_id: "endpoint:route-authz".into(),
        endpoint_generation: 1,
        endpoint_ingress_kind: "hub".into(),
        base_path: "/os".into(),
        mode: "hub_proxy".into(),
        access_policy_kind: "public".into(),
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
        serves_git: true,
        serves_cache: true,
        serves_web: false,
        serves_oci: false,
        enabled: true,
    };
    let digest = [9_u8; 32];
    let route = db
        .create_route(
            "route:authz-disable",
            SurfaceTarget::Registry(reg_id),
            &route_spec,
            "https://route-authz.example.test/os",
            1,
            &digest,
            &[(1, digest.to_vec())],
            None,
            "test",
        )
        .await
        .unwrap();

    // Plan disabling the route while the user holds Admin (RouteManage).
    let planned = service
        .plan_disable_route(
            Some(&admin_auth),
            pb::PlanDeleteTopologyResourceRequest {
                stable_id: route.id.clone(),
                expected_resource_version: Some(route.resource_version.to_string()),
                idempotency_key: "plan-disable-1".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .plan
        .unwrap();

    // Demote the user to Viewer (lacks RouteManage) before apply.
    db.grant_membership("user", user_id, &org.stable_id, Role::Viewer.as_str())
        .await
        .unwrap();
    let denied = service
        .disable_route(
            Some(&admin_auth),
            pb::ApplyDeleteTopologyResourceRequest {
                plan_id: planned.plan_id.clone(),
                confirmation_hash: planned.confirmation_hash.clone(),
                idempotency_key: "apply-disable-1".into(),
            },
        )
        .await;
    assert!(
        matches!(
            denied,
            Err(RpcError::PermissionDenied(_) | RpcError::NotFound(_))
        ),
        "expected authorization denial (or cloaked NotFound), got: {denied:?}"
    );

    // Permission denial must happen BEFORE reserving the plan, so it is not stranded.
    let plan_after_denial = db.topology_plan(&planned.plan_id).await.unwrap().unwrap();
    assert!(plan_after_denial.apply_idempotency_key.is_none());
    assert!(plan_after_denial.applied_at.is_none());

    // Restore Admin permission and simulate an in-flight reservation by another worker.
    db.grant_membership("user", user_id, &org.stable_id, Role::Admin.as_str())
        .await
        .unwrap();
    db.begin_topology_plan_apply(&planned.plan_id, "apply-disable-1")
        .await
        .unwrap();
    let in_flight = service
        .disable_route(
            Some(&admin_auth),
            pb::ApplyDeleteTopologyResourceRequest {
                plan_id: planned.plan_id.clone(),
                confirmation_hash: planned.confirmation_hash.clone(),
                idempotency_key: "apply-disable-1".into(),
            },
        )
        .await;
    assert!(matches!(in_flight, Err(RpcError::FailedPrecondition(_))));

    // Clear the simulated in-flight lock so the authorized retry can succeed and replay.
    db.fixture_backend()
        .execute(
            "UPDATE topology_plans SET apply_idempotency_key = NULL WHERE plan_id = ?1",
            &[aos_hub_db::value::Value::Text(planned.plan_id.clone())],
        )
        .await
        .unwrap();
    let applied = service
        .disable_route(
            Some(&admin_auth),
            pb::ApplyDeleteTopologyResourceRequest {
                plan_id: planned.plan_id.clone(),
                confirmation_hash: planned.confirmation_hash.clone(),
                idempotency_key: "apply-disable-1".into(),
            },
        )
        .await
        .unwrap();
    assert!(
        !applied
            .route
            .as_ref()
            .unwrap()
            .spec
            .as_ref()
            .unwrap()
            .enabled
    );

    // Terminal replay with the same idempotency_key returns the recorded outcome.
    let replayed = service
        .disable_route(
            Some(&admin_auth),
            pb::ApplyDeleteTopologyResourceRequest {
                plan_id: planned.plan_id,
                confirmation_hash: planned.confirmation_hash,
                idempotency_key: "apply-disable-1".into(),
            },
        )
        .await
        .unwrap();
    assert_eq!(replayed, applied);
    let _ = reg;
}
