//! Actual core handler/SQLite allocation and signed owner-pin regressions.

use super::*;
use crate::oci::parse_start_query;
use aos_hub_db::db::GrantResource;
use aos_hub_db::db::NewSurfacePlacementSpec;
use aos_hub_db::db::SurfaceTarget;
use aos_hub_model::auth::jwt::OciRepositoryGrant;
use aos_hub_model::auth::jwt::OciTokenGrant;
use aos_oci_types::{RepositoryName, Sha256Digest};
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};

macro_rules! sql_values {
    ($($value:expr),* $(,)?) => {
        vec![$(aos_hub_db::value::ToValue::to_value(&$value)),*]
    };
}

struct Fixture {
    service: Arc<RpcService>,
    registry: aos_hub_db::db::RegistryRecord,
    repository: aos_hub_db::db::OciRepositoryRecord,
    auth: aos_hub_db::db::TokenAuth,
}

async fn fixture() -> Fixture {
    fixture_with_mode(true, aos_hub_db::hybrid_upload::HybridUploadMode::Direct).await
}

async fn fixture_with_mode(
    hybrid_delivery: bool,
    mode: aos_hub_db::hybrid_upload::HybridUploadMode,
) -> Fixture {
    fixture_with_mode_and_surface(hybrid_delivery, mode, None).await
}

async fn fixture_with_mode_and_surface(
    hybrid_delivery: bool,
    mode: aos_hub_db::hybrid_upload::HybridUploadMode,
    surface: Option<Arc<dyn crate::fetch::SurfaceProvider>>,
) -> Fixture {
    let (mut service, db) = cache_upload_tests::delivery_test_service().await;
    if let Some(surface) = surface {
        service.surface = surface;
    }
    let service = if hybrid_delivery {
        service.with_hybrid_delivery()
    } else {
        service
    }
    .with_deployment_id(Some("deployment-one".into()))
    .unwrap()
    .with_hybrid_upload_mode(mode);
    let user = db
        .user_by_email("writer@example.test")
        .await
        .unwrap()
        .unwrap();
    db.grant_membership("user", user, "instance", "owner")
        .await
        .unwrap();
    let (_, secret) = db
        .create_token(
            Principal::user(user),
            "instance",
            &[Permission::Publish],
            None,
            None,
        )
        .await
        .unwrap();
    let auth = db.validate_token(&secret).await.unwrap().unwrap();
    let org = db
        .create_org("allocation-handler", "Allocation")
        .await
        .unwrap();
    let registry = db
        .create_managed_registry(org, "", "images", "private", &[], false)
        .await
        .unwrap();
    let repository = db
        .ensure_oci_repository(
            registry,
            &RepositoryName::parse("team/image").unwrap(),
            clock::now_unix_secs(),
        )
        .await
        .unwrap();
    let registry = db.registry_by_id(registry).await.unwrap().unwrap();

    // The outer Distribution route selects its writer before allocation.
    // Establish the same reconciled deployment-owned topology as a live Hub.
    let binding = db
        .ensure_instance_default_binding(
            "deployment_r2",
            None,
            Some(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT),
        )
        .await
        .unwrap();
    db.grant_consumer_scope(
        GrantResource::Binding {
            id: binding.id,
            stable_id: &binding.stable_id,
        },
        &registry.owner_scope_key,
        "instance_default",
        "system:test",
        "request:allocation-handler-binding-grant",
    )
    .await
    .unwrap();
    let surface = SurfaceTarget::Registry(registry.id);
    let placement = db
        .create_surface_placement(&NewSurfacePlacementSpec {
            surface,
            name: "primary".into(),
            binding_id: binding.id,
            prefix: "allocation-handler/images".into(),
            kind: "complete".into(),
            desired_state: "active".into(),
            hash_range: None,
            desired_read_enabled: true,
            read_order: 0,
            requires_conditional_writes: false,
        })
        .await
        .unwrap();
    let placement = db
        .observe_surface_placement(placement.id, "ready", "complete", 1)
        .await
        .unwrap();
    let revision = db
        .binding_write_state(binding.id)
        .await
        .unwrap()
        .unwrap()
        .current_write_revision
        .unwrap();
    db.bind_surface_placement_write_capability(placement.id, revision)
        .await
        .unwrap();
    db.create_surface_write_authority(
        surface,
        "allocation-handler-writer",
        placement.id,
        placement.resource_version,
        placement.write_spec_version,
        revision,
    )
    .await
    .unwrap();

    assert_eq!(
        service.effective_surface_writer(surface).await.unwrap().id,
        placement.id
    );

    Fixture {
        service: Arc::new(service),
        registry,
        repository,
        auth,
    }
}

fn headers(fixture: &Fixture, pins: bool) -> HeaderMap {
    headers_for(fixture, pins, &fixture.repository.name)
}

fn headers_for(fixture: &Fixture, pins: bool, repository: &RepositoryName) -> HeaderMap {
    let grant = OciTokenGrant {
        subject: format!("token:{}", fixture.auth.token_id),
        owner_kind: pins.then(|| fixture.auth.owner.kind.as_str().to_owned()),
        owner_incarnation: if pins {
            fixture.auth.owner_incarnation.clone()
        } else {
            None
        },
        authority: "registry.example.test".into(),
        registry_stable_id: fixture.registry.stable_id.clone(),
        grants: vec![OciRepositoryGrant {
            repository: repository.clone(),
            actions: vec!["push".into()],
        }],
    };
    let bearer = fixture.service.jwt_keys.mint_oci(&grant, 300).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {bearer}")).unwrap(),
    );
    headers
}

fn query(operation: char) -> String {
    format!(
        "digest={}&size=16&aos_operation_id={}",
        Sha256Digest::digest(b"immutable source"),
        operation.to_string().repeat(64),
    )
}

fn panic_body() -> Body {
    Body::from_stream(futures_util::stream::poll_fn(
        |_| -> std::task::Poll<Option<Result<axum::body::Bytes, std::io::Error>>> {
            panic!("invalid direct metadata request polled its body")
        },
    ))
}

#[tokio::test]
async fn exact_metadata_allocation_reply_loss_and_rotation_return_original_upload() {
    let mut fixture = fixture().await;
    let original_headers = headers(&fixture, true);
    let original_query = query('1');
    let response = fixture
        .service
        .begin_direct_blob_upload(
            &fixture.registry,
            &fixture.repository,
            "registry.example.test",
            &original_headers,
            parse_start_query(&original_query).unwrap(),
            Body::empty(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let original_id = response
        .headers()
        .get("docker-upload-uuid")
        .unwrap()
        .clone();
    drop(response);

    let (_, secret) = fixture
        .service
        .db
        .rotate_token(&fixture.auth.token_id)
        .await
        .unwrap()
        .unwrap();
    fixture.auth = fixture
        .service
        .db
        .validate_token(&secret)
        .await
        .unwrap()
        .unwrap();
    let replay = fixture
        .service
        .begin_direct_blob_upload(
            &fixture.registry,
            &fixture.repository,
            "registry.example.test",
            &headers(&fixture, true),
            parse_start_query(&original_query).unwrap(),
            Body::empty(),
        )
        .await;
    assert_eq!(replay.status(), StatusCode::ACCEPTED);
    assert_eq!(
        replay.headers().get("docker-upload-uuid"),
        Some(&original_id)
    );
    let location = replay
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(location.starts_with("/v2/team/image/blobs/uploads/"));
}

#[tokio::test]
async fn legacy_oci_grant_without_original_owner_pin_refuses_before_body() {
    let fixture = fixture().await;
    let response = fixture
        .service
        .begin_direct_blob_upload(
            &fixture.registry,
            &fixture.repository,
            "registry.example.test",
            &headers(&fixture, false),
            parse_start_query(&query('2')).unwrap(),
            panic_body(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn changed_owner_pin_and_kind_cannot_reuse_original_signed_oci_subject() {
    let fixture = fixture().await;
    let original_headers = headers(&fixture, true);
    let human = fixture
        .service
        .db
        .create_user("replacement@example.test", None)
        .await
        .unwrap();
    let org = fixture
        .service
        .db
        .create_org("replacement", "Replacement")
        .await
        .unwrap();
    let account = fixture
        .service
        .db
        .create_service_account(org, "replacement")
        .await
        .unwrap();

    for replacement in [Principal::user(human), Principal::service_account(account)] {
        fixture
            .service
            .db
            .grant_membership(
                replacement.kind.as_str(),
                replacement.id,
                "instance",
                "owner",
            )
            .await
            .unwrap();
        let incarnation = fixture
            .service
            .db
            .principal_incarnation(replacement)
            .await
            .unwrap()
            .unwrap();
        fixture.service.db.fixture_backend().execute(
            "UPDATE tokens SET owner_kind = ?2, owner_id = ?3, owner_incarnation = ?4 WHERE id = ?1",
            &sql_values![fixture.auth.token_id, replacement.kind.as_str(), replacement.id, incarnation],
        ).await.unwrap();

        // The reused token row genuinely authenticates its replacement owner.
        // The original signed OCI grant must still refuse that new authority.
        let current = fixture
            .service
            .db
            .current_token_authority(&fixture.auth.token_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.owner, replacement);
        assert!(current.permissions.contains(&Permission::Publish));
        let response = fixture
            .service
            .begin_direct_blob_upload(
                &fixture.registry,
                &fixture.repository,
                "registry.example.test",
                &original_headers,
                parse_start_query(&query('3')).unwrap(),
                panic_body(),
            )
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn wrong_actual_authority_and_missing_operation_refuse_before_body() {
    let fixture = fixture().await;
    let response = fixture
        .service
        .begin_direct_blob_upload(
            &fixture.registry,
            &fixture.repository,
            "another-registry.example.test",
            &headers(&fixture, true),
            parse_start_query(&query('4')).unwrap(),
            panic_body(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let query = format!(
        "digest={}&size=16",
        Sha256Digest::digest(b"immutable source")
    );
    let response = fixture
        .service
        .begin_direct_blob_upload(
            &fixture.registry,
            &fixture.repository,
            "registry.example.test",
            &headers(&fixture, true),
            parse_start_query(&query).unwrap(),
            panic_body(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[test]
fn operation_query_is_singleton_canonical_and_covered_by_original_uri() {
    assert!(parse_start_query(&query('a')).is_ok());
    for invalid in [
        format!("{}&aos_operation_id={}", query('a'), "a".repeat(64)),
        query('A'),
        query('a').replace("aos_operation_id=", "%61os_operation_id="),
        query('a').replace("size=16", "size=016"),
        query('a').replace("aos_operation_id=a", "aos_operation_id=%61"),
    ] {
        assert!(parse_start_query(&invalid).is_err());
    }
}

fn initial_route(fixture: &Fixture, repository: &RepositoryName) -> crate::oci::ResolvedOciRoute {
    initial_route_with_prefix(fixture, repository, None)
}

fn initial_route_with_prefix(
    fixture: &Fixture,
    repository: &RepositoryName,
    prefix: Option<&str>,
) -> crate::oci::ResolvedOciRoute {
    crate::oci::ResolvedOciRoute {
        registry_id: Some(fixture.registry.id),
        authority: "registry.example.test".into(),
        scheme: "https".into(),
        access_policy_kind: "hub_auth".into(),
        repository_prefix: prefix.map(str::to_owned),
        request: crate::oci::OciRequest::BlobUploadCollection {
            repository: repository.clone(),
        },
    }
}

fn headers_for_grants(fixture: &Fixture, grants: Vec<OciRepositoryGrant>) -> HeaderMap {
    let grant = OciTokenGrant {
        subject: format!("token:{}", fixture.auth.token_id),
        owner_kind: Some(fixture.auth.owner.kind.as_str().to_owned()),
        owner_incarnation: fixture.auth.owner_incarnation.clone(),
        authority: "registry.example.test".into(),
        registry_stable_id: fixture.registry.stable_id.clone(),
        grants,
    };
    let bearer = fixture.service.jwt_keys.mint_oci(&grant, 300).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {bearer}")).unwrap(),
    );
    headers
}

async fn seed_repository_blob(
    fixture: &Fixture,
    repository_name: &RepositoryName,
    bytes: &[u8],
) -> Sha256Digest {
    let current = clock::now_unix_secs();
    let digest = Sha256Digest::digest(bytes);
    let repository = fixture
        .service
        .db
        .ensure_oci_repository(fixture.registry.id, repository_name, current)
        .await
        .unwrap();
    let placement = fixture
        .service
        .effective_surface_writer(SurfaceTarget::Registry(fixture.registry.id))
        .await
        .unwrap();
    let revision = fixture
        .service
        .db
        .placement_publication_write_revision(placement.id)
        .await
        .unwrap()
        .unwrap();
    let owner = format!("token:{}", fixture.auth.token_id);

    let upload = fixture
        .service
        .db
        .begin_oci_upload(&aos_hub_db::db::BeginOciUpload {
            registry_id: fixture.registry.id,
            repository_id: repository.id,
            publication_id: None,
            writer_id: owner.clone(),
            token_id: owner.clone(),
            idempotency_key: format!("seed-{}", uuid::Uuid::new_v4().simple()),
            expected_digest: Some(digest),
            expected_size: Some(bytes.len() as u64),
            maximum_size: 1024 * 1024,
            now: current,
            expires_at: current + 600,
        })
        .await
        .unwrap();
    let mut hash = aos_hub_db::db::OciSha256State::initial();
    hash.update(bytes).unwrap();
    let upload = fixture
        .service
        .db
        .append_oci_upload_chunk(&aos_hub_db::db::AppendOciUploadChunk {
            upload_id: upload.id.clone(),
            writer_id: owner.clone(),
            token_id: owner.clone(),
            expected_resource_version: upload.resource_version,
            staging_placement_id: placement.id,
            staging_placement_resource_version: placement.resource_version,
            staging_binding_id: placement.binding_id,
            staging_binding_write_revision: revision.revision,
            chunk: aos_hub_db::db::OciUploadChunkRecord {
                ordinal: 0,
                byte_offset: 0,
                byte_size: bytes.len() as u64,
                digest,
                staging_object_key: format!("oci/uploads/{}/chunk-0", upload.id),
                created_at: current,
            },
            next_sha256: hash,
            now: current,
        })
        .await
        .unwrap();
    let evidence = fixture
        .service
        .db
        .record_oci_uploaded_object(
            fixture.registry.id,
            placement.id,
            digest,
            bytes.len() as u64,
            "\"seeded-etag\"",
            current,
        )
        .await
        .unwrap();
    fixture
        .service
        .db
        .claim_oci_upload(&aos_hub_db::db::ClaimOciUpload {
            upload_id: upload.id.clone(),
            writer_id: owner.clone(),
            token_id: owner.clone(),
            expected_resource_version: upload.resource_version,
            materialization_placement_id: placement.id,
            materialization_placement_resource_version: placement.resource_version,
            materialization_binding_id: placement.binding_id,
            materialization_binding_write_revision: revision.revision,
            digest,
            now: current,
            lease_expires_at: current + 60,
        })
        .await
        .unwrap();
    let claimed = fixture
        .service
        .db
        .oci_upload(&upload.id, &owner, &owner, current)
        .await
        .unwrap()
        .unwrap();
    fixture
        .service
        .db
        .complete_oci_upload(&aos_hub_db::db::CompleteOciUpload {
            upload_id: upload.id,
            writer_id: owner.clone(),
            token_id: owner,
            expected_resource_version: claimed.resource_version,
            digest,
            byte_size: bytes.len() as u64,
            surface_object_id: evidence.surface_object_id,
            placement_id: evidence.placement_id,
            now: current,
        })
        .await
        .unwrap();

    digest
}

#[tokio::test]
async fn actual_outer_initial_denials_do_not_poll_or_create_repository() {
    for case in ["legacy", "missing_operation", "revoked", "wrong_domain"] {
        let fixture = fixture().await;
        let name = RepositoryName::parse("fresh/image").unwrap();
        let mut authorization = headers_for(&fixture, case != "legacy", &name);
        if case == "revoked" {
            fixture
                .service
                .db
                .revoke_token(&fixture.auth.token_id)
                .await
                .unwrap();
        }
        if case == "wrong_domain" {
            let token = fixture.service.jwt_keys.mint(&fixture.auth, 300).unwrap();
            authorization.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
            );
        }
        let original_query = if case == "missing_operation" {
            format!(
                "digest={}&size=16",
                Sha256Digest::digest(b"immutable source")
            )
        } else {
            query('5')
        };

        let response = fixture
            .service
            .clone()
            .serve_oci(
                initial_route(&fixture, &name),
                axum::http::Method::POST,
                authorization,
                Some(&original_query),
                panic_body(),
            )
            .await;
        assert!(response.status().is_client_error(), "{case}");
        assert!(
            fixture
                .service
                .db
                .oci_repository(fixture.registry.id, &name)
                .await
                .unwrap()
                .is_none(),
            "{case}"
        );
        let count = fixture
            .service
            .db
            .fixture_backend()
            .query_opt("SELECT COUNT(*) FROM direct_oci_allocations", &[])
            .await
            .unwrap()
            .unwrap()
            .get::<i64>(0)
            .unwrap();
        assert_eq!(count, 0, "{case}");
    }
}

#[tokio::test]
async fn actual_outer_empty_initial_control_creates_and_replays_one_original_owner() {
    let fixture = fixture().await;
    let name = RepositoryName::parse("fresh/image").unwrap();
    let authorization = headers_for(&fixture, true, &name);
    let original_query = query('6');
    let response = fixture
        .service
        .clone()
        .serve_oci(
            initial_route(&fixture, &name),
            axum::http::Method::POST,
            authorization.clone(),
            Some(&original_query),
            Body::empty(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let original = response
        .headers()
        .get("docker-upload-uuid")
        .unwrap()
        .clone();
    assert!(
        fixture
            .service
            .db
            .oci_repository(fixture.registry.id, &name)
            .await
            .unwrap()
            .is_some()
    );
    drop(response);

    let replay = fixture
        .service
        .clone()
        .serve_oci(
            initial_route(&fixture, &name),
            axum::http::Method::POST,
            authorization,
            Some(&original_query),
            Body::empty(),
        )
        .await;
    assert_eq!(replay.status(), StatusCode::ACCEPTED);
    assert_eq!(replay.headers().get("docker-upload-uuid"), Some(&original));
}

#[tokio::test]
async fn held_empty_outer_body_iam_revocation_prevents_first_catalog_and_allocation_write() {
    let fixture = fixture().await;
    let name = RepositoryName::parse("fresh/image").unwrap();
    let authorization = headers_for(&fixture, true, &name);
    let original_query = query('7');
    let (entered, observed) = tokio::sync::oneshot::channel();
    let (release, continue_body) = tokio::sync::oneshot::channel();
    let stream = futures_util::stream::once(async move {
        entered.send(()).unwrap();
        continue_body.await.unwrap();
        Ok::<_, std::io::Error>(axum::body::Bytes::new())
    });
    let body = Body::from_stream(stream);
    let service = fixture.service.clone();
    let route = initial_route(&fixture, &name);
    let pending = tokio::spawn(async move {
        service
            .serve_oci(
                route,
                axum::http::Method::POST,
                authorization,
                Some(&original_query),
                body,
            )
            .await
    });
    observed.await.unwrap();
    // The token and account remain live; only current publishing IAM is removed.
    fixture
        .service
        .db
        .fixture_backend()
        .execute(
            "DELETE FROM memberships WHERE principal_kind = 'user' AND principal_id = ?1",
            &sql_values![fixture.auth.owner.id],
        )
        .await
        .unwrap();
    // The usable-authority loader filters removed grants. Check retained
    // credential/account lifecycle directly to isolate the IAM change.
    let retained = fixture
        .service
        .db
        .fixture_backend()
        .query_opt(
            "SELECT token.id FROM tokens token JOIN users actor ON actor.id = token.owner_id
         WHERE token.id = ?1 AND token.owner_kind = 'user' AND token.owner_id = ?2
           AND token.owner_incarnation = ?3 AND actor.principal_incarnation = ?3
           AND actor.deleted_at IS NULL AND token.revoked_at IS NULL
           AND token.rotated_at IS NULL
           AND (token.expires_at IS NULL OR token.expires_at > ?4)",
            &sql_values![
                fixture.auth.token_id.as_str(),
                fixture.auth.owner.id,
                fixture.auth.owner_incarnation.as_deref().unwrap(),
                clock::now_unix_secs()
            ],
        )
        .await
        .unwrap();
    assert!(retained.is_some());
    release.send(()).unwrap();

    let response = pending.await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        fixture
            .service
            .db
            .oci_repository(fixture.registry.id, &name)
            .await
            .unwrap()
            .is_none()
    );
    for table in [
        "direct_oci_allocations",
        "oci_upload_sessions",
        "oci_quota_reservations",
    ] {
        let count = fixture
            .service
            .db
            .fixture_backend()
            .query_opt(&format!("SELECT COUNT(*) FROM {table}"), &[])
            .await
            .unwrap()
            .unwrap()
            .get::<i64>(0)
            .unwrap();
        assert_eq!(count, 0, "{table}");
    }
}

#[tokio::test]
async fn hybrid_direct_blob_allocation_preserves_repository_prefix_in_location() {
    let fixture =
        fixture_with_mode(true, aos_hub_db::hybrid_upload::HybridUploadMode::Direct).await;
    let name = RepositoryName::parse("fresh/image").unwrap();
    let prefix = "allocation-handler/images";
    let authorization = headers_for(&fixture, true, &name);
    let original_query = query('9');

    let response = fixture
        .service
        .clone()
        .serve_oci(
            initial_route_with_prefix(&fixture, &name, Some(prefix)),
            axum::http::Method::POST,
            authorization.clone(),
            Some(&original_query),
            Body::empty(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let upload_id = response
        .headers()
        .get("docker-upload-uuid")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let location = response
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(
        location,
        format!("/v2/{prefix}/fresh/image/blobs/uploads/{upload_id}")
    );

    let replay = fixture
        .service
        .clone()
        .serve_oci(
            initial_route_with_prefix(&fixture, &name, Some(prefix)),
            axum::http::Method::POST,
            authorization,
            Some(&original_query),
            Body::empty(),
        )
        .await;
    assert_eq!(replay.status(), StatusCode::ACCEPTED);
    assert_eq!(
        replay
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        format!("/v2/{prefix}/fresh/image/blobs/uploads/{upload_id}")
    );
}

#[tokio::test]
async fn hybrid_worker_proxy_blob_allocation_preserves_repository_prefix_in_location() {
    let fixture = fixture_with_mode(
        true,
        aos_hub_db::hybrid_upload::HybridUploadMode::WorkerProxy,
    )
    .await;
    let name = RepositoryName::parse("fresh/image").unwrap();
    let prefix = "allocation-handler/images";
    let authorization = headers_for(&fixture, true, &name);

    let response = fixture
        .service
        .clone()
        .serve_oci(
            initial_route_with_prefix(&fixture, &name, Some(prefix)),
            axum::http::Method::POST,
            authorization,
            None,
            Body::empty(),
        )
        .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let upload_id = response
        .headers()
        .get("docker-upload-uuid")
        .unwrap()
        .to_str()
        .unwrap();
    let location = response
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(
        location,
        format!("/v2/{prefix}/fresh/image/blobs/uploads/{upload_id}")
    );
}

#[tokio::test]
async fn cross_repository_mount_localizes_from_and_prefixes_location() {
    for hybrid in [true, false] {
        let fixture = fixture_with_mode(
            hybrid,
            aos_hub_db::hybrid_upload::HybridUploadMode::WorkerProxy,
        )
        .await;
        let prefix = "allocation-handler/images";
        let source = RepositoryName::parse("source/base").unwrap();
        let destination = RepositoryName::parse("dest/image").unwrap();
        let digest = seed_repository_blob(&fixture, &source, b"mounted-layer-bytes").await;
        let authorization = headers_for_grants(
            &fixture,
            vec![
                OciRepositoryGrant {
                    repository: destination.clone(),
                    actions: vec!["push".into()],
                },
                OciRepositoryGrant {
                    repository: source.clone(),
                    actions: vec!["pull".into()],
                },
            ],
        );

        // Unprefixed and cross-namespace `from=` values must fail closed even
        // when the token holds a pull grant for the registry-local source name.
        for bad_from in ["source/base", "other-org/images/source/base"] {
            let query = format!("mount={digest}&from={bad_from}");
            let denied = fixture
                .service
                .clone()
                .serve_oci(
                    initial_route_with_prefix(&fixture, &destination, Some(prefix)),
                    axum::http::Method::POST,
                    authorization.clone(),
                    Some(&query),
                    Body::empty(),
                )
                .await;
            assert_eq!(
                denied.status(),
                StatusCode::UNAUTHORIZED,
                "hybrid={hybrid}, from={bad_from}"
            );
        }

        let valid_query = format!("mount={digest}&from={prefix}/source/base");
        let mounted = fixture
            .service
            .clone()
            .serve_oci(
                initial_route_with_prefix(&fixture, &destination, Some(prefix)),
                axum::http::Method::POST,
                authorization,
                Some(&valid_query),
                Body::empty(),
            )
            .await;
        assert_eq!(mounted.status(), StatusCode::CREATED, "hybrid={hybrid}");
        assert_eq!(
            mounted
                .headers()
                .get(header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap(),
            format!("/v2/{prefix}/dest/image/blobs/{digest}"),
            "hybrid={hybrid}"
        );
        assert_eq!(
            mounted
                .headers()
                .get(crate::oci::CONTENT_DIGEST_HEADER)
                .unwrap()
                .to_str()
                .unwrap(),
            digest.to_string(),
            "hybrid={hybrid}"
        );
    }
}

#[derive(Clone, Default)]
struct SeededBlobSurface {
    objects: Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>>,
}

impl SeededBlobSurface {
    fn insert(&self, digest: Sha256Digest, bytes: &[u8]) {
        self.objects
            .lock()
            .unwrap()
            .insert(aos_hub_db::db::oci_blob_object_key(digest), bytes.to_vec());
    }
}

#[async_trait::async_trait]
impl crate::fetch::SurfaceFetch for SeededBlobSurface {
    async fn fetch(&self, path: &str) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self.objects.lock().unwrap().get(path).cloned())
    }

    async fn delivery_head(
        &self,
        path: &str,
    ) -> anyhow::Result<Option<crate::fetch::SurfaceDeliveryHead>> {
        Ok(self
            .objects
            .lock()
            .unwrap()
            .get(path)
            .map(|bytes| crate::fetch::SurfaceDeliveryHead {
                size: bytes.len() as u64,
                strong_etag: "\"seeded-etag\"".into(),
            }))
    }

    async fn fetch_stream(
        &self,
        path: &str,
        range: Option<(u64, u64)>,
    ) -> anyhow::Result<Option<crate::fetch::StreamedRead>> {
        let Some(bytes) = self.objects.lock().unwrap().get(path).cloned() else {
            return Ok(None);
        };
        let total = bytes.len() as u64;
        let slice = match range {
            Some((start, end)) => bytes[start as usize..=end as usize].to_vec(),
            None => bytes,
        };
        Ok(Some(crate::fetch::StreamedRead {
            body: Body::from(slice),
            total,
            range,
            strong_etag: Some("\"seeded-etag\"".into()),
            snapshot_lease_id: None,
        }))
    }

    fn describe(&self) -> String {
        "seeded-blob-surface".into()
    }
}

#[async_trait::async_trait]
impl crate::fetch::SurfaceProvider for SeededBlobSurface {
    async fn placement_fetcher(
        &self,
        _placement: &aos_hub_db::db::SurfacePlacementRecord,
    ) -> anyhow::Result<Box<dyn crate::fetch::SurfaceFetch>> {
        Ok(Box::new(self.clone()))
    }
}

#[tokio::test]
async fn head_blob_emits_direct_upload_readiness_only_when_direct_mode_is_required() {
    let direct_surface = SeededBlobSurface::default();
    let direct_fixture = fixture_with_mode_and_surface(
        true,
        aos_hub_db::hybrid_upload::HybridUploadMode::Direct,
        Some(Arc::new(direct_surface.clone())),
    )
    .await;
    let existing_repo = direct_fixture.repository.name.clone();
    let fresh_repo = RepositoryName::parse("brand/new").unwrap();
    let existing_bytes = b"already-present-blob";
    let existing_digest =
        seed_repository_blob(&direct_fixture, &existing_repo, existing_bytes).await;
    direct_surface.insert(existing_digest, existing_bytes);
    let missing_digest = Sha256Digest::digest(b"absent-blob");

    let blob_route = |fixture: &Fixture, repository: &RepositoryName, digest: Sha256Digest| {
        crate::oci::ResolvedOciRoute {
            registry_id: Some(fixture.registry.id),
            authority: "registry.example.test".into(),
            scheme: "https".into(),
            access_policy_kind: "public".into(),
            repository_prefix: None,
            request: crate::oci::OciRequest::Blob {
                repository: repository.clone(),
                digest,
            },
        }
    };

    let pull_push_headers = |fixture: &Fixture, repository: &RepositoryName| {
        headers_for_grants(
            fixture,
            vec![OciRepositoryGrant {
                repository: repository.clone(),
                actions: vec!["pull".into(), "push".into()],
            }],
        )
    };

    // Direct mode: HEAD 200 (existing blob), HEAD 404 (missing blob), and
    // HEAD 404 (brand-new repository) all advertise direct upload readiness.
    let head_ok = direct_fixture
        .service
        .clone()
        .serve_oci(
            blob_route(&direct_fixture, &existing_repo, existing_digest),
            axum::http::Method::HEAD,
            pull_push_headers(&direct_fixture, &existing_repo),
            None,
            Body::empty(),
        )
        .await;
    assert_eq!(head_ok.status(), StatusCode::OK);
    assert_eq!(
        head_ok
            .headers()
            .get(crate::oci::DIRECT_UPLOAD_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    assert_eq!(
        head_ok
            .headers()
            .get(crate::oci::REGISTRY_ID_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some(direct_fixture.registry.stable_id.as_str())
    );

    let head_missing_blob = direct_fixture
        .service
        .clone()
        .serve_oci(
            blob_route(&direct_fixture, &existing_repo, missing_digest),
            axum::http::Method::HEAD,
            pull_push_headers(&direct_fixture, &existing_repo),
            None,
            Body::empty(),
        )
        .await;
    assert_eq!(head_missing_blob.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        head_missing_blob
            .headers()
            .get(crate::oci::DIRECT_UPLOAD_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    assert_eq!(
        head_missing_blob
            .headers()
            .get(crate::oci::REGISTRY_ID_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some(direct_fixture.registry.stable_id.as_str())
    );

    let head_missing_repo = direct_fixture
        .service
        .clone()
        .serve_oci(
            blob_route(&direct_fixture, &fresh_repo, missing_digest),
            axum::http::Method::HEAD,
            pull_push_headers(&direct_fixture, &fresh_repo),
            None,
            Body::empty(),
        )
        .await;
    assert_eq!(head_missing_repo.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        head_missing_repo
            .headers()
            .get(crate::oci::DIRECT_UPLOAD_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    assert_eq!(
        head_missing_repo
            .headers()
            .get(crate::oci::REGISTRY_ID_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some(direct_fixture.registry.stable_id.as_str())
    );

    // Non-HEAD requests do not advertise readiness.
    let get_missing_blob = direct_fixture
        .service
        .clone()
        .serve_oci(
            blob_route(&direct_fixture, &existing_repo, missing_digest),
            axum::http::Method::GET,
            pull_push_headers(&direct_fixture, &existing_repo),
            None,
            Body::empty(),
        )
        .await;
    assert_eq!(get_missing_blob.status(), StatusCode::NOT_FOUND);
    assert!(
        get_missing_blob
            .headers()
            .get(crate::oci::DIRECT_UPLOAD_HEADER)
            .is_none()
    );
    assert!(
        get_missing_blob
            .headers()
            .get(crate::oci::REGISTRY_ID_HEADER)
            .is_none()
    );

    // WorkerProxy mode and non-hybrid legacy mode must NOT emit readiness headers.
    for (hybrid, mode) in [
        (
            true,
            aos_hub_db::hybrid_upload::HybridUploadMode::WorkerProxy,
        ),
        (false, aos_hub_db::hybrid_upload::HybridUploadMode::Direct),
    ] {
        let non_direct_surface = SeededBlobSurface::default();
        let non_direct =
            fixture_with_mode_and_surface(hybrid, mode, Some(Arc::new(non_direct_surface.clone())))
                .await;
        let repo = non_direct.repository.name.clone();
        let proxy_bytes = b"proxy-blob";
        let digest = seed_repository_blob(&non_direct, &repo, proxy_bytes).await;
        non_direct_surface.insert(digest, proxy_bytes);
        for (target_digest, expected_status) in [
            (digest, StatusCode::OK),
            (missing_digest, StatusCode::NOT_FOUND),
        ] {
            let response = non_direct
                .service
                .clone()
                .serve_oci(
                    blob_route(&non_direct, &repo, target_digest),
                    axum::http::Method::HEAD,
                    pull_push_headers(&non_direct, &repo),
                    None,
                    Body::empty(),
                )
                .await;
            assert_eq!(response.status(), expected_status, "hybrid={hybrid}");
            assert!(
                response
                    .headers()
                    .get(crate::oci::DIRECT_UPLOAD_HEADER)
                    .is_none(),
                "hybrid={hybrid} must not emit Aos-Direct-Upload"
            );
            assert!(
                response
                    .headers()
                    .get(crate::oci::REGISTRY_ID_HEADER)
                    .is_none(),
                "hybrid={hybrid} must not emit Aos-Registry-Id"
            );
        }
    }
}

#[tokio::test]
async fn direct_blob_allocation_returns_201_for_already_verified_blob_and_allocates_otherwise() {
    let fixture = fixture().await;
    let name = fixture.repository.name.clone();
    let bytes = b"immutable source";
    let digest = seed_repository_blob(&fixture, &name, bytes).await;
    let prefix = "allocation-handler/images";

    // Exact digest and size already verified in the repository returns 201
    // Created without allocating a new direct upload session, preserving the
    // route's namespace prefix in Location.
    let reused = fixture
        .service
        .clone()
        .serve_oci(
            initial_route_with_prefix(&fixture, &name, Some(prefix)),
            axum::http::Method::POST,
            headers_for(&fixture, true, &name),
            Some(&query('a')),
            Body::empty(),
        )
        .await;
    assert_eq!(reused.status(), StatusCode::CREATED);
    assert_eq!(
        reused
            .headers()
            .get(crate::oci::CONTENT_DIGEST_HEADER)
            .and_then(|value| value.to_str().ok()),
        Some(digest.to_string().as_str())
    );
    assert_eq!(
        reused
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok()),
        Some(format!("/v2/{prefix}/{name}/blobs/{digest}").as_str())
    );
    assert_eq!(
        reused
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()),
        Some("0")
    );
    let direct_count = fixture
        .service
        .db
        .fixture_backend()
        .query_opt("SELECT COUNT(*) FROM direct_oci_allocations", &[])
        .await
        .unwrap()
        .unwrap()
        .get::<i64>(0)
        .unwrap();
    assert_eq!(direct_count, 0);

    // A mismatched size or another repository must still allocate (202 Accepted).
    let wrong_size_query = format!(
        "digest={digest}&size=99&aos_operation_id={}",
        "b".repeat(64)
    );
    let wrong_size = fixture
        .service
        .clone()
        .serve_oci(
            initial_route(&fixture, &name),
            axum::http::Method::POST,
            headers_for(&fixture, true, &name),
            Some(&wrong_size_query),
            Body::empty(),
        )
        .await;
    assert_eq!(wrong_size.status(), StatusCode::ACCEPTED);

    let other_repo = RepositoryName::parse("team/other-repo").unwrap();
    let other_response = fixture
        .service
        .clone()
        .serve_oci(
            initial_route(&fixture, &other_repo),
            axum::http::Method::POST,
            headers_for(&fixture, true, &other_repo),
            Some(&query('c')),
            Body::empty(),
        )
        .await;
    assert_eq!(other_response.status(), StatusCode::ACCEPTED);
}

mod held_ensure;
