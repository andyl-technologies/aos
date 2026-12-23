//! Testable request-routing seam for the Cloudflare Worker bridge.
//!
//! The Worker runtime's request and response types require JavaScript, but the
//! ordering invariant between delivery-route rewriting, the nested console,
//! and the machine delivery surface does not. Keeping that post-conversion pipeline in
//! this pure module lets native tests exercise the production Worker ordering
//! without fabricating Workers runtime objects.

use std::future::Future;

use axum::body::{Body, Bytes};
use axum::http::header::{self, HeaderValue};
use axum::http::{HeaderMap, Method, Uri};
use axum::response::{IntoResponse, Response};
use tower::ServiceExt;

use aos_hub_service::service::RpcService;
use aos_hub_service::web::console::ConsoleDeps;
use aos_hub_service::web::console::dispatch_nested;

/// Stamps the first-party security headers onto every Worker response.
///
/// Mirrors the native server's outer security-headers middleware: honors any
/// handler-set `Content-Security-Policy` (such as passkey nonce CSPs or
/// producer `sandbox` CSPs) while setting the strict default everywhere else,
/// and unconditionally enforces `X-Content-Type-Options: nosniff` and
/// `X-Frame-Options: DENY`.
#[must_use]
pub(crate) fn stamp_security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers
        .entry(header::CONTENT_SECURITY_POLICY)
        .or_insert_with(|| HeaderValue::from_static("default-src 'self'; frame-ancestors 'none'"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}

/// Classifies a potentially streaming upload without reading its body.
///
/// Publication and binary-cache upload RPCs deliberately carry raw bytes rather
/// than Connect JSON. Machine delivery paths are the other streaming write
/// surface; console paths contain the reserved `/-/` marker. The Worker bridge
/// preserves these request streams so the owning handler's 20 MiB/multipart
/// boundary controls buffering instead of duplicating each body in the nested
/// console dispatcher.
#[must_use]
pub(crate) fn is_streaming_upload_request(method: &Method, uri: &Uri) -> bool {
    if !matches!(*method, Method::PUT | Method::POST | Method::PATCH) {
        return false;
    }

    let path = uri.path();
    let typed_upload = [
        "/aos.hub.v1.PublishService/UploadObject/",
        "/aos.hub.v1.PublishService/UploadPart/",
        "/aos.hub.v1.BinaryCacheService/UploadObject/",
        "/aos.hub.v1.BinaryCacheService/UploadPart/",
    ]
    .iter()
    .any(|prefix| path.starts_with(prefix));
    typed_upload || (!path.starts_with("/aos.hub.v1.") && !path.contains("/-/"))
}

/// The result of offering one buffered Worker request to the nested console.
pub(crate) enum NestedDispatch {
    /// The console recognized the request and produced the final response.
    Handled(Response),
    /// The console did not recognize the request; continue through the router.
    Forward(http::Request<Body>),
}

/// Offers a request to the nested console before rebuilding any fall-through.
///
/// The callback is deliberately method-agnostic: `PUT`, `HEAD`, `DELETE`, and
/// `PATCH` must reach the shared classifier just like `GET` and `POST`, because
/// a recognized console path returns `405 Method Not Allowed` rather than being
/// mistaken for a machine-facade request.
pub(crate) async fn dispatch_nested_first<F, Fut>(
    request: http::Request<Body>,
    max_body_bytes: usize,
    dispatch: F,
) -> Result<NestedDispatch, axum::Error>
where
    F: FnOnce(Method, Uri, HeaderMap, Bytes) -> Fut,
    Fut: Future<Output = Option<Response>>,
{
    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, max_body_bytes).await?;

    if let Some(response) = dispatch(
        parts.method.clone(),
        parts.uri.clone(),
        parts.headers.clone(),
        body.clone(),
    )
    .await
    {
        return Ok(NestedDispatch::Handled(response));
    }

    Ok(NestedDispatch::Forward(http::Request::from_parts(
        parts,
        Body::from(body),
    )))
}

/// The result of dispatching one request after Workers-to-Axum conversion.
pub(crate) enum ConvertedDispatch {
    /// The production routing pipeline produced the final Axum response.
    Response(Response),
    /// The nested-console classifier could not buffer the bounded request.
    PayloadTooLarge(axum::Error),
}

/// Runs a converted Worker request through the production routing pipeline.
///
/// Delivery ownership is resolved first so an owned delivery host cannot fall
/// through to the control plane. Non-streaming requests then reach the shared
/// nested-console classifier before the ordinary API and facade router. This
/// function is used directly by the wasm bridge and by the native parity test.
pub(crate) async fn dispatch_converted_request(
    router: axum::Router,
    svc: &RpcService,
    console_deps: ConsoleDeps,
    request: http::Request<Body>,
) -> ConvertedDispatch {
    let request = match aos_hub_service::connect::rewrite_for_route(svc, request).await {
        Ok(request) => request,
        Err(response) => return ConvertedDispatch::Response(stamp_security_headers(response)),
    };

    // Request shards outlive settings writes made in other isolates. Refresh
    // presentation for browser routes, including identity form error pages.
    let path = request.uri().path();
    let browser_read = matches!(*request.method(), Method::GET | Method::HEAD)
        && !path.starts_with("/_")
        && !path.starts_with("/aos.hub.v1.");
    let console_route =
        aos_hub_service::web::console::manifest::route_methods_for_path(path).is_some();
    let browser_page = browser_read
        && (path == "/"
            || console_route
            || path
                .split_once("/-/")
                .is_some_and(|(_, rest)| !rest.starts_with("api/")));
    if browser_read || console_route {
        // Read through the `cfg:instance` KV hot cache (falling back to SQL on
        // miss) so browser GET/HEAD routes avoid a remote HubDb SQL round-trip.
        match svc.instance_settings_cached().await {
            Ok(settings) => {
                aos_hub_service::web::console_render::apply_instance_settings(&settings)
            }
            Err(error) => {
                tracing::warn!(error = %error, "loading site presentation");
                if browser_page {
                    return ConvertedDispatch::Response(stamp_security_headers(
                        aos_hub_service::web::status_pages::unavailable(
                            "We could not load the settings for this page. Please try again later.",
                        ),
                    ));
                }
                return ConvertedDispatch::Response(stamp_security_headers(
                    axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response(),
                ));
            }
        }
    }

    let request = if is_streaming_upload_request(request.method(), request.uri()) {
        request
    } else {
        let nested = dispatch_nested_first(
            request,
            aos_hub_service::connect::CONNECT_REQUEST_BODY_LIMIT_BYTES,
            move |method, uri, headers, body| {
                dispatch_nested(console_deps, method, uri, headers, body)
            },
        )
        .await;
        match nested {
            Err(error) => return ConvertedDispatch::PayloadTooLarge(error),
            Ok(NestedDispatch::Handled(response)) => {
                return ConvertedDispatch::Response(stamp_security_headers(response));
            }
            Ok(NestedDispatch::Forward(request)) => request,
        }
    };

    match router.oneshot(request).await {
        Ok(response) => ConvertedDispatch::Response(stamp_security_headers(response)),
        Err(error) => match error {},
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use aos_hub_service::fetch::SurfaceProvider;
    use aos_hub_service::lease::PublishLease;
    use aos_hub_service::reindex::Reindexer;
    use aos_hub_service::surface_write::SurfaceWriteProvider;
    use aos_hub_service::topology_probe::DatabaseTopologyProbeScheduler;
    use aos_hub_service::web::console::ConsoleRouteMatched;
    use aos_hub_service::web::console::RouteMethods;
    use aos_hub_service::web::console::console_router;
    use aos_hub_service::web::console::route_manifest;
    use axum::http::StatusCode;
    use tokio::sync::Mutex;

    use super::*;

    // Independent simulated Workers share the renderer's process-wide chrome.
    // Keep each instance's settings refreshes and assertions in one sequence.
    static SITE_PRESENTATION: Mutex<()> = Mutex::const_new(());

    fn worker_rpc_service(state: &Arc<aos_hub_native::server::AppState>) -> RpcService {
        let surface: Arc<dyn SurfaceProvider> = Arc::new(
            aos_hub_native::coreports::HubSurfaceProvider::new(
                Arc::clone(&state.db),
                state.http.clone(),
                state.image_snapshots.clone(),
            )
            .with_credentials(Arc::clone(&state.secret_versions)),
        );
        let surface_write: Arc<dyn SurfaceWriteProvider> = Arc::new(
            aos_hub_native::coreports::HubSurfaceWriteProvider::new(
                Arc::clone(&state.db),
                state.http.clone(),
            )
            .with_credentials(Arc::clone(&state.secret_versions)),
        );
        let reindexer: Arc<dyn Reindexer> = Arc::new(aos_hub_native::coreports::HubReindexer::new(
            Arc::clone(&state.db),
            state.image_snapshots.clone(),
        ));
        RpcService::new(
            Arc::clone(&state.db),
            state.auth.jwt_keys.clone(),
            state.external_url.clone(),
            Arc::clone(&state.ratelimit) as Arc<dyn aos_hub_service::ratelimit::RateLimiter>,
            surface,
            surface_write,
            Arc::clone(&state.leases) as Arc<dyn PublishLease>,
            reindexer,
            Arc::new(DatabaseTopologyProbeScheduler::new(Arc::clone(&state.db))),
            Some(Arc::clone(&state.sealer)),
        )
        .with_container_rollout(state.container_rollout)
        .with_secret_versions(Arc::clone(&state.secret_versions))
    }

    #[tokio::test]
    async fn worker_bridge_service_enforces_every_disabled_container_capability() {
        use aos_hub_api as pb;
        use aos_hub_db::db::TokenAuth;
        use aos_hub_model::domain::Permission;
        use aos_hub_model::domain::Principal;
        use aos_hub_model::domain::Scope;
        use aos_hub_service::oci::OciRequest;
        use aos_hub_service::oci::ResolvedOciRoute;
        use aos_oci_types::{RepositoryName, Sha256Digest};

        let _presentation = SITE_PRESENTATION.lock().await;

        let db = Arc::new(aos_hub_db::db::Database::open_in_memory().await.unwrap());
        let org_id = db
            .create_org("worker-rollout", "Worker Rollout")
            .await
            .unwrap();
        let org = db.org_by_id(org_id).await.unwrap().unwrap();
        let registry_id = db
            .create_managed_registry(org_id, "", "containers", "private", &[], false)
            .await
            .unwrap();
        let registry = db.registry_by_id(registry_id).await.unwrap().unwrap();
        let user_id = db
            .create_user("worker-rollout@example.test", None)
            .await
            .unwrap();
        db.grant_membership("user", user_id, &org.stable_id, "owner")
            .await
            .unwrap();
        let mut state =
            aos_hub_native::server::AppState::new(db, "http://worker.test".to_string()).await;
        assert_eq!(
            state.container_rollout,
            aos_hub_service::container_rollout::ContainerRollout::all_enabled()
        );
        state.container_rollout =
            aos_hub_service::container_rollout::ContainerRollout::all_disabled();
        let state = Arc::new(state);
        let scope = state
            .db
            .registry_authorization_scope(registry_id)
            .await
            .unwrap();
        let (_, secret) = state
            .db
            .create_token(
                Principal::user(user_id),
                (Scope::parse(&scope)).as_str(),
                &vec![
                    Permission::Read,
                    Permission::Publish,
                    Permission::RegistryConfigure,
                ],
                Some("current fixture bearer"),
                None,
            )
            .await
            .unwrap();
        let token_authority = state.db.validate_token(&secret).await.unwrap().unwrap();
        let token = state.auth.jwt_keys.mint(&token_authority, 900).unwrap();
        let bearer = format!("Bearer {token}");
        let service = Arc::new(worker_rpc_service(&state));

        for (method, request) in [
            (
                Method::GET,
                OciRequest::Blob {
                    repository: RepositoryName::parse("aos").unwrap(),
                    digest: Sha256Digest::digest(b"pull-disabled"),
                },
            ),
            (
                Method::POST,
                OciRequest::BlobUploadCollection {
                    repository: RepositoryName::parse("aos").unwrap(),
                },
            ),
        ] {
            let response = Arc::clone(&service)
                .serve_oci(
                    ResolvedOciRoute {
                        registry_id: Some(registry_id),
                        authority: "worker.test".to_string(),
                        scheme: "https".to_string(),
                        access_policy_kind: "hub_auth".to_string(),
                        repository_prefix: None,
                        request,
                    },
                    method,
                    HeaderMap::new(),
                    None,
                    Body::empty(),
                )
                .await;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        }

        assert!(matches!(
            service
                .plan_create_container_repository(
                    Some(&bearer),
                    pb::PlanCreateContainerRepositoryRequest {
                        registry: registry.slug.clone(),
                        repository: "disabled/admin".to_string(),
                        idempotency_key: "worker-admin-disabled".to_string(),
                        ..Default::default()
                    },
                )
                .await,
            Err(aos_hub_service::service::RpcError::Unavailable(_))
        ));
        assert!(matches!(
            service
                .begin_container_publication(
                    Some(&bearer),
                    pb::BeginContainerPublicationRequest {
                        registry: registry.slug.clone(),
                        repository: "aos".to_string(),
                        idempotency_key: "worker-publication-disabled".to_string(),
                        ..Default::default()
                    },
                )
                .await,
            Err(aos_hub_service::service::RpcError::Unavailable(_))
        ));
        assert!(matches!(
            service
                .plan_run_container_gc(
                    Some(&bearer),
                    pb::PlanRunContainerGcRequest {
                        registry: registry.slug.clone(),
                        expected_resource_version: "0".to_string(),
                        idempotency_key: "worker-gc-disabled".to_string(),
                        retire_registry: false,
                    },
                )
                .await,
            Err(aos_hub_service::service::RpcError::Unavailable(_))
        ));
        assert!(matches!(
            service
                .cancel_container_gc_run(
                    Some(&bearer),
                    pb::CancelContainerGcRunRequest {
                        registry: registry.slug.clone(),
                        run_id: "gc-run".to_string(),
                        expected_resource_version: "1".to_string(),
                        idempotency_key: "worker-gc-cancel-disabled".to_string(),
                    },
                )
                .await,
            Err(aos_hub_service::service::RpcError::Unavailable(_))
        ));
        assert!(matches!(
            service
                .list_container_untracked_inventory(
                    Some(&bearer),
                    pb::ListContainerUntrackedInventoryRequest {
                        registry: registry.slug.clone(),
                        ..Default::default()
                    },
                )
                .await,
            Err(aos_hub_service::service::RpcError::Unavailable(_))
        ));
        assert!(matches!(
            service
                .plan_repair_container_untracked_object(
                    Some(&bearer),
                    pb::PlanRepairContainerUntrackedObjectRequest {
                        registry: registry.slug.clone(),
                        placement_id: 1,
                        inventory_generation_id: "inventory".to_string(),
                        object_key: "oci/blobs/sha256/missing".to_string(),
                        expected_resource_version: "0".to_string(),
                        idempotency_key: "worker-untracked-repair-disabled".to_string(),
                    },
                )
                .await,
            Err(aos_hub_service::service::RpcError::Unavailable(_))
        ));
        assert!(matches!(
            service
                .get_container_untracked_repair(
                    Some(&bearer),
                    pb::GetContainerUntrackedRepairRequest {
                        plan_id: "missing-worker-untracked-repair".to_string(),
                    },
                )
                .await,
            Err(aos_hub_service::service::RpcError::NotFound(_))
        ));
        assert!(matches!(
            service
                .plan_container_registry_purge_fence(
                    Some(&bearer),
                    pb::PlanContainerRegistryPurgeFenceRequest {
                        registry: registry.slug.clone(),
                        action: pb::ContainerRegistryPurgeFenceAction::Begin as i32,
                        expected_resource_version: "1".to_string(),
                        idempotency_key: "worker-purge-fence-disabled".to_string(),
                    },
                )
                .await,
            Err(aos_hub_service::service::RpcError::Unavailable(_))
        ));
        assert!(matches!(
            service
                .apply_container_registry_purge_fence(
                    Some(&bearer),
                    pb::ApplyContainerRegistryPurgeFenceRequest {
                        plan_id: "missing-worker-purge-fence".to_string(),
                        idempotency_key: "worker-purge-fence-apply-disabled".to_string(),
                        confirmation_hash: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                        expected_resource_version: "1".to_string(),
                    },
                )
                .await,
            Err(aos_hub_service::service::RpcError::NotFound(_))
        ));
        assert!(matches!(
            service
                .get_container_registry_purge_fence(
                    Some(&bearer),
                    pb::GetContainerRegistryPurgeFenceRequest {
                        plan_id: "missing-worker-purge-fence".to_string(),
                    },
                )
                .await,
            Err(aos_hub_service::service::RpcError::NotFound(_))
        ));
        assert!(matches!(
            service
                .requeue_container_gc_placement_action(
                    Some(&bearer),
                    pb::RequeueContainerGcPlacementActionRequest {
                        registry: registry.slug,
                        run_id: "gc-run".to_string(),
                        action_id: "gc-action".to_string(),
                        expected_resource_version: "1".to_string(),
                        idempotency_key: "worker-gc-requeue-disabled".to_string(),
                    },
                )
                .await,
            Err(aos_hub_service::service::RpcError::Unavailable(_))
        ));
    }

    async fn worker_console_request(
        router: axum::Router,
        svc: &RpcService,
        deps: ConsoleDeps,
        request: http::Request<Body>,
    ) -> Response {
        match dispatch_converted_request(router, svc, deps, request).await {
            ConvertedDispatch::Response(response) => response,
            ConvertedDispatch::PayloadTooLarge(error) => {
                panic!("console route exceeded the bridge body limit: {error}")
            }
        }
    }

    async fn console_contract_response(
        deps: &ConsoleDeps,
        request: http::Request<Body>,
    ) -> Response {
        let nested_deps = deps.clone();
        match dispatch_nested_first(request, 1024 * 1024, move |method, uri, headers, body| {
            let deps = nested_deps.clone();
            async move { dispatch_nested(deps, method, uri, headers, body).await }
        })
        .await
        .unwrap()
        {
            NestedDispatch::Handled(response) => response,
            NestedDispatch::Forward(request) => {
                console_router(deps.clone()).oneshot(request).await.unwrap()
            }
        }
    }

    fn converted_request(method: Method, path: &str) -> http::Request<Body> {
        let url = url::Url::parse(&format!("http://worker.test{path}")).unwrap();
        http::Request::builder()
            .method(method)
            .uri(url.as_str())
            .extension(
                aos_hub_service::connect::VerifiedTransport::from_verified_url(&url, "hub")
                    .unwrap(),
            )
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn unreadable_settings_render_browser_pages_without_masking_api_failures() {
        use aos_hub_db::backend::Backend as _;
        use aos_hub_db::backend::SqlxBackend;

        let _presentation = SITE_PRESENTATION.lock().await;

        let backend = SqlxBackend::connect_sqlite(":memory:").await.unwrap();
        let SqlxBackend::Sqlite(pool) = &backend else {
            panic!("expected SQLite test backend");
        };
        let writer = SqlxBackend::Sqlite(pool.clone());
        let db = Arc::new(
            aos_hub_db::db::Database::with_backend(Box::new(backend))
                .await
                .unwrap(),
        );
        let state = Arc::new(
            aos_hub_native::server::AppState::new(
                Arc::clone(&db),
                "http://worker.test".to_string(),
            )
            .await,
        );
        let svc = worker_rpc_service(&state);
        let mut deps = aos_hub_native::server::console_deps_for_worker_test(&state);
        deps.control = Some(Arc::new(worker_rpc_service(&state)));
        let router = console_router(deps.clone());
        writer
            .execute("DROP TABLE instance_config", &[])
            .await
            .unwrap();

        for path in ["/", "/demo/-/containers", "/login"] {
            let response = worker_console_request(
                router.clone(),
                &svc,
                deps.clone(),
                converted_request(Method::GET, path),
            )
            .await;

            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{path}");
            assert_eq!(response.headers()["cache-control"], "private, no-store");
            let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            assert!(String::from_utf8_lossy(&body).contains("We could not load the settings"));
        }

        let response = worker_console_request(
            router,
            &svc,
            deps,
            converted_request(Method::GET, "/demo/-/api/registry"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn branding_apply_and_warm_worker_reads_use_current_settings() {
        use aos_hub_api as pb;
        use aos_hub_db::db::TokenAuth;
        use aos_hub_model::domain::Permission;
        use aos_hub_model::domain::Principal;
        use aos_hub_model::domain::Scope;

        let _presentation = SITE_PRESENTATION.lock().await;

        let db = Arc::new(aos_hub_db::db::Database::open_in_memory().await.unwrap());
        let user_id = db.create_user("branding@example.test", None).await.unwrap();
        db.grant_membership("user", user_id, "instance", "owner")
            .await
            .unwrap();
        let state = Arc::new(
            aos_hub_native::server::AppState::new(
                Arc::clone(&db),
                "http://worker.test".to_string(),
            )
            .await,
        );
        let svc = worker_rpc_service(&state);
        let (_, secret) = state
            .db
            .create_token(
                Principal::user(user_id),
                (Scope::root()).as_str(),
                &vec![Permission::IamAdmin],
                Some("current fixture bearer"),
                None,
            )
            .await
            .unwrap();
        let token_authority = state.db.validate_token(&secret).await.unwrap().unwrap();
        let token = state.auth.jwt_keys.mint(&token_authority, 900).unwrap();
        let bearer = format!("Bearer {token}");
        let mut deps = aos_hub_native::server::console_deps_for_worker_test(&state);
        deps.control = Some(Arc::new(worker_rpc_service(&state)));
        let router = console_router(deps.clone());
        let original = svc
            .get_instance_settings(Some(&bearer), pb::GetInstanceSettingsRequest {})
            .await
            .unwrap();
        for clear in [
            vec!["site_title".into()],
            vec!["tagline".into(), "tagline".into()],
        ] {
            let conflicting = svc
                .plan_set_instance_settings(
                    Some(&bearer),
                    pb::PlanSetInstanceSettingsRequest {
                        values: std::collections::HashMap::from([(
                            "site_title".into(),
                            "ambiguous".into(),
                        )]),
                        clear,
                        expected_resource_version: original.resource_version.clone(),
                        idempotency_key: "branding-conflict".into(),
                    },
                )
                .await;
            assert!(matches!(
                conflicting,
                Err(aos_hub_service::service::RpcError::InvalidArgument(_))
            ));
        }

        let values = std::collections::HashMap::from([
            ("site_title".into(), "  Example <Hub>  ".into()),
            ("tagline".into(), "Packages & images".into()),
            ("announcement".into(), "Maintenance <notice>".into()),
            ("tos_url".into(), "https://example.test/terms".into()),
            ("privacy_url".into(), "https://example.test/privacy".into()),
            ("support_url".into(), "https://example.test/support".into()),
        ]);
        let plan = svc
            .plan_set_instance_settings(
                Some(&bearer),
                pb::PlanSetInstanceSettingsRequest {
                    values,
                    expected_resource_version: original.resource_version.clone(),
                    idempotency_key: "branding-plan".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .plan
            .unwrap();
        assert_eq!(plan.effects.len(), 6);
        assert!(
            plan.effects
                .contains(&"Site title: AOS Hub (default) → \"Example <Hub>\"".to_string())
        );
        assert_eq!(
            db.instance_settings().await.unwrap().site_title,
            None,
            "review does not apply settings"
        );

        let apply = pb::ApplyTopologyPlanRequest {
            plan_id: plan.plan_id,
            confirmation_hash: plan.confirmation_hash,
            idempotency_key: "branding-plan".into(),
        };
        let saved = svc
            .apply_set_instance_settings(Some(&bearer), apply.clone())
            .await
            .unwrap();
        assert_eq!(saved.settings.as_ref().unwrap().site_title, "Example <Hub>");
        assert_eq!(
            svc.apply_set_instance_settings(Some(&bearer), apply)
                .await
                .unwrap(),
            saved
        );

        // The native renderer must reflect the apply without a server restart.
        let html = aos_hub_service::web::console_render::page_with_session(
            "test",
            &[],
            "",
            &Default::default(),
            &Default::default(),
        );
        assert!(html.contains("<title>test — Example &lt;Hub&gt;</title>"));
        assert!(html.contains("Packages &amp; images"));
        assert!(html.contains("Maintenance &lt;notice&gt;"));
        for suffix in ["terms", "privacy", "support"] {
            assert!(html.contains(&format!("href=\"https://example.test/{suffix}\"")));
        }

        // Simulate another isolate's persisted write while this router stays warm.
        // Deliberately do not update its process-local presentation cell.
        db.instance_config_set("site_title", "Other isolate")
            .await
            .unwrap();
        let response = worker_console_request(
            router.clone(),
            &svc,
            deps.clone(),
            converted_request(Method::GET, "/login"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let html = String::from_utf8(
            axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains("— Other isolate</title>"));

        let session = db.create_session(user_id, 900, 1).await.unwrap();
        let mut request = converted_request(Method::GET, "/-/instance/branding");
        request.headers_mut().insert(
            http::header::COOKIE,
            format!("{}={session}", aos_hub_model::auth::session::COOKIE_NAME)
                .parse()
                .unwrap(),
        );
        let response = worker_console_request(router.clone(), &svc, deps.clone(), request).await;
        assert_eq!(response.status(), StatusCode::OK);
        let html = String::from_utf8(
            axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains("— Other isolate</title>"));
        assert_eq!(html.matches("<title>").count(), 1);
        for expected in [
            "Other isolate",
            "Packages &amp; images",
            "Maintenance &lt;notice&gt;",
            "https://example.test/terms",
            "https://example.test/privacy",
            "https://example.test/support",
        ] {
            assert!(html.contains(expected), "missing {expected}");
        }

        let stale = svc
            .plan_set_instance_settings(
                Some(&bearer),
                pb::PlanSetInstanceSettingsRequest {
                    expected_resource_version: original.resource_version,
                    idempotency_key: "branding-stale".into(),
                    ..Default::default()
                },
            )
            .await;
        assert!(matches!(
            stale,
            Err(aos_hub_service::service::RpcError::FailedPrecondition(_))
        ));

        let current = svc
            .get_instance_settings(Some(&bearer), pb::GetInstanceSettingsRequest {})
            .await
            .unwrap();
        let plan = svc
            .plan_set_instance_settings(
                Some(&bearer),
                pb::PlanSetInstanceSettingsRequest {
                    clear: vec![
                        "site_title".into(),
                        "tagline".into(),
                        "announcement".into(),
                        "tos_url".into(),
                        "privacy_url".into(),
                        "support_url".into(),
                    ],
                    expected_resource_version: current.resource_version,
                    idempotency_key: "branding-reset".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap()
            .plan
            .unwrap();
        assert_eq!(plan.effects.len(), 6);
        svc.apply_set_instance_settings(
            Some(&bearer),
            pb::ApplyTopologyPlanRequest {
                plan_id: plan.plan_id,
                confirmation_hash: plan.confirmation_hash,
                idempotency_key: "branding-reset".into(),
            },
        )
        .await
        .unwrap();

        let response =
            worker_console_request(router, &svc, deps, converted_request(Method::GET, "/login"))
                .await;
        let html = String::from_utf8(
            axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains("— AOS Hub</title>"));
        assert!(!html.contains("class=\"announce\""));
        assert!(!html.contains("href=\"https://example.test/terms\""));
    }

    #[tokio::test]
    async fn worker_bridge_reaches_every_declared_console_route() {
        let _presentation = SITE_PRESENTATION.lock().await;

        let db = Arc::new(aos_hub_db::db::Database::open_in_memory().await.unwrap());
        let state = Arc::new(
            aos_hub_native::server::AppState::new(db, "http://worker.test".to_string()).await,
        );
        let deps = aos_hub_native::server::console_deps_for_worker_test(&state);
        let svc = worker_rpc_service(&state);
        let router = console_router(deps.clone());

        for route in route_manifest() {
            let flat = route.sample_path("missing");
            assert_worker_route(router.clone(), &svc, deps.clone(), route.methods, &flat).await;
            if route.is_registry() {
                let nested = route.sample_path("acme/infra/prod/cdn");
                assert_worker_route(router.clone(), &svc, deps.clone(), route.methods, &nested)
                    .await;
            }
        }
    }

    async fn assert_worker_route(
        router: axum::Router,
        svc: &RpcService,
        deps: ConsoleDeps,
        methods: RouteMethods,
        path: &str,
    ) {
        for method in [
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::HEAD,
            Method::OPTIONS,
            Method::TRACE,
            Method::CONNECT,
        ] {
            let declared = (method == Method::GET && methods.allows_get())
                || (method == Method::POST && methods.allows_post());
            let expected =
                console_contract_response(&deps, converted_request(method.clone(), path)).await;
            let response = worker_console_request(
                router.clone(),
                svc,
                deps.clone(),
                converted_request(method.clone(), path),
            )
            .await;
            assert!(
                response.extensions().get::<ConsoleRouteMatched>().is_some(),
                "Worker response for {method} {path} lacked the console-route sentinel"
            );
            assert_eq!(
                response.status(),
                expected.status(),
                "Worker bridge changed the console status for {method} {path}",
            );
            assert_eq!(
                response.headers().get(http::header::ALLOW),
                expected.headers().get(http::header::ALLOW),
                "Worker bridge changed the console Allow header for {method} {path}",
            );
            if declared {
                assert_ne!(
                    response.status(),
                    StatusCode::METHOD_NOT_ALLOWED,
                    "Worker rejected declared {method} for {path}"
                );
            } else {
                assert_eq!(
                    response.status(),
                    StatusCode::METHOD_NOT_ALLOWED,
                    "Worker did not recognize rejected {method} for {path}"
                );
                assert_eq!(
                    response
                        .headers()
                        .get(http::header::ALLOW)
                        .and_then(|value| value.to_str().ok()),
                    Some(methods.allow_header()),
                    "Worker route {path} returned the wrong Allow header for {method}",
                );
            }
        }
    }

    /// Builds a Hub whose control host also carries a root OCI route.
    ///
    /// Container delivery requires a root `hub_proxy` route that never serves
    /// Web, so on `route-probes.example.test` every non-reserved path first
    /// matches the route of `route-probes/route-probes`. `route-probes/fresh`
    /// is a visible registry with no route at all. `external_url` selects the
    /// control authority, so another origin turns the route host into a pure
    /// delivery authority.
    async fn control_host_with_root_oci_route(
        oci_route_enabled: bool,
        external_url: &str,
    ) -> Arc<aos_hub_native::server::AppState> {
        use aos_hub_db::db::EndpointHostInput;
        use aos_hub_db::db::EndpointRevisionSpec;
        use aos_hub_db::db::GrantResource;
        use aos_hub_db::db::NewSurfacePlacementSpec;
        use aos_hub_db::db::RouteSpec;
        use aos_hub_db::db::SurfaceTarget;
        use sha2::{Digest as _, Sha256};

        let db = Arc::new(aos_hub_db::db::Database::open_in_memory().await.unwrap());
        let org_id = db.create_org("route-probes", "Route probes").await.unwrap();
        let org = db.org_by_id(org_id).await.unwrap().unwrap();
        db.grant_consumer_scope(
            GrantResource::NetworkPolicy {
                id: "instance:public",
            },
            &org.stable_id,
            "explicit",
            "test",
            "request:worker-control-host-boundary",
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
        db.create_managed_registry(org_id, "", "fresh", "public", &[], false)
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
                "plan:worker-control-host-domain",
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
            "request:worker-endpoint-route-probes",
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
            "https://route-probes.example.test",
            1,
            &reservation_digest,
            &[(1, reservation_digest.to_vec())],
            None,
            "test",
        )
        .await
        .unwrap();

        Arc::new(aos_hub_native::server::AppState::new(db, external_url.to_string()).await)
    }

    /// Sends one browser read through the production Worker pipeline.
    async fn worker_browser_read(
        state: &Arc<aos_hub_native::server::AppState>,
        origin: &str,
        path: &str,
        accept: &str,
    ) -> (StatusCode, String) {
        let response = worker_browser_response(state, origin, path, accept, None).await;
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    /// Sends one browser read through the production Worker pipeline.
    async fn worker_browser_response(
        state: &Arc<aos_hub_native::server::AppState>,
        origin: &str,
        path: &str,
        accept: &str,
        cookie: Option<&str>,
    ) -> axum::response::Response {
        let deps = aos_hub_native::server::console_deps_for_worker_test(state);
        let svc = worker_rpc_service(state);
        let router = aos_hub_service::connect::router(Arc::new(worker_rpc_service(state)))
            .merge(console_router(deps.clone()));

        let url = url::Url::parse(&format!("{origin}{path}")).unwrap();
        let mut request = http::Request::builder()
            .method(Method::GET)
            .uri(url.as_str())
            .header(http::header::ACCEPT, accept);
        if let Some(cookie) = cookie {
            request = request.header(http::header::COOKIE, cookie);
        }
        let request = request
            .extension(
                aos_hub_service::connect::VerifiedTransport::from_verified_url(&url, "hub")
                    .unwrap(),
            )
            .body(Body::empty())
            .unwrap();
        worker_console_request(router, &svc, deps, request).await
    }

    #[tokio::test]
    async fn worker_bridge_marks_session_browse_responses_private() {
        let _presentation = SITE_PRESENTATION.lock().await;
        let control = "https://route-probes.example.test";
        let state = control_host_with_root_oci_route(true, control).await;

        for path in [
            "/",
            "/route-probes/fresh/-/docs",
            "/route-probes/fresh/-/missing",
        ] {
            let response = worker_browser_response(
                &state,
                control,
                path,
                "text/html",
                Some("__Host-aos_session=session-secret"),
            )
            .await;
            assert_eq!(
                response.headers()[http::header::CACHE_CONTROL],
                "private, no-store",
                "cache policy for {path}"
            );
            assert_eq!(
                response.headers()[http::header::VARY],
                "Authorization, Cookie",
                "credential variance for {path}"
            );
        }
    }

    #[tokio::test]
    async fn worker_control_authority_explains_registries_its_host_does_not_deliver() {
        let _presentation = SITE_PRESENTATION.lock().await;
        let control = "https://route-probes.example.test";
        let state = control_host_with_root_oci_route(true, control).await;

        let (status, html) =
            worker_browser_read(&state, control, "/route-probes/fresh/", "text/html").await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("no public route on this host yet"), "{html}");

        let (status, _) = worker_browser_read(
            &state,
            control,
            "/route-probes/fresh/-/packages",
            "text/html",
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, home) = worker_browser_read(&state, control, "/", "text/html").await;
        assert_eq!(status, StatusCode::OK);
        let fresh = home
            .split("<tr")
            .find(|row| row.contains("href=\"/route-probes/fresh/\""))
            .unwrap();
        assert!(fresh.contains("no route on this host"), "{fresh}");

        for (path, accept) in [
            ("/route-probes/missing/", "text/html"),
            ("/route-probes/fresh/", "application/json"),
        ] {
            let (status, _) = worker_browser_read(&state, control, path, accept).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path} {accept}");
        }
    }

    #[tokio::test]
    async fn worker_control_authority_explains_a_disabled_route() {
        let _presentation = SITE_PRESENTATION.lock().await;
        let state =
            control_host_with_root_oci_route(false, "https://route-probes.example.test").await;

        let (status, html) = worker_browser_read(
            &state,
            "https://route-probes.example.test",
            "/route-probes/route-probes/",
            "text/html",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("delivery route is disabled"), "{html}");
    }

    #[tokio::test]
    async fn worker_delivery_authority_still_requires_an_explicit_route() {
        let _presentation = SITE_PRESENTATION.lock().await;
        let state = control_host_with_root_oci_route(true, "https://hub.example.test").await;

        let (status, _) = worker_browser_read(
            &state,
            "https://route-probes.example.test",
            "/route-probes/fresh/",
            "text/html",
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (status, _) = worker_browser_read(
            &state,
            "https://elsewhere.example.test",
            "/route-probes/fresh/",
            "text/html",
        )
        .await;
        assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    }

    #[tokio::test]
    async fn rejects_a_body_before_nested_dispatch_can_buffer_past_its_limit() {
        let request = http::Request::builder()
            .method(Method::POST)
            .uri("/aos.hub.v1.RegistryService/GetRegistry")
            .body(Body::from(vec![0_u8; 1025]))
            .unwrap();

        let result = dispatch_nested_first(request, 1024, |_, _, _, _| async {
            panic!("oversized body reached nested dispatch")
        })
        .await;
        assert!(result.is_err());
    }

    #[test]
    fn machine_put_is_classified_without_body_inspection() {
        assert!(is_streaming_upload_request(
            &Method::PUT,
            &"/andyl/main/nar/object.nar".parse().unwrap()
        ));
        assert!(!is_streaming_upload_request(
            &Method::PUT,
            &"/andyl/main/-/settings/placements".parse().unwrap()
        ));
        assert!(!is_streaming_upload_request(
            &Method::PUT,
            &"/aos.hub.v1.RegistryService/UpdateRegistry"
                .parse()
                .unwrap()
        ));
        assert!(is_streaming_upload_request(
            &Method::POST,
            &"/andyl/main/nar/object.nar?uploadId=abc".parse().unwrap()
        ));
        assert!(is_streaming_upload_request(
            &Method::POST,
            &"/andyl/main/nar/object.nar?size=99&uploads"
                .parse()
                .unwrap()
        ));
        assert!(is_streaming_upload_request(
            &Method::PATCH,
            &"/v2/aos/blobs/uploads/upload-1".parse().unwrap()
        ));
    }

    #[test]
    fn typed_raw_uploads_keep_their_request_streams() {
        for path in [
            "/aos.hub.v1.PublishService/UploadObject/publication-1/42",
            "/aos.hub.v1.PublishService/UploadPart/upload-1/1",
            "/aos.hub.v1.BinaryCacheService/UploadObject/cache-1/ticket-1/object",
            "/aos.hub.v1.BinaryCacheService/UploadPart/upload-1/1",
        ] {
            assert!(is_streaming_upload_request(
                &Method::PUT,
                &path.parse().unwrap()
            ));
        }
    }

    #[tokio::test]
    async fn browser_get_reads_instance_settings_through_kv_hot_cache_before_sql() {
        use aos_hub_service::kv::{InMemoryKv, KvStore as _};

        let _presentation = SITE_PRESENTATION.lock().await;

        let db = Arc::new(aos_hub_db::db::Database::open_in_memory().await.unwrap());
        let state = Arc::new(
            aos_hub_native::server::AppState::new(
                Arc::clone(&db),
                "http://worker.test".to_string(),
            )
            .await,
        );
        let kv = Arc::new(InMemoryKv::new());
        let svc = worker_rpc_service(&state)
            .with_kv(Arc::clone(&kv) as Arc<dyn aos_hub_service::kv::KvStore>);

        // Pre-populate KV `cfg:instance` with a distinct title so we can verify
        // browser GET serves from KV rather than bypassing to SQL.
        let mut cached = db.instance_settings().await.unwrap();
        cached.site_title = Some("Cached Edge Hub Title".to_string());
        kv.put(
            "cfg:instance",
            &serde_json::to_vec(&cached).unwrap(),
            Some(60),
        )
        .await
        .unwrap();

        let mut deps = aos_hub_native::server::console_deps_for_worker_test(&state);
        deps.control = Some(Arc::new(worker_rpc_service(&state)));
        let router = console_router(deps.clone());
        let response =
            worker_console_request(router, &svc, deps, converted_request(Method::GET, "/login"))
                .await;
        assert_eq!(response.status(), StatusCode::OK);
        let html = String::from_utf8(
            axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains("— Cached Edge Hub Title</title>"), "{html}");

        // After KV eviction, `instance_settings_cached` falls back to SQL and repopulates KV.
        kv.delete("cfg:instance").await.unwrap();
        let fallback = svc.instance_settings_cached().await.unwrap();
        assert_ne!(
            fallback.site_title.as_deref(),
            Some("Cached Edge Hub Title")
        );
        assert!(kv.get("cfg:instance").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn worker_dispatch_stamps_security_headers_and_preserves_handler_csp() {
        let _presentation = SITE_PRESENTATION.lock().await;

        let db = Arc::new(aos_hub_db::db::Database::open_in_memory().await.unwrap());
        let state = Arc::new(
            aos_hub_native::server::AppState::new(
                Arc::clone(&db),
                "http://worker.test".to_string(),
            )
            .await,
        );
        let svc = worker_rpc_service(&state);
        let mut deps = aos_hub_native::server::console_deps_for_worker_test(&state);
        deps.control = Some(Arc::new(worker_rpc_service(&state)));
        let router = console_router(deps.clone());

        let login = worker_console_request(
            router.clone(),
            &svc,
            deps.clone(),
            converted_request(Method::GET, "/login"),
        )
        .await;
        assert_eq!(login.status(), StatusCode::OK);
        let login_csp = login.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert!(login_csp.contains("frame-ancestors 'none'"), "{login_csp}");
        // The passkey script is a static file, so no page allows inline scripts.
        assert!(!login_csp.contains("script-src"), "{login_csp}");
        assert_eq!(login.headers()[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(login.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");

        let api_404 = worker_console_request(
            router,
            &svc,
            deps,
            converted_request(Method::GET, "/missing-path"),
        )
        .await;
        assert_eq!(
            api_404.headers()[header::CONTENT_SECURITY_POLICY],
            "default-src 'self'; frame-ancestors 'none'"
        );
        assert_eq!(api_404.headers()[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(api_404.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    }
}
