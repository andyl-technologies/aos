//! Web-surface integration tests: security headers, the phase-1 browse
//! pages (search, calculator, health, releases), content negotiation,
//! and the autoindex fallback — all over the real router against a
//! signed fixture surface.

use crate::common;

use std::path::Path;
use std::sync::Arc;

use aos_hub_native::db::{Database, SurfaceTarget};
use aos_hub_native::fetch::LocalFsFetch;
use aos_hub_native::indexer::index_and_record;
use aos_hub_native::server::{AppState, router};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use tower::ServiceExt;

async fn get(app: &axum::Router, uri: &str) -> (StatusCode, axum::http::HeaderMap, String) {
    get_with_accept(app, uri, None).await
}

async fn get_with_accept(
    app: &axum::Router,
    uri: &str,
    accept: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut request = Request::builder()
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8420");
    if let Some(accept) = accept {
        request = request.header(header::ACCEPT, accept);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn disabled_container_browser_pages_render_configuration_state() {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    db.register_registry("empty", &[], false).await.unwrap();
    let mut state = AppState::new(db, "http://127.0.0.1:8420".into()).await;
    state.container_rollout = aos_hub_service::container_rollout::ContainerRollout::all_disabled();
    assert!(!state.container_rollout.pull);
    let app = router(Arc::new(state)).await;

    for page in [
        "containers",
        "containers/repositories",
        "containers/repository?repository=aos",
        "containers/tag?repository=aos&tag=edge",
        "containers/manifest?repository=aos&digest=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        let (status, headers, body) = get(&app, &format!("/empty/-/{page}")).await;

        assert_eq!(status, StatusCode::NOT_FOUND, "{page}");
        assert_eq!(headers[header::CONTENT_TYPE], "text/html; charset=utf-8");
        assert_eq!(headers[header::CACHE_CONTROL], "private, no-store");
        assert!(body.contains("Container browsing is not enabled for this Hub."));
        assert!(body.contains("Return to registries"));
        assert!(!body.contains("No containers match"));
    }

    let (status, _, body) = get(&app, "/missing/-/containers").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!body.contains("Container browsing"));
}

#[tokio::test]
async fn fresh_container_browser_is_enabled_and_renders_an_empty_catalog() {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    db.register_registry("empty", &[], false).await.unwrap();
    let state = AppState::new(db, "http://127.0.0.1:8420".into()).await;
    assert_eq!(
        state.container_rollout,
        aos_hub_service::container_rollout::ContainerRollout::all_enabled()
    );
    let app = router(Arc::new(state)).await;

    let (status, _, body) = get(&app, "/empty/-/containers").await;

    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("No containers match these filters."));
    assert!(!body.contains("This page is unavailable"));
}

#[tokio::test]
async fn unavailable_browser_data_is_a_page_and_not_an_empty_catalog() {
    use aos_hub_db::backend::Backend as _;
    use aos_hub_db::backend::SqlxBackend;

    let backend = SqlxBackend::connect_sqlite(":memory:").await.unwrap();
    let SqlxBackend::Sqlite(pool) = &backend else {
        panic!("expected SQLite test backend");
    };
    let writer = SqlxBackend::Sqlite(pool.clone());
    let db = Arc::new(Database::with_backend(Box::new(backend)).await.unwrap());
    db.register_registry("empty", &[], false).await.unwrap();
    let app = router(Arc::new(
        AppState::new(Arc::clone(&db), "http://127.0.0.1:8420".into()).await,
    ))
    .await;
    writer.execute("DROP TABLE releases", &[]).await.unwrap();

    let (status, headers, body) = get(&app, "/empty/-/packages").await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(headers.contains_key(header::RETRY_AFTER));
    assert_eq!(headers[header::CACHE_CONTROL], "private, no-store");
    assert!(body.contains("We could not load the content for this page."));
    assert!(!body.contains("No packages have been published"));
}

#[tokio::test]
async fn missing_pages_help_browsers_and_stay_empty_for_other_clients() {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let app = router(Arc::new(
        AppState::new(db, "http://127.0.0.1:8420".into()).await,
    ))
    .await;

    for path in ["/missing/", "/acme/missing", "/acme/missing/-/packages"] {
        let (status, headers, body) = get_with_accept(&app, path, Some("text/html")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(headers[header::CACHE_CONTROL], "private, no-store");
        assert!(body.contains("href=\"/login?next=%2F"), "{path}: {body}");

        let (status, _, body) = get_with_accept(&app, path, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(body.is_empty(), "{path}: {body}");
    }
}

/// Register and index a fixture surface, returning the served app + db.
async fn serve_fixture(surface: &Path, fixture: &common::Fixture) -> (axum::Router, Arc<Database>) {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    db.register_registry("demo", std::slice::from_ref(&fixture.trust_key), true)
        .await
        .unwrap();
    let registry = db.registry_by_slug("demo").await.unwrap().unwrap();
    let binding =
        common::create_instance_local_binding(&db, "fixture-origin", surface.to_str().unwrap())
            .await;
    let placement = common::create_ready_placement(
        &db,
        SurfaceTarget::Registry(registry.id),
        binding,
        "fixture-primary",
        "",
    )
    .await;
    common::configure_hub_route(
        &db,
        SurfaceTarget::Registry(registry.id),
        placement.id,
        &registry.owner_scope_key,
        "endpoint:web-fixture",
        "route:web-fixture",
        "/demo",
        "git",
    )
    .await;
    index_and_record(&db, &LocalFsFetch::new(surface), &registry)
        .await
        .unwrap();
    let app = router(Arc::new(
        AppState::new(Arc::clone(&db), "http://127.0.0.1:8420".into()).await,
    ))
    .await;
    (app, db)
}

/// A standard fixture whose `curl.toml` carries a custom homepage.
fn fixture_with_homepage(root: &Path, homepage: &str) -> common::Fixture {
    let fixture = common::Fixture::new(root);

    let registry_toml = fixture.put_blob(
        "[registry]\nname = \"demo\"\ndescription = \"Fixture registry\"\n\n\
         [caches]\nendpoint = \"https://cache.example.com/\"\n",
    );
    let keys_toml = fixture.put_blob(&format!(
        "schema = 1\n\n[[keys]]\nid = \"maintainer\"\nkey = \"{}\"\n",
        fixture.trust_key,
    ));
    let curl_toml = fixture.put_blob(&format!(
        "[package]\nname = \"curl\"\ndescription = \"URL transfers\"\nlicense = \"MIT\"\n\
         maintainer = \"aos\"\nhomepage = \"{homepage}\"\n\n[[versions]]\nversion = \"8.5.0\"\n\n\
         [versions.platforms.x86_64-linux]\nstore_path = \"/var/lib/store/h7j3k8l2m9n4-curl-8.5.0\"\n\
         nar_hash = \"sha256:aa\"\nnar_size = 10\nclosure_size = 20\n\
         source_drv = \"/var/lib/store/h7j3k8l2m9n4-curl-8.5.0.drv\"\n\
         source_nar_hash = \"sha256:bb\"\nreferences = []\n",
    ));
    let closure_blob = fixture.put_blob("h7j3k8l2m9n4\n");

    let bucket_c = fixture.put_tree(&[("100644", "curl.toml", curl_toml)]);
    let packages = fixture.put_tree(&[("40000", "c", bucket_c)]);
    let closures = fixture.put_tree(&[("100644", "h7j3k8l2m9n4", closure_blob)]);
    let root_tree = fixture.put_tree(&[
        ("100644", "keys.toml", keys_toml),
        ("100644", "registry.toml", registry_toml),
        ("40000", "closures", closures),
        ("40000", "packages", packages),
    ]);

    let commit = fixture.put_signed_commit(root_tree, "release 1.0.0");
    let release_tag = fixture.put_release_tag("1.0.0", commit);
    fixture.put_channel("stable", release_tag);
    fixture.put_refs(
        "stable",
        &[("stable", commit)],
        &[("1.0.0", release_tag, commit)],
    );
    fixture.put_nix_cache();
    fixture
}

/// The browse pages link `/_assets/style.css` + `/_assets/app.js`; the shared
/// browse router must serve them (so both the native hub and the Worker do, not
/// just the native hub — regression for them 404ing on the deployed Worker).
#[tokio::test]
async fn static_assets_are_served_by_the_shared_router() {
    let dir = tempfile::tempdir().unwrap();
    let surface = dir.path().join("surface");
    std::fs::create_dir_all(&surface).unwrap();
    let fixture = common::standard_registry(&surface);
    let (app, _db) = serve_fixture(&surface, &fixture).await;

    for (uri, ctype) in [
        ("/_assets/style.css", "text/css; charset=utf-8"),
        ("/_assets/app.js", "text/javascript; charset=utf-8"),
        ("/_assets/ref-composer.js", "text/javascript; charset=utf-8"),
        ("/_assets/ref-tray.js", "text/javascript; charset=utf-8"),
        ("/_assets/ref-snapshot.js", "text/javascript; charset=utf-8"),
        ("/_assets/theme.js", "text/javascript; charset=utf-8"),
        ("/_assets/passkey.js", "text/javascript; charset=utf-8"),
        ("/_assets/upload.js", "text/javascript; charset=utf-8"),
        ("/_assets/upload-cache.js", "text/javascript; charset=utf-8"),
        (
            "/_assets/upload-registry.js",
            "text/javascript; charset=utf-8",
        ),
        ("/_assets/upload.css", "text/css; charset=utf-8"),
        ("/_assets/geist-sans-variable.woff2", "font/woff2"),
        ("/_assets/geist-mono-variable.woff2", "font/woff2"),
        ("/_assets/OFL.txt", "text/plain; charset=utf-8"),
    ] {
        let (status, headers, body) = get(&app, uri).await;
        assert_eq!(status, StatusCode::OK, "{uri} must be served");
        assert_eq!(
            headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some(ctype),
            "{uri} content-type"
        );
        assert!(!body.is_empty(), "{uri} non-empty");

        if ctype == "font/woff2" {
            assert!(body.starts_with("wOF2"), "{uri} must contain a WOFF2 font");
            assert_eq!(
                headers.get(header::CACHE_CONTROL).unwrap(),
                "public, max-age=86400",
                "stable font URLs must expire after an upgrade"
            );
        }
    }

    let (_, _, page) = get(&app, "/demo/-/releases").await;
    let theme_script = page.find("/_assets/theme.js?v=").unwrap();
    let stylesheet = page.find("/_assets/style.css?v=").unwrap();
    assert!(
        theme_script < stylesheet,
        "saved appearance applies before paint"
    );
    assert!(page.contains("data-theme-toggle"));
}

#[tokio::test]
async fn security_headers_on_every_route_class() {
    let dir = tempfile::tempdir().unwrap();
    let surface = dir.path().join("surface");
    std::fs::create_dir_all(&surface).unwrap();
    let fixture = common::standard_registry(&surface);
    let (app, _db) = serve_fixture(&surface, &fixture).await;

    for uri in [
        "/",                                          // instance home
        "/demo/",                                     // registry page
        "/demo/-/packages",                           // /-/ page
        "/demo/HEAD",                                 // machine path
        "/_assets/style.css",                         // stylesheet
        "/_assets/geist-sans-variable.woff2",         // embedded font
        "/aos.hub.v1.RegistryService/ListRegistries", // RPC path
        "/demo/does-not-exist",                       // 404s carry the headers too
    ] {
        let (_, headers, _) = get(&app, uri).await;
        // The default CSP now carries `frame-ancestors 'none'` for
        // anti-clickjacking; `/demo/HEAD` is a non-document machine path, so it
        // keeps the strict default rather than the producer `sandbox` policy.
        assert_eq!(
            headers
                .get("content-security-policy")
                .and_then(|v| v.to_str().ok()),
            Some("default-src 'self'; frame-ancestors 'none'"),
            "CSP missing on {uri}"
        );
        assert_eq!(
            headers
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff"),
            "nosniff missing on {uri}"
        );
        // Defense-in-depth framing protection alongside frame-ancestors.
        assert_eq!(
            headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
            Some("DENY"),
            "X-Frame-Options missing on {uri}"
        );
    }
}

#[tokio::test]
async fn javascript_homepage_is_not_a_link() {
    let dir = tempfile::tempdir().unwrap();
    let surface = dir.path().join("surface");
    std::fs::create_dir_all(&surface).unwrap();
    let fixture = fixture_with_homepage(&surface, "javascript:alert(1)");
    let (app, _db) = serve_fixture(&surface, &fixture).await;

    let (status, _, body) = get(&app, "/demo/-/packages/curl?release=1.0.0").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !body.contains("href=\"javascript:"),
        "javascript: homepage must not become a link: {body}"
    );
    assert!(body.contains("javascript:alert(1)"), "shown as plain text");
}

#[tokio::test]
async fn channel_calculator_resolves_bucket() {
    let dir = tempfile::tempdir().unwrap();
    let surface = dir.path().join("surface");
    std::fs::create_dir_all(&surface).unwrap();
    let fixture = common::standard_registry(&surface);
    let (app, _db) = serve_fixture(&surface, &fixture).await;

    let (status, _, body) = get(&app, "/demo/-/channels/stable?bucket=0a").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("0x0A"), "{body}");
    assert!(
        body.contains("release <strong><a href=\"/demo/-/releases/1.0.0\">1.0.0</a></strong>"),
        "{body}"
    );
    assert!(
        body.contains(" hit\" title=\"bucket 0x0A (10) → 1.0.0\""),
        "{body}"
    );
    // The anti-rollback floor (recorded at index time) is shown.
    assert!(
        body.contains(
            "<span>Minimum allowed release</span><strong><a href=\"/demo/-/releases/1.0.0\">1.0.0</a></strong>"
        ),
        "{body}"
    );
}

#[tokio::test]
async fn package_search_filters_by_substring() {
    let dir = tempfile::tempdir().unwrap();
    let surface = dir.path().join("surface");
    std::fs::create_dir_all(&surface).unwrap();
    let fixture = common::standard_registry(&surface);
    let (app, _db) = serve_fixture(&surface, &fixture).await;

    // A bare term in the filter expression matches any field (substring).
    let (status, headers, _) = get(&app, "/demo/-/packages?filter=curl").await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
    let pinned = headers[header::LOCATION].to_str().unwrap();
    assert!(pinned.contains("release=1.0.0") && pinned.contains("filter=curl"));
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");

    let (status, _, body) = get(&app, "/demo/-/packages?release=1.0.0&filter=curl").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("1 of 1 packages matching"), "{body}");
    assert!(body.contains("/demo/-/packages/curl"), "{body}");

    let (status, _, body) = get(&app, "/demo/-/packages?release=1.0.0&filter=zzz").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("0 of 1 packages matching"), "{body}");
    assert!(!body.contains("/demo/-/packages/curl"), "{body}");

    // A field comparison filters by that attribute; an invalid expression is
    // surfaced as an error rather than applied.
    let (_, _, body) = get(
        &app,
        "/demo/-/packages?release=1.0.0&filter=license+%3D%3D+zzz",
    )
    .await;
    assert!(body.contains("0 of 1 packages matching"), "{body}");
    let (_, _, body) = get(&app, "/demo/-/packages?release=1.0.0&filter=license+%3D%3D").await;
    assert!(body.contains("filter error:"), "{body}");

    // Column sort: the descending closure header links to the ascending state.
    let (_, _, body) = get(&app, "/demo/-/packages?release=1.0.0&sort=closure&dir=desc").await;
    assert!(body.contains("sort=closure&amp;dir=asc"), "{body}");

    // The instance home searches registries the same way.
    let (_, _, body) = get(&app, "/?q=fixture").await;
    assert!(body.contains("1 of 1 registries match"), "{body}");
    let (_, _, body) = get(&app, "/?q=zzz").await;
    assert!(body.contains("0 of 1 registries match"), "{body}");
}

#[tokio::test]
async fn anonymous_browse_is_rate_limited_on_flat_and_nested_paths() {
    use aos_hub_native::ratelimit::BROWSE_SEARCH;

    let dir = tempfile::tempdir().unwrap();
    let surface = dir.path().join("surface");
    std::fs::create_dir_all(&surface).unwrap();
    let fixture = common::standard_registry(&surface);

    // One app, two registries indexed from the same surface: an instance-scoped
    // flat slug and an org-scoped registry that reaches the browser through
    // the nested resolver rather than the flat route.
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    db.register_registry("demo", std::slice::from_ref(&fixture.trust_key), true)
        .await
        .unwrap();
    let org = db.create_org("acme", "Acme").await.unwrap();
    db.create_managed_registry(
        org,
        "",
        "infra",
        "public",
        std::slice::from_ref(&fixture.trust_key),
        true,
    )
    .await
    .unwrap();
    for slug in ["demo", "acme/infra"] {
        let registry = db.registry_by_slug(slug).await.unwrap().unwrap();
        index_and_record(&db, &LocalFsFetch::new(&surface), &registry)
            .await
            .unwrap();
    }
    let app = router(Arc::new(
        AppState::new(Arc::clone(&db), "http://127.0.0.1:8420".into()).await,
    ))
    .await;

    // Tests share one process-wide-free limiter per AppState; with no
    // ConnectInfo every request keys on the same (empty) IP, so the per-IP
    // BrowseSearch budget is shared across the routes below. Exhaust it on the
    // flat packages route, then assert every browse entrypoint is 429'd.
    for _ in 0..BROWSE_SEARCH {
        let (status, _, _) = get(&app, "/demo/-/packages?release=1.0.0").await;
        assert_eq!(status, StatusCode::OK);
    }

    // Flat packages route: over budget now.
    let (status, headers, _) = get(&app, "/demo/-/packages?release=1.0.0").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.contains_key(header::RETRY_AFTER), "Retry-After set");

    // Nested-canonical packages route (org/registry/-/packages) is throttled
    // through the same per-IP budget.
    let (status, _, _) = get(&app, "/acme/infra/-/packages").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // The instance home (anonymous registry scan) shares the budget too.
    let (status, _, _) = get(&app, "/").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn registry_machine_paths_require_a_typed_publication() {
    let dir = tempfile::tempdir().unwrap();
    let surface = dir.path().join("surface");
    std::fs::create_dir_all(&surface).unwrap();
    let fixture = common::standard_registry(&surface);
    let (app, _db) = serve_fixture(&surface, &fixture).await;

    // Indexing is intentionally not publication. Neither a Git directory nor
    // a mutable channel pointer becomes servable merely because bytes happen
    // to exist on a placement; the typed publication transaction must record
    // exact object presence and atomically advance the current generation.
    let (status, _, _) = get(&app, "/demo/channels/stable/").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = get(&app, "/demo/channels/stable").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = get(&app, "/demo/channels/stable/00").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn releases_page_shows_pack_presence() {
    let dir = tempfile::tempdir().unwrap();
    let surface = dir.path().join("surface");
    std::fs::create_dir_all(&surface).unwrap();
    let fixture = common::standard_registry(&surface);
    // The per-release pack listing must exist *before* indexing — the
    // indexer probes it during the walk.
    std::fs::create_dir_all(surface.join("releases/1/0/0/objects/info")).unwrap();
    std::fs::write(
        surface.join("releases/1/0/0/objects/info/packs"),
        "P pack-aaaa.pack\n",
    )
    .unwrap();
    let (app, _db) = serve_fixture(&surface, &fixture).await;

    let (status, _, body) = get(&app, "/demo/-/releases").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("/demo/-/releases/1.0.0"), "{body}");
    assert!(body.contains("ago"), "tagged column carries a relative age");
    let (status, _, detail) = get(&app, "/demo/-/releases/1.0.0").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        detail.contains("Git pack") && detail.contains("Available"),
        "{detail}"
    );
    assert!(detail.contains("2026-02-02T02:40:00Z"), "{detail}");
}

#[tokio::test]
async fn registry_home_carries_setup_snippets_and_fingerprints() {
    let dir = tempfile::tempdir().unwrap();
    let surface = dir.path().join("surface");
    std::fs::create_dir_all(&surface).unwrap();
    let fixture = common::standard_registry(&surface);
    let (app, _db) = serve_fixture(&surface, &fixture).await;

    let (status, _, body) = get(&app, "/demo/").await;
    assert_eq!(status, StatusCode::OK);
    // All three setup snippets.
    assert!(
        body.contains("apm registry add http://127.0.0.1:8420/demo/"),
        "{body}"
    );
    assert!(
        body.contains("aos.apm.registries.&quot;demo&quot;"),
        "{body}"
    );
    assert!(body.contains("trustKeys"), "{body}");
    // The canonical anonymous delivery facade is also the advertised
    // binary-cache endpoint; the cache remains an implementation behind it.
    assert!(
        body.contains("substituters = http://127.0.0.1:8420/demo"),
        "{body}"
    );
    // Registry SSH trust anchors are not Nix narinfo public keys. This fixture
    // has no configured cache signer, so setup must not invent a Nix key.
    assert!(!body.contains("trusted-public-keys ="), "{body}");
    // The pinned anchor appears in full and as a SHA256: fingerprint.
    assert!(body.contains(&fixture.trust_key), "{body}");
    assert!(body.contains("SHA256:"), "{body}");
    // Index evidence remains in the footer; rollouts describe the live channel.
    assert!(body.contains("indexed <time "), "{body}");
    assert!(body.contains("256/256 buckets"), "{body}");

    let (status, _, package) = get(&app, "/demo/-/packages/curl?release=1.0.0").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        package.contains("apm registry add http://127.0.0.1:8420/demo/"),
        "{package}"
    );
    assert!(
        package.contains("--tag 1.0.0")
            && package.contains("apm install curl --registry demo-1.0.0"),
        "{package}"
    );
}

#[tokio::test]
async fn registry_root_content_negotiates() {
    let dir = tempfile::tempdir().unwrap();
    let surface = dir.path().join("surface");
    std::fs::create_dir_all(&surface).unwrap();
    let fixture = common::standard_registry(&surface);
    let (app, _db) = serve_fixture(&surface, &fixture).await;

    // Browsers (and Accept-less clients like curl) get the HTML page.
    let (status, _, body) = get_with_accept(&app, "/demo/", Some("text/html")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Fixture registry"));
    let (status, _, _) = get(&app, "/demo/").await;
    assert_eq!(status, StatusCode::OK);

    // A non-HTML Accept without a committed index.html is 406.
    let (status, _, _) = get_with_accept(&app, "/demo/", Some("application/json")).await;
    assert_eq!(status, StatusCode::NOT_ACCEPTABLE);

    // A loose index.html on a placement does not replace the Hub-owned Web
    // surface. Producer files are never an implicit fallback response.
    std::fs::write(surface.join("index.html"), "<!DOCTYPE html>static page\n").unwrap();
    let (status, _, _) = get_with_accept(&app, "/demo/", Some("application/json")).await;
    assert_eq!(status, StatusCode::NOT_ACCEPTABLE);
}

/// Generated producer files cannot shadow the Hub-owned registry Web surface.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn generated_web_surface_cannot_shadow_hub_browse() {
    use aos_registry_authoring::registry::webgen::{WebConfig, generate_web_surface};

    let dir = tempfile::tempdir().unwrap();
    let surface = dir.path().join("surface");
    std::fs::create_dir_all(&surface).unwrap();
    let fixture = common::standard_registry(&surface);
    let (app, _db) = serve_fixture(&surface, &fixture).await;

    // Build a committed registry tree on disk and generate the web surface
    // straight into the served surface root (origin-only files alongside the
    // git/cache surface), exactly as `apr web generate --output <surface>`
    // would for a file:// binding.
    let committed = dir.path().join("committed");
    std::fs::create_dir_all(committed.join("packages").join("c")).unwrap();
    std::fs::write(
        committed.join("registry.toml"),
        "[registry]\nname = \"demo\"\ndescription = \"Fixture registry\"\n",
    )
    .unwrap();
    std::fs::write(
        committed.join("packages").join("c").join("curl.toml"),
        "[package]\nname = \"curl\"\ndescription = \"URL transfers\"\nlicense = \"MIT\"\n\
         maintainer = \"aos\"\nhomepage = \"https://curl.se\"\n\n[[versions]]\nversion = \"8.5.0\"\n\n\
         [versions.platforms.x86_64-linux]\nstore_path = \"/var/lib/store/h7j3k8l2m9n4-curl-8.5.0\"\n\
         nar_hash = \"sha256:aa\"\nnar_size = 10\nclosure_size = 20\n\
         source_drv = \"\"\nsource_nar_hash = \"\"\nreferences = []\n",
    )
    .unwrap();
    generate_web_surface(&committed, &surface, WebConfig::default()).unwrap();

    for path in [
        "/demo/index.html",
        "/demo/web/index.json",
        "/demo/browse/curl.html",
    ] {
        let (status, _, _) = get(&app, path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "loose producer path {path}");
    }

    // Indexed metadata is still presented by the canonical Hub renderer.
    let (status, headers, body) = get(&app, "/demo/-/packages/curl?release=1.0.0").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert!(body.contains("curl"), "{body}");
    assert!(body.contains("x86_64-linux"), "{body}");
}

/// Loose producer JS and colocated cache objects are not registry capabilities.
#[tokio::test]
async fn registry_route_rejects_unpublished_web_and_cache_paths() {
    let dir = tempfile::tempdir().unwrap();
    let surface = dir.path().join("surface");
    std::fs::create_dir_all(&surface).unwrap();
    let fixture = common::standard_registry(&surface);
    // The fixture wrote a signed narinfo + nix-cache surface; add a producer
    // JS file under the producer-writable `web/` prefix (the exact bytes a
    // `publish`-scoped uploader could PUT through the facade).
    std::fs::create_dir_all(surface.join("web")).unwrap();
    std::fs::write(
        surface.join("web").join("app.js"),
        b"fetch('/account').then(r=>r.text())",
    )
    .unwrap();
    let (app, _db) = serve_fixture(&surface, &fixture).await;

    let (status, _, _) = get(&app, "/demo/web/app.js").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A registry no longer doubles as its associated binary cache. Nix clients
    // use an explicit cache route. Published byte-faithful delivery and range
    // behavior are exercised by the signed-image end-to-end suite.
    let (status, _, _) = get(&app, "/demo/h7j3k8l2m9n4.narinfo").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// The no-JS managed-cache home and protocol surface use the final typed route.
#[tokio::test]
async fn cache_browse_and_uninventoried_nar_fail_closed_over_plain_http() {
    let root = tempfile::tempdir().unwrap();
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let org = db.create_org("acme", "Acme, Inc.").await.unwrap();
    let binding =
        common::create_local_binding(&db, org, "primary", root.path().to_str().unwrap()).await;
    let cache = db
        .create_binary_cache(
            Some(org),
            "acme-cache",
            "Acme Cache",
            "public",
            40,
            "zstd",
            true,
        )
        .await
        .unwrap();
    let placement = common::create_ready_placement(
        &db,
        SurfaceTarget::BinaryCache(cache),
        binding,
        "primary",
        "nix_cache",
    )
    .await;
    let owner_scope = db
        .binary_cache_by_id(cache)
        .await
        .unwrap()
        .unwrap()
        .owner_scope_key;
    common::configure_hub_route(
        &db,
        SurfaceTarget::BinaryCache(cache),
        placement.id,
        &owner_scope,
        "endpoint:cache-web-fixture",
        "route:cache-web-fixture",
        "/acme-cache",
        "nix_cache",
    )
    .await;
    // A loose NAR is deliberately not inventory evidence.
    let nar_dir = root.path().join("cache/nar");
    std::fs::create_dir_all(&nar_dir).unwrap();
    std::fs::write(nar_dir.join("test.nar"), b"unpublished nar bytes").unwrap();

    let app = router(Arc::new(
        AppState::new(Arc::clone(&db), "http://127.0.0.1:8420".into()).await,
    ))
    .await;

    // Home page: a no-JS HTML summary naming the cache.
    let (status, _, home) = get(&app, "/acme-cache/").await;
    assert_eq!(status, StatusCode::OK, "cache home: {home}");
    assert!(
        home.contains("<!DOCTYPE html>") && home.contains("Acme Cache"),
        "{home}"
    );

    // nix-cache-info is generated from the cache config.
    let (status, _, info) = get(&app, "/acme-cache/nix-cache-info").await;
    assert_eq!(status, StatusCode::OK);
    assert!(info.contains("StoreDir: /nix/store"), "{info}");

    // Immutable cache objects require exact inventory presence. A file copied
    // behind the controller's back is not served, with or without a query or
    // Range header.
    let (status, _, _) = get(&app, "/acme-cache/nar/test.nar?explore").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _headers, _) = get(&app, "/acme-cache/nar/test.nar").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/acme-cache/nar/test.nar")
                .header(header::HOST, "127.0.0.1:8420")
                .header(header::RANGE, "bytes=0-3")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

/// The unified streaming cache-read path gates a non-public cache: an anonymous
/// machine read of a `private` cache's narinfo is refused (never `200`), the same
/// `require_cache_read` gate the Worker applies — visibility is enforced before
/// any byte streams. (A public cache serves anonymously, asserted above.)
#[tokio::test]
async fn private_cache_machine_read_is_gated_on_the_streaming_path() {
    let root = tempfile::tempdir().unwrap();
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let org = db.create_org("acme", "Acme, Inc.").await.unwrap();
    let binding =
        common::create_local_binding(&db, org, "primary", root.path().to_str().unwrap()).await;
    let cache = db
        .create_binary_cache(Some(org), "priv-cache", "Priv", "private", 40, "zstd", true)
        .await
        .unwrap();
    let placement = common::create_ready_placement(
        &db,
        SurfaceTarget::BinaryCache(cache),
        binding,
        "primary",
        "pc",
    )
    .await;
    let owner_scope = db
        .binary_cache_by_id(cache)
        .await
        .unwrap()
        .unwrap()
        .owner_scope_key;
    common::configure_hub_route(
        &db,
        SurfaceTarget::BinaryCache(cache),
        placement.id,
        &owner_scope,
        "endpoint:private-cache-web-fixture",
        "route:private-cache-web-fixture",
        "/priv-cache",
        "nix_cache",
    )
    .await;
    // Put the narinfo on the surface too, so a missing gate would actually serve.
    std::fs::create_dir_all(root.path().join("pc")).unwrap();
    std::fs::write(
        root.path().join("pc/aaaa.narinfo"),
        b"StorePath: /nix/store/aaaa-x-1.0\n",
    )
    .unwrap();

    let app = router(Arc::new(
        AppState::new(Arc::clone(&db), "http://127.0.0.1:8420".into()).await,
    ))
    .await;

    // Anonymous machine read of the private cache's narinfo must NOT serve bytes.
    let (status, _, _) = get(&app, "/priv-cache/aaaa.narinfo").await;
    assert_ne!(
        status,
        StatusCode::OK,
        "private cache must gate anonymous reads"
    );
}

#[tokio::test]
async fn org_slug_redirect_hides_private_registries_and_supports_org_caches_and_unicode() {
    use aos_hub_native::auth::session::COOKIE_NAME;

    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let org = db.create_org("acme", "Acme").await.unwrap();
    let org_row = db.org_by_id(org).await.unwrap().unwrap();
    let _priv_reg = db
        .create_managed_registry(org, "", "secret", "private", &[], false)
        .await
        .unwrap();
    let _org_cache = db
        .create_binary_cache(
            Some(org),
            "acme/nix-cache",
            "Acme Nix Cache",
            "public",
            40,
            "zstd",
            true,
        )
        .await
        .unwrap();
    let user = db.create_user("member@acme.test", None).await.unwrap();
    db.grant_membership("user", user, &org_row.stable_id, "viewer")
        .await
        .unwrap();
    let secret = db.create_session(user, 3_600, 1).await.unwrap();
    let app = router(Arc::new(
        AppState::new(Arc::clone(&db), "http://127.0.0.1:8420".into()).await,
    ))
    .await;

    // Anonymous GET /acme/secret must NOT disclose the private registry via 308.
    let (status, _, _) = get(&app, "/acme/secret").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Authorized member gets the canonical slash redirect.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/acme/secret")
                .header(header::HOST, "127.0.0.1:8420")
                .header(header::COOKIE, format!("{COOKIE_NAME}={secret}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(resp.headers()[header::LOCATION], "/acme/secret/");

    // Visible org-owned binary cache also redirects cleanly.
    let (status, headers, _) = get(&app, "/acme/nix-cache").await;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(headers[header::LOCATION], "/acme/nix-cache/");

    // Non-ASCII single-segment slug percent-encodes cleanly without panicking.
    let (status, headers, _) = get(&app, "/caf%C3%A9").await;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(headers[header::LOCATION], "/caf%C3%A9/");
}

#[tokio::test]
async fn private_cache_direct_scope_grant_and_cookie_closure_browse_work() {
    use aos_hub_native::auth::session::COOKIE_NAME;

    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let org = db.create_org("acme", "Acme").await.unwrap();
    let cache_id = db
        .create_binary_cache(
            Some(org),
            "scoped-cache",
            "Scoped Cache",
            "private",
            40,
            "zstd",
            true,
        )
        .await
        .unwrap();
    let cache = db.binary_cache_by_id(cache_id).await.unwrap().unwrap();
    let hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    // Grant viewer directly at the cache scope (NOT the org scope).
    let user = db
        .create_user("cache-reader@acme.test", None)
        .await
        .unwrap();
    db.grant_membership("user", user, &cache.scope_key, "viewer")
        .await
        .unwrap();
    let secret = db.create_session(user, 3_600, 1).await.unwrap();
    let app = router(Arc::new(
        AppState::new(Arc::clone(&db), "http://127.0.0.1:8420".into()).await,
    ))
    .await;

    // Anonymous visitor gets 404.
    let (anon_status, _, _) = get(&app, &format!("/scoped-cache/-/closure/{hash}")).await;
    assert_eq!(anon_status, StatusCode::NOT_FOUND);

    // Cookie-authenticated user with direct cache-scope Read grant can view home & closure.
    for path in [
        "/scoped-cache/".to_string(),
        format!("/scoped-cache/-/closure/{hash}"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&path)
                    .header(header::HOST, "127.0.0.1:8420")
                    .header(header::COOKIE, format!("{COOKIE_NAME}={secret}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "expected 200 on {path}");
    }
}

#[tokio::test]
async fn browse_enforces_sso_policy_for_private_registries() {
    use aos_hub_native::auth::session::COOKIE_NAME;
    use aos_hub_native::db::{IdpConfigRecord, SessionAuthentication};

    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let org = db.create_org("acme", "Acme").await.unwrap();
    let org_row = db.org_by_id(org).await.unwrap().unwrap();
    let _priv_reg = db
        .create_managed_registry(org, "", "internal-reg", "internal", &[], false)
        .await
        .unwrap();
    db.upsert_idp_config(&IdpConfigRecord {
        org_id: org,
        issuer: "https://idp.acme.test".into(),
        authorization_endpoint: "https://idp.acme.test/authorize".into(),
        token_endpoint: "https://idp.acme.test/token".into(),
        jwks_uri: "https://idp.acme.test/jwks".into(),
        client_id: "hub-client".into(),
        client_secret_enc: None,
        scopes: "openid email profile".into(),
        groups_claim: None,
        role_map_json: "{}".into(),
        default_role: "viewer".into(),
        allow_jit: true,
        enforce_sso: true,
        resource_version: 1,
        incarnation_id: None,
        mutation_plan_id: None,
    })
    .await
    .unwrap();
    let user = db.create_user("sso-user@acme.test", None).await.unwrap();
    db.grant_membership("user", user, &org_row.stable_id, "viewer")
        .await
        .unwrap();

    let local_secret = db
        .create_session_with_authentication(user, 3_600, 1, &SessionAuthentication::Password)
        .await
        .unwrap();
    let sso_secret = db
        .create_session_with_authentication(
            user,
            3_600,
            1,
            &SessionAuthentication::Oidc("https://idp.acme.test".into()),
        )
        .await
        .unwrap();

    let app = router(Arc::new(
        AppState::new(Arc::clone(&db), "http://127.0.0.1:8420".into()).await,
    ))
    .await;

    // Local password session violates SSO policy and cannot read internal registry.
    let local_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/acme/internal-reg/")
                .header(header::HOST, "127.0.0.1:8420")
                .header(header::COOKIE, format!("{COOKIE_NAME}={local_secret}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(local_resp.status(), StatusCode::NOT_FOUND);

    // Matching OIDC session can read it.
    let sso_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/acme/internal-reg/")
                .header(header::HOST, "127.0.0.1:8420")
                .header(header::COOKIE, format!("{COOKIE_NAME}={sso_secret}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sso_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn releases_alias_redirects_temporarily_with_307() {
    let dir = tempfile::tempdir().unwrap();
    let surface = dir.path().join("surface");
    std::fs::create_dir_all(&surface).unwrap();
    let fixture = common::standard_registry(&surface);
    let (app, _db) = serve_fixture(&surface, &fixture).await;

    let (status, headers, _) = get(&app, "/demo/-/releases?release=stable").await;
    assert_eq!(status, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(headers[header::LOCATION], "/demo/-/releases/1.0.0");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
}

#[tokio::test]
async fn releases_page_paginates_via_http_query_parameter() {
    let db = Arc::new(Database::open_in_memory().await.unwrap());
    let reg = db.register_registry("many-rel", &[], false).await.unwrap();
    let releases: Vec<aos_hub_db::db::ReleaseRow> = (0..65)
        .map(|index| aos_hub_db::db::ReleaseRow {
            semver: format!("2026.9.{index}"),
            tag_oid: format!("tag-{index:04}"),
            commit_oid: format!("{index:040x}"),
            signer: Some("signer".into()),
            tagged_at: Some(1_700_000_000 + index),
            pack_present: true,
        })
        .collect();
    db.apply_snapshot(
        reg,
        &aos_hub_db::db::IndexSnapshot {
            commit: "a".repeat(40),
            name: "Many releases".into(),
            releases,
            ..aos_hub_db::db::IndexSnapshot::default()
        },
    )
    .await
    .unwrap();
    let app = router(Arc::new(
        AppState::new(Arc::clone(&db), "http://127.0.0.1:8420".into()).await,
    ))
    .await;

    let (status, _, page1) = get(&app, "/many-rel/-/releases").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page1.matches("class=\"release-version\"").count(), 50);
    assert!(page1.contains("page 1 of 2"));
    assert!(page1.contains("href=\"/many-rel/-/releases?page=2\""));

    let (status, _, page2) = get(&app, "/many-rel/-/releases?page=2").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page2.matches("class=\"release-version\"").count(), 15);
    assert!(page2.contains("page 2 of 2"));
    assert!(page2.contains("href=\"/many-rel/-/releases?page=1\""));
}
