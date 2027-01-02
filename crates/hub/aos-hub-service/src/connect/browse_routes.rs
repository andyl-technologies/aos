//! Human browse pages, static assets, crawler documents, and read-only browse JSON routes.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};

use crate::service::RpcService;
use crate::web::browse::{self, Rendered};
use crate::web::chrome::SessionIndicator;
use crate::web::host_delivery::HostRoutes;
use crate::web::session::resolve_session_from_headers;

use super::routing::{RegistryDocument, private_control_response, registry_document_path};
use super::transport::{
    SharedState, auth_header, error_response, from_state, send_bridge, text_plain_response,
};

/// The reserved human-namespace marker segment (`/{slug}/-/…`).
///
/// Browse pages and the JSON read API live under this segment so they can never
/// be shadowed by the machine surface that owns the registry root.
pub(super) const BROWSE_MARKER: &str = "-";

/// Validates and percent-encodes one canonical slug segment for redirect URLs.
///
/// Rejects empty, dot, slash, backslash, and ASCII control-byte segments so
/// constructing a `Location` header can never panic or inject header bytes.
pub(super) fn encode_redirect_segment(segment: &str) -> Option<String> {
    if segment.is_empty()
        || segment == "."
        || segment == ".."
        || segment
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b == b'/' || b == b'\\')
    {
        return None;
    }
    let mut encoded = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    Some(encoded)
}

fn redirect_response(status: StatusCode, location: String, no_store: bool) -> Response {
    let Ok(location) = HeaderValue::try_from(location) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let mut response = status.into_response();
    response.headers_mut().insert(header::LOCATION, location);
    if no_store {
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

pub(super) fn browse_response(rendered: Rendered) -> Response {
    match rendered {
        Rendered::Html(body) => (
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (
                    header::CONTENT_SECURITY_POLICY,
                    "default-src 'self'; frame-ancestors 'none'",
                ),
                (header::X_FRAME_OPTIONS, "DENY"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            body,
        )
            .into_response(),
        Rendered::PrivateHtml(body) => (
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (
                    header::CONTENT_SECURITY_POLICY,
                    "default-src 'self'; frame-ancestors 'none'",
                ),
                (header::X_FRAME_OPTIONS, "DENY"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                (header::CACHE_CONTROL, "private, no-store"),
                (header::VARY, "Cookie, Authorization"),
            ],
            body,
        )
            .into_response(),
        Rendered::ProducerHtml(body) => (
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CONTENT_SECURITY_POLICY, "sandbox"),
                (header::X_FRAME_OPTIONS, "DENY"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            body,
        )
            .into_response(),
        Rendered::Text(body) => (
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            body,
        )
            .into_response(),
        Rendered::Json(body) => {
            ([(header::CONTENT_TYPE, "application/json")], body).into_response()
        }
        Rendered::PrivateJson(body) => (
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "private, no-store"),
                (header::VARY, "Cookie, Authorization"),
            ],
            body,
        )
            .into_response(),
        Rendered::RevalidatedJson { body, etag } => (
            [
                (header::CONTENT_TYPE.as_str(), "application/json".to_owned()),
                (
                    header::CACHE_CONTROL.as_str(),
                    "public, max-age=60, must-revalidate".to_owned(),
                ),
                (header::ETAG.as_str(), format!("\"{etag}\"")),
                ("x-aos-publication-revision", etag),
                ("x-aos-visibility-revision", "public".to_owned()),
            ],
            body,
        )
            .into_response(),
        Rendered::ImmutableJson { body, etag } => (
            [
                (header::CONTENT_TYPE.as_str(), "application/json".to_owned()),
                (
                    header::CACHE_CONTROL.as_str(),
                    "public, max-age=31536000, immutable".to_owned(),
                ),
                (header::ETAG.as_str(), format!("\"{etag}\"")),
                ("x-aos-publication-revision", etag),
                ("x-aos-visibility-revision", "public".to_owned()),
            ],
            body,
        )
            .into_response(),
        Rendered::Redirect(location) => {
            redirect_response(StatusCode::PERMANENT_REDIRECT, location, false)
        }
        Rendered::TemporaryRedirect(location) => {
            redirect_response(StatusCode::TEMPORARY_REDIRECT, location, true)
        }
        Rendered::TooManyRequests(retry_after) => (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, retry_after.max(1).to_string())],
            "rate limit exceeded",
        )
            .into_response(),
        Rendered::BadRequest(message) => (StatusCode::BAD_REQUEST, message).into_response(),
        Rendered::NotFound => StatusCode::NOT_FOUND.into_response(),
        Rendered::NotAcceptable => StatusCode::NOT_ACCEPTABLE.into_response(),
        Rendered::ServiceUnavailable => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        // The one page that uses this is a feature an administrator left off,
        // so waiting and retrying would not help.
        Rendered::PageUnavailable(message) => crate::web::status_pages::not_offered(message),
    }
}

/// Keeps unavailable browser content inside the page shell without changing API errors.
pub(super) fn browse_page_response(rendered: Rendered) -> Response {
    match rendered {
        Rendered::ServiceUnavailable => crate::web::status_pages::unavailable(
            "We could not load the content for this page. Please try again later.",
        ),
        Rendered::TooManyRequests(retry_after) => {
            crate::web::status_pages::rate_limited(retry_after)
        }
        Rendered::BadRequest(message) => {
            crate::web::status_pages::bad_request("This address isn't valid", &message)
        }
        other => browse_response(other),
    }
}

/// Answers a request for missing or hidden content.
///
/// Browsers get a page that offers a sign-in or a search. Other clients keep
/// the empty `404` they already handle. The answer never depends on whether
/// the content exists.
async fn page_not_found(svc: &RpcService, headers: &HeaderMap, path: &str) -> Response {
    let wants_page = headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|accept| accept.contains("text/html"));
    if !wants_page {
        return StatusCode::NOT_FOUND.into_response();
    }

    let session = match resolve_session_from_headers(&svc.db, headers).await {
        Ok(Some(resolved)) => SessionIndicator::signed_in(resolved.email),
        _ => SessionIndicator::anonymous(),
    };
    let return_to = crate::web::console::safe_return_path(Some(path));
    crate::web::status_pages::not_found(&session, return_to)
}

/// Rebuilds the encoded address of a browse page from its decoded parts.
fn browse_path(slug: &str, rest: &str) -> String {
    let encode = |path: &str| {
        path.split('/')
            .map(crate::web::listing::urlencode)
            .collect::<Vec<_>>()
            .join("/")
    };
    if rest.is_empty() {
        format!("/{}/", encode(slug))
    } else {
        format!("/{}/{BROWSE_MARKER}/{}", encode(slug), encode(rest))
    }
}

/// Renders a page whose failure must also be visible to monitors and crawlers.
///
/// Unlike [`browse_page_response`], unavailable content answers 503 along with
/// the explanation, because an unreadable Hub must not look like an empty one.
pub(super) fn failing_page_response(rendered: Rendered) -> Response {
    let failed = matches!(rendered, Rendered::ServiceUnavailable);
    let mut response = browse_page_response(rendered);
    if failed {
        *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    }
    response
}

/// Answers a search as JSON when the client accepts it, or else as a page.
///
/// Results depend on who asks, so no shared cache may keep either form.
pub(super) async fn search_response(
    svc: &RpcService,
    headers: &HeaderMap,
    query: Option<&str>,
) -> Response {
    let as_json = headers
        .get(header::ACCEPT)
        .and_then(|accept| accept.to_str().ok())
        .is_some_and(|accept| accept.contains("application/json") && !accept.contains("text/html"));
    let raw_query = query;
    let query = browse::BrowseQuery::parse(raw_query);
    let registry_scope = raw_query.and_then(|raw| {
        url::form_urlencoded::parse(raw.as_bytes())
            .find_map(|(k, v)| (k == "registry").then(|| v.into_owned()))
    });
    let rendered = crate::web::search::search(
        svc,
        headers,
        query.q.as_deref(),
        query.release.as_deref(),
        registry_scope.as_deref(),
        as_json,
    )
    .await;

    let mut response = if as_json {
        browse_response(rendered)
    } else {
        failing_page_response(rendered)
    };
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    response.headers_mut().insert(
        header::VARY,
        HeaderValue::from_static("Accept, Authorization, Cookie"),
    );
    response
}

/// Prevents credential-dependent browse responses from entering shared caches.
pub(super) fn apply_browse_cache_policy(headers: &HeaderMap, response: Response) -> Response {
    let credentialed = headers.contains_key(header::AUTHORIZATION)
        || crate::web::session::session_secret_from_headers(headers).is_some();
    if credentialed {
        private_control_response(response)
    } else {
        response
    }
}

/// Applies the resolved resource visibility before considering credentials.
pub(super) fn apply_browse_resource_cache_policy(
    headers: &HeaderMap,
    response: Response,
    restricted: bool,
) -> Response {
    if restricted {
        private_control_response(response)
    } else {
        apply_browse_cache_policy(headers, response)
    }
}

/// Dispatch a `GET` browse request under `/{slug}/-/{*rest}` to the matching
/// session-aware [`browse`] handler.
///
/// Splits the reserved `/-/` tail into its page or `api/…` route and calls the
/// corresponding [`browse`] read. The HTML pages resolve the request's session
/// (so the masthead reflects the login and the visibility matrix admits the
/// caller's internal/granted-private registries) and honor the
/// `?q`/`?filter`/`?sort`/`?dir`/`?page`/`?bucket` controls parsed from `query`;
/// the `/-/api/…` JSON reads stay bearer-only. This is the *same* code the
/// native hub now serves — the divergence between the two shells is gone.
///
/// `host_routes` is the dispatcher's route table for the request host. The
/// control-plane router passes it so the registry home can report delivery
/// status; a page reached through a matched delivery route passes `None`.
pub(super) async fn browse_dispatch(
    svc: Arc<RpcService>,
    headers: HeaderMap,
    slug: String,
    rest: String,
    query: Option<String>,
    host_routes: Option<HostRoutes>,
) -> Response {
    let q = browse::BrowseQuery::parse(query.as_deref());
    // A cache slug routes to the managed-cache browse pages (caches and
    // registries share the `/{slug}/…` namespace but are disjoint slugs).
    if matches!(svc.db.binary_cache_by_slug(&slug).await, Ok(Some(_))) {
        let rendered = match rest.strip_prefix("api/") {
            Some("objects") => browse::api_cache_objects(&svc, &slug, &q).await,
            Some(_) => Rendered::NotFound,
            None => match rest.as_str() {
                "" => browse::cache_home(&svc, &headers, &slug).await,
                "objects" => browse::cache_objects(&svc, &headers, &slug, &q).await,
                other => {
                    if let Some(hash) = other.strip_prefix("objects/").filter(|h| !h.is_empty()) {
                        browse::cache_object(&svc, &headers, &slug, hash).await
                    } else if let Some(hash) =
                        other.strip_prefix("closure/").filter(|h| !h.is_empty())
                    {
                        browse::cache_closure(&svc, &headers, &slug, hash).await
                    } else {
                        Rendered::NotFound
                    }
                }
            },
        };
        let response = if rest.starts_with("api/") {
            browse_response(rendered)
        } else if matches!(rendered, Rendered::NotFound) {
            page_not_found(&svc, &headers, &browse_path(&slug, &rest)).await
        } else {
            browse_page_response(rendered)
        };
        return apply_browse_cache_policy(&headers, response);
    }
    let api_auth = auth_header(&headers);
    let api_rest = rest
        .strip_prefix("api/v1/")
        .or_else(|| rest.strip_prefix("api/"));
    let rendered = match api_rest {
        Some(api) => match api {
            "registry" => browse::api_registry(&svc, &slug).await,
            "packages" => browse::api_packages(&svc, &slug).await,
            "abilities" => {
                browse::api_release_ability_graph(&svc, api_auth.as_deref(), &slug, &q).await
            }
            "docs/search" => {
                browse::api_documentation_search(&svc, api_auth.as_deref(), &slug, &q).await
            }
            "docs/schema" => {
                browse::api_documentation_schema(&svc, api_auth.as_deref(), &slug).await
            }
            "channels" => browse::api_channels(&svc, &slug).await,
            "releases" => browse::api_releases(&svc, &slug).await,
            other => {
                if let Some(digest) = other
                    .strip_prefix("documentation/")
                    .filter(|digest| !digest.is_empty() && !digest.contains('/'))
                {
                    browse::api_documentation_artifact(&svc, api_auth.as_deref(), &slug, digest)
                        .await
                } else if let Some(name) = other
                    .strip_prefix("packages/")
                    .filter(|name| !name.is_empty())
                {
                    if let Some((package, suffix)) = name.split_once('/') {
                        match suffix {
                            "documentation" => {
                                browse::api_package_documentation(
                                    &svc,
                                    api_auth.as_deref(),
                                    &slug,
                                    package,
                                    &q,
                                )
                                .await
                            }
                            "abilities" => {
                                browse::api_package_ability_reference(
                                    &svc,
                                    api_auth.as_deref(),
                                    &slug,
                                    package,
                                    &q,
                                )
                                .await
                            }
                            "options" => {
                                browse::api_package_options(
                                    &svc,
                                    api_auth.as_deref(),
                                    &slug,
                                    package,
                                    &q,
                                )
                                .await
                            }
                            "compare" => {
                                browse::api_documentation_compare(
                                    &svc,
                                    api_auth.as_deref(),
                                    &slug,
                                    package,
                                    &q,
                                )
                                .await
                            }
                            option if option.starts_with("options/") => {
                                browse::api_package_option(
                                    &svc,
                                    api_auth.as_deref(),
                                    &slug,
                                    package,
                                    option.trim_start_matches("options/"),
                                    &q,
                                )
                                .await
                            }
                            _ => Rendered::NotFound,
                        }
                    } else {
                        browse::api_package(&svc, &slug, name).await
                    }
                } else if let Some(selection) = documentation_selection(other, "docs/") {
                    browse::api_documentation(
                        &svc,
                        api_auth.as_deref(),
                        &slug,
                        selection.0,
                        selection.1,
                        selection.2,
                    )
                    .await
                } else {
                    Rendered::NotFound
                }
            }
        },
        None => match rest.as_str() {
            "" => browse::registry_home(&svc, &headers, &slug, host_routes.as_ref()).await,
            "packages" => browse::packages(&svc, &headers, &slug, &q).await,
            "abilities" => browse::abilities(&svc, &headers, &slug, &q).await,
            "docs/children" => {
                crate::web::documentation_browser::browse(&svc, &headers, &slug, &q, true).await
            }
            "docs" => browse::documentation_search(&svc, &headers, &slug, &q).await,
            "images" => browse::images(&svc, &headers, &slug, &q).await,
            "containers" => browse::containers(&svc, &headers, &slug, &q).await,
            "containers/repositories" => {
                browse::container_repositories(&svc, &headers, &slug, &q).await
            }
            "containers/repository" => {
                browse::container_repository(&svc, &headers, &slug, &q).await
            }
            "containers/tag" => browse::container_tag(&svc, &headers, &slug, &q).await,
            "containers/manifest" => browse::container_manifest(&svc, &headers, &slug, &q).await,
            "channels" => browse::channels(&svc, &headers, &slug, &q).await,
            "releases" | "releases/compare" => browse::releases(&svc, &headers, &slug, &q).await,
            // Diagnostics moved to settings, which checks permissions itself.
            "health" => Rendered::Redirect(format!("/{slug}/-/settings")),
            other => {
                if let Some(name) = other.strip_prefix("packages/").filter(|n| !n.is_empty()) {
                    browse::package(&svc, &headers, &slug, name, &q).await
                } else if let Some(package) = other
                    .strip_prefix("docs/")
                    .and_then(|rest| rest.strip_suffix("/compare"))
                    .filter(|package| !package.is_empty() && !package.contains('/'))
                {
                    browse::documentation_compare(&svc, &headers, &slug, package, &q).await
                } else if let Some(package) = other
                    .strip_prefix("docs/")
                    .filter(|package| !package.is_empty() && !package.contains('/'))
                {
                    browse::documentation_package(&svc, &headers, &slug, package, &q).await
                } else if let Some(selection) = documentation_selection(other, "docs/") {
                    browse::documentation(
                        &svc,
                        &headers,
                        &slug,
                        selection.0,
                        selection.1,
                        selection.2,
                        &q,
                    )
                    .await
                } else if let Some(name) = other.strip_prefix("channels/").filter(|n| !n.is_empty())
                {
                    browse::channel(&svc, &headers, &slug, name, &q).await
                } else if let Some(version) = other
                    .strip_prefix("releases/")
                    .filter(|version| !version.is_empty() && !version.contains('/'))
                {
                    browse::release(&svc, &headers, &slug, version).await
                } else {
                    Rendered::NotFound
                }
            }
        },
    };
    let response = if api_rest.is_some() {
        let mut response = browse_response(rendered);
        if api_auth.is_some() {
            // Exact document identity never grants another caller read access.
            // Credentialed reads must not inherit public immutable cache policy.
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            );
            response.headers_mut().insert(
                header::VARY,
                HeaderValue::from_static("Cookie, Authorization"),
            );
        }
        response
    } else if matches!(rendered, Rendered::NotFound) {
        page_not_found(&svc, &headers, &browse_path(&slug, &rest)).await
    } else {
        browse_page_response(rendered)
    };
    apply_browse_cache_policy(&headers, response)
}

pub(super) fn documentation_selection<'a>(
    path: &'a str,
    prefix: &str,
) -> Option<(&'a str, &'a str, &'a str)> {
    let mut segments = path.strip_prefix(prefix)?.split('/');
    let package = segments.next().filter(|segment| !segment.is_empty())?;
    let version = segments.next().filter(|segment| !segment.is_empty())?;
    let platform = segments.next().filter(|segment| !segment.is_empty())?;
    segments
        .next()
        .is_none()
        .then_some((package, version, platform))
}

/// Mounts static assets, crawler documents, and no-JS browse pages onto `r`.
pub(super) fn mount_browse_routes(mut r: Router<SharedState>) -> Router<SharedState> {
    // First-party static assets (`/_assets/*`) the browse pages + console
    // link. Served from the shared router so the Worker exposes them too
    // (otherwise its CSS/JS/fonts 404).
    use crate::web::assets;
    use crate::web::runtime_documentation;
    r = r
        .route(
            "/-/runtime-abilities",
            get(|State(state): State<SharedState>, headers: HeaderMap| {
                let svc = from_state(state);
                send_bridge(async move {
                    let session = browse::session_indicator(&svc, &headers).await;
                    runtime_documentation::viewer_with_session(&session)
                })
            })
            .post(
                |State(state): State<SharedState>, headers: HeaderMap, body: axum::body::Bytes| {
                    let svc = from_state(state);
                    send_bridge(async move {
                        let session = browse::session_indicator(&svc, &headers).await;
                        runtime_documentation::preview_with_session(body, &session)
                    })
                },
            ),
        )
        .route(
            "/-/search",
            get(
                |State(state): State<SharedState>, headers: HeaderMap, uri: axum::http::Uri| {
                    let svc = from_state(state);
                    send_bridge(async move { search_response(&svc, &headers, uri.query()).await })
                },
            ),
        )
        .route(
            "/-/api/runtime-documentation",
            post(runtime_documentation::inspect),
        )
        .route(
            "/_assets/runtime-documentation.js",
            get(runtime_documentation::script),
        )
        .route("/_assets/style.css", get(assets::stylesheet))
        .route("/_assets/app.js", get(assets::app_js))
        .route("/_assets/ref-composer.js", get(assets::ref_composer_js))
        .route("/_assets/ref-tray.js", get(assets::ref_tray_js))
        .route("/_assets/ref-snapshot.js", get(assets::ref_snapshot_js))
        .route("/_assets/theme.js", get(assets::theme_js))
        .route("/_assets/hub.css", get(assets::hub_css))
        .route("/_assets/hub.js", get(assets::hub_js))
        .route("/_assets/passkey.js", get(assets::passkey_js))
        .route("/_assets/upload.js", get(assets::upload_js))
        .route("/_assets/upload-cache.js", get(assets::upload_cache_js))
        .route(
            "/_assets/upload-registry.js",
            get(assets::upload_registry_js),
        )
        .route("/_assets/upload.css", get(assets::upload_css))
        .route("/_assets/{asset}", get(assets::versioned_asset))
        .route("/_assets/geist-sans-variable.woff2", get(assets::font_sans))
        .route("/_assets/geist-mono-variable.woff2", get(assets::font_mono))
        .route("/_assets/OFL.txt", get(assets::font_license));
    // Crawler-control and LLM-summary documents, served from the shared
    // router so both shells expose identical output. The per-registry forms gate on
    // public visibility inside the service (a non-public registry's document
    // is a `404`). Each is `text/plain` with a one-hour cache.
    r = r
        .route(
            "/robots.txt",
            get(|State(state): State<SharedState>| {
                let svc = from_state(state);
                send_bridge(async move {
                    match svc.serve_root_robots().await {
                        Ok(body) => text_plain_response(body),
                        Err(err) => error_response(&err),
                    }
                })
            }),
        )
        .route(
            "/llms.txt",
            get(|State(state): State<SharedState>| {
                let svc = from_state(state);
                send_bridge(async move {
                    match svc.serve_root_llms().await {
                        Ok(body) => text_plain_response(body),
                        Err(err) => error_response(&err),
                    }
                })
            }),
        )
        .route(
            "/{slug}/robots.txt",
            get(
                |State(state): State<SharedState>, Path(slug): Path<String>| {
                    let svc = from_state(state);
                    send_bridge(async move {
                        match svc.serve_registry_robots(&slug).await {
                            Ok(Some(body)) => text_plain_response(body),
                            Ok(None) => StatusCode::NOT_FOUND.into_response(),
                            Err(err) => error_response(&err),
                        }
                    })
                },
            ),
        )
        .route(
            "/{slug}/llms.txt",
            get(
                |State(state): State<SharedState>, Path(slug): Path<String>| {
                    let svc = from_state(state);
                    send_bridge(async move {
                        match svc.serve_registry_llms(&slug).await {
                            Ok(Some(body)) => text_plain_response(body),
                            Ok(None) => StatusCode::NOT_FOUND.into_response(),
                            Err(err) => error_response(&err),
                        }
                    })
                },
            ),
        );
    // The no-JS browse surface: the hub home, the `/{slug}/-/…` pages, and
    // the `/{slug}/-/api/…` JSON read API. The reserved `/-/` namespace is
    // control-plane-only and cannot be shadowed by a route. The
    // bare `/{slug}/-/` registry-home route is registered
    // alongside the `/{slug}/-/{*rest}` wildcard because axum does not match
    // an empty `{*rest}` capture.
    r = r.route(
        "/",
        get(
            |State(state): State<SharedState>,
             headers: HeaderMap,
             host_routes: Option<Extension<HostRoutes>>,
             uri: axum::http::Uri| {
                let svc = from_state(state);
                send_bridge(async move {
                    let q = browse::BrowseQuery::parse(uri.query());
                    let host_routes = host_routes.map(|Extension(routes)| routes);
                    let rendered = browse::home(&svc, &headers, &q, host_routes.as_ref()).await;
                    let response = failing_page_response(rendered);
                    apply_browse_cache_policy(&headers, response)
                })
            },
        ),
    );
    // `/{slug}` (no trailing slash) permanently redirects to `/{slug}/` so
    // the registry root has one canonical, slash-terminated URL.
    r = r.route(
        "/{slug}",
        get(|headers: HeaderMap, Path(slug): Path<String>| {
            send_bridge(async move {
                let Some(encoded) = encode_redirect_segment(&slug) else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                let response = browse_response(Rendered::Redirect(format!("/{encoded}/")));
                apply_browse_cache_policy(&headers, response)
            })
        }),
    );
    r = r.route(
        "/{org}/{registry}",
        get(
            |State(state): State<SharedState>,
             headers: HeaderMap,
             Path((org, registry)): Path<(String, String)>| {
                let svc = from_state(state);
                send_bridge(async move {
                    let (Some(encoded_org), Some(encoded_registry)) = (
                        encode_redirect_segment(&org),
                        encode_redirect_segment(&registry),
                    ) else {
                        return StatusCode::NOT_FOUND.into_response();
                    };
                    let slug = format!("{org}/{registry}");
                    let redirect_location = format!("/{encoded_org}/{encoded_registry}/");
                    let missing_path = redirect_location.clone();
                    let missing = page_not_found(&svc, &headers, &missing_path);
                    let (response, restricted) = match svc.db.registry_by_slug(&slug).await {
                        Ok(Some(registry)) => {
                            if browse::can_read_registry(&svc, &registry, &headers).await {
                                (
                                    browse_response(Rendered::Redirect(redirect_location)),
                                    registry.visibility != "public",
                                )
                            } else {
                                (missing.await, false)
                            }
                        }
                        Ok(None) => match svc.db.binary_cache_by_slug(&slug).await {
                            Ok(Some(cache)) => {
                                if browse::can_read_cache(&svc, &cache, &headers).await {
                                    (
                                        browse_response(Rendered::Redirect(redirect_location)),
                                        cache.visibility != "public",
                                    )
                                } else {
                                    (missing.await, false)
                                }
                            }
                            Ok(None) => (missing.await, false),
                            Err(_) => (StatusCode::SERVICE_UNAVAILABLE.into_response(), false),
                        },
                        Err(_) => (StatusCode::SERVICE_UNAVAILABLE.into_response(), false),
                    };
                    apply_browse_resource_cache_policy(&headers, response, restricted)
                })
            },
        ),
    );
    // The registry home is served both at `/{slug}/` (the canonical,
    // slash-terminated root the rich pages link to) and at the marker form
    // `/{slug}/-/`; both dispatch to the registry-home browse read, which
    // content-negotiates HTML vs the machine `index.html` pointer.
    let registry_home = |State(state): State<SharedState>,
                         headers: HeaderMap,
                         host_routes: Option<Extension<HostRoutes>>,
                         Path(slug): Path<String>,
                         uri: axum::http::Uri| {
        let svc = from_state(state);
        send_bridge(browse_dispatch(
            svc,
            headers,
            slug,
            String::new(),
            uri.query().map(str::to_owned),
            host_routes.map(|Extension(routes)| routes),
        ))
    };
    r = r.route("/{slug}/", get(registry_home));
    r = r.route(&format!("/{{slug}}/{BROWSE_MARKER}/"), get(registry_home));
    r = r.route(
        &format!("/{{slug}}/{BROWSE_MARKER}/{{*rest}}"),
        get(
            |State(state): State<SharedState>,
             headers: HeaderMap,
             host_routes: Option<Extension<HostRoutes>>,
             Path((slug, rest)): Path<(String, String)>,
             uri: axum::http::Uri| {
                let svc = from_state(state);
                send_bridge(browse_dispatch(
                    svc,
                    headers,
                    slug,
                    rest,
                    uri.query().map(str::to_owned),
                    host_routes.map(|Extension(routes)| routes),
                ))
            },
        ),
    );
    let organization_registry_home = |State(state): State<SharedState>,
                                      headers: HeaderMap,
                                      host_routes: Option<Extension<HostRoutes>>,
                                      Path((org, registry)): Path<(String, String)>,
                                      uri: axum::http::Uri| {
        let svc = from_state(state);
        send_bridge(browse_dispatch(
            svc,
            headers,
            format!("{org}/{registry}"),
            String::new(),
            uri.query().map(str::to_owned),
            host_routes.map(|Extension(routes)| routes),
        ))
    };
    r = r.route("/{org}/{registry}/", get(organization_registry_home));
    r = r.route(
        &format!("/{{org}}/{{registry}}/{BROWSE_MARKER}/"),
        get(organization_registry_home),
    );
    r = r.route(
        &format!("/{{org}}/{{registry}}/{BROWSE_MARKER}/{{*rest}}"),
        get(
            |State(state): State<SharedState>,
             headers: HeaderMap,
             host_routes: Option<Extension<HostRoutes>>,
             Path((org, registry, rest)): Path<(String, String, String)>,
             uri: axum::http::Uri| {
                let svc = from_state(state);
                send_bridge(browse_dispatch(
                    svc,
                    headers,
                    format!("{org}/{registry}"),
                    rest,
                    uri.query().map(str::to_owned),
                    host_routes.map(|Extension(routes)| routes),
                ))
            },
        ),
    );
    // Project-nested registry slugs have arbitrary depth. Axum wildcard
    // routes overlap the explicit one- and two-segment browse routes, so
    // unmatched GETs are decoded here after those more-specific routes
    // have had first refusal. Delivery middleware still handles machine
    // paths before routing; this fallback owns only nested registry homes
    // and the reserved `/-/` browse namespace.
    r = r.fallback(
        |State(state): State<SharedState>,
         method: Method,
         headers: HeaderMap,
         host_routes: Option<Extension<HostRoutes>>,
         uri: axum::http::Uri| {
            let svc = from_state(state);
            let host_routes = host_routes.map(|Extension(routes)| routes);
            send_bridge(async move {
                if method != Method::GET {
                    return StatusCode::NOT_FOUND.into_response();
                }
                let nested = uri.path().trim_start_matches('/');
                if let Some((slug, document)) = registry_document_path(nested) {
                    return match document {
                        RegistryDocument::Robots => match svc.serve_registry_robots(slug).await {
                            Ok(Some(body)) => text_plain_response(body),
                            Ok(None) => StatusCode::NOT_FOUND.into_response(),
                            Err(err) => error_response(&err),
                        },
                        RegistryDocument::Llms => match svc.serve_registry_llms(slug).await {
                            Ok(Some(body)) => text_plain_response(body),
                            Ok(None) => StatusCode::NOT_FOUND.into_response(),
                            Err(err) => error_response(&err),
                        },
                    };
                }
                let marker = format!("/{BROWSE_MARKER}/");
                if let Some((slug, rest)) = nested.split_once(&marker) {
                    if slug.is_empty() || !slug.contains('/') {
                        return page_not_found(&svc, &headers, uri.path()).await;
                    }
                    return browse_dispatch(
                        svc,
                        headers,
                        slug.to_string(),
                        rest.to_string(),
                        uri.query().map(str::to_owned),
                        host_routes,
                    )
                    .await;
                }
                let Some(slug) = nested.strip_suffix('/').filter(|slug| slug.contains('/')) else {
                    return page_not_found(&svc, &headers, uri.path()).await;
                };
                browse_dispatch(
                    svc,
                    headers,
                    slug.to_string(),
                    String::new(),
                    uri.query().map(str::to_owned),
                    host_routes,
                )
                .await
            })
        },
    );
    r
}
