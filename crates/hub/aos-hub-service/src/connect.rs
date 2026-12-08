//! The shared Connect-JSON `axum` router for the `aos.hub.v1` API.
//!
//! The registry-hub RPC surface uses a single transport on both deployment
//! targets: **Connect-JSON** — the Connect protocol's JSON encoding — over
//! plain `axum` handlers. The native hub mounts this router via `axum::serve`;
//! the Cloudflare Worker mounts the *same* router via
//! `axum-cloudflare-adapter`. The `connectrpc` server runtime (hyper/tokio) is
//! not used on the registry path at all, so this compiles to
//! `wasm32-unknown-unknown`.
//!
//! # Wire format
//!
//! Each method is one route: `POST /aos.hub.v1.{Service}/{Method}`. The
//! request body is the JSON-encoded request message; the success response is
//! the JSON-encoded response message with `200 OK`. An error is the Connect
//! error envelope with the matching HTTP status:
//!
//! ```text
//! POST /aos.hub.v1.RegistryService/GetRegistry
//! Content-Type: application/json
//! Connect-Protocol-Version: 1
//! { "slug": "acme/cdn" }
//!   -> 200 { "registry": { "slug": "acme/cdn", … } }
//!   -> 404 { "code": "not_found", "message": "registry not found" }
//! ```
//!
//! An empty request body is accepted and decoded as the default message (the
//! Connect convention for no-argument calls). The bearer JWT, when present,
//! rides in the `Authorization` header and is verified inside
//! [`RpcService`]; these handlers are pure
//! transport glue.

mod instance_oci;

use std::sync::Arc;

use aos_hub_api::{CONNECT_PROTOCOL_VERSION, CONNECT_PROTOCOL_VERSION_HEADER};
use axum::body::Bytes;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
#[cfg(not(target_arch = "wasm32"))]
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use serde::de::DeserializeOwned;
use serde::Serialize;
use unicode_normalization::UnicodeNormalization as _;

use crate::service::ReadAuthorization;
use crate::service::RegistryServeOutcome;
use crate::service::RpcError;
use crate::service::RpcService;
use crate::web::browse;
use crate::web::browse::Rendered;
use crate::web::host_delivery::HostRoutes;

/// The reserved human-namespace marker segment (`/{slug}/-/…`).
///
/// Browse pages and the JSON read API live under this segment so they can never
/// be shadowed by the machine surface that owns the registry root.
const BROWSE_MARKER: &str = "-";
const DOMAIN_PROBE_PATH: &str = "/.well-known/aos-domain-probe";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DomainProbeQuery {
    nonce: String,
}

/// Canonical Connect namespace for placement collection reads.
const LIST_PLACEMENTS_PATH: &str = "/aos.hub.v1.TopologyService/ListPlacements";
/// Canonical Connect namespace for one placement read.
const GET_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/GetPlacement";
/// Canonical Connect namespace for placement creation.
const PLAN_CREATE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/PlanCreatePlacement";
/// Canonical Connect namespace for placement creation-plan application.
const CREATE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/CreatePlacement";
/// Canonical Connect namespace for mutable placement updates.
const PLAN_UPDATE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/PlanUpdatePlacement";
/// Canonical Connect namespace for placement update-plan application.
const UPDATE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/UpdatePlacement";
/// Canonical Connect namespace for the desired/observed authority view.
const GET_WRITE_AUTHORITY_PATH: &str = "/aos.hub.v1.TopologyService/GetWriteAuthority";
/// Canonical Connect namespace for immutable promotion planning.
const PLAN_PROMOTE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/PlanPromotePlacement";
/// Canonical Connect namespace for promotion-plan application.
const PROMOTE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/PromotePlacement";
/// Canonical Connect namespace for controller authority observations.
const REPORT_WRITE_AUTHORITY_PATH: &str =
    "/aos.hub.v1.TopologyControllerService/ReportWriteAuthority";
/// Canonical Connect namespace for explicit read-only planning.
const PLAN_REMOVE_WRITE_AUTHORITY_PATH: &str =
    "/aos.hub.v1.TopologyService/PlanRemoveWriteAuthority";
/// Canonical Connect namespace for explicit read-only plan application.
const REMOVE_WRITE_AUTHORITY_PATH: &str = "/aos.hub.v1.TopologyService/RemoveWriteAuthority";
/// Canonical Connect namespace for placement drain planning.
const PLAN_DRAIN_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/PlanDrainPlacement";
/// Canonical Connect namespace for placement drain application.
const DRAIN_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/DrainPlacement";
/// Canonical Connect namespace for placement drain-cancellation planning.
const PLAN_CANCEL_PLACEMENT_DRAIN_PATH: &str =
    "/aos.hub.v1.TopologyService/PlanCancelPlacementDrain";
/// Canonical Connect namespace for placement drain-cancellation application.
const CANCEL_PLACEMENT_DRAIN_PATH: &str = "/aos.hub.v1.TopologyService/CancelPlacementDrain";
/// Canonical Connect namespace for placement deletion plans/applies.
const PLAN_DELETE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/PlanDeletePlacement";
/// Canonical Connect namespace for placement deletion-plan application.
const DELETE_PLACEMENT_PATH: &str = "/aos.hub.v1.TopologyService/DeletePlacement";

/// Maximum buffered body size for every unary Connect request on both shells.
pub const CONNECT_REQUEST_BODY_LIMIT_BYTES: usize = 8 * 1024 * 1024;

#[cfg(target_arch = "wasm32")]
use send_wrapper::SendWrapper;

// --- The wasm `Send` bridge ---------------------------------------------------
//
// `axum`'s `Handler` and `Router` state demand `Send + Sync`, but the Worker's
// Worker-backed `RpcService` is `?Send` (its runtime futures hold
// non-`Send` JS values). On the single-threaded Worker that is sound, so a
// `SendWrapper` (which is unconditionally `Send + Sync` and panics only if
// touched off its origin thread — impossible with one thread) bridges the gap.
// On native, where threads are real, the bridge is the identity: the service is
// genuinely `Send + Sync`.

/// The axum state type carrying the shared service, made `Send + Sync`.
#[cfg(not(target_arch = "wasm32"))]
type SharedState = Arc<RpcService>;
/// See the native definition — `SendWrapper`-wrapped on the wasm32 Worker.
#[cfg(target_arch = "wasm32")]
type SharedState = SendWrapper<Arc<RpcService>>;

/// Wrap the service as axum state (identity on native, `SendWrapper` on wasm).
#[cfg(not(target_arch = "wasm32"))]
fn into_state(svc: Arc<RpcService>) -> SharedState {
    svc
}
/// See the native definition.
#[cfg(target_arch = "wasm32")]
fn into_state(svc: Arc<RpcService>) -> SharedState {
    SendWrapper::new(svc)
}

/// Recover the `Arc<RpcService>` from axum state (identity on native).
#[cfg(not(target_arch = "wasm32"))]
fn from_state(state: SharedState) -> Arc<RpcService> {
    state
}
/// See the native definition — `take()` is sound on the single-threaded Worker.
#[cfg(target_arch = "wasm32")]
fn from_state(state: SharedState) -> Arc<RpcService> {
    state.take()
}

/// Make a handler future satisfy axum's `Send` bound (identity on native).
#[cfg(not(target_arch = "wasm32"))]
fn send_bridge<F: std::future::Future>(fut: F) -> F {
    fut
}
/// See the native definition — `SendWrapper` makes the `?Send` future `Send`.
#[cfg(target_arch = "wasm32")]
fn send_bridge<F: std::future::Future>(fut: F) -> SendWrapper<F> {
    SendWrapper::new(fut)
}

/// Build a `text/plain; charset=utf-8` `200` response with a one-hour public
/// cache, for the generated `robots.txt` / `llms.txt` documents.
fn text_plain_response(body: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        body,
    )
        .into_response()
}

/// Render an [`RpcError`] as the Connect-JSON error envelope plus HTTP status.
///
/// When structured reason or retry metadata is available, attaches a standard
/// Connect `details` entry (`type: "aos.hub.v1.ErrorDetail"`, unpadded base64
/// protobuf `value`, and ProtoJSON `debug`) and emits `Retry-After` on `429`
/// (`resource_exhausted`) and `503` (`unavailable`).
fn error_response(err: &RpcError) -> Response {
    use base64::Engine as _;

    let status =
        StatusCode::from_u16(err.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut payload = serde_json::Map::new();
    payload.insert(
        "code".to_string(),
        serde_json::Value::String(err.code().to_string()),
    );
    payload.insert(
        "message".to_string(),
        serde_json::Value::String(err.message().to_string()),
    );
    if let Some(detail) = err.wire_detail() {
        let encoded = base64::engine::general_purpose::STANDARD_NO_PAD
            .encode(aos_hub_api::encode_error_detail(&detail));
        let mut entry = serde_json::Map::new();
        entry.insert(
            "type".to_string(),
            serde_json::Value::String("aos.hub.v1.ErrorDetail".to_string()),
        );
        entry.insert("value".to_string(), serde_json::Value::String(encoded));
        if let Ok(debug) = serde_json::to_value(&detail) {
            entry.insert("debug".to_string(), debug);
        }
        payload.insert(
            "details".to_string(),
            serde_json::Value::Array(vec![serde_json::Value::Object(entry)]),
        );
    }

    let mut response = (status, Json(serde_json::Value::Object(payload))).into_response();
    if matches!(
        status,
        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
    )
        && let Some(retry_after_secs) = err.retry_after_secs()
            && let Ok(value) = HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
                response.headers_mut().insert(header::RETRY_AFTER, value);
            }
    response
}

/// Pull the raw `Authorization` header value, if present and ASCII.
///
/// Returned owned so it can cross the `await` in the dispatched call without
/// borrowing the request's [`HeaderMap`]. [`RpcService`] does the `Bearer`
/// parsing and JWT verification.
fn auth_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// Decode a Connect-JSON request body into the typed request message.
///
/// An empty body decodes as the default message (Connect's no-argument
/// convention). A malformed body is an `invalid_argument`.
fn decode_request<Req: DeserializeOwned>(body: &Bytes) -> Result<Req, RpcError> {
    let bytes: &[u8] = if body.is_empty() { b"{}" } else { body };
    serde_json::from_slice(bytes).map_err(|e| RpcError::invalid(format!("decode request: {e}")))
}

/// Validates the headers required by a Connect unary JSON request.
#[allow(clippy::result_large_err)]
fn validate_connect_headers(headers: &HeaderMap) -> Result<(), Response> {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response())?;
    let media_type = content_type
        .split(';')
        .next()
        .map(str::trim)
        .unwrap_or_default();
    if !media_type.eq_ignore_ascii_case("application/json") {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response());
    }

    let mut encodings = headers.get_all(header::CONTENT_ENCODING).iter();
    if let Some(encoding) = encodings.next()
        && (encodings.next().is_some() || !encoding.as_bytes().eq_ignore_ascii_case(b"identity")) {
            return Err(error_response(&RpcError::Unimplemented(
                "unsupported Content-Encoding; supported encodings: identity".to_string(),
            )));
        }

    let mut versions = headers.get_all(CONNECT_PROTOCOL_VERSION_HEADER).iter();
    let version = versions
        .next()
        .ok_or_else(|| error_response(&RpcError::invalid("missing Connect-Protocol-Version: 1")))?;
    if versions.next().is_some() || version.as_bytes() != CONNECT_PROTOCOL_VERSION.as_bytes() {
        return Err(error_response(&RpcError::invalid(
            "Connect-Protocol-Version must occur once with value 1",
        )));
    }
    Ok(())
}

/// Drive one unary Connect-JSON call: decode → invoke `call` → encode.
///
/// `call` receives the shared service, the owned `Authorization` header, and the
/// decoded request, and returns the service result. Success encodes as a JSON
/// `200`; an [`RpcError`] encodes as the Connect error envelope.
async fn unary<Req, Resp, F, Fut>(
    svc: Arc<RpcService>,
    headers: HeaderMap,
    body: Bytes,
    call: F,
) -> Response
where
    Req: DeserializeOwned + 'static,
    Resp: Serialize + 'static,
    F: FnOnce(Arc<RpcService>, Option<String>, Req) -> Fut,
    Fut: std::future::Future<Output = Result<Resp, RpcError>>,
{
    if let Err(response) = validate_connect_headers(&headers) {
        return response;
    }
    let auth = auth_header(&headers);
    let req: Req = match decode_request(&body) {
        Ok(req) => req,
        Err(err) => return error_response(&err),
    };
    let evidence = aos_hub_db::application_body_observation::rpc::request::<Req, Resp>(&req, &body);
    match call(svc, auth, req).await {
        Ok(resp) => {
            let evidence = aos_hub_db::application_body_observation::rpc::reply(evidence, &resp);
            let mut response = (
                [
                    (header::CACHE_CONTROL, "no-store"),
                    (header::PRAGMA, "no-cache"),
                    (header::REFERRER_POLICY, "no-referrer"),
                ],
                Json(resp),
            )
                .into_response();
            if let Some(evidence) = evidence {
                response.extensions_mut().insert(evidence);
            }
            response
        }
        Err(err) => error_response(&err),
    }
}

/// Converts a shared browse rendering into an HTTP response.
fn browse_response(rendered: Rendered) -> Response {
    match rendered {
        Rendered::Html(body) => (
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (
                    header::CONTENT_SECURITY_POLICY,
                    "default-src 'self'; frame-ancestors 'none'",
                ),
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
                (header::CACHE_CONTROL, "private, no-store"),
                (header::VARY, "Cookie, Authorization"),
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
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "public, max-age=60, must-revalidate"),
                (header::ETAG, &format!("\"{etag}\"")),
            ],
            body,
        )
            .into_response(),
        Rendered::ImmutableJson { body, etag } => (
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
                (header::ETAG, &format!("\"{etag}\"")),
            ],
            body,
        )
            .into_response(),
        Rendered::Redirect(location) => {
            axum::response::Redirect::permanent(&location).into_response()
        }
        Rendered::TemporaryRedirect(location) => {
            let mut response = axum::response::Redirect::temporary(&location).into_response();
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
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
        Rendered::PageUnavailable(message) => crate::web::status_pages::unavailable(message),
    }
}

/// Keeps unavailable browser content inside the page shell without changing API errors.
fn browse_page_response(rendered: Rendered) -> Response {
    match rendered {
        Rendered::ServiceUnavailable => crate::web::status_pages::unavailable(
            "We could not load the content for this page. Please try again later.",
        ),
        other => browse_response(other),
    }
}

/// Prevents credential-dependent browse responses from entering shared caches.
fn apply_browse_cache_policy(headers: &HeaderMap, response: Response) -> Response {
    let credentialed = headers.contains_key(header::AUTHORIZATION)
        || crate::web::session::session_secret_from_headers(headers).is_some();
    if credentialed {
        private_control_response(response)
    } else {
        response
    }
}

/// Applies the resolved resource visibility before considering credentials.
fn apply_browse_resource_cache_policy(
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
async fn browse_dispatch(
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
            "releases" => browse::releases(&svc, &headers, &slug, &q).await,
            "health" => browse::health(&svc, &headers, &slug).await,
            other => {
                if let Some(name) = other.strip_prefix("packages/").filter(|n| !n.is_empty()) {
                    browse::package(&svc, &headers, &slug, name, &q).await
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
    } else {
        browse_page_response(rendered)
    };
    apply_browse_cache_policy(&headers, response)
}

fn documentation_selection<'a>(path: &'a str, prefix: &str) -> Option<(&'a str, &'a str, &'a str)> {
    let mut segments = path.strip_prefix(prefix)?.split('/');
    let package = segments.next().filter(|segment| !segment.is_empty())?;
    let version = segments.next().filter(|segment| !segment.is_empty())?;
    let platform = segments.next().filter(|segment| !segment.is_empty())?;
    segments
        .next()
        .is_none()
        .then_some((package, version, platform))
}

/// Mount one `aos.hub.v1` method as a `POST` route delegating to the
/// same-named [`RpcService`] method.
macro_rules! rpc_route {
    ($router:expr, $path:expr, $method:ident) => {
        $router.route(
            $path,
            post(
                |State(state): State<SharedState>, headers: HeaderMap, body: Bytes| {
                    let svc = from_state(state);
                    send_bridge(unary(svc, headers, body, |svc, auth, req| async move {
                        svc.$method(auth.as_deref(), req).await
                    }))
                },
            ),
        )
    };
}

/// Transport facts supplied by the native listener or Worker runtime.
///
/// These values are not inferred from forwarding headers. A trusted layer-7
/// adapter may construct this value only after authenticating its ingress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTransport {
    /// Actual listener scheme.
    pub scheme: String,
    /// `hub` or `layer7`, matching the immutable endpoint revision.
    pub ingress_kind: String,
    /// TLS-verified DNS/IP identity. Absent for cleartext HTTP.
    pub tls_identity: Option<aos_hub_db::db::InboundEndpointHost>,
}

impl VerifiedTransport {
    /// Builds transport facts from a runtime-verified absolute request URL.
    #[must_use]
    pub fn from_verified_url(url: &url::Url, ingress_kind: &str) -> Option<Self> {
        if !matches!(ingress_kind, "hub" | "layer7") {
            return None;
        }
        let scheme = url.scheme();
        if !matches!(scheme, "http" | "https") {
            return None;
        }
        let host = canonical_endpoint_host(url.host_str()?).ok()?;
        Some(Self {
            scheme: scheme.to_owned(),
            ingress_kind: ingress_kind.to_owned(),
            tls_identity: (scheme == "https").then_some(host),
        })
    }
}

/// Route-access facts verified from a configured ingress assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAccess {
    /// Exact verified private-network policy.
    pub boundary: Option<(String, i64)>,
    /// Exact verified external provider `(kind, resource, revision)`.
    pub external_provider: Option<(String, String, String)>,
}

/// Capability selected by the shared path classifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryAudience {
    /// Registry Git protocol, immutable releases, and signed image objects.
    Git,
    /// Nix binary-cache protocol.
    NixCache,
    /// Human-readable Web surface.
    Web,
}

/// Typed route resolution carried to the internal delivery handler.
#[derive(Debug, Clone)]
pub struct ResolvedRoute {
    /// Exact immutable route snapshot selected for this request.
    pub route: aos_hub_db::db::InboundRouteRecord,
    /// Route-relative canonical path, without a leading slash.
    pub surface_path: String,
    /// Capability selected from the surface kind and path.
    pub audience: DeliveryAudience,
    /// Whether the request carried a verified ingress attestation.
    pub attested: bool,
}

/// Verifies a configured ingress assertion and replaces any existing evidence.
///
/// An assertion header is always consumed. If no verifier is configured, its
/// presence is treated as a spoof attempt rather than ignored.
///
/// # Errors
///
/// Returns `401 Unauthorized` for an absent verifier, duplicate/malformed
/// header, invalid signature, expired assertion, or request mismatch.
#[allow(clippy::result_large_err)]
pub fn apply_delivery_attestation(
    mut request: Request,
    verifier: Option<&crate::delivery_attestation::IngressAssertionVerifier>,
    now: i64,
) -> Result<Request, Response> {
    use crate::delivery_attestation::DELIVERY_ATTESTATION_HEADER;

    let values = request
        .headers()
        .get_all(DELIVERY_ATTESTATION_HEADER)
        .iter()
        .collect::<Vec<_>>();
    if values.is_empty() {
        return Ok(request);
    }
    if values.len() != 1 {
        return Err(StatusCode::UNAUTHORIZED.into_response());
    }
    let compact = values[0]
        .to_str()
        .map_err(|_| StatusCode::UNAUTHORIZED.into_response())?
        .to_owned();
    request.headers_mut().remove(DELIVERY_ATTESTATION_HEADER);
    let verifier = verifier.ok_or_else(|| StatusCode::UNAUTHORIZED.into_response())?;
    let uri_authority = request.uri().authority().map(|value| value.as_str());
    let host_authority = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    if let (Some(uri), Some(host)) = (uri_authority, host_authority)
        && uri != host {
            return Err(StatusCode::UNAUTHORIZED.into_response());
        }
    let authority = uri_authority
        .or(host_authority)
        .ok_or_else(|| StatusCode::UNAUTHORIZED.into_response())?;
    let path_and_query = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or(request.uri().path());
    let verified = verifier
        .verify(
            &compact,
            request.method().as_str(),
            authority,
            path_and_query,
            now,
        )
        .map_err(|_| StatusCode::UNAUTHORIZED.into_response())?;
    request.extensions_mut().insert(verified.transport.clone());
    request.extensions_mut().insert(verified);
    Ok(request)
}

/// Canonicalizes one raw HTTP request path under the delivery-path rules.
fn canonical_request_path(raw: &str) -> Result<String, ()> {
    if !raw.starts_with('/') || raw.contains(['\\', '\0']) || raw.contains("//") {
        return Err(());
    }
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            if bytes[index].is_ascii_control() {
                return Err(());
            }
            decoded.push(bytes[index]);
            index += 1;
            continue;
        }
        if index + 2 >= bytes.len() {
            return Err(());
        }
        let hex = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        };
        let Some(high) = hex(bytes[index + 1]) else {
            return Err(());
        };
        let Some(low) = hex(bytes[index + 2]) else {
            return Err(());
        };
        let byte = high * 16 + low;
        // Encoded ASCII is never canonical. This includes `%25`, closing the
        // double-encoding ambiguity before a second decoder can see it.
        if byte.is_ascii() {
            return Err(());
        }
        decoded.push(byte);
        index += 3;
    }
    let decoded = String::from_utf8(decoded).map_err(|_| ())?;
    let normalized = decoded.nfc().collect::<String>();
    if normalized
        .split('/')
        .any(|segment| matches!(segment, "." | ".."))
    {
        return Err(());
    }
    Ok(normalized)
}

fn canonical_endpoint_host(host: &str) -> Result<aos_hub_db::db::InboundEndpointHost, ()> {
    use std::net::IpAddr;
    use std::str::FromStr as _;

    if host.is_empty()
        || host.ends_with('.')
        || host.contains(['%', '@'])
        || host.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return Err(());
    }
    match IpAddr::from_str(host).ok() {
        Some(IpAddr::V4(address)) => Ok(aos_hub_db::db::InboundEndpointHost::Ipv4(
            address.octets().to_vec(),
        )),
        Some(IpAddr::V6(address)) => {
            if address.to_ipv4_mapped().is_some() {
                return Err(());
            }
            Ok(aos_hub_db::db::InboundEndpointHost::Ipv6(
                address.octets().to_vec(),
            ))
        }
        None => match url::Host::parse(host).map_err(|_| ())? {
            url::Host::Domain(domain) if !domain.is_empty() => {
                Ok(aos_hub_db::db::InboundEndpointHost::Domain(domain))
            }
            _ => Err(()),
        },
    }
}

/// Extracts and canonicalizes the host from an already authenticated authority.
///
/// # Errors
///
/// Returns an error for malformed, noncanonical, or userinfo-bearing authorities.
#[allow(clippy::result_unit_err)]
pub fn attested_authority_host(authority: &str) -> Result<aos_hub_db::db::InboundEndpointHost, ()> {
    let authority = authority
        .parse::<axum::http::uri::Authority>()
        .map_err(|_| ())?;
    if authority.as_str().contains('@') {
        return Err(());
    }
    canonical_endpoint_host(authority.host())
}

/// Parses request authority using only actual listener evidence.
fn request_endpoint(
    request: &Request,
) -> Result<Option<(aos_hub_db::db::InboundEndpointHost, u16, String, String)>, ()> {
    let Some(evidence) = request.extensions().get::<VerifiedTransport>().cloned() else {
        return Ok(None);
    };
    let default_port = match evidence.scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return Err(()),
    };
    let uri_authority = request.uri().authority().cloned();
    let host_authority = request
        .headers()
        .get(header::HOST)
        .map(|value| value.to_str().map_err(|_| ()))
        .transpose()?
        .map(|value| value.parse().map_err(|_| ()))
        .transpose()?;
    let Some(authority) = uri_authority.as_ref().or(host_authority.as_ref()) else {
        return Ok(None);
    };
    let parse_authority = |authority: &axum::http::uri::Authority| {
        if authority.as_str().contains('@') {
            return Err(());
        }
        Ok((
            canonical_endpoint_host(authority.host())?,
            authority.port_u16().unwrap_or(default_port),
        ))
    };
    let (host, port) = parse_authority(authority)?;
    if let (Some(uri), Some(header)) = (uri_authority.as_ref(), host_authority.as_ref())
        && parse_authority(uri)? != parse_authority(header)? {
            return Err(());
        }
    if evidence.scheme == "https" && evidence.tls_identity.as_ref() != Some(&host) {
        return Err(());
    }
    Ok(Some((host, port, evidence.scheme, evidence.ingress_kind)))
}

/// Whether a route-relative path is the route's own human browse namespace.
///
/// Matches the paths [`serve_resolved_delivery`] maps onto its surface's
/// browse pages: the surface root and the reserved `-` segment. Any other Web
/// path under a route can only name a different surface's page or nothing.
fn is_route_browse_path(surface_path: &str) -> bool {
    surface_path.is_empty() || surface_path == "-" || surface_path.starts_with("-/")
}

/// Admits a request to the control-plane router with its host's route table.
///
/// Browse pages read the attached [`HostRoutes`] to report which registries
/// this host delivers, from the same enabled-route rows dispatch just matched.
fn admit_to_control_plane(
    mut request: Request,
    routes: &[aos_hub_db::db::InboundRouteRecord],
) -> Request {
    request
        .extensions_mut()
        .insert(HostRoutes::from_inbound(routes));
    request
}

/// Strips a route base path on a segment boundary.
fn strip_route_base_path<'a>(base_path: &str, request_path: &'a str) -> Option<&'a str> {
    let base = base_path.trim_start_matches('/');
    let path = request_path.trim_start_matches('/');
    if base.is_empty() {
        return Some(path);
    }
    match path.strip_prefix(base) {
        Some("") => Some(""),
        Some(rest) if rest.starts_with('/') => Some(&rest[1..]),
        _ => None,
    }
}

/// Checks an authenticated hybrid authority against the configured control origin.
///
/// Native's listener Host may name its private origin. Only the authenticated
/// public authority is compared using the same canonical control URL rules as
/// delivery routing.
///
/// # Errors
///
/// Returns an error when either origin is malformed or noncanonical.
#[allow(clippy::result_unit_err)]
pub fn hybrid_control_authority_matches(external_url: &str, authority: &str) -> Result<bool, ()> {
    let expected = configured_control_authority(external_url)?;
    let actual = configured_control_authority(&format!("https://{authority}"))?;
    Ok(actual == expected)
}

/// Resolves the exact OCI path for pre-body hybrid ingress classification.
///
/// Callers supply an already authenticated public authority. This applies the
/// same canonical path and most-specific route selection as delivery dispatch;
/// it does not authorize a repository operation or replace the later router.
///
/// # Errors
///
/// Returns an error for invalid authority/path, a database failure, or an
/// OCI-shaped route that does not admit OCI or has an invalid Distribution path.
#[allow(clippy::result_unit_err)]
pub async fn resolve_hybrid_oci_path(
    db: &aos_hub_db::db::Database,
    authority: &str,
    path: &str,
) -> Result<Option<crate::oci::OciRequest>, ()> {
    let authority = authority
        .parse::<axum::http::uri::Authority>()
        .map_err(|_| ())?;
    let host = attested_authority_host(authority.as_str())?;
    let port = authority.port_u16().unwrap_or(443);
    let path = canonical_request_path(path)?;
    let routes = db
        .inbound_routes(&host, port, "https", "layer7")
        .await
        .map_err(|_| ())?;
    let Some((route, relative)) = routes.iter().find_map(|route| {
        strip_route_base_path(&route.base_path, &path).map(|relative| (route, relative))
    }) else {
        return Ok(None);
    };
    if relative != "v2" && !relative.starts_with("v2/") {
        return Ok(None);
    }
    if !route.serves_oci {
        return Err(());
    }
    crate::oci::parse_oci_path(relative)
        .map(Some)
        .map_err(|_| ())
}

fn delivery_audience(surface: aos_hub_db::db::SurfaceTarget, path: &str) -> DeliveryAudience {
    let nix = path == "nix-cache-info"
        || path.starts_with("nar/")
        || path
            .strip_suffix(".narinfo")
            .is_some_and(|hash| !hash.is_empty() && !hash.contains('/'));
    if nix {
        return DeliveryAudience::NixCache;
    }
    if matches!(surface, aos_hub_db::db::SurfaceTarget::Registry(_))
        && (matches!(path, "HEAD" | "info/refs")
            || path.starts_with("objects/")
            || path.starts_with("releases/")
            || path.starts_with("channels/")
            || path.starts_with("images/")
            || path.starts_with("tuf/")
            || path.starts_with("publication-receipts/"))
    {
        return DeliveryAudience::Git;
    }
    DeliveryAudience::Web
}

fn is_reserved_control_path(path: &str) -> bool {
    let trimmed = path.trim_start_matches('/');
    trimmed.is_empty()
        || (trimmed.split('/').any(|segment| segment == "-")
            && public_browse_delivery_path(trimmed).is_none())
        || registry_document_path(trimmed).is_some()
        || matches!(
            trimmed,
            ".well-known/aos-deployment"
                | "_assets"
                | "account"
                | "activate"
                | "auth"
                | "healthz"
                | "llms.txt"
                | "login"
                | "logout"
                | "metrics"
                | "robots.txt"
        )
        || trimmed.starts_with("_assets/")
        || trimmed.starts_with("account/")
        || trimmed.starts_with("activate/")
        || trimmed.starts_with("auth/")
        || trimmed.starts_with("login/")
        || trimmed.starts_with("logout/")
        || trimmed.starts_with("oauth2/")
        || trimmed.starts_with("aos.hub.v1.")
}

/// Returns the browse-relative path for a public, read-only `/-/` namespace.
fn public_browse_delivery_path(path: &str) -> Option<&str> {
    let (slug, rest) = path.trim_start_matches('/').split_once("/-/")?;
    if slug.is_empty() {
        return None;
    }
    let root = rest.split('/').next().unwrap_or_default();
    matches!(
        root,
        "" | "api"
            | "channels"
            | "closure"
            | "docs"
            | "health"
            | "images"
            | "objects"
            | "packages"
            | "releases"
    )
    .then_some(rest)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RegistryDocument {
    Robots,
    Llms,
}

/// Splits a registry-scoped crawler document from an arbitrarily nested slug.
fn registry_document_path(path: &str) -> Option<(&str, RegistryDocument)> {
    let path = path.trim_start_matches('/');
    for (suffix, document) in [
        ("/robots.txt", RegistryDocument::Robots),
        ("/llms.txt", RegistryDocument::Llms),
    ] {
        if let Some(slug) = path
            .strip_suffix(suffix)
            .filter(|slug| slug.contains('/') && !slug.ends_with('/'))
        {
            return Some((slug, document));
        }
    }
    None
}

async fn domain_probe_handler(
    State(state): State<SharedState>,
    Query(query): Query<DomainProbeQuery>,
    request: Request,
) -> Response {
    let svc = from_state(state);
    let Some((host, port, scheme, _ingress_kind)) = request_endpoint(&request).ok().flatten()
    else {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    };
    if scheme != "https" || port != 443 {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }
    let aos_hub_db::db::InboundEndpointHost::Domain(host) = host else {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    };
    match svc
        .domain_probe_response(&host, &query.nonce, aos_hub_model::clock::now_unix_secs())
        .await
    {
        Ok(body) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            body,
        )
            .into_response(),
        Err(error) => {
            tracing::warn!(
                %host,
                error = %format!("{error:#}"),
                "domain probe responder rejected request"
            );
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

/// Parses the configured external origin into its exact control-plane
/// `(host, port, scheme)` authority.
///
/// The configured value is deployment state, unlike `Host`, `Forwarded`, or
/// the request target. Requiring an origin (with no credentials, query,
/// fragment, or non-root path) keeps control-plane admission independent from
/// client-controlled forwarding metadata.
fn configured_control_authority(
    external_url: &str,
) -> Result<(aos_hub_db::db::InboundEndpointHost, u16, String), ()> {
    let url = url::Url::parse(external_url).map_err(|_| ())?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(());
    }
    let scheme = url.scheme().to_owned();
    let port = url.port_or_known_default().ok_or(())?;
    Ok((
        canonical_endpoint_host(url.host_str().ok_or(())?)?,
        port,
        scheme,
    ))
}

async fn require_route_access(
    svc: &RpcService,
    route: &aos_hub_db::db::InboundRouteRecord,
    headers: HeaderMap,
    attestation: Option<crate::delivery_attestation::VerifiedIngressAssertion>,
) -> Result<(), RpcError> {
    let authorization = headers
        .get(header::AUTHORIZATION)
        .map(|value| {
            value.to_str().map(str::to_owned).map_err(|_| {
                RpcError::Unauthenticated("Authorization header is not valid ASCII".into())
            })
        })
        .transpose()?;
    let session_secret = crate::web::session::session_secret_from_headers(&headers);
    if let Some(attestation) = attestation.as_ref() {
        if !attestation_matches_route(attestation, route) {
            return Err(RpcError::PermissionDenied(
                "delivery assertion belongs to another route configuration".into(),
            ));
        }
        if !svc
            .db
            .claim_delivery_attestation_nonce(
                &route.id,
                &route.configuration_digest,
                &attestation.nonce_digest,
                attestation.expires_at,
                crate::delivery_attestation::delivery_attestation_now(),
            )
            .await
            .map_err(RpcError::internal)?
        {
            return Err(RpcError::PermissionDenied(
                "delivery assertion is stale or has already been used".into(),
            ));
        }
    }
    match route.access_policy_kind.as_str() {
        "public" => Ok(()),
        "hub_auth" => {
            if let Some(value) = authorization.as_deref() {
                svc.require_live_claims(Some(value)).await.map(|_| ())
            } else {
                let secret = session_secret.ok_or_else(|| {
                    RpcError::Unauthenticated("authentication is required".into())
                })?;
                match svc
                    .resolve_session_cached(&secret)
                    .await
                    .map_err(RpcError::internal)?
                {
                    Some(_) => Ok(()),
                    None => Err(RpcError::Unauthenticated(
                        "session is invalid or expired".into(),
                    )),
                }
            }
        }
        "private_network" => attestation
            .as_ref()
            .filter(|attestation| attested_access_matches_route(&attestation.access, route))
            .map(|_| ())
            .ok_or_else(|| {
                RpcError::PermissionDenied(
                    "private-network route assertion is missing or stale".into(),
                )
            }),
        "external_provider" => attestation
            .as_ref()
            .filter(|attestation| attested_access_matches_route(&attestation.access, route))
            .map(|_| ())
            .ok_or_else(|| {
                RpcError::PermissionDenied(
                    "external-provider route assertion is missing or stale".into(),
                )
            }),
        _ => Err(RpcError::PermissionDenied(
            "route access policy is not supported".into(),
        )),
    }
}

fn attestation_matches_route(
    attestation: &crate::delivery_attestation::VerifiedIngressAssertion,
    route: &aos_hub_db::db::InboundRouteRecord,
) -> bool {
    attestation.route_id == route.id
        && attestation.route_configuration_digest == route.configuration_digest
}

fn attested_access_matches_route(
    access: &VerifiedAccess,
    route: &aos_hub_db::db::InboundRouteRecord,
) -> bool {
    match route.access_policy_kind.as_str() {
        "private_network" => access.boundary.as_ref().is_some_and(|boundary| {
            route.access_boundary_id.as_deref() == Some(boundary.0.as_str())
                && route.access_boundary_revision == Some(boundary.1)
        }),
        "external_provider" => {
            access
                .external_provider
                .as_ref()
                .is_some_and(|(kind, resource, revision)| {
                    Some(kind) == route.external_provider_kind.as_ref()
                        && Some(resource) == route.external_provider_resource_id.as_ref()
                        && Some(revision) == route.external_provider_revision.as_ref()
                })
        }
        _ => false,
    }
}

/// Applies typed delivery-route dispatch to one incoming request.
///
/// The most-specific enabled route on the exact domain/IP endpoint wins.
/// Hub-proxy and Hub-redirect routes must have current healthy/degraded
/// endpoint, route, and access observations. A direct route that reaches Hub
/// is rejected with 421 Misdirected Request; it is never silently proxied.
///
/// On the exact control authority, reserved control paths, unmatched paths,
/// and Web paths the matched route does not serve as its own browse pages
/// continue to the control-plane router, carrying the host's enabled routes
/// as a [`HostRoutes`] extension. Every other authority still requires an
/// explicit route.
///
/// # Errors
///
/// Returns an early 404 for a disallowed route capability, 421 for a direct
/// route, 503 for an unready Hub route, or 400 for an invalid internal rewrite
/// URI.
#[allow(clippy::result_large_err)]
pub async fn rewrite_for_route(
    svc: &RpcService,
    mut request: Request,
) -> Result<Request, Response> {
    let endpoint = match request_endpoint(&request) {
        Ok(endpoint) => endpoint,
        Err(()) => return Err(StatusCode::BAD_REQUEST.into_response()),
    };
    let Some((host, port, scheme, ingress_kind)) = endpoint else {
        return Err(StatusCode::MISDIRECTED_REQUEST.into_response());
    };
    let control_authority = match configured_control_authority(&svc.external_url) {
        Ok(control) => control,
        Err(()) => return Err(StatusCode::SERVICE_UNAVAILABLE.into_response()),
    };
    let is_control_authority = control_authority == (host.clone(), port, scheme.clone());
    let routes = match svc
        .db
        .inbound_routes(&host, port, &scheme, &ingress_kind)
        .await
    {
        Ok(routes) => routes,
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), "loading inbound delivery routes failed");
            return Err(StatusCode::SERVICE_UNAVAILABLE.into_response());
        }
    };
    let host_is_delivery = if routes.is_empty() {
        match svc.db.endpoint_host_exists(&host).await {
            Ok(exists) => exists,
            Err(_) => return Err(StatusCode::SERVICE_UNAVAILABLE.into_response()),
        }
    } else {
        true
    };
    let request_path = match canonical_request_path(request.uri().path()) {
        Ok(path) => path,
        Err(()) => return Err(StatusCode::BAD_REQUEST.into_response()),
    };
    if request_path == DOMAIN_PROBE_PATH {
        return if scheme == "https" && port == 443 && host_is_delivery {
            Ok(request)
        } else {
            Err(StatusCode::MISDIRECTED_REQUEST.into_response())
        };
    }
    if is_reserved_control_path(&request_path) {
        return if is_control_authority {
            Ok(admit_to_control_plane(request, &routes))
        } else if host_is_delivery {
            Err(StatusCode::NOT_FOUND.into_response())
        } else {
            Err(StatusCode::MISDIRECTED_REQUEST.into_response())
        };
    }
    // An enabled instance OCI route owns the host's `/v2` namespace ahead of
    // any registry-bound root route, so a registry can be converted or retired
    // without a serving gap while both exist.
    let root_path = request_path.trim_start_matches('/');
    if root_path == "v2" || root_path.starts_with("v2/") {
        let instance_route = match svc
            .db
            .inbound_instance_oci_route(&host, port, &scheme, &ingress_kind)
            .await
        {
            Ok(route) => route,
            Err(_) => return Err(StatusCode::SERVICE_UNAVAILABLE.into_response()),
        };
        if let Some(route) = instance_route {
            return instance_oci::rewrite_for_instance_oci_route(
                svc, request, route, &host, port, &scheme, root_path,
            )
            .await;
        }
    }
    let Some((route, surface_path)) = routes.iter().find_map(|route| {
        strip_route_base_path(&route.base_path, &request_path).map(|path| (route, path))
    }) else {
        // The exact control authority may continue into its RPC, console, and
        // browse router. That router has no resource-slug byte fallback, so an
        // unmatched machine path becomes an ordinary 404. Every non-control
        // authority still requires an explicit route.
        return if is_control_authority {
            Ok(admit_to_control_plane(request, &routes))
        } else {
            Err(StatusCode::MISDIRECTED_REQUEST.into_response())
        };
    };
    if surface_path == "v2" || surface_path.starts_with("v2/") {
        let head = *request.method() == Method::HEAD;
        if !route.serves_oci {
            return Err(crate::oci::distribution_error_response(
                StatusCode::NOT_FOUND,
                aos_oci_types::DistributionErrorCode::Unsupported,
                "OCI Distribution is not enabled on this route",
                None,
                head,
            ));
        }
        let parsed = match crate::oci::parse_oci_path(surface_path) {
            Ok(parsed) => parsed,
            Err(crate::oci::OciPathError::InvalidReference) => {
                return Err(crate::oci::distribution_error_response(
                    StatusCode::BAD_REQUEST,
                    aos_oci_types::DistributionErrorCode::NameInvalid,
                    "invalid OCI repository, tag, or digest",
                    None,
                    head,
                ));
            }
            Err(crate::oci::OciPathError::Unknown) => {
                return Err(crate::oci::distribution_error_response(
                    StatusCode::NOT_FOUND,
                    aos_oci_types::DistributionErrorCode::Unsupported,
                    "unsupported Distribution endpoint",
                    None,
                    head,
                ));
            }
        };
        let aos_hub_db::db::SurfaceTarget::Registry(registry_id) = route.surface else {
            return Err(crate::oci::distribution_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                aos_oci_types::DistributionErrorCode::Unsupported,
                "OCI route target is unavailable",
                None,
                head,
            ));
        };
        if route.mode != "hub_proxy" {
            return Err(crate::oci::distribution_error_response(
                StatusCode::MISDIRECTED_REQUEST,
                aos_oci_types::DistributionErrorCode::Unsupported,
                "OCI route mode is unsupported",
                None,
                head,
            ));
        }
        if !route.ready {
            return Err(crate::oci::distribution_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                aos_oci_types::DistributionErrorCode::Unsupported,
                "OCI route is temporarily unavailable",
                None,
                head,
            ));
        }
        if matches!(
            route.access_policy_kind.as_str(),
            "private_network" | "external_provider"
        ) {
            let access_headers = request.headers().clone();
            let attestation = request
                .extensions()
                .get::<crate::delivery_attestation::VerifiedIngressAssertion>()
                .cloned();
            if let Err(error) = require_route_access(svc, route, access_headers, attestation).await
            {
                let (status, code, message) = match error {
                    RpcError::Internal | RpcError::Unavailable(_) => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        aos_oci_types::DistributionErrorCode::Unsupported,
                        "OCI route access is temporarily unavailable",
                    ),
                    _ => (
                        StatusCode::FORBIDDEN,
                        aos_oci_types::DistributionErrorCode::Denied,
                        "OCI route access denied",
                    ),
                };
                return Err(crate::oci::distribution_error_response(
                    status, code, message, None, head,
                ));
            }
        }
        let authority = match crate::oci::canonical_service_authority(&scheme, &host, port) {
            Ok(authority) => authority,
            Err(_) => {
                return Err(crate::oci::distribution_error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    aos_oci_types::DistributionErrorCode::Unsupported,
                    "OCI service authority is unavailable",
                    None,
                    head,
                ));
            }
        };
        if let Some(kv) = &svc.kv
            && let Ok(Some(registry)) = svc.db.registry_by_id(registry_id).await
                && let Err(error) = crate::oci::refresh_oci_route_projection(
                    kv.as_ref(),
                    &authority,
                    &registry.stable_id,
                )
                .await
                {
                    tracing::warn!(
                        authority,
                        registry_id,
                        error = %format!("{error:#}"),
                        "OCI route projection write-through failed"
                    );
                }
        request
            .extensions_mut()
            .insert(crate::oci::ResolvedOciRoute {
                registry_id: Some(registry_id),
                authority,
                scheme: scheme.clone(),
                access_policy_kind: route.access_policy_kind.clone(),
                repository_prefix: None,
                request: parsed,
            });
        let mut rewritten = "/_aos-internal/delivery".to_owned();
        if let Some(query) = request.uri().query() {
            rewritten.push('?');
            rewritten.push_str(query);
        }
        return match Uri::try_from(rewritten) {
            Ok(uri) => {
                *request.uri_mut() = uri;
                Ok(request)
            }
            Err(_) => Err(crate::oci::distribution_error_response(
                StatusCode::BAD_REQUEST,
                aos_oci_types::DistributionErrorCode::Unsupported,
                "OCI request routing failed",
                None,
                head,
            )),
        };
    }
    if !matches!(*request.method(), Method::GET | Method::HEAD) {
        return Err((
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "GET, HEAD")],
        )
            .into_response());
    }
    let audience = delivery_audience(route.surface, surface_path);
    let serves = match audience {
        DeliveryAudience::Git => route.serves_git,
        DeliveryAudience::NixCache => route.serves_cache,
        DeliveryAudience::Web => route.serves_web,
    };
    // On the exact control authority, a matched route owns only the Web pages
    // it actually serves for its own surface. An ancestor route (every OCI
    // route sits at the root and never serves Web) must not turn another
    // registry's browse pages into a 404, and a route without Web leaves its
    // registry's pages to the control router. That router applies the browse
    // visibility matrix, so absent and hidden registries still 404 there.
    if is_control_authority
        && audience == DeliveryAudience::Web
        && !(serves && is_route_browse_path(surface_path))
    {
        return Ok(admit_to_control_plane(request, &routes));
    }
    if !serves {
        return Err(StatusCode::NOT_FOUND.into_response());
    }
    let access_headers = request.headers().clone();
    let attestation = request
        .extensions()
        .get::<crate::delivery_attestation::VerifiedIngressAssertion>()
        .cloned();
    let attested = attestation.is_some();
    // Browser reads apply the registry visibility matrix in `browse_dispatch`:
    // hidden registries deliberately look absent instead of issuing an
    // authentication challenge. Keep transport-attested route boundaries here,
    // while allowing public and hub-auth Web routes to reach that finer-grained
    // registry authorization layer.
    let browse_namespace = surface_path == "-" || surface_path.starts_with("-/");
    let browse_authorizes_registry = audience == DeliveryAudience::Web
        && browse_namespace
        && matches!(route.access_policy_kind.as_str(), "public" | "hub_auth");
    if !browse_authorizes_registry
        && let Err(error) = require_route_access(svc, route, access_headers, attestation).await {
            return Err(error_response(&error));
        }
    if route.mode == "direct" {
        return Err(StatusCode::MISDIRECTED_REQUEST.into_response());
    }
    if !route.ready {
        return Err(StatusCode::SERVICE_UNAVAILABLE.into_response());
    }
    request.extensions_mut().insert(ResolvedRoute {
        route: route.clone(),
        surface_path: surface_path.to_owned(),
        audience,
        attested,
    });
    let mut rewritten = "/_aos-internal/delivery".to_owned();
    if let Some(query) = request.uri().query() {
        rewritten.push('?');
        rewritten.push_str(query);
    }
    match Uri::try_from(rewritten) {
        Ok(uri) => *request.uri_mut() = uri,
        Err(_) => return Err(StatusCode::BAD_REQUEST.into_response()),
    }
    Ok(request)
}

/// Serves a route that has already passed exact transport/path/access checks.
async fn serve_resolved_delivery(
    svc: Arc<RpcService>,
    method: axum::http::Method,
    headers: HeaderMap,
    resolved: ResolvedRoute,
    query: Option<String>,
) -> Response {
    let auth = auth_header(&headers);
    let session_secret = crate::web::session::session_secret_from_headers(&headers);
    let authorization = match (auth.as_deref(), session_secret.as_deref()) {
        (Some(auth), _) => ReadAuthorization::AuthorizationHeader(Some(auth)),
        (None, Some(secret)) => ReadAuthorization::SessionCookie(secret),
        (None, None) => ReadAuthorization::AuthorizationHeader(None),
    };
    if resolved.route.mode == "hub_redirect" {
        if let Err(error) = svc
            .authorize_delivery_surface_read(authorization, resolved.route.surface)
            .await
        {
            return error_response(&error);
        }
        let aos_hub_db::db::SurfaceTarget::BinaryCache(cache_id) = resolved.route.surface else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let Some(placement_id) = resolved.route.placement_id else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let placement = match svc.db.surface_placement(placement_id).await {
            Ok(Some(placement)) if placement.cache_id == Some(cache_id) => placement,
            Ok(None) => return StatusCode::NOT_FOUND.into_response(),
            Ok(Some(_)) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
            Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        };
        let location = match svc
            .presign_cache_read(
                &placement,
                &resolved.surface_path,
                aos_hub_model::clock::now_unix_secs(),
            )
            .await
        {
            Ok(Some(location)) => location,
            Ok(None) | Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        };
        return (
            StatusCode::TEMPORARY_REDIRECT,
            [
                (header::LOCATION, location),
                (header::CACHE_CONTROL, "private, no-store".to_owned()),
                (header::REFERRER_POLICY, "no-referrer".to_owned()),
                (header::VARY, "Authorization, Cookie".to_owned()),
            ],
        )
            .into_response();
    }

    let route_allows_shared_cache =
        resolved.route.access_policy_kind == "public" && !resolved.attested;

    if resolved.audience == DeliveryAudience::Web {
        let browse_path = resolved
            .surface_path
            .strip_prefix("-/")
            .or_else(|| (resolved.surface_path == "-").then_some(""))
            .unwrap_or(&resolved.surface_path);
        let response = browse_dispatch(
            svc,
            headers,
            resolved.route.target_slug,
            browse_path.to_owned(),
            query,
            None,
        )
        .await;
        return if route_allows_shared_cache {
            response
        } else {
            private_control_response(response)
        };
    }
    match resolved.route.surface {
        aos_hub_db::db::SurfaceTarget::Registry(registry_id) => {
            let registry = match svc.db.registry_by_id(registry_id).await {
                Ok(Some(registry)) => registry,
                Ok(None) => return StatusCode::NOT_FOUND.into_response(),
                Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
            };
            let now = match aos_hub_model::delivery_http::HttpTimestamp::from_unix_seconds(
                aos_hub_model::clock::now_unix_secs(),
            ) {
                Ok(now) => now,
                Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
            };
            let image_request = crate::image_http::ImageHttpRequest {
                method: if method == axum::http::Method::HEAD {
                    aos_hub_model::delivery_http::DeliveryMethod::Head
                } else {
                    aos_hub_model::delivery_http::DeliveryMethod::Get
                },
                range: headers.get(header::RANGE).map(HeaderValue::as_bytes),
                if_match: headers.get(header::IF_MATCH).map(HeaderValue::as_bytes),
                if_unmodified_since: headers
                    .get(header::IF_UNMODIFIED_SINCE)
                    .map(HeaderValue::as_bytes),
                if_none_match: headers
                    .get(header::IF_NONE_MATCH)
                    .map(HeaderValue::as_bytes),
                if_modified_since: headers
                    .get(header::IF_MODIFIED_SINCE)
                    .map(HeaderValue::as_bytes),
                if_range: headers.get(header::IF_RANGE).map(HeaderValue::as_bytes),
                now,
            };
            match svc
                .registry_serve_with_cache_policy(
                    authorization,
                    &registry,
                    &resolved.surface_path,
                    image_request,
                    route_allows_shared_cache,
                )
                .await
            {
                Ok(RegistryServeOutcome::Response(response)) => response,
                Ok(RegistryServeOutcome::NotFound) => StatusCode::NOT_FOUND.into_response(),
                Err(error) => error_response(&error),
            }
        }
        aos_hub_db::db::SurfaceTarget::BinaryCache(cache_id) => {
            let cache = match svc.db.binary_cache_by_id(cache_id).await {
                Ok(Some(cache)) => cache,
                Ok(None) => return StatusCode::NOT_FOUND.into_response(),
                Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
            };
            match svc
                .cache_serve_with_cache_policy(
                    authorization,
                    &cache,
                    &resolved.surface_path,
                    headers
                        .get(header::RANGE)
                        .and_then(|value| value.to_str().ok()),
                    route_allows_shared_cache,
                )
                .await
            {
                Ok(Some(response)) => response,
                Ok(None) => StatusCode::NOT_FOUND.into_response(),
                Err(error) => error_response(&error),
            }
        }
    }
}

/// Serves immutable signed-image bytes through the Hub control origin.
///
/// Private image resolutions use this same-origin path so browsers can present
/// their host-only session cookie and CLI clients can present the bearer they
/// used for discovery. Public resolutions remain free to select a CDN-backed
/// route advertisement.
async fn serve_control_image(
    svc: Arc<RpcService>,
    method: Method,
    headers: HeaderMap,
    registry_id: i64,
    path: String,
) -> Response {
    if !path.starts_with("images/") {
        return private_control_response(StatusCode::NOT_FOUND.into_response());
    }
    let registry = match svc.db.registry_by_id(registry_id).await {
        Ok(Some(registry)) => registry,
        Ok(None) => return private_control_response(StatusCode::NOT_FOUND.into_response()),
        Err(_) => {
            return private_control_response(StatusCode::SERVICE_UNAVAILABLE.into_response());
        }
    };
    let private = registry.visibility != "public";
    let now = match aos_hub_model::delivery_http::HttpTimestamp::from_unix_seconds(
        aos_hub_model::clock::now_unix_secs(),
    ) {
        Ok(now) => now,
        Err(_) => {
            let response = StatusCode::SERVICE_UNAVAILABLE.into_response();
            return if private {
                private_control_response(response)
            } else {
                response
            };
        }
    };
    let auth_header = auth_header(&headers);
    let session_secret = crate::web::session::session_secret_from_headers(&headers);
    let authorization = match (auth_header.as_deref(), session_secret.as_deref()) {
        (Some(auth), _) => ReadAuthorization::AuthorizationHeader(Some(auth)),
        (None, Some(secret)) => ReadAuthorization::SessionCookie(secret),
        (None, None) => ReadAuthorization::AuthorizationHeader(None),
    };
    let request = crate::image_http::ImageHttpRequest {
        method: if method == Method::HEAD {
            aos_hub_model::delivery_http::DeliveryMethod::Head
        } else {
            aos_hub_model::delivery_http::DeliveryMethod::Get
        },
        range: headers.get(header::RANGE).map(HeaderValue::as_bytes),
        if_match: headers.get(header::IF_MATCH).map(HeaderValue::as_bytes),
        if_unmodified_since: headers
            .get(header::IF_UNMODIFIED_SINCE)
            .map(HeaderValue::as_bytes),
        if_none_match: headers
            .get(header::IF_NONE_MATCH)
            .map(HeaderValue::as_bytes),
        if_modified_since: headers
            .get(header::IF_MODIFIED_SINCE)
            .map(HeaderValue::as_bytes),
        if_range: headers.get(header::IF_RANGE).map(HeaderValue::as_bytes),
        now,
    };
    let response = match svc
        .registry_serve(authorization, &registry, &path, request)
        .await
    {
        Ok(RegistryServeOutcome::Response(response)) => response,
        Ok(RegistryServeOutcome::NotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => error_response(&error),
    };
    if private {
        private_control_response(response)
    } else {
        response
    }
}

fn private_control_response(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    response.headers_mut().insert(
        header::VARY,
        HeaderValue::from_static("Authorization, Cookie"),
    );
    response
}

async fn resolved_delivery_handler(
    State(state): State<SharedState>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    let method = request.method().clone();
    if let Some(resolved) = request
        .extensions()
        .get::<crate::oci::ResolvedOciRoute>()
        .cloned()
    {
        let query = request.uri().query().map(str::to_owned);
        let body = request.into_body();
        return from_state(state)
            .serve_oci(resolved, method, headers, query.as_deref(), body)
            .await;
    }
    let Some(resolved) = request.extensions().get::<ResolvedRoute>().cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let query = request.uri().query().map(str::to_owned);
    serve_resolved_delivery(from_state(state), method, headers, resolved, query).await
}

/// Bridges an explicitly admitted internal delivery method to the shared handler.
///
/// The route remains private because typed dispatch must attach a resolved route
/// extension before the handler will serve it. Listing the Distribution methods
/// here keeps the native transport boundary auditable rather than accepting any
/// method on the reserved internal path.
async fn internal_delivery_handler(
    state: State<SharedState>,
    headers: HeaderMap,
    request: Request,
) -> Response {
    send_bridge(resolved_delivery_handler(state, headers, request)).await
}

/// Runs typed delivery-route rewriting before native router dispatch.
///
/// Native-only: `axum::middleware::from_fn` requires a `Send` future, which the
/// Worker's `!Send` services cannot satisfy — the Worker instead calls
/// [`rewrite_for_route`] directly from its request bridge.
#[cfg(not(target_arch = "wasm32"))]
async fn dispatch_route(
    svc: Arc<RpcService>,
    verifier: Option<Arc<crate::delivery_attestation::IngressAssertionVerifier>>,
    default_transport: VerifiedTransport,
    request: Request,
    next: Next,
) -> Response {
    let mut request = match apply_delivery_attestation(
        request,
        verifier.as_deref(),
        crate::delivery_attestation::delivery_attestation_now(),
    ) {
        Ok(request) => request,
        Err(response) => return response,
    };
    if request.extensions().get::<VerifiedTransport>().is_none() {
        request.extensions_mut().insert(default_transport);
    }
    // Hybrid handlers issue signed delivery grants for bulk reads; their
    // surface provider rejects origin-side object streaming.
    match rewrite_for_route(&svc, request).await {
        Ok(request) => next.run(request).await,
        Err(response) => response,
    }
}

/// Wraps `router` with typed domain/IP endpoint and delivery-route dispatch.
///
/// Both shells apply this to their outermost router: the Worker over the shared
/// [`router`], the native hub over its merged router (which carries its own
/// typed delivery handler). The middleware captures `service` directly, so it composes
/// regardless of the wrapped router's axum state type.
///
/// Native-only (see `dispatch_route`); the Worker bridges
/// [`rewrite_for_route`] directly.
#[cfg(not(target_arch = "wasm32"))]
pub fn with_route_dispatch(
    router: Router,
    service: Arc<RpcService>,
    verifier: Option<Arc<crate::delivery_attestation::IngressAssertionVerifier>>,
) -> Router {
    with_route_dispatch_transport(
        router,
        service,
        verifier,
        VerifiedTransport {
            scheme: "http".to_owned(),
            ingress_kind: "hub".to_owned(),
            tls_identity: None,
        },
    )
}

/// Wraps `router` with route dispatch using listener-authenticated transport facts.
///
/// Native TLS listeners use this entry point only after completing the TLS
/// handshake and enforcing the configured SNI identity. Plain listeners use
/// [`with_route_dispatch`].
#[cfg(not(target_arch = "wasm32"))]
pub fn with_route_dispatch_transport(
    router: Router,
    service: Arc<RpcService>,
    verifier: Option<Arc<crate::delivery_attestation::IngressAssertionVerifier>>,
    default_transport: VerifiedTransport,
) -> Router {
    // The middleware must run *before* routing so its URI rewrite changes which
    // route matches. `Router::layer` runs *after* routing, so instead the inner
    // router becomes the fallback of a fresh outer router carrying the
    // middleware: the rewrite lands between the outer pass (always falls through)
    // and the inner router's routing, which then matches the rewritten path.
    Router::new()
        .fallback_service(router)
        .layer(axum::middleware::from_fn(move |request, next| {
            let svc = Arc::clone(&service);
            let verifier = verifier.as_ref().map(Arc::clone);
            let transport = default_transport.clone();
            async move { dispatch_route(svc, verifier, transport, request, next).await }
        }))
}

/// Builds the Worker router with browse pages.
pub fn router(service: Arc<RpcService>) -> Router {
    // The shared console router owns OAuth on both runtimes. Public bytes are
    // still admitted only by `with_route_dispatch`.
    build(service, true)
}

/// Builds the Connect-JSON router without browse pages.
pub fn rpc_router(service: Arc<RpcService>) -> Router {
    build(service, false)
}

/// Builds the Connect-JSON router with the shared session-aware browse surface.
pub fn rpc_browse_router(service: Arc<RpcService>) -> Router {
    build(service, true)
}

// Deployment adapters intercept these metadata controls with the independently
// configured signed transport. The bare shared router has no physical authority
// dependencies and never admits provider work or bulk request bytes.
async fn protected_direct_upload_required(headers: HeaderMap) -> Response {
    if let Err(response) = validate_connect_headers(&headers) {
        return response;
    }
    error_response(&RpcError::Unavailable(
        "direct upload protected transport is unavailable".into(),
    ))
}

/// Builds the shared router with optional browse and token-exchange surfaces.
///
/// `mount_browse` adds the no-JS browse routes (the hub home `/`, the `/{slug}`
/// redirect, the registry home `/{slug}/` and `/{slug}/-/`, the `/{slug}/-/…`
/// pages, and the `/{slug}/-/api/…` JSON read API). The shared console router
/// mounts OAuth independently of this machine-plane router.
fn build(service: Arc<RpcService>, mount_browse: bool) -> Router {
    // The route-dispatch middleware targets this typed-only handler. A direct
    // external request has no `ResolvedRoute` extension and receives
    // 404, so the internal name is not an alternate public surface URL.
    let mut r = Router::new()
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
        );
    // RegistryService
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/ListRegistries",
        list_registries
    );
    r = rpc_route!(r, "/aos.hub.v1.RegistryService/GetRegistry", get_registry);
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/GetRegistryMetadata",
        get_registry_metadata
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/PlanUpdateRegistryMetadata",
        plan_update_registry_metadata
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/UpdateRegistryMetadata",
        update_registry_metadata
    );
    r = rpc_route!(r, "/aos.hub.v1.RegistryService/ListReleases", list_releases);
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/PlanCreateRegistry",
        plan_create_registry
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/CreateRegistry",
        apply_create_registry
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/PlanUpdateRegistry",
        plan_update_registry
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/UpdateRegistry",
        apply_update_registry
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/PlanDeleteRegistry",
        plan_delete_registry
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryService/DeleteRegistry",
        apply_delete_registry
    );
    // OrganizationService
    r = rpc_route!(
        r,
        "/aos.hub.v1.OrganizationService/ListOrganizations",
        list_organizations
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.OrganizationService/GetOrganization",
        get_organization
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.OrganizationService/PlanCreateOrganization",
        plan_create_organization
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.OrganizationService/CreateOrganization",
        apply_create_organization
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.OrganizationService/PlanUpdateOrganization",
        plan_update_organization
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.OrganizationService/UpdateOrganization",
        apply_update_organization
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.OrganizationService/PlanDeleteOrganization",
        plan_delete_organization
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.OrganizationService/DeleteOrganization",
        apply_delete_organization
    );
    // SigningKeyService — immutable public generations and typed usage pins.
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/ListSigningKeys",
        list_signing_keys
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/GetSigningKey",
        get_signing_key
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/GetSigningKeyUsage",
        get_signing_key_usage
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/PlanEnrollSigningKey",
        plan_enroll_signing_key
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/EnrollSigningKey",
        apply_enroll_signing_key
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/PlanRotateSigningKey",
        plan_rotate_signing_key
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/RotateSigningKey",
        apply_rotate_signing_key
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/PlanRetireSigningKey",
        plan_retire_signing_key
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/RetireSigningKey",
        apply_retire_signing_key
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/PlanSetSigningKeyUsage",
        plan_set_signing_key_usage
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.SigningKeyService/SetSigningKeyUsage",
        apply_set_signing_key_usage
    );
    // DirectUploadService uses the deployment's protected metadata dispatch.
    r = r.route(
        "/aos.hub.v1.DirectUploadService/GetCapabilities",
        post(protected_direct_upload_required),
    );
    r = r.route(
        "/aos.hub.v1.DirectUploadService/BeginBatch",
        post(protected_direct_upload_required),
    );
    r = r.route(
        "/aos.hub.v1.DirectUploadService/StatusBatch",
        post(protected_direct_upload_required),
    );
    r = r.route(
        "/aos.hub.v1.DirectUploadService/GrantPartsBatch",
        post(protected_direct_upload_required),
    );
    r = r.route(
        "/aos.hub.v1.DirectUploadService/ReportPartsBatch",
        post(protected_direct_upload_required),
    );
    r = r.route(
        "/aos.hub.v1.DirectUploadService/CompleteBatch",
        post(protected_direct_upload_required),
    );
    r = r.route(
        "/aos.hub.v1.DirectUploadService/Abort",
        post(protected_direct_upload_required),
    );
    // RegistryMirrorService — registry-owned upstream synchronization.
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryMirrorService/GetRegistryMirror",
        get_registry_mirror
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryMirrorService/PlanSetRegistryMirror",
        plan_set_registry_mirror
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryMirrorService/SetRegistryMirror",
        set_registry_mirror
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryMirrorService/PlanDeleteRegistryMirror",
        plan_delete_registry_mirror
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryMirrorService/DeleteRegistryMirror",
        delete_registry_mirror
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryMirrorService/PlanSyncRegistryMirror",
        plan_sync_registry_mirror
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryMirrorService/SyncRegistryMirror",
        sync_registry_mirror
    );
    // ProjectService
    r = rpc_route!(r, "/aos.hub.v1.ProjectService/ListProjects", list_projects);
    r = rpc_route!(r, "/aos.hub.v1.ProjectService/GetProject", get_project);
    r = rpc_route!(
        r,
        "/aos.hub.v1.ProjectService/PlanCreateProject",
        plan_create_project
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ProjectService/CreateProject",
        apply_create_project
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ProjectService/PlanDeleteProject",
        plan_delete_project
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ProjectService/DeleteProject",
        apply_delete_project
    );
    // Permanent physical authority decisions remain instance-root only.
    r = rpc_route!(
        r,
        "/aos.hub.v1.StorageAuthorityService/PlanStorageAuthorityDecision",
        plan_storage_authority_decision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.StorageAuthorityService/StorageAuthorityDecision",
        apply_storage_authority_decision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.StorageAuthorityService/GetAuthority",
        get_storage_authority
    );
    // BindingService — final topology identity/spec lifecycle.
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/ListBindings",
        list_bindings_v1
    );
    r = rpc_route!(r, "/aos.hub.v1.BindingService/GetBinding", get_binding_v1);
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/PlanCreateBinding",
        plan_create_binding
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/CreateBinding",
        apply_create_binding
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/PlanDeleteBinding",
        plan_delete_binding
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/DeleteBinding",
        apply_delete_binding
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/PlanSetBindingCredential",
        plan_set_binding_credential
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/SetBindingCredential",
        apply_set_binding_credential
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/PlanRotateBindingCredential",
        plan_rotate_binding_credential
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/RotateBindingCredential",
        apply_rotate_binding_credential
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/PlanValidateBindingCredential",
        plan_validate_binding_credential
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/ValidateBindingCredential",
        validate_binding_credential
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/PlanGrantBindingScope",
        plan_grant_binding_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/GrantBindingScope",
        apply_grant_binding_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/PlanRevokeBindingScope",
        plan_revoke_binding_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/RevokeBindingScope",
        apply_revoke_binding_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/ListBindingWriteRevisions",
        list_binding_write_revisions
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/GetBindingWriteRevision",
        get_binding_write_revision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/GetInstanceTopologyDefaults",
        get_instance_topology_defaults
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/PlanSetInstanceTopologyDefaults",
        plan_set_instance_topology_defaults
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/SetInstanceTopologyDefaults",
        apply_set_instance_topology_defaults
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/GetOrganizationTopologyDefaults",
        get_organization_topology_defaults
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/PlanSetOrganizationTopologyDefaults",
        plan_set_organization_topology_defaults
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BindingService/SetOrganizationTopologyDefaults",
        apply_set_organization_topology_defaults
    );
    // DomainService — immutable hostname identity and explicit desired/observed posture.
    r = rpc_route!(r, "/aos.hub.v1.DomainService/ListDomains", list_domains);
    r = rpc_route!(r, "/aos.hub.v1.DomainService/GetDomain", get_domain);
    r = rpc_route!(
        r,
        "/aos.hub.v1.DomainService/PlanCreateDomain",
        plan_create_domain
    );
    r = rpc_route!(r, "/aos.hub.v1.DomainService/CreateDomain", create_domain);
    r = rpc_route!(
        r,
        "/aos.hub.v1.DomainService/PlanConfigureDomainDns",
        plan_configure_domain_dns
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DomainService/ConfigureDomainDns",
        configure_domain_dns
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DomainService/PlanConfigureDomainCertificate",
        plan_configure_domain_certificate
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DomainService/ConfigureDomainCertificate",
        configure_domain_certificate
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DomainService/PlanVerifyDomain",
        plan_verify_domain
    );
    r = rpc_route!(r, "/aos.hub.v1.DomainService/VerifyDomain", verify_domain);
    r = rpc_route!(
        r,
        "/aos.hub.v1.DomainService/PlanDeleteDomain",
        plan_delete_domain
    );
    r = rpc_route!(r, "/aos.hub.v1.DomainService/DeleteDomain", delete_domain);
    // NetworkPolicyService — immutable identity, revision, and controller views.
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/ListNetworkPolicies",
        list_network_policies
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/GetNetworkPolicy",
        get_network_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/PlanCreateNetworkPolicy",
        plan_create_network_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/CreateNetworkPolicy",
        create_network_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/ListNetworkPolicyRevisions",
        list_network_policy_revisions
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/GetNetworkPolicyRevision",
        get_network_policy_revision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/PlanReviseNetworkPolicy",
        plan_revise_network_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/ReviseNetworkPolicy",
        revise_network_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/PlanActivateNetworkPolicyRevision",
        plan_activate_network_policy_revision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/ActivateNetworkPolicyRevision",
        activate_network_policy_revision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/PlanRetireNetworkPolicyRevision",
        plan_retire_network_policy_revision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/RetireNetworkPolicyRevision",
        retire_network_policy_revision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/PlanGrantNetworkPolicyScope",
        plan_grant_network_policy_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/GrantNetworkPolicyScope",
        apply_grant_network_policy_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/PlanRevokeNetworkPolicyScope",
        plan_revoke_network_policy_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/RevokeNetworkPolicyScope",
        apply_revoke_network_policy_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/PlanDeleteNetworkPolicy",
        plan_delete_network_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.NetworkPolicyService/DeleteNetworkPolicy",
        delete_network_policy
    );
    // DeliveryService — endpoint identity and controller-observation reads.
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanDeliveryDestination",
        plan_delivery_destination
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/ApplyDeliveryDestination",
        apply_delivery_destination
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/GetDeliveryWorkflow",
        get_delivery_workflow
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/ListDeliveryWorkflows",
        list_delivery_workflows
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/ResumeDeliveryDestination",
        resume_delivery_destination
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanActivateDeliveryDestination",
        plan_activate_delivery_destination
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/ActivateDeliveryDestination",
        activate_delivery_destination
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/ListEndpoints",
        list_endpoints
    );
    r = rpc_route!(r, "/aos.hub.v1.DeliveryService/GetEndpoint", get_endpoint);
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanCreateEndpoint",
        plan_create_endpoint
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/CreateEndpoint",
        apply_create_endpoint
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/ListEndpointGenerations",
        list_endpoint_generations
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/GetEndpointGeneration",
        get_endpoint_generation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanStageEndpointGeneration",
        plan_stage_endpoint_generation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/StageEndpointGeneration",
        stage_endpoint_generation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanActivateEndpointGeneration",
        plan_activate_endpoint_generation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/ActivateEndpointGeneration",
        activate_endpoint_generation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanGrantEndpointScope",
        plan_grant_endpoint_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/GrantEndpointScope",
        apply_grant_endpoint_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanRevokeEndpointScope",
        plan_revoke_endpoint_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/RevokeEndpointScope",
        apply_revoke_endpoint_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanDeleteEndpoint",
        plan_delete_endpoint
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/DeleteEndpoint",
        delete_endpoint
    );
    r = rpc_route!(r, "/aos.hub.v1.DeliveryService/ListGateways", list_gateways);
    r = rpc_route!(r, "/aos.hub.v1.DeliveryService/GetGateway", get_gateway);
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanCreateGateway",
        plan_create_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/CreateGateway",
        create_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanUpdateGateway",
        plan_update_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/UpdateGateway",
        update_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanGrantGatewayScope",
        plan_grant_gateway_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/GrantGatewayScope",
        grant_gateway_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanRevokeGatewayScope",
        plan_revoke_gateway_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/RevokeGatewayScope",
        revoke_gateway_scope
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PreviewGatewayRoutes",
        preview_gateway_routes
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanEnableGateway",
        plan_enable_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/EnableGateway",
        enable_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanDisableGateway",
        plan_disable_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/DisableGateway",
        disable_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/PlanDeleteGateway",
        plan_delete_gateway
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DeliveryService/DeleteGateway",
        delete_gateway
    );
    // RouteService — explicit immutable route identities and plan/apply mutations.
    r = rpc_route!(r, "/aos.hub.v1.RouteService/ListRoutes", list_routes);
    r = rpc_route!(r, "/aos.hub.v1.RouteService/GetRoute", get_route);
    r = rpc_route!(
        r,
        "/aos.hub.v1.RouteService/PlanCreateRoute",
        plan_create_route
    );
    r = rpc_route!(r, "/aos.hub.v1.RouteService/CreateRoute", create_route);
    r = rpc_route!(
        r,
        "/aos.hub.v1.RouteService/PlanUpdateRoute",
        plan_update_route
    );
    r = rpc_route!(r, "/aos.hub.v1.RouteService/UpdateRoute", update_route);
    r = rpc_route!(
        r,
        "/aos.hub.v1.RouteService/PlanReplaceRoute",
        plan_replace_route
    );
    r = rpc_route!(r, "/aos.hub.v1.RouteService/ReplaceRoute", replace_route);
    r = rpc_route!(
        r,
        "/aos.hub.v1.RouteService/PlanEnableRoute",
        plan_enable_route
    );
    r = rpc_route!(r, "/aos.hub.v1.RouteService/EnableRoute", enable_route);
    r = rpc_route!(
        r,
        "/aos.hub.v1.RouteService/PlanDisableRoute",
        plan_disable_route
    );
    r = rpc_route!(r, "/aos.hub.v1.RouteService/DisableRoute", disable_route);
    r = rpc_route!(
        r,
        "/aos.hub.v1.RouteService/PlanDeleteRoute",
        plan_delete_route
    );
    r = rpc_route!(r, "/aos.hub.v1.RouteService/DeleteRoute", delete_route);
    r = rpc_route!(
        r,
        "/aos.hub.v1.RouteService/PlanSetRouteAdvertisement",
        plan_set_route_advertisement
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RouteService/SetRouteAdvertisement",
        set_route_advertisement
    );
    r = rpc_route!(r, "/aos.hub.v1.RouteService/ExplainRoute", explain_route);
    // TopologyService — typed registry/cache placement inventory.
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/GetSurfaceTopology",
        get_surface_topology
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/ExplainSurfaceRequest",
        explain_surface_request
    );
    r = r.route(
        LIST_PLACEMENTS_PATH,
        post(
            |State(state): State<SharedState>, headers: HeaderMap, body: Bytes| {
                let svc = from_state(state);
                send_bridge(unary(svc, headers, body, |svc, auth, req| async move {
                    svc.list_placements(auth.as_deref(), req).await
                }))
            },
        ),
    );
    r = r.route(
        GET_PLACEMENT_PATH,
        post(
            |State(state): State<SharedState>, headers: HeaderMap, body: Bytes| {
                let svc = from_state(state);
                send_bridge(unary(svc, headers, body, |svc, auth, req| async move {
                    svc.get_placement(auth.as_deref(), req).await
                }))
            },
        ),
    );
    r = rpc_route!(r, PLAN_CREATE_PLACEMENT_PATH, plan_create_placement);
    r = rpc_route!(r, CREATE_PLACEMENT_PATH, apply_create_placement);
    r = rpc_route!(r, PLAN_UPDATE_PLACEMENT_PATH, plan_update_placement);
    r = rpc_route!(r, UPDATE_PLACEMENT_PATH, apply_update_placement);
    r = rpc_route!(r, GET_WRITE_AUTHORITY_PATH, get_write_authority);
    r = rpc_route!(r, PLAN_PROMOTE_PLACEMENT_PATH, plan_promote_placement);
    r = rpc_route!(r, PROMOTE_PLACEMENT_PATH, promote_placement);
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/PlanCancelPlacementPromotion",
        plan_cancel_placement_promotion
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/CancelPlacementPromotion",
        cancel_placement_promotion
    );
    r = rpc_route!(
        r,
        PLAN_REMOVE_WRITE_AUTHORITY_PATH,
        plan_remove_write_authority
    );
    r = rpc_route!(r, REMOVE_WRITE_AUTHORITY_PATH, remove_write_authority);
    r = rpc_route!(r, PLAN_DRAIN_PLACEMENT_PATH, plan_drain_placement);
    r = rpc_route!(r, DRAIN_PLACEMENT_PATH, drain_placement);
    r = rpc_route!(
        r,
        PLAN_CANCEL_PLACEMENT_DRAIN_PATH,
        plan_cancel_placement_drain
    );
    r = rpc_route!(r, CANCEL_PLACEMENT_DRAIN_PATH, cancel_placement_drain);
    r = rpc_route!(r, PLAN_DELETE_PLACEMENT_PATH, plan_delete_placement);
    r = rpc_route!(r, DELETE_PLACEMENT_PATH, apply_delete_placement);
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/PlanScanPlacement",
        plan_scan_placement
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/ScanPlacement",
        scan_placement
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/PlanReplicatePlacement",
        plan_replicate_placement
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/ReplicatePlacement",
        replicate_placement
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/PlanRepairPlacement",
        plan_repair_placement
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/RepairPlacement",
        repair_placement
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/ListObjectPresence",
        list_object_presence
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/ListPlacementPolicies",
        list_placement_policies
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/GetPlacementPolicy",
        get_placement_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/ListPlacementPolicyRevisions",
        list_placement_policy_revisions
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/GetPlacementPolicyRevision",
        get_placement_policy_revision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/PlanCreatePlacementPolicy",
        plan_create_placement_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/CreatePlacementPolicy",
        create_placement_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/PlanRevisePlacementPolicy",
        plan_revise_placement_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/RevisePlacementPolicy",
        revise_placement_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/TestPlacementPolicyRevision",
        test_placement_policy_revision
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/ListPlacementEquivalences",
        list_placement_equivalences
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/PlanConfirmPlacementEquivalence",
        plan_confirm_placement_equivalence
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/ConfirmPlacementEquivalence",
        confirm_placement_equivalence
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/PlanDeletePlacementEquivalence",
        plan_delete_placement_equivalence
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.TopologyService/DeletePlacementEquivalence",
        delete_placement_equivalence
    );
    // PackageService
    r = rpc_route!(r, "/aos.hub.v1.PackageService/ListPackages", list_packages);
    r = rpc_route!(r, "/aos.hub.v1.PackageService/GetPackage", get_package);
    // AssessmentService
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/GetAssessmentStatus",
        get_assessment_status
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/GetAssessment",
        get_assessment
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/ListAssessmentAlerts",
        list_assessment_alerts
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/PlanAcknowledgeAssessmentAlert",
        plan_acknowledge_assessment_alert
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/AcknowledgeAssessmentAlert",
        acknowledge_assessment_alert
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/ListAssessmentSchedules",
        list_assessment_schedules
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/PlanUpsertAssessmentSchedule",
        plan_upsert_assessment_schedule
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/UpsertAssessmentSchedule",
        upsert_assessment_schedule
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/PlanDeleteAssessmentSchedule",
        plan_delete_assessment_schedule
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/DeleteAssessmentSchedule",
        delete_assessment_schedule
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/ListAssessmentDispositions",
        list_assessment_dispositions
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/PlanCreateAssessmentDisposition",
        plan_create_assessment_disposition
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/CreateAssessmentDisposition",
        create_assessment_disposition
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/PlanRevokeAssessmentDisposition",
        plan_revoke_assessment_disposition
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AssessmentService/RevokeAssessmentDisposition",
        revoke_assessment_disposition
    );
    // ScanService
    r = rpc_route!(
        r,
        "/aos.hub.v1.ScanService/PlanRequestScan",
        plan_request_scan
    );
    r = rpc_route!(r, "/aos.hub.v1.ScanService/RequestScan", request_scan);
    r = rpc_route!(r, "/aos.hub.v1.ScanService/GetScan", get_scan);
    r = rpc_route!(r, "/aos.hub.v1.ScanService/ListScans", list_scans);
    r = rpc_route!(r, "/aos.hub.v1.ScanService/CancelScan", cancel_scan);
    r = rpc_route!(r, "/aos.hub.v1.ScanService/RetryScan", retry_scan);
    // DocumentationService
    r = rpc_route!(
        r,
        "/aos.hub.v1.DocumentationService/GetPackageDocumentation",
        get_package_documentation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DocumentationService/GetPackageAbilityReference",
        get_package_ability_reference
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DocumentationService/GetReleaseAbilityGraph",
        get_release_ability_graph
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DocumentationService/SearchPackageDocumentation",
        search_package_documentation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DocumentationService/ListPackageOptions",
        list_package_options
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DocumentationService/GetPackageOption",
        get_package_option
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DocumentationService/ComparePackageDocumentation",
        compare_package_documentation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DocumentationService/GetDocumentationArtifact",
        get_documentation_artifact
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.DocumentationService/GetPackageDocumentationSchema",
        get_package_documentation_schema
    );
    // AbilityDeploymentService - authenticated, private live reference overlays.
    r = rpc_route!(
        r,
        "/aos.hub.v1.AbilityDeploymentService/PlanConfigureReporter",
        plan_configure_ability_deployment_reporter
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AbilityDeploymentService/ConfigureReporter",
        configure_ability_deployment_reporter
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AbilityDeploymentService/ReportPackageOverlay",
        report_package_ability_deployment
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.AbilityDeploymentService/GetPackageOverlay",
        get_package_ability_deployment
    );
    // ChannelService
    r = rpc_route!(r, "/aos.hub.v1.ChannelService/ListChannels", list_channels);
    r = rpc_route!(r, "/aos.hub.v1.ChannelService/GetChannel", get_channel);
    // ImageService — signed catalog discovery and immutable disk resolution.
    r = rpc_route!(r, "/aos.hub.v1.ImageService/ListImages", list_images);
    r = rpc_route!(r, "/aos.hub.v1.ImageService/GetImage", get_image);
    r = rpc_route!(r, "/aos.hub.v1.ImageService/ResolveImage", resolve_image);
    // ContainerService - OCI administration and verified publication.
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerRepositories",
        list_container_repositories
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerRepository",
        get_container_repository
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanCreateContainerRepository",
        plan_create_container_repository
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/CreateContainerRepository",
        create_container_repository
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanUpdateContainerRepository",
        plan_update_container_repository
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/UpdateContainerRepository",
        update_container_repository
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanDeleteContainerRepository",
        plan_delete_container_repository
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/DeleteContainerRepository",
        delete_container_repository
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerTags",
        list_container_tags
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerTag",
        get_container_tag
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ResolveContainerTag",
        resolve_container_tag
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerTagHistory",
        list_container_tag_history
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanSetContainerTag",
        plan_set_container_tag
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/SetContainerTag",
        set_container_tag
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanUnsetContainerTag",
        plan_unset_container_tag
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/UnsetContainerTag",
        unset_container_tag
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerManifest",
        get_container_manifest
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerPlatforms",
        list_container_platforms
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerPlatform",
        get_container_platform
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerLayers",
        list_container_layers
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerLayer",
        get_container_layer
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerReferrers",
        list_container_referrers
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerPublications",
        list_container_publications
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerProvenance",
        get_container_provenance
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerRetentionPolicy",
        get_container_retention_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanSetContainerRetentionPolicy",
        plan_set_container_retention_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/SetContainerRetentionPolicy",
        set_container_retention_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerNamespace",
        get_container_namespace
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanSetContainerNamespace",
        plan_set_container_namespace
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/SetContainerNamespace",
        set_container_namespace
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanRunContainerGc",
        plan_run_container_gc
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/RunContainerGc",
        run_container_gc
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/CancelContainerGcRun",
        cancel_container_gc_run
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerGcRun",
        get_container_gc_run
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerGcRuns",
        list_container_gc_runs
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerGcCandidates",
        list_container_gc_candidates
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerGcBlockers",
        list_container_gc_blockers
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerGcPlacementActions",
        list_container_gc_placement_actions
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/RequeueContainerGcPlacementAction",
        requeue_container_gc_placement_action
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ListContainerUntrackedInventory",
        list_container_untracked_inventory
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanRepairContainerUntrackedObject",
        plan_repair_container_untracked_object
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/RepairContainerUntrackedObject",
        repair_container_untracked_object
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerUntrackedRepair",
        get_container_untracked_repair
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/PlanContainerRegistryPurgeFence",
        plan_container_registry_purge_fence
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/ApplyContainerRegistryPurgeFence",
        apply_container_registry_purge_fence
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerRegistryPurgeFence",
        get_container_registry_purge_fence
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/BeginContainerPublication",
        begin_container_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/GetContainerPublication",
        get_container_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/CommitContainerPublication",
        commit_container_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.ContainerService/AbortContainerPublication",
        abort_container_publication
    );
    // AuditService
    r = rpc_route!(r, "/aos.hub.v1.AuditService/ListAudit", list_audit);
    // InstanceService
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/GetInstanceSettings",
        get_instance_settings
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/PlanSetInstanceSettings",
        plan_set_instance_settings
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/SetInstanceSettings",
        apply_set_instance_settings
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/TriggerInstanceMaintenance",
        trigger_instance_maintenance
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/ListInstanceOciRoutes",
        list_instance_oci_routes
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/GetInstanceOciRoute",
        get_instance_oci_route
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/PlanCreateInstanceOciRoute",
        plan_create_instance_oci_route
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/CreateInstanceOciRoute",
        create_instance_oci_route
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/PlanUpdateInstanceOciRoute",
        plan_update_instance_oci_route
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/UpdateInstanceOciRoute",
        update_instance_oci_route
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/PlanDeleteInstanceOciRoute",
        plan_delete_instance_oci_route
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/DeleteInstanceOciRoute",
        delete_instance_oci_route
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/PlanConvertRouteToInstanceOciRoute",
        plan_convert_route_to_instance_oci_route
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.InstanceService/ConvertRouteToInstanceOciRoute",
        convert_route_to_instance_oci_route
    );
    // RegistryConfigurationService
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryConfigurationService/ListChangesets",
        list_changesets
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.RegistryConfigurationService/GetChangeset",
        get_changeset
    );
    // IdentityService — service-account / grant / token management (the machine API
    // behind the console's identity settings).
    r = rpc_route!(r, "/aos.hub.v1.IdentityService/WhoAmI", who_am_i);
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/ListServiceAccounts",
        list_service_accounts
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/GetServiceAccount",
        get_service_account
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanCreateServiceAccount",
        plan_create_service_account
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/CreateServiceAccount",
        apply_create_service_account
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanUpdateServiceAccount",
        plan_update_service_account
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/UpdateServiceAccount",
        apply_update_service_account
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanDeleteServiceAccount",
        plan_delete_service_account
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/DeleteServiceAccount",
        apply_delete_service_account
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/ListMemberships",
        list_memberships
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/GetMembership",
        get_membership
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanSetMembership",
        plan_set_membership
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/SetMembership",
        apply_set_membership
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/ListInvitations",
        list_invitations
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/GetInvitation",
        get_invitation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanCreateInvitation",
        plan_create_invitation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/CreateInvitation",
        apply_create_invitation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanCancelInvitation",
        plan_cancel_invitation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/CancelInvitation",
        apply_cancel_invitation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/AcceptInvitation",
        accept_invitation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/GetIdentityProvider",
        get_identity_provider
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanSetIdentityProvider",
        plan_set_identity_provider
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/SetIdentityProvider",
        apply_set_identity_provider
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanRemoveIdentityProvider",
        plan_remove_identity_provider
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/RemoveIdentityProvider",
        apply_remove_identity_provider
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/ListOrganizationDomains",
        list_organization_domains
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/GetOrganizationDomain",
        get_organization_domain
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanClaimOrganizationDomain",
        plan_claim_organization_domain
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/ClaimOrganizationDomain",
        apply_claim_organization_domain
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanVerifyOrganizationDomain",
        plan_verify_organization_domain
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/VerifyOrganizationDomain",
        apply_verify_organization_domain
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanReleaseOrganizationDomain",
        plan_release_organization_domain
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/ReleaseOrganizationDomain",
        apply_release_organization_domain
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanIssueAccessToken",
        plan_issue_access_token
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/IssueAccessToken",
        apply_issue_access_token
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/PlanRetireAccessToken",
        plan_retire_access_token
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/RetireAccessToken",
        apply_retire_access_token
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.IdentityService/ListAccessTokens",
        list_access_tokens
    );
    // WebhookService
    r = rpc_route!(r, "/aos.hub.v1.WebhookService/ListWebhooks", list_webhooks);
    r = rpc_route!(
        r,
        "/aos.hub.v1.WebhookService/PlanCreateWebhook",
        plan_create_webhook
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.WebhookService/CreateWebhook",
        apply_create_webhook
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.WebhookService/PlanDeleteWebhook",
        plan_delete_webhook
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.WebhookService/DeleteWebhook",
        apply_delete_webhook
    );
    // PublishService
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/UpsertStagedRelease",
        upsert_staged_release
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/GetStagedRelease",
        get_staged_release
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/ListStagedReleases",
        list_staged_releases
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/FinalizeStagedRelease",
        finalize_staged_release
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/DiscardStagedRelease",
        discard_staged_release
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/BeginRegistryPublication",
        begin_registry_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/BeginRegistryPublicationManifest",
        begin_registry_publication_manifest
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/AppendRegistryPublicationManifest",
        append_registry_publication_manifest
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/SealRegistryPublicationManifest",
        seal_registry_publication_manifest
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/BeginRegistryPublicationMultipartUpload",
        begin_registry_publication_multipart_upload
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/CompleteRegistryPublicationMultipartUpload",
        complete_registry_publication_multipart_upload
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/AbortRegistryPublicationMultipartUpload",
        abort_registry_publication_multipart_upload
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/ListRegistryPublications",
        list_registry_publications
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/GetRegistryPublication",
        get_registry_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/CommitRegistryPublication",
        commit_registry_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/AbortRegistryPublication",
        abort_registry_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/BeginReleasePublication",
        begin_release_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/CommitReleasePublication",
        commit_release_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/RecordReleaseQualification",
        record_release_qualification
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/PromoteReleasePublication",
        promote_release_publication
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/GetReleaseReceipt",
        get_release_receipt
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/PublishReleaseTimestamp",
        publish_release_timestamp
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.PublishService/AdvanceReleaseChannel",
        advance_release_channel
    );
    r = r.route(
        "/aos.hub.v1.PublishService/UploadObject/{publication_id}/{object_id}",
        put(
            |State(state): State<SharedState>,
             Path((publication_id, object_id)): Path<(String, i64)>,
             hybrid_origin: Option<
                axum::extract::Extension<aos_hub_db::hybrid_ingress::HybridOriginRequest>,
            >,
             headers: HeaderMap,
             request: Request| {
                let svc = from_state(state);
                send_bridge(async move {
                    let body = request.into_body();
                    if let Some(phase) = headers
                        .get(aos_hub_db::hybrid_ingress::HYBRID_UPLOAD_PHASE_HEADER)
                        .and_then(|value| value.to_str().ok())
                    {
                        if hybrid_origin.is_none() {
                            return StatusCode::FORBIDDEN.into_response();
                        }
                        let body = match axum::body::to_bytes(body, 64 * 1024).await {
                            Ok(body) => body,
                            Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
                        };
                        return match phase {
                            "admit" => {
                                if !body.is_empty() {
                                    return StatusCode::BAD_REQUEST.into_response();
                                }
                                match svc
                                    .admit_hybrid_registry_publication_object(
                                        auth_header(&headers).as_deref(),
                                        &publication_id,
                                        object_id,
                                    )
                                    .await
                                {
                                    Ok(admission) => Json(admission).into_response(),
                                    Err(error) => error_response(&error),
                                }
                            }
                            "complete" => {
                                let request = serde_json::from_slice::<
                                    aos_hub_db::hybrid_ingress::HybridPublicationUploadCompletionRequest,
                                >(&body);
                                match request {
                                    Ok(request) => match svc
                                        .complete_hybrid_registry_publication_object(
                                            auth_header(&headers).as_deref(),
                                            &publication_id,
                                            object_id,
                                            request,
                                        )
                                        .await
                                    {
                                        Ok(()) => StatusCode::CREATED.into_response(),
                                        Err(error) => error_response(&error),
                                    },
                                    Err(_) => StatusCode::BAD_REQUEST.into_response(),
                                }
                            }
                            _ => StatusCode::BAD_REQUEST.into_response(),
                        };
                    }
                    if hybrid_origin.is_some() {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                    match svc
                        .upload_registry_publication_object(
                            auth_header(&headers).as_deref(),
                            &publication_id,
                            object_id,
                            body,
                        )
                        .await
                    {
                        Ok(()) => StatusCode::CREATED.into_response(),
                        Err(error) => error_response(&error),
                    }
                })
            },
        ),
    );
    r = r.route(
        "/aos.hub.v1.PublishService/UploadPart/{upload_id}/{part_number}",
        put(
            |State(state): State<SharedState>,
             Path((upload_id, part_number)): Path<(String, u32)>,
             hybrid_origin: Option<
                axum::extract::Extension<aos_hub_db::hybrid_ingress::HybridOriginRequest>,
            >,
             headers: HeaderMap,
             request: Request| {
                let svc = from_state(state);
                send_bridge(async move {
                    if let Some(phase) = headers
                        .get(aos_hub_db::hybrid_ingress::HYBRID_UPLOAD_PHASE_HEADER)
                        .and_then(|value| value.to_str().ok())
                    {
                        if hybrid_origin.is_none() {
                            return StatusCode::FORBIDDEN.into_response();
                        }
                        let body = match axum::body::to_bytes(request.into_body(), 256 * 1024).await
                        {
                            Ok(body) => body,
                            Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
                        };
                        return match phase {
                            "preflight" if body.is_empty() => match svc
                                .preflight_hybrid_registry_publication_part(
                                    auth_header(&headers).as_deref(),
                                    &upload_id,
                                    part_number,
                                )
                                .await
                            {
                                Ok(preflight) => Json(preflight).into_response(),
                                Err(error) => error_response(&error),
                            },
                            "admit" => match serde_json::from_slice::<
                                aos_hub_db::hybrid_ingress::HybridPublicationPartAdmissionRequest,
                            >(&body)
                            {
                                Ok(admission) => match svc
                                    .admit_hybrid_registry_publication_part(
                                        auth_header(&headers).as_deref(),
                                        &upload_id,
                                        part_number,
                                        admission,
                                    )
                                    .await
                                {
                                    Ok(admitted) => Json(admitted).into_response(),
                                    Err(error) => error_response(&error),
                                },
                                Err(_) => StatusCode::BAD_REQUEST.into_response(),
                            },
                            "complete" => match serde_json::from_slice::<
                                aos_hub_db::hybrid_ingress::HybridPublicationPartCompletionRequest,
                            >(&body)
                            {
                                Ok(completion) => match svc
                                    .complete_hybrid_registry_publication_part(
                                        auth_header(&headers).as_deref(),
                                        &upload_id,
                                        part_number,
                                        completion,
                                    )
                                    .await
                                {
                                    Ok(part) => Json(part).into_response(),
                                    Err(error) => error_response(&error),
                                },
                                Err(_) => StatusCode::BAD_REQUEST.into_response(),
                            },
                            _ => StatusCode::BAD_REQUEST.into_response(),
                        };
                    }
                    if hybrid_origin.is_some() {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                    let body = match axum::body::to_bytes(
                        request.into_body(),
                        CONNECT_REQUEST_BODY_LIMIT_BYTES,
                    )
                    .await
                    {
                        Ok(body) => body,
                        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
                    };
                    match svc
                        .upload_registry_publication_multipart_part(
                            auth_header(&headers).as_deref(),
                            &upload_id,
                            part_number,
                            &body,
                        )
                        .await
                    {
                        Ok(part) => Json(part).into_response(),
                        Err(error) => error_response(&error),
                    }
                })
            },
        ),
    );
    // GitService
    r = rpc_route!(r, "/aos.hub.v1.GitService/GitLog", git_log);
    r = rpc_route!(r, "/aos.hub.v1.GitService/GitDiff", git_diff);
    r = rpc_route!(
        r,
        "/aos.hub.v1.GitService/ListChangeRequests",
        list_change_requests
    );
    // BinaryCacheService
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/ListBinaryCaches",
        list_binary_caches
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/GetBinaryCache",
        get_binary_cache
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanCreateBinaryCache",
        plan_create_binary_cache
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/CreateBinaryCache",
        create_binary_cache
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanUpdateBinaryCache",
        plan_update_binary_cache
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/UpdateBinaryCache",
        update_binary_cache
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanDeleteBinaryCache",
        plan_delete_binary_cache
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/DeleteBinaryCache",
        delete_binary_cache
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/GetCacheGcPolicy",
        get_cache_gc_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanSetCacheGcPolicy",
        plan_set_cache_gc_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/SetCacheGcPolicy",
        set_cache_gc_policy
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanRunCacheGc",
        plan_run_cache_gc
    );
    r = rpc_route!(r, "/aos.hub.v1.BinaryCacheService/RunCacheGc", run_cache_gc);
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanAcknowledgeCacheGcFirstSweep",
        plan_acknowledge_cache_gc_first_sweep
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/AcknowledgeCacheGcFirstSweep",
        acknowledge_cache_gc_first_sweep
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/GetCacheGcPlan",
        get_cache_gc_plan
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/GetCacheGcRun",
        get_cache_gc_run
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/ListCacheGcRuns",
        list_cache_gc_runs
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/GetCacheGcDeletionJob",
        get_cache_gc_deletion_job
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/ListCacheGcDeletionJobs",
        list_cache_gc_deletion_jobs
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanRetryCacheGcDeletionJob",
        plan_retry_cache_gc_deletion_job
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/RetryCacheGcDeletionJob",
        retry_cache_gc_deletion_job
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanAbandonCacheGcDeletionJob",
        plan_abandon_cache_gc_deletion_job
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/AbandonCacheGcDeletionJob",
        abandon_cache_gc_deletion_job
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/ListRootReasons",
        list_root_reasons
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/GetRetentionRoot",
        get_retention_root
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/ListRetentionRoots",
        list_retention_roots
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanCreateManualRetentionRoot",
        plan_create_manual_retention_root
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/CreateManualRetentionRoot",
        create_manual_retention_root
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanRenewRetentionLease",
        plan_renew_retention_lease
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/RenewRetentionLease",
        renew_retention_lease
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanRevokeRetentionLease",
        plan_revoke_retention_lease
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/RevokeRetentionLease",
        revoke_retention_lease
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanDeleteManualRetentionRoot",
        plan_delete_manual_retention_root
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/DeleteManualRetentionRoot",
        delete_manual_retention_root
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanRefreshAllRetention",
        plan_refresh_all_retention
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/RefreshAllRetention",
        refresh_all_retention
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/PlanRunPlacementEviction",
        plan_run_placement_eviction
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/RunPlacementEviction",
        run_placement_eviction
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/SearchCache",
        search_cache
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/GetCacheObject",
        get_cache_object
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/CacheClosure",
        cache_closure
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/CreateCacheObjectUploads",
        create_cache_object_uploads
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/RegisterCacheNarinfos",
        register_cache_narinfos
    );
    r = r.route(
        "/aos.hub.v1.BinaryCacheService/UploadObject/{cache_id}/{ticket_id}/{encoded_path}",
        put(
            |State(state): State<SharedState>,
             Path((cache_id, ticket_id, encoded_path)): Path<(String, String, String)>,
             hybrid_origin: Option<
                axum::extract::Extension<aos_hub_db::hybrid_ingress::HybridOriginRequest>,
            >,
             headers: HeaderMap,
             body: Bytes| {
                let svc = from_state(state);
                send_bridge(async move {
                    if let Some(phase) = headers
                        .get(aos_hub_db::hybrid_ingress::HYBRID_UPLOAD_PHASE_HEADER)
                        .and_then(|value| value.to_str().ok())
                    {
                        if hybrid_origin.is_none() {
                            return StatusCode::FORBIDDEN.into_response();
                        }
                        return match phase {
                            "preflight" => {
                                if !body.is_empty() {
                                    return StatusCode::BAD_REQUEST.into_response();
                                }
                                match svc
                                    .preflight_hybrid_cache_upload(
                                        auth_header(&headers).as_deref(),
                                        &cache_id,
                                        &ticket_id,
                                        &encoded_path,
                                    )
                                    .await
                                {
                                    Ok(preflight) => Json(preflight).into_response(),
                                    Err(error) => error_response(&error),
                                }
                            }
                            "admit" => {
                                let request = serde_json::from_slice::<
                                    aos_hub_db::hybrid_ingress::HybridCacheUploadAdmissionRequest,
                                >(&body);
                                match request {
                                    Ok(request) => match svc
                                        .admit_hybrid_cache_upload(
                                            auth_header(&headers).as_deref(),
                                            &cache_id,
                                            &ticket_id,
                                            &encoded_path,
                                            request,
                                        )
                                        .await
                                    {
                                        Ok(admission) => Json(admission).into_response(),
                                        Err(error) => error_response(&error),
                                    },
                                    Err(_) => StatusCode::BAD_REQUEST.into_response(),
                                }
                            }
                            "complete" => {
                                let request = serde_json::from_slice::<
                                    aos_hub_db::hybrid_ingress::HybridCacheUploadCompletionRequest,
                                >(&body);
                                match request {
                                    Ok(request) => match svc
                                        .complete_hybrid_cache_upload(
                                            auth_header(&headers).as_deref(),
                                            &cache_id,
                                            &ticket_id,
                                            &encoded_path,
                                            request,
                                        )
                                        .await
                                    {
                                        Ok(()) => StatusCode::CREATED.into_response(),
                                        Err(error) => error_response(&error),
                                    },
                                    Err(_) => StatusCode::BAD_REQUEST.into_response(),
                                }
                            }
                            _ => StatusCode::BAD_REQUEST.into_response(),
                        };
                    }
                    if hybrid_origin.is_some() {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                    match svc
                        .upload_cache_object(
                            auth_header(&headers).as_deref(),
                            &cache_id,
                            &ticket_id,
                            &encoded_path,
                            &body,
                        )
                        .await
                    {
                        Ok(()) => StatusCode::CREATED.into_response(),
                        Err(error) => error_response(&error),
                    }
                })
            },
        ),
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/BeginCacheMultipartUpload",
        begin_cache_multipart_upload
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/CompleteCacheMultipartUpload",
        complete_cache_multipart_upload
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.BinaryCacheService/AbortCacheMultipartUpload",
        abort_cache_multipart_upload
    );
    r = r.route(
        "/aos.hub.v1.BinaryCacheService/UploadPart/{upload_id}/{part_number}",
        put(
            |State(state): State<SharedState>,
             Path((upload_id, part_number)): Path<(String, u32)>,
             hybrid_origin: Option<
                axum::extract::Extension<aos_hub_db::hybrid_ingress::HybridOriginRequest>,
            >,
             headers: HeaderMap,
             request: Request| {
                let svc = from_state(state);
                send_bridge(async move {
                    if let Some(phase) = headers
                        .get(aos_hub_db::hybrid_ingress::HYBRID_UPLOAD_PHASE_HEADER)
                        .and_then(|value| value.to_str().ok())
                    {
                        if hybrid_origin.is_none() {
                            return StatusCode::FORBIDDEN.into_response();
                        }
                        let body = match axum::body::to_bytes(request.into_body(), 4096).await {
                            Ok(body) => body,
                            Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
                        };
                        return match phase {
                            "preflight" if body.is_empty() => match svc
                                .preflight_hybrid_cache_part(
                                    auth_header(&headers).as_deref(),
                                    &upload_id,
                                    part_number,
                                )
                                .await
                            {
                                Ok(preflight) => Json(preflight).into_response(),
                                Err(error) => error_response(&error),
                            },
                            "admit" => match serde_json::from_slice::<
                                aos_hub_db::hybrid_ingress::HybridCachePartAdmissionRequest,
                            >(&body)
                            {
                                Ok(admission) => match svc
                                    .admit_hybrid_cache_part(
                                        auth_header(&headers).as_deref(),
                                        &upload_id,
                                        part_number,
                                        admission,
                                    )
                                    .await
                                {
                                    Ok(admitted) => Json(admitted).into_response(),
                                    Err(error) => error_response(&error),
                                },
                                Err(_) => StatusCode::BAD_REQUEST.into_response(),
                            },
                            "complete" => match serde_json::from_slice::<
                                aos_hub_db::hybrid_ingress::HybridCachePartCompletionRequest,
                            >(&body)
                            {
                                Ok(completion) => match svc
                                    .complete_hybrid_cache_part(
                                        auth_header(&headers).as_deref(),
                                        &upload_id,
                                        part_number,
                                        completion,
                                    )
                                    .await
                                {
                                    Ok(part) => Json(aos_hub_api::CacheMultipartPart {
                                        part_number: part.part_number,
                                        etag: part.etag,
                                    })
                                    .into_response(),
                                    Err(error) => error_response(&error),
                                },
                                Err(_) => StatusCode::BAD_REQUEST.into_response(),
                            },
                            _ => StatusCode::BAD_REQUEST.into_response(),
                        };
                    }
                    if hybrid_origin.is_some() {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                    let body = match axum::body::to_bytes(
                        request.into_body(),
                        CONNECT_REQUEST_BODY_LIMIT_BYTES,
                    )
                    .await
                    {
                        Ok(body) => body,
                        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
                    };
                    match svc
                        .upload_cache_multipart_part(
                            auth_header(&headers).as_deref(),
                            &upload_id,
                            part_number,
                            &body,
                        )
                        .await
                    {
                        Ok(part) => Json(part).into_response(),
                        Err(error) => error_response(&error),
                    }
                })
            },
        ),
    );
    // CacheIntegrationService — independent publication, retention, and population facts.
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/ListRegistryCacheIntegrations",
        list_registry_cache_integrations
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/ListCacheRegistryIntegrations",
        list_cache_registry_integrations
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/GetCacheRegistryIntegration",
        get_cache_registry_integration
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PreviewCacheIntegration",
        preview_cache_integration
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/GetConsumerCacheStack",
        get_consumer_cache_stack
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/ValidateConsumerCacheStack",
        validate_consumer_cache_stack
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PlanCreateConsumerCacheChangeset",
        plan_create_consumer_cache_changeset
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/CreateConsumerCacheChangeset",
        create_consumer_cache_changeset
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/GetRetentionSubscription",
        get_retention_subscription
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/ListRetentionSubscriptions",
        list_retention_subscriptions
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PlanSetRetentionSubscription",
        plan_set_retention_subscription
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/SetRetentionSubscription",
        set_retention_subscription
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PlanDeleteRetentionSubscription",
        plan_delete_retention_subscription
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/DeleteRetentionSubscription",
        delete_retention_subscription
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PlanRefreshRetentionSubscription",
        plan_refresh_retention_subscription
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/RefreshRetentionSubscription",
        refresh_retention_subscription
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/ExplainRetention",
        explain_retention
    );
    // CacheIntegrationService population and coverage
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/GetPopulationTarget",
        get_population_target
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/ListPopulationTargets",
        list_population_targets
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PlanSetPopulationTarget",
        plan_set_population_target
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/SetPopulationTarget",
        set_population_target
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PlanDeletePopulationTarget",
        plan_delete_population_target
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/DeletePopulationTarget",
        delete_population_target
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PlanRunPopulation",
        plan_run_population
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/RunPopulation",
        run_population
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/GetCoverage",
        get_coverage
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PlanRunCoverageValidation",
        plan_run_coverage_validation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/RunCoverageValidation",
        run_coverage_validation
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/PlanRunCoverageRepair",
        plan_run_coverage_repair
    );
    r = rpc_route!(
        r,
        "/aos.hub.v1.CacheIntegrationService/RunCoverageRepair",
        run_coverage_repair
    );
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
    // Browse and static control-plane routes are mounted only when requested.
    // Machine bytes are never selected by a slug wildcard; the outer typed
    // delivery dispatcher resolves an exact endpoint and route before
    // rewriting to the private delivery handler.
    if mount_browse {
        // First-party static assets (`/_assets/*`) the browse pages + console
        // link. Served from the shared router so the Worker exposes them too
        // (otherwise its CSS/JS/fonts 404).
        use crate::web::assets;
        use crate::web::runtime_documentation;
        r = r
            .route(
                "/-/runtime-abilities",
                get(runtime_documentation::viewer).post(runtime_documentation::preview),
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
            .route("/_assets/theme.js", get(assets::theme_js))
            .route("/_assets/{asset}", get(assets::console_asset))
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
                        let response = browse_page_response(
                            browse::home(&svc, &headers, &q, host_routes.as_ref()).await,
                        );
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
                    let response = browse_response(Rendered::Redirect(format!("/{slug}/")));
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
                        let slug = format!("{org}/{registry}");
                        let (response, restricted) = match svc.db.registry_by_slug(&slug).await {
                            Ok(Some(registry)) => {
                                let response =
                                    browse_response(Rendered::Redirect(format!("/{slug}/")));
                                (
                                    response,
                                    registry.visibility != "public" && registry.org_id.is_some(),
                                )
                            }
                            Ok(None) => (StatusCode::NOT_FOUND.into_response(), false),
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
        let organization_registry_home =
            |State(state): State<SharedState>,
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
                            RegistryDocument::Robots => match svc.serve_registry_robots(slug).await
                            {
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
                            return StatusCode::NOT_FOUND.into_response();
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
                    let Some(slug) = nested.strip_suffix('/').filter(|slug| slug.contains('/'))
                    else {
                        return StatusCode::NOT_FOUND.into_response();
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
    }
    // Apply the same unary request ceiling in both runtimes.
    r.layer(axum::extract::DefaultBodyLimit::max(
        CONNECT_REQUEST_BODY_LIMIT_BYTES,
    ))
    .with_state(into_state(service))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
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
        let schema = include_str!("../../../../api/proto/aos/hub/v1/hub.proto");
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
        let router_source = include_str!("connect.rs");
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
}
