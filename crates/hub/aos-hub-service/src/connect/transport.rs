//! Connect-JSON transport primitives, header validation, error encoding, and the wasm `Send` bridge.

use std::sync::Arc;

use aos_hub_api::{CONNECT_PROTOCOL_VERSION, CONNECT_PROTOCOL_VERSION_HEADER};
use axum::body::Bytes;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::de::DeserializeOwned;
use serde::Serialize;

#[cfg(target_arch = "wasm32")]
use send_wrapper::SendWrapper;

use crate::service::{RpcError, RpcService};

/// Maximum buffered body size for every unary Connect request on both shells.
pub const CONNECT_REQUEST_BODY_LIMIT_BYTES: usize = 8 * 1024 * 1024;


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
pub(super) type SharedState = Arc<RpcService>;
/// See the native definition — `SendWrapper`-wrapped on the wasm32 Worker.
#[cfg(target_arch = "wasm32")]
pub(super) type SharedState = SendWrapper<Arc<RpcService>>;

/// Wrap the service as axum state (identity on native, `SendWrapper` on wasm).
#[cfg(not(target_arch = "wasm32"))]
pub(super) fn into_state(svc: Arc<RpcService>) -> SharedState {
    svc
}
/// See the native definition.
#[cfg(target_arch = "wasm32")]
pub(super) fn into_state(svc: Arc<RpcService>) -> SharedState {
    SendWrapper::new(svc)
}

/// Recover the `Arc<RpcService>` from axum state (identity on native).
#[cfg(not(target_arch = "wasm32"))]
pub(super) fn from_state(state: SharedState) -> Arc<RpcService> {
    state
}
/// See the native definition — `take()` is sound on the single-threaded Worker.
#[cfg(target_arch = "wasm32")]
pub(super) fn from_state(state: SharedState) -> Arc<RpcService> {
    state.take()
}

/// Make a handler future satisfy axum's `Send` bound (identity on native).
#[cfg(not(target_arch = "wasm32"))]
pub(super) fn send_bridge<F: std::future::Future>(fut: F) -> F {
    fut
}
/// See the native definition — `SendWrapper` makes the `?Send` future `Send`.
#[cfg(target_arch = "wasm32")]
pub(super) fn send_bridge<F: std::future::Future>(fut: F) -> SendWrapper<F> {
    SendWrapper::new(fut)
}

/// Build a `text/plain; charset=utf-8` `200` response with a one-hour public
/// cache, for the generated `robots.txt` / `llms.txt` documents.
pub(super) fn text_plain_response(body: String) -> Response {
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
pub(super) fn error_response(err: &RpcError) -> Response {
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
pub(super) fn auth_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// Decode a Connect-JSON request body into the typed request message.
///
/// An empty body decodes as the default message (Connect's no-argument
/// convention). A malformed body is an `invalid_argument`.
pub(super) fn decode_request<Req: DeserializeOwned>(body: &Bytes) -> Result<Req, RpcError> {
    let bytes: &[u8] = if body.is_empty() { b"{}" } else { body };
    serde_json::from_slice(bytes).map_err(|e| RpcError::invalid(format!("decode request: {e}")))
}

/// Validates the headers required by a Connect unary JSON request.
#[allow(clippy::result_large_err)]
pub(super) fn validate_connect_headers(headers: &HeaderMap) -> Result<(), Response> {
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

/// Encodes a serialized Connect-JSON success body with standard no-store headers.
#[inline(never)]
pub(super) fn json_ok_response(bytes: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        bytes,
    )
        .into_response()
}

/// Encodes a typed unary Connect-JSON service result into an HTTP response.
pub(super) fn encode_unary_result<Resp: Serialize>(result: Result<Resp, RpcError>) -> Response {
    match result {
        Ok(resp) => match serde_json::to_vec(&resp) {
            Ok(bytes) => json_ok_response(bytes),
            Err(err) => {
                tracing::error!(error = %err, "failed to encode Connect response");
                error_response(&RpcError::Internal)
            }
        },
        Err(err) => error_response(&err),
    }
}

/// Boxed unary Connect-JSON response future, keeping the dispatcher stack frame small.
#[cfg(not(target_arch = "wasm32"))]
pub(super) type RpcFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Response> + Send + 'static>>;
/// See the native definition (`?Send` on single-threaded wasm32; wrapped via [`send_bridge`]).
#[cfg(target_arch = "wasm32")]
pub(super) type RpcFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Response> + 'static>>;

/// Trait alias for unary service futures (`Send` on native, `?Send` on wasm32).
#[cfg(not(target_arch = "wasm32"))]
pub(super) trait RpcCallFuture<Resp>:
    std::future::Future<Output = Result<Resp, RpcError>> + Send + 'static
{
}
#[cfg(not(target_arch = "wasm32"))]
impl<Resp, T> RpcCallFuture<Resp> for T where
    T: std::future::Future<Output = Result<Resp, RpcError>> + Send + 'static
{
}

/// See the native definition (`?Send` on single-threaded wasm32).
#[cfg(target_arch = "wasm32")]
pub(super) trait RpcCallFuture<Resp>:
    std::future::Future<Output = Result<Resp, RpcError>> + 'static
{
}
#[cfg(target_arch = "wasm32")]
impl<Resp, T> RpcCallFuture<Resp> for T where
    T: std::future::Future<Output = Result<Resp, RpcError>> + 'static
{
}

/// Dispatches one validated unary Connect-JSON call (`decode -> invoke -> encode`).
///
/// Header validation and bearer extraction happen once in the shared Connect
/// dispatcher before invoking this helper, eliminating per-method Axum handler
/// and extractor monomorphization.
pub(super) fn dispatch_unary<Req, Resp, F, Fut>(
    svc: Arc<RpcService>,
    auth: Option<String>,
    body: Bytes,
    call: F,
) -> RpcFuture
where
    Req: DeserializeOwned + 'static,
    Resp: Serialize + 'static,
    F: FnOnce(Arc<RpcService>, Option<String>, Req) -> Fut,
    Fut: RpcCallFuture<Resp>,
{
    let req: Req = match decode_request(&body) {
        Ok(req) => req,
        Err(err) => {
            let resp = error_response(&err);
            return Box::pin(async move { resp });
        }
    };
    let fut = call(svc, auth, req);
    Box::pin(async move { encode_unary_result(fut.await) })
}

/// Evaluates one `match` arm table mapping `("Service", "Method")` to [`RpcService`] methods.
macro_rules! rpc_dispatch {
    ($service:expr, $method:expr, $svc:expr, $auth:expr, $body:expr, { $( ($svc_name:literal, $rpc_name:literal) => $fn_name:ident ),* $(,)? }) => {
        match ($service, $method) {
            $(
                ($svc_name, $rpc_name) => Some($crate::connect::transport::dispatch_unary(
                    $svc,
                    $auth,
                    $body,
                    |svc, auth, req| async move { svc.$fn_name(auth.as_deref(), req).await },
                )),
            )*
            _ => None,
        }
    };
}

/// Checks whether `("Service", "Method")` is present in a group's RPC dispatch table.
macro_rules! rpc_known {
    ($service:expr, $method:expr, { $( ($svc_name:literal, $rpc_name:literal) => $fn_name:ident ),* $(,)? }) => {
        matches!(($service, $method), $( ($svc_name, $rpc_name) )|*)
    };
}

// Deployment adapters intercept these metadata controls with the independently
// configured signed transport. The bare shared router has no physical authority
// dependencies and never admits provider work or bulk request bytes.
pub(super) async fn protected_direct_upload_required(headers: HeaderMap) -> Response {
    if let Err(response) = validate_connect_headers(&headers) {
        return response;
    }
    error_response(&RpcError::Unavailable(
        "direct upload protected transport is unavailable".into(),
    ))
}

pub(super) use rpc_dispatch;
pub(super) use rpc_known;
