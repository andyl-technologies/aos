//! Signed Native origin proxying, storage byte delivery, and bounded I/O.
//!
//! Forwards bounded control requests to the Native origin with a signed public
//! request assertion, executes signed delivery grants against deployment R2 or
//! external S3 storage, and enforces strict body-size limits on buffered
//! requests and responses.

use aos_hub_db::hybrid_ingress::{
    HYBRID_DELIVERY_HEADER, HYBRID_INGRESS_HEADER, HYBRID_NATIVE_DURATION_HEADER,
    HYBRID_UPLOAD_PHASE_HEADER, HybridDeliveryTarget, HybridIngressAssertion,
};
use futures_util::StreamExt as _;
use sha2::{Digest as _, Sha256};
use wasm_bindgen::JsValue;
use worker::{
    Env, Fetch, Headers, Request, RequestInit, RequestRedirect, Response, ResponseBody, Result,
};

use crate::hybrid_control_stream::{
    MAX_CONTROL_RESPONSE_BYTES, MAX_RPC_CONTROL_RESPONSE_BYTES, bounded_byte_stream,
    declared_content_length_within_limit, is_streamed_control_response,
};

use super::MAX_CONTROL_BODY_BYTES;

fn rpc_control_response_limit_error() -> worker::Error {
    worker::console_error!("hybrid_origin_response_rejected reason=rpc_control_stream_limit");
    worker::Error::RustError("hybrid control response is too large".into())
}

/// Proxies one bounded control request to the signed Native origin.
///
/// # Errors
///
/// Returns an error for invalid deployment configuration or a failed origin
/// request. Unauthorized or oversized requests receive an HTTP response.
pub async fn proxy(request: Request, env: &Env, context: &worker::Context) -> Result<Response> {
    crate::hybrid_front::proxy(request, env, Some(context), None).await
}

pub(super) async fn proxy_control(request: Request, env: &Env) -> Result<Response> {
    crate::hybrid_front::proxy(request, env, None, None).await
}

pub(crate) async fn proxy_upload_phase(
    request: Request,
    env: &Env,
    phase: &str,
) -> Result<Response> {
    match proxy_with_upload_phase(request, env, Some(phase)).await {
        Ok(response) => Ok(response),
        Err(error) => {
            worker::console_error!("hybrid_upload_origin_failed phase={phase}: {error:#}");
            Response::error("hybrid upload origin is unavailable", 503)
        }
    }
}

pub(super) async fn proxy_with_upload_phase(
    request: Request,
    env: &Env,
    upload_phase: Option<&str>,
) -> Result<Response> {
    crate::hybrid_front::proxy(request, env, None, upload_phase).await
}

pub(crate) async fn proxy_origin(
    mut request: Request,
    env: &Env,
    context: Option<&worker::Context>,
    upload_phase: Option<&str>,
) -> Result<Response> {
    let request_started_ms = js_sys::Date::now();
    let public_url = request.url()?;
    if public_url.path().starts_with("/_internal/storage/") {
        return Response::error("storage executor unavailable", 503);
    }
    if public_url.scheme() != "https" {
        return Response::error("hybrid ingress requires HTTPS", 400);
    }

    let origin = env.var("HUB_HYBRID_ORIGIN_URL")?.to_string();
    let origin = url::Url::parse(&origin)
        .map_err(|error| worker::Error::RustError(format!("invalid hybrid origin URL: {error}")))?;
    if origin.scheme() != "https"
        || origin.path() != "/"
        || origin.query().is_some()
        || origin.fragment().is_some()
        || !origin.username().is_empty()
        || origin.password().is_some()
    {
        return Err(worker::Error::RustError(
            "HUB_HYBRID_ORIGIN_URL must be an HTTPS origin".into(),
        ));
    }
    if origin.origin() == public_url.origin() {
        return Err(worker::Error::RustError(
            "hybrid origin must differ from the public Worker origin".into(),
        ));
    }

    // Local workerd may omit Cloudflare's client-IP header. A single
    // shared rate-limit identity keeps local clients usable without trusting
    // a caller-controlled forwarding header.
    let client_ip = request
        .headers()
        .get("cf-connecting-ip")?
        .unwrap_or_else(|| "0.0.0.0".into());
    let requested_range = request.headers().get("range")?;
    let Some(body) = read_bounded_body(&mut request, MAX_CONTROL_BODY_BYTES).await? else {
        return Response::error("control request body is too large", 413);
    };
    if !body.is_empty()
        && matches!(
            request.method(),
            worker::Method::Get | worker::Method::Head | worker::Method::Delete
        )
    {
        return Response::error("control request method does not accept a body", 400);
    }

    let path_and_query = match public_url.query() {
        Some(query) => format!("{}?{query}", public_url.path()),
        None => public_url.path().to_owned(),
    };
    let public_origin = public_url.origin().ascii_serialization();
    let authority = public_origin
        .split_once("://")
        .map(|(_, authority)| authority)
        .ok_or_else(|| worker::Error::RustError("public authority is missing".into()))?;
    let deployment_id = env.var("HUB_DEPLOYMENT_ID")?.to_string();
    let deployment_incarnation = match env.var("HUB_DEPLOYMENT_INCARNATION") {
        Ok(raw) => {
            let trimmed = raw.to_string();
            let trimmed = trimmed.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.parse::<u64>().map_err(|_| {
                    worker::Error::RustError(
                        "HUB_DEPLOYMENT_INCARNATION must be a non-negative integer".into(),
                    )
                })?)
            }
        }
        Err(_) => None,
    };
    let key = super::load_hybrid_ingress_key(env)?;
    let timeout =
        super::origin_fetch_timeout_for_route(env, request.method().as_ref(), public_url.path());
    let max_lifetime = aos_hub_db::hybrid_ingress::max_assertion_lifetime_secs(
        request.method().as_ref(),
        &path_and_query,
    );
    let assertion_lifetime = i64::try_from(timeout.as_secs())
        .unwrap_or(30)
        .min(max_lifetime);
    let now = aos_hub_model::clock::now_unix_secs();
    let assertion = HybridIngressAssertion {
        version: 1,
        deployment_id,
        deployment_incarnation,
        issued_at: now,
        expires_at: now.saturating_add(assertion_lifetime),
        request_id: uuid::Uuid::new_v4().to_string(),
        scheme: "https".into(),
        authority: authority.to_owned(),
        method: request.method().as_ref().to_owned(),
        path_and_query: path_and_query.clone(),
        body_sha256: hex::encode(Sha256::digest(&body)),
        upload_phase: upload_phase.map(str::to_owned),
        client_ip,
    };
    let compact = key
        .sign(&assertion)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;

    let headers = Headers::new();
    for (name, value) in request.headers().entries() {
        if is_forwarded_header(&name) {
            continue;
        }
        headers.append(&name, &value)?;
    }
    headers.set(HYBRID_INGRESS_HEADER, &compact)?;
    if let Some(phase) = upload_phase {
        headers.set(HYBRID_UPLOAD_PHASE_HEADER, phase)?;
    }
    let explicit_zero_length = crate::hybrid_front::needs_explicit_zero_content_length(
        request.method().as_ref(),
        body.len(),
    );
    if explicit_zero_length {
        headers.set("content-length", "0")?;
    }

    let target = format!(
        "{}{}",
        origin.origin().ascii_serialization(),
        path_and_query
    );
    let request_body_bytes = body.len();
    let mut init = RequestInit::new();
    init.with_method(request.method())
        .with_headers(headers)
        .with_redirect(RequestRedirect::Manual);
    if !body.is_empty() || explicit_zero_length {
        let js_body: JsValue = js_sys::Uint8Array::from(body.as_slice()).into();
        init.with_body(Some(js_body));
    }
    let upstream = Request::new_with_init(&target, &init)?;
    let origin_started_ms = js_sys::Date::now();
    let controller = worker::web_sys::AbortController::new().map_err(|_| {
        worker::Error::RustError("hybrid origin AbortController unavailable".into())
    })?;
    let signal = worker::AbortSignal::from(controller.signal());
    let fetch_req = Fetch::Request(upstream);
    let mut response = {
        let fetch = std::pin::pin!(fetch_req.send_with_signal(&signal));
        let timer = std::pin::pin!(worker::Delay::from(timeout));
        match futures_util::future::select(fetch, timer).await {
            futures_util::future::Either::Left((result, _)) => result?,
            futures_util::future::Either::Right(((), _)) => {
                controller.abort();
                worker::console_error!(
                    "hybrid_origin_fetch_timeout id={} method={} phase={:?} timeout_secs={}",
                    assertion.request_id,
                    assertion.method,
                    upload_phase,
                    timeout.as_secs(),
                );
                return Response::error("hybrid origin timed out", 504);
            }
        }
    };
    let origin_elapsed_ms = (js_sys::Date::now() - origin_started_ms).max(0.0) as u64;
    let headers = response.headers().clone();
    let native_elapsed_ms = headers
        .get(HYBRID_NATIVE_DURATION_HEADER)?
        .and_then(|value| value.parse::<u64>().ok());
    headers.delete(HYBRID_NATIVE_DURATION_HEADER)?;
    if headers.get("x-aos-hybrid-origin")?.as_deref() != Some("1") {
        worker::console_error!(
            "hybrid_origin_identity_missing id={} method={} phase={:?} status={} elapsed_ms={}",
            assertion.request_id,
            assertion.method,
            upload_phase,
            response.status_code(),
            origin_elapsed_ms,
        );
        return Response::error("hybrid origin identity is missing", 502);
    }
    headers.delete("x-aos-hybrid-origin")?;
    let status = response.status_code();
    if let Some(compact) = headers.get(HYBRID_DELIVERY_HEADER)? {
        if status != 200 || !matches!(request.method(), worker::Method::Get | worker::Method::Head)
        {
            worker::console_error!("hybrid_origin_response_rejected reason=delivery_shape");
            return Response::error("invalid hybrid delivery response", 502);
        }
        let target = match key.verify_delivery(
            &compact,
            &assertion,
            aos_hub_model::clock::now_unix_secs(),
        ) {
            Ok(target) => target,
            Err(error) => {
                worker::console_error!(
                    "hybrid_origin_response_rejected reason=delivery_grant category={:?}",
                    error,
                );
                return Response::error("hybrid delivery grant is invalid", 502);
            }
        };
        worker::console_log!(
            "hybrid_origin_delivery_grant id={} method={} request_bytes={} elapsed_ms={}",
            assertion.request_id,
            assertion.method,
            request_body_bytes,
            origin_elapsed_ms,
        );
        // Authorization is always refreshed at Native before consulting a byte
        // cache. Its key binds the exact approved source and response plan.
        let cache_key = crate::hybrid_front::delivery_key(
            &assertion.deployment_id,
            &public_url,
            &http::Method::from_bytes(request.method().as_ref().as_bytes())
                .map_err(|error| worker::Error::RustError(error.to_string()))?,
            &crate::hybrid_front::header_map(request.headers())?,
            &target,
        );
        let readiness_headers = if request.method() == worker::Method::Head {
            crate::hybrid_front::direct_upload_readiness_headers(&crate::hybrid_front::header_map(
                &headers,
            )?)
        } else {
            Vec::new()
        };
        return deliver_storage(
            env,
            context,
            request.method(),
            requested_range.as_deref(),
            target,
            cache_key,
            &readiness_headers,
        )
        .await;
    }
    // HEAD describes the selected representation without transferring its
    // body. Its Content-Length can exceed the control body limit legitimately.
    let head = request.method() == worker::Method::Head;
    let route_class = match (assertion.method.as_str(), assertion.path_and_query.as_str()) {
        ("GET", "/-/instance") => "instance_page",
        ("POST", "/aos.hub.v1.PublishService/UpsertStagedRelease") => "staged_release_metadata",
        ("POST", "/aos.hub.v1.PublishService/AppendRegistryPublicationManifest")
        | ("POST", "/aos.hub.v1.PublishService/BeginDeltaRegistryPublication") => {
            "publication_manifest_metadata"
        }
        _ => "other",
    };
    let native_elapsed_log = native_elapsed_ms
        .map(|duration| duration.to_string())
        .unwrap_or_else(|| "missing".to_owned());

    if !head && is_streamed_control_response(assertion.method.as_str(), public_url.path()) {
        let declared_length = headers.get("content-length")?;
        if !declared_content_length_within_limit(
            declared_length.as_deref(),
            MAX_RPC_CONTROL_RESPONSE_BYTES,
        ) {
            worker::console_error!(
                "hybrid_origin_response_rejected reason=rpc_control_response_limit"
            );
            return Response::error("hybrid control response is too large", 502);
        }
        let response_bytes_log = match response.body() {
            ResponseBody::Empty => "0".to_owned(),
            ResponseBody::Body(bytes) => {
                if bytes.len() > MAX_RPC_CONTROL_RESPONSE_BYTES {
                    worker::console_error!(
                        "hybrid_origin_response_rejected reason=rpc_control_response_limit"
                    );
                    return Response::error("hybrid control response is too large", 502);
                }
                bytes.len().to_string()
            }
            ResponseBody::Stream(_) => declared_length.unwrap_or_else(|| "streamed".to_owned()),
        };
        let worker_elapsed_ms = (js_sys::Date::now() - request_started_ms).max(0.0) as u64;
        worker::console_log!(
            "hybrid_origin_request id={} method={} status={} route_class={} request_bytes={} response_bytes={} elapsed_ms={} worker_elapsed_ms={} native_elapsed_ms={}",
            assertion.request_id,
            assertion.method,
            status,
            route_class,
            request_body_bytes,
            response_bytes_log,
            origin_elapsed_ms,
            worker_elapsed_ms,
            native_elapsed_log,
        );
        headers.delete("content-length")?;
        let buffered = match response.body() {
            ResponseBody::Empty => Some(Vec::new()),
            ResponseBody::Body(bytes) => Some(bytes.clone()),
            ResponseBody::Stream(_) => None,
        };
        if let Some(body) = buffered {
            return Ok(Response::from_body(if body.is_empty() {
                ResponseBody::Empty
            } else {
                ResponseBody::Body(body)
            })?
            .with_status(status)
            .with_headers(headers));
        }
        let stream = bounded_byte_stream(
            response.stream()?,
            MAX_RPC_CONTROL_RESPONSE_BYTES,
            rpc_control_response_limit_error,
        );
        return Ok(Response::from_stream(stream)?
            .with_status(status)
            .with_headers(headers));
    }

    let body = if head {
        Vec::new()
    } else {
        let Some(body) = read_bounded_response(response, MAX_CONTROL_RESPONSE_BYTES).await? else {
            worker::console_error!("hybrid_origin_response_rejected reason=control_response_limit");
            return Response::error("hybrid control response is too large", 502);
        };
        body
    };
    let worker_elapsed_ms = (js_sys::Date::now() - request_started_ms).max(0.0) as u64;
    worker::console_log!(
        "hybrid_origin_request id={} method={} status={} route_class={} request_bytes={} response_bytes={} elapsed_ms={} worker_elapsed_ms={} native_elapsed_ms={}",
        assertion.request_id,
        assertion.method,
        status,
        route_class,
        request_body_bytes,
        body.len(),
        origin_elapsed_ms,
        worker_elapsed_ms,
        native_elapsed_log,
    );
    if !head {
        headers.delete("content-length")?;
    }
    Ok(Response::from_body(if body.is_empty() {
        ResponseBody::Empty
    } else {
        ResponseBody::Body(body)
    })?
    .with_status(status)
    .with_headers(headers))
}

async fn deliver_storage(
    env: &Env,
    context: Option<&worker::Context>,
    method: worker::Method,
    range_header: Option<&str>,
    target: HybridDeliveryTarget,
    cache_key: Option<String>,
    preserved_headers: &[(&'static str, String)],
) -> Result<Response> {
    if let Some(key) = cache_key.as_deref() {
        if let Some(response) = crate::hybrid_front::cached_response(key).await? {
            return Ok(response);
        }
    }
    let planned = target.planned_response.as_ref();
    if planned.is_some() && method == worker::Method::Head {
        return Response::error("invalid planned delivery method", 502);
    }
    // HEAD reports the complete representation even when a client sends Range.
    let served = if let Some(planned) = planned {
        (planned.status == 206).then_some((planned.start, planned.end))
    } else {
        let requested = (method != worker::Method::Head)
            .then(|| aos_hub_service::service::parse_byte_range(range_header))
            .flatten();
        requested.and_then(|(start, end)| {
            (start < target.object_size).then_some((start, end.min(target.object_size - 1)))
        })
    };
    let streamed_body = if method == worker::Method::Head {
        let head = if target.external_binding.is_some() {
            crate::surface::hybrid_s3_delivery_head(env, &target).await
        } else {
            let bucket = env.bucket(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT)?;
            crate::surface::hybrid_delivery_head(bucket, &target).await
        };
        if let Err(error) = head {
            worker::console_error!("hybrid_delivery_head_failed: {error:#}");
            return Response::error("hybrid delivery unavailable", 503);
        }
        None
    } else {
        let read = if target.external_binding.is_some() {
            crate::surface::hybrid_s3_delivery_read(env, &target, served).await
        } else {
            let bucket = env.bucket(aos_hub_model::binding::DEPLOYMENT_R2_ATTACHMENT)?;
            crate::surface::hybrid_delivery_read(bucket, &target, served).await
        };
        let read = match read {
            Ok(read) => read,
            Err(error) => {
                worker::console_error!("hybrid_delivery_read_failed: {error:#}");
                return Response::error("hybrid delivery unavailable", 503);
            }
        };
        if read.range != served {
            return Response::error("hybrid delivery range changed", 503);
        }
        Some(read.body)
    };

    let status = planned.map_or(if served.is_some() { 206 } else { 200 }, |planned| {
        planned.status
    });
    let headers = Headers::new();
    if let Some(planned) = planned {
        for (name, value) in &planned.headers {
            headers.append(name.as_str(), value.as_str())?;
        }
    } else {
        headers.set("content-type", &target.content_type)?;
        headers.set("cache-control", &target.cache_control)?;
        headers.set("accept-ranges", "bytes")?;
        if target.cache_control == "private, no-store" {
            headers.set("vary", "Authorization, Cookie")?;
        }
        if target.producer_document {
            headers.set("content-security-policy", "sandbox")?;
            headers.set("content-disposition", "attachment")?;
        }
        match served {
            Some((start, end)) => {
                headers.set(
                    "content-range",
                    &format!("bytes {start}-{end}/{}", target.object_size),
                )?;
                headers.set("content-length", &(end - start + 1).to_string())?;
            }
            None => {
                headers.set("content-length", &target.object_size.to_string())?;
            }
        }
    }
    for (name, value) in preserved_headers {
        headers.set(name, value)?;
    }
    let response = match streamed_body {
        Some(body) if !aos_hub_service::fetch::StreamHttpBody::is_end_stream(&body) => {
            use futures_util::TryStreamExt as _;
            let stream = body
                .into_data_stream()
                .map_ok(|chunk| chunk.to_vec())
                .map_err(|err| worker::Error::RustError(format!("hybrid delivery body: {err}")));
            Response::from_stream(stream)?
                .with_status(status)
                .with_headers(headers)
        }
        _ => Response::empty()?.with_status(status).with_headers(headers),
    };
    let Some(key) = cache_key else {
        return Ok(response);
    };
    // Only small immutable representations enter this cache. Larger objects
    // retain the streaming path above and never wait for a full-body cache fill.
    let headers = response.headers().clone();
    let status = response.status_code();
    let maximum = usize::try_from(target.object_size)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let Some(bytes) = read_bounded_response(response, maximum).await? else {
        return Response::error("hybrid immutable response exceeds its authorized size", 503);
    };
    if bytes.len() != maximum {
        return Response::error(
            "hybrid immutable response differs from its authorized size",
            503,
        );
    }
    let mut response = Response::from_bytes(bytes)?
        .with_status(status)
        .with_headers(headers);
    crate::hybrid_front::store_response(&key, &mut response, context).await?;
    Ok(response)
}

pub(crate) async fn read_bounded_response(
    mut response: Response,
    maximum: usize,
) -> Result<Option<Vec<u8>>> {
    if response
        .headers()
        .get("content-length")?
        .and_then(|value| value.parse::<usize>().ok())
        .is_some_and(|length| length > maximum)
    {
        return Ok(None);
    }
    match response.body() {
        ResponseBody::Empty => return Ok(Some(Vec::new())),
        ResponseBody::Body(body) => return Ok((body.len() <= maximum).then(|| body.clone())),
        ResponseBody::Stream(_) => {}
    }
    let mut stream = response.stream()?;
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        let Some(length) = body.len().checked_add(chunk.len()) else {
            return Ok(None);
        };
        if length > maximum {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

pub(crate) async fn read_bounded_body(
    request: &mut Request,
    maximum: usize,
) -> Result<Option<Vec<u8>>> {
    if request.inner().body().is_none() {
        return Ok(Some(Vec::new()));
    }
    let mut stream = request.stream()?;
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        let Some(length) = body.len().checked_add(chunk.len()) else {
            return Ok(None);
        };
        if length > maximum {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

pub(super) fn is_forwarded_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name == "host"
        || name == "connection"
        || name == "transfer-encoding"
        || name == "content-length"
        || name == "expect"
        || name == "keep-alive"
        || name == "proxy-connection"
        || name == "te"
        || name == "trailer"
        || name == "upgrade"
        || name == "cf-connecting-ip"
        || name == "x-aos-hybrid-upload-phase"
        || crate::hybrid_front::is_internal_revision_header(&name)
        || aos_hub_db::hybrid_ingress::is_hybrid_transport_header(&name)
}
