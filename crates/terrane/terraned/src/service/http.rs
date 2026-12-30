//! Raw-URI Axum HTTP router, operational endpoints (`/healthz`, `/readyz`,
//! `/metrics`), streaming pack and surface body I/O, strict HTTP `Range` and
//! `Terrane-Selector` parsing, authenticated `ns = "access"` LRU touch
//! emission, and gateway/surface request dispatch for `terraned`.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, OriginalUri, Request as AxumRequest, State};
use axum::http::{
    HeaderMap, HeaderName, HeaderValue, Method as HttpMethod, Response, StatusCode, header,
};
use ed25519_dalek::{Signer as _, SigningKey};
use http_body_util::{BodyExt as _, Full};
use sha2::{Digest as _, Sha256};
use terrane_authz::{
    AuthzRequest, Ed25519TokenScheme, Envelope, Preimage, Proof, SELECTOR_HEADER,
    TokenSignatureScheme as _, Verb, WireScheme, authorize, encode_authorization_header,
    encode_token, parse_authorization_header_within_limits, parse_selector_header_bytes,
    verify_ed25519_strict, well_formed, within_limits,
};
use terrane_catalog::{ACCESS_NAMESPACE, AccessTouch, WalSegment};
use terrane_cbor::{CborValue, encode as encode_cbor};
use terrane_core::base::Digest;
use terrane_format::domain::Domain;
use terrane_pack::HardenedZstdCodec;
use terrane_store::backend::ObjectStore as _;
use terrane_store::http_date::format_http_date;
use terrane_wire::edge::{PRIVATE_CACHE_CONTROL, cache_control_header};
use terrane_wire::errors::Outcome;
use terrane_wire::gateway::{
    GatewayBody, GatewayRequest, GatewayResponse, authenticate_read, handle_with_replay_tracker,
    serve_read,
};
use terrane_wire::route::{ByteRange, Method, Route, cut_target};
use tokio::sync::{mpsc, oneshot};

use crate::surfaces::{
    StreamedUploadFile, SurfaceId, SurfaceWriter, dispatch_surface_request,
    is_streaming_surface_upload, is_surface_mutation, route_to_surface, surface_storage_ref_path,
};

use super::TerranedService;
use super::loopback_nix::LoopbackNixPeer;
use super::persist::{
    apply_effects_to_state, build_access_touch_effect, persist_effects, writer_id_for_token,
};
use super::reapi_unix::{LocalUnixReapiPeer, SANDBOX_UID_BASE_MIN};
use super::state::WireAdapter;

/// Per-chunk idle timeout when reading an HTTP request body (prevents slow-body DoS).
const BODY_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Tighter body limit applied to small metadata/CBOR/JSON routes (8 MiB,
/// further clamped by `config.max_pack`).
const METADATA_BODY_LIMIT: usize = 8 * 1024 * 1024;

/// Builds the Axum [`Router`] for `terraned`.
///
/// Disables Axum's [`DefaultBodyLimit`] middleware so per-route body limits
/// (`METADATA_BODY_LIMIT` / `max_pack`) and idle timeouts are enforced inside
/// the raw-URI handler with proper CBOR error bodies and
/// `Cache-Control: private, no-store` on `/v1/private/*` routes.
pub fn build_router(service: TerranedService) -> Router {
    Router::new()
        .fallback(handle_raw_http)
        .layer(DefaultBodyLimit::disable())
        .with_state(service)
}

/// Result of reading a request body with per-frame idle timeout and byte cap.
enum BodyReadError {
    TooLarge,
    TimeoutOrIo,
}

/// Growth quantum applied once an HTTP request body exceeds 4 MiB so large
/// pack uploads avoid exponential `Vec` doubling slack (e.g. 32 -> 64 MiB).
const LARGE_BODY_GROWTH_STEP: usize = 4 * 1024 * 1024;

async fn read_body_bounded(mut body: Body, max_bytes: usize) -> Result<Bytes, BodyReadError> {
    let mut buf = Vec::new();
    loop {
        let next = tokio::time::timeout(BODY_READ_IDLE_TIMEOUT, body.frame())
            .await
            .map_err(|_| BodyReadError::TimeoutOrIo)?;
        match next {
            None => {
                if buf.capacity() > buf.len().saturating_add(1024 * 1024) {
                    buf.shrink_to_fit();
                }
                return Ok(Bytes::from(buf));
            }
            Some(Err(_)) => return Err(BodyReadError::TimeoutOrIo),
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    let needed = buf.len().saturating_add(data.len());
                    if needed > max_bytes {
                        return Err(BodyReadError::TooLarge);
                    }
                    if needed > buf.capacity() && needed >= LARGE_BODY_GROWTH_STEP {
                        let rounded = needed.saturating_add(LARGE_BODY_GROWTH_STEP - 1)
                            / LARGE_BODY_GROWTH_STEP
                            * LARGE_BODY_GROWTH_STEP;
                        let target = rounded.min(max_bytes);
                        buf.reserve_exact(target.saturating_sub(buf.len()));
                    }
                    buf.extend_from_slice(&data);
                }
            }
        }
    }
}

/// Streams an HTTP request body directly into a disk-backed temporary file
/// while incrementally computing its wire SHA-256 digest and enforcing
/// `max_bytes` and per-frame idle timeouts without buffering the body in RAM.
async fn stream_body_to_temp_file(
    mut body: Body,
    max_bytes: u64,
    staging_dir: Option<&std::path::Path>,
) -> Result<StreamedUploadFile, BodyReadError> {
    let mut tmp = match staging_dir {
        Some(dir) => {
            let incoming = dir.join("incoming");
            let _ = std::fs::create_dir_all(&incoming);
            tempfile::NamedTempFile::new_in(&incoming).map_err(|_| BodyReadError::TimeoutOrIo)?
        }
        None => tempfile::NamedTempFile::new().map_err(|_| BodyReadError::TimeoutOrIo)?,
    };
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;

    loop {
        let next = tokio::time::timeout(BODY_READ_IDLE_TIMEOUT, body.frame())
            .await
            .map_err(|_| BodyReadError::TimeoutOrIo)?;
        match next {
            None => break,
            Some(Err(_)) => return Err(BodyReadError::TimeoutOrIo),
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    let next_total = total
                        .checked_add(data.len() as u64)
                        .ok_or(BodyReadError::TooLarge)?;
                    if next_total > max_bytes {
                        return Err(BodyReadError::TooLarge);
                    }
                    hasher.update(&data);
                    tmp.as_file_mut()
                        .write_all(&data)
                        .map_err(|_| BodyReadError::TimeoutOrIo)?;
                    total = next_total;
                }
            }
        }
    }
    tmp.as_file_mut()
        .flush()
        .map_err(|_| BodyReadError::TimeoutOrIo)?;
    let sha256: [u8; 32] = hasher.finalize().into();
    Ok(StreamedUploadFile {
        file: tmp,
        len: total,
        sha256,
    })
}

fn route_body_limit(method: &HttpMethod, raw_path: &str, max_pack: usize) -> usize {
    let is_large_upload = (raw_path.starts_with("/v1/")
        && *method == HttpMethod::PUT
        && (raw_path.contains("/packs/") || raw_path.contains("/wal/")))
        || (*method == HttpMethod::PUT && raw_path.starts_with("/nar/"))
        || (matches!(
            *method,
            HttpMethod::POST | HttpMethod::PUT | HttpMethod::PATCH
        ) && raw_path.starts_with("/v2/")
            && raw_path.contains("/blobs/uploads"))
        || (*method == HttpMethod::PUT && raw_path.starts_with("/_terrane/actions-upload/"))
        || matches!(
            raw_path,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs"
                | "/google.bytestream.ByteStream/Write"
        );
    if is_large_upload {
        max_pack
    } else {
        max_pack.min(METADATA_BODY_LIMIT)
    }
}

/// Result of parsing an HTTP `Range` header against Terrane's strict single
/// closed-range wire specification (`bytes=<start>-<end>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedRangeHeader {
    None,
    Valid(ByteRange),
    Unsatisfiable,
}

fn parse_range_header(raw: &[u8]) -> ParsedRangeHeader {
    match ByteRange::parse_http_header(raw) {
        Some(range) => ParsedRangeHeader::Valid(range),
        None => ParsedRangeHeader::Unsatisfiable,
    }
}

fn parse_range_headers(headers: &HeaderMap) -> ParsedRangeHeader {
    let mut values = headers.get_all(header::RANGE).iter();
    let Some(first) = values.next() else {
        return ParsedRangeHeader::None;
    };
    if values.next().is_some() {
        return ParsedRangeHeader::Unsatisfiable;
    }
    parse_range_header(first.as_bytes())
}

fn parse_selector_header(headers: &HeaderMap) -> Result<Vec<u8>, ()> {
    let mut values = headers.get_all(SELECTOR_HEADER).iter();
    let Some(first) = values.next() else {
        return Ok(Vec::new());
    };
    if values.next().is_some() {
        return Err(());
    }
    // Decode only the base64url transport framing here so proof verification
    // receives the exact selector bytes signed by the caller; canonical CBOR
    // decoding happens after authentication inside `terrane_wire::gateway`,
    // matching `Terrane.Wire.Gateway` and `terrane-edge`.
    parse_selector_header_bytes(first.as_bytes()).map_err(|_| ())
}

fn parse_wire_method(method: &HttpMethod) -> Option<Method> {
    match *method {
        HttpMethod::GET => Some(Method::Get),
        HttpMethod::PUT => Some(Method::Put),
        HttpMethod::POST => Some(Method::Post),
        _ => None,
    }
}

fn handle_healthz(service: &TerranedService, method: &HttpMethod) -> Response<Body> {
    if *method != HttpMethod::GET {
        return Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty()));
    }
    let (packs, wal_segments) = service.inner.metrics.public_counts();
    let payload = serde_json::to_vec(&serde_json::json!({
        "status": "ok",
        "packs": packs,
        "wal_segments": wal_segments,
    }))
    .unwrap_or_default();
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(payload))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn handle_readyz(service: &TerranedService, method: &HttpMethod) -> Response<Body> {
    if *method != HttpMethod::GET {
        return Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty()));
    }
    let ready = service.is_ready();
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let payload = serde_json::to_vec(&serde_json::json!({
        "status": if ready { "ready" } else { "not_ready" },
    }))
    .unwrap_or_default();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(payload))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn handle_metrics(service: &TerranedService, method: &HttpMethod) -> Response<Body> {
    if *method != HttpMethod::GET {
        return Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty()));
    }
    let text = service.render_prometheus_metrics();
    Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )
        .body(Body::from(text))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

#[allow(clippy::too_many_arguments)]
async fn forward_to_write_gateway(
    service: &TerranedService,
    surface: SurfaceId,
    method: &HttpMethod,
    raw_target: &str,
    headers: &HeaderMap,
    body: &[u8],
    streamed_body: Option<StreamedUploadFile>,
    now: u64,
    nonce: [u8; 16],
    trusted_local_sidecar: bool,
) -> Response<Body> {
    let Some(base_url) = service.inner.config.write_gateway.as_deref() else {
        return empty_error_response(Outcome::Unavailable(5), None, now);
    };
    let client_opt = if surface == SurfaceId::Reapi {
        service.inner.write_gateway_h2_client.as_ref()
    } else {
        service.inner.write_gateway_client.as_ref()
    };
    let Some(client) = client_opt else {
        return empty_error_response(Outcome::Unavailable(5), None, now);
    };

    let upstream_url = format!("{}{raw_target}", base_url.trim_end_matches('/'));
    let Ok(req_method) = reqwest::Method::from_bytes(method.as_str().as_bytes()) else {
        return empty_error_response(Outcome::Invalid, None, now);
    };
    let mut req_builder = client.request(req_method, &upstream_url);

    // Forward relevant protocol headers from the caller.
    for name in [
        header::CONTENT_TYPE,
        header::CONTENT_RANGE,
        header::CONTENT_ENCODING,
        header::ACCEPT,
        header::AUTHORIZATION,
        HeaderName::from_static("terrane-proof"),
        HeaderName::from_static("grpc-encoding"),
        HeaderName::from_static("grpc-accept-encoding"),
        HeaderName::from_static("te"),
    ] {
        if let Some(val) = headers.get(&name)
            && let Ok(v) = reqwest::header::HeaderValue::from_bytes(val.as_bytes())
        {
            req_builder = req_builder.header(name.as_str(), v);
        }
    }

    let body_sha256: [u8; 32] = match &streamed_body {
        Some(sf) => sf.sha256,
        None => {
            let mut h = Sha256::new();
            h.update(body);
            h.finalize().into()
        }
    };

    // Trusted local sidecars (loopback Nix or host-UID Unix REAPI) that arrive
    // without `Authorization` authenticate to the upstream write gateway using
    // either the configured write-gateway bearer token or the surface exposure
    // `TokenBundle`.
    if trusted_local_sidecar && !headers.contains_key(header::AUTHORIZATION) {
        if let Some(bearer) = service.inner.config.write_gateway_bearer_token.as_deref() {
            req_builder = req_builder.header("authorization", format!("Bearer {bearer}"));
        } else {
            let maybe_bundle_and_policy = {
                let state = service.inner.state.read().await;
                let pol = state.surfaces.policy(surface).clone();
                let bundle = state
                    .surfaces
                    .exposure_bundle_for_domain(surface, &pol.domain)
                    .cloned();
                bundle.map(|b| (b, pol))
            };
            if let Some((bundle, pol)) = maybe_bundle_and_policy
                && let Ok(seed) = <[u8; 32]>::try_from(bundle.secret_key.as_slice())
                && let Ok(auth_hdr) = encode_authorization_header(&bundle.token)
            {
                let signing_key = SigningKey::from_bytes(&seed);
                let ref_name = Some(
                    pol.ref_path
                        .unwrap_or_else(|| surface_storage_ref_path(surface)),
                );
                let authz_req = AuthzRequest {
                    domain: pol.domain,
                    ref_name,
                    verb: Verb::Commit,
                };
                let unsigned_proof = Proof {
                    timestamp: now,
                    nonce: nonce.to_vec(),
                    signature: Vec::new(),
                };
                let env = Envelope::from_body_hash(
                    method.as_str().as_bytes(),
                    raw_target.as_bytes(),
                    body_sha256.to_vec(),
                    &unsigned_proof,
                    &[],
                );
                let scheme = Ed25519TokenScheme::new(&env);
                if let Ok(req_bytes) = scheme.encode(Preimage::Request {
                    previous: bundle.token.last_signature(),
                    request: &authz_req,
                }) {
                    let sig = signing_key.sign(&req_bytes).to_bytes().to_vec();
                    let signed_proof = Proof {
                        timestamp: now,
                        nonce: nonce.to_vec(),
                        signature: sig,
                    };
                    if let Ok(proof_hdr) = signed_proof.encode_header()
                        && let (Ok(ah), Ok(ph)) = (
                            reqwest::header::HeaderValue::from_bytes(&auth_hdr),
                            reqwest::header::HeaderValue::from_bytes(&proof_hdr),
                        )
                    {
                        req_builder = req_builder
                            .header("authorization", ah)
                            .header("terrane-proof", ph);
                    }
                }
            }
        }
    }

    let req_builder = if let Some(sf) = streamed_body {
        match tokio::fs::File::open(sf.file.path()).await {
            Ok(file) => {
                // Keep `sf` alive until upload completes by reading via an owned
                // async stream or tokio::fs::File; on Unix unlinking after open
                // preserves the open file descriptor.
                req_builder.body(reqwest::Body::from(file))
            }
            Err(_) => return empty_error_response(Outcome::Unavailable(5), None, now),
        }
    } else {
        req_builder.body(body.to_vec())
    };

    let Ok(upstream_resp) = req_builder.send().await else {
        return Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::from("upstream write gateway unreachable"))
            .unwrap_or_else(|_| Response::new(Body::empty()));
    };

    let status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let resp_headers = upstream_resp.headers().clone();
    let is_grpc = surface == SurfaceId::Reapi
        && resp_headers
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("application/grpc"));
    let has_header_grpc_status = resp_headers.contains_key("grpc-status");
    let Ok(resp_bytes) = upstream_resp.bytes().await else {
        return Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::from("upstream write gateway read failed"))
            .unwrap_or_else(|_| Response::new(Body::empty()));
    };

    if status.is_success() {
        let _ = service.refresh_from_store().await;
    }

    let mut builder = Response::builder().status(status);
    for (name, val) in &resp_headers {
        if matches!(
            name.as_str(),
            "connection" | "transfer-encoding" | "keep-alive" | "content-length"
        ) {
            continue;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(name.as_str().as_bytes()),
            HeaderValue::from_bytes(val.as_bytes()),
        ) {
            builder = builder.header(hn, hv);
        }
    }

    if is_grpc && !has_header_grpc_status && !resp_bytes.is_empty() {
        let mut trailers = HeaderMap::new();
        trailers.insert(
            HeaderName::from_static("grpc-status"),
            HeaderValue::from_static("0"),
        );
        let framed_body = Full::new(resp_bytes).with_trailers(async move {
            Some(Ok::<HeaderMap, std::convert::Infallible>(trailers))
        });
        return builder
            .body(Body::new(framed_body))
            .unwrap_or_else(|_| Response::new(Body::empty()));
    }

    builder
        .body(Body::from(resp_bytes))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

#[allow(clippy::too_many_arguments)]
async fn handle_surface_request(
    service: &TerranedService,
    method: &HttpMethod,
    raw_target: &str,
    raw_path: &str,
    raw_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    streamed_body: Option<StreamedUploadFile>,
    now: u64,
    local_unix_peer: Option<LocalUnixReapiPeer>,
    loopback_nix_peer: Option<LoopbackNixPeer>,
) -> Response<Body> {
    let maybe_surface = if raw_path == "/reapi/v2/capabilities" {
        Some(SurfaceId::Reapi)
    } else {
        route_to_surface(raw_path)
    };
    let Some(surface_hint) = maybe_surface else {
        return empty_error_response(Outcome::Absent, None, now);
    };

    let (default_surface_domain, surface_enabled, surface_fallback_cc) = {
        let state = service.inner.state.read().await;
        let pol = state.surfaces.policy(surface_hint);
        let default_dom = pol.domain.clone();
        let cc = if matches!(default_dom, Domain::Private(_)) {
            Some(PRIVATE_CACHE_CONTROL)
        } else {
            None
        };
        (default_dom, pol.enabled, cc)
    };

    let Ok(nonce) = service.inner.nonces.next_nonce() else {
        return empty_error_response(Outcome::Unavailable(5), surface_fallback_cc, now);
    };

    // Read-only zonal sidecar with `--write-gateway`: serve reads locally from
    // same-zone object storage (`OpenMode::ReadOnly`), and forward mutating
    // surface requests cleanly to the central `terraned` write gateway!
    if surface_enabled
        && service.inner.config.read_only
        && service.inner.config.write_gateway.is_some()
        && is_surface_mutation(surface_hint, method, raw_path)
    {
        let trusted_local = (surface_hint == SurfaceId::Nix && loopback_nix_peer.is_some())
            || (surface_hint == SurfaceId::Reapi
                && local_unix_peer.is_some_and(|p| p.uid < SANDBOX_UID_BASE_MIN));
        service.inner.metrics.inc_surface_request(surface_hint);
        return forward_to_write_gateway(
            service,
            surface_hint,
            method,
            raw_target,
            headers,
            body,
            streamed_body,
            now,
            nonce,
            trusted_local,
        )
        .await;
    }

    let (preverified_writer, preverified_domain) = if surface_hint == SurfaceId::Reapi
        && !headers.contains_key(header::AUTHORIZATION)
        && let Some(peer) = local_unix_peer
        && peer.uid < SANDBOX_UID_BASE_MIN
    {
        let tag = format!("terraned-local-unix-uid:{}", peer.uid);
        (
            Some(SurfaceWriter {
                token_id: terrane_core::ident::object_id(
                    terrane_core::base::Kind::Chunk,
                    tag.as_bytes(),
                ),
                author: format!("unix-uid-{}", peer.uid),
                origin_claims: Vec::new(),
                token: None,
            }),
            Some(default_surface_domain),
        )
    } else if surface_hint == SurfaceId::Nix
        && !headers.contains_key(header::AUTHORIZATION)
        && loopback_nix_peer.is_some()
    {
        (
            Some(SurfaceWriter {
                token_id: terrane_core::ident::object_id(
                    terrane_core::base::Kind::Chunk,
                    b"terraned-loopback-nix-sidecar",
                ),
                author: "loopback-nix-sidecar".to_owned(),
                origin_claims: Vec::new(),
                token: None,
            }),
            Some(default_surface_domain),
        )
    } else {
        (None, None)
    };

    let precomputed_body_hash = streamed_body.as_ref().map(|sf| sf.sha256);
    let dispatch = dispatch_surface_request(
        service,
        method,
        raw_target,
        raw_path,
        raw_query,
        headers,
        body,
        streamed_body,
        precomputed_body_hash,
        now,
        nonce,
        preverified_writer,
        preverified_domain,
    )
    .await;

    let Some(dispatch) = dispatch else {
        return empty_error_response(Outcome::Absent, surface_fallback_cc, now);
    };
    service.inner.metrics.inc_surface_request(dispatch.surface);
    dispatch.response
}

/// Bounded background queue capacity for asynchronous `ns = "access"` LRU touch
/// emission. When saturated, best-effort touches are dropped so catalog reads
/// never block on remote store writes.
const ACCESS_TOUCH_CHANNEL_CAPACITY: usize = 1024;

/// Commands delivered to the background `ns = "access"` touch batcher task.
pub(super) enum AccessTouchCommand {
    Record {
        domain: Domain,
        touches: Vec<AccessTouch>,
        now: u64,
    },
    Flush(oneshot::Sender<()>),
}

async fn persist_touch_batch(
    service: &TerranedService,
    domain: &Domain,
    touches: &[AccessTouch],
    now: u64,
) {
    let Some(bundle) = service.inner.config.access_touch_bundle.as_ref() else {
        return;
    };
    let writer = writer_id_for_token(&bundle.token, b"access-touch");
    let catalog_id = service.inner.config.catalog_id();
    let lock = service.persist_lock(domain, &writer);
    for attempt in 0..2 {
        let _persist_guard = lock.lock().await;
        let effect_opt = {
            let state = service.inner.state.read().await;
            build_access_touch_effect(&state, &catalog_id, domain, bundle, touches, now)
        };
        let Ok(Some(effect)) = effect_opt else {
            return;
        };
        let mut effects = [effect];
        match persist_effects(&service.inner.store, &mut effects).await {
            Ok(persisted_packs) => {
                let mut state = service.inner.state.write().await;
                let mut pack_cache = service
                    .inner
                    .pack_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut object_index = service
                    .inner
                    .object_index
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                apply_effects_to_state(
                    &mut state,
                    &mut pack_cache,
                    &mut object_index,
                    now,
                    &effects,
                    &persisted_packs,
                );
                service.inner.metrics.sync_public_gauges(&state);
                return;
            }
            Err(err) if err.outcome == Outcome::Conflict && attempt == 0 => {
                drop(_persist_guard);
                service.inner.metrics.inc_wal_publish_retry();
                if let Err(refresh_err) = service.refresh_from_store().await {
                    tracing::warn!(
                        error = %refresh_err,
                        "store refresh after access-touch WAL conflict failed"
                    );
                }
            }
            Err(err) => {
                tracing::warn!(
                    outcome = ?err.outcome,
                    "access touch WAL emission failed; skipping without wedging reader"
                );
                return;
            }
        }
    }
}

async fn run_access_touch_worker(
    service: TerranedService,
    mut rx: mpsc::Receiver<AccessTouchCommand>,
) {
    while let Some(first) = rx.recv().await {
        let mut batches: BTreeMap<(Domain, u64), Vec<AccessTouch>> = BTreeMap::new();
        let mut flushers: Vec<oneshot::Sender<()>> = Vec::new();
        match first {
            AccessTouchCommand::Record {
                domain,
                touches,
                now,
            } => {
                batches.entry((domain, now)).or_default().extend(touches);
            }
            AccessTouchCommand::Flush(tx) => flushers.push(tx),
        }
        while let Ok(next) = rx.try_recv() {
            match next {
                AccessTouchCommand::Record {
                    domain,
                    touches,
                    now,
                } => {
                    batches.entry((domain, now)).or_default().extend(touches);
                }
                AccessTouchCommand::Flush(tx) => flushers.push(tx),
            }
        }
        for ((domain, now), touches) in batches {
            persist_touch_batch(&service, &domain, &touches, now).await;
        }
        for tx in flushers {
            let _ = tx.send(());
        }
    }
}

fn ensure_touch_worker(service: &TerranedService) -> Option<mpsc::Sender<AccessTouchCommand>> {
    if !service.inner.config.writable || service.inner.config.access_touch_bundle.is_none() {
        return None;
    }
    let mut slot = service
        .inner
        .touch_tx
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(existing) = slot.as_ref()
        && !existing.is_closed()
    {
        return Some(existing.clone());
    }
    let handle = tokio::runtime::Handle::try_current().ok()?;
    let (tx, rx) = mpsc::channel(ACCESS_TOUCH_CHANNEL_CAPACITY);
    let worker_svc = service.clone();
    handle.spawn(run_access_touch_worker(worker_svc, rx));
    *slot = Some(tx.clone());
    Some(tx)
}

pub(super) async fn flush_access_touches(service: &TerranedService) {
    let maybe_tx = {
        let slot = service
            .inner
            .touch_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slot.clone()
    };
    if let Some(tx) = maybe_tx {
        let (ack_tx, ack_rx) = oneshot::channel();
        if tx.send(AccessTouchCommand::Flush(ack_tx)).await.is_ok() {
            let _ = ack_rx.await;
        }
    }
}

fn enqueue_access_touches_if_configured(
    service: &TerranedService,
    route: Option<&Route>,
    body: &GatewayBody,
    now: u64,
) {
    let (domain, touches): (&Domain, Vec<AccessTouch>) = match (route, body) {
        (Some(Route::CatalogGet { domain, ns, .. }), GatewayBody::CatalogRow(row))
            if ns.as_slice() != ACCESS_NAMESPACE =>
        {
            (
                domain,
                vec![AccessTouch {
                    target_ns: ns.clone(),
                    target_key: row.key.clone(),
                    target_variant_id: row.variant_id,
                    last_used: now,
                }],
            )
        }
        (Some(Route::CatalogScan { domain, ns, .. }), GatewayBody::CatalogScan { rows, .. })
            if ns.as_slice() != ACCESS_NAMESPACE && !rows.is_empty() =>
        {
            (
                domain,
                rows.iter()
                    .map(|row| AccessTouch {
                        target_ns: ns.clone(),
                        target_key: row.key.clone(),
                        target_variant_id: row.variant_id,
                        last_used: now,
                    })
                    .collect(),
            )
        }
        _ => return,
    };
    if let Some(tx) = ensure_touch_worker(service)
        && tx
            .try_send(AccessTouchCommand::Record {
                domain: domain.clone(),
                touches,
                now,
            })
            .is_err()
    {
        service.inner.metrics.inc_access_touches_dropped();
    }
}

/// Parses a pack-discovery route path (`/v1/public/packs` or
/// `/v1/private/<name>/packs`) into its disclosure [`Domain`].
fn parse_pack_list_domain(raw_path: &str) -> Option<Domain> {
    if raw_path == "/v1/public/packs" {
        return Some(Domain::Public);
    }
    let rest = raw_path.strip_prefix("/v1/private/")?;
    let name = rest.strip_suffix("/packs")?;
    if name.contains('/') {
        return None;
    }
    Domain::private_from_str(name).ok()
}

/// Serves authenticated `GET /v1/<domain>/packs`, returning a canonical CBOR
/// array of sorted 32-byte live pack digests for dynamic host-cache discovery.
async fn handle_pack_list_route(
    service: &TerranedService,
    domain: &Domain,
    raw_path_bytes: &[u8],
    headers: &HeaderMap,
    body: &[u8],
    now: u64,
) -> Response<Body> {
    let cache_control = if matches!(domain, Domain::Private(_)) {
        Some(PRIVATE_CACHE_CONTROL)
    } else {
        None
    };

    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| parse_authorization_header_within_limits(v.as_bytes()).ok())
    else {
        service.inner.metrics.inc_auth_rejection();
        return empty_error_response(Outcome::Absent, cache_control, now);
    };
    let Some(proof) = headers
        .get("terrane-proof")
        .and_then(|v| Proof::parse_header(v.as_bytes()).ok())
    else {
        service.inner.metrics.inc_auth_rejection();
        return empty_error_response(Outcome::Absent, cache_control, now);
    };

    if !service
        .inner
        .replay
        .accepts(now, proof.timestamp, &proof.nonce)
    {
        service.inner.metrics.inc_replay_rejection();
        return empty_error_response(Outcome::Absent, cache_control, now);
    }

    if !well_formed(&token) {
        service.inner.metrics.inc_auth_rejection();
        return empty_error_response(Outcome::Absent, cache_control, now);
    }
    let Ok(encoded_tok) = encode_token(&token) else {
        service.inner.metrics.inc_auth_rejection();
        return empty_error_response(Outcome::Absent, cache_control, now);
    };
    if !within_limits(&token, encoded_tok.len()) {
        service.inner.metrics.inc_auth_rejection();
        return empty_error_response(Outcome::Absent, cache_control, now);
    }

    let mut hasher = Sha256::new();
    hasher.update(body);
    let body_hash: [u8; 32] = hasher.finalize().into();
    let envelope =
        Envelope::from_body_hash(b"GET", raw_path_bytes, body_hash.to_vec(), &proof, &[]);
    let scheme = WireScheme::new(verify_ed25519_strict, &envelope);
    let needed = AuthzRequest {
        domain: domain.clone(),
        ref_name: None,
        verb: Verb::Read,
    };
    if !authorize(
        &scheme,
        &service.inner.config.issuers,
        now,
        &token,
        &needed,
        &proof.signature,
    ) {
        service.inner.metrics.inc_auth_rejection();
        return empty_error_response(Outcome::Absent, cache_control, now);
    }

    let Ok(tok_id) = token.id() else {
        service.inner.metrics.inc_auth_rejection();
        return empty_error_response(Outcome::Absent, cache_control, now);
    };

    let (revoked, needs_load) = {
        let state = service.inner.state.read().await;
        let revoked = state.global_recalls.is_token_revoked(tok_id);
        let unseen = matches!(domain, Domain::Private(_))
            && !state.known_domains.contains(domain)
            && state.gateway.store.get_shelf(domain).is_none();
        (revoked, unseen)
    };
    if revoked {
        service.inner.metrics.inc_auth_rejection();
        return empty_error_response(Outcome::Absent, cache_control, now);
    }

    if !service
        .inner
        .replay
        .accept_and_record(now, proof.timestamp, proof.nonce)
    {
        service.inner.metrics.inc_replay_rejection();
        return empty_error_response(Outcome::Absent, cache_control, now);
    }

    if needs_load && let Err(err) = service.ensure_domain_loaded(domain).await {
        tracing::warn!(error = %err, "lazy load of private /v1 domain for pack listing failed");
    }

    let packs: Vec<Digest> = {
        let state = service.inner.state.read().await;
        let mut set = std::collections::BTreeSet::<Digest>::new();
        for (dom, id) in state.pack_locations.keys() {
            if dom == domain {
                set.insert(*id);
            }
        }
        if let Some(shelf) = state.gateway.store.get_shelf(domain) {
            for ((id, _), _) in &shelf.packs {
                set.insert(*id);
            }
        }
        set.into_iter().collect()
    };

    let cbor = CborValue::Array(
        packs
            .into_iter()
            .map(|id| CborValue::Bytes(id.0.to_vec()))
            .collect(),
    );
    let encoded = match encode_cbor(&cbor) {
        Ok(bytes) => bytes,
        Err(_) => return empty_error_response(Outcome::Unavailable(5), cache_control, now),
    };

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/cbor")
        .header(header::CONTENT_LENGTH, encoded.len().to_string());
    if let Ok(date_val) = HeaderValue::from_str(&format_http_date(now)) {
        builder = builder.header(header::DATE, date_val);
    }
    if let Some(cc) = cache_control
        && let Ok(val) = HeaderValue::from_str(cc)
    {
        builder = builder.header(header::CACHE_CONTROL, val);
    }
    builder
        .body(Body::from(encoded))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Cryptographically pre-checks a `/v1/private/<name>/...` request against
/// `global_recalls` and `replay` without mutating `replay`, returning `true`
/// only when the caller holds a valid, authorized token for `route`.
fn preverify_v1_private_auth(
    service: &TerranedService,
    global_recalls: &terrane_catalog::RecallSet,
    now: u64,
    wire_req: &GatewayRequest,
    route: &Route,
) -> bool {
    let Some(needed) = route.required() else {
        return false;
    };
    let Some(token) = wire_req.token.as_ref() else {
        return false;
    };
    let Some(proof) = wire_req.proof.as_ref() else {
        return false;
    };
    if !service
        .inner
        .replay
        .accepts(now, proof.timestamp, &proof.nonce)
    {
        return false;
    }
    if !well_formed(token) {
        return false;
    }
    let Ok(encoded) = encode_token(token) else {
        return false;
    };
    if !within_limits(token, encoded.len()) {
        return false;
    }
    let envelope = wire_req.envelope(proof);
    let scheme = WireScheme::new(verify_ed25519_strict, &envelope);
    if !authorize(
        &scheme,
        &service.inner.config.issuers,
        now,
        token,
        &needed,
        &proof.signature,
    ) {
        return false;
    }
    let Ok(tok_id) = token.id() else {
        return false;
    };
    !global_recalls.is_token_revoked(tok_id)
}

async fn handle_raw_http(
    State(service): State<TerranedService>,
    OriginalUri(uri): OriginalUri,
    request: AxumRequest,
) -> Response<Body> {
    let resp = handle_raw_http_inner(&service, uri, request).await;
    service
        .inner
        .metrics
        .record_http_status(resp.status().as_u16());
    resp
}

async fn handle_raw_http_inner(
    service: &TerranedService,
    uri: axum::http::Uri,
    request: AxumRequest,
) -> Response<Body> {
    let now = service.inner.clock.realtime_secs();
    let method = request.method().clone();
    let headers = request.headers().clone();
    let local_unix_peer = request.extensions().get::<LocalUnixReapiPeer>().copied();
    let loopback_nix_peer = request.extensions().get::<LoopbackNixPeer>().copied();

    let raw_target = uri
        .path_and_query()
        .map_or_else(|| uri.path(), |pq| pq.as_str())
        .to_owned();
    let (raw_path_bytes, raw_query_bytes) = cut_target(raw_target.as_bytes());
    let raw_path = std::str::from_utf8(raw_path_bytes).unwrap_or("");
    let raw_query = std::str::from_utf8(raw_query_bytes).unwrap_or("");

    // Operational endpoints live strictly outside `/v1/` and read lock-free atomics.
    if service.inner.config.serve_admin_on_main {
        if raw_path == "/healthz" {
            return handle_healthz(service, &method);
        }
        if raw_path == "/readyz" {
            return handle_readyz(service, &method);
        }
        if raw_path == "/metrics" {
            return handle_metrics(service, &method);
        }
    }

    let is_v1_path = raw_path.starts_with("/v1/") || raw_path == "/v1";
    let is_private_path =
        raw_path_bytes == b"/v1/private" || raw_path_bytes.starts_with(b"/v1/private/");
    let fallback_cc = if is_private_path {
        Some(PRIVATE_CACHE_CONTROL)
    } else {
        None
    };

    // Reject unauthenticated GETs on `/v1/` (other than `GET /v1/store`) before
    // reading any request body.
    if is_v1_path && method == HttpMethod::GET && raw_path != "/v1/store" {
        let has_valid_auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| parse_authorization_header_within_limits(v.as_bytes()).ok())
            .is_some();
        let has_valid_proof = headers
            .get("terrane-proof")
            .and_then(|v| Proof::parse_header(v.as_bytes()).ok())
            .is_some();
        if !has_valid_auth || !has_valid_proof {
            service.inner.metrics.inc_gateway_request();
            service.inner.metrics.inc_auth_rejection();
            return empty_error_response(Outcome::Absent, fallback_cc, now);
        }
    }

    // Stream large protocol-surface uploads (`PUT /nar/*`, `PUT /log/*`,
    // `ByteStream/Write`, OCI blob uploads, Actions block uploads) directly to
    // a disk-backed temp file without buffering in RAM or enforcing the 128 MiB
    // pack body ceiling.
    if !is_v1_path && is_streaming_surface_upload(&method, raw_path, raw_query) {
        let upload_limit = service.effective_surface_upload_limit();
        let streamed = match stream_body_to_temp_file(
            request.into_body(),
            upload_limit,
            service.inner.config.staging_dir.as_deref(),
        )
        .await
        {
            Ok(sf) => sf,
            Err(BodyReadError::TooLarge) => {
                let surface_cc = if let Some(surface_id) = route_to_surface(raw_path) {
                    let state = service.inner.state.read().await;
                    if matches!(state.surfaces.policy(surface_id).domain, Domain::Private(_)) {
                        Some(PRIVATE_CACHE_CONTROL)
                    } else {
                        None
                    }
                } else {
                    None
                };
                return empty_error_response(Outcome::TooLarge, surface_cc, now);
            }
            Err(BodyReadError::TimeoutOrIo) => {
                return empty_error_response(Outcome::Invalid, fallback_cc, now);
            }
        };
        return handle_surface_request(
            service,
            &method,
            &raw_target,
            raw_path,
            raw_query,
            &headers,
            &[],
            Some(streamed),
            now,
            local_unix_peer,
            loopback_nix_peer,
        )
        .await;
    }

    let body_limit = route_body_limit(&method, raw_path, service.inner.config.max_pack);
    let body = match read_body_bounded(request.into_body(), body_limit).await {
        Ok(collected) => collected,
        Err(BodyReadError::TooLarge) => {
            if is_v1_path {
                service.inner.metrics.inc_gateway_request();
                return empty_error_response(Outcome::TooLarge, fallback_cc, now);
            }
            let surface_cc = if let Some(surface_id) = route_to_surface(raw_path) {
                let state = service.inner.state.read().await;
                if matches!(state.surfaces.policy(surface_id).domain, Domain::Private(_)) {
                    Some(PRIVATE_CACHE_CONTROL)
                } else {
                    None
                }
            } else {
                None
            };
            return empty_error_response(Outcome::TooLarge, surface_cc, now);
        }
        Err(BodyReadError::TimeoutOrIo) => {
            if is_v1_path {
                service.inner.metrics.inc_gateway_request();
            }
            return empty_error_response(Outcome::Invalid, fallback_cc, now);
        }
    };

    // Dispatch non-/v1 routes to mounted protocol surfaces.
    if !is_v1_path {
        return handle_surface_request(
            service,
            &method,
            &raw_target,
            raw_path,
            raw_query,
            &headers,
            &body,
            None,
            now,
            local_unix_peer,
            loopback_nix_peer,
        )
        .await;
    }

    service.inner.metrics.inc_gateway_request();

    let Some(wire_method) = parse_wire_method(&method) else {
        return empty_error_response(Outcome::Absent, fallback_cc, now);
    };

    if wire_method == Method::Get
        && raw_query_bytes.is_empty()
        && let Some(pack_domain) = parse_pack_list_domain(raw_path)
    {
        return handle_pack_list_route(service, &pack_domain, raw_path_bytes, &headers, &body, now)
            .await;
    }

    let parsed_route = Route::parse(wire_method, raw_path_bytes, raw_query_bytes);
    let cache_control = parsed_route
        .as_ref()
        .and_then(cache_control_header)
        .or(fallback_cc);

    let is_catalog_route = matches!(
        &parsed_route,
        Some(Route::CatalogGet { .. } | Route::CatalogScan { .. } | Route::CatalogManifest { .. })
    );
    let (selector_malformed, selector_bytes) = if is_catalog_route {
        match parse_selector_header(&headers) {
            Ok(bytes) => (false, bytes),
            Err(()) => (true, Vec::new()),
        }
    } else {
        (false, Vec::new())
    };

    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| parse_authorization_header_within_limits(v.as_bytes()).ok());
    let proof = headers
        .get("terrane-proof")
        .and_then(|v| Proof::parse_header(v.as_bytes()).ok());
    let if_none_match = headers
        .get(header::IF_NONE_MATCH)
        .map(|v| v.as_bytes().to_vec());
    let parsed_range = parse_range_headers(&headers);
    let range = match parsed_range {
        ParsedRangeHeader::Valid(r) => Some(r),
        ParsedRangeHeader::None | ParsedRangeHeader::Unsatisfiable => None,
    };

    let wire_req = GatewayRequest {
        method: wire_method,
        path: raw_path_bytes.to_vec(),
        query: raw_query_bytes.to_vec(),
        token,
        proof,
        if_none_match,
        range,
        body: Vec::from(body),
        selector_bytes,
    };

    let Ok(nonce) = service.inner.nonces.next_nonce() else {
        return empty_error_response(Outcome::Unavailable(5), cache_control, now);
    };

    // Lazy-load previously unseen private domains after cryptographic pre-check
    // (zero `list_prefix("")`, zero unauthenticated S3 oracle).
    if let Some(route) = &parsed_route
        && let Some(req_scope) = route.required()
        && matches!(req_scope.domain, Domain::Private(_))
    {
        let (needs_load, global_recalls) = {
            let state = service.inner.state.read().await;
            let unseen = !state.known_domains.contains(&req_scope.domain)
                && state.gateway.store.get_shelf(&req_scope.domain).is_none();
            (unseen, state.global_recalls.clone())
        };
        if needs_load
            && preverify_v1_private_auth(service, &global_recalls, now, &wire_req, route)
            && let Err(err) = service.ensure_domain_loaded(&req_scope.domain).await
        {
            tracing::warn!(error = %err, "lazy load of private /v1 domain failed");
        }
    }

    let is_access_read = matches!(
        &parsed_route,
        Some(Route::CatalogGet { ns, .. } | Route::CatalogScan { ns, .. })
            if ns.as_slice() == ACCESS_NAMESPACE
    );

    let persist_lock_key: Option<(Domain, Vec<u8>)> = match &parsed_route {
        Some(Route::PackPut(d, _)) => Some((d.clone(), b"_pack".to_vec())),
        Some(Route::WalAppend(d, w) | Route::WalPackPut(d, w, _)) => Some((d.clone(), w.clone())),
        Some(Route::Endorse(d) | Route::Recall(d)) => Some((d.clone(), b"_prov".to_vec())),
        Some(Route::GlobalRecall) => Some((Domain::Public, b"_global_recall".to_vec())),
        _ => None,
    };
    let is_mutating_route = persist_lock_key.is_some();

    // For `Route::WalAppend`, lazily warm `ObjectIndex` for any `Commit`/`Node`/
    // `Manifest` objects referenced by the incoming segment via ranged pack reads
    // before entering pure `serve_wal_append` closure checks!
    if let Some(Route::WalAppend(domain, _)) = &parsed_route
        && let Ok(seg) = WalSegment::decode(&wire_req.body)
    {
        service.warm_object_index_for_wal_append(domain, &seg).await;
    }

    let persist_arc = persist_lock_key
        .as_ref()
        .map(|(dom, writer)| service.persist_lock(dom, writer));
    let _persist_guard = match persist_arc.as_ref() {
        Some(lock) => Some(lock.lock().await),
        None => None,
    };

    let catalog_id = service.inner.config.catalog_id();

    // Phase 1: run pure gateway logic under a shared `state.read().await` lock
    // with the 64-shard `ShardedReplayCache` (zero write lock, zero global replay mutex!).
    let (response, mut effects, mut pack_location) = if is_mutating_route {
        let state = service.inner.state.read().await;
        let adapter = WireAdapter {
            config: &service.inner.config,
            catalog_id: &catalog_id,
            global_recalls: &state.global_recalls,
            object_index: &service.inner.object_index,
            live_object_ids: &state.live_object_ids,
            codec: HardenedZstdCodec::default(),
            nonce,
            now,
        };
        let mut replay_ref = &service.inner.replay;
        let (response, effects) = handle_with_replay_tracker(
            &adapter,
            &state.gateway.store,
            state.gateway.backing.as_ref(),
            &mut replay_ref,
            now,
            &wire_req,
        );
        if response.outcome == Outcome::Absent {
            service.inner.metrics.inc_auth_rejection();
        }
        (response, effects, None)
    } else {
        match &parsed_route {
            None => (GatewayResponse::absent(), Vec::new(), None),
            Some(Route::Store) => (
                GatewayResponse {
                    outcome: Outcome::Ok,
                    body: GatewayBody::Info(service.inner.config.store_info.clone()),
                },
                Vec::new(),
                None,
            ),
            Some(route) => {
                let replay_ok = wire_req.proof.as_ref().is_some_and(|proof| {
                    service
                        .inner
                        .replay
                        .accepts(now, proof.timestamp, &proof.nonce)
                });
                if !replay_ok {
                    service.inner.metrics.inc_replay_rejection();
                    (GatewayResponse::absent(), Vec::new(), None)
                } else {
                    let auth_result = {
                        let state = service.inner.state.read().await;
                        let adapter = WireAdapter {
                            config: &service.inner.config,
                            catalog_id: &catalog_id,
                            global_recalls: &state.global_recalls,
                            object_index: &service.inner.object_index,
                            live_object_ids: &state.live_object_ids,
                            codec: HardenedZstdCodec::default(),
                            nonce,
                            now,
                        };
                        authenticate_read(
                            &adapter,
                            &state.gateway.store,
                            state.gateway.backing.as_ref(),
                            now,
                            &wire_req,
                            route,
                        )
                    };
                    match auth_result {
                        None => {
                            service.inner.metrics.inc_auth_rejection();
                            (GatewayResponse::absent(), Vec::new(), None)
                        }
                        Some((_token, _proof)) if is_catalog_route && selector_malformed => (
                            GatewayResponse {
                                outcome: Outcome::Invalid,
                                body: GatewayBody::None,
                            },
                            Vec::new(),
                            None,
                        ),
                        Some((token, proof)) => {
                            if is_access_read {
                                flush_access_touches(service).await;
                            }
                            let (response, loc) = {
                                let state = service.inner.state.read().await;
                                let adapter = WireAdapter {
                                    config: &service.inner.config,
                                    catalog_id: &catalog_id,
                                    global_recalls: &state.global_recalls,
                                    object_index: &service.inner.object_index,
                                    live_object_ids: &state.live_object_ids,
                                    codec: HardenedZstdCodec::default(),
                                    nonce,
                                    now,
                                };
                                let readable = token.readable_domains();
                                let resp = serve_read(
                                    &adapter,
                                    &readable,
                                    &state.gateway.store,
                                    state.gateway.backing.as_ref(),
                                    now,
                                    &token,
                                    &proof,
                                    &wire_req,
                                    route,
                                );
                                let loc = if let GatewayBody::Pack { domain, id, .. } = &resp.body {
                                    state.any_pack_location(domain, id)
                                } else {
                                    None
                                };
                                (resp, loc)
                            };
                            if service.inner.replay.accept_and_record(
                                now,
                                proof.timestamp,
                                proof.nonce,
                            ) {
                                (response, Vec::new(), loc)
                            } else {
                                service.inner.metrics.inc_replay_rejection();
                                (GatewayResponse::absent(), Vec::new(), None)
                            }
                        }
                    }
                }
            }
        }
    };

    // Release the raw request body immediately before persisting effects so
    // large pack uploads never hold duplicate multi-megabyte buffers during I/O.
    drop(wire_req);

    // Phase 2: persist accepted immutable effects to TypedStore with NO `state` lock held.
    if !effects.is_empty() {
        match persist_effects(&service.inner.store, &mut effects).await {
            Ok(persisted_packs) => {
                let mut state = service.inner.state.write().await;
                let mut pack_cache = service
                    .inner
                    .pack_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut object_index = service
                    .inner
                    .object_index
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                apply_effects_to_state(
                    &mut state,
                    &mut pack_cache,
                    &mut object_index,
                    now,
                    &effects,
                    &persisted_packs,
                );
                service.inner.metrics.sync_public_gauges(&state);
                service
                    .inner
                    .metrics
                    .set_pack_cache_bytes(pack_cache.total_bytes());
                if let GatewayBody::Pack { domain, id, .. } = &response.body {
                    pack_location = state.any_pack_location(domain, id);
                }
            }
            Err(err) => {
                if err.applied_count > 0 {
                    let mut state = service.inner.state.write().await;
                    let mut pack_cache = service
                        .inner
                        .pack_cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let mut object_index = service
                        .inner
                        .object_index
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    apply_effects_to_state(
                        &mut state,
                        &mut pack_cache,
                        &mut object_index,
                        now,
                        &effects[..err.applied_count],
                        &err.persisted_packs[..err.applied_count.min(err.persisted_packs.len())],
                    );
                    service.inner.metrics.sync_public_gauges(&state);
                    service
                        .inner
                        .metrics
                        .set_pack_cache_bytes(pack_cache.total_bytes());
                }
                if err.outcome == Outcome::Conflict {
                    service.inner.metrics.inc_wal_publish_retry();
                    if let Err(refresh_err) = service.refresh_from_store().await {
                        tracing::warn!(
                            error = %refresh_err,
                            "store refresh after /v1 write CAS conflict failed"
                        );
                    }
                }
                return empty_error_response(err.outcome, cache_control, now);
            }
        }
    }

    if response.outcome == Outcome::Ok {
        enqueue_access_touches_if_configured(service, parsed_route.as_ref(), &response.body, now);
    }

    if let GatewayBody::Links(links) = &response.body
        && (service.inner.config.sigv4.is_none()
            || links
                .iter()
                .any(|link| link.as_ref().is_some_and(|l| l.url.is_empty())))
    {
        return empty_error_response(Outcome::Unavailable(5), cache_control, now);
    }
    if let Outcome::Redirect(loc) = &response.outcome
        && loc.is_empty()
    {
        return empty_error_response(Outcome::Unavailable(5), cache_control, now);
    }

    // Materialize response (streaming pack GETs and byte-range responses directly
    // from `ObjectStore::get_stream` / `get_range_stream` on LRU miss!).
    let mut content_range: Option<String> = None;
    let mut content_length: Option<u64> = None;
    let mut accept_ranges = false;
    let (status_code, resp_body, content_type): (u16, Body, &'static str) = match &response.body {
        GatewayBody::Pack { domain, id, range } => {
            if let Some((store_key, total)) = pack_location {
                accept_ranges = true;
                if parsed_range == ParsedRangeHeader::Unsatisfiable {
                    content_range = Some(format!("bytes */{total}"));
                    (
                        StatusCode::RANGE_NOT_SATISFIABLE.as_u16(),
                        Body::empty(),
                        "application/octet-stream",
                    )
                } else {
                    match range {
                        Some(r) => {
                            if r.offset >= total || r.length == 0 {
                                content_range = Some(format!("bytes */{total}"));
                                (
                                    StatusCode::RANGE_NOT_SATISFIABLE.as_u16(),
                                    Body::empty(),
                                    "application/octet-stream",
                                )
                            } else {
                                let clamped_len = r.length.min(total.saturating_sub(r.offset));
                                let end_incl =
                                    r.offset.saturating_add(clamped_len).saturating_sub(1);
                                let cached = {
                                    let mut cache = service
                                        .inner
                                        .pack_cache
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    cache.get(&(domain.clone(), *id))
                                };
                                if let Some(pack_bytes) = cached {
                                    service.inner.metrics.inc_pack_cache_hit();
                                    let start =
                                        usize::try_from(r.offset).unwrap_or(pack_bytes.len());
                                    let len = usize::try_from(clamped_len).unwrap_or(0);
                                    let end_excl = start.saturating_add(len).min(pack_bytes.len());
                                    let slice = pack_bytes.slice(start..end_excl);
                                    content_range =
                                        Some(format!("bytes {}-{end_incl}/{total}", r.offset));
                                    content_length = Some(slice.len() as u64);
                                    (
                                        StatusCode::PARTIAL_CONTENT.as_u16(),
                                        Body::from(slice),
                                        "application/octet-stream",
                                    )
                                } else {
                                    service.inner.metrics.inc_pack_cache_miss();
                                    match service
                                        .inner
                                        .store
                                        .backend()
                                        .get_range_stream(&store_key, r.offset, clamped_len)
                                        .await
                                    {
                                        Ok(Some(stream)) => {
                                            content_range = Some(format!(
                                                "bytes {}-{end_incl}/{total}",
                                                r.offset
                                            ));
                                            content_length = Some(clamped_len);
                                            (
                                                StatusCode::PARTIAL_CONTENT.as_u16(),
                                                Body::from_stream(stream),
                                                "application/octet-stream",
                                            )
                                        }
                                        _ => {
                                            let absent_body = Outcome::Absent
                                                .encode_body()
                                                .ok()
                                                .flatten()
                                                .unwrap_or_default();
                                            (
                                                Outcome::Absent.status(),
                                                Body::from(absent_body),
                                                "application/cbor",
                                            )
                                        }
                                    }
                                }
                            }
                        }
                        None => {
                            let cached = {
                                let mut cache = service
                                    .inner
                                    .pack_cache
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                cache.get(&(domain.clone(), *id))
                            };
                            if let Some(pack_bytes) = cached {
                                service.inner.metrics.inc_pack_cache_hit();
                                content_length = Some(pack_bytes.len() as u64);
                                (
                                    response.outcome.status(),
                                    Body::from(pack_bytes),
                                    "application/octet-stream",
                                )
                            } else {
                                service.inner.metrics.inc_pack_cache_miss();
                                let cache_threshold =
                                    (service.inner.config.pack_cache_bytes / 4) as u64;
                                if total <= cache_threshold
                                    && let Ok(Some(fetched)) =
                                        service.inner.store.backend().get(&store_key).await
                                {
                                    let mut cache = service
                                        .inner
                                        .pack_cache
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    cache.insert((domain.clone(), *id), fetched.value.clone());
                                    service
                                        .inner
                                        .metrics
                                        .set_pack_cache_bytes(cache.total_bytes());
                                    content_length = Some(fetched.value.len() as u64);
                                    (
                                        response.outcome.status(),
                                        Body::from(fetched.value),
                                        "application/octet-stream",
                                    )
                                } else {
                                    match service.inner.store.backend().get_stream(&store_key).await
                                    {
                                        Ok(Some((head, stream))) => {
                                            content_length = Some(head.size);
                                            (
                                                response.outcome.status(),
                                                Body::from_stream(stream),
                                                "application/octet-stream",
                                            )
                                        }
                                        _ => {
                                            let absent_body = Outcome::Absent
                                                .encode_body()
                                                .ok()
                                                .flatten()
                                                .unwrap_or_default();
                                            (
                                                Outcome::Absent.status(),
                                                Body::from(absent_body),
                                                "application/cbor",
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                let absent_body = Outcome::Absent
                    .encode_body()
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                (
                    Outcome::Absent.status(),
                    Body::from(absent_body),
                    "application/cbor",
                )
            }
        }
        GatewayBody::Index(_) => {
            let encoded = response.encode_bytes().ok().flatten().unwrap_or_default();
            (
                response.outcome.status(),
                Body::from(encoded),
                "application/octet-stream",
            )
        }
        _ => {
            let encoded = response.encode_bytes().ok().flatten().unwrap_or_default();
            (
                response.outcome.status(),
                Body::from(encoded),
                "application/cbor",
            )
        }
    };

    let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type);

    if let Ok(date_val) = HeaderValue::from_str(&format_http_date(now)) {
        builder = builder.header(header::DATE, date_val);
    }
    if accept_ranges {
        builder = builder.header(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    }
    if let Some(cl) = content_length
        && let Ok(val) = HeaderValue::from_str(&cl.to_string())
    {
        builder = builder.header(header::CONTENT_LENGTH, val);
    }
    if let Some(cr) = content_range
        && let Ok(val) = HeaderValue::from_str(&cr)
    {
        builder = builder.header(header::CONTENT_RANGE, val);
    }
    if let Some(cc) = cache_control
        && let Ok(val) = HeaderValue::from_str(cc)
    {
        builder = builder.header(header::CACHE_CONTROL, val);
    }
    if let Outcome::Redirect(loc) = &response.outcome
        && let Ok(val) = HeaderValue::from_bytes(loc)
    {
        builder = builder.header(header::LOCATION, val);
    }
    if let Outcome::Unavailable(secs) = response.outcome
        && let Ok(val) = HeaderValue::from_str(&secs.to_string())
    {
        builder = builder.header(header::RETRY_AFTER, val);
    }

    builder
        .body(resp_body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn empty_error_response(outcome: Outcome, cache_control: Option<&str>, now: u64) -> Response<Body> {
    let status = StatusCode::from_u16(outcome.status()).unwrap_or(StatusCode::NOT_FOUND);
    let body = outcome.encode_body().ok().flatten().unwrap_or_default();
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/cbor");
    if let Ok(date_val) = HeaderValue::from_str(&format_http_date(now)) {
        builder = builder.header(header::DATE, date_val);
    }
    if let Some(cc) = cache_control
        && let Ok(val) = HeaderValue::from_str(cc)
    {
        builder = builder.header(header::CACHE_CONTROL, val);
    }
    builder
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_range_header_rejects_open_ended_suffix_and_multirange() {
        assert_eq!(
            parse_range_header(b"bytes=0-15"),
            ParsedRangeHeader::Valid(ByteRange {
                offset: 0,
                length: 16
            })
        );
        assert_eq!(
            parse_range_header(b"bytes=0-"),
            ParsedRangeHeader::Unsatisfiable
        );
        assert_eq!(
            parse_range_header(b"bytes=-100"),
            ParsedRangeHeader::Unsatisfiable
        );
        assert_eq!(
            parse_range_header(b"bytes=0-5, 10-15"),
            ParsedRangeHeader::Unsatisfiable
        );
        assert_eq!(
            parse_range_header(b"bytes=10-5"),
            ParsedRangeHeader::Unsatisfiable
        );
        assert_eq!(
            parse_range_header(b"items=0-5"),
            ParsedRangeHeader::Unsatisfiable
        );

        let mut headers = HeaderMap::new();
        assert_eq!(parse_range_headers(&headers), ParsedRangeHeader::None);
        headers.append(header::RANGE, HeaderValue::from_static("bytes=0-5"));
        headers.append(header::RANGE, HeaderValue::from_static("bytes=6-10"));
        assert_eq!(
            parse_range_headers(&headers),
            ParsedRangeHeader::Unsatisfiable
        );
    }

    #[tokio::test]
    async fn unix_reapi_peercred_is_scoped_to_default_domain_and_denied_on_private_tenants() {
        use std::sync::Arc;

        use axum::http::Request;
        use ed25519_dalek::SigningKey;
        use terrane_authz::{Grant, Pattern, RootBlock, TokenBundle, Verb, issue_token_ed25519};
        use terrane_config::{Exposure, ReaderMode, SurfaceKind, WriterMode};
        use terrane_core::base::Kind;
        use terrane_format::records::StoreRecord;
        use terrane_store::clock::{CounterNonceSource, ManualClock};
        use terrane_surfaces::reapi::{DigestAlg, digest_of};
        use terrane_surfaces::reapi_proto::{
            BatchUpdateBlobsRequest, BatchUpdateBlobsRequestEntry, COMPRESSOR_IDENTITY,
            DIGEST_FUNCTION_SHA256, FindMissingBlobsRequest, ProtoDigest,
        };
        use tower::ServiceExt as _;

        use crate::service::{TerranedConfig, build_single_object_pack};
        use crate::surfaces::encode_grpc_frame;

        let issuer_key = SigningKey::from_bytes(&[0x71; 32]);
        let holder_key = SigningKey::from_bytes(&[0x72; 32]);
        let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
        let now = 1_700_000_000u64;
        let priv_domain =
            Domain::private_from_str("tenant-secret").unwrap_or_else(|e| panic!("domain: {e}"));
        let pat = Pattern::parse(b"**").unwrap_or_else(|| panic!("pat"));
        let exposure_token = issue_token_ed25519(
            &issuer_key,
            RootBlock {
                subject: b"reapi-surface".to_vec(),
                grants: vec![
                    Grant {
                        domain: Domain::Public,
                        pattern: pat.clone(),
                        verbs: vec![Verb::Read, Verb::Commit],
                    },
                    Grant {
                        domain: priv_domain.clone(),
                        pattern: pat,
                        verbs: vec![Verb::Read, Verb::Commit],
                    },
                ],
                expiry: now + 3600,
                holder: holder_key.verifying_key().to_bytes().to_vec(),
                claims: Vec::new(),
            },
        )
        .unwrap_or_else(|e| panic!("issue token: {e}"));

        let store_bytes = StoreRecord::new([0x70; 16])
            .encode()
            .unwrap_or_else(|e| panic!("store: {e}"));
        let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
        cfg.exposures = vec![Exposure {
            view: "heads/surface/reapi".to_owned(),
            surface: SurfaceKind::Reapi,
            endpoint: "127.0.0.1:0".to_owned(),
            reader: ReaderMode::Following,
            writer: Some(WriterMode::OnFsync),
            token_file: String::new(),
            retention: None,
            domain: Domain::Public,
            selector: None,
            freshness: None,
            quota_bytes: None,
            allow_dangling: false,
        }];
        cfg.exposure_bundles.insert(
            SurfaceId::Reapi,
            TokenBundle {
                token: exposure_token,
                secret_key: holder_key.to_bytes().to_vec(),
            },
        );

        let svc = TerranedService::new(
            cfg,
            Arc::new(ManualClock::new(now, now)),
            Arc::new(CounterNonceSource::new([0x77; 8], 1)),
        )
        .unwrap_or_else(|e| panic!("new svc: {e}"));

        let (priv_pack_id, priv_pack_bytes) =
            build_single_object_pack(Kind::Chunk, b"private-oracle-probe".to_vec())
                .unwrap_or_else(|| panic!("pack"));
        let priv_idx = terrane_pack::PackVerifier::verify(
            priv_pack_id,
            &priv_pack_bytes,
            &HardenedZstdCodec::default(),
        )
        .unwrap_or_else(|e| panic!("verify: {e}"));
        let priv_nonce = [0x99u8; 16];
        let priv_pack_key = terrane_format::keys::StoreKey::Pack {
            domain: priv_domain.clone(),
            id: priv_pack_id,
            nonce: priv_nonce,
        }
        .render()
        .unwrap_or_else(|e| panic!("render: {e}"));
        let _ = svc
            .inner
            .store
            .backend()
            .create(&priv_pack_key, Bytes::from(priv_pack_bytes))
            .await
            .unwrap_or_else(|e| panic!("create pack: {e}"));
        svc.with_state_mut(|s| {
            let mut shelf = s.gateway.store.shelf(&priv_domain);
            shelf.packs.push(((priv_pack_id, priv_nonce), priv_idx));
            s.gateway.store.insert_shelf(priv_domain.clone(), shelf);
            s.insert_pack_location(priv_domain.clone(), priv_pack_id, priv_pack_key, 128);
        })
        .await;

        let app = build_router(svc.clone());
        let blob = b"unix-peer-public-blob".to_vec();
        let proto_d = ProtoDigest::from_blob(&digest_of(DigestAlg::Sha256, &blob));

        // 1. Local host-UID Unix peer (no Authorization header) succeeds on public domain.
        let mut pub_req = Request::builder()
            .method(HttpMethod::POST)
            .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs")
            .header(header::CONTENT_TYPE, "application/grpc")
            .body(Body::from(encode_grpc_frame(&BatchUpdateBlobsRequest {
                instance_name: String::new(),
                requests: vec![BatchUpdateBlobsRequestEntry {
                    digest: Some(proto_d.clone()),
                    data: blob.clone(),
                    compressor: COMPRESSOR_IDENTITY,
                }],
                digest_function: DIGEST_FUNCTION_SHA256,
            })))
            .unwrap_or_else(|e| panic!("pub req: {e}"));
        pub_req
            .extensions_mut()
            .insert(LocalUnixReapiPeer { uid: 1000 });
        let resp = app
            .clone()
            .oneshot(pub_req)
            .await
            .unwrap_or_else(|e| panic!("pub oneshot: {e}"));
        let collected = resp
            .into_body()
            .collect()
            .await
            .unwrap_or_else(|e| panic!("collect pub: {e}"));
        assert_eq!(
            collected
                .trailers()
                .and_then(|t| t.get("grpc-status"))
                .and_then(|v| v.to_str().ok()),
            Some("0"),
            "host-UID Unix peer must succeed on configured default public domain"
        );

        // 2. Same local host-UID Unix peer WITHOUT a token targeting
        //    `private/tenant-secret` MUST be DENIED (NOT_FOUND / 5 + private, no-store)
        //    and MUST NOT warm `pack_cache` from the backing store!
        let mut priv_write = Request::builder()
            .method(HttpMethod::POST)
            .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs")
            .header(header::CONTENT_TYPE, "application/grpc")
            .body(Body::from(encode_grpc_frame(&BatchUpdateBlobsRequest {
                instance_name: "private/tenant-secret".to_owned(),
                requests: vec![BatchUpdateBlobsRequestEntry {
                    digest: Some(proto_d.clone()),
                    data: blob,
                    compressor: COMPRESSOR_IDENTITY,
                }],
                digest_function: DIGEST_FUNCTION_SHA256,
            })))
            .unwrap_or_else(|e| panic!("priv write req: {e}"));
        priv_write
            .extensions_mut()
            .insert(LocalUnixReapiPeer { uid: 1000 });
        let resp = app
            .clone()
            .oneshot(priv_write)
            .await
            .unwrap_or_else(|e| panic!("priv write oneshot: {e}"));
        assert_eq!(
            resp.headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok()),
            Some("5"),
            "Unix SO_PEERCRED must NOT bypass auth on private/* domains"
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-store")
        );

        let mut priv_read = Request::builder()
            .method(HttpMethod::POST)
            .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs")
            .header(header::CONTENT_TYPE, "application/grpc")
            .body(Body::from(encode_grpc_frame(&FindMissingBlobsRequest {
                instance_name: "private/tenant-secret".to_owned(),
                blob_digests: vec![proto_d],
                digest_function: DIGEST_FUNCTION_SHA256,
            })))
            .unwrap_or_else(|e| panic!("priv read req: {e}"));
        priv_read
            .extensions_mut()
            .insert(LocalUnixReapiPeer { uid: 1000 });
        let resp = app
            .oneshot(priv_read)
            .await
            .unwrap_or_else(|e| panic!("priv read oneshot: {e}"));
        assert_eq!(
            resp.headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok()),
            Some("5"),
            "Unix SO_PEERCRED must NOT read private/* domains without token"
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("private, no-store")
        );

        let warmed = svc
            .inner
            .pack_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .peek(&(priv_domain, priv_pack_id))
            .is_some();
        assert!(
            !warmed,
            "unauthorized private REAPI probe must NOT trigger backing-store pack_cache warmup"
        );
    }

    #[tokio::test]
    async fn concurrent_surface_and_wire_reads_never_acquire_state_write_lock() {
        use std::sync::Arc;
        use std::time::Duration;

        use axum::http::{Method, Request};
        use ed25519_dalek::SigningKey;
        use http_body_util::BodyExt as _;
        use terrane_authz::{Grant, Pattern, RootBlock, TokenBundle, Verb, issue_token_ed25519};
        use terrane_config::{Exposure, ReaderMode, SurfaceKind, WriterMode};
        use terrane_core::base::Kind;
        use terrane_core::ident::sha256_hash;
        use terrane_format::records::StoreRecord;
        use terrane_nar::base32;
        use terrane_nar::nar::{self, Lit};
        use terrane_store::clock::{CounterNonceSource, ManualClock};
        use terrane_surfaces::oci::OciNames;
        use terrane_surfaces::reapi::{DigestAlg, digest_of as reapi_digest_of};
        use terrane_surfaces::reapi_proto::{
            BatchReadBlobsRequest, BatchUpdateBlobsRequest, BatchUpdateBlobsRequestEntry,
            COMPRESSOR_IDENTITY, DIGEST_FUNCTION_SHA256, FindMissingBlobsRequest, ProtoDigest,
        };
        use tower::ServiceExt as _;

        use crate::service::{TerranedConfig, build_single_object_pack};
        use crate::surfaces::{SurfaceId, encode_grpc_frame};

        let now = 1_700_020_000u64;
        let issuer_key = SigningKey::from_bytes(&[0x31; 32]);
        let holder_key = SigningKey::from_bytes(&[0x32; 32]);
        let issuer_pub = issuer_key.verifying_key().to_bytes().to_vec();
        let pat = Pattern::parse(b"**").unwrap_or_else(|| panic!("pat"));
        let token = issue_token_ed25519(
            &issuer_key,
            RootBlock {
                subject: b"conc-read-test".to_vec(),
                grants: vec![Grant {
                    domain: Domain::Public,
                    pattern: pat,
                    verbs: vec![Verb::Read, Verb::Commit],
                }],
                expiry: now + 3600,
                holder: holder_key.verifying_key().to_bytes().to_vec(),
                claims: vec![(b"writer_id".to_vec(), b"conc-w".to_vec())],
            },
        )
        .unwrap_or_else(|e| panic!("token: {e}"));
        let bundle = TokenBundle {
            token: token.clone(),
            secret_key: holder_key.to_bytes().to_vec(),
        };

        let store_bytes = StoreRecord::new([0x33; 16])
            .encode()
            .unwrap_or_else(|e| panic!("store: {e}"));
        let mut cfg = TerranedConfig::new(store_bytes, vec![issuer_pub]);
        cfg.exposures = [
            (SurfaceKind::Nix, "heads/surface/nix"),
            (SurfaceKind::Reapi, "heads/surface/reapi"),
            (SurfaceKind::Oci, "heads/surface/oci"),
            (SurfaceKind::Actions, "heads/surface/actions"),
        ]
        .into_iter()
        .map(|(surface, view)| Exposure {
            view: view.to_owned(),
            surface,
            endpoint: "127.0.0.1:0".to_owned(),
            reader: ReaderMode::Following,
            writer: Some(WriterMode::OnFsync),
            token_file: "/dev/null".to_owned(),
            retention: None,
            domain: Domain::Public,
            selector: None,
            freshness: None,
            quota_bytes: None,
            allow_dangling: false,
        })
        .collect();
        for s in SurfaceId::ALL {
            cfg.exposure_bundles.insert(s, bundle.clone());
        }

        let svc = TerranedService::new(
            cfg,
            Arc::new(ManualClock::new(now, now)),
            Arc::new(CounterNonceSource::new([0x34; 8], 1)),
        )
        .unwrap_or_else(|e| panic!("svc: {e}"));
        let app = build_router(svc.clone());

        let sign = |method: Method,
                    uri: &str,
                    ref_path: Option<&str>,
                    verb: Verb,
                    ct: Option<&str>,
                    body: Vec<u8>,
                    nonce_b: u8| {
            use terrane_authz::{
                AUTHORIZATION_HEADER, AuthzRequest, Envelope, PROOF_HEADER, Proof,
                encode_authorization_header, sign_proof_ed25519,
            };
            let auth = encode_authorization_header(&token).unwrap_or_else(|e| panic!("auth: {e}"));
            let stub = Proof {
                timestamp: now,
                nonce: vec![nonce_b; 16],
                signature: Vec::new(),
            };
            let env = Envelope::of(method.as_str().as_bytes(), uri.as_bytes(), &body, &stub);
            let req_auth = AuthzRequest {
                domain: Domain::Public,
                ref_name: ref_path.map(|rp| rp.split('/').map(|s| s.as_bytes().to_vec()).collect()),
                verb,
            };
            let proof = sign_proof_ed25519(&token, &holder_key, &req_auth, &env)
                .unwrap_or_else(|e| panic!("proof: {e}"));
            let proof_hdr = proof
                .encode_header()
                .unwrap_or_else(|e| panic!("proof hdr: {e}"));
            let mut b = Request::builder()
                .method(method)
                .uri(uri)
                .header(AUTHORIZATION_HEADER, auth)
                .header(PROOF_HEADER, proof_hdr);
            if let Some(c) = ct {
                b = b.header(header::CONTENT_TYPE, c);
            }
            b.body(Body::from(body))
                .unwrap_or_else(|e| panic!("req: {e}"))
        };

        // Seed 1 pack + 1 object per protocol surface.
        let (pack_id, pack_bytes) =
            build_single_object_pack(Kind::Chunk, b"wire-pack-chunk".to_vec())
                .unwrap_or_else(|| panic!("pack"));
        let pack_hex = terrane_core::ident::format_digest(&pack_id);
        let resp = app
            .clone()
            .oneshot(sign(
                Method::PUT,
                &format!("/v1/public/packs/{pack_hex}"),
                None,
                Verb::Commit,
                Some("application/vnd.terrane.pack"),
                pack_bytes,
                1,
            ))
            .await
            .unwrap_or_else(|e| panic!("put pack: {e}"));
        assert_eq!(resp.status(), StatusCode::CREATED);

        let lit = Lit::File {
            executable: false,
            contents: b"concurrent-nix-payload".to_vec(),
        };
        let raw_nar = nar::encode(&lit);
        let nar_hash =
            String::from_utf8(base32::encode(&sha256_hash(&raw_nar))).unwrap_or_default();
        let zst_nar =
            zstd::stream::encode_all(raw_nar.as_slice(), 3).unwrap_or_else(|e| panic!("zstd: {e}"));
        let zst_hash =
            String::from_utf8(base32::encode(&sha256_hash(&zst_nar))).unwrap_or_default();
        let store_hash = "9rjj86a15146cq1d3qy068lml7n7ykzm";
        let narinfo = format!(
            "StorePath: /nix/store/{store_hash}-conc-1.0\n\
             URL: nar/{zst_hash}.nar.zst\n\
             Compression: zstd\n\
             FileHash: sha256:{zst_hash}\n\
             FileSize: {}\n\
             NarHash: sha256:{nar_hash}\n\
             NarSize: {}\n\
             References:\n",
            zst_nar.len(),
            raw_nar.len(),
        );
        let resp = app
            .clone()
            .oneshot(sign(
                Method::PUT,
                &format!("/nar/{zst_hash}.nar.zst"),
                Some("heads/surface/nix"),
                Verb::Commit,
                None,
                zst_nar,
                2,
            ))
            .await
            .unwrap_or_else(|e| panic!("put nar: {e}"));
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = app
            .clone()
            .oneshot(sign(
                Method::PUT,
                &format!("/{store_hash}.narinfo"),
                Some("heads/surface/nix"),
                Verb::Commit,
                None,
                narinfo.into_bytes(),
                3,
            ))
            .await
            .unwrap_or_else(|e| panic!("put narinfo: {e}"));
        assert_eq!(resp.status(), StatusCode::OK);

        let reapi_blob = b"concurrent-reapi-blob".to_vec();
        let reapi_d = ProtoDigest::from_blob(&reapi_digest_of(DigestAlg::Sha256, &reapi_blob));
        let resp = app
            .clone()
            .oneshot(sign(
                Method::POST,
                "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
                Some("heads/surface/reapi"),
                Verb::Commit,
                Some("application/grpc"),
                encode_grpc_frame(&BatchUpdateBlobsRequest {
                    instance_name: String::new(),
                    requests: vec![BatchUpdateBlobsRequestEntry {
                        digest: Some(reapi_d.clone()),
                        data: reapi_blob,
                        compressor: COMPRESSOR_IDENTITY,
                    }],
                    digest_function: DIGEST_FUNCTION_SHA256,
                }),
                4,
            ))
            .await
            .unwrap_or_else(|e| panic!("reapi put: {e}"));
        assert_eq!(resp.status(), StatusCode::OK);

        let oci_blob = b"concurrent-oci-blob".to_vec();
        let oci_digest = String::from_utf8(OciNames::digest_of(&oci_blob)).unwrap_or_default();
        let resp = app
            .clone()
            .oneshot(sign(
                Method::POST,
                &format!("/v2/org/conc/blobs/uploads/?digest={oci_digest}"),
                Some("heads/surface/oci"),
                Verb::Commit,
                Some("application/octet-stream"),
                oci_blob,
                5,
            ))
            .await
            .unwrap_or_else(|e| panic!("oci put: {e}"));
        assert_eq!(resp.status(), StatusCode::CREATED);

        let actions_ver = "1111111111111111111111111111111111111111111111111111111111111111";
        let resp = app
            .clone()
            .oneshot(sign(
                Method::POST,
                "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry",
                Some("heads/surface/actions"),
                Verb::Commit,
                Some("application/json"),
                serde_json::to_vec(&serde_json::json!({
                    "key": "conc-key",
                    "version": actions_ver,
                }))
                .unwrap_or_default(),
                6,
            ))
            .await
            .unwrap_or_else(|e| panic!("actions create: {e}"));
        assert_eq!(resp.status(), StatusCode::OK);
        let create_body = resp
            .into_body()
            .collect()
            .await
            .unwrap_or_else(|e| panic!("collect: {e}"))
            .to_bytes();
        let create_json: serde_json::Value =
            serde_json::from_slice(&create_body).unwrap_or_else(|e| panic!("json: {e}"));
        let upload_url = create_json["signed_upload_url"]
            .as_str()
            .unwrap_or_else(|| panic!("missing upload url"));
        let actions_bytes = b"concurrent-actions-archive".to_vec();
        let resp = app
            .clone()
            .oneshot(sign(
                Method::PUT,
                upload_url,
                Some("heads/surface/actions"),
                Verb::Commit,
                None,
                actions_bytes.clone(),
                7,
            ))
            .await
            .unwrap_or_else(|e| panic!("actions put: {e}"));
        assert_eq!(resp.status(), StatusCode::CREATED);
        let resp = app
            .clone()
            .oneshot(sign(
                Method::POST,
                "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload",
                Some("heads/surface/actions"),
                Verb::Commit,
                Some("application/json"),
                serde_json::to_vec(&serde_json::json!({
                    "key": "conc-key",
                    "version": actions_ver,
                    "size_bytes": actions_bytes.len(),
                }))
                .unwrap_or_default(),
                8,
            ))
            .await
            .unwrap_or_else(|e| panic!("actions fin: {e}"));
        assert_eq!(resp.status(), StatusCode::OK);

        // Hold a shared read guard across the ENTIRE concurrent read fan-out!
        // Any read handler that tries to call `state.write().await` would
        // deadlock immediately and fail the 5-second timeout below.
        let _shared_read_guard = svc.inner.state.read().await;

        let wire_fut = app.clone().oneshot(sign(
            Method::GET,
            &format!("/v1/public/packs/{pack_hex}"),
            None,
            Verb::Read,
            None,
            Vec::new(),
            9,
        ));
        let nix_info_fut = app.clone().oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/{store_hash}.narinfo"))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        );
        let nix_nar_fut = app.clone().oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/nar/{nar_hash}.nar"))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        );
        let reapi_fmb_fut = app.clone().oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/FindMissingBlobs")
                .header(header::CONTENT_TYPE, "application/grpc")
                .body(Body::from(encode_grpc_frame(&FindMissingBlobsRequest {
                    instance_name: String::new(),
                    blob_digests: vec![reapi_d.clone()],
                    digest_function: DIGEST_FUNCTION_SHA256,
                })))
                .unwrap_or_else(|e| panic!("req: {e}")),
        );
        let reapi_read_fut = app.clone().oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchReadBlobs")
                .header(header::CONTENT_TYPE, "application/grpc")
                .body(Body::from(encode_grpc_frame(&BatchReadBlobsRequest {
                    instance_name: String::new(),
                    digests: vec![reapi_d],
                    acceptable_compressors: Vec::new(),
                    digest_function: DIGEST_FUNCTION_SHA256,
                })))
                .unwrap_or_else(|e| panic!("req: {e}")),
        );
        let oci_fut = app.clone().oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/v2/org/conc/blobs/{oci_digest}"))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("req: {e}")),
        );
        let actions_fut = app.clone().oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "key": "conc-key",
                        "restore_keys": [],
                        "version": actions_ver,
                    }))
                    .unwrap_or_default(),
                ))
                .unwrap_or_else(|e| panic!("req: {e}")),
        );

        let (r_wire, r_nix_i, r_nix_n, r_fmb, r_read, r_oci, r_act) =
            tokio::time::timeout(Duration::from_secs(5), async move {
                tokio::join!(
                    wire_fut,
                    nix_info_fut,
                    nix_nar_fut,
                    reapi_fmb_fut,
                    reapi_read_fut,
                    oci_fut,
                    actions_fut,
                )
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "concurrent read routes deadlocked waiting for an exclusive state.write() lock"
                )
            });

        assert_eq!(
            r_wire.unwrap_or_else(|e| panic!("wire: {e}")).status(),
            StatusCode::OK
        );
        assert_eq!(
            r_nix_i.unwrap_or_else(|e| panic!("nix info: {e}")).status(),
            StatusCode::OK
        );
        assert_eq!(
            r_nix_n.unwrap_or_else(|e| panic!("nix nar: {e}")).status(),
            StatusCode::OK
        );
        assert_eq!(
            r_fmb.unwrap_or_else(|e| panic!("reapi fmb: {e}")).status(),
            StatusCode::OK
        );
        assert_eq!(
            r_read
                .unwrap_or_else(|e| panic!("reapi read: {e}"))
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            r_oci.unwrap_or_else(|e| panic!("oci: {e}")).status(),
            StatusCode::OK
        );
        assert_eq!(
            r_act.unwrap_or_else(|e| panic!("actions: {e}")).status(),
            StatusCode::OK
        );
        let _ = BatchReadBlobsRequest::default();
    }
}
