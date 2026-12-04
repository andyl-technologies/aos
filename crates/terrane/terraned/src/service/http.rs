//! Raw-URI Axum HTTP router, operational endpoints (`/healthz`, `/metrics`),
//! strict HTTP `Range` parsing, and gateway/surface request dispatch for
//! `terraned`.

use std::collections::BTreeMap;

use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, OriginalUri, Request as AxumRequest, State};
use axum::http::{HeaderMap, HeaderValue, Method as HttpMethod, Response, StatusCode, header};
use http_body_util::{BodyExt as _, Limited};
use terrane_authz::{Proof, parse_authorization_header_within_limits};
use terrane_format::domain::Domain;
use terrane_pack::HardenedZstdCodec;
use terrane_store::http_date::format_http_date;
use terrane_wire::edge::{PRIVATE_CACHE_CONTROL, cache_control_header};
use terrane_wire::errors::Outcome;
use terrane_wire::gateway::{
    Effect, GatewayBody, GatewayRequest, handle_mut as gateway_handle_mut,
};
use terrane_wire::route::{ByteRange, Method, Route, cut_target, format_etag};

use crate::surfaces::{
    SurfaceAuthContext, SurfaceId, SurfaceWriter, is_potentially_mutating,
    persistence_failure_response, route_to_surface,
};

use super::persist::{
    MAX_SURFACE_CAS_RETRIES, apply_effects_to_state, build_surface_persistence_effects,
    persist_effects,
};
use super::state::{WireAdapter, hydrate_stale_surfaces};
use super::{TerranedService, TerranedState};

/// Builds the Axum [`Router`] for `terraned`.
///
/// Disables Axum's [`DefaultBodyLimit`] middleware so `max_pack` is enforced
/// inside the raw-URI handler with proper CBOR error bodies and
/// `Cache-Control: private, no-store` on `/v1/private/*` routes. Uses a single
/// raw-URI fallback handler (never Axum `Path` or `Query` extractors) so
/// percent-encoded slashes are rejected and possession signatures bind to the
/// exact wire target.
pub fn build_router(service: TerranedService) -> Router {
    Router::new()
        .fallback(handle_raw_http)
        .layer(DefaultBodyLimit::disable())
        .with_state(service)
}

/// Result of parsing an HTTP `Range` header against Terrane's strict single
/// closed-range wire specification (`bytes=<start>-<end>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedRangeHeader {
    /// No `Range` header was sent on the request.
    None,
    /// A single valid closed `bytes=<start>-<end>` range was parsed.
    Valid(ByteRange),
    /// A `Range` header was present, but it was open-ended (`bytes=0-`), suffix
    /// (`bytes=-100`), multi-range, inverted, malformed, or repeated.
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
    let (packs, refs) = service.inner.metrics.public_counts();
    let payload = serde_json::to_vec(&serde_json::json!({
        "status": "ok",
        "packs": packs,
        "refs": refs,
    }))
    .unwrap_or_default();
    Response::builder()
        .status(StatusCode::OK)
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
    let text = service.inner.metrics.render_prometheus();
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
async fn handle_surface_request(
    service: &TerranedService,
    method: &HttpMethod,
    raw_target: &str,
    raw_path: &str,
    raw_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    now: u64,
) -> Response<Body> {
    let maybe_surface = if raw_path == "/reapi/v2/capabilities" {
        Some(SurfaceId::Reapi)
    } else {
        route_to_surface(raw_path)
    };
    let Some(surface_hint) = maybe_surface else {
        return empty_error_response(Outcome::Absent, None, now);
    };

    let needs_persist_lock =
        service.inner.config.writable && is_potentially_mutating(surface_hint, method, raw_path);

    if !needs_persist_lock {
        let Ok(nonce) = service.inner.nonces.next_nonce() else {
            return empty_error_response(Outcome::Unavailable(5), None, now);
        };
        let mut state = service.inner.state.write().await;
        let dispatch = {
            let TerranedState {
                gateway, surfaces, ..
            } = &mut *state;
            let store_ref = &gateway.store;
            let mut auth = SurfaceAuthContext {
                issuers: &service.inner.config.issuers,
                replay: &mut gateway.replay,
                epochs: |domain: &Domain, path: &[Vec<u8>]| store_ref.epoch_of_path(domain, path),
                now,
                nonce,
                preverified_writer: None,
            };
            surfaces.try_handle_detailed(
                method, raw_target, raw_path, raw_query, headers, body, &mut auth,
            )
        };
        let Some(dispatch) = dispatch else {
            return empty_error_response(Outcome::Absent, None, now);
        };
        service.inner.metrics.inc_surface_request(dispatch.surface);
        return dispatch.response;
    }

    let _persist_guard = service.inner.persist_mutex.lock().await;
    let mut preverified_writer: Option<SurfaceWriter> = None;

    for attempt in 0..MAX_SURFACE_CAS_RETRIES {
        let Ok(nonce) = service.inner.nonces.next_nonce() else {
            return empty_error_response(Outcome::Unavailable(5), None, now);
        };

        let prepared = {
            let mut state = service.inner.state.write().await;
            let dispatch = {
                let TerranedState {
                    gateway, surfaces, ..
                } = &mut *state;
                let store_ref = &gateway.store;
                let mut auth = SurfaceAuthContext {
                    issuers: &service.inner.config.issuers,
                    replay: &mut gateway.replay,
                    epochs: |domain: &Domain, path: &[Vec<u8>]| {
                        store_ref.epoch_of_path(domain, path)
                    },
                    now,
                    nonce,
                    preverified_writer: preverified_writer.clone(),
                };
                surfaces.try_handle_detailed(
                    method, raw_target, raw_path, raw_query, headers, body, &mut auth,
                )
            };
            let Some(dispatch) = dispatch else {
                return empty_error_response(Outcome::Absent, None, now);
            };
            if attempt == 0 {
                service.inner.metrics.inc_surface_request(dispatch.surface);
            }
            if !dispatch.tree_changed {
                return dispatch.response;
            }
            let surface_domain = state.surfaces.policy(dispatch.surface).domain.clone();
            if preverified_writer.is_none() {
                preverified_writer = dispatch.writer.clone();
            }
            let built = build_surface_persistence_effects(
                &mut state,
                dispatch.surface,
                dispatch.writer.clone(),
                now,
                service.inner.config.timing,
                &service.inner.surface_signing_seed,
                service.inner.nonces.as_ref(),
            );
            let Ok((commit_id, effects)) = built else {
                if let Some(rollback) = dispatch.rollback {
                    state
                        .surfaces
                        .rollback_surface(dispatch.surface, rollback, now);
                }
                return persistence_failure_response(dispatch.surface, &surface_domain);
            };
            let committed_tree = state.surfaces.tree(dispatch.surface).clone();
            // Hide uncommitted tree from concurrent readers while remote store I/O is in flight.
            if let Some(ref rollback) = dispatch.rollback {
                state
                    .surfaces
                    .rollback_tree(dispatch.surface, rollback.prev_tree.clone(), now);
            }
            let next_etags = state.ref_etags.clone();
            (
                dispatch,
                surface_domain,
                commit_id,
                effects,
                committed_tree,
                next_etags,
            )
        };

        let (dispatch, surface_domain, commit_id, effects, committed_tree, mut next_etags) =
            prepared;

        // Perform remote object-store I/O with NO `state` lock held!
        let persist_res = persist_effects(&service.inner.store, &effects, &mut next_etags).await;

        match persist_res {
            Ok(()) => {
                let mut state = service.inner.state.write().await;
                state.ref_etags = next_etags;
                apply_effects_to_state(&mut state, &effects);
                state
                    .surfaces
                    .apply_committed_tree(dispatch.surface, committed_tree, now);
                state.surface_heads.insert(dispatch.surface, commit_id);
                service.inner.metrics.sync_public_gauges(&state);
                return dispatch.response;
            }
            Err(err) if err.ref_swapped => {
                tracing::warn!(
                    "surface {} SwapRef succeeded but AppendLog failed; committing updated ref ETag and state",
                    dispatch.surface.as_str()
                );
                let mut state = service.inner.state.write().await;
                state.ref_etags = next_etags;
                apply_effects_to_state(&mut state, &effects[..err.applied_count]);
                state
                    .surfaces
                    .apply_committed_tree(dispatch.surface, committed_tree, now);
                state.surface_heads.insert(dispatch.surface, commit_id);
                service.inner.metrics.sync_public_gauges(&state);
                return persistence_failure_response(dispatch.surface, &surface_domain);
            }
            Err(err) => {
                {
                    let mut state = service.inner.state.write().await;
                    if let Some(rollback) = dispatch.rollback {
                        state
                            .surfaces
                            .rollback_surface(dispatch.surface, rollback, now);
                    }
                }
                if matches!(err.outcome, Outcome::Conflict(_)) {
                    let _ = service.refresh_from_store().await;
                    if attempt + 1 < MAX_SURFACE_CAS_RETRIES {
                        continue;
                    }
                }
                return persistence_failure_response(dispatch.surface, &surface_domain);
            }
        }
    }

    empty_error_response(Outcome::Unavailable(5), None, now)
}

async fn handle_raw_http(
    State(service): State<TerranedService>,
    OriginalUri(uri): OriginalUri,
    request: AxumRequest,
) -> Response<Body> {
    let now = service.inner.clock.realtime_secs();
    let method = request.method().clone();
    let headers = request.headers().clone();

    let raw_target = uri
        .path_and_query()
        .map_or_else(|| uri.path(), |pq| pq.as_str())
        .to_owned();
    let (raw_path_bytes, raw_query_bytes) = cut_target(raw_target.as_bytes());
    let raw_path = std::str::from_utf8(raw_path_bytes).unwrap_or("");
    let raw_query = std::str::from_utf8(raw_query_bytes).unwrap_or("");

    // Operational endpoints live strictly outside `/v1/` and read lock-free atomics.
    if raw_path == "/healthz" {
        return handle_healthz(&service, &method);
    }
    if raw_path == "/metrics" {
        return handle_metrics(&service, &method);
    }

    let is_private_path = raw_path_bytes.starts_with(b"/v1/private/");
    let fallback_cc = if is_private_path {
        Some(PRIVATE_CACHE_CONTROL)
    } else {
        None
    };

    // Enforce `max_pack` inside the handler so oversized `/v1/private/*`
    // requests always receive a CBOR 413 with `Cache-Control: private, no-store`.
    let limited = Limited::new(request.into_body(), service.inner.config.max_pack);
    let body = match limited.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            if raw_path.starts_with("/v1/") || raw_path == "/v1" {
                service.inner.metrics.inc_gateway_request();
            }
            return empty_error_response(Outcome::TooLarge, fallback_cc, now);
        }
    };

    // Dispatch non-/v1 routes to mounted protocol surfaces first.
    if !raw_path.starts_with("/v1/") && raw_path != "/v1" {
        return handle_surface_request(
            &service,
            &method,
            &raw_target,
            raw_path,
            raw_query,
            &headers,
            &body,
            now,
        )
        .await;
    }

    service.inner.metrics.inc_gateway_request();

    let Some(wire_method) = parse_wire_method(&method) else {
        return empty_error_response(Outcome::Absent, fallback_cc, now);
    };

    let parsed_route = Route::parse(wire_method, raw_path_bytes, raw_query_bytes);
    let cache_control = parsed_route
        .as_ref()
        .and_then(cache_control_header)
        .or(fallback_cc);

    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| parse_authorization_header_within_limits(v.as_bytes()).ok());
    let proof = headers
        .get("terrane-proof")
        .and_then(|v| Proof::parse_header(v.as_bytes()).ok());
    let if_match = headers.get(header::IF_MATCH).map(|v| v.as_bytes().to_vec());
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
        if_match,
        if_none_match,
        range,
        body: body.to_vec(),
    };

    let Ok(nonce) = service.inner.nonces.next_nonce() else {
        return empty_error_response(Outcome::Unavailable(5), cache_control, now);
    };

    let is_mutating_route = matches!(
        parsed_route,
        Some(Route::PackPut(_, _) | Route::RefPut(_, _))
    );
    let _persist_guard = if is_mutating_route {
        Some(service.inner.persist_mutex.lock().await)
    } else {
        None
    };

    // Phase 1: run pure gateway logic under a brief write lock and drop the lock
    // BEFORE issuing any remote store I/O.
    let (response, effects, mut next_etags, mut fetched_pack) = {
        let mut state = service.inner.state.write().await;
        let (response, effects) = {
            let TerranedState { gateway, index, .. } = &mut *state;
            let adapter = WireAdapter {
                config: &service.inner.config,
                index,
                codec: HardenedZstdCodec::default(),
                nonce,
                now,
            };
            gateway_handle_mut(&adapter, gateway, now, &wire_req)
        };
        let next_etags = if effects.is_empty() {
            BTreeMap::new()
        } else {
            state.ref_etags.clone()
        };
        let fetched_pack = if effects.is_empty() {
            if let GatewayBody::Pack { domain, id, .. } = &response.body {
                state.packs.get(&(domain.clone(), *id)).cloned()
            } else {
                None
            }
        } else {
            None
        };
        (response, effects, next_etags, fetched_pack)
    };

    // Phase 2: persist accepted effects to TypedStore with NO `state` lock held.
    if !effects.is_empty() {
        match persist_effects(&service.inner.store, &effects, &mut next_etags).await {
            Ok(()) => {
                let mut state = service.inner.state.write().await;
                state.ref_etags = next_etags;
                apply_effects_to_state(&mut state, &effects);
                if effects.iter().any(|e| matches!(e, Effect::SwapRef { .. })) {
                    hydrate_stale_surfaces(&mut state, now);
                }
                service.inner.metrics.sync_public_gauges(&state);
                if let GatewayBody::Pack { domain, id, .. } = &response.body {
                    fetched_pack = state.packs.get(&(domain.clone(), *id)).cloned();
                }
            }
            Err(err) => {
                if err.ref_swapped || err.applied_count > 0 {
                    if err.ref_swapped {
                        tracing::warn!(
                            "gateway SwapRef succeeded but subsequent AppendLog failed; committing updated ref ETag and state"
                        );
                    }
                    let mut state = service.inner.state.write().await;
                    state.ref_etags = next_etags;
                    apply_effects_to_state(&mut state, &effects[..err.applied_count]);
                    if effects[..err.applied_count]
                        .iter()
                        .any(|e| matches!(e, Effect::SwapRef { .. }))
                    {
                        hydrate_stale_surfaces(&mut state, now);
                    }
                    service.inner.metrics.sync_public_gauges(&state);
                }
                if matches!(err.outcome, Outcome::Conflict(_)) {
                    let _ = service.refresh_from_store().await;
                }
                return empty_error_response(err.outcome, cache_control, now);
            }
        }
    }

    // Fail closed if presign was requested without configured SigV4 signing credentials.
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

    // Materialize response bytes (including pack byte-range headers and 416 on
    // out-of-bounds or unsupported open-ended/suffix/multi-range `Range` headers).
    let mut content_range: Option<String> = None;
    let mut accept_ranges = false;
    let (status_code, body_bytes, content_type, etag) = match &response.body {
        GatewayBody::Pack { range, .. } => {
            if let Some(pack_bytes) = fetched_pack {
                accept_ranges = true;
                let total = pack_bytes.len() as u64;
                if parsed_range == ParsedRangeHeader::Unsatisfiable {
                    content_range = Some(format!("bytes */{total}"));
                    (
                        StatusCode::RANGE_NOT_SATISFIABLE.as_u16(),
                        Vec::new(),
                        "application/octet-stream",
                        None,
                    )
                } else {
                    match range {
                        Some(r) => {
                            if r.offset >= total || r.length == 0 {
                                content_range = Some(format!("bytes */{total}"));
                                (
                                    StatusCode::RANGE_NOT_SATISFIABLE.as_u16(),
                                    Vec::new(),
                                    "application/octet-stream",
                                    None,
                                )
                            } else {
                                let start = usize::try_from(r.offset).unwrap_or(pack_bytes.len());
                                let len = usize::try_from(r.length).unwrap_or(0);
                                let end_excl = start.saturating_add(len).min(pack_bytes.len());
                                let end_incl = end_excl.saturating_sub(1);
                                content_range = Some(format!("bytes {start}-{end_incl}/{total}"));
                                (
                                    StatusCode::PARTIAL_CONTENT.as_u16(),
                                    pack_bytes[start..end_excl].to_vec(),
                                    "application/octet-stream",
                                    None,
                                )
                            }
                        }
                        None => (
                            response.outcome.status(),
                            pack_bytes,
                            "application/octet-stream",
                            None,
                        ),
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
                    absent_body,
                    "application/cbor",
                    None,
                )
            }
        }
        GatewayBody::Index(_) => {
            let encoded = response.encode_bytes().ok().flatten().unwrap_or_default();
            (
                response.outcome.status(),
                encoded,
                "application/octet-stream",
                None,
            )
        }
        GatewayBody::Record(record) => {
            let encoded = response.encode_bytes().ok().flatten().unwrap_or_default();
            let tag = String::from_utf8(format_etag(record.seq)).ok();
            (response.outcome.status(), encoded, "application/cbor", tag)
        }
        _ => {
            let encoded = response.encode_bytes().ok().flatten().unwrap_or_default();
            (response.outcome.status(), encoded, "application/cbor", None)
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
    if let Some(tag) = etag
        && let Ok(val) = HeaderValue::from_str(&tag)
    {
        builder = builder.header(header::ETAG, val);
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
        .body(Body::from(body_bytes))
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
}
