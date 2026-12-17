//! Raw-URI Axum HTTP router, operational endpoints (`/healthz`, `/metrics`),
//! strict HTTP `Range` and `Terrane-Selector` parsing, authenticated
//! `ns = "access"` LRU touch emission, and gateway/surface request dispatch
//! for `terraned`.

use std::collections::BTreeMap;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, OriginalUri, Request as AxumRequest, State};
use axum::http::{HeaderMap, HeaderValue, Method as HttpMethod, Response, StatusCode, header};
use http_body_util::{BodyExt as _, Limited};
use terrane_authz::{
    Proof, SELECTOR_HEADER, Verb, parse_authorization_header_within_limits,
    parse_selector_header_bytes,
};
use terrane_catalog::{ACCESS_NAMESPACE, AccessTouch, Selector};
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::object_id;
use terrane_format::domain::Domain;
use terrane_pack::HardenedZstdCodec;
use terrane_store::backend::ObjectStore as _;
use terrane_store::http_date::format_http_date;
use terrane_wire::edge::{PRIVATE_CACHE_CONTROL, cache_control_header};
use terrane_wire::errors::Outcome;
use terrane_wire::gateway::{
    Effect, GatewayBody, GatewayRequest, GatewayResponse, authenticate_read,
    handle_with_external_replay, serve_read,
};
use terrane_wire::route::{ByteRange, Method, Route, cut_target};
use tokio::sync::{mpsc, oneshot};

use crate::surfaces::{
    SurfaceAuthContext, SurfaceDispatch, SurfaceId, SurfaceWriter, is_potentially_mutating,
    persistence_failure_response, preverify_surface_auth, route_to_surface,
};

use super::persist::{
    MAX_SURFACE_WAL_RETRIES, apply_effects_to_state, build_access_touch_effect,
    build_surface_wal_effects, persist_effects,
};
use super::reapi_unix::{LocalUnixReapiPeer, SANDBOX_UID_BASE_MIN};
use super::state::{
    DirtySurfaces, WireAdapter, hydrate_all_surfaces, hydrate_dirty_surfaces,
    hydrate_reapi_domain_from_parts,
};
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

/// Parses at most one `Terrane-Selector` header into raw canonical CBOR bytes.
///
/// Returns `Ok(Vec::new())` when absent, `Ok(bytes)` when valid, or `Err(())`
/// when repeated or malformed (bad base64url, padding, or size limit exceeded).
fn parse_selector_header(headers: &HeaderMap) -> Result<Vec<u8>, ()> {
    let mut values = headers.get_all(SELECTOR_HEADER).iter();
    let Some(first) = values.next() else {
        return Ok(Vec::new());
    };
    if values.next().is_some() {
        return Err(());
    }
    let bytes = parse_selector_header_bytes(first.as_bytes()).map_err(|_| ())?;
    Selector::decode(&bytes).map_err(|_| ())?;
    Ok(bytes)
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

/// Pre-warms `pack_cache` from the backing object store (with no state lock
/// held) if a lazily-hydrated non-default REAPI domain has shelves in
/// `gateway.store` whose pack payloads were evicted from the bounded LRU cache.
///
/// Cryptographically pre-verifies caller credentials against the target domain
/// before touching `pack_cache` or issuing any backing-store reads so
/// unauthenticated or unauthorized callers never trigger an S3/timing oracle.
#[allow(clippy::too_many_arguments)]
async fn ensure_reapi_domain_packs_cached(
    service: &TerranedService,
    method: &HttpMethod,
    raw_target: &str,
    raw_path: &str,
    headers: &HeaderMap,
    body: &[u8],
    now: u64,
    unix_preverified_domain: Option<&Domain>,
) {
    let missing_packs: Vec<(Domain, Digest, String)> = {
        let state = service.inner.state.read().await;
        let Some((Some(domain_key), target_domain)) =
            state.surfaces.peek_reapi_target_domain(raw_path, body)
        else {
            return;
        };
        let effective_policy = state.surfaces.effective_reapi_policy(&target_domain);
        let verb = if is_potentially_mutating(SurfaceId::Reapi, method, raw_path) {
            Verb::Commit
        } else {
            Verb::Read
        };
        let authorized = if unix_preverified_domain.is_some_and(|d| d == &target_domain) {
            effective_policy.enabled && (verb != Verb::Commit || effective_policy.writable)
        } else if verb == Verb::Read
            && effective_policy.public_read
            && effective_policy.domain == Domain::Public
            && !headers.contains_key(header::AUTHORIZATION)
        {
            effective_policy.enabled
        } else {
            let active_recalls = state.active_recalls_for(&target_domain, &service.inner.config);
            let replay = service
                .inner
                .replay
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            preverify_surface_auth(
                SurfaceId::Reapi,
                &effective_policy,
                verb,
                method,
                raw_target,
                headers,
                body,
                &service.inner.config.issuers,
                &replay,
                &active_recalls,
                now,
            )
        };
        if !authorized {
            return;
        }
        if state.hydrated_reapi_domains.contains(&domain_key)
            || state.gateway.store.get_shelf(&target_domain).is_none()
        {
            return;
        }
        let pack_cache = service
            .inner
            .pack_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let search_domains: [&Domain; 2] = [&target_domain, &Domain::Public];
        let domain_count = if target_domain == Domain::Public {
            1
        } else {
            2
        };
        let mut missing = Vec::new();
        for &dom in &search_domains[..domain_count] {
            let Some(shelf) = state.gateway.store.get_shelf(dom) else {
                continue;
            };
            for ((pack_id, _), _) in &shelf.packs {
                let key = (dom.clone(), *pack_id);
                if pack_cache.peek(&key).is_none()
                    && let Some((store_key, _)) = state.any_pack_location(dom, pack_id)
                {
                    missing.push((dom.clone(), *pack_id, store_key));
                }
            }
            for ((_, pack_id, _), _) in &shelf.wal_packs {
                let key = (dom.clone(), *pack_id);
                if pack_cache.peek(&key).is_none()
                    && let Some((store_key, _)) = state.any_pack_location(dom, pack_id)
                {
                    missing.push((dom.clone(), *pack_id, store_key));
                }
            }
        }
        missing
    };

    for (dom, pack_id, store_key) in missing_packs {
        if let Ok(Some(fetched)) = service.inner.store.backend().get(&store_key).await
            && object_id(Kind::Pack, &fetched.value) == pack_id
        {
            let mut pack_cache = service
                .inner
                .pack_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            pack_cache.insert((dom, pack_id), fetched.value);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_surface_with_state(
    service: &TerranedService,
    state: &mut TerranedState,
    surface_hint: SurfaceId,
    method: &HttpMethod,
    raw_target: &str,
    raw_path: &str,
    raw_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    now: u64,
    nonce: [u8; 16],
    preverified_writer: Option<SurfaceWriter>,
    preverified_domain: Option<Domain>,
) -> Option<SurfaceDispatch> {
    let recall_domain = if surface_hint == SurfaceId::Reapi && raw_path != "/reapi/v2/capabilities"
    {
        state
            .surfaces
            .peek_reapi_target_domain(raw_path, body)
            .map(|(_, d)| d)
            .unwrap_or_else(|| state.surfaces.policy(surface_hint).domain.clone())
    } else {
        state.surfaces.policy(surface_hint).domain.clone()
    };
    let active_recalls = state.active_recalls_for(&recall_domain, &service.inner.config);
    let reapi_policy = state.surfaces.reapi_policy.clone();

    let mut replay = service
        .inner
        .replay
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let TerranedState {
        surfaces,
        gateway,
        global_recalls,
        verified_wal_cache,
        hydrated_reapi_domains,
        ..
    } = state;
    let mut auth = SurfaceAuthContext {
        issuers: &service.inner.config.issuers,
        replay: &mut replay,
        active_recalls: &active_recalls,
        now,
        nonce,
        preverified_writer,
        preverified_domain,
    };
    let mut reapi_loader = |target_domain: &Domain, domain_key: &str| {
        let pack_cache = service
            .inner
            .pack_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        hydrate_reapi_domain_from_parts(
            &gateway.store,
            global_recalls,
            verified_wal_cache,
            hydrated_reapi_domains,
            &reapi_policy,
            &pack_cache,
            &service.inner.config,
            target_domain,
            domain_key,
            now,
        )
    };
    surfaces.try_handle_detailed_with_reapi_loader(
        method,
        raw_target,
        raw_path,
        raw_query,
        headers,
        body,
        &mut auth,
        &mut reapi_loader,
    )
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
    local_unix_peer: Option<LocalUnixReapiPeer>,
) -> Response<Body> {
    let maybe_surface = if raw_path == "/reapi/v2/capabilities" {
        Some(SurfaceId::Reapi)
    } else {
        route_to_surface(raw_path)
    };
    let Some(surface_hint) = maybe_surface else {
        return empty_error_response(Outcome::Absent, None, now);
    };

    let (default_surface_domain, surface_fallback_cc) = {
        let state = service.inner.state.read().await;
        let default_dom = state.surfaces.policy(surface_hint).domain.clone();
        let target_dom = if surface_hint == SurfaceId::Reapi && raw_path != "/reapi/v2/capabilities"
        {
            state
                .surfaces
                .peek_reapi_target_domain(raw_path, body)
                .map(|(_, d)| d)
                .unwrap_or_else(|| default_dom.clone())
        } else {
            default_dom.clone()
        };
        let cc = if matches!(target_dom, Domain::Private(_)) {
            Some(PRIVATE_CACHE_CONTROL)
        } else {
            None
        };
        (default_dom, cc)
    };

    let (unix_preverified_writer, unix_preverified_domain) = if surface_hint == SurfaceId::Reapi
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
            }),
            Some(default_surface_domain),
        )
    } else {
        (None, None)
    };

    if surface_hint == SurfaceId::Reapi
        && raw_path != "/reapi/v2/capabilities"
        && (unix_preverified_writer.is_some() || headers.contains_key(header::AUTHORIZATION))
    {
        ensure_reapi_domain_packs_cached(
            service,
            method,
            raw_target,
            raw_path,
            headers,
            body,
            now,
            unix_preverified_domain.as_ref(),
        )
        .await;
    }

    let needs_persist_lock =
        service.inner.config.writable && is_potentially_mutating(surface_hint, method, raw_path);

    if !needs_persist_lock {
        let Ok(nonce) = service.inner.nonces.next_nonce() else {
            return empty_error_response(Outcome::Unavailable(5), surface_fallback_cc, now);
        };
        let mut state = service.inner.state.write().await;
        let dispatch = dispatch_surface_with_state(
            service,
            &mut state,
            surface_hint,
            method,
            raw_target,
            raw_path,
            raw_query,
            headers,
            body,
            now,
            nonce,
            unix_preverified_writer,
            unix_preverified_domain,
        );
        let Some(dispatch) = dispatch else {
            return empty_error_response(Outcome::Absent, surface_fallback_cc, now);
        };
        service.inner.metrics.inc_surface_request(dispatch.surface);
        return dispatch.response;
    }

    let _persist_guard = service.inner.persist_mutex.lock().await;
    let catalog_id = service.inner.config.catalog_id();
    let mut preverified_writer: Option<SurfaceWriter> = unix_preverified_writer;
    let mut preverified_domain: Option<Domain> = unix_preverified_domain;
    let mut uploaded_delta_packs: Vec<(Digest, Vec<u8>)> = Vec::new();

    for attempt in 0..MAX_SURFACE_WAL_RETRIES {
        let Ok(nonce) = service.inner.nonces.next_nonce() else {
            return empty_error_response(Outcome::Unavailable(5), surface_fallback_cc, now);
        };

        let prepared = {
            let mut state = service.inner.state.write().await;
            let dispatch = dispatch_surface_with_state(
                service,
                &mut state,
                surface_hint,
                method,
                raw_target,
                raw_path,
                raw_query,
                headers,
                body,
                now,
                nonce,
                preverified_writer.clone(),
                preverified_domain.clone(),
            );
            let Some(dispatch) = dispatch else {
                return empty_error_response(Outcome::Absent, surface_fallback_cc, now);
            };
            if attempt == 0 {
                service.inner.metrics.inc_surface_request(dispatch.surface);
            }
            if !dispatch.state_changed {
                return dispatch.response;
            }
            let surface_domain = dispatch
                .target_domain
                .clone()
                .unwrap_or_else(|| state.surfaces.policy(dispatch.surface).domain.clone());
            if preverified_writer.is_none() && dispatch.writer.is_some() {
                preverified_writer = dispatch.writer.clone();
                preverified_domain = Some(surface_domain.clone());
            }
            let Some(ref rollback) = dispatch.rollback else {
                return persistence_failure_response(dispatch.surface, &surface_domain);
            };
            let built = build_surface_wal_effects(
                &state,
                &catalog_id,
                dispatch.surface,
                &surface_domain,
                rollback,
                &uploaded_delta_packs,
                now,
                service.inner.nonces.as_ref(),
            );
            let Ok(effects) = built else {
                if let Some(rb) = dispatch.rollback {
                    state.surfaces.rollback_surface(dispatch.surface, rb);
                }
                return persistence_failure_response(dispatch.surface, &surface_domain);
            };
            let start_refresh_epoch = state.store_refresh_epoch;
            (dispatch, surface_domain, effects, start_refresh_epoch)
        };

        let (dispatch, surface_domain, effects, start_refresh_epoch) = prepared;

        if effects.is_empty() {
            return dispatch.response;
        }

        // Perform remote object-store I/O with NO `state` lock held!
        match persist_effects(&service.inner.store, &effects).await {
            Ok(()) => {
                let mut state = service.inner.state.write().await;
                let mut pack_cache = service
                    .inner
                    .pack_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                apply_effects_to_state(&mut state, &mut pack_cache, now, &effects);
                if dispatch.surface == SurfaceId::Reapi
                    && let Some(domain_key) = dispatch
                        .rollback
                        .as_ref()
                        .and_then(|rb| rb.reapi_domain_key.as_ref())
                {
                    state.hydrated_reapi_domains.insert(domain_key.clone());
                }
                if state.store_refresh_epoch != start_refresh_epoch {
                    hydrate_all_surfaces(&mut state, &pack_cache, &service.inner.config, now);
                }
                service.inner.metrics.sync_public_gauges(&state);
                return dispatch.response;
            }
            Err(err) => {
                for applied in &effects[..err.applied_count] {
                    if let Effect::PutWalPack { pack, nonce, .. } = applied {
                        let pair = (*pack, nonce.to_vec());
                        if !uploaded_delta_packs.contains(&pair) {
                            uploaded_delta_packs.push(pair);
                        }
                    }
                }
                {
                    let mut state = service.inner.state.write().await;
                    if err.applied_count > 0 {
                        let mut pack_cache = service
                            .inner
                            .pack_cache
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        apply_effects_to_state(
                            &mut state,
                            &mut pack_cache,
                            now,
                            &effects[..err.applied_count],
                        );
                    }
                    if let Some(rb) = dispatch.rollback {
                        if state.store_refresh_epoch != start_refresh_epoch {
                            state
                                .surfaces
                                .restore_consumed_uploads(dispatch.surface, rb);
                            let pack_cache = service
                                .inner
                                .pack_cache
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            hydrate_all_surfaces(
                                &mut state,
                                &pack_cache,
                                &service.inner.config,
                                now,
                            );
                        } else {
                            state.surfaces.rollback_surface(dispatch.surface, rb);
                        }
                    }
                    service.inner.metrics.sync_public_gauges(&state);
                }
                if err.outcome == Outcome::Conflict {
                    let _ = service.refresh_from_store().await;
                    if attempt + 1 < MAX_SURFACE_WAL_RETRIES {
                        continue;
                    }
                }
                return persistence_failure_response(dispatch.surface, &surface_domain);
            }
        }
    }

    empty_error_response(Outcome::Unavailable(5), surface_fallback_cc, now)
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
    let catalog_id = service.inner.config.catalog_id();
    for attempt in 0..2 {
        let _persist_guard = service.inner.persist_mutex.lock().await;
        let effect_opt = {
            let state = service.inner.state.read().await;
            build_access_touch_effect(&state, &catalog_id, domain, bundle, touches, now)
        };
        let Ok(Some(effect)) = effect_opt else {
            return;
        };
        let effects = [effect];
        match persist_effects(&service.inner.store, &effects).await {
            Ok(()) => {
                let mut state = service.inner.state.write().await;
                let mut pack_cache = service
                    .inner
                    .pack_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                apply_effects_to_state(&mut state, &mut pack_cache, now, &effects);
                service.inner.metrics.sync_public_gauges(&state);
                return;
            }
            Err(err) if err.outcome == Outcome::Conflict && attempt == 0 => {
                drop(_persist_guard);
                let _ = service.refresh_from_store().await;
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

async fn flush_access_touches(service: &TerranedService) {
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
    if let Some(tx) = ensure_touch_worker(service) {
        let _ = tx.try_send(AccessTouchCommand::Record {
            domain: domain.clone(),
            touches,
            now,
        });
    }
}

async fn handle_raw_http(
    State(service): State<TerranedService>,
    OriginalUri(uri): OriginalUri,
    request: AxumRequest,
) -> Response<Body> {
    let now = service.inner.clock.realtime_secs();
    let method = request.method().clone();
    let headers = request.headers().clone();
    let local_unix_peer = request.extensions().get::<LocalUnixReapiPeer>().copied();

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

    let is_v1_path = raw_path.starts_with("/v1/") || raw_path == "/v1";
    let is_private_path =
        raw_path_bytes == b"/v1/private" || raw_path_bytes.starts_with(b"/v1/private/");
    let fallback_cc = if is_private_path {
        Some(PRIVATE_CACHE_CONTROL)
    } else {
        None
    };

    // Reject unauthenticated GETs on `/v1/` (other than unauthenticated
    // `GET /v1/store`) before reading any request body so malformed or
    // missing credentials cannot probe body-size handling.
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
            return empty_error_response(Outcome::Absent, fallback_cc, now);
        }
    }

    // Enforce `max_pack` inside the handler so oversized `/v1/private/*` and
    // private-surface requests always receive a CBOR 413 with
    // `Cache-Control: private, no-store`.
    let limited = Limited::new(request.into_body(), service.inner.config.max_pack);
    let body = match limited.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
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
    };

    // Dispatch non-/v1 routes to mounted protocol surfaces first.
    if !is_v1_path {
        return handle_surface_request(
            &service,
            &method,
            &raw_target,
            raw_path,
            raw_query,
            &headers,
            &body,
            now,
            local_unix_peer,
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

    // Only catalog read routes accept `Terrane-Selector`; validate it strictly
    // after authentication and before key lookup / replay recording so
    // unauthenticated callers never see 400 and authenticated callers never
    // observe a 404-vs-400 existence oracle or burn a nonce on malformed input.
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
        body: body.to_vec(),
        selector_bytes,
    };

    let Ok(nonce) = service.inner.nonces.next_nonce() else {
        return empty_error_response(Outcome::Unavailable(5), cache_control, now);
    };

    let is_access_read = matches!(
        &parsed_route,
        Some(Route::CatalogGet { ns, .. } | Route::CatalogScan { ns, .. })
            if ns.as_slice() == ACCESS_NAMESPACE
    );

    let is_mutating_route = matches!(
        parsed_route,
        Some(
            Route::PackPut(_, _)
                | Route::WalAppend(_, _)
                | Route::WalPackPut(_, _, _)
                | Route::Endorse(_)
                | Route::Recall(_)
                | Route::GlobalRecall
        )
    );
    let _persist_guard = if is_mutating_route {
        Some(service.inner.persist_mutex.lock().await)
    } else {
        None
    };

    let catalog_id = service.inner.config.catalog_id();

    // Phase 1: run pure gateway logic under a shared `state.read().await` lock
    // (dropping the lock BEFORE issuing any remote store I/O!).
    let (response, effects, mut pack_location) = if is_mutating_route {
        let state = service.inner.state.read().await;
        let mut replay = service
            .inner
            .replay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let adapter = WireAdapter {
            config: &service.inner.config,
            catalog_id: &catalog_id,
            global_recalls: &state.global_recalls,
            index: &state.index,
            codec: HardenedZstdCodec::default(),
            nonce,
            now,
        };
        let (response, effects) = handle_with_external_replay(
            &adapter,
            &state.gateway.store,
            state.gateway.backing.as_ref(),
            &mut replay,
            now,
            &wire_req,
        );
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
                let replay_ok = match wire_req.proof.as_ref() {
                    Some(proof) => {
                        let replay = service
                            .inner
                            .replay
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        replay.accepts(now, proof.timestamp, &proof.nonce)
                    }
                    None => false,
                };
                if !replay_ok {
                    (GatewayResponse::absent(), Vec::new(), None)
                } else {
                    let auth_result = {
                        let state = service.inner.state.read().await;
                        let adapter = WireAdapter {
                            config: &service.inner.config,
                            catalog_id: &catalog_id,
                            global_recalls: &state.global_recalls,
                            index: &state.index,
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
                        None => (GatewayResponse::absent(), Vec::new(), None),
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
                                flush_access_touches(&service).await;
                            }
                            let (response, loc) = {
                                let state = service.inner.state.read().await;
                                let adapter = WireAdapter {
                                    config: &service.inner.config,
                                    catalog_id: &catalog_id,
                                    global_recalls: &state.global_recalls,
                                    index: &state.index,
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
                            let accepted = {
                                let mut replay = service
                                    .inner
                                    .replay
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if replay.accepts(now, proof.timestamp, &proof.nonce) {
                                    let _ = replay.record(now, proof.timestamp, proof.nonce);
                                    true
                                } else {
                                    false
                                }
                            };
                            if accepted {
                                (response, Vec::new(), loc)
                            } else {
                                (GatewayResponse::absent(), Vec::new(), None)
                            }
                        }
                    }
                }
            }
        }
    };

    // Phase 2: persist accepted immutable effects to TypedStore with NO `state` lock held.
    if !effects.is_empty() {
        match persist_effects(&service.inner.store, &effects).await {
            Ok(()) => {
                let mut state = service.inner.state.write().await;
                let mut pack_cache = service
                    .inner
                    .pack_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                apply_effects_to_state(&mut state, &mut pack_cache, now, &effects);
                let mut dirty = DirtySurfaces::default();
                for effect in &effects {
                    match effect {
                        Effect::PutWal {
                            domain, segment, ..
                        } => {
                            for entry in &segment.entries {
                                dirty.namespaces.insert((domain.clone(), entry.ns.clone()));
                            }
                        }
                        Effect::PutEndorsement { domain, .. }
                        | Effect::PutRecall { domain, .. } => {
                            dirty.domains_all.insert(domain.clone());
                        }
                        Effect::PutGlobalRecall { .. } => {
                            dirty.all = true;
                        }
                        _ => {}
                    }
                }
                if !dirty.is_empty() {
                    hydrate_dirty_surfaces(
                        &mut state,
                        &pack_cache,
                        &service.inner.config,
                        now,
                        &dirty,
                    );
                }
                service.inner.metrics.sync_public_gauges(&state);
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
                    apply_effects_to_state(
                        &mut state,
                        &mut pack_cache,
                        now,
                        &effects[..err.applied_count],
                    );
                    service.inner.metrics.sync_public_gauges(&state);
                }
                if err.outcome == Outcome::Conflict {
                    let _ = service.refresh_from_store().await;
                }
                return empty_error_response(err.outcome, cache_control, now);
            }
        }
    }

    // Queue authenticated `ns = "access"` LRU touch entries asynchronously off
    // the synchronous HTTP read critical path.
    if response.outcome == Outcome::Ok {
        enqueue_access_touches_if_configured(&service, parsed_route.as_ref(), &response.body, now);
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
    // out-of-bounds or unsupported open-ended/suffix/multi-range `Range` headers),
    // serving pack payloads from the bounded LRU cache or `ObjectStore::get_range`.
    let mut content_range: Option<String> = None;
    let mut accept_ranges = false;
    let (status_code, body_bytes, content_type): (u16, Bytes, &'static str) = match &response.body {
        GatewayBody::Pack { domain, id, range } => {
            if let Some((store_key, total)) = pack_location {
                accept_ranges = true;
                if parsed_range == ParsedRangeHeader::Unsatisfiable {
                    content_range = Some(format!("bytes */{total}"));
                    (
                        StatusCode::RANGE_NOT_SATISFIABLE.as_u16(),
                        Bytes::new(),
                        "application/octet-stream",
                    )
                } else {
                    match range {
                        Some(r) => {
                            if r.offset >= total || r.length == 0 {
                                content_range = Some(format!("bytes */{total}"));
                                (
                                    StatusCode::RANGE_NOT_SATISFIABLE.as_u16(),
                                    Bytes::new(),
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
                                let slice_opt = if let Some(pack_bytes) = cached {
                                    let start =
                                        usize::try_from(r.offset).unwrap_or(pack_bytes.len());
                                    let len = usize::try_from(clamped_len).unwrap_or(0);
                                    let end_excl = start.saturating_add(len).min(pack_bytes.len());
                                    Some(pack_bytes.slice(start..end_excl))
                                } else {
                                    service
                                        .inner
                                        .store
                                        .backend()
                                        .get_range(&store_key, r.offset, clamped_len)
                                        .await
                                        .ok()
                                        .flatten()
                                };
                                if let Some(slice) = slice_opt {
                                    content_range =
                                        Some(format!("bytes {}-{end_incl}/{total}", r.offset));
                                    (
                                        StatusCode::PARTIAL_CONTENT.as_u16(),
                                        slice,
                                        "application/octet-stream",
                                    )
                                } else {
                                    let absent_body = Outcome::Absent
                                        .encode_body()
                                        .ok()
                                        .flatten()
                                        .unwrap_or_default();
                                    (
                                        Outcome::Absent.status(),
                                        Bytes::from(absent_body),
                                        "application/cbor",
                                    )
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
                            let full_opt = if let Some(pack_bytes) = cached {
                                Some(pack_bytes)
                            } else if let Ok(Some(fetched)) =
                                service.inner.store.backend().get(&store_key).await
                            {
                                let mut cache = service
                                    .inner
                                    .pack_cache
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                cache.insert((domain.clone(), *id), fetched.value.clone());
                                Some(fetched.value)
                            } else {
                                None
                            };
                            if let Some(pack_bytes) = full_opt {
                                (
                                    response.outcome.status(),
                                    pack_bytes,
                                    "application/octet-stream",
                                )
                            } else {
                                let absent_body = Outcome::Absent
                                    .encode_body()
                                    .ok()
                                    .flatten()
                                    .unwrap_or_default();
                                (
                                    Outcome::Absent.status(),
                                    Bytes::from(absent_body),
                                    "application/cbor",
                                )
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
                    Bytes::from(absent_body),
                    "application/cbor",
                )
            }
        }
        GatewayBody::Index(_) => {
            let encoded = response.encode_bytes().ok().flatten().unwrap_or_default();
            (
                response.outcome.status(),
                Bytes::from(encoded),
                "application/octet-stream",
            )
        }
        _ => {
            let encoded = response.encode_bytes().ok().flatten().unwrap_or_default();
            (
                response.outcome.status(),
                Bytes::from(encoded),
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

    #[tokio::test]
    async fn unix_reapi_peercred_is_scoped_to_default_domain_and_denied_on_private_tenants() {
        use std::sync::Arc;

        use axum::http::Request;
        use ed25519_dalek::SigningKey;
        use terrane_authz::{Grant, Pattern, RootBlock, TokenBundle, issue_token_ed25519};
        use terrane_config::{Exposure, ReaderMode, SurfaceKind, WriterMode};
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

        // Seed a pack in the backing store + shelf for `private/tenant-secret`
        // while keeping `pack_cache` empty and `hydrated_reapi_domains` empty,
        // so we can ALSO verify no pre-auth S3/store pack-cache warmup happens!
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

        // 1. Local host-UID Unix peer (no Authorization header) succeeds on the
        //    configured default `public` domain.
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
}
