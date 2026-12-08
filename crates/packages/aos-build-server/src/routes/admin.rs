//! Build execution, build-closure streaming, and view garbage-collection REST handlers.

use std::convert::Infallible;
use std::sync::Arc;

use axum::{
    Json,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;

use crate::auth::AuthClaims;
use crate::ops::{self, GcOptions};

use super::{AppState, BoxedResponse, validate_view_name};

/// Query parameters of `POST /{view}/build`.
#[derive(Deserialize)]
pub(super) struct BuildQuery {
    /// Full store path of the `.drv` to realise.
    drv: String,
}

/// `POST /{view}/build?drv=...` — triggers a build and returns a
/// Server-Sent Events stream of its progress.
///
/// Requires a JWT authorized for the view with the `build` permission; the
/// `.drv` must already be in the store (`400` otherwise) and builds are
/// rejected with `503` while the server is draining.
///
/// Builds are deduplicated per derivation: concurrent requests for the
/// same `.drv` attach to the same underlying build. The response replays
/// buffered events first (honouring a `Last-Event-ID` header on
/// reconnection) and then streams live events until the terminal
/// `complete` or `error` event.
pub(super) async fn build_handler(
    Path(view): Path<String>,
    State(state): State<Arc<AppState>>,
    AuthClaims(claims): AuthClaims,
    headers: HeaderMap,
    Query(query): Query<BuildQuery>,
) -> Result<Response, BoxedResponse> {
    validate_view_name(&view)?;
    if state.views.get_view(&view).is_none() {
        return Err(BoxedResponse::from_response((
            StatusCode::NOT_FOUND,
            "unknown view",
        )));
    }

    if !claims.has_view(&view) {
        tracing::warn!(view = %view, sub = %claims.sub, "view not authorized for build");
        return Err(BoxedResponse::from_response((
            StatusCode::FORBIDDEN,
            "view not authorized",
        )));
    }

    if !claims.has_permission("build") {
        tracing::warn!(view = %view, sub = %claims.sub, "build permission required");
        return Err(BoxedResponse::from_response((
            StatusCode::FORBIDDEN,
            "build permission required",
        )));
    }

    let drv_path = &query.drv;
    ops::validate_build_derivations(&state, std::slice::from_ref(&query.drv))
        .map_err(|error| BoxedResponse::from(error.into_rest_response()))?;

    let last_event_id: Option<u64> = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok());

    let handle = state.build_mgr.get_or_start(&state, &view, drv_path);

    tracing::info!(view = %view, drv = %drv_path, "build stream started");

    let replay_from = last_event_id.map(|id| id + 1).unwrap_or(0);
    let replay_events = handle.log_buffer.events_from(replay_from);
    let rx = handle.tx.subscribe();

    let replay_stream = tokio_stream::iter(
        replay_events
            .into_iter()
            .map(|e| Ok::<_, Infallible>(e.to_sse())),
    );

    let highest_replayed = handle.log_buffer.all_events().last().map(|e| e.id);

    let live_stream = BroadcastStream::new(rx).filter_map(move |result| match result {
        Ok(event) => {
            if let Some(max_id) = highest_replayed
                && event.id <= max_id
            {
                return None;
            }
            Some(Ok::<_, Infallible>(event.to_sse()))
        }
        Err(_) => None,
    });

    let combined = replay_stream.chain(live_stream);
    let body = Body::from_stream(combined);

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
        .into_response())
}

/// JSON body of `POST /{view}/build-closure`.
#[derive(Deserialize)]
pub(super) struct BuildClosureRequest {
    /// Store paths of the `.drv`s to realise.
    drvs: Vec<String>,
}

/// `POST /{view}/build-closure` — builds multiple derivations and returns
/// a multiplexed SSE stream with events tagged by derivation.
///
/// Same auth and drain rules as the single-build endpoint; all listed
/// `.drv`s must exist up front and the list must be non-empty. Each event
/// frame uses event type `build-closure` whose JSON data carries the
/// originating `drv` plus the inner event. Per-derivation streams end at
/// their terminal event; the response stream ends once every build has
/// finished.
pub(super) async fn build_closure_handler(
    Path(view): Path<String>,
    State(state): State<Arc<AppState>>,
    AuthClaims(claims): AuthClaims,
    headers: HeaderMap,
    Json(body): Json<BuildClosureRequest>,
) -> Result<Response, BoxedResponse> {
    validate_view_name(&view)?;
    if state.views.get_view(&view).is_none() {
        return Err(BoxedResponse::from_response((
            StatusCode::NOT_FOUND,
            "unknown view",
        )));
    }

    if !claims.has_view(&view) {
        tracing::warn!(view = %view, sub = %claims.sub, "view not authorized for build-closure");
        return Err(BoxedResponse::from_response((
            StatusCode::FORBIDDEN,
            "view not authorized",
        )));
    }

    if !claims.has_permission("build") {
        tracing::warn!(view = %view, sub = %claims.sub, "build permission required for build-closure");
        return Err(BoxedResponse::from_response((
            StatusCode::FORBIDDEN,
            "build permission required",
        )));
    }

    ops::validate_build_derivations(&state, &body.drvs)
        .map_err(|error| BoxedResponse::from(error.into_rest_response()))?;

    tracing::info!(view = %view, count = body.drvs.len(), "build-closure started");

    let last_event_id: Option<u64> = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok());

    let handles: Vec<_> = body
        .drvs
        .iter()
        .map(|drv| {
            let handle = state.build_mgr.get_or_start(&state, &view, drv);
            (drv.clone(), handle)
        })
        .collect();

    let (merged_tx, merged_rx) = tokio::sync::mpsc::channel::<String>(4096);

    for (drv, handle) in handles {
        let tx = merged_tx.clone();
        let replay_from = last_event_id.map(|id| id + 1).unwrap_or(0);

        tokio::spawn(async move {
            for event in handle.log_buffer.events_from(replay_from) {
                let tagged = format_build_closure_sse_event(&drv, &event);
                if tx.send(tagged).await.is_err() {
                    return;
                }
            }

            let mut rx = handle.tx.subscribe();
            while let Ok(event) = rx.recv().await {
                let tagged = format_build_closure_sse_event(&drv, &event);
                if tx.send(tagged).await.is_err() {
                    return;
                }
                if matches!(
                    event.kind,
                    crate::build::BuildEventKind::Complete { .. }
                        | crate::build::BuildEventKind::Error { .. }
                ) {
                    return;
                }
            }
        });
    }
    drop(merged_tx);

    let stream = tokio_stream::wrappers::ReceiverStream::new(merged_rx).map(Ok::<_, Infallible>);
    let body = Body::from_stream(stream);

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
        .into_response())
}

/// Wraps a build event in the `build-closure` SSE envelope, tagging it
/// with the derivation it belongs to (the inner event's own SSE frame is
/// embedded under `"inner"`).
pub(super) fn format_build_closure_sse_event(
    drv: &str,
    event: &crate::build::BuildEvent,
) -> String {
    format!(
        "id: {}\nevent: {}\ndata: {}\n\n",
        event.id,
        "build-closure",
        serde_json::json!({"drv": drv, "inner": event.to_sse().trim()})
    )
}

/// JSON body of `POST /{view}/gc`.
#[derive(Deserialize)]
pub(super) struct GcRequest {
    /// Report what would be evicted without removing anything.
    #[serde(default)]
    dry_run: bool,
    /// Also run `nix-store --gc` to reclaim unrooted paths.
    #[serde(default)]
    collect: bool,
    /// Maximum budget in bytes; evict until under this size.
    max_size: Option<u64>,
}

/// `POST /{view}/gc` — triggers garbage collection for a view.
///
/// Requires a JWT authorized for the view with the `build` permission.
/// Runs up to three steps: TTL expiry of roots whose `expires_at` has
/// passed (always, even under `dry_run`), budget-based eviction when
/// `max_size` is given, and a store-wide `nix-store --gc` when `collect`
/// is set and `dry_run` is not. Responds with a JSON summary: counts of
/// expired and evicted roots, the scored eviction candidates, and (when
/// the store GC ran) the freed byte count.
pub(super) async fn gc_handler(
    Path(view): Path<String>,
    State(state): State<Arc<AppState>>,
    AuthClaims(claims): AuthClaims,
    Json(body): Json<GcRequest>,
) -> Result<Response, BoxedResponse> {
    validate_view_name(&view)?;
    if state.views.get_view(&view).is_none() {
        return Err(BoxedResponse::from_response((
            StatusCode::NOT_FOUND,
            "unknown view",
        )));
    }

    if !claims.has_view(&view) {
        tracing::warn!(view = %view, sub = %claims.sub, "view not authorized for gc");
        return Err(BoxedResponse::from_response((
            StatusCode::FORBIDDEN,
            "view not authorized",
        )));
    }

    if !claims.has_permission("build") {
        tracing::warn!(view = %view, sub = %claims.sub, "build permission required for gc");
        return Err(BoxedResponse::from_response((
            StatusCode::FORBIDDEN,
            "build permission required",
        )));
    }

    tracing::info!(view = %view, dry_run = body.dry_run, collect = body.collect, "GC triggered");

    let summary = ops::run_view_gc(
        &state,
        &view,
        GcOptions {
            dry_run: body.dry_run,
            collect: body.collect,
            max_size: body.max_size,
        },
    )
    .await
    .map_err(|error| BoxedResponse::from(error.into_rest_response()))?;

    let evicted: Vec<serde_json::Value> = summary
        .candidates
        .iter()
        .map(|c| {
            serde_json::json!({
                "hash": c.hash,
                "store_path": c.store_path,
                "unique_size": c.unique_size,
                "age_days": c.age_days,
                "score": c.score,
            })
        })
        .collect();
    let collected = summary
        .collected_bytes
        .map(|freed_bytes| serde_json::json!({ "freed_bytes": freed_bytes }));

    Ok(Json(serde_json::json!({
        "expired": summary.expired,
        "evicted": evicted.len(),
        "eviction_candidates": evicted,
        "dry_run": summary.dry_run,
        "collected": collected,
    }))
    .into_response())
}
