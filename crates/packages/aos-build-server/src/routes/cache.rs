//! Binary-cache read and missing-path query REST handlers.

use std::sync::Arc;

use axum::{
    Json,
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_stream::StreamExt;

use aos_nar::info as core_narinfo;

use crate::auth::{AuthClaims, AuthResult};
use crate::compress;
use crate::ops;

use super::{
    AppState, BoxedResponse, NarMaterializationError, parse_store_hash, require_rest_read_access,
    try_nar_materialization_permit, validate_view_name,
};

/// `GET /{view}/nix-cache-info` — Nix binary cache metadata.
///
/// Anonymous when the view has `anonymous_read = true`, otherwise requires
/// a valid JWT. Returns the standard `StoreDir`/`WantMassQuery`/`Priority`
/// fields plus a `Capabilities:` line advertising AOS extensions
/// (`pack-upload query-missing sse-logs zstd xz content-range`).
pub(super) async fn cache_info_handler(
    Path(view): Path<String>,
    State(state): State<Arc<AppState>>,
    auth: AuthResult,
) -> Result<Response, BoxedResponse> {
    validate_view_name(&view)?;
    let Some(view_config) = state.views.get_view(&view) else {
        return Err(BoxedResponse::from_response((
            StatusCode::NOT_FOUND,
            "unknown view",
        )));
    };

    if let Err(response) = require_rest_read_access(&auth, &view, view_config.anonymous_read) {
        tracing::warn!(view = %view, "cache-info read access denied");
        return Err(response);
    }

    let body = ops::nix_cache_info_text(&state.store_dir);

    Ok((StatusCode::OK, [(header::CONTENT_TYPE, "text/plain")], body).into_response())
}

/// `GET /{view}/{hash}.narinfo` — metadata for one store path.
///
/// Anonymous when the view allows it, otherwise requires a valid JWT. The
/// hash must be visible in the view (have a GC root); a path that exists
/// in the store but not in the view yields `404`, so views never leak each
/// other's contents. Serving the narinfo also bumps the path's access
/// metadata (best-effort) for eviction scoring.
pub(super) async fn narinfo_handler(
    Path((view, hash_narinfo)): Path<(String, String)>,
    State(state): State<Arc<AppState>>,
    auth: AuthResult,
) -> Result<Response, BoxedResponse> {
    validate_view_name(&view)?;
    let Some(view_config) = state.views.get_view(&view) else {
        return Err(BoxedResponse::from_response((
            StatusCode::NOT_FOUND,
            "unknown view",
        )));
    };

    if let Err(response) = require_rest_read_access(&auth, &view, view_config.anonymous_read) {
        tracing::warn!(view = %view, hash = %hash_narinfo, "narinfo read access denied");
        return Err(response);
    }

    let Some(hash) = hash_narinfo.strip_suffix(".narinfo") else {
        return Err(BoxedResponse::from_response((
            StatusCode::BAD_REQUEST,
            "expected .narinfo suffix",
        )));
    };
    let hash = parse_store_hash(hash)?;

    let info = ops::build_visible_narinfo(&state, &view, &hash)
        .await
        .map_err(|error| BoxedResponse::from(error.into_rest_response()))?;
    let body = core_narinfo::format(&info);

    tracing::info!(view = %view, hash = %hash, "narinfo served");

    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/x-nix-narinfo")],
        body,
    )
        .into_response())
}

/// `GET /{view}/nar/{filename}` — download a NAR archive.
///
/// Anonymous when the view allows it, otherwise requires a valid JWT. The
/// filename's extension selects the compression (`.nar`, `.nar.zst`,
/// `.nar.xz`) and its leading hash segment must be visible in the view.
/// Full downloads are streamed without buffering. Range requests are
/// materialized into a bounded unlinked file on a blocking worker, then only
/// the requested slice is streamed to the client.
pub(super) async fn nar_handler(
    Path((view, filename)): Path<(String, String)>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    auth: AuthResult,
) -> Result<Response, BoxedResponse> {
    validate_view_name(&view)?;
    let Some(view_config) = state.views.get_view(&view) else {
        return Err(BoxedResponse::from_response((
            StatusCode::NOT_FOUND,
            "unknown view",
        )));
    };

    if let Err(response) = require_rest_read_access(&auth, &view, view_config.anonymous_read) {
        tracing::warn!(view = %view, filename = %filename, "NAR read access denied");
        return Err(response);
    }

    let (store_hash, compression) =
        ops::parse_nar_download_filename(&filename, state.config.compression.level)
            .map_err(|error| BoxedResponse::from(error.into_rest_response()))?;

    let store_path = ops::resolve_visible_store_path(&state, &view, &store_hash)
        .map_err(|error| BoxedResponse::from(error.into_rest_response()))?;

    if let Some(range) = headers.get(header::RANGE) {
        return Ok(
            serve_nar_range(&state, &view, &store_hash, &store_path, compression, range).await,
        );
    }

    match compress::nar_stream(&store_path, compression).await {
        Ok(body) => {
            tracing::info!(view = %view, hash = %store_hash, compression = %compression.narinfo_name(), "NAR streamed");
            Ok((
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, compression.content_type()),
                    (header::ACCEPT_RANGES, "bytes"),
                ],
                body,
            )
                .into_response())
        }
        Err(e) => {
            tracing::error!(view = %view, hash = %store_hash, error = %e, "NAR streaming failed");
            Err(BoxedResponse::from_response((
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("streaming NAR: {e}"),
            )))
        }
    }
}

async fn serve_nar_range(
    state: &Arc<AppState>,
    view: &str,
    store_hash: &aos_nix::StoreHash,
    store_path: &str,
    compression: compress::Compression,
    range: &HeaderValue,
) -> Response {
    let Some(range) = range
        .to_str()
        .ok()
        .and_then(|value| ByteRangeSpec::parse(value).ok())
    else {
        return invalid_range_response(None);
    };
    let permit = match try_nar_materialization_permit(&state.nar_materialization_admission) {
        Ok(permit) => permit,
        Err(NarMaterializationError::Busy) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, "1")],
                "NAR materialization capacity is busy",
            )
                .into_response();
        }
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "streaming NAR failed").into_response();
        }
    };
    let maximum_bytes = state.config.compression.max_materialized_bytes;
    let materialized_path = store_path.to_string();
    let temporary_directory = state.views.root().to_path_buf();
    let materialized = tokio::task::spawn_blocking(move || {
        let result = compress::materialize_nar(
            &materialized_path,
            compression,
            maximum_bytes,
            &temporary_directory,
        );
        (permit, result)
    })
    .await;
    let (permit, file, total) = match materialized {
        Ok((permit, Ok((file, total)))) => (permit, file, total),
        Ok((_permit, Err(error))) => {
            tracing::error!(view = %view, hash = %store_hash, %error, "NAR range materialization failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "streaming NAR failed").into_response();
        }
        Err(error) => {
            tracing::error!(view = %view, hash = %store_hash, %error, "NAR range worker failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "streaming NAR failed").into_response();
        }
    };
    let Some((start, end)) = range.resolve(total) else {
        return invalid_range_response(Some(total));
    };
    let length = end - start + 1;
    let mut file = tokio::fs::File::from_std(file);
    if let Err(error) = file.seek(std::io::SeekFrom::Start(start)).await {
        tracing::error!(view = %view, hash = %store_hash, %error, "NAR range seek failed");
        return (StatusCode::INTERNAL_SERVER_ERROR, "streaming NAR failed").into_response();
    }

    let stream = tokio_util::io::ReaderStream::new(file.take(length)).map(move |chunk| {
        let _permit = &permit;
        chunk
    });
    tracing::info!(
        view = %view,
        hash = %store_hash,
        start,
        end,
        total,
        compression = %compression.narinfo_name(),
        "NAR range streamed"
    );
    (
        StatusCode::PARTIAL_CONTENT,
        [
            (header::CONTENT_TYPE, compression.content_type().to_string()),
            (header::ACCEPT_RANGES, "bytes".to_string()),
            (
                header::CONTENT_RANGE,
                format!("bytes {start}-{end}/{total}"),
            ),
            (header::CONTENT_LENGTH, length.to_string()),
        ],
        Body::from_stream(stream),
    )
        .into_response()
}

/// Parses a request `Range: bytes=...` header against a body of `total`
/// bytes, returning the inclusive `(start, end)` byte range.
///
/// Supports `start-end`, open-ended `start-`, and suffix `-len` forms.
/// Multi-range requests, malformed specs, and out-of-bounds starts yield
/// `None` (the caller answers `416 Range Not Satisfiable`); an `end` past
/// the body is clamped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteRangeSpec {
    FromTo { start: u64, end: u64 },
    From { start: u64 },
    Suffix { length: u64 },
}

impl ByteRangeSpec {
    fn parse(value: &str) -> Result<Self, ()> {
        let spec = value.trim().strip_prefix("bytes=").ok_or(())?;
        if spec.contains(',') {
            return Err(());
        }
        let (start, end) = spec.split_once('-').ok_or(())?;

        if start.is_empty() {
            let length = end.parse::<u64>().map_err(|_| ())?;
            return (length > 0).then_some(Self::Suffix { length }).ok_or(());
        }

        let start = start.parse::<u64>().map_err(|_| ())?;
        if end.is_empty() {
            return Ok(Self::From { start });
        }

        let end = end.parse::<u64>().map_err(|_| ())?;
        (start <= end)
            .then_some(Self::FromTo { start, end })
            .ok_or(())
    }

    fn resolve(self, total: u64) -> Option<(u64, u64)> {
        if total == 0 {
            return None;
        }

        match self {
            Self::Suffix { length } => Some((total.saturating_sub(length), total - 1)),
            Self::From { start } if start < total => Some((start, total - 1)),
            Self::FromTo { start, end } if start < total => Some((start, end.min(total - 1))),
            Self::From { .. } | Self::FromTo { .. } => None,
        }
    }
}

#[cfg(test)]
pub(super) fn parse_range_header(value: &str, total: u64) -> Option<(u64, u64)> {
    ByteRangeSpec::parse(value).ok()?.resolve(total)
}

fn invalid_range_response(total: Option<u64>) -> Response {
    let mut response = (StatusCode::RANGE_NOT_SATISFIABLE, "range not satisfiable").into_response();
    response
        .headers_mut()
        .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Some(total) = total
        && let Ok(value) = HeaderValue::from_str(&format!("bytes */{total}"))
    {
        response.headers_mut().insert(header::CONTENT_RANGE, value);
    }
    response
}

/// JSON body of `POST /{view}/query-missing`.
#[derive(Deserialize)]
pub(super) struct QueryMissingRequest {
    /// Store paths (or bare store hashes) to check.
    paths: Vec<String>,
}

/// `POST /{view}/query-missing` — reports which of the given paths the
/// server does not have.
///
/// Requires a JWT authorized for the view (no specific permission).
/// Accepts full store paths or bare hashes — paths are matched by store
/// hash so client and server store roots may differ. Responds with
/// `{"missing": [...]}` listing the inputs not present locally.
pub(super) async fn query_missing_handler(
    Path(view): Path<String>,
    State(state): State<Arc<AppState>>,
    AuthClaims(claims): AuthClaims,
    Json(body): Json<QueryMissingRequest>,
) -> Result<Response, BoxedResponse> {
    validate_view_name(&view)?;
    if state.views.get_view(&view).is_none() {
        return Err(BoxedResponse::from_response((
            StatusCode::NOT_FOUND,
            "unknown view",
        )));
    }

    if !claims.has_view(&view) {
        tracing::warn!(view = %view, sub = %claims.sub, "view not authorized for query-missing");
        return Err(BoxedResponse::from_response((
            StatusCode::FORBIDDEN,
            "view not authorized",
        )));
    }

    let total = body.paths.len();
    let missing = ops::query_missing_paths(&state, body.paths)
        .await
        .map_err(|error| {
            tracing::error!(view = %view, %error, "store query failed in query-missing");
            BoxedResponse::from(error.into_rest_response())
        })?;

    tracing::info!(view = %view, total, missing = missing.len(), "query-missing completed");
    Ok(Json(serde_json::json!({ "missing": missing })).into_response())
}
