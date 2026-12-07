//! Store-path upload, resumable-session progress, and pack-upload REST handlers.

use std::sync::Arc;

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};

use crate::auth::AuthClaims;
use crate::ops::{self, UploadAdmission};
use crate::upload_session::{self, SessionError, UploadRange};

use super::{AppState, BoxedResponse, parse_store_hash, validate_view_name};

const MAX_RESUMABLE_UPLOAD_BYTES: u64 = 8 * 1024 * 1024 * 1024;

fn upload_session_error(error: SessionError) -> BoxedResponse {
    let status = match error {
        SessionError::MalformedRange | SessionError::LengthMismatch { .. } => {
            StatusCode::BAD_REQUEST
        }
        SessionError::LimitExceeded { .. } => StatusCode::PAYLOAD_TOO_LARGE,
        SessionError::Busy
        | SessionError::Missing
        | SessionError::OffsetMismatch { .. }
        | SessionError::TotalChanged { .. }
        | SessionError::InvalidState => StatusCode::CONFLICT,
        SessionError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    BoxedResponse::from_response((status, error.to_string()))
}

/// `PUT /{view}/store/{hash}` — upload a NAR-exported store path.
///
/// Requires a JWT authorized for the view with the `build` permission, and
/// is subject to the view's `max_paths` quota (`507` when exceeded).
///
/// Two upload modes:
///
/// - **Single-shot** (no `Content-Range` header): the body is the complete
///   `nix-store --export` output; it is imported immediately and the
///   imported path returned as `{"path": ...}`.
/// - **Chunked/resumable** (`Content-Range: bytes start-end/total`): each
///   chunk extends a private session at its exact next offset; intermediate
///   chunks get `202 Accepted` with progress JSON, and the final chunk
///   triggers a streamed import.
///
/// Imported paths must pass the `.drv`-or-content-addressed safety check
/// and receive a temporary `tmp/` GC root until a build promotes them.
pub(super) async fn upload_path_handler(
    Path((view, hash)): Path<(String, String)>,
    State(state): State<Arc<AppState>>,
    Extension(upload_admission): Extension<UploadAdmission>,
    AuthClaims(claims): AuthClaims,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, BoxedResponse> {
    validate_view_name(&view)?;
    if state.views.get_view(&view).is_none() {
        return Err(BoxedResponse::from_response((
            StatusCode::NOT_FOUND,
            "unknown view",
        )));
    }
    let hash = parse_store_hash(&hash)?;

    if !claims.has_view(&view) {
        tracing::warn!(view = %view, sub = %claims.sub, "view not authorized for upload");
        return Err(BoxedResponse::from_response((
            StatusCode::FORBIDDEN,
            "view not authorized",
        )));
    }

    if !claims.has_permission("build") {
        tracing::warn!(view = %view, sub = %claims.sub, "build permission required for upload");
        return Err(BoxedResponse::from_response((
            StatusCode::FORBIDDEN,
            "build permission required",
        )));
    }

    let _permit = upload_admission
        .try_acquire()
        .map_err(|error| BoxedResponse::from(error.into_rest_response()))?;

    ops::check_view_max_paths(&state, &view)
        .map_err(|error| BoxedResponse::from(error.into_rest_response()))?;

    if let Some(content_range) = headers.get(header::CONTENT_RANGE) {
        let Ok(content_range) = content_range.to_str() else {
            return Err(upload_session_error(SessionError::MalformedRange));
        };
        let range = UploadRange::parse(content_range).map_err(upload_session_error)?;
        let progress = upload_session::append(
            state.views.root(),
            &view,
            &claims.sub,
            &hash,
            range,
            &body,
            MAX_RESUMABLE_UPLOAD_BYTES,
        )
        .await
        .map_err(upload_session_error)?;

        if progress.is_complete() {
            tracing::info!(view = %view, hash = %hash, total_bytes = progress.total, "chunked upload complete, importing");
            let result = ops::import_nar_file_with_offset(
                &progress.path,
                upload_session::HEADER_LENGTH,
            )
            .await
            .and_then(|imported| {
                ops::register_imported_nar(&state.views, &view, imported, Some(&hash))
            });
            upload_session::remove(&progress.path).await;
            let imported =
                result.map_err(|error| BoxedResponse::from(error.into_rest_response()))?;
            return Ok(Json(serde_json::json!({ "path": imported })).into_response());
        }

        return Ok((
            StatusCode::ACCEPTED,
            Json(serde_json::json!({
                "received": progress.received,
                "total": progress.total,
            })),
        )
            .into_response());
    }

    tracing::info!(view = %view, hash = %hash, bytes = body.len(), "upload received, importing");
    let mut reader = std::io::Cursor::new(&body[..]);
    let imported = ops::import_nar_reader(&mut reader)
        .await
        .and_then(|imported| ops::register_imported_nar(&state.views, &view, imported, Some(&hash)))
        .map_err(|error| BoxedResponse::from(error.into_rest_response()))?;
    Ok(Json(serde_json::json!({ "path": imported })).into_response())
}

/// `HEAD /{view}/store/{hash}` — queries the progress of a partial upload.
///
/// Requires `build` permission for the requested view. Returns the current
/// payload size in `Content-Length` so the same principal can resume at the
/// next offset, or `404` if that principal has no matching session.
pub(super) async fn upload_progress_handler(
    Path((view, hash)): Path<(String, String)>,
    State(state): State<Arc<AppState>>,
    AuthClaims(claims): AuthClaims,
) -> Result<Response, BoxedResponse> {
    validate_view_name(&view)?;
    if state.views.get_view(&view).is_none() {
        return Err(BoxedResponse::from_response((
            StatusCode::NOT_FOUND,
            "unknown view",
        )));
    }
    if !claims.has_view(&view) || !claims.has_permission("build") {
        return Err(BoxedResponse::from_response((
            StatusCode::FORBIDDEN,
            "build permission required",
        )));
    }
    let hash = parse_store_hash(&hash)?;

    match upload_session::progress(state.views.root(), &view, &claims.sub, &hash).await {
        Ok((received, total)) => Ok((
            StatusCode::OK,
            [
                (header::CONTENT_LENGTH, received.to_string()),
                (
                    header::HeaderName::from_static("upload-length"),
                    total.to_string(),
                ),
            ],
        )
            .into_response()),
        Err(SessionError::Missing) => Err(BoxedResponse::from_response(StatusCode::NOT_FOUND)),
        Err(error) => Err(upload_session_error(error)),
    }
}

/// `POST /{view}/upload-pack` — batched store path upload in the AOSP
/// pack format.
///
/// Requires a JWT authorized for the view with the `build` permission, and
/// is subject to the view's `max_paths` quota (`507` when exceeded). The
/// body is parsed with [`crate::pack::parse_pack`] (checksummed; `400` on any
/// corruption) and imported entry by entry; every imported path gets a
/// temporary GC root. Responds with
/// `{"accepted": N, "rejected": 0, "paths": [...]}` on success.
pub(super) async fn upload_pack_handler(
    Path(view): Path<String>,
    State(state): State<Arc<AppState>>,
    Extension(upload_admission): Extension<UploadAdmission>,
    AuthClaims(claims): AuthClaims,
    body: Bytes,
) -> Result<Response, BoxedResponse> {
    validate_view_name(&view)?;
    if state.views.get_view(&view).is_none() {
        return Err(BoxedResponse::from_response((
            StatusCode::NOT_FOUND,
            "unknown view",
        )));
    }

    if !claims.has_view(&view) {
        tracing::warn!(view = %view, sub = %claims.sub, "view not authorized for upload-pack");
        return Err(BoxedResponse::from_response((
            StatusCode::FORBIDDEN,
            "view not authorized",
        )));
    }

    if !claims.has_permission("build") {
        tracing::warn!(view = %view, sub = %claims.sub, "build permission required for upload-pack");
        return Err(BoxedResponse::from_response((
            StatusCode::FORBIDDEN,
            "build permission required",
        )));
    }

    let _permit = upload_admission
        .try_acquire()
        .map_err(|error| BoxedResponse::from(error.into_rest_response()))?;

    ops::check_view_max_paths(&state, &view)
        .map_err(|error| BoxedResponse::from(error.into_rest_response()))?;

    let result = ops::import_pack_bytes(&state, &view, &body)
        .await
        .map_err(|error| BoxedResponse::from(error.into_rest_response()))?;
    Ok(Json(serde_json::json!({
        "accepted": result.accepted,
        "rejected": 0,
        "paths": result.paths,
    }))
    .into_response())
}
