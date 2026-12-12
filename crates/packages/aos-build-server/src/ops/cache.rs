//! Binary cache filename validation, visibility checks, narinfo assembly, and
//! missing-path queries.

use std::sync::Arc;

use aos_nar::info::NarInfo;
use aos_nix::StoreHash;

use crate::access;
use crate::compress::Compression;
use crate::narinfo;
use crate::routes::{AppState, NarMaterializationError, measure_nar_bounded};

use super::OpsError;

/// Parses a NAR filename stem (without extension) and returns its canonical
/// [`StoreHash`].
///
/// Accepts either `<hash>` or `<hash>-<suffix>` where every character is ASCII
/// alphanumeric or `-`.
///
/// # Errors
///
/// Returns [`OpsError::InvalidArgument`] if the filename contains disallowed
/// characters or does not start with a canonical 32-character Nix store hash.
pub fn parse_nar_filename(name: &str) -> Result<StoreHash, OpsError> {
    if name.is_empty()
        || !name.is_ascii()
        || !name
            .bytes()
            .all(|character| character.is_ascii_alphanumeric() || character == b'-')
    {
        return Err(OpsError::InvalidArgument(
            "invalid NAR filename".to_string(),
        ));
    }

    let hash = name.split_once('-').map_or(name, |(hash, _suffix)| hash);
    hash.parse().map_err(|error| {
        tracing::warn!(hash = %hash, %error, "rejected invalid NAR filename store hash");
        OpsError::InvalidArgument(format!("invalid NAR filename: {error}"))
    })
}

/// Parses a full NAR download filename (`.nar`, `.nar.zst`, or `.nar.xz`) into
/// its canonical [`StoreHash`] and selected [`Compression`].
///
/// # Errors
///
/// Returns [`OpsError::InvalidArgument`] if the extension is unrecognized or
/// the filename stem does not carry a valid store hash.
pub fn parse_nar_download_filename(
    filename: &str,
    compression_level: i32,
) -> Result<(StoreHash, Compression), OpsError> {
    let (stem, compression) = if let Some(stem) = filename.strip_suffix(".nar.zst") {
        (
            stem,
            Compression::Zstd {
                level: compression_level,
            },
        )
    } else if let Some(stem) = filename.strip_suffix(".nar.xz") {
        (
            stem,
            Compression::Xz {
                level: compression_level,
            },
        )
    } else if let Some(stem) = filename.strip_suffix(".nar") {
        (stem, Compression::None)
    } else {
        return Err(OpsError::InvalidArgument(
            "expected .nar, .nar.zst, or .nar.xz suffix".to_string(),
        ));
    };

    let store_hash = parse_nar_filename(stem)?;
    Ok((store_hash, compression))
}

/// Resolves a store hash that must be visible in `view`.
///
/// # Errors
///
/// Returns [`OpsError::NotFound`] when the path is not rooted in `view`, or
/// [`OpsError::Internal`] when the view lookup fails.
pub fn resolve_visible_store_path(
    state: &AppState,
    view: &str,
    hash: &StoreHash,
) -> Result<String, OpsError> {
    match state.views.check_visibility(view, hash) {
        Ok(Some(path)) => Ok(path),
        Ok(None) => Err(OpsError::NotFound("path not in view".to_string())),
        Err(error) => {
            tracing::error!(view = %view, hash = %hash, %error, "visibility check failed");
            Err(OpsError::Internal(format!("visibility check: {error}")))
        }
    }
}

/// Resolves a visible store path, records best-effort access metadata, measures
/// compressed NAR bytes if needed, and constructs a structured [`NarInfo`].
///
/// Callers can format the returned [`NarInfo`] as text for REST responses or
/// map its fields directly into protobuf without a format/re-parse round-trip.
///
/// # Errors
///
/// Returns [`OpsError::NotFound`] if the hash is missing from `view` or the
/// store database, [`OpsError::CapacityBusy`] if NAR materialization slots are
/// exhausted, or [`OpsError::Internal`] on store/measurement/signing errors.
pub async fn build_visible_narinfo(
    state: &Arc<AppState>,
    view: &str,
    hash: &StoreHash,
) -> Result<NarInfo, OpsError> {
    let store_path = resolve_visible_store_path(state, view, hash)?;

    let info = match state.store.path_info_async(store_path).await {
        Ok(Some(info)) => info,
        Ok(None) => return Err(OpsError::NotFound("path not in store".to_string())),
        Err(error) => {
            tracing::error!(view = %view, hash = %hash, %error, "store query failed");
            return Err(OpsError::Internal(format!("store query: {error}")));
        }
    };

    // Update access metadata (best-effort, never fail the read request).
    let _ = access::update_access(&state.views, view, hash);

    let measured_file = match measure_nar_bounded(state, info.clone()).await {
        Ok(measured_file) => measured_file,
        Err(NarMaterializationError::Busy) => {
            return Err(OpsError::CapacityBusy(
                "NAR materialization capacity is busy".to_string(),
            ));
        }
        Err(NarMaterializationError::Failed(error)) => {
            tracing::error!(view = %view, hash = %hash, %error, "narinfo measurement failed");
            return Err(OpsError::Internal("narinfo rendering failed".to_string()));
        }
    };

    narinfo::build_narinfo(
        &info,
        &state.store_dir,
        &state.config.compression,
        measured_file,
        Some(&state.signer),
    )
    .map_err(|error| {
        tracing::error!(view = %view, hash = %hash, %error, "narinfo rendering failed");
        OpsError::Internal("narinfo rendering failed".to_string())
    })
}

/// Checks whether `view` has reached its configured `max_paths` root quota.
///
/// # Errors
///
/// Returns [`OpsError::QuotaExceeded`] when `count >= max_paths`, or
/// [`OpsError::Internal`] if counting roots fails.
pub fn check_view_max_paths(state: &AppState, view: &str) -> Result<(), OpsError> {
    let Some(view_config) = state.views.get_view(view) else {
        return Err(OpsError::NotFound("unknown view".to_string()));
    };

    if let Some(max_paths) = view_config.max_paths {
        let count = state.views.count_roots(view).map_err(|error| {
            tracing::error!(view = %view, %error, "failed to count roots for quota check");
            OpsError::Internal(format!("counting view roots: {error}"))
        })?;
        if count >= max_paths {
            tracing::warn!(view = %view, count, max_paths, "upload rejected: max_paths exceeded");
            return Err(OpsError::QuotaExceeded(format!(
                "view has {count} rooted paths, max is {max_paths}"
            )));
        }
    }

    Ok(())
}

/// Returns the subset of `paths` that are not currently valid in the local Nix
/// store (matched by full path or store hash).
///
/// Runs the SQLite checks on a blocking worker thread so async request handlers
/// never stall the runtime.
///
/// # Errors
///
/// Returns [`OpsError::Internal`] if the blocking task or store query fails.
pub async fn query_missing_paths(
    state: &AppState,
    paths: Vec<String>,
) -> Result<Vec<String>, OpsError> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<String>> {
        let mut missing = Vec::new();
        for path in paths {
            if !store.is_valid_path_or_hash(&path)? {
                missing.push(path);
            }
        }
        Ok(missing)
    })
    .await
    .map_err(|error| OpsError::Internal(format!("store query task: {error}")))?
    .map_err(|error| OpsError::Internal(format!("store query: {error}")))
}
