//! Transport-agnostic core operations shared by the REST and ConnectRPC adapters.
//!
//! Both [`crate::routes`] (plain HTTP/REST) and [`crate::services`] (ConnectRPC)
//! expose the same cache, build, GC, and token-exchange semantics. This module
//! holds the single source of truth across cohesive submodules:
//!
//! - [`cache`]: filename parsing, compression selection, visibility lookup,
//!   structured [`aos_nar::info::NarInfo`] assembly, quota checks, and
//!   `query-missing`.
//! - [`import`]: streaming `nix-store --import`, spooled NAR import, temporary
//!   GC root registration, and AOSP pack import.
//! - [`admin`]: derivation pre-flight validation, view garbage collection, and
//!   provisioning token exchange.

mod admin;
mod cache;
mod import;

use std::sync::Arc;

use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use connectrpc::{ConnectError, ErrorCode};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use aos_nar::cache::nix_cache_info;

pub use admin::{
    GcOptions, GcSummary, IssuedToken, exchange_provisioning_token, run_view_gc,
    validate_build_derivations,
};
pub use cache::{
    build_visible_narinfo, check_view_max_paths, parse_nar_download_filename, parse_nar_filename,
    query_missing_paths, resolve_visible_store_path,
};
pub use import::{
    PackImportResult, import_nar_file_with_offset, import_nar_reader, import_pack_bytes,
    register_imported_nar,
};

/// Default Nix binary cache priority advertised by both REST and ConnectRPC.
pub const CACHE_PRIORITY: u32 = 30;

/// AOS cache capabilities advertised in `nix-cache-info` and `GetCacheInfo`.
pub const CACHE_CAPABILITIES: &[&str] = &[
    "pack-upload",
    "query-missing",
    "sse-logs",
    "zstd",
    "xz",
    "content-range",
];

/// Transport-agnostic error returned by core server operations.
///
/// Protocol adapters translate each variant to the appropriate HTTP status
/// ([`OpsError::into_rest_response`]) or ConnectRPC error code
/// ([`OpsError::into_connect_error`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpsError {
    /// Caller supplied malformed input or a missing/invalid derivation or pack.
    InvalidArgument(String),
    /// Caller failed authentication (e.g. invalid provisioning secret).
    Unauthenticated(String),
    /// Caller is authenticated but lacks view or permission authorization.
    PermissionDenied(String),
    /// Requested view or store object was not found.
    NotFound(String),
    /// View path quota (`max_paths`) has been reached.
    QuotaExceeded(String),
    /// Bounded server admission capacity (upload or NAR materialization) is busy.
    CapacityBusy(String),
    /// Server is temporarily unavailable (e.g. draining for shutdown).
    Unavailable(String),
    /// Unexpected internal failure (store query, I/O, or subprocess error).
    Internal(String),
}

impl std::fmt::Display for OpsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidArgument(msg)
            | Self::Unauthenticated(msg)
            | Self::PermissionDenied(msg)
            | Self::NotFound(msg)
            | Self::QuotaExceeded(msg)
            | Self::CapacityBusy(msg)
            | Self::Unavailable(msg)
            | Self::Internal(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for OpsError {}

impl OpsError {
    /// Converts this operation error into an axum HTTP [`Response`].
    pub fn into_rest_response(self) -> Response {
        match self {
            Self::InvalidArgument(msg) => (StatusCode::BAD_REQUEST, msg).into_response(),
            Self::Unauthenticated(msg) => (StatusCode::UNAUTHORIZED, msg).into_response(),
            Self::PermissionDenied(msg) => (StatusCode::FORBIDDEN, msg).into_response(),
            Self::NotFound(msg) => (StatusCode::NOT_FOUND, msg).into_response(),
            Self::QuotaExceeded(msg) => (StatusCode::INSUFFICIENT_STORAGE, msg).into_response(),
            Self::CapacityBusy(msg) => (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, "1")],
                msg,
            )
                .into_response(),
            Self::Unavailable(msg) => (StatusCode::SERVICE_UNAVAILABLE, msg).into_response(),
            Self::Internal(msg) => (StatusCode::INTERNAL_SERVER_ERROR, msg).into_response(),
        }
    }

    /// Converts this operation error into a [`ConnectError`].
    pub fn into_connect_error(self) -> ConnectError {
        match self {
            Self::InvalidArgument(msg) => ConnectError::new(ErrorCode::InvalidArgument, msg),
            Self::Unauthenticated(msg) => ConnectError::new(ErrorCode::Unauthenticated, msg),
            Self::PermissionDenied(msg) => ConnectError::new(ErrorCode::PermissionDenied, msg),
            Self::NotFound(msg) => ConnectError::new(ErrorCode::NotFound, msg),
            Self::QuotaExceeded(msg) | Self::CapacityBusy(msg) => {
                ConnectError::new(ErrorCode::ResourceExhausted, msg)
            }
            Self::Unavailable(msg) => ConnectError::new(ErrorCode::Unavailable, msg),
            Self::Internal(msg) => ConnectError::new(ErrorCode::Internal, msg),
        }
    }
}

/// Shared upload concurrency semaphore enforced across REST and ConnectRPC.
#[derive(Clone)]
pub struct UploadAdmission(pub Arc<Semaphore>);

impl UploadAdmission {
    /// Creates an upload admission controller with `max_concurrent` slots.
    pub fn new(max_concurrent: usize) -> Self {
        Self(Arc::new(Semaphore::new(max_concurrent)))
    }

    /// Wraps an existing semaphore so callers can share permits explicitly.
    pub fn from_semaphore(semaphore: Arc<Semaphore>) -> Self {
        Self(semaphore)
    }

    /// Returns a cloned handle to the underlying semaphore.
    pub fn semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.0)
    }

    /// Attempts to acquire an upload slot without blocking.
    ///
    /// # Errors
    ///
    /// Returns [`OpsError::CapacityBusy`] when all upload slots are in use.
    pub fn try_acquire(&self) -> Result<OwnedSemaphorePermit, OpsError> {
        Arc::clone(&self.0)
            .try_acquire_owned()
            .map_err(|_| OpsError::CapacityBusy("upload capacity reached".to_string()))
    }
}

/// Structured cache metadata returned by `nix-cache-info` and `GetCacheInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheInfoMetadata {
    /// Absolute Nix store directory advertised by the server.
    pub store_dir: String,
    /// Whether clients should use mass queries against this cache.
    pub want_mass_query: bool,
    /// Nix cache priority (lower is higher priority).
    pub priority: u32,
    /// Supported AOS cache extensions.
    pub capabilities: Vec<String>,
}

/// Builds the structured cache info metadata for `store_dir`.
pub fn cache_info_metadata(store_dir: &str) -> CacheInfoMetadata {
    CacheInfoMetadata {
        store_dir: store_dir.to_string(),
        want_mass_query: true,
        priority: CACHE_PRIORITY,
        capabilities: CACHE_CAPABILITIES
            .iter()
            .map(|cap| (*cap).to_string())
            .collect(),
    }
}

/// Renders the plain-text `nix-cache-info` body including AOS capabilities.
pub fn nix_cache_info_text(store_dir: &str) -> String {
    let mut body = nix_cache_info(store_dir, CACHE_PRIORITY);
    body.push_str("Capabilities: ");
    body.push_str(&CACHE_CAPABILITIES.join(" "));
    body.push('\n');
    body
}

#[cfg(test)]
mod tests {
    use crate::compress::Compression;

    use super::*;

    #[test]
    fn nix_cache_info_text_matches_structured_metadata() {
        let meta = cache_info_metadata("/var/lib/aos/store");
        assert_eq!(meta.store_dir, "/var/lib/aos/store");
        assert!(meta.want_mass_query);
        assert_eq!(meta.priority, CACHE_PRIORITY);
        assert!(meta.capabilities.iter().any(|c| c == "pack-upload"));

        let text = nix_cache_info_text("/var/lib/aos/store");
        assert!(text.contains("StoreDir: /var/lib/aos/store\n"));
        assert!(text.contains("Priority: 30\n"));
        assert!(
            text.contains(
                "Capabilities: pack-upload query-missing sse-logs zstd xz content-range\n"
            )
        );
    }

    #[test]
    fn parse_nar_download_filename_selects_compression_and_validates_hash() {
        let valid_hash = "0123456789abcdfghijklmnpqrsvwxyz";

        let (hash, comp) =
            parse_nar_download_filename(&format!("{valid_hash}-sha256-deadbeef.nar.zst"), 6)
                .unwrap();
        assert_eq!(hash.as_str(), valid_hash);
        assert!(matches!(comp, Compression::Zstd { level: 6 }));

        let (hash, comp) = parse_nar_download_filename(&format!("{valid_hash}.nar.xz"), 3).unwrap();
        assert_eq!(hash.as_str(), valid_hash);
        assert!(matches!(comp, Compression::Xz { level: 3 }));

        let (hash, comp) = parse_nar_download_filename(&format!("{valid_hash}.nar"), 3).unwrap();
        assert_eq!(hash.as_str(), valid_hash);
        assert!(matches!(comp, Compression::None));

        assert!(parse_nar_download_filename(&format!("{valid_hash}.tar.gz"), 3).is_err());
        assert!(parse_nar_download_filename("../00000000000000000000000000000000.nar", 3).is_err());
    }

    #[test]
    fn upload_admission_enforces_shared_permit_budget() {
        let admission = UploadAdmission::new(1);
        let shared_copy = admission.clone();

        let permit = admission.try_acquire().unwrap();
        assert!(matches!(
            shared_copy.try_acquire(),
            Err(OpsError::CapacityBusy(_))
        ));

        drop(permit);
        assert!(shared_copy.try_acquire().is_ok());
    }
}
