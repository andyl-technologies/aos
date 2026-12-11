//! Transport-agnostic core operations shared by the REST and ConnectRPC adapters.
//!
//! Both [`crate::routes`] (plain HTTP/REST) and [`crate::services`] (ConnectRPC)
//! expose the same cache, build, GC, and token-exchange semantics. This module
//! holds the single source of truth for:
//!
//! - Cache metadata (`nix-cache-info` fields and capability advertisement).
//! - Filename validation and compression selection (`parse_nar_filename`,
//!   `parse_nar_download_filename`).
//! - Bounded upload admission ([`UploadAdmission`]) shared across REST and
//!   ConnectRPC handlers so concurrent upload limits apply server-wide.
//! - Visibility lookup, access tracking, and structured [`aos_nar::info::NarInfo`]
//!   assembly without text format/re-parse round-trips.
//! - `query-missing`, NAR/pack import and temporary GC root creation,
//!   derivation pre-flight validation, view GC execution, and provisioning
//!   token exchange.

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;

use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use connectrpc::{ConnectError, ErrorCode};
use tokio::io::{AsyncRead, AsyncSeekExt};
use tokio::process::Command;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use aos_nar::cache::nix_cache_info;
use aos_nar::info::NarInfo;
use aos_nix::{StoreHash, aos_nix_env};

use crate::access;
use crate::auth;
use crate::compress::Compression;
use crate::evict::{self, EvictionCandidate};
use crate::narinfo;
use crate::pack;
use crate::routes::{AppState, NarMaterializationError, measure_nar_bounded};
use crate::views::ViewManager;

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
        return Err(OpsError::InvalidArgument("invalid NAR filename".to_string()));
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
        (stem, Compression::Zstd { level: compression_level })
    } else if let Some(stem) = filename.strip_suffix(".nar.xz") {
        (stem, Compression::Xz { level: compression_level })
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

/// Imports a `nix-store --export` stream from `reader` and validates that the
/// imported store path satisfies the `.drv`-or-CA safety policy.
///
/// # Errors
///
/// Returns [`OpsError::InvalidArgument`] if `nix-store --import` rejects the
/// payload or the imported path fails safety validation, or
/// [`OpsError::Internal`] for subprocess/I/O failures.
pub async fn import_nar_reader<R>(reader: &mut R) -> Result<String, OpsError>
where
    R: AsyncRead + Unpin,
{
    const MAX_IMPORT_STDOUT_BYTES: usize = 64 * 1024;
    const MAX_IMPORT_STDERR_BYTES: usize = 256 * 1024;

    let mut command = Command::new("nix-store");
    command
        .envs(aos_nix_env())
        .arg("--import")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut guard = aos_proc::AsyncProcessGroupGuard::spawn(&mut command).map_err(|error| {
        tracing::error!(%error, "failed to spawn nix-store --import");
        OpsError::Internal(format!("spawning nix-store --import: {error}"))
    })?;

    let stdin = guard.take_stdin();
    let stdout = guard
        .take_stdout()
        .ok_or_else(|| OpsError::Internal("nix-store --import stdout unavailable".to_string()))?;
    let stderr = guard
        .take_stderr()
        .ok_or_else(|| OpsError::Internal("nix-store --import stderr unavailable".to_string()))?;

    // Stream stdin, drain bounded stdout/stderr, and wait for exit concurrently
    // so full stdout/stderr pipes can never deadlock the stdin copy.
    let write_stdin = async {
        let Some(mut pipe) = stdin else {
            return Ok::<(), std::io::Error>(());
        };
        let copy_res = tokio::io::copy(reader, &mut pipe).await;
        drop(pipe);
        match copy_res {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
            Err(error) => Err(error),
        }
    };
    let read_stdout = aos_proc::read_async_bounded_draining(stdout, MAX_IMPORT_STDOUT_BYTES);
    let read_stderr = aos_proc::read_async_bounded_draining(stderr, MAX_IMPORT_STDERR_BYTES);
    let wait_child = guard.wait();

    let (write_res, stdout_res, stderr_res, status_res) =
        tokio::join!(write_stdin, read_stdout, read_stderr, wait_child);

    let status = status_res.map_err(|error| {
        tracing::error!(%error, "failed waiting for nix-store --import");
        OpsError::Internal(format!("waiting for nix-store --import: {error}"))
    })?;
    let (stdout_bytes, _stdout_truncated) = stdout_res.map_err(|error| {
        tracing::error!(%error, "failed reading nix-store --import stdout");
        OpsError::Internal(format!("reading nix-store --import stdout: {error}"))
    })?;
    let (stderr_bytes, _stderr_truncated) = stderr_res.map_err(|error| {
        tracing::error!(%error, "failed reading nix-store --import stderr");
        OpsError::Internal(format!("reading nix-store --import stderr: {error}"))
    })?;

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        tracing::error!(%stderr, "nix-store --import failed");
        return Err(OpsError::InvalidArgument(format!(
            "nix-store --import failed: {stderr}"
        )));
    }

    write_res.map_err(|error| {
        tracing::error!(%error, "failed to write NAR to nix-store");
        OpsError::Internal(format!("writing NAR to nix-store: {error}"))
    })?;

    let imported = String::from_utf8_lossy(&stdout_bytes).trim().to_string();

    if let Err(reason) = pack::validate_imported_path(&imported).await {
        tracing::warn!(path = %imported, %reason, "imported path rejected");
        return Err(OpsError::InvalidArgument(reason));
    }

    tracing::info!(path = %imported, "store path imported");
    Ok(imported)
}

/// Imports a spooled NAR file starting at byte `offset` (e.g. `0` for RPC
/// spools or [`crate::upload_session::HEADER_LENGTH`] for REST resumable
/// sessions).
///
/// Opens the file with `O_NOFOLLOW | O_CLOEXEC`.
///
/// # Errors
///
/// Returns [`OpsError::Internal`] if opening or seeking the spool file fails,
/// or any error returned by [`import_nar_reader`].
pub async fn import_nar_file_with_offset(path: &Path, offset: u64) -> Result<String, OpsError> {
    let mut file = tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .await
        .map_err(|error| {
            tracing::error!(%error, "failed to open completed upload");
            OpsError::Internal(format!("opening completed upload: {error}"))
        })?;

    if offset > 0 {
        file.seek(std::io::SeekFrom::Start(offset))
            .await
            .map_err(|error| {
                tracing::error!(%error, "failed to seek completed upload");
                OpsError::Internal(format!("reading completed upload header: {error}"))
            })?;
    }

    import_nar_reader(&mut file).await
}

/// Validates the imported store path identity (when `expected_hash` is given)
/// and creates a best-effort temporary GC root in `view`.
///
/// # Errors
///
/// Returns [`OpsError::InvalidArgument`] if the imported path does not parse as
/// a valid store path or does not match `expected_hash`.
pub fn register_imported_nar(
    views: &ViewManager,
    view: &str,
    imported: String,
    expected_hash: Option<&StoreHash>,
) -> Result<String, OpsError> {
    let imported_hash = StoreHash::from_store_path(&imported).map_err(|error| {
        tracing::warn!(path = %imported, %error, "import returned an invalid store path");
        OpsError::InvalidArgument("import returned an invalid store path".to_string())
    })?;

    if let Some(expected) = expected_hash
        && &imported_hash != expected
    {
        tracing::warn!(
            path = %imported,
            expected = %expected,
            actual = %imported_hash,
            "import returned a different store identity"
        );
        return Err(OpsError::InvalidArgument(
            "imported store identity does not match request".to_string(),
        ));
    }

    if let Err(error) = views.create_tmp_root(view, &imported_hash, &imported) {
        tracing::warn!(view = %view, path = %imported, %error, "failed to create tmp GC root");
    }

    Ok(imported)
}

/// Outcome of importing an AOSP pack into a view.
#[derive(Debug, Clone)]
pub struct PackImportResult {
    /// Number of pack entries accepted.
    pub accepted: usize,
    /// Imported Nix store paths.
    pub paths: Vec<String>,
}

/// Parses an AOSP pack payload, imports all entries, and creates temporary GC
/// roots in `view`.
///
/// # Errors
///
/// Returns [`OpsError::InvalidArgument`] if pack parsing or import fails.
pub async fn import_pack_bytes(
    state: &AppState,
    view: &str,
    data: &[u8],
) -> Result<PackImportResult, OpsError> {
    let entries = pack::parse_pack(data, state.config.uploads.max_pack_entries).map_err(|error| {
        tracing::warn!(view = %view, %error, "invalid pack upload");
        OpsError::InvalidArgument(format!("invalid pack: {error}"))
    })?;

    let accepted = entries.len();
    let paths = pack::import_pack(&entries).await.map_err(|error| {
        tracing::error!(view = %view, %error, "pack import failed");
        OpsError::InvalidArgument(format!("pack import failed: {error}"))
    })?;

    for path in &paths {
        if let Ok(hash) = StoreHash::from_store_path(path)
            && let Err(error) = state.views.create_tmp_root(view, &hash, path)
        {
            tracing::warn!(
                view = %view,
                path = %path,
                %error,
                "failed to create tmp GC root for pack entry"
            );
        }
    }

    tracing::info!(
        view = %view,
        accepted,
        paths = paths.len(),
        "pack upload completed"
    );

    Ok(PackImportResult { accepted, paths })
}

/// Pre-flight check for single-derivation and closure builds: rejects requests
/// while draining, rejects empty lists, and confirms every `.drv` is valid in
/// the local Nix store.
///
/// # Errors
///
/// Returns [`OpsError::Unavailable`] during drain, [`OpsError::InvalidArgument`]
/// when `drvs` is empty or any derivation is missing from the store, or
/// [`OpsError::Internal`] on store query failures.
pub fn validate_build_derivations(state: &AppState, drvs: &[String]) -> Result<(), OpsError> {
    if state.drain.is_draining() {
        return Err(OpsError::Unavailable("server is shutting down".to_string()));
    }

    if drvs.is_empty() {
        return Err(OpsError::InvalidArgument(
            "derivations list is empty".to_string(),
        ));
    }

    for drv_path in drvs {
        match state.store.is_valid_path(drv_path) {
            Ok(true) => {}
            Ok(false) => {
                return Err(OpsError::InvalidArgument(format!(
                    "derivation not found: {drv_path}"
                )));
            }
            Err(error) => {
                return Err(OpsError::Internal(format!("store query: {error}")));
            }
        }
    }

    Ok(())
}

/// Parameters controlling a view garbage-collection pass.
#[derive(Debug, Clone, Copy)]
pub struct GcOptions {
    /// Report what would be expired/evicted without modifying disk or running store GC.
    pub dry_run: bool,
    /// Invoke `nix-store --gc --print-freed` after root expiry/eviction (ignored on `dry_run`).
    pub collect: bool,
    /// Optional byte budget; evicts scored roots until under this size.
    pub max_size: Option<u64>,
}

/// Summary returned by [`run_view_gc`].
#[derive(Debug)]
pub struct GcSummary {
    /// Number of TTL roots expired (or eligible for expiry in dry-run mode).
    pub expired: usize,
    /// Scored eviction candidates selected to meet `max_size`.
    pub candidates: Vec<EvictionCandidate>,
    /// Echo of the request's `dry_run` flag.
    pub dry_run: bool,
    /// Bytes freed by `nix-store --gc`, when store collection ran.
    pub collected_bytes: Option<u64>,
}

/// Executes TTL root expiry, optional budget-based eviction, and optional
/// store-wide `nix-store --gc` for `view`.
///
/// # Errors
///
/// Returns [`OpsError::Internal`] if TTL expiry, eviction scoring, or
/// `nix-store --gc` fails.
pub async fn run_view_gc(
    state: &AppState,
    view: &str,
    opts: GcOptions,
) -> Result<GcSummary, OpsError> {
    let expired = if opts.dry_run {
        evict::find_expired_ttl_roots(&state.views, view)
    } else {
        evict::expire_ttl_roots(&state.views, view)
    }
    .map_err(|error| {
        tracing::error!(view = %view, %error, "TTL expiry failed");
        OpsError::Internal(format!("TTL expiry: {error}"))
    })?;

    if !expired.is_empty() {
        tracing::info!(view = %view, count = expired.len(), "TTL roots expired");
    }

    let candidates = if let Some(max_size) = opts.max_size {
        let selected =
            evict::evict_until_budget(&state.store, &state.views, view, max_size, opts.dry_run)
                .map_err(|error| {
                    tracing::error!(view = %view, %error, "eviction failed");
                    OpsError::Internal(format!("eviction: {error}"))
                })?;
        if !selected.is_empty() {
            tracing::info!(
                view = %view,
                count = selected.len(),
                max_size,
                "eviction candidates selected"
            );
        }
        selected
    } else {
        Vec::new()
    };

    let collected_bytes = if opts.collect && !opts.dry_run {
        let child = Command::new("nix-store")
            .envs(aos_nix_env())
            .arg("--gc")
            .arg("--print-freed")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| {
                tracing::error!(view = %view, %error, "spawning nix-store --gc failed");
                OpsError::Internal(format!("spawning nix-store --gc: {error}"))
            })?;

        let output = child.wait_with_output().await.map_err(|error| {
            tracing::error!(view = %view, %error, "waiting for nix-store --gc failed");
            OpsError::Internal(format!("waiting for nix-store --gc: {error}"))
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            tracing::error!(view = %view, %stderr, "nix-store --gc failed");
            return Err(OpsError::Internal(format!(
                "nix-store --gc failed: {stderr}"
            )));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        // nix-store --gc --print-freed outputs freed bytes on the last line.
        let freed_bytes: u64 = stdout
            .lines()
            .last()
            .and_then(|line| line.trim().parse().ok())
            .unwrap_or(0);
        tracing::info!(view = %view, freed_bytes, "nix-store --gc completed");
        Some(freed_bytes)
    } else {
        None
    };

    tracing::info!(
        view = %view,
        expired = expired.len(),
        evicted = candidates.len(),
        "GC completed"
    );

    Ok(GcSummary {
        expired: expired.len(),
        candidates,
        dry_run: opts.dry_run,
        collected_bytes,
    })
}

/// Issued short-lived JWT access token metadata.
#[derive(Debug, Clone)]
pub struct IssuedToken {
    /// Signed HS256 JWT.
    pub access_token: String,
    /// Token type (`"Bearer"`).
    pub token_type: &'static str,
    /// Access token TTL in seconds.
    pub expires_in: u64,
    /// Space-joined permissions granted by the provisioning token.
    pub scope: String,
    /// Provisioning token identifier (for audit logging).
    pub token_id: String,
}

/// Validates a long-lived provisioning secret and mints a short-lived JWT access
/// token.
///
/// # Errors
///
/// Returns [`OpsError::Unauthenticated`] if the secret is unknown, revoked, or
/// expired, or [`OpsError::Internal`] on token-store or JWT-signing failures.
pub fn exchange_provisioning_token(
    state: &AppState,
    secret: &str,
) -> Result<IssuedToken, OpsError> {
    let token_record = state
        .tokens
        .validate_token(secret)
        .map_err(|error| {
            tracing::error!(%error, "token validation error");
            OpsError::Internal(format!("token validation error: {error}"))
        })?
        .ok_or_else(|| {
            tracing::warn!("token exchange failed: invalid provisioning secret");
            OpsError::Unauthenticated("invalid provisioning secret".to_string())
        })?;

    let ttl = state.config.oauth2.access_token_ttl;
    let access_token = auth::create_access_token(&state.jwt_secret, &token_record, ttl).map_err(
        |error| {
            tracing::error!(%error, token_id = %token_record.id, "token creation error");
            OpsError::Internal(format!("token creation error: {error}"))
        },
    )?;

    tracing::info!(token_id = %token_record.id, ttl, "access token issued");

    Ok(IssuedToken {
        access_token,
        token_type: "Bearer",
        expires_in: ttl,
        scope: token_record.permissions.join(" "),
        token_id: token_record.id,
    })
}

#[cfg(test)]
mod tests {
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
        assert!(text.contains(
            "Capabilities: pack-upload query-missing sse-logs zstd xz content-range\n"
        ));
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
