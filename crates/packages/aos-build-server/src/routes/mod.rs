//! HTTP surface of the server: the axum router, shared state, and all REST
//! handlers.
//!
//! [`router`] mounts every endpoint. REST routes are registered explicitly;
//! ConnectRPC method paths (from [`crate::services`]) are mounted alongside
//! them and also serve as the fallback, so the two APIs share one listener.
//!
//! # HTTP endpoints
//!
//! Read endpoints (anonymous when the view has `anonymous_read = true`,
//! otherwise JWT required):
//!
//! | Method | Path                        | Purpose                            |
//! |--------|-----------------------------|------------------------------------|
//! | GET    | `/{view}/nix-cache-info`    | Cache metadata + capabilities      |
//! | GET    | `/{view}/{hash}.narinfo`    | Path metadata (narinfo)            |
//! | GET    | `/{view}/nar/{filename}`    | NAR download (zstd/xz/none, ranges)|
//!
//! Authenticated endpoints (JWT via `Authorization: Bearer`; mutations
//! additionally need the `build` permission):
//!
//! | Method | Path                       | Purpose                              |
//! |--------|----------------------------|--------------------------------------|
//! | POST   | `/{view}/query-missing`    | Which paths the server lacks         |
//! | PUT    | `/{view}/store/{hash}`     | Upload a NAR (chunked via ranges)    |
//! | HEAD   | `/{view}/store/{hash}`     | Progress of a partial upload         |
//! | POST   | `/{view}/build?drv=...`    | Build one derivation (SSE stream)    |
//! | POST   | `/{view}/build-closure`    | Build many derivations (tagged SSE)  |
//! | POST   | `/{view}/upload-pack`      | Batched NAR upload (AOSP pack)       |
//! | POST   | `/{view}/gc`               | TTL expiry / eviction / store GC     |
//! | POST   | `/oauth2/token`            | Provisioning secret -> JWT exchange  |
//!
//! Every `/{view}/...` handler validates the view name against path
//! traversal, resolves it to a configured view (404 otherwise), and checks
//! the JWT's view list and permissions before doing any work.
//!
//! Submodules:
//! - `cache`: read-only binary-cache endpoints and `query-missing`.
//! - `upload`: single-shot, resumable, and pack upload endpoints.
//! - `admin`: build streaming and view garbage-collection endpoints.

mod admin;
mod cache;
mod upload;

use std::sync::Arc;

use axum::{
    Extension, Router,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, head, post, put},
};
use tokio::sync::Semaphore;

use aos_build_api::aos::auth::v1::AuthServiceExt;
use aos_build_api::aos::build::v1::BuildServiceExt;
use aos_build_api::aos::cache::v1::CacheServiceExt;
use aos_build_api::aos::gc::v1::GcServiceExt;
use aos_core::store_path::StoreHash;

use crate::auth::{self, AuthResult, ViewAccessError};
use crate::build::BuildManager;
use crate::config::ServerConfig;
use crate::drain::DrainState;
use crate::narinfo;
use crate::ops::UploadAdmission;
use crate::services;
use crate::sign::NarInfoSigner;
use crate::store::NixStore;
use crate::tokens::TokenStore;
use crate::views::ViewManager;

use admin::{build_closure_handler, build_handler, gc_handler};
use cache::{cache_info_handler, nar_handler, narinfo_handler, query_missing_handler};
use upload::{upload_pack_handler, upload_path_handler, upload_progress_handler};

/// Shared server state, constructed once at startup and passed to every
/// handler behind an `Arc`.
pub struct AppState {
    /// Read-only handle to the Nix store SQLite database.
    pub store: NixStore,
    /// View configuration and GC root / metadata management.
    pub views: ViewManager,
    /// Parsed server configuration.
    pub config: ServerConfig,
    /// Absolute store directory advertised in `nix-cache-info` and narinfo
    /// (e.g. `/var/lib/aos/store`).
    pub store_dir: String,
    /// HMAC-SHA256 secret used to sign and verify JWT access tokens.
    pub jwt_secret: Vec<u8>,
    /// Provisioning token store backing the OAuth2 exchange and the
    /// bootstrap socket.
    pub tokens: TokenStore,
    /// Build deduplication and event streaming.
    pub build_mgr: Arc<BuildManager>,
    /// Graceful-shutdown coordination.
    pub drain: Arc<DrainState>,
    /// Signer used to add a fresh `Sig:` line to served narinfo.
    pub signer: NarInfoSigner,
    /// Admission bound shared by NAR range and narinfo materialization work.
    pub nar_materialization_admission: Arc<Semaphore>,
}

/// Failure to admit or complete bounded NAR materialization work.
#[derive(Debug)]
pub(crate) enum NarMaterializationError {
    /// All configured materialization slots are in use.
    Busy,
    /// The compression pipeline or blocking worker failed.
    Failed(anyhow::Error),
}

pub(super) fn try_nar_materialization_permit(
    admission: &Arc<Semaphore>,
) -> Result<tokio::sync::OwnedSemaphorePermit, NarMaterializationError> {
    Arc::clone(admission)
        .try_acquire_owned()
        .map_err(|_| NarMaterializationError::Busy)
}

/// Measures compressed NAR metadata on an admitted blocking worker.
///
/// # Errors
///
/// Returns [`NarMaterializationError::Busy`] when all configured slots are in
/// use, or [`NarMaterializationError::Failed`] when measurement fails.
pub(crate) async fn measure_nar_bounded(
    state: &Arc<AppState>,
    info: crate::store::DbPathInfo,
) -> Result<Option<(String, u64)>, NarMaterializationError> {
    let permit = try_nar_materialization_permit(&state.nar_materialization_admission)?;
    let compression = state.config.compression.clone();

    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        narinfo::measure_nar(&info, &compression)
    })
    .await
    .map_err(|error| NarMaterializationError::Failed(error.into()))?
    .map_err(NarMaterializationError::Failed)
}

/// Builds the axum router with both REST and ConnectRPC endpoints.
///
/// Exact ConnectRPC method paths are registered individually (so the broad
/// `/{view}/{...}` REST patterns cannot shadow them), and the ConnectRPC
/// service also acts as the fallback for unmatched paths.
pub fn router(state: Arc<AppState>) -> Router {
    let upload_admission = UploadAdmission::new(state.config.uploads.max_concurrent);

    let connect_router = build_connectrpc_router(Arc::clone(&state), upload_admission.clone());
    let connect_paths: Vec<String> = connect_router
        .methods()
        .map(|method| format!("/{method}"))
        .collect();
    let connect_service = connect_router.into_axum_service();

    // Existing REST routes remain; exact ConnectRPC paths are registered
    // separately so broad REST routes cannot shadow them.
    let mut router = Router::new()
        .route("/{view}/nix-cache-info", get(cache_info_handler))
        .route("/{view}/{hash_narinfo}", get(narinfo_handler))
        .route("/{view}/nar/{filename}", get(nar_handler))
        .route("/{view}/query-missing", post(query_missing_handler))
        .route("/{view}/store/{hash}", put(upload_path_handler))
        .route("/{view}/store/{hash}", head(upload_progress_handler))
        .route("/{view}/build", post(build_handler))
        .route("/{view}/build-closure", post(build_closure_handler))
        .route("/{view}/upload-pack", post(upload_pack_handler))
        .route("/{view}/gc", post(gc_handler))
        .route("/oauth2/token", post(auth::oauth2_token_handler));

    for path in connect_paths {
        router = router.route_service(&path, connect_service.clone());
    }

    router
        .fallback_service(connect_service)
        .layer(Extension(upload_admission))
        .with_state(state)
}

/// Builds the ConnectRPC service router with all four RPC services
/// (cache, build, gc, auth) registered against the shared state.
fn build_connectrpc_router(
    state: Arc<AppState>,
    upload_admission: UploadAdmission,
) -> connectrpc::Router {
    let cache_svc = Arc::new(services::cache::CacheServiceImpl::with_upload_admission(
        Arc::clone(&state),
        upload_admission.semaphore(),
    ));
    let build_svc = Arc::new(services::build::BuildServiceImpl {
        state: Arc::clone(&state),
    });
    let gc_svc = Arc::new(services::gc::GcServiceImpl {
        state: Arc::clone(&state),
    });
    let auth_svc = Arc::new(services::auth::AuthServiceImpl {
        state: Arc::clone(&state),
    });

    let router = connectrpc::Router::new();
    let router = cache_svc.register(router);
    let router = build_svc.register(router);
    let router = gc_svc.register(router);
    auth_svc.register(router)
}

/// Heap-boxed error [`Response`] kept small for `Result<_, BoxedResponse>`.
pub(super) struct BoxedResponse(Box<Response>);

impl BoxedResponse {
    pub(super) fn from_response(response: impl IntoResponse) -> Self {
        Self(Box::new(response.into_response()))
    }
}

impl From<Response> for BoxedResponse {
    fn from(response: Response) -> Self {
        Self(Box::new(response))
    }
}

impl IntoResponse for BoxedResponse {
    fn into_response(self) -> Response {
        *self.0
    }
}

/// Validates that a view name extracted from a URL path is safe.
///
/// View names become filesystem path components under `gcroots/` and
/// `meta/`, so names containing path traversal sequences (`..`), directory
/// separators, or null bytes are rejected with `400 Bad Request`.
pub(super) fn validate_view_name(name: &str) -> Result<(), BoxedResponse> {
    if crate::views::validate_view_name(name).is_err() {
        tracing::warn!(view = %name, "rejected invalid view name");
        return Err(BoxedResponse::from_response((
            StatusCode::BAD_REQUEST,
            "invalid view name",
        )));
    }
    Ok(())
}

/// Parses a canonical store hash from an HTTP path component.
pub(super) fn parse_store_hash(value: &str) -> Result<StoreHash, BoxedResponse> {
    value.parse().map_err(|error| {
        tracing::warn!(hash = %value, %error, "rejected invalid store hash");
        BoxedResponse::from_response((StatusCode::BAD_REQUEST, "invalid store hash"))
    })
}

pub(super) fn require_rest_read_access(
    auth: &AuthResult,
    view: &str,
    allow_anonymous: bool,
) -> Result<(), BoxedResponse> {
    auth::require_view_permission(auth.claims(), view, "read", allow_anonymous).map_err(|error| {
        match error {
            ViewAccessError::AuthenticationRequired => {
                BoxedResponse::from_response((StatusCode::UNAUTHORIZED, "authentication required"))
            }
            ViewAccessError::ViewNotAuthorized => {
                BoxedResponse::from_response((StatusCode::FORBIDDEN, "view not authorized"))
            }
            ViewAccessError::PermissionRequired => {
                BoxedResponse::from_response((StatusCode::FORBIDDEN, "read permission required"))
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::admin::format_build_closure_sse_event;
    use super::cache::parse_range_header;
    use super::{NarMaterializationError, try_nar_materialization_permit};
    use crate::build::{BuildEvent, BuildEventKind};
    use crate::ops::parse_nar_filename;
    use std::sync::Arc;
    use tokio::sync::Semaphore;

    #[test]
    fn build_closure_sse_wrapper_preserves_inner_activity_type() {
        let event = BuildEvent {
            id: 9,
            kind: BuildEventKind::Log {
                line: "building member".into(),
            },
        };

        let frame = format_build_closure_sse_event("/nix/store/member.drv", &event);

        assert!(frame.starts_with("id: 9\n"));
        assert!(frame.contains("event: build-closure\n"));
        assert!(frame.contains("\"drv\":\"/nix/store/member.drv\""));
        assert!(frame.contains("event: log"));
        assert!(frame.ends_with("\n\n"));
    }

    #[test]
    fn range_header_parser_accepts_single_byte_ranges() {
        assert_eq!(parse_range_header("bytes=0-1023", 4096), Some((0, 1023)));
        assert_eq!(parse_range_header("bytes=1024-", 4096), Some((1024, 4095)));
        assert_eq!(parse_range_header("bytes=-512", 4096), Some((3584, 4095)));
        assert_eq!(
            parse_range_header("bytes=3000-9999", 4096),
            Some((3000, 4095))
        );
    }

    #[test]
    fn range_header_parser_rejects_invalid_or_unsatisfied_ranges() {
        assert_eq!(parse_range_header("items=0-1", 4096), None);
        assert_eq!(parse_range_header("bytes=4096-", 4096), None);
        assert_eq!(parse_range_header("bytes=10-9", 4096), None);
        assert_eq!(parse_range_header("bytes=0-1,3-4", 4096), None);
        assert_eq!(parse_range_header("bytes=-0", 4096), None);
        assert_eq!(parse_range_header("bytes=0-0", 0), None);
    }

    #[test]
    fn nar_materialization_admission_rejects_saturation() {
        let admission = Arc::new(Semaphore::new(1));
        let first = try_nar_materialization_permit(&admission).unwrap();

        assert!(matches!(
            try_nar_materialization_permit(&admission),
            Err(NarMaterializationError::Busy)
        ));

        drop(first);
        assert!(try_nar_materialization_permit(&admission).is_ok());
    }

    #[test]
    fn nar_filenames_require_a_canonical_store_hash() {
        let valid_hash = "0123456789abcdfghijklmnpqrsvwxyz";
        assert_eq!(
            parse_nar_filename(&format!("{valid_hash}-sha256-deadbeef"))
                .unwrap()
                .as_str(),
            valid_hash
        );

        for filename in [
            "../00000000000000000000000000000000",
            "/00000000000000000000000000000000",
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-sha256-deadbeef",
            "00000000000000000000000000000000.payload",
        ] {
            assert!(
                parse_nar_filename(filename).is_err(),
                "accepted {filename:?}"
            );
        }
    }
}
