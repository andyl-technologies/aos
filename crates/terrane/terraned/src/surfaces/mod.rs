//! Zero-hydration protocol surface adapters (Nix binary cache, REAPI v2 gRPC,
//! OCI Distribution v1.1, and GitHub Actions Cache v2) hosted by `terraned`.
//!
//! Every surface request passes through [`SurfaceExposurePolicy`] authorization:
//! mutating calls require a valid `Authorization: Terrane` token plus a
//! request-bound `Terrane-Proof` carrying [`terrane_authz::Verb::Commit`], while
//! read calls require [`terrane_authz::Verb::Read`] unless the exposure is
//! explicitly configured for public read-only access.
//!
//! Reads execute strictly under shared `state.read().await` locks with
//! on-demand catalog lookups and ranged/streaming pack fetches — never
//! hydrating full-cache payload maps in RAM. Writes stream new blobs through
//! `StreamingPackWriter` and publish exact `WalEntry` deltas directly under
//! per-`(Domain, writer)` locks.

mod actions;
mod auth;
mod nix;
mod oci;
mod reapi;
pub(crate) mod staging;

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{HeaderMap, Method, Response, StatusCode};
use terrane_authz::{Token, TokenBundle};
use terrane_catalog::{FreshnessMode, Selector};
use terrane_core::base::Digest;
use terrane_format::domain::Domain;
use terrane_surfaces::nix::{self as nix_surface, Config as NixConfig};
use terrane_surfaces::reapi::Config as ReapiConfig;
use terrane_surfaces::reapi_proto::GRPC_INTERNAL;

use crate::service::TerranedService;

use self::actions::twirp_error;
use self::auth::{AuthCheckError, apply_private_cache_control, status_response};
use self::oci::oci_error_response;
use self::reapi::grpc_error;

pub(crate) use self::auth::preverify_surface_auth;
pub use self::auth::{SurfaceAuthContext, SurfaceBearerRule, load_surface_bearer_tokens};
pub use self::reapi::{
    decode_grpc_frames, decode_grpc_frames_with_encoding, encode_grpc_frame, encode_grpc_frame_raw,
};
pub use self::staging::{
    ActionsDownloadEntry, ActionsUploadSession, OciUploadSession, ReapiUploadSession, StagedNixNar,
    StagedPayload, SurfaceStaging,
};

/// Disk-backed temporary file produced by streaming an arbitrarily large
/// surface HTTP request body (`> 128 MiB`) directly to disk while computing
/// its wire SHA-256 digest for [`SurfaceAuthContext::precomputed_body_hash`].
pub(crate) struct StreamedUploadFile {
    /// Backing temporary file automatically removed on drop.
    pub(crate) file: tempfile::NamedTempFile,
    /// Exact wire byte length streamed into [`Self::file`].
    pub(crate) len: u64,
    /// Incremental SHA-256 digest of the raw HTTP wire body.
    pub(crate) sha256: [u8; 32],
}

/// Default maximum payload size per upload session or decompressed blob (128 MiB).
pub(super) const DEFAULT_MAX_SURFACE_PAYLOAD: usize = 128 * 1024 * 1024;

/// Maximum number of concurrent upload sessions per protocol surface.
pub(super) const MAX_UPLOAD_SESSIONS_PER_SURFACE: usize = 256;

/// Access-control, selector, and retention policy attached to one mounted
/// protocol surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceExposurePolicy {
    /// Whether this protocol surface is explicitly enabled by configuration.
    pub enabled: bool,
    /// Disclosure domain authorized by tokens targeting this surface.
    pub domain: Domain,
    /// Optional view path components (e.g. `["heads", "cache"]`) bound to this exposure.
    pub ref_path: Option<Vec<Vec<u8>>>,
    /// Whether unauthenticated read requests are allowed (true only for public exposures).
    pub public_read: bool,
    /// Whether mutating requests are permitted on this exposure.
    pub writable: bool,
    /// Optional per-surface retention / staging age override in seconds from
    /// [`terrane_config::Exposure::retention`].
    pub retention: Option<u64>,
    /// Path to the CBOR [`TokenBundle`] file used for WAL writes.
    pub token_file: String,
    /// Optional per-exposure provenance selector.
    pub selector: Option<Selector>,
    /// Optional per-exposure freshness requirement.
    pub freshness: Option<FreshnessMode>,
    /// Optional per-exposure quota in bytes.
    pub quota_bytes: Option<u64>,
    /// When `true`, collapse authentication and authorization failures to
    /// `404 Not Found` (HTTP) / `NOT_FOUND` (gRPC) so private exposures never
    /// leak existence or writability through `401`/`403` distinctions.
    pub hide_existence: bool,
}

impl Default for SurfaceExposurePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            domain: Domain::Public,
            ref_path: None,
            public_read: false,
            writable: false,
            retention: None,
            token_file: String::new(),
            selector: None,
            freshness: None,
            quota_bytes: None,
            hide_existence: false,
        }
    }
}

/// Returns the default Terrane view path components backing `surface` when no
/// explicit path is configured on [`SurfaceExposurePolicy`].
#[must_use]
pub(crate) fn surface_storage_ref_path(surface: SurfaceId) -> Vec<Vec<u8>> {
    surface
        .default_ref_name_str()
        .split('/')
        .map(|part| part.as_bytes().to_vec())
        .collect()
}

/// Identifies one of the four mounted protocol surfaces hosted by `terraned`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SurfaceId {
    /// Nix binary cache surface (`/nix-cache-info`, `/*.narinfo`, `/nar/*`).
    Nix,
    /// REAPI v2 gRPC and JSON capabilities surface.
    Reapi,
    /// OCI Distribution Spec v1.1 surface (`/v2/*`).
    Oci,
    /// GitHub Actions Cache v2 surface (Twirp + BlockBlob + legacy lookup).
    Actions,
}

impl SurfaceId {
    /// All four mounted protocol surfaces in canonical order.
    pub const ALL: [Self; 4] = [Self::Nix, Self::Reapi, Self::Oci, Self::Actions];

    /// Returns the lowercase identifier used in Prometheus labels and WAL writer names.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nix => "nix",
            Self::Reapi => "reapi",
            Self::Oci => "oci",
            Self::Actions => "actions",
        }
    }

    /// Returns the default Terrane view path used when no explicit view is bound
    /// in [`SurfaceExposurePolicy::ref_path`].
    #[must_use]
    pub const fn default_ref_name_str(self) -> &'static str {
        match self {
            Self::Nix => "heads/surface/nix",
            Self::Reapi => "heads/surface/reapi",
            Self::Oci => "heads/surface/oci",
            Self::Actions => "heads/surface/actions",
        }
    }

    /// Returns the default WAL writer identifier used when persisting mutations
    /// for `self` if the exposure token does not pin a specific writer name.
    #[must_use]
    pub const fn default_writer_name(self) -> &'static [u8] {
        match self {
            Self::Nix => b"surface-nix",
            Self::Reapi => b"surface-reapi",
            Self::Oci => b"surface-oci",
            Self::Actions => b"surface-actions",
        }
    }
}

/// Authenticated writer metadata captured during a mutating surface request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceWriter {
    /// Domain-separated BLAKE3 identifier of the authorizing token.
    pub token_id: Digest,
    /// UTF-8 subject recorded on the authorizing token's root block.
    pub author: String,
    /// Origin claims carried by the authorizing token's root block.
    pub origin_claims: Vec<(Vec<u8>, Vec<u8>)>,
    /// Verified issuer-signed `Authorization: Terrane` caller token, when
    /// authenticated with a Terrane capability token.
    pub token: Option<Token>,
}

/// Result of dispatching one HTTP request to a mounted protocol surface.
pub struct SurfaceDispatch {
    /// Which protocol surface handled the request.
    pub surface: SurfaceId,
    /// HTTP response produced by the surface adapter.
    pub response: Response<Body>,
}

/// Lightweight policy and configuration registry for all protocol surfaces
/// mounted on `terraned` (holds ZERO full-surface payload maps!).
#[derive(Debug, Clone)]
pub struct SurfaceRegistry {
    /// Nix binary-cache configuration.
    pub nix_config: NixConfig,
    /// Authorization policy for the Nix surface.
    pub nix_policy: SurfaceExposurePolicy,

    /// REAPI v2 instance configuration.
    pub reapi_config: ReapiConfig,
    /// Authorization policy for the REAPI surface.
    pub reapi_policy: SurfaceExposurePolicy,

    /// Authorization policy for the OCI surface.
    pub oci_policy: SurfaceExposurePolicy,

    /// Authorization policy for the Actions surface.
    pub actions_policy: SurfaceExposurePolicy,

    /// Loaded [`TokenBundle`] writers keyed by [`SurfaceId`], loaded from each
    /// exposure's `token_file` (or configured explicitly in tests).
    pub exposure_bundles: BTreeMap<SurfaceId, TokenBundle>,

    /// Optional per-disclosure-domain [`TokenBundle`] writers for
    /// [`SurfaceId::Reapi`] (`--reapi-domain-token <domain>=<path>`).
    pub reapi_domain_bundles: BTreeMap<Domain, TokenBundle>,

    /// Configured default incomplete-upload staging age in seconds.
    pub staging_age: u64,
    /// Maximum allowed decompressed blob or upload session size in bytes.
    pub max_pack: usize,
}

impl Default for SurfaceRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SurfaceRegistry {
    /// Creates an empty surface registry with all protocol surfaces disabled by default.
    #[must_use]
    pub fn new() -> Self {
        Self {
            nix_config: NixConfig::default(),
            nix_policy: SurfaceExposurePolicy::default(),
            reapi_config: ReapiConfig::default(),
            reapi_policy: SurfaceExposurePolicy::default(),
            oci_policy: SurfaceExposurePolicy::default(),
            actions_policy: SurfaceExposurePolicy::default(),
            exposure_bundles: BTreeMap::new(),
            reapi_domain_bundles: BTreeMap::new(),
            staging_age: nix_surface::STAGING_LIMIT,
            max_pack: DEFAULT_MAX_SURFACE_PAYLOAD,
        }
    }

    /// Returns the configured exposure policy for `surface`.
    #[must_use]
    pub const fn policy(&self, surface: SurfaceId) -> &SurfaceExposurePolicy {
        match surface {
            SurfaceId::Nix => &self.nix_policy,
            SurfaceId::Reapi => &self.reapi_policy,
            SurfaceId::Oci => &self.oci_policy,
            SurfaceId::Actions => &self.actions_policy,
        }
    }

    /// Returns the loaded [`TokenBundle`] writer for `surface`, if configured.
    #[must_use]
    pub fn exposure_bundle(&self, surface: SurfaceId) -> Option<&TokenBundle> {
        self.exposure_bundles.get(&surface)
    }

    /// Returns the [`TokenBundle`] writer for `(surface, domain)`: for
    /// [`SurfaceId::Reapi`], prefers an explicit per-domain bundle in
    /// [`Self::reapi_domain_bundles`] before falling back to
    /// [`Self::exposure_bundle`].
    #[must_use]
    pub fn exposure_bundle_for_domain(
        &self,
        surface: SurfaceId,
        domain: &Domain,
    ) -> Option<&TokenBundle> {
        if surface == SurfaceId::Reapi
            && let Some(bundle) = self.reapi_domain_bundles.get(domain)
        {
            return Some(bundle);
        }
        self.exposure_bundle(surface)
    }

    /// Returns the effective staging/retention age in seconds for `surface`.
    #[must_use]
    pub const fn effective_staging_age(&self, surface: SurfaceId) -> u64 {
        match self.policy(surface).retention {
            Some(retention) if retention > 0 => retention,
            _ => self.staging_age,
        }
    }

    /// Disables mutations across all mounted protocol surfaces.
    pub const fn set_read_only(&mut self) {
        self.nix_policy.writable = false;
        self.reapi_policy.writable = false;
        self.oci_policy.writable = false;
        self.actions_policy.writable = false;
    }

    /// Returns the effective REAPI exposure policy for `target_domain`.
    #[must_use]
    pub(crate) fn effective_reapi_policy(&self, target_domain: &Domain) -> SurfaceExposurePolicy {
        let mut policy = self.reapi_policy.clone();
        policy.domain = target_domain.clone();
        policy.public_read = self.reapi_policy.public_read && *target_domain == Domain::Public;
        policy.hide_existence =
            self.reapi_policy.hide_existence || matches!(target_domain, Domain::Private(_));
        policy
    }
}

/// Records auth/replay failure metrics on `service` when `err` occurs.
pub(in crate::surfaces) fn record_auth_error_metric(
    service: &TerranedService,
    err: AuthCheckError,
) {
    match err {
        AuthCheckError::ReplayRejected => service.inner.metrics.inc_replay_rejection(),
        AuthCheckError::Unauthenticated | AuthCheckError::Forbidden => {
            service.inner.metrics.inc_auth_rejection();
        }
    }
}

/// Maps a non-`/v1/` HTTP path to the protocol surface that owns it, if any.
#[must_use]
pub(crate) fn route_to_surface(raw_path: &str) -> Option<SurfaceId> {
    if raw_path == "/nix-cache-info"
        || raw_path.starts_with("/nar/")
        || raw_path.starts_with("/realisations/")
        || raw_path.starts_with("/log/")
        || (raw_path.starts_with('/') && raw_path.ends_with(".narinfo"))
    {
        return Some(SurfaceId::Nix);
    }
    if raw_path.starts_with("/build.bazel.remote.execution.v2.")
        || raw_path.starts_with("/google.bytestream.ByteStream/")
    {
        return Some(SurfaceId::Reapi);
    }
    if raw_path == "/v2" || raw_path.starts_with("/v2/") {
        return Some(SurfaceId::Oci);
    }
    if raw_path == "/_apis/artifactcache/cache"
        || raw_path.starts_with("/twirp/github.actions.results.api.v1.CacheService/")
        || raw_path.starts_with("/_terrane/actions-upload/")
        || raw_path.starts_with("/_terrane/actions-download/")
    {
        return Some(SurfaceId::Actions);
    }
    None
}

/// Returns whether `(method, raw_path, raw_query)` is a potentially large
/// protocol-surface upload route that should stream its request body directly
/// to a disk-backed [`StreamedUploadFile`] instead of buffering in RAM up to
/// `max_pack`.
#[must_use]
pub(crate) fn is_streaming_surface_upload(
    method: &Method,
    raw_path: &str,
    raw_query: &str,
) -> bool {
    (*method == Method::PUT && (raw_path.starts_with("/nar/") || raw_path.starts_with("/log/")))
        || (*method == Method::POST && raw_path == "/google.bytestream.ByteStream/Write")
        || (matches!(*method, Method::POST | Method::PUT | Method::PATCH)
            && raw_path.starts_with("/v2/")
            && raw_path.contains("/blobs/uploads"))
        || (*method == Method::PUT
            && raw_path.starts_with("/_terrane/actions-upload/")
            && !raw_query.contains("comp=blocklist"))
}

/// Returns whether a protocol-surface request is a mutating operation that
/// should be forwarded to `--write-gateway` when running in `--read-only`
/// zonal sidecar mode.
#[must_use]
pub(crate) fn is_surface_mutation(surface: SurfaceId, method: &Method, raw_path: &str) -> bool {
    match surface {
        SurfaceId::Nix => matches!(*method, Method::PUT | Method::DELETE),
        SurfaceId::Reapi => matches!(
            raw_path,
            "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs"
                | "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult"
                | "/google.bytestream.ByteStream/Write"
        ),
        SurfaceId::Oci => matches!(
            *method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        ),
        SurfaceId::Actions => {
            matches!(
                raw_path,
                "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry"
                    | "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload"
            ) || raw_path.starts_with("/_terrane/actions-upload/")
        }
    }
}

/// Dispatches an async HTTP request to the matching enabled protocol surface.
///
/// Read routes operate strictly under shared `state.read().await` locks with
/// ranged/streaming pack fetches. Write routes publish direct WAL + delta-pack
/// deltas under per-`(Domain, writer)` locks.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_surface_request(
    service: &TerranedService,
    method: &Method,
    raw_target: &str,
    raw_path: &str,
    raw_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    streamed_body: Option<StreamedUploadFile>,
    precomputed_body_hash: Option<[u8; 32]>,
    now: u64,
    nonce: [u8; 16],
    preverified_writer: Option<SurfaceWriter>,
    preverified_domain: Option<Domain>,
) -> Option<SurfaceDispatch> {
    if raw_path == "/reapi/v2/capabilities" {
        let policy = {
            let state = service.inner.state.read().await;
            state.surfaces.reapi_policy.clone()
        };
        if !policy.enabled {
            return None;
        }
        let mut response = reapi::handle_reapi_capabilities_json(
            service,
            &policy,
            method,
            raw_target,
            headers,
            body,
            precomputed_body_hash,
            now,
            nonce,
            preverified_writer,
            preverified_domain,
        )
        .await;
        apply_private_cache_control(&mut response, &policy.domain);
        return Some(SurfaceDispatch {
            surface: SurfaceId::Reapi,
            response,
        });
    }

    let surface = route_to_surface(raw_path)?;
    let policy = {
        let state = service.inner.state.read().await;
        state.surfaces.policy(surface).clone()
    };
    if !policy.enabled {
        return None;
    }

    match surface {
        SurfaceId::Nix => {
            let mut response = nix::handle_nix(
                service,
                &policy,
                method,
                raw_target,
                raw_path,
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
            apply_private_cache_control(&mut response, &policy.domain);
            Some(SurfaceDispatch { surface, response })
        }
        SurfaceId::Reapi => {
            let (mut response, resolved_domain) = reapi::handle_reapi_grpc(
                service,
                method,
                raw_target,
                raw_path,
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
            apply_private_cache_control(&mut response, &resolved_domain);
            Some(SurfaceDispatch { surface, response })
        }
        SurfaceId::Oci => {
            let mut response = oci::handle_oci(
                service,
                &policy,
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
            apply_private_cache_control(&mut response, &policy.domain);
            Some(SurfaceDispatch { surface, response })
        }
        SurfaceId::Actions => {
            let mut response = actions::handle_actions(
                service,
                &policy,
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
            apply_private_cache_control(&mut response, &policy.domain);
            Some(SurfaceDispatch { surface, response })
        }
    }
}

/// Builds a surface-appropriate 500/gRPC-INTERNAL error response when durable
/// object-store persistence fails after a surface mutation was validated.
pub(crate) fn persistence_failure_response(surface: SurfaceId, domain: &Domain) -> Response<Body> {
    let mut resp = match surface {
        SurfaceId::Reapi => grpc_error(GRPC_INTERNAL, "failed to persist mutation"),
        SurfaceId::Oci => oci_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "UNKNOWN",
            "failed to persist mutation",
        ),
        SurfaceId::Actions => twirp_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "failed to persist mutation",
        ),
        SurfaceId::Nix => status_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "text/plain",
            b"failed to persist mutation".to_vec(),
        ),
    };
    apply_private_cache_control(&mut resp, domain);
    resp
}
