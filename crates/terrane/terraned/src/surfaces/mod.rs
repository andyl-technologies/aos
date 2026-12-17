//! Protocol surface adapters (Nix binary cache, REAPI v2 gRPC, OCI Distribution
//! v1.1, and GitHub Actions Cache v2) hosted by `terraned`.
//!
//! Every surface request passes through [`SurfaceExposurePolicy`] authorization:
//! mutating calls require a valid `Authorization: Terrane` token plus a
//! request-bound `Terrane-Proof` carrying [`terrane_authz::Verb::Commit`], while
//! read calls require [`terrane_authz::Verb::Read`] unless the exposure is
//! explicitly configured for public read-only access. Durable persistence writes
//! blobs into content-addressed packs and catalog metadata into the unified L0
//! WAL signed by each exposure's [`TokenBundle`].

mod actions;
mod auth;
mod nix;
mod oci;
mod reapi;

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{HeaderMap, Method, Response, StatusCode};
use terrane_authz::TokenBundle;
use terrane_catalog::{FreshnessMode, Selector};
use terrane_core::base::Digest;
use terrane_format::domain::Domain;
use terrane_surfaces::actions::{CatalogState as ActionsCatalogState, Upload as ActionsUpload};
use terrane_surfaces::nix::{
    self as nix_surface, Config as NixConfig, ServeState as NixServeState,
};
use terrane_surfaces::oci::CatalogState as OciCatalogState;
use terrane_surfaces::reapi::{CatalogState as ReapiCatalogState, Config as ReapiConfig};
use terrane_surfaces::reapi_proto::GRPC_INTERNAL;

use self::actions::twirp_error;
use self::auth::{apply_private_cache_control, status_response};
use self::oci::oci_error_response;
use self::reapi::{ReapiDispatchOut, grpc_error};

pub use self::auth::SurfaceAuthContext;
pub(crate) use self::auth::preverify_surface_auth;
pub use self::reapi::{decode_grpc_frames, encode_grpc_frame, encode_grpc_frame_raw};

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
}

/// Snapshot of pre-mutation surface state used both to compute exact WAL
/// persistence deltas and to roll back in-memory mutations if durable
/// persistence fails or must retry after a WAL sequence conflict.
#[derive(Debug, Clone)]
pub struct SurfaceRollback {
    /// Pre-mutation Nix surface state.
    pub prev_nix_state: Option<NixServeState>,
    /// Pre-mutation REAPI catalog state (either the default exposure domain in
    /// [`SurfaceRegistry::reapi_state`] or the targeted non-default entry in
    /// [`SurfaceRegistry::reapi_domain_states`]).
    pub prev_reapi_state: Option<ReapiCatalogState>,
    /// Key into [`SurfaceRegistry::reapi_domain_states`] when a REAPI mutation
    /// targeted a non-default disclosure domain (`None` for the default domain).
    pub reapi_domain_key: Option<String>,
    /// Whether `reapi_domain_key` already existed in
    /// [`SurfaceRegistry::reapi_domain_states`] before the mutation. When
    /// `false`, rollback removes the newly inserted entry rather than leaving
    /// an empty domain state behind.
    pub reapi_domain_existed: bool,
    /// Pre-mutation OCI catalog state.
    pub prev_oci_state: Option<OciCatalogState>,
    /// Pre-mutation Actions catalog state.
    pub prev_actions_state: Option<ActionsCatalogState>,
    /// REAPI ByteStream upload session consumed during finalizing write.
    pub restored_reapi_upload: Option<(String, ReapiUploadSession)>,
    /// OCI blob upload session consumed during finalizing PUT.
    pub restored_oci_upload: Option<(String, OciUploadSession)>,
    /// Actions upload session consumed during `FinalizeCacheEntryUpload`.
    pub restored_actions_upload: Option<(String, ActionsUploadSession)>,
}

/// Result of dispatching one HTTP request to a mounted protocol surface.
pub struct SurfaceDispatch {
    /// Which protocol surface handled the request.
    pub surface: SurfaceId,
    /// HTTP response produced by the surface adapter.
    pub response: Response<Body>,
    /// Whether the surface's canonical state changed during handling.
    pub state_changed: bool,
    /// Snapshot of pre-mutation surface state (present only when `state_changed`
    /// is `true`).
    pub rollback: Option<SurfaceRollback>,
    /// Authoring token metadata if the request carried a verified token.
    pub writer: Option<SurfaceWriter>,
    /// Resolved target disclosure [`Domain`] for this dispatch (always set for
    /// multi-domain [`SurfaceId::Reapi`] requests and for all mounted surfaces).
    pub target_domain: Option<Domain>,
}

/// Active REAPI v2 ByteStream upload session.
#[derive(Debug, Clone)]
pub struct ReapiUploadSession {
    /// Accumulated uploaded bytes.
    pub data: Vec<u8>,
    /// Creation timestamp in Unix seconds.
    pub created_at: u64,
}

/// Active chunked OCI blob upload session.
#[derive(Debug, Clone)]
pub struct OciUploadSession {
    /// Repository name (`library/app`).
    pub repo: String,
    /// Accumulated uploaded bytes.
    pub data: Vec<u8>,
    /// Creation timestamp in Unix seconds.
    pub created_at: u64,
}

/// Active GitHub Actions v2 upload session wrapping [`ActionsUpload`].
#[derive(Debug, Clone)]
pub struct ActionsUploadSession {
    /// Staged block-addressed upload.
    pub upload: ActionsUpload,
    /// Monotonic Twirp `entry_id` returned upon finalization.
    pub entry_id: u64,
    /// Authorizing writer token identifier that created this upload session.
    pub writer_token_id: Digest,
    /// Committed ordered block list from `comp=blocklist`, if received.
    pub block_list: Option<Vec<Vec<u8>>>,
    /// Insertion-order list of staged block IDs for fallback if `blocklist` is omitted.
    pub staged_order: Vec<Vec<u8>>,
    /// Per-block byte sizes tracked to enforce aggregate session size limits.
    pub block_sizes: BTreeMap<Vec<u8>, usize>,
    /// Aggregate bytes currently staged across all blocks in this session.
    pub staged_bytes: usize,
    /// Creation timestamp in Unix seconds.
    pub created_at: u64,
}

/// Issued GitHub Actions v2 download token entry.
#[derive(Debug, Clone)]
pub struct ActionsDownloadEntry {
    /// 64-char hex cache version.
    pub version: Vec<u8>,
    /// Normalized lowercase cache key.
    pub norm_key: Vec<u8>,
    /// Creation timestamp in Unix seconds.
    pub created_at: u64,
}

/// Mutable state backing all protocol surfaces mounted on `terraned`.
#[derive(Debug, Clone)]
pub struct SurfaceRegistry {
    /// Nix binary-cache configuration.
    pub nix_config: NixConfig,
    /// Unified Nix WAL/L1 serving state.
    pub nix_state: NixServeState,
    /// Authorization policy for the Nix surface.
    pub nix_policy: SurfaceExposurePolicy,

    /// REAPI v2 instance configuration.
    pub reapi_config: ReapiConfig,
    /// Unified REAPI WAL/L1 catalog state backing the default REAPI v2 instance.
    pub reapi_state: ReapiCatalogState,
    /// Per-disclosure-domain isolated REAPI v2 catalog states (`"private/<name>"`)
    /// so multi-tenant sandboxes never share CAS or ActionCache entries across domains.
    pub reapi_domain_states: BTreeMap<String, ReapiCatalogState>,
    /// Active REAPI ByteStream uploads keyed by `resource_name`.
    pub reapi_uploads: BTreeMap<String, ReapiUploadSession>,
    /// Authorization policy for the REAPI surface.
    pub reapi_policy: SurfaceExposurePolicy,

    /// Unified OCI WAL/L1 catalog state.
    pub oci_state: OciCatalogState,
    /// Active chunked OCI blob upload sessions keyed by session UUID.
    pub oci_uploads: BTreeMap<String, OciUploadSession>,
    /// Authorization policy for the OCI surface.
    pub oci_policy: SurfaceExposurePolicy,

    /// Unified GitHub Actions WAL/L1 catalog state.
    pub actions_state: ActionsCatalogState,
    /// Active Actions upload reservations keyed by unpredictable hex upload token.
    pub actions_uploads: BTreeMap<String, ActionsUploadSession>,
    /// Download tokens keyed by unpredictable hex download token.
    pub actions_downloads: BTreeMap<String, ActionsDownloadEntry>,
    /// Next monotonically increasing Actions Twirp `entry_id`.
    pub next_actions_id: u64,
    /// Authorization policy for the Actions surface.
    pub actions_policy: SurfaceExposurePolicy,

    /// Loaded [`TokenBundle`] writers keyed by [`SurfaceId`], loaded from each
    /// exposure's `token_file` (or configured explicitly in tests).
    pub exposure_bundles: BTreeMap<SurfaceId, TokenBundle>,

    /// Optional per-disclosure-domain [`TokenBundle`] writers for
    /// [`SurfaceId::Reapi`] (`--reapi-domain-token <domain>=<path>`), enabling
    /// least-privilege single-domain WAL signing tokens alongside the default
    /// REAPI exposure token.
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
            nix_state: NixServeState::default(),
            nix_policy: SurfaceExposurePolicy::default(),
            reapi_config: ReapiConfig::default(),
            reapi_state: ReapiCatalogState::default(),
            reapi_domain_states: BTreeMap::new(),
            reapi_uploads: BTreeMap::new(),
            reapi_policy: SurfaceExposurePolicy::default(),
            oci_state: OciCatalogState::empty(),
            oci_uploads: BTreeMap::new(),
            oci_policy: SurfaceExposurePolicy::default(),
            actions_state: ActionsCatalogState::empty(),
            actions_uploads: BTreeMap::new(),
            actions_downloads: BTreeMap::new(),
            next_actions_id: 1,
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

    /// Restores full pre-mutation state for `surface` after a failed durable
    /// persistence attempt.
    pub fn rollback_surface(&mut self, surface: SurfaceId, rollback: SurfaceRollback) {
        match surface {
            SurfaceId::Nix => {
                if let Some(prev) = rollback.prev_nix_state {
                    self.nix_state = prev;
                }
            }
            SurfaceId::Reapi => {
                if let Some(domain_key) = rollback.reapi_domain_key {
                    if rollback.reapi_domain_existed {
                        if let Some(prev) = rollback.prev_reapi_state {
                            self.reapi_domain_states.insert(domain_key, prev);
                        }
                    } else {
                        self.reapi_domain_states.remove(&domain_key);
                    }
                } else if let Some(prev) = rollback.prev_reapi_state {
                    self.reapi_state = prev;
                }
                if let Some((resource, session)) = rollback.restored_reapi_upload {
                    self.reapi_uploads.insert(resource, session);
                }
            }
            SurfaceId::Oci => {
                if let Some(prev) = rollback.prev_oci_state {
                    self.oci_state = prev;
                }
                if let Some((uuid, session)) = rollback.restored_oci_upload {
                    self.oci_uploads.insert(uuid, session);
                }
            }
            SurfaceId::Actions => {
                if let Some(prev) = rollback.prev_actions_state {
                    self.actions_state = prev;
                }
                if let Some((upload_token, session)) = rollback.restored_actions_upload {
                    self.actions_uploads.insert(upload_token, session);
                }
            }
        }
    }

    /// Restores only consumed upload sessions from `rollback` without clobbering
    /// catalog state (used when a concurrent store refresh has already advanced
    /// `TerranedState` and surfaces are about to be re-hydrated from fresher data).
    pub(crate) fn restore_consumed_uploads(
        &mut self,
        surface: SurfaceId,
        rollback: SurfaceRollback,
    ) {
        match surface {
            SurfaceId::Nix => {}
            SurfaceId::Reapi => {
                if let Some((resource, session)) = rollback.restored_reapi_upload {
                    self.reapi_uploads.insert(resource, session);
                }
            }
            SurfaceId::Oci => {
                if let Some((uuid, session)) = rollback.restored_oci_upload {
                    self.oci_uploads.insert(uuid, session);
                }
            }
            SurfaceId::Actions => {
                if let Some((upload_token, session)) = rollback.restored_actions_upload {
                    self.actions_uploads.insert(upload_token, session);
                }
            }
        }
    }

    /// Drops expired upload sessions and download tokens.
    pub(super) fn prune_expired(&mut self, now: u64) {
        let now_u128 = u128::from(now);
        let reapi_age = u128::from(self.effective_staging_age(SurfaceId::Reapi));
        let oci_age = u128::from(self.effective_staging_age(SurfaceId::Oci));
        let actions_age = u128::from(self.effective_staging_age(SurfaceId::Actions));
        self.reapi_uploads
            .retain(|_, s| now_u128 < u128::from(s.created_at) + reapi_age);
        self.oci_uploads
            .retain(|_, s| now_u128 < u128::from(s.created_at) + oci_age);
        self.actions_uploads
            .retain(|_, s| now_u128 < u128::from(s.created_at) + actions_age);
        self.actions_downloads
            .retain(|_, e| now_u128 < u128::from(e.created_at) + actions_age);
    }

    /// Attempts to handle a raw HTTP request on one of the configured protocol surfaces.
    #[allow(clippy::too_many_arguments)]
    pub fn try_handle(
        &mut self,
        method: &Method,
        raw_target: &str,
        raw_path: &str,
        raw_query: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_>,
    ) -> Option<Response<Body>> {
        self.try_handle_detailed(method, raw_target, raw_path, raw_query, headers, body, auth)
            .map(|dispatch| dispatch.response)
    }

    /// Dispatches a raw HTTP request to one of the enabled protocol surfaces.
    #[allow(clippy::too_many_arguments)]
    pub fn try_handle_detailed(
        &mut self,
        method: &Method,
        raw_target: &str,
        raw_path: &str,
        raw_query: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_>,
    ) -> Option<SurfaceDispatch> {
        let mut noop_loader = |_domain: &Domain, _domain_key: &str| None;
        self.try_handle_detailed_with_reapi_loader(
            method,
            raw_target,
            raw_path,
            raw_query,
            headers,
            body,
            auth,
            &mut noop_loader,
        )
    }

    /// Dispatches a raw HTTP request to one of the enabled protocol surfaces,
    /// invoking `reapi_loader` lazily after REAPI authorization succeeds when a
    /// non-default disclosure domain is not yet cached in
    /// [`Self::reapi_domain_states`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_handle_detailed_with_reapi_loader(
        &mut self,
        method: &Method,
        raw_target: &str,
        raw_path: &str,
        raw_query: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_>,
        reapi_loader: &mut dyn FnMut(&Domain, &str) -> Option<ReapiCatalogState>,
    ) -> Option<SurfaceDispatch> {
        if raw_path == "/reapi/v2/capabilities" {
            if !self.reapi_policy.enabled {
                return None;
            }
            let target_domain = self.reapi_policy.domain.clone();
            let mut response =
                self.handle_reapi_capabilities_json(method, raw_target, headers, body, auth);
            apply_private_cache_control(&mut response, &target_domain);
            return Some(SurfaceDispatch {
                surface: SurfaceId::Reapi,
                response,
                state_changed: false,
                rollback: None,
                writer: None,
                target_domain: Some(target_domain),
            });
        }

        let surface = route_to_surface(raw_path)?;
        if !self.policy(surface).enabled {
            return None;
        }

        let maybe_mutating = is_potentially_mutating(surface, method, raw_path);
        let prev_nix_state =
            (maybe_mutating && surface == SurfaceId::Nix).then(|| self.nix_state.clone());
        let mut prev_reapi_state: Option<ReapiCatalogState> = None;
        let mut reapi_domain_key: Option<String> = None;
        let mut reapi_domain_existed = false;
        let prev_oci_state =
            (maybe_mutating && surface == SurfaceId::Oci).then(|| self.oci_state.clone());
        let prev_actions_state =
            (maybe_mutating && surface == SurfaceId::Actions).then(|| self.actions_state.clone());

        let mut writer = None;
        let mut restored_reapi_upload: Option<(String, ReapiUploadSession)> = None;
        let mut restored_oci_upload: Option<(String, OciUploadSession)> = None;
        let mut restored_actions_upload: Option<(String, ActionsUploadSession)> = None;

        let mut resolved_domain = self.policy(surface).domain.clone();
        let mut response = match surface {
            SurfaceId::Nix => self.handle_nix(
                method,
                raw_target,
                raw_path,
                headers,
                body,
                auth,
                &mut writer,
            ),
            SurfaceId::Reapi => {
                let mut reapi_out = ReapiDispatchOut::new(resolved_domain.clone());
                let resp = self.handle_reapi_grpc(
                    method,
                    raw_target,
                    raw_path,
                    headers,
                    body,
                    auth,
                    reapi_loader,
                    &mut reapi_out,
                );
                writer = reapi_out.writer;
                restored_reapi_upload = reapi_out.restored_upload;
                resolved_domain = reapi_out.resolved_domain;
                prev_reapi_state = reapi_out.prev_state;
                reapi_domain_key = reapi_out.domain_key;
                reapi_domain_existed = reapi_out.domain_existed;
                resp
            }
            SurfaceId::Oci => self.handle_oci(
                method,
                raw_target,
                raw_path,
                raw_query,
                headers,
                body,
                auth,
                &mut writer,
                &mut restored_oci_upload,
            ),
            SurfaceId::Actions => self.handle_actions(
                method,
                raw_target,
                raw_path,
                raw_query,
                headers,
                body,
                auth,
                &mut writer,
                &mut restored_actions_upload,
            ),
        };

        apply_private_cache_control(&mut response, &resolved_domain);

        let state_changed = match surface {
            SurfaceId::Nix => prev_nix_state
                .as_ref()
                .is_some_and(|prev| prev.entries != self.nix_state.entries),
            SurfaceId::Reapi => prev_reapi_state.as_ref().is_some_and(|prev| {
                let curr = match reapi_domain_key.as_deref() {
                    None => Some(&self.reapi_state),
                    Some(dom) => self.reapi_domain_states.get(dom),
                };
                curr.is_some_and(|curr| {
                    prev.cas_blobs != curr.cas_blobs || prev.ac_results != curr.ac_results
                })
            }),
            SurfaceId::Oci => prev_oci_state.as_ref().is_some_and(|prev| {
                prev.blobs != self.oci_state.blobs
                    || prev.manifests != self.oci_state.manifests
                    || prev.tags != self.oci_state.tags
                    || prev.referrers != self.oci_state.referrers
            }),
            SurfaceId::Actions => prev_actions_state
                .as_ref()
                .is_some_and(|prev| prev.entries != self.actions_state.entries),
        };

        let rollback = state_changed.then_some(SurfaceRollback {
            prev_nix_state,
            prev_reapi_state,
            reapi_domain_key,
            reapi_domain_existed,
            prev_oci_state,
            prev_actions_state,
            restored_reapi_upload,
            restored_oci_upload,
            restored_actions_upload,
        });
        Some(SurfaceDispatch {
            surface,
            response,
            state_changed,
            rollback,
            writer,
            target_domain: Some(resolved_domain),
        })
    }
}

/// Classifies a non-`/v1` request path into its owning [`SurfaceId`], if any.
pub(crate) fn route_to_surface(raw_path: &str) -> Option<SurfaceId> {
    if raw_path.starts_with("/build.bazel.remote.execution.v2.")
        || raw_path.starts_with("/google.bytestream.ByteStream/")
    {
        Some(SurfaceId::Reapi)
    } else if raw_path == "/v2" || raw_path == "/v2/" || raw_path.starts_with("/v2/") {
        Some(SurfaceId::Oci)
    } else if raw_path.starts_with("/twirp/github.actions.results.api.v1.CacheService/")
        || raw_path.starts_with("/_terrane/actions-upload/")
        || raw_path.starts_with("/_terrane/actions-download/")
        || raw_path.starts_with("/_apis/artifactcache/")
    {
        Some(SurfaceId::Actions)
    } else if raw_path == "/nix-cache-info"
        || raw_path.starts_with("/nar/")
        || raw_path.ends_with(".narinfo")
    {
        Some(SurfaceId::Nix)
    } else {
        None
    }
}

/// Returns whether a request routed to `surface` may mutate its state.
pub(crate) fn is_potentially_mutating(surface: SurfaceId, method: &Method, raw_path: &str) -> bool {
    match surface {
        SurfaceId::Nix => matches!(*method, Method::PUT | Method::DELETE),
        SurfaceId::Reapi => {
            *method == Method::POST
                && matches!(
                    raw_path,
                    "/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs"
                        | "/build.bazel.remote.execution.v2.ActionCache/UpdateActionResult"
                        | "/google.bytestream.ByteStream/Write"
                )
        }
        SurfaceId::Oci => matches!(*method, Method::POST | Method::PUT | Method::DELETE),
        SurfaceId::Actions => {
            *method == Method::POST
                && raw_path
                    == "/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload"
        }
    }
}

/// Builds a protocol-appropriate error response when durable persistence fails.
pub(crate) fn persistence_failure_response(surface: SurfaceId, domain: &Domain) -> Response<Body> {
    let mut resp = match surface {
        SurfaceId::Reapi => grpc_error(GRPC_INTERNAL, "failed to persist surface state"),
        SurfaceId::Oci => oci_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "UNAVAILABLE",
            "failed to persist surface state",
        ),
        SurfaceId::Actions => twirp_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "failed to persist surface state",
        ),
        SurfaceId::Nix => status_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "text/plain",
            b"failed to persist surface state".to_vec(),
        ),
    };
    apply_private_cache_control(&mut resp, domain);
    resp
}
