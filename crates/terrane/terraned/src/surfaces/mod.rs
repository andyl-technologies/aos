//! Protocol surface adapters (Nix binary cache, REAPI v2 gRPC, OCI Distribution
//! v1.1, and GitHub Actions Cache v2) hosted by `terraned`.
//!
//! Every surface request passes through [`SurfaceExposurePolicy`] authorization:
//! mutating calls always require a valid `Authorization: Terrane` token plus a
//! request-bound `Terrane-Proof` carrying [`terrane_authz::Verb::Commit`], while
//! read calls require [`terrane_authz::Verb::Read`] unless the exposure is
//! explicitly configured for public read-only access.
//!
//! # Module map
//!
//! - `auth`: cryptographic request verification ([`SurfaceAuthContext`]),
//!   private `Cache-Control` enforcement, and HTTP response helpers.
//! - `nix`: Nix binary-cache HTTP adapter.
//! - `reapi`: REAPI v2 gRPC/protobuf framing and CAS/ActionCache/ByteStream
//!   handlers.
//! - `oci`: OCI Distribution Spec v1.1 registry handlers.
//! - `actions`: GitHub Actions Cache v1/v2 Twirp + Azure BlockBlob handlers.

mod actions;
mod auth;
mod nix;
mod oci;
mod reapi;

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{HeaderMap, Method, Response, StatusCode};
use terrane_cache_core::layout::InMemoryContents;
use terrane_cache_core::side::{side_of, time_of, used_at};
use terrane_core::base::Digest;
use terrane_core::refs::RefName;
use terrane_core::tree::Node;
use terrane_format::domain::Domain;
use terrane_surfaces::actions::{self as actions_surface, Upload as ActionsUpload};
use terrane_surfaces::nix::{self as nix_surface, Config as NixConfig, NixState};
use terrane_surfaces::reapi::Config as ReapiConfig;
use terrane_surfaces::reapi_proto::GRPC_INTERNAL;

use self::actions::twirp_error;
use self::auth::{apply_private_cache_control, status_response};
use self::oci::oci_error_response;
use self::reapi::grpc_error;

pub use self::auth::SurfaceAuthContext;
pub use self::reapi::{decode_grpc_frames, encode_grpc_frame, encode_grpc_frame_raw};

/// Default maximum payload size per upload session or decompressed blob (128 MiB).
pub(super) const DEFAULT_MAX_SURFACE_PAYLOAD: usize = 128 * 1024 * 1024;

/// Maximum number of concurrent upload sessions per protocol surface.
pub(super) const MAX_UPLOAD_SESSIONS_PER_SURFACE: usize = 256;

/// Access-control and retention policy attached to one mounted protocol surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceExposurePolicy {
    /// Whether this protocol surface is explicitly enabled by configuration.
    pub enabled: bool,
    /// Disclosure domain authorized by tokens targeting this surface.
    pub domain: Domain,
    /// Optional ref path components (e.g. `["heads", "cache"]`) bound to this exposure.
    pub ref_path: Option<Vec<Vec<u8>>>,
    /// Whether unauthenticated read requests are allowed (true only for public exposures).
    pub public_read: bool,
    /// Whether mutating requests are permitted on this exposure.
    pub writable: bool,
    /// Optional per-surface retention / staging age override in seconds from
    /// [`terrane_config::Exposure::retention`].
    pub retention: Option<u64>,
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
            hide_existence: false,
        }
    }
}

/// Returns the default Terrane ref path components backing `surface` when no
/// explicit ref path is configured on [`SurfaceExposurePolicy`].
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

    /// Returns the lowercase identifier used in Prometheus labels and commit messages.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nix => "nix",
            Self::Reapi => "reapi",
            Self::Oci => "oci",
            Self::Actions => "actions",
        }
    }

    /// Returns the default Terrane ref name used when no explicit ref is bound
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
}

/// Authenticated writer metadata captured during a mutating surface request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceWriter {
    /// Domain-separated BLAKE3 identifier of the authorizing token.
    pub token_id: Digest,
    /// UTF-8 subject recorded on the authorizing token's root block.
    pub author: String,
}

/// One staged Nix NAR entry `(nar_hash, nar_bytes, staged_at)`.
pub type StagedNixNar = (Vec<u8>, Vec<u8>, u64);

/// One staged Nix narinfo entry `(narinfo_bytes, staged_at)`.
pub type StagedNixInfo = (Vec<u8>, u64);

/// Recorded commit timestamps keyed by `(version, normalized_key)` for Actions Cache restore ordering.
pub type ActionsEntryTimes = BTreeMap<(Vec<u8>, Vec<u8>), u64>;

/// Snapshot of pre-mutation surface state used to roll back in-memory mutations
/// if durable persistence fails or must retry after a CAS conflict.
#[derive(Debug, Clone)]
pub struct SurfaceRollback {
    /// Pre-mutation canonical Terrane tree.
    pub prev_tree: Node,
    /// Pre-mutation Nix staged archives (when `surface == SurfaceId::Nix`).
    pub prev_nix_nars: Option<Vec<StagedNixNar>>,
    /// Pre-mutation Nix staged narinfos (when `surface == SurfaceId::Nix`).
    pub prev_nix_infos: Option<Vec<StagedNixInfo>>,
    /// REAPI ByteStream upload session consumed during finalizing write.
    pub restored_reapi_upload: Option<(String, ReapiUploadSession)>,
    /// OCI blob upload session consumed during finalizing PUT.
    pub restored_oci_upload: Option<(String, OciUploadSession)>,
    /// Actions upload session consumed during `FinalizeCacheEntryUpload`.
    pub restored_actions_upload: Option<(u64, ActionsUploadSession)>,
    /// Pre-mutation `actions_entry_times` map (when `surface == SurfaceId::Actions`).
    pub prev_actions_entry_times: Option<ActionsEntryTimes>,
}

/// Result of dispatching one HTTP request to a mounted protocol surface.
pub struct SurfaceDispatch {
    /// Which protocol surface handled the request.
    pub surface: SurfaceId,
    /// HTTP response produced by the surface adapter.
    pub response: Response<Body>,
    /// Whether the surface's canonical Terrane tree changed during handling.
    pub tree_changed: bool,
    /// Snapshot of pre-mutation surface state (present only when `tree_changed`
    /// is `true`), used to roll back in-memory state if durable persistence
    /// fails or retries.
    pub rollback: Option<SurfaceRollback>,
    /// Authoring token metadata if the request carried a verified token.
    pub writer: Option<SurfaceWriter>,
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
    /// Nix binary-cache staging state and canonical tree.
    pub nix_state: NixState,
    /// Content store backing the Nix surface tree.
    pub nix_contents: InMemoryContents,
    /// Authorization policy for the Nix surface.
    pub nix_policy: SurfaceExposurePolicy,

    /// REAPI v2 instance configuration.
    pub reapi_config: ReapiConfig,
    /// Canonical tree backing the REAPI v2 CAS and Action Cache.
    pub reapi_tree: Node,
    /// Content store backing the REAPI surface tree.
    pub reapi_contents: InMemoryContents,
    /// Active REAPI ByteStream uploads keyed by `resource_name`.
    pub reapi_uploads: BTreeMap<String, ReapiUploadSession>,
    /// Authorization policy for the REAPI surface.
    pub reapi_policy: SurfaceExposurePolicy,

    /// Canonical tree backing the OCI Distribution v1.1 surface.
    pub oci_tree: Node,
    /// Content store backing the OCI surface tree.
    pub oci_contents: InMemoryContents,
    /// Active chunked OCI blob upload sessions keyed by session UUID.
    pub oci_uploads: BTreeMap<String, OciUploadSession>,
    /// Authorization policy for the OCI surface.
    pub oci_policy: SurfaceExposurePolicy,

    /// Canonical tree backing the GitHub Actions Cache v2 surface.
    pub actions_tree: Node,
    /// Content store backing the Actions surface tree.
    pub actions_contents: InMemoryContents,
    /// Active Actions upload reservations keyed by numeric upload ID.
    pub actions_uploads: BTreeMap<u64, ActionsUploadSession>,
    /// Download tokens keyed by numeric download ID.
    pub actions_downloads: BTreeMap<u64, ActionsDownloadEntry>,
    /// Recorded commit timestamps per `(version, normalized_key)` for accurate restore ordering.
    pub actions_entry_times: BTreeMap<(Vec<u8>, Vec<u8>), u64>,
    /// Next monotonically increasing Actions upload/download ID.
    pub next_actions_id: u64,
    /// Authorization policy for the Actions surface.
    pub actions_policy: SurfaceExposurePolicy,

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
        let nix_config = NixConfig::default();
        let nix_contents = InMemoryContents::default();
        let nix_state = NixState::new(&nix_config, &nix_contents, Node::empty_dir(), 0);
        Self {
            nix_config,
            nix_state,
            nix_contents,
            nix_policy: SurfaceExposurePolicy::default(),
            reapi_config: ReapiConfig::default(),
            reapi_tree: Node::empty_dir(),
            reapi_contents: InMemoryContents::default(),
            reapi_uploads: BTreeMap::new(),
            reapi_policy: SurfaceExposurePolicy::default(),
            oci_tree: Node::empty_dir(),
            oci_contents: InMemoryContents::default(),
            oci_uploads: BTreeMap::new(),
            oci_policy: SurfaceExposurePolicy::default(),
            actions_tree: Node::empty_dir(),
            actions_contents: InMemoryContents::default(),
            actions_uploads: BTreeMap::new(),
            actions_downloads: BTreeMap::new(),
            actions_entry_times: BTreeMap::new(),
            next_actions_id: 1,
            actions_policy: SurfaceExposurePolicy::default(),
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

    /// Returns the effective staging/retention age in seconds for `surface`,
    /// honoring a positive [`SurfaceExposurePolicy::retention`] override when
    /// configured and falling back to [`Self::staging_age`] otherwise.
    #[must_use]
    pub const fn effective_staging_age(&self, surface: SurfaceId) -> u64 {
        match self.policy(surface).retention {
            Some(retention) if retention > 0 => retention,
            _ => self.staging_age,
        }
    }

    /// Disables mutations across all mounted protocol surfaces (used when the
    /// backing store is opened read-only).
    pub const fn set_read_only(&mut self) {
        self.nix_policy.writable = false;
        self.reapi_policy.writable = false;
        self.oci_policy.writable = false;
        self.actions_policy.writable = false;
    }

    /// Resolves the canonical Terrane [`RefName`] backing `surface`, derived
    /// from its [`SurfaceExposurePolicy::ref_path`] or defaulting to
    /// `heads/surface/<name>`.
    #[must_use]
    pub fn storage_ref_name(&self, surface: SurfaceId) -> Option<RefName> {
        if let Some(parts) = &self.policy(surface).ref_path {
            let mut joined = Vec::new();
            for (idx, part) in parts.iter().enumerate() {
                if idx > 0 {
                    joined.push(b'/');
                }
                joined.extend_from_slice(part);
            }
            if let Ok(name) = RefName::parse_bytes(&joined) {
                return Some(name);
            }
        }
        RefName::parse(surface.default_ref_name_str()).ok()
    }

    /// Returns a read-only reference to the canonical Terrane tree backing `surface`.
    #[must_use]
    pub const fn tree(&self, surface: SurfaceId) -> &Node {
        match surface {
            SurfaceId::Nix => &self.nix_state.tree,
            SurfaceId::Reapi => &self.reapi_tree,
            SurfaceId::Oci => &self.oci_tree,
            SurfaceId::Actions => &self.actions_tree,
        }
    }

    /// Returns mutable references to the canonical tree and content store backing `surface`.
    pub fn tree_and_contents_mut(
        &mut self,
        surface: SurfaceId,
    ) -> (&mut Node, &mut InMemoryContents) {
        match surface {
            SurfaceId::Nix => (&mut self.nix_state.tree, &mut self.nix_contents),
            SurfaceId::Reapi => (&mut self.reapi_tree, &mut self.reapi_contents),
            SurfaceId::Oci => (&mut self.oci_tree, &mut self.oci_contents),
            SurfaceId::Actions => (&mut self.actions_tree, &mut self.actions_contents),
        }
    }

    /// Hydrates `surface` from a persisted Terrane tree and its backing file
    /// contents, rebuilding surface-specific secondary indexes while preserving
    /// in-flight staged Nix uploads and populating Actions entry timestamps.
    pub fn hydrate_surface(
        &mut self,
        surface: SurfaceId,
        tree: Node,
        contents: InMemoryContents,
        commit_time: u64,
    ) {
        match surface {
            SurfaceId::Nix => {
                let prev_nars = std::mem::take(&mut self.nix_state.nars);
                let prev_infos = std::mem::take(&mut self.nix_state.infos);
                self.nix_contents = contents;
                let mut next =
                    NixState::new(&self.nix_config, &self.nix_contents, tree, commit_time);
                next.nars = prev_nars;
                next.infos = prev_infos;
                self.nix_state = next;
            }
            SurfaceId::Reapi => {
                self.reapi_contents = contents;
                self.reapi_tree = tree;
            }
            SurfaceId::Oci => {
                self.oci_contents = contents;
                self.oci_tree = tree;
            }
            SurfaceId::Actions => {
                self.actions_contents = contents;
                self.actions_tree = tree;
                let side = side_of(&self.actions_contents, &self.actions_tree).unwrap_or_default();
                let live_entries =
                    actions_surface::actions_entries(&self.actions_contents, &self.actions_tree);
                let prev_times = std::mem::take(&mut self.actions_entry_times);
                for entry in live_entries {
                    let key_pair = (entry.version.clone(), entry.key.clone());
                    let path = entry.path();
                    let side_ts = time_of(true, &side, &path).max(used_at(&side, &path));
                    let ts = if side_ts > 0 {
                        side_ts
                    } else {
                        prev_times.get(&key_pair).copied().unwrap_or(commit_time)
                    };
                    self.actions_entry_times.insert(key_pair, ts);
                }
            }
        }
    }

    /// Applies an already-built committed tree to `surface` without dropping
    /// in-flight Nix staging buffers.
    pub fn apply_committed_tree(&mut self, surface: SurfaceId, committed_tree: Node, now: u64) {
        match surface {
            SurfaceId::Nix => {
                let prev_nars = std::mem::take(&mut self.nix_state.nars);
                let prev_infos = std::mem::take(&mut self.nix_state.infos);
                let mut next =
                    NixState::new(&self.nix_config, &self.nix_contents, committed_tree, now);
                next.nars = prev_nars;
                next.infos = prev_infos;
                self.nix_state = next;
            }
            SurfaceId::Reapi => {
                self.reapi_tree = committed_tree;
            }
            SurfaceId::Oci => {
                self.oci_tree = committed_tree;
            }
            SurfaceId::Actions => {
                self.actions_tree = committed_tree;
            }
        }
    }

    /// Restores `surface`'s canonical tree to `prev_tree` after a failed
    /// durable persistence attempt without discarding in-flight Nix staging
    /// uploads.
    pub fn rollback_tree(&mut self, surface: SurfaceId, prev_tree: Node, now: u64) {
        self.apply_committed_tree(surface, prev_tree, now);
    }

    /// Restores full pre-mutation state for `surface` (tree, Nix staging
    /// buffers, consumed upload sessions, and Actions timestamps) after a
    /// failed or retried durable persistence attempt.
    pub fn rollback_surface(&mut self, surface: SurfaceId, rollback: SurfaceRollback, now: u64) {
        match surface {
            SurfaceId::Nix => {
                let fallback_nars = std::mem::take(&mut self.nix_state.nars);
                let fallback_infos = std::mem::take(&mut self.nix_state.infos);
                let mut next = NixState::new(
                    &self.nix_config,
                    &self.nix_contents,
                    rollback.prev_tree,
                    now,
                );
                next.nars = rollback.prev_nix_nars.unwrap_or(fallback_nars);
                next.infos = rollback.prev_nix_infos.unwrap_or(fallback_infos);
                self.nix_state = next;
            }
            SurfaceId::Reapi => {
                self.reapi_tree = rollback.prev_tree;
                if let Some((resource, session)) = rollback.restored_reapi_upload {
                    self.reapi_uploads.insert(resource, session);
                }
            }
            SurfaceId::Oci => {
                self.oci_tree = rollback.prev_tree;
                if let Some((uuid, session)) = rollback.restored_oci_upload {
                    self.oci_uploads.insert(uuid, session);
                }
            }
            SurfaceId::Actions => {
                self.actions_tree = rollback.prev_tree;
                if let Some(prev_times) = rollback.prev_actions_entry_times {
                    self.actions_entry_times = prev_times;
                }
                if let Some((upload_id, session)) = rollback.restored_actions_upload {
                    self.actions_uploads.insert(upload_id, session);
                }
            }
        }
    }

    /// Drops expired upload sessions and download tokens older than each
    /// surface's effective staging/retention age.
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

    /// Attempts to handle a raw HTTP request on one of the configured protocol
    /// surfaces, returning `None` if the path does not belong to any enabled
    /// surface.
    #[allow(clippy::too_many_arguments)]
    pub fn try_handle<F>(
        &mut self,
        method: &Method,
        raw_target: &str,
        raw_path: &str,
        raw_query: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_, F>,
    ) -> Option<Response<Body>>
    where
        F: Fn(&Domain, &[Vec<u8>]) -> u64,
    {
        self.try_handle_detailed(method, raw_target, raw_path, raw_query, headers, body, auth)
            .map(|dispatch| dispatch.response)
    }

    /// Dispatches a raw HTTP request to one of the enabled protocol surfaces,
    /// returning `None` when the path does not match an enabled surface.
    #[allow(clippy::too_many_arguments)]
    pub fn try_handle_detailed<F>(
        &mut self,
        method: &Method,
        raw_target: &str,
        raw_path: &str,
        raw_query: &str,
        headers: &HeaderMap,
        body: &[u8],
        auth: &mut SurfaceAuthContext<'_, F>,
    ) -> Option<SurfaceDispatch>
    where
        F: Fn(&Domain, &[Vec<u8>]) -> u64,
    {
        if raw_path == "/reapi/v2/capabilities" {
            if !self.reapi_policy.enabled {
                return None;
            }
            let mut response =
                self.handle_reapi_capabilities_json(method, raw_target, headers, body, auth);
            apply_private_cache_control(&mut response, &self.reapi_policy.domain);
            return Some(SurfaceDispatch {
                surface: SurfaceId::Reapi,
                response,
                tree_changed: false,
                rollback: None,
                writer: None,
            });
        }

        let surface = route_to_surface(raw_path)?;
        if !self.policy(surface).enabled {
            return None;
        }

        let maybe_mutating = is_potentially_mutating(surface, method, raw_path);
        let prev_tree = maybe_mutating.then(|| self.tree(surface).clone());
        let prev_nix_nars =
            (maybe_mutating && surface == SurfaceId::Nix).then(|| self.nix_state.nars.clone());
        let prev_nix_infos =
            (maybe_mutating && surface == SurfaceId::Nix).then(|| self.nix_state.infos.clone());
        let prev_actions_entry_times = (maybe_mutating && surface == SurfaceId::Actions)
            .then(|| self.actions_entry_times.clone());

        let mut writer = None;
        let mut restored_reapi_upload: Option<(String, ReapiUploadSession)> = None;
        let mut restored_oci_upload: Option<(String, OciUploadSession)> = None;
        let mut restored_actions_upload: Option<(u64, ActionsUploadSession)> = None;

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
            SurfaceId::Reapi => self.handle_reapi_grpc(
                method,
                raw_target,
                raw_path,
                headers,
                body,
                auth,
                &mut writer,
                &mut restored_reapi_upload,
            ),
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

        let domain = self.policy(surface).domain.clone();
        apply_private_cache_control(&mut response, &domain);

        let tree_changed = prev_tree
            .as_ref()
            .is_some_and(|prev| prev != self.tree(surface));
        let rollback = if tree_changed {
            prev_tree.map(|prev| SurfaceRollback {
                prev_tree: prev,
                prev_nix_nars,
                prev_nix_infos,
                restored_reapi_upload,
                restored_oci_upload,
                restored_actions_upload,
                prev_actions_entry_times,
            })
        } else {
            None
        };
        Some(SurfaceDispatch {
            surface,
            response,
            tree_changed,
            rollback,
            writer,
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

/// Returns whether a request routed to `surface` may mutate its canonical tree
/// and therefore needs persistence serialization and rollback snapshots.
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

/// Builds a protocol-appropriate error response when durable persistence of a
/// surface tree mutation fails, attaching `Cache-Control: private, no-store`
/// for private-domain exposures.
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
