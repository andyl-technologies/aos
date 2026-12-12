//! Protocol surface adapters (Nix binary cache, REAPI v2 gRPC, OCI Distribution
//! v1.1, and GitHub Actions Cache v2) hosted by `terraned`.
//!
//! Every surface request passes through [`SurfaceExposurePolicy`] authorization:
//! mutating calls always require a valid `Authorization: Terrane` token plus a
//! request-bound `Terrane-Proof` carrying [`terrane_authz::Verb::Commit`], while
//! read calls require [`terrane_authz::Verb::Read`] unless the exposure is
//! explicitly configured for public read-only access.

mod actions;
mod auth;
mod nix;
mod oci;
mod reapi;

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{HeaderMap, Method, Response, StatusCode};
use serde::{Deserialize, Serialize};
use terrane_cache_core::layout::{CacheContents as _, InMemoryContents};
use terrane_catalog::GENESIS_HASH;
use terrane_core::base::Digest;
use terrane_core::refs::RefName;
use terrane_core::tree::Node;
use terrane_format::domain::Domain;
use terrane_format::manifest::store_file;
use terrane_surfaces::actions::{CatalogState as ActionsCatalogState, Upload as ActionsUpload};
use terrane_surfaces::nix::{
    self as nix_surface, CatalogEntry as NixCatalogEntry, Config as NixConfig,
    ServeState as NixServeState, StorePath as NixStorePath,
};
use terrane_surfaces::oci::{
    CatalogState as OciCatalogState, ManifestMeta as OciManifestMeta,
    ReferrerMeta as OciReferrerMeta,
};
use terrane_surfaces::reapi::{
    CatalogState as ReapiCatalogState, Config as ReapiConfig, DigestAlg as ReapiDigestAlg,
};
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

const STATE_SNAPSHOT_FILE: &[u8] = b"state.json";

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

/// Snapshot of pre-mutation surface state used to roll back in-memory mutations
/// if durable persistence fails or must retry after a CAS conflict.
#[derive(Debug, Clone)]
pub struct SurfaceRollback {
    /// Pre-mutation canonical Terrane tree.
    pub prev_tree: Node,
    /// Pre-mutation Nix surface state.
    pub prev_nix_state: Option<NixServeState>,
    /// Pre-mutation REAPI catalog state.
    pub prev_reapi_state: Option<ReapiCatalogState>,
    /// Pre-mutation OCI catalog state.
    pub prev_oci_state: Option<OciCatalogState>,
    /// Pre-mutation Actions catalog state.
    pub prev_actions_state: Option<ActionsCatalogState>,
    /// REAPI ByteStream upload session consumed during finalizing write.
    pub restored_reapi_upload: Option<(String, ReapiUploadSession)>,
    /// OCI blob upload session consumed during finalizing PUT.
    pub restored_oci_upload: Option<(String, OciUploadSession)>,
    /// Actions upload session consumed during `FinalizeCacheEntryUpload`.
    pub restored_actions_upload: Option<(u64, ActionsUploadSession)>,
}

/// Result of dispatching one HTTP request to a mounted protocol surface.
pub struct SurfaceDispatch {
    /// Which protocol surface handled the request.
    pub surface: SurfaceId,
    /// HTTP response produced by the surface adapter.
    pub response: Response<Body>,
    /// Whether the surface's canonical state changed during handling.
    pub tree_changed: bool,
    /// Snapshot of pre-mutation surface state (present only when `tree_changed`
    /// is `true`).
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
    /// Unified Nix WAL/L1 serving state.
    pub nix_state: NixServeState,
    /// Projected persistence tree for the Nix surface.
    pub nix_tree: Node,
    /// Content store backing the Nix persistence tree.
    pub nix_contents: InMemoryContents,
    /// Authorization policy for the Nix surface.
    pub nix_policy: SurfaceExposurePolicy,

    /// REAPI v2 instance configuration.
    pub reapi_config: ReapiConfig,
    /// Unified REAPI WAL/L1 catalog state.
    pub reapi_state: ReapiCatalogState,
    /// Projected persistence tree for the REAPI surface.
    pub reapi_tree: Node,
    /// Content store backing the REAPI persistence tree.
    pub reapi_contents: InMemoryContents,
    /// Active REAPI ByteStream uploads keyed by `resource_name`.
    pub reapi_uploads: BTreeMap<String, ReapiUploadSession>,
    /// Authorization policy for the REAPI surface.
    pub reapi_policy: SurfaceExposurePolicy,

    /// Unified OCI WAL/L1 catalog state.
    pub oci_state: OciCatalogState,
    /// Projected persistence tree for the OCI surface.
    pub oci_tree: Node,
    /// Content store backing the OCI persistence tree.
    pub oci_contents: InMemoryContents,
    /// Active chunked OCI blob upload sessions keyed by session UUID.
    pub oci_uploads: BTreeMap<String, OciUploadSession>,
    /// Authorization policy for the OCI surface.
    pub oci_policy: SurfaceExposurePolicy,

    /// Unified GitHub Actions WAL/L1 catalog state.
    pub actions_state: ActionsCatalogState,
    /// Projected persistence tree for the Actions surface.
    pub actions_tree: Node,
    /// Content store backing the Actions persistence tree.
    pub actions_contents: InMemoryContents,
    /// Active Actions upload reservations keyed by numeric upload ID.
    pub actions_uploads: BTreeMap<u64, ActionsUploadSession>,
    /// Download tokens keyed by numeric download ID.
    pub actions_downloads: BTreeMap<u64, ActionsDownloadEntry>,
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

#[derive(Serialize, Deserialize)]
struct NixSnapshotEntry {
    path_hash: Vec<u8>,
    name: Vec<u8>,
    narinfo: Vec<u8>,
    content_id: [u8; 32],
    nar_hash: Vec<u8>,
    nar_size: u64,
    refs: Vec<(Vec<u8>, Vec<u8>, [u8; 32])>,
    payload_hashes: Vec<[u8; 32]>,
    writer_token_id: [u8; 32],
    cosigner_token_ids: Vec<[u8; 32]>,
    deleted: bool,
    deleted_at: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct NixSnapshot {
    entries: Vec<NixSnapshotEntry>,
    nars_by_content: Vec<([u8; 32], Vec<u8>)>,
}

#[derive(Serialize, Deserialize)]
struct ReapiSnapshot {
    cas_blobs: Vec<(u8, Vec<u8>, Vec<u8>)>,
    ac_results: Vec<(u8, Vec<u8>, u64, Vec<u8>)>,
    now: u64,
}

#[derive(Serialize, Deserialize)]
struct OciManifestSnapshot {
    repo: Vec<u8>,
    digest: Vec<u8>,
    bytes: Vec<u8>,
    media_type: Vec<u8>,
    blob_refs: Vec<Vec<u8>>,
    manifest_refs: Vec<Vec<u8>>,
    subject: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
struct OciSnapshot {
    blobs: Vec<(Vec<u8>, Vec<u8>)>,
    manifests: Vec<OciManifestSnapshot>,
    tags: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    referrers: Vec<(Vec<u8>, Vec<u8>, Vec<u8>, u64, Vec<u8>)>,
    now: u64,
}

#[derive(Serialize, Deserialize)]
struct ActionsSnapshot {
    entries: Vec<(Vec<u8>, Vec<u8>, Vec<u8>, u64)>,
}

fn encode_snapshot_tree(contents: &mut InMemoryContents, bytes: Vec<u8>) -> Node {
    let size = bytes.len() as u64;
    let content = contents.write(&bytes);
    Node::Dir(vec![(
        STATE_SNAPSHOT_FILE.to_vec(),
        Node::File {
            executable: false,
            size,
            content,
        },
    )])
}

fn read_snapshot_tree(contents: &InMemoryContents, tree: &Node) -> Option<Vec<u8>> {
    match tree.lookup(&[STATE_SNAPSHOT_FILE]) {
        Some(Node::File { content, .. }) => contents.read(content),
        _ => None,
    }
}

fn alg_to_u8(alg: ReapiDigestAlg) -> u8 {
    match alg {
        ReapiDigestAlg::Sha256 => 0,
        ReapiDigestAlg::Blake3 => 1,
    }
}

fn alg_from_u8(tag: u8) -> ReapiDigestAlg {
    if tag == 1 {
        ReapiDigestAlg::Blake3
    } else {
        ReapiDigestAlg::Sha256
    }
}

impl SurfaceRegistry {
    /// Creates an empty surface registry with all protocol surfaces disabled by default.
    #[must_use]
    pub fn new() -> Self {
        Self {
            nix_config: NixConfig::default(),
            nix_state: NixServeState::default(),
            nix_tree: Node::empty_dir(),
            nix_contents: InMemoryContents::default(),
            nix_policy: SurfaceExposurePolicy::default(),
            reapi_config: ReapiConfig::default(),
            reapi_state: ReapiCatalogState::default(),
            reapi_tree: Node::empty_dir(),
            reapi_contents: InMemoryContents::default(),
            reapi_uploads: BTreeMap::new(),
            reapi_policy: SurfaceExposurePolicy::default(),
            oci_state: OciCatalogState::empty(),
            oci_tree: Node::empty_dir(),
            oci_contents: InMemoryContents::default(),
            oci_uploads: BTreeMap::new(),
            oci_policy: SurfaceExposurePolicy::default(),
            actions_state: ActionsCatalogState::empty(),
            actions_tree: Node::empty_dir(),
            actions_contents: InMemoryContents::default(),
            actions_uploads: BTreeMap::new(),
            actions_downloads: BTreeMap::new(),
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

    /// Resolves the canonical Terrane [`RefName`] backing `surface`.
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

    /// Returns a read-only reference to the canonical persistence tree backing `surface`.
    #[must_use]
    pub const fn tree(&self, surface: SurfaceId) -> &Node {
        match surface {
            SurfaceId::Nix => &self.nix_tree,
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
            SurfaceId::Nix => (&mut self.nix_tree, &mut self.nix_contents),
            SurfaceId::Reapi => (&mut self.reapi_tree, &mut self.reapi_contents),
            SurfaceId::Oci => (&mut self.oci_tree, &mut self.oci_contents),
            SurfaceId::Actions => (&mut self.actions_tree, &mut self.actions_contents),
        }
    }

    fn sync_surface_tree(&mut self, surface: SurfaceId) {
        match surface {
            SurfaceId::Nix => {
                let entries: Vec<NixSnapshotEntry> = self
                    .nix_state
                    .entries
                    .iter()
                    .map(|e| NixSnapshotEntry {
                        path_hash: e.store_path.hash.clone(),
                        name: e.store_path.name.clone(),
                        narinfo: e.narinfo.clone(),
                        content_id: *e.content_id.as_bytes(),
                        nar_hash: e.nar_hash.clone(),
                        nar_size: e.nar_size,
                        refs: e
                            .refs
                            .iter()
                            .map(|(sp, d)| (sp.hash.clone(), sp.name.clone(), *d.as_bytes()))
                            .collect(),
                        payload_hashes: e.payload_hashes.iter().map(|d| *d.as_bytes()).collect(),
                        writer_token_id: *e.writer_token_id.as_bytes(),
                        cosigner_token_ids: e
                            .cosigner_token_ids
                            .iter()
                            .map(|d| *d.as_bytes())
                            .collect(),
                        deleted: e.deleted,
                        deleted_at: e.deleted_at,
                    })
                    .collect();
                let snap = NixSnapshot {
                    entries,
                    nars_by_content: self
                        .nix_state
                        .nars_by_content
                        .iter()
                        .map(|(d, b)| (*d.as_bytes(), b.clone()))
                        .collect(),
                };
                let bytes = serde_json::to_vec(&snap).unwrap_or_default();
                self.nix_tree = encode_snapshot_tree(&mut self.nix_contents, bytes);
            }
            SurfaceId::Reapi => {
                let snap = ReapiSnapshot {
                    cas_blobs: self
                        .reapi_state
                        .cas_blobs
                        .iter()
                        .map(|((alg, hash), b)| (alg_to_u8(*alg), hash.clone(), b.clone()))
                        .collect(),
                    ac_results: self
                        .reapi_state
                        .ac_results
                        .iter()
                        .map(|((alg, hash, sz), b)| (alg_to_u8(*alg), hash.clone(), *sz, b.clone()))
                        .collect(),
                    now: self.reapi_state.now,
                };
                let bytes = serde_json::to_vec(&snap).unwrap_or_default();
                self.reapi_tree = encode_snapshot_tree(&mut self.reapi_contents, bytes);
            }
            SurfaceId::Oci => {
                let snap = OciSnapshot {
                    blobs: self
                        .oci_state
                        .blobs
                        .iter()
                        .map(|(h, b)| (h.clone(), b.clone()))
                        .collect(),
                    manifests: self
                        .oci_state
                        .manifests
                        .iter()
                        .map(|((repo, digest), (bytes, meta))| OciManifestSnapshot {
                            repo: repo.clone(),
                            digest: digest.clone(),
                            bytes: bytes.clone(),
                            media_type: meta.media_type.clone(),
                            blob_refs: meta.blob_refs.clone(),
                            manifest_refs: meta.manifest_refs.clone(),
                            subject: meta.subject.clone(),
                        })
                        .collect(),
                    tags: self
                        .oci_state
                        .tags
                        .iter()
                        .map(|((r, t), d)| (r.clone(), t.clone(), d.clone()))
                        .collect(),
                    referrers: self
                        .oci_state
                        .referrers
                        .iter()
                        .map(|((r, s, d), rm)| {
                            (
                                r.clone(),
                                s.clone(),
                                d.clone(),
                                rm.size,
                                rm.media_type.clone(),
                            )
                        })
                        .collect(),
                    now: self.oci_state.now,
                };
                let bytes = serde_json::to_vec(&snap).unwrap_or_default();
                self.oci_tree = encode_snapshot_tree(&mut self.oci_contents, bytes);
            }
            SurfaceId::Actions => {
                let snap = ActionsSnapshot {
                    entries: self
                        .actions_state
                        .entries
                        .iter()
                        .map(|((v, k), (arch, ts))| (v.clone(), k.clone(), arch.clone(), *ts))
                        .collect(),
                };
                let bytes = serde_json::to_vec(&snap).unwrap_or_default();
                self.actions_tree = encode_snapshot_tree(&mut self.actions_contents, bytes);
            }
        }
    }

    /// Hydrates `surface` from a persisted Terrane tree and its backing file
    /// contents.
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
                self.nix_tree = tree;
                let mut next =
                    NixServeState::empty(256, 256 * 1024, self.nix_policy.domain.clone());
                next.now = commit_time;
                if let Some(raw) = read_snapshot_tree(&self.nix_contents, &self.nix_tree)
                    && let Ok(snap) = serde_json::from_slice::<NixSnapshot>(&raw)
                {
                    let nars_map: BTreeMap<[u8; 32], Vec<u8>> =
                        snap.nars_by_content.iter().cloned().collect();
                    for (cid, bytes) in snap.nars_by_content {
                        next.nars_by_content.push((Digest::new(cid), bytes));
                    }
                    for e in snap.entries {
                        let nar_bytes = nars_map.get(&e.content_id).map_or(&[][..], Vec::as_slice);
                        let Ok((nar_content_ref, _)) = store_file(nar_bytes) else {
                            continue;
                        };
                        next.entries.push(NixCatalogEntry {
                            store_path: NixStorePath {
                                hash: e.path_hash,
                                name: e.name,
                            },
                            narinfo: e.narinfo,
                            content_id: Digest::new(e.content_id),
                            nar_content_ref,
                            nar_hash: e.nar_hash,
                            nar_size: e.nar_size,
                            refs: e
                                .refs
                                .into_iter()
                                .map(|(h, n, d)| {
                                    (NixStorePath { hash: h, name: n }, Digest::new(d))
                                })
                                .collect(),
                            payload_hashes: e.payload_hashes.into_iter().map(Digest::new).collect(),
                            writer_token_id: Digest::new(e.writer_token_id),
                            cosigner_token_ids: e
                                .cosigner_token_ids
                                .into_iter()
                                .map(Digest::new)
                                .collect(),
                            deleted: e.deleted,
                            deleted_at: e.deleted_at,
                        });
                    }
                }
                next.nars = prev_nars;
                next.infos = prev_infos;
                self.nix_state = next;
            }
            SurfaceId::Reapi => {
                self.reapi_contents = contents;
                self.reapi_tree = tree;
                let mut next = ReapiCatalogState::default();
                if let Some(raw) = read_snapshot_tree(&self.reapi_contents, &self.reapi_tree)
                    && let Ok(snap) = serde_json::from_slice::<ReapiSnapshot>(&raw)
                {
                    for (alg, h, b) in snap.cas_blobs {
                        next.cas_blobs.insert((alg_from_u8(alg), h), b);
                    }
                    for (alg, h, sz, b) in snap.ac_results {
                        next.ac_results.insert((alg_from_u8(alg), h, sz), b);
                    }
                    next.now = snap.now;
                }
                self.reapi_state = next;
            }
            SurfaceId::Oci => {
                self.oci_contents = contents;
                self.oci_tree = tree;
                let mut next = OciCatalogState::empty();
                next.domain = self.oci_policy.domain.clone();
                if let Some(raw) = read_snapshot_tree(&self.oci_contents, &self.oci_tree)
                    && let Ok(snap) = serde_json::from_slice::<OciSnapshot>(&raw)
                {
                    for (h, b) in snap.blobs {
                        next.blobs.insert(h, b);
                    }
                    for m in snap.manifests {
                        if let Ok((content_ref, _)) = store_file(&m.bytes) {
                            let meta = OciManifestMeta {
                                media_type: m.media_type,
                                blob_refs: m.blob_refs,
                                manifest_refs: m.manifest_refs,
                                subject: m.subject,
                                content_ref,
                            };
                            next.manifests.insert((m.repo, m.digest), (m.bytes, meta));
                        }
                    }
                    for (r, t, d) in snap.tags {
                        next.tags.insert((r, t), d);
                    }
                    for (r, s, d, size, media_type) in snap.referrers {
                        next.referrers
                            .insert((r, s, d), OciReferrerMeta { size, media_type });
                    }
                    next.now = snap.now;
                }
                self.oci_state = next;
            }
            SurfaceId::Actions => {
                self.actions_contents = contents;
                self.actions_tree = tree;
                let mut next = ActionsCatalogState::empty();
                next.domain = self.actions_policy.domain.clone();
                if let Some(raw) = read_snapshot_tree(&self.actions_contents, &self.actions_tree)
                    && let Ok(snap) = serde_json::from_slice::<ActionsSnapshot>(&raw)
                {
                    for (v, k, arch, ts) in snap.entries {
                        next.entries.insert((v, k), (arch, ts));
                    }
                }
                self.actions_state = next;
            }
        }
    }

    /// Applies an already-built committed tree to `surface`.
    pub fn apply_committed_tree(&mut self, surface: SurfaceId, committed_tree: Node, _now: u64) {
        match surface {
            SurfaceId::Nix => self.nix_tree = committed_tree,
            SurfaceId::Reapi => self.reapi_tree = committed_tree,
            SurfaceId::Oci => self.oci_tree = committed_tree,
            SurfaceId::Actions => self.actions_tree = committed_tree,
        }
    }

    /// Restores `surface`'s canonical tree to `prev_tree`.
    pub fn rollback_tree(&mut self, surface: SurfaceId, prev_tree: Node, now: u64) {
        self.apply_committed_tree(surface, prev_tree, now);
    }

    /// Restores full pre-mutation state for `surface` after a failed durable
    /// persistence attempt.
    pub fn rollback_surface(&mut self, surface: SurfaceId, rollback: SurfaceRollback, _now: u64) {
        match surface {
            SurfaceId::Nix => {
                self.nix_tree = rollback.prev_tree;
                if let Some(prev) = rollback.prev_nix_state {
                    self.nix_state = prev;
                }
            }
            SurfaceId::Reapi => {
                self.reapi_tree = rollback.prev_tree;
                if let Some(prev) = rollback.prev_reapi_state {
                    self.reapi_state = prev;
                }
                if let Some((resource, session)) = rollback.restored_reapi_upload {
                    self.reapi_uploads.insert(resource, session);
                }
            }
            SurfaceId::Oci => {
                self.oci_tree = rollback.prev_tree;
                if let Some(prev) = rollback.prev_oci_state {
                    self.oci_state = prev;
                }
                if let Some((uuid, session)) = rollback.restored_oci_upload {
                    self.oci_uploads.insert(uuid, session);
                }
            }
            SurfaceId::Actions => {
                self.actions_tree = rollback.prev_tree;
                if let Some(prev) = rollback.prev_actions_state {
                    self.actions_state = prev;
                }
                if let Some((upload_id, session)) = rollback.restored_actions_upload {
                    self.actions_uploads.insert(upload_id, session);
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

    /// Dispatches a raw HTTP request to one of the enabled protocol surfaces.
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
        let prev_nix_state =
            (maybe_mutating && surface == SurfaceId::Nix).then(|| self.nix_state.clone());
        let prev_reapi_state =
            (maybe_mutating && surface == SurfaceId::Reapi).then(|| self.reapi_state.clone());
        let prev_oci_state =
            (maybe_mutating && surface == SurfaceId::Oci).then(|| self.oci_state.clone());
        let prev_actions_state =
            (maybe_mutating && surface == SurfaceId::Actions).then(|| self.actions_state.clone());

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

        let state_changed = match surface {
            SurfaceId::Nix => prev_nix_state
                .as_ref()
                .is_some_and(|prev| prev.entries != self.nix_state.entries),
            SurfaceId::Reapi => prev_reapi_state.as_ref().is_some_and(|prev| {
                prev.cas_blobs != self.reapi_state.cas_blobs
                    || prev.ac_results != self.reapi_state.ac_results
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

        if state_changed {
            self.sync_surface_tree(surface);
        }

        let rollback = if state_changed {
            prev_tree.map(|prev| SurfaceRollback {
                prev_tree: prev,
                prev_nix_state,
                prev_reapi_state,
                prev_oci_state,
                prev_actions_state,
                restored_reapi_upload,
                restored_oci_upload,
                restored_actions_upload,
            })
        } else {
            None
        };
        let _ = GENESIS_HASH;
        Some(SurfaceDispatch {
            surface,
            response,
            tree_changed: state_changed,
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
