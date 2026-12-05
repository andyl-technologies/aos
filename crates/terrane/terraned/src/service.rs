//! Raw-URI Axum HTTP gateway service backed by a persistent [`TypedStore`] and
//! wrapping [`terrane_wire::gateway::handle_mut`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, OriginalUri, Request as AxumRequest, State};
use axum::http::{HeaderValue, Method as HttpMethod, Response, StatusCode, header};
use http_body_util::{BodyExt as _, Limited};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use terrane_authz::{Proof, parse_authorization_header_within_limits, verify_ed25519_strict};
use terrane_config::{Config as DaemonConfig, Exposure, Rev, SurfaceKind, parse_view};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::ident::object_id;
use terrane_core::refs::RefName;
use terrane_edge::sigv4::{SigV4Config, presign_get_url};
use terrane_format::commit::{Ed25519StrictScheme, StoredCommit, decode_commit, verify_commit};
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::manifest::decode_manifest;
use terrane_format::node::{StoredEntry, StoredNode, decode_node};
use terrane_format::records::{LogEntry, Tombstone};
use terrane_format::ref_record::{decode_ref_record, encode_ref_record};
use terrane_pack::{
    HardenedZstdCodec, PackBody, PackCodec, PackScanner, ZstdCodec, close_pack, decode_index,
    encode_index, max_decompressed,
};
use terrane_store::backend::{ObjectStore, TypedStore};
use terrane_store::clock::{Clock, NonceSource};
use terrane_store::error::StoreError;
use terrane_store::http_date::format_http_date;
use terrane_store::memory::MemoryBucket;
use terrane_store::model::{
    CreateOutcome, GetResult, HeadResult, ListEntry, OpenMode, SwapOutcome,
};
use terrane_wire::edge::{PRIVATE_CACHE_CONTROL, cache_control_header};
use terrane_wire::errors::Outcome;
use terrane_wire::gateway::{
    CollectTiming, Effect, GatewayBody, GatewayConfig, GatewayReader, GatewayRequest, GatewayShelf,
    GatewayState, PRESIGN_LIFETIME_SECS, handle_mut as gateway_handle_mut,
};
use terrane_wire::route::{ByteRange, Method, Route, cut_target, format_etag};
use thiserror::Error;
use tokio::sync::RwLock;
use tokio_rustls::TlsAcceptor;

use crate::surfaces::{SurfaceAuthContext, SurfaceExposurePolicy, SurfaceRegistry};

/// Dynamic [`ObjectStore`] adapter allowing [`TypedStore`] to wrap `FsStore`,
/// `S3Store`, or `MemoryBucket` behind one concrete type.
#[derive(Clone)]
pub struct DynStore(pub Arc<dyn ObjectStore>);

impl std::fmt::Debug for DynStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DynStore(..)")
    }
}

#[async_trait]
impl ObjectStore for DynStore {
    async fn get(&self, key: &str) -> Result<Option<GetResult>, StoreError> {
        self.0.get(key).await
    }

    async fn head(&self, key: &str) -> Result<Option<HeadResult>, StoreError> {
        self.0.head(key).await
    }

    async fn create(&self, key: &str, value: Bytes) -> Result<CreateOutcome, StoreError> {
        self.0.create(key, value).await
    }

    async fn swap(
        &self,
        key: &str,
        expected_etag: &str,
        value: Bytes,
    ) -> Result<SwapOutcome, StoreError> {
        self.0.swap(key, expected_etag, value).await
    }

    async fn delete(&self, key: &str) -> Result<u64, StoreError> {
        self.0.delete(key).await
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<ListEntry>, StoreError> {
        self.0.list_prefix(prefix).await
    }
}

/// Errors returned while opening or configuring a [`TerranedService`].
#[derive(Debug, Error)]
pub enum TerranedError {
    /// Underlying object store error.
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    /// TLS certificate or key loading error.
    #[error("TLS configuration error: {0}")]
    Tls(String),
}

/// Loads PEM certificates and a PEM private key from disk and builds a
/// [`TlsAcceptor`] advertising ALPN `["h2", "http/1.1"]` so both HTTP/2 gRPC
/// (REAPI v2) and HTTP/1.1 clients work over TLS.
///
/// # Errors
///
/// Returns [`TerranedError::Tls`] if reading or parsing the certificate chain,
/// private key, or TLS server configuration fails.
pub fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor, TerranedError> {
    let cert_file = std::fs::File::open(cert_path)
        .map_err(|err| TerranedError::Tls(format!("open cert {}: {err}", cert_path.display())))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| TerranedError::Tls(format!("parse cert {}: {err}", cert_path.display())))?;
    if certs.is_empty() {
        return Err(TerranedError::Tls(format!(
            "no PEM certificates found in {}",
            cert_path.display()
        )));
    }

    let key_file = std::fs::File::open(key_path)
        .map_err(|err| TerranedError::Tls(format!("open key {}: {err}", key_path.display())))?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|err| TerranedError::Tls(format!("parse key {}: {err}", key_path.display())))?
        .ok_or_else(|| {
            TerranedError::Tls(format!(
                "no PEM private key found in {}",
                key_path.display()
            ))
        })?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| TerranedError::Tls(format!("configure TLS protocol versions: {err}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| TerranedError::Tls(format!("build rustls ServerConfig: {err}")))?;
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

/// Runtime configuration of a [`TerranedService`] instance.
#[derive(Debug, Clone)]
pub struct TerranedConfig {
    /// Raw canonical CBOR `STORE` descriptor served on `GET /v1/store`.
    pub store_info: Vec<u8>,
    /// 32-byte Ed25519 issuer public keys accepted on root token blocks.
    pub issuers: Vec<Vec<u8>>,
    /// Whether mutating routes (`packPut`, `refPut`) are accepted.
    pub writable: bool,
    /// Maximum accepted pack body size in bytes (enforced inside the handler).
    pub max_pack: usize,
    /// Remaining store quota room in bytes.
    pub room: usize,
    /// Collector timing constants.
    pub timing: CollectTiming,
    /// Seconds unfinished surface uploads remain staged.
    pub staging_age: u64,
    /// Configured protocol exposures.
    pub exposures: Vec<Exposure>,
    /// Optional AWS SigV4 configuration for presigned bucket GET URLs.
    pub sigv4: Option<SigV4Config>,
    /// Presigned URL lifetime in seconds (default `900`).
    pub presign_lifetime_secs: u64,
}

impl TerranedConfig {
    /// Creates a standard writable gateway configuration with default timing and limits.
    #[must_use]
    pub fn new(store_info: Vec<u8>, issuers: Vec<Vec<u8>>) -> Self {
        Self {
            store_info,
            issuers,
            writable: true,
            max_pack: 128 * 1024 * 1024,
            room: usize::MAX / 2,
            timing: CollectTiming::standard(),
            staging_age: 3600,
            exposures: Vec::new(),
            sigv4: None,
            presign_lifetime_secs: PRESIGN_LIFETIME_SECS,
        }
    }

    /// Builds a [`TerranedConfig`] honoring all fields of a parsed daemon
    /// [`DaemonConfig`] (`issuers`, `timing`, `staging_age`, `exposures`, and
    /// `gateway.max_pack`).
    #[must_use]
    pub fn from_daemon_config(cfg: &DaemonConfig, store_info: Vec<u8>) -> Self {
        let max_pack = cfg
            .gateway
            .as_ref()
            .and_then(|g| usize::try_from(g.max_pack).ok())
            .unwrap_or(128 * 1024 * 1024);
        let timing = CollectTiming {
            window: cfg.timing.window,
            grace: cfg.timing.grace,
            delay: cfg.timing.delay,
            skew: cfg.timing.skew,
            list_lag: cfg.timing.list_lag,
        };
        Self {
            store_info,
            issuers: cfg.issuers.clone(),
            writable: true,
            max_pack,
            room: usize::MAX / 2,
            timing,
            staging_age: cfg.staging_age,
            exposures: cfg.exposures.clone(),
            sigv4: None,
            presign_lifetime_secs: PRESIGN_LIFETIME_SECS,
        }
    }
}

/// Verified metadata extracted from a stored commit object.
#[derive(Debug, Clone, PartialEq, Eq)]
struct IndexedCommit {
    parents: Vec<Digest>,
    token_id: Digest,
    time: u64,
    valid: bool,
}

/// Split object/commit index kept separate from [`GatewayState`] so
/// [`WireAdapter`] can borrow it immutably while [`gateway_handle_mut`]
/// mutates [`GatewayState::replay`] in place.
#[derive(Debug, Clone, Default)]
struct ObjectIndex {
    children: BTreeMap<Digest, Vec<Digest>>,
    commits: BTreeMap<Digest, IndexedCommit>,
}

impl ObjectIndex {
    fn index_pack_bytes(&mut self, pack_bytes: &[u8], codec: &HardenedZstdCodec) {
        let Ok(frames) = PackScanner::scan(pack_bytes) else {
            return;
        };
        for frame in frames {
            let decoded_bytes = match frame.codec {
                PackCodec::Raw => frame.stored,
                PackCodec::Zstd => {
                    let limit = max_decompressed(frame.kind);
                    let Ok(bytes) = codec.decompress_bounded(&frame.stored, limit) else {
                        continue;
                    };
                    bytes
                }
            };
            let id = object_id(frame.kind, &decoded_bytes);
            match frame.kind {
                Kind::Commit => {
                    if let Ok(commit) = decode_commit(&decoded_bytes) {
                        let valid = verify_commit(&Ed25519StrictScheme, &commit).unwrap_or(false);
                        let mut kids = Vec::with_capacity(1 + commit.parents.len());
                        kids.push(commit.tree);
                        kids.extend_from_slice(&commit.parents);
                        self.children.insert(id, kids);
                        self.commits.insert(
                            id,
                            IndexedCommit {
                                parents: commit.parents,
                                token_id: commit.token,
                                time: commit.time,
                                valid,
                            },
                        );
                    }
                }
                Kind::Node => {
                    if let Ok(node) = decode_node(&decoded_bytes) {
                        let mut kids = Vec::new();
                        match node {
                            StoredNode::Inner { children, .. } => {
                                for child in children {
                                    kids.push(child.id);
                                }
                            }
                            StoredNode::Leaf(entries) => {
                                for (_name, entry) in entries {
                                    match entry {
                                        StoredEntry::File {
                                            content: ContentRef::Inline(d) | ContentRef::Chunked(d),
                                            ..
                                        }
                                        | StoredEntry::Dir(d) => kids.push(d),
                                        StoredEntry::Symlink(_) => {}
                                    }
                                }
                            }
                        }
                        self.children.insert(id, kids);
                    }
                }
                Kind::Manifest => {
                    if let Ok(manifest) = decode_manifest(&decoded_bytes) {
                        let kids: Vec<Digest> = manifest.chunks.iter().map(|c| c.0).collect();
                        self.children.insert(id, kids);
                    }
                }
                Kind::Chunk | Kind::Pack | Kind::Token => {
                    self.children.entry(id).or_default();
                }
            }
        }
    }

    fn descends(&self, new_commit: &Digest, old_commit: &Digest) -> bool {
        if new_commit == old_commit {
            return true;
        }
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(*new_commit);
        queue.push_back(*new_commit);
        while let Some(cur) = queue.pop_front() {
            if let Some(meta) = self.commits.get(&cur) {
                for &parent in &meta.parents {
                    if parent == *old_commit {
                        return true;
                    }
                    if visited.insert(parent) {
                        queue.push_back(parent);
                    }
                }
            }
        }
        false
    }
}

/// Mutable gateway state guarded by an async lock inside [`TerranedService`].
#[derive(Debug, Clone, Default)]
pub struct TerranedState {
    /// Pure gateway shelves (packs, pack indexes, tombstones, refs, logs) and monotonic replay cache.
    pub gateway: GatewayState,
    /// Raw verified pack bytes keyed by `(domain, pack_id)` for serving `GET /packs/<id>`.
    pub packs: BTreeMap<(Domain, Digest), Vec<u8>>,
    /// Last persisted store ETags for mutable ref records (used for `TypedStore::swap`).
    ref_etags: BTreeMap<(Domain, RefName), String>,
    /// Object graph and verified commit index.
    index: ObjectIndex,
    /// Mounted protocol surfaces (Nix, REAPI, OCI, Actions).
    pub surfaces: SurfaceRegistry,
}

impl TerranedState {
    /// Registers an already-decoded commit object directly in the state index (for tests/seeding).
    pub fn register_commit(&mut self, commit: &StoredCommit) {
        if let Ok(encoded) = terrane_format::commit::encode_commit(commit) {
            let id = object_id(Kind::Commit, &encoded);
            let valid = verify_commit(&Ed25519StrictScheme, commit).unwrap_or(false);
            let mut kids = Vec::with_capacity(1 + commit.parents.len());
            kids.push(commit.tree);
            kids.extend_from_slice(&commit.parents);
            self.index.children.insert(id, kids);
            self.index.commits.insert(
                id,
                IndexedCommit {
                    parents: commit.parents.clone(),
                    token_id: commit.token,
                    time: commit.time,
                    valid,
                },
            );
        }
    }

    fn apply_exposure_policies(&mut self, exposures: &[Exposure], staging_age: u64) {
        self.surfaces.staging_age = staging_age;
        for exposure in exposures {
            let ref_path = parse_view(&exposure.view).and_then(|v| match v.rev {
                Rev::Ref(name) => Some(
                    name.render()
                        .split('/')
                        .map(|s| s.as_bytes().to_vec())
                        .collect(),
                ),
                Rev::Commit(_) => None,
            });
            let policy = SurfaceExposurePolicy {
                domain: exposure.domain.clone(),
                ref_path,
                public_read: exposure.domain == Domain::Public,
                writable: exposure.writer.is_some(),
            };
            match exposure.surface {
                SurfaceKind::Nix => self.surfaces.nix_policy = policy,
                SurfaceKind::Reapi => self.surfaces.reapi_policy = policy,
                SurfaceKind::Oci => self.surfaces.oci_policy = policy,
                SurfaceKind::Actions => self.surfaces.actions_policy = policy,
                SurfaceKind::Mount | SurfaceKind::Image => {}
            }
        }
    }
}

struct WireAdapter<'a> {
    config: &'a TerranedConfig,
    index: &'a ObjectIndex,
    codec: HardenedZstdCodec,
    nonce: [u8; NONCE_BYTES],
    now: u64,
}

impl GatewayReader for WireAdapter<'_> {
    fn verify_signature(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        verify_ed25519_strict(key, message, signature)
    }

    fn issuers(&self) -> &[Vec<u8>] {
        &self.config.issuers
    }

    fn children(&self, id: &Digest) -> Vec<Digest> {
        self.index.children.get(id).cloned().unwrap_or_default()
    }

    fn sign_url(&self, key: &StoreKey, expires: u64) -> Vec<u8> {
        let rendered = key.render().unwrap_or_default();
        if let Some(sigv4) = &self.config.sigv4 {
            let lifetime = expires
                .saturating_sub(self.now)
                .clamp(1, self.config.presign_lifetime_secs);
            if let Ok(url) = presign_get_url(sigv4, &rendered, self.now, lifetime) {
                return url.into_bytes();
            }
        }
        format!("https://bucket.local/{rendered}?expires={expires}").into_bytes()
    }

    fn store_info(&self) -> &[u8] {
        &self.config.store_info
    }
}

impl GatewayConfig for WireAdapter<'_> {
    type Codec = HardenedZstdCodec;

    fn codec(&self) -> &Self::Codec {
        &self.codec
    }

    fn writable(&self) -> bool {
        self.config.writable
    }

    fn max_pack(&self) -> usize {
        self.config.max_pack
    }

    fn room(&self) -> usize {
        self.config.room
    }

    fn timing(&self) -> CollectTiming {
        self.config.timing
    }

    fn descends(&self, new_commit: &Digest, old_commit: &Digest) -> bool {
        self.index.descends(new_commit, old_commit)
    }

    fn stamp(&self, commit: &Digest) -> (Digest, u64) {
        self.index
            .commits
            .get(commit)
            .map_or((Digest::new([0u8; 32]), 0), |meta| {
                (meta.token_id, meta.time)
            })
    }

    fn pack_nonce(&self) -> [u8; NONCE_BYTES] {
        self.nonce
    }

    fn commit_valid(&self, commit: &Digest) -> bool {
        self.index
            .commits
            .get(commit)
            .is_some_and(|meta| meta.valid)
    }
}

struct TerranedInner {
    config: TerranedConfig,
    store: TypedStore<DynStore>,
    clock: Arc<dyn Clock>,
    nonces: Arc<dyn NonceSource>,
    state: RwLock<TerranedState>,
}

/// Cloneable handle to a running `terraned` HTTP gateway service.
#[derive(Clone)]
pub struct TerranedService {
    inner: Arc<TerranedInner>,
}

impl TerranedService {
    /// Creates an in-memory gateway service backed by [`MemoryBucket`] with
    /// explicit [`Clock`] and [`NonceSource`] (ideal for unit tests).
    #[must_use]
    pub fn new(
        config: TerranedConfig,
        clock: Arc<dyn Clock>,
        nonces: Arc<dyn NonceSource>,
    ) -> Self {
        let mut state = TerranedState::default();
        state.apply_exposure_policies(&config.exposures, config.staging_age);
        let store = TypedStore::from_parts(
            DynStore(Arc::new(MemoryBucket::new())),
            if config.writable {
                OpenMode::ReadWrite
            } else {
                OpenMode::ReadOnly
            },
        );
        Self {
            inner: Arc::new(TerranedInner {
                config,
                store,
                clock,
                nonces,
                state: RwLock::new(state),
            }),
        }
    }

    /// Opens a persistent gateway service backed by `store`, loading or
    /// persisting `STORE` and hydrating all packs, pack indexes, refs, logs,
    /// and tombstones across daemon restarts.
    ///
    /// # Errors
    ///
    /// Returns [`TerranedError::Store`] if reading, persisting `STORE`, or
    /// listing existing store objects fails.
    pub async fn open(
        mut config: TerranedConfig,
        store: TypedStore<DynStore>,
        clock: Arc<dyn Clock>,
        nonces: Arc<dyn NonceSource>,
    ) -> Result<Self, TerranedError> {
        if store.mode() == OpenMode::ReadOnly {
            config.writable = false;
        }

        // Load persisted STORE record or initialize it on first start.
        if let Some(existing) = store.get(&StoreKey::Store).await? {
            config.store_info = existing.value.to_vec();
        } else if config.writable {
            let _ = store
                .create(&StoreKey::Store, Bytes::from(config.store_info.clone()))
                .await?;
        }

        let mut state = TerranedState::default();
        state.apply_exposure_policies(&config.exposures, config.staging_age);

        let entries = store.list_prefix("").await?;
        let codec = HardenedZstdCodec::default();
        let mut shelves: BTreeMap<Domain, GatewayShelf> = BTreeMap::new();
        let mut logs_by_ref: BTreeMap<
            (Domain, RefName),
            Vec<(u64, terrane_core::refs::RefRecord)>,
        > = BTreeMap::new();

        for entry in entries {
            let Ok(key) = StoreKey::parse(&entry.key) else {
                continue;
            };
            match key {
                StoreKey::Pack { domain, id, nonce } => {
                    if let Some(res) = store
                        .get(&StoreKey::Pack {
                            domain: domain.clone(),
                            id,
                            nonce,
                        })
                        .await?
                    {
                        let raw = res.value.to_vec();
                        state.index.index_pack_bytes(&raw, &codec);
                        state.packs.insert((domain.clone(), id), raw);
                        let shelf = shelves.entry(domain).or_default();
                        if !shelf.pack_nonces.iter().any(|(pid, _)| *pid == id) {
                            shelf.pack_nonces.push((id, nonce));
                        }
                    }
                }
                StoreKey::Index { domain, id, nonce } => {
                    if let Some(res) = store
                        .get(&StoreKey::Index {
                            domain: domain.clone(),
                            id,
                            nonce,
                        })
                        .await?
                        && let Ok(index) = decode_index(&res.value)
                    {
                        let shelf = shelves.entry(domain).or_default();
                        if !shelf.packs.iter().any(|(pid, _)| *pid == id) {
                            shelf.packs.push((id, index));
                        }
                        if !shelf.pack_nonces.iter().any(|(pid, _)| *pid == id) {
                            shelf.pack_nonces.push((id, nonce));
                        }
                    }
                }
                StoreKey::Ref { domain, name } => {
                    if let Some(res) = store
                        .get(&StoreKey::Ref {
                            domain: domain.clone(),
                            name: name.clone(),
                        })
                        .await?
                        && let Ok(record) = decode_ref_record(&res.value)
                    {
                        let shelf = shelves.entry(domain.clone()).or_default();
                        shelf.refs.retain(|(existing, _)| existing != &name);
                        shelf.refs.push((name.clone(), record));
                        state.ref_etags.insert((domain, name), res.etag);
                    }
                }
                StoreKey::Log { domain, name, seq } => {
                    if let Some(res) = store
                        .get(&StoreKey::Log {
                            domain: domain.clone(),
                            name: name.clone(),
                            seq,
                        })
                        .await?
                        && let Ok(log_entry) = LogEntry::decode(&res.value)
                    {
                        logs_by_ref
                            .entry((domain, name))
                            .or_default()
                            .push((seq, log_entry.record));
                    }
                }
                StoreKey::Tombstone { domain, id, nonce } => {
                    if let Some(res) = store
                        .get(&StoreKey::Tombstone {
                            domain: domain.clone(),
                            id,
                            nonce,
                        })
                        .await?
                        && let Ok(tomb) = Tombstone::decode(&res.value)
                    {
                        let shelf = shelves.entry(domain).or_default();
                        shelf.tombstones.push((id, tomb, res.modified));
                    }
                }
                StoreKey::Store | StoreKey::Probe(_) | StoreKey::Lease => {}
            }
        }

        // Sort ref logs newest-first (`seq` descending) matching gateway shelf order.
        for ((domain, name), mut rows) in logs_by_ref {
            rows.sort_by(|(a, _), (b, _)| b.cmp(a));
            let shelf = shelves.entry(domain).or_default();
            for (_seq, rec) in rows {
                shelf.logs.push((name.clone(), rec));
            }
        }

        for (domain, shelf) in shelves {
            state.gateway.store.insert_shelf(domain, shelf);
        }

        Ok(Self {
            inner: Arc::new(TerranedInner {
                config,
                store,
                clock,
                nonces,
                state: RwLock::new(state),
            }),
        })
    }

    /// Returns the configured pre-auth body limit in bytes.
    #[must_use]
    pub fn max_pack(&self) -> usize {
        self.inner.config.max_pack
    }

    /// Executes an async closure with mutable access to the service state.
    pub async fn with_state_mut<R>(&self, f: impl FnOnce(&mut TerranedState) -> R) -> R {
        let mut guard = self.inner.state.write().await;
        f(&mut guard)
    }

    /// Returns a reference to the persisted `STORE` descriptor bytes.
    #[must_use]
    pub fn store_info(&self) -> &[u8] {
        &self.inner.config.store_info
    }
}

/// Builds the Axum [`Router`] for `terraned`.
///
/// Disables Axum's [`DefaultBodyLimit`] middleware so `max_pack` is enforced
/// inside the raw-URI handler with proper CBOR error bodies and
/// `Cache-Control: private, no-store` on `/v1/private/*` routes. Uses a single
/// raw-URI fallback handler (never Axum `Path` or `Query` extractors) so
/// percent-encoded slashes are rejected and possession signatures bind to the
/// exact wire target.
pub fn build_router(service: TerranedService) -> Router {
    Router::new()
        .fallback(handle_raw_http)
        .layer(DefaultBodyLimit::disable())
        .with_state(service)
}

fn parse_range_header(raw: &[u8]) -> Option<ByteRange> {
    let text = std::str::from_utf8(raw).ok()?;
    let spec = text.strip_prefix("bytes=")?;
    let (start_s, end_s) = spec.split_once('-')?;
    let start: u64 = start_s.parse().ok()?;
    let end: u64 = end_s.parse().ok()?;
    if end < start {
        return None;
    }
    let length = end.checked_sub(start)?.checked_add(1)?;
    Some(ByteRange {
        offset: start,
        length,
    })
}

fn parse_wire_method(method: &HttpMethod) -> Option<Method> {
    match *method {
        HttpMethod::GET => Some(Method::Get),
        HttpMethod::PUT => Some(Method::Put),
        HttpMethod::POST => Some(Method::Post),
        _ => None,
    }
}

async fn persist_effects(
    store: &TypedStore<DynStore>,
    effects: &[Effect],
    ref_etags: &mut BTreeMap<(Domain, RefName), String>,
) -> Result<(), Outcome> {
    for effect in effects {
        match effect {
            Effect::PutPack {
                domain,
                pack,
                nonce,
                bytes,
                index,
            } => {
                let pack_key = StoreKey::Pack {
                    domain: domain.clone(),
                    id: *pack,
                    nonce: *nonce,
                };
                store
                    .create(&pack_key, Bytes::from(bytes.clone()))
                    .await
                    .map_err(|_| Outcome::Unavailable(5))?;
                let idx_bytes = encode_index(index).map_err(|_| Outcome::Unavailable(5))?;
                let idx_key = StoreKey::Index {
                    domain: domain.clone(),
                    id: *pack,
                    nonce: *nonce,
                };
                store
                    .create(&idx_key, Bytes::from(idx_bytes))
                    .await
                    .map_err(|_| Outcome::Unavailable(5))?;
            }
            Effect::Restore {
                domain,
                pack,
                nonce,
            } => {
                let tomb_key = StoreKey::Tombstone {
                    domain: domain.clone(),
                    id: *pack,
                    nonce: *nonce,
                };
                store
                    .delete(&tomb_key)
                    .await
                    .map_err(|_| Outcome::Unavailable(5))?;
            }
            Effect::SwapRef {
                domain,
                name,
                expected,
                new,
            } => {
                let key = StoreKey::Ref {
                    domain: domain.clone(),
                    name: name.clone(),
                };
                let encoded = encode_ref_record(new).map_err(|_| Outcome::Unavailable(5))?;
                if expected.is_none() {
                    match store
                        .create(&key, Bytes::from(encoded))
                        .await
                        .map_err(|_| Outcome::Unavailable(5))?
                    {
                        CreateOutcome::Created { etag, .. } => {
                            ref_etags.insert((domain.clone(), name.clone()), etag);
                        }
                        CreateOutcome::Taken => {
                            return Err(Outcome::Conflict(None));
                        }
                    }
                } else {
                    let current_etag = match ref_etags.get(&(domain.clone(), name.clone())) {
                        Some(tag) => tag.clone(),
                        None => match store
                            .head(&key)
                            .await
                            .map_err(|_| Outcome::Unavailable(5))?
                        {
                            Some(head) => head.etag,
                            None => return Err(Outcome::Conflict(None)),
                        },
                    };
                    match store
                        .swap(&key, &current_etag, Bytes::from(encoded))
                        .await
                        .map_err(|_| Outcome::Unavailable(5))?
                    {
                        SwapOutcome::Swapped { etag, .. } => {
                            ref_etags.insert((domain.clone(), name.clone()), etag);
                        }
                        SwapOutcome::Mismatch => {
                            return Err(Outcome::Conflict(None));
                        }
                    }
                }
            }
            Effect::AppendLog {
                domain,
                name,
                entry,
            } => {
                let key = entry.key(domain.clone(), name.clone());
                let encoded = entry.encode().map_err(|_| Outcome::Unavailable(5))?;
                let _ = store
                    .create(&key, Bytes::from(encoded))
                    .await
                    .map_err(|_| Outcome::Unavailable(5))?;
            }
        }
    }
    Ok(())
}

async fn handle_raw_http(
    State(service): State<TerranedService>,
    OriginalUri(uri): OriginalUri,
    request: AxumRequest,
) -> Response<Body> {
    let now = service.inner.clock.realtime_secs();
    let method = request.method().clone();
    let headers = request.headers().clone();

    let raw_target = uri
        .path_and_query()
        .map_or_else(|| uri.path(), |pq| pq.as_str())
        .to_owned();
    let (raw_path_bytes, raw_query_bytes) = cut_target(raw_target.as_bytes());
    let raw_path = std::str::from_utf8(raw_path_bytes).unwrap_or("");
    let raw_query = std::str::from_utf8(raw_query_bytes).unwrap_or("");
    let is_private_path = raw_path_bytes.starts_with(b"/v1/private/");
    let fallback_cc = if is_private_path {
        Some(PRIVATE_CACHE_CONTROL)
    } else {
        None
    };

    // Enforce `max_pack` inside the handler so oversized `/v1/private/*`
    // requests always receive a CBOR 413 with `Cache-Control: private, no-store`.
    let limited = Limited::new(request.into_body(), service.inner.config.max_pack);
    let body = match limited.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return empty_error_response(Outcome::TooLarge, fallback_cc, now);
        }
    };

    // Dispatch non-/v1 routes to mounted protocol surfaces first.
    if !raw_path.starts_with("/v1/") && raw_path != "/v1" {
        let mut state = service.inner.state.write().await;
        let TerranedState {
            gateway, surfaces, ..
        } = &mut *state;
        let store_ref = &gateway.store;
        let mut auth = SurfaceAuthContext {
            issuers: &service.inner.config.issuers,
            replay: &mut gateway.replay,
            epochs: |domain: &Domain, path: &[Vec<u8>]| store_ref.epoch_of_path(domain, path),
            now,
        };
        if let Some(surface_resp) = surfaces.try_handle(
            &method,
            &raw_target,
            raw_path,
            raw_query,
            &headers,
            &body,
            &mut auth,
        ) {
            return surface_resp;
        }
        return empty_error_response(Outcome::Absent, None, now);
    }

    let Some(wire_method) = parse_wire_method(&method) else {
        return empty_error_response(Outcome::Absent, fallback_cc, now);
    };

    let parsed_route = Route::parse(wire_method, raw_path_bytes, raw_query_bytes);
    let cache_control = parsed_route
        .as_ref()
        .and_then(cache_control_header)
        .or(fallback_cc);

    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| parse_authorization_header_within_limits(v.as_bytes()).ok());
    let proof = headers
        .get("terrane-proof")
        .and_then(|v| Proof::parse_header(v.as_bytes()).ok());
    let if_match = headers.get(header::IF_MATCH).map(|v| v.as_bytes().to_vec());
    let if_none_match = headers
        .get(header::IF_NONE_MATCH)
        .map(|v| v.as_bytes().to_vec());
    let range = headers
        .get(header::RANGE)
        .and_then(|v| parse_range_header(v.as_bytes()));

    let wire_req = GatewayRequest {
        method: wire_method,
        path: raw_path_bytes.to_vec(),
        query: raw_query_bytes.to_vec(),
        token,
        proof,
        if_match,
        if_none_match,
        range,
        body: body.to_vec(),
    };

    let Ok(nonce) = service.inner.nonces.next_nonce() else {
        return empty_error_response(Outcome::Unavailable(5), cache_control, now);
    };

    let mut state = service.inner.state.write().await;

    // Run pure gateway logic with O(log N) in-place replay cache update.
    let (response, effects) = {
        let TerranedState { gateway, index, .. } = &mut *state;
        let adapter = WireAdapter {
            config: &service.inner.config,
            index,
            codec: HardenedZstdCodec::default(),
            nonce,
            now,
        };
        gateway_handle_mut(&adapter, gateway, now, &wire_req)
    };

    // Persist accepted effects to the real TypedStore before mutating in-memory shelves.
    if !effects.is_empty() {
        let mut next_etags = state.ref_etags.clone();
        if let Err(outcome) = persist_effects(&service.inner.store, &effects, &mut next_etags).await
        {
            return empty_error_response(outcome, cache_control, now);
        }
        state.ref_etags = next_etags;
        let codec = HardenedZstdCodec::default();
        for effect in &effects {
            state.gateway.store.apply(effect);
            if let Effect::PutPack {
                domain,
                pack,
                bytes,
                ..
            } = effect
            {
                state.packs.insert((domain.clone(), *pack), bytes.clone());
                state.index.index_pack_bytes(bytes, &codec);
            }
        }
    }

    // Materialize response bytes (including pack byte-range headers and 416 on OOB range).
    let mut content_range: Option<String> = None;
    let mut accept_ranges = false;
    let (status_code, body_bytes, content_type, etag) = match &response.body {
        GatewayBody::Pack { domain, id, range } => {
            if let Some(pack_bytes) = state.packs.get(&(domain.clone(), *id)) {
                accept_ranges = true;
                let total = pack_bytes.len() as u64;
                match range {
                    Some(r) => {
                        if r.offset >= total || r.length == 0 {
                            content_range = Some(format!("bytes */{total}"));
                            (
                                StatusCode::RANGE_NOT_SATISFIABLE.as_u16(),
                                Vec::new(),
                                "application/octet-stream",
                                None,
                            )
                        } else {
                            let start = usize::try_from(r.offset).unwrap_or(pack_bytes.len());
                            let len = usize::try_from(r.length).unwrap_or(0);
                            let end_excl = start.saturating_add(len).min(pack_bytes.len());
                            let end_incl = end_excl.saturating_sub(1);
                            content_range = Some(format!("bytes {start}-{end_incl}/{total}"));
                            (
                                StatusCode::PARTIAL_CONTENT.as_u16(),
                                pack_bytes[start..end_excl].to_vec(),
                                "application/octet-stream",
                                None,
                            )
                        }
                    }
                    None => (
                        response.outcome.status(),
                        pack_bytes.clone(),
                        "application/octet-stream",
                        None,
                    ),
                }
            } else {
                let absent_body = Outcome::Absent
                    .encode_body()
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                (
                    Outcome::Absent.status(),
                    absent_body,
                    "application/cbor",
                    None,
                )
            }
        }
        GatewayBody::Index(_) => {
            let encoded = response.encode_bytes().ok().flatten().unwrap_or_default();
            (
                response.outcome.status(),
                encoded,
                "application/octet-stream",
                None,
            )
        }
        GatewayBody::Record(record) => {
            let encoded = response.encode_bytes().ok().flatten().unwrap_or_default();
            let tag = String::from_utf8(format_etag(record.seq)).ok();
            (response.outcome.status(), encoded, "application/cbor", tag)
        }
        _ => {
            let encoded = response.encode_bytes().ok().flatten().unwrap_or_default();
            (response.outcome.status(), encoded, "application/cbor", None)
        }
    };

    let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type);

    if let Ok(date_val) = HeaderValue::from_str(&format_http_date(now)) {
        builder = builder.header(header::DATE, date_val);
    }
    if accept_ranges {
        builder = builder.header(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    }
    if let Some(cr) = content_range
        && let Ok(val) = HeaderValue::from_str(&cr)
    {
        builder = builder.header(header::CONTENT_RANGE, val);
    }
    if let Some(cc) = cache_control
        && let Ok(val) = HeaderValue::from_str(cc)
    {
        builder = builder.header(header::CACHE_CONTROL, val);
    }
    if let Some(tag) = etag
        && let Ok(val) = HeaderValue::from_str(&tag)
    {
        builder = builder.header(header::ETAG, val);
    }
    if let Outcome::Redirect(loc) = &response.outcome
        && let Ok(val) = HeaderValue::from_bytes(loc)
    {
        builder = builder.header(header::LOCATION, val);
    }
    if let Outcome::Unavailable(secs) = response.outcome
        && let Ok(val) = HeaderValue::from_str(&secs.to_string())
    {
        builder = builder.header(header::RETRY_AFTER, val);
    }

    builder
        .body(Body::from(body_bytes))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn empty_error_response(outcome: Outcome, cache_control: Option<&str>, now: u64) -> Response<Body> {
    let status = StatusCode::from_u16(outcome.status()).unwrap_or(StatusCode::NOT_FOUND);
    let body = outcome.encode_body().ok().flatten().unwrap_or_default();
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/cbor");
    if let Ok(date_val) = HeaderValue::from_str(&format_http_date(now)) {
        builder = builder.header(header::DATE, date_val);
    }
    if let Some(cc) = cache_control
        && let Ok(val) = HeaderValue::from_str(cc)
    {
        builder = builder.header(header::CACHE_CONTROL, val);
    }
    builder
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Helper to build a valid single-object raw pack for tests and seeding.
#[must_use]
pub fn build_single_object_pack(kind: Kind, body: Vec<u8>) -> Option<(Digest, Vec<u8>)> {
    let id = object_id(kind, &body);
    let bodies = vec![PackBody {
        kind,
        id,
        codec: PackCodec::Raw,
        stored: body,
    }];
    let pack = close_pack(bodies)?;
    let pack_id = object_id(Kind::Pack, &pack);
    Some((pack_id, pack))
}
