//! Raw-URI Axum HTTP gateway service backed by a persistent
//! [`TypedStore`] and wrapping [`terrane_wire::gateway::handle_mut`].
//!
//! # Module map
//!
//! - `state`: mutable [`TerranedState`], object/commit graph index,
//!   wire adapter, exposure policy binding, and verified surface tree hydration.
//! - `refresh`: lock-minimized three-phase [`TerranedService::refresh_from_store`].
//! - `persist`: surface commit/pack effect construction and durable store writes.
//! - `http`: raw-URI Axum router [`build_router`], `/healthz`, `/metrics`,
//!   strict `Range` header handling, and protocol surface dispatch.

mod h2_unix;
mod hpack;
mod http;
mod persist;
mod reapi_unix;
mod refresh;
mod state;
mod wal_sidecar;

use std::collections::{BTreeMap, BTreeSet};
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use axum::body::Bytes;
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use terrane_config::{Config as DaemonConfig, Exposure, SurfaceKind};
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::object_id;
use terrane_core::refs::{RefName, RefRecord};
use terrane_edge::sigv4::SigV4Config;
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::records::{LogEntry, Tombstone};
use terrane_format::ref_record::decode_ref_record;
use terrane_pack::{HardenedZstdCodec, PackBody, PackCodec, close_pack, decode_index};
use terrane_store::backend::{ObjectStore, TypedStore};
use terrane_store::clock::{Clock, NonceSource};
use terrane_store::error::StoreError;
use terrane_store::memory::MemoryBucket;
use terrane_store::model::{
    CreateOutcome, GetResult, HeadResult, ListEntry, OpenMode, SwapOutcome,
};
use terrane_wire::gateway::{CollectTiming, GatewayShelf, PRESIGN_LIFETIME_SECS};
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};
use tokio_rustls::TlsAcceptor;

use crate::surfaces::SurfaceId;

use self::state::hydrate_all_surfaces;

pub use self::h2_unix::UnixH2Stream;
pub use self::http::build_router;
pub use self::reapi_unix::{bind_reapi_unix_listener, serve_reapi_unix};
pub use self::state::TerranedState;
pub use self::wal_sidecar::{INITIAL_PREV_WAL_HASH, WalSidecarBuffer, WalSidecarConfig};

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

    /// Duplicate exposure declared for the same protocol [`SurfaceKind`].
    #[error("duplicate exposure configured for protocol surface {0:?}")]
    DuplicateSurfaceExposure(SurfaceKind),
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
    /// Optional object key prefix prepended when signing SigV4 presigned URLs
    /// (matches `S3Store`'s configured bucket prefix).
    pub sigv4_prefix: String,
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
            sigv4_prefix: String::new(),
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
            sigv4_prefix: String::new(),
            presign_lifetime_secs: PRESIGN_LIFETIME_SECS,
        }
    }
}

/// Atomic operational counters and public-domain gauges exposed by
/// `GET /healthz` and `GET /metrics` without locking [`TerranedState`].
#[derive(Default)]
pub(super) struct TerranedMetrics {
    gateway_requests_total: AtomicU64,
    surface_nix_requests_total: AtomicU64,
    surface_reapi_requests_total: AtomicU64,
    surface_oci_requests_total: AtomicU64,
    surface_actions_requests_total: AtomicU64,
    store_refreshes_total: AtomicU64,
    packs_count: AtomicU64,
    refs_count: AtomicU64,
}

impl TerranedMetrics {
    pub(super) fn inc_gateway_request(&self) {
        self.gateway_requests_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_surface_request(&self, surface: SurfaceId) {
        let counter = match surface {
            SurfaceId::Nix => &self.surface_nix_requests_total,
            SurfaceId::Reapi => &self.surface_reapi_requests_total,
            SurfaceId::Oci => &self.surface_oci_requests_total,
            SurfaceId::Actions => &self.surface_actions_requests_total,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_store_refresh(&self) {
        self.store_refreshes_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn sync_public_gauges(&self, state: &TerranedState) {
        self.packs_count
            .store(state.public_pack_count(), Ordering::Relaxed);
        self.refs_count
            .store(state.public_ref_count(), Ordering::Relaxed);
    }

    pub(super) fn public_counts(&self) -> (u64, u64) {
        (
            self.packs_count.load(Ordering::Relaxed),
            self.refs_count.load(Ordering::Relaxed),
        )
    }

    pub(super) fn render_prometheus(&self) -> String {
        let gw = self.gateway_requests_total.load(Ordering::Relaxed);
        let nix = self.surface_nix_requests_total.load(Ordering::Relaxed);
        let reapi = self.surface_reapi_requests_total.load(Ordering::Relaxed);
        let oci = self.surface_oci_requests_total.load(Ordering::Relaxed);
        let actions = self.surface_actions_requests_total.load(Ordering::Relaxed);
        let refreshes = self.store_refreshes_total.load(Ordering::Relaxed);
        let (packs, refs) = self.public_counts();
        format!(
            "# HELP terrane_gateway_requests_total Total HTTP requests handled by the /v1 gateway API.\n\
             # TYPE terrane_gateway_requests_total counter\n\
             terrane_gateway_requests_total {gw}\n\
             # HELP terrane_surface_requests_total Total HTTP requests handled by mounted protocol surfaces.\n\
             # TYPE terrane_surface_requests_total counter\n\
             terrane_surface_requests_total{{surface=\"nix\"}} {nix}\n\
             terrane_surface_requests_total{{surface=\"reapi\"}} {reapi}\n\
             terrane_surface_requests_total{{surface=\"oci\"}} {oci}\n\
             terrane_surface_requests_total{{surface=\"actions\"}} {actions}\n\
             # HELP terrane_gateway_packs_total Current number of public-domain packs loaded in the gateway.\n\
             # TYPE terrane_gateway_packs_total gauge\n\
             terrane_gateway_packs_total {packs}\n\
             # HELP terrane_gateway_refs_total Current number of public-domain refs loaded in the gateway.\n\
             # TYPE terrane_gateway_refs_total gauge\n\
             terrane_gateway_refs_total {refs}\n\
             # HELP terrane_store_refreshes_total Total completed store refresh scans.\n\
             # TYPE terrane_store_refreshes_total counter\n\
             terrane_store_refreshes_total {refreshes}\n"
        )
    }
}

fn derive_surface_signing_seed(nonces: &dyn NonceSource) -> Result<[u8; 32], TerranedError> {
    let a = nonces.next_nonce()?;
    let b = nonces.next_nonce()?;
    let mut seed = [0u8; 32];
    seed[..NONCE_BYTES].copy_from_slice(&a);
    seed[NONCE_BYTES..].copy_from_slice(&b);
    Ok(seed)
}

pub(super) struct TerranedInner {
    pub(super) config: TerranedConfig,
    pub(super) store: TypedStore<DynStore>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) nonces: Arc<dyn NonceSource>,
    pub(super) surface_signing_seed: [u8; 32],
    pub(super) metrics: TerranedMetrics,
    /// Serializes remote object-store persistence mutations without holding
    /// `state.write().await` across network/disk I/O.
    pub(super) persist_mutex: Mutex<()>,
    pub(super) state: RwLock<TerranedState>,
}

/// Cloneable handle to a running `terraned` HTTP gateway service.
#[derive(Clone)]
pub struct TerranedService {
    pub(super) inner: Arc<TerranedInner>,
}

impl TerranedService {
    /// Creates an in-memory gateway service backed by [`MemoryBucket`] with
    /// explicit [`Clock`] and [`NonceSource`] (ideal for unit tests).
    ///
    /// # Errors
    ///
    /// Returns [`TerranedError::DuplicateSurfaceExposure`] if `config.exposures`
    /// declares two exposures for the same protocol surface, or
    /// [`TerranedError::Store`] if generating the surface commit signing seed
    /// from `nonces` fails.
    pub fn new(
        config: TerranedConfig,
        clock: Arc<dyn Clock>,
        nonces: Arc<dyn NonceSource>,
    ) -> Result<Self, TerranedError> {
        let mut state = TerranedState::default();
        state.apply_exposure_policies(&config.exposures, config.staging_age, config.max_pack)?;
        if !config.writable {
            state.surfaces.set_read_only();
        }
        let surface_signing_seed = derive_surface_signing_seed(nonces.as_ref())?;
        let store = TypedStore::from_parts(
            DynStore(Arc::new(MemoryBucket::new())),
            if config.writable {
                OpenMode::ReadWrite
            } else {
                OpenMode::ReadOnly
            },
        );
        let metrics = TerranedMetrics::default();
        metrics.sync_public_gauges(&state);
        Ok(Self {
            inner: Arc::new(TerranedInner {
                config,
                store,
                clock,
                nonces,
                surface_signing_seed,
                metrics,
                persist_mutex: Mutex::new(()),
                state: RwLock::new(state),
            }),
        })
    }

    /// Opens a persistent gateway service backed by `store`, loading or
    /// persisting `STORE` and hydrating all packs, pack indexes, refs, logs,
    /// tombstones, and mounted protocol surface trees across daemon restarts.
    ///
    /// # Errors
    ///
    /// Returns [`TerranedError::DuplicateSurfaceExposure`] if `config.exposures`
    /// declares duplicate protocol surfaces, or [`TerranedError::Store`] if
    /// reading, persisting `STORE`, deriving the signing seed, or listing
    /// existing store objects fails.
    pub async fn open(
        mut config: TerranedConfig,
        store: TypedStore<DynStore>,
        clock: Arc<dyn Clock>,
        nonces: Arc<dyn NonceSource>,
    ) -> Result<Self, TerranedError> {
        if store.mode() == OpenMode::ReadOnly {
            config.writable = false;
        }

        // Load persisted STORE record or initialize it on first start, reading
        // back the winner if a concurrent replica created STORE first.
        if let Some(existing) = store.get(&StoreKey::Store).await? {
            config.store_info = existing.value.to_vec();
        } else if config.writable {
            match store
                .create(&StoreKey::Store, Bytes::from(config.store_info.clone()))
                .await?
            {
                CreateOutcome::Created { .. } => {}
                CreateOutcome::Taken => {
                    let winner = store.get(&StoreKey::Store).await?.ok_or_else(|| {
                        TerranedError::Store(StoreError::Io(std::io::Error::new(
                            std::io::ErrorKind::NotFound,
                            "STORE disappeared after concurrent creation",
                        )))
                    })?;
                    config.store_info = winner.value.to_vec();
                }
            }
        }

        let surface_signing_seed = derive_surface_signing_seed(nonces.as_ref())?;

        let mut state = TerranedState::default();
        state.apply_exposure_policies(&config.exposures, config.staging_age, config.max_pack)?;
        if !config.writable {
            state.surfaces.set_read_only();
        }

        let entries = store.list_prefix("").await?;
        let codec = HardenedZstdCodec::default();
        let mut shelves: BTreeMap<Domain, GatewayShelf> = BTreeMap::new();
        let mut logs_by_ref: BTreeMap<(Domain, RefName), Vec<(u64, RefRecord)>> = BTreeMap::new();

        // Only load committed `.pack` objects that have a sibling `.idx` key.
        let indexed_pairs: BTreeSet<(Domain, Digest, [u8; NONCE_BYTES])> = entries
            .iter()
            .filter_map(|e| match StoreKey::parse(&e.key) {
                Ok(StoreKey::Index { domain, id, nonce }) => Some((domain, id, nonce)),
                _ => None,
            })
            .collect();

        for entry in entries {
            let Ok(key) = StoreKey::parse(&entry.key) else {
                continue;
            };
            match key {
                StoreKey::Pack { domain, id, nonce } => {
                    if !indexed_pairs.contains(&(domain.clone(), id, nonce)) {
                        continue;
                    }
                    if let Some(res) = store
                        .get(&StoreKey::Pack {
                            domain: domain.clone(),
                            id,
                            nonce,
                        })
                        .await?
                    {
                        let raw = res.value.to_vec();
                        if object_id(Kind::Pack, &raw) != id {
                            tracing::warn!(
                                "skipping corrupt pack {} in store during open (digest mismatch)",
                                entry.key
                            );
                            continue;
                        }
                        state.index.index_pack_bytes(&raw, &codec);
                        state.packs.insert((domain.clone(), id), raw);
                        state.known_domains.insert(domain.clone());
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
                        state.known_domains.insert(domain.clone());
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
                        state.known_domains.insert(domain.clone());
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
                        state.known_domains.insert(domain.clone());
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
                        state.known_domains.insert(domain.clone());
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

        let now = clock.realtime_secs();
        hydrate_all_surfaces(&mut state, now);

        let metrics = TerranedMetrics::default();
        metrics.sync_public_gauges(&state);

        Ok(Self {
            inner: Arc::new(TerranedInner {
                config,
                store,
                clock,
                nonces,
                surface_signing_seed,
                metrics,
                persist_mutex: Mutex::new(()),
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
