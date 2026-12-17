//! Raw-URI Axum HTTP gateway service backed by a persistent
//! [`TypedStore`] and wrapping [`terrane_wire::gateway::handle_mut`].
//!
//! # Module map
//!
//! - `state`: mutable [`TerranedState`], object graph index, wire adapter,
//!   exposure policy binding, and unified WAL/L1 surface hydration.
//! - `refresh`: lock-minimized three-phase [`TerranedService::refresh_from_store`].
//! - `persist`: immutable create-if-absent store effect execution, WAL-backed
//!   protocol-surface persistence, and `ns = "access"` LRU touch emission.
//! - `http`: raw-URI Axum router [`build_router`], `/healthz`, `/metrics`,
//!   strict `Range` and `Terrane-Selector` header handling, and protocol
//!   surface dispatch.

mod h2_unix;
mod hpack;
mod http;
mod persist;
mod reapi_unix;
mod refresh;
mod state;

use std::collections::BTreeMap;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use axum::body::Bytes;
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use terrane_authz::{ReplayCache, TokenBundle};
use terrane_catalog::{CatalogTiming, FreshnessMode, QuorumPolicy, Selector, Tier};
use terrane_config::{
    Config as DaemonConfig, DEFAULT_MAX_SCAN_LIMIT, Exposure, SurfaceKind, parse_selector_spec,
};
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::object_id;
use terrane_edge::sigv4::SigV4Config;
use terrane_format::domain::Domain;
use terrane_format::keys::StoreKey;
use terrane_format::records::StoreRecord;
use terrane_pack::{PackBody, PackCodec, close_pack};
use terrane_store::backend::{ObjectStore, TypedStore};
use terrane_store::clock::{Clock, NonceSource};
use terrane_store::error::StoreError;
use terrane_store::memory::MemoryBucket;
use terrane_store::model::{
    CreateOutcome, GetResult, HeadResult, ListEntry, OpenMode, SwapOutcome,
};
use terrane_wire::gateway::PRESIGN_LIFETIME_SECS;
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};
use tokio_rustls::TlsAcceptor;

use crate::surfaces::SurfaceId;

use self::http::AccessTouchCommand;
use self::refresh::{KnownStoreKeys, merge_store_delta, scan_store_delta};
use self::state::PackLruCache;

pub use self::h2_unix::UnixH2Stream;
pub use self::http::build_router;
pub use self::reapi_unix::{
    DEFAULT_REAPI_UNIX_MODE, ReapiUnixPeerPolicy, SANDBOX_UID_BASE_MIN, bind_reapi_unix_listener,
    serve_reapi_unix, validate_reapi_unix_mode,
};
pub use self::state::TerranedState;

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

    async fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<Bytes>, StoreError> {
        self.0.get_range(key, offset, len).await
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

    async fn get_stream(
        &self,
        key: &str,
    ) -> Result<Option<(HeadResult, terrane_store::ByteStream)>, StoreError> {
        self.0.get_stream(key).await
    }

    async fn get_range_stream(
        &self,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Option<terrane_store::ByteStream>, StoreError> {
        self.0.get_range_stream(key, offset, len).await
    }

    async fn create_stream(
        &self,
        key: &str,
        content_len: u64,
        body: terrane_store::ByteStream,
    ) -> Result<CreateOutcome, StoreError> {
        self.0.create_stream(key, content_len, body).await
    }

    async fn list_prefix_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        max_keys: usize,
    ) -> Result<terrane_store::ListPage, StoreError> {
        self.0.list_prefix_page(prefix, cursor, max_keys).await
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

/// Returns the default catch-all monotonic provenance [`Selector`] used when a
/// request omits `Terrane-Selector` and no stricter default is configured.
#[must_use]
pub fn default_gateway_selector() -> Selector {
    Selector {
        tiers: vec![Tier {
            name: b"default".to_vec(),
            required_labels: Vec::new(),
            priority: 0,
            allow_fallback_on_miss: true,
            allow_fallback_on_recall: false,
        }],
        required_local: Vec::new(),
        freshness: FreshnessMode::Monotonic,
        local_floor_seq: 0,
    }
}

/// Runtime configuration of a [`TerranedService`] instance.
#[derive(Clone)]
pub struct TerranedConfig {
    /// Raw canonical CBOR `STORE` descriptor served on `GET /v1/store`.
    pub store_info: Vec<u8>,
    /// 32-byte Ed25519 issuer public keys accepted on root token blocks.
    pub issuers: Vec<Vec<u8>>,
    /// 32-byte Ed25519 Snapshot authority public keys.
    pub snapshot_keys: Vec<Vec<u8>>,
    /// 32-byte Ed25519 Timestamp authority public keys.
    pub ts_keys: Vec<Vec<u8>>,
    /// Positive endorsement quorum policies enforced on `POST /v1/<d>/provenance/endorse`
    /// and catalog selection.
    pub policies: Vec<QuorumPolicy>,
    /// Default provenance selector when a request omits `Terrane-Selector`.
    pub default_selector: Selector,
    /// Optional deployment floor on strict snapshot freshness `max_age`.
    pub min_freshness: Option<u64>,
    /// Maximum rows returned per `GET /v1/<d>/catalog/<ns>` scan page.
    pub max_scan_limit: usize,
    /// Optional path to the CBOR [`TokenBundle`] used for `ns = "access"` LRU touch writes.
    pub access_touch_token_file: Option<String>,
    /// Optional loaded [`TokenBundle`] used for `ns = "access"` LRU touch writes.
    pub access_touch_bundle: Option<TokenBundle>,
    /// Whether mutating routes (`packPut`, `walAppend`, `walPackPut`, `endorse`, `recall`) are accepted.
    pub writable: bool,
    /// Maximum accepted pack body size in bytes (enforced inside the handler).
    pub max_pack: usize,
    /// Remaining store quota room in bytes.
    pub room: usize,
    /// Unified catalog collector timing constants.
    pub timing: CatalogTiming,
    /// Seconds unfinished surface uploads remain staged.
    pub staging_age: u64,
    /// Configured protocol exposures.
    pub exposures: Vec<Exposure>,
    /// Optional in-memory [`TokenBundle`] overrides for protocol exposures (primarily for tests).
    pub exposure_bundles: BTreeMap<SurfaceId, TokenBundle>,
    /// Optional per-disclosure-domain [`TokenBundle`] writers for
    /// [`SurfaceId::Reapi`] (`--reapi-domain-token <domain>=<path>`).
    pub reapi_domain_bundles: BTreeMap<Domain, TokenBundle>,
    /// Optional AWS SigV4 configuration for presigned bucket GET URLs.
    pub sigv4: Option<SigV4Config>,
    /// Optional object key prefix prepended when signing SigV4 presigned URLs
    /// (matches `S3Store`'s configured bucket prefix).
    pub sigv4_prefix: String,
    /// Presigned URL lifetime in seconds (default `900`).
    pub presign_lifetime_secs: u64,
}

impl std::fmt::Debug for TerranedConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TerranedConfig")
            .field("store_info_len", &self.store_info.len())
            .field("issuers_count", &self.issuers.len())
            .field("snapshot_keys_count", &self.snapshot_keys.len())
            .field("ts_keys_count", &self.ts_keys.len())
            .field("policies_count", &self.policies.len())
            .field("default_selector", &self.default_selector)
            .field("min_freshness", &self.min_freshness)
            .field("max_scan_limit", &self.max_scan_limit)
            .field("access_touch_token_file", &self.access_touch_token_file)
            .field(
                "access_touch_bundle",
                &self.access_touch_bundle.as_ref().map(|_| "[REDACTED]"),
            )
            .field("writable", &self.writable)
            .field("max_pack", &self.max_pack)
            .field("room", &self.room)
            .field("timing", &self.timing)
            .field("staging_age", &self.staging_age)
            .field("exposures", &self.exposures)
            .field("exposure_bundles_count", &self.exposure_bundles.len())
            .field(
                "reapi_domain_bundles_count",
                &self.reapi_domain_bundles.len(),
            )
            .field("sigv4", &self.sigv4)
            .field("sigv4_prefix", &self.sigv4_prefix)
            .field("presign_lifetime_secs", &self.presign_lifetime_secs)
            .finish()
    }
}

impl TerranedConfig {
    /// Creates a standard writable gateway configuration with default timing and limits.
    #[must_use]
    pub fn new(store_info: Vec<u8>, issuers: Vec<Vec<u8>>) -> Self {
        Self {
            store_info,
            issuers,
            snapshot_keys: Vec::new(),
            ts_keys: Vec::new(),
            policies: Vec::new(),
            default_selector: default_gateway_selector(),
            min_freshness: None,
            max_scan_limit: usize::try_from(DEFAULT_MAX_SCAN_LIMIT).unwrap_or(1000),
            access_touch_token_file: None,
            access_touch_bundle: None,
            writable: true,
            max_pack: 128 * 1024 * 1024,
            room: usize::MAX / 2,
            timing: CatalogTiming::standard(),
            staging_age: 3600,
            exposures: Vec::new(),
            exposure_bundles: BTreeMap::new(),
            reapi_domain_bundles: BTreeMap::new(),
            sigv4: None,
            sigv4_prefix: String::new(),
            presign_lifetime_secs: PRESIGN_LIFETIME_SECS,
        }
    }

    /// Extracts the 16-byte catalog identity from `self.store_info`.
    #[must_use]
    pub fn catalog_id(&self) -> Vec<u8> {
        StoreRecord::decode(&self.store_info)
            .map(|r| r.catalog_id().to_vec())
            .unwrap_or_default()
    }

    /// Builds a [`TerranedConfig`] honoring all fields of a parsed daemon
    /// [`DaemonConfig`] (`issuers`, `timing`, `staging_age`, `exposures`,
    /// `gateway.*`, and `catalog.*`).
    #[must_use]
    pub fn from_daemon_config(cfg: &DaemonConfig, store_info: Vec<u8>) -> Self {
        let max_pack = cfg
            .gateway
            .as_ref()
            .and_then(|g| usize::try_from(g.max_pack).ok())
            .unwrap_or(128 * 1024 * 1024);
        let default_selector = cfg
            .gateway
            .as_ref()
            .and_then(|g| g.default_selector.as_deref())
            .and_then(parse_selector_spec)
            .unwrap_or_else(default_gateway_selector);
        let max_scan_limit = cfg.gateway.as_ref().map_or(
            usize::try_from(DEFAULT_MAX_SCAN_LIMIT).unwrap_or(1000),
            |g| usize::try_from(g.max_scan_limit).unwrap_or(usize::MAX),
        );
        let access_touch_token_file = cfg
            .gateway
            .as_ref()
            .and_then(|g| g.access_touch_token_file.clone());
        let access_touch_bundle = access_touch_token_file
            .as_deref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|raw| TokenBundle::decode(&raw).ok());

        let (snapshot_keys, ts_keys, min_freshness, policies) = match &cfg.catalog {
            Some(cat) => (
                cat.snapshot_keys.clone(),
                cat.ts_keys.clone(),
                cat.min_freshness,
                cat.quorum_rules
                    .iter()
                    .map(|r| QuorumPolicy {
                        label_key: r.label_key.clone(),
                        label_value: r.label_value.clone(),
                        authorized_endorsers: r.authorized_endorsers.clone(),
                        threshold: r.threshold,
                    })
                    .collect(),
            ),
            None => (Vec::new(), Vec::new(), None, Vec::new()),
        };

        Self {
            store_info,
            issuers: cfg.issuers.clone(),
            snapshot_keys,
            ts_keys,
            policies,
            default_selector,
            min_freshness,
            max_scan_limit,
            access_touch_token_file,
            access_touch_bundle,
            writable: true,
            max_pack,
            room: usize::MAX / 2,
            timing: cfg.timing,
            staging_age: cfg.staging_age,
            exposures: cfg.exposures.clone(),
            exposure_bundles: BTreeMap::new(),
            reapi_domain_bundles: BTreeMap::new(),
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
    wal_segments_count: AtomicU64,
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
        self.wal_segments_count
            .store(state.public_wal_count(), Ordering::Relaxed);
    }

    pub(super) fn public_counts(&self) -> (u64, u64) {
        (
            self.packs_count.load(Ordering::Relaxed),
            self.wal_segments_count.load(Ordering::Relaxed),
        )
    }

    pub(super) fn render_prometheus(&self) -> String {
        let gw = self.gateway_requests_total.load(Ordering::Relaxed);
        let nix = self.surface_nix_requests_total.load(Ordering::Relaxed);
        let reapi = self.surface_reapi_requests_total.load(Ordering::Relaxed);
        let oci = self.surface_oci_requests_total.load(Ordering::Relaxed);
        let actions = self.surface_actions_requests_total.load(Ordering::Relaxed);
        let refreshes = self.store_refreshes_total.load(Ordering::Relaxed);
        let (packs, wals) = self.public_counts();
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
             # HELP terrane_gateway_wal_segments_total Current number of public-domain WAL segments loaded in the gateway.\n\
             # TYPE terrane_gateway_wal_segments_total gauge\n\
             terrane_gateway_wal_segments_total {wals}\n\
             # HELP terrane_store_refreshes_total Total completed store refresh scans.\n\
             # TYPE terrane_store_refreshes_total counter\n\
             terrane_store_refreshes_total {refreshes}\n"
        )
    }
}

pub(super) struct TerranedInner {
    pub(super) config: TerranedConfig,
    pub(super) store: TypedStore<DynStore>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) nonces: Arc<dyn NonceSource>,
    pub(super) metrics: TerranedMetrics,
    /// Dedicated monotonic replay cache split out of [`TerranedState`] so read
    /// routes can run concurrently under `state.read().await`.
    pub(super) replay: std::sync::Mutex<ReplayCache>,
    /// Bounded LRU cache of verified raw `.pack` payloads; misses fall through
    /// to `ObjectStore::get_range` without holding `state`.
    pack_cache: std::sync::Mutex<PackLruCache>,
    /// Lazily spawned background `ns = "access"` LRU touch batching channel.
    touch_tx: std::sync::Mutex<Option<tokio::sync::mpsc::Sender<AccessTouchCommand>>>,
    /// Serializes remote object-store persistence mutations without holding
    /// `state.write().await` across network/disk I/O.
    pub(super) persist_mutex: Mutex<()>,
    /// Serializes store refresh scans so concurrent refreshes cannot overlap
    /// and apply an older scan snapshot after a newer one.
    pub(super) refresh_mutex: Mutex<()>,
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
    /// declares two exposures for the same protocol surface.
    pub fn new(
        mut config: TerranedConfig,
        clock: Arc<dyn Clock>,
        nonces: Arc<dyn NonceSource>,
    ) -> Result<Self, TerranedError> {
        if config.access_touch_bundle.is_none()
            && let Some(path) = config.access_touch_token_file.as_deref()
            && let Ok(raw) = std::fs::read(path)
            && let Ok(bundle) = TokenBundle::decode(&raw)
        {
            config.access_touch_bundle = Some(bundle);
        }
        let mut state = TerranedState::default();
        state.apply_exposure_policies(
            &config.exposures,
            config.staging_age,
            config.max_pack,
            &config.exposure_bundles,
            &config.reapi_domain_bundles,
        )?;
        if !config.writable {
            state.surfaces.set_read_only();
        }
        let store = TypedStore::from_parts(
            DynStore(Arc::new(MemoryBucket::new())),
            if config.writable {
                OpenMode::CreateOnly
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
                metrics,
                replay: std::sync::Mutex::new(ReplayCache::default()),
                pack_cache: std::sync::Mutex::new(PackLruCache::default()),
                touch_tx: std::sync::Mutex::new(None),
                persist_mutex: Mutex::new(()),
                refresh_mutex: Mutex::new(()),
                state: RwLock::new(state),
            }),
        })
    }

    /// Opens a persistent gateway service backed by `store`, loading or
    /// persisting `STORE` and hydrating all main packs, WAL delta packs,
    /// tombstones, L0 WAL segments, L1 manifests/snapshots/timestamps/hotcaches,
    /// endorsements, global + domain recalls, and mounted protocol surfaces
    /// across daemon restarts.
    ///
    /// # Errors
    ///
    /// Returns [`TerranedError::DuplicateSurfaceExposure`] if `config.exposures`
    /// declares duplicate protocol surfaces, or [`TerranedError::Store`] if
    /// reading, persisting `STORE`, or scanning existing store objects fails.
    pub async fn open(
        mut config: TerranedConfig,
        store: TypedStore<DynStore>,
        clock: Arc<dyn Clock>,
        nonces: Arc<dyn NonceSource>,
    ) -> Result<Self, TerranedError> {
        if store.mode() == OpenMode::ReadOnly {
            config.writable = false;
        }
        if config.access_touch_bundle.is_none()
            && let Some(path) = config.access_touch_token_file.as_deref()
            && let Ok(raw) = std::fs::read(path)
            && let Ok(bundle) = TokenBundle::decode(&raw)
        {
            config.access_touch_bundle = Some(bundle);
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

        let mut state = TerranedState::default();
        state.apply_exposure_policies(
            &config.exposures,
            config.staging_age,
            config.max_pack,
            &config.exposure_bundles,
            &config.reapi_domain_bundles,
        )?;
        if !config.writable {
            state.surfaces.set_read_only();
        }

        let delta = scan_store_delta(&store, &KnownStoreKeys::default()).await?;
        let now = clock.realtime_secs();
        let mut pack_cache = PackLruCache::default();
        merge_store_delta(&mut state, &mut pack_cache, &config, delta, 0, now);

        let metrics = TerranedMetrics::default();
        metrics.sync_public_gauges(&state);

        Ok(Self {
            inner: Arc::new(TerranedInner {
                config,
                store,
                clock,
                nonces,
                metrics,
                replay: std::sync::Mutex::new(ReplayCache::default()),
                pack_cache: std::sync::Mutex::new(pack_cache),
                touch_tx: std::sync::Mutex::new(None),
                persist_mutex: Mutex::new(()),
                refresh_mutex: Mutex::new(()),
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
