//! Raw-URI Axum HTTP gateway service backed by a persistent
//! [`TypedStore`] with zero-hydration on-demand catalog and pack serving.
//!
//! # Module map
//!
//! - `state`: mutable [`TerranedState`], bounded `ObjectIndex`, incremental
//!   live-object location index, wire adapter, exposure policy binding, and
//!   on-demand catalog/blob serving.
//! - `refresh`: lock-minimized three-phase [`TerranedService::refresh_from_store`]
//!   and per-domain lazy loading with zero eager `.pack` downloads.
//! - `persist`: immutable create-if-absent store effect execution, direct-delta
//!   WAL/delta-pack protocol-surface persistence, and `ns = "access"` LRU touch
//!   emission.
//! - `http`: raw-URI Axum router [`build_router`], `/healthz`, `/readyz`,
//!   `/metrics`, streaming pack & surface body I/O, strict `Range` and
//!   `Terrane-Selector` header handling, and protocol surface dispatch.

mod h2_unix;
mod hpack;
mod http;
mod loopback_nix;
mod persist;
mod reapi_unix;
mod refresh;
mod state;

use std::collections::BTreeMap;
use std::io::BufReader;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Bytes;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use lru::LruCache;
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use terrane_authz::{
    DEFAULT_SHARDED_REPLAY_ENTRIES, MAX_FUTURE_SKEW_SECS, ShardedReplayCache, TokenBundle,
};
use terrane_catalog::{CatalogTiming, FreshnessMode, QuorumPolicy, Selector, Tier};
use terrane_config::{
    Config as DaemonConfig, DEFAULT_MAX_SCAN_LIMIT, Exposure, NixSigningKey, StoreRouteConfig,
    SurfaceKind, parse_selector_spec,
};
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::object_id;
use terrane_edge::sigv4::SigV4Config;
use terrane_format::domain::Domain;
use terrane_format::keys::StoreKey;
use terrane_format::records::StoreRecord;
use terrane_pack::{PackBody, PackCodec, close_pack};
use terrane_store::backend::{ObjectStore, TypedStore};
use terrane_store::client::ByteBudgetLru;
use terrane_store::clock::{Clock, NonceSource};
use terrane_store::error::StoreError;
use terrane_store::memory::MemoryBucket;
use terrane_store::model::{
    CreateOutcome, GetResult, HeadResult, ListEntry, OpenMode, SwapOutcome,
};
use terrane_store::writer::BoundedWriterPool;
use terrane_wire::gateway::PRESIGN_LIFETIME_SECS;
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};
use tokio_rustls::TlsAcceptor;

use crate::surfaces::staging::SurfaceStaging;
use crate::surfaces::{SurfaceBearerRule, SurfaceId, load_surface_bearer_tokens};

use self::http::AccessTouchCommand;
use self::refresh::{KnownStoreKeys, merge_store_delta, scan_store_delta};
use self::state::{
    DEFAULT_PACK_CACHE_BYTES, ObjectIndex, PackLruCache, VerifiedWalKey, VerifiedWalSlot,
};

pub use self::h2_unix::UnixH2Stream;
pub use self::http::build_router;
pub use self::loopback_nix::{
    LoopbackNixPeer, bind_loopback_nix_listener, build_loopback_nix_router, serve_loopback_nix,
    validate_loopback_socket_addr,
};
pub use self::reapi_unix::{
    DEFAULT_REAPI_UNIX_MODE, ReapiUnixPeerPolicy, SANDBOX_UID_BASE_MIN, bind_reapi_unix_listener,
    serve_reapi_unix, validate_reapi_unix_mode,
};
pub(crate) use self::state::SurfaceKeyLookup;
pub use self::state::TerranedState;

/// Default maximum streaming upload size per protocol-surface object (16 GiB).
pub const DEFAULT_MAX_SURFACE_UPLOAD_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Default maximum entries held in the bounded verified-WAL validation cache.
const MAX_VERIFIED_WAL_CACHE_ENTRIES: usize = 16_384;

/// Default maximum entries held in the Nix `(domain, nar_hash) -> store_path_hash` LRU.
const MAX_NIX_NAR_HASH_CACHE_ENTRIES: usize = 16_384;

/// Default maximum entries held in the Nix `nar_content_digest -> (zstd_file_hash_b32, zstd_file_size)` LRU.
const MAX_NIX_ZSTD_META_CACHE_ENTRIES: usize = 16_384;

/// HTTP/1.1 header read timeout preventing Slowloris attacks.
pub const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// HTTP/2 keep-alive ping interval.
pub const HTTP2_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// HTTP/2 keep-alive ping acknowledgment timeout.
pub const HTTP2_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(15);

/// Enlarged HTTP/2 initial per-stream flow-control window (4 MiB).
pub const HTTP2_INITIAL_STREAM_WINDOW_BYTES: u32 = 4 * 1024 * 1024;

/// Enlarged HTTP/2 initial connection flow-control window (16 MiB).
pub const HTTP2_INITIAL_CONNECTION_WINDOW_BYTES: u32 = 16 * 1024 * 1024;

/// Default maximum concurrent accepted TCP/TLS client connections.
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 1024;

/// Default byte budget for the in-memory object/shard LRU cache (64 MiB).
pub const DEFAULT_SHARD_CACHE_BYTES: usize = DEFAULT_PACK_CACHE_BYTES;

/// Builds a hardened HTTP/1.1 + HTTP/2 auto-detection connection builder with
/// header read timeouts, HTTP/2 keep-alive pings, and enlarged flow-control
/// windows for high-bandwidth gRPC/ByteStream and pack transfers.
#[must_use]
pub fn configure_http_builder() -> AutoHttpBuilder<TokioExecutor> {
    configure_http_builder_with(
        HTTP1_HEADER_READ_TIMEOUT,
        HTTP2_KEEP_ALIVE_INTERVAL,
        HTTP2_KEEP_ALIVE_TIMEOUT,
    )
}

/// Builds a hardened HTTP/1.1 + HTTP/2 auto-detection connection builder using
/// caller-configured timeouts.
#[must_use]
pub fn configure_http_builder_with(
    http1_header_read_timeout: Duration,
    http2_keep_alive_interval: Duration,
    http2_keep_alive_timeout: Duration,
) -> AutoHttpBuilder<TokioExecutor> {
    let mut builder = AutoHttpBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(http1_header_read_timeout);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(http2_keep_alive_interval))
        .keep_alive_timeout(http2_keep_alive_timeout)
        .initial_stream_window_size(HTTP2_INITIAL_STREAM_WINDOW_BYTES)
        .initial_connection_window_size(HTTP2_INITIAL_CONNECTION_WINDOW_BYTES);
    builder
}

/// Dynamic [`ObjectStore`] adapter allowing [`TypedStore`] to wrap `FsStore`,
/// `S3Store`, `GcsJsonStore`, or `MemoryBucket` behind one concrete type.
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

    /// Nix binary-cache signing key loading or validation error.
    #[error("Nix signing key error: {0}")]
    NixSigningKey(String),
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

/// Thread-safe, hot-reloadable [`TlsAcceptor`] handle supporting `SIGHUP`
/// certificate rotation without dropping active connections.
///
/// Failed reloads leave the previously active certificate untouched.
#[derive(Clone)]
pub struct ReloadableTlsAcceptor {
    cert_path: PathBuf,
    key_path: PathBuf,
    current: Arc<std::sync::RwLock<TlsAcceptor>>,
}

impl std::fmt::Debug for ReloadableTlsAcceptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReloadableTlsAcceptor")
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .finish()
    }
}

impl ReloadableTlsAcceptor {
    /// Loads the initial TLS certificate and private key from disk.
    ///
    /// # Errors
    ///
    /// Returns [`TerranedError::Tls`] if the initial certificate or key fails to load.
    pub fn load(cert_path: PathBuf, key_path: PathBuf) -> Result<Self, TerranedError> {
        let acceptor = load_tls_acceptor(&cert_path, &key_path)?;
        Ok(Self {
            cert_path,
            key_path,
            current: Arc::new(std::sync::RwLock::new(acceptor)),
        })
    }

    /// Returns a cloned snapshot of the currently active [`TlsAcceptor`].
    #[must_use]
    pub fn current(&self) -> TlsAcceptor {
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Reloads the certificate chain and private key from disk, atomically
    /// swapping the active acceptor on success or retaining the previous one on
    /// error.
    ///
    /// # Errors
    ///
    /// Returns [`TerranedError::Tls`] if reloading fails (the active acceptor
    /// remains unchanged).
    pub fn reload(&self) -> Result<(), TerranedError> {
        let next = load_tls_acceptor(&self.cert_path, &self.key_path)?;
        let mut guard = self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = next;
        Ok(())
    }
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
    /// When `true`, forces zonal loopback read-only mode (no write probes, no mutations).
    pub read_only: bool,
    /// Optional dedicated admin listener address serving `/healthz`, `/readyz`, and `/metrics`.
    pub admin_address: Option<String>,
    /// Whether `/healthz`, `/readyz`, and `/metrics` are also served on the main HTTP listener
    /// (true when `admin_address` is `None` for backwards compatibility).
    pub serve_admin_on_main: bool,
    /// Maximum proof entries tracked across all shards of the replay cache.
    pub max_replay_entries: usize,
    /// Maximum byte budget for the bounded in-memory pack & object LRU caches.
    pub pack_cache_bytes: usize,
    /// Optional on-disk staging directory for multi-step surface uploads.
    pub staging_dir: Option<PathBuf>,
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
    /// Optional loopback-only Nix binary-cache sidecar listen address
    /// (`127.0.0.1:<port>` or `[::1]:<port>`).
    pub loopback_nix_address: Option<String>,
    /// Optional upstream `terraned` write-gateway base URL (`http://` or
    /// `https://`) used by `--read-only` zonal sidecars to forward writes.
    pub write_gateway: Option<String>,
    /// Optional bearer token sent when forwarding writes from a trusted
    /// local sidecar to [`Self::write_gateway`].
    pub write_gateway_bearer_token: Option<String>,
    /// Opt-in bearer-token auth rules for stock TCP/TLS protocol surface clients.
    pub surface_bearer_tokens: Vec<SurfaceBearerRule>,
    /// Optional externally reachable base URL (e.g. `https://cache.example.com`)
    /// used when emitting absolute Actions SAS URLs and OCI `WWW-Authenticate` realms.
    pub public_url: Option<String>,
    /// Whether TLS is active on the main listener (guides default `https://` scheme).
    pub tls_enabled: bool,
    /// Optional streaming upload ceiling in bytes for protocol surfaces
    /// (defaults to [`DEFAULT_MAX_SURFACE_UPLOAD_BYTES`] when `max_pack` is at
    /// or above the standard 128 MiB threshold).
    pub max_surface_upload_bytes: Option<u64>,
    /// Optional [`BoundedWriterPool`] slot count for direct multi-writer WAL
    /// publishing under `OpenMode::CreateOnly`.
    pub writer_pool_size: Option<usize>,
    /// HTTP/1.1 header read timeout preventing slow-header attacks.
    pub http1_header_read_timeout: Duration,
    /// HTTP/2 keep-alive ping interval.
    pub http2_keep_alive_interval: Duration,
    /// HTTP/2 keep-alive ping acknowledgment timeout.
    pub http2_keep_alive_timeout: Duration,
    /// Optional request timeout applied to outbound store / write-gateway HTTP calls.
    pub store_request_timeout: Option<Duration>,
    /// Maximum concurrent accepted TCP/TLS client connections.
    pub max_concurrent_connections: usize,
    /// Optional maximum byte budget for the in-memory object/shard LRU cache
    /// (defaults to `pack_cache_bytes` when `None`).
    pub shard_cache_bytes: Option<usize>,
    /// Maximum timestamp skew in seconds tolerated by the proof replay cache.
    pub replay_max_skew_secs: u64,
    /// Prefix-scoped object-store routes from `[catalog].routes`.
    pub store_routes: Vec<StoreRouteConfig>,
    /// Optional path to a `0600` Nix binary-cache Ed25519 signing key file
    /// loaded fail-closed when [`Self::nix_signing_key`] is `None`.
    pub nix_signing_key_file: Option<String>,
    /// Optional loaded Nix binary-cache Ed25519 signing key used by writable
    /// gateways to sign committed `.narinfo` records.
    pub nix_signing_key: Option<NixSigningKey>,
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
            .field("read_only", &self.read_only)
            .field("admin_address", &self.admin_address)
            .field("serve_admin_on_main", &self.serve_admin_on_main)
            .field("max_replay_entries", &self.max_replay_entries)
            .field("pack_cache_bytes", &self.pack_cache_bytes)
            .field("staging_dir", &self.staging_dir)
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
            .field("loopback_nix_address", &self.loopback_nix_address)
            .field("write_gateway", &self.write_gateway)
            .field(
                "write_gateway_bearer_token",
                &self
                    .write_gateway_bearer_token
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field(
                "surface_bearer_tokens_count",
                &self.surface_bearer_tokens.len(),
            )
            .field("public_url", &self.public_url)
            .field("tls_enabled", &self.tls_enabled)
            .field("max_surface_upload_bytes", &self.max_surface_upload_bytes)
            .field("writer_pool_size", &self.writer_pool_size)
            .field("http1_header_read_timeout", &self.http1_header_read_timeout)
            .field("http2_keep_alive_interval", &self.http2_keep_alive_interval)
            .field("http2_keep_alive_timeout", &self.http2_keep_alive_timeout)
            .field("store_request_timeout", &self.store_request_timeout)
            .field(
                "max_concurrent_connections",
                &self.max_concurrent_connections,
            )
            .field("shard_cache_bytes", &self.shard_cache_bytes)
            .field("replay_max_skew_secs", &self.replay_max_skew_secs)
            .field("store_routes_count", &self.store_routes.len())
            .field("nix_signing_key_file", &self.nix_signing_key_file)
            .field(
                "nix_signing_key",
                &self.nix_signing_key.as_ref().map(NixSigningKey::key_name),
            )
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
            read_only: false,
            admin_address: None,
            serve_admin_on_main: true,
            max_replay_entries: DEFAULT_SHARDED_REPLAY_ENTRIES,
            pack_cache_bytes: DEFAULT_PACK_CACHE_BYTES,
            staging_dir: None,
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
            loopback_nix_address: None,
            write_gateway: None,
            write_gateway_bearer_token: None,
            surface_bearer_tokens: Vec::new(),
            public_url: None,
            tls_enabled: false,
            max_surface_upload_bytes: None,
            writer_pool_size: None,
            http1_header_read_timeout: HTTP1_HEADER_READ_TIMEOUT,
            http2_keep_alive_interval: HTTP2_KEEP_ALIVE_INTERVAL,
            http2_keep_alive_timeout: HTTP2_KEEP_ALIVE_TIMEOUT,
            store_request_timeout: None,
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS,
            shard_cache_bytes: None,
            replay_max_skew_secs: MAX_FUTURE_SKEW_SECS,
            store_routes: Vec::new(),
            nix_signing_key_file: None,
            nix_signing_key: None,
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
        let gw = cfg.gateway.as_ref();
        let max_pack = gw
            .and_then(|g| usize::try_from(g.max_pack).ok())
            .unwrap_or(128 * 1024 * 1024);
        let default_selector = gw
            .and_then(|g| g.default_selector.as_deref())
            .and_then(parse_selector_spec)
            .unwrap_or_else(default_gateway_selector);
        let max_scan_limit = gw.map_or(
            usize::try_from(DEFAULT_MAX_SCAN_LIMIT).unwrap_or(1000),
            |g| usize::try_from(g.max_scan_limit).unwrap_or(usize::MAX),
        );
        let access_touch_token_file = gw.and_then(|g| g.access_touch_token_file.clone());
        let access_touch_bundle = access_touch_token_file
            .as_deref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|raw| TokenBundle::decode(&raw).ok());
        let read_only = gw.is_some_and(|g| g.read_only);
        let admin_address = gw.and_then(|g| g.admin_address.clone());
        let serve_admin_on_main = admin_address.is_none();
        let max_replay_entries = gw
            .and_then(|g| g.max_replay_entries)
            .and_then(|n| usize::try_from(n).ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_SHARDED_REPLAY_ENTRIES);
        let staging_dir = gw.and_then(|g| g.staging_dir.as_ref()).map(PathBuf::from);
        let loopback_nix_address = gw.and_then(|g| g.loopback_nix_address.clone());
        let write_gateway = gw.and_then(|g| g.write_gateway.clone());
        let public_url = gw.and_then(|g| g.public_url.clone());
        let tls_enabled = gw.is_some_and(|g| g.tls_cert.is_some() && g.tls_key.is_some());
        let max_surface_upload_bytes = gw.and_then(|g| g.max_surface_upload_bytes);
        let surface_bearer_tokens = gw
            .and_then(|g| g.surface_bearer_tokens.as_deref())
            .and_then(|p| load_surface_bearer_tokens(Path::new(p)).ok())
            .unwrap_or_default();
        let http1_header_read_timeout = gw
            .and_then(|g| g.http1_header_read_timeout_secs)
            .filter(|&s| s > 0)
            .map_or(HTTP1_HEADER_READ_TIMEOUT, Duration::from_secs);
        let http2_keep_alive_interval = gw
            .and_then(|g| g.http2_keep_alive_interval_secs)
            .filter(|&s| s > 0)
            .map_or(HTTP2_KEEP_ALIVE_INTERVAL, Duration::from_secs);
        let http2_keep_alive_timeout = gw
            .and_then(|g| g.http2_keep_alive_timeout_secs)
            .filter(|&s| s > 0)
            .map_or(HTTP2_KEEP_ALIVE_TIMEOUT, Duration::from_secs);
        let store_request_timeout = gw
            .and_then(|g| g.store_request_timeout_secs)
            .filter(|&s| s > 0)
            .map(Duration::from_secs);
        let max_concurrent_connections = gw
            .and_then(|g| g.max_concurrent_connections)
            .and_then(|n| usize::try_from(n).ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_MAX_CONCURRENT_CONNECTIONS);
        let pack_cache_bytes = gw
            .and_then(|g| g.pack_cache_bytes)
            .and_then(|n| usize::try_from(n).ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_PACK_CACHE_BYTES);
        let shard_cache_bytes = gw
            .and_then(|g| g.shard_cache_bytes)
            .and_then(|n| usize::try_from(n).ok())
            .filter(|&n| n > 0);
        let replay_max_skew_secs = gw
            .and_then(|g| g.replay_max_skew_secs)
            .filter(|&s| s > 0)
            .unwrap_or(MAX_FUTURE_SKEW_SECS);
        let nix_signing_key_file = gw.and_then(|g| g.nix_signing_key_file.clone());

        let (snapshot_keys, ts_keys, min_freshness, policies, store_routes) = match &cfg.catalog {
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
                cat.routes.clone(),
            ),
            None => (Vec::new(), Vec::new(), None, Vec::new(), Vec::new()),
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
            writable: !read_only,
            read_only,
            admin_address,
            serve_admin_on_main,
            max_replay_entries,
            pack_cache_bytes,
            staging_dir,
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
            loopback_nix_address,
            write_gateway,
            write_gateway_bearer_token: None,
            surface_bearer_tokens,
            public_url,
            tls_enabled,
            max_surface_upload_bytes,
            writer_pool_size: None,
            http1_header_read_timeout,
            http2_keep_alive_interval,
            http2_keep_alive_timeout,
            store_request_timeout,
            max_concurrent_connections,
            shard_cache_bytes,
            replay_max_skew_secs,
            store_routes,
            nix_signing_key_file,
            nix_signing_key: None,
        }
    }
}

/// RAII guard decrementing the `terrane_active_connections` gauge on drop.
pub struct ActiveConnectionGuard {
    service: TerranedService,
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.service.inner.metrics.dec_active_connections();
    }
}

/// Atomic operational counters and per-domain gauges exposed by
/// `GET /healthz`, `GET /readyz`, and `GET /metrics` without locking
/// [`TerranedState`].
#[derive(Default)]
pub(super) struct TerranedMetrics {
    gateway_requests_total: AtomicU64,
    surface_nix_requests_total: AtomicU64,
    surface_reapi_requests_total: AtomicU64,
    surface_oci_requests_total: AtomicU64,
    surface_actions_requests_total: AtomicU64,
    http_responses_2xx_total: AtomicU64,
    http_responses_4xx_total: AtomicU64,
    http_responses_5xx_total: AtomicU64,
    auth_rejections_total: AtomicU64,
    replay_rejections_total: AtomicU64,
    store_refreshes_total: AtomicU64,
    store_refresh_errors_total: AtomicU64,
    wal_publish_retries_total: AtomicU64,
    active_connections: AtomicU64,
    pack_cache_hits_total: AtomicU64,
    pack_cache_misses_total: AtomicU64,
    pack_cache_bytes: AtomicU64,
    replay_cache_entries: AtomicU64,
    access_touches_dropped_total: AtomicU64,
    packs_count: AtomicU64,
    wal_segments_count: AtomicU64,
    domain_counts: std::sync::RwLock<BTreeMap<String, (u64, u64)>>,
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

    pub(super) fn record_http_status(&self, status: u16) {
        match status {
            200..=299 => {
                self.http_responses_2xx_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                self.http_responses_4xx_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            500..=599 => {
                self.http_responses_5xx_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    pub(super) fn inc_auth_rejection(&self) {
        self.auth_rejections_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_replay_rejection(&self) {
        self.replay_rejections_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_store_refresh(&self) {
        self.store_refreshes_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_store_refresh_error(&self) {
        self.store_refresh_errors_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_wal_publish_retry(&self) {
        self.wal_publish_retries_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_active_connections(&self) {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn dec_active_connections(&self) {
        let _ = self
            .active_connections
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                Some(cur.saturating_sub(1))
            });
    }

    pub(super) fn inc_pack_cache_hit(&self) {
        self.pack_cache_hits_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_pack_cache_miss(&self) {
        self.pack_cache_misses_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn set_pack_cache_bytes(&self, bytes: usize) {
        self.pack_cache_bytes
            .store(u64::try_from(bytes).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    pub(super) fn set_replay_cache_entries(&self, count: usize) {
        self.replay_cache_entries
            .store(u64::try_from(count).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    pub(super) fn inc_access_touches_dropped(&self) {
        self.access_touches_dropped_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn sync_public_gauges(&self, state: &TerranedState) {
        self.packs_count
            .store(state.public_pack_count(), Ordering::Relaxed);
        self.wal_segments_count
            .store(state.public_wal_count(), Ordering::Relaxed);
        let mut per_dom = BTreeMap::new();
        for domain in &state.known_domains {
            if let Ok(label) = domain.render() {
                per_dom.insert(
                    label,
                    (
                        state.domain_pack_count(domain),
                        state.domain_wal_count(domain),
                    ),
                );
            }
        }
        let mut guard = self
            .domain_counts
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = per_dom;
    }

    pub(super) fn public_counts(&self) -> (u64, u64) {
        (
            self.packs_count.load(Ordering::Relaxed),
            self.wal_segments_count.load(Ordering::Relaxed),
        )
    }

    pub(super) fn render_prometheus(&self, replay_entries: usize) -> String {
        self.set_replay_cache_entries(replay_entries);
        let gw = self.gateway_requests_total.load(Ordering::Relaxed);
        let nix = self.surface_nix_requests_total.load(Ordering::Relaxed);
        let reapi = self.surface_reapi_requests_total.load(Ordering::Relaxed);
        let oci = self.surface_oci_requests_total.load(Ordering::Relaxed);
        let actions = self.surface_actions_requests_total.load(Ordering::Relaxed);
        let r2xx = self.http_responses_2xx_total.load(Ordering::Relaxed);
        let r4xx = self.http_responses_4xx_total.load(Ordering::Relaxed);
        let r5xx = self.http_responses_5xx_total.load(Ordering::Relaxed);
        let auth_rej = self.auth_rejections_total.load(Ordering::Relaxed);
        let replay_rej = self.replay_rejections_total.load(Ordering::Relaxed);
        let refreshes = self.store_refreshes_total.load(Ordering::Relaxed);
        let refresh_errs = self.store_refresh_errors_total.load(Ordering::Relaxed);
        let wal_retries = self.wal_publish_retries_total.load(Ordering::Relaxed);
        let active_conns = self.active_connections.load(Ordering::Relaxed);
        let cache_hits = self.pack_cache_hits_total.load(Ordering::Relaxed);
        let cache_misses = self.pack_cache_misses_total.load(Ordering::Relaxed);
        let cache_bytes = self.pack_cache_bytes.load(Ordering::Relaxed);
        let replay_occ = self.replay_cache_entries.load(Ordering::Relaxed);
        let touches_dropped = self.access_touches_dropped_total.load(Ordering::Relaxed);
        let (packs, wals) = self.public_counts();

        let mut out = format!(
            "# HELP terrane_gateway_requests_total Total HTTP requests handled by the /v1 gateway API.\n\
             # TYPE terrane_gateway_requests_total counter\n\
             terrane_gateway_requests_total {gw}\n\
             # HELP terrane_surface_requests_total Total HTTP requests handled by mounted protocol surfaces.\n\
             # TYPE terrane_surface_requests_total counter\n\
             terrane_surface_requests_total{{surface=\"nix\"}} {nix}\n\
             terrane_surface_requests_total{{surface=\"reapi\"}} {reapi}\n\
             terrane_surface_requests_total{{surface=\"oci\"}} {oci}\n\
             terrane_surface_requests_total{{surface=\"actions\"}} {actions}\n\
             # HELP terrane_http_responses_total Total HTTP responses emitted grouped by status class.\n\
             # TYPE terrane_http_responses_total counter\n\
             terrane_http_responses_total{{class=\"2xx\"}} {r2xx}\n\
             terrane_http_responses_total{{class=\"4xx\"}} {r4xx}\n\
             terrane_http_responses_total{{class=\"5xx\"}} {r5xx}\n\
             # HELP terrane_auth_rejections_total Total requests rejected due to authentication or authorization failure.\n\
             # TYPE terrane_auth_rejections_total counter\n\
             terrane_auth_rejections_total {auth_rej}\n\
             # HELP terrane_replay_rejections_total Total requests rejected due to proof replay or timestamp skew.\n\
             # TYPE terrane_replay_rejections_total counter\n\
             terrane_replay_rejections_total {replay_rej}\n\
             # HELP terrane_gateway_packs_total Current number of public-domain packs loaded in the gateway.\n\
             # TYPE terrane_gateway_packs_total gauge\n\
             terrane_gateway_packs_total {packs}\n\
             # HELP terrane_gateway_wal_segments_total Current number of public-domain WAL segments loaded in the gateway.\n\
             # TYPE terrane_gateway_wal_segments_total gauge\n\
             terrane_gateway_wal_segments_total {wals}\n\
             # HELP terrane_store_refreshes_total Total completed store refresh scans.\n\
             # TYPE terrane_store_refreshes_total counter\n\
             terrane_store_refreshes_total {refreshes}\n\
             # HELP terrane_store_refresh_errors_total Total failed store refresh scans.\n\
             # TYPE terrane_store_refresh_errors_total counter\n\
             terrane_store_refresh_errors_total {refresh_errs}\n\
             # HELP terrane_wal_publish_retries_total Total WAL publish retries after CAS conflict.\n\
             # TYPE terrane_wal_publish_retries_total counter\n\
             terrane_wal_publish_retries_total {wal_retries}\n\
             # HELP terrane_active_connections Current number of active client connections.\n\
             # TYPE terrane_active_connections gauge\n\
             terrane_active_connections {active_conns}\n\
             # HELP terrane_pack_cache_hits_total Total pack and object LRU cache hits.\n\
             # TYPE terrane_pack_cache_hits_total counter\n\
             terrane_pack_cache_hits_total {cache_hits}\n\
             # HELP terrane_pack_cache_misses_total Total pack and object LRU cache misses served via object store.\n\
             # TYPE terrane_pack_cache_misses_total counter\n\
             terrane_pack_cache_misses_total {cache_misses}\n\
             # HELP terrane_pack_cache_bytes Current byte occupancy of the bounded pack LRU cache.\n\
             # TYPE terrane_pack_cache_bytes gauge\n\
             terrane_pack_cache_bytes {cache_bytes}\n\
             # HELP terrane_replay_cache_entries Current number of nonces tracked in the sharded replay cache.\n\
             # TYPE terrane_replay_cache_entries gauge\n\
             terrane_replay_cache_entries {replay_occ}\n\
             # HELP terrane_access_touches_dropped_total Total best-effort access-touch records dropped on queue saturation.\n\
             # TYPE terrane_access_touches_dropped_total counter\n\
             terrane_access_touches_dropped_total {touches_dropped}\n"
        );

        let domain_snapshot = self
            .domain_counts
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if !domain_snapshot.is_empty() {
            out.push_str(
                "# HELP terrane_domain_packs_total Current number of loaded packs per disclosure domain.\n\
                 # TYPE terrane_domain_packs_total gauge\n",
            );
            for (dom, (p, _)) in &domain_snapshot {
                out.push_str(&format!(
                    "terrane_domain_packs_total{{domain=\"{dom}\"}} {p}\n"
                ));
            }
            out.push_str(
                "# HELP terrane_domain_wal_segments_total Current number of loaded WAL segments per disclosure domain.\n\
                 # TYPE terrane_domain_wal_segments_total gauge\n",
            );
            for (dom, (_, w)) in &domain_snapshot {
                out.push_str(&format!(
                    "terrane_domain_wal_segments_total{{domain=\"{dom}\"}} {w}\n"
                ));
            }
        }
        out
    }
}

type NixNarHashCache = LruCache<(Domain, Vec<u8>), Vec<u8>>;
type NixZstdMetaCache = LruCache<Digest, (Vec<u8>, u64)>;
type PersistLockMap = BTreeMap<(Domain, Vec<u8>), Arc<Mutex<()>>>;

pub(super) struct TerranedInner {
    pub(super) config: TerranedConfig,
    pub(super) store: TypedStore<DynStore>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) nonces: Arc<dyn NonceSource>,
    pub(super) metrics: TerranedMetrics,
    /// 64-shard monotonic replay cache eliminating single-mutex contention
    /// across concurrent read and write handlers.
    pub(super) replay: ShardedReplayCache,
    /// Bounded LRU cache of verified raw `.pack` payloads; misses fall through
    /// to `ObjectStore::get_range` / `get_range_stream` without holding `state`.
    pub(in crate::service) pack_cache: std::sync::Mutex<PackLruCache>,
    /// Bounded LRU cache of verified decoded pack objects `(domain, kind, id)`
    /// supporting zero-hydration on-demand surface reads under `state.read()`.
    pub(super) object_cache: std::sync::Mutex<ByteBudgetLru<(Domain, Kind, Digest), Bytes>>,
    /// Bounded LRU object-child dependency graph populated on demand for
    /// `Route::WalAppend` closure checks and evicted on GC.
    pub(in crate::service) object_index: std::sync::Mutex<ObjectIndex>,
    /// Bounded pre-verified L0 WAL segment validation cache split out of
    /// [`TerranedState`] so read routes never take `state.write().await`.
    pub(in crate::service) verified_wal_cache:
        std::sync::Mutex<LruCache<VerifiedWalKey, VerifiedWalSlot>>,
    /// Bounded Nix `(domain, nar_hash) -> store_path_hash` lookup acceleration cache.
    pub(super) nix_nar_hash_cache: std::sync::Mutex<NixNarHashCache>,
    /// Bounded Nix `nar_content_ref_digest -> (zstd_file_hash_b32, zstd_file_size)` cache.
    pub(super) nix_zstd_meta_cache: std::sync::Mutex<NixZstdMetaCache>,
    /// Optional bounded WAL writer slot pool minimizing CAS contention when
    /// writing directly with `OpenMode::CreateOnly`.
    pub(super) writer_pool: Option<BoundedWriterPool>,
    /// Optional HTTP client forwarding surface writes to `[gateway].writeGateway`
    /// (HTTP/1.1 + ALPN HTTP/2).
    pub(super) write_gateway_client: Option<reqwest::Client>,
    /// Optional plaintext HTTP/2 prior-knowledge client forwarding gRPC REAPI
    /// writes to an `http://` `[gateway].writeGateway`.
    pub(super) write_gateway_h2_client: Option<reqwest::Client>,
    /// Multi-step surface upload staging (optional disk persistence via `staging_dir`).
    pub(super) staging: Mutex<SurfaceStaging>,
    /// Lazily spawned background `ns = "access"` LRU touch batching channel.
    pub(in crate::service) touch_tx:
        std::sync::Mutex<Option<tokio::sync::mpsc::Sender<AccessTouchCommand>>>,
    /// Per-`(Domain, writer)` persistence locks so distinct domains, surfaces,
    /// writers, and `ns = "access"` touches commit concurrently across S3/GCS RTTs.
    persist_locks: std::sync::Mutex<PersistLockMap>,
    /// Serializes store refresh scans so concurrent refreshes cannot overlap
    /// and apply an older scan snapshot after a newer one.
    pub(super) refresh_mutex: Mutex<()>,
    /// Readiness flag backing `/readyz` (cleared on refresh errors or drain).
    pub(super) ready: Arc<AtomicBool>,
    pub(super) state: RwLock<TerranedState>,
}

/// Cloneable handle to a running `terraned` HTTP gateway service.
#[derive(Clone)]
pub struct TerranedService {
    pub(super) inner: Arc<TerranedInner>,
}

fn non_zero_or_one(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap_or(NonZeroUsize::MIN)
}

fn build_write_gateway_clients(
    write_gateway: Option<&str>,
    request_timeout: Option<Duration>,
) -> (Option<reqwest::Client>, Option<reqwest::Client>) {
    let Some(_base) = write_gateway.filter(|u| !u.trim().is_empty()) else {
        return (None, None);
    };
    let mut builder = reqwest::Client::builder().no_proxy();
    if let Some(timeout) = request_timeout {
        builder = builder.timeout(timeout);
    }
    let http_client = builder.build().ok();
    (http_client.clone(), http_client)
}

fn build_writer_pool(pool_size: Option<usize>) -> Option<BoundedWriterPool> {
    pool_size.and_then(|n| BoundedWriterPool::with_default_prefix(n).ok())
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
        if config.read_only {
            config.writable = false;
        }
        if config.nix_signing_key.is_none()
            && let Some(ref path) = config.nix_signing_key_file
        {
            config.nix_signing_key = Some(
                NixSigningKey::load_file(Path::new(path))
                    .map_err(|err| TerranedError::NixSigningKey(format!("{path}: {err}")))?,
            );
        }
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
        let pack_cache_bytes = config.pack_cache_bytes;
        let shard_cache_bytes = config.shard_cache_bytes.unwrap_or(pack_cache_bytes);
        let max_replay_entries = config.max_replay_entries;
        let replay_max_skew_secs = config.replay_max_skew_secs;
        let staging = SurfaceStaging::new(config.staging_dir.clone());
        let writer_pool = build_writer_pool(config.writer_pool_size);
        let (write_gateway_client, write_gateway_h2_client) = build_write_gateway_clients(
            config.write_gateway.as_deref(),
            config.store_request_timeout,
        );
        Ok(Self {
            inner: Arc::new(TerranedInner {
                config,
                store,
                clock,
                nonces,
                metrics,
                replay: ShardedReplayCache::new(max_replay_entries, replay_max_skew_secs),
                pack_cache: std::sync::Mutex::new(PackLruCache::new(pack_cache_bytes)),
                object_cache: std::sync::Mutex::new(ByteBudgetLru::new(shard_cache_bytes)),
                object_index: std::sync::Mutex::new(ObjectIndex::new()),
                verified_wal_cache: std::sync::Mutex::new(LruCache::new(non_zero_or_one(
                    MAX_VERIFIED_WAL_CACHE_ENTRIES,
                ))),
                nix_nar_hash_cache: std::sync::Mutex::new(LruCache::new(non_zero_or_one(
                    MAX_NIX_NAR_HASH_CACHE_ENTRIES,
                ))),
                nix_zstd_meta_cache: std::sync::Mutex::new(LruCache::new(non_zero_or_one(
                    MAX_NIX_ZSTD_META_CACHE_ENTRIES,
                ))),
                writer_pool,
                write_gateway_client,
                write_gateway_h2_client,
                staging: Mutex::new(staging),
                touch_tx: std::sync::Mutex::new(None),
                persist_locks: std::sync::Mutex::new(BTreeMap::new()),
                refresh_mutex: Mutex::new(()),
                ready: Arc::new(AtomicBool::new(true)),
                state: RwLock::new(state),
            }),
        })
    }

    /// Opens a persistent gateway service backed by `store`, loading or
    /// persisting `STORE` and indexing per-domain catalog metadata, pack
    /// indexes, tombstones, L0 WAL segments, endorsements, and recalls without
    /// eagerly downloading raw `.pack` payloads into RAM.
    ///
    /// # Errors
    ///
    /// Returns [`TerranedError::DuplicateSurfaceExposure`] if `config.exposures`
    /// declares duplicate protocol surfaces, or [`TerranedError::Store`] if
    /// reading, persisting `STORE`, or scanning existing store metadata fails.
    pub async fn open(
        mut config: TerranedConfig,
        store: TypedStore<DynStore>,
        clock: Arc<dyn Clock>,
        nonces: Arc<dyn NonceSource>,
    ) -> Result<Self, TerranedError> {
        if config.read_only || store.mode() == OpenMode::ReadOnly {
            config.writable = false;
            config.read_only = true;
        }
        if config.nix_signing_key.is_none()
            && let Some(ref path) = config.nix_signing_key_file
        {
            config.nix_signing_key = Some(
                NixSigningKey::load_file(Path::new(path))
                    .map_err(|err| TerranedError::NixSigningKey(format!("{path}: {err}")))?,
            );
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

        let domains_to_scan: Vec<Domain> = state.known_domains.iter().cloned().collect();
        let delta = scan_store_delta(&store, &domains_to_scan, &KnownStoreKeys::default()).await?;
        let now = clock.realtime_secs();
        let pack_cache_bytes = config.pack_cache_bytes;
        let shard_cache_bytes = config.shard_cache_bytes.unwrap_or(pack_cache_bytes);
        let max_replay_entries = config.max_replay_entries;
        let replay_max_skew_secs = config.replay_max_skew_secs;
        let mut pack_cache = PackLruCache::new(pack_cache_bytes);
        let mut object_cache = ByteBudgetLru::new(shard_cache_bytes);
        let mut object_index = ObjectIndex::new();
        let mut verified_wal_cache = LruCache::new(non_zero_or_one(MAX_VERIFIED_WAL_CACHE_ENTRIES));
        merge_store_delta(
            &mut state,
            &mut pack_cache,
            &mut object_cache,
            &mut object_index,
            &mut verified_wal_cache,
            &config,
            delta,
            0,
            now,
        );

        let metrics = TerranedMetrics::default();
        metrics.sync_public_gauges(&state);
        metrics.set_pack_cache_bytes(pack_cache.total_bytes());
        let staging = SurfaceStaging::new(config.staging_dir.clone());
        let writer_pool = build_writer_pool(config.writer_pool_size);
        let (write_gateway_client, write_gateway_h2_client) = build_write_gateway_clients(
            config.write_gateway.as_deref(),
            config.store_request_timeout,
        );

        Ok(Self {
            inner: Arc::new(TerranedInner {
                config,
                store,
                clock,
                nonces,
                metrics,
                replay: ShardedReplayCache::new(max_replay_entries, replay_max_skew_secs),
                pack_cache: std::sync::Mutex::new(pack_cache),
                object_cache: std::sync::Mutex::new(object_cache),
                object_index: std::sync::Mutex::new(object_index),
                verified_wal_cache: std::sync::Mutex::new(verified_wal_cache),
                nix_nar_hash_cache: std::sync::Mutex::new(LruCache::new(non_zero_or_one(
                    MAX_NIX_NAR_HASH_CACHE_ENTRIES,
                ))),
                nix_zstd_meta_cache: std::sync::Mutex::new(LruCache::new(non_zero_or_one(
                    MAX_NIX_ZSTD_META_CACHE_ENTRIES,
                ))),
                writer_pool,
                write_gateway_client,
                write_gateway_h2_client,
                staging: Mutex::new(staging),
                touch_tx: std::sync::Mutex::new(None),
                persist_locks: std::sync::Mutex::new(BTreeMap::new()),
                refresh_mutex: Mutex::new(()),
                ready: Arc::new(AtomicBool::new(true)),
                state: RwLock::new(state),
            }),
        })
    }

    /// Returns the configured pre-auth body limit in bytes.
    #[must_use]
    pub fn max_pack(&self) -> usize {
        self.inner.config.max_pack
    }

    /// Returns the effective streaming upload ceiling in bytes for protocol
    /// surfaces (Nix NARs, REAPI ByteStream, OCI layers, Actions archives).
    ///
    /// Defaults to [`DEFAULT_MAX_SURFACE_UPLOAD_BYTES`] (16 GiB) when
    /// `max_pack` is at or above the standard 128 MiB threshold, while still
    /// honoring explicitly configured tight caps (`max_pack < 128 MiB` or
    /// explicit `max_surface_upload_bytes`).
    #[must_use]
    pub fn effective_surface_upload_limit(&self) -> u64 {
        if let Some(explicit) = self.inner.config.max_surface_upload_bytes {
            return explicit;
        }
        const STANDARD_MAX_PACK: usize = 128 * 1024 * 1024;
        if self.inner.config.max_pack < STANDARD_MAX_PACK {
            self.inner.config.max_pack as u64
        } else {
            DEFAULT_MAX_SURFACE_UPLOAD_BYTES
        }
    }

    /// Returns whether the service is running in read-only mode.
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        !self.inner.config.writable
    }

    /// Returns the shared readiness flag backing `/readyz`.
    #[must_use]
    pub fn readiness_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.inner.ready)
    }

    /// Updates the `/readyz` readiness state (e.g. `false` during graceful shutdown).
    pub fn set_ready(&self, ready: bool) {
        self.inner.ready.store(ready, Ordering::Release);
    }

    /// Returns whether the service currently reports ready on `/readyz`.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.inner.ready.load(Ordering::Acquire)
    }

    /// Renders the Prometheus exposition text for `/metrics`.
    #[must_use]
    pub fn render_prometheus_metrics(&self) -> String {
        self.inner
            .metrics
            .render_prometheus(self.inner.replay.len())
    }

    /// Increments the active client connection gauge and returns an RAII guard
    /// that decrements it when the connection completes.
    #[must_use]
    pub fn track_connection(&self) -> ActiveConnectionGuard {
        self.inner.metrics.inc_active_connections();
        ActiveConnectionGuard {
            service: self.clone(),
        }
    }

    /// Flushes any buffered `ns = "access"` LRU touch records before shutdown.
    pub async fn flush_access_touches(&self) {
        http::flush_access_touches(self).await;
    }

    /// Returns the current byte occupancy of the bounded in-memory pack LRU cache.
    #[must_use]
    pub fn pack_cache_bytes(&self) -> usize {
        self.inner
            .pack_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .total_bytes()
    }

    /// Returns the current byte occupancy of the bounded in-memory decoded object LRU cache.
    #[must_use]
    pub fn object_cache_bytes(&self) -> usize {
        self.inner
            .object_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .current_bytes()
    }

    /// Acquires (or creates) the per-`(domain, writer)` async persistence lock
    /// so distinct domains, writers, and surfaces persist concurrently without
    /// a single global serialization bottleneck.
    pub(super) fn persist_lock(&self, domain: &Domain, writer: &[u8]) -> Arc<Mutex<()>> {
        let key = (domain.clone(), writer.to_vec());
        let mut guard = self
            .inner
            .persist_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(guard.entry(key).or_insert_with(|| Arc::new(Mutex::new(()))))
    }

    /// Executes an async closure with shared read access to the service state.
    pub async fn with_state<R>(&self, f: impl FnOnce(&TerranedState) -> R) -> R {
        let guard = self.inner.state.read().await;
        f(&guard)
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
