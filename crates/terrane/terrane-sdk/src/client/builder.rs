//! Unified [`ClientBuilder`] supporting HTTP Gateway, Direct object stores
//! (FS / S3 / GCS / in-memory), and HybridZonal transports.
//!
//! # Security & capability invariants
//!
//! - [`ClientBuilder::connect_read_only`] on a Direct or HybridZonal store opens
//!   the underlying bucket strictly in `OpenMode::ReadOnly` and issues **zero**
//!   write probes.
//! - [`ClientBuilder::connect`] on a Direct store requires a [`WriteCapability`],
//!   wraps the bucket in a prefix-routed `ScopedStore` granting strictly
//!   `OpenMode::CreateOnly` on `<domain>/wal/<writer>/` (never `Delete` or
//!   `Swap`), and executes the 3-step `createOnly` conditional-write probe
//!   before returning a [`Client`].
//! - [`ClientBuilder::hybrid_zonal`] reads directly from a `ReadOnly` zonal
//!   bucket under [`TrustPolicy`] while forwarding mutations to an authenticated
//!   write gateway, with optional [`ReadConsistency::StrongViaGateway`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use terrane_config::{StoreUrl, parse_store_url};
use terrane_core::ident::hex_encode;
use terrane_format::records::StoreRecord;
use terrane_pack::SEAL_AT;
#[cfg(feature = "gateway")]
use terrane_store::HttpGatewayClient;
use terrane_store::{
    CatalogClient, CatalogClientConfig, Clock, CreateOutcome, DEFAULT_HOTCACHE_SHARD_CACHE_BYTES,
    DEFAULT_INDEX_CACHE_BYTES, DEFAULT_OBJECT_CACHE_BYTES, DEFAULT_PACK_DIR_SHARD_CACHE_BYTES,
    DEFAULT_PACK_RANGE_CACHE_BYTES, MAX_WAL_PUBLISH_RETRIES, NonceSource, ObjectStore, OpenMode,
    OsNonceSource, PROBE_PAYLOAD_A, PROBE_PAYLOAD_B, Route, ScopedStore, SystemClock, TypedStore,
};
#[cfg(any(feature = "direct-s3", feature = "direct-gcs"))]
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::client::handle::{Client, ReadOnlyClient, TerraneClient};
use crate::client::transport::{
    DirectReadTransport, DirectWriteTransport, ReadConsistency, ReadTransport, StoreInfo,
    WriteTransport,
};
#[cfg(feature = "gateway")]
use crate::client::transport::{GatewayReadTransport, GatewayWriteTransport, HybridReadTransport};
use crate::error::{Error, ErrorKind, Result};
use crate::types::crypto::Credentials;
use crate::types::ids::{CatalogId, PackId};
use crate::types::naming::{Domain, EndpointUrl};
use crate::types::provenance::{
    QuorumPolicy, Selector, SnapshotTrust, Tier, TrustPolicy, WriteCapability,
};

/// Default TCP/TLS connect timeout (15 seconds).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default total per-request timeout (120 seconds).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Bounded in-memory LRU byte budgets for catalog and pack caches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CacheBudgets {
    /// Byte budget for cached verified Hotcache leaf shards (default 16 MiB).
    pub hotcache_shards: usize,
    /// Byte budget for cached verified `pack-dir` shards (default 16 MiB).
    pub pack_dir_shards: usize,
    /// Byte budget for cached verified `.idx` pack indexes (default 16 MiB).
    pub pack_indexes: usize,
    /// Byte budget for cached raw pack byte ranges (default 32 MiB).
    pub pack_ranges: usize,
    /// Byte budget for cached verified decoded objects (default 32 MiB).
    pub decoded_objects: usize,
}

impl Default for CacheBudgets {
    fn default() -> Self {
        Self {
            hotcache_shards: DEFAULT_HOTCACHE_SHARD_CACHE_BYTES,
            pack_dir_shards: DEFAULT_PACK_DIR_SHARD_CACHE_BYTES,
            pack_indexes: DEFAULT_INDEX_CACHE_BYTES,
            pack_ranges: DEFAULT_PACK_RANGE_CACHE_BYTES,
            decoded_objects: DEFAULT_OBJECT_CACHE_BYTES,
        }
    }
}

/// Network connect and request timeouts applied to HTTP gateway connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Timeouts {
    /// TCP/TLS connect timeout (default 15 seconds).
    pub connect: Duration,
    /// Total end-to-end request timeout (default 120 seconds).
    pub request: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: DEFAULT_CONNECT_TIMEOUT,
            request: DEFAULT_REQUEST_TIMEOUT,
        }
    }
}

/// Static HMAC credentials for [`S3StoreConfig`], zeroized on drop and
/// completely redacted in [`fmt::Debug`].
#[cfg(feature = "direct-s3")]
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct S3StaticCredentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
}

#[cfg(feature = "direct-s3")]
impl S3StaticCredentials {
    /// Creates static S3 credentials with an optional temporary session token.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `access_key_id` or
    /// `secret_access_key` is empty.
    pub fn new(
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
        session_token: Option<String>,
    ) -> Result<Self> {
        let access_key_id = access_key_id.into();
        let secret_access_key = secret_access_key.into();
        if access_key_id.is_empty() || secret_access_key.is_empty() {
            return Err(Error::invalid_config(
                "S3 static access_key_id and secret_access_key must be non-empty",
            ));
        }
        Ok(Self {
            access_key_id,
            secret_access_key,
            session_token,
        })
    }
}

#[cfg(feature = "direct-s3")]
impl Zeroize for S3StaticCredentials {
    fn zeroize(&mut self) {
        self.access_key_id.zeroize();
        self.secret_access_key.zeroize();
        if let Some(ref mut tok) = self.session_token {
            tok.zeroize();
        }
    }
}

#[cfg(feature = "direct-s3")]
impl Drop for S3StaticCredentials {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(feature = "direct-s3")]
impl ZeroizeOnDrop for S3StaticCredentials {}

#[cfg(feature = "direct-s3")]
impl fmt::Debug for S3StaticCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3StaticCredentials")
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// SDK-owned configuration for direct S3-compatible object stores (AWS S3,
/// Cloudflare R2, MinIO, or GCS XML API interoperability).
#[cfg(feature = "direct-s3")]
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct S3StoreConfig {
    /// Target bucket name.
    pub bucket: String,
    /// Optional logical key prefix applied transparently to every key.
    pub prefix: String,
    /// AWS region name (e.g. `"us-east-1"` or `"auto"` for R2/GCS).
    pub region: String,
    /// Optional custom S3 endpoint URL (enforces HTTPS unless loopback).
    pub endpoint_url: Option<EndpointUrl>,
    /// Force path-style addressing (`true` for MinIO / GCS XML / local mocks).
    pub force_path_style: bool,
    /// Enable GCS XML API conditional-generation headers.
    pub gcs_interop: bool,
    /// Optional static HMAC credentials (uses default AWS credential chain when `None`).
    pub credentials: Option<S3StaticCredentials>,
}

#[cfg(feature = "direct-s3")]
impl S3StoreConfig {
    /// Creates an [`S3StoreConfig`] targeting `bucket` in `region`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `bucket` or `region` is empty.
    pub fn new(bucket: impl Into<String>, region: impl Into<String>) -> Result<Self> {
        let bucket = bucket.into();
        let region = region.into();
        if bucket.is_empty() || region.is_empty() {
            return Err(Error::invalid_config(
                "S3 bucket and region must be non-empty",
            ));
        }
        Ok(Self {
            bucket,
            prefix: String::new(),
            region,
            endpoint_url: None,
            force_path_style: false,
            gcs_interop: false,
            credentials: None,
        })
    }

    /// Sets an optional key prefix inside the bucket.
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    /// Sets a custom validated S3 endpoint URL.
    #[must_use]
    pub fn with_endpoint_url(mut self, endpoint: EndpointUrl) -> Self {
        self.endpoint_url = Some(endpoint);
        self
    }

    /// Enables or disables path-style bucket addressing.
    #[must_use]
    pub const fn with_force_path_style(mut self, force_path_style: bool) -> Self {
        self.force_path_style = force_path_style;
        self
    }

    /// Enables or disables GCS XML API conditional-generation interop headers.
    #[must_use]
    pub const fn with_gcs_interop(mut self, gcs_interop: bool) -> Self {
        self.gcs_interop = gcs_interop;
        self
    }

    /// Configures explicit static HMAC credentials.
    #[must_use]
    pub fn with_credentials(mut self, credentials: S3StaticCredentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    fn to_store_config(&self) -> terrane_store::S3Config {
        let mut cfg = terrane_store::S3Config::for_s3(
            self.bucket.clone(),
            self.prefix.clone(),
            self.region.clone(),
        );
        cfg.endpoint_url = self.endpoint_url.as_ref().map(|u| u.as_str().to_owned());
        cfg.force_path_style = self.force_path_style;
        cfg.gcs_interop = self.gcs_interop;
        cfg.credentials = self
            .credentials
            .as_ref()
            .map(|c| terrane_store::S3Credentials {
                access_key_id: c.access_key_id.clone(),
                secret_access_key: c.secret_access_key.clone(),
                session_token: c.session_token.clone(),
            });
        cfg
    }
}

/// Authentication strategy for native Google Cloud Storage JSON API stores.
#[cfg(feature = "direct-gcs")]
#[derive(Clone)]
#[non_exhaustive]
pub enum GcsAuth {
    /// Keyless Application Default Credentials / Workload Identity / GCE Metadata chain.
    DefaultChain,
    /// Explicit static OAuth2 bearer token (zeroized on drop, redacted in `Debug`).
    StaticBearerToken(GcsBearerToken),
}

#[cfg(feature = "direct-gcs")]
impl fmt::Debug for GcsAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DefaultChain => f.write_str("GcsAuth::DefaultChain"),
            Self::StaticBearerToken(_) => f.write_str("GcsAuth::StaticBearerToken([REDACTED])"),
        }
    }
}

/// Zeroize-on-drop wrapper around a static GCS OAuth2 bearer access token.
#[cfg(feature = "direct-gcs")]
#[derive(Clone, PartialEq, Eq)]
pub struct GcsBearerToken {
    token: String,
}

#[cfg(feature = "direct-gcs")]
impl GcsBearerToken {
    /// Validates and wraps a non-empty OAuth2 bearer token.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `token` is empty.
    pub fn new(token: impl Into<String>) -> Result<Self> {
        let token = token.into();
        if token.is_empty() {
            return Err(Error::invalid_config(
                "GCS static bearer token must be non-empty",
            ));
        }
        Ok(Self { token })
    }
}

#[cfg(feature = "direct-gcs")]
impl Zeroize for GcsBearerToken {
    fn zeroize(&mut self) {
        self.token.zeroize();
    }
}

#[cfg(feature = "direct-gcs")]
impl Drop for GcsBearerToken {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(feature = "direct-gcs")]
impl ZeroizeOnDrop for GcsBearerToken {}

#[cfg(feature = "direct-gcs")]
impl fmt::Debug for GcsBearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GcsBearerToken([REDACTED])")
    }
}

/// SDK-owned configuration for native Google Cloud Storage JSON API stores.
#[cfg(feature = "direct-gcs")]
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct GcsStoreConfig {
    /// Target GCS bucket name.
    pub bucket: String,
    /// Optional logical key prefix inside the bucket.
    pub prefix: String,
    /// Optional custom GCS JSON API endpoint URL (defaults to `https://storage.googleapis.com`).
    pub endpoint_url: Option<EndpointUrl>,
    /// OAuth2 authentication strategy.
    pub auth: GcsAuth,
}

#[cfg(feature = "direct-gcs")]
impl GcsStoreConfig {
    /// Creates a [`GcsStoreConfig`] targeting `bucket` using [`GcsAuth::DefaultChain`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `bucket` is empty.
    pub fn new(bucket: impl Into<String>) -> Result<Self> {
        let bucket = bucket.into();
        if bucket.is_empty() {
            return Err(Error::invalid_config("GCS bucket name must be non-empty"));
        }
        Ok(Self {
            bucket,
            prefix: String::new(),
            endpoint_url: None,
            auth: GcsAuth::DefaultChain,
        })
    }

    /// Sets an optional key prefix inside the bucket.
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    /// Overrides the GCS JSON API endpoint URL.
    #[must_use]
    pub fn with_endpoint_url(mut self, endpoint: EndpointUrl) -> Self {
        self.endpoint_url = Some(endpoint);
        self
    }

    /// Overrides the OAuth2 authentication strategy.
    #[must_use]
    pub fn with_auth(mut self, auth: GcsAuth) -> Self {
        self.auth = auth;
        self
    }
}

/// Direct object-store backend specification passed to
/// [`ClientBuilder::direct`] or [`ClientBuilder::hybrid_zonal`].
#[derive(Clone)]
#[non_exhaustive]
pub enum DirectStoreSpec {
    /// Local POSIX filesystem object store (`FsStore`).
    #[cfg(feature = "direct-fs")]
    Fs {
        /// Root directory of the local Terrane object store.
        root: PathBuf,
    },
    /// S3-compatible object store (AWS S3, R2, MinIO, or GCS XML interop).
    #[cfg(feature = "direct-s3")]
    S3(S3StoreConfig),
    /// Native Google Cloud Storage JSON API store.
    #[cfg(feature = "direct-gcs")]
    Gcs(GcsStoreConfig),
    /// Deterministic in-memory bucket (private; constructed via `test_support`).
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    InMemory {
        bucket: Arc<terrane_store::MemoryBucket>,
        clock: Arc<dyn Clock>,
        nonces: Arc<dyn NonceSource>,
    },
}

impl DirectStoreSpec {
    /// Convenience constructor for a local POSIX filesystem store at `root`.
    #[cfg(feature = "direct-fs")]
    #[must_use]
    pub fn fs(root: impl Into<PathBuf>) -> Self {
        Self::Fs { root: root.into() }
    }

    /// Convenience constructor for an S3-compatible store.
    #[cfg(feature = "direct-s3")]
    #[must_use]
    pub const fn s3(config: S3StoreConfig) -> Self {
        Self::S3(config)
    }

    /// Convenience constructor for a native GCS JSON API store.
    #[cfg(feature = "direct-gcs")]
    #[must_use]
    pub const fn gcs(config: GcsStoreConfig) -> Self {
        Self::Gcs(config)
    }

    /// Initializes the store's immutable `STORE` descriptor if absent, or reads
    /// and returns the existing descriptor's [`StoreInfo`] when already
    /// initialized.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if opening the backend, generating entropy, writing
    /// the descriptor, or decoding an existing `STORE` record fails.
    pub async fn init_store(&self) -> Result<StoreInfo> {
        let (backend, _clock, nonces) = self.open_backend(false).await?;
        let uuid = nonces
            .next_nonce()
            .map_err(|err| Error::from_store_error("init_store", Some("STORE".to_owned()), err))?;
        let rec = StoreRecord::new(uuid);
        let encoded = rec.encode().map_err(|err| {
            Error::new(ErrorKind::Internal, format!("encode STORE record: {err}"))
                .with_operation("init_store")
                .with_source(err)
        })?;

        match backend
            .create("STORE", Bytes::from(encoded))
            .await
            .map_err(|err| Error::from_store_error("init_store", Some("STORE".to_owned()), err))?
        {
            CreateOutcome::Created { store_now, .. } => Ok(StoreInfo {
                store_uuid: rec.uuid,
                catalog_id: CatalogId::from_bytes(rec.catalog_id()),
                store_now,
            }),
            CreateOutcome::Taken => {
                let got = backend
                    .get("STORE")
                    .await
                    .map_err(|err| {
                        Error::from_store_error("init_store", Some("STORE".to_owned()), err)
                    })?
                    .ok_or_else(|| {
                        Error::new(ErrorKind::NotFound, "STORE descriptor disappeared")
                            .with_operation("init_store")
                    })?;
                let existing = StoreRecord::decode(&got.value).map_err(|err| {
                    Error::new(
                        ErrorKind::IntegrityViolation,
                        format!("invalid STORE record: {err}"),
                    )
                    .with_operation("init_store")
                    .with_source(err)
                })?;
                Ok(StoreInfo {
                    store_uuid: existing.uuid,
                    catalog_id: CatalogId::from_bytes(existing.catalog_id()),
                    store_now: got.store_now,
                })
            }
        }
    }

    async fn open_backend(
        &self,
        read_only: bool,
    ) -> Result<(Arc<dyn ObjectStore>, Arc<dyn Clock>, Arc<dyn NonceSource>)> {
        let _ = read_only;
        match self {
            #[cfg(feature = "direct-fs")]
            Self::Fs { root } => {
                let fs = if read_only {
                    terrane_store::FsStore::open_read_only(root).map_err(|err| {
                        Error::from_store_error(
                            "connect_read_only",
                            Some(root.display().to_string()),
                            err,
                        )
                    })?
                } else {
                    terrane_store::FsStore::open(root).map_err(|err| {
                        Error::from_store_error("connect", Some(root.display().to_string()), err)
                    })?
                };
                Ok((
                    Arc::new(fs),
                    Arc::new(SystemClock::new()),
                    Arc::new(OsNonceSource::new()),
                ))
            }
            #[cfg(feature = "direct-s3")]
            Self::S3(cfg) => {
                let store = terrane_store::S3Store::from_config(cfg.to_store_config()).await;
                Ok((
                    Arc::new(store),
                    Arc::new(SystemClock::new()),
                    Arc::new(OsNonceSource::new()),
                ))
            }
            #[cfg(feature = "direct-gcs")]
            Self::Gcs(cfg) => {
                let mut gcs_cfg =
                    terrane_store::GcsJsonConfig::new(cfg.bucket.clone(), cfg.prefix.clone());
                if let Some(ref ep) = cfg.endpoint_url {
                    gcs_cfg = gcs_cfg.with_endpoint(ep.as_str());
                }
                let store = match &cfg.auth {
                    GcsAuth::DefaultChain => {
                        terrane_store::GcsJsonStore::with_default_auth(gcs_cfg).map_err(|err| {
                            Error::from_store_error("connect", Some(cfg.bucket.clone()), err)
                        })?
                    }
                    GcsAuth::StaticBearerToken(tok) => {
                        let source =
                            Arc::new(terrane_store::StaticGcsTokenSource::new(tok.token.clone()));
                        terrane_store::GcsJsonStore::new(gcs_cfg, source).map_err(|err| {
                            Error::from_store_error("connect", Some(cfg.bucket.clone()), err)
                        })?
                    }
                };
                Ok((
                    Arc::new(store),
                    Arc::new(SystemClock::new()),
                    Arc::new(OsNonceSource::new()),
                ))
            }
            #[cfg(feature = "test-support")]
            Self::InMemory {
                bucket,
                clock,
                nonces,
            } => Ok((
                Arc::clone(bucket) as Arc<dyn ObjectStore>,
                Arc::clone(clock),
                Arc::clone(nonces),
            )),
            #[allow(unreachable_patterns)]
            _ => Err(Error::invalid_config(
                "no direct object-store backend feature is enabled in terrane-sdk",
            )),
        }
    }
}

impl fmt::Debug for DirectStoreSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "direct-fs")]
            Self::Fs { root } => f
                .debug_struct("DirectStoreSpec::Fs")
                .field("root", root)
                .finish(),
            #[cfg(feature = "direct-s3")]
            Self::S3(cfg) => f.debug_tuple("DirectStoreSpec::S3").field(cfg).finish(),
            #[cfg(feature = "direct-gcs")]
            Self::Gcs(cfg) => f.debug_tuple("DirectStoreSpec::Gcs").field(cfg).finish(),
            #[cfg(feature = "test-support")]
            Self::InMemory { .. } => f.write_str("DirectStoreSpec::InMemory"),
            #[allow(unreachable_patterns)]
            _ => f.write_str("DirectStoreSpec::Unsupported"),
        }
    }
}

enum TransportSpec {
    #[cfg(feature = "gateway")]
    Gateway {
        endpoint: EndpointUrl,
        credentials: Credentials,
    },
    Direct {
        store: DirectStoreSpec,
        trust: TrustPolicy,
    },
    #[cfg(feature = "gateway")]
    HybridZonal {
        read_store: DirectStoreSpec,
        trust: TrustPolicy,
        write_gateway: EndpointUrl,
        credentials: Credentials,
    },
}

/// Builder configuring and connecting a [`ReadOnlyClient`] or [`Client`].
pub struct ClientBuilder {
    spec: TransportSpec,
    allowed_homes: Vec<EndpointUrl>,
    timeouts: Timeouts,
    cache_budgets: CacheBudgets,
    gateway_pack_cache_dir: Option<PathBuf>,
    gateway_known_pack_ids: Vec<PackId>,
    write_capability: Option<WriteCapability>,
    extra_writable_domains: Vec<Domain>,
    read_consistency: ReadConsistency,
    default_selector: Option<Selector>,
    max_retries: usize,
    max_wal_publish_retries: usize,
    pack_seal_bytes: usize,
}

impl fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientBuilder")
            .field("allowed_homes", &self.allowed_homes)
            .field("timeouts", &self.timeouts)
            .field("cache_budgets", &self.cache_budgets)
            .field("gateway_pack_cache_dir", &self.gateway_pack_cache_dir)
            .field("gateway_known_pack_ids", &self.gateway_known_pack_ids)
            .field("extra_writable_domains", &self.extra_writable_domains)
            .field("read_consistency", &self.read_consistency)
            .field("max_retries", &self.max_retries)
            .field("max_wal_publish_retries", &self.max_wal_publish_retries)
            .field("pack_seal_bytes", &self.pack_seal_bytes)
            .finish()
    }
}

impl ClientBuilder {
    fn new_with_spec(spec: TransportSpec) -> Self {
        Self {
            spec,
            allowed_homes: Vec::new(),
            timeouts: Timeouts::default(),
            cache_budgets: CacheBudgets::default(),
            gateway_pack_cache_dir: None,
            gateway_known_pack_ids: Vec::new(),
            write_capability: None,
            extra_writable_domains: Vec::new(),
            read_consistency: ReadConsistency::EventualDirect,
            default_selector: None,
            max_retries: 2,
            max_wal_publish_retries: MAX_WAL_PUBLISH_RETRIES,
            pack_seal_bytes: usize::try_from(SEAL_AT).unwrap_or(32 * 1024 * 1024),
        }
    }

    /// Starts building a client connected to an authenticated Terrane HTTP
    /// gateway (`terraned`).
    #[cfg(feature = "gateway")]
    #[must_use]
    pub fn gateway(endpoint: EndpointUrl, credentials: Credentials) -> Self {
        Self::new_with_spec(TransportSpec::Gateway {
            endpoint,
            credentials,
        })
    }

    /// Starts building a client connected directly to an object store (local FS,
    /// S3, GCS, or in-memory test bucket) verified under an explicit
    /// [`TrustPolicy`].
    #[must_use]
    pub fn direct(store: DirectStoreSpec, trust: TrustPolicy) -> Self {
        Self::new_with_spec(TransportSpec::Direct { store, trust })
    }

    /// Starts building a hybrid-zonal client that reads directly from a local
    /// `ReadOnly` zonal bucket under [`TrustPolicy`] while forwarding mutations
    /// (and optional strong reads) to an authenticated write gateway.
    #[cfg(feature = "gateway")]
    #[must_use]
    pub fn hybrid_zonal(
        read_store: DirectStoreSpec,
        trust: TrustPolicy,
        write_gateway: EndpointUrl,
        credentials: Credentials,
    ) -> Self {
        Self::new_with_spec(TransportSpec::HybridZonal {
            read_store,
            trust,
            write_gateway,
            credentials,
        })
    }

    /// Parses a Terrane store URL (`file://`, `s3://`, `gs://`, `https://`, or
    /// `http://`) and reads standard cloud/cache environment variables
    /// (`AWS_REGION`, `AWS_DEFAULT_REGION`, `AWS_ENDPOINT_URL`,
    /// `GCS_ENDPOINT_URL`, `GCS_REGION`, `GCS_ACCESS_KEY_ID`,
    /// `GCS_SECRET_ACCESS_KEY`, `GCS_SESSION_TOKEN`, `GCS_OAUTH_TOKEN`,
    /// `TERRANE_PACK_CACHE`, `XDG_CACHE_HOME`, `HOME`) to construct a
    /// [`ClientBuilder`].
    ///
    /// For `http://` endpoints on non-loopback hosts, `allow_insecure_http`
    /// must be `true`; otherwise construction fails closed with
    /// [`ErrorKind::InvalidConfig`]. Gateway URLs require `credentials` to be
    /// `Some`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if `store_url` is malformed, uses
    /// an unsupported scheme or disabled backend feature, violates the
    /// plaintext-HTTP policy, or lacks required gateway credentials.
    pub fn from_store_url_and_env(
        store_url: &str,
        credentials: Option<Credentials>,
        trust: TrustPolicy,
        allow_insecure_http: bool,
    ) -> Result<Self> {
        let _ = (&credentials, &trust, allow_insecure_http);
        if let Some(parsed) = parse_store_url(store_url) {
            match parsed {
                StoreUrl::File(path) => {
                    #[cfg(feature = "direct-fs")]
                    {
                        return Ok(Self::direct(DirectStoreSpec::fs(path), trust));
                    }
                    #[cfg(not(feature = "direct-fs"))]
                    {
                        let _ = path;
                        return Err(Error::invalid_config(
                            "file:// store URL requires the `direct-fs` feature in terrane-sdk",
                        ));
                    }
                }
                StoreUrl::S3 { bucket, prefix } => {
                    #[cfg(feature = "direct-s3")]
                    {
                        let region = non_empty_env("AWS_REGION")
                            .or_else(|| non_empty_env("AWS_DEFAULT_REGION"))
                            .unwrap_or_else(|| "us-east-1".to_owned());
                        let mut cfg = S3StoreConfig::new(bucket, region)?.with_prefix(prefix);
                        if let Some(raw_ep) = non_empty_env("AWS_ENDPOINT_URL") {
                            let ep = parse_endpoint_with_policy(&raw_ep, allow_insecure_http)?;
                            cfg = cfg.with_endpoint_url(ep).with_force_path_style(true);
                        }
                        return Ok(Self::direct(DirectStoreSpec::s3(cfg), trust));
                    }
                    #[cfg(not(feature = "direct-s3"))]
                    {
                        let _ = (bucket, prefix);
                        return Err(Error::invalid_config(
                            "s3:// store URL requires the `direct-s3` feature in terrane-sdk",
                        ));
                    }
                }
                StoreUrl::Gs { bucket, prefix } => {
                    #[cfg(feature = "direct-s3")]
                    if let (Some(access), Some(secret)) = (
                        non_empty_env("GCS_ACCESS_KEY_ID"),
                        non_empty_env("GCS_SECRET_ACCESS_KEY"),
                    ) {
                        let region =
                            non_empty_env("GCS_REGION").unwrap_or_else(|| "auto".to_owned());
                        let raw_ep = non_empty_env("GCS_ENDPOINT_URL")
                            .unwrap_or_else(|| "https://storage.googleapis.com".to_owned());
                        let ep = parse_endpoint_with_policy(&raw_ep, allow_insecure_http)?;
                        let creds = S3StaticCredentials::new(
                            access,
                            secret,
                            non_empty_env("GCS_SESSION_TOKEN"),
                        )?;
                        let cfg = S3StoreConfig::new(bucket, region)?
                            .with_prefix(prefix)
                            .with_endpoint_url(ep)
                            .with_force_path_style(true)
                            .with_gcs_interop(true)
                            .with_credentials(creds);
                        return Ok(Self::direct(DirectStoreSpec::s3(cfg), trust));
                    }

                    #[cfg(feature = "direct-gcs")]
                    {
                        let mut cfg = GcsStoreConfig::new(bucket)?.with_prefix(prefix);
                        if let Some(raw_ep) = non_empty_env("GCS_ENDPOINT_URL") {
                            let ep = parse_endpoint_with_policy(&raw_ep, allow_insecure_http)?;
                            cfg = cfg.with_endpoint_url(ep);
                        }
                        if let Some(token) = non_empty_env("GCS_OAUTH_TOKEN") {
                            cfg = cfg
                                .with_auth(GcsAuth::StaticBearerToken(GcsBearerToken::new(token)?));
                        }
                        return Ok(Self::direct(DirectStoreSpec::gcs(cfg), trust));
                    }
                    #[cfg(not(feature = "direct-gcs"))]
                    {
                        let _ = (bucket, prefix);
                        return Err(Error::invalid_config(
                            "gs:// store URL requires the `direct-gcs` (or `direct-s3` with HMAC keys) feature in terrane-sdk",
                        ));
                    }
                }
                StoreUrl::Gateway(_) => {
                    return Self::gateway_from_raw_url(store_url, credentials, allow_insecure_http);
                }
            }
        }
        if store_url.starts_with("http://") {
            return Self::gateway_from_raw_url(store_url, credentials, allow_insecure_http);
        }
        Err(Error::invalid_config(format!(
            "invalid store URL `{store_url}`"
        )))
    }

    fn gateway_from_raw_url(
        raw_url: &str,
        credentials: Option<Credentials>,
        allow_insecure_http: bool,
    ) -> Result<Self> {
        #[cfg(feature = "gateway")]
        {
            let endpoint = parse_endpoint_with_policy(raw_url, allow_insecure_http)?;
            let creds = credentials.ok_or_else(|| {
                Error::invalid_config("gateway store URL requires capability token credentials")
            })?;
            let mut builder = Self::gateway(endpoint, creds);
            if let Some(cache_dir) = resolve_env_pack_cache_dir() {
                builder = builder.gateway_pack_cache_dir(cache_dir);
            }
            let extra_ids = resolve_env_gateway_pack_ids();
            if !extra_ids.is_empty() {
                builder = builder.gateway_known_pack_ids(extra_ids);
            }
            Ok(builder)
        }
        #[cfg(not(feature = "gateway"))]
        {
            let _ = (raw_url, credentials, allow_insecure_http);
            Err(Error::invalid_config(
                "HTTP(S) gateway store URL requires the `gateway` feature in terrane-sdk",
            ))
        }
    }

    /// Configures an allowlist of trusted home gateway base URLs accepted on
    /// `421 Misdirected Request` (`NotServed`) responses.
    #[must_use]
    pub fn allowed_homes(mut self, homes: impl IntoIterator<Item = EndpointUrl>) -> Self {
        self.allowed_homes = homes.into_iter().collect();
        self
    }

    /// Configures network connect and total request timeouts for HTTP gateways.
    #[must_use]
    pub const fn timeouts(mut self, timeouts: Timeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// Overrides the bounded in-memory LRU cache budgets.
    #[must_use]
    pub const fn cache_budgets(mut self, budgets: CacheBudgets) -> Self {
        self.cache_budgets = budgets;
        self
    }

    /// Configures an optional local directory for caching verified gateway packs
    /// and pack indexes across requests.
    #[must_use]
    pub fn gateway_pack_cache_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.gateway_pack_cache_dir = Some(dir.into());
        self
    }

    /// Configures additional known gateway [`PackId`]s consulted before falling
    /// back to `GET /v1/<domain>/packs` discovery (for example, from
    /// `TERRANE_GATEWAY_PACK_IDS`).
    #[must_use]
    pub fn gateway_known_pack_ids(mut self, ids: impl IntoIterator<Item = PackId>) -> Self {
        self.gateway_known_pack_ids = ids.into_iter().collect();
        self
    }

    /// Configures the [`WriteCapability`] (`TokenBound` or `Pool`) required for
    /// direct object-store [`Self::connect`] calls or pooled gateway writers.
    #[must_use]
    pub fn write_capability(mut self, capability: WriteCapability) -> Self {
        self.write_capability = Some(capability);
        self
    }

    /// Grants strictly `OpenMode::CreateOnly` WAL and provenance routes for
    /// additional target disclosure domains on direct object-store connections
    /// (in addition to domains listed in the capability token's root grants).
    #[must_use]
    pub fn writable_domains(mut self, domains: impl IntoIterator<Item = Domain>) -> Self {
        self.extra_writable_domains = domains.into_iter().collect();
        self
    }

    /// Selects the [`ReadConsistency`] mode for [`Self::hybrid_zonal`] clients.
    #[must_use]
    pub const fn read_consistency(mut self, consistency: ReadConsistency) -> Self {
        self.read_consistency = consistency;
        self
    }

    /// Sets the default provenance [`Selector`] used when callers pass `None`
    /// to catalog read methods.
    #[must_use]
    pub fn default_selector(mut self, selector: Selector) -> Self {
        self.default_selector = Some(selector);
        self
    }

    /// Sets the maximum retry attempts for idempotent HTTP gateway requests.
    #[must_use]
    pub const fn max_retries(mut self, retries: usize) -> Self {
        self.max_retries = retries;
        self
    }

    /// Sets the maximum CAS retry attempts when contesting a WAL sequence slot.
    #[must_use]
    pub const fn max_wal_publish_retries(mut self, retries: usize) -> Self {
        self.max_wal_publish_retries = retries;
        self
    }

    /// Overrides the `TRNPACK` delta-pack sealing threshold in bytes (defaults
    /// to 32 MiB).
    #[must_use]
    pub fn pack_seal_bytes(mut self, bytes: usize) -> Self {
        self.pack_seal_bytes = bytes.max(1);
        self
    }

    /// Connects a strict [`ReadOnlyClient`] (`TerraneClient<ReadOnly>`).
    ///
    /// For Direct and HybridZonal stores, opens the bucket strictly in
    /// `OpenMode::ReadOnly` and executes **zero** write probes.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if store opening, HTTP client creation, or endpoint
    /// validation fails.
    pub async fn connect_read_only(self) -> Result<ReadOnlyClient> {
        let budgets = self.cache_budgets;
        let timeouts = self.timeouts;
        let allowed_homes = self.allowed_homes;
        let pack_cache_dir = self.gateway_pack_cache_dir;
        let gateway_known_pack_ids = self.gateway_known_pack_ids;
        let default_selector = self.default_selector;
        let read_consistency = self.read_consistency;
        let max_retries = self.max_retries;
        let _ = (
            &timeouts,
            &allowed_homes,
            &pack_cache_dir,
            &gateway_known_pack_ids,
            read_consistency,
            max_retries,
        );

        match self.spec {
            #[cfg(feature = "gateway")]
            TransportSpec::Gateway {
                endpoint,
                credentials,
            } => {
                let (http, _, _, _, _) = build_gateway_client(
                    &endpoint,
                    &credentials,
                    &allowed_homes,
                    timeouts,
                    max_retries,
                )?;
                let read = Arc::new(GatewayReadTransport::new(
                    http,
                    default_selector,
                    budgets.pack_indexes,
                    budgets.decoded_objects,
                    pack_cache_dir,
                    gateway_known_pack_ids,
                ));
                Ok(TerraneClient::new_read_only(Arc::new(read)))
            }
            TransportSpec::Direct { store, trust } => {
                let read =
                    open_direct_read_only(&store, &trust, &budgets, default_selector).await?;
                Ok(TerraneClient::new_read_only(read))
            }
            #[cfg(feature = "gateway")]
            TransportSpec::HybridZonal {
                read_store,
                trust,
                write_gateway,
                credentials,
            } => {
                let direct =
                    open_direct_read_only(&read_store, &trust, &budgets, default_selector.clone())
                        .await?;
                let (http, _, _, _, _) = build_gateway_client(
                    &write_gateway,
                    &credentials,
                    &allowed_homes,
                    timeouts,
                    max_retries,
                )?;
                let gw = Arc::new(GatewayReadTransport::new(
                    http,
                    default_selector,
                    budgets.pack_indexes,
                    budgets.decoded_objects,
                    pack_cache_dir,
                    gateway_known_pack_ids,
                ));
                let hybrid = Arc::new(HybridReadTransport::new(direct, gw, read_consistency));
                Ok(TerraneClient::new_read_only(hybrid))
            }
        }
    }

    /// Connects a full [`Client`] (`TerraneClient<ReadWrite>`).
    ///
    /// For Direct stores:
    /// - Requires [`Self::write_capability`].
    /// - Wraps the store in a `ScopedStore` granting strictly
    ///   `OpenMode::CreateOnly` on `<domain>/wal/<writer>/` and provenance
    ///   create-only prefixes (never `Swap` or `Delete`).
    /// - Executes the 3-step `createOnly` startup capability probe and fails
    ///   closed with [`ErrorKind::ReadOnly`] if the store cannot guarantee
    ///   atomic conditional creation.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidConfig`] if required write configuration is
    /// missing, [`ErrorKind::ReadOnly`] if the startup `createOnly` probe fails,
    /// or another [`Error`] on store/HTTP initialization failure.
    pub async fn connect(self) -> Result<Client> {
        let budgets = self.cache_budgets;
        let timeouts = self.timeouts;
        let allowed_homes = self.allowed_homes;
        let pack_cache_dir = self.gateway_pack_cache_dir;
        let gateway_known_pack_ids = self.gateway_known_pack_ids;
        let write_capability = self.write_capability;
        let extra_writable_domains = self.extra_writable_domains;
        let default_selector = self.default_selector;
        let read_consistency = self.read_consistency;
        let max_retries = self.max_retries;
        let max_wal_publish_retries = self.max_wal_publish_retries;
        let pack_seal_bytes = self.pack_seal_bytes;
        let _ = (
            &timeouts,
            &allowed_homes,
            &pack_cache_dir,
            &gateway_known_pack_ids,
            read_consistency,
            max_retries,
        );

        match self.spec {
            #[cfg(feature = "gateway")]
            TransportSpec::Gateway {
                endpoint,
                credentials,
            } => {
                let (http, base_url, home_urls, clock, nonces) = build_gateway_client(
                    &endpoint,
                    &credentials,
                    &allowed_homes,
                    timeouts,
                    max_retries,
                )?;
                let read = Arc::new(GatewayReadTransport::new(
                    http.clone(),
                    default_selector,
                    budgets.pack_indexes,
                    budgets.decoded_objects,
                    pack_cache_dir.clone(),
                    gateway_known_pack_ids,
                ));
                let write = Arc::new(GatewayWriteTransport::new(
                    http,
                    base_url,
                    home_urls,
                    timeouts.connect,
                    timeouts.request,
                    credentials,
                    write_capability,
                    clock,
                    nonces,
                    max_retries,
                    pack_seal_bytes,
                    max_wal_publish_retries,
                    pack_cache_dir,
                ));
                Ok(TerraneClient::new_read_write(
                    Arc::new(read),
                    Arc::new(write),
                ))
            }
            TransportSpec::Direct { store, trust } => {
                let write_cap = write_capability.ok_or_else(|| {
                    Error::invalid_config(
                        "DirectStore ClientBuilder::connect() requires ClientBuilder::write_capability",
                    )
                    .with_operation("connect")
                })?;

                let (raw_backend, clock, nonces) = store.open_backend(false).await?;
                let scoped = build_create_only_scoped_store(
                    raw_backend,
                    &write_cap,
                    &extra_writable_domains,
                    nonces.as_ref(),
                )
                .await?;

                let cfg = build_catalog_config(&trust, &budgets);
                let catalog = Arc::new(CatalogClient::new(Arc::clone(&scoped), cfg));
                let eff_selector = default_selector_for_trust(&trust, default_selector)?;

                let read = Arc::new(DirectReadTransport::new(
                    Arc::clone(&scoped),
                    Arc::clone(&catalog),
                    budgets.decoded_objects,
                    trust.catalog_id(),
                    eff_selector,
                ));
                let write = Arc::new(DirectWriteTransport::new(
                    scoped,
                    catalog,
                    write_cap,
                    clock,
                    nonces,
                    pack_seal_bytes,
                    max_wal_publish_retries,
                ));
                Ok(TerraneClient::new_read_write(
                    read as Arc<dyn ReadTransport>,
                    write as Arc<dyn WriteTransport>,
                ))
            }
            #[cfg(feature = "gateway")]
            TransportSpec::HybridZonal {
                read_store,
                trust,
                write_gateway,
                credentials,
            } => {
                // Zonal bucket is strictly OpenMode::ReadOnly with ZERO write probes.
                let direct =
                    open_direct_read_only(&read_store, &trust, &budgets, default_selector.clone())
                        .await?;
                let (http, base_url, home_urls, clock, nonces) = build_gateway_client(
                    &write_gateway,
                    &credentials,
                    &allowed_homes,
                    timeouts,
                    max_retries,
                )?;
                let gw_read = Arc::new(GatewayReadTransport::new(
                    http.clone(),
                    default_selector,
                    budgets.pack_indexes,
                    budgets.decoded_objects,
                    pack_cache_dir.clone(),
                    gateway_known_pack_ids,
                ));
                let read = Arc::new(HybridReadTransport::new(direct, gw_read, read_consistency));
                let write = Arc::new(GatewayWriteTransport::new(
                    http,
                    base_url,
                    home_urls,
                    timeouts.connect,
                    timeouts.request,
                    credentials,
                    write_capability,
                    clock,
                    nonces,
                    max_retries,
                    pack_seal_bytes,
                    max_wal_publish_retries,
                    pack_cache_dir,
                ));
                Ok(TerraneClient::new_read_write(read, Arc::new(write)))
            }
        }
    }
}

pub(crate) fn build_catalog_config(
    trust: &TrustPolicy,
    budgets: &CacheBudgets,
) -> CatalogClientConfig {
    let issuer_keys: Vec<Vec<u8>> = trust
        .issuer_keys()
        .iter()
        .map(|k| k.as_bytes().to_vec())
        .collect();
    let (snapshot_keys, ts_keys, require_signed_snapshots, require_signed_timestamps) =
        match trust.snapshot_trust() {
            SnapshotTrust::Signed {
                snapshot_keys,
                timestamp_keys,
            } => (
                snapshot_keys
                    .iter()
                    .map(|k| k.as_bytes().to_vec())
                    .collect(),
                timestamp_keys
                    .iter()
                    .map(|k| k.as_bytes().to_vec())
                    .collect(),
                true,
                true,
            ),
            SnapshotTrust::DaemonlessMonotonic { snapshot_keys } => (
                snapshot_keys
                    .iter()
                    .map(|k| k.as_bytes().to_vec())
                    .collect(),
                Vec::new(),
                false,
                false,
            ),
        };

    CatalogClientConfig {
        issuer_keys,
        snapshot_keys,
        ts_keys,
        policies: trust
            .quorum_policies()
            .iter()
            .map(QuorumPolicy::to_catalog)
            .collect(),
        wal_budget: terrane_catalog::Budget::standard(),
        hotcache_shard_cache_bytes: budgets.hotcache_shards,
        pack_dir_shard_cache_bytes: budgets.pack_dir_shards,
        index_cache_bytes: budgets.pack_indexes,
        pack_range_cache_bytes: budgets.pack_ranges,
        require_store_record: true,
        require_trusted_issuers: !trust.is_unverified_local_dev(),
        require_signed_snapshots,
        require_signed_timestamps,
        max_freshness_clock_skew_secs: trust.freshness().max_clock_skew_secs(),
        load_endorsements: true,
    }
}

#[cfg(any(feature = "gateway", feature = "direct-s3", feature = "direct-gcs"))]
fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

#[cfg(any(feature = "gateway", feature = "direct-s3", feature = "direct-gcs"))]
fn parse_endpoint_with_policy(raw: &str, allow_insecure_http: bool) -> Result<EndpointUrl> {
    if allow_insecure_http {
        EndpointUrl::parse_insecure_http_for_dev(raw)
    } else {
        EndpointUrl::parse(raw)
    }
}

#[cfg(feature = "gateway")]
fn resolve_env_pack_cache_dir() -> Option<PathBuf> {
    if let Some(dir) = non_empty_env("TERRANE_PACK_CACHE_DIR") {
        return Some(PathBuf::from(dir));
    }
    if let Some(dir) = non_empty_env("TERRANE_PACK_CACHE") {
        return Some(PathBuf::from(dir));
    }
    if let Some(xdg) = non_empty_env("XDG_CACHE_HOME") {
        return Some(PathBuf::from(xdg).join("terrane").join("gateway-packs"));
    }
    if let Some(home) = non_empty_env("HOME") {
        return Some(
            PathBuf::from(home)
                .join(".cache")
                .join("terrane")
                .join("gateway-packs"),
        );
    }
    None
}

#[cfg(feature = "gateway")]
fn resolve_env_gateway_pack_ids() -> Vec<PackId> {
    let Some(raw) = non_empty_env("TERRANE_GATEWAY_PACK_IDS") else {
        return Vec::new();
    };
    raw.split(',')
        .filter_map(|part| {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Ok(id) = PackId::parse(trimmed) {
                return Some(id);
            }
            if trimmed.len() == 64 {
                return PackId::parse(&format!("blake3:{trimmed}")).ok();
            }
            None
        })
        .collect()
}

pub(crate) fn default_selector_for_trust(
    trust: &TrustPolicy,
    override_selector: Option<Selector>,
) -> Result<Selector> {
    if let Some(sel) = override_selector {
        return Ok(sel);
    }
    let tier = Tier::new("default")?;
    Selector::builder(trust.freshness()).tier(tier).build()
}

async fn open_direct_read_only(
    store: &DirectStoreSpec,
    trust: &TrustPolicy,
    budgets: &CacheBudgets,
    default_selector: Option<Selector>,
) -> Result<Arc<DirectReadTransport>> {
    let (raw_backend, _clock, _nonces) = store.open_backend(true).await?;
    let ro_typed = Arc::new(TypedStore::open_read_only(raw_backend));
    let ro_store = ro_typed.as_object_store();

    let cfg = build_catalog_config(trust, budgets);
    let catalog = Arc::new(CatalogClient::new(Arc::clone(&ro_store), cfg));
    let eff_selector = default_selector_for_trust(trust, default_selector)?;

    Ok(Arc::new(DirectReadTransport::new(
        ro_store,
        catalog,
        budgets.decoded_objects,
        trust.catalog_id(),
        eff_selector,
    )))
}

pub(crate) async fn build_create_only_scoped_store(
    raw_backend: Arc<dyn ObjectStore>,
    write_cap: &WriteCapability,
    extra_domains: &[Domain],
    nonces: &dyn NonceSource,
) -> Result<Arc<dyn ObjectStore>> {
    let mut domains = write_cap.credentials().granted_domains();
    for dom in extra_domains {
        if !domains.contains(dom) {
            domains.push(dom.clone());
        }
    }
    let writers = write_cap.writer_ids();
    if writers.is_empty() {
        return Err(
            Error::invalid_config("WriteCapability must provide at least one writer ID")
                .with_operation("connect"),
        );
    }

    let mut seen = BTreeSet::new();
    let mut routes: Vec<Route<&'static str, u8>> = Vec::new();
    let mut push_route = |prefix: String, cred: &'static str, mode: OpenMode| {
        if seen.insert(prefix.clone()) {
            routes.push(Route {
                prefix,
                cred,
                bucket: 0u8,
                mode,
            });
        }
    };

    // Bucket-wide ReadOnly baseline; only explicit WAL/provenance prefixes get CreateOnly.
    push_route(String::new(), "reader", OpenMode::ReadOnly);

    let mut first_wal_prefix: Option<String> = None;
    for dom in &domains {
        for writer in &writers {
            let wal_prefix = format!("{dom}/wal/{writer}/");
            if first_wal_prefix.is_none() {
                first_wal_prefix = Some(wal_prefix.clone());
            }
            push_route(wal_prefix, "writer-create-only", OpenMode::CreateOnly);
        }
        push_route(
            format!("{dom}/provenance/endorsements/"),
            "provenance-create-only",
            OpenMode::CreateOnly,
        );
        push_route(
            format!("{dom}/provenance/recalls/"),
            "recall-create-only",
            OpenMode::CreateOnly,
        );
    }
    push_route(
        "provenance/recalls/".to_owned(),
        "global-recall-create-only",
        OpenMode::CreateOnly,
    );

    let mut backends = BTreeMap::new();
    backends.insert(0u8, raw_backend);
    let scoped = ScopedStore::new(routes, backends);

    let probe_prefix = first_wal_prefix.ok_or_else(|| {
        Error::invalid_config("unable to derive WAL writer prefix for createOnly probe")
            .with_operation("connect")
    })?;
    let nonce = nonces
        .next_nonce()
        .map_err(|err| Error::from_store_error("connect", Some(probe_prefix.clone()), err))?;
    let hex_nonce = hex_encode(&nonce);

    let passed = scoped
        .probe_prefix(
            &probe_prefix,
            &hex_nonce,
            Bytes::from_static(PROBE_PAYLOAD_A),
            Bytes::from_static(PROBE_PAYLOAD_B),
        )
        .await
        .map_err(|err| Error::from_store_error("connect", Some(probe_prefix.clone()), err))?;

    if !passed {
        return Err(Error::new(
            ErrorKind::ReadOnly,
            format!(
                "backing store failed 3-step createOnly conditional-write probe under `{probe_prefix}`"
            ),
        )
        .with_operation("connect")
        .with_subject(probe_prefix));
    }

    Ok(Arc::new(scoped))
}

#[cfg(feature = "gateway")]
type GatewayParts = (
    HttpGatewayClient,
    url::Url,
    Vec<url::Url>,
    Arc<dyn Clock>,
    Arc<dyn NonceSource>,
);

#[cfg(feature = "gateway")]
fn build_gateway_client(
    endpoint: &EndpointUrl,
    credentials: &Credentials,
    allowed_homes: &[EndpointUrl],
    timeouts: Timeouts,
    max_retries: usize,
) -> Result<GatewayParts> {
    let base_url = endpoint.to_url()?;
    let mut home_urls = Vec::with_capacity(allowed_homes.len());
    for home in allowed_homes {
        home_urls.push(home.to_url()?);
    }

    let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
    let nonces: Arc<dyn NonceSource> = Arc::new(OsNonceSource::new());

    let mut req_builder = terrane_store::reqwest::Client::builder()
        .connect_timeout(timeouts.connect)
        .timeout(timeouts.request);

    if let Some(ca_path) = std::env::var_os("SSL_CERT_FILE")
        && !ca_path.is_empty()
    {
        let pem = std::fs::read(&ca_path).map_err(|err| {
            Error::from_io(
                "connect",
                Some(std::path::Path::new(&ca_path).display().to_string()),
                err,
            )
        })?;
        let certs = terrane_store::reqwest::Certificate::from_pem_bundle(&pem).map_err(|err| {
            Error::invalid_config(format!("invalid SSL_CERT_FILE PEM bundle: {err}"))
                .with_operation("connect")
        })?;
        for cert in certs {
            req_builder = req_builder.add_root_certificate(cert);
        }
    }

    let http = HttpGatewayClient::with_client_builder(
        req_builder,
        base_url.clone(),
        credentials.token().clone(),
        credentials.holder_key().clone_dalek(),
        Arc::clone(&clock),
        Arc::clone(&nonces),
        max_retries,
    )
    .map_err(|err| Error::from_store_error("connect", Some(endpoint.to_string()), err))?
    .with_allowed_homes(home_urls.clone());

    Ok((http, base_url, home_urls, clock, nonces))
}
