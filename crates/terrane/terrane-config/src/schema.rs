//! Daemon configuration structures and deterministic problem validator
//! (`Terrane.Config`).

use std::collections::BTreeSet;

use terrane_catalog::{CatalogTiming, FreshnessMode, freshness_policy_allowed};
use terrane_core::base::{valid_utf8, valid_utf8_name};
use terrane_format::domain::Domain;

use crate::values::{
    Rev, StoreUrl, dir_nested, is_non_root_absolute, parse_freshness, parse_selector_spec,
    parse_store_url, parse_view,
};

/// Default unfinished-upload staging age in seconds (`1` hour).
pub const DEFAULT_STAGING_AGE: u64 = 3600;

/// Default maximum pack upload size in bytes (`128` MiB).
pub const DEFAULT_MAX_PACK: u64 = 134_217_728;

/// Default maximum inodes per domain cache (`1,048,576`).
pub const DEFAULT_MAX_INODES: u64 = 1_048_576;

/// Default maximum entries per `catalogScan` page (`1,000`).
pub const DEFAULT_MAX_SCAN_LIMIT: u64 = 1000;

/// Default compactor poll interval in seconds (`60`).
pub const DEFAULT_COMPACTOR_POLL_SECONDS: u64 = 60;

/// Default compactor timestamp TTL in seconds (`300`).
pub const DEFAULT_COMPACTOR_TIMESTAMP_TTL: u64 = 300;

/// Default compactor hotcache Bloom filter bit count (`65,536`).
pub const DEFAULT_COMPACTOR_BLOOM_BITS: u64 = 65_536;

/// Default GC lease term in seconds (`300`).
pub const DEFAULT_GC_LEASE_TERM: u64 = 300;

/// Default GC lease safety margin in seconds (`30`).
pub const DEFAULT_GC_LEASE_MARGIN: u64 = 30;

/// Default GC sweep interval in seconds (`600`).
pub const DEFAULT_GC_SWEEP_SECONDS: u64 = 600;

/// Expected byte length of an Ed25519 public key.
const ED25519_KEY_LEN: usize = 32;

/// Expected byte length of a catalog UUID (`STORE`).
const CATALOG_ID_LEN: usize = 16;

/// What kind of store a tier is (`Terrane.Config.StoreKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoreKind {
    /// A directory this instance owns and writes (`file://`).
    Directory,
    /// Another instance's directory, read in place and never written (`file://`).
    Shared,
    /// An object-store bucket (`s3://` or `gs://`).
    Bucket,
    /// A Terrane gateway over HTTP (`https://`).
    Gateway,
}

/// One store in the read-order tier list (`Terrane.Config.Tier`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tier {
    /// Kind of store.
    pub kind: StoreKind,
    /// Store URL (`file://`, `s3://`, `gs://`, or `https://`).
    pub location: String,
    /// Whether this tier is the home store (must be last and not `Shared`).
    pub home: bool,
}

impl Tier {
    /// Returns whether this tier's location is a store URL of the form its kind
    /// requires (`Terrane.Config.Tier.located`).
    #[must_use]
    pub fn is_located(&self) -> bool {
        matches!(
            (self.kind, parse_store_url(&self.location)),
            (
                StoreKind::Directory | StoreKind::Shared,
                Some(StoreUrl::File(_))
            ) | (
                StoreKind::Bucket,
                Some(StoreUrl::S3 { .. } | StoreUrl::Gs { .. })
            ) | (StoreKind::Gateway, Some(StoreUrl::Gateway(_)))
        )
    }
}

/// Single-domain host cache configuration (`Terrane.Config.Cache`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheConfig {
    /// Cache root: clean non-root absolute path on a filesystem with fs-verity and project quotas.
    pub directory: String,
    /// Maximum bytes the cache may hold, reservations included.
    pub limit: u64,
    /// Seconds an entry is kept after its last lease is released.
    pub grace: u64,
    /// Optional path to a token bundle file for authenticated upstream gateway tiers.
    pub token_file: Option<String>,
}

/// Per-domain host cache configuration with project quota ID
/// (`Terrane.Config.DomainCache`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainCache {
    /// Disclosure domain served by this cache directory.
    pub domain: Domain,
    /// Clean non-root absolute path to this domain's cache root.
    pub directory: String,
    /// Non-zero filesystem project quota ID, unique across domains.
    pub project_id: u64,
    /// Maximum bytes this domain's cache may hold, reservations included.
    pub limit: u64,
    /// Seconds an entry is kept after its last lease is released.
    pub grace: u64,
    /// Maximum inodes (`dqb_ihardlimit`) permitted (`> 0`).
    pub max_inodes: u64,
    /// Optional path to a token bundle file for authenticated upstream gateway tiers.
    pub token_file: Option<String>,
}

/// Listening configuration for the `terraned` HTTP gateway
/// (`Terrane.Config.GatewayListen`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayListen {
    /// Listening socket address (for example `127.0.0.1:8443`).
    pub address: String,
    /// Clean non-root absolute path to the TLS certificate file, paired with `tls_key`.
    pub tls_cert: Option<String>,
    /// Clean non-root absolute path to the TLS private key file, paired with `tls_cert`.
    pub tls_key: Option<String>,
    /// Maximum accepted pack upload size in bytes (must be positive).
    pub max_pack: u64,
    /// Optional default structured provenance selector specification.
    pub default_selector: Option<String>,
    /// Maximum entries returned per `catalogScan` page (`> 0`).
    pub max_scan_limit: u64,
    /// Optional clean non-root absolute path to the token bundle for `ns = "access"` touches.
    pub access_touch_token_file: Option<String>,
    /// Optional dedicated admin HTTP bind address serving `/healthz`, `/readyz`,
    /// and `/metrics` off the public listener (for example `127.0.0.1:9090`).
    pub admin_address: Option<String>,
    /// When `true`, open the home store in `OpenMode::ReadOnly` (zonal reader mode)
    /// without issuing write probes or accepting mutations.
    pub read_only: bool,
    /// Optional override for the sharded proof replay cache capacity.
    pub max_replay_entries: Option<u64>,
    /// Optional directory path for persistent multi-step upload staging
    /// (REAPI ByteStream, OCI chunked uploads, Actions blocks, Nix NARs).
    pub staging_dir: Option<String>,
    /// Optional loopback-only Nix binary cache bind address (e.g. `127.0.0.1:8081`
    /// or `[::1]:8081`) allowing stock local `nix copy`/`nix build` clients to
    /// talk to the configured Nix exposure without `Terrane-Proof` headers.
    pub loopback_nix_address: Option<String>,
    /// Optional upstream `terraned` write-gateway URL (`http://` or `https://`)
    /// to which a `--read-only` zonal sidecar forwards mutating surface requests.
    pub write_gateway: Option<String>,
    /// Optional path to a JSON file defining opt-in bearer-token auth rules for
    /// stock TCP/TLS Nix, REAPI, OCI, and Actions clients.
    pub surface_bearer_tokens: Option<String>,
    /// Optional externally reachable base URL (e.g. `https://cache.example.com`)
    /// used when emitting absolute pre-signed/token-bound surface URLs (such as
    /// GitHub Actions Cache v2 upload/download URLs and OCI `WWW-Authenticate`
    /// realm URLs).
    pub public_url: Option<String>,
    /// Optional streaming upload byte ceiling for protocol surfaces (Nix NAR,
    /// REAPI ByteStream, OCI blobs, Actions archives) independent of `max_pack`.
    pub max_surface_upload_bytes: Option<u64>,
    /// Optional HTTP/1.1 header read timeout in seconds (`> 0`).
    pub http1_header_read_timeout_secs: Option<u64>,
    /// Optional HTTP/2 keep-alive ping interval in seconds (`> 0`).
    pub http2_keep_alive_interval_secs: Option<u64>,
    /// Optional HTTP/2 keep-alive ping timeout in seconds (`> 0`).
    pub http2_keep_alive_timeout_secs: Option<u64>,
    /// Optional object-store request timeout in seconds (`> 0`).
    pub store_request_timeout_secs: Option<u64>,
    /// Optional maximum concurrent accepted TCP/TLS client connections (`> 0`).
    pub max_concurrent_connections: Option<u64>,
    /// Optional byte budget for the gateway in-memory pack LRU cache (`> 0`).
    pub pack_cache_bytes: Option<u64>,
    /// Optional byte budget for the catalog shard LRU cache (`> 0`).
    pub shard_cache_bytes: Option<u64>,
    /// Optional maximum future/past timestamp skew in seconds accepted by the
    /// proof replay cache (`> 0`).
    pub replay_max_skew_secs: Option<u64>,
    /// Optional clean non-root absolute path to a `0600` Nix binary-cache
    /// Ed25519 secret signing key file (`<key-name>:<base64-key>`).
    pub nix_signing_key_file: Option<String>,
}

/// Optional `[compactor]` daemon configuration for `terrane-compact`
/// (`Terrane.Config.CompactorConfig`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactorConfig {
    /// Human-readable holder name written into per-domain compaction leases.
    pub holder: String,
    /// Clean non-root absolute path to the Snapshot authority Ed25519 signing key file.
    pub snapshot_key_file: String,
    /// Clean non-root absolute path to the Timestamp authority Ed25519 signing key file.
    pub ts_key_file: String,
    /// Poll interval in seconds (`> 0`).
    pub poll_seconds: u64,
    /// Timestamp TTL in seconds (`> 0`).
    pub timestamp_ttl: u64,
    /// Hotcache Bloom filter size in bits (`> 0`).
    pub bloom_bits: u64,
    /// Distinct non-empty writer IDs trusted to emit `ns = "access"` LRU touches.
    pub trusted_touch_writers: Vec<Vec<u8>>,
}

/// Optional `[gc]` daemon configuration for `terrane-gc`
/// (`Terrane.Config.GcConfig`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcConfig {
    /// Human-readable holder name written into `gc/lease`.
    pub holder: String,
    /// Collector lease term in seconds (`0 < lease_margin < lease_term`).
    pub lease_term: u64,
    /// Collector lease safety margin in seconds (`0 < lease_margin < lease_term`).
    pub lease_margin: u64,
    /// Collector sweep interval in seconds (`> 0`).
    pub sweep_seconds: u64,
}

/// Interface presented by an exposure (`Terrane.Config.SurfaceKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SurfaceKind {
    /// FUSE mount, with an overlay above it when writable.
    Mount,
    /// Composefs image mount (read-only).
    Image,
    /// Nix binary cache HTTP surface.
    Nix,
    /// REAPI v2 remote-execution cache surface.
    Reapi,
    /// OCI Distribution Spec v1.1 registry surface.
    Oci,
    /// GitHub Actions Cache v2 surface.
    Actions,
}

impl SurfaceKind {
    /// Returns whether this surface is a host mount served from the host cache
    /// (`Terrane.Config.SurfaceKind.mounted`).
    #[must_use]
    pub const fn is_mounted(self) -> bool {
        matches!(self, Self::Mount | Self::Image)
    }

    /// Returns whether this surface is a cache whose entries retention may expire
    /// (`Terrane.Config.SurfaceKind.expires`).
    #[must_use]
    pub const fn expires(self) -> bool {
        matches!(self, Self::Nix | Self::Reapi | Self::Oci | Self::Actions)
    }
}

/// Whether an exposure's readers see one pinned commit or follow a moving ref
/// (`Terrane.Surface.ReaderMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReaderMode {
    /// Readers see one fixed commit.
    Pinned,
    /// Readers observe new commits published to the view's ref.
    Following,
}

/// When a writable exposure publishes mutations (`Terrane.Surface.WriterMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WriterMode {
    /// Publishes only on explicit commit.
    Manual,
    /// Publishes on `fsync`.
    OnFsync,
}

/// One view exposed through one surface (`Terrane.Config.Exposure`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exposure {
    /// View as text (`REF[:SUBDIR]` or `COMMIT[:SUBDIR]`).
    pub view: String,
    /// Protocol or mount interface.
    pub surface: SurfaceKind,
    /// Mount point (clean non-root absolute path) for a mount, or listening address for a protocol.
    pub endpoint: String,
    /// Reader mode (`Pinned` or `Following`).
    pub reader: ReaderMode,
    /// Writer mode, or `None` for read-only exposures.
    pub writer: Option<WriterMode>,
    /// Clean non-root absolute path to the token+holder-key bundle file.
    pub token_file: String,
    /// Optional retention age in seconds for cache surfaces (`Nix`, `Reapi`, `Oci`, `Actions`).
    pub retention: Option<u64>,
    /// Disclosure domain this exposure serves (default [`Domain::Public`]).
    pub domain: Domain,
    /// Optional provenance selector specification for unified catalog routing.
    pub selector: Option<String>,
    /// Optional snapshot freshness mode (`monotonic` or `strict:<seconds>`).
    pub freshness: Option<String>,
    /// Optional byte quota (`> 0`, cache surfaces only).
    pub quota_bytes: Option<u64>,
    /// Whether the Nix binary-cache surface admits store paths whose
    /// `References:` include external paths absent from this cache (valid only
    /// when `surface == SurfaceKind::Nix`; default `false`).
    pub allow_dangling: bool,
}

impl Exposure {
    /// Returns whether this exposure's view parses as a commit
    /// (`Terrane.Config.Exposure.onCommit`).
    #[must_use]
    pub fn on_commit(&self) -> bool {
        matches!(
            parse_view(&self.view),
            Some(view) if matches!(view.rev, Rev::Commit(_))
        )
    }

    /// Returns whether this exposure's endpoint has the form its surface requires
    /// (`Terrane.Config.Exposure.endpointOk`).
    #[must_use]
    pub fn endpoint_ok(&self) -> bool {
        if self.surface.is_mounted() {
            is_non_root_absolute(&self.endpoint)
        } else {
            !self.endpoint.is_empty()
        }
    }
}

/// One quorum endorsement rule in `[catalog]` (`Terrane.Config.QuorumRuleConfig`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumRuleConfig {
    /// Non-empty valid UTF-8 protocol name label key.
    pub label_key: Vec<u8>,
    /// Non-empty NUL-free valid UTF-8 label value.
    pub label_value: Vec<u8>,
    /// Distinct 32-byte Ed25519 public keys of authorized endorsers.
    pub authorized_endorsers: Vec<Vec<u8>>,
    /// Minimum distinct endorser signatures required (`0 < threshold <= authorized_endorsers.len()`).
    pub threshold: usize,
}

impl QuorumRuleConfig {
    /// Returns whether this endorsement quorum rule is valid (`Terrane.Config.quorumRuleValid`).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        valid_utf8_name(&self.label_key)
            && !self.label_value.is_empty()
            && valid_utf8(&self.label_value)
            && !self.label_value.contains(&0x00)
            && self
                .authorized_endorsers
                .iter()
                .all(|k| k.len() == ED25519_KEY_LEN)
            && all_distinct(&self.authorized_endorsers)
            && self.threshold > 0
            && self.threshold <= self.authorized_endorsers.len()
    }
}

/// Store access mode permitted by a `[catalog].routes` entry (`Terrane.Store.Mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoreRouteMode {
    /// Full create, swap, delete, get, head, list.
    ReadWrite,
    /// Create and swap, no delete.
    CreateSwap,
    /// Create-if-absent, get, head, list; no swap or delete.
    CreateOnly,
    /// Get, head, and list only.
    ReadOnly,
}

/// One prefix-scoped object-store route in `[catalog].routes` (`Terrane.Store.Route`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreRouteConfig {
    /// Key prefix matched by this route (`""` or clean `/`-terminated path).
    pub prefix: Vec<u8>,
    /// Credential identifier used for this route.
    pub cred: String,
    /// Physical bucket identifier addressed by this route.
    pub bucket: String,
    /// Permitted open mode for this route.
    pub mode: StoreRouteMode,
}

impl StoreRouteConfig {
    /// Returns whether `self.prefix` respects clean `/` directory boundaries
    /// (`Terrane.Store.Route.boundaryValid`).
    #[must_use]
    pub fn boundary_valid(&self) -> bool {
        if self.prefix.is_empty() {
            return true;
        }
        let Some(trimmed) = self.prefix.strip_suffix(b"/") else {
            return false;
        };
        trimmed.split(|&b| b == b'/').all(valid_utf8_name)
    }
}

/// Optional `[catalog]` configuration block (`Terrane.Config.CatalogConfig`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogConfig {
    /// 16-byte store UUID matching the bucket's `STORE` record.
    pub catalog_id: Vec<u8>,
    /// Non-empty list of distinct 32-byte Ed25519 Snapshot authority public keys.
    pub snapshot_keys: Vec<Vec<u8>>,
    /// Non-empty list of distinct 32-byte Ed25519 Timestamp authority public keys.
    pub ts_keys: Vec<Vec<u8>>,
    /// Compaction lease term duration in seconds (`0 < margin < term`).
    pub compact_lease_term: u64,
    /// Compaction lease safety margin in seconds (`0 < margin < term`).
    pub compact_lease_margin: u64,
    /// Optional deployment floor on strict freshness `max_age` (`> 0` when set).
    pub min_freshness: Option<u64>,
    /// Optional endorsement quorum rules.
    pub quorum_rules: Vec<QuorumRuleConfig>,
    /// Optional prefix-scoped object-store routes.
    pub routes: Vec<StoreRouteConfig>,
}

/// Complete daemon configuration (`Terrane.Config`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Stores in read order, ending with the home store.
    pub tiers: Vec<Tier>,
    /// Ed25519 issuer public keys (each must be 32 bytes and unique).
    pub issuers: Vec<Vec<u8>>,
    /// Optional single-domain host cache.
    pub cache: Option<CacheConfig>,
    /// Configured exposures.
    pub exposures: Vec<Exposure>,
    /// Seconds the gateway keeps an unfinished upload (default `3600`).
    pub staging_age: u64,
    /// Unified collector safety timing constants (default [`CatalogTiming::standard`]).
    pub timing: CatalogTiming,
    /// Per-domain host caches with filesystem project quota IDs.
    pub caches: Vec<DomainCache>,
    /// Optional HTTP gateway listener configuration for `terraned`.
    pub gateway: Option<GatewayListen>,
    /// Optional clean non-root absolute directory for host daemon Unix sockets.
    pub ipc_dir: Option<String>,
    /// Optional `[catalog]` authority, lease, quorum, and route configuration.
    pub catalog: Option<CatalogConfig>,
    /// Optional `[compactor]` daemon configuration for `terrane-compact`.
    pub compactor: Option<CompactorConfig>,
    /// Optional `[gc]` daemon configuration for `terrane-gc`.
    pub gc: Option<GcConfig>,
}

/// One configuration validation failure (`Terrane.Config.Problem`, 73 variants).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// There is no tier.
    NoTiers,
    /// The last tier is not marked as the home store.
    LastNotHome(String),
    /// A tier before the last is marked as the home store.
    HomeNotLast(String),
    /// A shared directory tier is marked as the home store.
    SharedHome(String),
    /// A tier's location is not a valid URL for its store kind.
    BadLocation(String),
    /// No issuer key was configured.
    NoIssuers,
    /// An issuer key is empty.
    EmptyIssuer,
    /// A non-empty issuer key is not 32 bytes long.
    BadIssuerLength,
    /// Duplicate issuer key.
    DuplicateIssuer,
    /// A cache directory is not a clean non-root absolute path.
    BadCacheDirectory(String),
    /// A cache byte limit is zero.
    ZeroCacheLimit,
    /// A per-domain cache names an invalid disclosure domain.
    BadCacheDomain(String),
    /// A per-domain cache uses project quota ID `0`.
    ZeroProjectId(String),
    /// Two per-domain caches share a project quota ID.
    DuplicateProjectId,
    /// Two per-domain caches serve the same disclosure domain.
    DuplicateCacheDomain,
    /// Two per-domain caches share a directory.
    DuplicateCacheDirectory(String),
    /// Two per-domain caches use prefix-nested directories.
    NestedCacheDirectory(String),
    /// Both single-domain `cache` and per-domain `caches` were configured.
    BothCacheAndCaches,
    /// Single-domain `cache` is used with mounted exposures spanning multiple domains.
    LegacyCacheMultiDomain,
    /// An exposure's view does not parse.
    BadView(String),
    /// An exposure names an invalid disclosure domain.
    BadExposureDomain(String),
    /// An exposure endpoint is not valid for its surface kind.
    BadEndpoint(String),
    /// Two exposures share an endpoint.
    DuplicateEndpoint(String),
    /// A writable exposure's view names a commit rather than a ref.
    WritableCommit(String),
    /// A following exposure's view names a commit rather than a ref.
    FollowsCommit(String),
    /// A composefs image mount is marked writable.
    WritableImage(String),
    /// A mount exposure has no matching host cache.
    MountWithoutCache(String),
    /// An exposure's token file is not a clean non-root absolute path.
    BadTokenFile(String),
    /// A non-cache surface specifies a retention age.
    RetentionNotCache(String),
    /// A retention age is zero.
    ZeroRetention(String),
    /// The staging age is zero.
    ZeroStagingAge,
    /// Collector timing has `writer_ttl == 0`.
    ZeroWriterTtl,
    /// Collector timing has `reader_ttl == 0`.
    ZeroReaderTtl,
    /// Collector timing has `variant_ttl == 0`.
    ZeroVariantTtl,
    /// Collector timing fails `max(writer_ttl, reader_ttl) + 2 * list_lag < grace`.
    GraceTooShort,
    /// Gateway listen address is empty.
    BadGatewayAddress,
    /// Only one of `tls_cert` and `tls_key` was provided.
    UnpairedTls,
    /// A gateway TLS certificate or key path is not a clean non-root absolute path.
    BadTlsPath(String),
    /// Gateway `max_pack` is zero.
    ZeroMaxPack,
    /// IPC socket directory is not a clean non-root absolute path.
    BadIpcDir(String),
    /// `[catalog].catalog_id` is not 16 bytes.
    BadCatalogId,
    /// `[catalog].snapshot_keys` is empty.
    NoSnapshotKeys,
    /// A key in `[catalog].snapshot_keys` is not 32 bytes.
    BadSnapshotKeyLength,
    /// `[catalog].snapshot_keys` contains duplicate keys.
    DuplicateSnapshotKey,
    /// `[catalog].ts_keys` is empty.
    NoTsKeys,
    /// A key in `[catalog].ts_keys` is not 32 bytes.
    BadTsKeyLength,
    /// `[catalog].ts_keys` contains duplicate keys.
    DuplicateTsKey,
    /// `[catalog]` compaction lease fails `0 < margin < term`.
    BadCompactLease,
    /// `[catalog].min_freshness` is `Some(0)`.
    ZeroMinFreshness,
    /// A quorum rule in `[catalog].quorum_rules` is invalid.
    BadQuorumRule,
    /// `[catalog].quorum_rules` contains duplicate `(label_key, label_value)` pairs.
    DuplicateQuorumRule,
    /// A route in `[catalog].routes` violates clean `/` directory prefix boundaries.
    BadRoutePrefix,
    /// A route in `[catalog].routes` has an empty `cred` or `bucket`.
    BadRouteTarget,
    /// A per-domain cache has `max_inodes == 0`.
    ZeroMaxInodes(String),
    /// An exposure's optional catalog selector does not parse or violates freshness policy.
    BadExposureSelector(String),
    /// An exposure's optional catalog freshness does not parse or violates `[catalog].min_freshness`.
    BadExposureFreshness(String),
    /// A non-cache exposure sets `quota_bytes`.
    QuotaNotCache(String),
    /// A cache exposure sets `quota_bytes == 0`.
    ZeroQuota(String),
    /// `[catalog].routes` contains duplicate route prefixes.
    DuplicateRoutePrefix,
    /// A cache or per-domain cache `token_file` is not a clean non-root absolute path.
    BadCacheTokenFile(String),
    /// `[gateway].default_selector` does not parse or violates `[catalog].min_freshness`.
    BadGatewaySelector,
    /// `[gateway].max_scan_limit` is zero.
    ZeroMaxScanLimit,
    /// `[gateway].access_touch_token_file` is not a clean non-root absolute path.
    BadAccessTouchTokenFile(String),
    /// `[compactor].holder` is empty.
    EmptyCompactorHolder,
    /// `[compactor].snapshot_key_file` is not a clean non-root absolute path.
    BadSnapshotKeyFile(String),
    /// `[compactor].ts_key_file` is not a clean non-root absolute path.
    BadTsKeyFile(String),
    /// `[compactor].poll_seconds` is zero.
    ZeroPollSeconds,
    /// `[compactor].timestamp_ttl` is zero.
    ZeroTimestampTtl,
    /// `[compactor].bloom_bits` is zero.
    ZeroBloomBits,
    /// `[compactor].trusted_touch_writers` contains an empty writer ID.
    EmptyTrustedTouchWriter,
    /// `[compactor].trusted_touch_writers` contains duplicate writer IDs.
    DuplicateTrustedTouchWriter,
    /// `[gc].holder` is empty.
    EmptyGcHolder,
    /// `[gc]` lease fails `0 < lease_margin < lease_term`.
    BadGcLease,
    /// `[gc].sweep_seconds` is zero.
    ZeroSweepSeconds,
    /// `[compactor].snapshot_key_file` and `[compactor].ts_key_file` point to the same path.
    DuplicateCompactorKeyFile,
    /// A `gateway` tier is marked `home = true` while a server daemon (`[gateway]`,
    /// `[compactor]`, or `[gc]`) is configured.
    GatewayHomeTier(String),
    /// An optional `[gateway]` operational tuning limit or timeout was configured as zero.
    ZeroGatewayTuning(String),
    /// A non-Nix exposure enabled `allowDangling = true`.
    AllowDanglingNotNix(String),
    /// `[gateway].nixSigningKeyFile` is not a clean non-root absolute path.
    BadNixSigningKeyFile(String),
}

impl Problem {
    /// Returns the canonical problem code name and detail arguments
    /// (`Terrane.Config.Problem.code`).
    #[must_use]
    pub fn code(&self) -> (&'static str, Vec<String>) {
        match self {
            Self::NoTiers => ("noTiers", Vec::new()),
            Self::LastNotHome(loc) => ("lastNotHome", vec![loc.clone()]),
            Self::HomeNotLast(loc) => ("homeNotLast", vec![loc.clone()]),
            Self::SharedHome(loc) => ("sharedHome", vec![loc.clone()]),
            Self::BadLocation(loc) => ("badLocation", vec![loc.clone()]),
            Self::NoIssuers => ("noIssuers", Vec::new()),
            Self::EmptyIssuer => ("emptyIssuer", Vec::new()),
            Self::BadIssuerLength => ("badIssuerLength", Vec::new()),
            Self::DuplicateIssuer => ("duplicateIssuer", Vec::new()),
            Self::BadCacheDirectory(dir) => ("badCacheDirectory", vec![dir.clone()]),
            Self::ZeroCacheLimit => ("zeroCacheLimit", Vec::new()),
            Self::BadCacheDomain(dir) => ("badCacheDomain", vec![dir.clone()]),
            Self::ZeroProjectId(dir) => ("zeroProjectId", vec![dir.clone()]),
            Self::DuplicateProjectId => ("duplicateProjectId", Vec::new()),
            Self::DuplicateCacheDomain => ("duplicateCacheDomain", Vec::new()),
            Self::DuplicateCacheDirectory(dir) => ("duplicateCacheDirectory", vec![dir.clone()]),
            Self::NestedCacheDirectory(dir) => ("nestedCacheDirectory", vec![dir.clone()]),
            Self::BothCacheAndCaches => ("bothCacheAndCaches", Vec::new()),
            Self::LegacyCacheMultiDomain => ("legacyCacheMultiDomain", Vec::new()),
            Self::BadView(ep) => ("badView", vec![ep.clone()]),
            Self::BadExposureDomain(ep) => ("badExposureDomain", vec![ep.clone()]),
            Self::BadEndpoint(ep) => ("badEndpoint", vec![ep.clone()]),
            Self::DuplicateEndpoint(ep) => ("duplicateEndpoint", vec![ep.clone()]),
            Self::WritableCommit(ep) => ("writableCommit", vec![ep.clone()]),
            Self::FollowsCommit(ep) => ("followsCommit", vec![ep.clone()]),
            Self::WritableImage(ep) => ("writableImage", vec![ep.clone()]),
            Self::MountWithoutCache(ep) => ("mountWithoutCache", vec![ep.clone()]),
            Self::BadTokenFile(ep) => ("badTokenFile", vec![ep.clone()]),
            Self::RetentionNotCache(ep) => ("retentionNotCache", vec![ep.clone()]),
            Self::ZeroRetention(ep) => ("zeroRetention", vec![ep.clone()]),
            Self::ZeroStagingAge => ("zeroStagingAge", Vec::new()),
            Self::ZeroWriterTtl => ("zeroWriterTtl", Vec::new()),
            Self::ZeroReaderTtl => ("zeroReaderTtl", Vec::new()),
            Self::ZeroVariantTtl => ("zeroVariantTtl", Vec::new()),
            Self::GraceTooShort => ("graceTooShort", Vec::new()),
            Self::BadGatewayAddress => ("badGatewayAddress", Vec::new()),
            Self::UnpairedTls => ("unpairedTls", Vec::new()),
            Self::BadTlsPath(path) => ("badTlsPath", vec![path.clone()]),
            Self::ZeroMaxPack => ("zeroMaxPack", Vec::new()),
            Self::BadIpcDir(dir) => ("badIpcDir", vec![dir.clone()]),
            Self::BadCatalogId => ("badCatalogId", Vec::new()),
            Self::NoSnapshotKeys => ("noSnapshotKeys", Vec::new()),
            Self::BadSnapshotKeyLength => ("badSnapshotKeyLength", Vec::new()),
            Self::DuplicateSnapshotKey => ("duplicateSnapshotKey", Vec::new()),
            Self::NoTsKeys => ("noTsKeys", Vec::new()),
            Self::BadTsKeyLength => ("badTsKeyLength", Vec::new()),
            Self::DuplicateTsKey => ("duplicateTsKey", Vec::new()),
            Self::BadCompactLease => ("badCompactLease", Vec::new()),
            Self::ZeroMinFreshness => ("zeroMinFreshness", Vec::new()),
            Self::BadQuorumRule => ("badQuorumRule", Vec::new()),
            Self::DuplicateQuorumRule => ("duplicateQuorumRule", Vec::new()),
            Self::BadRoutePrefix => ("badRoutePrefix", Vec::new()),
            Self::BadRouteTarget => ("badRouteTarget", Vec::new()),
            Self::ZeroMaxInodes(dir) => ("zeroMaxInodes", vec![dir.clone()]),
            Self::BadExposureSelector(ep) => ("badExposureSelector", vec![ep.clone()]),
            Self::BadExposureFreshness(ep) => ("badExposureFreshness", vec![ep.clone()]),
            Self::QuotaNotCache(ep) => ("quotaNotCache", vec![ep.clone()]),
            Self::ZeroQuota(ep) => ("zeroQuota", vec![ep.clone()]),
            Self::DuplicateRoutePrefix => ("duplicateRoutePrefix", Vec::new()),
            Self::BadCacheTokenFile(path) => ("badCacheTokenFile", vec![path.clone()]),
            Self::BadGatewaySelector => ("badGatewaySelector", Vec::new()),
            Self::ZeroMaxScanLimit => ("zeroMaxScanLimit", Vec::new()),
            Self::BadAccessTouchTokenFile(path) => ("badAccessTouchTokenFile", vec![path.clone()]),
            Self::EmptyCompactorHolder => ("emptyCompactorHolder", Vec::new()),
            Self::BadSnapshotKeyFile(path) => ("badSnapshotKeyFile", vec![path.clone()]),
            Self::BadTsKeyFile(path) => ("badTsKeyFile", vec![path.clone()]),
            Self::ZeroPollSeconds => ("zeroPollSeconds", Vec::new()),
            Self::ZeroTimestampTtl => ("zeroTimestampTtl", Vec::new()),
            Self::ZeroBloomBits => ("zeroBloomBits", Vec::new()),
            Self::EmptyTrustedTouchWriter => ("emptyTrustedTouchWriter", Vec::new()),
            Self::DuplicateTrustedTouchWriter => ("duplicateTrustedTouchWriter", Vec::new()),
            Self::EmptyGcHolder => ("emptyGcHolder", Vec::new()),
            Self::BadGcLease => ("badGcLease", Vec::new()),
            Self::ZeroSweepSeconds => ("zeroSweepSeconds", Vec::new()),
            Self::DuplicateCompactorKeyFile => ("duplicateCompactorKeyFile", Vec::new()),
            Self::GatewayHomeTier(loc) => ("gatewayHomeTier", vec![loc.clone()]),
            Self::ZeroGatewayTuning(field) => ("zeroGatewayTuning", vec![field.clone()]),
            Self::AllowDanglingNotNix(ep) => ("allowDanglingNotNix", vec![ep.clone()]),
            Self::BadNixSigningKeyFile(path) => ("badNixSigningKeyFile", vec![path.clone()]),
        }
    }
}

fn repeated(texts: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for (idx, &text) in texts.iter().enumerate() {
        if texts[idx + 1..].contains(&text) {
            out.push(text.to_owned());
        }
    }
    out
}

fn all_distinct<T: Ord>(items: &[T]) -> bool {
    let mut seen = BTreeSet::new();
    items.iter().all(|item| seen.insert(item))
}

/// Returns whether a parsed [`FreshnessMode`] satisfies `[catalog].min_freshness`
/// (`Terrane.Config.freshnessAllowedByCatalog`).
#[must_use]
pub fn freshness_allowed_by_catalog(catalog: Option<&CatalogConfig>, mode: FreshnessMode) -> bool {
    freshness_policy_allowed(catalog.and_then(|c| c.min_freshness), mode)
}

/// Returns whether a raw selector string parses via [`parse_selector_spec`] AND
/// its embedded freshness satisfies `[catalog].min_freshness`
/// (`Terrane.Config.selectorAllowedByCatalog`).
#[must_use]
pub fn selector_allowed_by_catalog(catalog: Option<&CatalogConfig>, raw: &str) -> bool {
    match parse_selector_spec(raw) {
        None => false,
        Some(sel) => freshness_allowed_by_catalog(catalog, sel.freshness),
    }
}

/// Validates the tier list (`Terrane.Config.tierProblems`).
#[must_use]
pub fn tier_problems(tiers: &[Tier]) -> Vec<Problem> {
    let mut out = Vec::new();
    match tiers.last() {
        None => out.push(Problem::NoTiers),
        Some(last) if !last.home => out.push(Problem::LastNotHome(last.location.clone())),
        Some(_) => {}
    }
    if tiers.len() > 1 {
        for tier in &tiers[..tiers.len() - 1] {
            if tier.home {
                out.push(Problem::HomeNotLast(tier.location.clone()));
            }
        }
    }
    for tier in tiers {
        if tier.home && tier.kind == StoreKind::Shared {
            out.push(Problem::SharedHome(tier.location.clone()));
        }
    }
    for tier in tiers {
        if !tier.is_located() {
            out.push(Problem::BadLocation(tier.location.clone()));
        }
    }
    out
}

/// Validates the issuer public keys (`Terrane.Config.issuerProblems`).
#[must_use]
pub fn issuer_problems(issuers: &[Vec<u8>]) -> Vec<Problem> {
    let mut out = Vec::new();
    if issuers.is_empty() {
        out.push(Problem::NoIssuers);
    }
    if issuers.iter().any(Vec::is_empty) {
        out.push(Problem::EmptyIssuer);
    }
    if issuers
        .iter()
        .any(|k| !k.is_empty() && k.len() != ED25519_KEY_LEN)
    {
        out.push(Problem::BadIssuerLength);
    }
    if !all_distinct(issuers) {
        out.push(Problem::DuplicateIssuer);
    }
    out
}

/// Validates the optional legacy single-domain host cache (`Terrane.Config.cacheProblems`).
#[must_use]
pub fn cache_problems(cache: Option<&CacheConfig>) -> Vec<Problem> {
    let Some(c) = cache else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if !is_non_root_absolute(&c.directory) {
        out.push(Problem::BadCacheDirectory(c.directory.clone()));
    }
    if c.limit == 0 {
        out.push(Problem::ZeroCacheLimit);
    }
    if let Some(path) = &c.token_file
        && !is_non_root_absolute(path)
    {
        out.push(Problem::BadCacheTokenFile(path.clone()));
    }
    out
}

/// Validates per-domain host caches (`Terrane.Config.domainCachesProblems`).
#[must_use]
pub fn domain_caches_problems(caches: &[DomainCache]) -> Vec<Problem> {
    let mut out = Vec::new();
    for c in caches {
        if !c.domain.is_valid() {
            out.push(Problem::BadCacheDomain(c.directory.clone()));
        }
    }
    for c in caches {
        if !is_non_root_absolute(&c.directory) {
            out.push(Problem::BadCacheDirectory(c.directory.clone()));
        }
    }
    for c in caches {
        if c.project_id == 0 {
            out.push(Problem::ZeroProjectId(c.directory.clone()));
        }
    }
    for c in caches {
        if c.limit == 0 {
            out.push(Problem::ZeroCacheLimit);
        }
    }
    for c in caches {
        if c.max_inodes == 0 {
            out.push(Problem::ZeroMaxInodes(c.directory.clone()));
        }
    }
    let project_ids: Vec<u64> = caches.iter().map(|c| c.project_id).collect();
    if !all_distinct(&project_ids) {
        out.push(Problem::DuplicateProjectId);
    }
    let domains: Vec<&Domain> = caches.iter().map(|c| &c.domain).collect();
    if !all_distinct(&domains) {
        out.push(Problem::DuplicateCacheDomain);
    }
    let dirs: Vec<&str> = caches.iter().map(|c| c.directory.as_str()).collect();
    for dup in repeated(&dirs) {
        out.push(Problem::DuplicateCacheDirectory(dup));
    }
    for c in caches {
        if caches
            .iter()
            .any(|c2| dir_nested(&c.directory, &c2.directory))
        {
            out.push(Problem::NestedCacheDirectory(c.directory.clone()));
        }
    }
    for c in caches {
        if let Some(path) = &c.token_file
            && !is_non_root_absolute(path)
        {
            out.push(Problem::BadCacheTokenFile(path.clone()));
        }
    }
    out
}

/// Validates mutual exclusion and multi-domain isolation for legacy `cache` vs `caches`
/// (`Terrane.Config.legacyCacheProblems`).
#[must_use]
pub fn legacy_cache_problems(
    cache: Option<&CacheConfig>,
    caches: &[DomainCache],
    exposures: &[Exposure],
) -> Vec<Problem> {
    let mut out = Vec::new();
    if cache.is_some() && !caches.is_empty() {
        out.push(Problem::BothCacheAndCaches);
    }
    if cache.is_some() && caches.is_empty() {
        let mounted: Vec<&Exposure> = exposures
            .iter()
            .filter(|e| e.surface.is_mounted())
            .collect();
        if let Some((first, rest)) = mounted.split_first()
            && rest.iter().any(|e| e.domain != first.domain)
        {
            out.push(Problem::LegacyCacheMultiDomain);
        }
    }
    out
}

fn domain_has_cache(cache: Option<&CacheConfig>, caches: &[DomainCache], domain: &Domain) -> bool {
    if !caches.is_empty() {
        caches.iter().any(|c| &c.domain == domain)
    } else {
        cache.is_some()
    }
}

/// Validates configured exposures (`Terrane.Config.exposureProblems`).
#[must_use]
pub fn exposure_problems(
    cache: Option<&CacheConfig>,
    caches: &[DomainCache],
    exposures: &[Exposure],
) -> Vec<Problem> {
    let mut out = Vec::new();
    for e in exposures {
        if parse_view(&e.view).is_none() {
            out.push(Problem::BadView(e.endpoint.clone()));
        }
    }
    for e in exposures {
        if !e.endpoint_ok() {
            out.push(Problem::BadEndpoint(e.endpoint.clone()));
        }
    }
    let endpoints: Vec<&str> = exposures.iter().map(|e| e.endpoint.as_str()).collect();
    for dup in repeated(&endpoints) {
        out.push(Problem::DuplicateEndpoint(dup));
    }
    for e in exposures {
        if e.writer.is_some() && e.on_commit() {
            out.push(Problem::WritableCommit(e.endpoint.clone()));
        }
    }
    for e in exposures {
        if e.reader == ReaderMode::Following && e.on_commit() {
            out.push(Problem::FollowsCommit(e.endpoint.clone()));
        }
    }
    for e in exposures {
        if e.writer.is_some() && e.surface == SurfaceKind::Image {
            out.push(Problem::WritableImage(e.endpoint.clone()));
        }
    }
    for e in exposures {
        if e.surface.is_mounted() && !domain_has_cache(cache, caches, &e.domain) {
            out.push(Problem::MountWithoutCache(e.endpoint.clone()));
        }
    }
    for e in exposures {
        if !is_non_root_absolute(&e.token_file) {
            out.push(Problem::BadTokenFile(e.endpoint.clone()));
        }
    }
    for e in exposures {
        if !e.domain.is_valid() {
            out.push(Problem::BadExposureDomain(e.endpoint.clone()));
        }
    }
    for e in exposures {
        if e.allow_dangling && e.surface != SurfaceKind::Nix {
            out.push(Problem::AllowDanglingNotNix(e.endpoint.clone()));
        }
    }
    out
}

/// Validates exposure retention ages (`Terrane.Config.retentionProblems`).
#[must_use]
pub fn retention_problems(exposures: &[Exposure]) -> Vec<Problem> {
    let mut out = Vec::new();
    for e in exposures {
        if e.retention.is_some() && !e.surface.expires() {
            out.push(Problem::RetentionNotCache(e.endpoint.clone()));
        }
    }
    for e in exposures {
        if e.retention == Some(0) {
            out.push(Problem::ZeroRetention(e.endpoint.clone()));
        }
    }
    out
}

/// Validates unified collector timing inequalities (`Terrane.Config.timingProblems`).
#[must_use]
pub fn timing_problems(timing: &CatalogTiming) -> Vec<Problem> {
    let mut out = Vec::new();
    if timing.writer_ttl == 0 {
        out.push(Problem::ZeroWriterTtl);
    }
    if timing.reader_ttl == 0 {
        out.push(Problem::ZeroReaderTtl);
    }
    if timing.variant_ttl == 0 {
        out.push(Problem::ZeroVariantTtl);
    }
    let w_bound = u128::from(timing.writer_ttl) + 2u128 * u128::from(timing.list_lag);
    let r_bound = u128::from(timing.reader_ttl) + 2u128 * u128::from(timing.list_lag);
    let grace = u128::from(timing.grace);
    if !(w_bound < grace && r_bound < grace) {
        out.push(Problem::GraceTooShort);
    }
    out
}

/// Validates the optional `[gateway]` listener block (`Terrane.Config.gatewayProblems`).
#[must_use]
pub fn gateway_problems(
    catalog: Option<&CatalogConfig>,
    gateway: Option<&GatewayListen>,
) -> Vec<Problem> {
    let Some(gw) = gateway else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if gw.address.is_empty() {
        out.push(Problem::BadGatewayAddress);
    }
    if gw.tls_cert.is_some() != gw.tls_key.is_some() {
        out.push(Problem::UnpairedTls);
    }
    if let Some(path) = &gw.tls_cert
        && !is_non_root_absolute(path)
    {
        out.push(Problem::BadTlsPath(path.clone()));
    }
    if let Some(path) = &gw.tls_key
        && !is_non_root_absolute(path)
    {
        out.push(Problem::BadTlsPath(path.clone()));
    }
    if gw.max_pack == 0 {
        out.push(Problem::ZeroMaxPack);
    }
    if let Some(sel) = &gw.default_selector
        && !selector_allowed_by_catalog(catalog, sel)
    {
        out.push(Problem::BadGatewaySelector);
    }
    if gw.max_scan_limit == 0 {
        out.push(Problem::ZeroMaxScanLimit);
    }
    if let Some(path) = &gw.access_touch_token_file
        && !is_non_root_absolute(path)
    {
        out.push(Problem::BadAccessTouchTokenFile(path.clone()));
    }
    if let Some(path) = &gw.nix_signing_key_file
        && !is_non_root_absolute(path)
    {
        out.push(Problem::BadNixSigningKeyFile(path.clone()));
    }
    let tuning_fields: [(&str, Option<u64>); 10] = [
        ("maxReplayEntries", gw.max_replay_entries),
        ("maxSurfaceUploadBytes", gw.max_surface_upload_bytes),
        (
            "http1HeaderReadTimeoutSecs",
            gw.http1_header_read_timeout_secs,
        ),
        (
            "http2KeepAliveIntervalSecs",
            gw.http2_keep_alive_interval_secs,
        ),
        (
            "http2KeepAliveTimeoutSecs",
            gw.http2_keep_alive_timeout_secs,
        ),
        ("storeRequestTimeoutSecs", gw.store_request_timeout_secs),
        ("maxConcurrentConnections", gw.max_concurrent_connections),
        ("packCacheBytes", gw.pack_cache_bytes),
        ("shardCacheBytes", gw.shard_cache_bytes),
        ("replayMaxSkewSecs", gw.replay_max_skew_secs),
    ];
    for (field, value) in tuning_fields {
        if value == Some(0) {
            out.push(Problem::ZeroGatewayTuning(field.to_owned()));
        }
    }
    out
}

/// Validates the optional IPC socket directory (`Terrane.Config.ipcDirProblems`).
#[must_use]
pub fn ipc_dir_problems(ipc_dir: Option<&str>) -> Vec<Problem> {
    match ipc_dir {
        None => Vec::new(),
        Some(dir) if is_non_root_absolute(dir) => Vec::new(),
        Some(dir) => vec![Problem::BadIpcDir(dir.to_owned())],
    }
}

/// Validates the optional `[catalog]` block (`Terrane.Config.catalogProblems`).
#[must_use]
pub fn catalog_problems(catalog: Option<&CatalogConfig>) -> Vec<Problem> {
    let Some(c) = catalog else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if c.catalog_id.len() != CATALOG_ID_LEN {
        out.push(Problem::BadCatalogId);
    }
    if c.snapshot_keys.is_empty() {
        out.push(Problem::NoSnapshotKeys);
    }
    if c.snapshot_keys.iter().any(|k| k.len() != ED25519_KEY_LEN) {
        out.push(Problem::BadSnapshotKeyLength);
    }
    if !all_distinct(&c.snapshot_keys) {
        out.push(Problem::DuplicateSnapshotKey);
    }
    if c.ts_keys.is_empty() {
        out.push(Problem::NoTsKeys);
    }
    if c.ts_keys.iter().any(|k| k.len() != ED25519_KEY_LEN) {
        out.push(Problem::BadTsKeyLength);
    }
    if !all_distinct(&c.ts_keys) {
        out.push(Problem::DuplicateTsKey);
    }
    if !(0 < c.compact_lease_margin && c.compact_lease_margin < c.compact_lease_term) {
        out.push(Problem::BadCompactLease);
    }
    if c.min_freshness == Some(0) {
        out.push(Problem::ZeroMinFreshness);
    }
    if c.quorum_rules.iter().any(|r| !r.is_valid()) {
        out.push(Problem::BadQuorumRule);
    }
    let rule_pairs: Vec<(&[u8], &[u8])> = c
        .quorum_rules
        .iter()
        .map(|r| (r.label_key.as_slice(), r.label_value.as_slice()))
        .collect();
    if !all_distinct(&rule_pairs) {
        out.push(Problem::DuplicateQuorumRule);
    }
    if c.routes.iter().any(|rt| !rt.boundary_valid()) {
        out.push(Problem::BadRoutePrefix);
    }
    if c.routes
        .iter()
        .any(|rt| rt.cred.is_empty() || rt.bucket.is_empty())
    {
        out.push(Problem::BadRouteTarget);
    }
    let prefixes: Vec<&[u8]> = c.routes.iter().map(|rt| rt.prefix.as_slice()).collect();
    if !all_distinct(&prefixes) {
        out.push(Problem::DuplicateRoutePrefix);
    }
    out
}

fn exposure_freshness_ok(catalog: Option<&CatalogConfig>, freshness: Option<&str>) -> bool {
    match freshness {
        None => true,
        Some(raw) => match parse_freshness(raw) {
            None => false,
            Some(mode) => freshness_allowed_by_catalog(catalog, mode),
        },
    }
}

fn exposure_selector_ok(catalog: Option<&CatalogConfig>, exposure: &Exposure) -> bool {
    match exposure.selector.as_deref() {
        None => true,
        Some(raw) => match parse_selector_spec(raw) {
            None => false,
            Some(sel) => {
                freshness_allowed_by_catalog(catalog, sel.freshness)
                    && match exposure.freshness.as_deref().and_then(parse_freshness) {
                        None => true,
                        Some(fm) => sel.freshness == fm,
                    }
            }
        },
    }
}

/// Validates exposures' optional catalog selector, freshness, and quota fields
/// (`Terrane.Config.exposureCatalogProblems`).
#[must_use]
pub fn exposure_catalog_problems(
    catalog: Option<&CatalogConfig>,
    exposures: &[Exposure],
) -> Vec<Problem> {
    let mut out = Vec::new();
    for e in exposures {
        if !exposure_selector_ok(catalog, e) {
            out.push(Problem::BadExposureSelector(e.endpoint.clone()));
        }
    }
    for e in exposures {
        if !exposure_freshness_ok(catalog, e.freshness.as_deref()) {
            out.push(Problem::BadExposureFreshness(e.endpoint.clone()));
        }
    }
    for e in exposures {
        if e.quota_bytes.is_some() && !e.surface.expires() {
            out.push(Problem::QuotaNotCache(e.endpoint.clone()));
        }
    }
    for e in exposures {
        if e.quota_bytes == Some(0) {
            out.push(Problem::ZeroQuota(e.endpoint.clone()));
        }
    }
    out
}

/// Validates the optional `[compactor]` daemon block (`Terrane.Config.compactorProblems`).
#[must_use]
pub fn compactor_problems(compactor: Option<&CompactorConfig>) -> Vec<Problem> {
    let Some(c) = compactor else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if c.holder.is_empty() {
        out.push(Problem::EmptyCompactorHolder);
    }
    if !is_non_root_absolute(&c.snapshot_key_file) {
        out.push(Problem::BadSnapshotKeyFile(c.snapshot_key_file.clone()));
    }
    if !is_non_root_absolute(&c.ts_key_file) {
        out.push(Problem::BadTsKeyFile(c.ts_key_file.clone()));
    }
    if !c.snapshot_key_file.is_empty() && c.snapshot_key_file == c.ts_key_file {
        out.push(Problem::DuplicateCompactorKeyFile);
    }
    if c.poll_seconds == 0 {
        out.push(Problem::ZeroPollSeconds);
    }
    if c.timestamp_ttl == 0 {
        out.push(Problem::ZeroTimestampTtl);
    }
    if c.bloom_bits == 0 {
        out.push(Problem::ZeroBloomBits);
    }
    if c.trusted_touch_writers.iter().any(Vec::is_empty) {
        out.push(Problem::EmptyTrustedTouchWriter);
    }
    if !all_distinct(&c.trusted_touch_writers) {
        out.push(Problem::DuplicateTrustedTouchWriter);
    }
    out
}

/// Validates the optional `[gc]` daemon block (`Terrane.Config.gcProblems`).
#[must_use]
pub fn gc_problems(gc: Option<&GcConfig>) -> Vec<Problem> {
    let Some(g) = gc else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if g.holder.is_empty() {
        out.push(Problem::EmptyGcHolder);
    }
    if !(0 < g.lease_margin && g.lease_margin < g.lease_term) {
        out.push(Problem::BadGcLease);
    }
    if g.sweep_seconds == 0 {
        out.push(Problem::ZeroSweepSeconds);
    }
    out
}

/// Runs every configuration check in canonical specification order
/// (`Terrane.Config.problems`).
#[must_use]
pub fn problems(config: &Config) -> Vec<Problem> {
    let mut out = Vec::new();
    out.extend(tier_problems(&config.tiers));
    out.extend(issuer_problems(&config.issuers));
    out.extend(cache_problems(config.cache.as_ref()));
    out.extend(exposure_problems(
        config.cache.as_ref(),
        &config.caches,
        &config.exposures,
    ));
    out.extend(timing_problems(&config.timing));
    out.extend(retention_problems(&config.exposures));
    if config.staging_age == 0 {
        out.push(Problem::ZeroStagingAge);
    }
    out.extend(domain_caches_problems(&config.caches));
    out.extend(legacy_cache_problems(
        config.cache.as_ref(),
        &config.caches,
        &config.exposures,
    ));
    out.extend(gateway_problems(
        config.catalog.as_ref(),
        config.gateway.as_ref(),
    ));
    out.extend(ipc_dir_problems(config.ipc_dir.as_deref()));
    out.extend(catalog_problems(config.catalog.as_ref()));
    out.extend(exposure_catalog_problems(
        config.catalog.as_ref(),
        &config.exposures,
    ));
    out.extend(compactor_problems(config.compactor.as_ref()));
    out.extend(gc_problems(config.gc.as_ref()));
    if config.gateway.is_some() || config.compactor.is_some() || config.gc.is_some() {
        for tier in &config.tiers {
            if tier.home && tier.kind == StoreKind::Gateway {
                out.push(Problem::GatewayHomeTier(tier.location.clone()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_example_config_is_valid() {
        let cfg = Config {
            tiers: vec![
                Tier {
                    kind: StoreKind::Directory,
                    location: "file:///var/lib/terrane/store".to_owned(),
                    home: false,
                },
                Tier {
                    kind: StoreKind::Bucket,
                    location: "s3://terrane-home/store".to_owned(),
                    home: true,
                },
            ],
            issuers: vec![vec![1u8; 32]],
            cache: Some(CacheConfig {
                directory: "/var/cache/terrane".to_owned(),
                limit: 68_719_476_736,
                grace: 600,
                token_file: None,
            }),
            exposures: vec![
                Exposure {
                    view: "heads/main".to_owned(),
                    surface: SurfaceKind::Mount,
                    endpoint: "/srv/main".to_owned(),
                    reader: ReaderMode::Following,
                    writer: None,
                    token_file: "/etc/terrane/mount.token".to_owned(),
                    retention: None,
                    domain: Domain::Public,
                    selector: None,
                    freshness: None,
                    quota_bytes: None,
                    allow_dangling: false,
                },
                Exposure {
                    view: "heads/nix".to_owned(),
                    surface: SurfaceKind::Nix,
                    endpoint: "127.0.0.1:8080".to_owned(),
                    reader: ReaderMode::Following,
                    writer: Some(WriterMode::Manual),
                    token_file: "/etc/terrane/nix.token".to_owned(),
                    retention: Some(3600),
                    domain: Domain::Public,
                    selector: None,
                    freshness: None,
                    quota_bytes: Some(1_048_576),
                    allow_dangling: false,
                },
            ],
            staging_age: DEFAULT_STAGING_AGE,
            timing: CatalogTiming::standard(),
            caches: Vec::new(),
            gateway: None,
            ipc_dir: None,
            catalog: None,
            compactor: None,
            gc: None,
        };
        assert_eq!(problems(&cfg), Vec::new());
    }
}
