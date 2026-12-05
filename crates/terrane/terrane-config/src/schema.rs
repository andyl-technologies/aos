//! Daemon configuration structures and deterministic problem validator
//! (`Terrane.Config`).

use std::collections::BTreeSet;

use terrane_format::domain::Domain;

use crate::values::{Rev, StoreUrl, is_absolute_path, parse_store_url, parse_view};

/// Default unfinished-upload staging age in seconds (`1` hour).
pub const DEFAULT_STAGING_AGE: u64 = 3600;

/// Default maximum pack upload size in bytes (`128` MiB).
pub const DEFAULT_MAX_PACK: u64 = 134_217_728;

/// Expected byte length of an Ed25519 issuer public key.
const ISSUER_KEY_LEN: usize = 32;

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
    /// Cache root: clean absolute path on a filesystem with fs-verity and project quotas.
    pub directory: String,
    /// Maximum bytes the cache may hold, reservations included.
    pub limit: u64,
    /// Seconds an entry is kept after its last lease is released.
    pub grace: u64,
}

/// Per-domain host cache configuration with project quota ID
/// (`Terrane.Config.DomainCache`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainCache {
    /// Disclosure domain served by this cache directory.
    pub domain: Domain,
    /// Clean absolute path to this domain's cache root.
    pub directory: String,
    /// Non-zero filesystem project quota ID, unique across domains.
    pub project_id: u64,
    /// Maximum bytes this domain's cache may hold, reservations included.
    pub limit: u64,
    /// Seconds an entry is kept after its last lease is released.
    pub grace: u64,
}

/// Listening configuration for the `terraned` HTTP gateway
/// (`Terrane.Config.GatewayListen`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayListen {
    /// Listening socket address (for example `127.0.0.1:8443`).
    pub address: String,
    /// Clean absolute path to the TLS certificate file, paired with `tls_key`.
    pub tls_cert: Option<String>,
    /// Clean absolute path to the TLS private key file, paired with `tls_cert`.
    pub tls_key: Option<String>,
    /// Maximum accepted pack upload size in bytes (must be positive).
    pub max_pack: u64,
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
        matches!(self, Self::Reapi | Self::Oci | Self::Actions)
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
    /// Mount point (clean absolute path) for a mount, or listening address for a protocol.
    pub endpoint: String,
    /// Reader mode (`Pinned` or `Following`).
    pub reader: ReaderMode,
    /// Writer mode, or `None` for read-only exposures.
    pub writer: Option<WriterMode>,
    /// Clean absolute path to the token+holder-key bundle file.
    pub token_file: String,
    /// Optional retention age in seconds for cache surfaces (`Reapi`, `Oci`, `Actions`).
    pub retention: Option<u64>,
    /// Disclosure domain this exposure serves (default [`Domain::Public`]).
    pub domain: Domain,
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
            is_absolute_path(&self.endpoint)
        } else {
            !self.endpoint.is_empty()
        }
    }
}

/// Collector safety timing constants (`Terrane.Collect.Timing`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// Commit window in seconds.
    pub window: u64,
    /// Pack grace period in seconds.
    pub grace: u64,
    /// Tombstone wait / ref retirement retention delay in seconds.
    pub delay: u64,
    /// Maximum clock skew allowance in seconds.
    pub skew: u64,
    /// Maximum bucket listing lag in seconds.
    pub list_lag: u64,
}

impl Timing {
    /// Standard production constants (`6h` window, `24h` grace, `8h` delay,
    /// `300s` skew, `1h` listLag) (`Terrane.Collect.Timing.standard`).
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            window: 6 * 3600,
            grace: 24 * 3600,
            delay: 8 * 3600,
            skew: 300,
            list_lag: 3600,
        }
    }
}

impl Default for Timing {
    fn default() -> Self {
        Self::standard()
    }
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
    /// Collector safety timing constants (default [`Timing::standard`]).
    pub timing: Timing,
    /// Per-domain host caches with filesystem project quota IDs.
    pub caches: Vec<DomainCache>,
    /// Optional HTTP gateway listener configuration for `terraned`.
    pub gateway: Option<GatewayListen>,
    /// Optional clean absolute directory for host daemon Unix sockets.
    pub ipc_dir: Option<String>,
}

/// One configuration validation failure (`Terrane.Config.Problem`).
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
    /// A cache directory is not a clean absolute path.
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
    /// An image mount exposure is marked writable.
    WritableImage(String),
    /// A mount exposure is configured without any host cache.
    MountWithoutCache(String),
    /// An exposure's token file is not a clean absolute path.
    BadTokenFile(String),
    /// A non-cache surface has a retention age configured.
    RetentionNotCache(String),
    /// An exposure's retention age is zero.
    ZeroRetention(String),
    /// `staging_age` is zero.
    ZeroStagingAge,
    /// `window + skew + list_lag < delay` does not hold.
    DelayTooShort,
    /// `window + skew <= grace` does not hold.
    GraceTooShort,
    /// Gateway listening address is empty.
    BadGatewayAddress,
    /// Only one of `tls_cert` and `tls_key` was provided.
    UnpairedTls,
    /// A gateway TLS certificate or key path is not a clean absolute path.
    BadTlsPath(String),
    /// Gateway `max_pack` is zero.
    ZeroMaxPack,
    /// IPC socket directory is not a clean absolute path.
    BadIpcDir(String),
}

impl Problem {
    /// Returns the specification code and detail strings (`Terrane.Config.Problem.code`).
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
            Self::DelayTooShort => ("delayTooShort", Vec::new()),
            Self::GraceTooShort => ("graceTooShort", Vec::new()),
            Self::BadGatewayAddress => ("badGatewayAddress", Vec::new()),
            Self::UnpairedTls => ("unpairedTls", Vec::new()),
            Self::BadTlsPath(path) => ("badTlsPath", vec![path.clone()]),
            Self::ZeroMaxPack => ("zeroMaxPack", Vec::new()),
            Self::BadIpcDir(dir) => ("badIpcDir", vec![dir.clone()]),
        }
    }
}

/// Returns elements that occur again later in `items`, in order (`Terrane.Config.repeated`).
fn repeated(items: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for (idx, &item) in items.iter().enumerate() {
        if items[idx + 1..].contains(&item) {
            out.push(item.to_owned());
        }
    }
    out
}

/// Returns whether all elements in `items` are pairwise distinct.
fn all_distinct<T: Ord>(items: impl IntoIterator<Item = T>) -> bool {
    let mut seen = BTreeSet::new();
    for item in items {
        if !seen.insert(item) {
            return false;
        }
    }
    true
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

    if let Some((_last, init)) = tiers.split_last() {
        for tier in init {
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

/// Validates issuer public keys (`Terrane.Config.issuerProblems`).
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
        .any(|key| !key.is_empty() && key.len() != ISSUER_KEY_LEN)
    {
        out.push(Problem::BadIssuerLength);
    }
    if !all_distinct(issuers.iter()) {
        out.push(Problem::DuplicateIssuer);
    }

    out
}

/// Validates the optional single-domain host cache (`Terrane.Config.cacheProblems`).
#[must_use]
pub fn cache_problems(cache: Option<&CacheConfig>) -> Vec<Problem> {
    let Some(cache) = cache else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if !is_absolute_path(&cache.directory) {
        out.push(Problem::BadCacheDirectory(cache.directory.clone()));
    }
    if cache.limit == 0 {
        out.push(Problem::ZeroCacheLimit);
    }
    out
}

/// Validates per-domain host caches (`Terrane.Config.domainCachesProblems`).
#[must_use]
pub fn domain_caches_problems(caches: &[DomainCache]) -> Vec<Problem> {
    let mut out = Vec::new();

    for cache in caches {
        if !cache.domain.is_valid() {
            out.push(Problem::BadCacheDomain(cache.directory.clone()));
        }
    }
    for cache in caches {
        if !is_absolute_path(&cache.directory) {
            out.push(Problem::BadCacheDirectory(cache.directory.clone()));
        }
    }
    for cache in caches {
        if cache.project_id == 0 {
            out.push(Problem::ZeroProjectId(cache.directory.clone()));
        }
    }
    for cache in caches {
        if cache.limit == 0 {
            out.push(Problem::ZeroCacheLimit);
        }
    }
    if !all_distinct(caches.iter().map(|c| c.project_id)) {
        out.push(Problem::DuplicateProjectId);
    }
    if !all_distinct(caches.iter().map(|c| &c.domain)) {
        out.push(Problem::DuplicateCacheDomain);
    }

    let dirs: Vec<&str> = caches.iter().map(|c| c.directory.as_str()).collect();
    for dup in repeated(&dirs) {
        out.push(Problem::DuplicateCacheDirectory(dup));
    }

    out
}

/// Validates exposures (`Terrane.Config.exposureProblems`).
#[must_use]
pub fn exposure_problems(has_cache: bool, exposures: &[Exposure]) -> Vec<Problem> {
    let mut out = Vec::new();

    for exposure in exposures {
        if parse_view(&exposure.view).is_none() {
            out.push(Problem::BadView(exposure.endpoint.clone()));
        }
    }
    for exposure in exposures {
        if !exposure.endpoint_ok() {
            out.push(Problem::BadEndpoint(exposure.endpoint.clone()));
        }
    }

    let endpoints: Vec<&str> = exposures.iter().map(|e| e.endpoint.as_str()).collect();
    for dup in repeated(&endpoints) {
        out.push(Problem::DuplicateEndpoint(dup));
    }

    for exposure in exposures {
        if exposure.writer.is_some() && exposure.on_commit() {
            out.push(Problem::WritableCommit(exposure.endpoint.clone()));
        }
    }
    for exposure in exposures {
        if exposure.reader == ReaderMode::Following && exposure.on_commit() {
            out.push(Problem::FollowsCommit(exposure.endpoint.clone()));
        }
    }
    for exposure in exposures {
        if exposure.writer.is_some() && exposure.surface == SurfaceKind::Image {
            out.push(Problem::WritableImage(exposure.endpoint.clone()));
        }
    }
    for exposure in exposures {
        if exposure.surface.is_mounted() && !has_cache {
            out.push(Problem::MountWithoutCache(exposure.endpoint.clone()));
        }
    }
    for exposure in exposures {
        if !is_absolute_path(&exposure.token_file) {
            out.push(Problem::BadTokenFile(exposure.endpoint.clone()));
        }
    }
    for exposure in exposures {
        if !exposure.domain.is_valid() {
            out.push(Problem::BadExposureDomain(exposure.endpoint.clone()));
        }
    }

    out
}

/// Validates retention settings on exposures (`Terrane.Config.retentionProblems`).
#[must_use]
pub fn retention_problems(exposures: &[Exposure]) -> Vec<Problem> {
    let mut out = Vec::new();

    for exposure in exposures {
        if exposure.retention.is_some() && !exposure.surface.expires() {
            out.push(Problem::RetentionNotCache(exposure.endpoint.clone()));
        }
    }
    for exposure in exposures {
        if exposure.retention == Some(0) {
            out.push(Problem::ZeroRetention(exposure.endpoint.clone()));
        }
    }

    out
}

/// Validates collector timing inequalities (`Terrane.Config.timingProblems`).
#[must_use]
pub fn timing_problems(timing: &Timing) -> Vec<Problem> {
    let mut out = Vec::new();
    let window = u128::from(timing.window);
    let skew = u128::from(timing.skew);
    let list_lag = u128::from(timing.list_lag);
    let delay = u128::from(timing.delay);
    let grace = u128::from(timing.grace);

    if !(window + skew + list_lag < delay) {
        out.push(Problem::DelayTooShort);
    }
    if window + skew > grace {
        out.push(Problem::GraceTooShort);
    }

    out
}

/// Validates the optional gateway listener block (`Terrane.Config.gatewayProblems`).
#[must_use]
pub fn gateway_problems(gateway: Option<&GatewayListen>) -> Vec<Problem> {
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
    if let Some(cert) = &gw.tls_cert
        && !is_absolute_path(cert)
    {
        out.push(Problem::BadTlsPath(cert.clone()));
    }
    if let Some(key) = &gw.tls_key
        && !is_absolute_path(key)
    {
        out.push(Problem::BadTlsPath(key.clone()));
    }
    if gw.max_pack == 0 {
        out.push(Problem::ZeroMaxPack);
    }

    out
}

/// Validates the optional IPC socket directory (`Terrane.Config.ipcDirProblems`).
#[must_use]
pub fn ipc_dir_problems(ipc_dir: Option<&str>) -> Vec<Problem> {
    let Some(dir) = ipc_dir else {
        return Vec::new();
    };
    if is_absolute_path(dir) {
        Vec::new()
    } else {
        vec![Problem::BadIpcDir(dir.to_owned())]
    }
}

/// Computes every problem in `config`, in exact specification order
/// (`Terrane.Config.problems`).
#[must_use]
pub fn problems(config: &Config) -> Vec<Problem> {
    let has_cache = config.cache.is_some() || !config.caches.is_empty();
    let mut out = Vec::new();
    out.extend(tier_problems(&config.tiers));
    out.extend(issuer_problems(&config.issuers));
    out.extend(cache_problems(config.cache.as_ref()));
    out.extend(exposure_problems(has_cache, &config.exposures));
    out.extend(timing_problems(&config.timing));
    out.extend(retention_problems(&config.exposures));
    if config.staging_age == 0 {
        out.push(Problem::ZeroStagingAge);
    }
    out.extend(domain_caches_problems(&config.caches));
    out.extend(gateway_problems(config.gateway.as_ref()));
    out.extend(ipc_dir_problems(config.ipc_dir.as_deref()));
    out
}
