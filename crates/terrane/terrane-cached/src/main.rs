//! Command-line entrypoint for the `terrane-cached` host cache daemon.
//!
//! Supports two modes:
//!
//! - Root pre-start initialization (`--setup-root`): binds an ext4 project
//!   quota on `--root`, creates all 256 `chunks/` and `sealed/` fan-out
//!   buckets, and enforces `terrane-seal:terrane-cache` ownership with setgid
//!   `staging/` (`0o2700`) and `sealed/` (`0o2750`).
//! - Daemon mode: constructs a verified upstream fetcher backed by
//!   `FsStore` (`file://...`), `S3Store` (`s3://...` or `gs://...` via
//!   [`S3Config::for_gcs`]), or [`HttpGatewayClient`] (`https://...` /
//!   `http://...`) together with any configured local [`FsBlobTier`] caches,
//!   connects to `terrane-seal` with startup backoff, runs coordinated startup
//!   recovery, binds the reader Unix-domain socket (`0o660`), installs the
//!   default-deny `terrane_cached_profile` seccomp allowlist, and serves local
//!   reader IPC asynchronously until `SIGTERM` / `SIGINT`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::num::NonZeroUsize;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use aos_linux_seccomp::terrane_cached_profile;
use async_trait::async_trait;
use bytes::Bytes;
use clap::Parser;
use lru::LruCache;
use rustix::fs::{CWD, Mode, OFlags, openat};
use terrane_cached::{
    BoottimeClock, CacheDaemonError, CacheDirOwnership, DomainCacheSetupConfig, HostCacheConfig,
    HostCacheDaemon, HostClock, SealerClient, TieredUpstreamFetcher, UpstreamFetcher,
    serve_listener_for_uids_until, setup_domain_cache_root,
};
use terrane_cbor::decode as cbor_decode;
use terrane_config::daemon_rt::{init_tracing, sd_notify, shutdown_signal};
use terrane_core::base::{Digest, Kind};
use terrane_core::ident::{hex_decode, object_id, parse_digest};
use terrane_format::domain::Domain;
use terrane_host_model::system::DEFAULT_BLOCK_SIZE;
use terrane_store::ed25519_dalek::SigningKey;
use terrane_store::gcs::{GcsJsonConfig, GcsJsonStore};
use terrane_store::s3::S3Credentials;
use terrane_store::terrane_authz::{Token, decode_token_within_limits};
use terrane_store::terrane_pack::verify::decode_and_verify_body;
use terrane_store::terrane_pack::{
    HardenedZstdCodec, PackIndex, decode_index, extract_frame, max_decompressed, span,
};
use terrane_store::terrane_wire::ByteRange;
use terrane_store::url::{Host, Url};
use terrane_store::{
    FsStore, HttpGatewayClient, OpenMode, OsNonceSource, S3Config, S3Store, TypedStore,
    parse_gs_url,
};
use terrane_tiers::{BlobTier, FsBlobTier, PackHomeStore, TierError, TieredReader};
use tokio::net::UnixListener;
use tokio::sync::{Mutex as TokioMutex, RwLock, watch};

const READER_SOCKET_MODE: u32 = 0o660;

/// Maximum compression/framing overhead above `max_decompressed(kind)` permitted
/// for a pack index row before issuing a ranged `GET /packs/<id>` request
/// (matches `terrane-pack` zstd framing overhead).
const MAX_FRAME_OVERHEAD: u64 = 65_536;

/// Maximum number of `(Domain, Digest)` pack indexes cached in memory by
/// [`GatewayUpstreamFetcher`].
const MAX_GATEWAY_INDEX_CACHE_ENTRIES: usize = 1024;

/// Minimum interval between opportunistic periodic pack-discovery refreshes.
const PACK_DISCOVERY_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Parser)]
#[command(
    name = "terrane-cached",
    about = "Terrane host content cache daemon for verified chunks, leases, and sealed files"
)]
struct Cli {
    /// Domain host-cache root directory.
    #[arg(long)]
    root: PathBuf,

    /// Run privileged pre-start project-quota binding and directory layout setup, then exit.
    #[arg(long, default_value_t = false)]
    setup_root: bool,

    /// Nonzero ext4 project ID for --setup-root.
    #[arg(long)]
    project_id: Option<u32>,

    /// Hard inode limit (dqb_ihardlimit) for --setup-root.
    #[arg(long, default_value_t = 1_000_000)]
    max_inodes: u64,

    /// Optional UID of terrane-seal applied to staging/, sealed/, and pending/ during --setup-root.
    #[arg(long)]
    seal_uid: Option<u32>,

    /// Optional UID of terrane-cached applied to chunks/, quarantine/, and state/ during --setup-root.
    #[arg(long)]
    cache_uid: Option<u32>,

    /// Optional GID of terrane-cache applied to setgid staging/ (0o2700) and sealed/ (0o2750) during --setup-root.
    #[arg(long)]
    cache_gid: Option<u32>,

    /// Path to the terrane-seal Unix-domain socket (required in daemon mode).
    #[arg(long)]
    sealer_socket: Option<PathBuf>,

    /// Optional expected UID of terrane-seal verified via SO_PEERCRED.
    #[arg(long)]
    sealer_uid: Option<u32>,

    /// Maximum seconds to retry connecting to terrane-seal during startup.
    #[arg(long, default_value_t = 15)]
    sealer_connect_timeout_secs: u64,

    /// Path to bind the reader-facing Unix-domain socket (required in daemon mode).
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Optional allowed UIDs of local readers verified via SO_PEERCRED (repeatable).
    #[arg(long = "reader-uid")]
    reader_uids: Vec<u32>,

    /// Cache quota byte limit (must match project quota cacheLimit).
    #[arg(long)]
    limit_bytes: u64,

    /// Post-release lease grace period in seconds.
    #[arg(long, default_value_t = 30)]
    grace_secs: u64,

    /// Upstream object store URL (`file:///path/to/store`, `s3://bucket[/prefix]`, `gs://bucket[/prefix]`, or `https://...`/`http://...`).
    #[arg(long)]
    store: Option<String>,

    /// Disclosure domain (`public` or `private/<name>`).
    #[arg(long, default_value = "public")]
    domain: String,

    /// Optional local read-only cache tier directories consulted before --store (repeatable).
    #[arg(long = "tier")]
    tiers: Vec<PathBuf>,

    /// S3 region when --store uses `s3://` (falls back to `AWS_REGION`, `AWS_DEFAULT_REGION`, then `us-east-1`).
    #[arg(long)]
    s3_region: Option<String>,

    /// Optional custom S3 endpoint URL (falls back to `AWS_ENDPOINT_URL`; e.g. MinIO or Cloudflare R2).
    #[arg(long)]
    s3_endpoint: Option<String>,

    /// Force path-style S3 addressing (automatically enabled when an endpoint URL is configured).
    #[arg(long, default_value_t = false)]
    s3_path_style: bool,

    /// Allow plaintext `http://` gateway `--store` URLs targeting non-loopback hosts.
    #[arg(long, default_value_t = false)]
    allow_insecure_http: bool,

    /// Optional custom GCS XML API endpoint URL when --store uses `gs://` (falls back to `GCS_ENDPOINT_URL`).
    #[arg(long)]
    gcs_endpoint: Option<String>,

    /// Path to a Terrane token bundle (`[token_cbor, holder_privkey_32B]`) or raw CBOR token for gateway upstreams.
    #[arg(long)]
    token: Option<PathBuf>,

    /// Path to a 32-byte raw or 64-hex-char Ed25519 holder signing seed for gateway upstreams.
    #[arg(long)]
    key_file: Option<PathBuf>,

    /// Pack digest(s) to index and fetch from a gateway upstream (repeatable).
    #[arg(long = "pack-id")]
    pack_ids: Vec<String>,

    /// Directory containing pre-fetched `<pack_id>.idx` sibling pack indexes for gateway upstreams.
    #[arg(long)]
    pack_index_dir: Option<PathBuf>,

    /// Request full content-measuring audit on startup recovery.
    #[arg(long, default_value_t = false)]
    verify_full: bool,
}

/// Offline upstream fetcher used only when no `--store` is configured.
struct OfflineUpstream;

#[async_trait]
impl UpstreamFetcher for OfflineUpstream {
    async fn fetch_blob(
        &self,
        _kind: Kind,
        _id: &Digest,
    ) -> Result<Option<Bytes>, CacheDaemonError> {
        Ok(None)
    }
}

/// Verified [`UpstreamFetcher`] backed by a remote Terrane HTTP gateway
/// (`HttpGatewayClient`) and optional local [`BlobTier`] caches.
///
/// Queries local cache tiers first, checks resolvability via
/// `POST /v1/<domain>/has`, resolves pack locations from pre-loaded or lazily
/// fetched sibling indexes (`GET /v1/<domain>/packs/<id>.idx`), fetches exact
/// object frames via ranged `GET /v1/<domain>/packs/<id>`, and verifies every
/// decoded payload against `object_id(kind, bytes) == id`.
/// Bounded LRU cache mapping `(domain, pack_id)` to a parsed sibling index.
type PackIndexLru = LruCache<(Domain, Digest), Option<Arc<PackIndex>>>;

struct GatewayUpstreamFetcher {
    client: HttpGatewayClient,
    domain: Domain,
    caches: Vec<Arc<dyn BlobTier>>,
    pack_ids: RwLock<Vec<Digest>>,
    index_cache: TokioMutex<PackIndexLru>,
    last_discovery_secs: TokioMutex<BTreeMap<Domain, u64>>,
    clock: BoottimeClock,
    codec: HardenedZstdCodec,
}

impl GatewayUpstreamFetcher {
    fn new(
        client: HttpGatewayClient,
        domain: Domain,
        caches: Vec<Arc<dyn BlobTier>>,
        pack_ids: Vec<Digest>,
        preloaded_indexes: BTreeMap<Digest, PackIndex>,
    ) -> Self {
        Self::with_index_cache_cap(
            client,
            domain,
            caches,
            pack_ids,
            preloaded_indexes,
            MAX_GATEWAY_INDEX_CACHE_ENTRIES,
        )
    }

    fn with_index_cache_cap(
        client: HttpGatewayClient,
        domain: Domain,
        caches: Vec<Arc<dyn BlobTier>>,
        pack_ids: Vec<Digest>,
        preloaded_indexes: BTreeMap<Digest, PackIndex>,
        index_cache_cap: usize,
    ) -> Self {
        let cap = NonZeroUsize::new(index_cache_cap.max(1)).unwrap_or(NonZeroUsize::MIN);
        let mut cache = LruCache::new(cap);
        for (pack_id, index) in preloaded_indexes {
            cache.put((domain.clone(), pack_id), Some(Arc::new(index)));
        }
        Self {
            client,
            domain,
            caches,
            pack_ids: RwLock::new(pack_ids),
            index_cache: TokioMutex::new(cache),
            last_discovery_secs: TokioMutex::new(BTreeMap::new()),
            clock: BoottimeClock,
            codec: HardenedZstdCodec::default(),
        }
    }

    fn search_domains(&self) -> Vec<Domain> {
        if self.domain == Domain::Public {
            vec![Domain::Public]
        } else {
            vec![self.domain.clone(), Domain::Public]
        }
    }

    /// Queries `GET /v1/<domain>/packs` on the upstream gateway and merges any
    /// newly discovered pack digests into `self.pack_ids`.
    async fn refresh_pack_discovery(&self, domain: &Domain, force: bool) -> bool {
        let now_secs = self.clock.now_secs();
        {
            let last = self.last_discovery_secs.lock().await;
            if !force
                && let Some(&prev) = last.get(domain)
                && now_secs.saturating_sub(prev) < PACK_DISCOVERY_REFRESH_INTERVAL.as_secs()
            {
                return false;
            }
        }

        let discovered = match self.client.list_packs(domain).await {
            Ok((packs, _store_now)) => packs,
            Err(err) => {
                tracing::debug!(error = %err, "dynamic gateway pack discovery failed");
                return false;
            }
        };

        {
            let mut last = self.last_discovery_secs.lock().await;
            last.insert(domain.clone(), self.clock.now_secs());
        }

        if discovered.is_empty() {
            return false;
        }

        let mut ids = self.pack_ids.write().await;
        let existing: BTreeSet<Digest> = ids.iter().copied().collect();
        let mut added = false;
        for pack_id in discovered {
            if !existing.contains(&pack_id) {
                ids.push(pack_id);
                added = true;
            }
        }
        added
    }

    async fn get_or_fetch_index(
        &self,
        domain: &Domain,
        pack_id: Digest,
    ) -> Result<Option<Arc<PackIndex>>, CacheDaemonError> {
        let cache_key = (domain.clone(), pack_id);
        {
            let mut cache = self.index_cache.lock().await;
            if let Some(existing) = cache.get(&cache_key) {
                return Ok(existing.clone());
            }
        }

        let fetched = self
            .client
            .get_index(domain, pack_id)
            .await
            .map_err(TierError::from)?;
        let Some((index, _store_now)) = fetched else {
            self.index_cache.lock().await.put(cache_key, None);
            return Ok(None);
        };
        if index.pack != pack_id {
            tracing::warn!(
                %pack_id,
                index_pack = %index.pack,
                "gateway returned pack index with mismatched pack id; ignoring"
            );
            return Ok(None);
        }

        let shared = Arc::new(index);
        self.index_cache
            .lock()
            .await
            .put(cache_key, Some(Arc::clone(&shared)));
        Ok(Some(shared))
    }

    async fn fetch_from_pack_list(
        &self,
        search_domain: &Domain,
        pack_ids: &[Digest],
        kind: Kind,
        id: &Digest,
        max_stored: u64,
    ) -> Result<Option<Bytes>, CacheDaemonError> {
        for &pack_id in pack_ids {
            let Some(index) = self.get_or_fetch_index(search_domain, pack_id).await? else {
                continue;
            };
            let Some(row) = index.lookup(kind, id) else {
                continue;
            };
            if row.length > max_stored {
                tracing::warn!(
                    %pack_id,
                    %id,
                    row_length = row.length,
                    max_stored,
                    "pack index row length exceeds maximum permitted object size; skipping"
                );
                continue;
            }
            let Some(frame_len) = span(row.length) else {
                continue;
            };
            let range = ByteRange {
                offset: row.offset,
                length: frame_len,
            };
            let Some((frame_bytes, _store_now)) = self
                .client
                .get_pack(search_domain, pack_id, Some(range))
                .await
                .map_err(TierError::from)?
            else {
                continue;
            };
            let Some(body) = extract_frame(&frame_bytes) else {
                tracing::warn!(
                    %pack_id,
                    %id,
                    "gateway returned malformed pack frame for ranged GET; skipping"
                );
                continue;
            };
            if body.kind != kind || body.id != *id {
                tracing::warn!(
                    %pack_id,
                    %id,
                    "gateway returned mismatched pack frame identity; skipping"
                );
                continue;
            }
            match decode_and_verify_body(&body, &self.codec) {
                Ok(decoded) if object_id(kind, &decoded) == *id => {
                    return Ok(Some(Bytes::from(decoded)));
                }
                Ok(_) => {
                    tracing::warn!(
                        %pack_id,
                        %id,
                        "gateway payload failed object_id verification; skipping"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        %pack_id,
                        %id,
                        error = %err,
                        "gateway pack frame failed decode/verify; skipping"
                    );
                }
            }
        }
        Ok(None)
    }

    async fn fetch_from_gateway(
        &self,
        kind: Kind,
        id: &Digest,
    ) -> Result<Option<Bytes>, CacheDaemonError> {
        let max_stored = (max_decompressed(kind) as u64).saturating_add(MAX_FRAME_OVERHEAD);
        for search_domain in self.search_domains() {
            let (present, _store_now) = self
                .client
                .has(&search_domain, &[*id])
                .await
                .map_err(TierError::from)?;
            if present.first() != Some(&true) {
                continue;
            }

            let known_packs: Vec<Digest> = self.pack_ids.read().await.clone();
            if !known_packs.is_empty()
                && let Some(bytes) = self
                    .fetch_from_pack_list(&search_domain, &known_packs, kind, id, max_stored)
                    .await?
            {
                return Ok(Some(bytes));
            }

            // Object exists according to `has`, but was not in currently known
            // packs (or no static packs were configured): refresh pack list
            // dynamically from `GET /v1/<domain>/packs` and retry newly discovered packs.
            let known_set: BTreeSet<Digest> = known_packs.into_iter().collect();
            if self
                .refresh_pack_discovery(&search_domain, known_set.is_empty())
                .await
            {
                let updated: Vec<Digest> = self
                    .pack_ids
                    .read()
                    .await
                    .iter()
                    .copied()
                    .filter(|pid| !known_set.contains(pid))
                    .collect();
                if let Some(bytes) = self
                    .fetch_from_pack_list(&search_domain, &updated, kind, id, max_stored)
                    .await?
                {
                    return Ok(Some(bytes));
                }
            }
        }

        Ok(None)
    }
}

#[async_trait]
impl UpstreamFetcher for GatewayUpstreamFetcher {
    async fn fetch_blob(&self, kind: Kind, id: &Digest) -> Result<Option<Bytes>, CacheDaemonError> {
        let mut passed_writable: Vec<usize> = Vec::new();
        let mut found: Option<Bytes> = None;

        for (idx, tier) in self.caches.iter().enumerate() {
            if tier.readable() {
                match tier.get_blob(id).await {
                    Ok(Some(bytes)) if object_id(kind, &bytes) == *id => {
                        found = Some(bytes);
                        break;
                    }
                    Ok(Some(_)) => {
                        tracing::warn!(
                            tier_index = idx,
                            %id,
                            "local cache tier returned corrupted bytes; falling through to gateway"
                        );
                    }
                    Ok(None) => {}
                    Err(err) => {
                        tracing::warn!(
                            tier_index = idx,
                            %id,
                            error = %err,
                            "local cache tier read failed; falling through to gateway"
                        );
                    }
                }
            }
            if tier.writable() {
                passed_writable.push(idx);
            }
        }

        if found.is_none() {
            found = self.fetch_from_gateway(kind, id).await?;
        }

        if let Some(verified) = &found {
            for idx in passed_writable {
                let tier = &self.caches[idx];
                if tier.writable()
                    && let Err(err) = tier.put_blob(id, verified.clone()).await
                {
                    tracing::warn!(
                        tier_index = idx,
                        %id,
                        error = %err,
                        "best-effort local cache tier fill failed"
                    );
                }
            }
        }

        Ok(found)
    }
}

fn read_seed_file(path: &Path) -> Result<[u8; 32], String> {
    let raw = fs::read(path).map_err(|err| format!("read key file {}: {err}", path.display()))?;
    if raw.len() == 32 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw);
        return Ok(seed);
    }
    if let Ok(text) = std::str::from_utf8(&raw)
        && let Ok(decoded) = hex_decode(text.trim())
        && decoded.len() == 32
    {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&decoded);
        return Ok(seed);
    }
    Err(format!(
        "key file {} must contain 32 raw bytes or 64 lowercase hex characters",
        path.display()
    ))
}

fn load_gateway_credentials(
    token_path: Option<&Path>,
    key_path: Option<&Path>,
) -> Result<(Token, SigningKey), String> {
    let token_file =
        token_path.ok_or_else(|| "gateway --store URL requires --token <PATH>".to_owned())?;
    let raw = fs::read(token_file)
        .map_err(|err| format!("read token {}: {err}", token_file.display()))?;

    // Accept either a canonical CBOR token bundle `[token_cbor_bytes, holder_privkey_32B]`
    // or a standalone canonical CBOR token paired with `--key-file`.
    if let Ok(val) = cbor_decode(&raw)
        && let Some(arr) = val.as_array()
        && arr.len() == 2
        && let (Some(tok_bytes), Some(key_bytes)) = (arr[0].as_bytes(), arr[1].as_bytes())
    {
        let token = decode_token_within_limits(tok_bytes)
            .map_err(|err| format!("decode token in bundle {}: {err}", token_file.display()))?;
        let seed = match key_path {
            Some(explicit_key) => read_seed_file(explicit_key)?,
            None => <[u8; 32]>::try_from(key_bytes).map_err(|_| {
                format!(
                    "holder signing key in bundle {} must be 32 bytes",
                    token_file.display()
                )
            })?,
        };
        return Ok((token, SigningKey::from_bytes(&seed)));
    }

    let token = decode_token_within_limits(&raw)
        .map_err(|err| format!("decode token {}: {err}", token_file.display()))?;
    let key_file = key_path.ok_or_else(|| {
        format!(
            "raw token {} requires --key-file <PATH> (or pass a token bundle)",
            token_file.display()
        )
    })?;
    let seed = read_seed_file(key_file)?;
    Ok((token, SigningKey::from_bytes(&seed)))
}

fn parse_pack_digest(raw: &str) -> Result<Digest, String> {
    let trimmed = raw.trim();
    if let Ok(digest) = parse_digest(trimmed) {
        return Ok(digest);
    }
    if let Ok(bytes) = hex_decode(trimmed)
        && bytes.len() == 32
    {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        return Ok(Digest::new(arr));
    }
    Err(format!(
        "invalid pack digest `{raw}` (expected `blake3:<64-hex>` or 64 lowercase hex characters)"
    ))
}

fn load_pack_index_dir(dir: &Path) -> Result<(Vec<Digest>, BTreeMap<Digest, PackIndex>), String> {
    let mut entries: Vec<PathBuf> = Vec::new();
    let rd =
        fs::read_dir(dir).map_err(|err| format!("read pack index dir {}: {err}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|err| format!("read entry in {}: {err}", dir.display()))?;
        entries.push(entry.path());
    }
    entries.sort();

    let mut pack_ids = Vec::new();
    let mut indexes = BTreeMap::new();
    for path in entries {
        if path.extension().and_then(|ext| ext.to_str()) != Some("idx") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let pack_id = parse_pack_digest(stem)?;
        let raw =
            fs::read(&path).map_err(|err| format!("read pack index {}: {err}", path.display()))?;
        let index = decode_index(&raw)
            .map_err(|err| format!("decode pack index {}: {err}", path.display()))?;
        if index.pack != pack_id {
            return Err(format!(
                "pack index {} declares pack id {}, expected {}",
                path.display(),
                index.pack,
                pack_id
            ));
        }
        pack_ids.push(pack_id);
        indexes.insert(pack_id, index);
    }

    Ok((pack_ids, indexes))
}

fn parse_domain(raw: &str) -> Result<Domain, String> {
    let domain = if raw == "public" {
        Domain::Public
    } else if let Some(rest) = raw.strip_prefix("private/") {
        Domain::Private(rest.as_bytes().to_vec())
    } else {
        return Err(format!(
            "invalid --domain `{raw}` (expected `public` or `private/<name>`)"
        ));
    };
    if !domain.is_valid() {
        return Err(format!("invalid --domain `{raw}`"));
    }
    Ok(domain)
}

fn parse_s3_url(url: &str) -> Result<(String, String), String> {
    let rest = url
        .strip_prefix("s3://")
        .ok_or_else(|| format!("expected s3:// URL, got `{url}`"))?;
    let (bucket, prefix) = match rest.split_once('/') {
        Some((b, p)) => (b, p.trim_start_matches('/')),
        None => (rest, ""),
    };
    if bucket.is_empty() {
        return Err(format!("empty S3 bucket in `{url}`"));
    }
    Ok((bucket.to_owned(), prefix.to_owned()))
}

fn non_empty_trimmed(val: Option<String>) -> Option<String> {
    val.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

fn resolve_s3_config<F>(
    bucket: String,
    prefix: String,
    cli_region: Option<String>,
    cli_endpoint: Option<String>,
    cli_path_style: bool,
    env: F,
) -> S3Config
where
    F: Fn(&str) -> Option<String>,
{
    let region = non_empty_trimmed(cli_region)
        .or_else(|| non_empty_trimmed(env("AWS_REGION")))
        .or_else(|| non_empty_trimmed(env("AWS_DEFAULT_REGION")))
        .unwrap_or_else(|| "us-east-1".to_owned());
    let endpoint_url =
        non_empty_trimmed(cli_endpoint).or_else(|| non_empty_trimmed(env("AWS_ENDPOINT_URL")));
    let force_path_style = cli_path_style || endpoint_url.is_some();

    S3Config {
        bucket,
        prefix,
        region,
        endpoint_url,
        force_path_style,
        gcs_interop: false,
        credentials: None,
    }
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(domain)) => {
            domain.eq_ignore_ascii_case("localhost") || domain.eq_ignore_ascii_case("localhost.")
        }
        None => false,
    }
}

fn validate_gateway_store_url(store_url: &str, allow_insecure_http: bool) -> Result<Url, String> {
    let base_url =
        Url::parse(store_url).map_err(|err| format!("invalid gateway URL `{store_url}`: {err}"))?;
    if base_url.scheme() == "http" && !is_loopback_host(&base_url) && !allow_insecure_http {
        return Err(format!(
            "refusing plaintext http:// gateway URL `{store_url}` for non-loopback host (use https:// or pass --allow-insecure-http)"
        ));
    }
    Ok(base_url)
}

async fn build_upstream(cli: &Cli) -> Result<Arc<dyn UpstreamFetcher>, String> {
    let domain = parse_domain(&cli.domain)?;
    let mut cache_tiers: Vec<Arc<dyn BlobTier>> = Vec::with_capacity(cli.tiers.len());
    for tier_dir in &cli.tiers {
        let tier = FsBlobTier::open(tier_dir, true, false)
            .map_err(|err| format!("open local tier {}: {err}", tier_dir.display()))?;
        cache_tiers.push(Arc::new(tier));
    }

    let Some(store_url) = cli.store.as_deref() else {
        tracing::warn!("no --store configured; running terrane-cached with offline upstream");
        return Ok(Arc::new(OfflineUpstream));
    };

    if let Some(fs_path) = store_url.strip_prefix("file://") {
        // Open filesystem stores strictly read-only so systemd `ReadOnlyPaths`
        // enforcement on the store directory never encounters write errors.
        let fs_store = FsStore::open_read_only(Path::new(fs_path))
            .map_err(|err| format!("open FsStore read-only at `{fs_path}`: {err}"))?;
        let typed = Arc::new(TypedStore::from_parts(fs_store, OpenMode::ReadOnly));
        let home = Arc::new(PackHomeStore::new(
            typed,
            domain,
            Arc::new(OsNonceSource::new()),
        ));
        let reader = TieredReader::new(cache_tiers, home);
        return Ok(Arc::new(TieredUpstreamFetcher::new(reader)));
    }

    if store_url.starts_with("s3://") {
        let (bucket, prefix) = parse_s3_url(store_url)?;
        let s3_cfg = resolve_s3_config(
            bucket,
            prefix,
            cli.s3_region.clone(),
            cli.s3_endpoint.clone(),
            cli.s3_path_style,
            |key| std::env::var(key).ok(),
        );
        let s3_store = S3Store::from_config(s3_cfg).await;
        let typed = Arc::new(TypedStore::from_parts(s3_store, OpenMode::ReadOnly));
        let home = Arc::new(PackHomeStore::new(
            typed,
            domain,
            Arc::new(OsNonceSource::new()),
        ));
        let reader = TieredReader::new(cache_tiers, home);
        return Ok(Arc::new(TieredUpstreamFetcher::new(reader)));
    }

    if store_url.starts_with("gs://") {
        let (bucket, prefix) =
            parse_gs_url(store_url).ok_or_else(|| format!("invalid gs:// URL `{store_url}`"))?;
        let endpoint_url = cli
            .gcs_endpoint
            .clone()
            .or_else(|| std::env::var("GCS_JSON_ENDPOINT").ok())
            .or_else(|| std::env::var("GCS_ENDPOINT_URL").ok())
            .filter(|val| !val.trim().is_empty());

        let hmac_creds = match (
            non_empty_trimmed(std::env::var("GCS_ACCESS_KEY_ID").ok()),
            non_empty_trimmed(std::env::var("GCS_SECRET_ACCESS_KEY").ok()),
        ) {
            (Some(access_key_id), Some(secret_access_key)) => Some(S3Credentials {
                access_key_id,
                secret_access_key,
                session_token: non_empty_trimmed(std::env::var("GCS_SESSION_TOKEN").ok()),
            }),
            _ => None,
        };

        if let Some(creds) = hmac_creds {
            let mut gcs_cfg = S3Config::for_gcs(bucket, prefix, endpoint_url, None)
                .map_err(|err| err.to_string())?;
            gcs_cfg.credentials = Some(creds);
            let gcs_store = S3Store::from_config(gcs_cfg).await;
            let typed = Arc::new(TypedStore::from_parts(gcs_store, OpenMode::ReadOnly));
            let home = Arc::new(PackHomeStore::new(
                typed,
                domain,
                Arc::new(OsNonceSource::new()),
            ));
            let reader = TieredReader::new(cache_tiers, home);
            return Ok(Arc::new(TieredUpstreamFetcher::new(reader)));
        }

        let mut gcs_cfg = GcsJsonConfig::new(bucket, prefix);
        if let Some(ep) = endpoint_url {
            gcs_cfg = gcs_cfg.with_endpoint(ep);
        }
        let gcs_store = GcsJsonStore::with_default_auth(gcs_cfg)
            .map_err(|err| format!("configure GCS JSON API store `{store_url}`: {err}"))?;
        let typed = Arc::new(TypedStore::from_parts(gcs_store, OpenMode::ReadOnly));
        let home = Arc::new(PackHomeStore::new(
            typed,
            domain,
            Arc::new(OsNonceSource::new()),
        ));
        let reader = TieredReader::new(cache_tiers, home);
        return Ok(Arc::new(TieredUpstreamFetcher::new(reader)));
    }

    if store_url.starts_with("https://") || store_url.starts_with("http://") {
        let base_url = validate_gateway_store_url(store_url, cli.allow_insecure_http)?;
        let (token, holder_key) =
            load_gateway_credentials(cli.token.as_deref(), cli.key_file.as_deref())?;
        let client = HttpGatewayClient::new(base_url, token, holder_key)
            .map_err(|err| format!("build gateway HTTP client: {err}"))?;

        let mut seen = BTreeSet::new();
        let mut pack_ids = Vec::new();
        let mut preloaded = BTreeMap::new();

        for raw_id in &cli.pack_ids {
            let digest = parse_pack_digest(raw_id)?;
            if seen.insert(digest) {
                pack_ids.push(digest);
            }
        }
        if let Some(index_dir) = cli.pack_index_dir.as_deref() {
            let (dir_ids, dir_indexes) = load_pack_index_dir(index_dir)?;
            for digest in dir_ids {
                if seen.insert(digest) {
                    pack_ids.push(digest);
                }
            }
            preloaded.extend(dir_indexes);
        }

        return Ok(Arc::new(GatewayUpstreamFetcher::new(
            client,
            domain,
            cache_tiers,
            pack_ids,
            preloaded,
        )));
    }

    Err(format!(
        "unsupported --store URL `{store_url}` (expected `file:///path`, `s3://bucket[/prefix]`, `gs://bucket[/prefix]`, or `https://...`/`http://...`)"
    ))
}

fn remove_stale_socket_if_socket(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(format!(
                    "refusing to remove non-socket path {}",
                    path.display()
                ));
            }
            fs::remove_file(path)
                .map_err(|err| format!("remove stale socket {}: {err}", path.display()))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("lstat socket path {}: {err}", path.display())),
    }
}

fn run_setup_root(cli: &Cli) -> Result<(), String> {
    let project_id = cli
        .project_id
        .ok_or_else(|| "--project-id is required when --setup-root is set".to_owned())?;
    let ownership = match (cli.seal_uid, cli.cache_uid, cli.cache_gid) {
        (Some(seal_uid), Some(cache_uid), Some(cache_gid)) => Some(CacheDirOwnership {
            seal_uid,
            cache_uid,
            cache_gid,
        }),
        (None, None, None) => None,
        _ => {
            return Err(
                "--seal-uid, --cache-uid, and --cache-gid must either all be specified or all omitted"
                    .to_owned(),
            );
        }
    };

    fs::create_dir_all(&cli.root)
        .map_err(|err| format!("create root {}: {err}", cli.root.display()))?;
    let fs_fd: OwnedFd = openat(
        CWD,
        &cli.root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| {
        format!(
            "open root {} for project quota: {errno}",
            cli.root.display()
        )
    })?;

    let cfg = DomainCacheSetupConfig {
        root: cli.root.clone(),
        project_id,
        size_bytes: cli.limit_bytes,
        max_inodes: cli.max_inodes,
        block_size: DEFAULT_BLOCK_SIZE,
        ownership,
    };
    let _binding = setup_domain_cache_root(fs_fd, &cfg)
        .map_err(|err| format!("setup_domain_cache_root failed: {err}"))?;
    tracing::info!(
        root = %cli.root.display(),
        project_id,
        aligned_limit = cfg.aligned_cache_limit(),
        "terrane-cached root setup complete"
    );
    Ok(())
}

async fn execute(cli: Cli) -> Result<(), String> {
    if cli.setup_root {
        return run_setup_root(&cli);
    }

    let sealer_socket = cli
        .sealer_socket
        .as_ref()
        .ok_or_else(|| "--sealer-socket is required in daemon mode".to_owned())?;
    let reader_socket = cli
        .socket
        .as_ref()
        .ok_or_else(|| "--socket is required in daemon mode".to_owned())?;
    if cli.reader_uids.is_empty() {
        return Err("at least one --reader-uid is required in daemon mode".to_owned());
    }

    let upstream = build_upstream(&cli).await?;
    let sealer = SealerClient::connect_with_retry(
        sealer_socket,
        cli.sealer_uid,
        Duration::from_secs(cli.sealer_connect_timeout_secs),
    )
    .await
    .map_err(|err| format!("connect to terrane-seal: {err}"))?;

    let config = HostCacheConfig::new(cli.root, cli.limit_bytes, cli.grace_secs);
    let daemon = Arc::new(
        HostCacheDaemon::open(
            config,
            sealer,
            upstream,
            Arc::new(BoottimeClock::new()) as Arc<dyn HostClock>,
        )
        .map_err(|err| format!("open host cache daemon: {err}"))?,
    );

    daemon
        .startup_recover(cli.verify_full)
        .await
        .map_err(|err| format!("startup recovery failed: {err}"))?;

    remove_stale_socket_if_socket(reader_socket)?;
    let listener = UnixListener::bind(reader_socket)
        .map_err(|err| format!("bind reader socket {}: {err}", reader_socket.display()))?;
    fs::set_permissions(
        reader_socket,
        fs::Permissions::from_mode(READER_SOCKET_MODE),
    )
    .map_err(|err| {
        format!(
            "chmod reader socket {} to 0o660: {err}",
            reader_socket.display()
        )
    })?;

    // Install default-deny seccomp allowlist (TSYNC across all Tokio worker
    // threads) BEFORE accepting any reader IPC.
    let filter = terrane_cached_profile()
        .compile()
        .map_err(|err| format!("compile terrane-cached seccomp profile: {err}"))?;
    filter
        .install()
        .map_err(|err| format!("install terrane-cached seccomp profile: {err}"))?;

    let _ = sd_notify("READY=1");
    tracing::info!(
        socket = %reader_socket.display(),
        "terrane-cached listening"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_task = tokio::spawn(async move {
        shutdown_signal().await;
        tracing::info!("terrane-cached received shutdown signal; draining active connections");
        let _ = sd_notify("STOPPING=1");
        let _ = shutdown_tx.send(true);
    });

    let res = serve_listener_for_uids_until(listener, cli.reader_uids, daemon, shutdown_rx)
        .await
        .map_err(|err| format!("reader accept loop failed: {err}"));
    signal_task.abort();

    if let Err(err) = remove_stale_socket_if_socket(reader_socket) {
        tracing::warn!(
            socket = %reader_socket.display(),
            error = %err,
            "failed to remove reader socket on shutdown"
        );
    }
    res
}

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing(tracing::Level::INFO);
    let cli = Cli::parse();
    match execute(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("terrane-cached: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use tempfile::TempDir;
    use terrane_cbor::{CborValue, encode as cbor_encode};
    use terrane_core::ident::hex_encode;
    use terrane_store::reqwest::Client as ReqwestClient;
    use terrane_store::terrane_authz::{
        Grant, Pattern, RootBlock, Verb, encode_token, issue_token_ed25519,
    };
    use terrane_store::terrane_pack::{PackBody, PackBuilder, PackCodec, encode_index, index_of};
    use terrane_store::terrane_wire::{
        Method as WireMethod, Route, decode_has_request, encode_has_response,
    };
    use terrane_store::{CounterNonceSource, ManualClock, format_http_date};
    use terrane_tiers::MemoryBlobTier;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    fn make_test_token(holder_seed: [u8; 32]) -> (Token, SigningKey) {
        let issuer = SigningKey::from_bytes(&[0x11; 32]);
        let holder = SigningKey::from_bytes(&holder_seed);
        let Some(pattern) = Pattern::parse(b"**") else {
            panic!("wildcard pattern should parse");
        };
        let root = RootBlock {
            subject: b"terrane-cached-test".to_vec(),
            grants: vec![Grant {
                domain: Domain::Public,
                pattern,
                verbs: vec![Verb::Read],
            }],
            expiry: 2_000_000_000,
            holder: holder.verifying_key().to_bytes().to_vec(),
            claims: Vec::new(),
        };
        let Ok(token) = issue_token_ed25519(&issuer, root) else {
            panic!("issue_token_ed25519 should succeed");
        };
        (token, holder)
    }

    fn build_single_object_pack(kind: Kind, payload: &[u8]) -> (Digest, Digest, Vec<u8>, Vec<u8>) {
        let obj_id = object_id(kind, payload);
        let mut builder = PackBuilder::new();
        let Ok(()) = builder.add(PackBody {
            kind,
            id: obj_id,
            codec: PackCodec::Raw,
            stored: payload.to_vec(),
        }) else {
            panic!("PackBuilder::add should succeed");
        };
        let Ok(pack_bytes) = builder.close() else {
            panic!("PackBuilder::close should succeed");
        };
        let pack_id = object_id(Kind::Pack, &pack_bytes);
        let Ok(index) = index_of(&pack_bytes) else {
            panic!("index_of should succeed");
        };
        let Ok(index_bytes) = encode_index(&index) else {
            panic!("encode_index should succeed");
        };
        (obj_id, pack_id, pack_bytes, index_bytes)
    }

    struct MockGatewayState {
        known_objects: BTreeSet<Digest>,
        packs: BTreeMap<Digest, Vec<u8>>,
        indexes: BTreeMap<Digest, Vec<u8>>,
        corrupt_pack: AtomicBool,
        has_calls: AtomicUsize,
        idx_calls: AtomicUsize,
        pack_calls: AtomicUsize,
    }

    async fn read_http_req(
        stream: &mut TcpStream,
        leftover: &mut Vec<u8>,
    ) -> Result<Option<(String, String, BTreeMap<String, String>, Vec<u8>)>, ()> {
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            if let Some(pos) = leftover.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            let n = stream.read(&mut chunk).await.map_err(|_| ())?;
            if n == 0 {
                if leftover.is_empty() {
                    return Ok(None);
                }
                return Err(());
            }
            leftover.extend_from_slice(&chunk[..n]);
        };

        let head = String::from_utf8_lossy(&leftover[..header_end]).to_string();
        leftover.drain(..header_end + 4);

        let mut lines = head.split("\r\n");
        let first = lines.next().ok_or(())?;
        let mut parts = first.split_whitespace();
        let method = parts.next().ok_or(())?.to_owned();
        let target = parts.next().ok_or(())?.to_owned();

        let mut headers = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let content_len = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        while leftover.len() < content_len {
            let n = stream.read(&mut chunk).await.map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
            leftover.extend_from_slice(&chunk[..n]);
        }
        let body = leftover.drain(..content_len).collect();
        Ok(Some((method, target, headers, body)))
    }

    async fn write_http_resp(
        stream: &mut TcpStream,
        status: u16,
        reason: &str,
        body: &[u8],
    ) -> Result<(), ()> {
        let date = format_http_date(1_750_000_000);
        let head = format!(
            "HTTP/1.1 {status} {reason}\r\nDate: {date}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).await.map_err(|_| ())?;
        if !body.is_empty() {
            stream.write_all(body).await.map_err(|_| ())?;
        }
        stream.flush().await.map_err(|_| ())
    }

    async fn spawn_mock_gateway(
        state: Arc<MockGatewayState>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind mock gateway listener");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("mock gateway local_addr");
        };
        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let mut leftover = Vec::new();
                    while let Ok(Some((method, target, headers, body))) =
                        read_http_req(&mut stream, &mut leftover).await
                    {
                        // Every authenticated gateway route must carry Authorization and Terrane-Proof.
                        if !headers.contains_key("authorization")
                            || !headers.contains_key("terrane-proof")
                        {
                            let _ = write_http_resp(&mut stream, 401, "Unauthorized", b"").await;
                            continue;
                        }

                        let wire_method = match method.as_str() {
                            "GET" => Some(WireMethod::Get),
                            "POST" => Some(WireMethod::Post),
                            "PUT" => Some(WireMethod::Put),
                            _ => None,
                        };
                        let parsed_route =
                            wire_method.and_then(|m| Route::parse_target(m, target.as_bytes()));

                        match parsed_route {
                            Some(Route::Has(Domain::Public)) => {
                                st.has_calls.fetch_add(1, Ordering::SeqCst);
                                let Ok(ids) = decode_has_request(&body) else {
                                    let _ =
                                        write_http_resp(&mut stream, 400, "Bad Request", b"").await;
                                    continue;
                                };
                                let bits: Vec<bool> = ids
                                    .iter()
                                    .map(|raw| {
                                        <[u8; 32]>::try_from(raw.as_slice())
                                            .ok()
                                            .map(Digest::new)
                                            .is_some_and(|d| st.known_objects.contains(&d))
                                    })
                                    .collect();
                                let Ok(encoded) = encode_has_response(&bits) else {
                                    let _ =
                                        write_http_resp(&mut stream, 500, "Internal", b"").await;
                                    continue;
                                };
                                let _ = write_http_resp(&mut stream, 200, "OK", &encoded).await;
                            }
                            Some(Route::Index(Domain::Public, digest)) => {
                                st.idx_calls.fetch_add(1, Ordering::SeqCst);
                                if let Some(idx_bytes) = st.indexes.get(&digest) {
                                    let _ =
                                        write_http_resp(&mut stream, 200, "OK", idx_bytes).await;
                                } else {
                                    let _ =
                                        write_http_resp(&mut stream, 404, "Not Found", b"").await;
                                }
                            }
                            Some(Route::PackGet(Domain::Public, digest)) => {
                                st.pack_calls.fetch_add(1, Ordering::SeqCst);
                                if let Some(pack_bytes) = st.packs.get(&digest) {
                                    let slice = if let Some(range_hdr) = headers.get("range")
                                        && let Some(spec) = range_hdr.strip_prefix("bytes=")
                                        && let Some((start_s, end_s)) = spec.split_once('-')
                                        && let (Ok(start), Ok(end)) =
                                            (start_s.parse::<usize>(), end_s.parse::<usize>())
                                        && start <= end
                                        && end < pack_bytes.len()
                                    {
                                        let mut data = pack_bytes[start..=end].to_vec();
                                        if st.corrupt_pack.load(Ordering::SeqCst)
                                            && let Some(last) = data.last_mut()
                                        {
                                            *last ^= 0xFF;
                                        }
                                        data
                                    } else {
                                        let _ = write_http_resp(
                                            &mut stream,
                                            416,
                                            "Range Not Satisfiable",
                                            b"",
                                        )
                                        .await;
                                        continue;
                                    };
                                    let _ = write_http_resp(
                                        &mut stream,
                                        206,
                                        "Partial Content",
                                        &slice,
                                    )
                                    .await;
                                } else {
                                    let _ =
                                        write_http_resp(&mut stream, 404, "Not Found", b"").await;
                                }
                            }
                            _ => {
                                let _ = write_http_resp(&mut stream, 404, "Not Found", b"").await;
                            }
                        }
                    }
                });
            }
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn gs_url_parsing_and_cli_options() {
        assert_eq!(
            parse_gs_url("gs://terrane-gcs-prod/cluster-1/"),
            Some(("terrane-gcs-prod".to_owned(), "cluster-1".to_owned()))
        );
        assert_eq!(parse_gs_url("gs://"), None);
        assert_eq!(parse_gs_url("https://gateway.example.com"), None);

        let Ok(gs_cli) = Cli::try_parse_from([
            "terrane-cached",
            "--root",
            "/var/cache/terrane",
            "--limit-bytes",
            "1048576",
            "--store",
            "gs://my-bucket/prefix",
            "--gcs-endpoint",
            "http://127.0.0.1:4443",
        ]) else {
            panic!("gs:// CLI flags should parse");
        };
        assert_eq!(gs_cli.store.as_deref(), Some("gs://my-bucket/prefix"));
        assert_eq!(
            gs_cli.gcs_endpoint.as_deref(),
            Some("http://127.0.0.1:4443")
        );

        let Ok(gw_cli) = Cli::try_parse_from([
            "terrane-cached",
            "--root",
            "/var/cache/terrane",
            "--limit-bytes",
            "1048576",
            "--store",
            "https://gateway.example.com",
            "--token",
            "/etc/terrane/client.token",
            "--key-file",
            "/etc/terrane/holder.key",
            "--pack-id",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--pack-index-dir",
            "/var/cache/terrane/indexes",
        ]) else {
            panic!("https:// gateway CLI flags should parse");
        };
        assert_eq!(gw_cli.store.as_deref(), Some("https://gateway.example.com"));
        assert_eq!(gw_cli.pack_ids.len(), 1);
        assert_eq!(
            gw_cli.pack_index_dir.as_deref(),
            Some(Path::new("/var/cache/terrane/indexes"))
        );
    }

    #[test]
    fn load_gateway_credentials_accepts_bundle_and_raw_token_with_key_file() {
        let Ok(tmp) = TempDir::new() else {
            panic!("create tempdir");
        };
        let seed = [0x33; 32];
        let (token, _) = make_test_token(seed);
        let Ok(tok_bytes) = encode_token(&token) else {
            panic!("encode_token");
        };

        // 1. Canonical CBOR token bundle `[token_bytes, seed_32B]`.
        let bundle_val = CborValue::Array(vec![
            CborValue::Bytes(tok_bytes.clone()),
            CborValue::Bytes(seed.to_vec()),
        ]);
        let Ok(bundle_bytes) = cbor_encode(&bundle_val) else {
            panic!("encode bundle");
        };
        let bundle_path = tmp.path().join("client.bundle");
        assert!(fs::write(&bundle_path, &bundle_bytes).is_ok());

        let Ok((loaded_tok, loaded_key)) = load_gateway_credentials(Some(&bundle_path), None)
        else {
            panic!("load token bundle should succeed");
        };
        assert_eq!(loaded_tok, token);
        assert_eq!(loaded_key.to_bytes(), seed);

        // 2. Raw CBOR token + 64-char hex `--key-file`.
        let raw_tok_path = tmp.path().join("client.tok");
        let hex_key_path = tmp.path().join("holder.hex");
        assert!(fs::write(&raw_tok_path, &tok_bytes).is_ok());
        assert!(fs::write(&hex_key_path, format!("{}\n", hex_encode(&seed))).is_ok());

        let Ok((raw_tok, raw_key)) =
            load_gateway_credentials(Some(&raw_tok_path), Some(&hex_key_path))
        else {
            panic!("load raw token + hex key file should succeed");
        };
        assert_eq!(raw_tok, token);
        assert_eq!(raw_key.to_bytes(), seed);
    }

    #[tokio::test]
    async fn gateway_upstream_fetcher_fetches_verified_chunk_and_manifest() {
        let chunk_payload = b"hello verified terrane chunk from gateway";
        let manifest_payload = b"manifest-cbor-body-payload-v1";
        let (chunk_id, data_pack_id, data_pack_bytes, data_idx_bytes) =
            build_single_object_pack(Kind::Chunk, chunk_payload);
        let (manifest_id, meta_pack_id, meta_pack_bytes, meta_idx_bytes) =
            build_single_object_pack(Kind::Manifest, manifest_payload);

        let mut known_objects = BTreeSet::new();
        known_objects.insert(chunk_id);
        known_objects.insert(manifest_id);

        let mut packs = BTreeMap::new();
        packs.insert(data_pack_id, data_pack_bytes);
        packs.insert(meta_pack_id, meta_pack_bytes);

        let mut indexes = BTreeMap::new();
        indexes.insert(data_pack_id, data_idx_bytes);
        indexes.insert(meta_pack_id, meta_idx_bytes.clone());

        let state = Arc::new(MockGatewayState {
            known_objects,
            packs,
            indexes,
            corrupt_pack: AtomicBool::new(false),
            has_calls: AtomicUsize::new(0),
            idx_calls: AtomicUsize::new(0),
            pack_calls: AtomicUsize::new(0),
        });
        let (base_str, handle) = spawn_mock_gateway(Arc::clone(&state)).await;

        // Pre-load the metadata pack index via `--pack-index-dir`; let the data pack
        // index be lazily fetched over HTTP via `GET /v1/public/packs/<id>.idx`.
        let Ok(tmp) = TempDir::new() else {
            panic!("create tempdir");
        };
        let meta_idx_path = tmp
            .path()
            .join(format!("{}.idx", hex_encode(meta_pack_id.as_bytes())));
        assert!(fs::write(&meta_idx_path, &meta_idx_bytes).is_ok());
        let Ok((dir_pack_ids, preloaded)) = load_pack_index_dir(tmp.path()) else {
            panic!("load_pack_index_dir should succeed");
        };
        assert_eq!(dir_pack_ids, vec![meta_pack_id]);

        let (token, holder_key) = make_test_token([0x22; 32]);
        let Ok(base_url) = Url::parse(&base_str) else {
            panic!("parse mock gateway base URL");
        };
        let Ok(client) = HttpGatewayClient::with_client_builder(
            ReqwestClient::builder().no_proxy(),
            base_url,
            token,
            holder_key,
            Arc::new(ManualClock::new(1_000, 1_750_000_000)),
            Arc::new(CounterNonceSource::new([0x01; 8], 1)),
            0,
        ) else {
            panic!("construct HttpGatewayClient");
        };

        let local_tier = Arc::new(MemoryBlobTier::new(true, true));
        let fetcher = GatewayUpstreamFetcher::new(
            client,
            Domain::Public,
            vec![Arc::clone(&local_tier) as Arc<dyn BlobTier>],
            vec![data_pack_id, meta_pack_id],
            preloaded,
        );

        // 1. Fetch verified chunk over HTTP (lazily fetches data pack `.idx` + ranged pack GET).
        let fetched_chunk = match fetcher.fetch_blob(Kind::Chunk, &chunk_id).await {
            Ok(Some(bytes)) => bytes,
            other => panic!("expected verified chunk from gateway, got: {other:?}"),
        };
        assert_eq!(fetched_chunk.as_ref(), chunk_payload);
        assert_eq!(state.idx_calls.load(Ordering::SeqCst), 1);
        assert_eq!(state.pack_calls.load(Ordering::SeqCst), 1);
        // Verify best-effort local tier fill occurred.
        assert_eq!(
            local_tier.inspect(&chunk_id).as_deref(),
            Some(chunk_payload.as_slice())
        );

        // 2. Second fetch of the chunk hits local tier without additional gateway calls.
        let has_before = state.has_calls.load(Ordering::SeqCst);
        let Ok(Some(cached_chunk)) = fetcher.fetch_blob(Kind::Chunk, &chunk_id).await else {
            panic!("expected cached chunk hit");
        };
        assert_eq!(cached_chunk.as_ref(), chunk_payload);
        assert_eq!(state.has_calls.load(Ordering::SeqCst), has_before);

        // 3. Fetch verified manifest using pre-loaded `.idx` (no extra `.idx` HTTP GET).
        let Ok(Some(fetched_manifest)) = fetcher.fetch_blob(Kind::Manifest, &manifest_id).await
        else {
            panic!("expected verified manifest from gateway");
        };
        assert_eq!(fetched_manifest.as_ref(), manifest_payload);
        assert_eq!(state.idx_calls.load(Ordering::SeqCst), 1);
        assert_eq!(state.pack_calls.load(Ordering::SeqCst), 2);

        // 4. Absent digest short-circuits on `POST /v1/public/has` without hitting pack GET.
        let missing = Digest::new([0xAA; 32]);
        let pack_calls_before = state.pack_calls.load(Ordering::SeqCst);
        let Ok(None) = fetcher.fetch_blob(Kind::Chunk, &missing).await else {
            panic!("expected None for missing object");
        };
        assert_eq!(state.pack_calls.load(Ordering::SeqCst), pack_calls_before);

        // 5. Corrupted payload from gateway is rejected fail-closed (never returned).
        state.corrupt_pack.store(true, Ordering::SeqCst);
        let uncached_tier = Arc::new(MemoryBlobTier::new(true, false));
        let (token2, holder_key2) = make_test_token([0x22; 32]);
        let Ok(base_url2) = Url::parse(&base_str) else {
            panic!("parse mock gateway base URL");
        };
        let Ok(client2) = HttpGatewayClient::with_client_builder(
            ReqwestClient::builder().no_proxy(),
            base_url2,
            token2,
            holder_key2,
            Arc::new(ManualClock::new(1_000, 1_750_000_000)),
            Arc::new(CounterNonceSource::new([0x02; 8], 100)),
            0,
        ) else {
            panic!("construct HttpGatewayClient");
        };
        let corrupt_fetcher = GatewayUpstreamFetcher::new(
            client2,
            Domain::Public,
            vec![uncached_tier as Arc<dyn BlobTier>],
            vec![data_pack_id],
            BTreeMap::new(),
        );
        let Ok(None) = corrupt_fetcher.fetch_blob(Kind::Chunk, &chunk_id).await else {
            panic!("corrupted gateway payload must be rejected fail-closed");
        };

        // 6. Missing pack index (404) is negative-cached per (Domain, Digest) so
        //    subsequent fetches do not re-request the missing `.idx`.
        let missing_pack_id = Digest::new([0xEE; 32]);
        let (token3, holder_key3) = make_test_token([0x22; 32]);
        let Ok(base_url3) = Url::parse(&base_str) else {
            panic!("parse mock gateway base URL");
        };
        let Ok(client3) = HttpGatewayClient::with_client_builder(
            ReqwestClient::builder().no_proxy(),
            base_url3,
            token3,
            holder_key3,
            Arc::new(ManualClock::new(1_000, 1_750_000_000)),
            Arc::new(CounterNonceSource::new([0x03; 8], 200)),
            0,
        ) else {
            panic!("construct HttpGatewayClient");
        };
        let neg_fetcher = GatewayUpstreamFetcher::new(
            client3,
            Domain::Public,
            Vec::new(),
            vec![missing_pack_id],
            BTreeMap::new(),
        );
        let idx_before = state.idx_calls.load(Ordering::SeqCst);
        assert!(matches!(
            neg_fetcher.fetch_blob(Kind::Chunk, &chunk_id).await,
            Ok(None)
        ));
        assert_eq!(state.idx_calls.load(Ordering::SeqCst), idx_before + 1);
        assert!(matches!(
            neg_fetcher.fetch_blob(Kind::Chunk, &chunk_id).await,
            Ok(None)
        ));
        assert_eq!(
            state.idx_calls.load(Ordering::SeqCst),
            idx_before + 1,
            "404 pack index lookup must be negative-cached per (Domain, Digest)"
        );

        handle.abort();
    }

    #[test]
    fn resolve_s3_config_and_gateway_http_policy() {
        let cfg = resolve_s3_config(
            "cache-bucket".to_owned(),
            "prod".to_owned(),
            None,
            None,
            false,
            |key| match key {
                "AWS_REGION" => Some("eu-west-1".to_owned()),
                "AWS_ENDPOINT_URL" => Some("http://127.0.0.1:9000".to_owned()),
                _ => None,
            },
        );
        assert_eq!(cfg.region, "eu-west-1");
        assert_eq!(cfg.endpoint_url.as_deref(), Some("http://127.0.0.1:9000"));
        assert!(cfg.force_path_style);
        assert!(!cfg.gcs_interop);

        let fallback = resolve_s3_config(
            "cache-bucket".to_owned(),
            String::new(),
            Some("  ".to_owned()),
            Some(String::new()),
            false,
            |key| match key {
                "AWS_DEFAULT_REGION" => Some("us-west-2".to_owned()),
                _ => None,
            },
        );
        assert_eq!(fallback.region, "us-west-2");
        assert!(fallback.endpoint_url.is_none());
        assert!(!fallback.force_path_style);

        // Plaintext HTTP gateway URLs require loopback or explicit --allow-insecure-http.
        assert!(validate_gateway_store_url("https://gateway.example.com", false).is_ok());
        assert!(validate_gateway_store_url("http://127.0.0.1:8080", false).is_ok());
        assert!(validate_gateway_store_url("http://[::1]:8080", false).is_ok());
        assert!(validate_gateway_store_url("http://localhost:8080", false).is_ok());
        assert!(validate_gateway_store_url("http://gateway.example.com", false).is_err());
        assert!(validate_gateway_store_url("http://gateway.example.com", true).is_ok());
    }

    #[tokio::test]
    async fn gateway_store_without_pack_ids_enables_dynamic_discovery() {
        let Ok(tmp) = TempDir::new() else {
            panic!("tempdir");
        };
        let seed = [0x55; 32];
        let (token, _) = make_test_token(seed);
        let Ok(tok_bytes) = encode_token(&token) else {
            panic!("encode token");
        };
        let bundle_val = CborValue::Array(vec![
            CborValue::Bytes(tok_bytes),
            CborValue::Bytes(seed.to_vec()),
        ]);
        let Ok(bundle_bytes) = cbor_encode(&bundle_val) else {
            panic!("encode bundle");
        };
        let bundle_path = tmp.path().join("client.bundle");
        assert!(fs::write(&bundle_path, &bundle_bytes).is_ok());

        let Ok(cli) = Cli::try_parse_from([
            "terrane-cached",
            "--root",
            "/var/cache/terrane",
            "--limit-bytes",
            "1048576",
            "--store",
            "https://gateway.example.com",
            "--token",
            &bundle_path.display().to_string(),
        ]) else {
            panic!("parse cli");
        };
        let res = build_upstream(&cli).await;
        assert!(
            res.is_ok(),
            "gateway store should allow dynamic pack discovery"
        );
    }
}
