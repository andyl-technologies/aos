//! Multi-tenant content-addressed fetch pipeline ([`FetchProxy`]).
//!
//! Serves Nix `builtin:fetchurl` (both flat `VerifiedFlat` and two-stage
//! `UnverifiedRawForUnpack`), Bazel REAPI v2 `RemoteAsset/FetchBlob`, and
//! OCI/NAR blob fetches through one shared host-side pipeline:
//!
//! 1. **Domain-partitioned CAS fast-path** (`FetchBlobStore::get_verified` /
//!    lock-held `open_verified_fd`).
//! 2. **Domain + policy + route partitioned singleflight** with an RAII drop
//!    guard preventing cross-tenant coalescing, tarpit sharing across distinct
//!    URL lists, or stale entries after leader cancellation.
//! 3. **Bounded per-sandbox and global concurrency semaphores** plus total
//!    transfer deadlines.
//! 4. **Host-pinned mirrors by-hash** (`<mirror>/by-hash/<alg>/<hex>`) with
//!    scoped [`MirrorAuthProvider`] headers, `allow_private_ip`, and
//!    `EgressClass::Mirror` stripped on any cross-origin redirect.
//! 5. **Multi-URL failover** (`urls: &[String]`) with per-hop URL hygiene,
//!    manual redirects (no `https -> http` downgrade), DNS resolution, IP
//!    validation & pinning, and streaming triple-hashing (`sha256` + `sha512` +
//!    `blake3`).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use sha2::{Digest as _, Sha256, Sha512};
use tokio::sync::{Semaphore, watch};

use super::policy::{
    EgressAuthorizer, FetchEgressMode, FetchRequestContext, MirrorEndpoint, ParsedTarget,
    egress_class_for_domain, parse_expected_digest, parse_target_url, policy_fingerprint,
    resolve_redirect_url, singleflight_route, validate_domain,
};
use super::store::{
    DEFAULT_MAX_STAGING_BYTES, create_exclusive_staging_file, ensure_private_staging_dir,
    release_atomic_bytes, try_charge_atomic_bytes,
};
use super::traits::{
    DnsResolver, EgressClass, FetchBlobRef, FetchBlobStore, FetchDigest, FetchFdReply,
    FetchHashAlg, HttpClient, MirrorAuthProvider, PinnedHttpRequest, ProxyAuditEvent, ProxyError,
    ProxyObserver,
};

/// Default maximum payload bytes per content-addressed fetch (`1 GiB`).
pub const DEFAULT_MAX_FETCH_BYTES: u64 = 1024 * 1024 * 1024;
/// Default maximum HTTP redirect hops followed per URL attempt.
pub const DEFAULT_MAX_REDIRECTS: u8 = 5;
/// Default maximum candidate URLs accepted in one fetch request.
pub const DEFAULT_MAX_FETCH_URLS: usize = 8;
/// Default TCP/TLS connect timeout (`10 s`).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default response header timeout (`30 s`).
pub const DEFAULT_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// Default per-chunk body read timeout (`60 s`).
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Default total end-to-end transfer deadline across all retries in one fetch (`10 min`).
pub const DEFAULT_MAX_TRANSFER_DURATION: Duration = Duration::from_secs(600);
/// Default maximum concurrent upstream fetches per sandbox.
pub const DEFAULT_MAX_INFLIGHT_PER_SANDBOX: usize = 8;
/// Default maximum concurrent upstream fetches across the host.
pub const DEFAULT_MAX_INFLIGHT_GLOBAL: usize = 64;

/// Operational limits and egress mode for [`FetchProxy`].
#[derive(Debug, Clone)]
pub struct FetchProxyConfig {
    /// Host-level egress mode (`CacheOnly`, `MirrorByHashOnly`, or `AttenuatedNetwork`).
    pub mode: FetchEgressMode,
    /// Maximum payload bytes accepted per fetch.
    pub max_bytes: u64,
    /// Maximum validated redirect hops per URL.
    pub max_redirects: u8,
    /// Maximum candidate URLs accepted per fetch request.
    pub max_urls: usize,
    /// Aggregate in-flight byte cap for unverified raw staging files.
    pub max_staging_bytes: u64,
    /// TCP/TLS connect timeout.
    pub connect_timeout: Duration,
    /// HTTP response header timeout.
    pub header_timeout: Duration,
    /// Per-chunk body read timeout.
    pub read_timeout: Duration,
    /// Maximum total wall-clock duration permitted across all mirror/URL attempts in one fetch.
    pub max_transfer_duration: Duration,
    /// Maximum concurrent upstream fetches per sandbox.
    pub max_inflight_per_sandbox: usize,
    /// Maximum concurrent upstream fetches globally.
    pub max_inflight_global: usize,
    /// Staging directory for `FetchMode::UnverifiedRawForUnpack` unlinked FDs.
    pub raw_staging_dir: Option<PathBuf>,
}

impl Default for FetchProxyConfig {
    fn default() -> Self {
        Self {
            mode: FetchEgressMode::CacheOnly,
            max_bytes: DEFAULT_MAX_FETCH_BYTES,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            max_urls: DEFAULT_MAX_FETCH_URLS,
            max_staging_bytes: DEFAULT_MAX_STAGING_BYTES,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            header_timeout: DEFAULT_HEADER_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            max_transfer_duration: DEFAULT_MAX_TRANSFER_DURATION,
            max_inflight_per_sandbox: DEFAULT_MAX_INFLIGHT_PER_SANDBOX,
            max_inflight_global: DEFAULT_MAX_INFLIGHT_GLOBAL,
            raw_staging_dir: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct InflightKey {
    domain: String,
    policy_fp: [u8; 32],
    route_hash: [u8; 32],
    expected: FetchDigest,
}

type InflightOutcome = Result<FetchBlobRef, ProxyError>;
type InflightMap = BTreeMap<InflightKey, watch::Receiver<Option<InflightOutcome>>>;

struct InflightLeaderGuard<'a> {
    inflight: &'a std::sync::Mutex<InflightMap>,
    key: Option<InflightKey>,
    tx: Option<watch::Sender<Option<InflightOutcome>>>,
}

impl InflightLeaderGuard<'_> {
    fn finish(mut self, outcome: &InflightOutcome) {
        if let Some(key) = self.key.take()
            && let Ok(mut map) = self.inflight.lock()
        {
            map.remove(&key);
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(outcome.clone()));
        }
    }
}

impl Drop for InflightLeaderGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take()
            && let Ok(mut map) = self.inflight.lock()
        {
            map.remove(&key);
        }
        let _ = self.tx.take();
    }
}

struct UnlinkOnDrop {
    path: Option<PathBuf>,
}

impl UnlinkOnDrop {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for UnlinkOnDrop {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

struct RawStagingChargeGuard {
    counter: Arc<AtomicU64>,
    charged: u64,
}

impl RawStagingChargeGuard {
    fn new(counter: Arc<AtomicU64>) -> Self {
        Self {
            counter,
            charged: 0,
        }
    }

    fn charge(&mut self, limit: u64, delta: u64) -> Result<(), ProxyError> {
        try_charge_atomic_bytes(&self.counter, limit, delta)?;
        self.charged = self.charged.saturating_add(delta);
        Ok(())
    }
}

impl Drop for RawStagingChargeGuard {
    fn drop(&mut self) {
        let amount = std::mem::take(&mut self.charged);
        release_atomic_bytes(&self.counter, amount);
    }
}

fn singleflight_route_hash(mode: &FetchEgressMode, urls: &[String]) -> [u8; 32] {
    let kind = mode.kind();
    let mut hasher = blake3::Hasher::new();
    let mut any_route = false;
    for raw in urls {
        let route = singleflight_route(kind, raw.trim());
        if !route.is_empty() {
            any_route = true;
            hasher.update(&(route.len() as u64).to_be_bytes());
            hasher.update(route.as_bytes());
        }
    }
    if any_route {
        *hasher.finalize().as_bytes()
    } else {
        [0u8; 32]
    }
}

/// Shared multi-tenant content-addressed fetch proxy.
pub struct FetchProxy {
    config: FetchProxyConfig,
    authorizer: Arc<dyn EgressAuthorizer>,
    dns: Arc<dyn DnsResolver>,
    http: Arc<dyn HttpClient>,
    store: Arc<dyn FetchBlobStore>,
    mirror_auth: Arc<dyn MirrorAuthProvider>,
    observer: Arc<dyn ProxyObserver>,
    global_sem: Arc<Semaphore>,
    per_sandbox_sems: Arc<std::sync::Mutex<BTreeMap<u64, Arc<Semaphore>>>>,
    inflight: std::sync::Mutex<InflightMap>,
    raw_staging_bytes: Arc<AtomicU64>,
}

impl FetchProxy {
    /// Constructs a new [`FetchProxy`] from pluggable trait components.
    #[must_use]
    pub fn new(
        config: FetchProxyConfig,
        authorizer: Arc<dyn EgressAuthorizer>,
        dns: Arc<dyn DnsResolver>,
        http: Arc<dyn HttpClient>,
        store: Arc<dyn FetchBlobStore>,
        mirror_auth: Arc<dyn MirrorAuthProvider>,
        observer: Arc<dyn ProxyObserver>,
    ) -> Self {
        let global_permits = config.max_inflight_global.max(1);
        Self {
            config,
            authorizer,
            dns,
            http,
            store,
            mirror_auth,
            observer,
            global_sem: Arc::new(Semaphore::new(global_permits)),
            per_sandbox_sems: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            inflight: std::sync::Mutex::new(BTreeMap::new()),
            raw_staging_bytes: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Registers a teardown hook on `registry` so removing a sandbox from
    /// [`crate::admin::PolicyRegistry`] immediately evicts its per-sandbox
    /// fetch concurrency semaphore.
    pub fn attach_policy_registry(&self, registry: &crate::admin::PolicyRegistry) {
        let weak_sems = Arc::downgrade(&self.per_sandbox_sems);
        registry.on_remove(move |sandbox_id| {
            if let Some(sems) = weak_sems.upgrade()
                && let Ok(mut map) = sems.lock()
            {
                map.remove(&sandbox_id);
            }
        });
    }

    /// Returns the number of per-sandbox semaphore entries currently tracked.
    #[must_use]
    pub fn tracked_sandbox_semaphores(&self) -> usize {
        self.per_sandbox_sems.lock().map_or(0, |map| map.len())
    }

    fn validate_url_count(&self, urls: &[String]) -> Result<(), ProxyError> {
        let max_urls = self.config.max_urls.max(1);
        if urls.len() > max_urls {
            return Err(ProxyError::PolicyDenied {
                reason: format!(
                    "fetch request supplied {} URLs, exceeding maximum of {max_urls}",
                    urls.len()
                ),
            });
        }
        Ok(())
    }

    /// Returns the active [`FetchProxyConfig`].
    #[must_use]
    pub fn config(&self) -> &FetchProxyConfig {
        &self.config
    }

    /// Returns the underlying [`HttpClient`] (for pool telemetry / eviction).
    #[must_use]
    pub fn http_client(&self) -> &Arc<dyn HttpClient> {
        &self.http
    }

    /// Returns the underlying [`FetchBlobStore`].
    #[must_use]
    pub fn store(&self) -> &Arc<dyn FetchBlobStore> {
        &self.store
    }

    /// Resolves a content-addressed fetch (`FetchMode::VerifiedFlat`) and opens
    /// a pinned read-only FD while holding the store's eviction lock when backed
    /// by disk storage.
    ///
    /// # Errors
    /// Returns [`ProxyError`] when validation, policy, fetch, or storage fails.
    pub async fn fetch_verified_fd(
        &self,
        ctx: &FetchRequestContext,
        urls: &[String],
        hash_alg: FetchHashAlg,
        expected_raw: &str,
    ) -> Result<(FetchBlobRef, Option<OwnedFd>), ProxyError> {
        validate_domain(&ctx.disclosure_domain)?;
        self.validate_url_count(urls)?;
        let expected = parse_expected_digest(hash_alg, expected_raw)?;

        // Fast-path lock-held FD open on CAS hit (eliminates eviction-vs-open race).
        if let Some((blob, fd_opt)) = self
            .store
            .open_verified_fd(&ctx.disclosure_domain, &expected)
            .await?
        {
            self.observer.record(ProxyAuditEvent::CacheHit {
                sandbox_id: ctx.sandbox_id,
                domain: ctx.disclosure_domain.clone(),
                hash_alg,
            });
            return Ok((blob, fd_opt));
        }

        let blob = self
            .fetch_verified(ctx, urls, hash_alg, expected_raw)
            .await?;
        if let Some((refreshed, fd_opt)) = self
            .store
            .open_verified_fd(&ctx.disclosure_domain, &expected)
            .await?
        {
            return Ok((refreshed, fd_opt));
        }
        Ok((blob, None))
    }

    /// Resolves a content-addressed fetch (`FetchMode::VerifiedFlat`) with
    /// domain-scoped CAS hit, singleflight deduplication, mirror-by-hash, and
    /// multi-URL attenuated failover.
    ///
    /// # Errors
    /// Returns [`ProxyError`] when the expected digest is invalid, policy denies
    /// egress, upstream fails, payload exceeds limits, or digest verification fails.
    pub async fn fetch_verified(
        &self,
        ctx: &FetchRequestContext,
        urls: &[String],
        hash_alg: FetchHashAlg,
        expected_raw: &str,
    ) -> Result<FetchBlobRef, ProxyError> {
        validate_domain(&ctx.disclosure_domain)?;
        self.validate_url_count(urls)?;
        let expected = parse_expected_digest(hash_alg, expected_raw)?;

        // 1. Domain-partitioned CAS fast-path (zero network I/O).
        if let Some(hit) = self
            .store
            .get_verified(&ctx.disclosure_domain, &expected)
            .await?
        {
            self.observer.record(ProxyAuditEvent::CacheHit {
                sandbox_id: ctx.sandbox_id,
                domain: ctx.disclosure_domain.clone(),
                hash_alg,
            });
            return Ok(hit);
        }

        // 2. Domain + policy + route partitioned singleflight with RAII drop guard.
        let sf_key = InflightKey {
            domain: ctx.disclosure_domain.clone(),
            policy_fp: policy_fingerprint(ctx, &self.config.mode),
            route_hash: singleflight_route_hash(&self.config.mode, urls),
            expected: expected.clone(),
        };

        for attempt in 0..2 {
            let (guard, follower_rx) = {
                let mut map = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(existing_rx) = map.get(&sf_key) {
                    (None, Some(existing_rx.clone()))
                } else {
                    let (tx, rx) = watch::channel(None);
                    map.insert(sf_key.clone(), rx);
                    (
                        Some(InflightLeaderGuard {
                            inflight: &self.inflight,
                            key: Some(sf_key.clone()),
                            tx: Some(tx),
                        }),
                        None,
                    )
                }
            };

            if let Some(mut rx) = follower_rx {
                let follower_outcome = loop {
                    if let Some(outcome) = rx.borrow().clone() {
                        break outcome;
                    }
                    if rx.changed().await.is_err() {
                        break Err(ProxyError::LeaderDropped);
                    }
                };
                if matches!(follower_outcome, Err(ProxyError::LeaderDropped)) && attempt == 0 {
                    // Leader was cancelled before publishing; retry once as a fresh leader.
                    continue;
                }
                return follower_outcome;
            }

            let outcome = self
                .fetch_verified_leader(ctx, urls, hash_alg, &expected)
                .await;
            if let Some(leader_guard) = guard {
                leader_guard.finish(&outcome);
            }
            return outcome;
        }

        Err(ProxyError::LeaderDropped)
    }

    async fn fetch_verified_leader(
        &self,
        ctx: &FetchRequestContext,
        urls: &[String],
        hash_alg: FetchHashAlg,
        expected: &FetchDigest,
    ) -> Result<FetchBlobRef, ProxyError> {
        let _permits = self.acquire_permits(ctx.sandbox_id).await?;

        // Re-check CAS after acquiring semaphore in case an earlier leader just committed.
        if let Some(hit) = self
            .store
            .get_verified(&ctx.disclosure_domain, expected)
            .await?
        {
            self.observer.record(ProxyAuditEvent::CacheHit {
                sandbox_id: ctx.sandbox_id,
                domain: ctx.disclosure_domain.clone(),
                hash_alg,
            });
            return Ok(hit);
        }

        let deadline = tokio::time::Instant::now() + self.config.max_transfer_duration;

        match &self.config.mode {
            FetchEgressMode::CacheOnly => {
                let err = ProxyError::PolicyDenied {
                    reason: format!(
                        "cache miss for {} in cache-only mode (domain `{}`)",
                        expected.to_hex(),
                        ctx.disclosure_domain
                    ),
                };
                self.observer.record(ProxyAuditEvent::PolicyDenied {
                    sandbox_id: ctx.sandbox_id,
                    domain: ctx.disclosure_domain.clone(),
                    reason: err.to_string(),
                });
                Err(err)
            }
            FetchEgressMode::MirrorByHashOnly { mirrors, .. } => tokio::time::timeout_at(
                deadline,
                self.try_mirrors(ctx, mirrors, hash_alg, expected),
            )
            .await
            .map_err(|_| ProxyError::Timeout {
                stage: "total".to_string(),
            })?,
            FetchEgressMode::AttenuatedNetwork { mirrors, .. } => {
                tokio::time::timeout_at(deadline, async {
                    if !mirrors.is_empty()
                        && let Ok(blob) = self.try_mirrors(ctx, mirrors, hash_alg, expected).await
                    {
                        return Ok(blob);
                    }
                    if urls.is_empty() {
                        let err = ProxyError::PolicyDenied {
                            reason: "no upstream URLs supplied for content-addressed fetch"
                                .to_string(),
                        };
                        self.observer.record(ProxyAuditEvent::PolicyDenied {
                            sandbox_id: ctx.sandbox_id,
                            domain: ctx.disclosure_domain.clone(),
                            reason: err.to_string(),
                        });
                        return Err(err);
                    }

                    let mut last_err = None;
                    for raw_url in urls {
                        match self
                            .fetch_single_url_verified_inner(ctx, raw_url, None, hash_alg, expected)
                            .await
                        {
                            Ok(blob) => return Ok(blob),
                            Err(err) => {
                                last_err = Some(err);
                            }
                        }
                    }
                    Err(last_err.unwrap_or_else(|| ProxyError::Transport {
                        message: "all upstream URLs failed".to_string(),
                    }))
                })
                .await
                .map_err(|_| ProxyError::Timeout {
                    stage: "total".to_string(),
                })?
            }
        }
    }

    async fn try_mirrors(
        &self,
        ctx: &FetchRequestContext,
        mirrors: &[MirrorEndpoint],
        hash_alg: FetchHashAlg,
        expected: &FetchDigest,
    ) -> Result<FetchBlobRef, ProxyError> {
        if mirrors.is_empty() {
            return Err(ProxyError::PolicyDenied {
                reason: "no content-addressed mirrors configured".to_string(),
            });
        }
        let hex_digest = expected.to_hex();
        let mut last_err = None;
        for mirror in mirrors {
            let url = mirror.by_hash_url(hash_alg, &hex_digest);
            match self
                .fetch_single_url_verified_inner(ctx, &url, Some(mirror), hash_alg, expected)
                .await
            {
                Ok(blob) => {
                    self.observer.record(ProxyAuditEvent::MirrorFetchSucceeded {
                        sandbox_id: ctx.sandbox_id,
                        domain: ctx.disclosure_domain.clone(),
                        mirror: mirror.base_url.clone(),
                        bytes: blob.size,
                    });
                    return Ok(blob);
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| ProxyError::Transport {
            message: "all configured mirrors failed".to_string(),
        }))
    }

    async fn fetch_single_url_verified_inner(
        &self,
        ctx: &FetchRequestContext,
        raw_url: &str,
        mirror: Option<&MirrorEndpoint>,
        hash_alg: FetchHashAlg,
        expected: &FetchDigest,
    ) -> Result<FetchBlobRef, ProxyError> {
        let (mut resp, pinned_addr, redirects) = self
            .execute_validated_http_get(ctx, raw_url, mirror)
            .await?;

        let mut writer = self.store.begin_write(self.config.max_bytes).await?;
        let mut sha256_h = Sha256::new();
        let mut sha512_h = Sha512::new();
        let mut blake3_h = blake3::Hasher::new();
        let mut total_bytes = 0u64;

        while let Some(chunk_res) = resp.body.next_chunk().await {
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(err) => {
                    let _ = writer.abort().await;
                    return Err(err);
                }
            };
            total_bytes = total_bytes.saturating_add(chunk.len() as u64);
            if total_bytes > self.config.max_bytes {
                let _ = writer.abort().await;
                return Err(ProxyError::SizeLimitExceeded {
                    max_bytes: self.config.max_bytes,
                });
            }
            sha256_h.update(&chunk);
            sha512_h.update(&chunk);
            blake3_h.update(&chunk);
            if let Err(err) = writer.write_chunk(&chunk).await {
                let _ = writer.abort().await;
                return Err(err);
            }
        }

        let sha256: [u8; 32] = sha256_h.finalize().into();
        let sha512: [u8; 64] = sha512_h.finalize().into();
        let blake3: [u8; 32] = *blake3_h.finalize().as_bytes();

        let matched = match expected {
            FetchDigest::Sha256(exp) => exp == &sha256,
            FetchDigest::Sha512(exp) => exp == &sha512,
            FetchDigest::Blake3(exp) => exp == &blake3,
        };
        if !matched {
            let _ = writer.abort().await;
            self.observer.record(ProxyAuditEvent::HashMismatch {
                sandbox_id: ctx.sandbox_id,
                domain: ctx.disclosure_domain.clone(),
                hash_alg,
            });
            let actual_hex = if ctx.is_public() && mirror.is_none() {
                Some(match hash_alg {
                    FetchHashAlg::Sha256 => hex::encode(sha256),
                    FetchHashAlg::Sha512 => hex::encode(sha512),
                    FetchHashAlg::Blake3 => hex::encode(blake3),
                })
            } else {
                None
            };
            return Err(ProxyError::HashMismatch {
                alg: hash_alg.as_str().to_string(),
                expected: expected.to_hex(),
                actual: actual_hex,
            });
        }

        let blob = writer
            .commit(&ctx.disclosure_domain, sha256, sha512, blake3)
            .await?;

        if mirror.is_none() {
            self.observer
                .record(ProxyAuditEvent::UpstreamFetchSucceeded {
                    sandbox_id: ctx.sandbox_id,
                    domain: ctx.disclosure_domain.clone(),
                    pinned_addr,
                    redirects,
                    bytes: blob.size,
                });
        }

        Ok(blob)
    }

    /// Streams an unverified raw archive directly into an unlinked staging file
    /// under `raw_staging_dir` (or a private `0o700` per-process staging
    /// directory) and returns its read-only [`FetchFdReply`] for two-stage
    /// `unpack=1` / `r:*` NAR verification inside an offline worker.
    ///
    /// Never writes into or reads from the verified content-addressed cache.
    ///
    /// # Errors
    /// Returns [`ProxyError`] if egress policy denies the request, staging fails,
    /// or all upstream URLs fail.
    pub async fn fetch_unverified_raw_fd(
        &self,
        ctx: &FetchRequestContext,
        urls: &[String],
    ) -> Result<FetchFdReply, ProxyError> {
        validate_domain(&ctx.disclosure_domain)?;
        self.validate_url_count(urls)?;
        if urls.is_empty() {
            return Err(ProxyError::PolicyDenied {
                reason: "no upstream URLs supplied for raw archive fetch".to_string(),
            });
        }
        let _permits = self.acquire_permits(ctx.sandbox_id).await?;

        let staging_dir = ensure_private_staging_dir(self.config.raw_staging_dir.as_deref())?;
        let deadline = tokio::time::Instant::now() + self.config.max_transfer_duration;

        tokio::time::timeout_at(deadline, async {
            let mut last_err = None;
            for raw_url in urls {
                match self
                    .fetch_single_url_raw_fd(ctx, raw_url, &staging_dir)
                    .await
                {
                    Ok(reply) => return Ok(reply),
                    Err(err) => {
                        last_err = Some(err);
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| ProxyError::Transport {
                message: "all raw archive URLs failed".to_string(),
            }))
        })
        .await
        .map_err(|_| ProxyError::Timeout {
            stage: "total".to_string(),
        })?
    }

    async fn fetch_single_url_raw_fd(
        &self,
        ctx: &FetchRequestContext,
        raw_url: &str,
        staging_dir: &Path,
    ) -> Result<FetchFdReply, ProxyError> {
        let (mut resp, pinned_addr, redirects) =
            self.execute_validated_http_get(ctx, raw_url, None).await?;

        let (tmp_path, mut file) = create_exclusive_staging_file(staging_dir, "raw")?;
        let mut unlink_guard = UnlinkOnDrop::new(tmp_path.clone());
        let mut staging_charge = RawStagingChargeGuard::new(Arc::clone(&self.raw_staging_bytes));

        let mut sha256_h = Sha256::new();
        let mut sha512_h = Sha512::new();
        let mut blake3_h = blake3::Hasher::new();
        let mut total_bytes = 0u64;

        while let Some(chunk_res) = resp.body.next_chunk().await {
            let chunk = chunk_res?;
            let delta = chunk.len() as u64;
            total_bytes = total_bytes.saturating_add(delta);
            if total_bytes > self.config.max_bytes {
                return Err(ProxyError::SizeLimitExceeded {
                    max_bytes: self.config.max_bytes,
                });
            }
            staging_charge.charge(self.config.max_staging_bytes, delta)?;
            sha256_h.update(&chunk);
            sha512_h.update(&chunk);
            blake3_h.update(&chunk);
            file.write_all(&chunk).map_err(|err| ProxyError::Storage {
                message: format!("write raw staging: {err}"),
            })?;
        }
        file.flush().map_err(|err| ProxyError::Storage {
            message: format!("flush raw staging: {err}"),
        })?;
        drop(file);

        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o400));
        let ro_file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp_path)
            .map_err(|err| ProxyError::Storage {
                message: format!("reopen raw staging read-only: {err}"),
            })?;
        // Unlink immediately so the inode is unindexed and reclaimed automatically
        // once both proxy and broker close their FDs.
        let _ = fs::remove_file(&tmp_path);
        unlink_guard.disarm();

        self.observer
            .record(ProxyAuditEvent::UpstreamFetchSucceeded {
                sandbox_id: ctx.sandbox_id,
                domain: ctx.disclosure_domain.clone(),
                pinned_addr,
                redirects,
                bytes: total_bytes,
            });

        Ok(FetchFdReply {
            domain: ctx.disclosure_domain.clone(),
            size: total_bytes,
            sha256: sha256_h.finalize().into(),
            sha512: sha512_h.finalize().into(),
            blake3: *blake3_h.finalize().as_bytes(),
            fd: OwnedFd::from(ro_file),
        })
    }

    async fn execute_validated_http_get(
        &self,
        ctx: &FetchRequestContext,
        raw_url: &str,
        mirror: Option<&MirrorEndpoint>,
    ) -> Result<(super::traits::PinnedHttpResponse, SocketAddr, u8), ProxyError> {
        let allow_http = self.config.mode.allow_http();
        let max_url_len = self.config.mode.max_url_len();
        let mut target = parse_target_url(raw_url, allow_http, max_url_len)?;
        let initial_mirror_origin = mirror.and_then(MirrorEndpoint::origin);
        let mut active_mirror = mirror;

        for hop in 0..=self.config.max_redirects {
            // Strip mirror privilege (`allow_private_ip`, mirror auth headers,
            // and `EgressClass::Mirror`) immediately upon any cross-origin redirect.
            if active_mirror.is_some()
                && initial_mirror_origin.as_deref() != Some(target.origin.as_str())
            {
                active_mirror = None;
                if matches!(self.config.mode, FetchEgressMode::MirrorByHashOnly { .. }) {
                    let err = ProxyError::PolicyDenied {
                        reason: format!(
                            "cross-origin redirect from mirror to `{}` is forbidden in mirror-by-hash-only mode",
                            target.origin
                        ),
                    };
                    self.observer.record(ProxyAuditEvent::PolicyDenied {
                        sandbox_id: ctx.sandbox_id,
                        domain: ctx.disclosure_domain.clone(),
                        reason: err.to_string(),
                    });
                    return Err(err);
                }
            }

            // Authorize every non-mirror hop (including cross-origin redirects
            // leaving a mirror in AttenuatedNetwork mode) against the caller's
            // attenuated network and taint policy.
            if active_mirror.is_none()
                && let Err(err) =
                    self.authorizer
                        .authorize_arbitrary_url(ctx, &self.config.mode, &target)
            {
                self.observer.record(ProxyAuditEvent::PolicyDenied {
                    sandbox_id: ctx.sandbox_id,
                    domain: ctx.disclosure_domain.clone(),
                    reason: err.to_string(),
                });
                return Err(err);
            }

            // Cross-origin redirects from a mirror resolve under the caller's
            // normal attenuated network rules (`mirror = None`) rather than
            // bypassing caller policy as a synthetic public mirror.
            let pinned_addr = self.resolve_and_pin(ctx, &target, active_mirror).await?;

            // Attach MirrorAuthProvider headers ONLY on the mirror's original
            // origin AND strictly beneath the mirror's configured base path
            // prefix (stripped on any cross-origin or out-of-prefix redirect).
            let extra_headers = if let Some(ep) = active_mirror
                && ep.url_within_base_path(&target.url)
            {
                self.mirror_auth
                    .headers_for_mirror(&ep.base_url, &target.url)
                    .await?
            } else {
                Vec::new()
            };

            let egress_class = if let Some(ep) = active_mirror {
                EgressClass::Mirror {
                    origin: ep.origin().unwrap_or_else(|| ep.base_url.clone()),
                }
            } else {
                egress_class_for_domain(&ctx.disclosure_domain)
            };

            let req = PinnedHttpRequest {
                method: "GET".to_string(),
                url: target.url.clone(),
                scheme: target.scheme,
                host_header: target.host.clone(),
                pinned_addr,
                egress_class,
                extra_headers,
                connect_timeout: self.config.connect_timeout,
                header_timeout: self.config.header_timeout,
                read_timeout: self.config.read_timeout,
                max_bytes: self.config.max_bytes,
            };

            let resp = self.http.send(req).await?;
            if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                if hop == self.config.max_redirects {
                    return Err(ProxyError::RedirectLimitExceeded {
                        max_hops: self.config.max_redirects,
                    });
                }
                let Some(location) = resp.location.as_deref() else {
                    return Err(ProxyError::Transport {
                        message: format!("HTTP {} missing Location header", resp.status),
                    });
                };
                target = resolve_redirect_url(&target, location, allow_http, max_url_len)?;
                continue;
            }

            if !(200..300).contains(&resp.status) {
                return Err(ProxyError::Transport {
                    message: format!("upstream returned HTTP {}", resp.status),
                });
            }

            return Ok((resp, pinned_addr, hop));
        }

        Err(ProxyError::RedirectLimitExceeded {
            max_hops: self.config.max_redirects,
        })
    }

    async fn resolve_and_pin(
        &self,
        ctx: &FetchRequestContext,
        target: &ParsedTarget,
        mirror: Option<&MirrorEndpoint>,
    ) -> Result<SocketAddr, ProxyError> {
        let candidates = if let Some(ip) = target.literal_ip {
            vec![SocketAddr::new(ip, target.port)]
        } else {
            self.dns.resolve(&target.host, target.port).await?
        };

        // Fail-closed: EVERY candidate resolved address is checked against policy,
        // and we pick the first authorized address while rejecting if any candidate
        // is forbidden or none are authorized (anti-DNS-rebinding).
        let mut first_allowed = None;
        for addr in candidates {
            if let Err(err) =
                self.authorizer
                    .authorize_resolved_addr(ctx, &self.config.mode, addr, mirror)
            {
                self.observer.record(ProxyAuditEvent::PolicyDenied {
                    sandbox_id: ctx.sandbox_id,
                    domain: ctx.disclosure_domain.clone(),
                    reason: err.to_string(),
                });
                return Err(err);
            }
            if first_allowed.is_none() {
                first_allowed = Some(addr);
            }
        }

        first_allowed.ok_or_else(|| ProxyError::Dns {
            host: target.host.clone(),
            message: "resolver returned no authorized addresses".to_string(),
        })
    }

    async fn acquire_permits(
        &self,
        sandbox_id: Option<u64>,
    ) -> Result<
        (
            tokio::sync::OwnedSemaphorePermit,
            Option<tokio::sync::OwnedSemaphorePermit>,
        ),
        ProxyError,
    > {
        let global_permit = self.global_sem.clone().try_acquire_owned().map_err(|_| {
            ProxyError::ConcurrencyLimitExceeded {
                reason: "global fetch concurrency limit reached".to_string(),
            }
        })?;

        let sbx_permit = if let Some(id) = sandbox_id {
            let sem = {
                let mut map = self
                    .per_sandbox_sems
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                Arc::clone(map.entry(id).or_insert_with(|| {
                    Arc::new(Semaphore::new(self.config.max_inflight_per_sandbox.max(1)))
                }))
            };
            let permit =
                sem.try_acquire_owned()
                    .map_err(|_| ProxyError::ConcurrencyLimitExceeded {
                        reason: format!("sandbox {id} fetch concurrency limit reached"),
                    })?;
            Some(permit)
        } else {
            None
        };

        Ok((global_permit, sbx_permit))
    }
}
