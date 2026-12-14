//! Multi-tenant content-addressed fetch pipeline ([`FetchProxy`]).
//!
//! Serves Nix `builtin:fetchurl` (both flat `VerifiedFlat` and two-stage
//! `UnverifiedRawForUnpack`), Bazel REAPI v2 `RemoteAsset/FetchBlob`, and
//! OCI/NAR blob fetches through one shared host-side pipeline:
//!
//! 1. **Domain-partitioned CAS fast-path** (`FetchBlobStore::get_verified`).
//! 2. **Domain + policy partitioned singleflight** preventing cross-tenant
//!    side-channel coalescing while deduplicating concurrent fetches within the
//!    same disclosure domain and effective network policy.
//! 3. **Bounded per-sandbox and global concurrency semaphores**.
//! 4. **Host-pinned mirrors by-hash** (`<mirror>/by-hash/<alg>/<hex>`) with
//!    scoped [`MirrorAuthProvider`] headers stripped on any cross-origin redirect.
//! 5. **Multi-URL failover** (`urls: &[String]`) with per-hop URL hygiene,
//!    manual redirects (no `https -> http` downgrade), DNS resolution, IP
//!    validation & pinning, and streaming triple-hashing (`sha256` + `sha512` +
//!    `blake3`).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest as _, Sha256, Sha512};
use tokio::sync::{Mutex, Semaphore, watch};

use super::policy::{
    EgressAuthorizer, FetchEgressMode, FetchRequestContext, MirrorEndpoint, ParsedTarget,
    parse_expected_digest, parse_target_url, policy_fingerprint, resolve_redirect_url,
    validate_domain,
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
/// Default TCP/TLS connect timeout (`10 s`).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default response header timeout (`30 s`).
pub const DEFAULT_HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// Default per-chunk body read timeout (`60 s`).
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);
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
    /// TCP/TLS connect timeout.
    pub connect_timeout: Duration,
    /// HTTP response header timeout.
    pub header_timeout: Duration,
    /// Per-chunk body read timeout.
    pub read_timeout: Duration,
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
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            header_timeout: DEFAULT_HEADER_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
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
    expected: FetchDigest,
}

type InflightOutcome = Result<FetchBlobRef, ProxyError>;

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
    per_sandbox_sems: Mutex<BTreeMap<u64, Arc<Semaphore>>>,
    inflight: Mutex<BTreeMap<InflightKey, watch::Receiver<Option<InflightOutcome>>>>,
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
            per_sandbox_sems: Mutex::new(BTreeMap::new()),
            inflight: Mutex::new(BTreeMap::new()),
        }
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

        // 2. Domain + policy partitioned singleflight.
        let sf_key = InflightKey {
            domain: ctx.disclosure_domain.clone(),
            policy_fp: policy_fingerprint(ctx, &self.config.mode),
            expected: expected.clone(),
        };

        let (leader_tx, follower_rx) = {
            let mut map = self.inflight.lock().await;
            if let Some(existing_rx) = map.get(&sf_key) {
                (None, Some(existing_rx.clone()))
            } else {
                let (tx, rx) = watch::channel(None);
                map.insert(sf_key.clone(), rx);
                (Some(tx), None)
            }
        };

        if let Some(mut rx) = follower_rx {
            loop {
                if let Some(outcome) = rx.borrow().clone() {
                    return outcome;
                }
                if rx.changed().await.is_err() {
                    return Err(ProxyError::LeaderDropped);
                }
            }
        }

        let outcome = self
            .fetch_verified_leader(ctx, urls, hash_alg, &expected)
            .await;

        {
            let mut map = self.inflight.lock().await;
            map.remove(&sf_key);
        }
        if let Some(tx) = leader_tx {
            let _ = tx.send(Some(outcome.clone()));
        }

        outcome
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
            FetchEgressMode::MirrorByHashOnly { mirrors, .. } => {
                self.try_mirrors(ctx, mirrors, hash_alg, expected).await
            }
            FetchEgressMode::AttenuatedNetwork { mirrors, .. } => {
                if !mirrors.is_empty()
                    && let Ok(blob) = self.try_mirrors(ctx, mirrors, hash_alg, expected).await
                {
                    return Ok(blob);
                }
                if urls.is_empty() {
                    let err = ProxyError::PolicyDenied {
                        reason: "no upstream URLs supplied for content-addressed fetch".to_string(),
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
                        .fetch_single_url_verified(ctx, raw_url, None, hash_alg, expected)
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
                .fetch_single_url_verified(ctx, &url, Some(mirror), hash_alg, expected)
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

    async fn fetch_single_url_verified(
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
    /// under `raw_staging_dir` and returns its read-only [`FetchFdReply`] for
    /// two-stage `unpack=1` / `r:*` NAR verification inside an offline worker.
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
        if urls.is_empty() {
            return Err(ProxyError::PolicyDenied {
                reason: "no upstream URLs supplied for raw archive fetch".to_string(),
            });
        }
        let _permits = self.acquire_permits(ctx.sandbox_id).await?;

        let staging_dir = self
            .config
            .raw_staging_dir
            .clone()
            .unwrap_or_else(std::env::temp_dir);
        fs::create_dir_all(&staging_dir).map_err(|err| ProxyError::Storage {
            message: format!("mkdir raw staging {}: {err}", staging_dir.display()),
        })?;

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
    }

    async fn fetch_single_url_raw_fd(
        &self,
        ctx: &FetchRequestContext,
        raw_url: &str,
        staging_dir: &PathBuf,
    ) -> Result<FetchFdReply, ProxyError> {
        let (mut resp, pinned_addr, redirects) =
            self.execute_validated_http_get(ctx, raw_url, None).await?;

        let tmp_name = format!(
            "raw-{}-{}.tmp",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let tmp_path = staging_dir.join(tmp_name);

        let mut file = File::create(&tmp_path).map_err(|err| ProxyError::Storage {
            message: format!("create raw staging {}: {err}", tmp_path.display()),
        })?;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));

        let mut sha256_h = Sha256::new();
        let mut sha512_h = Sha512::new();
        let mut blake3_h = blake3::Hasher::new();
        let mut total_bytes = 0u64;

        while let Some(chunk_res) = resp.body.next_chunk().await {
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(err) => {
                    drop(file);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err);
                }
            };
            total_bytes = total_bytes.saturating_add(chunk.len() as u64);
            if total_bytes > self.config.max_bytes {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return Err(ProxyError::SizeLimitExceeded {
                    max_bytes: self.config.max_bytes,
                });
            }
            sha256_h.update(&chunk);
            sha512_h.update(&chunk);
            blake3_h.update(&chunk);
            if let Err(err) = file.write_all(&chunk) {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return Err(ProxyError::Storage {
                    message: format!("write raw staging: {err}"),
                });
            }
        }
        if let Err(err) = file.flush() {
            drop(file);
            let _ = fs::remove_file(&tmp_path);
            return Err(ProxyError::Storage {
                message: format!("flush raw staging: {err}"),
            });
        }
        drop(file);

        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o444));
        let ro_file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp_path)
            .map_err(|err| {
                let _ = fs::remove_file(&tmp_path);
                ProxyError::Storage {
                    message: format!("reopen raw staging read-only: {err}"),
                }
            })?;
        // Unlink immediately so the inode is unindexed and reclaimed automatically
        // once both proxy and broker close their FDs.
        let _ = fs::remove_file(&tmp_path);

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

        for hop in 0..=self.config.max_redirects {
            if mirror.is_none()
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

            let pinned_addr = self.resolve_and_pin(ctx, &target, mirror).await?;

            // Attach MirrorAuthProvider headers ONLY on the mirror's original origin
            // (strictly stripped on any cross-origin redirect and never on guest URLs).
            let extra_headers = if let Some(ep) = mirror
                && initial_mirror_origin.as_deref() == Some(target.origin.as_str())
            {
                self.mirror_auth
                    .headers_for_mirror(&ep.base_url, &target.url)
                    .await?
            } else {
                Vec::new()
            };

            let egress_class = if let Some(ep) = mirror {
                EgressClass::Mirror {
                    origin: ep.origin().unwrap_or_else(|| ep.base_url.clone()),
                }
            } else if ctx.is_public() {
                EgressClass::PublicInternet
            } else {
                let tag = hex::encode(blake3::hash(ctx.disclosure_domain.as_bytes()).as_bytes());
                EgressClass::PrivateDomain {
                    domain_tag: tag[..16].to_string(),
                }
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
                let mut map = self.per_sandbox_sems.lock().await;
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
