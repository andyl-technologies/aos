//! Shared multi-tenant host network trust boundary (`aos-net-proxy`) for AOS
//! sandboxes.
//!
//! `aos-net-proxy` consolidates all sandbox-originated outbound HTTP/HTTPS
//! traffic behind one unprivileged, seccomp-confined host daemon with zero
//! credentials inside guests:
//!
//! 1. **Credential-free `HTTP CONNECT` & plain HTTP proxy** ([`connect`]):
//!    identifies the requesting sandbox via kernel `SO_MARK` stamped by the
//!    host `inet aos_sbx` nftables table (`net.ipv4.tcp_fwmark_accept=1`),
//!    enforces hostname allowlists, taint rules, DNS + IP pinning, TLS
//!    `ClientHello` SNI verification ([`sni`]), and immediate live tunnel kill
//!    on `aos-sandbox deny`/`stop` ([`admin`]).
//! 2. **Domain-partitioned content-addressed fetch proxy** ([`fetch`], [`ipc`]):
//!    serves Nix `builtin:fetchurl` (`VerifiedFlat` and two-stage
//!    `UnverifiedRawForUnpack`), Bazel REAPI v2 `RemoteAsset/FetchBlob`, and
//!    OCI/NAR blobs over host-only `/run/aos-net-proxy/fetch.sock` with
//!    `SO_PEERCRED` + `SCM_RIGHTS` read-only FD handoff, domain+policy
//!    singleflight, multi-URL failover, host-pinned mirrors by-hash with scoped
//!    [`MirrorAuthProvider`], and pooled HTTP/2+HTTP/1.1 transport
//!    ([`hyper_client`]).
//! 3. **100% pluggable, mockable boundaries** ([`traits`], [`policy`]):
//!    [`PeerAuthenticator`], [`DnsResolver`], [`TcpDialer`], [`HttpClient`],
//!    [`FetchBlobStore`], [`EgressAuthorizer`], [`MirrorAuthProvider`],
//!    [`ProxyObserver`], and [`FetchProxyClient`].

#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod admin;
pub mod connect;
pub mod fetch;
pub mod hyper_client;
pub mod ipc;
pub mod peer_auth;
pub mod policy;
pub mod sni;
pub mod store;
pub mod terrane_store;
pub mod traits;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aos_sandbox_core::addr::Cidr;
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::watch;

pub use admin::{
    PolicyRegistry, policy_from_json, policy_to_json, send_admin_rpc, serve_admin_socket,
};
pub use connect::{ConnectProxy, ConnectProxyConfig};
pub use fetch::{FetchProxy, FetchProxyConfig};
pub use hyper_client::{HyperPinnedHttpClient, HyperPoolConfig};
pub use ipc::{UnixFetchProxyClient, serve_fetch_socket};
pub use peer_auth::KernelPeerAuthenticator;
pub use policy::{
    DEFAULT_SANDBOX_SUBNET, EgressAuthorizer, FetchEgressMode, FetchRequestContext, MirrorEndpoint,
    ParsedTarget, SandboxNetworkAuthorizer, SandboxProxyPolicy, canonical_ip,
    collect_local_interface_ips, egress_class_for_domain, parse_expected_digest, parse_sri_digest,
    parse_target_url, policy_fingerprint, resolve_redirect_url, validate_domain,
};
pub use sni::{SniParseOutcome, parse_client_hello_sni};
pub use store::{DEFAULT_DISK_CACHE_MAX_BYTES, DiskFetchBlobStore, MemoryFetchBlobStore};
pub use terrane_store::{
    DEFAULT_TERRANE_RPC_TIMEOUT, H2UnixTerraneCasBackend, MemoryTerraneCasBackend,
    StreamedBlobHashes, TerraneBlobIndexEntry, TerraneCasBackend, TerraneFetchBlobStore,
};
pub use traits::{
    AsyncStream, BodyStream, BoxAsyncStream, BoxBodyStream, BoxFuture, DnsResolver, EgressClass,
    FetchBlobRef, FetchBlobStore, FetchBlobWriter, FetchDigest, FetchFdReply, FetchHashAlg,
    FetchMode, FetchProxyClient, HttpClient, MirrorAuthProvider, NoopMirrorAuth, NoopObserver,
    PeerAuthenticator, PeerIdentity, PinnedHttpRequest, PinnedHttpResponse, PoolStats,
    ProxyAuditEvent, ProxyError, ProxyObserver, TcpDialer, TokioDnsResolver, TokioPinnedTcpDialer,
    TransportCapabilities,
};

/// On-disk JSON configuration loaded by the `aos-net-proxy` daemon.
///
/// ```json
/// {
///   "listenTcp": "10.200.0.1:3128",
///   "fetchSocket": "/run/aos-net-proxy/fetch.sock",
///   "adminSocket": "/run/aos-net-proxy/admin.sock",
///   "cacheDir": "/var/lib/aos-net-proxy/cache",
///   "cacheMaxBytes": 2147483648,
///   "allowedPeerUids": [0],
///   "egress": { "mode": "cache-only" }
/// }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetProxyDaemonConfig {
    /// Optional TCP `HTTP CONNECT` / plain HTTP listen address (e.g. `10.200.0.1:3128`).
    #[serde(default)]
    pub listen_tcp: Option<SocketAddr>,
    /// Host-only Unix domain socket serving `SCM_RIGHTS` content-addressed fetches.
    #[serde(default = "default_fetch_socket")]
    pub fetch_socket: PathBuf,
    /// Host-only Unix domain socket receiving sandbox policy updates from `aos-sandboxd`.
    #[serde(default = "default_admin_socket")]
    pub admin_socket: PathBuf,
    /// On-disk cache directory for [`DiskFetchBlobStore`] and raw unpack staging.
    #[serde(default = "default_cache_dir")]
    pub cache_dir: PathBuf,
    /// Bounded on-disk cache budget in bytes (default `2 GiB`).
    #[serde(default = "default_cache_max_bytes")]
    pub cache_max_bytes: u64,
    /// Maximum payload bytes accepted per content-addressed fetch (default `1 GiB`).
    #[serde(default = "default_max_fetch_bytes")]
    pub max_fetch_bytes: u64,
    /// Maximum HTTP redirect hops followed per URL attempt (default `5`).
    #[serde(default = "default_max_redirects")]
    pub max_redirects: u8,
    /// Host UIDs permitted to connect to `fetch.sock` and `admin.sock` (default `[0]`).
    #[serde(default = "default_allowed_uids")]
    pub allowed_peer_uids: Vec<u32>,
    /// Optional path to an extra PEM root certificate bundle (read before seccomp install).
    #[serde(default)]
    pub extra_ca_bundle: Option<PathBuf>,
    /// Optional Unix domain socket path for `terraned`'s domain-partitioned REAPI v2
    /// CAS + ActionCache backing [`TerraneFetchBlobStore`].
    #[serde(default)]
    pub terrane_reapi_socket: Option<PathBuf>,
    /// Optional IPv4 sandbox subnet CIDR (e.g. `"10.200.0.0/16"`) blocked as
    /// an outbound destination and verified on accepted `CONNECT` peer IPs.
    #[serde(default)]
    pub sandbox_subnet: Option<String>,
    /// Additional IPv4 CIDRs unconditionally denied for every outbound request.
    #[serde(default)]
    pub denied_cidrs: Vec<String>,
    /// Optional DNS hostname suffixes denied for guest-supplied `CONNECT` and
    /// arbitrary URL fetches. When omitted, defaults to
    /// [`policy::DEFAULT_DENIED_HOST_SUFFIXES`].
    #[serde(default)]
    pub denied_host_suffixes: Option<Vec<String>>,
    /// Host-level egress mode (`cache-only`, `mirror-by-hash-only`, or `attenuated-network`).
    #[serde(default)]
    pub egress: FetchEgressMode,
}

fn default_fetch_socket() -> PathBuf {
    PathBuf::from("/run/aos-net-proxy/fetch.sock")
}

fn default_admin_socket() -> PathBuf {
    PathBuf::from("/run/aos-net-proxy/admin.sock")
}

fn default_cache_dir() -> PathBuf {
    PathBuf::from("/var/lib/aos-net-proxy/cache")
}

const fn default_cache_max_bytes() -> u64 {
    DEFAULT_DISK_CACHE_MAX_BYTES
}

const fn default_max_fetch_bytes() -> u64 {
    fetch::DEFAULT_MAX_FETCH_BYTES
}

const fn default_max_redirects() -> u8 {
    fetch::DEFAULT_MAX_REDIRECTS
}

fn default_allowed_uids() -> Vec<u32> {
    vec![0]
}

impl Default for NetProxyDaemonConfig {
    fn default() -> Self {
        Self {
            listen_tcp: None,
            fetch_socket: default_fetch_socket(),
            admin_socket: default_admin_socket(),
            cache_dir: default_cache_dir(),
            cache_max_bytes: default_cache_max_bytes(),
            max_fetch_bytes: default_max_fetch_bytes(),
            max_redirects: default_max_redirects(),
            allowed_peer_uids: default_allowed_uids(),
            extra_ca_bundle: None,
            terrane_reapi_socket: None,
            sandbox_subnet: None,
            denied_cidrs: Vec::new(),
            denied_host_suffixes: None,
            egress: FetchEgressMode::CacheOnly,
        }
    }
}

static BIND_UMASK_LOCK: Mutex<()> = Mutex::new(());

struct UmaskGuard {
    prev: libc::mode_t,
}

impl UmaskGuard {
    fn restrict(mask: libc::mode_t) -> Self {
        // SAFETY: caller holds `BIND_UMASK_LOCK` and `Drop` always restores `prev`.
        let prev = unsafe { libc::umask(mask) };
        Self { prev }
    }
}

impl Drop for UmaskGuard {
    fn drop(&mut self) {
        // SAFETY: restoring the exact previous process umask saved by `restrict`.
        let _ = unsafe { libc::umask(self.prev) };
    }
}

/// Top-level multi-listener server wiring [`PolicyRegistry`], [`FetchProxy`],
/// and [`ConnectProxy`] together.
pub struct NetProxyServer {
    /// Live sandbox policy registry shared between `admin.sock` and `ConnectProxy`.
    pub registry: Arc<PolicyRegistry>,
    /// Shared content-addressed fetch pipeline.
    pub fetch_proxy: Arc<FetchProxy>,
    /// Shared `SO_MARK`-authenticated `CONNECT` and plain HTTP proxy.
    pub connect_proxy: Arc<ConnectProxy>,
    /// Kernel peer authenticator.
    pub peer_auth: Arc<dyn PeerAuthenticator>,
}

impl NetProxyServer {
    /// Binds a Unix socket cleanly without a world-accessible TOCTOU window:
    /// ensures the parent directory is non-world-accessible (`0o700` for
    /// owner-only sockets or `0o750` when group bits are requested), binds
    /// under a temporary `0o177` umask, and applies `mode & 0o770`.
    ///
    /// # Errors
    /// Returns [`ProxyError::Ipc`] if directory creation, binding, or chmod fails.
    pub fn bind_unix_socket(path: &Path, mode: u32) -> Result<UnixListener, ProxyError> {
        let safe_mode = mode & 0o770;
        let dir_mode = if (safe_mode & 0o070) != 0 {
            0o750
        } else {
            0o700
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            if let Ok(meta) = std::fs::symlink_metadata(parent) {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(ProxyError::Ipc {
                        message: format!(
                            "socket parent {} must be a real directory",
                            parent.display()
                        ),
                    });
                }
                if (meta.mode() & 0o007) != 0 {
                    // Best-effort tighten world bits when owned by current euid.
                    let _ = std::fs::set_permissions(
                        parent,
                        std::fs::Permissions::from_mode(meta.mode() & 0o770),
                    );
                }
            } else {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(dir_mode)
                    .create(parent)
                    .map_err(|err| ProxyError::Ipc {
                        message: format!("mkdir {}: {err}", parent.display()),
                    })?;
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(dir_mode))
                    .map_err(|err| ProxyError::Ipc {
                        message: format!("chmod {}: {err}", parent.display()),
                    })?;
            }
        }
        let _ = std::fs::remove_file(path);

        // Bind under `umask(0o077)` with an RAII guard so the socket inode is
        // never born group- or world-accessible (and concurrent directory
        // creations keep owner execute bits intact even across panics).
        let listener = {
            let _lock = BIND_UMASK_LOCK.lock().unwrap_or_else(|p| p.into_inner());
            let _umask = UmaskGuard::restrict(0o077);
            UnixListener::bind(path).map_err(|err| ProxyError::Ipc {
                message: format!("bind {}: {err}", path.display()),
            })?
        };

        std::fs::set_permissions(path, std::fs::Permissions::from_mode(safe_mode)).map_err(
            |err| ProxyError::Ipc {
                message: format!("chmod {}: {err}", path.display()),
            },
        )?;
        Ok(listener)
    }

    /// Runs `admin.sock`, `fetch.sock`, and optional TCP `CONNECT` proxy
    /// listeners concurrently until `shutdown_rx` becomes `true`.
    ///
    /// # Errors
    /// Returns [`ProxyError`] if any listener exits with a fatal error.
    pub async fn run(
        self,
        admin_listener: UnixListener,
        fetch_listener: UnixListener,
        tcp_listener: Option<TcpListener>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), ProxyError> {
        let admin_task = tokio::spawn(serve_admin_socket(
            admin_listener,
            Arc::clone(&self.registry),
            Arc::clone(&self.peer_auth),
            shutdown_rx.clone(),
        ));
        let fetch_task = tokio::spawn(serve_fetch_socket(
            fetch_listener,
            Arc::clone(&self.fetch_proxy),
            Arc::clone(&self.peer_auth),
            shutdown_rx.clone(),
        ));

        let tcp_task = tcp_listener.map(|listener| {
            tokio::spawn(Arc::clone(&self.connect_proxy).serve(listener, shutdown_rx.clone()))
        });

        let admin_res = admin_task.await.map_err(|err| ProxyError::Ipc {
            message: format!("admin task panicked: {err}"),
        })?;
        let fetch_res = fetch_task.await.map_err(|err| ProxyError::Ipc {
            message: format!("fetch task panicked: {err}"),
        })?;
        if let Some(t) = tcp_task {
            let tcp_res = t.await.map_err(|err| ProxyError::Transport {
                message: format!("connect proxy task panicked: {err}"),
            })?;
            tcp_res?;
        }
        admin_res?;
        fetch_res?;
        Ok(())
    }

    /// Builds a production [`NetProxyServer`] from [`NetProxyDaemonConfig`].
    ///
    /// Loads CA root certificates before returning so the caller can install
    /// seccomp immediately after binding sockets.
    ///
    /// # Errors
    /// Returns [`ProxyError`] if storage or TLS initialization fails.
    pub fn from_config(cfg: &NetProxyDaemonConfig) -> Result<Self, ProxyError> {
        let extra_root_pem = match &cfg.extra_ca_bundle {
            Some(path) => Some(std::fs::read(path).map_err(|err| ProxyError::Transport {
                message: format!("read extra CA bundle {}: {err}", path.display()),
            })?),
            None => None,
        };

        let sandbox_subnet = match &cfg.sandbox_subnet {
            Some(raw) => Some(Cidr::parse(raw).ok_or_else(|| ProxyError::PolicyDenied {
                reason: format!("invalid `sandboxSubnet` CIDR `{raw}`"),
            })?),
            None => Some(DEFAULT_SANDBOX_SUBNET),
        };

        let disk_store = DiskFetchBlobStore::new(cfg.cache_dir.clone(), cfg.cache_max_bytes)?;
        let store: Arc<dyn FetchBlobStore> = match &cfg.terrane_reapi_socket {
            Some(reapi_sock) => {
                let backend: Arc<dyn TerraneCasBackend> =
                    Arc::new(H2UnixTerraneCasBackend::new(reapi_sock.clone()));
                Arc::new(
                    TerraneFetchBlobStore::new(disk_store, backend)
                        .with_max_blob_bytes(cfg.max_fetch_bytes),
                )
            }
            None => Arc::new(disk_store),
        };
        let http: Arc<dyn HttpClient> = Arc::new(HyperPinnedHttpClient::new(HyperPoolConfig {
            extra_root_pem,
            ..HyperPoolConfig::default()
        })?);
        let dns: Arc<dyn DnsResolver> = Arc::new(TokioDnsResolver);
        let dialer: Arc<dyn TcpDialer> = Arc::new(TokioPinnedTcpDialer);
        let mut parsed_denied_cidrs = Vec::with_capacity(cfg.denied_cidrs.len());
        for raw in &cfg.denied_cidrs {
            let cidr = Cidr::parse(raw).ok_or_else(|| ProxyError::PolicyDenied {
                reason: format!("invalid `deniedCidrs` CIDR `{raw}`"),
            })?;
            parsed_denied_cidrs.push(cidr);
        }

        let mut raw_authorizer = SandboxNetworkAuthorizer::from_host(sandbox_subnet);
        if !parsed_denied_cidrs.is_empty() {
            raw_authorizer = raw_authorizer.with_denied_cidrs(parsed_denied_cidrs);
        }
        if let Some(suffixes) = &cfg.denied_host_suffixes {
            raw_authorizer = raw_authorizer.with_denied_host_suffixes(suffixes);
        }
        let authorizer: Arc<dyn EgressAuthorizer> = Arc::new(raw_authorizer);
        let mirror_auth: Arc<dyn MirrorAuthProvider> = Arc::new(NoopMirrorAuth);
        let observer: Arc<dyn ProxyObserver> = Arc::new(TracingObserver);
        let peer_auth: Arc<dyn PeerAuthenticator> = Arc::new(KernelPeerAuthenticator::new(
            cfg.allowed_peer_uids.iter().copied(),
            aos_sandbox_core::host_policy::MIN_UID_BASE as u32,
        ));

        let registry = Arc::new(PolicyRegistry::with_http_client(Arc::clone(&http)));
        let fetch_proxy = Arc::new(FetchProxy::new(
            FetchProxyConfig {
                mode: cfg.egress.clone(),
                max_bytes: cfg.max_fetch_bytes,
                max_redirects: cfg.max_redirects,
                raw_staging_dir: Some(cfg.cache_dir.join(".staging")),
                ..FetchProxyConfig::default()
            },
            Arc::clone(&authorizer),
            Arc::clone(&dns),
            Arc::clone(&http),
            store,
            mirror_auth,
            Arc::clone(&observer),
        ));
        fetch_proxy.attach_policy_registry(&registry);
        let connect_proxy = Arc::new(ConnectProxy::new(
            ConnectProxyConfig {
                mode: cfg.egress.clone(),
                head_timeout: connect::DEFAULT_HEAD_TIMEOUT,
                sni_timeout: connect::DEFAULT_SNI_TIMEOUT,
                dial_timeout: Duration::from_secs(10),
                tunnel_idle_timeout: connect::DEFAULT_TUNNEL_IDLE_TIMEOUT,
                tunnel_max_lifetime: connect::DEFAULT_TUNNEL_MAX_LIFETIME,
                plain_http_max_duration: connect::DEFAULT_PLAIN_HTTP_MAX_DURATION,
                max_connections: connect::DEFAULT_MAX_CONNECTIONS,
                max_tunnels: connect::DEFAULT_MAX_CONNECT_TUNNELS,
                max_tunnels_per_sandbox: connect::DEFAULT_MAX_TUNNELS_PER_SANDBOX,
                plain_http_max_bytes: connect::DEFAULT_PLAIN_HTTP_MAX_BYTES,
                sandbox_subnet,
            },
            Arc::clone(&registry),
            Arc::clone(&peer_auth),
            authorizer,
            dns,
            dialer,
            http,
            observer,
        ));

        Ok(Self {
            registry,
            fetch_proxy,
            connect_proxy,
            peer_auth,
        })
    }
}

/// Default structured `tracing` [`ProxyObserver`] used by the `aos-net-proxy` binary.
#[derive(Debug, Default, Clone, Copy)]
pub struct TracingObserver;

impl ProxyObserver for TracingObserver {
    fn record(&self, event: ProxyAuditEvent) {
        match event {
            ProxyAuditEvent::CacheHit {
                sandbox_id,
                domain,
                hash_alg,
            } => {
                tracing::debug!(
                    ?sandbox_id,
                    domain = %domain,
                    alg = hash_alg.as_str(),
                    "fetch cache hit"
                );
            }
            ProxyAuditEvent::MirrorFetchSucceeded {
                sandbox_id,
                domain,
                mirror,
                bytes,
            } => {
                tracing::info!(
                    ?sandbox_id,
                    domain = %domain,
                    mirror = %mirror,
                    bytes,
                    "mirror fetch succeeded"
                );
            }
            ProxyAuditEvent::UpstreamFetchSucceeded {
                sandbox_id,
                domain,
                pinned_addr,
                redirects,
                bytes,
            } => {
                tracing::info!(
                    ?sandbox_id,
                    domain = %domain,
                    %pinned_addr,
                    redirects,
                    bytes,
                    "upstream fetch succeeded"
                );
            }
            ProxyAuditEvent::ConnectTunnelClosed {
                sandbox_id,
                domain,
                host,
                port,
                pinned_addr,
                bytes_tx,
                bytes_rx,
                revoked,
            } => {
                tracing::info!(
                    sandbox_id,
                    domain = %domain,
                    host = %host,
                    port,
                    %pinned_addr,
                    bytes_tx,
                    bytes_rx,
                    revoked,
                    "connect tunnel closed"
                );
            }
            ProxyAuditEvent::PolicyDenied {
                sandbox_id,
                domain,
                reason,
            } => {
                tracing::warn!(
                    ?sandbox_id,
                    domain = %domain,
                    reason = %reason,
                    "proxy policy denied"
                );
            }
            ProxyAuditEvent::HashMismatch {
                sandbox_id,
                domain,
                hash_alg,
            } => {
                tracing::warn!(
                    ?sandbox_id,
                    domain = %domain,
                    alg = hash_alg.as_str(),
                    "fetch digest mismatch"
                );
            }
        }
    }
}
