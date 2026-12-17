//! Credential-free `HTTP CONNECT` and plain HTTP `GET`/`HEAD` proxy server
//! authenticated via kernel `SO_MARK` ([`PeerAuthenticator::authenticate_tcp`]).
//!
//! For every accepted TCP connection:
//! 1. Acquire a pre-spawn global connection slot (`max_connections`) so floods
//!    cannot spawn unbounded Tokio tasks.
//! 2. Authenticate the requesting sandbox ID via `SO_MARK` and verify the
//!    accepted peer source IP against the sandbox's registered `assigned_ip`
//!    and `sandbox_subnet` (fail-closed on any mismatch).
//! 3. Acquire global + per-sandbox concurrency permits (`max_tunnels` and
//!    `max_tunnels_per_sandbox`) for both `CONNECT` and plain HTTP requests.
//! 4. Parse and validate a bounded HTTP/1.0 or HTTP/1.1 request head
//!    (`<= 16 KiB`, `5 s` deadline), preserving any pipelined bytes past
//!    `\r\n\r\n`, verifying `Host` against the target authority, and rejecting
//!    `Transfer-Encoding` or non-zero `Content-Length`.
//! 5. Dispatch either:
//!    - `CONNECT host:port HTTP/1.1`: reject IP-literal targets when
//!      `require_sni_match` is enabled -> enforce hostname allowlist + taint +
//!      DNS + IP pinning -> dial pinned upstream via [`TcpDialer`] -> reply
//!      `200 Connection Established` -> peek client TLS `ClientHello` SNI
//!      (`sni.rs`) when `require_sni_match` is set and reject mismatches BEFORE
//!      forwarding a single byte upstream -> splice bidirectionally while racing
//!      live [`PolicyRegistry`] revocation (`aos-sandbox deny` / `stop`), idle
//!      timeout, and total lifetime timeout.
//!    - Plain `GET`/`HEAD http://...`: reject non-`http://` schemes -> enforce
//!      the exact same policy + DNS + IP-pinning checks -> forward via the
//!      pooled [`HttpClient`] while racing live [`PolicyRegistry`] revocation
//!      and a total transfer deadline during both response head and body streaming.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use aos_sandbox_core::addr::Cidr;
use aos_sandbox_core::net_proxy::HttpScheme;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use super::admin::PolicyRegistry;
use super::policy::{
    DEFAULT_SANDBOX_SUBNET, EgressAuthorizer, FetchEgressMode, SandboxProxyPolicy, canonical_ip,
    egress_class_for_domain, parse_target_url,
};
use super::sni::{MAX_CLIENT_HELLO_BYTES, SniParseOutcome, parse_client_hello_sni};
use super::traits::{
    DnsResolver, HttpClient, PeerAuthenticator, PeerIdentity, PinnedHttpRequest, ProxyAuditEvent,
    ProxyError, ProxyObserver, TcpDialer,
};

/// Maximum HTTP/1.1 proxy request header block size (`16 KiB`).
pub const MAX_PROXY_HEADER_BYTES: usize = 16 * 1024;
/// Default deadline to read the client's `CONNECT` / HTTP request head (`5 s`).
pub const DEFAULT_HEAD_TIMEOUT: Duration = Duration::from_secs(5);
/// Default deadline to receive the TLS `ClientHello` record for SNI verification (`5 s`).
pub const DEFAULT_SNI_TIMEOUT: Duration = Duration::from_secs(5);
/// Default upstream TCP connect timeout (`10 s`).
pub const DEFAULT_CONNECT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Default idle timeout on a `CONNECT` tunnel (`5 min`).
pub const DEFAULT_TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Default maximum lifetime of a single `CONNECT` tunnel (`30 min`).
pub const DEFAULT_TUNNEL_MAX_LIFETIME: Duration = Duration::from_secs(1800);
/// Default total transfer deadline for a plain HTTP proxy request (`5 min`).
pub const DEFAULT_PLAIN_HTTP_MAX_DURATION: Duration = Duration::from_secs(300);
/// Default maximum concurrent accepted TCP connections before pre-spawn rejection.
pub const DEFAULT_MAX_CONNECTIONS: usize = 512;
/// Default maximum concurrent `CONNECT` / plain HTTP requests across the host.
pub const DEFAULT_MAX_CONNECT_TUNNELS: usize = 256;
/// Default maximum concurrent `CONNECT` / plain HTTP requests per sandbox.
pub const DEFAULT_MAX_TUNNELS_PER_SANDBOX: usize = 32;
/// Default maximum payload bytes for plain HTTP proxy `GET` (`256 MiB`).
pub const DEFAULT_PLAIN_HTTP_MAX_BYTES: u64 = 256 * 1024 * 1024;

/// Configuration for [`ConnectProxy`].
#[derive(Debug, Clone)]
pub struct ConnectProxyConfig {
    /// Host-level egress mode (governs `allow_ipv6`, `allow_http`, and tainted CIDR).
    pub mode: FetchEgressMode,
    /// Deadline to read the initial HTTP/1.1 request head.
    pub head_timeout: Duration,
    /// Deadline to peek TLS `ClientHello` SNI after `200 Connection Established`.
    pub sni_timeout: Duration,
    /// Timeout for dialing the pinned upstream TCP endpoint.
    pub dial_timeout: Duration,
    /// Maximum idle period with zero bytes transferred in either direction on a `CONNECT` tunnel.
    pub tunnel_idle_timeout: Duration,
    /// Maximum total duration of one `CONNECT` tunnel.
    pub tunnel_max_lifetime: Duration,
    /// Maximum total duration of one plain HTTP `GET`/`HEAD` transfer.
    pub plain_http_max_duration: Duration,
    /// Maximum concurrent accepted TCP connections globally (enforced pre-spawn).
    pub max_connections: usize,
    /// Maximum concurrent `CONNECT` / plain HTTP requests globally.
    pub max_tunnels: usize,
    /// Maximum concurrent `CONNECT` / plain HTTP requests per sandbox.
    pub max_tunnels_per_sandbox: usize,
    /// Maximum response payload bytes forwarded for plain HTTP `GET`.
    pub plain_http_max_bytes: u64,
    /// Optional expected sandbox IPv4 subnet verified against accepted TCP peer IPs.
    pub sandbox_subnet: Option<Cidr>,
}

impl Default for ConnectProxyConfig {
    fn default() -> Self {
        Self {
            mode: FetchEgressMode::CacheOnly,
            head_timeout: DEFAULT_HEAD_TIMEOUT,
            sni_timeout: DEFAULT_SNI_TIMEOUT,
            dial_timeout: DEFAULT_CONNECT_DIAL_TIMEOUT,
            tunnel_idle_timeout: DEFAULT_TUNNEL_IDLE_TIMEOUT,
            tunnel_max_lifetime: DEFAULT_TUNNEL_MAX_LIFETIME,
            plain_http_max_duration: DEFAULT_PLAIN_HTTP_MAX_DURATION,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_tunnels: DEFAULT_MAX_CONNECT_TUNNELS,
            max_tunnels_per_sandbox: DEFAULT_MAX_TUNNELS_PER_SANDBOX,
            plain_http_max_bytes: DEFAULT_PLAIN_HTTP_MAX_BYTES,
            sandbox_subnet: Some(DEFAULT_SANDBOX_SUBNET),
        }
    }
}

/// Shared multi-tenant `HTTP CONNECT` and plain HTTP proxy.
pub struct ConnectProxy {
    config: ConnectProxyConfig,
    registry: Arc<PolicyRegistry>,
    peer_auth: Arc<dyn PeerAuthenticator>,
    authorizer: Arc<dyn EgressAuthorizer>,
    dns: Arc<dyn DnsResolver>,
    dialer: Arc<dyn TcpDialer>,
    http: Arc<dyn HttpClient>,
    observer: Arc<dyn ProxyObserver>,
    conn_sem: Arc<Semaphore>,
    tunnel_sem: Arc<Semaphore>,
    per_sandbox_sems: Arc<std::sync::Mutex<BTreeMap<u64, Arc<Semaphore>>>>,
}

impl ConnectProxy {
    /// Constructs a [`ConnectProxy`] with pluggable kernel auth, policy, DNS,
    /// pinned dialer, and pooled HTTP client dependencies.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: ConnectProxyConfig,
        registry: Arc<PolicyRegistry>,
        peer_auth: Arc<dyn PeerAuthenticator>,
        authorizer: Arc<dyn EgressAuthorizer>,
        dns: Arc<dyn DnsResolver>,
        dialer: Arc<dyn TcpDialer>,
        http: Arc<dyn HttpClient>,
        observer: Arc<dyn ProxyObserver>,
    ) -> Self {
        let conn_permits = config.max_connections.max(1);
        let tunnel_permits = config.max_tunnels.max(1);
        let per_sandbox_sems = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
        let weak_sems = Arc::downgrade(&per_sandbox_sems);
        registry.on_remove(move |sandbox_id| {
            if let Some(sems) = weak_sems.upgrade()
                && let Ok(mut map) = sems.lock()
            {
                map.remove(&sandbox_id);
            }
        });
        Self {
            config,
            registry,
            peer_auth,
            authorizer,
            dns,
            dialer,
            http,
            observer,
            conn_sem: Arc::new(Semaphore::new(conn_permits)),
            tunnel_sem: Arc::new(Semaphore::new(tunnel_permits)),
            per_sandbox_sems,
        }
    }

    /// Returns the number of per-sandbox semaphore entries currently tracked.
    #[must_use]
    pub fn tracked_sandbox_semaphores(&self) -> usize {
        self.per_sandbox_sems.lock().map_or(0, |map| map.len())
    }

    /// Accepts TCP connections on `listener`, enforces the pre-spawn global
    /// connection cap, authenticates each via `SO_MARK` and peer source IP,
    /// and serves `CONNECT` / plain HTTP until `shutdown_rx` becomes `true`.
    ///
    /// # Errors
    /// Returns [`ProxyError::Transport`] on fatal listener accept failure.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), ProxyError> {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let (stream, peer) = accepted.map_err(|err| ProxyError::Transport {
                        message: format!("accept proxy TCP: {err}"),
                    })?;
                    let _ = stream.set_nodelay(true);

                    // Drop rejected sockets immediately without awaiting an HTTP
                    // write inline so slow/flooding peers cannot head-of-line
                    // block the shared accept loop.
                    let Ok(conn_permit) = self.conn_sem.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };

                    let sandbox_id = match self.peer_auth.authenticate_tcp(stream.as_fd()) {
                        Ok(PeerIdentity::Sandbox(id)) => id,
                        Ok(PeerIdentity::HostBroker { .. }) | Err(_) => {
                            drop(stream);
                            continue;
                        }
                    };

                    let proxy = Arc::clone(&self);
                    tokio::spawn(async move {
                        let _conn_permit = conn_permit;
                        let _ = proxy
                            .handle_authenticated_stream_with_peer(
                                sandbox_id,
                                Some(peer.ip()),
                                stream,
                            )
                            .await;
                    });
                }
            }
        }
        Ok(())
    }

    /// Serves a single already-authenticated bidirectional stream without a
    /// peer socket IP (used by deterministic in-memory unit tests over
    /// `tokio::io::duplex`).
    ///
    /// # Errors
    /// Returns [`ProxyError`] when policy denies the request or transport fails.
    pub async fn handle_authenticated_stream<S>(
        &self,
        sandbox_id: u64,
        client: S,
    ) -> Result<(), ProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        self.handle_authenticated_stream_with_peer(sandbox_id, None, client)
            .await
    }

    /// Serves a single already-authenticated bidirectional stream while
    /// enforcing optional `peer_ip` verification against `policy.assigned_ip`
    /// and `config.sandbox_subnet`.
    ///
    /// # Errors
    /// Returns [`ProxyError`] when peer IP verification or policy denies the
    /// request, concurrency limits are exceeded, or transport fails.
    pub async fn handle_authenticated_stream_with_peer<S>(
        &self,
        sandbox_id: u64,
        peer_ip: Option<IpAddr>,
        mut client: S,
    ) -> Result<(), ProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let Some((policy, init_gen, revoke_rx)) = self.registry.get(sandbox_id).await else {
            let _ = write_http_error(
                &mut client,
                403,
                "Forbidden",
                "sandbox has no active proxy policy",
            )
            .await;
            self.observer.record(ProxyAuditEvent::PolicyDenied {
                sandbox_id: Some(sandbox_id),
                domain: "unknown".to_string(),
                reason: "sandbox policy not registered".to_string(),
            });
            return Err(ProxyError::PeerAuthFailed {
                reason: format!("sandbox {sandbox_id} not registered in PolicyRegistry"),
            });
        };

        if let Some(raw_peer_ip) = peer_ip {
            let canon_peer = canonical_ip(raw_peer_ip);
            if let Some(expected_ip) = policy.assigned_ip
                && canon_peer != IpAddr::V4(expected_ip)
            {
                let _ = write_http_error(
                    &mut client,
                    403,
                    "Forbidden",
                    "peer IP does not match registered sandbox address",
                )
                .await;
                let reason = format!(
                    "peer IP `{canon_peer}` does not match sandbox {sandbox_id} assigned IP `{expected_ip}`"
                );
                self.observer.record(ProxyAuditEvent::PolicyDenied {
                    sandbox_id: Some(sandbox_id),
                    domain: policy.disclosure_domain.clone(),
                    reason: reason.clone(),
                });
                return Err(ProxyError::PeerAuthFailed { reason });
            }
            if let Some(subnet) = self.config.sandbox_subnet {
                let in_subnet =
                    matches!(canon_peer, IpAddr::V4(v4) if subnet.contains(u32::from(v4)));
                if !in_subnet {
                    let _ = write_http_error(
                        &mut client,
                        403,
                        "Forbidden",
                        "peer IP outside sandbox subnet",
                    )
                    .await;
                    let reason = format!(
                        "peer IP `{canon_peer}` outside configured sandbox subnet `{}`",
                        subnet.format()
                    );
                    self.observer.record(ProxyAuditEvent::PolicyDenied {
                        sandbox_id: Some(sandbox_id),
                        domain: policy.disclosure_domain.clone(),
                        reason: reason.clone(),
                    });
                    return Err(ProxyError::PeerAuthFailed { reason });
                }
            }
        }

        let _permits = match self.acquire_request_permits(sandbox_id).await {
            Ok(p) => p,
            Err(err) => {
                let _ = write_http_error(
                    &mut client,
                    503,
                    "Service Unavailable",
                    "proxy concurrency limit reached",
                )
                .await;
                return Err(err);
            }
        };

        let parsed = match read_request_head(&mut client, self.config.head_timeout).await {
            Ok(h) => h,
            Err(err) => {
                let _ =
                    write_http_error(&mut client, 400, "Bad Request", "malformed request").await;
                return Err(err);
            }
        };

        match parsed.method.as_str() {
            "CONNECT" => {
                self.handle_connect(&policy, init_gen, revoke_rx, parsed, client)
                    .await
            }
            "GET" | "HEAD" => {
                self.handle_plain_http(&policy, init_gen, revoke_rx, parsed, client)
                    .await
            }
            other => {
                let _ = write_http_error(
                    &mut client,
                    405,
                    "Method Not Allowed",
                    "only CONNECT, GET, and HEAD are supported",
                )
                .await;
                Err(ProxyError::PolicyDenied {
                    reason: format!("unsupported proxy method `{other}`"),
                })
            }
        }
    }

    async fn acquire_request_permits(
        &self,
        sandbox_id: u64,
    ) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit), ProxyError> {
        let global_permit = self.tunnel_sem.clone().try_acquire_owned().map_err(|_| {
            ProxyError::ConcurrencyLimitExceeded {
                reason: "global CONNECT/HTTP proxy limit reached".to_string(),
            }
        })?;
        let sbx_sem = {
            let mut map = self
                .per_sandbox_sems
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            Arc::clone(map.entry(sandbox_id).or_insert_with(|| {
                Arc::new(Semaphore::new(self.config.max_tunnels_per_sandbox.max(1)))
            }))
        };
        let sbx_permit =
            sbx_sem
                .try_acquire_owned()
                .map_err(|_| ProxyError::ConcurrencyLimitExceeded {
                    reason: format!("sandbox {sandbox_id} proxy concurrency limit reached"),
                })?;
        Ok((global_permit, sbx_permit))
    }

    async fn handle_connect<S>(
        &self,
        policy: &SandboxProxyPolicy,
        init_gen: u64,
        mut revoke_rx: watch::Receiver<u64>,
        parsed: ParsedRequestHead,
        mut client: S,
    ) -> Result<(), ProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let (host, port) = match parse_connect_authority(&parsed.target) {
            Ok(hp) => hp,
            Err(err) => {
                let _ = write_http_error(&mut client, 400, "Bad Request", "invalid CONNECT target")
                    .await;
                return Err(err);
            }
        };

        if let Err(err) = validate_host_header(
            &parsed.version,
            parsed.host_header.as_deref(),
            &host,
            port,
            None,
        ) {
            let _ = write_http_error(&mut client, 400, "Bad Request", "invalid Host header").await;
            return Err(err);
        }

        let literal_ip = host.parse::<IpAddr>().ok();

        // Fail-closed: IP-literal CONNECT targets cannot satisfy TLS hostname
        // SNI verification (RFC 6066 forbids IP literals in SNI), so reject
        // outright when `require_sni_match` is enabled.
        if policy.require_sni_match && literal_ip.is_some() {
            let err = ProxyError::PolicyDenied {
                reason: format!(
                    "IP-literal CONNECT target `{host}:{port}` rejected when require_sni_match is enabled"
                ),
            };
            let _ = write_http_error(
                &mut client,
                403,
                "Forbidden",
                "IP-literal CONNECT rejected by SNI policy",
            )
            .await;
            self.observer.record(ProxyAuditEvent::PolicyDenied {
                sandbox_id: Some(policy.sandbox_id),
                domain: policy.disclosure_domain.clone(),
                reason: err.to_string(),
            });
            return Err(err);
        }

        // Pre-dial authorization (CONNECT enabled, hostname allowlist, DNS, taint, mode).
        // Pass `Some(&host)` for the pre-dial check because the TLS ClientHello
        // arrives only after `200 Connection Established`; the real observed SNI
        // is verified below before any payload byte is forwarded upstream.
        if let Err(err) = self.authorizer.authorize_connect(
            policy,
            &self.config.mode,
            &host,
            port,
            literal_ip.is_some(),
            Some(&host),
        ) {
            let _ =
                write_http_error(&mut client, 403, "Forbidden", "CONNECT denied by policy").await;
            self.observer.record(ProxyAuditEvent::PolicyDenied {
                sandbox_id: Some(policy.sandbox_id),
                domain: policy.disclosure_domain.clone(),
                reason: err.to_string(),
            });
            return Err(err);
        }

        // Resolve & validate EVERY returned IP before dialing (fail-closed anti-SSRF).
        let fetch_ctx = policy.to_fetch_context();
        let candidates = if let Some(ip) = literal_ip {
            vec![SocketAddr::new(ip, port)]
        } else {
            match self.dns.resolve(&host, port).await {
                Ok(addrs) => addrs,
                Err(err) => {
                    let _ = write_http_error(&mut client, 502, "Bad Gateway", "DNS lookup failed")
                        .await;
                    return Err(err);
                }
            }
        };

        let mut pinned_addr = None;
        for addr in candidates {
            if let Err(err) =
                self.authorizer
                    .authorize_resolved_addr(&fetch_ctx, &self.config.mode, addr, None)
            {
                let _ = write_http_error(
                    &mut client,
                    403,
                    "Forbidden",
                    "resolved address denied by policy",
                )
                .await;
                self.observer.record(ProxyAuditEvent::PolicyDenied {
                    sandbox_id: Some(policy.sandbox_id),
                    domain: policy.disclosure_domain.clone(),
                    reason: err.to_string(),
                });
                return Err(err);
            }
            if pinned_addr.is_none() {
                pinned_addr = Some(addr);
            }
        }
        let Some(pinned_addr) = pinned_addr else {
            let _ =
                write_http_error(&mut client, 502, "Bad Gateway", "no authorized addresses").await;
            return Err(ProxyError::Dns {
                host,
                message: "no authorized addresses".to_string(),
            });
        };

        // Dial pinned upstream TCP connection directly (zero DNS, SO_MARK=0).
        let mut upstream = match self
            .dialer
            .dial_pinned(pinned_addr, self.config.dial_timeout)
            .await
        {
            Ok(s) => s,
            Err(err) => {
                let _ =
                    write_http_error(&mut client, 502, "Bad Gateway", "upstream dial failed").await;
                return Err(err);
            }
        };

        // Tunnel established — inform client.
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|err| ProxyError::Transport {
                message: format!("write 200 CONNECT response: {err}"),
            })?;
        client.flush().await.map_err(|err| ProxyError::Transport {
            message: format!("flush 200 CONNECT response: {err}"),
        })?;

        // Retain any pipelined bytes sent immediately after `\r\n\r\n`.
        let mut pre_buffered = parsed.leftover;

        // Peek TLS ClientHello SNI before forwarding ANY payload bytes upstream
        // whenever `require_sni_match` is enabled.
        if policy.require_sni_match {
            let observed_sni =
                match peek_tls_sni(&mut client, &mut pre_buffered, self.config.sni_timeout).await {
                    Ok(sni) => sni,
                    Err(err) => {
                        self.observer.record(ProxyAuditEvent::PolicyDenied {
                            sandbox_id: Some(policy.sandbox_id),
                            domain: policy.disclosure_domain.clone(),
                            reason: err.to_string(),
                        });
                        return Err(err);
                    }
                };
            if let Err(err) = self.authorizer.authorize_connect(
                policy,
                &self.config.mode,
                &host,
                port,
                false,
                observed_sni.as_deref(),
            ) {
                self.observer.record(ProxyAuditEvent::PolicyDenied {
                    sandbox_id: Some(policy.sandbox_id),
                    domain: policy.disclosure_domain.clone(),
                    reason: err.to_string(),
                });
                return Err(err);
            }
        }

        // Forward buffered ClientHello / pipelined bytes to upstream.
        let mut extra_tx = 0u64;
        if !pre_buffered.is_empty() {
            upstream
                .write_all(&pre_buffered)
                .await
                .map_err(|err| ProxyError::Transport {
                    message: format!("forward ClientHello: {err}"),
                })?;
            extra_tx = pre_buffered.len() as u64;
        }

        // Race bidirectional splice (with real idle timeout) against live
        // revocation (`aos-sandbox deny` / `stop`) and maximum tunnel lifetime.
        let tx_counter = Arc::new(AtomicU64::new(extra_tx));
        let rx_counter = Arc::new(AtomicU64::new(0));
        let mut revoked = false;
        let idle_timeout = self.config.tunnel_idle_timeout;
        let max_lifetime = self.config.tunnel_max_lifetime;

        let (mut c_read, mut c_write) = tokio::io::split(client);
        let (mut u_read, mut u_write) = tokio::io::split(upstream);

        let start = Instant::now();
        let last_activity_ms = Arc::new(AtomicU64::new(0));

        let c2u = copy_half(
            &mut c_read,
            &mut u_write,
            start,
            Arc::clone(&last_activity_ms),
            Arc::clone(&tx_counter),
        );
        let u2c = copy_half(
            &mut u_read,
            &mut c_write,
            start,
            Arc::clone(&last_activity_ms),
            Arc::clone(&rx_counter),
        );
        let idle_watch = wait_idle_timeout(start, Arc::clone(&last_activity_ms), idle_timeout);

        tokio::select! {
            _ = async { tokio::join!(c2u, u2c) } => {}
            _ = idle_watch => {}
            _ = wait_revocation(&mut revoke_rx, init_gen) => {
                revoked = true;
            }
            _ = tokio::time::sleep(max_lifetime) => {}
        }

        let _ = c_write.shutdown().await;
        let _ = u_write.shutdown().await;

        let bytes_tx = tx_counter.load(Ordering::Relaxed);
        let bytes_rx = rx_counter.load(Ordering::Relaxed);

        self.observer.record(ProxyAuditEvent::ConnectTunnelClosed {
            sandbox_id: policy.sandbox_id,
            domain: policy.disclosure_domain.clone(),
            host,
            port,
            pinned_addr,
            bytes_tx,
            bytes_rx,
            revoked,
        });

        Ok(())
    }

    async fn handle_plain_http<S>(
        &self,
        policy: &SandboxProxyPolicy,
        init_gen: u64,
        mut revoke_rx: watch::Receiver<u64>,
        parsed: ParsedRequestHead,
        mut client: S,
    ) -> Result<(), ProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        if !self.config.mode.allow_http() {
            let _ = write_http_error(
                &mut client,
                403,
                "Forbidden",
                "plain HTTP forwarding disabled by policy",
            )
            .await;
            return Err(ProxyError::PolicyDenied {
                reason: "plain HTTP proxy forwarding disabled".to_string(),
            });
        }

        let target = match parse_target_url(&parsed.target, true, self.config.mode.max_url_len()) {
            Ok(t) => t,
            Err(err) => {
                let _ = write_http_error(&mut client, 400, "Bad Request", "invalid HTTP URL").await;
                return Err(err);
            }
        };

        // Prevent host-side TLS termination via `GET https://...` on the plain HTTP proxy.
        if target.scheme != HttpScheme::Http {
            let err = ProxyError::PolicyDenied {
                reason: "plain HTTP proxy only forwards http:// targets; use CONNECT for HTTPS"
                    .to_string(),
            };
            let _ = write_http_error(
                &mut client,
                403,
                "Forbidden",
                "only http:// targets are allowed on plain HTTP proxy",
            )
            .await;
            self.observer.record(ProxyAuditEvent::PolicyDenied {
                sandbox_id: Some(policy.sandbox_id),
                domain: policy.disclosure_domain.clone(),
                reason: err.to_string(),
            });
            return Err(err);
        }

        if let Err(err) = validate_host_header(
            &parsed.version,
            parsed.host_header.as_deref(),
            &target.host,
            target.port,
            Some(80),
        ) {
            let _ = write_http_error(&mut client, 400, "Bad Request", "invalid Host header").await;
            return Err(err);
        }

        if policy.require_sni_match && target.literal_ip.is_some() {
            let err = ProxyError::PolicyDenied {
                reason: format!(
                    "IP-literal HTTP target `{}:{}` rejected when require_sni_match is enabled",
                    target.host, target.port
                ),
            };
            let _ = write_http_error(
                &mut client,
                403,
                "Forbidden",
                "IP-literal HTTP target rejected by hostname policy",
            )
            .await;
            self.observer.record(ProxyAuditEvent::PolicyDenied {
                sandbox_id: Some(policy.sandbox_id),
                domain: policy.disclosure_domain.clone(),
                reason: err.to_string(),
            });
            return Err(err);
        }

        if let Err(err) = self.authorizer.authorize_connect(
            policy,
            &self.config.mode,
            &target.host,
            target.port,
            target.literal_ip.is_some(),
            Some(&target.host),
        ) {
            let _ = write_http_error(
                &mut client,
                403,
                "Forbidden",
                "HTTP target denied by policy",
            )
            .await;
            self.observer.record(ProxyAuditEvent::PolicyDenied {
                sandbox_id: Some(policy.sandbox_id),
                domain: policy.disclosure_domain.clone(),
                reason: err.to_string(),
            });
            return Err(err);
        }

        let fetch_ctx = policy.to_fetch_context();
        let candidates = if let Some(ip) = target.literal_ip {
            vec![SocketAddr::new(ip, target.port)]
        } else {
            match self.dns.resolve(&target.host, target.port).await {
                Ok(addrs) => addrs,
                Err(err) => {
                    let _ = write_http_error(&mut client, 502, "Bad Gateway", "DNS lookup failed")
                        .await;
                    return Err(err);
                }
            }
        };
        let mut pinned_addr = None;
        for addr in candidates {
            if let Err(err) =
                self.authorizer
                    .authorize_resolved_addr(&fetch_ctx, &self.config.mode, addr, None)
            {
                let _ = write_http_error(&mut client, 403, "Forbidden", "address denied").await;
                return Err(err);
            }
            if pinned_addr.is_none() {
                pinned_addr = Some(addr);
            }
        }
        let Some(pinned_addr) = pinned_addr else {
            let _ = write_http_error(&mut client, 502, "Bad Gateway", "no addresses").await;
            return Err(ProxyError::Dns {
                host: target.host,
                message: "no authorized addresses".to_string(),
            });
        };

        let egress_class = egress_class_for_domain(&policy.disclosure_domain);
        let req = PinnedHttpRequest {
            method: parsed.method.clone(),
            url: target.url,
            scheme: target.scheme,
            host_header: target.host,
            pinned_addr,
            egress_class,
            extra_headers: Vec::new(),
            connect_timeout: self.config.dial_timeout,
            header_timeout: Duration::from_secs(30),
            read_timeout: Duration::from_secs(60),
            max_bytes: self.config.plain_http_max_bytes,
        };

        let deadline = tokio::time::Instant::now() + self.config.plain_http_max_duration;

        // Race response head against live revocation and total transfer deadline.
        let mut resp = tokio::select! {
            res = self.http.send(req) => match res {
                Ok(r) => r,
                Err(err) => {
                    let _ = write_http_error(&mut client, 502, "Bad Gateway", "upstream error").await;
                    return Err(err);
                }
            },
            _ = wait_revocation(&mut revoke_rx, init_gen) => {
                let _ = client.shutdown().await;
                return Err(ProxyError::PolicyDenied {
                    reason: "plain HTTP request severed by live policy revocation".to_string(),
                });
            }
            _ = tokio::time::sleep_until(deadline) => {
                let _ = write_http_error(&mut client, 504, "Gateway Timeout", "transfer deadline exceeded").await;
                return Err(ProxyError::Timeout {
                    stage: "total".to_string(),
                });
            }
        };

        let mut head_out = format!("HTTP/1.1 {} OK\r\nConnection: close\r\n", resp.status);
        if let Some(cl) = resp.content_length {
            head_out.push_str(&format!("Content-Length: {cl}\r\n"));
        }
        if let Some(ct) = &resp.content_type {
            head_out.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        if let Some(loc) = &resp.location {
            head_out.push_str(&format!("Location: {loc}\r\n"));
        }
        head_out.push_str("\r\n");

        tokio::select! {
            res = client.write_all(head_out.as_bytes()) => {
                res.map_err(|err| ProxyError::Transport {
                    message: format!("write plain HTTP response head: {err}"),
                })?;
            }
            _ = wait_revocation(&mut revoke_rx, init_gen) => {
                let _ = client.shutdown().await;
                return Err(ProxyError::PolicyDenied {
                    reason: "plain HTTP response severed by live policy revocation".to_string(),
                });
            }
            _ = tokio::time::sleep_until(deadline) => {
                let _ = client.shutdown().await;
                return Err(ProxyError::Timeout {
                    stage: "total".to_string(),
                });
            }
        }

        if parsed.method != "HEAD" {
            loop {
                let chunk_opt = tokio::select! {
                    next = resp.body.next_chunk() => next,
                    _ = wait_revocation(&mut revoke_rx, init_gen) => {
                        let _ = client.shutdown().await;
                        return Err(ProxyError::PolicyDenied {
                            reason: "plain HTTP body stream severed by live policy revocation".to_string(),
                        });
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        let _ = client.shutdown().await;
                        return Err(ProxyError::Timeout {
                            stage: "total".to_string(),
                        });
                    }
                };
                let Some(chunk_res) = chunk_opt else {
                    break;
                };
                let chunk = chunk_res?;
                tokio::select! {
                    res = client.write_all(&chunk) => {
                        res.map_err(|err| ProxyError::Transport {
                            message: format!("write plain HTTP response chunk: {err}"),
                        })?;
                    }
                    _ = wait_revocation(&mut revoke_rx, init_gen) => {
                        let _ = client.shutdown().await;
                        return Err(ProxyError::PolicyDenied {
                            reason: "plain HTTP body write severed by live policy revocation".to_string(),
                        });
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        let _ = client.shutdown().await;
                        return Err(ProxyError::Timeout {
                            stage: "total".to_string(),
                        });
                    }
                }
            }
        }
        let _ = client.shutdown().await;
        Ok(())
    }
}

async fn copy_half<R, W>(
    reader: &mut R,
    writer: &mut W,
    start: Instant,
    last_activity_ms: Arc<AtomicU64>,
    counter: Arc<AtomicU64>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = [0u8; 16 * 1024];
    while let Ok(n) = reader.read(&mut buf).await {
        if n == 0 {
            let _ = writer.shutdown().await;
            break;
        }
        let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        last_activity_ms.store(elapsed_ms, Ordering::Relaxed);
        if writer.write_all(&buf[..n]).await.is_err() {
            break;
        }
        counter.fetch_add(n as u64, Ordering::Relaxed);
        let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        last_activity_ms.store(elapsed_ms, Ordering::Relaxed);
    }
}

async fn wait_idle_timeout(
    start: Instant,
    last_activity_ms: Arc<AtomicU64>,
    idle_timeout: Duration,
) {
    let idle_ms = u64::try_from(idle_timeout.as_millis()).unwrap_or(u64::MAX);
    loop {
        let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let last = last_activity_ms.load(Ordering::Relaxed);
        let since = now_ms.saturating_sub(last);
        if since >= idle_ms {
            return;
        }
        let remaining = Duration::from_millis(idle_ms - since);
        tokio::time::sleep(remaining.max(Duration::from_millis(5))).await;
    }
}

async fn wait_revocation(rx: &mut watch::Receiver<u64>, init_gen: u64) {
    loop {
        if *rx.borrow() != init_gen {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

struct ParsedRequestHead {
    method: String,
    target: String,
    version: String,
    host_header: Option<String>,
    leftover: Vec<u8>,
}

async fn read_request_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    timeout: Duration,
) -> Result<ParsedRequestHead, ProxyError> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    let read_fut =
        async {
            loop {
                if let Some(end_pos) = find_header_end(&buf) {
                    let head_bytes = &buf[..end_pos];
                    let leftover = buf[end_pos + 4..].to_vec();
                    let head_str =
                        std::str::from_utf8(head_bytes).map_err(|_| ProxyError::PolicyDenied {
                            reason: "non-UTF8 HTTP proxy request headers".to_string(),
                        })?;
                    return parse_request_head(head_str, leftover);
                }
                if buf.len() >= MAX_PROXY_HEADER_BYTES {
                    return Err(ProxyError::PolicyDenied {
                        reason: "HTTP proxy request headers exceed 16 KiB limit".to_string(),
                    });
                }
                let max_read = (MAX_PROXY_HEADER_BYTES - buf.len()).min(chunk.len());
                let n = stream.read(&mut chunk[..max_read]).await.map_err(|err| {
                    ProxyError::Transport {
                        message: format!("read proxy request: {err}"),
                    }
                })?;
                if n == 0 {
                    return Err(ProxyError::Transport {
                        message: "EOF before end of HTTP request headers".to_string(),
                    });
                }
                buf.extend_from_slice(&chunk[..n]);
            }
        };
    tokio::time::timeout(timeout, read_fut)
        .await
        .map_err(|_| ProxyError::Timeout {
            stage: "headers".to_string(),
        })?
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_request_head(head: &str, leftover: Vec<u8>) -> Result<ParsedRequestHead, ProxyError> {
    let mut lines = head.split("\r\n");
    let Some(first_line) = lines.next() else {
        return Err(ProxyError::Transport {
            message: "empty HTTP proxy request".to_string(),
        });
    };
    if first_line.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ProxyError::PolicyDenied {
            reason: "control characters in HTTP request line".to_string(),
        });
    }

    let mut parts = first_line.split(' ');
    let Some(method) = parts.next().filter(|s| !s.is_empty()) else {
        return Err(ProxyError::Transport {
            message: "missing HTTP method".to_string(),
        });
    };
    let Some(target) = parts.next().filter(|s| !s.is_empty()) else {
        return Err(ProxyError::Transport {
            message: "missing HTTP target".to_string(),
        });
    };
    let Some(version) = parts.next().filter(|s| !s.is_empty()) else {
        return Err(ProxyError::PolicyDenied {
            reason: "missing HTTP version".to_string(),
        });
    };
    if parts.next().is_some() {
        return Err(ProxyError::PolicyDenied {
            reason: "malformed HTTP request line (unexpected extra tokens)".to_string(),
        });
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(ProxyError::PolicyDenied {
            reason: format!("unsupported HTTP version `{version}`"),
        });
    }

    let mut host_header: Option<String> = None;
    let mut saw_content_length = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(ProxyError::PolicyDenied {
                reason: "control characters in HTTP header".to_string(),
            });
        }
        let Some((name_raw, val_raw)) = line.split_once(':') else {
            return Err(ProxyError::PolicyDenied {
                reason: "malformed HTTP header line (missing colon)".to_string(),
            });
        };
        if name_raw.is_empty() || name_raw.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return Err(ProxyError::PolicyDenied {
                reason: "invalid HTTP header name".to_string(),
            });
        }
        let val = val_raw.trim();
        if name_raw.eq_ignore_ascii_case("host") {
            if host_header.is_some() {
                return Err(ProxyError::PolicyDenied {
                    reason: "duplicate Host header rejected".to_string(),
                });
            }
            host_header = Some(val.to_string());
        } else if name_raw.eq_ignore_ascii_case("transfer-encoding") {
            return Err(ProxyError::PolicyDenied {
                reason: "Transfer-Encoding header forbidden on CONNECT/GET/HEAD".to_string(),
            });
        } else if name_raw.eq_ignore_ascii_case("content-length") {
            if saw_content_length {
                return Err(ProxyError::PolicyDenied {
                    reason: "duplicate Content-Length header rejected".to_string(),
                });
            }
            saw_content_length = true;
            let cl = val.parse::<u64>().map_err(|_| ProxyError::PolicyDenied {
                reason: format!("invalid Content-Length `{val}`"),
            })?;
            if cl != 0 {
                return Err(ProxyError::PolicyDenied {
                    reason: "non-zero Content-Length forbidden on CONNECT/GET/HEAD".to_string(),
                });
            }
        }
    }

    Ok(ParsedRequestHead {
        method: method.to_string(),
        target: target.to_string(),
        version: version.to_string(),
        host_header,
        leftover,
    })
}

fn validate_host_header(
    version: &str,
    host_header: Option<&str>,
    target_host: &str,
    target_port: u16,
    default_port: Option<u16>,
) -> Result<(), ProxyError> {
    let Some(raw) = host_header else {
        if version == "HTTP/1.1" {
            return Err(ProxyError::PolicyDenied {
                reason: "HTTP/1.1 request missing required Host header".to_string(),
            });
        }
        return Ok(());
    };
    if raw.is_empty() {
        return Err(ProxyError::PolicyDenied {
            reason: "empty Host header".to_string(),
        });
    }
    let Some((hdr_host, hdr_port)) = parse_host_authority(raw, default_port.or(Some(target_port)))
    else {
        return Err(ProxyError::PolicyDenied {
            reason: format!("malformed Host header `{raw}`"),
        });
    };
    let port_matches = if default_port.is_none() && !raw.contains(':') && !raw.starts_with('[') {
        // For CONNECT, RFC 9110 expects `host:port`, though allow bare `host`
        // only when targeting default port 443.
        target_port == 443
    } else {
        hdr_port == target_port
    };
    if !hdr_host.eq_ignore_ascii_case(target_host) || !port_matches {
        return Err(ProxyError::PolicyDenied {
            reason: format!(
                "Host header `{raw}` does not match target `{target_host}:{target_port}`"
            ),
        });
    }
    Ok(())
}

fn parse_host_authority(raw: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    if let Some(rest) = raw.strip_prefix('[') {
        let (ip, after) = rest.split_once(']')?;
        if ip.is_empty() {
            return None;
        }
        let port = if after.is_empty() {
            default_port?
        } else {
            let p = after.strip_prefix(':')?.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            p
        };
        return Some((ip.to_string(), port));
    }
    if let Some((host, port_str)) = raw.split_once(':') {
        if host.is_empty() || port_str.contains(':') {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        return Some((host.to_string(), port));
    }
    Some((raw.to_string(), default_port?))
}

async fn peek_tls_sni<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    timeout: Duration,
) -> Result<Option<String>, ProxyError> {
    let mut tmp = [0u8; 1024];
    let peek_fut = async {
        loop {
            match parse_client_hello_sni(buf) {
                SniParseOutcome::Found(sni) => return Ok(Some(sni)),
                SniParseOutcome::Absent => return Ok(None),
                SniParseOutcome::NotTlsClientHello => {
                    return Err(ProxyError::PolicyDenied {
                        reason: "CONNECT payload is not a valid TLS ClientHello (SNI required)"
                            .to_string(),
                    });
                }
                SniParseOutcome::NeedMore(needed) => {
                    if needed > MAX_CLIENT_HELLO_BYTES {
                        return Err(ProxyError::PolicyDenied {
                            reason: "TLS ClientHello exceeds 16 KiB SNI inspection limit"
                                .to_string(),
                        });
                    }
                    let n = stream
                        .read(&mut tmp)
                        .await
                        .map_err(|err| ProxyError::Transport {
                            message: format!("read TLS ClientHello: {err}"),
                        })?;
                    if n == 0 {
                        return Err(ProxyError::PolicyDenied {
                            reason: "EOF before TLS ClientHello SNI".to_string(),
                        });
                    }
                    if buf.len().saturating_add(n) > MAX_CLIENT_HELLO_BYTES {
                        return Err(ProxyError::PolicyDenied {
                            reason: "TLS ClientHello exceeds 16 KiB buffer".to_string(),
                        });
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
            }
        }
    };
    tokio::time::timeout(timeout, peek_fut)
        .await
        .map_err(|_| ProxyError::Timeout {
            stage: "sni".to_string(),
        })?
}

fn parse_connect_authority(authority: &str) -> Result<(String, u16), ProxyError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ip, port_str)) = rest.split_once("]:") else {
            return Err(ProxyError::PolicyDenied {
                reason: format!("invalid IPv6 CONNECT target `{authority}`"),
            });
        };
        let port = port_str
            .parse::<u16>()
            .map_err(|_| ProxyError::PolicyDenied {
                reason: format!("invalid port in CONNECT target `{authority}`"),
            })?;
        if port == 0 {
            return Err(ProxyError::PolicyDenied {
                reason: "CONNECT port 0 is invalid".to_string(),
            });
        }
        return Ok((ip.to_string(), port));
    }

    let Some((host, port_str)) = authority.rsplit_once(':') else {
        return Err(ProxyError::PolicyDenied {
            reason: format!("CONNECT target `{authority}` missing :port"),
        });
    };
    if host.is_empty() {
        return Err(ProxyError::PolicyDenied {
            reason: "CONNECT target host is empty".to_string(),
        });
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| ProxyError::PolicyDenied {
            reason: format!("invalid port in CONNECT target `{authority}`"),
        })?;
    if port == 0 {
        return Err(ProxyError::PolicyDenied {
            reason: "CONNECT port 0 is invalid".to_string(),
        });
    }
    Ok((host.to_string(), port))
}

async fn write_http_error<S: AsyncWrite + Unpin>(
    stream: &mut S,
    code: u16,
    reason: &str,
    body: &str,
) -> Result<(), std::io::Error> {
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}
