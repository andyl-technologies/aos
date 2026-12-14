//! Credential-free `HTTP CONNECT` and plain HTTP `GET`/`HEAD` proxy server
//! authenticated via kernel `SO_MARK` ([`PeerAuthenticator::authenticate_tcp`]).
//!
//! For every accepted TCP connection:
//! 1. Authenticate the requesting sandbox ID via `SO_MARK` (fail-closed if
//!    unmarked or unregistered in [`PolicyRegistry`]).
//! 2. Parse a bounded HTTP/1.1 request head (`<= 16 KiB`, `5 s` deadline).
//! 3. Dispatch either:
//!    - `CONNECT host:port HTTP/1.1`: enforce hostname allowlist + taint + DNS +
//!      IP pinning -> dial pinned upstream via [`TcpDialer`] -> reply `200
//!      Connection Established` -> peek client TLS `ClientHello` SNI (`sni.rs`)
//!      when `require_sni_match` is set and reject mismatches BEFORE forwarding
//!      a single byte upstream -> splice bidirectionally while racing live
//!      [`PolicyRegistry`] revocation (`aos-sandbox deny` / `stop`), idle
//!      timeout, and total lifetime timeout.
//!    - Plain `GET`/`HEAD http://...`: enforce the exact same policy + DNS +
//!      IP-pinning checks and forward via the pooled [`HttpClient`].

use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsFd;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

use super::admin::PolicyRegistry;
use super::policy::{EgressAuthorizer, FetchEgressMode, SandboxProxyPolicy, parse_target_url};
use super::sni::{MAX_CLIENT_HELLO_BYTES, SniParseOutcome, parse_client_hello_sni};
use super::traits::{
    DnsResolver, EgressClass, HttpClient, PeerAuthenticator, PeerIdentity, PinnedHttpRequest,
    ProxyAuditEvent, ProxyError, ProxyObserver, TcpDialer,
};

/// Maximum HTTP/1.1 proxy request header block size (`16 KiB`).
pub const MAX_PROXY_HEADER_BYTES: usize = 16 * 1024;
/// Default deadline to read the client's `CONNECT` / HTTP request head (`5 s`).
pub const DEFAULT_HEAD_TIMEOUT: Duration = Duration::from_secs(5);
/// Default deadline to receive the TLS `ClientHello` record for SNI verification (`5 s`).
pub const DEFAULT_SNI_TIMEOUT: Duration = Duration::from_secs(5);
/// Default upstream TCP connect timeout (`10 s`).
pub const DEFAULT_CONNECT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// Default maximum lifetime of a single `CONNECT` tunnel (`30 min`).
pub const DEFAULT_TUNNEL_MAX_LIFETIME: Duration = Duration::from_secs(1800);
/// Default maximum concurrent `CONNECT` tunnels across the host.
pub const DEFAULT_MAX_CONNECT_TUNNELS: usize = 256;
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
    /// Maximum total duration of one `CONNECT` tunnel.
    pub tunnel_max_lifetime: Duration,
    /// Maximum concurrent `CONNECT` tunnels globally.
    pub max_tunnels: usize,
    /// Maximum response payload bytes forwarded for plain HTTP `GET`.
    pub plain_http_max_bytes: u64,
}

impl Default for ConnectProxyConfig {
    fn default() -> Self {
        Self {
            mode: FetchEgressMode::CacheOnly,
            head_timeout: DEFAULT_HEAD_TIMEOUT,
            sni_timeout: DEFAULT_SNI_TIMEOUT,
            dial_timeout: DEFAULT_CONNECT_DIAL_TIMEOUT,
            tunnel_max_lifetime: DEFAULT_TUNNEL_MAX_LIFETIME,
            max_tunnels: DEFAULT_MAX_CONNECT_TUNNELS,
            plain_http_max_bytes: DEFAULT_PLAIN_HTTP_MAX_BYTES,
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
    tunnel_sem: Arc<Semaphore>,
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
        let permits = config.max_tunnels.max(1);
        Self {
            config,
            registry,
            peer_auth,
            authorizer,
            dns,
            dialer,
            http,
            observer,
            tunnel_sem: Arc::new(Semaphore::new(permits)),
        }
    }

    /// Accepts TCP connections on `listener`, authenticates each via `SO_MARK`,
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
                    let (mut stream, _peer) = accepted.map_err(|err| ProxyError::Transport {
                        message: format!("accept proxy TCP: {err}"),
                    })?;
                    let _ = stream.set_nodelay(true);
                    let sandbox_id = match self.peer_auth.authenticate_tcp(stream.as_fd()) {
                        Ok(PeerIdentity::Sandbox(id)) => id,
                        Ok(PeerIdentity::HostBroker { .. }) | Err(_) => {
                            let _ = write_http_error(
                                &mut stream,
                                403,
                                "Forbidden",
                                "unauthenticated proxy peer",
                            )
                            .await;
                            continue;
                        }
                    };
                    let proxy = Arc::clone(&self);
                    tokio::spawn(async move {
                        let _ = proxy.handle_authenticated_stream(sandbox_id, stream).await;
                    });
                }
            }
        }
        Ok(())
    }

    /// Serves a single already-authenticated bidirectional stream (used both by
    /// [`Self::serve`] and by deterministic in-memory unit tests over
    /// `tokio::io::duplex`).
    ///
    /// # Errors
    /// Returns [`ProxyError`] when policy denies the request or transport fails.
    pub async fn handle_authenticated_stream<S>(
        &self,
        sandbox_id: u64,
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

        let head = match read_request_head(&mut client, self.config.head_timeout).await {
            Ok(h) => h,
            Err(err) => {
                let _ =
                    write_http_error(&mut client, 400, "Bad Request", "malformed request").await;
                return Err(err);
            }
        };

        let Some(first_line) = head.lines().next() else {
            let _ = write_http_error(&mut client, 400, "Bad Request", "empty request").await;
            return Err(ProxyError::Transport {
                message: "empty HTTP proxy request".to_string(),
            });
        };
        let mut parts = first_line.split_whitespace();
        let Some(method) = parts.next() else {
            let _ = write_http_error(&mut client, 400, "Bad Request", "missing method").await;
            return Err(ProxyError::Transport {
                message: "missing HTTP method".to_string(),
            });
        };
        let Some(target) = parts.next() else {
            let _ = write_http_error(&mut client, 400, "Bad Request", "missing target").await;
            return Err(ProxyError::Transport {
                message: "missing HTTP target".to_string(),
            });
        };

        match method {
            "CONNECT" => {
                self.handle_connect(&policy, init_gen, revoke_rx, target, client)
                    .await
            }
            "GET" | "HEAD" => {
                self.handle_plain_http(&policy, method, target, client)
                    .await
            }
            _ => {
                let _ = write_http_error(
                    &mut client,
                    405,
                    "Method Not Allowed",
                    "only CONNECT, GET, and HEAD are supported",
                )
                .await;
                Err(ProxyError::PolicyDenied {
                    reason: format!("unsupported proxy method `{method}`"),
                })
            }
        }
    }

    async fn handle_connect<S>(
        &self,
        policy: &SandboxProxyPolicy,
        init_gen: u64,
        mut revoke_rx: watch::Receiver<u64>,
        authority: &str,
        mut client: S,
    ) -> Result<(), ProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let Ok(_permit) = self.tunnel_sem.clone().try_acquire_owned() else {
            let _ = write_http_error(
                &mut client,
                503,
                "Service Unavailable",
                "tunnel limit reached",
            )
            .await;
            return Err(ProxyError::ConcurrencyLimitExceeded {
                reason: "global CONNECT tunnel limit reached".to_string(),
            });
        };

        let (host, port) = match parse_connect_authority(authority) {
            Ok(hp) => hp,
            Err(err) => {
                let _ = write_http_error(&mut client, 400, "Bad Request", "invalid CONNECT target")
                    .await;
                return Err(err);
            }
        };
        let literal_ip = host.parse::<IpAddr>().ok();

        // Pre-dial authorization (CONNECT enabled, hostname allowlist, DNS, taint).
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

        // Peek TLS ClientHello SNI before forwarding ANY payload bytes upstream
        // when `require_sni_match` is enabled on a hostname CONNECT target.
        let mut pre_buffered = Vec::new();
        if policy.require_sni_match && literal_ip.is_none() {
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

        // Forward buffered ClientHello bytes to upstream.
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

        // Race bidirectional splice against live revocation (`aos-sandbox deny` / `stop`)
        // and maximum tunnel lifetime.
        let mut revoked = false;
        let (bytes_tx, bytes_rx) = tokio::select! {
            res = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {
                match res {
                    Ok((tx, rx)) => (tx.saturating_add(extra_tx), rx),
                    Err(_) => (extra_tx, 0),
                }
            }
            _ = wait_revocation(&mut revoke_rx, init_gen) => {
                revoked = true;
                (extra_tx, 0)
            }
            _ = tokio::time::sleep(self.config.tunnel_max_lifetime) => {
                (extra_tx, 0)
            }
        };

        let _ = client.shutdown().await;
        let _ = upstream.shutdown().await;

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
        method: &str,
        raw_url: &str,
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

        let target = match parse_target_url(raw_url, true, self.config.mode.max_url_len()) {
            Ok(t) => t,
            Err(err) => {
                let _ = write_http_error(&mut client, 400, "Bad Request", "invalid HTTP URL").await;
                return Err(err);
            }
        };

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
            self.dns.resolve(&target.host, target.port).await?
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

        let egress_class = if fetch_ctx.is_public() {
            EgressClass::PublicInternet
        } else {
            let tag = hex::encode(blake3::hash(policy.disclosure_domain.as_bytes()).as_bytes());
            EgressClass::PrivateDomain {
                domain_tag: tag[..16].to_string(),
            }
        };

        let req = PinnedHttpRequest {
            method: method.to_string(),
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

        let mut resp = match self.http.send(req).await {
            Ok(r) => r,
            Err(err) => {
                let _ = write_http_error(&mut client, 502, "Bad Gateway", "upstream error").await;
                return Err(err);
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
        client
            .write_all(head_out.as_bytes())
            .await
            .map_err(|err| ProxyError::Transport {
                message: format!("write plain HTTP response head: {err}"),
            })?;

        if method != "HEAD" {
            while let Some(chunk_res) = resp.body.next_chunk().await {
                let chunk = chunk_res?;
                client
                    .write_all(&chunk)
                    .await
                    .map_err(|err| ProxyError::Transport {
                        message: format!("write plain HTTP response chunk: {err}"),
                    })?;
            }
        }
        let _ = client.shutdown().await;
        Ok(())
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

async fn read_request_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    timeout: Duration,
) -> Result<String, ProxyError> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    let read_fut = async {
        loop {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|err| ProxyError::Transport {
                    message: format!("read proxy request: {err}"),
                })?;
            if n == 0 {
                return Err(ProxyError::Transport {
                    message: "EOF before end of HTTP request headers".to_string(),
                });
            }
            if buf.len().saturating_add(n) > MAX_PROXY_HEADER_BYTES {
                return Err(ProxyError::PolicyDenied {
                    reason: "HTTP proxy request headers exceed 16 KiB limit".to_string(),
                });
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                return String::from_utf8(buf).map_err(|_| ProxyError::PolicyDenied {
                    reason: "non-UTF8 HTTP proxy request headers".to_string(),
                });
            }
        }
    };
    tokio::time::timeout(timeout, read_fut)
        .await
        .map_err(|_| ProxyError::Timeout {
            stage: "headers".to_string(),
        })?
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
