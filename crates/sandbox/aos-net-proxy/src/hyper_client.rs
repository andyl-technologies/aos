//! Pooled, IP-pinned HTTP/2 & HTTP/1.1 client backed by `hyper 1`, `hyper-util`,
//! and `tokio-rustls` (`rustls 0.23` with `aws-lc-rs`).
//!
//! Security & performance properties:
//! - Connects **exclusively** to `request.pinned_addr` (zero DNS resolution,
//!   zero ambient `HTTP_PROXY`/`HTTPS_PROXY` environment variables).
//! - Uses `request.host_header` for the HTTP `Host` header, TLS SNI, and WebPKI
//!   certificate verification (no TLS session resumption across tenants).
//! - Negotiates ALPN `h2` / `http/1.1` and pools keep-alive connections in a
//!   bounded `lru::LruCache` partitioned by
//!   `(EgressClass, scheme, host_header, pinned_addr)`.
//! - Forces `Accept-Encoding: identity` and never follows `3xx` redirects.

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use aos_sandbox_core::net_proxy::HttpScheme;
use bytes::Bytes;
use http::header::{ACCEPT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST, LOCATION, USER_AGENT};
use http::{HeaderName, HeaderValue, Method, Request, Uri};
use http_body_util::{BodyExt as _, Empty};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use lru::LruCache;
use rustls::client::Resumption;
use rustls_pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

use super::traits::{
    BodyStream, BoxBodyStream, BoxFuture, EgressClass, HttpClient, PinnedHttpRequest,
    PinnedHttpResponse, PoolStats, ProxyError, TransportCapabilities,
};

/// Default maximum pooled `(egress_class, scheme, host, addr)` keys retained.
pub const DEFAULT_POOL_MAX_ENTRIES: usize = 64;

/// Default maximum idle H1 keep-alive connections retained per pool key.
pub const DEFAULT_MAX_IDLE_H1_PER_KEY: usize = 4;

/// Default idle TTL for pooled connections (`60 s`).
pub const DEFAULT_POOL_IDLE_TTL: Duration = Duration::from_secs(60);

const PROXY_USER_AGENT: &str = "aos-net-proxy/0.1";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    egress_class: EgressClass,
    scheme: HttpScheme,
    host_header: String,
    pinned_addr: SocketAddr,
}

struct PooledH1 {
    sender: http1::SendRequest<Empty<Bytes>>,
    last_used: Instant,
}

struct PooledH2 {
    sender: http2::SendRequest<Empty<Bytes>>,
    last_used: Instant,
}

enum PoolSlot {
    H2(PooledH2),
    H1(Vec<PooledH1>),
}

struct PoolState {
    cache: LruCache<PoolKey, PoolSlot>,
}

impl PoolState {
    fn new(cap: usize) -> Self {
        let non_zero = NonZeroUsize::new(cap.max(1)).unwrap_or(NonZeroUsize::MIN);
        Self {
            cache: LruCache::new(non_zero),
        }
    }

    fn counts(&self) -> (usize, usize) {
        let mut h2 = 0usize;
        let mut h1 = 0usize;
        for (_, slot) in &self.cache {
            match slot {
                PoolSlot::H2(conn) if !conn.sender.is_closed() => h2 += 1,
                PoolSlot::H1(list) => h1 += list.len(),
                PoolSlot::H2(_) => {}
            }
        }
        (h2, h1)
    }
}

/// Configuration for [`HyperPinnedHttpClient`].
#[derive(Debug, Clone)]
pub struct HyperPoolConfig {
    /// Maximum pool keys before LRU eviction.
    pub max_pool_entries: usize,
    /// Maximum idle HTTP/1.1 keep-alive connections per key.
    pub max_idle_h1_per_key: usize,
    /// Maximum idle lifetime before discarding a pooled connection.
    pub idle_ttl: Duration,
    /// Optional additional PEM root certificates (merged with AOS default roots).
    pub extra_root_pem: Option<Vec<u8>>,
}

impl Default for HyperPoolConfig {
    fn default() -> Self {
        Self {
            max_pool_entries: DEFAULT_POOL_MAX_ENTRIES,
            max_idle_h1_per_key: DEFAULT_MAX_IDLE_H1_PER_KEY,
            idle_ttl: DEFAULT_POOL_IDLE_TTL,
            extra_root_pem: None,
        }
    }
}

/// Production pooled, IP-pinned HTTP/2 & HTTP/1.1 [`HttpClient`] built on
/// `hyper 1` + `hyper-util` + `tokio-rustls`.
pub struct HyperPinnedHttpClient {
    tls_connector: TlsConnector,
    pool: Arc<Mutex<PoolState>>,
    config: HyperPoolConfig,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

impl HyperPinnedHttpClient {
    /// Constructs a [`HyperPinnedHttpClient`] with the AOS default WebPKI +
    /// native root certificate store and TLS session resumption disabled.
    ///
    /// # Errors
    /// Returns [`ProxyError::Transport`] if custom PEM roots cannot be parsed.
    pub fn new(config: HyperPoolConfig) -> Result<Self, ProxyError> {
        let mut root_store = aos_http::client::default_root_cert_store();
        if let Some(pem) = &config.extra_root_pem {
            let mut reader = std::io::Cursor::new(pem.as_slice());
            let certs = rustls_pemfile::certs(&mut reader);
            for cert_res in certs {
                let cert = cert_res.map_err(|err| ProxyError::Transport {
                    message: format!("parse extra root CA PEM: {err}"),
                })?;
                root_store.add(cert).map_err(|err| ProxyError::Transport {
                    message: format!("add extra root CA cert: {err}"),
                })?;
            }
        }

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| ProxyError::Transport {
                message: format!("configure rustls protocol versions: {err}"),
            })?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        tls_cfg.resumption = Resumption::disabled();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        Ok(Self {
            tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
            pool: Arc::new(Mutex::new(PoolState::new(config.max_pool_entries))),
            config,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        })
    }

    /// Constructs a [`HyperPinnedHttpClient`] with default pool settings.
    ///
    /// # Errors
    /// Returns [`ProxyError::Transport`] if TLS initialization fails.
    pub fn with_defaults() -> Result<Self, ProxyError> {
        Self::new(HyperPoolConfig::default())
    }

    async fn try_checkout_h2(&self, key: &PoolKey) -> Option<http2::SendRequest<Empty<Bytes>>> {
        let mut state = self.pool.lock().await;
        let now = Instant::now();
        let expired = match state.cache.peek(key) {
            Some(PoolSlot::H2(conn)) => {
                conn.sender.is_closed() || now.duration_since(conn.last_used) > self.config.idle_ttl
            }
            _ => false,
        };
        if expired {
            let _ = state.cache.pop(key);
            self.evictions.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if let Some(PoolSlot::H2(conn)) = state.cache.get_mut(key) {
            conn.last_used = now;
            return Some(conn.sender.clone());
        }
        None
    }

    async fn try_checkout_h1(&self, key: &PoolKey) -> Option<http1::SendRequest<Empty<Bytes>>> {
        let mut state = self.pool.lock().await;
        let now = Instant::now();
        let mut chosen = None;
        let mut remove_key = false;
        if let Some(PoolSlot::H1(list)) = state.cache.get_mut(key) {
            while let Some(conn) = list.pop() {
                if !conn.sender.is_closed()
                    && now.duration_since(conn.last_used) <= self.config.idle_ttl
                {
                    chosen = Some(conn.sender);
                    break;
                }
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
            if list.is_empty() {
                remove_key = true;
            }
        }
        if remove_key {
            let _ = state.cache.pop(key);
        }
        chosen
    }

    async fn store_h2(&self, key: PoolKey, sender: http2::SendRequest<Empty<Bytes>>) {
        let mut state = self.pool.lock().await;
        let before = state.cache.len();
        let existing = state.cache.contains(&key);
        state.cache.put(
            key,
            PoolSlot::H2(PooledH2 {
                sender,
                last_used: Instant::now(),
            }),
        );
        if !existing && before >= self.config.max_pool_entries {
            self.evictions.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn return_h1_sync(
        pool: Arc<Mutex<PoolState>>,
        key: PoolKey,
        sender: http1::SendRequest<Empty<Bytes>>,
        max_idle: usize,
        max_entries: usize,
    ) {
        if sender.is_closed() || max_idle == 0 {
            return;
        }
        tokio::spawn(async move {
            let mut state = pool.lock().await;
            let entry = PooledH1 {
                sender,
                last_used: Instant::now(),
            };
            if let Some(PoolSlot::H1(list)) = state.cache.get_mut(&key) {
                if list.len() < max_idle {
                    list.push(entry);
                }
            } else {
                let _ = max_entries;
                state.cache.put(key, PoolSlot::H1(vec![entry]));
            }
        });
    }

    async fn dial_fresh(&self, request: &PinnedHttpRequest) -> Result<FreshConn, ProxyError> {
        let tcp = tokio::time::timeout(
            request.connect_timeout,
            TcpStream::connect(request.pinned_addr),
        )
        .await
        .map_err(|_| ProxyError::Timeout {
            stage: "connect".to_string(),
        })?
        .map_err(|err| ProxyError::Transport {
            message: format!("connect {}: {err}", request.pinned_addr),
        })?;
        let _ = tcp.set_nodelay(true);

        match request.scheme {
            HttpScheme::Http => {
                let io = TokioIo::new(tcp);
                let (sender, conn) =
                    tokio::time::timeout(request.connect_timeout, http1::handshake(io))
                        .await
                        .map_err(|_| ProxyError::Timeout {
                            stage: "connect".to_string(),
                        })?
                        .map_err(|err| ProxyError::Transport {
                            message: format!("http1 handshake: {err}"),
                        })?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                Ok(FreshConn::H1(sender))
            }
            HttpScheme::Https => {
                let bare_host = request
                    .host_header
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(&request.host_header);
                let server_name = ServerName::try_from(bare_host.to_string()).map_err(|err| {
                    ProxyError::PolicyDenied {
                        reason: format!("invalid TLS SNI `{}`: {err}", request.host_header),
                    }
                })?;
                let tls = tokio::time::timeout(
                    request.connect_timeout,
                    self.tls_connector.connect(server_name, tcp),
                )
                .await
                .map_err(|_| ProxyError::Timeout {
                    stage: "connect".to_string(),
                })?
                .map_err(|err| ProxyError::Transport {
                    message: format!("TLS handshake {}: {err}", request.host_header),
                })?;

                let negotiated_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                let io = TokioIo::new(tls);
                if negotiated_h2 {
                    let (sender, conn) = tokio::time::timeout(
                        request.connect_timeout,
                        http2::handshake(TokioExecutor::new(), io),
                    )
                    .await
                    .map_err(|_| ProxyError::Timeout {
                        stage: "connect".to_string(),
                    })?
                    .map_err(|err| ProxyError::Transport {
                        message: format!("http2 handshake: {err}"),
                    })?;
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    Ok(FreshConn::H2(sender))
                } else {
                    let (sender, conn) =
                        tokio::time::timeout(request.connect_timeout, http1::handshake(io))
                            .await
                            .map_err(|_| ProxyError::Timeout {
                                stage: "connect".to_string(),
                            })?
                            .map_err(|err| ProxyError::Transport {
                                message: format!("http1 TLS handshake: {err}"),
                            })?;
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    Ok(FreshConn::H1(sender))
                }
            }
        }
    }
}

enum FreshConn {
    H1(http1::SendRequest<Empty<Bytes>>),
    H2(http2::SendRequest<Empty<Bytes>>),
}

pub(crate) fn build_hyper_request(
    req: &PinnedHttpRequest,
    is_h2: bool,
) -> Result<Request<Empty<Bytes>>, ProxyError> {
    let parsed_url = url::Url::parse(&req.url).map_err(|err| ProxyError::PolicyDenied {
        reason: format!("invalid request URL: {err}"),
    })?;
    let method = match req.method.as_str() {
        "GET" => Method::GET,
        "HEAD" => Method::HEAD,
        other => {
            return Err(ProxyError::PolicyDenied {
                reason: format!("unsupported HTTP method `{other}`"),
            });
        }
    };

    let path_and_query = match parsed_url.query() {
        Some(q) => format!("{}?{q}", parsed_url.path()),
        None => parsed_url.path().to_string(),
    };
    let port = parsed_url
        .port_or_known_default()
        .unwrap_or(match req.scheme {
            HttpScheme::Https => 443,
            HttpScheme::Http => 80,
        });
    let default_port = match req.scheme {
        HttpScheme::Https => 443,
        HttpScheme::Http => 80,
    };
    let bare_host = req
        .host_header
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&req.host_header);
    let formatted_host = if bare_host.contains(':') {
        format!("[{bare_host}]")
    } else {
        bare_host.to_string()
    };
    let authority = if port == default_port {
        formatted_host
    } else {
        format!("{formatted_host}:{port}")
    };

    let uri_str = if is_h2 {
        let scheme_str = match req.scheme {
            HttpScheme::Https => "https",
            HttpScheme::Http => "http",
        };
        format!("{scheme_str}://{authority}{path_and_query}")
    } else {
        path_and_query
    };
    let uri: Uri = uri_str.parse().map_err(|err| ProxyError::PolicyDenied {
        reason: format!("invalid HTTP URI `{uri_str}`: {err}"),
    })?;

    let mut builder = Request::builder().method(method).uri(uri);
    if !is_h2 {
        builder = builder.header(HOST, authority);
    }
    builder = builder
        .header(ACCEPT_ENCODING, "identity")
        .header(USER_AGENT, PROXY_USER_AGENT);

    for (name, val) in &req.extra_headers {
        let hdr_name =
            HeaderName::from_bytes(name.as_bytes()).map_err(|err| ProxyError::PolicyDenied {
                reason: format!("invalid mirror header name `{name}`: {err}"),
            })?;
        let hdr_val = HeaderValue::from_str(val).map_err(|err| ProxyError::PolicyDenied {
            reason: format!("invalid mirror header value: {err}"),
        })?;
        builder = builder.header(hdr_name, hdr_val);
    }

    builder
        .body(Empty::new())
        .map_err(|err| ProxyError::Transport {
            message: format!("build HTTP request: {err}"),
        })
}

struct HyperBodyStream {
    incoming: Incoming,
    read_timeout: Duration,
    max_bytes: u64,
    bytes_read: u64,
    h1_return: Option<H1ReturnHandle>,
}

struct H1ReturnHandle {
    pool: Arc<Mutex<PoolState>>,
    key: PoolKey,
    sender: Option<http1::SendRequest<Empty<Bytes>>>,
    max_idle: usize,
    max_entries: usize,
}

impl BodyStream for HyperBodyStream {
    fn next_chunk<'a>(&'a mut self) -> BoxFuture<'a, Option<Result<Bytes, ProxyError>>> {
        Box::pin(async move {
            loop {
                let frame_res =
                    tokio::time::timeout(self.read_timeout, self.incoming.frame()).await;
                let frame_opt = match frame_res {
                    Ok(opt) => opt,
                    Err(_) => {
                        // Drop H1 return handle on timeout so dirty connection is never reused.
                        self.h1_return = None;
                        return Some(Err(ProxyError::Timeout {
                            stage: "body".to_string(),
                        }));
                    }
                };
                match frame_opt {
                    None => {
                        // Clean EOF: return H1 keep-alive connection to pool.
                        if let Some(mut handle) = self.h1_return.take()
                            && let Some(sender) = handle.sender.take()
                        {
                            HyperPinnedHttpClient::return_h1_sync(
                                handle.pool,
                                handle.key,
                                sender,
                                handle.max_idle,
                                handle.max_entries,
                            );
                        }
                        return None;
                    }
                    Some(Err(err)) => {
                        self.h1_return = None;
                        return Some(Err(ProxyError::Transport {
                            message: format!("read response body: {err}"),
                        }));
                    }
                    Some(Ok(frame)) => {
                        if let Ok(data) = frame.into_data() {
                            if data.is_empty() {
                                continue;
                            }
                            self.bytes_read = self.bytes_read.saturating_add(data.len() as u64);
                            if self.bytes_read > self.max_bytes {
                                self.h1_return = None;
                                return Some(Err(ProxyError::SizeLimitExceeded {
                                    max_bytes: self.max_bytes,
                                }));
                            }
                            return Some(Ok(data));
                        }
                    }
                }
            }
        })
    }
}

fn response_from_hyper(
    resp: http::Response<Incoming>,
    read_timeout: Duration,
    max_bytes: u64,
    h1_return: Option<H1ReturnHandle>,
) -> Result<PinnedHttpResponse, ProxyError> {
    let status = resp.status().as_u16();
    let location = resp
        .headers()
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let content_length = resp
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    let content_type = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);

    if let Some(cl) = content_length
        && cl > max_bytes
    {
        return Err(ProxyError::SizeLimitExceeded { max_bytes });
    }

    let body: BoxBodyStream = Box::new(HyperBodyStream {
        incoming: resp.into_body(),
        read_timeout,
        max_bytes,
        bytes_read: 0,
        h1_return,
    });

    Ok(PinnedHttpResponse {
        status,
        location,
        content_length,
        content_type,
        body,
    })
}

impl HttpClient for HyperPinnedHttpClient {
    fn send<'a>(
        &'a self,
        request: PinnedHttpRequest,
    ) -> BoxFuture<'a, Result<PinnedHttpResponse, ProxyError>> {
        Box::pin(async move {
            let key = PoolKey {
                egress_class: request.egress_class.clone(),
                scheme: request.scheme,
                host_header: request.host_header.clone(),
                pinned_addr: request.pinned_addr,
            };

            // 1. Try pooled multiplexed HTTP/2 connection first.
            if let Some(mut h2_sender) = self.try_checkout_h2(&key).await
                && h2_sender.ready().await.is_ok()
            {
                let h2_req = build_hyper_request(&request, true)?;
                if let Ok(Ok(resp)) =
                    tokio::time::timeout(request.header_timeout, h2_sender.send_request(h2_req))
                        .await
                {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return response_from_hyper(
                        resp,
                        request.read_timeout,
                        request.max_bytes,
                        None,
                    );
                }
            }

            // 2. Try pooled idle HTTP/1.1 keep-alive connection.
            if let Some(mut h1_sender) = self.try_checkout_h1(&key).await
                && h1_sender.ready().await.is_ok()
            {
                let h1_req = build_hyper_request(&request, false)?;
                if let Ok(Ok(resp)) =
                    tokio::time::timeout(request.header_timeout, h1_sender.send_request(h1_req))
                        .await
                {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    let ret = H1ReturnHandle {
                        pool: Arc::clone(&self.pool),
                        key,
                        sender: Some(h1_sender),
                        max_idle: self.config.max_idle_h1_per_key,
                        max_entries: self.config.max_pool_entries,
                    };
                    return response_from_hyper(
                        resp,
                        request.read_timeout,
                        request.max_bytes,
                        Some(ret),
                    );
                }
            }

            // 3. Dial fresh pinned connection.
            self.misses.fetch_add(1, Ordering::Relaxed);
            match self.dial_fresh(&request).await? {
                FreshConn::H2(mut h2_sender) => {
                    let h2_req = build_hyper_request(&request, true)?;
                    let resp = tokio::time::timeout(
                        request.header_timeout,
                        h2_sender.send_request(h2_req),
                    )
                    .await
                    .map_err(|_| ProxyError::Timeout {
                        stage: "headers".to_string(),
                    })?
                    .map_err(|err| ProxyError::Transport {
                        message: format!("http2 request failed: {err}"),
                    })?;
                    self.store_h2(key, h2_sender).await;
                    response_from_hyper(resp, request.read_timeout, request.max_bytes, None)
                }
                FreshConn::H1(mut h1_sender) => {
                    let h1_req = build_hyper_request(&request, false)?;
                    let resp = tokio::time::timeout(
                        request.header_timeout,
                        h1_sender.send_request(h1_req),
                    )
                    .await
                    .map_err(|_| ProxyError::Timeout {
                        stage: "headers".to_string(),
                    })?
                    .map_err(|err| ProxyError::Transport {
                        message: format!("http1 request failed: {err}"),
                    })?;
                    let ret = H1ReturnHandle {
                        pool: Arc::clone(&self.pool),
                        key,
                        sender: Some(h1_sender),
                        max_idle: self.config.max_idle_h1_per_key,
                        max_entries: self.config.max_pool_entries,
                    };
                    response_from_hyper(resp, request.read_timeout, request.max_bytes, Some(ret))
                }
            }
        })
    }

    fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            supports_http2: true,
            supports_http3: false,
            supports_pooling: true,
            max_pool_entries: self.config.max_pool_entries,
        }
    }

    fn pool_stats(&self) -> PoolStats {
        let (active_h2_conns, idle_h1_conns) = self
            .pool
            .try_lock()
            .map(|state| state.counts())
            .unwrap_or((0, 0));
        PoolStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            active_h2_conns,
            idle_h1_conns,
        }
    }

    fn evict_egress_class<'a>(&'a self, class: &'a EgressClass) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let mut state = self.pool.lock().await;
            let keys: Vec<PoolKey> = state
                .cache
                .iter()
                .filter_map(|(k, _)| (&k.egress_class == class).then(|| k.clone()))
                .collect();
            for key in keys {
                let _ = state.cache.pop(&key);
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
        })
    }
}
