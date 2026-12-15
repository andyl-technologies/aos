//! Extensible, mockable async traits and core data types for `aos-net-proxy`.
//!
//! Every kernel attribution call, DNS lookup, pinned TCP dial, HTTP request,
//! content-addressed blob read/write, mirror authentication hook, audit event,
//! and broker IPC call crosses an object-safe trait defined here (or in
//! [`super::policy`]). This guarantees:
//!
//! 1. **Deterministic security testing**: SSRF, DNS rebinding, redirect-to-loopback,
//!    IPv4-mapped IPv6 bypasses, `SO_MARK` spoofing, TLS SNI mismatch, live
//!    `CONNECT` revocation, and cross-domain CAS isolation are all testable in
//!    memory with zero real sockets.
//! 2. **Pluggable accelerated transports**: an alternative HTTP/2, HTTP/3, or
//!    `io_uring` backend can implement [`HttpClient`] or [`TcpDialer`] and plug
//!    directly into [`super::NetProxyServer`] without bypassing any host-side
//!    policy, IP pinning, SNI check, or singleflight boundary.

use std::future::Future;
use std::net::SocketAddr;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use aos_sandbox_core::net_proxy::HttpScheme;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};

/// Boxed `Send` future returned by object-safe proxy traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Cryptographic hash algorithm supported for content-addressed fetches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FetchHashAlg {
    /// SHA-256 (32 bytes).
    Sha256,
    /// SHA-512 (64 bytes).
    Sha512,
    /// BLAKE3 (32 bytes).
    Blake3,
}

impl FetchHashAlg {
    /// Canonical lowercase algorithm name (`"sha256"`, `"sha512"`, or `"blake3"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
            Self::Blake3 => "blake3",
        }
    }

    /// Parses `"sha256"`, `"sha512"`, or `"blake3"` (case-insensitive).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "sha256" => Some(Self::Sha256),
            "sha512" => Some(Self::Sha512),
            "blake3" => Some(Self::Blake3),
            _ => None,
        }
    }
}

/// Verified cryptographic digest bytes for a [`FetchHashAlg`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FetchDigest {
    /// 32-byte SHA-256 digest.
    Sha256([u8; 32]),
    /// 64-byte SHA-512 digest.
    Sha512([u8; 64]),
    /// 32-byte BLAKE3 digest.
    Blake3([u8; 32]),
}

impl FetchDigest {
    /// Returns the algorithm associated with this digest.
    #[must_use]
    pub const fn alg(&self) -> FetchHashAlg {
        match self {
            Self::Sha256(_) => FetchHashAlg::Sha256,
            Self::Sha512(_) => FetchHashAlg::Sha512,
            Self::Blake3(_) => FetchHashAlg::Blake3,
        }
    }

    /// Returns the raw digest slice (`32` or `64` bytes).
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha256(b) | Self::Blake3(b) => b.as_slice(),
            Self::Sha512(b) => b.as_slice(),
        }
    }

    /// Encodes the digest as lowercase hexadecimal.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.as_bytes())
    }
}

/// Structured error returned by `aos-net-proxy` operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProxyError {
    /// Expected digest string could not be parsed for the declared algorithm.
    #[error("invalid expected digest `{expected}` for `{alg}`")]
    InvalidExpectedDigest {
        /// Declared hash algorithm.
        alg: String,
        /// Malformed expected digest string.
        expected: String,
    },

    /// Peer could not be authenticated via kernel `SO_MARK` or `SO_PEERCRED`.
    #[error("peer authentication failed: {reason}")]
    PeerAuthFailed {
        /// Sanitized authentication failure reason.
        reason: String,
    },

    /// Request was refused by egress, hostname, SNI, taint, scheme, or IP policy
    /// before any unauthorized network packet was transmitted.
    #[error("egress policy denied: {reason}")]
    PolicyDenied {
        /// Sanitized policy denial reason.
        reason: String,
    },

    /// Hostname resolution failed or returned no usable addresses.
    #[error("DNS resolution failed for `{host}`: {message}")]
    Dns {
        /// Target hostname.
        host: String,
        /// Resolver diagnostic message.
        message: String,
    },

    /// Upstream exceeded the maximum number of validated redirect hops.
    #[error("redirect limit ({max_hops}) exceeded")]
    RedirectLimitExceeded {
        /// Configured redirect hop ceiling.
        max_hops: u8,
    },

    /// Upstream attempted an insecure scheme downgrade (`https` -> `http`).
    #[error("redirect scheme downgrade rejected: {from} -> {to}")]
    RedirectDowngrade {
        /// Original hop scheme.
        from: String,
        /// Redirect target scheme.
        to: String,
    },

    /// Fetched payload did not match the expected cryptographic digest.
    #[error("digest mismatch ({alg}): expected `{expected}`{}", actual.as_deref().map_or_else(String::new, |a| format!(", got `{a}`")))]
    HashMismatch {
        /// Hash algorithm name.
        alg: String,
        /// Expected hex digest.
        expected: String,
        /// Computed hex digest (populated only when authorized public egress
        /// to avoid internal-endpoint digest oracles).
        actual: Option<String>,
    },

    /// Upstream response exceeded the configured byte ceiling.
    #[error("payload exceeded {max_bytes} byte limit")]
    SizeLimitExceeded {
        /// Configured byte ceiling.
        max_bytes: u64,
    },

    /// Upstream connect, header, body, or idle read timed out.
    #[error("upstream timeout during {stage}")]
    Timeout {
        /// Phase that timed out (`"connect"`, `"headers"`, `"body"`, `"sni"`, `"idle"`, `"total"`).
        stage: String,
    },

    /// Per-sandbox or global in-flight concurrency limit was exceeded.
    #[error("concurrency limit exceeded: {reason}")]
    ConcurrencyLimitExceeded {
        /// Human-readable limit description.
        reason: String,
    },

    /// Transport failure while communicating with the pinned upstream endpoint.
    #[error("transport error: {message}")]
    Transport {
        /// Human-readable transport diagnostic.
        message: String,
    },

    /// Local content-addressed blob storage error.
    #[error("blob storage error: {message}")]
    Storage {
        /// Human-readable storage diagnostic.
        message: String,
    },

    /// IPC framing or protocol error on `fetch.sock` / `admin.sock`.
    #[error("IPC error: {message}")]
    Ipc {
        /// Human-readable IPC diagnostic.
        message: String,
    },

    /// Singleflight leader dropped without publishing a result.
    #[error("singleflight leader dropped without publishing result")]
    LeaderDropped,
}

/// Kernel-attested caller identity produced by [`PeerAuthenticator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerIdentity {
    /// Local sandbox identified unforgeably by `SO_MARK` or `SO_PEERPIDFD`/cgroup.
    Sandbox(u64),
    /// Authorized host daemon/broker process identified by `SO_PEERCRED`.
    HostBroker {
        /// Host UID.
        uid: u32,
        /// Host PID.
        pid: u32,
    },
}

/// Pluggable kernel peer authenticator for TCP (`SO_MARK`) and Unix
/// (`SO_PEERCRED` + `SO_PEERPIDFD`/cgroup) sockets.
pub trait PeerAuthenticator: Send + Sync {
    /// Authenticates an accepted TCP socket (default: `getsockopt(SO_MARK)`).
    ///
    /// # Errors
    /// Returns [`ProxyError::PeerAuthFailed`] when the socket is unmarked or invalid.
    fn authenticate_tcp(&self, fd: BorrowedFd<'_>) -> Result<PeerIdentity, ProxyError>;

    /// Authenticates an accepted Unix domain socket (default: `SO_PEERCRED` +
    /// optional `SO_PEERPIDFD`/cgroup lookup).
    ///
    /// # Errors
    /// Returns [`ProxyError::PeerAuthFailed`] when credentials are disallowed.
    fn authenticate_unix(&self, fd: BorrowedFd<'_>) -> Result<PeerIdentity, ProxyError>;
}

/// Pluggable asynchronous DNS resolver evaluated before IP validation & pinning.
pub trait DnsResolver: Send + Sync {
    /// Resolves `host:port` to one or more candidate [`SocketAddr`] values.
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Vec<SocketAddr>, ProxyError>>;
}

/// Production [`DnsResolver`] backed by `tokio::net::lookup_host`.
#[derive(Debug, Default, Clone, Copy)]
pub struct TokioDnsResolver;

impl DnsResolver for TokioDnsResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, Result<Vec<SocketAddr>, ProxyError>> {
        let host_owned = host.to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host_owned.as_str(), port))
                .await
                .map_err(|err| ProxyError::Dns {
                    host: host_owned.clone(),
                    message: err.to_string(),
                })?
                .collect();
            if addrs.is_empty() {
                return Err(ProxyError::Dns {
                    host: host_owned,
                    message: "resolver returned no addresses".to_string(),
                });
            }
            Ok(addrs)
        })
    }
}

/// Object-safe bidirectional async byte stream returned by [`TcpDialer`].
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// Boxed bidirectional stream for `HTTP CONNECT` tunnels.
pub type BoxAsyncStream = Box<dyn AsyncStream>;

/// Pluggable pinned TCP dialer used for `HTTP CONNECT` upstream tunnels.
///
/// Implementors MUST connect directly to `pinned_addr` with zero DNS lookup and
/// keep outbound `SO_MARK = 0`.
pub trait TcpDialer: Send + Sync {
    /// Opens a TCP connection directly to the pre-validated `pinned_addr`.
    fn dial_pinned<'a>(
        &'a self,
        pinned_addr: SocketAddr,
        connect_timeout: Duration,
    ) -> BoxFuture<'a, Result<BoxAsyncStream, ProxyError>>;
}

/// Production [`TcpDialer`] backed by `tokio::net::TcpStream::connect`.
#[derive(Debug, Default, Clone, Copy)]
pub struct TokioPinnedTcpDialer;

impl TcpDialer for TokioPinnedTcpDialer {
    fn dial_pinned<'a>(
        &'a self,
        pinned_addr: SocketAddr,
        connect_timeout: Duration,
    ) -> BoxFuture<'a, Result<BoxAsyncStream, ProxyError>> {
        Box::pin(async move {
            let stream =
                tokio::time::timeout(connect_timeout, tokio::net::TcpStream::connect(pinned_addr))
                    .await
                    .map_err(|_| ProxyError::Timeout {
                        stage: "connect".to_string(),
                    })?
                    .map_err(|err| ProxyError::Transport {
                        message: format!("connect {pinned_addr}: {err}"),
                    })?;
            let _ = stream.set_nodelay(true);
            let boxed: BoxAsyncStream = Box::new(stream);
            Ok(boxed)
        })
    }
}

/// Connection-pool isolation class partitioning keep-alive HTTP/2 and HTTP/1.1
/// connections so tenants never share sockets across egress trust boundaries.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EgressClass {
    /// Host-pinned content-addressed mirror (isolated from guest URL pools).
    Mirror {
        /// Canonical mirror origin (`https://host:port`).
        origin: String,
    },
    /// Public-domain attenuated arbitrary-URL fetch.
    PublicInternet,
    /// Tainted-domain explicit-CIDR fetch partitioned by domain tag.
    PrivateDomain {
        /// Hex-encoded BLAKE3 tag of the private disclosure domain.
        domain_tag: String,
    },
}

/// Capabilities advertised by an [`HttpClient`] implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TransportCapabilities {
    /// Whether the backend supports multiplexed HTTP/2.
    pub supports_http2: bool,
    /// Whether the backend supports HTTP/3 / QUIC.
    pub supports_http3: bool,
    /// Whether the backend pools keep-alive connections across requests.
    pub supports_pooling: bool,
    /// Maximum pool keys retained before LRU eviction.
    pub max_pool_entries: usize,
}

/// Live connection-pool counters exposed by [`HttpClient::pool_stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PoolStats {
    /// Number of requests served by an existing pooled connection.
    pub hits: u64,
    /// Number of requests that dialed a fresh TCP/TLS connection.
    pub misses: u64,
    /// Number of pool entries evicted due to capacity or idle TTL.
    pub evictions: u64,
    /// Currently open multiplexed HTTP/2 connections.
    pub active_h2_conns: usize,
    /// Currently idle HTTP/1.1 keep-alive connections.
    pub idle_h1_conns: usize,
}

/// Single-hop HTTP `GET`/`HEAD` request with an already-validated, pinned socket address.
///
/// Every [`HttpClient`] implementation **must** obey four security contracts:
/// 1. Connect **only** to `pinned_addr` — never perform DNS resolution or read
///    ambient `HTTP_PROXY`/`HTTPS_PROXY` environment variables.
/// 2. Use `host_header` for the HTTP `Host` header, TLS SNI, and WebPKI
///    certificate verification.
/// 3. Disable automatic HTTP redirects and cookie storage; return raw `3xx`
///    responses with `location` so the proxy validates every hop.
/// 4. Send `Accept-Encoding: identity` so hash verification covers exact wire
///    bytes and decompression bombs are blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedHttpRequest {
    /// HTTP method (`"GET"` or `"HEAD"`).
    pub method: String,
    /// Exact single-hop URL (`https://...` or policy-permitted `http://...`).
    pub url: String,
    /// Scheme (`Https` or `Http`).
    pub scheme: HttpScheme,
    /// Original hostname (without port) for HTTP `Host` and TLS SNI.
    pub host_header: String,
    /// Validated socket address to connect to directly.
    pub pinned_addr: SocketAddr,
    /// Connection-pool partition class.
    pub egress_class: EgressClass,
    /// Optional scoped headers (for example from [`MirrorAuthProvider`] on a
    /// host-pinned mirror's initial origin; always empty on guest URLs).
    pub extra_headers: Vec<(String, String)>,
    /// TCP/TLS handshake timeout.
    pub connect_timeout: Duration,
    /// Timeout waiting for response headers after connection.
    pub header_timeout: Duration,
    /// Per-chunk body read timeout.
    pub read_timeout: Duration,
    /// Maximum response payload bytes accepted for this fetch.
    pub max_bytes: u64,
}

/// Streaming response body yielded chunk-by-chunk by [`HttpClient`].
pub trait BodyStream: Send {
    /// Pulls the next body chunk, returning `None` at clean EOF.
    fn next_chunk<'a>(&'a mut self) -> BoxFuture<'a, Option<Result<Bytes, ProxyError>>>;
}

/// Boxed streaming body returned by [`PinnedHttpResponse`].
pub type BoxBodyStream = Box<dyn BodyStream + Send>;

/// Single-hop HTTP response returned by [`HttpClient::send`].
pub struct PinnedHttpResponse {
    /// HTTP status code (e.g. `200`, `302`, `404`).
    pub status: u16,
    /// Optional `Location` header value for `3xx` redirect responses.
    pub location: Option<String>,
    /// Optional `Content-Length` header value declared by upstream.
    pub content_length: Option<u64>,
    /// Optional `Content-Type` header value (for plain HTTP proxy forwarding).
    pub content_type: Option<String>,
    /// Streaming response payload.
    pub body: BoxBodyStream,
}

/// Pluggable single-hop, connection-pooled, IP-pinned HTTP client transport.
///
/// Swap the default [`super::HyperPinnedHttpClient`] for any accelerated
/// HTTP/2, HTTP/3, or `io_uring` client by implementing this trait while
/// keeping all host-side policy enforcement, IP pinning, manual redirects,
/// singleflight, and streaming verification intact.
pub trait HttpClient: Send + Sync {
    /// Executes one stateless HTTP `GET`/`HEAD` against `request.pinned_addr`.
    fn send<'a>(
        &'a self,
        request: PinnedHttpRequest,
    ) -> BoxFuture<'a, Result<PinnedHttpResponse, ProxyError>>;

    /// Reports transport capabilities.
    fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities::default()
    }

    /// Returns live connection-pool counters.
    fn pool_stats(&self) -> PoolStats {
        PoolStats::default()
    }

    /// Evicts any pooled connections belonging to `class` (e.g. on policy revocation).
    fn evict_egress_class<'a>(&'a self, _class: &'a EgressClass) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

/// Handle to a cryptographically verified blob stored in [`FetchBlobStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchBlobRef {
    /// Terrane disclosure domain under which this blob is visible.
    pub domain: String,
    /// Verified payload byte length.
    pub size: u64,
    /// SHA-256 digest of the raw blob bytes.
    pub sha256: [u8; 32],
    /// SHA-512 digest of the raw blob bytes.
    pub sha512: [u8; 64],
    /// BLAKE3 digest of the raw blob bytes.
    pub blake3: [u8; 32],
    /// On-disk read-only blob path when backed by disk/Terrane storage.
    pub path: Option<PathBuf>,
    /// In-memory payload bytes when backed by an in-memory store (tests).
    pub inline_bytes: Option<Bytes>,
}

/// Streaming writer opened by [`FetchBlobStore::begin_write`].
pub trait FetchBlobWriter: Send {
    /// Appends a verified-size chunk to the staging blob.
    fn write_chunk<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), ProxyError>>;

    /// Atomically commits the staged blob into `domain` indexed by all three
    /// digests (`sha256`, `sha512`, `blake3`), returning its immutable [`FetchBlobRef`].
    fn commit<'a>(
        self: Box<Self>,
        domain: &'a str,
        sha256: [u8; 32],
        sha512: [u8; 64],
        blake3: [u8; 32],
    ) -> BoxFuture<'a, Result<FetchBlobRef, ProxyError>>;

    /// Discards any partially written staging bytes on error or hash mismatch.
    fn abort<'a>(self: Box<Self>) -> BoxFuture<'a, Result<(), ProxyError>>;
}

/// Verified blob metadata paired with an optional lock-held read-only FD
/// returned by [`FetchBlobStore::open_verified_fd`].
pub type OpenedVerifiedBlob = (FetchBlobRef, Option<OwnedFd>);

/// Pluggable domain-partitioned content-addressed blob store.
pub trait FetchBlobStore: Send + Sync {
    /// Looks up a previously verified blob strictly within `domain` by its
    /// cryptographic digest.
    fn get_verified<'a>(
        &'a self,
        domain: &'a str,
        expected: &'a FetchDigest,
    ) -> BoxFuture<'a, Result<Option<FetchBlobRef>, ProxyError>>;

    /// Opens a staging writer enforcing `max_bytes` for an incoming fetch stream.
    fn begin_write<'a>(
        &'a self,
        max_bytes: u64,
    ) -> BoxFuture<'a, Result<Box<dyn FetchBlobWriter + Send>, ProxyError>>;

    /// Atomically looks up a verified blob in `domain` and, when stored on disk,
    /// opens its read-only file descriptor while holding the cache eviction lock
    /// so concurrent FIFO eviction cannot unlink the file before `open(2)`.
    ///
    /// Returns `Ok(Some((blob, Some(fd))))` when a pinned on-disk FD was opened
    /// under lock, `Ok(Some((blob, None)))` for in-memory test stores, or
    /// `Ok(None)` on cache miss.
    fn open_verified_fd<'a>(
        &'a self,
        domain: &'a str,
        expected: &'a FetchDigest,
    ) -> BoxFuture<'a, Result<Option<OpenedVerifiedBlob>, ProxyError>> {
        let domain_owned = domain.to_string();
        let expected_owned = expected.clone();
        Box::pin(async move {
            let Some(blob) = self.get_verified(&domain_owned, &expected_owned).await? else {
                return Ok(None);
            };
            Ok(Some((blob, None)))
        })
    }
}

/// Optional scoped authentication provider attached **exclusively** to
/// host-administrator-pinned [`super::MirrorEndpoint`] origins.
///
/// Headers returned here are **never** attached to guest-supplied arbitrary
/// URLs and are **stripped** on any cross-origin redirect hop.
pub trait MirrorAuthProvider: Send + Sync {
    /// Returns optional `(header_name, header_value)` pairs for `mirror_base_url`.
    fn headers_for_mirror<'a>(
        &'a self,
        mirror_base_url: &'a str,
        target_url: &'a str,
    ) -> BoxFuture<'a, Result<Vec<(String, String)>, ProxyError>>;
}

/// Default no-op [`MirrorAuthProvider`] returning zero headers.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopMirrorAuth;

impl MirrorAuthProvider for NoopMirrorAuth {
    fn headers_for_mirror<'a>(
        &'a self,
        _mirror_base_url: &'a str,
        _target_url: &'a str,
    ) -> BoxFuture<'a, Result<Vec<(String, String)>, ProxyError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// Structured security and performance telemetry event emitted by `aos-net-proxy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyAuditEvent {
    /// Content-addressed fetch satisfied from domain-scoped CAS (zero network I/O).
    CacheHit {
        /// Requesting sandbox ID (`None` for host-level calls).
        sandbox_id: Option<u64>,
        /// Disclosure domain.
        domain: String,
        /// Hash algorithm.
        hash_alg: FetchHashAlg,
    },
    /// Content-addressed fetch satisfied from a host-pinned mirror by hash.
    MirrorFetchSucceeded {
        /// Requesting sandbox ID.
        sandbox_id: Option<u64>,
        /// Disclosure domain.
        domain: String,
        /// Mirror base URL.
        mirror: String,
        /// Verified payload bytes.
        bytes: u64,
    },
    /// Content-addressed fetch satisfied via an attenuated upstream URL.
    UpstreamFetchSucceeded {
        /// Requesting sandbox ID.
        sandbox_id: Option<u64>,
        /// Disclosure domain.
        domain: String,
        /// Final pinned socket address.
        pinned_addr: SocketAddr,
        /// Number of redirect hops traversed.
        redirects: u8,
        /// Verified payload bytes.
        bytes: u64,
    },
    /// `HTTP CONNECT` tunnel established and completed.
    ConnectTunnelClosed {
        /// Requesting sandbox ID (authenticated via `SO_MARK`).
        sandbox_id: u64,
        /// Disclosure domain.
        domain: String,
        /// Target hostname.
        host: String,
        /// Target port.
        port: u16,
        /// Pinned remote socket address.
        pinned_addr: SocketAddr,
        /// Bytes forwarded client -> upstream.
        bytes_tx: u64,
        /// Bytes forwarded upstream -> client.
        bytes_rx: u64,
        /// Whether tunnel was terminated early by live policy revocation.
        revoked: bool,
    },
    /// Request refused at the policy or SNI boundary before unauthorized I/O.
    PolicyDenied {
        /// Requesting sandbox ID (if known).
        sandbox_id: Option<u64>,
        /// Disclosure domain.
        domain: String,
        /// Policy denial reason.
        reason: String,
    },
    /// Fetched payload failed cryptographic digest verification and was discarded.
    HashMismatch {
        /// Requesting sandbox ID.
        sandbox_id: Option<u64>,
        /// Disclosure domain.
        domain: String,
        /// Hash algorithm.
        hash_alg: FetchHashAlg,
    },
}

/// Pluggable observer for `aos-net-proxy` audit and telemetry events.
pub trait ProxyObserver: Send + Sync {
    /// Records one audit or telemetry event.
    fn record(&self, event: ProxyAuditEvent);
}

/// Default no-op [`ProxyObserver`].
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopObserver;

impl ProxyObserver for NoopObserver {
    fn record(&self, _event: ProxyAuditEvent) {}
}

/// Fetch verification mode requested over `/run/aos-net-proxy/fetch.sock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FetchMode {
    /// Proxy verifies raw bytes against `expected_digest` and caches in domain CAS.
    VerifiedFlat,
    /// Proxy enforces policy/IP-pinning/size/timeouts and returns an unlinked
    /// read-only FD for offline-worker archive unpacking + host `r:*` NAR hash
    /// verification (never committed to verified CAS).
    UnverifiedRawForUnpack,
}

/// Verified or raw-staging file descriptor returned by [`FetchProxyClient`].
pub struct FetchFdReply {
    /// Disclosure domain bound to this fetch.
    pub domain: String,
    /// Exact payload byte length (verified via `fstat` on receiver).
    pub size: u64,
    /// SHA-256 digest of raw wire bytes.
    pub sha256: [u8; 32],
    /// SHA-512 digest of raw wire bytes.
    pub sha512: [u8; 64],
    /// BLAKE3 digest of raw wire bytes.
    pub blake3: [u8; 32],
    /// Read-only pinned file descriptor (`O_RDONLY | O_CLOEXEC`) handed over `SCM_RIGHTS`.
    pub fd: OwnedFd,
}

/// Pluggable client trait used by `aos-build-broker` (both `nix_wire` and
/// REAPI `RemoteAsset/FetchBlob`) to talk to `aos-net-proxy`.
pub trait FetchProxyClient: Send + Sync {
    /// Requests a content-addressed or raw-for-unpack fetch under the
    /// broker-attested `ctx`, returning a pinned read-only [`FetchFdReply`].
    fn fetch_fd<'a>(
        &'a self,
        ctx: &'a super::policy::FetchRequestContext,
        urls: &'a [String],
        hash_alg: FetchHashAlg,
        expected_digest: &'a str,
        mode: FetchMode,
    ) -> BoxFuture<'a, Result<FetchFdReply, ProxyError>>;
}
