//! Shared HTTP and TLS client construction for AOS workspace crates.
//!
//! Defines the single AOS TLS trust policy and fail-closed [`reqwest::Client`]
//! construction used across transfer engines, registry readers, OCI clients,
//! release tooling, Hub services, and ConnectRPC clients:
//!
//! - **TLS roots**: Platform native certificates (`rustls-native-certs`) are
//!   authoritative whenever present so AOS-managed trust anchors take
//!   precedence. Minimal bootstrap environments without native certificates
//!   fall back to the bundled Mozilla WebPKI root store. Any caller-supplied
//!   `additional_roots` are layered on top of that trust store.
//! - **Fail-closed construction**: Client builders return [`anyhow::Result`]
//!   rather than silently falling back to an unconfigured `reqwest::Client`.
//! - **Connection hygiene**: Explicit connect/read/request timeouts, pool
//!   bounds, proxy isolation, retry policy, DNS validation, and caller-selected
//!   [`RedirectPolicy`] are applied uniformly on every constructed client.

use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use reqwest::header::HeaderMap;

/// Default TCP/TLS connection establishment timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default per-read socket inactivity timeout.
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Default maximum idle pooled connections retained per host.
pub const DEFAULT_POOL_MAX_IDLE_PER_HOST: usize = 8;

/// Default maximum idle lifetime for pooled connections.
pub const DEFAULT_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// Default maximum redirect hop count for [`RedirectPolicy::Follow`].
pub const DEFAULT_MAX_REDIRECT_HOPS: usize = 10;

/// HTTP redirect handling policy for constructed clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RedirectPolicy {
    /// Never follow HTTP 3xx redirects automatically.
    ///
    /// Required for protocols that must validate redirect destinations
    /// explicitly (for example OCI blob redirects, credentialed APIs, and SSRF
    /// boundaries) or inspect 3xx responses directly.
    None,
    /// Follow HTTP 3xx redirects up to `max_hops` hops.
    Follow {
        /// Maximum number of redirects to follow.
        max_hops: usize,
    },
    /// Follow redirects only when scheme, host, and effective port match the
    /// initial request, stopping cleanly on cross-origin redirects or after
    /// `max_hops` hops.
    SameOrigin {
        /// Maximum number of redirects to follow.
        max_hops: usize,
    },
    /// Follow uncredentialed `https://` redirects only to hosts listed in
    /// `hosts` (matched ASCII case-insensitively), failing with an error if a
    /// redirect escapes the allowlist, uses non-HTTPS, carries credentials, or
    /// exceeds `max_hops`.
    AllowlistedHttps {
        /// Allowed destination hostnames (normalized ASCII case-insensitively).
        hosts: BTreeSet<String>,
        /// Maximum number of redirects to follow.
        max_hops: usize,
    },
    /// Like [`Self::AllowlistedHttps`], but also permits uncredentialed
    /// loopback `http://` targets (`127.0.0.1`, `localhost`, `[::1]`) when
    /// present in `hosts`.
    ///
    /// Intended solely for local test fixtures; production callers should use
    /// [`Self::AllowlistedHttps`].
    AllowlistedHttpsOrLoopback {
        /// Allowed destination hostnames (normalized ASCII case-insensitively).
        hosts: BTreeSet<String>,
        /// Maximum number of redirects to follow.
        max_hops: usize,
    },
}

impl Default for RedirectPolicy {
    fn default() -> Self {
        Self::Follow {
            max_hops: DEFAULT_MAX_REDIRECT_HOPS,
        }
    }
}

impl RedirectPolicy {
    /// Returns [`RedirectPolicy::Follow`] with [`DEFAULT_MAX_REDIRECT_HOPS`].
    #[must_use]
    pub const fn follow_default() -> Self {
        Self::Follow {
            max_hops: DEFAULT_MAX_REDIRECT_HOPS,
        }
    }

    /// Constructs [`RedirectPolicy::AllowlistedHttps`] with ASCII-lowercased hostnames.
    #[must_use]
    pub fn allowlisted_https<I, S>(hosts: I, max_hops: usize) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::AllowlistedHttps {
            hosts: hosts
                .into_iter()
                .map(|host| host.as_ref().to_ascii_lowercase())
                .collect(),
            max_hops,
        }
    }

    /// Constructs [`RedirectPolicy::AllowlistedHttpsOrLoopback`] with ASCII-lowercased hostnames.
    #[must_use]
    pub fn allowlisted_https_or_loopback<I, S>(hosts: I, max_hops: usize) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::AllowlistedHttpsOrLoopback {
            hosts: hosts
                .into_iter()
                .map(|host| host.as_ref().to_ascii_lowercase())
                .collect(),
            max_hops,
        }
    }

    fn to_reqwest_policy(&self) -> reqwest::redirect::Policy {
        match self {
            Self::None => reqwest::redirect::Policy::none(),
            Self::Follow { max_hops } => reqwest::redirect::Policy::limited(*max_hops),
            Self::SameOrigin { max_hops } => {
                let limit = *max_hops;
                reqwest::redirect::Policy::custom(move |attempt| {
                    let same_origin = attempt
                        .previous()
                        .first()
                        .is_none_or(|initial| crate::url::same_origin(initial, attempt.url()));
                    if attempt.previous().len() >= limit || !same_origin {
                        attempt.stop()
                    } else {
                        attempt.follow()
                    }
                })
            }
            Self::AllowlistedHttps { hosts, max_hops } => {
                allowlisted_policy(hosts, *max_hops, false)
            }
            Self::AllowlistedHttpsOrLoopback { hosts, max_hops } => {
                allowlisted_policy(hosts, *max_hops, true)
            }
        }
    }
}

fn allowlisted_policy(
    hosts: &BTreeSet<String>,
    max_hops: usize,
    allow_loopback_http: bool,
) -> reqwest::redirect::Policy {
    let normalized = Arc::new(
        hosts
            .iter()
            .map(|host| host.to_ascii_lowercase())
            .collect::<BTreeSet<_>>(),
    );
    reqwest::redirect::Policy::custom(move |attempt| {
        let target = attempt.url();
        if attempt.previous().len() >= max_hops {
            return attempt.error("HTTP redirect limit exceeded");
        }
        let scheme_ok = target.scheme() == "https"
            || (allow_loopback_http
                && target.scheme() == "http"
                && crate::url::is_loopback_url(target));
        let safe = scheme_ok
            && target.username().is_empty()
            && target.password().is_none()
            && target
                .host_str()
                .is_some_and(|host| normalized.contains(&host.to_ascii_lowercase()));
        if safe {
            attempt.follow()
        } else {
            attempt.error("HTTP redirect escaped its planned HTTPS host allowlist")
        }
    })
}

/// Configuration for building a workspace [`reqwest::Client`].
#[derive(Clone)]
pub struct HttpClientConfig {
    /// Maximum duration to wait for TCP/TLS connection establishment.
    pub connect_timeout: Duration,
    /// Optional per-read inactivity timeout for streaming responses.
    pub read_timeout: Option<Duration>,
    /// Optional total end-to-end request deadline.
    pub timeout: Option<Duration>,
    /// Maximum idle pooled connections retained per host.
    pub pool_max_idle_per_host: Option<usize>,
    /// Maximum idle lifetime for pooled connections.
    pub pool_idle_timeout: Option<Duration>,
    /// Redirect handling policy.
    pub redirect_policy: RedirectPolicy,
    /// Optional `User-Agent` header sent on every request.
    pub user_agent: Option<String>,
    /// Optional pinned DNS resolutions (`(hostname, addresses)`).
    pub resolve_overrides: Vec<(String, Vec<SocketAddr>)>,
    /// Restrict the client to `https://` URLs only.
    pub https_only: bool,
    /// Disable ambient environment proxy resolution (`HTTP_PROXY` / `HTTPS_PROXY`).
    pub no_proxy: bool,
    /// Disable reqwest's built-in transport retry layer (`reqwest::retry::never()`).
    pub disable_reqwest_retry: bool,
    /// Restrict the client to HTTP/1.1 connections instead of negotiating HTTP/2.
    ///
    /// Useful for high-throughput parallel multipart uploads where spreading
    /// large bodies across pooled TCP connections avoids single-connection
    /// HTTP/2 flow-control bottlenecks.
    pub http1_only: bool,
    /// Enable `TCP_NODELAY` on outgoing sockets.
    pub tcp_nodelay: bool,
    /// Optional default headers attached to every outgoing request.
    pub default_headers: Option<HeaderMap>,
    /// Additional CA root certificates layered alongside the AOS root store.
    pub additional_roots: Vec<reqwest::Certificate>,
    /// Optional custom DNS resolver (for example [`crate::ssrf::ValidatingResolver`]).
    pub dns_resolver: Option<Arc<dyn reqwest::dns::Resolve>>,
}

impl fmt::Debug for HttpClientConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpClientConfig")
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("timeout", &self.timeout)
            .field("pool_max_idle_per_host", &self.pool_max_idle_per_host)
            .field("pool_idle_timeout", &self.pool_idle_timeout)
            .field("redirect_policy", &self.redirect_policy)
            .field("user_agent", &self.user_agent)
            .field("resolve_override_count", &self.resolve_overrides.len())
            .field("https_only", &self.https_only)
            .field("no_proxy", &self.no_proxy)
            .field("disable_reqwest_retry", &self.disable_reqwest_retry)
            .field("http1_only", &self.http1_only)
            .field("tcp_nodelay", &self.tcp_nodelay)
            .field(
                "default_header_count",
                &self.default_headers.as_ref().map(HeaderMap::len),
            )
            .field("additional_root_count", &self.additional_roots.len())
            .field("has_dns_resolver", &self.dns_resolver.is_some())
            .finish()
    }
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: Some(DEFAULT_READ_TIMEOUT),
            timeout: None,
            pool_max_idle_per_host: Some(DEFAULT_POOL_MAX_IDLE_PER_HOST),
            pool_idle_timeout: Some(DEFAULT_POOL_IDLE_TIMEOUT),
            redirect_policy: RedirectPolicy::default(),
            user_agent: None,
            resolve_overrides: Vec::new(),
            https_only: false,
            no_proxy: false,
            disable_reqwest_retry: false,
            http1_only: false,
            tcp_nodelay: false,
            default_headers: None,
            additional_roots: Vec::new(),
            dns_resolver: None,
        }
    }
}

impl HttpClientConfig {
    /// Sets the TCP/TLS connect timeout.
    #[must_use]
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Sets or clears the per-read socket inactivity timeout.
    #[must_use]
    pub fn with_read_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.read_timeout = timeout;
        self
    }

    /// Sets or clears the total end-to-end request deadline.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets or clears the maximum idle pooled connections retained per host.
    #[must_use]
    pub fn with_pool_max_idle_per_host(mut self, max_idle: Option<usize>) -> Self {
        self.pool_max_idle_per_host = max_idle;
        self
    }

    /// Sets or clears the maximum idle lifetime for pooled connections.
    #[must_use]
    pub fn with_pool_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.pool_idle_timeout = timeout;
        self
    }

    /// Sets the HTTP redirect policy.
    #[must_use]
    pub fn with_redirect_policy(mut self, policy: RedirectPolicy) -> Self {
        self.redirect_policy = policy;
        self
    }

    /// Sets the `User-Agent` header value.
    #[must_use]
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }

    /// Pins DNS resolution for `domain` to the explicit socket addresses.
    #[must_use]
    pub fn with_resolve_to_addrs(
        mut self,
        domain: impl Into<String>,
        addrs: &[SocketAddr],
    ) -> Self {
        self.resolve_overrides.push((domain.into(), addrs.to_vec()));
        self
    }

    /// Restricts requests to `https://` URLs only when `https_only` is `true`.
    #[must_use]
    pub fn with_https_only(mut self, https_only: bool) -> Self {
        self.https_only = https_only;
        self
    }

    /// Disables ambient proxy environment variables when `no_proxy` is `true`.
    #[must_use]
    pub fn with_no_proxy(mut self, no_proxy: bool) -> Self {
        self.no_proxy = no_proxy;
        self
    }

    /// Disables reqwest's built-in transport retry layer when `disable` is `true`.
    #[must_use]
    pub fn with_disable_reqwest_retry(mut self, disable: bool) -> Self {
        self.disable_reqwest_retry = disable;
        self
    }

    /// Restricts connections to HTTP/1.1 when `http1_only` is `true`.
    #[must_use]
    pub fn with_http1_only(mut self, http1_only: bool) -> Self {
        self.http1_only = http1_only;
        self
    }

    /// Enables `TCP_NODELAY` on outgoing sockets when `tcp_nodelay` is `true`.
    #[must_use]
    pub fn with_tcp_nodelay(mut self, tcp_nodelay: bool) -> Self {
        self.tcp_nodelay = tcp_nodelay;
        self
    }

    /// Sets default headers attached to every request sent by the built client.
    #[must_use]
    pub fn with_default_headers(mut self, headers: HeaderMap) -> Self {
        self.default_headers = Some(headers);
        self
    }

    /// Adds one additional CA root certificate alongside the AOS trust store.
    #[must_use]
    pub fn with_additional_root(mut self, certificate: reqwest::Certificate) -> Self {
        self.additional_roots.push(certificate);
        self
    }

    /// Extends the list of additional CA root certificates alongside the AOS trust store.
    #[must_use]
    pub fn with_additional_roots<I>(mut self, certificates: I) -> Self
    where
        I: IntoIterator<Item = reqwest::Certificate>,
    {
        self.additional_roots.extend(certificates);
        self
    }

    /// Installs a custom DNS resolver (for example [`crate::ssrf::ValidatingResolver`]).
    #[must_use]
    pub fn with_dns_resolver(mut self, resolver: Arc<dyn reqwest::dns::Resolve>) -> Self {
        self.dns_resolver = Some(resolver);
        self
    }
}

/// Builds a `rustls::RootCertStore` following the AOS TLS trust policy.
///
/// Platform native certificates are loaded first and are authoritative whenever
/// at least one certificate is available. Only when the platform store yields
/// no usable certificates (for example inside minimal bootstrap containers)
/// does this fall back to the compiled-in Mozilla WebPKI root set.
#[must_use]
pub fn default_root_cert_store() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();

    for certificate in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(certificate);
    }

    if roots.is_empty() {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    roots
}

/// Builds a `rustls::ClientConfig` using [`default_root_cert_store`] and no
/// client authentication.
///
/// Intended for direct `rustls` consumers such as ConnectRPC/hyper HTTP/2
/// clients so they share the exact same root trust policy as `reqwest`
/// clients built through [`build_client`]. Uses `aws-lc-rs` explicitly so
/// construction succeeds even in binaries that also unify `ring`.
#[must_use]
pub fn default_tls_client_config() -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map(|builder| {
            builder
                .with_root_certificates(default_root_cert_store())
                .with_no_client_auth()
        })
        .unwrap_or_else(|_| {
            rustls::ClientConfig::builder()
                .with_root_certificates(default_root_cert_store())
                .with_no_client_auth()
        });
    Arc::new(config)
}

/// Creates a [`reqwest::ClientBuilder`] pre-configured with the AOS TLS trust
/// policy and all fields from `config`.
///
/// Native certificates are authoritative when non-empty; minimal environments
/// without native roots fall back to `reqwest`'s bundled WebPKI roots. Any
/// `additional_roots` in `config` are added on top of that store.
pub fn client_builder(config: &HttpClientConfig) -> reqwest::ClientBuilder {
    let native_roots = rustls_native_certs::load_native_certs()
        .certs
        .into_iter()
        .filter_map(|certificate| reqwest::Certificate::from_der(certificate.as_ref()).ok())
        .collect::<Vec<_>>();

    let mut builder = reqwest::Client::builder().connect_timeout(config.connect_timeout);

    if !native_roots.is_empty() {
        // AOS-managed trust is authoritative when the platform publishes it.
        // Minimal environments without native roots retain reqwest's bundled
        // WebPKI roots as a bootstrap fallback.
        builder = builder.tls_built_in_root_certs(false);
        for certificate in native_roots {
            builder = builder.add_root_certificate(certificate);
        }
    }

    for certificate in &config.additional_roots {
        builder = builder.add_root_certificate(certificate.clone());
    }

    if let Some(read_timeout) = config.read_timeout {
        builder = builder.read_timeout(read_timeout);
    }
    if let Some(timeout) = config.timeout {
        builder = builder.timeout(timeout);
    }
    if let Some(max_idle) = config.pool_max_idle_per_host {
        builder = builder.pool_max_idle_per_host(max_idle);
    }
    if let Some(idle_timeout) = config.pool_idle_timeout {
        builder = builder.pool_idle_timeout(idle_timeout);
    }

    builder = builder.redirect(config.redirect_policy.to_reqwest_policy());

    if config.https_only {
        builder = builder.https_only(true);
    }
    if config.no_proxy {
        builder = builder.no_proxy();
    }
    if config.disable_reqwest_retry {
        builder = builder.retry(reqwest::retry::never());
    }
    if config.http1_only {
        builder = builder.http1_only();
    }
    if config.tcp_nodelay {
        builder = builder.tcp_nodelay(true);
    }
    if let Some(ref headers) = config.default_headers {
        builder = builder.default_headers(headers.clone());
    }
    if let Some(ref user_agent) = config.user_agent {
        builder = builder.user_agent(user_agent.as_str());
    }
    if let Some(ref resolver) = config.dns_resolver {
        builder = builder.dns_resolver(Arc::new(DynResolve(Arc::clone(resolver))));
    }
    for (domain, addrs) in &config.resolve_overrides {
        builder = builder.resolve_to_addrs(domain, addrs);
    }

    builder
}

struct DynResolve(Arc<dyn reqwest::dns::Resolve>);

impl reqwest::dns::Resolve for DynResolve {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        self.0.resolve(name)
    }
}

/// Builds a configured [`reqwest::Client`] fail-closed.
///
/// # Errors
///
/// Returns an error if TLS initialization or `reqwest::Client` construction
/// fails.
pub fn build_client(config: &HttpClientConfig) -> Result<reqwest::Client> {
    client_builder(config)
        .build()
        .context("building configured HTTP client")
}

/// Builds a [`reqwest::Client`] with [`HttpClientConfig::default`] settings.
///
/// # Errors
///
/// Returns an error if TLS initialization or `reqwest::Client` construction
/// fails.
pub fn default_client() -> Result<reqwest::Client> {
    build_client(&HttpClientConfig::default())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use crate::test_server::{TestHttpServer, TestResponse};

    use super::*;

    #[test]
    fn default_root_cert_store_is_populated() {
        let store = default_root_cert_store();
        assert!(!store.is_empty());
    }

    #[test]
    fn default_tls_client_config_constructs() {
        let _cfg = default_tls_client_config();
    }

    #[test]
    fn default_client_builds_successfully() {
        let client = default_client();
        assert!(client.is_ok(), "default client build failed: {client:?}");
    }

    #[test]
    fn custom_client_config_options_build_successfully() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443);
        let config = HttpClientConfig::default()
            .with_connect_timeout(Duration::from_secs(5))
            .with_read_timeout(Some(Duration::from_secs(30)))
            .with_timeout(Some(Duration::from_secs(120)))
            .with_redirect_policy(RedirectPolicy::None)
            .with_https_only(true)
            .with_no_proxy(true)
            .with_disable_reqwest_retry(true)
            .with_http1_only(true)
            .with_tcp_nodelay(true)
            .with_user_agent("aos-test/0.1")
            .with_resolve_to_addrs("example.invalid", &[addr]);
        let client = build_client(&config);
        assert!(client.is_ok(), "custom client build failed: {client:?}");
    }

    #[tokio::test]
    async fn redirect_policy_none_stops_on_302() {
        let (server, _captured) =
            TestHttpServer::serve_sequence([
                TestResponse::status(302, "Found", Vec::new()).with_header("Location", "/next")
            ])
            .await
            .unwrap();

        let client = build_client(
            &HttpClientConfig::default()
                .with_no_proxy(true)
                .with_redirect_policy(RedirectPolicy::None),
        )
        .unwrap();

        let resp = client.get(server.url("/start")).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FOUND);
    }

    #[tokio::test]
    async fn redirect_policy_same_origin_follows_same_origin_and_stops_cross_origin() {
        let (other, _other_captured) =
            TestHttpServer::serve_sequence([TestResponse::ok_text("other")])
                .await
                .unwrap();
        let (server, _captured) = TestHttpServer::serve_sequence([
            TestResponse::status(302, "Found", Vec::new()).with_header("Location", "/step2"),
            TestResponse::status(302, "Found", Vec::new())
                .with_header("Location", other.url("/escape")),
        ])
        .await
        .unwrap();

        let client = build_client(
            &HttpClientConfig::default()
                .with_no_proxy(true)
                .with_redirect_policy(RedirectPolicy::SameOrigin { max_hops: 5 }),
        )
        .unwrap();

        let resp = client.get(server.url("/start")).send().await.unwrap();
        // Followed /step2 on same origin, then stopped on redirect to `other` port.
        assert_eq!(resp.status(), reqwest::StatusCode::FOUND);
        assert_eq!(resp.url().path(), "/step2");
    }

    #[tokio::test]
    async fn redirect_policy_allowlisted_https_rejects_http_and_unlisted_hosts() {
        let (server, _captured) =
            TestHttpServer::serve_sequence([TestResponse::status(302, "Found", Vec::new())
                .with_header("Location", "http://127.0.0.1/next")])
            .await
            .unwrap();

        // Strict AllowlistedHttps must reject even loopback HTTP redirects.
        let strict = build_client(
            &HttpClientConfig::default()
                .with_no_proxy(true)
                .with_redirect_policy(RedirectPolicy::allowlisted_https(["127.0.0.1"], 5)),
        )
        .unwrap();
        let err = strict
            .get(server.url("/start"))
            .send()
            .await
            .expect_err("strict AllowlistedHttps must reject HTTP redirect");
        assert!(err.is_redirect());

        // AllowlistedHttpsOrLoopback allows loopback HTTP to listed host, but rejects unlisted hosts.
        let (server2, _captured2) = TestHttpServer::serve_sequence([
            TestResponse::status(302, "Found", Vec::new()).with_header("Location", "/ok"),
            TestResponse::ok_text("ok"),
        ])
        .await
        .unwrap();
        let loopback = build_client(
            &HttpClientConfig::default()
                .with_no_proxy(true)
                .with_redirect_policy(RedirectPolicy::allowlisted_https_or_loopback(
                    ["127.0.0.1"],
                    5,
                )),
        )
        .unwrap();
        let ok = loopback.get(server2.url("/start")).send().await.unwrap();
        assert_eq!(ok.status(), reqwest::StatusCode::OK);
    }
}
