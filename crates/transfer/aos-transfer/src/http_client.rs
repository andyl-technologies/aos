//! Shared HTTP and TLS client construction for AOS workspace crates.
//!
//! Defines the single AOS TLS trust policy and fail-closed [`reqwest::Client`]
//! construction used across transfer engines, registry readers, OCI clients,
//! and ConnectRPC clients:
//!
//! - **TLS roots**: Platform native certificates (`rustls-native-certs`) are
//!   authoritative whenever present so AOS-managed trust anchors take
//!   precedence. Minimal bootstrap environments without native certificates
//!   fall back to the bundled Mozilla WebPKI root store.
//! - **Fail-closed construction**: Client builders return [`anyhow::Result`]
//!   rather than silently falling back to an unconfigured `reqwest::Client`.
//! - **Connection hygiene**: Explicit connect and read timeouts, connection
//!   pool limits, and caller-selected [`RedirectPolicy`] are applied on every
//!   constructed client.

#[cfg(feature = "transfer")]
use std::net::SocketAddr;
#[cfg(feature = "tls")]
use std::sync::Arc;
#[cfg(feature = "transfer")]
use std::time::Duration;

#[cfg(feature = "transfer")]
use anyhow::{Context, Result};

#[cfg(feature = "transfer")]
use crate::pool::PoolConfig;

/// Default TCP/TLS connection establishment timeout.
#[cfg(feature = "transfer")]
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default per-read socket inactivity timeout.
#[cfg(feature = "transfer")]
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// HTTP redirect handling policy for constructed clients.
#[cfg(feature = "transfer")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RedirectPolicy {
    /// Never follow HTTP 3xx redirects automatically.
    ///
    /// Required for protocols that must validate redirect destinations
    /// explicitly (for example OCI blob redirects and SSRF boundaries) or
    /// inspect 3xx responses directly.
    None,
    /// Follow HTTP 3xx redirects up to `reqwest`'s bounded default hop limit.
    #[default]
    Follow,
}

/// Configuration for building a workspace [`reqwest::Client`].
#[cfg(feature = "transfer")]
#[derive(Clone, Debug)]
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
}

#[cfg(feature = "transfer")]
impl Default for HttpClientConfig {
    fn default() -> Self {
        let pool = PoolConfig::default();
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: Some(DEFAULT_READ_TIMEOUT),
            timeout: None,
            pool_max_idle_per_host: Some(pool.max_connections_per_host),
            pool_idle_timeout: Some(pool.idle_timeout),
            redirect_policy: RedirectPolicy::Follow,
            user_agent: None,
            resolve_overrides: Vec::new(),
        }
    }
}

#[cfg(feature = "transfer")]
impl HttpClientConfig {
    /// Applies connection-pool sizing and connect timeout from a [`PoolConfig`].
    #[must_use]
    pub fn with_pool_config(mut self, pool: &PoolConfig) -> Self {
        self.connect_timeout = pool.connect_timeout;
        self.pool_max_idle_per_host = Some(pool.max_connections_per_host);
        self.pool_idle_timeout = Some(pool.idle_timeout);
        self
    }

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
    pub fn with_resolve_to_addrs(mut self, domain: impl Into<String>, addrs: &[SocketAddr]) -> Self {
        self.resolve_overrides.push((domain.into(), addrs.to_vec()));
        self
    }
}

/// Builds a `rustls::RootCertStore` following the AOS TLS trust policy.
///
/// Platform native certificates are loaded first and are authoritative whenever
/// at least one certificate is available. Only when the platform store yields
/// no usable certificates (for example inside minimal bootstrap containers)
/// does this fall back to the compiled-in Mozilla WebPKI root set.
#[cfg(feature = "tls")]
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
#[cfg(feature = "tls")]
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
/// without native roots fall back to `reqwest`'s bundled WebPKI roots.
#[cfg(feature = "transfer")]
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

    builder = match config.redirect_policy {
        RedirectPolicy::None => builder.redirect(reqwest::redirect::Policy::none()),
        RedirectPolicy::Follow => builder.redirect(reqwest::redirect::Policy::default()),
    };

    if let Some(ref user_agent) = config.user_agent {
        builder = builder.user_agent(user_agent.as_str());
    }
    for (domain, addrs) in &config.resolve_overrides {
        builder = builder.resolve_to_addrs(domain, addrs);
    }

    builder
}

/// Builds a configured [`reqwest::Client`] fail-closed.
///
/// # Errors
///
/// Returns an error if TLS initialization or `reqwest::Client` construction
/// fails.
#[cfg(feature = "transfer")]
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
#[cfg(feature = "transfer")]
pub fn default_client() -> Result<reqwest::Client> {
    build_client(&HttpClientConfig::default())
}

#[cfg(all(test, feature = "transfer"))]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use super::*;

    #[test]
    fn default_root_cert_store_is_populated() {
        let store = default_root_cert_store();
        assert!(!store.is_empty());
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
            .with_user_agent("aos-test/0.1")
            .with_resolve_to_addrs("example.invalid", &[addr]);
        let client = build_client(&config);
        assert!(client.is_ok(), "custom client build failed: {client:?}");
    }
}
