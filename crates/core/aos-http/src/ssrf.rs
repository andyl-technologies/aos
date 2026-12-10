//! Connect-time DNS validation and single-request DNS pinning for SSRF defense.
//!
//! Pure IP global-routability predicates live in [`aos_core::net::is_global_ip`].
//! This module pairs those predicates with native DNS resolution so outbound
//! HTTP clients validate the *exact* addresses dialed at connect time, closing
//! DNS-rebinding TOCTOU windows:
//!
//! - [`ValidatingResolver`]: Implements [`reqwest::dns::Resolve`] for pooled
//!   clients so every hostname resolution validates every returned IP before
//!   returning addresses to the connector.
//! - [`resolve_and_pin_client`]: Resolves a URL's hostname once (with optional
//!   timeout, cancellation, and address-count bounds), validates all resolved
//!   addresses, and returns a [`reqwest::Client`] pinned to those exact socket
//!   addresses via [`HttpClientConfig::with_resolve_to_addrs`].
//!
//! # Literal-IP hosts
//!
//! `reqwest` only invokes a custom [`reqwest::dns::Resolve`] for DNS domain
//! names; literal IP hosts (`http://169.254.169.254/`, `http://[::1]/`) bypass
//! custom resolvers and go straight to the socket connector. Callers using
//! [`ValidatingResolver`] MUST also validate literal IP hosts at the call site
//! (for example with [`validate_remote_url_host`]). [`resolve_and_pin_client`]
//! checks both literal IP hosts and resolved DNS names automatically.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs as _};
use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use url::{Host, Url};

use crate::client::{HttpClientConfig, build_client};

/// Closure type used by [`ValidatingResolver`] to admit or reject a resolved IP.
pub type IpValidator = Arc<dyn Fn(IpAddr) -> std::result::Result<(), String> + Send + Sync>;

/// Typed failure returned by SSRF host validation and DNS pinning helpers.
#[derive(Debug, thiserror::Error)]
pub enum SsrfError {
    /// Target URL lacks a host or a resolvable port.
    #[error("remote URL lacks a valid host or port")]
    InvalidHost,
    /// Target literal IP, hostname, or resolved IP violates the address policy.
    #[error("blocked remote address: {0}")]
    BlockedAddress(String),
    /// DNS lookup failed to complete within the configured timeout.
    #[error("DNS resolution timed out for '{host}'")]
    LookupTimeout {
        /// Hostname whose lookup timed out.
        host: String,
    },
    /// DNS lookup failed with an OS/resolver I/O error.
    #[error("resolving remote host '{host}': {source}")]
    LookupFailed {
        /// Hostname whose lookup failed.
        host: String,
        /// Underlying I/O error from `tokio::net::lookup_host`.
        #[source]
        source: std::io::Error,
    },
    /// DNS lookup returned zero socket addresses.
    #[error("remote host '{host}' did not resolve to any address")]
    NoAddresses {
        /// Hostname that resolved to an empty address list.
        host: String,
    },
    /// DNS lookup returned more addresses than permitted by `max_addrs`.
    #[error("remote host '{host}' returned more than {limit} addresses")]
    TooManyAddresses {
        /// Hostname that returned excessive DNS records.
        host: String,
        /// Maximum permitted address count.
        limit: usize,
    },
    /// Caller cancelled DNS resolution before completion.
    #[error("DNS resolution cancelled")]
    Cancelled,
    /// Underlying [`reqwest::Client`] construction failed after DNS pinning.
    #[error("building pinned HTTP client: {0}")]
    ClientBuild(#[from] anyhow::Error),
}

/// Default IP validator enforcing [`aos_core::net::is_global_ip`].
///
/// # Errors
///
/// Returns a human-readable refusal message when `ip` is local, private,
/// link-local, loopback, unspecified, multicast, documentation, reserved, or
/// tunnel-embedded.
pub fn validate_ip_global(ip: IpAddr) -> std::result::Result<(), String> {
    if aos_core::net::is_global_ip(ip) {
        Ok(())
    } else {
        Err(format!("address {ip} is not globally routable"))
    }
}

/// Validates a URL's host component against `ip_validator` without performing DNS.
///
/// Literal IPv4 and IPv6 hosts are checked directly against `ip_validator`.
/// Domain names matching `localhost` or `*.localhost` are rejected whenever
/// `ip_validator` rejects `127.0.0.1`.
///
/// # Errors
///
/// Returns [`SsrfError::InvalidHost`] if `url` has no host, or
/// [`SsrfError::BlockedAddress`] if the literal IP or loopback domain is
/// rejected by `ip_validator`.
pub fn validate_remote_url_host<F>(url: &Url, ip_validator: F) -> Result<(), SsrfError>
where
    F: Fn(IpAddr) -> std::result::Result<(), String>,
{
    match url.host().ok_or(SsrfError::InvalidHost)? {
        Host::Ipv4(address) => {
            ip_validator(IpAddr::V4(address)).map_err(SsrfError::BlockedAddress)
        }
        Host::Ipv6(address) => {
            ip_validator(IpAddr::V6(address)).map_err(SsrfError::BlockedAddress)
        }
        Host::Domain(domain) => {
            let lower = domain.to_ascii_lowercase();
            let is_localhost_name = lower == "localhost" || lower.ends_with(".localhost");
            if is_localhost_name && ip_validator(IpAddr::V4(Ipv4Addr::LOCALHOST)).is_err() {
                return Err(SsrfError::BlockedAddress(
                    "remote endpoint uses a loopback host name".to_owned(),
                ));
            }
            Ok(())
        }
    }
}

/// A [`reqwest::dns::Resolve`] implementation that validates every resolved IP
/// before handing socket addresses back to `reqwest`.
///
/// Standard system resolution (`ToSocketAddrs`) is executed on a blocking Tokio
/// thread. If DNS returns zero addresses or **any** returned address fails the
/// configured validator, the entire resolution fails so a DNS-rebinding record
/// that mixes public and internal addresses cannot be dialed.
#[derive(Clone)]
pub struct ValidatingResolver {
    validator: IpValidator,
}

impl fmt::Debug for ValidatingResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ValidatingResolver")
            .finish_non_exhaustive()
    }
}

impl Default for ValidatingResolver {
    fn default() -> Self {
        Self::global()
    }
}

impl ValidatingResolver {
    /// Constructs a resolver that admits only globally routable IPs according
    /// to [`aos_core::net::is_global_ip`].
    #[must_use]
    pub fn global() -> Self {
        Self::with_validator(validate_ip_global)
    }

    /// Constructs a resolver using a custom per-IP validation closure.
    #[must_use]
    pub fn with_validator<F>(validator: F) -> Self
    where
        F: Fn(IpAddr) -> std::result::Result<(), String> + Send + Sync + 'static,
    {
        Self {
            validator: Arc::new(validator),
        }
    }

    /// Constructs a resolver enforcing [`aos_core::net::is_global_ip`] unless
    /// `allow_private()` returns `true` (for example in local test fixtures).
    #[must_use]
    pub fn with_allow_private<F>(allow_private: F) -> Self
    where
        F: Fn() -> bool + Send + Sync + 'static,
    {
        Self::with_validator(move |ip| {
            if allow_private() {
                Ok(())
            } else {
                validate_ip_global(ip)
            }
        })
    }

    /// Validates a slice of socket addresses using this resolver's policy.
    ///
    /// # Errors
    ///
    /// Returns an error if `addrs` is empty or any address is rejected.
    pub fn validate_addrs(&self, addrs: &[SocketAddr]) -> std::result::Result<(), String> {
        if addrs.is_empty() {
            return Err("DNS resolution returned no addresses".to_owned());
        }
        for addr in addrs {
            (self.validator)(addr.ip())?;
        }
        Ok(())
    }
}

impl reqwest::dns::Resolve for ValidatingResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        let validator = Arc::clone(&self.validator);

        Box::pin(async move {
            // Port 0 is a placeholder: reqwest replaces it with the URL's
            // port (or scheme default) after resolution.
            let lookup = tokio::task::spawn_blocking(move || {
                (host.as_str(), 0_u16)
                    .to_socket_addrs()
                    .map(|addrs| addrs.collect::<Vec<SocketAddr>>())
                    .map_err(|err| format!("resolving '{host}': {err}"))
            })
            .await
            .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> {
                format!("DNS resolution task failed: {err}").into()
            })?;

            let addrs =
                lookup.map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { err.into() })?;

            if addrs.is_empty() {
                return Err("refusing to connect: DNS resolution returned no addresses".into());
            }

            for addr in &addrs {
                if let Err(reason) = validator(addr.ip()) {
                    return Err(format!("refusing to connect: {reason}").into());
                }
            }

            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Resolves `url`'s host (when it is a domain name) and validates all addresses
/// against `ip_validator`.
///
/// For literal IP URLs, validates the literal IP directly and returns `Ok(None)`
/// because no DNS override is needed. For domain URLs, returns
/// `Ok(Some((domain, validated_addrs)))`.
///
/// # Errors
///
/// Returns an [`SsrfError`] if `url` lacks a valid host/port, the lookup is
/// cancelled or times out, DNS resolution fails or returns zero addresses, more
/// than `max_addrs` records are returned, or any address fails `ip_validator`.
pub async fn resolve_and_pin_addrs<F>(
    url: &Url,
    timeout: Option<Duration>,
    cancel: Option<&CancellationToken>,
    max_addrs: Option<usize>,
    ip_validator: F,
) -> Result<Option<(String, Vec<SocketAddr>)>, SsrfError>
where
    F: Fn(IpAddr) -> std::result::Result<(), String>,
{
    let host = url.host().ok_or(SsrfError::InvalidHost)?;
    let port = url.port_or_known_default().ok_or(SsrfError::InvalidHost)?;

    match host {
        Host::Ipv4(address) => {
            ip_validator(IpAddr::V4(address)).map_err(SsrfError::BlockedAddress)?;
            Ok(None)
        }
        Host::Ipv6(address) => {
            ip_validator(IpAddr::V6(address)).map_err(SsrfError::BlockedAddress)?;
            Ok(None)
        }
        Host::Domain(domain) => {
            validate_remote_url_host(url, &ip_validator)?;

            let lookup_future = async {
                let iter = tokio::net::lookup_host((domain, port))
                    .await
                    .map_err(|source| SsrfError::LookupFailed {
                        host: domain.to_owned(),
                        source,
                    })?;
                let addrs = match max_addrs {
                    Some(limit) => iter.take(limit.saturating_add(1)).collect::<Vec<_>>(),
                    None => iter.collect::<Vec<_>>(),
                };
                Ok::<Vec<SocketAddr>, SsrfError>(addrs)
            };

            let addrs = match (timeout, cancel) {
                (Some(deadline), Some(token)) => {
                    tokio::select! {
                        () = token.cancelled() => return Err(SsrfError::Cancelled),
                        res = tokio::time::timeout(deadline, lookup_future) => {
                            res.map_err(|_| SsrfError::LookupTimeout { host: domain.to_owned() })??
                        }
                    }
                }
                (Some(deadline), None) => tokio::time::timeout(deadline, lookup_future)
                    .await
                    .map_err(|_| SsrfError::LookupTimeout {
                        host: domain.to_owned(),
                    })??,
                (None, Some(token)) => {
                    tokio::select! {
                        () = token.cancelled() => return Err(SsrfError::Cancelled),
                        res = lookup_future => res?,
                    }
                }
                (None, None) => lookup_future.await?,
            };

            if addrs.is_empty() {
                return Err(SsrfError::NoAddresses {
                    host: domain.to_owned(),
                });
            }
            if let Some(limit) = max_addrs
                && addrs.len() > limit
            {
                return Err(SsrfError::TooManyAddresses {
                    host: domain.to_owned(),
                    limit,
                });
            }

            for addr in &addrs {
                ip_validator(addr.ip()).map_err(SsrfError::BlockedAddress)?;
            }

            Ok(Some((domain.to_owned(), addrs)))
        }
    }
}

/// Resolves `url`, validates every resolved address against `ip_validator`,
/// pins the validated addresses onto `config`, and builds a [`reqwest::Client`].
///
/// # Errors
///
/// Returns an [`SsrfError`] if host/IP validation fails, DNS resolution fails,
/// times out, or is cancelled, or HTTP client construction fails.
pub async fn resolve_and_pin_client<F>(
    url: &Url,
    mut config: HttpClientConfig,
    timeout: Option<Duration>,
    cancel: Option<&CancellationToken>,
    max_addrs: Option<usize>,
    ip_validator: F,
) -> Result<reqwest::Client, SsrfError>
where
    F: Fn(IpAddr) -> std::result::Result<(), String>,
{
    if let Some((domain, addrs)) =
        resolve_and_pin_addrs(url, timeout, cancel, max_addrs, ip_validator).await?
    {
        config = config.with_resolve_to_addrs(domain, &addrs);
    }
    Ok(build_client(&config)?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::str::FromStr as _;

    use reqwest::dns::Resolve as _;

    use super::*;

    #[test]
    fn validate_ip_global_rejects_private_and_accepts_public() {
        assert!(validate_ip_global(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))).is_ok());
        assert!(validate_ip_global(IpAddr::V4(Ipv4Addr::LOCALHOST)).is_err());
        assert!(validate_ip_global(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))).is_err());
        assert!(validate_ip_global(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))).is_err());
        assert!(validate_ip_global(IpAddr::V6(Ipv6Addr::LOCALHOST)).is_err());
    }

    #[test]
    fn validate_remote_url_host_blocks_literals_and_localhost() {
        let metadata = Url::parse("http://169.254.169.254/latest/meta-data").unwrap();
        assert!(matches!(
            validate_remote_url_host(&metadata, validate_ip_global),
            Err(SsrfError::BlockedAddress(_))
        ));

        let loopback_v6 = Url::parse("http://[::1]:8080/").unwrap();
        assert!(matches!(
            validate_remote_url_host(&loopback_v6, validate_ip_global),
            Err(SsrfError::BlockedAddress(_))
        ));

        let localhost = Url::parse("https://sub.localhost/api").unwrap();
        assert!(matches!(
            validate_remote_url_host(&localhost, validate_ip_global),
            Err(SsrfError::BlockedAddress(_))
        ));

        let public = Url::parse("https://93.184.216.34/").unwrap();
        assert!(validate_remote_url_host(&public, validate_ip_global).is_ok());
    }

    #[tokio::test]
    async fn validating_resolver_blocks_localhost_unless_private_allowed() {
        let strict = ValidatingResolver::global();
        let name = reqwest::dns::Name::from_str("localhost").unwrap();
        let err = strict.resolve(name).await;
        assert!(err.is_err(), "strict resolver must reject localhost");

        let relaxed = ValidatingResolver::with_allow_private(|| true);
        let name = reqwest::dns::Name::from_str("localhost").unwrap();
        let resolved: Vec<SocketAddr> = relaxed.resolve(name).await.unwrap().collect();
        assert!(!resolved.is_empty());
    }

    #[tokio::test]
    async fn resolve_and_pin_client_blocks_loopback_and_honors_cancellation() {
        let loopback = Url::parse("http://127.0.0.1:8080/test").unwrap();
        assert!(matches!(
            resolve_and_pin_client(
                &loopback,
                HttpClientConfig::default(),
                None,
                None,
                None,
                validate_ip_global,
            )
            .await,
            Err(SsrfError::BlockedAddress(_))
        ));

        let token = CancellationToken::new();
        token.cancel();
        let domain = Url::parse("https://example.com/").unwrap();
        let cancelled =
            resolve_and_pin_addrs(&domain, None, Some(&token), None, validate_ip_global).await;
        assert!(matches!(cancelled, Err(SsrfError::Cancelled)));
    }
}
