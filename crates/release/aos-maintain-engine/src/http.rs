//! Shared HTTP client builders and bounded response readers for maintenance commands.
//!
//! Thin wrappers over [`aos_http`] that supply maintenance-specific `User-Agent`,
//! redirect limits, and timeouts so transport policy stays consistent across
//! discovery, assessment, source materialization, signature verification, and
//! remote publishing.

use std::collections::BTreeSet;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_http::client::{HttpClientConfig, RedirectPolicy, build_client};
use reqwest::header::HeaderMap;
use url::Url;

/// Default `User-Agent` header sent by maintenance HTTP requests.
pub(crate) const USER_AGENT_VALUE: &str =
    "aos-maintain/0.1 (+https://github.com/andyl-technologies/aos/issues)";

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ALLOWLISTED_REDIRECTS: usize = 10;
const MAX_SAME_ORIGIN_REDIRECTS: usize = 5;

/// Returns `true` when `url` satisfies the HTTPS-only transport policy.
///
/// Under `#[cfg(test)]`, loopback `http://` URLs (`127.0.0.1`, `localhost`,
/// `[::1]`) are also permitted so unit tests can exercise local mock servers.
pub(crate) fn is_allowed_https_transport(url: &Url) -> bool {
    if url.scheme() == "https" {
        return true;
    }
    #[cfg(test)]
    if url.scheme() == "http" && matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
    {
        return true;
    }
    false
}

/// Builds a `reqwest::Client` restricted to uncredentialed HTTPS redirects
/// within the initial host and `redirect_hosts`.
///
/// Validates `initial_url` against the same uncredentialed HTTPS policy before
/// building the client.
pub(crate) fn allowlisted_https_client(
    initial_url: &Url,
    redirect_hosts: &[String],
    connect_timeout: Option<Duration>,
    timeout: Option<Duration>,
    label: &'static str,
) -> Result<reqwest::Client> {
    if !is_allowed_https_transport(initial_url)
        || !initial_url.username().is_empty()
        || initial_url.password().is_some()
    {
        bail!("{label} URL violates HTTPS-only uncredentialed transport policy");
    }

    let initial_host = initial_url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("{label} URL has no host"))?
        .to_ascii_lowercase();
    let mut hosts = redirect_hosts
        .iter()
        .map(|host| host.to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    hosts.insert(initial_host);

    #[cfg(test)]
    let policy = RedirectPolicy::AllowlistedHttpsOrLoopback {
        hosts,
        max_hops: MAX_ALLOWLISTED_REDIRECTS,
    };
    #[cfg(not(test))]
    let policy = RedirectPolicy::AllowlistedHttps {
        hosts,
        max_hops: MAX_ALLOWLISTED_REDIRECTS,
    };

    let mut config = HttpClientConfig::default()
        .with_redirect_policy(policy)
        .with_user_agent(USER_AGENT_VALUE)
        .with_read_timeout(None)
        .with_timeout(timeout);

    if let Some(connect) = connect_timeout {
        config = config.with_connect_timeout(connect);
    }

    #[cfg(test)]
    if matches!(
        initial_url.host_str(),
        Some("127.0.0.1" | "localhost" | "[::1]")
    ) {
        config = config.with_no_proxy(true);
    }

    build_client(&config).with_context(|| format!("building {label} HTTP client"))
}

/// Builds a `reqwest::Client` that only follows same-origin redirects (up to 5
/// hops) and enforces explicit connect and request timeouts.
pub(crate) fn same_origin_client(
    connect_timeout: Duration,
    timeout: Duration,
) -> Result<reqwest::Client> {
    let config = HttpClientConfig::default()
        .with_connect_timeout(connect_timeout)
        .with_timeout(Some(timeout))
        .with_user_agent(USER_AGENT_VALUE)
        .with_redirect_policy(RedirectPolicy::SameOrigin {
            max_hops: MAX_SAME_ORIGIN_REDIRECTS,
        });
    build_client(&config).context("constructing upstream HTTP client")
}

/// Builds a `reqwest::Client` that refuses all redirects and carries explicit
/// default headers and timeouts.
pub(crate) fn no_redirect_client(default_headers: HeaderMap) -> Result<reqwest::Client> {
    let config = HttpClientConfig::default()
        .with_connect_timeout(DEFAULT_CONNECT_TIMEOUT)
        .with_timeout(Some(DEFAULT_REQUEST_TIMEOUT))
        .with_default_headers(default_headers)
        .with_redirect_policy(RedirectPolicy::None);
    build_client(&config).context("constructing isolated HTTP client")
}

/// Streams a `reqwest::Response` body into memory while enforcing `max_bytes`.
pub(crate) async fn read_bounded_body(
    response: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>> {
    aos_http::body::read_body_capped(response, u64::try_from(max_bytes).unwrap_or(u64::MAX))
        .await
        .map_err(|error| match error {
            aos_http::body::BodyReadError::Oversized { .. } => {
                anyhow::anyhow!("{label} exceeds maximum allowed size of {max_bytes} bytes")
            }
            other => anyhow::Error::new(other).context(format!("reading {label} body")),
        })
}
