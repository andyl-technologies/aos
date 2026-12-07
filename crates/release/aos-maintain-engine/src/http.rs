//! Shared HTTP client builders and bounded response readers for maintenance commands.
//!
//! Centralizes transport policy across discovery, assessment, source
//! materialization, signature verification, and remote publishing so redirect
//! validation, timeouts, and memory bounds cannot drift between callers.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use futures_util::StreamExt as _;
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
    let policy_hosts = Arc::new(hosts);

    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            let target = attempt.url();
            if attempt.previous().len() >= MAX_ALLOWLISTED_REDIRECTS {
                return attempt.error(format!("{label} redirect limit exceeded"));
            }
            let safe = is_allowed_https_transport(target)
                && target.username().is_empty()
                && target.password().is_none()
                && target
                    .host_str()
                    .is_some_and(|host| policy_hosts.contains(&host.to_ascii_lowercase()));
            if safe {
                attempt.follow()
            } else {
                attempt.error(format!(
                    "{label} redirect escaped its planned HTTPS host allowlist"
                ))
            }
        }))
        .user_agent(USER_AGENT_VALUE);

    if let Some(connect) = connect_timeout {
        builder = builder.connect_timeout(connect);
    }
    if let Some(request) = timeout {
        builder = builder.timeout(request);
    }
    #[cfg(test)]
    if matches!(
        initial_url.host_str(),
        Some("127.0.0.1" | "localhost" | "[::1]")
    ) {
        builder = builder.no_proxy();
    }

    builder
        .build()
        .with_context(|| format!("building {label} HTTP client"))
}

/// Builds a `reqwest::Client` that only follows same-origin redirects (up to 5
/// hops) and enforces explicit connect and request timeouts.
pub(crate) fn same_origin_client(
    connect_timeout: Duration,
    timeout: Duration,
) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .timeout(timeout)
        .user_agent(USER_AGENT_VALUE)
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            let same_origin = attempt.previous().first().is_none_or(|initial| {
                initial.scheme() == attempt.url().scheme()
                    && initial.host_str() == attempt.url().host_str()
                    && initial.port_or_known_default() == attempt.url().port_or_known_default()
            });
            if attempt.previous().len() >= MAX_SAME_ORIGIN_REDIRECTS || !same_origin {
                attempt.stop()
            } else {
                attempt.follow()
            }
        }))
        .build()
        .context("constructing upstream HTTP client")
}

/// Builds a `reqwest::Client` that refuses all redirects and carries explicit
/// default headers and timeouts.
pub(crate) fn no_redirect_client(default_headers: HeaderMap) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
        .timeout(DEFAULT_REQUEST_TIMEOUT)
        .default_headers(default_headers)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("constructing isolated HTTP client")
}

/// Streams a `reqwest::Response` body into memory while enforcing `max_bytes`.
pub(crate) async fn read_bounded_body(
    response: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|size| size > u64::try_from(max_bytes).unwrap_or(u64::MAX))
    {
        bail!("{label} exceeds maximum allowed size of {max_bytes} bytes");
    }

    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.with_context(|| format!("reading {label} body"))?;
        if body.len().saturating_add(chunk.len()) > max_bytes {
            bail!("{label} exceeds maximum allowed size of {max_bytes} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
