//! HTTP/HTTPS protocol implementation.
//!
//! Uses `reqwest` with HTTP/1.1 + HTTP/2 via ALPN negotiation. Supports:
//! - GET with Range headers (resume)
//! - PUT with Content-Length / streaming body
//! - HEAD for existence/size checks
//! - Streaming response bodies (bytes_stream)

mod download;
mod resume;
#[cfg(test)]
mod tests;
mod upload;

use anyhow::Result;
use async_trait::async_trait;
use reqwest::Client;

use super::{ByteStream, Protocol};
use crate::auth::Credential;
use crate::pool::PoolConfig;
use crate::types::{Method, TransferRequest, TransferResult};

/// Carries an unsuccessful HTTP response without discarding its status.
#[derive(Debug)]
pub struct HttpStatusError {
    /// HTTP response status code.
    pub status: u16,
    /// Requested URL.
    pub url: String,
    /// Bounded diagnostic prefix of the response body supplied by the server.
    pub body: String,
}

impl std::fmt::Display for HttpStatusError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "HTTP {} for {}: {}",
            self.status, self.url, self.body
        )
    }
}

impl std::error::Error for HttpStatusError {}

/// HTTP/HTTPS protocol handler.
///
/// Wraps a shared [`reqwest::Client`] (connection-pooled, ALPN
/// HTTP/1.1 + HTTP/2). Resume is implemented with `Range` request
/// headers: if the server replies 200 instead of 206, the transfer
/// silently restarts from the beginning.
pub struct HttpProtocol {
    client: std::result::Result<Client, String>,
}

impl HttpProtocol {
    /// Create a new HTTP protocol handler.
    ///
    /// The internal client keeps up to 8 idle connections per host
    /// (90 second idle timeout) and uses a 10 second connect timeout.
    pub fn new() -> Self {
        Self::with_pool_config(&PoolConfig::default())
    }

    /// Creates a handler whose HTTP pool follows the transfer pool policy.
    pub fn with_pool_config(config: &PoolConfig) -> Self {
        Self::with_pool_config_and_redirects(config, true)
    }

    /// Creates a handler with explicit connection-pool and redirect policy.
    ///
    /// If the configured `reqwest::Client` cannot be constructed, this fails
    /// closed rather than silently falling back to a default client that
    /// ignores redirect or timeout policies; subsequent requests return the
    /// initialization error.
    pub fn with_pool_config_and_redirects(config: &PoolConfig, follow_redirects: bool) -> Self {
        match Self::try_with_pool_config_and_redirects(config, follow_redirects) {
            Ok(protocol) => protocol,
            Err(error) => {
                tracing::error!(%error, "HTTP client initialization failed; failing closed");
                Self {
                    client: Err(format!("{error:#}")),
                }
            }
        }
    }

    /// Fallible constructor with explicit connection-pool and redirect policy.
    ///
    /// # Errors
    ///
    /// Returns an error if the underlying `reqwest::Client` cannot be built.
    pub fn try_with_pool_config_and_redirects(
        config: &PoolConfig,
        follow_redirects: bool,
    ) -> Result<Self> {
        let redirect_policy = if follow_redirects {
            crate::http_client::RedirectPolicy::follow_default()
        } else {
            crate::http_client::RedirectPolicy::None
        };
        let http_config = crate::http_client::config_with_pool(
            crate::http_client::HttpClientConfig::default(),
            config,
        )
        .with_redirect_policy(redirect_policy)
        // Streamed downloads and long-lived cache transfers manage their own
        // retry/timeout cadence; keep read_timeout unconstrained on the
        // pooled transfer client to avoid aborting slow server streams.
        .with_read_timeout(None);
        let client = crate::http_client::build_client(&http_config)?;
        Ok(Self { client: Ok(client) })
    }

    /// Create an HTTP protocol handler with a custom client.
    pub fn with_client(client: Client) -> Self {
        Self { client: Ok(client) }
    }

    /// Get a reference to the underlying reqwest client (for token refresh).
    ///
    /// # Errors
    ///
    /// Returns an error if the client failed to initialize.
    pub fn client(&self) -> Result<&Client> {
        self.client
            .as_ref()
            .map_err(|err| anyhow::anyhow!("HTTP client unavailable: {err}"))
    }

    /// Apply HTTP-header credentials (`Bearer`, `Basic`, `Header`) to
    /// a request builder. Other credential types are ignored.
    pub(super) fn apply_auth(
        &self,
        mut builder: reqwest::RequestBuilder,
        auth: Option<&Credential>,
    ) -> reqwest::RequestBuilder {
        match auth {
            Some(Credential::Bearer { token, .. }) => {
                builder = builder.bearer_auth(token);
            }
            Some(Credential::Basic { username, password }) => {
                builder = builder.basic_auth(username, Some(password));
            }
            Some(Credential::Header { name, value }) => {
                builder = builder.header(name.as_str(), value.as_str());
            }
            _ => {}
        }
        builder
    }

    /// Apply a request's explicit headers and the engine credential, emitting
    /// **exactly one** `Authorization` header.
    ///
    /// An explicit `Authorization` in `request.headers` takes precedence and
    /// suppresses the credential's: a caller that carries the auth in the
    /// headers (e.g. the token-exchange `POST`, which sends the provisioning
    /// secret) must not *also* get the engine credential appended. Two
    /// `Authorization` headers (like two `Content-Length`s) are rejected by
    /// strict edges such as Cloudflare with `400 Bad Request`.
    pub(super) fn apply_headers_and_auth(
        &self,
        mut builder: reqwest::RequestBuilder,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> reqwest::RequestBuilder {
        let mut has_explicit_auth = false;
        for (name, value) in &request.headers {
            if name.eq_ignore_ascii_case("authorization") {
                has_explicit_auth = true;
            }
            builder = builder.header(name.as_str(), value.as_str());
        }
        if !has_explicit_auth {
            builder = self.apply_auth(builder, auth);
        }
        builder
    }
}

impl Default for HttpProtocol {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Protocol for HttpProtocol {
    async fn execute(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        match request.method {
            Method::Get => self.do_get(request, auth).await,
            Method::Put => self.do_put(request, auth).await,
            Method::Post => self.do_post(request, auth).await,
            Method::Head => self.do_head(request, auth).await,
            Method::Delete => self.do_delete(request, auth).await,
        }
    }

    async fn stream(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<(TransferResult, ByteStream)> {
        match request.method {
            Method::Get => self.do_get_stream(request, auth).await,
            Method::Put => {
                // PUT returns metadata + empty stream (upload direction).
                let result = self.do_put(request, auth).await?;
                let stream: ByteStream = Box::pin(futures_util::stream::empty());
                Ok((result, stream))
            }
            Method::Post => {
                // POST returns metadata + empty stream (upload direction).
                let result = self.do_post(request, auth).await?;
                let stream: ByteStream = Box::pin(futures_util::stream::empty());
                Ok((result, stream))
            }
            Method::Head => {
                let result = self.do_head(request, auth).await?;
                let stream: ByteStream = Box::pin(futures_util::stream::empty());
                Ok((result, stream))
            }
            Method::Delete => {
                let result = self.do_delete(request, auth).await?;
                let stream: ByteStream = Box::pin(futures_util::stream::empty());
                Ok((result, stream))
            }
        }
    }

    fn supports_resume(&self) -> bool {
        true
    }

    fn supports_multipart(&self) -> bool {
        false
    }
}
