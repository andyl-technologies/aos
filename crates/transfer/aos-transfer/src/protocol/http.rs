//! HTTP/HTTPS protocol implementation.
//!
//! Uses `reqwest` with HTTP/1.1 + HTTP/2 via ALPN negotiation. Supports:
//! - GET with Range headers (resume)
//! - PUT with Content-Length / streaming body
//! - HEAD for existence/size checks
//! - Streaming response bodies (bytes_stream)

use std::path::PathBuf;

use anyhow::{Context, Result};
use async_trait::async_trait;
use futures_util::StreamExt;
use reqwest::Client;

use super::{ByteStream, Protocol};
use crate::auth::Credential;
use crate::pool::PoolConfig;
use crate::types::{Method, TransferBody, TransferOutput, TransferRequest, TransferResult};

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

/// Limits unsuccessful reads independently of the remote's response size.
async fn bounded_error_body(mut response: reqwest::Response, maximum_bytes: Option<u64>) -> String {
    let limit = maximum_bytes.unwrap_or(8192).min(8192) as usize;
    let mut bytes = Vec::with_capacity(limit);
    while bytes.len() < limit {
        let chunk = match response.chunk().await {
            Ok(Some(chunk)) => chunk,
            Ok(None) | Err(_) => break,
        };
        let count = chunk.len().min(limit - bytes.len());
        bytes.extend_from_slice(&chunk[..count]);
    }

    // Invalid UTF-8 can expand during decoding; keep the rendered diagnostic
    // within the same byte bound without cutting through a UTF-8 sequence.
    let mut body = String::from_utf8_lossy(&bytes).into_owned();
    if body.len() > limit {
        let mut end = limit;
        while !body.is_char_boundary(end) {
            end -= 1;
        }
        body.truncate(end);
    }
    body
}

async fn bounded_response_body(
    mut response: reqwest::Response,
    maximum_bytes: Option<u64>,
) -> Result<Vec<u8>> {
    let maximum = maximum_bytes.unwrap_or(u64::MAX);
    if response
        .content_length()
        .is_some_and(|content_length| content_length > maximum)
    {
        anyhow::bail!("response exceeds the {maximum} byte limit");
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.context("reading response body")? {
        let next = (bytes.len() as u64)
            .checked_add(chunk.len() as u64)
            .context("response body size overflow")?;
        if next > maximum {
            anyhow::bail!("response exceeds the {maximum} byte limit");
        }
        bytes
            .try_reserve(chunk.len())
            .context("reserving response body storage")?;
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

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
            crate::http_client::RedirectPolicy::Follow
        } else {
            crate::http_client::RedirectPolicy::None
        };
        let http_config = crate::http_client::HttpClientConfig::default()
            .with_pool_config(config)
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
    fn apply_auth(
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
    fn apply_headers_and_auth(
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

impl HttpProtocol {
    /// GET that returns headers/status + a byte stream (no buffering).
    ///
    /// Adds a `Range` header when resuming to an existing output file;
    /// the returned result's `bytes_transferred` is pre-seeded with the
    /// resume offset and updated by the caller as chunks arrive.
    async fn do_get_stream(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<(TransferResult, ByteStream)> {
        let mut builder = self.client()?.get(&request.url);
        builder = self.apply_headers_and_auth(builder, request, auth);

        // Handle resume.
        let mut resume_offset: u64 = 0;
        let mut resumed = false;

        if request.resume {
            let existing_size = committed_position(&request.output).await?;
            if existing_size > 0 {
                builder = builder.header("Range", format!("bytes={existing_size}-"));
                resume_offset = existing_size;
                resumed = true;
            }
        }

        let response = builder
            .send()
            .await
            .with_context(|| format!("GET {}", request.url))?;

        let status = response.status().as_u16();

        if status >= 400 {
            let body = bounded_error_body(response, request.maximum_bytes).await;
            return Err(HttpStatusError {
                status,
                url: request.url.clone(),
                body,
            }
            .into());
        }

        if resumed && status == 200 && matches!(request.output, TransferOutput::Sink(_)) {
            anyhow::bail!("server ignored the resume range for {}", request.url);
        } else if resumed && status == 200 {
            resume_offset = 0;
            resumed = false;
        } else if resumed {
            validate_resumed_response(
                &response,
                resume_offset,
                request.expected_size,
                &request.url,
            )?;
        }

        let content_length = response.content_length();
        let response_headers = collect_headers(&response);

        let result = TransferResult {
            status,
            headers: response_headers,
            bytes_transferred: resume_offset, // Will be updated by the caller as chunks arrive.
            content_length,
            body: None,
            hash: None,
            resumed,
        };

        // Return the raw byte stream from reqwest.
        let stream: ByteStream = Box::pin(
            response
                .bytes_stream()
                .map(|r| r.map_err(|e| anyhow::anyhow!("reading response chunk: {e}"))),
        );

        Ok((result, stream))
    }

    /// Buffering GET: downloads the full body into the request's
    /// output destination (memory, file with optional resume, or
    /// callback) before returning.
    async fn do_get(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        let mut builder = self.client()?.get(&request.url);
        builder = self.apply_headers_and_auth(builder, request, auth);

        // Handle resume: check existing file size and add Range header.
        let mut resume_offset: u64 = 0;
        let mut resumed = false;

        if request.resume {
            let existing_size = committed_position(&request.output).await?;
            if existing_size > 0 {
                builder = builder.header("Range", format!("bytes={existing_size}-"));
                resume_offset = existing_size;
                resumed = true;
            }
        }

        let response = builder
            .send()
            .await
            .with_context(|| format!("GET {}", request.url))?;

        let status = response.status().as_u16();

        // Check for error status.
        if status >= 400 {
            let body = bounded_error_body(response, request.maximum_bytes).await;
            return Err(HttpStatusError {
                status,
                url: request.url.clone(),
                body,
            }
            .into());
        }

        // A full response safely restarts the destination. A partial response
        // must prove that it begins at the existing file boundary; blindly
        // appending a mismatched range would create a corrupt object.
        if resumed && status == 200 && matches!(request.output, TransferOutput::Sink(_)) {
            anyhow::bail!("server ignored the resume range for {}", request.url);
        } else if resumed && status == 200 {
            resume_offset = 0;
            resumed = false;
        } else if resumed {
            validate_resumed_response(
                &response,
                resume_offset,
                request.expected_size,
                &request.url,
            )?;
        }

        let content_length = response.content_length();
        let response_headers = collect_headers(&response);

        // Stream the response body.
        match &request.output {
            TransferOutput::Memory => {
                let bytes = response
                    .bytes()
                    .await
                    .with_context(|| format!("reading body from {}", request.url))?;
                let bytes_transferred = bytes.len() as u64;

                Ok(TransferResult {
                    status,
                    headers: response_headers,
                    bytes_transferred,
                    content_length,
                    body: Some(bytes.to_vec()),
                    hash: None,
                    resumed,
                })
            }
            TransferOutput::File(path) => {
                let bytes = stream_to_file(response, path, resumed, resume_offset).await?;

                Ok(TransferResult {
                    status,
                    headers: response_headers,
                    bytes_transferred: bytes,
                    content_length,
                    body: None,
                    hash: None,
                    resumed,
                })
            }
            TransferOutput::Callback(cb) => {
                let mut bytes_transferred: u64 = 0;
                let mut stream = response.bytes_stream();

                while let Some(chunk) = stream.next().await {
                    let chunk = chunk.with_context(|| "reading response chunk")?;
                    cb(&chunk)?;
                    bytes_transferred += chunk.len() as u64;
                }

                Ok(TransferResult {
                    status,
                    headers: response_headers,
                    bytes_transferred,
                    content_length,
                    body: None,
                    hash: None,
                    resumed,
                })
            }
            TransferOutput::Sink(sink) => {
                let mut bytes_transferred = resume_offset;
                let mut stream = response.bytes_stream();

                while let Some(chunk) = stream.next().await {
                    let chunk = chunk.with_context(|| "reading response chunk")?;
                    sink.write(&chunk)?;
                    bytes_transferred = bytes_transferred
                        .checked_add(chunk.len() as u64)
                        .context("HTTP sink byte count overflow")?;
                }
                sink.flush()?;

                Ok(TransferResult {
                    status,
                    headers: response_headers,
                    bytes_transferred,
                    content_length,
                    body: None,
                    hash: None,
                    resumed,
                })
            }
        }
    }

    /// Attaches a `TransferBody` (in-memory bytes or streamed file) to a
    /// request builder.
    async fn attach_request_body(
        builder: reqwest::RequestBuilder,
        body: Option<&TransferBody>,
    ) -> Result<reqwest::RequestBuilder> {
        match body {
            Some(TransferBody::Bytes(data)) => {
                // reqwest derives Content-Length from a sized in-memory body.
                // Setting it manually too emits a *duplicate* Content-Length
                // header, which strict edges (Cloudflare) reject with 400. Let
                // reqwest set it. (The File arm below keeps an explicit length
                // because its wrapped stream has no inherent size.)
                Ok(builder.body(data.clone()))
            }
            Some(TransferBody::File(path)) => {
                let file = tokio::fs::File::open(path)
                    .await
                    .with_context(|| format!("opening file {}", path.display()))?;
                let metadata = file.metadata().await?;
                let file_len = metadata.len();
                let stream = tokio_util::io::ReaderStream::new(file);
                let body = reqwest::Body::wrap_stream(stream);
                Ok(builder
                    .header("Content-Length", file_len.to_string())
                    .body(body))
            }
            Some(TransferBody::Stream(_reader)) => {
                // We cannot consume the reader through a shared reference, so for
                // the direct protocol path we reject streamed readers here.
                // The transfer engine's streaming path handles this properly.
                anyhow::bail!(
                    "stream body upload not directly supported via Protocol::execute(); use TransferEngine"
                );
            }
            None => Ok(builder),
        }
    }

    /// PUT with a bytes or streamed-from-file body. Sets an explicit
    /// `Content-Length`; `TransferBody::Stream` is rejected on this
    /// path (the engine handles streamed uploads).
    async fn do_put(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        let builder = self.client()?.put(&request.url);
        let builder = self.apply_headers_and_auth(builder, request, auth);
        let builder = Self::attach_request_body(builder, request.body.as_ref()).await?;

        let response = builder
            .send()
            .await
            .with_context(|| format!("PUT {}", request.url))?;

        let status = response.status().as_u16();
        let headers = collect_headers(&response);
        let content_length = response.content_length();

        if status >= 400 {
            let body = bounded_error_body(response, request.maximum_bytes).await;
            return Err(HttpStatusError {
                status,
                url: request.url.clone(),
                body,
            }
            .into());
        }
        let body = Some(bounded_response_body(response, request.maximum_bytes).await?);

        Ok(TransferResult {
            status,
            headers,
            bytes_transferred: body.as_ref().map_or(0, |b| b.len() as u64),
            content_length,
            body,
            hash: None,
            resumed: false,
        })
    }

    /// POST with a bytes or streamed-from-file body. Mirrors
    /// [`do_put`](Self::do_put) but uses the POST method.
    async fn do_post(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        let builder = self.client()?.post(&request.url);
        let builder = self.apply_headers_and_auth(builder, request, auth);
        let builder = Self::attach_request_body(builder, request.body.as_ref()).await?;

        let response = builder
            .send()
            .await
            .with_context(|| format!("POST {}", request.url))?;

        let status = response.status().as_u16();
        let headers = collect_headers(&response);
        let content_length = response.content_length();

        if status >= 400 {
            let body = bounded_error_body(response, request.maximum_bytes).await;
            return Err(HttpStatusError {
                status,
                url: request.url.clone(),
                body,
            }
            .into());
        }
        let body = Some(bounded_response_body(response, request.maximum_bytes).await?);

        Ok(TransferResult {
            status,
            headers,
            bytes_transferred: body.as_ref().map_or(0, |b| b.len() as u64),
            content_length,
            body,
            hash: None,
            resumed: false,
        })
    }

    /// HEAD request. Note that error statuses (4xx/5xx) are returned
    /// in the result rather than as an `Err`, so callers can probe for
    /// existence.
    async fn do_head(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        let mut builder = self.client()?.head(&request.url);
        builder = self.apply_headers_and_auth(builder, request, auth);

        let response = builder
            .send()
            .await
            .with_context(|| format!("HEAD {}", request.url))?;

        let status = response.status().as_u16();
        let headers = collect_headers(&response);
        let content_length = response.content_length();

        Ok(TransferResult {
            status,
            headers,
            bytes_transferred: 0,
            content_length,
            body: None,
            hash: None,
            resumed: false,
        })
    }

    /// DELETE request. Fails with an [`HttpStatusError`] on 4xx/5xx statuses.
    async fn do_delete(
        &self,
        request: &TransferRequest,
        auth: Option<&Credential>,
    ) -> Result<TransferResult> {
        let mut builder = self.client()?.delete(&request.url);
        builder = self.apply_headers_and_auth(builder, request, auth);

        let response = builder
            .send()
            .await
            .with_context(|| format!("DELETE {}", request.url))?;

        let status = response.status().as_u16();
        let headers = collect_headers(&response);

        if status >= 400 {
            let body = bounded_error_body(response, request.maximum_bytes).await;
            return Err(HttpStatusError {
                status,
                url: request.url.clone(),
                body,
            }
            .into());
        }

        Ok(TransferResult {
            status,
            headers,
            bytes_transferred: 0,
            content_length: None,
            body: None,
            hash: None,
            resumed: false,
        })
    }
}

/// Returns the committed resume position for a path or replayable sink.
async fn committed_position(output: &TransferOutput) -> Result<u64> {
    match output {
        TransferOutput::File(path) => match tokio::fs::metadata(path).await {
            Ok(metadata) => Ok(metadata.len()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(error) => Err(error.into()),
        },
        TransferOutput::Sink(sink) => sink.position(),
        TransferOutput::Memory | TransferOutput::Callback(_) => Ok(0),
    }
}

/// Verifies that a ranged response is safe to append to a partial file.
fn validate_resumed_response(
    response: &reqwest::Response,
    expected_start: u64,
    expected_size: Option<u64>,
    url: &str,
) -> Result<()> {
    if response.status() != reqwest::StatusCode::PARTIAL_CONTENT {
        anyhow::bail!(
            "resume for {url} returned HTTP {}, expected 206 Partial Content",
            response.status()
        );
    }

    let content_range = response
        .headers()
        .get(reqwest::header::CONTENT_RANGE)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| anyhow::anyhow!("resumed response for {url} omitted Content-Range"))?;
    let (range, total) = content_range
        .strip_prefix("bytes ")
        .and_then(|value| value.split_once('/'))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "resumed response for {url} has invalid Content-Range {content_range:?}"
            )
        })?;
    let range = range.split_once('-').ok_or_else(|| {
        anyhow::anyhow!("resumed response for {url} has invalid Content-Range {content_range:?}")
    })?;
    let actual_start = range.0.parse::<u64>().with_context(|| {
        format!("resumed response for {url} has invalid Content-Range {content_range:?}")
    })?;
    if actual_start != expected_start {
        anyhow::bail!(
            "resumed response for {url} starts at byte {actual_start}, expected {expected_start}"
        );
    }
    if let Some(expected_size) = expected_size {
        let actual_end = range.1.parse::<u64>().with_context(|| {
            format!("resumed response for {url} has invalid Content-Range {content_range:?}")
        })?;
        let actual_total = total.parse::<u64>().with_context(|| {
            format!("resumed response for {url} has invalid Content-Range {content_range:?}")
        })?;
        if actual_total != expected_size || actual_end.checked_add(1) != Some(expected_size) {
            anyhow::bail!(
                "resumed response for {url} has inconsistent Content-Range {content_range:?}"
            );
        }
    }
    Ok(())
}

/// Stream a response body to a file, creating parent directories.
///
/// If `append` is true, opens the file in append mode for resume.
/// Returns `offset + bytes_written` so resumed transfers report the
/// total file size.
async fn stream_to_file(
    response: reqwest::Response,
    path: &PathBuf,
    append: bool,
    offset: u64,
) -> Result<u64> {
    use tokio::io::AsyncWriteExt;

    // Ensure parent directory exists.
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("creating directory {}", parent.display()))?;
    }

    let mut file = if append {
        tokio::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .await
            .with_context(|| format!("opening {} for append", path.display()))?
    } else {
        tokio::fs::File::create(path)
            .await
            .with_context(|| format!("creating {}", path.display()))?
    };

    let mut bytes_written: u64 = 0;
    let mut stream = response.bytes_stream();

    while let Some(chunk) = stream.next().await {
        let chunk = chunk.with_context(|| "reading response chunk")?;
        file.write_all(&chunk)
            .await
            .with_context(|| format!("writing to {}", path.display()))?;
        bytes_written += chunk.len() as u64;
    }

    file.flush().await?;

    Ok(offset + bytes_written)
}

/// Collect response headers into a Vec of (name, value) pairs.
///
/// Header values that are not valid UTF-8 are replaced with an empty
/// string.
fn collect_headers(response: &reqwest::Response) -> Vec<(String, String)> {
    response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                value.to_str().unwrap_or("").to_string(),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_single_response_server(status_line: &'static str, body: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept connection");
            let mut request_buf = [0_u8; 4096];
            let _ = stream.read(&mut request_buf).await;

            let header = format!(
                "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.shutdown().await;
        });

        format!("http://{addr}/object")
    }

    fn test_protocol() -> HttpProtocol {
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("build test client");
        HttpProtocol::with_client(client)
    }

    #[tokio::test]
    async fn do_post_enforces_maximum_bytes_on_success() {
        let protocol = test_protocol();

        let ok_url = spawn_single_response_server("200 OK", b"hello".to_vec()).await;
        let ok_req = TransferRequest::post(&ok_url, b"payload".to_vec()).with_maximum_bytes(5);
        let result = protocol.execute(&ok_req, None).await.expect("within cap");
        assert_eq!(result.status, 200);
        assert_eq!(result.body.as_deref(), Some(b"hello".as_slice()));

        let over_url = spawn_single_response_server("200 OK", b"hello!".to_vec()).await;
        let over_req = TransferRequest::post(&over_url, b"payload".to_vec()).with_maximum_bytes(5);
        let err = protocol
            .execute(&over_req, None)
            .await
            .expect_err("oversized POST response must fail");
        assert!(err.to_string().contains("exceeds the 5 byte limit"));
    }

    #[tokio::test]
    async fn do_post_returns_typed_http_status_error_with_bounded_body() {
        let protocol = test_protocol();
        let url = spawn_single_response_server("429 Too Many Requests", vec![b'x'; 20_000]).await;
        let request = TransferRequest::post(&url, b"body".to_vec()).with_maximum_bytes(128);

        let err = protocol
            .execute(&request, None)
            .await
            .expect_err("429 must fail");
        let status_err = err
            .downcast_ref::<HttpStatusError>()
            .expect("POST error must be typed HttpStatusError");
        assert_eq!(status_err.status, 429);
        assert_eq!(status_err.body.len(), 128);
    }

    #[tokio::test]
    async fn do_delete_returns_typed_http_status_error_with_bounded_body() {
        let protocol = test_protocol();
        let url = spawn_single_response_server("503 Service Unavailable", vec![b'y'; 20_000]).await;
        let mut request = TransferRequest::head(&url).with_maximum_bytes(64);
        request.method = Method::Delete;

        let err = protocol
            .execute(&request, None)
            .await
            .expect_err("503 must fail");
        let status_err = err
            .downcast_ref::<HttpStatusError>()
            .expect("DELETE error must be typed HttpStatusError");
        assert_eq!(status_err.status, 503);
        assert_eq!(status_err.body.len(), 64);
    }

    async fn spawn_custom_response_server(raw_response: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept connection");
            let mut request_buf = [0_u8; 4096];
            let _ = stream.read(&mut request_buf).await;
            let _ = stream.write_all(&raw_response).await;
            let _ = stream.shutdown().await;
        });

        format!("http://{addr}/object")
    }

    async fn raw_reqwest_response(raw_response: Vec<u8>) -> reqwest::Response {
        let url = spawn_custom_response_server(raw_response).await;
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("build client");
        client.get(&url).send().await.expect("send request")
    }

    #[tokio::test]
    async fn validate_resumed_response_accepts_exact_206_and_rejects_mismatches() {
        let ok = raw_reqwest_response(
            b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 5-9/10\r\nContent-Length: 5\r\nConnection: close\r\n\r\n56789"
                .to_vec(),
        )
        .await;
        validate_resumed_response(&ok, 5, Some(10), "http://example/obj")
            .expect("exact matching 206 must succeed");

        let non_206 = raw_reqwest_response(
            b"HTTP/1.1 200 OK\r\nContent-Range: bytes 5-9/10\r\nContent-Length: 5\r\nConnection: close\r\n\r\n56789"
                .to_vec(),
        )
        .await;
        let err = validate_resumed_response(&non_206, 5, Some(10), "http://example/obj")
            .expect_err("200 must be rejected by validate_resumed_response");
        assert!(err.to_string().contains("expected 206 Partial Content"));

        let missing_header = raw_reqwest_response(
            b"HTTP/1.1 206 Partial Content\r\nContent-Length: 5\r\nConnection: close\r\n\r\n56789"
                .to_vec(),
        )
        .await;
        let err = validate_resumed_response(&missing_header, 5, Some(10), "http://example/obj")
            .expect_err("missing Content-Range must fail");
        assert!(err.to_string().contains("omitted Content-Range"));

        let wrong_start = raw_reqwest_response(
            b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-9/10\r\nContent-Length: 6\r\nConnection: close\r\n\r\n456789"
                .to_vec(),
        )
        .await;
        let err = validate_resumed_response(&wrong_start, 5, Some(10), "http://example/obj")
            .expect_err("wrong start offset must fail");
        assert!(err.to_string().contains("starts at byte 4, expected 5"));

        let bad_total = raw_reqwest_response(
            b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 5-9/11\r\nContent-Length: 5\r\nConnection: close\r\n\r\n56789"
                .to_vec(),
        )
        .await;
        let err = validate_resumed_response(&bad_total, 5, Some(10), "http://example/obj")
            .expect_err("total size mismatch must fail");
        assert!(err.to_string().contains("inconsistent Content-Range"));

        let truncated_end = raw_reqwest_response(
            b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 5-8/10\r\nContent-Length: 4\r\nConnection: close\r\n\r\n5678"
                .to_vec(),
        )
        .await;
        let err = validate_resumed_response(&truncated_end, 5, Some(10), "http://example/obj")
            .expect_err("end mismatch must fail");
        assert!(err.to_string().contains("inconsistent Content-Range"));
    }

    #[tokio::test]
    async fn do_get_resume_handles_200_fallback_for_file_and_rejects_ignored_range_for_sink() {
        let protocol = test_protocol();

        // File output: 200 OK restarts cleanly from byte 0 instead of appending.
        let dir = tempfile::tempdir().expect("tempdir");
        let dest = dir.path().join("partial.bin");
        tokio::fs::write(&dest, b"stale")
            .await
            .expect("seed partial file");
        let url = spawn_single_response_server("200 OK", b"fresh-full-body".to_vec()).await;
        let request = TransferRequest::get_to_file(&url, dest.clone()).with_resume();
        let result = protocol
            .execute(&request, None)
            .await
            .expect("200 fallback should restart file download");
        assert_eq!(result.status, 200);
        assert!(!result.resumed);
        assert_eq!(
            tokio::fs::read(&dest).await.expect("read restarted file"),
            b"fresh-full-body"
        );

        // Sink output: a server that ignores Range and returns 200 must fail closed.
        struct PreSeededSink(u64);
        impl crate::types::TransferSink for PreSeededSink {
            fn position(&self) -> Result<u64> {
                Ok(self.0)
            }
            fn write(&self, _bytes: &[u8]) -> Result<()> {
                Ok(())
            }
            fn flush(&self) -> Result<()> {
                Ok(())
            }
        }
        let sink_url = spawn_single_response_server("200 OK", b"full-body".to_vec()).await;
        let mut sink_req = TransferRequest::get(&sink_url).with_resume();
        sink_req.output = TransferOutput::Sink(std::sync::Arc::new(PreSeededSink(4)));
        let err = protocol
            .execute(&sink_req, None)
            .await
            .expect_err("sink must reject 200 OK when Range was sent");
        assert!(err.to_string().contains("server ignored the resume range"));
    }

    #[tokio::test]
    async fn bounded_error_body_and_bounded_response_body_enforce_limits() {
        // Invalid UTF-8 bytes expand to 3-byte U+FFFD replacement chars; body must stay <= limit.
        let bad_utf8_resp = raw_reqwest_response(
            [
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 10\r\nConnection: close\r\n\r\n"
                    .as_slice(),
                &[0xff; 10],
            ]
            .concat(),
        )
        .await;
        let body = bounded_error_body(bad_utf8_resp, Some(5)).await;
        assert!(body.len() <= 5);
        assert!(std::str::from_utf8(body.as_bytes()).is_ok());

        // Oversized Content-Length is rejected before buffering.
        let cl_over = raw_reqwest_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789"
                .to_vec(),
        )
        .await;
        let err = bounded_response_body(cl_over, Some(8))
            .await
            .expect_err("oversized Content-Length must fail");
        assert!(err.to_string().contains("exceeds the 8 byte limit"));

        // Oversized chunked response (no Content-Length) is rejected mid-stream.
        let chunked_over = raw_reqwest_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n"
                .to_vec(),
        )
        .await;
        let err = bounded_response_body(chunked_over, Some(7))
            .await
            .expect_err("oversized chunked body must fail");
        assert!(err.to_string().contains("exceeds the 7 byte limit"));

        // Within-limit chunked response succeeds.
        let chunked_ok = raw_reqwest_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                .to_vec(),
        )
        .await;
        assert_eq!(
            bounded_response_body(chunked_ok, Some(5))
                .await
                .expect("within limit"),
            b"hello"
        );
    }

    #[test]
    fn apply_auth_and_explicit_authorization_header_behavior() {
        let protocol = test_protocol();
        let client = protocol.client().expect("client");

        let bearer_req = protocol
            .apply_auth(
                client.get("http://127.0.0.1/test"),
                Some(&Credential::Bearer {
                    token: "secret-tok".to_string(),
                    refresh: None,
                }),
            )
            .build()
            .expect("build bearer");
        assert_eq!(
            bearer_req
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer secret-tok")
        );

        let basic_req = protocol
            .apply_auth(
                client.get("http://127.0.0.1/test"),
                Some(&Credential::Basic {
                    username: "alice".to_string(),
                    password: "pw".to_string(),
                }),
            )
            .build()
            .expect("build basic");
        assert_eq!(
            basic_req
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok()),
            Some("Basic YWxpY2U6cHc=")
        );

        let custom_req = protocol
            .apply_auth(
                client.get("http://127.0.0.1/test"),
                Some(&Credential::Header {
                    name: "X-Api-Key".to_string(),
                    value: "k-123".to_string(),
                }),
            )
            .build()
            .expect("build custom header");
        assert_eq!(
            custom_req
                .headers()
                .get("x-api-key")
                .and_then(|v| v.to_str().ok()),
            Some("k-123")
        );

        // Explicit Authorization in request.headers suppresses the engine credential.
        let tx_req = TransferRequest::get("http://127.0.0.1/test")
            .with_header("Authorization", "Bearer explicit-only");
        let built = protocol
            .apply_headers_and_auth(
                client.get(&tx_req.url),
                &tx_req,
                Some(&Credential::Bearer {
                    token: "engine-cred".to_string(),
                    refresh: None,
                }),
            )
            .build()
            .expect("build explicit auth");
        let auth_values: Vec<&str> = built
            .headers()
            .get_all(reqwest::header::AUTHORIZATION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(auth_values, vec!["Bearer explicit-only"]);
    }

    #[tokio::test]
    async fn redirect_policy_controls_whether_302_is_followed() {
        let target_url = spawn_single_response_server("200 OK", b"redirected-ok".to_vec()).await;
        let redirect_raw = format!(
            "HTTP/1.1 302 Found\r\nLocation: {target_url}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .into_bytes();

        let no_follow_url = spawn_custom_response_server(redirect_raw.clone()).await;
        let no_follow =
            HttpProtocol::try_with_pool_config_and_redirects(&PoolConfig::default(), false)
                .expect("build no-redirect protocol");
        let res = no_follow
            .execute(&TransferRequest::get(&no_follow_url), None)
            .await
            .expect("302 should return directly when redirects disabled");
        assert_eq!(res.status, 302);

        let follow_url = spawn_custom_response_server(redirect_raw).await;
        let follow = HttpProtocol::try_with_pool_config_and_redirects(&PoolConfig::default(), true)
            .expect("build follow-redirect protocol");
        let res = follow
            .execute(&TransferRequest::get(&follow_url), None)
            .await
            .expect("302 should be followed when enabled");
        assert_eq!(res.status, 200);
        assert_eq!(res.body.as_deref(), Some(b"redirected-ok".as_slice()));
    }
}
