//! Reusable loopback HTTP/1.1 test server fixtures for workspace unit and
//! integration tests.
//!
//! Provides an async Tokio-backed loopback server ([`TestHttpServer`]) that
//! binds an ephemeral `127.0.0.1:0` port and aborts its background accept task
//! automatically when dropped.
//!
//! # Operating modes
//!
//! - [`TestHttpServer::serve_raw_once`]: Accepts a single request and replies
//!   with verbatim wire bytes (for malformed headers, truncated bodies, or
//!   raw chunked framing tests).
//! - [`TestHttpServer::serve_sequence`]: Serves a fixed ordered sequence of
//!   [`TestResponse`] values and delivers all [`CapturedRequest`] records over
//!   a oneshot channel once the sequence finishes.
//! - [`TestHttpServer::serve_handler`]: Dispatches arbitrary concurrent HTTP
//!   requests through a caller-supplied closure.
//! - [`TestHttpServer::serve_static_dir`]: Serves regular files beneath a local
//!   root directory for `GET` and `HEAD` requests with path-traversal
//!   protection and RFC 3986 percent-decoding.
//!
//! # Examples
//!
//! ```no_run
//! use aos_http::test_server::{TestHttpServer, TestResponse};
//!
//! # async fn example() -> anyhow::Result<()> {
//! let (server, requests) = TestHttpServer::serve_sequence([
//!     TestResponse::ok_text("hello"),
//! ])
//! .await?;
//!
//! let client = aos_http::build_client(&aos_http::HttpClientConfig::default().with_no_proxy(true))?;
//! let body = client.get(server.url("/greeting")).send().await?.text().await?;
//! assert_eq!(body, "hello");
//!
//! let captured = requests.await?;
//! assert_eq!(captured[0].method, "GET");
//! assert_eq!(captured[0].target, "/greeting");
//! # Ok(())
//! # }
//! ```

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context as _, Result, bail};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// Maximum request header block size accepted by [`TestHttpServer`] (64 KiB).
const MAX_REQUEST_HEADER_BYTES: usize = 64 * 1024;

/// Maximum request body size accepted by [`TestHttpServer`] (16 MiB).
const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Parsed HTTP/1.x request captured by [`TestHttpServer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedRequest {
    /// HTTP request method token (for example `"GET"`, `"HEAD"`, `"POST"`, or `"PUT"`).
    pub method: String,
    /// Raw request target from the request line (for example `"/v1/items?page=1"`).
    pub target: String,
    /// ASCII-lowercased HTTP request headers.
    ///
    /// Repeated header names are joined with `", "` per RFC 9110.
    pub headers: BTreeMap<String, String>,
    /// Decoded request body bytes (`Content-Length` or `Transfer-Encoding: chunked`).
    pub body: Vec<u8>,
}

impl CapturedRequest {
    /// Returns the path portion of [`Self::target`] before any `'?'` query delimiter.
    #[must_use]
    pub fn path(&self) -> &str {
        self.target
            .split_once('?')
            .map_or(self.target.as_str(), |(path, _)| path)
    }

    /// Looks up a header value case-insensitively.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    /// Returns the reconstructed HTTP/1.1 request line (`"<METHOD> <TARGET> HTTP/1.1"`).
    #[must_use]
    pub fn request_line(&self) -> String {
        format!("{} {} HTTP/1.1", self.method, self.target)
    }

    /// Decodes [`Self::body`] as lossy UTF-8 text.
    #[must_use]
    pub fn body_text(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.body)
    }

    /// Deserializes [`Self::body`] as JSON into `T`.
    ///
    /// # Errors
    ///
    /// Returns an error if [`Self::body`] is not valid JSON for `T`.
    pub fn body_json<T: DeserializeOwned>(&self) -> Result<T> {
        serde_json::from_slice(&self.body).context("decoding captured HTTP request body as JSON")
    }
}

/// Wire representation of a response emitted by [`TestHttpServer`].
#[derive(Clone, Debug)]
enum ResponseKind {
    Raw(Vec<u8>),
    Structured {
        status: u16,
        reason: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        declared_length: Option<usize>,
    },
    Chunked {
        status: u16,
        reason: String,
        headers: Vec<(String, String)>,
        chunks: Vec<Vec<u8>>,
    },
}

/// HTTP/1.1 response builder used by [`TestHttpServer`].
#[derive(Clone, Debug)]
pub struct TestResponse {
    kind: ResponseKind,
}

impl TestResponse {
    /// Constructs a response transmitted verbatim as raw wire bytes.
    ///
    /// Useful for testing malformed `Content-Length` headers, truncated bodies,
    /// or custom framing. Calling [`Self::with_header`] on a raw response has
    /// no effect.
    #[must_use]
    pub fn raw(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            kind: ResponseKind::Raw(bytes.into()),
        }
    }

    /// Constructs a fixed-length HTTP/1.1 response with the given status code,
    /// reason phrase, and body bytes.
    #[must_use]
    pub fn status(status: u16, reason: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        Self {
            kind: ResponseKind::Structured {
                status,
                reason: reason.into(),
                headers: Vec::new(),
                body: body.into(),
                declared_length: None,
            },
        }
    }

    /// Constructs a `200 OK` plain-text response (`Content-Type: text/plain`).
    #[must_use]
    pub fn ok_text(body: impl Into<String>) -> Self {
        Self::status(200, "OK", body.into().into_bytes()).with_header("Content-Type", "text/plain")
    }

    /// Constructs a JSON response (`Content-Type: application/json`) serialized
    /// from `value`.
    ///
    /// # Errors
    ///
    /// Returns an error if `value` fails JSON serialization.
    pub fn json<T: Serialize>(status: u16, value: &T) -> Result<Self> {
        let body = serde_json::to_vec(value).context("serializing TestResponse JSON body")?;
        Ok(Self::status(status, default_reason(status), body)
            .with_header("Content-Type", "application/json"))
    }

    /// Constructs a response framed with `Transfer-Encoding: chunked`.
    #[must_use]
    pub fn chunked(status: u16, chunks: &[&[u8]]) -> Self {
        Self {
            kind: ResponseKind::Chunked {
                status,
                reason: default_reason(status).to_string(),
                headers: Vec::new(),
                chunks: chunks.iter().map(|chunk| chunk.to_vec()).collect(),
            },
        }
    }

    /// Constructs a `HEAD`-style response with an explicit `Content-Length` and
    /// an empty body.
    #[must_use]
    pub fn head_status(status: u16, reason: impl Into<String>, content_length: usize) -> Self {
        Self {
            kind: ResponseKind::Structured {
                status,
                reason: reason.into(),
                headers: Vec::new(),
                body: Vec::new(),
                declared_length: Some(content_length),
            },
        }
    }

    /// Appends an HTTP response header to a structured or chunked response.
    ///
    /// Has no effect on responses constructed with [`Self::raw`].
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        match &mut self.kind {
            ResponseKind::Raw(_) => {}
            ResponseKind::Structured { headers, .. } | ResponseKind::Chunked { headers, .. } => {
                headers.push((name.into(), value.into()));
            }
        }
        self
    }

    /// Encodes the response into HTTP/1.1 wire bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        match self.kind {
            ResponseKind::Raw(bytes) => bytes,
            ResponseKind::Structured {
                status,
                reason,
                headers,
                body,
                declared_length,
            } => {
                let has_content_length = headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case("content-length"));
                let has_connection = headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case("connection"));
                let content_length = declared_length.unwrap_or(body.len());

                let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
                for (name, value) in &headers {
                    head.push_str(name);
                    head.push_str(": ");
                    head.push_str(value);
                    head.push_str("\r\n");
                }
                if !has_content_length {
                    head.push_str(&format!("Content-Length: {content_length}\r\n"));
                }
                if !has_connection {
                    head.push_str("Connection: close\r\n");
                }
                head.push_str("\r\n");

                let mut out = head.into_bytes();
                out.extend_from_slice(&body);
                out
            }
            ResponseKind::Chunked {
                status,
                reason,
                headers,
                chunks,
            } => {
                let has_transfer_encoding = headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"));
                let has_connection = headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case("connection"));

                let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
                for (name, value) in &headers {
                    head.push_str(name);
                    head.push_str(": ");
                    head.push_str(value);
                    head.push_str("\r\n");
                }
                if !has_transfer_encoding {
                    head.push_str("Transfer-Encoding: chunked\r\n");
                }
                if !has_connection {
                    head.push_str("Connection: close\r\n");
                }
                head.push_str("\r\n");

                let mut out = head.into_bytes();
                for chunk in chunks {
                    if chunk.is_empty() {
                        continue;
                    }
                    out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                    out.extend_from_slice(&chunk);
                    out.extend_from_slice(b"\r\n");
                }
                out.extend_from_slice(b"0\r\n\r\n");
                out
            }
        }
    }
}

/// Loopback HTTP/1.1 test server that aborts its background task when dropped.
pub struct TestHttpServer {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl TestHttpServer {
    /// Returns the bound loopback socket address (`127.0.0.1:<port>`).
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns the server origin URL without a trailing slash
    /// (`http://127.0.0.1:<port>`).
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Joins `path` onto [`Self::base_url`] with a single `/` separator.
    ///
    /// Passing `"/"` returns `"http://127.0.0.1:<port>/"`.
    #[must_use]
    pub fn url(&self, path: &str) -> String {
        let normalized = path.trim_start_matches('/');
        format!("http://{}/{normalized}", self.addr)
    }

    /// Binds a loopback listener that accepts one HTTP request and responds
    /// with verbatim `raw_response` bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if binding `127.0.0.1:0` or reading its local address
    /// fails.
    pub async fn serve_raw_once(raw_response: impl Into<Vec<u8>>) -> Result<Self> {
        let (listener, addr) = bind_loopback().await?;
        let raw_response = raw_response.into();

        let task = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let _ = read_http_request(&mut stream).await;
            let _ = stream.write_all(&raw_response).await;
            let _ = stream.shutdown().await;
        });

        Ok(Self { addr, task })
    }

    /// Binds a loopback listener that serves `responses` sequentially (one per
    /// accepted connection) and sends all [`CapturedRequest`] records over the
    /// returned oneshot receiver once the sequence completes.
    ///
    /// # Errors
    ///
    /// Returns an error if binding `127.0.0.1:0` or reading its local address
    /// fails.
    pub async fn serve_sequence(
        responses: impl IntoIterator<Item = TestResponse>,
    ) -> Result<(Self, oneshot::Receiver<Vec<CapturedRequest>>)> {
        let (listener, addr) = bind_loopback().await?;
        let responses: Vec<TestResponse> = responses.into_iter().collect();
        let (tx, rx) = oneshot::channel();

        let task = tokio::spawn(async move {
            let mut captured = Vec::with_capacity(responses.len());

            for response in responses {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                if let Ok(Some(request)) = read_http_request(&mut stream).await {
                    captured.push(request);
                }
                let wire = response.into_bytes();
                let _ = stream.write_all(&wire).await;
                let _ = stream.shutdown().await;
            }

            let _ = tx.send(captured);
        });

        Ok((Self { addr, task }, rx))
    }

    /// Binds a loopback listener that dispatches every accepted connection
    /// concurrently to `handler`.
    ///
    /// # Errors
    ///
    /// Returns an error if binding `127.0.0.1:0` or reading its local address
    /// fails.
    pub async fn serve_handler<F>(handler: F) -> Result<Self>
    where
        F: Fn(CapturedRequest) -> TestResponse + Send + Sync + 'static,
    {
        let (listener, addr) = bind_loopback().await?;
        let handler = Arc::new(handler);

        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let Ok(Some(request)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    let wire = handler(request).into_bytes();
                    let _ = stream.write_all(&wire).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        Ok(Self { addr, task })
    }

    /// Binds a loopback listener serving regular files rooted at `root`.
    ///
    /// Supports `GET` and `HEAD` (responding `405 Method Not Allowed` to other
    /// methods), strips query strings, percent-decodes path segments, rejects
    /// path traversal (`..`, `.`, `\`, and NUL bytes) with `403 Forbidden`,
    /// rejects directories with `403 Forbidden`, and returns `404 Not Found`
    /// for missing files.
    ///
    /// # Errors
    ///
    /// Returns an error if binding `127.0.0.1:0` or reading its local address
    /// fails.
    pub async fn serve_static_dir(root: PathBuf) -> Result<Self> {
        let (listener, addr) = bind_loopback().await?;
        let root = Arc::new(root);

        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let root = Arc::clone(&root);
                tokio::spawn(async move {
                    let response = match read_http_request(&mut stream).await {
                        Ok(Some(request)) => handle_static_request(&root, &request).await,
                        Ok(None) => return,
                        Err(_) => TestResponse::status(400, "Bad Request", Vec::new()),
                    };
                    let wire = response.into_bytes();
                    let _ = stream.write_all(&wire).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        Ok(Self { addr, task })
    }
}

impl Drop for TestHttpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn bind_loopback() -> Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("binding loopback test HTTP listener")?;
    let addr = listener
        .local_addr()
        .context("reading loopback test HTTP listener address")?;
    Ok((listener, addr))
}

/// Parses one HTTP/1.x request (headers plus `Content-Length` or chunked body)
/// from `stream`. Returns `Ok(None)` if the peer closed before sending any
/// bytes.
async fn read_http_request(stream: &mut TcpStream) -> Result<Option<CapturedRequest>> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buffer) {
            break pos;
        }
        if buffer.len() >= MAX_REQUEST_HEADER_BYTES {
            bail!("HTTP request headers exceeded {MAX_REQUEST_HEADER_BYTES} bytes");
        }
        let count = stream
            .read(&mut chunk)
            .await
            .context("reading HTTP request headers")?;
        if count == 0 {
            if buffer.is_empty() {
                return Ok(None);
            }
            bail!("unexpected EOF while reading HTTP request headers");
        }
        buffer.extend_from_slice(&chunk[..count]);
    };

    let head = std::str::from_utf8(&buffer[..header_end - 4])
        .context("HTTP request headers were not valid UTF-8")?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().context("HTTP request missing request line")?;
    let mut parts = request_line.split_ascii_whitespace();
    let method = parts
        .next()
        .context("HTTP request line missing method")?
        .to_string();
    let target = parts
        .next()
        .context("HTTP request line missing target")?
        .to_string();

    let mut headers = BTreeMap::<String, String>::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            bail!("malformed HTTP request header line: {line:?}");
        };
        let key = name.trim().to_ascii_lowercase();
        let val = value.trim();
        headers
            .entry(key)
            .and_modify(|existing| {
                existing.push_str(", ");
                existing.push_str(val);
            })
            .or_insert_with(|| val.to_string());
    }

    if headers
        .get("expect")
        .is_some_and(|value| value.eq_ignore_ascii_case("100-continue"))
    {
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .context("writing 100 Continue response")?;
    }

    let remainder = buffer.split_off(header_end);
    let is_chunked = headers.get("transfer-encoding").is_some_and(|value| {
        value
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
    });

    let body = if is_chunked {
        read_chunked_body(stream, remainder).await?
    } else if let Some(length_raw) = headers.get("content-length") {
        let content_length = length_raw
            .trim()
            .parse::<usize>()
            .with_context(|| format!("invalid Content-Length header {length_raw:?}"))?;
        if content_length > MAX_REQUEST_BODY_BYTES {
            bail!("HTTP request Content-Length {content_length} exceeds {MAX_REQUEST_BODY_BYTES}");
        }
        read_fixed_body(stream, remainder, content_length).await?
    } else {
        Vec::new()
    };

    Ok(Some(CapturedRequest {
        method,
        target,
        headers,
        body,
    }))
}

async fn read_fixed_body(
    stream: &mut TcpStream,
    mut body: Vec<u8>,
    content_length: usize,
) -> Result<Vec<u8>> {
    let mut chunk = [0_u8; 4096];
    while body.len() < content_length {
        let count = stream
            .read(&mut chunk)
            .await
            .context("reading fixed-length HTTP request body")?;
        if count == 0 {
            bail!(
                "unexpected EOF reading HTTP request body (got {} of {content_length} bytes)",
                body.len()
            );
        }
        body.extend_from_slice(&chunk[..count]);
    }
    body.truncate(content_length);
    Ok(body)
}

async fn read_chunked_body(stream: &mut TcpStream, mut buffered: Vec<u8>) -> Result<Vec<u8>> {
    let mut decoded = Vec::new();
    let mut cursor = 0_usize;

    loop {
        let line_end = read_until_crlf(stream, &mut buffered, cursor).await?;
        let size_line = std::str::from_utf8(&buffered[cursor..line_end])
            .context("chunk size line was not valid UTF-8")?;
        let size_hex = size_line.split(';').next().unwrap_or(size_line).trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .with_context(|| format!("invalid HTTP chunk size {size_hex:?}"))?;
        cursor = line_end + 2;

        if chunk_size == 0 {
            // Drain any optional trailer lines until the terminating empty line.
            loop {
                let trailer_end = read_until_crlf(stream, &mut buffered, cursor).await?;
                let is_empty = trailer_end == cursor;
                cursor = trailer_end + 2;
                if is_empty {
                    return Ok(decoded);
                }
            }
        }

        let next_total = decoded
            .len()
            .checked_add(chunk_size)
            .context("chunked HTTP request body length overflow")?;
        if next_total > MAX_REQUEST_BODY_BYTES {
            bail!("chunked HTTP request body exceeds {MAX_REQUEST_BODY_BYTES} bytes");
        }

        let needed = cursor
            .checked_add(chunk_size)
            .and_then(|end| end.checked_add(2))
            .context("chunked HTTP buffer offset overflow")?;
        ensure_buffered(stream, &mut buffered, needed).await?;

        decoded.extend_from_slice(&buffered[cursor..cursor + chunk_size]);
        if &buffered[cursor + chunk_size..cursor + chunk_size + 2] != b"\r\n" {
            bail!("missing CRLF after HTTP chunk payload");
        }
        cursor += chunk_size + 2;

        // Compact consumed bytes so large chunked bodies do not keep old wire framing.
        if cursor > 64 * 1024 {
            buffered.drain(..cursor);
            cursor = 0;
        }
    }
}

async fn read_until_crlf(
    stream: &mut TcpStream,
    buffered: &mut Vec<u8>,
    start: usize,
) -> Result<usize> {
    let mut temp = [0_u8; 4096];
    loop {
        if let Some(rel) = buffered[start..]
            .windows(2)
            .position(|pair| pair == b"\r\n")
        {
            return Ok(start + rel);
        }
        if buffered.len().saturating_sub(start) >= MAX_REQUEST_HEADER_BYTES {
            bail!("HTTP chunk framing line exceeded {MAX_REQUEST_HEADER_BYTES} bytes");
        }
        let count = stream
            .read(&mut temp)
            .await
            .context("reading chunked HTTP request framing")?;
        if count == 0 {
            bail!("unexpected EOF while reading chunked HTTP request");
        }
        buffered.extend_from_slice(&temp[..count]);
    }
}

async fn ensure_buffered(
    stream: &mut TcpStream,
    buffered: &mut Vec<u8>,
    needed: usize,
) -> Result<()> {
    let mut temp = [0_u8; 4096];
    while buffered.len() < needed {
        let count = stream
            .read(&mut temp)
            .await
            .context("reading chunked HTTP payload")?;
        if count == 0 {
            bail!("unexpected EOF inside HTTP chunk payload");
        }
        buffered.extend_from_slice(&temp[..count]);
    }
    Ok(())
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

async fn handle_static_request(root: &Path, request: &CapturedRequest) -> TestResponse {
    if request.method != "GET" && request.method != "HEAD" {
        return TestResponse::status(405, "Method Not Allowed", Vec::new());
    }

    let path = match safe_static_path(root, &request.target) {
        Ok(path) => path,
        Err(StaticPathError::BadEncoding) => {
            return TestResponse::status(400, "Bad Request", Vec::new());
        }
        Err(StaticPathError::Forbidden) => {
            return TestResponse::status(403, "Forbidden", Vec::new());
        }
    };

    let Ok(metadata) = tokio::fs::metadata(&path).await else {
        return TestResponse::status(404, "Not Found", Vec::new());
    };
    if metadata.is_dir() {
        return TestResponse::status(403, "Forbidden", Vec::new());
    }

    if request.method == "HEAD" {
        let length = usize::try_from(metadata.len()).unwrap_or(usize::MAX);
        return TestResponse::head_status(200, "OK", length);
    }

    match tokio::fs::read(&path).await {
        Ok(bytes) => TestResponse::status(200, "OK", bytes),
        Err(_) => TestResponse::status(500, "Internal Server Error", Vec::new()),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum StaticPathError {
    BadEncoding,
    Forbidden,
}

fn safe_static_path(root: &Path, target: &str) -> std::result::Result<PathBuf, StaticPathError> {
    let raw_path = target.split(['?', '#']).next().unwrap_or(target);
    let mut resolved = root.to_path_buf();

    for segment in raw_path.trim_start_matches('/').split('/') {
        if segment.is_empty() {
            continue;
        }
        let decoded = percent_decode_segment(segment).ok_or(StaticPathError::BadEncoding)?;
        if decoded.is_empty()
            || decoded == "."
            || decoded == ".."
            || decoded.contains('/')
            || decoded.contains('\\')
            || decoded.contains('\0')
        {
            return Err(StaticPathError::Forbidden);
        }
        resolved.push(decoded);
    }

    Ok(resolved)
}

fn percent_decode_segment(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return None;
            }
            let high = hex_nibble(bytes[index + 1])?;
            let low = hex_nibble(bytes[index + 2])?;
            out.push((high << 4) | low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }

    String::from_utf8(out).ok()
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(10 + (byte - b'a')),
        b'A'..=b'F' => Some(10 + (byte - b'A')),
        _ => None,
    }
}

const fn default_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        412 => "Precondition Failed",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Test Response",
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use crate::client::{HttpClientConfig, build_client};

    use super::*;

    fn test_client() -> reqwest::Client {
        build_client(&HttpClientConfig::default().with_no_proxy(true)).unwrap()
    }

    #[tokio::test]
    async fn serve_sequence_captures_headers_content_length_and_chunked_bodies() {
        let (server, captured_rx) = TestHttpServer::serve_sequence([
            TestResponse::json(201, &serde_json::json!({ "ok": true }))
                .unwrap()
                .with_header("X-Test", "alpha"),
            TestResponse::chunked(200, &[b"part-", b"two"]),
        ])
        .await
        .unwrap();

        let client = test_client();
        let first = client
            .post(server.url("/items?mode=fast"))
            .header("X-Custom", "Value-1")
            .body(r#"{"name":"widget"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(first.status(), reqwest::StatusCode::CREATED);
        assert_eq!(
            first
                .headers()
                .get("x-test")
                .and_then(|value| value.to_str().ok()),
            Some("alpha")
        );
        let first_json: serde_json::Value = first.json().await.unwrap();
        assert_eq!(first_json["ok"], serde_json::json!(true));

        // Send a raw HTTP/1.1 chunked request directly to exercise chunked request parsing.
        let mut raw_stream = TcpStream::connect(server.addr()).await.unwrap();
        raw_stream
            .write_all(
                b"PUT /upload HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nX-Multi: one\r\nX-Multi: two\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
        let mut raw_reply = Vec::new();
        raw_stream.read_to_end(&mut raw_reply).await.unwrap();
        let raw_reply_text = String::from_utf8(raw_reply).unwrap();
        assert!(raw_reply_text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(raw_reply_text.contains("5\r\npart-\r\n3\r\ntwo\r\n0\r\n\r\n"));

        let captured = captured_rx.await.unwrap();
        assert_eq!(captured.len(), 2);

        assert_eq!(captured[0].method, "POST");
        assert_eq!(captured[0].target, "/items?mode=fast");
        assert_eq!(captured[0].path(), "/items");
        assert_eq!(captured[0].header("x-custom"), Some("Value-1"));
        assert_eq!(
            captured[0].body_json::<serde_json::Value>().unwrap()["name"],
            serde_json::json!("widget")
        );

        assert_eq!(captured[1].method, "PUT");
        assert_eq!(captured[1].target, "/upload");
        assert_eq!(captured[1].header("x-multi"), Some("one, two"));
        assert_eq!(captured[1].body, b"hello world");
    }

    #[tokio::test]
    async fn serve_raw_once_and_serve_handler_work() {
        let raw_server = TestHttpServer::serve_raw_once(
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nraw",
        )
        .await
        .unwrap();

        let client = test_client();
        let text = client
            .get(raw_server.url("/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(text, "raw");

        let handler_server = TestHttpServer::serve_handler(|req| match req.path() {
            "/ping" => TestResponse::ok_text("pong"),
            _ => TestResponse::status(404, "Not Found", b"nope"),
        })
        .await
        .unwrap();

        let pong = client
            .get(handler_server.url("/ping"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(pong, "pong");

        let missing = client
            .get(handler_server.url("/missing"))
            .send()
            .await
            .unwrap();
        assert_eq!(missing.status(), reqwest::StatusCode::NOT_FOUND);
        assert_eq!(missing.text().await.unwrap(), "nope");
    }

    #[tokio::test]
    async fn serve_static_dir_handles_get_head_percent_decoding_and_traversal_guards() {
        let root =
            std::env::temp_dir().join(format!("aos-http-static-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/hello world+1.txt"), b"static-payload").unwrap();

        let server = TestHttpServer::serve_static_dir(root.clone())
            .await
            .unwrap();
        let client = test_client();

        let get_resp = client
            .get(server.url("/sub/hello%20world%2B1.txt?cache=1"))
            .send()
            .await
            .unwrap();
        assert_eq!(get_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(get_resp.bytes().await.unwrap().as_ref(), b"static-payload");

        let head_resp = client
            .head(server.url("/sub/hello%20world%2B1.txt"))
            .send()
            .await
            .unwrap();
        assert_eq!(head_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            head_resp
                .headers()
                .get("content-length")
                .and_then(|value| value.to_str().ok()),
            Some("14")
        );
        assert!(head_resp.bytes().await.unwrap().is_empty());

        let dir_resp = client.get(server.url("/sub")).send().await.unwrap();
        assert_eq!(dir_resp.status(), reqwest::StatusCode::FORBIDDEN);

        let not_found = client.get(server.url("/nope")).send().await.unwrap();
        assert_eq!(not_found.status(), reqwest::StatusCode::NOT_FOUND);

        let method_not_allowed = client.post(server.url("/nope")).send().await.unwrap();
        assert_eq!(
            method_not_allowed.status(),
            reqwest::StatusCode::METHOD_NOT_ALLOWED
        );

        // Send raw percent-encoded traversal directly so URL normalization does not strip it.
        let mut raw_stream = TcpStream::connect(server.addr()).await.unwrap();
        raw_stream
            .write_all(b"GET /%2e%2e/etc/passwd HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut raw_reply = Vec::new();
        raw_stream.read_to_end(&mut raw_reply).await.unwrap();
        assert!(
            String::from_utf8_lossy(&raw_reply).starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "expected 403 for traversal, got {}",
            String::from_utf8_lossy(&raw_reply)
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
