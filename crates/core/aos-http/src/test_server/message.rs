//! Captured HTTP/1.x request representation and wire response builder for
//! [`crate::test_server::TestHttpServer`].

use std::borrow::Cow;
use std::collections::BTreeMap;

use anyhow::{Context as _, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Parsed HTTP/1.x request captured by [`crate::test_server::TestHttpServer`].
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

/// Wire representation of a response emitted by [`crate::test_server::TestHttpServer`].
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

/// HTTP/1.1 response builder used by [`crate::test_server::TestHttpServer`].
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
            } => encode_structured_response(status, &reason, &headers, &body, declared_length),
            ResponseKind::Chunked {
                status,
                reason,
                headers,
                chunks,
            } => encode_chunked_response(status, &reason, &headers, &chunks),
        }
    }
}

fn encode_structured_response(
    status: u16,
    reason: &str,
    headers: &[(String, String)],
    body: &[u8],
    declared_length: Option<usize>,
) -> Vec<u8> {
    let has_content_length = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-length"));
    let has_connection = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("connection"));
    let content_length = declared_length.unwrap_or(body.len());

    let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
    for (name, value) in headers {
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
    out.extend_from_slice(body);
    out
}

fn encode_chunked_response(
    status: u16,
    reason: &str,
    headers: &[(String, String)],
    chunks: &[Vec<u8>],
) -> Vec<u8> {
    let has_transfer_encoding = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"));
    let has_connection = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("connection"));

    let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
    for (name, value) in headers {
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
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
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
