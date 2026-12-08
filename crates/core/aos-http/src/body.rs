//! Memory-bounded async HTTP response body readers.
//!
//! Every reader in this module bounds memory consumption before and during
//! streaming so no upstream can OOM an AOS process:
//!
//! - Validates any `Content-Length` header up front (rejecting malformed
//!   headers and declared sizes above `max_bytes`).
//! - Caps initial buffer pre-allocation so a hostile server declaring a huge
//!   `Content-Length` and disconnecting immediately cannot force a large
//!   allocation.
//! - Accumulates chunks using checked arithmetic (`checked_add`) and fallible
//!   capacity reservation (`Vec::try_reserve`), never pushing a chunk that
//!   would exceed `max_bytes`.

use serde::de::DeserializeOwned;
use tokio_util::sync::CancellationToken;

/// Maximum initial buffer reservation derived from a response's declared
/// `Content-Length` (64 KiB) to prevent pre-allocation DoS before bytes arrive.
const MAX_INITIAL_RESERVE_BYTES: usize = 64 * 1024;

/// Typed error returned by bounded HTTP response body readers.
#[derive(Debug, thiserror::Error)]
pub enum BodyReadError {
    /// Response declared or streamed more bytes than `limit`.
    #[error("response body exceeds {limit}-byte limit")]
    Oversized {
        /// Configured maximum response body size in bytes.
        limit: u64,
        /// Server-declared `Content-Length` when rejected before streaming.
        declared: Option<u64>,
    },
    /// Server sent a non-ASCII or non-integer `Content-Length` header.
    #[error("response Content-Length header is invalid")]
    InvalidContentLength,
    /// Underlying HTTP transport error while streaming response chunks.
    #[error("reading HTTP response body: {0}")]
    Transport(#[from] reqwest::Error),
    /// Response body was not valid UTF-8.
    #[error("response body is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
    /// Response body failed JSON deserialization.
    #[error("decoding JSON response body: {0}")]
    InvalidJson(#[from] serde_json::Error),
    /// Caller cancelled the transfer before the body completed.
    #[error("response body read cancelled")]
    Cancelled,
    /// Fallible buffer reservation (`Vec::try_reserve`) failed.
    #[error("reserving response body buffer failed")]
    AllocationFailed,
    /// I/O error occurred while reading the response body.
    #[error("I/O error reading response body: {0}")]
    Io(#[from] std::io::Error),
}

fn check_declared_length(
    response: &reqwest::Response,
    max_bytes: u64,
) -> Result<Option<u64>, BodyReadError> {
    let header_len = response
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .map(|value| {
            value
                .to_str()
                .map_err(|_| BodyReadError::InvalidContentLength)?
                .trim()
                .parse::<u64>()
                .map_err(|_| BodyReadError::InvalidContentLength)
        })
        .transpose()?;

    let declared = header_len.or_else(|| response.content_length());
    if let Some(length) = declared
        && length > max_bytes
    {
        return Err(BodyReadError::Oversized {
            limit: max_bytes,
            declared: Some(length),
        });
    }
    Ok(declared)
}

fn initial_buffer(declared: Option<u64>, max_bytes: u64) -> Result<Vec<u8>, BodyReadError> {
    let hint = declared.unwrap_or(0).min(max_bytes);
    let cap = usize::try_from(hint)
        .unwrap_or(MAX_INITIAL_RESERVE_BYTES)
        .min(MAX_INITIAL_RESERVE_BYTES);
    let mut body = Vec::new();
    if cap > 0 {
        body.try_reserve(cap)
            .map_err(|_| BodyReadError::AllocationFailed)?;
    }
    Ok(body)
}

/// Reads an HTTP response body into memory, enforcing a hard `max_bytes` cap.
///
/// Rejects oversized responses up front when `Content-Length` exceeds
/// `max_bytes`, and enforces the same bound while streaming chunked or
/// unsized bodies.
///
/// # Errors
///
/// Returns [`BodyReadError::InvalidContentLength`] if the `Content-Length`
/// header is malformed, [`BodyReadError::Oversized`] if the declared or
/// streamed length exceeds `max_bytes`, [`BodyReadError::AllocationFailed`] if
/// memory reservation fails, or [`BodyReadError::Transport`] on network error.
pub async fn read_body_capped(
    response: reqwest::Response,
    max_bytes: u64,
) -> Result<Vec<u8>, BodyReadError> {
    read_body_capped_observed(response, max_bytes, |_| {}).await
}

/// Reads an HTTP response body into memory up to `max_bytes`, invoking
/// `on_chunk` for every chunk exposed by the transport stream.
///
/// `on_chunk` is invoked as soon as each chunk is received from the stream
/// (including a chunk that causes the read to fail with
/// [`BodyReadError::Oversized`]), so audit/inventory observers see every byte
/// exposed to the process before refusal. The overflowing chunk is never
/// appended to the returned buffer.
///
/// # Errors
///
/// Returns [`BodyReadError::InvalidContentLength`], [`BodyReadError::Oversized`],
/// [`BodyReadError::AllocationFailed`], or [`BodyReadError::Transport`].
pub async fn read_body_capped_observed(
    mut response: reqwest::Response,
    max_bytes: u64,
    mut on_chunk: impl FnMut(&[u8]),
) -> Result<Vec<u8>, BodyReadError> {
    let declared = check_declared_length(&response, max_bytes)?;
    let mut body = initial_buffer(declared, max_bytes)?;

    while let Some(chunk) = response.chunk().await? {
        on_chunk(&chunk);

        let next = (body.len() as u64)
            .checked_add(chunk.len() as u64)
            .ok_or(BodyReadError::Oversized {
                limit: max_bytes,
                declared: None,
            })?;
        if next > max_bytes {
            return Err(BodyReadError::Oversized {
                limit: max_bytes,
                declared: None,
            });
        }

        body.try_reserve(chunk.len())
            .map_err(|_| BodyReadError::AllocationFailed)?;
        body.extend_from_slice(&chunk);
    }

    Ok(body)
}

/// Drains an HTTP response body without retaining it in memory, invoking
/// `on_chunk` for each chunk and enforcing a hard `max_bytes` cap.
///
/// Returns the exact total number of bytes consumed. As in
/// [`read_body_capped_observed`], `on_chunk` observes each received chunk
/// prior to enforcing `max_bytes`.
///
/// # Errors
///
/// Returns [`BodyReadError::InvalidContentLength`], [`BodyReadError::Oversized`],
/// or [`BodyReadError::Transport`].
pub async fn drain_body_capped_observed(
    mut response: reqwest::Response,
    max_bytes: u64,
    mut on_chunk: impl FnMut(&[u8]),
) -> Result<u64, BodyReadError> {
    check_declared_length(&response, max_bytes)?;
    let mut total = 0_u64;

    while let Some(chunk) = response.chunk().await? {
        on_chunk(&chunk);

        total = total
            .checked_add(chunk.len() as u64)
            .ok_or(BodyReadError::Oversized {
                limit: max_bytes,
                declared: None,
            })?;
        if total > max_bytes {
            return Err(BodyReadError::Oversized {
                limit: max_bytes,
                declared: None,
            });
        }
    }

    Ok(total)
}

/// Reads an HTTP response body up to `max_bytes`, aborting promptly if `cancel`
/// is triggered.
///
/// # Errors
///
/// Returns [`BodyReadError::Cancelled`] when `cancel` is triggered before EOF,
/// in addition to the error conditions of [`read_body_capped`].
pub async fn read_body_capped_cancellable(
    mut response: reqwest::Response,
    max_bytes: u64,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, BodyReadError> {
    if cancel.is_cancelled() {
        return Err(BodyReadError::Cancelled);
    }

    let declared = check_declared_length(&response, max_bytes)?;
    let mut body = initial_buffer(declared, max_bytes)?;

    loop {
        let chunk = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(BodyReadError::Cancelled),
            next = response.chunk() => next?,
        };
        let Some(chunk) = chunk else {
            break;
        };

        let next = (body.len() as u64)
            .checked_add(chunk.len() as u64)
            .ok_or(BodyReadError::Oversized {
                limit: max_bytes,
                declared: None,
            })?;
        if next > max_bytes {
            return Err(BodyReadError::Oversized {
                limit: max_bytes,
                declared: None,
            });
        }

        body.try_reserve(chunk.len())
            .map_err(|_| BodyReadError::AllocationFailed)?;
        body.extend_from_slice(&chunk);
    }

    Ok(body)
}

/// Reads a strict UTF-8 HTTP response body up to `max_bytes`.
///
/// # Errors
///
/// Returns [`BodyReadError::InvalidUtf8`] if the response body is not valid
/// UTF-8, in addition to the error conditions of [`read_body_capped`].
pub async fn read_utf8_capped(
    response: reqwest::Response,
    max_bytes: u64,
) -> Result<String, BodyReadError> {
    let bytes = read_body_capped(response, max_bytes).await?;
    Ok(String::from_utf8(bytes)?)
}

/// Reads up to `max_bytes` of an error response body for diagnostics,
/// returning a lossily decoded UTF-8 string truncated cleanly on a character
/// boundary.
///
/// Never fails: transport errors or premature EOF simply return the diagnostic
/// prefix already collected.
pub async fn read_error_body_capped(mut response: reqwest::Response, max_bytes: u64) -> String {
    let limit = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    if limit == 0 {
        return String::new();
    }

    let mut bytes = Vec::new();
    let initial = limit.min(MAX_INITIAL_RESERVE_BYTES);
    let _ = bytes.try_reserve(initial);

    while bytes.len() < limit {
        let chunk = match response.chunk().await {
            Ok(Some(chunk)) => chunk,
            Ok(None) | Err(_) => break,
        };
        let count = chunk.len().min(limit - bytes.len());
        if bytes.try_reserve(count).is_err() {
            break;
        }
        bytes.extend_from_slice(&chunk[..count]);
    }

    // Invalid UTF-8 sequences can expand into 3-byte U+FFFD replacement
    // characters; keep the rendered diagnostic within `limit` without cutting
    // through a multi-byte UTF-8 sequence.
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

/// Reads a bounded HTTP response body up to `max_bytes` and deserializes it as
/// JSON.
///
/// # Errors
///
/// Returns [`BodyReadError::InvalidJson`] if JSON decoding fails, in addition
/// to the error conditions of [`read_body_capped`].
pub async fn read_json_capped<T: DeserializeOwned>(
    response: reqwest::Response,
    max_bytes: u64,
) -> Result<T, BodyReadError> {
    let bytes = read_body_capped(response, max_bytes).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use crate::client::{HttpClientConfig, build_client};

    use super::*;

    async fn serve_raw(raw_response: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0_u8; 1024];
            let _ = stream.read(&mut buf).await;
            let _ = stream.write_all(&raw_response).await;
            let _ = stream.shutdown().await;
        });
        format!("http://{addr}/")
    }

    fn loopback_client() -> reqwest::Client {
        build_client(&HttpClientConfig::default().with_no_proxy(true)).unwrap()
    }

    #[tokio::test]
    async fn read_body_capped_enforces_content_length_and_chunked_limits() {
        let client = loopback_client();

        // Exact fit with Content-Length.
        let url = serve_raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_vec(),
        )
        .await;
        let resp = client.get(&url).send().await.unwrap();
        assert_eq!(read_body_capped(resp, 5).await.unwrap(), b"hello");

        // Declared Content-Length exceeds cap.
        let url = serve_raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nhello!".to_vec(),
        )
        .await;
        let resp = client.get(&url).send().await.unwrap();
        assert!(matches!(
            read_body_capped(resp, 5).await,
            Err(BodyReadError::Oversized {
                limit: 5,
                declared: Some(6)
            })
        ));

        // Chunked transfer without Content-Length exceeds cap.
        let url = serve_raw(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n"
                .to_vec(),
        )
        .await;
        let resp = client.get(&url).send().await.unwrap();
        assert!(matches!(
            read_body_capped(resp, 5).await,
            Err(BodyReadError::Oversized {
                limit: 5,
                declared: None
            })
        ));
    }

    #[tokio::test]
    async fn read_body_capped_observed_exposes_overflow_chunk_before_refusal() {
        let client = loopback_client();
        let url = serve_raw(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n4\r\ndefg\r\n0\r\n\r\n"
                .to_vec(),
        )
        .await;
        let resp = client.get(&url).send().await.unwrap();
        let mut observed = 0_usize;
        let err = read_body_capped_observed(resp, 5, |chunk| observed += chunk.len())
            .await
            .expect_err("chunked overflow must fail");
        assert!(matches!(err, BodyReadError::Oversized { limit: 5, .. }));
        assert!(observed > 5, "observer must see the overflowing chunk");
    }

    #[tokio::test]
    async fn read_body_capped_cancellable_aborts_when_cancelled() {
        let client = loopback_client();
        let url = serve_raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_vec(),
        )
        .await;
        let resp = client.get(&url).send().await.unwrap();
        let token = CancellationToken::new();
        token.cancel();
        assert!(matches!(
            read_body_capped_cancellable(resp, 1024, &token).await,
            Err(BodyReadError::Cancelled)
        ));
    }

    #[tokio::test]
    async fn read_utf8_and_json_and_error_body_capped() {
        let client = loopback_client();

        // Valid UTF-8.
        let url = serve_raw(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest".to_vec(),
        )
        .await;
        let resp = client.get(&url).send().await.unwrap();
        assert_eq!(read_utf8_capped(resp, 16).await.unwrap(), "test");

        // Invalid UTF-8 rejected by read_utf8_capped.
        let mut raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n".to_vec();
        raw.extend_from_slice(&[0xff, 0xfe]);
        let url = serve_raw(raw).await;
        let resp = client.get(&url).send().await.unwrap();
        assert!(matches!(
            read_utf8_capped(resp, 16).await,
            Err(BodyReadError::InvalidUtf8(_))
        ));

        // read_error_body_capped truncates cleanly on char boundaries even when invalid UTF-8 expands.
        let mut raw = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\n".to_vec();
        raw.extend_from_slice(&[0xff, 0xfe, 0xfd, 0xfc]);
        let url = serve_raw(raw).await;
        let resp = client.get(&url).send().await.unwrap();
        let rendered = read_error_body_capped(resp, 4).await;
        assert!(rendered.len() <= 4);
        assert_eq!(rendered, "\u{fffd}");

        // read_json_capped decodes JSON within limit.
        let body = b"{\"ok\":true}";
        let mut raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        raw.extend_from_slice(body);
        let url = serve_raw(raw).await;
        let resp = client.get(&url).send().await.unwrap();
        let value: serde_json::Value = read_json_capped(resp, 64).await.unwrap();
        assert_eq!(value["ok"], serde_json::json!(true));
    }
}
