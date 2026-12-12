//! Bounded HTTP/1.x request framing parser for [`crate::test_server::TestHttpServer`].

use std::collections::BTreeMap;

use anyhow::{Context as _, Result, bail};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use super::CapturedRequest;

/// Maximum request header block size accepted by [`crate::test_server::TestHttpServer`] (64 KiB).
pub(super) const MAX_REQUEST_HEADER_BYTES: usize = 64 * 1024;

/// Maximum request body size accepted by [`crate::test_server::TestHttpServer`] (16 MiB).
const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Failure while reading or parsing an HTTP/1.x request from a test client.
pub(super) enum RequestReadError {
    /// Request headers reached or exceeded the configured byte limit before
    /// the terminating `\r\n\r\n` sequence arrived.
    HeadersTooLarge { limit: usize },
    /// An I/O error or malformed HTTP/1.x framing error occurred.
    Malformed(anyhow::Error),
}

impl RequestReadError {
    fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::HeadersTooLarge { limit } => {
                anyhow::anyhow!("HTTP request headers exceeded {limit} bytes")
            }
            Self::Malformed(err) => err,
        }
    }
}

/// Parses one HTTP/1.x request (headers plus `Content-Length` or chunked body)
/// from `stream` using [`MAX_REQUEST_HEADER_BYTES`].
///
/// Returns `Ok(None)` if the peer closed before sending any bytes.
pub(super) async fn read_http_request(stream: &mut TcpStream) -> Result<Option<CapturedRequest>> {
    read_http_request_with_header_limit(stream, MAX_REQUEST_HEADER_BYTES)
        .await
        .map_err(RequestReadError::into_anyhow)
}

/// Parses one HTTP/1.x request (headers plus `Content-Length` or chunked body)
/// from `stream`, rejecting header blocks exceeding `max_header_bytes` with
/// [`RequestReadError::HeadersTooLarge`].
///
/// Returns `Ok(None)` if the peer closed before sending any bytes.
pub(super) async fn read_http_request_with_header_limit(
    stream: &mut TcpStream,
    max_header_bytes: usize,
) -> std::result::Result<Option<CapturedRequest>, RequestReadError> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buffer) {
            if pos > max_header_bytes {
                return Err(RequestReadError::HeadersTooLarge {
                    limit: max_header_bytes,
                });
            }
            break pos;
        }
        if buffer.len() >= max_header_bytes {
            return Err(RequestReadError::HeadersTooLarge {
                limit: max_header_bytes,
            });
        }
        let count = stream
            .read(&mut chunk)
            .await
            .context("reading HTTP request headers")
            .map_err(RequestReadError::Malformed)?;
        if count == 0 {
            if buffer.is_empty() {
                return Ok(None);
            }
            return Err(RequestReadError::Malformed(anyhow::anyhow!(
                "unexpected EOF while reading HTTP request headers"
            )));
        }
        buffer.extend_from_slice(&chunk[..count]);
    };

    parse_http_request(stream, buffer, header_end)
        .await
        .map(Some)
        .map_err(RequestReadError::Malformed)
}

async fn parse_http_request(
    stream: &mut TcpStream,
    mut buffer: Vec<u8>,
    header_end: usize,
) -> Result<CapturedRequest> {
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

    Ok(CapturedRequest {
        method,
        target,
        headers,
        body,
    })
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
