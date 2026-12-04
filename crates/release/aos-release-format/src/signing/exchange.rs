//! Binary framing of the `sign-exchange-v1` and `sign-ed25519-batch` operations.
//!
//! For `sign-exchange-v1`, the coordinator writes the request domain, a 64-bit
//! big-endian request length, canonical request JSON, a 64-bit payload length,
//! and the exact payload bytes. The adapter answers with the response domain, a
//! framed canonical response, and a framed transformed output that is empty for
//! detached operations.
//!
//! For `sign-ed25519-batch`, the coordinator writes the batch request domain, a
//! 64-bit big-endian item count, and that many `(request, payload)` frame pairs.
//! The adapter answers with the batch response domain, the item count, and one
//! framed canonical `SignatureResponse` per request in input order.

use std::io::{Read, Write};

use anyhow::{Context as _, Result, bail};

/// Domain prefix written before every single signing request.
pub const REQUEST_DOMAIN: &[u8] = b"aos.release.signer-exchange/v1\0";

/// Domain prefix written before every single signing response.
pub const RESPONSE_DOMAIN: &[u8] = b"aos.release.signer-exchange-response/v1\0";

/// Domain prefix written before every batch detached Ed25519 request.
pub const BATCH_REQUEST_DOMAIN: &[u8] = b"aos.release.signer-batch-exchange/v1\0";

/// Domain prefix written before every batch detached Ed25519 response.
pub const BATCH_RESPONSE_DOMAIN: &[u8] = b"aos.release.signer-batch-exchange-response/v1\0";

/// Largest canonical request accepted by a signer adapter.
pub const MAX_REQUEST_BYTES: u64 = 1024 * 1024;

/// Largest canonical signature response accepted by the coordinator.
pub const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;

/// Largest payload accepted by a signer adapter; large enough for a unified kernel image.
pub const MAX_PAYLOAD_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Maximum items accepted in a single detached Ed25519 batch.
pub const MAX_BATCH_ITEMS: u64 = 65_536;

/// Largest detached payload accepted for one item in a batch exchange.
pub const MAX_BATCH_PAYLOAD_BYTES: u64 = 1024 * 1024;

/// Maximum combined request and payload bytes accepted across one batch exchange.
pub const MAX_BATCH_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

/// One complete request read from the coordinator.
#[derive(Debug)]
pub struct ExchangeRequest {
    /// Canonical signing-request JSON bytes.
    pub request: Vec<u8>,
    /// Exact public payload or unsigned artifact bytes.
    pub payload: Vec<u8>,
}

/// Reads one complete framed request and requires the stream to end after it.
///
/// # Errors
///
/// Returns an error for a wrong domain, a frame longer than its limit, a
/// truncated stream, or trailing bytes after the payload.
pub fn read_request(reader: &mut impl Read) -> Result<ExchangeRequest> {
    let mut domain = vec![0_u8; REQUEST_DOMAIN.len()];
    reader
        .read_exact(&mut domain)
        .context("reading signer request domain")?;
    if domain != REQUEST_DOMAIN {
        bail!("signer request uses an unknown exchange domain");
    }
    let request = read_frame(reader, MAX_REQUEST_BYTES, "signing request")?;
    let payload = read_frame(reader, MAX_PAYLOAD_BYTES, "signing payload")?;

    let mut trailing = [0_u8; 1];
    if reader
        .read(&mut trailing)
        .context("checking for trailing bytes")?
        != 0
    {
        bail!("signer request carries trailing bytes after its payload");
    }
    Ok(ExchangeRequest { request, payload })
}

/// Writes the framed response and transformed output.
///
/// # Errors
///
/// Returns an error when the writer fails.
pub fn write_response(writer: &mut impl Write, response: &[u8], output: &[u8]) -> Result<()> {
    writer.write_all(RESPONSE_DOMAIN)?;
    write_frame(writer, response)?;
    write_frame(writer, output)?;
    writer.flush()?;
    Ok(())
}

/// Reads one complete framed batch of detached Ed25519 requests and requires EOF.
///
/// # Errors
///
/// Returns an error for a wrong domain, an empty or oversized batch, a frame
/// longer than its limit, a truncated stream, or trailing bytes after the last
/// payload.
pub fn read_batch_request(reader: &mut impl Read) -> Result<Vec<ExchangeRequest>> {
    read_batch_request_with_limit(reader, MAX_BATCH_TOTAL_BYTES)
}

fn read_batch_request_with_limit(
    reader: &mut impl Read,
    max_total_bytes: u64,
) -> Result<Vec<ExchangeRequest>> {
    let mut domain = vec![0_u8; BATCH_REQUEST_DOMAIN.len()];
    reader
        .read_exact(&mut domain)
        .context("reading signer batch request domain")?;
    if domain != BATCH_REQUEST_DOMAIN {
        bail!("signer batch request uses an unknown exchange domain");
    }

    let mut count_bytes = [0_u8; 8];
    reader
        .read_exact(&mut count_bytes)
        .context("reading signer batch item count")?;
    let count = u64::from_be_bytes(count_bytes);
    if count == 0 {
        bail!("signer batch request contains zero items");
    }
    if count > MAX_BATCH_ITEMS {
        bail!("signer batch request exceeds its {MAX_BATCH_ITEMS}-item limit");
    }

    let count = usize::try_from(count)?;
    let mut items = Vec::with_capacity(count.min(1024));
    let mut remaining_budget = max_total_bytes;
    for index in 0..count {
        let request = read_frame_within_budget(
            reader,
            MAX_REQUEST_BYTES,
            &mut remaining_budget,
            max_total_bytes,
            &format!("batch signing request {index}"),
        )?;
        let payload = read_frame_within_budget(
            reader,
            MAX_BATCH_PAYLOAD_BYTES,
            &mut remaining_budget,
            max_total_bytes,
            &format!("batch signing payload {index}"),
        )?;
        items.push(ExchangeRequest { request, payload });
    }

    let mut trailing = [0_u8; 1];
    if reader
        .read(&mut trailing)
        .context("checking for trailing bytes after batch request")?
        != 0
    {
        bail!("signer batch request carries trailing bytes after its final payload");
    }
    Ok(items)
}

/// Writes a framed batch of canonical signature responses.
///
/// # Errors
///
/// Returns an error when the writer fails or the response count overflows.
pub fn write_batch_response(writer: &mut impl Write, responses: &[Vec<u8>]) -> Result<()> {
    writer.write_all(BATCH_RESPONSE_DOMAIN)?;
    writer.write_all(&u64::try_from(responses.len())?.to_be_bytes())?;
    for response in responses {
        write_frame(writer, response)?;
    }
    writer.flush()?;
    Ok(())
}

/// Reads a single 64-bit big-endian length-prefixed frame bounded by `maximum`.
///
/// # Errors
///
/// Returns an error when the length header or body is truncated or exceeds `maximum`.
pub fn read_frame(reader: &mut impl Read, maximum: u64, label: &str) -> Result<Vec<u8>> {
    let mut length = [0_u8; 8];
    reader
        .read_exact(&mut length)
        .with_context(|| format!("reading {label} length"))?;
    let length = u64::from_be_bytes(length);
    if length > maximum {
        bail!("{label} exceeds its {maximum}-byte limit");
    }
    let mut bytes = vec![0_u8; usize::try_from(length)?];
    reader
        .read_exact(&mut bytes)
        .with_context(|| format!("reading {label} bytes"))?;
    Ok(bytes)
}

/// Writes a single 64-bit big-endian length-prefixed frame.
///
/// # Errors
///
/// Returns an error when the length overflows `u64` or writing fails.
pub fn write_frame(writer: &mut impl Write, bytes: &[u8]) -> Result<()> {
    writer.write_all(&u64::try_from(bytes.len())?.to_be_bytes())?;
    writer.write_all(bytes)?;
    Ok(())
}

fn read_frame_within_budget(
    reader: &mut impl Read,
    maximum: u64,
    remaining_budget: &mut u64,
    total_limit: u64,
    label: &str,
) -> Result<Vec<u8>> {
    let mut length = [0_u8; 8];
    reader
        .read_exact(&mut length)
        .with_context(|| format!("reading {label} length"))?;
    let length = u64::from_be_bytes(length);
    if length > maximum {
        bail!("{label} exceeds its {maximum}-byte limit");
    }
    let Some(next_remaining) = remaining_budget.checked_sub(length) else {
        bail!("signer batch request exceeds its {total_limit}-byte total limit");
    };
    *remaining_budget = next_remaining;
    let mut bytes = vec![0_u8; usize::try_from(length)?];
    reader
        .read_exact(&mut bytes)
        .with_context(|| format!("reading {label} bytes"))?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framed(request: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut bytes = REQUEST_DOMAIN.to_vec();
        write_frame(&mut bytes, request).unwrap();
        write_frame(&mut bytes, payload).unwrap();
        bytes
    }

    #[test]
    fn reads_a_complete_request() {
        let bytes = framed(b"{}", b"payload");
        let request = read_request(&mut bytes.as_slice()).unwrap();
        assert_eq!(request.request, b"{}");
        assert_eq!(request.payload, b"payload");
    }

    #[test]
    fn rejects_wrong_domain_and_trailing_bytes() {
        let mut wrong = framed(b"{}", b"payload");
        wrong[0] ^= 1;
        assert!(read_request(&mut wrong.as_slice()).is_err());

        let mut trailing = framed(b"{}", b"payload");
        trailing.push(0);
        assert!(read_request(&mut trailing.as_slice()).is_err());
    }

    #[test]
    fn response_framing_matches_the_coordinator_reader() {
        let mut bytes = Vec::new();
        write_response(&mut bytes, b"response", b"").unwrap();
        let mut expected = RESPONSE_DOMAIN.to_vec();
        expected.extend(8_u64.to_be_bytes());
        expected.extend(b"response");
        expected.extend(0_u64.to_be_bytes());
        assert_eq!(bytes, expected);
    }

    fn framed_batch(items: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut bytes = BATCH_REQUEST_DOMAIN.to_vec();
        bytes.extend(u64::try_from(items.len()).unwrap().to_be_bytes());
        for (request, payload) in items {
            write_frame(&mut bytes, request).unwrap();
            write_frame(&mut bytes, payload).unwrap();
        }
        bytes
    }

    #[test]
    fn batch_request_reads_multiple_items_and_rejects_empty_or_trailing() {
        let bytes = framed_batch(&[(b"{\"a\":1}", b"p1"), (b"{\"a\":2}", b"p2")]);
        let items = read_batch_request(&mut bytes.as_slice()).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].request, b"{\"a\":1}");
        assert_eq!(items[0].payload, b"p1");
        assert_eq!(items[1].request, b"{\"a\":2}");
        assert_eq!(items[1].payload, b"p2");

        let empty = framed_batch(&[]);
        assert!(read_batch_request(&mut empty.as_slice()).is_err());

        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(read_batch_request(&mut trailing.as_slice()).is_err());

        let mut wrong_domain = bytes;
        wrong_domain[0] ^= 1;
        assert!(read_batch_request(&mut wrong_domain.as_slice()).is_err());
    }

    #[test]
    fn batch_response_framing_matches_the_coordinator_reader() {
        let mut bytes = Vec::new();
        write_batch_response(&mut bytes, &[b"r1".to_vec(), b"r2".to_vec()]).unwrap();
        let mut expected = BATCH_RESPONSE_DOMAIN.to_vec();
        expected.extend(2_u64.to_be_bytes());
        expected.extend(2_u64.to_be_bytes());
        expected.extend(b"r1");
        expected.extend(2_u64.to_be_bytes());
        expected.extend(b"r2");
        assert_eq!(bytes, expected);
    }

    #[test]
    fn batch_request_enforces_cumulative_total_byte_budget() {
        let bytes = framed_batch(&[(b"{\"a\":1}", b"0123456789"), (b"{\"a\":2}", b"abcdefghij")]);
        // Exact total is 7 + 10 + 7 + 10 = 34 bytes.
        assert!(read_batch_request_with_limit(&mut bytes.as_slice(), 34).is_ok());
        let error = read_batch_request_with_limit(&mut bytes.as_slice(), 33).unwrap_err();
        assert!(
            error.to_string().contains("total limit"),
            "unexpected error: {error:#}"
        );
    }
}
