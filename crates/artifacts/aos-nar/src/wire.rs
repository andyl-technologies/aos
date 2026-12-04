//! Canonical NAR (Nix ARchive) wire-format token readers and writers.
//!
//! A NAR stream consists of length-prefixed, 8-byte zero-padded byte strings:
//!
//! ```text
//! u64_le(len) || byte[len] || 0x00[(8 - len % 8) % 8]
//! ```
//!
//! This module provides both zero-copy slice decoding ([`SliceDecoder`]) and
//! streaming `std::io::Read` helpers so single-file extractors and in-memory
//! documentation/metadata decoders enforce identical padding, alignment, and
//! overflow checks.

use std::io::{Read, Write};

use anyhow::{Context as _, Result, bail};

/// Magic opening token of every canonical Nix archive.
pub const NAR_MAGIC: &[u8] = b"nix-archive-1";

const STREAM_COPY_BUF_SIZE: usize = 64 * 1024;

/// Appends one canonical length-prefixed, 8-byte zero-padded NAR string token
/// to `output`.
pub fn push_string(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u64).to_le_bytes());
    output.extend_from_slice(value);
    output.resize(output.len().next_multiple_of(8), 0);
}

/// Zero-copy decoder over a borrowed NAR byte slice.
///
/// Validates integer bounds, truncation, and zero padding on every token.
#[derive(Clone, Debug)]
pub struct SliceDecoder<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> SliceDecoder<'a> {
    /// Creates a new slice decoder positioned at byte offset `0`.
    #[must_use]
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    /// Returns the current byte offset into the input slice.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// Reports whether every byte of the input slice has been consumed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.offset == self.input.len()
    }

    /// Reads the next length-prefixed NAR string token, verifying zero padding.
    ///
    /// # Errors
    ///
    /// Returns an error if the length or padded bounds overflow, the slice is
    /// truncated, or any alignment padding byte is non-zero.
    pub fn read_string(&mut self, label: &str) -> Result<&'a [u8]> {
        let end_len = self
            .offset
            .checked_add(8)
            .ok_or_else(|| anyhow::anyhow!("{label} length offset overflow"))?;
        let encoded_len = self
            .input
            .get(self.offset..end_len)
            .ok_or_else(|| anyhow::anyhow!("NAR is truncated at {label}"))?;
        let length = u64::from_le_bytes(
            encoded_len
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid {label} length encoding"))?,
        );
        let length = usize::try_from(length)
            .map_err(|_| anyhow::anyhow!("{label} length exceeds this runtime"))?;
        let start = end_len;
        let end = start
            .checked_add(length)
            .ok_or_else(|| anyhow::anyhow!("{label} content length overflow"))?;
        let padded_end = end
            .checked_add(7)
            .map(|value| value & !7)
            .ok_or_else(|| anyhow::anyhow!("{label} padding overflow"))?;
        let value = self
            .input
            .get(start..end)
            .ok_or_else(|| anyhow::anyhow!("NAR is truncated at {label}"))?;
        let padding = self
            .input
            .get(end..padded_end)
            .ok_or_else(|| anyhow::anyhow!("NAR is truncated after {label}"))?;
        if padding.iter().any(|&byte| byte != 0) {
            bail!("NAR has non-zero padding after {label}");
        }
        self.offset = padded_end;
        Ok(value)
    }

    /// Reads the next NAR string token and verifies that it equals `expected`.
    ///
    /// # Errors
    ///
    /// Returns an error on wire decoding failure or if the token bytes differ
    /// from `expected`.
    pub fn expect_string(&mut self, expected: &[u8], label: &str) -> Result<()> {
        if self.read_string(label)? != expected {
            bail!("NAR has invalid {label}");
        }
        Ok(())
    }
}

/// Reads an 8-byte little-endian `u64` from a streaming NAR reader.
///
/// # Errors
///
/// Returns an error if fewer than 8 bytes remain or reading fails.
pub fn read_u64(reader: &mut impl Read, label: &str) -> Result<u64> {
    let mut encoded = [0_u8; 8];
    reader
        .read_exact(&mut encoded)
        .with_context(|| format!("reading NAR {label}"))?;
    Ok(u64::from_le_bytes(encoded))
}

/// Reads the next NAR string token from `reader` and requires exact equality
/// with `expected`, including zero alignment padding.
///
/// # Errors
///
/// Returns an error on I/O failure, unexpected token length/content, or
/// non-zero padding.
pub fn expect_string(reader: &mut impl Read, expected: &[u8], label: &str) -> Result<()> {
    let size = read_u64(reader, label)?;
    if size != expected.len() as u64 {
        bail!("NAR {label} has an unexpected length");
    }
    let mut actual = vec![0_u8; expected.len()];
    reader
        .read_exact(&mut actual)
        .with_context(|| format!("reading NAR {label}"))?;
    if actual != expected {
        bail!("NAR {label} does not match expected token");
    }
    read_zero_padding(reader, size, label)
}

/// Reads and verifies the 0..=7 zero alignment padding bytes following a payload
/// of `size` bytes.
///
/// # Errors
///
/// Returns an error if reading fails or any padding byte is non-zero.
pub fn read_zero_padding(reader: &mut impl Read, size: u64, label: &str) -> Result<()> {
    let padding = ((8 - (size % 8)) % 8) as usize;
    let mut bytes = [0_u8; 7];
    reader
        .read_exact(&mut bytes[..padding])
        .with_context(|| format!("reading NAR {label} padding"))?;
    if bytes[..padding].iter().any(|&byte| byte != 0) {
        bail!("NAR {label} has non-zero padding");
    }
    Ok(())
}

/// Copies exactly `size` bytes from `reader` into `writer`.
///
/// # Errors
///
/// Returns an error on premature EOF or any read/write failure.
pub fn copy_exact(reader: &mut impl Read, writer: &mut impl Write, size: u64) -> Result<()> {
    let mut remaining = size;
    let mut buffer = vec![0_u8; STREAM_COPY_BUF_SIZE];
    while remaining != 0 {
        let wanted = usize::try_from(remaining.min(buffer.len() as u64))
            .context("converting NAR read size")?;
        let count = reader
            .read(&mut buffer[..wanted])
            .context("reading NAR regular-file contents")?;
        if count == 0 {
            bail!("NAR ended before its declared regular-file contents");
        }
        writer
            .write_all(&buffer[..count])
            .context("writing extracted NAR regular file")?;
        remaining -= count as u64;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn slice_and_stream_decoders_roundtrip_and_reject_nonzero_padding() {
        let mut encoded = Vec::new();
        push_string(&mut encoded, NAR_MAGIC);
        push_string(&mut encoded, b"hello");

        let mut slice = SliceDecoder::new(&encoded);
        slice.expect_string(NAR_MAGIC, "magic").unwrap();
        assert_eq!(slice.read_string("payload").unwrap(), b"hello");
        assert!(slice.is_empty());

        let mut cursor = Cursor::new(&encoded);
        expect_string(&mut cursor, NAR_MAGIC, "magic").unwrap();
        expect_string(&mut cursor, b"hello", "payload").unwrap();

        // Corrupt padding after "hello".
        let last = encoded.len() - 1;
        encoded[last] = 1;
        let mut bad_slice = SliceDecoder::new(&encoded);
        bad_slice.expect_string(NAR_MAGIC, "magic").unwrap();
        assert!(bad_slice.read_string("payload").is_err());

        let mut bad_cursor = Cursor::new(&encoded);
        expect_string(&mut bad_cursor, NAR_MAGIC, "magic").unwrap();
        assert!(expect_string(&mut bad_cursor, b"hello", "payload").is_err());
    }
}
