//! Portable resumable SHA-256 state used by OCI chunk uploads.
//!
//! The representation uses SQL-portable integers and lowercase hexadecimal
//! tail bytes so native and Worker processes can resume the same stream.

use super::*;

/// Portable continuation state for a resumable SHA-256 computation.
///
/// `words` are the eight chaining words after all complete 64-byte blocks;
/// `total_bytes` includes both those blocks and `tail`. The tail is encoded as
/// lowercase hexadecimal so every SQL transport preserves it byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciSha256State {
    /// Encoding version, currently [`OCI_SHA256_STATE_VERSION`].
    pub version: u32,
    /// Eight SHA-256 chaining words.
    pub words: [u32; 8],
    /// Total bytes accepted by the upload.
    pub total_bytes: u64,
    /// Lowercase hexadecimal encoding of the pending 0..63-byte tail.
    pub tail_hex: String,
}

impl OciSha256State {
    /// Returns the initial SHA-256 state for an empty upload.
    #[must_use]
    pub fn initial() -> Self {
        Self {
            version: OCI_SHA256_STATE_VERSION,
            words: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            total_bytes: 0,
            tail_hex: String::new(),
        }
    }

    /// Validates the portable state representation.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown version, non-lowercase hexadecimal
    /// tail, a tail of 64 bytes or more, or a tail length inconsistent with
    /// `total_bytes`.
    pub fn validate(&self) -> Result<()> {
        if self.version != OCI_SHA256_STATE_VERSION {
            bail!("unsupported OCI SHA-256 state version {}", self.version);
        }
        if self.tail_hex.len() > 126
            || !self.tail_hex.len().is_multiple_of(2)
            || self
                .tail_hex
                .bytes()
                .any(|byte| !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte))
        {
            bail!("OCI SHA-256 tail must encode 0..63 bytes as lowercase hexadecimal");
        }
        let tail_bytes = u64::try_from(self.tail_hex.len() / 2)
            .context("OCI SHA-256 tail length exceeds u64")?;
        if self.total_bytes % 64 != tail_bytes {
            bail!("OCI SHA-256 tail length is inconsistent with total bytes");
        }
        Ok(())
    }

    /// Advances the resumable state with one contiguous byte slice.
    ///
    /// # Errors
    ///
    /// Returns an error when the current state is malformed or the total byte
    /// count overflows the portable representation.
    pub fn update(&mut self, bytes: &[u8]) -> Result<()> {
        self.validate()?;
        self.total_bytes = self
            .total_bytes
            .checked_add(u64::try_from(bytes.len()).context("OCI SHA-256 input is too large")?)
            .context("OCI SHA-256 total byte count overflow")?;

        let tail_len = self.tail_hex.len() / 2;
        let mut tail_buf = [0_u8; 64];
        if tail_len > 0 {
            hex::decode_to_slice(&self.tail_hex, &mut tail_buf[..tail_len])
                .context("decoding OCI SHA-256 tail bytes")?;
        }

        // Complete the pending <=63-byte tail on the stack, then compress full
        // 64-byte blocks directly from `bytes` without copying the input chunk.
        let rest = if tail_len > 0 {
            let need = 64 - tail_len;
            if bytes.len() < need {
                tail_buf[tail_len..tail_len + bytes.len()].copy_from_slice(bytes);
                self.tail_hex = hex::encode(&tail_buf[..tail_len + bytes.len()]);
                return self.validate();
            }
            tail_buf[tail_len..64].copy_from_slice(&bytes[..need]);
            sha2::compress256(&mut self.words, &[tail_buf.into()]);
            &bytes[need..]
        } else {
            bytes
        };

        let (blocks, remainder) = rest.as_chunks::<64>();
        for block in blocks {
            sha2::compress256(&mut self.words, &[(*block).into()]);
        }
        self.tail_hex = hex::encode(remainder);
        self.validate()
    }

    /// Finalizes a copy of this continuation state into its OCI digest.
    ///
    /// # Errors
    ///
    /// Returns an error when the state is malformed, the SHA-256 bit length
    /// overflows `u64`, or the resulting digest cannot be parsed.
    pub fn final_digest(&self) -> Result<Sha256Digest> {
        self.validate()?;
        let bit_length = self
            .total_bytes
            .checked_mul(8)
            .context("OCI SHA-256 bit length exceeds u64")?;

        let tail_len = self.tail_hex.len() / 2;
        let mut padded = [0_u8; 128];
        if tail_len > 0 {
            hex::decode_to_slice(&self.tail_hex, &mut padded[..tail_len])
                .context("decoding OCI SHA-256 tail bytes")?;
        }
        padded[tail_len] = 0x80;
        let block_count = if tail_len < 56 { 1 } else { 2 };
        let padded_len = block_count * 64;
        padded[padded_len - 8..padded_len].copy_from_slice(&bit_length.to_be_bytes());

        let mut words = self.words;
        for block in padded[..padded_len].as_chunks::<64>().0 {
            sha2::compress256(&mut words, &[(*block).into()]);
        }

        let mut digest_bytes = [0_u8; 32];
        for (chunk, word) in digest_bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *chunk = word.to_be_bytes();
        }
        Sha256Digest::parse(&format!("sha256:{}", hex::encode(digest_bytes))).map_err(Into::into)
    }
}
