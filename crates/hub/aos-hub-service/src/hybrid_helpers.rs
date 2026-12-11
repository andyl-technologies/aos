//! Pure storage-plane helpers shared between the full Hub service and the lean
//! hybrid Cloudflare Worker build.
//!
//! Keeping these stateless verifiers and parsers in a self-contained module lets
//! the lean hybrid Worker drop the full `RpcService`, Connect router, OIDC/RSA,
//! and WebAuthn/CBOR dependency tree without duplicating byte-level logic.

use anyhow::{Context as _, Result, bail, ensure};
use aos_hub_model::keymap;
use aos_registry_format::object::Oid;
use sha2::{Digest as _, Sha256};

/// Parses a single HTTP `Range: bytes=START-[END]` header.
///
/// An open-ended `bytes=START-` yields `(start, u64::MAX)`, which the streaming
/// fetcher clamps to the object's last byte. Returns `None` for an absent,
/// malformed, multi-range, or suffix (`bytes=-N`) header.
#[must_use]
pub fn parse_byte_range(header: Option<&str>) -> Option<(u64, u64)> {
    match aos_hub_model::delivery_http::SingleByteRange::parse(header?).ok()? {
        aos_hub_model::delivery_http::SingleByteRange::Closed { start, end } => Some((start, end)),
        aos_hub_model::delivery_http::SingleByteRange::From { start } => Some((start, u64::MAX)),
        aos_hub_model::delivery_http::SingleByteRange::Suffix { .. } => None,
    }
}

/// Advances a portable 8-word SHA-256 chaining state with one contiguous part.
///
/// Non-final parts must be 64-byte block aligned; the final part appends
/// standard FIPS 180-4 padding over `total_size` and returns the final
/// lowercase hex digest.
///
/// # Errors
///
/// Returns an error for malformed state, a non-aligned intermediate part, or
/// overflow while encoding the final bit length.
pub fn advance_multipart_sha256(
    encoded_state: &str,
    body: &[u8],
    total_size: u64,
    final_part: bool,
) -> Result<String> {
    let state_bytes = hex::decode(encoded_state).context("decoding multipart SHA-256 state")?;
    ensure!(
        state_bytes.len() == 32,
        "multipart SHA-256 state is invalid"
    );
    let mut state = [0_u32; 8];
    for (word, bytes) in state.iter_mut().zip(state_bytes.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }

    let complete = body.len() / 64 * 64;
    for chunk in body[..complete].as_chunks::<64>().0 {
        let block = sha2::digest::generic_array::GenericArray::clone_from_slice(chunk);
        sha2::compress256(&mut state, std::slice::from_ref(&block));
    }
    if final_part {
        let mut tail = body[complete..].to_vec();
        tail.push(0x80);
        while tail.len() % 64 != 56 {
            tail.push(0);
        }
        tail.extend_from_slice(
            &total_size
                .checked_mul(8)
                .context("multipart SHA-256 bit length overflowed")?
                .to_be_bytes(),
        );
        for chunk in tail.as_chunks::<64>().0 {
            let block = sha2::digest::generic_array::GenericArray::clone_from_slice(chunk);
            sha2::compress256(&mut state, std::slice::from_ref(&block));
        }
    } else {
        ensure!(
            complete == body.len(),
            "non-final multipart part is not block aligned"
        );
    }
    Ok(state.iter().map(|word| format!("{word:08x}")).collect())
}

/// Verifies loose Git object payloads match their addressed object ID.
///
/// # Errors
///
/// Returns an error when the loose path or zlib-encoded Git object payload is
/// malformed or hashes to a different OID.
pub fn verify_loose_publication_bytes_checked(path: &str, bytes: &[u8]) -> Result<()> {
    if !keymap::is_loose_git_object_path(path) {
        return Ok(());
    }
    let rest = path
        .strip_prefix("objects/")
        .and_then(|value| value.split_once('/'))
        .map(|(directory, filename)| format!("{directory}{filename}"))
        .ok_or_else(|| anyhow::anyhow!("loose Git object path is invalid"))?;
    let oid =
        Oid::from_hex(&rest).map_err(|_| anyhow::anyhow!("loose Git object path is invalid"))?;
    aos_registry_format::object::decode_loose(bytes, Some(oid))
        .map_err(|_| anyhow::anyhow!("loose Git object bytes do not match their object id"))?;
    Ok(())
}

/// Verifies Git pack payloads and replaceable pack indexes before placement
/// writes.
///
/// # Errors
///
/// Returns an error when a pack or pack index does not match its addressed path
/// or fails structural/checksum verification.
pub fn verify_pack_index_publication_bytes_checked(path: &str, bytes: &[u8]) -> Result<()> {
    if keymap::is_git_pack_path(path) {
        return aos_registry_format::pack_index::validate_pack(path, bytes)
            .map_err(|_| anyhow::anyhow!("Git pack bytes do not match their stable path"));
    }
    if !keymap::is_git_pack_index_path(path) {
        return Ok(());
    }
    aos_registry_format::pack_index::validate(path, bytes)
        .map_err(|_| anyhow::anyhow!("pack index bytes do not match their companion pack"))
}

/// Checks the exact and semantic identity of one declared publication object.
///
/// Both Native-only uploads and the hybrid storage Worker call this verifier
/// before placing bytes.
///
/// # Errors
///
/// Returns an error for a mismatched size, digest, Git object, pack, or pack
/// index.
pub fn verify_registry_publication_object_bytes_checked(
    path: &str,
    expected_size: i64,
    expected_hash: &str,
    bytes: &[u8],
) -> Result<()> {
    if bytes.len() as i64 != expected_size || hex::encode(Sha256::digest(bytes)) != expected_hash {
        bail!("upload bytes do not match the declared size and SHA-256");
    }
    verify_loose_publication_bytes_checked(path, bytes)?;
    verify_pack_index_publication_bytes_checked(path, bytes)?;
    Ok(())
}

/// Whether a backend failure permits trying the next placement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadFailureClass {
    /// A transport or backend availability failure may succeed elsewhere.
    Retryable,
    /// Authentication, authorization, or invalid configuration must stop.
    Terminal,
}

/// A backend error carrying an explicit failover classification.
#[derive(Debug)]
pub struct ClassifiedReadError {
    class: ReadFailureClass,
    message: String,
}

impl ClassifiedReadError {
    /// Creates a classified backend read error.
    #[must_use]
    pub fn new(class: ReadFailureClass, message: impl Into<String>) -> Self {
        Self {
            class,
            message: message.into(),
        }
    }

    /// Returns the failure's failover classification.
    #[must_use]
    pub fn class(&self) -> ReadFailureClass {
        self.class
    }
}

impl std::fmt::Display for ClassifiedReadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for ClassifiedReadError {}

/// Wraps a retryable backend failure for placement failover.
#[must_use]
pub fn retryable_read_error(message: impl Into<String>) -> anyhow::Error {
    ClassifiedReadError::new(ReadFailureClass::Retryable, message).into()
}

/// Wraps a terminal backend failure that must not be retried elsewhere.
#[must_use]
pub fn terminal_read_error(message: impl Into<String>) -> anyhow::Error {
    ClassifiedReadError::new(ReadFailureClass::Terminal, message).into()
}

/// Classifies an HTTP backend status identically on native and Worker runtimes.
#[must_use]
pub fn http_status_read_error(operation: &str, status: u16) -> anyhow::Error {
    let message = format!("{operation}: status {status}");
    if matches!(status, 429 | 502 | 503 | 504) {
        retryable_read_error(message)
    } else {
        terminal_read_error(message)
    }
}

/// Classifies an error returned while opening or reading a placement.
#[must_use]
pub fn classify_read_error(error: &anyhow::Error) -> ReadFailureClass {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<ClassifiedReadError>())
        .map_or(ReadFailureClass::Terminal, ClassifiedReadError::class)
}
