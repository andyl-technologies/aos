//! Bounded in-place SHA-256 for upload bytes already buffered by the Worker.
//!
//! Hashes directly over the Rust slice in Wasm linear memory via `sha2` so
//! multi-megabyte upload chunks are never duplicated into a second JavaScript
//! `Uint8Array` buffer for WebCrypto.

use sha2::{Digest as _, Sha256};

/// Largest existing bounded upload chunk accepted by the Worker data plane.
const MAX_DIGEST_BYTES: usize = aos_hub_db::hybrid_ingress::MAX_HYBRID_OCI_CHUNK_BYTES;

/// Returns canonical lowercase SHA-256 for an already-buffered bounded body.
///
/// The route limit is enforced before hashing. A zero limit accepts only empty
/// input.
///
/// # Errors
///
/// Returns an error if `maximum_bytes` exceeds [`MAX_DIGEST_BYTES`] or `bytes`
/// exceeds `maximum_bytes`.
pub(crate) async fn sha256_hex(bytes: &[u8], maximum_bytes: usize) -> worker::Result<String> {
    if maximum_bytes > MAX_DIGEST_BYTES || bytes.len() > maximum_bytes {
        return Err(worker::Error::RustError(
            "SHA-256 input exceeds its limit".into(),
        ));
    }

    let mut hasher = Sha256::new();
    // Feed in 64 KiB slices to keep hashing incremental without allocating a
    // second copy of the payload.
    for chunk in bytes.chunks(64 * 1024) {
        hasher.update(chunk);
    }
    Ok(hex::encode(hasher.finalize()))
}
