//! Streaming digest verification and HTTP cache-control metadata helpers.
//!
//! Provides the shared `Cache-Control` policy constants for immutable and
//! mutable cache objects, a memory-bounded [`StreamingSha256Sink`] for
//! verifying downloaded objects without spilling to temporary files, and the
//! static metadata header helper shared across backends.

use anyhow::Result;
use aos_transfer::TransferRequest;

use super::traits::StaticFileIdentity;

/// `Cache-Control` for content-addressed payloads that never change in
/// place: NAR archives, git loose objects, and release packs. The one-year
/// `max-age` plus `immutable` lets CDNs and browsers serve them without
/// revalidating, which is safe because the serving URL changes whenever the
/// bytes do.
///
/// This is the single source of truth for the registry's "immutable" caching
/// policy: the binary-cache backends apply it to NAR uploads, and the
/// git-origin uploader applies it to content-addressed objects and packs.
pub const IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, s-maxage=31536000, immutable";

/// `Cache-Control` for small files that are rewritten in place across
/// publishes: git ref pointers (`HEAD`, `info/refs`, `objects/info/*`,
/// channel partitions), narinfos (which can be re-signed), and
/// `nix-cache-info`. The short `max-age` with `must-revalidate` bounds how
/// long a stale copy may be served — the freshness contract a CDN origin must
/// honor for a release to become visible promptly.
pub const MUTABLE_CACHE_CONTROL: &str = "public, max-age=60, s-maxage=60, must-revalidate";

/// Streaming SHA-256 [`aos_transfer::TransferSink`] that hashes chunks
/// incrementally in memory without spilling downloaded objects to `/tmp`.
pub(crate) struct StreamingSha256Sink {
    state: std::sync::Mutex<(sha2::Sha256, u64)>,
}

impl StreamingSha256Sink {
    /// Creates an empty streaming SHA-256 sink.
    pub(crate) fn new() -> Self {
        Self {
            state: std::sync::Mutex::new((<sha2::Sha256 as sha2::Digest>::new(), 0)),
        }
    }

    /// Consumes the accumulated state and returns the verified byte count and
    /// lowercase hexadecimal SHA-256 digest.
    pub(crate) fn finish(&self) -> Result<StaticFileIdentity> {
        use sha2::Digest as _;
        let guard = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("streaming SHA-256 sink lock poisoned"))?;
        Ok(StaticFileIdentity {
            byte_size: guard.1,
            sha256: hex::encode(guard.0.clone().finalize()),
        })
    }
}

impl aos_transfer::TransferSink for StreamingSha256Sink {
    fn position(&self) -> Result<u64> {
        let guard = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("streaming SHA-256 sink lock poisoned"))?;
        Ok(guard.1)
    }

    fn write(&self, bytes: &[u8]) -> Result<()> {
        use sha2::Digest as _;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("streaming SHA-256 sink lock poisoned"))?;
        guard.1 = guard
            .1
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| anyhow::anyhow!("streaming SHA-256 byte count overflow"))?;
        guard.0.update(bytes);
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

/// Appends optional `Content-Type` / `Cache-Control` headers to a static
/// file upload request. Shared by all backends' `put_static_file`.
pub(crate) fn add_static_metadata_headers(
    request: &mut TransferRequest,
    content_type: Option<&str>,
    cache_control: Option<&str>,
    content_disposition: Option<&str>,
    sha256: Option<&str>,
) {
    if let Some(content_type) = content_type {
        request
            .headers
            .push(("Content-Type".to_string(), content_type.to_string()));
    }
    if let Some(cache_control) = cache_control {
        request
            .headers
            .push(("Cache-Control".to_string(), cache_control.to_string()));
    }
    if let Some(content_disposition) = content_disposition {
        request.headers.push((
            "Content-Disposition".to_string(),
            content_disposition.to_string(),
        ));
    }
    if let Some(sha256) = sha256 {
        request
            .headers
            .push(("X-AOS-SHA256".to_string(), sha256.to_string()));
    }
}
