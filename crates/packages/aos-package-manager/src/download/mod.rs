//! The narinfo/NAR download pipeline.
//!
//! apm fetches packages from binary caches that speak the Nix binary-cache
//! protocol: for each store path the cache serves
//! `<base>/<storeHash>.narinfo` (a small key-value document carrying the NAR
//! URL, compression, file/NAR hashes, sizes, references, and deriver) and
//! the compressed NAR itself at `<base>/<narinfo URL field>`.
//!
//! The pipeline runs in three stages:
//!
//! 1. **Mirror resolution** ([`resolve_mirror_chain`]): pick the cache base URLs
//!    for a registry from its committed `[caches]` stack, falling back to the
//!    registry URL.
//! 2. **Narinfo fetch** ([`fetch_narinfos`], [`fetch_narinfo_closure`]):
//!    fetch narinfos in parallel; the closure variant transitively follows
//!    `References` (skipping paths already valid in the local store) and
//!    returns the set dependency-first so NARs can be imported in order.
//! 3. **NAR download** ([`download_nars`]): parallel, semaphore-bounded
//!    downloads into the NAR cache directory. Every response streams into an
//!    identity-bound durable partial and atomically publishes only after
//!    whole-file size and compressed `FileHash` verification.
//!
//! Downloaded files land in the cache as `<canonical-nar-hash>.nar.zst`; the
//! resulting [`DownloadResult`]s carry everything [`crate::store::import_nar`]
//! needs to preserve cache signatures at the store trust boundary.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use tokio::sync::Semaphore;

use super::store::filter_missing;
use super::verify::verify_download_hash;
use crate::error::PackageError;
use aos_cli_ui::output::{Printer, TransferProgress};
use aos_nar::cache::canonical_sha256_hex;
use aos_nar::info::{self as narinfo, NarInfo};
use aos_nar::verify::sha256_digest_hex;
use aos_registry_client::registry::store::TrustContext;
use aos_registry_format::consumer::RegistryConfig;
use aos_transfer::{
    DownloadRequest as ManagedDownloadRequest, HashAlgorithm, ResumePolicy, TransferEngine,
    TransferEngineConfig, TransferEvent, TransferObserver, TransferRequest,
};

const MAX_NARINFO_BYTES: u64 = 1024 * 1024;
const MAX_NARINFO_REFERENCES: usize = 4096;
const MAX_CLOSURE_METADATA_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CLOSURE_NODES: usize = 65_536;
const MAX_CLOSURE_DEPTH: usize = 1024;
const MAX_CLOSURE_REFERENCE_EDGES: usize = 262_144;

#[derive(Clone, Copy)]
struct MetadataLimits {
    document_bytes: u64,
    document_references: usize,
    closure_metadata_bytes: u64,
    closure_nodes: usize,
    closure_depth: usize,
    closure_reference_edges: usize,
}

impl Default for MetadataLimits {
    fn default() -> Self {
        Self {
            document_bytes: MAX_NARINFO_BYTES,
            document_references: MAX_NARINFO_REFERENCES,
            closure_metadata_bytes: MAX_CLOSURE_METADATA_BYTES,
            closure_nodes: MAX_CLOSURE_NODES,
            closure_depth: MAX_CLOSURE_DEPTH,
            closure_reference_edges: MAX_CLOSURE_REFERENCE_EDGES,
        }
    }
}

struct MetadataBudget {
    limits: MetadataLimits,
    received_bytes: AtomicU64,
}

impl MetadataBudget {
    fn new(limits: MetadataLimits) -> Self {
        Self {
            limits,
            received_bytes: AtomicU64::new(0),
        }
    }

    fn charge_document(&self, bytes: u64, references: usize) -> Result<()> {
        anyhow::ensure!(
            references <= self.limits.document_references,
            "narinfo references exceed the per-document limit"
        );
        self.received_bytes
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |received| {
                received
                    .checked_add(bytes)
                    .filter(|next| *next <= self.limits.closure_metadata_bytes)
            })
            .map_err(|_| anyhow::anyhow!("narinfo closure exceeds its metadata byte limit"))?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Request / result types
// ---------------------------------------------------------------------------

/// A NAR to download. After Option A, this is just the store-path identity
/// and the cache base URL; everything else (URL on disk, file hash, size,
/// nar hash) comes from the narinfo fetched in `fetch_narinfos`.
#[derive(Debug, Clone)]
pub struct DownloadRequest {
    /// Full store path of the NAR to download.
    pub store_path: String,
    /// Primary cache base URL — the prefix shared by
    /// `<base>/<storeHash>.narinfo` and `<base>/<narinfo.url>`. No `/nar`
    /// suffix. This is the highest-priority cache; on a narinfo/NAR
    /// not-found (404) it falls through to [`Self::fallback_mirrors`]
    /// (miss-fallthrough, the flattened `[caches]` `try` stack).
    pub mirror_url: String,
    /// Lower-priority cache base URLs, in descending priority, consulted in
    /// order when the primary (and earlier fallbacks) return not-found.
    /// Empty for a single-cache registry, in which case behavior is
    /// identical to before this field existed.
    #[allow(clippy::struct_field_names)]
    pub fallback_mirrors: Vec<String>,
}

impl DownloadRequest {
    /// The mirror base URLs to try in order: the primary then each fallback.
    fn mirror_chain(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.mirror_url.as_str())
            .chain(self.fallback_mirrors.iter().map(String::as_str))
    }
}

/// A `DownloadRequest` paired with its fetched narinfo. Produced by
/// `fetch_narinfos`; consumed by `download_nars`.
#[derive(Debug, Clone)]
pub struct ResolvedDownload {
    /// The original request (store path + mirror base URL).
    pub req: DownloadRequest,
    /// The narinfo fetched for the request's store path.
    pub narinfo: NarInfo,
}

/// Result of a successful download.
#[derive(Debug, Clone)]
pub struct DownloadResult {
    /// Complete accepted narinfo, including NAR size and cache signatures.
    pub narinfo: NarInfo,
    /// Store path the downloaded NAR materializes when imported.
    pub store_path: String,
    /// Path to the downloaded `.nar.zst` in the cache directory.
    pub local_path: PathBuf,
    /// SHA-256 of the compressed file (from narinfo `FileHash`).
    pub download_hash: String,
    /// SHA-256 of the uncompressed NAR (from narinfo `NarHash`).
    pub nar_hash: String,
    /// Narinfo transport encoding (`zstd` or `none`).
    pub compression: String,
    /// Runtime references (from narinfo `References`).
    pub references: Vec<String>,
    /// Deriver (from narinfo `Deriver`), if any.
    pub deriver: Option<String>,
}

/// Render the planned NAR downloads for machine-readable command output.
///
/// Package metadata closures can omit anonymous store references that are
/// discovered only by reading narinfos. This helper exposes the real download
/// plan so JSON clients can audit exactly which NARs were fetched or reused.
pub(crate) fn resolved_downloads_json(resolved: &[ResolvedDownload]) -> Vec<serde_json::Value> {
    resolved
        .iter()
        .map(|item| {
            serde_json::json!({
                "store_path": item.narinfo.store_path.as_str(),
                "nar_hash": item.narinfo.nar_hash.as_str(),
                "nar_size": item.narinfo.nar_size,
                "file_hash": item.narinfo.file_hash.as_deref(),
                "file_size": item.narinfo.file_size,
                "compression": item.narinfo.compression.as_str(),
                "url": item.narinfo.url.as_str(),
                "references": &item.narinfo.references,
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// URL helpers
// ---------------------------------------------------------------------------

/// Join a cache base URL with a path component.
///
/// Trims a trailing slash from `base` and a leading slash from `path` to
/// avoid `//` in the result. Used for both narinfo and NAR URLs.
pub fn join_cache_url(base: &str, path: &str) -> String {
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        path.trim_start_matches('/'),
    )
}

/// Build the narinfo URL for a store path.
pub fn narinfo_url(mirror_url: &str, store_path: &str) -> String {
    let store_hash = narinfo::store_hash(store_path);
    join_cache_url(mirror_url, &format!("{store_hash}.narinfo"))
}

/// Determine the full ordered cache base-URL chain for a registry.
///
/// Returns every committed-plus-client cache base URL in descending priority
/// (trailing slashes trimmed), enabling miss-fallthrough: the narinfo/NAR fetch
/// tries each in turn and only fails when all return not-found. The remaining
/// entries become a [`DownloadRequest`]'s
/// [`fallback_mirrors`](DownloadRequest::fallback_mirrors). When no cache is
/// committed or configured, falls back to the single registry URL.
///
/// [`fallback_mirrors`]: DownloadRequest::fallback_mirrors
pub fn resolve_mirror_chain(registries_base: &Path, registry: &RegistryConfig) -> Vec<String> {
    let registries_dir = registries_base.join(&registry.name);
    let mirrors = aos_registry_client::registry::mirrors::resolve_mirrors_for_registry(
        &registries_dir,
        registry,
    );

    let mut chain: Vec<String> = Vec::new();
    for cache in &mirrors {
        let url = cache.url.trim_end_matches('/').to_string();
        if !chain.contains(&url) {
            chain.push(url);
        }
    }
    if chain.is_empty() {
        chain.push(registry.url.trim_end_matches('/').to_string());
    }
    chain
}

/// Split a mirror chain into its primary URL and fallback URLs.
///
/// The first element of `chain` (the highest-priority cache) becomes the
/// [`DownloadRequest::mirror_url`]; the rest become its
/// [`fallback_mirrors`](DownloadRequest::fallback_mirrors). An empty chain
/// yields an empty primary (no caches configured) — callers should pass a
/// non-empty chain from [`resolve_mirror_chain`].
pub fn split_mirror_chain(chain: &[String]) -> (String, Vec<String>) {
    match chain.split_first() {
        Some((primary, rest)) => (primary.clone(), rest.to_vec()),
        None => (String::new(), Vec::new()),
    }
}

/// Whether an error is a cache *not-found* (a missing object) — the signal to
/// fall through to the next cache rather than fail.
///
/// Recognizes typed transport misses across all supported protocols:
/// - HTTP 404 via [`aos_transfer::protocol::http::HttpStatusError`] (or a
///   [`reqwest::Error`] carrying status 404), and
/// - `file://` misses via a [`std::io::Error`] of kind
///   [`NotFound`](std::io::ErrorKind::NotFound) in the error chain.
///
/// Any other error — hash mismatch, transient network failure, auth failure, or
/// a non-404 status — is *not* a miss and must not trigger fallthrough.
fn is_not_found(err: &anyhow::Error) -> bool {
    for cause in err.chain() {
        if let Some(io) = cause.downcast_ref::<std::io::Error>()
            && io.kind() == std::io::ErrorKind::NotFound
        {
            return true;
        }
        if let Some(http) = cause.downcast_ref::<aos_transfer::protocol::http::HttpStatusError>()
            && http.status == 404
        {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Narinfo fetch
// ---------------------------------------------------------------------------


mod closure;
mod transfer;
#[cfg(test)]
mod tests;

pub use closure::{fetch_narinfo_closure, fetch_narinfo_closure_for_trust, fetch_narinfos};
pub(crate) use closure::{
    fetch_complete_narinfo_closure, order_resolved_downloads, reference_store_path,
};
pub use transfer::{default_engine, download_nars, download_nars_with_engine};
