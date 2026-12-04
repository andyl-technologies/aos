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
//! 1. **Mirror resolution** ([`resolve_mirror`]): pick the cache base URL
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

/// Determine the cache base URL for a registry.
///
/// First checks the local registry clone under `registries_base` for a
/// `registry.toml` with a `[caches]` stack (flattened in preference order). Falls back
/// to the registry URL itself. The returned value is a base — apm appends
/// `<storeHash>.narinfo` and the narinfo-supplied `URL:` field to it.
///
/// `registries_base` is the active scope's registry-storage directory (see
/// [`ProfileScope::registries_path`]); the registry's own name is joined onto
/// it to locate the clone. Passing the scope path rather than deriving one
/// from `$HOME` keeps user- and system-scope lookups consistent.
///
/// [`ProfileScope::registries_path`]: aos_registry_client::types::ProfileScope::registries_path
pub fn resolve_mirror(registries_base: &Path, registry: &RegistryConfig) -> String {
    let registries_dir = registries_base.join(&registry.name);

    let mirrors = aos_registry_client::registry::mirrors::resolve_mirrors_for_registry(
        &registries_dir,
        registry,
    );
    if let Some(cache) = mirrors.first() {
        return cache.url.trim_end_matches('/').to_string();
    }

    registry.url.trim_end_matches('/').to_string()
}

/// Determine the full ordered cache base-URL chain for a registry.
///
/// Like [`resolve_mirror`], but returns *every* committed-plus-client cache
/// base URL in descending priority (trailing slashes trimmed), enabling
/// miss-fallthrough: the narinfo/NAR fetch tries each in turn and only fails
/// when all return not-found. The first element matches what [`resolve_mirror`]
/// returns; the rest become a [`DownloadRequest`]'s
/// [`fallback_mirrors`](DownloadRequest::fallback_mirrors). When no cache is
/// committed or configured, falls back to the single registry URL — identical
/// to [`resolve_mirror`].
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

/// Fetch and parse the narinfo for each request in parallel.
///
/// Each GET hits `<mirror_url>/<storeHash>.narinfo`. The returned vector
/// preserves the input order. Fails fast on the first error.
///
/// # Errors
///
/// Returns an error if the request batch or metadata byte budget is exceeded,
/// any narinfo has too many references, a fetch fails (network error, missing
/// body, non-UTF-8 body, mismatched store path, or unparseable narinfo), or a
/// fetch task panics.
pub async fn fetch_narinfos(
    engine: Arc<TransferEngine>,
    requests: &[DownloadRequest],
    parallel: u32,
    printer: &Printer,
) -> Result<Vec<ResolvedDownload>> {
    let budget = Arc::new(MetadataBudget::new(MetadataLimits::default()));
    fetch_narinfos_with_budget(engine, requests, parallel, printer, budget).await
}

async fn fetch_narinfos_with_budget(
    engine: Arc<TransferEngine>,
    requests: &[DownloadRequest],
    parallel: u32,
    printer: &Printer,
    budget: Arc<MetadataBudget>,
) -> Result<Vec<ResolvedDownload>> {
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    anyhow::ensure!(
        requests.len() <= budget.limits.closure_nodes,
        "narinfo request batch exceeds the closure node limit"
    );

    printer.info(&format!("Fetching {} narinfo(s)...", requests.len(),));

    let semaphore = Arc::new(Semaphore::new(parallel as usize));
    let mut handles = Vec::with_capacity(requests.len());

    for (idx, req) in requests.iter().enumerate() {
        let req_clone = req.clone();
        let engine = Arc::clone(&engine);
        let budget = Arc::clone(&budget);
        let permit = Arc::clone(&semaphore)
            .acquire_owned()
            .await
            .context("acquiring semaphore permit")?;

        let handle = tokio::spawn(async move {
            let result = fetch_one_narinfo(&engine, &req_clone, &budget).await;
            drop(permit);
            result.map(|(mirror_url, info)| {
                (
                    idx,
                    ResolvedDownload {
                        req: DownloadRequest {
                            // Pin the request to the mirror that actually
                            // served the narinfo, so the matching NAR is
                            // fetched from the same cache without re-probing.
                            mirror_url,
                            ..req_clone
                        },
                        narinfo: info,
                    },
                )
            })
        });

        handles.push(handle);
    }

    let mut buf: Vec<Option<ResolvedDownload>> = (0..requests.len()).map(|_| None).collect();
    for handle in handles {
        let (idx, resolved) = handle.await.context("narinfo task panicked")??;
        buf[idx] = Some(resolved);
    }

    buf.into_iter()
        .map(|slot| slot.context("missing resolved download slot"))
        .collect()
}

/// Fetch narinfos for the requested paths and all recursive NAR references.
///
/// References are fetched from the same cache mirror as the path that named
/// them. The returned vector is dependency-first, so callers can import the
/// downloaded NARs in order.
///
/// References whose store paths are already valid locally are not fetched
/// (checked via `nix-store --check-validity` between BFS waves).
///
/// # Errors
///
/// Returns an error if a narinfo fetch fails, the local store validity check
/// fails, the metadata, node, reference, edge, or depth budget is exceeded, or
/// the fetched reference graph contains a cycle.
pub async fn fetch_narinfo_closure(
    engine: Arc<TransferEngine>,
    requests: &[DownloadRequest],
    parallel: u32,
    printer: &Printer,
) -> Result<Vec<ResolvedDownload>> {
    fetch_narinfo_closure_with_policy(
        engine,
        requests,
        parallel,
        printer,
        filter_missing_download_requests,
        MetadataLimits::default(),
        None,
    )
    .await
}

/// Fetches a reference closure while restricting graph-backed traversal to
/// authenticated store-path hashes.
///
/// # Errors
///
/// Returns an error under the same conditions as [`fetch_narinfo_closure`], or
/// when a narinfo names a member outside `expected_hashes`.
pub(crate) async fn fetch_expected_narinfo_closure(
    engine: Arc<TransferEngine>,
    requests: &[DownloadRequest],
    parallel: u32,
    printer: &Printer,
    expected_hashes: &HashSet<String>,
) -> Result<Vec<ResolvedDownload>> {
    fetch_narinfo_closure_with_policy(
        engine,
        requests,
        parallel,
        printer,
        filter_missing_download_requests,
        MetadataLimits::default(),
        Some(expected_hashes),
    )
    .await
}

/// Fetches a closure and applies a closed signed-graph membership check when
/// every requested root belongs to the transaction's authenticated graph.
///
/// Mixed and legacy transactions retain cache discovery semantics while still
/// receiving the same byte, reference, node, edge, and depth limits.
///
/// # Errors
///
/// Returns an error under the same conditions as [`fetch_narinfo_closure`], or
/// when a graph-backed response introduces an unauthenticated member.
pub(crate) async fn fetch_narinfo_closure_for_trust(
    engine: Arc<TransferEngine>,
    requests: &[DownloadRequest],
    parallel: u32,
    printer: &Printer,
    trust: &TrustContext<'_>,
) -> Result<Vec<ResolvedDownload>> {
    let fully_graph_backed = requests
        .iter()
        .all(|request| trust.enforced(narinfo::store_hash(&request.store_path)));
    if fully_graph_backed {
        let expected = trust
            .attributed_hashes()
            .map(str::to_string)
            .collect::<HashSet<_>>();
        return fetch_expected_narinfo_closure(engine, requests, parallel, printer, &expected)
            .await;
    }

    fetch_narinfo_closure(engine, requests, parallel, printer).await
}

/// Fetches complete reference metadata, including paths already valid locally.
///
/// Admission needs every dependency's signed realization before checking its
/// pins. Local validity alone supplies neither those facts nor release authority.
///
/// # Errors
/// Rejects unavailable narinfos, malformed responses, exceeded closure
/// budgets, or reference cycles.
pub(crate) async fn fetch_complete_narinfo_closure(
    engine: Arc<TransferEngine>,
    requests: &[DownloadRequest],
    parallel: u32,
    printer: &Printer,
) -> Result<Vec<ResolvedDownload>> {
    fetch_narinfo_closure_with_policy(
        engine,
        requests,
        parallel,
        printer,
        |requests| std::future::ready(Ok(requests)),
        MetadataLimits::default(),
        None,
    )
    .await
}

async fn fetch_narinfo_closure_with_policy<Filter, Future>(
    engine: Arc<TransferEngine>,
    requests: &[DownloadRequest],
    parallel: u32,
    printer: &Printer,
    mut filter_references: Filter,
    limits: MetadataLimits,
    expected_hashes: Option<&HashSet<String>>,
) -> Result<Vec<ResolvedDownload>>
where
    Filter: FnMut(Vec<DownloadRequest>) -> Future,
    Future: std::future::Future<Output = Result<Vec<DownloadRequest>>>,
{
    if requests.is_empty() {
        return Ok(Vec::new());
    }

    let mut fetched: HashMap<String, ResolvedDownload> = HashMap::new();
    let mut requested: HashSet<String> = HashSet::new();
    let mut pending = Vec::new();
    let mut depth = 0usize;
    let mut reference_edges = 0usize;
    let budget = Arc::new(MetadataBudget::new(limits));

    for request in requests {
        let hash = narinfo::store_hash(&request.store_path).to_string();
        if let Some(expected) = expected_hashes {
            anyhow::ensure!(
                expected.contains(&hash),
                "requested store path is outside the authenticated closure"
            );
        }
        if requested.insert(hash) {
            pending.push(request.clone());
        }
    }
    anyhow::ensure!(
        requested.len() <= limits.closure_nodes,
        "narinfo closure exceeds its node limit"
    );

    while !pending.is_empty() {
        let resolved = fetch_narinfos_with_budget(
            Arc::clone(&engine),
            &pending,
            parallel,
            printer,
            Arc::clone(&budget),
        )
        .await?;
        let mut candidates = Vec::new();

        for item in resolved {
            let hash = narinfo::store_hash(&item.narinfo.store_path).to_string();
            if fetched.contains_key(&hash) {
                continue;
            }

            reference_edges = reference_edges
                .checked_add(item.narinfo.references.len())
                .context("narinfo reference count overflow")?;
            anyhow::ensure!(
                reference_edges <= limits.closure_reference_edges,
                "narinfo closure exceeds its reference edge limit"
            );

            for reference in &item.narinfo.references {
                let reference_hash = narinfo::store_hash(reference).to_string();
                if let Some(expected) = expected_hashes {
                    anyhow::ensure!(
                        expected.contains(&reference_hash),
                        "narinfo references a store path outside the authenticated closure"
                    );
                }
                if fetched.contains_key(&reference_hash) || requested.contains(&reference_hash) {
                    continue;
                }
                requested.insert(reference_hash);
                anyhow::ensure!(
                    requested.len() <= limits.closure_nodes,
                    "narinfo closure exceeds its node limit"
                );
                candidates.push(DownloadRequest {
                    store_path: reference_store_path(reference, &item.narinfo.store_path),
                    mirror_url: item.req.mirror_url.clone(),
                    fallback_mirrors: item.req.fallback_mirrors.clone(),
                });
            }

            fetched.insert(hash, item);
        }

        if !candidates.is_empty() {
            depth = depth
                .checked_add(1)
                .context("narinfo closure depth overflow")?;
            anyhow::ensure!(
                depth <= limits.closure_depth,
                "narinfo closure exceeds its depth limit"
            );
        }
        pending = filter_references(candidates).await?;
    }

    order_narinfo_closure(requests, &fetched)
}

/// Drop candidate requests whose store paths are already valid locally,
/// keeping only those that actually need downloading.
async fn filter_missing_download_requests(
    candidates: Vec<DownloadRequest>,
) -> Result<Vec<DownloadRequest>> {
    if candidates.is_empty() {
        return Ok(candidates);
    }

    let candidate_paths = candidates
        .iter()
        .map(|request| request.store_path.clone())
        .collect::<Vec<_>>();
    let missing = filter_missing(&candidate_paths).await?;
    let missing = missing.into_iter().collect::<HashSet<_>>();

    Ok(candidates
        .into_iter()
        .filter(|request| missing.contains(&request.store_path))
        .collect())
}

/// GET and parse a single narinfo document, falling through on cache misses.
///
/// Tries each cache in the request's [`mirror_chain`](DownloadRequest), in
/// priority order: a not-found (404 / `file://` miss) from one cache falls
/// through to the next, and only an all-caches miss surfaces the last
/// not-found error. Any non-miss error (hash mismatch, transient network,
/// unparseable body) fails immediately without consulting later caches.
///
/// Returns the base URL of the cache that served the narinfo alongside the
/// parsed document, so the NAR can be fetched from the same cache.
async fn fetch_one_narinfo(
    engine: &TransferEngine,
    req: &DownloadRequest,
    budget: &MetadataBudget,
) -> Result<(String, NarInfo)> {
    let mut last_not_found: Option<anyhow::Error> = None;
    for mirror_url in req.mirror_chain() {
        let url = narinfo_url(mirror_url, &req.store_path);
        match fetch_one_narinfo_from(engine, &url, req, budget).await {
            Ok(info) => return Ok((mirror_url.to_string(), info)),
            Err(err) if is_not_found(&err) => {
                // Cache miss: fall through to the next cache in priority order.
                last_not_found = Some(err);
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_not_found
        .unwrap_or_else(|| anyhow::anyhow!("no cache configured for {}", req.store_path)))
}

/// GET and parse a single narinfo document from one specific cache URL.
async fn fetch_one_narinfo_from(
    engine: &TransferEngine,
    url: &str,
    req: &DownloadRequest,
    budget: &MetadataBudget,
) -> Result<NarInfo> {
    let transfer_req = TransferRequest::get(url).with_maximum_bytes(budget.limits.document_bytes);
    let result = engine
        .execute(transfer_req)
        .await
        .with_context(|| format!("fetching {url}"))?;
    let body = result.body.ok_or_else(|| PackageError::DownloadError {
        message: format!("no response body for {url}"),
    })?;
    let text =
        std::str::from_utf8(&body).with_context(|| format!("narinfo body is not UTF-8: {url}"))?;
    let info = narinfo::parse(text)
        .with_context(|| format!("parsing narinfo for {} from {url}", req.store_path))?;
    anyhow::ensure!(
        info.store_path == req.store_path,
        "narinfo StorePath {} does not match requested path {}",
        info.store_path,
        req.store_path
    );
    budget.charge_document(body.len() as u64, info.references.len())?;
    Ok(info)
}

/// Expand a narinfo reference (bare basename or full path) to a full store
/// path, rooting basenames under the parent path's store directory.
pub(crate) fn reference_store_path(reference: &str, parent_store_path: &str) -> String {
    if reference.starts_with('/') {
        return reference.to_string();
    }

    let store_dir = parent_store_path
        .rsplit_once('/')
        .map(|(dir, _)| dir)
        .unwrap_or("/nix/store");
    format!("{store_dir}/{reference}")
}

/// Re-order an already-fetched set of narinfos into dependency-first order
/// rooted at `roots` (used when the caller fetched narinfos itself).
pub(crate) fn order_resolved_downloads(
    roots: &[DownloadRequest],
    resolved: Vec<ResolvedDownload>,
) -> Result<Vec<ResolvedDownload>> {
    let mut fetched = HashMap::new();

    for item in resolved {
        let hash = narinfo::store_hash(&item.narinfo.store_path).to_string();
        fetched.insert(hash, item);
    }

    order_narinfo_closure(roots, &fetched)
}

/// Topologically sort fetched narinfos so references precede referrers,
/// starting from each root.
fn order_narinfo_closure(
    roots: &[DownloadRequest],
    fetched: &HashMap<String, ResolvedDownload>,
) -> Result<Vec<ResolvedDownload>> {
    let mut ordered = Vec::with_capacity(fetched.len());
    let mut pushed = HashSet::new();
    let mut visiting = HashSet::new();

    for root in roots {
        let hash = narinfo::store_hash(&root.store_path);
        push_narinfo_dependencies_first(hash, fetched, &mut pushed, &mut visiting, &mut ordered)?;
    }

    Ok(ordered)
}

/// Depth-first post-order push of one narinfo and its (fetched) references.
/// `visiting` tracks the current DFS stack so reference cycles are detected
/// rather than recursing forever; self-references are ignored.
fn push_narinfo_dependencies_first(
    hash: &str,
    fetched: &HashMap<String, ResolvedDownload>,
    pushed: &mut HashSet<String>,
    visiting: &mut HashSet<String>,
    ordered: &mut Vec<ResolvedDownload>,
) -> Result<()> {
    if pushed.contains(hash) {
        return Ok(());
    }
    if !visiting.insert(hash.to_string()) {
        bail!("cycle in narinfo references at {hash}");
    }

    let item = fetched
        .get(hash)
        .with_context(|| format!("missing fetched narinfo for {hash}"))?;
    for reference in &item.narinfo.references {
        let reference_hash = narinfo::store_hash(reference);
        if reference_hash == hash {
            continue;
        }
        if fetched.contains_key(reference_hash) {
            push_narinfo_dependencies_first(reference_hash, fetched, pushed, visiting, ordered)?;
        }
    }

    visiting.remove(hash);
    pushed.insert(hash.to_string());
    ordered.push(item.clone());
    Ok(())
}

// ---------------------------------------------------------------------------
// Single-file download
// ---------------------------------------------------------------------------

/// Download a single NAR file with progress reporting and hash verification.
///
/// The expected hash for the wire bytes is the narinfo `FileHash`; when the
/// cache serves an uncompressed NAR (`Compression: none`) without one, the
/// `NarHash` covers the same bytes and is used instead. A valid cached copy
/// at `dest` short-circuits the network entirely.
///
/// Like the narinfo fetch, the NAR download falls through on a cache miss:
/// the request's [`mirror_chain`](DownloadRequest) is tried in priority order
/// (starting from the cache that served the narinfo), and a not-found from one
/// cache moves on to the next; only an all-caches miss surfaces. The narinfo's
/// `URL:` field is content-addressed and therefore identical across caches.
async fn download_one(
    engine: &TransferEngine,
    resolved: &ResolvedDownload,
    dest: &Path,
    printer: &Printer,
) -> Result<DownloadResult> {
    if resolved.narinfo.store_path != resolved.req.store_path {
        bail!(
            "narinfo StorePath {} does not match requested path {}",
            resolved.narinfo.store_path,
            resolved.req.store_path,
        );
    }

    // FileHash is authoritative for the compressed stream when the cache
    // emits a compressed NAR. AOS-server populates it unconditionally;
    // a missing FileHash on a compressed NAR is a server bug we want to
    // catch loudly rather than silently skip.
    let file_hash = match (
        &resolved.narinfo.file_hash,
        resolved.narinfo.compression.as_str(),
    ) {
        (Some(h), _) => h.clone(),
        (None, "none") => resolved.narinfo.nar_hash.clone(),
        (None, comp) => bail!(
            "narinfo for {} declares Compression: {comp} but no FileHash",
            resolved.req.store_path,
        ),
    };
    let expected_hex = sha256_digest_hex(&file_hash)?;

    if let Some(result) = cached_download_result(resolved, dest, &file_hash).await? {
        return Ok(result);
    }

    let sources = resolved
        .req
        .mirror_chain()
        .map(|mirror| join_cache_url(mirror, &resolved.narinfo.url))
        .collect::<Vec<_>>();
    download_nar_from(
        engine,
        sources,
        dest,
        &expected_hex,
        &resolved.narinfo,
        &short_label(&resolved.req.store_path),
        printer,
    )
    .await?;

    Ok(DownloadResult {
        narinfo: resolved.narinfo.clone(),
        store_path: resolved.req.store_path.clone(),
        local_path: dest.to_path_buf(),
        download_hash: file_hash,
        nar_hash: resolved.narinfo.nar_hash.clone(),
        compression: resolved.narinfo.compression.clone(),
        references: resolved.narinfo.references.clone(),
        deriver: resolved.narinfo.deriver.clone(),
    })
}

/// Download one NAR from a single fully-qualified URL into `dest`, verifying
/// the compressed-stream hash.
async fn download_nar_from(
    engine: &TransferEngine,
    sources: Vec<String>,
    dest: &Path,
    expected_hex: &str,
    narinfo: &NarInfo,
    label: &str,
    printer: &Printer,
) -> Result<()> {
    let expected_size = narinfo
        .file_size
        .context("NAR download requires FileSize")?;
    let progress = printer.transfer(label, expected_size);
    let observer = DownloadProgress {
        progress: &progress,
    };
    let primary = sources
        .first()
        .cloned()
        .context("NAR download requires at least one cache source")?;
    let request = ManagedDownloadRequest::new(primary, dest)
        .with_sources(sources)
        .with_expected_size(expected_size)
        .with_hash(HashAlgorithm::Sha256, expected_hex)
        .with_resume(ResumePolicy::Automatic);
    let result = engine.download_observed(request, &observer).await;
    progress.finish();
    result.map(|_| ())
}

/// Adapts the shared transfer event stream to the package CLI progress bar.
struct DownloadProgress<'a> {
    progress: &'a TransferProgress,
}

impl TransferObserver for DownloadProgress<'_> {
    fn observe(&self, event: TransferEvent<'_>) {
        match event {
            TransferEvent::Started { resumed_bytes, .. } => {
                self.progress.set_position(resumed_bytes);
            }
            TransferEvent::Progress {
                transferred_bytes, ..
            } => self.progress.set_position(transferred_bytes),
            TransferEvent::Retrying {
                attempt,
                delay,
                error,
                ..
            } => self.progress.warning(&format!(
                "download interrupted ({error}); retrying attempt {attempt} in {:.1}s",
                delay.as_secs_f64()
            )),
            TransferEvent::Verifying { .. }
            | TransferEvent::Completed { .. }
            | TransferEvent::Failed { .. } => {}
        }
    }
}

/// Reuse a previously downloaded NAR at `dest` if its hash still matches.
///
/// Returns `Ok(None)` when the file is absent or stale (a stale file is
/// deleted so the caller re-downloads it).
async fn cached_download_result(
    resolved: &ResolvedDownload,
    dest: &Path,
    file_hash: &str,
) -> Result<Option<DownloadResult>> {
    match tokio::fs::metadata(dest).await {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => bail!(
            "cached NAR path exists but is not a regular file: {}",
            dest.display(),
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| format!("checking cached NAR {}", dest.display()));
        }
    }

    let dest_for_verify = dest.to_path_buf();
    let expected_hash = file_hash.to_string();
    let valid =
        tokio::task::spawn_blocking(move || verify_download_hash(&dest_for_verify, &expected_hash))
            .await
            .context("cached NAR hash verification task panicked")?
            .is_ok();

    if !valid {
        tokio::fs::remove_file(dest)
            .await
            .with_context(|| format!("removing stale cached NAR {}", dest.display()))?;
        return Ok(None);
    }

    Ok(Some(DownloadResult {
        narinfo: resolved.narinfo.clone(),
        store_path: resolved.req.store_path.clone(),
        local_path: dest.to_path_buf(),
        download_hash: file_hash.to_string(),
        nar_hash: resolved.narinfo.nar_hash.clone(),
        compression: resolved.narinfo.compression.clone(),
        references: resolved.narinfo.references.clone(),
        deriver: resolved.narinfo.deriver.clone(),
    }))
}

// ---------------------------------------------------------------------------
// Parallel download engine
// ---------------------------------------------------------------------------

/// Create a default `TransferEngine` suitable for NAR downloads.
pub fn default_engine() -> TransferEngine {
    TransferEngine::new(TransferEngineConfig::default())
}

/// Download multiple NARs in parallel.
///
/// Concurrency is bounded by `parallel`; each NAR lands in `cache_dir`
/// under a filename derived from its NAR hash, with valid cached files
/// reused instead of re-downloaded.
///
/// # Errors
///
/// Returns an error if the cache directory cannot be created, any download
/// fails (network error, hash mismatch, missing body, write failure), or a
/// download task panics.
pub async fn download_nars(
    resolved: &[ResolvedDownload],
    cache_dir: &Path,
    parallel: u32,
    printer: &Printer,
) -> Result<Vec<DownloadResult>> {
    let engine = Arc::new(default_engine());
    download_nars_with_engine(engine, resolved, cache_dir, parallel, printer).await
}

/// Download multiple NARs in parallel using a caller-owned [`TransferEngine`].
///
/// Sharing a single [`TransferEngine`] across narinfo fetches and NAR downloads
/// reuses pooled TLS/HTTP connections and consistent retry/bandwidth state.
///
/// # Errors
///
/// Returns an error if the cache directory cannot be created, any download
/// fails (network error, hash mismatch, missing body, write failure), or a
/// download task panics.
pub async fn download_nars_with_engine(
    engine: Arc<TransferEngine>,
    resolved: &[ResolvedDownload],
    cache_dir: &Path,
    parallel: u32,
    printer: &Printer,
) -> Result<Vec<DownloadResult>> {
    if resolved.is_empty() {
        return Ok(Vec::new());
    }

    tokio::fs::create_dir_all(cache_dir)
        .await
        .with_context(|| format!("creating cache directory {}", cache_dir.display()))?;

    printer.info(&format!(
        "Downloading {} NAR(s) ({} parallel)...",
        resolved.len(),
        parallel,
    ));

    let semaphore = Arc::new(Semaphore::new(parallel as usize));
    let mut handles = Vec::with_capacity(resolved.len());

    for r in resolved {
        let filename = nar_cache_filename(&r.narinfo.nar_hash)?;
        let dest = cache_dir.join(&filename);

        let r = r.clone();
        let printer = printer.clone();
        let engine = Arc::clone(&engine);

        let permit = Arc::clone(&semaphore)
            .acquire_owned()
            .await
            .context("acquiring semaphore permit")?;

        let handle = tokio::spawn(async move {
            let result = download_one(&engine, &r, &dest, &printer).await;
            drop(permit);
            result
        });

        handles.push(handle);
    }

    let mut results = Vec::with_capacity(handles.len());
    for handle in handles {
        let result = handle.await.context("download task panicked")??;
        results.push(result);
    }

    printer.success(&format!(
        "Downloaded {} NAR(s) to {}",
        results.len(),
        cache_dir.display(),
    ));

    Ok(results)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Generates an injective cache filename from a canonical SHA-256 digest.
fn nar_cache_filename(nar_hash: &str) -> Result<String> {
    Ok(format!(
        "sha256-{}.nar.zst",
        canonical_sha256_hex(nar_hash)?
    ))
}

/// Extract a short label from a store path for progress display
/// (`name-version`, with the 32-char hash prefix stripped).
fn short_label(store_path: &str) -> String {
    store_path
        .rsplit('/')
        .next()
        .and_then(|basename| {
            if basename.len() >= 33 {
                Some(basename[33..].to_string())
            } else {
                Some(basename.to_string())
            }
        })
        .unwrap_or_else(|| store_path.to_string())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    async fn fetch_raw_narinfo(
        body: &[u8],
        chunked: bool,
        maximum_bytes: u64,
        store_path: &str,
    ) -> Result<NarInfo> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let response_body = body.to_vec();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 2048];
            stream.read(&mut request).await.unwrap();

            if chunked {
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                    .await
                    .unwrap();
                for chunk in response_body.chunks(7) {
                    stream
                        .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                        .await
                        .unwrap();
                    stream.write_all(chunk).await.unwrap();
                    stream.write_all(b"\r\n").await.unwrap();
                }
                stream.write_all(b"0\r\n\r\n").await.unwrap();
            } else {
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                            response_body.len()
                        )
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                stream.write_all(&response_body).await.unwrap();
            }
        });
        let mut config = TransferEngineConfig::default();
        config.retry.max_attempts = 1;
        let engine = TransferEngine::new(config);
        let request = DownloadRequest {
            store_path: store_path.to_string(),
            mirror_url: format!("http://{address}"),
            fallback_mirrors: Vec::new(),
        };
        let mut limits = MetadataLimits::default();
        limits.document_bytes = maximum_bytes;
        limits.closure_metadata_bytes = maximum_bytes;
        let budget = MetadataBudget::new(limits);
        let result = fetch_one_narinfo_from(
            &engine,
            &format!("http://{address}/metadata.narinfo"),
            &request,
            &budget,
        )
        .await;
        server.await.unwrap();
        result
    }

    #[test]
    fn join_basic() {
        assert_eq!(
            join_cache_url("https://cache.aos.dev", "nar/abc.nar.zst"),
            "https://cache.aos.dev/nar/abc.nar.zst",
        );
    }

    #[test]
    fn join_trims_slashes() {
        assert_eq!(
            join_cache_url("https://cache.aos.dev/", "/nar/abc.nar.zst"),
            "https://cache.aos.dev/nar/abc.nar.zst",
        );
    }

    #[test]
    fn join_view_prefix() {
        assert_eq!(
            join_cache_url("http://server:15000/default", "abc.narinfo"),
            "http://server:15000/default/abc.narinfo",
        );
    }

    #[test]
    fn narinfo_url_builds_from_store_path() {
        let url = narinfo_url(
            "http://server:15000/default",
            "/var/lib/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-testpkg-1.0",
        );
        assert_eq!(
            url,
            "http://server:15000/default/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo",
        );
    }

    #[test]
    fn resolve_mirror_strips_trailing_slash() {
        let reg = RegistryConfig {
            name: "test".into(),
            url: "https://registry.aos.dev/core/".into(),
            priority: 500,
            enabled: true,
            commit: None,
            branch: None,
            channel: None,
            tag: None,
            version: None,
            pin: None,
            max_staleness_seconds: None,
            caches: Vec::new(),
            cache: Default::default(),
            upload_auth: None,
            signing_keys: Default::default(),
            signing: None,
        };
        // No local clone exists at this base, so it falls back to the URL.
        assert_eq!(
            resolve_mirror(Path::new("/nonexistent/registries"), &reg),
            "https://registry.aos.dev/core"
        );
    }

    #[test]
    fn nar_cache_filename_canonicalizes_hex() {
        assert_eq!(
            nar_cache_filename(&format!("sha256:{}", "ab".repeat(32))).unwrap(),
            format!("sha256-{}.nar.zst", "ab".repeat(32)),
        );
    }

    #[test]
    fn nar_cache_filename_canonicalizes_sri() {
        assert_eq!(
            nar_cache_filename("sha256-/zAxVUL1gFIy9KJWVLMtN8dFXaIq11tx+2AucyOskko=").unwrap(),
            "sha256-ff30315542f5805232f4a25654b32d37c7455da22ad75b71fb602e7323ac924a.nar.zst",
        );
    }

    #[test]
    fn short_label_strips_store_hash() {
        let label = short_label("/var/lib/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-curl-8.5.0");
        assert_eq!(label, "curl-8.5.0");
    }

    #[test]
    fn short_label_short_path() {
        assert_eq!(short_label("short"), "short");
    }

    #[test]
    fn reference_store_path_uses_parent_store_dir() {
        assert_eq!(
            reference_store_path(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-lib-1.0",
                "/aos/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-app-1.0",
            ),
            "/aos/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-lib-1.0",
        );
        assert_eq!(
            reference_store_path(
                "/nix/store/cccccccccccccccccccccccccccccccc-lib-2.0",
                "/aos/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-app-1.0",
            ),
            "/nix/store/cccccccccccccccccccccccccccccccc-lib-2.0",
        );
    }

    #[tokio::test]
    async fn narinfo_http_body_limit_handles_content_length_and_chunked_responses() {
        let store_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root-1.0";
        let body = narinfo::format(&resolved_download(store_path, &[]).narinfo).into_bytes();

        for chunked in [false, true] {
            let accepted = fetch_raw_narinfo(&body, chunked, body.len() as u64, store_path).await;
            assert!(accepted.is_ok(), "exact limit failed: {accepted:?}");

            let error = fetch_raw_narinfo(&body, chunked, body.len() as u64 - 1, store_path)
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains("byte limit"), "{error:#}");
        }
    }

    #[tokio::test]
    async fn closure_limits_stop_expanding_and_deep_graphs_before_follow_up_fetches() {
        let cache = tempfile::tempdir().unwrap();
        let root = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root-1.0";
        let first = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-first-1.0";
        let second = "cccccccccccccccccccccccccccccccc-second-1.0";
        std::fs::write(
            cache
                .path()
                .join(format!("{}.narinfo", narinfo::store_hash(root))),
            narinfo::format(&resolved_download(root, &[first, second]).narinfo),
        )
        .unwrap();
        let requests = [DownloadRequest {
            store_path: root.to_string(),
            mirror_url: format!("file://{}", cache.path().display()),
            fallback_mirrors: Vec::new(),
        }];
        let printer = Printer::new(0, true, false);

        let mut node_limits = MetadataLimits::default();
        node_limits.closure_nodes = 2;
        let node_error = fetch_narinfo_closure_with_policy(
            Arc::new(default_engine()),
            &requests,
            1,
            &printer,
            |requests| std::future::ready(Ok(requests)),
            node_limits,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            node_error.to_string().contains("node limit"),
            "{node_error:#}"
        );

        let mut depth_limits = MetadataLimits::default();
        depth_limits.closure_depth = 0;
        let depth_error = fetch_narinfo_closure_with_policy(
            Arc::new(default_engine()),
            &requests,
            1,
            &printer,
            |requests| std::future::ready(Ok(requests)),
            depth_limits,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            depth_error.to_string().contains("depth limit"),
            "{depth_error:#}"
        );
    }

    #[tokio::test]
    async fn authenticated_closure_rejects_unexpected_member_before_fetch() {
        let cache = tempfile::tempdir().unwrap();
        let root = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root-1.0";
        let unexpected = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-unexpected-1.0";
        std::fs::write(
            cache
                .path()
                .join(format!("{}.narinfo", narinfo::store_hash(root))),
            narinfo::format(&resolved_download(root, &[unexpected]).narinfo),
        )
        .unwrap();
        let requests = [DownloadRequest {
            store_path: root.to_string(),
            mirror_url: format!("file://{}", cache.path().display()),
            fallback_mirrors: Vec::new(),
        }];
        let expected = HashSet::from([narinfo::store_hash(root).to_string()]);

        let error = fetch_expected_narinfo_closure(
            Arc::new(default_engine()),
            &requests,
            1,
            &Printer::new(0, true, false),
            &expected,
        )
        .await
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("outside the authenticated closure"),
            "{error:#}"
        );
    }

    #[tokio::test]
    async fn authenticated_closure_accepts_expected_anonymous_member() {
        let cache = tempfile::tempdir().unwrap();
        let root = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root-1.0";
        let anonymous = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-anonymous-1.0";
        for item in [
            resolved_download(root, &[anonymous]),
            resolved_download(anonymous, &[]),
        ] {
            std::fs::write(
                cache.path().join(format!(
                    "{}.narinfo",
                    narinfo::store_hash(&item.narinfo.store_path)
                )),
                narinfo::format(&item.narinfo),
            )
            .unwrap();
        }
        let requests = [DownloadRequest {
            store_path: root.to_string(),
            mirror_url: format!("file://{}", cache.path().display()),
            fallback_mirrors: Vec::new(),
        }];
        let expected = HashSet::from([
            narinfo::store_hash(root).to_string(),
            narinfo::store_hash(anonymous).to_string(),
        ]);

        let closure = fetch_expected_narinfo_closure(
            Arc::new(default_engine()),
            &requests,
            1,
            &Printer::new(0, true, false),
            &expected,
        )
        .await
        .unwrap();

        assert_eq!(closure.len(), 2);
        assert_eq!(closure[0].narinfo.store_path, anonymous);
        assert_eq!(closure[1].narinfo.store_path, root);
    }

    #[test]
    fn metadata_budget_enforces_reference_and_aggregate_byte_limits() {
        let mut limits = MetadataLimits::default();
        limits.document_references = 2;
        limits.closure_metadata_bytes = 5;
        let budget = MetadataBudget::new(limits);

        budget.charge_document(5, 2).unwrap();

        assert!(budget.charge_document(0, 3).is_err());
        assert!(budget.charge_document(1, 0).is_err());
    }

    #[tokio::test]
    async fn complete_metadata_preserves_references_skipped_by_missing_downloads() {
        let cache = tempfile::tempdir().unwrap();
        let root = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root-1.0";
        let dependency = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-dependency-1.0";
        for item in [
            resolved_download(root, &[dependency]),
            resolved_download(dependency, &[]),
        ] {
            std::fs::write(
                cache.path().join(format!(
                    "{}.narinfo",
                    narinfo::store_hash(&item.narinfo.store_path)
                )),
                narinfo::format(&item.narinfo),
            )
            .unwrap();
        }
        let requests = [DownloadRequest {
            store_path: root.into(),
            mirror_url: format!("file://{}", cache.path().display()),
            fallback_mirrors: vec![],
        }];
        let printer = Printer::new(0, true, false);

        // The boundary models the default downloader's locally-valid check
        // without mutating process-global store configuration in parallel tests.
        let missing = fetch_narinfo_closure_with_policy(
            Arc::new(default_engine()),
            &requests,
            2,
            &printer,
            |candidates| {
                std::future::ready(Ok(candidates
                    .into_iter()
                    .filter(|request| request.store_path != dependency)
                    .collect()))
            },
            MetadataLimits::default(),
            None,
        )
        .await
        .unwrap();
        let complete =
            fetch_complete_narinfo_closure(Arc::new(default_engine()), &requests, 2, &printer)
                .await
                .unwrap();

        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].narinfo.store_path, root);
        assert_eq!(complete.len(), 2);
        assert_eq!(complete[0].narinfo.store_path, dependency);
        assert_eq!(
            narinfo::format(&complete[1].narinfo),
            narinfo::format(&missing[0].narinfo)
        );
    }

    #[test]
    fn order_narinfo_closure_places_references_before_referrers() {
        let root = resolved_download(
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root-1.0",
            &["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-mid-1.0"],
        );
        let mid = resolved_download(
            "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-mid-1.0",
            &["cccccccccccccccccccccccccccccccc-leaf-1.0"],
        );
        let leaf = resolved_download("/nix/store/cccccccccccccccccccccccccccccccc-leaf-1.0", &[]);

        let mut fetched = HashMap::new();
        fetched.insert("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(), root.clone());
        fetched.insert("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(), mid);
        fetched.insert("cccccccccccccccccccccccccccccccc".to_string(), leaf);

        let ordered = order_narinfo_closure(&[root.req], &fetched).unwrap();
        let paths = ordered
            .iter()
            .map(|resolved| resolved.narinfo.store_path.as_str())
            .collect::<Vec<_>>();

        assert_eq!(
            paths,
            vec![
                "/nix/store/cccccccccccccccccccccccccccccccc-leaf-1.0",
                "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-mid-1.0",
                "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-root-1.0",
            ],
        );
    }

    #[tokio::test]
    async fn download_nars_empty() {
        let printer = Printer::new(0, true, false);
        let tmp = tempfile::TempDir::new().unwrap();

        let results = download_nars(&[], tmp.path(), 4, &printer).await.unwrap();
        assert!(results.is_empty());
    }

    #[tokio::test]
    async fn download_nars_uses_narinfo_supplied_colon_free_url() {
        let printer = Printer::new(0, true, false);
        let source = tempfile::TempDir::new().unwrap();
        let cache_dir = tempfile::TempDir::new().unwrap();
        let nar_bytes = b"nar-bytes";
        let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(nar_bytes)));
        let nar_hash = format!("sha256:{}", "de".repeat(32));
        let nar_url = "nar/abc123-sha256-def456.nar.zst";

        std::fs::create_dir_all(source.path().join("nar")).unwrap();
        std::fs::write(source.path().join(nar_url), nar_bytes).unwrap();

        let resolved = ResolvedDownload {
            req: DownloadRequest {
                store_path: "/nix/store/abc123-package".to_string(),
                mirror_url: format!("file://{}", source.path().display()),
                fallback_mirrors: Vec::new(),
            },
            narinfo: NarInfo {
                store_path: "/nix/store/abc123-package".to_string(),
                url: nar_url.to_string(),
                compression: "zstd".to_string(),
                file_hash: Some(file_hash.clone()),
                file_size: Some(nar_bytes.len() as u64),
                nar_hash: nar_hash.clone(),
                nar_size: 5,
                references: Vec::new(),
                deriver: None,
                signatures: Vec::new(),
            },
        };

        let results = download_nars(&[resolved], cache_dir.path(), 1, &printer)
            .await
            .unwrap();

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].download_hash, file_hash);
        assert_eq!(
            results[0].local_path,
            cache_dir
                .path()
                .join(format!("sha256-{}.nar.zst", "de".repeat(32))),
        );
        assert_eq!(std::fs::read(&results[0].local_path).unwrap(), nar_bytes);
    }

    #[tokio::test]
    async fn download_nars_streams_large_file_mirror_to_atomic_cache_file() {
        let printer = Printer::new(0, true, false);
        let source = tempfile::TempDir::new().unwrap();
        let cache_dir = tempfile::TempDir::new().unwrap();
        let nar_bytes = vec![0x5a; 16 * 1024 * 1024 + 1];
        let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(&nar_bytes)));
        let nar_hash = format!("sha256:{}", "ef".repeat(32));
        let nar_url = "nar/large.nar.zst";

        std::fs::create_dir_all(source.path().join("nar")).unwrap();
        std::fs::write(source.path().join(nar_url), &nar_bytes).unwrap();
        let resolved = ResolvedDownload {
            req: DownloadRequest {
                store_path: "/nix/store/abc123-large".to_string(),
                mirror_url: format!("file://{}", source.path().display()),
                fallback_mirrors: Vec::new(),
            },
            narinfo: NarInfo {
                store_path: "/nix/store/abc123-large".to_string(),
                url: nar_url.to_string(),
                compression: "zstd".to_string(),
                file_hash: Some(file_hash.clone()),
                file_size: Some(nar_bytes.len() as u64),
                nar_hash,
                nar_size: 5,
                references: Vec::new(),
                deriver: None,
                signatures: Vec::new(),
            },
        };

        let results = download_nars(&[resolved], cache_dir.path(), 1, &printer)
            .await
            .unwrap();

        assert_eq!(results[0].download_hash, file_hash);
        assert_eq!(std::fs::read(&results[0].local_path).unwrap(), nar_bytes);
        assert_eq!(std::fs::read_dir(cache_dir.path()).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn download_nars_rejects_payload_larger_than_declared_file_size() {
        let printer = Printer::new(0, true, false);
        let source = tempfile::TempDir::new().unwrap();
        let cache_dir = tempfile::TempDir::new().unwrap();
        let nar_bytes = b"oversized";
        let nar_url = "nar/oversized.nar.zst";

        std::fs::create_dir_all(source.path().join("nar")).unwrap();
        std::fs::write(source.path().join(nar_url), nar_bytes).unwrap();
        let resolved = ResolvedDownload {
            req: DownloadRequest {
                store_path: "/nix/store/abc123-oversized".to_string(),
                mirror_url: format!("file://{}", source.path().display()),
                fallback_mirrors: Vec::new(),
            },
            narinfo: NarInfo {
                store_path: "/nix/store/abc123-oversized".to_string(),
                url: nar_url.to_string(),
                compression: "zstd".to_string(),
                file_hash: Some(format!("sha256:{}", hex::encode(Sha256::digest(nar_bytes)))),
                file_size: Some(nar_bytes.len() as u64 - 1),
                nar_hash: format!("sha256:{}", "fa".repeat(32)),
                nar_size: 5,
                references: Vec::new(),
                deriver: None,
                signatures: Vec::new(),
            },
        };

        let err = download_nars(&[resolved], cache_dir.path(), 1, &printer)
            .await
            .unwrap_err();

        assert!(format!("{err:#}").contains("exceeds the 8 byte limit"));
        assert_eq!(std::fs::read_dir(cache_dir.path()).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn download_rejects_narinfo_for_another_store_path() {
        let cache = tempfile::TempDir::new().unwrap();
        let dest = cache.path().join("unused.nar");
        let resolved = ResolvedDownload {
            req: DownloadRequest {
                store_path: "/nix/store/expected-package".to_string(),
                mirror_url: "http://127.0.0.1:9".to_string(),
                fallback_mirrors: Vec::new(),
            },
            narinfo: narinfo::parse(
                "StorePath: /nix/store/other-package\nURL: nar/other.nar\nNarHash: sha256:other\nNarSize: 5\n",
            )
            .unwrap(),
        };

        let error = download_one(
            &default_engine(),
            &resolved,
            &dest,
            &Printer::new(0, true, false),
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains("does not match requested path"));
        assert!(!dest.exists());
    }

    #[tokio::test]
    async fn download_nars_reuses_valid_cached_file_without_network() {
        let printer = Printer::new(0, true, false);
        let cache_dir = tempfile::TempDir::new().unwrap();
        let nar_bytes = b"cached-nar-bytes";
        let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(nar_bytes)));
        let nar_hash = format!("sha256:{}", "ab".repeat(32));
        let local_path = cache_dir
            .path()
            .join(nar_cache_filename(&nar_hash).unwrap());
        std::fs::write(&local_path, nar_bytes).unwrap();

        let resolved = ResolvedDownload {
            req: DownloadRequest {
                store_path: "/nix/store/abc123-package".to_string(),
                mirror_url: "http://127.0.0.1:9".to_string(),
                fallback_mirrors: Vec::new(),
            },
            narinfo: NarInfo {
                store_path: "/nix/store/abc123-package".to_string(),
                url: "nar/unreachable.nar.zst".to_string(),
                compression: "zstd".to_string(),
                file_hash: Some(file_hash.clone()),
                file_size: Some(nar_bytes.len() as u64),
                nar_hash: nar_hash.to_string(),
                nar_size: 5,
                references: Vec::new(),
                deriver: None,
                signatures: vec!["cache.test:signed-metadata".to_string()],
            },
        };

        let results = download_nars(&[resolved], cache_dir.path(), 1, &printer)
            .await
            .unwrap();

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].download_hash, file_hash);
        assert_eq!(results[0].local_path, local_path);
        assert_eq!(results[0].narinfo.nar_size, 5);
        assert_eq!(
            results[0].narinfo.signatures,
            ["cache.test:signed-metadata"],
        );
        assert_eq!(std::fs::read(&results[0].local_path).unwrap(), nar_bytes);
    }

    #[tokio::test]
    async fn download_nars_replaces_stale_cached_file() {
        let printer = Printer::new(0, true, false);
        let source = tempfile::TempDir::new().unwrap();
        let cache_dir = tempfile::TempDir::new().unwrap();
        let nar_bytes = b"fresh-nar-bytes";
        let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(nar_bytes)));
        let nar_hash = format!("sha256:{}", "cd".repeat(32));
        let nar_url = "nar/fresh.nar.zst";
        let local_path = cache_dir
            .path()
            .join(nar_cache_filename(&nar_hash).unwrap());

        std::fs::create_dir_all(source.path().join("nar")).unwrap();
        std::fs::write(source.path().join(nar_url), nar_bytes).unwrap();
        std::fs::write(&local_path, b"stale-cache").unwrap();

        let resolved = ResolvedDownload {
            req: DownloadRequest {
                store_path: "/nix/store/abc123-package".to_string(),
                mirror_url: format!("file://{}", source.path().display()),
                fallback_mirrors: Vec::new(),
            },
            narinfo: NarInfo {
                store_path: "/nix/store/abc123-package".to_string(),
                url: nar_url.to_string(),
                compression: "zstd".to_string(),
                file_hash: Some(file_hash.clone()),
                file_size: Some(nar_bytes.len() as u64),
                nar_hash: nar_hash.to_string(),
                nar_size: 5,
                references: Vec::new(),
                deriver: None,
                signatures: vec!["cache.test:fresh-signature".to_string()],
            },
        };

        let results = download_nars(&[resolved], cache_dir.path(), 1, &printer)
            .await
            .unwrap();

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].download_hash, file_hash);
        assert_eq!(results[0].local_path, local_path);
        assert_eq!(results[0].narinfo.nar_size, 5);
        assert_eq!(
            results[0].narinfo.signatures,
            ["cache.test:fresh-signature"]
        );
        assert_eq!(std::fs::read(&results[0].local_path).unwrap(), nar_bytes);
    }

    #[test]
    fn is_not_found_recognizes_404_and_file_miss() {
        let http = anyhow::Error::new(aos_transfer::protocol::http::HttpStatusError {
            status: 404,
            url: "http://c/a.narinfo".to_string(),
            body: "not found".to_string(),
        })
        .context("downloading x");
        assert!(is_not_found(&http));
        let io = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no such file",
        ));
        assert!(is_not_found(&io));
        let other = anyhow::anyhow!("hash mismatch for http://c/a.nar");
        assert!(!is_not_found(&other));
        let untyped_404_text = anyhow::anyhow!("upstream message mentioned HTTP 404 in payload");
        assert!(!is_not_found(&untyped_404_text));
        let http_500 = anyhow::Error::new(aos_transfer::protocol::http::HttpStatusError {
            status: 500,
            url: "http://c/a.narinfo".to_string(),
            body: "internal error".to_string(),
        });
        assert!(!is_not_found(&http_500));
    }

    #[test]
    fn split_mirror_chain_separates_primary_and_fallbacks() {
        let chain = vec!["https://a".to_string(), "https://b".to_string()];
        let (primary, fallbacks) = split_mirror_chain(&chain);
        assert_eq!(primary, "https://a");
        assert_eq!(fallbacks, vec!["https://b".to_string()]);
        assert_eq!(split_mirror_chain(&[]), (String::new(), Vec::new()));
    }

    /// Write a valid narinfo + NAR for `store_path` into a `file://` cache
    /// directory, returning the directory's `file://` URL. The NAR bytes are
    /// `b"narbytes"` and the narinfo's `URL:` points at it.
    fn seed_cache(store_path: &str) -> (tempfile::TempDir, String) {
        let dir = tempfile::TempDir::new().unwrap();
        let hash = narinfo::store_hash(store_path);
        let nar_bytes = b"narbytes";
        let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(nar_bytes)));
        std::fs::create_dir_all(dir.path().join("nar")).unwrap();
        std::fs::write(dir.path().join("nar/data.nar"), nar_bytes).unwrap();
        std::fs::write(
            dir.path().join(format!("{hash}.narinfo")),
            format!(
                "StorePath: {store_path}\nURL: nar/data.nar\nNarHash: sha256:def\n\
                 NarSize: 8\nFileHash: {file_hash}\nFileSize: 8\nCompression: none\n\
                 References: \n"
            ),
        )
        .unwrap();
        let url = format!("file://{}", dir.path().display());
        (dir, url)
    }

    #[tokio::test]
    async fn narinfo_fetch_falls_through_to_second_cache_on_miss() {
        let printer = Printer::new(0, true, false);
        let engine = Arc::new(default_engine());
        let store_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-pkg-1.0";

        // First cache is empty (every narinfo 404s); the second holds it.
        let empty = tempfile::TempDir::new().unwrap();
        let empty_url = format!("file://{}", empty.path().display());
        let (_holder, holder_url) = seed_cache(store_path);

        let request = DownloadRequest {
            store_path: store_path.to_string(),
            mirror_url: empty_url,
            fallback_mirrors: vec![holder_url.clone()],
        };
        let resolved = fetch_narinfos(engine, std::slice::from_ref(&request), 1, &printer)
            .await
            .unwrap();

        assert_eq!(resolved.len(), 1);
        // The request was pinned to the cache that actually served it, so the
        // NAR fetch targets the holder.
        assert_eq!(resolved[0].req.mirror_url, holder_url);
        assert_eq!(resolved[0].narinfo.store_path, store_path);
    }

    #[tokio::test]
    async fn narinfo_fetch_fails_when_all_caches_miss() {
        let printer = Printer::new(0, true, false);
        let engine = Arc::new(default_engine());
        let store_path = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-pkg-1.0";

        let a = tempfile::TempDir::new().unwrap();
        let b = tempfile::TempDir::new().unwrap();
        let request = DownloadRequest {
            store_path: store_path.to_string(),
            mirror_url: format!("file://{}", a.path().display()),
            fallback_mirrors: vec![format!("file://{}", b.path().display())],
        };

        let err = fetch_narinfos(engine, std::slice::from_ref(&request), 1, &printer)
            .await
            .unwrap_err();
        // The surfaced error is the (last) not-found, not a generic failure.
        assert!(is_not_found(&err), "expected not-found, got: {err:#}");
    }

    #[tokio::test]
    async fn fetch_narinfos_empty() {
        let printer = Printer::new(0, true, false);
        let engine = Arc::new(default_engine());
        let out = fetch_narinfos(engine, &[], 4, &printer).await.unwrap();
        assert!(out.is_empty());
    }

    fn resolved_download(store_path: &str, references: &[&str]) -> ResolvedDownload {
        ResolvedDownload {
            req: DownloadRequest {
                store_path: store_path.to_string(),
                mirror_url: "http://cache.example.invalid".to_string(),
                fallback_mirrors: Vec::new(),
            },
            narinfo: NarInfo {
                store_path: store_path.to_string(),
                url: "nar/demo.nar.zst".to_string(),
                compression: "zstd".to_string(),
                file_hash: Some("sha256:filehash".to_string()),
                file_size: Some(1),
                nar_hash: "sha256:narhash".to_string(),
                nar_size: 1,
                references: references
                    .iter()
                    .map(|reference| reference.to_string())
                    .collect(),
                deriver: None,
                signatures: Vec::new(),
            },
        }
    }
}
