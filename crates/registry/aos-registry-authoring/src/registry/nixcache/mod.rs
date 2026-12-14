//! Static Nix binary-cache generation for registry store paths.
//!
//! Producer-side tooling that turns the store paths referenced by a
//! registry's package TOML files into a standard static Nix binary cache: a
//! `nix-cache-info` file, one `<hash>.narinfo` per path, and
//! zstd-compressed NARs under `nar/`. The local Nix store supplies the
//! bytes (`nix-store --dump`) and metadata (`nix path-info`); narinfos are
//! optionally Ed25519-signed.
//!
//! The cache is laid out on disk first ([`generate_static_cache`]) and then
//! mirrored to one or more upload destinations via `aos-nix-cache` backends
//! ([`upload_static_cache`], [`upload_static_cache_to_all`]).
//! [`upsert_registry_cache`] records the published cache URL in the
//! registry's `registry.toml` so consumers discover it after sync.
//!
//! Store paths from the package metadata may live in an alternate store
//! directory (e.g. `/var/lib/store`); metadata reported by the local
//! `/nix/store` is re-rooted onto the requested store dir so the published
//! narinfos describe the paths consumers will actually install.

mod closure_discovery;
mod generate;
mod static_gc;

pub use closure_discovery::{collect_static_cache_roots, registry_has_store_roots};
pub use generate::{StaticCacheOptions, generate_static_cache, generate_static_cache_with_roots};
pub use static_gc::{gc_static_cache, gc_static_cache_retaining_paths};

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::Printer;
use aos_nar::cache::NarCompression;
use aos_nix_cache::backend::{self, AuthOptions};
use futures_util::stream::{StreamExt, TryStreamExt};
use toml::Value as TomlValue;

use static_gc::{list_narinfo_files, referenced_nar_files};

#[cfg(test)]
use closure_discovery::*;
#[cfg(test)]
use generate::*;

/// Zstandard compression level used for published NARs.
///
/// Level 3 matches Nix's normal binary-cache default. Higher levels make
/// publishing large, already-compressed system images disproportionately
/// expensive while yielding little additional transfer-size reduction.
pub(super) const NAR_ZSTD_LEVEL: i32 = 3;

/// Bounds store subprocesses independently of the compression thread budget.
///
/// Large builders may expose hundreds of cores with a 1,024-descriptor limit.
/// Each metadata query or NAR dump also owns pipes and files, so CPU capacity
/// must not determine how many store processes can be open at once.
pub(super) const MAX_STORE_PROCESS_WORKERS: usize = 16;

/// Upper bound for reading staged `.narinfo` metadata files.
pub(super) const MAX_NARINFO_BYTES: usize = 1024 * 1024;

/// Maximum uploads kept in flight per destination. The `aos_transfer`
/// connection pool enforces the real per-host limit (8 connections);
/// this only bounds how many file reads/requests we stage at once.
const UPLOAD_CONCURRENCY: usize = 16;

/// Summary of a generated static cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticCacheReport {
    /// Number of store paths covered by this run.
    pub paths: usize,
    /// Number of `.narinfo` files written.
    pub narinfos: usize,
    /// Number of compressed NAR files freshly written this run.
    pub nars: usize,
    /// Number of staged NARs reused without re-dumping or re-compressing.
    pub local_reused: usize,
    /// Number of paths skipped because every destination already had their
    /// narinfo.
    pub remote_skipped: usize,
    /// Store hashes for registry root paths. These narinfos are uploaded
    /// after all member narinfos so a visible root implies a complete closure.
    pub root_hashes: Vec<String>,
    /// The directory the cache was generated into.
    pub output_dir: PathBuf,
}

/// Summary of a static-cache staging garbage-collection pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StaticCacheGcReport {
    /// Number of narinfo/NAR pairs selected by the age policy.
    pub candidates: usize,
    /// Number of files deleted, counting a shared NAR only once.
    pub deleted_files: usize,
    /// Bytes deleted from the staging directory.
    pub deleted_bytes: u64,
    /// Candidate narinfo hashes, useful for dry-run output.
    pub hashes: Vec<String>,
}

/// One closure path scheduled for cache emission.
pub(super) struct CacheEntry {
    /// Re-rooted path metadata from `nix path-info`.
    info: CachePathInfo,
    /// Byte-verified staged NAR, absent when this entry must be compressed.
    reusable: Option<ReusableNar>,
    /// Transport compression selected for this exact store object.
    compression: NarCompression,
}

/// Direct package roots plus the subset whose cache NAR must stay uncompressed.
#[derive(Default)]
pub(super) struct CacheRootInventory {
    roots: BTreeSet<String>,
    uncompressed: BTreeSet<String>,
}

/// Identity captured while validating a staged compressed NAR for reuse.
pub(super) struct ReusableNar {
    /// Backend-relative filename with the `nar/` prefix stripped.
    name: String,
    /// Canonical hash of the exact compressed bytes.
    pub(super) file_hash: String,
    /// Exact compressed byte count.
    pub(super) file_size: u64,
}

/// Per-path metadata extracted from `nix path-info`, re-rooted onto the
/// registry's store directory.
#[derive(Debug, Clone)]
pub(super) struct CachePathInfo {
    pub(super) path: String,
    pub(super) nar_hash: String,
    pub(super) nar_size: u64,
    pub(super) references: Vec<String>,
    pub(super) deriver: Option<String>,
}

/// Upload a generated static cache directory to one destination.
///
/// Pushes `nix-cache-info`, every top-level `*.narinfo`, and the canonical NAR
/// payload referenced by each narinfo through the cache backend selected by
/// `upload_url`'s scheme (e.g. `file://`, S3-style object stores). Superseded
/// payloads retained in the local staging cache are not published.
///
/// # Errors
///
/// Returns an error if the backend cannot be constructed for `upload_url`,
/// a local file cannot be read, or any upload request fails.
pub async fn upload_static_cache(
    output_dir: &Path,
    upload_url: &str,
    auth: &AuthOptions,
    root_hashes: &[String],
    no_skip: bool,
    printer: &Printer,
) -> Result<()> {
    let cache = backend::from_url(upload_url, auth).await?;
    let cache = &*cache;

    let narinfos = list_narinfo_files(output_dir)?;
    let nars = referenced_nar_files(output_dir, &narinfos)?;

    #[cfg(unix)]
    if let Some(hub) = cache.as_hub_upload()
        && let Some(coordinator) = hub.direct_coordinator(32, 0).await?
    {
        use aos_hub_api::direct_upload::{
            DirectCapabilitiesTarget, DirectDependencyPhase, DirectUploadTarget,
        };
        let DirectCapabilitiesTarget::Cache { cache_id } = coordinator.target() else {
            anyhow::bail!("static cache direct discovery returned a different owner");
        };
        let files = nars
            .iter()
            .map(|(name, path)| {
                (
                    format!("nar/{name}"),
                    path.clone(),
                    DirectDependencyPhase::Content,
                )
            })
            .chain(narinfos.iter().map(|(stem, path)| {
                (
                    format!("{stem}.narinfo"),
                    path.clone(),
                    DirectDependencyPhase::Visibility,
                )
            }))
            .chain(std::iter::once((
                "nix-cache-info".to_owned(),
                output_dir.join("nix-cache-info"),
                DirectDependencyPhase::Visibility,
            )));
        let mut wave = Vec::new();
        for (path, source, phase) in files {
            wave.push(aos_hub_client::DirectStagePath {
                source,
                expected_sha256: None,
                target: DirectUploadTarget::CacheObject {
                    cache_id: cache_id.clone(),
                    path,
                },
                phase,
            });
            if wave.len() == 64 {
                coordinator.stage_paths(std::mem::take(&mut wave)).await?;
            }
        }
        if !wave.is_empty() {
            coordinator.stage_paths(wave).await?;
        }
        coordinator
            .finish(std::time::Duration::from_secs(3600))
            .await?;
        printer.success("Static cache direct staging committed.");
        return Ok(());
    }

    // Immutable payloads first (NARs), then narinfos, then the
    // nix-cache-info marker last. A consumer racing a partial upload never
    // sees a narinfo or marker pointing at NAR bytes that are not there yet.
    upload_concurrently(nars.into_iter().map(|(name, path)| async move {
        let relative_path = format!("nar/{name}");
        if !no_skip && cache.exists(&relative_path).await? {
            return Ok(());
        }
        cache
            .put_static_file(
                &relative_path,
                &path,
                Some("application/x-nix-nar"),
                Some(aos_nix_cache::backend::IMMUTABLE_CACHE_CONTROL),
                None,
                None,
            )
            .await
    }))
    .await?;

    let root_hashes = root_hashes
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let (root_narinfos, member_narinfos): (Vec<_>, Vec<_>) = narinfos
        .into_iter()
        .partition(|(stem, _)| root_hashes.contains(stem.as_str()));
    upload_narinfo_batch(cache, member_narinfos, no_skip).await?;
    upload_narinfo_batch(cache, root_narinfos, no_skip).await?;

    let cache_info_path = output_dir.join("nix-cache-info");
    let cache_info = tokio::task::spawn_blocking(move || {
        aos_fs::read_regular_to_string(
            &cache_info_path,
            aos_fs::RegularReadOptions::nofollow(MAX_NARINFO_BYTES),
        )
        .with_context(|| format!("reading {}", cache_info_path.display()))
    })
    .await
    .context("joining nix-cache-info read task")??;
    cache.put_cache_info(&cache_info).await?;
    #[cfg(unix)]
    if let Some(hub) = cache.as_hub_upload() {
        hub.finish_direct_uploads().await?;
    }

    printer.success(&format!("Uploaded static cache files to {upload_url}"));
    Ok(())
}

/// Uploads a batch of `.narinfo` files concurrently, offloading bounded disk
/// reads onto the blocking thread pool.
async fn upload_narinfo_batch(
    cache: &dyn backend::CacheBackend,
    narinfos: Vec<(String, PathBuf)>,
    no_skip: bool,
) -> Result<()> {
    upload_concurrently(narinfos.into_iter().map(|(stem, path)| async move {
        let relative_path = format!("{stem}.narinfo");
        if !no_skip && cache.exists(&relative_path).await? {
            return Ok(());
        }
        let content = tokio::task::spawn_blocking(move || {
            aos_fs::read_regular_to_string(
                &path,
                aos_fs::RegularReadOptions::nofollow(MAX_NARINFO_BYTES),
            )
            .with_context(|| format!("reading {}", path.display()))
        })
        .await
        .context("joining narinfo read task")??;
        cache.put_narinfo(&stem, &content).await
    }))
    .await
}

/// Drive a set of upload futures with at most [`UPLOAD_CONCURRENCY`] in
/// flight, returning the first error encountered.
async fn upload_concurrently<I, F>(uploads: I) -> Result<()>
where
    I: IntoIterator<Item = F>,
    F: std::future::Future<Output = Result<()>>,
{
    futures_util::stream::iter(uploads)
        .buffer_unordered(UPLOAD_CONCURRENCY)
        .try_collect::<Vec<()>>()
        .await
        .map(|_| ())
}

/// Upload a generated static cache to every destination URL.
///
/// Destinations are attempted independently; a failure on one does not stop
/// uploads to the others.
///
/// # Errors
///
/// Returns an error aggregating all per-destination failures when any
/// upload fails.
pub async fn upload_static_cache_to_all(
    output_dir: &Path,
    upload_urls: &[String],
    auth: &AuthOptions,
    root_hashes: &[String],
    no_skip: bool,
    printer: &Printer,
) -> Result<()> {
    let results = futures_util::stream::iter(upload_urls.iter().map(|upload_url| async move {
        upload_static_cache(output_dir, upload_url, auth, root_hashes, no_skip, printer)
            .await
            .map_err(|err| format!("{upload_url}: {err:#}"))
    }))
    .buffer_unordered(4)
    .collect::<Vec<_>>()
    .await;

    let failures: Vec<String> = results.into_iter().filter_map(Result::err).collect();
    if !failures.is_empty() {
        bail!(
            "static cache upload failed for {}/{} destination(s):\n{}",
            failures.len(),
            upload_urls.len(),
            failures.join("\n")
        );
    }

    Ok(())
}

/// Insert a cache endpoint into the registry's committed `[caches]` stack.
///
/// Adds `cache_url` to the ordered top-level `try` stack, preserving an
/// existing nested stack as the first member. Returns `true` when the file was
/// modified and `false` when the endpoint is already present. The `priority`
/// argument remains the `nix-cache-info` priority; committed topology order,
/// not a second numeric field, defines endpoint preference after cutover.
///
/// # Errors
///
/// Returns an error when `registry.toml` cannot be read, parsed, or
/// rewritten, or when its `[caches]` value is malformed.
pub fn upsert_registry_cache(registry_dir: &Path, cache_url: &str, _priority: u32) -> Result<bool> {
    const MAX_REGISTRY_TOML_BYTES: usize = 4 * 1024 * 1024;
    let path = registry_dir.join("registry.toml");
    let content = aos_fs::read_regular_to_string(
        &path,
        aos_fs::RegularReadOptions::nofollow(MAX_REGISTRY_TOML_BYTES),
    )
    .with_context(|| format!("reading {}", path.display()))?;
    let mut value: TomlValue =
        toml::from_str(&content).with_context(|| format!("parsing {}", path.display()))?;

    let root = value
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("registry.toml root is not a table"))?;
    let endpoint = || {
        let mut table = toml::map::Map::new();
        table.insert(
            "endpoint".to_string(),
            TomlValue::String(cache_url.to_string()),
        );
        TomlValue::Table(table)
    };
    let already_present = root
        .get("caches")
        .is_some_and(|value| cache_stack_contains_endpoint(value, cache_url));
    let changed = !already_present;
    if changed {
        match root.remove("caches") {
            None => {
                root.insert("caches".to_string(), endpoint());
            }
            Some(existing) => {
                let mut table = toml::map::Map::new();
                table.insert("kind".to_string(), TomlValue::String("try".to_string()));
                table.insert(
                    "members".to_string(),
                    TomlValue::Array(vec![existing, endpoint()]),
                );
                root.insert("caches".to_string(), TomlValue::Table(table));
            }
        }
    }

    if changed {
        let rendered = toml::to_string_pretty(&value)?;
        aos_fs::write_atomic(
            &path,
            rendered.as_bytes(),
            aos_fs::AtomicWriteOptions::new().mode(0o644),
        )
        .with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(changed)
}

fn cache_stack_contains_endpoint(value: &TomlValue, expected: &str) -> bool {
    value
        .get("endpoint")
        .and_then(TomlValue::as_str)
        .is_some_and(|endpoint| cache_endpoints_match(endpoint, expected))
        || value
            .get("members")
            .and_then(TomlValue::as_array)
            .is_some_and(|members| {
                members
                    .iter()
                    .any(|member| cache_stack_contains_endpoint(member, expected))
            })
}

fn cache_endpoints_match(left: &str, right: &str) -> bool {
    left.trim_end_matches('/') == right.trim_end_matches('/')
}

#[cfg(test)]
mod tests;
