//! The `aos cache pull` operation: download closure paths from a cache.
//!
//! Pull resolves installables to store paths, enumerates their closure,
//! and for every path missing from the local store fetches the narinfo
//! and compressed NAR from the [`CacheBackend`], then imports it via
//! `nix-store --import` (see [`streaming_import_with_buffer_size`]). Downloads honour an
//! optional shared bandwidth limit and a concurrency cap.

use std::time::Instant;

use anyhow::{Context, Result};
use futures::stream::{self, StreamExt, TryStreamExt};

use aos_nar::info as narinfo;
use aos_nix::NixCli;

use crate::backend::CacheBackend;
use crate::bandwidth;
use crate::compress::streaming_import_with_buffer_size;
use crate::progress::{CacheReporter, format_bytes};
use crate::resolve::resolve_installables;

/// Parameters describing one binary-cache pull operation.
#[derive(Debug, Clone)]
pub struct PullRequest<'a> {
    /// Nix installables or store paths to resolve.
    pub installables: &'a [String],
    /// Optional Nix expression file (`-f`).
    pub file: Option<&'a str>,
    /// Optional attribute path (`-A`).
    pub attr: Option<&'a str>,
    /// Optional raw Nix expression (`-E`).
    pub expr: Option<&'a str>,
    /// Optional target system architecture override.
    pub target: Option<&'a str>,
    /// Maximum concurrent downloads (`0` is treated as `1`).
    pub jobs: usize,
    /// Optional human-readable bandwidth cap (for example `"100MB/s"`).
    pub max_bandwidth: Option<&'a str>,
    /// Print missing paths without downloading or importing them.
    pub dry_run: bool,
}

/// Positional compatibility wrapper around [`pull`].
///
/// # Errors
///
/// Propagates any error returned by [`pull`].
#[allow(clippy::too_many_arguments)]
pub async fn run_pull(
    printer: &dyn CacheReporter,
    backend: &dyn CacheBackend,
    installables: &[String],
    file: Option<&str>,
    attr: Option<&str>,
    expr: Option<&str>,
    target: Option<&str>,
    jobs: usize,
    max_bandwidth: Option<&str>,
    dry_run: bool,
) -> Result<()> {
    let request = PullRequest {
        installables,
        file,
        attr,
        expr,
        target,
        jobs,
        max_bandwidth,
        dry_run,
    };
    pull(printer, backend, &request).await
}

/// Downloads and imports all closure paths missing from the local store.
///
/// The pipeline is:
///
/// 1. Resolve `installables` / `file` / `attr` / `expr` to store paths.
/// 2. Enumerate the combined closure and check local validity.
/// 3. For each missing path: fetch narinfo, download the compressed NAR,
///    and import it with `nix-store --import`.
///
/// `request.jobs` caps concurrent downloads (a value of `0` is treated as `1`);
/// `request.max_bandwidth` accepts a human-readable rate such as `"100MB/s"`
/// (see [`bandwidth::parse_bandwidth`]) and `None` means unlimited. With
/// `request.dry_run` the missing paths are printed and nothing is downloaded.
///
/// A path that imports but fails post-import validation only produces a
/// warning; the pull continues with the remaining paths.
///
/// # Errors
///
/// Returns an error if installable resolution, closure enumeration,
/// local validity checks, bandwidth parsing, a narinfo or NAR fetch, or
/// a `nix-store --import` invocation fails.
pub async fn pull(
    printer: &dyn CacheReporter,
    backend: &dyn CacheBackend,
    request: &PullRequest<'_>,
) -> Result<()> {
    let PullRequest {
        installables,
        file,
        attr,
        expr,
        target,
        jobs,
        max_bandwidth,
        dry_run,
    } = *request;

    let start = Instant::now();
    let nix = NixCli::new(0);

    let limiter = bandwidth::BandwidthLimiter::new(
        max_bandwidth
            .map(bandwidth::parse_bandwidth)
            .transpose()?
            .unwrap_or(0),
    );

    // 1. Resolve installables to store paths.
    printer.info("Resolving installables...");
    let store_paths = resolve_installables(&nix, installables, file, attr, expr, target)?;

    // 2. Enumerate closure.
    printer.info("Enumerating closure...");
    let mut all_paths = Vec::new();
    for path in &store_paths {
        let closure = nix.closure(path)?;
        all_paths.extend(closure);
    }
    all_paths.sort();
    all_paths.dedup();

    // 3. Check which paths are missing locally.
    let mut missing: Vec<String> = Vec::new();
    for path in &all_paths {
        if !nix.is_valid(path)? {
            missing.push(path.clone());
        }
    }

    if missing.is_empty() {
        printer.success("All paths already in local store.");
        return Ok(());
    }

    printer.info(&format!(
        "{}/{} paths need downloading",
        missing.len(),
        all_paths.len()
    ));

    if dry_run {
        for path in &missing {
            printer.plain(&format!("  {}", narinfo::basename(path)));
        }
        printer.info("Dry run — nothing downloaded.");
        return Ok(());
    }

    // 4. Download missing paths.
    let overall = printer.items("Downloading cache paths", missing.len() as u64);

    let effective_jobs = if jobs == 0 { 1 } else { jobs };
    let mut total_bytes: u64 = 0;
    let mut downloaded = 0u64;

    // Download concurrently but retain input order for the import phase. Nix
    // store registration stays sequential so references never race their
    // dependency's registration.
    let downloads = stream::iter(&missing)
        .map(|path| {
            let overall = &overall;
            let limiter = &limiter;
            async move {
                let hash = narinfo::store_hash(path);
                let narinfo_text = backend
                    .get_narinfo(hash)
                    .await
                    .with_context(|| format!("fetching narinfo for {hash}"))?;
                let info = narinfo::parse(&narinfo_text)?;
                let compressed = backend
                    .get_nar(&info.url)
                    .await
                    .with_context(|| format!("downloading NAR {}", info.url))?;
                if limiter.is_active() {
                    limiter.acquire(compressed.len() as u64).await;
                }
                overall.inc(1);
                Ok::<_, anyhow::Error>((info, compressed))
            }
        })
        .buffered(effective_jobs)
        .try_collect::<Vec<_>>()
        .await?;

    let buffer_size = backend.transfer_options().buffer_size;
    for (ni, nar_compressed) in downloads {
        streaming_import_with_buffer_size(
            &nix,
            &nar_compressed,
            &ni.compression,
            &ni.store_path,
            &ni.references,
            ni.deriver.as_deref(),
            buffer_size,
        )?;

        // Verify the import succeeded.
        match nix.is_valid(&ni.store_path) {
            Ok(true) => {}
            Ok(false) => {
                printer.warning(&format!("import may have failed for {}", ni.store_path));
            }
            Err(e) => {
                printer.warning(&format!(
                    "could not verify import of {}: {e}",
                    ni.store_path
                ));
            }
        }

        total_bytes += nar_compressed.len() as u64;
        downloaded += 1;
    }

    overall.finish_and_clear();

    let elapsed = start.elapsed();
    printer.success(&format!(
        "Downloaded {downloaded}/{} paths ({}) in {:.1}s",
        all_paths.len(),
        format_bytes(total_bytes),
        elapsed.as_secs_f64()
    ));

    Ok(())
}
