//! The `aos cache prefetch` operation: cache build sources ahead of time.
//!
//! Prefetch walks the *derivation* closure of an installable rather than
//! its output closure, collecting every fixed-output derivation (the
//! `fetchurl`-style source downloads; see [`crate::discover`]). Sources
//! the cache does not already hold are realised — fetched from their
//! upstream mirrors — and pushed as zstd-compressed NARs, so subsequent
//! builds can substitute them from the cache instead of the network.

use std::collections::HashSet;
use std::path::Path;
use std::time::Instant;

use anyhow::Result;
use sha2::{Digest, Sha256};

use aos_nar::info as narinfo;
use aos_nix::NixCli;
use aos_nix::drv::FixedOutputDrv;

use crate::backend::CacheBackend;
use crate::compress::streaming_compress;
use crate::discover;
use crate::progress::CacheReporter;

/// Batch size for querying missing FOD hashes from the cache backend.
const MISSING_QUERY_CHUNK_SIZE: usize = 500;

/// Parameters describing one fixed-output derivation prefetch operation.
#[derive(Debug, Clone)]
pub struct PrefetchRequest<'a> {
    /// Nix installables to resolve to derivations.
    pub installables: &'a [String],
    /// Optional Nix expression file (`-f`).
    pub file: Option<&'a str>,
    /// Optional attribute path (`-A`).
    pub attr: Option<&'a str>,
    /// Optional raw Nix expression (`-E`).
    pub expr: Option<&'a str>,
    /// Optional target system architecture override.
    pub target: Option<&'a str>,
    /// Reserved concurrency hint (currently unused; uploads run sequentially).
    pub jobs: usize,
    /// Print missing sources without realising or uploading them.
    pub dry_run: bool,
}

/// Discovers, realises, and pushes the missing sources of a build.
///
/// The pipeline is:
///
/// 1. Resolve each installable (or `attr` / `expr` when no installables
///    are given) to a `.drv` and discover its fixed-output derivations.
/// 2. Query the backend for FOD output paths it is missing (in chunks
///    of 500 hashes).
/// 3. Realise each missing FOD, fetching the source from upstream.
/// 4. Push each realised source to the cache as a zstd-compressed NAR
///    (level 3) plus its narinfo.
///
/// With `request.dry_run` the missing sources and their URLs are printed and
/// nothing is fetched. FODs that fail to realise, or whose path info
/// cannot be read, are skipped with a warning so one dead upstream
/// mirror does not abort the whole prefetch. `request.jobs` is
/// currently unused; uploads run sequentially.
///
/// # Errors
///
/// Returns an error if derivation resolution or FOD discovery fails, if
/// the cache missing-query fails, or if compressing or uploading a
/// realised source fails.
pub async fn prefetch(
    printer: &dyn CacheReporter,
    backend: &dyn CacheBackend,
    request: &PrefetchRequest<'_>,
) -> Result<()> {
    let start = Instant::now();
    let nix = NixCli::new(0);

    printer.info("Resolving installables to derivations...");
    let all_fods = discover_request_fods(&nix, request)?;
    if all_fods.is_empty() {
        printer.info("No fixed-output derivations found.");
        return Ok(());
    }
    printer.info(&format!("{} FODs discovered", all_fods.len()));

    let missing_fods = query_missing_fods(backend, &all_fods).await?;
    if missing_fods.is_empty() {
        printer.success("All sources already cached.");
        return Ok(());
    }
    printer.info(&format!(
        "{}/{} sources need fetching and pushing",
        missing_fods.len(),
        all_fods.len()
    ));

    if request.dry_run {
        report_dry_run_fods(&missing_fods, printer);
        return Ok(());
    }

    realise_fods(&nix, &missing_fods, printer);
    let pushed = push_realised_fods(&nix, backend, &missing_fods, printer).await?;

    let elapsed = start.elapsed();
    printer.success(&format!(
        "Prefetched {pushed}/{} sources in {:.1}s",
        all_fods.len(),
        elapsed.as_secs_f64()
    ));
    Ok(())
}

/// Resolves every installable (or `attr`/`expr` fallback) to its derivation and
/// collects all fixed-output derivations in their closures.
fn discover_request_fods(
    nix: &NixCli,
    request: &PrefetchRequest<'_>,
) -> Result<Vec<FixedOutputDrv>> {
    let file = request.file.map(Path::new);
    let mut all_fods = Vec::new();

    if request.installables.is_empty() {
        let drv =
            discover::resolve_to_drv(nix, file, request.attr, request.expr, None, request.target)?;
        all_fods.extend(discover::discover_fods(nix, &drv)?);
        return Ok(all_fods);
    }

    for installable in request.installables {
        let drv = discover::resolve_to_drv(
            nix,
            file,
            request.attr,
            request.expr,
            Some(installable),
            request.target,
        )?;
        all_fods.extend(discover::discover_fods(nix, &drv)?);
    }

    Ok(all_fods)
}

/// Queries the backend in chunks and returns the subset of FODs absent from cache.
async fn query_missing_fods<'a>(
    backend: &dyn CacheBackend,
    all_fods: &'a [FixedOutputDrv],
) -> Result<Vec<&'a FixedOutputDrv>> {
    let store_hashes: Vec<&str> = all_fods
        .iter()
        .map(|f| narinfo::store_hash(&f.output_path))
        .collect();
    let mut missing_hashes = HashSet::new();
    for chunk in store_hashes.chunks(MISSING_QUERY_CHUNK_SIZE) {
        missing_hashes.extend(backend.query_missing(chunk).await?);
    }

    Ok(all_fods
        .iter()
        .filter(|f| missing_hashes.contains(narinfo::store_hash(&f.output_path)))
        .collect())
}

/// Prints the list of missing FODs for `--dry-run`.
fn report_dry_run_fods(missing_fods: &[&FixedOutputDrv], printer: &dyn CacheReporter) {
    for fod in missing_fods {
        printer.plain(&format!(
            "  {} ({})",
            fod.name,
            fod.url.as_deref().unwrap_or("no url")
        ));
    }
    printer.info("Dry run — nothing fetched.");
}

/// Realises each missing FOD, warning and continuing on individual failures.
fn realise_fods(nix: &NixCli, missing_fods: &[&FixedOutputDrv], printer: &dyn CacheReporter) {
    printer.info("Realising sources...");
    for fod in missing_fods {
        if let Err(e) = nix.realise(&fod.drv_path) {
            printer.warning(&format!(
                "failed to realise {} (will skip upload): {e}",
                fod.drv_path
            ));
        }
    }
}

/// Compresses and uploads every valid realised FOD to the cache backend.
async fn push_realised_fods(
    nix: &NixCli,
    backend: &dyn CacheBackend,
    missing_fods: &[&FixedOutputDrv],
    printer: &dyn CacheReporter,
) -> Result<u64> {
    backend.ensure_cache_info("/nix/store").await?;

    let mut pushed = 0u64;
    for fod in missing_fods {
        if push_single_fod(nix, backend, fod, printer).await? {
            pushed += 1;
        }
    }
    Ok(pushed)
}

/// Uploads one realised FOD as a zstd-compressed NAR plus narinfo.
///
/// Returns `Ok(true)` if the path was pushed, or `Ok(false)` when skipped
/// because realisation did not produce a valid store path or path-info lookup
/// failed.
async fn push_single_fod(
    nix: &NixCli,
    backend: &dyn CacheBackend,
    fod: &FixedOutputDrv,
    printer: &dyn CacheReporter,
) -> Result<bool> {
    if !nix.is_valid(&fod.output_path)? {
        return Ok(false);
    }

    let info = match nix.path_info(&fod.output_path) {
        Ok(i) => i,
        Err(e) => {
            printer.warning(&format!(
                "failed to get path info for {}: {e}",
                fod.output_path
            ));
            return Ok(false);
        }
    };

    // Streaming compression: nix-store --dump | zstd -> compressed bytes.
    let compressed = streaming_compress(&fod.output_path, "zstd", 3)?;
    let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(&compressed)));
    let file_size = compressed.len() as u64;
    let nar_filename = format!("{}.nar.zst", file_hash.replace(':', "-"));

    let ref_basenames: Vec<String> = info
        .references
        .iter()
        .map(|r| narinfo::basename(r).to_string())
        .collect();

    let nar_url = format!("nar/{nar_filename}");
    let ni = narinfo::from_path_info(&narinfo::PathInfoParams {
        path: &fod.output_path,
        nar_hash: &info.nar_hash,
        nar_size: info.nar_size,
        references: &ref_basenames,
        deriver: info.deriver.as_deref().map(narinfo::basename),
        signatures: &info.signatures,
        file_hash: &file_hash,
        file_size,
        compression: "zstd",
        nar_url: &nar_url,
    });

    let hash = narinfo::store_hash(&fod.output_path);
    backend.put_nar(&nar_filename, &compressed).await?;
    backend.put_narinfo(hash, &narinfo::format(&ni)).await?;

    Ok(true)
}
