//! The `aos cache push` operation: upload closure paths to a cache.
//!
//! Push resolves installables to store paths, enumerates their closure,
//! asks the [`CacheBackend`] which paths it is missing, and uploads each
//! missing path as a compressed NAR plus a `.narinfo` metadata file.
//!
//! For AOS servers (backends where [`CacheBackend::supports_pack`] is
//! true), small NARs are accumulated into *packs* — concatenated
//! `nix-store --export` streams uploaded in one request — to amortise
//! per-request overhead. Paths are uploaded in dependency order
//! (references before referrers) so the server can import each entry as
//! it arrives.

use std::collections::HashSet;
use std::time::Instant;

use anyhow::{Context, Result};
use futures::stream::{StreamExt, TryStreamExt};
use sha2::{Digest, Sha256};

use aos_nar::info as narinfo;
use aos_nar::pack::{self, PackPath};
use aos_nix::{NixCli, PathInfo};

use crate::backend::{CacheBackend, ObjectUploadAdmission, UploadedNarinfo};
use crate::bandwidth;
use crate::compress::{compression_ext, compression_name, streaming_compress, streaming_export};
use crate::progress::{CacheReporter, ItemCounter, format_bytes};
use crate::resolve::resolve_installables;

#[cfg(unix)]
mod direct;
mod multipart;
mod order;
#[cfg(test)]
mod tests;

pub(crate) use multipart::{upload_multipart_source, upload_nar_multipart};
use order::order_path_infos_for_import;

/// Parameters describing one binary-cache push operation.
#[derive(Debug, Clone)]
pub struct PushRequest<'a> {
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
    /// Maximum concurrent uploads (`0` is treated as `1`).
    pub jobs: usize,
    /// Optional human-readable bandwidth cap (for example `"100MB/s"`).
    pub max_bandwidth: Option<&'a str>,
    /// Human-readable size threshold for batching small NARs into packs.
    pub batch_threshold: &'a str,
    /// Compression algorithm name (`zstd`, `xz`, or `none`).
    pub compression: &'a str,
    /// Compression level for the selected algorithm.
    pub compression_level: i32,
    /// Print missing paths and sizes without uploading them.
    pub dry_run: bool,
}

/// Uploads all closure paths missing from the cache.
///
/// The pipeline is:
///
/// 1. Resolve `installables` / `file` / `attr` / `expr` to store paths.
/// 2. Enumerate the combined closure, gather path metadata, and order it
///    so references come before referrers.
/// 3. Query the backend for missing paths (in chunks of 500 hashes).
/// 4. For each missing path: compress the NAR (`compression` is `zstd`,
///    `xz`, or `none`; `compression_level` is passed to the compressor),
///    generate the narinfo, and upload.
///
/// On backends that support packs (the AOS server), NARs whose
/// compressed size is below `batch_threshold` (a human-readable size
/// such as `"1MB"`) are batched into a single pack upload; larger NARs
/// flush the pending batch first so dependency order is preserved, then
/// upload as a single-entry pack. Other backends receive individual
/// `put_nar` / `put_narinfo` uploads.
///
/// `jobs` caps concurrent uploads (a value of `0` is treated as `1`);
/// `max_bandwidth` accepts a rate such as `"100MB/s"` and `None` means
/// unlimited. With `dry_run` the missing paths and their NAR sizes are
/// printed and nothing is uploaded.
///
/// # Errors
///
/// Returns an error if installable resolution, closure enumeration,
/// metadata gathering, threshold or bandwidth parsing, compression, or
/// any backend upload or query fails.
pub async fn push(
    printer: &dyn CacheReporter,
    backend: &dyn CacheBackend,
    request: &PushRequest<'_>,
) -> Result<()> {
    let start = Instant::now();
    let batch_threshold_bytes = bandwidth::parse_size(request.batch_threshold)?;
    let discovered = discover_closure(printer, backend, request).await?;

    if discovered.missing_hashes.is_empty() {
        printer.success("All paths already cached.");
        return Ok(());
    }

    printer.info(&format!(
        "{}/{} paths need uploading",
        discovered.missing_hashes.len(),
        discovered.total_paths
    ));

    let missing_set: HashSet<&str> = discovered
        .missing_hashes
        .iter()
        .map(String::as_str)
        .collect();

    if request.dry_run {
        report_dry_run(printer, &discovered.infos, &missing_set);
        return Ok(());
    }

    #[cfg(unix)]
    if let Some(hub) = backend.as_hub_upload()
        && let Some(coordinator) = hub
            .direct_coordinator(
                request.jobs.max(1),
                request
                    .max_bandwidth
                    .map(bandwidth::parse_bandwidth)
                    .transpose()?
                    .unwrap_or(0),
            )
            .await?
    {
        return direct::push(
            printer,
            &coordinator,
            &discovered.infos,
            &discovered.missing_hashes,
            request.jobs.max(1),
            request.compression,
            request.compression_level,
        )
        .await;
    }

    let (uploaded, total_bytes) = execute_upload(
        printer,
        backend,
        request,
        &discovered.infos,
        &missing_set,
        batch_threshold_bytes,
    )
    .await?;

    let elapsed = start.elapsed();
    printer.success(&format!(
        "Uploaded {uploaded}/{} paths ({}) in {:.1}s",
        discovered.total_paths,
        format_bytes(total_bytes),
        elapsed.as_secs_f64()
    ));

    Ok(())
}

/// Closure paths and cache-missing hashes resolved prior to upload.
struct DiscoveredClosure {
    total_paths: usize,
    infos: Vec<PathInfo>,
    missing_hashes: Vec<String>,
}

/// Resolves installables, enumerates their closure, loads path metadata, and
/// queries the backend for store hashes missing from the cache.
///
/// Blocking Nix subprocess calls run on Tokio's blocking pool so the async
/// runtime stays responsive.
async fn discover_closure(
    printer: &dyn CacheReporter,
    backend: &dyn CacheBackend,
    request: &PushRequest<'_>,
) -> Result<DiscoveredClosure> {
    // 1. Resolve installables to store paths.
    printer.info("Resolving installables...");
    let installables = request.installables.to_vec();
    let file = request.file.map(str::to_owned);
    let attr = request.attr.map(str::to_owned);
    let expr = request.expr.map(str::to_owned);
    let target = request.target.map(str::to_owned);
    let store_paths = tokio::task::spawn_blocking(move || {
        let nix = NixCli::new(0);
        resolve_installables(
            &nix,
            &installables,
            file.as_deref(),
            attr.as_deref(),
            expr.as_deref(),
            target.as_deref(),
        )
    })
    .await
    .context("installable resolution task panicked")??;

    // 2. Enumerate closure — one `nix-store -qR` over all installables rather
    //    than one subprocess per path.
    printer.info("Enumerating closure...");
    let all_paths = tokio::task::spawn_blocking(move || -> Result<Vec<String>> {
        let nix = NixCli::new(0);
        let store_path_refs: Vec<&str> = store_paths.iter().map(String::as_str).collect();
        let mut paths = nix.closure_many(&store_path_refs)?;
        paths.sort();
        paths.dedup();
        Ok(paths)
    })
    .await
    .context("closure enumeration task panicked")??;
    printer.info(&format!("{} paths in closure", all_paths.len()));

    // 3. Gather metadata.
    printer.info("Gathering path metadata...");
    let paths_for_info = all_paths.clone();
    let infos = tokio::task::spawn_blocking(move || -> Result<Vec<PathInfo>> {
        let nix = NixCli::new(0);
        let path_refs: Vec<&str> = paths_for_info.iter().map(String::as_str).collect();
        let mut infos = nix.path_info_batch(&path_refs)?;
        order_path_infos_for_import(&mut infos);
        Ok(infos)
    })
    .await
    .context("path metadata query task panicked")??;

    // 4. Query missing (in chunks of 500).
    let store_hashes: Vec<&str> = all_paths.iter().map(|p| narinfo::store_hash(p)).collect();
    printer.info("Querying cache for missing paths...");
    let mut missing_hashes = Vec::new();
    for chunk in store_hashes.chunks(500) {
        let mut chunk_missing = backend.query_missing(chunk).await?;
        missing_hashes.append(&mut chunk_missing);
    }

    Ok(DiscoveredClosure {
        total_paths: all_paths.len(),
        infos,
        missing_hashes,
    })
}

/// Reports missing paths and their NAR sizes without uploading anything.
fn report_dry_run(printer: &dyn CacheReporter, infos: &[PathInfo], missing_set: &HashSet<&str>) {
    for info in infos {
        let hash = narinfo::store_hash(&info.path);
        if missing_set.contains(hash) {
            printer.plain(&format!(
                "  {} ({})",
                narinfo::basename(&info.path),
                format_bytes(info.nar_size)
            ));
        }
    }
    printer.info("Dry run — nothing uploaded.");
}

/// Initializes cache metadata and uploads all missing paths using pack mode or
/// concurrent direct waves, returning `(uploaded_count, total_compressed_bytes)`.
async fn execute_upload(
    printer: &dyn CacheReporter,
    backend: &dyn CacheBackend,
    request: &PushRequest<'_>,
    infos: &[PathInfo],
    missing_set: &HashSet<&str>,
    batch_threshold_bytes: u64,
) -> Result<(u64, u64)> {
    backend.ensure_cache_info("/nix/store").await?;

    let limiter = bandwidth::BandwidthLimiter::new(
        request
            .max_bandwidth
            .map(bandwidth::parse_bandwidth)
            .transpose()?
            .unwrap_or(0),
    );
    let overall = printer.items("Uploading cache paths", missing_set.len() as u64);

    let result = if backend.supports_pack() {
        upload_missing_as_packs(
            backend,
            request,
            infos,
            missing_set,
            batch_threshold_bytes,
            &limiter,
            overall.as_ref(),
        )
        .await
    } else {
        upload_missing_direct_waves(
            backend,
            request,
            infos,
            missing_set,
            &limiter,
            overall.as_ref(),
        )
        .await
    };

    overall.finish_and_clear();
    result
}

/// Uploads missing paths sequentially in dependency-ordered AOS pack batches.
async fn upload_missing_as_packs(
    backend: &dyn CacheBackend,
    request: &PushRequest<'_>,
    infos: &[PathInfo],
    missing_set: &HashSet<&str>,
    batch_threshold_bytes: u64,
    limiter: &bandwidth::BandwidthLimiter,
    overall: &dyn ItemCounter,
) -> Result<(u64, u64)> {
    let compression = request.compression;
    let compression_level = request.compression_level;
    let mut pack_paths: Vec<PackPath> = Vec::new();
    let mut pack_narinfos: Vec<(String, String)> = Vec::new();
    let mut count = 0u64;
    let mut total_bytes = 0u64;

    for info in infos {
        let hash = narinfo::store_hash(&info.path);
        if !missing_set.contains(hash) {
            continue;
        }

        let compressed = streaming_compress(&info.path, compression, compression_level)?;
        let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(&compressed)));
        let file_size = compressed.len() as u64;
        if limiter.is_active() {
            limiter.acquire(file_size).await;
        }
        let nar_filename = format!(
            "{}.{}",
            file_hash.replace(':', "-"),
            compression_ext(compression)
        );
        let narinfo_text = build_narinfo(info, &file_hash, file_size, &nar_filename, compression);

        // AOS pack upload imports Nix export streams server-side.
        let exported = streaming_export(&info.path)?;
        let pack_path = PackPath {
            hash: hash.to_string(),
            nar_data: exported,
        };
        let pack_narinfo = (hash.to_string(), narinfo_text);

        if file_size < batch_threshold_bytes {
            pack_paths.push(pack_path);
            pack_narinfos.push(pack_narinfo);
        } else {
            upload_pack_entries(backend, &pack_paths, &pack_narinfos).await?;
            pack_paths.clear();
            pack_narinfos.clear();
            upload_pack_entries(backend, &[pack_path], &[pack_narinfo]).await?;
        }

        total_bytes = total_bytes.saturating_add(file_size);
        count = count.saturating_add(1);
        overall.inc(1);
    }

    // Flush any remaining pack paths.
    upload_pack_entries(backend, &pack_paths, &pack_narinfos).await?;
    Ok((count, total_bytes))
}

/// Uploads missing paths concurrently in bounded waves with optional Hub admission.
async fn upload_missing_direct_waves(
    backend: &dyn CacheBackend,
    request: &PushRequest<'_>,
    infos: &[PathInfo],
    missing_set: &HashSet<&str>,
    limiter: &bandwidth::BandwidthLimiter,
    overall: &dyn ItemCounter,
) -> Result<(u64, u64)> {
    let compression = request.compression;
    let compression_level = request.compression_level;
    let effective_jobs = request.jobs.max(1);
    // Direct-upload mode (the common HTTP/Worker path): genuinely concurrent.
    // Each missing path compresses on a blocking thread and uploads
    // independently, up to `effective_jobs` in flight at once. NAR bytes go
    // straight to a presigned origin URL when the cache offers one (bypassing
    // the Hub data proxy); narinfo admission always goes through the typed Hub
    // API so inventory and GC stay authoritative.
    let work: Vec<&PathInfo> = infos
        .iter()
        .filter(|info| missing_set.contains(narinfo::store_hash(&info.path)))
        .collect();
    let wave_size = effective_jobs.clamp(1, MAX_DIRECT_UPLOAD_WAVE);
    let mut completed = 0u64;
    let mut total_bytes = 0u64;

    for wave in work.chunks(wave_size) {
        let prepared: Vec<PreparedUpload> = futures::stream::iter(wave.iter().copied())
            .map(|info| prepare_upload(info, compression, compression_level))
            .buffer_unordered(effective_jobs)
            .try_collect()
            .await?;
        let admission_inputs = prepared
            .iter()
            .map(|upload| (upload.nar_path.clone(), upload.file_size))
            .collect::<Vec<_>>();
        let admissions = match backend.as_hub_upload() {
            Some(hub) => hub.create_object_uploads(&admission_inputs).await?,
            None => std::collections::HashMap::new(),
        };
        let results: Vec<(u64, UploadedNarinfo)> = futures::stream::iter(prepared)
            .map(|upload| {
                let admission = admissions.get(&upload.nar_path).cloned();
                async move { upload_prepared(backend, upload, admission.as_ref(), limiter).await }
            })
            .buffer_unordered(effective_jobs)
            .try_collect()
            .await?;
        let narinfos = results
            .iter()
            .map(|(_, narinfo)| narinfo.clone())
            .collect::<Vec<_>>();
        match backend.as_hub_upload() {
            Some(hub) => hub.register_narinfos(&narinfos).await?,
            None => {
                for narinfo in &narinfos {
                    backend
                        .put_narinfo(&narinfo.store_hash, &narinfo.narinfo)
                        .await?;
                }
            }
        }

        let wave_count = u64::try_from(results.len()).unwrap_or(u64::MAX);
        completed = completed.saturating_add(wave_count);
        total_bytes =
            total_bytes.saturating_add(results.iter().map(|(size, _)| *size).sum::<u64>());
        overall.inc(wave_count);
    }

    Ok((completed, total_bytes))
}

/// Builds the narinfo text for a path from its metadata and computed NAR file
/// digest/size, mirroring the fields the cache records.
pub(super) fn build_narinfo(
    info: &PathInfo,
    file_hash: &str,
    file_size: u64,
    nar_filename: &str,
    compression: &str,
) -> String {
    let ref_basenames: Vec<String> = info
        .references
        .iter()
        .map(|r| narinfo::basename(r).to_string())
        .collect();
    let deriver_basename = info.deriver.as_deref().map(narinfo::basename);
    let nar_url = format!("nar/{nar_filename}");
    let ni = narinfo::from_path_info(&narinfo::PathInfoParams {
        path: &info.path,
        nar_hash: &info.nar_hash,
        nar_size: info.nar_size,
        references: &ref_basenames,
        deriver: deriver_basename,
        signatures: &info.signatures,
        file_hash,
        file_size,
        compression: compression_name(compression),
        nar_url: &nar_url,
    });
    narinfo::format(&ni)
}

/// Returns whether an admission refusal should switch to typed multipart.
fn use_multipart_after_admission(admitted_url: Option<&str>, supported: bool) -> bool {
    admitted_url.is_none() && supported
}

/// Maximum number of compressed objects retained by one batch-admission wave.
const MAX_DIRECT_UPLOAD_WAVE: usize = 64;

struct PreparedUpload {
    store_hash: String,
    compressed: Vec<u8>,
    file_size: u64,
    nar_filename: String,
    nar_path: String,
    narinfo_text: String,
}

/// Compresses one missing path and constructs its immutable upload metadata.
///
/// Compression runs on a blocking thread (it is CPU-bound) so it never stalls
/// the async runtime when many of these run concurrently.
///
/// # Errors
///
/// Returns an error if compression fails or produces an unrepresentable size.
async fn prepare_upload(
    info: &PathInfo,
    compression: &str,
    compression_level: i32,
) -> Result<PreparedUpload> {
    let hash = narinfo::store_hash(&info.path).to_string();
    let path = info.path.clone();
    let comp = compression.to_string();
    let compressed =
        tokio::task::spawn_blocking(move || streaming_compress(&path, &comp, compression_level))
            .await
            .context("compression task panicked")??;

    let file_hash = format!("sha256:{}", hex::encode(Sha256::digest(&compressed)));
    let file_size = compressed.len() as u64;
    let nar_filename = format!(
        "{}.{}",
        file_hash.replace(':', "-"),
        compression_ext(compression)
    );
    let narinfo_text = build_narinfo(info, &file_hash, file_size, &nar_filename, compression);
    let nar_path = format!("nar/{nar_filename}");

    Ok(PreparedUpload {
        store_hash: hash,
        compressed,
        file_size,
        nar_filename,
        nar_path,
        narinfo_text,
    })
}

/// Uploads one prepared NAR and returns its batched narinfo registration.
///
/// # Errors
///
/// Returns an error if the admitted, multipart, or backend upload fails.
async fn upload_prepared(
    backend: &dyn CacheBackend,
    upload: PreparedUpload,
    admission: Option<&ObjectUploadAdmission>,
    limiter: &bandwidth::BandwidthLimiter,
) -> Result<(u64, UploadedNarinfo)> {
    if limiter.is_active() {
        limiter.acquire(upload.file_size).await;
    }

    let use_multipart = use_multipart_after_admission(
        admission.map(|value| value.upload_url.as_str()),
        backend.supports_multipart(),
    );
    match admission {
        Some(admission) => {
            let hub = backend
                .as_hub_upload()
                .context("backend does not support admitted object upload")?;
            hub.upload_to_admitted_url(&admission.upload_url, &upload.compressed)
                .await?
        }
        None if use_multipart => {
            // Admission is authoritative for Hub proxy limits. A Worker may
            // require multipart below the client's normal in-memory threshold.
            upload_nar_multipart(backend, &upload.nar_filename, upload.compressed).await?;
        }
        None => {
            backend
                .put_nar(&upload.nar_filename, &upload.compressed)
                .await?
        }
    }
    let ticket = admission
        .filter(|value| value.requires_observation)
        .map(|value| value.upload_ticket_id.clone())
        .unwrap_or_default();
    Ok((
        upload.file_size,
        UploadedNarinfo {
            store_hash: upload.store_hash,
            narinfo: upload.narinfo_text,
            nar_upload_ticket_id: ticket,
        },
    ))
}

/// Uploads a batch of pack entries and registers their narinfos.
///
/// No-op when `pack_paths` is empty, so callers can flush
/// unconditionally. The narinfo puts are issued after the pack upload —
/// on the AOS server they are no-ops anyway (narinfo is synthesised
/// server-side once the pack import registers the paths).
async fn upload_pack_entries(
    backend: &dyn CacheBackend,
    pack_paths: &[PackPath],
    pack_narinfos: &[(String, String)],
) -> Result<()> {
    if pack_paths.is_empty() {
        return Ok(());
    }

    let pack_data = pack::create_pack(pack_paths)?;
    backend.upload_pack(&pack_data).await?;
    for (hash, narinfo_text) in pack_narinfos {
        backend.put_narinfo(hash, narinfo_text).await?;
    }
    Ok(())
}
