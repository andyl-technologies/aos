//! Static Nix binary-cache NAR compression, narinfo emission, and local reuse.

use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::Printer;
use aos_nar::cache::{
    NarCompression, NarInfoSigner, StaticNarInfoInput, canonical_sha256_hex, nar_url,
    nix_cache_info, render_static_narinfo,
};
use aos_nar::info::store_hash;
use futures_util::stream::{StreamExt, TryStreamExt};
use tokio::sync::Semaphore;

use crate::registry::membership::HeadMembership;
use crate::registry::store::StoreMap;

use super::closure_discovery::{
    check_store_path_valid, collect_static_cache_root_inventory, collect_store_path_closures,
    common_store_dir, query_path_info,
};
use super::static_gc::touch_path;
use super::{
    CacheEntry, CachePathInfo, MAX_STORE_PROCESS_WORKERS, NAR_ZSTD_LEVEL, ReusableNar,
    StaticCacheReport,
};

/// Options controlling static Nix binary-cache generation.
#[derive(Clone, Copy)]
pub struct StaticCacheOptions<'a> {
    /// Optional path to an Ed25519 signing key for emitted `.narinfo` files.
    pub key_path: Option<&'a Path>,
    /// Numeric priority written into `nix-cache-info`.
    pub priority: u32,
    /// Optional parallelism cap for NAR compression (defaults to [`resolve_jobs`]).
    pub jobs: Option<usize>,
    /// Optional remote cache membership index used to skip already-published paths.
    pub membership: Option<&'a HeadMembership>,
    /// When `true`, emit every path without skipping remote hits.
    pub no_skip: bool,
}

/// Generate a complete static Nix binary cache for a registry's store paths.
///
/// Collects every `store_path`, `source_drv`, and sysroot image path from
/// the registry's package TOML files, expands each to its full closure with
/// `nix-store -qR`, and writes `nix-cache-info`, a zstd NAR, and a narinfo
/// for every member into `output_dir`. When `options.key_path` (or the signer's
/// default configuration) yields a signing key, narinfos are signed.
///
/// `options.jobs` bounds compression parallelism (see [`resolve_jobs`]); a NAR
/// already present in `output_dir` is reused without re-dumping or
/// re-compressing.
///
/// # Errors
///
/// Returns an error when the registry references no store paths, the paths
/// span mixed store directories, a path is missing from the local Nix
/// store, a `nix`/`nix-store` invocation fails, or an output file cannot be
/// written.
pub async fn generate_static_cache(
    registry_dir: &Path,
    output_dir: &Path,
    options: &StaticCacheOptions<'_>,
    printer: &Printer,
) -> Result<StaticCacheReport> {
    generate_static_cache_with_roots(registry_dir, output_dir, options, &[], printer).await
}

/// Generates a registry cache that also retains explicitly supplied store roots.
///
/// Additional roots and their closures are included alongside catalog roots.
/// Release producers use these roots to retain the exact source paths recorded
/// in build evidence, even when an output's current deriver differs.
///
/// # Errors
///
/// Returns an error for mixed store directories, missing local paths, failed
/// Nix invocations, or unwritable cache files.
pub async fn generate_static_cache_with_roots(
    registry_dir: &Path,
    output_dir: &Path,
    options: &StaticCacheOptions<'_>,
    additional_roots: &[String],
    printer: &Printer,
) -> Result<StaticCacheReport> {
    let StaticCacheOptions {
        key_path,
        priority,
        jobs,
        membership,
        no_skip,
    } = *options;
    let registry_dir_owned = registry_dir.to_path_buf();
    let additional_roots_owned = additional_roots.to_vec();
    let key_path_owned = key_path.map(Path::to_path_buf);
    let (inventory, roots, store_dir, root_hashes, store_graph, signer) =
        tokio::task::spawn_blocking(move || -> Result<_> {
            let mut inventory = collect_static_cache_root_inventory(&registry_dir_owned)?;
            inventory.roots.extend(additional_roots_owned);
            let roots = inventory.roots.iter().cloned().collect::<Vec<_>>();
            if roots.is_empty() {
                bail!("registry contains no store paths to cache");
            }
            let store_dir = common_store_dir(&roots)?;
            let root_hashes = roots
                .iter()
                .map(|path| store_hash(path).to_string())
                .collect::<Vec<_>>();

            // The store/ realisation graph is the authority for blessed output bytes.
            // Generation reads the local store, so guard against emitting
            // a narinfo+NAR for a path whose local bytes were never blessed - every
            // enforcing consumer would reject it. Paths outside the graph (sources,
            // images) are unaffected.
            let store_graph = Arc::new(
                StoreMap::load(&registry_dir_owned).context("loading store/ realisation graph")?,
            );
            let signer = NarInfoSigner::load(key_path_owned.as_deref())?;
            let signer = Arc::new(signer.is_configured().then_some(signer));
            Ok((
                inventory,
                roots,
                store_dir,
                root_hashes,
                store_graph,
                signer,
            ))
        })
        .await
        .context("static cache preparation task panicked")??;

    tokio::fs::create_dir_all(output_dir)
        .await
        .with_context(|| format!("creating {}", output_dir.display()))?;
    tokio::fs::create_dir_all(output_dir.join("nar"))
        .await
        .with_context(|| format!("creating {}", output_dir.join("nar").display()))?;
    tokio::fs::write(
        output_dir.join("nix-cache-info"),
        nix_cache_info(&store_dir, priority),
    )
    .await
    .with_context(|| format!("writing {}", output_dir.join("nix-cache-info").display()))?;

    let workers = resolve_jobs(jobs);
    let output_dir = Arc::new(output_dir.to_path_buf());
    // `--no-skip` forces full regeneration by ignoring remote membership.
    let membership = if no_skip { None } else { membership };

    // Root-level early-out: a root narinfo present on every destination implies
    // its whole closure was published by a prior release (the upload always
    // writes member narinfos before the root, so a visible root is complete),
    // so the entire subtree is skipped without any store access.
    let (roots_to_expand, skipped_roots) =
        partition_remote_absent(roots, |root| store_hash(root), membership, workers).await?;
    let mut remote_skipped = skipped_roots.len();
    for root in &skipped_roots {
        printer.info(&format!("Skipping remotely-present cache root {root}"));
    }

    let paths = tokio::task::spawn_blocking(move || collect_store_path_closures(&roots_to_expand))
        .await
        .context("store closure discovery task panicked")??;

    // Phase A: gather metadata (validity + path-info + blessing) for every
    // path concurrently. Fails fast before any compression happens.
    let infos = gather_all_path_info(&paths, &store_graph, workers).await?;

    // Per-member skip: drop paths whose narinfo is already on every
    // destination before any dump or compression. Shared dependencies a prior
    // release pushed cost one concurrent HEAD each, not a re-compression.
    let (infos, skipped_members) =
        partition_remote_absent(infos, |info| store_hash(&info.path), membership, workers).await?;
    remote_skipped += skipped_members.len();
    for info in &skipped_members {
        printer.info(&format!(
            "Skipping remotely-present cache member {}",
            info.path
        ));
    }

    // Classify each remaining path as already-cached (skip) or pending
    // compression, and total the pending uncompressed bytes for the budget.
    let classify_output_dir = Arc::clone(&output_dir);
    let uncompressed = inventory.uncompressed;
    let (mut entries, pending_bytes) = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut entries = Vec::with_capacity(infos.len());
        let mut pending_bytes = 0u64;
        for info in infos {
            let compression = if uncompressed.contains(&info.path) {
                NarCompression::None
            } else {
                NarCompression::Zstd
            };
            let reusable = (!no_skip)
                .then(|| reusable_nar(classify_output_dir.as_path(), &info, compression))
                .transpose()?
                .flatten();
            if reusable.is_none() {
                pending_bytes += info.nar_size;
            }
            entries.push(CacheEntry {
                info,
                reusable,
                compression,
            });
        }
        Ok((entries, pending_bytes))
    })
    .await
    .context("cache entry classification task panicked")??;

    // The fair share is one core's slice of the pending work. A NAR larger
    // than its fair share is "dominant": it gets enough zstd threads
    // (zstdmt) to bring it back to ~fair share, while smaller jobs fill the
    // remaining cores. Total in-flight threads never exceed `workers`, so
    // there is no oversubscription and peak RAM is bounded by the budget.
    let fair_share = if pending_bytes > 0 {
        (pending_bytes / workers as u64).max(1)
    } else {
        1
    };

    // Largest first (LPT): big NARs start while permits are free, so their
    // long pole overlaps all the small work instead of stranding at the tail.
    entries.sort_by_key(|a| std::cmp::Reverse(a.info.nar_size));

    // Phase B: compress (or reuse) each NAR and write its narinfo, bounded by
    // a `workers`-permit budget. A dominant NAR acquires several permits and
    // runs zstdmt across that many threads. Each entry is logged as it is
    // dispatched (once a permit is free), so progress streams live rather
    // than arriving in a burst after the slowest NAR finishes.
    let total = entries.len();
    let path_count = total + remote_skipped;
    let sem = Arc::new(Semaphore::new(workers));
    let process_sem = Arc::new(Semaphore::new(workers.min(MAX_STORE_PROCESS_WORKERS)));
    let mut handles = Vec::with_capacity(total);
    for (index, entry) in entries.into_iter().enumerate() {
        let process_permit = Arc::clone(&process_sem)
            .acquire_owned()
            .await
            .context("acquiring store process permit")?;
        let reused = entry.reusable.is_some();
        let threads = if reused {
            1
        } else {
            (entry.info.nar_size.div_ceil(fair_share)).clamp(1, workers as u64) as u32
        };
        let permit = Arc::clone(&sem)
            .acquire_many_owned(threads)
            .await
            .context("acquiring compression permits")?;
        let position = index + 1;
        if reused {
            printer.info(&format!(
                "[{position}/{total}] Reusing cached NAR for {}",
                entry.info.path
            ));
        } else {
            printer.info(&format!(
                "[{position}/{total}] Generating static cache entry for {}",
                entry.info.path
            ));
        }
        let output_dir = Arc::clone(&output_dir);
        let store_dir = store_dir.clone();
        let signer = Arc::clone(&signer);
        handles.push(tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _process_permit = process_permit;
            write_cache_entry(
                &entry,
                output_dir.as_path(),
                &store_dir,
                (*signer).as_ref(),
                threads,
            )
            .map(|()| reused)
        }));
    }

    let mut narinfos = 0usize;
    let mut nars = 0usize;
    let mut local_reused = 0usize;
    for handle in handles {
        let skipped = handle.await.context("static cache entry task panicked")??;
        narinfos += 1;
        if skipped {
            local_reused += 1;
        } else {
            nars += 1;
        }
    }

    Ok(StaticCacheReport {
        paths: path_count,
        narinfos,
        nars,
        local_reused,
        remote_skipped,
        root_hashes,
        output_dir: (*output_dir).clone(),
    })
}

/// Partition `items` into those whose narinfo is absent from the remote
/// (returned first, for generation) and those already present everywhere.
///
/// Membership for each item is probed concurrently, up to `workers` in
/// flight. When `membership` is `None` — no destinations, or `--no-skip` —
/// every item is treated as absent and returned unchanged.
async fn partition_remote_absent<T, F>(
    items: Vec<T>,
    hash_of: F,
    membership: Option<&HeadMembership>,
    workers: usize,
) -> Result<(Vec<T>, Vec<T>)>
where
    F: Fn(&T) -> &str,
{
    let Some(membership) = membership else {
        return Ok((items, Vec::new()));
    };
    let present =
        futures_util::stream::iter(items.iter().map(|item| membership.narinfo(hash_of(item))))
            .buffered(workers.max(1))
            .try_collect::<Vec<bool>>()
            .await?;
    let mut absent = Vec::new();
    let mut found = Vec::new();
    for (item, is_present) in items.into_iter().zip(present) {
        if is_present {
            found.push(item);
        } else {
            absent.push(item);
        }
    }
    Ok((absent, found))
}

/// Resolve the compression worker count: an explicit `--jobs` value wins,
/// then the `AOS_CACHE_JOBS` environment variable, then the machine's
/// available parallelism. Always at least 1.
pub(super) fn resolve_jobs(explicit: Option<usize>) -> usize {
    if let Some(n) = explicit {
        return n.max(1);
    }
    if let Ok(value) = std::env::var("AOS_CACHE_JOBS")
        && let Ok(n) = value.trim().parse::<usize>()
        && n >= 1
    {
        return n;
    }
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

/// Concurrently gather [`CachePathInfo`] for every path, bounded by
/// `workers` and the store-process limit. Each task validates the path, queries
/// `nix path-info`, and enforces the store/ blessing gate. The first failure aborts.
pub(super) async fn gather_all_path_info(
    paths: &[String],
    store_graph: &Arc<StoreMap>,
    workers: usize,
) -> Result<Vec<CachePathInfo>> {
    let sem = Arc::new(Semaphore::new(workers.min(MAX_STORE_PROCESS_WORKERS)));
    let mut handles = Vec::with_capacity(paths.len());
    for path in paths {
        let permit = Arc::clone(&sem)
            .acquire_owned()
            .await
            .context("acquiring path-info permit")?;
        let path = path.clone();
        let store_graph = Arc::clone(store_graph);
        handles.push(tokio::task::spawn_blocking(move || {
            let _permit = permit;
            gather_path_info(&path, &store_graph)
        }));
    }

    let mut infos = Vec::with_capacity(paths.len());
    for handle in handles {
        infos.push(handle.await.context("path-info task panicked")??);
    }
    Ok(infos)
}

/// Validate one path, query its metadata, and enforce the blessing gate.
pub(super) fn gather_path_info(path: &str, store_graph: &StoreMap) -> Result<CachePathInfo> {
    check_store_path_valid(path)?;
    let info = query_path_info(path)?;

    // If the graph blesses this path, the local bytes must match a blessed
    // NAR before we publish them.
    let blessed = store_graph.blessed_nars(store_hash(&info.path));
    if !blessed.is_empty()
        && !blessed
            .iter()
            .any(|nar| nar.matches(&info.nar_hash, info.nar_size))
    {
        bail!(
            "refusing to publish {}: local NAR ({} / {} bytes) is not blessed in store/ \
             - `apr store bless` it or rebuild to a blessed realisation",
            info.path,
            info.nar_hash,
            info.nar_size,
        );
    }
    Ok(info)
}

/// Returns a verified staged NAR identity when the local pair is complete.
pub(super) fn reusable_nar(
    output_dir: &Path,
    info: &CachePathInfo,
    compression: NarCompression,
) -> Result<Option<ReusableNar>> {
    let narinfo_path = output_dir.join(format!("{}.narinfo", store_hash(&info.path)));
    let Ok(text) = std::fs::read_to_string(&narinfo_path) else {
        return Ok(None);
    };
    let Ok(existing) = aos_nar::info::parse(&text) else {
        return Ok(None);
    };
    if existing.nar_hash != info.nar_hash {
        return Ok(None);
    }
    if existing.compression != compression.name() {
        return Ok(None);
    }
    let Some(file_hash) = existing.file_hash.as_deref() else {
        return Ok(None);
    };
    let Some(file_size) = existing.file_size else {
        return Ok(None);
    };
    let Ok(expected_url) = nar_url(&info.path, file_hash, compression) else {
        return Ok(None);
    };
    if existing.url != expected_url {
        return Ok(None);
    }
    let Some(name) = expected_url.strip_prefix("nar/") else {
        return Ok(None);
    };
    let nar_path = output_dir.join("nar").join(name);
    if name.contains('/') || !nar_path.is_file() {
        return Ok(None);
    }

    let (actual_hash, actual_size) = file_digest(&nar_path)?;
    let Ok(declared_hash) = canonical_sha256_hex(file_hash) else {
        return Ok(None);
    };
    if actual_size != file_size || canonical_sha256_hex(&actual_hash)? != declared_hash {
        return Ok(None);
    }
    if !nar_payload_matches(&nar_path, &info.nar_hash, info.nar_size, compression).unwrap_or(false)
    {
        return Ok(None);
    }
    Ok(Some(ReusableNar {
        name: name.to_string(),
        file_hash: actual_hash,
        file_size: actual_size,
    }))
}

/// Write one cache entry: produce (or reuse) the compressed NAR, then render
/// and write its narinfo. `threads` is the zstd thread count for a fresh
/// compression (ignored when the NAR is reused).
pub(super) fn write_cache_entry(
    entry: &CacheEntry,
    output_dir: &Path,
    store_dir: &str,
    signer: Option<&NarInfoSigner>,
    threads: u32,
) -> Result<()> {
    let info = &entry.info;
    let previous_nar_path = staged_nar_path(output_dir, info);
    let (file_hash, file_size, nar_path) = if let Some(reusable) = &entry.reusable {
        let nar_path = output_dir.join("nar").join(&reusable.name);
        let (file_hash, file_size) =
            reuse_file_digest(output_dir, info, &nar_path, reusable, entry.compression)?;
        (file_hash, file_size, nar_path)
    } else {
        let pending_path = output_dir.join("nar").join(format!(
            ".{}.{}.pending",
            store_hash(&info.path),
            entry.compression.extension()
        ));
        let (file_hash, file_size) = match entry.compression {
            NarCompression::None => dump_nar_to_file(&info.path, &pending_path)?,
            NarCompression::Zstd => {
                compress_nar_to_file(&info.path, &pending_path, NAR_ZSTD_LEVEL, threads)?
            }
            NarCompression::Xz => bail!("static cache generation does not select xz"),
        };
        let url = nar_url(&info.path, &file_hash, entry.compression)?;
        let nar_name = url
            .strip_prefix("nar/")
            .context("generated NAR URL does not use the nar/ prefix")?;
        let nar_path = output_dir.join("nar").join(nar_name);
        std::fs::rename(&pending_path, &nar_path).with_context(|| {
            format!(
                "renaming {} -> {}",
                pending_path.display(),
                nar_path.display()
            )
        })?;
        (file_hash, file_size, nar_path)
    };

    let body = render_static_narinfo(
        &StaticNarInfoInput {
            store_path: &info.path,
            nar_hash: &info.nar_hash,
            nar_size: info.nar_size,
            references: &info.references,
            deriver: info.deriver.as_deref(),
            signatures: &[],
            file_hash: &file_hash,
            file_size,
            compression: entry.compression,
        },
        store_dir,
        signer,
    )?;
    let hash = store_hash(&info.path);
    let narinfo_path = output_dir.join(format!("{hash}.narinfo"));
    std::fs::write(&narinfo_path, body)
        .with_context(|| format!("writing {}", narinfo_path.display()))?;
    touch_path(&nar_path)?;
    touch_path(&narinfo_path)?;
    if let Some(previous_nar_path) = previous_nar_path
        && previous_nar_path != nar_path
    {
        std::fs::remove_file(&previous_nar_path).with_context(|| {
            format!(
                "removing superseded staged NAR {}",
                previous_nar_path.display()
            )
        })?;
    }
    Ok(())
}

/// Resolves the currently staged NAR for one narinfo without accepting escapes.
pub(super) fn staged_nar_path(output_dir: &Path, info: &CachePathInfo) -> Option<PathBuf> {
    let narinfo_path = output_dir.join(format!("{}.narinfo", store_hash(&info.path)));
    let text = std::fs::read_to_string(narinfo_path).ok()?;
    let existing = aos_nar::info::parse(&text).ok()?;
    let compression = match existing.compression.as_str() {
        "none" => NarCompression::None,
        "zstd" => NarCompression::Zstd,
        _ => return None,
    };
    let file_hash = existing.file_hash.as_deref()?;
    let expected_url = nar_url(&info.path, file_hash, compression).ok()?;
    if existing.url != expected_url {
        return None;
    }
    let name = expected_url.strip_prefix("nar/")?;
    if name.is_empty() || name.contains('/') {
        return None;
    }
    let path = output_dir.join("nar").join(name);
    std::fs::symlink_metadata(&path)
        .ok()?
        .file_type()
        .is_file()
        .then_some(path)
}

/// Verify and recover a reused NAR's `(file_hash, file_size)` without recompressing.
pub(super) fn reuse_file_digest(
    output_dir: &Path,
    info: &CachePathInfo,
    nar_path: &Path,
    reusable: &ReusableNar,
    compression: NarCompression,
) -> Result<(String, u64)> {
    let hash = store_hash(&info.path);
    let narinfo_path = output_dir.join(format!("{hash}.narinfo"));
    let text = std::fs::read_to_string(&narinfo_path)
        .with_context(|| format!("reading reused narinfo {}", narinfo_path.display()))?;
    let existing = aos_nar::info::parse(&text)
        .with_context(|| format!("parsing reused narinfo {}", narinfo_path.display()))?;
    if existing.nar_hash != info.nar_hash || existing.compression != compression.name() {
        bail!("reused NAR metadata changed while generating {}", info.path);
    }
    let declared_hash = existing
        .file_hash
        .context("reused narinfo has no FileHash")?;
    let declared_size = existing
        .file_size
        .context("reused narinfo has no FileSize")?;
    let expected_url = nar_url(&info.path, &declared_hash, compression)?;
    if existing.url != expected_url
        || expected_url.strip_prefix("nar/") != Some(reusable.name.as_str())
        || existing.file_size != Some(reusable.file_size)
        || canonical_sha256_hex(&declared_hash)? != canonical_sha256_hex(&reusable.file_hash)?
    {
        bail!("reused narinfo URL changed while generating {}", info.path);
    }

    let (actual_hash, actual_size) = file_digest(nar_path)?;
    if actual_size != declared_size
        || actual_size != reusable.file_size
        || canonical_sha256_hex(&actual_hash)? != canonical_sha256_hex(&reusable.file_hash)?
    {
        bail!("reused NAR bytes changed while generating {}", info.path);
    }
    Ok((actual_hash, actual_size))
}

/// Verifies that zstd bytes decode to the declared uncompressed NAR identity.
pub(super) fn nar_payload_matches(
    nar_path: &Path,
    expected_hash: &str,
    expected_size: u64,
    compression: NarCompression,
) -> Result<bool> {
    let file = File::open(nar_path).with_context(|| format!("reading {}", nar_path.display()))?;
    let reader: Box<dyn Read> = match compression {
        NarCompression::None => Box::new(file),
        NarCompression::Zstd => Box::new(
            zstd::stream::read::Decoder::new(file)
                .with_context(|| format!("decoding {} as zstd", nar_path.display()))?,
        ),
        NarCompression::Xz => bail!("static cache verification does not accept xz"),
    };
    let mut bounded = reader.take(expected_size.saturating_add(1));
    let mut hasher = aos_core::io::Sha256Writer::sink();
    io::copy(&mut bounded, &mut hasher)
        .with_context(|| format!("verifying NAR payload {}", nar_path.display()))?;
    let (_, actual_digest, actual_size) = hasher.finalize();
    let actual_hash = actual_digest.to_string();
    Ok(actual_size == expected_size
        && canonical_sha256_hex(&actual_hash)? == canonical_sha256_hex(expected_hash)?)
}

/// Streams a potentially multi-gigabyte NAR through a bounded-memory hasher.
pub(super) fn file_digest(nar_path: &Path) -> Result<(String, u64)> {
    let mut file =
        File::open(nar_path).with_context(|| format!("reading {}", nar_path.display()))?;
    let mut hasher = aos_core::io::Sha256Writer::sink();
    io::copy(&mut file, &mut hasher).with_context(|| format!("hashing {}", nar_path.display()))?;
    let (_, digest, size) = hasher.finalize();
    Ok((digest.to_string(), size))
}

/// Stream `nix-store --dump <path>` through a zstd encoder straight to
/// `dest`, returning the compressed file's `(file_hash, file_size)`.
///
/// The uncompressed NAR is never fully buffered: it streams from the dump
/// subprocess through the encoder into the output file while the compressed
/// bytes are hashed on the fly. `threads > 1` enables zstd multithreading
/// (zstdmt) for the single stream. The output is written to a temp file and
/// atomically renamed into place so a crash never leaves a half-written NAR.
pub(super) fn compress_nar_to_file(
    store_path: &str,
    dest: &Path,
    level: i32,
    threads: u32,
) -> Result<(String, u64)> {
    let mut staged = aos_fs::StagedFile::new(dest, aos_fs::AtomicWriteOptions::new().mode(0o644))
        .with_context(|| format!("creating temporary file for {}", dest.display()))?;
    let digest = compress_nar_to_writer(store_path, staged.as_file_mut(), level, threads)?;
    staged
        .persist(aos_fs::OverwritePolicy::Replace, aos_fs::Durability::None)
        .with_context(|| format!("publishing {}", dest.display()))?;
    Ok(digest)
}

pub(super) fn compress_nar_to_writer<W: Write>(
    store_path: &str,
    output: W,
    level: i32,
    threads: u32,
) -> Result<(String, u64)> {
    let mut dump = aos_nix::NarDumpPipeline::new(store_path).spawn_stdout()?;
    let mut encoder = zstd::stream::write::Encoder::new(
        aos_core::io::Sha256Writer::new(BufWriter::new(output)),
        level,
    )
    .context("initializing zstd encoder")?;
    if threads > 1 {
        encoder
            .multithread(threads)
            .context("enabling zstd multithreading")?;
    }

    let copy_result = io::copy(&mut dump, &mut encoder).context("compressing NAR stream");
    let digest = copy_result.and_then(|_| {
        let mut writer = encoder.finish().context("finalizing zstd stream")?;
        writer.flush().context("flushing compressed NAR")?;
        let (_, digest, size) = writer.finalize();
        Ok((digest.to_string(), size))
    });

    // A failed destination write leaves unread bytes in the pipe. Drop `dump`
    // before returning so its process group is killed and reaped without
    // blocking or masking the original write error.
    let digest = match digest {
        Ok(digest) => digest,
        Err(err) => {
            drop(dump);
            return Err(err);
        }
    };

    dump.finish()?;
    Ok(digest)
}

/// Streams an uncompressed NAR into the cache while hashing the exact bytes.
pub(super) fn dump_nar_to_file(store_path: &str, dest: &Path) -> Result<(String, u64)> {
    let mut staged = aos_fs::StagedFile::new(dest, aos_fs::AtomicWriteOptions::new().mode(0o644))
        .with_context(|| format!("creating temporary file for {}", dest.display()))?;
    let digest = dump_nar_to_writer(store_path, staged.as_file_mut())?;
    staged
        .persist(aos_fs::OverwritePolicy::Replace, aos_fs::Durability::None)
        .with_context(|| format!("publishing {}", dest.display()))?;
    Ok(digest)
}

pub(super) fn dump_nar_to_writer<W: Write>(store_path: &str, output: W) -> Result<(String, u64)> {
    let mut dump = aos_nix::NarDumpPipeline::new(store_path).spawn_stdout()?;
    let mut writer = aos_core::io::Sha256Writer::new(BufWriter::new(output));
    let copy_result = io::copy(&mut dump, &mut writer).context("copying plain NAR stream");
    let digest = copy_result.and_then(|_| {
        writer.flush().context("flushing plain NAR")?;
        let (_, digest, size) = writer.finalize();
        Ok((digest.to_string(), size))
    });

    // Plain NARs have the same producer pipe as compressed NARs; drop `dump`
    // to terminate and reap the producer before returning the write error.
    let digest = match digest {
        Ok(digest) => digest,
        Err(err) => {
            drop(dump);
            return Err(err);
        }
    };

    dump.finish()?;
    Ok(digest)
}
