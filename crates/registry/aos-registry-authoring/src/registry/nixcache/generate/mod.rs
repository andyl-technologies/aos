//! Static Nix binary-cache orchestration, scheduling, and remote membership filtering.

mod seed;
mod worker;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::Printer;
use aos_nar::cache::{NarCompression, NarInfoSigner, nix_cache_info};
use aos_nar::info::store_hash;
use futures_util::stream::{StreamExt, TryStreamExt};
use tokio::sync::Semaphore;

use crate::registry::membership::HeadMembership;
use crate::registry::store::StoreMap;

use super::closure_discovery::{
    collect_static_cache_root_inventory, collect_store_path_closures, common_store_dir,
};
use super::{CacheEntry, CachePathInfo, MAX_STORE_PROCESS_WORKERS, StaticCacheReport};

pub(super) use seed::*;
pub(super) use worker::*;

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
    /// Optional predecessor static cache or finalized release bundle directory
    /// whose verified NAR payloads may be linked or copied instead of recompressed.
    pub seed_cache: Option<&'a Path>,
}

/// Prepared inventory, blessing graph, and signing key for one cache run.
struct PreparedCacheContext {
    uncompressed: BTreeSet<String>,
    roots: Vec<String>,
    store_dir: String,
    root_hashes: Vec<String>,
    store_graph: Arc<StoreMap>,
    signer: Arc<Option<NarInfoSigner>>,
}

/// Counts of cache artifacts produced or reused across worker tasks.
struct EmissionTotals {
    narinfos: usize,
    nars: usize,
    local_reused: usize,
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
    let context = prepare_cache_context(registry_dir, additional_roots, options.key_path).await?;
    initialize_cache_layout(output_dir, &context.store_dir, options.priority).await?;

    let workers = resolve_jobs(options.jobs);
    let output_dir = Arc::new(output_dir.to_path_buf());
    // `--no-skip` forces full regeneration by ignoring remote membership.
    let membership = if options.no_skip {
        None
    } else {
        options.membership
    };

    // Root-level early-out: a root narinfo present on every destination implies
    // its whole closure was published by a prior release (the upload always
    // writes member narinfos before the root, so a visible root is complete),
    // so the entire subtree is skipped without any store access.
    let (roots_to_expand, skipped_roots) =
        partition_remote_absent(context.roots, |root| store_hash(root), membership, workers)
            .await?;
    let mut remote_skipped = skipped_roots.len();
    for root in &skipped_roots {
        printer.info(&format!("Skipping remotely-present cache root {root}"));
    }

    let paths = tokio::task::spawn_blocking(move || collect_store_path_closures(&roots_to_expand))
        .await
        .context("store closure discovery task panicked")??;

    // Phase A: gather metadata (validity + path-info + blessing) for every
    // path concurrently. Fails fast before any compression happens.
    let infos = gather_all_path_info(&paths, &context.store_graph, workers).await?;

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

    let seed_cache = match options.seed_cache {
        Some(seed_dir) => {
            let seed_dir = seed_dir.to_path_buf();
            let opened = tokio::task::spawn_blocking(move || SeedCache::open(&seed_dir))
                .await
                .context("predecessor cache index task panicked")??;
            Some(Arc::new(opened))
        }
        None => None,
    };

    let (entries, pending_bytes) = classify_cache_entries(
        infos,
        Arc::clone(&output_dir),
        context.uncompressed,
        options.no_skip,
        seed_cache.clone(),
    )
    .await?;

    let path_count = entries.len() + remote_skipped;
    let totals = dispatch_cache_entries(
        entries,
        pending_bytes,
        workers,
        &output_dir,
        &context.store_dir,
        &context.signer,
        seed_cache.as_ref(),
        printer,
    )
    .await?;

    Ok(StaticCacheReport {
        paths: path_count,
        narinfos: totals.narinfos,
        nars: totals.nars,
        local_reused: totals.local_reused,
        remote_skipped,
        root_hashes: context.root_hashes,
        output_dir: (*output_dir).clone(),
    })
}

async fn prepare_cache_context(
    registry_dir: &Path,
    additional_roots: &[String],
    key_path: Option<&Path>,
) -> Result<PreparedCacheContext> {
    let registry_dir_owned = registry_dir.to_path_buf();
    let additional_roots_owned = additional_roots.to_vec();
    let key_path_owned = key_path.map(Path::to_path_buf);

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
        Ok(PreparedCacheContext {
            uncompressed: inventory.uncompressed,
            roots,
            store_dir,
            root_hashes,
            store_graph,
            signer,
        })
    })
    .await
    .context("static cache preparation task panicked")?
}

async fn initialize_cache_layout(output_dir: &Path, store_dir: &str, priority: u32) -> Result<()> {
    let output_dir_owned = output_dir.to_path_buf();
    let cache_info = nix_cache_info(store_dir, priority);

    tokio::task::spawn_blocking(move || -> Result<()> {
        std::fs::create_dir_all(&output_dir_owned)
            .with_context(|| format!("creating {}", output_dir_owned.display()))?;
        let nar_dir = output_dir_owned.join("nar");
        std::fs::create_dir_all(&nar_dir)
            .with_context(|| format!("creating {}", nar_dir.display()))?;
        let cache_info_path = output_dir_owned.join("nix-cache-info");
        aos_fs::write_atomic(
            &cache_info_path,
            cache_info.as_bytes(),
            aos_fs::AtomicWriteOptions::new()
                .mode(0o644)
                .durability(aos_fs::Durability::None),
        )
        .with_context(|| format!("writing {}", cache_info_path.display()))
    })
    .await
    .context("static cache layout initialization task panicked")?
}

/// Classifies each remaining path as already-cached (reuse) or pending
/// compression, returning entries sorted largest-first (LPT) alongside total
/// pending uncompressed bytes.
async fn classify_cache_entries(
    infos: Vec<CachePathInfo>,
    output_dir: Arc<PathBuf>,
    uncompressed: BTreeSet<String>,
    no_skip: bool,
    seed_cache: Option<Arc<SeedCache>>,
) -> Result<(Vec<CacheEntry>, u64)> {
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut entries = Vec::with_capacity(infos.len());
        let mut pending_bytes = 0u64;
        for info in infos {
            let compression = if uncompressed.contains(&info.path) {
                NarCompression::None
            } else {
                NarCompression::Zstd
            };
            let reusable = (!no_skip)
                .then(|| reusable_nar(output_dir.as_path(), &info, compression))
                .transpose()?
                .flatten();
            let seed_candidate = reusable.is_none()
                && seed_cache
                    .as_deref()
                    .is_some_and(|seed| seed.has_candidate(&info));
            if reusable.is_none() && !seed_candidate {
                pending_bytes += info.nar_size;
            }
            entries.push(CacheEntry {
                info,
                reusable,
                compression,
            });
        }
        // Largest first (LPT): big NARs start while permits are free, so their
        // long pole overlaps all the small work instead of stranding at the tail.
        entries.sort_by_key(|a| std::cmp::Reverse(a.info.nar_size));
        Ok((entries, pending_bytes))
    })
    .await
    .context("cache entry classification task panicked")?
}

/// Dispatches NAR compression or local reuse across the bounded worker pool.
#[allow(clippy::too_many_arguments)]
async fn dispatch_cache_entries(
    entries: Vec<CacheEntry>,
    pending_bytes: u64,
    workers: usize,
    output_dir: &Arc<PathBuf>,
    store_dir: &str,
    signer: &Arc<Option<NarInfoSigner>>,
    seed_cache: Option<&Arc<SeedCache>>,
    printer: &Printer,
) -> Result<EmissionTotals> {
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

    // Phase B: compress (or reuse) each NAR and write its narinfo, bounded by
    // a `workers`-permit budget. A dominant NAR acquires several permits and
    // runs zstdmt across that many threads. Each entry is logged as it is
    // dispatched (once a permit is free), so progress streams live rather
    // than arriving in a burst after the slowest NAR finishes.
    let total = entries.len();
    let sem = Arc::new(Semaphore::new(workers));
    let process_sem = Arc::new(Semaphore::new(workers.min(MAX_STORE_PROCESS_WORKERS)));
    let mut handles = Vec::with_capacity(total);

    for (index, entry) in entries.into_iter().enumerate() {
        let process_permit = Arc::clone(&process_sem)
            .acquire_owned()
            .await
            .context("acquiring store process permit")?;
        let local_reused = entry.reusable.is_some();
        let seed_candidate =
            !local_reused && seed_cache.is_some_and(|seed| seed.has_candidate(&entry.info));
        let threads = if local_reused || seed_candidate {
            1
        } else {
            (entry.info.nar_size.div_ceil(fair_share)).clamp(1, workers as u64) as u32
        };
        let permit = Arc::clone(&sem)
            .acquire_many_owned(threads)
            .await
            .context("acquiring compression permits")?;
        let position = index + 1;
        if local_reused {
            printer.info(&format!(
                "[{position}/{total}] Reusing cached NAR for {}",
                entry.info.path
            ));
        } else if seed_candidate {
            printer.info(&format!(
                "[{position}/{total}] Verifying predecessor NAR for {}",
                entry.info.path
            ));
        } else {
            printer.info(&format!(
                "[{position}/{total}] Generating static cache entry for {}",
                entry.info.path
            ));
        }
        let output_dir = Arc::clone(output_dir);
        let store_dir = store_dir.to_string();
        let signer = Arc::clone(signer);
        let seed_cache = seed_cache.map(Arc::clone);
        handles.push(tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _process_permit = process_permit;
            write_cache_entry(
                &entry,
                output_dir.as_path(),
                &store_dir,
                (*signer).as_ref(),
                seed_cache.as_deref(),
                threads,
            )
        }));
    }

    let mut totals = EmissionTotals {
        narinfos: 0,
        nars: 0,
        local_reused: 0,
    };
    for handle in handles {
        let skipped = handle.await.context("static cache entry task panicked")??;
        totals.narinfos += 1;
        if skipped {
            totals.local_reused += 1;
        } else {
            totals.nars += 1;
        }
    }

    Ok(totals)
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
