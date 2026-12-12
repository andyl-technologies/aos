//! Static binary-cache staging garbage collection and reference tracking.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use aos_nar::cache::{NarCompression, nar_url};

use super::{MAX_NARINFO_BYTES, StaticCacheGcReport};

/// List every top-level `*.narinfo` file under `dir` as `(stem, path)`.
pub(super) fn list_narinfo_files(dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("narinfo") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        files.push((stem.to_string(), path));
    }
    Ok(files)
}

/// Resolves the canonical NAR payload named by every staged narinfo.
///
/// The staging directory is a regenerable cache and can retain superseded
/// payloads. Uploading the whole `nar/` directory would republish those
/// unreferenced bytes and can violate the current content-addressed URL
/// contract. Each selected path is therefore derived from parsed narinfo,
/// canonicalized from its store path and file hash, and required to be a
/// direct regular child of `nar/`.
pub(super) fn referenced_nar_files(
    output_dir: &Path,
    narinfos: &[(String, PathBuf)],
) -> Result<Vec<(String, PathBuf)>> {
    let mut names = BTreeSet::new();

    for (_, narinfo_path) in narinfos {
        let text = aos_fs::read_regular_to_string(
            narinfo_path,
            aos_fs::RegularReadOptions::nofollow(MAX_NARINFO_BYTES),
        )
        .with_context(|| format!("reading {}", narinfo_path.display()))?;
        let info = aos_nar::info::parse(&text)
            .with_context(|| format!("parsing {}", narinfo_path.display()))?;
        let compression = match info.compression.as_str() {
            "none" => NarCompression::None,
            "zstd" => NarCompression::Zstd,
            other => bail!(
                "staged narinfo {} declares unsupported compression {other}",
                narinfo_path.display()
            ),
        };
        let file_hash = info.file_hash.as_deref().with_context(|| {
            format!("staged narinfo {} has no FileHash", narinfo_path.display())
        })?;
        let expected_url = nar_url(&info.store_path, file_hash, compression)?;
        if info.url != expected_url {
            bail!(
                "staged narinfo {} has non-canonical URL {}",
                narinfo_path.display(),
                info.url
            );
        }
        let name = expected_url
            .strip_prefix("nar/")
            .context("canonical NAR URL does not use the nar/ prefix")?;
        if name.is_empty() || name.contains('/') {
            bail!("canonical NAR URL is not a direct nar/ child: {expected_url}");
        }

        let path = output_dir.join("nar").join(name);
        let metadata = std::fs::symlink_metadata(&path)
            .with_context(|| format!("reading referenced NAR {}", path.display()))?;
        if !metadata.file_type().is_file() {
            bail!("referenced NAR is not a regular file: {}", path.display());
        }
        names.insert(name.to_string());
    }

    Ok(names
        .into_iter()
        .map(|name| {
            let path = output_dir.join("nar").join(&name);
            (name, path)
        })
        .collect())
}

/// Garbage-collect old staged static-cache narinfo/NAR pairs.
///
/// A pair is eligible when both the top-level `<hash>.narinfo` and the NAR
/// referenced by its `URL:` field are older than `max_age_days`. `dry_run`
/// reports candidates without removing files.
///
/// # Errors
///
/// Returns an error when the staging directory cannot be scanned, metadata
/// cannot be read, or an eligible file cannot be deleted.
pub fn gc_static_cache(
    output_dir: &Path,
    max_age_days: u64,
    dry_run: bool,
) -> Result<StaticCacheGcReport> {
    gc_static_cache_retaining_paths(output_dir, max_age_days, dry_run, &BTreeSet::new())
}

/// Collects aged cache pairs while preserving exact candidate inventory paths.
///
/// A protected narinfo or NAR preserves its whole pair. NAR bytes referenced by
/// another protected or recent narinfo remain available even when an older
/// narinfo is removed. Malformed metadata prevents NAR deletion because its
/// reachability cannot be established safely.
///
/// # Errors
///
/// Returns an error when the cache cannot be scanned or an eligible file cannot
/// be inspected or removed. Retention must be supplied under the stage lock.
pub fn gc_static_cache_retaining_paths(
    output_dir: &Path,
    max_age_days: u64,
    dry_run: bool,
    retained_paths: &BTreeSet<String>,
) -> Result<StaticCacheGcReport> {
    if !output_dir.exists() {
        return Ok(StaticCacheGcReport::default());
    }

    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(
            max_age_days.saturating_mul(24 * 60 * 60),
        ))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let mut report = StaticCacheGcReport::default();
    let cache_root = std::fs::canonicalize(output_dir)?;
    let mut candidates = Vec::new();
    let mut referenced_nars = BTreeMap::<PathBuf, usize>::new();
    let mut uncertain_references = false;

    for (hash, narinfo_path) in list_narinfo_files(output_dir)? {
        let text = match aos_fs::read_regular_to_string(
            &narinfo_path,
            aos_fs::RegularReadOptions::nofollow(MAX_NARINFO_BYTES),
        ) {
            Ok(text) => text,
            Err(
                aos_fs::FsError::NotRegularFile
                | aos_fs::FsError::ExceedsLimit { .. }
                | aos_fs::FsError::InvalidUtf8 { .. },
            ) => {
                uncertain_references = true;
                continue;
            }
            Err(aos_fs::FsError::Io { source, .. })
                if rustix::io::Errno::from_io_error(&source) == Some(rustix::io::Errno::LOOP) =>
            {
                uncertain_references = true;
                continue;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", narinfo_path.display()));
            }
        };
        let parsed = match aos_nar::info::parse(&text) {
            Ok(parsed) => parsed,
            Err(_) => {
                uncertain_references = true;
                continue;
            }
        };
        let relative_nar = Path::new(&parsed.url);
        if !parsed.url.starts_with("nar/")
            || parsed.url.contains('\\')
            || parsed
                .url
                .split('/')
                .any(|part| part.is_empty() || matches!(part, "." | ".."))
            || relative_nar.components().count() != 2
            || relative_nar
                .components()
                .any(|component| !matches!(component, std::path::Component::Normal(_)))
        {
            uncertain_references = true;
            continue;
        }
        let nar_path = output_dir.join(relative_nar);
        if !nar_path.exists() {
            continue;
        }
        if !std::fs::symlink_metadata(&nar_path)?.is_file()
            || !std::fs::symlink_metadata(output_dir.join("nar"))?.is_dir()
            || !std::fs::canonicalize(&nar_path)?.starts_with(&cache_root)
        {
            uncertain_references = true;
            continue;
        }
        *referenced_nars.entry(nar_path.clone()).or_default() += 1;

        if retained_paths.contains(&format!("{hash}.narinfo"))
            || retained_paths.contains(&parsed.url)
        {
            continue;
        }
        if !older_than(&narinfo_path, cutoff)? || !older_than(&nar_path, cutoff)? {
            continue;
        }

        report.candidates += 1;
        report.hashes.push(hash.clone());
        let narinfo_bytes = std::fs::metadata(&narinfo_path)
            .with_context(|| format!("stat {}", narinfo_path.display()))?
            .len();
        let nar_bytes = std::fs::metadata(&nar_path)
            .with_context(|| format!("stat {}", nar_path.display()))?
            .len();
        candidates.push((narinfo_path, nar_path, narinfo_bytes, nar_bytes));
    }

    if dry_run {
        return Ok(report);
    }

    let mut removable_nars = BTreeMap::new();
    for (narinfo_path, nar_path, narinfo_bytes, nar_bytes) in candidates {
        std::fs::remove_file(&narinfo_path)
            .with_context(|| format!("removing {}", narinfo_path.display()))?;
        report.deleted_files += 1;
        report.deleted_bytes += narinfo_bytes;
        if let Some(references) = referenced_nars.get_mut(&nar_path) {
            *references -= 1;
            if *references == 0 && !uncertain_references {
                removable_nars.insert(nar_path, nar_bytes);
            }
        }
    }

    for (nar_path, nar_bytes) in removable_nars {
        std::fs::remove_file(&nar_path)
            .with_context(|| format!("removing {}", nar_path.display()))?;
        report.deleted_files += 1;
        report.deleted_bytes += nar_bytes;
    }

    Ok(report)
}

pub(super) fn older_than(path: &Path, cutoff: SystemTime) -> Result<bool> {
    let modified = std::fs::metadata(path)
        .with_context(|| format!("stat {}", path.display()))?
        .modified()
        .with_context(|| format!("reading mtime for {}", path.display()))?;
    Ok(modified < cutoff)
}

pub(super) fn touch_path(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let now = rustix::fs::Timespec {
            tv_sec: 0,
            tv_nsec: rustix::fs::UTIME_NOW,
        };
        let timestamps = rustix::fs::Timestamps {
            last_access: now,
            last_modification: now,
        };
        rustix::fs::utimensat(
            rustix::fs::CWD,
            path,
            &timestamps,
            rustix::fs::AtFlags::empty(),
        )
        .map_err(std::io::Error::from)
        .with_context(|| format!("touching {}", path.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
        Ok(())
    }
}
