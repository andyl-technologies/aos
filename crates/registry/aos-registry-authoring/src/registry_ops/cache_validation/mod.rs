//! HTTP cache reachability validation and removal of missing catalog entries.
//!
//! This module coordinates `apr validate`:
//! - [`collect`] harvests published `(store_path, nar_hash)` entries from the
//!   package catalog and `store/` graph.
//! - [`probe`] queries each configured cache mirror for `.narinfo` metadata
//!   and verifies NAR reachability via HTTP `HEAD`.
//! - [`prune`] removes missing entries from package TOMLs when `--fix` is set.

mod collect;
mod probe;
mod prune;

use crate::registry_ops::config::registry_dir;
use anyhow::{Result, bail};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::mirrors::resolve_mirrors;
use aos_registry_format::consumer::validate_package_name;
use std::collections::HashSet;

use collect::collect_cache_validation_entries;
use probe::validate_cache_entry;
use prune::remove_missing_cache_entries;

/// `apr validate` — checks that published artifacts are downloadable from
/// the registry's caches.
///
/// For every published store path and image artifact (optionally filtered
/// by `--package` and `--platform`), fetches the `.narinfo` from each
/// cache listed in `registry.toml`, cross-checks its store path and NAR
/// hash against the registry metadata, and probes the referenced NAR with
/// an HTTP `HEAD`. An entry counts as found when any cache passes all
/// checks. Requests run with up to `--jobs` in parallel. With `--fix`,
/// entries missing from every cache are pruned from the registry metadata
/// on disk (the prune is not committed).
///
/// # Errors
///
/// Fails when a `--package` filter is not a safe package name, when
/// `--jobs` is zero, when entries are missing and `--fix` was not given
/// (or pruned nothing), or when reading registry metadata or running the
/// validation tasks fails.
pub async fn validate(
    config: &ApmConfig,
    package: Option<&str>,
    platform: Option<&str>,
    fix: bool,
    jobs: u32,
    registry: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let dir = registry_dir(config, registry)?;
    let mirrors = resolve_mirrors(&dir);
    if let Some(package) = package {
        validate_package_name(package)?;
    }
    if jobs == 0 {
        bail!("--jobs must be greater than zero");
    }

    if mirrors.is_empty() {
        if printer.mode() == OutputMode::Json {
            printer.json(&serde_json::json!({
                "status": "no_caches",
                "package": package,
                "platform": platform,
                "fix": fix,
                "jobs": jobs,
                "caches": 0,
                "checked": 0,
                "found": 0,
                "missing": 0,
                "missing_entries": [],
                "removed": 0,
            }));
            return Ok(());
        }
        printer.warning("No caches configured in registry.toml. Cannot validate.");
        return Ok(());
    }

    let entries = collect_cache_validation_entries(&dir, package, platform)?;

    if entries.is_empty() {
        if printer.mode() == OutputMode::Json {
            printer.json(&serde_json::json!({
                "status": "no_entries",
                "package": package,
                "platform": platform,
                "fix": fix,
                "jobs": jobs,
                "caches": mirrors.len(),
                "checked": 0,
                "found": 0,
                "missing": 0,
                "missing_entries": [],
                "removed": 0,
            }));
            return Ok(());
        }
        printer.info("No entries to validate.");
        return Ok(());
    }

    printer.info(&format!(
        "Validating {} entries against {} cache(s) with {} parallel requests...",
        entries.len(),
        mirrors.len(),
        jobs,
    ));

    let client = aos_transfer::http_client::default_client()?;
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(jobs as usize));
    let mut handles = Vec::new();

    for entry in entries {
        let client = client.clone();
        let mirrors = mirrors.clone();
        let permit = semaphore.clone().acquire_owned().await?;

        let handle = tokio::spawn(async move {
            let result = validate_cache_entry(&client, &mirrors, entry).await;
            drop(permit);
            result
        });
        handles.push(handle);
    }

    let mut missing = 0u32;
    let mut ok = 0u32;
    let mut missing_store_paths = HashSet::new();
    let mut results = Vec::new();
    for handle in handles {
        let result = handle.await?;
        if result.found {
            ok += 1;
        } else {
            missing += 1;
            missing_store_paths.insert(result.entry.store_path.clone());
            let detail = result
                .details
                .first()
                .map(|detail| format!(" ({detail})"))
                .unwrap_or_default();
            printer.warning(&format!(
                "{}: {} not found in any cache{}",
                result.entry.name, result.entry.store_path, detail
            ));
        }
        results.push(result);
    }

    if missing == 0 {
        if printer.mode() == OutputMode::Json {
            printer.json(&cache_validation_summary_json(&CacheValidationSummary {
                status: "ok",
                package,
                platform,
                fix,
                jobs,
                caches: mirrors.len(),
                found: ok,
                missing,
                removed: 0,
                results: &results,
            }));
            return Ok(());
        }
        printer.success(&format!("All {ok} entries found in caches."));
    } else if fix {
        let removed = remove_missing_cache_entries(&dir, &missing_store_paths)?;
        if removed == 0 {
            if printer.mode() == OutputMode::Json {
                bail!(
                    "{}; no matching registry entries removed.",
                    cache_validation_missing_error(ok, missing, &results)
                );
            }
            bail!("{ok} found, {missing} missing; no matching registry entries removed.");
        }
        if printer.mode() == OutputMode::Json {
            printer.json(&cache_validation_summary_json(&CacheValidationSummary {
                status: "fixed",
                package,
                platform,
                fix,
                jobs,
                caches: mirrors.len(),
                found: ok,
                missing,
                removed,
                results: &results,
            }));
            return Ok(());
        }
        let noun = if removed == 1 { "entry" } else { "entries" };
        printer.success(&format!(
            "Removed {removed} missing cache {noun} from registry metadata."
        ));
    } else {
        if printer.mode() == OutputMode::Json {
            bail!("{}", cache_validation_missing_error(ok, missing, &results));
        }
        bail!("{ok} found, {missing} missing.");
    }

    Ok(())
}

/// One (store path, NAR hash) pair that `apr validate` checks against the
/// caches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CacheValidationEntry {
    pub(super) name: String,
    pub(super) platform: String,
    pub(super) store_path: String,
    pub(super) store_hash: String,
    /// Acceptable NAR hashes for this path. A legacy TOML entry has one;
    /// a `store/` record may have several blessed realisations, any
    /// of which a cache may legitimately serve.
    pub(super) nar_hashes: Vec<String>,
}

/// Outcome of probing the caches for one entry; `details` collects the
/// per-cache failure reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CacheValidationResult {
    pub(super) entry: CacheValidationEntry,
    pub(super) found: bool,
    pub(super) details: Vec<String>,
}

struct CacheValidationSummary<'a> {
    status: &'a str,
    package: Option<&'a str>,
    platform: Option<&'a str>,
    fix: bool,
    jobs: u32,
    caches: usize,
    found: u32,
    missing: u32,
    removed: usize,
    results: &'a [CacheValidationResult],
}

fn cache_validation_summary_json(summary: &CacheValidationSummary<'_>) -> serde_json::Value {
    serde_json::json!({
        "status": summary.status,
        "package": summary.package,
        "platform": summary.platform,
        "fix": summary.fix,
        "jobs": summary.jobs,
        "caches": summary.caches,
        "checked": summary.found + summary.missing,
        "found": summary.found,
        "missing": summary.missing,
        "missing_entries": summary
            .results
            .iter()
            .filter(|result| !result.found)
            .map(cache_validation_result_json)
            .collect::<Vec<_>>(),
        "removed": summary.removed,
    })
}

fn cache_validation_result_json(result: &CacheValidationResult) -> serde_json::Value {
    serde_json::json!({
        "name": &result.entry.name,
        "platform": &result.entry.platform,
        "store_path": &result.entry.store_path,
        "store_hash": &result.entry.store_hash,
        "nar_hashes": &result.entry.nar_hashes,
        "details": &result.details,
    })
}

fn cache_validation_missing_error(
    found: u32,
    missing: u32,
    results: &[CacheValidationResult],
) -> String {
    let missing_entries = results
        .iter()
        .filter(|result| !result.found)
        .map(|result| {
            let detail = result
                .details
                .first()
                .map(|detail| format!(" ({detail})"))
                .unwrap_or_default();
            format!(
                "{}: {} not found in any cache{}",
                result.entry.name, result.entry.store_path, detail
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    if missing_entries.is_empty() {
        format!("{found} found, {missing} missing")
    } else {
        format!("{found} found, {missing} missing: {missing_entries}")
    }
}

#[cfg(test)]
mod tests;
