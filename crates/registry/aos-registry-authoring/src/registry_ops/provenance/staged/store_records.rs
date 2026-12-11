//! Staged `store/` realisation-record reachability and NAR binding validation.

use std::collections::HashSet;
use std::path::Path;

use anyhow::{Context, Result, bail};
use aos_registry_client::registry::store::{self, NarBytes};

use crate::registry_ops::git::{registry_relative_path, staged_changed_paths};
use crate::registry_ops::provenance::statement::ensure_safe_git_index_path;
use crate::registry_ops::provenance::{
    PackageProvenanceTransparencyLogEntry, StagedPackageProvenanceMeta,
};
use crate::registry_ops::store_paths::extract_hash;

use super::index::git_index_safe_file_bytes;
use super::package_toml::{
    ensure_staged_package_matches_transparency_entry, head_package_toml_provenance_entries,
    indexed_package_toml_provenance_entries, unique_staged_package_transparency_entry,
};

pub(super) fn validate_staged_store_provenance_entries(
    dir: &Path,
    log_entries: &[PackageProvenanceTransparencyLogEntry],
) -> Result<()> {
    let changed_ias = staged_store_record_ia_hashes(dir)?;
    let package_metas = indexed_package_toml_provenance_entries(dir)?;
    for meta in &package_metas {
        validate_staged_store_record_for_package(dir, log_entries, meta)?;
    }

    if changed_ias.is_empty() {
        return Ok(());
    }

    let protected_roots = head_package_toml_provenance_entries(dir)?
        .into_iter()
        .map(|meta| extract_hash(&meta.store_path).to_string())
        .collect::<HashSet<_>>();
    for root_meta in &package_metas {
        let root_ia = extract_hash(&root_meta.store_path);
        if !protected_roots.contains(root_ia) {
            continue;
        }
        let reachable = staged_store_reachable_ias(dir, root_ia)?;
        for changed_ia in changed_ias.intersection(&reachable) {
            let mut bound = false;
            for meta in package_metas
                .iter()
                .filter(|meta| extract_hash(&meta.store_path) == changed_ia.as_str())
            {
                bound = true;
                validate_staged_store_record_for_package(dir, log_entries, meta)?;
            }
            if !bound {
                let record_path =
                    registry_relative_path(dir, &store::entry_path(dir, changed_ia)?)?;
                bail!(
                    "staged store record {record_path} changes a reachable dependency of provenanced package {} {} {} without its own package provenance transparency binding",
                    root_meta.package,
                    root_meta.version,
                    root_meta.platform
                );
            }
        }
    }
    Ok(())
}

fn validate_staged_store_record_for_package(
    dir: &Path,
    log_entries: &[PackageProvenanceTransparencyLogEntry],
    meta: &StagedPackageProvenanceMeta,
) -> Result<()> {
    let ia_hash = extract_hash(&meta.store_path);
    let entry = unique_staged_package_transparency_entry(log_entries, meta)?;
    ensure_staged_package_matches_transparency_entry(meta, entry)?;
    let record_path = registry_relative_path(dir, &store::entry_path(dir, ia_hash)?)?;
    let bytes = git_index_safe_file_bytes(dir, &record_path)?.with_context(|| {
        format!(
            "staged store record {record_path} for provenanced package {} {} {} is missing",
            meta.package, meta.version, meta.platform
        )
    })?;
    let text = std::str::from_utf8(&bytes)
        .with_context(|| format!("decoding staged store record {record_path} as UTF-8"))?;
    let store_entry = store::parse_entry(text)
        .with_context(|| format!("parsing staged store record {record_path}"))?;
    let expected_nar = NarBytes::from_hash(&entry.body.nar_hash, entry.body.nar_size)
        .with_context(|| {
            format!(
                "normalizing transparency log NAR hash for {} {} {}",
                meta.package, meta.version, meta.platform
            )
        })?;
    let mut matched = false;
    for nar in store_entry.blessed_nars() {
        if nar == expected_nar {
            matched = true;
            continue;
        }
        bail!(
            "staged store record {record_path} blesses NAR sha256:{}:{} for provenanced package {} {} {}, but transparency log entry {} covers '{}:{}'",
            nar.sha256_nix32,
            nar.size,
            meta.package,
            meta.version,
            meta.platform,
            entry.body.sequence,
            entry.body.nar_hash,
            entry.body.nar_size
        );
    }
    if !matched {
        bail!(
            "staged store record {record_path} for provenanced package {} {} {} is missing transparency-log NAR '{}:{}'",
            meta.package,
            meta.version,
            meta.platform,
            entry.body.nar_hash,
            entry.body.nar_size
        );
    }
    Ok(())
}

fn staged_store_reachable_ias(dir: &Path, root_ia: &str) -> Result<HashSet<String>> {
    let mut reachable = HashSet::new();
    let mut stack = vec![root_ia.to_string()];
    while let Some(ia_hash) = stack.pop() {
        if !reachable.insert(ia_hash.clone()) {
            continue;
        }
        let Some(entry) = staged_store_entry(dir, &ia_hash)? else {
            continue;
        };
        stack.extend(entry.dep_ias());
    }
    Ok(reachable)
}

fn staged_store_entry(dir: &Path, ia_hash: &str) -> Result<Option<store::StoreEntry>> {
    let path = registry_relative_path(dir, &store::entry_path(dir, ia_hash)?)?;
    let Some(bytes) = git_index_safe_file_bytes(dir, &path)? else {
        return Ok(None);
    };
    let text = std::str::from_utf8(&bytes)
        .with_context(|| format!("decoding staged store record {path} as UTF-8"))?;
    store::parse_entry(text)
        .map(Some)
        .with_context(|| format!("parsing staged store record {path}"))
}

fn staged_store_record_ia_hashes(dir: &Path) -> Result<HashSet<String>> {
    let mut hashes = HashSet::new();
    for path in staged_changed_paths(dir)? {
        let Some(ia_hash) = store_record_ia_hash_from_index_path(dir, &path)? else {
            continue;
        };
        hashes.insert(ia_hash);
    }
    Ok(hashes)
}

fn store_record_ia_hash_from_index_path(dir: &Path, path: &str) -> Result<Option<String>> {
    if !path.starts_with("store/") {
        return Ok(None);
    }
    ensure_safe_git_index_path(path)?;
    let parts = path.split('/').collect::<Vec<_>>();
    if parts.len() != 3 {
        bail!("staged store record path '{path}' must use store/<shard>/<hash>");
    }
    let ia_hash = parts[2];
    let expected = registry_relative_path(dir, &store::entry_path(dir, ia_hash)?)?;
    if path != expected {
        bail!("staged store record path '{path}' is misfiled; expected '{expected}'");
    }
    Ok(Some(ia_hash.to_string()))
}
