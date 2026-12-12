//! Collection of published `(store_path, nar_hash)` entries for cache
//! validation from package TOMLs and the `store/` graph.

use std::path::Path;

use anyhow::{Context, Result};
use aos_registry_client::registry::store::{NarBytes, StoreMap};

use super::CacheValidationEntry;
use crate::registry_ops::store_paths::extract_hash;

/// Gather every published (store path, NAR hash) pair from the registry's
/// package TOMLs — including image artifacts — honoring optional package
/// and platform filters. The result is sorted and deduplicated.
pub(super) fn collect_cache_validation_entries(
    dir: &Path,
    package_filter: Option<&str>,
    platform_filter: Option<&str>,
) -> Result<Vec<CacheValidationEntry>> {
    let packages_dir = dir.join("packages");
    let mut entries = Vec::new();

    if !packages_dir.is_dir() {
        return Ok(entries);
    }

    // Newer registries record output NAR hashes in the store/ graph rather
    // than the package TOML; load it once for the fallback. A malformed graph
    // is a hard error (matching Registry::load) - silently treating it as
    // absent would validate nothing on a graph-bearing registry.
    let store_graph = StoreMap::load(dir).context("loading store/ graph for cache validation")?;

    for letter_entry in std::fs::read_dir(&packages_dir)
        .with_context(|| format!("reading {}", packages_dir.display()))?
    {
        let letter_entry = letter_entry?;
        if !letter_entry.path().is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(letter_entry.path())
            .with_context(|| format!("reading {}", letter_entry.path().display()))?
        {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                continue;
            }
            collect_cache_validation_entries_from_package(
                &path,
                package_filter,
                platform_filter,
                &store_graph,
                &mut entries,
            )?;
        }
    }

    entries.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.platform.cmp(&b.platform))
            .then_with(|| a.store_path.cmp(&b.store_path))
    });
    entries.dedup();
    Ok(entries)
}

fn collect_cache_validation_entries_from_package(
    path: &Path,
    package_filter: Option<&str>,
    platform_filter: Option<&str>,
    store_graph: &StoreMap,
    entries: &mut Vec<CacheValidationEntry>,
) -> Result<()> {
    const MAX_PACKAGE_TOML_BYTES: usize = 4 * 1024 * 1024;
    let content = crate::fs_io::read_bounded_utf8(path, MAX_PACKAGE_TOML_BYTES)
        .with_context(|| format!("reading package metadata {}", path.display()))?;
    let toml_val: toml::Value =
        toml::from_str(&content).with_context(|| format!("parsing {}", path.display()))?;
    let name = toml_val
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    if package_filter.is_some_and(|filter| filter != name) {
        return Ok(());
    }

    let Some(versions) = toml_val.get("versions").and_then(|v| v.as_array()) else {
        return Ok(());
    };
    for version in versions {
        let Some(platforms) = version.get("platforms").and_then(|v| v.as_table()) else {
            continue;
        };
        for (platform, entry) in platforms {
            if platform_filter.is_some_and(|filter| filter != platform) {
                continue;
            }
            let Some(store_path) = entry.get("store_path").and_then(|v| v.as_str()) else {
                continue;
            };
            // Acceptable hashes: the legacy TOML nar_hash, or ALL blessed
            // NARs from the store/ graph (a cache may legitimately serve any
            // of them).
            let mut nar_hashes: Vec<String> = entry
                .get("nar_hash")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .into_iter()
                .collect();
            if nar_hashes.is_empty() {
                nar_hashes.extend(
                    store_graph
                        .blessed_nars(extract_hash(store_path))
                        .iter()
                        .map(NarBytes::nar_hash),
                );
            }
            if nar_hashes.is_empty() {
                continue;
            }
            entries.push(CacheValidationEntry {
                name: name.to_string(),
                platform: platform.to_string(),
                store_path: store_path.to_string(),
                store_hash: extract_hash(store_path).to_string(),
                nar_hashes,
            });
            if let Some(named_outputs) = entry.get("named_outputs").and_then(|v| v.as_table()) {
                for named_store_path in named_outputs
                    .values()
                    .filter_map(|v| v.get("store_path").and_then(|path| path.as_str()))
                {
                    let nar_hashes = store_graph
                        .blessed_nars(extract_hash(named_store_path))
                        .iter()
                        .map(NarBytes::nar_hash)
                        .collect::<Vec<_>>();
                    if nar_hashes.is_empty() {
                        continue;
                    }
                    entries.push(CacheValidationEntry {
                        name: name.to_string(),
                        platform: platform.to_string(),
                        store_path: named_store_path.to_string(),
                        store_hash: extract_hash(named_store_path).to_string(),
                        nar_hashes,
                    });
                }
            }
            if let Some(images) = entry.get("images").and_then(|v| v.as_array()) {
                for image in images {
                    let Some(image_store_path) = image.get("store_path").and_then(|v| v.as_str())
                    else {
                        continue;
                    };
                    let Some(image_nar_hash) = image.get("nar_hash").and_then(|v| v.as_str())
                    else {
                        continue;
                    };
                    entries.push(CacheValidationEntry {
                        name: name.to_string(),
                        platform: platform.to_string(),
                        store_path: image_store_path.to_string(),
                        store_hash: extract_hash(image_store_path).to_string(),
                        nar_hashes: vec![image_nar_hash.to_string()],
                    });
                }
            }
        }
    }
    Ok(())
}
