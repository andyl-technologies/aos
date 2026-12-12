//! Registry metadata extraction and JSON snapshot assembly for static web surfaces.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use aos_registry_client::registry::parse::parse_registry;
use aos_registry_format::consumer::PackageMeta;
use serde::Serialize;

/// Platforms the generator snapshots when walking the committed registry.
///
/// The committed package TOML carries one artifact block per platform; the
/// web surface lists every platform a version was published for, so the
/// generator parses the registry once per platform and merges the results.
const SNAPSHOT_PLATFORMS: &[&str] = &[
    "x86_64-linux",
    "aarch64-linux",
    "x86_64-darwin",
    "aarch64-darwin",
];

/// The `generator` field stamped into `index.json`.
pub(super) const GENERATOR: &str = "apr web generate";

/// One package's newest version and summary, for `index.json`.
#[derive(Debug, Serialize)]
pub(super) struct IndexPackage {
    pub name: String,
    pub latest_version: String,
    pub description: String,
    pub license: String,
}

/// The `index.json` registry snapshot.
#[derive(Debug, Serialize)]
pub(super) struct IndexSnapshot {
    pub name: String,
    pub description: String,
    pub generator: &'static str,
    pub generated_at: String,
    pub packages: Vec<IndexPackage>,
}

/// The `web/config.json` branding document.
#[derive(Debug, Serialize)]
pub(super) struct ConfigSnapshot {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hub_url: Option<String>,
}

/// One platform artifact within a per-package snapshot.
#[derive(Debug, Serialize)]
pub(super) struct PackagePlatform {
    pub platform: String,
    pub store_path: String,
    pub nar_hash: String,
    pub nar_size: u64,
    pub closure_size: u64,
}

/// One version (with its platforms) within a per-package snapshot.
#[derive(Debug, Serialize)]
pub(super) struct PackageVersion {
    pub version: String,
    pub platforms: Vec<PackagePlatform>,
}

/// The `web/packages/<name>.json` per-package snapshot.
#[derive(Debug, Serialize)]
pub(super) struct PackageSnapshot {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    pub description: String,
    pub license: String,
    pub maintainer: String,
    pub versions: Vec<PackageVersion>,
}

/// The merged view of one package across every snapshot platform.
///
/// Keyed first by version (preserving the order versions first appear) and
/// then by platform, this is the intermediate the per-package JSON and the
/// `browse/<name>.html` page are both rendered from.
pub(super) struct MergedPackage {
    /// Newest [`PackageMeta`] seen for this package (drives the summary).
    pub newest: PackageMeta,
    /// Version string -> (platform -> artifact metadata), insertion-ordered.
    pub versions: Vec<(String, BTreeMap<String, PackageMeta>)>,
}

/// Read the registry's display name and description from `registry.toml`.
///
/// Falls back to the directory's basename as the name and `None` as the
/// description when the file is absent.
pub(super) fn read_registry_meta(registry_dir: &Path) -> Result<(String, Option<String>)> {
    const MAX_REGISTRY_TOML_BYTES: usize = 4 * 1024 * 1024;
    let path = registry_dir.join("registry.toml");
    let Some(content) = crate::fs_io::read_bounded_utf8_optional(&path, MAX_REGISTRY_TOML_BYTES)?
    else {
        let name = registry_dir
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("registry")
            .to_string();
        return Ok((name, None));
    };
    let value: toml::Value =
        toml::from_str(&content).with_context(|| format!("parsing {}", path.display()))?;
    let registry = value.get("registry");
    let name = registry
        .and_then(|registry| registry.get("name"))
        .and_then(toml::Value::as_str)
        .unwrap_or("registry")
        .to_string();
    let description = registry
        .and_then(|registry| registry.get("description"))
        .and_then(toml::Value::as_str)
        .filter(|description| !description.is_empty())
        .map(str::to_string);
    Ok((name, description))
}

/// Walk the committed registry over every snapshot platform and merge the
/// results into one [`MergedPackage`] per package, sorted by package name.
pub(super) fn collect_packages(registry_dir: &Path) -> Result<Vec<MergedPackage>> {
    // name -> (version -> (platform -> meta)), preserving version order.
    let mut merged: BTreeMap<String, MergedPackage> = BTreeMap::new();

    for platform in SNAPSHOT_PLATFORMS {
        let (_, hash_index) = parse_registry(registry_dir, platform)
            .with_context(|| format!("parsing registry for platform {platform}"))?;
        // The hash index carries every version (not just the newest), which
        // is exactly the set the web surface lists.
        for meta in hash_index.into_values() {
            insert_meta(&mut merged, meta);
        }
    }

    Ok(merged.into_values().collect())
}

/// Fold one [`PackageMeta`] into the merged map, tracking the newest version
/// and the per-version platform set.
fn insert_meta(merged: &mut BTreeMap<String, MergedPackage>, meta: PackageMeta) {
    let entry = merged
        .entry(meta.name.clone())
        .or_insert_with(|| MergedPackage {
            newest: meta.clone(),
            versions: Vec::new(),
        });

    if is_newer(&meta.version, &entry.newest.version) {
        entry.newest = meta.clone();
    }

    if let Some((_, platforms)) = entry
        .versions
        .iter_mut()
        .find(|(version, _)| version == &meta.version)
    {
        platforms.entry(meta.platform.clone()).or_insert(meta);
    } else {
        let mut platforms = BTreeMap::new();
        let version = meta.version.clone();
        platforms.insert(meta.platform.clone(), meta);
        entry.versions.push((version, platforms));
    }
}

/// Order two registry version strings: semver pairs compare semantically, a
/// semver version outranks a non-semver one, otherwise lexicographic.
///
/// Mirrors the resolver's ordering so the "latest" shown on the web surface
/// matches what `apm` would install.
fn is_newer(candidate: &str, current: &str) -> bool {
    use std::cmp::Ordering;
    let ordering = match (
        semver::Version::parse(candidate),
        semver::Version::parse(current),
    ) {
        (Ok(candidate), Ok(current)) => candidate.cmp(&current),
        (Ok(_), Err(_)) => Ordering::Greater,
        (Err(_), Ok(_)) => Ordering::Less,
        (Err(_), Err(_)) => candidate.cmp(current),
    };
    ordering == Ordering::Greater
}

/// Build the serializable per-package snapshot from a merged package, with
/// versions ordered newest-first.
pub(super) fn package_snapshot(pkg: &MergedPackage) -> PackageSnapshot {
    PackageSnapshot {
        name: pkg.newest.name.clone(),
        homepage: pkg.newest.homepage.clone(),
        description: pkg.newest.description.clone(),
        license: pkg.newest.license.clone(),
        maintainer: pkg.newest.maintainer.clone(),
        versions: sorted_versions(pkg)
            .into_iter()
            .map(|(version, platforms)| PackageVersion {
                version: version.clone(),
                platforms: platforms
                    .values()
                    .map(|meta| PackagePlatform {
                        platform: meta.platform.clone(),
                        store_path: meta.store_path.clone(),
                        nar_hash: meta.nar_hash.clone(),
                        nar_size: meta.nar_size,
                        closure_size: meta.closure_size,
                    })
                    .collect(),
            })
            .collect(),
    }
}

/// Return a package's versions newest-first, each paired with its platform
/// map.
pub(super) fn sorted_versions(
    pkg: &MergedPackage,
) -> Vec<&(String, BTreeMap<String, PackageMeta>)> {
    let mut versions: Vec<&(String, BTreeMap<String, PackageMeta>)> = pkg.versions.iter().collect();
    versions.sort_by(|a, b| {
        if is_newer(&a.0, &b.0) {
            std::cmp::Ordering::Less
        } else if is_newer(&b.0, &a.0) {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Equal
        }
    });
    versions
}

/// Render the current time as an RFC 3339 / ISO 8601 UTC timestamp.
pub(super) fn iso8601_now() -> String {
    aos_core::time::format_iso8601_utc(aos_core::time::unix_now_secs())
}
