//! Native dependency inventory loading, repository containment validation,
//! patch SHA-256 verification, and in-place drift refresh.

mod refresh;
#[cfg(test)]
mod tests;
mod verify;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_fs::RegularReadOptions;
use serde::{Deserialize, Serialize};

use super::{NATIVE_INVENTORY_REL_PATH, NATIVE_INVENTORY_SCHEMA};

pub use refresh::refresh_native_inventory;
pub(crate) use verify::{verify_component_integrity, verify_component_integrity_with_locks};

/// Upper bound on `security/advisories/native-inventory.json` files loaded into memory.
const MAX_NATIVE_INVENTORY_BYTES: usize = 8 * 1024 * 1024;
/// Upper bound on repository `Cargo.lock` files inspected for native package integrity.
const MAX_CARGO_LOCK_BYTES: usize = 16 * 1024 * 1024;

/// Parsed representation of `security/advisories/native-inventory.json`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeInventoryFile {
    pub schema: String,
    pub components: Vec<NativeComponentFile>,
}

/// One tracked native component and its pinned version/patch metadata.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeComponentFile {
    pub name: String,
    pub version: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurrence: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patches: Vec<NativePatchFile>,
}

/// One integrity-pinned security patch associated with a native component.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativePatchFile {
    pub identity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub sha256: String,
}

/// Summary report emitted after checking or updating `native-inventory.json`.
#[derive(Clone, Debug, Serialize)]
pub struct InventoryRefreshReport {
    pub check_only: bool,
    pub drifted: bool,
    pub updated: bool,
    pub changes: Vec<InventoryDriftChange>,
    pub warnings: Vec<String>,
}

/// Single version or patch-digest discrepancy observed during inventory refresh.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct InventoryDriftChange {
    pub component: String,
    pub field: String,
    pub previous: String,
    pub observed: String,
}

/// Loads and validates `security/advisories/native-inventory.json` from `repo`.
///
/// # Errors
///
/// Returns an error if the file cannot be read or parsed, has an unsupported
/// schema version, or lists no components.
pub fn load_native_inventory(repo: &Path) -> Result<(NativeInventoryFile, Vec<u8>)> {
    load_native_inventory_from_path(&repo.join(NATIVE_INVENTORY_REL_PATH))
}

/// Loads and validates a native advisory inventory JSON file from an explicit `path`.
///
/// # Errors
///
/// Returns an error if the file cannot be read or parsed, has an unsupported
/// schema version, or lists no components.
pub fn load_native_inventory_from_path(path: &Path) -> Result<(NativeInventoryFile, Vec<u8>)> {
    let bytes = aos_fs::read_regular(
        path,
        RegularReadOptions::nofollow(MAX_NATIVE_INVENTORY_BYTES),
    )
    .with_context(|| format!("reading native advisory inventory {}", path.display()))?;
    let inventory: NativeInventoryFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing native advisory inventory {}", path.display()))?;
    if inventory.schema != NATIVE_INVENTORY_SCHEMA {
        bail!("unsupported native inventory schema: {}", inventory.schema);
    }
    if inventory.components.is_empty() {
        bail!("native advisory inventory must contain at least one component");
    }
    Ok((inventory, bytes))
}

pub(crate) fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(component.as_os_str());
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

/// Walks every component of `relative` beneath `canonical_repo`, verifying via
/// `symlink_metadata` that neither existing symlinks nor broken symlinks can
/// escape `canonical_repo` even when the final target does not exist.
pub(crate) fn verify_repo_contained_components(
    canonical_repo: &Path,
    relative: &Path,
    context: &str,
    raw_display: &str,
) -> Result<PathBuf> {
    let mut current = canonical_repo.to_path_buf();
    let mut components = relative.components();

    while let Some(component) = components.next() {
        let Component::Normal(part) = component else {
            bail!("{context} must be a normalized repository-relative path: {raw_display:?}");
        };
        let next = current.join(part);
        match fs::symlink_metadata(&next) {
            Ok(meta) if meta.file_type().is_symlink() => {
                match fs::canonicalize(&next) {
                    Ok(resolved) => {
                        if !resolved.starts_with(canonical_repo) {
                            bail!("{context} escapes repository root: {raw_display:?}");
                        }
                        current = resolved;
                    }
                    Err(_) => {
                        // Broken symlink: inspect its target directly and reject
                        // any target that leaves the repository root.
                        let link_target = fs::read_link(&next).with_context(|| {
                            format!("reading symlink target for {context} ({raw_display})")
                        })?;
                        let resolved_target = if link_target.is_absolute() {
                            normalize_lexical(&link_target)
                        } else {
                            normalize_lexical(&current.join(&link_target))
                        };
                        if !resolved_target.starts_with(canonical_repo) {
                            bail!("{context} escapes repository root: {raw_display:?}");
                        }
                        current = resolved_target;
                    }
                }
            }
            Ok(_) => {
                current = next;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                current = next;
                for remaining in components {
                    let Component::Normal(rest_part) = remaining else {
                        bail!(
                            "{context} must be a normalized repository-relative path: {raw_display:?}"
                        );
                    };
                    current.push(rest_part);
                }
                break;
            }
            Err(err) => {
                return Err(err).with_context(|| format!("inspecting {context} ({raw_display})"));
            }
        }
    }

    if !current.starts_with(canonical_repo) {
        bail!("{context} escapes repository root: {raw_display:?}");
    }
    Ok(current)
}

pub(crate) fn resolve_repo_relative_path(
    repo: &Path,
    relative: &str,
    context: &str,
) -> Result<PathBuf> {
    if relative.trim().is_empty() {
        bail!("{context} must be a non-empty relative path");
    }
    let candidate = Path::new(relative);
    if candidate.is_absolute()
        || candidate.components().any(|part| {
            matches!(
                part,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        bail!("{context} must be a normalized repository-relative path: {relative:?}");
    }
    let normalized = normalize_lexical(candidate);
    let canonical_repo = repo
        .canonicalize()
        .with_context(|| format!("canonicalizing repository root {}", repo.display()))?;
    verify_repo_contained_components(&canonical_repo, &normalized, context, relative)
}

#[derive(Deserialize)]
struct CargoLockFile {
    package: Option<Vec<CargoLockPackage>>,
}

#[derive(Deserialize)]
struct CargoLockPackage {
    name: String,
    version: String,
}

pub(crate) fn load_cargo_lock_packages_with_context(
    repo: &Path,
    lock_rel: &str,
    context: &str,
) -> Result<(String, BTreeMap<String, Vec<String>>)> {
    let lock_path = resolve_repo_relative_path(repo, lock_rel, context)?;
    let canonical_repo = repo
        .canonicalize()
        .with_context(|| format!("canonicalizing repository root {}", repo.display()))?;
    let normalized_key = lock_path
        .strip_prefix(&canonical_repo)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| lock_rel.to_string());
    let source = aos_fs::read_regular_to_string(
        &lock_path,
        RegularReadOptions::nofollow(MAX_CARGO_LOCK_BYTES),
    )
    .with_context(|| format!("reading Cargo lockfile {}", lock_path.display()))?;
    let parsed: CargoLockFile = toml::from_str(&source)
        .with_context(|| format!("parsing Cargo lockfile {}", lock_path.display()))?;
    let Some(lock_packages) = parsed.package else {
        bail!("{} has no package array", lock_path.display());
    };
    let mut packages: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (index, pkg) in lock_packages.into_iter().enumerate() {
        if pkg.name.trim().is_empty() {
            bail!(
                "{} package {index}.name must be a non-empty string",
                lock_path.display()
            );
        }
        if pkg.version.trim().is_empty() {
            bail!(
                "{} package {index}.version must be a non-empty string",
                lock_path.display()
            );
        }
        packages.entry(pkg.name).or_default().push(pkg.version);
    }
    for versions in packages.values_mut() {
        versions.sort();
        versions.dedup();
    }
    Ok((normalized_key, packages))
}

pub(crate) fn load_cargo_lock_packages(
    repo: &Path,
    lock_rel: &str,
) -> Result<BTreeMap<String, Vec<String>>> {
    let (_, packages) =
        load_cargo_lock_packages_with_context(repo, lock_rel, "Cargo lockfile path")?;
    Ok(packages)
}

pub(crate) fn sha256_file_hex(path: &Path) -> Result<String> {
    let digest = aos_core::Sha256Digest::of_file(path)
        .with_context(|| format!("reading patch file {}", path.display()))?;
    Ok(digest.hex())
}

pub(crate) fn is_lower_hex_sha256(value: &str) -> bool {
    aos_core::digest::is_lower_hex_len(value, 64)
}
