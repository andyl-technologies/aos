//! Native dependency inventory loading, repository containment validation,
//! patch SHA-256 verification, and in-place drift refresh.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};

use super::nix_recipe::{parse_nix_backports, read_nix_literal_version};
use super::snapshot::atomic_write_file;
use super::{ComponentStatus, NATIVE_INVENTORY_REL_PATH, NATIVE_INVENTORY_SCHEMA};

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
    let bytes = fs::read(path)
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
                return Err(err)
                    .with_context(|| format!("inspecting {context} ({raw_display})"));
            }
        }
    }

    if !current.starts_with(canonical_repo) {
        bail!("{context} escapes repository root: {raw_display:?}");
    }
    Ok(current)
}

pub(crate) fn resolve_repo_relative_path(repo: &Path, relative: &str, context: &str) -> Result<PathBuf> {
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
    let source = fs::read_to_string(&lock_path)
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
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn verify_component_integrity(
    repo: &Path,
    component: &NativeComponentFile,
    lock_cache: &mut BTreeMap<String, BTreeMap<String, Vec<String>>>,
) -> ComponentStatus {
    verify_component_integrity_with_locks(repo, component, lock_cache, None)
}

pub(crate) fn verify_component_integrity_with_locks(
    repo: &Path,
    component: &NativeComponentFile,
    lock_cache: &mut BTreeMap<String, BTreeMap<String, Vec<String>>>,
    allowed_locks: Option<&BTreeSet<String>>,
) -> ComponentStatus {
    let mut issues = Vec::new();
    let mut observed_version = None;
    let mut version_ok = false;
    let mut recipe_path = None;

    if component.name.trim().is_empty() {
        issues.push("native component name must be a non-empty string".to_string());
    }
    if component.version.trim().is_empty() {
        issues.push(format!(
            "native component {} version must be a non-empty string",
            component.name
        ));
    }

    match component.kind.as_str() {
        "nix-literal" => {
            let path = component.path.as_deref().unwrap_or("");
            let field = component.field.as_deref().unwrap_or("");
            let occurrence = component.occurrence.unwrap_or(1);
            if path.trim().is_empty() || field.trim().is_empty() {
                issues.push(format!(
                    "native component {} is missing required nix-literal path or field",
                    component.name
                ));
            } else {
                match read_nix_literal_version(repo, path, field, occurrence) {
                    Ok((version, resolved_recipe)) => {
                        version_ok = version == component.version;
                        if !version_ok {
                            issues.push(format!(
                                "native component {} expected version {}, found {}",
                                component.name, component.version, version
                            ));
                        }
                        observed_version = Some(version);
                        recipe_path = Some(resolved_recipe);
                    }
                    Err(error) => issues.push(format!("{error:#}")),
                }
            }
        }
        "cargo-package" => {
            let lock = component.lock.as_deref().unwrap_or("");
            let package = component.package.as_deref().unwrap_or("");
            let expected_pkg_ver = component.package_version.as_deref().unwrap_or("");
            if lock.trim().is_empty()
                || package.trim().is_empty()
                || expected_pkg_ver.trim().is_empty()
            {
                issues.push(format!(
                    "native component {} is missing required cargo-package fields",
                    component.name
                ));
            } else if allowed_locks.is_some_and(|declared| !declared.contains(lock)) {
                issues.push(format!(
                    "native component {} names unknown lockfile {lock}",
                    component.name
                ));
            } else {
                let lock_result = if let Some(cached) = lock_cache.get(lock) {
                    Ok(cached)
                } else {
                    match load_cargo_lock_packages(repo, lock) {
                        Ok(parsed) => {
                            lock_cache.insert(lock.to_string(), parsed);
                            lock_cache
                                .get(lock)
                                .ok_or_else(|| anyhow::anyhow!("lockfile cache lookup failed"))
                        }
                        Err(error) => Err(error),
                    }
                };
                match lock_result {
                    Ok(packages) => {
                        let found_versions = packages.get(package);
                        if found_versions
                            .is_some_and(|versions| versions.iter().any(|v| v == expected_pkg_ver))
                        {
                            version_ok = true;
                            observed_version = Some(component.version.clone());
                        } else {
                            let found_desc = found_versions
                                .map(|versions| versions.join(", "))
                                .unwrap_or_else(|| "absent".to_string());
                            issues.push(format!(
                                "native component {} source package drifted from {package}@{expected_pkg_ver} in {lock} (found: {found_desc})",
                                component.name
                            ));
                            observed_version = found_versions.and_then(|v| v.first().cloned());
                        }
                    }
                    Err(error) => issues.push(format!("{error:#}")),
                }
            }
        }
        other => {
            issues.push(format!(
                "native component {} has unsupported kind {other:?}",
                component.name
            ));
        }
    }

    let recipe_backports = recipe_path
        .as_deref()
        .map(|path| parse_nix_backports(path, repo))
        .transpose();
    let recipe_backports = match recipe_backports {
        Ok(Some(map)) => map,
        Ok(None) => BTreeMap::new(),
        Err(error) => {
            issues.push(format!("{error:#}"));
            BTreeMap::new()
        }
    };

    let mut seen_identities = BTreeSet::new();
    let mut patches_verified = 0usize;

    for patch in &component.patches {
        if patch.identity.trim().is_empty() {
            issues.push(format!(
                "native component {} contains a patch with an empty identity",
                component.name
            ));
            continue;
        }
        if !seen_identities.insert(patch.identity.clone()) {
            issues.push(format!(
                "native component {} has duplicate patch identity {:?}",
                component.name, patch.identity
            ));
            continue;
        }
        if !is_lower_hex_sha256(&patch.sha256) {
            issues.push(format!(
                "native component {} patch {} sha256 must be 64 lowercase hex digits",
                component.name, patch.identity
            ));
            continue;
        }

        let recipe_entry = recipe_backports.get(&patch.identity);
        let patch_file = if let Some(declared_path) = patch.path.as_deref() {
            match resolve_repo_relative_path(
                repo,
                declared_path,
                &format!(
                    "native component {} patch {}.path",
                    component.name, patch.identity
                ),
            ) {
                Ok(path) => {
                    if let Some(backport) = recipe_entry {
                        if backport.file != path {
                            issues.push(format!(
                                "native component {} patch {} path {:?} disagrees with recipe backport {:?}",
                                component.name,
                                patch.identity,
                                declared_path,
                                backport.relative_path
                            ));
                            continue;
                        }
                        if backport
                            .sha256
                            .as_deref()
                            .is_some_and(|recipe_hash| recipe_hash != patch.sha256)
                        {
                            issues.push(format!(
                                "native component {} patch {} sha256 disagrees with recipe backport hash",
                                component.name, patch.identity
                            ));
                            continue;
                        }
                    }
                    path
                }
                Err(error) => {
                    issues.push(format!("{error:#}"));
                    continue;
                }
            }
        } else if let Some(backport) = recipe_entry {
            if backport
                .sha256
                .as_deref()
                .is_some_and(|recipe_hash| recipe_hash != patch.sha256)
            {
                issues.push(format!(
                    "native component {} patch {} sha256 disagrees with recipe backport hash",
                    component.name, patch.identity
                ));
                continue;
            }
            backport.file.clone()
        } else {
            issues.push(format!(
                "native component {} patch {} cannot be resolved to a patch file",
                component.name, patch.identity
            ));
            continue;
        };

        if !patch_file.is_file() {
            issues.push(format!(
                "native component {} patch {} file is missing: {}",
                component.name,
                patch.identity,
                patch_file.display()
            ));
            continue;
        }

        match sha256_file_hex(&patch_file) {
            Ok(observed_hash) if observed_hash == patch.sha256 => {
                patches_verified += 1;
            }
            Ok(observed_hash) => {
                issues.push(format!(
                    "native component {} patch {} sha256 mismatch: expected {}, found {}",
                    component.name, patch.identity, patch.sha256, observed_hash
                ));
            }
            Err(error) => issues.push(format!("{error:#}")),
        }
    }

    ComponentStatus {
        name: component.name.clone(),
        version: component.version.clone(),
        observed_version,
        version_ok,
        patches_total: component.patches.len(),
        patches_verified,
        issues,
    }
}


/// Recomputes native component versions and patch hashes from recipes in `repo`.
///
/// When `check_only` is `false` and drift is found, writes the refreshed file
/// atomically back to `security/advisories/native-inventory.json`.
///
/// # Errors
///
/// Returns an error if the inventory or any referenced recipe/lock/patch file
/// cannot be read or parsed, or if atomic writeback fails.
pub fn refresh_native_inventory(repo: &Path, check_only: bool) -> Result<InventoryRefreshReport> {
    let (mut inventory, _) = load_native_inventory(repo)?;
    let mut lock_cache = BTreeMap::new();
    let mut changes = Vec::new();
    let mut warnings = Vec::new();

    for component in &mut inventory.components {
        let mut recipe_path = None;
        match component.kind.as_str() {
            "nix-literal" => {
                let path = component
                    .path
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("{} is missing path", component.name))?;
                let field = component
                    .field
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("{} is missing field", component.name))?;
                let occurrence = component.occurrence.unwrap_or(1);
                let (observed, resolved) = read_nix_literal_version(repo, path, field, occurrence)?;
                if observed != component.version {
                    changes.push(InventoryDriftChange {
                        component: component.name.clone(),
                        field: "version".to_string(),
                        previous: component.version.clone(),
                        observed: observed.clone(),
                    });
                    component.version = observed;
                }
                recipe_path = Some(resolved);
            }
            "cargo-package" => {
                let lock = component
                    .lock
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("{} is missing lock", component.name))?;
                let package = component
                    .package
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("{} is missing package", component.name))?;
                let current_pkg_ver = component.package_version.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("{} is missing package_version", component.name)
                })?;
                if !lock_cache.contains_key(lock) {
                    lock_cache.insert(lock.to_string(), load_cargo_lock_packages(repo, lock)?);
                }
                let versions = lock_cache
                    .get(lock)
                    .and_then(|pkgs| pkgs.get(package))
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "native component {} package {package} is absent from {lock}",
                            component.name
                        )
                    })?;
                if !versions.iter().any(|v| v == current_pkg_ver) {
                    if versions.len() != 1 {
                        bail!(
                            "native component {} package {package} has multiple versions in {lock} ({}); resolve manually",
                            component.name,
                            versions.join(", ")
                        );
                    }
                    let observed_pkg_ver = versions[0].clone();
                    let derived_version = derive_upstream_version(
                        &component.version,
                        current_pkg_ver,
                        &observed_pkg_ver,
                    );
                    changes.push(InventoryDriftChange {
                        component: component.name.clone(),
                        field: "package_version".to_string(),
                        previous: current_pkg_ver.to_string(),
                        observed: observed_pkg_ver.clone(),
                    });
                    component.package_version = Some(observed_pkg_ver);
                    if let Some(new_ver) = derived_version {
                        if new_ver != component.version {
                            changes.push(InventoryDriftChange {
                                component: component.name.clone(),
                                field: "version".to_string(),
                                previous: component.version.clone(),
                                observed: new_ver.clone(),
                            });
                            component.version = new_ver;
                        }
                    } else {
                        warnings.push(format!(
                            "could not automatically derive upstream version for {}; review component.version manually",
                            component.name
                        ));
                    }
                }
            }
            other => bail!(
                "native component {} has unsupported kind {other:?}",
                component.name
            ),
        }

        let recipe_backports = recipe_path
            .as_deref()
            .map(|path| parse_nix_backports(path, repo))
            .transpose()?
            .unwrap_or_default();

        for patch in &mut component.patches {
            let recipe_entry = recipe_backports.get(&patch.identity);
            let patch_file = if let Some(declared_path) = patch.path.as_deref() {
                resolve_repo_relative_path(
                    repo,
                    declared_path,
                    &format!(
                        "native component {} patch {}.path",
                        component.name, patch.identity
                    ),
                )?
            } else if let Some(backport) = recipe_entry {
                changes.push(InventoryDriftChange {
                    component: component.name.clone(),
                    field: format!("patches[{}].path", patch.identity),
                    previous: "<omitted>".to_string(),
                    observed: backport.relative_path.clone(),
                });
                patch.path = Some(backport.relative_path.clone());
                backport.file.clone()
            } else {
                bail!(
                    "native component {} patch {} cannot be resolved to a patch file",
                    component.name,
                    patch.identity
                );
            };

            if !patch_file.is_file() {
                bail!(
                    "native component {} patch {} file is missing: {}",
                    component.name,
                    patch.identity,
                    patch_file.display()
                );
            }
            let observed_hash = sha256_file_hex(&patch_file)?;
            if observed_hash != patch.sha256 {
                changes.push(InventoryDriftChange {
                    component: component.name.clone(),
                    field: format!("patches[{}].sha256", patch.identity),
                    previous: patch.sha256.clone(),
                    observed: observed_hash.clone(),
                });
                patch.sha256 = observed_hash;
            }
        }
    }

    let drifted = !changes.is_empty();
    let updated = if drifted && !check_only {
        let mut rendered = serde_json::to_string_pretty(&inventory)
            .context("serializing refreshed native-inventory.json")?;
        rendered.push('\n');
        atomic_write_file(&repo.join(NATIVE_INVENTORY_REL_PATH), rendered.as_bytes())?;
        true
    } else {
        false
    };

    Ok(InventoryRefreshReport {
        check_only,
        drifted,
        updated,
        changes,
        warnings,
    })
}

pub(crate) fn derive_upstream_version(
    previous_version: &str,
    previous_pkg_version: &str,
    observed_pkg_version: &str,
) -> Option<String> {
    if previous_pkg_version == previous_version {
        return Some(observed_pkg_version.to_string());
    }
    let (_, prev_meta) = previous_pkg_version.split_once('+')?;
    let (_, obs_meta) = observed_pkg_version.split_once('+')?;
    let prefix = prev_meta.strip_suffix(previous_version)?;
    obs_meta.strip_prefix(prefix).map(str::to_string)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn write_repo_file(repo: &Path, rel: &str, contents: &str) -> Result<PathBuf> {
        let path = repo.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, contents)?;
        Ok(path)
    }

    #[test]
    fn verify_component_integrity_rejects_malformed_patches_and_path_traversal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let repo = dir.path();
        write_repo_file(repo, "pkgs/zlib.nix", "{\n  version = \"1.3.1\";\n}\n")?;
        let patch_path = write_repo_file(repo, "pkgs/fix.patch", "diff --git a/x b/x\n")?;
        let valid_hash = sha256_file_hex(&patch_path)?;

        let mut lock_cache = BTreeMap::new();
        let component = NativeComponentFile {
            name: "zlib".to_string(),
            version: "1.3.1".to_string(),
            kind: "nix-literal".to_string(),
            path: Some("pkgs/zlib.nix".to_string()),
            field: Some("version".to_string()),
            occurrence: Some(1),
            lock: None,
            package: None,
            package_version: None,
            patches: vec![
                NativePatchFile {
                    identity: "CVE-2025-0001".to_string(),
                    path: Some("pkgs/fix.patch".to_string()),
                    sha256: valid_hash.clone(),
                },
                NativePatchFile {
                    identity: "CVE-2025-0001".to_string(),
                    path: Some("pkgs/fix.patch".to_string()),
                    sha256: valid_hash.clone(),
                },
                NativePatchFile {
                    identity: "   ".to_string(),
                    path: Some("pkgs/fix.patch".to_string()),
                    sha256: valid_hash.clone(),
                },
                NativePatchFile {
                    identity: "CVE-2025-0002".to_string(),
                    path: Some("pkgs/fix.patch".to_string()),
                    sha256: "NOT-A-VALID-HEX".to_string(),
                },
                NativePatchFile {
                    identity: "CVE-2025-0003".to_string(),
                    path: Some("../escape.patch".to_string()),
                    sha256: valid_hash.clone(),
                },
                NativePatchFile {
                    identity: "CVE-2025-0004".to_string(),
                    path: Some("pkgs/fix.patch".to_string()),
                    sha256: "0".repeat(64),
                },
            ],
        };

        let status = verify_component_integrity(repo, &component, &mut lock_cache);
        assert!(status.version_ok);
        assert_eq!(status.patches_total, 6);
        assert_eq!(status.patches_verified, 1);
        assert!(status.issues.iter().any(|i| i.contains("duplicate patch identity")));
        assert!(status.issues.iter().any(|i| i.contains("empty identity")));
        assert!(status.issues.iter().any(|i| i.contains("64 lowercase hex digits")));
        assert!(status.issues.iter().any(|i| i.contains("normalized repository-relative path")));
        assert!(status.issues.iter().any(|i| i.contains("sha256 mismatch")));
        Ok(())
    }

    #[test]
    fn resolve_repo_relative_path_blocks_live_and_broken_escaping_symlinks() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        let repo = dir.path();
        fs::create_dir_all(repo.join("pkgs"))?;

        let escaped_file = outside.path().join("secret.txt");
        fs::write(&escaped_file, "secret")?;
        symlink(&escaped_file, repo.join("pkgs/live-escape.patch"))?;
        symlink(
            outside.path().join("nonexistent.patch"),
            repo.join("pkgs/broken-escape.patch"),
        )?;

        assert!(resolve_repo_relative_path(repo, "pkgs/live-escape.patch", "patch").is_err());
        assert!(resolve_repo_relative_path(repo, "pkgs/broken-escape.patch", "patch").is_err());
        assert!(resolve_repo_relative_path(repo, "/etc/passwd", "patch").is_err());
        assert!(resolve_repo_relative_path(repo, "   ", "patch").is_err());
        Ok(())
    }

    #[test]
    fn verify_component_integrity_detects_cargo_package_drift_and_undeclared_lock() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let repo = dir.path();
        write_repo_file(
            repo,
            "crates/Cargo.lock",
            "[[package]]\nname = \"libz-sys\"\nversion = \"1.1.20+1.3.1\"\n",
        )?;

        let component = NativeComponentFile {
            name: "zlib-rs".to_string(),
            version: "1.3.0".to_string(),
            kind: "cargo-package".to_string(),
            path: None,
            field: None,
            occurrence: None,
            lock: Some("crates/Cargo.lock".to_string()),
            package: Some("libz-sys".to_string()),
            package_version: Some("1.1.19+1.3.0".to_string()),
            patches: Vec::new(),
        };

        let mut lock_cache = BTreeMap::new();
        let allowed = BTreeSet::from(["other/Cargo.lock".to_string()]);
        let disallowed =
            verify_component_integrity_with_locks(repo, &component, &mut lock_cache, Some(&allowed));
        assert!(!disallowed.version_ok);
        assert!(disallowed.issues.iter().any(|i| i.contains("unknown lockfile")));

        let drifted = verify_component_integrity(repo, &component, &mut lock_cache);
        assert!(!drifted.version_ok);
        assert_eq!(drifted.observed_version.as_deref(), Some("1.1.20+1.3.1"));
        assert!(drifted.issues.iter().any(|i| i.contains("drifted from libz-sys@1.1.19+1.3.0")));
        Ok(())
    }

    #[test]
    fn refresh_native_inventory_detects_and_applies_nix_cargo_and_patch_drift() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let repo = dir.path();
        write_repo_file(repo, "pkgs/foo.nix", "{\n  version = \"2.0.1\";\n}\n")?;
        let patch_path = write_repo_file(repo, "pkgs/foo.patch", "updated patch body\n")?;
        let expected_hash = sha256_file_hex(&patch_path)?;
        write_repo_file(
            repo,
            "crates/Cargo.lock",
            "[[package]]\nname = \"zstd-sys\"\nversion = \"2.0.13+zstd.1.5.6\"\n\n[[package]]\nname = \"opaque-sys\"\nversion = \"0.9.0\"\n",
        )?;

        let inventory = NativeInventoryFile {
            schema: NATIVE_INVENTORY_SCHEMA.to_string(),
            components: vec![
                NativeComponentFile {
                    name: "foo".to_string(),
                    version: "2.0.0".to_string(),
                    kind: "nix-literal".to_string(),
                    path: Some("pkgs/foo.nix".to_string()),
                    field: Some("version".to_string()),
                    occurrence: Some(1),
                    lock: None,
                    package: None,
                    package_version: None,
                    patches: vec![NativePatchFile {
                        identity: "CVE-2025-1111".to_string(),
                        path: Some("pkgs/foo.patch".to_string()),
                        sha256: "a".repeat(64),
                    }],
                },
                NativeComponentFile {
                    name: "zstd".to_string(),
                    version: "1.5.5".to_string(),
                    kind: "cargo-package".to_string(),
                    path: None,
                    field: None,
                    occurrence: None,
                    lock: Some("crates/Cargo.lock".to_string()),
                    package: Some("zstd-sys".to_string()),
                    package_version: Some("2.0.12+zstd.1.5.5".to_string()),
                    patches: Vec::new(),
                },
                NativeComponentFile {
                    name: "opaque".to_string(),
                    version: "3.1.4".to_string(),
                    kind: "cargo-package".to_string(),
                    path: None,
                    field: None,
                    occurrence: None,
                    lock: Some("crates/Cargo.lock".to_string()),
                    package: Some("opaque-sys".to_string()),
                    package_version: Some("0.8.0".to_string()),
                    patches: Vec::new(),
                },
            ],
        };
        write_repo_file(
            repo,
            NATIVE_INVENTORY_REL_PATH,
            &serde_json::to_string_pretty(&inventory)?,
        )?;

        let check_report = refresh_native_inventory(repo, true)?;
        assert!(check_report.drifted);
        assert!(!check_report.updated);
        assert_eq!(check_report.warnings.len(), 1);
        assert!(check_report.changes.iter().any(|c| c.component == "foo" && c.field == "version"));
        assert!(check_report.changes.iter().any(|c| c.component == "zstd" && c.observed == "1.5.6"));

        let update_report = refresh_native_inventory(repo, false)?;
        assert!(update_report.drifted);
        assert!(update_report.updated);

        let (reloaded, _) = load_native_inventory(repo)?;
        assert_eq!(reloaded.components[0].version, "2.0.1");
        assert_eq!(reloaded.components[0].patches[0].sha256, expected_hash);
        assert_eq!(reloaded.components[1].version, "1.5.6");
        assert_eq!(
            reloaded.components[1].package_version.as_deref(),
            Some("2.0.13+zstd.1.5.6")
        );
        Ok(())
    }

    #[test]
    fn refresh_native_inventory_rejects_ambiguous_multi_version_cargo_package() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let repo = dir.path();
        write_repo_file(
            repo,
            "crates/Cargo.lock",
            "[[package]]\nname = \"dup\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"dup\"\nversion = \"2.0.0\"\n",
        )?;
        let inventory = NativeInventoryFile {
            schema: NATIVE_INVENTORY_SCHEMA.to_string(),
            components: vec![NativeComponentFile {
                name: "dup".to_string(),
                version: "0.9.0".to_string(),
                kind: "cargo-package".to_string(),
                path: None,
                field: None,
                occurrence: None,
                lock: Some("crates/Cargo.lock".to_string()),
                package: Some("dup".to_string()),
                package_version: Some("0.9.0".to_string()),
                patches: Vec::new(),
            }],
        };
        write_repo_file(
            repo,
            NATIVE_INVENTORY_REL_PATH,
            &serde_json::to_string_pretty(&inventory)?,
        )?;

        let err = refresh_native_inventory(repo, true)
            .expect_err("multiple drifted lockfile versions must fail closed");
        assert!(err.to_string().contains("has multiple versions"));
        Ok(())
    }
}

