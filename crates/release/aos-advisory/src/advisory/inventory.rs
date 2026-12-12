//! Native dependency inventory loading, repository containment validation,
//! patch SHA-256 verification, and in-place drift refresh.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_fs::RegularReadOptions;
use serde::{Deserialize, Serialize};

use super::nix_recipe::{RecipeBackport, parse_nix_backports, read_nix_literal_version};
use super::snapshot::atomic_write_file;
use super::{ComponentStatus, NATIVE_INVENTORY_REL_PATH, NATIVE_INVENTORY_SCHEMA};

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

pub(crate) fn verify_component_integrity(
    repo: &Path,
    component: &NativeComponentFile,
    lock_cache: &mut BTreeMap<String, BTreeMap<String, Vec<String>>>,
) -> ComponentStatus {
    verify_component_integrity_with_locks(repo, component, lock_cache, None)
}

struct VersionCheckOutcome {
    observed_version: Option<String>,
    version_ok: bool,
    recipe_path: Option<PathBuf>,
}

pub(crate) fn verify_component_integrity_with_locks(
    repo: &Path,
    component: &NativeComponentFile,
    lock_cache: &mut BTreeMap<String, BTreeMap<String, Vec<String>>>,
    allowed_locks: Option<&BTreeSet<String>>,
) -> ComponentStatus {
    let mut issues = Vec::new();

    if component.name.trim().is_empty() {
        issues.push("native component name must be a non-empty string".to_string());
    }
    if component.version.trim().is_empty() {
        issues.push(format!(
            "native component {} version must be a non-empty string",
            component.name
        ));
    }

    let version = verify_component_version(repo, component, lock_cache, allowed_locks, &mut issues);
    let recipe_backports = load_recipe_backports(version.recipe_path.as_deref(), repo, &mut issues);
    let patches_verified =
        verify_component_patches(repo, component, &recipe_backports, &mut issues);

    ComponentStatus {
        name: component.name.clone(),
        version: component.version.clone(),
        observed_version: version.observed_version,
        version_ok: version.version_ok,
        patches_total: component.patches.len(),
        patches_verified,
        issues,
    }
}

fn verify_component_version(
    repo: &Path,
    component: &NativeComponentFile,
    lock_cache: &mut BTreeMap<String, BTreeMap<String, Vec<String>>>,
    allowed_locks: Option<&BTreeSet<String>>,
    issues: &mut Vec<String>,
) -> VersionCheckOutcome {
    match component.kind.as_str() {
        "nix-literal" => verify_nix_literal_component(repo, component, issues),
        "cargo-package" => {
            verify_cargo_package_component(repo, component, lock_cache, allowed_locks, issues)
        }
        other => {
            issues.push(format!(
                "native component {} has unsupported kind {other:?}",
                component.name
            ));
            VersionCheckOutcome {
                observed_version: None,
                version_ok: false,
                recipe_path: None,
            }
        }
    }
}

fn verify_nix_literal_component(
    repo: &Path,
    component: &NativeComponentFile,
    issues: &mut Vec<String>,
) -> VersionCheckOutcome {
    let path = component.path.as_deref().unwrap_or("");
    let field = component.field.as_deref().unwrap_or("");
    let occurrence = component.occurrence.unwrap_or(1);

    if path.trim().is_empty() || field.trim().is_empty() {
        issues.push(format!(
            "native component {} is missing required nix-literal path or field",
            component.name
        ));
        return VersionCheckOutcome {
            observed_version: None,
            version_ok: false,
            recipe_path: None,
        };
    }

    match read_nix_literal_version(repo, path, field, occurrence) {
        Ok((version, resolved_recipe)) => {
            let version_ok = version == component.version;
            if !version_ok {
                issues.push(format!(
                    "native component {} expected version {}, found {}",
                    component.name, component.version, version
                ));
            }
            VersionCheckOutcome {
                observed_version: Some(version),
                version_ok,
                recipe_path: Some(resolved_recipe),
            }
        }
        Err(error) => {
            issues.push(format!("{error:#}"));
            VersionCheckOutcome {
                observed_version: None,
                version_ok: false,
                recipe_path: None,
            }
        }
    }
}

fn verify_cargo_package_component(
    repo: &Path,
    component: &NativeComponentFile,
    lock_cache: &mut BTreeMap<String, BTreeMap<String, Vec<String>>>,
    allowed_locks: Option<&BTreeSet<String>>,
    issues: &mut Vec<String>,
) -> VersionCheckOutcome {
    let lock = component.lock.as_deref().unwrap_or("");
    let package = component.package.as_deref().unwrap_or("");
    let expected_pkg_ver = component.package_version.as_deref().unwrap_or("");

    if lock.trim().is_empty() || package.trim().is_empty() || expected_pkg_ver.trim().is_empty() {
        issues.push(format!(
            "native component {} is missing required cargo-package fields",
            component.name
        ));
        return VersionCheckOutcome {
            observed_version: None,
            version_ok: false,
            recipe_path: None,
        };
    }

    if allowed_locks.is_some_and(|declared| !declared.contains(lock)) {
        issues.push(format!(
            "native component {} names unknown lockfile {lock}",
            component.name
        ));
        return VersionCheckOutcome {
            observed_version: None,
            version_ok: false,
            recipe_path: None,
        };
    }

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
            if found_versions.is_some_and(|versions| versions.iter().any(|v| v == expected_pkg_ver))
            {
                VersionCheckOutcome {
                    observed_version: Some(component.version.clone()),
                    version_ok: true,
                    recipe_path: None,
                }
            } else {
                let found_desc = found_versions
                    .map(|versions| versions.join(", "))
                    .unwrap_or_else(|| "absent".to_string());
                issues.push(format!(
                    "native component {} source package drifted from {package}@{expected_pkg_ver} in {lock} (found: {found_desc})",
                    component.name
                ));
                VersionCheckOutcome {
                    observed_version: found_versions.and_then(|v| v.first().cloned()),
                    version_ok: false,
                    recipe_path: None,
                }
            }
        }
        Err(error) => {
            issues.push(format!("{error:#}"));
            VersionCheckOutcome {
                observed_version: None,
                version_ok: false,
                recipe_path: None,
            }
        }
    }
}

fn load_recipe_backports(
    recipe_path: Option<&Path>,
    repo: &Path,
    issues: &mut Vec<String>,
) -> BTreeMap<String, RecipeBackport> {
    match recipe_path
        .map(|path| parse_nix_backports(path, repo))
        .transpose()
    {
        Ok(Some(map)) => map,
        Ok(None) => BTreeMap::new(),
        Err(error) => {
            issues.push(format!("{error:#}"));
            BTreeMap::new()
        }
    }
}

fn verify_component_patches(
    repo: &Path,
    component: &NativeComponentFile,
    recipe_backports: &BTreeMap<String, RecipeBackport>,
    issues: &mut Vec<String>,
) -> usize {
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

        let Some(patch_file) =
            resolve_component_patch_file(repo, &component.name, patch, recipe_backports, issues)
        else {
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

    patches_verified
}

fn resolve_component_patch_file(
    repo: &Path,
    component_name: &str,
    patch: &NativePatchFile,
    recipe_backports: &BTreeMap<String, RecipeBackport>,
    issues: &mut Vec<String>,
) -> Option<PathBuf> {
    let recipe_entry = recipe_backports.get(&patch.identity);

    if let Some(declared_path) = patch.path.as_deref() {
        let resolved = match resolve_repo_relative_path(
            repo,
            declared_path,
            &format!(
                "native component {component_name} patch {}.path",
                patch.identity
            ),
        ) {
            Ok(path) => path,
            Err(error) => {
                issues.push(format!("{error:#}"));
                return None;
            }
        };

        if let Some(backport) = recipe_entry {
            if backport.file != resolved {
                issues.push(format!(
                    "native component {component_name} patch {} path {:?} disagrees with recipe backport {:?}",
                    patch.identity, declared_path, backport.relative_path
                ));
                return None;
            }
            if backport
                .sha256
                .as_deref()
                .is_some_and(|recipe_hash| recipe_hash != patch.sha256)
            {
                issues.push(format!(
                    "native component {component_name} patch {} sha256 disagrees with recipe backport hash",
                    patch.identity
                ));
                return None;
            }
        }
        return Some(resolved);
    }

    if let Some(backport) = recipe_entry {
        if backport
            .sha256
            .as_deref()
            .is_some_and(|recipe_hash| recipe_hash != patch.sha256)
        {
            issues.push(format!(
                "native component {component_name} patch {} sha256 disagrees with recipe backport hash",
                patch.identity
            ));
            return None;
        }
        return Some(backport.file.clone());
    }

    issues.push(format!(
        "native component {component_name} patch {} cannot be resolved to a patch file",
        patch.identity
    ));
    None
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
mod tests;
