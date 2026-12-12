//! Native component version, lockfile, and security-patch integrity verification.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::super::ComponentStatus;
use super::super::nix_recipe::{RecipeBackport, parse_nix_backports, read_nix_literal_version};
use super::{
    NativeComponentFile, NativePatchFile, is_lower_hex_sha256, load_cargo_lock_packages,
    resolve_repo_relative_path, sha256_file_hex,
};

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
