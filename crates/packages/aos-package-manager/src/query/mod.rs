//! Read-only query commands: `apm search`, `show`, `list`, and `orphans`.
//!
//! All commands open the profile read-only and the registry caches for the
//! current platform; nothing here mutates state, so they work for
//! unprivileged callers.
//!
//! - **`search`**: substring match over names (and descriptions, unless
//!   `--names-only`) across enabled registries, or over the installed set
//!   with `--installed`.
//! - **`show`**: detailed metadata for one package, including dependency
//!   names, sysroot containment, and sysroot-lock violations. An installed
//!   package missing from every registry is still shown from profile
//!   metadata, marked unavailable.
//! - **`list`**: package table with `installed` / `upgradable` / `held` /
//!   `unavailable` status flags and the corresponding filters.
//! - **`orphans`**: installed packages whose source registry has been
//!   removed from the configuration entirely.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, bail};

use super::config::ApmConfig;
use super::profile::Profile;
use super::profile::meta::{list_meta, orphaned_by_registry};
use super::registry::{Registry, RegistrySet, store_path_hash};
use super::store;
use super::sysroot_lock;
use aos_cli_ui::output::{OutputMode, Printer};
use aos_deployment_format::inventory::InstalledPackageRecord;
use aos_registry_client::types::ProfileScope;
use aos_registry_format::consumer::{NativeArtifactMeta, PackageMeta};

// ---------------------------------------------------------------------------
// Search
// ---------------------------------------------------------------------------

/// Search package names and descriptions across all registries.
///
/// Matching is case-insensitive substring search; `names_only` restricts it
/// to names, `installed_only` searches the installed set instead, and
/// `registry_filter` limits the search to one registry. Duplicate names are
/// deduplicated with the highest-priority registry winning.
///
/// # Errors
///
/// Returns an error if the registry caches or (with `installed_only`)
/// profile metadata cannot be loaded.
pub async fn search(
    config: &ApmConfig,
    pattern: &str,
    names_only: bool,
    installed_only: bool,
    registry_filter: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let registries = load_registries(config)?;
    warn_unsynced_scope(config, printer);

    if installed_only {
        return search_installed(
            config,
            &registries,
            pattern,
            names_only,
            registry_filter,
            printer,
        )
        .await;
    }

    // Collect matches: (name, registry_name, version, description).
    let mut results: Vec<(String, String, String, String)> = Vec::new();

    for reg in registries.registries() {
        if let Some(filter) = registry_filter {
            if reg.config.name != filter {
                continue;
            }
        }

        let matches = reg.search(pattern, names_only);

        for meta in matches {
            results.push((
                meta.name.clone(),
                reg.config.name.clone(),
                meta.version.clone(),
                meta.description.clone(),
            ));
        }
    }

    // Sort by name.
    results.sort_by(|a, b| a.0.cmp(&b.0));

    // Deduplicate by name (highest priority registry wins, which comes first
    // since RegistrySet is sorted by priority descending).
    results.dedup_by(|b, a| a.0 == b.0);

    // Output.
    if printer.mode() == OutputMode::Json {
        let json_results: Vec<serde_json::Value> = results
            .iter()
            .map(|(name, registry, version, description)| {
                serde_json::json!({
                    "name": name,
                    "registry": registry,
                    "version": version,
                    "description": description,
                })
            })
            .collect();
        printer.json(&serde_json::json!(json_results));
    } else {
        for (name, registry, version, description) in &results {
            printer.plain(&format!(
                "{name} {version} [registry: {registry}] - {description}"
            ));
        }
    }

    Ok(())
}

/// `apm search --installed`: match the pattern against installed packages,
/// pulling descriptions from the source registry when still available.
async fn search_installed(
    config: &ApmConfig,
    registries: &RegistrySet,
    pattern: &str,
    names_only: bool,
    registry_filter: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let profile = Profile::open_readonly(config.scope);
    let meta_list = list_meta(&profile)?;
    let pattern_lower = pattern.to_lowercase();
    let mut results: Vec<(String, String, String, String)> = Vec::new();

    for meta in &meta_list {
        let Some(apm) = meta.apm.as_ref() else {
            continue;
        };
        if let Some(filter) = registry_filter {
            if apm.registry != filter {
                continue;
            }
        }

        let description = installed_description(registries, &apm.registry, &meta.store_path);
        let name_match = apm.name.to_lowercase().contains(&pattern_lower);
        let description_match = !names_only && description.to_lowercase().contains(&pattern_lower);
        if !name_match && !description_match {
            continue;
        }

        results.push((
            apm.name.clone(),
            apm.registry.clone(),
            apm.version.clone(),
            description,
        ));
    }

    results.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    if printer.mode() == OutputMode::Json {
        let json_results: Vec<serde_json::Value> = results
            .iter()
            .map(|(name, registry, version, description)| {
                serde_json::json!({
                    "name": name,
                    "registry": registry,
                    "version": version,
                    "description": description,
                })
            })
            .collect();
        printer.json(&serde_json::json!(json_results));
    } else {
        for (name, registry, version, description) in &results {
            printer.plain(&format!(
                "{name} {version} [registry: {registry}] - {description}"
            ));
        }
    }

    Ok(())
}

/// Description of an installed package from its source registry, or a
/// placeholder when the registry no longer offers that store path.
fn installed_description(
    registries: &RegistrySet,
    registry_name: &str,
    store_path: &str,
) -> String {
    let hash = store_path_hash(store_path);
    registries
        .get_registry(registry_name)
        .and_then(|reg| reg.get_by_hash(hash))
        .map(|meta| meta.description.clone())
        .unwrap_or_else(|| "installed package unavailable in registry".to_string())
}

// ---------------------------------------------------------------------------
// Show
// ---------------------------------------------------------------------------

/// Display detailed information about a package.
///
/// Resolution order: the named registry (with `registry_filter`) or the
/// highest-priority registry providing the package; if no registry has it
/// but it is installed, the entry is rendered from profile metadata and
/// marked unavailable.
///
/// # Errors
///
/// Returns an error if registry caches or profile metadata cannot be
/// loaded, the filter names an unknown registry, or the package is neither
/// in a registry nor installed.
pub async fn show(
    config: &ApmConfig,
    package: &str,
    registry_filter: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let registries = load_registries(config)?;
    warn_unsynced_scope(config, printer);
    let profile = Profile::open_readonly(config.scope);
    let meta_list = list_meta(&profile)?;

    if let Some(filter) = registry_filter {
        if let Some(reg) = registries.get_registry(filter) {
            if let Some(meta) = reg.get(package) {
                return show_registry_package(config, reg, meta, &meta_list, printer);
            }
        }

        if let Some(installed) = find_installed_package(&meta_list, package, Some(filter)) {
            return show_installed_unavailable(installed, &meta_list, config.scope, printer).await;
        }

        if registries.get_registry(filter).is_none() {
            bail!("registry '{filter}' not found");
        }
        bail!("package '{package}' not found in registry '{filter}'");
    }

    if let Some((reg, meta)) = registries.resolve(package) {
        show_registry_package(config, reg, meta, &meta_list, printer)
    } else if let Some(installed) = find_installed_package(&meta_list, package, None) {
        show_installed_unavailable(installed, &meta_list, config.scope, printer).await
    } else {
        bail!("package '{package}' not found in any registry")
    }
}

/// Render `apm show` for a package backed by a registry entry, including
/// install state, dependency names, sysroot info, and (when installed)
/// sysroot-lock violations.
fn show_registry_package(
    config: &ApmConfig,
    reg: &Registry,
    meta: &PackageMeta,
    meta_list: &[InstalledPackageRecord],
    printer: &Printer,
) -> Result<()> {
    let registry_name = reg.config.name.clone();

    // Check if installed.
    let pkg_hash = store_path_hash(&meta.store_path).to_string();
    let installed_meta = meta_list
        .iter()
        .find(|m| store_path_hash(&m.store_path) == pkg_hash);

    let is_installed = installed_meta.is_some();
    let documentation_hint = meta.module_documentation.as_ref().map(|_| {
        documentation_hint(
            &meta.name,
            config.scope,
            installed_meta.is_some_and(|installed| {
                installed
                    .apm
                    .as_ref()
                    .is_some_and(|apm| apm.module_documentation.is_some())
            }),
        )
    });

    // Resolve dependency names from references.
    let dep_names = resolve_dependency_names(meta, reg);

    let nar_size_str = format_size(meta.nar_size);
    if printer.mode() == OutputMode::Json {
        let json_obj = serde_json::json!({
            "name": meta.name,
            "version": meta.version,
            "registry": registry_name,
            "description": meta.description,
            "homepage": meta.homepage,
            "license": meta.license,
            "platform": meta.platform,
            "installed": is_installed,
            "store_path": meta.store_path,
            "nar_size": meta.nar_size,
            "nar_size_human": nar_size_str,
            "dependencies": dep_names,
            "source_drv": meta.source_drv,
            "maintainer": meta.maintainer,
            "documentation": artifact_availability(meta.module_documentation.as_ref()),
            "deployment": artifact_availability(meta.deployment.as_ref()),
            "qualification": artifact_availability(meta.qualification.as_ref()),
            "documentation_hint": documentation_hint,
        });
        printer.json(&json_obj);
    } else {
        printer.kv("Package", &meta.name);
        printer.kv("Version", &meta.version);
        printer.kv("Registry", &registry_name);
        printer.kv("Description", &meta.description);
        if let Some(ref homepage) = meta.homepage {
            printer.kv("Homepage", homepage);
        }
        printer.kv("License", &meta.license);
        printer.kv("Platform", &meta.platform);
        printer.kv("Installed", if is_installed { "yes" } else { "no" });
        printer.kv("Store path", &meta.store_path);
        printer.kv("NAR size", &nar_size_str);
        if dep_names.is_empty() {
            printer.kv("Dependencies", "(none)");
        } else {
            printer.kv("Dependencies", &dep_names.join(", "));
        }
        printer.kv("Source drv", &meta.source_drv);
        printer.kv("Maintainer", &meta.maintainer);
        print_document_authority(
            printer,
            meta.module_documentation.as_ref(),
            meta.deployment.as_ref(),
            meta.qualification.as_ref(),
            documentation_hint.as_deref(),
        );
        // Show sysroot-specific information.
        crate::sysroot_info::show_sysroot_info(meta, printer);

        // Show sysroot-lock violations if installed.
        if is_installed {
            if let Some((sysroot_refs, _sys_name, _sys_version)) =
                sysroot_lock::get_sysroot_references(config)?
            {
                let lookup = sysroot_lock::build_registry_lookup(config)?;
                let pkg_refs: Vec<String> = meta
                    .references
                    .iter()
                    .cloned()
                    .chain(std::iter::once(
                        store_path_hash(&meta.store_path).to_string(),
                    ))
                    .collect();
                let violations =
                    sysroot_lock::check_sysroot_lock(&sysroot_refs, &pkg_refs, &lookup);
                if !violations.is_empty() {
                    printer.kv("Sysroot-lock violations", "");
                    for v in &violations {
                        printer.plain(&format!(
                            "  {:<16} sysroot: {:<12}  installed: {}",
                            v.name, v.sysroot_version, v.package_version,
                        ));
                    }
                }
            }
        }
    }

    Ok(())
}

/// Render `apm show` for an installed package no registry offers anymore,
/// using profile metadata and the live store's reference graph for
/// dependency names.
async fn show_installed_unavailable(
    installed: &InstalledPackageRecord,
    meta_list: &[InstalledPackageRecord],
    scope: ProfileScope,
    printer: &Printer,
) -> Result<()> {
    let apm = installed
        .apm
        .as_ref()
        .context("installed metadata is missing APM package state")?;
    let dep_names = installed_dependency_names(installed, meta_list).await?;
    let documentation_hint = apm
        .module_documentation
        .as_ref()
        .map(|_| documentation_hint(&apm.name, scope, true));

    if printer.mode() == OutputMode::Json {
        let json_obj = serde_json::json!({
            "name": apm.name,
            "version": apm.version,
            "registry": apm.registry,
            "description": "installed package unavailable in registry",
            "homepage": null,
            "license": null,
            "platform": null,
            "installed": true,
            "unavailable": true,
            "store_path": installed.store_path,
            "nar_size": null,
            "nar_size_human": null,
            "dependencies": dep_names,
            "source_drv": null,
            "maintainer": null,
            "documentation": artifact_availability(apm.module_documentation.as_ref()),
            "deployment": artifact_availability(apm.deployment.as_ref()),
            "qualification": artifact_availability(apm.qualification.as_ref()),
            "documentation_hint": documentation_hint,
        });
        printer.json(&json_obj);
    } else {
        printer.kv("Package", &apm.name);
        printer.kv("Version", &apm.version);
        printer.kv("Registry", &apm.registry);
        printer.kv("Status", "installed, unavailable in registry");
        printer.kv("Description", "installed package unavailable in registry");
        printer.kv("Installed", "yes");
        printer.kv("Store path", &installed.store_path);
        if dep_names.is_empty() {
            printer.kv("Dependencies", "(none)");
        } else {
            printer.kv("Dependencies", &dep_names.join(", "));
        }
        print_document_authority(
            printer,
            apm.module_documentation.as_ref(),
            apm.deployment.as_ref(),
            apm.qualification.as_ref(),
            documentation_hint.as_deref(),
        );
    }

    Ok(())
}

fn artifact_availability(metadata: Option<&NativeArtifactMeta>) -> serde_json::Value {
    metadata.map_or_else(
        || serde_json::json!({"available": false}),
        |metadata| {
            serde_json::json!({
                "available": true,
                "store_path": metadata.store_path,
                "document_sha256": metadata.document_sha256,
                "nar_hash": metadata.nar_hash,
            })
        },
    )
}

fn documentation_hint(package: &str, scope: ProfileScope, installed: bool) -> String {
    let command = match scope {
        ProfileScope::User => format!("apm docs show {package}"),
        ProfileScope::System => format!("apm docs show {package} --system"),
    };
    if installed {
        command
    } else {
        format!("install the package, then run `{command}`")
    }
}

fn print_document_authority(
    printer: &Printer,
    documentation: Option<&NativeArtifactMeta>,
    deployment: Option<&NativeArtifactMeta>,
    qualification: Option<&NativeArtifactMeta>,
    hint: Option<&str>,
) {
    for (label, artifact) in [
        ("Documentation", documentation),
        ("Deployment", deployment),
        ("Qualification", qualification),
    ] {
        printer.kv(
            label,
            if artifact.is_some() {
                "available"
            } else {
                "unavailable"
            },
        );
        if let Some(artifact) = artifact {
            printer.kv(&format!("{label} document"), &artifact.document_sha256);
        }
    }
    if let Some(hint) = hint {
        printer.kv("Documentation hint", hint);
    }
}

/// Dependency display names for an installed package: direct store
/// references mapped to installed package names, falling back to the raw
/// store-path hash for unknown references.
async fn installed_dependency_names(
    installed: &InstalledPackageRecord,
    meta_list: &[InstalledPackageRecord],
) -> Result<Vec<String>> {
    let root_hash = store_path_hash(&installed.store_path);
    let installed_by_hash: HashMap<String, String> = meta_list
        .iter()
        .filter_map(|meta| {
            let apm = meta.apm.as_ref()?;
            Some((
                store_path_hash(&meta.store_path).to_string(),
                apm.name.clone(),
            ))
        })
        .collect();
    let refs = store::direct_references(&installed.store_path).await?;
    Ok(refs
        .iter()
        .map(|path| store_path_hash(path).to_string())
        .filter(|hash| hash != root_hash)
        .map(|hash| installed_by_hash.get(&hash).cloned().unwrap_or(hash))
        .collect())
}

/// Find an installed package by APM name, optionally restricted to one
/// source registry.
fn find_installed_package<'a>(
    meta_list: &'a [InstalledPackageRecord],
    package: &str,
    registry_filter: Option<&str>,
) -> Option<&'a InstalledPackageRecord> {
    meta_list.iter().find(|meta| {
        let Some(apm) = meta.apm.as_ref() else {
            return false;
        };
        apm.name == package
            && registry_filter
                .map(|filter| apm.registry == filter)
                .unwrap_or(true)
    })
}

// ---------------------------------------------------------------------------
// List
// ---------------------------------------------------------------------------


mod list;
#[cfg(test)]
mod tests;

pub use list::{format_size, list, orphans, resolve_dependency_names};
pub(crate) use list::warn_unsynced_scope;
use list::load_registries;
