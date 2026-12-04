//! Dependency-inspection commands: `apm depends`, `rdepends`, `policy`,
//! and `files`.
//!
//! - **`depends`**: render a package's dependency graph as a tree. For
//!   registry packages the graph comes from precomputed closure files
//!   (falling back to `references` fields); for installed-only packages it
//!   is walked live from the store via `nix-store -q --references`.
//! - **`rdepends`**: the reverse query — which *installed* packages have the
//!   target anywhere in their closure. Uses closure files for O(1)
//!   membership, then registry reference traversal, then a live
//!   `nix-store -qR` walk as last resort.
//! - **`policy`**: apt-style version table — installed version(s),
//!   candidate, and every available version across registries by priority,
//!   including installed versions no longer available anywhere.
//! - **`files`**: list the files inside an installed package's store path.
//!
//! All tree builders deduplicate by store-path hash and break reference
//! cycles by emitting a leaf node instead of recursing.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;

use anyhow::{Context, Result, bail};

use super::config::ApmConfig;
use super::profile::Profile;
use super::profile::meta;
use super::registry::{RegistrySet, store_path_hash};
use super::store;
use aos_cli_ui::format_size;
use aos_cli_ui::output::{OutputMode, Printer};
use aos_deployment_format::inventory::InstalledPackageRecord;
use aos_registry_format::consumer::PackageMeta;

// ---------------------------------------------------------------------------
// Dependency tree node
// ---------------------------------------------------------------------------

/// A node in the dependency tree built from store path references.
struct DepNode {
    name: String,
    version: String,
    store_hash: String,
    children: Vec<DepNode>,
}

impl DepNode {
    /// Recursively render the node for JSON output mode.
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "name": &self.name,
            "version": &self.version,
            "store_hash": &self.store_hash,
            "children": self.children.iter().map(DepNode::to_json).collect::<Vec<_>>(),
        })
    }
}

/// Identity of one installed package, indexed by store-path hash when
/// building installed-only dependency trees.
#[derive(Clone)]
struct InstalledPackageRef {
    name: String,
    version: String,
    registry: String,
    store_path: String,
}

// ---------------------------------------------------------------------------
// Public commands
// ---------------------------------------------------------------------------

/// `apm depends <package>` -- walk store references and display as a tree.
///
/// Uses precomputed closure files when available for the dependency graph.
/// Falls back to walking `references` fields when no closure file exists.
/// A package that is installed (or absent from every registry) is rendered
/// from the live store's reference graph instead.
///
/// # Errors
///
/// Returns an error if registry caches or profile metadata cannot be
/// loaded, if `package` is neither installed nor in any registry, or if a
/// live `nix-store` reference query fails.
pub async fn depends(config: &ApmConfig, package: &str, printer: &Printer) -> Result<()> {
    let registries = load_registries(config)?;
    crate::query::warn_unsynced_scope(config, printer);
    let profile = Profile::open_readonly(config.scope);
    let installed = meta::list_meta(&profile)?;

    if has_installed_package(package, &installed) {
        return depends_installed(package, &installed, printer).await;
    }

    let Some((reg, meta)) = registries.resolve(package) else {
        return depends_installed(package, &installed, printer).await;
    };

    let registry_name = reg.config.name.clone();
    let hash = store_path_hash(&meta.store_path);
    let store_graph = registries
        .store_map_in(&registry_name)
        .filter(|m| m.is_present());

    let mut visited = HashSet::new();
    let mut ancestors = HashSet::new();
    let root = build_dep_tree(
        meta,
        &registry_name,
        &registries,
        store_graph,
        &mut visited,
        &mut ancestors,
    );

    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "package": package,
            "registry": registry_name,
            "installed": false,
            "tree": root.to_json(),
            "unique_store_paths": visited.len(),
            "closure_size": meta.closure_size,
        }));
        return Ok(());
    }

    // Print root line.
    printer.plain(&format!(
        "{} ({}){}",
        root.name,
        root.version,
        format_registry_or_ref(&registry_name, hash),
    ));

    // Print children with tree-drawing characters.
    let child_count = root.children.len();
    for (i, child) in root.children.iter().enumerate() {
        let is_last = i == child_count - 1;
        print_tree(child, "", is_last, printer);
    }

    // Summary line.
    let total_size = meta.closure_size;
    let size_str = format_size(total_size);
    printer.plain(&format!(
        "\n{} unique store paths in closure ({} total).",
        visited.len(),
        size_str,
    ));

    Ok(())
}

/// `apm rdepends <package>` -- find installed packages whose closure
/// includes the given package.
///
/// Uses precomputed closure files for O(1) membership checks when available.
/// Falls back to recursive `references` traversal otherwise.
///
/// The target may be matched by any installed version's store hash; when
/// the package is not installed, the registry candidate's hash is used.
///
/// # Errors
///
/// Returns an error if registry caches or profile metadata cannot be
/// loaded, or if `package` is neither installed nor in any registry.
pub async fn rdepends(config: &ApmConfig, package: &str, printer: &Printer) -> Result<()> {
    let registries = load_registries(config)?;
    crate::query::warn_unsynced_scope(config, printer);

    let profile = Profile::open_readonly(config.scope);
    let installed = meta::list_meta(&profile)?;
    let (target_hashes, target_versions) =
        rdepends_target_hashes(package, &registries, &installed)?;

    let mut dependents: Vec<(String, String)> = Vec::new();

    for inst in &installed {
        let apm = match &inst.apm {
            Some(a) => a,
            None => continue,
        };

        // Skip the target package itself.
        if apm.name == package {
            continue;
        }

        let inst_hash = store_path_hash(&inst.store_path);

        // Walk the store/ graph edges when present (O(closure) membership).
        // Only treat the graph as authoritative for packages whose store
        // record actually exists: if `inst_hash` is absent (e.g. its record
        // was pruned by `apr unpublish` while the package is still installed),
        // fall through to the resolve/local-closure fallbacks below instead of
        // silently reporting no dependents.
        if let Some(graph) = registries
            .store_map_in(&apm.registry)
            .filter(|m| m.is_present())
            .filter(|m| m.get(inst_hash).is_some())
        {
            let mut seen = HashSet::new();
            let mut stack = vec![inst_hash.to_string()];
            let mut found = false;
            while let Some(h) = stack.pop() {
                if !seen.insert(h.clone()) {
                    continue;
                }
                if target_hashes.contains(&h) {
                    found = true;
                    break;
                }
                stack.extend(graph.direct_deps(&h));
            }
            if found {
                dependents.push((apm.name.clone(), apm.version.clone()));
            }
            continue;
        }

        // Fall back to recursive references traversal.
        if let Some(pkg_meta) = registries.resolve_hash_in(&apm.registry, inst_hash) {
            if closure_contains_any(pkg_meta, &apm.registry, &registries, &target_hashes) {
                dependents.push((apm.name.clone(), apm.version.clone()));
            }
            continue;
        }

        if installed_closure_contains_any(inst, &target_hashes)
            .await
            .unwrap_or(false)
        {
            dependents.push((apm.name.clone(), apm.version.clone()));
        }
    }
    dependents.sort();

    if printer.mode() == OutputMode::Json {
        let dependents_json = dependents
            .iter()
            .map(|(name, version)| {
                serde_json::json!({
                    "name": name,
                    "version": version,
                })
            })
            .collect::<Vec<_>>();
        let mut target_hashes = target_hashes.into_iter().collect::<Vec<_>>();
        target_hashes.sort();
        printer.json(&serde_json::json!({
            "package": package,
            "target_versions": target_versions,
            "target_hashes": target_hashes,
            "dependents": dependents_json,
        }));
        return Ok(());
    }

    if dependents.is_empty() {
        printer.info(&format!(
            "{package} ({target_versions}) is not required by any installed package.",
        ));
    } else {
        printer.plain(&format!("{package} ({target_versions}) is required by:"));
        for (name, version) in &dependents {
            printer.plain(&format!("  {name} ({version})"));
        }
    }

    Ok(())
}

/// `apm policy <package>` -- show available versions across registries.
///
/// Prints the installed version(s), the install candidate (the highest
/// priority registry's entry), the full version table, and any installed
/// versions that are no longer available from any registry.
///
/// # Errors
///
/// Returns an error if registry caches or profile metadata cannot be
/// loaded, or if `package` is neither installed nor in any registry.
pub async fn policy(config: &ApmConfig, package: &str, printer: &Printer) -> Result<()> {
    let registries = load_registries(config)?;
    crate::query::warn_unsynced_scope(config, printer);

    // Check installed version.
    let profile = Profile::open_readonly(config.scope);
    let installed = meta::list_meta(&profile)?;
    let installed_version = policy_installed_versions(package, &installed);
    let versions = registries.all_versions(package);
    if versions.is_empty() && installed_version.is_none() {
        bail!("package not found in any registry: {package}");
    }
    let unavailable_installed = policy_unavailable_installed(package, &installed, &versions);

    // Candidate = first entry (highest priority).
    let candidate_version = versions.first().map(|(_, meta)| meta.version.as_str());

    if printer.mode() == OutputMode::Json {
        let versions_json = versions
            .iter()
            .map(|(reg, meta)| {
                serde_json::json!({
                    "version": &meta.version,
                    "priority": reg.config.priority,
                    "registry": &reg.config.name,
                    "installed": policy_candidate_is_installed(
                        package,
                        &reg.config.name,
                        meta,
                        &installed,
                    ),
                })
            })
            .collect::<Vec<_>>();
        let unavailable_json = unavailable_installed
            .iter()
            .map(|(version, registry)| {
                serde_json::json!({
                    "version": version,
                    "registry": registry,
                })
            })
            .collect::<Vec<_>>();

        printer.json(&serde_json::json!({
            "package": package,
            "installed": installed_version,
            "candidate": candidate_version,
            "versions": versions_json,
            "unavailable_installed": unavailable_json,
        }));
        return Ok(());
    }

    let candidate_version = candidate_version.unwrap_or("(none)");

    printer.plain(&format!("{package}:"));
    match &installed_version {
        Some(v) => printer.plain(&format!("  Installed: {v}")),
        None => printer.plain("  Installed: (none)"),
    }
    printer.plain(&format!("  Candidate: {candidate_version}"));
    printer.plain("  Version table:");

    for (reg, meta) in &versions {
        let marker = if policy_candidate_is_installed(package, &reg.config.name, meta, &installed) {
            " ***"
        } else {
            "    "
        };
        printer.plain(&format!(
            "{} {}  {}  {}",
            marker, meta.version, reg.config.priority, reg.config.name,
        ));
    }

    for (version, registry_name) in &unavailable_installed {
        printer.plain(&format!(
            " *** {version}  -  {registry_name} (installed, unavailable)"
        ));
    }

    Ok(())
}

/// `apm files <package>` -- list files in the package's store path.
///
/// # Errors
///
/// Returns an error if `package` is not installed, the store path no longer
/// exists (e.g. garbage collected), or the directory walk fails.
pub async fn files(config: &ApmConfig, package: &str, printer: &Printer) -> Result<()> {
    let profile = Profile::open_readonly(config.scope);
    let installed = meta::list_meta(&profile)?;

    let store_path = installed
        .iter()
        .filter_map(|m| {
            m.apm
                .as_ref()
                .filter(|a| a.name == package)
                .map(|_| m.store_path.as_str())
        })
        .next()
        .ok_or_else(|| anyhow::anyhow!("package not installed: {package}"))?;

    let path = Path::new(store_path);
    if !path.exists() {
        bail!(
            "store path does not exist: {store_path}\n\
             (the package may have been garbage collected)"
        );
    }

    let mut file_list = Vec::new();
    walk_dir(path, path, &mut file_list)?;
    file_list.sort();

    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!(file_list));
        return Ok(());
    }

    for f in &file_list {
        printer.plain(f);
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------


mod tree;
#[cfg(test)]
mod tests;

use tree::*;
