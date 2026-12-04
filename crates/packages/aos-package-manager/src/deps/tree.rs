//! Dependency tree construction, reverse-dependency lookup, and directory walking.

use super::*;

/// Load enabled registries from config.
pub(super) fn load_registries(config: &ApmConfig) -> Result<RegistrySet> {
    crate::install::load_registries(config)
}

/// Collect the store-path hashes identifying the rdepends target: every
/// installed version's hash, or (when not installed) the registry
/// candidate's hash. Also returns a display string of the version(s).
pub(super) fn rdepends_target_hashes(
    package: &str,
    registries: &RegistrySet,
    installed: &[InstalledPackageRecord],
) -> Result<(HashSet<String>, String)> {
    let mut hashes = HashSet::new();
    let mut versions = BTreeSet::new();

    for inst in installed {
        let Some(apm) = inst.apm.as_ref() else {
            continue;
        };
        if apm.name != package {
            continue;
        }

        hashes.insert(store_path_hash(&inst.store_path).to_string());
        versions.insert(apm.version.clone());
    }

    if !hashes.is_empty() {
        return Ok((hashes, versions.into_iter().collect::<Vec<_>>().join(", ")));
    }

    let (_, target_meta) = registries
        .resolve(package)
        .ok_or_else(|| anyhow::anyhow!("package not found in any registry: {package}"))?;
    hashes.insert(store_path_hash(&target_meta.store_path).to_string());
    Ok((hashes, target_meta.version.clone()))
}

/// `apm depends` for an installed package: build the tree from the live
/// store's reference graph, restricted to installed packages (unknown refs
/// become `unknown` leaves).
pub(super) async fn depends_installed(
    package: &str,
    installed: &[InstalledPackageRecord],
    printer: &Printer,
) -> Result<()> {
    let installed_by_hash = installed_apm_by_hash(installed);
    let root = installed_by_hash
        .values()
        .find(|entry| entry.name == package)
        .cloned()
        .with_context(|| {
            format!("package not found in any registry or installed profile: {package}")
        })?;
    let root_hash = store_path_hash(&root.store_path).to_string();
    let refs_by_hash = installed_direct_refs(&root_hash, &installed_by_hash).await?;

    let mut visited = HashSet::new();
    let mut ancestors = HashSet::new();
    let tree = build_installed_dep_tree(
        &root_hash,
        &refs_by_hash,
        &installed_by_hash,
        &mut visited,
        &mut ancestors,
    );

    if printer.mode() == OutputMode::Json {
        printer.json(&serde_json::json!({
            "package": package,
            "registry": &root.registry,
            "installed": true,
            "tree": tree.to_json(),
            "unique_store_paths": visited.len(),
        }));
        return Ok(());
    }

    printer.plain(&format!(
        "{} ({}){}",
        tree.name,
        tree.version,
        format_installed_registry_ref(&root.registry)
    ));

    let child_count = tree.children.len();
    for (i, child) in tree.children.iter().enumerate() {
        let is_last = i == child_count - 1;
        print_tree(child, "", is_last, printer);
    }

    printer.plain(&format!(
        "\n{} unique store paths in installed dependency tree.",
        visited.len(),
    ));

    Ok(())
}

/// BFS over `nix-store -q --references` starting at `root_hash`, collecting
/// each reachable installed package's direct reference hashes. Only hashes
/// belonging to installed packages are expanded further.
pub(super) async fn installed_direct_refs(
    root_hash: &str,
    installed_by_hash: &HashMap<String, InstalledPackageRef>,
) -> Result<HashMap<String, Vec<String>>> {
    let mut refs_by_hash = HashMap::new();
    let mut queued = HashSet::from([root_hash.to_string()]);
    let mut queue = VecDeque::from([root_hash.to_string()]);

    while let Some(hash) = queue.pop_front() {
        let Some(installed) = installed_by_hash.get(&hash) else {
            continue;
        };

        let refs = store::direct_references(&installed.store_path).await?;
        let mut ref_hashes = Vec::new();
        for ref_hash in refs
            .iter()
            .map(|path| store_path_hash(path).to_string())
            .filter(|ref_hash| ref_hash != &hash)
        {
            if installed_by_hash.contains_key(&ref_hash) && queued.insert(ref_hash.clone()) {
                queue.push_back(ref_hash.clone());
            }
            ref_hashes.push(ref_hash);
        }
        refs_by_hash.insert(hash.clone(), ref_hashes);
    }

    Ok(refs_by_hash)
}

/// Whether an installed path's live closure (`nix-store -qR`) contains any
/// of the target hashes — the last-resort rdepends membership check.
pub(super) async fn installed_closure_contains_any(
    installed: &InstalledPackageRecord,
    target_hashes: &HashSet<String>,
) -> Result<bool> {
    let paths = store::closure_paths(&installed.store_path).await?;
    Ok(paths
        .iter()
        .map(|path| store_path_hash(path))
        .any(|hash| target_hashes.contains(hash)))
}

/// Index installed packages (those with APM metadata) by store-path hash.
pub(super) fn installed_apm_by_hash(
    installed: &[InstalledPackageRecord],
) -> HashMap<String, InstalledPackageRef> {
    installed
        .iter()
        .filter_map(|inst| {
            let apm = inst.apm.as_ref()?;
            Some((
                store_path_hash(&inst.store_path).to_string(),
                InstalledPackageRef {
                    name: apm.name.clone(),
                    version: apm.version.clone(),
                    registry: apm.registry.clone(),
                    store_path: inst.store_path.clone(),
                },
            ))
        })
        .collect()
}

/// Whether any profile metadata entry names this package.
pub(super) fn has_installed_package(package: &str, installed: &[InstalledPackageRecord]) -> bool {
    installed.iter().any(|inst| {
        inst.apm
            .as_ref()
            .map(|apm| apm.name == package)
            .unwrap_or(false)
    })
}

/// Comma-joined sorted list of installed versions of `package`, if any.
pub(super) fn policy_installed_versions(
    package: &str,
    installed: &[InstalledPackageRecord],
) -> Option<String> {
    let mut versions = BTreeSet::new();

    for inst in installed {
        let Some(apm) = inst.apm.as_ref() else {
            continue;
        };
        if apm.name == package {
            versions.insert(apm.version.clone());
        }
    }

    if versions.is_empty() {
        None
    } else {
        Some(versions.into_iter().collect::<Vec<_>>().join(", "))
    }
}

/// Recursively build the installed-only dependency tree from precollected
/// direct references. `ancestors` is the DFS path used to cut cycles
/// (cycle members become leaves); hashes without installed metadata render
/// as `unknown` nodes.
pub(super) fn build_installed_dep_tree(
    hash: &str,
    refs_by_hash: &HashMap<String, Vec<String>>,
    installed_by_hash: &HashMap<String, InstalledPackageRef>,
    visited: &mut HashSet<String>,
    ancestors: &mut HashSet<String>,
) -> DepNode {
    visited.insert(hash.to_string());
    ancestors.insert(hash.to_string());

    let mut children = Vec::new();
    for ref_hash in refs_by_hash.get(hash).into_iter().flatten() {
        visited.insert(ref_hash.clone());
        if ancestors.contains(ref_hash) {
            children.push(installed_dep_leaf(ref_hash, installed_by_hash));
        } else if installed_by_hash.contains_key(ref_hash) {
            children.push(build_installed_dep_tree(
                ref_hash,
                refs_by_hash,
                installed_by_hash,
                visited,
                ancestors,
            ));
        } else {
            children.push(DepNode {
                name: "unknown".to_string(),
                version: String::new(),
                store_hash: ref_hash.clone(),
                children: Vec::new(),
            });
        }
    }

    ancestors.remove(hash);

    let Some(installed) = installed_by_hash.get(hash) else {
        return DepNode {
            name: "unknown".to_string(),
            version: String::new(),
            store_hash: hash.to_string(),
            children,
        };
    };

    DepNode {
        name: installed.name.clone(),
        version: installed.version.clone(),
        store_hash: hash.to_string(),
        children,
    }
}

/// Childless tree node for `hash`, named from installed metadata when known.
pub(super) fn installed_dep_leaf(
    hash: &str,
    installed_by_hash: &HashMap<String, InstalledPackageRef>,
) -> DepNode {
    if let Some(installed) = installed_by_hash.get(hash) {
        DepNode {
            name: installed.name.clone(),
            version: installed.version.clone(),
            store_hash: hash.to_string(),
            children: Vec::new(),
        }
    } else {
        DepNode {
            name: "unknown".to_string(),
            version: String::new(),
            store_hash: hash.to_string(),
            children: Vec::new(),
        }
    }
}

/// Whether a registry candidate's exact store path is what is installed
/// (same name, registry, and store-path hash).
pub(super) fn policy_candidate_is_installed(
    package: &str,
    registry_name: &str,
    candidate: &PackageMeta,
    installed: &[InstalledPackageRecord],
) -> bool {
    let candidate_hash = store_path_hash(&candidate.store_path);

    installed.iter().any(|inst| {
        let Some(apm) = inst.apm.as_ref() else {
            return false;
        };
        apm.name == package
            && apm.registry == registry_name
            && store_path_hash(&inst.store_path) == candidate_hash
    })
}

/// Installed `(version, registry)` pairs of `package` whose store paths are
/// no longer offered by any registry (e.g. superseded or de-listed).
pub(super) fn policy_unavailable_installed(
    package: &str,
    installed: &[InstalledPackageRecord],
    versions: &[(&crate::registry::Registry, &PackageMeta)],
) -> Vec<(String, String)> {
    let available_sources: HashSet<(String, String)> = versions
        .iter()
        .map(|(reg, meta)| {
            (
                reg.config.name.clone(),
                store_path_hash(&meta.store_path).to_string(),
            )
        })
        .collect();
    let mut unavailable = BTreeSet::new();

    for inst in installed {
        let Some(apm) = inst.apm.as_ref() else {
            continue;
        };
        if apm.name != package {
            continue;
        }

        let installed_source = (
            apm.registry.clone(),
            store_path_hash(&inst.store_path).to_string(),
        );
        if !available_sources.contains(&installed_source) {
            unavailable.insert((apm.version.clone(), apm.registry.clone()));
        }
    }

    unavailable.into_iter().collect()
}

/// Build a dependency tree recursively.
///
/// When a `store/` graph is provided, uses its dependency edges for direct
/// deps. Otherwise falls back to `meta.references` (legacy registries).
///
/// `visited` tracks all unique store path hashes seen (for counting).
/// `ancestors` tracks the current recursion path (for cycle detection).
pub(super) fn build_dep_tree(
    meta: &PackageMeta,
    registry_name: &str,
    registries: &RegistrySet,
    store_graph: Option<&aos_registry_client::registry::store::StoreMap>,
    visited: &mut HashSet<String>,
    ancestors: &mut HashSet<String>,
) -> DepNode {
    let hash = store_path_hash(&meta.store_path).to_string();
    visited.insert(hash.clone());
    ancestors.insert(hash.clone());

    // Get direct deps from the store/ graph if available, else from references.
    let direct_deps: Vec<String> = match store_graph {
        Some(graph) => graph.direct_deps(&hash),
        None => meta.references.clone(),
    };

    let mut children = Vec::new();
    for ref_hash in &direct_deps {
        if let Some(ref_meta) = registries.resolve_hash_in(registry_name, ref_hash) {
            let child_hash = store_path_hash(&ref_meta.store_path).to_string();
            visited.insert(child_hash.clone());
            if ancestors.contains(&child_hash) {
                // Cycle detected -- emit a leaf node, don't recurse.
                children.push(DepNode {
                    name: ref_meta.name.clone(),
                    version: ref_meta.version.clone(),
                    store_hash: child_hash,
                    children: Vec::new(),
                });
            } else {
                children.push(build_dep_tree(
                    ref_meta,
                    registry_name,
                    registries,
                    store_graph,
                    visited,
                    ancestors,
                ));
            }
        } else {
            visited.insert(ref_hash.clone());
            children.push(DepNode {
                name: "unknown".to_string(),
                version: String::new(),
                store_hash: ref_hash.clone(),
                children: Vec::new(),
            });
        }
    }

    ancestors.remove(&hash);

    DepNode {
        name: meta.name.clone(),
        version: meta.version.clone(),
        store_hash: hash,
        children,
    }
}

/// Print a dependency tree node with box-drawing characters.
pub(super) fn print_tree(node: &DepNode, prefix: &str, is_last: bool, printer: &Printer) {
    let connector = if is_last {
        "\u{2514}\u{2500}\u{2500}"
    } else {
        "\u{251c}\u{2500}\u{2500}"
    };
    let version_part = if node.version.is_empty() {
        String::new()
    } else {
        format!(" ({})", node.version)
    };

    printer.plain(&format!(
        "{prefix}{connector} {}{version_part}{}",
        node.name,
        format_store_ref(&node.store_hash),
    ));

    let child_prefix = if is_last {
        format!("{prefix}    ")
    } else {
        format!("{prefix}\u{2502}   ")
    };

    let child_count = node.children.len();
    for (i, child) in node.children.iter().enumerate() {
        let child_is_last = i == child_count - 1;
        print_tree(child, &child_prefix, child_is_last, printer);
    }
}

/// Format a store ref annotation for display.
pub(super) fn format_store_ref(hash: &str) -> String {
    let short = if hash.len() > 8 { &hash[..8] } else { hash };
    format!("                     (store ref: {short})")
}

/// Format registry or ref annotation for the root package.
pub(super) fn format_registry_or_ref(registry_name: &str, _hash: &str) -> String {
    format!("                     [{registry_name}]")
}

/// Format the root annotation for an installed package's tree.
pub(super) fn format_installed_registry_ref(registry_name: &str) -> String {
    format!("                     [{registry_name}, installed]")
}

/// Check whether a package's transitive closure contains a target hash.
pub(super) fn closure_contains_any(
    meta: &PackageMeta,
    registry_name: &str,
    registries: &RegistrySet,
    target_hashes: &HashSet<String>,
) -> bool {
    let mut visited = HashSet::new();
    closure_contains_any_inner(meta, registry_name, registries, target_hashes, &mut visited)
}

/// DFS over registry `references`, short-circuiting on a target hit;
/// `visited` prevents revisiting shared subgraphs.
pub(super) fn closure_contains_any_inner(
    meta: &PackageMeta,
    registry_name: &str,
    registries: &RegistrySet,
    target_hashes: &HashSet<String>,
    visited: &mut HashSet<String>,
) -> bool {
    for ref_hash in &meta.references {
        if target_hashes.contains(ref_hash) {
            return true;
        }
        if visited.contains(ref_hash) {
            continue;
        }
        visited.insert(ref_hash.clone());

        if let Some(ref_meta) = registries.resolve_hash_in(registry_name, ref_hash) {
            if closure_contains_any_inner(
                ref_meta,
                registry_name,
                registries,
                target_hashes,
                visited,
            ) {
                return true;
            }
        }
    }
    false
}

/// Recursively walk a directory, collecting file paths relative to the root.
pub(super) fn walk_dir(root: &Path, current: &Path, files: &mut Vec<String>) -> Result<()> {
    let entries = std::fs::read_dir(current)
        .map_err(|e| anyhow::anyhow!("reading directory {}: {e}", current.display()))?;

    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let relative = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .to_string();

        let file_type = entry
            .file_type()
            .with_context(|| format!("reading file type for {}", path.display()))?;

        if file_type.is_dir() {
            walk_dir(root, &path, files)?;
        } else {
            files.push(relative);
        }
    }

    Ok(())
}


// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

