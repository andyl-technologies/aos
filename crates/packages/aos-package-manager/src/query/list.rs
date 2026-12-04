//! Installed-package listing, orphan discovery, and status formatting.

use super::*;

/// List packages across registries with optional filters.
///
/// Each entry shows `name/registry version [status]`, where status combines
/// `installed`, `upgradable: <version>`, `held`, sysroot-lock violations,
/// and `unavailable` (installed but no longer in its registry). The default
/// available-package view deduplicates names by registry priority; the
/// filtered views (`installed_only`, `upgradable_only`, `held_only`) do not,
/// so state on lower-priority registries stays visible.
///
/// # Errors
///
/// Returns an error if the registry caches or profile metadata cannot be
/// loaded.
pub async fn list(
    config: &ApmConfig,
    installed_only: bool,
    upgradable_only: bool,
    held_only: bool,
    registry_filter: Option<&str>,
    printer: &Printer,
) -> Result<()> {
    let registries = load_registries(config)?;
    warn_unsynced_scope(config, printer);

    // Load profile metadata for install/upgrade/held checks.
    let profile = Profile::open_readonly(config.scope);
    let meta_list = list_meta(&profile)?;
    let running_sysroot = if config.scope == ProfileScope::System {
        crate::sysroot_info::running_image_generation()
            .ok()
            .map(|generation| (generation.package_name, generation.version))
    } else {
        None
    };

    // Installed state belongs to the registry that supplied the package. The
    // same package name can exist in multiple registries with different store
    // paths, versions, and priority.
    let installed_by_source_map = installed_by_source(&meta_list);

    // Pre-load sysroot references and registry lookup for sysroot-lock checks.
    let sysroot_info_for_lock = sysroot_lock::get_sysroot_references(config)?;
    let registry_lookup = if sysroot_info_for_lock.is_some() {
        sysroot_lock::build_registry_lookup(config)?
    } else {
        HashMap::new()
    };

    // Collect entries: (name, registry_name, version, status).
    let mut entries: Vec<(String, String, String, String)> = Vec::new();
    let mut listed_installed_sources: HashSet<(String, String)> = HashSet::new();

    for reg in registries.registries() {
        if let Some(filter) = registry_filter {
            if reg.config.name != filter {
                continue;
            }
        }

        let mut names: Vec<&str> = reg.names();
        names.sort();

        for name in names {
            let meta = match reg.get(name) {
                Some(m) => m,
                None => continue,
            };

            let installed = installed_by_source_map
                .get(&(name.to_string(), reg.config.name.clone()))
                .copied();
            let running_sysroot_version =
                matching_running_sysroot_version(running_sysroot.as_ref(), name, meta);
            let is_installed = installed.is_some() || running_sysroot_version.is_some();
            if is_installed {
                listed_installed_sources.insert((name.to_string(), reg.config.name.clone()));
            }

            // Determine held status.
            let is_held = installed
                .and_then(|m| m.apm.as_ref())
                .map(|a| a.held)
                .unwrap_or(false);

            // Determine upgradable: installed but registry has different store path hash.
            let is_upgradable = installed.map_or_else(
                || running_sysroot_version.is_some_and(|version| version != &meta.version),
                |installed| is_upgradable_installed_root(installed, meta),
            );

            // Apply filters.
            if installed_only && !is_installed {
                continue;
            }
            if upgradable_only && !is_upgradable {
                continue;
            }
            if held_only && !is_held {
                continue;
            }

            // Check sysroot containment for non-installed packages.
            let sysroot_info = if !is_installed && installed_only {
                crate::sysroot_info::check_sysroot_containment(meta, config)
            } else {
                None
            };

            // Check sysroot-lock violations for installed explicit packages.
            let lock_violation_names: Vec<String> = if is_installed {
                if let Some((ref sysroot_refs, _, _)) = sysroot_info_for_lock {
                    let pkg_refs: Vec<String> = meta
                        .references
                        .iter()
                        .cloned()
                        .chain(std::iter::once(
                            store_path_hash(&meta.store_path).to_string(),
                        ))
                        .collect();
                    let violations =
                        sysroot_lock::check_sysroot_lock(sysroot_refs, &pkg_refs, &registry_lookup);
                    violations.iter().map(|v| v.name.clone()).collect()
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };

            // Build status string.
            let status = if let Some((sys_name, sys_ver)) = &sysroot_info {
                format!("via {} {}", sys_name, sys_ver)
            } else {
                let mut base = build_status_string(
                    is_installed,
                    is_upgradable,
                    is_held,
                    if is_upgradable {
                        Some(&meta.version)
                    } else {
                        None
                    },
                );
                if !lock_violation_names.is_empty() {
                    if !base.is_empty() {
                        base.push_str(", ");
                    }
                    base.push_str(&format!(
                        "sysroot-locked: {}",
                        lock_violation_names.join(", "),
                    ));
                }
                base
            };

            let display_version = installed
                .and_then(|installed| installed.apm.as_ref().map(|apm| apm.version.clone()))
                .or_else(|| running_sysroot_version.cloned())
                .unwrap_or_else(|| meta.version.clone());

            entries.push((
                name.to_string(),
                reg.config.name.clone(),
                display_version,
                status,
            ));
        }
    }

    if (installed_only || held_only) && !upgradable_only {
        for meta in &meta_list {
            let Some(apm) = meta.apm.as_ref() else {
                continue;
            };
            if let Some(filter) = registry_filter {
                if apm.registry != filter {
                    continue;
                }
            }
            if held_only && !apm.held {
                continue;
            }
            if listed_installed_sources.contains(&(apm.name.clone(), apm.registry.clone())) {
                continue;
            }

            let mut status = build_status_string(true, false, apm.held, None);
            if !status.is_empty() {
                status.push(',');
            }
            status.push_str("unavailable");

            entries.push((
                apm.name.clone(),
                apm.registry.clone(),
                apm.version.clone(),
                status,
            ));
        }
    }

    // Sort by name while preserving registry priority order for duplicate
    // names, because entries were collected from RegistrySet in priority order.
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    // The default available-package view deduplicates duplicate names by
    // priority. Filtered views are state-oriented and should not hide an
    // installed or upgradable package from a lower-priority registry.
    if !installed_only && !upgradable_only && !held_only {
        entries.dedup_by(|b, a| a.0 == b.0);
    }

    // Output.
    if printer.mode() == OutputMode::Json {
        let json_entries: Vec<serde_json::Value> = entries
            .iter()
            .map(|(name, registry, version, status)| {
                serde_json::json!({
                    "name": name,
                    "registry": registry,
                    "version": version,
                    "status": status,
                })
            })
            .collect();
        printer.json(&serde_json::json!(json_entries));
    } else {
        for (name, registry, version, status) in &entries {
            if status.is_empty() {
                printer.plain(&format!("{name}/{registry} {version}"));
            } else {
                printer.plain(&format!("{name}/{registry} {version} [{status}]"));
            }
        }
    }

    Ok(())
}

/// List installed packages whose source registry is no longer configured.
///
/// Implements `apm orphans`. A package is *orphaned* when the registry it was
/// installed from has been removed from the configuration (for example by
/// `apr remove`): it stays installed but can no longer be upgraded, verified,
/// or re-resolved against its source. The profile is opened read-only, so this
/// never creates or mutates profile state and works for unprivileged callers
/// even when the profile lives under a root-owned path.
///
/// # Errors
///
/// Returns an error only if the profile's metadata directory exists but cannot
/// be read; a missing profile yields an empty list.
pub async fn orphans(config: &ApmConfig, printer: &Printer) -> Result<()> {
    // Read-only: never create or require write access to the profile root.
    let profile = Profile::open_readonly(config.scope);

    // A registry counts as "configured" whether enabled or disabled — only an
    // outright-removed registry orphans its packages.
    let configured: HashSet<&str> = config
        .registries
        .iter()
        .map(|(cfg, _)| cfg.name.as_str())
        .collect();

    let mut orphans = orphaned_by_registry(&profile, &configured)?;
    orphans.sort_by(|a, b| {
        let an = a.apm.as_ref().map(|m| m.name.as_str()).unwrap_or("");
        let bn = b.apm.as_ref().map(|m| m.name.as_str()).unwrap_or("");
        an.cmp(bn)
    });

    if printer.mode() == OutputMode::Json {
        let json: Vec<serde_json::Value> = orphans
            .iter()
            .filter_map(|m| m.apm.as_ref())
            .map(|a| {
                serde_json::json!({
                    "name": a.name,
                    "version": a.version,
                    "registry": a.registry,
                    "explicit": a.explicit,
                })
            })
            .collect();
        printer.json(&serde_json::json!(json));
        return Ok(());
    }

    if orphans.is_empty() {
        printer
            .info("No orphaned packages: every installed package's registry is still configured.");
        return Ok(());
    }

    printer.header(&format!("Orphaned packages ({}):", orphans.len()));
    for m in &orphans {
        if let Some(apm) = m.apm.as_ref() {
            printer.plain(&format!(
                "  {} {} (from removed registry '{}')",
                apm.name, apm.version, apm.registry
            ));
        }
    }
    printer.plain("");
    printer.info(&format!(
        "These packages remain installed but can't be upgraded or verified. Re-add the \
         registry with `{reg} add <url>`, reinstall from another registry, or remove them \
         with `{pkg} remove <pkg>`.",
        reg = aos_cli_ui::invocation::package_registry_command(),
        pkg = aos_cli_ui::invocation::package_manager_command(),
    ));

    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Load all enabled registries from the config.
pub(super) fn load_registries(config: &ApmConfig) -> Result<RegistrySet> {
    crate::install::load_registries(config)
}

/// Names of enabled registries that have never been synced in the current
/// scope's cache.
///
/// A registry is unsynced here when its package cache directory
/// (`<cache>/<name>/packages`) is absent — exactly the state that makes
/// [`load_registries`] return it with zero packages and no error. This is the
/// silent-empty case behind "I ran `apm update --system` but `apm list` shows
/// nothing": the sync populated one scope's cache and the query read the
/// other's.
pub(super) fn unsynced_registry_names(config: &ApmConfig) -> Vec<String> {
    unsynced_registry_names_in(&config.cache_path(), &config.enabled_registries())
}

/// Names of `enabled` registries that have no `packages/` directory under
/// `cache_dir` (the scope-independent core of [`unsynced_registry_names`],
/// split out so it can be tested without depending on environment-derived
/// cache paths).
pub(super) fn unsynced_registry_names_in(
    cache_dir: &std::path::Path,
    enabled: &[&aos_registry_format::consumer::RegistryConfig],
) -> Vec<String> {
    enabled
        .iter()
        .filter(|cfg| !cache_dir.join(&cfg.name).join("packages").is_dir())
        .map(|cfg| cfg.name.clone())
        .collect()
}

/// Warn when enabled registries have no synced package cache in the current
/// scope, naming the scope and cache path searched and pointing at the other
/// scope.
///
/// Registry-backed query commands call this so that an empty or short result
/// caused by querying the wrong profile scope explains itself instead of
/// failing silently. It is a no-op when every enabled registry has a package
/// cache in this scope (or none are enabled).
pub(crate) fn warn_unsynced_scope(config: &ApmConfig, printer: &Printer) {
    let unsynced = unsynced_registry_names(config);
    if unsynced.is_empty() {
        return;
    }

    let scope = config.scope;
    let label = if unsynced.len() == 1 {
        "registry"
    } else {
        "registries"
    };
    // Point at the other scope's flag: from user scope, add `--system`; from
    // system scope, drop it.
    let (scope_hint, sync_hint) = match scope {
        ProfileScope::User => (
            "retry with `--system` to query the system scope",
            "`apm update`",
        ),
        ProfileScope::System => (
            "retry without `--system` to query the user scope",
            "`apm update --system`",
        ),
    };

    printer.warning(&format!(
        "{label} {names} not synced in the {scope} scope (searched {cache}); \
         {scope_hint}, or run {sync_hint} to sync it here.",
        names = unsynced.join(", "),
        scope = scope.name(),
        cache = config.cache_path().display(),
    ));
}

/// Index installed packages by `(name, source registry)` — the same name
/// may be installed from multiple registries with distinct store paths.
pub(super) fn installed_by_source(
    meta_list: &[InstalledPackageRecord],
) -> HashMap<(String, String), &InstalledPackageRecord> {
    meta_list
        .iter()
        .filter_map(|m| {
            let apm = m.apm.as_ref()?;
            Some(((apm.name.clone(), apm.registry.clone()), m))
        })
        .collect()
}

/// Whether an explicitly installed package differs from the registry
/// candidate by store-path hash (i.e. an upgrade is available). Implicit
/// (dependency-only) installs are never reported as upgradable.
pub(super) fn is_upgradable_installed_root(
    installed: &InstalledPackageRecord,
    registry_meta: &PackageMeta,
) -> bool {
    let Some(apm) = installed.apm.as_ref() else {
        return false;
    };
    if !apm.explicit {
        return false;
    }

    store_path_hash(&installed.store_path) != store_path_hash(&registry_meta.store_path)
}

/// Returns the running version when a registry entry represents that sysroot.
pub(super) fn matching_running_sysroot_version<'a>(
    running: Option<&'a (String, String)>,
    package_name: &str,
    registry_meta: &PackageMeta,
) -> Option<&'a String> {
    running.and_then(|(running_name, version)| {
        (registry_meta.sysroot && running_name == package_name).then_some(version)
    })
}

/// Resolve dependency names from a PackageMeta's references using the registry's
/// hash index.
///
/// Returns a Vec of resolved package names. If a reference hash cannot be
/// resolved to a known package, the raw hash string is returned instead.
pub fn resolve_dependency_names(meta: &PackageMeta, registry: &Registry) -> Vec<String> {
    meta.references
        .iter()
        .map(|ref_hash| {
            registry
                .get_by_hash(ref_hash)
                .map(|dep| dep.name.clone())
                .unwrap_or_else(|| ref_hash.clone())
        })
        .collect()
}

/// Format a byte size into a human-readable string using binary units.
///
/// Examples:
/// - 512 -> "512 B"
/// - 1536 -> "1.5 KiB"
/// - 14_893_056 -> "14.2 MiB"
/// - 1_073_741_824 -> "1.0 GiB"
pub use aos_cli_ui::format_size;

/// Build a human-readable status string for `apm list` output.
pub(super) fn build_status_string(
    installed: bool,
    upgradable: bool,
    held: bool,
    upgrade_version: Option<&str>,
) -> String {
    let mut parts = Vec::new();

    if installed {
        parts.push("installed".to_string());
    }
    if upgradable {
        if let Some(ver) = upgrade_version {
            parts.push(format!("upgradable: {ver}"));
        } else {
            parts.push("upgradable".to_string());
        }
    }
    if held {
        parts.push("held".to_string());
    }

    parts.join(",")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

