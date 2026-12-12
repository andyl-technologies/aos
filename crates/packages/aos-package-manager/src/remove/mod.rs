//! `apm remove` and `apm autoremove` — uninstall packages.
//!
//! Removal never touches the Nix store directly: it creates a new profile
//! generation whose GC roots omit the removed packages (and their source
//! derivations), deletes their metadata, rebuilds the merged FHS tree, and
//! switches atomically. The store paths themselves are reclaimed later by
//! `apm gc` once no generation roots them; the previous generation remains
//! available for `apm rollback`.
//!
//! An *orphan* is an auto-installed package (`explicit = false`) whose
//! store-path hash is not in the live closure of any remaining explicit
//! package. `apm remove --autoremove` removes orphans created by the
//! removal; `apm autoremove` removes all current orphans.

use std::collections::HashSet;

use anyhow::{Context, Result};

use super::config::ApmConfig;
use super::profile::Profile;
use super::profile::merge::build_generation_fhs_tree;
use super::profile::meta::{list_meta, write_meta};
use super::registry::store_path_hash;
use super::store::closure_paths;
use crate::error::PackageError;
use aos_cli_ui::output::{OutputMode, Printer};
use aos_deployment_format::inventory::InstalledPackageRecord;

// Public API

/// Summary of what a remove-style operation selected.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RemoveOutcome {
    /// Number of orphaned auto-installed packages selected for removal.
    pub orphan_count: usize,
}

/// Run `apm remove <packages>`.
///
/// Removes the named packages from the current profile, creates a new
/// generation without those packages, rebuilds the FHS merge tree, and
/// switches to the new generation.  If `auto_remove` is set, also removes
/// orphaned auto-installed dependencies.
///
/// With `dry_run`, the plan is printed and nothing changes; `yes` (or the
/// `assume_yes` setting) skips the confirmation prompt.
///
/// # Errors
///
/// Returns an error if there is no current generation, a requested package
/// is not installed ([`PackageError::PackageNotFound`]), the user declines the
/// prompt ([`PackageError::UserCancelled`]), or creating, populating, or
/// switching to the new generation fails.
pub async fn run(
    config: &ApmConfig,
    packages: &[String],
    auto_remove: bool,
    dry_run: bool,
    yes: bool,
    printer: &Printer,
) -> Result<RemoveOutcome> {
    run_inner(config, packages, auto_remove, dry_run, yes, printer).await
}

async fn run_inner(
    config: &ApmConfig,
    packages: &[String],
    auto_remove: bool,
    dry_run: bool,
    yes: bool,
    printer: &Printer,
) -> Result<RemoveOutcome> {
    if packages.is_empty() {
        printer.info("No packages specified.");
        return Ok(RemoveOutcome::default());
    }

    // Inspect profile and get current generation.
    let inspect_profile = Profile::open_readonly(config.scope);
    let _profile_guard = if !dry_run {
        Some(inspect_profile.lock_mutation()?)
    } else {
        None
    };
    if !dry_run {
        crate::install::native::recover(&inspect_profile)?;
    }
    let current_gen = inspect_profile
        .current_generation()?
        .ok_or_else(|| anyhow::anyhow!("no current generation -- nothing installed"))?;
    let installed = list_meta(&inspect_profile)?;

    // Find installed packages matching the requested names.
    let to_remove = select_installed_for_removal(&installed, packages)?;

    // Collect hashes to remove.
    let mut remove_hashes = root_hashes_for_installed(&to_remove);

    // If --autoremove, also find orphaned auto-installed deps.
    let orphans = if auto_remove {
        find_orphans(&installed, &remove_hashes).await?
    } else {
        Vec::new()
    };

    remove_hashes.extend(root_hashes_for_installed(&orphans));

    // Print removal summary.
    print_removal_summary(&to_remove, &orphans, printer);

    if dry_run {
        if printer.mode() == OutputMode::Json {
            printer.json(&remove_result_json(&RemoveResultSummary {
                action: "remove",
                status: "planned",
                packages,
                auto_remove,
                dry_run: true,
                explicit_removals: &to_remove,
                orphan_removals: &orphans,
                generation: None,
            }));
        }
        printer.info("Dry run -- no changes made.");
        return Ok(RemoveOutcome {
            orphan_count: orphans.len(),
        });
    }

    // Confirm unless --yes.
    if !yes && !config.settings.assume_yes {
        crate::confirm::confirm()?;
    }

    crate::install::native::validate_package_envelopes(&installed, &[])?;

    let profile = Profile::open(config.scope)?;

    // Create new generation, copying roots except removed ones.
    printer.step(1, 3, "Creating new generation...");
    let new_gen = profile.new_generation()?;
    copy_roots_except(&current_gen, &new_gen, &remove_hashes)?;

    publish_removal(
        config,
        &profile,
        &new_gen,
        &installed,
        &remove_hashes,
        printer,
    )?;
    // Report success.
    printer.step(3, 3, "Done!");
    let total_removed = to_remove.len() + orphans.len();
    printer.success(&format!(
        "Removed {total_removed} package(s) in generation {}.",
        new_gen.number,
    ));
    if printer.mode() == OutputMode::Json {
        printer.json(&remove_result_json(&RemoveResultSummary {
            action: "remove",
            status: "removed",
            packages,
            auto_remove,
            dry_run: false,
            explicit_removals: &to_remove,
            orphan_removals: &orphans,
            generation: Some(new_gen.number),
        }));
    }

    Ok(RemoveOutcome {
        orphan_count: orphans.len(),
    })
}

/// Run `apm autoremove`.
///
/// Finds all auto-installed packages (explicit=false) that are no longer
/// needed by any explicit package, and removes them.
///
/// # Errors
///
/// Returns an error if there is no current generation, the user declines
/// the prompt ([`PackageError::UserCancelled`]), a live closure query fails, or
/// creating, populating, or switching to the new generation fails.
pub async fn run_autoremove(
    config: &ApmConfig,
    dry_run: bool,
    yes: bool,
    printer: &Printer,
) -> Result<RemoveOutcome> {
    // Inspect profile.
    let inspect_profile = Profile::open_readonly(config.scope);
    let _profile_guard = if !dry_run {
        Some(inspect_profile.lock_mutation()?)
    } else {
        None
    };
    if !dry_run {
        crate::install::native::recover(&inspect_profile)?;
    }
    let current_gen = inspect_profile
        .current_generation()?
        .ok_or_else(|| anyhow::anyhow!("no current generation -- nothing installed"))?;
    let installed = list_meta(&inspect_profile)?;
    // Find orphaned packages.
    let empty_exclude: HashSet<String> = HashSet::new();
    let orphans = find_orphans(&installed, &empty_exclude).await?;

    if orphans.is_empty() {
        if printer.mode() == OutputMode::Json {
            printer.json(&remove_result_json(&RemoveResultSummary {
                action: "autoremove",
                status: "current",
                packages: &[],
                auto_remove: true,
                dry_run: false,
                explicit_removals: &[],
                orphan_removals: &[],
                generation: None,
            }));
        }
        printer.info("No orphaned packages to remove.");
        return Ok(RemoveOutcome::default());
    }

    // Collect hashes.
    let remove_hashes = root_hashes_for_installed(&orphans);

    // Print summary.
    print_removal_summary(&[], &orphans, printer);

    if dry_run {
        if printer.mode() == OutputMode::Json {
            printer.json(&remove_result_json(&RemoveResultSummary {
                action: "autoremove",
                status: "planned",
                packages: &[],
                auto_remove: true,
                dry_run: true,
                explicit_removals: &[],
                orphan_removals: &orphans,
                generation: None,
            }));
        }
        printer.info("Dry run -- no changes made.");
        return Ok(RemoveOutcome {
            orphan_count: orphans.len(),
        });
    }

    // Confirm.
    if !yes && !config.settings.assume_yes {
        crate::confirm::confirm()?;
    }

    crate::install::native::validate_package_envelopes(&installed, &[])?;

    let profile = Profile::open(config.scope)?;

    // Create new generation without orphans.
    printer.step(1, 3, "Creating new generation...");
    let new_gen = profile.new_generation()?;
    copy_roots_except(&current_gen, &new_gen, &remove_hashes)?;

    publish_removal(
        config,
        &profile,
        &new_gen,
        &installed,
        &remove_hashes,
        printer,
    )?;
    printer.step(3, 3, "Done!");
    printer.success(&format!(
        "Removed {} orphaned package(s) in generation {}.",
        orphans.len(),
        new_gen.number,
    ));
    if printer.mode() == OutputMode::Json {
        printer.json(&remove_result_json(&RemoveResultSummary {
            action: "autoremove",
            status: "removed",
            packages: &[],
            auto_remove: true,
            dry_run: false,
            explicit_removals: &[],
            orphan_removals: &orphans,
            generation: Some(new_gen.number),
        }));
    }

    Ok(RemoveOutcome {
        orphan_count: orphans.len(),
    })
}

/// Evaluates removal before touching published metadata or running effects.
fn publish_removal(
    config: &ApmConfig,
    profile: &Profile,
    generation: &crate::profile::Generation,
    installed: &[InstalledPackageRecord],
    removed: &HashSet<String>,
    printer: &Printer,
) -> Result<()> {
    let registries = aos_registry_client::registry::RegistrySet::new(Vec::new());
    let native = crate::install::native::prepare(&crate::install::native::PrepareRequest {
        config,
        profile,
        registries: &registries,
        installed,
        closures: &[],
        realized_modules: &[],
        obsolete: removed,
        refresh_names: None,
    })?;
    anyhow::ensure!(
        native.additional.is_empty(),
        "removal would require an additional native package"
    );
    let selected = native.selected_paths();
    let staged = Profile {
        path: generation.path.clone(),
        scope: profile.scope,
    };
    for (hash, path) in generation.roots()? {
        if !selected.contains(path.to_str().context("profile root is not UTF-8")?) {
            std::fs::remove_file(generation.path.join("usr").join(hash))?;
        }
    }
    for meta in installed {
        if selected.contains(meta.store_path.as_str()) {
            write_meta(&staged, store_path_hash(&meta.store_path), meta)?;
        }
    }
    build_generation_fhs_tree(generation, printer)?;
    native.commit(profile, generation)
}

// Helper functions

struct RemoveResultSummary<'a> {
    action: &'a str,
    status: &'a str,
    packages: &'a [String],
    auto_remove: bool,
    dry_run: bool,
    explicit_removals: &'a [InstalledPackageRecord],
    orphan_removals: &'a [InstalledPackageRecord],
    generation: Option<u32>,
}

/// Build the JSON document for `apm remove`/`autoremove` results.
fn remove_result_json(summary: &RemoveResultSummary<'_>) -> serde_json::Value {
    serde_json::json!({
        "action": summary.action,
        "status": summary.status,
        "requested": summary.packages,
        "autoremove": summary.auto_remove,
        "dry_run": summary.dry_run,
        "generation": summary.generation,
        "removed": summary.explicit_removals.len() + summary.orphan_removals.len(),
        "explicit_removed": summary.explicit_removals.len(),
        "orphan_removed": summary.orphan_removals.len(),
        "packages": summary
            .explicit_removals
            .iter()
            .map(installed_meta_json)
            .collect::<Vec<_>>(),
        "orphans": summary
            .orphan_removals
            .iter()
            .map(installed_meta_json)
            .collect::<Vec<_>>(),
    })
}

/// Render one installed entry for JSON output, tolerating missing APM
/// metadata.
fn installed_meta_json(meta: &InstalledPackageRecord) -> serde_json::Value {
    let Some(apm) = &meta.apm else {
        return serde_json::json!({
            "store_path": meta.store_path.as_str(),
            "name": null,
            "version": null,
            "registry": null,
            "explicit": null,
            "held": null,
        });
    };

    serde_json::json!({
        "name": apm.name.as_str(),
        "version": apm.version.as_str(),
        "registry": apm.registry.as_str(),
        "store_path": meta.store_path.as_str(),
        "explicit": apm.explicit,
        "held": apm.held,
    })
}

/// Select installed entries that should be removed for requested package names.
///
/// Explicit entries are profile roots the user intentionally installed. If an
/// explicit entry matches a requested name, keep automatic same-name entries out
/// of the requested removal set so another remaining root can still depend on
/// them. If only automatic entries match, preserve the historical behavior and
/// remove those entries directly.
fn select_installed_for_removal(
    installed: &[InstalledPackageRecord],
    names: &[String],
) -> Result<Vec<InstalledPackageRecord>> {
    let mut selected = Vec::new();
    let mut selected_hashes = HashSet::new();

    for name in names {
        let matches: Vec<InstalledPackageRecord> = installed
            .iter()
            .filter(|meta_entry| meta_entry.apm.as_ref().is_some_and(|apm| apm.name == *name))
            .cloned()
            .collect();

        if matches.is_empty() {
            return Err(PackageError::PackageNotFound { name: name.clone() }.into());
        }

        let explicit_matches: Vec<InstalledPackageRecord> = matches
            .iter()
            .filter(|meta_entry| meta_entry.apm.as_ref().is_some_and(|apm| apm.explicit))
            .cloned()
            .collect();
        let removals = if explicit_matches.is_empty() {
            matches
        } else {
            explicit_matches
        };

        for meta_entry in removals {
            let hash = store_path_hash(&meta_entry.store_path).to_string();
            if selected_hashes.insert(hash) {
                selected.push(meta_entry);
            }
        }
    }

    Ok(selected)
}

/// Find orphaned auto-installed packages.
///
/// An orphan is a package with `explicit=false` that would not be needed
/// after removing the packages in `pending_remove_hashes`.
async fn find_orphans(
    installed: &[InstalledPackageRecord],
    pending_remove_hashes: &HashSet<String>,
) -> Result<Vec<InstalledPackageRecord>> {
    let needed_hashes =
        needed_hashes_for_remaining_explicit(installed, pending_remove_hashes).await?;

    Ok(find_orphans_from_meta(
        installed,
        pending_remove_hashes,
        &needed_hashes,
    ))
}

/// Union of the live closures (`nix-store -qR`) of every explicit package
/// that is not slated for removal — the set of hashes that must stay.
async fn needed_hashes_for_remaining_explicit(
    installed: &[InstalledPackageRecord],
    pending_remove_hashes: &HashSet<String>,
) -> Result<HashSet<String>> {
    let mut needed = HashSet::new();

    for index in retained_installed_indexes(installed, pending_remove_hashes) {
        let meta = &installed[index];
        let Some(apm) = &meta.apm else { continue };
        for path in closure_paths(&meta.store_path)
            .await
            .with_context(|| format!("querying closure for installed package {}", apm.name))?
        {
            needed.insert(store_path_hash(&path).to_string());
        }
    }

    Ok(needed)
}

/// Return non-removed explicit package entries.
pub(crate) fn retained_installed_indexes(
    installed: &[InstalledPackageRecord],
    pending_remove_hashes: &HashSet<String>,
) -> Vec<usize> {
    installed
        .iter()
        .enumerate()
        .filter(|(_, meta)| {
            !pending_remove_hashes.contains(store_path_hash(&meta.store_path))
                && meta.apm.as_ref().is_some_and(|apm| apm.explicit)
        })
        .map(|(index, _)| index)
        .collect()
}

/// Select non-explicit entries that are neither already being removed nor
/// in the needed set.
fn find_orphans_from_meta(
    installed: &[InstalledPackageRecord],
    pending_remove_hashes: &HashSet<String>,
    needed_hashes: &HashSet<String>,
) -> Vec<InstalledPackageRecord> {
    installed
        .iter()
        .filter(|m| {
            let hash = store_path_hash(&m.store_path).to_string();
            m.apm.as_ref().is_some_and(|apm| !apm.explicit)
                && !pending_remove_hashes.contains(&hash)
                && !needed_hashes.contains(&hash)
        })
        .cloned()
        .collect()
}

/// Collect every store-path hash rooted on behalf of installed entries.
///
/// Every returned hash names a GC root owned by the profile generation. Keeping
/// these identities together ensures removal drops all artifacts belonging to
/// removed packages without disturbing retained packages' offline docs.
fn root_hashes_for_installed(installed: &[InstalledPackageRecord]) -> HashSet<String> {
    let mut hashes = HashSet::new();
    for meta in installed {
        hashes.insert(store_path_hash(&meta.store_path).to_string());
        if let Some(apm) = &meta.apm {
            if !apm.source_drv.is_empty() {
                hashes.insert(store_path_hash(&apm.source_drv).to_string());
            }
            for artifact in [&apm.deployment, &apm.module_documentation]
                .into_iter()
                .flatten()
            {
                hashes.insert(store_path_hash(&artifact.store_path).to_string());
            }
        }
    }
    hashes
}

/// Copy roots from one generation to another, EXCLUDING specific hashes.
///
/// Copies package, source, documentation, and ability symlinks, skipping entries whose
/// name (hash) is in the `exclude` set.
fn copy_roots_except(
    from: &super::profile::Generation,
    to: &super::profile::Generation,
    exclude: &HashSet<String>,
) -> Result<()> {
    use std::os::unix::fs::symlink;

    for root_class in ["usr", "src", "docs", "abilities"] {
        let from_root = from.path.join(root_class);
        let to_root = to.path.join(root_class);
        std::fs::create_dir_all(&to_root)
            .with_context(|| format!("creating {}", to_root.display()))?;

        if from_root.is_dir() {
            for entry in std::fs::read_dir(&from_root)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().to_string();
                if exclude.contains(&name) {
                    continue;
                }
                let target = std::fs::read_link(entry.path())?;
                let dest = to_root.join(entry.file_name());
                if !dest.symlink_metadata().is_ok() {
                    symlink(&target, &dest).with_context(|| {
                        format!("copying root {} -> {}", dest.display(), target.display())
                    })?;
                }
            }
        }
    }

    Ok(())
}

/// Print the removal summary showing what will be removed.
fn print_removal_summary(
    explicit_removals: &[InstalledPackageRecord],
    orphan_removals: &[InstalledPackageRecord],
    printer: &Printer,
) {
    if !explicit_removals.is_empty() {
        printer.header("The following packages will be REMOVED:");
        for meta in explicit_removals {
            if let Some(ref apm) = meta.apm {
                printer.plain(&format!("  {} ({})", apm.name, apm.version));
            }
        }
    }

    if !orphan_removals.is_empty() {
        printer.header("The following packages will be REMOVED (no longer needed):");
        for meta in orphan_removals {
            if let Some(ref apm) = meta.apm {
                printer.plain(&format!("  {} ({})", apm.name, apm.version));
            }
        }
    }

    let total = explicit_removals.len() + orphan_removals.len();
    printer.plain(&format!(
        "0 upgraded, 0 newly installed, {total} to remove.",
    ));
}

#[cfg(test)]
mod tests;
