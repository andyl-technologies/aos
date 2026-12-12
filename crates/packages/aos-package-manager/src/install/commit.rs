//! Profile generation assembly and atomic commit for package installation.

use std::collections::HashSet;

use anyhow::{Context, Result};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_deployment_format::inventory::{InstalledPackageRecord, PackageInventoryDetails};
use aos_registry_format::consumer::PackageMeta;

use crate::config::ApmConfig;
use crate::profile::Profile;
use crate::profile::merge::build_generation_fhs_tree;
use crate::profile::meta::{delete_meta, write_meta};
use crate::registry::store_path_hash;
use crate::store::create_gc_roots;

use super::native;
use super::output::{InstallResultSummary, install_result_json};
use super::plan::{
    InstalledFlags, copy_roots_except_hashes, installed_flags_by_hash, installed_flags_by_name,
    obsolete_installed_hashes_after_install,
};
use super::{AcquiredInstall, InstallOptions, PlannedInstall};

/// Stage 3: assemble the next profile generation, carry forward GC roots and
/// inventory metadata, build the FHS tree, and atomically commit the switch.
pub(super) async fn commit_install(
    config: &ApmConfig,
    packages: &[String],
    options: &InstallOptions<'_>,
    plan: PlannedInstall,
    acquired: AcquiredInstall,
    printer: &Printer,
) -> Result<()> {
    let json_mode = printer.mode() == OutputMode::Json;
    let PlannedInstall {
        registries,
        _profile_guard,
        installed,
        closures,
        resolved,
        ..
    } = plan;
    let AcquiredInstall {
        downloaded_count,
        imported_count,
        realized_modules,
    } = acquired;

    printer.step(6, 7, "Updating profile...");
    let profile = Profile::open(config.scope)?;
    let prev_gen = profile.current_generation()?;
    let explicit_names: HashSet<&str> = packages.iter().map(|s| s.as_str()).collect();
    let obsolete_hashes =
        obsolete_installed_hashes_after_install(&installed, &explicit_names, &closures)
            .await
            .context("computing post-install profile roots")?;
    let native = native::prepare(&native::PrepareRequest {
        config,
        profile: &profile,
        registries: &registries,
        installed: &installed,
        closures: &closures,
        realized_modules: &realized_modules,
        obsolete: &obsolete_hashes,
        refresh_names: None,
    })?;
    let new_gen = profile.new_generation()?;

    if let Some(ref prev) = prev_gen {
        copy_roots_except_hashes(prev, &new_gen, &obsolete_hashes)?;
    }

    let all_closure_metas: Vec<PackageMeta> = closures
        .iter()
        .flat_map(|c| c.closure.iter().cloned())
        .chain(native.additional.iter().map(|(_, meta)| meta.clone()))
        .collect();
    let unique_for_roots: Vec<PackageMeta> = {
        let mut seen = HashSet::new();
        all_closure_metas
            .into_iter()
            .filter(|m| seen.insert(store_path_hash(&m.store_path).to_string()))
            .collect()
    };
    create_gc_roots(&new_gen.path, &unique_for_roots)?;

    let metadata_profile = {
        let selected = native.selected_paths();
        for (hash, path) in new_gen.roots()? {
            if !selected.contains(path.to_str().context("profile root is not UTF-8")?) {
                tokio::fs::remove_file(new_gen.path.join("usr").join(hash)).await?;
            }
        }
        let staged = Profile {
            path: new_gen.path.clone(),
            scope: profile.scope,
        };
        for meta in &installed {
            if selected.contains(meta.store_path.as_str()) {
                write_meta(&staged, store_path_hash(&meta.store_path), meta)?;
            }
        }
        staged
    };

    for hash in &obsolete_hashes {
        delete_meta(&metadata_profile, hash)?;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let now_iso = aos_core::time::format_iso8601_utc_signed(now);
    let installed_flags_by_hash = installed_flags_by_hash(&installed);
    let installed_flags_by_name = installed_flags_by_name(&installed);

    let entries = closures
        .iter()
        .flat_map(|closure| {
            closure
                .closure
                .iter()
                .map(|meta| (closure.registry_name.as_str(), meta))
        })
        .chain(
            native
                .additional
                .iter()
                .map(|(registry, meta)| (registry.as_str(), meta)),
        );
    for (registry_name, meta) in entries {
        let hash = store_path_hash(&meta.store_path).to_string();
        let hash_flags = installed_flags_by_hash
            .get(hash.as_str())
            .copied()
            .unwrap_or_default();
        let name_flags = if explicit_names.contains(meta.name.as_str()) {
            installed_flags_by_name
                .get(meta.name.as_str())
                .copied()
                .unwrap_or_default()
        } else {
            InstalledFlags::default()
        };
        let existing_flags = InstalledFlags {
            explicit: hash_flags.explicit || name_flags.explicit,
            held: hash_flags.held || name_flags.held,
        };
        let is_explicit = explicit_names.contains(meta.name.as_str()) || existing_flags.explicit;

        let installed = InstalledPackageRecord {
            store_path: meta.store_path.clone(),
            pushed_at: now,
            pushed_by: "apm".into(),
            expires_at: None,
            is_root: true,
            last_accessed: now,
            access_count: 0,
            apm: Some(PackageInventoryDetails {
                name: meta.name.clone(),
                version: meta.version.clone(),
                explicit: is_explicit,
                registry: registry_name.to_owned(),
                installed_at: now_iso.clone(),
                held: existing_flags.held,
                source_drv: meta.source_drv.clone(),
                source_nar_hash: meta.source_nar_hash.clone(),
                deployment: meta.deployment.clone(),
                module_documentation: meta.module_documentation.clone(),
                qualification: meta.qualification.clone(),
                attestation: meta.attestation.clone(),
            }),
        };

        write_meta(&metadata_profile, &hash, &installed)?;
    }

    build_generation_fhs_tree(&new_gen, printer)?;
    native.commit(&profile, &new_gen)?;

    let committed =
        crate::profile::deployment::committed_generation(&profile.path, new_gen.number)?;
    let startup_pending = &committed.deferred;

    printer.step(7, 7, "Done!");
    let verb = if options.reinstall {
        "Reinstalled"
    } else {
        "Installed"
    };
    let completion = if startup_pending.is_empty() {
        format!(
            "{verb} {} package(s) in generation {}.",
            packages.len(),
            new_gen.number
        )
    } else {
        format!(
            "{verb} files for {} package(s) in generation {}; startup activation pending for {} effect(s).",
            packages.len(),
            new_gen.number,
            startup_pending.len(),
        )
    };
    printer.success(&completion);

    if json_mode {
        let mut result = install_result_json(&InstallResultSummary {
            status: if options.reinstall {
                "reinstalled"
            } else {
                "installed"
            },
            packages,
            closures: &closures,
            options,
            dry_run: false,
            resolved_downloads: &resolved,
            downloaded: downloaded_count,
            imported: imported_count,
            generation: Some(new_gen.number),
        });
        result["startup_pending"] = serde_json::json!(startup_pending);
        printer.json(&result);
    }

    Ok(())
}
