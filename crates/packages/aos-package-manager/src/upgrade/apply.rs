//! Profile generation assembly and transactional commit for `apm upgrade`.

use std::collections::HashSet;

use anyhow::{Context, Result};
use aos_cli_ui::output::{OutputMode, Printer};
use aos_deployment_format::inventory::{InstalledPackageRecord, PackageInventoryDetails};
use aos_registry_format::consumer::PackageMeta;

use crate::profile::Profile;
use crate::profile::merge::build_generation_fhs_tree;
use crate::profile::meta::{delete_meta, write_meta};
use crate::registry::store_path_hash;
use crate::store::create_gc_roots;

use super::output::upgrade_result_json;
use super::{AcquiredUpgrade, PlannedUpgrade, UpgradeRequest};

pub(super) fn commit_upgrade(
    request: &UpgradeRequest<'_>,
    plan: PlannedUpgrade,
    acquired: AcquiredUpgrade,
    printer: &Printer,
) -> Result<()> {
    let json_mode = printer.mode() == OutputMode::Json;
    let PlannedUpgrade {
        _profile_guard,
        installed,
        registries,
        to_upgrade,
        held_back,
        allowed_names,
        mut all_new_metas,
        upgrade_closures,
        native_closures,
        obsolete_hashes,
        resolved,
        ..
    } = plan;
    let AcquiredUpgrade {
        downloaded_count,
        imported_count,
        realized_modules,
    } = acquired;

    printer.step(6, 7, "Updating profile...");
    let profile = Profile::open(request.config.scope)?;
    let prev_gen = profile.current_generation()?;
    let native = crate::install::native::prepare(&crate::install::native::PrepareRequest {
        config: request.config,
        profile: &profile,
        registries: &registries,
        installed: &installed,
        closures: &native_closures,
        realized_modules: &realized_modules,
        obsolete: &obsolete_hashes,
        refresh_names: Some(&allowed_names),
    })?;
    let new_gen = profile.new_generation()?;
    all_new_metas.extend(native.additional.iter().map(|(_, meta)| meta.clone()));

    if let Some(ref prev) = prev_gen {
        crate::install::copy_roots_except_hashes(prev, &new_gen, &obsolete_hashes)?;
    }

    let unique_for_roots: Vec<PackageMeta> = {
        let mut seen = HashSet::new();
        all_new_metas
            .into_iter()
            .filter(|m| seen.insert(store_path_hash(&m.store_path).to_string()))
            .collect()
    };
    create_gc_roots(&new_gen.path, &unique_for_roots)?;

    let metadata_profile = {
        let selected = native.selected_paths();
        for (hash, path) in new_gen.roots()? {
            if !selected.contains(path.to_str().context("profile root is not UTF-8")?) {
                std::fs::remove_file(new_gen.path.join("usr").join(hash))?;
            }
        }
        Profile {
            path: new_gen.path.clone(),
            scope: profile.scope,
        }
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let now_iso = aos_core::time::format_iso8601_utc_signed(now);
    let installed_flags = crate::install::installed_flags_by_name(&installed);

    for hash in &obsolete_hashes {
        delete_meta(&metadata_profile, hash)?;
    }
    for meta in &installed {
        let hash = store_path_hash(&meta.store_path).to_string();
        if obsolete_hashes.contains(&hash)
            || !native.selected_paths().contains(meta.store_path.as_str())
        {
            continue;
        }
        write_meta(&metadata_profile, &hash, meta)?;
    }

    let entries = upgrade_closures
        .iter()
        .flat_map(|(registry, closure)| closure.iter().map(move |meta| (registry.as_str(), meta)))
        .chain(
            native
                .additional
                .iter()
                .map(|(registry, meta)| (registry.as_str(), meta)),
        );
    for (registry_name, meta) in entries {
        let hash = store_path_hash(&meta.store_path).to_string();
        let flags = installed_flags
            .get(meta.name.as_str())
            .copied()
            .unwrap_or_default();

        let installed_meta = InstalledPackageRecord {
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
                explicit: flags.explicit,
                registry: registry_name.to_owned(),
                installed_at: now_iso.clone(),
                held: flags.held,
                source_drv: meta.source_drv.clone(),
                source_nar_hash: meta.source_nar_hash.clone(),
                deployment: meta.deployment.clone(),
                module_documentation: meta.module_documentation.clone(),
                qualification: meta.qualification.clone(),
                attestation: meta.attestation.clone(),
            }),
        };

        write_meta(&metadata_profile, &hash, &installed_meta)?;
    }

    build_generation_fhs_tree(&new_gen, printer)?;
    native.commit(&profile, &new_gen)?;

    printer.step(7, 7, "Done!");
    printer.success(&format!(
        "Upgraded {} package(s) in generation {}.",
        to_upgrade.len(),
        new_gen.number,
    ));
    if json_mode {
        printer.json(&upgrade_result_json(&super::output::UpgradeResultSummary {
            status: "upgraded",
            packages: request.packages,
            exclude: request.exclude,
            upgrades: &to_upgrade,
            held_back: &held_back,
            dry_run: false,
            generation: Some(new_gen.number),
            planned_downloads: &resolved,
            downloaded: downloaded_count,
            imported: imported_count,
        }));
    }

    Ok(())
}
