//! Package NAR download, signature verification, store import, and module realization for upgrades.

use anyhow::{Context, Result};
use aos_cli_ui::output::Printer;

use crate::download::download_nars;
use crate::install::verify_secondary_artifact_downloads;
use crate::verify::verify_downloads;

use super::{AcquiredUpgrade, PlannedUpgrade, UpgradeRequest};

pub(super) async fn acquire_upgrade(
    request: &UpgradeRequest<'_>,
    plan: &mut PlannedUpgrade,
    printer: &Printer,
) -> Result<AcquiredUpgrade> {
    let mut downloaded_count = 0usize;
    let mut imported_count = 0usize;

    if !plan.resolved.is_empty() {
        printer.step(4, 7, "Downloading packages...");
        let cache_dir = request.config.nar_cache_path();
        let results = download_nars(
            &plan.resolved,
            &cache_dir,
            request.config.settings.parallel_downloads,
            printer,
        )
        .await?;
        downloaded_count = results.len();

        printer.step(5, 7, "Verifying downloads...");
        let trust_root_refs: Vec<(&str, &str)> = plan
            .trust_roots
            .iter()
            .map(|(registry, hash)| (registry.as_str(), hash.as_str()))
            .collect();
        let trust_ctx = plan.registries.trust_context_for_roots(&trust_root_refs);
        verify_downloads(&results, &trust_ctx, printer)?;
        verify_secondary_artifact_downloads(&results, &plan.secondary_artifacts)?;

        printer.step(5, 7, "Importing packages...");
        if let Some(lease) = plan.temporary_roots.as_mut() {
            lease.retain(
                results.iter().map(|result| result.store_path.clone()),
                &Default::default(),
            )?;
        }
        for result in &results {
            crate::store::import_nar(&result.local_path, &result.narinfo)
                .await
                .with_context(|| format!("importing {}", result.store_path))?;
        }
        imported_count = results.len();
    } else {
        printer.info("All packages already in store, skipping download.");
    }

    let mut realized_modules = crate::install::native::realize_modules(
        request.config,
        &plan.registries,
        &plan.native_closures,
        printer,
        false,
        &mut plan.temporary_roots,
    )
    .await?;
    realized_modules.extend(
        crate::install::native::realize_module_upgrades(
            &crate::install::native::ModuleUpgradeRequest {
                config: request.config,
                profile: &plan.inspect_profile,
                registries: &plan.registries,
                installed: &plan.installed,
                refresh_names: &plan.allowed_names,
                download_only: false,
            },
            printer,
            &mut plan.temporary_roots,
        )
        .await?,
    );

    Ok(AcquiredUpgrade {
        downloaded_count,
        imported_count,
        realized_modules,
    })
}
