//! Human-readable summaries and JSON formatting for `apm upgrade`.

use aos_cli_ui::format_size;
use aos_cli_ui::output::Printer;

use crate::download::{ResolvedDownload, resolved_downloads_json};
use crate::registry::store_path_hash;

use super::UpgradeCandidate;

/// Data rendered into the `apm upgrade` JSON output envelope.
pub(super) struct UpgradeResultSummary<'a> {
    pub(super) status: &'a str,
    pub(super) packages: &'a [String],
    pub(super) exclude: &'a [String],
    pub(super) upgrades: &'a [UpgradeCandidate],
    pub(super) held_back: &'a [UpgradeCandidate],
    pub(super) dry_run: bool,
    pub(super) generation: Option<u32>,
    pub(super) planned_downloads: &'a [ResolvedDownload],
    pub(super) downloaded: usize,
    pub(super) imported: usize,
}

/// Build the JSON document for `apm upgrade` (planned, held_back, current,
/// or upgraded).
pub(super) fn upgrade_result_json(summary: &UpgradeResultSummary<'_>) -> serde_json::Value {
    serde_json::json!({
        "action": "upgrade",
        "status": summary.status,
        "requested": summary.packages,
        "exclude": summary.exclude,
        "dry_run": summary.dry_run,
        "generation": summary.generation,
        "upgraded": summary.upgrades.len(),
        "held_back": summary
            .held_back
            .iter()
            .map(upgrade_candidate_json)
            .collect::<Vec<_>>(),
        "upgrades": summary
            .upgrades
            .iter()
            .map(upgrade_candidate_json)
            .collect::<Vec<_>>(),
        "downloads": {
            "planned": summary.planned_downloads.len(),
            "downloaded": summary.downloaded,
            "imported": summary.imported,
            "paths": resolved_downloads_json(summary.planned_downloads),
        },
    })
}

/// Render one upgrade candidate for JSON output.
fn upgrade_candidate_json(candidate: &UpgradeCandidate) -> serde_json::Value {
    serde_json::json!({
        "name": candidate.name.as_str(),
        "registry": candidate.registry.as_str(),
        "old_version": candidate.old_version.as_str(),
        "new_version": candidate.new_version.as_str(),
        "old_store_hash": candidate.old_store_hash.as_str(),
        "new_store_hash": store_path_hash(&candidate.new_meta.store_path),
        "new_store_path": candidate.new_meta.store_path.as_str(),
        "platform": candidate.new_meta.platform.as_str(),
        "nar_hash": candidate.new_meta.nar_hash.as_str(),
        "nar_size": candidate.new_meta.nar_size,
        "closure_size": candidate.new_meta.closure_size,
    })
}

/// Print upgrade summary.
pub(super) fn print_upgrade_summary(
    to_upgrade: &[UpgradeCandidate],
    held_back: &[UpgradeCandidate],
    printer: &Printer,
) {
    printer.header("The following packages will be upgraded:");
    for c in to_upgrade {
        printer.plain(&format!(
            "  {} ({} -> {})",
            c.name, c.old_version, c.new_version
        ));
    }

    if !held_back.is_empty() {
        print_held_back(held_back, printer);
    }

    let install_size: u64 = to_upgrade.iter().map(|c| c.new_meta.nar_size).sum();

    printer.plain(&format!(
        "\n{} upgraded, 0 newly installed, 0 to remove.",
        to_upgrade.len(),
    ));
    printer.plain(&format!(
        "{} of additional installed size.",
        format_size(install_size),
    ));
}

/// Print held back packages.
pub(super) fn print_held_back(held_back: &[UpgradeCandidate], printer: &Printer) {
    printer.header("\nThe following packages are held back:");
    for c in held_back {
        printer.plain(&format!("  {} ({})", c.name, c.old_version));
    }
}
