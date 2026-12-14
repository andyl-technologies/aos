//! Human-readable terminal rendering for advisory status, check, refresh, and disposition reports.

use aos_core::text::truncate_chars;

use super::*;

fn format_snapshot_summary(snapshot: &SnapshotStatusSummary) -> String {
    format!(
        "{} ({}d old / max {}d)  rustsec={}",
        snapshot.generated_on,
        snapshot.age_days,
        snapshot.maximum_age_days,
        truncate_chars(&snapshot.rustsec_revision, 12)
    )
}

/// Renders an [`AdvisoryStatusReport`] for interactive or screen-reader terminals.
pub fn render_status_human(report: &AdvisoryStatusReport, screen_reader: bool, printer: &Printer) {
    printer.header("AOS Dependency Advisory Status");
    printer.kv("Date (UTC)", &report.today);
    printer.kv("Snapshot", &format_snapshot_summary(&report.snapshot));
    if report.snapshot.future_dated {
        printer.warning("Advisory snapshot is dated in the future");
    } else if report.snapshot.stale {
        printer.warning(&format!(
            "Advisory snapshot is STALE ({} days old; maximum is {} days)",
            report.snapshot.age_days, report.snapshot.maximum_age_days
        ));
    } else {
        printer.success(if screen_reader {
            "Snapshot fresh"
        } else {
            "✓ Snapshot fresh"
        });
    }

    printer.plain("");
    printer.header("Native Inventory");
    printer.kv(
        "Tracked",
        &format!(
            "{} components ({} drifted), {}/{} patches verified",
            report.native_inventory.tracked_components,
            report.native_inventory.drifted_components,
            report.native_inventory.verified_patches,
            report.native_inventory.total_patches,
        ),
    );
    for component in &report.native_inventory.components {
        let state = if component.issues.is_empty() {
            "ok"
        } else {
            "DRIFT"
        };
        printer.plain(&format!(
            "  {:<18} {:<10} patches={}/{}  status={}",
            escape_terminal(&component.name, 64),
            escape_terminal(&component.version, 32),
            component.patches_verified,
            component.patches_total,
            state,
        ));
        for issue in &component.issues {
            printer.warning(&format!("    {}", escape_terminal(issue, 512)));
        }
    }

    printer.plain("");
    printer.header("Exceptions");
    printer.kv(
        "Summary",
        &format!(
            "{} total ({} active, {} expiring <=14d, {} expired, {} >90d)",
            report.exceptions.total,
            report.exceptions.active,
            report.exceptions.expiring_soon,
            report.exceptions.expired,
            report.exceptions.oversized,
        ),
    );
    for entry in &report.exceptions.entries {
        let label = match entry.status {
            ExceptionLifecycle::Active => "active",
            ExceptionLifecycle::ExpiringSoon => "expiring-soon",
            ExceptionLifecycle::Expired => "EXPIRED",
            ExceptionLifecycle::Oversized => "OVERSIZED",
        };
        printer.plain(&format!(
            "  {:<18} {:<24} expires={} ({:+}d)  [{}]",
            escape_terminal(&entry.id, 64),
            escape_terminal(&entry.component, 64),
            entry.expires_on,
            entry.days_remaining,
            label,
        ));
    }

    printer.plain("");
    printer.header("Cached Repology Signals");
    if !report.discovery_cached {
        printer.plain("  No cached discovery snapshot (run `aos maintain scan` to populate)");
    } else if report.repology_vulnerable.is_empty() {
        printer.plain("  No Repology-flagged vulnerable units in cached discovery");
    } else {
        for item in &report.repology_vulnerable {
            printer.warning(&format!(
                "  {} ({}) version={} flagged vulnerable by {} ({})",
                escape_terminal(&item.unit_id, 64),
                escape_terminal(&item.component, 64),
                escape_terminal(&item.current_version, 64),
                escape_terminal(&item.provider, 64),
                escape_terminal(&item.project, 64),
            ));
        }
    }
}

/// Renders an [`AdvisoryCheckReport`] with pass/fail markers and remediation guidance.
pub fn render_check_human(report: &AdvisoryCheckReport, screen_reader: bool, printer: &Printer) {
    printer.header("AOS Dependency Advisory Check");
    printer.kv("Date (UTC)", &report.today);
    printer.kv(
        "Mode",
        if report.hermetic {
            "hermetic"
        } else if report.offline {
            "offline"
        } else {
            "full"
        },
    );
    for item in &report.checks {
        let marker = if item.passed {
            if screen_reader { "PASS" } else { "✓" }
        } else if screen_reader {
            "FAIL"
        } else {
            "✗"
        };
        printer.plain(&format!(
            "  {} {:<20} {}",
            marker,
            escape_terminal(&item.name, 64),
            escape_terminal(&item.summary, 512),
        ));
    }
    if report.passed {
        printer.success("All advisory checks passed");
    } else {
        printer.plain("");
        printer.header("Remediation");
        for failure in &report.failures {
            printer.error(&format!(
                "{}: {}",
                failure.code,
                escape_terminal(&failure.summary, 512)
            ));
            printer.plain(&format!(
                "  -> {}",
                escape_terminal(&failure.remediation, 512)
            ));
        }
    }
}

/// Renders a native inventory refresh report to `printer`.
pub fn render_refresh_human(
    report: &InventoryRefreshReport,
    _screen_reader: bool,
    printer: &Printer,
) {
    printer.header("AOS Native Advisory Inventory Refresh");
    if !report.drifted {
        printer.success("Native advisory inventory is up to date");
    } else {
        for change in &report.changes {
            printer.plain(&format!(
                "  {}.{}  {} -> {}",
                escape_terminal(&change.component, 64),
                escape_terminal(&change.field, 64),
                escape_terminal(&change.previous, 128),
                escape_terminal(&change.observed, 128),
            ));
        }
        if report.updated {
            printer.success("Updated security/advisories/native-inventory.json");
        } else if report.check_only {
            printer.error("Drift detected under --check; native-inventory.json was not modified");
        }
    }
    for warning in &report.warnings {
        printer.warning(&escape_terminal(warning, 512));
    }
}

/// Renders an advisory snapshot refresh report to `printer`.
pub fn render_refresh_snapshot_human(
    report: &SnapshotRefreshReport,
    _screen_reader: bool,
    printer: &Printer,
) {
    printer.header("AOS Advisory Snapshot Refresh");
    printer.kv("Target date (UTC)", &report.generated_on);
    printer.kv("RustSec revision", &report.rustsec_revision);
    printer.kv("Maximum age (days)", &report.maximum_age_days.to_string());

    if !report.changes.is_empty() {
        for change in &report.changes {
            printer.plain(&format!(
                "  {:<18} {} -> {}",
                escape_terminal(&change.field, 64),
                escape_terminal(&change.previous, 128),
                escape_terminal(&change.updated, 128),
            ));
        }
    }

    for warning in &report.warnings {
        printer.warning(&escape_terminal(warning, 512));
    }
    for issue in &report.issues {
        printer.error(&escape_terminal(issue, 512));
    }

    if !report.issues.is_empty() {
        printer.error("Snapshot consistency check failed; snapshot.json was not modified");
    } else if !report.changed {
        printer.success("Advisory snapshot metadata is up to date");
    } else if report.updated {
        printer.success("Updated security/advisories/snapshot.json");
    } else if report.check_only {
        printer.error("Snapshot changes detected under --check; snapshot.json was not modified");
    }
}

/// Renders a generated release advisory disposition summary to `printer`.
pub fn render_generate_human(
    report: &GenerateDispositionReport,
    _screen_reader: bool,
    printer: &Printer,
) {
    printer.header("AOS Release Advisory Disposition");
    printer.kv("Output", &report.output);
    printer.kv(
        "Registry",
        &format!("{} ({})", report.registry, report.tier),
    );
    printer.kv("Plan digest", &report.plan_digest);
    printer.kv("SBOM digest", &report.sbom_digest);
    printer.kv("Reviewed at", &report.reviewed_at);
    printer.kv("Authority", &report.authority_id);
    printer.kv("Sources", &report.sources.len().to_string());
    printer.kv(
        "Unresolved",
        &report.unresolved_advisories.len().to_string(),
    );
    if report.draft_with_unresolved {
        printer.warning(
            "Draft disposition contains unresolved advisories; production-tier assembly will reject it",
        );
    } else {
        printer.success("Wrote canonical advisory-disposition.json");
    }
}

/// Renders an advisory disposition verification result to `printer`.
pub fn render_verify_human(
    report: &VerifyDispositionReport,
    _screen_reader: bool,
    printer: &Printer,
) {
    printer.header("AOS Release Advisory Disposition Verification");
    if !report.registry.is_empty() {
        printer.kv(
            "Registry",
            &format!("{} ({})", report.registry, report.tier),
        );
    }
    if !report.plan_digest.is_empty() {
        printer.kv("Plan digest", &report.plan_digest);
        printer.kv("SBOM digest", &report.sbom_digest);
    }
    if report.valid {
        printer.kv("Sources", &report.source_count.to_string());
        printer.kv("Unresolved", &report.unresolved_count.to_string());
        printer.success("Advisory disposition is valid for this plan, SBOM, and registry tier");
    } else if let Some(error) = &report.error {
        printer.error(&escape_terminal(error, 512));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot(rustsec_revision: &str) -> SnapshotStatusSummary {
        SnapshotStatusSummary {
            generated_on: "2026-10-22".to_string(),
            maximum_age_days: 30,
            age_days: 3,
            stale: false,
            future_dated: false,
            rustsec_revision: rustsec_revision.to_string(),
            native_findings_count: 0,
        }
    }

    #[test]
    fn format_snapshot_summary_truncates_multibyte_utf8_without_panicking() {
        // Byte index 12 lands inside a multi-byte character for both strings.
        let mixed = sample_snapshot("0123456789αβγδ");
        assert_eq!(
            format_snapshot_summary(&mixed),
            "2026-10-22 (3d old / max 30d)  rustsec=0123456789αβ"
        );

        let emoji = sample_snapshot("🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀");
        assert_eq!(
            format_snapshot_summary(&emoji),
            "2026-10-22 (3d old / max 30d)  rustsec=🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀"
        );
    }

    #[test]
    fn render_status_human_handles_multibyte_rustsec_revision() {
        let report = AdvisoryStatusReport {
            today: "2026-10-25".to_string(),
            healthy: true,
            snapshot: sample_snapshot("rev-日本語-🚀-extra"),
            native_inventory: NativeInventorySummary {
                tracked_components: 0,
                drifted_components: 0,
                total_patches: 0,
                verified_patches: 0,
                failed_patches: 0,
                components: Vec::new(),
            },
            exceptions: ExceptionsSummary {
                total: 0,
                active: 0,
                expiring_soon: 0,
                expired: 0,
                oversized: 0,
                entries: Vec::new(),
            },
            discovery_cached: false,
            repology_vulnerable: Vec::new(),
        };

        let printer = Printer::new(0, true, false);
        render_status_human(&report, true, &printer);
    }
}
