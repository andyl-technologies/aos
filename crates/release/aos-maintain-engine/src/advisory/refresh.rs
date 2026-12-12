//! Advisory `refresh-inventory` and `refresh-snapshot` subcommand adapters.

use anyhow::Result;
use aos_advisory::advisory::inventory::refresh_native_inventory;
use aos_advisory::advisory::snapshot::refresh_snapshot;
use aos_advisory::advisory::{render_refresh_human, render_refresh_snapshot_human};
use aos_cli_ui::output::Printer;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandDisposition, EffectClass, NextAction,
};

use crate::options::{
    Cli, MaintainAdvisoryRefreshInventoryArgs, MaintainAdvisoryRefreshSnapshotArgs, MaintainArgs,
};

use super::{AdvisoryContext, AdvisoryOutcome, error_diagnostic, kv_map};

pub(super) fn run_refresh_inventory(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryRefreshInventoryArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let ctx = AdvisoryContext::new(
        cli,
        args,
        printer,
        "advisory-refresh-inventory",
        "refresh-inventory",
    );
    let repo = match ctx.require_repo()? {
        Ok(root) => root,
        Err(done) => return Ok(done),
    };
    let report = match refresh_native_inventory(&repo, sub.check) {
        Ok(report) => report,
        Err(error) => {
            return ctx.operation_failed(
                "maintain.advisory-refresh-failed",
                &format!("{error:#}"),
                Some("Inspect security/advisories/native-inventory.json and its referenced files"),
            );
        }
    };
    let values = kv_map([
        ("checkOnly", report.check_only.to_string()),
        ("drifted", report.drifted.to_string()),
        ("updated", report.updated.to_string()),
        ("changeCount", report.changes.len().to_string()),
    ]);
    let (disposition, diagnostics, next_actions) = if report.check_only && report.drifted {
        (
            CommandDisposition::OperationFailed,
            vec![error_diagnostic(
                "maintain.advisory-inventory-drift",
                format!(
                    "native-inventory.json has {} drifted fields",
                    report.changes.len()
                ),
                Some("Review component changes and run `aos maintain advisory refresh-inventory`"),
            )],
            vec![NextAction {
                label: "Update native-inventory.json in place".to_string(),
                argv: vec![
                    "aos".to_string(),
                    "maintain".to_string(),
                    "advisory".to_string(),
                    "refresh-inventory".to_string(),
                ],
                reason: "recomputes versions and patch SHA-256 digests from repository files"
                    .to_string(),
                prerequisites: vec!["review the reported version and patch changes".to_string()],
                effect_class: EffectClass::LocalMutation,
                bound_context: None,
            }],
        )
    } else {
        (CommandDisposition::Success, Vec::new(), Vec::new())
    };
    ctx.finish_enveloped(
        &report,
        AdvisoryOutcome {
            disposition,
            values,
            diagnostics,
            primary: Vec::new(),
            next_actions,
        },
        || render_refresh_human(&report, args.screen_reader, printer),
    )
}

pub(super) fn run_refresh_snapshot(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryRefreshSnapshotArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let ctx = AdvisoryContext::new(
        cli,
        args,
        printer,
        "advisory-refresh-snapshot",
        "refresh-snapshot",
    );
    let today = match ctx.parse_today(sub.today.as_deref()) {
        Ok(date) => date,
        Err(done) => return Ok(*done),
    };
    let repo = match ctx.require_repo()? {
        Ok(root) => root,
        Err(done) => return Ok(done),
    };
    let report = match refresh_snapshot(
        &repo,
        today,
        sub.rustsec_rev.as_deref(),
        sub.maximum_age_days,
        sub.check,
    ) {
        Ok(report) => report,
        Err(error) => {
            return ctx.operation_failed(
                "maintain.advisory-snapshot-refresh-failed",
                &format!("{error:#}"),
                Some(
                    "Verify security/advisories/{snapshot,exceptions,native-inventory}.json and retry",
                ),
            );
        }
    };
    let values = kv_map([
        ("checkOnly", report.check_only.to_string()),
        ("changed", report.changed.to_string()),
        ("updated", report.updated.to_string()),
        ("generatedOn", report.generated_on.clone()),
        ("rustsecRevision", report.rustsec_revision.clone()),
        ("issueCount", report.issues.len().to_string()),
    ]);
    let (disposition, diagnostics) = if !report.issues.is_empty() {
        (
            CommandDisposition::OperationFailed,
            report
                .issues
                .iter()
                .map(|issue| {
                    error_diagnostic(
                        "maintain.advisory-snapshot-consistency-error",
                        issue.clone(),
                        Some(
                            "Resolve native-inventory or exception drift before refreshing snapshot.json",
                        ),
                    )
                })
                .collect(),
        )
    } else if report.check_only && report.changed {
        (
            CommandDisposition::OperationFailed,
            vec![error_diagnostic(
                "maintain.advisory-snapshot-drift",
                format!(
                    "snapshot.json requires {} metadata updates under --check",
                    report.changes.len()
                ),
                Some(
                    "Re-run `aos maintain advisory refresh-snapshot` without --check to write snapshot.json",
                ),
            )],
        )
    } else {
        (CommandDisposition::Success, Vec::new())
    };
    ctx.finish_enveloped(
        &report,
        AdvisoryOutcome {
            disposition,
            values,
            diagnostics,
            primary: Vec::new(),
            next_actions: Vec::new(),
        },
        || render_refresh_snapshot_human(&report, args.screen_reader, printer),
    )
}
