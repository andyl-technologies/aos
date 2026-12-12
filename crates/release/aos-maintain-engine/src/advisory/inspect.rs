//! Advisory `status`, `check`, and `scan` subcommand adapters.

use anyhow::Result;
use aos_advisory::advisory::{
    evaluate_check, evaluate_status, render_check_human, render_status_human,
};
use aos_advisory::scan::{LiveQueryConfig, evaluate_scan, render_scan_human};
use aos_cli_ui::output::Printer;
use aos_package_maintenance::presentation::{CommandCompletion, CommandDisposition, PrimaryValue};

use crate::options::{
    Cli, MaintainAdvisoryCheckArgs, MaintainAdvisoryScanArgs, MaintainAdvisoryStatusArgs,
    MaintainArgs,
};

use super::{
    AdvisoryContext, AdvisoryOutcome, error_diagnostic, kv_map, load_cached_discovery,
    locate_repository_root,
};

pub(super) fn run_status(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryStatusArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let ctx = AdvisoryContext::new(cli, args, printer, "advisory-status", "status");
    let today = match ctx.parse_today(sub.today.as_deref()) {
        Ok(date) => date,
        Err(done) => return Ok(*done),
    };
    let repo = match ctx.require_repo()? {
        Ok(root) => root,
        Err(done) => return Ok(done),
    };
    let cached_discovery = load_cached_discovery(args);
    let report = match evaluate_status(&repo, today, cached_discovery.as_ref()) {
        Ok(report) => report,
        Err(error) => {
            return ctx.operation_failed(
                "maintain.advisory-status-failed",
                &format!("{error:#}"),
                None,
            );
        }
    };
    let values = kv_map([
        ("healthy", report.healthy.to_string()),
        ("snapshotAgeDays", report.snapshot.age_days.to_string()),
        ("snapshotStale", report.snapshot.stale.to_string()),
        (
            "trackedComponents",
            report.native_inventory.tracked_components.to_string(),
        ),
        (
            "verifiedPatches",
            report.native_inventory.verified_patches.to_string(),
        ),
        ("expiredExceptions", report.exceptions.expired.to_string()),
        (
            "repologyVulnerable",
            report.repology_vulnerable.len().to_string(),
        ),
    ]);
    ctx.finish_enveloped(
        &report,
        AdvisoryOutcome {
            disposition: CommandDisposition::Success,
            values,
            diagnostics: Vec::new(),
            primary: Vec::new(),
            next_actions: Vec::new(),
        },
        || render_status_human(&report, args.screen_reader, printer),
    )
}

pub(super) fn run_check(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryCheckArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let ctx = AdvisoryContext::new(cli, args, printer, "advisory-check", "check");
    let today = match ctx.parse_today(sub.today.as_deref()) {
        Ok(date) => date,
        Err(done) => return Ok(*done),
    };
    let repo = match ctx.require_repo()? {
        Ok(root) => root,
        Err(done) => return Ok(done),
    };
    let report = evaluate_check(&repo, today, sub.offline);
    let values = kv_map([
        ("passed", report.passed.to_string()),
        ("offline", report.offline.to_string()),
        ("failureCount", report.failures.len().to_string()),
    ]);
    let diagnostics = report
        .failures
        .iter()
        .map(|failure| {
            error_diagnostic(
                &failure.code,
                failure.summary.clone(),
                Some(&failure.remediation),
            )
        })
        .collect();
    let disposition = if report.passed {
        CommandDisposition::Success
    } else {
        CommandDisposition::OperationFailed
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
        || render_check_human(&report, args.screen_reader, printer),
    )
}

pub(super) async fn run_scan(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryScanArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let ctx = AdvisoryContext::new(cli, args, printer, "advisory-scan", "scan");
    let today = match ctx.parse_today(sub.today.as_deref()) {
        Ok(date) => date,
        Err(done) => return Ok(*done),
    };
    let repo = locate_repository_root().ok();
    if sub.sbom.is_none() && repo.is_none() {
        return ctx.operation_failed(
            "maintain.advisory-repo-not-found",
            "cannot locate repository root containing security/advisories/ and no --sbom was provided",
            Some("Pass --sbom <SPDX_JSON> or run from inside an AOS repository checkout"),
        );
    }
    let live_config = sub.live.then(|| {
        LiveQueryConfig::new(
            sub.osv_url.as_deref(),
            sub.ghsa,
            sub.ghsa_url.as_deref(),
            &sub.token_env,
        )
    });
    let report = match evaluate_scan(
        repo.as_deref(),
        sub.sbom.as_deref(),
        sub.osv_report.as_deref(),
        live_config.as_ref(),
        sub.output.as_deref(),
        today,
    )
    .await
    {
        Ok(report) => report,
        Err(error) => {
            return ctx.operation_failed(
                "maintain.advisory-scan-failed",
                &format!("{error:#}"),
                Some("Verify SBOM/report inputs, network reachability, or API URLs and retry"),
            );
        }
    };
    let mut values = kv_map([
        ("mode", report.mode.clone()),
        ("packagesScanned", report.packages_scanned.to_string()),
        ("totalFindings", report.total_findings.to_string()),
        ("unresolvedCount", report.unresolved_count.to_string()),
        ("exceptedCount", report.excepted_count.to_string()),
    ]);
    if let Some(output) = &report.output_report {
        values.insert("outputReport".to_string(), output.clone());
    }
    let primary = report
        .output_report
        .clone()
        .map(|value| {
            vec![PrimaryValue {
                name: "osvReportPath".to_string(),
                value,
            }]
        })
        .unwrap_or_default();
    let (disposition, diagnostics) = if report.unresolved_count > 0 {
        (
            CommandDisposition::OperationFailed,
            vec![error_diagnostic(
                "maintain.advisory-unresolved-vulnerabilities",
                format!(
                    "advisory scan found {} unresolved vulnerabilities across {} scanned packages",
                    report.unresolved_count, report.packages_scanned
                ),
                Some(
                    "Upgrade affected packages or record a bounded exception in security/advisories/exceptions.json after security review",
                ),
            )],
        )
    } else {
        (CommandDisposition::Success, Vec::new())
    };
    ctx.finish_raw_json(
        &report,
        AdvisoryOutcome {
            disposition,
            values,
            diagnostics,
            primary,
            next_actions: Vec::new(),
        },
        || render_scan_human(&report, args.screen_reader, printer),
    )
}
