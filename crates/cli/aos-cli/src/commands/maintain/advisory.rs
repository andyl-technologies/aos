//! Thin CLI adapter wiring `aos maintain advisory` subcommands to
//! [`aos_advisory`] and wrapping results in `aos.maintain/v2` completions.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::SystemTime;

use anyhow::{Context as _, Result};
use aos_advisory::advisory::disposition::{generate_disposition, verify_disposition_files};
use aos_advisory::advisory::inventory::refresh_native_inventory;
use aos_advisory::advisory::snapshot::refresh_snapshot;
use aos_advisory::advisory::{
    ADVISORY_CLI_SCHEMA, AdvisoryJsonEnvelope, SNAPSHOT_REL_PATH, evaluate_check, evaluate_status,
    locate_repository_root_from, parse_today, render_check_human, render_generate_human,
    render_refresh_human, render_refresh_snapshot_human, render_status_human, render_verify_human,
};
use aos_advisory::scan::{LiveQueryConfig, evaluate_scan, render_scan_human};
use aos_cli_ui::output::Printer;
use aos_package_maintenance::discovery::DiscoverySnapshotV1;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, Diagnostic, DiagnosticSeverity,
    EffectClass, NextAction, PrimaryValue, escape_terminal,
};
use serde::Serialize;

use crate::cli::{
    Cli, MaintainAdvisoryArgs, MaintainAdvisoryCheckArgs, MaintainAdvisoryCommand,
    MaintainAdvisoryGenerateDispositionArgs, MaintainAdvisoryRefreshInventoryArgs,
    MaintainAdvisoryRefreshSnapshotArgs, MaintainAdvisoryScanArgs, MaintainAdvisoryStatusArgs,
    MaintainAdvisoryVerifyDispositionArgs, MaintainArgs,
};

use super::{completion, current_store, diagnostic, write_json};

/// Returns the stable maintenance command name for an advisory invocation.
#[must_use]
pub(super) const fn command_name(command: &MaintainAdvisoryArgs) -> &'static str {
    match command.command {
        MaintainAdvisoryCommand::Status(_) => "advisory-status",
        MaintainAdvisoryCommand::Check(_) => "advisory-check",
        MaintainAdvisoryCommand::Scan(_) => "advisory-scan",
        MaintainAdvisoryCommand::RefreshInventory(_) => "advisory-refresh-inventory",
        MaintainAdvisoryCommand::RefreshSnapshot(_) => "advisory-refresh-snapshot",
        MaintainAdvisoryCommand::GenerateDisposition(_) => "advisory-generate-disposition",
        MaintainAdvisoryCommand::VerifyDisposition(_) => "advisory-verify-disposition",
    }
}

/// Returns the progress activity label for long-running advisory checks.
#[must_use]
pub(super) const fn activity_label(command: &MaintainAdvisoryArgs) -> Option<&'static str> {
    match &command.command {
        MaintainAdvisoryCommand::Check(args) if !args.offline => {
            Some("Running advisory freshness, native inventory, and checks.advisories gate")
        }
        MaintainAdvisoryCommand::Scan(args) if args.live => {
            Some("Querying live OSV/GHSA advisory databases")
        }
        MaintainAdvisoryCommand::GenerateDisposition(args) if args.live => {
            Some("Querying live OSV/GHSA advisories and generating canonical disposition")
        }
        _ => None,
    }
}

/// Dispatches `aos maintain advisory` subcommands.
///
/// # Errors
///
/// Returns an error only when constructing an internally inconsistent
/// maintenance command completion or when stdout serialization fails.
pub(super) async fn run(
    cli: &Cli,
    args: &MaintainArgs,
    command: &MaintainAdvisoryArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    match &command.command {
        MaintainAdvisoryCommand::Status(sub) => run_status(cli, args, sub, printer),
        MaintainAdvisoryCommand::Check(sub) => run_check(cli, args, sub, printer),
        MaintainAdvisoryCommand::Scan(sub) => run_scan(cli, args, sub, printer).await,
        MaintainAdvisoryCommand::RefreshInventory(sub) => {
            run_refresh_inventory(cli, args, sub, printer)
        }
        MaintainAdvisoryCommand::RefreshSnapshot(sub) => {
            run_refresh_snapshot(cli, args, sub, printer)
        }
        MaintainAdvisoryCommand::GenerateDisposition(sub) => {
            run_generate_disposition(cli, args, sub, printer).await
        }
        MaintainAdvisoryCommand::VerifyDisposition(sub) => {
            run_verify_disposition(cli, args, sub, printer)
        }
    }
}

fn locate_repository_root() -> Result<PathBuf> {
    let cwd = std::env::current_dir().context("resolving current working directory")?;
    if let Ok(coordinates) = super::inventory::repository_coordinates(&cwd)
        && coordinates.root.join(SNAPSHOT_REL_PATH).is_file()
    {
        return Ok(coordinates.root);
    }
    locate_repository_root_from(&cwd)
}

fn load_cached_discovery(args: &MaintainArgs) -> Option<DiscoverySnapshotV1> {
    let (store, _) = current_store(args).ok()?;
    store.read_discovery().ok().flatten()
}

fn run_status(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryStatusArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let today = match parse_today(sub.today.as_deref()) {
        Ok(date) => date,
        Err(error) => {
            return invalid_invocation("advisory-status", "maintain.advisory-invalid-date", &error);
        }
    };

    let repo = match locate_repository_root() {
        Ok(root) => root,
        Err(error) => {
            return operation_failed(
                cli,
                args,
                "advisory-status",
                "maintain.advisory-repo-not-found",
                &format!("{error:#}"),
                Some("Run from inside an AOS repository checkout containing security/advisories/"),
                printer,
            );
        }
    };

    let cached_discovery = load_cached_discovery(args);
    let report = match evaluate_status(&repo, today, cached_discovery.as_ref()) {
        Ok(report) => report,
        Err(error) => {
            return operation_failed(
                cli,
                args,
                "advisory-status",
                "maintain.advisory-status-failed",
                &format!("{error:#}"),
                None,
                printer,
            );
        }
    };

    let mut values = BTreeMap::new();
    values.insert("healthy".to_string(), report.healthy.to_string());
    values.insert(
        "snapshotAgeDays".to_string(),
        report.snapshot.age_days.to_string(),
    );
    values.insert(
        "snapshotStale".to_string(),
        report.snapshot.stale.to_string(),
    );
    values.insert(
        "trackedComponents".to_string(),
        report.native_inventory.tracked_components.to_string(),
    );
    values.insert(
        "verifiedPatches".to_string(),
        report.native_inventory.verified_patches.to_string(),
    );
    values.insert(
        "expiredExceptions".to_string(),
        report.exceptions.expired.to_string(),
    );
    values.insert(
        "repologyVulnerable".to_string(),
        report.repology_vulnerable.len().to_string(),
    );

    emit_or_mark_rendered(cli, args, "status", &report, &mut values, || {
        render_status_human(&report, args.screen_reader, printer);
    })?;

    completion(
        "advisory-status",
        CommandDisposition::Success,
        CommandData {
            values,
            ..CommandData::default()
        },
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}

fn run_check(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryCheckArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let today = match parse_today(sub.today.as_deref()) {
        Ok(date) => date,
        Err(error) => {
            return invalid_invocation("advisory-check", "maintain.advisory-invalid-date", &error);
        }
    };

    let repo = match locate_repository_root() {
        Ok(root) => root,
        Err(error) => {
            return operation_failed(
                cli,
                args,
                "advisory-check",
                "maintain.advisory-repo-not-found",
                &format!("{error:#}"),
                Some("Run from inside an AOS repository checkout containing security/advisories/"),
                printer,
            );
        }
    };

    let report = evaluate_check(&repo, today, sub.offline);

    let mut values = BTreeMap::new();
    values.insert("passed".to_string(), report.passed.to_string());
    values.insert("offline".to_string(), report.offline.to_string());
    values.insert(
        "failureCount".to_string(),
        report.failures.len().to_string(),
    );

    emit_or_mark_rendered(cli, args, "check", &report, &mut values, || {
        render_check_human(&report, args.screen_reader, printer);
    })?;

    let diagnostics = report
        .failures
        .iter()
        .map(|failure| Diagnostic {
            code: failure.code.clone(),
            severity: DiagnosticSeverity::Error,
            summary: failure.summary.clone(),
            detail: None,
            span: None,
            remediation: Some(failure.remediation.clone()),
        })
        .collect();

    let disposition = if report.passed {
        CommandDisposition::Success
    } else {
        CommandDisposition::OperationFailed
    };

    completion(
        "advisory-check",
        disposition,
        CommandData {
            values,
            ..CommandData::default()
        },
        diagnostics,
        Vec::new(),
        Vec::new(),
    )
}

async fn run_scan(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryScanArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let today = match parse_today(sub.today.as_deref()) {
        Ok(date) => date,
        Err(error) => {
            return invalid_invocation("advisory-scan", "maintain.advisory-invalid-date", &error);
        }
    };

    let repo = locate_repository_root().ok();
    if sub.sbom.is_none() && repo.is_none() {
        return operation_failed(
            cli,
            args,
            "advisory-scan",
            "maintain.advisory-repo-not-found",
            "cannot locate repository root containing security/advisories/ and no --sbom was provided",
            Some("Pass --sbom <SPDX_JSON> or run from inside an AOS repository checkout"),
            printer,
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
            return operation_failed(
                cli,
                args,
                "advisory-scan",
                "maintain.advisory-scan-failed",
                &format!("{error:#}"),
                Some("Verify SBOM/report inputs, network reachability, or API URLs and retry"),
                printer,
            );
        }
    };

    let mut values = BTreeMap::new();
    values.insert("mode".to_string(), report.mode.clone());
    values.insert(
        "packagesScanned".to_string(),
        report.packages_scanned.to_string(),
    );
    values.insert(
        "totalFindings".to_string(),
        report.total_findings.to_string(),
    );
    values.insert(
        "unresolvedCount".to_string(),
        report.unresolved_count.to_string(),
    );
    values.insert(
        "exceptedCount".to_string(),
        report.excepted_count.to_string(),
    );
    if let Some(output) = &report.output_report {
        values.insert("outputReport".to_string(), output.clone());
    }

    if cli.json {
        write_json(&report)?;
        values.insert("interactiveRendered".to_string(), "true".to_string());
    } else if !args.jsonl {
        render_scan_human(&report, args.screen_reader, printer);
        values.insert("interactiveRendered".to_string(), "true".to_string());
    }

    let primary = report
        .output_report
        .clone()
        .map(|path| {
            vec![PrimaryValue {
                name: "osvReportPath".to_string(),
                value: path,
            }]
        })
        .unwrap_or_default();

    let (disposition, diagnostics) = if report.unresolved_count > 0 {
        (
            CommandDisposition::OperationFailed,
            vec![Diagnostic {
                code: "maintain.advisory-unresolved-vulnerabilities".to_string(),
                severity: DiagnosticSeverity::Error,
                summary: format!(
                    "advisory scan found {} unresolved vulnerabilities across {} scanned packages",
                    report.unresolved_count, report.packages_scanned
                ),
                detail: None,
                span: None,
                remediation: Some(
                    "Upgrade affected packages or record a bounded exception in security/advisories/exceptions.json after security review"
                        .to_string(),
                ),
            }],
        )
    } else {
        (CommandDisposition::Success, Vec::new())
    };

    completion(
        "advisory-scan",
        disposition,
        CommandData {
            values,
            ..CommandData::default()
        },
        diagnostics,
        primary,
        Vec::new(),
    )
}

fn run_refresh_inventory(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryRefreshInventoryArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let repo = match locate_repository_root() {
        Ok(root) => root,
        Err(error) => {
            return operation_failed(
                cli,
                args,
                "advisory-refresh-inventory",
                "maintain.advisory-repo-not-found",
                &format!("{error:#}"),
                Some("Run from inside an AOS repository checkout containing security/advisories/"),
                printer,
            );
        }
    };

    let report = match refresh_native_inventory(&repo, sub.check) {
        Ok(report) => report,
        Err(error) => {
            return operation_failed(
                cli,
                args,
                "advisory-refresh-inventory",
                "maintain.advisory-refresh-failed",
                &format!("{error:#}"),
                Some("Inspect security/advisories/native-inventory.json and its referenced files"),
                printer,
            );
        }
    };

    let mut values = BTreeMap::new();
    values.insert("checkOnly".to_string(), report.check_only.to_string());
    values.insert("drifted".to_string(), report.drifted.to_string());
    values.insert("updated".to_string(), report.updated.to_string());
    values.insert("changeCount".to_string(), report.changes.len().to_string());

    emit_or_mark_rendered(cli, args, "refresh-inventory", &report, &mut values, || {
        render_refresh_human(&report, args.screen_reader, printer);
    })?;

    let (disposition, diagnostics, next_actions) = if report.check_only && report.drifted {
        (
            CommandDisposition::OperationFailed,
            vec![Diagnostic {
                code: "maintain.advisory-inventory-drift".to_string(),
                severity: DiagnosticSeverity::Error,
                summary: format!(
                    "native-inventory.json has {} drifted fields",
                    report.changes.len()
                ),
                detail: None,
                span: None,
                remediation: Some(
                    "Review component changes and run `aos maintain advisory refresh-inventory`"
                        .to_string(),
                ),
            }],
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

    completion(
        "advisory-refresh-inventory",
        disposition,
        CommandData {
            values,
            ..CommandData::default()
        },
        diagnostics,
        Vec::new(),
        next_actions,
    )
}

fn run_refresh_snapshot(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryRefreshSnapshotArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let today = match parse_today(sub.today.as_deref()) {
        Ok(date) => date,
        Err(error) => {
            return invalid_invocation(
                "advisory-refresh-snapshot",
                "maintain.advisory-invalid-date",
                &error,
            );
        }
    };

    let repo = match locate_repository_root() {
        Ok(root) => root,
        Err(error) => {
            return operation_failed(
                cli,
                args,
                "advisory-refresh-snapshot",
                "maintain.advisory-repo-not-found",
                &format!("{error:#}"),
                Some("Run from inside an AOS repository checkout containing security/advisories/"),
                printer,
            );
        }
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
            return operation_failed(
                cli,
                args,
                "advisory-refresh-snapshot",
                "maintain.advisory-snapshot-refresh-failed",
                &format!("{error:#}"),
                Some(
                    "Verify security/advisories/{snapshot,exceptions,native-inventory}.json and retry",
                ),
                printer,
            );
        }
    };

    let mut values = BTreeMap::new();
    values.insert("checkOnly".to_string(), report.check_only.to_string());
    values.insert("changed".to_string(), report.changed.to_string());
    values.insert("updated".to_string(), report.updated.to_string());
    values.insert("generatedOn".to_string(), report.generated_on.clone());
    values.insert(
        "rustsecRevision".to_string(),
        report.rustsec_revision.clone(),
    );
    values.insert("issueCount".to_string(), report.issues.len().to_string());

    emit_or_mark_rendered(cli, args, "refresh-snapshot", &report, &mut values, || {
        render_refresh_snapshot_human(&report, args.screen_reader, printer);
    })?;

    let (disposition, diagnostics) = if !report.issues.is_empty() {
        (
            CommandDisposition::OperationFailed,
            report
                .issues
                .iter()
                .map(|issue| Diagnostic {
                    code: "maintain.advisory-snapshot-consistency-error".to_string(),
                    severity: DiagnosticSeverity::Error,
                    summary: issue.clone(),
                    detail: None,
                    span: None,
                    remediation: Some(
                        "Resolve native-inventory or exception drift before refreshing snapshot.json"
                            .to_string(),
                    ),
                })
                .collect(),
        )
    } else if report.check_only && report.changed {
        (
            CommandDisposition::OperationFailed,
            vec![Diagnostic {
                code: "maintain.advisory-snapshot-drift".to_string(),
                severity: DiagnosticSeverity::Error,
                summary: format!(
                    "snapshot.json requires {} metadata updates under --check",
                    report.changes.len()
                ),
                detail: None,
                span: None,
                remediation: Some(
                    "Re-run `aos maintain advisory refresh-snapshot` without --check to write snapshot.json"
                        .to_string(),
                ),
            }],
        )
    } else {
        (CommandDisposition::Success, Vec::new())
    };

    completion(
        "advisory-refresh-snapshot",
        disposition,
        CommandData {
            values,
            ..CommandData::default()
        },
        diagnostics,
        Vec::new(),
        Vec::new(),
    )
}

async fn run_generate_disposition(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryGenerateDispositionArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let today = match parse_today(sub.today.as_deref()) {
        Ok(date) => date,
        Err(error) => {
            return invalid_invocation(
                "advisory-generate-disposition",
                "maintain.advisory-invalid-date",
                &error,
            );
        }
    };

    let repo = match locate_repository_root() {
        Ok(root) => root,
        Err(error) => {
            return operation_failed(
                cli,
                args,
                "advisory-generate-disposition",
                "maintain.advisory-repo-not-found",
                &format!("{error:#}"),
                Some("Run from inside an AOS repository checkout containing security/advisories/"),
                printer,
            );
        }
    };

    let reviewed_at = match sub.today.as_deref() {
        Some(_) => today.format_rfc3339_midnight(),
        None => humantime::format_rfc3339_seconds(SystemTime::now()).to_string(),
    };

    let live_config = sub.live.then(|| {
        LiveQueryConfig::new(
            sub.osv_url.as_deref(),
            sub.ghsa,
            sub.ghsa_url.as_deref(),
            &sub.token_env,
        )
    });

    let report = match generate_disposition(
        &repo,
        &sub.plan,
        &sub.sbom,
        &sub.output,
        today,
        &reviewed_at,
        &sub.authority,
        sub.osv_report.as_deref(),
        live_config.as_ref(),
        sub.allow_unresolved,
    )
    .await
    {
        Ok(report) => report,
        Err(error) => {
            return operation_failed(
                cli,
                args,
                "advisory-generate-disposition",
                "maintain.advisory-disposition-generation-failed",
                &format!("{error:#}"),
                Some("Resolve reported findings or refresh security/advisories/ before retrying"),
                printer,
            );
        }
    };

    let mut values = BTreeMap::new();
    values.insert("output".to_string(), report.output.clone());
    values.insert("planDigest".to_string(), report.plan_digest.clone());
    values.insert("sbomDigest".to_string(), report.sbom_digest.clone());
    values.insert(
        "unresolvedCount".to_string(),
        report.unresolved_advisories.len().to_string(),
    );

    emit_or_mark_rendered(
        cli,
        args,
        "generate-disposition",
        &report,
        &mut values,
        || {
            render_generate_human(&report, args.screen_reader, printer);
        },
    )?;

    completion(
        "advisory-generate-disposition",
        CommandDisposition::Success,
        CommandData {
            values,
            ..CommandData::default()
        },
        Vec::new(),
        vec![PrimaryValue {
            name: "dispositionPath".to_string(),
            value: report.output,
        }],
        Vec::new(),
    )
}

fn run_verify_disposition(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryVerifyDispositionArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let report = verify_disposition_files(&sub.plan, &sub.sbom, &sub.disposition);

    let mut values = BTreeMap::new();
    values.insert("valid".to_string(), report.valid.to_string());
    values.insert("planDigest".to_string(), report.plan_digest.clone());
    values.insert("sbomDigest".to_string(), report.sbom_digest.clone());
    values.insert("tier".to_string(), report.tier.clone());
    values.insert(
        "unresolvedCount".to_string(),
        report.unresolved_count.to_string(),
    );

    emit_or_mark_rendered(
        cli,
        args,
        "verify-disposition",
        &report,
        &mut values,
        || {
            render_verify_human(&report, args.screen_reader, printer);
        },
    )?;

    let (disposition, diagnostics) = if report.valid {
        (CommandDisposition::Success, Vec::new())
    } else {
        (
            CommandDisposition::OperationFailed,
            vec![Diagnostic {
                code: "maintain.advisory-disposition-invalid".to_string(),
                severity: DiagnosticSeverity::Error,
                summary: report
                    .error
                    .clone()
                    .unwrap_or_else(|| "advisory disposition failed verification".to_string()),
                detail: None,
                span: None,
                remediation: Some(
                    "Regenerate the disposition with `aos maintain advisory generate-disposition`"
                        .to_string(),
                ),
            }],
        )
    };

    completion(
        "advisory-verify-disposition",
        disposition,
        CommandData {
            values,
            ..CommandData::default()
        },
        diagnostics,
        Vec::new(),
        Vec::new(),
    )
}

fn emit_or_mark_rendered<T: Serialize, F: FnOnce()>(
    cli: &Cli,
    args: &MaintainArgs,
    command: &'static str,
    payload: &T,
    values: &mut BTreeMap<String, String>,
    render_human: F,
) -> Result<()> {
    if cli.json {
        write_json(&AdvisoryJsonEnvelope {
            schema_version: ADVISORY_CLI_SCHEMA,
            command,
            payload,
        })?;
        values.insert("interactiveRendered".to_string(), "true".to_string());
    } else if !args.jsonl {
        render_human();
        values.insert("interactiveRendered".to_string(), "true".to_string());
    }
    Ok(())
}

fn invalid_invocation(
    command: &str,
    code: &str,
    error: &anyhow::Error,
) -> Result<CommandCompletion> {
    completion(
        command,
        CommandDisposition::InvalidInvocation,
        CommandData::default(),
        vec![diagnostic(
            code,
            DiagnosticSeverity::Error,
            &format!("{error:#}"),
        )],
        Vec::new(),
        Vec::new(),
    )
}

fn operation_failed(
    cli: &Cli,
    args: &MaintainArgs,
    command: &'static str,
    code: &str,
    summary: &str,
    remediation: Option<&str>,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let mut values = BTreeMap::new();
    let payload = serde_json::json!({
        "ok": false,
        "code": code,
        "error": summary,
        "remediation": remediation,
    });
    if cli.json {
        write_json(&AdvisoryJsonEnvelope {
            schema_version: ADVISORY_CLI_SCHEMA,
            command,
            payload: &payload,
        })?;
        values.insert("interactiveRendered".to_string(), "true".to_string());
    } else if !args.jsonl {
        printer.error(&format!("{code}: {}", escape_terminal(summary, 4096)));
        if let Some(hint) = remediation {
            printer.plain(&format!("Remediation: {}", escape_terminal(hint, 4096)));
        }
        values.insert("interactiveRendered".to_string(), "true".to_string());
    }
    completion(
        command,
        CommandDisposition::OperationFailed,
        CommandData {
            values,
            ..CommandData::default()
        },
        vec![Diagnostic {
            code: code.to_string(),
            severity: DiagnosticSeverity::Error,
            summary: summary.to_string(),
            detail: None,
            span: None,
            remediation: remediation.map(str::to_string),
        }],
        Vec::new(),
        Vec::new(),
    )
}
