//! Thin adapter wiring `aos maintain advisory` subcommands to [`aos_advisory`]
//! and wrapping results in `aos.maintain/v2` completions.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::SystemTime;

use anyhow::{Context as _, Result};
use aos_advisory::advisory::disposition::{
    DispositionRequest, generate_disposition, verify_disposition_files,
};
use aos_advisory::advisory::inventory::refresh_native_inventory;
use aos_advisory::advisory::snapshot::refresh_snapshot;
use aos_advisory::advisory::{
    ADVISORY_CLI_SCHEMA, AdvisoryJsonEnvelope, CalendarDate, SNAPSHOT_REL_PATH, evaluate_check,
    evaluate_status, locate_repository_root_from, parse_today, render_check_human,
    render_generate_human, render_refresh_human, render_refresh_snapshot_human,
    render_status_human, render_verify_human,
};
use aos_advisory::scan::{LiveQueryConfig, evaluate_scan, render_scan_human};
use aos_cli_ui::output::Printer;
use aos_package_maintenance::discovery::DiscoverySnapshotV1;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, Diagnostic, DiagnosticSeverity,
    EffectClass, NextAction, PrimaryValue, escape_terminal,
};
use serde::Serialize;

use crate::options::{
    Cli, MaintainAdvisoryArgs, MaintainAdvisoryCheckArgs, MaintainAdvisoryCommand,
    MaintainAdvisoryGenerateDispositionArgs, MaintainAdvisoryRefreshInventoryArgs,
    MaintainAdvisoryRefreshSnapshotArgs, MaintainAdvisoryScanArgs, MaintainAdvisoryStatusArgs,
    MaintainAdvisoryVerifyDispositionArgs, MaintainArgs,
};

use super::{completion, current_store, diagnostic, write_json};

const REPO_NOT_FOUND_HINT: &str =
    "Run from inside an AOS repository checkout containing security/advisories/";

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

/// Shared execution context for one advisory subcommand.
struct AdvisoryContext<'a> {
    cli: &'a Cli,
    args: &'a MaintainArgs,
    printer: &'a Printer,
    command: &'static str,
    envelope_command: &'static str,
}

struct AdvisoryOutcome {
    disposition: CommandDisposition,
    values: BTreeMap<String, String>,
    diagnostics: Vec<Diagnostic>,
    primary: Vec<PrimaryValue>,
    next_actions: Vec<NextAction>,
}

impl<'a> AdvisoryContext<'a> {
    fn new(
        cli: &'a Cli,
        args: &'a MaintainArgs,
        printer: &'a Printer,
        command: &'static str,
        envelope_command: &'static str,
    ) -> Self {
        Self {
            cli,
            args,
            printer,
            command,
            envelope_command,
        }
    }

    fn parse_today(
        &self,
        raw: Option<&str>,
    ) -> std::result::Result<CalendarDate, Box<CommandCompletion>> {
        parse_today(raw).map_err(|error| Box::new(self.invalid_date(&error)))
    }

    fn invalid_date(&self, error: &anyhow::Error) -> CommandCompletion {
        completion(
            self.command,
            CommandDisposition::InvalidInvocation,
            CommandData::default(),
            vec![diagnostic(
                "maintain.advisory-invalid-date",
                DiagnosticSeverity::Error,
                &format!("{error:#}"),
            )],
            Vec::new(),
            Vec::new(),
        )
        .unwrap_or_else(|_| fallback_completion(self.command, CommandDisposition::InvalidInvocation))
    }

    fn require_repo(&self) -> Result<std::result::Result<PathBuf, CommandCompletion>> {
        match locate_repository_root() {
            Ok(root) => Ok(Ok(root)),
            Err(error) => Ok(Err(self.operation_failed(
                "maintain.advisory-repo-not-found",
                &format!("{error:#}"),
                Some(REPO_NOT_FOUND_HINT),
            )?)),
        }
    }

    fn operation_failed(
        &self,
        code: &str,
        summary: &str,
        remediation: Option<&str>,
    ) -> Result<CommandCompletion> {
        let mut values = BTreeMap::new();
        let payload = serde_json::json!({
            "ok": false,
            "code": code,
            "error": summary,
            "remediation": remediation,
        });
        if self.cli.json {
            write_json(&AdvisoryJsonEnvelope {
                schema_version: ADVISORY_CLI_SCHEMA,
                command: self.command,
                payload: &payload,
            })?;
            values.insert("interactiveRendered".to_string(), "true".to_string());
        } else if !self.args.jsonl {
            self.printer
                .error(&format!("{code}: {}", escape_terminal(summary, 4096)));
            if let Some(hint) = remediation {
                self.printer
                    .plain(&format!("Remediation: {}", escape_terminal(hint, 4096)));
            }
            values.insert("interactiveRendered".to_string(), "true".to_string());
        }
        completion(
            self.command,
            CommandDisposition::OperationFailed,
            CommandData {
                values,
                ..CommandData::default()
            },
            vec![error_diagnostic(code, summary, remediation)],
            Vec::new(),
            Vec::new(),
        )
    }

    fn finish_enveloped<T: Serialize>(
        &self,
        payload: &T,
        outcome: AdvisoryOutcome,
        render_human: impl FnOnce(),
    ) -> Result<CommandCompletion> {
        self.finish_inner(
            || {
                write_json(&AdvisoryJsonEnvelope {
                    schema_version: ADVISORY_CLI_SCHEMA,
                    command: self.envelope_command,
                    payload,
                })
            },
            outcome,
            render_human,
        )
    }

    fn finish_raw_json<T: Serialize>(
        &self,
        payload: &T,
        outcome: AdvisoryOutcome,
        render_human: impl FnOnce(),
    ) -> Result<CommandCompletion> {
        self.finish_inner(|| write_json(payload), outcome, render_human)
    }

    fn finish_inner(
        &self,
        emit_json: impl FnOnce() -> Result<()>,
        mut outcome: AdvisoryOutcome,
        render_human: impl FnOnce(),
    ) -> Result<CommandCompletion> {
        if self.cli.json {
            emit_json()?;
            outcome
                .values
                .insert("interactiveRendered".to_string(), "true".to_string());
        } else if !self.args.jsonl {
            render_human();
            outcome
                .values
                .insert("interactiveRendered".to_string(), "true".to_string());
        }
        completion(
            self.command,
            outcome.disposition,
            CommandData {
                values: outcome.values,
                ..CommandData::default()
            },
            outcome.diagnostics,
            outcome.primary,
            outcome.next_actions,
        )
    }
}

fn error_diagnostic(code: &str, summary: impl Into<String>, remediation: Option<&str>) -> Diagnostic {
    Diagnostic {
        code: code.to_string(),
        severity: DiagnosticSeverity::Error,
        summary: summary.into(),
        detail: None,
        span: None,
        remediation: remediation.map(str::to_string),
    }
}

fn kv_map<const N: usize>(pairs: [(&str, String); N]) -> BTreeMap<String, String> {
    pairs
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect()
}

fn fallback_completion(command: &str, disposition: CommandDisposition) -> CommandCompletion {
    CommandCompletion {
        result: aos_package_maintenance::presentation::MaintainCommandResult {
            schema_version: aos_package_maintenance::MAINTENANCE_CLI_V2.to_string(),
            command: command.to_string(),
            disposition,
            exit_code: disposition.exit_code(),
            run_id: None,
            data: CommandData::default(),
            primary_values: Vec::new(),
            diagnostics: Vec::new(),
            next_actions: Vec::new(),
        },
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

fn run_status(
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

fn run_check(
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

async fn run_scan(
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

fn run_refresh_inventory(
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

fn run_refresh_snapshot(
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

async fn run_generate_disposition(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryGenerateDispositionArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let ctx = AdvisoryContext::new(
        cli,
        args,
        printer,
        "advisory-generate-disposition",
        "generate-disposition",
    );
    let today = match ctx.parse_today(sub.today.as_deref()) {
        Ok(date) => date,
        Err(done) => return Ok(*done),
    };
    let repo = match ctx.require_repo()? {
        Ok(root) => root,
        Err(done) => return Ok(done),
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
    let report = match generate_disposition(&DispositionRequest {
        repo: &repo,
        plan_path: &sub.plan,
        sbom_path: &sub.sbom,
        output_path: &sub.output,
        today,
        reviewed_at: &reviewed_at,
        authority_id: &sub.authority,
        osv_report_path: sub.osv_report.as_deref(),
        live_config: live_config.as_ref(),
        allow_unresolved: sub.allow_unresolved,
    })
    .await
    {
        Ok(report) => report,
        Err(error) => {
            return ctx.operation_failed(
                "maintain.advisory-disposition-generation-failed",
                &format!("{error:#}"),
                Some("Resolve reported findings or refresh security/advisories/ before retrying"),
            );
        }
    };
    let values = kv_map([
        ("output", report.output.clone()),
        ("planDigest", report.plan_digest.clone()),
        ("sbomDigest", report.sbom_digest.clone()),
        (
            "unresolvedCount",
            report.unresolved_advisories.len().to_string(),
        ),
    ]);
    let output_path = report.output.clone();
    ctx.finish_enveloped(
        &report,
        AdvisoryOutcome {
            disposition: CommandDisposition::Success,
            values,
            diagnostics: Vec::new(),
            primary: vec![PrimaryValue {
                name: "dispositionPath".to_string(),
                value: output_path,
            }],
            next_actions: Vec::new(),
        },
        || render_generate_human(&report, args.screen_reader, printer),
    )
}

fn run_verify_disposition(
    cli: &Cli,
    args: &MaintainArgs,
    sub: &MaintainAdvisoryVerifyDispositionArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let ctx = AdvisoryContext::new(
        cli,
        args,
        printer,
        "advisory-verify-disposition",
        "verify-disposition",
    );
    let report = verify_disposition_files(&sub.plan, &sub.sbom, &sub.disposition);
    let values = kv_map([
        ("valid", report.valid.to_string()),
        ("planDigest", report.plan_digest.clone()),
        ("sbomDigest", report.sbom_digest.clone()),
        ("tier", report.tier.clone()),
        ("unresolvedCount", report.unresolved_count.to_string()),
    ]);
    let (disposition, diagnostics) = if report.valid {
        (CommandDisposition::Success, Vec::new())
    } else {
        (
            CommandDisposition::OperationFailed,
            vec![error_diagnostic(
                "maintain.advisory-disposition-invalid",
                report
                    .error
                    .clone()
                    .unwrap_or_else(|| "advisory disposition failed verification".to_string()),
                Some(
                    "Regenerate the disposition with `aos maintain advisory generate-disposition`",
                ),
            )],
        )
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
        || render_verify_human(&report, args.screen_reader, printer),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_args(jsonl: bool) -> (Cli, MaintainArgs, Printer) {
        let cli = Cli {
            quiet: true,
            ..Cli::default()
        };
        let args = MaintainArgs {
            jsonl,
            screen_reader: false,
            ..MaintainArgs::default()
        };
        let printer = Printer::new(0, true, false);
        (cli, args, printer)
    }

    #[test]
    fn advisory_command_names_and_activity_labels_are_stable() {
        let check_online = MaintainAdvisoryArgs {
            command: MaintainAdvisoryCommand::Check(MaintainAdvisoryCheckArgs {
                offline: false,
                today: None,
            }),
        };
        assert_eq!(command_name(&check_online), "advisory-check");
        assert!(activity_label(&check_online).is_some());

        let check_offline = MaintainAdvisoryArgs {
            command: MaintainAdvisoryCommand::Check(MaintainAdvisoryCheckArgs {
                offline: true,
                today: None,
            }),
        };
        assert_eq!(activity_label(&check_offline), None);

        let status = MaintainAdvisoryArgs {
            command: MaintainAdvisoryCommand::Status(MaintainAdvisoryStatusArgs { today: None }),
        };
        assert_eq!(command_name(&status), "advisory-status");
        assert_eq!(activity_label(&status), None);
    }

    #[test]
    fn advisory_context_wraps_invalid_date_and_operation_failures() -> Result<()> {
        let (cli, args, printer) = test_args(true);
        let ctx = AdvisoryContext::new(&cli, &args, &printer, "advisory-check", "check");

        let bad_date = ctx
            .parse_today(Some("not-a-date"))
            .expect_err("malformed date must return InvalidInvocation completion");
        assert_eq!(bad_date.result.command, "advisory-check");
        assert_eq!(
            bad_date.result.disposition,
            CommandDisposition::InvalidInvocation
        );
        assert_eq!(
            bad_date.result.diagnostics[0].code,
            "maintain.advisory-invalid-date"
        );

        let failed = ctx.operation_failed(
            "maintain.advisory-test-error",
            "boom",
            Some("retry after fixing"),
        )?;
        assert_eq!(
            failed.result.disposition,
            CommandDisposition::OperationFailed
        );
        assert_eq!(failed.result.diagnostics.len(), 1);
        assert_eq!(
            failed.result.diagnostics[0].remediation.as_deref(),
            Some("retry after fixing")
        );
        // JSONL mode must not mark interactiveRendered.
        assert!(!failed.result.data.values.contains_key("interactiveRendered"));
        Ok(())
    }

    #[test]
    fn verify_disposition_wraps_missing_inputs_as_operation_failed_completion() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (cli, args, printer) = test_args(true);
        let sub = MaintainAdvisoryVerifyDispositionArgs {
            plan: dir.path().join("missing-plan.json"),
            sbom: dir.path().join("missing-sbom.json"),
            disposition: dir.path().join("missing-disposition.json"),
        };

        let done = run_verify_disposition(&cli, &args, &sub, &printer)?;
        assert_eq!(done.result.command, "advisory-verify-disposition");
        assert_eq!(
            done.result.disposition,
            CommandDisposition::OperationFailed
        );
        assert_eq!(
            done.result.data.values.get("valid").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            done.result.diagnostics[0].code,
            "maintain.advisory-disposition-invalid"
        );
        Ok(())
    }
}
