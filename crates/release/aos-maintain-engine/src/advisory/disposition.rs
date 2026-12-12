//! Advisory `generate-disposition` and `verify-disposition` subcommand adapters.

use std::time::SystemTime;

use anyhow::Result;
use aos_advisory::advisory::disposition::{
    DispositionRequest, generate_disposition, verify_disposition_files,
};
use aos_advisory::advisory::{render_generate_human, render_verify_human};
use aos_advisory::scan::LiveQueryConfig;
use aos_cli_ui::output::Printer;
use aos_package_maintenance::presentation::{CommandCompletion, CommandDisposition, PrimaryValue};

use crate::options::{
    Cli, MaintainAdvisoryGenerateDispositionArgs, MaintainAdvisoryVerifyDispositionArgs,
    MaintainArgs,
};

use super::{AdvisoryContext, AdvisoryOutcome, error_diagnostic, kv_map};

pub(super) async fn run_generate_disposition(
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

pub(super) fn run_verify_disposition(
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
