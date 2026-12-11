//! Native scenario selection, verified downloads, and retained execution attempts.
//!
//! The Nix-built registry selects executable closures; a remote request cannot
//! supply a command. Scenarios receive the original request on stdin and read
//! `objects.json` for local paths in their private working directory. Every
//! listed object was downloaded and checked against its signed length and
//! SHA-256 digest before the scenario starts. Their stdout is a canonical
//! executor response. Every attempt is retained, including failures; the
//! coordinator still independently validates coverage.

mod execute;
mod registry;
mod validate;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::io::Write as _;

use anyhow::{Result, bail};
use aos_cli_ui::output::Printer;
use aos_release_format::Sha256Digest;
use aos_release_format::canonical;
use aos_release_format::evidence::QualificationExecutorRequest;
use aos_release_format::manifest::{ManifestEnvelopeV1, ReleaseManifestV1};
use aos_release_format::plan::ReleasePlan;
use aos_release_format::qualification::QualificationPhase;

use super::capture;
use crate::options::{
    ReleaseQualificationCasesArgs, ReleaseQualificationCommand, ReleaseQualificationRespondArgs,
};
use execute::execute;
use registry::{ScenarioRegistry, select};
use validate::{ScenarioReport, build_response};

/// Dispatches `aos maintain release qualification <subcommand>`.
pub(super) async fn run(command: &ReleaseQualificationCommand, printer: &Printer) -> Result<()> {
    match command {
        ReleaseQualificationCommand::Cases(args) => cases(args, printer),
        ReleaseQualificationCommand::Execute(args) => execute(args).await,
        ReleaseQualificationCommand::Respond(args) => respond(args),
    }
}

/// Prints the cases one destination's profile selects at a hold point.
fn cases(args: &ReleaseQualificationCasesArgs, printer: &Printer) -> Result<()> {
    let plan: ReleasePlan = canonical::from_slice(
        &capture::control_file(&args.plan, "qualification plan")?,
        "qualification plan",
    )?;
    plan.validate()?;
    let bytes = capture::control_file(&args.manifest, "qualification manifest")?;
    let value: serde_json::Value = canonical::from_slice(&bytes, "qualification manifest")?;
    let manifest: ReleaseManifestV1 = if value.get("payload").is_some() {
        canonical::from_slice::<ManifestEnvelopeV1>(&bytes, "manifest envelope")?.payload
    } else {
        canonical::from_slice(&bytes, "manifest payload")?
    };
    let phase = match args.phase.as_str() {
        "build" => QualificationPhase::Build,
        "staging" => QualificationPhase::Staging,
        "rollout" => QualificationPhase::Rollout,
        "complete" => QualificationPhase::Complete,
        _ => bail!("unknown qualification phase"),
    };
    if let Some(destination) = &args.to {
        aos_release_format::plan::parse_destination_name(destination)?;
    }
    let cases =
        aos_release_format::release_tests::cases(&plan, &manifest, args.to.as_deref(), phase)?;
    let case_digests = cases
        .iter()
        .map(|case| Ok((case.id.clone(), case.digest()?)))
        .collect::<Result<BTreeMap<_, _>>>()?;
    let environment_profile_digests = cases
        .iter()
        .filter_map(|case| {
            case.target
                .as_ref()
                .map(|target| (&case.id, &target.environment))
        })
        .map(|(id, environment)| {
            Ok((
                id.clone(),
                Sha256Digest::of_canonical("aos.release.environment-profile/v1", environment)?,
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let output = serde_json::json!({
        "status": "not-evaluated",
        "destination": args.to,
        "cases": cases,
        "case_digests": case_digests,
        "environment_profile_digests": environment_profile_digests,
    });
    if !printer.json_if_active(&output) {
        std::io::stdout().write_all(&canonical::canonical_json(&output)?)?;
        println!();
    }
    Ok(())
}

fn respond(args: &ReleaseQualificationRespondArgs) -> Result<()> {
    let request_bytes = capture::control_file(&args.request, "qualification request")?;
    canonical::require_canonical(&request_bytes, "qualification request")?;
    let request: QualificationExecutorRequest =
        canonical::from_slice(&request_bytes, "qualification request")?;
    request.validate()?;

    let registry_bytes = capture::control_file(&args.scenarios, "scenario registry")?;
    canonical::require_canonical(&registry_bytes, "scenario registry")?;
    let registry: ScenarioRegistry = canonical::from_slice(&registry_bytes, "scenario registry")?;
    select(&registry, &request)?;

    let case = &request.qualification_case;
    let report_path = match (&args.report, &args.report_root) {
        (Some(path), None) => path.clone(),
        (None, Some(root)) => root.join(format!("{}.json", case.digest()?.hex())),
        _ => bail!("select exactly one scenario report or report root"),
    };
    let report_bytes = capture::control_file(&report_path, "scenario report")?;
    canonical::require_canonical(&report_bytes, "scenario report")?;
    let report: serde_json::Value = canonical::from_slice(&report_bytes, "scenario report")?;
    let fields: ScenarioReport = serde_json::from_value(report.clone())?;
    let response = build_response(
        &request,
        &registry_bytes,
        &report_bytes,
        report,
        fields,
        &args.identity,
    )?;
    std::io::stdout().write_all(&canonical::to_vec(&response)?)?;
    Ok(())
}
