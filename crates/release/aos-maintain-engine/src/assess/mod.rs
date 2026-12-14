//! Local package assessment runner, offline bundle reproduction, and status view.
//!
//! Executes the shared [`aos_assessment`] engine against the local repository's
//! `maintenanceInventory` (including declarative `security` identities),
//! queries upstream and advisory providers with bounded reads, persists the
//! canonical assessment receipt in [`super::state::StateStore`], exports
//! portable bundles and update intents, and enforces `--fail-on` exit code 20.

mod projection;
mod providers;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context as _, Result};
use aos_advisory::advisory::locate_repository_root_from;
use aos_advisory::advisory::snapshot::atomic_write_file;
use aos_assessment::bundle::{AssessmentBundleV1, UpdateIntentV1};
use aos_assessment::evaluator::{AssessmentInput, PackageAssessmentV1, evaluate};
use aos_assessment::model::AssessmentProfile;
use aos_assessment::policy::{FailOnPolicy, evaluate_policy};
use aos_assessment::providers::parse_kev_catalog;
use aos_cli_ui::output::Printer;
use aos_nix::NixRunner;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, DiagnosticSeverity, PrimaryValue,
};

use crate::options::{
    Cli, MaintainArgs, MaintainAssessArgs, MaintainAssessCommand, MaintainAssessReproduceArgs,
    MaintainAssessRunArgs, MaintainAssessStatusArgs,
};

use super::{completion, diagnostic, inventory, state, write_json};

pub(crate) use self::projection::project_inventory;
use self::projection::{current_timestamp, filter_units, parse_fail_on, parse_profiles};
use self::providers::{
    build_http_client, fetch_advisories_for_subjects, fetch_bounded_get, fetch_upstream_observation,
};

pub(super) fn command_name(args: &MaintainAssessArgs) -> &'static str {
    match &args.command {
        MaintainAssessCommand::Run(_) => "assess.run",
        MaintainAssessCommand::Reproduce(_) => "assess.reproduce",
        MaintainAssessCommand::Status(_) => "assess.status",
    }
}

pub(super) fn activity_label(args: &MaintainAssessArgs) -> Option<&'static str> {
    match &args.command {
        MaintainAssessCommand::Run(run) if run.offline => Some("Evaluating local packages offline"),
        MaintainAssessCommand::Run(_) => Some("Running local package assessment"),
        MaintainAssessCommand::Reproduce(_) => Some("Reproducing assessment bundle offline"),
        MaintainAssessCommand::Status(_) => None,
    }
}

pub(super) async fn run(
    cli: &Cli,
    args: &MaintainArgs,
    assess: &MaintainAssessArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    match &assess.command {
        MaintainAssessCommand::Run(cmd) => run_assess(cli, args, cmd, printer).await,
        MaintainAssessCommand::Reproduce(cmd) => run_reproduce(cli, cmd, printer),
        MaintainAssessCommand::Status(cmd) => run_status(cli, args, cmd, printer),
    }
}

async fn run_assess(
    cli: &Cli,
    args: &MaintainArgs,
    cmd: &MaintainAssessRunArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let profiles = match parse_profiles(&cmd.profile) {
        Ok(value) => value,
        Err(error) => return invalid("assess.run", &format!("{error:#}")),
    };
    let policy = match parse_fail_on(cmd.fail_on.as_deref(), &cmd.min_severity) {
        Ok(value) => value,
        Err(error) => return invalid("assess.run", &format!("{error:#}")),
    };

    let nix = match NixRunner::new(cli.verbose, cli.quiet) {
        Ok(runner) => runner,
        Err(error) => return failed("assess.run", &format!("{error:#}")),
    };
    let envelope = match inventory::evaluate(&nix, cmd.target.as_deref()) {
        Ok(value) => value,
        Err(error) => return failed("assess.run", &format!("{error:#}")),
    };
    let store = match state::StateStore::open_for_envelope(args.state_dir.as_deref(), &envelope) {
        Ok(store) => store,
        Err(error) => return failed("assess.run", &format!("{error:#}")),
    };

    let selected_units = filter_units(&envelope.inventory, &cmd.units);
    let subjects = project_inventory(&selected_units);
    let evaluated_at = match current_timestamp() {
        Ok(ts) => ts,
        Err(error) => return failed("assess.run", &format!("{error:#}")),
    };

    let mut upstream_observations = Vec::new();
    let mut advisory_observations = Vec::new();
    let mut advisories = Vec::new();
    let mut kev_cves = BTreeSet::new();

    if !cmd.offline {
        let client = match build_http_client() {
            Ok(client) => client,
            Err(error) => return failed("assess.run", &format!("{error:#}")),
        };
        let github_token = std::env::var(&cmd.token_env)
            .ok()
            .filter(|v| !v.trim().is_empty());

        if profiles.contains(&AssessmentProfile::Updates) {
            for unit in &selected_units {
                let subject_ref = format!("unit:{}", unit.unit_id);
                for (comp_id, component) in &unit.components {
                    let Some(primary) = &component.primary else {
                        continue;
                    };
                    let obs = fetch_upstream_observation(
                        &client,
                        github_token.as_deref(),
                        &subject_ref,
                        comp_id.as_str(),
                        primary,
                        evaluated_at,
                    )
                    .await;
                    upstream_observations.push(obs);
                }
            }
        }

        if profiles.contains(&AssessmentProfile::Vulnerabilities) {
            if let Ok(kev_bytes) = fetch_bounded_get(&client, &cmd.kev_url, None).await
                && let Ok(parsed) = parse_kev_catalog(&kev_bytes)
            {
                kev_cves = parsed;
            }

            let (obs, records) = fetch_advisories_for_subjects(
                &client,
                &subjects,
                &cmd.osv_url,
                &cmd.nvd_url,
                evaluated_at,
            )
            .await;
            advisory_observations = obs;
            advisories = records;
        }
    }

    let input = AssessmentInput {
        profiles,
        evaluated_at,
        freshness_ttl_seconds: cmd.freshness_seconds,
        subjects,
        upstream_observations,
        advisory_observations,
        advisories,
        kev_cves,
        dispositions: Vec::new(),
    };

    let assessment = match evaluate(&input) {
        Ok(result) => result,
        Err(error) => return failed("assess.run", &format!("{error:#}")),
    };

    if let Err(error) = store.write_assessment(&assessment) {
        return failed(
            "assess.run",
            &format!("persisting local assessment: {error:#}"),
        );
    }

    if let Some(bundle_path) = &cmd.export_bundle {
        let bundle = match AssessmentBundleV1::from_evaluation("local", input, &assessment) {
            Ok(b) => b,
            Err(error) => return failed("assess.run", &format!("{error:#}")),
        };
        if let Err(error) = write_pretty_json(bundle_path, &bundle) {
            return failed(
                "assess.run",
                &format!("writing assessment bundle: {error:#}"),
            );
        }
    }

    if let Some(intent_path) = &cmd.export_intent {
        let intent = UpdateIntentV1::from_assessment(&assessment);
        if let Err(error) = write_pretty_json(intent_path, &intent) {
            return failed("assess.run", &format!("writing update intent: {error:#}"));
        }
    }

    finish_assessment("assess.run", cli, printer, &assessment, &policy)
}

fn run_reproduce(
    cli: &Cli,
    cmd: &MaintainAssessReproduceArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let policy = match parse_fail_on(cmd.fail_on.as_deref(), &cmd.min_severity) {
        Ok(value) => value,
        Err(error) => return invalid("assess.reproduce", &format!("{error:#}")),
    };
    let bytes = match aos_fs::read_regular(
        &cmd.bundle,
        aos_fs::RegularReadOptions::follow(aos_assessment::bundle::BUNDLE_LIMITS.max_bytes),
    ) {
        Ok(data) => data,
        Err(error) => {
            return failed(
                "assess.reproduce",
                &format!("reading {}: {error}", cmd.bundle.display()),
            );
        }
    };
    let bundle = match AssessmentBundleV1::from_slice(&bytes) {
        Ok(value) => value,
        Err(error) => return failed("assess.reproduce", &format!("{error:#}")),
    };
    let reproduced = match bundle.reproduce_and_verify() {
        Ok(value) => value,
        Err(error) => return failed("assess.reproduce", &format!("{error:#}")),
    };
    finish_assessment("assess.reproduce", cli, printer, &reproduced, &policy)
}

fn run_status(
    cli: &Cli,
    args: &MaintainArgs,
    cmd: &MaintainAssessStatusArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let root = match std::env::current_dir()
        .context("failed to read current working directory")
        .and_then(|cwd| locate_repository_root_from(&cwd))
    {
        Ok(root) => root,
        Err(error) => return failed("assess.status", &format!("{error:#}")),
    };
    let coordinates = match inventory::repository_coordinates(&root) {
        Ok(coords) => coords,
        Err(error) => return failed("assess.status", &format!("{error:#}")),
    };
    let store = match state::StateStore::open(args.state_dir.as_deref(), &coordinates) {
        Ok(store) => store,
        Err(error) => return failed("assess.status", &format!("{error:#}")),
    };
    let Some(mut latest) = (match store.read_latest_assessment() {
        Ok(value) => value,
        Err(error) => return failed("assess.status", &format!("{error:#}")),
    }) else {
        return completion(
            "assess.status",
            CommandDisposition::ActionRequired,
            CommandData::default(),
            vec![diagnostic(
                "assess.no-local-receipt",
                DiagnosticSeverity::Warning,
                "No local package assessment has been recorded yet; run `aos maintain assess run`",
            )],
            Vec::new(),
            Vec::new(),
        );
    };

    if !cmd.units.is_empty() {
        let wanted: BTreeSet<String> = cmd
            .units
            .iter()
            .map(|u| {
                if u.starts_with("unit:") {
                    u.clone()
                } else {
                    format!("unit:{u}")
                }
            })
            .collect();
        latest
            .subjects
            .retain(|subject| wanted.contains(&subject.subject_ref));
    }

    finish_assessment(
        "assess.status",
        cli,
        printer,
        &latest,
        &FailOnPolicy::default(),
    )
}

fn finish_assessment(
    command: &str,
    cli: &Cli,
    printer: &Printer,
    assessment: &PackageAssessmentV1,
    policy: &FailOnPolicy,
) -> Result<CommandCompletion> {
    let outcome = evaluate_policy(assessment, policy);

    if cli.json {
        write_json(&serde_json::json!({
            "assessment": assessment,
            "policy": outcome,
        }))?;
    } else {
        render_human(printer, assessment, &outcome);
    }

    let mut values = BTreeMap::new();
    values.insert(
        "assessmentDigest".to_owned(),
        assessment.assessment_digest.to_string(),
    );
    values.insert(
        "subjectsTotal".to_owned(),
        assessment.summary.subjects_total.to_string(),
    );
    values.insert(
        "subjectsWithUpdates".to_owned(),
        assessment.summary.subjects_with_updates.to_string(),
    );
    values.insert(
        "unresolvedVulnerabilities".to_owned(),
        assessment.summary.unresolved_vulnerabilities.to_string(),
    );
    values.insert(
        "coverageGaps".to_owned(),
        assessment.summary.coverage_gaps.to_string(),
    );

    let (disposition, diagnostics) = if outcome.failed {
        (
            CommandDisposition::PolicyFailed,
            outcome
                .reasons
                .iter()
                .map(|reason| diagnostic("assess.policy-failed", DiagnosticSeverity::Error, reason))
                .collect(),
        )
    } else {
        (CommandDisposition::Success, Vec::new())
    };

    completion(
        command,
        disposition,
        CommandData {
            values,
            ..CommandData::default()
        },
        diagnostics,
        vec![PrimaryValue {
            name: "assessmentDigest".to_owned(),
            value: assessment.assessment_digest.to_string(),
        }],
        Vec::new(),
    )
}

fn render_human(
    printer: &Printer,
    assessment: &PackageAssessmentV1,
    outcome: &aos_assessment::policy::PolicyOutcome,
) {
    printer.info(&format!(
        "Assessment {} ({} subjects, {} updates, {} unresolved vulns, {} coverage gaps)",
        assessment.assessment_digest,
        assessment.summary.subjects_total,
        assessment.summary.subjects_with_updates,
        assessment.summary.unresolved_vulnerabilities,
        assessment.summary.coverage_gaps,
    ));
    for subject in &assessment.subjects {
        let cov_summary: Vec<String> = subject
            .coverage
            .iter()
            .map(|c| format!("{}:{}", c.profile, c.state))
            .collect();
        printer.info(&format!(
            "  {} ({} {}) [{}] updates={} vulns={}",
            subject.subject_ref,
            subject.package_name,
            subject.current_version,
            cov_summary.join(", "),
            subject.updates.len(),
            subject.unresolved_vulnerability_count(),
        ));
    }
    if outcome.failed {
        for reason in &outcome.reasons {
            printer.warning(&format!("Policy trigger: {reason}"));
        }
    }
}

fn write_pretty_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value).context("serializing JSON document")?;
    bytes.push(b'\n');
    atomic_write_file(path, &bytes)
}

fn invalid(command: &str, message: &str) -> Result<CommandCompletion> {
    completion(
        command,
        CommandDisposition::InvalidInvocation,
        CommandData::default(),
        vec![diagnostic(
            "assess.invalid-invocation",
            DiagnosticSeverity::Error,
            message,
        )],
        Vec::new(),
        Vec::new(),
    )
}

fn failed(command: &str, message: &str) -> Result<CommandCompletion> {
    completion(
        command,
        CommandDisposition::OperationFailed,
        CommandData::default(),
        vec![diagnostic(
            "assess.failed",
            DiagnosticSeverity::Error,
            message,
        )],
        Vec::new(),
        Vec::new(),
    )
}
