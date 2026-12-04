//! Local package assessment runner, offline bundle reproduction, and status view.
//!
//! Executes the shared [`aos_assessment`] engine against the local repository's
//! `maintenanceInventory` (including declarative `security` identities),
//! queries upstream and advisory providers with bounded reads, persists the
//! canonical assessment receipt in [`super::state::StateStore`], exports
//! portable bundles and update intents, and enforces `--fail-on` exit code 20.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail};
use aos_assessment::bundle::{AssessmentBundleV1, UpdateIntentV1};
use aos_assessment::evaluator::{AssessmentInput, PackageAssessmentV1, evaluate};
use aos_assessment::model::{
    AdvisoryObservation, AdvisoryProvider, AdvisoryRecord, AssessmentProfile, ComponentDeclaration,
    ObservationStatus, SecurityIdentity, Severity, SubjectDeclaration, Timestamp,
    UpstreamObservation, VersionScheme,
};
use aos_assessment::policy::{FailOnCondition, FailOnPolicy, evaluate_policy};
use aos_assessment::providers::{
    MAX_PROVIDER_PAYLOAD_BYTES, parse_github_releases, parse_github_tags, parse_go_releases,
    parse_kev_catalog, parse_nvd_response, parse_osv_batch_response, parse_osv_vuln,
};
use aos_cli_ui::output::Printer;
use aos_nix::NixRunner;
use aos_package_maintenance::inventory::{
    DiscoveryProvider, MaintenanceInventoryV1, UpdateUnit, VersionScheme as MaintainVersionScheme,
};
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, DiagnosticSeverity, PrimaryValue,
};
use futures_util::StreamExt as _;
use reqwest::header::{ACCEPT, AUTHORIZATION, USER_AGENT};

use crate::cli::{
    Cli, MaintainArgs, MaintainAssessArgs, MaintainAssessCommand, MaintainAssessReproduceArgs,
    MaintainAssessRunArgs, MaintainAssessStatusArgs,
};

use super::{completion, diagnostic, inventory, state, write_json};
use aos_advisory::advisory::locate_repository_root_from;
use aos_advisory::advisory::snapshot::atomic_write_file;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const USER_AGENT_VALUE: &str =
    "aos-maintain-assess/0.1 (+https://github.com/andyl-technologies/aos/issues)";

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
    let bytes = match fs::read(&cmd.bundle) {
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

/// Projects validated maintenance units into portable [`SubjectDeclaration`] values.
pub(crate) fn project_inventory(units: &[&UpdateUnit]) -> Vec<SubjectDeclaration> {
    units
        .iter()
        .map(|unit| {
            let components = unit
                .components
                .iter()
                .map(|(comp_id, comp)| ComponentDeclaration {
                    name: comp_id.as_str().to_owned(),
                    current_version: comp.current.comparison_version.clone(),
                    version_scheme: match comp.release_policy.version_scheme {
                        MaintainVersionScheme::Semver => VersionScheme::Semver,
                        MaintainVersionScheme::Numeric => VersionScheme::Numeric,
                        MaintainVersionScheme::Provider => VersionScheme::Provider,
                    },
                    series_major: comp.release_policy.series_major,
                    series_minor: comp.release_policy.series_minor,
                    allow_prerelease: comp.release_policy.allow_prerelease,
                    minimum_age_days: u64::from(comp.release_policy.minimum_age_days),
                    upstream_source: comp.primary.as_ref().map(provider_descriptor),
                    security: comp.security.clone(),
                })
                .collect();

            SubjectDeclaration {
                subject_ref: format!("unit:{}", unit.unit_id),
                package_name: unit.family.as_str().to_owned(),
                current_version: unit
                    .package
                    .as_ref()
                    .map(|p| p.current_version.clone())
                    .unwrap_or_else(|| "unknown".to_owned()),
                components,
            }
        })
        .collect()
}

fn provider_descriptor(provider: &DiscoveryProvider) -> String {
    match provider {
        DiscoveryProvider::GithubReleases { repository, .. } => {
            format!("github-releases:{repository}")
        }
        DiscoveryProvider::GithubTags { repository, .. } => format!("github-tags:{repository}"),
        DiscoveryProvider::GoReleases => "go-releases".to_owned(),
        DiscoveryProvider::Repology { project } => format!("repology:{project}"),
    }
}

fn filter_units<'a>(
    inventory: &'a MaintenanceInventoryV1,
    requested: &[String],
) -> Vec<&'a UpdateUnit> {
    if requested.is_empty() {
        return inventory.units.iter().collect();
    }
    let set: BTreeSet<&str> = requested.iter().map(String::as_str).collect();
    inventory
        .units
        .iter()
        .filter(|unit| {
            set.contains(unit.unit_id.as_str())
                || set.contains(unit.family.as_str())
                || unit
                    .members
                    .iter()
                    .any(|member| set.contains(member.as_str()))
        })
        .collect()
}

fn parse_profiles(raw: &str) -> Result<Vec<AssessmentProfile>> {
    let mut out = BTreeSet::new();
    for token in raw.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        match token {
            "all" => {
                out.insert(AssessmentProfile::Updates);
                out.insert(AssessmentProfile::Vulnerabilities);
            }
            other => {
                let profile = AssessmentProfile::parse(other).ok_or_else(|| {
                    anyhow::anyhow!(
                        "unsupported assessment profile '{other}'; expected updates, vulnerabilities, or all"
                    )
                })?;
                out.insert(profile);
            }
        }
    }
    if out.is_empty() {
        bail!("at least one assessment profile is required");
    }
    Ok(out.into_iter().collect())
}

fn parse_fail_on(raw: Option<&str>, min_severity: &str) -> Result<FailOnPolicy> {
    let severity = Severity::parse(min_severity).ok_or_else(|| {
        anyhow::anyhow!(
            "unsupported --min-severity '{min_severity}'; expected low, medium, high, or critical"
        )
    })?;
    let conditions = match raw {
        Some(list) => FailOnCondition::parse_list(list)?,
        None => BTreeSet::new(),
    };
    Ok(FailOnPolicy {
        conditions,
        min_severity: severity,
    })
}

fn current_timestamp() -> Result<Timestamp> {
    #[allow(clippy::disallowed_methods)] // CLI boundary reads host clock once per invocation.
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("host clock precedes Unix epoch")?
        .as_secs();
    Timestamp::from_unix_seconds(seconds)
}

fn build_http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .user_agent(USER_AGENT_VALUE)
        .build()
        .context("initializing assessment HTTP client")
}

async fn fetch_bounded_get(
    client: &reqwest::Client,
    url: &str,
    bearer: Option<&str>,
) -> Result<Vec<u8>> {
    let mut req = client.get(url).header(ACCEPT, "application/json");
    if let Some(token) = bearer {
        req = req.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    let response = req
        .send()
        .await
        .with_context(|| format!("GET {url}"))?
        .error_for_status()
        .with_context(|| format!("HTTP error from {url}"))?;
    read_bounded_body(response).await
}

async fn read_bounded_body(response: reqwest::Response) -> Result<Vec<u8>> {
    let mut stream = response.bytes_stream();
    let mut buffer = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.context("reading HTTP response body")?;
        if buffer.len().saturating_add(chunk.len()) > MAX_PROVIDER_PAYLOAD_BYTES {
            bail!("provider response exceeded {MAX_PROVIDER_PAYLOAD_BYTES} bytes");
        }
        buffer.extend_from_slice(&chunk);
    }
    Ok(buffer)
}

async fn fetch_upstream_observation(
    client: &reqwest::Client,
    github_token: Option<&str>,
    subject_ref: &str,
    component_name: &str,
    provider: &DiscoveryProvider,
    observed_at: Timestamp,
) -> UpstreamObservation {
    let (provider_name, result) = match provider {
        DiscoveryProvider::GithubReleases {
            repository,
            tag_prefix,
        } => {
            let url = format!("https://api.github.com/repos/{repository}/releases?per_page=50");
            let parsed = match fetch_bounded_get(client, &url, github_token).await {
                Ok(bytes) => parse_github_releases(&bytes, tag_prefix),
                Err(error) => Err(error),
            };
            ("github-releases", parsed)
        }
        DiscoveryProvider::GithubTags {
            repository,
            tag_prefix,
        } => {
            let url = format!("https://api.github.com/repos/{repository}/tags?per_page=50");
            let parsed = match fetch_bounded_get(client, &url, github_token).await {
                Ok(bytes) => parse_github_tags(&bytes, tag_prefix),
                Err(error) => Err(error),
            };
            ("github-tags", parsed)
        }
        DiscoveryProvider::GoReleases => {
            let url = "https://go.dev/dl/?mode=json&include=all";
            let parsed = match fetch_bounded_get(client, url, None).await {
                Ok(bytes) => parse_go_releases(&bytes),
                Err(error) => Err(error),
            };
            ("go-releases", parsed)
        }
        DiscoveryProvider::Repology { .. } => (
            "repology",
            Err(anyhow::anyhow!(
                "repology is advisory-only and not a primary upstream source"
            )),
        ),
    };

    match result {
        Ok(candidates) => UpstreamObservation {
            subject_ref: subject_ref.to_owned(),
            component_name: component_name.to_owned(),
            provider: provider_name.to_owned(),
            observed_at,
            status: ObservationStatus::Complete,
            candidates,
            diagnostic: None,
        },
        Err(error) => UpstreamObservation {
            subject_ref: subject_ref.to_owned(),
            component_name: component_name.to_owned(),
            provider: provider_name.to_owned(),
            observed_at,
            status: ObservationStatus::Failed,
            candidates: Vec::new(),
            diagnostic: Some(format!("{error:#}")),
        },
    }
}

async fn fetch_advisories_for_subjects(
    client: &reqwest::Client,
    subjects: &[SubjectDeclaration],
    osv_base_url: &str,
    nvd_base_url: &str,
    observed_at: Timestamp,
) -> (Vec<AdvisoryObservation>, Vec<AdvisoryRecord>) {
    let mut observations = Vec::new();
    let mut records = Vec::new();
    let mut osv_queries = Vec::new();
    let mut osv_targets: Vec<(&str, &str)> = Vec::new();

    for subject in subjects {
        for component in &subject.components {
            let Some(security) = &component.security else {
                continue;
            };
            for identity in &security.identities {
                match identity {
                    SecurityIdentity::Ecosystem { ecosystem, name } => {
                        osv_queries.push(serde_json::json!({
                            "version": component.current_version,
                            "package": { "ecosystem": ecosystem, "name": name }
                        }));
                        osv_targets.push((subject.subject_ref.as_str(), component.name.as_str()));
                    }
                    SecurityIdentity::Purl { value } => {
                        let purl = if value.contains('@') {
                            value.clone()
                        } else {
                            format!("{value}@{}", component.current_version)
                        };
                        osv_queries.push(serde_json::json!({
                            "package": { "purl": purl }
                        }));
                        osv_targets.push((subject.subject_ref.as_str(), component.name.as_str()));
                    }
                    SecurityIdentity::Cpe { .. } => {
                        if let Some(prefix) = identity.cpe_prefix() {
                            let cpe = format!("{prefix}:*:*:*:*:*:*:*:*");
                            let url = format!("{nvd_base_url}?cpeName={cpe}");
                            match fetch_bounded_get(client, &url, None).await {
                                Ok(bytes) => match parse_nvd_response(&bytes) {
                                    Ok(nvd_records) => {
                                        records.extend(nvd_records);
                                        observations.push(AdvisoryObservation {
                                            subject_ref: subject.subject_ref.clone(),
                                            component_name: component.name.clone(),
                                            provider: AdvisoryProvider::Nvd,
                                            observed_at,
                                            status: ObservationStatus::Complete,
                                            diagnostic: None,
                                        });
                                    }
                                    Err(error) => {
                                        observations.push(AdvisoryObservation {
                                            subject_ref: subject.subject_ref.clone(),
                                            component_name: component.name.clone(),
                                            provider: AdvisoryProvider::Nvd,
                                            observed_at,
                                            status: ObservationStatus::Failed,
                                            diagnostic: Some(format!("{error:#}")),
                                        });
                                    }
                                },
                                Err(error) => {
                                    observations.push(AdvisoryObservation {
                                        subject_ref: subject.subject_ref.clone(),
                                        component_name: component.name.clone(),
                                        provider: AdvisoryProvider::Nvd,
                                        observed_at,
                                        status: ObservationStatus::Failed,
                                        diagnostic: Some(format!("{error:#}")),
                                    });
                                }
                            }
                        }
                    }
                    SecurityIdentity::Git { .. } | SecurityIdentity::Unmapped { .. } => {}
                }
            }
        }
    }

    if !osv_queries.is_empty() {
        let batch_url = format!("{}/v1/querybatch", osv_base_url.trim_end_matches('/'));
        let batch_result = client
            .post(&batch_url)
            .header(USER_AGENT, USER_AGENT_VALUE)
            .json(&serde_json::json!({ "queries": osv_queries }))
            .send()
            .await
            .and_then(reqwest::Response::error_for_status);

        match batch_result {
            Ok(resp) => match read_bounded_body(resp)
                .await
                .and_then(|bytes| parse_osv_batch_response(&bytes))
            {
                Ok(id_lists) => {
                    let unique_ids: BTreeSet<String> = id_lists.into_iter().flatten().collect();
                    let mut all_vulns_ok = true;
                    for vuln_id in unique_ids {
                        let url =
                            format!("{}/v1/vulns/{vuln_id}", osv_base_url.trim_end_matches('/'));
                        match fetch_bounded_get(client, &url, None)
                            .await
                            .and_then(|bytes| parse_osv_vuln(&bytes))
                        {
                            Ok(record) => records.push(record),
                            Err(_) => all_vulns_ok = false,
                        }
                    }
                    let status = if all_vulns_ok {
                        ObservationStatus::Complete
                    } else {
                        ObservationStatus::Failed
                    };
                    for (subject_ref, comp_name) in osv_targets {
                        observations.push(AdvisoryObservation {
                            subject_ref: subject_ref.to_owned(),
                            component_name: comp_name.to_owned(),
                            provider: AdvisoryProvider::Osv,
                            observed_at,
                            status,
                            diagnostic: None,
                        });
                    }
                }
                Err(error) => {
                    for (subject_ref, comp_name) in osv_targets {
                        observations.push(AdvisoryObservation {
                            subject_ref: subject_ref.to_owned(),
                            component_name: comp_name.to_owned(),
                            provider: AdvisoryProvider::Osv,
                            observed_at,
                            status: ObservationStatus::Failed,
                            diagnostic: Some(format!("{error:#}")),
                        });
                    }
                }
            },
            Err(error) => {
                for (subject_ref, comp_name) in osv_targets {
                    observations.push(AdvisoryObservation {
                        subject_ref: subject_ref.to_owned(),
                        component_name: comp_name.to_owned(),
                        provider: AdvisoryProvider::Osv,
                        observed_at,
                        status: ObservationStatus::Failed,
                        diagnostic: Some(error.to_string()),
                    });
                }
            }
        }
    }

    (observations, records)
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

#[cfg(test)]
mod tests {
    use super::*;
    use aos_assessment::evaluator::DEFAULT_FRESHNESS_TTL_SECONDS;
    use aos_assessment::model::{
        AdvisoryPackage, AffectedRange, ComponentSecurity, CpePart, UpstreamCandidate,
    };

    #[test]
    fn offline_reproduce_enforces_fail_on_exit_code_20_and_rejects_tampering() {
        let now = Timestamp::from_unix_seconds(1_770_000_000).expect("ts");
        let input = AssessmentInput {
            profiles: vec![
                AssessmentProfile::Updates,
                AssessmentProfile::Vulnerabilities,
            ],
            evaluated_at: now,
            freshness_ttl_seconds: DEFAULT_FRESHNESS_TTL_SECONDS,
            subjects: vec![SubjectDeclaration {
                subject_ref: "unit:zlib-1".into(),
                package_name: "zlib".into(),
                current_version: "1.3.1".into(),
                components: vec![ComponentDeclaration {
                    name: "main".into(),
                    current_version: "1.3.1".into(),
                    version_scheme: VersionScheme::Semver,
                    series_major: Some(1),
                    series_minor: None,
                    allow_prerelease: false,
                    minimum_age_days: 0,
                    upstream_source: Some("github-releases:madler/zlib".into()),
                    security: Some(ComponentSecurity {
                        identities: vec![SecurityIdentity::Cpe {
                            part: CpePart::Application,
                            vendor: "zlib".into(),
                            product: "zlib".into(),
                            edition: None,
                            target_software: None,
                            target_hardware: None,
                        }],
                        advisory_sources: vec![AdvisoryProvider::Nvd],
                        dependency_coverage: None,
                    }),
                }],
            }],
            upstream_observations: vec![UpstreamObservation {
                subject_ref: "unit:zlib-1".into(),
                component_name: "main".into(),
                provider: "github-releases".into(),
                observed_at: now,
                status: ObservationStatus::Complete,
                candidates: vec![UpstreamCandidate {
                    upstream_id: "v1.3.2".into(),
                    version: "1.3.2".into(),
                    prerelease: false,
                    published_at: Some(now),
                }],
                diagnostic: None,
            }],
            advisory_observations: vec![AdvisoryObservation {
                subject_ref: "unit:zlib-1".into(),
                component_name: "main".into(),
                provider: AdvisoryProvider::Nvd,
                observed_at: now,
                status: ObservationStatus::Complete,
                diagnostic: None,
            }],
            advisories: vec![AdvisoryRecord {
                provider: AdvisoryProvider::Nvd,
                advisory_id: "CVE-2026-9999".into(),
                aliases: BTreeSet::new(),
                severity: Severity::High,
                cvss_tenths: Some(75),
                summary: "Test vulnerability".into(),
                withdrawn: false,
                modified_at: Some(now),
                affected: vec![AdvisoryPackage {
                    ecosystem: None,
                    name: None,
                    purl: None,
                    cpe_prefix: Some("cpe:2.3:a:zlib:zlib".into()),
                    ranges: vec![AffectedRange {
                        scheme: VersionScheme::Semver,
                        introduced: Some("1.0.0".into()),
                        fixed: Some("1.3.2".into()),
                        last_affected: None,
                        exact_versions: Vec::new(),
                    }],
                }],
                references: Vec::new(),
            }],
            kev_cves: BTreeSet::new(),
            dispositions: Vec::new(),
        };

        let assessment = evaluate(&input).expect("eval");
        let bundle =
            AssessmentBundleV1::from_evaluation("local", input, &assessment).expect("bundle");

        let dir = tempfile::tempdir().expect("tempdir");
        let bundle_path = dir.path().join("bundle.json");
        write_pretty_json(&bundle_path, &bundle).expect("write");

        let cli = <Cli as clap::Parser>::parse_from([
            "aos",
            "maintain",
            "assess",
            "reproduce",
            "--bundle",
            bundle_path.to_str().expect("utf8 path"),
            "--fail-on",
            "vulnerabilities",
            "--min-severity",
            "high",
        ]);
        let printer = Printer::new(0, true, false);
        let cmd = MaintainAssessReproduceArgs {
            bundle: bundle_path.clone(),
            fail_on: Some("vulnerabilities".into()),
            min_severity: "high".into(),
        };
        let completed = run_reproduce(&cli, &cmd, &printer).expect("reproduce");
        assert_eq!(
            completed.result.disposition,
            CommandDisposition::PolicyFailed
        );
        assert_eq!(completed.result.exit_code, 20);

        // Tamper with persisted bundle and verify fail-closed rejection.
        let mut tampered = bundle;
        tampered.input.evaluated_at = Timestamp::from_unix_seconds(1_770_000_005).expect("ts");
        write_pretty_json(&bundle_path, &tampered).expect("write tampered");
        let rejected = run_reproduce(&cli, &cmd, &printer).expect("reproduce tampered");
        assert_eq!(
            rejected.result.disposition,
            CommandDisposition::OperationFailed
        );
    }
}
