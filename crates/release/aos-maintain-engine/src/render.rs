//! Human, JSON, and JSONL presentation for `aos maintain` command completions.

use std::io::Write as _;
use std::sync::atomic::Ordering;

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_package_maintenance::inventory::Classification;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandDisposition, DiagnosticSeverity, MaintainCommandResult,
    escape_terminal,
};
use aos_package_maintenance::workflow::DiscoveryDecision;

use crate::options::{Cli, MaintainArgs, MaintainCommand};

use super::{LAST_STREAM_SEQUENCE, StreamEnvelope, write_json};

/// Renders exactly one typed completion at the process boundary.
///
/// # Errors
///
/// Returns an error when JSON serialization or writing the selected output
/// stream fails.
pub fn render(
    cli: &Cli,
    args: &MaintainArgs,
    completion: &CommandCompletion,
    printer: &Printer,
) -> Result<()> {
    if completion
        .result
        .data
        .values
        .get("interactiveRendered")
        .is_some_and(|value| value == "true")
    {
        return Ok(());
    }
    if matches!(args.command, Some(MaintainCommand::Diff(ref command)) if command.patch)
        && let Some(patch) = completion.result.data.patch.as_deref()
    {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(patch.as_bytes())?;
        return Ok(());
    }
    if cli.json {
        write_json(&completion.result)?;
        return Ok(());
    }
    if args.jsonl {
        let stream_sequence = LAST_STREAM_SEQUENCE.load(Ordering::SeqCst) + 1;
        write_json(&StreamEnvelope {
            schema_version: "aos.maintain.stream/v1",
            stream_sequence,
            event_type: "result",
            result: &completion.result,
        })?;
        return Ok(());
    }

    render_human(&completion.result, args.screen_reader, printer);
    let mut stdout = std::io::stdout().lock();
    for value in &completion.result.primary_values {
        writeln!(stdout, "{}", value.value)?;
    }
    Ok(())
}

pub(super) fn render_human(result: &MaintainCommandResult, screen_reader: bool, printer: &Printer) {
    render_summary_header(result, screen_reader, printer);
    render_inventory_section(result, printer);
    render_discovery_section(result, printer);
    render_plan_section(result, printer);
    render_run_and_diff_sections(result, printer);
    render_gates_and_logs_sections(result, printer);
    render_runs_and_patch_sections(result, printer);
    render_repair_and_pr_sections(result, printer);
    render_diagnostics_and_actions(result, printer);
}

fn render_summary_header(result: &MaintainCommandResult, screen_reader: bool, printer: &Printer) {
    let title = if screen_reader {
        "AOS package maintenance"
    } else {
        "AOS Package Maintenance"
    };
    printer.header(title);
    printer.kv("Command", &result.command);
    printer.kv("Disposition", disposition_name(result.disposition));
    match result.disposition {
        CommandDisposition::Success | CommandDisposition::NoChange => {
            printer.success(if screen_reader {
                "Complete"
            } else {
                "✓ Complete"
            });
        }
        CommandDisposition::ActionRequired
        | CommandDisposition::UpstreamUnknown
        | CommandDisposition::Stale => {
            printer.warning(if screen_reader {
                "Maintainer action required"
            } else {
                "◆ Maintainer action required"
            });
        }
        _ => {}
    }
}

fn render_inventory_section(result: &MaintainCommandResult, printer: &Printer) {
    let Some(envelope) = &result.data.inventory else {
        return;
    };
    let repository_state = result
        .data
        .values
        .get("repositoryState")
        .map(String::as_str)
        .unwrap_or("unknown");
    printer.kv("Repository", repository_state);
    printer.kv("Inventory", &envelope.inventory_digest.to_string());
    let unit_count = result
        .data
        .values
        .get("unitCount")
        .cloned()
        .unwrap_or_else(|| envelope.inventory.units.len().to_string());
    let unit_label = match result.command.as_str() {
        "plan" | "run" => "Inventory units",
        "report" => "Matching units",
        _ => "Units",
    };
    printer.kv(unit_label, &unit_count);
    if let Some(audited) = result.data.values.get("fixedOutputsAudited") {
        printer.kv("Fixed outputs", &format!("{audited} associations verified"));
    }
    if result.command == "inventory"
        && result.data.values.get("inventoryCheck").map(String::as_str) != Some("true")
    {
        printer.plain("");
        for unit in &envelope.inventory.units {
            let current = unit
                .package
                .as_ref()
                .map(|package| package.current_version.as_str())
                .unwrap_or("local");
            printer.plain(&format!(
                "{}  current={}  stream={}  classification={}",
                escape_terminal(unit.unit_id.as_str(), 256),
                escape_terminal(current, 256),
                escape_terminal(&unit.stream, 256),
                classification_name(unit.classification),
            ));
        }
    }
}

fn render_discovery_section(result: &MaintainCommandResult, printer: &Printer) {
    let Some(snapshot) = &result.data.discovery else {
        return;
    };
    printer.plain("");
    printer.header("Discovery");
    if let (Some(updates), Some(unknown), Some(quarantined)) = (
        result.data.values.get("updateAvailable"),
        result.data.values.get("unknown"),
        result.data.values.get("quarantined"),
    ) {
        printer.kv(
            "Summary",
            &format!("{updates} available, {unknown} unknown, {quarantined} quarantined"),
        );
    }
    if let (Some(unknown), Some(quarantined)) = (
        result.data.values.get("requiredUnknown"),
        result.data.values.get("requiredQuarantined"),
    ) {
        printer.kv(
            "Required",
            &format!("{unknown} unknown, {quarantined} quarantined"),
        );
    }
    if let (Some(fallbacks), Some(newer), Some(vulnerable), Some(license_change)) = (
        result.data.values.get("repologyFallbacks"),
        result.data.values.get("advisoryNewer"),
        result.data.values.get("advisoryVulnerable"),
        result.data.values.get("advisoryLicenseChange"),
    ) {
        printer.kv(
            "Repology",
            &format!(
                "{fallbacks} fallback observations, {newer} newer, {vulnerable} vulnerable, {license_change} license changes"
            ),
        );
    }
    let visible = snapshot.units.iter().filter(|unit| {
        if result.command != "scan" {
            return true;
        }
        if !unit.advisories.is_empty() {
            return true;
        }
        if matches!(
            unit.decision,
            DiscoveryDecision::UpdateAvailable | DiscoveryDecision::Quarantined
        ) {
            return true;
        }
        unit.decision == DiscoveryDecision::Unknown
            && result.data.inventory.as_ref().is_some_and(|inventory| {
                inventory.inventory.units.iter().any(|candidate| {
                    candidate.unit_id.as_str() == unit.unit_id
                        && matches!(
                            candidate.classification,
                            Classification::Automatic | Classification::Assisted
                        )
                })
            })
    });
    for unit in visible {
        let candidate = unit
            .components
            .iter()
            .find_map(|component| component.selected.as_ref())
            .map(|version| version.comparison_version.as_str())
            .unwrap_or("-");
        let mut advisories = unit
            .advisories
            .iter()
            .map(|finding| advisory_name(finding.kind))
            .collect::<Vec<_>>();
        advisories.sort_unstable();
        advisories.dedup();
        let advisory_suffix = if advisories.is_empty() {
            String::new()
        } else {
            format!("  advisory={}", advisories.join(","))
        };
        printer.plain(&format!(
            "{}  candidate={}  discovery={}{}",
            escape_terminal(&unit.unit_id, 256),
            escape_terminal(candidate, 256),
            discovery_name(unit.decision),
            advisory_suffix,
        ));
        for finding in &unit.advisories {
            printer.plain(&format_advisory_detail_line(finding));
        }
    }
}

fn render_plan_section(result: &MaintainCommandResult, printer: &Printer) {
    let Some(plan) = &result.data.plan else {
        return;
    };
    printer.plain("");
    printer.header("Plan");
    printer.kv("ID", plan.plan_id.as_str());
    if let Some(cohort) = &plan.cohort {
        printer.kv("Campaign", cohort.as_str());
    }
    for unit in &plan.units {
        printer.plain(&format!(
            "{}  {} -> {}",
            unit.unit_id,
            escape_terminal(&unit.current_package_version, 256),
            escape_terminal(&unit.target_package_version, 256)
        ));
    }
    printer.kv("Units", &plan.units.len().to_string());
    printer.kv(
        "Fields",
        &plan
            .units
            .iter()
            .map(|unit| unit.semantic_mutations.len())
            .sum::<usize>()
            .to_string(),
    );
    printer.kv(
        "Sources",
        &plan
            .units
            .iter()
            .map(|unit| unit.sources.len())
            .sum::<usize>()
            .to_string(),
    );
    printer.kv("Quick gates", &plan.quick_gates.len().to_string());
    printer.kv("Final gates", &plan.final_gates.len().to_string());
    printer.kv("Risk", risk_name(plan.risk));
    if let Some(reason) = &plan.expedite_reason {
        printer.kv("Expedited", &escape_terminal(reason, 512));
    }
}

fn render_run_and_diff_sections(result: &MaintainCommandResult, printer: &Printer) {
    if let Some(run) = &result.data.run {
        printer.plain("");
        printer.header("Run");
        printer.kv("ID", run.run_id.as_str());
        printer.kv("State", run_state_name(run.state));
        printer.kv("Branch", &escape_terminal(&run.branch, 256));
        printer.kv("Worktree", &escape_terminal(&run.worktree, 4096));
        if let Some(digest) = result.data.values.get("patchDigest") {
            printer.kv("Patch", digest);
        }
    }

    if result.command == "diff"
        && let Some(plan) = &result.data.plan
    {
        printer.plain("");
        printer.header("Semantic changes");
        for unit in &plan.units {
            printer.plain(&format!(
                "{}  {} -> {}",
                escape_terminal(unit.unit_id.as_str(), 256),
                escape_terminal(&unit.current_package_version, 256),
                escape_terminal(&unit.target_package_version, 256),
            ));
            for (component, target) in &unit.component_targets {
                printer.plain(&format!(
                    "  component {}  target {}",
                    escape_terminal(component.as_str(), 256),
                    escape_terminal(&target.upstream_id, 512),
                ));
            }
            for mutation in &unit.semantic_mutations {
                printer.plain(&format!(
                    "  {}:{}  {} -> {}",
                    escape_terminal(&mutation.owner, 4096),
                    escape_terminal(&mutation.field_path.join("."), 4096),
                    escape_terminal(&mutation.expected, 4096),
                    escape_terminal(&mutation.replacement, 4096),
                ));
            }
            for source in &unit.sources {
                printer.plain(&format!(
                    "  source {}/{}  resolve {}",
                    escape_terminal(source.component.as_str(), 256),
                    escape_terminal(source.slot.as_str(), 256),
                    escape_terminal(&source.upstream_id, 512),
                ));
            }
            for artifact in &unit.artifacts {
                printer.plain(&format!(
                    "  artifact {}  regenerate with {}",
                    escape_terminal(artifact.slot.as_str(), 256),
                    artifact_materializer_name(&artifact.materializer),
                ));
            }
        }
    }
}

fn render_gates_and_logs_sections(result: &MaintainCommandResult, printer: &Printer) {
    if !result.data.gate_results.is_empty() {
        printer.plain("");
        printer.header("Gates");
        for gates in &result.data.gate_results {
            let passed = gates
                .results
                .iter()
                .filter(|gate| {
                    gate.outcome == aos_package_maintenance::workflow::GateOutcome::Success
                })
                .count();
            printer.plain(&format!(
                "{}  {passed}/{} passed",
                gates.phase,
                gates.results.len()
            ));
            for gate in gates.results.iter().filter(|gate| {
                gate.outcome != aos_package_maintenance::workflow::GateOutcome::Success
            }) {
                printer.plain(&format!(
                    "  {}  outcome={}  exit={}",
                    escape_terminal(&gate.gate_id, 256),
                    gate_outcome_name(gate.outcome),
                    gate.exit_code
                        .map_or_else(|| "signal".to_string(), |code| code.to_string())
                ));
            }
        }
    } else if result.command == "inspect"
        && result
            .data
            .values
            .get("inspectionFocus")
            .map(String::as_str)
            == Some("failure")
    {
        printer.plain("");
        printer.success("No retained gate failures");
    }

    if let Some(log) = &result.data.gate_log {
        printer.plain("");
        printer.header("Gate log");
        printer.kv("Gate", &escape_terminal(&log.gate_id, 256));
        printer.kv("Phase", &log.phase);
        if let Some(path) = &log.path {
            printer.plain(&escape_terminal(path, 8192));
        }
        if let Some(contents) = &log.contents {
            printer.plain(&escape_multiline(contents, 8 * 1024 * 1024));
        }
    }
}

fn render_runs_and_patch_sections(result: &MaintainCommandResult, printer: &Printer) {
    if !result.data.runs.is_empty() {
        printer.plain("");
        printer.header("Runs");
        for run in &result.data.runs {
            printer.plain(&format!(
                "{}  state={}  branch={}",
                escape_terminal(run.run_id.as_str(), 256),
                run_state_name(run.state),
                escape_terminal(&run.branch, 256),
            ));
        }
    }

    if let Some(patch) = &result.data.patch {
        printer.plain("");
        printer.header("Patch");
        printer.plain(&escape_multiline(patch, 32 * 1024 * 1024));
    }
}

fn render_repair_and_pr_sections(result: &MaintainCommandResult, printer: &Printer) {
    if let (Some(task), Some(agent_result)) = (&result.data.agent_task, &result.data.agent_result) {
        printer.plain("");
        printer.header("Repair proposal");
        printer.kv("Attempt", &task.attempt.to_string());
        printer.kv(
            "Failure",
            task.failure.gate_id.as_deref().unwrap_or("package repair"),
        );
        printer.kv(
            "Result",
            agent_result_disposition_name(agent_result.disposition),
        );
        printer.kv(
            "Writable scope",
            &task
                .writable_paths
                .iter()
                .map(|path| escape_terminal(path, 4096))
                .collect::<Vec<_>>()
                .join(", "),
        );
        if !agent_result.scope_requests.is_empty() {
            for request in &agent_result.scope_requests {
                printer.plain(&format!(
                    "scope requested: {} ({})",
                    escape_terminal(&request.path, 4096),
                    escape_terminal(&request.reason, 4096),
                ));
            }
        }
    }

    if let Some(attempt) = &result.data.repair_attempt {
        printer.plain("");
        printer.header("Accepted repair");
        printer.kv("Attempt", &attempt.attempt.to_string());
        printer.kv("Candidate", &attempt.candidate_digest.to_string());
    }

    if let Some(draft) = &result.data.pull_request {
        printer.plain("");
        printer.header("Pull request draft");
        printer.kv("Branch", &escape_terminal(&draft.branch, 256));
        printer.kv("Base", &escape_terminal(&draft.base_branch, 256));
        printer.kv("Head", &draft.head);
        printer.kv("Title", &escape_terminal(&draft.title, 256));
        printer.plain("");
        printer.plain(&escape_multiline(&draft.body, 64 * 1024));
    }

    if let Some(publication) = &result.data.publication {
        printer.plain("");
        printer.header("Published pull request");
        printer.kv("URL", &publication.pull_request_url);
        printer.kv("Remote", &publication.remote);
        printer.kv("Branch", &publication.branch);
        printer.kv("Base", &publication.base_branch);
        printer.kv("Head", &publication.head.value);
    }

    if let Some(observation) = &result.data.remote_observation {
        printer.plain("");
        printer.header("Remote observation");
        printer.kv("Head", &observation.head.value);
        printer.kv(
            "Authorization",
            if observation.authorization_succeeded {
                "passed"
            } else {
                "pending or failed"
            },
        );
        printer.kv(
            "Checks",
            &format!(
                "{} observed; {}",
                observation.checks.len(),
                if observation.checks_succeeded {
                    "passed"
                } else {
                    "pending or failed"
                }
            ),
        );
        printer.kv("Approvals", &observation.approvals.to_string());
        printer.kv(
            "Changes requested",
            &observation.changes_requested.to_string(),
        );
        printer.kv(
            "Mergeability",
            if observation.is_merge_eligible() {
                "eligible"
            } else if observation.mergeable_computing {
                "computing (GitHub has not finished computing mergeability; re-run `aos maintain observe-pr`)"
            } else if !observation.mergeable && !observation.merged {
                "not mergeable"
            } else {
                "not yet proven"
            },
        );
        if let Some(commit) = &observation.merge_commit {
            printer.kv("Protected merge", &commit.value);
        }
    }
}

fn render_diagnostics_and_actions(result: &MaintainCommandResult, printer: &Printer) {
    for diagnostic in &result.diagnostics {
        let message = format!(
            "{}: {}",
            diagnostic.code,
            escape_terminal(&diagnostic.summary, 4096)
        );
        match diagnostic.severity {
            DiagnosticSeverity::Warning => printer.warning(&message),
            DiagnosticSeverity::Error => printer.error(&message),
        }
    }
    if !result.next_actions.is_empty() {
        printer.plain("");
        printer.header("Next actions");
        for (index, action) in result.next_actions.iter().enumerate() {
            printer.plain(&format!(
                "{}. {}",
                index + 1,
                action
                    .argv
                    .iter()
                    .map(|argument| shell_display(argument))
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
            printer.plain(&format!("   {}", escape_terminal(&action.reason, 1024)));
        }
    }
}

fn disposition_name(disposition: CommandDisposition) -> &'static str {
    match disposition {
        CommandDisposition::Success => "success",
        CommandDisposition::OperationFailed => "operation-failed",
        CommandDisposition::InvalidInvocation => "invalid-invocation",
        CommandDisposition::InfrastructureUnavailable => "infrastructure-unavailable",
        CommandDisposition::NoChange => "no-change",
        CommandDisposition::ActionRequired => "action-required",
        CommandDisposition::UpstreamUnknown => "upstream-unknown",
        CommandDisposition::Quarantined => "quarantined",
        CommandDisposition::Stale => "stale",
        CommandDisposition::Interrupted => "interrupted",
        CommandDisposition::PolicyFailed => "policy-failed",
    }
}

pub(super) fn agent_result_disposition_name(
    disposition: aos_package_maintenance::agent::AgentResultDisposition,
) -> &'static str {
    use aos_package_maintenance::agent::AgentResultDisposition;

    match disposition {
        AgentResultDisposition::ProposedPatch => "proposed-patch",
        AgentResultDisposition::ScopeRequired => "scope-required",
        AgentResultDisposition::MaintainerQuestion => "maintainer-question",
        AgentResultDisposition::NoProposal => "no-proposal",
    }
}

pub(super) fn run_state_name(state: aos_package_maintenance::workflow::RunState) -> &'static str {
    use aos_package_maintenance::workflow::RunState;

    match state {
        RunState::Observed => "observed",
        RunState::Selected => "selected",
        RunState::Planned => "planned",
        RunState::WorktreeReady => "worktree-ready",
        RunState::Materializing => "materializing",
        RunState::PolicyValid => "policy-valid",
        RunState::QuickGated => "quick-gated",
        RunState::Repairing => "repairing",
        RunState::CandidateAccepted => "candidate-accepted",
        RunState::Committed => "committed",
        RunState::FinalGated => "final-gated",
        RunState::ReadyForPr => "ready-for-pr",
        RunState::PrPublished => "pr-published",
        RunState::AwaitingRemoteAuthorization => "awaiting-remote-authorization",
        RunState::MergeEligibleObserved => "merge-eligible-observed",
        RunState::MergedObserved => "merged-observed",
        RunState::ReleaseHandoff => "release-handoff",
        RunState::NoChange => "no-change",
        RunState::Superseded => "superseded",
        RunState::BlockedHuman => "blocked-human",
        RunState::Quarantined => "quarantined",
        RunState::Rejected => "rejected",
        RunState::Abandoned => "abandoned",
        RunState::Failed => "failed",
    }
}

pub(super) const fn run_until_name(until: crate::options::MaintainRunUntil) -> &'static str {
    match until {
        crate::options::MaintainRunUntil::WorktreeReady => "worktree-ready",
        crate::options::MaintainRunUntil::Materialized => "materialized",
        crate::options::MaintainRunUntil::PolicyValid => "policy-valid",
        crate::options::MaintainRunUntil::QuickGated => "quick-gated",
    }
}

fn classification_name(classification: Classification) -> &'static str {
    match classification {
        Classification::Automatic => "automatic",
        Classification::Assisted => "assisted",
        Classification::Manual => "manual",
        Classification::Frozen => "frozen",
        Classification::Generated => "generated",
        Classification::Alias => "alias",
        Classification::Local => "local",
    }
}

fn discovery_name(decision: aos_package_maintenance::workflow::DiscoveryDecision) -> &'static str {
    use aos_package_maintenance::workflow::DiscoveryDecision;

    match decision {
        DiscoveryDecision::Current => "current",
        DiscoveryDecision::UpdateAvailable => "update-available",
        DiscoveryDecision::Unknown => "unknown",
        DiscoveryDecision::Quarantined => "quarantined",
    }
}

fn advisory_name(kind: aos_package_maintenance::discovery::AdvisoryKind) -> &'static str {
    use aos_package_maintenance::discovery::AdvisoryKind;

    match kind {
        AdvisoryKind::NewerVersion => "newer",
        AdvisoryKind::VulnerableCurrent => "vulnerable",
        AdvisoryKind::LicenseChange => "license-change",
    }
}

pub(super) fn format_advisory_detail_line(
    finding: &aos_package_maintenance::discovery::AdvisoryFinding,
) -> String {
    let mut parts = vec![format!(
        "  advisory={}  provider={}  project={}  current={}",
        advisory_name(finding.kind),
        escape_terminal(&finding.provider, 64),
        escape_terminal(&finding.project, 128),
        escape_terminal(&finding.current_version, 128),
    )];
    if !finding.candidate_versions.is_empty() {
        let versions = finding
            .candidate_versions
            .iter()
            .map(|value| escape_terminal(value, 64))
            .collect::<Vec<_>>()
            .join(",");
        parts.push(format!("candidates={versions}"));
    }
    if finding.kind == aos_package_maintenance::discovery::AdvisoryKind::LicenseChange
        || !finding.current_licenses.is_empty()
        || !finding.candidate_licenses.is_empty()
    {
        let from = if finding.current_licenses.is_empty() {
            "-".to_string()
        } else {
            finding
                .current_licenses
                .iter()
                .map(|value| escape_terminal(value, 64))
                .collect::<Vec<_>>()
                .join(",")
        };
        let to = if finding.candidate_licenses.is_empty() {
            "-".to_string()
        } else {
            finding
                .candidate_licenses
                .iter()
                .map(|value| escape_terminal(value, 64))
                .collect::<Vec<_>>()
                .join(",")
        };
        parts.push(format!("licenses={from}->{to}"));
    }
    parts.join("  ")
}

fn gate_outcome_name(outcome: aos_package_maintenance::workflow::GateOutcome) -> &'static str {
    match outcome {
        aos_package_maintenance::workflow::GateOutcome::Success => "success",
        aos_package_maintenance::workflow::GateOutcome::Failure => "failure",
        aos_package_maintenance::workflow::GateOutcome::ActionRequired => "action-required",
        aos_package_maintenance::workflow::GateOutcome::Cancelled => "cancelled",
    }
}

pub(super) fn risk_name(risk: aos_package_maintenance::inventory::RiskLevel) -> &'static str {
    use aos_package_maintenance::inventory::RiskLevel;

    match risk {
        RiskLevel::Low => "low",
        RiskLevel::Normal => "normal",
        RiskLevel::High => "high",
        RiskLevel::Critical => "critical",
    }
}

fn artifact_materializer_name(
    materializer: &aos_package_maintenance::inventory::ArtifactMaterializer,
) -> &'static str {
    use aos_package_maintenance::inventory::ArtifactMaterializer;

    match materializer {
        ArtifactMaterializer::CargoDeps { .. } => "cargo-deps",
        ArtifactMaterializer::CargoVendor { .. } => "cargo-vendor",
        ArtifactMaterializer::GoModules { .. } => "go-modules",
        ArtifactMaterializer::NpmDeps { .. } => "npm-deps",
        ArtifactMaterializer::BazelDeps { .. } => "bazel-deps",
    }
}

pub(super) fn shell_display(argument: &str) -> String {
    let escaped = escape_terminal(argument, 4096);
    if escaped.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/' | b':')
    }) {
        escaped
    } else {
        format!("'{}'", escaped.replace('\'', "'\\''"))
    }
}

fn escape_multiline(value: &str, maximum: usize) -> String {
    let mut output = String::new();
    for (index, line) in value.split('\n').enumerate() {
        if index > 0 {
            output.push('\n');
        }
        if output.len() >= maximum {
            break;
        }
        output.push_str(&escape_terminal(line, maximum.saturating_sub(output.len())));
    }
    output
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use aos_package_maintenance::discovery::{AdvisoryFinding, AdvisoryKind};
    use aos_package_maintenance::presentation::{
        CommandData, Diagnostic, EffectClass, NextAction,
    };

    use super::*;

    #[test]
    fn shell_display_quotes_spaces_and_single_quotes_safely() {
        assert_eq!(shell_display("pkgs/compression/zlib.nix"), "pkgs/compression/zlib.nix");
        assert_eq!(shell_display("hello world"), "'hello world'");
        assert_eq!(shell_display("it's"), "'it'\\''s'");
    }

    #[test]
    fn escape_multiline_preserves_newlines_and_bounds_total_length() {
        assert_eq!(escape_multiline("line1\nline2", 64), "line1\nline2");
        let bounded = escape_multiline("abcdefghij\nklmnop", 8);
        assert!(bounded.starts_with("abcdefgh"));
        assert!(!bounded.contains("klmnop"));
    }

    #[test]
    fn format_advisory_detail_line_includes_candidates_and_license_transition() {
        let finding = AdvisoryFinding {
            component: "main".to_string(),
            provider: "repology".to_string(),
            project: "zlib".to_string(),
            kind: AdvisoryKind::LicenseChange,
            current_version: "1.3.1".to_string(),
            candidate_versions: vec!["1.3.2".to_string()],
            current_licenses: vec!["Zlib".to_string()],
            candidate_licenses: vec!["MIT".to_string()],
        };
        let line = format_advisory_detail_line(&finding);
        assert!(line.contains("advisory=license-change"));
        assert!(line.contains("provider=repology"));
        assert!(line.contains("candidates=1.3.2"));
        assert!(line.contains("licenses=Zlib->MIT"));
    }

    #[test]
    fn render_human_handles_standard_and_screen_reader_modes_without_panicking() -> Result<()> {
        let result = MaintainCommandResult {
            schema_version: aos_package_maintenance::MAINTENANCE_CLI_V2.to_string(),
            command: "inspect".to_string(),
            disposition: CommandDisposition::ActionRequired,
            exit_code: CommandDisposition::ActionRequired.exit_code(),
            run_id: None,
            data: CommandData {
                values: BTreeMap::from([("inspectionFocus".to_string(), "failure".to_string())]),
                ..CommandData::default()
            },
            primary_values: Vec::new(),
            diagnostics: vec![
                Diagnostic {
                    code: "maintain.warn".to_string(),
                    severity: DiagnosticSeverity::Warning,
                    summary: "stale cache".to_string(),
                    detail: None,
                    span: None,
                    remediation: None,
                },
                Diagnostic {
                    code: "maintain.err".to_string(),
                    severity: DiagnosticSeverity::Error,
                    summary: "gate failed".to_string(),
                    detail: None,
                    span: None,
                    remediation: None,
                },
            ],
            next_actions: vec![NextAction {
                label: "Retry".to_string(),
                argv: vec!["aos".to_string(), "maintain".to_string(), "scan".to_string()],
                reason: "refresh discovery snapshot".to_string(),
                prerequisites: Vec::new(),
                effect_class: EffectClass::ReadOnly,
                bound_context: None,
            }],
        };

        let quiet_printer = Printer::new(0, true, false);
        render_human(&result, false, &quiet_printer);
        render_human(&result, true, &quiet_printer);

        // interactiveRendered short-circuits render() cleanly.
        let mut rendered_result = result;
        rendered_result
            .data
            .values
            .insert("interactiveRendered".to_string(), "true".to_string());
        let done = CommandCompletion {
            result: rendered_result,
        };
        let cli = Cli {
            json: true,
            quiet: true,
            ..Cli::default()
        };
        let args = MaintainArgs::default();
        render(&cli, &args, &done, &quiet_printer)?;
        Ok(())
    }
}
