//! Human-readable section renderers for `aos maintain` command output.

use aos_cli_ui::output::Printer;
use aos_package_maintenance::inventory::Classification;
use aos_package_maintenance::presentation::{MaintainCommandResult, escape_terminal};
use aos_package_maintenance::workflow::DiscoveryDecision;

use super::labels::{
    advisory_name, agent_result_disposition_name, artifact_materializer_name, classification_name,
    discovery_name, escape_multiline, format_advisory_detail_line, gate_outcome_name, risk_name,
    run_state_name,
};

pub(super) fn render_inventory_section(result: &MaintainCommandResult, printer: &Printer) {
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

pub(super) fn render_discovery_section(result: &MaintainCommandResult, printer: &Printer) {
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

pub(super) fn render_plan_section(result: &MaintainCommandResult, printer: &Printer) {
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

pub(super) fn render_run_and_diff_sections(result: &MaintainCommandResult, printer: &Printer) {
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

pub(super) fn render_gates_and_logs_sections(result: &MaintainCommandResult, printer: &Printer) {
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

pub(super) fn render_runs_and_patch_sections(result: &MaintainCommandResult, printer: &Printer) {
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

pub(super) fn render_repair_and_pr_sections(result: &MaintainCommandResult, printer: &Printer) {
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
