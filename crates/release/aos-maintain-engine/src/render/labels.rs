//! Stable human-facing labels, shell escaping, and advisory formatting helpers.

use aos_package_maintenance::inventory::Classification;
use aos_package_maintenance::presentation::{CommandDisposition, escape_terminal};

pub(super) fn disposition_name(disposition: CommandDisposition) -> &'static str {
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

pub(in super::super) fn agent_result_disposition_name(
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

pub(in super::super) fn run_state_name(
    state: aos_package_maintenance::workflow::RunState,
) -> &'static str {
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

pub(in super::super) const fn run_until_name(
    until: crate::options::MaintainRunUntil,
) -> &'static str {
    match until {
        crate::options::MaintainRunUntil::WorktreeReady => "worktree-ready",
        crate::options::MaintainRunUntil::Materialized => "materialized",
        crate::options::MaintainRunUntil::PolicyValid => "policy-valid",
        crate::options::MaintainRunUntil::QuickGated => "quick-gated",
    }
}

pub(super) fn classification_name(classification: Classification) -> &'static str {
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

pub(super) fn discovery_name(
    decision: aos_package_maintenance::workflow::DiscoveryDecision,
) -> &'static str {
    use aos_package_maintenance::workflow::DiscoveryDecision;

    match decision {
        DiscoveryDecision::Current => "current",
        DiscoveryDecision::UpdateAvailable => "update-available",
        DiscoveryDecision::Unknown => "unknown",
        DiscoveryDecision::Quarantined => "quarantined",
    }
}

pub(super) fn advisory_name(
    kind: aos_package_maintenance::discovery::AdvisoryKind,
) -> &'static str {
    use aos_package_maintenance::discovery::AdvisoryKind;

    match kind {
        AdvisoryKind::NewerVersion => "newer",
        AdvisoryKind::VulnerableCurrent => "vulnerable",
        AdvisoryKind::LicenseChange => "license-change",
    }
}

pub(in super::super) fn format_advisory_detail_line(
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

pub(super) fn gate_outcome_name(
    outcome: aos_package_maintenance::workflow::GateOutcome,
) -> &'static str {
    match outcome {
        aos_package_maintenance::workflow::GateOutcome::Success => "success",
        aos_package_maintenance::workflow::GateOutcome::Failure => "failure",
        aos_package_maintenance::workflow::GateOutcome::ActionRequired => "action-required",
        aos_package_maintenance::workflow::GateOutcome::Cancelled => "cancelled",
    }
}

pub(in super::super) fn risk_name(
    risk: aos_package_maintenance::inventory::RiskLevel,
) -> &'static str {
    use aos_package_maintenance::inventory::RiskLevel;

    match risk {
        RiskLevel::Low => "low",
        RiskLevel::Normal => "normal",
        RiskLevel::High => "high",
        RiskLevel::Critical => "critical",
    }
}

pub(super) fn artifact_materializer_name(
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

pub(in super::super) fn shell_display(argument: &str) -> String {
    let escaped = escape_terminal(argument, 4096);
    if escaped.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/' | b':')
    }) {
        escaped
    } else {
        format!("'{}'", escaped.replace('\'', "'\\''"))
    }
}

pub(super) fn escape_multiline(value: &str, maximum: usize) -> String {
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
