//! User-facing reports, debug plans, selftest reports, and CLI errors.

use super::*;

impl Cli {
    pub(super) fn output_format(&self) -> OutputFormat {
        resolve_output_format(self.format, io::stdout().is_terminal())
    }
}

/// Selects the explicit format or a terminal-appropriate default.
pub(super) fn resolve_output_format(
    explicit: Option<OutputFormat>,
    stdout_is_terminal: bool,
) -> OutputFormat {
    match explicit {
        Some(format) => format,
        None if stdout_is_terminal => OutputFormat::Table,
        None => OutputFormat::Jsonl,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TriageRunReport {
    pub(super) plan: TriageInvocationPlan,
    pub(super) ledger: crucible_engine::FailureFindingsLedger,
    pub(super) stored_ledger: crucible_engine::FailureTriageStoredArtifact,
    pub(super) result: crucible_engine::FailureTriageResult,
    pub(super) stored_result: crucible_engine::FailureTriageStoredArtifact,
    pub(super) report_path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct LoadedTriageFindings {
    pub(super) ledger: crucible_engine::FailureFindingsLedger,
    pub(super) evidence: BTreeMap<crucible_engine::ContentHash, TriageFindingEvidence>,
    pub(super) campaign_evidence: Vec<CampaignTriageFindingEvidence>,
    pub(super) artifact_bytes: Vec<u8>,
}

/// Captured campaign finding summary retained beside one triage report projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CampaignTriageFindingEvidence {
    pub(super) campaign: crucible_campaign::CampaignName,
    pub(super) snapshot: crucible_campaign::CampaignSnapshotId,
    pub(super) finding: crucible_campaign::Finding,
    pub(super) observation: crucible_campaign::Observation,
    pub(super) reproduction: crucible_campaign::ReproductionArtifact,
    pub(super) minimized_reproduction: Option<crucible_campaign::ReproductionArtifact>,
    pub(super) occurrences: Vec<CampaignFindingOccurrenceSummary>,
    pub(super) report: TriageFindingEvidence,
}

/// Structured occurrence summary for one retained finding candidate bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CampaignFindingOccurrenceSummary {
    pub(super) bundle: crucible_campaign::FindingCandidateBundle,
    pub(super) observation: crucible_campaign::Observation,
    pub(super) reproduction: crucible_campaign::ReproductionArtifact,
    pub(super) minimized_reproduction: crucible_campaign::ReproductionArtifact,
    pub(super) triage_replays: Option<CampaignFindingOccurrenceTriageReplays>,
}

/// Four replayed native triage evidence records retained by a candidate bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CampaignFindingOccurrenceTriageReplays {
    pub(super) minimization_original: crucible_campaign::FindingTriageReplayEvidence,
    pub(super) minimization_selected: crucible_campaign::FindingTriageReplayEvidence,
    pub(super) verification_original: crucible_campaign::FindingTriageReplayEvidence,
    pub(super) verification_selected: crucible_campaign::FindingTriageReplayEvidence,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TriageFindingEvidence {
    pub(super) finding: crucible_engine::FindingReproductionArtifact,
    pub(super) causal_entries: Vec<crucible_engine::SchedulerEventLogEntry>,
    pub(super) recorded_event_log: crucible_model::FailureRecordedEventLog,
    pub(super) failure: crucible_model::FailureClusterReportFailure,
    pub(super) discovery_signature: crucible_model::FailureSignature,
    pub(super) recorded_event_frames: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TriageInvocationPlan {
    pub(super) policy: crucible_engine::SignaturePolicy,
    pub(super) minimize: TriageMinimizeArg,
    pub(super) report_dir: PathBuf,
    pub(super) format: crucible_engine::FailureClusterReportFormat,
    pub(super) recompute_signatures: bool,
    pub(super) store_root: PathBuf,
}

impl TriageInvocationPlan {
    pub(super) fn policy_label(&self) -> &'static str {
        match self.policy.level() {
            crucible_engine::SignaturePolicyLevel::Coarse => "coarse",
            crucible_engine::SignaturePolicyLevel::Default => "default",
            crucible_engine::SignaturePolicyLevel::Fine => "fine",
            crucible_engine::SignaturePolicyLevel::Exact => "exact",
        }
    }

    pub(super) fn minimize_label(&self) -> &'static str {
        match self.minimize {
            TriageMinimizeArg::None => "none",
            TriageMinimizeArg::Representative => "representative",
            TriageMinimizeArg::All => "all",
        }
    }

    pub(super) fn format_label(&self) -> &'static str {
        match self.format {
            crucible_engine::FailureClusterReportFormat::JsonLines => "jsonl",
            crucible_engine::FailureClusterReportFormat::Json => "json",
            crucible_engine::FailureClusterReportFormat::Table => "table",
            crucible_engine::FailureClusterReportFormat::Markdown => "markdown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DebugInvocationPlan {
    pub(super) store_root: PathBuf,
    pub(super) artifact_dir: PathBuf,
    pub(super) campaign_deployment: Option<PathBuf>,
    pub(super) target: DebugPlanTarget,
    pub(super) coordinate: DebugPlanCoordinate,
    pub(super) node: Option<String>,
    pub(super) gdb_listen: String,
    pub(super) read_only: bool,
    pub(super) allow_mutate: bool,
    pub(super) checkpoint_stride: Option<u64>,
    pub(super) record_transcript: Option<PathBuf>,
    pub(super) guest_idle_timeout: Duration,
    pub(super) max_transcript_bytes: u64,
    pub(super) startup_timeout: Duration,
    pub(super) verb: DebugInteractiveVerbPlan,
    pub(super) session_commands: Vec<SessionCommand>,
    pub(super) engine_operations: Vec<DebugEngineOperation>,
    pub(super) surface_contract: crucible_engine::DebugCliSurfaceContract,
    pub(super) owns_debug_state: bool,
    pub(super) raw_gdb_single_step_allowed: bool,
    pub(super) non_canonical_branch_label: Option<String>,
    pub(crate) formal_oracle: FormalOracleArgs,
    pub(crate) guest_assets: GuestAssetOverrides,
    pub(super) max_artifact_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum DebugPlanTarget {
    Artifact(PathBuf),
    Savepoint(crucible_engine::ContentHash),
    Session(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum DebugPlanCoordinate {
    Current,
    At(crucible_engine::DebugCoordinate),
    AtEvent(u64),
    AtFailure,
    AtCheckpoint(crucible_engine::ContentHash),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum DebugInteractiveVerbPlan {
    AttachGdb,
    ForkDebug,
    Goto(crucible_engine::DebugCoordinate),
    ReverseStep {
        grain: crucible_engine::DebugReverseStepGrain,
    },
    ReverseContinue {
        condition: String,
    },
    Exec {
        argv: Vec<String>,
    },
    Pty {
        argv: Vec<String>,
        columns: u16,
        rows: u16,
    },
    Ssh,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum DebugEngineOperation {
    ResolveTarget,
    Instantiate,
    AttachGdbProxy,
    OpenGdbstub,
    Goto,
    RestoreNearestCheckpointReplay,
    ReverseStep,
    ReverseContinue,
    ReadOnlyInspection,
    NonCanonicalBranchFork,
    CheckpointCadence,
    NoSymbolServer,
    MultiVcpuThreadEnumeration,
    DisableRawGdbSingleStep,
    GuestIntrospection,
}

#[derive(Debug)]
pub(super) struct SelftestReport {
    pub(super) gates: Vec<SelftestGateReport>,
    pub(super) verified: Vec<crucible_engine::ExampleScenarioVerifyReport>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SelftestGateStatus {
    Passed,
}

impl SelftestGateStatus {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Passed => "PASS",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SelftestGateRunner {
    #[cfg(any(test, feature = "test-double"))]
    DoubleBackedCorpus,
    RealQemu,
}

impl SelftestGateRunner {
    pub(super) fn label(self) -> &'static str {
        match self {
            #[cfg(any(test, feature = "test-double"))]
            Self::DoubleBackedCorpus => "double",
            Self::RealQemu => "qemu",
        }
    }
}

#[path = "report/error.rs"]
mod error;

pub(super) use error::*;
