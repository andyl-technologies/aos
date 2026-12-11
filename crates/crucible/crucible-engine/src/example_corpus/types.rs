//! Public constants, report types, and errors for the built-in example corpus.

use super::*;

/// Version label for the built-in worked-example corpus.
pub const BUILT_IN_EXAMPLE_CORPUS_VERSION: &str = "crucible.example-corpus.v2";

/// Stable corpus name for the happy-path example.
pub const HAPPY_PATH_SCENARIO_NAME: &str = "happy-path.scn";

/// Stable corpus name for the partition-recovery example.
pub const PARTITION_RECOVERY_SCENARIO_NAME: &str = "partition-recovery.scn";

/// Stable corpus name for the crash+restart example.
pub const CRASH_RESTART_SCENARIO_NAME: &str = "crash-restart.scn";

/// Stable built-in family name for the fault-campaign example.
pub const FAULT_CAMPAIGN_FAMILY_NAME: &str = "fault-campaign.fam";

/// Whether the built-in example corpus requires a Crucible guest-side component.
pub const EXAMPLE_CORPUS_REQUIRES_GUEST_COMPONENTS: bool = true;

/// Whether the built-in example corpus requires the white-box guest-host channel.
pub const EXAMPLE_CORPUS_WHITE_BOX_REQUIRED: bool = true;

pub(super) const HAPPY_PATH_RUNS: usize = 5;
pub(super) const HAPPY_PATH_DEADLINE_TICKS: u64 = 60_000_000_000;
pub(super) const HAPPY_PATH_TERMINAL_TICKS: u64 = 38;
pub(super) const PARTITION_HEAL_DELAY_TICKS: u64 = 10_000_000_000;
pub(super) const PARTITION_CONVERGENCE_DEADLINE_TICKS: u64 = 30_000_000_000;
pub(super) const CRASH_RESTART_DELAY_TICKS: u64 = 5_000_000_000;
pub(super) const CRASH_RESTART_DEADLINE_TICKS: u64 = 40_000_000_000;
pub(super) const CRASH_RESTART_COMMIT_TICKS: u64 = 30;
pub(super) const FAULT_CAMPAIGN_DEFAULT_RUNS: u64 = 4;
pub(super) const EXAMPLE_REPLAY_STEP_POINT_PREFIX: &str = "example-corpus/replay-step/";
pub(super) const FAULT_CAMPAIGN_VIOLATION_POINT: &str = "example-corpus/fault-campaign/violation";

/// A built-in scenario fixture shipped with Crucible.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExampleScenarioFixture {
    /// Stable corpus entry name.
    pub name: String,
    /// Content-addressed scenario definition form.
    pub scenario: ScenarioDefForm,
    /// Whether the fixture is authored without guest-side Crucible components.
    pub zero_guest_components: bool,
    /// Whether the fixture requires white-box guest-host observations.
    pub requires_white_box: bool,
    pub(super) observations: Vec<ObservableEvent>,
    pub(super) steps: Vec<ExampleReplayStep>,
}

impl ExampleScenarioFixture {
    /// Returns the deterministic black-box observations used by the local run proof.
    #[must_use]
    pub fn observations(&self) -> &[ObservableEvent] {
        &self.observations
    }
}

/// The terminal outcome of a built-in example run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExampleScenarioRunOutcome {
    /// The scenario reached its pass event.
    Passed,
}

/// Deterministic result of running one built-in example fixture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExampleScenarioRunReport {
    /// Corpus entry name that was run.
    pub scenario_name: String,
    /// Terminal outcome for the run.
    pub outcome: ExampleScenarioRunOutcome,
    /// Canonical event-log bytes emitted by the run proof.
    pub canonical_event_log: Vec<u8>,
    /// Deterministic fingerprint stream derived from the scenario and log.
    pub fingerprint_stream: Vec<u8>,
    /// Final host-side assertion report produced from the checked log prefix.
    pub assertion_report: HostAssertionReport,
    /// Self-contained reproduction artifact for the run.
    pub reproduction: ReproductionArtifact,
    /// Canonical event-log bytes re-derived from the reproduction artifact.
    pub replayed_canonical_event_log: Vec<u8>,
    /// Fingerprint stream re-derived from the reproduction artifact.
    pub replayed_fingerprint_stream: Vec<u8>,
    /// Event graph firings observed at the passing boundary.
    pub firings: EventFirings,
    /// Scheduler topology-change applications produced by the run proof.
    pub scheduler_topology_change_applications: Vec<SchedulerTopologyChangeApplication>,
}

/// Deterministic multi-run verification result for a built-in example fixture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExampleScenarioVerifyReport {
    /// Corpus entry name that was verified.
    pub scenario_name: String,
    /// Number of independent local double-backed runs compared.
    pub runs: usize,
    /// Reference canonical event-log bytes shared by every run.
    pub canonical_event_log: Vec<u8>,
    /// Reference fingerprint stream shared by every run.
    pub fingerprint_stream: Vec<u8>,
}

/// Deterministic proof report for the fault-campaign example.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultCampaignExampleReport {
    /// Stable built-in family name used by the CLI and corpus checks.
    pub family_name: String,
    /// Coverage-guided fuzzing configuration used by the proof.
    pub config: CoverageGuidedFuzzConfig,
    /// Deterministic coverage feedback fingerprints consumed by fuzzing.
    pub coverage_fingerprints: Vec<ContentHash>,
    /// Complete coverage-guided fuzzing run over the built-in family.
    pub fuzz_run: CoverageGuidedFuzzRun,
    /// Iteration selected by the planted discoverable failure oracle.
    pub discovered_iteration: CoverageGuidedFuzzIteration,
    /// Black-box observations that trigger the planted no-split-brain violation.
    pub violation_observations: Vec<ObservableEvent>,
    /// Unified event-log bytes that carry the planted violation observations.
    pub violation_event_log: Vec<u8>,
    /// Host-side assertion report proving the planted violation was evaluated.
    pub violation_report: HostAssertionReport,
    /// Assertion-violation replay report proving the finding reproduces the violation.
    pub violation_replay: AssertionViolationReplayReport,
    /// Self-contained reduced finding artifact for the discovered failure.
    pub finding: FindingReproductionArtifact,
    /// Unified-graph validation report for the fuzzing iteration.
    pub fuzz_report: UnifiedGraphOperationReport,
    /// Unified-graph validation report for the finding artifact replay.
    pub reproduction_report: UnifiedGraphOperationReport,
    /// Save operation for the pre-failure neighborhood checkpoint.
    pub save: TemporalGraphSave,
    /// Unified-graph validation report for the save operation.
    pub save_report: UnifiedGraphOperationReport,
    /// Resume operation from the saved pre-failure neighborhood checkpoint.
    pub resume: TemporalGraphRuntime,
    /// Unified-graph validation report for the resume operation.
    pub resume_report: UnifiedGraphOperationReport,
    /// Fork operation that walks an alternate schedule from the same prefix.
    pub fork: TemporalGraphFork,
    /// Unified-graph validation report for the fork operation.
    pub fork_report: UnifiedGraphOperationReport,
}

/// Error returned while building, running, or verifying a built-in example.
#[derive(Debug)]
pub enum ExampleCorpusError {
    /// The underlying scenario model rejected the fixture.
    Engine(Box<EngineError>),
    /// The scheduler event-log path rejected the fixture run proof.
    Scheduler(SchedulerError),
    /// A scenario expected to pass did not fire a pass action.
    DidNotPass {
        /// Corpus entry name that failed to pass.
        scenario: String,
    },
    /// A scenario expected to pass had failing host-side assertions.
    AssertionsFailed {
        /// Corpus entry name whose assertions failed.
        scenario: String,
        /// Number of failing assertion records.
        failures: usize,
    },
    /// The reproduction artifact did not re-derive the same checked run bytes.
    ReplayDiverged {
        /// Corpus entry name whose artifact replay diverged.
        scenario: String,
    },
    /// The reproduction artifact schedule did not carry a valid example replay script.
    ReplayScheduleInvalid {
        /// Corpus entry name whose artifact schedule was invalid.
        scenario: String,
        /// Stable explanation of the schedule problem.
        reason: String,
    },
    /// A verification request asked for zero independent runs.
    VerifyRunsZero {
        /// Corpus entry name being verified.
        scenario: String,
    },
    /// Repeated verification runs diverged.
    VerifyDiverged {
        /// Corpus entry name that diverged.
        scenario: String,
        /// Reference run index.
        reference_run: usize,
        /// Diverging run index.
        differing_run: usize,
    },
    /// A fault-campaign proof was requested with no fuzz iterations.
    FaultCampaignNoIterations,
    /// The fault-campaign proof did not produce the planted no-split-brain violation.
    FaultCampaignViolationMissing,
    /// The fault-campaign retained assertion log could not be folded.
    FaultCampaignViolationLog(OfflineAssertionCheckError),
    /// The fault-campaign assertion violation did not replay bit-identically.
    FaultCampaignViolationReplay(Box<AssertionViolationReplayError>),
    /// The temporal graph could not persist the savepoint closure.
    TemporalGraphStore(Box<TemporalGraphStoreError>),
}

impl fmt::Display for ExampleCorpusError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Engine(error) => write!(formatter, "example scenario model error: {error}"),
            Self::Scheduler(error) => {
                write!(formatter, "example scenario scheduler error: {error}")
            }
            Self::DidNotPass { scenario } => {
                write!(formatter, "example scenario `{scenario}` did not pass")
            }
            Self::AssertionsFailed { scenario, failures } => write!(
                formatter,
                "example scenario `{scenario}` failed {failures} host-side assertions"
            ),
            Self::ReplayDiverged { scenario } => write!(
                formatter,
                "example scenario `{scenario}` reproduction artifact replay diverged"
            ),
            Self::ReplayScheduleInvalid { scenario, reason } => write!(
                formatter,
                "example scenario `{scenario}` replay schedule is invalid: {reason}"
            ),
            Self::VerifyRunsZero { scenario } => {
                write!(
                    formatter,
                    "example scenario `{scenario}` verify runs must be nonzero"
                )
            }
            Self::VerifyDiverged {
                scenario,
                reference_run,
                differing_run,
            } => write!(
                formatter,
                "example scenario `{scenario}` diverged between run {reference_run} and {differing_run}"
            ),
            Self::FaultCampaignNoIterations => write!(
                formatter,
                "fault-campaign example requires at least one fuzz iteration"
            ),
            Self::FaultCampaignViolationMissing => write!(
                formatter,
                "fault-campaign example did not evaluate the planted no-split-brain violation"
            ),
            Self::FaultCampaignViolationLog(error) => write!(
                formatter,
                "fault-campaign assertion violation log error: {error}"
            ),
            Self::FaultCampaignViolationReplay(error) => write!(
                formatter,
                "fault-campaign assertion violation replay error: {error}"
            ),
            Self::TemporalGraphStore(error) => {
                write!(
                    formatter,
                    "fault-campaign temporal graph store error: {error}"
                )
            }
        }
    }
}

impl Error for ExampleCorpusError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Engine(error) => Some(error),
            Self::Scheduler(error) => Some(error),
            Self::DidNotPass { .. }
            | Self::AssertionsFailed { .. }
            | Self::ReplayDiverged { .. }
            | Self::ReplayScheduleInvalid { .. }
            | Self::VerifyRunsZero { .. }
            | Self::VerifyDiverged { .. }
            | Self::FaultCampaignNoIterations
            | Self::FaultCampaignViolationMissing => None,
            Self::FaultCampaignViolationLog(error) => Some(error),
            Self::FaultCampaignViolationReplay(error) => Some(error),
            Self::TemporalGraphStore(error) => Some(error),
        }
    }
}

impl From<EngineError> for ExampleCorpusError {
    fn from(error: EngineError) -> Self {
        Self::Engine(Box::new(error))
    }
}

impl From<SchedulerError> for ExampleCorpusError {
    fn from(error: SchedulerError) -> Self {
        Self::Scheduler(error)
    }
}

impl From<TemporalGraphStoreError> for ExampleCorpusError {
    fn from(error: TemporalGraphStoreError) -> Self {
        Self::TemporalGraphStore(Box::new(error))
    }
}
