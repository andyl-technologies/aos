//! Modeled QEMU campaign driver types, errors, pending observations, and replay proofs.

use super::*;

/// Failure while driving or projecting one fresh modeled campaign attempt.
#[derive(Debug, Error)]
pub enum QemuFreshModeledDriverError {
    /// A campaign decision violated the scenario's configuration limits.
    #[error("fresh campaign configuration step failed: {0}")]
    Configuration(#[source] EngineError),
    /// The attempt was canceled at a modeled boundary.
    #[error("fresh campaign attempt was canceled")]
    Canceled,
    /// Scheduler progress or final event validation failed.
    #[error("fresh campaign scheduler failed: {0}")]
    Scheduler(#[source] SchedulerError),
    /// The live fault runtime supplied a noncanonical or out-of-contract trace.
    #[error("fresh campaign resolved-effect trace is invalid: {0}")]
    ResolvedEffectTrace(#[source] crucible_engine::model::FaultRuntimeError),
    /// Strict Crucible artifact reconstruction failed.
    #[error("fresh campaign artifact projection failed: {0}")]
    Artifact(#[source] Box<CrucibleArtifactError>),
    /// A private candidate continued through a validated default guest choice.
    #[error("finding replay candidate continued through a default guest selection")]
    FindingCandidateSelectionContinued,
    /// Campaign canonical construction failed.
    #[error("fresh campaign observation projection failed: {0}")]
    Campaign(#[source] CampaignCodecError),
    /// A scenario-owned network fault choice failed typed projection.
    #[error("fresh campaign network fault choice failed: {0}")]
    NetworkFault(#[source] Box<crucible_engine::NetworkFaultSelectableError>),
    /// A worked-network marker did not name an exact, settled world boundary.
    #[error("worked-network fault marker is not a settled exact boundary: {reason}")]
    NetworkFaultBoundary {
        /// The failed host-side boundary condition.
        reason: &'static str,
    },
    /// A network phase marker claimed a node outside the scenario's VM set.
    #[error("worked-network phase `{phase}` marker sequence {sequence} names unknown VM `{node}`")]
    NetworkFaultMarkerUnknownVm {
        /// Marker phase name.
        phase: &'static str,
        /// Canonical event-log sequence.
        sequence: u64,
        /// Node named by the marker.
        node: String,
    },
    /// A committed network phase marker lies beyond the scheduler frontier.
    #[error(
        "worked-network phase `{phase}` marker sequence {sequence} from VM `{node}` is at tick {marker_tick}, beyond frontier tick {frontier_tick}"
    )]
    NetworkFaultMarkerFuture {
        /// Marker phase name.
        phase: &'static str,
        /// Canonical event-log sequence.
        sequence: u64,
        /// Node named by the marker.
        node: String,
        /// Scheduler timestamp attached to the marker.
        marker_tick: u64,
        /// Shared scheduler frontier at discovery.
        frontier_tick: u64,
    },
    /// Offline property evaluation rejected the complete retained event log.
    #[error("fresh campaign property evaluation failed: {0}")]
    Assertions(#[source] Box<OfflineAssertionCheckError>),
    /// Measurement evaluation or campaign binding rejected the retained run.
    #[error("fresh campaign measurement evaluation failed: {0}")]
    Measurements(#[source] CrucibleMeasurementError),
    /// Prepared semantic result construction rejected the complete closure.
    #[error("fresh campaign prepared-result projection failed: {0}")]
    PreparedResult(#[source] Box<PreparedSemanticResultCodecError>),
    /// A bound supplemental property oracle could not evaluate the child configuration.
    #[error("fresh campaign supplemental property evaluation failed: {0}")]
    SupplementalFinding(#[source] GuardedCampaignFindingOracleError),
    /// Full-signature triage evidence could not be reconstructed from the replay.
    #[error("fresh campaign triage replay evidence failed: {0}")]
    Triage(#[source] Box<EngineError>),
    /// A guest measurement or semantic-marker message violated the scenario contract.
    #[error("fresh campaign guest measurement protocol failed at sequence {sequence}: {reason}")]
    GuestMeasurementProtocol {
        /// Exact scheduler sequence carrying the invalid message.
        sequence: u64,
        /// Stable validation diagnostic.
        reason: String,
    },
    /// The lifecycle returned a child configuration for another scenario.
    #[error("fresh campaign lifecycle returned a configuration for another scenario")]
    ScenarioMismatch,
    /// The lifecycle reported failure without any modeled failure reason.
    #[error("fresh campaign lifecycle returned an empty scenario failure")]
    EmptyScenarioFailure,
    /// A repeated opportunity ID carried conflicting canonical bodies.
    #[error("fresh campaign lifecycle returned conflicting bodies for opportunity `{0}`")]
    ConflictingChoice(ChoiceOpportunityId),
    /// A paused guest selectable request violated the scenario or reply contract.
    #[error("fresh campaign guest selectable failed: {0}")]
    GuestSelectable(#[source] GuestSelectableError),
    /// Retained event or property-evaluation work exceeded the driver bound.
    #[error("fresh campaign modeled projection exceeded `{limit}`")]
    LimitExceeded {
        /// Stable name of the exceeded limit.
        limit: &'static str,
    },
    /// Physical driving exhausted the execution-wide quantum reservation.
    #[error("fresh campaign resource refusal: {0}")]
    ResourceRefusal(#[source] crate::executor_worker::ExecutionQuantumBudgetError),
    /// A modeled stop was reported while network output remained uncommitted.
    #[error("fresh campaign stop retained {0} uncommitted network outputs")]
    PendingNetworkOutput(usize),
    /// The authoritative scheduler-quantum coordinate moved backward.
    #[error("fresh campaign scheduler quantum coordinate regressed from {before} to {after}")]
    QuantumCounterRegressed {
        /// Coordinate observed before the operation.
        before: u64,
        /// Coordinate observed after the operation.
        after: u64,
    },
    /// A completed drive did not advance the authoritative quantum coordinate.
    #[error(
        "fresh campaign scheduler quantum coordinate did not advance from {before} after drive (reported {after})"
    )]
    QuantumCounterDidNotAdvance {
        /// Coordinate observed before the drive.
        before: u64,
        /// Coordinate reported after the drive.
        after: u64,
    },
    /// The retained start and live scheduler name different quantum coordinates.
    #[error(
        "fresh campaign start quantum coordinate {materialized} differs from live scheduler coordinate {authoritative}"
    )]
    StartQuantumCoordinateMismatch {
        /// Coordinate carried by the retained start materialization.
        materialized: u64,
        /// Coordinate reported by the live scheduler lifecycle.
        authoritative: u64,
    },
    /// An internal savepoint-replay proof was absent, repeated, or poisoned.
    #[error("savepoint replay proof state is inconsistent")]
    SavepointReplayProof,
    /// A savepoint capture reached its stop at a boundary that cannot enter an exact checkpoint.
    #[error("savepoint capture stop is not checkpoint ready: {refusal}")]
    SavepointCaptureNotCheckpointReady {
        /// Structured readiness reason reported by the lifecycle.
        refusal: QemuExactCheckpointRefusal,
    },
    /// A post-quantum observation proof disagreed with its scheduler output.
    #[error("observation stop proof disagrees with the completed quantum")]
    ObservationStopProof,
    /// A policy stop proof disagreed with the retained scheduler coordinate.
    #[error("bounded campaign stop proof disagrees with the completed quantum")]
    BoundedStopProof,
    /// A selected continuation replay did not stop at its claimed boundary.
    #[error("selected continuation origin replay did not match its claimed boundary")]
    SelectedOriginBoundaryMismatch,
    /// The resulting schedule does not preserve the authenticated start.
    #[error("fresh campaign child schedule does not extend its authenticated attempt start")]
    StartSchedulePrefixMismatch,
    /// An attempt start or selected checkpoint lies beyond the immutable attempt stop.
    #[error("attempt start or selected checkpoint lies beyond the attempt stop")]
    SelectedResumeBeyondAttemptStop,
    /// Replay passed or disagreed with a later own checkpoint boundary.
    #[error("selected continuation checkpoint replay did not match its boundary")]
    SelectedResumeBoundaryMismatch,
}

impl From<CrucibleArtifactError> for QemuFreshModeledDriverError {
    fn from(error: CrucibleArtifactError) -> Self {
        Self::Artifact(Box::new(error))
    }
}

impl From<CampaignCodecError> for QemuFreshModeledDriverError {
    fn from(error: CampaignCodecError) -> Self {
        Self::Campaign(error)
    }
}

impl From<OfflineAssertionCheckError> for QemuFreshModeledDriverError {
    fn from(error: OfflineAssertionCheckError) -> Self {
        Self::Assertions(Box::new(error))
    }
}

impl From<PreparedSemanticResultCodecError> for QemuFreshModeledDriverError {
    fn from(error: PreparedSemanticResultCodecError) -> Self {
        Self::PreparedResult(Box::new(error))
    }
}

/// Concrete bounded modeled driver for one fresh campaign QEMU lifecycle.
#[derive(Clone, Copy, Debug, Default)]
pub struct QemuFreshModeledDriver;

/// Modeled driver allowed to project private finding-replay evidence.
///
/// This capability is deliberately separate from [`QemuFreshAttemptDriver`]:
/// a driver must reproduce every property source it applies during admitted
/// execution before its runner may authenticate a minimized candidate.
pub(crate) trait QemuFindingReplayDriver:
    QemuFreshAttemptDriver<Pending = QemuFreshPendingObservation, Error = QemuFreshModeledDriverError>
{
    /// Projects one exact candidate after final lifecycle drain.
    ///
    /// # Errors
    ///
    /// Returns an error when the complete candidate boundary cannot be
    /// evaluated with the driver's admitted property sources.
    fn build_finding_candidate_boundary_evidence(
        &self,
        pending: QemuFreshPendingObservation,
        candidate: &ConfigurationArtifact,
        final_events: Vec<SchedulerEventLogEntry>,
    ) -> Result<QemuFindingCandidateBoundaryEvidence, QemuFreshModeledDriverError>;
}

/// Fresh modeled driver with one immutable supplemental property oracle.
pub(crate) struct QemuFreshSupplementalModeledDriver {
    pub(super) oracle: Option<Arc<dyn GuardedCampaignFindingOracle>>,
    pub(super) source: Option<ContentId>,
}

impl QemuFreshSupplementalModeledDriver {
    /// Binds a supplemental property oracle to its exact retained trace leaf.
    #[must_use]
    pub(crate) fn new(oracle: Option<Arc<dyn GuardedCampaignFindingOracle>>) -> Self {
        let source = oracle.as_ref().map(|oracle| oracle.source().content_id());
        Self { oracle, source }
    }
}

/// Bounded modeled state retained until runner-owned final drain completes.
#[derive(Debug)]
pub struct QemuFreshPendingObservation {
    pub(super) input: CrucibleAttemptExecution,
    pub(super) configuration: crucible_engine::Configuration,
    pub(super) stop: ModeledStop,
    pub(super) event_log: Vec<SchedulerEventLogEntry>,
    pub(super) event_log_bytes: usize,
    pub(super) discoveries: BTreeMap<ChoiceOpportunityId, ChoiceDiscovery>,
    pub(super) preselection: Option<crucible_engine::LiveNetworkPreselection>,
    pub(super) terminal_quiescence: Option<SchedulerQuiescence>,
    pub(super) terminal_at: VirtualTime,
    pub(super) completed_quanta: u64,
    pub(super) attempt_event_count: usize,
}

impl QemuFreshPendingObservation {
    pub(super) fn terminal_checkpoint_choices(
        &self,
    ) -> Option<(QemuCheckpointChoiceProvenance, u64)> {
        Some((
            QemuCheckpointChoiceProvenance::new(
                self.configuration.clone(),
                self.discoveries.clone(),
            ),
            u64::try_from(self.event_log.len()).ok()?,
        ))
    }

    pub(super) fn promotable_decision_point(&self) -> Option<&crucible_engine::Configuration> {
        let reached_choice = matches!(
            &self.stop,
            ModeledStop::Reached(stop) | ModeledStop::BoundedPrimaryReached { stop, .. }
                if stop.accepts_next_choice()
        );
        (reached_choice && !self.discoveries.is_empty() && self.preselection.is_none())
            .then_some(&self.configuration)
    }

    pub(super) fn has_terminal_assertion_failure(
        &self,
    ) -> Result<bool, QemuFreshModeledDriverError> {
        if matches!(&self.stop, ModeledStop::ObservationReached { .. }) {
            return Ok(false);
        }
        let report = check_pending_assertions(self)?;
        Ok(!report.verdict().failures().is_empty())
    }

    pub(super) fn into_checkpoint_choices(self) -> QemuCheckpointChoiceProvenance {
        QemuCheckpointChoiceProvenance::new(self.configuration, self.discoveries)
    }
}

/// Private evidence evaluated at one exact finding-candidate boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QemuFindingCandidateBoundaryEvidence {
    pub(super) replay: CrucibleFindingReplayEvidence,
    pub(super) measurement_replay_evidence: Vec<CrucibleMeasurementReplayEvidence>,
    pub(super) final_events: Vec<SchedulerEventLogEntry>,
    pub(super) triage: QemuFindingCandidateTriageInputs,
    pub(super) policy_timeout: Option<(StopCondition, PolicyTimeoutKind, BoundedStopProof)>,
    pub(super) paired_reproduced_coverage: Option<CoverageProjection>,
}

/// Replay-owned failure inputs awaiting an exact reproduction binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QemuFindingCandidateTriageInputs {
    pub(super) failures: Vec<FailureClusterReportFailure>,
    pub(super) causal_entries: Vec<SchedulerEventLogEntry>,
    pub(super) coverage_fingerprint: ContentHash,
    pub(super) recorded_event_frames: Vec<Vec<u8>>,
    pub(super) paired_divergence_logs:
        Option<(Vec<SchedulerEventLogEntry>, Vec<SchedulerEventLogEntry>)>,
}

/// Owned components retained from one candidate replay's triage projection.
pub(crate) type QemuFindingCandidateTriageParts = (
    Vec<FailureClusterReportFailure>,
    Vec<SchedulerEventLogEntry>,
    ContentHash,
    Vec<Vec<u8>>,
    Option<(Vec<SchedulerEventLogEntry>, Vec<SchedulerEventLogEntry>)>,
);

impl QemuFindingCandidateTriageInputs {
    /// Consumes the raw inputs retained from one private QEMU execution.
    pub(crate) fn into_parts(self) -> QemuFindingCandidateTriageParts {
        (
            self.failures,
            self.causal_entries,
            self.coverage_fingerprint,
            self.recorded_event_frames,
            self.paired_divergence_logs,
        )
    }

    /// Builds divergence inputs from two independently retained causal logs.
    ///
    /// Returns `None` when the logs have the same causal projection or contain
    /// no side-specific first-difference coordinate.
    pub(crate) fn from_replay_determinism_mismatch(
        expected: &Self,
        reproduced: &Self,
    ) -> Option<(Self, bool)> {
        let comparison =
            compare_event_log_determinism(&expected.causal_entries, &reproduced.causal_entries);
        let mismatch = comparison.mismatch()?;
        let point = mismatch.first_location()?;
        let selected = if mismatch.expected_location.is_some() {
            expected
        } else {
            reproduced
        };
        let divergence = FailureClusterReportDivergence::from_bisected_first_diff(
            point,
            divergence_entry_summary(mismatch.expected_entry.as_ref()),
            divergence_entry_summary(mismatch.reproduced_entry.as_ref()),
        );

        Some((
            Self {
                failures: vec![FailureClusterReportFailure::divergence(divergence)],
                causal_entries: selected.causal_entries.clone(),
                coverage_fingerprint: selected.coverage_fingerprint,
                recorded_event_frames: selected.recorded_event_frames.clone(),
                paired_divergence_logs: Some((
                    expected.causal_entries.clone(),
                    reproduced.causal_entries.clone(),
                )),
            },
            std::ptr::eq(selected, expected),
        ))
    }

    #[cfg(test)]
    pub(crate) fn replay_for_test(
        causal_entries: Vec<SchedulerEventLogEntry>,
        coverage_fingerprint: ContentHash,
        recorded_event_frames: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            failures: Vec::new(),
            causal_entries,
            coverage_fingerprint,
            recorded_event_frames,
            paired_divergence_logs: None,
        }
    }
}

fn divergence_entry_summary(entry: Option<&SchedulerEventLogEntry>) -> String {
    entry.map_or_else(
        || String::from("entry=absent"),
        |entry| {
            format!(
                "entry.content_hash={};entry.sequence={};entry.kind={}",
                entry.content_hash().to_hex(),
                entry.sequence(),
                entry.event_payload().kind(),
            )
        },
    )
}

impl QemuFindingCandidateBoundaryEvidence {
    pub(crate) const fn replay(&self) -> &CrucibleFindingReplayEvidence {
        &self.replay
    }

    pub(crate) fn triage_failures(&self) -> &[FailureClusterReportFailure] {
        &self.triage.failures
    }

    pub(crate) fn causal_entries(&self) -> &[SchedulerEventLogEntry] {
        &self.triage.causal_entries
    }

    #[cfg(test)]
    pub(crate) fn for_replay_capture_test(
        replay: CrucibleFindingReplayEvidence,
        failures: Vec<FailureClusterReportFailure>,
        causal_entries: Vec<SchedulerEventLogEntry>,
        policy_timeout: Option<(StopCondition, PolicyTimeoutKind, BoundedStopProof)>,
    ) -> Self {
        Self {
            replay,
            measurement_replay_evidence: Vec::new(),
            final_events: Vec::new(),
            triage: QemuFindingCandidateTriageInputs {
                failures,
                causal_entries,
                coverage_fingerprint: ContentHash::default(),
                recorded_event_frames: Vec::new(),
                paired_divergence_logs: None,
            },
            policy_timeout,
            paired_reproduced_coverage: None,
        }
    }

    pub(crate) fn timeout_record(&self) -> Option<&FailureTimeoutRecord> {
        self.triage
            .failures
            .iter()
            .find_map(|failure| match failure {
                FailureClusterReportFailure::Timeout(record) => Some(record),
                FailureClusterReportFailure::Property(_)
                | FailureClusterReportFailure::Divergence(_)
                | FailureClusterReportFailure::GuestCrash(_) => None,
            })
    }

    pub(crate) fn policy_timeout(
        &self,
    ) -> Option<&(StopCondition, PolicyTimeoutKind, BoundedStopProof)> {
        self.policy_timeout.as_ref()
    }

    pub(crate) fn paired_divergence_logs(
        &self,
    ) -> Option<(&[SchedulerEventLogEntry], &[SchedulerEventLogEntry])> {
        self.triage
            .paired_divergence_logs
            .as_ref()
            .map(|(expected, reproduced)| (expected.as_slice(), reproduced.as_slice()))
    }

    /// Returns whether this replay observed a property failure or timeout.
    pub(crate) fn has_higher_priority_failure_source(&self) -> bool {
        self.triage.failures.iter().any(|failure| {
            matches!(
                failure,
                FailureClusterReportFailure::Property(_) | FailureClusterReportFailure::Timeout(_)
            )
        })
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        CrucibleFindingReplayEvidence,
        Vec<CrucibleMeasurementReplayEvidence>,
        Vec<SchedulerEventLogEntry>,
        QemuFindingCandidateTriageInputs,
    ) {
        (
            self.replay,
            self.measurement_replay_evidence,
            self.final_events,
            self.triage,
        )
    }

    /// Returns the second replay's coverage after a paired comparison.
    pub(crate) const fn paired_reproduced_coverage(&self) -> Option<&CoverageProjection> {
        self.paired_reproduced_coverage.as_ref()
    }

    /// Replaces ordinary failure inputs when the same candidate replay diverged.
    pub(crate) fn compare_against_expected_replay(mut self, expected: &Self) -> Self {
        if !self.triage.failures.is_empty() {
            return self;
        }
        let reproduced_coverage = self.replay.coverage().clone();
        if let Some((divergence, selected_expected)) =
            QemuFindingCandidateTriageInputs::from_replay_determinism_mismatch(
                &expected.triage,
                &self.triage,
            )
        {
            if selected_expected {
                self.replay = expected.replay.clone();
                self.measurement_replay_evidence = expected.measurement_replay_evidence.clone();
                self.final_events = expected.final_events.clone();
            }
            self.triage = divergence;
            self.paired_reproduced_coverage = Some(reproduced_coverage);
        }
        self
    }
}

impl QemuFreshPendingObservation {
    /// Converts one nonterminal origin stop into the next replay start.
    pub(crate) fn into_origin_materialization(
        self,
        completed_quanta: u64,
    ) -> Result<(Configuration, QemuFreshStartMaterialization), QemuFreshModeledDriverError> {
        if !matches!(
            self.stop,
            ModeledStop::Reached(_)
                | ModeledStop::BoundedPrimaryReached { .. }
                | ModeledStop::ObservationReached { .. }
        ) {
            return Err(QemuFreshModeledDriverError::SelectedOriginBoundaryMismatch);
        }
        let materialization = QemuFreshStartMaterialization::from_origin_parts(
            self.event_log,
            self.event_log_bytes,
            completed_quanta,
            self.terminal_at,
            self.terminal_quiescence,
        );
        Ok((self.configuration, materialization))
    }

    /// Converts an authenticated private checkpoint target into replay state.
    pub(crate) fn into_checkpoint_replay_materialization(
        self,
        completed_quanta: u64,
    ) -> Result<QemuFreshStartMaterialization, QemuFreshModeledDriverError> {
        if !matches!(self.stop, ModeledStop::ReplayBoundary) {
            return Err(QemuFreshModeledDriverError::SelectedResumeBoundaryMismatch);
        }
        Ok(QemuFreshStartMaterialization::from_origin_parts(
            self.event_log,
            self.event_log_bytes,
            completed_quanta,
            self.terminal_at,
            self.terminal_quiescence,
        )
        .with_attempt_event_count(self.attempt_event_count))
    }
}

/// Compact proof of the modeled boundary and causal log reached by replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QemuSavepointReplayProof {
    pub(super) configuration: ContentHash,
    pub(super) completed_quanta: u64,
    pub(super) frontier: VirtualTime,
    pub(super) event_count: u64,
    event_digest: [u8; 32],
    causal_digest: ContentHash,
    causal_bytes: usize,
    causal_events: usize,
    event_log_offset: Option<EventLogOffset>,
    attempt_event_count: Option<u64>,
}

/// Authenticated event prefix reconstructed at an ordinary attempt's start.
///
/// The proof is sealed before lifecycle shutdown, so it covers inherited
/// genesis-to-start evidence and excludes later same-attempt and final-drain
/// events. Exact resume uses that boundary to derive attempt-local progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QemuAttemptStartReplayProof {
    configuration: ContentHash,
    event_count: u64,
    event_digest: [u8; 32],
}

impl QemuAttemptStartReplayProof {
    pub(crate) fn from_reached_boundary(
        configuration: &Configuration,
        entries: &[SchedulerEventLogEntry],
    ) -> Result<Self, QemuFreshModeledDriverError> {
        let event_count = u64::try_from(entries.len())
            .map_err(|_| QemuFreshModeledDriverError::SavepointReplayProof)?;
        Ok(Self {
            configuration: configuration.id(),
            event_count,
            event_digest: savepoint_event_prefix_digest(entries),
        })
    }

    pub(crate) fn attempt_event_count(
        self,
        start: &Configuration,
        entries: &[SchedulerEventLogEntry],
    ) -> Option<usize> {
        let event_count = usize::try_from(self.event_count).ok()?;
        let prefix = entries.get(..event_count)?;
        (self.configuration == start.id()
            && self.event_digest == savepoint_event_prefix_digest(prefix))
        .then_some(entries.len() - event_count)
    }
}

impl QemuSavepointReplayProof {
    /// Binds a reached configuration to its scheduler coordinate, complete
    /// event prefix, and canonical causal subsequence.
    ///
    /// # Errors
    ///
    /// Returns [`QemuFreshModeledDriverError::SavepointReplayProof`] when the
    /// event count cannot be represented by the portable proof.
    pub fn from_reached_boundary(
        configuration: &Configuration,
        completed_quanta: u64,
        frontier: VirtualTime,
        entries: &[SchedulerEventLogEntry],
    ) -> Result<Self, QemuFreshModeledDriverError> {
        let event_count = u64::try_from(entries.len())
            .map_err(|_| QemuFreshModeledDriverError::SavepointReplayProof)?;
        let causal = crucible_engine::event_log_causal_projection(entries);
        Ok(Self {
            configuration: configuration.id(),
            completed_quanta,
            frontier,
            event_count,
            event_digest: savepoint_event_prefix_digest(entries),
            causal_digest: causal.content_hash(),
            causal_bytes: causal.canonical_bytes().len(),
            causal_events: causal.len(),
            event_log_offset: None,
            attempt_event_count: None,
        })
    }

    /// Seals the private replay boundary before teardown changes its log.
    ///
    /// # Errors
    ///
    /// Returns a mismatch unless modeled driving stopped at the requested
    /// checkpoint boundary.
    pub(crate) fn from_checkpoint_replay_boundary(
        pending: QemuFreshPendingObservation,
        event_log_offset: EventLogOffset,
    ) -> Result<Self, QemuFreshModeledDriverError> {
        if !matches!(pending.stop, ModeledStop::ReplayBoundary) {
            return Err(QemuFreshModeledDriverError::SelectedResumeBoundaryMismatch);
        }
        Self::from_reached_boundary(
            &pending.configuration,
            pending.completed_quanta,
            pending.terminal_at,
            &pending.event_log,
        )?
        .with_event_log_offset(event_log_offset)
    }

    /// Binds the independently produced segment-chain offset to this proof.
    ///
    /// # Errors
    ///
    /// Returns a proof error when the offset's event count differs from the
    /// independently retained entries.
    pub(crate) fn with_event_log_offset(
        mut self,
        event_log_offset: EventLogOffset,
    ) -> Result<Self, QemuFreshModeledDriverError> {
        if event_log_offset.events != self.event_count {
            return Err(QemuFreshModeledDriverError::SavepointReplayProof);
        }
        self.event_log_offset = Some(event_log_offset);
        Ok(self)
    }

    pub(crate) fn with_attempt_event_count(
        mut self,
        event_count: usize,
    ) -> Result<Self, QemuFreshModeledDriverError> {
        let event_count = u64::try_from(event_count)
            .map_err(|_| QemuFreshModeledDriverError::SavepointReplayProof)?;
        if event_count > self.event_count {
            return Err(QemuFreshModeledDriverError::SavepointReplayProof);
        }
        self.attempt_event_count = Some(event_count);
        Ok(self)
    }

    pub(crate) const fn attempt_event_count(self) -> Option<u64> {
        self.attempt_event_count
    }

    pub(crate) fn same_boundary(self, other: Self) -> bool {
        self.configuration == other.configuration
            && self.completed_quanta == other.completed_quanta
            && self.frontier == other.frontier
            && self.event_count == other.event_count
            && self.event_digest == other.event_digest
            && self.causal_digest == other.causal_digest
            && self.causal_bytes == other.causal_bytes
            && self.causal_events == other.causal_events
            && self.event_log_offset == other.event_log_offset
    }

    /// Returns whether one restored checkpoint has this exact modeled boundary.
    #[must_use]
    pub fn matches_checkpoint(
        self,
        configuration: &Configuration,
        scheduler: &crucible_engine::SingleSchedulerCheckpoint,
    ) -> bool {
        // The live replay offset authenticates the ordered segment chain,
        // encoded byte count, and event count. Flat retained entries alone
        // cannot reconstruct segment boundaries or their prefix hash.
        scheduler.event_log_offset().events == self.event_count
            && self
                .event_log_offset
                .is_none_or(|offset| offset == scheduler.event_log_offset())
            && self.matches_boundary(
                configuration,
                scheduler.quanta(),
                scheduler.frontier(),
                scheduler.retained_event_log_base_events(),
                scheduler.retained_event_log_entries(),
            )
    }

    /// Returns the cumulative scheduler work required to reconstruct the boundary.
    #[must_use]
    pub const fn completed_quanta(self) -> u64 {
        self.completed_quanta
    }

    pub(crate) fn matches_boundary(
        self,
        configuration: &Configuration,
        completed_quanta: u64,
        frontier: VirtualTime,
        event_base: u64,
        entries: &[SchedulerEventLogEntry],
    ) -> bool {
        let Ok(event_count) = u64::try_from(entries.len()) else {
            return false;
        };
        let causal = crucible_engine::event_log_causal_projection(entries);
        self.configuration == configuration.id()
            && self.completed_quanta == completed_quanta
            && self.frontier == frontier
            && event_base == 0
            && self.event_count == event_count
            && self.event_digest == savepoint_event_prefix_digest(entries)
            && self.causal_digest == causal.content_hash()
            && self.causal_bytes == causal.canonical_bytes().len()
            && self.causal_events == causal.len()
    }
}

/// Modeled driver that records the reached boundary while producing no durable result.
pub(crate) struct QemuSavepointReplayProbe {
    pub(super) proof: Arc<Mutex<Option<QemuSavepointReplayProof>>>,
}

/// Read side of one independent savepoint replay probe.
pub(crate) struct QemuSavepointReplayReceipt {
    pub(super) proof: Arc<Mutex<Option<QemuSavepointReplayProof>>>,
}

impl QemuSavepointReplayProbe {
    /// Creates one single-use replay driver and its disjoint proof receipt.
    pub(crate) fn new() -> (Self, QemuSavepointReplayReceipt) {
        let proof = Arc::new(Mutex::new(None));
        (
            Self {
                proof: Arc::clone(&proof),
            },
            QemuSavepointReplayReceipt { proof },
        )
    }
}

impl QemuSavepointReplayReceipt {
    /// Consumes the exact boundary proof recorded before lifecycle shutdown.
    pub(crate) fn take(self) -> Result<QemuSavepointReplayProof, QemuFreshModeledDriverError> {
        self.proof
            .lock()
            .map_err(|_| QemuFreshModeledDriverError::SavepointReplayProof)?
            .take()
            .ok_or(QemuFreshModeledDriverError::SavepointReplayProof)
    }
}

#[derive(Debug)]
pub(super) enum ModeledStop {
    Reached(StopCondition),
    BoundedPrimaryReached {
        stop: StopCondition,
        proof: BoundedStopProof,
    },
    BoundedPrimaryTimeout {
        stop: StopCondition,
        proof: BoundedStopProof,
    },
    PolicyTimeout {
        stop: StopCondition,
        kind: PolicyTimeoutKind,
        proof: BoundedStopProof,
    },
    ObservationReached {
        proof: Box<ObservationStopProof>,
        evidence: CrucibleObservationBoundaryEvidence,
    },
    ModeledTimeout(String),
    GuestCrash(String),
    ReplayBoundary,
    TerminalPassed,
    TerminalFailed(Vec<String>),
}

impl ModeledStop {
    pub(super) const fn is_terminal(&self) -> bool {
        matches!(self, Self::TerminalPassed | Self::TerminalFailed(_))
    }
}

/// Authenticated private target used only to verify a later own checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QemuSelectedResumeBoundary {
    configuration: Configuration,
    proof: QemuSavepointReplayProof,
}

impl QemuSelectedResumeBoundary {
    /// Binds the complete decoded configuration to its scheduler/evidence proof.
    #[must_use]
    pub const fn new(configuration: Configuration, proof: QemuSavepointReplayProof) -> Self {
        Self {
            configuration,
            proof,
        }
    }

    /// Returns the authenticated full configuration at the checkpoint boundary.
    #[must_use]
    pub const fn configuration(&self) -> &Configuration {
        &self.configuration
    }

    /// Returns the compact scheduler and event-prefix proof for the boundary.
    #[must_use]
    pub const fn proof(&self) -> QemuSavepointReplayProof {
        self.proof
    }

    pub(super) fn matches(
        &self,
        configuration: &Configuration,
        completed_quanta: u64,
        frontier: VirtualTime,
        entries: &[SchedulerEventLogEntry],
    ) -> bool {
        self.configuration == *configuration
            && self
                .proof
                .matches_boundary(configuration, completed_quanta, frontier, 0, entries)
    }

    pub(super) fn was_passed(&self, completed_quanta: u64, frontier: VirtualTime) -> bool {
        completed_quanta > self.proof.completed_quanta || frontier > self.proof.frontier
    }

    pub(super) fn matches_pre_choice_quantum(
        &self,
        configuration: &Configuration,
        completed_quanta: u64,
        frontier: VirtualTime,
        prior_entries: &[SchedulerEventLogEntry],
        quantum_entries: &[SchedulerEventLogEntry],
    ) -> bool {
        let Some(event_count) = prior_entries.len().checked_add(quantum_entries.len()) else {
            return false;
        };
        let Ok(portable_event_count) = u64::try_from(event_count) else {
            return false;
        };
        self.configuration == *configuration
            && self.proof.configuration == configuration.id()
            && self.proof.completed_quanta == completed_quanta
            && self.proof.frontier == frontier
            && self.proof.event_count == portable_event_count
            && self.proof.event_digest
                == savepoint_event_prefix_digest_iter(
                    event_count,
                    prior_entries.iter().chain(quantum_entries),
                )
    }
}

impl QemuFreshModeledDriver {
    /// Creates the stateless fresh-attempt driver.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}
