//! Fresh start materialization state, replay errors, and genesis checkpoint capture.

use super::*;

/// Bounded history reconstructed before one fresh attempt begins.
#[derive(Debug)]
pub struct QemuFreshStartMaterialization {
    pub(super) restored_configuration: Option<Configuration>,
    pub(super) event_log: Vec<SchedulerEventLogEntry>,
    pub(super) event_log_bytes: usize,
    pub(super) completed_quanta: u64,
    pub(super) frontier: crucible_engine::VirtualTime,
    pub(super) terminal_quiescence: Option<SchedulerQuiescence>,
    pub(super) terminal_verdict: Option<QuantumTerminalVerdict>,
    pub(super) attempt_event_count: usize,
    pub(super) replayed_discoveries: BTreeMap<ChoiceOpportunityId, ChoiceDiscovery>,
    pub(super) replayed_discovery_bytes: usize,
    pub(super) retain_replayed_discoveries: bool,
}

impl QemuFreshStartMaterialization {
    #[cfg(test)]
    pub(crate) fn genesis() -> Self {
        Self::at_quanta(0)
    }

    pub(crate) fn at_quanta(completed_quanta: u64) -> Self {
        Self {
            restored_configuration: None,
            event_log: Vec::new(),
            event_log_bytes: 0,
            completed_quanta,
            frontier: crucible_engine::VirtualTime::default(),
            terminal_quiescence: None,
            terminal_verdict: None,
            attempt_event_count: 0,
            replayed_discoveries: BTreeMap::new(),
            replayed_discovery_bytes: 0,
            retain_replayed_discoveries: false,
        }
    }

    pub(crate) const fn attempt_event_count(&self) -> usize {
        self.attempt_event_count
    }

    pub(crate) const fn with_attempt_event_count(mut self, event_count: usize) -> Self {
        self.attempt_event_count = event_count;
        self
    }

    pub(super) fn retain_replayed_discovery(
        &mut self,
        discovery: ChoiceDiscovery,
    ) -> Result<(), GuestSelectableError> {
        if !self.retain_replayed_discoveries {
            return Ok(());
        }
        let opportunity = discovery.opportunity().id()?;
        if let Some(existing) = self.replayed_discoveries.get(&opportunity) {
            if existing.opportunity() == discovery.opportunity() {
                return Ok(());
            }
            return Err(GuestSelectableError::Campaign(
                crucible_campaign::CampaignCodecError::InvalidValue {
                    reason: "replayed guest selectable changed an existing opportunity",
                },
            ));
        }
        if self.replayed_discoveries.len() == MAX_OBSERVATION_CHOICE_DISCOVERIES {
            return Err(GuestSelectableError::Campaign(
                crucible_campaign::CampaignCodecError::LimitExceeded {
                    limit: "finding-replay-choice-discovery-count",
                },
            ));
        }
        let bytes = discovery
            .declaration()
            .canonical_bytes()
            .len()
            .checked_add(discovery.domain().canonical_bytes().len())
            .and_then(|bytes| bytes.checked_add(discovery.opportunity().canonical_bytes().len()))
            .and_then(|bytes| self.replayed_discovery_bytes.checked_add(bytes))
            .filter(|bytes| *bytes <= MAX_OBSERVATION_CHOICE_DISCOVERY_BYTES)
            .ok_or(GuestSelectableError::Campaign(
                crucible_campaign::CampaignCodecError::LimitExceeded {
                    limit: "finding-replay-choice-discovery-bytes",
                },
            ))?;
        self.replayed_discovery_bytes = bytes;
        self.replayed_discoveries.insert(opportunity, discovery);
        Ok(())
    }

    /// Consumes the materialization into cumulative replay evidence and state.
    ///
    /// The byte count is the checked aggregate canonical material length of
    /// `event_log`. `frontier`, `terminal_quiescence`, and `terminal_verdict`
    /// describe the exact admitted start after replay, not a later attempt
    /// quantum.
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        Vec<SchedulerEventLogEntry>,
        usize,
        u64,
        crucible_engine::VirtualTime,
        Option<SchedulerQuiescence>,
        Option<QuantumTerminalVerdict>,
    ) {
        (
            self.event_log,
            self.event_log_bytes,
            self.completed_quanta,
            self.frontier,
            self.terminal_quiescence,
            self.terminal_verdict,
        )
    }

    /// Moves bounded prefix discoveries into the modeled attempt driver.
    pub(crate) fn take_replayed_discoveries(
        &mut self,
    ) -> BTreeMap<ChoiceOpportunityId, ChoiceDiscovery> {
        std::mem::take(&mut self.replayed_discoveries)
    }

    pub(crate) fn from_resume_parts(
        restored_configuration: Configuration,
        event_log: Vec<SchedulerEventLogEntry>,
        event_log_bytes: usize,
        completed_quanta: u64,
        frontier: crucible_engine::VirtualTime,
        terminal_quiescence: SchedulerQuiescence,
        terminal_verdict: Option<QuantumTerminalVerdict>,
    ) -> Self {
        Self {
            restored_configuration: Some(restored_configuration),
            event_log,
            event_log_bytes,
            completed_quanta,
            frontier,
            terminal_quiescence: Some(terminal_quiescence),
            terminal_verdict,
            attempt_event_count: 0,
            replayed_discoveries: BTreeMap::new(),
            replayed_discovery_bytes: 0,
            retain_replayed_discoveries: false,
        }
    }

    /// Carries one verified origin stop into the next continuation segment.
    pub(crate) fn from_origin_parts(
        event_log: Vec<SchedulerEventLogEntry>,
        event_log_bytes: usize,
        completed_quanta: u64,
        frontier: crucible_engine::VirtualTime,
        terminal_quiescence: Option<SchedulerQuiescence>,
    ) -> Self {
        Self {
            restored_configuration: None,
            event_log,
            event_log_bytes,
            completed_quanta,
            frontier,
            terminal_quiescence,
            terminal_verdict: None,
            attempt_event_count: 0,
            replayed_discoveries: BTreeMap::new(),
            replayed_discovery_bytes: 0,
            retain_replayed_discoveries: false,
        }
    }

    pub(super) fn selected_origin_proof(
        &self,
        configuration: &Configuration,
    ) -> Result<QemuSavepointReplayProof, crate::QemuFreshModeledDriverError> {
        QemuSavepointReplayProof::from_reached_boundary(
            configuration,
            self.completed_quanta,
            self.frontier,
            &self.event_log,
        )
        .and_then(|proof| proof.with_attempt_event_count(self.attempt_event_count))
    }

    pub(super) fn attempt_start_proof(
        &self,
        configuration: &Configuration,
    ) -> Result<QemuAttemptStartReplayProof, crate::QemuFreshModeledDriverError> {
        QemuAttemptStartReplayProof::from_reached_boundary(configuration, &self.event_log)
    }

    /// Returns the scheduler configuration after restoration and authenticated start replay.
    #[must_use]
    pub(crate) const fn restored_configuration(&self) -> Option<&Configuration> {
        self.restored_configuration.as_ref()
    }

    #[cfg(test)]
    pub(crate) fn from_test_parts(
        event_log: Vec<SchedulerEventLogEntry>,
        frontier: crucible_engine::VirtualTime,
        terminal_quiescence: Option<SchedulerQuiescence>,
        terminal_verdict: Option<QuantumTerminalVerdict>,
    ) -> Self {
        let event_log_bytes = event_log
            .iter()
            .map(SchedulerEventLogEntry::canonical_material_len)
            .sum();
        Self {
            restored_configuration: None,
            event_log,
            event_log_bytes,
            completed_quanta: 0,
            frontier,
            terminal_quiescence,
            terminal_verdict,
            attempt_event_count: 0,
            replayed_discoveries: BTreeMap::new(),
            replayed_discovery_bytes: 0,
            retain_replayed_discoveries: false,
        }
    }
}

/// Failure while reconstructing one exact fresh-QEMU start configuration.
#[derive(Debug, Error)]
pub enum QemuFreshStartReplayError {
    /// The attempt was canceled before its start configuration was reached.
    #[error("fresh start replay was canceled")]
    Canceled,
    /// The lifecycle scheduler rejected one replay quantum.
    #[error("fresh start replay scheduler failed: {0}")]
    Scheduler(#[source] SchedulerError),
    /// A paused guest selectable did not match the exact replay decision.
    #[error("fresh start replay guest selectable failed: {0}")]
    GuestSelectable(#[source] GuestSelectableError),
    /// Replay produced a schedule outside the exact requested prefix.
    #[error("fresh start replay diverged from the requested schedule")]
    Diverged,
    /// Replay names the first decision or progress condition that differed.
    #[error(
        "fresh start replay diverged at decision {index} ({reason}): expected {expected}; observed {observed}"
    )]
    DivergedAt {
        /// Stable classification of the failed replay condition.
        reason: &'static str,
        /// Zero-based decision position where replay stopped matching.
        index: usize,
        /// Bounded description of the requested decision or progress.
        expected: String,
        /// Bounded description of the live decision or progress.
        observed: String,
    },
    /// The scenario stopped before reaching the requested configuration.
    #[error("fresh start replay reached a terminal verdict before the requested configuration")]
    Terminated,
    /// One selected origin attempt failed modeled replay validation.
    #[error("selected continuation origin replay failed")]
    Origin(#[source] Box<crate::QemuFreshModeledDriverError>),
    /// The independently replayed attempt-start evidence could not be represented.
    #[error("ordinary attempt-start replay proof construction failed")]
    AttemptStartProof(#[source] Box<crate::QemuFreshModeledDriverError>),
    /// Origin verification was requested for an ordinary discovery or branch start.
    #[error("selected continuation origin verification received no origin chain")]
    OriginMissing,
    /// Attempt-start verification was requested for a selected continuation.
    #[error("ordinary attempt-start verification received a selected continuation")]
    OrdinaryStartMissing,
    /// Origin replay attempted an operational checkpoint before the continuation boundary.
    #[error("selected continuation origin replay requested an operational checkpoint")]
    OriginUnexpectedCheckpoint,
    /// Origin replay stopped at a configuration different from the claimed boundary.
    #[error("selected continuation origin replay reached a different configuration")]
    OriginReachedMismatch,
    /// Replay exhausted the attempt's admitted execution-quanta ceiling.
    #[error("fresh start replay exhausted the admitted execution-quanta ceiling")]
    QuantumLimit,
    /// Physical replay work exhausted the execution-wide quantum reservation.
    #[error("fresh start replay resource refusal: {0}")]
    ResourceRefusal(#[source] crate::executor_worker::ExecutionQuantumBudgetError),
    /// The scheduler's authoritative absolute quantum coordinate moved backward.
    #[error("fresh start replay scheduler quantum coordinate regressed from {before} to {after}")]
    QuantumCounterRegressed {
        /// Coordinate before the replay operation.
        before: u64,
        /// Coordinate after the replay operation.
        after: u64,
    },
    /// The retained materialization and live scheduler name different quantum coordinates.
    #[error(
        "fresh start materialization quantum coordinate {materialized} differs from live scheduler coordinate {authoritative}"
    )]
    QuantumCoordinateMismatch {
        /// Coordinate carried by the retained start materialization.
        materialized: u64,
        /// Coordinate reported by the live scheduler lifecycle.
        authoritative: u64,
    },
    /// Replayed event history exceeded the observation projection bound.
    #[error("fresh start replay exceeded `{limit}`")]
    LimitExceeded {
        /// Stable name of the exceeded limit.
        limit: &'static str,
    },
}

/// Classifies the first differing replay decision.
///
/// Two draws from one stream that name different addresses took different
/// draws, even when their values agree, so they get their own reason.
pub(super) fn replay_decision_divergence_reason(
    expected: Option<&Decision>,
    observed: Option<&Decision>,
) -> &'static str {
    match (expected, observed) {
        (Some(Decision::RngDraw(expected)), Some(Decision::RngDraw(observed)))
            if expected.stream == observed.stream && expected.address != observed.address =>
        {
            "rng draw address"
        }
        _ => "decision prefix",
    }
}

pub(super) fn replay_decision_detail(decision: Option<&Decision>) -> String {
    const MAX_CHARS: usize = 512;

    let detail = match decision {
        Some(decision) => format!("{decision:?}"),
        None => String::from("<none>"),
    };
    let mut chars = detail.chars();
    let bounded: String = chars.by_ref().take(MAX_CHARS).collect();
    if chars.next().is_some() {
        format!("{bounded}…")
    } else {
        bounded
    }
}

#[derive(Clone, Copy)]
pub(super) struct GuestSelectableReplayContext<'a> {
    pub(super) phase: GuestSelectableReplayPhase,
    pub(super) attempt_role: GuestSelectableReplayAttemptRole,
    pub(super) attempt: &'a crucible_campaign::Attempt,
    pub(super) start: &'a CrucibleResolvedAttemptStart,
    pub(super) scenario: crucible_campaign::ScenarioDefId,
    pub(super) source: &'a ScenarioDefForm,
    pub(super) target: &'a Configuration,
}

/// Failure before a fresh genesis checkpoint candidate reached teardown.
#[derive(Debug, Error)]
pub enum QemuFreshGenesisCheckpointCaptureFailure {
    /// The freshly launched lifecycle was not at an exact checkpoint boundary.
    #[error("fresh genesis lifecycle is not checkpoint ready")]
    NotCheckpointReady,
    /// Exact checkpoint capture failed at the authenticated genesis boundary.
    #[error("capture fresh genesis checkpoint: {0}")]
    Capture(#[source] SchedulerError),
    /// Immutable replay launch profiles could not be copied from the lifecycle.
    #[error("capture fresh genesis replay launch profiles: {0}")]
    LaunchProfiles(#[source] SchedulerError),
    /// The capture named a scenario or configuration other than exact genesis.
    #[error("fresh genesis checkpoint capture returned a foreign semantic basis")]
    BasisMismatch,
}

/// Exact native capture and immutable launch basis produced at fresh genesis.
#[derive(Debug)]
pub struct QemuFreshGenesisCheckpointCandidate {
    capture: CapturedAttemptCheckpoint,
    launch_profiles: Vec<ProductionVmNodeReplayLaunchProfile>,
}

impl QemuFreshGenesisCheckpointCandidate {
    /// Returns the exact captured scenario identity.
    #[must_use]
    pub fn scenario(&self) -> ContentHash {
        self.capture.scenario()
    }

    /// Returns the exact captured genesis configuration identity.
    #[must_use]
    pub fn configuration(&self) -> ContentHash {
        self.capture.configuration()
    }

    /// Returns immutable replay profiles in World node order.
    #[must_use]
    pub fn launch_profiles(&self) -> &[ProductionVmNodeReplayLaunchProfile] {
        &self.launch_profiles
    }

    /// Consumes the candidate into its native capture and immutable profiles.
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        CapturedAttemptCheckpoint,
        Vec<ProductionVmNodeReplayLaunchProfile>,
    ) {
        (self.capture, self.launch_profiles)
    }
}

/// Failure while producing one independently captured genesis checkpoint candidate.
#[derive(Debug, Error)]
pub enum QemuFreshGenesisCheckpointError<E> {
    /// Fresh lifecycle construction failed with its original retry class.
    #[error("start fresh genesis checkpoint lifecycle: {0}")]
    Start(#[source] AttemptWorkerFailure<E>),
    /// Capture failed after lifecycle construction and teardown succeeded.
    #[error(transparent)]
    Capture(#[from] QemuFreshGenesisCheckpointCaptureFailure),
    /// Teardown failed and therefore retains precedence over an earlier result.
    #[error("tear down fresh genesis checkpoint lifecycle: {cleanup}")]
    Cleanup {
        /// Earlier capture failure, when teardown followed another failure.
        prior: Option<Box<QemuFreshGenesisCheckpointCaptureFailure>>,
        /// Mandatory lifecycle teardown failure.
        #[source]
        cleanup: SchedulerError,
    },
}

/// Captures a fresh exact checkpoint at the scenario's genesis ready boundary.
///
/// This is the QEMU-backed bootstrap primitive for a future authenticated baked-
/// genesis catalog. It starts the ordinary production lifecycle at exact
/// genesis, performs no modeled quantum, captures through the same portable
/// checkpoint path used by attempts, and always tears the lifecycle down before
/// returning. The returned value remains only a candidate: a catalog owner must
/// require the current version-nine production closure and authenticate its
/// complete semantic snapshot catalog before replay validation.
///
/// # Errors
///
/// Returns [`QemuFreshGenesisCheckpointError`] when guarded lifecycle startup
/// fails, genesis is not checkpoint ready, capture returns a foreign basis, or
/// mandatory teardown cannot be attested. Teardown failure takes precedence
/// and retains any earlier capture diagnostic.
pub(crate) fn capture_fresh_genesis_checkpoint_candidate<F>(
    factory: &mut F,
    source: &ScenarioDefForm,
    context: &AttemptExecutionContext,
) -> Result<QemuFreshGenesisCheckpointCandidate, QemuFreshGenesisCheckpointError<F::Error>>
where
    F: QemuFreshAttemptLifecycleFactory,
{
    let scenario = source.scenario_def();
    let genesis = Configuration::genesis(scenario.clone());
    let signal_fault_replay =
        crucible_engine::SignalFaultCampaignReplayPlan::empty(genesis.clone());
    let mut lifecycle = factory
        .start_fresh_lifecycle(&scenario, source, &genesis, &signal_fault_replay, context)
        .map_err(QemuFreshGenesisCheckpointError::Start)?;

    let captured = match lifecycle.exact_checkpoint_ready() {
        Ok(true) => lifecycle
            .capture_attempt_checkpoint(context)
            .map_err(QemuFreshGenesisCheckpointCaptureFailure::Capture)
            .and_then(|capture| {
                if capture.scenario() != scenario.id() || capture.configuration() != genesis.id() {
                    return Err(QemuFreshGenesisCheckpointCaptureFailure::BasisMismatch);
                }
                let launch_profiles = lifecycle
                    .replay_launch_profiles()
                    .map_err(QemuFreshGenesisCheckpointCaptureFailure::LaunchProfiles)?;
                Ok(QemuFreshGenesisCheckpointCandidate {
                    capture,
                    launch_profiles,
                })
            }),
        Ok(false) => Err(QemuFreshGenesisCheckpointCaptureFailure::NotCheckpointReady),
        Err(error) => Err(QemuFreshGenesisCheckpointCaptureFailure::Capture(error)),
    };
    let cleanup = lifecycle.shutdown();

    match (captured, cleanup) {
        (Ok(capture), Ok(_final_events)) => Ok(capture),
        (Err(error), Ok(_final_events)) => Err(error.into()),
        (Ok(_capture), Err(cleanup)) => Err(QemuFreshGenesisCheckpointError::Cleanup {
            prior: None,
            cleanup,
        }),
        (Err(prior), Err(cleanup)) => Err(QemuFreshGenesisCheckpointError::Cleanup {
            prior: Some(Box::new(prior)),
            cleanup,
        }),
    }
}
