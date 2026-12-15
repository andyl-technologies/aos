//! Two-phase fresh attempt driver contract, execution runner, and error projection.

use super::*;

/// Two-phase modeled driver for one guarded fresh production lifecycle.
///
/// [`Self::drive`] may advance and inspect the lifecycle but cannot shut it
/// down. [`Self::seal`] runs only after runner-owned shutdown has supplied every
/// final event-log entry, preventing a candidate from being accepted at a
/// pre-teardown observable boundary.
pub trait QemuFreshAttemptDriver {
    /// Driver state retained between modeled stop and final shutdown drain.
    type Pending;
    /// Driver-specific modeled or result-construction failure.
    type Error: std::fmt::Display;

    /// Borrows the modeled stop's exact choice closure and terminal event count.
    ///
    /// Drivers without a durable terminal boundary leave auxiliary finding
    /// capture unavailable; the semantic observation still seals normally.
    fn terminal_checkpoint_choices(
        &self,
        _pending: &Self::Pending,
    ) -> Option<(QemuCheckpointChoiceProvenance, u64)> {
        None
    }

    /// Checks whether the pending modeled stop has a declared property failure.
    ///
    /// Drivers without an authenticated offline property projection leave
    /// property-derived terminal capture unavailable.
    ///
    /// # Errors
    ///
    /// Returns a driver error when the retained event prefix cannot be checked.
    fn has_terminal_assertion_failure(
        &self,
        _pending: &Self::Pending,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }

    /// Returns the reached configuration when `pending` stopped at a settled
    /// `NextChoice` decision point whose live lifecycle may be promoted as a
    /// hot-fork anchor for sibling branches.
    fn promotable_decision_point<'a>(
        &self,
        _pending: &'a Self::Pending,
    ) -> Option<&'a Configuration> {
        None
    }

    /// Drives the lifecycle to a modeled stop without returning an accepted product.
    ///
    /// `materialization` contains the bounded event history, terminal state,
    /// and quiescence reconstructed while the runner reached `input`'s exact
    /// start. The driver must preserve that history when evaluating or sealing
    /// cumulative modeled evidence. Event-relative stops begin at the admitted
    /// start; absolute virtual-time and scheduler-quantum coordinates may
    /// already be satisfied by the authenticated replay prefix.
    ///
    /// # Errors
    ///
    /// Returns a classified retryable, canceled, or terminal modeled failure.
    fn drive(
        &mut self,
        lifecycle: &mut QemuFreshAttemptLifecycle<'_>,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
        materialization: QemuFreshStartMaterialization,
    ) -> Result<QemuFreshDriveOutcome<Self::Pending>, AttemptWorkerFailure<Self::Error>>;

    /// Seals one product after final lifecycle drain and resource cleanup.
    ///
    /// `final_events` is the complete dense suffix produced during shutdown.
    /// A conforming observation builder must incorporate it into the canonical
    /// evidence or reject the result.
    ///
    /// # Errors
    ///
    /// Returns a classified failure when the drained events cannot be projected
    /// into the exact modeled result.
    fn seal(
        &mut self,
        pending: Self::Pending,
        final_events: Vec<SchedulerEventLogEntry>,
    ) -> Result<AttemptExecutionProduct, AttemptWorkerFailure<Self::Error>>;

    /// Seals a product with the exact runtime effect trace when the driver owns it.
    ///
    /// Drivers without fault evidence retain their existing seal behavior.
    ///
    /// # Errors
    ///
    /// Returns the same classified failure as [`Self::seal`] when final drain
    /// cannot be incorporated into the modeled result.
    fn seal_with_trace(
        &mut self,
        pending: Self::Pending,
        final_events: Vec<SchedulerEventLogEntry>,
        _resolved_effect_trace: Option<Vec<u8>>,
    ) -> Result<AttemptExecutionProduct, AttemptWorkerFailure<Self::Error>> {
        self.seal(pending, final_events)
    }
}

/// Runner-owned disposition after modeled fresh-attempt driving.
#[derive(Debug)]
pub enum QemuFreshDriveOutcome<P> {
    /// A modeled stop was reached and awaits final-drain sealing.
    Observation(P),
    /// The sticky checkpoint request reached an exact capture-ready boundary.
    CheckpointRequested(QemuCheckpointChoiceProvenance),
}

/// In-attempt choices retained until the raw exact root owns their records.
#[derive(Debug)]
pub struct QemuCheckpointChoiceProvenance {
    configuration: Configuration,
    discoveries: BTreeMap<ChoiceOpportunityId, ChoiceDiscovery>,
}

impl QemuCheckpointChoiceProvenance {
    pub(crate) fn new(
        configuration: Configuration,
        discoveries: BTreeMap<ChoiceOpportunityId, ChoiceDiscovery>,
    ) -> Self {
        Self {
            configuration,
            discoveries,
        }
    }

    pub(crate) fn configuration_id(&self) -> ConfigurationId {
        ConfigurationId::from_hash(CampaignHash::from_bytes(self.configuration.id().bytes))
    }

    pub(crate) fn bind_capture(
        self,
        source: &ScenarioDefForm,
        capture: CapturedAttemptCheckpoint,
    ) -> Result<CapturedAttemptCheckpoint, SchedulerError> {
        if capture.scenario() != source.id()
            || capture.configuration() != self.configuration.id()
            || self.configuration.def != source.scenario_def()
        {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "checkpoint choice records differ from the captured boundary",
                ),
            });
        }
        let closure = GuardedCampaignReplayClosure::from_owned_discoveries(
            source,
            &self.configuration.schedule,
            &self.discoveries,
        )
        .and_then(|closure| closure.to_canonical_bytes())
        .map_err(|error| SchedulerError::BoundaryViolation {
            message: format!("authenticate checkpoint choice records: {error}"),
        })?;
        Ok(capture.with_choice_closure(closure))
    }
}

/// Fresh-QEMU campaign runner with exact prefix replay and runner-owned teardown.
///
/// The runner reconstructs an admitted selection-free or standardized
/// model-sampled schedule from scenario genesis before lending the lifecycle to
/// its modeled driver. Producer-owned overrides remain rejected before resource
/// installation until their versioned live injection protocol is available.
pub(crate) struct QemuFreshExecutionRunner<F, D> {
    pub(super) lifecycles: F,
    pub(super) driver: D,
    finding_replay_capture:
        Option<crate::automatic_finding_runner::QemuFindingReplayCaptureProducer>,
    pub(super) terminal_exact_retention:
        Option<Arc<dyn crate::automatic_finding_runner::FindingExactRetentionSource>>,
    pub(super) pending_promotion: bool,
}

/// Stable reasons an exact finding candidate cannot be reconstructed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QemuFindingCandidateIncompatibility {
    PrefixDiverged,
    PrefixTerminated,
    SelectionMismatch,
}

/// Result of one private exact finding-candidate replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum QemuFindingCandidateReplayOutcome {
    Observed(Box<crate::qemu_campaign_driver::QemuFindingCandidateBoundaryEvidence>),
    DeterministicallyIncompatible(QemuFindingCandidateIncompatibility),
}

type QemuFindingCandidateReplayFailure<LifecycleError> = Box<
    AttemptWorkerFailure<
        QemuFreshExecutionRunnerError<LifecycleError, crate::QemuFreshModeledDriverError>,
    >,
>;

impl<F, D> QemuFreshExecutionRunner<F, D> {
    /// Creates a genesis-start runner from its guarded lifecycle factory and modeled driver.
    #[must_use]
    pub const fn new(lifecycles: F, driver: D) -> Self {
        Self {
            lifecycles,
            driver,
            finding_replay_capture: None,
            terminal_exact_retention: None,
            pending_promotion: false,
        }
    }

    pub(crate) fn with_finding_replay_capture(
        mut self,
        producer: crate::automatic_finding_runner::QemuFindingReplayCaptureProducer,
    ) -> Self {
        self.finding_replay_capture = Some(producer);
        self
    }

    pub(crate) fn with_terminal_exact_retention_source(
        mut self,
        source: Arc<dyn crate::automatic_finding_runner::FindingExactRetentionSource>,
    ) -> Self {
        self.terminal_exact_retention = Some(source);
        self
    }

    pub(crate) fn finding_replay_capture_mut(
        &mut self,
    ) -> Option<&mut crate::automatic_finding_runner::QemuFindingReplayCaptureProducer> {
        self.finding_replay_capture.as_mut()
    }

    /// Reconstructs and evaluates one exact candidate without publishing an observation.
    pub(crate) fn replay_finding_candidate_boundary(
        &mut self,
        input: &CrucibleAttemptExecution,
        candidate: &ConfigurationArtifact,
        expected_replay: Option<&crate::qemu_campaign_driver::QemuFindingCandidateBoundaryEvidence>,
        context: &AttemptExecutionContext,
    ) -> Result<QemuFindingCandidateReplayOutcome, QemuFindingCandidateReplayFailure<F::Error>>
    where
        F: QemuFreshAttemptLifecycleFactory,
        D: crate::qemu_campaign_driver::QemuFindingReplayDriver,
    {
        let continuations = validated_attempt_continuations(input).map_err(|()| {
            AttemptWorkerFailure::Terminal(QemuFreshExecutionRunnerError::InvalidContinuationInput)
        })?;
        if !self
            .lifecycles
            .configure_attempt_continuations(&continuations)
        {
            return Err(Box::new(AttemptWorkerFailure::Terminal(
                QemuFreshExecutionRunnerError::ContinuationInputUnsupported,
            )));
        }
        if let Some(checkpoint) = context.resume_checkpoint() {
            return Err(Box::new(AttemptWorkerFailure::Terminal(
                QemuFreshExecutionRunnerError::ResumeCheckpointUnsupported(checkpoint),
            )));
        }

        let scenario = input.scenario().scenario_def();
        let CrucibleResolvedAttemptStart::Discover {
            configuration: target,
        } = input.start()
        else {
            return Err(Box::new(AttemptWorkerFailure::Terminal(
                QemuFreshExecutionRunnerError::FindingCandidateStartUnsupported,
            )));
        };
        let signal_fault_replay = input.signal_fault_replay();
        let scenario_artifact = encode_crucible_scenario_artifact(input.scenario())
            .map_err(|error| crate::QemuFreshModeledDriverError::Artifact(Box::new(error)))
            .map_err(AttemptWorkerFailure::Terminal)
            .map_err(map_fresh_driver_failure)?;
        let encoded_candidate =
            encode_crucible_configuration_artifact(&scenario_artifact, &target.schedule)
                .map_err(|error| crate::QemuFreshModeledDriverError::Artifact(Box::new(error)))
                .map_err(AttemptWorkerFailure::Terminal)
                .map_err(map_fresh_driver_failure)?;
        if encoded_candidate != *candidate {
            return Err(Box::new(AttemptWorkerFailure::Terminal(
                QemuFreshExecutionRunnerError::Driver(
                    crate::QemuFreshModeledDriverError::Artifact(Box::new(
                        crate::CrucibleArtifactError::SemanticIdentityMismatch {
                            artifact: "finding replay candidate configuration",
                        },
                    )),
                ),
            )));
        }
        if let Some(decision) = unsupported_fresh_replay_decision(target, signal_fault_replay) {
            return Err(Box::new(AttemptWorkerFailure::Terminal(
                QemuFreshExecutionRunnerError::StartDecisionUnsupported {
                    configuration: target.id(),
                    decision,
                },
            )));
        }

        self.lifecycles.configure_authenticated_start(input.start());
        let mut lifecycle = self
            .lifecycles
            .start_fresh_lifecycle(
                &scenario,
                input.scenario(),
                target,
                signal_fault_replay,
                context,
            )
            .map_err(map_fresh_lifecycle_failure)?;
        let materialization = materialize_fresh_start(&mut lifecycle, input, target, context, true)
            .map_err(Box::new)
            .and_then(|materialization| {
                replay_selected_origins(&mut lifecycle, input, context, materialization)
                    .map_err(Box::new)
            });

        // Matching the candidate schedule reconstructs the attempt start;
        // the failure may occur later, at the original declared stop.
        let pending = materialization.and_then(|materialization| {
            let mut facade = QemuFreshAttemptLifecycle::new(&mut lifecycle);
            let outcome = crate::qemu_campaign_driver::drive_modeled_attempt(
                &mut facade,
                input,
                context,
                materialization,
            )
            .map_err(map_fresh_driver_failure)
            .map_err(Box::new)?;
            match outcome {
                QemuFreshDriveOutcome::Observation(pending) => Ok(pending),
                QemuFreshDriveOutcome::CheckpointRequested(_) => {
                    Err(Box::new(AttemptWorkerFailure::Terminal(
                        QemuFreshExecutionRunnerError::UnsolicitedCheckpoint,
                    )))
                }
            }
        });
        let pending = pending.and_then(|pending| {
            lifecycle
                .prepare_terminal_fingerprints()
                .map(|()| pending)
                .map_err(map_terminal_fingerprint_capture_failure)
                .map_err(Box::new)
        });
        let cleanup = lifecycle.shutdown();

        let (pending, final_events) = match (pending, cleanup) {
            (Ok(pending), Ok(events)) => (pending, events),
            (Err(failure), Ok(_)) => {
                if let Some(reason) = finding_candidate_incompatibility(&failure) {
                    return Ok(
                        QemuFindingCandidateReplayOutcome::DeterministicallyIncompatible(reason),
                    );
                }
                return Err(failure);
            }
            (Ok(_), Err(cleanup)) => {
                return Err(Box::new(AttemptWorkerFailure::Terminal(
                    QemuFreshExecutionRunnerError::Cleanup(cleanup),
                )));
            }
            (Err(failure), Err(cleanup)) => {
                return Err(Box::new(AttemptWorkerFailure::Terminal(
                    cleanup_after_fresh_runner_failure(*failure, cleanup),
                )));
            }
        };
        let evidence = match self.driver.build_finding_candidate_boundary_evidence(
            pending,
            candidate,
            final_events,
        ) {
            Ok(evidence) => evidence,
            Err(crate::QemuFreshModeledDriverError::FindingCandidateSelectionContinued) => {
                return Ok(
                    QemuFindingCandidateReplayOutcome::DeterministicallyIncompatible(
                        QemuFindingCandidateIncompatibility::SelectionMismatch,
                    ),
                );
            }
            Err(error) => {
                return Err(Box::new(map_fresh_driver_failure(
                    AttemptWorkerFailure::Terminal(error),
                )));
            }
        };
        let evidence = match expected_replay {
            Some(expected) => evidence.compare_against_expected_replay(expected),
            None => evidence,
        };
        Ok(QemuFindingCandidateReplayOutcome::Observed(Box::new(
            evidence,
        )))
    }
}

pub(super) fn finding_candidate_incompatibility<F, D>(
    failure: &AttemptWorkerFailure<QemuFreshExecutionRunnerError<F, D>>,
) -> Option<QemuFindingCandidateIncompatibility> {
    let AttemptWorkerFailure::Terminal(QemuFreshExecutionRunnerError::StartReplay(error)) = failure
    else {
        return None;
    };
    match error {
        QemuFreshStartReplayError::Diverged | QemuFreshStartReplayError::DivergedAt { .. } => {
            Some(QemuFindingCandidateIncompatibility::PrefixDiverged)
        }
        QemuFreshStartReplayError::Terminated => {
            Some(QemuFindingCandidateIncompatibility::PrefixTerminated)
        }
        QemuFreshStartReplayError::GuestSelectable(GuestSelectableError::ReplayMismatch(_)) => {
            Some(QemuFindingCandidateIncompatibility::SelectionMismatch)
        }
        _ => None,
    }
}

/// Failure from one phase of the private `QemuFreshExecutionRunner`.
#[derive(Debug, Error)]
pub enum QemuFreshExecutionRunnerError<F, D> {
    /// The modeled continuation input does not name its authenticated time boundary.
    #[error("fresh production QEMU runner received invalid modeled continuation input")]
    InvalidContinuationInput,
    /// The lifecycle factory cannot consume this attempt's modeled continuation input.
    #[error("fresh production QEMU runner does not support modeled continuation input")]
    ContinuationInputUnsupported,
    /// The fresh runner was asked to execute a durable resume incarnation.
    #[error("fresh production QEMU runner cannot resume exact checkpoint `{0}`")]
    ResumeCheckpointUnsupported(ExactCheckpointId),
    /// Private finding replay received a branch edge or selected continuation input.
    #[error("finding candidate replay requires a resolved discovery start")]
    FindingCandidateStartUnsupported,
    /// The target contains a producer-owned override with no live injection path.
    #[error(
        "fresh production QEMU runner cannot inject decision {decision} of configuration `{configuration:?}`"
    )]
    StartDecisionUnsupported {
        /// Exact target configuration.
        configuration: crucible_engine::ContentHash,
        /// Zero-based unsupported schedule position.
        decision: usize,
    },
    /// Exact replay from scenario genesis failed.
    #[error("fresh production QEMU start replay failed: {0}")]
    StartReplay(#[source] QemuFreshStartReplayError),
    /// Guarded lifecycle admission or construction failed.
    #[error("fresh production QEMU lifecycle construction failed: {0}")]
    Lifecycle(#[source] F),
    /// Modeled driving or post-shutdown result sealing failed.
    #[error("fresh production QEMU attempt driver failed")]
    Driver(#[source] D),
    /// Final drain, process reap, or resource release failed.
    #[error("fresh production QEMU lifecycle cleanup failed: {0}")]
    Cleanup(#[source] SchedulerError),
    /// Complete production checkpoint capture failed at a safe boundary.
    #[error("fresh production QEMU checkpoint capture failed: {0}")]
    CheckpointCapture(#[source] SchedulerError),
    /// Exact terminal execution fingerprint capture failed before teardown.
    #[error("fresh production QEMU terminal fingerprint capture failed: {0}")]
    TerminalFingerprintCapture(#[source] SchedulerError),
    /// The live runtime could not provide its canonical resolved-effect trace.
    #[error("fresh production QEMU resolved-effect trace capture failed: {0}")]
    ResolvedEffectTraceCapture(#[source] SchedulerError),
    /// Producer-side replay content failed authentication or bounded capture.
    #[error("capture private finding production replay: {0}")]
    FindingReplayCapture(#[source] crate::FindingProductionReplayCaptureError),
    /// Completed process-local replay evidence could not be read.
    #[error("read private finding production replay evidence: {0}")]
    FindingReplayEvidence(#[source] SchedulerError),
    /// The prepared exact root could not be handed to the durable supervisor phase.
    #[error("fresh production QEMU checkpoint handoff failed: {0}")]
    CheckpointHandoff(#[source] CheckpointHandoffFailure),
    /// A modeled driver requested capture without the supervisor's sticky signal.
    #[error("fresh production QEMU driver returned an unsolicited checkpoint request")]
    UnsolicitedCheckpoint,
    /// Capture mode reached the runner without its supervisor-prelatched request.
    #[error("materialized-start capture did not carry a prelatched checkpoint request")]
    CaptureCheckpointNotRequested,
    /// The exact materialized start was not safe for checkpoint capture.
    #[error("materialized-start capture was not checkpoint ready")]
    CaptureStartNotCheckpointReady,
    /// Cleanup failed after the driver had already returned a failure.
    #[error(
        "fresh production QEMU driver failed: {}; cleanup also failed: {cleanup}",
        driver_diagnostic
    )]
    CleanupAfterDriver {
        /// Original driver failure retained for diagnosis.
        driver: D,
        /// Bounded text from the original failure, captured before cleanup reporting.
        driver_diagnostic: String,
        /// Higher-priority cleanup failure.
        cleanup: SchedulerError,
    },
    /// Cleanup failed after start replay or another runner-owned phase failed.
    // The retained error is recursive, so Debug exposes it without a cyclic Display bound.
    #[error(
        "fresh production QEMU lifecycle cleanup failed after a prior runner failure: {cleanup}; original runner failure: {failure:?}"
    )]
    CleanupAfterRunner {
        /// Original runner failure retained for diagnosis.
        failure: Box<QemuFreshExecutionRunnerError<F, D>>,
        /// Higher-priority cleanup failure.
        cleanup: SchedulerError,
    },
}

// Keep the first cause visible without copying unbounded guest-origin text into logs.
pub(super) fn bounded_driver_failure(driver: &impl std::fmt::Display) -> String {
    use std::fmt::Write;

    const MAX_BYTES: usize = 512;

    struct BoundedMessage {
        text: String,
        truncated: bool,
    }

    impl std::fmt::Write for BoundedMessage {
        fn write_str(&mut self, part: &str) -> std::fmt::Result {
            let remaining = MAX_BYTES.saturating_sub(self.text.len());
            if part.len() <= remaining {
                self.text.push_str(part);
                return Ok(());
            }

            let mut end = remaining;
            while !part.is_char_boundary(end) {
                end -= 1;
            }
            self.text.push_str(&part[..end]);
            self.truncated = true;
            Err(std::fmt::Error)
        }
    }

    let mut message = BoundedMessage {
        text: String::new(),
        truncated: false,
    };
    let _ = write!(&mut message, "{driver}");
    if message.truncated {
        message.text.push_str("[truncated]");
    }
    message.text
}

pub(super) enum QemuFreshRunnerResult<P> {
    Observation(P),
    Checkpoint(AttemptCheckpointResult),
}
