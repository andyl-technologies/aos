//! Automatic signature-preserving finding reduction around production runners.
//!
//! The outer runner executes the admitted attempt through its complete
//! production router first. Property failures and modeled campaign timeouts are
//! reduced directly. An explicitly enabled determinism policy privately runs
//! an ordinary candidate twice before originating a divergence finding.
//! Candidate execution shares cancellation and the physical quantum budget
//! with the admitted attempt, but it cannot recursively invoke this wrapper.

use std::collections::BTreeSet;
use std::sync::Arc;

#[cfg(test)]
use crucible_campaign::ObservationCandidate;
use crucible_campaign::{
    CampaignCodecError, CampaignExecutorStore, CampaignHash, ConfigurationArtifact, FindingKind,
    FindingSignature, FindingTarget,
};
#[cfg(test)]
use crucible_engine::ContentHash;
use crucible_engine::FindingReproductionArtifact;
use thiserror::Error;

use crate::crucible_artifact::{
    AutomaticFindingPreparation, prepare_automatic_signature_preserving_finding_with_outcomes,
};
use crate::{
    AttemptExecutionContext, AttemptExecutionDisposition, AttemptExecutionProduct,
    AttemptExecutionReconciliationStep, AttemptWorkerFailure, AutomaticFindingPreparationError,
    AutomaticFindingReplayOutcome, CrucibleArtifactError, CrucibleAttemptExecution,
    CrucibleExecutionOutcome, CrucibleExecutionRunner,
};
#[cfg(test)]
use crate::{
    FindingReplayIncompatibility, encode_crucible_configuration_artifact,
    encode_crucible_scenario_artifact,
};

const ASSERTION_FAILURE_CLASS: &str = "qemu.assertion-violation";
const EXECUTION_QUANTA_TIMEOUT_CLASS: &str = "qemu.execution-quanta-timeout";
const VIRTUAL_TIME_TIMEOUT_CLASS: &str = "qemu.virtual-time-timeout";
const DIVERGENCE_FAILURE_CLASS: &str = "qemu.causal-log-divergence";

mod candidate_replay;
mod divergence_signature;
mod exact_retention;
mod finding_signature;
mod qemu_replay;

#[cfg(test)]
pub(crate) use candidate_replay::replay_candidate;
use candidate_replay::{
    CandidateReplayFailure, map_candidate_failure, map_main_failure, map_replay_failure,
    private_replay_unwind_error, terminal_artifact_error, terminal_campaign_error,
};
pub(crate) use divergence_signature::divergence_fingerprint_for_scenario;
use exact_retention::prepare_finding_exact_retention;
pub(crate) use exact_retention::{
    CampaignRunFindingExactRetentionSource, FindingExactCandidateInventoryError,
    FindingExactRetentionSource, FindingTerminalCheckpointIdentity, exact_findings_enabled,
    exact_user_pins_enabled, publish_authenticated_terminal_checkpoint,
};
pub(crate) use finding_signature::automatic_finding_signature;
use finding_signature::{minimization_seed, original_finding};
pub(crate) use qemu_replay::QemuFindingReplayCaptureProducer;
#[cfg(test)]
use qemu_replay::{capture_qemu_finding_replay_for_observed, capture_qemu_finding_replay_side};

#[cfg(test)]
pub(crate) fn test_finding_exact_retention_source() -> Arc<dyn FindingExactRetentionSource> {
    let repository = Arc::new(crucible_campaign::CampaignRepository::new(
        Arc::new(crucible_store::content_store::MemoryBlobBackend::new(
            "automatic-finding-exact-retention-test",
            u64::MAX,
        )),
        Arc::new(crucible_store::content_store::MemoryRefBackend::new()),
    ));
    let checkpoint_directory = match tempfile::tempdir() {
        Ok(directory) => directory.keep(),
        Err(error) => panic!("create test exact checkpoint directory: {error}"),
    };
    let checkpoints = match crate::ExactCheckpointStore::new(
        Arc::new(crucible_store::content_store::DirectoryBlobBackend::new(
            "automatic-finding-exact-checkpoint-test",
            checkpoint_directory,
        )),
        u64::MAX,
    ) {
        Ok(checkpoints) => checkpoints,
        Err(error) => panic!("test exact checkpoint store: {error}"),
    };
    Arc::new(CampaignRunFindingExactRetentionSource::new(
        CampaignExecutorStore::new(repository),
        Arc::new(checkpoints),
    ))
}

mod private {
    pub trait Sealed {}
}

/// Fresh runner allowed to execute private finding-reduction candidates.
///
/// Implementations return only after all attempt-scoped process and resource
/// authority has been shut down or quarantined. The production implementation
/// is deliberately limited to `QemuFreshExecutionRunner` with
/// [`crate::QemuFreshModeledDriver`]; hot-fork, exact-resume, and routing runners can
/// retain authority after success and therefore cannot satisfy this contract.
pub trait PrivateFindingReplayRunner: CrucibleExecutionRunner + private::Sealed {
    /// Executes one explicitly requested paired determinism probe.
    ///
    /// Both executions consume the assignment's shared physical work budget.
    /// An incomplete probe is returned as evidence absence rather than a
    /// modeled timeout or divergence.
    ///
    /// # Errors
    ///
    /// Returns a worker failure when either private probe execution cannot
    /// produce a valid lifecycle result.
    fn probe_finding_candidate_determinism(
        &mut self,
        _input: &CrucibleAttemptExecution,
        _candidate: &ConfigurationArtifact,
        _context: &AttemptExecutionContext,
    ) -> Result<AutomaticFindingDeterminismProbe, AttemptWorkerFailure<Self::Error>> {
        Ok(AutomaticFindingDeterminismProbe::Incomplete)
    }

    /// Returns whether a private replay failure only exhausted physical work.
    ///
    /// The automatic wrapper preserves the admitted observation when a
    /// divergence probe succeeded but its required reduction transcript could
    /// not complete inside the same finite reservation.
    fn is_incomplete_physical_work_failure(
        &self,
        _failure: &AttemptWorkerFailure<Self::Error>,
    ) -> bool {
        false
    }

    /// Reconstructs and evaluates one exact minimization-candidate boundary.
    ///
    /// # Errors
    ///
    /// Returns a worker failure for operational launch, replay, cancellation,
    /// resource, evaluation, or cleanup failures. Deterministic prefix
    /// incompatibility is returned as a typed successful outcome.
    fn replay_finding_candidate_boundary(
        &mut self,
        input: &CrucibleAttemptExecution,
        candidate: &ConfigurationArtifact,
        finding: &FindingReproductionArtifact,
        replay_closure: &crate::qemu_campaign_lifecycle::GuardedCampaignReplayClosure,
        target_signature: &FindingSignature,
        context: &AttemptExecutionContext,
    ) -> Result<AutomaticFindingReplayOutcome, AttemptWorkerFailure<Self::Error>>;
}

/// Result of one explicitly enabled paired determinism verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutomaticFindingDeterminismProbe {
    /// Both complete causal projections were identical.
    Stable,
    /// A replay exposed a property failure or timeout with higher priority.
    HigherPriorityFailure,
    /// A mismatch was localized from two complete executions.
    Diverged {
        /// Actual first causal mismatch reconstructed from the paired executions.
        divergence: Box<crucible_engine::FailureClusterReportDivergence>,
        /// Coverage produced by the second private replay for diagnostics only.
        reproduced_coverage: crucible_campaign::CoverageProjection,
    },
    /// The pair could not complete within compatibility or physical-work bounds.
    Incomplete,
}

/// Last paired-probe disposition observed by an automatic finding runner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutomaticFindingDeterminismProbeDisposition {
    /// The deployment did not request paired verification.
    NotRequested,
    /// A property or timeout finding took precedence.
    HigherPriorityFinding,
    /// A private replay observed a higher-priority source, suppressing divergence.
    HigherPriorityProbeFailure,
    /// Both causal projections matched.
    Stable,
    /// A complete paired mismatch originated a divergence finding.
    Diverged,
    /// Compatibility or remaining physical work prevented a complete pair.
    Incomplete,
}

fn divergence_fingerprint(
    input: &CrucibleAttemptExecution,
    divergence: &crucible_engine::FailureClusterReportDivergence,
) -> CampaignHash {
    divergence_fingerprint_for_scenario(input.lineage().scenario(), divergence)
}

/// Adds automatic finding reduction to one complete production execution runner.
///
/// `main` owns admitted fresh, resume, and hot-fork execution. `replay` is an
/// independent raw fresh runner used only for private reduction candidates.
pub struct AutomaticFindingExecutionRunner<M, R> {
    store: CampaignExecutorStore,
    exact_retention: Arc<dyn FindingExactRetentionSource>,
    exact_failure_evidence: Option<crate::qemu_campaign_lifecycle::QemuAttemptExecutionEvidence>,
    main: M,
    replay: R,
    verify_determinism_findings: bool,
    skip_finding_minimization: bool,
    last_determinism_probe: AutomaticFindingDeterminismProbeDisposition,
}

impl<M, R> AutomaticFindingExecutionRunner<M, R> {
    /// Wraps one main runner and a separate fresh candidate runner.
    #[must_use]
    pub(crate) fn new(
        store: CampaignExecutorStore,
        exact_retention: Arc<dyn FindingExactRetentionSource>,
        main: M,
        replay: R,
    ) -> Self {
        Self {
            store,
            exact_retention,
            exact_failure_evidence: None,
            main,
            replay,
            verify_determinism_findings: false,
            skip_finding_minimization: false,
            last_determinism_probe: AutomaticFindingDeterminismProbeDisposition::NotRequested,
        }
    }

    /// Attaches the main QEMU attempt's bounded semantic-stop evidence.
    #[must_use]
    pub(crate) fn with_exact_failure_evidence(
        mut self,
        evidence: crate::qemu_campaign_lifecycle::QemuAttemptExecutionEvidence,
    ) -> Self {
        self.exact_failure_evidence = Some(evidence);
        self
    }

    /// Enables a bounded two-replay determinism check after ordinary attempts.
    #[must_use]
    pub const fn with_determinism_finding_verification(mut self) -> Self {
        self.verify_determinism_findings = true;
        self
    }

    /// Skips automatic finding minimization and returns the admitted run's result directly.
    #[must_use]
    pub const fn without_finding_minimization(mut self) -> Self {
        self.skip_finding_minimization = true;
        self
    }

    /// Returns the explicit outcome of the most recent paired probe decision.
    #[must_use]
    pub const fn last_determinism_probe(&self) -> AutomaticFindingDeterminismProbeDisposition {
        self.last_determinism_probe
    }

    /// Returns the admitted-attempt runner.
    #[must_use]
    pub const fn main(&self) -> &M {
        &self.main
    }

    /// Returns the private candidate runner.
    #[must_use]
    pub const fn replay(&self) -> &R {
        &self.replay
    }
}

/// Failure from admitted execution or automatic private finding replay.
#[derive(Debug, Error)]
pub enum AutomaticFindingExecutionRunnerError<M, R>
where
    M: std::error::Error + 'static,
    R: std::error::Error + 'static,
{
    /// The admitted production runner failed.
    #[error("automatic finding main execution failed: {0}")]
    Main(#[source] M),
    /// A private fresh candidate runner failed.
    #[error("automatic finding private replay failed: {0}")]
    Replay(#[source] R),
    /// A campaign value needed for private replay was invalid.
    #[error("automatic finding campaign record failed: {0}")]
    Campaign(#[source] CampaignCodecError),
    /// A Crucible candidate or its typed replay closure was invalid.
    #[error("automatic finding artifact failed: {0}")]
    Artifact(#[source] CrucibleArtifactError),
    /// A candidate's authenticated campaign choice closure was invalid.
    #[error("automatic finding replay closure failed: {0}")]
    ReplayClosure(#[source] crate::qemu_campaign_lifecycle::GuardedCampaignReplayClosureError),
    /// The deterministic minimization or final finding attachment failed.
    #[error("automatic finding preparation failed: {0}")]
    Preparation(#[source] AutomaticFindingPreparationError),
    /// A runner returned a result shape outside the private replay contract.
    #[error("automatic finding result is inconsistent: {reason}")]
    Inconsistent {
        /// Stable description of the violated result invariant.
        reason: &'static str,
    },
}

impl<M, R> CrucibleExecutionRunner for AutomaticFindingExecutionRunner<M, R>
where
    M: CrucibleExecutionRunner,
    M::Error: std::error::Error + 'static,
    R: PrivateFindingReplayRunner,
    R::Error: std::error::Error + 'static,
{
    type Error = AutomaticFindingExecutionRunnerError<M::Error, R::Error>;

    fn execute(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Result<CrucibleExecutionOutcome, AttemptWorkerFailure<Self::Error>> {
        self.last_determinism_probe = AutomaticFindingDeterminismProbeDisposition::NotRequested;
        let main = self
            .main
            .execute(input, context)
            .map_err(map_main_failure)?;
        let (product, materialization) = main.into_parts();
        let AttemptExecutionProduct::PreparedSemantic(result) = product else {
            return Ok(CrucibleExecutionOutcome::new(product, materialization));
        };
        if result.finding().is_some() || self.skip_finding_minimization {
            return Ok(CrucibleExecutionOutcome::new(
                AttemptExecutionProduct::PreparedSemantic(result),
                materialization,
            ));
        }

        let result = *result;
        #[expect(
            clippy::result_large_err,
            reason = "the execution-runner trait fixes the classified failure type for this scoped transaction"
        )]
        let preparation = (|| {
            let mut probe_originated_divergence = false;
            let signature = automatic_finding_signature(input, result.observation())
                .map_err(terminal_campaign_error)?;
            let signature = if let Some(signature) = signature {
                if self.verify_determinism_findings {
                    self.last_determinism_probe =
                        AutomaticFindingDeterminismProbeDisposition::HigherPriorityFinding;
                }
                Some(signature)
            } else if self.verify_determinism_findings {
                let probe = self
                    .replay
                    .probe_finding_candidate_determinism(
                        input,
                        result.observation().child(),
                        context,
                    )
                    .map_err(map_replay_failure)?;
                match probe {
                    AutomaticFindingDeterminismProbe::Stable => {
                        self.last_determinism_probe =
                            AutomaticFindingDeterminismProbeDisposition::Stable;
                        None
                    }
                    AutomaticFindingDeterminismProbe::HigherPriorityFailure => {
                        self.last_determinism_probe =
                            AutomaticFindingDeterminismProbeDisposition::HigherPriorityProbeFailure;
                        None
                    }
                    AutomaticFindingDeterminismProbe::Incomplete => {
                        self.last_determinism_probe =
                            AutomaticFindingDeterminismProbeDisposition::Incomplete;
                        None
                    }
                    AutomaticFindingDeterminismProbe::Diverged {
                        divergence,
                        reproduced_coverage: _,
                    } => {
                        self.last_determinism_probe =
                            AutomaticFindingDeterminismProbeDisposition::Diverged;
                        probe_originated_divergence = true;
                        let fingerprint = divergence_fingerprint(input, &divergence);
                        Some(
                            FindingSignature::new(
                                FindingKind::Divergence,
                                fingerprint,
                                None,
                                String::from(DIVERGENCE_FAILURE_CLASS),
                                Some(FindingTarget::Configuration(
                                    result
                                        .observation()
                                        .child()
                                        .id()
                                        .map_err(terminal_campaign_error)?,
                                )),
                                BTreeSet::from([result
                                    .observation()
                                    .coverage()
                                    .id()
                                    .map_err(terminal_campaign_error)?
                                    .content_id()]),
                            )
                            .map_err(terminal_campaign_error)?,
                        )
                    }
                }
            } else {
                None
            };
            let Some(signature) = signature else {
                return Ok(result);
            };
            let preserved_result = probe_originated_divergence.then(|| result.clone());
            let finding = original_finding(input, &self.store, result.observation(), &signature)
                .map_err(terminal_artifact_error)?;
            let seed = minimization_seed(input, &signature).map_err(terminal_campaign_error)?;
            let owned_choices = result.observation().clone();
            let (exact_pins, exact_retention) = prepare_finding_exact_retention(
                &self.store,
                self.exact_retention.as_ref(),
                input,
                context,
                &result,
                self.exact_failure_evidence
                    .as_ref()
                    .and_then(|evidence| evidence.snapshot().ok())
                    .as_ref(),
            )
            .map_err(terminal_campaign_error)?;

            let mut candidate_failure = None;
            let target_signature = signature.clone();
            let prepared = prepare_automatic_signature_preserving_finding_with_outcomes(
                result,
                AutomaticFindingPreparation {
                    signature,
                    finding: &finding,
                    exact_pins,
                    exact_retention,
                    seed,
                },
                |candidate| match candidate_replay::replay_candidate(
                    &self.store,
                    &mut self.replay,
                    input,
                    candidate,
                    &owned_choices,
                    &target_signature,
                    context,
                ) {
                    Ok(replay) => Ok(replay),
                    Err(failure) => {
                        candidate_failure = Some(failure);
                        Err(private_replay_unwind_error())
                    }
                },
            );
            if let Some(failure) = candidate_failure {
                if let (Some(preserved_result), CandidateReplayFailure::Operational(operational)) =
                    (preserved_result.as_ref(), &failure)
                    && self.replay.is_incomplete_physical_work_failure(operational)
                {
                    self.last_determinism_probe =
                        AutomaticFindingDeterminismProbeDisposition::Incomplete;
                    return Ok(preserved_result.clone());
                }
                return Err(map_candidate_failure(failure));
            }
            match (prepared, preserved_result) {
                (Ok(prepared), _) => Ok(prepared),
                (
                    Err(AutomaticFindingPreparationError::Artifact(
                        CrucibleArtifactError::FindingRequiredReproductionMismatch { .. },
                    )),
                    Some(preserved_result),
                ) => {
                    self.last_determinism_probe =
                        AutomaticFindingDeterminismProbeDisposition::Incomplete;
                    Ok(preserved_result)
                }
                (Err(error), _) => Err(error),
            }
            .map_err(AutomaticFindingExecutionRunnerError::Preparation)
            .map_err(AttemptWorkerFailure::Terminal)
        })();
        let prepared = match preparation {
            Ok(prepared) => prepared,
            Err(failure) => {
                self.main.quarantine_pending_execution();
                return Err(failure);
            }
        };

        Ok(CrucibleExecutionOutcome::new(
            AttemptExecutionProduct::prepared_semantic(prepared),
            materialization,
        ))
    }

    fn reconcile_execution(
        &mut self,
        disposition: AttemptExecutionDisposition,
    ) -> Result<AttemptExecutionReconciliationStep, AttemptWorkerFailure<Self::Error>> {
        self.main
            .reconcile_execution(disposition)
            .map_err(map_main_failure)
    }

    fn quarantine_pending_execution(&mut self) {
        self.main.quarantine_pending_execution();
        self.replay.quarantine_pending_execution();
    }
}

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- fixture construction failures stop the focused runner test.
#[allow(clippy::expect_used)]
#[path = "automatic_finding_runner/tests.rs"]
mod tests;
