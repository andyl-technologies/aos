//! Local attempt execution model traits, worker failures, and repository worker.

use crucible_campaign::{
    AttemptRetentionPolicyDisposition, AttemptStartMode, CampaignExecutorStore,
    CampaignRepositoryError, ExactCheckpointId, ExecutorRejection, ObservationId,
    SubmitAttemptRequest,
};
use crucible_engine::ContentHash;

use crate::guest_selectable::GuestSelectableBoundaryDiagnosticRecorder;
use crate::supervision::AssignmentHostWatchdogGuard;
use crate::{AttemptCheckpointResult, PreparedSemanticAttemptResult, QueuedAttempt};

use super::execution_context::AttemptExecutionContext;
use super::origin_resolution::{
    AttemptExecutionInput, AttemptExecutionRuntimeBasis, ResolvedAttemptStart,
    resolve_attempt_execution_input_with_resources,
};

/// Execution-model boundary used by the local campaign worker.
pub trait AttemptExecutionModel {
    /// Model-specific operational execution failure.
    type Error;

    /// Executes one authenticated attempt and returns its complete immutable result.
    ///
    /// Implementations may choose hot fork, exact restore, or thin replay. The
    /// choice is operational and must not change the canonical candidate. When
    /// `context.resume_checkpoint()` is present, the implementation must begin
    /// from that exact authenticated root or return an error before guest work.
    ///
    /// # Errors
    ///
    /// Returns a model-specific error for unavailable materialization, guest
    /// process failure, cancellation, or inability to reach the modeled stop.
    fn execute(
        &mut self,
        input: &AttemptExecutionInput,
        context: &AttemptExecutionContext,
    ) -> Result<AttemptExecutionProduct, AttemptWorkerFailure<Self::Error>>;

    /// Reconciles model-owned operational authority after semantic completion.
    ///
    /// The worker calls this only after a successful [`Self::execute`] result
    /// reaches a durable supervisor disposition. Implementations that retain a
    /// process, template, or publication lease must authenticate the exact
    /// disposition and release or quarantine that authority before returning.
    /// An execution that returns an error must instead finish or quarantine
    /// its operational owner before returning that error; this prevents a
    /// retry from overlapping the failed incarnation.
    /// Models without post-execution authority use the default no-op.
    ///
    /// # Errors
    ///
    /// Returns a classified operational failure while retaining retry or
    /// quarantine authority according to the failure class.
    fn reconcile_execution(
        &mut self,
        _disposition: AttemptExecutionDisposition,
    ) -> Result<AttemptExecutionReconciliationStep, AttemptWorkerFailure<Self::Error>> {
        Ok(AttemptExecutionReconciliationStep::Complete)
    }
}

/// Canonical completion or exact paused capture returned by an execution model.
#[derive(Debug)]
pub enum AttemptExecutionProduct {
    /// The complete observation/finding closure with raw measurement evidence.
    PreparedSemantic(Box<PreparedSemanticAttemptResult>),
    /// A durable checkpoint request won at an exact scheduler boundary.
    ExactCheckpoint(Box<AttemptCheckpointResult>),
}

impl AttemptExecutionProduct {
    /// Wraps a complete semantic result with its raw measurement leaves.
    #[must_use]
    pub fn prepared_semantic(result: PreparedSemanticAttemptResult) -> Self {
        Self::PreparedSemantic(Box::new(result))
    }

    /// Wraps one complete attempt checkpoint capture.
    #[must_use]
    pub fn exact_checkpoint(capture: impl Into<AttemptCheckpointResult>) -> Self {
        Self::ExactCheckpoint(Box::new(capture.into()))
    }
}

/// Stable disposition of one local execution failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttemptWorkerFailure<E> {
    /// A transient operational failure permits the same accepted work to retry.
    Retryable(E),
    /// Execution observed cancellation and must not restart automatically.
    Canceled(E),
    /// A deterministic semantic or compatibility failure is quarantined.
    Terminal(E),
}

impl<E: std::fmt::Display> std::fmt::Display for AttemptWorkerFailure<E> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Retryable(error) => write!(formatter, "retryable execution failure: {error}"),
            Self::Canceled(error) => write!(formatter, "canceled execution: {error}"),
            Self::Terminal(error) => write!(formatter, "terminal execution failure: {error}"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for AttemptWorkerFailure<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Retryable(error) | Self::Canceled(error) | Self::Terminal(error) => Some(error),
        }
    }
}

/// Durable semantic disposition supplied to model-owned operational cleanup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptExecutionDisposition {
    /// The exact observation became the accepted or idempotent completion.
    Observation(ObservationId),
    /// The exact paused checkpoint became the durable execution origin.
    ExactCheckpoint(ExactCheckpointId),
    /// Cancellation won before a modeled result became authoritative.
    Canceled,
    /// Execution failed or its result was rejected before becoming authoritative.
    ///
    /// The supervisor may retry the semantic attempt when the originating
    /// failure was transient, but every operational owner from this execution
    /// incarnation must reconcile before that worker accepts more work.
    Failed,
}

/// Progress made by one bounded post-execution reconciliation callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptExecutionReconciliationStep {
    /// One monotonic subphase completed and the callback must run again.
    Progressed,
    /// Every model-owned authority for this execution is reconciled.
    Complete,
}

/// Worker boundary consumed by the bounded local supervisor driver.
pub trait LocalAttemptWorker {
    /// Operational or semantic worker failure.
    type Error;

    /// Executes one accepted assignment and returns its immutable result bundle.
    ///
    /// # Errors
    ///
    /// Returns a worker-specific error before durable completion reconciliation.
    fn execute(&mut self, queued: QueuedAttempt) -> AttemptWorkResult<Self::Error>;

    /// Reconciles operational authority retained by one successful execution.
    ///
    /// The pool invokes this for exactly one disposition, repeatedly until
    /// completion, before this worker may execute another assignment. Retryable
    /// failures are called again with the same disposition; terminal or
    /// canceled failures must already have transferred remaining authority to
    /// quarantine. Every attempt-charged process and resource must already be
    /// stopped before [`Self::execute`] returns successfully; this callback
    /// retains only the source-side or publication authority whose release is
    /// ordered after the durable semantic disposition.
    /// [`Self::execute`] errors are not passed to this callback: their
    /// operational owner must already be finished or quarantined when the
    /// error is returned, before the supervisor can requeue the attempt.
    ///
    /// # Errors
    ///
    /// Returns a classified cleanup failure while preserving the worker's
    /// owned reconciliation state.
    fn reconcile_execution(
        &mut self,
        _disposition: AttemptExecutionDisposition,
    ) -> Result<AttemptExecutionReconciliationStep, AttemptWorkerFailure<Self::Error>> {
        Ok(AttemptExecutionReconciliationStep::Complete)
    }
}

/// Linear worker return carrying the sole reconciliation token and model result.
#[derive(Debug)]
pub struct AttemptWorkResult<E> {
    pub(super) queued: QueuedAttempt,
    pub(super) result: Result<AttemptExecutionProduct, AttemptWorkerFailure<E>>,
}

impl<E> AttemptWorkResult<E> {
    /// Binds one consumed execution token to its single worker result.
    #[must_use]
    pub fn new(
        queued: QueuedAttempt,
        result: Result<AttemptExecutionProduct, AttemptWorkerFailure<E>>,
    ) -> Self {
        Self { queued, result }
    }

    /// Consumes the worker return into its linear token and classified result.
    pub fn into_parts(
        self,
    ) -> (
        QueuedAttempt,
        Result<AttemptExecutionProduct, AttemptWorkerFailure<E>>,
    ) {
        (self.queued, self.result)
    }
}

/// Failure while resolving, executing, or publishing one local attempt.
#[derive(Debug, thiserror::Error)]
pub enum RepositoryAttemptWorkerError<E> {
    /// Immutable campaign input or output publication failed validation.
    #[error(transparent)]
    Repository(#[from] CampaignRepositoryError),
    /// Immutable replay preparation exceeds the admitted execution resources.
    #[error("attempt execution resource refusal: {resource}")]
    ResourceRefusal {
        /// Stable resource category that refused preparation.
        resource: &'static str,
    },
    /// The execution-model adapter failed before publishing a completion.
    #[error("attempt execution model failed")]
    Model(#[source] E),
    /// The model returned a result for a different immutable execution basis.
    #[error("attempt execution model returned an incompatible result: {reason}")]
    IncompatibleResult {
        /// Stable fail-closed mismatch category.
        reason: &'static str,
    },
    /// The assignment exceeded its policy-keyed host safety deadline.
    #[error("attempt infrastructure host watchdog expired after {milliseconds} ms")]
    HostWatchdogExpired {
        /// Configured wall-clock ceiling for this assignment.
        milliseconds: u64,
    },
    /// The assignment's host safety timer could not be installed.
    #[error("install attempt infrastructure host watchdog: {0}")]
    HostWatchdogStart(#[source] std::io::Error),
}

/// Local worker that resolves campaign records and publishes immutable results.
pub struct RepositoryAttemptWorker<M> {
    store: CampaignExecutorStore,
    model: M,
    guest_selectable_diagnostics: GuestSelectableBoundaryDiagnosticRecorder,
}

impl<M> RepositoryAttemptWorker<M> {
    /// Creates a local worker over a repository and execution-model adapter.
    #[must_use]
    pub fn new(store: CampaignExecutorStore, model: M) -> Self {
        Self {
            store,
            model,
            guest_selectable_diagnostics: GuestSelectableBoundaryDiagnosticRecorder::default(),
        }
    }

    #[must_use]
    pub(crate) fn with_guest_selectable_boundary_diagnostics(
        mut self,
        diagnostics: GuestSelectableBoundaryDiagnosticRecorder,
    ) -> Self {
        self.guest_selectable_diagnostics = diagnostics;
        self
    }

    /// Returns the execution-model adapter for diagnostics and configuration.
    #[must_use]
    pub const fn model(&self) -> &M {
        &self.model
    }

    /// Returns mutable access to the execution-model adapter.
    #[must_use]
    pub fn model_mut(&mut self) -> &mut M {
        &mut self.model
    }
}

impl<M> RepositoryAttemptWorker<M>
where
    M: AttemptExecutionModel,
{
    /// Executes one accepted assignment and returns its immutable observation candidate.
    ///
    /// # Errors
    ///
    /// Returns [`RepositoryAttemptWorkerError`] when immutable input cannot be
    /// authenticated, model execution fails, the result names another basis,
    /// or candidate publication fails.
    pub fn execute(
        &mut self,
        queued: QueuedAttempt,
    ) -> AttemptWorkResult<RepositoryAttemptWorkerError<M::Error>> {
        let result = self.execute_borrowed(&queued);
        AttemptWorkResult { queued, result }
    }

    fn execute_borrowed(
        &mut self,
        queued: &QueuedAttempt,
    ) -> Result<AttemptExecutionProduct, AttemptWorkerFailure<RepositoryAttemptWorkerError<M::Error>>>
    {
        let input = self
            .resolve_input(queued.request())
            .map_err(repository_worker_failure)?;
        let capture_validation =
            capture_start_validation_reason(input.start(), queued.request().start_mode())
                .map_err(CampaignRepositoryError::from)
                .map_err(repository_worker_failure)?;
        if let Some(reason) = capture_validation {
            return Err(AttemptWorkerFailure::Terminal(
                RepositoryAttemptWorkerError::IncompatibleResult { reason },
            ));
        }
        let expected_scenario = ContentHash {
            bytes: input.lineage().scenario().as_hash().as_bytes(),
        };
        let host_watchdog_ms = match queued.request().retention_policy() {
            AttemptRetentionPolicyDisposition::Required(basis) => self
                .store
                .load_attempt_timeout_policy(
                    queued.request().lineage(),
                    queued.request().attempt(),
                    basis,
                )
                .map_err(repository_worker_failure)?
                .and_then(|policy| policy.host_completion_watchdog_ms()),
            AttemptRetentionPolicyDisposition::Disabled => None,
        };
        let mut context = AttemptExecutionContext::new(
            queued.request().resources(),
            queued.request().retention(),
            queued.cancellation().clone(),
            queued.checkpoint_request().clone(),
            queued.request().retention_policy(),
        )
        .with_start_mode(queued.request().start_mode())
        .with_runtime_basis(AttemptExecutionRuntimeBasis::new(
            crate::AttemptExecutionKey::for_request(queued.request()),
            queued.execution(),
        ))
        .with_execution_origin(queued.origin())
        .with_checkpoint_handoff(expected_scenario, queued.checkpoint_handoff().cloned())
        .with_guest_selectable_boundary_diagnostics(self.guest_selectable_diagnostics.clone());
        let mut host_watchdog = host_watchdog_ms
            .map(|milliseconds| {
                AssignmentHostWatchdogGuard::start(milliseconds, context.cancellation().clone())
                    .map_err(|error| {
                        AttemptWorkerFailure::Terminal(
                            RepositoryAttemptWorkerError::HostWatchdogStart(error),
                        )
                    })
            })
            .transpose()?;
        if let Some(watchdog) = &host_watchdog {
            context = context.with_host_watchdog(watchdog.state.clone());
        }
        context = context.install_selected_checkpoint(queued.take_selected_checkpoint());
        let product = self
            .model
            .execute(&input, &context)
            .map_err(|failure| map_worker_failure(failure, RepositoryAttemptWorkerError::Model));
        if let Some(selected) = context.take_selected_checkpoint() {
            queued.restore_selected_checkpoint(selected);
        }
        // Expiry wins even if guest work returned a candidate concurrently.
        let product = complete_host_watchdog(product, host_watchdog.as_mut(), host_watchdog_ms)?;
        match &product {
            AttemptExecutionProduct::PreparedSemantic(result) => {
                let candidate = result.observation();
                if queued.request().execution_scope()
                    != crucible_campaign::AttemptExecutionScope::Semantic
                {
                    return Err(AttemptWorkerFailure::Terminal(
                        RepositoryAttemptWorkerError::IncompatibleResult {
                            reason: "savepoint capture returned a semantic observation",
                        },
                    ));
                }
                if candidate.observation().attempt() != queued.request().attempt() {
                    return Err(AttemptWorkerFailure::Terminal(
                        RepositoryAttemptWorkerError::IncompatibleResult {
                            reason: "observation attempt differs from assignment",
                        },
                    ));
                }
                if candidate.child().scenario() != input.lineage().scenario()
                    || candidate.child().scenario_artifact() != input.lineage().scenario_content()
                {
                    return Err(AttemptWorkerFailure::Terminal(
                        RepositoryAttemptWorkerError::IncompatibleResult {
                            reason: "child configuration differs from assignment lineage",
                        },
                    ));
                }
            }
            AttemptExecutionProduct::ExactCheckpoint(checkpoint) => {
                if !queued.checkpoint_request().is_requested() {
                    return Err(AttemptWorkerFailure::Terminal(
                        RepositoryAttemptWorkerError::IncompatibleResult {
                            reason: "execution returned an unsolicited exact checkpoint",
                        },
                    ));
                }
                if checkpoint.scenario() != expected_scenario {
                    return Err(AttemptWorkerFailure::Terminal(
                        RepositoryAttemptWorkerError::IncompatibleResult {
                            reason: "exact checkpoint differs from assignment scenario",
                        },
                    ));
                }
            }
        }

        Ok(product)
    }

    fn resolve_input(
        &self,
        request: &SubmitAttemptRequest,
    ) -> Result<AttemptExecutionInput, CampaignRepositoryError> {
        resolve_attempt_execution_input_with_resources(
            &self.store,
            crate::AttemptExecutionKey::for_request(request),
            request.resources(),
        )
    }
}

pub(super) fn complete_host_watchdog<T, E>(
    result: Result<T, AttemptWorkerFailure<RepositoryAttemptWorkerError<E>>>,
    watchdog: Option<&mut AssignmentHostWatchdogGuard>,
    milliseconds: Option<u64>,
) -> Result<T, AttemptWorkerFailure<RepositoryAttemptWorkerError<E>>> {
    if watchdog.is_some_and(AssignmentHostWatchdogGuard::stop) {
        return Err(AttemptWorkerFailure::Terminal(
            RepositoryAttemptWorkerError::HostWatchdogExpired {
                milliseconds: milliseconds.unwrap_or_default(),
            },
        ));
    }
    result
}

pub(super) fn capture_start_validation_reason(
    start: &ResolvedAttemptStart,
    start_mode: AttemptStartMode,
) -> Result<Option<&'static str>, crucible_campaign::CampaignCodecError> {
    match start_mode {
        AttemptStartMode::Execute => Ok(None),
        AttemptStartMode::CaptureMaterializedStart { configuration } => {
            let ResolvedAttemptStart::Discover {
                configuration: resolved,
            } = start
            else {
                return Ok(Some(
                    "materialized-start capture requires a discovery attempt",
                ));
            };
            if resolved.id()? != configuration {
                return Ok(Some(
                    "materialized-start capture configuration differs from resolved discovery start",
                ));
            }
            Ok(None)
        }
        AttemptStartMode::SavepointCapture { configuration, .. } => {
            let resolved = start.configuration();
            if resolved.id()? != configuration {
                return Ok(Some(
                    "savepoint capture configuration differs from resolved attempt start",
                ));
            }
            Ok(None)
        }
        AttemptStartMode::SelectedSavepoint { .. } => {
            if matches!(start, ResolvedAttemptStart::AfterAttempt { .. }) {
                Ok(None)
            } else {
                Ok(Some(
                    "selected-savepoint start requires a continuation attempt",
                ))
            }
        }
    }
}

impl<M> LocalAttemptWorker for RepositoryAttemptWorker<M>
where
    M: AttemptExecutionModel,
{
    type Error = RepositoryAttemptWorkerError<M::Error>;

    fn execute(&mut self, queued: QueuedAttempt) -> AttemptWorkResult<Self::Error> {
        RepositoryAttemptWorker::execute(self, queued)
    }

    fn reconcile_execution(
        &mut self,
        disposition: AttemptExecutionDisposition,
    ) -> Result<AttemptExecutionReconciliationStep, AttemptWorkerFailure<Self::Error>> {
        self.model
            .reconcile_execution(disposition)
            .map_err(|failure| map_worker_failure(failure, RepositoryAttemptWorkerError::Model))
    }
}

fn map_worker_failure<E, F, M>(failure: AttemptWorkerFailure<E>, map: M) -> AttemptWorkerFailure<F>
where
    M: Fn(E) -> F,
{
    match failure {
        AttemptWorkerFailure::Retryable(error) => AttemptWorkerFailure::Retryable(map(error)),
        AttemptWorkerFailure::Canceled(error) => AttemptWorkerFailure::Canceled(map(error)),
        AttemptWorkerFailure::Terminal(error) => AttemptWorkerFailure::Terminal(map(error)),
    }
}

fn repository_worker_failure<E>(
    error: CampaignRepositoryError,
) -> AttemptWorkerFailure<RepositoryAttemptWorkerError<E>> {
    if matches!(
        error,
        CampaignRepositoryError::InvalidRequest {
            reason: "selected-origin-resident-limit-cannot-load-one-artifact"
                | "attempt-origin-artifacts-exceed-resource-limit"
        }
    ) {
        return AttemptWorkerFailure::Terminal(RepositoryAttemptWorkerError::ResourceRefusal {
            resource: "selected-origin-resident-bytes",
        });
    }
    let error = RepositoryAttemptWorkerError::Repository(error);
    match &error {
        RepositoryAttemptWorkerError::Repository(repository)
            if repository.executor_rejection() == ExecutorRejection::UnavailableInput =>
        {
            AttemptWorkerFailure::Retryable(error)
        }
        RepositoryAttemptWorkerError::Repository(_)
        | RepositoryAttemptWorkerError::Model(_)
        | RepositoryAttemptWorkerError::ResourceRefusal { .. }
        | RepositoryAttemptWorkerError::IncompatibleResult { .. }
        | RepositoryAttemptWorkerError::HostWatchdogExpired { .. }
        | RepositoryAttemptWorkerError::HostWatchdogStart(_) => {
            AttemptWorkerFailure::Terminal(error)
        }
    }
}
