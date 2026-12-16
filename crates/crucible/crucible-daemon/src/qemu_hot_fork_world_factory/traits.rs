//! Whole-world hot-fork lifecycle factory traits, adapters, configuration, and errors.

use std::path::PathBuf;
use std::sync::Arc;

use crucible_engine::SchedulerError;
use crucible_qemu_host::{QemuAsyncDriverPolicy, QemuShutdownPolicy, QemuVmRealizationError};

use crate::qemu_campaign_lifecycle::{
    QemuFreshScenarioResourceError, QemuObservedFreshAttemptLifecycle,
    QemuObservedFreshAttemptLifecycleFactory, QemuObservedFreshAttemptLifecycleFactoryError,
};
use crate::{
    AttemptExecutionContext, AttemptExecutionDisposition, AttemptExecutionReconciliationStep,
    AttemptWorkerFailure, CrucibleAttemptExecution, ExactCheckpointStore,
    QemuAttemptProcessResourceGuard, QemuAttemptResourceGuardFactory,
    QemuFreshAttemptLifecycleOwner, QemuHotForkWorldAuxiliaryResourceBroker,
    QemuProductionHotForkWorldLifecycle,
};

use super::runner::AttemptWorkerFailureExt;
use super::source_provider::QemuHotForkSourceWorldKeyError;

/// Result of attempting retained-source lifecycle construction.
pub(crate) enum QemuHotForkWorldLifecycleStart<L> {
    /// The exact source world is unavailable or requires another capability.
    Declined,
    /// A complete adopted production lifecycle is ready at the requested start.
    Started(L),
}

/// Factory boundary used by the whole-world execution runner.
pub trait QemuHotForkWorldLifecycleFactory {
    /// Whole-world lifecycle retained through semantic reconciliation.
    type Lifecycle: QemuHotForkWorldLifecycleOwner;
    /// Provider, resource, launch, or lifecycle-construction failure.
    type Error;

    /// Tries to construct an exact hot-fork lifecycle for one attempt.
    ///
    /// # Errors
    ///
    /// Returns a classified failure only after every created child authority was
    /// retained by the returned lifecycle or transferred to quarantine.
    fn try_start(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Result<QemuHotForkWorldLifecycleStart<Self::Lifecycle>, AttemptWorkerFailure<Self::Error>>;

    /// Restores the source from a completely reconciled lifecycle.
    ///
    /// # Errors
    ///
    /// Returns the lifecycle with all live process and resource ownership when
    /// complete source ownership cannot be recovered. Reaped modeled-channel
    /// loans may already have been released after final reconciliation.
    fn recover(&mut self, lifecycle: Self::Lifecycle) -> Result<(), Self::Lifecycle>;

    /// Transfers an incomplete lifecycle to process-lifetime quarantine.
    fn quarantine(&mut self, lifecycle: Self::Lifecycle);

    /// Attempts to promote a settled `NextChoice` hot-fork child lifecycle into
    /// a descendant template instead of shutting it down.
    ///
    /// Default implementations decline and return `lifecycle` unchanged so
    /// ordinary teardown and source recovery proceed.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if evidence completion fails after promotion.
    fn try_promote_decision_point(
        &mut self,
        lifecycle: Self::Lifecycle,
        _input: &CrucibleAttemptExecution,
        _context: &AttemptExecutionContext,
        _configuration: &crucible_engine::Configuration,
    ) -> Result<
        crate::qemu_campaign_lifecycle::QemuDecisionPointPromotion<Self::Lifecycle>,
        SchedulerError,
    > {
        Ok(crate::qemu_campaign_lifecycle::QemuDecisionPointPromotion::Declined(lifecycle))
    }

    /// Reconciles any staged descendant promotion after durable publication.
    fn reconcile_promoted_decision_point(&mut self, _disposition: AttemptExecutionDisposition) {}

    /// Retires any un-reconciled staged descendant promotion on quarantine or drop.
    fn quarantine_promoted_decision_point(&mut self) {}
}

/// Runner-owned operations beyond ordinary modeled lifecycle execution.
pub(crate) trait QemuHotForkWorldLifecycleOwner:
    QemuFreshAttemptLifecycleOwner + Sized
{
    /// Returns the exact supervisor execution incarnation.
    #[must_use]
    fn runtime_basis(&self) -> crate::AttemptExecutionRuntimeBasis;

    /// Projects the already-materialized start boundary.
    ///
    /// # Errors
    ///
    /// Returns a scheduler error when complete start evidence is unavailable.
    fn start_materialization(&self)
    -> Result<crate::QemuFreshStartMaterialization, SchedulerError>;

    /// Advances one bounded post-publication reconciliation operation.
    ///
    /// # Errors
    ///
    /// Returns a lifecycle error while retaining retry or quarantine authority.
    fn reconcile_execution_disposition(
        &mut self,
        disposition: AttemptExecutionDisposition,
    ) -> Result<AttemptExecutionReconciliationStep, crucible_control_api::LifecycleApiError>;
}

impl<G> QemuHotForkWorldLifecycleOwner for QemuProductionHotForkWorldLifecycle<G>
where
    G: QemuAttemptProcessResourceGuard,
{
    fn runtime_basis(&self) -> crate::AttemptExecutionRuntimeBasis {
        QemuProductionHotForkWorldLifecycle::runtime_basis(self)
    }

    fn start_materialization(
        &self,
    ) -> Result<crate::QemuFreshStartMaterialization, SchedulerError> {
        QemuProductionHotForkWorldLifecycle::start_materialization(self)
    }

    fn reconcile_execution_disposition(
        &mut self,
        disposition: AttemptExecutionDisposition,
    ) -> Result<AttemptExecutionReconciliationStep, crucible_control_api::LifecycleApiError> {
        QemuProductionHotForkWorldLifecycle::reconcile_execution_disposition(self, disposition)
    }
}

impl<L> QemuHotForkWorldLifecycleOwner for QemuObservedFreshAttemptLifecycle<L>
where
    L: QemuHotForkWorldLifecycleOwner,
{
    fn runtime_basis(&self) -> crate::AttemptExecutionRuntimeBasis {
        self.lifecycle().runtime_basis()
    }

    fn start_materialization(
        &self,
    ) -> Result<crate::QemuFreshStartMaterialization, SchedulerError> {
        self.lifecycle().start_materialization()
    }

    fn reconcile_execution_disposition(
        &mut self,
        disposition: AttemptExecutionDisposition,
    ) -> Result<AttemptExecutionReconciliationStep, crucible_control_api::LifecycleApiError> {
        self.lifecycle_mut()
            .reconcile_execution_disposition(disposition)
    }
}

impl<F> QemuHotForkWorldLifecycleFactory for QemuObservedFreshAttemptLifecycleFactory<F>
where
    F: QemuHotForkWorldLifecycleFactory,
{
    type Lifecycle = QemuObservedFreshAttemptLifecycle<F::Lifecycle>;
    type Error = QemuObservedFreshAttemptLifecycleFactoryError<F::Error>;

    fn try_start(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Result<QemuHotForkWorldLifecycleStart<Self::Lifecycle>, AttemptWorkerFailure<Self::Error>>
    {
        let fingerprint_nodes = self
            .prepare_observation(input.scenario())
            .map_err(|failure| {
                failure.map(QemuObservedFreshAttemptLifecycleFactoryError::Evidence)
            })?;
        let started = self
            .inner_mut()
            .try_start(input, context)
            .map_err(|failure| failure.map(QemuObservedFreshAttemptLifecycleFactoryError::Inner))?;

        Ok(match started {
            QemuHotForkWorldLifecycleStart::Declined => QemuHotForkWorldLifecycleStart::Declined,
            QemuHotForkWorldLifecycleStart::Started(lifecycle) => {
                if let Ok(materialization) = lifecycle.start_materialization() {
                    let (event_log, _, completed_quanta, frontier, _, _) =
                        materialization.into_parts();
                    self.evidence()
                        .seed_prefix(completed_quanta, frontier, &event_log)
                        .map_err(|error| {
                            AttemptWorkerFailure::Terminal(
                                QemuObservedFreshAttemptLifecycleFactoryError::Evidence(error),
                            )
                        })?;
                }
                QemuHotForkWorldLifecycleStart::Started(self.observe(lifecycle, fingerprint_nodes))
            }
        })
    }

    fn recover(&mut self, lifecycle: Self::Lifecycle) -> Result<(), Self::Lifecycle> {
        let (lifecycle, fingerprint_nodes, evidence) = lifecycle.into_recovery_parts();

        self.inner_mut().recover(lifecycle).map_err(|lifecycle| {
            QemuObservedFreshAttemptLifecycle::new(lifecycle, fingerprint_nodes, evidence)
        })
    }

    fn quarantine(&mut self, lifecycle: Self::Lifecycle) {
        let (lifecycle, _, _) = lifecycle.into_recovery_parts();
        self.inner_mut().quarantine(lifecycle);
    }

    fn try_promote_decision_point(
        &mut self,
        mut lifecycle: Self::Lifecycle,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
        configuration: &crucible_engine::Configuration,
    ) -> Result<
        crate::qemu_campaign_lifecycle::QemuDecisionPointPromotion<Self::Lifecycle>,
        SchedulerError,
    > {
        let resolved_effect_trace = lifecycle.lifecycle().resolved_effect_trace()?;
        let terminal_fingerprints = lifecycle.take_staged_terminal_fingerprints();
        let (inner, fingerprint_nodes, evidence) = lifecycle.into_recovery_parts();
        match self
            .inner_mut()
            .try_promote_decision_point(inner, input, context, configuration)?
        {
            crate::qemu_campaign_lifecycle::QemuDecisionPointPromotion::Promoted => {
                QemuObservedFreshAttemptLifecycle::<F::Lifecycle>::complete_evidence_for_promotion(
                    &evidence,
                    resolved_effect_trace,
                    terminal_fingerprints,
                )?;
                Ok(crate::qemu_campaign_lifecycle::QemuDecisionPointPromotion::Promoted)
            }
            crate::qemu_campaign_lifecycle::QemuDecisionPointPromotion::Declined(inner) => {
                let mut observed =
                    QemuObservedFreshAttemptLifecycle::new(inner, fingerprint_nodes, evidence);
                observed.restore_staged_terminal_fingerprints(terminal_fingerprints);
                Ok(crate::qemu_campaign_lifecycle::QemuDecisionPointPromotion::Declined(observed))
            }
        }
    }

    fn reconcile_promoted_decision_point(&mut self, disposition: AttemptExecutionDisposition) {
        self.inner_mut()
            .reconcile_promoted_decision_point(disposition);
    }

    fn quarantine_promoted_decision_point(&mut self) {
        self.inner_mut().quarantine_promoted_decision_point();
    }
}

/// Concrete source-world and target-resource lifecycle factory.
pub(crate) struct QemuProductionHotForkWorldLifecycleFactory<S, R>
where
    R: QemuAttemptResourceGuardFactory,
    R::Guard: QemuAttemptProcessResourceGuard,
{
    pub(super) sources: S,
    pub(super) resources: R,
    pub(super) auxiliary_resources: Option<QemuHotForkWorldAuxiliaryResourceBroker<R::Guard>>,
    pub(super) terminal_checkpoints: Option<Arc<ExactCheckpointStore>>,
    pub(super) run_state_root: PathBuf,
    pub(super) shutdown_policy: QemuShutdownPolicy,
    pub(super) async_policy: QemuAsyncDriverPolicy,
    #[cfg(test)]
    pub(super) node_launch_nanoseconds: Vec<(String, u64)>,
}

impl<S, R> QemuProductionHotForkWorldLifecycleFactory<S, R>
where
    R: QemuAttemptResourceGuardFactory,
    R::Guard: QemuAttemptProcessResourceGuard,
{
    /// Creates a production whole-world factory from its linear authorities.
    #[must_use]
    pub fn new(
        sources: S,
        resources: R,
        run_state_root: impl Into<PathBuf>,
        shutdown_policy: QemuShutdownPolicy,
        async_policy: QemuAsyncDriverPolicy,
    ) -> Self {
        Self {
            sources,
            resources,
            auxiliary_resources: None,
            terminal_checkpoints: None,
            run_state_root: run_state_root.into(),
            shutdown_policy,
            async_policy,
            #[cfg(test)]
            node_launch_nanoseconds: Vec::new(),
        }
    }

    /// Selects the campaign store used for recoverable terminal restarts.
    #[must_use]
    pub(crate) fn with_terminal_checkpoints(
        mut self,
        checkpoints: Arc<ExactCheckpointStore>,
    ) -> Self {
        self.terminal_checkpoints = Some(checkpoints);
        self
    }

    /// Returns per-node production launch latency from the most recent attempt.
    #[cfg(test)]
    pub(crate) fn node_launch_nanoseconds(&self) -> &[(String, u64)] {
        &self.node_launch_nanoseconds
    }

    /// Binds private post-shutdown lifecycles to the retained aggregate guard.
    #[must_use]
    pub(crate) fn with_auxiliary_resources(
        mut self,
        auxiliary_resources: QemuHotForkWorldAuxiliaryResourceBroker<R::Guard>,
    ) -> Self {
        self.auxiliary_resources = Some(auxiliary_resources);
        self
    }

    /// Borrows the underlying source-world provider mutably.
    pub(crate) fn sources_mut(&mut self) -> &mut S {
        &mut self.sources
    }
}

/// Failure while constructing one complete production hot-fork world.
#[derive(Debug, thiserror::Error)]
pub(crate) enum QemuProductionHotForkWorldLifecycleFactoryError<P> {
    /// The source provider could not complete exact checkout.
    #[error("check out production hot-fork source world")]
    SourceProvider(#[source] P),
    /// The attempt could not produce one exact retained-source lookup key.
    #[error("authenticate production hot-fork source-world key")]
    SourceKey(#[source] QemuHotForkSourceWorldKeyError),
    /// The supervisor omitted its exact runtime incarnation.
    #[error("production hot-fork world requires an exact worker runtime basis")]
    MissingRuntimeBasis,
    /// The complete target World exceeds the admitted attempt resources.
    #[error("admit production hot-fork target World resources: {0}")]
    ScenarioResources(#[source] QemuFreshScenarioResourceError),
    /// The target resource guard could not be installed.
    #[error("install production hot-fork target resources: {0}")]
    Resource(#[source] QemuVmRealizationError),
    /// The installed guard differs from the admitted attempt contract.
    #[error("production hot-fork target guard differs from the admitted attempt contract")]
    ResourceContractMismatch,
    /// The checked-out source contradicted its exact configuration or roster.
    #[error("authenticate production hot-fork source world: {0}")]
    Source(String),
    /// One child launch or atomic assembly phase failed.
    #[error("assemble production hot-fork child world: {0}")]
    Assembly(String),
    /// The complete child world could not enter the production lifecycle.
    #[error("install production hot-fork lifecycle: {0}")]
    Lifecycle(#[source] crucible_control_api::LifecycleApiError),
}
