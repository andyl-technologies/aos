//! Packaged retained-source composition, routing, and lifecycle ownership.

use std::collections::BTreeMap;
use std::error::Error as _;
use std::io::Write;
use std::sync::Arc;

use crucible_campaign::{
    CampaignLineageId, ExecutionRetentionIntent, ExecutorCompatibilityProfile, ScenarioArtifactId,
};
use crucible_qemu_host::{LinuxQemuHotForkChildProcessAuthority, QemuHotForkChildProcessOwner};

use crate::qemu_campaign_lifecycle::{
    QemuAttemptExecutionEvidence, QemuObservedFreshAttemptLifecycleFactory,
};
use crate::qemu_hot_fork_world_factory::{AttemptWorkerFailureExt, QemuHotForkSourceWorldProvider};
use crate::{
    AttemptExecutionContext, AuthenticatedHotCheckpointDemotionError,
    AuthenticatedHotCheckpointDemotionSink, ComposedQemuAttemptResourceGuardFactory,
    CrucibleAttemptExecution, DirectoryHotCheckpointFallbackRetentionStore, ExactCheckpointStore,
    ExecutionCancellation, ExecutionCheckpointRequest, HotCheckpointFallback,
    HotCheckpointHotnessSignals, ManagedQemuHotForkAuthenticatedAdmissionError,
    ManagedQemuHotForkAuthenticatedAdmissionFailure, ManagedQemuHotForkSourceWorldAdmissionError,
    ManagedQemuHotForkSourceWorldPool, ProductionBakedGenesisCheckpoint,
    ProductionBakedGenesisReplayCatalogFactory, ProductionCheckpointPromotionWorker,
    ProductionQemuHotForkSourceFactory, ProductionVmLifecycleConfig,
    QemuAttemptHostResourceFactory, QemuAttemptHostResourceOwner, QemuAttemptProcessResourceGuard,
    QemuAttemptProductionVmLifecycleFactory, QemuAttemptResourceGuardFactory,
    QemuFreshExecutionRunner, QemuFreshModeledDriver, QemuHotCheckpointFallbackAuthenticationError,
    QemuHotCheckpointFallbackAuthenticator, QemuHotForkSourceWorldBoundary,
    QemuHotForkSourceWorldDemoter, QemuHotForkSourceWorldDemotionError, QemuHotForkSourceWorldKey,
    QemuHotForkSourceWorldLease, QemuHotForkWorldExecutionRunner,
    QemuProductionHotForkWorldLifecycleFactory, SharedManagedQemuHotForkSourceWorldPool,
    SharedManagedQemuHotForkSourceWorldShutdownError, SharedQemuAttemptHostResourceFactory,
    SharedQemuHotForkSourceWorldProvider, SharedQemuHotForkSourceWorldProviderError,
};

use super::status::PackagedStatusHotForkFactory;
use super::*;

pub(crate) enum PackagedQemuInitialExecutionRunner<H, F> {
    HotFork(H),
    Fresh(F),
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum PackagedQemuInitialExecutionRunnerError<H, F> {
    #[error("packaged hot-first QEMU execution failed")]
    HotFork(#[source] H),
    #[error("packaged fresh QEMU execution failed")]
    Fresh(#[source] F),
}

pub(super) type PackagedQemuHotForkDemotionError = AuthenticatedHotCheckpointDemotionError<
    QemuHotCheckpointFallbackAuthenticationError,
    QemuHotForkSourceWorldDemotionError,
>;

/// Complete retained-source shutdown failure report for a packaged executor.
pub type PackagedQemuHotForkSourceShutdownError =
    SharedManagedQemuHotForkSourceWorldShutdownError<PackagedQemuHotForkDemotionError>;

pub(super) trait PackagedQemuHotForkSourceOwner: Send {
    fn orderly_shutdown(&self) -> Result<(), PackagedQemuHotForkSourceShutdownError>;

    fn demote_published_boundaries(&self) -> Result<usize, PackagedQemuHotForkSourceShutdownError>;

    fn retention_admin(&self) -> Arc<dyn crate::HotCheckpointFallbackRetentionAdmin>;
}

struct ConcretePackagedQemuHotForkSourceOwner<D, R>
where
    D: crate::HotCheckpointTemplateDemotionSink<crate::ManagedQemuHotForkSourceWorld>
        + Send
        + 'static,
    D::Error: std::fmt::Debug,
    R: crate::HotCheckpointFallbackRetentionStore + Send + 'static,
{
    pool: SharedManagedQemuHotForkSourceWorldPool<D, R>,
    retention: Arc<dyn crate::HotCheckpointFallbackRetentionAdmin>,
}

impl<D, R> PackagedQemuHotForkSourceOwner for ConcretePackagedQemuHotForkSourceOwner<D, R>
where
    D: crate::HotCheckpointTemplateDemotionSink<
            crate::ManagedQemuHotForkSourceWorld,
            Error = PackagedQemuHotForkDemotionError,
        > + Send
        + 'static,
    R: crate::HotCheckpointFallbackRetentionStore + Send + 'static,
{
    fn orderly_shutdown(&self) -> Result<(), PackagedQemuHotForkSourceShutdownError> {
        self.pool
            .orderly_shutdown()
            .map(|_demotions| ())
            .inspect_err(|error| {
                if let SharedManagedQemuHotForkSourceWorldShutdownError::Sources(sources) = error {
                    for (key, failure) in sources.failures().iter().take(8) {
                        let mut stderr = std::io::stderr().lock();
                        report_shutdown_cause(&mut stderr, key, 0, failure);
                        let mut cause = failure.source();
                        for depth in 1..4 {
                            let Some(current) = cause else {
                                break;
                            };
                            report_shutdown_cause(&mut stderr, key, depth, current);
                            cause = current.source();
                        }
                    }
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "CRUCIBLE-HOT-FORK-SHUTDOWN-V1 failed_sources={} omitted_sources={}",
                        sources.failures().len(),
                        sources.failures().len().saturating_sub(8),
                    );
                }
            })
    }

    fn demote_published_boundaries(&self) -> Result<usize, PackagedQemuHotForkSourceShutdownError> {
        self.pool
            .demote_published_boundaries()
            .map(|demotions| demotions.len())
    }

    fn retention_admin(&self) -> Arc<dyn crate::HotCheckpointFallbackRetentionAdmin> {
        Arc::clone(&self.retention)
    }
}

/// Writes bounded cause detail without replacing the typed shutdown failure.
fn report_shutdown_cause(
    output: &mut impl Write,
    key: &impl std::fmt::Debug,
    depth: usize,
    cause: &(impl std::fmt::Display + ?Sized),
) {
    let message = cause.to_string().chars().take(256).collect::<String>();
    let _ = writeln!(
        output,
        "CRUCIBLE-HOT-FORK-SHUTDOWN-V1 source_key={key:?} depth={depth} cause_prefix={message:?}"
    );
}

impl<D, R> Drop for ConcretePackagedQemuHotForkSourceOwner<D, R>
where
    D: crate::HotCheckpointTemplateDemotionSink<crate::ManagedQemuHotForkSourceWorld>
        + Send
        + 'static,
    D::Error: std::fmt::Debug,
    R: crate::HotCheckpointFallbackRetentionStore + Send + 'static,
{
    fn drop(&mut self) {
        let _ = self.pool.orderly_shutdown();
    }
}

type SharedHotForkAnchorCatalog =
    Arc<std::sync::Mutex<crate::qemu_hot_fork_world::HotForkAnchorCatalog>>;

/// Wraps source-world demotion to evict retired coordinates from the shared anchor catalog.
struct CatalogTrackingHotForkSourceWorldDemoter {
    inner: QemuHotForkSourceWorldDemoter,
    anchors: SharedHotForkAnchorCatalog,
}

impl crate::HotCheckpointSourceDemoter<crate::ManagedQemuHotForkSourceWorld>
    for CatalogTrackingHotForkSourceWorldDemoter
{
    type Error = QemuHotForkSourceWorldDemotionError;

    fn demote_source(
        &mut self,
        world: crate::ManagedQemuHotForkSourceWorld,
        plan: crate::HotCheckpointPlannedDemotion,
    ) -> Result<
        (),
        crate::HotCheckpointTemplateDemotionFailure<
            crate::ManagedQemuHotForkSourceWorld,
            Self::Error,
        >,
    > {
        let key = world.key().clone();
        let result = self.inner.demote_source(world, plan);
        if result.is_ok() {
            remove_anchor_for_key(&self.anchors, &key);
        }
        result
    }
}

fn register_canonical_basis_anchor(
    anchors: &SharedHotForkAnchorCatalog,
    basis: &crate::AuthenticatedQemuHotForkSourceBasis,
) {
    let node_ids = basis
        .scenario()
        .world()
        .vm_nodes()
        .iter()
        .map(|node| node.id.clone())
        .collect::<Vec<_>>();
    let Ok(anchor) = crate::qemu_hot_fork_world::HotForkAnchorRoot::new(
        basis.lineage_id(),
        basis.source().clone(),
        QemuHotForkSourceWorldBoundary::CanonicalGenesis,
        crate::vm_lifecycle::StateRootV0::from_hash(basis.source().id()),
        node_ids,
    ) else {
        return;
    };
    if let Ok(mut guard) = anchors.lock() {
        guard.register(anchor);
    }
}

fn register_anchor_from_lease(
    anchors: &SharedHotForkAnchorCatalog,
    key: &QemuHotForkSourceWorldKey,
    lease: &QemuHotForkSourceWorldLease,
) {
    let lineage = key.template_key().lineage();
    if anchors.lock().is_ok_and(|guard| {
        guard.contains_boundary(lineage, key.scenario(), key.configuration(), key.boundary())
    }) {
        return;
    }

    let source_owner = lease.source_owner();
    let Ok(source) = source_owner.lock() else {
        return;
    };
    let Ok(anchor) = crate::qemu_hot_fork_world::HotForkAnchorRoot::from_continuation(
        lineage,
        source.continuation(),
        key.boundary(),
    ) else {
        return;
    };
    drop(source);

    if let Ok(mut guard) = anchors.lock() {
        guard.register(anchor);
    }
}

fn remove_anchor_for_key(anchors: &SharedHotForkAnchorCatalog, key: &QemuHotForkSourceWorldKey) {
    if let Ok(mut guard) = anchors.lock() {
        guard.remove_if_boundary(
            key.template_key().lineage(),
            key.scenario(),
            key.configuration(),
            key.boundary(),
        );
    }
}

struct PackagedDemandedQemuHotForkSourceProvider<D, R, G>
where
    D: crate::HotCheckpointTemplateDemotionSink<crate::ManagedQemuHotForkSourceWorld>,
    R: crate::HotCheckpointFallbackRetentionStore,
{
    pool: SharedManagedQemuHotForkSourceWorldPool<D, R>,
    provider: SharedQemuHotForkSourceWorldProvider<D, R>,
    checkpoints: Arc<ExactCheckpointStore>,
    factories: BTreeMap<CampaignLineageId, ProductionQemuHotForkSourceFactory<G>>,
    signals: HotCheckpointHotnessSignals,
    anchors: SharedHotForkAnchorCatalog,
}

impl<D, R, G> crate::qemu_hot_fork_world_factory::source_world_provider_sealed::Sealed
    for PackagedDemandedQemuHotForkSourceProvider<D, R, G>
where
    D: crate::HotCheckpointTemplateDemotionSink<crate::ManagedQemuHotForkSourceWorld>,
    R: crate::HotCheckpointFallbackRetentionStore,
{
}

#[derive(Debug, thiserror::Error)]
enum PackagedDemandedQemuHotForkSourceProviderError {
    #[error(transparent)]
    Pool(#[from] SharedQemuHotForkSourceWorldProviderError),
    #[error("restore demanded exact hot-fork source: {diagnostic}")]
    Capture {
        class: crucible_engine::SchedulerOperationalFailureClass,
        diagnostic: String,
    },
    #[error("shared source-world pool lock is poisoned during exact admission")]
    AdmissionPoisoned,
    #[error("admit demanded exact hot-fork source")]
    Admission(
        #[source]
        Box<ManagedQemuHotForkAuthenticatedAdmissionError<PackagedQemuHotForkDemotionError>>,
    ),
    #[error("retire exact hot-fork source after binding rejection: {binding}")]
    BindingCleanup {
        binding: Box<
            crate::managed_qemu_hot_fork_source_world_pool::ManagedQemuHotForkSourceWorldBindingError,
        >,
        #[source]
        retirement: Box<crucible_control_api::LifecycleApiError>,
    },
    #[error("retain demanded exact hot-fork fallback")]
    Retention(
        #[source]
        Box<
            crate::managed_qemu_hot_fork_source_world_pool::SharedManagedQemuHotForkColdRetentionError<
                PackagedQemuHotForkDemotionError,
            >,
        >,
    ),
    #[error("retire declined demanded exact hot-fork source")]
    Retirement(#[source] crucible_control_api::LifecycleApiError),
}

impl<D, R, G> QemuHotForkSourceWorldProvider for PackagedDemandedQemuHotForkSourceProvider<D, R, G>
where
    D: crate::HotCheckpointTemplateDemotionSink<
            crate::ManagedQemuHotForkSourceWorld,
            Error = PackagedQemuHotForkDemotionError,
        > + Send,
    R: crate::HotCheckpointFallbackRetentionStore + Send,
    G: QemuAttemptResourceGuardFactory,
    G::Guard: QemuAttemptProcessResourceGuard + Send + 'static,
{
    type Error = PackagedDemandedQemuHotForkSourceProviderError;

    fn checkout(
        &mut self,
        key: &QemuHotForkSourceWorldKey,
    ) -> Result<Option<QemuHotForkSourceWorldLease>, Self::Error> {
        let checked_out = self.provider.checkout(key).map_err(Self::Error::from)?;
        if let Some(lease) = &checked_out {
            register_anchor_from_lease(&self.anchors, key, lease);
        }
        Ok(checked_out)
    }

    fn checkout_for_attempt(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
        key: &QemuHotForkSourceWorldKey,
    ) -> Result<Option<QemuHotForkSourceWorldLease>, Self::Error> {
        if let Some(source) = self.provider.checkout(key)? {
            register_anchor_from_lease(&self.anchors, key, &source);
            return Ok(Some(source));
        }
        let QemuHotForkSourceWorldBoundary::ExactCheckpoint(checkpoint) = key.boundary() else {
            remove_anchor_for_key(&self.anchors, key);
            return Ok(None);
        };
        // Speculative catalog lookups for unpinned executions must not invoke cold
        // exact capture without supervisor authorization; prune the stale entry and
        // decline cleanly so the router can fall back.
        if context.execution_origin().checkpoint() != Some(checkpoint)
            && !context.selected_checkpoint_authorizes(checkpoint)
        {
            remove_anchor_for_key(&self.anchors, key);
            return Ok(None);
        }
        let lineage = key.template_key().lineage();
        let Some(factory) = self.factories.get_mut(&lineage) else {
            return Ok(None);
        };
        let Some(source) = factory
            .capture_exact(&self.checkpoints, input, context)
            .map_err(|source| {
                let class = source.failure_class(context.cancellation().is_canceled());
                let diagnostic = source.to_string();
                drop(source);
                Self::Error::Capture { class, diagnostic }
            })?
        else {
            return Ok(None);
        };

        match self
            .pool
            .admit_authenticated_exact_source(source, self.signals)
        {
            Ok(_commit) => {
                let checked_out = self.provider.checkout(key).map_err(Self::Error::from)?;
                if let Some(lease) = &checked_out {
                    register_anchor_from_lease(&self.anchors, key, lease);
                }
                Ok(checked_out)
            }
            Err(
                crate::managed_qemu_hot_fork_source_world_pool::SharedManagedQemuHotForkExactAdmissionFailure::Poisoned,
            ) => Err(Self::Error::AdmissionPoisoned),
            Err(
                crate::managed_qemu_hot_fork_source_world_pool::SharedManagedQemuHotForkExactAdmissionFailure::Admission(
                    failure,
                ),
            ) => self.reconcile_exact_admission_failure(key, checkpoint, failure),
        }
    }

    fn restore(&mut self, source: QemuHotForkSourceWorldLease) {
        self.provider.restore(source);
    }

    fn abandon(&mut self) {
        self.provider.abandon();
    }

    fn failure_class(error: &Self::Error) -> crucible_engine::SchedulerOperationalFailureClass {
        match error {
            Self::Error::Capture { class, .. } => *class,
            Self::Error::Pool(_) | Self::Error::AdmissionPoisoned | Self::Error::Retention(_) => {
                crucible_engine::SchedulerOperationalFailureClass::Retryable
            }
            Self::Error::Admission(_)
            | Self::Error::BindingCleanup { .. }
            | Self::Error::Retirement(_) => {
                crucible_engine::SchedulerOperationalFailureClass::Terminal
            }
        }
    }
}

impl<D, R, G> PackagedDemandedQemuHotForkSourceProvider<D, R, G>
where
    D: crate::HotCheckpointTemplateDemotionSink<
            crate::ManagedQemuHotForkSourceWorld,
            Error = PackagedQemuHotForkDemotionError,
        > + Send,
    R: crate::HotCheckpointFallbackRetentionStore + Send,
{
    fn reconcile_exact_admission_failure(
        &mut self,
        key: &QemuHotForkSourceWorldKey,
        checkpoint: crucible_campaign::ExactCheckpointId,
        failure: ManagedQemuHotForkAuthenticatedAdmissionFailure<PackagedQemuHotForkDemotionError>,
    ) -> Result<Option<QemuHotForkSourceWorldLease>, PackagedDemandedQemuHotForkSourceProviderError>
    {
        let failure = match failure {
            ManagedQemuHotForkAuthenticatedAdmissionFailure::Binding(failure) => {
                let (source, error) = failure.into_parts();
                if let Err(retirement) = source.retire() {
                    return Err(
                        PackagedDemandedQemuHotForkSourceProviderError::BindingCleanup {
                            binding: Box::new(error),
                            retirement: Box::new(retirement),
                        },
                    );
                }
                return Err(PackagedDemandedQemuHotForkSourceProviderError::Admission(
                    Box::new(ManagedQemuHotForkAuthenticatedAdmissionError::Binding(
                        error,
                    )),
                ));
            }
            ManagedQemuHotForkAuthenticatedAdmissionFailure::Admission(failure) => failure,
        };
        let (candidate, cleanup_slot, error) = failure.into_parts();
        if cleanup_slot.is_none()
            && matches!(
                &error,
                ManagedQemuHotForkSourceWorldAdmissionError::DuplicateSource
            )
        {
            retire_managed_demanded_source(candidate)?;
            let checked_out = self
                .provider
                .checkout(key)
                .map_err(PackagedDemandedQemuHotForkSourceProviderError::from)?;
            if let Some(lease) = &checked_out {
                register_anchor_from_lease(&self.anchors, key, lease);
            }
            return Ok(checked_out);
        }
        if cleanup_slot.is_none()
            && matches!(
                &error,
                ManagedQemuHotForkSourceWorldAdmissionError::Rejected(_)
                    | ManagedQemuHotForkSourceWorldAdmissionError::LeaseCapacity { .. }
            )
        {
            if let Err(source) = self
                .pool
                .retain_cold_fallback(key.template_key(), HotCheckpointFallback::Exact(checkpoint))
            {
                quarantine_managed_source_candidate(candidate);
                return Err(PackagedDemandedQemuHotForkSourceProviderError::Retention(
                    Box::new(source),
                ));
            }
            retire_managed_demanded_source(candidate)?;
            return Ok(None);
        }

        quarantine_managed_source_candidate(candidate);
        let error = ManagedQemuHotForkAuthenticatedAdmissionError::Admission {
            cleanup_slot,
            source: error,
        };
        Err(PackagedDemandedQemuHotForkSourceProviderError::Admission(
            Box::new(error),
        ))
    }
}

fn quarantine_managed_source_candidate(candidate: crate::ManagedQemuHotForkSourceWorld) {
    match candidate.into_source() {
        Ok(mut source) => {
            source.poison();
            drop(source);
        }
        Err(candidate) => {
            drop(candidate);
        }
    }
}

fn retire_managed_demanded_source(
    candidate: crate::ManagedQemuHotForkSourceWorld,
) -> Result<(), PackagedDemandedQemuHotForkSourceProviderError> {
    let source = candidate.into_source().map_err(|candidate| {
        drop(candidate);
        PackagedDemandedQemuHotForkSourceProviderError::AdmissionPoisoned
    })?;
    source
        .retire()
        .map_err(PackagedDemandedQemuHotForkSourceProviderError::Retirement)
}

pub(super) struct PackagedQemuInitialRunnerBuild<R> {
    pub(super) runners: Vec<(R, QemuAttemptExecutionEvidence)>,
    pub(super) hot_fork_owner: Option<Box<dyn PackagedQemuHotForkSourceOwner>>,
}

impl<R> PackagedQemuInitialRunnerBuild<R> {
    pub(super) fn fresh(runners: Vec<(R, QemuAttemptExecutionEvidence)>) -> Self {
        Self {
            runners,
            hot_fork_owner: None,
        }
    }

    fn hot_fork(
        runners: Vec<(R, QemuAttemptExecutionEvidence)>,
        owner: Box<dyn PackagedQemuHotForkSourceOwner>,
    ) -> Self {
        Self {
            runners,
            hot_fork_owner: Some(owner),
        }
    }
}

impl<H, F> crate::CrucibleExecutionRunner for PackagedQemuInitialExecutionRunner<H, F>
where
    H: crate::CrucibleExecutionRunner,
    F: crate::CrucibleExecutionRunner,
{
    type Error = PackagedQemuInitialExecutionRunnerError<H::Error, F::Error>;

    fn execute(
        &mut self,
        input: &crate::CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Result<crate::CrucibleExecutionOutcome, crate::AttemptWorkerFailure<Self::Error>> {
        match self {
            Self::HotFork(runner) => runner
                .execute(input, context)
                .map_err(|failure| failure.map(PackagedQemuInitialExecutionRunnerError::HotFork)),
            Self::Fresh(runner) => runner
                .execute(input, context)
                .map_err(|failure| failure.map(PackagedQemuInitialExecutionRunnerError::Fresh)),
        }
    }

    fn reconcile_execution(
        &mut self,
        disposition: crate::AttemptExecutionDisposition,
    ) -> Result<crate::AttemptExecutionReconciliationStep, crate::AttemptWorkerFailure<Self::Error>>
    {
        match self {
            Self::HotFork(runner) => runner
                .reconcile_execution(disposition)
                .map_err(|failure| failure.map(PackagedQemuInitialExecutionRunnerError::HotFork)),
            Self::Fresh(runner) => runner
                .reconcile_execution(disposition)
                .map_err(|failure| failure.map(PackagedQemuInitialExecutionRunnerError::Fresh)),
        }
    }

    fn quarantine_pending_execution(&mut self) {
        match self {
            Self::HotFork(runner) => runner.quarantine_pending_execution(),
            Self::Fresh(runner) => runner.quarantine_pending_execution(),
        }
    }
}

impl<H, F> crate::QemuSelectedOriginVerifier for PackagedQemuInitialExecutionRunner<H, F>
where
    H: crate::QemuSelectedOriginVerifier,
    F: crate::QemuSelectedOriginVerifier,
{
    fn verify_selected_origin(
        &mut self,
        input: &crate::CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
        target: &crate::qemu_campaign_driver::QemuSelectedResumeBoundary,
    ) -> Result<crate::QemuSavepointReplayProof, crate::AttemptWorkerFailure<Self::Error>> {
        match self {
            Self::HotFork(runner) => runner
                .verify_selected_origin(input, context, target)
                .map_err(|failure| failure.map(PackagedQemuInitialExecutionRunnerError::HotFork)),
            Self::Fresh(runner) => runner
                .verify_selected_origin(input, context, target)
                .map_err(|failure| failure.map(PackagedQemuInitialExecutionRunnerError::Fresh)),
        }
    }
}

impl<H, F> crate::QemuAttemptStartVerifier for PackagedQemuInitialExecutionRunner<H, F>
where
    H: crate::QemuAttemptStartVerifier,
    F: crate::QemuAttemptStartVerifier,
{
    fn verify_attempt_start(
        &mut self,
        input: &crate::CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Result<crate::QemuAttemptStartReplayProof, crate::AttemptWorkerFailure<Self::Error>> {
        match self {
            Self::HotFork(runner) => runner
                .verify_attempt_start(input, context)
                .map_err(|failure| failure.map(PackagedQemuInitialExecutionRunnerError::HotFork)),
            Self::Fresh(runner) => runner
                .verify_attempt_start(input, context)
                .map_err(|failure| failure.map(PackagedQemuInitialExecutionRunnerError::Fresh)),
        }
    }
}

pub(super) fn authenticate_packaged_hot_fork_launch(
    lifecycle: &ProductionVmLifecycleConfig,
    hot_fork: &PackagedQemuHotForkConfig,
    profile: &ExecutorCompatibilityProfile,
) -> Result<(), PackagedQemuExecutorError> {
    let launch = hot_fork.launch_identity();
    if lifecycle.executable() != launch.qemu() || lifecycle.plugin() != launch.plugin() {
        return Err(PackagedQemuExecutorError::HotForkLaunchPathMismatch);
    }
    if profile.qemu_build() != launch.qemu_build_id() {
        return Err(PackagedQemuExecutorError::QemuBuildMismatch {
            expected: profile.qemu_build().to_owned(),
            actual: launch.qemu_build_id().to_owned(),
        });
    }
    Ok(())
}

pub(super) fn compose_packaged_qemu_executor_with_baked_genesis<H>(
    storage: PackagedQemuExecutorStorage,
    hot_fork_retention: DirectoryHotCheckpointFallbackRetentionStore,
    basis: PackagedCampaignBasis,
    config: PackagedQemuExecutorConfig,
    shared: SharedQemuAttemptHostResourceFactory<H>,
    baked: BTreeMap<ScenarioArtifactId, ProductionBakedGenesisCheckpoint>,
) -> Result<PackagedQemuExecutor, PackagedQemuExecutorError>
where
    H: QemuAttemptHostResourceFactory
        + crate::qemu_resource_guard::QemuAttemptSelectedHostResourceFactory
        + Send
        + 'static,
    H::Owner: QemuAttemptHostResourceOwner + Send + 'static,
    crate::ComposedQemuAttemptResourceGuard<H::Owner>: QemuAttemptProcessResourceGuard
        + QemuHotForkChildProcessOwner<Authority = LinuxQemuHotForkChildProcessAuthority>
        + Send
        + 'static,
{
    let catalog = ProductionBakedGenesisReplayCatalogFactory::new(
        baked.into_values(),
        ComposedQemuAttemptResourceGuardFactory::new(shared.clone()),
    )?
    .with_savepoint_replay_config(config.lifecycle.clone());
    let promotion_catalog = catalog.clone();
    let source_catalog = catalog;
    let source_bases = basis.sources.values().cloned().collect::<Vec<_>>();
    let hot_fork = config.hot_fork.clone();

    compose_packaged_qemu_executor_with_builders(
        storage,
        basis,
        config,
        shared,
        move |store, checkpoints, _shared, run_state_root, worker_count| {
            (0..worker_count)
                .map(|slot| {
                    ProductionCheckpointPromotionWorker::new(
                        store.clone(),
                        Arc::clone(checkpoints),
                        run_state_root.join(format!("worker-{slot:03}")),
                        promotion_catalog.clone(),
                    )
                })
                .collect::<Vec<_>>()
        },
        move |store,
              checkpoints,
              finding_exact_retention,
              shared,
              worker_state_root,
              worker_count,
              lifecycles,
              finding_replay_brokers,
              lifecycle_config,
              resource_ceiling| {
            let fresh_runners = || {
                PackagedQemuInitialRunnerBuild::fresh(
                    (0..worker_count)
                        .map(|slot| {
                            let lifecycle = lifecycle_config.clone().with_run_state_root(
                                worker_state_root.join(format!("worker-{slot:03}")),
                            );
                            let lifecycle_factory = PackagedStatusLifecycleFactory {
                                inner: QemuAttemptProductionVmLifecycleFactory::new(
                                    lifecycle,
                                    ComposedQemuAttemptResourceGuardFactory::new(shared.clone()),
                                )
                                .with_terminal_checkpoints(Arc::clone(checkpoints)),
                                lifecycles: lifecycles.clone(),
                            };
                            let (lifecycle_factory, evidence) =
                                QemuObservedFreshAttemptLifecycleFactory::with_evidence(
                                    lifecycle_factory,
                                );
                            (
                                PackagedQemuInitialExecutionRunner::Fresh(
                                    QemuFreshExecutionRunner::new(
                                        lifecycle_factory,
                                        QemuFreshModeledDriver,
                                    )
                                    .with_terminal_exact_retention_source(Arc::clone(
                                        finding_exact_retention,
                                    )),
                                ),
                                evidence,
                            )
                        })
                        .collect(),
                )
            };
            let Some(hot_fork) = hot_fork else {
                return Ok(fresh_runners());
            };

            let retention_admin: Arc<dyn crate::HotCheckpointFallbackRetentionAdmin> =
                Arc::new(hot_fork_retention.clone());
            let anchors = Arc::new(std::sync::Mutex::new(
                crate::qemu_hot_fork_world::HotForkAnchorCatalog::new(),
            ));
            let authenticator = QemuHotCheckpointFallbackAuthenticator::new(
                store.clone(),
                Arc::clone(checkpoints),
                source_catalog.clone(),
            );
            let demotions = AuthenticatedHotCheckpointDemotionSink::new(
                authenticator,
                CatalogTrackingHotForkSourceWorldDemoter {
                    inner: QemuHotForkSourceWorldDemoter,
                    anchors: Arc::clone(&anchors),
                },
            );
            let mut source_factories = Vec::with_capacity(source_bases.len());
            for basis in &source_bases {
                let lineage = basis.lineage_id();
                let fallback = HotCheckpointFallback::Thin(basis.source_artifact());
                let source_lifecycle = lifecycle_config.clone().with_run_state_root(
                    lifecycle_config
                        .run_state_root()
                        .join("campaign-hot-fork-sources")
                        .join(lineage.to_string()),
                );
                let lifecycles = QemuAttemptProductionVmLifecycleFactory::new(
                    source_lifecycle,
                    ComposedQemuAttemptResourceGuardFactory::new(shared.clone()),
                )
                .with_terminal_checkpoints(Arc::clone(checkpoints));
                let factory = ProductionQemuHotForkSourceFactory::new(
                    basis.clone(),
                    lifecycles,
                    hot_fork.launch_identity().qemu_build_id(),
                )?;
                source_factories.push((basis.clone(), lineage, fallback, factory));
            }

            let mut pool = ManagedQemuHotForkSourceWorldPool::open(
                hot_fork.limits(),
                demotions,
                hot_fork_retention,
            )?;

            let capture_context = AttemptExecutionContext::new(
                resource_ceiling,
                ExecutionRetentionIntent::Discard,
                ExecutionCancellation::default(),
                ExecutionCheckpointRequest::default(),
                crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
            );
            for (basis, lineage, fallback, mut source_factory) in source_factories {
                let source = match source_factory.capture(&capture_context) {
                    Ok(source) => source,
                    Err(source) => {
                        let source = PackagedQemuExecutorError::HotForkSourceCapture {
                            lineage,
                            source: Box::new(source),
                        };
                        return Err(cleanup_captured_sources(source, &mut pool));
                    }
                };
                match pool.admit_authenticated_source(source, hot_fork.initial_signals(), fallback)
                {
                    Ok(_commit) => register_canonical_basis_anchor(&anchors, &basis),
                    Err(failure) => {
                        reconcile_source_admission_failure(lineage, fallback, failure, &mut pool)?;
                    }
                }
            }

            let pool = SharedManagedQemuHotForkSourceWorldPool::new(pool);
            let owner: Box<dyn PackagedQemuHotForkSourceOwner> =
                Box::new(ConcretePackagedQemuHotForkSourceOwner {
                    pool: pool.clone(),
                    retention: retention_admin,
                });
            let mut runners = Vec::with_capacity(worker_count);
            for (slot, finding_replay_broker) in finding_replay_brokers.iter().cloned().enumerate()
            {
                let evidence = QemuAttemptExecutionEvidence::default();
                let lifecycle = lifecycle_config
                    .clone()
                    .with_run_state_root(worker_state_root.join(format!("worker-{slot:03}")));
                let fallback_lifecycles = PackagedStatusLifecycleFactory {
                    inner: QemuAttemptProductionVmLifecycleFactory::new(
                        lifecycle,
                        ComposedQemuAttemptResourceGuardFactory::new(shared.clone()),
                    )
                    .with_terminal_checkpoints(Arc::clone(checkpoints)),
                    lifecycles: lifecycles.clone(),
                };
                let fallback_lifecycles =
                    QemuObservedFreshAttemptLifecycleFactory::with_shared_evidence(
                        fallback_lifecycles,
                        evidence.clone(),
                    );
                let fallback =
                    QemuFreshExecutionRunner::new(fallback_lifecycles, QemuFreshModeledDriver)
                        .with_terminal_exact_retention_source(Arc::clone(finding_exact_retention));
                let provider = match pool.provider() {
                    Ok(provider) => provider,
                    Err(source) => {
                        return Err(cleanup_shared_sources(
                            PackagedQemuExecutorError::HotForkProvider(source),
                            owner.as_ref(),
                        ));
                    }
                };
                let mut demanded_factories = BTreeMap::new();
                for basis in &source_bases {
                    let lineage = basis.lineage_id();
                    let source_lifecycle = lifecycle_config.clone().with_run_state_root(
                        lifecycle_config
                            .run_state_root()
                            .join("campaign-hot-fork-demanded")
                            .join(format!("worker-{slot:03}"))
                            .join(lineage.to_string()),
                    );
                    let lifecycles = QemuAttemptProductionVmLifecycleFactory::new(
                        source_lifecycle,
                        ComposedQemuAttemptResourceGuardFactory::new(shared.clone()),
                    )
                    .with_terminal_checkpoints(Arc::clone(checkpoints));
                    let factory = ProductionQemuHotForkSourceFactory::new(
                        basis.clone(),
                        lifecycles,
                        hot_fork.launch_identity().qemu_build_id(),
                    )?;
                    demanded_factories.insert(lineage, factory);
                }
                let provider = PackagedDemandedQemuHotForkSourceProvider {
                    pool: pool.clone(),
                    provider,
                    checkpoints: Arc::clone(checkpoints),
                    factories: demanded_factories,
                    signals: hot_fork.initial_signals(),
                    anchors: Arc::clone(&anchors),
                };
                let hot_factory = QemuProductionHotForkWorldLifecycleFactory::new(
                    provider,
                    ComposedQemuAttemptResourceGuardFactory::new(shared.clone()),
                    worker_state_root.join(format!("worker-{slot:03}")),
                    hot_fork.shutdown_policy(),
                    hot_fork.async_policy(),
                )
                .with_terminal_checkpoints(Arc::clone(checkpoints))
                .with_auxiliary_resources(finding_replay_broker);
                let hot_factory = PackagedStatusHotForkFactory {
                    inner: hot_factory,
                    lifecycles: lifecycles.clone(),
                };
                let hot_factory = QemuObservedFreshAttemptLifecycleFactory::with_shared_evidence(
                    hot_factory,
                    evidence.clone(),
                );
                let hot_runner =
                    QemuHotForkWorldExecutionRunner::new(hot_factory, QemuFreshModeledDriver);
                runners.push((
                    PackagedQemuInitialExecutionRunner::HotFork(
                        crate::QemuHotFirstExecutionRouter::new(hot_runner, fallback)
                            .with_anchor_catalog(Arc::clone(&anchors)),
                    ),
                    evidence,
                ));
            }

            Ok(PackagedQemuInitialRunnerBuild::hot_fork(runners, owner))
        },
    )
}

fn reconcile_source_admission_failure<D, R>(
    lineage: CampaignLineageId,
    fallback: HotCheckpointFallback,
    failure: ManagedQemuHotForkAuthenticatedAdmissionFailure<PackagedQemuHotForkDemotionError>,
    pool: &mut ManagedQemuHotForkSourceWorldPool<D, R>,
) -> Result<(), PackagedQemuExecutorError>
where
    D: crate::HotCheckpointTemplateDemotionSink<
            crate::ManagedQemuHotForkSourceWorld,
            Error = PackagedQemuHotForkDemotionError,
        >,
    R: crate::HotCheckpointFallbackRetentionStore,
{
    let failure = match failure {
        ManagedQemuHotForkAuthenticatedAdmissionFailure::Admission(failure) => failure,
        ManagedQemuHotForkAuthenticatedAdmissionFailure::Binding(failure) => {
            let (source_world, error) = failure.into_parts();
            let source = match source_world.retire() {
                Ok(()) => PackagedQemuExecutorError::HotForkSourceAdmission {
                    lineage,
                    source: Box::new(ManagedQemuHotForkAuthenticatedAdmissionError::Binding(
                        error,
                    )),
                },
                Err(retirement) => PackagedQemuExecutorError::HotForkSourceBindingCleanup {
                    lineage,
                    binding: Box::new(error),
                    retirement: Box::new(retirement),
                },
            };
            return Err(cleanup_captured_sources(source, pool));
        }
    };
    let (candidate, cleanup_slot, error) = failure.into_parts();
    if !matches!(
        &error,
        ManagedQemuHotForkSourceWorldAdmissionError::Rejected(_)
    ) {
        quarantine_managed_source_candidate(candidate);
        let source = PackagedQemuExecutorError::HotForkSourceAdmission {
            lineage,
            source: Box::new(ManagedQemuHotForkAuthenticatedAdmissionError::Admission {
                cleanup_slot,
                source: error,
            }),
        };
        return Err(cleanup_captured_sources(source, pool));
    }

    reconcile_policy_declined_source(lineage, fallback, candidate, cleanup_slot, error, pool)
}

fn reconcile_policy_declined_source<D, R>(
    lineage: CampaignLineageId,
    fallback: HotCheckpointFallback,
    candidate: crate::ManagedQemuHotForkSourceWorld,
    cleanup_slot: Option<crate::HotCheckpointFallbackSlot>,
    rejection: ManagedQemuHotForkSourceWorldAdmissionError<PackagedQemuHotForkDemotionError>,
    pool: &mut ManagedQemuHotForkSourceWorldPool<D, R>,
) -> Result<(), PackagedQemuExecutorError>
where
    D: crate::HotCheckpointTemplateDemotionSink<
            crate::ManagedQemuHotForkSourceWorld,
            Error = PackagedQemuHotForkDemotionError,
        >,
    R: crate::HotCheckpointFallbackRetentionStore,
{
    let key = candidate.key().template_key();
    if let Err(retention) = pool.retain_cold_fallback(key, fallback) {
        let (retirement, candidate_quarantined) = cleanup_policy_declined_candidate(candidate);
        let source = PackagedQemuExecutorError::HotForkRejectedSourceCleanup {
            lineage,
            retention,
            retirement,
            candidate_quarantined,
        };
        return Err(cleanup_captured_sources(source, pool));
    }

    let source_world = match candidate.into_source() {
        Ok(source_world) => source_world,
        Err(candidate) => {
            drop(candidate);
            let source = PackagedQemuExecutorError::HotForkSourceAdmission {
                lineage,
                source: Box::new(ManagedQemuHotForkAuthenticatedAdmissionError::Admission {
                    cleanup_slot,
                    source: rejection,
                }),
            };
            return Err(cleanup_captured_sources(source, pool));
        }
    };
    if let Err(source) = source_world.retire() {
        let source = PackagedQemuExecutorError::HotForkRejectedSourceRetirement { lineage, source };
        return Err(cleanup_captured_sources(source, pool));
    }
    Ok(())
}

fn cleanup_policy_declined_candidate(
    candidate: crate::ManagedQemuHotForkSourceWorld,
) -> (Option<Box<crucible_control_api::LifecycleApiError>>, bool) {
    match candidate.into_source() {
        Ok(source_world) => (source_world.retire().err().map(Box::new), false),
        Err(candidate) => {
            drop(candidate);
            (None, true)
        }
    }
}

fn cleanup_captured_sources<D, R>(
    source: PackagedQemuExecutorError,
    pool: &mut ManagedQemuHotForkSourceWorldPool<D, R>,
) -> PackagedQemuExecutorError
where
    D: crate::HotCheckpointTemplateDemotionSink<
            crate::ManagedQemuHotForkSourceWorld,
            Error = PackagedQemuHotForkDemotionError,
        >,
    R: crate::HotCheckpointFallbackRetentionStore,
{
    match pool.orderly_shutdown() {
        Ok(_demotions) => source,
        Err(cleanup) => PackagedQemuExecutorError::HotForkStartupCleanup {
            source: Box::new(source),
            cleanup: Box::new(SharedManagedQemuHotForkSourceWorldShutdownError::Sources(
                cleanup,
            )),
        },
    }
}

fn cleanup_shared_sources(
    source: PackagedQemuExecutorError,
    owner: &dyn PackagedQemuHotForkSourceOwner,
) -> PackagedQemuExecutorError {
    match owner.orderly_shutdown() {
        Ok(()) => source,
        Err(cleanup) => PackagedQemuExecutorError::HotForkStartupCleanup {
            source: Box::new(source),
            cleanup: Box::new(cleanup),
        },
    }
}

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- unit tests use expect for failure localization.
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crucible_campaign::{CampaignRecordKind, ExactCheckpointId};
    use crucible_engine::{Configuration, ContentHash};
    use crucible_store::content_store::{ContentId, ObjectKind};

    fn test_lineage(byte: u8) -> CampaignLineageId {
        CampaignLineageId::parse(&format!(
            "crucible.campaign.lineage@campaign-fact.{}.{}",
            CampaignRecordKind::Lineage.schema_version(),
            format!("{byte:02x}").repeat(32)
        ))
        .expect("lineage id")
    }

    fn test_checkpoint(byte: u8) -> ExactCheckpointId {
        ExactCheckpointId::try_from(ContentId::for_bytes(
            ObjectKind::ExactManifest,
            5,
            &[byte; 16],
        ))
        .expect("checkpoint id")
    }

    #[test]
    fn shared_anchor_catalog_key_removal_scopes_by_boundary_and_lineage() {
        let scenario = crucible_engine::crash_restart_scenario()
            .expect("built-in scenario")
            .scenario;
        let genesis = Configuration::genesis(scenario.scenario_def());
        let node_ids = scenario
            .world()
            .vm_nodes()
            .iter()
            .map(|vm| vm.id.clone())
            .collect::<Vec<_>>();
        let lineage_a = test_lineage(0xa1);
        let lineage_b = test_lineage(0xb2);
        let profile = ExecutorCompatibilityProfile::new(
            "crucible-test",
            "qemu-test",
            BTreeMap::from([(String::from("control"), 1)]),
            1,
            1,
        )
        .expect("profile");
        let exact_cp = test_checkpoint(0xc3);

        let anchors: SharedHotForkAnchorCatalog = Arc::new(std::sync::Mutex::new(
            crate::qemu_hot_fork_world::HotForkAnchorCatalog::new(),
        ));
        let worker_view = Arc::clone(&anchors);

        {
            let mut guard = anchors.lock().expect("catalog lock");
            guard.register(
                crate::qemu_hot_fork_world::HotForkAnchorRoot::new(
                    lineage_a,
                    genesis.clone(),
                    QemuHotForkSourceWorldBoundary::ExactCheckpoint(exact_cp),
                    crate::vm_lifecycle::StateRootV0::from_hash(ContentHash::from_bytes(b"a")),
                    node_ids.clone(),
                )
                .expect("lineage_a anchor"),
            );
            guard.register(
                crate::qemu_hot_fork_world::HotForkAnchorRoot::new(
                    lineage_b,
                    genesis.clone(),
                    QemuHotForkSourceWorldBoundary::CanonicalGenesis,
                    crate::vm_lifecycle::StateRootV0::from_hash(ContentHash::from_bytes(b"b")),
                    node_ids,
                )
                .expect("lineage_b anchor"),
            );
        }

        // Retiring CanonicalGenesis for lineage_a does not remove its ExactCheckpoint anchor
        // or lineage_b's anchor.
        let genesis_key_a = QemuHotForkSourceWorldKey::new(
            lineage_a,
            genesis.def.id(),
            genesis.id(),
            profile.clone(),
        );
        remove_anchor_for_key(&anchors, &genesis_key_a);
        assert!(worker_view.lock().expect("worker view").contains_boundary(
            lineage_a,
            genesis.def.id(),
            genesis.id(),
            QemuHotForkSourceWorldBoundary::ExactCheckpoint(exact_cp),
        ));
        assert!(worker_view.lock().expect("worker view").contains_boundary(
            lineage_b,
            genesis.def.id(),
            genesis.id(),
            QemuHotForkSourceWorldBoundary::CanonicalGenesis,
        ));

        // Retiring the matching ExactCheckpoint key removes only lineage_a's entry.
        let exact_key_a = QemuHotForkSourceWorldKey::new_exact(
            lineage_a,
            genesis.def.id(),
            genesis.id(),
            profile,
            exact_cp,
        );
        remove_anchor_for_key(&anchors, &exact_key_a);
        assert!(
            worker_view
                .lock()
                .expect("worker view")
                .select_deepest_ancestor(lineage_a, &genesis)
                .is_none()
        );
        assert!(
            worker_view
                .lock()
                .expect("worker view")
                .select_deepest_ancestor(lineage_b, &genesis)
                .is_some()
        );
    }
}
