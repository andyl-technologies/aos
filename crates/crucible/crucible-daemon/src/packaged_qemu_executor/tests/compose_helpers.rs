//! Test-only packaged executor composition helpers with explicit promotion control.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use crucible_campaign::{CampaignExecutorStore, ExecutorCompatibilityProfile, ScenarioArtifactId};

use crate::qemu_campaign_lifecycle::QemuObservedFreshAttemptLifecycleFactory;
use crate::qemu_resource_guard::QemuAttemptSelectedHostResourceFactory;
use crate::{
    ComposedQemuAttemptResourceGuardFactory, ExactCheckpointStore, LocalCheckpointPromotionWorker,
    QemuAttemptHostResourceFactory, QemuAttemptHostResourceOwner, QemuAttemptProcessResourceGuard,
    QemuAttemptProductionVmLifecycleFactory, QemuFreshExecutionRunner, QemuFreshModeledDriver,
    SharedQemuAttemptHostResourceFactory,
};

use super::super::compose::{PackagedCampaignBasis, compose_packaged_qemu_executor_with_builders};
use super::super::config::{PackagedQemuExecutorConfig, PackagedQemuExecutorStorage};
use super::super::error::PackagedQemuExecutorError;
use super::super::handle::PackagedQemuExecutor;
use super::super::hot_fork::PackagedQemuInitialRunnerBuild;
use super::super::status::PackagedStatusLifecycleFactory;

pub(crate) fn compose_packaged_qemu_executor<H>(
    storage: PackagedQemuExecutorStorage,
    profile: ExecutorCompatibilityProfile,
    scenario: ScenarioArtifactId,
    config: PackagedQemuExecutorConfig,
    host: H,
) -> Result<PackagedQemuExecutor, PackagedQemuExecutorError>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory + Send + 'static,
    H::Owner: QemuAttemptHostResourceOwner + Send + 'static,
    crate::ComposedQemuAttemptResourceGuard<H::Owner>:
        QemuAttemptProcessResourceGuard + Send + 'static,
{
    compose_packaged_qemu_executor_for_scenarios(
        storage,
        profile,
        BTreeSet::from([scenario]),
        config,
        host,
    )
}

pub(crate) fn compose_packaged_qemu_executor_for_scenarios<H>(
    storage: PackagedQemuExecutorStorage,
    profile: ExecutorCompatibilityProfile,
    scenarios: BTreeSet<ScenarioArtifactId>,
    config: PackagedQemuExecutorConfig,
    host: H,
) -> Result<PackagedQemuExecutor, PackagedQemuExecutorError>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory + Send + 'static,
    H::Owner: QemuAttemptHostResourceOwner + Send + 'static,
    crate::ComposedQemuAttemptResourceGuard<H::Owner>:
        QemuAttemptProcessResourceGuard + Send + 'static,
{
    compose_packaged_qemu_executor_with_checkpoint_promotions(
        storage,
        PackagedCampaignBasis {
            profile,
            scenarios,
            sources: BTreeMap::new(),
        },
        config,
        host,
        Vec::<DisabledPackagedCheckpointPromotionWorker>::new(),
    )
}

struct DisabledPackagedCheckpointPromotionWorker;

impl LocalCheckpointPromotionWorker for DisabledPackagedCheckpointPromotionWorker {
    type Error = ();

    fn prepare(
        &mut self,
        _work: &mut crate::CheckpointPromotionRestartWork,
        _cancellation: crate::ExecutionCancellation,
    ) -> Result<crate::PreparedPausedCheckpointPromotionRestart, crate::AttemptWorkerFailure<()>>
    {
        Err(crate::AttemptWorkerFailure::Terminal(()))
    }
}

pub(in crate::packaged_qemu_executor) fn compose_packaged_qemu_executor_with_checkpoint_promotions<
    H,
    P,
>(
    storage: PackagedQemuExecutorStorage,
    basis: PackagedCampaignBasis,
    config: PackagedQemuExecutorConfig,
    host: H,
    promotion_workers: Vec<P>,
) -> Result<PackagedQemuExecutor, PackagedQemuExecutorError>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory + Send + 'static,
    H::Owner: QemuAttemptHostResourceOwner + Send + 'static,
    crate::ComposedQemuAttemptResourceGuard<H::Owner>:
        QemuAttemptProcessResourceGuard + Send + 'static,
    P: LocalCheckpointPromotionWorker + Send + 'static,
{
    let shared = SharedQemuAttemptHostResourceFactory::new(host);
    compose_packaged_qemu_executor_with_promotion_builder(
        storage,
        basis,
        config,
        shared,
        move |_store, _checkpoints, _shared, _run_state_root, _worker_count| promotion_workers,
    )
}

fn compose_packaged_qemu_executor_with_promotion_builder<H, P, B>(
    storage: PackagedQemuExecutorStorage,
    basis: PackagedCampaignBasis,
    config: PackagedQemuExecutorConfig,
    shared: SharedQemuAttemptHostResourceFactory<H>,
    build_promotions: B,
) -> Result<PackagedQemuExecutor, PackagedQemuExecutorError>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory + Send + 'static,
    H::Owner: QemuAttemptHostResourceOwner + Send + 'static,
    crate::ComposedQemuAttemptResourceGuard<H::Owner>:
        QemuAttemptProcessResourceGuard + Send + 'static,
    P: LocalCheckpointPromotionWorker + Send + 'static,
    B: FnOnce(
        &CampaignExecutorStore,
        &Arc<ExactCheckpointStore>,
        &SharedQemuAttemptHostResourceFactory<H>,
        &Path,
        usize,
    ) -> Vec<P>,
{
    compose_packaged_qemu_executor_with_builders(
        storage,
        basis,
        config,
        shared,
        build_promotions,
        |_store,
         checkpoints,
         finding_exact_retention,
         shared,
         worker_state_root,
         worker_count,
         lifecycles,
         _finding_replay_brokers,
         lifecycle_config,
         _resource_ceiling| {
            Ok(PackagedQemuInitialRunnerBuild::fresh(
                (0..worker_count)
                    .map(|slot| {
                        let lifecycle = lifecycle_config.clone().with_run_state_root(
                            worker_state_root.join(format!("worker-{slot:03}")),
                        );
                        let fresh_lifecycles = PackagedStatusLifecycleFactory {
                            inner: QemuAttemptProductionVmLifecycleFactory::new(
                                lifecycle,
                                ComposedQemuAttemptResourceGuardFactory::new(shared.clone()),
                            )
                            .with_terminal_checkpoints(Arc::clone(checkpoints)),
                            lifecycles: lifecycles.clone(),
                        };
                        let (fresh_lifecycles, evidence) =
                            QemuObservedFreshAttemptLifecycleFactory::with_evidence(
                                fresh_lifecycles,
                            );
                        (
                            QemuFreshExecutionRunner::new(fresh_lifecycles, QemuFreshModeledDriver)
                                .with_terminal_exact_retention_source(Arc::clone(
                                    finding_exact_retention,
                                )),
                            evidence,
                        )
                    })
                    .collect(),
            ))
        },
    )
}
