//! Startup authentication, baked-genesis preflight, worker-pool composition, and namespace recovery.
//!
//! This module prepares and wires every durable, host, and worker component of
//! one [`PackagedQemuExecutor`], reconciling abandoned native run-state
//! namespaces before starting the fixed worker pool and managed endpoint.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crucible_campaign::{
    AttemptResourceLimits, CampaignExecutorStore, CampaignHash, CampaignLineageId, CampaignName,
    CampaignOperationalStatusProvider, CampaignRepository, ExecutionRetentionIntent,
    ExecutorCapabilitySet, ExecutorCompatibilityProfile, ExecutorDescription,
    ExecutorMaterializationCapability, ScenarioArtifactId,
};
use crucible_engine::ScenarioDefForm;
use crucible_qemu_host::QemuAttemptHostConfig;
use crucible_store::content_store::ImmutableBlobBackend;

use crate::executor_pool::{
    PreparedResultJournalConfig, reconcile_stable_prepared_result_journals,
};
use crate::guest_selectable::GuestSelectableBoundaryDiagnosticRecorder;
use crate::qemu_campaign_lifecycle::{
    QemuObservedFreshAttemptLifecycleFactory, QemuTerminalEvidenceExecutionRunner,
};
use crate::qemu_resource_guard::QemuAttemptSelectedHostResourceFactory;
use crate::{
    AttemptExecutionContext, AuthenticatedQemuHotForkSourceBasis,
    AuthenticatedQemuHotForkSourceBasisError, AutomaticFindingExecutionRunner,
    ComposedQemuAttemptResourceGuardFactory, CrucibleExecutionModel, DirectoryAssignmentLedger,
    DirectoryHotCheckpointFallbackRetentionStore, ExactCheckpointStore, ExecutionCancellation,
    ExecutionCheckpointRequest, ExecutorLocalService, LinuxQemuAttemptHostResourceFactory,
    LocalCheckpointPromotionWorker, LocalExecutorCapabilityService, LocalExecutorSupervisor,
    LocalExecutorWorkerPool, MAX_PREPARED_SEMANTIC_RESULT_BYTES, PreparedResultJournalNamespace,
    ProductionBakedGenesisCheckpoint, ProductionBakedGenesisReplayCatalogError,
    ProductionBakedGenesisReplayCatalogFactory, ProductionCheckpointPromotionWorker,
    ProductionVmLifecycleConfig, QemuAttemptExecutionRouter, QemuAttemptHostResourceFactory,
    QemuAttemptHostResourceOwner, QemuAttemptProcessResourceGuard,
    QemuAttemptProductionVmLifecycleFactory, QemuFreshExecutionRunner, QemuFreshModeledDriver,
    QemuHotForkWorldAuxiliaryResourceBroker, QemuHotForkWorldAuxiliaryResourceFactory,
    QemuProductionExactResumeExecutionRunner, RepositoryAttemptWorker,
    SharedQemuAttemptHostResourceFactory, UnixPeerExecutorIdentity,
    UnprivilegedAttemptHostResourceFactory, capture_production_baked_genesis,
    decode_crucible_scenario_artifact, reconcile_pending_finding_candidates,
};

use super::admission::PackagedAttemptAdmission;
use super::authority_journal::{LinuxRunAuthorityReconciler, reconcile_packaged_run_authority};
use super::config::{
    MAX_PACKAGED_SCENARIO_CATALOG_BYTES, PackagedQemuExecutorConfig, PackagedQemuExecutorStorage,
    packaged_resource_ceiling,
};
use super::error::{PackagedNativeCatalogRecoveryError, PackagedQemuExecutorError};
use super::exact_pin_materializer::prepare_packaged_exact_pin_materializer;
use super::handle::PackagedQemuExecutor;
use super::hot_fork::{
    PackagedQemuInitialRunnerBuild, authenticate_packaged_hot_fork_launch,
    compose_packaged_qemu_executor_with_baked_genesis,
};
use super::status::{
    PackagedQemuOperationalStatusProvider, PackagedStatusAttemptWorker,
    PackagedStatusLifecycleFactory, PackagedWorldLifecycleTracker,
};

pub(crate) fn packaged_finding_replay_runner<F>(
    lifecycle: ProductionVmLifecycleConfig,
    lifecycles: F,
) -> QemuFreshExecutionRunner<QemuObservedFreshAttemptLifecycleFactory<F>, QemuFreshModeledDriver> {
    let (lifecycles, evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(lifecycles);
    let capture = crate::automatic_finding_runner::QemuFindingReplayCaptureProducer::new(
        lifecycle,
        evidence,
        crucible_campaign::MAX_FINDING_REPLAY_PUBLICATION_STATIC_BYTES,
    );

    QemuFreshExecutionRunner::new(lifecycles, QemuFreshModeledDriver)
        .with_finding_replay_capture(capture)
}

/// Opens every durable/host owner and starts one packaged local QEMU executor.
///
/// Every configured repository head is authenticated in canonical campaign
/// order before host-resource acquisition or endpoint binding. All campaigns
/// must share the exact compatibility profile. One native baked genesis is
/// captured for every distinct exact scenario artifact, and the fixed workers
/// route promotion through that closed catalog while sharing one aggregate
/// Linux host allocator and capacity owner.
///
/// # Errors
///
/// Returns [`PackagedQemuExecutorError`] when a campaign or lineage cannot be
/// authenticated, configured campaign bases differ, the supplied checkpoint
/// store or another durable or host owner cannot be acquired, capabilities do
/// not encode, workers cannot start, or the managed endpoint cannot bind.
pub(crate) fn prepare_packaged_qemu_executor(
    repository: Arc<CampaignRepository>,
    checkpoint_backend: Arc<dyn ImmutableBlobBackend>,
    hot_fork_retention: DirectoryHotCheckpointFallbackRetentionStore,
    config: PackagedQemuExecutorConfig,
) -> Result<PackagedQemuExecutor, PackagedQemuExecutorError> {
    if matches!(config.host, QemuAttemptHostConfig::Unprivileged(_)) && config.hot_fork.is_some() {
        return Err(PackagedQemuExecutorError::HotForkRequiresGuardedHost);
    }
    let basis =
        authenticate_packaged_campaigns(&repository, &config.campaigns, config.hot_fork.is_some())?;
    if let Some(hot_fork) = config.hot_fork() {
        authenticate_packaged_hot_fork_launch(&config.lifecycle, hot_fork, &basis.profile)?;
    }
    if basis.profile.exact_closure_schema() != crate::EXACT_CHECKPOINT_ROOT_SCHEMA_VERSION {
        return Err(PackagedQemuExecutorError::UnsupportedExactClosureSchema {
            actual: basis.profile.exact_closure_schema(),
            supported: crate::EXACT_CHECKPOINT_ROOT_SCHEMA_VERSION,
        });
    }
    let scenarios = preflight_packaged_scenario_catalog(&repository, &basis.scenarios)?;
    let storage = PackagedQemuExecutorStorage::new(repository, checkpoint_backend);

    match config.host.clone() {
        QemuAttemptHostConfig::Unprivileged(unprivileged_config) => {
            let host = SharedQemuAttemptHostResourceFactory::new(
                UnprivilegedAttemptHostResourceFactory::open(unprivileged_config)?,
            );
            let baked = capture_packaged_baked_genesis_catalog(&config, &host, scenarios)?;
            compose_packaged_qemu_executor_without_hot_fork(storage, basis, config, host, baked)
        }
        QemuAttemptHostConfig::Guarded(guarded_config) => {
            let host = SharedQemuAttemptHostResourceFactory::new(
                LinuxQemuAttemptHostResourceFactory::open(guarded_config)?,
            );
            let baked = capture_packaged_baked_genesis_catalog(&config, &host, scenarios)?;
            compose_packaged_qemu_executor_with_baked_genesis(
                storage,
                hot_fork_retention,
                basis,
                config,
                host,
                baked,
            )
        }
    }
}

fn capture_packaged_baked_genesis_catalog<H>(
    config: &PackagedQemuExecutorConfig,
    host: &SharedQemuAttemptHostResourceFactory<H>,
    scenarios: Vec<(ScenarioArtifactId, ScenarioDefForm)>,
) -> Result<BTreeMap<ScenarioArtifactId, ProductionBakedGenesisCheckpoint>, PackagedQemuExecutorError>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory + Send + 'static,
    H::Owner: QemuAttemptHostResourceOwner + Send + 'static,
    crate::ComposedQemuAttemptResourceGuard<H::Owner>:
        QemuAttemptProcessResourceGuard + Send + 'static,
{
    let resource_ceiling = packaged_resource_ceiling(config)?;
    let capture_context = AttemptExecutionContext::new(
        resource_ceiling,
        ExecutionRetentionIntent::Discard,
        ExecutionCancellation::default(),
        ExecutionCheckpointRequest::default(),
        crucible_campaign::AttemptRetentionPolicyDisposition::Disabled,
    );
    let mut baked = BTreeMap::new();
    for (scenario_id, scenario) in scenarios {
        let baked_lifecycle = config.lifecycle.clone().with_run_state_root(
            config
                .lifecycle
                .run_state_root()
                .join("campaign-baked-genesis")
                .join(CampaignHash::from_bytes(scenario_id.content_id().digest()).to_hex()),
        );
        let mut baked_factory = QemuAttemptProductionVmLifecycleFactory::new(
            baked_lifecycle,
            ComposedQemuAttemptResourceGuardFactory::new(host.clone()),
        );
        let checkpoint =
            capture_production_baked_genesis(&mut baked_factory, &scenario, &capture_context)
                .map_err(|source| PackagedQemuExecutorError::BakedGenesis {
                    scenario: scenario_id,
                    source: Box::new(source),
                })?;
        baked.insert(scenario_id, checkpoint);
    }
    Ok(baked)
}

fn compose_packaged_qemu_executor_without_hot_fork<H>(
    storage: PackagedQemuExecutorStorage,
    basis: PackagedCampaignBasis,
    config: PackagedQemuExecutorConfig,
    shared: SharedQemuAttemptHostResourceFactory<H>,
    baked: BTreeMap<ScenarioArtifactId, ProductionBakedGenesisCheckpoint>,
) -> Result<PackagedQemuExecutor, PackagedQemuExecutorError>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory + Send + 'static,
    H::Owner: QemuAttemptHostResourceOwner + Send + 'static,
    crate::ComposedQemuAttemptResourceGuard<H::Owner>:
        QemuAttemptProcessResourceGuard + Send + 'static,
{
    let promotion_catalog = ProductionBakedGenesisReplayCatalogFactory::new(
        baked.into_values(),
        ComposedQemuAttemptResourceGuardFactory::new(shared.clone()),
    )?
    .with_savepoint_replay_config(config.lifecycle.clone());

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
        move |_store,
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
                            QemuFreshExecutionRunner::new(
                                lifecycle_factory,
                                QemuFreshModeledDriver,
                            )
                            .with_terminal_exact_retention_source(
                                Arc::clone(finding_exact_retention),
                            ),
                            evidence,
                        )
                    })
                    .collect(),
            ))
        },
    )
}

pub(super) fn preflight_packaged_scenario_catalog(
    repository: &CampaignRepository,
    scenarios: &BTreeSet<ScenarioArtifactId>,
) -> Result<Vec<(ScenarioArtifactId, ScenarioDefForm)>, PackagedQemuExecutorError> {
    let mut charged = 0;
    let mut semantic_bases = BTreeSet::new();
    let mut decoded = Vec::with_capacity(scenarios.len());
    for scenario_id in scenarios {
        let artifact = repository.load_scenario_artifact(*scenario_id)?;
        charge_packaged_scenario_catalog_bytes(
            &mut charged,
            artifact.canonical_bytes().len(),
            MAX_PACKAGED_SCENARIO_CATALOG_BYTES,
        )?;
        let scenario = decode_crucible_scenario_artifact(&artifact)?;
        if !semantic_bases.insert((scenario.world().id, scenario.scenario_def().id())) {
            return Err(PackagedQemuExecutorError::BakedGenesisCatalog(
                ProductionBakedGenesisReplayCatalogError::DuplicateBasis,
            ));
        }
        decoded.push((*scenario_id, scenario));
    }
    Ok(decoded)
}

pub(super) fn charge_packaged_scenario_catalog_bytes(
    charged: &mut usize,
    record_bytes: usize,
    maximum: usize,
) -> Result<(), PackagedQemuExecutorError> {
    *charged = charged
        .checked_add(record_bytes)
        .ok_or(PackagedQemuExecutorError::ScenarioCatalogBytesExceeded { maximum })?;
    if *charged > maximum {
        return Err(PackagedQemuExecutorError::ScenarioCatalogBytesExceeded { maximum });
    }
    Ok(())
}

#[derive(Clone)]
pub(super) struct PackagedCampaignBasis {
    pub(super) profile: ExecutorCompatibilityProfile,
    pub(super) scenarios: BTreeSet<ScenarioArtifactId>,
    pub(super) sources: BTreeMap<CampaignLineageId, AuthenticatedQemuHotForkSourceBasis>,
}

pub(super) fn authenticate_packaged_campaigns(
    repository: &Arc<CampaignRepository>,
    campaigns: &BTreeSet<CampaignName>,
    authenticate_hot_fork_sources: bool,
) -> Result<PackagedCampaignBasis, PackagedQemuExecutorError> {
    let mut campaigns = campaigns.iter();
    let first = campaigns
        .next()
        .ok_or(PackagedQemuExecutorError::NoCampaigns)?;
    let head = repository.head(first.as_str())?;
    let lineage = repository.load_lineage(head.snapshot().lineage())?;
    let mut lineages = BTreeSet::from([head.snapshot().lineage()]);
    let mut scenarios = BTreeSet::from([lineage.scenario_content()]);
    let profile = ExecutorCompatibilityProfile::from_lineage(&lineage);

    for campaign in campaigns {
        let head = repository.head(campaign.as_str())?;
        let lineage = repository.load_lineage(head.snapshot().lineage())?;
        if !profile.admits(&lineage) {
            return Err(PackagedQemuExecutorError::CampaignCompatibilityMismatch {
                campaign: campaign.clone(),
            });
        }
        lineages.insert(head.snapshot().lineage());
        scenarios.insert(lineage.scenario_content());
    }
    let sources = if authenticate_hot_fork_sources {
        let store = CampaignExecutorStore::new(Arc::clone(repository));
        let mut sources = BTreeMap::new();
        for lineage in lineages {
            let source =
                AuthenticatedQemuHotForkSourceBasis::authenticate(&store, lineage, &profile);
            if let Some(source) = admit_packaged_hot_fork_source_basis(source)? {
                sources.insert(lineage, source);
            }
        }
        sources
    } else {
        BTreeMap::new()
    };
    Ok(PackagedCampaignBasis {
        profile,
        scenarios,
        sources,
    })
}

pub(super) fn admit_packaged_hot_fork_source_basis(
    source: Result<AuthenticatedQemuHotForkSourceBasis, AuthenticatedQemuHotForkSourceBasisError>,
) -> Result<Option<AuthenticatedQemuHotForkSourceBasis>, AuthenticatedQemuHotForkSourceBasisError> {
    match source {
        Ok(source) => Ok(Some(source)),
        Err(AuthenticatedQemuHotForkSourceBasisError::NonCanonicalGenesis) => Ok(None),
        Err(source) => Err(source),
    }
}

pub(super) fn compose_packaged_qemu_executor_with_builders<H, P, B, I, R>(
    storage: PackagedQemuExecutorStorage,
    basis: PackagedCampaignBasis,
    config: PackagedQemuExecutorConfig,
    shared: SharedQemuAttemptHostResourceFactory<H>,
    build_promotions: B,
    build_initial_runners: I,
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
    I: FnOnce(
        &CampaignExecutorStore,
        &Arc<ExactCheckpointStore>,
        &Arc<dyn crate::automatic_finding_runner::FindingExactRetentionSource>,
        &SharedQemuAttemptHostResourceFactory<H>,
        &Path,
        usize,
        &PackagedWorldLifecycleTracker,
        &[QemuHotForkWorldAuxiliaryResourceBroker<
            crate::ComposedQemuAttemptResourceGuard<H::Owner>,
        >],
        &ProductionVmLifecycleConfig,
        AttemptResourceLimits,
    ) -> Result<PackagedQemuInitialRunnerBuild<R>, PackagedQemuExecutorError>,
    R: crate::QemuAttemptStartVerifier + crate::QemuSelectedOriginVerifier + Send + 'static,
    R::Error: std::error::Error + 'static,
{
    let PackagedQemuExecutorStorage {
        repository,
        checkpoint_backend,
    } = storage;
    let campaigns = config.campaigns.clone();
    let ledger_root = config.ledger_root.clone();
    let admission = PackagedAttemptAdmission::new(
        Arc::clone(&repository),
        basis.profile.clone(),
        basis.scenarios.clone(),
    );

    // Acquire process-wide ownership before mutating any native run-state
    // namespace. Reconcile durable run-authority journals and any legacy
    // `run-state.json` records strictly before retiring ephemeral namespaces.
    let gc_exclusion = repository.acquire_gc_exclusion_guard()?;
    let mut ledger = DirectoryAssignmentLedger::open(&config.ledger_root)?;
    let mut authority_reconciler = LinuxRunAuthorityReconciler;
    reconcile_packaged_run_authority(
        config.lifecycle.run_state_root(),
        config.daemon_epoch,
        &mut authority_reconciler,
    )?;
    reconcile_packaged_native_catalogs(config.lifecycle.run_state_root())?;
    let prepared_result_root =
        prepare_packaged_prepared_result_namespace(config.lifecycle.run_state_root())?;
    let prepared_result_namespace = PreparedResultJournalNamespace::open(prepared_result_root)?;
    let prepared_results = PreparedResultJournalConfig::new(
        prepared_result_namespace,
        MAX_PREPARED_SEMANTIC_RESULT_BYTES,
    );
    reconcile_stable_prepared_result_journals(
        &ledger,
        &admission,
        &prepared_results,
        &gc_exclusion,
    )?;
    drop(gc_exclusion);

    for campaign in &config.campaigns {
        loop {
            let summary =
                reconcile_pending_finding_candidates(repository.as_ref(), &mut ledger, campaign)
                    .map_err(PackagedQemuExecutorError::FindingRestart)?;
            if summary.remaining() == 0 {
                break;
            }
            if summary.released() == 0 {
                return Err(PackagedQemuExecutorError::FindingRestartNoProgress {
                    campaign: campaign.clone(),
                    remaining: summary.remaining(),
                });
            }
        }
    }
    let checkpoints = Arc::new(ExactCheckpointStore::new(
        checkpoint_backend,
        config.maximum_checkpoint_bytes,
    )?);
    let exact_pin_root = config.exact_pin_materialization_root();
    let (prepared_exact_pins, checkpoint_observer) = prepare_packaged_exact_pin_materializer(
        Arc::clone(&repository),
        Arc::clone(&checkpoints),
        config.campaigns.clone(),
        &ledger,
        &exact_pin_root,
    )?;
    let finding_exact_retention = prepared_exact_pins.finding_retention_source();
    let resource_ceiling = packaged_resource_ceiling(&config)?;
    let campaign_debug = Arc::new(crate::CampaignDebugQemuCapability::new(
        Arc::clone(&checkpoints),
        config
            .lifecycle
            .clone()
            .with_run_state_root(config.lifecycle.run_state_root().join("campaign-debug")),
        shared.clone(),
        resource_ceiling,
    ));
    let store = CampaignExecutorStore::new(Arc::clone(&repository));
    let worker_state_root = config.lifecycle.run_state_root().join("campaign-workers");
    let finding_replay_state_root = config
        .lifecycle
        .run_state_root()
        .join("campaign-finding-replays");
    let promotion_state_root = config
        .lifecycle
        .run_state_root()
        .join("campaign-checkpoint-promotions");
    let promotion_workers = build_promotions(
        &store,
        &checkpoints,
        &shared,
        &promotion_state_root,
        config.worker_count,
    );
    let lifecycles = PackagedWorldLifecycleTracker::new();
    let finding_replay_brokers = (0..config.worker_count)
        .map(|_| QemuHotForkWorldAuxiliaryResourceBroker::new())
        .collect::<Vec<_>>();
    let initial_runner_build = build_initial_runners(
        &store,
        &checkpoints,
        &finding_exact_retention,
        &shared,
        &worker_state_root,
        config.worker_count,
        &lifecycles,
        &finding_replay_brokers,
        &config.lifecycle,
        resource_ceiling,
    )?;
    if initial_runner_build.runners.len() != config.worker_count {
        return Err(PackagedQemuExecutorError::InitialRunnerCount {
            expected: config.worker_count,
            actual: initial_runner_build.runners.len(),
        });
    }
    let hot_fork_enabled = initial_runner_build.hot_fork_owner.is_some();
    if hot_fork_enabled != config.hot_fork.is_some() {
        return Err(PackagedQemuExecutorError::HotForkCompositionMismatch);
    }
    let hot_fork_retention = initial_runner_build
        .hot_fork_owner
        .as_ref()
        .map(|owner| owner.retention_admin());
    let hot_fork_owner = initial_runner_build.hot_fork_owner;
    let promotion_enabled = !promotion_workers.is_empty();
    let mut materialization = BTreeSet::from([ExecutorMaterializationCapability::ThinReplay]);
    if promotion_enabled {
        materialization.insert(ExecutorMaterializationCapability::ExactRestore);
    }
    if hot_fork_enabled {
        materialization.insert(ExecutorMaterializationCapability::HotFork);
    }
    let capabilities = ExecutorCapabilitySet::new(
        basis.profile.clone(),
        config.host_architecture,
        BTreeSet::from([config.qemu_profile]),
        materialization,
        config.capacity.maximum_concurrent_executions(),
        resource_ceiling,
        BTreeSet::from([config.store_namespace]),
    )?;
    let description = ExecutorDescription::new(config.daemon_epoch, capabilities)?;
    let supervisor =
        LocalExecutorSupervisor::new(ledger, admission, config.daemon_epoch, config.capacity);
    let executor = LocalExecutorCapabilityService::new(supervisor, description)?;
    let guest_selectable_diagnostics = config
        .guest_selectable_boundary_diagnostics
        .map(GuestSelectableBoundaryDiagnosticRecorder::stderr)
        .unwrap_or_default();
    let workers = initial_runner_build
        .runners
        .into_iter()
        .zip(finding_replay_brokers)
        .enumerate()
        .map(|(slot, ((fresh, evidence), finding_replay_broker))| {
            let finding_replay_lifecycle = config
                .lifecycle
                .clone()
                .with_run_state_root(finding_replay_state_root.join(format!("worker-{slot:03}")));
            let finding_replay_resources = QemuHotForkWorldAuxiliaryResourceFactory::new(
                finding_replay_broker,
                ComposedQemuAttemptResourceGuardFactory::new(shared.clone()),
            );
            let finding_replay_lifecycles = QemuAttemptProductionVmLifecycleFactory::new(
                finding_replay_lifecycle.clone(),
                finding_replay_resources,
            )
            .with_terminal_checkpoints(Arc::clone(&checkpoints));
            let finding_replay =
                packaged_finding_replay_runner(finding_replay_lifecycle, finding_replay_lifecycles);

            let lifecycle = config
                .lifecycle
                .clone()
                .with_run_state_root(worker_state_root.join(format!("worker-{slot:03}")));
            let resume_lifecycles = PackagedStatusLifecycleFactory {
                inner: QemuAttemptProductionVmLifecycleFactory::new(
                    lifecycle,
                    ComposedQemuAttemptResourceGuardFactory::new(shared.clone()),
                )
                .with_terminal_checkpoints(Arc::clone(&checkpoints)),
                lifecycles: lifecycles.clone(),
            };
            let resume_lifecycles = QemuObservedFreshAttemptLifecycleFactory::with_shared_evidence(
                resume_lifecycles,
                evidence.clone(),
            );
            let resume = QemuProductionExactResumeExecutionRunner::new(
                Arc::clone(&checkpoints),
                resume_lifecycles,
                QemuFreshModeledDriver,
            );
            let runner = QemuAttemptExecutionRouter::new(fresh, resume);
            let runner = QemuTerminalEvidenceExecutionRunner::new(runner, evidence.clone());
            let mut runner = AutomaticFindingExecutionRunner::new(
                store.clone(),
                Arc::clone(&finding_exact_retention),
                runner,
                finding_replay,
            )
            .with_exact_failure_evidence(evidence);
            if config.verify_determinism_findings {
                runner = runner.with_determinism_finding_verification();
            }
            let model = CrucibleExecutionModel::new(store.clone(), runner);
            PackagedStatusAttemptWorker {
                inner: RepositoryAttemptWorker::new(store.clone(), model)
                    .with_guest_selectable_boundary_diagnostics(
                        guest_selectable_diagnostics.clone(),
                    ),
                lifecycles: lifecycles.clone(),
            }
        })
        .collect();
    let pool = if promotion_enabled {
        LocalExecutorWorkerPool::start_with_checkpoint_promotions_and_observer(
            executor,
            store,
            checkpoints,
            workers,
            promotion_workers,
            checkpoint_observer,
            Some(prepared_results.clone()),
        )?
    } else {
        LocalExecutorWorkerPool::start_with_checkpoint_observer(
            executor,
            store,
            checkpoints,
            workers,
            checkpoint_observer,
            Some(prepared_results),
        )?
    };
    let pool_status = pool.service();
    let pool_shutdown = pool.shutdown_handle();
    let exact_pin_materializer = prepared_exact_pins.start(move || pool_shutdown.shutdown())?;
    let operational_status: Arc<dyn CampaignOperationalStatusProvider> =
        Arc::new(PackagedQemuOperationalStatusProvider {
            repository: Arc::clone(&repository),
            campaigns,
            ledger_root,
            pool: pool_status,
            lifecycles,
            materializer: exact_pin_materializer.status_handle(),
        });
    let endpoint = config.endpoint.path().to_owned();
    let listener = config.endpoint.bind()?;
    let service = ExecutorLocalService::from_managed_listener(
        listener,
        pool,
        UnixPeerExecutorIdentity::new(
            config.endpoint.owner_user_id(),
            config.endpoint.owner_group_id(),
        ),
        config.server,
    )?;
    Ok(PackagedQemuExecutor {
        repository_identity: repository,
        admitted_scenarios: basis.scenarios,
        endpoint,
        service,
        exact_pin_materializer,
        operational_status,
        hot_fork_owner,
        hot_fork_retention,
        campaign_debug,
    })
}

// These are every ephemeral native lifecycle tree created by the packaged
// composition. Durable exact/thin fallback records live under the campaign
// service state directory and are deliberately outside this restart cleanup.
pub(super) const PACKAGED_NATIVE_NAMESPACES: [&str; 7] = [
    "campaign-workers",
    "campaign-finding-replays",
    "campaign-checkpoint-promotions",
    "campaign-baked-genesis",
    "campaign-debug",
    "campaign-hot-fork-sources",
    "campaign-hot-fork-demanded",
];
pub(super) const PACKAGED_PREPARED_RESULT_NAMESPACE: &str = "campaign-prepared-results";

pub(super) fn prepare_packaged_prepared_result_namespace(
    run_state_root: &Path,
) -> Result<PathBuf, PackagedNativeCatalogRecoveryError> {
    let namespace = run_state_root.join(PACKAGED_PREPARED_RESULT_NAMESPACE);
    fs::create_dir_all(&namespace).map_err(|source| PackagedNativeCatalogRecoveryError::Io {
        operation: "create",
        path: namespace.clone(),
        source,
    })?;
    if !packaged_directory_presence(&namespace)? {
        return Err(PackagedNativeCatalogRecoveryError::InvalidPath { path: namespace });
    }
    sync_packaged_native_parent(&namespace)?;
    sync_packaged_native_parent(run_state_root)?;
    Ok(namespace)
}

pub(super) fn reconcile_packaged_native_catalogs(
    run_state_root: &Path,
) -> Result<(), PackagedNativeCatalogRecoveryError> {
    for namespace in PACKAGED_NATIVE_NAMESPACES {
        retire_packaged_native_namespace(run_state_root, namespace)?;
    }
    Ok(())
}

fn retire_packaged_native_namespace(
    parent: &Path,
    namespace: &'static str,
) -> Result<(), PackagedNativeCatalogRecoveryError> {
    let active = parent.join(namespace);
    let retired = parent.join(format!(".retired-{namespace}"));
    let active_present = packaged_directory_presence(&active)?;
    let retired_present = packaged_directory_presence(&retired)?;
    if active_present && retired_present {
        return Err(PackagedNativeCatalogRecoveryError::ConflictingGeneration { namespace });
    }
    if retired_present {
        remove_packaged_native_namespace(parent, &retired)?;
    }
    if !active_present {
        sync_packaged_native_parent(parent)?;
        return Ok(());
    }

    fs::rename(&active, &retired).map_err(|source| PackagedNativeCatalogRecoveryError::Io {
        operation: "rename",
        path: active,
        source,
    })?;
    sync_packaged_native_parent(parent)?;
    remove_packaged_native_namespace(parent, &retired)
}

fn packaged_directory_presence(path: &Path) -> Result<bool, PackagedNativeCatalogRecoveryError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => Ok(true),
        Ok(_) => Err(PackagedNativeCatalogRecoveryError::InvalidPath {
            path: path.to_path_buf(),
        }),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(PackagedNativeCatalogRecoveryError::Io {
            operation: "inspect",
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn remove_packaged_native_namespace(
    parent: &Path,
    retired: &Path,
) -> Result<(), PackagedNativeCatalogRecoveryError> {
    fs::remove_dir_all(retired).map_err(|source| PackagedNativeCatalogRecoveryError::Io {
        operation: "remove",
        path: retired.to_path_buf(),
        source,
    })?;
    sync_packaged_native_parent(parent)
}

fn sync_packaged_native_parent(parent: &Path) -> Result<(), PackagedNativeCatalogRecoveryError> {
    crate::anchored_fs::sync_directory_if_exists(parent).map_err(|source| {
        PackagedNativeCatalogRecoveryError::Io {
            operation: "synchronize parent",
            path: parent.to_path_buf(),
            source,
        }
    })
}
