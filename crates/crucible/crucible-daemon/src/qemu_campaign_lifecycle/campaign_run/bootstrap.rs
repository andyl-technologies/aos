//! Campaign repository bootstrap, guarded host wiring, and initial replay validation.

use super::*;
use crate::qemu_hot_fork_world_factory::AttemptWorkerFailureExt;

/// Executes one guarded scenario-default path through shared campaign ownership.
///
/// # Errors
///
/// Returns [`GuardedDefaultCampaignRunError`] when resource admission, artifact
/// authentication, campaign service coordination, QEMU execution, publication,
/// or bounded evidence capture fails.
pub fn run_guarded_default_campaign(
    request: GuardedDefaultCampaignRunRequest,
) -> Result<GuardedDefaultCampaignRun, GuardedDefaultCampaignRunError> {
    let host = AttemptHostResourceFactory::open(request.host.clone())
        .map_err(GuardedDefaultCampaignRunError::Host)?;
    run_guarded_default_campaign_with_hot_fork_host(request, host)
}

pub(in super::super) fn validate_post_boot_readiness<E>(
    trigger: &crucible_engine::PostBootReadinessTrigger,
    scenario: &ScenarioDefForm,
) -> Result<(), GuardedDefaultCampaignRunError<E>>
where
    E: Error + 'static,
{
    trigger.validate().map_err(|_| {
        GuardedDefaultCampaignRunError::Codec(CampaignCodecError::InvalidValue {
            reason: "post-boot readiness trigger failed fail-closed validation",
        })
    })?;
    let vm_nodes: BTreeSet<&str> = scenario
        .world()
        .vm_nodes()
        .iter()
        .map(|node| node.id.name.as_str())
        .collect();
    validate_post_boot_readiness_nodes(trigger, &vm_nodes)
}

fn validate_post_boot_readiness_nodes<E>(
    trigger: &crucible_engine::PostBootReadinessTrigger,
    vm_nodes: &BTreeSet<&str>,
) -> Result<(), GuardedDefaultCampaignRunError<E>>
where
    E: Error + 'static,
{
    match trigger {
        crucible_engine::PostBootReadinessTrigger::GuestMarker
        | crucible_engine::PostBootReadinessTrigger::VirtualTimeHorizon { .. } => Ok(()),
        crucible_engine::PostBootReadinessTrigger::ConsolePattern { node, .. } => {
            if let Some(node) = node
                && !vm_nodes.contains(node.name.as_str())
            {
                return Err(GuardedDefaultCampaignRunError::Codec(
                    CampaignCodecError::InvalidValue {
                        reason: "post-boot readiness console pattern names unknown scenario VM node",
                    },
                ));
            }
            Ok(())
        }
        crucible_engine::PostBootReadinessTrigger::NetworkPortReady { node, .. } => {
            if !vm_nodes.contains(node.name.as_str()) {
                return Err(GuardedDefaultCampaignRunError::Codec(
                    CampaignCodecError::InvalidValue {
                        reason: "post-boot readiness network port names unknown scenario VM node",
                    },
                ));
            }
            Ok(())
        }
        crucible_engine::PostBootReadinessTrigger::AllOf(children) => {
            for child in children {
                validate_post_boot_readiness_nodes(child, vm_nodes)?;
            }
            Ok(())
        }
    }
}

pub(in super::super) fn run_guarded_default_campaign_with_hot_fork_host<H>(
    request: GuardedDefaultCampaignRunRequest,
    host: H,
) -> Result<GuardedDefaultCampaignRun, GuardedDefaultCampaignRunError>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory,
    H::Owner: crucible_qemu_host::QemuHotForkChildProcessOwner<
            Authority = crucible_qemu_host::LinuxQemuHotForkChildProcessAuthority,
        > + Send
        + 'static,
{
    request
        .limits
        .validate()
        .map_err(GuardedDefaultCampaignRunError::Codec)?;
    validate_post_boot_readiness(&request.post_boot_readiness, &request.scenario)?;
    validate_initial_replay(&request)?;
    validate_resume_source(&request)?;
    validate_fresh_qemu_scenario_resources(&request.scenario, request.resources)
        .map_err(GuardedDefaultCampaignRunError::Resource)?;

    let formal_sink =
        super::formal_trace_emitters::formal_sink_slot_from_option(request.lifecycle.formal_sink());
    let repository = Arc::new(
        super::formal_trace_emitters::attach_campaign_fact_formal_trace_observer(
            CampaignRepository::new(
                Arc::new(MemoryBlobBackend::new(
                    "guarded-campaign-run-campaign",
                    DEFAULT_RUN_REPOSITORY_BYTES,
                )),
                Arc::new(MemoryRefBackend::new()),
            ),
            &formal_sink,
        ),
    );
    let store = CampaignExecutorStore::new(Arc::clone(&repository));
    let checkpoints = campaign_run_exact_checkpoint_store(&request)?;
    let exact_retention = Arc::new(CampaignRunFindingExactRetentionSource::new(
        store.clone(),
        Arc::clone(&checkpoints),
    ));

    let host = SharedQemuAttemptHostResourceFactory::new(host);
    let supplemental_oracle = request.supplemental_finding_oracle.clone();
    let (main, execution_evidence, mut hot_fork_teardown) = hot_fork::build_campaign_main_runner(
        &request,
        Arc::clone(&repository),
        store.clone(),
        Arc::clone(&checkpoints),
        Arc::clone(&exact_retention)
            as Arc<dyn crate::automatic_finding_runner::FindingExactRetentionSource>,
        host.clone(),
        supplemental_oracle.clone(),
    );
    let replay_production = QemuAttemptProductionVmLifecycleFactory::new(
        request.lifecycle.clone(),
        ComposedQemuAttemptResourceGuardFactory::new(host),
    )
    .with_terminal_checkpoints(checkpoints);
    let (replay_lifecycles, replay_evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(replay_production);
    let replay_capture = crate::automatic_finding_runner::QemuFindingReplayCaptureProducer::new(
        request.lifecycle.clone(),
        replay_evidence,
        crucible_campaign::MAX_FINDING_REPLAY_PUBLICATION_STATIC_BYTES,
    );
    let replay = QemuFreshExecutionRunner::new(
        replay_lifecycles,
        QemuFreshSupplementalModeledDriver::new(supplemental_oracle),
    )
    .with_finding_replay_capture(replay_capture);

    let mut runner = AutomaticFindingExecutionRunner::new(
        store,
        Arc::clone(&exact_retention)
            as Arc<dyn crate::automatic_finding_runner::FindingExactRetentionSource>,
        main,
        replay,
    )
    .with_exact_failure_evidence(execution_evidence.clone());
    if request.verify_determinism_findings {
        runner = runner.with_determinism_finding_verification();
    }
    if request.skip_finding_minimization {
        runner = runner.without_finding_minimization();
    }

    let hot_fork_owner = hot_fork_teardown.pool_owner();
    let result = run_guarded_default_campaign_with_repository_and_hot_fork(
        request,
        runner,
        execution_evidence,
        repository,
        exact_retention,
        hot_fork_owner.as_ref(),
    );
    hot_fork_teardown.orderly_shutdown();
    result
}

struct FreshOnlyMainRunner<R>(R);

impl<R> CrucibleExecutionRunner for FreshOnlyMainRunner<R>
where
    R: CrucibleExecutionRunner<
        Error = QemuFreshExecutionRunnerError<
            QemuObservedFreshAttemptLifecycleFactoryError<QemuAttemptProductionVmLifecycleError>,
            QemuFreshModeledDriverError,
        >,
    >,
{
    type Error = GuardedDefaultCampaignMainRunnerError;

    fn execute(
        &mut self,
        input: &crate::CrucibleAttemptExecution,
        context: &crate::AttemptExecutionContext,
    ) -> Result<crate::CrucibleExecutionOutcome, crate::AttemptWorkerFailure<Self::Error>> {
        self.0
            .execute(input, context)
            .map_err(|failure| failure.map(GuardedDefaultCampaignMainRunnerError::Fresh))
    }

    fn reconcile_execution(
        &mut self,
        disposition: crate::AttemptExecutionDisposition,
    ) -> Result<crate::AttemptExecutionReconciliationStep, crate::AttemptWorkerFailure<Self::Error>>
    {
        self.0
            .reconcile_execution(disposition)
            .map_err(|failure| failure.map(GuardedDefaultCampaignMainRunnerError::Fresh))
    }

    fn quarantine_pending_execution(&mut self) {
        self.0.quarantine_pending_execution();
    }
}

pub(in super::super) fn run_guarded_default_campaign_with_host<H>(
    request: GuardedDefaultCampaignRunRequest,
    host: H,
) -> Result<GuardedDefaultCampaignRun, GuardedDefaultCampaignRunError>
where
    H: QemuAttemptHostResourceFactory + QemuAttemptSelectedHostResourceFactory,
    H::Owner: Send + 'static,
{
    request
        .limits
        .validate()
        .map_err(GuardedDefaultCampaignRunError::Codec)?;
    validate_post_boot_readiness(&request.post_boot_readiness, &request.scenario)?;
    validate_initial_replay(&request)?;
    validate_resume_source(&request)?;
    validate_fresh_qemu_scenario_resources(&request.scenario, request.resources)
        .map_err(GuardedDefaultCampaignRunError::Resource)?;

    let formal_sink =
        super::formal_trace_emitters::formal_sink_slot_from_option(request.lifecycle.formal_sink());
    let repository = Arc::new(
        super::formal_trace_emitters::attach_campaign_fact_formal_trace_observer(
            CampaignRepository::new(
                Arc::new(MemoryBlobBackend::new(
                    "guarded-campaign-run-campaign",
                    request.limits.repository_max_bytes,
                )),
                Arc::new(MemoryRefBackend::new()),
            ),
            &formal_sink,
        ),
    );
    let store = CampaignExecutorStore::new(Arc::clone(&repository));
    let checkpoints = campaign_run_exact_checkpoint_store(&request)?;
    let exact_retention = Arc::new(CampaignRunFindingExactRetentionSource::new(
        store.clone(),
        Arc::clone(&checkpoints),
    ));

    let host = SharedQemuAttemptHostResourceFactory::new(host);
    let production = QemuAttemptProductionVmLifecycleFactory::new(
        request.lifecycle.clone(),
        ComposedQemuAttemptResourceGuardFactory::new(host.clone()),
    )
    .with_terminal_checkpoints(Arc::clone(&checkpoints));
    let (lifecycle_factory, execution_evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(production);
    let supplemental_oracle = request.supplemental_finding_oracle.clone();
    let main_driver = QemuFreshSupplementalModeledDriver::new(supplemental_oracle.clone());
    let main = QemuFreshExecutionRunner::new(lifecycle_factory, main_driver);
    let replay_lifecycle = request.lifecycle.clone().without_formal_sink();
    let replay_production = QemuAttemptProductionVmLifecycleFactory::new(
        replay_lifecycle.clone(),
        ComposedQemuAttemptResourceGuardFactory::new(host),
    )
    .with_terminal_checkpoints(Arc::clone(&checkpoints));
    let (replay_lifecycles, replay_evidence) =
        QemuObservedFreshAttemptLifecycleFactory::with_evidence(replay_production);
    let replay_capture = crate::automatic_finding_runner::QemuFindingReplayCaptureProducer::new(
        replay_lifecycle,
        replay_evidence,
        crucible_campaign::MAX_FINDING_REPLAY_PUBLICATION_STATIC_BYTES,
    );
    let replay = QemuFreshExecutionRunner::new(
        replay_lifecycles,
        QemuFreshSupplementalModeledDriver::new(supplemental_oracle),
    )
    .with_finding_replay_capture(replay_capture);

    let main = FreshOnlyMainRunner(
        main.with_terminal_exact_retention_source(Arc::clone(&exact_retention)
            as Arc<dyn crate::automatic_finding_runner::FindingExactRetentionSource>),
    );
    let mut runner = AutomaticFindingExecutionRunner::new(
        store,
        Arc::clone(&exact_retention)
            as Arc<dyn crate::automatic_finding_runner::FindingExactRetentionSource>,
        main,
        replay,
    )
    .with_exact_failure_evidence(execution_evidence.clone());
    if request.verify_determinism_findings {
        runner = runner.with_determinism_finding_verification();
    }
    if request.skip_finding_minimization {
        runner = runner.without_finding_minimization();
    }

    run_guarded_default_campaign_with_repository(
        request,
        runner,
        execution_evidence,
        repository,
        exact_retention,
    )
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn run_guarded_default_campaign_with_runner<R>(
    request: GuardedDefaultCampaignRunRequest,
    runner: R,
    execution_evidence: QemuAttemptExecutionEvidence,
) -> Result<GuardedDefaultCampaignRun, GuardedDefaultCampaignRunError<R::Error>>
where
    R: CrucibleExecutionRunner,
    R::Error: Error + Send + Sync + 'static,
{
    validate_post_boot_readiness(&request.post_boot_readiness, &request.scenario)?;
    validate_initial_replay(&request)?;
    validate_resume_source(&request)?;

    run_guarded_default_campaign_with_validated_runner(request, runner, execution_evidence)
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn run_guarded_default_campaign_with_validated_runner<R>(
    request: GuardedDefaultCampaignRunRequest,
    runner: R,
    execution_evidence: QemuAttemptExecutionEvidence,
) -> Result<GuardedDefaultCampaignRun, GuardedDefaultCampaignRunError<R::Error>>
where
    R: CrucibleExecutionRunner,
    R::Error: Error + Send + Sync + 'static,
{
    let repository_max_bytes = request.limits.repository_max_bytes;
    run_guarded_default_campaign_with_store(
        request,
        runner,
        execution_evidence,
        Arc::new(MemoryBlobBackend::new(
            "guarded-campaign-run-campaign",
            repository_max_bytes,
        )),
        Arc::new(MemoryRefBackend::new()),
    )
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn run_guarded_default_campaign_with_store<R>(
    request: GuardedDefaultCampaignRunRequest,
    runner: R,
    execution_evidence: QemuAttemptExecutionEvidence,
    blobs: Arc<dyn ImmutableBlobBackend>,
    refs: Arc<dyn MutableRefBackend>,
) -> Result<GuardedDefaultCampaignRun, GuardedDefaultCampaignRunError<R::Error>>
where
    R: CrucibleExecutionRunner,
    R::Error: Error + Send + Sync + 'static,
{
    let formal_sink =
        super::formal_trace_emitters::formal_sink_slot_from_option(request.lifecycle.formal_sink());
    let repository = Arc::new(
        super::formal_trace_emitters::attach_campaign_fact_formal_trace_observer(
            CampaignRepository::new(blobs, refs),
            &formal_sink,
        ),
    );
    let checkpoints = campaign_run_exact_checkpoint_store(&request)?;
    let exact_retention = Arc::new(CampaignRunFindingExactRetentionSource::new(
        CampaignExecutorStore::new(Arc::clone(&repository)),
        checkpoints,
    ));

    run_guarded_default_campaign_with_repository(
        request,
        runner,
        execution_evidence,
        repository,
        exact_retention,
    )
}

pub(super) fn run_guarded_default_campaign_with_repository<R>(
    request: GuardedDefaultCampaignRunRequest,
    runner: R,
    execution_evidence: QemuAttemptExecutionEvidence,
    repository: Arc<CampaignRepository>,
    exact_retention: Arc<CampaignRunFindingExactRetentionSource>,
) -> Result<GuardedDefaultCampaignRun, GuardedDefaultCampaignRunError<R::Error>>
where
    R: CrucibleExecutionRunner,
    R::Error: Error + Send + Sync + 'static,
{
    run_guarded_default_campaign_with_repository_and_hot_fork(
        request,
        runner,
        execution_evidence,
        repository,
        exact_retention,
        None,
    )
}

fn run_guarded_default_campaign_with_repository_and_hot_fork<R>(
    request: GuardedDefaultCampaignRunRequest,
    runner: R,
    execution_evidence: QemuAttemptExecutionEvidence,
    repository: Arc<CampaignRepository>,
    exact_retention: Arc<CampaignRunFindingExactRetentionSource>,
    hot_fork_owner: Option<&Arc<hot_fork::CampaignRunHotForkPoolOwner>>,
) -> Result<GuardedDefaultCampaignRun, GuardedDefaultCampaignRunError<R::Error>>
where
    R: CrucibleExecutionRunner,
    R::Error: Error + Send + Sync + 'static,
{
    request
        .limits
        .validate()
        .map_err(GuardedDefaultCampaignRunError::Codec)?;
    if let Some(closure) = &request.initial_replay_closure {
        closure
            .publish(&repository, &request.scenario, &request.initial_schedule)
            .map_err(GuardedDefaultCampaignRunError::ReplayClosure)?;
    }
    let artifacts = CrucibleCampaignArtifactStore::new(Arc::clone(&repository));
    let initial_schedule = request.initial_schedule.clone();
    let scenario_content = artifacts
        .import_scenario(&request.scenario)
        .map_err(GuardedDefaultCampaignRunError::Artifact)?;
    let genesis_content = if request.initial_replay_closure.is_some() {
        artifacts.import_configuration_with_selections(&request.scenario, &initial_schedule)
    } else {
        artifacts.import_configuration(&request.scenario, &initial_schedule)
    }
    .map_err(GuardedDefaultCampaignRunError::Artifact)?;
    let lineage = default_run_lineage(&request, scenario_content, genesis_content)?;
    let supplemental_finding_source = request
        .supplemental_finding_oracle
        .as_deref()
        .map(GuardedCampaignFindingOracle::source)
        .map(GuardedCampaignFindingOracleSource::identity);
    let policy = local_campaign_policy(
        &lineage,
        request.seed,
        &request.discovery_stop,
        request.exploration,
        supplemental_finding_source,
    )?;
    let campaign = CampaignName::new(format!(
        "guarded-campaign-run-{:016x}",
        request.seed.decision_rng_root_seed()
    ))
    .map_err(GuardedDefaultCampaignRunError::Codec)?;
    let principal = CampaignPrincipal::new("local:guarded-campaign-run")
        .map_err(GuardedDefaultCampaignRunError::Codec)?;
    let client = CampaignClient::new(RepositoryCampaignService::new(
        repository.as_ref(),
        LocalRunAuthorizer {
            principal: principal.clone(),
            campaign: campaign.clone(),
        },
    ));
    let created = client
        .create_campaign(
            &CreateCampaignRequest::new(
                principal.clone(),
                campaign.clone(),
                lineage.clone(),
                policy.clone(),
            )
            .map_err(GuardedDefaultCampaignRunError::Codec)?,
        )
        .map_err(GuardedDefaultCampaignRunError::Service)?;
    let created_state = repository
        .state(campaign.as_str())
        .map_err(GuardedDefaultCampaignRunError::Repository)?;
    let (maximum_branch_requests, maximum_attempts) = request.exploration.map_or_else(
        || {
            let extra_attempts = if request.resume_source.is_some() {
                2
            } else {
                1
            };
            (
                request.limits.max_choices,
                request.limits.max_choices.saturating_add(extra_attempts),
            )
        },
        |exploration| {
            (
                exploration.maximum_attempts(),
                exploration.maximum_attempts(),
            )
        },
    );
    let funded = apply_campaign_control(
        &client,
        &principal,
        &campaign,
        created.snapshot(),
        0,
        CampaignControlAction::GrantBudget(
            BudgetGrant::new(maximum_branch_requests, maximum_attempts)
                .map_err(GuardedDefaultCampaignRunError::Codec)?,
        ),
    )?;
    let running = apply_campaign_control(
        &client,
        &principal,
        &campaign,
        funded,
        1,
        CampaignControlAction::Resume,
    )?;
    let running_state = repository
        .state(campaign.as_str())
        .map_err(GuardedDefaultCampaignRunError::Repository)?;

    // Admit the caller's exact starting configuration and stop before the
    // supervisor can manufacture its automatic NextChoice discovery.
    let discovery = DiscoveryRequest::new(
        CampaignCommandId::from_hash(CampaignHash::derive(
            "crucible.daemon.guarded-campaign-run-discovery.v1",
            &[],
        )),
        running,
        genesis_content,
        request.discovery_stop.clone(),
    )
    .map_err(GuardedDefaultCampaignRunError::Codec)?;
    client
        .submit_discovery_request(
            &SubmitCampaignDiscoveryRequest::new(principal.clone(), campaign.clone(), discovery)
                .map_err(GuardedDefaultCampaignRunError::Codec)?,
        )
        .map_err(GuardedDefaultCampaignRunError::Service)?;

    let store = CampaignExecutorStore::new(Arc::clone(&repository));
    if let Some(oracle) = request.supplemental_finding_oracle.as_deref() {
        let source_record = oracle.source();
        let expected_scenario =
            ScenarioDefId::from_hash(CampaignHash::from_bytes(request.scenario.id().bytes));
        if source_record.scenario() != expected_scenario {
            return Err(GuardedDefaultCampaignRunError::Codec(
                CampaignCodecError::InvalidValue {
                    reason: "supplemental finding source names another scenario",
                },
            ));
        }
        let source = source_record.content_id();
        let source_bytes = source_record.canonical_bytes();
        store
            .publish_executor_trace_leaf(source, SUPPLEMENTAL_FINDING_SOURCE_SCHEMA, &source_bytes)
            .map_err(GuardedDefaultCampaignRunError::Repository)?;
    }
    let model = CrucibleExecutionModel::new(store.clone(), runner);
    let executor_profile = ExecutorCompatibilityProfile::from_lineage(&lineage);
    let daemon_epoch =
        DaemonEpoch::from_bytes([0x59; 16]).map_err(GuardedDefaultCampaignRunError::Codec)?;
    let executor_service = SynchronousCampaignExecutor::new(
        store.clone(),
        exact_retention,
        model,
        RepositoryAttemptAdmission::new(Arc::clone(&repository), executor_profile),
        daemon_epoch,
        request.resources,
        request.cancellation.clone(),
    )
    .with_reconciliation_steps(request.limits.reconciliation_steps);
    let capture_checkpoints = request.capture_reached_stop.as_ref().or_else(|| {
        request
            .resume_source
            .as_ref()
            .map(|source| &source.checkpoints)
    });
    let executor_service = match capture_checkpoints {
        Some(checkpoints) => executor_service
            .with_checkpoint_capture(Arc::clone(checkpoints))
            .map_err(GuardedDefaultCampaignRunError::ExecutorCapacity)?,
        None => executor_service,
    };
    let (planner, formal_planner) = local_campaign_planner(
        &repository,
        request.exploration,
        request.formal_oracle.as_deref(),
        request.limits.planner_scan_limit,
    )?;
    let executor = CampaignExecutorDriver::new(
        Arc::clone(&repository),
        crucible_campaign::ExecutorClient::new(executor_service),
        daemon_epoch,
        1,
        request.resources,
        ExecutionRetentionIntent::Discard,
        request.limits.executor_scan_limit,
    )
    .map_err(GuardedDefaultCampaignRunError::ExecutorConfiguration)?;
    let mut supervisor = CampaignSupervisor::new(
        Arc::clone(&repository),
        campaign.clone(),
        planner,
        executor,
        1,
    )
    .map_err(GuardedDefaultCampaignRunError::SupervisorConfiguration)?;

    let mut watch_frames = Vec::new();
    if request.collect_watch_frames {
        let initial_evidence = execution_evidence
            .snapshot()
            .map_err(GuardedDefaultCampaignRunError::Evidence)?;
        watch_frames.push(campaign_watch_frame(
            &repository,
            &campaign,
            created.snapshot(),
            &initial_evidence,
            None,
        )?);
        watch_frames.push(campaign_watch_frame(
            &repository,
            &campaign,
            running,
            &initial_evidence,
            None,
        )?);
    }
    let all_candidates = request
        .exploration
        .map(|_| publish_all_candidates_generator(&repository))
        .transpose()
        .map_err(GuardedDefaultCampaignRunError::Repository)?;
    let execution = drive_default_campaign(
        DefaultRunContext {
            repository: &repository,
            client: &client,
            execution_evidence: &execution_evidence,
            principal: &principal,
            campaign: &campaign,
            policy: policy.id().map_err(GuardedDefaultCampaignRunError::Codec)?,
            discovery_stop: &request.discovery_stop,
            initial_configuration_content: genesis_content,
            exploration: request.exploration,
            all_candidates,
            scenario: &request.scenario,
            scenario_content,
            executor_store: &store,
            supplemental_finding_oracle: request.supplemental_finding_oracle.as_deref(),
            formal_oracle: request.formal_oracle.as_deref(),
            formal_planner,
            hot_fork_owner,
            limits: request.limits,
        },
        vec![created_state, running_state],
        watch_frames,
        request.collect_watch_frames,
        request.capture_reached_stop.is_some(),
        request.resume_source.as_ref(),
        &mut supervisor,
    )?;
    let finding_export = capture_final_finding_export_with_limits(
        &client,
        &principal,
        &campaign,
        execution.final_snapshot,
        &request.cancellation,
        request.limits.finding_export_max_bytes,
        request.limits.finding_export_deadline,
    )?;
    materialize_result(
        &repository,
        campaign,
        execution,
        finding_export,
        request.capture_reached_stop.as_deref(),
        request.resume_source.as_ref(),
        request.lifecycle.run_ceiling_ticks(),
    )
}

pub(super) fn campaign_run_exact_checkpoint_store<E>(
    request: &GuardedDefaultCampaignRunRequest,
) -> Result<Arc<ExactCheckpointStore>, GuardedDefaultCampaignRunError<E>>
where
    E: Error + 'static,
{
    request
        .capture_reached_stop
        .as_ref()
        .or_else(|| {
            request
                .resume_source
                .as_ref()
                .map(|source| &source.checkpoints)
        })
        .cloned()
        .map_or_else(
            || {
                let root = request
                    .lifecycle
                    .run_state_root()
                    .join("campaign-finding-exact-checkpoints");
                ExactCheckpointStore::new(
                    Arc::new(DirectoryBlobBackend::new(
                        "guarded-campaign-run-exact-checkpoints",
                        root,
                    )),
                    request.resources.maximum_disk_bytes(),
                )
                .map(Arc::new)
                .map_err(GuardedDefaultCampaignRunError::ExactCheckpoint)
            },
            Ok,
        )
}

fn default_run_lineage<E>(
    request: &GuardedDefaultCampaignRunRequest,
    scenario_content: crucible_campaign::ScenarioArtifactId,
    genesis_content: crucible_campaign::ConfigurationArtifactId,
) -> Result<CampaignLineage, GuardedDefaultCampaignRunError<E>>
where
    E: Error + 'static,
{
    let encoded = crate::encode_crucible_scenario_artifact(&request.scenario)
        .map_err(GuardedDefaultCampaignRunError::Artifact)?;
    let scenario = encoded.scenario();
    let genesis = Configuration {
        def: request.scenario.scenario_def(),
        schedule: request.initial_schedule.clone(),
    }
    .id();
    let lineage = CampaignLineage::new(
        scenario,
        scenario_content,
        crucible_campaign::ConfigurationId::from_hash(CampaignHash::from_bytes(genesis.bytes)),
        genesis_content,
        request.engine_build_id.clone(),
        request.qemu_build_id.clone(),
        BTreeMap::from([
            (
                String::from("control"),
                crucible_control_api::CONTROL_PROTOCOL_VERSION,
            ),
            (
                String::from("shared-memory"),
                crucible_engine::SHMEM_ABI_VERSION,
            ),
        ]),
        encoded.payload_schema(),
        crate::EXACT_CHECKPOINT_ROOT_SCHEMA_VERSION,
    )
    .map_err(GuardedDefaultCampaignRunError::Codec)?;
    if let Some(pin) = request
        .formal_oracle
        .as_deref()
        .and_then(GuardedCampaignFormalOracleEvaluator::lineage_pin)
    {
        return lineage
            .with_formal_oracle(pin)
            .map_err(GuardedDefaultCampaignRunError::Codec);
    }
    Ok(lineage)
}

pub(super) fn validate_initial_replay<E>(
    request: &GuardedDefaultCampaignRunRequest,
) -> Result<(), GuardedDefaultCampaignRunError<E>>
where
    E: Error + 'static,
{
    if request.exploration.is_some()
        && (request.capture_reached_stop.is_some() || request.resume_source.is_some())
    {
        return Err(GuardedDefaultCampaignInvariantError::ConflictingExplorationMode.into());
    }
    match &request.initial_replay_closure {
        Some(closure) => closure
            .validate_for_schedule(&request.scenario, &request.initial_schedule)
            .map_err(GuardedDefaultCampaignRunError::ReplayClosure),
        None if replay_closure::schedule_selection_ids(&request.initial_schedule)
            .map_err(GuardedDefaultCampaignRunError::ReplayClosure)?
            .is_empty() =>
        {
            Ok(())
        }
        None => Err(GuardedDefaultCampaignRunError::ReplayClosure(
            GuardedCampaignReplayClosureError::Invalid {
                reason: "a nonempty initial schedule requires its authenticated choice closure",
            },
        )),
    }
}

pub(super) fn apply_campaign_control<S, E>(
    client: &CampaignClient<S>,
    principal: &CampaignPrincipal,
    campaign: &CampaignName,
    snapshot: CampaignSnapshotId,
    ordinal: u64,
    action: CampaignControlAction,
) -> Result<CampaignSnapshotId, GuardedDefaultCampaignRunError<E>>
where
    S: crucible_campaign::CampaignService,
    S::Error: crucible_campaign::CampaignServiceFailureSource,
    E: Error + 'static,
{
    let command = CampaignCommandId::from_hash(CampaignHash::derive(
        "crucible.daemon.guarded-campaign-run-control.v1",
        &ordinal.to_be_bytes(),
    ));
    let request = ApplyCampaignCommandRequest::new(
        principal.clone(),
        campaign.clone(),
        crucible_campaign::ControlRequest {
            command,
            expected_snapshot: snapshot,
            action,
        },
    )
    .map_err(GuardedDefaultCampaignRunError::Codec)?;
    client
        .apply_campaign_command(&request)
        .map(|response| response.new_snapshot())
        .map_err(GuardedDefaultCampaignRunError::Service)
}
