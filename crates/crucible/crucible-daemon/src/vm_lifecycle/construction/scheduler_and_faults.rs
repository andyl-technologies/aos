//! Scheduler construction, fault-runtime restoration, and storage coordinator wiring.
//!
//! This module owns Phase 3 of production lifecycle construction: building or
//! restoring the [`SingleScheduler`], verifying hot-fork host-I/O projections,
//! constructing or restoring the signal/network fault runtime and interceptor,
//! attaching block and 9p fault coordinators, and assembling the
//! [`BackendQuantumLoop`].

use super::branch_sequence::{configured_branches, first_configured_branch};
use super::hydration::{
    PreparedConstructionBasis, hydrate_checkpoint_signal_artifacts,
    validate_restored_fault_replay_alignment,
};
use super::node_assembly::AssembledNodes;
use super::*;

/// Reports whether multiple live nodes share mutable production fault or
/// storage coordinators that must not race across OS worker threads.
pub(in crate::vm_lifecycle) fn shared_multi_node_fault_coordinators_active(
    live_node_count: usize,
    block_bindings: &BTreeMap<NodeId, storage_faults::ProductionBlockBinding>,
    ninep_bindings: &BTreeMap<NodeId, storage_faults::ProductionNinepBinding>,
    node_service_states: &BTreeMap<NodeId, ProductionNodeServiceState>,
    topology: &crucible_engine::model::WorldFaultTopology,
) -> bool {
    if live_node_count <= 1 {
        return false;
    }
    if !topology.storage_arrays.is_empty() {
        return true;
    }
    let live_coordinated_nodes = block_bindings
        .keys()
        .chain(ninep_bindings.keys())
        .filter(|node| {
            node_service_states.get(*node) != Some(&ProductionNodeServiceState::PermanentlyFailed)
        })
        .collect::<BTreeSet<_>>()
        .len();
    live_coordinated_nodes > 1
}

/// Assembled scheduler, quantum loop, fault runtime, and replay continuations
/// ready for transfer into [`ProductionVmLifecycleLoop`].
pub(super) struct WiredSchedulerAndFaults {
    pub(super) inner:
        BackendQuantumLoop<SingleScheduler, QemuNodeSet, ProductionFaultNetworkInterceptor>,
    pub(super) block_devices: storage_faults::ProductionBlockDevices,
    pub(super) storage_fault_observations: storage_faults::ProductionStorageObservations,
    pub(super) storage_choice_pause: storage_faults::SharedLiveStorageChoicePause,
    pub(super) fault_runtime: Arc<std::sync::Mutex<ProductionFaultRuntime>>,
    pub(super) fault_replay_installed: bool,
    pub(super) fault_search_overrides_installed: bool,
    pub(super) trigger_graph: EventGraph,
    pub(super) signal_artifact_objects: Arc<BTreeMap<ContentHash, Vec<u8>>>,
    pub(super) active_branch: Option<ProductionVmBranchConfig>,
    pub(super) continuation_branches: VecDeque<ProductionVmBranchConfig>,
    pub(super) signal_fault_branches: VecDeque<crucible_engine::SignalFaultCampaignBranch>,
    pub(super) failed_host_io: BTreeMap<NodeId, ProductionFailedNodeState>,
    pub(super) exact_ram_parents: BTreeMap<ContentHash, ProductionExactRamPublishedParent>,
    pub(super) repository_exact_ram_rebase: Option<ProductionRepositoryExactRamRebase>,
}

/// Constructs or restores the scheduler and fault runtime, installs storage
/// fault coordinators, and wraps them into a [`BackendQuantumLoop`].
pub(super) fn wire_scheduler_and_faults(
    scenario: &ScenarioDef,
    source: &ScenarioDefForm,
    config: &ProductionVmLifecycleConfig,
    basis: &mut PreparedConstructionBasis,
    assembled: &mut AssembledNodes,
    hot_fork_restore: &mut Option<ProductionVmHotForkRestore>,
) -> Result<WiredSchedulerAndFaults, LifecycleApiError> {
    let mut scheduler =
        build_or_restore_scheduler(scenario, source, config, basis, assembled, hot_fork_restore)?;

    if let Some(restore) = hot_fork_restore.as_mut() {
        let scheduler_identity = restore.scheduler_identity;
        let expected_host_io = std::mem::take(&mut restore.active_host_io);
        for (node, expected) in expected_host_io {
            let observed = assembled
                .backends
                .checkpoint_host_io_projection(&node, scheduler_identity)
                .map_err(|error| {
                    loop_factory_error(format!(
                        "capture adopted host-I/O projection for `{}`: {error}",
                        node.name
                    ))
                })?;
            if observed != expected {
                return Err(loop_factory_error(format!(
                    "adopted host-I/O continuation differs for `{}`",
                    node.name
                )));
            }
        }
        assembled
            .repository_parent_targets
            .extend(std::mem::take(&mut restore.inherited_exact_ram_rebase));
    }

    let repository_parent_targets = std::mem::take(&mut assembled.repository_parent_targets);
    let repository_exact_ram_rebase = if repository_parent_targets.is_empty() {
        None
    } else {
        Some(ProductionRepositoryExactRamRebase {
            targets: repository_parent_targets,
        })
    };

    let trigger_graph = source
        .plan()
        .lower_to_event_graph_for_world(source.world())
        .map_err(|error| loop_factory_error(format!("lower scenario trigger plan: {error}")))?
        .into_event_graph();
    let signal_plan = source.plan().fault_signals().clone();
    let signal_plan_active = !signal_plan.programs().is_empty();
    let (signal_artifact_objects, signal_artifacts) =
        prepare_signal_artifacts(&signal_plan, config, basis, hot_fork_restore.is_some())?;

    if let Some(sink) = config.formal_sink() {
        assembled.backends.set_formal_sink(Some(Arc::clone(sink)));
    }
    if config.guest_tape_sink().is_some() {
        assembled.backends.set_guest_tape_storage_recording(true);
    }

    let storage_fault_observations = Arc::new(std::sync::Mutex::new(
        storage_faults::ProductionFaultObservationJournal::default(),
    ));
    let (
        fault_runtime,
        fault_evaluation_cursor,
        network_interceptor,
        pending_network_outputs,
        restored_committed_frontier,
        restored_future_signal_fault_branches,
    ) = build_or_restore_fault_runtime(FaultRuntimeBuildInput {
        scenario,
        source,
        config,
        basis,
        backends: &mut assembled.backends,
        scheduler: &mut scheduler,
        signal_plan,
        signal_artifacts,
        storage_fault_observations: Arc::clone(&storage_fault_observations),
        is_hot_fork: hot_fork_restore.is_some(),
    })?;

    let fault_replay_installed =
        config.fault_replay.is_some() && signal_plan_active && basis.restore_checkpoint.is_none();
    let fault_search_overrides_installed = fault_runtime
        .lock()
        .map_err(|_| loop_factory_error("production fault runtime lock is poisoned"))?
        .has_search_overrides();

    let storage_choice_pause = storage_faults::SharedLiveStorageChoicePause::new();
    let block_devices = attach_storage_fault_coordinators(
        scenario,
        source,
        config,
        assembled,
        &fault_runtime,
        &fault_evaluation_cursor,
        &storage_fault_observations,
        &storage_choice_pause,
    )?;

    let (active_branch, continuation_branches) = basis.restore_checkpoint.as_ref().map_or_else(
        || {
            let mut branches = configured_branches(config).cloned();
            (branches.next(), branches.collect())
        },
        |checkpoint| (checkpoint.branch.clone(), VecDeque::new()),
    );
    let signal_fault_branches = if basis.restore_checkpoint.is_some() {
        let branches: VecDeque<_> = restored_future_signal_fault_branches.into_iter().collect();
        if let Some(first_future) = branches.front() {
            scheduler
                .set_branch_frontier_cap(first_future.frontier())
                .map_err(|error| {
                    loop_factory_error(format!("cap restored QEMU branch frontier: {error}"))
                })?;
        }
        branches
    } else {
        config
            .signal_fault_replay
            .as_ref()
            .map_or_else(VecDeque::new, |replay| {
                replay.branches().iter().cloned().collect()
            })
    };

    let backends = std::mem::replace(&mut assembled.backends, QemuNodeSet::new());
    let inner = if basis.restore_checkpoint.is_some() {
        BackendQuantumLoop::from_restored_network_state(
            scheduler,
            backends,
            network_interceptor,
            pending_network_outputs,
            restored_committed_frontier,
        )
    } else {
        BackendQuantumLoop::with_network_output_interceptor(
            scheduler,
            backends,
            network_interceptor,
        )
    };

    let failed_host_io = basis
        .restore_checkpoint
        .as_ref()
        .map_or_else(BTreeMap::new, |checkpoint| {
            checkpoint.failed_host_io.clone()
        });
    let mut exact_ram_parents = BTreeMap::new();
    if let Some(checkpoint) = &basis.restore_checkpoint {
        let targets = checkpoint
            .targets
            .iter()
            .filter_map(|(node, target)| {
                target
                    .native_exact_ram()
                    .cloned()
                    .map(|exact_ram| (node.clone(), exact_ram))
            })
            .collect::<BTreeMap<_, _>>();
        if !targets.is_empty() {
            exact_ram_parents.insert(
                checkpoint.configuration.id(),
                ProductionExactRamPublishedParent {
                    closure: checkpoint.identity,
                    targets,
                },
            );
        }
    }

    Ok(WiredSchedulerAndFaults {
        inner,
        block_devices,
        storage_fault_observations,
        storage_choice_pause,
        fault_runtime,
        fault_replay_installed,
        fault_search_overrides_installed,
        trigger_graph,
        signal_artifact_objects,
        active_branch,
        continuation_branches,
        signal_fault_branches,
        failed_host_io,
        exact_ram_parents,
        repository_exact_ram_rebase,
    })
}

fn build_or_restore_scheduler(
    scenario: &ScenarioDef,
    source: &ScenarioDefForm,
    config: &ProductionVmLifecycleConfig,
    basis: &PreparedConstructionBasis,
    assembled: &AssembledNodes,
    hot_fork_restore: &mut Option<ProductionVmHotForkRestore>,
) -> Result<SingleScheduler, LifecycleApiError> {
    let mut runtime_scenario = SchedulerLivenessScenario::from_runnable_world(
        &scenario.id().to_hex(),
        config.quantum_budget,
        SimInstant {
            ticks: config.run_ceiling_ticks,
        },
        assembled.initial_ticks,
        source.world(),
    )
    .with_scenario_def(scenario.clone());
    if let Some(interval_ticks) = config.rendezvous_interval_ticks {
        runtime_scenario = runtime_scenario
            .with_rendezvous_interval(SimDuration {
                ticks: interval_ticks,
            })
            .map_err(|error| loop_factory_error(format!("configure QEMU rendezvous: {error}")))?;
    }

    let journal_store: Arc<dyn crucible_engine::scheduler::RunJournalSegmentStore> = Arc::new(
        crucible_engine::scheduler::DirectoryRunJournalSegmentStore::open_lazy(
            basis.run_directory.path().join("run-journal-segments"),
            crucible_engine::scheduler::DEFAULT_MAXIMUM_EVENT_LOG_BYTES,
        ),
    );
    let mut scheduler = if let Some(checkpoint) = &basis.restore_checkpoint
        && let Some(hot_scheduler) = hot_fork_restore
            .as_mut()
            .and_then(|restore| restore.hot_fork_scheduler.take())
    {
        hot_scheduler
            .fork_for_hot_continuation(
                scenario.id(),
                &checkpoint.scheduler,
                Arc::clone(&basis.checkpoint_dag),
                Some(Arc::clone(&journal_store)),
            )
            .map_err(|error| {
                loop_factory_error(format!("fork hot-fork scheduler continuation: {error}"))
            })?
    } else {
        let mut scheduler = SingleScheduler::new_with_event_log_and_journal_stores(
            runtime_scenario,
            Arc::clone(&basis.checkpoint_dag),
            Arc::clone(&journal_store),
        )
        .map_err(|error| loop_factory_error(format!("construct QEMU scheduler: {error}")))?;
        if let Some(checkpoint) = &basis.restore_checkpoint {
            scheduler
                .attach_world_network_links(source.world())
                .map_err(|error| {
                    loop_factory_error(format!("attach QEMU World network: {error}"))
                })?;
            let hot_fork_journal_position = hot_fork_restore
                .as_mut()
                .and_then(|restore| restore.journal_position.take());
            checkpoint
                .scheduler
                .restore_into_with_journal_position(&mut scheduler, hot_fork_journal_position)
                .map_err(|error| {
                    loop_factory_error(format!("restore exact scheduler continuation: {error}"))
                })?;
        }
        scheduler
    };
    scheduler.set_max_quantum_ticks(config.max_quantum_ticks());
    if let Some(sink) = config.formal_sink() {
        scheduler.set_formal_sink(Some(Arc::clone(sink)));
    }
    if let Some(sink) = config.guest_tape_sink() {
        scheduler.set_guest_tape_sink(Some(Arc::clone(sink)));
    }

    if basis.restore_checkpoint.is_some() {
        if hot_fork_restore.is_some() {
            // Boot must reactivate the captured Halted state, not a fresh runnable node.
            for (node, state) in &assembled.node_service_states {
                if *state == ProductionNodeServiceState::PoweredOff {
                    scheduler
                        .require_vm_node_activity(node, SchedulerNodeActivity::Halted)
                        .map_err(|error| {
                            loop_factory_error(format!(
                                "restore powered-off hot-fork scheduler node `{}`: {error}",
                                node.name
                            ))
                        })?;
                }
            }
        }
    } else {
        if let Some(frontier) = first_configured_branch(config)
            .map(|branch| branch.frontier)
            .or_else(|| {
                config
                    .signal_fault_replay
                    .as_ref()
                    .and_then(|replay| replay.branches().first())
                    .map(crucible_engine::SignalFaultCampaignBranch::frontier)
            })
        {
            scheduler
                .set_branch_frontier_cap(frontier)
                .map_err(|error| {
                    loop_factory_error(format!("cap QEMU branch frontier: {error}"))
                })?;
        }
        scheduler
            .attach_world_network_links(source.world())
            .map_err(|error| loop_factory_error(format!("attach QEMU World network: {error}")))?;
        scheduler
            .install_branch_network_choices(config.branch_network_choices.clone())
            .map_err(|error| {
                loop_factory_error(format!("install QEMU network branch choices: {error}"))
            })?;
        scheduler
            .install_app_random_branch_selections(config.app_random_branch_selections.clone())
            .map_err(|error| {
                loop_factory_error(format!(
                    "install QEMU app-random branch selections: {error}"
                ))
            })?;
    }

    Ok(scheduler)
}

type PreparedSignalArtifacts = (
    Arc<BTreeMap<ContentHash, Vec<u8>>>,
    Option<Arc<dyn SignalArtifactProvider>>,
);

fn prepare_signal_artifacts(
    signal_plan: &crucible_engine::model::FaultSignalPlan,
    config: &ProductionVmLifecycleConfig,
    basis: &PreparedConstructionBasis,
    is_hot_fork: bool,
) -> Result<PreparedSignalArtifacts, LifecycleApiError> {
    if signal_plan.programs().is_empty() {
        return Ok((Arc::new(BTreeMap::new()), None));
    }

    let objects = if let Some(checkpoint) = &basis.restore_checkpoint {
        if !is_hot_fork {
            hydrate_checkpoint_signal_artifacts(
                &checkpoint.signal_artifact_objects,
                basis.checkpoint_dag.as_ref(),
            )?;
        }
        Arc::clone(&checkpoint.signal_artifact_objects)
    } else {
        let store = config.signal_artifacts.as_ref().ok_or_else(|| {
            loop_factory_error(
                "a nonempty signal fault plan requires a production signal-artifact store",
            )
        })?;
        Arc::new(collect_signal_artifact_objects(
            signal_plan,
            store.as_ref(),
        )?)
    };

    let store = if basis.restore_checkpoint.is_some() {
        Arc::clone(&basis.checkpoint_dag)
    } else {
        config.signal_artifacts.clone().ok_or_else(|| {
            loop_factory_error(
                "a nonempty signal fault plan requires a production signal-artifact store",
            )
        })?
    };
    Ok((
        objects,
        Some(Arc::new(OwnedDagSignalArtifactProvider::new(store))),
    ))
}

type RestoredFaultRuntime = (
    Arc<std::sync::Mutex<ProductionFaultRuntime>>,
    SharedProductionFaultEvaluationCursor,
    ProductionFaultNetworkInterceptor,
    Vec<crucible_engine::BackendNetworkOutput>,
    VirtualTime,
    Vec<crucible_engine::SignalFaultCampaignBranch>,
);

struct FaultRuntimeBuildInput<'a> {
    scenario: &'a ScenarioDef,
    source: &'a ScenarioDefForm,
    config: &'a ProductionVmLifecycleConfig,
    basis: &'a mut PreparedConstructionBasis,
    backends: &'a mut QemuNodeSet,
    scheduler: &'a mut SingleScheduler,
    signal_plan: crucible_engine::model::FaultSignalPlan,
    signal_artifacts: Option<Arc<dyn SignalArtifactProvider>>,
    storage_fault_observations: storage_faults::ProductionStorageObservations,
    is_hot_fork: bool,
}

fn build_or_restore_fault_runtime(
    input: FaultRuntimeBuildInput<'_>,
) -> Result<RestoredFaultRuntime, LifecycleApiError> {
    let FaultRuntimeBuildInput {
        scenario,
        source,
        config,
        basis,
        backends,
        scheduler,
        signal_plan,
        signal_artifacts,
        storage_fault_observations,
        is_hot_fork,
    } = input;
    let fault_search_overrides =
        production_fault_search_overrides(config.signal_fault_replay.as_ref())?;
    let signal_plan_active = !signal_plan.programs().is_empty();
    if signal_plan
        .bindings()
        .iter()
        .any(|binding| network_faults::campaign_network_binding_name(binding.id().as_str()))
    {
        return Err(loop_factory_error(
            "signal binding collides with a reserved campaign network effect owner",
        ));
    }

    let network_replay = if let Some(replay) = &config.signal_fault_replay
        && !replay.network_branches().is_empty()
    {
        let network_replay = crucible_engine::NetworkFaultCampaignReplayPlan::new(
            replay.target().clone(),
            replay.network_branches().to_vec(),
        )
        .map_err(|error| loop_factory_error(format!("admit network fault replay: {error}")))?;
        network_replay
            .validate_topology(source.world().fault_topology())
            .map_err(|error| {
                loop_factory_error(format!("admit network fault topology: {error}"))
            })?;
        Some(network_replay)
    } else {
        None
    };

    let (signal_effect_replay, campaign_effect_replay) = match config.fault_replay.clone() {
        Some(trace) => {
            trace
                .validate(source.plan().fault_signals().resource_limits())
                .map_err(|error| loop_factory_error(format!("validate fault replay: {error}")))?;
            let (signal, campaign) =
                network_faults::split_campaign_network_trace(trace, network_replay.is_some())
                    .map_err(|error| {
                        loop_factory_error(format!("partition fault replay: {error}"))
                    })?;
            let signal = (signal_plan_active || !signal.work_items.is_empty()).then_some(signal);
            (signal, Some(campaign))
        }
        None => (None, None),
    };

    let (
        fault_runtime,
        fault_evaluation_cursor,
        mut network_interceptor,
        pending_network_outputs,
        restored_committed_frontier,
        restored_future_signal_fault_branches,
    ) = if let Some(checkpoint) = &mut basis.restore_checkpoint {
        for (node, target) in &checkpoint.targets {
            let scheduler_time = scheduler.scheduler_time_for_node(node).map_err(|error| {
                loop_factory_error(format!(
                    "read restored scheduler boundary for `{}`: {error}",
                    node.name
                ))
            })?;
            if scheduler_time != target.scheduler_time {
                return Err(loop_factory_error(format!(
                    "production exact checkpoint scheduler boundary differs for `{}`",
                    node.name
                )));
            }
        }
        let restored_alignment = config
            .signal_fault_replay
            .as_ref()
            .map(|replay| validate_restored_fault_replay_alignment(checkpoint, replay))
            .transpose()?;
        let mut pending_outputs = Vec::new();
        let fault_checkpoint = checkpoint.fault_checkpoint.take().ok_or_else(|| {
            loop_factory_error("production exact checkpoint lost its fault continuation")
        })?;
        let restore_request = network_faults::NetworkFaultRestoreRequest {
            plan: signal_plan,
            artifacts: signal_artifacts,
            scenario_seed: scenario.id(),
            checkpoint: fault_checkpoint,
            host_manifests: basis.host_fault_manifests.clone(),
            nodes: backends,
            topology: source.world().fault_topology().clone(),
            links: source.world().links().to_vec(),
            scheduler,
            pending_outputs: &mut pending_outputs,
            observations: storage_fault_observations,
        };
        let (interceptor, committed_frontier) = if is_hot_fork {
            ProductionFaultNetworkInterceptor::restore_hot_fork(restore_request)
        } else {
            ProductionFaultNetworkInterceptor::restore(restore_request)
        }
        .map_err(|error| {
            loop_factory_error(format!(
                "restore signal, network, and device continuation: {error}"
            ))
        })?;
        let restored_runtime = interceptor.shared_runtime();
        let future_branches = if let Some(alignment) = restored_alignment {
            if signal_plan_active || !alignment.future_overrides.is_empty() {
                restored_runtime
                    .lock()
                    .map_err(|_| loop_factory_error("production fault runtime lock is poisoned"))?
                    .install_future_search_overrides(alignment.future_overrides)
                    .map_err(|error| {
                        loop_factory_error(format!(
                            "splice future signal-fault search overrides onto restored runtime: {error}"
                        ))
                    })?;
            }
            alignment.future_branches
        } else {
            Vec::new()
        };
        if let Some(sink) = config.formal_sink() {
            let mut guard = restored_runtime
                .lock()
                .map_err(|_| loop_factory_error("production fault runtime lock is poisoned"))?;
            guard.set_formal_sink(Some(Arc::clone(sink)));
            guard.emit_vmstate_restore(backends);
        }
        (
            restored_runtime,
            interceptor.shared_cursor(),
            interceptor,
            pending_outputs,
            committed_frontier,
            future_branches,
        )
    } else {
        let mut runtime = ProductionFaultRuntime::new_with_search_overrides(
            signal_plan,
            signal_artifacts,
            SignalBoundarySnapshot::default(),
            scenario.id(),
            basis.host_fault_manifests.clone(),
            backends,
            fault_search_overrides,
        )
        .map_err(|error| loop_factory_error(format!("admit signal fault runtime: {error}")))?;
        if let Some(sink) = config.formal_sink() {
            runtime.set_formal_sink(Some(Arc::clone(sink)));
        }
        if let Some(trace) = signal_effect_replay {
            runtime.install_replay(trace).map_err(|error| {
                loop_factory_error(format!("install signal fault replay: {error}"))
            })?;
        }
        let runtime = Arc::new(std::sync::Mutex::new(runtime));
        let cursor: SharedProductionFaultEvaluationCursor = Arc::new(std::sync::Mutex::new(
            ProductionFaultEvaluationCursor::default(),
        ));
        let interceptor = ProductionFaultNetworkInterceptor::with_shared_runtime(
            Arc::clone(&runtime),
            Arc::clone(&cursor),
            storage_fault_observations,
            source.plan().fault_signals().resource_limits(),
            source.world().fault_topology().clone(),
            source.world().links().to_vec(),
        );
        (
            runtime,
            cursor,
            interceptor,
            Vec::new(),
            VirtualTime::default(),
            Vec::new(),
        )
    };

    network_interceptor
        .install_campaign_replay(
            network_replay,
            basis
                .restore_checkpoint
                .as_ref()
                .map(|_| restored_committed_frontier),
        )
        .map_err(|error| loop_factory_error(format!("admit network fault replay: {error}")))?;
    network_interceptor
        .install_campaign_effect_replay(campaign_effect_replay, basis.restore_checkpoint.is_some())
        .map_err(|error| loop_factory_error(format!("admit network effect replay: {error}")))?;

    Ok((
        fault_runtime,
        fault_evaluation_cursor,
        network_interceptor,
        pending_network_outputs,
        restored_committed_frontier,
        restored_future_signal_fault_branches,
    ))
}

#[allow(clippy::too_many_arguments)]
fn attach_storage_fault_coordinators(
    scenario: &ScenarioDef,
    source: &ScenarioDefForm,
    config: &ProductionVmLifecycleConfig,
    assembled: &mut AssembledNodes,
    fault_runtime: &Arc<std::sync::Mutex<ProductionFaultRuntime>>,
    fault_evaluation_cursor: &SharedProductionFaultEvaluationCursor,
    storage_fault_observations: &storage_faults::ProductionStorageObservations,
    storage_choice_pause: &storage_faults::SharedLiveStorageChoicePause,
) -> Result<storage_faults::ProductionBlockDevices, LifecycleApiError> {
    let mut block_device_map = BTreeMap::new();
    for (node, block) in &assembled.block_bindings {
        if assembled.node_service_states.get(node)
            == Some(&ProductionNodeServiceState::PermanentlyFailed)
        {
            continue;
        }
        let handle = assembled
            .backends
            .shared_block_device(node)
            .map_err(|error| {
                loop_factory_error(format!(
                    "locate authoritative block device for `{}`: {error}",
                    node.name
                ))
            })?;
        if block_device_map
            .insert(block.device_hash(), handle)
            .is_some()
        {
            return Err(loop_factory_error(format!(
                "World block target for `{}` aliases another live device",
                node.name
            )));
        }
    }

    let block_devices = Arc::new(std::sync::Mutex::new(block_device_map));
    for (node, block) in &assembled.block_bindings {
        if assembled.node_service_states.get(node)
            == Some(&ProductionNodeServiceState::PermanentlyFailed)
        {
            continue;
        }
        let mut coordinator = ProductionBlockFaultCoordinator::new(
            Arc::clone(fault_runtime),
            Arc::clone(fault_evaluation_cursor),
            Arc::clone(storage_fault_observations),
            Arc::clone(&block_devices),
            source.world().clone(),
            node.clone(),
            block.target.clone(),
            source.plan().fault_signals(),
            scenario.id(),
        )
        .with_choice_pause(storage_choice_pause.clone());
        if let Some(sink) = config.formal_sink() {
            coordinator = coordinator.with_formal_sink(Arc::clone(sink));
        }
        assembled
            .backends
            .install_block_fault_coordinator(node, Box::new(coordinator))
            .map_err(|error| {
                loop_factory_error(format!(
                    "attach signal-driven block coordinator to `{}`: {error}",
                    node.name
                ))
            })?;
    }

    for (node, ninep) in &assembled.ninep_bindings {
        if assembled.node_service_states.get(node)
            == Some(&ProductionNodeServiceState::PermanentlyFailed)
        {
            continue;
        }
        assembled
            .backends
            .install_ninep_fault_coordinator(
                node,
                Box::new(storage_faults::ProductionNinepFaultCoordinator::new(
                    Arc::clone(fault_runtime),
                    Arc::clone(fault_evaluation_cursor),
                    Arc::clone(storage_fault_observations),
                    source.world().clone(),
                    node.clone(),
                    ninep.target.clone(),
                    source.plan().fault_signals().resource_limits(),
                )),
            )
            .map_err(|error| {
                loop_factory_error(format!(
                    "attach signal-driven 9p coordinator to `{}`: {error}",
                    node.name
                ))
            })?;
    }

    Ok(block_devices)
}
