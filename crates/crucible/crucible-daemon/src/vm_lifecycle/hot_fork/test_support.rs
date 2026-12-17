//! Focused construction support for cross-crate production hot-fork tests.

use super::*;

const SCRIPTED_SCHEDULER_QUANTUM_BUDGET: u64 = 4;
const SCRIPTED_SCHEDULER_TIME_LIMIT_TICKS: u64 = 4;

std::thread_local! {
    static COMPLETED_ADOPTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Resets the current test thread's completed hot-fork adoption count.
pub fn reset_hot_fork_adoption_count_for_test() {
    COMPLETED_ADOPTIONS.set(0);
}

/// Returns the current test thread's completed hot-fork adoption count.
#[must_use]
pub fn hot_fork_adoption_count_for_test() -> usize {
    COMPLETED_ADOPTIONS.get()
}

pub(crate) fn record_hot_fork_adoption_for_test() {
    COMPLETED_ADOPTIONS.set(COMPLETED_ADOPTIONS.get().saturating_add(1));
}

struct TestNodeLease {
    identity: ProductionVmNodeGeneration,
}

impl ProductionVmNodeLease for TestNodeLease {
    fn identity(&self) -> &ProductionVmNodeGeneration {
        &self.identity
    }

    fn scripted_vmstate_only_hot_fork(&self) -> bool {
        true
    }

    fn open_checkpoint_root_overlay(&self) -> Result<std::fs::File, LifecycleApiError> {
        Err(loop_factory_error("test node has no pinned root overlay"))
    }

    fn finish(&mut self) -> Result<(), LifecycleApiError> {
        Ok(())
    }
}

/// Builds one prepared production source world around a scripted live QEMU node.
///
/// Every other VM in the built-in scenario is represented as permanently
/// failed, so the returned world owns exactly one retained QEMU source while
/// still exercising the complete production lifecycle and source preparation.
///
/// # Errors
///
/// Returns [`LifecycleApiError::LoopFactory`] when the built-in scenario,
/// scheduler, fault runtime, process identity, lifecycle state, source
/// ownership, or retained-template preparation cannot be constructed.
pub fn prepared_hot_fork_source_world_for_test(
    source_node: QemuNode,
) -> Result<
    (
        NodeId,
        ProductionVmNodeGeneration,
        ProductionVmHotForkSourceWorld,
    ),
    LifecycleApiError,
> {
    let (mut nodes, source_world) =
        prepared_multi_node_hot_fork_source_world_for_test(vec![source_node])?;
    let (node, generation) = nodes
        .pop()
        .ok_or_else(|| loop_factory_error("single-node source fixture lost its retained node"))?;
    Ok((node, generation, source_world))
}

/// Builds one prepared production source world around scripted live QEMU nodes.
///
/// The built-in scenario's first `source_nodes.len()` VMs are running retained
/// sources. Every remaining VM is represented as permanently failed.
///
/// # Errors
///
/// Returns [`LifecycleApiError::LoopFactory`] when the built-in scenario has
/// too few VM nodes or any source-world boundary cannot be constructed.
pub fn prepared_multi_node_hot_fork_source_world_for_test(
    source_nodes: Vec<QemuNode>,
) -> Result<
    (
        Vec<(NodeId, ProductionVmNodeGeneration)>,
        ProductionVmHotForkSourceWorld,
    ),
    LifecycleApiError,
> {
    let source = crucible_engine::crash_restart_scenario()
        .map_err(|error| test_support_error("construct built-in scenario", error))?
        .scenario;
    prepared_multi_node_hot_fork_source_world_for_scenario_for_test(&source, source_nodes)
}

/// Builds one prepared production source world for an exact test scenario.
///
/// The scenario's first `source_nodes.len()` VMs are running retained sources.
/// Every remaining VM is represented as permanently failed in both lifecycle
/// and scheduler state.
///
/// # Errors
///
/// Returns [`LifecycleApiError::LoopFactory`] when the scenario has too few VM
/// nodes or any source-world boundary cannot be constructed.
pub fn prepared_multi_node_hot_fork_source_world_for_scenario_for_test(
    source: &ScenarioDefForm,
    source_nodes: Vec<QemuNode>,
) -> Result<
    (
        Vec<(NodeId, ProductionVmNodeGeneration)>,
        ProductionVmHotForkSourceWorld,
    ),
    LifecycleApiError,
> {
    prepared_multi_node_hot_fork_source_world_with_powered_off_for_scenario_for_test(
        source,
        source_nodes,
        &BTreeSet::new(),
    )
}

/// Builds a prepared source world with selected retained VMs powered off.
///
/// Each selected VM keeps its paused QEMU process and host-I/O continuation so
/// a forked child can later handle Boot. Other retained VMs remain running.
///
/// # Errors
///
/// Returns [`LifecycleApiError::LoopFactory`] when a powered-off node is not
/// retained or any source-world boundary cannot be constructed.
pub fn prepared_multi_node_hot_fork_source_world_with_powered_off_for_scenario_for_test(
    source: &ScenarioDefForm,
    source_nodes: Vec<QemuNode>,
    powered_off_nodes: &BTreeSet<NodeId>,
) -> Result<
    (
        Vec<(NodeId, ProductionVmNodeGeneration)>,
        ProductionVmHotForkSourceWorld,
    ),
    LifecycleApiError,
> {
    prepared_multi_node_hot_fork_source_world_with_time_limit_and_powered_off_for_test(
        source,
        source_nodes,
        powered_off_nodes,
        SCRIPTED_SCHEDULER_TIME_LIMIT_TICKS,
    )
}

/// Builds a prepared source world with an explicit synthetic time limit.
///
/// The limit lets a test reach a guest boundary beyond the ordinary short
/// scripted world's horizon while preserving the production scheduler path.
///
/// # Errors
///
/// Returns [`LifecycleApiError::LoopFactory`] when the scenario or source-world
/// boundary cannot be constructed under the requested time limit.
pub fn prepared_multi_node_hot_fork_source_world_with_time_limit_for_scenario_for_test(
    source: &ScenarioDefForm,
    source_nodes: Vec<QemuNode>,
    time_limit_ticks: u64,
) -> Result<
    (
        Vec<(NodeId, ProductionVmNodeGeneration)>,
        ProductionVmHotForkSourceWorld,
    ),
    LifecycleApiError,
> {
    prepared_multi_node_hot_fork_source_world_with_time_limit_and_powered_off_for_test(
        source,
        source_nodes,
        &BTreeSet::new(),
        time_limit_ticks,
    )
}

fn prepared_multi_node_hot_fork_source_world_with_time_limit_and_powered_off_for_test(
    source: &ScenarioDefForm,
    source_nodes: Vec<QemuNode>,
    powered_off_nodes: &BTreeSet<NodeId>,
    time_limit_ticks: u64,
) -> Result<
    (
        Vec<(NodeId, ProductionVmNodeGeneration)>,
        ProductionVmHotForkSourceWorld,
    ),
    LifecycleApiError,
> {
    let mut lifecycle =
        lifecycle_with_permanently_failed_nodes_with_time_limit(source, time_limit_ticks)?;
    if source_nodes.is_empty() || source_nodes.len() > source.world().vm_nodes().len() {
        return Err(loop_factory_error(
            "scripted source count is outside the built-in scenario World",
        ));
    }
    let retained_nodes = source
        .world()
        .vm_nodes()
        .iter()
        .take(source_nodes.len())
        .map(|vm| vm.id.clone())
        .collect::<BTreeSet<_>>();
    if !powered_off_nodes.is_subset(&retained_nodes) {
        return Err(loop_factory_error(
            "scripted powered-off VM is not a retained source",
        ));
    }

    let mut retained = Vec::with_capacity(source_nodes.len());
    for (index, (vm, mut source_node)) in source
        .world()
        .vm_nodes()
        .iter()
        .zip(source_nodes)
        .enumerate()
    {
        let retained_node = vm.id.clone();
        let generation = ProductionVmNodeGeneration::new(retained_node.clone(), 1)?;
        let node_directory = lifecycle
            .authority
            ._run_directory
            .path()
            .join(format!("retained-hot-fork-source-{index}"));
        let assets = resolve_guest_assets_for_vm(vm, &lifecycle.inputs.config)?;
        lifecycle.caches.launch_configs.insert(
            retained_node.clone(),
            QemuLiveNodeStepGateConfig::new_with_root_image(
                &lifecycle.inputs.config.executable,
                &lifecycle.inputs.config.plugin,
                &assets.kernel,
                &assets.root_image,
                &node_directory,
            ),
        );
        lifecycle
            .authority
            .node_run_directories
            .insert(retained_node.clone(), node_directory);
        lifecycle.authority.node_leases.insert(
            retained_node.clone(),
            Box::new(TestNodeLease {
                identity: generation.clone(),
            }),
        );
        let powered_off = powered_off_nodes.contains(&retained_node);
        let service_state = if powered_off {
            ProductionNodeServiceState::PoweredOff
        } else {
            ProductionNodeServiceState::Running
        };
        lifecycle
            .arena
            .node_service_states
            .insert(retained_node.clone(), service_state);
        lifecycle.arena.failed_host_io.remove(&retained_node);
        lifecycle
            .authority
            .inner
            .loop_impl_mut()
            .set_vm_node_activity(
                &retained_node,
                if powered_off {
                    SchedulerNodeActivity::Halted
                } else {
                    SchedulerNodeActivity::Runnable
                },
            )
            .map_err(|error| test_support_error("activate scripted source VM", error))?;
        source_node
            .bind_scripted_io_inventory_for_test(source.world(), &retained_node)
            .map_err(|error| test_support_error("bind scripted World I/O inventory", error))?;
        // Production admits the primed physical counter at scheduler epoch zero.
        let ready_point = crucible_engine::SimulationBackend::now(&source_node);
        lifecycle
            .authority
            .inner
            .loop_impl_mut()
            .rebase_restarted_backend_counter(
                &retained_node,
                crucible_engine::NodeCounter {
                    ticks: ready_point.ticks,
                },
            )
            .map_err(|error| test_support_error("anchor scripted ready point", error))?;
        lifecycle
            .authority
            .inner
            .backend_mut()
            .insert(retained_node.clone(), source_node);
        retained.push((retained_node, generation));
    }

    let source_world = lifecycle
        .prepare_hot_fork_source_world()
        .map_err(|error| test_support_error("prepare scripted hot-fork source world", error))?;
    Ok((retained, source_world))
}

/// Builds a process-free production lifecycle with every VM permanently failed.
///
/// Each node retains the authentic host-I/O and execution-fingerprint authority
/// used by exact-checkpoint and hot-fork continuation tests.
///
/// # Errors
///
/// Returns [`LifecycleApiError::LoopFactory`] when the built-in scenario or any
/// production lifecycle boundary cannot be constructed.
pub fn production_permanently_failed_loop_for_test()
-> Result<(ScenarioDefForm, ProductionVmLifecycleLoop), LifecycleApiError> {
    let source = crucible_engine::crash_restart_scenario()
        .map_err(|error| test_support_error("construct built-in scenario", error))?
        .scenario;
    let lifecycle = lifecycle_with_permanently_failed_nodes(&source)?;

    Ok((source, lifecycle))
}

/// Builds a process-free production lifecycle with every VM permanently failed
/// for any caller-supplied multi-node scenario (for example, a 5-node Envoy topology).
///
/// # Errors
///
/// Returns [`LifecycleApiError::LoopFactory`] when the scenario cannot construct
/// a settled production lifecycle boundary.
pub fn production_permanently_failed_loop_for_scenario_for_test(
    source: &ScenarioDefForm,
) -> Result<ProductionVmLifecycleLoop, LifecycleApiError> {
    lifecycle_with_permanently_failed_nodes(source)
}

fn lifecycle_with_permanently_failed_nodes(
    source: &ScenarioDefForm,
) -> Result<ProductionVmLifecycleLoop, LifecycleApiError> {
    lifecycle_with_permanently_failed_nodes_with_time_limit(
        source,
        SCRIPTED_SCHEDULER_TIME_LIMIT_TICKS,
    )
}

fn lifecycle_with_permanently_failed_nodes_with_time_limit(
    source: &ScenarioDefForm,
    time_limit_ticks: u64,
) -> Result<ProductionVmLifecycleLoop, LifecycleApiError> {
    let mut lifecycle = lifecycle_without_backends(source, time_limit_ticks)?;
    for vm in source.world().vm_nodes() {
        let assets = resolve_guest_assets_for_vm(vm, &lifecycle.inputs.config)?;
        let root_image = std::fs::File::open(&assets.root_image)
            .map_err(|error| test_support_error("open scripted root image", error))?;
        let root_image_hash = ContentHash::from_reader(root_image)
            .map_err(|error| test_support_error("hash scripted root image", error))?;
        lifecycle
            .authority
            .node_generations
            .insert(vm.id.clone(), 1);
        lifecycle
            .arena
            .node_service_states
            .insert(vm.id.clone(), ProductionNodeServiceState::PermanentlyFailed);
        lifecycle.arena.failed_host_io.insert(
            vm.id.clone(),
            ProductionFailedNodeState::new(
                &vm.id,
                QemuHostIoCheckpoint::without_devices(ContentHash::from_canonical_material(
                    "crucible.test.failed-host-io-binding.v1",
                    &vm.id.name,
                )),
                FingerprintSample {
                    node: vm.id.clone(),
                    at: VirtualTime::default(),
                    fingerprint: ExecutionFingerprint {
                        hash: ContentHash::from_canonical_material(
                            "crucible.test.failed-node-fingerprint.v1",
                            &vm.id.name,
                        ),
                    },
                },
            )
            .map_err(|error| test_support_error("construct failed-node fixture", error))?,
        );
        lifecycle
            .authority
            .inner
            .loop_impl_mut()
            .set_vm_node_activity(&vm.id, SchedulerNodeActivity::Done)
            .map_err(|error| test_support_error("retire absent scripted VM", error))?;
        lifecycle
            .inputs
            .immutable_root_images
            .insert(vm.id.clone(), root_image_hash);
    }

    Ok(lifecycle)
}

fn lifecycle_without_backends(
    source: &ScenarioDefForm,
    time_limit_ticks: u64,
) -> Result<ProductionVmLifecycleLoop, LifecycleApiError> {
    let scenario = source.scenario_def();
    if source.world().vm_nodes().is_empty() {
        return Err(loop_factory_error("scripted source World has no VM nodes"));
    }
    let runtime_scenario = SchedulerLivenessScenario::from_runnable_world(
        &scenario.id().to_hex(),
        SCRIPTED_SCHEDULER_QUANTUM_BUDGET,
        SimInstant {
            ticks: time_limit_ticks,
        },
        0,
        source.world(),
    )
    .with_scenario_def(scenario.clone());
    let mut scheduler = SingleScheduler::new(runtime_scenario)
        .map_err(|error| test_support_error("construct test scheduler", error))?;
    scheduler
        .attach_world_network_links(source.world())
        .map_err(|error| test_support_error("attach test World links", error))?;
    let trigger_graph = source
        .plan()
        .lower_to_event_graph_for_world(source.world())
        .map_err(|error| test_support_error("lower test trigger graph", error))?
        .into_event_graph();
    let nodes = QemuNodeSet::new();
    let artifacts = (!source.plan().fault_signals().programs().is_empty()).then(|| {
        let store: Arc<dyn crucible_engine::model::DagStore> =
            Arc::new(crucible_engine::model::MemoryDagStore::new());
        Arc::new(crucible_engine::model::OwnedDagSignalArtifactProvider::new(
            store,
        )) as Arc<dyn crucible_engine::model::SignalArtifactProvider>
    });
    let fault_runtime = ProductionFaultRuntime::new(
        source.plan().fault_signals().clone(),
        artifacts,
        SignalBoundarySnapshot::default(),
        scenario.id(),
        crucible_engine::model::production_host_fault_adapter_manifests()
            .map_err(|error| test_support_error("construct test fault manifests", error))?,
        &nodes,
    )
    .map_err(|error| test_support_error("construct test fault runtime", error))?;
    let fault_runtime = Arc::new(std::sync::Mutex::new(fault_runtime));
    let fault_evaluation_cursor = Arc::new(std::sync::Mutex::new(
        ProductionFaultEvaluationCursor::default(),
    ));
    let storage_fault_observations = Arc::new(std::sync::Mutex::new(
        storage_faults::ProductionFaultObservationJournal::default(),
    ));
    let interceptor = ProductionFaultNetworkInterceptor::with_shared_runtime(
        Arc::clone(&fault_runtime),
        Arc::clone(&fault_evaluation_cursor),
        Arc::clone(&storage_fault_observations),
        source.plan().fault_signals().resource_limits(),
        source.world().fault_topology().clone(),
        source.world().links().to_vec(),
    );
    let run_directory = ProductionRunDirectory::temporary()
        .map_err(|error| test_support_error("construct temporary test run directory", error))?;
    let test_assets = run_directory.path().join("assets");
    std::fs::create_dir(&test_assets)
        .map_err(|error| test_support_error("create scripted test assets", error))?;
    let qemu = test_assets.join("qemu");
    let plugin = test_assets.join("plugin");
    let kernel = test_assets.join("kernel");
    let root = test_assets.join("root");
    for path in [&qemu, &plugin, &kernel, &root] {
        std::fs::write(path, path.as_os_str().as_encoded_bytes())
            .map_err(|error| test_support_error("write scripted test asset", error))?;
    }
    let config = ProductionVmLifecycleConfig::new(
        qemu,
        plugin,
        kernel,
        root,
        run_directory.path().join("restored-runs"),
    );

    let mut lifecycle = ProductionVmLifecycleLoop {
        arena: RunArena {
            trigger_state: EventGraphState::default(),
            assertion_evaluator: HostAssertionEvaluator::new(source.properties())
                .with_world_white_box_policies(source.world()),
            terminal_verdict: None,
            checkpoint_terminal_cause: None,
            initial_lifecycle_observations_pending: true,
            branch: None,
            continuation_branches: VecDeque::new(),
            signal_fault_branches: VecDeque::new(),
            promote_signal_fault_campaign_choices: false,
            failed_host_io: BTreeMap::new(),
            fault_runtime,
            fault_replay_installed: false,
            fault_search_overrides_installed: false,
            node_service_states: BTreeMap::new(),
            recorded_controls: Arc::new(Vec::new()),
        },
        inputs: RunInputs {
            scenario,
            source: source.clone(),
            config,
            trigger_world: source.world().clone(),
            block_bindings: BTreeMap::new(),
            ninep_bindings: BTreeMap::new(),
            immutable_root_images: BTreeMap::new(),
            signal_artifact_objects: Arc::new(BTreeMap::new()),
        },
        authority: RunAuthority {
            inner: BackendQuantumLoop::with_network_output_interceptor(
                scheduler,
                nodes,
                interceptor,
            ),
            block_devices: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            node_run_directories: BTreeMap::new(),
            node_generations: BTreeMap::new(),
            node_leases: BTreeMap::new(),
            node_lease_cleanup_failed: false,
            lifecycle_journal: ProductionLifecycleJournal {
                version: 1,
                transaction: 0,
                phase: ProductionLifecycleJournalPhase::Idle,
                nodes: Vec::new().into(),
                completed_exits: Vec::new().into(),
            },
            lifecycle_persistence: LifecycleStatePersistence::new(run_directory.path()).map_err(
                |error| test_support_error("construct test lifecycle persistence", error),
            )?,
            run_manifest: ProductionRunManifest {
                version: 2,
                scenario: source.scenario_def().id().to_hex(),
                owner: linux_process_identity(std::process::id())
                    .map_err(|error| test_support_error("identify test process", error))?
                    .ok_or_else(|| loop_factory_error("test process has no Linux identity"))?,
                processes: process_owners::ProductionProcessOwners::new(),
                staged_processes: process_owners::ProductionProcessOwners::new(),
                clean_shutdown: false,
                recovered_after_host_exit: false,
            },
            debug_backend_paths: BTreeMap::new(),
            debug_gateway: None,
            debug_attach: None,
            debug_gateway_teardown_required: false,
            indeterminate_debug_candidate: None,
            node_launcher: Box::new(PackagedProductionVmNodeLauncher),
            ram_paging: None,
            _run_directory: run_directory,
            retained_hot_fork_disk_owners: Vec::new(),
            retained_resource_owners: Vec::new(),
            hot_fork_backing_files: BTreeMap::new(),
        },
        caches: RunCaches {
            trigger_graph,
            assertion_oracle: BlackBoxHostOracle,
            launch_configs: BTreeMap::new(),
            node_indexes: BTreeMap::new(),
            checkpoint_targets: BTreeMap::new(),
            exact_ram_parents: BTreeMap::new(),
            repository_exact_ram_rebase: None,
            debug_runtime_evidence: Vec::new(),
            ram_snapshot_manifests: BTreeMap::new(),
            ram_paging_stats: ram_paging::ProductionVmRamPagingStats::default(),
            last_settled_trigger_key: None,
            #[cfg(test)]
            trigger_settle_evaluations: 0,
        },
        transients: RunTransients {
            runtime_progress: runtime::progress::RuntimeProgress::default(),
            pending_live_network_prefix: None,
            pending_held_host_outcomes: None,
            storage_fault_observations,
            storage_choice_pause: storage_faults::SharedLiveStorageChoicePause::new(),
        },
    };
    lifecycle
        .reserve_lifecycle_state_encoding(source.plan().fault_signals().resource_limits(), 0, 0)
        .map_err(|error| test_support_error("reserve test lifecycle encoding", error))?;
    Ok(lifecycle)
}

fn test_support_error(
    operation: &'static str,
    source: impl std::fmt::Display,
) -> LifecycleApiError {
    loop_factory_error(format!("{operation}: {source}"))
}
